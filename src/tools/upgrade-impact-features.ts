// SPDX-License-Identifier: Apache-2.0
/**
 * Cargo features a project enables on a crate, for `upgrade_impact`.
 *
 * Symbol matching cannot see a renamed or removed Cargo feature: the project
 * names it only in Cargo.toml (`reqwest = { features = ["rustls-tls"] }`), and
 * reqwest 0.13 renamed `rustls-tls` to `rustls` and removed
 * `macos-system-configuration`. Measured 2026-10-12 on 4DA: none of those
 * breaking entries was flagged as touching the project, whose src-tauri
 * enables both (audit B-7). So: read the features each manifest that declares
 * the crate enables, and flag a breaking or deprecation entry that names one
 * of them as a feature.
 */

import * as path from "node:path";

import { CRATES_USER_AGENT, releaseFeaturesIn, sparseIndexUrl } from "../live/crates-versions.js";
import { wildcardMatch } from "../live/glob-match.js";
import { projectFileStat } from "../live/text-file.js";
import { refusedLinkOnPath } from "../path-links.js";
import type { UpgradeNet } from "../live/upgrade-sources.js";
import { projectReadFileSync, projectReaddirSync } from "../project-fs.js";

/** Manifests read per call: the root, the pinning directories and workspace members. */
const MAX_MANIFESTS = 64;
const MAX_MANIFEST_BYTES = 512 * 1024;

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Quoted strings of a TOML array body: `"a", 'b'`. */
function stringsOf(arrayBody: string): string[] {
  return [...arrayBody.matchAll(/"([^"\n]*)"|'([^'\n]*)'/g)].map((m) => m[1] ?? m[2]).filter(Boolean);
}

/** `features = [...]` of one dependency's table body (inline or `[dependencies.x]`). */
function featuresIn(body: string): string[] {
  const m = /(?<![\w-])features\s*=\s*\[([^\]]*)\]/.exec(body);
  return m ? stringsOf(m[1]) : [];
}

/**
 * Features one Cargo.toml enables on `crate`, across `[dependencies]`,
 * `[dev-dependencies]`, `[build-dependencies]`, `[target.*.dependencies]`
 * and `[workspace.dependencies]`, in inline-table (`x = { features = [..] }`)
 * and table (`[dependencies.x]`) form, with renames (`package = "x"`).
 */
export function cargoFeaturesInManifest(content: string, crate: string): string[] {
  const out = new Set<string>();
  const name = escapeRegex(crate);
  const dashOrUnderscore = name.replace(/[-_]/g, "[-_]");
  // Inline tables: `reqwest = { ... }` (TOML 1.1 allows them across lines).
  for (const m of content.matchAll(/^[ \t]*("?)([A-Za-z0-9_-]+)\1[ \t]*=[ \t]*\{([^}]*)\}/gm)) {
    const key = m[2];
    const body = m[3];
    const renamed = /(?<![\w-])package\s*=\s*["']([^"']+)["']/.exec(body)?.[1];
    if ((renamed ?? key).replace(/_/g, "-") !== crate.replace(/_/g, "-")) continue;
    for (const f of featuresIn(body)) out.add(f);
  }
  // Table form: `[dependencies.reqwest]` / `[target.'cfg(x)'.dependencies.reqwest]`.
  const header = new RegExp(String.raw`^[ \t]*\[[^\]\n]*dependencies\.["']?${dashOrUnderscore}["']?[ \t]*\][ \t]*$`, "gm");
  for (const m of content.matchAll(header)) {
    const start = (m.index ?? 0) + m[0].length;
    const next = content.slice(start).search(/^[ \t]*\[/m);
    const body = next === -1 ? content.slice(start) : content.slice(start, start + next);
    for (const f of featuresIn(body)) out.add(f);
  }
  return [...out];
}

function readManifest(dir: string): string | null {
  const manifest = path.join(dir, "Cargo.toml");
  try {
    // Judged first (audit 2026-12-22): a folder or file link to a network path or a device is not followed.
    if (projectFileStat(manifest).size > MAX_MANIFEST_BYTES) return null;
    return projectReadFileSync(manifest, "utf8");
  } catch {
    return null; // No manifest there, or unreadable: nothing to add.
  }
}

/** The body of the `[workspace]` table (up to the next table header), or null. */
function workspaceTable(content: string): string | null {
  const m = /^[ \t]*\[workspace\][ \t]*(?:#.*)?$/m.exec(content);
  if (!m) return null;
  const start = m.index + m[0].length;
  const next = content.slice(start).search(/^[ \t]*\[/m);
  return next === -1 ? content.slice(start) : content.slice(start, start + next);
}

/** `key = [ ... ]` of a table body, as strings (TOML arrays may span lines). */
function arrayIn(body: string, key: string): string[] {
  const m = new RegExp(String.raw`(?<![\w-])${key}\s*=\s*\[([^\]]*)\]`).exec(body);
  return m ? stringsOf(m[1].replace(/#[^\n]*/g, "")) : [];
}

/** Directories one member pattern may name: more than any real workspace, few enough to stay cheap. */
const MAX_MEMBER_DIRS = 2000;

/**
 * Directories a member pattern names under `wsRoot`: plain paths and `*` / `?` globs per segment
 * (Cargo's glob members). A directory name holds no separator, so `*` and `?` never cross one.
 * The pattern is a manifest's text: it is matched without building a RegExp (glob-match.ts) and
 * the result is capped, so no pattern can stall the call.
 */
export function expandMember(wsRoot: string, pattern: string): string[] {
  let dirs = [wsRoot];
  for (const segment of pattern.split(/[\\/]+/).filter((s) => s && s !== ".")) {
    if (dirs.length === 0) break;
    if (!/[*?]/.test(segment)) {
      dirs = dirs.map((d) => path.join(d, segment));
      continue;
    }
    dirs = dirs
      .flatMap((d) => {
        try {
          if (refusedLinkOnPath(d, { below: wsRoot, systemFiles: true })) return [];
          return projectReaddirSync(d, { withFileTypes: true }).filter((e) => e.isDirectory() && wildcardMatch(segment, e.name)).map((e) => path.join(d, e.name));
        } catch {
          return [];
        }
      })
      .slice(0, MAX_MEMBER_DIRS);
  }
  return dirs;
}

/**
 * The member directories a workspace manifest at `wsRoot` declares: `[workspace] members`
 * (globs expanded), less `exclude` (readiness audit M3: victauri's members enable
 * `rustls-tls`, none was read).
 */
function workspaceMembers(wsRoot: string, content: string): string[] {
  const table = workspaceTable(content);
  if (!table) return [];
  const excluded = new Set(arrayIn(table, "exclude").flatMap((p) => expandMember(wsRoot, p)).map((d) => path.resolve(d)));
  return arrayIn(table, "members")
    .flatMap((p) => expandMember(wsRoot, p))
    .map((d) => path.resolve(d))
    .filter((d) => !excluded.has(d));
}

/**
 * Features this project enables on `crate`: the Cargo.toml at the project
 * root (workspace dependencies), in each manifest directory that pins the
 * crate directly, and in every member of a workspace either declares.
 * Bounded; unreadable manifests are skipped.
 */
export function projectCargoFeatures(
  root: string | null,
  crate: string,
  installed: Array<{ name: string; ecosystem: string; isDirect: boolean; sourceDirs?: string[] }>,
): string[] {
  const dirs = new Set<string>();
  if (root) dirs.add(path.resolve(root));
  for (const d of installed) {
    if (d.ecosystem !== "crates.io" || !d.isDirect || d.name.replace(/_/g, "-") !== crate.replace(/_/g, "-")) continue;
    for (const dir of d.sourceDirs ?? []) dirs.add(path.resolve(dir));
  }
  const out = new Set<string>();
  const read = new Set<string>();
  const queue = [...dirs];
  while (queue.length > 0 && read.size < MAX_MANIFESTS) {
    const dir = queue.shift()!;
    if (read.has(dir)) continue;
    read.add(dir);
    const content = readManifest(dir);
    if (content === null) continue;
    for (const f of cargoFeaturesInManifest(content, crate)) out.add(f);
    for (const member of workspaceMembers(dir, content)) if (!read.has(member)) queue.push(member);
  }
  return [...out].sort();
}

/**
 * The features the manifest in `dir` enables on `crate`, with the workspace root's
 * `[workspace.dependencies]` entry when the dependency is inherited from it (`workspace = true`).
 * Null when the manifest cannot be read.
 */
export function cargoFeaturesInDir(dir: string, root: string | null, crate: string): string[] | null {
  const content = readManifest(dir);
  if (content === null) return null;
  const out = new Set(cargoFeaturesInManifest(content, crate));
  const name = escapeRegex(crate).replace(/[-_]/g, "[-_]");
  const inherits = new RegExp(String.raw`^[ \t]*"?${name}"?[ \t]*(?:=[ \t]*\{[^}]*(?<![\w-])workspace\s*=\s*true|\.workspace\s*=\s*true)`, "m").test(content);
  if (inherits && root && path.resolve(root) !== path.resolve(dir)) {
    const rootContent = readManifest(root);
    if (rootContent === null) return null;
    for (const f of cargoFeaturesInManifest(rootContent, crate)) out.add(f);
  }
  return [...out].sort();
}

/** A release's feature list, once read: published releases do not change. */
const TARGET_FEATURES_TTL = 7 * 86_400;

/**
 * The features crate release `version` offers, from the crates.io sparse index (one request, by
 * the crate's name only); null when it could not be read.
 */
export async function targetCargoFeatures(net: UpgradeNet, crate: string, version: string): Promise<string[] | null> {
  const key = `upgrade-impact:crate-features:v1:${crate.toLowerCase()}@${version}`;
  const hit = net.cache?.get<{ offered: string[] }>(key);
  if (hit) return hit.offered;
  try {
    const res = await net.fetch(sparseIndexUrl(crate), { headers: { "User-Agent": CRATES_USER_AGENT } }, FEATURES_TIMEOUT_MS);
    if (!res.ok) return null;
    const offered = releaseFeaturesIn(await res.text(), version, crate);
    if (offered) net.cache?.set(key, { offered }, "crates", TARGET_FEATURES_TTL);
    return offered;
  } catch {
    return null;
  }
}

const FEATURES_TIMEOUT_MS = 15_000;

/** The enabled features a release does not offer (`default` is never one: every crate has it). */
export function featuresMissing(enabled: string[], offered: string[]): string[] {
  return enabled.filter((f) => f !== "default" && !offered.includes(f));
}

/**
 * The enabled features an entry names as a feature: in backticks or quotes, or in an entry that talks
 * about features, as a whole word. A feature named with an ordinary word (`json`, `full`, `macros`)
 * counts there only beside the word "feature" ("the json feature", "feature json"), as symbol names that
 * are ordinary words count only as code (upgrade-impact-callsites.ts matchSymbols): "Add new features:
 * json bodies are parsed lazily" names no feature. `default` never counts (every crate has it; "default"
 * is ordinary prose).
 */
export function matchFeatures(text: string, features: string[]): string[] {
  const aboutFeatures = /\bfeatures?\b/i.test(text);
  return features.filter((f) => {
    if (f === "default" || f.length < 2) return false;
    const e = escapeRegex(f);
    if (new RegExp(String.raw`\x60${e}\x60|"${e}"|'${e}'`).test(text)) return true;
    if (!aboutFeatures) return false;
    if (/^[a-z]+$/.test(f)) {
      return new RegExp(String.raw`(?<![\w-])${e}(?![\w-])(?:\s+(?:cargo\s+)?features?\b)|\bfeatures?\s+(?:flags?\s+)?${e}(?![\w-])`, "i").test(text);
    }
    return new RegExp(String.raw`(?<![\w-])${e}(?![\w-])`).test(text);
  });
}
