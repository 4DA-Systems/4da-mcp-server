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
import { WorkspaceMembersNotRead, cargoMemberDirs } from "../live/cargo-members.js";
import { projectFileStat } from "../live/text-file.js";
import type { UpgradeNet } from "../live/upgrade-sources.js";
import { projectReadFileSync } from "../project-fs.js";
import { between } from "../text-runs.js";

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
  const list = between(body, /(?<![\w-])features\s*=\s*\[/, /\]/g);
  return list !== undefined ? stringsOf(list) : [];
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
  for (const m of content.matchAll(/^[ \t]*("?)([A-Za-z0-9_-]+)\1[ \t]*=[ \t]*\{([^}]*)(\}?)/gm)) {
    if (!m[4]) break;
    const key = m[2];
    const body = m[3];
    const renamed = /(?<![\w-])package\s*=\s*["']([^"']+)["']/.exec(body)?.[1];
    if ((renamed ?? key).replace(/_/g, "-") !== crate.replace(/_/g, "-")) continue;
    for (const f of featuresIn(body)) out.add(f);
  }
  // Table form: `[dependencies.reqwest]` / `[target.'cfg(x)'.dependencies.reqwest]`.
  const header = new RegExp(String.raw`^[ \t]*\[[^\]\n\r\u2028\u2029]*dependencies\.["']?${dashOrUnderscore}["']?[ \t]*\][ \t]*$`, "gm");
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

/**
 * Features this project enables on `crate`: the Cargo.toml at the project
 * root (workspace dependencies), in each manifest directory that pins the
 * crate directly, and in every member of a workspace either declares (as cargo reads them, cargo-members.ts; readiness
 * audit M3: victauri's members enable `rustls-tls`, none was read).
 * Bounded; unreadable manifests are skipped.
 */
export function projectCargoFeatures(root: string | null, crate: string, installed: Array<{ name: string; ecosystem: string; isDirect: boolean; sourceDirs?: string[] }>): string[] {
  return readCargoFeatures(root, crate, installed).features;
}

/** The features, and what they were read from: `read` of the `of` manifests found, and the workspace roots whose members are not known. */
export interface CargoFeaturesRead {
  features: string[];
  read: number;
  of: number;
  membersNotKnown: string[];
}

/** What an answer says when the features are of a part of the project's manifests, or null when all were read. */
export function cargoFeaturesPartNote(found: CargoFeaturesRead): string | null {
  const parts: string[] = [];
  if (found.of > found.read) parts.push(`the features were read from ${found.read} of the project's ${found.of} Cargo.toml files, the most this tool reads, so one enabled only in another is not listed`);
  if (found.membersNotKnown.length > 0) parts.push(`the members of ${found.membersNotKnown.length === 1 ? "a workspace" : `${found.membersNotKnown.length} workspaces`} were not read for features: ${found.membersNotKnown[0]}`);
  return parts.length > 0 ? parts.join("; ") : null;
}

export function readCargoFeatures(
  root: string | null,
  crate: string,
  installed: Array<{ name: string; ecosystem: string; isDirect: boolean; sourceDirs?: string[] }>,
): CargoFeaturesRead {
  const dirs = new Set<string>();
  const membersNotKnown: string[] = [];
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
    try {
      for (const member of cargoMemberDirs(dir, content)) if (!read.has(member)) queue.push(member);
    } catch (error) {
      membersNotKnown.push(`the Cargo.toml in ${path.basename(dir)} ${error instanceof WorkspaceMembersNotRead ? error.reason : "names members that could not be listed"}`);
    }
  }
  return { features: [...out].sort(), read: read.size, of: new Set([...read, ...queue]).size, membersNotKnown };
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
  const inherits = new RegExp(String.raw`^[ \t]*"?${name}"?[ \t]*(?:=[ \t]*\{[^}]{0,4000}(?<![\w-])workspace\s*=\s*true|\.workspace\s*=\s*true)`, "m").test(content);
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
