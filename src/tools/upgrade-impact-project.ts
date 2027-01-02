// SPDX-License-Identifier: Apache-2.0
/**
 * The project side of upgrade_impact, held to the same rule as the upstream side (fix round a1201,
 * lane u1, round 5): a zero or a "none" is an absence claim. Four H4 answers stated one the project
 * contradicts: a from-version read from a workspace member's own Cargo.lock that cargo ignores,
 * "none is a direct dependency" for a crate declared `workspace = true`, no files importing a crate
 * the manifest renames (`gst = { package = "gstreamer" }`), and a refusal for a package the project
 * depends on under its earlier name (react-query, go-redis/redis/v7).
 */

import * as path from "node:path";
import type { InstalledDep } from "./upgrade-impact.js";
import type { UpgradeEcosystem } from "../live/upgrade-sources.js";
import { projectExists, projectReadFileSync, projectReaddirSync } from "../project-fs.js";

const MAX_MANIFESTS = 60;

/** Cargo.toml files under the project's locked directories and their parents (bounded). */
function cargoManifests(dirs: string[]): string[] {
  const seen = new Set<string>();
  for (const d of dirs) {
    let cur = path.resolve(d);
    for (let i = 0; i < 4; i++) {
      const f = path.join(cur, "Cargo.toml");
      if (projectExists(f)) seen.add(f);
      const up = path.dirname(cur);
      if (up === cur) break;
      cur = up;
    }
    if (seen.size >= MAX_MANIFESTS) break;
  }
  return [...seen];
}

function read(file: string): string {
  try {
    return projectReadFileSync(file, "utf8");
  } catch {
    return "";
  }
}

/** The names a Cargo.toml gives `crate`: its own key, or the local key of `x = { package = "crate" }`. */
export function cargoLocalNames(manifest: string, crate: string): string[] {
  const out = new Set<string>();
  const esc = crate.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  for (const m of manifest.matchAll(new RegExp(String.raw`^[^\S\n\r\u2028\u2029]*([A-Za-z0-9_-]+)\s*=\s*\{[^}\n\r\u2028\u2029]*\bpackage\s*=\s*"${esc}"`, "gm"))) out.add(m[1]);
  // `[dependencies.gst]` with `package = "gstreamer"` on a following line.
  for (const m of manifest.matchAll(/^\[(?:[\w.-]+\.)?(?:dev-|build-)?dependencies\.([A-Za-z0-9_-]+)\]\s*\n((?:(?!\[)[^\n]*\n?)*)/gm)) {
    if (new RegExp(String.raw`^[^\S\n\r\u2028\u2029]*package\s*=\s*"${esc}"`, "m").test(m[2])) out.add(m[1]);
  }
  if (new RegExp(String.raw`^[^\S\n\r\u2028\u2029]*${esc}\s*(?:=|\.workspace\s*=)`, "m").test(manifest) || new RegExp(String.raw`^\[(?:[\w.-]+\.)?(?:dev-|build-)?dependencies\.${esc}\]`, "m").test(manifest)) out.add(crate);
  return [...out];
}

/**
 * crates.io rows as cargo builds them: a row locked only by a member's own Cargo.lock below a
 * workspace root that has a Cargo.lock is dropped (cargo ignores the member's file), and a crate a
 * manifest names is direct.
 */
export function cargoRowsAsBuilt(installed: InstalledDep[], crate: string): InstalledDep[] {
  const rows = installed.filter((d) => d.ecosystem === "crates.io");
  const dirs = [...new Set(rows.flatMap((d) => d.sourceDirs ?? []).map((d) => path.resolve(d)))];
  const workspaceRoots = dirs.filter((d) => /^[^\S\n\r\u2028\u2029]*\[workspace\]/m.test(read(path.join(d, "Cargo.toml"))));
  const shadowed = (d: string) => workspaceRoots.some((w) => w !== d && d.startsWith(w + path.sep));
  const declared = cargoManifests(dirs).some((f) => cargoLocalNames(read(f), crate).length > 0);
  return installed.flatMap((d) => {
    if (d.ecosystem !== "crates.io" || d.declaredRange || d.name.replace(/-/g, "_") !== crate.replace(/-/g, "_")) return [d];
    const kept = (d.sourceDirs ?? []).filter((s) => !shadowed(path.resolve(s)));
    if ((d.sourceDirs?.length ?? 0) > 0 && kept.length === 0) return [];
    return [{ ...d, ...(d.sourceDirs ? { sourceDirs: kept } : {}), isDirect: d.isDirect || declared }];
  });
}

/** The local names the project's Cargo.toml files give `crate` (for the call-site scan); the crate's own name first. */
export function cargoImportNames(installed: InstalledDep[], crate: string, root: string | null): string[] {
  const dirs = [...new Set([...(root ? [root] : []), ...installed.filter((d) => d.ecosystem === "crates.io").flatMap((d) => d.sourceDirs ?? [])])];
  const names = new Set<string>([crate]);
  for (const f of cargoManifests(dirs)) for (const n of cargoLocalNames(read(f), crate)) names.add(n);
  return [...names];
}

/** Name parts that identify a package (scopes, hosts and /vN left out). */
function nameParts(name: string, eco: UpgradeEcosystem): string[] {
  const parts = name.toLowerCase().replace(/^@/, "").split(/[/]/).filter((p) => p && !/^v\d+$/.test(p));
  const useful = eco === "Go" ? parts.slice(1) : parts;
  return useful.filter((p) => p.length >= 4 && !/^(?:github\.com|gitlab\.com|gopkg\.in|golang\.org)$/.test(p));
}

/**
 * Installed packages that share an identifying name part with the one asked about and are not it:
 * the earlier name or module path a package may have had (react-query for @tanstack/react-query,
 * github.com/go-redis/redis/v7 for github.com/redis/go-redis/v9). Named in a refusal, never assumed.
 */
export function earlierNameCandidates(installed: InstalledDep[], asked: string, eco: UpgradeEcosystem): Array<{ name: string; version: string }> {
  const want = new Set(nameParts(asked, eco));
  const out = new Map<string, string>();
  for (const d of installed) {
    if (d.ecosystem !== eco || !d.version || d.name === asked || d.declaredRange) continue;
    if (nameParts(d.name, eco).some((p) => want.has(p))) out.set(d.name, d.version);
    if (out.size >= 3) break;
  }
  return [...out].map(([name, version]) => ({ name, version }));
}

const MANIFEST_FILES = /^(?:package\.json|pyproject\.toml|setup\.py|setup\.cfg|requirements[\w.-]*\.txt|Pipfile|Cargo\.toml|go\.mod)$/i;

/**
 * Manifest lines that declare `name` in the project root and its first-level folders, for a refusal
 * that must say a manifest declares the package when no lockfile resolves it (click; H5). Lines are
 * the project's own text, trimmed; at most 4.
 */
export function declaredInManifests(root: string | null, name: string): Array<{ file: string; line: string }> {
  if (!root) return [];
  const esc = name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/[-_.]/g, "[-_.]");
  const re = new RegExp(`(?:^|["'\\s,\\[(=])${esc}(?=\\s*(?:[<>=!~^;,"'\\]\\s]|$))`, "i");
  const out: Array<{ file: string; line: string }> = [];
  const dirs = [root];
  try {
    for (const d of projectReaddirSync(root, { withFileTypes: true })) if (d.isDirectory() && !d.name.startsWith(".") && d.name !== "node_modules") dirs.push(path.join(root, d.name));
  } catch {
    return [];
  }
  for (const dir of dirs.slice(0, 40)) {
    let names: string[] = [];
    try {
      names = projectReaddirSync(dir).filter((f) => MANIFEST_FILES.test(f));
    } catch {
      continue;
    }
    for (const f of names) {
      for (const l of read(path.join(dir, f)).split(/\r?\n/)) {
        if (l.length < 300 && re.test(l)) {
          out.push({ file: path.relative(root, path.join(dir, f)).replace(/\\/g, "/"), line: l.trim().slice(0, 120) });
          break;
        }
      }
      if (out.length >= 4) return out;
    }
  }
  return out;
}
