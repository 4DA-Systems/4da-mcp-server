// SPDX-License-Identifier: Apache-2.0
/**
 * npm workspaces whose lockfile does not hold what a member's manifest declares, and lockfile entries
 * of members whose folder is gone. modelcontextprotocol/servers 2025.1.14 (blind set, 2026-12-03):
 * src/filesystem/package.json declared @modelcontextprotocol/sdk "0.5.0" while package-lock.json held
 * 1.0.1 for it, so no command was named there (the declared spec does not admit the installed copy) and
 * the next `npm install` in another member re-resolved it from the manifest: 0.5.0 came back, and the
 * 0.5.0 row, counted as fixed, remained. The lockfile also listed src/duckduckgo, whose folder is gone;
 * npm drops that entry on its next install.
 *
 * For a declared npm row, each member of the same lockfile that declares the package is read: a member
 * whose declared spec does not admit the version the lockfile holds for it gets a hand step (set the
 * declaration to the fix), and the row is not counted as fixed, on the row of the copy the lockfile
 * holds there and on the row of the copy the manifest brings back. A member whose folder is gone is said.
 */

import * as path from "node:path";
import { npmDeclared } from "../live/fix-paths.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { projectExists, projectReadFileSync, projectStatSync } from "../project-fs.js";
import { callMemo } from "../call-budget.js";

/** How the reason a mismatched member writes starts. */
export const MEMBER_MISMATCH_REASON = /^\S+ declares \S+ ".*", which does not admit the \S+ package-lock\.json holds for it there/;

interface Member {
  /** The member's directory, absolute. */
  dir: string;
  /** Whether its folder (its package.json) is there. */
  present: boolean;
  /** The spec its manifest declares for the package; null when it declares none (or its folder is gone). */
  spec: string | null;
  /** The spec the lockfile records for it; null when none. */
  lockedSpec: string | null;
  /** The version the lockfile holds for it: its own nested copy, else the hoisted one. */
  held: string | null;
}

interface PackageLock {
  lockfileVersion?: number;
  packages?: Record<string, { version?: string; link?: boolean; resolved?: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }>;
}

const LOCKS = new Map<string, { mtime: number; lock: PackageLock | null }>();

function readLock(lockfile: string): PackageLock | null {
  try {
    const mtime = projectStatSync(lockfile).mtimeMs;
    const cached = LOCKS.get(lockfile);
    if (cached && cached.mtime === mtime) return cached.lock;
    const lock = JSON.parse(projectReadFileSync(lockfile, "utf-8")) as PackageLock;
    LOCKS.set(lockfile, { mtime, lock });
    return lock;
  } catch {
    return null;
  }
}

/**
 * The package-lock.json that holds `dir`: its own, or the nearest one above it inside `root`. Asked for every row of
 * a plan and every project the row names; the answer is the folder's, worked out once for the running tool call.
 */
export function npmLockfileOf(dir: string, root: string): string | null {
  return callMemo(`planner-members lockfile\0${path.resolve(dir)}\0${path.resolve(root)}`, () => npmLockfileNow(dir, root));
}

function npmLockfileNow(dir: string, root: string): string | null {
  for (let d = path.resolve(dir); ; d = path.dirname(d)) {
    const f = path.join(d, "package-lock.json");
    if (projectExists(f)) return f;
    if (path.relative(root, d) === "" || path.relative(root, d).startsWith("..") || path.dirname(d) === d) return null;
  }
}

/**
 * The workspace members an npm lockfile lists, each with its manifest's text (null when the folder is gone): worked
 * out once for the running tool call. Every row of a plan asked this of every lockfile it named, and each time every
 * entry of the lockfile was gone through and every member's package.json read again.
 */
function memberEntries(lockfile: string): { pkgs: NonNullable<PackageLock["packages"]>; list: Array<{ key: string; dir: string; json: string | null }> } | null {
  return callMemo(`planner-members entries\0${lockfile}`, () => {
    const pkgs = readLock(lockfile)?.packages;
    if (!pkgs) return null;
    const base = path.dirname(lockfile);
    const list: Array<{ key: string; dir: string; json: string | null }> = [];
    for (const key of Object.keys(pkgs)) {
      // A member's own entry: a path with no node_modules segment (the root is "").
      if (key === "" || key.split("/").includes("node_modules")) continue;
      const dir = path.join(base, key);
      let json: string | null;
      try {
        json = projectReadFileSync(path.join(dir, "package.json"), "utf-8");
      } catch {
        json = null;
      }
      list.push({ key, dir, json });
    }
    return { pkgs, list };
  });
}

/** Every workspace member of an npm lockfile that names `name` in the lockfile or in its manifest. */
function members(lockfile: string, name: string): Member[] {
  const read = memberEntries(lockfile);
  if (!read) return [];
  const { pkgs } = read;
  const out: Member[] = [];
  for (const { key, dir, json } of read.list) {
    const entry = pkgs[key];
    // Own keys only: a package named `constructor` read Object's constructor as a locked spec (review 9).
    const own = (section: Record<string, string> | undefined) => (section && Object.hasOwn(section, name) ? section[name] : undefined);
    const lockedSpec = own(entry.dependencies) ?? own(entry.devDependencies) ?? own(entry.optionalDependencies) ?? null;
    const spec = json === null ? null : npmDeclared(json, name);
    if (spec === null && lockedSpec === null) continue;
    const held = pkgs[`${key}/node_modules/${name}`]?.version ?? pkgs[`node_modules/${name}`]?.version ?? null;
    out.push({ dir, present: json !== null, spec, lockedSpec, held });
  }
  return out;
}

interface Row {
  package: string;
  ecosystem: string;
  scope?: string;
  action: string;
  currentVersion: string | null;
  targetVersion: string | null;
  reasons: string[];
  upgradeCommands?: Array<{ dir: string; command: string }>;
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
}

/**
 * The members of the lockfiles under `dirs` that declare the row's package but whose lockfile does
 * not hold what they declare, and the members whose folder is gone: said on the row, with a hand
 * step for each mismatched member whose manifest asks for this row's copy or holds it now.
 */
export function withMemberMismatches(row: Row, dirs: string[], root: string): void {
  if (row.ecosystem !== "npm" || !row.currentVersion || !row.targetVersion) return;
  const installed = row.currentVersion;
  const lockfiles = new Set(dirs.map((d) => npmLockfileOf(d, root)).filter((l): l is string => l !== null));
  for (const lockfile of lockfiles) {
    for (const m of members(lockfile, row.package)) {
      const where = relativeDir(m.dir, root);
      if (!m.present) {
        if (m.held !== installed) continue;
        const text = `package-lock.json lists the workspace member ${where}, whose folder is not there: npm drops that entry, and the copies only it needed, on its next install, so nothing is run there`;
        if (!row.reasons.includes(text)) row.reasons.push(text);
        continue;
      }
      if (m.spec === null || m.held === null || npmRangeAdmits(m.spec, m.held) !== false) continue;
      // This copy is the one the lockfile holds there, or the one the manifest brings back.
      if (m.held !== installed && npmRangeAdmits(m.spec, installed) !== true) continue;
      const text = `${where}/package.json declares ${row.package} "${m.spec}", which does not admit the ${m.held} package-lock.json holds for it there: the lockfile does not record what that manifest asks for, so npm's next install there resolves it from the manifest${npmRangeAdmits(m.spec, installed) === true ? ` (which brings ${row.package} ${installed} back)` : ""}, and no command is named for that member. Set its declaration to the fix by hand, so this row is not counted as fixed and is a hand edit, not in run_order`;
      if (!row.reasons.includes(text)) row.reasons.push(text);
      const instruction = `in ${where}/package.json, change ${row.package} "${m.spec}" to "${row.targetVersion}" (the lockfile holds ${m.held} there, which that spec does not admit), run npm install, then run vulnerability_scan`;
      row.upgradeInstructions = [...(row.upgradeInstructions ?? []).filter((i) => i.instruction !== instruction), { dir: where, instruction }];
    }
  }
}
