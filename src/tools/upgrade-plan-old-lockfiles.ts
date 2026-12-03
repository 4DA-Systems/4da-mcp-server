// SPDX-License-Identifier: Apache-2.0
/**
 * A lockfile the package manager in use rewrites or extends on its first command: no row is counted
 * fixed on it, and the plan says so first. etherpad-lite 1.9.0 (blind set, 2026-12-03): src/package-lock.json
 * is lockfileVersion 1 (npm 6). npm 7 and later read it, rewrite it as version 3 and install the peer
 * dependencies it never recorded (an old published copy of the application itself): the plan's first
 * `npm install log4js@6.4.0 --save-exact` changed 164 entries, 13 rows counted as fixed stayed, and 71
 * advisory rows came in that no row named.
 *
 * The conversion is `npm install --package-lock-only` and then `npm dedupe --package-lock-only`: measured on
 * etherpad (npm 10.9.9, 2026-12-04), the install alone wrote version 3 with 1,274 entries and the next
 * install added the peers (1,915 entries); install and dedupe wrote 1,922 with the peers, and a later
 * install changed 6 (fix/p1/measure/etherpad-convert.log).
 *
 * Every step of a row in such a lockfile's directory (commands, refreshes, parent levers, overrides) is
 * taken off the row; the row gets the hand step instead (convert the lockfile, then plan again) and is
 * not counted as fixed. run_order holds nothing for that lockfile, so nothing runs on a tree the first
 * command would change. Steps in other lockfiles stay.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { npmLockfileOf } from "./upgrade-planner-members.js";
import { relativeDir } from "./vulnerability-scan-format.js";

/** How the reason this pass writes starts. */
export const OLD_LOCKFILE_REASON = /^\S+ is an npm lockfile of version 1/;

interface Row {
  ecosystem: string;
  reasons: string[];
  upgradeCommands?: Array<{ dir: string; command: string }>;
  refreshCommands?: Array<{ dir: string; command: string }>;
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  commands?: Array<{ dir: string; run: string }>;
  parentUpgrades?: Array<{ refreshCommands?: Array<{ dir: string; command: string }>; levers: Array<{ commands?: Array<{ dir: string; command: string }> }> }>;
}

/** Whether an npm lockfile is version 1 (npm 6), which npm 7 and later rewrite on their first command. */
export function isNpmLockfileV1(lockfile: string): boolean {
  try {
    const head = fs.readFileSync(lockfile, "utf-8").slice(0, 400);
    const m = /"lockfileVersion"\s*:\s*(\d+)/.exec(head);
    return m !== null && m[1] === "1";
  } catch {
    return false;
  }
}

/** The step words: what to run first, and why. */
function convertStep(rel: string, dir: string): string {
  return `${rel} is an npm lockfile of version 1, which npm 7 and later rewrite on their first command (as version 3) and extend with the peer dependencies it never recorded, so the tree that first command leaves is not the one these rows were read from: in ${dir}, run \`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` first, review what it adds, then call upgrade_planner again`;
}

/**
 * Takes every step in a version 1 npm lockfile's directory off the rows; returns the lockfiles found
 * (relative), for the plan's first sentence.
 */
export function withheldOnOldLockfiles(rows: Row[], root: string): string[] {
  const found = new Map<string, boolean>();
  const old = (dir: string) => {
    const lockfile = npmLockfileOf(path.resolve(root, dir), root);
    if (lockfile === null) return null;
    if (!found.has(lockfile)) found.set(lockfile, isNpmLockfileV1(lockfile));
    return found.get(lockfile) ? lockfile : null;
  };
  const hit = new Set<string>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    const dirs = new Map<string, string>();
    const keep = <T extends { dir: string }>(list: T[] | undefined): T[] | undefined => {
      if (!list) return list;
      return list.filter((c) => {
        const l = old(c.dir);
        if (l !== null) dirs.set(relativeDir(path.dirname(l), root), l);
        return l === null;
      });
    };
    const set = <K extends "upgradeCommands" | "refreshCommands">(key: K) => {
      const kept = keep(r[key]);
      if (kept === undefined) return;
      if (kept.length > 0) r[key] = kept;
      else delete r[key];
    };
    set("upgradeCommands");
    set("refreshCommands");
    if (r.commands) {
      const kept = keep(r.commands)!;
      if (kept.length > 0) r.commands = kept;
      else delete r.commands;
    }
    for (const u of r.parentUpgrades ?? []) {
      const refresh = keep(u.refreshCommands);
      if (refresh !== undefined) {
        if (refresh.length > 0) u.refreshCommands = refresh;
        else delete u.refreshCommands;
      }
      for (const l of u.levers) {
        const cmds = keep(l.commands);
        if (cmds === undefined) continue;
        if (cmds.length > 0) l.commands = cmds;
        else delete l.commands;
      }
    }
    for (const c of overrideCommandsOf(r)) {
      const l = old(c.dir);
      if (l === null) continue;
      dirs.set(relativeDir(path.dirname(l), root), l);
      dropOverrideCommands(r as Row & { commands?: Array<{ dir: string; run: string }> }, c.dir);
    }
    for (const [dir, lockfile] of dirs) {
      const rel = relativeDir(lockfile, root);
      hit.add(rel);
      const text = `${convertStep(rel, dir)}. This row's steps there are withheld, so it is not counted as fixed and is a hand edit, not in run_order`;
      if (!r.reasons.includes(text)) r.reasons.push(text);
      const instruction = `run \`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` to convert ${rel} to the lockfile version this npm writes, then call upgrade_planner again`;
      r.upgradeInstructions = [...(r.upgradeInstructions ?? []).filter((i) => !(i.dir === dir && i.instruction === instruction)), { dir, instruction }];
    }
  }
  return [...hit].sort();
}

/** The plan's first sentence for those lockfiles. */
export function oldLockfilesLead(files: string[]): string {
  const shown = files.slice(0, 4).join(", ") + (files.length > 4 ? ` and ${files.length - 4} more` : "");
  return `NOT RUN AS PLANNED: ${shown} ${files.length === 1 ? "is an npm lockfile" : "are npm lockfiles"} of version 1, which npm 7 and later rewrite on their first command and extend with peer dependencies ${files.length === 1 ? "it" : "they"} never recorded, so no row is counted as fixed there and run_order holds no step there: convert ${files.length === 1 ? "it" : "each"} first (\`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` in ${files.length === 1 ? "its" : "each one's"} directory), then call upgrade_planner again`;
}
