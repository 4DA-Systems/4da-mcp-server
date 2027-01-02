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
 * What distinguishes the two (fix round a1201, R3B, fix/r3b/measure/v1-convert.mjs, npm 10.9.9): etherpad's
 * src/package-lock.json holds etherpad-cli-client 2.0.1, which declares the peer ep_etherpad-lite ">=1.8.6", a
 * name the lockfile has no entry for; webpack-dev-server 3.11.2's 1,266 locked releases declare no peer the
 * lockfile lacks, and npm rewrote it as version 3 with no package added or removed (the published 6.6.0 ran
 * 60 steps there and cleared 153 rows, none counted wrongly). So each locked release's own peers are read
 * (one small manifest per release, judgeOldLockfiles): only a lockfile where one is missing, or where they
 * could not all be read in the call's time, is refused.
 *
 * Every step of a row in a refused lockfile's directory (commands, refreshes, parent levers, overrides) is
 * taken off the row; the row gets the hand step instead (convert the lockfile, then plan again) and is
 * not counted as fixed. run_order holds nothing for that lockfile, so nothing runs on a tree the first
 * command would change. Steps in other lockfiles stay.
 */

import * as path from "node:path";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { npmLockfileOf } from "./upgrade-planner-members.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { projectReadFileSync } from "../project-fs.js";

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
    const head = projectReadFileSync(lockfile, "utf-8").slice(0, 400);
    const m = /"lockfileVersion"\s*:\s*(\d+)/.exec(head);
    return m !== null && m[1] === "1";
  } catch {
    return false;
  }
}

/** What the locked releases' own peers say about a version 1 lockfile. */
export interface OldLockfileVerdict {
  /** "name@version declares the peer p \"range\"", for each peer no entry of the lockfile provides. */
  missing: string[];
  /** Locked releases whose peers were read, of all. */
  read: number;
  total: number;
}

export type LockedPeersReader = (name: string, version: string) => Promise<{ peers: Record<string, string>; optional: string[] } | null>;

/** Whether npm 7 and later's first command can leave the tree these rows were read from: no peer missing, every release read. */
export function oldLockfileStands(v: OldLockfileVerdict | undefined): boolean {
  return v !== undefined && v.missing.length === 0 && v.read === v.total;
}

/** The version 1 npm lockfiles (absolute paths) the npm rows' steps run on. */
export function oldLockfilesOf(rows: Row[], root: string): string[] {
  const out = new Set<string>();
  const dirs = new Set<string>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    for (const list of [r.upgradeCommands, r.refreshCommands, r.commands, ...(r.parentUpgrades ?? []).flatMap((u) => [u.refreshCommands, ...u.levers.map((l) => l.commands)])]) for (const c of list ?? []) dirs.add(c.dir);
    for (const c of overrideCommandsOf(r)) dirs.add(c.dir);
  }
  for (const d of dirs) {
    const l = npmLockfileOf(path.resolve(root, d), root);
    if (l !== null && isNpmLockfileV1(l)) out.add(l);
  }
  return [...out].sort();
}

/**
 * Reads every locked release's own peer ranges (bounded by `deadline`) and names each peer the lockfile
 * has no entry for: npm 7 and later install it on their first command. A git, file or link entry is not
 * read (it is no registry release).
 */
export async function judgeOldLockfiles(files: string[], peersOf: LockedPeersReader | null, deadline: number): Promise<Map<string, OldLockfileVerdict>> {
  const out = new Map<string, OldLockfileVerdict>();
  for (const file of files) {
    let lock: { dependencies?: Record<string, V1Entry> } | null = null;
    try {
      lock = JSON.parse(projectReadFileSync(file, "utf-8")) as { dependencies?: Record<string, V1Entry> };
    } catch {
      lock = null;
    }
    const names = new Set<string>();
    const releases = new Set<string>();
    const walk = (deps: Record<string, V1Entry> | undefined) => {
      for (const [name, e] of Object.entries(deps ?? {})) {
        names.add(name);
        if (typeof e?.version === "string" && /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/.test(e.version) && e.bundled !== true) releases.add(`${name}@${e.version}`);
        walk(e?.dependencies);
      }
    };
    walk(lock?.dependencies);
    const verdict: OldLockfileVerdict = { missing: [], read: 0, total: releases.size };
    out.set(file, verdict);
    if (lock === null || peersOf === null) {
      verdict.total = Math.max(verdict.total, 1);
      continue;
    }
    const queue = [...releases].sort();
    const worker = async () => {
      for (let k = queue.shift(); k !== undefined && Date.now() < deadline; k = queue.shift()) {
        const at = k.lastIndexOf("@");
        const peers = await peersOf(k.slice(0, at), k.slice(at + 1));
        if (peers === null) continue;
        verdict.read++;
        for (const [p, range] of Object.entries(peers.peers)) if (!peers.optional.includes(p) && !names.has(p)) verdict.missing.push(`${k} declares the peer ${p} "${range}"`);
      }
    };
    await Promise.all(Array.from({ length: 16 }, worker));
    verdict.missing.sort();
  }
  return out;
}

interface V1Entry {
  version?: string;
  bundled?: boolean;
  dependencies?: Record<string, V1Entry>;
}

/** Why a version 1 lockfile is refused, in words. */
export function refusedWhy(v: OldLockfileVerdict | undefined): string {
  if (v && v.missing.length > 0) {
    const shown = v.missing.slice(0, 3).join("; ") + (v.missing.length > 3 ? ` and ${v.missing.length - 3} more` : "");
    return `it has no entry for a peer a locked release declares (${shown}), which npm 7 and later install on their first command`;
  }
  if (v && v.total > 0 && v.read < v.total) return `the peers of ${v.total - v.read} of its ${v.total} locked releases could not be read from the registry in this call (call upgrade_planner again to finish reading them), so whether npm 7 and later's first command adds one is not known`;
  return "whether npm 7 and later's first command adds a peer it never recorded could not be read (the registry was not asked)";
}

/** The step words: what to run first, and why. */
function convertStep(rel: string, dir: string, v?: OldLockfileVerdict): string {
  return `${rel} is an npm lockfile of version 1, which npm 7 and later rewrite on their first command (as version 3), and ${refusedWhy(v)}, so the tree that first command leaves is not the one these rows were read from: in ${dir}, run \`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` first, review what it adds, then call upgrade_planner again`;
}

/**
 * Takes every step in a version 1 npm lockfile's directory off the rows; returns the lockfiles found
 * (relative), for the plan's first sentence.
 */
export function withheldOnOldLockfiles(rows: Row[], root: string, verdicts: Map<string, OldLockfileVerdict> = new Map()): string[] {
  const found = new Map<string, boolean>();
  const stands = new Set<string>();
  const old = (dir: string) => {
    const lockfile = npmLockfileOf(path.resolve(root, dir), root);
    if (lockfile === null) return null;
    if (!found.has(lockfile)) found.set(lockfile, isNpmLockfileV1(lockfile));
    if (!found.get(lockfile)) return null;
    if (oldLockfileStands(verdicts.get(lockfile))) {
      stands.add(lockfile);
      return null;
    }
    return lockfile;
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
      const text = `${convertStep(rel, dir, verdicts.get(lockfile))}. This row's steps there are withheld, so it is not counted as fixed and is a hand edit, not in run_order`;
      if (!r.reasons.includes(text)) r.reasons.push(text);
      const instruction = `run \`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` to convert ${rel} to the lockfile version this npm writes, then call upgrade_planner again`;
      r.upgradeInstructions = [...(r.upgradeInstructions ?? []).filter((i) => !(i.dir === dir && i.instruction === instruction)), { dir, instruction }];
    }
    // A version 1 lockfile whose first command adds nothing: the steps stand, and the row says why.
    for (const lockfile of stands) {
      const dirs = new Set([...(r.commands ?? []).map((c) => c.dir), ...(r.upgradeCommands ?? []).map((c) => c.dir), ...(r.refreshCommands ?? []).map((c) => c.dir)]);
      if (![...dirs].some((d) => npmLockfileOf(path.resolve(root, d), root) === lockfile)) continue;
      const v = verdicts.get(lockfile)!;
      const text = `${relativeDir(lockfile, root)} is an npm lockfile of version 1, which npm 7 and later rewrite as version 3 on their first command; none of its ${v.total} locked releases declares a peer it has no entry for (read from each release's own manifest on registry.npmjs.org: one request per locked release on the first call, here ${v.total}; later calls read the cache), so that first command adds no package and these steps stand (measured on webpack-dev-server 3.11.2: npm 10.9.9 rewrote its 1,266 releases with none added or removed); the first command also rewrites the whole file, so review that diff`;
      if (!r.reasons.includes(text)) r.reasons.push(text);
    }
  }
  return [...hit].sort();
}

/** The plan's first sentence for those lockfiles. */
export function oldLockfilesLead(files: string[], why?: string): string {
  const shown = files.slice(0, 4).join(", ") + (files.length > 4 ? ` and ${files.length - 4} more` : "");
  return `NOT RUN AS PLANNED: ${shown} ${files.length === 1 ? "is an npm lockfile" : "are npm lockfiles"} of version 1, which npm 7 and later rewrite on their first command${why ? `, and ${why}` : ` and extend with peer dependencies ${files.length === 1 ? "it" : "they"} never recorded`}, so no row is counted as fixed there and run_order holds no step there: convert ${files.length === 1 ? "it" : "each"} first (\`npm install --package-lock-only --ignore-scripts && npm dedupe --package-lock-only --ignore-scripts\` in ${files.length === 1 ? "its" : "each one's"} directory), then call upgrade_planner again`;
}
