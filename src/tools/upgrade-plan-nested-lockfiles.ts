// SPDX-License-Identifier: Apache-2.0
/**
 * An npm lockfile that sits inside a workspace member of an npm workspace above it: npm run in that
 * directory finds the workspace root and acts on the root's lockfile, never on the member's own one.
 *
 * lit 3.0.0 (blind set, fix round a1201, R3B): packages/labs/cli-localize holds its own package-lock.json
 * and is a member of the root workspace (`packages/labs/*`). The plan ran `npm update braces`,
 * `npm update micromatch`, `npm update picomatch` and `npm update @lit/localize-tools` there and counted
 * 33 advisory rows of that lockfile fixed; every one stayed, since each command acted on the root lockfile.
 *
 * Measured (fix/r3b/measure, npm 10.9.9 and 11.21.3, `--package-lock-only`, on lit and on a small
 * workspace fixture; src/__tests__/fixtures/a1201-js-command-effects.json, fixture "wsm" and "lit"): in such
 * a directory `npm update x`, `npm install x@v` and their `-w <member>` forms at the root move the copy the
 * ROOT lockfile holds for that member and leave the member's own lockfile as it was; `npm update x
 * --workspaces=false` moves the member's own lockfile and leaves the root's. So every npm command of a row
 * in such a lockfile carries `--workspaces=false`, and its `changes` name that lockfile.
 */

import * as path from "node:path";
import { overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { npmLockfileOf } from "./upgrade-planner-members.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { projectReadFileSync } from "../project-fs.js";
import { withoutEnd } from "../text-runs.js";

/** The flag that keeps npm on the lockfile of the directory it runs in. */
export const OWN_LOCKFILE_FLAG = "--workspaces=false";

interface Cmd {
  dir: string;
  command: string;
}

interface Row {
  ecosystem: string;
  reasons: string[];
  upgradeCommands?: Cmd[];
  refreshCommands?: Cmd[];
  parentUpgrades?: Array<{ refreshCommands?: Cmd[]; levers: Array<{ commands?: Cmd[] }> }>;
}

function readJson(file: string): Record<string, unknown> | null {
  try {
    return JSON.parse(projectReadFileSync(file, "utf8")) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** A workspace glob of the root's package.json: a literal path, or one with `*` segments. */
export function globMatches(glob: string, rel: string): boolean {
  const g = withoutEnd(glob.replace(/^\.\//, ""), "/");
  // The places of `rel` reached so far, moved on by one character or one wildcard of the glob at a time: as an
  // expression (`.*` for each `**`), a glob of thirty `**/` was tried in every way they can share the path out.
  let at = new Set([0]);
  for (const [i, segment] of g.split("/").entries()) {
    for (const c of [...(i > 0 ? ["/"] : []), ...(segment === "**" ? ["**"] : segment.split(""))]) {
      const next = new Set<number>();
      for (const p of at) {
        if (c !== "*" && c !== "**") {
          if (rel[p] === c) next.add(p + 1);
          continue;
        }
        for (let q = p; !next.has(q); q++) {
          next.add(q);
          if (q >= rel.length || (c === "*" ? rel[q] === "/" : /[\n\r\u2028\u2029]/.test(rel[q]))) break;
        }
      }
      if (next.size === 0) return false;
      at = next;
    }
  }
  return at.has(rel.length);
}

/**
 * When the npm lockfile holding `dir` sits inside a workspace member of an npm workspace whose root is
 * an ancestor (within `root`): that root's directory. The root's lockfile names its members as
 * `packages` keys without a node_modules segment; its package.json `workspaces` globs say it too.
 */
export function workspaceRootAbove(dir: string, root: string): { lockfile: string; workspaceRoot: string } | null {
  const lockfile = npmLockfileOf(dir, root);
  if (lockfile === null) return null;
  const own = path.dirname(lockfile);
  for (let a = path.dirname(own); ; a = path.dirname(a)) {
    const rel = path.relative(a, own).split(path.sep).join("/");
    const lock = readJson(path.join(a, "package-lock.json"));
    const pkgs = lock?.packages as Record<string, unknown> | undefined;
    if (pkgs && Object.prototype.hasOwnProperty.call(pkgs, rel)) return { lockfile, workspaceRoot: a };
    const ws = readJson(path.join(a, "package.json"))?.workspaces;
    const globs = Array.isArray(ws) ? ws : Array.isArray((ws as { packages?: unknown } | undefined)?.packages) ? (ws as { packages: unknown[] }).packages : [];
    if (globs.some((g) => typeof g === "string" && globMatches(g, rel))) return { lockfile, workspaceRoot: a };
    const up = path.relative(root, a);
    if (up === "" || up.startsWith("..") || path.dirname(a) === a) return null;
  }
}

/** Adds the flag to every npm command of a compound (`npm pkg set` writes package.json only and keeps its form). */
export function withOwnLockfileFlag(command: string): string {
  return command
    .split(" && ")
    .map((part) => (/^npm (?!pkg )/.test(part) && !part.includes(OWN_LOCKFILE_FLAG) ? `${part} ${OWN_LOCKFILE_FLAG}` : part))
    .join(" && ");
}

/**
 * Points every npm command of a row that runs on a lockfile nested inside a workspace member at that
 * lockfile (`--workspaces=false`), and says so on the row. Returns the lockfiles found (relative).
 */
export function aimAtNestedMemberLockfiles(rows: Row[], root: string): string[] {
  const seen = new Map<string, { lockfile: string; workspaceRoot: string } | null>();
  const nested = (dir: string) => {
    if (!seen.has(dir)) seen.set(dir, workspaceRootAbove(path.resolve(root, dir), root));
    return seen.get(dir)!;
  };
  const found = new Set<string>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    const hits = new Map<string, { lockfile: string; workspaceRoot: string }>();
    const aim = (list: Cmd[] | undefined) => {
      for (const c of list ?? []) {
        if (!/(?:^| && )npm (?!pkg )/.test(c.command)) continue;
        const n = nested(c.dir);
        if (n === null) continue;
        c.command = withOwnLockfileFlag(c.command);
        hits.set(c.dir, n);
      }
    };
    aim(r.upgradeCommands);
    aim(r.refreshCommands);
    aim(overrideCommandsOf(r));
    for (const u of r.parentUpgrades ?? []) {
      aim(u.refreshCommands);
      for (const l of u.levers) aim(l.commands);
    }
    for (const [dir, n] of hits) {
      const lock = relativeDir(n.lockfile, root);
      const wsRoot = relativeDir(n.workspaceRoot, root);
      found.add(lock);
      const text = `${lock} sits inside a member of the npm workspace at ${wsRoot}: npm run in ${dir} acts on the workspace's lockfile, not on ${lock}, unless it is given ${OWN_LOCKFILE_FLAG}, so this row's npm commands there carry ${OWN_LOCKFILE_FLAG} (measured on npm 10.9.9 and 11.21.3: \`npm update x\` there moved the workspace's copy and left ${lock} as it was; with ${OWN_LOCKFILE_FLAG} it moved ${lock})`;
      if (!r.reasons.includes(text)) r.reasons.push(text);
    }
  }
  return [...found].sort();
}
