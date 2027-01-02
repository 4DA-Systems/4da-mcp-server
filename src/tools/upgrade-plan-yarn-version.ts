// SPDX-License-Identifier: Apache-2.0
/**
 * `yarn up -R x`, the planner's refresh of every copy of x inside the ranges that hold it, exists
 * from Yarn 3.0.0 (yarnpkg/berry CHANGELOG, 3.0.0: "`yarn up` now supports a new `-R,--recursive`
 * flag"). A Yarn Berry lockfile (`__metadata:`) is also what Yarn 2 writes. react-redux v8.0.5 runs
 * Yarn 2.4.2 through `yarnPath` (audit 2026-12-11, Track C finding 2): 80 of its plan's 82 steps were
 * `yarn up -R x`, and every one stopped with `Unsupported option name ("-R")`, exit 1.
 *
 * The Yarn a project runs is read where the project says it, in the order Yarn itself follows:
 * `yarnPath` in the `.yarnrc.yml` beside the lockfile (the release file's name, `yarn-3.2.4.cjs`,
 * else the version its bundle carries for `@yarnpkg/cli`), then `packageManager` in package.json.
 *
 * - Below 3.0.0: the command is taken off the row with the reason and a hand step, the row is not
 *   counted as fixed, and the summary says so first.
 * - Not said by the project, and the lockfile is of format 4 or lower, which Yarn 2 writes (react-redux's
 *   is 4): the step stays, and the row and run_order_note say to check `yarn --version` first. Which
 *   Yarn 3 releases write format 4 too is not established here, so nothing is withheld on the format.
 * - A higher format was written by a later Yarn than 2.4: nothing is said.
 */

import * as path from "node:path";
import { projectExists, projectReadFileSync, projectReadHead, projectStatSync } from "../project-fs.js";

/** What a project says of its Yarn: the version (null when it names none) and its lockfile's format. */
export interface ProjectYarn {
  version: string | null;
  /** Where the version was read, in words. */
  from?: string;
  /** `__metadata.version` of yarn.lock; null when it is not a Berry lockfile's. */
  lockfileFormat: number | null;
}

/** How the reason starts on a row whose `yarn up -R` was withheld. */
export const OLD_YARN_REASON = /^No command is named in \S+: the refresh is `yarn up -R /;
/** How the reason starts on a row whose `yarn up -R` stays while the project's Yarn is not known. */
const UNKNOWN_YARN_START = "`yarn up -R` exists from Yarn 3.0.0, and which Yarn this project runs is not known";

export function hasOldYarn(row: { reasons: string[] }): boolean {
  return row.reasons.some((r) => OLD_YARN_REASON.test(r));
}

const VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?$/;
const RECURSIVE = /(?:^|&& )yarn up -R (\S+)/;
/** The newest lockfile format Yarn 2 writes (react-redux v8.0.5, Yarn 2.4.2: `version: 4`). */
const YARN2_LOCKFILE_FORMAT = 4;
const MAX_BUNDLE_BYTES = 32 * 1024 * 1024;

function read(file: string, max = 4 * 1024 * 1024): string | null {
  try {
    if (!projectExists(file) || projectStatSync(file).size > max) return null;
    return projectReadFileSync(file, "utf8");
  } catch {
    return null;
  }
}

/** The directory of the nearest Yarn Berry lockfile at or above `dir`, inside `root`. */
function berryDir(dir: string, root: string): { at: string; format: number | null } | null {
  const top = path.resolve(root);
  let at = path.resolve(dir);
  for (let i = 0; i < 32; i++) {
    const lock = path.join(at, "yarn.lock");
    if (projectExists(lock)) {
      let head = "";
      try {
        head = projectReadHead(lock, 2048).toString("utf8");
      } catch {
        return null;
      }
      // A line of the table begins with a blank and is read to its end one way (`[ \t]+.*` gave each blank to either
      // part: thirty lines of four blanks and no `version:` were tried 4^30 ways).
      const m = /^__metadata:\s*\r?\n(?:[ \t].*\r?\n)*?[ \t]+version:\s*["']?(\d+)/m.exec(head);
      if (!/^__metadata:/m.test(head)) return null;
      return { at, format: m ? Number(m[1]) : null };
    }
    const rel = path.relative(top, at);
    if (rel === "" || rel.startsWith("..") || path.isAbsolute(rel)) return null;
    at = path.dirname(at);
  }
  return null;
}

/**
 * The value of `yarnPath:` in a .yarnrc.yml's text, its quotes and a comment after it taken off; null when it has none.
 *
 * Read in steps, each of which reads a character once. It was one regular expression
 * (`^yarnPath:\s*["']?([^"'#\r\n]+?)["']?\s*(?:#.*)?$`) that tried what may follow the value from every blank in it:
 * `yarnPath: a`, 40,000 blanks and `b` held the server for 12 s (the sweep of long lines, 2026-12-28; in 6.7.2 too).
 * The same answers, but for an empty value: of `yarnPath: # none` the old expression made a path of one blank, and
 * what the project says further up or in packageManager was then not read. An empty value names no path.
 */
export function yarnPathOf(rc: string): string | null {
  const value = /[^"'#\r\n][^"'#\r\n\u2028\u2029]*/y;
  const after = /["']?\s*(?:#|$)/my;
  for (const head of rc.matchAll(/^yarnPath:\s*["']?/gm)) {
    value.lastIndex = head.index + head[0].length;
    const run = value.exec(rc)?.[0];
    if (run === undefined || run.trim() === "") continue;
    after.lastIndex = value.lastIndex;
    if (!after.test(rc)) continue;
    // Blanks before a closing quote are the value's own; those before a comment or the line's end are not.
    return /["']/.test(rc.charAt(value.lastIndex)) ? run : run.trimEnd();
  }
  return null;
}

/** The Yarn the Berry project at or above `dir` runs, as far as its own files say; null when there is no Berry lockfile. */
export function projectYarn(dir: string, root: string): ProjectYarn | null {
  const found = berryDir(dir, root);
  if (!found) return null;
  const lockfileFormat = found.format;
  const top = path.resolve(root);
  // Yarn reads the .yarnrc.yml of the directory and of every one above it (react-redux's website/ has its own
  // yarn.lock and runs the root's yarnPath); corepack reads the nearest packageManager the same way. Inside the project only.
  const above: string[] = [];
  for (let at = found.at, i = 0; i < 32; i++, at = path.dirname(at)) {
    const rel = path.relative(top, at);
    if (rel.startsWith("..") || path.isAbsolute(rel)) break;
    above.push(at);
    if (rel === "") break;
  }
  const relative = (file: string) => path.relative(top, file).replace(/\\/g, "/");
  for (const at of above) {
    const rc = read(path.join(at, ".yarnrc.yml"));
    const yarnPath = rc === null ? null : yarnPathOf(rc);
    if (yarnPath === null) continue;
    const file = path.resolve(at, yarnPath);
    const rel = path.relative(top, file);
    // yarnPath is what runs, whatever packageManager says; one that leaves the project is not read.
    if (rel.startsWith("..") || path.isAbsolute(rel)) return { version: null, lockfileFormat };
    const shown = /^[\w./@+-]{1,200}$/.test(yarnPath) ? yarnPath : "(a path with characters not shown)";
    const from = `yarnPath ${shown} in ${relative(path.join(at, ".yarnrc.yml"))}`;
    const named = /(?:^|[\\/])yarn-(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)\.c?js$/.exec(yarnPath)?.[1];
    if (named) return { version: named, from, lockfileFormat };
    const carried = /\{"name":"@yarnpkg\/cli","version":"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)"/.exec(read(file, MAX_BUNDLE_BYTES) ?? "")?.[1];
    return carried ? { version: carried, from, lockfileFormat } : { version: null, lockfileFormat };
  }
  for (const at of above) {
    let manager: unknown;
    try {
      manager = (JSON.parse(read(path.join(at, "package.json")) ?? "{}") as { packageManager?: unknown }).packageManager;
    } catch {
      manager = undefined;
    }
    if (typeof manager !== "string") continue;
    const declared = /^yarn@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?)(?:\+.*)?$/.exec(manager)?.[1];
    return declared && VERSION.test(declared) ? { version: declared, from: `packageManager in ${relative(path.join(at, "package.json"))}`, lockfileFormat } : { version: null, lockfileFormat };
  }
  return { version: null, lockfileFormat };
}

const beforeThree = (version: string) => Number(version.split(".")[0]) < 3;
/** Named by no file, with a lockfile Yarn 2 writes too. */
const notKnown = (y: ProjectYarn | null): y is ProjectYarn => y !== null && y.version === null && y.lockfileFormat !== null && y.lockfileFormat <= YARN2_LOCKFILE_FORMAT;

type Field = { dir: string; command: string };

/** The row fields this pass reads and rewrites (upgrade_planner's row, structurally). */
export interface YarnVersionRow {
  ecosystem: string;
  reasons: string[];
  upgradeCommands?: Field[];
  refreshCommands?: Field[];
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  parentUpgrades?: Array<{ refreshCommands?: Field[]; levers: Array<{ commands?: Field[] }> }>;
}

/** What the pass withheld: the project directories (relative), each with its Yarn and where it was read, and the rows touched. */
export interface OldYarnFound {
  rows: number;
  projects: Array<{ dir: string; version: string; from: string }>;
}

/**
 * Takes every `yarn up -R` off the rows of a project whose own Yarn is older than 3.0.0, with the
 * reason and the hand step; says on the rows of a project that names no Yarn what the step needs.
 */
export function withheldOnOldYarn(rows: YarnVersionRow[], root: string): OldYarnFound {
  const seen = new Map<string, ProjectYarn | null>();
  const yarnOf = (dir: string) => {
    if (!seen.has(dir)) seen.set(dir, projectYarn(path.resolve(root, dir), root));
    return seen.get(dir)!;
  };
  const projects = new Map<string, { dir: string; version: string; from: string }>();
  let touched = 0;
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    const dropped: Array<{ dir: string; command: string; name: string; yarn: ProjectYarn }> = [];
    let unknown: number | null = null;
    const keep = <T extends Field>(list: T[] | undefined): T[] | undefined => {
      if (!list) return list;
      return list.filter((c) => {
        const m = RECURSIVE.exec(c.command);
        if (!m) return true;
        const yarn = yarnOf(c.dir);
        if (notKnown(yarn)) unknown = yarn.lockfileFormat;
        if (!yarn || yarn.version === null || !beforeThree(yarn.version)) return true;
        dropped.push({ dir: c.dir, command: c.command, name: m[1], yarn });
        return false;
      });
    };
    const set = (holder: { [k: string]: unknown }, key: string) => {
      const kept = keep(holder[key] as Field[] | undefined);
      if (kept === undefined) return;
      if (kept.length > 0) holder[key] = kept;
      else delete holder[key];
    };
    set(r as unknown as { [k: string]: unknown }, "upgradeCommands");
    set(r as unknown as { [k: string]: unknown }, "refreshCommands");
    for (const u of r.parentUpgrades ?? []) {
      set(u as unknown as { [k: string]: unknown }, "refreshCommands");
      for (const l of u.levers) set(l as unknown as { [k: string]: unknown }, "commands");
    }
    if (dropped.length > 0) touched++;
    for (const d of dropped) {
      const from = d.yarn.from ?? "its own files";
      projects.set(`${d.dir}\0${d.yarn.version}`, { dir: d.dir, version: d.yarn.version!, from });
      const text = `No command is named in ${d.dir}: the refresh is \`${d.command}\`, and \`-R\` exists from Yarn 3.0.0, while this project runs Yarn ${d.yarn.version} (${from}), which stops with \`Unsupported option name ("-R")\`. This row's step there is withheld, so it is not counted as fixed and is a hand edit, not in run_order`;
      if (!r.reasons.includes(text)) r.reasons.push(text);
      const instruction = `move the project to Yarn 3.0.0 or later (\`yarn set version\`), then call upgrade_planner again; this tool names no Yarn ${d.yarn.version} command that refreshes ${d.name} inside the ranges that hold it`;
      r.upgradeInstructions = [...(r.upgradeInstructions ?? []).filter((i) => !(i.dir === d.dir && i.instruction === instruction)), { dir: d.dir, instruction }];
    }
    if (unknown !== null && !r.reasons.some((x) => x.startsWith(UNKNOWN_YARN_START))) {
      r.reasons.push(
        `${UNKNOWN_YARN_START}: it names none (no yarnPath in .yarnrc.yml, no packageManager in package.json) and its yarn.lock is of format ${String(unknown)}, which Yarn 2 writes too. Check \`yarn --version\` before running this step: Yarn 2 stops with \`Unsupported option name ("-R")\``,
      );
    }
  }
  return { rows: touched, projects: [...projects.values()].sort((a, b) => a.dir.localeCompare(b.dir)) };
}

/** The plan's first sentence for the rows whose `yarn up -R` was withheld, or null. */
export function oldYarnLead(found: OldYarnFound): string | null {
  if (found.rows === 0) return null;
  const one = found.rows === 1;
  const where = found.projects.slice(0, 3).map((p) => `${p.dir} runs Yarn ${p.version} (${p.from})`);
  return `NOT RUN AS PLANNED: ${found.rows} row${one ? "'s" : "s'"} \`yarn up -R\` step${one ? " is" : "s are"} withheld: ${where.join(", ")}${found.projects.length > 3 ? ` (and ${found.projects.length - 3} more such projects)` : ""}, and \`-R\` exists from Yarn 3.0.0 (an older Yarn stops with \`Unsupported option name ("-R")\`), so ${one ? "that row is" : "those rows are"} not counted as fixed and run_order holds no such step: move the project to Yarn 3.0.0 or later, then call upgrade_planner again`;
}

/** run_order_note's sentence for the `yarn up -R` steps of a project that names no Yarn and whose lockfile Yarn 2 writes too, or null. */
export function unknownYarnNote(runOrder: Array<{ dir: string; run: string }>, root: string): string | null {
  const dirs = new Set<string>();
  let steps = 0;
  for (const s of runOrder) {
    if (!RECURSIVE.test(s.run) || !notKnown(projectYarn(path.resolve(root, s.dir), root))) continue;
    steps++;
    dirs.add(s.dir);
  }
  if (steps === 0) return null;
  const shown = [...dirs].sort().slice(0, 4).join(", ");
  return `${steps} step${steps === 1 ? " is" : "s are"} \`yarn up -R\`, which exists from Yarn 3.0.0, in a project that names no Yarn and whose yarn.lock is of a format Yarn 2 writes too (${shown}${dirs.size > 4 ? ` and ${dirs.size - 4} more` : ""}): check \`yarn --version\` first, since Yarn 2 stops at each of them with \`Unsupported option name ("-R")\`.`;
}
