// SPDX-License-Identifier: Apache-2.0
/**
 * A file git left in a merge conflict, taken apart. Text only: nothing here opens a file.
 *
 * The one rule for every file a privacy decision is read from (fourth review of the readers, 2026-12-28, I1 and I2): a
 * whole conflict is two files, each read BY ITSELF by the reader that reads the whole one. One reading through the markers
 * finds a key that both sides write twice in one table, and which of the two it takes depends on which side stands lower.
 * Any other marked text was not read, and its raw text is still looked at.
 */

import * as path from "node:path";
import { runSteps, type Steps } from "./yield-point.js";
import { tomlSyntaxProblem } from "./lockfile-parsers.js";

/** Why, completing "<file> ...", when files in a merge conflict were not all looked at, or not each way they may be merged; null when they were. */
export function notAllRead({ unlooked, uncrossed }: { unlooked: number; uncrossed: number }): string | null {
  if (unlooked > 0) return `belongs to a project with more text in unresolved merge conflicts than this server looks at (${unlooked.toLocaleString("en-US")} ${unlooked === 1 ? "file was" : "files were"} not looked at), so what it takes from where is not known (resolve the conflicts)`;
  if (uncrossed > 0) return `belongs to a project with ${uncrossed.toLocaleString("en-US")} files in unresolved merge conflicts beside more files than this server reads again for each way those may be merged, so what it takes from where is not known (resolve the conflicts)`;
  return null;
}

/** Whether `line` is git's marker of seven `sign`s: alone, or followed by a blank and a label. */
function isMarker(line: string, sign: string): boolean {
  if (!line.startsWith(sign.repeat(7))) return false;
  const next = line[7];
  return next === undefined || next === " " || next === "\t" || next === "\r";
}

/**
 * Whether `text` holds the start or the end of a conflict: enough for a file to be one git left, and no text of its own. (A
 * divider alone may be the underline of a title in a description, in a lockfile too.)
 */
export function holdsConflictEnd(text: string): boolean {
  return /(?:^|\n)(?:<{7}|>{7})(?:[ \t\r\n]|$)/.test(text);
}

/** Whether `line` divides the two parts of a block: seven `=` and nothing else. */
const divides = (line: string): boolean => line === "=======" || line === "=======\r";

/** Whether `text` holds a line git marks a conflict with (a start, a divider or an end), whether or not the blocks are whole. */
export function holdsConflictMarker(text: string): boolean {
  return holdsConflictEnd(text) || /(?:^|\n)={7}\r?(?:\n|$)/.test(text);
}

/**
 * The two files a merge conflict was made of, when every block of it is closed: the text with each block replaced by its
 * first part, and by its last. What stands between `|||||||` and `=======` (the version both sides began from) belongs
 * to neither. Null for text whose markers are not in that order, or stand outside a block: which side a line is on is
 * then not known. One pass over the lines.
 */
export function conflictSides(text: string): [string, string] | null {
  const ours: string[] = [];
  const theirs: string[] = [];
  let part: "both" | "ours" | "base" | "theirs" = "both";
  let blocks = 0;
  for (const line of text.split("\n")) {
    if (isMarker(line, "<")) {
      if (part !== "both") return null;
      part = "ours";
      blocks++;
    } else if (part === "ours" && isMarker(line, "|")) part = "base";
    else if (divides(line)) {
      if (part !== "ours" && part !== "base") return null;
      part = "theirs";
    } else if (isMarker(line, ">")) {
      if (part !== "theirs") return null;
      part = "both";
    } else {
      if (part === "both" || part === "ours") ours.push(line);
      if (part === "both" || part === "theirs") theirs.push(line);
    }
  }
  return part === "both" && blocks > 0 ? [ours.join("\n"), theirs.join("\n")] : null;
}

/** `text` without its marker lines: what a file that is no whole conflict shows, for a look at its raw text. */
export function withoutMarkers(text: string): string {
  return text.split("\n").filter((line) => !isMarker(line, "<") && !isMarker(line, "|") && !divides(line) && !isMarker(line, ">")).join("\n");
}

/** Why a file whose conflict cannot be taken apart into two is not known (completing "<file> ..."). */
export const openConflictReason = (name: string): string => `holds git merge-conflict markers and could not be read as two whole files, so what it takes from where is not known (resolve the conflict in ${name})`;

/**
 * The most one reading reads of files in a whole conflict, in bytes: of one file, and of all of them together (fields, so
 * that a test can lower them). Each side is parsed by itself, so a conflict costs what two files do. Past either a file is
 * as one that is no whole conflict. `lock`: of one lockfile, which are larger and read by a few plain expressions. `raw`: of
 * all the files that are no whole conflict, whose raw text is looked at; past it one is not looked at either, and the
 * reading says so (SidesRead.unlooked). `crossed`: the most that the readings of each way the files
 * may be merged read again, all of them together (crossings): a file in no conflict counts in each, and a small one as 4 KB,
 * for the looks at the disk it costs. Past it the files are read by their sides alone, and the reading says so
 * (SidesRead.uncrossed). It is weighed by bytes and not by how many files are in conflict: 60 of them beside 540 whole
 * members of 28 KB cost 15 s in all, and 500 with no other member 6 s.
 */
export const CONFLICT_READING = { file: 1024 * 1024, lock: 6 * 1024 * 1024, all: 1024 * 1024, raw: 2 * 1024 * 1024, crossed: 8 * 1024 * 1024 };

/** A lockfile's name: one has the bound of its own. */
const LOCKFILE = /(?:\.lock|-lock\.json|-lock\.yaml|npm-shrinkwrap\.json)$/;

/** What a reading is of the conflicted files it meets: which side it reads, and which files those were. */
interface SideReading {
  /** Its number (bothSides): 0 reads the first side of every file, 1 the second, and each pair of numbers after them one side of some files with the other of the rest. */
  pass: number;
  sideFor: (file: string) => 0 | 1;
  met: Map<string, "whole" | "open">;
  /** The two sides of each whole one, taken apart once for all the readings: at most CONFLICT_READING.all of text, and the lockfiles. */
  sides: Map<string, [string, string]>;
  /** Of all the readings together: the bytes taken apart (`spent`), and those of the raw texts looked at. */
  total: { spent: number; raw: number };
  /** The files past the raw text that is looked at. */
  unlooked: Set<string>;
  /** The bytes its files hold (countRead), those read before included. */
  bytes: number;
  /** What was read of a file, or found of a folder, for the readings after it (keptForSides). */
  answers: Map<string, unknown>;
}
let reading: SideReading | null = null;

/** What readings by bothSides gave: `read` once for a project with no conflict, else once for each side. */
export interface SidesRead<T> {
  answers: T[];
  /** The files in a conflict that were met: read by their sides (`whole`), or not known (`open`). */
  conflicts: ReadonlyMap<string, "whole" | "open">;
  /** How many of them were not looked at at all: what those take from where is not known, whatever else names it. */
  unlooked: number;
  /** How many files were read by their sides and not each way they may be merged: what two of them say together is not known. */
  uncrossed: number;
}

/**
 * `read` (synchronous), with every file in a whole conflict as its first side, and again as its second when one was met.
 * What either answer makes private is in force: the caller unites them. A marked file that is no whole conflict is not read
 * in the first (its reader's own answer for a file that could not be read), and shows its raw text in the second.
 * A reading inside a reading is part of it.
 *
 * With two files in a conflict or more, the merge may keep the member list of the one side with the member's name of the
 * other. So for any two of them that can make a name private together there is a reading of each way to merge the two:
 * see crossings. (Until 2026-12-28 the first file met was read from the one side and all others from the other. That file
 * was the package.json of a workspace's root, or a member's, so in a pnpm workspace with pnpm-workspace.yaml in the same
 * merge, its list was never read beside the other side's name of a member, which was looked up.)
 */
export const bothSides = <T>(read: () => T): SidesRead<T> => runSteps(bothSidesSteps(read));

/** bothSides with a pause point between two readings: each of them holds the server no longer than one of a project in no conflict. */
export function* bothSidesSteps<T>(read: () => T): Steps<SidesRead<T>> {
  if (reading) return { answers: [read()], conflicts: new Map(), unlooked: 0, uncrossed: 0 };
  const met: SideReading["met"] = new Map();
  const unlooked = new Set<string>();
  const sides: SideReading["sides"] = new Map();
  const total = { spent: 0, raw: 0 };
  let work = 0;
  const kept: SideReading["answers"] = new Map();
  const at = (pass: number, sideFor: SideReading["sideFor"]): T => {
    reading = { pass, sideFor, met, sides, total, unlooked, bytes: 0, answers: kept };
    try {
      return read();
    } finally {
      if (pass === 0) work = reading.bytes;
      reading = null;
    }
  };
  const answers = [at(0, () => 0)];
  if (met.size > 0) {
    yield;
    answers.push(at(1, () => 1));
  }
  const ways = unlooked.size === 0 ? crossings([...sides.keys()]) : [];
  const uncrossed = ways.length * work > CONFLICT_READING.crossed ? sides.size : 0;
  if (uncrossed === 0) {
    for (const sideFor of ways) {
      yield;
      answers.push(at(answers.length, sideFor));
    }
  }
  return { answers, conflicts: met, unlooked: unlooked.size, uncrossed };
}

/**
 * The ways to take a side of each file beside "all of the one": with them every two files of a different place are read in
 * all four ways. A place is how deep a file's folder is, and its name: what one file says of another is said of one above
 * it or beside it (a workspace's list and a member, a catalog and the package.json that takes from it, an .npmrc and the
 * file its `userconfig` names), and never of the same file of a neighbour. The places are numbered, and each bit of the
 * number gives two readings: 2 places take two, 3 or 4 take four, 5 to 8 take six. Up to eight files each is a place of
 * its own, neighbours too (an .npmrc may name the one of the next folder).
 */
function crossings(files: readonly string[]): Array<(file: string) => 0 | 1> {
  const placeOf = (file: string) => files.length <= 8 ? file : `${String(file.split(/[\\/]/).length).padStart(4, "0")} ${path.basename(file)}`;
  const places = new Map([...new Set(files.map(placeOf))].sort().map((place, i) => [place, i]));
  const out: Array<(file: string) => 0 | 1> = [];
  for (let bit = 1; bit < places.size; bit *= 2) {
    const has = (file: string) => ((places.get(placeOf(file)) ?? 0) & bit) !== 0;
    out.push((file) => (has(file) ? 1 : 0), (file) => (has(file) ? 0 : 1));
  }
  return out;
}

/**
 * `read` (what `file` says), once for all the readings of one bothSides that read the same text of it: a file in no
 * conflict is the same file in each, and without this 540 whole members of 28 KB beside 60 in a conflict were parsed
 * eight times over and held the server for 9 s. The answer is shared, so nobody writes to it.
 */
export function keptForSides<T>(file: string, read: () => T): T {
  if (!reading) return read();
  const { answers, met } = reading;
  // Which text it is: the whole file, a side of it, or no text and its raw one.
  const key = () => `${file}\0${met.get(file) === undefined ? "" : met.get(file) === "whole" ? reading!.sideFor(file) : showsRawText(file)}`;
  if (answers.has(key())) return answers.get(key()) as T;
  const answer = read();
  answers.set(key(), answer);
  return answer;
}

/** Whether the reading that is open has found `file` to be no whole conflict, or one past its bound: it is not taken apart again. */
export const isOpenConflict = (file: string): boolean => reading?.met.get(file) === "open";

/** Count a file read for the reading that is open, whether from the disk or from what was kept of it. */
export function countRead(bytes: number): void {
  if (reading) reading.bytes += Math.max(bytes, 4_096);
}

/** The side of `file` the reading that is open reads, when an earlier pass of it has taken the file apart: it is not opened again. */
export function keptSide(file: string): string | null {
  const sides = reading?.sides.get(file);
  return reading && sides ? sides[reading.sideFor(file)] : null;
}

/** Whether what the reading that is open gives for `file` is one side of it: a side that does not parse makes the whole of it unknown. */
export const isConflictSide = (file: string): boolean => reading?.met.get(file) === "whole";

/** Whether the reading that is open has left `file` out, past the raw text it looks at (CONFLICT_READING.raw): it is not opened again. */
export const isLeftOut = (file: string): boolean => reading?.unlooked.has(file) === true;

/** Whether the reading that is open looks at the raw text of such a file now: once, in its second pass. */
export const showsRawText = (file: string): boolean => !reading || (reading.pass === 1 && !reading.unlooked.has(file));

/**
 * Whether a TOML file is whole: a divider in it then stands in a string (the underline of a title in a readme written
 * into a manifest), and the file is no conflict. In no whole YAML, JSON or .npmrc is a divider a line of its own, so
 * there, and in a TOML file that is not whole, a divider alone is what is left of a conflict somebody resolved by half.
 * Both sides are then still in the file, and where both set one key the reader of a whole file takes one of them: a
 * company's registry on the other side was lost, and the names it serves were looked up, by dependency_health and
 * upgrade_planner with nobody asking (the last look of the review of the readers, D1, 2026-12-29: Cargo's configuration
 * and .yarnrc.yml, where 6.7.2 and the candidate before the fifth review's fixes withheld them).
 */
export const isWholeToml = (file: string, text: string): boolean => /(?:\.toml|[\\/]Pipfile|[\\/]\.cargo[\\/]config)$/i.test(file) && tomlSyntaxProblem(text) === null;

/** The text of `file` to the reading that is open: null when none is, or the text holds no line of a conflict (a divider alone in a whole TOML file is the underline of a title, and none); `unread` when it is not known to it. */
export function sideOf(file: string, text: string): { text: string } | { unread: true } | null {
  if (!reading || !(holdsConflictEnd(text) || (holdsConflictMarker(text) && !isWholeToml(file, text)))) return null;
  const known = reading.met.get(file);
  // The second reading takes what the first found, so that the two agree on the files past a bound.
  const lock = LOCKFILE.test(file);
  const fits = known !== undefined ? known === "whole" : lock ? text.length <= CONFLICT_READING.lock : text.length <= CONFLICT_READING.file && reading.total.spent + text.length <= CONFLICT_READING.all;
  const sides = fits ? (reading.sides.get(file) ?? conflictSides(text)) : null;
  reading.met.set(file, sides ? "whole" : "open");
  if (!sides && known === undefined) {
    if (reading.total.raw + text.length > CONFLICT_READING.raw && !lock) reading.unlooked.add(file);
    else reading.total.raw += text.length;
  }
  if (sides) {
    if (known === undefined && !lock) reading.total.spent += text.length;
    reading.sides.set(file, sides);
    return { text: sides[reading.sideFor(file)] };
  }
  return showsRawText(file) ? { text: withoutMarkers(text) } : { unread: true };
}
