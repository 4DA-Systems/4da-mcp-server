// SPDX-License-Identifier: Apache-2.0
/**
 * A file git left in a merge conflict, taken apart. Text only: nothing here opens a file.
 *
 * The one rule for every file a privacy decision is read from (fourth review of the readers, 2026-12-28, I1 and I2): a
 * whole conflict is two files, each read BY ITSELF by the reader that reads the whole one. One reading through the markers
 * finds a key that both sides write twice in one table, and which of the two it takes depends on which side stands lower.
 * Any other marked text was not read, and its raw text is still looked at.
 */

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
 * reading says so (SidesRead.unlooked). `crossed`: the most files read each way they may be merged (bothSides): 500
 * members in conflict took 4.5 s so, and 2.3 s by their sides alone, which is what more files than these are read by.
 */
export const CONFLICT_READING = { file: 1024 * 1024, lock: 6 * 1024 * 1024, all: 1024 * 1024, raw: 2 * 1024 * 1024, crossed: 64 };

/** A lockfile's name: one has the bound of its own. */
const LOCKFILE = /(?:\.lock|-lock\.json|-lock\.yaml|npm-shrinkwrap\.json)$/;

/** What a reading is of the conflicted files it meets: which side it reads, and which files those were. */
interface SideReading {
  /** The side of the first file met (`pivot`), and of every other. */
  first: 0 | 1;
  side: 0 | 1;
  pivot: string | null;
  met: Map<string, "whole" | "open">;
  /** The two sides of each whole one, taken apart once for all the readings: at most CONFLICT_READING.all of text, and the lockfiles. */
  sides: Map<string, [string, string]>;
  spent: number;
  /** The bytes of the raw texts looked at, and the files past them. */
  raw: number;
  unlooked: Set<string>;
}
let reading: SideReading | null = null;

/** What readings by bothSides gave: `read` once for a project with no conflict, else once for each side. */
export interface SidesRead<T> {
  answers: T[];
  /** The files in a conflict that were met: read by their sides (`whole`), or not known (`open`). */
  conflicts: ReadonlyMap<string, "whole" | "open">;
  /** How many of them were not looked at at all: what those take from where is not known, whatever else names it. */
  unlooked: number;
}

/**
 * `read` (synchronous), with every file in a whole conflict as its first side, and again as its second when one was met.
 * What either answer makes private is in force: the caller unites them. A marked file that is no whole conflict is not read
 * in the first (its reader's own answer for a file that could not be read), and shows its raw text in the second.
 * A reading inside a reading is part of it.
 *
 * With two files in a conflict or more, two readings more take the first one met (a workspace's root) from the one side and
 * the others from the other: the merge may keep the member list of the one with the member's name of the other. (Not for
 * the settings files, `cross` false: each says what it says by itself.)
 */
export function bothSides<T>(read: () => T, cross = true): SidesRead<T> {
  if (reading) return { answers: [read()], conflicts: new Map(), unlooked: 0 };
  const met: SideReading["met"] = new Map();
  const unlooked = new Set<string>();
  const sides: SideReading["sides"] = new Map();
  const at = (first: 0 | 1, side: 0 | 1 = first): T => {
    reading = { first, side, pivot: [...met.keys()][0] ?? null, met, sides, spent: 0, raw: 0, unlooked };
    try {
      return read();
    } finally {
      reading = null;
    }
  };
  const first = at(0);
  const answers = met.size > 0 ? [first, at(1)] : [first];
  if (cross && sides.size > 1 && sides.size <= CONFLICT_READING.crossed && unlooked.size === 0) answers.push(at(0, 1), at(1, 0));
  return { answers, conflicts: met, unlooked: unlooked.size };
}

/** Whether the reading that is open has found `file` to be no whole conflict, or one past its bound: it is not taken apart again. */
export const isOpenConflict = (file: string): boolean => reading?.met.get(file) === "open";

/** The side of `file` the reading that is open reads, when an earlier pass of it has taken the file apart: it is not opened again. */
export function keptSide(file: string): string | null {
  const sides = reading?.sides.get(file);
  return reading && sides ? sides[file === reading.pivot ? reading.first : reading.side] : null;
}

/** Whether what the reading that is open gives for `file` is one side of it: a side that does not parse makes the whole of it unknown. */
export const isConflictSide = (file: string): boolean => reading?.met.get(file) === "whole";

/** Whether the reading that is open has left `file` out, past the raw text it looks at (CONFLICT_READING.raw): it is not opened again. */
export const isLeftOut = (file: string): boolean => reading?.unlooked.has(file) === true;

/** Whether the reading that is open looks at the raw text of such a file now: once, in its second pass. */
export const showsRawText = (file: string): boolean => !reading || (reading.first === 1 && reading.side === 1 && !reading.unlooked.has(file));

/** The text of `file` to the reading that is open: null when none is, or the text holds no marker; `unread` when it is not known to it. */
export function sideOf(file: string, text: string): { text: string } | { unread: true } | null {
  if (!reading || !holdsConflictMarker(text)) return null;
  const known = reading.met.get(file);
  // The second reading takes what the first found, so that the two agree on the files past a bound.
  const lock = LOCKFILE.test(file);
  const fits = known !== undefined ? known === "whole" : lock ? text.length <= CONFLICT_READING.lock : text.length <= CONFLICT_READING.file && reading.spent + text.length <= CONFLICT_READING.all;
  const sides = fits ? (reading.sides.get(file) ?? conflictSides(text)) : null;
  reading.met.set(file, sides ? "whole" : "open");
  if (!sides && known === undefined) {
    if (reading.raw + text.length > CONFLICT_READING.raw && !lock) reading.unlooked.add(file);
    else reading.raw += text.length;
  }
  if (sides) {
    if (known === undefined && !lock) reading.spent += text.length;
    reading.sides.set(file, sides);
    return { text: sides[file === reading.pivot ? reading.first : reading.side] };
  }
  return reading.first === 0 || reading.side === 0 || reading.unlooked.has(file) ? { unread: true } : { text: withoutMarkers(text) };
}
