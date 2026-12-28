// SPDX-License-Identifier: Apache-2.0
/**
 * What can still be looked at of a project file that readTextFile did not read, and what that file could hide.
 *
 * One rule for all of them (third review of the readers, 2026-12-28, H1 to H5): a file that is there and that this
 * server cannot read withholds exactly the names it could make private in a way a tool would act on and this server
 * does not see. So what of it can be looked at is looked at for that: both sides of a merge conflict, each a file of
 * its own, or its raw bytes in the encodings a tool may decode them in. A file that can hide nothing withholds nothing.
 */

import { decodeText, FileTooLargeError, isMergeConflictError, NotRegularFileError, readRuleFile, UndecodedFileError } from "./text-file.js";
import type { PrivateIndexEntry } from "./private-packages.js";

/**
 * What is left of a file that was not read. `nothing`: no regular file is there, so no tool takes anything from it.
 * `sides`: a merge conflict whose every block is closed. `bytes`: its raw bytes, whose text is not known. `unknown`:
 * this server does not have its bytes (it may not be opened, or is past the size cap).
 */
export type UnreadPart = { kind: "nothing" } | { kind: "sides"; sides: readonly [string, string]; bytes: Buffer } | { kind: "bytes"; bytes: Buffer } | { kind: "unknown" };

/** Error codes that say nothing, or a folder, is at the path. */
const HOLDS_NOTHING = new Set(["ENOENT", "ENOTDIR", "EISDIR"]);

/** What is left of the file whose reading threw `error` (readTextFile). */
export function unreadPart(error: unknown): UnreadPart {
  if (error instanceof NotRegularFileError || HOLDS_NOTHING.has(String((error as { code?: unknown } | null)?.code))) return { kind: "nothing" };
  if (error instanceof UndecodedFileError) return { kind: "bytes", bytes: error.bytes };
  if (isMergeConflictError(error) && error.bytes) {
    const sides = conflictSides(decodeText(error.bytes));
    return sides ? { kind: "sides", sides, bytes: error.bytes } : { kind: "bytes", bytes: error.bytes };
  }
  return { kind: "unknown" };
}

/** Whether `line` is git's marker of seven `sign`s: alone, or followed by a blank and a label. */
function isMarker(line: string, sign: string): boolean {
  if (!line.startsWith(sign.repeat(7))) return false;
  const next = line[7];
  return next === undefined || next === " " || next === "\t" || next === "\r";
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

/** Whether a line of `text` divides the two parts of a block: seven `=` and nothing else. */
const divides = (line: string): boolean => line === "=======" || line === "=======\r";

/** Whether `text` holds a line git marks a conflict with (a start, a divider or an end), whether or not the blocks are whole. */
export function holdsConflictMarker(text: string): boolean {
  return /[<=>]{7}/.test(text) && text.split("\n").some((line) => isMarker(line, "<") || isMarker(line, ">") || divides(line));
}

/** Why a file whose conflict cannot be taken apart into two is not known (completing "<file> ..."). */
export const openConflictReason = (name: string): string => `holds git merge-conflict markers and could not be read as two whole files, so what it takes from where is not known (resolve the conflict in ${name})`;

/** UTF-32 in either byte order as text; a character past the first 65,536 (no setting is written with one) as U+FFFD. */
function utf32Text(bytes: Buffer, bigEndian: boolean): string {
  const units = Buffer.allocUnsafe(Math.floor(bytes.length / 4) * 2);
  for (let i = 0, o = 0; i + 3 < bytes.length; i += 4, o += 2) {
    const high = bigEndian ? (bytes[i] << 8) | bytes[i + 1] : (bytes[i + 3] << 8) | bytes[i + 2];
    const low = bigEndian ? (bytes[i + 2] << 8) | bytes[i + 3] : (bytes[i + 1] << 8) | bytes[i];
    units.writeUInt16LE(high === 0 ? low : 0xfffd, o);
  }
  return units.toString("utf16le");
}

/** The five texts a tool may take from `bytes`: plain text (as Latin-1, past a UTF-8 mark), UTF-16 and UTF-32 in either byte order. */
export function* rawReadings(bytes: Buffer): Generator<string> {
  const marked = bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
  yield bytes.toString("latin1", marked ? 3 : 0);
  const pairs = bytes.subarray(0, bytes.length - (bytes.length % 2));
  yield pairs.toString("utf16le");
  yield Buffer.from(pairs).swap16().toString("utf16le");
  yield utf32Text(bytes, false);
  yield utf32Text(bytes, true);
}

/** Whether the character code is a line end to pip (Python's str.splitlines). */
const endsLine = (c: number): boolean => (c >= 0x0a && c <= 0x0d) || (c >= 0x1c && c <= 0x1e) || c === 0x85 || c === 0x2028 || c === 0x2029;

/**
 * Whether a line of `text` begins, after blanks, with `-`: an option line of a requirements file. By character code, and
 * past a line's first character only for its end: five readings of a file of 60 MB took 4.7 s character by character.
 */
function hasOptionLine(text: string): boolean {
  let begins = true;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (endsLine(c)) begins = true;
    else if (begins && c === 0x2d) return true;
    // (A NUL is passed over as a blank is: what is left of a UTF-16 line end before a part written as plain text.)
    else if (begins && c !== 0 && text[i].trim() !== "") begins = false;
  }
  return false;
}

/** Whether a requirements file that was not read may name an index: one of its readings has an option line. (Any option: they are not parsed.) */
export function mayHoldOptions(bytes: Buffer): boolean {
  for (const text of rawReadings(bytes)) if (hasOptionLine(text)) return true;
  return false;
}

/** The words a private index or source of a pyproject.toml is named by (uv, Poetry, PDM, pip's settings of other tools). */
const INDEX_WORD = /index|source|find-links|registry|repositor/i;

/** Whether a pyproject.toml that was not read may name an index: one of its readings holds a word one is named by. */
export function mayNameIndex(bytes: Buffer): boolean {
  for (const text of rawReadings(bytes)) if (INDEX_WORD.test(text)) return true;
  return false;
}

/** What to do so that the file named `name` is read, the clause that ends a reason. */
export function unreadRemedy(error: unknown, name: string, otherwise: string): string {
  if (isMergeConflictError(error)) return `resolve the conflict in ${name}`;
  if (error instanceof UndecodedFileError) return `save ${name} as UTF-8`;
  if (error instanceof FileTooLargeError) return `split ${name} into files within that size`;
  return otherwise;
}

/** The entry that stands for a lockfile or manifest that was not read: every name of its ecosystem there is unknown (PrivateIndexEntry.unread). */
export const unreadFileEntry = (file: string, unread: string): PrivateIndexEntry => ({ name: "", version: null, registry: "a file that could not be read", file, unread });

/** Why the lockfile `file` was not read, completing "<file> ...". */
function lockReason(file: string, error: unknown): string {
  if (isMergeConflictError(error)) return "holds git merge-conflict markers, and its two sides could not each be read as a whole lockfile";
  if (error instanceof SyntaxError) return "is not valid JSON";
  const message = error instanceof Error ? error.message : "";
  if (message.startsWith(`${file} `)) return message.slice(file.length + 1);
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" ? `could not be read (${code})` : "could not be read";
}

/**
 * What a Cargo.lock, uv.lock, poetry.lock or pdm.lock that read as `text` and gave no `[[package]]` table could make
 * private: every name when it begins as UTF-16 with its mark and goes on as plain text (the tables are in the part that
 * text does not show: readRuleFile's look), or names a source in a form this server does not read; else none (an empty file).
 */
export function tablelessLockSources(file: string, text: string): PrivateIndexEntry[] {
  const got = readRuleFile(file);
  if (got.state === "unreadable") return [unreadFileEntry(file, got.reason)];
  return text.includes("source") ? [unreadFileEntry(file, "holds no [[package]] table this server reads")] : [];
}

/** One side of a conflicted lockfile, as the reader of a whole one reads it. */
export interface LockSide {
  /** What it takes from a source that is not public. */
  entries: readonly PrivateIndexEntry[];
  /** The names it installs from the public registry. */
  fromPublic: readonly string[];
}

/** Git and local code: a source that is no registry says nothing of the registry's package of the name. */
const isRegistrySource = (entry: PrivateIndexEntry): boolean => !entry.local && !/^git\b/i.test(entry.registry);

/**
 * What a Cargo.lock, uv.lock, poetry.lock, pdm.lock or Pipfile.lock that was not read (`error`) could make private.
 *
 * Until 2026-12-28 nothing: a merge conflict on one package of a lockfile let every private name that only the lockfile
 * shows be looked up when asked about (7 requests for a crate, 5 for a Python package; in 6.7.2 too), where an npm
 * lockfile in that state sent nothing. A conflict whose sides are both whole: what either side takes from a private
 * source, and no other name. A name the same side also installs from the public registry stays looked up, as it is with
 * the lockfile read; so does one that a side takes from git or a folder and the other from the public registry. Anything
 * else (`side` gives null for a side that does not parse): every name.
 */
export function unreadLockSources(file: string, error: unknown, side: (text: string) => LockSide | null): PrivateIndexEntry[] {
  const part = unreadPart(error);
  if (part.kind === "nothing") return [];
  if (part.kind === "sides") {
    const read = part.sides.map((text) => {
      try {
        return side(text);
      } catch {
        return null;
      }
    });
    if (read.every((r) => r !== null)) {
      const known = read.map((r) => new Set(r.fromPublic));
      const kept = new Map<string, PrivateIndexEntry>();
      read.forEach((r, i) => {
        for (const e of r.entries) {
          if (known[i].has(e.name) || (!isRegistrySource(e) && known[1 - i].has(e.name))) continue;
          kept.set(`${e.name}\0${e.version ?? ""}\0${e.registry}`, e);
        }
      });
      return [...kept.values()];
    }
  }
  return [unreadFileEntry(file, lockReason(file, error))];
}
