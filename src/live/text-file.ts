// SPDX-License-Identifier: Apache-2.0
/**
 * Lockfiles and manifests as text, whatever encoding they were saved in.
 *
 * Windows PowerShell 5 writes `pip freeze > requirements.txt` as UTF-16LE with
 * a byte-order mark. Read as UTF-8 every other byte is a NUL, no line is a
 * requirement, and the scan answered "0 dependencies, 0 vulnerable" for a file
 * full of pins (audit 2026-11-11, M12). A UTF-8 byte-order mark made
 * `JSON.parse` reject an otherwise valid package-lock.json. Both are decoded
 * here: UTF-8 (with or without a mark), UTF-16LE and UTF-16BE (with a mark, or
 * without one when the NUL pattern is unmistakable).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { pathTextReach, refusedLinkOnPath, refusedLinkWords, type RefusedLink } from "../path-links.js";
import { notOpenedWords, pathReachPlatform } from "../path-reach.js";
import { CONFLICT_READING, conflictSides, countRead, holdsConflictEnd, isLeftOut, keptSide, openConflictReason, sideOf, withoutMarkers } from "./conflict-sides.js";
import type { Located } from "./env-text.js";
import { listedAbsent } from "./folder-listing.js";
import { noteMissing, noteRead } from "./reads-seen.js";
import { maxLockfileBytes, tooLargeText } from "./bounded-read.js";

/** Bytes sampled to recognise UTF-16 that carries no byte-order mark. */
const SNIFF_BYTES = 512;

function swapPairs(bytes: Buffer): Buffer {
  const out = Buffer.allocUnsafe(bytes.length - (bytes.length % 2));
  for (let i = 0; i + 1 < bytes.length; i += 2) {
    out[i] = bytes[i + 1];
    out[i + 1] = bytes[i];
  }
  return out;
}

/**
 * UTF-16 with no mark: ASCII text has a NUL in every second byte, on one side
 * only. Null when the bytes do not look like that.
 */
function unmarkedUtf16(bytes: Buffer): "le" | "be" | null {
  const sample = Math.min(bytes.length - (bytes.length % 2), SNIFF_BYTES);
  if (sample < 8) return null;
  let even = 0;
  let odd = 0;
  for (let i = 0; i < sample; i += 2) {
    if (bytes[i] === 0) even++;
    if (bytes[i + 1] === 0) odd++;
  }
  const pairs = sample / 2;
  if (odd >= pairs * 0.6 && even <= pairs * 0.05) return "le";
  if (even >= pairs * 0.6 && odd <= pairs * 0.05) return "be";
  return null;
}

/** Where the text starts in bytes that decodeText reads as UTF-16 (past a byte-order mark), or null when it reads them as UTF-8. */
function utf16TextStart(bytes: Buffer): number | null {
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))) return 2;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) return null;
  return unmarkedUtf16(bytes) === null ? null : 0;
}

/** The shortest run of plain bytes in a UTF-16 file that is taken for text in another encoding (`GOPROXY=h` is 9). */
export const PLAIN_RUN_BYTES = 8;

/**
 * Whether bytes that decodeText reads as UTF-16 hold a part written as plain text: a run of PLAIN_RUN_BYTES or more
 * bytes that are each a printable ASCII character, a tab or a line end, one of them a `=`, a `:` or a blank (no
 * setting names a registry without one). Text in UTF-16 has a NUL beside every such character, so it has no run
 * longer than one; characters past Latin-1 can give one by chance (four Han characters in a row whose bytes all
 * happen to be printable and hold one of the three), which errs towards not reading the file.
 *
 * `"fund=false" > .npmrc` in Windows PowerShell 5 writes UTF-16, and a tool that then appends
 * `registry=https://npm.corp.example/` writes plain text. npm reads the bytes as UTF-8 and takes the appended line;
 * decoded whole as UTF-16 that line is a few characters of no meaning, the rules read "no private registry", and the
 * package name was looked up (review F2 of 2026-12-27, F3: real npm 10.9.9 asked only the private host; in 6.7.2 too).
 */
export function holdsPlainTextBesideUtf16(bytes: Buffer): boolean {
  const start = utf16TextStart(bytes);
  if (start === null) return false;
  let run = 0;
  let marked = false;
  for (let i = start; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x09 || b === 0x0a || b === 0x0d || (b >= 0x20 && b <= 0x7e)) {
      run++;
      if (b === 0x3d || b === 0x3a || b === 0x20 || b === 0x09) marked = true;
      if (run >= PLAIN_RUN_BYTES && marked) return true;
    } else {
      run = 0;
      marked = false;
    }
  }
  return false;
}

/** Why a file whose bytes decode to NUL characters is not read (it completes "<file> "). */
export const UNDECODED_TEXT = "is not text this server can decode (it holds NUL characters)";

/** Why a settings file in two encodings is not read (it completes "<file> "). */
export const TWO_ENCODINGS_FILE = "is written in two encodings (it begins as UTF-16 and goes on as plain text), so what a tool takes from it is not known";

/** File bytes as text: the byte-order mark decides, else the NUL pattern, else UTF-8. The mark is never part of the text. */
export function decodeText(bytes: Buffer): string {
  let text: string;
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) text = bytes.toString("utf-8", 3);
  else if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) text = bytes.toString("utf16le", 2);
  else if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) text = swapPairs(bytes.subarray(2)).toString("utf16le");
  else {
    const utf16 = unmarkedUtf16(bytes);
    text = utf16 === "le" ? bytes.toString("utf16le") : utf16 === "be" ? swapPairs(bytes).toString("utf16le") : bytes.toString("utf-8");
  }
  return text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
}

/** A line git writes into a file it could not merge: `<<<<<<< ours`, `=======`, `>>>>>>> theirs`. */
const CONFLICT_LINE = /^(?:(<{7})(?=[ \t\r\n]|$)|(={7})(?=\r?$)|(>{7})(?=[ \t\r\n]|$))/gm;

/**
 * Whether `text` holds a git merge conflict: a `<<<<<<<` line, a `=======` line after it and a
 * `>>>>>>>` line after that, each at the start of its line. One marker alone (a reStructuredText
 * underline in a description) is not one. Linear in the text.
 */
export function hasMergeConflict(text: string): boolean {
  if (!text.includes("<<<<<<<")) return false;
  let stage = 0;
  for (const match of text.matchAll(CONFLICT_LINE)) {
    if (match[1] !== undefined) stage = 1;
    else if (match[2] !== undefined) stage = stage === 1 ? 2 : stage;
    else if (stage === 2) return true;
  }
  return false;
}

/**
 * Thrown by readTextFile for a file that holds a merge conflict: neither side is known to be what is installed. `bytes`:
 * the file's, so that what its sides say can still be looked at (unread-file.ts).
 */
export class MergeConflictError extends Error {
  constructor(
    readonly file: string,
    readonly bytes?: Buffer,
  ) {
    super(`${file} holds git merge-conflict markers`);
    this.name = "MergeConflictError";
  }
}

/** Thrown by readTextFile for bytes this server does not decode as the tools do (`why` completes "<file> "). */
export class UndecodedFileError extends Error {
  constructor(
    readonly file: string,
    readonly bytes: Buffer,
    why: string,
  ) {
    super(`${file} ${why}`);
    this.name = "UndecodedFileError";
  }
}

export function isMergeConflictError(error: unknown): error is MergeConflictError {
  return error instanceof MergeConflictError;
}

/**
 * The stat of a project file this server is about to read, judged before anything follows it (audit 2026-12-22):
 * - a link (the file, or a folder on the way to it) is followed only when its target, as its text says, is on this
 *   machine and names no device (path-links.ts), and on POSIX not into /proc, /sys or /dev (`-> /proc/self/environ`
 *   put the start of the server's environment in answers): `package-lock.json -> \\host\share\x` made every reader connect to that host over SMB
 *   and sign in with the user's credentials, from a cloned repository with no tool argument at all;
 * - it must be a regular file: a FIFO or a character device (`-> /dev/zero`) reports size 0 and passed the size cap,
 *   and readFileSync on it blocked the whole server or read until memory ran out (a folder is left to the read, which
 *   fails with EISDIR).
 * Throws as lstat does when nothing is there (ENOENT), so a caller's check of the code still holds; otherwise an Error
 * whose message names the file and why it is not read.
 */
export function projectFileStat(file: string): fs.Stats {
  noteRead(file);
  return orMissing(file, () => judgedStat(file));
}

/** `look`; where it throws because nothing is there, the path is noted as missing (reads-seen.ts). */
function orMissing<T>(file: string, look: () => T): T {
  try {
    return look();
  } catch (error) {
    if (NO_FILE.has(errorCode(error))) {
      noteMissing(file, () => {
        try {
          look();
          return true;
        } catch (again) {
          return !NO_FILE.has(errorCode(again));
        }
      });
    }
    throw error;
  }
}

function judgedStat(file: string): fs.Stats {
  // The path's own text first: a path that is itself a share would be opened by the lstat below.
  const reach = pathTextReach(file);
  if (reach) throw new Error(`${file} ${notOpenedWords(reach)}`);
  // Every folder on the way (lately seen folders are not looked at again): a folder link to a network path is
  // followed by an lstat of anything below it.
  const folder = refusedLinkOnPath(path.dirname(file), { systemFiles: true });
  if (folder) throw new Error(`${file} is not read: ${refusedLinkWords(folder)}`);
  const own = fs.lstatSync(file);
  let stat = own;
  if (own.isSymbolicLink()) {
    const refused = refusedLinkOnPath(file, { below: path.dirname(file), systemFiles: true });
    if (refused) throw new Error(`${file} is not read: ${refusedLinkWords(refused)}`);
    stat = fs.statSync(file);
  }
  // A folder in a file's place is left to the read, which fails with EISDIR as it always did (the answer quotes the code).
  if (!stat.isFile() && !stat.isDirectory()) throw new NotRegularFileError(file);
  return stat;
}

/** How a project file is opened: read only, and where the platform has them, without blocking (a FIFO) and without taking a terminal. */
const OPEN_READ = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOCTTY ?? 0);

/** Thrown for a path that is there and is no regular file, judged on what was opened. */
export class NotRegularFileError extends Error {
  readonly code = "ENOTREGULAR";
  constructor(readonly file: string) {
    super(`${file} is not a regular file (a pipe, a socket or a device), so it is not read`);
    this.name = "NotRegularFileError";
  }
}

/** Thrown when more bytes are there than the reader's cap (the file grew past it after its size was read). Its message is the cap's words, as before. */
export class FileTooLargeError extends Error {
  constructor(
    readonly file: string,
    readonly size: number,
  ) {
    super(`${file} ${tooLargeText(size, file)}`);
  }
}

/**
 * A project file's bytes, read through its descriptor after the descriptor's own fstat says it is a regular file
 * (the guard hook's readRegularFile does the same). A path's stat can say "regular file, 0 bytes" for what is not one:
 * `\\localhost\pipe\x` (a named pipe of this machine) did, its descriptor's fstat did not, and a read of it blocked the
 * whole server for good (audit 2026-12-22, review B, B5). Throws as an open does (ENOENT, EACCES, ...), EISDIR for a
 * folder (as readFileSync did), NotRegularFileError for anything else that is not a regular file, and the size cap's
 * words when more than `max` bytes are there. The caller judges links first (projectFileStat, project-fs.ts).
 */
/** The bytes of files this process has read through readRegularFile: what a reading read is counted by it, never by a clock. */
let bytesRead = 0;
export function projectBytesRead(): number {
  return bytesRead;
}

export function readRegularFile(file: string, max = Number.POSITIVE_INFINITY, head?: number): Buffer {
  const fd = orMissing(file, () => fs.openSync(file, OPEN_READ));
  try {
    const st = fs.fstatSync(fd);
    if (st.isDirectory()) throw Object.assign(new Error(`EISDIR: illegal operation on a directory, read '${file}'`), { code: "EISDIR", errno: -21, syscall: "read", path: file });
    if (!st.isFile()) throw new NotRegularFileError(file);
    const parts: Buffer[] = [];
    let total = 0;
    // `head`: only the first bytes are wanted (a lockfile's header), however many are there.
    const limit = head ?? max + 1;
    let chunk = Math.max(Math.min(st.size + 1, limit), 1);
    for (;;) {
      const want = Math.min(chunk, limit - total);
      if (want <= 0) break;
      const buffer = Buffer.allocUnsafe(want);
      const n = fs.readSync(fd, buffer, 0, want, null);
      if (n === 0) break;
      parts.push(n === want ? buffer : buffer.subarray(0, n));
      total += n;
      chunk = 64 * 1024;
    }
    bytesRead += total;
    if (total > max) throw new FileTooLargeError(file, total);
    return Buffer.concat(parts, total);
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * `fs.readFileSync(file, "utf-8")` for a lockfile or manifest: throws as it
 * does when the file cannot be read, throws for a file over the size cap
 * (bounded-read.ts) before reading a byte of it, and throws MergeConflictError
 * for a file that holds a merge conflict, so no reader takes one side of it.
 * The one reader for these files, so every caller gets the encoding, the cap
 * and the conflict check.
 */
export function readTextFile(file: string): string {
  try {
    return readText(file).text;
  } catch (error) {
    if (!folderReading || !(READ_WITH_THE_FOLDER.test(file) || isRequirements(file, folderReading))) throw error;
    const text = throughDamage(file, error, folderReading);
    if (text === null) throw error;
    return text;
  }
}

/** The files of a folder that are read through their damage: requirements files, and what names packages or indexes beside them. */
const READ_WITH_THE_FOLDER = /\.(?:txt|in)$|(?:^|[\\/])(?:pyproject\.toml|uv\.toml|Pipfile(?:\.lock)?|(?:poetry|uv|pdm)\.lock)$/i;
/** A requirements file: by its name, or because one includes it, whatever it is called (`-r base`: 2026-12-30). */
const isRequirements = (file: string, reading: FolderReading | null): boolean => /\.(?:txt|in)$/i.test(file) || reading?.included.has(path.resolve(file)) === true;

/** The most text of one folder's damaged requirements files that is read through (its hashes and long comments left out). A test lowers it. */
export const READ_THROUGH = { text: 2 * 1024 * 1024 };

/** A requirements file that is damaged. `by`: the file and line that include it, where its own path holds a variable's value. */
export interface DamagedFile {
  file: string;
  error: unknown;
  by?: { file: string; shown: string };
}

/** What a reading of a folder's requirements files met: the first that is damaged, and, reading through, whether one was past READ_THROUGH. */
interface FolderReading {
  damaged: DamagedFile | null;
  /** The texts given for the damaged files; null for a reading that takes none. */
  through: Map<string, string> | null;
  /** The same requirements files with their damage in place, NULs as `?`. */
  raw: string[];
  past: boolean;
  /** Every file a requirements file includes. */
  included: Set<string>;
  /** Files whose path was read through a variable, with the line that includes each. */
  named: Map<string, { file: string; shown: string }>;
}
let folderReading: FolderReading | null = null;

/**
 * `from` includes `file` by `target`. Written with a variable, or in a file included so, its path holds the variable's
 * value: an answer names it by `shown`, the path as the lines write it, and by the first file (`file`) that wrote one.
 */
export function namedByInclude(file: string, from: string, target: Located): void {
  if (!folderReading) return;
  folderReading.included.add(path.resolve(file));
  if (folderReading.named.has(path.resolve(file))) return;
  const up = folderReading.named.get(from);
  if (!up && typeof target === "string") return;
  const written = typeof target === "string" ? target : target.written;
  folderReading.named.set(path.resolve(file), { file: up?.file ?? from, shown: asWritten(path.dirname(up?.shown ?? from), written) });
}

/** `written` below `dir`; as the lines have it where a `..` would take a variable for one folder (`${A}/../c.in` is no `c.in` here). */
function asWritten(dir: string, written: string): string {
  const variables = (p: string) => p.split(/[\\/]/).filter((part) => part.includes("$")).length;
  const at = path.resolve(dir, written);
  const whole = path.isAbsolute(written) ? written : `${dir}${path.sep}${written}`;
  return variables(at) === variables(whole) ? at : path.sep === "\\" ? whole.replaceAll("/", "\\") : whole;
}

/** Whether the reading that is open met a damaged file so far. */
export const metDamage = (): boolean => folderReading?.damaged != null;

/** `file` as an answer may name it (namedByInclude). */
export const shownPath = (file: string): string => folderReading?.named.get(path.resolve(file))?.shown ?? path.resolve(file);

/**
 * `judge`: whether `file`, whose name does not say so, is a requirements file, by its text (read through the damage). Only one
 * that is counts as damaged: ten text files of data beside a good requirements.txt withheld every package (2026-12-30).
 */
export function lookedAt(file: string, judge: (text: string) => boolean): boolean {
  const before = folderReading;
  folderReading = null;
  try {
    return judge(readTextFile(file));
  } catch (error) {
    if (!before) throw error;
    const own: FolderReading = { damaged: null, through: new Map(), raw: [], past: false, included: new Set(), named: new Map() };
    const text = throughDamage(file, error, own);
    if (text === null) throw error;
    if (!judge(text)) return false;
    before.damaged ??= { file, error };
    // Read with the rest where the damage is read through; as it stands it is no file a tool installs from.
    return before.through !== null;
  } finally {
    folderReading = before;
  }
}

/**
 * `read` (synchronous), and what it met of requirements files that are damaged: no text (a NUL, two encodings), past the size of
 * their kind, or in a merge conflict that is not whole. `through`: such a file reads as its text without the damage. That
 * reading is for where its packages come from and their names alone, never for a version to check: no tool may read the
 * file so, and 6.7.2 did. (Names were taken from the text of such a file by itself until 2026-12-30: an index in it and the
 * name in a file it includes, or the reverse, and the name was looked up. Read as a whole file is, both are seen.)
 */
export function readingFolder<T>(read: () => T, through: boolean): { answer: T; damaged: FolderReading["damaged"]; past: boolean; raw: readonly string[] } {
  const before = folderReading;
  const own: FolderReading = { damaged: null, through: through ? new Map() : null, raw: [], past: false, included: new Set(), named: new Map() };
  folderReading = own;
  try {
    return { answer: read(), damaged: own.damaged, past: own.past, raw: own.raw };
  } finally {
    folderReading = before;
  }
}

/** The text of the file (READ_WITH_THE_FOLDER) whose reading threw `error`, without its damage; null when it is not damaged so, or is not read through. */
function throughDamage(file: string, error: unknown, reading: FolderReading): string | null {
  let bytes: Buffer | undefined;
  if (error instanceof UndecodedFileError) bytes = error.bytes;
  else if (isMergeConflictError(error)) {
    // A whole one is read by its sides (unread-file.ts).
    if (!error.bytes || (error.bytes.length <= CONFLICT_READING.file && conflictSides(decodeText(error.bytes)))) return null;
    bytes = error.bytes;
  } else if (!(error instanceof FileTooLargeError) || !isRequirements(file, reading)) return null; // (Another past its size: pastLockEntries, readUnreadNames.)
  const by = reading.named.get(path.resolve(file));
  reading.damaged ??= { file, error, ...(by ? { by } : {}) };
  if (!reading.through) return null;
  const kept = reading.through.get(file);
  if (kept !== undefined) return kept;
  // (Its path was judged for the reading that threw. The bound is that of any lockfile, not of its kind.)
  try {
    bytes ??= readRegularFile(file, maxLockfileBytes(""));
  } catch (unread) {
    // Past the bound of any lockfile: past this one too.
    if (unread instanceof FileTooLargeError) reading.past = true;
    return null;
  }
  const text = isRequirements(file, reading) ? withoutDamage(bytes) : withoutNoText(bytes);
  // (Another file is within the bound of its kind, and is read as it would be whole.)
  let given = isRequirements(file, reading) ? text.length : 0;
  for (const [other, { length }] of reading.through) if (isRequirements(other, reading)) given += length;
  if (given > READ_THROUGH.text) {
    reading.past = true;
    return null;
  }
  reading.through.set(file, text);
  if (isRequirements(file, reading)) reading.raw.push(bytes.toString("latin1").replace(/\0+/g, "?"));
  return text;
}

/** Bytes as text without NULs, byte-order marks and conflict markers. */
const withoutNoText = (bytes: Buffer): string => withoutMarkers(bytes.toString("latin1").replace(/\0+|\xff\xfe|\xfe\xff|\xef\xbb\xbf/g, ""));

/**
 * The same of a requirements file, without hashes, and past the first 64 KB without lines of
 * comment. No two lines are joined by what is taken out: a hash goes with the `\` that leads to it, and a line after a `\`
 * stays, a comment or a blank one (pip ends the joined line there). Until 2026-12-30 the pins of a compiled file were joined into
 * one line, too long to be read. A comment that holds one of the other characters pip ends a line at stays too.
 */
function withoutDamage(bytes: Buffer): string {
  const plain = withoutNoText(bytes)
    // (The line ends of Python's splitlines that are not ASCII, in UTF-8; a \x85 in any other character is no line end.)
    .replace(/\xc2\x85|\xe2\x80[\xa8\xa9]/g, "\n")
    .replace(/\x85/g, "?")
    .replace(/\\\r?\n[ \t]*(?=--hash[=: \t])/g, " ")
    .replace(/--hash[=: \t][^\s\\]*[ \t]*/g, "");
  if (plain.length <= 65_536) return plain;
  const rest = plain.slice(65_536).replace(/(?<!\\\r?)\n[ \t]*(?:#[^\n]*|\r?)(?=\n)/g, (line) => (OTHER_LINE_END.test(line) ? line : ""));
  return plain.slice(0, 65_536) + rest;
}
/** What Python's splitlines ends a line at in ASCII, besides \n and \r\n. */
// eslint-disable-next-line no-control-regex -- these characters, on purpose
const OTHER_LINE_END = /\r[^]|[\v\f\x1c-\x1e]/;

/** readTextFile; `side`: the text is one side of a merge conflict, or the raw text of one, for the reading that is open (bothSides). */
function readText(file: string): { text: string; side?: true } {
  if (isLeftOut(file)) throw new MergeConflictError(file);
  const kept = keptSide(file);
  if (kept !== null) return { text: kept, side: true };
  const size = projectFileStat(file).size;
  if (size > maxLockfileBytes(file)) throw new FileTooLargeError(file, size);
  const bytes = readRegularFile(file, maxLockfileBytes(file));
  const text = decodeText(bytes);
  countRead(bytes.length);
  // What this server does not decode as the tools do is not read, and that is said: a file in UTF-32 (pip reads it by
  // its mark; decoded here as UTF-16 it is NUL characters and nothing else), and one in two encodings (the same look as
  // readRuleFile's). A requirements file's `--index-url` was read through this reader with neither look: three such
  // files named a private index that real pip took, the server read no index from them, and the name was looked up
  // (second review of the readers, 2026-12-28, G4; in 6.7.2 too). Every reader of a text file now fails the same way
  // as for a file it cannot open.
  if (text.includes("\0")) throw new UndecodedFileError(file, bytes, UNDECODED_TEXT);
  // Only a file with NO mark: one that has a UTF-16 mark is decoded whole by the tools that read UTF-16 at all, as here,
  // so nothing in it is hidden, and Chinese text gives such a run of bytes by chance: a requirements.txt in UTF-16 with a
  // comment of 80 Chinese characters, which pip reads, was refused (third review, H1). readRuleFile looks at both: npm
  // reads an .npmrc as UTF-8 whatever its mark says.
  if (utf16TextStart(bytes) !== 2 && holdsPlainTextBesideUtf16(bytes)) throw new UndecodedFileError(file, bytes, TWO_ENCODINGS_FILE);
  // In a reading by sides (bothSides) a conflicted file is one of its sides; one that is no whole conflict is not read.
  const side = sideOf(file, text);
  if (side && "text" in side) return { text: side.text, side: true };
  // (One start or end is enough: half a conflict is a file no tool reads, and what it pins was not checked.)
  if (side || holdsConflictEnd(text) || hasMergeConflict(text)) throw new MergeConflictError(file, bytes);
  return { text };
}

/**
 * What reading one file that decides which package names are private gave: a lockfile, a registry
 * or index configuration, a manifest. `unreadable` is a file that is there and whose text is not
 * known; `reason` completes the sentence "<file> <reason>". `unopened`: the user this server runs as
 * may not open the file, or it is no regular file: a tool run by the same user reads nothing from it
 * either. NOT a file behind a link this server does not follow: the tool follows the link.
 * `bytes`: it was read whole, and its bytes decode to no text. A dotenv file is judged by the two
 * (dotenv-registry.ts); for every other rule file an unreadable one is unreadable, whatever the cause.
 */
export type RuleFileRead = { state: "absent" } | { state: "read"; text: string } | { state: "unreadable"; reason: string; unopened?: true; bytes?: Buffer; size?: number };

/**
 * What one reading of the private-name rules reads of settings files, in bytes (fields, so that a test can lower them).
 * A settings file is one read with a `limit`: a registry or index configuration, a dotenv file, never a lockfile
 * (a lockfile read under a cap of its caller's says `uncounted`).
 * Each may be 4 MB, the folders they are read in are thousands, and 6.7.2 read them in the project's folder alone:
 * 150 folders with a dotenv file of 4 MB each held a ping for 6.8 s, and 511 with a pnpm-workspace.yaml of 5,000
 * lines for 1.5 s of the 6.2 s that shape took (review F2 of 2026-12-27, F4). Past the bound a settings file that is
 * there is not read and says so, which keeps the names it could make private private. On 23 real repositories a reading
 * read 56 KB of settings files at most (the audit's out/rf2-merged/s/reading-bytes.mjs).
 *
 * `bytes`: all settings files together. It was 32 MB, measured with files that hold little: filled with short
 * settings, 28 MB of them took 4 to 5 s by themselves, and with the manifests and catalogs read in the same turn a
 * ping waited 5.3 and 6.2 s (second review of the readers, 2026-12-28, G2; 6.7.2: 2.8 s).
 * `floor`: what the settings files of ONE ecosystem are read up to whatever the others have used. With one bound
 * for all, eight Pipfiles of 4 MB left an .npmrc of one line unread, and every npm package of the project that was
 * not installed answered NOT CHECKED (the same review, G3: new with the bound). A repository that fills the bound
 * withholds the names of the ecosystem it filled it with, and no other's.
 */
export const RULES_READING = { bytes: 8 * 1024 * 1024, floor: 256 * 1024 };
/** Why a settings file past the reading's bound is not read (it completes "<file> "). */
export const PAST_RULES_READING = "was not read, because the settings files read for this project are more than this server reads in one reading";
let ruleReading: { left: number; taken: Map<string, number> } | null = null;
let lastRuleReading = 0;
/** `read`, as one reading of the rules: the settings files readRuleFile reads in it count against RULES_READING. */
export function asOneRuleReading<T>(read: () => T): T {
  const outer = ruleReading;
  const mine = { left: RULES_READING.bytes, taken: new Map<string, number>() };
  ruleReading = mine;
  try {
    return read();
  } finally {
    lastRuleReading = RULES_READING.bytes - mine.left;
    ruleReading = outer;
  }
}
/** Tests and measurements only: the bytes of settings files the last reading of the rules read. */
export function _lastRuleReadingBytes(): number {
  return lastRuleReading;
}

/** Error codes that say no file is at the path (a path that cannot name one included). */
const NO_FILE = new Set(["ENOENT", "ENOTDIR", "ENAMETOOLONG", "EINVAL", "ERR_INVALID_ARG_VALUE"]);

/** Error codes that say the user this server runs as may not open the file. */
const NOT_ALLOWED = new Set(["EACCES", "EPERM"]);

const errorCode = (error: unknown): string => {
  const code = (error as { code?: unknown } | null)?.code;
  return typeof code === "string" && code ? code : error instanceof Error ? error.name : "unknown error";
};

/**
 * The one reader for every file the private-name rules are read from, decoded as the lockfile
 * readers decode it (decodeText) under the same size cap. It never answers "empty" for a file it
 * could not read: over the cap, an I/O error, or bytes that decode to no text (NUL characters) is
 * `unreadable`, and the caller treats the names that file could have made private as private.
 * Absent means nothing is at the path (or something that is not a file). `limit`: a smaller cap for a
 * registry configuration file (config-limits.ts), checked before the file is read, with its own words. `pastItsKind`:
 * read past the bound of its kind too, for the names in it alone (readUnreadNames).
 */
export function readRuleFile(file: string, limit?: { bytes: number; words: string; ecosystem?: string; uncounted?: true; pastItsKind?: true }): RuleFileRead {
  // `PIP_CONFIG_FILE=nul` (and npm's, uv's, Go's, Yarn's): how a configuration file is switched off on Windows. It is
  // empty, not unreadable; read as a device it withheld every name of its ecosystem (over-blocking matrix C27, build D).
  noteRead(file);
  const read = ruleFileText(file, limit);
  if (read.state === "absent") noteMissing(file, () => ruleFileText(file, limit).state !== "absent");
  return read;
}

function ruleFileText(file: string, limit?: Parameters<typeof readRuleFile>[1]): RuleFileRead {
  if (listedAbsent(file)) return { state: "absent" };
  const nul = windowsNullSpelling(file);
  if (nul === "device") return { state: "absent" };
  // `\??\C:\dir\pip.ini`, the NT form of a path: Python, Go and Rust open the file it names, and Node, which this
  // server reads with, finds nothing under that text, so the rules in the file read as absent while pip used them
  // (review of 2026-12-27, M3; in 6.7.2 too). It is there as far as anything here knows, and it is not read.
  if (pathReachPlatform() === "win32" && /^\s*[\\/]\?\?[\\/]/.test(file)) {
    return { state: "unreadable", reason: "is named in the NT form of a path (it starts with \\??\\), which other tools open and this server does not, so it is not read: name it by its ordinary path" };
  }
  let size: number;
  try {
    if (nul === "name") return nulNamedRuleFile(file);
    // A link is followed only when its target, as its text says, is on this machine (audit 2026-12-22): one to a network
    // path or a device is a file that is there and is not read, so the names it could make private are private.
    const reach = pathTextReach(file);
    if (reach) return { state: "unreadable", reason: notOpenedWords(reach)! };
    const folder = refusedLinkOnPath(path.dirname(file), { systemFiles: true });
    if (folder) return systemLinkToNoFile(folder, file) ? { state: "absent" } : { state: "unreadable", reason: `is not read: ${refusedLinkWords(folder)}` };
    const own = fs.lstatSync(file);
    if (own.isSymbolicLink()) {
      const refused = refusedLinkOnPath(file, { below: path.dirname(file), systemFiles: true });
      if (refused) return systemLinkToNoFile(refused, file) ? { state: "absent" } : { state: "unreadable", reason: `is not read: ${refusedLinkWords(refused)}` };
    }
    const stat = own.isSymbolicLink() ? fs.statSync(file) : own;
    if (!stat.isFile()) return { state: "absent" };
    size = stat.size;
  } catch (error) {
    return NO_FILE.has(errorCode(error)) ? { state: "absent" } : notReadFor(errorCode(error));
  }
  // One reading of the rules reads so much of settings files and no more, and of each ecosystem's its floor whatever
  // the others read (RULES_READING); a file over its own cap says that.
  const counted = limit && !limit.uncounted ? ruleReading : null;
  const ecosystem = limit?.ecosystem ?? "";
  if (counted && limit && size <= limit.bytes && size > counted.left && (counted.taken.get(ecosystem) ?? 0) + size > RULES_READING.floor) return { state: "unreadable", reason: PAST_RULES_READING };
  if (limit && size > limit.bytes) return { state: "unreadable", reason: limit.words, size };
  const most = limit?.pastItsKind ? limit.bytes : maxLockfileBytes(file);
  if (size > most) return { state: "unreadable", reason: tooLargeText(size, file), size };
  let bytes: Buffer;
  try {
    bytes = readRegularFile(file, Math.min(limit?.bytes ?? Number.POSITIVE_INFINITY, most));
  } catch (error) {
    // Gone between the stat and the read: absent now, and its signature says so at the next call.
    if (errorCode(error) === "ENOENT") return { state: "absent" };
    // A path stat said "regular file"; what was opened is not one (a named pipe of this machine): there, not read.
    if (error instanceof NotRegularFileError) return { state: "unreadable", reason: "is not a regular file (a pipe, a socket or a device), so it is not read", unopened: true };
    // Grown past the cap between the stat and the read.
    if (error instanceof FileTooLargeError) return { state: "unreadable", reason: limit && error.size > limit.bytes ? limit.words : tooLargeText(error.size, file) };
    return notReadFor(errorCode(error));
  }
  if (counted) {
    counted.left -= bytes.length;
    counted.taken.set(ecosystem, (counted.taken.get(ecosystem) ?? 0) + bytes.length);
  }
  const text = decodeText(bytes);
  if (text.includes("\0")) return { state: "unreadable", reason: UNDECODED_TEXT, bytes };
  // Two encodings in one file: the part a tool reads is not the part this decoding shows (holdsPlainTextBesideUtf16).
  if (holdsPlainTextBesideUtf16(bytes)) return { state: "unreadable", reason: TWO_ENCODINGS_FILE, bytes };
  countRead(bytes.length);
  const side = sideOf(file, text);
  if (side && "unread" in side) return { state: "unreadable", reason: openConflictReason(path.basename(file)), bytes };
  return { state: "read", text: side ? side.text : text };
}

/** A rule file that is there and whose reading failed with `code`. */
function notReadFor(code: string): RuleFileRead {
  return { state: "unreadable", reason: `could not be read (${code})`, ...(NOT_ALLOWED.has(code) ? { unopened: true as const } : {}) };
}

/**
 * Whether a refused link on the way to the rule file `file` led into a POSIX system tree (/dev, /proc, /sys) and what is
 * there is no regular file: `ln -s /dev/null ~/.npmrc` is how a dotfile is switched off on Linux and macOS, and it is
 * read as /dev/null named directly is, absent (review D, D2: as unreadable, every name of its ecosystem was withheld).
 * A regular file there (`/proc/self/environ`, a file under /sys) stays unreadable. stat opens nothing; off Windows only,
 * where refusedLinkOnPath gives such a refusal. Only /dev: a link into /proc or /sys is never how a dotfile is switched
 * off, and /proc/self is the reading process's own view, so `~/.npmrc -> /proc/self/cwd/.npmrc.local` is the project's
 * file for npm run there and nothing for this server started elsewhere, which then read it as absent (review E, E2).
 */
function systemLinkToNoFile(refused: RefusedLink, file: string): boolean {
  const name = refused.reach?.kind === "device" ? refused.reach.name : "";
  if (process.platform === "win32" || name !== "/dev") return false;
  try {
    return !fs.statSync(file, { throwIfNoEntry: false })?.isFile();
  } catch (error) {
    // Nothing there (a folder link to /dev/null: ENOTDIR) reads as absent; any other error stays unreadable.
    return NO_FILE.has(errorCode(error));
  }
}

/**
 * How a setting names the Windows null device, by its text alone, under the Windows grammar (pathTextReach):
 * "device" for `\\.\nul` and `\\?\nul`, which every tool opens as the device; "name" for the name `nul` (any case,
 * a colon after it) at the end of a path in a local folder (`nul`, `C:\work\nul`, `\\?\C:\work\nul`); null otherwise,
 * and for a folder that leaves the machine or is itself a device (`\\localhost\pipe\nul` is a pipe named nul).
 * A "name" is not always the device: Node opens every absolute path in its `\\?\` form, where DOS device names are not
 * mapped, so npm, pnpm and Yarn open a file named nul there when one is (made through `\\?\`), and Python's open the
 * device (review D, D4: such a file holding rules was read as absent). nulNamedRuleFile looks.
 */
export function windowsNullSpelling(file: string): "device" | "name" | null {
  const text = file.trim();
  if (pathTextReach(text)?.kind !== "device") return null;
  if (/^[\\/]{2}[.?][\\/]nul$/i.test(text)) return "device";
  const at = Math.max(text.lastIndexOf("\\"), text.lastIndexOf("/"));
  const folder = text.slice(0, at + 1);
  return /^nul\s*:?$/i.test(text.slice(at + 1)) && (folder === "" || pathTextReach(`${folder}x`) === null) ? "name" : null;
}

/**
 * A rule file a setting names `nul` in a local folder (windowsNullSpelling "name"): absent when nothing is at the path
 * as Node opens it (then every tool reads nothing: Node finds no file, the others the device); anything there is not
 * read, so the names it could make private are private (review D, D4). The folder's links are judged first, as for
 * every rule file; the one call after them is an lstat, which follows no link and opens nothing. The name is looked
 * for as the setting gives it and trimmed: Windows drops only trailing ASCII blanks, and not under `\\?\`, so
 * `nul<U+00A0>` and `\\?\C:\d\nul ` are files every tool reads, which the trimmed name alone read as absent
 * (review E, E1: pip read the rules in `nul<U+00A0>`, and the server sent the name).
 */
function nulNamedRuleFile(file: string): RuleFileRead {
  for (const text of new Set([file, file.trim()])) {
    const plain = path.resolve(text).replace(/^\\\\[?.]\\(?=[A-Za-z]:)/, "");
    const folder = refusedLinkOnPath(path.dirname(plain), { systemFiles: true });
    if (folder) return { state: "unreadable", reason: `is not read: ${refusedLinkWords(folder)}` };
    try {
      fs.lstatSync(path.toNamespacedPath(plain));
    } catch (error) {
      if (NO_FILE.has(errorCode(error))) continue;
      return { state: "unreadable", reason: `could not be read (${errorCode(error)})` };
    }
    return nulFileThere();
  }
  return { state: "absent" };
}

/** A file named nul (or nul and blanks) is at the path a setting names: it is not read. */
function nulFileThere(): RuleFileRead {
  return { state: "unreadable", reason: "is a file named nul (Git Bash's `> nul` leaves one behind), which Node's tools (npm, pnpm, Yarn) open as that file and others as the Windows null device, so it is not read: delete it, or name another file" };
}

/** Manifests read in this process, by path, with the stat signature they were read at. */
const manifestMemo = new Map<string, { key: string; text: string }>();
const MANIFEST_MEMO_ENTRIES = 4_000;

/**
 * readTextFile for a manifest several readers of one resolution read (package.json, Cargo.toml,
 * pyproject.toml): read once per stat signature (mtime, size, inode) instead of once per reader.
 * The first scan of 200 projects read each package.json seven times (re-check 2026-11-24: 2,401
 * file reads against 6.5.0's 801). Throws as readTextFile does.
 */
export function readManifestText(file: string): string {
  const side = keptSide(file);
  if (side !== null) return side;
  let key: string;
  try {
    const st = projectFileStat(file);
    key = `${st.mtimeMs}:${st.size}:${st.ino}`;
  } catch {
    return readTextFile(file);
  }
  const hit = manifestMemo.get(file);
  if (hit && hit.key === key) {
    countRead(hit.text.length);
    return hit.text;
  }
  const read = readText(file);
  const text = read.text;
  // The text of the side this reading reads is no other reading's.
  if (read.side) return text;
  manifestMemo.delete(file);
  manifestMemo.set(file, { key, text });
  if (manifestMemo.size > MANIFEST_MEMO_ENTRIES) manifestMemo.delete(manifestMemo.keys().next().value as string);
  return text;
}
