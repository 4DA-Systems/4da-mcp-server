// SPDX-License-Identifier: Apache-2.0
/**
 * The filesystem calls of every reader of a path that a project, a tool argument or task text can name: the same
 * calls as node:fs, each judged first.
 *
 * On Windows a call that follows a link whose target is `\\host\share` (or opens such a path) makes Windows connect to
 * that host over SMB and sign in with the user's credentials; one that reaches a named pipe blocks for ever. The
 * start-up walk judges the links of the folders it reads, but not of those it excludes by name or by .gitignore
 * (node_modules, .venv, vendor, .yarn, target, ...), and about two hundred readers opened fixed names there with raw
 * fs calls: review B (audit 2026-12-22) proved six of them with netstat (node_modules/<dep>/package.json on the first
 * call of any tool, .venv/Lib for upgrade_impact, .yarn/releases for the planner, a Cargo members glob, ...).
 *
 * Here, before the call: the path's own text is judged (pathTextReach), then every link on the way, from the
 * filesystem's root, the last component included (refusedLinkOnPath, POSIX /proc, /sys and /dev included), and only a
 * path that leads nowhere it should not is touched. A file is read through its descriptor after the descriptor's
 * fstat says it is a regular file (readRegularFile). A refused path behaves as one this server may not read:
 * `projectExists` is false, a statSync with `throwIfNoEntry: false` gives undefined, every other call throws
 * PathNotFollowedError (code ENOTFOLLOWED), whose message names the path and why.
 *
 * Every raw fs call in src/ goes through here, through the readers of live/text-file.ts, or is listed with a reason
 * why its path cannot come from a project (a1222-raw-calls-gate.test.ts).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { pathTextReach, refusedLinkOnPath, refusedLinkWords } from "./path-links.js";
import { notOpenedWords } from "./path-reach.js";
import { listedAbsent } from "./live/folder-listing.js";
import { noteMissing, noteRead } from "./live/reads-seen.js";
import { NotRegularFileError, readRegularFile } from "./live/text-file.js";

/** Thrown for a path that is not touched: its text, or a link on the way to it, leaves this machine or names a device. */
export class PathNotFollowedError extends Error {
  readonly code = "ENOTFOLLOWED";
  constructor(
    readonly file: string,
    why: string,
  ) {
    super(`${file} is not read: ${why}`);
    this.name = "PathNotFollowedError";
  }
}

const shown = (p: fs.PathLike): string => (typeof p === "string" ? p : Buffer.isBuffer(p) ? p.toString() : p instanceof URL ? p.href : String(p));

/** Why `p` is not touched, or null. `lastFollowed` false: the call does not follow a link at the last component (lstat). */
export function projectPathRefusal(p: fs.PathLike, lastFollowed = true): string | null {
  const text = p instanceof URL ? (p.protocol === "file:" ? decodeURIComponent(p.pathname) : p.href) : shown(p);
  const reach = pathTextReach(text);
  if (reach) return notOpenedWords(reach)!.replace(/^is /, "it is ");
  const judged = lastFollowed ? text : path.dirname(path.resolve(text));
  const link = refusedLinkOnPath(judged, { systemFiles: true });
  return link ? refusedLinkWords(link) : null;
}

function judge(p: fs.PathLike, lastFollowed = true): void {
  const why = projectPathRefusal(p, lastFollowed);
  if (why) throw new PathNotFollowedError(shown(p), why);
}

/** fs.existsSync, judged: false for a path that is not touched. */
export function projectExists(p: fs.PathLike): boolean {
  noteRead(shown(p));
  const there = () => !(typeof p === "string" && listedAbsent(p)) && projectPathRefusal(p) === null && fs.existsSync(p);
  if (there()) return true;
  noteMissing(shown(p), there);
  return false;
}

/** `look`, a call that throws or gives undefined where nothing is there: then the path is noted as missing (reads-seen.ts). */
function looking<T>(p: fs.PathLike, look: () => T): T {
  const missing = () => noteMissing(shown(p), () => {
    try {
      return look() !== undefined;
    } catch {
      return false;
    }
  });
  try {
    const found = look();
    if (found === undefined) missing();
    return found;
  } catch (error) {
    missing();
    throw error;
  }
}

/** fs.statSync, judged (with `throwIfNoEntry: false`, a path that is not touched gives undefined, as an absent one). */
export const projectStatSync = ((p: fs.PathLike, options?: fs.StatSyncOptions) => {
  noteRead(shown(p));
  if (options?.throwIfNoEntry === false && projectPathRefusal(p) !== null) return undefined;
  judge(p);
  return looking(p, () => fs.statSync(p, options));
}) as typeof fs.statSync;

/** fs.lstatSync, judged: every link on the way, not the last component's own (lstat does not follow it). */
export const projectLstatSync = ((p: fs.PathLike, options?: fs.StatSyncOptions) => {
  if (options?.throwIfNoEntry === false && projectPathRefusal(p, false) !== null) return undefined;
  judge(p, false);
  return fs.lstatSync(p, options);
}) as typeof fs.lstatSync;

/** fs.readdirSync, judged (the folder and every link on the way; the entries listed are not followed by listing). */
export const projectReaddirSync = ((p: fs.PathLike, options?: unknown) => {
  noteRead(shown(p));
  judge(p);
  return looking(p, () => (fs.readdirSync as (p: fs.PathLike, o?: unknown) => unknown)(p, options));
}) as typeof fs.readdirSync;

/** fs.opendirSync, judged. */
export function projectOpendirSync(p: fs.PathLike, options?: fs.OpenDirOptions): fs.Dir {
  judge(p);
  return fs.opendirSync(p, options);
}

/** fs.realpathSync, judged: every link it would resolve is judged first. */
export function projectRealpathSync(p: fs.PathLike): string {
  judge(p);
  return fs.realpathSync(p);
}

/** fs.realpathSync.native, judged. */
export function projectRealpathNative(p: fs.PathLike): string {
  judge(p);
  return fs.realpathSync.native(p);
}

/**
 * fs.readFileSync for a path a project can name, judged, read through its descriptor after its fstat says it is a
 * regular file (EISDIR for a folder, NotRegularFileError for a pipe, a socket or a device).
 */
export function projectReadFileSync(p: string): Buffer;
export function projectReadFileSync(p: string, encoding: BufferEncoding | { encoding: BufferEncoding }): string;
export function projectReadFileSync(p: string, encoding?: BufferEncoding | { encoding: BufferEncoding }): string | Buffer {
  judge(p);
  const bytes = readRegularFile(p);
  const enc = typeof encoding === "string" ? encoding : encoding?.encoding;
  return enc ? bytes.toString(enc) : bytes;
}

/** The first `bytes` bytes of a regular file a project can name, judged (a lockfile's header). */
export function projectReadHead(p: string, bytes: number): Buffer {
  judge(p);
  return readRegularFile(p, Number.POSITIVE_INFINITY, bytes);
}

/** fs.promises.stat, judged. */
export async function projectStat(p: string): Promise<fs.Stats> {
  judge(p);
  return fs.promises.stat(p);
}

/** fs.promises.readFile(p, encoding), judged, read through its descriptor after its fstat says it is a regular file. */
export async function projectReadFile(p: string, encoding: BufferEncoding): Promise<string> {
  judge(p);
  const handle = await fs.promises.open(p, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOCTTY ?? 0));
  try {
    const st = await handle.stat();
    if (st.isDirectory()) throw Object.assign(new Error(`EISDIR: illegal operation on a directory, read '${p}'`), { code: "EISDIR", syscall: "read", path: p });
    if (!st.isFile()) throw new NotRegularFileError(p);
    return await handle.readFile({ encoding });
  } finally {
    await handle.close();
  }
}
