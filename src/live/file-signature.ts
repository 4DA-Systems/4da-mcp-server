// SPDX-License-Identifier: Apache-2.0
/**
 * A cheap identity for a file at one moment, so the live layer can notice a
 * change with stat calls alone: "absent", or mtime + size + inode, and for a
 * folder (and, when asked, a file) the change time too.
 *
 * The inode matters for node_modules. npm packs every tarball file with one
 * fixed mtime, and pnpm swaps a package version by re-pointing a link at a
 * different store file, so two versions can share an mtime. They cannot share
 * an inode.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { pathTextReach, refusedLinkOnPath } from "../path-links.js";
import { listedAbsent, listedSignature } from "./folder-listing.js";

export type FileSignature = string;

export const ABSENT: FileSignature = "absent";
/** The signature of a file that was read in two states (or may have been): no file has it, so what was read counts as changed. */
export const MOVED: FileSignature = "moved";

/** Whether a signature taken without the change time is a folder's, which has it always. */
export const ofFolder = (signature: FileSignature): boolean => !signature.startsWith("link:") && signature.split(":").length === 4;

/** Whether `file` has the signature `recorded` still, taken as it was recorded: with the change time when it has it (four parts). */
export const asRecorded = (file: string, recorded: FileSignature): boolean => fileSignature(file, recorded.split(":").length === 4) === recorded;

/** Whether two signatures say the same of a file, as far as both say it: only one may have the change time. */
const agree = (a: FileSignature, b: FileSignature): boolean => a === b || a.startsWith(`${b}:`) || b.startsWith(`${a}:`);

/**
 * Records `signature` for `file`, read (again) for what `snapshot` stands for. Never in place of another one: the file then
 * changed between two readings of it, and with the later signature alone the first was taken for one of the file as it is now
 * (a Cargo member's manifest: the names a crate had dropped stayed, and were sent; review of 2026-12-31, S1).
 */
export function recordSignature(snapshot: Map<string, FileSignature>, file: string, signature: FileSignature): void {
  const before = snapshot.get(file);
  if (before === undefined || (agree(before, signature) && signature.length > before.length)) snapshot.set(file, signature);
  else if (!agree(before, signature)) snapshot.set(file, MOVED);
}

/**
 * `withChange`: the change time as well, for a file whose rewrite must be seen even when its size stays and its
 * modification time is set back (a private-package rule file). A folder always has it: an entry added and the
 * folder's time then set back (an archive extracted with stored times, `touch -r`) left mtime, size and inode as they
 * were, and the new entry was never seen (review 19, F2). The same stat call; reading or listing a folder or a file
 * leaves its change time (Windows NTFS and Linux, Node 22 to 26: measured). Files in general keep the three: pnpm's
 * store files gain a change time with every hard link another project makes.
 */
export function fileSignature(filePath: string, withChange = false): FileSignature {
  const kept = looks?.get(filePath);
  const [plain, whole] = kept ?? lookAt(filePath);
  if (looks && !kept) looks.set(filePath, [plain, whole]);
  return withChange ? whole : plain;
}

/** The looks of the check that runs (oneLookEach), by path: the signature, and with the change time. */
let looks: Map<string, readonly [FileSignature, FileSignature]> | null = null;

/**
 * `check` (synchronous, and one that only asks whether anything changed) with one look at the disk for each path, however many
 * lists hold it: a manifest is among the files the walk read and among its group's.
 */
export function oneLookEach<T>(check: () => T): T {
  const before = looks;
  looks = before ?? new Map();
  try {
    return check();
  } finally {
    looks = before;
  }
}

function lookAt(filePath: string): readonly [FileSignature, FileSignature] {
  const both = (signature: FileSignature) => [signature, signature] as const;
  // In a reading that listed the folders it asks about (folder-listing.ts): no look at the disk for what is not in them.
  const before = listedSignature(filePath);
  if (before !== null) return both(before);
  if (listedAbsent(filePath)) return both(ABSENT);
  try {
    // A link is followed only when its target, as its text says, is on this machine (audit 2026-12-22, path-links.ts):
    // a link to a network path is signed by its target text, so a change of target is still seen, and nothing is opened.
    // The path's own text first: one that is itself a share would be opened by the lstat below.
    if (pathTextReach(filePath)) return both(`link:${filePath}`);
    const folder = refusedLinkOnPath(path.dirname(filePath));
    if (folder) return both(`link:${folder.target}`);
    const own = fs.lstatSync(filePath);
    if (own.isSymbolicLink()) {
      const refused = refusedLinkOnPath(filePath, { below: path.dirname(filePath) });
      if (refused) return both(`link:${refused.target}`);
    }
    const s = own.isSymbolicLink() ? fs.statSync(filePath) : own;
    const plain = `${s.mtimeMs}:${s.size}:${s.ino}`;
    const whole = `${plain}:${s.ctimeMs}`;
    return [s.isDirectory() ? whole : plain, whole];
  } catch {
    return both(ABSENT);
  }
}

/** The size a signature recorded; 0 for an absent file or a link that is not followed. */
export function signatureSize(signature: FileSignature | undefined): number {
  const size = Number(signature?.split(":")[1]);
  return Number.isFinite(size) ? size : 0;
}

/** The modification time a signature recorded, or null for an absent file. */
export function signatureMtime(signature: FileSignature | undefined): number | null {
  if (!signature || signature === ABSENT) return null;
  const mtime = Number(signature.split(":")[0]);
  return Number.isFinite(mtime) ? mtime : null;
}

/**
 * The signature of the directory each absent path of a snapshot is in, taken before the paths
 * themselves. A file cannot appear in a directory without changing the directory's own mtime
 * (creation, rename and deletion all rewrite the directory entry), so while that signature holds,
 * none of the absent paths in it can have appeared, and they need no stat of their own. Most of a
 * project's watched paths are candidates that are not there (five npm lockfile names, a dozen
 * private-rule files per directory): one stat per directory replaces one per candidate.
 */
const absentDirs = new WeakMap<Map<string, FileSignature>, Map<string, FileSignature>>();

/** Signatures for a set of paths, taken now; `withChange`: the files' change time too (fileSignature). */
export function signatureMap(paths: Iterable<string>, withChange = false): Map<string, FileSignature> {
  const list = [...paths];
  const dirs = new Map<string, FileSignature>();
  for (const p of list) {
    const dir = path.dirname(p);
    if (!dirs.has(dir)) dirs.set(dir, fileSignature(dir));
  }
  const out = new Map<string, FileSignature>();
  for (const p of list) out.set(p, fileSignature(p, withChange));
  absentDirs.set(out, dirs);
  return out;
}

/**
 * Adds `seen` (paths a reading opened or looked for, each with its signature from before) to `snapshot`, but for those it
 * holds: those have to say the same of it (recordSignature). One that was not there is watched by its folder's signature too, as in signatureMap: many names looked for in one
 * folder cost one look at the disk. That signature is taken now, so the name is looked at once more after it: one that
 * appeared meanwhile reads as a change. Gives how many looks they cost a later call.
 */
export function addSignatures(snapshot: Map<string, FileSignature>, seen: ReadonlyMap<string, FileSignature>): number {
  const dirs = absentDirs.get(snapshot) ?? new Map<string, FileSignature>();
  absentDirs.set(snapshot, dirs);
  let looks = 0;
  for (const [p, recorded] of seen) {
    if (snapshot.has(p)) {
      recordSignature(snapshot, p, recorded);
      continue;
    }
    snapshot.set(p, recorded);
    const dir = path.dirname(p);
    if (recorded !== ABSENT) looks++;
    else if (!dirs.has(dir)) {
      looks++;
      dirs.set(dir, fileSignature(dir));
    }
    // What is there after all has a signature of its own, which is not the recorded one: its folder's must not hide it.
    if (recorded === ABSENT && fileSignature(p) !== ABSENT) dirs.set(dir, ABSENT);
  }
  return looks;
}

/**
 * True when any recorded file changed, appeared, or disappeared since its signature was taken. An
 * absent file whose directory signature (recorded with the snapshot) still holds is not stat'ed.
 */
export function anySignatureChanged(snapshot: Map<string, FileSignature>): boolean {
  const dirs = absentDirs.get(snapshot);
  const dirHolds = new Map<string, boolean>();
  const unchangedDir = (dir: string): boolean => {
    const recorded = dirs?.get(dir);
    if (recorded === undefined || recorded === ABSENT) return false;
    let holds = dirHolds.get(dir);
    if (holds === undefined) dirHolds.set(dir, (holds = fileSignature(dir) === recorded));
    return holds;
  };
  for (const [p, recorded] of snapshot) {
    if (recorded === ABSENT && unchangedDir(path.dirname(p))) continue;
    // Taken again as it was recorded: with the change time when the recording has it (four parts).
    if (fileSignature(p, recorded.split(":").length === 4) !== recorded) return true;
  }
  return false;
}
