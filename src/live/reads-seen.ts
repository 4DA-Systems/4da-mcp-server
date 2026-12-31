// SPDX-License-Identifier: Apache-2.0
/**
 * The paths a reading opened or looked for, there or not, each with its signature from before it was opened, noted by the
 * functions every reading of a project goes through (project-fs.ts, text-file.ts). What a privacy decision was read from
 * is watched by this record and not by a list each reader keeps: the manifests of npm workspace members were read and on
 * no list, and a private git dependency written into one while the server ran was looked up until a restart (fourth
 * review of the readers, 2026-12-28, I3; in 6.7.2 too).
 */

import * as path from "node:path";
import { ABSENT, asRecorded, fileSignature, MOVED, recordSignature, type FileSignature } from "./file-signature.js";
import type { Steps } from "./yield-point.js";

let seen: Map<string, FileSignature> | null = null;
/** Whether a path `seen` does not hold is added to it: see ReadsNoted. */
let noted: ReadsNoted = "all";
/**
 * `all`: every path a reading looks at is noted, with its signature from before the first look. `known`: none is added (Cargo's
 * reader names its own files, and a lockfile read once more for its hosts is watched already). Either way every later look at a
 * path that is held has to find it as it was noted. Two looks that differ give answers in two states, and with the file back as
 * it was nothing would say so: it is marked MOVED, and what was read counts as changed.
 */
export type ReadsNoted = "all" | "known";
/** The project the reading is of. */
let project = "";
/** In an installed package or git's own folder: of the project, and not of the path it lies at (one opened in a node_modules is a project too). */
// (Git's own list of what it ignores is no part of either: the walk goes by it, as by a .gitignore.)
const INSTALLED = /(?:^|[\\/])(?:node_modules|\.git(?![\\/]info[\\/]exclude$))(?:[\\/]|$)/;

/** Note a path a reading is about to open, list or look for. Not one in node_modules (the install state watches what it reads) or .git. */
export function noteRead(file: string): void {
  if (!seen) return;
  const at = path.resolve(file);
  const recorded = seen.get(at);
  if (recorded !== undefined) {
    if (recorded !== MOVED && !asRecorded(at, recorded)) seen.set(at, MOVED);
  } else if (noted === "all" && !(INSTALLED.test(at) && INSTALLED.test(path.relative(project, at)))) seen.set(at, fileSignature(at));
}

/**
 * What a reading of its own inside this one noted (the names of one folder, inside the walk) is of this one too. The walk's record
 * was without every manifest the scan of a folder reads, and those say whether the folder is a project (2026-12-31).
 */
export function noteReads(inner: ReadonlyMap<string, FileSignature>): void {
  if (!seen) return;
  for (const [at, signature] of inner) if (noted === "all" || seen.has(at)) recordSignature(seen, at, signature);
}

/**
 * The look noteRead announced found nothing, where the signature taken for it says the path is there: it went away between the two.
 * A lockfile moved away for that moment and back was a project without one for good, and its private names were sent (review of
 * 2026-12-31, T1). `look` asks once more: a path that has a signature and is never found (a link that is not followed) did not move.
 */
export function noteMissing(file: string, look: () => boolean): void {
  if (!seen) return;
  const at = path.resolve(file);
  const recorded = seen.get(at);
  if (recorded === undefined || recorded === ABSENT || recorded === MOVED) return;
  if (!asRecorded(at, recorded) || look()) seen.set(at, MOVED);
}

/** `run` (synchronous), a reading of the project in `root`, with every path it opens or looks for that `into` does not hold yet added to it. */
export function withReadsNoted<T>(root: string, into: Map<string, FileSignature>, run: () => T, mode: ReadsNoted = "all"): T {
  const before = [seen, project, noted] as const;
  seen = into;
  noted = mode;
  project = path.resolve(root);
  try {
    return run();
  } finally {
    [seen, project, noted] = before;
  }
}

/** withReadsNoted for work in steps: what other work reads while these pause is not noted. */
export function* notingReads<T>(root: string, into: Map<string, FileSignature>, steps: Steps<T>, mode: ReadsNoted = "all"): Steps<T> {
  for (;;) {
    const step = withReadsNoted(root, into, () => steps.next(), mode);
    if (step.done) return step.value;
    yield step.value;
  }
}

/**
 * The most paths one group, or the reading of the manifests with no lockfile, watches beside its lockfiles (a field, so
 * that a test can lower it): each is a look at the disk in every later call. Past it an edit could go unseen, so no name
 * that is not installed is treated as public (the group's `unwatched`).
 */
export const WATCHED_READS = { most: 8_192 };
/** Why, completing "<file> ...". */
export const tooManyReads = (count: number): string => `belongs to a project whose package sources are read from ${count.toLocaleString("en-US")} files and folders, more than the ${WATCHED_READS.most.toLocaleString("en-US")} this server watches for a change, so what it takes from where may have changed since it was read`;
