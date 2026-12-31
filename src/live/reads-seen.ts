// SPDX-License-Identifier: Apache-2.0
/**
 * The paths a reading opened or looked for, there or not, each with its signature from before it was opened, noted by the
 * functions every reading of a project goes through (project-fs.ts, text-file.ts). What a privacy decision was read from
 * is watched by this record and not by a list each reader keeps: the manifests of npm workspace members were read and on
 * no list, and a private git dependency written into one while the server ran was looked up until a restart (fourth
 * review of the readers, 2026-12-28, I3; in 6.7.2 too).
 */

import * as path from "node:path";
import { asRecorded, fileSignature, MOVED, type FileSignature } from "./file-signature.js";
import type { Steps } from "./yield-point.js";

let seen: Map<string, FileSignature> | null = null;
/** How a path that `seen` holds, and one it does not, is taken: see ReadsAgain. */
let again: ReadsAgain = "first";
/**
 * `first`: the first reading of a project's files, each noted with its signature from before it. `again`: files read before are
 * read once more, for something else. One that is not as it was then gives its two answers in two states, and back as it was
 * nothing would say so: it is marked MOVED, and new ones are noted. `only`: the same, with none noted.
 */
export type ReadsAgain = "first" | "again" | "only";
/** The project the reading is of. */
let project = "";
/** In an installed package or git's own folder: of the project, and not of the path it lies at (one opened in a node_modules is a project too). */
const INSTALLED = /(?:^|[\\/])(?:node_modules|\.git)(?:[\\/]|$)/;

/** Note a path a reading is about to open, list or look for. Not one in node_modules (the install state watches what it reads) or .git. */
export function noteRead(file: string): void {
  if (!seen) return;
  const at = path.resolve(file);
  if (again !== "first") {
    const recorded = seen.get(at);
    if (recorded !== undefined && recorded !== MOVED && !asRecorded(at, recorded)) seen.set(at, MOVED);
    if (again === "only") return;
  }
  if (!seen.has(at) && !(INSTALLED.test(at) && INSTALLED.test(path.relative(project, at)))) seen.set(at, fileSignature(at));
}

/** `run` (synchronous), a reading of the project in `root`, with every path it opens or looks for that `into` does not hold yet added to it. */
export function withReadsNoted<T>(root: string, into: Map<string, FileSignature>, run: () => T, mode: ReadsAgain = "first"): T {
  const before = [seen, project, again] as const;
  seen = into;
  again = mode;
  project = path.resolve(root);
  try {
    return run();
  } finally {
    [seen, project, again] = before;
  }
}

/** withReadsNoted for work in steps: what other work reads while these pause is not noted. */
export function* notingReads<T>(root: string, into: Map<string, FileSignature>, steps: Steps<T>, mode: ReadsAgain = "first"): Steps<T> {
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
