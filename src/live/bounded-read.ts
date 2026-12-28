// SPDX-License-Identifier: Apache-2.0
/**
 * A size cap on the lockfiles and manifests the server reads.
 *
 * They are read whole and synchronously, and a JSON lockfile is parsed in one
 * call, so a file of several hundred megabytes in a scanned repository held
 * the event loop for seconds and could exhaust the heap: the server stopped
 * answering, or died, for every project (audit 2026-11-11, M4). The largest
 * real lockfiles measured are tens of megabytes (a pnpm-lock.yaml of a large
 * monorepo); MAX_LOCKFILE_BYTES leaves room above that.
 *
 * The cap is applied by readTextFile (text-file.ts), the one reader for these files.
 *
 * A file over the cap is not read and is REPORTED: the resolution that would
 * have read it returns a lockfile problem, which every tool prints as
 * UNREADABLE with "its dependencies were not checked". It is never a silent
 * skip and never a clean result.
 *
 * FOURDA_MAX_LOCKFILE_BYTES overrides the default (tests).
 */

import * as path from "node:path";
import { projectStatSync } from "../project-fs.js";

const DEFAULT_MAX_LOCKFILE_BYTES = 64 * 1024 * 1024;

const KB = 1024;
const MB = 1024 * KB;

/**
 * The files whose reader parses them in one go, each with a bound of its own: at it the reading holds the server for
 * about a second (measured 2026-12-28 with files made of nothing but entries, the densest there can be), where one of
 * 10 MB held it for 6 s and more. The largest of each kind in 23 checked-out repositories beside it. The npm lockfiles
 * are read in steps and keep the bound above. (Fields, so that a test can lower one.)
 */
export const MOST_BYTES = {
  /** requirements and constraints files: 1.7 KB; one that pins 2,000 packages with 12 hashes each is about 2 MB. */
  requirements: 2 * MB,
  /** poetry.lock, uv.lock, pdm.lock, Pipfile.lock, Cargo.lock: 1.1 MB (InvokeAI's uv.lock). */
  lock: 6 * MB,
  /** Cargo.toml: 28 KB (pnpm's). */
  cargo: 256 * KB,
  /** pyproject.toml and Pipfile: 57 KB (InvokeAI's). */
  python: 512 * KB,
  /** package.json: 19 KB (a Babel package). */
  npm: 2 * MB,
  /** go.mod and go.work: 9 KB. */
  go: MB,
};
const KIND: ReadonlyArray<[RegExp, keyof typeof MOST_BYTES]> = [
  [/\.(?:txt|in)$/i, "requirements"],
  [/^(?:poetry|uv|pdm|Pipfile|Cargo)\.lock$/i, "lock"],
  [/^Cargo\.toml$/i, "cargo"],
  [/^(?:pyproject\.toml|Pipfile)$/i, "python"],
  [/^package\.json$/i, "npm"],
  [/^go\.(?:mod|work)$/i, "go"],
];

/** The most bytes read of `file`, by its name. */
export function maxLockfileBytes(file: string): number {
  const raw = Number(process.env.FOURDA_MAX_LOCKFILE_BYTES);
  const most = Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_MAX_LOCKFILE_BYTES;
  const name = path.basename(file);
  const kind = KIND.find(([pattern]) => pattern.test(name));
  return kind ? Math.min(most, MOST_BYTES[kind[1]]) : most;
}

/** "81.2 MB", or kilobytes below one megabyte. */
function sizeText(bytes: number): string {
  return bytes >= 1024 * 1024 ? `${(bytes / (1024 * 1024)).toFixed(1)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

/** The words for a file over the cap, for a lockfile problem. */
export function tooLargeText(bytes: number, file: string): string {
  return `is ${sizeText(bytes)}, over the ${sizeText(maxLockfileBytes(file))} this server reads in one ${KIND.some(([pattern]) => pattern.test(path.basename(file))) ? "file of its kind" : "lockfile or manifest"}, so it was not read`;
}

/** The file's size when it is over the cap; null when it is within it or cannot be stat'ed. */
export function oversize(file: string): number | null {
  try {
    const { size } = projectStatSync(file);
    return size > maxLockfileBytes(file) ? size : null;
  } catch {
    return null;
  }
}
