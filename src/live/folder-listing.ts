// SPDX-License-Identifier: Apache-2.0
/**
 * What is NOT in a folder, known from one listing of it, for the length of one synchronous reading of the private-package
 * rules. Such a reading asks for some seventy names in every folder of the project, and in nearly every folder none is there:
 * asked one by one, 250 folders took 2.7 s, in which a ping waited (review of 2026-12-31, Y2).
 *
 * It answers one question, "is this name surely not there?". Whatever a listing cannot say for certain is asked of the disk
 * as before: a name that is listed under any spelling, one that is not plain text (a device, a short name, a stream), a path
 * with `..`, a folder that is not among those listed. Nothing is opened by an answer from here.
 *
 * A listing is as old as the reading. `signature` is the folder's from BEFORE it was listed, and the reading records that
 * one (fileSignature): a file written since is a change the next call sees, never one the record hides.
 */

import * as path from "node:path";

export interface FolderListing {
  signature: string;
  /** Every entry's name as `listedName` gives it. */
  names: ReadonlySet<string>;
}

let listed: ReadonlyMap<string, FolderListing> | null = null;

/** `run` (synchronous) with what `list` says of each of `folders`; null: that folder is asked name by name. */
export function withFoldersListed<T>(folders: readonly string[], list: (folder: string) => FolderListing | null, run: () => T): T {
  const before = listed;
  const mine = new Map<string, FolderListing>();
  for (const folder of new Set(folders.map((f) => path.resolve(f)))) {
    const got = list(folder);
    if (got) mine.set(folder, got);
  }
  listed = mine;
  try {
    return run();
  } finally {
    listed = before;
  }
}

/**
 * The plain name an entry may be found by. A file system that folds case finds `Pipfile` under `pipfile`, and one may find
 * a letter that folds to a plain one (the long s) or pass over a character that shows nothing (HFS+, a zero-width joiner).
 */
export const listedName = (name: string): string => name.normalize("NFKC").replace(/\p{Default_Ignorable_Code_Point}/gu, "").toLowerCase();

const PLAIN = /^[A-Za-z0-9._-]*[A-Za-z0-9_-]$/;
const DEVICE = /^(?:con|prn|aux|nul|com\d|lpt\d)(?:\.|$)/i;
/** How many folders above a name are looked for among the listed ones (`.cargo/config.toml`, `.venv/pip.ini`). */
const DEEP = 3;

/** Whether nothing is at `file`, by the listing of a folder it lies in. False: not known, ask the disk. */
export function listedAbsent(file: string): boolean {
  if (!listed || listed.size === 0 || /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(file)) return false;
  let at = path.resolve(file);
  for (let i = 0; i < DEEP; i++) {
    const name = path.basename(at);
    if (!PLAIN.test(name) || DEVICE.test(name)) return false;
    at = path.dirname(at);
    const folder = listed.get(at);
    if (folder) return !folder.names.has(name.toLowerCase());
  }
  return false;
}

/** The signature a listed folder had before it was listed, or null. */
export function listedSignature(folder: string): string | null {
  return listed?.get(path.resolve(folder))?.signature ?? null;
}
