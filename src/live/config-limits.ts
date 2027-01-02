// SPDX-License-Identifier: Apache-2.0
/**
 * Bounds on what the private-name rules read of one registry configuration file (review 8 of the privacy
 * code, 2026-12-21), and a scanner for the URLs in a line that is linear in its length.
 *
 * The rules are read synchronously before any tool answers, so a reader that is superlinear in its input
 * makes every tool wait: the net's URL pattern took 5.2 s on one 50,000-character `.npmrc` line (6.7.2:
 * 28 ms), the YAML reader 5.4 s on a 2,000-line indentation staircase, and a `.yarnrc.yml` of nested flow
 * brackets overflowed the stack, which left the server with an empty rule set (review 8, the MAJOR and B7).
 *
 * Every scan is linear now, and past each bound below a file is not read further: the ecosystem it
 * governs is treated as having a registry that is not public (its names are withheld, never sent), and
 * the reason says which bound. Real configuration files are far inside every one of them.
 */

import * as fs from "node:fs";
import { projectOpendirSync } from "../project-fs.js";
import { fileSignature } from "./file-signature.js";
import { type FolderListing, listedName } from "./folder-listing.js";

/** A registry configuration file larger than this (in characters, about bytes) is not read. */
export const MAX_CONFIG_BYTES = 4 * 1024 * 1024;

/** A line longer than this (characters) in a registry configuration file: the file is not read. A CA bundle on one line is far shorter. */
export const MAX_CONFIG_LINE = 256 * 1024;

/** Nesting deeper than this (YAML blocks or flow brackets, TOML inline tables and arrays): the file is not read. */
export const MAX_CONFIG_NESTING = 32;

/** Configuration files one names another through (npm's `userconfig=`, `globalconfig=`, `prefix=`): at most this many deep. */
export const MAX_CONFIG_CHAIN = 8;

/** A TOML key or table header longer than this (characters): the file is not read. Each key below a header is looked up by the header and itself, so a file of long headers took time by the square of its length. */
export const MAX_CONFIG_KEY = 1024;

const sizeText = (n: number): string => n.toLocaleString("en-US");

/** The words for each bound, completing "<file> ...". */
export const BOUND_WORDS = {
  size: `is larger than ${MAX_CONFIG_BYTES / (1024 * 1024)} MB, the most this server reads of a registry configuration file, so it was not read`,
  line: `has a line longer than ${sizeText(MAX_CONFIG_LINE)} characters, the longest this server reads in a registry configuration file, so it was not read`,
  nesting: `nests deeper than ${MAX_CONFIG_NESTING} levels, the deepest this server reads in a registry configuration file, so it was not read`,
  key: `has a key or a table header longer than ${sizeText(MAX_CONFIG_KEY)} characters, the longest this server reads in a registry configuration file, so it was not read`,
  chain: `names a configuration file more than ${MAX_CONFIG_CHAIN} files deep (userconfig=, globalconfig=, prefix=), the most this server follows, so that file was not read`,
} as const;

/** Why a configuration file's text is past the size or line bound (BOUND_WORDS), or null. One pass. */
export function configTextBound(text: string): string | null {
  if (text.length > MAX_CONFIG_BYTES) return BOUND_WORDS.size;
  let start = 0;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text.charCodeAt(i) : 10;
    if (c === 10 || c === 13) {
      if (i - start > MAX_CONFIG_LINE) return BOUND_WORDS.line;
      start = i + 1;
    }
  }
  return null;
}

/**
 * The names of at most `limit` child folders (or links) of `folder`, listed entry by entry, and no more than
 * `limit * 4` entries looked at: a folder can hold tens of thousands of entries, and listing them all costs a
 * read of every one (the private-name rules look for virtual environments this way). Empty when the folder
 * cannot be listed. Reads no file's contents.
 */
export function childFolders(folder: string, limit: number): string[] {
  const names: string[] = [];
  let handle: fs.Dir | null = null;
  try {
    handle = projectOpendirSync(folder);
    for (let e = handle.readSync(), seen = 0; e !== null && names.length < limit && seen < limit * 4; e = handle.readSync(), seen++) {
      if (e.isDirectory() || e.isSymbolicLink()) names.push(e.name);
    }
  } catch {
    // Not a folder this process can list: nothing in it is known.
  } finally {
    try {
      handle?.closeSync();
    } catch {
      // Already closed.
    }
  }
  return names;
}

/** A scheme character after its first letter: a letter, a digit, `+`, `.` or `-`. */
const isSchemeChar = (c: number): boolean => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 43 || c === 46 || c === 45;
const isLetter = (c: number): boolean => (c >= 97 && c <= 122) || (c >= 65 && c <= 90);

/** JavaScript's `\s`: the characters a `\s` in a regular expression matches. */
const JS_SPACE = new Set([0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x20, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000, 0xfeff]);
export const isJsSpace = (c: number): boolean => JS_SPACE.has(c) || (c >= 0x2000 && c <= 0x200a);

/**
 * Every URL-like token of `line`, as the global regular expression `/[A-Za-z][A-Za-z0-9+.-]*:\/\/[^<stops>]*\/g`
 * finds them (a scheme that starts with a letter, `://`, then up to a character `stop` accepts), in time
 * linear in the line: the expression itself tried every start of a run of scheme characters and walked the
 * run to its end, which is quadratic in a long run (review 8, the MAJOR).
 */
export function urlTokens(line: string, stop: (code: number) => boolean): Array<{ at: number; url: string }> {
  const out: Array<{ at: number; url: string }> = [];
  let from = 0;
  for (let i = line.indexOf("://", from); i >= 0; i = line.indexOf("://", from)) {
    // The scheme: the run of scheme characters before `://` (none before the last token's end), from its first letter.
    let s = i;
    while (s > from && isSchemeChar(line.charCodeAt(s - 1))) s--;
    while (s < i && !isLetter(line.charCodeAt(s))) s++;
    if (s === i) {
      from = i + 1;
      continue;
    }
    let e = i + 3;
    while (e < line.length && !stop(line.charCodeAt(e))) e++;
    out.push({ at: s, url: line.slice(s, e) });
    from = e;
  }
  return out;
}

/** `text` without every maximal run of word characters and `-` that holds `publish` (any case): `/[\w-]*publish[\w-]*\/gi`, in one pass. */
export function withoutPublishWords(text: string): string {
  const lower = text.toLowerCase();
  if (!lower.includes("publish")) return text;
  // `[\w-]`: a letter, a digit, `_` or `-`.
  const word = (c: number) => (c >= 97 && c <= 122) || (c >= 65 && c <= 90) || (c >= 48 && c <= 57) || c === 95 || c === 45;
  let out = "";
  let i = 0;
  while (i < text.length) {
    if (word(text.charCodeAt(i))) {
      let j = i;
      while (j < text.length && word(text.charCodeAt(j))) j++;
      if (!lower.slice(i, j).includes("publish")) out += text.slice(i, j);
      i = j;
    } else {
      out += text[i];
      i++;
    }
  }
  return out;
}

/**
 * `most`: the entries of a folder listed for one reading; past it the folder is asked name by name. `settledMs`: a folder
 * changed less than this ago may change again under the same time (a Linux clock tick is 4 ms), so it is asked name by name
 * too. Fields, so that a test can set them.
 */
export const FOLDER_LISTED = { most: 4096, settledMs: 100 };

/** What is in a folder of the project (folder-listing.ts), or null where that is not certain. */
export function folderListing(dir: string): FolderListing | null {
  try {
    const signature = fileSignature(dir);
    // Its times are the first part and, of a folder, the last; a folder that is not there or not followed has none.
    const parts = signature.split(":");
    if (parts.length !== 4 || ![parts[0], parts[3]].every((time) => Math.abs(Date.now() - Number(time)) > FOLDER_LISTED.settledMs)) return null;
    const names = new Set<string>();
    const entries = projectOpendirSync(dir);
    try {
      for (let e = entries.readSync(), n = 0; e !== null; e = entries.readSync()) {
        if (++n > FOLDER_LISTED.most) return null;
        names.add(listedName(e.name));
      }
    } finally {
      entries.closeSync();
    }
    return { signature, names };
  } catch {
    return null;
  }
}
