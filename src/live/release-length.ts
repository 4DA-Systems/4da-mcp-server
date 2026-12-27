// SPDX-License-Identifier: Apache-2.0
/**
 * A locked version or a package name too long to be a release of any registry.
 *
 * A lockfile is a file of the repository, and what it writes was written on whole: 300 locked
 * versions of 40,000 characters made a scan of 2.65 MB, and three of 4 MB each one of 24 MB, with
 * 14 s in which the server answered nothing else (review of 2026-12-27, finding 4). Such an entry is
 * not read: no row, nothing sent for it, and the lockfile is said to be read with entries skipped
 * (LockfileProblem.skipped), which every tool counts among what was NOT CHECKED. Applied where a
 * directory's read arrives (resolution.ts), behind every lockfile reader.
 */

import type { LockfileProblem, VersionSource } from "./lockfile-types.js";

/** The longest version and the longest name read from a lockfile, in characters. */
export const MAX_VERSION_LENGTH = 256;
export const MAX_NAME_LENGTH = 512;
/** What is written of a longer one, before its length. */
const SHOWN = 80;
/** Skipped entries named in the problem's words; the rest are counted. */
const NAMED = 3;

export const nameTooLong = (name: string): boolean => name.length > MAX_NAME_LENGTH;
export const versionTooLong = (version: string | null | undefined): boolean => typeof version === "string" && version.length > MAX_VERSION_LENGTH;

/** `text`, or its first 80 characters and its length when it is over `most`: "1.0.0-a.a... (40,000 characters)". */
export function cutText(text: string, most: number): string {
  // Not a slice of the long text: a slice keeps the whole of it in memory (V8 sliced strings).
  return text.length <= most ? text : `${Buffer.from(text.slice(0, SHOWN), "utf16le").toString("utf16le")}... (${text.length.toLocaleString("en-US")} characters)`;
}

const shownEntry = (name: string, version: string | null) => `${cutText(name, MAX_NAME_LENGTH)}${version === null ? "" : ` ${cutText(version, MAX_VERSION_LENGTH)}`}`;

/** What one read left out: the names no registry release is known for here any more. */
export interface SkippedReleases {
  read: VersionSource;
  /** The lockfile's names that resolve to an entry that was not read: a declared one gets no row, so no lookup. */
  names: ReadonlySet<string>;
}

/** The same read without the entries whose version or name no registry has, and with the problem that says so. A read with none is returned as it is. */
export function withoutUnreadableReleases(read: VersionSource, ecosystem: string): SkippedReleases {
  const skipped = new Map<string, { name: string; version: string | null }>();
  const bad = (name: string, version: string | null) => {
    if (!nameTooLong(name) && !versionTooLong(version)) return false;
    skipped.set(`${name}\0${version ?? ""}`, { name, version });
    return true;
  };
  const instances = read.instances.filter((i) => !bad(i.name, i.version));
  const versions = [...read.versions].filter(([name, version]) => !bad(name, version));
  const declared = read.declared?.filter((d) => !bad(d.name, d.version));
  const uncheckable = read.uncheckable?.map((u) => (nameTooLong(u.name) || versionTooLong(u.version) ? { ...u, name: cutText(u.name, MAX_NAME_LENGTH), version: u.version === null ? null : cutText(u.version, MAX_VERSION_LENGTH) } : u));
  const cut = read.uncheckable?.some((u, i) => u !== uncheckable![i]) === true;
  if (skipped.size === 0) return { read: cut ? { ...read, uncheckable } : read, names: new Set() };
  // A declared name that resolved to a skipped entry gets no direct row; its other copies, when there are any, stay in the audit.
  const kept = new Map(versions);
  const names = new Set([...skipped.values()].map((s) => s.name).filter((name) => !kept.has(name)));
  const all = [...skipped.values()];
  const n = all.length;
  const listed = `${all.slice(0, NAMED).map((s) => shownEntry(s.name, s.version)).join(", ")}${n > NAMED ? ` and ${(n - NAMED).toLocaleString("en-US")} more` : ""}`;
  const problem: LockfileProblem = {
    file: read.source ?? "",
    skipped: n,
    ecosystem,
    error: `${n.toLocaleString("en-US")} entr${n === 1 ? "y was" : "ies were"} NOT CHECKED: ${n === 1 ? "its" : "their"} version is over ${MAX_VERSION_LENGTH} characters or ${n === 1 ? "its" : "their"} name over ${MAX_NAME_LENGTH}, which no registry release has, so nothing was looked up for ${n === 1 ? "it" : "them"} (${listed}); regenerate the lockfile`,
  };
  return {
    read: {
      ...read,
      instances,
      versions: kept,
      ...(declared ? { declared } : {}),
      ...(uncheckable ? { uncheckable } : {}),
      problems: [...(read.problems ?? []), problem],
    },
    names,
  };
}
