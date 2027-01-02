// SPDX-License-Identifier: Apache-2.0
/**
 * The names of a folder's entries, compared as its file system finds a file by name.
 *
 * On Windows and macOS a file is found whatever the letter case of its name: npm reads the registry of a `.NPMRC` there.
 * On Linux `.NPMRC` is another file, which npm does not read. A listing gives the names as they were written, so one that
 * is compared letter by letter misses the first (review C2 of 2026-12-27, letter case; in 6.7.2 too). The platform is a
 * parameter: a test holds the rule of each system on every system.
 */

/** `name` as the file system tells it from another in the same folder. */
export const fileNameKey = (name: string, platform: NodeJS.Platform = process.platform): string => (platform === "win32" || platform === "darwin" ? name.toLowerCase() : name);

/** Whether a folder's entries (`names`) hold a file that opens under one of `wanted`. */
export function holdsFile(names: readonly string[], wanted: ReadonlySet<string>, platform: NodeJS.Platform = process.platform): boolean {
  const keys = new Set([...wanted].map((w) => fileNameKey(w, platform)));
  return names.some((n) => keys.has(fileNameKey(n, platform)));
}
