// SPDX-License-Identifier: Apache-2.0
/**
 * A pyproject.toml below the project's root, with no lockfile beside it, that was not read: which names it could make
 * private (third review of the readers, 2026-12-28, H3). One that reads is a group of its own (unlockedPythonGroups), and
 * the rules read its index settings there; one that does not read made no group, and its folder's private index was seen
 * by nobody. In 6.7.2 only a file whose bytes decode to NUL characters was held (it read as a manifest that declares
 * nothing, and its folder as a group whose settings file could not be read); one with a merge conflict was not.
 */

import * as path from "node:path";
import { tomlSyntaxProblem } from "./lockfile-parsers.js";
import { declaredMirror, publicMirrorHosts, pythonTomlSettings } from "./private-configs.js";
import { tomlTable } from "../project-manifests.js";
import { mayNameSource } from "./hidden-source.js";
import { hostOf } from "./private-hosts.js";
import { pyprojectManifestPrivate, type PrivateIndexEntry } from "./private-packages.js";
import { isMergeConflictError, readTextFile } from "./text-file.js";
import { isConflictSide, isOpenConflict, openConflictReason } from "./conflict-sides.js";
import { mayNameIndex, rawReadings, unreadFileEntry, unreadPart } from "./unread-file.js";

/** Whether one of the readings of a damaged pyproject.toml could give a package or an index a place of its own. */
function mayHoldSource(bytes: Buffer): boolean {
  for (const text of rawReadings(bytes)) if (mayNameSource(text, "python")) return true;
  return false;
}

/** What one whole text of a pyproject.toml makes private: names, and an index any name may come from (as an answer shows it). Null when it is not read whole. */
function manifestSources(file: string, text: string): { entries: PrivateIndexEntry[]; index: string | null } | null {
  if (tomlSyntaxProblem(text) !== null) return null;
  try {
    const { settings, unread } = pythonTomlSettings(text, "pyproject");
    if (unread !== null) return null;
    const entries: PrivateIndexEntry[] = pyprojectManifestPrivate(text).map((p) => ({ name: p.name, version: null, registry: p.registry, file, ...(p.local ? { local: true as const } : {}) }));
    // The project's own name is local code, as in a manifest that is read (manifestPrivateSources).
    const own = /^name\s*=\s*["']([^"']+)["']/m.exec(tomlTable(text, "project") ?? tomlTable(text, "tool.poetry") ?? "")?.[1];
    if (own) entries.push({ name: own, version: null, registry: "this project's own package (pyproject.toml)", file, local: true, at: path.dirname(file) });
    const mirrors = publicMirrorHosts(process.env);
    const setting = settings.find((s) => !declaredMirror(s.url, mirrors));
    const host = setting ? hostOf(setting.url) : null;
    return { entries, index: setting ? (host ? `https://${host}` : "an index that may not be public") : null };
  } catch {
    return null;
  }
}

/**
 * What the pyproject.toml `file` makes private: `entries`, the names; `unread`, set when any PyPI name may be. A merge
 * conflict whose blocks are all closed is read as two manifests, and what either names is in force. One that cannot be taken
 * apart so makes every name unknown, as a package.json does: a direct reference in it (`name @ git+https://...`) is named by
 * no word an index is. Any other file that was not read withholds when its raw bytes hold such a word, or when this
 * server does not have them. `whole`: it was read, and `unread` is the index it names and nothing else. `says`: its text, or each
 * side of its conflict, was read whole, whatever it names. `held`: a lockfile above holds its project, so it is no group, whose names are
 * withheld while it is damaged. It is judged as a damaged group's is (hidden-source.ts), not by the words of an index: they missed `hg+`,
 * `zq-a.git =`, `-e file:` and `{root:uri}` (review of 2027-01-01, H1, H3), and are in every `Repository = "https://github.com/..."`.
 */
export function unreadPyprojectSources(file: string, held = false): { entries: PrivateIndexEntry[]; unread: PrivateIndexEntry | null; whole?: true; says?: true } {
  const nothing = { entries: [], unread: null };
  let texts: readonly string[];
  let bytes: Buffer;
  let why: string;
  let open = false;
  try {
    // It reads now (it was edited since the walk listed it): one text, judged the same way until the next walk makes it a group.
    texts = [readTextFile(file)];
    bytes = Buffer.from(texts[0], "utf8");
    open = isConflictSide(file) || isOpenConflict(file);
    why = open ? "holds git merge-conflict markers" : "is not TOML this server reads";
  } catch (error) {
    const part = unreadPart(error);
    if (part.kind === "nothing") return nothing;
    const message = error instanceof Error ? error.message : "";
    why = message.startsWith(`${file} `) ? message.slice(file.length + 1) : "could not be read";
    if (isMergeConflictError(error)) open = true;
    if (part.kind === "unknown") return { entries: [], unread: unreadFileEntry(file, why) };
    bytes = part.bytes;
    texts = part.kind === "sides" ? part.sides : [];
  }
  const read = texts.map((text) => manifestSources(file, text));
  if (read.length > 0 && read.every((r) => r !== null)) {
    const index = read.find((r) => r.index !== null)?.index ?? null;
    const parted = read.length > 1 || open;
    const says = parted ? `${why}, and one of its sides names ${index}` : `names ${index}`;
    return { entries: read.flatMap((r) => r.entries), unread: index === null ? null : unreadFileEntry(file, says), ...(index !== null && !parted ? { whole: true as const } : {}), says: true };
  }
  if (open) return { entries: [], unread: unreadFileEntry(file, openConflictReason("pyproject.toml")) };
  // Part of it overwritten (a run of NULs, as after a power cut): what stood there is not known. (Its private dependency was sent: review
  // of 2027-01-01, B3; 6.7.2 withholds for any such file. A mark or a line in UTF-16 at its end is no run: nothing is lost.)
  return bytes.includes("\0\0\0\0") || (held ? mayHoldSource(bytes) : mayNameIndex(bytes)) ? { entries: [], unread: unreadFileEntry(file, why) } : nothing;
}
