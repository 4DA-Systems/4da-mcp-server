// SPDX-License-Identifier: Apache-2.0
/**
 * What a uv workspace root gives its members. uv takes the root's `[tool.uv.sources]` for each member that names no source of its
 * own for the package, so with the lockfile away a name the root takes from git was sent from the member (review of 2026-12-31,
 * Y2, Z2). Whom they count for was asked of uv itself (0.6.8, 2026-12-31): a folder with a pyproject.toml that `members` matches and
 * `exclude` does not. For no other folder below the root, one in a member included: taken for all of them, a public package that
 * `examples/` or `docs/` installs from PyPI was no longer checked (Z1).
 */

import * as path from "node:path";
import { workspaceSearchDirs } from "../project-tree.js";
import { projectExists } from "../project-fs.js";
import { ancestorsOf, insideDir, pyprojectManifestPrivate, tomlSegment } from "./private-packages.js";
import { segmentMatches } from "./js-manifests.js";
import { tomlPaths, tomlValueStrings } from "./registry-spellings.js";
import { readRuleFile } from "./text-file.js";

type Source = ReturnType<typeof pyprojectManifestPrivate>[number];
interface UvRoot {
  file: string;
  members: string[];
  exclude: string[];
  sources: Source[];
}
/** What one reading of a project found, by pyproject.toml (null: no workspace root), and the folders above the one it started in. */
export interface UvRootsRead {
  files: Map<string, UvRoot | null>;
  above: Map<string, string[]>;
}
export const uvRootsRead = (): UvRootsRead => ({ files: new Map(), above: new Map() });

/** The keys below `[tool.uv]` a pyproject.toml has, each with its value; none for a file that is damaged. */
function uvKeys(text: string): Array<{ at: string[]; value: string }> {
  const { paths, unread } = tomlPaths(text, "python");
  if (unread !== null) return [];
  return paths.filter(({ path: s }) => tomlSegment(s[0]) === "tool" && tomlSegment(s[1]) === "uv").map(({ path: s, value }) => ({ at: s.slice(2), value }));
}

/** (A damaged root is none here: such a file withholds what is below it by a rule of its own.) */
function uvRootIn(file: string): UvRoot | null {
  const got = readRuleFile(file);
  if (got.state !== "read" || !got.text.includes("workspace")) return null;
  const keys = uvKeys(got.text).filter(({ at }) => tomlSegment(at[0]) === "workspace");
  const list = (key: string) => keys.filter(({ at }) => tomlSegment(at[1]) === key).flatMap(({ value }) => tomlValueStrings(value));
  return keys.length > 0 ? { file, members: list("members"), exclude: list("exclude"), sources: pyprojectManifestPrivate(got.text) } : null;
}

/** A form a pattern of `members` may have that is not read here (`[ab]`, `{a,b}`): it may name any folder. */
const UNREAD_FORM = /[[\]{}]/;

/** Whether the pattern of `members` names the folder `rel`, part by part. */
function isMember(pattern: string, rel: readonly string[]): boolean {
  if (UNREAD_FORM.test(pattern)) return true;
  const parts = pattern.replaceAll("\\", "/").split("/").filter((s) => s !== "" && s !== ".");
  // The folders the pattern may have come to after each of its parts.
  let at = new Set([0]);
  for (const part of parts) {
    const next = new Set<number>();
    for (const i of at) {
      if (part === "**") for (let k = i; k <= rel.length; k++) next.add(k);
      else if (i < rel.length && segmentMatches(part.toLowerCase(), rel[i].toLowerCase())) next.add(i + 1);
    }
    at = next;
  }
  return at.has(rel.length);
}

/**
 * Whether the pattern of `exclude` does: uv compares the whole path, so a `*` goes past a `/`, the case counts, and `./pk/w` and
 * `pk/w/` name nothing. Taken for more than uv takes it for, it would free a name.
 */
function isExcluded(pattern: string, rel: readonly string[]): boolean {
  return !UNREAD_FORM.test(pattern) && segmentMatches(process.platform === "win32" ? pattern.replaceAll("\\", "/") : pattern, rel.join("/"));
}

/** What the uv workspace that `dir` is a member of gives it, with the root's file; `text`: the pyproject.toml in `dir`, `within`: the folder the reading started in. */
export function uvWorkspaceSources(dir: string, text: string, within: string, read: UvRootsRead): { file: string; sources: Source[] } | null {
  if (text === "") return null;
  // What is installed is in a lockfile of its own.
  if (["uv.lock", "poetry.lock", "pdm.lock"].some((lock) => projectExists(path.join(dir, lock)))) return null;
  const start = path.resolve(within);
  let above = read.above.get(start);
  if (!above) read.above.set(start, (above = workspaceSearchDirs(start)));
  for (const folder of [...ancestorsOf(path.resolve(dir)).slice(1).filter((d) => insideDir(start, d)), ...above]) {
    const file = path.join(folder, "pyproject.toml");
    // (Asked for each member, so that each group watches it.)
    if (!projectExists(file)) continue;
    let root = read.files.get(file);
    if (root === undefined) read.files.set(file, (root = uvRootIn(file)));
    if (root === null) continue;
    const { members, exclude, sources } = root;
    const rel = path.relative(folder, path.resolve(dir)).split(path.sep);
    if (!members.some((p) => isMember(p, rel)) || exclude.some((p) => isExcluded(p, rel))) return null;
    const own = uvKeys(text);
    if (own.some(({ at }) => tomlSegment(at[0]) === "workspace")) return null;
    // A source the member gives itself is the one uv takes, a public index too.
    const given = new Set(own.filter(({ at }) => tomlSegment(at[0]) === "sources" && at.length > 1).map(({ at }) => pypiName(at[1])));
    return { file, sources: sources.filter((s) => !given.has(pypiName(s.name))) };
  }
  return null;
}

const pypiName = (name: string): string => tomlSegment(name).toLowerCase().replace(/[-_.]+/g, "-");
