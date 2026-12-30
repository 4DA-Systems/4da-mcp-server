// SPDX-License-Identifier: Apache-2.0
/**
 * What a Pipfile takes from git, a folder or an address, which no index serves. Its own `[[source]]` tables were read, and
 * a Pipfile.lock's git entries, but with no lock beside it a package of `zq-lib = { git = "..." }` was looked up when
 * asked about (fourth review of the readers, 2026-12-28, I7; in 6.7.2 too).
 */

import { ownFolderPackages } from "./hidden-source.js";
import { privateDirectReference } from "./private-configs.js";
import { sourceLabel } from "./private-hosts.js";
import { tomlPaths, tomlStringValue } from "./registry-spellings.js";

/** The tables of a Pipfile that hold no packages; every other one is a category of them. */
const NO_PACKAGES = new Set(["source", "requires", "pipenv", "scripts"]);

/** Each package a Pipfile does not take from an index, with where it comes from. Throws for a text not read whole, as the reader of a pyproject.toml does. */
export function pipfileSources(content: string): Array<{ name: string; registry: string; local?: true; path?: string }> {
  const { paths, unread, partly } = tomlPaths(content, "python");
  if (unread) throw new Error(unread);
  const out: Array<{ name: string; registry: string; local?: true; path?: string }> = [];
  for (const { path: at, value } of paths) {
    if (at.length !== 3 || NO_PACKAGES.has(at[0])) continue;
    const where = ["git", "hg", "svn", "bzr", "path", "file", "url"].includes(at[2]) ? tomlStringValue(value, true) : null;
    if (where === null) continue;
    const url = (at[2] === "file" || at[2] === "url") && /^[a-z][a-z0-9+.-]*:\/\//i.test(where) && !/^file:/i.test(where);
    if (url) {
      if (privateDirectReference(where)) out.push({ name: at[1], registry: sourceLabel(where) });
    } else if (at[2] === "path" || at[2] === "file") out.push({ name: at[1], registry: `the local path ${where}`, local: true, path: where });
    else out.push({ name: at[1], registry: `git (${sourceLabel(where.replace(/^git\+/i, ""))})`, local: true });
  }
  const said = new Set(out.map((one) => one.name));
  if (partly) for (const name of ownFolderPackages(content)) if (!said.has(name)) out.push({ name, registry: "a path in this project", local: true });
  return out;
}
