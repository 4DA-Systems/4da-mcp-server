// SPDX-License-Identifier: Apache-2.0
import type path from "node:path";

import { projectExists } from "./project-fs.js";

/** True when `at` is `folder` or below it. (`..` as a whole part leaves it; a folder named `..x` does not.) */
export function isInside(at: string, folder: string, p: typeof path.posix): boolean {
  const rest = p.relative(p.resolve(folder), p.resolve(at));
  return rest !== ".." && !rest.startsWith(`..${p.sep}`) && !p.isAbsolute(rest);
}

/** `file` with its links resolved, or null when that cannot be told. Left out by a caller, only the text of two paths is compared. */
export type RealPath = (file: string) => string | null;

/**
 * True when the home folder is `at` or below it, by the text of the two or by where the two really are. A home reached
 * through a link is written one way in HOME and another by process.cwd(), which resolves links (on macOS a folder
 * under /var is under /private/var to it). Compared by text alone, setup run in such a home took the home for a
 * project and, once its data folder was there, refused to write the launcher into it: the second run of setup failed
 * where the first had passed (CI's macOS leg on 43c1139, 2026-12-27).
 */
export function homeAtOrBelow(at: string, home: string, p: typeof path.posix, real?: RealPath): boolean {
  if (isInside(home, at, p)) return true;
  // Each as it really is, or as it is written where that cannot be told.
  return real !== undefined && isInside(real(home) ?? home, real(at) ?? at, p);
}

/**
 * Where `file` really is, resolved through its deepest folder that exists: what is not there yet holds no link. Null
 * when nothing of the path resolves. (A data folder is judged before it is made: resolved only once it existed, the
 * first run of setup passed a folder that the second run refused.)
 */
export function realThroughExisting(file: string, p: typeof path.posix, real: RealPath): string | null {
  const rest: string[] = [];
  for (let at = p.resolve(file), level = 0; level < 64; level++) {
    const got = real(at);
    if (got !== null) return rest.length > 0 ? p.join(got, ...rest.reverse()) : got;
    const up = p.dirname(at);
    if (up === at) return null;
    rest.push(p.basename(at));
    at = up;
  }
  return null;
}

/**
 * The repository `dir` is in: the nearest folder at or above it holding `.git` (64 levels at most), else `dir` itself.
 * The user's home folder and the folders above it are never taken for it, whatever holds a `.git` there (a home kept
 * in git): they are the user's own, and `~/.cargo/bin`, where rustup puts cargo, is below them, as is the Node.js of
 * most version managers (setup-node.ts).
 *
 * The launcher (launcher.ts) asks the same in its own text, which can import nothing: a change here is one there.
 */
export function repositoryTop(dir: string, p: typeof path.posix, home: string, exists: (file: string) => boolean = projectExists, real?: RealPath): string {
  const start = p.resolve(dir);
  for (let at = start, level = 0; level < 64; level++) {
    if (homeAtOrBelow(at, home, p, real)) break;
    if (exists(p.join(at, ".git"))) return at;
    const up = p.dirname(at);
    if (up === at) break;
    at = up;
  }
  return start;
}

/**
 * The project setup is run in, or null: the repository around `cwd`, unless that is the home folder or above it. Setup
 * is best run in the home folder, and neither it nor a folder above it is a project.
 */
export function setupProject(cwd: string | undefined, p: typeof path.posix, home: string, exists?: (file: string) => boolean, real?: RealPath): string | null {
  return cwd === undefined || homeAtOrBelow(cwd, home, p, real) ? null : repositoryTop(cwd, p, home, exists, real);
}

/**
 * Why `at` is not a place setup may name in an entry, or null: in a `node_modules` folder, or in the project it is run
 * in. With `real`, by its text and by where it really is (resolved through what exists of it), against the project
 * as it is written and as it really is: a folder reached through a link is in the project too.
 */
export function projectPlace(at: string, project: string | null, p: typeof path.posix, real?: RealPath): string | null {
  const forms = (file: string): string[] => {
    const resolved = real ? realThroughExisting(file, p, real) : null;
    return resolved !== null && resolved !== file ? [file, resolved] : [file];
  };
  const places = forms(at);
  if (places.some((place) => place.toLowerCase().split(/[\\/]/).includes("node_modules"))) return "it is in a node_modules folder, which a project brings along";
  if (project !== null && places.some((place) => forms(project).some((top) => isInside(place, top, p)))) return `it is inside ${project}, the project setup is run in`;
  return null;
}
