// SPDX-License-Identifier: Apache-2.0
import type path from "node:path";

import { projectExists } from "./project-fs.js";

/** True when `at` is `folder` or below it. (`..` as a whole part leaves it; a folder named `..x` does not.) */
export function isInside(at: string, folder: string, p: typeof path.posix): boolean {
  const rest = p.relative(p.resolve(folder), p.resolve(at));
  return rest !== ".." && !rest.startsWith(`..${p.sep}`) && !p.isAbsolute(rest);
}

/**
 * The repository `dir` is in: the nearest folder at or above it holding `.git` (64 levels at most), else `dir` itself.
 * The user's home folder and the folders above it are never taken for it, whatever holds a `.git` there (a home kept
 * in git): they are the user's own, and `~/.cargo/bin`, where rustup puts cargo, is below them, as is the Node.js of
 * most version managers (setup-node.ts).
 *
 * The launcher (launcher.ts) asks the same in its own text, which can import nothing: a change here is one there.
 */
export function repositoryTop(dir: string, p: typeof path.posix, home: string, exists: (file: string) => boolean = projectExists): string {
  const start = p.resolve(dir);
  for (let at = start, level = 0; level < 64; level++) {
    if (isInside(home, at, p)) break;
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
export function setupProject(cwd: string | undefined, p: typeof path.posix, home: string, exists?: (file: string) => boolean): string | null {
  return cwd === undefined || isInside(home, cwd, p) ? null : repositoryTop(cwd, p, home, exists);
}

/** Why `at` is not a place setup may name in an entry, or null: in a `node_modules` folder, or in the project it is run in. */
export function projectPlace(at: string, project: string | null, p: typeof path.posix): string | null {
  if (at.toLowerCase().split(/[\\/]/).includes("node_modules")) return "it is in a node_modules folder, which a project brings along";
  if (project !== null && isInside(at, project, p)) return `it is inside ${project}, the project setup is run in`;
  return null;
}
