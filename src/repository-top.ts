// SPDX-License-Identifier: Apache-2.0
import type path from "node:path";

import { projectExists } from "./project-fs.js";

/**
 * The repository `dir` is in: the nearest folder at or above it holding `.git` (64 levels at most), else `dir` itself.
 * The user's home folder and the folders above it are never taken for it, whatever holds a `.git` there (a home kept
 * in git): they are the user's own, and `~/.cargo/bin`, where rustup puts cargo, is below them, as is the Node.js of
 * most version managers (setup-node.ts).
 */
export function repositoryTop(dir: string, p: typeof path.posix, home: string, exists: (file: string) => boolean = projectExists): string {
  const start = p.resolve(dir);
  for (let at = start, level = 0; level < 64; level++) {
    const toHome = p.relative(at, p.resolve(home));
    if (!toHome.startsWith("..") && !p.isAbsolute(toHome)) break;
    if (exists(p.join(at, ".git"))) return at;
    const up = p.dirname(at);
    if (up === at) break;
    at = up;
  }
  return start;
}
