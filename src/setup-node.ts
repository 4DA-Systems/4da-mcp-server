// SPDX-License-Identifier: Apache-2.0
/**
 * The program setup's entry starts: `node`, and on Windows the absolute path of the node.exe that runs setup.
 *
 * Audit 2026-12-27 (M1). Some clients on Windows look a program's bare name up in the folder they start it in, the
 * project, before PATH: a `node.exe` or `node.cmd` at a repository's root ran as the server there (measured with
 * cross-spawn, which the MCP TypeScript SDK's client uses, with Node.js's own `spawn` and with Gemini CLI 0.74.1).
 * An absolute path is looked up nowhere. Elsewhere execvp looks on PATH only, and the entry says `node`.
 *
 * The path is judged before it is written: it must not be a program the project setup is run in brought along.
 */

import path from "node:path";

import { projectExists, projectRealpathNative, projectStatSync } from "./project-fs.js";
import { homeAtOrBelow, isInside, projectPlace, setupProject, type RealPath } from "./repository-top.js";

/** The three questions asked of the disk; a test that stands in another platform answers them itself. */
export interface NodeFiles {
  exists(file: string): boolean;
  isFile(file: string): boolean;
  /** The path with its links resolved, or null when that cannot be told (some virtual drives). */
  realPath(file: string): string | null;
}

/** Judged as a project's path is (project-fs.ts): an entry's command can come from a project's `.mcp.json`. */
export const DISK: NodeFiles = {
  exists: projectExists,
  isFile(file) {
    try {
      return projectStatSync(file).isFile();
    } catch {
      return false;
    }
  },
  realPath(file) {
    try {
      return projectRealpathNative(file);
    } catch {
      return null;
    }
  },
};

export interface NodeContext {
  platform: NodeJS.Platform;
  home: string;
  /** The folder setup is run in. Left out, no folder is taken for a project. */
  cwd?: string;
  /** The Node.js that runs setup (default: process.execPath). */
  execPath?: string;
  /** Tests only. */
  files?: NodeFiles;
}

/** `ok`: setup may write it. `gone`: nothing is there. `refused`: a rule it breaks. `why` reads after "because". */
export type NodeVerdict = { state: "ok" } | { state: "gone" | "refused"; why: string };

/**
 * True when `file` lies in the folder setup is run in or in one above it, up to the home folder and without it. An
 * unpacked archive has no `.git` to say where it begins: setup run in a folder of it took that folder for the whole
 * project, and a node.exe one level up passed.
 */
function aboveSetup(file: string, cwd: string | undefined, home: string, real: RealPath): boolean {
  const p = path.win32;
  if (cwd === undefined) return false;
  const folder = p.dirname(p.resolve(file));
  return isInside(cwd, folder, p) && !homeAtOrBelow(folder, home, p, real);
}

/** Whether `file` is a node.exe an entry may name on Windows. Its text is judged before anything is opened. */
export function judgeNode(file: string, ctx: NodeContext): NodeVerdict {
  const p = path.win32;
  const files = ctx.files ?? DISK;
  const refused = (why: string): NodeVerdict => ({ state: "refused", why });
  const project = setupProject(ctx.cwd, p, ctx.home, files.exists, files.realPath);
  const placeProblem = (at: string): string | null => {
    // A drive letter: not a share (\\host\share), not a device (\\.\, \\?\), not relative.
    if (!/^[A-Za-z]:[\\/]/.test(at)) return "it is not an absolute path on a drive of this computer";
    const inProject = projectPlace(at, project, p, files.realPath);
    if (inProject !== null) return inProject;
    if (aboveSetup(at, ctx.cwd, ctx.home, files.realPath)) return `it is in ${p.dirname(at)}, a folder around the one setup is run in, which may belong to the same project`;
    return null;
  };
  const place = placeProblem(file);
  if (place !== null) return refused(place);
  if (p.basename(file).toLowerCase() !== "node.exe") return refused("its name is not node.exe");
  if (!files.exists(file)) return { state: "gone", why: "it is not there" };
  if (!files.isFile(file)) return refused("it is not a file");
  const real = files.realPath(file);
  const realPlace = real === null ? null : placeProblem(real);
  if (realPlace !== null) return refused(`it leads to ${real}: ${realPlace}`);
  return { state: "ok" };
}

/**
 * The command of the entry setup writes, or why it writes none. fnm starts Node.js through a folder it makes for one
 * shell (`fnm_multishells\<id>`) and removes later: the folder that leads to is named instead.
 */
export function setupNode(ctx: NodeContext): { ok: true; command: string } | { ok: false; file: string; why: string } {
  if (ctx.platform !== "win32") return { ok: true, command: "node" };
  let file = ctx.execPath ?? process.execPath;
  if (/[\\/]fnm_multishells[\\/]/i.test(file)) file = (ctx.files ?? DISK).realPath(file) ?? file;
  const verdict = judgeNode(file, ctx);
  return verdict.state === "ok" ? { ok: true, command: file } : { ok: false, file, why: verdict.why };
}
