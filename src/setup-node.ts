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
import { repositoryTop } from "./repository-top.js";

/** The three questions asked of the disk; a test that stands in another platform answers them itself. */
export interface NodeFiles {
  exists(file: string): boolean;
  isFile(file: string): boolean;
  /** The path with its links resolved, or null when that cannot be told (some virtual drives). */
  realPath(file: string): string | null;
}

/** Judged as a project's path is (project-fs.ts): an entry's command can come from a project's `.mcp.json`. */
const DISK: NodeFiles = {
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

/** True when `file` is `folder` or below it, on Windows. */
function within(file: string, folder: string): boolean {
  const rest = path.win32.relative(folder, file);
  return !path.win32.isAbsolute(rest) && rest !== ".." && !rest.startsWith("..\\");
}

/** Whether `file` is a node.exe an entry may name on Windows. Its text is judged before anything is opened. */
export function judgeNode(file: string, ctx: NodeContext): NodeVerdict {
  const p = path.win32;
  const files = ctx.files ?? DISK;
  const refused = (why: string): NodeVerdict => ({ state: "refused", why });
  const cwd = ctx.cwd;
  // Setup is best run in the home folder: neither it nor a folder above it is a project, so nothing below it is refused.
  const project = cwd === undefined || within(ctx.home, cwd) ? null : repositoryTop(cwd, p, ctx.home, files.exists);
  const placeProblem = (at: string): string | null => {
    // A drive letter: not a share (\\host\share), not a device (\\.\, \\?\), not relative.
    if (!/^[A-Za-z]:[\\/]/.test(at)) return "it is not an absolute path on a drive of this computer";
    if (at.split(/[\\/]/).some((part) => part.toLowerCase() === "node_modules")) return "it is in a node_modules folder, which a project brings along";
    if (project !== null && within(at, project)) return `it is inside ${project}, the project setup is run in`;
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
