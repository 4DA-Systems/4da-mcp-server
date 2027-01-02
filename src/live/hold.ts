// SPDX-License-Identifier: Apache-2.0
/**
 * How long what a file said stands once the file is gone (PrivatePackageRules.reread, LiveIntelligence.awayGroups).
 *
 * It stands because a file that is being rewritten is not there for a moment, and what it says is private is not public for
 * that moment. Without an end, a branch that has no `.npmrc`, checked out over one whose `.npmrc` names a company's registry,
 * left every npm package NOT CHECKED until the server was restarted, where 6.7.2 checked them at once (review of 2026-12-31, W1).
 */

import * as path from "node:path";
import { projectReaddirSync } from "../project-fs.js";
import { readRuleFile } from "./text-file.js";

/** A field, so that a test can change it. */
export const HOLD = { ms: 3_000 };

/** The end of the hold, in the words of a reason. */
export const holdWords = (): string => `or, with the project still there, for ${HOLD.ms / 1000} seconds`;

/** The moment, on a clock nobody sets. */
export const holdMark = (): number => process.uptime() * 1000;

/** What is in `dir`; `null` when it is not there, `undefined` when it cannot be looked at. */
function listed(dir: string): string[] | null | undefined {
  try {
    return projectReaddirSync(dir);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    return code === "ENOENT" || code === "ENOTDIR" ? null : undefined;
  }
}

/** Whether `file` lies below `dir`, by their texts. */
function isBelow(dir: string, file: string): boolean {
  const below = path.relative(dir, file);
  return below !== "" && below !== ".." && !below.startsWith(`..${path.sep}`) && !path.isAbsolute(below);
}

/**
 * Whether the place `file` was in is there. In a project: its own folder or one of `projects` above it, with something in it besides
 * git's own folder (an empty one is a project that is being cloned again). Outside every project (the user's pip.ini, a .cargo above
 * the project): the nearest folder above it that is there, empty or not. pip's own folder often holds that one file, and a hold that
 * waited for something else in it had no end (review of 2026-12-31, X2). A drive that is not connected has no such folder.
 */
function placeIsThere(file: string, projects: Iterable<string>): boolean {
  const around = [...projects].filter((dir) => isBelow(dir, file));
  if (around.length > 0) return [path.dirname(file), ...around].some((dir) => (listed(dir) ?? []).some((name) => name !== ".git"));
  for (let dir = path.dirname(file); ; dir = path.dirname(dir)) {
    const names = listed(dir);
    if (names !== null || path.dirname(dir) === dir) return Array.isArray(names);
  }
}

/**
 * Whether `file`, missing since `since`, is gone for good: it is still not there after HOLD, and the place it was in is. With the
 * project's folder away as well (a drive that is not connected, a project cloned again) nothing says that the file is not in it, and
 * one that cannot be looked at (no permission for its folder) is not known to be gone.
 */
export function goneForGood(file: string, since: number, projects: Iterable<string>): boolean {
  return holdMark() - since >= HOLD.ms && placeIsThere(file, projects) && readRuleFile(file).state === "absent";
}
