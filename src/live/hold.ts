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

/** Whether `dir` is there with something in it: an empty one, or one with git's own folder alone, is a project that is being cloned again. */
function filled(dir: string): boolean {
  try {
    return projectReaddirSync(dir).some((name) => name !== ".git");
  } catch {
    return false;
  }
}

/**
 * Whether `file`, missing since `since`, is gone for good: it is still not there after HOLD, and the place it was in is, its own folder
 * or one of `projects` above it. With the project's folder away or empty as well (a drive that is not connected, a project cloned
 * again) nothing says that the file is not in it, and one that cannot be looked at (no permission for its folder) is not known to be
 * gone.
 */
export function goneForGood(file: string, since: number, projects: Iterable<string>): boolean {
  if (holdMark() - since < HOLD.ms) return false;
  const place = [path.dirname(file), ...projects].some((dir) => {
    const below = path.relative(dir, file);
    return below !== "" && below !== ".." && !below.startsWith(`..${path.sep}`) && !path.isAbsolute(below) && filled(dir);
  });
  return place && readRuleFile(file).state === "absent";
}
