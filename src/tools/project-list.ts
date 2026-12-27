// SPDX-License-Identifier: Apache-2.0
/**
 * How many of the projects that hold one package an answer names.
 *
 * A row of upgrade_planner and a finding of vulnerability_scan named every directory that holds the
 * package, each with its own commands and sentences: 200 projects that declare the same 40 packages
 * made a plan of 4 to 10 MB and held the server for 10 to 20 s (review of 2026-12-27, finding 4; in
 * 6.7.2 too). Each names the first 10 now, the project root first, and says how many more there are
 * and how to ask about one. The fix path is worked out for those 10, so a row that leaves projects
 * out is never counted as fixed by run_order.
 */

import { relativeDir } from "./vulnerability-scan-format.js";

export const MAX_PROJECTS_NAMED = 10;

/** How to see the projects a list leaves out: "and 240 more projects: ask with project_path for one of them". */
export function moreProjects(n: number): string {
  return `and ${n.toLocaleString("en-US")} more project${n === 1 ? "" : "s"}: ask with project_path for one of them`;
}

/** The same for the members of one workspace, which project_path does not narrow to: the workspace's root is read for each. */
function moreMembers(n: number, what: string): string {
  return `and ${n.toLocaleString("en-US")} more workspace member${n === 1 ? "" : "s"} declare${n === 1 ? "s" : ""} ${what}: the same step moves it there`;
}

/**
 * The directories named, and how many are not. Ten or fewer stay as they are, in their order; of
 * more, the first ten by path below `root`, the root itself first.
 */
export function firstProjects(dirs: readonly string[], root: string): { dirs: string[]; more: number } {
  const all = [...new Set(dirs)];
  if (all.length <= MAX_PROJECTS_NAMED) return { dirs: all, more: 0 };
  const sorted = all.map((dir) => ({ dir, rel: relativeDir(dir, root) })).sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  return { dirs: sorted.slice(0, MAX_PROJECTS_NAMED).map((d) => d.dir), more: all.length - MAX_PROJECTS_NAMED };
}

/** Labels already sorted, as a sentence lists them: the first ten, then the count of the rest. */
export function listedProjects(labels: readonly string[]): string {
  const more = labels.length - MAX_PROJECTS_NAMED;
  return more > 0 ? `${labels.slice(0, MAX_PROJECTS_NAMED).join(", ")} (${moreProjects(more)})` : labels.join(", ");
}

/** The first ten of what a sentence names per workspace member, then the count of the rest. */
export function listedMembers(texts: readonly string[]): string {
  const more = texts.length - MAX_PROJECTS_NAMED;
  return more > 0 ? `${texts.slice(0, MAX_PROJECTS_NAMED).join(", ")} and ${more.toLocaleString("en-US")} more` : texts.join(", ");
}

/** How many projects a row leaves out, by row: the row's reason says it, and run_order does not count the row as fixed. */
const LEFT_OUT = new WeakMap<object, number>();

const PROJECTS_LEFT_OUT_START = "This row is worked out for the first ";
const MEMBERS_LEFT_OUT_START = "Its commands are given for the first ";

export function projectsLeftOutOf(row: object): number {
  return LEFT_OUT.get(row) ?? 0;
}

/** Records on `row` that `more` projects beside the ones it names hold the same copy, and says so in its reasons, once. */
export function leaveProjectsOut(row: { package: string; currentVersion: string | null; reasons: string[] }, more: number): void {
  if (more <= projectsLeftOutOf(row)) return;
  LEFT_OUT.set(row, more);
  row.reasons = row.reasons.filter((r) => !r.startsWith(PROJECTS_LEFT_OUT_START));
  row.reasons.push(
    `${PROJECTS_LEFT_OUT_START}${MAX_PROJECTS_NAMED} projects that hold ${row.package} ${row.currentVersion ?? ""}`.trimEnd() +
      ` (${moreProjects(more)}), so its steps leave the copy in the others and it is not counted as fixed`,
  );
}

/** The same for the workspace members that declare `what` (the row's own package, or the dependency it moves through). */
export function leaveMembersOut(row: { reasons: string[] }, what: string, more: number): void {
  if (more <= 0) return;
  LEFT_OUT.set(row, Math.max(more, projectsLeftOutOf(row)));
  const text = `${MEMBERS_LEFT_OUT_START}${MAX_PROJECTS_NAMED} workspace members (${moreMembers(more, what)}), and this row is not counted as fixed`;
  if (!row.reasons.includes(text)) row.reasons.push(text);
}

/** A row's record on the object that takes its place (upgrade-planner-fixpaths.ts commit). */
export function carryProjectsLeftOut(from: object, to: object): void {
  const n = LEFT_OUT.get(from);
  if (n !== undefined) LEFT_OUT.set(to, n);
}
