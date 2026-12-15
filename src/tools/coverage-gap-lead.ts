// SPDX-License-Identifier: Apache-2.0
/**
 * The NOT CHECKED sentence an answer leads with when dependencies the project itself declares or
 * installs were never checked, beside lockfiles that were read.
 *
 * The server's instructions tell an agent that an answer starting NOT CHECKED or STALE is
 * incomplete, never clean. Up to 6.7.1 these gaps were said only in vulnerability_scan's
 * `coverage` block (`complete: false`), under answers that opened with nothing, "0 vulnerable",
 * "Health: 100/100 ... all healthy" or "safe_to_delegate" (audit 2026-12-14, M4):
 *
 * - a requirement with no pinned version (`thrift>=0.8.0`): no installed version, never sent to OSV;
 * - a dependency installed from git, a URL or a local archive: not the registry package of that name;
 * - a manifest with no lockfile in a directory where another file was read (a package.json beside
 *   pinned requirements): its ranges are not installs, and what its exact pins bring in is resolved nowhere;
 * - a manifest or lockfile of an ecosystem or format this server does not read (pom.xml, setup.py's
 *   install_requires);
 * - a lockfile found and not scanned because it is past a bound of the walk (depth, project limit),
 *   behind a link that leads outside the project, or in a directory that could not be listed.
 *
 * What stays a note in `coverage` and never leads, because no dependency is known to have gone
 * unchecked: test-fixture lockfiles and lockfiles in gitignored, build-output or installed-code
 * directories (not the project's own, left out by default), Go's standard library and toolchain
 * (not a dependency in go.mod), a requirements file that pins only what it lists (a `pip freeze`
 * of the whole environment reads the same), and a lockfile read whole that could only not be
 * compared with its manifest.
 *
 * One wording for vulnerability_scan, dependency_health, upgrade_planner and what_should_i_know.
 */

import * as path from "node:path";
import type { LiveIntelligence } from "../live/index.js";
import type { UncheckableDependency, UnpinnedRequirements } from "../live/lockfile-types.js";
import type { SkipReason, TreeDiscovery } from "../project-tree.js";
import { walkBudgetNote } from "../walk-budget.js";

/** What a project declares or installs that no check reached. */
export interface UncheckedSources {
  unpinned?: UnpinnedRequirements[];
  uncheckable?: UncheckableDependency[];
  /**
   * Manifests with no lockfile, given only when a lockfile (or a requirements file's pins) was
   * read elsewhere: with none read at all, every tool already leads with its no-lockfile sentence.
   */
  unresolved?: Array<{ manifest: string; ranges: number; pinned?: number }>;
  /**
   * Lockfiles that are there and could not be read (absolute paths). A manifest beside one does not
   * "have no lockfile": the answer already leads with the file that could not be read, so its
   * manifest is left out of this sentence.
   */
  lockfilesNotRead?: string[];
  discovery?: TreeDiscovery | null;
}

/** Which of the walk's own gaps the sentence names (the briefing words both itself). */
export interface UncheckedClasses {
  /** Manifests and lockfiles of ecosystems or formats this server does not read. */
  notCovered?: boolean;
  /** Lockfiles found and not scanned: past a bound, behind a link outside the project, in an unlistable directory. */
  outOfBounds?: boolean;
}

/** The reasons a lockfile left unscanned makes the scan incomplete (the others are left out by design). */
export const OUT_OF_BOUNDS_REASONS: SkipReason[] = ["depth", "project_limit", "symlink_outside_root", "unreadable"];

const count = (x: number) => x.toLocaleString("en-US");
const some = (items: string[], limit: number) => `${items.slice(0, limit).join(", ")}${items.length > limit ? ", ..." : ""}`;

/**
 * One clause per kind of dependency that was not checked, in a fixed order; empty when the project
 * holds none. `relative` renders an absolute path as the answer shows paths.
 */
export function uncheckedClauses(src: UncheckedSources, relative: (file: string) => string, classes: UncheckedClasses = { notCovered: true, outOfBounds: true }): string[] {
  const clauses: string[] = [];
  const unpinned = (src.unpinned ?? []).filter((u) => u.names.length > 0);
  const unpinnedCount = unpinned.reduce((n, u) => n + u.names.length, 0);
  if (unpinnedCount > 0) {
    clauses.push(
      `${count(unpinnedCount)} requirement${unpinnedCount === 1 ? "" : "s"} in ${some(unpinned.map((u) => relative(u.file)), 3)} ${unpinnedCount === 1 ? "names" : "name"} no exact version (${some(unpinned.flatMap((u) => u.names), 5)}), so no installed version is known for ${unpinnedCount === 1 ? "it" : "them"}`,
    );
  }
  const uncheckable = src.uncheckable ?? [];
  if (uncheckable.length > 0) {
    clauses.push(
      `${count(uncheckable.length)} dependenc${uncheckable.length === 1 ? "y is" : "ies are"} installed from git, a URL or a local archive (${some(uncheckable.map((u) => u.name), 5)}), which the registry package's advisories do not describe`,
    );
  }
  const besideUnread = new Set((src.lockfilesNotRead ?? []).map((file) => path.dirname(path.resolve(file))));
  const unresolved = (src.unresolved ?? []).filter((u) => !besideUnread.has(path.dirname(path.resolve(u.manifest))));
  const withRanges = unresolved.filter((u) => u.ranges > 0);
  const ranges = withRanges.reduce((n, u) => n + u.ranges, 0);
  if (ranges > 0) {
    clauses.push(`${count(ranges)} declared range${ranges === 1 ? "" : "s"} in ${some(withRanges.map((u) => relative(u.manifest)), 3)}, which ${withRanges.length === 1 ? "has" : "have"} no lockfile, ${ranges === 1 ? "is" : "are"} not installed versions`);
  }
  const withPins = unresolved.filter((u) => (u.pinned ?? 0) > 0);
  const pins = withPins.reduce((n, u) => n + (u.pinned ?? 0), 0);
  if (pins > 0) {
    clauses.push(`what the ${count(pins)} exact pin${pins === 1 ? "" : "s"} in ${some(withPins.map((u) => relative(u.manifest)), 3)} ${pins === 1 ? "brings" : "bring"} in is resolved by no lockfile`);
  }
  const discovery = src.discovery ?? null;
  const notCovered = classes.notCovered === false ? 0 : (discovery?.notCoveredCount ?? 0);
  if (notCovered > 0) {
    const listed = discovery?.notCovered ?? [];
    const ecosystems = [...new Set(listed.map((n) => n.ecosystem.split(" ")[0]))].join(", ");
    clauses.push(`${count(notCovered)} manifest${notCovered === 1 ? "" : "s"} or lockfile${notCovered === 1 ? "" : "s"} of ${notCovered === 1 ? "an ecosystem or format" : "ecosystems or formats"} this server does not read (${ecosystems}: ${some(listed.map((n) => n.path), 3)})`);
  }
  const outOfBounds = classes.outOfBounds === false ? 0 : OUT_OF_BOUNDS_REASONS.reduce((n, reason) => n + (discovery?.skippedByReason?.[reason] ?? 0), 0);
  if (outOfBounds > 0) {
    const listed = (discovery?.skipped ?? []).filter((s) => OUT_OF_BOUNDS_REASONS.includes(s.reason)).map((s) => s.path);
    clauses.push(
      `${count(outOfBounds)} lockfile${outOfBounds === 1 ? " was" : "s were"} found and not scanned, past a bound of the directory walk, behind a link that leads outside the project or in a directory that could not be read${listed.length > 0 ? ` (${some(listed, 3)})` : ""}`,
    );
  }
  return clauses;
}

/**
 * The sentence, or null when nothing the project declares or installs is known to have gone
 * unchecked. It starts NOT CHECKED, so an answer that leads with it is read as incomplete.
 */
export function uncheckedDependenciesLine(src: UncheckedSources, relative: (file: string) => string, classes?: UncheckedClasses): string | null {
  const clauses = uncheckedClauses(src, relative, classes);
  if (clauses.length === 0) return null;
  return `NOT CHECKED: ${clauses.join("; ")}. None of that was checked against advisories, so this is not a clean result for the whole project: the counts in this answer cover what was checked (vulnerability_scan's coverage names each one and how to have it checked).`;
}

/** The live layer's own record of what it could not check, for the tools that read it directly. */
export function uncheckedSourcesOf(
  live: Partial<Pick<LiveIntelligence, "getUnpinnedRequirements" | "getUncheckableDependencies" | "getUnresolvedManifests" | "wasLockfileRead" | "getDiscovery" | "getLockfileProblems">> | null | undefined,
): UncheckedSources {
  if (!live) return {};
  const safely = <T>(read: (() => T) | undefined, fallback: T): T => {
    try {
      return read ? read() : fallback;
    } catch {
      return fallback;
    }
  };
  const lockfileRead = safely(live.wasLockfileRead ? () => live.wasLockfileRead!() : undefined, false);
  return {
    unpinned: safely(live.getUnpinnedRequirements ? () => live.getUnpinnedRequirements!() : undefined, []),
    uncheckable: safely(live.getUncheckableDependencies ? () => live.getUncheckableDependencies!() : undefined, []),
    unresolved: lockfileRead ? safely(live.getUnresolvedManifests ? () => live.getUnresolvedManifests!() : undefined, []) : [],
    lockfilesNotRead: safely(live.getLockfileProblems ? () => live.getLockfileProblems!().filter((p) => !p.notCrossChecked).map((p) => p.file) : undefined, []),
    discovery: safely(live.getDiscovery ? () => live.getDiscovery!() : undefined, null),
  };
}

/**
 * The sentence for a directory walk that stopped before it reached every directory (its directory
 * bound, or its time budget: walk-budget.ts), or null when it read the whole tree. Starts NOT
 * CHECKED: a dependency in the part never reached was checked nowhere (audit 2026-11-25 F-B1: the
 * briefing said safe_to_delegate for one, the planner vulnerabilityDataAvailable: true).
 * Every tool that answers over the walk leads with it.
 */
export function walkNotReadNote(discovery: Pick<TreeDiscovery, "walkTruncated" | "walkStopped"> | null | undefined): string | null {
  if (!discovery?.walkTruncated) return null;
  const why = discovery.walkStopped === "time_budget" ? walkBudgetNote() : "the directory walk stopped at its directory bound, so the directories it had not reached were not read and their lockfiles were not counted";
  return `NOT CHECKED: ${why}. A dependency in that part was checked nowhere, so this is not a complete result: pass project_path for the part of the project you need${discovery.walkStopped === "time_budget" ? " (or raise FOURDA_WALK_BUDGET_MS on a slow disk)" : ""}.`;
}
