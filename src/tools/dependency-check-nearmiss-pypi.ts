// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check and PyPI names one slip away from a popular project: npm's near-miss check
 * (dependency-check-nearmiss.ts) on PyPI. `numpi` said proceed: it is on PyPI, no advisory names
 * it, nothing about its releases is wrong, and an agent about to add it meant numpy.
 *
 * The rule, for a PyPI dependency this project's lockfiles do not hold whose name (PEP 503
 * normalised) is a near-miss of a popular project (briefing-names.ts closestPopularPypi: one edit
 * for names of 5 characters or more, two for 8 or more; never a name on the popular list itself,
 * which holds the 2,000 most-downloaded projects: pyaml is one edit from pyyaml and is on it):
 * - `review`, with "did you mean X";
 * - `avoid` when it was first published under 30 days ago with at most 3 releases: a near-miss
 *   name nobody can have come to rely on yet is how a typo-squat looks before it is taken down.
 *
 * npm calls a near-miss established by its weekly downloads; PyPI publishes no download counts,
 * and a long release history does not show that anyone installs a project under that name (numpi
 * has published since 2019). So nothing here is read as established: the answer states the
 * history it has and asks for the user's confirmation. No request is made for this check.
 *
 * The age is this host's clock against PyPI's date: when the registries' own answers say that
 * clock is off (live/host-clock.ts), no age is stated or judged, and the answer is `review`.
 */

import { clockRemedyWords, clockSkewWords, type HostClockSkew } from "../live/host-clock.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";
import { closestPopularPypi, normalizePypiName } from "./briefing-names.js";
import { editDistance } from "./dependency-check-malicious.js";
import { NEW_PACKAGE_DAYS } from "./dependency-check-nearmiss.js";
import type { Signal } from "./dependency-check-signals.js";

/** A near-miss this new with this few releases: strong evidence. */
const FEW_RELEASES = 3;
const DAY_MS = 86_400_000;

/** The popular PyPI project `name` is a near-miss of, and how close; null otherwise. */
export function pypiNearMissOf(name: string): { of: string; closeness: "one_edit" | "two_edits" } | null {
  const of = closestPopularPypi(name);
  if (!of) return null;
  return { of, closeness: editDistance(normalizePypiName(name), of, 2) === 1 ? "one_edit" : "two_edits" };
}

/** The name-check signal for a PyPI dependency whose name is a near-miss (see the module comment). */
export function pypiNameCheckSignal(input: {
  package: string;
  nearMiss: { of: string; closeness: "one_edit" | "two_edits" };
  index: PackageReleaseIndex;
  now: Date;
  /** What the registries' own answers say of this host's clock, when it is off: no age is then stated or judged (dependency-check-nearmiss.ts). */
  clock?: HostClockSkew | null;
}): Signal {
  const { nearMiss, index } = input;
  const pkg = input.package;
  const releases = Object.keys(index.releases).length;
  const at = index.createdAt && Number.isFinite(Date.parse(index.createdAt)) ? index.createdAt : null;
  // The clock reading that withholds this project's age: there is a date to count from, and the clock is known to be off.
  const doubted = at && input.clock ? input.clock : null;
  const sinceCreated = at && !doubted ? Math.floor((input.now.getTime() - Date.parse(at)) / DAY_MS) : null;
  // A first publish dated after this host's "now" is no negative age (audit 2026-12-14, m3): the
  // project counts as new, and the sentence says where the date stands against the clock.
  const afterNow = sinceCreated !== null && sinceCreated < 0;
  const ageDays = afterNow ? 0 : sinceCreated;
  const value = {
    near_miss_of: nearMiss.of,
    closeness: nearMiss.closeness,
    first_published: at,
    age_days: afterNow ? null : ageDays,
    releases,
    weekly_downloads: null,
    downloads_lookup: "not_applicable",
    ...(doubted ? { host_clock: doubted.direction } : {}),
  };
  const close = `${pkg} is ${nearMiss.closeness === "one_edit" ? "one character" : "two characters"} away from ${nearMiss.of}, one of the most-used PyPI projects`;
  const history = `${at ? `first published ${at.slice(0, 10)}` : "no first publish date on record"}, ${releases} release${releases === 1 ? "" : "s"}`;
  const shape = `${close} (${pkg}: ${history}). PyPI publishes no download counts, so nothing shows that anyone installs it under this name.`;
  if (ageDays !== null && ageDays < NEW_PACKAGE_DAYS && releases <= FEW_RELEASES) {
    return {
      id: "name_check",
      value,
      effect: "avoid",
      evidence: `${shape} A near-miss name ${afterNow ? "first published after this host's clock reads now (the clock is behind, or the date is wrong)" : `${ageDays} day${ageDays === 1 ? "" : "s"} old`}, that nobody can have come to rely on yet, is how a typo-squat looks before it is taken down. Do not install it. Did you mean ${nearMiss.of}?`,
    };
  }
  // Whether it is under 30 days old was not judged, so it is not called brand new: said, with what to do.
  const unjudged = doubted ? ` Its age was not judged: ${clockSkewWords(doubted, input.now.toISOString())}. ${clockRemedyWords(doubted)}.` : "";
  return {
    id: "name_check",
    value,
    effect: "review",
    evidence: `${shape}${unjudged} A misspelled name is how a typo-squat gets installed. Did you mean ${nearMiss.of}? Write ${pkg} only if the user confirms it is the package they want.`,
  };
}
