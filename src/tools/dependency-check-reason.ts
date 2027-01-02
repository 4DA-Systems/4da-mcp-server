// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the reason text of an answer (dependency-check.ts checkPass): what was found,
 * then the safe releases to write instead, or why none is named.
 */

import { andList } from "../live/held-dependencies.js";
import type { Verdict } from "./dependency-check-signals.js";
import { compareIn, type RangeCheck } from "./dependency-check-versions.js";
import { holdRuling, standInPlace, type HoldRelease, type HoldRuling } from "./dependency-check-hold.js";
import { beyondOfferDistance } from "./dependency-check-held.js";
import type { ListGap, Resolved } from "./dependency-check-items.js";

/**
 * The reason, plus the safe releases to write instead when the verdict is against `to`. `verdict`
 * decides how an incomplete advisory list is worded: under a proceed or wait the version checked
 * WAS confirmed, so the reason says what was confirmed and never "NOT CHECKED" (pre-publish audit
 * 2026-11-14: a proceed reason read "NOT CHECKED: OSV.dev's advisory list ... left out ...").
 * `against`: a finding against `to` is in the reason although the verdict is unknown (the rest of
 * the check could not run): the releases to write instead are worded as they are under a review,
 * never as "OSV.dev lists no advisory against" a release whose advisories the reason names.
 * `nameFinding`: the finding is against the package's NAME (a near-miss of a popular package). No
 * release of it is the one to write instead: `{npm, expres, "0.x"}` answered review, "Did you mean
 * express? Write expres only if the user confirms", and then "Safe in 0.x: smallest 0.0.1, newest
 * 0.0.5" (and under a range that resolved elsewhere, "Pin exactly ..."), under a summary that says to
 * write a safe version the item names (audit 2026-12-19). A release of a misspelled name that has
 * no advisory is still the misspelled name: none is named, and the reason says so.
 */
export function withAlternatives(reason: string, item: Resolved, verdict: Verdict, against = false, nameFinding = false): string {
  const unsafe = verdict === "avoid" || verdict === "review" || against;
  const confirmed = verdict === "proceed" || verdict === "wait";
  if (item.listGap) return `${reason} | ${confirmed ? listGapConfirmedText(item, item.listGap) : listGapText(item.package, item.listGap)}`;
  if (item.batchUnread) return `${reason} | ${confirmed ? batchUnreadConfirmedText(item.package) : batchUnreadText(item.package, item.batchUnread)}`;
  const rc = item.rangeCheck;
  if (!rc) return reason;
  if (nameFinding) return `${reason} | ${NAME_FINDING_NAMES_NONE}`;
  const where = rc.basis === "requested" ? `in ${rc.range}` : `on ${item.to}'s line (${rc.range})`;
  // The registry's own words about a withheld release are data in their own field, never here.
  const quoted = rc.quoted_from_registry ? " The registry's message is in range_check.quoted_from_registry." : "";
  if (rc.smallest_safe_in_range === null) {
    if (rc.releases_in_range === 0 && rc.prereleases_not_offered) {
      // Only prereleases there, and none was asked for: none is named as the safe release.
      const n = rc.prereleases_not_offered;
      const outsideIt = outsideRangeText(rc);
      return `${reason} | No stable release ${where}: the ${n} release${n === 1 ? "" : "s"} there ${n === 1 ? "is a prerelease" : "are prereleases"}, and a prerelease is never offered as the safe release unless you ask for one.${outsideIt}`;
    }
    const ids = rc.affecting_all ?? [];
    // The count comes from the uncapped total: `affecting_all` names at most 10.
    const total = Math.max(rc.affecting_all_total ?? ids.length, ids.length);
    const all = ids.length ? `: ${ids.slice(0, 3).join(", ")}${total > 3 ? ` and ${total - 3} more` : ""} ${total === 1 ? "affects" : "affect"} every one` : "";
    const outside = outsideRangeText(rc);
    const withheld = rc.withheld_note ? ` ${rc.withheld_note}.${quoted}` : "";
    // OSV.dev's own answer for `to` lists no advisory, but the published ranges of these advisories
    // read (fail-closed) as covering every release: apache-airflow ">=1.10" said proceed 3.4.0 and
    // "No release ... is free of known advisories" in one breath (`last_affected: "2.9.0-NA"`;
    // blind audit 2026-11-14). Say which is which instead of contradicting the verdict.
    // r7 blocker: releases left out only because what they hold could not be judged are NOT
    // CHECKED, not affected; a healthy run may name them safe. Say that, never "free of advisories".
    if (rc.held_not_checked && (rc.affecting_all_total ?? 0) === 0) {
      return `${reason} | ${item.ecosystem === "npm" ? heldNotCheckedText(item.package, where, rc) : requirementsNotCheckedText(item.package, where, rc)}${withheld}`;
    }
    // PyPI: the releases that clear the advisories do not support the Python the project declares.
    if (rc.python_excluded && (rc.affecting_all_total ?? 0) === 0) {
      const n = rc.python_excluded;
      const h = rc.held_excluded ?? 0;
      const heldToo = h > 0 ? `; ${h} more require a dependency whose newest admitted release (or exact pin) has a known advisory` : "";
      // Outside the range too, nothing was found that is clear and supports it (not "is affected":
      // a release whose requirements were not judged is not counted clear).
      const none = rc.newest_safe_outside_range || rc.outside_age_unread ? "" : ` No release of ${item.package} outside it was found both clear of known advisories and supporting that Python.`;
      // Nothing there is affected: the Python is the only reason, and no advisory is implied.
      if (rc.vulnerable_in_range === 0) {
        return `${reason} | No release ${where} supports the Python this project declares (${rc.python_note}).${withheld}${outside}${none}`;
      }
      return `${reason} | No release ${where} clears ${item.package}'s advisories on the Python this project declares: the ${n} release${n === 1 ? "" : "s"} that clear${n === 1 ? "s" : ""} them ${n === 1 ? "does" : "do"} not support it (${rc.python_note})${heldToo}.${withheld}${outside}${none}`;
    }
    // crates.io, PyPI: every release clear of the package's own advisories requires a dependency
    // held at an affected release. That is why none is named, and it is not the package's own advisory.
    if (item.ecosystem !== "npm" && rc.held_excluded && (rc.affecting_all_total ?? 0) === 0) {
      const n = rc.held_excluded;
      return `${reason} | No release ${where} is named safe: the ${n} release${n === 1 ? "" : "s"} clear of ${item.package}'s own advisories ${n === 1 ? "requires" : "require"} a dependency whose newest admitted release (or exact pin) has a known advisory.${withheld}${outside}`;
    }
    if (!unsafe && ids.length > 0) {
      return `${reason} | OSV.dev lists no advisory against ${item.to}, but the published ranges of ${ids.slice(0, 3).join(", ")}${total > 3 ? ` and ${total - 3} more` : ""} cannot rule out any release ${where}, so no other release there is vouched for.${withheld}${outside}`;
    }
    return `${reason} | No release ${where} is free of known advisories${all}.${withheld}${heldAdviceText(item, rc)}${outside}`;
  }
  const upgrade = rc.smallest_safe_upgrade && rc.smallest_safe_upgrade !== rc.smallest_safe_in_range ? `, smallest above ${item.from} ${rc.smallest_safe_upgrade}` : "";
  // FX-H5: a withdrawn release the pick steps over is named (the registry's words are quoted beside it).
  const withheld = rc.withheld_note ? ` ${rc.withheld_note}.${quoted}` : "";
  // audit 6.2.5 D-4: releases passed over for what they hold are counted, never dropped silently.
  const unexamined = rc.held_not_checked ?? 0;
  const notCounted = unexamined > 0 ? ` (${unexamined} of them because what they ${item.ecosystem === "npm" ? "hold" : "require"} was not examined: NOT CHECKED, not counted as vulnerable)` : "";
  const heldOut = rc.held_excluded ? ` ${rc.held_excluded} release${rc.held_excluded === 1 ? "" : "s"} clear of ${item.package}'s own advisories left out: ${rc.held_note}${notCounted}.` : "";
  const pythonOut = rc.python_excluded ? ` ${rc.python_excluded} release${rc.python_excluded === 1 ? "" : "s"} clear of advisories left out for the project's Python: ${rc.python_note}.` : "";
  // Blind audit round 4: a safe release inside the release-age hold is never named silently.
  const tooNew = rc.too_new_note ? ` ${rc.too_new_note}.` : "";
  // Go: a named pick that requires an affected minimum is never named without that said.
  const caveats = rc.requirement_caveats ? ` ${Object.values(rc.requirement_caveats).join(". ")}.` : "";
  const safe = `Safe ${where}: smallest ${rc.smallest_safe_in_range}${upgrade}, newest ${rc.newest_safe_in_range}.${withheld}${heldOut}${pythonOut}${tooNew}${caveats}`;
  if (rc.basis === "same_line" && !unsafe) return reason;
  // Round 8 (B2): the verdict is on what the constraint installs; a safe release in it is written as an exact pin.
  const pin = item.from ? (rc.smallest_safe_upgrade ?? null) : rc.newest_safe_in_range;
  // A release whose age was not judged on this host's clock is not the one to pin: the note beside it says to ask again first.
  // Nor is one inside the release-age hold, kept as a pick only because no settled release can take
  // its place: `{from 1.0.3, to "1.x"}` said "Pin exactly 1.0.4" (1.7 days old) while a check of
  // 1.0.4 answers wait (audit 2026-12-20). The note beside it says it is inside the hold.
  const young = pin !== null && pin !== undefined && (rc.too_new ?? []).includes(pin);
  const pinIt = item.resolvesRange && verdict !== "proceed" && pin && pin !== item.to && !clockUnread(rc, pin) && !young
    ? ` Pin exactly ${pin}; the range as written resolves to ${item.to} (${verdict}).`
    : "";
  return `${reason} | ${safe}${pinIt}`;
}

/** Whether an answer's finding is against the package's name (name_check review or avoid): no release of it is named to write. */
export function isNameFinding(signals: ReadonlyArray<{ id: string; effect: string }> | undefined): boolean {
  return (signals ?? []).some((s) => s.id === "name_check" && (s.effect === "review" || s.effect === "avoid"));
}

/** What stands in place of the safe releases when the finding is against the name (withAlternatives). */
export const NAME_FINDING_NAMES_NONE = "No release is named to write instead: the finding is the name, and a release of it with no advisory is still that name.";

/** A release whose age was not judged because of this host's clock (dependency-check-clock.ts). */
function clockUnread(rc: RangeCheck, version: string): boolean {
  return rc.host_clock !== undefined && (rc.age_unread ?? []).includes(version);
}

/**
 * " Newest safe release outside it: 2.4.1." A release outside it whose age was not judged on this
 * host's clock is never that one: the sentence that says it was not offered, and why, stands in its
 * place or after it (`outside_age_unread`).
 */
export function outsideRangeText(rc: RangeCheck): string {
  const outside = rc.newest_safe_outside_range;
  const withheld = rc.outside_age_unread ? ` ${rc.outside_age_unread.note}.` : "";
  // A young one (no settled one outside the range: dependency-check-versions.ts noteYoungOutside) is said to be inside the hold.
  // Inside the hold: published, or (PyPI) given a new file, under 3 days ago; `too_new_note` says which.
  const young = outside && (rc.too_new ?? []).includes(outside) ? " (inside the 3-day release hold: check it with dependency_check before writing it)" : "";
  return `${outside ? ` Newest safe release outside it: ${outside}${young}.` : ""}${withheld}`;
}

/**
 * Whether a release a range check names may be named to write: not inside the release-age hold
 * (`too_new`) and not of an age that was not judged (`age_unread`: a doubted host clock, or a Go
 * release with no date read). One rule for "Settled release to write instead" and "pin X exactly".
 */
export function writableName(rc: RangeCheck, version: string): boolean {
  return !(rc.too_new ?? []).includes(version) && !(rc.age_unread ?? []).includes(version);
}

/**
 * A `wait` on an exact version (a1201, B4): the release to write now instead, by the rule a
 * constraint's picks follow (the newest safe release on the line past the hold, applyHold), or
 * that there is none. A young pick (no settled one exists) is not offered as the release to write.
 */
export function settledRelease(item: Resolved, rc: RangeCheck): string | null {
  const newest = rc.newest_safe_in_range;
  if (newest === null || newest === item.to || !writableName(rc, newest)) return null;
  return !item.from || compareIn(item.ecosystem, newest, item.from) > 0 ? newest : null;
}

/**
 * The release-age hold's ruling on `to` (dependency-check-hold.ts holdRuling), from the facts the
 * range check found beside its picks (Resolved.holdFacts). Facts built for another release, or not
 * built at all, are not shown: the hold stands.
 *
 * What only `now` decides is read here: a neighbour too far back to be named in `to`'s place (the
 * alternative's distance limits, dependency-check-held.ts beyondOfferDistance; the installed release
 * is never too far back to keep), and a PyPI neighbour whose first file is past the hold while a file
 * added to it is inside the hold (of an age not known: it holds `to` back and is never named; review
 * 7, R7-1: read as inside the hold, it no longer held `to` back, so a token holder's added file
 * emptied the neighbourhood).
 *
 * A PyPI `to` that gained a file more than 10 minutes after its first is never the named fix, whatever
 * the age of its first file (review 7, R7-1d: a wheel added to the maintainer's day-old fix rode its
 * let-through); it waits until that file is 3 days old.
 */
export function holdRulingOf(item: Resolved, now: Date): HoldRuling {
  const facts = item.holdFacts;
  const rc = item.rangeCheck;
  const built = Boolean(facts) && facts!.judged === item.to;
  const fileAdded = built && facts!.judgedNewestFileAt !== null;
  const firstPast = (r: HoldRelease) => {
    const first = r.publishedAt ? Date.parse(r.publishedAt) : Number.NaN;
    return Number.isFinite(first) && now.getTime() - first >= HOLD_DAYS * DAY_MS;
  };
  return holdRuling({
    releases: (facts?.releases ?? []).map((r) => {
      const dated = r.settled === "no" && r.newestFileAt !== undefined && firstPast(r) ? { ...r, settled: "unknown" as const, settledUnknown: "file_added" as const } : r;
      return dated.version !== item.from && beyondOfferDistance(item.ecosystem, item.to, dated.version, dated.publishedAt ?? null, now) ? { ...dated, farBack: true } : dated;
    }),
    lineEstablished: facts?.lineEstablished ?? false,
    line: facts?.line ?? null,
    from: Boolean(item.from),
    aboveFrom: Boolean(item.from) && compareIn(item.ecosystem, item.to, item.from!) > 0,
    namedFix: built ? facts!.namedFix : [],
    namedInformational: built ? facts!.namedInformational : [],
    namedStale: built ? facts!.namedStale : [],
    leftOut: built ? facts!.leftOut : { prerelease: 0 },
    // P: on PyPI an upload token can add a file to any release, so nothing inside the hold is let through (review 10, R10-1).
    filesAddable: item.ecosystem === "PyPI",
    twin: built ? facts!.twin : null,
    fileAdded,
    listIncomplete: Boolean(item.listGap || item.batchUnread),
    factsBuilt: built,
    releasesPartial: built && facts!.releasesPartial,
    preferred: rc ? settledRelease(item, rc) : null,
    namedFixBelow: built ? facts!.namedFixBelow : null,
    fixedForFrom: built ? facts!.fixedForFrom : {},
  });
}

const HOLD_DAYS = 3;
const DAY_MS = 86_400_000;

/**
 * A `wait` on an exact version or `latest`: the settled release to write instead, or why none is
 * named. The range check's own settled pick on `to`'s line first (the rule a constraint's picks
 * follow); else the release the hold's ruling found standing in, and where it is (review 4, F6: a
 * settled release on another line held `to` back, and the reason said "none is named to write
 * instead"); `from` itself when that is the one, said as the installed release to keep.
 */
export function holdLineText(item: Resolved, rc: RangeCheck, ruling?: HoldRuling | null): string {
  const where = `on ${item.to}'s line (${rc.range})`;
  const settled = settledRelease(item, rc);
  const above = item.from ? ` above ${item.from}` : "";
  // Named only where the hold's ruling names it (dependency-check-hold.ts: settled, not withdrawn,
  // nothing unknown, within the alternative's distance limits): the range check's own settled pick
  // when it is that release (review 6, W3: a release six years and a major back was named).
  if (ruling?.ground === "stand_in") {
    const s = ruling.standIn;
    const noWorse = `past the 3-day hold with no advisory or affected dependency that ${item.to} is known to be free of`;
    if (s.version === settled) {
      return `Settled release to write instead: ${settled}, the newest ${where} past the 3-day hold with no known advisory (safe.newest), or wait until ${item.to} clears the hold.`;
    }
    if (s.version === item.from) return `${s.version}, the installed release, is ${noWorse}: keep it, or wait until ${item.to} clears the hold.`;
    return `Settled release to write instead: ${s.version}, ${standInPlace(s, item.to, ruling.line)}, ${noWorse}, or wait until ${item.to} clears the hold.`;
  }
  // Some hold `to` back and none can be named (release_age says which and why), or nothing was shown.
  if (ruling?.ground === "maybe") return `None of the releases that hold ${item.to} back can be named to write instead (release_age says why): wait until ${item.to} clears the hold.`;
  if (ruling?.ground === "not_shown" || settled !== null) {
    return `None is named to write instead of ${item.to}: whether a release past the 3-day hold can take its place was not shown. Wait until ${item.to} clears the hold.`;
  }
  // The newest safe release there is one whose age was not judged: "none is past the hold" was not shown.
  if (rc.newest_safe_in_range !== null && clockUnread(rc, rc.newest_safe_in_range)) {
    return `No release ${where}${above} with no known advisory is known to be past the 3-day hold (${rc.too_new_note}), so none is named to write instead: wait until ${item.to} clears the hold.`;
  }
  return `No release ${where}${above} is past the 3-day hold with no known advisory, so none is named to write instead: wait until ${item.to} clears the hold.`;
}

/** The batch query names advisories for releases that the list's own ranges do not show as affected. */
function misreadText(pkg: string, gap: ListGap): string {
  const ids = gap.misread ?? [];
  return `OSV.dev's batch query names ${ids.slice(0, 3).join(", ")}${ids.length > 3 ? ` and ${ids.length - 3} more` : ""} for ${pkg} ${andList(gap.versions)}, which the ranges in ${pkg}'s advisory list (/v1/query) do not show as affecting ${gap.versions.length === 1 ? "it" : "them"}`;
}

/** NOT CHECKED: the package's advisory list is incomplete (Resolved.listGap), so no release is named. */
export function listGapText(pkg: string, gap: ListGap): string {
  if (gap.ids.length === 0) return `NOT CHECKED: ${misreadText(pkg, gap)}, so those ranges cannot be relied on and no release of ${pkg} is named safe from them (the verdict on the version checked comes from the batch query and stands). Check a specific version with dependency_check.`;
  const ids = `${gap.ids.slice(0, 3).join(", ")}${gap.ids.length > 3 ? ` and ${gap.ids.length - 3} more` : ""}`;
  return `NOT CHECKED: OSV.dev's advisory list for ${pkg} (/v1/query) left out ${ids}, which its batch query names for ${andList(gap.versions)}, so the list is incomplete and no release of ${pkg} is named safe from it (the verdict on the version checked comes from the batch query and stands). Check again later, or check a specific version with dependency_check.`;
}

/** The same gap under a proceed or wait: what was confirmed comes first, and nothing reads as NOT CHECKED. */
function listGapConfirmedText(item: Resolved, gap: ListGap): string {
  if (gap.ids.length === 0) return `OSV.dev's batch check lists no advisory for ${item.package} ${item.to}. ${misreadText(item.package, gap)}, so other releases were not compared and none is named as an alternative.`;
  const ids = `${gap.ids.slice(0, 3).join(", ")}${gap.ids.length > 3 ? ` and ${gap.ids.length - 3} more` : ""}`;
  return `OSV.dev's batch check lists no advisory for ${item.package} ${item.to}. Its full advisory list for ${item.package} (/v1/query) was incomplete (it left out ${ids}, which the batch check names for ${andList(gap.versions)}), so other releases were not compared and none is named as an alternative.`;
}

/** The batch gap under a proceed or wait (not reached today: an unread batch makes the advisories signal unknown). */
function batchUnreadConfirmedText(pkg: string): string {
  return `${pkg}'s full advisory list (/v1/query) could not be held against a current batch answer, so other releases were not compared and none is named as an alternative.`;
}

/** NOT CHECKED: no release in range is named safe because what they hold could not be judged (r7 blocker). */
function heldNotCheckedText(pkg: string, where: string, rc: RangeCheck): string {
  const n = rc.held_not_checked ?? 0;
  return `NOT CHECKED: no release of ${pkg} ${where} is named safe: ${n} release${n === 1 ? "" : "s"} clear of ${pkg}'s own advisories ${n === 1 ? "holds" : "hold"} dependencies (exact pins or ranges) whose advisories could not be checked (${rc.held_not_checked_reason}). This is not a clean result and names no version to write: check again later.`;
}

/** The same for crates.io and PyPI, where a release is left out until what it requires has been examined. */
function requirementsNotCheckedText(pkg: string, where: string, rc: RangeCheck): string {
  const n = rc.held_not_checked ?? 0;
  const affected = (rc.held_excluded ?? 0) - n;
  const examined = affected > 0 ? `, and the ${affected} examined ${affected === 1 ? "requires" : "require"} a dependency whose newest admitted release (or exact pin) has a known advisory` : "";
  return `NOT CHECKED: no release of ${pkg} ${where} is named safe: what ${n} release${n === 1 ? "" : "s"} clear of ${pkg}'s own advisories ${n === 1 ? "requires" : "require"} was not examined (${rc.held_not_checked_reason})${examined}. This is not a clean result and names no version to write: check a specific release with dependency_check.`;
}

/** NOT CHECKED: the batch query gave no current answer (Resolved.batchUnread), so no release is named. */
export function batchUnreadText(pkg: string, why: string): string {
  return `NOT CHECKED: OSV.dev's batch query gave no current answer (${why}), so ${pkg}'s advisory list (/v1/query) could not be confirmed complete and no release of ${pkg} is named safe. This is not a clean result: check again later.`;
}

/**
 * " Only a low or moderate advisory on a dependency they install keeps them out: 24.0.5 holds
 * minimatch 10.2.5 (GHSA-x, medium). 13.2.4, the newest release clear of every advisory, is not
 * offered: 11 majors below 24.0.5 [...]. To install 24.0.5 without it, override minimatch to ..."
 */
function heldAdviceText(item: Resolved, rc: RangeCheck): string {
  const advice = rc.held_advice;
  if (!advice) return "";
  const deps = advice.dependencies;
  const one = deps.length === 1;
  const named = andList(deps.map((d) => `${d.package} ${d.installs} (${d.advisories.join(", ")}, ${d.severity})`));
  const subject = advice.alternative ?? item.to;
  const notOffered = advice.not_offered
    ? ` ${advice.not_offered.version}, the newest release clear of every advisory, is not offered: ${advice.not_offered.reason}.`
    : "";
  // A high or critical one keeps the verdict at avoid; the override is still what clears it.
  const serious = deps.some((d) => d.severity === "high" || d.severity === "critical");
  const held = advice.alternative
    ? `${notOffered} The newest release clear of ${item.package}'s own advisories is ${subject}, which holds ${named}: check it with dependency_check.`
    : serious
      ? ` What keeps them out is a dependency they install: ${subject} holds ${named}. A high or critical advisory, so ${subject} as published stays avoid.${notOffered}`
      : ` Only a low or moderate advisory on a dependency they install keeps them out: ${subject} holds ${named}.${notOffered}`;
  const overrides = deps
    .filter((d) => d.fixed_in)
    .map((d) => {
      const major = (v: string) => v.split(".")[0];
      const newMajor = major(d.fixed_in!) !== major(d.installs) ? `, a new major of ${d.package}: check that ${item.package} works with it` : "";
      return `${d.package} to ${d.fixed_in}${newMajor}`;
    });
  const unfixed = deps.filter((d) => !d.fixed_in).map((d) => d.package);
  const how =
    overrides.length > 0
      ? ` To install ${subject} without ${one ? "it" : "them"}, override ${andList(overrides)} (npm "overrides", pnpm "overrides", Yarn "resolutions")${unfixed.length > 0 ? ` (no fixed release of ${andList(unfixed)} is known)` : ""}, or wait for a later ${item.package} release that moves past ${one ? "it" : "them"}.`
      : ` No fixed release of ${andList(unfixed)} is known: wait for one, and for a ${item.package} release that takes it, or accept the advisory knowingly.`;
  return `${held}${how}`;
}
