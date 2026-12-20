// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the release-age hold on the releases a range check names, when their age
 * cannot be judged from this host's clock.
 *
 * The hold on the judged version says a wrong host clock and judges no age from it
 * (dependency-check-signals.ts releaseAgeSignal, audit 2026-12-14 m3). The releases a constraint
 * answer names (`safe`, `range_check`) were still judged by the same clock: on a host 10 days
 * ahead, `{npm, x, "3.x"}` named a release 0.6 days old as the newest safe one with nothing said;
 * on one 400 days behind, releases a year old were "published under 3 days ago, inside the release
 * hold" and passed over.
 *
 * Here a release's age is one of three things, and each release a range check names is said as
 * dependency_check on that release alone would say it:
 * - young: inside the hold, by a clock nothing doubts (the exact check says wait);
 * - not judged (`unread`): the registries' own answers say this host's clock is off
 *   (live/host-clock.ts), or the release is dated after this host's clock (the exact check says
 *   unknown, for the same two reasons);
 * - settled otherwise, and for a release with no date (Go: dependency-check-godates.ts).
 * A release whose age is not judged is passed over where a settled one can take its place
 * (dependency-check-versions.ts applyHold), is never called young, and when it is named or was
 * passed over it is listed in `age_unread` with the reason in `too_new_note`.
 *
 * The alternative outside the range is held to more than a pick in it (review 2026-12-15): it is
 * offered in place of what was asked for, on two readings of its age (past the hold, and not too
 * far back: dependency-check-held.ts), so one whose age is not judged is not offered at all.
 * `outside_age_unread` names it and says why (withholdOutside).
 *
 * 2026-12-17: with the clock known to be off, an age that is not judged can still be known to be
 * past the hold: the registries' own answers prove a moment that has passed, and a release whose
 * age counted from it is the hold plus the clock tolerance or more is past the hold whichever clock
 * is right (live/host-clock.ts registriesNowAtLeast, provablyPastHold; the exact check then says
 * proceed). Such a release is settled for the hold, so a pick in the range can be made among them
 * as on a right clock; `holdUnread` is what the picks read. The alternative outside the range still
 * reads `unread`: a lower bound on an age says nothing of how far back it is.
 */

import { CLOCK_TOLERANCE_MS, clockRemedyClause, clockRemedyWords, clockSkewWords, clockSpanWords, hostClockSkew, provablyPastHold, registriesNowAtLeast, type HostClockSkew } from "../live/host-clock.js";
import { heldSince, type PackageReleaseIndex, type RegistryLookup } from "../live/release-metadata.js";
import { namedPicks, undatedWords } from "./dependency-check-godates.js";
import { lookupKey, type Resolved } from "./dependency-check-items.js";
import { compareIn, noteYoungOutside, type RangeCheck } from "./dependency-check-versions.js";

const DAY_MS = 86_400_000;
/** The release-age hold in days (dependency-check-signals.ts WAIT_DAYS). */
const HOLD_DAYS = 3;

/** How the hold reads one package's releases in one check. */
export interface PickAges {
  /** Inside the release-age hold, by a clock that nothing doubts. */
  young: (version: string) => boolean;
  /** Dated, but its age is not judged: the host's clock is known to be off, or the release is dated after it. */
  unread: (version: string) => boolean;
  /**
   * Its age is not judged (`unread`) and nothing shows it past the hold either: with the clock known
   * to be off, the registries' own time does not prove it. What the hold on a pick in a range reads.
   */
  holdUnread: (version: string) => boolean;
}

/**
 * The time the hold dates a release by (epoch ms): its publish time, or (PyPI) its newest file's
 * when later (release-metadata.ts heldSince); null when the registry gave none that is a date.
 */
/** PyPI: a release not dated because one file's upload time does not read, another file of which was uploaded inside the hold. */
export function youngByAReadFile(release: { fileTimeUnread?: true; newestReadFileAt?: string } | undefined, now: Date): boolean {
  const t = release?.fileTimeUnread && release.newestReadFileAt ? Date.parse(release.newestReadFileAt) : Number.NaN;
  return Number.isFinite(t) && (now.getTime() - t) / DAY_MS < HOLD_DAYS;
}

function datedAt(index: PackageReleaseIndex, version: string): number | null {
  const at = heldSince(index.releases[version]);
  const t = at ? Date.parse(at) : Number.NaN;
  return Number.isFinite(t) ? t : null;
}

/**
 * The hold's reading of `index`'s releases at `now`; `clock` is what the registries' answers say of
 * this host's clock, and `registriesNow` the latest moment two of them prove has passed.
 */
export function pickAges(
  index: PackageReleaseIndex,
  now: Date,
  clock: HostClockSkew | null = hostClockSkew(),
  registriesNow: number | null = registriesNowAtLeast(now.getTime()),
): PickAges {
  const unread = (version: string) => {
    const t = datedAt(index, version);
    return t !== null && (clock !== null || t - now.getTime() > CLOCK_TOLERANCE_MS);
  };
  const young = (version: string) => {
    const t = datedAt(index, version);
    // PyPI, not dated (a file's upload time does not read): inside the hold when a file whose time reads is (review 14, H2).
    if (t === null) return youngByAReadFile(index.releases[version], now);
    return !unread(version) && (now.getTime() - t) / DAY_MS < HOLD_DAYS;
  };
  const holdUnread = (version: string) => {
    const t = datedAt(index, version);
    // Past the hold whichever clock is right: said only under a clock known to be off, as the exact check says it (releaseAgeSignal).
    return t !== null && unread(version) && !(clock !== null && provablyPastHold(t, registriesNow, HOLD_DAYS));
  };
  return { young, unread, holdUnread };
}

/**
 * A release outside the range whose age is not judged is not the alternative: it is taken out of
 * `newest_safe_outside_range` when it stands there, and `outside_age_unread` says which release
 * it was, why its age was not judged and what to do. The first one noted is kept (the newest).
 */
export function withholdOutside(rc: RangeCheck, index: PackageReleaseIndex, version: string, now: Date, clock: HostClockSkew | null = hostClockSkew()): void {
  if (rc.newest_safe_outside_range === version) rc.newest_safe_outside_range = null;
  if (rc.outside_age_unread) return;
  const t = datedAt(index, version) ?? now.getTime();
  const why = clock
    ? clockSkewWords(clock, now.toISOString())
    : `it is dated ${heldSince(index.releases[version])}, about ${clockSpanWords(t - now.getTime())} after this host's clock (${now.toISOString()}): the host clock is behind by at least that, or the registry's date is wrong`;
  rc.outside_age_unread = {
    version,
    note:
      `${version}, a release outside it that ${index.name}'s own advisories leave clear, is not offered as the alternative: ${why}, ` +
      `so its age was not judged (neither the ${HOLD_DAYS}-day release hold nor how far back it is). ${clockRemedyWords(clock)}`,
  };
  rc.host_clock ??= clock ? clock.direction : "behind";
}

const list = (vs: string[]) => (vs.length <= 1 ? vs.join("") : `${vs.slice(0, -1).join(", ")} and ${vs[vs.length - 1]}`);

/**
 * One range check, once every pick in it is final: the releases it names whose age was not judged
 * are listed in `age_unread`, with those passed over for that reason, and `too_new_note` says why
 * and what to do. With the clock known to be off, a release an earlier stage of the same call still
 * called young (the readings came later) is not left called so.
 *
 * A pick the registries' own time proves past the hold is settled and is not listed. Where one is
 * named, the newest safe releases not proven past it (passed over for it) are listed, as those
 * dated after the clock are, and the note says which picks are past the hold on either clock.
 */
export function noteUnreadAges(
  rc: RangeCheck,
  index: PackageReleaseIndex,
  now: Date,
  clock: HostClockSkew | null = hostClockSkew(),
  registriesNow: number | null = registriesNowAtLeast(now.getTime()),
): void {
  const { young, unread, holdUnread } = pickAges(index, now, clock, registriesNow);
  // A young release named outside the range is said to be inside the hold, as a young pick in it is (and under a doubted clock, folded into age_unread below).
  noteYoungOutside(rc, young, index.ecosystem, index);
  const sorted = (vs: string[]) => [...new Set(vs)].sort((a, b) => compareIn(index.ecosystem, a, b));
  // The alternative outside the range is not offered on an unjudged age, whichever stage named it.
  const outside = rc.newest_safe_outside_range;
  if (outside && unread(outside)) withholdOutside(rc, index, outside, now, clock);
  const picks = namedPicks(rc).filter(holdUnread);
  if (clock) {
    const proven = sorted(namedPicks(rc).filter((v) => unread(v) && !holdUnread(v)));
    const passedOver = proven.length > 0 ? rc.safe_versions.filter(holdUnread) : [];
    const flagged = sorted([...picks, ...passedOver, ...(rc.too_new ?? [])]);
    if (flagged.length === 0) return;
    // Go: a named release with no publish date read is listed for that, not for the clock, and what
    // is said of it stays (it was dropped with the note this branch rewrites; audit 2026-12-19).
    const undated = namedPicks(rc).filter((v) => index.releases[v] !== undefined && !index.releases[v].publishedAt && (rc.age_unread ?? []).includes(v));
    const all = sorted([...(rc.age_unread ?? []).filter((v) => !undated.includes(v)), ...flagged]);
    const one = all.length === 1;
    delete rc.too_new;
    rc.age_unread = sorted([...all, ...undated]);
    rc.host_clock = clock.direction;
    const settled = proven.filter((v) => !all.includes(v));
    const noDate = undated.length > 0 ? `; ${undatedWords(undated)}` : "";
    rc.too_new_note =
      `${clockSkewWords(clock, now.toISOString())}, so whether ${list(all)} ${one ? "is" : "are"} inside the ${HOLD_DAYS}-day release hold was not checked` +
      `${clock.direction === "behind" ? "" : " (a release that looks past the hold on this clock may still be inside it)"}: ${clockRemedyClause(clock)} before writing ${one ? "it" : "any of them"}` +
      (settled.length > 0
        ? `; ${list(settled)} ${settled.length === 1 ? "is" : "are"} past the hold whichever clock is right (${settled.length === 1 ? "its" : "their"} age was counted from the time the registries' answers carried)`
        : "") +
      noDate;
    return;
  }
  // Dated after this host's clock, and named or among the newest safe releases passed over for it.
  const flagged = sorted([...picks, ...rc.safe_versions.filter(unread)]);
  if (flagged.length === 0) return;
  const latest = flagged.reduce((a, b) => ((datedAt(index, b) ?? 0) > (datedAt(index, a) ?? 0) ? b : a));
  const one = flagged.length === 1;
  const words =
    `${list(flagged)} ${one ? "is" : "are"} dated after this host's clock (${now.toISOString()}; ${latest} is dated ${heldSince(index.releases[latest])}, about ${clockSpanWords((datedAt(index, latest) ?? 0) - now.getTime())} after it): ` +
    `the host clock is behind by at least that, or the registry's date is wrong, so whether ${one ? "it is" : "they are"} inside the ${HOLD_DAYS}-day release hold was not checked: ` +
    `set the host's clock and ask again before writing ${one ? "it" : "any of them"}`;
  rc.age_unread = sorted([...(rc.age_unread ?? []), ...flagged]);
  rc.host_clock = "behind";
  rc.too_new_note = rc.too_new_note ? `${rc.too_new_note}; ${words}` : words;
}

/** Every range check of a pass, before the answers are built (dependency-check.ts checkPass). */
export function noteUnreadPickAges(items: Resolved[], indexes: Map<string, RegistryLookup<PackageReleaseIndex>>, now: Date): void {
  const clock = hostClockSkew();
  const registriesNow = registriesNowAtLeast(now.getTime());
  for (const item of items) {
    const lookup = indexes.get(lookupKey(item));
    if (item.rangeCheck && lookup?.status === "ok") noteUnreadAges(item.rangeCheck, lookup.data, now, clock, registriesNow);
  }
}
