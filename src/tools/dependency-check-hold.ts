// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the one way through the release-age hold: a pure ruling on plain data
 * (dependency-check-signals.ts releaseAgeSignal turns it into the signal).
 *
 * A release under 3 days old is held so a compromised publish can be caught and pulled first. Up to
 * the 6.7.3 candidate two separate exceptions let one through: with `from`, a security fix no
 * release past the hold carried; with no `from`, a "waiver" when every older release on `to`'s line
 * had an advisory. Two independent reviews in a row found the young release let through while a
 * release past the hold could take its place: a settled release was judged on its own (absolutely)
 * rather than against `to` (one carrying exactly `to`'s low advisory, or the same affected pin, did
 * not count), prereleases never stood in, the waiver read `to`'s line alone, and a constraint's
 * range changed the answer for the release it resolved to (review 4, 2026-12-20). One rule now
 * decides both, and nothing in it reads the range asked for.
 *
 * Asked only where the judged release T has a publish time, the clock checks passed, and T is
 * inside the hold. T waits unless the ruling says let it through.
 *
 * 1. The pool (built by dependency-check-versions.ts holdFactsOf): installable releases other than
 *    T, prereleases only if T is one, one that does not support the project's Python only if T does
 *    not either, and with `from` none below it (`from` itself is in it).
 * 2. T's line (lineOf) is established when an installable release on it other than T (any position
 *    relative to `from`; a prerelease only if T is one) is settled.
 * 3. The neighbourhood: the pool's releases on T's line, or below T on any line, or anywhere when
 *    the line is not established.
 * 4. Settled: yes (a publish date read, past the hold, its age judged), no (inside the hold), or
 *    unknown (no date read, as on Go; or an age the clock helpers do not judge).
 * 5. Worse than T, on what is known: an advisory that affects R and whose record DECLARES T clear of
 *    it (a fixed release at or below T, or a span that opens above T) says worse; one that affects R
 *    while T is only outside what its record lists (no fix on record: `last_affected`, or a list of
 *    affected versions) says unknown, as does one whose range cannot decide R; one T is not shown
 *    clear of says nothing. What it holds or requires (where a judge reads it): not examined says unknown; an
 *    affected dependency T does not hold says worse (T not examined: unknown). Worse if any says
 *    worse, else unknown if any says unknown, else no.
 * 6. The ruling, in this order: (a) the advisory list is incomplete, or the facts were not built:
 *    wait, not shown. (b) A stand-in (settled yes, worse no) in the neighbourhood: wait, naming one.
 *    (c) One that may be a stand-in (settled yes or unknown, worse no or unknown): wait, not shown,
 *    saying how many and why. (d) With `from`, T above it and fixing an advisory that affects it:
 *    let through (a security fix is not held back). With no `from`, at least one settled release in
 *    the neighbourhood (each then worse): let through (no settled safe release). (e) Otherwise wait.
 *    "Fixes" counts only an advisory affecting `from` whose record declares T clear of it.
 */

export type Tri = "yes" | "no" | "unknown";

/** One release of the pool, as the ruling reads it. */
export interface HoldRelease {
  version: string;
  /** Its own line (lineOf), for the words only. */
  line?: string | null;
  /** On T's line (lineOf of its own version equals T's). */
  onLine: boolean;
  /** Below T in the ecosystem's order. */
  belowT: boolean;
  settled: Tri;
  /** With `settled` unknown: no publish date was read, or its age was not judged on this host's clock. */
  settledUnknown?: "no_date" | "age_unread";
  worse: Tri;
  /**
   * With `worse` unknown: an advisory's range cannot decide it; an advisory affects it and names no
   * fix or bound that declares T clear (`unfixed`: T is only outside the releases it lists); or what it
   * (or T) holds or requires was not examined.
   */
  worseUnknown?: { range?: boolean; unfixed?: boolean; holdings?: boolean };
  /**
   * For the words only: an advisory is known to affect it that T is not shown clear of (the range
   * cannot decide T). The ruling counts it no worse; the answer never names it as the release to
   * write instead, since a check of it alone may refuse it.
   */
  knownAffected?: boolean;
}

export interface HoldInput {
  /** The pool, ascending by version (the newest last). Releases outside the neighbourhood may be left out. */
  releases: HoldRelease[];
  lineEstablished: boolean;
  /** T's line, for the words only. */
  line?: string | null;
  /** `from` was given. */
  from: boolean;
  /** T is above `from`. */
  aboveFrom: boolean;
  /** T fixes an advisory affecting `from`, as its record declares (a fixed release at or below T, or a span opening above T). */
  fixes: boolean;
  /** For the words only: the ids of the advisories affecting `from` whose record declares T clear of them. */
  declaredFixes?: readonly string[];
  /** The package's advisory list is incomplete (Resolved.listGap / batchUnread). */
  listIncomplete: boolean;
  /** The facts about the other releases were built for T. */
  factsBuilt: boolean;
  /** The release the range check already names as its settled pick (dependency-check-reason.ts settledRelease). */
  preferred?: string | null;
}

interface Words {
  /** T's line, and whether it is established (for the words). */
  line: string | null;
  established: boolean;
  /** The advisories affecting `from` whose record declares T clear of them (absent: every one the signal counts as fixed). */
  declaredFixes?: readonly string[];
}

export type HoldRuling = Words &
  (
    | { ruling: "wait"; ground: "not_shown"; why: "list_incomplete" | "not_compared" }
    | { ruling: "wait"; ground: "stand_in"; standIn: HoldRelease; preferred: boolean }
    | { ruling: "wait"; ground: "maybe"; count: number; noDate: number; ageUnread: number; range: number; unfixed: number; holdings: number }
    | { ruling: "let_through"; ground: "security_fix"; settled: number }
    | { ruling: "let_through"; ground: "no_settled_safe_release"; settled: number }
    | { ruling: "wait"; ground: "plain" }
  );

/** Where a stand-in is, in words: "on its line (1.x)", "on another line (1.x), below 2.0.1", "on another line (0.13.x)". */
export function standInPlace(s: HoldRelease, to: string, line: string | null): string {
  if (s.onLine) return `on ${to}'s line${line ? ` (${line})` : ""}`;
  const own = s.line ? ` (${s.line})` : "";
  return s.belowT ? `on another line${own}, below ${to}` : `on another line${own}`;
}

/** The ruling on a judged release inside the hold (the head of this file). */
export function holdRuling(input: HoldInput): HoldRuling {
  const words: Words = { line: input.line ?? null, established: input.lineEstablished, ...(input.declaredFixes ? { declaredFixes: input.declaredFixes } : {}) };
  if (input.listIncomplete) return { ...words, ruling: "wait", ground: "not_shown", why: "list_incomplete" };
  if (!input.factsBuilt) return { ...words, ruling: "wait", ground: "not_shown", why: "not_compared" };
  const near = input.releases.filter((r) => r.onLine || r.belowT || !input.lineEstablished);
  const standIns = near.filter((r) => r.settled === "yes" && r.worse === "no");
  if (standIns.length > 0) {
    const newest = (rs: HoldRelease[]) => (rs.length > 0 ? rs[rs.length - 1] : undefined);
    const preferred = input.preferred ? standIns.find((r) => r.version === input.preferred) : undefined;
    const standIn = preferred ?? newest(standIns.filter((r) => r.onLine)) ?? newest(standIns.filter((r) => r.belowT)) ?? newest(standIns)!;
    return { ...words, ruling: "wait", ground: "stand_in", standIn, preferred: preferred !== undefined };
  }
  const maybe = near.filter((r) => r.settled !== "no" && r.worse !== "yes");
  if (maybe.length > 0) {
    const count = (p: (r: HoldRelease) => boolean) => maybe.filter(p).length;
    return {
      ...words,
      ruling: "wait",
      ground: "maybe",
      count: maybe.length,
      noDate: count((r) => r.settled === "unknown" && r.settledUnknown === "no_date"),
      ageUnread: count((r) => r.settled === "unknown" && r.settledUnknown !== "no_date"),
      range: count((r) => r.worse === "unknown" && r.worseUnknown?.range === true),
      unfixed: count((r) => r.worse === "unknown" && r.worseUnknown?.unfixed === true),
      holdings: count((r) => r.worse === "unknown" && r.worseUnknown?.holdings === true),
    };
  }
  // Every release in the neighbourhood is inside the hold or worse than T.
  const settled = near.filter((r) => r.settled === "yes").length;
  if (input.from) {
    if (input.aboveFrom && input.fixes) return { ...words, ruling: "let_through", ground: "security_fix", settled };
  } else if (settled > 0) {
    return { ...words, ruling: "let_through", ground: "no_settled_safe_release", settled };
  }
  return { ...words, ruling: "wait", ground: "plain" };
}
