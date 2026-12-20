// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the one way through the release-age hold: a pure ruling on plain data
 * (dependency-check-signals.ts releaseAgeSignal turns it into the signal).
 *
 * A release under 3 days old is held so a compromised publish (a stolen publish token) can be caught
 * and pulled first. Whoever holds the token chooses version numbers, dist-tags and what a new release
 * depends on, and can deprecate, yank, retract or delete releases and (PyPI) add files to an old one.
 * They do not control the advisory database, the publish times of releases that stay, or (npm,
 * crates.io, Go) the content of an existing version. On PyPI they DO control what any existing release
 * installs (they can add a file pip prefers) and can delete releases (review 7). Nine review rounds
 * each found a let-through resting on something the token holder controls: what a release holds
 * (review 6, R6-1), which releases are withdrawn (R6-6), any release at or above a record's fix (R6-2),
 * a release list read in part (R6-3), a PyPI file added to the fix itself, to a settled release, or
 * with a Python requirement nobody meets (review 7, R7-1), and a PyPI file added to the maintainer's
 * own fix within minutes of its first, which no window can tell from the maintainer's wheels
 * (review 10, R10-1). So on PyPI nothing inside the hold is let through (P below); elsewhere the
 * let-through rests on the advisory database (and when each issue was first published) and on the
 * publish times of releases that stay.
 *
 * Asked only where the judged release T has a publish time, the clock checks passed, and T is inside
 * the hold. T waits unless ALL of L1 to L4 hold; then, and only then, it is let through.
 *
 * L1. T is the named fix. An advisory record of the package has a readable range whose `fixed`
 *     event EQUALS T (not "at or above": a release above the named fix is never one), and the record's
 *     issue was first published at most 7 days before T was: the earliest `published` of the record
 *     and of every record of the package that shares an id or an alias with it, transitively (an
 *     issue with no dated record names nothing: a fix announced long before the release that claims
 *     to be it, or one the maintainer never published, is held; review 7, R7-2; a late alias record,
 *     a PYSEC years after its GHSA, does not open the window again; review 10, R10-4). No other published release equals T in the ecosystem's order (a twin:
 *     PyPI 1.0.4 beside 1.0.4.0, or build metadata). With `from`: T is above `from`, and `from` lies in
 *     the range that `fixed` closes. A PyPI release that gained a file more than 10 minutes after its
 *     first is never let through, whatever the age of its first file (R7-1d).
 * L2. The facts are whole: the advisory list is complete, and the release list is every published
 *     release (crates.io read in part is not). Not whole: wait, not shown.
 * L3. Nothing settled can take its place, withdrawn releases counted. The pool (built by
 *     dependency-check-versions.ts holdFactsOf): every published release other than T, withdrawn
 *     ones included, a prerelease only if T is one, one the project's Python cannot install only if
 *     T cannot either, and with `from` none below it. The neighbourhood: on T's line, or below T on
 *     any line, or the whole pool when T's line has no other settled release. Each neighbour that is
 *     settled, or whose age is unknown, must be WORSE: known affected by an advisory of the package
 *     whose record declares T clear (osv-ranges.ts recordDeclaresClear). What a release holds or
 *     requires never makes it worse. A PyPI release whose first file is past the hold and that was
 *     given a file inside it is of an age not known here: it holds T back and is never named (R7-1).
 *     A PyPI release supports the project's Python when any of its files does (R7-1c: adding a file
 *     never takes a release out of the pool). A neighbour that is not worse holds T back; it is named (the
 *     stand-in) only when it is settled, not withdrawn, has nothing unknown and is within the
 *     alternative's distance limits (holdRulingOf), and otherwise the reason is said.
 * L4. With no `from`, at least one settled neighbour exists (each then worse by L3).
 * P.  PyPI (`filesAddable`): never let through. An upload token can add a file to any release, pip
 *     installs the file it prefers, and nothing tells that file from the maintainer's; honest
 *     releases spread their files over up to 10 minutes, so no window separates the two (review 10,
 *     R10-1). Where L1 to L4 would let T through, T waits on its own ground (`files_addable`), which
 *     says that T is the fix a record names, why PyPI lets nothing through, and when it clears. A
 *     neighbour whose Python requirement does not read is in the pool and holds T back, never named
 *     (R10-3: whether the project's Python installs it is not known).
 *
 * The ruling, in this order: (a) not whole: wait, not shown. (b) A neighbour that can be named:
 * wait, naming it. (c) One that holds T back and cannot be named: wait, saying how many and why.
 * (d) L1 fails: wait. (e) PyPI: wait (`files_addable`). (f) With `from`: let through (a security
 * fix is not held back); with no `from`, a settled neighbour: let through (no settled safe release).
 * (g) Otherwise wait. The range asked plays no part.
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
  /** Past the hold (yes), inside it (no), or of an age not known (unknown). */
  settled: Tri;
  /**
   * With `settled` unknown: no publish date was read, its age was not judged on this host's clock, or
   * (PyPI) its first file is past the hold and a file was added to it inside the hold (holdRulingOf:
   * installing it now takes that file, and adding a file to a release must never help a young one
   * through; review 7, R7-1).
   */
  settledUnknown?: "no_date" | "age_unread" | "file_added";
  /** Worse than T: known affected by an advisory of the package whose record declares T clear (L3). */
  worse: Tri;
  /**
   * With `worse` unknown: an advisory's range cannot decide it (`range`); an advisory affects it whose
   * record does not declare T clear (`unfixed`: T is only outside what the record holds); what it (or
   * T) holds or requires was not examined (`holdings`); it holds an affected dependency T does not
   * (`holdsMore`: the publisher chooses what T holds, so that never makes it worse).
   */
  worseUnknown?: { range?: boolean; unfixed?: boolean; holdings?: boolean; holdsMore?: boolean };
  /**
   * An advisory is known to affect it that T is not shown clear of (the range cannot decide T): it
   * holds T back, and is not named (a check of it alone may refuse it).
   */
  knownAffected?: boolean;
  /** Withdrawn: deprecated (npm), yanked (crates.io, PyPI), unpublished (npm) or retracted (Go). In the pool; never named. */
  withdrawn?: boolean;
  /** PyPI: its Python requirement does not read, so whether the project's Python installs it is not known. In the pool; never named (R10-3). */
  pythonUnread?: boolean;
  /** Its first publish time, for the distance limit (holdRulingOf). */
  publishedAt?: string | null;
  /** PyPI: its newest file, uploaded more than 10 minutes after its first (holdRulingOf reads it with `publishedAt`). */
  newestFileAt?: string;
  /** Too far back to be named in T's place (the alternative's distance limits; set by holdRulingOf). */
  farBack?: boolean;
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
  /**
   * L1: the advisories (ids) with a readable range whose `fixed` event equals T (with `from`: a range
   * holding `from`) and whose record was published at most 7 days before T was.
   */
  namedFix: readonly string[];
  /** For the words: those of `namedFix` whose record declares an informational class, not a vulnerability (review 14, H1). */
  namedInformational?: readonly string[];
  /** L1, for the words: those that name T so but whose record is older than that (daysBefore), or undated (null). */
  namedStale?: ReadonlyArray<{ id: string; daysBefore: number | null; firstId?: string }>;
  /** For the words of a let-through: settled releases in the neighbourhood the pool leaves out (prereleases). */
  leftOut?: { prerelease: number };
  /** P: PyPI, where an upload token can add a file to any release: nothing inside the hold is let through. */
  filesAddable?: boolean;
  /** L1: another published release equal to T in the ecosystem's order. */
  twin?: string | null;
  /** L1: PyPI, T's first file is past the hold and a file was added to it inside the hold. */
  fileAdded?: boolean;
  /** The package's advisory list is incomplete (Resolved.listGap / batchUnread). */
  listIncomplete: boolean;
  /** The facts about the other releases were built for T. */
  factsBuilt: boolean;
  /** The release list the facts were built from is not every published release. */
  releasesPartial?: boolean;
  /** The release the range check already names as its settled pick (dependency-check-reason.ts settledRelease). */
  preferred?: string | null;
  /** For the words: the young release below T that a record names as fixed (with `from`, fixing it). */
  namedFixBelow?: { version: string; publishedAt: string | null; newestFileAt?: string } | null;
  /** For the words, with `from`: per advisory id and alias whose readable ranges hold `from`, their `fixed` events. */
  fixedForFrom?: Readonly<Record<string, readonly string[]>>;
}

/** Why T is or is not the named fix (L1), for the words of every ruling. */
export type FixStanding = "named" | "file_added" | "twin" | "not_upgrade" | "stale" | "not_named";

interface Words {
  /** T's line, and whether it is established (for the words). */
  line: string | null;
  established: boolean;
  /** L1, and the advisories whose record names T as fixed. */
  fix: FixStanding;
  namedFix: readonly string[];
  namedInformational: readonly string[];
  namedStale: ReadonlyArray<{ id: string; daysBefore: number | null; firstId?: string }>;
  twin: string | null;
  namedFixBelow: { version: string; publishedAt: string | null; newestFileAt?: string } | null;
  fixedForFrom: Readonly<Record<string, readonly string[]>>;
  leftOut: { prerelease: number };
}

export type HoldRuling = Words &
  (
    | { ruling: "wait"; ground: "not_shown"; why: "list_incomplete" | "not_compared" | "releases_partial" }
    | { ruling: "wait"; ground: "stand_in"; standIn: HoldRelease; preferred: boolean }
    | {
        ruling: "wait";
        ground: "maybe";
        /** The releases that hold T back and are not named; each counted once here, and once per reason below. */
        count: number;
        noDate: number;
        ageUnread: number;
        fileAdded: number;
        pythonUnread: number;
        range: number;
        unfixed: number;
        holdings: number;
        holdsMore: number;
        knownAffected: number;
        withdrawn: number;
        farBack: number;
      }
    | { ruling: "wait"; ground: "files_addable"; settled: number }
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

/** L1, read in order: a file added to the release, a twin, an upgrade, then a fresh record's `fixed` event equal to T, then a stale one. */
function fixStanding(input: HoldInput): FixStanding {
  if (input.fileAdded === true) return "file_added";
  if (input.twin) return "twin";
  if (input.from && !input.aboveFrom) return "not_upgrade";
  if (input.namedFix.length > 0) return "named";
  return (input.namedStale ?? []).length > 0 ? "stale" : "not_named";
}

/** A neighbour that holds T back and can be named in its place: settled, not worse, nothing unknown, not withdrawn, not too far back. */
export function nameable(r: HoldRelease): boolean {
  return r.settled === "yes" && r.worse === "no" && r.knownAffected !== true && r.withdrawn !== true && r.farBack !== true && r.pythonUnread !== true;
}

/** The ruling on a judged release inside the hold (the head of this file). */
export function holdRuling(input: HoldInput): HoldRuling {
  const words: Words = {
    line: input.line ?? null,
    established: input.lineEstablished,
    fix: fixStanding(input),
    namedFix: input.namedFix,
    namedInformational: input.namedInformational ?? [],
    namedStale: input.namedStale ?? [],
    twin: input.twin ?? null,
    namedFixBelow: input.namedFixBelow ?? null,
    fixedForFrom: input.fixedForFrom ?? {},
    leftOut: input.leftOut ?? { prerelease: 0 },
  };
  // L2.
  if (input.listIncomplete) return { ...words, ruling: "wait", ground: "not_shown", why: "list_incomplete" };
  if (!input.factsBuilt) return { ...words, ruling: "wait", ground: "not_shown", why: "not_compared" };
  if (input.releasesPartial === true) return { ...words, ruling: "wait", ground: "not_shown", why: "releases_partial" };
  // L3: every settled neighbour, and every one of an unknown age, must be worse.
  const near = input.releases.filter((r) => r.onLine || r.belowT || !input.lineEstablished);
  const holding = near.filter((r) => r.settled !== "no" && r.worse !== "yes");
  const standIns = holding.filter(nameable);
  if (standIns.length > 0) {
    const newest = (rs: HoldRelease[]) => (rs.length > 0 ? rs[rs.length - 1] : undefined);
    const preferred = input.preferred ? standIns.find((r) => r.version === input.preferred) : undefined;
    const standIn = preferred ?? newest(standIns.filter((r) => r.onLine)) ?? newest(standIns.filter((r) => r.belowT)) ?? newest(standIns)!;
    return { ...words, ruling: "wait", ground: "stand_in", standIn, preferred: preferred !== undefined };
  }
  if (holding.length > 0) {
    const count = (p: (r: HoldRelease) => boolean) => holding.filter(p).length;
    return {
      ...words,
      ruling: "wait",
      ground: "maybe",
      count: holding.length,
      noDate: count((r) => r.settled === "unknown" && r.settledUnknown === "no_date"),
      ageUnread: count((r) => r.settled === "unknown" && r.settledUnknown === "age_unread"),
      fileAdded: count((r) => r.settled === "unknown" && r.settledUnknown === "file_added"),
      pythonUnread: count((r) => r.pythonUnread === true),
      range: count((r) => r.worse === "unknown" && r.worseUnknown?.range === true),
      unfixed: count((r) => r.worse === "unknown" && r.worseUnknown?.unfixed === true),
      holdings: count((r) => r.worse === "unknown" && r.worseUnknown?.holdings === true),
      holdsMore: count((r) => r.worse === "unknown" && r.worseUnknown?.holdsMore === true),
      knownAffected: count((r) => r.knownAffected === true),
      withdrawn: count((r) => r.withdrawn === true),
      farBack: count((r) => r.farBack === true),
    };
  }
  // L1.
  if (words.fix !== "named") return { ...words, ruling: "wait", ground: "plain" };
  // L4. Every neighbour is inside the hold or worse than T.
  const settled = near.filter((r) => r.settled === "yes").length;
  // P. PyPI lets nothing inside the hold through, a named fix included (review 10, R10-1).
  if (input.filesAddable === true) return { ...words, ruling: "wait", ground: "files_addable", settled };
  if (input.from) return { ...words, ruling: "let_through", ground: "security_fix", settled };
  if (settled > 0) return { ...words, ruling: "let_through", ground: "no_settled_safe_release", settled };
  return { ...words, ruling: "wait", ground: "plain" };
}

/**
 * Why the releases that hold T back are not named (the "maybe" ground), with how many each: one
 * release may have several reasons, and each it has is counted.
 */
export function heldBackReasons(ruling: Extract<HoldRuling, { ground: "maybe" }>, to: string): string {
  const one = ruling.count === 1;
  /** "it", or "2 of them"; with a verb agreeing: `is`/`are`, `was`/`were`, `holds or requires`/`hold or require`. */
  const n = (k: number) => (one ? "it" : `${k} of them`);
  const verb = (k: number, singular: string, plural: string) => `${n(k)} ${one || k === 1 ? singular : plural}`;
  const parts = [
    ruling.withdrawn > 0 ? `${verb(ruling.withdrawn, "was", "were")} withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes ${to} can do` : null,
    ruling.farBack > 0 ? `${verb(ruling.farBack, "is", "are")} more than a major below ${to} or more than 18 months old, too far back to name` : null,
    ruling.noDate > 0 ? `no publish date was read for ${n(ruling.noDate)}` : null,
    ruling.ageUnread > 0 ? `the age of ${n(ruling.ageUnread)} was not judged on this host's clock` : null,
    ruling.fileAdded > 0
      ? `a file was added to ${n(ruling.fileAdded)} inside the hold, ${one || ruling.fileAdded === 1 ? "its" : "their"} first file being past it, and installing ${one || ruling.fileAdded === 1 ? "it" : "them"} now takes that file`
      : null,
    ruling.pythonUnread > 0
      ? `the Python requirement of ${n(ruling.pythonUnread)} does not read, so whether the project's Python installs ${one || ruling.pythonUnread === 1 ? "it" : "them"} is not known`
      : null,
    ruling.range > 0 ? `an advisory's range cannot decide ${n(ruling.range)}` : null,
    ruling.knownAffected > 0 ? `an advisory affects ${n(ruling.knownAffected)} whose range cannot decide ${to}` : null,
    ruling.unfixed > 0 ? `an advisory affects ${n(ruling.unfixed)} whose record does not declare ${to} clear (${to} is only outside the releases it lists, which is not a fix anyone declared)` : null,
    ruling.holdsMore > 0
      ? `${verb(ruling.holdsMore, "holds or requires", "hold or require")} an affected dependency that ${to} does not, and what ${to} holds is its publisher's choice, so that makes ${ruling.holdsMore === 1 || one ? "it" : "them"} no worse`
      : null,
    ruling.holdings > 0 ? `what ${verb(ruling.holdings, "holds or requires", "hold or require")} (or what ${to} does) was not examined` : null,
  ].filter((p): p is string => p !== null);
  return parts.join("; ");
}
