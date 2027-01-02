// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check and what an npm release holds (audit 6.2.5 D-4).
 *
 * `{to: "4.20.0"}` for express said proceed, and `{to: "4.x"}` named 4.20.0 the smallest safe
 * release: no advisory of express affects it, but it exact-pins qs 6.11.0, cookie 0.6.0,
 * body-parser 1.20.3 and path-to-regexp 0.1.10, all affected, and installing it installs them.
 * An agent wrote it from that answer. Here the releases a check judges (an exact `to`, a
 * constraint's pick and the smallest and newest safe releases in range) are judged with their held
 * dependencies too (held-dependencies.ts): an affected one makes `to` review or avoid by the same
 * severity rule as its own advisories, and keeps the release out of the safe ones.
 *
 * Fail closed: when the registry or OSV cannot answer, `to` is `unknown` (never proceed), and no
 * release whose held dependencies could not be judged is named safe (the answer says NOT CHECKED,
 * never a wider safe set than a healthy run gives: r7 blocker).
 */

import { heldAdvisories, heldSeverity, HELD_CANDIDATES, type AdvisoryQuery, type HeldCheck, type HeldDependency } from "../live/held-dependencies.js";
import { isRequirementEcosystem, requirementAdvisories, type RequirementEcosystem, type RequirementSources } from "../live/release-requirements.js";
import { cleanFixTarget, type FixPathSources } from "../live/fix-paths.js";
import { advisoriesAffecting, advisoryAffects, type AdvisoryRanges } from "../live/osv-ranges.js";
import { heldSince, type CheckEcosystem, type PackageReleaseIndex } from "../live/release-metadata.js";
import { compareVersions } from "../live/version-compare.js";
import { remainingCallBudgetMs } from "../call-budget.js";
import { unofferedReleases } from "../live/withdrawn-releases.js";
import { hostClockSkew } from "../live/host-clock.js";
import { pickAges, withholdOutside, type PickAges } from "./dependency-check-clock.js";
import { isPrereleaseIn, rangeAdmits, versionParts, type HeldAdvice, type RangeCheck } from "./dependency-check-versions.js";

/** Outside a tool call (no call budget): time a check may spend judging held dependencies, in all. */
const HELD_CHECK_BUDGET_MS = 10_000;
/** Inside a tool call: kept back from the call's remaining budget for writing the answer. */
const JUDGE_RESERVE_MS = 2_500;

/**
 * When a judge stops waiting. Inside a tool call it follows the call's remaining budget, less the
 * reserve, at each judge() (a fixed bound from the first item dropped safe picks a call had time
 * for); outside one it is HELD_CHECK_BUDGET_MS from the first judge(), kept in `first`.
 */
function judgeDeadline(first: { at: number | null }): number {
  const remaining = remainingCallBudgetMs();
  if (Number.isFinite(remaining)) return Date.now() + Math.max(0, remaining - JUDGE_RESERVE_MS);
  first.at ??= Date.now() + HELD_CHECK_BUDGET_MS;
  return first.at;
}
/** The newest safe releases a range check lists (RangeCheck.safe_versions), judged as well. */
const NEWEST_LISTED = 8;

export const HELD_RANGE_NOTE =
  "releases that install a dependency with a known advisory (an exact pin, or a range whose newest admitted release is affected), or whose such dependencies could not be checked, are not counted safe";

export class HeldJudge {
  private readonly checks = new Map<string, HeldCheck>();
  /** The checks that rest on a batch answer (a release that holds nothing needs none). */
  private readonly fromBatch = new Set<string>();
  /** Per package: every release's held specs, or null when the registry could not be read. */
  private readonly specs = new Map<string, Record<string, Record<string, string>> | null>();
  /**
   * When the judging budget runs out (judgeDeadline): outside a call it starts at the first judge(),
   * not at construction, so the registry reads the call makes first (prefetch() runs beside them)
   * never spend it.
   */
  private readonly first: { at: number | null } = { at: null };
  private get deadline(): number {
    const remaining = remainingCallBudgetMs();
    if (Number.isFinite(remaining)) return Date.now() + Math.max(0, remaining - JUDGE_RESERVE_MS);
    return this.first.at ?? Date.now() + HELD_CHECK_BUDGET_MS;
  }

  constructor(
    private readonly sources: FixPathSources | null,
    private readonly query: AdvisoryQuery,
  ) {}

  /** Each package's held specs, read once: requested by prefetch() or the first judge(), awaited by every later one. */
  private readonly specsRead = new Map<string, Promise<void>>();

  /**
   * Start reading what these packages' releases hold, without waiting: the call starts it beside
   * its registry reads, and judge() awaits the same request (they were read one package after
   * another, after every registry read had finished).
   */
  prefetch(pkgs: string[]): void {
    for (const pkg of new Set(pkgs)) void this.readSpecs(pkg);
  }

  private readSpecs(pkg: string): Promise<void> {
    const running = this.specsRead.get(pkg);
    if (running) return running;
    const sources = this.sources;
    const read = (async () => {
      const facts = sources && Date.now() < this.deadline ? await sources.releaseFacts("npm", pkg).catch(() => null) : null;
      this.specs.set(pkg, facts?.heldSpecs ?? null);
    })();
    this.specsRead.set(pkg, read);
    return read;
  }

  /** Judge these releases (those not judged yet), in one advisory lookup. */
  async judge(requests: Array<{ pkg: string; versions: string[] }>): Promise<void> {
    if (!this.sources) return;
    const sources = this.sources;
    const deadline = judgeDeadline(this.first);
    await Promise.all([...new Set(requests.map((r) => r.pkg))].map((pkg) => this.readSpecs(pkg)));
    const releases: Array<{ key: string; specs: Record<string, string> }> = [];
    for (const { pkg, versions } of requests) {
      const all = this.specs.get(pkg);
      for (const v of new Set(versions)) {
        const key = `${pkg}@${v}`;
        if (this.checks.has(key) || releases.some((r) => r.key === key)) continue;
        if (all === null || all === undefined) this.checks.set(key, { status: "unchecked", reason: "the npm registry could not be read" });
        else if (!all[v]) this.checks.set(key, { status: "checked", affected: [] });
        else releases.push({ key, specs: all[v] });
      }
    }
    if (releases.length === 0) return;
    // A release dependency_check judges is one about to be written: two levels down too (held-second-level.ts).
    for (const [key, check] of await heldAdvisories(sources, this.query, releases, deadline, { secondLevel: true })) {
      this.checks.set(key, check);
      this.fromBatch.add(key);
    }
  }

  /**
   * The batch answers the clean judgments rest on cannot be trusted (round 8, B7: OSV.dev answered
   * `{}` for releases its own advisory list says are affected): every release judged to hold nothing
   * affected is unchecked from here on, with why. A concrete finding (something affected) stands.
   */
  distrust(pkg: string, reason: string): void {
    for (const [key, check] of this.checks) {
      if (key.startsWith(`${pkg}@`) && this.fromBatch.has(key) && check.status === "checked" && check.affected.length === 0) this.checks.set(key, { status: "unchecked", reason });
    }
  }

  at(pkg: string, version: string): HeldCheck | undefined {
    return this.checks.get(`${pkg}@${version}`);
  }

  affected(pkg: string, version: string): boolean {
    const c = this.at(pkg, version);
    return c?.status === "checked" && c.affected.length > 0;
  }

  /** Whether a judged release holds something affected, and nothing worse than a low or moderate advisory. */
  minorOnly(pkg: string, version: string): boolean {
    return minorOnly(this.at(pkg, version));
  }

  /** Whether a release was judged and holds nothing affected. */
  clean(pkg: string, version: string): boolean {
    const c = this.at(pkg, version);
    return c?.status === "checked" && c.affected.length === 0;
  }

  /**
   * checkRange's held filter for one package. Never undefined (r7 blocker): it was undefined when
   * the registry could not say what the releases hold, or when every held check came back
   * unchecked (OSV failed for the dependencies only), and the safe releases then fell back to the
   * package's own advisories: `{express, "4.x"}` said `unknown` and safe 4.20.0, which a healthy
   * run calls avoid. A release that holds something, or may (the registry could not be read), and
   * was not judged clean is not safe; `notChecked` says which of them were left out unjudged, so
   * the answer says NOT CHECKED instead of "affected".
   */
  rangeFilter(pkg: string): HeldRangeFilter {
    const all = this.specs.get(pkg);
    if (!all) {
      const reason = "what its releases install could not be read from the npm registry";
      return { unsafe: () => true, notChecked: () => true, affectedNames: () => null, reason, note: HELD_RANGE_NOTE };
    }
    const unchecked = (v: string) => {
      const c = this.at(pkg, v);
      // A release that holds something and was not judged is not called safe.
      return c ? c.status === "unchecked" : Boolean(all[v]);
    };
    const reasons = [...this.checks.entries()].filter(([k, c]) => k.startsWith(`${pkg}@`) && c.status === "unchecked").map(([, c]) => (c as { reason: string }).reason);
    return {
      unsafe: (v) => unchecked(v) || this.affected(pkg, v),
      notChecked: unchecked,
      // A release that holds nothing needs no judging; one that holds something and was not judged is not examined.
      affectedNames: (v) => (unchecked(v) ? null : affectedNames(this.at(pkg, v))),
      reason: reasons[0] ?? "the dependencies they pin or require were not judged",
      note: HELD_RANGE_NOTE,
    };
  }
}

/** What dependency_check asks of a judge, per package: HeldJudge for npm, RequirementJudge.of() for crates.io, PyPI and Go. */
export interface ReleaseJudge {
  judge(requests: Array<{ pkg: string; versions: string[] }>): Promise<void>;
  at(pkg: string, version: string): HeldCheck | undefined;
  affected(pkg: string, version: string): boolean;
  distrust(pkg: string, reason: string): void;
  /**
   * checkRange's filter for one package. Null where an affected requirement is a caveat on a
   * release and not a reason to leave it out (Go: a minimum the project raises in its own go.mod).
   */
  rangeFilter(pkg: string): HeldRangeFilter | null;
}

export const REQUIREMENT_RANGE_NOTE =
  "releases that require a dependency whose newest admitted release (or exact pin) has a known advisory, or whose requirements were not examined (only the smallest and newest candidates are), are not counted safe";

/**
 * What crates.io, PyPI and Go releases require, judged per call (live/release-requirements.ts): the
 * same question HeldJudge answers for npm, with each registry's own rule. A crates.io or PyPI
 * release that requires a dependency held at an affected release is no safe pick, as on npm; a Go
 * release whose go.mod names an affected minimum stays a pick, and carries the caveat.
 */
export class RequirementJudge {
  private readonly checks = new Map<string, HeldCheck>();
  private readonly first: { at: number | null } = { at: null };

  constructor(
    private readonly sources: RequirementSources | null,
    private readonly query: AdvisoryQuery,
    private readonly selected?: (ecosystem: RequirementEcosystem, name: string) => string | null,
    /** PyPI: the Python versions the project declares, per package (RequirementOptions.pythons). */
    private readonly pythons?: readonly string[] | null | ((name: string) => readonly string[] | null),
  ) {}

  private key(ecosystem: string, pkg: string, version: string): string {
    return `${ecosystem}\0${pkg}@${version}`;
  }

  /** Whether releases of this ecosystem are judged here at all. */
  reads(ecosystem: string): ecosystem is RequirementEcosystem {
    return this.sources !== null && isRequirementEcosystem(ecosystem) && this.sources.reads(ecosystem);
  }

  /** Judge these releases (those not judged yet): one advisory lookup for all their requirements. */
  async judge(requests: Array<{ ecosystem: string; pkg: string; versions: string[] }>): Promise<void> {
    if (!this.sources) return;
    const deadline = judgeDeadline(this.first);
    const releases = new Map<string, { key: string; ecosystem: RequirementEcosystem; name: string; version: string }>();
    for (const { ecosystem, pkg, versions } of requests) {
      if (!this.reads(ecosystem)) continue;
      for (const version of new Set(versions)) {
        const key = this.key(ecosystem, pkg, version);
        if (!this.checks.has(key)) releases.set(key, { key, ecosystem, name: pkg, version });
      }
    }
    if (releases.size === 0) return;
    const answer = await requirementAdvisories(this.sources, this.query, [...releases.values()], { deadline, ...(this.selected ? { selected: this.selected } : {}), pythons: this.pythons ?? null });
    for (const [key, check] of answer) this.checks.set(key, check);
  }

  at(ecosystem: string, pkg: string, version: string): HeldCheck | undefined {
    return this.checks.get(this.key(ecosystem, pkg, version));
  }

  /** The judge of one ecosystem's packages, in HeldJudge's terms; null when its requirement lists are not read. */
  of(ecosystem: string): ReleaseJudge | null {
    if (!this.reads(ecosystem)) return null;
    const at = (pkg: string, version: string) => this.at(ecosystem, pkg, version);
    const affected = (pkg: string, version: string) => {
      const c = at(pkg, version);
      return c?.status === "checked" && c.affected.length > 0;
    };
    return {
      judge: (requests) => this.judge(requests.map((r) => ({ ecosystem, ...r }))),
      at,
      affected,
      // The batch answer the clean judgments rest on cannot be trusted (HeldJudge.distrust).
      distrust: (pkg, reason) => {
        for (const [key, check] of this.checks) {
          if (key.startsWith(`${ecosystem}\0${pkg}@`) && check.status === "checked" && check.affected.length === 0 && (check.examined ?? 0) > 0) this.checks.set(key, { status: "unchecked", reason });
        }
      },
      rangeFilter: (pkg) => {
        if (ecosystem === "Go") return null;
        // A release whose requirements were not judged is not called safe.
        const unchecked = (v: string) => at(pkg, v)?.status !== "checked";
        const reasons = [...this.checks.entries()].filter(([k, c]) => k.startsWith(`${ecosystem}\0${pkg}@`) && c.status === "unchecked").map(([, c]) => (c as { reason: string }).reason);
        return {
          unsafe: (v) => unchecked(v) || affected(pkg, v),
          notChecked: unchecked,
          affectedNames: (v) => (unchecked(v) ? null : affectedNames(at(pkg, v))),
          reason: reasons[0] ?? "a call examines only the smallest and newest candidates in a range",
          note: REQUIREMENT_RANGE_NOTE,
        };
      },
    };
  }
}

/** The newest and smallest PyPI candidates judged: each costs a request for that release's own metadata. */
const PYPI_CANDIDATES_EACH_END = 3;

/**
 * The releases of a safe list judged before any is named: npm's own (heldRangeCandidates), the
 * same on crates.io (the sparse index lists every release's requirements in one read), fewer on
 * PyPI, and none on Go, where the named picks are judged afterwards and never left out. On PyPI
 * each costs a request naming that release, so `installed` (the `from` version, when it is not the
 * one being judged) is never among them: its version never reaches the registry.
 */
export function judgedRangeCandidates(ecosystem: string, ownSafe: string[], above: (v: string) => boolean, installed?: string | null, settled?: (v: string) => boolean): string[] {
  if (ecosystem === "Go") return [];
  if (ecosystem === "PyPI") {
    const pool = installed ? ownSafe.filter((v) => v !== installed) : ownSafe;
    // The newest few past the release-age hold too (a1201, B3): the newest pick is the newest settled
    // safe release (applyHold), and with only the newest few judged, all inside the hold, it fell back
    // to the smallest end (boto3 "~=1.44" named 1.44.2 while 1.44.13, past the hold, proceeds).
    const newestSettled = settled ? pool.filter(settled).slice(-PYPI_CANDIDATES_EACH_END) : [];
    return [...new Set([...pool.filter(above).slice(0, PYPI_CANDIDATES_EACH_END), ...pool.slice(-PYPI_CANDIDATES_EACH_END), ...newestSettled])];
  }
  return heldRangeCandidates(ownSafe, above);
}

/**
 * Go: what a named pick's own go.mod brings, in one clause; null when its requirements were
 * examined and none is affected (or were not asked about at all).
 */
export function minimumsCaveat(version: string, check: HeldCheck | undefined): string | null {
  if (!check) return null;
  if (check.status === "unchecked") return `Whether what ${version} requires has known advisories was not examined (${check.reason})`;
  if (check.affected.length === 0) return null;
  const n = check.affected.length;
  const named = check.affected.slice(0, 3).map((d) => `${d.name} ${d.version}`);
  return `${version} requires ${n === 1 ? "a module at a version" : `${n} modules at versions`} with known advisories (${named.join(", ")}${n > 3 ? ` and ${n - 3} more` : ""}): after writing it and running go mod tidy, raise ${n === 1 ? "it if your go.mod lists it" : "each one your go.mod lists"} (dependency_check on ${version} names the versions to raise ${n === 1 ? "it" : "them"} to)`;
}

/** checkRange's held filter (dependency-check-versions.ts RangeCheck.held_not_checked). */
export interface HeldRangeFilter {
  unsafe: (version: string) => boolean;
  /** Left out because what it holds could not be judged (not because it is affected). */
  notChecked: (version: string) => boolean;
  /**
   * The affected dependencies it holds or requires, by name (HeldCheck.affected); null when it was not
   * examined. What the release-age hold's ruling compares a release with the judged one by
   * (dependency-check-hold.ts): one holding only what the judged release holds is no worse.
   */
  affectedNames: (version: string) => readonly string[] | null;
  /** Why they could not be judged. */
  reason: string;
  note: string;
}

/** An alternative outside the range is offered only within this distance of `to`'s line... */
const OFFER_MAJORS_BEHIND = 1;
/** ...and this age (about 18 months). */
const OFFER_MAX_AGE_DAYS = 548;
const DAY_MS = 86_400_000;

/**
 * Audit 2026-11-10 (Y3): `{npm, nx, latest}` said review and "Newest safe release outside it:
 * 13.2.4", a December 2021 release eleven majors back, because every 24.x exact-pins minimatch
 * 10.2.5 and GHSA-g3hv-75wg-m249 (a moderate ReDoS) affects it. An agent told to write only safe
 * versions either never installs a current nx or is pushed four years back. nx 21.5.0 (malware,
 * rightly avoid) was sent to 13.2.4 the same way.
 *
 * When no release in range is safe, the newest safe release outside it is offered only when it is
 * at most one major below `to` and under about 18 months old. Otherwise, when what stands in the
 * way is a low or moderate advisory on a dependency a release holds, the answer names it, its
 * advisories and the smallest release of it that clears them (an override), for:
 * (a) `to` itself, when nothing in range is safe ONLY because of what it holds (its own
 *     advisories cover none of the range): the verdict stays review, and the reason says how to
 *     install `to` without the advisory: an override of the child, or a later parent release;
 * (b) else the newest release outside the range that the package's own advisories leave clean,
 *     when it is newer than the far-back one: it is the alternative instead, with its override.
 * A high or critical held advisory is avoid, and is never offered around: there the age of a
 * clean release is no reason to keep the vulnerable one, and the far-back release stays offered.
 *
 * Audit 2026-11-11 (M13): every Next.js 15 release exact-pins postcss 8.4.31, and `{next, "^15.0"}`
 * said avoid and "No release in ^15.0 is free of known advisories", full stop: no word on which
 * dependency, what clears it, or that 16.x is clean. So, whatever the held advisory's grade:
 * - when only what the releases hold keeps the range unsafe, the answer names the dependency,
 *   its advisories and the release of it that clears them (the override), as it did for a low or
 *   moderate one. The verdict still follows the grade: review for low or moderate, avoid for
 *   high or critical, and an avoid says the override is what makes the release installable;
 * - when no clean release outside the range was known only because none had been judged (every
 *   release holds something), the newest settled releases the package's own advisories leave
 *   clean are judged, and the first that holds nothing affected is offered.
 *
 * Review 2026-12-15: the 18-month bar and the 3-day "settled" filter are ages, and they were read
 * off this host's clock whatever the registries' answers said of it. A release whose age is not
 * judged (dependency-check-clock.ts: the clock is known to be off, or the release is dated after
 * it) is now never the alternative: it is withheld, `outside_age_unread` says so, and neither bar
 * is applied to it.
 */
export async function adviseNoSafeRelease(input: {
  judge: HeldJudge;
  pkg: string;
  to: string;
  rc: RangeCheck;
  index: PackageReleaseIndex;
  advisories: readonly AdvisoryRanges[] | null | undefined;
  sources: FixPathSources | null;
  now: Date;
}): Promise<void> {
  const { rc, judge, pkg } = input;
  if (rc.smallest_safe_in_range !== null) return;
  // Nothing in range was judged safe only because what the releases hold could not be checked: the
  // answer is NOT CHECKED, and no alternative is looked for in its place (r7).
  if (rc.held_not_checked && (rc.affecting_all_total ?? 0) === 0) return;
  const published = (v: string) => input.index.releases[v]?.publishedAt ?? null;
  // "None known" may only mean none was judged: judge the newest ones before saying there is none.
  // So may a far-back one: newer releases that hold a wide range are judged now, not assumed clean,
  // so the release-free-of-specs found first can be years old (pre-publish round 10, W13).
  const clock = hostClockSkew();
  const ages = pickAges(input.index, input.now, clock);
  let known = rc.newest_safe_outside_range;
  if (known && ages.unread(known)) {
    withholdOutside(rc, input.index, known, input.now, clock);
    known = null;
  }
  const farBack = known ? tooFarBack(input.to, known, published(known), input.now) !== null : false;
  if ((!known || farBack) && input.advisories) await offerJudgedOutside(input, published, "npm", ages);
  const outside = rc.newest_safe_outside_range ?? null;
  const why = outside ? tooFarBack(input.to, outside, published(outside), input.now) : null;
  const notOffered = outside && why ? { version: outside, published: published(outside), reason: why } : undefined;

  // (a) Only what `to` holds keeps the range unsafe.
  const own = judge.at(pkg, input.to);
  if (rc.held_excluded && (rc.affecting_all_total ?? 0) === 0 && minorOnly(own)) {
    rc.held_advice = { dependencies: await describe(own, input.sources), ...(notOffered ? { not_offered: notOffered } : {}) };
    if (notOffered) rc.newest_safe_outside_range = null;
    return;
  }
  // The same, for a high or critical held advisory: named with its override. The verdict stays
  // avoid, and an alternative outside the range stays on offer.
  if (rc.held_excluded && (rc.affecting_all_total ?? 0) === 0 && own?.status === "checked" && own.affected.length > 0) {
    rc.held_advice = { dependencies: await describe(own, input.sources) };
  }
  if (!notOffered || !input.advisories) return;

  // (b) The newest release clear of the package's own advisories, past the far-back one.
  const excluded = unofferedReleases(input.index);
  const candidate = Object.values(input.index.releases)
    .map((r) => r.version)
    .filter(
      (v) =>
        !excluded.has(v) &&
        !isPrereleaseIn("npm", v) &&
        !ages.unread(v) &&
        compareVersions(v, notOffered.version, "npm") > 0 &&
        rangeAdmits("npm", rc.range, v) !== true &&
        advisoriesAffecting(input.advisories!, v, "npm").length === 0,
    )
    .sort((a, b) => compareVersions(a, b, "npm"))
    .pop();
  if (!candidate) return;
  await judge.judge([{ pkg, versions: [candidate] }]);
  const check = judge.at(pkg, candidate);
  if (check?.status === "checked" && check.affected.length === 0) {
    // Clean after all: it was passed over only because it had not been judged.
    rc.newest_safe_outside_range = candidate;
    return;
  }
  if (!minorOnly(check)) return;
  rc.held_advice = { dependencies: await describe(check, input.sources), alternative: candidate, not_offered: notOffered };
  rc.newest_safe_outside_range = null;
}

/** How many releases outside the range are judged, newest first, looking for one that holds nothing affected. */
const OUTSIDE_JUDGED = 4;
/** A release younger than this is not offered as the alternative (dependency_check's release-age hold). */
const SETTLED_DAYS = 3;

/**
 * No release outside the range was known to be safe. That is also what "none was judged" looks
 * like: checkRange calls a release that holds anything unsafe until its held dependencies have
 * been checked, and a package whose every release pins something (next: postcss) has no judged
 * release outside the range at all. Judge the newest settled, stable releases that the package's
 * own advisories leave clean, and offer the first that holds nothing affected.
 */
async function offerJudgedOutside(
  input: {
    judge: ReleaseJudge;
    pkg: string;
    to: string;
    rc: RangeCheck;
    index: PackageReleaseIndex;
    advisories: readonly AdvisoryRanges[] | null | undefined;
    now: Date;
    /** PyPI: false for a release that does not support the project's Python (never offered). */
    supported?: (version: string) => boolean;
    /** PyPI: the installed version when it is not `to`: never judged here (judging it names it to the registry). */
    installed?: string | null;
  },
  published: (v: string) => string | null,
  ecosystem: CheckEcosystem,
  ages: PickAges,
): Promise<void> {
  const { rc, judge, pkg } = input;
  const excluded = unofferedReleases(input.index);
  // PyPI: as young as its newest file (release-metadata.ts heldSince), as the hold reads every release.
  const settled = (v: string) => {
    const at = heldSince(input.index.releases[v]) ?? published(v);
    return !at || (input.now.getTime() - Date.parse(at)) / DAY_MS >= SETTLED_DAYS;
  };
  const eligible = Object.values(input.index.releases)
    .map((r) => r.version)
    .filter(
      (v) =>
        !excluded.has(v) &&
        v !== input.installed &&
        !isPrereleaseIn(ecosystem, v) &&
        rangeAdmits(ecosystem, rc.range, v) !== true &&
        // An age this host's clock cannot judge is neither settled nor young: kept apart, below.
        (ages.unread(v) || settled(v)) &&
        (input.supported?.(v) ?? true) &&
        advisoriesAffecting(input.advisories!, v, ecosystem).length === 0,
    )
    .sort((a, b) => compareVersions(b, a, ecosystem));
  const candidates = eligible.filter((v) => !ages.unread(v)).slice(0, OUTSIDE_JUDGED);
  if (candidates.length > 0) await judge.judge([{ pkg, versions: candidates }]);
  const judgedClean = (v: string) => {
    const check = judge.at(pkg, v);
    return check?.status === "checked" && check.affected.length === 0;
  };
  // npm: never one that is too far back to be an alternative (the same bar as a release that needed no judging).
  const clean = candidates.find((v) => judgedClean(v) && (ecosystem !== "npm" || tooFarBack(input.to, v, published(v), input.now) === null));
  if (clean) {
    rc.newest_safe_outside_range = clean;
    return;
  }
  // None was found, and the newest that could have been one was not judged for its age: said, never offered.
  const unjudged = eligible.find((v) => ages.unread(v));
  if (unjudged) withholdOutside(rc, input.index, unjudged, input.now);
}

/**
 * crates.io and PyPI: no release in range is safe and none outside it is named, which is also what
 * "none was judged" looks like there (a release is not called safe until what it requires has been
 * examined). The newest settled, stable releases outside the range that the package's own
 * advisories leave clean are judged, and the first whose requirements are clean is named.
 */
export async function offerRequirementCleanOutside(input: {
  judge: ReleaseJudge;
  ecosystem: CheckEcosystem;
  pkg: string;
  to: string;
  rc: RangeCheck;
  index: PackageReleaseIndex;
  advisories: readonly AdvisoryRanges[] | null | undefined;
  now: Date;
  supported?: (version: string) => boolean;
  installed?: string | null;
}): Promise<void> {
  const { rc } = input;
  if (rc.smallest_safe_in_range !== null) return;
  // One named on an age this host's clock cannot judge is not the alternative: another is looked for.
  const clock = hostClockSkew();
  const ages = pickAges(input.index, input.now, clock);
  const known = rc.newest_safe_outside_range;
  if (known && ages.unread(known)) withholdOutside(rc, input.index, known, input.now, clock);
  if (rc.newest_safe_outside_range || !input.advisories) return;
  // Nothing in range was judged safe only because it could not be checked: no alternative is looked for (r7).
  if (rc.held_not_checked && (rc.affecting_all_total ?? 0) === 0) return;
  await offerJudgedOutside(input, (v) => input.index.releases[v]?.publishedAt ?? null, input.ecosystem, ages);
}

/** The names of a judged release's affected dependencies (none when it holds nothing affected). */
function affectedNames(check: HeldCheck | undefined): readonly string[] {
  return check?.status === "checked" ? [...new Set(check.affected.map((d) => d.name))] : [];
}

/** A held check whose affected dependencies carry only low or moderate advisories. */
function minorOnly(check: HeldCheck | undefined): check is { status: "checked"; affected: HeldDependency[] } {
  if (check?.status !== "checked" || check.affected.length === 0) return false;
  const worst = heldSeverity(check.affected);
  return worst === "low" || worst === "medium";
}

async function describe(check: { affected: HeldDependency[] }, sources: FixPathSources | null): Promise<HeldAdvice["dependencies"]> {
  return Promise.all(
    check.affected.map(async (d) => ({
      package: d.name,
      installs: d.version,
      advisories: d.ids,
      severity: d.severity,
      fixed_in: sources ? await childFix(sources, d.name, d.version) : null,
    })),
  );
}

/**
 * Whether a release is too far behind `to` to be named in its place: more than OFFER_MAJORS_BEHIND
 * majors below it, or published more than OFFER_MAX_AGE_DAYS ago. The release-age hold's stand-in
 * obeys the same limits as the alternative outside a range (review 6, W3: "Settled release to write
 * instead: 0.1.13", six years and a major back, for a young 1.38.2).
 */
export function beyondOfferDistance(ecosystem: CheckEcosystem, to: string, release: string, publishedAt: string | null, now: Date): boolean {
  const a = versionParts(ecosystem, to);
  const b = versionParts(ecosystem, release);
  const behind = a && b && a.major > 0 ? a.major - b.major : 0;
  if (behind > OFFER_MAJORS_BEHIND) return true;
  const age = publishedAt ? (now.getTime() - Date.parse(publishedAt)) / DAY_MS : Number.NaN;
  return age > OFFER_MAX_AGE_DAYS;
}

/** Why a release outside the range is too far behind `to` to offer instead of it; null when it is not. */
function tooFarBack(to: string, outside: string, publishedAt: string | null, now: Date): string | null {
  const a = versionParts("npm", to);
  const b = versionParts("npm", outside);
  const why: string[] = [];
  const behind = a && b && a.major > 0 ? a.major - b.major : 0;
  if (behind > OFFER_MAJORS_BEHIND) why.push(`${behind} majors below ${to}`);
  const age = publishedAt ? (now.getTime() - Date.parse(publishedAt)) / DAY_MS : NaN;
  if (age > OFFER_MAX_AGE_DAYS) why.push(`published ${publishedAt!.slice(0, 10)}, more than 18 months ago`);
  return why.length > 0 ? why.join(" and ") : null;
}

/** The smallest release of a held dependency that clears every advisory affecting `version`; null when none is known. */
async function childFix(sources: FixPathSources, name: string, version: string): Promise<string | null> {
  const advisories = await sources.packageAdvisories("npm", name).catch(() => null);
  if (!advisories) return null;
  const fixes = advisories
    .filter((a) => !a.maintenance && advisoryAffects(a, version, "npm"))
    .flatMap((a) => a.spans.map((s) => s.fixed).filter((f): f is string => f !== null && compareVersions(f, version, "npm") > 0));
  if (fixes.length === 0) return null;
  const clean = await cleanFixTarget(sources, "npm", name, fixes, version).catch(() => null);
  return clean?.target ?? null;
}

/** The releases of a safe list worth judging: the smallest (above `from`) and the newest few. */
export function heldRangeCandidates(ownSafe: string[], above: (v: string) => boolean): string[] {
  return [...new Set([...ownSafe.filter(above).slice(0, HELD_CANDIDATES), ...ownSafe.slice(-NEWEST_LISTED)])];
}
