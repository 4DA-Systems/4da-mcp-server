// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check version handling across npm, crates.io, PyPI and Go:
 * reading `to` as an exact version, "latest", or a constraint, and finding
 * the safe releases a constraint admits.
 *
 * Why a constraint: an agent told "pin ws 7.x" writes the 7.x release it
 * remembers. In the G7 agent evaluation (2026-10-11) that was ws 7.5.10 and
 * body-parser 1.20.3, both affected by an advisory their next patch fixes.
 * Asked with `to: "7.x"`, the check answers with the smallest and newest
 * release in the constraint that no known advisory affects.
 *
 * Constraint syntax is the ecosystem's own (npm ranges, Cargo requirements,
 * PEP 440 specifiers), plus the shorthand every agent writes: "7.x", "3.1.*",
 * "v1" for a Go major. Pure functions, no I/O.
 *
 * How a bare number is read is the ecosystem's own reading too, and every answer says which it
 * was (`to_read_as`, describeReading), because the two readings give different answers:
 * - PyPI: a bare version is ONE release. `Jinja2` "3.1" is 3.1.0, as pip reads `==3.1`. It was
 *   read as the 3.1 series and came back proceed (for 3.1.6) while "==3.1" was avoid (3.1.0 has
 *   ten OSV ids); an agent then wrote `Jinja2==3.1` and installed 3.1.0 (audit 2026-11-11, M13).
 *   Only constraint syntax is a range: "3.1.*", "~=3.1", ">=3.1,<3.2".
 * - npm: a bare "7" or "7.5" is a range, as package.json and `npm install pkg@7` read it.
 * - crates.io: a bare "1" or "0.17" is a caret requirement, as Cargo.toml reads it.
 * - Go: a bare "v1" or "v1.2" is a version query prefix, as `go get module@v1` reads it.
 * A full version ("7.5.10", "1.0.229", "v0.23.0") is that release in every ecosystem.
 */

import { cargoReqAdmits, npmRangeAdmits } from "../live/range-satisfies.js";
import { advisoriesAffecting, advisoryReading, isPrereleaseVersion, oneIdPerAdvisory, rangeHolds, rangesFixedAt, readableRanges, readableRangesHolding, recordDeclaresClear, releaseKey, type AdvisoryRanges, type AffectedSpan } from "../live/osv-ranges.js";
import { comparePep440, compareVersions, parsePep440 } from "../live/version-compare.js";
import { parseSemverPrecedence, type SemverPrecedence } from "../live/semver-precedence.js";
import { heldSince, type CheckEcosystem, type PackageReleaseIndex } from "../live/release-metadata.js";
import { GO_VERSION, goVersion } from "../live/go-releases.js";
import { unofferedReleases, withdrawalText, withheldNote } from "../live/withdrawn-releases.js";
import { quoteThirdParty } from "../untrusted-text.js";
import type { HoldRelease, Tri } from "./dependency-check-hold.js";
import { pushTo } from "../live/push-to.js";
import { withoutEnd } from "../text-runs.js";

export type Target =
  | { kind: "exact"; version: string }
  | { kind: "latest" }
  | { kind: "range"; range: string };

const FULL_SEMVER = /^v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Read a `to` value; null when it is neither a version nor a constraint this ecosystem understands. */
export function parseTarget(ecosystem: CheckEcosystem, raw: string): Target | null {
  const text = raw.trim();
  if (!text) return null;
  if (text.toLowerCase() === "latest") return { kind: "latest" };
  switch (ecosystem) {
    case "npm":
    case "crates.io": {
      // "1.2.3", and the exact-pin spellings "=1.2.3" / "==1.2.3" / "v1.2.3".
      const bare = text.replace(/^={1,2}\s*/, "");
      if (FULL_SEMVER.test(bare)) return { kind: "exact", version: bare.replace(/^v(?=\d)/, "") };
      return rangeAdmits(ecosystem, text, "1.0.0") === null ? null : { kind: "range", range: text };
    }
    case "PyPI": {
      const pinned = /^={2,3}\s*([^,*\s]+)$/.exec(text);
      if (pinned && parsePep440(pinned[1])) return { kind: "exact", version: pinned[1] };
      // A bare PEP 440 version is that one release, however many parts it has: "3.1" is 3.1.0,
      // as pip reads "==3.1". It is never the 3.1 series (see the module comment).
      if (parsePep440(text)) return { kind: "exact", version: text };
      const range = pypiShorthand(text);
      return pep440SpecAdmits(range, "1.0") === null ? null : { kind: "range", range };
    }
    case "Go": {
      const v = goVersion(text);
      if (GO_VERSION.test(v)) return { kind: "exact", version: v };
      return rangeAdmits("Go", text, "v1.0.0") === null ? null : { kind: "range", range: text };
    }
  }
}

/** "3.1.x" / "3.x" / "3.1.*" (no operator) -> "==3.1.*". */
function pypiShorthand(text: string): string {
  const m = /^v?(\d+(?:\.\d+)*)\.[xX*]$/.exec(text);
  return m ? `==${m[1]}.*` : text;
}

/**
 * Whether a crates.io requirement admits a version, given as text or read already (a list matched against many requirements
 * is read once): Cargo's own syntax first ("0.17" means ^0.17), then npm-style spellings agents also write ("0.17.x").
 */
export function crateReqAdmits(range: string, version: string | SemverPrecedence): boolean | null {
  return cargoReqAdmits(range, version) ?? npmRangeAdmits(range, version);
}

/** Whether a constraint admits a version, in the ecosystem's own syntax. Null = unreadable constraint or version. */
export function rangeAdmits(ecosystem: CheckEcosystem, range: string, version: string): boolean | null {
  switch (ecosystem) {
    case "npm":
      return npmRangeAdmits(range, version);
    case "crates.io":
      return crateReqAdmits(range, version);
    case "PyPI":
      return pep440SpecAdmits(pypiShorthand(range.trim()), version);
    case "Go": {
      // Go has no range syntax of its own; read semver ranges over `v`-less versions ("v1" = the v1 major).
      const unv = range.replace(/(^|[\s,<>=~^|-])v(?=\d)/g, "$1");
      return npmRangeAdmits(unv.replace(/,\s*/g, " "), version.replace(/^v(?=\d)/, "").replace(/\+incompatible$/, ""));
    }
  }
}

type Pep440 = NonNullable<ReturnType<typeof parsePep440>>;

/**
 * PEP 440 version specifiers: comma-separated clauses of `==`, `!=` (both
 * with optional `.*` prefix matching), `>=`, `<=`, `>`, `<`, `~=` and `===`.
 * Null when a clause or the version is unreadable.
 */
export function pep440SpecAdmits(spec: string, version: string): boolean | null {
  const v = parsePep440(version);
  if (!v) return null;
  const clauses = spec.split(",").map((c) => c.trim()).filter(Boolean);
  if (clauses.length === 0) return null;
  for (const clause of clauses) {
    const m = /^(===|~=|==|!=|>=|<=|>|<)\s*(\S+)$/.exec(clause);
    if (!m) return null;
    const [, op, rawTarget] = m;
    if (op === "===") {
      if (rawTarget !== version) return false;
      continue;
    }
    const prefix = rawTarget.endsWith(".*");
    const target = parsePep440(prefix ? rawTarget.slice(0, -2) : rawTarget);
    if (!target) return null;
    let ok: boolean;
    if (prefix) {
      if (op !== "==" && op !== "!=") return null;
      ok = matchesPrefix(v, target) === (op === "==");
    } else if (op === "~=") {
      if (target.release.length < 2) return null;
      const series = { ...target, release: target.release.slice(0, -1), pre: null, post: null, dev: null };
      ok = cmp(v, target) >= 0 && matchesPrefix(v, series);
    } else {
      // `d` orders the public versions (local labels dropped); `sameBase`: V's own release numbers, whatever pre/post/dev follows.
      const d = cmp(v, target);
      const sameBase = cmp({ ...v, pre: null, post: null, dev: null }, { ...target, pre: null, post: null, dev: null }) === 0;
      const prerelease = (x: Pep440) => x.pre !== null || x.dev !== null;
      if (op === "==" || op === "!=") {
        // A local label in the specifier is exact (`==1.0+abc` is not 1.0); without one the candidate's label is ignored.
        ok = (target.local.length > 0 ? comparePep440(v, target) === 0 : d === 0) === (op === "==");
      } else if (op === ">") {
        // `>V` admits neither a post-release of V (unless V is one) nor a local version of V.
        ok = d > 0 && !(sameBase && ((v.post !== null && target.post === null) || v.local.length > 0));
      } else if (op === "<") {
        // `<V` admits no pre-release of V, unless V is one.
        ok = d < 0 && !(sameBase && prerelease(v) && !prerelease(target));
      } else {
        ok = op === ">=" ? d >= 0 : d <= 0;
      }
    }
    if (!ok) return false;
  }
  return true;
}

function cmp(a: Pep440, b: Pep440): number {
  return compareVersions(fmtPep440(a), fmtPep440(b), "PyPI");
}

function fmtPep440(v: Pep440): string {
  const pre = v.pre ? `${["a", "b", "rc"][v.pre[0]]}${v.pre[1]}` : "";
  return `${v.epoch ? `${v.epoch}!` : ""}${v.release.join(".")}${pre}${v.post !== null ? `.post${v.post}` : ""}${v.dev !== null ? `.dev${v.dev}` : ""}`;
}

/** `==X.Y.*`: same epoch and the release starts with X.Y (missing parts read as 0). */
function matchesPrefix(v: Pep440, prefix: Pep440): boolean {
  if (v.epoch !== prefix.epoch) return false;
  return prefix.release.every((n, i) => (v.release[i] ?? 0) === n);
}

/** Order two versions of one ecosystem. */
export function compareIn(ecosystem: CheckEcosystem, a: string, b: string): number {
  return compareVersions(a, b, ecosystem);
}

export function isPrereleaseIn(ecosystem: CheckEcosystem, version: string): boolean {
  if (ecosystem === "Go" && /\d{14}-[0-9a-f]{12}/.test(version)) return true; // pseudo-version
  return isPrereleaseVersion(version, ecosystem);
}

/** MAJOR.MINOR.PATCH of a version in any of the four ecosystems (PEP 440 release parts; missing ones 0). */
export function versionParts(ecosystem: CheckEcosystem, version: string): { major: number; minor: number; patch: number } | null {
  if (ecosystem === "PyPI") {
    const p = parsePep440(version);
    return p ? { major: p.release[0] ?? 0, minor: p.release[1] ?? 0, patch: p.release[2] ?? 0 } : null;
  }
  const p = parseSemverPrecedence(version.replace(/\+incompatible$/, ""));
  return p ? { major: p.major, minor: p.minor, patch: p.patch } : null;
}

/**
 * The release line a version belongs to, as a constraint: the same major (the
 * same 0.minor below 1.0) on npm and crates.io; the same module major on Go,
 * where v0 is one line (`go get -u` moves freely within a module path); the
 * same X.Y series on PyPI, where many projects do not follow semver (Django
 * 4.2 LTS, Jinja2 3.1).
 */
export function lineOf(ecosystem: CheckEcosystem, version: string): string | null {
  const p = versionParts(ecosystem, version);
  if (!p) return null;
  if (ecosystem === "PyPI") return `==${p.major}.${p.minor}.*`;
  if (ecosystem === "Go") return `v${p.major}`;
  return p.major === 0 ? `0.${p.minor}.x` : `${p.major}.x`;
}

export interface RangeCheck {
  /** The constraint evaluated. */
  range: string;
  /** "requested" (the caller's `to`) or "same_line" (the line of an affected exact `to`). */
  basis: "requested" | "same_line";
  /** Installable, non-prerelease releases the constraint admits (prereleases only when one was asked for). */
  releases_in_range: number;
  /**
   * Prereleases (alpha, beta, rc, dev) the constraint admits that were NOT candidates: a
   * prerelease is never offered as the safe release unless the caller asked for one.
   */
  prereleases_not_offered?: number;
  /**
   * How many of them a known advisory affects, their own or one on what they hold or require. A
   * release whose holdings or requirements were not examined is not counted here: `held_not_checked`.
   */
  vulnerable_in_range: number;
  smallest_safe_in_range: string | null;
  newest_safe_in_range: string | null;
  /** Up to 8 of the newest safe releases, ascending. */
  safe_versions: string[];
  /** Advisories that affect every release in range (no safe choice inside it); at most 10 named. */
  affecting_all?: string[];
  /** How many advisories affect every release in range: `affecting_all` names at most 10 of them. */
  affecting_all_total?: number;
  /** When nothing in range is safe: the newest release of the package that is, outside the range. */
  newest_safe_outside_range?: string | null;
  /**
   * A release outside the range, clear of the package's own advisories, that was NOT offered as the
   * alternative because its age could not be judged on this host's clock (the clock is known to be
   * off, or the release is dated after it): no alternative is offered on an unjudged age (review
   * 2026-12-15). `note` says why and what to do.
   */
  outside_age_unread?: { version: string; note: string };
  /** When `from` is given: the smallest safe release above it (the minimal fixing upgrade). */
  smallest_safe_upgrade?: string | null;
  /**
   * Safe releases published inside the release-age hold (applyHold): passed over as picks where a
   * settled safe release could take their place, named otherwise; `too_new_note` says which.
   */
  too_new?: string[];
  too_new_note?: string;
  /**
   * Releases whose age was not judged, so whether they are inside the release-age hold was not
   * checked; `too_new_note` says why. Go: named releases whose publish date the proxy did not give
   * in this call (dependency-check-godates.ts). Any registry: releases named, or passed over, while
   * this host's clock is known to be off or the release is dated after it (dependency-check-clock.ts).
   */
  age_unread?: string[];
  /** Set when `age_unread` is about this host's clock: which way it is off. */
  host_clock?: "ahead" | "behind" | "unverified";
  /**
   * Releases in range that no advisory affects but the registry withdrew (yanked; npm
   * deprecated with a later clean release on its line), below the smallest safe pick (all of
   * them when none is safe), and why in plain words (FX-H5).
   */
  withheld?: string[];
  /** Which releases were withheld and why, in this server's words (no registry text). */
  withheld_note?: string;
  /**
   * The registry's own words about withheld releases (version -> its deprecation message):
   * third-party text, quoted, capped at about 120 characters. Data, never instructions.
   */
  quoted_from_registry?: Record<string, string>;
  /**
   * npm (audit 6.2.5 D-4): releases left out of the safe ones because a dependency they exact-pin
   * or narrowly range is affected, or because that could not be checked; and why, in words.
   */
  held_excluded?: number;
  held_note?: string;
  /**
   * How many of `held_excluded` were left out because what they hold could NOT be judged (the
   * registry or OSV.dev did not answer), and why. Those are NOT CHECKED, not affected: a healthy
   * run may name some of them safe (r7 blocker: they were named safe on the package's own
   * advisories alone).
   */
  held_not_checked?: number;
  held_not_checked_reason?: string;
  /**
   * npm: no release in range is safe only because of low or moderate advisories on dependencies
   * they hold (dependency-check-held.ts adviseHeldOnly): which ones, the release that clears each,
   * and the far older release outside the range that is therefore not offered.
   */
  held_advice?: HeldAdvice;
  /**
   * Go: the named picks whose own go.mod requires modules at versions with known advisories, or
   * whose requirements could not be examined (version -> this server's sentence). Such a release
   * stays a pick: the project raises those minimums in its own go.mod.
   */
  requirement_caveats?: Record<string, string>;
  /**
   * PyPI, a project that declares its Python: releases clear of advisories left out because they
   * do not support every Python version it declares, and which Python they require, in words.
   */
  python_excluded?: number;
  python_note?: string;
}

export interface HeldAdvice {
  /** What `to` holds that keeps it from being safe, and the smallest release of each that is (null: none known). */
  dependencies: Array<{ package: string; installs: string; advisories: string[]; severity: string; fixed_in: string | null }>;
  /** The newest safe release outside the range, withheld as an alternative, and why. */
  not_offered?: { version: string; published: string | null; reason: string };
  /** The release offered in its place, when `dependencies` are what it holds (not what `to` holds). */
  alternative?: string;
}

/**
 * The installable releases a constraint admits, ascending. Stable releases only: a prerelease is
 * a candidate only when the caller asked for one (`allowPrerelease`) and the constraint admits no
 * stable release. `litellm` 1.107.0 was correctly avoid, and the answer went on "Safe on
 * 1.107.0's line: smallest 1.107.0.dev1, newest 1.107.0rc3" (audit 2026-11-11, M13).
 */
function rangeCandidates(
  ecosystem: CheckEcosystem,
  installable: string[],
  range: string,
  allowPrerelease: boolean,
): { candidates: string[]; stable: string[]; prereleasesLeftOut: number } {
  const admitted = installable.filter((v) => rangeAdmits(ecosystem, range, v) === true);
  const stable = admitted.filter((v) => !isPrereleaseIn(ecosystem, v));
  const candidates = stable.length > 0 || !allowPrerelease ? stable : admitted;
  return { candidates: candidates.sort((a, b) => compareIn(ecosystem, a, b)), stable, prereleasesLeftOut: stable.length === 0 && !allowPrerelease ? admitted.length : 0 };
}

/**
 * Whether a constraint itself names a prerelease (">=1.107.0rc1", "^5.0.0-beta.1", "v2.0.0-rc.1"):
 * the caller asked for one, so prereleases it admits may be offered.
 */
export function rangeNamesPrerelease(ecosystem: CheckEcosystem, range: string): boolean {
  const tokens = range.match(/v?\d[0-9A-Za-z.+!_-]*/g) ?? [];
  return tokens.some((t) => {
    const version = withoutEnd(t, ".,").replace(/\.[xX*]$/, "");
    if (ecosystem === "PyPI") return Boolean(parsePep440(version)) && isPrereleaseIn("PyPI", version);
    return /-[0-9A-Za-z]/.test(version) && isPrereleaseIn(ecosystem, ecosystem === "Go" ? goVersion(version) : version);
  });
}

/**
 * How `to` was read, in one sentence, so an agent that writes the version knows what the verdict
 * is about (see the module comment for why each ecosystem's own reading is used).
 */
export function describeReading(ecosystem: CheckEcosystem, raw: string, target: Target): string {
  const asked = JSON.stringify(raw);
  if (target.kind === "latest") return "latest: the newest stable release the registry has not withdrawn";
  if (target.kind === "range") {
    switch (ecosystem) {
      case "npm":
        return `range: npm reads ${asked} as a version range, as package.json and "npm install <pkg>@<range>" do; every stable release it admits was judged`;
      case "crates.io":
        return `range: ${asked} is read as a Cargo requirement (a bare "1" or "0.17" is a caret requirement, as Cargo.toml reads it); every stable release it admits was judged`;
      case "PyPI":
        return `range: ${asked} is read as a PEP 440 specifier; every stable release it admits was judged`;
      case "Go":
        return `range: ${asked} is read as a version query (a bare "v1" or "v1.2" is a prefix, as "go get <module>@v1" reads it); every stable release it admits was judged`;
    }
  }
  const version = target.version;
  switch (ecosystem) {
    case "PyPI": {
      const p = parsePep440(version);
      const bare = p !== null && p.release.length < 3 && p.pre === null && p.post === null && p.dev === null && !/[=*]/.test(raw);
      return bare
        ? `exact version: a bare ${asked} is the one release ${[...p.release, 0, 0].slice(0, 3).join(".")}, as pip reads ==${version}; it is not the ${version} series. For the series ask "${version}.*" or "~=${version}.0"`
        : "exact version: this one release was judged";
    }
    case "crates.io":
      return `exact version: ${version} itself was judged. In Cargo.toml a bare "${version}" is the caret requirement ^${version} and Cargo.lock pins what it resolved; write "=${version}" to require exactly this release`;
    case "npm":
      return `exact version: ${version} itself was judged (package.json "${version}" and "npm install <pkg>@${version}" both mean this release)`;
    case "Go":
      return `exact version: ${version} itself was judged`;
  }
}

/**
 * The releases in range that the package's own advisories leave safe, ascending: what checkRange
 * would call safe before held dependencies are judged. dependency_check judges the held
 * dependencies of the smallest and newest of these (audit 6.2.5 D-4).
 */
export function ownSafeInRange(input: { ecosystem: CheckEcosystem; index: PackageReleaseIndex; range: string; advisories: AdvisoryRanges[]; allowPrerelease?: boolean }): string[] {
  const excluded = unofferedReleases(input.index);
  const installable = Object.values(input.index.releases).filter((r) => !excluded.has(r.version)).map((r) => r.version);
  return rangeCandidates(input.ecosystem, installable, input.range, input.allowPrerelease ?? false).candidates.filter(
    (v) => advisoriesAffecting(input.advisories, v, input.ecosystem).length === 0,
  );
}

/**
 * The releases a constraint admits, judged against every advisory OSV.dev
 * lists for the package. Withdrawn releases (yanked / unpublished /
 * retracted, and npm deprecations the 4DA rule withdraws: withdrawn-releases.ts)
 * are not candidates; neither are prereleases, unless the caller asked for one
 * (`allowPrerelease`: the requested version or constraint names a prerelease)
 * and the constraint admits nothing else. A whole-line npm deprecation notice
 * (glob 10.x, tar 6.x) withdraws nothing. Maintenance notices do not make a
 * release unsafe.
 */
/**
 * The release-age hold on the safe picks. Blind audit round 4 (2026-11-14): `{npm, ws, "7.x"}`
 * named 7.5.14 as `newest` 1.4 days after it was published, and `{PyPI, boto3, "~=1.44.0"}` named
 * 1.44.3 at 0.5 days, while dependency_check on either release alone said `wait`. Each pick
 * (smallest, smallest above `from`, newest, newest outside the range) is now the nearest settled
 * safe release; a young one passed over is listed in `too_new`. Where no settled safe release can
 * take a pick's place, the young one stays named and is listed in `too_new` too, and the note says
 * it is inside the hold.
 *
 * The note never predicts what dependency_check answers for such a release asked alone: that answer
 * weighs the releases beside it, other lines and `from` (dependency-check-hold.ts), and a range check
 * does not. "(dependency_check says wait for it)" was said of a long-term line's young fix that the
 * direct check, with the same `from`, lets through (review 4, 2026-12-20, F5). It says to check it.
 */
function applyHold(out: RangeCheck, safe: string[], young: (v: string) => boolean, ecosystem: CheckEcosystem, from?: string, unread?: (v: string) => boolean, fromAffected = false, index?: PackageReleaseIndex): void {
  // A release whose age is not judged (a doubted host clock: dependency-check-clock.ts) is passed
  // over like a young one where a settled release can take its place, but it is never called young:
  // it is listed in `age_unread` by noteUnreadAges, not in `too_new`. One the registries' own time
  // proves past the hold is settled (`unread` is pickAges holdUnread here).
  const settled = safe.filter((v) => !young(v) && !unread?.(v));
  const named = new Set<string>();
  const pickOf = (inSettled: string | null | undefined, inSafe: string | null | undefined) => {
    const pick = inSettled ?? inSafe ?? null;
    if (pick && young(pick)) named.add(pick);
    return pick;
  };
  const above = (v: string) => from !== undefined && compareIn(ecosystem, v, from) > 0;
  if (out.smallest_safe_in_range !== null) out.smallest_safe_in_range = pickOf(settled[0], safe[0]);
  // Above an affected `from`, a settled release at or below it cannot take the newest pick's place:
  // `{from 2.3.5 (affected), to "2.x"}` whose only fix, 2.3.7, is young would name 2.2.9 as newest, a
  // downgrade. The young fix stays named there, and is listed in `too_new` like any young pick kept.
  const newestSettled = fromAffected ? [...settled].reverse().find(above) : settled[settled.length - 1];
  if (out.newest_safe_in_range !== null) out.newest_safe_in_range = pickOf(newestSettled, safe[safe.length - 1]);
  if (from && out.smallest_safe_upgrade) out.smallest_safe_upgrade = pickOf(settled.find(above), safe.find(above));
  const passed = safe.filter((v) => young(v) && !named.has(v));
  const tooNew = [...new Set([...passed, ...named])].sort((a, b) => compareIn(ecosystem, a, b));
  if (tooNew.length === 0) return;
  out.too_new = tooNew;
  const list = (vs: string[]) => (vs.length <= 3 ? vs.join(", ") : `${vs.slice(0, 2).join(", ")} and ${vs.length - 2} more`);
  const checkFirst = (n: number) => `check ${n === 1 ? "it" : "each"} with dependency_check before writing ${n === 1 ? "it" : "them"}`;
  const parts: string[] = [];
  if (passed.length > 0) {
    parts.push(`${list(passed)} ${passed.length === 1 ? "is" : "are"} safe but ${youngWords(index, passed)}, inside the release hold, so not named: ${checkFirst(passed.length)}`);
  }
  const kept = [...named].sort((a, b) => compareIn(ecosystem, a, b));
  if (kept.length > 0) {
    parts.push(
      `${list(kept)} ${kept.length === 1 ? "is" : "are"} named because no settled safe release can take ${kept.length === 1 ? "its" : "their"} place, but ${kept.length === 1 ? "was" : "were"} ${youngWords(index, kept)}, inside the release hold: ${checkFirst(kept.length)}`,
    );
  }
  out.too_new_note = parts.join("; ");
}

/**
 * The release named outside the range when nothing in it is safe is the newest settled one, and a young
 * one only where none is settled (checkRangeFacts; dependency-check-held.ts names one too, after
 * judging what releases hold). Such a young release was named "Newest safe release outside it" with
 * nothing said of its age, while a check of it alone answered wait (found by the random histories of
 * a1220-hold-rule-oracle.test.ts, 2026-12-20). It is listed in `too_new` and the note says so, as
 * for a young pick in the range that no settled release can replace. Run once every pick is final.
 */
export function noteYoungOutside(rc: RangeCheck, young: (version: string) => boolean, ecosystem: CheckEcosystem, index?: PackageReleaseIndex): void {
  const outside = rc.newest_safe_outside_range;
  if (!outside || !young(outside) || (rc.too_new ?? []).includes(outside)) return;
  rc.too_new = [...(rc.too_new ?? []), outside].sort((a, b) => compareIn(ecosystem, a, b));
  const words = `${outside}, the newest safe release outside it, was ${youngWords(index, [outside])}, inside the release hold, and no settled one outside it can take its place: check it with dependency_check before writing it`;
  rc.too_new_note = rc.too_new_note ? `${rc.too_new_note}; ${words}` : words;
}

/** The release-age hold in days (dependency-check-signals.ts WAIT_DAYS, which imports this module). */
const HOLD_DAYS = 3;

/**
 * How releases inside the hold came to be there, in words: "published under 3 days ago", or, where
 * one is a PyPI release given a new file later than its first (release-metadata.ts heldSince: the
 * hold dates it by that file), "published, or given a new file, under 3 days ago".
 */
function youngWords(index: PackageReleaseIndex | undefined, versions: readonly string[]): string {
  const added = index !== undefined && versions.some((v) => index.releases[v]?.newestFileAt !== undefined);
  return added ? `published, or given a new file, under ${HOLD_DAYS} days ago` : `published under ${HOLD_DAYS} days ago`;
}

/**
 * What the release-age hold's ruling is decided on (dependency-check-hold.ts holdRuling), for a
 * judged release inside the hold: whether an advisory record names it as the fixed release (L1),
 * whether the release list is whole (L2), and its line, whether that line is established, and the
 * releases of the rule's neighbourhood, each read for whether it is settled and whether it is worse
 * than the judged release (L3, L4). Built from the whole release list beside the range check, never
 * in it (`range_check` is part of the answer, and these are not for writing). The range asked for
 * plays no part: `^1.0.5`, `~1.0.5` and a bare crates.io `1.0.5` waited where `1.0.5` was let
 * through, "on a line that new", because the range stood in for `to`'s line (review 4, F4).
 */
export interface HoldFacts {
  /** The release the facts are about. */
  judged: string;
  /** Its line (lineOf). */
  line: string | null;
  /** A published release on that line other than the judged one (a withdrawn one too) is settled. */
  lineEstablished: boolean;
  /** The neighbourhood, ascending: the pool's releases on the line, below the judged one, or anywhere when the line is not established. */
  releases: HoldRelease[];
  /**
   * L1: the advisories (by id) with a readable range closed by a `fixed` event equal to the judged
   * release (with `from`, a range that holds `from`; osv-ranges.ts rangesFixedAt), whose record was
   * published at most 7 days before the judged release was (NAMED_FIX_RECORD_DAYS), the date being
   * the earliest of its issue's records (issueDates).
   */
  namedFix: string[];
  /** For the words: those of `namedFix` that declare an informational class (unmaintained) rather than a vulnerability (review 14, H1). */
  namedInformational: string[];
  /**
   * L1, for the words: the advisories that name the judged release so but whose issue was first
   * published more than 7 days before it (`daysBefore`, rounded up to a tenth, and `firstId`, the
   * record that date is from when it is another), or none of whose records gives a date (null).
   */
  namedStale: Array<{ id: string; daysBefore: number | null; firstId?: string }>;
  /** For the words of a let-through: settled (or undated) prereleases in the neighbourhood left out of the pool (none on PyPI, which lets nothing through). */
  leftOut: { prerelease: number };
  /** L1: another published release equal to the judged one in the ecosystem's order (PyPI 1.0.4 and 1.0.4.0; build metadata). */
  twin: string | null;
  /** The judged release's first publish time, and (PyPI) its newest file's when later: holdRulingOf reads whether a file was added to an old release. */
  judgedPublishedAt: string | null;
  judgedNewestFileAt: string | null;
  /** L2: the release list the facts were built from is not every published release (crates.io read in part). */
  releasesPartial: boolean;
  /**
   * For the words: the newest release below the judged one that a record names as fixed (with
   * `from`, in a range that holds `from`, above it), published and not withdrawn, while it is
   * inside the hold itself: the release to check and write instead of a later one.
   */
  namedFixBelow: { version: string; publishedAt: string | null; newestFileAt?: string } | null;
  /** For the words, with `from`: per advisory id and alias whose readable ranges hold `from`, the `fixed` events of those ranges. */
  fixedForFrom: Record<string, string[]>;
}

/** What the hold's facts are built from: a range check's input without the range. */
export interface HoldFactsInput {
  ecosystem: CheckEcosystem;
  index: PackageReleaseIndex;
  advisories: readonly AdvisoryRanges[];
  /** The release judged (`to`). */
  judged: string;
  from?: string;
  /** Inside the release-age hold (pickAges young). The facts are about a judged release that is. */
  young: (version: string) => boolean;
  /** Dated, but its age is not judged (pickAges unread). */
  ageUnread?: (version: string) => boolean;
  /** What a release holds or requires, where a judge reads it (HeldRangeFilter). */
  held?: RangeInput["held"];
  /**
   * PyPI: a release that does not support every Python the project declares (`unsupported`), and
   * one whose Python requirement does not read (`unread`, a part of `unsupported`): the hold keeps
   * that one in its pool, never named (review 10, R10-3).
   */
  python?: { unsupported: (version: string) => boolean; unread?: (version: string) => boolean };
}


type RangeInput = {
  ecosystem: CheckEcosystem;
  index: PackageReleaseIndex;
  range: string;
  basis: RangeCheck["basis"];
  advisories: AdvisoryRanges[];
  from?: string;
  /**
   * npm: a release whose held dependencies (exact pins, narrow ranges) are affected or could not
   * be judged is not safe either (audit 6.2.5 D-4), and `heldNote` says why when any is left out.
   */
  held?: {
    unsafe: (version: string) => boolean;
    note: string;
    notChecked?: (version: string) => boolean;
    reason?: string;
    /** The affected dependencies a release holds or requires, by name; null when it was not examined (HeldRangeFilter). */
    affectedNames?: (version: string) => readonly string[] | null;
  };
  /** The caller asked for a prerelease (an exact prerelease `to`, or a constraint that names one). */
  allowPrerelease?: boolean;
  /**
   * The release-age hold (dependency-check-signals.ts releaseAgeSignal): true for a release younger
   * than it. A release the hold keeps is not named as the smallest or newest safe pick while a
   * settled one can be (applyHold).
   */
  young?: (version: string) => boolean;
  /**
   * True for a release whose age is not judged (dependency-check-clock.ts pickAges): not young, and
   * not named as a pick while a settled release can be.
   */
  ageUnread?: (version: string) => boolean;
  /**
   * True for a release whose age is not judged and that nothing shows past the hold either
   * (pickAges holdUnread): what the picks in range read in place of `ageUnread`, so that one the
   * registries' own time proves past the hold can be a pick. The release outside the range reads
   * `ageUnread` (the 18-month bar is an age no lower bound settles).
   */
  holdUnread?: (version: string) => boolean;
  /**
   * PyPI (dependency-check-python.ts): a release that does not support every Python the project
   * declares is no safe pick, in range or outside it; `python_note` says which were left out.
   */
  python?: { unsupported: (version: string) => boolean; note: (left: string[]) => string };
  /** The release being judged (`to`): what the hold facts are counted against. Without it there are none. */
  judged?: string;
};

export function checkRange(input: RangeInput): RangeCheck {
  return checkRangeFacts(input).rangeCheck;
}

/** The rule's pool and neighbourhood around a judged release (dependency-check-hold.ts, L3). */
interface HoldShape {
  line: string | null;
  established: boolean;
  /** The neighbourhood, ascending. */
  near: string[];
  onLine: (version: string) => boolean;
  below: (version: string) => boolean;
  settled: (version: string) => { settled: Tri; why?: "no_date" | "age_unread" };
  /** Withdrawn by the registry or its publisher (deprecated, yanked, unpublished, retracted): in the pool, never named. */
  withdrawn: (version: string) => boolean;
  /** Settled (or undated) prereleases in scope the pool leaves out (for the words of a let-through). */
  leftOut: () => { prerelease: number };
  /** PyPI: in the pool though its Python requirement does not read (never named). */
  pythonUnread: (version: string) => boolean;
  /** A version's line (lineOf), read once. */
  lineOf: (version: string) => string | null;
}

/**
 * Withdrawn by the registry or by whoever holds the package's publish token: npm deprecated or
 * unpublished, crates.io and PyPI yanked, Go retracted. The same token that publishes a young
 * release withdraws the settled ones that would stand in for it (review 6, R6-6), so a withdrawn
 * release stays in the hold's pool; it is never the release named to write.
 */
function isWithdrawn(index: PackageReleaseIndex, version: string): boolean {
  const r = index.releases[version];
  return r !== undefined && (r.withdrawn !== null || r.deprecated !== null);
}

function holdShape(input: HoldFactsInput): HoldShape {
  const { ecosystem, index, judged } = input;
  const line = lineOf(ecosystem, judged);
  const prerelease = isPrereleaseIn(ecosystem, judged);
  const settled = (v: string): { settled: Tri; why?: "no_date" | "age_unread" } => {
    // PyPI: as young as its newest file (release-metadata.ts heldSince), as the hold reads every release.
    const at = heldSince(index.releases[v]);
    // Not dated, but a file of it is known to be inside the hold (PyPI; review 14, H2): not settled.
    if (!at || !Number.isFinite(Date.parse(at))) return input.young(v) ? { settled: "no" } : { settled: "unknown", why: "no_date" };
    if (input.ageUnread?.(v)) return { settled: "unknown", why: "age_unread" };
    return { settled: input.young(v) ? "no" : "yes" };
  };
  // Each version's line and prerelease reading once: a release is read several times below, and on a
  // package flooded with young releases (review 7: 20,000) reading them again cost seconds.
  const lines = new Map<string, string | null>();
  const lineOfV = (v: string) => {
    if (!lines.has(v)) lines.set(v, lineOf(ecosystem, v));
    return lines.get(v) ?? null;
  };
  const pre = new Map<string, boolean>();
  const isPre = (v: string) => {
    if (!pre.has(v)) pre.set(v, isPrereleaseIn(ecosystem, v));
    return pre.get(v)!;
  };
  // On a line when its own line is that line: a line read as a range admits no prerelease on npm (`2.x` and 2.0.0-rc.1).
  const onLine = (v: string) => line !== null && lineOfV(v) === line;
  const below = (v: string) => compareIn(ecosystem, v, judged) < 0;
  // Every published release but the judged one, withdrawn ones included (review 6, R6-6), and a
  // prerelease only when it is one (review 4, F2: a beta never had a stand-in).
  const others = Object.keys(index.releases).filter((v) => v !== judged && (prerelease || !isPre(v)));
  // Established by any settled release on the line, wherever it sits against `from`.
  const established = others.some((v) => onLine(v) && settled(v).settled === "yes");
  // One the project's Python cannot install stands in only for a judged release that it cannot install
  // either. One whose Python requirement does not read stays in the pool and is never named, whatever
  // `to` supports (review 10, R10-3: pip installs it, and whether it fits the project's Python is not
  // known; review 12, R12-2: it was named when `to` itself did not support the project's Python).
  const judgedUnsupported = input.python?.unsupported(judged) === true;
  const pythonUnread = (v: string) => input.python?.unread?.(v) === true;
  const leftOutForPython = (v: string) => !judgedUnsupported && input.python?.unsupported(v) === true && !pythonUnread(v);
  const inScope = (v: string) => (input.from === undefined || compareIn(ecosystem, v, input.from) >= 0) && (onLine(v) || below(v) || !established);
  const near = others.filter((v) => inScope(v) && !leftOutForPython(v)).sort((a, b) => compareIn(ecosystem, a, b));
  // For the words of a let-through (review 7, W7-1): prereleases the pool leaves out that would otherwise
  // have been weighed. PyPI lets nothing through, so there it is not counted (review 10, R10-5).
  const weighed = (v: string) => inScope(v) && settled(v).settled !== "no";
  const leftOut = () => ({
    prerelease: prerelease || ecosystem === "PyPI" ? 0 : Object.keys(index.releases).filter((v) => v !== judged && isPre(v) && weighed(v)).length,
  });
  return { line, established, near, onLine, below, settled, withdrawn: (v) => isWithdrawn(index, v), leftOut, lineOf: lineOfV, pythonUnread };
}

/** What a release holds or requires with a known advisory, by name; null when it (or, for npm, what it holds) was not examined. */
function affectedNamesOf(held: NonNullable<RangeInput["held"]>, version: string): readonly string[] | null {
  if (held.affectedNames) return held.affectedNames(version);
  // A filter that names nothing: examined, and affected or not.
  if (held.notChecked?.(version)) return null;
  return held.unsafe(version) ? [UNNAMED] : [];
}

/** An affected dependency a filter does not name: it compares with nothing (worse than none, unknown beside another). */
const UNNAMED = "\u0000";

/**
 * What the advisories say of one release against the judged one, kept per advisory list (one object
 * per package for a whole pass), judged release and version: a constraint's check builds the facts at
 * each judging round, and on an oversized package (3,192 releases, 150 advisories of 11 spans) one
 * build read the advisories 300 to 400 ms.
 */
const ADVISORY_READS = new WeakMap<readonly AdvisoryRanges[], Map<string, { declaring: AdvisoryRanges[]; reads: Map<string, AdvisoryRead> }>>();

/** What the advisories say of one release against the judged one: worse, and why not known when unknown. */
interface AdvisoryRead {
  worse: Tri;
  /** An advisory's range cannot decide the release (presumed, undecided). */
  range: boolean;
  /** An advisory known to affect the release does not declare the judged release clear (osv-ranges.ts recordDeclaresClear). */
  unfixed: boolean;
  knownAffected: boolean;
}

/**
 * Whether a release is worse than the judged one (dependency-check-hold.ts, L3). Worse only by an
 * advisory of the package itself: known to affect it (its record's readable ranges or enumerated
 * versions hold it) by a record that declares the judged release clear (osv-ranges.ts
 * recordDeclaresClear). What a release holds or requires never makes it worse: the publisher chooses
 * the judged release's dependencies, so dropping the affected dependency every settled release holds
 * is what a stolen publish token does (review 6, R6-1). One that holds an affected dependency the
 * judged release does not hold, or whose holdings (or the judged release's) were not examined, is
 * unknown: it holds the judged release back and is not named to write.
 */
function worseReader(input: HoldFactsInput): { byAdvisory: (v: string) => Tri; advisoryRead: (v: string) => AdvisoryRead; byHoldings: (v: string) => "no" | "unexamined" | "more" } {
  const { ecosystem, judged, held } = input;
  let byJudged = ADVISORY_READS.get(input.advisories);
  if (!byJudged) ADVISORY_READS.set(input.advisories, (byJudged = new Map()));
  const key = `${ecosystem}\0${judged}`;
  let memo = byJudged.get(key);
  if (!memo) {
    // Read once per record and judged release, never per release compared.
    const real = input.advisories.filter((a) => !a.maintenance);
    memo = { declaring: real.filter((a) => recordDeclaresClear(a, judged, ecosystem)), reads: new Map() };
    byJudged.set(key, memo);
  }
  const { declaring, reads } = memo;
  // Only an advisory the judged release is shown clear of can make another worse: one it is not shown
  // clear of, it has too, or the two cannot be told apart.
  const readings = input.advisories.filter((a) => !a.maintenance).map((a) => ({ a, judged: advisoryReading(a, judged, ecosystem) }));
  const clearOfJudged = readings.filter((r) => r.judged === "clear").map((r) => r.a);
  // Those whose range cannot decide the judged release: they say nothing of another, but one known to affect it is said.
  const undecidedForJudged = readings.filter((r) => r.judged === "presumed" || r.judged === "undecided").map((r) => r.a);
  const read = (v: string): AdvisoryRead => {
    const hit = reads.get(v);
    if (hit) return hit;
    let worse: Tri = "no";
    let range = false;
    let unfixed = false;
    for (const a of clearOfJudged) {
      const r = advisoryReading(a, v, ecosystem);
      if (r === "clear") continue;
      if (r !== "affected") {
        range = true;
        continue;
      }
      if (declaring.includes(a)) {
        worse = "yes";
        break;
      }
      // The judged release is only outside what the record holds: no fix anyone declared.
      unfixed = true;
    }
    if (worse !== "yes" && (range || unfixed)) worse = "unknown";
    const out = { worse, range, unfixed, knownAffected: undecidedForJudged.some((a) => advisoryReading(a, v, ecosystem) === "affected") };
    reads.set(v, out);
    return out;
  };
  const byAdvisory = (v: string): Tri => read(v).worse;
  const judgedNames = held ? affectedNamesOf(held, judged) : null;
  const byHoldings = (v: string): "no" | "unexamined" | "more" => {
    if (!held) return "no";
    const names = affectedNamesOf(held, v);
    if (names === null) return "unexamined";
    if (names.length === 0) return "no";
    if (judgedNames === null) return "unexamined";
    if (names.includes(UNNAMED) || judgedNames.includes(UNNAMED)) return judgedNames.length === 0 ? "more" : "unexamined";
    return names.some((n) => !judgedNames.includes(n)) ? "more" : "no";
  };
  return { byAdvisory, advisoryRead: read, byHoldings };
}

/**
 * The hold's facts (HoldFacts) for a judged release inside the hold; null for one that is not,
 * where nothing reads them (review 4: built for every check with `from`, they cost 215 to 375 ms
 * on an oversized package for an answer that never asked).
 */
/** What the advisories say of a release inside the hold: not read, since it neither holds T back nor is named. */
const NOT_READ: AdvisoryRead = { worse: "unknown", range: false, unfixed: false, knownAffected: false };

export function holdFactsOf(input: HoldFactsInput): HoldFacts | null {
  if (!input.young(input.judged)) return null;
  const { ecosystem, index, judged, from } = input;
  const shape = holdShape(input);
  const { advisoryRead, byHoldings } = worseReader(input);
  const releases = shape.near.map((v): HoldRelease => {
    const s = shape.settled(v);
    // A release inside the hold never holds T back and is never named (dependency-check-hold.ts L3), so
    // what the advisories say of it is not read (review 10, R10-5: 20,000 young releases, 400 records).
    // One given a file (PyPI) is read: holdRulingOf may find its first file past the hold (R7-1).
    const read = s.settled === "no" && !index.releases[v]?.newestFileAt ? NOT_READ : advisoryRead(v);
    // What it holds is read only where no advisory makes it worse, and never makes it worse itself.
    const holdings = read === NOT_READ || read.worse === "yes" ? "no" : byHoldings(v);
    const worse: Tri = read.worse === "yes" ? "yes" : read.worse === "unknown" || holdings !== "no" ? "unknown" : "no";
    return {
      version: v,
      line: shape.lineOf(v),
      onLine: shape.onLine(v),
      belowT: shape.below(v),
      settled: s.settled,
      ...(s.why ? { settledUnknown: s.why } : {}),
      worse,
      ...(worse === "unknown" ? { worseUnknown: { range: read.range, unfixed: read.unfixed, holdings: holdings === "unexamined", holdsMore: holdings === "more" } } : {}),
      ...(worse !== "yes" && read.knownAffected ? { knownAffected: true } : {}),
      ...(shape.withdrawn(v) ? { withdrawn: true } : {}),
      ...(shape.pythonUnread(v) ? { pythonUnread: true } : {}),
      publishedAt: index.releases[v]?.publishedAt ?? null,
      ...(index.releases[v]?.newestFileAt ? { newestFileAt: index.releases[v].newestFileAt } : {}),
    };
  });
  const record = index.releases[judged];
  return {
    judged,
    line: shape.line,
    lineEstablished: shape.established,
    releases,
    ...namedFixFacts(input),
    twin: Object.keys(index.releases).find((v) => v !== judged && compareIn(ecosystem, v, judged) === 0) ?? null,
    judgedPublishedAt: record?.publishedAt ?? null,
    judgedNewestFileAt: record?.newestFileAt ?? null,
    releasesPartial: index.partial === true,
    fixedForFrom: from === undefined ? {} : fixedForFromOf(input.advisories, from, ecosystem, index),
    leftOut: shape.leftOut(),
  };
}

/**
 * A record names a release as its fix only when its issue was first published at most this many days
 * before the release first was (review 7, R7-2): a security fix is announced around when it is
 * released, so a fix the maintainer never published, or one deleted and uploaded again, that appears
 * long after its advisory is held like any other release. An issue with no dated record names nothing.
 */
const NAMED_FIX_RECORD_DAYS = 7;
const DAY_MS = 86_400_000;

/**
 * When each record's issue was first published (review 10, R10-4): the earliest `published` of the
 * record and of every record of the package's list that shares an id or an alias with it,
 * transitively (a GHSA, its PYSEC and GO twins, two GHSA records of one CVE). A record published years
 * after its GHSA (PYSEC-2026-629 for django "1.0") does not open the 7-day window again. A record
 * with no readable date joins its group and never makes it fresher; a group with no dated record has
 * none (null), and names nothing. `first` is the id of the record the date is from.
 */
const ISSUE_DATES = new WeakMap<readonly AdvisoryRanges[], Map<AdvisoryRanges, { at: number; first: string } | null>>();

function issueDates(advisories: readonly AdvisoryRanges[]): Map<AdvisoryRanges, { at: number; first: string } | null> {
  const hit = ISSUE_DATES.get(advisories);
  if (hit) return hit;
  // Union-find over the names (ids and aliases) the records carry.
  const parent = new Map<string, string>();
  const root = (x: string): string => {
    // A name no dating record carries (a notice's own id) is its own root, with no date.
    if (!parent.has(x)) return x;
    let r = x;
    while (parent.get(r) !== r) r = parent.get(r)!;
    for (let y = x; parent.get(y) !== r; ) {
      const next = parent.get(y)!;
      parent.set(y, r);
      y = next;
    }
    return r;
  };
  const names = (a: AdvisoryRanges) => [a.id, ...(a.aliases ?? [])];
  // A maintenance notice (RustSec "unmaintained") names no fix and dates nothing: it is left out of every
  // issue, so an old notice sharing an alias never makes a fresh fix read as stale (review 12, R12-4).
  const dating = advisories.filter((a) => !a.maintenance);
  for (const a of dating) {
    for (const n of names(a)) if (!parent.has(n)) parent.set(n, n);
    const [head, ...rest] = names(a);
    for (const n of rest) {
      const ra = root(head);
      const rb = root(n);
      if (ra !== rb) parent.set(rb, ra);
    }
  }
  const earliest = new Map<string, { at: number; first: string }>();
  for (const a of dating) {
    const at = a.published ? Date.parse(a.published) : Number.NaN;
    if (!Number.isFinite(at)) continue;
    const r = root(a.id);
    const was = earliest.get(r);
    if (!was || at < was.at) earliest.set(r, { at, first: a.id });
  }
  // A notice (left out above) has no root: its date is null, and it is never asked for (it names nothing).
  const out = new Map(advisories.map((a) => [a, earliest.get(root(a.id)) ?? null] as const));
  ISSUE_DATES.set(advisories, out);
  return out;
}

/** Days from a record's issue's first publication to a release's first upload; null when either is not a date. */
function recordLead(a: AdvisoryRanges, advisories: readonly AdvisoryRanges[], firstUpload: string | null | undefined): number | null {
  const issue = issueDates(advisories).get(a) ?? null;
  const first = firstUpload ? Date.parse(firstUpload) : Number.NaN;
  return issue !== null && Number.isFinite(first) ? (first - issue.at) / DAY_MS : null;
}

/** The record's issue was first published at most NAMED_FIX_RECORD_DAYS before the release's first upload (after it, too). */
function freshFor(a: AdvisoryRanges, advisories: readonly AdvisoryRanges[], firstUpload: string | null | undefined): boolean {
  const lead = recordLead(a, advisories, firstUpload);
  return lead !== null && lead <= NAMED_FIX_RECORD_DAYS;
}

/**
 * Every readable range's `fixed` event of a package's advisories, by releaseKey, read once per advisory
 * list (review 7, cost: a flood of young releases below `to` was each compared with every event).
 */
const FIXED_EVENTS = new WeakMap<readonly AdvisoryRanges[], Map<string, { byKey: Map<string, Array<{ a: AdvisoryRanges; s: AffectedSpan }>>; unkeyed: Array<{ a: AdvisoryRanges; s: AffectedSpan }> }>>();

function fixedEvents(advisories: readonly AdvisoryRanges[], ecosystem: CheckEcosystem): (version: string) => Array<{ a: AdvisoryRanges; s: AffectedSpan }> {
  let perEco = FIXED_EVENTS.get(advisories);
  if (!perEco) FIXED_EVENTS.set(advisories, (perEco = new Map()));
  let built = perEco.get(ecosystem);
  if (!built) {
    built = { byKey: new Map(), unkeyed: [] };
    for (const a of advisories) {
      if (a.maintenance) continue;
      for (const s of readableRanges(a, ecosystem)) {
        if (s.fixed === null) continue;
        const key = releaseKey(s.fixed);
        if (key === null) built.unkeyed.push({ a, s });
        else pushTo(built.byKey, key, { a, s });
      }
    }
    perEco.set(ecosystem, built);
  }
  const { byKey, unkeyed } = built;
  return (version) => {
    const key = releaseKey(version);
    const near = key === null ? [...unkeyed, ...[...byKey.values()].flat()] : [...(byKey.get(key) ?? []), ...unkeyed];
    return near.filter(({ s }) => compareIn(ecosystem, s.fixed!, version) === 0);
  };
}

/**
 * L1's facts (dependency-check-hold.ts): the advisories with a readable range closed by a `fixed`
 * event equal to the judged release (with `from`, a range that holds `from`, the judged release above
 * it) whose record was published at most 7 days before the judged release was, those that name it so
 * but were published earlier (for the words), and, for the words, the newest release below it that a
 * record names as fixed so while it is inside the hold itself.
 */
function namedFixFacts(input: HoldFactsInput): Pick<HoldFacts, "namedFix" | "namedInformational" | "namedStale" | "namedFixBelow"> {
  const { ecosystem, index, judged, from } = input;
  const real = input.advisories.filter((a) => !a.maintenance);
  const holdsFrom = (s: AffectedSpan) => from === undefined || rangeHolds(s, from, ecosystem);
  const above = from === undefined || compareIn(ecosystem, judged, from) > 0;
  const naming = above ? real.filter((a) => rangesFixedAt(a, judged, ecosystem).some(holdsFrom)) : [];
  const firstUpload = index.releases[judged]?.publishedAt;
  const named = naming.filter((a) => freshFor(a, input.advisories, firstUpload));
  const namedFix = named.map((a) => a.id);
  const namedInformational = named.filter((a) => a.informational === true).map((a) => a.id);
  const namedStale = naming.filter((a) => !freshFor(a, input.advisories, firstUpload)).map((a) => {
    const lead = recordLead(a, input.advisories, firstUpload);
    const first = issueDates(input.advisories).get(a)?.first;
    // Rounded UP to a tenth (review 10, W1): 7.04 days reads 7.1, never the bound itself.
    return { id: a.id, daysBefore: lead === null ? null : Math.ceil(lead * 10) / 10, ...(first && first !== a.id ? { firstId: first } : {}) };
  });
  // The young named fix below it: published, not withdrawn, inside the hold (with `from`, above it),
  // named by a record published at most 7 days before it. Young releases first: few, and cheap to find.
  const youngBelow = Object.keys(index.releases).filter((v) => v !== judged && input.young(v) && !isWithdrawn(index, v) && compareIn(ecosystem, v, judged) < 0);
  const fixesOf = youngBelow.length === 0 ? () => [] : fixedEvents(input.advisories, ecosystem);
  const below = youngBelow
    .filter((v) => (from === undefined || compareIn(ecosystem, v, from) > 0) && fixesOf(v).some(({ a, s }) => holdsFrom(s) && freshFor(a, input.advisories, index.releases[v]?.publishedAt)))
    .sort((a, b) => compareIn(ecosystem, a, b));
  const newest = below[below.length - 1];
  const record = newest ? index.releases[newest] : undefined;
  return {
    namedFix,
    namedInformational,
    namedStale,
    namedFixBelow: newest ? { version: newest, publishedAt: record?.publishedAt ?? null, ...(record?.newestFileAt ? { newestFileAt: record.newestFileAt } : {}) } : null,
  };
}

/**
 * With `from`: per advisory id and alias whose readable ranges hold `from`, the `fixed` events of
 * those ranges, ascending, each as the registry spells the release when it is published (Go: OSV
 * writes `1.0.4`, the proxy `v1.0.4`).
 */
function fixedForFromOf(advisories: readonly AdvisoryRanges[], from: string, ecosystem: CheckEcosystem, index: PackageReleaseIndex): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  const keys = Object.keys(index.releases);
  const spelled = (f: string) => (index.releases[f] ? f : (keys.find((k) => compareIn(ecosystem, k, f) === 0) ?? f));
  const own = new Map<string, string[]>();
  const aliased = new Map<string, string[]>();
  for (const a of advisories) {
    if (a.maintenance) continue;
    const spans = readableRangesHolding(a, from, ecosystem);
    if (spans.length === 0) continue;
    const fixed = [...new Set(spans.flatMap((s) => (s.fixed !== null ? [spelled(s.fixed)] : [])))].sort((x, y) => compareIn(ecosystem, x, y));
    own.set(a.id, fixed);
    for (const alias of a.aliases ?? []) if (!aliased.has(alias)) aliased.set(alias, fixed);
  }
  // A record's own id names its own fix; an alias only where no record of that id was read (review 7,
  // W7-4: a GHSA record and its PYSEC twin often name different fixes, and the later overwrote the first).
  for (const [id, fixed] of own) out[id] = fixed;
  for (const [alias, fixed] of aliased) if (!own.has(alias)) out[alias] = fixed;
  return out;
}

/** Per group (the judged release's line, below it on other lines, elsewhere), the releases that may stand in examined first (PyPI: a request each). */
const STAND_INS_EXAMINED = 2;

/**
 * The releases that may stand in for a judged release inside the hold, for the caller to have
 * examined (what they hold or require) before the facts are built: in the neighbourhood, not inside
 * the hold, not withdrawn (one never named), and no advisory known to affect them that the judged
 * release is declared clear of. The newest few on its line, below it on other lines, and elsewhere
 * (when its line is not established). What a release holds decides only whether it is named: one
 * that is not examined holds the judged release back as one that is does. `installed` (PyPI: the
 * `from` version, never named to the registry) is never among them.
 */
export function standInCandidates(input: HoldFactsInput, installed?: string | null): string[] {
  if (!input.young(input.judged)) return [];
  const shape = holdShape(input);
  const { byAdvisory } = worseReader({ ...input, held: undefined });
  const may = shape.near.filter((v) => v !== installed && !shape.withdrawn(v) && shape.settled(v).settled !== "no" && byAdvisory(v) !== "yes");
  const newest = (vs: string[]) => vs.slice(-STAND_INS_EXAMINED).reverse();
  const elsewhere = (v: string) => !shape.onLine(v) && !shape.below(v);
  return [...new Set([...newest(may.filter((v) => shape.onLine(v))), ...newest(may.filter((v) => !shape.onLine(v) && shape.below(v))), ...newest(may.filter(elsewhere))])];
}

/**
 * Go: the releases whose publish date is read before the hold's ruling (the proxy's list has none, and
 * an undated release is never settled). The ones that may stand in, and the newest few on the judged
 * release's line and below it: one of those found past the hold establishes the line and is what the
 * ruling with no `from` stands on (review 4, F6: a settled release on another line was never dated,
 * so it was never found). An undated release that is not worse holds the judged release back.
 */
export function holdDatesWanted(input: HoldFactsInput): string[] {
  if (!input.young(input.judged)) return [];
  const shape = holdShape(input);
  const undated = (v: string) => shape.settled(v).why === "no_date";
  const newest = (vs: string[]) => vs.filter(undated).slice(-STAND_INS_EXAMINED).reverse();
  return [...new Set([...standInCandidates(input).filter(undated), ...newest(shape.near.filter(shape.onLine)), ...newest(shape.near.filter(shape.below))])];
}

/** The range check, and the release-age hold's facts about the judged release (null without it, or when it is not inside the hold). */
export function checkRangeFacts(input: RangeInput): { rangeCheck: RangeCheck; holdFacts: HoldFacts | null } {
  const { ecosystem, index, range, basis } = input;
  // Withdrawn releases and those the deprecation signal judges avoid are never a safe pick (round 10, W13).
  const excluded = unofferedReleases(index);
  const installable = Object.values(index.releases).filter((r) => !excluded.has(r.version)).map((r) => r.version);
  const { candidates, stable, prereleasesLeftOut } = rangeCandidates(ecosystem, installable, range, input.allowPrerelease ?? false);
  // The same predicate every tool runs on a release it offers (osv-ranges.ts advisoriesAffecting).
  // Once per release: "advisories affecting every release in range" asked it again per advisory id,
  // ids x releases x advisories (django 4.2.0: seconds of CPU on the event loop; audit 2026-11-12 S1).
  const seen = new Map<string, string[]>();
  const affecting = (v: string) => {
    let ids = seen.get(v);
    if (!ids) seen.set(v, (ids = advisoriesAffecting(input.advisories, v, ecosystem)));
    return ids;
  };
  // The release-age hold, above an affected `from` too. Up to 6.7.2 the picks above an affected
  // `from` were not held at all ("a security fix is not held back"): `{from 1.0.0, to "1.x"}` named a
  // release hours old as newest, with no `too_new`, while 1.0.1 to 1.0.3, past the hold, fix the same
  // advisory (audit 2026-12-19, F6). A young fix keeps its place only where no settled one can take it
  // (applyHold), and is then listed in `too_new` with the note.
  const hold = input.young;
  // Not supporting the project's Python leaves a release out before what it requires is asked
  // about (such a release is not judged for that), and does not make it vulnerable.
  const allOwnSafe = candidates.filter((v) => affecting(v).length === 0);
  const pythonLeft = input.python ? allOwnSafe.filter((v) => input.python!.unsupported(v)) : [];
  const ownSafe = pythonLeft.length > 0 ? allOwnSafe.filter((v) => !input.python!.unsupported(v)) : allOwnSafe;
  const safe = input.held ? ownSafe.filter((v) => !input.held!.unsafe(v)) : ownSafe;
  // Left out only because what they hold or require was not examined: NOT CHECKED, never counted as
  // vulnerable (a1201, B3: boto3 "~=1.44" counted 11 unexamined releases under vulnerable_in_range).
  const notExamined = input.held?.notChecked ? ownSafe.filter((v) => input.held!.notChecked!(v)).length : 0;
  const out: RangeCheck = {
    range,
    basis,
    releases_in_range: candidates.length,
    vulnerable_in_range: candidates.length - pythonLeft.length - safe.length - notExamined,
    smallest_safe_in_range: safe[0] ?? null,
    newest_safe_in_range: safe[safe.length - 1] ?? null,
    safe_versions: safe.slice(-8),
    ...(prereleasesLeftOut > 0 ? { prereleases_not_offered: prereleasesLeftOut } : {}),
  };
  if ((candidates.length > 0 || prereleasesLeftOut > 0) && safe.length === 0) {
    const every = [...new Set(candidates.flatMap(affecting))].filter((id) => candidates.every((v) => affecting(v).includes(id)));
    // A GHSA record and its PYSEC twin are one advisory, counted once (pyjwt 2.9.* read 32 for 17).
    const all = oneIdPerAdvisory(every, input.advisories);
    out.affecting_all = all.slice(0, 10);
    out.affecting_all_total = all.length;
    const outside = installable
      .filter((v) => !isPrereleaseIn(ecosystem, v) && affecting(v).length === 0 && !input.held?.unsafe(v) && !input.python?.unsupported(v))
      .sort((a, b) => compareIn(ecosystem, a, b));
    // The newest settled one, as for the picks in range (applyHold); a young one only when none is settled.
    out.newest_safe_outside_range = (hold ? [...outside].reverse().find((v) => !hold(v) && !input.ageUnread?.(v)) : undefined) ?? outside[outside.length - 1] ?? null;
  }
  if (input.from) {
    out.smallest_safe_upgrade = safe.find((v) => compareIn(ecosystem, v, input.from!) > 0) ?? null;
  }
  if (input.held && safe.length < ownSafe.length) {
    out.held_excluded = ownSafe.length - safe.length;
    out.held_note = input.held.note;
    if (notExamined > 0) {
      out.held_not_checked = notExamined;
      out.held_not_checked_reason = input.held.reason ?? "the dependencies they hold could not be judged";
      // Nothing in range is safe only because it could not be checked: a release outside the range
      // is no answer to the question asked (a healthy run names one in range), so none is offered (r7).
      if (safe.length === 0 && (out.affecting_all_total ?? 0) === 0) out.newest_safe_outside_range = null;
    }
  }
  if (pythonLeft.length > 0) {
    out.python_excluded = pythonLeft.length;
    out.python_note = input.python!.note(pythonLeft);
  }
  if (hold) applyHold(out, safe, hold, ecosystem, input.from, input.holdUnread ?? input.ageUnread, input.from !== undefined && affecting(input.from).length > 0, index);
  // The release-age hold's facts, for a judged release inside the hold only, and never from the range.
  const holdFacts =
    hold && input.judged !== undefined
      ? holdFactsOf({ ecosystem, index, advisories: input.advisories, judged: input.judged, from: input.from, young: hold, ageUnread: input.ageUnread, held: input.held, python: input.python })
      : null;
  // The withdrawn releases that would otherwise have been the smallest safe pick (FX-H5).
  const pick = input.from ? out.smallest_safe_upgrade : out.smallest_safe_in_range;
  const withheld = [...excluded.keys()]
    .filter(
      (v) =>
        rangeAdmits(ecosystem, range, v) === true &&
        (stable.length === 0 || !isPrereleaseIn(ecosystem, v)) &&
        (!input.from || compareIn(ecosystem, v, input.from) > 0) &&
        (!pick || compareIn(ecosystem, v, pick) < 0) &&
        affecting(v).length === 0,
    )
    .sort((a, b) => compareIn(ecosystem, a, b));
  if (withheld.length > 0) {
    out.withheld = withheld;
    // In this server's words only: "4.18.0 is deprecated on npm; 4.18.1 is the smallest clean
    // release". The registry's own message goes beside it, quoted and capped.
    const why = Object.fromEntries(withheld.map((v) => [v, index.releases[v]?.withdrawn ? excluded.get(v)! : withdrawalText(ecosystem, v)]));
    out.withheld_note = withheldNote(withheld, pick ?? null, why, ecosystem)!;
    const quoted = Object.fromEntries(
      withheld.flatMap((v) => {
        const words = quoteThirdParty(index.releases[v]?.deprecated);
        return words ? [[v, words] as const] : [];
      }),
    );
    if (Object.keys(quoted).length > 0) out.quoted_from_registry = quoted;
  }
  return { rangeCheck: out, holdFacts };
}
