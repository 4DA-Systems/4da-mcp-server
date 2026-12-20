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
import { advisoriesAffecting, advisoryKnownToAffect, isPrereleaseVersion, oneIdPerAdvisory, type AdvisoryRanges } from "../live/osv-ranges.js";
import { comparePep440, compareVersions, parsePep440 } from "../live/version-compare.js";
import { parseSemverPrecedence } from "../live/semver-precedence.js";
import type { CheckEcosystem, PackageReleaseIndex } from "../live/release-metadata.js";
import { GO_VERSION, goVersion } from "../live/go-releases.js";
import { unofferedReleases, withdrawalText, withheldNote } from "../live/withdrawn-releases.js";
import { quoteThirdParty } from "../untrusted-text.js";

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

/** Whether a constraint admits a version, in the ecosystem's own syntax. Null = unreadable constraint or version. */
export function rangeAdmits(ecosystem: CheckEcosystem, range: string, version: string): boolean | null {
  switch (ecosystem) {
    case "npm":
      return npmRangeAdmits(range, version);
    case "crates.io":
      // Cargo's own syntax first ("0.17" means ^0.17); then npm-style spellings agents also write ("0.17.x").
      return cargoReqAdmits(range, version) ?? npmRangeAdmits(range, version);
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
    const version = t.replace(/[.,]+$/, "").replace(/\.[xX*]$/, "");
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
 * it is inside the hold (dependency_check waives the hold only when every older release on its
 * line has a known advisory).
 */
function applyHold(out: RangeCheck, safe: string[], young: (v: string) => boolean, ecosystem: CheckEcosystem, from?: string, unread?: (v: string) => boolean, fromAffected = false): void {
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
  const parts: string[] = [];
  if (passed.length > 0) {
    // "dependency_check says wait" is said only where a settled release can be written instead: with
    // none (above an affected `from`: none above it), the direct check may waive the hold for them too.
    const settledToWrite = fromAffected ? settled.some(above) : settled.length > 0;
    const says = settledToWrite ? ` (dependency_check says wait for ${passed.length === 1 ? "it" : "them"})` : "";
    parts.push(`${list(passed)} ${passed.length === 1 ? "is" : "are"} safe but published under ${HOLD_DAYS} days ago, inside the release hold${says}, so not named`);
  }
  const kept = [...named].sort((a, b) => compareIn(ecosystem, a, b));
  if (kept.length > 0) {
    parts.push(`${list(kept)} ${kept.length === 1 ? "is" : "are"} named because no settled safe release can take ${kept.length === 1 ? "its" : "their"} place, but ${kept.length === 1 ? "was" : "were"} published under ${HOLD_DAYS} days ago, inside the release hold: dependency_check on ${kept.length === 1 ? "it" : "each"} says wait unless holding it back leaves only releases with a known advisory to write (every older release on its line has one, or it fixes one affecting \`from\` that no release past the hold fixes)`);
  }
  out.too_new_note = parts.join("; ");
}

/** The release-age hold in days (dependency-check-signals.ts WAIT_DAYS, which imports this module). */
const HOLD_DAYS = 3;

/**
 * What a range check found about the release-age hold above `from`, beside its picks: what the
 * security-fix exception is decided on (dependency-check-reason.ts settledFixOf). Kept beside the
 * range check, never in it: `range_check` is part of the answer, and these are not for writing.
 *
 * The exception lets a release inside the hold through, so every doubt here must count against it.
 * A release "stands in" for the young one when it is past the hold by a date that was read, no
 * advisory of the package is known or suspected to affect it, and it is stable, installable and
 * supports the project's Python. A release that MAY be one (no date read; an advisory whose range
 * cannot decide it) is counted as unsure, and holds the young release too. The advisory reading
 * that decides "safe" is fail-closed (a range that cannot be read affects every release), which is
 * right for naming a release and wrong here: read that way, "no settled release is clean" was true
 * of a package whose one advisory ends at `last_affected: "2.9.0-NA"`, and a release half a day
 * old was let through as the only fix (independent review, 2026-12-20).
 */
export interface HoldFacts {
  /**
   * A release the range admits is known to be past the hold (any release, affected or not): the
   * range is no brand-new line. On a line whose every release is young, a young release is not
   * "the line's fix": it is held like any other while a settled release elsewhere carries the fix.
   */
  settledInRange: boolean;
  /**
   * Releases in the range past the hold above `from`, clear of the package's own advisories, that
   * were left out because what they hold or require was not examined, while no examined one there
   * is safe: any of them may be the settled release to write.
   */
  settledNotExamined: number;
  /**
   * Releases in the range past the hold above `from` that no advisory is known to affect, but that
   * an advisory's range cannot decide (osv-ranges.ts advisoryReading "presumed" or "undecided"):
   * not named safe, and not shown to be affected either.
   */
  undecidedInRange: number;
  /** Stable releases outside the range between `from` and the judged release (another line on the way). */
  outsideBelow: number;
  /**
   * The newest release outside the range that stands in, strictly between `from` and the judged
   * release: a settled fix on the way there carries the fix whatever line the judged release is on
   * (`{from 1.0.0, to 2.0.1}` with 1.0.5 settled and clean was let through because 2.x has settled
   * releases, all affected by an advisory of 2.x alone; independent review, 2026-12-20).
   */
  settledClearBelow: string | null;
  /** Releases there that may stand in: no date read, or undecided by an advisory's range. */
  unsureBelow: number;
  /** The same above the judged release, outside the range: asked about only when the range has no release past the hold. */
  settledClearAbove: string | null;
  unsureAbove: number;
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
  held?: { unsafe: (version: string) => boolean; note: string; notChecked?: (version: string) => boolean; reason?: string };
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

/**
 * The stable, installable releases outside the range above `from`, on the project's Python, apart
 * from the judged release: other lines, below it (on the way from `from`) and above it.
 */
function outsideRange(input: RangeInput, candidates: string[], installable: string[]): { below: string[]; over: string[] } {
  const { ecosystem } = input;
  const from = input.from!;
  const judged = input.judged!;
  const inRange = new Set(candidates);
  const outside = installable.filter((v) => !inRange.has(v) && v !== judged && compareIn(ecosystem, v, from) > 0 && !isPrereleaseIn(ecosystem, v) && !input.python?.unsupported(v));
  return { below: outside.filter((v) => compareIn(ecosystem, v, judged) < 0), over: outside.filter((v) => compareIn(ecosystem, v, judged) > 0) };
}

/** Releases outside the range examined per side for what they hold or require, before one is said to stand in (PyPI: a request each). */
const STAND_INS_EXAMINED = 2;

/**
 * The releases outside the range that may stand in for a young judged release (HoldFacts), newest
 * first, for the caller to have examined before the range check is made: past the hold, clear of the
 * package's own advisories. Those above the judged release are asked about only when the range has
 * no release past the hold.
 */
export function standInCandidates(input: RangeInput): string[] {
  const { ecosystem, index } = input;
  const young = input.young;
  if (!young || input.from === undefined || input.judged === undefined) return [];
  const withdrawn = unofferedReleases(index);
  const offered = Object.keys(index.releases).filter((v) => !withdrawn.has(v));
  const { candidates } = rangeCandidates(ecosystem, offered, input.range, input.allowPrerelease ?? false);
  const unread = input.holdUnread ?? input.ageUnread;
  const settled = (v: string) => Boolean(index.releases[v]?.publishedAt) && !young(v) && !unread?.(v);
  const clear = (v: string) => settled(v) && advisoriesAffecting(input.advisories, v, ecosystem).length === 0;
  const { below, over } = outsideRange(input, candidates, offered);
  const newestFirst = (vs: string[]) => vs.filter(clear).sort((a, b) => compareIn(ecosystem, b, a)).slice(0, STAND_INS_EXAMINED);
  return [...newestFirst(below), ...(candidates.some(settled) ? [] : newestFirst(over))];
}

/** The range check, and what it found about the hold above `from` (null without `from`, the judged release or the hold). */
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
  if (hold) applyHold(out, safe, hold, ecosystem, input.from, input.holdUnread ?? input.ageUnread, input.from !== undefined && affecting(input.from).length > 0);
  let holdFacts: HoldFacts | null = null;
  if (hold && input.from !== undefined && input.judged !== undefined) {
    const from = input.from;
    const unread = input.holdUnread ?? input.ageUnread;
    // Past the hold by a date that was read: an undated release (Go) is not known to be.
    const dated = (v: string) => Boolean(index.releases[v]?.publishedAt);
    const settled = (v: string) => dated(v) && !hold(v) && !unread?.(v);
    const above = (v: string) => compareIn(ecosystem, v, from) > 0;
    // An advisory's record places the release among the affected (never an unreadable or presumed range).
    const knownAffected = (v: string) => input.advisories.some((a) => !a.maintenance && advisoryKnownToAffect(a, v, ecosystem));
    const undecided = (v: string) => affecting(v).length > 0 && !knownAffected(v);
    const settledAbove = candidates.filter((v) => above(v) && settled(v));
    const standsInRange = safe.some((v) => above(v) && settled(v));
    // Outside the range (other lines), what it holds or requires counts as in the range: a release
    // examined and found to hold an affected dependency does not stand in, and one not examined may.
    const { below, over } = outsideRange(input, candidates, installable);
    const stands = (v: string) => settled(v) && affecting(v).length === 0 && input.held?.unsafe(v) !== true;
    // May stand in: nothing known against it, and no date was read, an advisory cannot decide it, or what it holds was not examined.
    const unsure = (v: string) => !knownAffected(v) && (dated(v) ? settled(v) && (undecided(v) || (affecting(v).length === 0 && input.held?.notChecked?.(v) === true)) : true);
    const newest = (vs: string[]) => vs.sort((a, b) => compareIn(ecosystem, a, b))[vs.length - 1] ?? null;
    holdFacts = {
      settledInRange: candidates.some(settled),
      // No examined release past the hold above `from` is safe, and some there were never examined.
      settledNotExamined: standsInRange ? 0 : ownSafe.filter((v) => above(v) && settled(v) && input.held?.notChecked?.(v) === true).length,
      undecidedInRange: standsInRange ? 0 : settledAbove.filter(undecided).length,
      outsideBelow: below.length,
      settledClearBelow: newest(below.filter(stands)),
      unsureBelow: below.filter(unsure).length,
      settledClearAbove: newest(over.filter(stands)),
      unsureAbove: over.filter(unsure).length,
    };
  }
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
