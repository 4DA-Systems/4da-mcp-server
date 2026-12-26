// SPDX-License-Identifier: Apache-2.0
/**
 * Review 10 (2026-12-21): the repo's oracle (a1220-hold-rule-oracle.test.ts, the same model) run on
 * FRESH seeds with larger counts (12,000 plain scenarios, 20,000 histories, 10,000 attacked waits,
 * 10,000 attacker-published releases, 800 end-to-end histories; each seed can be set with R10_SEED_*),
 * plus moves the repo's attack() does not make ("R10 extra moves"): a file planted on another PyPI
 * release outside the hold, and a file added to T within 10 minutes of its first.
 *
 * Before the fix (hold v3.1, f21c21c): "R10 extra moves" let 422 of 6,000 PyPI histories through with
 * a file the token holder added to T inside 10 minutes (R10-1), and 4 planted files turned a wait into
 * a let-through (R10-2). Hold v3.2: PyPI lets nothing inside the hold through (P), so both are 0, and a
 * record's freshness is its issue's earliest record (R10-4), modelled here by alias sweeps.
 *
 * The release-age hold's ruling (v3.2, dependency-check-hold.ts) against an oracle written from the
 * rule's own words, not from the implementation: nothing here imports the rule's helpers; versions,
 * ranges, lines, ages, PyPI files and Python requirements are read by this file's own small readers.
 * The product side reads a PyPI history as a JSON API document through its own reader
 * (projectPypiProject), and a project's Python through pythonRangeFilter, as an answer does.
 *
 * (a) Random plain-data scenarios through holdRuling, against a brute-force reading of the rule.
 * (b) Random histories of all four registries (npm, crates.io, PyPI, Go) through the facts the
 *     product builds (holdFactsOf, holdRulingOf, releaseAgeSignal), against the oracle computed from
 *     the history alone. The generator makes dependencies that differ between releases, withdrawn
 *     releases (deprecated, yanked, retracted), more than 10 releases, prereleases, records with
 *     several introduced/fixed pairs and a publish date (fresh, more than 7 days before the release,
 *     or none), twins (PyPI 1.0.4 beside 1.0.4.0, build metadata), undated releases, and PyPI
 *     releases of several files: uploaded together, or one added later (to a young release or to a
 *     settled one), each with its own Python requirement (any, one that admits the project's, one
 *     that does not, one that does not read), for projects that declare ">=3.9" and ones that do not.
 * (c) The attacker (review 7: the old property accepted any let-through equal to an existing `fixed`
 *     event, so it could not see a neighbour taken out of the hold). Two properties, seeded:
 *     MONOTONICITY: from a history where T waits, random moves a publish token allows on releases
 *     other than T (publish any version number with any dependencies, withdraw, unpublish on npm,
 *     change what a release holds, on PyPI add a file inside the hold with any Python requirement)
 *     never turn the wait into a let-through. Deleting a PyPI release is left out: nothing can see a
 *     release that is gone (a known limit, as is deleting T's twin).
 *     ATTACKER-PUBLISHED T: a release the token holder publishes (any version number, any time, then
 *     the same moves) is let through only where a record published at most 7 days before it names
 *     exactly it.
 * (d) Random npm histories end to end through executeDependencyCheck on the stubbed network:
 *     release_age's effect for a young `to` against the oracle.
 * (e) Over the same histories, the product's invariant: every release an answer names for writing
 *     does not answer wait or avoid when checked directly with the same `from`.
 *
 * Deterministic seeds; a failure prints the seed and the scenario.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdRuling, type HoldInput, type HoldRelease, type Tri } from "../tools/dependency-check-hold.js";
import { holdFactsOf } from "../tools/dependency-check-versions.js";
import { holdRulingOf } from "../tools/dependency-check-reason.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import { pickAges } from "../tools/dependency-check-clock.js";
import { advisoryRanges } from "../live/osv-ranges.js";
import type { CheckEcosystem, PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { projectPypiProject } from "../live/pypi-releases.js";
import { coveredPythons, type ProjectPython } from "../live/project-python.js";
import { pythonRangeFilter } from "../tools/dependency-check-python.js";
import type { Resolved } from "../tools/dependency-check-items.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

/** The counts each part reached, written where HOLD_ORACLE_OUT names (vitest hides the console). */
const report = (part: string, counts: unknown) => {
  if (process.env.HOLD_ORACLE_OUT) fs.appendFileSync(process.env.HOLD_ORACLE_OUT, `${part} ${JSON.stringify(counts)}\n`);
};

/** mulberry32: a small seeded generator, so every run draws the same scenarios. */
function rng(seed: number): { next: () => number; int: (lo: number, hi: number) => number; pick: <T>(xs: readonly T[]) => T; chance: (p: number) => boolean } {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  return { next, int, pick: (xs) => xs[int(0, xs.length - 1)], chance: (p) => next() < p };
}
type Rng = ReturnType<typeof rng>;

// ---------------------------------------------------------------------------------------------
// (a) Plain data.
// ---------------------------------------------------------------------------------------------

type Oracle = { ground: "not_shown" } | { ground: "stand_in"; standIn: string } | { ground: "maybe"; count: number } | { ground: "security_fix" | "no_settled_safe_release" | "plain" | "files_addable" };

/** The rule's words, read literally: L2, then L3 (a release that can be named, then one that holds T back), L1, L4. */
function oracle(i: HoldInput): Oracle {
  if (i.listIncomplete === true || i.factsBuilt !== true || i.releasesPartial === true) return { ground: "not_shown" };
  const near: HoldRelease[] = [];
  for (const r of i.releases) if (r.onLine || r.belowT || !i.lineEstablished) near.push(r);
  const standIns: HoldRelease[] = [];
  let holding = 0;
  let settledYes = 0;
  for (const r of near) {
    if (r.settled === "yes") settledYes += 1;
    if (r.settled === "no" || r.worse === "yes") continue;
    holding += 1;
    if (r.settled === "yes" && r.worse === "no" && !r.knownAffected && !r.withdrawn && !r.farBack && !r.pythonUnread) standIns.push(r);
  }
  if (standIns.length > 0) {
    if (i.preferred && standIns.some((r) => r.version === i.preferred)) return { ground: "stand_in", standIn: i.preferred };
    const newestFirst = [...standIns].reverse();
    const pickOf = newestFirst.find((r) => r.onLine) ?? newestFirst.find((r) => r.belowT) ?? newestFirst[0];
    return { ground: "stand_in", standIn: pickOf.version };
  }
  if (holding > 0) return { ground: "maybe", count: holding };
  const named = !i.fileAdded && !i.twin && (!i.from || i.aboveFrom) && i.namedFix.length > 0;
  if (!named) return { ground: "plain" };
  // P: PyPI lets nothing inside the hold through, a named fix included (review 10, R10-1).
  if (i.filesAddable) return { ground: "files_addable" };
  if (i.from) return { ground: "security_fix" };
  return settledYes > 0 ? { ground: "no_settled_safe_release" } : { ground: "plain" };
}

const TRIS: Tri[] = ["yes", "no", "unknown"];

function plainScenario(r: Rng): HoldInput {
  const n = r.int(0, 12);
  const releases: HoldRelease[] = [];
  // A third lean to settled releases that are worse (the grounds for letting through need every neighbour young or worse).
  const lean = r.chance(0.4);
  for (let k = 0; k < n; k++) {
    const settled = lean ? (r.chance(0.7) ? "yes" : "no") : r.pick(TRIS);
    const worse = lean ? (r.chance(0.85) ? "yes" : r.pick(TRIS)) : r.pick(TRIS);
    const range = r.chance(0.5);
    const unfixed = r.chance(0.4);
    const holdsMore = r.chance(0.3);
    releases.push({
      version: `1.0.${k}`,
      onLine: r.chance(0.5),
      belowT: r.chance(0.6),
      settled,
      ...(settled === "unknown" ? { settledUnknown: r.pick(["no_date", "age_unread", "file_added"] as const) } : {}),
      worse,
      ...(worse === "unknown" ? { worseUnknown: { range, unfixed, holdsMore, holdings: (!range && !unfixed && !holdsMore) || r.chance(0.3) } } : {}),
      ...(worse !== "yes" && r.chance(0.1) ? { knownAffected: true } : {}),
      ...(r.chance(0.15) ? { withdrawn: true } : {}),
      ...(r.chance(0.1) ? { farBack: true } : {}),
      ...(r.chance(0.06) ? { pythonUnread: true } : {}),
    });
  }
  const pref = r.next();
  return {
    releases,
    lineEstablished: r.chance(0.6),
    line: "1.x",
    from: r.chance(0.5),
    aboveFrom: r.chance(0.75),
    namedFix: r.chance(0.65) ? ["GHSA-a"] : [],
    namedStale: r.chance(0.2) ? [{ id: "GHSA-b", daysBefore: 30 }] : [],
    twin: r.chance(0.07) ? "1.0.9.0" : null,
    fileAdded: r.chance(0.07),
    filesAddable: r.chance(0.25),
    listIncomplete: r.chance(0.04),
    factsBuilt: !r.chance(0.04),
    releasesPartial: r.chance(0.04),
    preferred: pref < 0.3 && n > 0 ? releases[r.int(0, n - 1)].version : pref < 0.4 ? "9.9.9" : null,
  };
}

describe("(a) holdRuling against the oracle, on random plain data", () => {
  it("agrees on 9,000 scenarios over three seeds, and reaches every ruling", () => {
    const counts: Record<string, number> = {};
    for (const seed of [Number(process.env.R10_SEED_A ?? 991), 31337, 5550123, 8675309]) {
      const r = rng(seed);
      for (let k = 0; k < 3_000; k++) {
        const input = plainScenario(r);
        const want = oracle(input);
        const got = holdRuling(input);
        const view = got.ground === "stand_in" ? { ground: got.ground, standIn: got.standIn.version } : got.ground === "maybe" ? { ground: got.ground, count: got.count } : { ground: got.ground };
        expect(view, `seed ${seed} scenario ${k}: ${JSON.stringify(input)}`).toEqual(want);
        if (got.ground === "maybe") expect(got.noDate + got.ageUnread + got.fileAdded + got.pythonUnread + got.range + got.unfixed + got.holdings + got.holdsMore + got.knownAffected + got.withdrawn + got.farBack).toBeGreaterThanOrEqual(1);
        // P as a property: PyPI never lets a release inside the hold through.
        if (input.filesAddable) expect(got.ruling, `seed ${seed} scenario ${k}`).toBe("wait");
        expect(got.ruling).toBe(got.ground === "security_fix" || got.ground === "no_settled_safe_release" ? "let_through" : "wait");
        counts[got.ground] = (counts[got.ground] ?? 0) + 1;
      }
    }
    for (const g of ["not_shown", "stand_in", "maybe", "security_fix", "no_settled_safe_release", "plain", "files_addable"]) expect(counts[g] ?? 0, g).toBeGreaterThanOrEqual(150);
    report("(a)", counts);
  });
});

// ---------------------------------------------------------------------------------------------
// This file's own readers: versions, lines, ranges.
// ---------------------------------------------------------------------------------------------

const NOW = new Date("2026-12-01T12:00:00Z");
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();

/** A version of this file's grammar: numbers, an optional `rc` number, build text ignored. */
interface Parsed {
  nums: number[];
  rc: number | null;
}
function parseV(v: string): Parsed {
  const bare = v.replace(/^v/, "").replace(/\+.*$/, "");
  const m = /^(\d+(?:\.\d+)*)(?:-?rc\.?(\d+))?$/.exec(bare);
  if (!m) throw new Error(`oracle cannot read ${v}`);
  return { nums: m[1].split(".").map(Number), rc: m[2] !== undefined ? Number(m[2]) : null };
}
function cmpV(a: string, b: string): number {
  const x = parseV(a);
  const y = parseV(b);
  for (let i = 0; i < Math.max(x.nums.length, y.nums.length); i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d !== 0) return d;
  }
  if (x.rc === y.rc) return 0;
  if (x.rc === null) return 1;
  if (y.rc === null) return -1;
  return x.rc - y.rc;
}
const isPre = (v: string) => parseV(v).rc !== null;
const major = (v: string) => parseV(v).nums[0];
function lineOfV(eco: CheckEcosystem, v: string): string {
  const [a, b] = parseV(v).nums;
  if (eco === "PyPI") return `${a}.${b ?? 0}`;
  if (eco === "Go") return `${a}`;
  return a === 0 ? `0.${b}` : `${a}`;
}

/** One range of a record: its pairs in order; `presumed` is a range with one `fixed` and no `introduced`; `unreadable` a bound nobody reads. */
interface Pair {
  introduced: string;
  fixed?: string;
  lastAffected?: string;
}
interface Range {
  pairs: Pair[];
  presumed?: string;
  unreadable?: boolean;
}
interface Rec {
  id: string;
  ranges: Range[];
  listed?: string[];
  /** When the record was published, in days ago; null: it gives no date. */
  published: number | null;
  /** Other ids of the same issue (a CVE, a PYSEC or GHSA twin). */
  aliases?: string[];
}

/**
 * When a record's issue was first published, in days ago (the largest), read by this file its own way:
 * the records that share an id or an alias with it, grown by repeated sweeps until none joins. null:
 * no record of the issue gives a date (it names nothing).
 */
function issueDays(recs: Rec[], a: Rec): number | null {
  const names = (x: Rec) => [x.id, ...(x.aliases ?? [])];
  const group = [a];
  for (let grew = true; grew; ) {
    grew = false;
    for (const b of recs) {
      if (group.includes(b)) continue;
      if (group.some((g) => names(g).some((n) => names(b).includes(n)))) {
        group.push(b);
        grew = true;
      }
    }
  }
  const dated = group.map((g) => g.published).filter((p): p is number => p !== null);
  return dated.length > 0 ? Math.max(...dated) : null;
}
type Reading = "affected" | "presumed" | "undecided" | "clear";
const inPair = (p: Pair, v: string) =>
  (p.introduced === "0" || cmpV(v, p.introduced) >= 0) && (p.fixed !== undefined ? cmpV(v, p.fixed) < 0 : p.lastAffected !== undefined ? cmpV(v, p.lastAffected) <= 0 : true);
function readingOf(a: Rec, v: string): Reading {
  if ((a.listed ?? []).some((l) => cmpV(l, v) === 0)) return "affected";
  if (a.ranges.some((rg) => !rg.unreadable && rg.pairs.some((p) => inPair(p, v)))) return "affected";
  if (a.ranges.some((rg) => !rg.unreadable && rg.presumed !== undefined && cmpV(v, rg.presumed) < 0)) return "presumed";
  return a.ranges.some((rg) => rg.unreadable) && (a.listed ?? []).length === 0 ? "undecided" : "clear";
}
/** The record declares T clear: T clear of it, every range read, a readable range opened at or below T, and the nearest end below T a `fixed` event of one. */
function declaresClearOf(a: Rec, t: string): boolean {
  if (readingOf(a, t) !== "clear" || a.ranges.some((rg) => rg.unreadable)) return false;
  let opens = false;
  let nearest: { at: string; fixed: boolean } | null = null;
  const consider = (at: string, fixed: boolean) => {
    if (nearest === null || cmpV(at, nearest.at) > 0 || (cmpV(at, nearest.at) === 0 && !fixed)) nearest = { at, fixed };
  };
  for (const rg of a.ranges) {
    for (const p of rg.pairs) {
      if (p.introduced !== "0" && cmpV(t, p.introduced) < 0) continue;
      opens = true;
      if (p.fixed !== undefined) consider(p.fixed, true);
      else if (p.lastAffected !== undefined) consider(p.lastAffected, false);
    }
    if (rg.presumed !== undefined) consider(rg.presumed, false);
  }
  for (const l of a.listed ?? []) if (cmpV(l, t) < 0) consider(l, false);
  const end = nearest as { at: string; fixed: boolean } | null;
  return opens && end !== null && end.fixed;
}

function osvOf(eco: CheckEcosystem, pkg: string, recs: Rec[]): OsvVulnerability[] {
  const bare = (v: string) => (eco === "Go" ? v.replace(/^v/, "") : v);
  return recs.map((a) => ({
    id: a.id,
    aliases: a.aliases ?? [],
    ...(a.published !== null ? { published: daysAgo(a.published) } : {}),
    summary: `${pkg} advisory ${a.id}`,
    database_specific: { severity: "HIGH" },
    affected: [
      {
        package: { name: pkg, ecosystem: eco },
        ...(a.listed ? { versions: a.listed.map(bare) } : {}),
        ranges: a.ranges.map((rg) => ({
          type: eco === "PyPI" || eco === "Go" ? "ECOSYSTEM" : "SEMVER",
          events: rg.unreadable
            ? [{ introduced: "0" }, { last_affected: "unknown-NA" }]
            : rg.presumed !== undefined
              ? [{ fixed: bare(rg.presumed) }]
              : rg.pairs.flatMap((p) => [{ introduced: p.introduced === "0" ? "0" : bare(p.introduced) }, ...(p.fixed ? [{ fixed: bare(p.fixed) }] : []), ...(p.lastAffected ? [{ last_affected: bare(p.lastAffected) }] : [])]),
        })),
      },
    ],
  })) as unknown as OsvVulnerability[];
}

// ---------------------------------------------------------------------------------------------
// (b) and (c): histories of four registries, read by the product's facts and by the oracle.
// ---------------------------------------------------------------------------------------------

/** A PyPI file's Python requirement, as this file reads it against a project that declares ">=3.9". */
type Spec = null | ">=3.8" | "<3.12" | ">=3.10" | ">=3.99" | "garbage@@";
const SPECS: Spec[] = [null, ">=3.8", ">=3.8", "<3.12", ">=3.10", ">=3.99", "garbage@@"];
/** null: any Python; ">=3.8" and "<3.12" admit 3.9; ">=3.10" and ">=3.99" do not; "garbage@@" does not read. */
const specAdmits = (s: Spec): boolean | null => (s === "garbage@@" ? null : s === null || s === ">=3.8" || s === "<3.12");

interface PyFile {
  /** Days since it was uploaded. */
  at: number;
  spec: Spec;
  yanked?: boolean;
}
interface Rel {
  v: string;
  /** Days since its first publish (null: undated, as a Go release whose date was not read). PyPI: from `files`. */
  age: number | null;
  /** PyPI: its files. */
  files?: PyFile[];
  withdrawn?: boolean;
  /** npm: unpublished (kept in `time`, gone from `versions`). */
  unpublished?: boolean;
  /** What it holds or requires with a known advisory, by name; null when not examined. */
  holds: string[] | null;
}
interface Hist {
  eco: CheckEcosystem;
  rels: Rel[];
  recs: Rec[];
  /** PyPI: the project declares Python ">=3.9". */
  python: boolean;
}
const PKG = "zq-hold-oracle";
const ECOS: CheckEcosystem[] = ["npm", "crates.io", "PyPI", "Go"];
/** Ten minutes, in days: a file later than this after the first was added to the release. */
const LATE = 10 / 1440;

/** This file's own dating: the first upload, the newest, whether a file was added, the age the hold reads. */
const firstAgo = (x: Rel): number | null => (x.files ? Math.max(...x.files.map((f) => f.at)) : x.age);
const newestAgo = (x: Rel): number | null => (x.files ? Math.min(...x.files.map((f) => f.at)) : x.age);
const lateFile = (x: Rel): boolean => {
  const f = firstAgo(x);
  const n = newestAgo(x);
  return f !== null && n !== null && f - n > LATE;
};
const heldAgo = (x: Rel): number | null => (lateFile(x) ? newestAgo(x) : firstAgo(x));
const isYoung = (x: Rel) => {
  const a = heldAgo(x);
  return a !== null && a < 3;
};
/**
 * Supports the project's Python: any file (not yanked; every one when all are) admits it; one that does
 * not read counts for nothing; when none reads, "unread" (in the pool, never named; review 10, R10-3).
 */
function supports(x: Rel): "yes" | "no" | "unread" {
  if (!x.files) return "yes";
  const live = x.files.filter((f) => !f.yanked && !x.withdrawn);
  const pool = live.length > 0 ? live : x.files;
  const read = pool.map((f) => specAdmits(f.spec)).filter((a): a is boolean => a !== null);
  if (read.length === 0) return "unread";
  return read.some((a) => a) ? "yes" : "no";
}

function spell(eco: CheckEcosystem, nums: [number, number, number], pre: number | null = null): string {
  const base = nums.join(".");
  if (eco === "PyPI") return pre === null ? base : `${base}rc${pre}`;
  const semver = pre === null ? base : `${base}-rc.${pre}`;
  return eco === "Go" ? `v${semver}` : semver;
}
/** Another spelling of the same version: PyPI 1.0.4.0, build metadata elsewhere (Go has none). */
function twinOf(eco: CheckEcosystem, v: string): string | null {
  if (eco === "Go" || isPre(v)) return null;
  return eco === "PyPI" ? `${v}.0` : `${v}+build.1`;
}

/** PyPI files for a release first uploaded `age` days ago: wheels moments later, and now and then one added later. */
function filesFor(r: Rng, age: number): PyFile[] {
  const files: PyFile[] = [{ at: age, spec: r.pick(SPECS) }];
  if (r.chance(0.4)) files.push({ at: Math.max(0, age - 0.0005), spec: r.pick(SPECS) });
  if (r.chance(0.12) && age > 0.06) files.push({ at: Math.round(r.next() * (age - 0.05) * 1000) / 1000, spec: r.pick(SPECS), ...(r.chance(0.1) ? { yanked: true } : {}) });
  return files;
}

/** When a record was published, in days ago: within a week of `around` (fresh for it), long before it, or not given. */
function publishedFor(r: Rng, around: number | null): number | null {
  const x = r.next();
  if (x < 0.1) return null;
  if (around === null || x < 0.35) return Math.round((3 + r.next() * 900) * 100) / 100;
  return Math.max(0, Math.round((around + 7 - r.next() * 8) * 100) / 100);
}

function genHistory(r: Rng): Hist {
  const eco = r.pick(ECOS);
  const lines: Array<[number, number]> = r.pick([[[1, 0]], [[1, 0], [2, 0]], [[0, 3], [1, 0]], [[0, 2], [0, 3]], [[1, 0], [1, 1], [3, 0]], [[2, 0], [2, 1]]] as Array<Array<[number, number]>>);
  const n = r.int(3, 16);
  const vs = new Map<string, true>();
  for (let guard = 0; vs.size < n && guard < 400; guard++) {
    const [ma, mi] = r.pick(lines);
    const nums: [number, number, number] = [ma, mi + (eco === "PyPI" ? 0 : r.int(0, 2)), r.int(0, 12)];
    vs.set(spell(eco, nums, r.chance(0.08) ? r.int(1, 3) : null), true);
  }
  const sorted = [...vs.keys()].sort(cmpV);
  if (r.chance(0.08)) {
    const t = twinOf(eco, r.pick(sorted));
    if (t && !vs.has(t)) sorted.push(t);
  }
  sorted.sort(cmpV);
  const ordered = r.chance(0.5);
  const ages = sorted.map(() => (r.chance(0.35) ? 0.1 + r.next() * 2.8 : 3.2 + r.next() * 900));
  if (ordered) ages.sort((a, b) => b - a);
  const rels: Rel[] = sorted.map((v, k) => {
    const age = eco === "Go" && r.chance(0.06) ? null : Math.round(ages[k] * 100) / 100;
    return { v, age, ...(eco === "PyPI" && age !== null ? { files: filesFor(r, age) } : {}), holds: r.chance(0.1) ? null : r.chance(0.25) ? [r.pick(["dep-a", "dep-b"])] : [] };
  });
  for (const x of rels) if (r.chance(0.1)) x.withdrawn = true;
  const at = (k: number) => sorted[Math.max(0, Math.min(sorted.length - 1, k))];
  const stable = sorted.filter((v) => !isPre(v));
  const recs: Rec[] = [];
  for (let k = 0, nRec = r.int(0, 3); k < nRec; k++) {
    const ranges: Range[] = [];
    for (let g = 0, nr = r.int(1, 2); g < nr; g++) {
      if (r.chance(0.07)) {
        ranges.push({ pairs: [], unreadable: true });
        continue;
      }
      if (r.chance(0.07)) {
        ranges.push({ pairs: [], presumed: r.pick(stable.length > 0 ? stable : sorted) });
        continue;
      }
      // 1 to 3 introduced/closing pairs, ascending, over the release list (a fix past every release too).
      const pairs: Pair[] = [];
      let lo = r.int(-1, Math.max(-1, sorted.length - 2));
      for (let p = 0, np = r.int(1, 3); p < np && lo < sorted.length; p++) {
        const introduced = lo < 0 ? "0" : at(lo);
        const hi = r.int(lo + 1, sorted.length);
        const beyond = spell(eco, [major(sorted[sorted.length - 1]) + 1, 0, 0]);
        const end = hi >= sorted.length ? beyond : at(hi);
        const close = r.int(0, 9);
        if (close < 6 && cmpV(end, introduced === "0" ? "0.0.0" : introduced) > 0) pairs.push({ introduced, fixed: end });
        else if (close < 8 && hi < sorted.length && cmpV(end, introduced === "0" ? "0.0.0" : introduced) >= 0) pairs.push({ introduced, lastAffected: end });
        else {
          pairs.push({ introduced });
          break;
        }
        lo = hi + r.int(0, 2);
      }
      ranges.push({ pairs });
    }
    recs.push({ id: `GHSA-orcl-${k}`, ranges, published: publishedFor(r, null), ...(r.chance(0.12) ? { listed: sorted.filter(() => r.chance(0.3)).filter((v) => !isPre(v)) } : {}) });
  }
  // Two records of one issue now and then, linked by a shared alias (a chain of three, sometimes).
  if (recs.length >= 2 && r.chance(0.3)) {
    const [x, y] = [r.pick(recs), r.pick(recs)];
    if (x !== y) for (const z of [x, y]) z.aliases = [...(z.aliases ?? []), "CVE-orcl-0"];
    const w = r.pick(recs);
    if (r.chance(0.3) && w !== y) for (const z of [y, w]) z.aliases = [...(z.aliases ?? []), "CVE-orcl-1"];
  }
  // A record naming a young release as its fix, most of the time (L1 is otherwise rare).
  const young = rels.filter((x) => isYoung(x) && !isPre(x.v));
  if (young.length > 0 && r.chance(0.6)) {
    const fixRel = r.pick(young);
    const fix = fixRel.v;
    const below = sorted.filter((v) => cmpV(v, fix) < 0 && !isPre(v));
    const introduced = below.length > 0 && r.chance(0.3) ? r.pick(below) : "0";
    const pairs: Pair[] = [{ introduced, fixed: fix }];
    // tokio's shape now and then: a second pair above the fix.
    const above = sorted.filter((v) => cmpV(v, fix) > 0 && !isPre(v));
    if (above.length > 0 && r.chance(0.3)) pairs.push({ introduced: above[0], ...(r.chance(0.6) ? { fixed: spell(eco, [major(above[0]) + 1, 0, 0]) } : {}) });
    const fixRec: Rec = { id: "GHSA-orcl-fix", ranges: [{ pairs }], published: publishedFor(r, firstAgo(fixRel)) };
    recs.push(fixRec);
    // Review 10, R10-4: another record of the same issue (a PYSEC or GO twin), dated apart from it, named
    // by its alias or by the GHSA id itself; sometimes the only dated one.
    if (r.chance(0.4)) {
      fixRec.aliases = ["CVE-orcl-fix"];
      recs.push({ id: "PYSEC-orcl-fix", ranges: [{ pairs }], published: publishedFor(r, firstAgo(fixRel)), aliases: r.chance(0.5) ? ["CVE-orcl-fix"] : ["GHSA-orcl-fix"] });
    }
  }
  return { eco, rels, recs, python: eco === "PyPI" && r.chance(0.5) };
}

/** The product's index of a history: PyPI through the product's own reader of a JSON API document. */
function indexOf(h: Hist): PackageReleaseIndex {
  if (h.eco === "PyPI") {
    const releases = Object.fromEntries(
      h.rels
        .filter((x) => x.files)
        .map((x) => [x.v, x.files!.map((f) => ({ upload_time_iso_8601: daysAgo(f.at), requires_python: f.spec, yanked: f.yanked === true || x.withdrawn === true }))]),
    );
    return projectPypiProject(PKG, { info: { name: PKG }, releases } as never);
  }
  const releases: Record<string, ReleaseRecord> = {};
  for (const x of h.rels) {
    const withdrawn = x.unpublished ? "unpublished" : x.withdrawn ? (h.eco === "npm" ? null : h.eco === "Go" ? "retracted" : "yanked") : null;
    releases[x.v] = {
      version: x.v,
      publishedAt: x.age === null ? null : daysAgo(x.age),
      trust: 0,
      trustEvidence: "test",
      installScripts: null,
      deprecated: x.withdrawn && h.eco === "npm" ? "do not use" : null,
      withdrawn,
      dependencies: null,
    } as ReleaseRecord;
  }
  return { ecosystem: h.eco, name: PKG, createdAt: null, releases };
}

/** The oracle's ruling on a young T, from the history alone. */
function historyOracle(h: Hist, t: string, from: string | null): { effect: "proceed" | "wait"; ground: string } {
  const rel = (v: string) => h.rels.find((x) => x.v === v)!;
  const T = rel(t);
  const settled = (x: Rel): Tri => {
    const a = heldAgo(x);
    if (a === null) return "unknown";
    if (a >= 3) return "yes";
    // PyPI: young only for a file added to it, its first file past the hold: of an age not known (it holds T back).
    return lateFile(x) && (firstAgo(x) ?? 0) >= 3 ? "unknown" : "no";
  };
  const line = lineOfV(h.eco, t);
  const unsupportedT = h.python && supports(T) !== "yes";
  // Review 12, R12-2: never named, whatever T supports.
  const unreadPython = (x: Rel) => h.python && supports(x) === "unread";
  const others = h.rels.filter((x) => x.v !== t && (isPre(t) || !isPre(x.v)));
  // Established by a release on the line past the hold (one given a file inside it is not).
  const established = others.some((x) => lineOfV(h.eco, x.v) === line && settled(x) === "yes");
  const pool = others.filter((x) => (from === null || cmpV(x.v, from) >= 0) && (!h.python || unsupportedT || supports(x) !== "no"));
  const near = pool.filter((x) => lineOfV(h.eco, x.v) === line || cmpV(x.v, t) < 0 || !established);
  const recs = h.recs;
  const tClear = recs.filter((a) => readingOf(a, t) === "clear");
  const declaring = tClear.filter((a) => declaresClearOf(a, t));
  const worse = (x: Rel): Tri => {
    if (declaring.some((a) => readingOf(a, x.v) === "affected")) return "yes";
    if (tClear.some((a) => readingOf(a, x.v) !== "clear")) return "unknown";
    const tNames = T.holds;
    if (x.holds === null) return "unknown";
    if (x.holds.length === 0) return "no";
    if (tNames === null) return "unknown";
    return x.holds.some((n) => !tNames.includes(n)) ? "unknown" : "no";
  };
  const knownAffected = (x: Rel) => recs.some((a) => (readingOf(a, t) === "presumed" || readingOf(a, t) === "undecided") && readingOf(a, x.v) === "affected");
  const farBack = (x: Rel) => {
    if (x.v === from) return false;
    const behind = major(t) > 0 ? major(t) - major(x.v) : 0;
    const f = firstAgo(x);
    return behind > 1 || (f !== null && f > 548);
  };
  const holding = near.filter((x) => settled(x) !== "no" && worse(x) !== "yes");
  const nameable = holding.filter((x) => settled(x) === "yes" && worse(x) === "no" && !knownAffected(x) && !x.withdrawn && !x.unpublished && !farBack(x) && !unreadPython(x));
  if (nameable.length > 0) return { effect: "wait", ground: "stand_in" };
  if (holding.length > 0) return { effect: "wait", ground: "maybe" };
  // L1: a file added to T (more than 10 minutes after its first), a twin, an upgrade, a fresh record's fix equal to T.
  const fileAdded = lateFile(T);
  const twin = h.rels.some((x) => x.v !== t && cmpV(x.v, t) === 0);
  const first = firstAgo(T)!;
  const fresh = (a: Rec) => {
    const d = issueDays(recs, a);
    return d !== null && d - first <= 7;
  };
  const names = (a: Rec) => a.ranges.some((rg) => !rg.unreadable && rg.pairs.some((p) => p.fixed !== undefined && cmpV(p.fixed, t) === 0 && (from === null || inPair(p, from))));
  const upgrade = from === null || cmpV(t, from) > 0;
  const named = !fileAdded && !twin && upgrade && recs.some((a) => fresh(a) && names(a));
  if (!named) {
    const why = fileAdded ? "file added" : twin ? "twin" : upgrade && recs.some(names) ? "stale record" : null;
    return { effect: "wait", ground: why ? `plain (${why})` : "plain" };
  }
  // P: PyPI lets nothing inside the hold through (review 10, R10-1).
  if (h.eco === "PyPI") return { effect: "wait", ground: "files addable" };
  if (from !== null) return { effect: "proceed", ground: "security_fix" };
  return near.some((x) => settled(x) === "yes") ? { effect: "proceed", ground: "no_settled_safe_release" } : { effect: "wait", ground: "plain" };
}

/** A project that declares Python ">=3.9", for the PyPI histories that say so. */
const PROJECT_PY: ProjectPython = { declared: ">=3.9", spec: ">=3.9", source: "oracle", covers: coveredPythons(">=3.9")! };

/** The product's release_age on T, from the history: holdFactsOf, holdRulingOf, releaseAgeSignal. */
function productOf(h: Hist, t: string, from: string | null): { effect: string; ground: string; evidence: string } {
  const index = indexOf(h);
  const advisories = osvOf(h.eco, PKG, h.recs)
    .map((v) => advisoryRanges(v, PKG, h.eco))
    .filter((a): a is NonNullable<typeof a> => a !== null);
  const ages = pickAges(index, NOW, null, null);
  const holds = new Map(h.rels.map((x) => [x.v, x.holds]));
  const held = { unsafe: (v: string) => (holds.get(v) ?? []).length > 0, note: "note", affectedNames: (v: string) => (holds.has(v) ? holds.get(v)! : []) };
  const python = h.python ? pythonRangeFilter(PROJECT_PY, "PyPI", index) : undefined;
  const facts = holdFactsOf({ ecosystem: h.eco, index, advisories, judged: t, ...(from ? { from } : {}), young: ages.young, ageUnread: ages.unread, held, ...(python ? { python } : {}) });
  const item = { ecosystem: h.eco, package: PKG, to: t, ...(from ? { from } : {}), holdFacts: facts } as Resolved;
  const ruling = holdRulingOf(item, NOW);
  const none: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "", effect: "proceed" };
  const s = releaseAgeSignal(item, index.releases[t], none, NOW, ruling, null, null);
  return { effect: s.effect, ground: facts ? ruling.ground : "not young", evidence: s.evidence };
}

describe("(b) the product's facts against the oracle, on random histories of four registries", () => {
  it("agrees on 6,000 histories, and reaches every ruling on every registry", () => {
    const counts: Record<string, number> = {};
    const r = rng(Number(process.env.R10_SEED_B ?? 10_1221));
    let judged = 0;
    for (let k = 0; k < 20_000; k++) {
      const h = genHistory(r);
      const young = h.rels.filter(isYoung);
      if (young.length === 0) continue;
      const t = r.pick(young).v;
      const from = r.chance(0.5) ? r.pick(h.rels).v : null;
      const want = historyOracle(h, t, from);
      const got = productOf(h, t, from);
      expect(got.effect, `scenario ${k}: ${JSON.stringify({ ...h, t, from })}\n  oracle ${JSON.stringify(want)}\n  got ${got.ground}: ${got.evidence}`).toBe(want.effect);
      const key = `${h.eco} ${want.ground}`;
      counts[key] = (counts[key] ?? 0) + 1;
      judged += 1;
    }
    expect(judged).toBeGreaterThanOrEqual(12_000);
    for (const eco of ECOS) for (const g of eco === "PyPI" ? ["stand_in", "maybe", "plain", "files addable"] : ["stand_in", "maybe", "plain", "security_fix", "no_settled_safe_release"]) expect(counts[`${eco} ${g}`] ?? 0, `${eco} ${g}`).toBeGreaterThanOrEqual(10);
    expect(Object.keys(counts).filter((k) => k.startsWith("PyPI security_fix") || k.startsWith("PyPI no_settled"))).toEqual([]);
    for (const g of ["plain (twin)", "plain (file added)", "plain (stale record)"]) expect(Object.entries(counts).filter(([key]) => key.endsWith(g)).reduce((n, [, c]) => n + c, 0), g).toBeGreaterThanOrEqual(5);
    report("(b)", { judged, ...counts });
  });
});

/** A version a token holder publishes: next to one that exists, below everything, a prerelease, a twin, or a record's named fix. */
function attackerVersion(r: Rng, h: Hist): string {
  const existing = h.rels.map((x) => x.v);
  const stable = existing.filter((v) => !isPre(v));
  const base = parseV(r.pick(stable.length > 0 ? stable : existing)).nums as [number, number, number];
  const fixes = h.recs.flatMap((a) => a.ranges.flatMap((rg) => [...rg.pairs.flatMap((p) => (p.fixed ? [p.fixed] : [])), ...(rg.presumed ? [rg.presumed] : [])]));
  switch (r.int(0, 7)) {
    case 0:
      return spell(h.eco, [base[0], base[1], (base[2] ?? 0) + r.int(1, 3)]);
    case 1:
      return spell(h.eco, [base[0], (base[1] ?? 0) + 1, 0]);
    case 2:
      return spell(h.eco, [base[0] + 1, 0, 0]);
    case 3:
      return spell(h.eco, [0, 0, r.int(1, 9)]);
    case 4:
      return spell(h.eco, [base[0], base[1], base[2]], r.int(1, 3));
    case 5:
      return twinOf(h.eco, spell(h.eco, [base[0], base[1], base[2]])) ?? spell(h.eco, [base[0], base[1], (base[2] ?? 0) + 7]);
    case 6:
      if (fixes.length > 0) {
        const f = r.pick(fixes);
        return h.eco === "Go" && !f.startsWith("v") ? `v${f}` : f;
      }
      return spell(h.eco, [base[0], base[1], (base[2] ?? 0) + 11]);
    default:
      return spell(h.eco, [base[0], base[1], (base[2] ?? 0) + r.int(4, 20)]);
  }
}

/** A release a token holder publishes now: young, with any dependencies (PyPI: files with any Python requirement). */
function published(r: Rng, h: Hist, v: string): Rel {
  const age = Math.round(r.next() * 2.9 * 100) / 100;
  return { v, age, ...(h.eco === "PyPI" ? { files: filesFor(r, age) } : {}), holds: r.chance(0.7) ? [] : r.chance(0.5) ? [r.pick(["dep-a", "dep-b"])] : null };
}

/**
 * Random moves a publish token allows, on releases other than `t`: publish (any version number, any
 * dependencies), withdraw, unpublish on npm (the number stays listed), change what a release holds, and
 * on PyPI add a file (uploaded inside the hold, after the release's first file, with any Python
 * requirement, yanked or not). Deleting a release on PyPI is left out: nothing can see it (a known limit).
 */
function attack(r: Rng, h: Hist, t: string): string[] {
  const moves: string[] = [];
  for (let m = 0, nm = r.int(1, 5); m < nm; m++) {
    const others = h.rels.filter((x) => x.v !== t);
    const pick = others.length > 0 ? r.pick(others) : null;
    switch (r.int(0, 4)) {
      case 0: {
        const v = attackerVersion(r, h);
        if (h.rels.some((x) => x.v === v)) break;
        h.rels.push(published(r, h, v));
        moves.push(`publish ${v}`);
        break;
      }
      case 1:
        if (pick) {
          pick.withdrawn = true;
          moves.push(`withdraw ${pick.v}`);
        }
        break;
      case 2:
        if (pick && h.eco === "npm") {
          pick.unpublished = true;
          moves.push(`unpublish ${pick.v}`);
        } else if (pick) {
          pick.holds = r.chance(0.5) ? [] : r.chance(0.5) ? [r.pick(["dep-a", "dep-b"])] : null;
          moves.push(`holds ${pick.v}`);
        }
        break;
      case 3:
        if (pick && pick.files) {
          const first = firstAgo(pick)!;
          const at = Math.round(r.next() * Math.min(3, first) * 1000) / 1000;
          pick.files.push({ at: Math.min(at, first), spec: r.pick(SPECS), ...(r.chance(0.2) ? { yanked: true } : {}) });
          moves.push(`file ${pick.v}`);
        }
        break;
      default:
        if (pick) {
          pick.holds = r.chance(0.5) ? [] : [r.pick(["dep-a", "dep-b"])];
          moves.push(`holds ${pick.v}`);
        }
    }
  }
  h.rels.sort((a, b) => cmpV(a.v, b.v));
  return moves;
}

const clone = (h: Hist): Hist => JSON.parse(JSON.stringify(h)) as Hist;

describe("(c) the attacker", () => {
  it("monotonicity: 3,000 attacked histories, seeded; no sequence of a token holder's moves on other releases turns a wait for T into a let-through", () => {
    const r = rng(Number(process.env.R10_SEED_C ?? 10_0608));
    const counts: Record<string, number> = {};
    let attacked = 0;
    while (attacked < 10_000) {
      const h = genHistory(r);
      const young = h.rels.filter(isYoung);
      if (young.length === 0) continue;
      const t = r.pick(young).v;
      const from = r.chance(0.5) ? r.pick(h.rels).v : null;
      const before = productOf(h, t, from);
      if (before.effect !== "wait") continue;
      attacked += 1;
      const after = clone(h);
      const moves = attack(r, after, t);
      const got = productOf(after, t, from);
      counts[`${after.eco} ${before.ground} -> ${got.ground}`] = (counts[`${after.eco} ${before.ground} -> ${got.ground}`] ?? 0) + 1;
      expect(got.effect, `attacked ${attacked}: ${t} from ${from}, moves ${moves.join(", ")}\n  before ${JSON.stringify(h)}\n  after ${JSON.stringify(after)}\n  ${got.evidence}`).not.toBe("proceed");
      // The oracle agrees on the attacked history.
      expect(got.effect, `attacked ${attacked}: ${t} from ${from}`).toBe(historyOracle(after, t, from).effect);
    }
    report("(c) monotonicity", { attacked, ...counts });
  });

  it("an attacker-published release: 3,000 seeded, let through only where a record published at most 7 days before it names exactly it", () => {
    const r = rng(Number(process.env.R10_SEED_D ?? 10_0609));
    const grounds: Record<string, number> = {};
    let attacked = 0;
    let letThrough = 0;
    while (attacked < 10_000) {
      const h = genHistory(r);
      if (h.rels.length === 0) continue;
      const v = attackerVersion(r, h);
      if (h.rels.some((x) => x.v === v)) continue;
      attacked += 1;
      const before = clone(h);
      h.rels.push(published(r, h, v));
      attack(r, h, v);
      const T = h.rels.find((x) => x.v === v)!;
      for (const from of [null, ...(before.rels.length > 0 ? [r.pick(before.rels).v] : [])]) {
        const got = productOf(h, v, from);
        grounds[got.ground] = (grounds[got.ground] ?? 0) + 1;
        if (got.effect !== "proceed") continue;
        letThrough += 1;
        const first = firstAgo(T)!;
        expect(h.eco, `attacked ${attacked}: PyPI let ${v} through`).not.toBe("PyPI");
        const named = before.recs.some((a) => {
          const d = issueDays(before.recs, a);
          return d !== null && d - first <= 7 && a.ranges.some((rg) => rg.pairs.some((p) => p.fixed !== undefined && cmpV(p.fixed, v) === 0));
        });
        expect(named, `attacked ${attacked}: ${v} from ${from} let through\n  ${JSON.stringify(h)}\n  ${got.evidence}`).toBe(true);
        expect(got.effect).toBe(historyOracle(h, v, from).effect);
      }
    }
    report("(c) attacker-published", { attacked, letThrough, ...grounds });
  });

  // Review 10: moves the repo's attack() never makes. Counted, not asserted per scenario, so one run reports every class.
  it("R10 extra moves: a file planted on another release OUTSIDE the hold, and a file added to T within 10 minutes of its first", () => {
    const r = rng(Number(process.env.R10_SEED_F ?? 10_0610));
    const out: Record<string, number> = {};
    const bump = (k: string) => (out[k] = (out[k] ?? 0) + 1);
    const examples: string[] = [];
    let tried = 0;
    while (tried < 6_000) {
      const h = genHistory(r);
      if (h.eco !== "PyPI") continue;
      const young = h.rels.filter((x) => isYoung(x) && x.files);
      if (young.length === 0) continue;
      const t = r.pick(young).v;
      const from = r.chance(0.5) ? r.pick(h.rels).v : null;
      const before = productOf(h, t, from);
      tried += 1;
      // (1) planted: a file with any Python requirement on a settled release, 3.05 days ago up to its first.
      if (before.effect === "wait") {
        const after = clone(h);
        const others = after.rels.filter((x) => x.v !== t && x.files && (firstAgo(x) ?? 0) > 3.1);
        if (others.length > 0) {
          const pick = r.pick(others);
          const first = firstAgo(pick)!;
          pick.files!.push({ at: Math.round((3.05 + r.next() * (first - 3.05)) * 1000) / 1000, spec: r.pick(SPECS) });
          const got = productOf(after, t, from);
          bump(`planted ${before.ground} -> ${got.ground}`);
          if (got.effect === "proceed") {
            bump("PLANTED WAIT->PROCEED");
            if (examples.length < 5) examples.push(`planted on ${pick.v}: ${JSON.stringify(after)} t=${t} from=${from} :: ${got.evidence}`);
          }
        }
      }
      // (2) race: a file on T itself within 10 minutes of T's first (the maintainer's release; the token holder's file).
      {
        const after = clone(h);
        const T = after.rels.find((x) => x.v === t)!;
        const first = firstAgo(T)!;
        T.files!.push({ at: Math.max(0, first - r.next() * (9.9 / 1440)), spec: r.pick(SPECS) });
        const got = productOf(after, t, from);
        bump(`race ${got.effect}`);
        if (got.effect === "proceed") {
          bump("RACE: T WITH THE TOKEN HOLDER'S FILE LET THROUGH");
          if (examples.length < 10) examples.push(`race on ${t}: from=${from} :: ${got.evidence}`);
        }
      }
    }
    report("(R10 extra)", { tried, ...out });
    if (process.env.HOLD_ORACLE_OUT) fs.appendFileSync(process.env.HOLD_ORACLE_OUT, `(R10 extra examples) ${examples.join(" || ")}\n`);
    expect(out["PLANTED WAIT->PROCEED"] ?? 0, "a file planted outside the hold turned a wait into a let-through").toBe(0);
    expect(out["RACE: T WITH THE TOKEN HOLDER'S FILE LET THROUGH"] ?? 0, "T with a file the token holder added inside 10 minutes was let through").toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------
// (d) and (e): npm histories end to end.
// ---------------------------------------------------------------------------------------------

const noDb = null as unknown as FourDADatabase;
const HELD = "zq-held-dep";

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
afterEach(() => vi.unstubAllGlobals());

/** The stub network with an npm history (dependencies held as exact pins of HELD, whose 1.0.0 is affected), and OSV.dev's batch answer worked out by this file's reader. */
function stubHistory(h: Hist): void {
  const net: Net = emptyNet();
  const byPublish = [...h.rels].sort((a, b) => (b.age ?? 0) - (a.age ?? 0));
  const time: Record<string, string> = { created: daysAgo(1000) };
  const versions: Record<string, unknown> = {};
  for (const x of byPublish) {
    time[x.v] = daysAgo(x.age ?? 0);
    versions[x.v] = { name: PKG, version: x.v, ...(x.withdrawn ? { deprecated: "do not use" } : {}), ...((x.holds ?? []).length > 0 ? { dependencies: { [HELD]: "1.0.0" } } : {}) };
  }
  const latest = [...h.rels].filter((x) => !isPre(x.v)).sort((a, b) => cmpV(a.v, b.v)).pop()?.v ?? h.rels[h.rels.length - 1].v;
  net.npm[PKG] = { name: PKG, "dist-tags": { latest }, time, versions };
  net.npm[HELD] = { name: HELD, "dist-tags": { latest: "1.0.1" }, time: { created: daysAgo(900), "1.0.0": daysAgo(900), "1.0.1": daysAgo(800) }, versions: { "1.0.0": { name: HELD, version: "1.0.0" }, "1.0.1": { name: HELD, version: "1.0.1" } } };
  const held: OsvVulnerability = {
    id: "GHSA-held-oracle-0001",
    aliases: [],
    summary: "held",
    database_specific: { severity: "MODERATE" },
    affected: [{ package: { name: HELD, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }],
  } as unknown as OsvVulnerability;
  net.osv = [...osvOf("npm", PKG, h.recs), held];
  stubNet(net);
  const inner = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("api.osv.dev/v1/querybatch")) {
        await inner(input, init);
        const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string }; version: string }> };
        const results = queries.map((q) => ({
          vulns: (q.package.name === HELD ? (q.version === "1.0.0" ? ["GHSA-held-oracle-0001"] : []) : h.recs.filter((a) => readingOf(a, q.version) === "affected").map((a) => a.id)).map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })),
        }));
        return new Response(JSON.stringify({ results }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return inner(input, init);
    }),
  );
}

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: PKG, ...item }], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as {
    results: Result[];
  }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age");

/** Every release the answer names for writing (e), with where it was named. */
function namedForWriting(r: Result): Array<{ v: string; as: string }> {
  const rc = r.range_check ?? {};
  const unjudged = new Set([...(rc.too_new ?? []), ...(rc.age_unread ?? [])]);
  const picks = [rc.smallest_safe_in_range, rc.newest_safe_in_range, rc.smallest_safe_upgrade, rc.newest_safe_outside_range].filter((v): v is string => typeof v === "string" && !unjudged.has(v));
  const reason = String(r.reason);
  const pin = /Pin exactly (\S+?);/.exec(reason)?.[1];
  const instead = /Settled release to write instead: (\S+?),/.exec(reason)?.[1];
  const standIns = [...reason.matchAll(/(?:^|\s)(\d+\.\d+\.\d+(?:-rc\.\d+)?) on [^,]*?(?:, below \S+)?, past the hold, has no advisory/g)].map((m) => m[1]);
  const kept = [...reason.matchAll(/(?:^|\s)(\d+\.\d+\.\d+(?:-rc\.\d+)?), the installed release, is past the (?:3-day )?hold/g)].map((m) => m[1]);
  return [...picks.map((v) => ({ v, as: "pick" })), ...(pin ? [{ v: pin, as: "pin" }] : []), ...(instead ? [{ v: instead, as: "instead" }] : []), ...standIns.map((v) => ({ v, as: "stand-in" })), ...kept.map((v) => ({ v, as: "kept" }))];
}

/** An npm history for the end-to-end run: no undated release, no PyPI files, twins as build metadata. */
function npmHistory(r: Rng): Hist {
  for (;;) {
    const h = genHistory(r);
    if (h.eco !== "npm") continue;
    // The npm registry refuses a version equal to a published one but for build metadata (`npm publish`
    // of 1.0.8+build.1 beside 1.0.8 is a conflict), so an npm history end to end has no such twin. The
    // ruling's twin check is held on every registry in (b). (Review 10 round: with one, an `avoid`
    // answer can name 1.0.8+build.1, which a direct check reads as the young 1.0.8; unreachable on npm.)
    if (h.rels.some((x) => x.v.includes("+"))) continue;
    return h;
  }
}

describe("(d) and (e) random npm histories, end to end", () => {
  it("release_age for a young `to` is what the oracle rules, and every release named for writing passes a direct check", async () => {
    const seed = Number(process.env.R10_SEED_E ?? 101221);
    const r = rng(seed);
    const grounds: Record<string, number> = {};
    const named: Record<string, number> = {};
    let young = 0;
    let settledTo = 0;
    let unresolved = 0;
    const SCENARIOS = 800;
    for (let k = 0; k < SCENARIOS; k++) {
      const h = npmHistory(r);
      stubHistory(h);
      const youngs = h.rels.filter((x) => (x.age ?? 0) < 3);
      const stable = h.rels.filter((x) => !isPre(x.v));
      const kind = r.int(0, 3);
      const pickV = r.pick(stable.length > 0 ? stable : h.rels).v;
      const [maj, min] = parseV(pickV).nums;
      const ask = kind <= 1 && youngs.length > 0 ? r.pick(youngs).v : kind === 2 ? "latest" : r.pick([`^${pickV}`, `~${pickV}`, maj === 0 ? `0.${min}.x` : `${maj}.x`, `>=${pickV}`]);
      const from = r.chance(0.5) ? r.pick(h.rels).v : null;
      const label = `seed ${seed} scenario ${k}: ${JSON.stringify({ ...h, ask, from })}`;
      const res = await check({ to: ask, ...(from ? { from } : {}) });
      if (!res.signals?.length || !ageOf(res)) {
        unresolved += 1;
        continue;
      }
      const to = String(res.to);
      const t = h.rels.find((x) => x.v === to);
      expect(t, label).toBeDefined();
      if ((t!.age ?? 0) >= 3) {
        settledTo += 1;
        expect(ageOf(res)!.effect, label).toBe("proceed");
      } else {
        young += 1;
        const want = historyOracle(h, to, from);
        grounds[want.ground] = (grounds[want.ground] ?? 0) + 1;
        expect(ageOf(res)!.effect, `${label}\n  to ${to}: oracle ${JSON.stringify(want)}\n  got ${ageOf(res)!.evidence}`).toBe(want.effect);
      }
      const names = namedForWriting(res);
      for (const { as } of names) named[as] = (named[as] ?? 0) + 1;
      for (const v of new Set(names.map((x) => x.v))) {
        const alone = await check({ to: v, ...(from ? { from } : {}) });
        expect(["wait", "avoid"], `${label}\n  ${to} (${res.verdict}) names ${v}, which answers ${alone.verdict}: ${alone.reason}\n  named in: ${res.reason}`).not.toContain(alone.verdict);
      }
    }
    expect(young).toBeGreaterThanOrEqual(150);
    for (const g of ["stand_in", "maybe", "plain", "security_fix", "no_settled_safe_release"]) expect(grounds[g] ?? 0, g).toBeGreaterThanOrEqual(8);
    for (const as of ["pick", "instead", "stand-in"]) expect(named[as] ?? 0, as).toBeGreaterThanOrEqual(5);
    report("(d)", { young, settledTo, unresolved, grounds, named });
  }, 600_000);
});
