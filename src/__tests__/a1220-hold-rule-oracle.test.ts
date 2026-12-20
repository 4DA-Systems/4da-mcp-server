// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's ruling against an oracle written from the rule's own words, not from the
 * implementation (dependency-check-hold.ts holds the rule; nothing here imports its helpers).
 *
 * (a) Random plain-data scenarios through holdRuling, against a brute-force reading of the rule.
 * (b) Random npm histories end to end through executeDependencyCheck on the stubbed network:
 *     release_age's effect for a young `to` against the oracle computed from the fixture alone
 *     (its versions, ages and advisory ranges, read here by a reader of this file's own).
 * (c) Over the same histories, the product's invariant: every release an answer names for writing
 *     (the range check's picks outside `too_new` and `age_unread`, "Pin exactly", "Settled release
 *     to write instead", the stand-in a wait names) does not answer wait or avoid when checked
 *     directly with the same `from`.
 *
 * Deterministic seeds; a failure prints the seed and the scenario.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdRuling, type HoldInput, type HoldRelease, type Tri } from "../tools/dependency-check-hold.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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

// ---------------------------------------------------------------------------------------------
// (a) Plain data.
// ---------------------------------------------------------------------------------------------

type Oracle =
  | { ground: "not_shown" }
  | { ground: "stand_in"; standIn: string }
  | { ground: "maybe"; count: number }
  | { ground: "security_fix" | "no_settled_safe_release" | "plain" };

/** The rule's six steps, read literally: enumerate, classify, then rule in order. */
function oracle(i: HoldInput): Oracle {
  if (i.listIncomplete === true) return { ground: "not_shown" };
  if (i.factsBuilt !== true) return { ground: "not_shown" };
  const neighbourhood: HoldRelease[] = [];
  for (const r of i.releases) {
    let near = false;
    if (r.onLine) near = true;
    if (r.belowT) near = true;
    if (!i.lineEstablished) near = true;
    if (near) neighbourhood.push(r);
  }
  const standIns: HoldRelease[] = [];
  let maybes = 0;
  let settledYes = 0;
  for (const r of neighbourhood) {
    const key = `${r.settled}/${r.worse}`;
    if (key === "yes/no") standIns.push(r);
    else if (key === "yes/unknown" || key === "unknown/no" || key === "unknown/unknown") maybes += 1;
    if (r.settled === "yes") settledYes += 1;
  }
  if (standIns.length > 0) {
    if (i.preferred && standIns.some((r) => r.version === i.preferred)) return { ground: "stand_in", standIn: i.preferred };
    // Newest first: the releases are given ascending.
    const newestFirst = [...standIns].reverse();
    const onLine = newestFirst.find((r) => r.onLine);
    if (onLine) return { ground: "stand_in", standIn: onLine.version };
    const below = newestFirst.find((r) => r.belowT);
    if (below) return { ground: "stand_in", standIn: below.version };
    return { ground: "stand_in", standIn: newestFirst[0].version };
  }
  if (maybes > 0) return { ground: "maybe", count: maybes };
  if (i.from) return i.aboveFrom && i.fixes ? { ground: "security_fix" } : { ground: "plain" };
  return settledYes > 0 ? { ground: "no_settled_safe_release" } : { ground: "plain" };
}

const TRIS: Tri[] = ["yes", "no", "unknown"];

function plainScenario(r: ReturnType<typeof rng>): HoldInput {
  const n = r.int(0, 8);
  const releases: HoldRelease[] = [];
  // A third of the scenarios lean to releases that are settled and worse (the two grounds for letting
  // through need every release in the neighbourhood young or worse, which a uniform draw rarely gives).
  const lean = r.chance(0.35);
  for (let k = 0; k < n; k++) {
    const settled = lean ? (r.chance(0.7) ? "yes" : "no") : r.pick(TRIS);
    const worse = lean ? (r.chance(0.85) ? "yes" : r.pick(TRIS)) : r.pick(TRIS);
    // An unknown always has a reason (the facts builder sets at least one).
    const range = r.chance(0.5);
    const unfixed = r.chance(0.4);
    releases.push({
      version: `1.0.${k}`,
      onLine: r.chance(0.5),
      belowT: r.chance(0.6),
      settled,
      ...(settled === "unknown" ? { settledUnknown: r.pick(["no_date", "age_unread"] as const) } : {}),
      worse,
      ...(worse === "unknown" ? { worseUnknown: { range, unfixed, holdings: (!range && !unfixed) || r.chance(0.4) } } : {}),
    });
  }
  const pref = r.next();
  return {
    releases,
    lineEstablished: r.chance(0.6),
    line: "1.x",
    from: r.chance(0.5),
    aboveFrom: r.chance(0.7),
    fixes: r.chance(0.6),
    listIncomplete: r.chance(0.05),
    factsBuilt: !r.chance(0.05),
    preferred: pref < 0.3 && n > 0 ? releases[r.int(0, n - 1)].version : pref < 0.4 ? "9.9.9" : null,
  };
}

describe("(a) holdRuling against the oracle, on random plain data", () => {
  it("agrees on 6,000 scenarios over three seeds, and reaches every ruling", () => {
    const counts: Record<string, number> = {};
    let scenarios = 0;
    for (const seed of [20261220, 7, 424242]) {
      const r = rng(seed);
      for (let k = 0; k < 2_000; k++) {
        const input = plainScenario(r);
        const want = oracle(input);
        const got = holdRuling(input);
        const gotView =
          got.ground === "stand_in" ? { ground: got.ground, standIn: got.standIn.version } : got.ground === "maybe" ? { ground: got.ground, count: got.count } : { ground: got.ground };
        expect(gotView, `seed ${seed} scenario ${k}: ${JSON.stringify(input)}`).toEqual(want);
        // A maybe's reasons cover each release it counts at least once.
        if (got.ground === "maybe") expect(got.noDate + got.ageUnread + got.range + got.unfixed + got.holdings).toBeGreaterThanOrEqual(1);
        expect(got.ruling).toBe(got.ground === "security_fix" || got.ground === "no_settled_safe_release" ? "let_through" : "wait");
        counts[got.ground] = (counts[got.ground] ?? 0) + 1;
        scenarios += 1;
      }
    }
    console.log(`(a) ${scenarios} scenarios: ${JSON.stringify(counts)}`);
    for (const g of ["not_shown", "stand_in", "maybe", "security_fix", "no_settled_safe_release", "plain"]) expect(counts[g] ?? 0, g).toBeGreaterThanOrEqual(150);
  });
});

// ---------------------------------------------------------------------------------------------
// (b) and (c): npm histories end to end.
// ---------------------------------------------------------------------------------------------

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const PKG = "zq-hold-oracle";

type V = [number, number, number];
const parse = (v: string): V => v.split(".").map(Number) as V;
const cmp = (a: string, b: string) => {
  const x = parse(a);
  const y = parse(b);
  return x[0] - y[0] || x[1] - y[1] || x[2] - y[2];
};
/** npm's line: the major, or 0.minor below 1.0. */
const lineKey = (v: string) => {
  const [major, minor] = parse(v);
  return major === 0 ? `0.${minor}` : `${major}`;
};

/** One advisory range: introduced (or none: a closing event alone), and a closing event (or none: open). */
interface Span {
  introduced: string | null;
  fixed?: string;
  lastAffected?: string;
}
interface Adv {
  id: string;
  severity: "LOW" | "MODERATE" | "HIGH" | "CRITICAL";
  spans: Span[];
  /** A range with a bound nobody can read (as `last_affected: "2.9.0-NA"` on apache-airflow). */
  unreadable: boolean;
  /** The record's enumerated affected versions (`affected[].versions`), with or without ranges. */
  listed?: string[];
}
interface History {
  releases: Array<{ v: string; age: number }>;
  advisories: Adv[];
  from: string | null;
  to: string;
}

/** What a readable span says of `v`: inside it, presumed (no `introduced`), or outside. */
function spanCovers(s: Span, v: string): boolean {
  if (s.introduced !== null && s.introduced !== "0" && cmp(v, s.introduced) < 0) return false;
  if (s.fixed !== undefined) return cmp(v, s.fixed) < 0;
  if (s.lastAffected !== undefined) return cmp(v, s.lastAffected) <= 0;
  return true;
}
type Reading = "affected" | "presumed" | "undecided" | "clear";
function reading(a: Adv, v: string): Reading {
  if ((a.listed ?? []).includes(v)) return "affected";
  if (a.spans.some((s) => s.introduced !== null && spanCovers(s, v))) return "affected";
  if (a.spans.some((s) => s.introduced === null && spanCovers(s, v))) return "presumed";
  return a.unreadable ? "undecided" : "clear";
}
/**
 * Whether the record DECLARES `target` clear of the advisory for a release `v` it affects, by this
 * file's own reading: a range opened by `introduced` holds `v` and names a fix at or below
 * `target`, or opens above `target`. An enumerated version, a `last_affected` bound below the target
 * and a presumed range declare nothing.
 */
function declaresClear(a: Adv, v: string, target: string): boolean {
  for (const s of a.spans) {
    if (s.introduced === null || !spanCovers(s, v)) continue;
    if (s.fixed !== undefined && cmp(target, s.fixed) >= 0) return true;
    if (s.introduced !== "0" && cmp(target, s.introduced) < 0) return true;
  }
  return false;
}
/** OSV.dev's own answer for one version, as this stub gives it: the readable ranges opened by an `introduced` event. */
const batchFor = (h: History, v: string) => h.advisories.filter((a) => reading(a, v) === "affected").map((a) => a.id);

function osvRecords(h: History): OsvVulnerability[] {
  return h.advisories.map((a) => ({
    id: a.id,
    aliases: [],
    summary: `${PKG} advisory ${a.id}`,
    database_specific: { severity: a.severity },
    affected: [
      {
        package: { name: PKG, ecosystem: "npm" },
        ...(a.listed ? { versions: a.listed } : {}),
        ranges: [
          ...a.spans.map((s) => ({
            type: "SEMVER",
            events: [...(s.introduced !== null ? [{ introduced: s.introduced }] : []), ...(s.fixed ? [{ fixed: s.fixed }] : []), ...(s.lastAffected ? [{ last_affected: s.lastAffected }] : [])],
          })),
          ...(a.unreadable ? [{ type: "SEMVER", events: [{ introduced: "0" }, { last_affected: "unknown-NA" }] }] : []),
        ],
      },
    ],
  })) as unknown as OsvVulnerability[];
}

/** The ruling the fixture calls for, by the rule's words: "let_through" or "wait" (with the ground). */
function historyOracle(h: History, to: string): { effect: "proceed" | "wait"; ground: string } {
  const age = new Map(h.releases.map((r) => [r.v, r.age]));
  const settled = (v: string) => (age.get(v)! >= 3 ? "yes" : "no");
  const line = lineKey(to);
  const others = h.releases.map((r) => r.v).filter((v) => v !== to);
  const established = others.some((v) => lineKey(v) === line && settled(v) === "yes");
  const pool = others.filter((v) => h.from === null || cmp(v, h.from) >= 0);
  const near = pool.filter((v) => lineKey(v) === line || cmp(v, to) < 0 || !established);
  const worse = (v: string): Tri => {
    let unknown = false;
    for (const a of h.advisories) {
      const t = reading(a, to);
      if (t !== "clear") continue;
      const r = reading(a, v);
      // Worse only where the record declares `to` clear; only outside an unfixed record is unknown.
      if (r === "affected" && declaresClear(a, v, to)) return "yes";
      if (r !== "clear") unknown = true;
    }
    return unknown ? "unknown" : "no";
  };
  // A fix of `from`: an advisory OSV.dev names for `from` and not for `to`, whose record declares `to` clear.
  const fixes =
    h.from !== null && h.advisories.some((a) => batchFor(h, h.from!).includes(a.id) && !batchFor(h, to).includes(a.id) && reading(a, to) === "clear" && declaresClear(a, h.from!, to));
  if (near.some((v) => settled(v) === "yes" && worse(v) === "no")) return { effect: "wait", ground: "stand_in" };
  if (near.some((v) => settled(v) === "yes" && worse(v) === "unknown")) return { effect: "wait", ground: "maybe" };
  if (h.from !== null) return fixes && cmp(to, h.from) > 0 ? { effect: "proceed", ground: "security_fix" } : { effect: "wait", ground: "plain" };
  return near.some((v) => settled(v) === "yes") ? { effect: "proceed", ground: "no_settled_safe_release" } : { effect: "wait", ground: "plain" };
}

/** A random history: 1 to 3 lines, 3 to 10 releases, 0 to 3 advisories, and how `to` is asked. */
function historyScenario(r: ReturnType<typeof rng>): { h: Omit<History, "to">; ask: string } {
  const lines = r.pick([["1"], ["1", "2"], ["1", "2", "3"], ["0.3", "1"], ["0.2", "0.3"], ["1", "3"]]);
  const n = r.int(3, 10);
  const vs = new Set<string>();
  for (let guard = 0; vs.size < n && guard < 200; guard++) {
    const l = r.pick(lines);
    vs.add(l.startsWith("0.") ? `${l}.${r.int(0, 9)}` : `${l}.${r.int(0, 2)}.${r.int(0, 9)}`);
  }
  const sorted = [...vs].sort(cmp);
  // Ages: about a third inside the hold; in version order most of the time, not always (a backport, a long-term line).
  const ordered = r.chance(0.5);
  const ages = sorted.map(() => (r.chance(0.35) ? 0.2 + r.next() * 2.6 : 3.2 + r.next() * 396.8));
  if (ordered) ages.sort((a, b) => b - a);
  const releases = sorted.map((v, k) => ({ v, age: Math.round(ages[k] * 100) / 100 }));
  const at = (k: number) => sorted[Math.max(0, Math.min(sorted.length - 1, k))];
  const advisories: Adv[] = [];
  const nAdv = r.int(0, 3);
  for (let k = 0; k < nAdv; k++) {
    const spans: Span[] = [];
    const unreadableOnly = r.chance(0.12);
    for (let s = 0, ns = unreadableOnly ? 0 : r.int(1, 2); s < ns; s++) {
      const lo = r.int(-1, sorted.length - 1);
      const presumed = r.chance(0.08);
      const introduced = presumed ? null : lo < 0 ? "0" : at(lo);
      const close = r.int(0, 2);
      const hi = r.int(Math.max(lo + 1, 0), sorted.length);
      // A fix just past a release, at a release, or beyond every release; or open; or last_affected.
      const fixedAt = hi >= sorted.length ? `${parse(at(sorted.length - 1))[0] + 1}.0.0` : at(hi);
      if (close === 0 && !presumed) spans.push({ introduced });
      else if (close === 1 || presumed) spans.push({ introduced, fixed: fixedAt });
      else spans.push({ introduced, lastAffected: at(Math.max(lo, 0) + r.int(0, 2)) });
    }
    advisories.push({ id: `GHSA-orcl-${String(k).padStart(4, "0")}-zzzz`, severity: r.pick(["LOW", "MODERATE", "HIGH", "CRITICAL"] as const), spans, unreadable: unreadableOnly || r.chance(0.1) });
  }
  let from = r.chance(0.6) ? r.pick(sorted) : null;
  const young = releases.filter((x) => x.age < 3).map((x) => x.v);
  // Two shapes a uniform draw rarely gives, so that every ruling is reached: a young release that fixes
  // what every release below it has ("fix": the security fix and the waiver's ground), and a fix
  // recorded with no `introduced` event ("presumed": the only way a settled release reads unknown
  // against a `to` the record shows clear; a range nobody can read leaves `to` undecided as well).
  // And a third: an advisory with no fix on record over the releases below a young one ("unfixed": a
  // span closed by `last_affected`, or a record that only enumerates its affected versions), which the
  // young one is only outside of: never a declared fix.
  const profile = r.pick(["random", "random", "fix", "fix", "presumed", "unfixed"] as const);
  if (profile !== "random" && young.length > 0) {
    const fix = r.pick(young);
    const below = sorted.filter((v) => cmp(v, fix) < 0);
    if (profile === "unfixed") {
      const listedOnly = r.chance(0.5) && below.length > 0;
      const span: Span[] = listedOnly || below.length === 0 ? [] : [{ introduced: "0", lastAffected: below[below.length - 1] }];
      advisories.push({ id: "GHSA-orcl-unfixed-zzzz", severity: r.pick(["MODERATE", "HIGH"] as const), spans: span, unreadable: false, ...(listedOnly ? { listed: below } : {}) });
    } else {
      const span: Span = profile === "fix" ? { introduced: "0", fixed: fix } : { introduced: null, fixed: fix };
      advisories.push({ id: `GHSA-orcl-${profile}-zzzz`, severity: r.pick(["MODERATE", "HIGH"] as const), spans: [span], unreadable: false });
    }
    from = below.length > 0 && r.chance(0.6) ? r.pick(below) : r.chance(0.5) ? null : from;
    if (r.chance(0.6)) return { h: { releases, advisories, from }, ask: fix };
  }
  const kind = r.int(0, 2);
  const pickV = r.pick(sorted);
  const [maj, min, pat] = parse(pickV);
  const ask =
    kind === 0
      ? young.length > 0
        ? r.pick(young)
        : pickV
      : kind === 1
        ? "latest"
        : r.pick([`^${pickV}`, `~${pickV}`, maj === 0 ? `0.${min}.x` : `${maj}.x`, `>=${pickV}`, `>=${maj}.${min}.${pat} <${maj + 1}.0.0`]);
  return { h: { releases, advisories, from }, ask };
}

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
afterEach(() => vi.unstubAllGlobals());

/** The stub network with this history, and OSV.dev's batch answer as the stub gives it (readable ranges opened by `introduced`). */
function stubHistory(h: Omit<History, "to">): Net {
  const net = emptyNet();
  // Listed in publish order: npm's `latest` tag is then the last published, as on the registry.
  const byPublish = [...h.releases].sort((a, b) => b.age - a.age);
  net.npm[PKG] = npmDoc(PKG, Object.fromEntries(byPublish.map((x) => [x.v, { at: daysAgo(x.age) }])));
  const full: History = { ...h, to: "" };
  net.osv = osvRecords(full);
  stubNet(net);
  const inner = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("api.osv.dev/v1/querybatch")) {
        await inner(input, init);
        const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ version: string }> };
        const results = queries.map((q) => ({ vulns: batchFor(full, q.version).map((id) => ({ id, modified: "2026-01-01T00:00:00Z" })) }));
        return new Response(JSON.stringify({ results }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return inner(input, init);
    }),
  );
  return net;
}

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: PKG, ...item }], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as {
    results: Result[];
  }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age");

/** Every release the answer names for writing (c), with where it was named. */
function namedForWriting(r: Result): Array<{ v: string; as: string }> {
  const rc = r.range_check ?? {};
  const unjudged = new Set([...(rc.too_new ?? []), ...(rc.age_unread ?? [])]);
  const picks = [rc.smallest_safe_in_range, rc.newest_safe_in_range, rc.smallest_safe_upgrade, rc.newest_safe_outside_range].filter((v): v is string => typeof v === "string" && !unjudged.has(v));
  const reason = String(r.reason);
  const pin = /Pin exactly (\S+?);/.exec(reason)?.[1];
  const instead = /Settled release to write instead: (\S+?),/.exec(reason)?.[1];
  // The stand-in a wait names: "... 1.0.3 on 1.0.5's line (1.x), past the hold, has no advisory ...", or the installed release
  // kept; never one the same clause says to check first (an advisory affects it that may affect `to` too).
  const sentenceAfter = (at: number) => {
    const rest = reason.slice(at);
    const end = rest.search(/\.(\s|$)/);
    return end < 0 ? rest : rest.slice(0, end);
  };
  const offered = (re: RegExp) => [...reason.matchAll(re)].filter((m) => !sentenceAfter(m.index + m[0].length).includes("check it with dependency_check")).map((m) => m[1]);
  const standIns = offered(/(?:^|\s)(\d+\.\d+\.\d+) on [^,]*?(?:, below \S+)?, past the hold, has no advisory/g);
  const kept = offered(/(?:^|\s)(\d+\.\d+\.\d+), the installed release, is past the (?:3-day )?hold/g);
  const all = [...picks.map((v) => ({ v, as: "pick" })), ...(pin ? [{ v: pin, as: "pin" }] : []), ...(instead ? [{ v: instead, as: "instead" }] : []), ...standIns.map((v) => ({ v, as: "stand-in" })), ...kept.map((v) => ({ v, as: "kept" }))];
  return all;
}

describe("(b) and (c) random npm histories, end to end", () => {
  it("release_age for a young `to` is what the oracle rules, and every release named for writing passes a direct check", async () => {
    const seed = 1220;
    const r = rng(seed);
    const grounds: Record<string, number> = {};
    let young = 0;
    let settledTo = 0;
    let unresolved = 0;
    const named: Record<string, number> = {};
    const SCENARIOS = 600;
    for (let k = 0; k < SCENARIOS; k++) {
      const { h, ask } = historyScenario(r);
      stubHistory(h);
      const label = `seed ${seed} scenario ${k}: ${JSON.stringify({ ...h, ask })}`;
      const res = await check({ to: ask, ...(h.from ? { from: h.from } : {}) });
      if (!res.signals?.length || !ageOf(res)) {
        unresolved += 1;
        continue;
      }
      const to = String(res.to);
      const t = h.releases.find((x) => x.v === to);
      expect(t, label).toBeDefined();
      if (t!.age >= 3) {
        settledTo += 1;
        expect(ageOf(res)!.effect, label).toBe("proceed");
      } else {
        young += 1;
        const want = historyOracle({ ...h, to }, to);
        grounds[want.ground] = (grounds[want.ground] ?? 0) + 1;
        expect(ageOf(res)!.effect, `${label}\n  to ${to}: oracle ${JSON.stringify(want)}\n  got ${ageOf(res)!.evidence}`).toBe(want.effect);
        // Held because an advisory names no fixed release (a release only outside what its record lists).
        if (/names no fixed release/.test(ageOf(res)!.evidence)) grounds["no fix on record, said"] = (grounds["no fix on record, said"] ?? 0) + 1;
      }
      // (c) Every release named for writing, checked alone with the same `from`.
      // A stand-in an advisory is known to affect, that may affect `to` too: named, never offered to write.
      if (/an advisory affects it that may affect/.test(ageOf(res)!.evidence)) named["not offered"] = (named["not offered"] ?? 0) + 1;
      const names = namedForWriting(res);
      for (const { as } of names) named[as] = (named[as] ?? 0) + 1;
      for (const v of new Set(names.map((x) => x.v))) {
        const alone = await check({ to: v, ...(h.from ? { from: h.from } : {}) });
        expect(["wait", "avoid"], `${label}\n  ${to} (${res.verdict}) names ${v}, which answers ${alone.verdict}: ${alone.reason}\n  named in: ${res.reason}`).not.toContain(alone.verdict);
      }
    }
    console.log(`(b) seed ${seed}: ${SCENARIOS} histories; young to ${young} ${JSON.stringify(grounds)}; settled to ${settledTo}; not judged ${unresolved}. (c) named releases checked alone: ${JSON.stringify(named)}.`);
    expect(young).toBeGreaterThanOrEqual(400);
    expect(grounds["no fix on record, said"] ?? 0).toBeGreaterThanOrEqual(25);
    for (const as of ["pick", "pin", "instead", "stand-in", "kept"]) expect(named[as] ?? 0, as).toBeGreaterThanOrEqual(8);
    for (const g of ["stand_in", "maybe", "security_fix", "no_settled_safe_release", "plain"]) expect(grounds[g] ?? 0, g).toBeGreaterThanOrEqual(25);
  }, 600_000);
});
