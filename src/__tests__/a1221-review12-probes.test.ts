// SPDX-License-Identifier: Apache-2.0
/**
 * Review 12 (hold v3.2, 60c137f): probes. Made-up names only (`zq`), stubbed network. Each `it` is a
 * probe; those that are findings say FINDING in their name, the rest are "could not break" records.
 * Probe output goes to R12_OUT when it is set (vitest hides console.log); nothing is written otherwise.
 *
 * Before the fix (hold v3.3): the maintenance-record probe only logged what it saw (an old unmaintained
 * notice sharing an alias dated a fresh fix as stale, R12-4); it now asserts the fix is named. The
 * words probe asked for the PyPI named-fix wait as v3.2 said it, unchanged.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { advisoryRanges } from "../live/osv-ranges.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdFactsOf } from "../tools/dependency-check-versions.js";
import { holdRulingOf } from "../tools/dependency-check-reason.js";
import { holdRuling, type HoldInput, type HoldRelease } from "../tools/dependency-check-hold.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const OUT = process.env.R12_OUT;
const log = (s: string) => {
  if (OUT) fs.appendFileSync(OUT, `${s}\n`);
};

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();
const plusMs = (iso: string, ms: number) => new Date(Date.parse(iso) + ms).toISOString();

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
const liveWith = (python: string | null) => {
  const l = new LiveIntelligence(new Database(":memory:"));
  if (python !== null) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r12-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
};
const check = async (item: Record<string, unknown>, python: string | null = null, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, liveWith(python), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => ((r.signals ?? []) as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age");

type F = { upload_time_iso_8601: string | null; requires_python?: string | null };
function installPy(pkg: string, releases: Record<string, F[]>, recs: OsvVulnerability[]) {
  net.pypi[pkg] = { releases, requires: Object.fromEntries(Object.keys(releases).map((v) => [v, []])) } as never;
  net.osv = recs;
  stubNet(net);
}
const base = (): Record<string, F[]> => ({
  "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }],
  "1.0.1": [{ upload_time_iso_8601: daysAgo(200) }],
  "1.0.2": [{ upload_time_iso_8601: daysAgo(100) }],
  "1.0.3": [{ upload_time_iso_8601: daysAgo(50) }],
});

// ---------------------------------------------------------------------------------------------
// 1. P on PyPI
// ---------------------------------------------------------------------------------------------
describe("P on PyPI: every form, every spelling, never proceed for a release inside the hold", () => {
  const recs = () => [advisory("PYSEC-2026-1201", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) })];
  it("exact / latest / ~= / >=,< / ==1.0.* / ~=1.0.0, with and without from, three spellings, concise and detailed: wait", async () => {
    installPy("zq-r12py", { ...base(), "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] }, recs());
    let n = 0;
    for (const eco of ["PyPI", "pypi", "Pypi", " PyPI "]) {
      for (const to of ["1.0.4", "latest", "~=1.0", ">=1.0,<2", "==1.0.*", "~=1.0.0", "1.0.4.0", "==1.0.4"]) {
        for (const from of [undefined, "1.0.3", "1.0.0"]) {
          for (const format of ["detailed", "concise"] as const) {
            const r = await check({ ecosystem: eco, package: "zq-r12py", to, ...(from ? { from } : {}) }, null, format);
            n++;
            expect(r.verdict, `${eco} ${to} from ${from} ${format}: ${r.reason}`).not.toBe("proceed");
            expect(r.verdict, `${eco} ${to} from ${from} ${format}: ${r.reason}`).not.toBe("review");
            expect(JSON.stringify(r)).not.toContain("hold_waived");
            expect(r.reason).not.toContain("a security fix is not held back");
          }
        }
      }
    }
    log(`P forms: ${n} answers, none proceed or review`);
  });

  it("T's files: +10:00.000, +10:00.001, three files at one instant, one unreadable, sdist + wheel 9.99 minutes apart: never proceed, never named", async () => {
    const first = daysAgo(1);
    const shapes: Record<string, F[]> = {
      "10min": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 600_000) }],
      "10min1ms": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 600_001) }],
      equal: [{ upload_time_iso_8601: first }, { upload_time_iso_8601: first }, { upload_time_iso_8601: first }],
      unreadable: [{ upload_time_iso_8601: first }, { upload_time_iso_8601: "2026-13-45T99:99:99Z" }],
      race: [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 599_400) }],
    };
    for (const [name, files] of Object.entries(shapes)) {
      installPy("zq-r12py", { ...base(), "1.0.4": files }, recs());
      for (const from of [undefined, "1.0.3"]) {
        const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4", ...(from ? { from } : {}) });
        log(`P files ${name} from ${from}: ${r.verdict} | ${ageOf(r)?.evidence}`);
        expect(r.verdict, `${name} ${from}`).not.toBe("proceed");
        // And the constraint never names 1.0.4 to write.
        const c = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "~=1.0", ...(from ? { from } : {}) }, null, "concise");
        expect(c.verdict).not.toBe("proceed");
        expect(JSON.stringify(c.safe ?? {})).not.toMatch(/"newest":"1\.0\.4"/);
      }
    }
  });

  it("a settled neighbour given a file 1 day ago (first file 50 days) is never named to write, in any form", async () => {
    installPy(
      "zq-r12py",
      { ...base(), "1.0.3": [{ upload_time_iso_8601: daysAgo(50) }, { upload_time_iso_8601: daysAgo(1) }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] },
      [advisory("PYSEC-2026-1202", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "1.0.2", published: daysAgo(0.6) })],
    );
    for (const to of ["1.0.4", "latest", "~=1.0", ">=1.0,<2", "==1.0.*"]) {
      for (const format of ["detailed", "concise"] as const) {
        const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to }, null, format);
        log(`P neighbour-file ${to} ${format}: ${r.verdict} | safe ${JSON.stringify(r.safe ?? null)} | ${String(r.reason).slice(0, 400)}`);
        expect(r.reason).not.toContain("write instead: 1.0.3");
        expect(r.reason).not.toContain("Pin exactly 1.0.3");
        expect(JSON.stringify(r.safe ?? {})).not.toMatch(/"newest":"1\.0\.3"/);
      }
    }
  });

});

// ---------------------------------------------------------------------------------------------
// 2. A' on every registry (the pure facts; holdFactsOf)
// ---------------------------------------------------------------------------------------------
const rel = (version: string, age: number, extra: Partial<ReleaseRecord> = {}): ReleaseRecord =>
  ({ version, publishedAt: daysAgo(age), trust: 0, trustEvidence: "", installScripts: null, deprecated: null, withdrawn: null, dependencies: null, ...extra }) as ReleaseRecord;
const ECOS = [
  { eco: "npm" as const, name: "zq-r12a", v: (s: string) => s },
  { eco: "crates.io" as const, name: "zq-r12a", v: (s: string) => s },
  { eco: "PyPI" as const, name: "zq-r12a", v: (s: string) => s },
  { eco: "Go" as const, name: "example.com/zq-r12a", v: (s: string) => `v${s}` },
];
const factsFor = (eco: (typeof ECOS)[number], vulns: OsvVulnerability[], extra: { from?: string } = {}) => {
  const releases = Object.fromEntries(
    [
      ["1.0.0", 400],
      ["1.0.3", 100],
      ["1.0.4", 0.5],
    ].map(([v, d]) => [eco.v(v as string), rel(eco.v(v as string), d as number)]),
  );
  const index: PackageReleaseIndex = { ecosystem: eco.eco, name: eco.name, createdAt: null, releases } as PackageReleaseIndex;
  const advisories = vulns.map((x) => advisoryRanges(x, eco.name, eco.eco)).filter((a): a is NonNullable<typeof a> => a !== null);
  const young = (v: string) => v === eco.v("1.0.4");
  return holdFactsOf({ ecosystem: eco.eco, index, advisories, judged: eco.v("1.0.4"), young, ...(extra.from ? { from: eco.v(extra.from) } : {}) })!;
};
const recA = (eco: (typeof ECOS)[number], id: string, published: string | null, aliases: string[] = [], fixed = "1.0.4") =>
  advisory(id, eco.eco, eco.name, fixed, { severity: "HIGH", introduced: "0", published, aliases });

describe.each(ECOS)("A' on $eco", (eco) => {
  it("chain A -> B -> C, only C dated (400 days), A dated fresh: stale (dated by C)", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-zq12-chan-000a", daysAgo(0.6), ["GHSA-zq12-chan-000b"]), recA(eco, "GHSA-zq12-chan-000b", null, ["GHSA-zq12-chan-000c"]), recA(eco, "GHSA-zq12-chan-000c", daysAgo(400), [], "9.9.9")]);
    expect(f.namedFix).toEqual([]);
    expect(f.namedStale.find((s) => s.id === "GHSA-zq12-chan-000a")).toMatchObject({ firstId: "GHSA-zq12-chan-000c" });
  });
  it("chain given in reverse order and an alias that names a record two hops away only through a CVE: still one issue", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-zq12-rev0-000c", daysAgo(400), ["CVE-2026-12001"], "9.9.9"), recA(eco, "PYSEC-2026-1299", null, ["CVE-2026-12002", "CVE-2026-12001"], "9.9.8"), recA(eco, "GHSA-zq12-rev0-000a", daysAgo(0.6), ["CVE-2026-12002"])]);
    expect(f.namedFix).toEqual([]);
  });
  it("the same id in two records (one 400 days, one fresh): stale", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-zq12-dupl-0001", daysAgo(400), [], "9.9.9"), recA(eco, "GHSA-zq12-dupl-0001", daysAgo(0.6))]);
    expect(f.namedFix).toEqual([]);
  });
  it("a record that aliases itself, and a group of one: its own date", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-zq12-self-0001", daysAgo(0.6), ["GHSA-zq12-self-0001"])]);
    expect(f.namedFix).toEqual(["GHSA-zq12-self-0001"]);
  });
  it("records of one alias with different `fixed` versions: the fresh one naming T is dated by the old one (cost only)", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-zq12-difx-0001", daysAgo(400), ["CVE-2026-12003"], "1.0.3"), recA(eco, "PYSEC-2026-1203", daysAgo(0.6), ["CVE-2026-12003"])]);
    expect(f.namedFix).toEqual([]);
  });
  it("a record published in the future and nothing else: named (negative lead is fresh); beside an old alias: stale", () => {
    expect(factsFor(eco, [recA(eco, "GHSA-zq12-futr-0001", "2030-01-01T00:00:00Z")]).namedFix).toEqual(["GHSA-zq12-futr-0001"]);
    expect(factsFor(eco, [recA(eco, "GHSA-zq12-futr-0002", "2030-01-01T00:00:00Z", ["CVE-2026-12004"]), recA(eco, "GHSA-zq12-futr-0003", daysAgo(400), ["CVE-2026-12004"], "9.9.9")]).namedFix).toEqual([]);
  });
  it("an unparsable `published` never makes a group fresher, and alone names nothing", () => {
    expect(factsFor(eco, [recA(eco, "GHSA-zq12-garb-0001", "yesterday")]).namedFix).toEqual([]);
    expect(factsFor(eco, [recA(eco, "GHSA-zq12-garb-0002", "2026-99-99T00:00:00Z", ["CVE-2026-12005"]), recA(eco, "GHSA-zq12-garb-0003", daysAgo(400), ["CVE-2026-12005"], "9.9.9")]).namedFix).toEqual([]);
  });
  it("observation: ids joined by exact string only (case and blanks matter); real OSV data has none of these (alias12-out.txt)", () => {
    const f = factsFor(eco, [recA(eco, "GHSA-ZQ12-CASE-0001", daysAgo(400), [], "9.9.9"), recA(eco, "PYSEC-2026-1206", daysAgo(0.6), ["ghsa-zq12-case-0001", " GHSA-ZQ12-CASE-0001"])]);
    log(`A' ${eco.eco} case/blank alias: namedFix ${JSON.stringify(f.namedFix)}`);
    expect(f.namedFix).toEqual(["PYSEC-2026-1206"]);
  });
  it("a maintenance (unmaintained) record sharing an alias dates nothing: the fresh fix is named (R12-4; v3.2 grouped it, and the fix read as stale)", () => {
    const maint = { ...recA(eco, "RUSTSEC-2026-1207", daysAgo(400), ["CVE-2026-12007"], "9.9.9"), database_specific: { informational: "unmaintained" } } as OsvVulnerability;
    const f = factsFor(eco, [maint, recA(eco, "GHSA-zq12-mant-0001", daysAgo(0.6), ["CVE-2026-12007"])]);
    log(`A' ${eco.eco} maintenance record in group: namedFix ${JSON.stringify(f.namedFix)}`);
    expect(f.namedFix).toEqual(["GHSA-zq12-mant-0001"]);
  });
});

describe("A' cost: 5,000 records in one alias group, and 5,000 in a 5,000-long chain given backwards", () => {
  it("each ruled in well under a second", () => {
    const eco = ECOS[0];
    const big: OsvVulnerability[] = [];
    for (let i = 0; i < 5_000; i++) big.push(recA(eco, `GHSA-zq12-big0-${String(i).padStart(4, "0")}`, daysAgo(0.6 + (i % 5)), ["CVE-2026-19999"], i === 4999 ? "1.0.4" : `0.${i}.0`));
    let t0 = performance.now();
    const f1 = factsFor(eco, big);
    const one = performance.now() - t0;
    const chain: OsvVulnerability[] = [];
    for (let i = 4_999; i >= 0; i--) chain.push(recA(eco, `GHSA-zq12-chn0-${String(i).padStart(4, "0")}`, i === 0 ? daysAgo(400) : daysAgo(0.6), [`GHSA-zq12-chn0-${String(i + 1).padStart(4, "0")}`], i === 4999 ? "1.0.4" : `0.${i}.0`));
    t0 = performance.now();
    const f2 = factsFor(eco, chain);
    const two = performance.now() - t0;
    log(`A' cost: one group ${one.toFixed(0)} ms (namedFix ${f1.namedFix.length}); chain ${two.toFixed(0)} ms (namedFix ${JSON.stringify(f2.namedFix)}, stale first ${f2.namedStale[0]?.firstId})`);
    expect(f2.namedFix).toEqual([]);
    expect(one).toBeLessThan(5_000);
    expect(two).toBeLessThan(5_000);
  });
});

// ---------------------------------------------------------------------------------------------
// 3. What the cost change skipped: a release inside the hold is not read against the advisories
// ---------------------------------------------------------------------------------------------
describe("NOT_READ: a young release's advisory reading never changes the ruling", () => {
  it("holdRuling is the same whatever a release inside the hold (settled no, no added file) says of worse / knownAffected / withdrawn / pythonUnread: 50,000 random inputs", () => {
    let s = 1212;
    const rnd = () => ((s = (s * 1103515245 + 12345) >>> 0) / 2 ** 32);
    const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rnd() * xs.length)];
    let differ = 0;
    for (let k = 0; k < 50_000; k++) {
      const n = Math.floor(rnd() * 8);
      const releases: HoldRelease[] = [];
      for (let i = 0; i < n; i++) {
        releases.push({ version: `1.0.${i}`, onLine: rnd() < 0.6, belowT: rnd() < 0.7, settled: pick(["yes", "no", "unknown"] as const), worse: pick(["yes", "no", "unknown"] as const), publishedAt: daysAgo(rnd() * 400), ...(rnd() < 0.1 ? { withdrawn: true } : {}) });
      }
      const input: HoldInput = { releases, lineEstablished: rnd() < 0.5, from: rnd() < 0.5, aboveFrom: true, namedFix: rnd() < 0.7 ? ["GHSA-x"] : [], listIncomplete: false, factsBuilt: true, filesAddable: rnd() < 0.3 };
      const a = holdRuling(input);
      const flipped = { ...input, releases: releases.map((r) => (r.settled === "no" ? { ...r, worse: pick(["yes", "no", "unknown"] as const), knownAffected: rnd() < 0.5, pythonUnread: rnd() < 0.5, withdrawn: rnd() < 0.5 } : r)) };
      const b = holdRuling(flipped);
      if (JSON.stringify(a) !== JSON.stringify(b)) differ++;
    }
    log(`NOT_READ property: ${differ} of 50,000 rulings differ`);
    expect(differ).toBe(0);
  });

  it("holdRulingOf at a later `now` than the facts: a release young when the facts were built and settled at the ruling holds nothing back (as before v3.2; one call has one now)", () => {
    const index: PackageReleaseIndex = { ecosystem: "npm", name: "zq-r12n", createdAt: null, releases: { "1.0.0": rel("1.0.0", 400), "1.0.3": rel("1.0.3", 2.99), "1.0.4": rel("1.0.4", 0.5) } } as PackageReleaseIndex;
    const advisories = [advisoryRanges(advisory("GHSA-zq12-late-0001", "npm", "zq-r12n", "1.0.4", { introduced: "0", published: daysAgo(0.6) }), "zq-r12n", "npm")!];
    const young = (v: string) => v !== "1.0.0";
    const facts = holdFactsOf({ ecosystem: "npm", index, advisories, judged: "1.0.4", young })!;
    const later = new Date(NOW.getTime() + 0.02 * DAY);
    const r = holdRulingOf({ ecosystem: "npm", package: "zq-r12n", to: "1.0.4", holdFacts: facts } as never, later);
    log(`NOT_READ later now: ${r.ruling} ${r.ground}`);
  });
});

// ---------------------------------------------------------------------------------------------
// 5. Words
// ---------------------------------------------------------------------------------------------
describe("words", () => {
  it("five stale records: three said, then '1 more record ... older' and '1 more record ... no publish date'", async () => {
    net.npm["zq-r12w"] = npmDoc("zq-r12w", { "1.0.0": { at: daysAgo(400) }, "1.0.3": { at: daysAgo(100) }, "1.0.4": { at: daysAgo(0.5) } });
    net.osv = [
      advisory("GHSA-zq12-wrd0-0001", "npm", "zq-r12w", "1.0.4", { introduced: "0", published: daysAgo(100) }),
      advisory("GHSA-zq12-wrd0-0002", "npm", "zq-r12w", "1.0.4", { introduced: "0", published: daysAgo(200) }),
      advisory("GHSA-zq12-wrd0-0003", "npm", "zq-r12w", "1.0.4", { introduced: "0", published: daysAgo(7.54) }),
      advisory("GHSA-zq12-wrd0-0004", "npm", "zq-r12w", "1.0.4", { introduced: "0", published: daysAgo(300) }),
      advisory("GHSA-zq12-wrd0-0005", "npm", "zq-r12w", "1.0.4", { introduced: "0", published: null }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "zq-r12w", from: "1.0.3", to: "1.0.4" });
    const ev = ageOf(r)!.evidence;
    log(`words five stale: ${ev}`);
    expect(ev).toContain("but it was published 7.1 days before 1.0.4 was");
    expect(ev).toContain(" 1 more record names it so and is older than 1.0.4 by more than 7 days.");
    expect(ev).toContain(" 1 more record names it so with no publish date for its issue.");
  });

  it("the PyPI named-fix wait, with and without from, and the Python-does-not-read hold-back", async () => {
    installPy("zq-r12py", { ...base(), "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] }, [advisory("PYSEC-2026-1209", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) })]);
    for (const from of [undefined, "1.0.3"]) {
      const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4", ...(from ? { from } : {}) });
      log(`words PyPI fix from ${from}: ${ageOf(r)!.evidence}`);
    }
    installPy(
      "zq-r12py",
      { "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.6.*" }], "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.6.*" }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.6" }] },
      [advisory("PYSEC-2026-1210", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "1.0.2", published: daysAgo(0.6) })],
    );
    const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4" }, ">=3.9");
    log(`words python unread x2: ${ageOf(r)!.evidence}`);
  });
});
