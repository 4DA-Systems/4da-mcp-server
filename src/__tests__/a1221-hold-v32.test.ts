// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's v3.2 (review 10, 2026-12-21), end to end, made-up names only (`zq`), stubbed
 * network.
 *
 * P (PyPI) Nothing inside the hold is let through, a named fix included: an upload token can add a
 *   file to any release within minutes of the maintainer's first, pip installs the file it prefers,
 *   and nothing tells it from the maintainer's (R10-1). The answer says the release is the fix a record
 *   names, why PyPI lets nothing through, and when it clears; never `hold_waived` or "a security fix
 *   is not held back".
 * A' (every registry) A record's freshness is its issue's: the earliest `published` of the record and
 *   of every record of the package's list that shares an id or an alias with it, transitively (R10-4).
 * Also: a record is dated by `published`, never `modified` (R10M02); an advisory list cached before
 *   records carried `published` is not read (R10M03b, R10M38); a PyPI release with a file whose
 *   upload time does not read is not dated (R10M39); a release inside the hold is not read against the
 *   advisories (R10-5).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { LiveCache } from "../live/cache.js";
import { advisoryRanges } from "../live/osv-ranges.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdFactsOf } from "../tools/dependency-check-versions.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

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
const check = async (item: Record<string, unknown>, intel = new LiveIntelligence(new Database(":memory:")), format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, intel, { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
const PYPI_NEVER =
  "but on PyPI no release inside the hold is let through, not even a fix: an upload token can add a file to any release, pip installs the file it prefers, and nothing tells that file from the maintainer's.";

type Eco = "npm" | "crates.io" | "PyPI" | "Go";
const CASES: Array<{ eco: Eco; pkg: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "zq-v32pkg", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "zq-v32crate", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "zq-v32py", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/zq-v32mod", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];
const LET = (eco: Eco) => (eco === "PyPI" ? "wait" : "proceed");

/** 1.0.0 to 1.0.3 settled and affected; 1.0.4, the fix the records name, half a day old. */
const HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 200],
  ["1.0.3", 100],
  ["1.0.4", 0.5],
];

function install(eco: Eco, records: OsvVulnerability[]): void {
  const c = CASES.find((x) => x.eco === eco)!;
  if (eco === "npm") net.npm[c.pkg] = npmDoc(c.pkg, Object.fromEntries(HISTORY.map(([v, d]) => [v, { at: daysAgo(d) }])));
  if (eco === "crates.io") {
    net.crates[c.pkg] = {
      versions: [...HISTORY].sort((a, b) => cmpVersions(b[0], a[0])).map(([num, d]) => ({ num, created_at: daysAgo(d) })),
      sparse: HISTORY.map(([vers]) => ({ name: c.pkg, vers, deps: [], cksum: "0", features: {}, yanked: false })),
    };
  }
  if (eco === "PyPI") {
    net.pypi[c.pkg] = { releases: Object.fromEntries(HISTORY.map(([v, d]) => [v, [{ upload_time_iso_8601: daysAgo(d) }]])), requires: Object.fromEntries(HISTORY.map(([v]) => [v, []])) };
  }
  if (eco === "Go") net.go[c.pkg] = { info: Object.fromEntries(HISTORY.map(([v, d]) => [`v${v}`, daysAgo(d)])), mods: { "*": `module ${c.pkg}\n\ngo 1.21\n` } };
  net.osv = records;
  stubNet(net);
}
/** A record naming 1.0.4 as the fix, published `published` days ago (null: no date), with `aliases`. */
const rec = (eco: Eco, id: string, published: number | null, aliases: string[] = []) =>
  advisory(id, eco, CASES.find((x) => x.eco === eco)!.pkg, "1.0.4", { severity: "HIGH", published: published === null ? null : daysAgo(published), aliases });

describe.each(CASES)("A' on $eco: a record is as fresh as its issue's first record", ({ eco, pkg, v, pin }) => {
  const ask = () => check({ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.4") });

  it("a GHSA published 400 days before, and a PYSEC of the same issue published after the fix: wait, dated by the GHSA", async () => {
    install(eco, [rec(eco, "GHSA-zq32-aaaa-0001", 400.5, ["CVE-2026-90001"]), rec(eco, "PYSEC-2026-9901", 0.1, ["GHSA-zq32-aaaa-0001", "CVE-2026-90001"])]);
    const age = ageOf(await ask());
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain(`The record of PYSEC-2026-9901 names ${v("1.0.4")} as fixed, but its issue was first published, as GHSA-zq32-aaaa-0001, 400 days before ${v("1.0.4")} was`);
  });

  it("two records sharing only a CVE, and a third linked to the second by another alias (transitive): dated by the earliest", async () => {
    install(eco, [rec(eco, "GHSA-zq32-bbbb-0001", 200.5, ["CVE-2026-90002"]), rec(eco, "GHSA-zq32-bbbb-0002", 50, ["CVE-2026-90002", "CVE-2026-90003"]), rec(eco, "GHSA-zq32-bbbb-0003", 0.2, ["CVE-2026-90003"])]);
    expect(ageOf(await ask()).effect).toBe("wait");
  });

  it("an undated record never makes its issue fresher, and joins a fresh one's date: named (PyPI: and waits)", async () => {
    install(eco, [rec(eco, "GHSA-zq32-cccc-0001", null, ["CVE-2026-90004"]), rec(eco, "PYSEC-2026-9904", 1, ["CVE-2026-90004"])]);
    const age = ageOf(await ask());
    expect(age.effect, age.evidence).toBe(LET(eco));
    expect(age.evidence).not.toContain("no record of its issue gives a publish date");
  });

  it("an issue none of whose records is dated names nothing", async () => {
    install(eco, [rec(eco, "GHSA-zq32-dddd-0001", null, ["CVE-2026-90005"]), rec(eco, "PYSEC-2026-9905", null, ["CVE-2026-90005"])]);
    const age = ageOf(await ask());
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(`The record of GHSA-zq32-dddd-0001 names ${v("1.0.4")} as fixed, but no record of its issue gives a publish date`);
  });

  it("an alias naming a record the package's list does not hold does not date it: its own date counts", async () => {
    install(eco, [rec(eco, "PYSEC-2026-9906", 1, ["GHSA-zq32-notl-isted"])]);
    expect(ageOf(await ask()).effect).toBe(LET(eco));
  });

  it("dated by `published`, never `modified` (an old record edited this week is not fresh)", async () => {
    const old = rec(eco, "GHSA-zq32-eeee-0001", 300) as OsvVulnerability & { modified?: string };
    old.modified = daysAgo(0.2);
    install(eco, [old]);
    const age = ageOf(await ask());
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("but it was published 299.5 days before");
  });
});

describe("P (PyPI): a release inside the hold is never let through", () => {
  it("the named fix waits, exact, `latest` and a constraint, detailed and concise; the words say it is the fix, why, and when it clears", async () => {
    install("PyPI", [rec("PyPI", "PYSEC-2026-9910", 0.6)]);
    for (const item of [
      { ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" },
      { ecosystem: "PyPI", package: "zq-v32py", from: "1.0.3", to: "1.0.4" },
      { ecosystem: "PyPI", package: "zq-v32py", from: "1.0.3", to: "latest" },
      { ecosystem: "PyPI", package: "zq-v32py", from: "1.0.3", to: "~=1.0" },
    ]) {
      for (const format of ["detailed", "concise"] as const) {
        const r = await check(item, undefined, format);
        expect(r.to, JSON.stringify(item)).toBe("1.0.4");
        expect(r.verdict, `${JSON.stringify(item)} ${format}: ${r.reason}`).toBe("wait");
        expect(r.reason).toContain(PYPI_NEVER);
        expect(r.reason).toContain("It clears the hold at 2026-12-04T00:00:00.000Z");
        expect(r.reason).not.toContain("a security fix is not held back");
        expect(JSON.stringify(r)).not.toContain("hold_waived");
      }
    }
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v32py", from: "1.0.3", to: "1.0.4" }));
    expect(age.evidence).toBe(
      `1.0.4 was published 0.5 days ago (${daysAgo(0.5)}), under the 3-day hold. The record of PYSEC-2026-9910 names it as the fixed release for 1.0.3, and no settled release on its line or below it, from 1.0.3 up, can take its place, ${PYPI_NEVER} It clears the hold at 2026-12-04T00:00:00.000Z.`,
    );
  });

  it("a neighbour young by its first file too, given a later file, holds nothing back: the named fix's own ground, not 'given a file inside the hold'", async () => {
    // 0.9.5 (clean: below where the record opens) was first uploaded 2 days ago and given a file 1 day ago:
    // inside the hold either way, so it neither holds 1.0.4 back nor is of an age not known (C reads only a
    // release whose first file is past the hold).
    net.pypi["zq-v32py"] = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }],
        "0.9.5": [{ upload_time_iso_8601: daysAgo(2) }, { upload_time_iso_8601: daysAgo(1) }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "0.9.5": [], "1.0.4": [] },
    };
    net.osv = [advisory("PYSEC-2026-9914", "PyPI", "zq-v32py", "1.0.4", { severity: "HIGH", introduced: "1.0.0", published: daysAgo(0.6) })];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(PYPI_NEVER);
    expect(age.evidence).not.toContain("given a file inside the hold");
  });

  it("a settled release that can take its place is still named (the stand-in naming stays)", async () => {
    install("PyPI", [advisory("PYSEC-2026-9911", "PyPI", "zq-v32py", "1.0.4", { severity: "HIGH", introduced: "1.0.2", published: daysAgo(0.6) })]);
    const r = await check({ ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(r.reason).toContain("Settled release to write instead: 1.0.1");
    expect(r.reason).not.toContain("but on PyPI");
  });
});

describe("R10M39 (PyPI): a release with a file whose upload time does not read is not dated", () => {
  const files = (garbled: string, extra: Record<string, Array<Record<string, unknown>>> = {}) => {
    net.pypi["zq-v32py"] = {
      releases: {
        "0.9.0": [{ upload_time_iso_8601: daysAgo(400) }, ...(garbled === "0.9.0" ? [{ upload_time_iso_8601: "yesterday-ish" }] : [])],
        "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(200) }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }, ...(garbled === "1.0.4" ? [{ upload_time_iso_8601: null as unknown as string }] : [])],
        ...extra,
      },
      requires: { "0.9.0": [], "1.0.0": [], "1.0.1": [], "1.0.4": [] },
    };
    net.osv = [advisory("PYSEC-2026-9912", "PyPI", "zq-v32py", "1.0.4", { severity: "HIGH", introduced: "1.0.0", published: daysAgo(0.6) })];
    stubNet(net);
  };

  it("control: 0.9.0, clean and settled, is named in 1.0.4's place", async () => {
    files("");
    expect((await check({ ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" })).reason).toContain("Settled release to write instead: 0.9.0");
  });

  it("0.9.0 with a file whose time does not read: of an age not known, it holds 1.0.4 back and is not named", async () => {
    files("0.9.0");
    const r = await check({ ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("no publish date was read for it");
    expect(r.reason).not.toContain("Settled release to write instead: 0.9.0");
  });

  it("1.0.4 itself with such a file: its age is not judged, never proceed", async () => {
    files("1.0.4");
    const r = await check({ ecosystem: "PyPI", package: "zq-v32py", to: "1.0.4" });
    expect(r.verdict).not.toBe("proceed");
    expect(ageOf(r).effect).not.toBe("proceed");
  });
});

describe("R10M03b, R10M38: an advisory list cached before records carried `published` is not read", () => {
  it("6.7.2's cached list (no `published`) under its key is not used: the list is asked for, and its fresh record names the fix", async () => {
    install("npm", [rec("npm", "GHSA-zq32-cach-0001", 0.6)]);
    const db = new Database(":memory:");
    const intel = new LiveIntelligence(db);
    // What 6.7.2 cached for this package: the same record, read without its date (6.7.2 did not keep it).
    const stale = advisoryRanges({ ...rec("npm", "GHSA-zq32-cach-0001", null) }, "zq-v32pkg", "npm");
    new LiveCache(db as never).set("fixpath:v17:osv-package:npm:zq-v32pkg", [stale], "osv", 3600);
    const r = await check({ ecosystem: "npm", package: "zq-v32pkg", from: "1.0.3", to: "1.0.4" }, intel);
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("proceed");
    expect(ageOf(r).evidence).toContain("the record of GHSA-zq32-cach-0001 names it as the fixed release for 1.0.3");
  });

  it("a list read in this release is found by the fetch-time reader under the key it was stored with", async () => {
    install("npm", [rec("npm", "GHSA-zq32-cach-0002", 0.6)]);
    const intel = new LiveIntelligence(new Database(":memory:"));
    await check({ ecosystem: "npm", package: "zq-v32pkg", from: "1.0.3", to: "1.0.4" }, intel);
    const [at] = intel.getFixPathSources()!.advisoryFetchedAt([{ ecosystem: "npm", name: "zq-v32pkg", version: "1.0.4" }]);
    expect(at.list).not.toBeNull();
  });
});

describe("R10-5: a release inside the hold is not read against the advisories (it never holds T back), one given a file is", () => {
  const rel = (version: string, age: number, extra: Partial<ReleaseRecord> = {}): ReleaseRecord =>
    ({ version, publishedAt: daysAgo(age), trust: 0, trustEvidence: "", installScripts: null, deprecated: null, withdrawn: null, dependencies: null, ...extra }) as ReleaseRecord;
  it("1.0.2, young and affected, is left unread (worse unknown); 1.0.1, settled and affected, is read (worse yes); a young release given a file is read", () => {
    const index: PackageReleaseIndex = {
      ecosystem: "PyPI",
      name: "zq-v32py",
      createdAt: null,
      releases: { "1.0.1": rel("1.0.1", 300), "1.0.2": rel("1.0.2", 1), "1.0.3": rel("1.0.3", 400, { newestFileAt: daysAgo(1) }), "1.0.4": rel("1.0.4", 0.5) },
    };
    const advisories = [advisoryRanges(advisory("PYSEC-2026-9913", "PyPI", "zq-v32py", "1.0.4", { introduced: "1.0.0", published: daysAgo(0.6) }), "zq-v32py", "PyPI")!];
    const young = (v: string) => v === "1.0.2" || v === "1.0.3" || v === "1.0.4";
    const facts = holdFactsOf({ ecosystem: "PyPI", index, advisories, judged: "1.0.4", young })!;
    const of = (v: string) => facts.releases.find((r) => r.version === v)!;
    expect(of("1.0.1")).toMatchObject({ settled: "yes", worse: "yes" });
    expect(of("1.0.2")).toMatchObject({ settled: "no", worse: "unknown" });
    expect(of("1.0.3")).toMatchObject({ settled: "no", worse: "yes" });
  });
});
