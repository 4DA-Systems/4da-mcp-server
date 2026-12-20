// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's v3.3 (review 12, 2026-12-21), made-up names only (`zq`), stubbed network: the
 * cases review 12 found only its probes or the random oracles telling apart, each made deterministic.
 *
 * R12-1 A PyPI release a record names as the fix and given a file more than 10 minutes after its first
 *   says it is the named fix, then why it is held. R12-3 A PyPI `to` with a file whose upload time does
 *   not read says so. R12-4 A maintenance notice dates no issue (two registries).
 * R12M01 P applies with no settled neighbour; R12M06 every alias of a record joins its issue, the first
 * as the last; R12M10 the 7-day bound is inclusive (7.000 days fresh, a moment more stale); R12M11 a
 * release of an age not known is read against the advisories (only one inside the hold is skipped);
 * R12M13 the young named fix below `to` is dated by its issue; R12M15 a file exactly 10 minutes after
 * the first is not a file added.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { advisoryRanges } from "../live/osv-ranges.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdFactsOf } from "../tools/dependency-check-versions.js";
import { holdRulingOf } from "../tools/dependency-check-reason.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

function installPy(releases: Record<string, Array<{ upload_time_iso_8601: string }>>, records: OsvVulnerability[]): void {
  net.pypi["zq-v33py"] = { releases, requires: Object.fromEntries(Object.keys(releases).map((v) => [v, []])) };
  net.osv = records;
  stubNet(net);
}
function installNpm(history: Array<[string, number]>, records: OsvVulnerability[]): void {
  net.npm["zq-v33pkg"] = npmDoc("zq-v33pkg", Object.fromEntries(history.map(([v, d]) => [v, { at: daysAgo(d) }])));
  net.osv = records;
  stubNet(net);
}
function installCrate(history: Array<[string, number]>, records: OsvVulnerability[]): void {
  net.crates["zq-v33crate"] = {
    versions: [...history].sort((a, b) => cmpVersions(b[0], a[0])).map(([num, d]) => ({ num, created_at: daysAgo(d) })),
    sparse: history.map(([vers]) => ({ name: "zq-v33crate", vers, deps: [], cksum: "0", features: {}, yanked: false })),
  };
  net.osv = records;
  stubNet(net);
}
const HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.3", 100],
  ["1.0.4", 0.5],
];

describe("R12-1 (PyPI): the named fix given a file says it is the named fix, then why it is held", () => {
  it.each([undefined, "1.0.3"])("from %s: the record is named before the file", async (from) => {
    const first = daysAgo(1);
    installPy(
      { "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.3": [{ upload_time_iso_8601: daysAgo(50) }], "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 20 * 60_000) }] },
      [advisory("PYSEC-2026-3301", "PyPI", "zq-v33py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(1.1) })],
    );
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v33py", to: "1.0.4", ...(from ? { from } : {}) }));
    expect(age.effect).toBe("wait");
    const names = from ? "names it as the fixed release for 1.0.3" : "names it as a fixed release";
    expect(age.evidence).toBe(
      `1.0.4 was published 1 day ago (${first}), and a file was added to it 20 minutes after its first (${plusMs(first, 20 * 60_000)}). The record of PYSEC-2026-3301 ${names}, but a file added to a release is installed like a new release, so it is held until that file is 3 days old, and never let through as a fix. It clears the hold at ${plusMs(first, 20 * 60_000 + 3 * DAY)}.`,
    );
  });

  it("with no record naming it, the file-added words are as before", async () => {
    const first = daysAgo(1);
    installPy({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 20 * 60_000) }] }, []);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v33py", to: "1.0.4" }));
    expect(age.evidence).toContain("20 minutes after its first");
    expect(age.evidence).toContain(": a file added to a release is installed like a new release");
    expect(age.evidence).not.toContain("names it");
  });
});

describe("R12M15 (PyPI): a file exactly 10 minutes after the first is not a file added; a millisecond more is", () => {
  it.each([
    [10 * 60_000, false],
    [10 * 60_000 + 1, true],
  ])("offset %s ms: added %s", async (ms, added) => {
    const first = daysAgo(1);
    installPy({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, ms as number) }] }, []);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v33py", to: "1.0.4" }));
    if (added) expect(age.value.newest_file_at).toBe(plusMs(first, ms as number));
    else expect(age.value.newest_file_at).toBeUndefined();
  });
});

describe("R12-3 (PyPI): `to` with a file whose upload time does not read", () => {
  it("says the file's upload time does not read, not that the registry gives no publish time", async () => {
    // Its readable file 4 days old: no file is known to be inside the hold, so its age is not judged (review 14, H2:
    // with that file 0.5 days old it waits, a1221-hold-v34; v3.3 answered unknown for it as well).
    installPy({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.4": [{ upload_time_iso_8601: daysAgo(4) }, { upload_time_iso_8601: "not-a-time" }] }, []);
    const r = await check({ ecosystem: "PyPI", package: "zq-v33py", to: "1.0.4" });
    const age = ageOf(r);
    expect(age.effect).toBe("unknown");
    expect(age.evidence).toBe("The upload time PyPI gives for one of the files of 1.0.4 does not read, so when that file was added is not known and the age of 1.0.4 was not judged.");
    expect(r.verdict).not.toBe("proceed");
  });
});

describe("R12M01 (PyPI): P applies with no settled neighbour in scope", () => {
  it("from 1.0.3, itself inside the hold: the named fix waits on PyPI's ground, never a security fix", async () => {
    installPy(
      { "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.3": [{ upload_time_iso_8601: daysAgo(1) }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] },
      [advisory("PYSEC-2026-3302", "PyPI", "zq-v33py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) })],
    );
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v33py", from: "1.0.3", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("but on PyPI no release inside the hold is let through, not even a fix");
    expect(age.evidence).not.toContain("a security fix is not held back");
  });
  it("no `from`, a package whose only other release is inside the hold: PyPI's ground, not the plain one", async () => {
    installPy({ "1.0.3": [{ upload_time_iso_8601: daysAgo(1) }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] }, [
      advisory("PYSEC-2026-3303", "PyPI", "zq-v33py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) }),
    ]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v33py", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("The record of PYSEC-2026-3303 names it as a fixed release");
    expect(age.evidence).toContain("but on PyPI no release inside the hold is let through");
  });
});

describe("R12M10 (npm): the 7-day bound is inclusive", () => {
  it("a record published exactly 7.000 days before 1.0.4 names it (let through); a millisecond earlier, it does not", async () => {
    const at = daysAgo(0.5);
    for (const [published, effect] of [
      [plusMs(at, -7 * DAY), "proceed"],
      [plusMs(at, -7 * DAY - 1), "wait"],
    ] as const) {
      installNpm(HISTORY, [advisory("GHSA-zq33-bnd0-0001", "npm", "zq-v33pkg", "1.0.4", { severity: "HIGH", introduced: "0", published })]);
      const age = ageOf(await check({ ecosystem: "npm", package: "zq-v33pkg", from: "1.0.3", to: "1.0.4" }));
      expect(age.effect, `${published}: ${age.evidence}`).toBe(effect);
    }
  });
});

describe("R12M06: every alias of a record joins its issue, not only the last", () => {
  it.each(["npm", "crates.io"] as const)("%s: the stale GHSA's FIRST alias is the one the fresh record shares: wait", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    const records = [
      advisory("GHSA-zq33-alia-0001", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(400), aliases: ["CVE-2026-33001", "CVE-2026-33099"] }),
      advisory("GHSA-zq33-alia-0002", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["CVE-2026-33001"] }),
    ];
    if (eco === "npm") installNpm(HISTORY, records);
    else installCrate(HISTORY, records);
    const age = ageOf(await check({ ecosystem: eco, package: pkg, from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" }));
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain("but its issue was first published, as GHSA-zq33-alia-0001, 399.5 days before 1.0.4 was");
  });
});

describe("R12-4: a maintenance notice dates no issue", () => {
  it.each(["npm", "crates.io"] as const)("%s: an unmaintained notice 400 days old sharing the fix's alias: the fix is named (let through)", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    const notice = { ...advisory("RUSTSEC-2026-3304", eco, pkg, null, { published: daysAgo(400), aliases: ["CVE-2026-33004"] }), database_specific: { informational: "unmaintained" } } as OsvVulnerability;
    const records = [notice, advisory("GHSA-zq33-mant-0001", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["CVE-2026-33004"] })];
    if (eco === "npm") installNpm(HISTORY, records);
    else installCrate(HISTORY, records);
    const age = ageOf(await check({ ecosystem: eco, package: pkg, from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" }));
    expect(age.effect, age.evidence).toBe("proceed");
    expect(age.evidence).toContain("the record of GHSA-zq33-mant-0001 names it as the fixed release for 1.0.3");
  });
});

describe("R12M13: the young named fix below `to` is dated by its issue", () => {
  it("1.0.4 (young) named by a fresh PYSEC whose issue's GHSA is 400 days old: not said to check, below a young 1.0.5", async () => {
    installNpm(
      [...HISTORY, ["1.0.5", 0.3]],
      [
        advisory("GHSA-zq33-belw-0001", "npm", "zq-v33pkg", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(400), aliases: ["CVE-2026-33005"] }),
        advisory("PYSEC-2026-3305", "npm", "zq-v33pkg", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["CVE-2026-33005"] }),
      ],
    );
    const age = ageOf(await check({ ecosystem: "npm", package: "zq-v33pkg", to: "1.0.5" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).not.toContain("check 1.0.4 with dependency_check");
  });
});

describe("R12M11: a release of an age not known is read against the advisories; only one inside the hold is skipped", () => {
  const rel = (version: string, age: number): ReleaseRecord =>
    ({ version, publishedAt: daysAgo(age), trust: 0, trustEvidence: "", installScripts: null, deprecated: null, withdrawn: null, dependencies: null }) as ReleaseRecord;
  it("1.0.3, dated but its age not judged here, is affected: worse, so it holds nothing back, and the named fix is let through", () => {
    const index: PackageReleaseIndex = { ecosystem: "npm", name: "zq-v33pkg", createdAt: null, releases: { "1.0.0": rel("1.0.0", 400), "1.0.3": rel("1.0.3", 100), "1.0.4": rel("1.0.4", 0.5) } };
    const advisories = [advisoryRanges(advisory("GHSA-zq33-unkn-0001", "npm", "zq-v33pkg", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) }), "zq-v33pkg", "npm")!];
    const facts = holdFactsOf({ ecosystem: "npm", index, advisories, judged: "1.0.4", from: "1.0.0", young: (v) => v === "1.0.4", ageUnread: (v) => v === "1.0.3" })!;
    expect(facts.releases.find((r) => r.version === "1.0.3")).toMatchObject({ settled: "unknown", settledUnknown: "age_unread", worse: "yes" });
    expect(holdRulingOf({ ecosystem: "npm", package: "zq-v33pkg", from: "1.0.0", to: "1.0.4", holdFacts: facts } as never, NOW)).toMatchObject({ ruling: "let_through", ground: "security_fix" });
  });
});
