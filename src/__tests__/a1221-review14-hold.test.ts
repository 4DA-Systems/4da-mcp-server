// SPDX-License-Identifier: Apache-2.0
/**
 * Review 14 (hold v3.3, 2026-12-21): its hold probes, made-up names only (`zq`), stubbed network. Probe
 * notes go where R14_HOLD_OUT names; nothing is written otherwise.
 *
 * Before the fix (hold v3.4):
 * - R14-H1: a PyPI `to` with one file 12 hours old and one whose upload time does not read answered
 *   `unknown` ("the age of 1.0.4 was not judged"); it now waits, saying a file is inside the hold
 *   (review 14, H2). The probe asked only for "never proceed or review", which held both ways.
 * - R14-D3: a record that declares `informational: unmaintained` and carries its own `fixed` event,
 *   fresh and naming `to`, was let through ending "a security fix is not held back". The ruling stands
 *   (rule 1: an advisory record of the package names exactly `to`); the words now say the record is
 *   informational. The probe had asked for no proceed; it now asks for the ruling and the true words.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fsx from "node:fs";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { advisoryRanges } from "../live/osv-ranges.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();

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

// ---- review 14 hold probes (body) ----

const HOUT = process.env.R14_HOLD_OUT;
const hnote = (s: string) => {
  if (HOUT) fsx.appendFileSync(HOUT, `${s}\n`);
};
const brief = (r: Result) => `${r.verdict} | age ${ageOf(r)?.effect}: ${ageOf(r)?.evidence} | safe ${JSON.stringify(r.safe ?? null)} | too_new ${JSON.stringify(r.too_new ?? null)} | reason ${String(r.reason).slice(0, 300)}`;

describe("review 14, delta 2: an undated PyPI release (a file whose upload time does not read)", () => {
  // 1.0.4 has one file uploaded 12 hours ago (known young) and one whose upload time does not read.
  const PY = { "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.3": [{ upload_time_iso_8601: daysAgo(100) }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }, { upload_time_iso_8601: "not-a-time" }] };
  it.each([
    ["exact", { to: "1.0.4" }],
    ["exact from", { to: "1.0.4", from: "1.0.3" }],
    ["latest", { to: "latest" }],
    ["latest from", { to: "latest", from: "1.0.3" }],
    ["~=1.0", { to: "~=1.0" }],
    [">=1.0.3", { to: ">=1.0.3" }],
    ["==1.0.4", { to: "==1.0.4" }],
  ])("R14-H1 %s: a release with a file 12 hours old is never proceed or review, never named", async (_label, ask) => {
    installPy(PY, []);
    const r = await check({ ecosystem: "PyPI", package: "zq-v33py", ...ask });
    hnote(`H1 ${_label}: ${brief(r)}`);
    expect(r.verdict, brief(r)).not.toBe("proceed");
    expect(r.verdict, brief(r)).not.toBe("review");
    expect(JSON.stringify(r.safe ?? {})).not.toMatch(/1\.0\.4/);
    // Review 14, H2: a file is known to be inside the hold, so it waits (it answered `unknown`).
    expect(r.verdict, brief(r)).toBe("wait");
  });

  it("R14-H1b: the same release named as a fix by a fresh PYSEC", async () => {
    installPy(PY, [advisory("PYSEC-2026-1404", "PyPI", "zq-v33py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6) })]);
    for (const ask of [{ to: "1.0.4" }, { to: "1.0.4", from: "1.0.3" }, { to: "latest", from: "1.0.3" }]) {
      const r = await check({ ecosystem: "PyPI", package: "zq-v33py", ...ask });
      hnote(`H1b ${JSON.stringify(ask)}: ${brief(r)}`);
      expect(r.verdict, brief(r)).not.toBe("proceed");
    }
  });

  it("R14-H2: an undated release as a neighbour and as the stand-in candidate", async () => {
    // 1.0.3 undated (one file unreadable, the other 100 days old); 1.0.4 young (12 hours).
    installPy({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.3": [{ upload_time_iso_8601: daysAgo(100) }, { upload_time_iso_8601: "garbage" }], "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5) }] }, []);
    for (const ask of [{ to: "1.0.4" }, { to: "latest" }, { to: "~=1.0" }]) {
      const r = await check({ ecosystem: "PyPI", package: "zq-v33py", ...ask });
      hnote(`H2 ${JSON.stringify(ask)}: ${brief(r)}`);
      expect(r.verdict).not.toBe("proceed");
      expect(JSON.stringify(r.safe ?? {}), brief(r)).not.toMatch(/1\.0\.3|1\.0\.4/);
    }
  });
});

describe("review 14, delta 2 (d): maintenance notices and issue dating", () => {
  const notice = (eco: "npm" | "crates.io", pkg: string, id: string, days: number, aliases: string[], extra: Record<string, unknown> = {}) =>
    ({ ...advisory(id, eco, pkg, null, { published: daysAgo(days), aliases }), database_specific: { informational: "unmaintained" }, ...extra }) as OsvVulnerability;
  it.each(["npm", "crates.io"] as const)("R14-D1 %s: a notice that bridges an OLD fix record and a fresh one (same alias set through the notice only)", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    // old GHSA (400 days) has alias RUSTSEC-N; fresh GHSA has alias RUSTSEC-N; the notice RUSTSEC-N itself.
    const records = [
      notice(eco, pkg, "RUSTSEC-2026-1401", 401, []),
      advisory("GHSA-zq14-old0-0001", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(400), aliases: ["RUSTSEC-2026-1401"] }),
      advisory("GHSA-zq14-new0-0002", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["RUSTSEC-2026-1401"] }),
    ];
    if (eco === "npm") installNpm(HISTORY, records);
    else installCrate(HISTORY, records);
    const r = await check({ ecosystem: eco, package: pkg, from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" });
    hnote(`D1 ${eco} bridge-by-id: ${brief(r)}`);
    // The old GHSA names the same fix 400 days ago: the issue is old; held.
    expect(ageOf(r).effect, brief(r)).not.toBe("proceed");
  });
  it.each(["npm", "crates.io"] as const)("R14-D2 %s: a notice whose alias is the only link between an old CVE record and the fresh fix", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    const records = [
      notice(eco, pkg, "RUSTSEC-2026-1402", 300, ["CVE-2026-14020", "GHSA-zq14-brdg-0003"]),
      advisory("GHSA-zq14-brdg-0003", eco, pkg, null, { severity: "HIGH", introduced: "0", published: daysAgo(299), aliases: ["CVE-2026-14020"] }),
      advisory("GHSA-zq14-new0-0004", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["CVE-2026-14020"] }),
    ];
    if (eco === "npm") installNpm(HISTORY, records);
    else installCrate(HISTORY, records);
    const r = await check({ ecosystem: eco, package: pkg, from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" });
    hnote(`D2 ${eco} cve via notice: ${brief(r)}`);
    expect(ageOf(r).effect, brief(r)).not.toBe("proceed");
  });
  it.each(["npm", "crates.io"] as const)("R14-D3 %s: a declared notice WITH its own fixed event naming `to`, alone, fresh", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    const n = { ...advisory("RUSTSEC-2026-1403", eco, pkg, "1.0.4", { introduced: "0", published: daysAgo(0.6) }), database_specific: { informational: "unmaintained" } } as OsvVulnerability;
    if (eco === "npm") installNpm(HISTORY, [n]);
    else installCrate(HISTORY, [n]);
    // The ruling stands (the lead's decision): the record names exactly `to`, so it is let through; the
    // words no longer call it a security fix (review 14, H1).
    for (const ask of [{ from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" }, { to: eco === "npm" ? "1.0.4" : "=1.0.4" }, { to: "latest" }]) {
      const r = await check({ ecosystem: eco, package: pkg, ...ask });
      hnote(`D3 ${eco} ${JSON.stringify(ask)}: ${brief(r)}`);
      expect(ageOf(r).effect, brief(r)).toBe("proceed");
      expect(ageOf(r).evidence).toContain("the record is informational (it declares no vulnerability), and the release an advisory record names as fixed is not held back.");
      expect(ageOf(r).evidence).not.toContain("a security fix");
      expect(ageOf(r).evidence).not.toContain("a vulnerable release");
    }
  });
  it.each(["npm", "crates.io"] as const)("R14-D4 %s: a notice by WORDING only (no class, no grade, no fix) 400 days old sharing the CVE with the fresh fix", async (eco) => {
    const pkg = eco === "npm" ? "zq-v33pkg" : "zq-v33crate";
    const wording = { ...advisory("GHSA-zq14-word-0005", eco, pkg, null, { published: daysAgo(400), aliases: ["CVE-2026-14050"] }), summary: "zq-v33 is unmaintained and has a heap overflow" } as OsvVulnerability;
    delete (wording as { database_specific?: unknown }).database_specific;
    delete (wording as { severity?: unknown }).severity;
    const records = [wording, advisory("GHSA-zq14-new0-0006", eco, pkg, "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(0.6), aliases: ["CVE-2026-14050"] })];
    if (eco === "npm") installNpm(HISTORY, records);
    else installCrate(HISTORY, records);
    const r = await check({ ecosystem: eco, package: pkg, from: "1.0.3", to: eco === "npm" ? "1.0.4" : "=1.0.4" });
    hnote(`D4 ${eco} wording notice: ${brief(r)} | maintenance=${JSON.stringify(advisoryRanges(wording, pkg, eco)?.maintenance)}`);
  });
});
