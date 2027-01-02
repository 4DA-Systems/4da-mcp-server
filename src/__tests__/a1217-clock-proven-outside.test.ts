// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-17: what a release proven past the hold does NOT change.
 *
 * On a host whose clock is off, a release the registries' own time proves past the 3-day hold is
 * settled for the hold: release_age answers proceed for it and a constraint can name it
 * (a1217-clock-proven-age.test.ts, a1217-clock-proven-picks.test.ts). These stay as 6.7.2 has them:
 *
 * - The alternative outside a range is offered on two readings of its age (past the hold, and on
 *   npm not more than about 18 months back). A lower bound on an age proves the first and says
 *   nothing of the second, so such a release is still withheld (`outside_age_unread`), on npm,
 *   crates.io and Go, however old it is and however many hosts agree on the time.
 * - The project's own minimum-release-age gate is still NOT CHECKED (`held: null`).
 * - A near-miss name's age is still not stated or judged.
 *
 * Every test here answers the same on 6.7.2: the hosts' readings agree, which is the one condition
 * under which the new rule could have reached these paths.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { projectReleaseAgeHold, type ReleaseAgeHold } from "../live/release-age.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const at = (daysFromNow: number, now: Date) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
/** Two different hosts' answers carried a time `days` from this host's (negative: the host is ahead). */
const registriesSay = (days: number, hosts = ["registry.npmjs.org", "api.osv.dev"]) =>
  hosts.forEach((host) => noteServerClock(host, new Headers({ date: new Date(Date.now() + days * DAY).toUTCString() })));

let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  clearHostClock();
  clearNpmDownloadsMemo();
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearHostClock();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

type Answer = Awaited<ReturnType<typeof executeDependencyCheck>>;
type Checked = Answer["results"][number] & { range_check?: Record<string, any> };
const check = async (item: unknown, now: Date): Promise<{ out: Answer; r: Checked }> => {
  const out = await executeDependencyCheck(noDb, { items: [item] } as never, new LiveIntelligence(new Database(":memory:")), { now });
  return { out, r: out.results[0] as Checked };
};
const NOT_JUDGED = "so its age was not judged (neither the 3-day release hold nor how far back it is). Set the host's clock and ask again.";

describe("npm: the release outside a range whose every release holds an affected dependency, two hosts agreeing the clock is 10 days ahead", () => {
  const FW = "fixture-framework";
  const CSS = "fixture-css";
  /** a1214-host-clock-outside-alternative.test.ts's package: every 15.x pins an affected css release; `sixteen` dates the 16.x releases. */
  function framework(now: Date, sixteen: Record<string, number>): void {
    const net: Net = emptyNet();
    net.npm[FW] = npmDoc(FW, {
      "15.4.0": { at: at(-200, now), dependencies: { [CSS]: "8.4.31" } },
      "15.5.29": { at: at(-150, now), dependencies: { [CSS]: "8.4.31" } },
      ...Object.fromEntries(Object.entries(sixteen).map(([v, days]) => [v, { at: at(days, now), dependencies: { [CSS]: "8.5.23" } }])),
    });
    net.npm[CSS] = npmDoc(CSS, { "8.4.31": { at: at(-900, now) }, "8.5.23": { at: at(-700, now) } });
    net.osv.push(advisory("GHSA-modx-0000-0041", "npm", CSS, "8.5.23", { severity: "MODERATE" }));
    stubNet(net);
  }
  const ASK = { ecosystem: "npm", package: FW, to: "^15.0" };

  it("a release 60 days old, proven past the hold, is not offered in place of the newer one whose age is not judged", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -60, "16.2.0": -11 });
    registriesSay(-10);
    const { out, r } = await check(ASK, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("16.2.0");
    expect(rc.host_clock).toBe("ahead");
    expect(rc.outside_age_unread!.note).toMatch(
      /^16\.2\.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock \(\S+\) is about 10 days ahead of the time the registries' own answers carried \(their Date header; api\.osv\.dev last\), so its age was not judged \(neither the 3-day release hold nor how far back it is\)\. Set the host's clock and ask again$/,
    );
    expect(r.reason).toContain(NOT_JUDGED);
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(JSON.stringify(rc)).not.toContain('"newest_safe_outside_range":"16');
    const concise = shapeDependencyCheck(out as never, undefined).results[0] as { safe: Record<string, unknown> };
    expect(concise.safe.outside_age_unread).toBe("16.2.0");
    expect(concise.safe.newest_outside_range).toBeUndefined();
  });

  it("the only release outside the range is 60 days old, proven past the hold: still withheld, and said", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -60 });
    registriesSay(-10);
    const { r } = await check(ASK, now);
    const rc = r.range_check!;
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("16.0.0");
    expect(r.reason).toContain("16.0.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
    expect(r.reason).not.toContain("Newest safe release outside it");
  });

  it("5 hours behind: the same", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -60 });
    registriesSay(5 / 24);
    const { r } = await check(ASK, now);
    expect(r.range_check!.newest_safe_outside_range ?? null).toBeNull();
    expect(r.range_check!.outside_age_unread!.version).toBe("16.0.0");
    expect(r.range_check!.host_clock).toBe("behind");
    expect(r.reason).toContain("is about 5 hours behind the time the registries' own answers carried");
    expect(r.reason).toContain(NOT_JUDGED);
  });

  it("5 hours behind: the only release outside the range is 2.9 days old by this clock and past the hold by the registries' time: withheld, and said", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -2.9 });
    registriesSay(5 / 24);
    const { r } = await check(ASK, now);
    expect(r.range_check!.newest_safe_outside_range ?? null).toBeNull();
    expect(r.range_check!.outside_age_unread!.version).toBe("16.0.0");
    expect(r.range_check!.host_clock).toBe("behind");
    expect(r.reason).toContain("16.0.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
  });
});

describe("npm: the 18-month bar, two hosts agreeing the clock is 700 days ahead", () => {
  const TOOL = "fixture-buildtool";
  const GLOB = "fixture-glob";

  it("a release 100 days old by the registries' time, proven past the hold, is neither offered nor called \"more than 18 months ago\"", async () => {
    const now = new Date();
    const net: Net = emptyNet();
    net.npm[TOOL] = npmDoc(TOOL, { "23.0.0": { at: at(-800, now) }, "24.0.5": { at: at(-30, now), dependencies: { [GLOB]: "10.2.5" } } });
    net.npm[GLOB] = npmDoc(GLOB, { "10.2.5": { at: at(-900, now) }, "11.0.1": { at: at(-600, now) } });
    net.osv.push(advisory("GHSA-modx-0000-0042", "npm", GLOB, "11.0.1", { severity: "MODERATE" }));
    stubNet(net);
    registriesSay(-700);
    const { r } = await check({ ecosystem: "npm", package: TOOL, to: "^24.0.0" }, now);
    const rc = r.range_check!;
    expect(JSON.stringify(r)).not.toContain("more than 18 months ago");
    expect(rc.held_advice?.not_offered).toBeUndefined();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("23.0.0");
    expect(rc.host_clock).toBe("ahead");
    expect(r.reason).toContain("23.0.0, a release outside it that fixture-buildtool's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
  });
});

describe("npm: the range check's own pick outside the range, two hosts agreeing the clock is 10 days ahead", () => {
  it("no safe release in the range: the newest release outside it is the one withheld, not an older one proven past the hold", async () => {
    const now = new Date();
    const net: Net = emptyNet();
    net.npm["fixture-lines"] = npmDoc("fixture-lines", { "2.0.0": { at: at(-200, now) }, "2.1.0": { at: at(-10.6, now) }, "3.0.0": { at: at(-100, now) } });
    net.osv.push(advisory("GHSA-high-0000-0032", "npm", "fixture-lines", null, { introduced: "3.0.0", severity: "HIGH" }));
    stubNet(net);
    registriesSay(-10);
    const { r } = await check({ ecosystem: "npm", package: "fixture-lines", to: "3.x" }, now);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: null, outside_age_unread: { version: "2.1.0" }, host_clock: "ahead" });
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(r.reason).toContain("2.1.0, a release outside it that fixture-lines's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
  });
});

describe("crates.io: the release outside a constraint whose every release requires an affected dependency, two hosts agreeing the clock is 10 days ahead", () => {
  type Dep = Record<string, unknown>;
  const dep = (name: string, req: string): Dep => ({ name, req, features: [], optional: false, default_features: true, target: null, kind: "normal" });

  it("a release 60 days old, proven past the hold, is not named", async () => {
    const now = new Date();
    const versions: Array<[string, number, Dep[]]> = [
      ["2.2.1", -800, [dep("fixture-idna", "^0.2.0")]],
      ["2.2.2", -700, [dep("fixture-idna", "^0.2.0")]],
      ["2.5.0", -60, [dep("fixture-idna", "^1.0.0")]],
    ];
    const plain = (name: string, list: string[]) => ({
      versions: list.map((num, i) => ({ num, created_at: at(-900 + i * 10, now) })).reverse(),
      sparse: list.map((vers) => ({ name, vers, deps: [], cksum: "0", features: {}, yanked: false })),
    });
    const net: Net = emptyNet();
    net.crates["fixture-weburl"] = {
      versions: versions.map(([num, days]) => ({ num, created_at: at(days, now) })).reverse(),
      sparse: versions.map(([vers, , deps]) => ({ name: "fixture-weburl", vers, deps, cksum: "0", features: {}, yanked: false })),
    };
    net.crates["fixture-idna"] = plain("fixture-idna", ["0.2.0", "0.2.3", "1.0.0", "1.0.3"]);
    net.osv = [advisory("RUSTSEC-2024-9421", "crates.io", "fixture-idna", "1.0.0", { severity: "MODERATE" })];
    stubNet(net);
    registriesSay(-10, ["index.crates.io", "api.osv.dev"]);
    const { r } = await check({ ecosystem: "crates.io", package: "fixture-weburl", to: ">=2.2.0, <2.3.0" }, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("2.5.0");
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(r.reason).toContain("2.5.0, a release outside it that fixture-weburl's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
  });
});

describe("Go: the release outside a major line whose every release is affected, two hosts agreeing the clock is 10 days ahead", () => {
  const MOD = "example.com/fixture/linemod";
  function modules(now: Date, zero: Record<string, number>): void {
    const net: Net = emptyNet();
    net.go[MOD] = {
      info: { ...Object.fromEntries(Object.entries(zero).map(([v, days]) => [v, at(days, now)])), "v1.0.0": at(-200, now), "v1.1.0": at(-100, now) },
      mods: { "*": `module ${MOD}\n\ngo 1.21\n` },
    };
    net.osv.push(advisory("GO-2026-9401", "Go", MOD, null, { introduced: "1.0.0", severity: "HIGH" }));
    stubNet(net);
  }
  const ask = { ecosystem: "Go", package: MOD, to: "v1" };

  it("a release 300 days old, proven past the hold, is not named", async () => {
    const now = new Date();
    modules(now, { "v0.9.0": -300 });
    registriesSay(-10, ["proxy.golang.org", "api.osv.dev"]);
    const { r } = await check(ask, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("v0.9.0");
    expect(rc.outside_age_unread!.note).toContain("is not offered as the alternative: this host's clock (");
    expect(rc.host_clock).toBe("ahead");
    expect(r.reason).not.toContain("Newest safe release outside it");
  });

  it("the newest release outside it is the one withheld, not an older one proven past the hold", async () => {
    const now = new Date();
    modules(now, { "v0.8.0": -400, "v0.9.0": -10.6 });
    registriesSay(-10, ["proxy.golang.org", "api.osv.dev"]);
    const { r } = await check(ask, now);
    const rc = r.range_check!;
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("v0.9.0");
    expect(JSON.stringify(rc)).not.toContain("v0.8.0");
    expect(r.reason).not.toContain("Newest safe release outside it");
  });
});

describe("the project's own release-age gate, two hosts agreeing the clock is 10 days ahead", () => {
  it("a release 400 days old by this clock, proven past any 3-day gate: still NOT CHECKED, as 6.7.2", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1217-clock-gate-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pnpm-workspace.yaml"), "minimumReleaseAge: 4320\n");
    registriesSay(-10);
    const now = Date.now();
    const releases = { "7.0.6": { publishedAt: new Date(now - 900 * DAY).toISOString() }, "7.1.2": { publishedAt: new Date(now - 400 * DAY).toISOString() } };
    const hold = (projectReleaseAgeHold as (...args: unknown[]) => ReleaseAgeHold | null)(dir, "npm", "cross-spawn", "7.1.2", releases, now);
    expect(hold).toMatchObject({ held: null, version: "7.1.2", clears_at: null, host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(hold!.text).toContain("whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED");
  });
});
