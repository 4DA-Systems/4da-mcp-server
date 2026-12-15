// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15: the alternative outside a range, on a host whose clock is off.
 *
 * When no release in a range is safe, dependency_check may name a release outside it. Two ages
 * decide which: it must be past the 3-day hold ("settled"), and (npm) it must not be more than
 * about 18 months old. Both were read off this host's clock, whatever the registries' answers said
 * of that clock:
 * - a host 10 days ahead offered a release one day old as the alternative;
 * - a host 700 days ahead said of a release 100 days old "published ..., more than 18 months ago";
 * - a host 400 days behind, or a release dated after the host's clock, lost the alternative with
 *   nothing said.
 *
 * Now a release whose age is not judged is never the alternative. It is withheld, and
 * `outside_age_unread` and the reason say which release, why and what to do. A release whose age
 * is judged is offered as before.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const at = (daysFromNow: number, now: Date) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
/** The registries' answers carried a time `days` from this host's (negative: the host is ahead). */
const registriesSay = (days: number, host = "registry.npmjs.org") => noteServerClock(host, new Headers({ date: new Date(Date.now() + days * DAY).toUTCString() }));

let restore: () => void;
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
});

type Answer = Awaited<ReturnType<typeof executeDependencyCheck>>;
type Checked = Answer["results"][number] & { range_check?: Record<string, any> };
const check = async (item: unknown, now: Date): Promise<{ out: Answer; r: Checked }> => {
  const out = await executeDependencyCheck(noDb, { items: [item] } as never, new LiveIntelligence(new Database(":memory:")), { now });
  return { out, r: out.results[0] as Checked };
};

const FW = "fixture-framework";
const CSS = "fixture-css";
/** Every 15.x of the framework exact-pins a css release with a moderate advisory; 16.x moved past it. `sixteen` dates the 16.x releases. */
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
const NOT_JUDGED = "so its age was not judged (neither the 3-day release hold nor how far back it is). Set the host's clock and ask again.";

describe("npm: the release offered outside a range whose every release holds an affected dependency", () => {
  it("a right clock: the newest settled one is offered, and one published yesterday is not (as before)", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -60, "16.1.0": -15, "16.2.0": -1 });
    registriesSay(0);
    const { r } = await check(ASK, now);
    expect(r.verdict).toBe("review");
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: "16.1.0" });
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.range_check!.host_clock).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: 16.1.0.");
    expect(r.reason).not.toContain("is not offered as the alternative");
  });

  it("10 days ahead: a release 11 days old by this clock (one day old by the registries') is not offered (it was the alternative)", async () => {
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
      /^16\.2\.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock \(\S+\) is about 10 days ahead of the time the registries' own answers carried \(their Date header; registry\.npmjs\.org last\), so its age was not judged \(neither the 3-day release hold nor how far back it is\)\. Set the host's clock and ask again$/,
    );
    expect(r.reason).toContain("16.2.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain(NOT_JUDGED);
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(r.verdict).not.toBe("proceed");
    // No older release is offered in its place either: every age is unjudged on this clock.
    expect(JSON.stringify(rc)).not.toContain('"newest_safe_outside_range":"16');
    // The default (concise) answer says it too, and names no release outside the range.
    const concise = shapeDependencyCheck(out as never, undefined).results[0] as { safe: Record<string, unknown>; reason: string };
    expect(concise.safe.outside_age_unread).toBe("16.2.0");
    expect(concise.safe.newest_outside_range).toBeUndefined();
    expect(concise.reason).toContain("is not offered as the alternative");
  });

  it("400 days behind: releases that look a day old on this clock are not dropped in silence (no alternative, nothing said)", async () => {
    const now = new Date();
    framework(now, { "16.0.0": -2, "16.1.0": -1 });
    registriesSay(400);
    const { r } = await check(ASK, now);
    const rc = r.range_check!;
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("16.1.0");
    expect(rc.host_clock).toBe("behind");
    expect(r.reason).toContain("16.1.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain("is about 400 days behind the time the registries' own answers carried");
    expect(r.reason).toContain(NOT_JUDGED);
  });

  it("a release dated after the host's clock, no answer saying the time: a settled one is offered in its place, as before", async () => {
    const now = new Date("2026-12-14T00:00:00Z");
    framework(now, { "16.0.0": -60, "16.1.0": 396.3 });
    const { r } = await check(ASK, now);
    expect(r.range_check).toMatchObject({ newest_safe_outside_range: "16.0.0" });
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: 16.0.0.");
  });

  it("the only release outside the range is dated after the host's clock: not offered, and said (it was dropped in silence)", async () => {
    const now = new Date("2026-12-14T00:00:00Z");
    framework(now, { "16.1.0": 396.3 });
    const { r } = await check(ASK, now);
    const rc = r.range_check!;
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread).toEqual({
      version: "16.1.0",
      note:
        `16.1.0, a release outside it that fixture-framework's own advisories leave clear, is not offered as the alternative: it is dated ${at(396.3, now)}, about 396.3 days after this host's clock (2026-12-14T00:00:00.000Z): ` +
        "the host clock is behind by at least that, or the registry's date is wrong, so its age was not judged (neither the 3-day release hold nor how far back it is). Set the host's clock and ask again",
    });
    expect(rc.host_clock).toBe("behind");
    expect(r.reason).toContain(NOT_JUDGED);
    expect(JSON.stringify(r)).not.toMatch(/-\d+(?:\.\d+)? days?/);
  });
});

describe("npm: the 18-month bar is an age too", () => {
  const TOOL = "fixture-buildtool";
  const GLOB = "fixture-glob";
  /** 23.0.0 holds nothing; 24.0.5 exact-pins a glob release with a moderate advisory. */
  function buildtool(now: Date, cleanPublishedDays: number): void {
    const net: Net = emptyNet();
    net.npm[TOOL] = npmDoc(TOOL, {
      "23.0.0": { at: at(cleanPublishedDays, now) },
      "24.0.5": { at: at(-30, now), dependencies: { [GLOB]: "10.2.5" } },
    });
    net.npm[GLOB] = npmDoc(GLOB, { "10.2.5": { at: at(-900, now) }, "11.0.1": { at: at(-600, now) } });
    net.osv.push(advisory("GHSA-modx-0000-0042", "npm", GLOB, "11.0.1", { severity: "MODERATE" }));
    stubNet(net);
  }
  const ask = { ecosystem: "npm", package: TOOL, to: "^24.0.0" };

  it("a right clock: a clean release 800 days old is not offered, and the reason gives its date (as before)", async () => {
    const now = new Date();
    buildtool(now, -800);
    registriesSay(0);
    const { r } = await check(ask, now);
    expect(r.range_check!.held_advice!.not_offered).toMatchObject({ version: "23.0.0", reason: `published ${at(-800, now).slice(0, 10)}, more than 18 months ago` });
    expect(r.range_check!.newest_safe_outside_range ?? null).toBeNull();
    expect(r.range_check!.outside_age_unread).toBeUndefined();
  });

  it("700 days ahead: a release 100 days old by the registries' time is not called \"more than 18 months ago\" (it was)", async () => {
    const now = new Date();
    buildtool(now, -800);
    registriesSay(-700);
    const { r } = await check(ask, now);
    const rc = r.range_check!;
    expect(JSON.stringify(r)).not.toContain("more than 18 months ago");
    expect(rc.held_advice?.not_offered).toBeUndefined();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("23.0.0");
    expect(rc.host_clock).toBe("ahead");
    expect(r.reason).toContain("23.0.0, a release outside it that fixture-buildtool's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain("is about 700 days ahead of the time the registries' own answers carried");
  });
});

describe("crates.io: the release named outside a constraint whose every release requires an affected dependency", () => {
  type Dep = Record<string, unknown>;
  const dep = (name: string, req: string): Dep => ({ name, req, features: [], optional: false, default_features: true, target: null, kind: "normal" });
  function crates(now: Date, newestDays: number): void {
    const versions: Array<[string, number, Dep[]]> = [
      ["2.2.1", -800, [dep("fixture-idna", "^0.2.0")]],
      ["2.2.2", -700, [dep("fixture-idna", "^0.2.0")]],
      ["2.5.0", newestDays, [dep("fixture-idna", "^1.0.0")]],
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
  }
  const ask = { ecosystem: "crates.io", package: "fixture-weburl", to: ">=2.2.0, <2.3.0" };

  it("a right clock: it is named, as before", async () => {
    const now = new Date();
    crates(now, -11);
    registriesSay(0, "index.crates.io");
    const { r } = await check(ask, now);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: "2.5.0" });
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: 2.5.0.");
  });

  it("10 days ahead: it is not named, and the reason says the clock (it was named, one day old)", async () => {
    const now = new Date();
    crates(now, -11);
    registriesSay(-10, "index.crates.io");
    const { r } = await check(ask, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("2.5.0");
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(r.reason).toContain("2.5.0, a release outside it that fixture-weburl's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain("index.crates.io last");
    expect(r.reason).toContain(NOT_JUDGED);
  });
});

describe("Go: the release named outside a major line whose every release is affected", () => {
  // No later stage looks at a Go answer's alternative (npm has the held-dependency search, crates.io
  // and PyPI the requirement search), so the last check of the range check's picks is the only one.
  const MOD = "example.com/fixture/linemod";
  function modules(now: Date): void {
    const net: Net = emptyNet();
    net.go[MOD] = { info: { "v0.9.0": at(-300, now), "v1.0.0": at(-200, now), "v1.1.0": at(-100, now) }, mods: { "*": `module ${MOD}\n\ngo 1.21\n` } };
    net.osv.push(advisory("GO-2026-9401", "Go", MOD, null, { introduced: "1.0.0", severity: "HIGH" }));
    stubNet(net);
  }
  const ask = { ecosystem: "Go", package: MOD, to: "v1" };

  it("a right clock: it is named, as before", async () => {
    const now = new Date();
    modules(now);
    registriesSay(0, "proxy.golang.org");
    const { r } = await check(ask, now);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: "v0.9.0" });
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: v0.9.0.");
  });

  it("10 days ahead: it is not named, and outside_age_unread says which release and why", async () => {
    const now = new Date();
    modules(now);
    registriesSay(-10, "proxy.golang.org");
    const { r } = await check(ask, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range ?? null).toBeNull();
    expect(rc.outside_age_unread!.version).toBe("v0.9.0");
    expect(rc.outside_age_unread!.note).toContain("is not offered as the alternative: this host's clock (");
    expect(rc.host_clock).toBe("ahead");
    expect(r.reason).not.toContain("Newest safe release outside it");
  });
});

describe("npm: the only release the range check can name outside the range is dated after the host's clock", () => {
  // 2.0.0 pins a dependency, so the range check does not call it safe until that is judged, and
  // names 2.1.0 (dated after the clock) as the only one it knows. The held-dependency search
  // withholds 2.1.0 and must then look again: it judges 2.0.0 and offers it.
  it("it is withheld, and the settled release that had to be judged first is offered", async () => {
    const now = new Date("2026-12-14T00:00:00Z");
    const net: Net = emptyNet();
    net.npm["fixture-lines"] = npmDoc("fixture-lines", {
      "2.0.0": { at: at(-200, now), dependencies: { "fixture-dep": "1.0.0" } },
      "2.1.0": { at: at(396.3, now) },
      "3.0.0": { at: at(-100, now) },
    });
    net.npm["fixture-dep"] = npmDoc("fixture-dep", { "1.0.0": { at: at(-900, now) } });
    net.osv.push(advisory("GHSA-high-0000-0932", "npm", "fixture-lines", null, { introduced: "3.0.0", severity: "HIGH" }));
    stubNet(net);
    const { r } = await check({ ecosystem: "npm", package: "fixture-lines", to: "3.x" }, now);
    const rc = r.range_check!;
    expect(rc.smallest_safe_in_range).toBeNull();
    expect(rc.newest_safe_outside_range).toBe("2.0.0");
    expect(rc.outside_age_unread!.version).toBe("2.1.0");
    expect(rc.host_clock).toBe("behind");
    expect(r.reason).toContain("Newest safe release outside it: 2.0.0.");
    expect(r.reason).toContain("2.1.0, a release outside it that fixture-lines's own advisories leave clear, is not offered as the alternative: it is dated ");
  });
});
