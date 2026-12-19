// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-19, independent review of the 6.7.3 candidate: three ways the moment "the registries'
 * answers prove has passed" (host-clock.ts registriesNowAtLeast) ran ahead of the true time, each
 * with a release still inside the 3-day hold answering `proceed` where 6.7.2 answered `unknown`.
 *
 * 1. The host's clock set back while a call ran. The moment was the call's `now` minus the offset
 *    the readings give; `now` was read before the step and the offset after it, so a 10-day step
 *    put the moment 10 days in the future: "at least 11 days" for a release 1 day old. The sibling
 *    on a clock that is merely put right mid-call is as old as the hold: nothing calls the clock
 *    off, and the age is counted from a `now` 10 days late.
 * 2. A reading kept without end. A clock that is set shows as the wall and monotonic clocks moving
 *    apart; one that is slewed (chrony, at up to 1 second in 12) moves both together on Linux. A
 *    reading taken 5 hours behind still stood 36 hours later with the host slewed to 2 hours
 *    behind, and the moment was 3 hours late. Two hosts' stray `Date`s hours apart combined.
 * 3. Two names of one operator read as two clocks (crates.io and index.crates.io answer every
 *    crates check): both 3 hours fast "proved" a moment 3 hours late against OSV.dev's right one.
 *
 * And a gap the review's mutants found: no test said how small a clock step must drop a reading
 * (every step in the suite was 5 hours or 10 days, so the limit could be 2 hours and all passed).
 */

import { performance } from "node:perf_hooks";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import {
  READING_STANDS_MS,
  clearHostClock,
  clockReadingHosts,
  clockReadingSources,
  clockSetSince,
  clockSourceOf,
  hostClockSkew,
  noteServerClock,
  provablyPastHold,
  registriesNowAtLeast,
} from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { RateLimiter } from "../live/rate-limiter.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { ReleaseRecord } from "../live/release-metadata.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const MIN = 60_000;
const dated = (t: number) => new Headers({ date: new Date(t).toUTCString() });

let restore: () => void;
let checkWasOn: boolean;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  checkWasOn = registryClockCheckEnabled();
  clearHostClock();
  resetRegistryClockCheck();
  clearNpmDownloadsMemo();
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  enableRegistryClockCheck(checkWasOn);
  clearHostClock();
  resetRegistryClockCheck();
});

describe("the host's clock set back while a call runs", () => {
  it("the proven moment is counted from the clock as it reads now, never from a `now` read before the step", () => {
    const T = Date.parse("2026-12-17T12:00:00Z"); // the true time when the call starts, and the host's clock then
    const hostNow = T;
    // 1 s later the clock is put back 10 days: the wall clock jumps, the monotonic clock does not.
    const wall1 = T + 1000 - 10 * DAY;
    const mono1 = 2000;
    noteServerClock("registry.npmjs.org", dated(T + 1000), wall1, mono1);
    noteServerClock("api.osv.dev", dated(T + 1000), wall1, mono1);
    const [wallNow, monoNow] = [wall1 + 500, mono1 + 500];
    const trueNow = T + 1500;
    const clock = hostClockSkew(wallNow, monoNow);
    expect(clock).toMatchObject({ direction: "behind" });
    const proven = registriesNowAtLeast(hostNow, wallNow, monoNow)!;
    // It was 10 days after the true time.
    expect(proven).toBeLessThanOrEqual(trueNow);
    expect(trueNow - proven).toBeLessThan(MIN);
    const published = T - DAY;
    expect(provablyPastHold(published, proven, 3)).toBe(false);
    const item = { ecosystem: "npm" as const, package: "fixture-recent", to: "3.1.0" };
    const record = { version: "3.1.0", publishedAt: new Date(published).toISOString() } as unknown as ReleaseRecord;
    const none: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "none", effect: "proceed" };
    // It answered proceed, "at least 11 days", for a release 1 day old.
    expect(releaseAgeSignal(item, record, none, new Date(hostNow), undefined, clock, proven).effect).toBe("unknown");
  });

  it("a `now` earlier than the clock reads when asked is still the time counted from (a call's own start)", () => {
    const W = Date.parse("2026-12-17T12:00:00Z");
    noteServerClock("registry.npmjs.org", dated(W - 10 * DAY), W, 1000);
    noteServerClock("pypi.org", dated(W - 10 * DAY), W, 1000);
    expect(registriesNowAtLeast(W - 4_000, W + 2_000, 3000)).toBe(W - 4_000 - 10 * DAY);
    // Later than the clock reads: the clock's own time is the limit.
    expect(registriesNowAtLeast(W + 5 * DAY, W + 2_000, 3000)).toBe(W + 2_000 - 10 * DAY);
  });

  it("clockSetSince: the two clocks moving apart by more than a minute is a clock that was set, either way", () => {
    expect(clockSetSince(1_000_000, 500, 1_000_000 + 30_000, 500 + 30_000)).toBe(false);
    expect(clockSetSince(1_000_000, 500, 1_000_000 + 30_000 + 59_000, 500 + 30_000)).toBe(false);
    expect(clockSetSince(1_000_000, 500, 1_000_000 + 30_000 + 61_000, 500 + 30_000)).toBe(true);
    expect(clockSetSince(1_000_000, 500, 1_000_000 + 30_000 - 61_000, 500 + 30_000)).toBe(true);
    expect(clockSetSince(1_000_000, 500, 1_000_000 - 10 * DAY, 500 + 1_000)).toBe(true);
  });

  describe("dependency_check runs the pass again on the clock as it then is", () => {
    const PKG = "fixture-recent";
    const item = { ecosystem: "npm" as const, package: PKG, from: "3.0.0", to: "3.1.0" };
    /**
     * The registries, answering with the true time in `Date`. The host's clock starts `aheadDays`
     * ahead of it and is put right when the first registry answer arrives (Date is faked, the
     * monotonic clock is not: a clock that was set).
     */
    const world = (aheadDays: number) => {
      const trueStart = Date.now();
      const realNow = () => trueStart + (performance.now() - monoStart);
      const monoStart = performance.now();
      const net: Net = emptyNet();
      net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: new Date(trueStart - 900 * DAY).toISOString() }, "3.1.0": { at: new Date(trueStart - DAY).toISOString() } });
      stubNet(net);
      const routed = globalThis.fetch;
      let set = false;
      vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
        const answer = await routed(input as string, init);
        if (!set) {
          set = true;
          vi.setSystemTime(realNow());
        }
        const headers = new Headers(answer.headers);
        headers.set("date", new Date(realNow()).toUTCString());
        return new Response(answer.body, { status: answer.status, headers });
      });
      vi.useFakeTimers({ toFake: ["Date"] });
      vi.setSystemTime(trueStart + aheadDays * DAY);
      return net;
    };

    it("a clock 10 days ahead put right mid-call: a release 1 day old is wait, by the right clock (it was proceed, \"published 11 days ago\", on 6.7.2 too)", async () => {
      const net = world(10);
      const out = await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")));
      const r = (out as unknown as { results: Array<{ verdict: string; signals: Signal[] }> }).results[0];
      const age = r.signals.find((s) => s.id === "release_age")!;
      expect(r.verdict).toBe("wait");
      expect(age.value).toMatchObject({ days: 1 });
      expect(JSON.stringify(r)).not.toMatch(/11 days|host_clock/);
      expect(net.requests.length).toBeGreaterThan(0);
    });

    it("a clock 10 days behind put right mid-call: the same release is wait, not \"dated after this host's clock\"", async () => {
      world(-10);
      const out = await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")));
      const r = (out as unknown as { results: Array<{ verdict: string; signals: Signal[] }> }).results[0];
      expect(r.verdict).toBe("wait");
      expect(r.signals.find((s) => s.id === "release_age")!.value).toMatchObject({ days: 1 });
    });

  });
});

describe("a reading stands for a quarter of an hour, and no longer", () => {
  const W = Date.parse("2026-12-17T00:00:00Z");

  it("up to READING_STANDS_MS it is read; after it, it is no reading (the clock is then asked about again)", () => {
    noteServerClock("registry.npmjs.org", dated(W - 10 * DAY), W, 1000);
    noteServerClock("api.osv.dev", dated(W - 10 * DAY), W, 1000);
    const at = (elapsed: number) => [W + elapsed, 1000 + elapsed] as const;
    expect(READING_STANDS_MS).toBe(15 * MIN);
    expect(hostClockSkew(...at(READING_STANDS_MS))).toMatchObject({ direction: "ahead" });
    expect(registriesNowAtLeast(W + READING_STANDS_MS, ...at(READING_STANDS_MS))).toBe(W + READING_STANDS_MS - 10 * DAY);
    expect(clockReadingHosts(...at(READING_STANDS_MS)).size).toBe(2);
    expect(hostClockSkew(...at(READING_STANDS_MS + 1))).toBeNull();
    expect(registriesNowAtLeast(W + READING_STANDS_MS + 1, ...at(READING_STANDS_MS + 1))).toBeNull();
    expect(clockReadingHosts(...at(READING_STANDS_MS + 1)).size).toBe(0);
  });

  it("5 hours behind, slewed to 2 hours behind over 36 true hours: the old readings prove nothing (the moment was 3 hours late, and a release 2 d 23 h old was proven)", () => {
    noteServerClock("registry.npmjs.org", dated(W + 5 * HOUR), W, 1000);
    noteServerClock("api.osv.dev", dated(W + 5 * HOUR), W, 1000);
    // 36 true hours on, chrony has slewed the clock forward: the wall AND the monotonic clock both
    // moved 39 hours (no step is seen), and the host is 2 hours behind.
    const [wall2, mono2] = [W + 39 * HOUR, 1000 + 39 * HOUR];
    const trueNow = W + 5 * HOUR + 36 * HOUR;
    for (let i = 0; i < 8; i++) noteServerClock(i % 2 ? "registry.npmjs.org" : "api.osv.dev", dated(trueNow), wall2, mono2);
    expect(hostClockSkew(wall2, mono2)).toMatchObject({ direction: "behind", ms: 2 * HOUR });
    const proven = registriesNowAtLeast(wall2, wall2, mono2)!;
    expect(proven).toBe(trueNow);
    expect(provablyPastHold(trueNow - (3 * DAY - HOUR), proven, 3)).toBe(false);
    expect(provablyPastHold(trueNow - (3 * DAY + HOUR), proven, 3)).toBe(true);
  });

  it("two hosts' stray Dates hours apart do not combine: each is gone a quarter of an hour on (the moment was 1.5 hours late)", () => {
    const trueAt = (wall: number) => wall + 5 * HOUR;
    const note = (host: string, wall: number, strayMs = 0) => noteServerClock(host, dated(trueAt(wall) + strayMs), wall, 1000 + (wall - W));
    note("registry.npmjs.org", W, 1.5 * HOUR);
    for (let h = 1; h <= 6; h++) {
      note("registry.npmjs.org", W + h * HOUR);
      note("api.osv.dev", W + h * HOUR);
    }
    note("api.osv.dev", W + 7 * HOUR, 1.5 * HOUR);
    for (let i = 0; i < 8; i++) note(i % 2 ? "registry.npmjs.org" : "api.osv.dev", W + 8 * HOUR);
    const [wall, mono] = [W + 8 * HOUR, 1000 + 8 * HOUR];
    expect(registriesNowAtLeast(wall, wall, mono)).toBe(trueAt(wall));
  });

  it("a kept answer that no longer stands gives way to the host's next answer, firmer or not", () => {
    noteServerClock("api.osv.dev", dated(W + 5 * HOUR), W, 1000);
    // 20 minutes on (no step): a less firm answer of the same host replaces it.
    const [wall, mono] = [W + 20 * MIN, 1000 + 20 * MIN];
    noteServerClock("api.osv.dev", dated(wall + 5 * HOUR - 10 * MIN), wall, mono);
    noteServerClock("registry.npmjs.org", dated(wall + 5 * HOUR), wall, mono);
    expect(registriesNowAtLeast(wall, wall, mono)).toBe(wall + 5 * HOUR - 10 * MIN);
  });

  it("a server whose readings have all gone asks for the time again (clock-check.ts)", async () => {
    const net = emptyNet();
    stubNet(net);
    const routed = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url !== "https://registry.npmjs.org/-/ping" && url !== "https://api.osv.dev/") return routed(input as string, init);
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      return new Response(null, { status: 200, headers: dated(Date.now()) });
    });
    enableRegistryClockCheck();
    // A reading taken 16 minutes ago, the clocks in step since.
    noteServerClock("registry.npmjs.org", dated(Date.now() - 16 * MIN), Date.now() - 16 * MIN, performance.now() - 16 * MIN);
    await ensureRegistryClock(["npm"]);
    expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
    // One taken 14 minutes ago still stands: nothing is asked.
    clearHostClock();
    resetRegistryClockCheck();
    net.requests.length = 0;
    noteServerClock("registry.npmjs.org", dated(Date.now() - 14 * MIN), Date.now() - 14 * MIN, performance.now() - 14 * MIN);
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual([]);
  });
});

describe("two names of one operator are one source of the time", () => {
  const W = Date.parse("2026-12-17T12:00:00Z");
  const note = (host: string, serverTime: number) => noteServerClock(host, dated(serverTime), W, 1000);

  it("clockSourceOf: api.npmjs.org is registry.npmjs.org's, index.crates.io is crates.io's, every other host its own", () => {
    expect(clockSourceOf("api.npmjs.org")).toBe("registry.npmjs.org");
    expect(clockSourceOf("index.crates.io")).toBe("crates.io");
    for (const host of ["registry.npmjs.org", "crates.io", "pypi.org", "proxy.golang.org", "api.osv.dev"]) expect(clockSourceOf(host)).toBe(host);
  });

  it("crates.io and index.crates.io both 3 hours fast, OSV.dev right: nothing is proven (it was a moment 3 hours late, and a release 2 d 22 h old was proven)", () => {
    // The host is 5 hours behind the true time.
    const trueNow = W + 5 * HOUR;
    note("crates.io", trueNow + 3 * HOUR);
    note("index.crates.io", trueNow + 3 * HOUR);
    note("api.osv.dev", trueNow);
    expect(hostClockSkew(W, 1000)).toMatchObject({ direction: "behind" });
    // The operator's two names are one source; against OSV.dev's it is 3 hours apart: no two agree.
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
    expect(clockReadingSources(W, 1000)).toEqual(new Set(["crates.io", "api.osv.dev"]));
  });

  it("the two names of one operator alone prove nothing, however well they agree; with another source they do", () => {
    note("registry.npmjs.org", W + 5 * HOUR);
    note("api.npmjs.org", W + 5 * HOUR);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
    expect(clockReadingSources(W, 1000).size).toBe(1);
    note("api.osv.dev", W + 5 * HOUR - 10 * MIN);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W + 5 * HOUR - 10 * MIN);
  });

  it("an operator counts by the firmer of its two names", () => {
    note("crates.io", W + 5 * HOUR - 30 * MIN);
    note("index.crates.io", W + 5 * HOUR);
    note("api.osv.dev", W + 5 * HOUR - 5 * MIN);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W + 5 * HOUR - 5 * MIN);
  });

  it("with only the two names of one operator read and the clock off, the time is asked of another source", async () => {
    const net = emptyNet();
    stubNet(net);
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      net.requests.push(`${init?.method ?? "GET"} ${String(input)}`);
      return new Response(null, { status: 200, headers: dated(Date.now() + 5 * HOUR) });
    });
    enableRegistryClockCheck();
    noteServerClock("crates.io", dated(Date.now() + 5 * HOUR));
    noteServerClock("index.crates.io", dated(Date.now() + 5 * HOUR));
    await ensureRegistryClock(["crates.io"]);
    // crates.io's time is held (under either name): only OSV.dev is asked.
    expect(net.requests).toEqual(["HEAD https://api.osv.dev/"]);
    expect(registriesNowAtLeast(Date.now())).not.toBeNull();
  });
});

describe("how small a step drops a reading", () => {
  const W = Date.parse("2026-12-17T12:00:00Z");

  it("the clock put 90 minutes forward: the readings taken before it prove nothing, and the moment never runs ahead of the true time", () => {
    noteServerClock("registry.npmjs.org", dated(W), W, 1000);
    noteServerClock("api.osv.dev", dated(W), W, 1000);
    // 30 s later the clock is stepped 90 minutes forward (the wall clock jumps, the monotonic clock does not).
    const trueNow = W + 30_000;
    const [wall, mono] = [trueNow + 90 * MIN, 31_000];
    noteServerClock("registry.npmjs.org", dated(trueNow), wall, mono);
    noteServerClock("api.osv.dev", dated(trueNow), wall, mono);
    expect(hostClockSkew(wall, mono)).toMatchObject({ direction: "ahead" });
    const proven = registriesNowAtLeast(wall, wall, mono)!;
    expect(proven).toBeLessThanOrEqual(trueNow);
    expect(provablyPastHold(trueNow - (3 * DAY - 20 * MIN), proven, 3)).toBe(false);
  });

  it("kept answers of hosts that have not answered since a 90-minute step prove nothing", () => {
    noteServerClock("registry.npmjs.org", dated(W), W, 1000);
    noteServerClock("api.osv.dev", dated(W), W, 1000);
    const trueNow = W + 30_000;
    const [wall, mono] = [trueNow + 90 * MIN, 31_000];
    // Only a third host answers after the step: the clock is called 90 minutes ahead.
    noteServerClock("pypi.org", dated(trueNow), wall, mono);
    expect(hostClockSkew(wall, mono)).toMatchObject({ direction: "ahead" });
    const proven = registriesNowAtLeast(wall, wall, mono);
    expect(proven === null || proven <= trueNow).toBe(true);
  });

  it("2 minutes forward, well under the hold's hour of margin, likewise", () => {
    noteServerClock("registry.npmjs.org", dated(W), W, 1000);
    noteServerClock("api.osv.dev", dated(W), W, 1000);
    const trueNow = W + 30_000;
    const [wall, mono] = [trueNow + 2 * MIN, 31_000];
    // The readings taken before the step no longer stand.
    expect(clockReadingHosts(wall, mono).size).toBe(0);
    expect(registriesNowAtLeast(wall, wall, mono)).toBeNull();
    noteServerClock("registry.npmjs.org", dated(trueNow), wall, mono);
    noteServerClock("api.osv.dev", dated(trueNow), wall, mono);
    expect(registriesNowAtLeast(wall, wall, mono)!).toBeLessThanOrEqual(trueNow);
  });

  it("30 seconds apart is not a step: the readings stand", () => {
    noteServerClock("registry.npmjs.org", dated(W), W, 1000);
    noteServerClock("api.osv.dev", dated(W), W, 1000);
    expect(clockReadingHosts(W + 60_000 + 30_000, 1000 + 60_000).size).toBe(2);
  });
});

describe("this server's own request limit, across a clock that is set", () => {
  it("a clock set back takes no tokens: the limiter answers as before the step (10 days back took 864,000 from a bucket of 60, and every lookup was refused until the clock caught up)", () => {
    let t = Date.parse("2026-12-17T12:00:00Z");
    const limiter = new RateLimiter({ osv: { maxPerMinute: 60 } }, { now: () => t, sleep: async () => undefined });
    expect(limiter.consume("osv")).toBe(true);
    t -= 10 * DAY;
    expect(limiter.consume("osv")).toBe(true);
    expect(limiter.canProceed("osv")).toBe(true);
    expect(limiter.waitTimeMs("osv")).toBe(0);
    // And it refills from the clock as set: a second later, one token more.
    for (let i = 0; i < 58; i++) expect(limiter.consume("osv")).toBe(true);
    expect(limiter.consume("osv")).toBe(false);
    t += 1000;
    expect(limiter.consume("osv")).toBe(true);
  });

  it("a clock set forward fills the bucket and no further", () => {
    let t = Date.parse("2026-12-17T12:00:00Z");
    const limiter = new RateLimiter({ osv: { maxPerMinute: 60 } }, { now: () => t, sleep: async () => undefined });
    for (let i = 0; i < 60; i++) expect(limiter.consume("osv")).toBe(true);
    expect(limiter.consume("osv")).toBe(false);
    t += 10 * DAY;
    for (let i = 0; i < 60; i++) expect(limiter.consume("osv")).toBe(true);
    expect(limiter.consume("osv")).toBe(false);
  });
});
