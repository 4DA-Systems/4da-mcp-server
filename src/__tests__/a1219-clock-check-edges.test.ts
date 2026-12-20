// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-19, second independent review (of this round's own fixes, ba2e559..92fba33): where the
 * clock check (live/clock-check.ts) still left an age judged from an unread clock, or called a right
 * clock unread, and the mutants of it that no test killed.
 *
 * - A check cut short by a call that was nearly out of time (250 ms on a host that answers in
 *   400) was remembered as a host that does not answer: the clock stayed `unverified` for 30
 *   seconds, and every call in them answered unknown and asked nothing.
 * - A reading that stood when the check looked and ran out (READING_STANDS_MS) before the verdict
 *   read the clock: the age was judged from the host's clock.
 * - Nothing held the check to its place before a constraint's picks are made, to one host's
 *   "ahead" reading asking the second host, to a clock set BACK dropping a reading, to the wait a
 *   call with no time left still gives a host, or to the clock staying unverified while every host
 *   is inside its retry window.
 */

import { performance } from "node:perf_hooks";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { CLOCK_CHECK_TIMEOUT_MS, enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import { READING_STANDS_MS, clearHostClock, clockReadingHosts, hostClockSkew, noteServerClock, registriesNowAtLeast } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const MIN = 60_000;
const TIME_URLS = ["https://registry.npmjs.org/-/ping", "https://pypi.org/stats/", "https://crates.io/api/v1/site_metadata", "https://proxy.golang.org/", "https://api.osv.dev/"];
const isTimeUrl = (url: string) => TIME_URLS.includes(url);
const dated = (t: number) => new Headers({ date: new Date(t).toUTCString() });

/**
 * The stubbed registries (their answers carry no `Date`, as a cache does), with the time addresses
 * answered apart, after `delayMs` (a request that is aborted meanwhile fails as one does).
 * `timeOf(host)` is the time that host answers with, or null for a host that does not answer.
 */
function stubNetWithTime(net: Net, timeOf: (host: string) => number | null, delayMs = 0): void {
  stubNet(net);
  const registries = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (!isTimeUrl(url)) return registries(input as string, init);
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      if (delayMs > 0) {
        await new Promise<void>((resolve, reject) => {
          const t = setTimeout(resolve, delayMs);
          init?.signal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(new DOMException("The operation was aborted.", "AbortError"));
          });
        });
      }
      const t = timeOf(new URL(url).host);
      if (t === null) throw new TypeError("fetch failed (simulated outage)");
      return new Response(null, { status: 200, headers: { date: new Date(t).toUTCString() } });
    }),
  );
}
const timeRequests = (net: Net) => net.requests.filter((r) => isTimeUrl(r.split(" ")[1]));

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
  vi.unstubAllGlobals();
  enableRegistryClockCheck(checkWasOn);
  clearHostClock();
  resetRegistryClockCheck();
});

/** fixture-recent: 3.0.0 two years before the registries' time, 3.1.0 0.6 days before it. */
const fixture = (registriesNow: number): Net => {
  const n = emptyNet();
  n.npm["fixture-recent"] = npmDoc("fixture-recent", { "3.0.0": { at: new Date(registriesNow - 730 * DAY).toISOString() }, "3.1.0": { at: new Date(registriesNow - 0.6 * DAY).toISOString() } });
  return n;
};
type Item = { verdict: string; reason: string; signals: Signal[]; range_check?: Record<string, unknown> };
const check = async (liveIntel: LiveIntelligence, items: unknown[]) =>
  ((await executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, liveIntel)) as unknown as { results: Item[] }).results;
/** What a new server process is: the same cache, no reading, nothing asked yet. */
const newProcess = (db: InstanceType<typeof Database>) => {
  clearHostClock();
  resetRegistryClockCheck();
  return new LiveIntelligence(db);
};

describe("a check cut short says nothing of the host", () => {
  it("a call with no time left gives a host a quarter of a second, and an answer inside it is read", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => Date.now(), 60);
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"], 0);
    expect(clockReadingHosts().size).toBeGreaterThan(0);
    expect(hostClockSkew()).toBeNull();
  });

  it("cut off at a quarter of a second on a host that takes longer: the next call, with its whole wait, asks again and is answered (it asked nothing for 30 s, and a release two years old was unknown)", async () => {
    const n = fixture(Date.now());
    stubNetWithTime(n, () => Date.now(), 1_200);
    const db = new Database(":memory:");
    // The cache is filled by a caller that asks for no time.
    enableRegistryClockCheck(false);
    expect((await check(new LiveIntelligence(db), [{ ecosystem: "npm", package: "fixture-recent", to: "3.0.0" }]))[0].verdict).toBe("proceed");
    const liveIntel = newProcess(db);
    enableRegistryClockCheck();
    // The first check of this process runs in a call that is nearly out of time.
    await ensureRegistryClock(["npm"], 0);
    expect(hostClockSkew()).toMatchObject({ direction: "unverified" });
    const before = timeRequests(n).length;
    const [r] = await check(liveIntel, [{ ecosystem: "npm", package: "fixture-recent", to: "3.0.0" }]);
    expect(timeRequests(n).length - before).toBeGreaterThan(0);
    expect(r.verdict).toBe("proceed");
    expect(JSON.stringify(r)).not.toContain("unverified");
  });

  it("a host that had its whole wait and did not answer is the one that is not asked again for 30 s", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 1_000);
    expect(net.requests).toHaveLength(2);
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 20_000);
    expect(net.requests).toHaveLength(2);
    // One cut short meanwhile is asked again at once.
    resetRegistryClockCheck();
    await ensureRegistryClock(["npm"], 0, 21_000);
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 22_000);
    expect(net.requests).toHaveLength(6);
  });
});

describe("a wait shorter than the whole one says nothing of the host either (third review, 2026-12-20)", () => {
  it("cut off at a second and a half (upgrade_planner's budget): not remembered as a host that does not answer", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"], 1_500, 1_000);
    expect(net.requests).toHaveLength(2);
    // Asked again at once by the next call: only a host that had its whole 4 seconds is left alone for 30.
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 2_000);
    expect(net.requests).toHaveLength(4);
  });

  it("a call with its whole wait that joins a request another call cut at a quarter of a second asks again when that one ends unanswered", async () => {
    const net = emptyNet();
    // The hosts answer in 600 ms: past the 250 ms of a call with no time left, well inside 4 s.
    stubNetWithTime(net, () => Date.now(), 600);
    enableRegistryClockCheck();
    const short = ensureRegistryClock(["npm"], 0);
    const whole = ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS);
    await Promise.all([short, whole]);
    expect(clockReadingHosts().size).toBeGreaterThan(0);
    expect(hostClockSkew()).toBeNull();
  });
});

describe("a reading is held for the pass that follows, not only for the moment the check looks", () => {
  it("readings 20 seconds short of running out are asked for again: a pass runs longer than that", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => Date.now());
    enableRegistryClockCheck();
    const age = READING_STANDS_MS - 20_000;
    noteServerClock("registry.npmjs.org", dated(Date.now() - age), Date.now() - age, performance.now() - age);
    noteServerClock("api.osv.dev", dated(Date.now() - age), Date.now() - age, performance.now() - age);
    await ensureRegistryClock(["npm"]);
    expect(timeRequests(net).length).toBeGreaterThan(0);
  });

  it("readings about to run out, asked again in vain: when they have lapsed the clock is unverified, not believed (it was believed, on a host just called 10 days ahead)", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    const age = READING_STANDS_MS - 5_000;
    noteServerClock("registry.npmjs.org", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    noteServerClock("api.osv.dev", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    expect(hostClockSkew()).toMatchObject({ direction: "ahead" });
    await ensureRegistryClock(["npm"]);
    expect(timeRequests(net).length).toBeGreaterThan(0);
    // While the old readings stand, the clock is what they say.
    expect(hostClockSkew()).toMatchObject({ direction: "ahead" });
    // Ten seconds on they are gone, and nothing answered when asked.
    expect(hostClockSkew(Date.now() + 10_000, performance.now() + 10_000)).toMatchObject({ direction: "unverified" });
  });


  it("two hosts read a second short of a quarter of an hour ago: the time is asked for again (nothing was asked, and 2 s later the verdict read no clock at all)", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => Date.now() - 10 * DAY);
    enableRegistryClockCheck();
    const age = READING_STANDS_MS - 1_000;
    noteServerClock("registry.npmjs.org", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    noteServerClock("api.osv.dev", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    expect(hostClockSkew()).toMatchObject({ direction: "ahead" });
    await ensureRegistryClock(["npm"]);
    expect([...timeRequests(net)].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
    // The fresh readings stand for the pass: the clock is still read as ahead after the old ones have gone.
    expect(hostClockSkew(Date.now() + 5_000, performance.now() + 5_000)).toMatchObject({ direction: "ahead" });
    expect(registriesNowAtLeast(Date.now() + 5_000, Date.now() + 5_000, performance.now() + 5_000)).not.toBeNull();
  });

  it("readings 14 minutes old stand through a pass: nothing is asked", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => Date.now());
    enableRegistryClockCheck();
    noteServerClock("registry.npmjs.org", dated(Date.now() - 14 * MIN), Date.now() - 14 * MIN, performance.now() - 14 * MIN);
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual([]);
  });
});

describe("what the check is held to", () => {
  it("one host's reading that puts the clock AHEAD: the second host is asked, as for a clock behind", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => Date.now() - 10 * DAY);
    enableRegistryClockCheck();
    noteServerClock("registry.npmjs.org", dated(Date.now() - 10 * DAY));
    expect(hostClockSkew()).toMatchObject({ direction: "ahead" });
    expect(registriesNowAtLeast(Date.now())).toBeNull();
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual(["HEAD https://api.osv.dev/"]);
    expect(registriesNowAtLeast(Date.now())).not.toBeNull();
  });

  it("it comes before a constraint's picks are made: on a host 10 days ahead, answered from the cache, the settled release is the pick and the young one is passed over", async () => {
    const n = fixture(Date.now() - 10 * DAY);
    stubNetWithTime(n, () => Date.now() - 10 * DAY);
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    const range = { ecosystem: "npm", package: "fixture-recent", to: "^3.0.0" };
    await check(new LiveIntelligence(db), [range]);
    const [r] = await check(newProcess(db), [range]);
    // 3.1.0 is 0.6 days old by the registries' time and 10.6 by this host's: picked before the clock
    // was read, it was the newest "settled" release, named and only then listed as not judged.
    expect(r.range_check).toMatchObject({ newest_safe_in_range: "3.0.0", host_clock: "ahead" });
    expect(r.range_check!.age_unread).toEqual(["3.1.0"]);
    expect(r.reason).not.toMatch(/newest 3\.1\.0/);
  });

  it("the host's clock set BACK drops a reading as one set forward does", () => {
    const W = Date.parse("2026-12-19T00:00:00Z");
    noteServerClock("registry.npmjs.org", dated(W), W, 1_000);
    noteServerClock("api.osv.dev", dated(W), W, 1_000);
    expect(clockReadingHosts(W + 30_000, 31_000).size).toBe(2);
    // 30 s on the clock is put back 2 minutes: the wall clock reads 90 s before the reading, the monotonic clock 30 s after.
    expect(clockReadingHosts(W + 30_000 - 2 * MIN, 31_000).size).toBe(0);
    expect(hostClockSkew(W + 30_000 - 2 * MIN, 31_000)).toBeNull();
    expect(registriesNowAtLeast(W + 30_000 - 2 * MIN, W + 30_000 - 2 * MIN, 31_000)).toBeNull();
  });

  it("no reading stands and every host is inside its 30 s: nothing is asked, and the clock is unverified (not believed)", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    const mono = performance.now();
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, mono);
    expect(hostClockSkew()).toMatchObject({ direction: "unverified" });
    // A reading comes (another tool's lookup), and the host's clock is then set: the reading is dropped,
    // and with it what said the clock was not checked.
    noteServerClock("pypi.org", dated(Date.now()), Date.now() - 5 * MIN, performance.now());
    expect(hostClockSkew()).toBeNull();
    expect(clockReadingHosts().size).toBe(0);
    // 10 s after the hosts failed, a call answered from the cache: they are not asked, and nothing is judged.
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, mono + 10_000);
    expect(net.requests).toHaveLength(2);
    expect(hostClockSkew()).toMatchObject({ direction: "unverified", host: "registry.npmjs.org and api.osv.dev" });
  });
});
