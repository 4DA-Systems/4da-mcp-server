// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 of 8899862 (live/clock-check.ts).
 *
 * 1. READING_MARGIN_MS asks for the time again when the readings held are about to run out, so the
 *    verdict (read seconds later) still has a clock. When the hosts do not answer that request (the
 *    network went away), nothing is noted: `clockReadingHosts()` is read at NOW, when the old readings
 *    still stand, so noteClockUnverified is not called (and it refuses while any reading stands).
 *    Seconds later the old readings have run out, `unverified` was never set, and hostClockSkew()
 *    answers null: the host's clock is believed, on a host the readings had just called 10 days ahead.
 *    That is the case the margin was written for ("a reading about to run out is gone by the time the
 *    verdict reads the clock, and the age was then judged from the host's"), in its failure path.
 *
 * 2. "A clock check cut short (timeout below the full 4 s) is not remembered as a failed host." The
 *    request is shared (inFlight): a call with its whole budget that arrives while a call nearly out
 *    of time is asking JOINS that request, with its 250 ms timeout. Cut short, it fails for both, and
 *    the call that had 4 s notes the clock `unverified` (every dated release unknown) although the
 *    host answers in 1.2 s.
 */

import { performance } from "node:perf_hooks";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { CLOCK_CHECK_TIMEOUT_MS, enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import { READING_STANDS_MS, clearHostClock, hostClockSkew, noteServerClock } from "../live/host-clock.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const DAY = 86_400_000;
const TIME_URLS = ["https://registry.npmjs.org/-/ping", "https://pypi.org/stats/", "https://crates.io/api/v1/site_metadata", "https://proxy.golang.org/", "https://api.osv.dev/"];
const isTimeUrl = (url: string) => TIME_URLS.includes(url);
const dated = (t: number) => new Headers({ date: new Date(t).toUTCString() });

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
});
afterEach(() => {
  vi.unstubAllGlobals();
  enableRegistryClockCheck(checkWasOn);
  clearHostClock();
  resetRegistryClockCheck();
});

describe("readings about to run out, and the hosts do not answer the new request", () => {
  it("when the old readings have run out (seconds later, at the verdict), the host's clock is not believed", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    // Two hosts read 14 min 59 s ago, both putting this host's clock 10 days ahead.
    const age = READING_STANDS_MS - 1_000;
    noteServerClock("registry.npmjs.org", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    noteServerClock("api.osv.dev", dated(Date.now() - age - 10 * DAY), Date.now() - age, performance.now() - age);
    expect(hostClockSkew()).toMatchObject({ direction: "ahead" });
    await ensureRegistryClock(["npm"]);
    // Asked (the margin works), and neither answered.
    expect(net.requests.length).toBe(2);
    // 5 s on, as the pass reads the clock for its verdicts: the readings have gone.
    const later = hostClockSkew(Date.now() + 5_000, performance.now() + 5_000);
    // Before the fix: null, so every age is judged from a clock the registries said was 10 days ahead.
    expect(later).not.toBeNull();
  });
});

describe("a request cut short by one call is not the answer of another that had its whole wait", () => {
  it("a call with 4 s, arriving while a call with none is asking, is not left with an unverified clock by the 250 ms cut", async () => {
    const net = emptyNet();
    // Every host answers, in 1.2 s.
    stubNetWithTime(net, () => Date.now(), 1_200);
    enableRegistryClockCheck();
    const short = ensureRegistryClock(["npm"], 0);
    const full = ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS);
    await Promise.all([short, full]);
    // The call that could wait 4 s has the time; before the fix it shared the cut request and noted "unverified".
    expect(hostClockSkew()).not.toMatchObject({ direction: "unverified" });
  });
});
