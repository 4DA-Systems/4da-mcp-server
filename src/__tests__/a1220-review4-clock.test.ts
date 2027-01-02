// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967 (live/clock-check.ts ask()): the reviewer's repro (zz-review4-clock.test.ts), failing before the fix.
 *
 * F8 (MINOR) A caller with a SHORTER wait that arrives while a longer request to the same host is
 * under way returns that longer request (`running.timeoutMs >= timeoutMs`), so it waits for the
 * other caller's whole 4 s: a call with 250 ms of budget left blocks for seconds before its pass
 * starts, past its own budget. The change made a longer-waiting caller ask again; the shorter one
 * still inherits the longer cut.
 */

import { performance } from "node:perf_hooks";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { CLOCK_CHECK_TIMEOUT_MS, enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import { clearHostClock } from "../live/host-clock.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const TIME_URLS = ["https://registry.npmjs.org/-/ping", "https://pypi.org/stats/", "https://crates.io/api/v1/site_metadata", "https://proxy.golang.org/", "https://api.osv.dev/"];

/** The time hosts answer after `delayMs` (or when the request is aborted). */
function stubSlowTime(net: Net, delayMs: number): void {
  stubNet(net);
  const registries = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (!TIME_URLS.includes(url)) return registries(input as string, init);
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(resolve, delayMs);
        init?.signal?.addEventListener("abort", () => {
          clearTimeout(t);
          reject(new DOMException("The operation was aborted.", "AbortError"));
        });
      });
      return new Response(null, { status: 200, headers: { date: new Date().toUTCString() } });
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

describe("F8: a caller with less time than the request under way", () => {
  it("returns within its own wait, not the other caller's 4 s", async () => {
    const net = emptyNet();
    // The hosts answer in 3 s.
    stubSlowTime(net, 3_000);
    enableRegistryClockCheck();
    const full = ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS);
    // A call nearly out of time arrives a moment later (250 ms is the floor of any wait).
    const started = performance.now();
    await ensureRegistryClock(["npm"], 250);
    const waited = performance.now() - started;
    await full;
    // Before the fix: about 3,000 ms (it returned the 4 s request it joined).
    expect(waited).toBeLessThan(1_000);
  }, 15_000);
});
