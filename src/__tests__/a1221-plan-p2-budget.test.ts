// SPDX-License-Identifier: Apache-2.0
/**
 * Kept from review 16 (2026-12-21), attack D. Review 16, attack D: the walk ends inside its deadline whatever the lookups' latency (an injected clock: vitest fake
 * timers, no machine speed), a later call completes from kept lookups, and the partial decision for a walk's time row.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { introducedAdvisories, walkLookups } from "../tools/upgrade-plan-introduced.js";
import { decidePartial } from "../tools/upgrade-plan-review.js";

// A chain zq-k0 -> zq-k1 -> ... -> zq-k70, every lookup answering after `ms` of (fake) time; answers kept across calls (a cache).
function slowWorld(ms: number, cache = new Map<string, unknown>()) {
  const N = 70;
  const deps = (i: number) => (i + 1 < N ? { [`zq-k${i + 1}`]: "^1.0.0" } : {});
  let requests = 0;
  const later = <T,>(key: string, v: T) =>
    cache.has(key)
      ? Promise.resolve(cache.get(key) as T)
      : new Promise<T>((res) => {
          requests++;
          setTimeout(() => {
            cache.set(key, v);
            res(v);
          }, ms);
        });
  const src = {
    releaseDependencies: (n: string) => later(`d:${n}`, deps(Number(n.slice(4)))),
    releaseFacts: (_e: string, n: string) => later(`f:${n}`, { versions: ["1.0.0"] } as never),
    packageAdvisories: (_e: string, n: string) => later(`a:${n}`, []),
  };
  return { src, cache, requests: () => requests };
}

describe("R16-D: the walk's deadline on an injected clock", () => {
  beforeEach(() => vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date", "setImmediate"] }));
  afterEach(() => vi.useRealTimers());

  for (const budget of [1, 400, 5_000, 12_000, 20_000]) {
    it(`budget ${budget} ms, lookups of 350 ms each: ends by the deadline, says time`, async () => {
      const w = slowWorld(350);
      const start = Date.now();
      let endedAt = -1;
      const p = introducedAdvisories(walkLookups(w.src as never), new Map(), "zq-k0", "1.0.0", start + budget).then((x) => ((endedAt = Date.now()), x));
      await vi.advanceTimersByTimeAsync(budget + 60_000);
      expect(await p).toEqual({ unread: "time" });
      expect(endedAt - start).toBeLessThanOrEqual(budget);
    });
  }

  it("a NOT CHECKED for time is finished by later calls from kept lookups (each call 2 s, lookups 350 ms)", async () => {
    const cache = new Map<string, unknown>();
    let calls = 0;
    let result: unknown = { unread: "time" };
    while (calls < 60 && !Array.isArray(result)) {
      calls++;
      const w = slowWorld(350, cache);
      const p = introducedAdvisories(walkLookups(w.src as never), new Map(), "zq-k0", "1.0.0", Date.now() + 2_000);
      await vi.advanceTimersByTimeAsync(2_500);
      result = await p;
    }
    expect(result).toEqual([]);
    // a 70-release chain read one level per round trip: about 2 s / 350 ms levels per call
    expect(calls).toBeGreaterThan(5);
  });
});

describe("R16-D: the partial decision for the walk's own rows", () => {
  const timeRow = (pkg: string) => ({
    ecosystem: "npm",
    package: pkg,
    currentVersion: "1.0.0",
    action: "upgrade_direct",
    risk: "high",
    reasons: [`NOT CHECKED: what \`npm install ${pkg}@2.0.0 --save-exact\` brings in below ${pkg} 2.0.0 was not read in full (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)`],
  });
  const readRow = (pkg: string) => ({ ...timeRow(pkg), reasons: [timeRow(pkg).reasons[0].replace("(the call's time ran out before it was)", "(a release could not be read: a registry or OSV.dev lookup failed or was refused by this server's rate limit)").replace("again: the", "again in a minute: the")] });
  const watch = { ranOut: () => false } as never;
  it("a time row: partial on the first call, not once two calls leave the same rows; a failed-lookup row never partial", () => {
    const key = `r16-${Math.random()}`;
    expect(decidePartial(key, [timeRow("zq-a")], watch).why).toBe("settling");
    expect(decidePartial(key, [timeRow("zq-a")], watch).why).toBe(null);
    const key2 = `r16-${Math.random()}`;
    expect(decidePartial(key2, [readRow("zq-a")], watch)).toEqual({ why: null, notChecked: 1 });
  });
});
