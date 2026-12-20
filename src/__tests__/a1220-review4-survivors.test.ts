// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967 listed mutants no test killed. One test each, for the lines that still exist
 * after the hold's rule was replaced (dependency-check-hold.ts); each mutant is in
 * scripts/mutation/mutations.mjs under the review's id.
 *
 * MV04  versions.ts STAND_INS_EXAMINED 2 -> 1: with one release examined per group, the second
 *       newest stays unknown and holds a young security fix that no settled release can replace.
 * MV08  clock-check.ts `left = timeoutMs`: a caller that joined a shorter request asked again with
 *       its whole wait, and waited past it.
 * MV19  clock-check.ts `left <= 0 ?` alone: a caller that joined a request the host answered asked
 *       the host again.
 * MV12  briefing-requested-versions.ts `above` always true: `safe` named releases at or below `from`.
 * MV13  verdict.ts, the crates.io exclusion dropped: "writing the range alone installs nothing new" said
 *       of a Cargo requirement (a lockfile keeps what Cargo resolved, judged already).
 * MV14  reason.ts, `age_unread` dropped from the writable rule: a Go release with no date read named
 *       "Settled release to write instead".
 */

import { performance } from "node:perf_hooks";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { checkRequestedVersions } from "../tools/briefing-requested-versions.js";
import { enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import { clearHostClock } from "../live/host-clock.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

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

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>, now = NOW) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age")!;

describe("MV04: the two newest releases below `to` on another line are examined", () => {
  it("both hold an affected dependency `to` does not: both are examined, and said so", async () => {
    const net: Net = emptyNet();
    // 1.0.0 affected by A (fixed in 1.0.5); 2.0.0 is half a day old. 1.0.5 and 1.0.6, past the hold, are clear
    // of A but each exact-pins `heldep` 1.0.0, which a high advisory affects; 2.0.0 holds nothing. Up to v3,
    // each examined was worse than 2.0.0 and the young release was let through. Under v3 what a release
    // holds never makes it worse (review 6, R6-1), and 2.0.0 is no fix the record names: it waits. Both
    // are examined: each is said to hold more than 2.0.0, none "not examined".
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.5": { at: daysAgo(200), dependencies: { heldep: "1.0.0" } },
      "1.0.6": { at: daysAgo(100), dependencies: { heldep: "1.0.0" } },
      "2.0.0": { at: daysAgo(0.5) },
    });
    net.npm.heldep = npmDoc("heldep", { "1.0.0": { at: daysAgo(900) }, "1.0.1": { at: daysAgo(800) } });
    net.osv = [advisory("GHSA-fixp-0000-0004", "npm", "fixpkg", "1.0.5", { severity: "HIGH", introduced: "1.0.0" }), advisory("GHSA-held-0000-0004", "npm", "heldep", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    for (const v of ["1.0.5", "1.0.6"]) expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: v })).verdict).toBe("avoid");
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.0" });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(ageOf(r).evidence).toContain("(2 of them hold or require an affected dependency that 2.0.0 does not");
    expect(ageOf(r).evidence).not.toContain("was not examined");
  });
});

/** The time hosts answer after `delayMs`, or never (until the request is cut). */
function stubTime(net: Net, delayMs: number): void {
  stubNet(net);
  const registries = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (!["https://registry.npmjs.org/-/ping", "https://api.osv.dev/"].includes(url)) return registries(input as string, init);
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

describe("MV08 and MV19: a caller with more time than the request it joined", () => {
  it("MV08: when the host never answers, it waits its own wait in all, not the joined one's plus its own", async () => {
    const net = emptyNet();
    stubTime(net, 60_000);
    enableRegistryClockCheck();
    const short = ensureRegistryClock(["npm"], 1_500);
    const started = performance.now();
    await ensureRegistryClock(["npm"], 4_000);
    const waited = performance.now() - started;
    await short;
    // Its own 4 s (1.5 s joined, then the 2.5 s left of it); not 1.5 s + a fresh 4 s.
    expect(waited).toBeGreaterThan(3_500);
    expect(waited).toBeLessThan(4_900);
  }, 20_000);

  it("MV19: when the host answered the joined request, it does not ask again", async () => {
    const net = emptyNet();
    stubTime(net, 300);
    enableRegistryClockCheck();
    const short = ensureRegistryClock(["npm"], 1_000);
    await ensureRegistryClock(["npm"], 4_000);
    await short;
    await new Promise((r) => setTimeout(r, 50));
    const asked = (url: string) => net.requests.filter((q) => q.endsWith(url)).length;
    expect(asked("https://registry.npmjs.org/-/ping")).toBe(1);
    expect(asked("https://api.osv.dev/")).toBe(1);
  }, 20_000);
});

describe("MV12: what_should_i_know's `safe` names no release at or below `from`", () => {
  it("with every safe release at or below `from`, it names none", async () => {
    const now = new Date();
    const at = (d: number) => new Date(now.getTime() - d * 86_400_000).toISOString();
    const net: Net = emptyNet();
    // 1.0.0 to 1.0.3 clean and settled; 1.0.4 (what 1.x installs) affected. Installed: 1.0.3.
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: at(400) }, "1.0.1": { at: at(300) }, "1.0.2": { at: at(200) }, "1.0.3": { at: at(100) }, "1.0.4": { at: at(50) } });
    net.osv = [advisory("GHSA-brief-0000-0012", "npm", "fixpkg", null, { severity: "HIGH", introduced: "1.0.4" })];
    stubNet(net);
    const live = new LiveIntelligence(new Database(":memory:"));
    const [f] = await checkRequestedVersions(live, [{ name: "fixpkg", ecosystem: "npm", to: "1.x", from: "1.0.3" }], now);
    expect(f.verdict).toBe("avoid");
    // A downgrade is not the release to write: 1.0.0 and 1.0.3 are safe, and none above 1.0.3 is.
    expect(f.safe).toEqual({ smallest: null, newest: null });
  });
});

describe("MV13: crates.io is not said to keep the installed release by writing the range", () => {
  it("a Cargo requirement that admits `from` says nothing of a lockfile keeping it", async () => {
    const net: Net = emptyNet();
    const line = (v: string) => ({ name: "fixcrate", vers: v, deps: [], features: {}, cksum: "x", yanked: false });
    net.crates.fixcrate = {
      versions: [
        { num: "1.0.2", created_at: daysAgo(100) },
        { num: "1.0.1", created_at: daysAgo(300) },
        { num: "1.0.0", created_at: daysAgo(400) },
      ],
      sparse: ["1.0.0", "1.0.1", "1.0.2"].map(line),
    };
    net.osv = [advisory("RUSTSEC-2026-0013", "crates.io", "fixcrate", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "crates.io", package: "fixcrate", from: "1.0.0", to: "^1.0.0" });
    expect(r.to).toBe("1.0.2");
    expect(r.reason).not.toContain("also admits");
    // npm, the same history: said.
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "1.0.2": { at: daysAgo(100) } });
    net.osv.push(advisory("GHSA-keep-0000-0013", "npm", "fixpkg", "1.0.1", { severity: "HIGH" }));
    expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "^1.0.0" })).reason).toContain("^1.0.0 also admits 1.0.0, the installed release");
  });
});

describe("MV14: a release whose age was not judged is never named to write instead", () => {
  it("Go: the newest safe release on the line has no date read; the settled one below it is named", async () => {
    const net: Net = emptyNet();
    // v1.0.0 affected (fixed v1.0.1); v1.0.1 settled; v1.0.2 listed with no .info; v1.0.3 half a day old.
    net.go["example.com/fixmod"] = {
      list: "v1.0.0\nv1.0.1\nv1.0.2\nv1.0.3\n",
      info: { "v1.0.0": daysAgo(400), "v1.0.1": daysAgo(300), "v1.0.3": daysAgo(0.5) },
      mods: { "*": "module example.com/fixmod\n\ngo 1.21\n" },
    };
    net.osv = [advisory("GO-2026-0014", "Go", "example.com/fixmod", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "Go", package: "example.com/fixmod", to: "v1.0.3" });
    expect(r.verdict).toBe("wait");
    expect(r.reason).not.toContain("Settled release to write instead: v1.0.2");
    expect(r.reason).toContain("Settled release to write instead: v1.0.1, on v1.0.3's line (v1), past the 3-day hold");
  });
});
