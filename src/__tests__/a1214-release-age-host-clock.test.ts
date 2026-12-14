// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, m3: the release-age hold stated nonsense on a host whose clock is wrong. A
 * release's age is the host's "now" minus the registry's publish time. With the host clock 400
 * days behind, three releases a few days old answered wait with "was published -396.3 days ago";
 * with it 10 days ahead, releases 0.6 days old were "published 10.6 days ago" and answered proceed.
 *
 * Now a clock known to be wrong is said, and the age is neither judged nor printed: release_age is
 * unknown, with which way the clock is off and by about how much. Known two ways: the publish time
 * is later than "now" (by more than an hour), or the registries' own answers carried a time (their
 * Date header, read from the responses the check already received) more than an hour off the host's.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, clockSpanWords, hostClockSkew, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { nameCheckSignal } from "../tools/dependency-check-nearmiss.js";
import { pypiNameCheckSignal } from "../tools/dependency-check-nearmiss-pypi.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const NOW = new Date("2026-12-14T00:00:00Z");
const at = (daysFromNow: number, now = NOW) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
const live = () => new LiveIntelligence(new Database(":memory:"));

/** A negative age, however it is written: "-396.3 days", "-1 day". */
const NEGATIVE_AGE = /-\d+(?:\.\d+)? days?/;

const item = { ecosystem: "npm" as const, package: "fixture-recent", to: "3.1.0" };
const release = (publishedAt: string) => ({ version: "3.1.0", publishedAt }) as unknown as ReleaseRecord;
const noAdvisories: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "No known vulnerability affects 3.1.0.", effect: "proceed" };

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

describe("a publish time later than the host's clock is a clock problem, never a negative age", () => {
  it("published 396.3 days after `now`: unknown, the clock said to be behind by about that, no age stated (it was wait, \"-396.3 days ago\")", () => {
    const s = releaseAgeSignal(item, release(at(396.3)), noAdvisories, NOW);
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain(`The registry gives 3.1.0's publish time as ${at(396.3)}, about 396.3 days after this host's clock (2026-12-14T00:00:00.000Z)`);
    expect(s.evidence).toContain("the host clock is behind the registry's by at least that");
    expect(s.evidence).toContain("the age of 3.1.0 cannot be judged");
    expect(s.evidence).not.toMatch(NEGATIVE_AGE);
    expect(s.evidence).not.toMatch(/days? ago|clears the hold/);
    expect(s.value).toEqual({ published_at: at(396.3), host_clock: "behind", host_clock_off_by_days: 396.3 });
  });

  it("a few hours after `now` is said in hours", () => {
    const s = releaseAgeSignal(item, release(at(0.25)), noAdvisories, NOW);
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain("about 6 hours after this host's clock");
  });

  it("within an hour of `now` (clocks are never exactly equal) the age is 0 days and the hold applies", () => {
    const s = releaseAgeSignal(item, release(new Date(NOW.getTime() + 10 * 60_000).toISOString()), noAdvisories, NOW);
    expect(s.effect).toBe("wait");
    expect(s.evidence).toMatch(/^3\.1\.0 was published 0 days ago/);
    expect(JSON.stringify(s)).not.toMatch(NEGATIVE_AGE);
    expect((s.value as { days: number }).days).toBe(0);
  });

  it("the security-fix exception states no age either: unknown (it was proceed, \"published -396.3 days ago ... a security fix is not held back\")", () => {
    const fixes: Signal = { ...noAdvisories, value: { affecting_to: [], fixed_by_this_change: ["GHSA-high-0000-0021"] } };
    const s = releaseAgeSignal({ ...item, from: "3.0.0" }, release(at(396.3)), fixes, NOW);
    expect(s.effect).toBe("unknown");
    expect(s.evidence).not.toMatch(NEGATIVE_AGE);
  });

  it("a release past the hold on a right clock is judged as before", () => {
    const s = releaseAgeSignal(item, release(at(-10.6)), noAdvisories, NOW);
    expect(s).toMatchObject({ effect: "proceed", evidence: `3.1.0 was published 10.6 days ago (${at(-10.6)}).`, value: { days: 10.6 } });
  });

  it("dependency_check: the item is unknown, not wait, and no negative age is anywhere in the answer", async () => {
    const net: Net = emptyNet();
    net.npm["fixture-recent"] = npmDoc("fixture-recent", { "3.0.0": { at: at(-900) }, "3.1.0": { at: at(396.3) } });
    stubNet(net);
    const out = await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "fixture-recent", from: "3.0.0", to: "3.1.0" }] } as never, live(), { now: NOW });
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("about 396.3 days after this host's clock");
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
    expect(JSON.stringify(out)).not.toContain("days ago");
  });
});

describe("what the registries' answers say about the host's clock (their Date header)", () => {
  const W = Date.parse("2026-12-14T12:00:00Z");
  const headers = (date: number | null, age?: number) => new Headers({ ...(date === null ? {} : { date: new Date(date).toUTCString() }), ...(age === undefined ? {} : { age: String(age) }) });

  it("a host 10 days ahead of every answer is ahead by about 10 days", () => {
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY), W, 1000);
    noteServerClock("api.osv.dev", headers(W - 10 * DAY), W + 500, 1500);
    expect(hostClockSkew(W + 1000, 2000)).toEqual({ direction: "ahead", ms: 10 * DAY, host: "api.osv.dev" });
  });

  it("a host 2 days behind every answer is behind", () => {
    noteServerClock("pypi.org", headers(W + 2 * DAY), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "behind", ms: 2 * DAY, host: "pypi.org" });
  });

  it("a right clock is not called wrong: within the hour, a cached answer's old Date with its Age, a Date stamped at delivery with an Age", () => {
    noteServerClock("registry.npmjs.org", headers(W - 20 * 60_000), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
    clearHostClock();
    // proxy.golang.org, read on 2026-12-14: a Date 74 minutes old, Age: 4422.
    noteServerClock("proxy.golang.org", headers(W - 4422_000, 4422), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
    clearHostClock();
    // registry.npmjs.org: Date stamped when the cached answer is delivered, and an Age beside it.
    noteServerClock("registry.npmjs.org", headers(W, 7200), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("one stale Date with no Age does not outvote a fresh answer", () => {
    noteServerClock("proxy.golang.org", headers(W - 3 * DAY), W, 1000);
    noteServerClock("api.osv.dev", headers(W), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("only the registries and OSV.dev are listened to, and only a readable Date", () => {
    noteServerClock("localhost:11434", headers(W - 10 * DAY), W, 1000);
    noteServerClock("mirror.example.com", headers(W - 10 * DAY), W, 1000);
    noteServerClock("registry.npmjs.org", headers(null), W, 1000);
    noteServerClock("registry.npmjs.org", new Headers({ date: "not a date" }), W, 1000);
    noteServerClock("registry.npmjs.org", undefined, W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("a reading is dropped once the host's clock has been set (wall and monotonic time no longer agree)", () => {
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY), W, 1000);
    expect(hostClockSkew(W + 30_000, 31_000)?.direction).toBe("ahead");
    // The clock was put right: 10 days back, half a minute of running time later.
    expect(hostClockSkew(W - 10 * DAY + 30_000, 31_000)).toBeNull();
  });

  it("says a span in days, or in hours under a day", () => {
    expect([clockSpanWords(396.3 * DAY), clockSpanWords(DAY), clockSpanWords(2.5 * HOUR), clockSpanWords(HOUR)]).toEqual(["396.3 days", "1 day", "2.5 hours", "1 hour"]);
  });
});

describe("a host clock ahead of the registries': a young release is not answered proceed", () => {
  const PKG = "fixture-recent";
  /** The stubbed registries answer as servers whose clock reads `serverOffsetDays` from this host's. */
  function stubRegistries(serverOffsetDays: number, hostNow: Date): void {
    const net: Net = emptyNet();
    // 0.6 days old by the registry's clock when that is 10 days behind the host's: 10.6 days old by the host's.
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900, hostNow) }, "3.1.0": { at: at(-10.6, hostNow) } });
    net.osv.push(advisory("GHSA-lowx-0000-0022", "npm", "fixture-unrelated", "1.0.1", { severity: "LOW" }));
    stubNet(net);
    const routed = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const r = await routed(input, init);
      const headers = new Headers(r.headers);
      headers.set("date", new Date(Date.now() + serverOffsetDays * DAY).toUTCString());
      return new Response(r.body, { status: r.status, headers });
    });
  }
  const check = (hostNow: Date) => executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.1.0" }] } as never, live(), { now: hostNow });

  it("answers carried a time 10 days before the host's: unknown, the clock said to be ahead, no age stated (it was proceed, \"published 10.6 days ago\")", async () => {
    const hostNow = new Date();
    stubRegistries(-10, hostNow);
    const out = await check(hostNow);
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    const age = r.signals.find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("unknown");
    expect(age.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(age.evidence).toMatch(/^This host's clock \(\S+\) is about 10 days ahead of the time the registries' own answers carried \(their Date header; \S+ last\), so the age of 3\.1\.0 \(published \S+\) cannot be judged here: a release that looks past the 3-day hold on this clock may still be inside it\. Set the host's clock and ask again\.$/);
    expect(r.reason).toContain("is about 10 days ahead of the time the registries' own answers carried");
    expect(JSON.stringify(out)).not.toContain("days ago");
  });

  it("answers carried the host's own time: the same release is proceed, its age stated", async () => {
    const hostNow = new Date();
    stubRegistries(0, hostNow);
    const [r] = (await check(hostNow)).results;
    expect(r.verdict).toBe("proceed");
    expect(r.signals.find((s) => s.id === "release_age")!.evidence).toMatch(/^3\.1\.0 was published 10\.6 days ago/);
  });

  it("the signal: a clock known to be behind is said the same way, whatever the release's age looks like", () => {
    const s = releaseAgeSignal(item, release(at(-1)), noAdvisories, NOW, undefined, { direction: "behind", ms: 2 * DAY, host: "pypi.org" });
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toBe(`This host's clock (2026-12-14T00:00:00.000Z) is about 2 days behind the time the registries' own answers carried (their Date header; pypi.org last), so the age of 3.1.0 (published ${at(-1)}) cannot be judged here. Set the host's clock and ask again.`);
  });
});

describe("a near-miss name first published after the host's clock: no negative age", () => {
  it("npm: the date is said, the package counts as new, and nothing reads \"-396 days\" (it was \"it is -397 days old\")", () => {
    const s = nameCheckSignal({
      package: "expres",
      nearMiss: { of: "express", closeness: "one_edit" },
      downloads: { status: "ok", downloads: 12 },
      popularDownloads: { status: "ok", downloads: 40_000_000 },
      createdAt: at(396.3),
      installScripts: [],
      now: NOW,
    });
    expect(s.effect).toBe("avoid");
    expect(s.evidence).toContain(`its first publish is dated ${at(396.3)}, after this host's clock`);
    expect(s.evidence).toContain("it is new by its publish date");
    expect(JSON.stringify(s)).not.toMatch(NEGATIVE_AGE);
    expect(JSON.stringify(s)).not.toMatch(/-\d+ days? (old|ago)|"age_days":-/);
    expect((s.value as { age_days: number | null }).age_days).toBeNull();
  });

  it("PyPI: the same", () => {
    const index = { ecosystem: "PyPI", name: "numpi", createdAt: at(396.3), releases: { "0.0.1": { version: "0.0.1" } } } as unknown as PackageReleaseIndex;
    const s = pypiNameCheckSignal({ package: "numpi", nearMiss: { of: "numpy", closeness: "one_edit" }, index, now: NOW });
    expect(s.effect).toBe("avoid");
    expect(s.evidence).toContain("A near-miss name first published after this host's clock reads now");
    expect(JSON.stringify(s)).not.toMatch(NEGATIVE_AGE);
    expect((s.value as { age_days: number | null }).age_days).toBeNull();
  });

  it("a near-miss name with an ordinary first publish is worded as before", () => {
    const s = nameCheckSignal({ package: "expres", nearMiss: { of: "express", closeness: "one_edit" }, downloads: { status: "ok", downloads: 12 }, popularDownloads: undefined, createdAt: at(-5), installScripts: [], now: NOW });
    expect(s.evidence).toContain("it was first published 5 days ago");
    expect(s.evidence).toContain("it is 5 days old");
    expect((s.value as { age_days: number }).age_days).toBe(5);
  });
});
