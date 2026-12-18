// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-17: on a host whose clock is off, 6.7.2 answers `unknown` for every dated release,
 * whatever its age (a1214-release-age-host-clock.test.ts). That is safe, and stricter than what the
 * answers prove: a release published 400 days ago is past the 3-day hold whichever clock is right,
 * and on a VM or WSL2 clock that fell 5 hours behind after sleep every install was held until the
 * clock was set.
 *
 * The registries' own answers prove more than "the clock is off". A `Date` is never later than the
 * moment its answer was sent, so "host minus Date" is at most how far the host is ahead, and the
 * host's time minus that is a moment that has certainly passed. When two different hosts agree on it
 * (the less favourable of the two is taken, so one stray `Date` proves nothing), a release whose
 * age counted from that moment is the hold plus the clock tolerance or more is past the hold on
 * either clock. release_age then answers as it does on a right clock, states the age as "at least",
 * and says the clock is off. Everything not proven that way answers `unknown`, as in 6.7.2.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { CLOCK_TOLERANCE_MS, clearHostClock, hostClockSkew, noteServerClock, provablyPastHold, registriesNowAtLeast } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { ReleaseRecord } from "../live/release-metadata.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const MIN = 60_000;
const live = () => new LiveIntelligence(new Database(":memory:"));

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

describe("the latest moment the registries' own answers prove has passed (registriesNowAtLeast)", () => {
  const W = Date.parse("2026-12-17T12:00:00Z");
  /** `host` answered at host time `wall` with a `Date` of `serverTime`. */
  const note = (host: string, serverTime: number, wall = W) => noteServerClock(host, new Headers({ date: new Date(serverTime).toUTCString() }), wall, 1000);

  it("two hosts agree the host is 10 days ahead: 10 days before the host's time", () => {
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY);
  });

  it("two hosts agree the host is 5 hours behind: 5 hours after the host's time", () => {
    note("registry.npmjs.org", W + 5 * HOUR);
    note("api.osv.dev", W + 5 * HOUR);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W + 5 * HOUR);
  });

  it("it is given for the host time asked about, which need not be the time of asking", () => {
    note("registry.npmjs.org", W - 10 * DAY);
    note("pypi.org", W - 10 * DAY);
    expect(registriesNowAtLeast(W - 4_000, W + 2_000, 3000)).toBe(W - 4_000 - 10 * DAY);
  });

  it("the less favourable of the two hosts decides: the earlier proven time", () => {
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY - 20 * MIN);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY - 20 * MIN);
    clearHostClock();
    // Whichever of them answered first.
    note("api.osv.dev", W + 5 * HOUR - 20 * MIN);
    note("registry.npmjs.org", W + 5 * HOUR);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W + 5 * HOUR - 20 * MIN);
  });

  it("each host counts once, by its freshest answer", () => {
    note("registry.npmjs.org", W - 10 * DAY - 40 * MIN);
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY - 5 * MIN);
    note("api.osv.dev", W - 10 * DAY - 50 * MIN);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY - 5 * MIN);
  });

  it("one host alone proves nothing, however many of its answers agree", () => {
    for (let i = 0; i < 3; i++) note("registry.npmjs.org", W - 10 * DAY);
    expect(hostClockSkew(W, 1000)).toMatchObject({ direction: "ahead" });
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
  });

  it("two hosts more than the tolerance apart prove nothing; exactly the tolerance apart they do", () => {
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY - CLOCK_TOLERANCE_MS - 1000);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
    clearHostClock();
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY - CLOCK_TOLERANCE_MS);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY - CLOCK_TOLERANCE_MS);
  });

  it("one stray Date later than every other answer proves nothing, though two other hosts agree", () => {
    note("registry.npmjs.org", W - 10 * DAY);
    note("pypi.org", W - 10 * DAY);
    note("api.osv.dev", W + 2 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
  });

  it("no reading, a reading of a host that is not listened to, or one taken before the host's clock was set: nothing", () => {
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
    note("mirror.example.com", W - 10 * DAY);
    note("localhost:11434", W - 10 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
    note("registry.npmjs.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY);
    expect(registriesNowAtLeast(W + 30_000, W + 30_000, 31_000)).toBe(W + 30_000 - 10 * DAY);
    // The clock was put right, 10 days back: the readings taken under the wrong one are dropped.
    expect(registriesNowAtLeast(W - 10 * DAY + 30_000, W - 10 * DAY + 30_000, 31_000)).toBeNull();
  });

  it("each host's firmest answer is kept beside the last 8 of any host: after 20 answers of one host the other's still stands (it was gone after 8, and nothing was proven)", () => {
    note("api.osv.dev", W - 10 * DAY - 5 * MIN);
    note("api.osv.dev", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY - 9 * MIN);
    for (let i = 0; i < 20; i++) note("registry.npmjs.org", W - 10 * DAY - 2 * MIN);
    // What the clock is called is read from the last 8 alone, as before.
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 10 * DAY + 2 * MIN, host: "registry.npmjs.org" });
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY - 2 * MIN);
  });

  it("a kept answer is dropped once the host's clock has been set, and the next answer of that host takes its place", () => {
    // 5 hours behind: every answer is dated 5 hours after the host's clock.
    note("api.osv.dev", W + 5 * HOUR);
    for (let i = 0; i < 9; i++) note("registry.npmjs.org", W + 5 * HOUR);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W + 5 * HOUR);
    // The clock was put right, 5 hours on, half a minute of running time later: what was read under the wrong one proves nothing.
    const set = W + 5 * HOUR + 30_000;
    expect(registriesNowAtLeast(set, set, 31_000)).toBeNull();
    // One answer of OSV.dev, then nine of the registry: OSV.dev's is no longer among the last 8, and is the one kept for it.
    noteServerClock("api.osv.dev", new Headers({ date: new Date(set - 4 * MIN).toUTCString() }), set, 31_000);
    for (let i = 0; i < 9; i++) noteServerClock("registry.npmjs.org", new Headers({ date: new Date(set).toUTCString() }), set, 31_000);
    expect(hostClockSkew(set, 31_000)).toBeNull();
    expect(registriesNowAtLeast(set, set, 31_000)).toBe(set - 4 * MIN);
  });

  it("a stray Date that was kept goes on proving nothing: the two firmest hosts must agree", () => {
    note("api.osv.dev", W + 2 * DAY);
    for (let i = 0; i < 9; i++) note("registry.npmjs.org", W - 10 * DAY);
    note("pypi.org", W - 10 * DAY);
    note("api.osv.dev", W - 10 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
  });

  it("an answer's Age is not counted: only its Date is firm, so a cached answer makes the time earlier or proves nothing", () => {
    // A cache that forwards the origin's Date with Age (proxy.golang.org): 20 minutes old.
    noteServerClock("proxy.golang.org", new Headers({ date: new Date(W - 10 * DAY - 20 * MIN).toUTCString(), age: "1200" }), W, 1000);
    note("api.osv.dev", W - 10 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBe(W - 10 * DAY - 20 * MIN);
    clearHostClock();
    // 74 minutes old, as read on 2026-12-14: more than the tolerance from the fresh answer.
    noteServerClock("proxy.golang.org", new Headers({ date: new Date(W - 10 * DAY - 4422_000).toUTCString(), age: "4422" }), W, 1000);
    note("api.osv.dev", W - 10 * DAY);
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
  });
});

describe("past the hold whichever clock is right (provablyPastHold)", () => {
  const P = Date.parse("2026-12-01T00:00:00Z");

  it("the hold plus the clock tolerance, counted from the registries' time: exactly that is past it, a millisecond less is not", () => {
    expect(provablyPastHold(P, P + 3 * DAY + CLOCK_TOLERANCE_MS, 3)).toBe(true);
    expect(provablyPastHold(P, P + 3 * DAY + CLOCK_TOLERANCE_MS - 1, 3)).toBe(false);
  });

  it("3 days and 59 minutes is past 3 days and still not proven: the margin is the hour", () => {
    expect(CLOCK_TOLERANCE_MS).toBe(HOUR);
    expect(provablyPastHold(P, P + 3 * DAY + 59 * MIN, 3)).toBe(false);
    expect(provablyPastHold(P, P + 3 * DAY, 3)).toBe(false);
  });

  it("with no registries' time nothing is proven, and a release dated after it is not past anything", () => {
    expect(provablyPastHold(P, null, 3)).toBe(false);
    expect(provablyPastHold(P, P - 400 * DAY, 3)).toBe(false);
  });
});

describe("release_age, the signal: a release the registries' own time proves past the hold", () => {
  const NOW = new Date("2026-12-17T00:00:00Z");
  const at = (daysFromNow: number) => new Date(NOW.getTime() + daysFromNow * DAY).toISOString();
  const item = { ecosystem: "npm" as const, package: "fixture-recent", to: "3.1.0" };
  const release = (publishedAt: string) => ({ version: "3.1.0", publishedAt }) as unknown as ReleaseRecord;
  const noAdvisories: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "No known vulnerability affects 3.1.0.", effect: "proceed" };
  const AHEAD = { direction: "ahead", ms: 10 * DAY, host: "api.osv.dev" } as const;
  const BEHIND = { direction: "behind", ms: 5 * HOUR, host: "registry.npmjs.org" } as const;
  /** What 6.7.2 says of every dated release under a clock known to be off. */
  const notJudged = (clock: typeof AHEAD | typeof BEHIND, publishedAt: string) =>
    `This host's clock (2026-12-17T00:00:00.000Z) is about ${clock.direction === "ahead" ? "10 days ahead of" : "5 hours behind"} the time the registries' own answers carried (their Date header; ${clock.host} last), ` +
    `so the age of 3.1.0 (published ${publishedAt}) cannot be judged here${clock.direction === "ahead" ? ": a release that looks past the 3-day hold on this clock may still be inside it" : ""}. Set the host's clock and ask again.`;

  it("10 days ahead, 400.05 days old by this clock: proceed, \"at least 390 days\", the clock said (it was unknown, no age)", () => {
    const s = releaseAgeSignal(item, release(at(-400.05)), noAdvisories, NOW, undefined, AHEAD, NOW.getTime() - 10 * DAY);
    expect(s.effect).toBe("proceed");
    expect(s.evidence).toBe(
      `This host's clock (2026-12-17T00:00:00.000Z) is about 10 days ahead of the time the registries' own answers carried (their Date header; api.osv.dev last), ` +
        `so the age of 3.1.0 (published ${at(-400.05)}) was counted from the time two of their answers prove has passed instead: at least 390 days, past the 3-day hold whichever clock is right.`,
    );
    // The lower bound, the clock, and no age counted from the host's clock.
    expect(s.value).toEqual({ days_at_least: 390, published_at: at(-400.05), host_clock: "ahead", host_clock_off_by_days: 10 });
  });

  it("5 hours behind, 400 days old by this clock: proceed, \"at least 400.2 days\" (it was unknown)", () => {
    const s = releaseAgeSignal(item, release(at(-400)), noAdvisories, NOW, undefined, BEHIND, NOW.getTime() + 5 * HOUR);
    expect(s.effect).toBe("proceed");
    expect(s.evidence).toBe(
      `This host's clock (2026-12-17T00:00:00.000Z) is about 5 hours behind the time the registries' own answers carried (their Date header; registry.npmjs.org last), ` +
        `so the age of 3.1.0 (published ${at(-400)}) was counted from the time two of their answers prove has passed instead: at least 400.2 days, past the 3-day hold whichever clock is right.`,
    );
    expect(s.value).toEqual({ days_at_least: 400.2, published_at: at(-400), host_clock: "behind", host_clock_off_by_days: 0.2 });
  });

  it("the age said is rounded down, so \"at least\" stays true", () => {
    const s = releaseAgeSignal(item, release(at(-13.99)), noAdvisories, NOW, undefined, AHEAD, NOW.getTime() - 10 * DAY);
    expect(s.effect).toBe("proceed");
    expect(s.value).toMatchObject({ days_at_least: 3.9 });
    expect(s.evidence).toContain("at least 3.9 days, past the 3-day hold");
  });

  it("the boundary: counted from the registries' time, 3 days and 1 hour is past the hold and a second less is not judged", () => {
    const registriesNow = NOW.getTime() - 10 * DAY;
    const published = (ageAtLeast: number) => new Date(registriesNow - ageAtLeast).toISOString();
    const past = releaseAgeSignal(item, release(published(3 * DAY + HOUR)), noAdvisories, NOW, undefined, AHEAD, registriesNow);
    expect(past).toMatchObject({ effect: "proceed", value: { days_at_least: 3 } });
    expect(past.evidence).toContain("at least 3 days, past the 3-day hold whichever clock is right.");
    const inside = releaseAgeSignal(item, release(published(3 * DAY + HOUR - 1000)), noAdvisories, NOW, undefined, AHEAD, registriesNow);
    expect(inside.effect).toBe("unknown");
    expect(inside.evidence).toBe(notJudged(AHEAD, published(3 * DAY + HOUR - 1000)));
    expect(inside.value).toEqual({ published_at: published(3 * DAY + HOUR - 1000), host_clock: "ahead", host_clock_off_by_days: 10 });
  });

  it("not proven past the hold: unknown, in the words of 6.7.2, never wait and never proceed", () => {
    // 10.6 days old by this clock, 0.6 by the registries'.
    const young = releaseAgeSignal(item, release(at(-10.6)), noAdvisories, NOW, undefined, AHEAD, NOW.getTime() - 10 * DAY);
    expect(young.effect).toBe("unknown");
    expect(young.evidence).toBe(notJudged(AHEAD, at(-10.6)));
    expect(young.value).toEqual({ published_at: at(-10.6), host_clock: "ahead", host_clock_off_by_days: 10 });
    // 5 hours behind: 1 day 19 hours old by this clock, 2 days by the registries'.
    const two = releaseAgeSignal(item, release(at(-2 + 5 / 24)), noAdvisories, NOW, undefined, BEHIND, NOW.getTime() + 5 * HOUR);
    expect(two.effect).toBe("unknown");
    expect(two.evidence).toBe(notJudged(BEHIND, at(-2 + 5 / 24)));
  });

  it("a clock known to be off with no time two hosts agree on: unknown, as 6.7.2, however old the release", () => {
    for (const registriesNow of [null, undefined]) {
      const s = releaseAgeSignal(item, release(at(-400)), noAdvisories, NOW, undefined, AHEAD, registriesNow);
      expect(s.effect).toBe("unknown");
      expect(s.evidence).toBe(notJudged(AHEAD, at(-400)));
      expect(s.value).toEqual({ published_at: at(-400), host_clock: "ahead", host_clock_off_by_days: 10 });
    }
  });

  it("a clock nothing calls wrong: judged from the host's clock as before, whatever the registries' time", () => {
    for (const clock of [null, undefined]) {
      const s = releaseAgeSignal(item, release(at(-400)), noAdvisories, NOW, undefined, clock, NOW.getTime() - 30 * MIN);
      expect(s).toEqual({ id: "release_age", value: { days: 400, published_at: at(-400) }, evidence: `3.1.0 was published 400 days ago (${at(-400)}).`, effect: "proceed" });
    }
    // Inside the hold: wait, with the time it clears, as before.
    const young = releaseAgeSignal(item, release(at(-1)), noAdvisories, NOW, undefined, null, NOW.getTime() + 30 * MIN);
    expect(young).toMatchObject({ effect: "wait", value: { days: 1, hold_clears_at: at(2) } });
  });

  it("dated after this host's clock, on a host two hosts say is 30 days behind: 10 days old by their time is proceed, 1 day old is not judged, in the words of 6.7.2", () => {
    const BEHIND_30 = { direction: "behind", ms: 30 * DAY, host: "api.osv.dev" } as const;
    const registriesNow = NOW.getTime() + 30 * DAY;
    const old = releaseAgeSignal(item, release(at(19.95)), noAdvisories, NOW, undefined, BEHIND_30, registriesNow);
    expect(old.effect).toBe("proceed");
    expect(old.evidence).toBe(
      `This host's clock (2026-12-17T00:00:00.000Z) is about 30 days behind the time the registries' own answers carried (their Date header; api.osv.dev last), ` +
        `so the age of 3.1.0 (published ${at(19.95)}) was counted from the time two of their answers prove has passed instead: at least 10 days, past the 3-day hold whichever clock is right.`,
    );
    expect(old.value).toEqual({ days_at_least: 10, published_at: at(19.95), host_clock: "behind", host_clock_off_by_days: 30 });
    const young = releaseAgeSignal(item, release(at(29)), noAdvisories, NOW, undefined, BEHIND_30, registriesNow);
    expect(young.effect).toBe("unknown");
    expect(young.evidence).toBe(
      `The registry gives 3.1.0's publish time as ${at(29)}, about 29 days after this host's clock (2026-12-17T00:00:00.000Z): ` +
        "the host clock is behind the registry's by at least that (or the registry's date is wrong), so the age of 3.1.0 cannot be judged and nothing shows it is past the 3-day hold. Set the host's clock and ask again.",
    );
    expect(young.value).toEqual({ published_at: at(29), host_clock: "behind", host_clock_off_by_days: 29 });
  });

  it("dated after this host's clock with nothing said of the clock: unknown, as 6.7.2, whatever the registries' time", () => {
    const s = releaseAgeSignal(item, release(at(20)), noAdvisories, NOW, undefined, null, NOW.getTime() + 30 * DAY);
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain(`The registry gives 3.1.0's publish time as ${at(20)}, about 20 days after this host's clock`);
    expect(s.value).toEqual({ published_at: at(20), host_clock: "behind", host_clock_off_by_days: 20 });
  });
});

describe("dependency_check on a host whose clock two registries' answers say is off", () => {
  const PKG = "fixture-recent";
  /** One answer of `host` carried a time `offsetMs` from this host's (negative: the host is ahead). */
  const hostSays = (offsetMs: number, host: string) => noteServerClock(host, new Headers({ date: new Date(Date.now() + offsetMs).toUTCString() }));
  /** Two different hosts' answers carried it. */
  const registriesSay = (offsetMs: number) => ["registry.npmjs.org", "api.osv.dev"].forEach((host) => hostSays(offsetMs, host));
  /** fixture-recent 3.1.0 was published `ageMs` before `hostNow`, by the host's clock. */
  function published(ageMs: number, hostNow: Date): void {
    const net: Net = emptyNet();
    const iso = (ms: number) => new Date(hostNow.getTime() - ms).toISOString();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: iso(900 * DAY) }, "3.1.0": { at: iso(ageMs) } });
    net.osv.push(advisory("GHSA-lowx-0000-0022", "npm", "fixture-unrelated", "1.0.1", { severity: "LOW" }));
    stubNet(net);
  }
  const check = async (hostNow: Date) => {
    const out = await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.1.0" }] } as never, live(), { now: hostNow });
    const [r] = out.results;
    return { out, r, age: r.signals.find((s) => s.id === "release_age")! };
  };
  const NOT_JUDGED = /^This host's clock \(\S+\) is about [\d.]+ (?:days?|hours?) (?:ahead of|behind) the time the registries' own answers carried \(their Date header; \S+ last\), so the age of 3\.1\.0 \(published \S+\) cannot be judged here(?:: a release that looks past the 3-day hold on this clock may still be inside it)?\. Set the host's clock and ask again\.$/;

  it("5 hours behind: a release 400 days old is proceed, and the reason says the clock is behind and the age \"at least\" (it was unknown)", async () => {
    const hostNow = new Date();
    published(400 * DAY, hostNow);
    registriesSay(5 * HOUR);
    const { out, r, age } = await check(hostNow);
    expect(r.verdict).toBe("proceed");
    expect(age.effect).toBe("proceed");
    expect(age.value).toEqual({ days_at_least: 400.2, published_at: new Date(hostNow.getTime() - 400 * DAY).toISOString(), host_clock: "behind", host_clock_off_by_days: 0.2 });
    expect(age.evidence).toMatch(
      /^This host's clock \(\S+\) is about 5 hours behind the time the registries' own answers carried \(their Date header; api\.osv\.dev last\), so the age of 3\.1\.0 \(published \S+\) was counted from the time two of their answers prove has passed instead: at least 400\.2 days, past the 3-day hold whichever clock is right\.$/,
    );
    expect(r.reason).toBe(`No advisory, age, trust, script or new-dependency concern found. | release_age: ${age.evidence}`);
    // No age counted from the host's clock is anywhere in the answer.
    expect(JSON.stringify(out)).not.toMatch(/days ago|"days":/);
    // The default (concise) answer carries the same verdict and reason.
    const concise = shapeDependencyCheck(out as never, undefined).results[0] as { verdict: string; reason: string };
    expect(concise).toMatchObject({ verdict: "proceed", reason: r.reason });
  });

  it("5 hours behind: a release 2 days old by the registries' time is unknown, as 6.7.2", async () => {
    const hostNow = new Date();
    published(2 * DAY - 5 * HOUR, hostNow);
    registriesSay(5 * HOUR);
    const { out, r, age } = await check(hostNow);
    expect(r.verdict).toBe("unknown");
    expect(age.effect).toBe("unknown");
    expect(age.evidence).toMatch(NOT_JUDGED);
    expect(age.value).toEqual({ published_at: new Date(hostNow.getTime() - (2 * DAY - 5 * HOUR)).toISOString(), host_clock: "behind", host_clock_off_by_days: 0.2 });
    expect(r.reason).toContain("is about 5 hours behind the time the registries' own answers carried");
    expect(JSON.stringify(out)).not.toMatch(/days ago|at least|days_at_least/);
  });

  it("10 days ahead: a release 400 days old by this clock is proceed, \"at least 390 days\" (it was unknown)", async () => {
    const hostNow = new Date();
    published(400.05 * DAY, hostNow);
    registriesSay(-10 * DAY);
    const { out, r, age } = await check(hostNow);
    expect(r.verdict).toBe("proceed");
    expect(age.value).toMatchObject({ days_at_least: 390, host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(age.evidence).toContain("is about 10 days ahead of the time the registries' own answers carried");
    expect(age.evidence).toContain("was counted from the time two of their answers prove has passed instead: at least 390 days, past the 3-day hold whichever clock is right.");
    expect(r.reason).toContain("release_age: This host's clock (");
    expect(JSON.stringify(out)).not.toMatch(/days ago|"days":/);
  });

  it("10 days ahead: a release 10.6 days old by this clock (0.6 by the registries') stays unknown", async () => {
    const hostNow = new Date();
    published(10.6 * DAY, hostNow);
    registriesSay(-10 * DAY);
    const { out, r, age } = await check(hostNow);
    expect(r.verdict).toBe("unknown");
    expect(age.effect).toBe("unknown");
    expect(age.evidence).toMatch(NOT_JUDGED);
    expect(age.evidence).toContain("a release that looks past the 3-day hold on this clock may still be inside it");
    expect(JSON.stringify(out)).not.toMatch(/days ago|at least|days_at_least/);
  });

  it("10 days ahead: 13.5 days old by this clock (3.5 by the registries') is proceed", async () => {
    const hostNow = new Date();
    published(13.55 * DAY, hostNow);
    registriesSay(-10 * DAY);
    const { r, age } = await check(hostNow);
    expect(r.verdict).toBe("proceed");
    expect(age.value).toMatchObject({ days_at_least: 3.5, host_clock: "ahead" });
  });

  it("10 days ahead, the boundary: 3 days 1 hour 10 minutes by the registries' time is proceed; 3 days 50 minutes is unknown (past 3 days, inside the margin)", async () => {
    const hostNow = new Date();
    published(13 * DAY + HOUR + 10 * MIN, hostNow);
    registriesSay(-10 * DAY);
    const past = await check(hostNow);
    expect(past.r.verdict).toBe("proceed");
    expect(past.age.value).toMatchObject({ days_at_least: 3 });
    expect(past.age.evidence).toContain("at least 3 days, past the 3-day hold whichever clock is right.");

    vi.unstubAllGlobals();
    clearHostClock();
    const again = new Date();
    published(13 * DAY + 50 * MIN, again);
    registriesSay(-10 * DAY);
    const inside = await check(again);
    expect(inside.r.verdict).toBe("unknown");
    expect(inside.age.effect).toBe("unknown");
    expect(inside.age.evidence).toMatch(NOT_JUDGED);
  });

  it("only one host's answers say the time: nothing is proven, and a release 400 days old is unknown, as 6.7.2", async () => {
    const hostNow = new Date();
    published(400 * DAY, hostNow);
    hostSays(-10 * DAY, "registry.npmjs.org");
    hostSays(-10 * DAY, "registry.npmjs.org");
    const { out, r, age } = await check(hostNow);
    expect(r.verdict).toBe("unknown");
    expect(age.effect).toBe("unknown");
    expect(age.evidence).toMatch(NOT_JUDGED);
    expect(age.value).toEqual({ published_at: new Date(hostNow.getTime() - 400 * DAY).toISOString(), host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(JSON.stringify(out)).not.toMatch(/days ago|at least|days_at_least/);
  });

  it("two hosts more than an hour apart: nothing is proven, and a release 400 days old is unknown, as 6.7.2", async () => {
    const hostNow = new Date();
    published(400 * DAY, hostNow);
    hostSays(-10 * DAY, "registry.npmjs.org");
    hostSays(-10 * DAY - 2 * HOUR, "api.osv.dev");
    const { r, age } = await check(hostNow);
    expect(r.verdict).toBe("unknown");
    expect(age.effect).toBe("unknown");
    expect(age.evidence).toMatch(NOT_JUDGED);
    expect(age.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 10 });
  });

  it("dated after this host's clock on a host two hosts say is 30 days behind: 10 days old by their time is proceed; 1 day old is unknown, in the words of 6.7.2", async () => {
    const hostNow = new Date();
    published(-19.95 * DAY, hostNow);
    registriesSay(30 * DAY);
    const old = await check(hostNow);
    expect(old.r.verdict).toBe("proceed");
    expect(old.age.value).toMatchObject({ days_at_least: 10, host_clock: "behind", host_clock_off_by_days: 30 });
    expect(old.age.evidence).toContain("is about 30 days behind the time the registries' own answers carried");

    vi.unstubAllGlobals();
    clearHostClock();
    const again = new Date();
    published(-29 * DAY, again);
    registriesSay(30 * DAY);
    const young = await check(again);
    expect(young.r.verdict).toBe("unknown");
    expect(young.age.evidence).toMatch(/^The registry gives 3\.1\.0's publish time as \S+, about 29 days after this host's clock \(\S+\): the host clock is behind the registry's by at least that \(or the registry's date is wrong\), so the age of 3\.1\.0 cannot be judged and nothing shows it is past the 3-day hold\. Set the host's clock and ask again\.$/);
    expect(young.age.value).toMatchObject({ host_clock: "behind", host_clock_off_by_days: 29 });
  });

  it("a release dated after this host's clock, two hosts saying the clock is right: unknown, as 6.7.2", async () => {
    const hostNow = new Date();
    published(-2 * HOUR, hostNow);
    registriesSay(0);
    const { r, age } = await check(hostNow);
    expect(r.verdict).toBe("unknown");
    expect(age.evidence).toMatch(/^The registry gives 3\.1\.0's publish time as \S+, about 2 hours after this host's clock/);
    expect(age.value).toMatchObject({ host_clock: "behind", host_clock_off_by_days: 0.1 });
  });

  it("two hosts say the clock is right: the answer is the one 6.7.2 gives, the age counted from the host's clock", async () => {
    const hostNow = new Date();
    published(400 * DAY, hostNow);
    registriesSay(0);
    const { r, age } = await check(hostNow);
    expect(r.verdict).toBe("proceed");
    expect(r.reason).toBe("No advisory, age, trust, script or new-dependency concern found.");
    expect(age).toEqual({ id: "release_age", value: { days: 400, published_at: new Date(hostNow.getTime() - 400 * DAY).toISOString() }, evidence: `3.1.0 was published 400 days ago (${new Date(hostNow.getTime() - 400 * DAY).toISOString()}).`, effect: "proceed" });
    // And 30 minutes off is inside the tolerance: still the host's clock, and a young release is wait.
    vi.unstubAllGlobals();
    clearHostClock();
    const again = new Date();
    published(1 * DAY, again);
    registriesSay(30 * MIN);
    const young = await check(again);
    expect(young.r.verdict).toBe("wait");
    expect(young.age.value).toMatchObject({ days: 1 });
  });

  it("the time is read from the answers of the call itself: every answer dated 10 days before the host, a release 400 days old is proceed", async () => {
    const hostNow = new Date();
    published(400.05 * DAY, hostNow);
    const routed = globalThis.fetch;
    const hosts = new Set<string>();
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const answer = await routed(input, init);
      const headers = new Headers(answer.headers);
      headers.set("date", new Date(Date.now() - 10 * DAY).toUTCString());
      hosts.add(new URL(String(input)).host);
      return new Response(answer.body, { status: answer.status, headers });
    });
    const { r, age } = await check(hostNow);
    expect([...hosts].sort()).toEqual(["api.osv.dev", "registry.npmjs.org"]);
    expect(r.verdict).toBe("proceed");
    expect(age.value).toMatchObject({ days_at_least: 390, host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(r.reason).toContain("at least 390 days, past the 3-day hold whichever clock is right.");
  });

  it("a call that ends with 8 answers of one host: a release 400 days old that adds 10 new dependencies is proceed (it was unknown: the other host's answer was no longer among the last 8)", async () => {
    const hostNow = new Date();
    const iso = (days: number) => new Date(hostNow.getTime() - days * DAY).toISOString();
    const added = Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`fixture-added-${i}`, "^1.0.0"]));
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: iso(900) }, "3.1.0": { at: iso(400.05), dependencies: added } });
    for (const name of Object.keys(added)) net.npm[name] = npmDoc(name, { "1.0.0": { at: iso(800) } });
    stubNet(net);
    const routed = globalThis.fetch;
    const hosts: string[] = [];
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const answer = await routed(input, init);
      const headers = new Headers(answer.headers);
      headers.set("date", new Date(Date.now() - 10 * DAY).toUTCString());
      hosts.push(new URL(String(input)).host);
      return new Response(answer.body, { status: answer.status, headers });
    });
    const { r, age } = await check(hostNow);
    // Both hosts answered in this call; the first-publish dates of the new dependencies were read last, all from the registry.
    expect(new Set(hosts)).toEqual(new Set(["api.osv.dev", "registry.npmjs.org"]));
    expect(new Set(hosts.slice(-8))).toEqual(new Set(["registry.npmjs.org"]));
    expect(r.verdict).toBe("proceed");
    expect(age.value).toMatchObject({ days_at_least: 390, host_clock: "ahead", host_clock_off_by_days: 10 });
  });
});
