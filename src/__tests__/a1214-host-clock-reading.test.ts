// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R5, R6 and R4: how the host's clock is read from the registries' answers.
 *
 * R5. The host was called ahead only when EVERY recent reading put it ahead even at `Date + Age`.
 *     One answer with a large `Age` (an honest cached answer days old, or a header a cache got
 *     wrong) then hid a clock 10 days ahead for as long as it stayed among the last 8 readings,
 *     and a release 0.6 days old answered proceed, "published 10.6 days ago".
 * R6. `Date` was read with Date.parse, which reads the asctime form ("Sun Nov  6 08:49:37 1994",
 *     UTC by definition) as this host's local time: a right clock was "wrong" by the UTC offset.
 * R4. Every recent answer replaying an old `Date` with no `Age` reads as a host that far ahead.
 *     Nothing in the headers tells the two apart, so that stays an alarm (unknown, never proceed).
 *
 * Now: "host minus Date" is at most how far the host is ahead, whatever a cache did, so its
 * minimum is a firm upper bound; the host is ahead when that bound and the best lower bound
 * (the largest "host minus Date minus Age", capped at the upper bound) are both over the hour.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, hostClockSkew, noteServerClock, readHttpDate } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const W = Date.parse("2026-12-14T12:00:00Z");
const headers = (date: number | string, age?: number | string) => new Headers({ date: typeof date === "number" ? new Date(date).toUTCString() : date, ...(age === undefined ? {} : { age: String(age) }) });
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

describe("R5: one reading with a large Age does not hide a clock that is ahead", () => {
  it("a host 10 days ahead, one answer carrying Age of 30 days among the others: ahead by about 10 days (it was not called wrong)", () => {
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY), W, 1000);
    noteServerClock("pypi.org", headers(W - 10 * DAY, 30 * 86_400), W, 1000);
    noteServerClock("api.osv.dev", headers(W - 10 * DAY), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 10 * DAY, host: "api.osv.dev" });
  });

  it("the large Age read last, or first, or alone beside one other: still ahead", () => {
    noteServerClock("pypi.org", headers(W - 10 * DAY, 999_999_999), W, 1000);
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY, 120), W, 1000);
    expect(hostClockSkew(W, 1000)).toMatchObject({ direction: "ahead", ms: 10 * DAY - 120_000 });
    noteServerClock("proxy.golang.org", headers(W - 10 * DAY, 999_999_999), W, 1000);
    expect(hostClockSkew(W, 1000)).toMatchObject({ direction: "ahead", ms: 10 * DAY - 120_000 });
  });

  it("an honest cached answer (old Date, Age that accounts for it) beside a host that is ahead: ahead by what the fresh answers say", () => {
    // A cache that follows RFC 9111: the origin's Date from 2 days before the (true) present, and Age for those 2 days.
    noteServerClock("proxy.golang.org", headers(W - 12 * DAY, 2 * 86_400), W, 1000);
    noteServerClock("api.osv.dev", headers(W - 10 * DAY), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 10 * DAY, host: "api.osv.dev" });
  });

  it("only readings whose Age covers the whole gap: not called wrong (nothing says the host is ahead)", () => {
    noteServerClock("pypi.org", headers(W - 2 * DAY, 2 * 86_400), W, 1000);
    noteServerClock("proxy.golang.org", headers(W - 4422_000, 4422), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("the amount said never exceeds what the freshest Date allows", () => {
    // A cache whose Age understates: the Date is 3 days old with Age 60; a fresh answer says 2 hours.
    noteServerClock("proxy.golang.org", headers(W - 3 * DAY, 60), W, 1000);
    noteServerClock("registry.npmjs.org", headers(W - 2 * HOUR), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 2 * HOUR, host: "registry.npmjs.org" });
  });

  it("dependency_check on a host 10 days ahead, OSV.dev's answers carrying a large Age: unknown, the clock said (it was proceed, \"published 10.6 days ago\")", async () => {
    const PKG = "fixture-recent";
    const hostNow = new Date();
    const at = (days: number) => new Date(hostNow.getTime() + days * DAY).toISOString();
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900) }, "3.1.0": { at: at(-10.6) } });
    net.osv.push(advisory("GHSA-lowx-0000-0022", "npm", "fixture-unrelated", "1.0.1", { severity: "LOW" }));
    stubNet(net);
    const routed = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const r = await routed(input, init);
      const h = new Headers(r.headers);
      h.set("date", new Date(Date.now() - 10 * DAY).toUTCString());
      if (new URL(String(input)).host === "api.osv.dev") h.set("age", String(30 * 86_400));
      return new Response(r.body, { status: r.status, headers: h });
    });
    const out = await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.1.0" }] } as never, live(), { now: hostNow });
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    const age = r.signals.find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("unknown");
    expect(age.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(JSON.stringify(out)).not.toContain("10.6 days ago");
  });
});

describe("a right clock is still not called wrong", () => {
  it("a fresh answer beside any number of stale or aged ones", () => {
    noteServerClock("proxy.golang.org", headers(W - 3 * DAY), W, 1000);
    noteServerClock("pypi.org", headers(W - 2 * DAY, 60), W, 1000);
    noteServerClock("proxy.golang.org", headers(W - 4422_000, 4422), W, 1000);
    noteServerClock("registry.npmjs.org", headers(W, 7200), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("a Date stamped at delivery with a large Age, alone", () => {
    noteServerClock("registry.npmjs.org", headers(W - 5_000, 30 * 86_400), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("behind is judged as before: every reading must put the host behind", () => {
    noteServerClock("pypi.org", headers(W + 2 * DAY), W, 1000);
    noteServerClock("api.osv.dev", headers(W + 2 * DAY, 600), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "behind", ms: 2 * DAY, host: "api.osv.dev" });
    noteServerClock("proxy.golang.org", headers(W), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });
});

describe("R4: answers that replay an old Date with no Age (stated, not solved)", () => {
  it("every recent answer 2 hours stale with no Age reads as a host 2 hours ahead: the age is not judged (unknown), which is the safe side", () => {
    for (let i = 0; i < 3; i++) noteServerClock("proxy.golang.org", headers(W - 2 * HOUR), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 2 * HOUR, host: "proxy.golang.org" });
  });

  it("one fresh answer ends it", () => {
    for (let i = 0; i < 3; i++) noteServerClock("proxy.golang.org", headers(W - 2 * HOUR), W, 1000);
    noteServerClock("api.osv.dev", headers(W - 30_000), W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("the cost of R5's fix, pinned: every recent Date over an hour old, one of them with no Age, reads as ahead (before, the aged one cleared it)", () => {
    noteServerClock("proxy.golang.org", headers(W - 4422_000, 4422), W, 1000);
    noteServerClock("proxy.golang.org", headers(W - 2 * HOUR), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 4422_000, host: "proxy.golang.org" });
  });
});

describe("R6: Date is an HTTP-date in UTC, whatever this host's time zone", () => {
  it("reads IMF-fixdate", () => {
    expect(readHttpDate("Sun, 06 Nov 1994 08:49:37 GMT")).toBe(Date.UTC(1994, 10, 6, 8, 49, 37));
    expect(readHttpDate("  Mon, 14 Dec 2026 12:00:00 GMT ")).toBe(W);
    expect(readHttpDate(new Date(W).toUTCString())).toBe(W);
  });

  it("reads the asctime form as UTC (it carries no zone)", () => {
    expect(readHttpDate("Sun Nov  6 08:49:37 1994")).toBe(Date.UTC(1994, 10, 6, 8, 49, 37));
    expect(readHttpDate("Mon Dec 14 12:00:00 2026")).toBe(W);
  });

  it.each([
    ["RFC 850, two-digit year", "Sunday, 06-Nov-94 08:49:37 GMT"],
    ["ISO 8601", "2026-12-14T12:00:00Z"],
    ["ISO 8601 with no zone", "2026-12-14T12:00:00"],
    ["a zone other than GMT", "Mon, 14 Dec 2026 12:00:00 +1000"],
    ["a named zone", "Mon, 14 Dec 2026 12:00:00 EST"],
    ["no zone", "Mon, 14 Dec 2026 12:00:00"],
    ["a number", "1797249600"],
    ["a day the month does not have", "Mon, 31 Nov 2026 12:00:00 GMT"],
    ["hour 24", "Mon, 14 Dec 2026 24:00:00 GMT"],
    ["words", "not a date"],
    ["nothing", ""],
  ])("no reading from %s", (_name, value) => {
    expect(readHttpDate(value)).toBeNull();
    noteServerClock("registry.npmjs.org", new Headers(value ? { date: value } : {}), W + 10 * DAY, 1000);
    expect(hostClockSkew(W + 10 * DAY, 1000)).toBeNull();
  });

  it.each(["Australia/Brisbane", "America/Los_Angeles", "Asia/Kolkata"])("an asctime Date on a host in %s with a right clock: not called wrong (it was, by the UTC offset)", (zone) => {
    const before = process.env.TZ;
    process.env.TZ = zone;
    try {
      // The zone took effect in this process: local noon is not UTC noon.
      expect(new Date(2026, 11, 14, 12).getTime()).not.toBe(W);
      noteServerClock("registry.npmjs.org", headers("Mon Dec 14 12:00:00 2026"), W, 1000);
      expect(hostClockSkew(W, 1000)).toBeNull();
      clearHostClock();
      // And a clock that is wrong is still seen through it.
      noteServerClock("registry.npmjs.org", headers("Mon Dec 14 12:00:00 2026"), W + 10 * DAY, 1000);
      expect(hostClockSkew(W + 10 * DAY, 1000)).toEqual({ direction: "ahead", ms: 10 * DAY, host: "registry.npmjs.org" });
    } finally {
      if (before === undefined) delete process.env.TZ;
      else process.env.TZ = before;
    }
  });

  it("Age is whole seconds or nothing: a malformed Age is read as none", () => {
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY, "-5"), W, 1000);
    noteServerClock("registry.npmjs.org", headers(W - 10 * DAY, "1e9"), W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "ahead", ms: 10 * DAY, host: "registry.npmjs.org" });
  });
});
