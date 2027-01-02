// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-17: a near-miss name on a host whose clock is off, when its release is proven past the hold.
 *
 * With the clock known to be off, the name check of a new dependency one slip from a popular
 * package states and judges no age (a1214-host-clock-name-check.test.ts): it answers `review` where
 * a right clock answers `avoid` for a name under 30 days old that nobody installs. In 6.7.2 that
 * item was still `unknown`, because its release's age was not judged either, and the guard hook
 * holds `unknown` and lets `review` through.
 *
 * A release the registries' own time proves past the 3-day hold now answers proceed under such a
 * clock (a1217-clock-proven-age.test.ts). Past the hold says nothing of the 30 days the name check
 * needs, so for an item whose name check withheld an age the release's age is not judged from the
 * registries' time: the item answers as 6.7.2 answers it. Without this, expres, 5 days old with 12
 * downloads a week, answered `review` on a host 5 hours behind and `avoid` on a right clock.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const at = (daysFromNow: number, now: Date) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
const live = () => new LiveIntelligence(new Database(":memory:"));
/** Two different hosts' answers carried a time `offsetMs` from this host's (negative: the host is ahead). */
const registriesSay = (offsetMs: number, hosts: string[]) => hosts.forEach((host) => noteServerClock(host, new Headers({ date: new Date(Date.now() + offsetMs).toUTCString() })));
/** An age counted from the host's clock or from the registries', however an answer writes one. */
const AGE = /\d+ days? (?:ago|old)|"age_days":\d|at least [\d.]+ days|days_at_least/;
const NOT_JUDGED = /^This host's clock \(\S+\) is about [\d.]+ (?:days?|hours?) (?:ahead of|behind) the time the registries' own answers carried \(their Date header; \S+ last\), so the age of \S+ \(published \S+\) cannot be judged here(?:: a release that looks past the 3-day hold on this clock may still be inside it)?\. Set the host's clock and ask again\.$/;

/** api.npmjs.org answers last week's downloads for these names; every other host as `stubNet` has it. */
function withDownloads(counts: Record<string, number>): void {
  const inner = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      if (u.hostname !== "api.npmjs.org") return inner(input, init);
      const names = decodeURIComponent(u.pathname.split("/").pop()!).split(",");
      const one = (n: string) => (Object.hasOwn(counts, n) ? { downloads: counts[n], package: n } : null);
      const body = names.length === 1 ? one(names[0]) : Object.fromEntries(names.map((n) => [n, one(n)]));
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    }),
  );
}
type Result = Awaited<ReturnType<typeof executeDependencyCheck>>["results"][number];
const signal = (r: Result, id: string) => r.signals.find((s) => s.id === id) as { value: Record<string, unknown>; effect: string; evidence: string };
const check = async (item: unknown, now: Date) => executeDependencyCheck(noDb, { items: [item] } as never, live(), { now });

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

describe("npm: a near-miss name whose age the clock withheld, its release proven past the hold", () => {
  const NPM_HOSTS = ["registry.npmjs.org", "api.osv.dev"];
  function expres(hostNow: Date, publishedDays: number): void {
    const net: Net = emptyNet();
    net.npm.expres = npmDoc("expres", { "1.0.0": { at: at(publishedDays, hostNow) } });
    stubNet(net);
    withDownloads({ expres: 12, express: 195_000_000 });
  }

  it("5 hours behind: expres, first published 5 days ago, is unknown as 6.7.2, never review; a right clock answers avoid", async () => {
    const hostNow = new Date();
    expres(hostNow, -5);
    registriesSay(5 * HOUR, NPM_HOSTS);
    const out = await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow);
    const r = out.results[0];
    expect(signal(r, "name_check")).toMatchObject({ effect: "review", value: { near_miss_of: "express", weekly_downloads: 12, age_days: null, host_clock: "behind" } });
    expect(signal(r, "name_check").evidence).toContain("and its age was not judged: this host's clock (");
    expect(signal(r, "release_age").effect).toBe("unknown");
    expect(signal(r, "release_age").evidence).toMatch(NOT_JUDGED);
    expect(signal(r, "release_age").value).toEqual({ published_at: at(-5, hostNow), host_clock: "behind", host_clock_off_by_days: 0.2 });
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Did you mean express?");
    expect(JSON.stringify(out)).not.toMatch(AGE);

    vi.unstubAllGlobals();
    clearHostClock();
    clearNpmDownloadsMemo();
    expres(hostNow, -5);
    registriesSay(0, NPM_HOSTS);
    const right = (await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow)).results[0];
    expect(right.verdict).toBe("avoid");
    expect(signal(right, "name_check")).toMatchObject({ effect: "avoid", value: { age_days: 5 } });
    expect(signal(right, "name_check").evidence).toContain("it is 5 days old");
  });

  it("10 days ahead: expres, first published 420 days ago by this clock, is unknown as 6.7.2", async () => {
    const hostNow = new Date();
    expres(hostNow, -420);
    registriesSay(-10 * DAY, NPM_HOSTS);
    const out = await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow);
    const r = out.results[0];
    expect(signal(r, "name_check")).toMatchObject({ effect: "review", value: { age_days: null, host_clock: "ahead" } });
    expect(signal(r, "release_age").effect).toBe("unknown");
    expect(signal(r, "release_age").evidence).toMatch(NOT_JUDGED);
    expect(r.verdict).toBe("unknown");
    expect(JSON.stringify(out)).not.toMatch(AGE);
  });

  it("a name that is no near-miss is not held to this: its release proven past the hold is proceed", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.npm["fixture-recent"] = npmDoc("fixture-recent", { "1.0.0": { at: at(-5, hostNow) } });
    stubNet(net);
    registriesSay(5 * HOUR, NPM_HOSTS);
    const r = (await check({ ecosystem: "npm", package: "fixture-recent", to: "1.0.0" }, hostNow)).results[0];
    expect(r.signals.some((s) => s.id === "name_check")).toBe(false);
    expect(r.verdict).toBe("proceed");
    expect(signal(r, "release_age").value).toMatchObject({ days_at_least: 5.2, host_clock: "behind" });
  });
});

describe("PyPI: a near-miss name whose age the clock withheld, its release proven past the hold", () => {
  it("5 hours behind: numpi, first published 5 days ago with one release, is unknown as 6.7.2, never review; a right clock answers avoid", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.pypi.numpi = { releases: { "0.1.0": [{ upload_time_iso_8601: at(-5, hostNow) }] }, requires: { "0.1.0": null } };
    stubNet(net);
    registriesSay(5 * HOUR, ["pypi.org", "api.osv.dev"]);
    const out = await check({ ecosystem: "PyPI", package: "numpi", to: "0.1.0" }, hostNow);
    const r = out.results[0];
    expect(signal(r, "name_check")).toMatchObject({ effect: "review", value: { near_miss_of: "numpy", age_days: null, host_clock: "behind", releases: 1 } });
    expect(signal(r, "release_age").effect).toBe("unknown");
    expect(signal(r, "release_age").evidence).toMatch(NOT_JUDGED);
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Did you mean numpy?");
    expect(JSON.stringify(out)).not.toMatch(AGE);

    vi.unstubAllGlobals();
    clearHostClock();
    stubNet(net);
    registriesSay(0, ["pypi.org", "api.osv.dev"]);
    const right = (await check({ ecosystem: "PyPI", package: "numpi", to: "0.1.0" }, hostNow)).results[0];
    expect(right.verdict).toBe("avoid");
    expect(signal(right, "name_check").evidence).toContain("A near-miss name 5 days old");
  });
});
