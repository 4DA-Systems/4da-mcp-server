// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's one ruling (dependency-check-hold.ts) is decided on facts that several
 * stages of a check gather: what the releases that may take a young `to`'s place hold or require
 * (examined for an exact `to`, `latest` and a constraint alike), their Go publish dates, and, on
 * PyPI, never by naming the installed version to the registry. One test per wire, so that cutting
 * any of them fails here. Also: a young release named as the alternative outside a range says it is
 * inside the hold (the random histories of a1220-hold-rule-oracle.test.ts found it said nothing).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age")!;

describe("the releases that may stand in are examined however `to` is asked", () => {
  beforeEach(() => {
    // 1.0.0 affected (fixed in 1.0.5). 1.0.5 and 1.0.6, past the hold, each exact-pin `heldep` 1.0.0 (high);
    // 2.0.0 is half a day old and holds nothing. Examined, they hold an affected dependency 2.0.0 does not:
    // under v3 that never makes them worse (review 6, R6-1), so they hold 2.0.0 back and are not named, for
    // that reason (unexamined, the reason would be "was not examined"). 2.0.0 is no named fix either (the
    // record names 1.0.5). Up to v3 this was proceed, "examined, worse, and the young fix is let through".
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.5": { at: daysAgo(200), dependencies: { heldep: "1.0.0" } },
      "1.0.6": { at: daysAgo(100), dependencies: { heldep: "1.0.0" } },
      "2.0.0": { at: daysAgo(0.5) },
    });
    net.npm.heldep = npmDoc("heldep", { "1.0.0": { at: daysAgo(900) }, "1.0.1": { at: daysAgo(800) } });
    net.osv = [advisory("GHSA-wire-0000-0001", "npm", "fixpkg", "1.0.5", { severity: "HIGH" }), advisory("GHSA-wire-0000-0002", "npm", "heldep", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
  });

  it.each(["2.0.0", "latest", "2.x", "^2.0.0", ">=1.0.0"])("asked as %s: examined, they hold 2.0.0 back for what they hold, and are not named", async (to) => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to });
    expect(r.to).toBe("2.0.0");
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(ageOf(r).evidence).toContain("2 other releases of fixpkg that are past the hold are not shown worse than 2.0.0, and none can be named in its place (2 of them hold or require an affected dependency that 2.0.0 does not");
  });
});

describe("PyPI: the installed version is never named to the registry for the ruling", () => {
  it("what it requires is not asked; it stays unknown, and holds the young release", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(100) }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "1.0.4": [], "1.0.5": [] },
    };
    net.osv = [];
    stubNet(net);
    const r = await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.5" });
    expect(r.verdict).toBe("wait");
    // 1.0.4 is asked about (a release that may stand in); 1.0.0, the installed version, is not.
    expect(net.requests.some((q) => q.includes("/pypi/fixpy/1.0.4/json"))).toBe(true);
    expect(net.requests.some((q) => q.includes("/pypi/fixpy/1.0.0/json"))).toBe(false);
    expect(ageOf(r).evidence).toContain("1.0.4 on 1.0.5's line (==1.0.*), past the hold, has no advisory or affected dependency that 1.0.5 is known to be free of");
  });
});

describe("Go: a release on another line below `to` is dated before the ruling, for a constraint too", () => {
  it.each(["v1.0.1", "v1", "latest"])("asked as %s: the settled v0 release stands in, named", async (to) => {
    // v0.9.0 affected (fixed v0.9.1); v0.9.5, 100 days old, clean; v1.0.0 affected by a v1-only advisory; v1.0.1 half a day old.
    net.go["example.com/fixmod"] = {
      info: { "v0.9.0": daysAgo(400), "v0.9.5": daysAgo(100), "v1.0.0": daysAgo(50), "v1.0.1": daysAgo(0.5) },
      mods: { "*": "module example.com/fixmod\n\ngo 1.21\n" },
    };
    net.osv = [
      advisory("GO-2026-0101", "Go", "example.com/fixmod", "0.9.1", { severity: "HIGH" }),
      advisory("GO-2026-0102", "Go", "example.com/fixmod", "1.0.1", { severity: "HIGH", introduced: "1.0.0" }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "Go", package: "example.com/fixmod", from: "v0.9.0", to });
    expect(r).toMatchObject({ to: "v1.0.1", verdict: "wait" });
    // v1.0.1 is the fix GO-2026-0102 names, but not for v0.9.0 (GO-2026-0101 names v0.9.1): no named fix with this `from`.
    expect(ageOf(r).evidence).toContain("v0.9.5 on another line (v0), below v1.0.1, past the hold, has no advisory or affected dependency that v1.0.1 is known to be free of, so it can be written instead.");
    expect(net.requests.some((q) => q.endsWith("/@v/v0.9.5.info"))).toBe(true);
  });
});

describe("a young release named as the alternative outside a range", () => {
  it("is listed in too_new and said to be inside the hold, and a check of it alone is not contradicted", async () => {
    // Every 1.x release is affected (high, no fix on 1.x); 2.0.0, the only clean release, is a day old.
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "2.0.0": { at: daysAgo(1) } });
    net.osv = [advisory("GHSA-wire-0000-0003", "npm", "fixpkg", "2.0.0", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "^1.0.0" });
    expect(r.verdict).toBe("avoid");
    expect(r.range_check).toMatchObject({ newest_safe_outside_range: "2.0.0", too_new: ["2.0.0"] });
    expect(r.range_check.too_new_note).toContain("2.0.0, the newest safe release outside it, was published under 3 days ago, inside the release hold, and no settled one outside it can take its place: check it with dependency_check before writing it");
    expect(r.reason).toContain("Newest safe release outside it: 2.0.0 (inside the 3-day release hold: check it with dependency_check before writing it).");
  });

  it("a settled one is named as before, with nothing said of its age", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "2.0.0": { at: daysAgo(10) } });
    net.osv = [advisory("GHSA-wire-0000-0003", "npm", "fixpkg", "2.0.0", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "^1.0.0" });
    expect(r.range_check.newest_safe_outside_range).toBe("2.0.0");
    expect(r.range_check.too_new).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: 2.0.0.");
  });
});
