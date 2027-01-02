// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-2 (a weakness of the rule as written, not of its code). Before the fix:
 * 1.0.5 and 2.0.0, with and without `from` 1.0.3, answered proceed beside the named fix 1.0.4.
 *
 * "Declared clear"
 * is any release at or above the record's `fixed`, so in the days after a maintainer publishes a
 * security fix, EVERY later release a stolen token publishes is let through as well.
 *
 * The record of GHSA-fix2 names 1.0.4. 1.0.4 (the maintainer's fix) and 1.0.5 / 2.0.0 (published hours
 * later by someone else) are all inside the hold; 1.0.0 to 1.0.3 are settled and affected. The rule
 * lets 1.0.5 and 2.0.0 through exactly as it lets 1.0.4 through: young releases never stand in, so a
 * lower young release that the record itself names as the fix never holds a higher one back.
 * a1220-security-fix-settled.test.ts ("the exact fix %s is not held back", 1.0.4 and 1.0.5) asserted
 * the opposite on purpose; v3 (dependency-check-hold.ts L1) decides as this test does, and that test
 * now holds 1.0.5.
 *
 * Correct behaviour asserted: a young release above a young release the record names as the fix (and
 * no worse) waits and names that fix; only the named fix is let through.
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
  net.npm.fixpkg = npmDoc("fixpkg", {
    "1.0.0": { at: daysAgo(400) },
    "1.0.1": { at: daysAgo(300) },
    "1.0.2": { at: daysAgo(200) },
    "1.0.3": { at: daysAgo(100) },
    "1.0.4": { at: daysAgo(0.9) },
    "1.0.5": { at: daysAgo(0.5) },
    "2.0.0": { at: daysAgo(0.4) },
  });
  net.osv = [advisory("GHSA-fix2-0000-0001", "npm", "fixpkg", "1.0.4", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age")!;

describe("R6-2: a young release above the young fix the record names", () => {
  it("the named fix, 1.0.4, is let through (unchanged)", async () => {
    expect(ageOf(await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" })).effect).toBe("proceed");
  });

  it.each([
    ["1.0.5", "1.0.3"],
    ["1.0.5", null],
    ["2.0.0", "1.0.3"],
    ["2.0.0", null],
  ])("%s (from %s) waits while 1.0.4, the release the record names as the fix, is no worse", async (to, from) => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to, ...(from ? { from } : {}) });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    // And it names the release the record names as fixed, itself inside the hold, to check.
    expect(ageOf(r).evidence).toContain("1.0.4");
    expect(ageOf(r).evidence).toContain("check 1.0.4 with dependency_check before writing it.");
  });
});
