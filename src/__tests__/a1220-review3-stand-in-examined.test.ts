// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 of 893e357, claim B: on a line with no release past the hold, `settledCleanAnywhere`
 * stands in for the young fix. It is clear of the package's OWN advisories only: what it holds is
 * not examined. Here the only settled release above `from` exact-pins a dependency with a high
 * advisory, so dependency_check on it answers avoid, and the young first release of the new line is
 * the only release above `from` that a direct check passes. It is held anyway ("and so does 1.0.1,
 * which is past the hold and clear of fixpkg's own advisories"), naming a release the same tool
 * calls avoid as the one that carries the fix. Fail-safe (a genuine fix waits up to 3 days), and the
 * sentence presents an avoid release as the settled alternative.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import type { Signal } from "../tools/dependency-check-signals.js";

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
    "1.0.1": { at: daysAgo(300), dependencies: { baddep: "1.0.0" } },
    "2.0.0": { at: daysAgo(0.5) },
  });
  net.npm.baddep = npmDoc("baddep", { "1.0.0": { at: daysAgo(500) }, "1.0.1": { at: daysAgo(200) } });
  net.osv = [advisory("GHSA-fixp-0000-0001", "npm", "fixpkg", "1.0.1", { severity: "HIGH" }), advisory("GHSA-badd-0000-0001", "npm", "baddep", "1.0.1", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (items: unknown[]) =>
  (executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Result[] }>);
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;

describe("npm: the only settled release above `from` holds an affected dependency", () => {
  it("dependency_check on 1.0.1 answers avoid (it pins baddep 1.0.0)", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.1" }])).results;
    expect(r.verdict).toBe("avoid");
  });

  it("so 1.0.1 is never named in place of 2.0.0; and under v3 it holds 2.0.0 back", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.0" }])).results;
    // Before the fix: wait, "and so does 1.0.1, which is past the hold and clear of fixpkg's own advisories".
    expect(ageOf(r).evidence).not.toContain("and so does 1.0.1");
    expect(ageOf(r).evidence).not.toContain("1.0.1 on");
    // Up to v3, proceed: 1.0.1 counted worse for what it holds. What a release holds is its publisher's
    // choice, so that makes it no worse (review 6, R6-1), and 2.0.0 is no fix the record names (1.0.1 is).
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("it holds or requires an affected dependency that 2.0.0 does not");
  });
});
