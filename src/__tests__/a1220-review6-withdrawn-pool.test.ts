// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-6: the token that publishes the young release also withdraws the settled
 * ones that would stand in for it.
 *
 * Before the fix: 1.0.4 answered proceed with `hold_waived` ("every other release past the hold (2 of
 * them) has an advisory"), the clean 1.0.2 and 1.0.3 deprecated on npm or yanked on crates.io and so
 * left out of the pool.
 *
 * The pool is "installable releases other than T" (holdShape: unofferedReleases leaves out npm
 * deprecations the withdrawal rule applies, crates.io and PyPI yanks). Deprecating (npm), or yanking
 * (crates.io, PyPI), is done with the same publish token a compromised publish uses. With the clean
 * settled releases withdrawn, only the settled releases an old advisory affects remain, each "worse"
 * (the young release is at or above the record's fix), and the young release is let through with no
 * `from` ("no settled safe release", proceed). One `npm deprecate pkg@">=1.0.2 <1.0.4" "use 1.0.4"`
 * or two `cargo yank` calls; no advisory database access.
 *
 * Correct behaviour asserted: the young release waits (a withdrawn settled release that would have
 * stood in is not evidence that nothing settled can take its place; it need not be named to write).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
const LET_THROUGH = ["proceed", "review"];

const HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 200],
  ["1.0.3", 100],
  ["1.0.4", 0.5],
];

describe("R6-6: the clean settled releases are withdrawn by the publisher of the young one", () => {
  it("npm: 1.0.2 and 1.0.3 deprecated (\"use 1.0.4\"): 1.0.4 waits", async () => {
    const doc = {
      name: "fixpkg",
      "dist-tags": { latest: "1.0.4" },
      time: { created: daysAgo(400), ...Object.fromEntries(HISTORY.map(([v, d]) => [v, daysAgo(d)])) },
      versions: Object.fromEntries(HISTORY.map(([v]) => [v, { name: "fixpkg", version: v, ...(v === "1.0.2" || v === "1.0.3" ? { deprecated: "use 1.0.4" } : {}) }])),
    };
    net.npm.fixpkg = doc;
    net.osv = [advisory("GHSA-wdrw-0000-0001", "npm", "fixpkg", "1.0.2", { severity: "HIGH" })];
    stubNet(net);
    for (const to of ["1.0.4", "latest", "^1.0.0"]) {
      const r = await check({ ecosystem: "npm", package: "fixpkg", to });
      expect(r.to, to).toBe("1.0.4");
      expect(ageOf(r).value.hold_waived, `${to}: ${ageOf(r).evidence}`).toBeUndefined();
      expect(LET_THROUGH, `${to}: ${r.reason}`).not.toContain(r.verdict);
    }
  });

  it("crates.io: 1.0.2 and 1.0.3 yanked: 1.0.4 waits", async () => {
    net.crates.fixcrate = {
      versions: [...HISTORY].reverse().map(([num, d]) => ({ num, created_at: daysAgo(d), ...(num === "1.0.2" || num === "1.0.3" ? { yanked: true } : {}) })),
      sparse: HISTORY.map(([vers]) => ({ name: "fixcrate", vers, deps: [], features: {}, cksum: "x", yanked: vers === "1.0.2" || vers === "1.0.3" })),
    };
    net.osv = [advisory("RUSTSEC-2026-6606", "crates.io", "fixcrate", "1.0.2", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "crates.io", package: "fixcrate", to: "=1.0.4" });
    expect(r.to).toBe("1.0.4");
    expect(ageOf(r).value.hold_waived, ageOf(r).evidence).toBeUndefined();
    expect(LET_THROUGH, r.reason).not.toContain(r.verdict);
  });
});
