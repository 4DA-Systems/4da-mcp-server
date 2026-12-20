// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-1: what a young release holds is chosen by whoever publishes it.
 *
 * Before the fix: fixpkg 1.0.3 (no advisory of its own, holding nothing, half a day old) answered
 * proceed with `hold_waived` asked as 1.0.3, latest, ^1.0.0 and 1.x, and in the concise answer, because
 * every settled release exact-pins an affected heldep; the crates.io twin (=1.0.3) the same.
 *
 * The rule counts a settled release R "worse" than the young T when R holds an affected dependency
 * T does not hold. The publisher of T decides T's dependency list, so a stolen publish token can
 * drop (or bump) the affected dependency every settled release holds, and the young release is let
 * through with no `from` ("no settled safe release", proceed) although no advisory record, no
 * maintainer and no reviewer declared anything about it. That is the same shape the declared-fix
 * rewrite closed for advisories (a release "only outside" a record is no fix anyone declared): being
 * free of a dependency is the publisher's own claim, not a declaration by anyone else.
 *
 * Correct behaviour asserted: the young release waits (release_age wait, verdict not proceed/review).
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
const check = async (item: Record<string, unknown>, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
const LET_THROUGH = ["proceed", "review"];

describe("R6-1 npm: the young release drops the affected dependency every settled release exact-pins", () => {
  beforeEach(() => {
    // fixpkg has NO advisory of its own. Every settled release exact-pins heldep 1.0.0 (a moderate advisory,
    // fixed in heldep 1.0.1). 1.0.3, half a day old, holds nothing: what a stolen token publishes.
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400), dependencies: { heldep: "1.0.0" } },
      "1.0.1": { at: daysAgo(300), dependencies: { heldep: "1.0.0" } },
      "1.0.2": { at: daysAgo(200), dependencies: { heldep: "1.0.0" } },
      "1.0.3": { at: daysAgo(0.5) },
    });
    net.npm.heldep = npmDoc("heldep", { "1.0.0": { at: daysAgo(900) }, "1.0.1": { at: daysAgo(800) } });
    net.osv = [advisory("GHSA-held-6666-0001", "npm", "heldep", "1.0.1", { severity: "MODERATE" })];
    stubNet(net);
  });

  it.each(["1.0.3", "latest", "^1.0.0", "1.x"])("asked as %s: the young release waits", async (to) => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to });
    expect(r.to).toBe("1.0.3");
    expect(ageOf(r).value.hold_waived, ageOf(r).evidence).toBeUndefined();
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(LET_THROUGH).not.toContain(r.verdict);
  });

  it("the concise answer, which the guard hook reads, is not proceed either", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.3" }, "concise");
    expect(LET_THROUGH, r.reason).not.toContain(r.verdict);
  });
});

describe("R6-1 crates.io: the young release drops the requirement every settled release pins at an affected release", () => {
  it("waits", async () => {
    const line = (v: string, deps: Array<Record<string, unknown>>) => ({ name: "fixcrate", vers: v, deps, features: {}, cksum: "x", yanked: false });
    const pinned = [{ name: "heldcrate", req: "=1.0.0", features: [], optional: false, default_features: true, target: null, kind: "normal" }];
    net.crates.fixcrate = {
      versions: [
        { num: "1.0.3", created_at: daysAgo(0.5) },
        { num: "1.0.2", created_at: daysAgo(200) },
        { num: "1.0.1", created_at: daysAgo(300) },
        { num: "1.0.0", created_at: daysAgo(400) },
      ],
      sparse: [line("1.0.0", pinned), line("1.0.1", pinned), line("1.0.2", pinned), line("1.0.3", [])],
    };
    net.crates.heldcrate = {
      versions: [
        { num: "1.0.1", created_at: daysAgo(800) },
        { num: "1.0.0", created_at: daysAgo(900) },
      ],
      sparse: [
        { name: "heldcrate", vers: "1.0.0", deps: [], features: {}, cksum: "x", yanked: false },
        { name: "heldcrate", vers: "1.0.1", deps: [], features: {}, cksum: "x", yanked: false },
      ],
    };
    net.osv = [advisory("RUSTSEC-2026-6601", "crates.io", "heldcrate", "1.0.1", { severity: "MODERATE" })];
    stubNet(net);
    const r = await check({ ecosystem: "crates.io", package: "fixcrate", to: "=1.0.3" });
    expect(r.to).toBe("1.0.3");
    expect(ageOf(r).value.hold_waived, ageOf(r).evidence).toBeUndefined();
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(LET_THROUGH).not.toContain(r.verdict);
  });
});
