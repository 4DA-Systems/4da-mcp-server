// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-3: the hold's facts are built from a release list that leaves releases out.
 *
 * Before the fix: `=1.0.150` answered proceed with `hold_waived` on the two pages read, while `1` (the
 * whole list) waited on 0.4.0.
 *
 * For an exact crates.io `to` ("=1.0.150"), dependency-check-lookups.ts fetchIndexes asks the paging
 * reader for just the wanted versions, and crates-versions.ts stops paging (100 a page, newest first)
 * once it has them and one stable release below. holdFactsOf then reads that partial index as the
 * whole pool: a settled stand-in below the pages read is never seen, and the young release is let
 * through ("no settled safe release"), while the same release reached through a constraint (`1`, the
 * whole list) waits on that stand-in. The rule says the range asked plays no part, and the pool is
 * every installable release.
 *
 * Correct behaviour asserted: `=1.0.150` answers as `1` does (wait). Under v3, 0.4.0, 900 days old, holds
 * 1.0.150 back and is too far back to be named (the alternative's distance limits).
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, onlineForTests, stubNet, cmpVersions } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

/** 0.4.0 clean and old; 1.0.0 to 1.0.149 old and affected (fixed in 1.0.150); 1.0.150, the fix, half a day old. */
function install() {
  const net = emptyNet();
  const versions: Array<{ num: string; created_at: string }> = [{ num: "0.4.0", created_at: daysAgo(900) }];
  for (let i = 0; i < 150; i++) versions.push({ num: `1.0.${i}`, created_at: daysAgo(800 - i * 5) });
  versions.push({ num: "1.0.150", created_at: daysAgo(0.5) });
  net.crates.bigcrate = { versions, sparse: versions.map((v) => ({ name: "bigcrate", vers: v.num, deps: [], features: {}, cksum: "x", yanked: false })) };
  net.osv = [advisory("RUSTSEC-2026-6603", "crates.io", "bigcrate", "1.0.150", { severity: "HIGH", introduced: "1.0.0" })];
  stubNet(net);
  // crates.io pages `/versions` 100 at a time, newest first, as the real API does (the stub answers all at once).
  const inner = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === "crates.io" && url.pathname === "/api/v1/crates/bigcrate/versions") {
        const page = Number(url.searchParams.get("page") ?? "1");
        const sorted = [...versions].sort((a, b) => cmpVersions(b.num, a.num));
        const slice = sorted.slice((page - 1) * 100, page * 100);
        const next = page * 100 < sorted.length ? `?page=${page + 1}&per_page=100&sort=semver` : null;
        return new Response(JSON.stringify({ versions: slice, meta: { next_page: next } }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return inner(input, init);
    }),
  );
}

describe("R6-3 crates.io: an exact `to` is ruled on the pages read, a constraint on the whole list", () => {
  it("`1` (whole list) waits on 0.4.0, a settled clean release below the young fix (too far back to be named)", async () => {
    install();
    const r = await check({ ecosystem: "crates.io", package: "bigcrate", to: "1" });
    expect(r.to).toBe("1.0.150");
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
  });

  it("`=1.0.150` answers as `1` does: the pool is every installable release, not the pages read", async () => {
    install();
    const r = await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.150" });
    expect(r.to).toBe("1.0.150");
    expect(ageOf(r).value.hold_waived, ageOf(r).evidence).toBeUndefined();
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
  });
});
