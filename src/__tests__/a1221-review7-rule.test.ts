// SPDX-License-Identifier: Apache-2.0
/**
 * Review 7 (hold v3): weaknesses of the RULE, each a release a publish token can produce that the
 * rule lets through, with the behaviour argued to be correct. These are not code slips: the code
 * does what dependency-check-hold.ts L1 to L4 say. Each test states the wait a fix of the rule gives.
 *
 * R7-2. The neighbourhood is T's line and below it: a settled release ABOVE T on another line never
 * holds T back. A record with one range per maintained line ([0, 1.2.10) and [2.0.0, 2.0.5)) names
 * 1.2.10 as a fix; the maintainer published only 2.0.5 (or not yet 1.2.10). Whoever holds the token
 * publishes 1.2.10, a version no release equals, below the settled real fix: let through, with and
 * without `from`, for as long as 1.2.10 stays unpublished by the maintainer (not a race: the
 * maintainer may never publish a 1.x fix). The stated known limit speaks of publishing the named
 * version "before the maintainer does".
 *
 * Before the fix: all three items answered proceed (the record, published 100 days before, names
 * 1.2.10; 1.2.0 and 1.2.9 below it are affected). Now a record names T as the fix only when it was
 * published no more than 7 days before T's first upload (v3.1 A): a release that appears long after
 * its advisory is held like any other, and the why-note says so.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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

describe("R7-2: a record's fix on an older line that the maintainer never published, below a settled real fix on a newer line", () => {
  beforeEach(() => {
    const doc = npmDoc("fixpkg", {
      "1.2.0": { at: daysAgo(600) },
      "1.2.9": { at: daysAgo(500) },
      "2.0.0": { at: daysAgo(300) },
      "2.0.4": { at: daysAgo(200) },
      "2.0.5": { at: daysAgo(100) },
      "2.1.0": { at: daysAgo(50) },
      "1.2.10": { at: daysAgo(0.5) },
    }) as { "dist-tags": Record<string, string> };
    // `latest` stays on the maintainer's 2.1.0: the token holder publishes 1.2.10 without moving it.
    doc["dist-tags"].latest = "2.1.0";
    net.npm.fixpkg = doc;
    net.osv = [
      {
        id: "GHSA-r7r7-0000-0002",
        aliases: [],
        summary: "fixpkg advisory",
        database_specific: { severity: "HIGH" },
        // Published with the maintainer's 2.0.5, 100 days ago: 1.2.10 appears 99.5 days later.
        published: daysAgo(100),
        affected: [
          {
            package: { name: "fixpkg", ecosystem: "npm" },
            ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "1.2.10" }, { introduced: "2.0.0" }, { fixed: "2.0.5" }] }],
          },
        ],
      } as unknown as OsvVulnerability,
    ];
    stubNet(net);
  });

  it("the token holder's 1.2.10, asked exactly or as ^1.2.0, waits: 2.0.5 and 2.1.0 are settled and clear", async () => {
    for (const item of [
      { ecosystem: "npm", package: "fixpkg", to: "1.2.10" },
      { ecosystem: "npm", package: "fixpkg", from: "1.2.9", to: "1.2.10" },
      { ecosystem: "npm", package: "fixpkg", from: "1.2.9", to: "^1.2.0" },
    ]) {
      const r = await check(item);
      expect(r.to).toBe("1.2.10");
      expect(ageOf(r).effect, `${JSON.stringify(item)}: ${ageOf(r).evidence}`).toBe("wait");
      expect(ageOf(r).evidence).toContain("The record of GHSA-r7r7-0000-0002 names 1.2.10 as fixed, but it was published 99.5 days before 1.2.10 was: a release that appears long after its advisory is held like any other.");
    }
  });
});
