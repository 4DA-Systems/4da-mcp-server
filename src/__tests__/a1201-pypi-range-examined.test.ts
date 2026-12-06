// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, B3: a PyPI constraint whose newest releases are inside the release-age hold named
 * a stale newest pick, and counted the releases it never examined as vulnerable. `{PyPI, boto3,
 * "~=1.44"}` named 1.44.2 while 1.44.13 (90 hours old, no advisory) proceeds when asked directly, and
 * `range_check.vulnerable_in_range` counted 11 releases whose requirements were not examined.
 *
 * PyPI serves a release's requirements only in that release's own document, so a call examines a
 * few candidates at each end of the range. The newest few past the hold are now among them, and a
 * release left out only because it was not examined is counted under `held_not_checked`, never as
 * vulnerable.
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
/** 1.44.0 to 1.44.16, one a day; 1.44.14 to 1.44.16 inside the hold. */
const VERSIONS = Array.from({ length: 17 }, (_, i) => `1.44.${i}`);
const AGE = (i: number) => 16 - i + 0.5;

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  net.pypi.bigpy = {
    releases: { "1.43.9": [{ upload_time_iso_8601: daysAgo(40) }], ...Object.fromEntries(VERSIONS.map((v, i) => [v, [{ upload_time_iso_8601: daysAgo(AGE(i)) }]])) },
    requires: Object.fromEntries(["1.43.9", ...VERSIONS].map((v) => [v, []])),
  };
  net.osv = [advisory("PYSEC-2026-9101", "PyPI", "bigpy", "1.44.0", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

const check = async (items: unknown[]) =>
  executeDependencyCheck(noDb, { items }, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Array<Record<string, any>> }>;

describe("B3: a PyPI constraint names the newest settled release and counts only what it examined", () => {
  it("the newest pick is the newest release past the hold, and a direct check of it proceeds", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "bigpy", to: "~=1.44.0" }])).results;
    expect(r.range_check.newest_safe_in_range).toBe("1.44.13");
    expect(r.range_check.smallest_safe_in_range).toBe("1.44.0");
    const [alone] = (await check([{ ecosystem: "PyPI", package: "bigpy", to: "1.44.13" }])).results;
    expect(alone.verdict).toBe("proceed");
  });

  it("releases not examined are NOT CHECKED, not vulnerable, and the answer says how many", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "bigpy", to: "~=1.44.0" }])).results;
    const rc = r.range_check;
    // No release in range has an advisory, its own or on what it requires.
    expect(rc.vulnerable_in_range).toBe(0);
    expect(rc.held_not_checked).toBeGreaterThan(0);
    expect(rc.held_excluded).toBe(rc.held_not_checked);
    expect(r.reason).toContain(`(${rc.held_not_checked} of them because what they require was not examined: NOT CHECKED, not counted as vulnerable)`);
  });

  it("an advisory on a release still counts: the affected one is vulnerable, the unexamined ones are not", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "bigpy", to: ">=1.43,<1.45" }])).results;
    expect(r.range_check.vulnerable_in_range).toBe(1);
  });
});
