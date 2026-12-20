// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 of 893e357, claims A/B: a settled fix on `from`'s own line does not stand in for a young
 * release on a NEWER line, when that newer line is "established" by an older release that is affected.
 *
 * 1.0.0 is affected by A (fixed in 1.0.1); 1.0.5, 100 days old, is clean. 2.0.0 (50 days) is affected
 * by C, a 2.x-only advisory fixed in 2.0.1, published half a day ago. Upgrading 1.0.0 -> 2.0.1:
 * 2.0.1 "fixes A affecting 1.0.0" (A never affected 2.x; the fix of A is 1.0.1, settled for a year),
 * and on its line (2.x) no release past the hold is clean (2.0.0 has C), so settledFixOf answers
 * `none` and the young release passes the hold: release_age proceed, the item `review` (only for the
 * major), which the guard hook lets through. A settled, advisory-free release that carries the fix,
 * 1.0.5, sits between `from` and `to` and answers proceed when checked directly.
 *
 * The "long-term-support line" reason for ignoring other lines (a fresh fix on an OLD line is not
 * held because a NEWER line carried it longer) does not cover a settled release BELOW `to`: writing
 * 1.0.5 is a smaller upgrade than the one asked, and it carries the fix.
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
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (items: unknown[]) =>
  (executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Result[] }>);
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;

describe("npm: a young release on a newer line, a settled fix on `from`'s line", () => {
  beforeEach(() => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.5": { at: daysAgo(100) },
      "2.0.0": { at: daysAgo(50) },
      "2.0.1": { at: daysAgo(0.5) },
    });
    net.osv = [
      advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.1", { severity: "HIGH" }),
      advisory("GHSA-cccc-2222-0002", "npm", "fixpkg", "2.0.1", { severity: "HIGH", introduced: "2.0.0" }),
    ];
    stubNet(net);
  });

  it("1.0.5 (settled, carries the fix) answers proceed from 1.0.0", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" }])).results;
    expect(r.verdict).toBe("proceed");
  });

  it("2.0.1, half a day old, is held: a settled release between `from` and it carries the fix", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.1" }])).results;
    // Before the fix: release_age proceed ("it fixes GHSA-aaaa-1111-0001 affecting 1.0.0, and no release on its
    // line (2.x) past the hold above 1.0.0 is free of known advisories; a security fix is not held
    // back"), and the item is review (the major), which the guard hook lets through.
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(["proceed", "review"]).not.toContain(r.verdict);
  });

  it("the same with `to: \"latest\"`", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "latest" }])).results;
    expect(r.to).toBe("2.0.1");
    expect(["proceed", "review"]).not.toContain(r.verdict);
  });

  // Claim H: a constraint spanning both lines passes 2.0.1 over and said "dependency_check says wait
  // for it", while dependency_check on 2.0.1 with the same `from` let it through. The note now says only
  // that it is inside the hold and to check it (review 4, F5); the direct check holds it, for 1.0.5.
  it("a constraint over both lines passes 2.0.1 over and says to check it; a direct check of it holds it", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: ">=1.0.0" }])).results;
    expect(r.range_check.newest_safe_in_range).toBe("1.0.5");
    expect(r.range_check.too_new).toEqual(["2.0.1"]);
    expect(r.range_check.too_new_note).toContain("2.0.1 is safe but published under 3 days ago, inside the release hold, so not named: check it with dependency_check before writing it");
    expect(r.range_check.too_new_note).not.toContain("dependency_check says wait");
    const [alone] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.1" }])).results;
    expect(ageOf(alone).effect).toBe("wait");
    expect(ageOf(alone).evidence).toContain("but 1.0.5 on another line (1.x), below 2.0.1, past the hold");
  });
});

describe("PyPI: the newer line is the next X.Y series, so no upgrade_type review stands in front: the verdict is proceed", () => {
  beforeEach(() => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(100) }],
        "1.1.0": [{ upload_time_iso_8601: daysAgo(50) }],
        "1.1.1": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "1.0.5": [], "1.1.0": [], "1.1.1": [] },
    };
    net.osv = [
      advisory("PYSEC-2026-7001", "PyPI", "fixpy", "1.0.1", { severity: "HIGH" }),
      advisory("PYSEC-2026-7002", "PyPI", "fixpy", "1.1.1", { severity: "HIGH", introduced: "1.1.0" }),
    ];
    stubNet(net);
  });

  it("1.0.5 (settled, carries the fix) answers proceed from 1.0.0", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.5" }])).results;
    expect(r.verdict).toBe("proceed");
  });

  it.each(["1.1.1", "latest"])("to %s (half a day old) is not proceed", async (to) => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to }])).results;
    expect(r.to).toBe("1.1.1");
    // Before the fix: proceed, "no release on its line (==1.1.*) past the hold above 1.0.0 is free of known advisories".
    expect(r.verdict, r.reason).toBe("wait");
  });

  // The hold waiver (findHoldWaivers, removed with review 4) had the same blind spot, and it ignored
  // `from` altogether: from 1.0.5, clean and 100 days old, nothing is fixed, so this was the waiver
  // alone. "Holding back would leave only vulnerable releases to write" was false: 1.0.5 itself (what
  // is installed) is clean, and the young 1.1.1 was let through. Now 1.0.5 stands in.
  it.each(["1.1.1", "latest"])("from the clean, settled 1.0.5, to %s (half a day old) is not proceed (the waiver)", async (to) => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.5", to }])).results;
    expect(r.to).toBe("1.1.1");
    // Before the fix: proceed, "every release of ==1.1.* older than that has a known advisory (1 of them) and
    // no safe one is past the hold; a vulnerable release is the worse risk, so the hold is not applied".
    expect(r.verdict, r.reason).toBe("wait");
  });
});
