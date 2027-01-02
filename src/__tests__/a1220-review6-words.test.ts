// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20): sentences of the release-age hold that are false of the case they are said
 * in, and the stand-in it names to write.
 *
 * Before the fix: W1 {from 1.38.1, to 1.38.2} waited, saying the record "names no fixed release at or
 * below 1.38.2"; W2 said "its record names no fixed release for 1.2.0" of a record that names 1.3.0;
 * W3 said "Settled release to write instead: 0.1.13" for a young 1.38.2.
 *
 * W1: one OSV range with several introduced/fixed pairs, one per long-term line (tokio's
 *     RUSTSEC-2025-0023 reads exactly so: 0.2.5..1.38.2, 1.39.0..1.42.1, 1.43.0..1.43.1,
 *     1.44.0..1.44.2). The young 1.38.2 IS the fixed release the record names. The settled 1.39.x to
 *     1.41.x sit in the next pair, which opens above 1.38.2, so they read "unknown" (unfixed), and the
 *     answer says the advisory "names no fixed release at or below 1.38.2 ... which is not a fix anyone
 *     declared" in the same sentence that opens "It fixes RUSTSEC-... affecting 1.38.1".
 * W2: a downgrade below where the advisory opens: "its record names no fixed release for 1.2.0",
 *     while the record names 1.3.0, the fix for 1.2.0.
 * W3: the stand-in named "to write instead" is a release of a line six years and a major back; the
 *     range check never offers such a release as an alternative (dependency-check-held.ts
 *     OFFER_MAJORS_BEHIND / OFFER_MAX_AGE_DAYS: at most one major back and about 18 months old).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { emptyNet, npmDoc, onlineForTests, RECORD_PUBLISHED, stubNet, type Net } from "./helpers/a1119-check-net.js";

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

const record = (eco: string, name: string, id: string, events: Array<Record<string, string>>): OsvVulnerability =>
  ({ id, aliases: [], published: RECORD_PUBLISHED, summary: `${name} advisory`, database_specific: { severity: "HIGH" }, affected: [{ package: { name, ecosystem: eco }, ranges: [{ type: "SEMVER", events }] }] }) as unknown as OsvVulnerability;

describe("W1: a record with one introduced/fixed pair per long-term line (tokio RUSTSEC-2025-0023's shape)", () => {
  beforeEach(() => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.38.0": { at: daysAgo(500) },
      "1.38.1": { at: daysAgo(400) },
      "1.39.0": { at: daysAgo(300) },
      "1.40.0": { at: daysAgo(200) },
      "1.41.0": { at: daysAgo(100) },
      "1.42.1": { at: daysAgo(0.6) },
      "1.38.2": { at: daysAgo(0.5) },
    });
    net.osv = [record("npm", "fixpkg", "GHSA-lts6-0000-0001", [{ introduced: "0.2.5" }, { fixed: "1.38.2" }, { introduced: "1.39.0" }, { fixed: "1.42.1" }])];
    stubNet(net);
  });

  it("the answer never says the record names no fixed release at or below 1.38.2: it names 1.38.2", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.38.1", to: "1.38.2" });
    expect(ageOf(r).evidence).not.toMatch(/names no fixed release at or below 1\.38\.2/);
    expect(r.reason).not.toMatch(/names no fixed release at or below 1\.38\.2/);
  });

  it("rule: 1.39.0 to 1.41.0 carry an advisory whose record names 1.38.2 as fixed: worse than 1.38.2, and the long-term fix is let through", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.38.1", to: "1.38.2" });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("proceed");
  });
});

describe("W2: a downgrade below where the advisory opens", () => {
  it("never says the record names no fixed release for `from` when it names one", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.1.0": { at: daysAgo(300) }, "1.2.0": { at: daysAgo(200) }, "1.3.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } });
    net.osv = [record("npm", "fixpkg", "GHSA-down-0000-0002", [{ introduced: "1.1.0" }, { fixed: "1.3.0" }])];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.2.0", to: "1.0.5" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).not.toContain("its record names no fixed release for 1.2.0");
  });
});

describe("W3: the stand-in named to write instead", () => {
  it("is not a release a major and six years back (the alternative rule's own limit)", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "0.1.13": { at: daysAgo(2200) },
      "0.2.5": { at: daysAgo(2000) },
      "1.0.0": { at: daysAgo(1500) },
      "1.37.0": { at: daysAgo(300) },
      "1.38.1": { at: daysAgo(100) },
      "1.38.2": { at: daysAgo(0.5) },
    });
    net.osv = [record("npm", "fixpkg", "GHSA-anci-0000-0003", [{ introduced: "0.2.5" }, { fixed: "1.38.2" }])];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.38.2" });
    expect(r.reason).not.toContain("Settled release to write instead: 0.1.13");
    expect(ageOf(r).evidence).not.toContain("0.1.13 on another line (0.1.x), below 1.38.2, past the hold, has no advisory or affected dependency that 1.38.2 is known to be free of, so it can be written instead");
  });
});
