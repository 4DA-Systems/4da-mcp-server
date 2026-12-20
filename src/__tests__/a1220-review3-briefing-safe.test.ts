// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3, claim I (what_should_i_know reads dependency_check): the briefing's requested_versions
 * builds its own `safe` from the detailed range_check (briefing-requested-versions.ts finding):
 * `{ smallest: smallest_safe_upgrade ?? smallest_safe_in_range, newest: newest_safe_in_range }`,
 * and sayRequested puts it in the delegation reason ("... is review by dependency_check; safe: A to
 * B: do not write it as named"). It skips both rules dependency_check's own answer now keeps:
 *
 * 1. A finding against the NAME (92fba33/8899862): `{npm, expres, "1.x"}` names releases of the
 *    misspelled name as safe, which dependency_check's concise answer and summary no longer do.
 * 2. A pick kept inside the release-age hold (too_new): `{from 1.0.3, to "1.x"}` with only releases
 *    under 3 days old above 1.0.3 says "safe: 1.0.4 to 1.0.3": 1.0.4 is one a direct check holds
 *    (wait), and the span runs backwards.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { checkRequestedVersions, sayRequested } from "../tools/briefing-requested-versions.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  clearHostClock();
  clearNpmDownloadsMemo();
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearHostClock();
});

describe("what_should_i_know's requested_versions", () => {
  it("names no release of a near-miss name as safe (dependency_check names none)", async () => {
    const now = new Date();
    const net: Net = emptyNet();
    net.npm.expres = npmDoc("expres", { "1.0.0": { at: new Date(now.getTime() - 400 * DAY).toISOString() }, "1.0.1": { at: new Date(now.getTime() - 30 * DAY).toISOString() } });
    stubNet(net);
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      if (u.hostname !== "api.npmjs.org") return inner(input as string, init);
      const names = decodeURIComponent(u.pathname.split("/").pop()!).split(",");
      const counts: Record<string, number> = { expres: 12, express: 195_000_000 };
      const one = (n: string) => (n in counts ? { downloads: counts[n], package: n } : null);
      const body = names.length === 1 ? one(names[0]) : Object.fromEntries(names.map((n) => [n, one(n)]));
      return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
    });
    const live = new LiveIntelligence(new Database(":memory:"));
    const [direct] = ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "expres", to: "1.x" }] }, live, { now })) as unknown as { results: Array<{ verdict: string; reason: string }> }).results;
    expect(direct.verdict).toBe("review");
    expect(direct.reason).toContain("No release is named to write instead");
    const [f] = await checkRequestedVersions(live, [{ name: "expres", ecosystem: "npm", to: "1.x" }], now);
    expect(f.verdict).toBe("review");
    // Before the fix: safe { smallest: "1.0.0", newest: "1.0.1" }, and "expres 1.x is review by dependency_check; safe: 1.0.0 to 1.0.1".
    expect(f.safe, sayRequested(f)).toBeUndefined();
  });

  it("names as safe no release that dependency_check holds back for its age", async () => {
    const now = new Date();
    const at = (d: number) => new Date(now.getTime() - d * DAY).toISOString();
    const net: Net = emptyNet();
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: at(400) }, "1.0.1": { at: at(300) }, "1.0.2": { at: at(100) }, "1.0.3": { at: at(5) }, "1.0.4": { at: at(1.7) }, "1.0.5": { at: at(0.5) } });
    net.osv = [advisory("GHSA-f6f6-npm1-aaaa", "npm", "fixpkg", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const live = new LiveIntelligence(new Database(":memory:"));
    const [f] = await checkRequestedVersions(live, [{ name: "fixpkg", ecosystem: "npm", to: "1.x", from: "1.0.3" }], now);
    expect(f.verdict).toBe("wait");
    // A direct check of what `safe` names, with the same `from`:
    const named = [f.safe?.smallest, f.safe?.newest].filter((v): v is string => typeof v === "string" && v !== "1.0.3");
    for (const v of named) {
      const [r] = ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: v }] }, live, { now })) as unknown as { results: Array<{ verdict: string }> }).results;
      // Before the fix: safe { smallest: "1.0.4", newest: "1.0.3" }; 1.0.4 answers wait.
      expect([v, r.verdict], sayRequested(f)).not.toEqual([v, "wait"]);
    }
  });
});
