// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, H5: the summary does not tell an agent to write a release that is inside the release hold.
 *
 * A constraint that admits only a release under 3 days old answers `wait`, and its range check names that release
 * (no settled one can take its place), marked: `too_new` lists it and the reason says to check it before writing it.
 * The summary, which an agent reads before any item, said "for the rest write a safe version the item names". A
 * client with the guard hook is stopped at the write; a client without it had only the words.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const HELD_CLAUSE = 'that its "too_new" and "age_unread" do not list';

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  // 1.0.0 affected and old; 1.0.1 its fix, settled; 2.0.0 clean, one day old.
  net.npm.heldpick = npmDoc("heldpick", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "2.0.0": { at: daysAgo(1) } });
  net.osv = [advisory("GHSA-held-pick1", "npm", "heldpick", "1.0.1", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

const check = async (items: unknown[]) =>
  (await executeDependencyCheck(noDb, { items }, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { summary: string; results: Array<Record<string, any>> };

describe("H5: a named safe release inside the hold is not one the summary says to write", () => {
  it("a constraint that admits only a release one day old: wait, the release marked too_new, and the summary says to pass it over", async () => {
    const answer = await check([{ ecosystem: "npm", package: "heldpick", to: "^2.0.0" }]);
    const r = answer.results[0];
    expect(r.verdict).toBe("wait");
    expect(r.range_check).toMatchObject({ newest_safe_in_range: "2.0.0", too_new: ["2.0.0"] });
    expect(answer.summary).toContain(`write a safe version the item names ("safe"; "range_check" in the detailed form) ${HELD_CLAUSE}`);
    expect(answer.summary).toContain("check one with dependency_check before writing it");
    // The concise form, which is what an agent gets by default, carries the list the sentence points at.
    const concise = shapeDependencyCheck(answer as never, "concise") as unknown as { summary: string; results: Array<{ safe?: { too_new?: string[] } }> };
    expect(concise.results[0].safe?.too_new).toEqual(["2.0.0"]);
    expect(concise.summary).toContain(HELD_CLAUSE);
  });

  it("an item whose named safe release is settled keeps the plain sentence", async () => {
    const answer = await check([{ ecosystem: "npm", package: "heldpick", to: "1.0.0" }]);
    expect(answer.results[0].verdict).toBe("avoid");
    expect(answer.results[0].range_check?.too_new).toBeUndefined();
    expect(answer.summary).toContain('write a safe version the item names ("safe"; "range_check" in the detailed form) or report the evidence');
    expect(answer.summary).not.toContain(HELD_CLAUSE);
  });

  it("one such item among several is enough for the sentence, and an answer with nothing held keeps its own", async () => {
    const both = await check([
      { ecosystem: "npm", package: "heldpick", to: "1.0.0" },
      { ecosystem: "npm", package: "heldpick", to: "^2.0.0" },
    ]);
    expect(both.summary).toContain(HELD_CLAUSE);
    // A range whose newest release is young is itself held (the installer takes the newest): the same sentence.
    const range = await check([{ ecosystem: "npm", package: "heldpick", to: ">=1.0.1" }]);
    expect(range.results[0].verdict).toBe("wait");
    expect(range.summary).toContain(HELD_CLAUSE);
    // `1.x` picks the settled 1.0.1 and proceeds; nothing else in the answer is held.
    const settled = await check([{ ecosystem: "npm", package: "heldpick", to: "1.x" }]);
    expect(settled.results[0].verdict).toBe("proceed");
    expect(settled.summary).toBe('1 checked: 1 proceed. Write only "proceed" versions.');
  });
});
