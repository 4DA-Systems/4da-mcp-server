// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-19 (audit of the 6.7.3 candidate; the same on the published 6.7.2): a finding against a
 * package's NAME named releases of that name to write.
 *
 * Against the real registry, `{npm, expres, "0.x"}` answered review: "expres is one character away
 * from express ... Did you mean express? Write expres only if the user confirms it is the package
 * they want. | Safe in 0.x: smallest 0.0.1, newest 0.0.5", with `safe: { smallest: "0.0.1", newest:
 * "0.0.5" }` in the concise answer, under a summary that reads "for the rest write a safe version
 * the item names". Where the range resolved to a release held back, the reason went on "Pin exactly
 * 1.0.0" (independent review, F5), beside "Do not install it" on a right clock. A release of a
 * misspelled name with no advisory is still the misspelled name: none is named now, in the reason
 * or in `safe`. The detailed `range_check` stays, as data.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { conciseItem, shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import { NAME_FINDING_NAMES_NONE } from "../tools/dependency-check-reason.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const at = (daysFromNow: number, now: Date) => new Date(now.getTime() + daysFromNow * DAY).toISOString();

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

/** The registry with `name` on it (two releases, `oldDays` and `newDays` old) and npm's download counts. */
function registry(name: string, hostNow: Date, weekly: number, oldDays = -400, newDays = -1): Net {
  const net: Net = emptyNet();
  net.npm[name] = npmDoc(name, { "1.0.0": { at: at(oldDays, hostNow) }, "1.0.1": { at: at(newDays, hostNow) } });
  stubNet(net);
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const u = new URL(String(input));
    if (u.hostname !== "api.npmjs.org") return inner(input as string, init);
    const names = decodeURIComponent(u.pathname.split("/").pop()!).split(",");
    const counts: Record<string, number> = { [name]: weekly, express: 195_000_000 };
    const one = (n: string) => (n in counts ? { downloads: counts[n], package: n } : null);
    const body = names.length === 1 ? one(names[0]) : Object.fromEntries(names.map((n) => [n, one(n)]));
    return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  });
  return net;
}
type Item = { verdict: string; reason: string; signals: Array<{ id: string; effect: string }>; range_check?: Record<string, unknown> };
const check = async (items: unknown[], hostNow: Date) =>
  (await executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: hostNow })) as unknown as { summary: string; results: Item[] };

describe("a near-miss name asked with a range: no release of it is named to write", () => {
  it("review (an old name nobody installs): the reason ends with why none is named, and the concise answer has no `safe`", async () => {
    const hostNow = new Date();
    registry("expres", hostNow, 12, -400, -30);
    const answer = await check([{ ecosystem: "npm", package: "expres", to: "1.x" }], hostNow);
    const r = answer.results[0];
    expect(r.verdict).toBe("review");
    expect(r.signals.find((s) => s.id === "name_check")?.effect).toBe("review");
    expect(r.reason).toContain("Did you mean express?");
    expect(r.reason.endsWith(` | ${NAME_FINDING_NAMES_NONE}`)).toBe(true);
    expect(r.reason).not.toMatch(/Safe in|Pin exactly|smallest 1\.0\.0|newest 1\.0\.[01]/);
    // The range check stays in the detailed answer, as data.
    expect(r.range_check).toMatchObject({ range: "1.x" });
    // And the summary does not send the agent to it: "write a safe version the item names" is said of no such item.
    expect(answer.summary).not.toMatch(/write a safe version the item names/);
    expect(answer.summary).toContain("no other item names a safe version to write instead");
    const concise = shapeDependencyCheck(answer as never, "concise") as unknown as { results: Array<Record<string, unknown>> };
    expect(concise.results[0]).not.toHaveProperty("safe");
    expect(concise.results[0].reason).toBe(r.reason);
  });

  it("avoid (a name 5 days old): \"Do not install it\" is not followed by a release to pin (it was \"Pin exactly 1.0.0\")", async () => {
    const hostNow = new Date();
    registry("expres", hostNow, 12, -5);
    for (const h of ["registry.npmjs.org", "api.osv.dev"]) noteServerClock(h, new Headers({ date: new Date().toUTCString() }));
    const answer = await check([{ ecosystem: "npm", package: "expres", to: "1.x" }], hostNow);
    const r = answer.results[0];
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toContain("Do not install it");
    expect(r.reason).not.toMatch(/Pin exactly|Safe in/);
    expect(r.reason.endsWith(` | ${NAME_FINDING_NAMES_NONE}`)).toBe(true);
    expect(conciseItem(r as never)).not.toHaveProperty("safe");
  });

  it("the same name on a host 5 hours behind: unknown as before, and nothing to pin (the candidate said \"Pin exactly 1.0.0\")", async () => {
    const hostNow = new Date();
    registry("expres", hostNow, 12, -5);
    for (const h of ["registry.npmjs.org", "api.osv.dev"]) noteServerClock(h, new Headers({ date: new Date(Date.now() + 5 * HOUR).toUTCString() }));
    const answer = await check([{ ecosystem: "npm", package: "expres", to: "1.x" }], hostNow);
    const r = answer.results[0];
    expect(r.verdict).toBe("unknown");
    expect(r.signals.find((s) => s.id === "name_check")?.effect).toBe("review");
    expect(r.reason).not.toMatch(/Pin exactly|Safe in/);
    expect(conciseItem(r as never)).not.toHaveProperty("safe");
  });

  it("an exact version of such a name that is under 3 days old: wait, and no settled release of the name is named to write instead (it was)", async () => {
    const hostNow = new Date();
    registry("expres", hostNow, 12);
    const answer = await check([{ ecosystem: "npm", package: "expres", to: "1.0.1" }], hostNow);
    const r = answer.results[0];
    expect(r.verdict).toBe("wait");
    expect(r.signals.find((s) => s.id === "name_check")?.effect).toBe("review");
    expect(r.reason).toContain("Did you mean express?");
    expect(r.reason).not.toMatch(/Settled release to write instead|safe\.newest/);
    expect(r.reason.endsWith(` | ${NAME_FINDING_NAMES_NONE}`)).toBe(true);
    expect(r).not.toHaveProperty("range_check");
    expect(conciseItem(r as never)).not.toHaveProperty("safe");
    // A plain name keeps its settled release.
    registry("fixture-plainname", hostNow, 12);
    const plain = (await check([{ ecosystem: "npm", package: "fixture-plainname", to: "1.0.1" }], hostNow)).results[0];
    expect(plain.verdict).toBe("wait");
    expect(plain.reason).toContain("Settled release to write instead: 1.0.0");
  });

  it("an exact version of such a name: unchanged (there was no release named beside it)", async () => {
    const hostNow = new Date();
    registry("expres", hostNow, 12);
    const r = (await check([{ ecosystem: "npm", package: "expres", to: "1.0.0" }], hostNow)).results[0];
    expect(r.verdict).toBe("review");
    expect(r.reason).not.toContain(NAME_FINDING_NAMES_NONE);
  });

  it("a name with no finding against it keeps its safe releases: the young pick is passed over and the settled one named", async () => {
    const hostNow = new Date();
    registry("fixture-plainname", hostNow, 12);
    const answer = await check([{ ecosystem: "npm", package: "fixture-plainname", to: "1.x" }], hostNow);
    const r = answer.results[0];
    expect(r.signals.find((s) => s.id === "name_check")?.effect ?? "proceed").not.toMatch(/review|avoid/);
    expect(r.reason).toMatch(/Safe in 1\.x: smallest 1\.0\.0/);
    expect(r.reason).not.toContain(NAME_FINDING_NAMES_NONE);
    expect(conciseItem(r as never)).toHaveProperty("safe");
  });
});
