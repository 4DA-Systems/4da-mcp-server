// SPDX-License-Identifier: Apache-2.0
/**
 * Review 10 (hold v3.1, f21c21c): the new sentences, each checked against the case it is given in.
 * Made-up names only (`zq`), stubbed network.
 *
 * Before the fix: W1 said "published 7 days before 1.0.4 was" of a record 7.04 days older (the bound the
 * rule lets through); W2 said "1 more records name it so and are older than 1.0.4 by more than 7 days"
 * of an undated record; W3 (R10-4) let 1.0.4 through on a GHSA record of the same issue published after
 * it, though the issue's first record was published 400 days before (freshness was per record). Now a
 * lead is rounded up to a tenth (7.1), undated records are counted apart, and a record's date is its
 * issue's earliest (the record and every listed record sharing an id or an alias with it): W3 waits.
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
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
const PKG = "zq-wordpkg";
const history = () => npmDoc(PKG, { "1.0.0": { at: daysAgo(300) }, "1.0.1": { at: daysAgo(200) }, "1.0.4": { at: daysAgo(0.5) } });

describe("R10-W1: the stale-record sentence rounds a record 7.04 days older than the release to '7 days', which the rule lets through", () => {
  it("record published 7.04 days before 1.0.4: held, and the sentence must not say it was published 7 days before (the rule's own bound)", async () => {
    net.npm[PKG] = history();
    net.osv = [advisory("GHSA-zq10-w1aa-aaaa", "npm", PKG, "1.0.4", { severity: "HIGH", introduced: "1.0.0", published: daysAgo(0.5 + 7.04) })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: PKG, to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).not.toMatch(/published 7 days before 1\.0\.4 was/);
    expect(ageOf(r).evidence).toContain("but it was published 7.1 days before 1.0.4 was");
  });
  it("control: 6.96 days before: let through", async () => {
    net.npm[PKG] = history();
    net.osv = [advisory("GHSA-zq10-w1bb-aaaa", "npm", PKG, "1.0.4", { severity: "HIGH", introduced: "1.0.0", published: daysAgo(0.5 + 6.96) })];
    stubNet(net);
    expect((await check({ ecosystem: "npm", package: PKG, to: "1.0.4" })).verdict).toBe("proceed");
  });
});

describe("R10-W2: the counted-rest sentence calls an undated record 'older than 1.0.4 by more than 7 days'", () => {
  it("three dated stale records and one undated: the fourth is counted as older by more than 7 days", async () => {
    net.npm[PKG] = history();
    net.osv = [
      advisory("GHSA-zq10-w2aa-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(40) }),
      advisory("GHSA-zq10-w2bb-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(50) }),
      advisory("GHSA-zq10-w2cc-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(60) }),
      advisory("GHSA-zq10-w2dd-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: null }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: PKG, to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).not.toMatch(/1 more records name it so and are older than 1\.0\.4 by more than 7 days/);
    // The three dated ones are said; the fourth, undated, is counted apart. With a fifth, dated, each kind is counted as it is.
    expect(ageOf(r).evidence).toContain(" 1 more record names it so with no publish date for its issue.");
    net.osv = [...net.osv, advisory("GHSA-zq10-w2ee-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(70) })];
    stubNet(net);
    const five = ageOf(await check({ ecosystem: "npm", package: PKG, to: "1.0.4" }));
    expect(five.evidence).toContain(" 1 more record names it so with no publish date for its issue.");
    expect(five.evidence).toContain(" 1 more record names it so and is older than 1.0.4 by more than 7 days.");
  });
});

describe("R10-W3 (R10-4): a stale GHSA beside a fresh alias record (the PYSEC/GO twin published later) no longer lets the release through", () => {
  it("GHSA published 400 days before 1.0.4 names it; an alias record of the same issue published after it names it too: wait, dated by the issue's first record", async () => {
    net.npm[PKG] = history();
    net.osv = [
      advisory("GHSA-zq10-w3aa-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(400), aliases: ["CVE-2025-0001"] }),
      advisory("GHSA-zq10-w3bb-aaaa", "npm", PKG, "1.0.4", { introduced: "1.0.0", published: daysAgo(0.1), aliases: ["CVE-2025-0001"] }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: PKG, to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("The record of GHSA-zq10-w3bb-aaaa names 1.0.4 as fixed, but its issue was first published, as GHSA-zq10-w3aa-aaaa, 399.5 days before 1.0.4 was");
  });
});
