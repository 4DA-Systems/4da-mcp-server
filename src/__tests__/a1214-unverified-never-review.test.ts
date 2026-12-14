// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, M1: an item with something unverified answered review, which the guard hook
 * lets through (it holds avoid, unknown and wait). On 6.7.1, with the npm registry answering HTTP
 * 500 or 404 while OSV.dev answered, express 4.17.1 came back review for its two low and medium
 * advisories, though the reason itself said that what it holds was not checked and that nothing
 * about 4.17.1 was verified; healthy, it is avoid. The summary's NOT CHECKED lead left it out. With
 * no outage at all, express 4.17.99 (never published) answered review while minimist 1.2.99 and
 * ms 2.1.99 answered unknown. The 6.7.1 fix made a failed lookup outrank review in `decide`; these
 * paths never reached `decide`.
 *
 * Now: whatever is left unverified, only an avoid finding is the verdict. A review-level finding
 * (advisories, a near-miss name) is named first in the reason, the verdict is unknown, the item is
 * counted in the NOT CHECKED lead where its advisory check is the incomplete part, and
 * retry_after_seconds is offered as for any other unknown.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { callFindingKey, noteCallFinding, runWithCallBudget } from "../call-budget.js";
import { lateAnswer } from "../late-answer.js";
import type { LiveCache } from "../live/cache.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { NpmPackumentReader } from "../live/npm-packument.js";
import { RateLimiter } from "../live/rate-limiter.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { advisoriesSignal, type AdvisoryFacts, type AdvisoryRef } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-14T00:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const live = () => new LiveIntelligence(new Database(":memory:"));
const check = async (items: unknown[], liveIntel = live()) => executeDependencyCheck(noDb, { items } as never, liveIntel, { now: NOW });

/** Three packages shaped like the audit's: one with a high advisory, one with a low and a medium one, one clean. */
const HIGH = "fixture-high-advisory";
const MINOR = "fixture-minor-advisories";
const CLEAN = "fixture-no-advisory";

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  clearNpmDownloadsMemo();
  net = emptyNet();
  net.npm[HIGH] = npmDoc(HIGH, { "4.17.20": { at: daysAgo(900) }, "4.17.21": { at: daysAgo(800) } });
  net.npm[MINOR] = npmDoc(MINOR, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) }, "4.19.2": { at: daysAgo(300) }, "4.20.0": { at: daysAgo(200) } });
  net.npm[CLEAN] = npmDoc(CLEAN, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
  net.osv.push(advisory("GHSA-high-0000-0001", "npm", HIGH, "4.17.21", { severity: "HIGH" }));
  net.osv.push(advisory("GHSA-lowx-0000-0002", "npm", MINOR, "4.19.2", { severity: "LOW" }));
  net.osv.push(advisory("GHSA-medx-0000-0003", "npm", MINOR, "4.20.0", { severity: "MODERATE" }));
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

const OUTAGE_ITEMS = [
  { ecosystem: "npm", package: HIGH, to: "4.17.20" },
  { ecosystem: "npm", package: MINOR, to: "4.17.1" },
  { ecosystem: "npm", package: CLEAN, to: "2.1.3" },
];

describe("the advisories signal: an unchecked remainder is unknown unless the finding in hand is avoid", () => {
  const ref = (id: string, severity: AdvisoryRef["severity"]): AdvisoryRef => ({ id, severity, summary: id, maintenance: false });
  const facts = (...to: AdvisoryRef[]): AdvisoryFacts => ({ available: true, to, from: [] });
  const item = { ecosystem: "npm" as const, package: MINOR, to: "4.17.1" };
  const unchecked = { status: "unchecked" as const, reason: "the npm registry could not be read" };

  it("low and medium advisories on `to`, what it holds not checked: unknown, the advisories still named (it was review)", () => {
    const s = advisoriesSignal(item, facts(ref("GHSA-lowx-0000-0002", "low"), ref("GHSA-medx-0000-0003", "medium")), unchecked);
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toMatch(/^4\.17\.1 is affected by 2 known advisories: GHSA-lowx-0000-0002 \(low\), GHSA-medx-0000-0003 \(medium\)\./);
    expect(s.evidence).toContain("was not checked (the npm registry could not be read)");
    expect(s.value).toMatchObject({ affecting_to: ["GHSA-lowx-0000-0002", "GHSA-medx-0000-0003"], held_dependencies_unchecked: "the npm registry could not be read" });
  });

  it("a high advisory on `to` is avoid whatever was not checked", () => {
    expect(advisoriesSignal(item, facts(ref("GHSA-high-0000-0001", "high")), unchecked).effect).toBe("avoid");
  });
});

describe("the registry fails while OSV.dev answers", () => {
  const expectUnknownWithAdvisories = (out: Awaited<ReturnType<typeof check>>, blocked: RegExp) => {
    const [high, minor, clean] = out.results;
    expect(high.verdict).toBe("avoid");
    expect(minor.verdict).toBe("unknown");
    expect(clean.verdict).toBe("unknown");
    // The advisories that were read lead the reason; what could not be verified follows.
    expect(minor.reason).toMatch(/^advisories: 4\.17\.1 is affected by 2 known advisories: GHSA-lowx-0000-0002 \(low\), GHSA-medx-0000-0003 \(medium\)\./);
    expect(minor.reason).toMatch(blocked);
    expect(minor.signals.find((s) => s.id === "advisories")).toMatchObject({ effect: "unknown", value: { affecting_to: ["GHSA-lowx-0000-0002", "GHSA-medx-0000-0003"] } });
    // The item is counted with the other one whose advisory check is incomplete.
    expect(out.summary).toMatch(/^NOT CHECKED: the advisory check is incomplete for 2 of 3 items \(each reason says why\)/);
    expect(out.summary).toContain("3 checked: 1 avoid, 2 unknown.");
  };

  it("HTTP 503 for every registry read: low and medium advisories are unknown and counted in the NOT CHECKED lead (it was review, and left out)", async () => {
    net.failing = ["registry.npmjs.org"];
    expectUnknownWithAdvisories(await check(OUTAGE_ITEMS), /nothing about 4\.17\.1 was verified/);
  });

  it("HTTP 404 for every registry read: the same", async () => {
    net.npm = {};
    expectUnknownWithAdvisories(await check(OUTAGE_ITEMS), /is not on the public npm registry/);
  });

  it("control, the registry answering: avoid, review, proceed, and no NOT CHECKED lead", async () => {
    const out = await check(OUTAGE_ITEMS);
    expect(out.results.map((r) => r.verdict)).toEqual(["avoid", "review", "proceed"]);
    expect(out.summary).not.toMatch(/NOT CHECKED/);
  });
});

describe("a version the registry never published", () => {
  it("low and medium advisories whose ranges cover it: unknown, as for any other version that does not exist (it was review)", async () => {
    const out = await check([
      { ecosystem: "npm", package: MINOR, to: "4.17.99" },
      { ecosystem: "npm", package: HIGH, to: "4.17.19" },
      { ecosystem: "npm", package: CLEAN, to: "2.1.99" },
    ]);
    expect(out.results.map((r) => r.verdict)).toEqual(["unknown", "avoid", "unknown"]);
    const [minor] = out.results;
    expect(minor.reason).toMatch(/^advisories: 4\.17\.99 is affected by 2 known advisories: GHSA-lowx-0000-0002 \(low\), GHSA-medx-0000-0003 \(medium\)\./);
    expect(minor.reason).toContain(`${MINOR}@4.17.99 is not a published version on npm.`);
    expect(JSON.stringify(out.results.map((r) => r.verdict))).not.toContain("review");
  });
});

describe("a near-miss name whose release could not be judged", () => {
  beforeEach(() => {
    // `expres` is one edit from express; the stub answers no download count, so the name is not established.
    net.npm["expres"] = npmDoc("expres", { "0.0.5": { at: "2012-10-10T03:49:52.879Z" } });
  });

  it("a version the registry does not list: unknown, the name finding first (it was review)", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "expres", to: "9.9.9" }])).results;
    expect(r.signals.find((s) => s.id === "name_check")!.effect).toBe("review");
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toMatch(/^name_check: expres is one character away from express/);
    expect(r.reason).toContain("expres@9.9.9 is not a published version on npm.");
  });

  it("a constraint no release matches: unknown, the name finding first (it was review)", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "expres", to: "^9.0.0" }])).results;
    expect(r.signals.find((s) => s.id === "name_check")!.effect).toBe("review");
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toMatch(/^name_check: expres is one character away from express/);
    expect(r.reason).toContain("No published, non-withdrawn release of expres matches ^9.0.0.");
  });

  it("control, a published release of the same name: review, as before (nothing is unverified)", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "expres", to: "0.0.5" }])).results;
    expect(r.verdict).toBe("review");
  });
});

describe("this server's own request limit, with a review-level advisory already read", () => {
  it("unknown with retry_after_seconds, as for any other item the limit held back (it was review, with no retry offered)", async () => {
    const liveIntel = live();
    const limiter = new RateLimiter({ npm: { maxPerMinute: 1 } });
    limiter.consume("npm");
    const inner = liveIntel as unknown as { cache: LiveCache; npmPackuments: NpmPackumentReader };
    inner.npmPackuments = new NpmPackumentReader(inner.cache, limiter);
    const out = await check([{ ecosystem: "npm", package: MINOR, to: "4.17.1" }], liveIntel);
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    expect(r.retry_after_seconds).toBeGreaterThanOrEqual(1);
    expect(r.reason).toMatch(/^advisories: 4\.17\.1 is affected by 2 known advisories/);
    expect(r.reason).toContain("this server's own request limit for the npm registry was reached");
    expect(out.summary).toMatch(/^NOT CHECKED: 1 of 1 item could not be checked: this server's own request limit for the npm registry was reached/);
  });
});

describe("the call's time budget ends with a review-level finding in hand", () => {
  let priorBudget: string | undefined;
  beforeEach(() => {
    priorBudget = process.env.FOURDA_CALL_BUDGET_MS;
  });
  afterEach(() => {
    if (priorBudget === undefined) delete process.env.FOURDA_CALL_BUDGET_MS;
    else process.env.FOURDA_CALL_BUDGET_MS = priorBudget;
  });

  it("the dispatcher's late answer: unknown, the finding first; only an avoid in hand is a verdict (it was review)", async () => {
    const items = [
      { ecosystem: "npm", package: MINOR, to: "4.17.1" },
      { ecosystem: "npm", package: HIGH, to: "4.17.20" },
      { ecosystem: "npm", package: CLEAN, to: "2.1.3" },
    ];
    const late = await runWithCallBudget(Date.now(), async () => {
      noteCallFinding(callFindingKey("npm", MINOR, "4.17.1"), "review", `GHSA-lowx-0000-0002, GHSA-medx-0000-0003 affect ${MINOR} 4.17.1 (OSV.dev)`);
      noteCallFinding(callFindingKey("npm", HIGH, "4.17.20"), "avoid", `GHSA-high-0000-0001 affects ${HIGH} 4.17.20 (OSV.dev)`);
      return lateAnswer("dependency_check", { items }, 20_000) as { summary: string; results: Array<{ verdict: string; reason: string }> };
    });
    expect(late.results.map((r) => r.verdict)).toEqual(["unknown", "avoid", "unknown"]);
    expect(late.results[0].reason).toMatch(/^GHSA-lowx-0000-0002, GHSA-medx-0000-0003 affect fixture-minor-advisories 4\.17\.1 \(OSV\.dev\) \| The rest of the check did not finish within 20 s \(NOT CHECKED\)/);
    expect(late.results[0].reason).toContain("so the verdict is unknown");
    expect(late.results[0].reason).not.toMatch(/this is (?:avoid|at least review)/);
    expect(late.results[1].reason).toContain("this is avoid, never a proceed");
    expect(late.summary).toContain("3 checked: 1 avoid, 2 unknown.");
    expect(late.summary).not.toMatch(/review stands/);
  });

  it("an item still running when the budget ends: unknown (not_checked: time_budget), the advisories already read named first (it was review)", async () => {
    process.env.FOURDA_CALL_BUDGET_MS = "3000";
    // `latest` is 4.17.1, which brings in a dependency 4.17.0 did not have. OSV.dev answers for it (low and
    // medium), and then the read of the new dependency's first-publish date (its full packument) never answers.
    // (For an exact `to` the package's advisory list is noted first, grade unread, and that already counts as avoid.)
    const NEW_DEP = "fixture-new-dependency";
    net.npm[MINOR] = npmDoc(MINOR, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900), dependencies: { [NEW_DEP]: "^1.0.0" } } });
    net.npm[NEW_DEP] = npmDoc(NEW_DEP, { "1.0.0": { at: daysAgo(700) } });
    const routed = globalThis.fetch;
    const fullPackument = (init?: RequestInit) => (init?.headers as Record<string, string> | undefined)?.Accept === "application/json";
    vi.stubGlobal("fetch", (input: string | URL, init?: RequestInit) =>
      String(input) === `https://registry.npmjs.org/${NEW_DEP}` && fullPackument(init) ? new Promise<Response>(() => undefined) : routed(input, init),
    );
    const out = await runWithCallBudget(Date.now(), () =>
      check([
        { ecosystem: "npm", package: MINOR, to: "latest" },
        { ecosystem: "npm", package: CLEAN, to: "2.1.3" },
      ]),
    );
    const [slow, done] = out.results;
    expect(done.verdict).toBe("proceed");
    expect(slow.not_checked).toBe("time_budget");
    expect(slow.verdict).toBe("unknown");
    expect(slow.reason).toMatch(/^GHSA-lowx-0000-0002, GHSA-medx-0000-0003 affect fixture-minor-advisories 4\.17\.1 \(OSV\.dev\) \| The rest of the check did not finish within/);
    expect(out.summary).toMatch(/^NOT CHECKED: 1 of 2 items did not finish within/);
  }, 15_000);
});
