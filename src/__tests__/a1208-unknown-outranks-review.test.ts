// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-08, finding 4: with OSV.dev unreachable, a release that answers avoid when it can
 * be read (react-router-dom 7.1.0, Django 5.0, express 4.17.1) answered review, because another
 * signal asked for review (a major jump, a Python requirement, a downgrade) and "a concrete review
 * finding wins over a missing source". The guard hook lets review through and holds unknown, so an
 * OSV outage turned a held install into one that went ahead. The call's summary read
 * "3 checked: 3 review" with no NOT CHECKED lead.
 *
 * Now: avoid > unknown > wait > review > proceed, in decide and in worseVerdict, and the summary
 * leads NOT CHECKED whenever OSV.dev gave no answer for an item.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { worseVerdict } from "../tools/dependency-check-resolution.js";
import { decide, PRECEDENCE, type Signal, type Verdict } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-08T00:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const sig = (id: Signal["id"], effect: Signal["effect"], evidence: string): Signal => ({ id, value: null, evidence, effect });

const OSV_DOWN = sig("advisories", "unknown", "OSV.dev could not be reached: lookup failed or was rate limited");
const MAJOR = sig("upgrade_type", "review", "6.28.0 -> 7.1.0: major: breaking version range.");
const YOUNG = sig("release_age", "wait", "7.1.0 was published 1 day ago; releases younger than 3 days are held.");

describe("decide: a failed lookup is never answered review", () => {
  it("the order is avoid > unknown > wait > review > proceed", () => {
    expect([...PRECEDENCE]).toEqual(["avoid", "unknown", "wait", "review", "proceed"]);
  });

  it("OSV.dev unreachable and a major jump: unknown, with the review finding listed beside it (it was review)", () => {
    const d = decide([OSV_DOWN, MAJOR, sig("yanked_or_deprecated", "proceed", "7.1.0 is neither yanked nor deprecated.")]);
    expect(d.verdict).toBe("unknown");
    expect(d.reason).toMatch(/^advisories: OSV\.dev could not be reached/);
    expect(d.reason).toContain("upgrade_type: 6.28.0 -> 7.1.0: major");
  });

  it.each<[Signal["id"], string]>([
    ["release_age", "The registry gives no publish time for 7.1.0."],
    ["module_path_case", "the same module under its lower-case path could not be checked"],
    ["python_support", "Whether 7.1.0 supports this project's Python was not checked."],
    ["install_script_added", "Install scripts of 6.28.0 are unknown (release metadata gone)."],
    ["new_dependencies", "Dependency lists for 7.1.0 or 6.28.0 are unavailable."],
  ])("any failed lookup (%s) outranks a review finding", (id, evidence) => {
    const d = decide([sig("advisories", "proceed", "No known vulnerability affects 7.1.0."), sig(id, "unknown", evidence), MAJOR]);
    expect(d.verdict).toBe("unknown");
    expect(d.reason).toContain(evidence);
    expect(d.reason).toContain("upgrade_type:");
  });

  it("a failed lookup, the age hold and a review finding: unknown, and both findings are in the reason", () => {
    const d = decide([OSV_DOWN, YOUNG, MAJOR]);
    expect(d.verdict).toBe("unknown");
    expect(d.reason).toContain("release_age: 7.1.0 was published 1 day ago");
    expect(d.reason).toContain("upgrade_type:");
  });

  it("only a concrete avoid finding outranks a failed lookup, and it still says what was not checked", () => {
    const d = decide([OSV_DOWN, MAJOR, sig("yanked_or_deprecated", "avoid", "7.1.0 is yanked.")]);
    expect(d.verdict).toBe("avoid");
    expect(d.reason).toContain("yanked_or_deprecated: 7.1.0 is yanked.");
    expect(d.reason).toContain("NOT CHECKED: advisories: OSV.dev could not be reached");
  });

  it("with every source read the review finding stands as before", () => {
    expect(decide([sig("advisories", "proceed", "No known vulnerability affects 7.1.0."), MAJOR]).verdict).toBe("review");
    expect(decide([sig("advisories", "proceed", "No known vulnerability affects 7.1.0."), MAJOR, YOUNG]).verdict).toBe("wait");
  });
});

describe("worseVerdict: the same order when two releases are judged for one answer", () => {
  it.each<[Verdict, Verdict, Verdict]>([
    ["review", "unknown", "unknown"],
    ["unknown", "review", "unknown"],
    ["wait", "unknown", "unknown"],
    ["wait", "review", "wait"],
    ["avoid", "unknown", "avoid"],
    ["proceed", "review", "review"],
    ["proceed", "unknown", "unknown"],
  ])("%s with %s is %s", (a, b, worse) => {
    expect(worseVerdict(a, b)).toBe(worse);
  });
});

describe("end to end: OSV.dev refused while the registries answer", () => {
  let net: Net;
  let restore: () => void;
  beforeAll(() => {
    restore = onlineForTests();
  });
  afterAll(() => restore());
  beforeEach(() => {
    net = emptyNet();
    // A major line whose first release has a high advisory, fixed in 7.2.0. All releases are old.
    net.npm["routerish"] = npmDoc("routerish", { "6.28.0": { at: daysAgo(500) }, "7.1.0": { at: daysAgo(300) }, "7.2.0": { at: daysAgo(200) } });
    net.npm["steady"] = npmDoc("steady", { "2.0.0": { at: daysAgo(500) }, "2.0.1": { at: daysAgo(300) } });
    net.osv.push(advisory("GHSA-aaaa-bbbb-cccc", "npm", "routerish", "7.2.0", { severity: "HIGH", introduced: "7.0.0" }));
    stubNet(net);
  });
  afterEach(() => vi.unstubAllGlobals());

  const ITEMS = [
    { ecosystem: "npm", package: "routerish", from: "6.28.0", to: "7.1.0" },
    { ecosystem: "npm", package: "steady", from: "2.0.0", to: "2.0.1" },
  ];
  const run = async () => executeDependencyCheck(noDb, { items: ITEMS } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW });

  it("control, OSV.dev answering: the vulnerable major is avoid and the patch release is proceed", async () => {
    const out = await run();
    expect(out.results.map((r) => r.verdict)).toEqual(["avoid", "proceed"]);
    expect(out.summary).not.toMatch(/^NOT CHECKED/);
  });

  it("OSV.dev down: the vulnerable major is unknown (it was review), and the summary leads NOT CHECKED", async () => {
    net.down = ["api.osv.dev"];
    const out = await run();
    const [major, patch] = out.results;
    // The review finding is still there, beside what was not checked.
    expect(major.signals.find((s) => s.id === "upgrade_type")!.effect).toBe("review");
    expect(major.signals.find((s) => s.id === "advisories")!.effect).toBe("unknown");
    expect(major.verdict).toBe("unknown");
    expect(major.reason).toContain("OSV.dev could not be reached");
    expect(major.reason).toContain("upgrade_type:");
    expect(patch.verdict).toBe("unknown");
    expect(out.summary).toMatch(/^NOT CHECKED: none of the 2 items could be checked/);
    expect(JSON.stringify(out.results.map((r) => r.verdict))).not.toContain("review");
    // Only OSV.dev failed: the lead does not say the registries could not be read.
    expect(out.summary).toContain("(OSV.dev could not be read; each reason says what failed)");
  });

  it("OSV.dev down and one item avoid on its own evidence: not every item is unknown, and the summary still leads NOT CHECKED", async () => {
    const doc = npmDoc("retired", { "1.0.0": { at: daysAgo(900) }, "1.0.1": { at: daysAgo(800) } }) as { versions: Record<string, Record<string, unknown>> };
    doc.versions["1.0.1"].deprecated = "No longer maintained.";
    net.npm["retired"] = doc;
    net.down = ["api.osv.dev"];
    const out = await executeDependencyCheck(
      noDb,
      { items: [{ ecosystem: "npm", package: "retired", from: "1.0.0", to: "1.0.1" }, ITEMS[0]] } as never,
      new LiveIntelligence(new Database(":memory:")),
      { now: NOW },
    );
    expect(out.results.map((r) => r.verdict)).toEqual(["avoid", "unknown"]);
    expect(out.results[0].reason).toContain("NOT CHECKED: advisories: OSV.dev could not be reached");
    expect(out.summary).toMatch(/^NOT CHECKED: the advisory answer of OSV\.dev is missing for 2 of 2 items \(each reason says why\): their advisories were not checked, so none of them is a clean result\. Call dependency_check again for them\. 2 checked: 1 avoid, 1 unknown\./);
  });
});
