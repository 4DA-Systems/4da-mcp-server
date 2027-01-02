// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20, F-UI-2: upgrade_impact's summary must not read as "all fixed".
 *
 * lodash 4.17.20 -> 4.17.21: the summary said "... 2 advisories fixed." while advisories_remaining
 * held 2 (GHSA-r5fr-rjxr-66jc among them: code injection through _.template, which the audit's
 * fixture calls). The summary counted the advisories an upgrade fixes and said nothing of those the
 * target keeps. Now the same sentence says how many still affect the target, and where they are.
 */
import { describe, expect, it } from "vitest";
import { summarize, type SummaryInput } from "../tools/upgrade-impact-report.js";
import { checkAnswer } from "../tools/upgrade-impact-check.js";
import { analyzeUpgradeImpact } from "../tools/upgrade-impact.js";
import { createUpgradeNet } from "../live/upgrade-sources.js";
import type { FetchFn } from "../live/package-archive.js";

const VERSIONS = ["1.0.0", "2.0.0"];

/** demo-lib 1.0.0 and 2.0.0, with the OSV.dev records each version is affected by. */
function net(advisories: Record<string, Array<{ id: string; aliases?: string[] }>>, osvDown = false) {
  const fetch: FetchFn = async (url, init) => {
    if (url === "https://registry.npmjs.org/demo-lib") {
      return Response.json({
        name: "demo-lib",
        "dist-tags": { latest: "2.0.0" },
        time: { "1.0.0": "2025-01-01T00:00:00.000Z", "2.0.0": "2025-02-01T00:00:00.000Z" },
        versions: Object.fromEntries(VERSIONS.map((v) => [v, { dist: { tarball: `https://registry.npmjs.org/demo-lib/-/demo-lib-${v}.tgz` } }])),
      });
    }
    if (url === "https://api.osv.dev/v1/query") {
      if (osvDown) return new Response("unavailable", { status: 503 });
      const { version } = JSON.parse(String(init?.body)) as { version: string };
      return Response.json({ vulns: advisories[version] ?? [] });
    }
    return new Response("not found", { status: 404 });
  };
  return createUpgradeNet(null, fetch);
}

const impact = async (advisories: Record<string, Array<{ id: string; aliases?: string[] }>>, osvDown = false) =>
  (await analyzeUpgradeImpact(
    { package: "demo-lib", ecosystem: "npm", from_version: "1.0.0", to_version: "2.0.0" },
    { net: net(advisories, osvDown), projectRoot: null, installed: [], offline: false, held: null },
  )) as Record<string, any>;

const F1 = { id: "GHSA-f111-1111-1111" };
const F2 = { id: "GHSA-f222-2222-2222" };
const R1 = { id: "GHSA-r111-1111-1111" };
const R2 = { id: "GHSA-r222-2222-2222" };

describe("F-UI-2: the summary counts the advisories the target keeps beside those it fixes", () => {
  it("lodash's shape, 2 fixed and 2 kept: one sentence says both, and where the kept ones are", async () => {
    const r = await impact({ "1.0.0": [F1, F2, R1, R2], "2.0.0": [R1, R2] });
    expect(r.advisories_fixed).toEqual([F1.id, F2.id]);
    expect(r.advisories_remaining).toEqual([R1.id, R2.id]);
    expect(r.summary).toMatch(/, 2 advisories fixed, 2 still affect 2\.0\.0 \(advisories_remaining\)\.$/);
  });

  it("one kept advisory, and none fixed", async () => {
    expect((await impact({ "1.0.0": [F1, R1], "2.0.0": [R1] })).summary).toMatch(/, 1 advisory fixed, 1 still affects 2\.0\.0 \(advisories_remaining\)\.$/);
    expect((await impact({ "1.0.0": [R1], "2.0.0": [R1] })).summary).toMatch(/, 0 advisories fixed, 1 still affects 2\.0\.0 \(advisories_remaining\)\.$/);
  });

  it("two ids of one vulnerability kept are counted once, as the fixed ones are", async () => {
    const pair = [{ id: R1.id, aliases: ["CVE-2025-0009"] }, { id: R2.id, aliases: ["CVE-2025-0009"] }];
    const r = await impact({ "1.0.0": [F1, ...pair], "2.0.0": pair });
    expect(r.advisories_remaining).toEqual([R1.id, R2.id]);
    expect(r.summary).toMatch(/, 1 advisory fixed, 1 still affects 2\.0\.0 \(advisories_remaining\)\.$/);
  });

  it("a target clear of every advisory reads as before (control), and so does OSV.dev unreachable", async () => {
    expect((await impact({ "1.0.0": [F1, F2], "2.0.0": [] })).summary).toMatch(/, 2 advisories fixed\.$/);
    const down = await impact({}, true);
    expect(down.summary).toMatch(/, advisories unknown \(OSV unreachable\)\.$/);
    expect(down.summary).not.toMatch(/still affect/);
  });

  it("the answer's own check refuses a summary that points to advisories_remaining when it has none", () => {
    const summary = "demo-lib 1.0.0 -> 2.0.0: 1 release, this tool's reading flagged 0 entries as breaking, 1 advisory fixed, 1 still affects 2.0.0 (advisories_remaining).";
    const kept = checkAnswer({ package: "demo-lib", advisories_remaining: ["GHSA-r111-1111-1111"], summary });
    expect(kept.violations).toEqual([]);
    const none = checkAnswer({ package: "demo-lib", advisories_remaining: [], summary });
    expect(none.violations).toEqual(["answer: summary points to \\(advisories_remaining\\), which this answer does not have"]);
    expect((none.answer as { summary: string }).summary).not.toMatch(/advisories_remaining/);
  });

  it("summarize names the target as the ecosystem writes it", () => {
    const base: SummaryInput = { pkg: "github.com/acme/x", from: "1.2.0", to: "1.3.0", fromLabel: "v1.2.0", toLabel: "v1.3.0", releases: 1, breaking: 0, touching: 0, touchingSymbols: [], changelog: "complete", advisoriesFixed: 1 };
    expect(summarize({ ...base, advisoriesRemaining: 3 })).toMatch(/1 advisory fixed, 3 still affect v1\.3\.0 \(advisories_remaining\)\.$/);
    expect(summarize({ ...base, advisoriesRemaining: 0 })).toMatch(/1 advisory fixed\.$/);
    expect(summarize({ ...base, advisoriesFixed: null, advisoriesRemaining: 2 })).toMatch(/advisories unknown \(OSV unreachable\)\.$/);
  });
});
