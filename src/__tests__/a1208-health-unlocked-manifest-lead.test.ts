// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_health beside a manifest below the root that has no lockfile (audit 2026-12-08,
 * finding 13, the part 6.7.1's first fix round left open). With a root lockfile that was read and
 * an `apps/web/package.json` with no lockfile beside it, the answer opened "Health: 100/100" and
 * named the manifest only among the notes at the end of the line. vulnerability_scan leads NOT
 * CHECKED for the same project; the health answer now leads with the same sentence, and says the
 * score is of the checked part.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { executeDependencyHealth } from "../tools/dependency-health.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => h.dispose());

const health = async () => (await executeDependencyHealth(null, { project_path: h.dir }, await h.live())) as unknown as Record<string, any>;

describe("dependency_health beside a manifest with no lockfile", () => {
  it("leads NOT CHECKED with the scan's sentence, and scores the checked part only", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", private: true, dependencies: { lodash: "4.17.20" } }));
    const r = await health();
    expect(r.summary).toMatch(/^NOT CHECKED: 1 manifest below the root has no lockfile \(apps\/web\/package\.json\), so the 1 dependency it declares was never resolved to installed versions or checked\. /);
    expect(r.summary).toMatch(/Health: \d+\/100 over the checked part only \(see scoreCoverage\)/);
    expect(r.summary).not.toMatch(/^Health:/);
    expect(r.scoreCoverage).toMatchObject({ complete: false, basis: "checked_part" });
    expect(r.scoreCoverage.notes.join(" ")).toContain("apps/web/package.json");
    // The score stays a number of what was read, as the scan's totals do.
    expect(typeof r.healthScore).toBe("number");
  });

  it("control: a manifest below the root that declares nothing changes nothing", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", private: true }));
    const r = await health();
    expect(r.summary).toMatch(/^Health: \d+\/100 \(/);
    expect(r.scoreCoverage).toBeUndefined();
  });

  it("control: a project with one lockfile and nothing beside it opens with its score", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    const r = await health();
    expect(r.summary).toMatch(/^Health: \d+\/100 \(/);
  });
});
