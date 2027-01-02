// SPDX-License-Identifier: Apache-2.0
/**
 * `dependency_health` on a project whose dependencies are all installed from git (review C2 of 2026-12-27, a MINOR;
 * in 6.7.2 too): nothing is a registry release, so nothing is checked, and the answer said "No manifest or lockfile of
 * a supported ecosystem was found" beside a package.json and a package-lock.json it had read. The other tools say
 * NOT CHECKABLE. It now says what was read and why none of it was checked.
 *
 * Every request is recorded and refused: nothing leaves the process.
 */
import { describe, expect, it } from "vitest";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask } = requestsOfLayouts();

const files = {
  "package.json": JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies: { "zq-one": "github:zq-org/zq-one", "zq-two": "git+https://git.zq-company.invalid/zq-two.git" } }),
  "package-lock.json": JSON.stringify({
    name: "zq-app",
    version: "1.0.0",
    lockfileVersion: 3,
    packages: {
      "": { name: "zq-app", version: "1.0.0", dependencies: { "zq-one": "github:zq-org/zq-one", "zq-two": "git+https://git.zq-company.invalid/zq-two.git" } },
      "node_modules/zq-one": { version: "1.0.0", resolved: "git+ssh://git@github.com/zq-org/zq-one.git#0123456789abcdef0123456789abcdef01234567" },
      "node_modules/zq-two": { version: "2.0.0", resolved: "git+https://git.zq-company.invalid/zq-two.git#89abcdef0123456789abcdef0123456789abcdef" },
    },
  }),
};

describe("dependency_health on a project of git dependencies only", () => {
  it("says they were read and are no registry releases, never that no manifest was found; and sends neither name", async () => {
    const got = await ask({ files }, null, []);
    expect(got.naming("zq-one")).toEqual([]);
    expect(got.naming("zq-two")).toEqual([]);
    const { executeDependencyHealth } = await import("../tools/dependency-health.js");
    const { getLiveIntelligence } = await import("../live-singleton.js");
    const result = (await executeDependencyHealth(null as never, {}, getLiveIntelligence() as never)) as { summary: string; healthScore: number | null; withheldReason?: string };
    expect(result.healthScore).toBeNull();
    expect(result.summary).toMatch(/^Nothing was checked, so there is no health score; this is not a healthy result\. NOT CHECKED: 2 dependencies are installed from git, a URL or a local archive \(zq-one, zq-two\), which the registry package's advisories do not describe\./);
    expect(result.summary).not.toContain("No manifest or lockfile of a supported ecosystem was found");
  });
});
