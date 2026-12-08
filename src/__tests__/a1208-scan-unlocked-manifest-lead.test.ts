// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-08, finding 13. A manifest below the root with no lockfile (and no workspace above
 * that holds it) beside a root lockfile that was read: vulnerability_scan answered with no `summary`
 * at all, `total_vulnerable_packages: 0`, and the gap only in `coverage`, while upgrade_planner led
 * NOT CHECKED for the same project. What that manifest declares (lodash 4.17.20 in the audit's
 * fixture) was never resolved or checked, so the first line now says so.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } }, minimist: { latest: "1.2.8", versions: { "1.2.5": {}, "1.2.8": {} } } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => h.dispose());

const LEAD =
  /^NOT CHECKED: 1 manifest below the root has no lockfile \(apps\/web\/package\.json\), so the 1 dependency it declares was never resolved to installed versions or checked\. The counts in this answer cover the lockfiles that were read, not the whole project\. Generate a lockfile there \(npm install --package-lock-only\) and scan again\./;

describe("a manifest below the root with no lockfile", () => {
  it("leads the summary of a scan that found nothing in the lockfile it read", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", private: true, dependencies: { lodash: "4.17.20" } }));
    const r = await h.scan();
    expect(r.summary).toMatch(LEAD);
    // The counts stay counts of what was read; coverage names the manifest as before.
    expect(r.total_vulnerable_packages).toBe(0);
    expect(r.coverage).toMatchObject({ complete: false, manifests_without_lockfile_count: 1 });
  });

  it("leads before the advisories the lockfile does have, which are said to be of the checked part", async () => {
    h.ADVISORIES.minimist = [adv("GHSA-xvch-5gv4-984h", "minimist", fixedIn("1.2.6"), "npm", "CRITICAL")];
    h.npmProject({ minimist: "1.2.5" }, {}, { minimist: { version: "1.2.5" } });
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", private: true, dependencies: { lodash: "4.17.20" } }));
    const r = await h.scan();
    expect(r.summary).toMatch(LEAD);
    expect(r.summary).toMatch(/In the dependencies that were checked, 1 advisory on 1 package version is rated critical/);
    expect(r.total_vulnerable_packages).toBe(1);
  });

  it("several manifests: counted, the first three named", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    for (const d of ["a", "b", "c", "d"]) h.write(`examples/${d}/package.json`, JSON.stringify({ name: d, version: "1.0.0", dependencies: { lodash: "4.17.20", ms: "2.1.3" } }));
    const r = await h.scan();
    expect(r.summary).toMatch(/^NOT CHECKED: 4 manifests below the root have no lockfile \(examples\/a\/package\.json, examples\/b\/package\.json, examples\/c\/package\.json, \.\.\.\), so the 8 dependencies they declare were never resolved to installed versions or checked\. /);
  });
});

describe("no lead where nothing is left out", () => {
  it("a manifest below the root that declares no dependency", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", private: true }));
    const r = await h.scan();
    expect(r.summary ?? "").not.toMatch(/NOT CHECKED/);
  });

  it("a workspace member the root lockfile holds", async () => {
    const root = { name: "x", version: "1.0.0", workspaces: ["apps/*"], dependencies: { ms: "2.1.3" } };
    h.write("package.json", JSON.stringify(root));
    h.write("apps/web/package.json", JSON.stringify({ name: "web", version: "1.0.0", dependencies: { ms: "2.1.3" } }));
    h.write("package-lock.json", JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": root, "apps/web": { name: "web", version: "1.0.0", dependencies: { ms: "2.1.3" } }, "node_modules/web": { resolved: "apps/web", link: true }, "node_modules/ms": { version: "2.1.3" } } }));
    const r = await h.scan();
    expect(r.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect(r.coverage.complete).toBe(true);
  });

  it("no lockfile at all keeps its own lead and null totals", async () => {
    h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { ms: "^2.1.0" } }));
    const r = await h.scan();
    expect(r.summary).toMatch(/^NOT CHECKED: no lockfile was read for this project/);
    expect(r.summary).not.toMatch(/below the root/);
    expect(r.total_vulnerable_packages).toBeNull();
  });
});
