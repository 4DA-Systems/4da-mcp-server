// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R3. Three places where the four project tools disagreed with each other or
 * with vulnerability_scan's own `coverage.complete`:
 *
 * (a) a manifest below the root with no lockfile, beside a lockfile that was read:
 *     vulnerability_scan, dependency_health and upgrade_planner led NOT CHECKED, and
 *     what_should_i_know said nothing and could answer safe_to_delegate over it;
 * (b) a manifest of an ecosystem or format this server does not read: the other three led with the
 *     NOT CHECKED sentence, the briefing with its own "NOT COVERED" wording;
 * (c) a project that has only a pinned requirements.txt (and every Go project): `coverage.complete`
 *     was false, under no lead in any tool and "all healthy" in dependency_health.
 *
 * Now the briefing leads with the sentences the other three lead with, and a note about what a scan
 * of that kind of project covers no longer makes the scan incomplete by itself: where `complete` is
 * false because a dependency of the project went unchecked, every tool leads NOT CHECKED, and the
 * clean shapes stay clean.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { executeDependencyHealth } from "../tools/dependency-health.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
  h.PYPI = { six: { "1.17.0": {} } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => h.dispose());

const TASK = "Rename the config loader function and update its callers";
const pkg = (name: string, dependencies: Record<string, string>, extra: Record<string, unknown> = {}) => JSON.stringify({ name, version: "1.0.0", private: true, dependencies, ...extra });
const PIPLOCK = JSON.stringify({ _meta: { hash: { sha256: "x" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }] }, default: { six: { hashes: [], index: "pypi", version: "==1.17.0" } }, develop: {} });
const PIPFILE = '[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nsix = "*"\n';

/** The four answers over the project as it stands. */
async function four(): Promise<{ scan: Record<string, any>; health: Record<string, any>; plan: Record<string, any>; brief: Record<string, any> }> {
  const scan = await h.scan();
  const health = (await executeDependencyHealth(null, {}, await h.live())) as unknown as Record<string, any>;
  const plan = (await h.plan()).result;
  const brief = (await executeWhatShouldIKnow(null, { packages: [], task: TASK }, await h.live())) as unknown as Record<string, any>;
  return { scan, health, plan, brief };
}
const sentence = (summary: string) => /^NOT CHECKED: .*?(?:and scan again\.|how to have it checked\)\.)/.exec(summary)?.[0] ?? null;

describe("what_should_i_know leads with the sentence the other three tools lead with", () => {
  it("(a) a manifest below the root with no lockfile: the same NOT CHECKED sentence, and never safe_to_delegate (it said nothing)", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("tools/gen/package.json", pkg("gen", { ms: "^2.0.0" }));
    const { scan, health, plan, brief } = await four();
    const lead = "NOT CHECKED: 1 manifest below the root has no lockfile (tools/gen/package.json), so the 1 dependency it declares was never resolved to installed versions or checked. The counts in this answer cover the lockfiles that were read, not the whole project. Generate a lockfile there (npm install --package-lock-only) and scan again.";
    expect(scan.coverage.complete).toBe(false);
    expect(scan.summary.startsWith(lead)).toBe(true);
    expect(health.summary.startsWith(lead)).toBe(true);
    expect(plan.summary).toMatch(/^NOT CHECKED: /);
    expect(brief.summary.startsWith(lead)).toBe(true);
    expect(brief.delegation_assessment.level).toBe("review_needed");
    expect(brief.delegation_assessment.reason).toContain("the scan of this project left dependencies of its own not checked (1 manifest below the root has no lockfile (tools/gen/package.json))");
    expect(brief.delegation_assessment.reason).not.toMatch(/Vulnerability scan ready; nothing version-confirmed/);
  });

  it("(a) several: counted, the first three named", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    for (const dir of ["a", "b", "c", "d"]) h.write(`tools/${dir}/package.json`, pkg(dir, { ms: "^2.0.0" }));
    const { brief } = await four();
    expect(brief.summary).toMatch(/^NOT CHECKED: 4 manifests below the root have no lockfile \(tools\/a\/package\.json, tools\/b\/package\.json, tools\/c\/package\.json, \.\.\.\)/);
    expect(brief.delegation_assessment.level).toBe("review_needed");
    expect(brief.delegation_assessment.reason).toContain("4 manifests below the root have no lockfile (tools/a/package.json, tools/b/package.json, tools/c/package.json, ...)");
  });

  it("(b) a manifest of an ecosystem this server does not read: the same NOT CHECKED sentence, no 'NOT COVERED' lead of its own", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("android/build.gradle", "buildscript { repositories { google() } }\n");
    const { scan, health, plan, brief } = await four();
    const lead = sentence(scan.summary)!;
    expect(lead).toMatch(/^NOT CHECKED: 1 manifest or lockfile of an ecosystem or format this server does not read \(Maven: android\/build\.gradle\)\. None of that was checked against advisories/);
    expect(scan.coverage.complete).toBe(false);
    expect(health.summary.startsWith(lead)).toBe(true);
    expect(plan.summary.startsWith(lead)).toBe(true);
    expect(brief.summary.startsWith(lead)).toBe(true);
    expect(brief.summary).not.toMatch(/NOT COVERED/);
    expect(brief.delegation_assessment.level).toBe("review_needed");
    expect(brief.delegation_assessment.reason).toMatch(/manifests of ecosystems this server does not read/);
  });

  it("(b) a format it does not read (setup.py's install_requires) beside pinned requirements: the same", async () => {
    h.write("requirements.txt", "six==1.17.0\n");
    h.write("setup.py", 'from setuptools import setup\nsetup(name="x", install_requires=open("requirements.txt").read().split())\n');
    const { scan, health, brief } = await four();
    const lead = sentence(scan.summary)!;
    expect(lead).toMatch(/^NOT CHECKED: 1 manifest or lockfile of an ecosystem or format this server does not read \(PyPI: setup\.py\)\./);
    expect(health.summary.startsWith(lead)).toBe(true);
    expect(brief.summary.startsWith(lead)).toBe(true);
    expect(brief.summary).not.toMatch(/NOT COVERED/);
    expect(brief.delegation_assessment.level).toBe("review_needed");
  });
});

describe("coverage.complete and the four answers agree", () => {
  it("(c) only a pinned requirements.txt: complete, with the note, and no lead anywhere (complete was false under 'all healthy')", async () => {
    h.write("requirements.txt", "six==1.17.0\n");
    const { scan, health, plan, brief } = await four();
    expect(scan.coverage.complete).toBe(true);
    expect(scan.coverage.note).toMatch(/^Nothing found under the root was left out: 0 lockfiles and 1 pinned manifest read, and OSV\.dev answered for all 1 dependency\. PyPI: requirements\.txt pins only the packages listed: unless that is every installed package \(a pip freeze of the whole environment\), what they depend on is pinned nowhere and was not checked\./);
    expect(scan.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect(health.summary).toMatch(/^Health: 100\/100 .*all healthy/);
    expect(health.scoreCoverage).toBeUndefined();
    expect(plan.vulnerabilityDataAvailable).toBe(true);
    expect(plan.summary).not.toMatch(/NOT CHECKED/);
    expect(brief.summary).not.toMatch(/NOT CHECKED/);
    expect(brief.delegation_assessment.level).toBe("safe_to_delegate");
  });

  it("(c) the note rides with an incomplete scan too, and does not replace its lead", async () => {
    h.write("requirements.txt", "six==1.17.0\nthrift>=0.8.0\n");
    const { scan } = await four();
    expect(scan.coverage.complete).toBe(false);
    expect(scan.coverage.note).toMatch(/NOT CHECKED \(no pinned version\)/);
    expect(scan.coverage.note).toMatch(/pins only the packages listed/);
    expect(scan.summary).toMatch(/^NOT CHECKED: 1 requirement in requirements\.txt names no exact version \(thrift\)/);
  });

  const CLEAN: Array<{ name: string; make: () => void }> = [
    { name: "a clean npm project", make: () => h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } }) },
    {
      name: "an npm workspace whose member's manifest the root lockfile holds",
      make: () => {
        h.write("package.json", pkg("app", {}, { workspaces: ["packages/*"] }));
        h.write("packages/a/package.json", pkg("a", { ms: "^2.1.0" }));
        h.write(
          "package-lock.json",
          JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "": { name: "app", version: "1.0.0", workspaces: ["packages/*"] }, "node_modules/ms": { version: "2.1.3" }, "node_modules/a": { resolved: "packages/a", link: true }, "packages/a": { name: "a", version: "1.0.0", dependencies: { ms: "^2.1.0" } } } }),
        );
      },
    },
    {
      name: "an example manifest below the root that declares no dependency",
      make: () => {
        h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
        h.write("examples/basic/package.json", JSON.stringify({ name: "basic", private: true, scripts: { start: "node ." } }));
      },
    },
    {
      name: "a Pipfile.lock beside a root requirements.txt that pins nothing",
      make: () => {
        h.write("Pipfile", PIPFILE);
        h.write("Pipfile.lock", PIPLOCK);
        h.write("requirements.txt", "six>=1.0\n");
      },
    },
  ];
  it.each(CLEAN)("$name stays clean: complete, and no NOT CHECKED in any of the four", async ({ make }) => {
    make();
    const { scan, health, plan, brief } = await four();
    expect(scan.coverage.complete).toBe(true);
    expect(scan.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect(health.summary).toMatch(/^Health: /);
    expect(health.summary).not.toMatch(/NOT CHECKED/);
    expect(plan.vulnerabilityDataAvailable).toBe(true);
    expect(plan.summary).not.toMatch(/NOT CHECKED/);
    expect(brief.summary).not.toMatch(/NOT CHECKED/);
    expect(brief.delegation_assessment.level).toBe("safe_to_delegate");
  });

  const GAPS: Array<{ name: string; make: () => void }> = [
    { name: "a requirement with no pinned version", make: () => h.write("requirements.txt", "six==1.17.0\nthrift>=0.8.0\n") },
    {
      name: "a manifest below the root with no lockfile",
      make: () => {
        h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
        h.write("third_party/other/package.json", pkg("other", { ms: "^2.0.0" }));
      },
    },
    {
      name: "a manifest of an ecosystem this server does not read",
      make: () => {
        h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
        h.write("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>y</artifactId><version>1</version></project>\n");
      },
    },
  ];
  it.each(GAPS)("$name: complete is false and every one of the four leads NOT CHECKED", async ({ make }) => {
    make();
    const { scan, health, plan, brief } = await four();
    expect(scan.coverage.complete).toBe(false);
    for (const answer of [scan, health, plan, brief]) expect(answer.summary).toMatch(/^NOT CHECKED: /);
    expect(health.summary).not.toMatch(/all healthy/);
    expect(plan.vulnerabilityDataAvailable).toBe(false);
    expect(brief.delegation_assessment.level).not.toBe("safe_to_delegate");
  });
});
