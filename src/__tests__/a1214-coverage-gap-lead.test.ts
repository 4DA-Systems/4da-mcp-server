// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, M4. A scan whose coverage is incomplete because a dependency the project itself
 * declares or installs was never checked answered with no `summary` and
 * `total_vulnerable_packages: 0`, the gap only in `coverage` (`complete: false`): `six==1.17.0`
 * beside `thrift>=0.8.0`, beside a git dependency, beside an included requirements file. The
 * server's instructions say an answer starting NOT CHECKED or STALE is incomplete, never clean;
 * this one did not start that way. The same projects read "Health: 100/100 ... all healthy" in
 * dependency_health, "0 recommendations", `vulnerabilityDataAvailable: true` in upgrade_planner,
 * and "Task touches thrift. Delegation: safe_to_delegate." in what_should_i_know.
 *
 * Every one of the four now leads with one NOT CHECKED sentence (tools/coverage-gap-lead.ts).
 * What is left out by design, or not known to hold an unchecked dependency, stays a note and
 * never leads: the controls at the end.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyHealth } from "../tools/dependency-health.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { uncheckedClauses, uncheckedDependenciesLine } from "../tools/coverage-gap-lead.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } }, lodash: { latest: "4.17.21", versions: { "4.17.21": {} } }, minimist: { latest: "1.2.8", versions: { "1.2.5": {}, "1.2.8": {} } } };
  h.PYPI = { six: { "1.17.0": {} }, thrift: { "0.22.0": {} }, certifi: { "2026.1.4": {} }, requests: { "2.32.3": {} }, urllib3: { "1.26.4": {}, "1.26.19": {} } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => h.dispose());

const health = async () => (await executeDependencyHealth(null, {}, await h.live())) as unknown as Record<string, any>;
const briefing = async (task: string) => (await executeWhatShouldIKnow(null, { packages: [], task }, await h.live())) as unknown as Record<string, any>;

/** The three shapes of the audit's probe (A/scripts/fixture2.mjs) and three more of the same class. */
const SHAPES: Array<{ name: string; make: () => void; lead: RegExp }> = [
  {
    name: "a pinned requirement beside one with no pinned version",
    make: () => h.write("requirements.txt", "six==1.17.0\nthrift>=0.8.0\n"),
    lead: /^NOT CHECKED: 1 requirement in requirements\.txt names no exact version \(thrift\), so no installed version is known for it\. None of that was checked against advisories, so this is not a clean result for the whole project: the counts in this answer cover what was checked/,
  },
  {
    name: "a pinned requirement beside a git dependency",
    make: () => h.write("requirements.txt", "six==1.17.0\nrequests @ git+https://github.com/psf/requests.git@v2.32.3\n"),
    lead: /^NOT CHECKED: 1 dependency is installed from git, a URL or a local archive \(requests\), which the registry package's advisories do not describe\. None of that was checked against advisories/,
  },
  {
    name: "an included requirements file with no pinned version",
    make: () => {
      h.write("requirements.txt", "-r requirements/base.txt\nsix==1.17.0\n");
      h.write("requirements/base.txt", "certifi>=2019.9.11\n");
    },
    lead: /^NOT CHECKED: 1 requirement in requirements\/base\.txt names no exact version \(certifi\), so no installed version is known for it\. /,
  },
  {
    name: "an npm lockfile that installs one dependency from git",
    make: () => {
      const root = { name: "x", version: "1.0.0", dependencies: { ms: "2.1.3", lodash: "github:lodash/lodash#4.17.21" } };
      h.write("package.json", JSON.stringify(root));
      h.write(
        "package-lock.json",
        JSON.stringify({
          name: "x",
          lockfileVersion: 3,
          packages: {
            "": root,
            "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz" },
            "node_modules/lodash": { version: "4.17.21", resolved: "git+ssh://git@github.com/lodash/lodash.git#c6e281b878b315c7a10d90f9c2af4cdb112d9625" },
          },
        }),
      );
    },
    lead: /^NOT CHECKED: 1 dependency is installed from git, a URL or a local archive \(lodash\), which the registry package's advisories do not describe\. /,
  },
  {
    name: "a lockfile beside a manifest of an ecosystem this server does not read",
    make: () => {
      h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
      h.write("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>y</artifactId><version>1</version></project>\n");
    },
    lead: /^NOT CHECKED: 1 manifest or lockfile of an ecosystem or format this server does not read \(Maven: pom\.xml\)\. None of that was checked against advisories/,
  },
  {
    name: "pinned requirements beside a package.json with no lockfile",
    make: () => {
      h.write("requirements.txt", "six==1.17.0\n");
      h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { ms: "^2.1.0", lodash: "^4.17.0" } }));
    },
    lead: /^NOT CHECKED: 2 declared ranges in package\.json, which has no lockfile, are not installed versions\. None of that was checked against advisories/,
  },
];

describe("vulnerability_scan: a dependency the project declares or installs that was not checked leads the answer", () => {
  it.each(SHAPES)("$name: the summary starts NOT CHECKED and names it (it had no summary)", async ({ make, lead }) => {
    make();
    for (const response_format of ["concise", "detailed"]) {
      const r = await h.scan({ response_format });
      expect(r.coverage.complete).toBe(false);
      expect(r.summary).toMatch(lead);
      // The answer's first field is the summary: it is what "an answer starting NOT CHECKED" means.
      expect(Object.keys(r)[0]).toBe("summary");
      // The counts stay counts of what was checked, as beside a manifest below the root with no lockfile.
      expect(r.total_vulnerable_packages).toBe(0);
    }
  });

  it("leads before the advisories that were found, which are said to be of the checked part", async () => {
    h.ADVISORIES.urllib3 = [adv("GHSA-q2q7-5pp4-w6pg", "urllib3", fixedIn("1.26.5"), "PyPI", "CRITICAL")];
    h.write("requirements.txt", "urllib3==1.26.4\nthrift>=0.8.0\n");
    const r = await h.scan();
    expect(r.summary).toMatch(/^NOT CHECKED: 1 requirement in requirements\.txt names no exact version \(thrift\)/);
    expect(r.summary).toMatch(/In the dependencies that were checked, 1 advisory on 1 package version is rated critical/);
    expect(r.total_vulnerable_packages).toBe(1);
  });

  it("a directory walk that stopped early leads too, as it does in the other three tools", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    const li = new LiveIntelligence(new Database(":memory:"));
    const { entries, discovery } = scanProjectTree(h.dir);
    li.initFromProjectTree(h.dir, treeResolutionGroups(entries), { ...discovery, walkTruncated: true });
    const { executeVulnerabilityScan } = await import("../tools/vulnerability-scan.js");
    const r = (await executeVulnerabilityScan(null, { project_path: h.dir }, li)) as Record<string, any>;
    expect(r.coverage.complete).toBe(false);
    expect(r.summary).toMatch(/^NOT CHECKED: the directory walk stopped at its directory bound/);
  });
});

describe("dependency_health: never a bare score or 'all healthy' beside an unchecked dependency", () => {
  it.each(SHAPES)("$name: leads NOT CHECKED, scores the checked part only", async ({ make, lead }) => {
    make();
    const r = await health();
    expect(r.summary).toMatch(lead);
    expect(r.summary).not.toMatch(/^Health:/);
    expect(r.summary).not.toMatch(/all healthy/);
    expect(r.summary).toMatch(/Health: \d+\/100 over the checked part only \(see scoreCoverage\)/);
    expect(r.scoreCoverage).toMatchObject({ complete: false, basis: "checked_part" });
    expect(r.scoreCoverage.notes.join(" ")).toMatch(/^NOT CHECKED: /);
  });
});

describe("upgrade_planner: no plan over an unchecked dependency is called CVE-aware", () => {
  it.each(SHAPES)("$name: the summary starts NOT CHECKED and vulnerabilityDataAvailable is false", async ({ make, lead }) => {
    make();
    const { result } = await h.plan();
    expect(result.summary).toMatch(lead);
    expect(result.vulnerabilityDataAvailable).toBe(false);
  });
});

describe("what_should_i_know: a task is not cleared on a scan that left a dependency of the project unchecked", () => {
  it("a task that touches the requirement with no pinned version is review_needed, and says it was not checked (it was safe_to_delegate)", async () => {
    h.write("requirements.txt", "six==1.17.0\nthrift>=0.8.0\n");
    const r = await briefing("Change how the thrift client is constructed");
    expect(r.task_dependencies.map((d: { package: string }) => d.package)).toEqual(["thrift"]);
    expect(r.delegation_assessment.level).toBe("review_needed");
    expect(r.delegation_assessment.reason).toMatch(/1 requirement in requirements\.txt names no exact version \(thrift\)/);
    expect(r.delegation_assessment.reason).not.toMatch(/Vulnerability scan ready; nothing version-confirmed/);
    expect(r.summary).toMatch(/^NOT CHECKED: 1 requirement in requirements\.txt names no exact version \(thrift\)/);
    // The row for the package the task touches does not read as a cleared one.
    const row = r.task_packages.checked.find((c: { name: string }) => c.name === "thrift");
    expect(row.verdict).toBe("not checked: no installed version is known");
  });

  // Review 2026-12-15, R3: every shape, the ecosystem this server does not read included (the briefing worded that one itself, as NOT COVERED).
  it.each(SHAPES)("$name: never safe_to_delegate, whatever the task names", async ({ make }) => {
    make();
    const r = await briefing("Rename the config loader function and update its callers");
    expect(r.delegation_assessment.level).toBe("review_needed");
    expect(r.delegation_assessment.reason).toMatch(/not checked/i);
    expect(r.summary).toMatch(/^NOT CHECKED: /);
  });
});

describe("controls: no NOT CHECKED lead where no dependency is known to have gone unchecked", () => {
  it("a project with one lockfile and nothing beside it: every tool answers as before", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    const scan = await h.scan();
    expect(scan.coverage.complete).toBe(true);
    expect(scan.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect((await health()).summary).toMatch(/^Health: \d+\/100 \(.*all healthy/);
    const { result } = await h.plan();
    expect(result.vulnerabilityDataAvailable).toBe(true);
    expect(result.summary).not.toMatch(/NOT CHECKED/);
    const r = await briefing("Rename the config loader function and update its callers");
    expect(r.delegation_assessment.level).toBe("safe_to_delegate");
    expect(r.summary).not.toMatch(/NOT CHECKED/);
  });

  // Review 2026-12-15, R3: this answered coverage.complete: false under no lead in any tool. The note stays; the flag
  // now agrees with the four answers (a1214-coverage-flag-agrees.test.ts).
  it("a requirements file that pins only what it lists stays a coverage note (a pip freeze reads the same)", async () => {
    h.write("requirements.txt", "six==1.17.0\n");
    const scan = await h.scan();
    expect(scan.coverage.complete).toBe(true);
    expect(scan.coverage.note).toMatch(/pins only the packages listed/);
    expect(scan.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect((await health()).summary).toMatch(/^Health: /);
    expect((await h.plan()).result.vulnerabilityDataAvailable).toBe(true);
  });

  it("a test-fixture lockfile, left out by default, stays a coverage note", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.write("tests/fixtures/app/package.json", JSON.stringify({ name: "fx", version: "1.0.0", dependencies: { minimist: "1.2.5" } }));
    h.write("tests/fixtures/app/package-lock.json", JSON.stringify({ name: "fx", lockfileVersion: 3, packages: { "": { name: "fx", version: "1.0.0", dependencies: { minimist: "1.2.5" } }, "node_modules/minimist": { version: "1.2.5" } } }));
    const scan = await h.scan();
    expect(scan.coverage.complete).toBe(false);
    expect(scan.coverage.note).toMatch(/test-fixture lockfile/);
    expect(scan.summary ?? "").not.toMatch(/NOT CHECKED/);
    expect((await health()).summary).toMatch(/^Health: /);
  });

  it("a manifest beside a lockfile that could not be read is not said to have no lockfile, and the briefing stays unknown", async () => {
    h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { ms: "^2.1.0" } }));
    h.write("package-lock.json", "<<<<<<< HEAD\nnot json\n");
    h.write("requirements.txt", "six==1.17.0\n");
    const scan = await h.scan();
    // The file that could not be read leads, as before; the sentence about a missing lockfile would be false.
    expect(scan.summary).toMatch(/^NOT CHECKED: UNREADABLE: 1 lockfile could not be read/);
    expect(scan.summary).not.toMatch(/which has no lockfile/);
    expect((await health()).summary).not.toMatch(/which has no lockfile/);
    const brief = await briefing("Rename the config loader function and update its callers");
    expect(brief.delegation_assessment.level).toBe("unknown");
    expect(brief.summary).not.toMatch(/which has no lockfile/);
  });
});

describe("the sentence itself", () => {
  const rel = (f: string) => f.replace(/^\/p\//, "");
  it("is null when nothing is known to be unchecked", () => {
    expect(uncheckedDependenciesLine({}, rel)).toBeNull();
    expect(uncheckedDependenciesLine({ unpinned: [{ file: "/p/requirements.txt", names: [] }], uncheckable: [], unresolved: [], discovery: null }, rel)).toBeNull();
  });

  it("counts every one and names the first few, each kind in a fixed order", () => {
    const line = uncheckedDependenciesLine(
      {
        unpinned: [{ file: "/p/requirements.txt", names: ["a", "b", "c", "d", "e", "f"] }, { file: "/p/dev.txt", names: ["g"] }],
        uncheckable: [{ name: "left", version: null, kind: "git", file: "/p/package-lock.json" }, { name: "right", version: "1.0.0", kind: "url", file: "/p/package-lock.json" }],
        unresolved: [{ manifest: "/p/package.json", ranges: 3, pinned: 1 }],
      },
      rel,
    )!;
    expect(line).toBe(
      "NOT CHECKED: 7 requirements in requirements.txt, dev.txt name no exact version (a, b, c, d, e, ...), so no installed version is known for them; " +
        "2 dependencies are installed from git, a URL or a local archive (left, right), which the registry package's advisories do not describe; " +
        "3 declared ranges in package.json, which has no lockfile, are not installed versions; " +
        "what the 1 exact pin in package.json brings in is resolved by no lockfile. " +
        "None of that was checked against advisories, so this is not a clean result for the whole project: the counts in this answer cover what was checked (vulnerability_scan's coverage names each one and how to have it checked).",
    );
  });

  it("a lockfile left out by design is no clause; one past a bound of the walk is", () => {
    const discovery = {
      projects: 1,
      maxDepth: 8,
      maxProjects: 256,
      walkTruncated: false,
      skipped: [
        { path: "scratch/package-lock.json", reason: "gitignored_directory" as const },
        { path: "a/b/c/d/e/f/g/h/i/package-lock.json", reason: "depth" as const },
      ],
      skippedCount: 2,
      skippedByReason: { gitignored_directory: 1, depth: 1 },
      fixtures: { count: 3, dirs: ["tests"] },
    };
    expect(uncheckedClauses({ discovery }, rel)).toEqual([
      "1 lockfile was found and not scanned, past a bound of the directory walk, behind a link that leads outside the project or in a directory that could not be read (a/b/c/d/e/f/g/h/i/package-lock.json)",
    ]);
    expect(uncheckedClauses({ discovery }, rel, { notCovered: true, outOfBounds: false })).toEqual([]);
  });
});
