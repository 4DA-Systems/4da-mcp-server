// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-08, finding 3. A dependency a lockfile takes from git (or a private index) is never
 * sent by its name. Up to 6.7.0 that name was withheld under every ecosystem, also the one where the
 * same project installs a package of that name from the public registry: a git "minimist" in uv.lock
 * beside npm's minimist 1.2.5. The scan's own filter let npm's minimist into the OSV.dev batch, the
 * request guard refused the whole batch, and the answer was "NOT CHECKED: OSV.dev unreachable (not
 * sent: minimist is a private package ...) ... Call again once OSV.dev answers", with no finding for
 * any dependency; the next project scanned in the same process was blanked the same way.
 *
 * The rule now: a name the project takes from git, a path or a URL in one ecosystem says nothing about
 * the package of that name it installs from the public registry of another ecosystem, so that one is
 * checked; everywhere else the name stays withheld, and a name a private registry serves stays withheld
 * under every ecosystem (private-round5.test.ts, r5-4). The scan's filter now asks the guard's own
 * question, and a batch the guard does refuse is said to be withheld, never unreachable.
 */

import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard } from "../live/private-guard.js";
import { notCheckedLine } from "../live/scan-coverage.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

const UV_LOCK = (gitName: string) => `version = 1
requires-python = ">=3.9"

[[package]]
name = "${gitName}"
version = "0.1.0"
source = { git = "https://github.com/example-org/zz-repo?rev=main#0123456789abcdef0123456789abcdef01234567" }

[[package]]
name = "py-fixture"
version = "0.1.0"
source = { virtual = "." }
dependencies = [
    { name = "${gitName}" },
    { name = "requests" },
]

[[package]]
name = "requests"
version = "2.19.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/requests-2.19.0.tar.gz", hash = "sha256:aaaa" }
`;
const PYPROJECT = (gitName: string) => `[project]
name = "py-fixture"
version = "0.1.0"
requires-python = ">=3.9"
dependencies = ["${gitName}", "requests==2.19.0"]

[tool.uv.sources]
${gitName} = { git = "https://github.com/example-org/zz-repo", rev = "main" }
`;

let h: Harness;
beforeEach(() => {
  resetPrivateGuard();
  h = createHarness();
  h.NPM = { minimist: { latest: "1.2.8", versions: { "1.2.5": {}, "1.2.8": {} } }, ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
  h.PYPI = { requests: { "2.19.0": {}, "2.32.3": {} } };
  h.ADVISORIES = {
    minimist: [adv("GHSA-xvch-5gv4-984h", "minimist", fixedIn("1.2.6"), "npm", "CRITICAL")],
    requests: [adv("GHSA-x84v-xcm2-53pg", "requests", fixedIn("2.20.0"), "PyPI", "HIGH")],
  };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => {
  h.dispose();
  resetPrivateGuard();
});

function npmProject(dir: string, deps: Record<string, string>) {
  const root = { name: path.basename(dir), version: "1.0.0", dependencies: deps };
  h.write(`${dir}/package.json`, JSON.stringify(root));
  const packages: Record<string, unknown> = { "": root };
  for (const [name, version] of Object.entries(deps)) packages[`node_modules/${name}`] = { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: "sha512-aaaa" };
  h.write(`${dir}/package-lock.json`, JSON.stringify({ name: root.name, lockfileVersion: 3, packages }));
}
function pyProject(dir: string, gitName: string) {
  h.write(`${dir}/pyproject.toml`, PYPROJECT(gitName));
  h.write(`${dir}/uv.lock`, UV_LOCK(gitName));
}
function liveIn(sub: string): LiveIntelligence {
  const dir = path.join(h.dir, sub);
  const li = new LiveIntelligence(new Database(":memory:"));
  const { entries, discovery } = scanProjectTree(dir);
  li.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return li;
}
type Scan = { summary?: string; total_vulnerable_packages: number | null; vulnerable_packages: Array<{ package: string; ecosystem: string }>; coverage?: Record<string, unknown> };
const scan = async (live: LiveIntelligence, sub: string) => (await executeVulnerabilityScan(null, { project_path: path.join(h.dir, sub) }, live)) as unknown as Scan;
/** The packages the scan reports an advisory for, as `ecosystem:name`. */
const found = (r: Scan) => r.vulnerable_packages.map((v) => `${v.ecosystem}:${v.package}`).sort();

describe("a git dependency named like a registry package of another ecosystem", () => {
  it("the scan still answers for every registry dependency, and finds both advisories", async () => {
    npmProject("a", { minimist: "1.2.5" });
    pyProject("a/py", "minimist");
    const r = await scan(liveIn("a"), "a");
    expect(String(r.summary)).not.toMatch(/unreachable|Call again once OSV\.dev answers|private package/);
    expect(r.total_vulnerable_packages).toBe(2);
    expect(found(r)).toEqual(["PyPI:requests", "npm:minimist"]);
    // The git dependency is still set aside, by name, and said so; its name went to no PyPI or OSV.dev PyPI lookup.
    expect(r.coverage?.not_checkable).toEqual([{ package: "minimist", version: "0.1.0", source: "git", lockfile: "py/uv.lock" }]);
    expect(h.requests.filter((u) => u.includes("pypi.org") && /minimist/i.test(u))).toEqual([]);
  });

  it("the next project scanned in the same process is answered too", async () => {
    npmProject("a", { minimist: "1.2.5" });
    pyProject("a/py", "minimist");
    npmProject("b", { minimist: "1.2.5" });
    await scan(liveIn("a"), "a");
    const r = await scan(liveIn("b"), "b");
    expect(String(r.summary)).not.toMatch(/unreachable|private package|not a registry release/);
    expect(r.total_vulnerable_packages).toBe(1);
    expect(found(r)).toEqual(["npm:minimist"]);
  });

  it("dependency_check answers for the npm package in that project", async () => {
    npmProject("a", { minimist: "1.2.5" });
    pyProject("a/py", "minimist");
    const live = liveIn("a");
    await scan(live, "a");
    const r = (await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: "minimist", to: "1.2.8" }] }, live)) as { results: Array<{ reason: string; not_checked?: string }> };
    expect(r.results[0].not_checked).toBeUndefined();
    expect(r.results[0].reason).not.toMatch(/private|not a registry release/);
    expect(h.requests).toContain("https://registry.npmjs.org/minimist");
  });
});

describe("the name stays withheld wherever the project does not install it from the public registry", () => {
  it("under its own ecosystem: PyPI's minimist is never asked about", async () => {
    npmProject("a", { minimist: "1.2.5" });
    pyProject("a/py", "minimist");
    const live = liveIn("a");
    await scan(live, "a");
    const r = (await executeDependencyCheck(null, { items: [{ ecosystem: "PyPI", package: "minimist", to: "1.0.1" }] }, live)) as { results: Array<{ not_checked?: string }> };
    expect(r.results[0].not_checked).toBe("private");
    expect(h.requests.filter((u) => u.includes("pypi.org") && /minimist/i.test(u))).toEqual([]);
  });

  it("under another ecosystem the project does not install it from: a git name with no npm twin is not sent to npm", async () => {
    npmProject("a", { ms: "2.1.3" });
    pyProject("a/py", "zq-inhouse-kit");
    const live = liveIn("a");
    await scan(live, "a");
    const r = (await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: "zq-inhouse-kit", to: "1.0.1" }] }, live)) as { results: Array<{ not_checked?: string }> };
    expect(r.results[0].not_checked).toBe("private");
    expect(h.requests.filter((u) => /zq-inhouse-kit/i.test(u))).toEqual([]);
  });

  // Review of this change: the exception was judged for the name as a whole, so a public form in the same
  // string lifted the withholding of the git name beside it.
  it("a public name in the same string does not lift it: every form is judged on its own", async () => {
    npmProject("a", { minimist: "1.2.5" });
    pyProject("a/py", "zq-inhouse-kit");
    const live = liveIn("a");
    await scan(live, "a");
    expect(live.privateMatch("npm", "zq-inhouse-kit")).not.toBeNull();
    expect(live.privateMatch("npm", "minimist")).toBeNull();
    for (const joined of ["minimist zq-inhouse-kit", "minimist,zq-inhouse-kit", "minimist (zq-inhouse-kit)", "zq-inhouse-kit minimist"]) {
      expect(live.privateMatch("npm", joined), joined).not.toBeNull();
      expect(guardRefusalReason("npm", joined), joined).not.toBeNull();
    }
  });

  it("in a second project that does not install it: the name another project takes from git is withheld there", async () => {
    npmProject("a", { ms: "2.1.3" });
    pyProject("a/py", "zq-inhouse-kit");
    npmProject("b", { ms: "2.1.3" });
    await scan(liveIn("a"), "a");
    const r = (await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: "zq-inhouse-kit", to: "1.0.1" }] }, liveIn("b"))) as { results: Array<{ not_checked?: string }> };
    expect(r.results[0].not_checked).toBe("private");
    expect(h.requests.filter((u) => /zq-inhouse-kit/i.test(u))).toEqual([]);
  });
});

describe("the scan's filter asks the guard's own question", () => {
  it("a name only the guard refuses is set aside alone, and the rest of the batch is answered", async () => {
    npmProject("a", { minimist: "1.2.5", ms: "2.1.3" });
    pyProject("a/py", "zq-inhouse-kit");
    const live = liveIn("a");
    // The layer's first reading of ms says public (the filter's own call); every later one, the guard's included, says private.
    const real = live.privateReason.bind(live);
    let asked = 0;
    vi.spyOn(live, "privateReason").mockImplementation((eco: string, name: string) => (name === "ms" ? (asked++ === 0 ? null : "test: private") : real(eco, name)));
    const r = await scan(live, "a");
    expect(String(r.summary)).not.toMatch(/nothing was sent|unreachable/);
    expect(found(r)).toEqual(["PyPI:requests", "npm:minimist"]);
    expect(JSON.stringify(r.coverage)).toMatch(/test: private/);
  });

  it("a request the guard does withhold is said to be withheld, once, and never called an outage", async () => {
    npmProject("a", { minimist: "1.2.5" });
    const live = liveIn("a");
    const { PrivateRequestRefused } = await import("../live/private-guard.js");
    const inner = globalThis.fetch;
    let batches = 0;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      if (String(input).endsWith("/v1/querybatch")) {
        batches++;
        throw new PrivateRequestRefused("not sent: zq-x is a private package (why)");
      }
      return inner(input as string, init);
    });
    const r = await scan(live, "a");
    expect(String(r.summary)).toMatch(/^NOT CHECKED: nothing was sent to OSV\.dev \(not sent: zq-x is a private package \(why\)\) — 1 of 1 dependencies have no vulnerability answer\./);
    expect(String(r.summary)).not.toMatch(/unreachable|Call again once OSV\.dev answers/);
    expect(r.total_vulnerable_packages).toBeNull();
    expect(batches).toBe(1);
  });
});

describe("a batch the guard withheld is not called an outage", () => {
  it("the lead does not tell the reader to call again once OSV.dev answers", () => {
    const line = notCheckedLine("nothing was sent to OSV.dev (not sent: zq-x is a private package (why))", 3, 3);
    expect(line).toMatch(/^NOT CHECKED: nothing was sent to OSV\.dev \(not sent: zq-x is a private package \(why\)\) — 3 of 3 dependencies have no vulnerability answer\./);
    expect(line).not.toMatch(/Call again once OSV\.dev answers/);
    expect(line).toMatch(/calling again will not change it/);
  });
  it("an outage still does", () => {
    expect(notCheckedLine("OSV.dev unreachable (fetch failed)", 3, 3)).toMatch(/Call again once OSV\.dev answers \(force_refresh\), or check them another way\.$/);
  });
});
