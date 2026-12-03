// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, A3: one git dependency in a uv.lock made the whole vulnerability_scan answer
 * "NOT CHECKED (private)" with null totals (pydantic v2.10.0: pydantic-extra-types from git `main`),
 * while an npm git dependency is set aside, named under coverage.not_checkable, and the rest of the
 * lockfile answered in full. The declared name got a direct row with no version, which read as a
 * private dependency. It is now set aside as npm's are, in every lockfile that installs a name only
 * from git, a URL or an archive (uv.lock, poetry.lock): named as not checked (it is not the registry
 * package of its name), its name never sent, everything else checked.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const GIT_DEP = "extra-types-from-git";

let net: Net;
let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  net.pypi.oldreq = { releases: { "2.0.0": [{ upload_time_iso_8601: daysAgo(900) }], "2.1.0": [{ upload_time_iso_8601: daysAgo(400) }] }, requires: { "2.0.0": [], "2.1.0": [] } };
  net.pypi.okpkg = { releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(900) }] }, requires: { "1.0.0": [] } };
  net.osv = [advisory("GHSA-oldr-eq00-0001", "PyPI", "oldreq", "2.1.0", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

const PYPROJECT = `[project]\nname = "app"\nversion = "1.0.0"\nrequires-python = ">=3.9"\ndependencies = ["oldreq", "okpkg"]\n\n[dependency-groups]\ndev = ['${GIT_DEP} @ git+https://github.com/example/${GIT_DEP}.git@main']\n`;
const UV_LOCK = [
  "version = 1",
  'requires-python = ">=3.9"',
  "",
  "[[package]]",
  'name = "app"',
  'version = "1.0.0"',
  'source = { editable = "." }',
  "dependencies = [",
  '    { name = "okpkg" },',
  '    { name = "oldreq" },',
  "]",
  "",
  "[package.dev-dependencies]",
  `dev = [\n    { name = "${GIT_DEP}" },\n]`,
  "",
  "[package.metadata.requires-dev]",
  `dev = [{ name = "${GIT_DEP}", git = "https://github.com/example/${GIT_DEP}.git?rev=main" }]`,
  "",
  "[[package]]",
  `name = "${GIT_DEP}"`,
  'version = "2.10.0"',
  `source = { git = "https://github.com/example/${GIT_DEP}.git?rev=main#f27a1325de5112ccd86b192645bfbb6b633ffcae" }`,
  "",
  "[[package]]",
  'name = "oldreq"',
  'version = "2.0.0"',
  'source = { registry = "https://pypi.org/simple" }',
  "",
  "[[package]]",
  'name = "okpkg"',
  'version = "1.0.0"',
  'source = { registry = "https://pypi.org/simple" }',
  "",
].join("\n");
const POETRY_LOCK = [
  "[[package]]",
  'name = "oldreq"',
  'version = "2.0.0"',
  'description = ""',
  "optional = false",
  'python-versions = "*"',
  "",
  "[[package]]",
  'name = "okpkg"',
  'version = "1.0.0"',
  'description = ""',
  "optional = false",
  'python-versions = "*"',
  "",
  "[[package]]",
  `name = "${GIT_DEP}"`,
  'version = "2.10.0"',
  'description = ""',
  "optional = false",
  'python-versions = "*"',
  "",
  "[package.source]",
  'type = "git"',
  `url = "https://github.com/example/${GIT_DEP}.git"`,
  'reference = "main"',
  'resolved_reference = "f27a1325de5112ccd86b192645bfbb6b633ffcae"',
  "",
  "[metadata]",
  'lock-version = "2.0"',
  'python-versions = "^3.9"',
  'content-hash = "0"',
  "",
].join("\n");
const POETRY_PYPROJECT = `[tool.poetry]\nname = "app"\nversion = "1.0.0"\n\n[tool.poetry.dependencies]\npython = "^3.9"\noldreq = "^2.0"\nokpkg = "^1.0"\n${GIT_DEP} = { git = "https://github.com/example/${GIT_DEP}.git", branch = "main" }\n`;

function project(kind: "uv" | "poetry"): { dir: string; live: () => LiveIntelligence } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `4da-a1201-${kind}git-`));
  dirs.push(dir);
  fs.writeFileSync(path.join(dir, "pyproject.toml"), kind === "uv" ? PYPROJECT : POETRY_PYPROJECT);
  fs.writeFileSync(path.join(dir, kind === "uv" ? "uv.lock" : "poetry.lock"), kind === "uv" ? UV_LOCK : POETRY_LOCK);
  return {
    dir,
    live: () => {
      const live = new LiveIntelligence(new Database(":memory:"));
      const { entries, discovery } = scanProjectTree(dir);
      live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
      return live;
    },
  };
}

describe.each(["uv", "poetry"] as const)("A3 (%s): a git dependency is set aside, the rest of the lockfile is checked", (kind) => {
  it("the scan is complete for the rest, names the git dependency as not checkable, and does not call it private", async () => {
    const { dir, live } = project(kind);
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    expect(scan.summary ?? "").not.toMatch(/^NOT CHECKED \(private\)/);
    expect(scan.total_vulnerable_packages).toBe(1);
    expect(scan.vulnerable_packages.map((p: { package: string }) => p.package)).toEqual(["oldreq"]);
    expect(scan.coverage.private_dependencies ?? 0).toBe(0);
    expect(scan.coverage.not_checkable).toEqual([expect.objectContaining({ package: GIT_DEP, source: "git" })]);
  });

  it("its name is never sent, and dependency_check says it is not a registry release", async () => {
    const { live } = project(kind);
    const l = live();
    await executeVulnerabilityScan(null, { project_path: l.getProjectRoot()! }, l);
    expect(net.requests.filter((r) => r.includes(GIT_DEP))).toEqual([]);
    const [r] = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "PyPI", package: GIT_DEP, to: "2.10.0" }] }, l)).results;
    expect(r).toMatchObject({ verdict: "unknown", not_checked: "private" });
    expect(r.reason).toMatch(/^NOT CHECKED \(not a registry release\)/);
    expect(net.requests.filter((x) => x.includes(GIT_DEP))).toEqual([]);
  });
});
