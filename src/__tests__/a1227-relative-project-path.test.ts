// SPDX-License-Identifier: Apache-2.0
/**
 * A relative `project_path` is a folder of the server's project, wherever the server process runs (2026-12-27).
 *
 * The launcher (launcher.ts) starts the server in the launcher's own folder and names the project in
 * FOURDA_PROJECT_DIR, as Claude Desktop's bundle always has. `project_path` was resolved against the folder the
 * process runs in, so through setup's entry `"."` named the server's data folder ("no lockfile or manifest was
 * found" for a project that has them) and through the Gemini extension's `".."` named the extension's own checkout,
 * which was then scanned. An independent review measured both on the merged launcher before it was stopped.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { LiveIntelligence } from "../live/index.js";
import { resolveAgainstProject, resolveProjectScope } from "../tools/project-scope.js";
import { upgradePlannerTool } from "../tools/upgrade-planner.js";
import { executeVulnerabilityScan, vulnerabilityScanTool } from "../tools/vulnerability-scan.js";
import { whatShouldIKnowTool } from "../tools/what-should-i-know.js";

let project: string;
let saved: Record<string, string | undefined>;

beforeEach(() => {
  project = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-relpath-")));
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "app", version: "1.0.0" }));
  fs.mkdirSync(path.join(project, "packages", "api"), { recursive: true });
  fs.writeFileSync(path.join(project, "packages", "api", "package.json"), JSON.stringify({ name: "api", version: "1.0.0" }));
  saved = { FOURDA_PROJECT_DIR: process.env.FOURDA_PROJECT_DIR, FOURDA_OFFLINE: process.env.FOURDA_OFFLINE };
});
afterEach(() => {
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  fs.rmSync(project, { recursive: true, force: true });
});

describe("with the project named by FOURDA_PROJECT_DIR and the process running elsewhere", () => {
  beforeEach(() => {
    process.env.FOURDA_PROJECT_DIR = project;
  });

  it("the process is not running in the project (or this test would show nothing)", () => {
    expect(path.resolve(process.cwd())).not.toBe(project);
  });

  it.each([
    [".", () => project],
    ["./", () => project],
    ["packages/api", () => path.join(project, "packages", "api")],
    ["./packages/api/..", () => path.join(project, "packages")],
  ])('project_path "%s" is that folder of the project', (given, want) => {
    expect(resolveAgainstProject(given)).toBe(want());
    expect(resolveProjectScope(given)).toEqual({ kind: "project", path: want(), source: "argument" });
  });

  it("an absolute project_path is itself", () => {
    const other = path.join(project, "packages", "api");
    expect(resolveProjectScope(other)).toEqual({ kind: "project", path: other, source: "argument" });
  });

  it("a relative folder that is not in the project is not found, and the folder the process runs in is not searched for it", () => {
    // `src` is a folder of the repository this test runs in, and no folder of the project.
    expect(fs.existsSync(path.resolve(process.cwd(), "src"))).toBe(true);
    expect(resolveProjectScope("src")).toMatchObject({ kind: "error", error: expect.stringContaining('project_path "src" is not a directory on this machine') });
  });

  it("vulnerability_scan reads the same folder", async () => {
    process.env.FOURDA_OFFLINE = "1";
    const live = new LiveIntelligence(null);
    const dot = (await executeVulnerabilityScan(null, { project_path: "." }, live)) as Record<string, unknown>;
    expect(JSON.stringify(dot)).not.toContain("is not a directory");
    expect(dot.project_root ?? dot.projectPath ?? JSON.stringify(dot)).toEqual(expect.stringContaining(path.basename(project)));
    const none = (await executeVulnerabilityScan(null, { project_path: "no-such-folder" }, live)) as Record<string, unknown>;
    expect(String(none.error)).toContain('project_path "no-such-folder" is not a directory on this machine');
    // A folder of the repository this test runs in, and no folder of the project.
    const here = (await executeVulnerabilityScan(null, { project_path: "src" }, live)) as Record<string, unknown>;
    expect(String(here.error)).toContain('project_path "src" is not a directory on this machine');
  });
});

describe("with no FOURDA_PROJECT_DIR the project is the folder the server runs in, as before", () => {
  it("a relative path is taken from there", () => {
    delete process.env.FOURDA_PROJECT_DIR;
    expect(resolveAgainstProject("src")).toBe(path.resolve(process.cwd(), "src"));
    expect(resolveAgainstProject(".")).toBe(path.resolve(process.cwd()));
  });

  it("an unfilled template in the variable is ignored, as the server ignores it", () => {
    process.env.FOURDA_PROJECT_DIR = "${workspaceFolder}";
    expect(resolveAgainstProject("src")).toBe(path.resolve(process.cwd(), "src"));
  });
});

// Review of 2026-12-27, MINOR 9: vulnerability_scan's schema said "Default: current working directory", which under
// the launcher is the launcher's own folder. What a relative path is taken from is in the README (the tool list has
// a size budget, schema-registry.test.ts, and a relative path now names what a reader expects it to).
describe("what the tools say about project_path", () => {
  it.each([
    ["vulnerability_scan", vulnerabilityScanTool],
    ["upgrade_planner", upgradePlannerTool],
    ["what_should_i_know", whatShouldIKnowTool],
  ] as const)("%s: the default is the server's project, not the folder the process runs in", (_name, tool) => {
    const text = (tool.inputSchema.properties as Record<string, { description?: string }>).project_path.description ?? "";
    expect(text).toContain("Default: the project the server was started in");
    expect(text).not.toMatch(/working directory/i);
  });
});
