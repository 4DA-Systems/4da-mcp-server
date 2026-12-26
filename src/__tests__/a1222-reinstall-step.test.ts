// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, N1: the reinstall that brings node_modules to the lockfile is not a major step.
 *
 * Found on a real checkout (the server's own repository at 6.7.2, its node_modules behind its lockfile): 6.7.2's
 * plan ran `pnpm install` for five of seven rows; the 6.7.3 candidate left that step out and marked four rows NOT
 * CHECKED ("the command names no release ... (a reinstall)"). The sequence marked the reinstall `crosses_major`
 * for rows whose TARGET is a newer major (vite 7.3.8 -> 8.4.5), although the reinstall installs what the lockfile
 * holds; 6.7.2 only added a wrong "read upgrade_impact" sentence, and 6.7.3's check of major steps, which reads
 * every marked step, found a command that names nothing and held it. CI's executed plans are fresh clones, which
 * never have a stale node_modules.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { checkInstallState } from "../live/install-state.js";
import { versionSets } from "../tools/upgrade-plan-introduced.js";
import { setsAVersion, stepCrossings, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

const rowsOf = (rows: Array<Partial<SequencedRow> & { package: string }>): SequencedRow[] => rows.map((r) => ({ ecosystem: "npm", action: "upgrade_direct", reasons: [], commands: [], currentVersion: null, targetVersion: null, ...r })) as SequencedRow[];

describe("stepCrossings: a reinstall crosses a major only for a row that sets a version for it to install", () => {
  it("a row whose only command is the reinstall for node_modules behind the lockfile is not a crossing, whatever its target", () => {
    const rows = rowsOf([
      { package: "vite", currentVersion: "7.3.8", targetVersion: "8.4.5", installFix: "pnpm install", commands: [{ dir: ".", run: "pnpm install" }] },
      { package: "hono", currentVersion: "4.13.24", targetVersion: "5.0.4", installFix: "pnpm install", commands: [{ dir: ".", run: "pnpm install" }] },
    ]);
    expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:hono", "npm:vite"] }, rows)).toEqual([]);
  });

  it("every reinstall form: npm ci, npm install, pnpm install, yarn install, yarn, bun install, and inside a workspace member", () => {
    for (const run of ["npm ci", "npm install", "pnpm install", "yarn install", "yarn", "bun install", "npm ci --workspaces=false", "npm install --workspaces=false"]) {
      const rows = rowsOf([{ package: "vite", currentVersion: "7.3.8", targetVersion: "8.4.5", installFix: run, commands: [{ dir: "web", run }] }]);
      expect(stepCrossings({ dir: "web", run, fixes: ["npm:vite"] }, rows), run).toEqual([]);
    }
  });

  it("the reinstall after an override that crosses a major is still a crossing (the override is what it installs)", () => {
    const rows = rowsOf([{ package: "zod", action: "override_or_replace", currentVersion: "3.25.76", targetVersion: "4.6.6", commands: [{ dir: ".", run: 'npm pkg set "overrides.zod=4.6.6"' }, { dir: ".", run: "npm install" }] }]);
    expect(stepCrossings({ dir: ".", run: "npm install", fixes: ["npm:zod"] }, rows)).toEqual([{ package: "zod", from: "3.25.76", to: "4.6.6" }]);
  });

  it("a pnpm override and a Yarn resolution written before the reinstall count the same way", () => {
    for (const set of ['npm pkg set "pnpm.overrides.zod=4.6.6"', 'npm pkg set "resolutions.zod=4.6.6"']) {
      const rows = rowsOf([{ package: "zod", currentVersion: "3.25.76", targetVersion: "4.6.6", commands: [{ dir: ".", run: set }, { dir: ".", run: "pnpm install" }] }]);
      expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:zod"] }, rows), set).toEqual([{ package: "zod", from: "3.25.76", to: "4.6.6" }]);
    }
  });

  it("one reinstall shared by an override row and a stale-install row names the override's crossing only", () => {
    const rows = rowsOf([
      { package: "zod", currentVersion: "3.25.76", targetVersion: "4.6.6", commands: [{ dir: ".", run: 'npm pkg set "pnpm.overrides.zod=4.6.6"' }, { dir: ".", run: "pnpm install" }] },
      { package: "vite", currentVersion: "7.3.8", targetVersion: "8.4.5", installFix: "pnpm install", commands: [{ dir: ".", run: "pnpm install" }] },
    ]);
    expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:vite", "npm:zod"] }, rows)).toEqual([{ package: "zod", from: "3.25.76", to: "4.6.6" }]);
  });

  it("a version-setting command in the same directory keeps its reinstall a crossing, as the major-step check reads it", () => {
    const rows = rowsOf([{ package: "vite", currentVersion: "7.3.5", targetVersion: "8.4.5", installFix: "npm ci", commands: [{ dir: ".", run: 'npm install "vite@8.4.5"' }, { dir: ".", run: "npm ci" }] }]);
    expect(stepCrossings({ dir: ".", run: "npm ci", fixes: ["npm:vite"] }, rows)).toEqual([{ package: "vite", from: "7.3.5", to: "8.4.5" }]);
  });

  it("a version set in another directory does not make this directory's reinstall a crossing", () => {
    const rows = rowsOf([{ package: "vite", currentVersion: "7.3.8", targetVersion: "8.4.5", installFix: "pnpm install", commands: [{ dir: "docs", run: 'pnpm up "vite@8.4.5"' }, { dir: ".", run: "pnpm install" }] }]);
    expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:vite"] }, rows)).toEqual([]);
    // The step that sets it is the crossing.
    expect(stepCrossings({ dir: "docs", run: 'pnpm up "vite@8.4.5"', fixes: ["npm:vite"] }, rows)).toEqual([{ package: "vite", from: "7.3.8", to: "8.4.5" }]);
  });

  it("a refresh that serves a row across a major stays a crossing (not a reinstall: nothing changes for it)", () => {
    const run = { dir: ".", run: "npm update table" };
    const rows = rowsOf([{ package: "ajv", action: "lockfile_refresh", currentVersion: "7.2.3", targetVersion: "8.18.0", commands: [run] }]);
    expect(stepCrossings({ ...run, fixes: ["npm:ajv"] }, rows)).toEqual([{ package: "ajv", from: "7.2.3", to: "8.18.0" }]);
  });
});

describe("review A: a reinstall that resolves package.json again (it asks for more than the lockfile holds)", () => {
  it("pnpm, Yarn or Bun resolve the requirement again: the step crosses to the requirement's floor when that is another major", () => {
    for (const run of ["pnpm install", "yarn install", "bun install"]) {
      const rows = rowsOf([{ package: "semver", currentVersion: "6.3.2", targetVersion: "7.8.6", installFix: run, reinstallResolvesTo: "^7.5.2", commands: [{ dir: ".", run }] }]);
      expect(stepCrossings({ dir: ".", run, fixes: ["npm:semver"] }, rows), run).toEqual([{ package: "semver", from: "6.3.2", to: "7.5.2" }]);
    }
  });
  it("whatever the row's target: the requirement's floor decides", () => {
    const rows = rowsOf([{ package: "semver", currentVersion: "6.3.2", targetVersion: "6.3.3", installFix: "pnpm install", reinstallResolvesTo: ">=7.0.0 <8", commands: [{ dir: ".", run: "pnpm install" }] }]);
    expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:semver"] }, rows)).toEqual([{ package: "semver", from: "6.3.2", to: "7.0.0" }]);
  });
  it("a requirement ahead within the same major is no crossing (what a refresh inside a major installs is not read)", () => {
    const rows = rowsOf([{ package: "semver", currentVersion: "6.3.2", targetVersion: "7.8.6", installFix: "pnpm install", reinstallResolvesTo: "^6.4.0", commands: [{ dir: ".", run: "pnpm install" }] }]);
    expect(stepCrossings({ dir: ".", run: "pnpm install", fixes: ["npm:semver"] }, rows)).toEqual([]);
  });
});

describe("review A: install state says when the reinstall resolves package.json again", () => {
  const project = (lockName: "pnpm-lock.yaml" | "package-lock.json", range: string) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-ahead-"));
    fs.mkdirSync(path.join(dir, ".git"));
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: { semver: range } }));
    fs.writeFileSync(path.join(dir, lockName), "{}");
    fs.mkdirSync(path.join(dir, "node_modules", "semver"), { recursive: true });
    fs.writeFileSync(path.join(dir, "node_modules", "semver", "package.json"), JSON.stringify({ name: "semver", version: "6.3.0" }));
    return dir;
  };
  const dep = { name: "semver", version: "6.3.2", ecosystem: "npm", isDev: false, isDirect: true, devScopeKnown: true, target: null, platformActive: true, sourceDirs: [] };
  it("pnpm: package.json asks for ^7.5.2, the lockfile holds 6.3.2: the drift says the reinstall resolves it again", () => {
    const dir = project("pnpm-lock.yaml", "^7.5.2");
    const got = checkInstallState(dir, [dep as never], path.join(dir, "pnpm-lock.yaml"));
    expect(got.drift).toEqual([expect.objectContaining({ package: "semver", lockfileVersion: "6.3.2", installedVersion: "6.3.0", fix: "pnpm install", resolvesAgainFor: "^7.5.2" })]);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  it("in sync, or npm (npm ci refuses a lockfile package.json has moved past): no such mark", () => {
    for (const [lock, range] of [["pnpm-lock.yaml", "^6.3.2"], ["package-lock.json", "^7.5.2"]] as const) {
      const dir = project(lock, range);
      const got = checkInstallState(dir, [dep as never], path.join(dir, lock));
      expect(got.drift).toHaveLength(1);
      expect(got.drift[0].resolvesAgainFor, `${lock} ${range}`).toBeUndefined();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("setsAVersion is the major-step check's own reading of what a command sets (versionSets)", () => {
  // Every single-command form a row carries (rowCommands), and forms that set nothing.
  const FORMS = [
    'npm install "vite@8.4.5"',
    "npm install semver@7.8.6 --save-exact",
    'npm install "vite@8.4.5" --workspaces=false',
    'pnpm up "vite@^8.4.5"',
    'pnpm add "vite@8.4.5"',
    'pnpm add -D "vite@8.4.5"',
    'yarn upgrade "vite@8.4.5"',
    'yarn up "vite@8.4.5"',
    'yarn add "vite@8.4.5" --dev',
    'yarn workspace web add "vite@8.4.5"',
    'npm pkg set "overrides.zod=4.6.6"',
    'npm pkg set "overrides.parent.zod=4.6.6"',
    'npm pkg set "pnpm.overrides.zod=4.6.6"',
    'npm pkg set "resolutions.zod=4.6.6"',
    'npm pkg set "resolutions.zod=4.6.6" && yarn install',
    "npm ci",
    "npm install",
    "pnpm install",
    "yarn install",
    "yarn",
    "bun install",
    "npm ci --workspaces=false",
    "npm update table",
    "npm update table --workspaces=false",
    "pnpm update express --no-save",
    "pnpm update -r express --depth Infinity --no-save",
    "yarn upgrade lodash",
    "yarn up -R lodash",
    "npm dedupe",
  ];
  it.each(FORMS)("%s", (run) => {
    expect(setsAVersion(run)).toBe(versionSets(run).length > 0);
  });
  it("the table holds both kinds", () => {
    expect(FORMS.filter((f) => setsAVersion(f)).length).toBeGreaterThanOrEqual(14);
    expect(FORMS.filter((f) => !setsAVersion(f)).length).toBeGreaterThanOrEqual(12);
  });
});

describe("upgrade_planner on a project whose node_modules is behind its lockfile", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
  });
  afterEach(() => h.dispose());

  /** vite and hono locked at clean releases, installed at older, affected ones; both have a newer major on the registry. */
  function staleInstall(): void {
    h.ADVISORIES = {
      vite: [adv("GHSA-vite-0001", "vite", fixedIn("7.3.8"))],
      hono: [adv("GHSA-hono-0001", "hono", fixedIn("4.13.16"))],
    };
    h.NPM = {
      vite: { latest: "8.4.5", versions: { "7.3.5": {}, "7.3.8": {}, "8.4.5": {} } },
      hono: { latest: "5.0.4", versions: { "4.13.9": {}, "4.13.24": {}, "5.0.4": {} } },
      semver: { latest: "7.8.6", versions: { "7.8.5": {}, "7.8.6": {} } },
    };
    h.npmProject({ vite: "^7.3.0", hono: "^4.13.0", semver: "^7.8.0" }, {}, { vite: { version: "7.3.8" }, hono: { version: "4.13.24" }, semver: { version: "7.8.6" } });
    h.write("node_modules/vite/package.json", JSON.stringify({ name: "vite", version: "7.3.5" }));
    h.write("node_modules/hono/package.json", JSON.stringify({ name: "hono", version: "4.13.9" }));
    // semver is installed as locked: no drift, nothing to do.
    h.write("node_modules/semver/package.json", JSON.stringify({ name: "semver", version: "7.8.6" }));
    h.write("node_modules/.package-lock.json", JSON.stringify({ name: "x", lockfileVersion: 3, packages: {} }));
  }

  it("keeps the reinstall in run_order, unmarked, and counts its rows; no row is NOT CHECKED for it", async () => {
    staleInstall();
    const { result } = await h.plan();
    const vite = result.recommendations.find((r: { package: string }) => r.package === "vite");
    const hono = result.recommendations.find((r: { package: string }) => r.package === "hono");
    // The rows are the ones the finding was made on: the lockfile's release, a newer major as the target, the installed copy affected.
    expect(vite).toMatchObject({ currentVersion: "7.3.8", targetVersion: "8.4.5", installedVersion: "7.3.5", installFix: "npm ci" });
    expect(hono).toMatchObject({ currentVersion: "4.13.24", targetVersion: "5.0.4", installedVersion: "4.13.9", installFix: "npm ci" });
    expect(vite.reasons.join("\n")).toMatch(/The installed 7\.3\.5 has 1 known CVE/);
    const reinstall = result.run_order.filter((s: { run: string }) => s.run === "npm ci");
    expect(reinstall).toHaveLength(1);
    expect(reinstall[0].dir).toBe(".");
    expect(reinstall[0].fixes).toEqual(["npm:hono", "npm:vite"]);
    expect(reinstall[0].crosses_major).toBeUndefined();
    expect(reinstall[0].review).toBeUndefined();
    for (const row of [vite, hono]) {
      expect(row.in_run_order).toBe(true);
      expect(row.reasons.join("\n")).not.toMatch(/NOT CHECKED/);
    }
    expect(result.rows_not_checked).toBe(0);
    expect(result.summary).not.toMatch(/crosses a major version \(step/);
    expect(result.run_order_note).not.toMatch(/crosses a major version \(crosses_major on the step\)/);
  });
});
