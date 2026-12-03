// SPDX-License-Identifier: Apache-2.0
/**
 * live/release-age.ts, table-driven over every gate this server reads (fix round a1201, L1). The
 * behaviour each sentence states was measured with the real tools (lane P2 `gates\` evidence,
 * 2026-12-03): an in-range refresh exits 0 and changes nothing; a command that names the version
 * exits 1 and writes nothing; the install after an override is refused and the entry stays.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { commandHold, projectReleaseAgeHold, readReleaseAgeGate, type ReleaseTimes } from "../live/release-age.js";

let dir: string;
beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1201-age-"));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));
const write = (file: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  fs.writeFileSync(path.join(dir, file), body);
};

const NOW = Date.parse("2026-12-03T15:00:00Z");
// The real publish times (registry.npmjs.org) of cross-spawn and (pypi.org) filelock.
const CROSS: ReleaseTimes = { "7.0.6": "2024-11-18T13:59:52Z", "7.1.0": "2026-11-28T18:48:48.179Z", "7.1.1": "2026-11-28T23:09:49.985Z", "7.1.2": "2026-11-29T03:57:00.653Z", "8.0.0": "2026-11-29T05:12:21.045Z" };
const FILELOCK: ReleaseTimes = { "4.3.1": "2026-10-01T00:00:00Z", "4.3.2": "2026-11-27T22:58:31Z" };
const times = (name: string) => (name === "cross-spawn" ? CROSS : name === "filelock" ? FILELOCK : undefined);
const refresh = (name: string) => (name === "cross-spawn" ? [{ from: "7.0.6", to: "7.1.0" }] : name === "filelock" ? [{ from: "4.3.1", to: "4.3.2" }] : []);

describe("each tool's gate, the command forms it holds, and what it says", () => {
  it.each([
    // tool settings file, its text, the command, expected gate, outcome words, exception words
    ["pnpm refresh", "pnpm-workspace.yaml", "packages: []\nminimumReleaseAge: 10080\n", "pnpm update -r cross-spawn --depth Infinity", "minimumReleaseAge: 10080 in pnpm-workspace.yaml", "this command exits 0 and changes nothing: cross-spawn stays at 7.0.6", '`- "cross-spawn@7.1.0"`'],
    ["pnpm set", "pnpm-workspace.yaml", "minimumReleaseAge: 10080\n", 'pnpm up "cross-spawn@^7.1.0"', "minimumReleaseAge: 10080 in pnpm-workspace.yaml", "this command exits 1 and writes nothing (ERR_PNPM_NO_MATURE_MATCHING_VERSION)", '`- "cross-spawn@7.1.0"`'],
    ["pnpm override", "pnpm-workspace.yaml", "minimumReleaseAge: 10080\n", 'npm pkg set "pnpm.overrides.cross-spawn=7.1.2"', "minimumReleaseAge: 10080 in pnpm-workspace.yaml", "the install after this step exits 1 and writes nothing, and the entry this step wrote stays in package.json", '`- "cross-spawn@7.1.2"`'],
    ["npm refresh", ".npmrc", "min-release-age=7\n", "npm update cross-spawn", "min-release-age=7 in .npmrc", "this command exits 0 and changes nothing: cross-spawn stays at 7.0.6", "`min-release-age-exclude[]=cross-spawn`"],
    ["npm exact", ".npmrc", "min-release-age=7\n", "npm install cross-spawn@7.1.0 --save-exact", "min-release-age=7 in .npmrc", "this command exits 1 and writes nothing (ETARGET)", "`min-release-age-exclude[]=cross-spawn`"],
    ["npm before", ".npmrc", "before=2026-11-26T00:00:00Z\nmin-release-age=1\n", 'npm install "cross-spawn@^7.1.0"', "before=2026-11-26T00:00:00Z in .npmrc", "until before=2026-11-26T00:00:00Z is moved past 2026-11-28 18:48 UTC this command exits 1", "`min-release-age-exclude[]=cross-spawn`"],
    ["yarn refresh", ".yarnrc.yml", 'npmMinimalAgeGate: "7d"\n', "yarn up -R cross-spawn", 'npmMinimalAgeGate: 7d in .yarnrc.yml', "this command exits 0 and changes nothing: cross-spawn stays at 7.0.6", '`- "cross-spawn@7.1.0"`'],
    ["yarn bare minutes", ".yarnrc.yml", "npmMinimalAgeGate: 10080\n", 'yarn up "cross-spawn@^7.1.0"', "npmMinimalAgeGate: 10080 in .yarnrc.yml", "this command exits 1 and writes nothing (YN0016: quarantined)", "npmPreapprovedPackages"],
    ["uv refresh", "pyproject.toml", '[project]\nname = "x"\n\n[tool.uv]\nexclude-newer = "7 days"\n', "uv lock --upgrade-package filelock", 'exclude-newer = "7 days" in pyproject.toml', "this command exits 0 and changes nothing: filelock stays at 4.3.1", "`filelock = false`"],
    ["uv pinned", "uv.toml", 'exclude-newer = "P7D"\n', "uv lock --upgrade-package filelock==4.3.2", 'exclude-newer = "P7D" in uv.toml', "this command exits 1 and writes nothing (no solution: filtered by exclude-newer)", "`filelock = false`"],
    ["uv compile", "pyproject.toml", '[tool.uv]\nexclude-newer = "1 week"\n', 'uv pip compile requirements.in -o requirements.txt --upgrade-package "filelock==4.3.2"', 'exclude-newer = "1 week" in pyproject.toml', "this command exits 1 and writes nothing", "exclude-newer-package"],
  ])("%s", (_label, file, text, run, gate, outcome, exception) => {
    write(file, text);
    const eco = run.startsWith("uv") ? "filelock" : "cross-spawn";
    const hold = commandHold(dir, ".", run, refresh, times, NOW);
    expect(hold, `${run}`).not.toBeNull();
    expect(hold).toMatchObject({ held: true, gate, package: eco });
    expect(hold!.text).toContain(outcome);
    expect(hold!.exception).toContain(exception);
    expect(hold!.text).toMatch(/\. Measured with [^.]*(pnpm|npm|Yarn|uv|Bun) \d/);
  });

  it("a pnpm refresh that names several packages is read for each", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    const hold = commandHold(dir, ".", "pnpm update -r json5 cross-spawn --depth Infinity --no-save", refresh, times, NOW);
    expect(hold).toMatchObject({ held: true, package: "cross-spawn", version: "7.1.0" });
  });

  it("clears at publish time plus the gate, of the first release that would serve the command", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    // Target 7.1.0: 7.1.0, 7.1.1 and 7.1.2 serve a refresh; 7.1.0 is the first to clear.
    expect(commandHold(dir, ".", "pnpm update cross-spawn --depth Infinity", refresh, times, NOW)!.clears_at).toBe("2026-12-05T18:48:48.179Z");
    // An exact pin waits for its own release.
    expect(commandHold(dir, ".", "pnpm add cross-spawn@7.1.2", refresh, times, NOW)!.clears_at).toBe("2026-12-06T03:57:00.653Z");
  });

  it.each([
    ["past the gate", "pnpm-workspace.yaml", "minimumReleaseAge: 60\n", "pnpm update cross-spawn --depth Infinity"],
    ["gate 0", "pnpm-workspace.yaml", "minimumReleaseAge: 0\n", "pnpm update cross-spawn --depth Infinity"],
    ["no gate", "pnpm-workspace.yaml", "packages: []\n", "pnpm update cross-spawn --depth Infinity"],
    ["excepted by release", "pnpm-workspace.yaml", 'minimumReleaseAge: 10080\nminimumReleaseAgeExclude:\n  - "cross-spawn@7.1.0"\n', "pnpm update cross-spawn --depth Infinity"],
    ["excepted by name", "pnpm-workspace.yaml", "minimumReleaseAge: 10080\nminimumReleaseAgeExclude: [cross-spawn]\n", "pnpm update cross-spawn --depth Infinity"],
    ["npm excepted by name", ".npmrc", "min-release-age=7\nmin-release-age-exclude[]=cross-spawn\n", "npm update cross-spawn"],
    ["yarn preapproved", ".yarnrc.yml", 'npmMinimalAgeGate: "7d"\nnpmPreapprovedPackages:\n  - "cross-spawn@7.1.0"\n', "yarn up -R cross-spawn"],
    ["uv package exempt", "pyproject.toml", '[tool.uv]\nexclude-newer = "7 days"\nexclude-newer-package = { filelock = false }\n', "uv lock --upgrade-package filelock"],
    ["Yarn classic command", ".yarnrc.yml", 'npmMinimalAgeGate: "7d"\n', 'yarn upgrade "cross-spawn@^7.1.0"'],
    ["a tool with no gate read (cargo)", "pnpm-workspace.yaml", "minimumReleaseAge: 10080\n", "cargo update -p zbus@1.9.1 --precise 1.9.3"],
  ])("no hold: %s", (_label, file, text, run) => {
    write(file, text);
    expect(commandHold(dir, ".", run, refresh, times, NOW)).toBeNull();
  });

  it("npm's name@version exclude exempts nothing (measured): still held", () => {
    write(".npmrc", "min-release-age=7\nmin-release-age-exclude[]=cross-spawn@7.1.0\n");
    expect(commandHold(dir, ".", "npm update cross-spawn", refresh, times, NOW)?.held).toBe(true);
  });

  it("a refresh that can still move to an older release past the gate says how far, not 'changes nothing'", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    const t: ReleaseTimes = { "7.0.5": "2024-01-01T00:00:00Z", "7.0.6": "2024-11-18T13:59:52Z", "7.1.0": "2026-12-01T00:00:00Z" };
    const hold = commandHold(dir, ".", "pnpm update cross-spawn --depth Infinity", () => [{ from: "7.0.5", to: "7.1.0" }], () => t, NOW)!;
    expect(hold.text).toContain("moves cross-spawn 7.0.5 at most to 7.0.6, which is not the fix");
  });

  it("the gate is read from the nearest settings file at or above the step's directory, inside the project", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    write("packages/a/package.json", "{}");
    expect(readReleaseAgeGate(dir, "packages/a", "pnpm")).toMatchObject({ file: "pnpm-workspace.yaml", minutes: 10080 });
    write("packages/b/.npmrc", "min-release-age=2\n");
    expect(readReleaseAgeGate(dir, "packages/b", "npm")).toMatchObject({ file: "packages/b/.npmrc", minutes: 2880 });
    expect(readReleaseAgeGate(dir, "packages/a", "npm")).toBeNull();
  });

  it("a publish time not read: NOT CHECKED, with the exception, never silent", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    const hold = commandHold(dir, ".", "pnpm update cross-spawn --depth Infinity", refresh, () => undefined, NOW)!;
    expect(hold).toMatchObject({ held: null, published_at: null, clears_at: null });
    expect(hold.text).toContain("is NOT CHECKED");
  });

  it("dependency_check: the project's gate on writing an exact version", () => {
    write("pnpm-workspace.yaml", "minimumReleaseAge: 10080\n");
    const releases = Object.fromEntries(Object.entries(CROSS).map(([v, at]) => [v, { publishedAt: at }]));
    const hold = projectReleaseAgeHold(dir, "npm", "cross-spawn", "7.1.2", releases, NOW)!;
    expect(hold.text).toContain("pnpm will not install 7.1.2 before 2026-12-06 03:57 UTC, whatever the manifest says: an install that needs it exits 1");
    expect(projectReleaseAgeHold(dir, "npm", "cross-spawn", "7.0.6", releases, NOW)).toBeNull();
    expect(projectReleaseAgeHold(dir, "PyPI", "cross-spawn", "7.1.2", releases, NOW)).toBeNull();
  });
});
