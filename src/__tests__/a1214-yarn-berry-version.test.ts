// SPDX-License-Identifier: Apache-2.0
/**
 * `yarn up -R x` (refresh every copy of x inside the ranges that hold it) exists from Yarn 3.0.0
 * (yarnpkg/berry CHANGELOG, 3.0.0: "`yarn up` now supports a new `-R,--recursive` flag"). react-redux
 * v8.0.5 runs Yarn 2.4.2 through `yarnPath` (audit 2026-12-11, Track C finding 2): 80 of its plan's 82
 * steps were `yarn up -R x`, and each stopped with `Unsupported option name ("-R")`, exit 1.
 *
 * The project's own Yarn is read where it says it: the release `yarnPath` points at (its file name,
 * or the version its bundle carries), else `packageManager`. Below 3.0.0 the command is withheld with
 * the reason and the row is not counted as fixed. Where the project names no Yarn and its lockfile
 * is of a format Yarn 2 writes, the step stays and says what it needs.
 */

import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";
import { projectYarn } from "../tools/upgrade-plan-yarn-version.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.ADVISORIES = { nanoid: [adv("GHSA-mwcw-c2x4-8c55", "nanoid", fixedIn("3.3.8"), "npm", "MODERATE")] };
  h.NPM = {
    nanoid: { latest: "3.3.11", versions: { "3.3.4": {}, "3.3.8": {}, "3.3.11": {} } },
    postcss: { latest: "8.4.14", versions: { "8.4.14": { dependencies: { nanoid: "^3.3.4" } } } },
  };
});
afterEach(() => h.dispose());

const reasonsOf = (step: Record<string, any>) => (step.reasons as string[]).join(" | ");
const runs = (result: Record<string, any>) => (result.run_order as Array<{ run: string }>).map((s) => s.run);

/** postcss brings in nanoid 3.3.4 inside "^3.3.4": the fix is `yarn up -R nanoid`. */
function berry(metadata: number, manifest: Record<string, unknown> = {}): void {
  h.write("package.json", JSON.stringify({ name: "app", version: "1.0.0", dependencies: { postcss: "8.4.14" }, ...manifest }));
  h.write(
    "yarn.lock",
    [
      "__metadata:",
      `  version: ${metadata}`,
      "  cacheKey: 7",
      "",
      '"app@workspace:.":',
      "  version: 0.0.0-use.local",
      '  resolution: "app@workspace:."',
      "  dependencies:",
      "    postcss: 8.4.14",
      "  languageName: unknown",
      "  linkType: soft",
      "",
      '"nanoid@npm:^3.3.4":',
      "  version: 3.3.4",
      '  resolution: "nanoid@npm:3.3.4"',
      "  checksum: 0123",
      "  languageName: node",
      "  linkType: hard",
      "",
      '"postcss@npm:8.4.14":',
      "  version: 8.4.14",
      '  resolution: "postcss@npm:8.4.14"',
      "  dependencies:",
      "    nanoid: ^3.3.4",
      "  checksum: 0123",
      "  languageName: node",
      "  linkType: hard",
      "",
    ].join("\n"),
  );
}

/** A release file as react-redux carries it: the name holds no version, the bundle does. */
const bundle = (version: string) => `#!/usr/bin/env node\nmodule.exports=(()=>{var e={60306:e=>{"use strict";e.exports=JSON.parse('{"name":"@yarnpkg/cli","version":"${version}","license":"BSD-2-Clause"}')}}})();\n`;

describe("the Yarn a Berry project runs", () => {
  it("is read from the release yarnPath points at (file name, else the bundle), then from packageManager", () => {
    berry(4);
    expect(projectYarn(h.dir, h.dir)).toEqual({ version: null, lockfileFormat: 4 });
    h.write("package.json", JSON.stringify({ name: "app", packageManager: "yarn@3.2.4+sha256.abc" }));
    expect(projectYarn(h.dir, h.dir)).toEqual({ version: "3.2.4", from: "packageManager in package.json", lockfileFormat: 4 });
    h.write(".yarnrc.yml", "nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-berry.cjs\n");
    h.write(".yarn/releases/yarn-berry.cjs", bundle("2.4.2"));
    // yarnPath is what runs, whatever packageManager says.
    expect(projectYarn(h.dir, h.dir)).toEqual({ version: "2.4.2", from: "yarnPath .yarn/releases/yarn-berry.cjs in .yarnrc.yml", lockfileFormat: 4 });
    h.write(".yarnrc.yml", 'yarnPath: ".yarn/releases/yarn-3.6.1.cjs"\n');
    expect(projectYarn(h.dir, h.dir)).toEqual({ version: "3.6.1", from: "yarnPath .yarn/releases/yarn-3.6.1.cjs in .yarnrc.yml", lockfileFormat: 4 });
  });

  it("a yarnPath outside the project is not read", () => {
    const yarnLock = "__metadata:\n  version: 4\n  cacheKey: 7\n";
    h.write("app/package.json", JSON.stringify({ name: "app" }));
    h.write("app/yarn.lock", yarnLock);
    h.write("app/.yarnrc.yml", "yarnPath: ../elsewhere/yarn-berry.cjs\n");
    h.write("elsewhere/yarn-berry.cjs", bundle("2.4.2"));
    const app = path.join(h.dir, "app");
    expect(projectYarn(app, app)).toEqual({ version: null, lockfileFormat: 4 });
    // Inside the project the same file is read.
    expect(projectYarn(app, h.dir)).toMatchObject({ version: "2.4.2" });
  });

  it("a project with its own yarn.lock below the .yarnrc.yml runs the Yarn that file names (react-redux website/)", () => {
    berry(4);
    h.write(".yarnrc.yml", "yarnPath: .yarn/releases/yarn-berry.cjs\n");
    h.write(".yarn/releases/yarn-berry.cjs", bundle("2.4.2"));
    h.write("website/package.json", JSON.stringify({ name: "website" }));
    h.write("website/yarn.lock", "__metadata:\n  version: 4\n  cacheKey: 7\n");
    expect(projectYarn(path.join(h.dir, "website"), h.dir)).toEqual({ version: "2.4.2", from: "yarnPath .yarn/releases/yarn-berry.cjs in .yarnrc.yml", lockfileFormat: 4 });
  });
});

describe("`yarn up -R` in a project whose own Yarn is older than 3.0.0", () => {
  it("is withheld with the reason, the row is not counted as fixed, and the summary says it first", async () => {
    berry(4);
    h.write(".yarnrc.yml", "yarnPath: .yarn/releases/yarn-berry.cjs\n");
    h.write(".yarn/releases/yarn-berry.cjs", bundle("2.4.2"));
    const { result, step } = await h.plan();
    const row = step("nanoid");
    expect(row).toMatchObject({ action: "lockfile_refresh", targetVersion: "3.3.8" });
    expect(runs(result)).toEqual([]);
    expect(row.in_run_order).toBe(false);
    expect(row.refreshCommands).toBeUndefined();
    expect(row.commands ?? []).toEqual([]);
    expect(reasonsOf(row)).toContain(
      "No command is named in .: the refresh is `yarn up -R nanoid`, and `-R` exists from Yarn 3.0.0, while this project runs Yarn 2.4.2 (yarnPath .yarn/releases/yarn-berry.cjs in .yarnrc.yml), which stops with `Unsupported option name (\"-R\")`. This row's step there is withheld, so it is not counted as fixed and is a hand edit, not in run_order",
    );
    expect(row.upgradeInstructions).toEqual([{ dir: ".", instruction: "move the project to Yarn 3.0.0 or later (`yarn set version`), then call upgrade_planner again; this tool names no Yarn 2.4.2 command that refreshes nanoid inside the ranges that hold it" }]);
    expect(result.summary).toMatch(/^NOT RUN AS PLANNED: 1 row's `yarn up -R` step is withheld: \. runs Yarn 2\.4\.2 \(yarnPath \.yarn\/releases\/yarn-berry\.cjs in \.yarnrc\.yml\), and `-R` exists from Yarn 3\.0\.0/);
    expect(result.summary).not.toMatch(/fixed by a lockfile refresh/);
  });

  it("a Yarn the project names at 3.0.0 or later keeps the step", async () => {
    berry(4, { packageManager: "yarn@3.0.0" });
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual(["yarn up -R nanoid"]);
    expect(step("nanoid").in_run_order).toBe(true);
    expect(reasonsOf(step("nanoid"))).not.toMatch(/Yarn 3\.0\.0/);
    expect(result.run_order_note).not.toMatch(/Yarn 3\.0\.0/);
  });
});

describe("`yarn up -R` in a project that names no Yarn", () => {
  it("stays, and says what it needs, when the lockfile is of a format Yarn 2 writes", async () => {
    berry(4);
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual(["yarn up -R nanoid"]);
    expect(step("nanoid").in_run_order).toBe(true);
    expect(reasonsOf(step("nanoid"))).toContain(
      "`yarn up -R` exists from Yarn 3.0.0, and which Yarn this project runs is not known: it names none (no yarnPath in .yarnrc.yml, no packageManager in package.json) and its yarn.lock is of format 4, which Yarn 2 writes too. Check `yarn --version` before running this step: Yarn 2 stops with `Unsupported option name (\"-R\")`",
    );
    expect(result.run_order_note).toContain("1 step is `yarn up -R`, which exists from Yarn 3.0.0, in a project that names no Yarn and whose yarn.lock is of a format Yarn 2 writes too (.): check `yarn --version` first");
  });

  it("control: a lockfile format newer than Yarn 2 writes says nothing", async () => {
    berry(6);
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual(["yarn up -R nanoid"]);
    expect(reasonsOf(step("nanoid"))).not.toMatch(/Yarn 3\.0\.0/);
    expect(result.run_order_note).not.toMatch(/Yarn 3\.0\.0/);
    expect(result.summary).not.toMatch(/NOT RUN AS PLANNED/);
  });
});
