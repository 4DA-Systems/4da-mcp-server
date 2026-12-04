// SPDX-License-Identifier: Apache-2.0
/**
 * The rules upgrade_planner's accounting reads (live/js-command-effects.ts), held to the table measured
 * on small fixtures of public packages (fixtures/a1201-js-command-effects.json: npm 10.9.9, pnpm 8.15.9
 * and 9.15.9, Yarn 1.22.22, 3.4.1 and 4.5.3; measured 2026-12-04 by fix/p1/measure/measure.mjs in the
 * a1201-i-runner image). A rule that disagrees with a measured row fails here; a new measurement of a
 * newer tool version goes into the fixture, and the rule follows it.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { keepsOtherRanges, keepsOutsideRange, memberOverrideApplies, refreshForm, rootOverrideOfDeclared, type JsManager } from "../live/js-command-effects.js";
import { plannedRefreshCommand } from "../live/fix-paths.js";

interface Measured {
  tool: string;
  manager: JsManager;
  fixture: string;
  package: string;
  form: string;
  dir: string;
  observed: "all" | "some" | "none" | "error";
  manifests?: string[];
}

const table = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "a1201-js-command-effects.json"), "utf-8")) as { tools: Record<string, string>; rows: Measured[] };
const rows = (f: Partial<Measured>) => table.rows.filter((r) => Object.entries(f).every(([k, v]) => r[k as keyof Measured] === v));
const MANAGERS: JsManager[] = ["npm", "pnpm", "yarn-classic", "yarn-berry"];
/** The measured form name of each manager's version-setting command and of its root override. */
const SET: Record<JsManager, string> = { npm: "npm install X@T", pnpm: "pnpm up X@T", "yarn-classic": "yarn upgrade X@T", "yarn-berry": "yarn up X@T" };
const OVERRIDE: Record<JsManager, string> = { npm: "overrides X=T + npm install", pnpm: "pnpm.overrides X=T + pnpm install", "yarn-classic": "resolutions X=T + yarn install", "yarn-berry": "resolutions X=T + yarn install" };
/** The measured form name a refresh command corresponds to. */
const formOf = (command: string) => command.replace(/lodash/g, "X");

describe("a1201 p1 round 2: the measured command table", () => {
  it("covers every manager and tool version it names", () => {
    // npm10 and npm11: the workspace rows of fix round a1201, lane R3B (a1201-r3b-workspaces.test.ts).
    expect(Object.keys(table.tools).sort()).toEqual(["berry3", "berry4", "npm", "npm10", "npm11", "pnpm8", "pnpm9", "yarn1"]);
    for (const m of MANAGERS) expect(rows({ manager: m }).length).toBeGreaterThan(10);
  });

  it("(a, c) the in-range refresh the planner names moves a ranged copy two packages share, at the root and from a member", () => {
    for (const m of MANAGERS) {
      for (const [fixture, ws] of [["single", false], ["ws", true]] as const) {
        const form = refreshForm(m, "lodash", ws);
        // The refresh the planner runs is the same form.
        const lockfile = m === "npm" ? "package-lock" : m === "pnpm" ? "pnpm" : m === "yarn-berry" ? "yarn-berry" : "yarn";
        expect(plannedRefreshCommand(lockfile, "lodash", "4.17.19", "4.17.21", ws)).toBe(form);
        const measured = form === null ? rows({ manager: m, fixture, package: "lodash", form: "delete X entries + yarn install", dir: "." }) : rows({ manager: m, fixture, package: "lodash", form: formOf(form) });
        expect(measured.length, `${m} ${fixture} ${form}`).toBeGreaterThan(0);
        for (const r of measured) expect(r.observed, `${r.tool} ${fixture} ${r.form} in ${r.dir}`).toBe("all");
      }
    }
    // Yarn classic has no command for it: `yarn upgrade x` changed nothing.
    for (const r of rows({ manager: "yarn-classic", package: "lodash", form: "yarn upgrade X" })) expect(r.observed).toBe("none");
    // pnpm's -r outside a workspace changed nothing, which is why the planner names it only at a workspace root.
    for (const r of rows({ manager: "pnpm", fixture: "single", package: "lodash", form: "pnpm update -r X --depth Infinity --no-save" })) expect(r.observed).toBe("none");
  });

  it("(b) no refresh moves a copy a dependent pins exactly; a root override forces it", () => {
    for (const r of rows({ fixture: "single", package: "@vue/shared" })) {
      if (/overrides X=T|resolutions X=T/.test(r.form)) expect(r.observed, `${r.tool} ${r.form}`).toBe("all");
      else if (/update|up -R|delete X entries|yarn upgrade X$/.test(r.form)) expect(r.observed, `${r.tool} ${r.form}`).toBe("none");
    }
  });

  it("a version-setting command leaves another holder whose range admits the target on the old copy exactly where keepsOtherRanges says", () => {
    for (const m of MANAGERS) {
      const measured = rows({ manager: m, fixture: "single", package: "semver", form: SET[m] });
      expect(measured.length).toBeGreaterThan(0);
      for (const r of measured) expect(r.observed, `${r.tool}`).toBe(keepsOtherRanges(m, false) ? "some" : "all");
    }
  });

  it("a holder whose range excludes the target keeps the old copy exactly where keepsOutsideRange says (npm gives it a new one)", () => {
    for (const m of MANAGERS) {
      const measured = rows({ manager: m, fixture: "nd", package: "semver", form: SET[m] });
      expect(measured.length).toBeGreaterThan(0);
      for (const r of measured) expect(r.observed, `${r.tool}`).toBe(keepsOutsideRange(m) ? "some" : "all");
    }
  });

  it("(d) an override in a workspace member's package.json has no effect; at the root it meets the root's own declaration as rootOverrideOfDeclared says", () => {
    for (const m of MANAGERS) {
      for (const r of rows({ manager: m, fixture: "ws", package: "lodash", form: OVERRIDE[m], dir: "packages/m" })) expect(r.observed, `${r.tool}`).toBe(memberOverrideApplies(m) ? "all" : "none");
      for (const r of rows({ manager: m, fixture: "ws", package: "lodash", form: OVERRIDE[m], dir: "." })) expect(r.observed, `${r.tool}`).toBe("all");
      const expected = { refused: "error", kept: "some", moved: "all" }[rootOverrideOfDeclared(m)];
      for (const r of rows({ manager: m, fixture: "single", package: "semver", form: OVERRIDE[m] })) expect(r.observed, `${r.tool}`).toBe(expected);
    }
  });

  it("pnpm's recursive refresh rewrites a member's declaration without --no-save, and not with it", () => {
    const plain = rows({ manager: "pnpm", fixture: "wr", form: "pnpm update -r X --depth Infinity" });
    const noSave = rows({ manager: "pnpm", fixture: "wr", form: "pnpm update -r X --depth Infinity --no-save" });
    expect(plain.length).toBeGreaterThan(0);
    expect(noSave.length).toBeGreaterThan(0);
    for (const r of plain) expect(r.manifests?.join(" "), r.tool).toMatch(/packages\/p: dependencies/);
    for (const r of noSave) expect(r.manifests, r.tool).toBeUndefined();
  });
});
