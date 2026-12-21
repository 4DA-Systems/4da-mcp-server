// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, S5: the bound on the folders a layer's private-package rules read (MAX_RULE_DIRS).
 *
 * Measured on the 6.7.3 candidate: a tree of 4,000 package folders, each with a package.json, a lockfile and an
 * .npmrc naming the public registry. 6.7.2 checked lodash ("1 checked: 1 avoid"); the candidate withheld every
 * name, and said "this project's registry configuration could not be read: the private-package rules of more than
 * 4,096 folders this process has read (restart the server), its reader stopped with RangeError ... (correct the
 * file, or report the error to the 4DA MCP server's maintainers)". The bound counted each folder twice (as a
 * project folder and as a workspace member), no file was wrong, nothing threw, and a fresh process was closed on
 * its first call, so a restart did not help. Past the bound every name is still withheld (a rule in a folder not
 * read could make any package private); the folders are counted once and the reason says what it is.
 */
import { afterAll, afterEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { MAX_RULE_DIRS, PrivatePackageRules, RULE_FOLDERS, ruleBoundReason } from "../live/private-packages.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-rulebound-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));
afterEach(() => {
  RULE_FOLDERS.bound = MAX_RULE_DIRS;
});

const env = () => ({ ...process.env });
/** `n` package folders under one project, each a workspace member too, each with an .npmrc naming the public registry. */
function members(name: string, n: number): { project: string; dirs: string[] } {
  const project = path.join(scratch, name);
  const dirs: string[] = [];
  for (let i = 0; i < n; i++) {
    const d = path.join(project, "packages", `p${i}`);
    fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(d, "package.json"), JSON.stringify({ name: `p${i}`, version: "1.0.0" }));
    fs.writeFileSync(path.join(d, ".npmrc"), "registry=https://registry.npmjs.org/\n");
    dirs.push(d);
  }
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: name, version: "1.0.0", private: true, workspaces: ["packages/*"] }));
  return { project, dirs };
}

describe("the rule-folder bound counts each folder once", () => {
  it("folders that are both package folders and workspace members, fewer than the bound: read, public", () => {
    RULE_FOLDERS.bound = 10;
    const { project, dirs } = members("both", 6);
    // 6 folders in each list: 12 entries, 6 folders.
    const rules = PrivatePackageRules.read([project], env()).reread(env(), { dirs, memberDirs: dirs });
    expect(rules.ecosystemWide("npm", project, false)).toBeNull();
    expect(rules.closedReason()).toBeNull();
  });

  it("the same folder spelt two ways is one folder", () => {
    RULE_FOLDERS.bound = 10;
    const { project, dirs } = members("spelt", 6);
    const rules = PrivatePackageRules.read([project], env()).reread(env(), { dirs, memberDirs: dirs.map((d) => `${d}${path.sep}.`) });
    expect(rules.ecosystemWide("npm", project, false)).toBeNull();
  });

  it("past the bound in distinct folders: every name withheld in every ecosystem, with the bound's own reason", () => {
    RULE_FOLDERS.bound = 10;
    const { project, dirs } = members("past", 11);
    const rules = PrivatePackageRules.read([project], env()).reread(env(), { dirs });
    for (const eco of ["npm", "PyPI", "crates.io", "Go"]) {
      const why = rules.ecosystemWide(eco, project, false);
      expect(why, eco).toBe(ruleBoundReason());
      expect(why, eco).toContain("more than 10 package folders and workspace members");
      expect(why, eco).toContain("start the server in a part of the project with fewer");
      // Not a reader failure, not a file to correct, not a restart.
      expect(why, eco).not.toMatch(/RangeError|stopped with|correct the file|report the error|restart/);
    }
    // And it stays closed, with the same words, on every later reading.
    expect(rules.reread(env()).ecosystemWide("npm", project, false)).toBe(ruleBoundReason());
  });

  it("the reason names the bound in force (4,096 unless a test lowers it)", () => {
    expect(ruleBoundReason()).toContain("more than 4,096 package folders");
  });
});
