// SPDX-License-Identifier: Apache-2.0
/**
 * The last sentence of the answer for a crate name that a crate folder of the repository has (fixer C4's note,
 * 2026-12-27). Every answer for a name that is no registry release ended "review the code it comes from, or ask about
 * the registry package it installs". For a crate folder of the repository the second half is what the caller just did,
 * and the reason says that cargo may still take the crates.io release: what has that release checked is a Cargo.lock
 * that holds it.
 */
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { OWN_CRATE_MARK } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  resetPrivateGuard();
  h = createHarness();
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => {
  h.dispose();
  resetPrivateGuard();
});
const liveIn = (dir: string): LiveIntelligence => {
  const li = new LiveIntelligence(new Database(":memory:"));
  const { entries, discovery } = scanProjectTree(dir);
  li.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return li;
};
const check = async (live: LiveIntelligence, ecosystem: string, pkg: string) =>
  ((await executeDependencyCheck(null, { items: [{ ecosystem, package: pkg, to: "1.0.1" }] }, live)) as { results: Array<{ verdict: string; not_checked?: string; reason: string }> }).results[0];

describe("a name that is no registry release: what the answer says to do", () => {
  it("a crate folder of the repository: its code, and the Cargo.lock that has the crates.io release checked", async () => {
    h.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\n\n[workspace]\nexclude = ["third_party"]\n\n[dependencies]\nzq-x = "1"\n');
    h.write("third_party/zq-x/Cargo.toml", '[package]\nname = "zq-x"\nversion = "0.1.0"\n');
    const answer = await check(liveIn(h.dir), "crates.io", "zq-x");
    expect(answer.reason).toMatch(/^NOT CHECKED \(not a registry release\): zq-x: /);
    expect(answer.reason).toContain(OWN_CRATE_MARK);
    expect(answer.reason.endsWith("This is not a clean result: review that crate's code; if the project takes the crates.io release, a Cargo.lock that holds it (cargo generate-lockfile) has it checked.")).toBe(true);
    expect(answer.reason).not.toContain("ask about the registry package it installs");
    expect(h.requests.filter((url: string) => url.includes("zq-x"))).toEqual([]);
  });

  it("any other source keeps the sentence it had", async () => {
    h.write("b/package.json", JSON.stringify({ name: "b", version: "1.0.0", dependencies: { "zq-dir": "file:../zq-dir" } }));
    const answer = await check(liveIn(path.join(h.dir, "b")), "npm", "zq-dir");
    expect(answer.reason).toMatch(/^NOT CHECKED \(not a registry release\): zq-dir: /);
    expect(answer.reason.endsWith("This is not a clean result: review the code it comes from, or ask about the registry package it installs.")).toBe(true);
  });
});
