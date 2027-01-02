// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 of 893e357, claim I (the other callers of the same code): yanked-advice.ts reads
 * `too_new` to decide that the release to move to is held, and then says "dependency_check on it
 * says wait until then" and names no command.
 *
 * 893e357 now applies the hold to the picks above an affected `from` (applyHold), so a young fix
 * that is the only clean release above the installed (yanked AND affected) version is in `too_new`.
 * But dependency_check on that release, from the installed version, answers PROCEED: it fixes an
 * advisory affecting `from` and no settled release on its line is clean (the security-fix
 * exception). The row then says the opposite of what dependency_check says, carries no
 * `hold_clears_at` (the proceed signal has none), so upgrade_planner's run_order_note counts it
 * neither as held nor as anything else, and no cargo command is named although the check passes it.
 * 6.7.2 named the command here (the picks above an affected `from` were not held).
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
import { executeUpgradePlanner } from "../tools/upgrade-planner.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const CRATE = "pinlite";
const YANKED = Array.from({ length: 12 }, (_, i) => `0.2.${i + 7}`);

function crate(name: string, versions: Array<{ v: string; days: number; yanked?: boolean }>) {
  return {
    versions: [...versions].reverse().map(({ v, days, yanked }) => ({ num: v, created_at: daysAgo(days), yanked: Boolean(yanked), ...(yanked ? { yank_message: "unsound: use 0.2.19" } : {}) })),
    sparse: versions.map(({ v, yanked }) => ({ name, vers: v, deps: [], cksum: "0", features: {}, yanked: Boolean(yanked) })),
  };
}

let net: Net;
let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  // 0.2.5 and 0.2.6 settled; 0.2.7 to 0.2.18 yanked; 0.2.19 (the fix) published 0.9 days ago.
  net.crates[CRATE] = crate(CRATE, [{ v: "0.2.5", days: 900 }, { v: "0.2.6", days: 800 }, ...YANKED.map((v, i) => ({ v, days: 700 - i * 40, yanked: true })), { v: "0.2.19", days: 0.9 }]);
  net.crates.okcrate = crate("okcrate", [{ v: "1.0.0", days: 500 }]);
  // And an advisory: every 0.2.x before 0.2.19 is affected, the installed 0.2.17 included.
  net.osv = [advisory("RUSTSEC-2026-9919", "crates.io", CRATE, "0.2.19", { severity: "HIGH" })];
  stubNet(net);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

const lockEntry = (name: string, version: string) => ["[[package]]", `name = "${name}"`, `version = "${version}"`, 'source = "registry+https://github.com/rust-lang/crates.io-index"', ""].join("\n");

function project(installed = "0.2.17"): { dir: string; live: () => LiveIntelligence } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1220-review3-yank-"));
  dirs.push(dir);
  fs.mkdirSync(path.join(dir, "src-tauri"));
  fs.writeFileSync(path.join(dir, "src-tauri", "Cargo.toml"), `[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nokcrate = "1"\n`);
  fs.writeFileSync(path.join(dir, "src-tauri", "Cargo.lock"), ["version = 3", "", lockEntry("app", "0.1.0").replace(/source = .*\n/, ""), lockEntry("okcrate", "1.0.0"), lockEntry(CRATE, installed)].join("\n"));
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

describe("a yanked AND affected installed crate whose only fix is young", () => {
  it("dependency_check on the fix, from the installed version, answers proceed (the security-fix exception)", async () => {
    const { live } = project();
    const answer = await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: CRATE, from: "0.2.17", to: "=0.2.19" }] }, live());
    expect(answer.results[0].verdict).toBe("proceed");
  });

  it("vulnerability_scan's yanked row does not say dependency_check says wait for it", async () => {
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    const row = scan.yanked_installed.packages[0];
    expect(row.move_to).toBe("0.2.19");
    // Before the fix: "It was published under 3 days ago, inside the release hold, and no settled release can
    // take its place: dependency_check on it says wait until then." while it says proceed.
    expect(row.move_to_note).not.toContain("dependency_check on it says wait");
  });

  it("the row is either held with the time it clears, or carries the command dependency_check passes", async () => {
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    const row = scan.yanked_installed.packages[0];
    // Before the fix: neither. `hold_clears_at` is read from release_age, which (proceed) has none, and the
    // held branch names no command: addYankedToPlan then counts it as neither held nor anything else.
    expect(Boolean(row.hold_clears_at) || Boolean(row.commands), JSON.stringify(row)).toBe(true);
  });
});

// Kept importable for a planner probe (the planner needs a second call to finish its lookups here).
void executeUpgradePlanner;
