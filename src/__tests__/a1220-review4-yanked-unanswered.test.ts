// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967, surviving mutant MV11 (yanked-advice.ts youngTarget): when the direct
 * dependency_check of a young release to move to gives no answer in the call, the yanked row says
 * so (NOT CHECKED, `age_not_checked`, no command), never that the check holds it back. Mutated to
 * "held", the row said "dependency_check on it says wait until then" of a check that never answered.
 *
 * The direct check is made to give no answer here by wrapping executeDependencyCheck: the second
 * call yanked-advice makes (the young target, from the installed copy) comes back with no result.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

/** The `to` whose direct check gives no answer (null: every check answers). */
const silence: { to: string | null } = { to: null };

vi.mock("../tools/dependency-check.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../tools/dependency-check.js")>();
  return {
    ...real,
    executeDependencyCheck: async (...args: Parameters<typeof real.executeDependencyCheck>) => {
      const out = (await real.executeDependencyCheck(...args)) as unknown as { results: unknown[] };
      const items = (args[1] as { items: Array<{ to: string }> }).items;
      return silence.to !== null && items.some((i) => i.to === silence.to) ? { ...out, results: [] } : out;
    },
  };
});

const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const CRATE = "pinlite";

function crate(name: string, versions: Array<{ v: string; days: number; yanked?: boolean }>) {
  return {
    versions: [...versions].reverse().map(({ v, days, yanked }) => ({ num: v, created_at: daysAgo(days), yanked: Boolean(yanked) })),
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
  // 0.2.5 settled; 0.2.7 to 0.2.9 yanked; 0.2.10 (the only fix above the installed 0.2.8) published 0.9 days ago.
  net.crates[CRATE] = crate(CRATE, [{ v: "0.2.5", days: 900 }, ...["0.2.7", "0.2.8", "0.2.9"].map((v, i) => ({ v, days: 700 - i * 40, yanked: true })), { v: "0.2.10", days: 0.9 }]);
  net.crates.okcrate = crate("okcrate", [{ v: "1.0.0", days: 500 }]);
  net.osv = [advisory("RUSTSEC-2026-9920", "crates.io", CRATE, "0.2.10", { severity: "HIGH" })];
  stubNet(net);
  silence.to = null;
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

const lockEntry = (name: string, version: string) => ["[[package]]", `name = "${name}"`, `version = "${version}"`, 'source = "registry+https://github.com/rust-lang/crates.io-index"', ""].join("\n");

function project(): { dir: string; live: () => LiveIntelligence } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1220-review4-yank-"));
  dirs.push(dir);
  fs.writeFileSync(path.join(dir, "Cargo.toml"), `[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nokcrate = "1"\n`);
  fs.writeFileSync(path.join(dir, "Cargo.lock"), ["version = 3", "", lockEntry("app", "0.1.0").replace(/source = .*\n/, ""), lockEntry("okcrate", "1.0.0"), lockEntry(CRATE, "0.2.8")].join("\n"));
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

describe("MV11: a young release to move to whose own check gave no answer", () => {
  it("answered: the row moves to it, with the check's own words", async () => {
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    const row = scan.yanked_installed.packages[0];
    expect(row.move_to).toBe("0.2.10");
    expect(row.age_not_checked).toBeUndefined();
  });

  it("no answer: NOT CHECKED, no command, and never that the check holds it back", async () => {
    silence.to = "=0.2.10";
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    const row = scan.yanked_installed.packages[0];
    expect(row).toMatchObject({ move_to: "0.2.10", age_not_checked: true });
    expect(row.move_to_note).toContain("whether dependency_check holds it back was NOT CHECKED in this call");
    expect(row.move_to_note).not.toContain("dependency_check on it says wait");
    expect(row.commands).toBeUndefined();
    expect(row.hold_clears_at).toBeUndefined();
  });
});
