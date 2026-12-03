// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, N1: an installed version the registry has yanked was invisible to
 * vulnerability_scan and upgrade_planner (no OSV record), while dependency_check on it said avoid.
 * The 4DA app's Cargo.lock held pin-project-lite 0.2.17 when crates.io yanked 0.2.7 to 0.2.18 (a
 * soundness fix in 0.2.19, published the same day); its CI failed on `cargo deny` and the scan said
 * nothing about the crate.
 *
 * The fixture is that history under another name: 0.2.5 and 0.2.6 settled, 0.2.7 to 0.2.18 yanked,
 * 0.2.19 published 0.9 days ago (inside the 3-day hold). Both tools list the yanked copy apart from
 * the advisory counts, with the release to move to chosen by dependency_check (the smallest release
 * above it on its line), the hold and when it clears; the planner's step follows the same rules.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeUpgradePlanner } from "../tools/upgrade-planner.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import { checkInstalledYanks, MAX_UNCACHED_READS } from "../live/yanked-installed.js";
import type { FourDADatabase } from "../db.js";
import type { ResolvedDependency } from "../live/types.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
  net.crates[CRATE] = crate(CRATE, [
    { v: "0.2.5", days: 900 },
    { v: "0.2.6", days: 800 },
    ...YANKED.map((v, i) => ({ v, days: 700 - i * 40, yanked: true })),
    { v: "0.2.19", days: 0.9 },
  ]);
  net.crates.okcrate = crate("okcrate", [{ v: "1.0.0", days: 500 }]);
  stubNet(net);
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

const lockEntry = (name: string, version: string) => ["[[package]]", `name = "${name}"`, `version = "${version}"`, 'source = "registry+https://github.com/rust-lang/crates.io-index"', ""].join("\n");

function project(installed = "0.2.17"): { dir: string; live: () => LiveIntelligence } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1201-yank-"));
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

describe("N1: vulnerability_scan lists installed versions the registry yanked, apart from the advisories", () => {
  it("the yanked copy is named, with the yank reason quoted, the release to move to and the hold it is inside", async () => {
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    expect(scan.total_vulnerable_packages).toBe(0);
    expect(scan.vulnerable_packages).toEqual([]);
    const block = scan.yanked_installed;
    expect(block).toMatchObject({ installed_versions: 2, checked_versions: 2 });
    expect(block.packages).toHaveLength(1);
    const row = block.packages[0];
    expect(row).toMatchObject({ ecosystem: "crates.io", package: CRATE, current_version: "0.2.17", registry: "yanked", move_to: "0.2.19", source_dirs: ["src-tauri"] });
    expect(row.quoted_from_registry).toContain("unsound: use 0.2.19");
    expect(row.hold_clears_at).toBe(new Date(Date.parse(net.crates[CRATE].versions[0].created_at) + 3 * 86_400_000).toISOString());
    expect(row.move_to_note).toContain("inside the release hold");
    // No command while the target is inside the hold: dependency_check says wait for it.
    expect(row.commands).toBeUndefined();
    expect(scan.summary).toContain(`${CRATE}@0.2.17`);
    expect(block.note).toContain("Checked 2 of 2 installed crates.io and PyPI versions");
  });

  it("dependency_check agrees: avoid on the yanked version, wait on the release the scan names", async () => {
    const { live } = project();
    const l = live();
    const answer = await executeDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: CRATE, to: "=0.2.17" }, { ecosystem: "crates.io", package: CRATE, from: "0.2.17", to: "=0.2.19" }] }, l);
    expect(answer.results.map((r) => r.verdict)).toEqual(["avoid", "wait"]);
  });

  it("once the target is past the hold, the row names the cargo command, and the plan runs it", async () => {
    net.crates[CRATE] = crate(CRATE, [{ v: "0.2.5", days: 900 }, { v: "0.2.6", days: 800 }, ...YANKED.map((v, i) => ({ v, days: 700 - i * 40, yanked: true })), { v: "0.2.19", days: 10 }]);
    const { dir, live } = project();
    const scan = (await executeVulnerabilityScan(null, { project_path: dir, response_format: "detailed" }, live())) as Record<string, any>;
    const row = scan.yanked_installed.packages[0];
    expect(row).toMatchObject({ move_to: "0.2.19", commands: [{ dir: "src-tauri", command: `cargo update -p ${CRATE}@0.2.17 --precise 0.2.19` }] });
    expect(row.hold_clears_at).toBeUndefined();

    const plan = (await executeUpgradePlanner(null as never, { project_path: dir, package: CRATE } as never, live())) as Record<string, any>;
    expect(plan.yanked_installed.packages[0]).toMatchObject({ package: CRATE, move_to: "0.2.19" });
    expect(plan.run_order.map((s: { dir: string; run: string }) => `${s.dir}: ${s.run}`)).toContain(`src-tauri: cargo update -p ${CRATE}@0.2.17 --precise 0.2.19`);
    expect(plan.summary).toContain("yanked by the registry");
  });

  it("the plan for the yanked crate says it is yanked and why it has no step while the target is held", async () => {
    const { dir, live } = project();
    const plan = (await executeUpgradePlanner(null as never, { project_path: dir, package: CRATE } as never, live())) as Record<string, any>;
    expect(plan.yanked_installed.packages[0]).toMatchObject({ package: CRATE, current_version: "0.2.17", move_to: "0.2.19" });
    expect(plan.run_order).toEqual([]);
    expect(plan.run_order_note).toContain("inside the 3-day hold");
  });

  it("a version that is not yanked is not listed, and an installed copy with nothing yanked says so", async () => {
    const { dir, live } = project("0.2.6");
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, live())) as Record<string, any>;
    expect(scan.yanked_installed.packages).toEqual([]);
    expect(scan.yanked_installed.note).toContain("No installed crates.io or PyPI version checked was yanked");
  });
});

describe("N1: the yank check is bounded", () => {
  const deps = (n: number): ResolvedDependency[] =>
    Array.from({ length: n }, (_, i) => ({ name: `c${i}`, version: "1.0.0", ecosystem: "crates.io", isDev: false, isDirect: false, devScopeKnown: true, target: null, platformActive: true, sourceDirs: [] }) as unknown as ResolvedDependency);

  it(`asks the registry for at most ${MAX_UNCACHED_READS["crates.io"]} crate names a call, answers the rest from the cache, and counts what it did not check`, async () => {
    const asked: string[] = [];
    const cached = new Set(["c0", "c1"]);
    const sources = {
      cachedWithdrawals: (_e: string, name: string) => (cached.has(name) ? { withdrawn: [], withdrawnQuote: {} } : undefined),
      crateYanks: async (name: string) => {
        asked.push(name);
        return [];
      },
      releaseFacts: vi.fn(),
    };
    const n = MAX_UNCACHED_READS["crates.io"] + 300;
    const check = await checkInstalledYanks(deps(n), sources as never, 30_000);
    expect(asked.length).toBe(MAX_UNCACHED_READS["crates.io"]);
    expect(asked).not.toContain("c0");
    expect(sources.releaseFacts).not.toHaveBeenCalled();
    expect(check).toMatchObject({ installed: n, checked: MAX_UNCACHED_READS["crates.io"] + 2 });
  });

  it("npm and Go copies are never asked about here, and are counted as not read", async () => {
    const sources = { cachedWithdrawals: () => undefined, releaseFacts: vi.fn(async () => null) };
    const npm = { ...deps(1)[0], ecosystem: "npm", name: "left-pad" } as ResolvedDependency;
    const go = { ...deps(1)[0], ecosystem: "Go", name: "example.com/m", version: "v1.0.0" } as ResolvedDependency;
    const check = await checkInstalledYanks([npm, go], sources as never, 1_000);
    expect(sources.releaseFacts).not.toHaveBeenCalled();
    expect(check).toMatchObject({ installed: 0, checked: 0, notRead: { npm: 1, Go: 1 } });
  });
});
