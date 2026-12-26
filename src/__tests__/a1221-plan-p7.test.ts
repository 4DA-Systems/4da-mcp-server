// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P7 (2026-12-21). Made-up `zq` names only, stubbed lookups, no network; the one clock is injected.
 *
 * D1: the ordered refresh read of P5 and P6 is withdrawn: a refresh is read against the lockfile as it is, each recorded
 * range on its own (P4). Three attempts at "which copy does an earlier step move" each met an unsafe-side counterexample
 * (review 21: a nested copy; a workspace member moving a hoisted parent; a pnpm snapshot the importer shares).
 * D3: a refresh a row is held for, of a package an earlier step of run_order sets in the same lockfile and this call read
 * clean, leaves the row and run_order alone; the row keeps its other commands and is not counted as fixed.
 *
 * Before the fix (1a1761d with D1 applied, P4's semantics): fastapi-frontend 0.7.1's esbuild row was held for
 * `npm update vite` ("installs vite 5.4.21, which brings in ... esbuild 0.21.5", read against package.json's "^5.0.13"),
 * and all three of its steps left run_order with it, the clean major step `npm install "@vitejs/plugin-react-swc@^3.7.2"
 * "vite@^6.4.6"` included: 34 advisories left where 6.7.2's plan leaves 12.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { stepKey, withIntroducedAdvisories, type PlanStep } from "../tools/upgrade-plan-introduced.js";
import { refreshesLeftOutOf, reopenLeftOutRefreshes } from "../tools/upgrade-plan-left-out.js";
import { checkMajorSteps, gateMajorSteps } from "../tools/upgrade-plan-major-gate.js";
import { buildRunOrder, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { tailBudget } from "../tools/upgrade-planner-fixpaths.js";
import { runWithCallBudget } from "../call-budget.js";
import type { OsvVulnerability } from "../live/types.js";

const adv = (id: string, name: string, introduced: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;

interface World {
  deps: Record<string, Record<string, string>>;
  peers?: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
  fail?: Set<string>;
}
function sourcesOf(w: World) {
  return {
    releaseDependencies: async (n: string, v: string) => (w.fail?.has(`deps:${n}@${v}`) ? null : (w.deps[`${n}@${v}`] ?? null)),
    releaseFacts: async (_e: string, n: string) => {
      const versions = w.versions[n];
      const latest = [...(versions ?? [])].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop() ?? null;
      return versions ? ({ versions, latest, lineNotices: {} } as never) : null;
    },
    packageAdvisories: async (_e: string, n: string) => w.advisories[n] ?? [],
    versionExists: async () => true,
    peerRanges: async (n: string, v: string) => ({ peers: w.peers?.[`${n}@${v}`] ?? {}, optional: [] }),
  };
}
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));

/** fastapi-frontend's shape: vite 5.0.13 holds esbuild 0.19.8; vite 5.4.21 brings in an affected esbuild 0.21.5, vite 6.4.6 a clean 0.25.12. */
const FASTAPI: World = {
  deps: {
    "zq-vite@5.0.13": { "zq-esb": "^0.19.3" },
    "zq-vite@5.4.21": { "zq-esb": "^0.21.3" },
    "zq-vite@6.4.6": { "zq-esb": "^0.25.0" },
    "zq-esb@0.21.5": {},
    "zq-esb@0.25.12": {},
    "zq-swc@3.5.0": {},
    "zq-swc@3.7.2": {},
    "zq-other@2.0.0": { "zq-esb": "^0.21.3" },
  },
  peers: { "zq-swc@3.5.0": { "zq-vite": "^4 || ^5" }, "zq-swc@3.7.2": { "zq-vite": "^4 || ^5 || ^6" } },
  versions: { "zq-vite": ["5.0.13", "5.4.21", "6.4.6"], "zq-esb": ["0.19.8", "0.21.5", "0.25.12"], "zq-swc": ["3.5.0", "3.7.2"], "zq-other": ["1.0.0", "2.0.0"] },
  advisories: { "zq-esb": [adv("GHSA-zq67-aaaa-bbbb", "zq-esb", "0", "0.25.0")] },
};
const MERGED = 'npm install "zq-swc@^3.7.2" "zq-vite@^6.4.6"';
const LOCK = {
  lockfileVersion: 3,
  packages: {
    "": { name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-swc": "^3.5.0", "zq-other": "^1.0.0" } },
    "node_modules/zq-vite": { version: "5.0.13", dependencies: { "zq-esb": "^0.19.3" } },
    "node_modules/zq-swc": { version: "3.5.0", peerDependencies: { "zq-vite": "^4 || ^5" } },
    "node_modules/zq-esb": { version: "0.19.8" },
    "node_modules/zq-other": { version: "1.0.0" },
  },
};
function project(lock: object = LOCK, dir = ".") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p7-"));
  fs.mkdirSync(path.join(root, dir), { recursive: true });
  fs.writeFileSync(path.join(root, dir, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-swc": "^3.5.0", "zq-other": "^1.0.0" } }));
  fs.writeFileSync(path.join(root, dir, "package-lock.json"), JSON.stringify(lock));
  return root;
}
/** Each directory with a package-lock.json of its own answers with it; others with none. */
const intelOf = (W: World, root: string) => ({
  getFixPathSources: () => sourcesOf(W) as never,
  lockfileFor: (dir: string) => (fs.existsSync(path.join(dir, "package-lock.json")) ? path.join(dir, "package-lock.json") : null),
  getProjectRoot: () => root,
});
const step = (run: string, pkg: string, from: string, to: string, dir = ".") => ({ dir, run, crosses_major: [{ package: pkg, from, to }] });
const SETTER = step(MERGED, "zq-vite", "5.0.13", "6.4.6");
const REFRESH = step("npm update zq-vite", "zq-esb", "0.19.8", "0.25.0");
const SWC_REFRESH = step("npm update zq-swc", "zq-esb", "0.19.8", "0.25.0");
const esbRow = (runs: string[], dir = ".") => ({
  package: "zq-esb",
  ecosystem: "npm",
  currentVersion: "0.19.8",
  targetVersion: "0.25.0",
  action: "upgrade_parent",
  reasons: [] as string[],
  commands: runs.map((run) => ({ dir, run })),
  // As fastapi-frontend's row names them: the refresh also in the parent upgrade's refreshCommands.
  parentUpgrades: [
    {
      parent: "zq-vite",
      levers: runs.filter((run) => run !== "npm update zq-vite").map((run) => ({ name: "zq-lever", commands: [{ dir, command: run, ...(/update/.test(run) ? { refresh: true } : {}) }] })),
      refreshCommands: runs.filter((run) => run === "npm update zq-vite").map((command) => ({ dir, command })),
    },
  ],
});
const viteRow = () => ({ package: "zq-vite", ecosystem: "npm", currentVersion: "5.0.13", targetVersion: "6.4.6", action: "upgrade_direct", reasons: [] as string[], commands: [{ dir: ".", run: MERGED }], upgradeCommands: [{ dir: ".", command: MERGED }] });
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held, leftOutRefreshes: refreshesLeftOutOf });

const LEFT_WORDS = /^`npm update zq-vite` was read against the lockfile as it is now, where it installs zq-vite 5\.4\.21, which brings in releases that advisories affect and that this project does not hold now: zq-esb 0\.21\.5 \(GHSA-zq67-aaaa-bbbb; required by zq-vite 5\.4\.21; GHSA-zq67-aaaa-bbbb also affects the zq-esb 0\.19\.8 the lockfile holds now\), 1 advisory in all; run after `npm install "zq-swc@\^3\.7\.2" "zq-vite@\^6\.4\.6"` it may install none of that, and this check does not read steps in order, so the refresh is left out of run_order and the row is not counted as fixed: run the plan's steps, then call upgrade_planner again \(it reads the lockfile as they left it\), or run `npm update zq-vite` yourself and then vulnerability_scan$/;

describe("D3: a held refresh does not take its clean setter out with it", () => {
  it("fastapi-frontend's shape: the refresh leaves the row and run_order; the row keeps its two other commands, is not held and not counted as fixed", async () => {
    // Before the fix (P4's semantics): the esbuild row held for `npm update zq-vite`, and its three steps out of run_order.
    const root = project();
    try {
      const esb = esbRow([MERGED, SWC_REFRESH.run, REFRESH.run]) as unknown as SequencedRow;
      const vite = viteRow() as unknown as SequencedRow;
      const rows = [vite, esb];
      const intel = intelOf(FASTAPI, root);
      const out = await checkMajorSteps(rows, sequence(rows), {
        read: (steps, order) => withIntroducedAdvisories(rows, steps, intel, Date.now() + 3_600_000, order),
        revisit: (runOrder) => reopenLeftOutRefreshes(rows, runOrder),
        rebuild: async () => sequence(rows),
      });
      expect(out.sequence.run_order.map((s) => s.run)).toEqual([MERGED, SWC_REFRESH.run]);
      expect(held(esb)).toBe(false);
      expect(esb.commands.map((c) => c.run)).toEqual([MERGED, SWC_REFRESH.run]);
      // Off every list of commands on the row; the levers' own commands stay.
      const up = (esb as unknown as ReturnType<typeof esbRow>).parentUpgrades[0];
      expect(up.refreshCommands).toEqual([]);
      expect(up.levers.flatMap((l) => l.commands.map((c) => c.command))).toEqual([MERGED, SWC_REFRESH.run]);
      expect(esb.reasons.filter((x) => LEFT_WORDS.test(x))).toHaveLength(1);
      expect(refreshesLeftOutOf(esb)).toBe(1);
      // Not counted as fixed: run_order's counted rows hold the vite row only (in_run_order false for esbuild), and its note says why.
      const built = sequence(rows);
      expect(built.counted).toEqual([vite]);
      expect(built.run_order_note).toContain("1 row here is not counted as fixed: a refresh it names was left out, read against the lockfile as it is rather than as the steps before it leave it (zq-esb 0.19.8; its reasons say which, and what to do after the run)");
      // The refresh was read against the lockfile and is not read clean.
      expect(out.readClean.has(stepKey(REFRESH))).toBe(false);
      expect(out.readClean.has(stepKey(SETTER))).toBe(true);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  /** One pass over `order`, the esbuild row's commands `runs`; `before`: steps read clean earlier in the call. */
  async function once(order: PlanStep[], runs: string[], W: World = FASTAPI, before?: { runOrder: PlanStep[]; readClean: Set<string> }, lock: object = LOCK, intelFor = intelOf) {
    const root = project(lock);
    try {
      const esb = esbRow(runs);
      await withIntroducedAdvisories([esb], order, intelFor(W, root), Date.now() + 3_600_000, before);
      return esb;
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  }
  const asToday = (esb: { reasons: string[]; commands: Array<{ run: string }> }) => {
    expect(held(esb)).toBe(true);
    expect(refreshesLeftOutOf(esb)).toBe(0);
    expect(esb.commands.map((c) => c.run)).toContain(REFRESH.run);
    expect(esb.reasons.some((x) => LEFT_WORDS.test(x))).toBe(false);
  };

  it("held as today without an earlier step that sets the package", async () => {
    asToday(await once([SWC_REFRESH, REFRESH], [SWC_REFRESH.run, REFRESH.run]));
  });
  it("held as today when the step that sets it comes after the refresh in run_order", async () => {
    asToday(await once([REFRESH, SETTER], [MERGED, REFRESH.run]));
  });
  it("held as today when the step that sets it is in another lockfile", async () => {
    const root = project();
    try {
      fs.mkdirSync(path.join(root, "web"), { recursive: true });
      fs.writeFileSync(path.join(root, "web", "package-lock.json"), JSON.stringify(LOCK));
      const esb = esbRow([MERGED, REFRESH.run]);
      esb.commands[0] = { dir: "web", run: MERGED };
      await withIntroducedAdvisories([esb], [{ ...SETTER, dir: "web" }, REFRESH], intelOf(FASTAPI, root), Date.now() + 3_600_000);
      asToday(esb);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("held as today when the earlier clean step sets a different package (zq-swc, not zq-vite)", async () => {
    const swc = step('npm install "zq-swc@^3.7.2"', "zq-swc", "3.5.0", "3.7.2");
    asToday(await once([swc, REFRESH], [swc.run, REFRESH.run]));
  });
  it("held as today when the row is already held for another reason", async () => {
    const root = project();
    try {
      const esb = esbRow([MERGED, REFRESH.run]);
      esb.reasons.push("zq-esb 0.25.0 exact-pins zq-x 1.0.0, which an advisory affects, so it is NOT a clean fix: confirm a release with dependency_check before pinning it");
      await withIntroducedAdvisories([esb], [SETTER, REFRESH], intelOf(FASTAPI, root), Date.now() + 3_600_000);
      asToday(esb);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("held as today when the step that sets it is not read clean (it brings in an affected release itself)", async () => {
    const dirty: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-vite@6.4.6": { "zq-esb": "^0.21.3" } } };
    asToday(await once([SETTER, REFRESH], [MERGED, REFRESH.run], dirty));
  });
  it("held as today when the step that sets it was not read clean in this call (not read for the call's time)", async () => {
    // The final check reads the refresh alone; the setter is in run_order but not among the steps read clean.
    asToday(await once([REFRESH], [MERGED, REFRESH.run], FASTAPI, { runOrder: [SETTER, REFRESH], readClean: new Set() }));
  });
  it("...and left out when the setter was read clean in an earlier round of this call", async () => {
    const esb = await once([REFRESH], [MERGED, REFRESH.run], FASTAPI, { runOrder: [SETTER, REFRESH], readClean: new Set([stepKey(SETTER)]) });
    expect(held(esb)).toBe(false);
    expect(refreshesLeftOutOf(esb)).toBe(1);
  });
  it("held as today when the refresh is the row's only command", async () => {
    asToday(await once([SETTER, REFRESH], [REFRESH.run]));
  });
  it("held as today when the command the row is held for is not a refresh (it sets a version of the same package)", async () => {
    const sets = step("npm install zq-vite@5.4.21 --save-exact", "zq-vite", "5.0.13", "5.4.21");
    const esb = await once([SETTER, sets], [MERGED, sets.run]);
    expect(held(esb)).toBe(true);
    expect(esb.commands.map((c) => c.run)).toEqual([MERGED, sets.run]);
    expect(refreshesLeftOutOf(esb)).toBe(0);
  });
  it("held as today when the refresh was not read to the end (NOT CHECKED: a lookup failed)", async () => {
    const failing: World = { ...FASTAPI, fail: new Set(["deps:zq-vite@5.4.21"]) };
    const esb = await once([SETTER, REFRESH], [MERGED, REFRESH.run], failing);
    expect(held(esb)).toBe(true);
    expect(esb.reasons.join(" | ")).toMatch(/NOT CHECKED: what `npm update zq-vite` brings in below zq-vite 5\.4\.21 was not read in full/);
    expect(refreshesLeftOutOf(esb)).toBe(0);
  });

  it("the setter taken out by the final check afterwards: the row is judged again and held for the refresh as before", async () => {
    const root = project();
    try {
      const esb = esbRow([MERGED, REFRESH.run, SWC_REFRESH.run]) as unknown as SequencedRow;
      const intel = intelOf(FASTAPI, root);
      let built = 0;
      // The first round leaves the refresh out; the next build (the setter taken out for another reason) no longer has the setter.
      const out = await gateMajorSteps([esb], { run_order: [{ ...SETTER, n: 1 }, { ...REFRESH, n: 2 }] }, new Set([stepKey(SETTER)]), {
        read: (steps, order) => withIntroducedAdvisories([esb], steps, intel, Date.now() + 3_600_000, order),
        revisit: (runOrder) => reopenLeftOutRefreshes([esb], runOrder),
        rebuild: async () => (built++, { run_order: held(esb) ? [] : [{ ...REFRESH, n: 1 }].filter(() => esb.commands.some((c) => c.run === REFRESH.run)) }),
      });
      expect(built).toBeGreaterThan(1);
      expect(held(esb)).toBe(true);
      // Back where it was, on every list.
      expect(esb.commands.map((c) => c.run)).toEqual([MERGED, REFRESH.run, SWC_REFRESH.run]);
      expect((esb as unknown as ReturnType<typeof esbRow>).parentUpgrades[0].refreshCommands).toEqual([{ dir: ".", command: REFRESH.run }]);
      expect(esb.reasons.some((x) => LEFT_WORDS.test(x))).toBe(false);
      expect(esb.reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in .*so zq-vite 5\.4\.21 is NOT a clean fix/);
      expect(refreshesLeftOutOf(esb)).toBe(0);
      expect(out.run_order).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("a refresh of two packages, each left out for its own setter: when one setter leaves run_order and the other stays, the row is held again for the refresh", async () => {
    // zq-a and zq-b: each recorded "^1.0.0" installs 1.5.0, which brings in the affected zq-esb 0.21.5; each 2.0.0 is clean.
    const W: World = {
      ...FASTAPI,
      deps: { ...FASTAPI.deps, "zq-a@1.0.0": {}, "zq-a@1.5.0": { "zq-esb": "^0.21.3" }, "zq-a@2.0.0": {}, "zq-b@1.0.0": {}, "zq-b@1.5.0": { "zq-esb": "^0.21.3" }, "zq-b@2.0.0": {} },
      versions: { ...FASTAPI.versions, "zq-a": ["1.0.0", "1.5.0", "2.0.0"], "zq-b": ["1.0.0", "1.5.0", "2.0.0"] },
    };
    const lock = {
      lockfileVersion: 3,
      packages: { "": { name: "zq-root", dependencies: { "zq-a": "^1.0.0", "zq-b": "^1.0.0" } }, "node_modules/zq-a": { version: "1.0.0" }, "node_modules/zq-b": { version: "1.0.0" } },
    };
    const SET_A = step('npm install "zq-a@^2.0.0"', "zq-a", "1.0.0", "2.0.0");
    const SET_B = step('npm install "zq-b@^2.0.0"', "zq-b", "1.0.0", "2.0.0");
    const BOTH = step("npm update zq-a zq-b", "zq-esb", "0.19.8", "0.25.0");
    const root = project(lock);
    try {
      const esb = esbRow([SET_A.run, SET_B.run, BOTH.run]) as unknown as SequencedRow;
      const intel = intelOf(W, root);
      const said = () => esb.reasons.filter((x) => x.startsWith("`npm update zq-a zq-b` was read against the lockfile as it is now"));
      // The first round leaves the refresh out for both setters; the build after it keeps zq-a's setter and has lost zq-b's.
      let afterLeftOut: { commands: string[]; said: number; held: boolean } | null = null;
      const out = await gateMajorSteps([esb], { run_order: [{ ...SET_A, n: 1 }, { ...SET_B, n: 2 }, { ...BOTH, n: 3 }] }, new Set<string>(), {
        read: (steps, order) => withIntroducedAdvisories([esb], steps, intel, Date.now() + 3_600_000, order),
        revisit: (runOrder) => reopenLeftOutRefreshes([esb], runOrder),
        rebuild: async () => {
          afterLeftOut ??= { commands: esb.commands.map((c) => c.run), said: said().length, held: held(esb) };
          return { run_order: held(esb) ? [] : [{ ...SET_A, n: 1 }] };
        },
      });
      // D3 left the refresh out for both setters, one sentence per package.
      expect(afterLeftOut).toEqual({ commands: [SET_A.run, SET_B.run], said: 2, held: false });
      // zq-b's setter left run_order while zq-a's stayed: the refresh is back where it was, held, and the D3 words are gone.
      expect(esb.commands.map((c) => c.run)).toEqual([SET_A.run, SET_B.run, BOTH.run]);
      expect((esb as unknown as ReturnType<typeof esbRow>).parentUpgrades[0].levers.flatMap((l) => l.commands.map((c) => c.command))).toEqual([SET_A.run, SET_B.run, BOTH.run]);
      expect(held(esb)).toBe(true);
      expect(said()).toEqual([]);
      expect(esb.reasons.join(" | ")).toMatch(/`npm update zq-a zq-b` installs zq-a 1\.5\.0, which brings in .*zq-esb 0\.21\.5.*so zq-a 1\.5\.0 is NOT a clean fix/);
      expect(esb.reasons.join(" | ")).toMatch(/`npm update zq-a zq-b` installs zq-b 1\.5\.0, which brings in .*zq-esb 0\.21\.5.*so zq-b 1\.5\.0 is NOT a clean fix/);
      expect(refreshesLeftOutOf(esb)).toBe(0);
      expect(out.run_order).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("the setter taken out for the call's time with no time left for a build: the row is held again without a build, and leaves the count", async () => {
    const root = project();
    try {
      const esb = esbRow([MERGED, REFRESH.run]) as unknown as SequencedRow & { in_run_order?: boolean };
      const intel = intelOf(FASTAPI, root);
      await withIntroducedAdvisories([esb], [SETTER, REFRESH], intel, Date.now() + 3_600_000);
      expect(refreshesLeftOutOf(esb)).toBe(1);
      esb.in_run_order = true;
      let built = 0;
      const out = await gateMajorSteps([esb], { run_order: [{ ...SETTER, n: 1 }] }, new Set<string>(), {
        read: (steps, order) => withIntroducedAdvisories([esb], steps, intel, Date.now() + 3_600_000, order),
        revisit: (runOrder) => reopenLeftOutRefreshes([esb], runOrder),
        rebuild: async () => (built++, { run_order: [] }),
        timeLeft: () => false,
        msLeft: () => 0,
        buildMs: 10,
      });
      expect(built).toBe(0);
      expect(out.run_order).toEqual([]);
      expect(esb.commands.map((c) => c.run)).toEqual([MERGED, REFRESH.run]);
      expect(held(esb)).toBe(true);
      // Held for the refresh in its own words, besides the gate's for the setter.
      expect(esb.reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in .*so zq-vite 5\.4\.21 is NOT a clean fix/);
      expect(esb.in_run_order).toBe(false);
      expect(esb.reasons.some((x) => LEFT_WORDS.test(x))).toBe(false);
      expect(refreshesLeftOutOf(esb)).toBe(0);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("the words ask for nothing now: a harness following the plan's advice does not call again for them", async () => {
    const { planCallAdvice } = await import("../../bench/plan-exec/lib.mjs");
    const esb = await once([SETTER, REFRESH], [MERGED, REFRESH.run]);
    expect(planCallAdvice({ recommendations: [esb] })).toEqual({ again: false, wait_ms: 0, not_checked: 0, call_again: 0 });
  });
});

describe("D1: review 21's shapes, read against the lockfile as it is: the refresh is never read clean, and never offered", () => {
  // The confirmation run's world: zq-x 1.0.0 needs zq-vite's 4 line; zq-vite 4.9.9 brings in the affected zq-esb 0.21.5.
  const W: World = {
    deps: {
      "zq-vite@4.2.0": { "zq-esb": "^0.18.0" },
      "zq-vite@4.9.9": { "zq-esb": "^0.21.0" },
      "zq-vite@5.0.13": { "zq-esb": "^0.19.3" },
      "zq-vite@6.4.6": { "zq-esb": "^0.25.0" },
      "zq-esb@0.21.5": {},
      "zq-esb@0.25.12": {},
      "zq-x@0.9.0": { "zq-vite": "^4.0.0" },
      "zq-x@1.0.0": { "zq-vite": "^4.0.0" },
      "zq-x@2.0.0": { "zq-vite": "^6.0.0" },
      "zq-y@1.0.0": { "zq-x": "^1.0.0" },
    },
    versions: { "zq-vite": ["4.2.0", "4.9.9", "5.0.13", "6.4.6"], "zq-esb": ["0.18.0", "0.19.8", "0.21.5", "0.25.12"], "zq-x": ["0.9.0", "1.0.0", "2.0.0"], "zq-y": ["1.0.0"] },
    advisories: { "zq-esb": [adv("GHSA-zq67-aaaa-bbbb", "zq-esb", "0.20.0", "0.25.0")] },
  };
  const VSET = step('npm install "zq-vite@^6.4.6"', "zq-vite", "5.0.13", "6.4.6");
  const MOVE_X = step('npm install "zq-x@^2.0.0"', "zq-x", "1.0.0", "2.0.0");
  const base = { "node_modules/zq-vite": { version: "5.0.13", dependencies: { "zq-esb": "^0.19.3" } }, "node_modules/zq-esb": { version: "0.19.8" } };
  const shapes: Array<[string, Record<string, string>, string, PlanStep[]]> = [
    [
      "review 21 F1: zq-y keeps a nested zq-x 0.9.0",
      {
        "package-lock.json": JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0", "zq-y": "^1.0.0" } },
            ...base,
            "node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0 || ^5.0.0" } },
            "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^0.9.0" } },
            "node_modules/zq-y/node_modules/zq-x": { version: "0.9.0", dependencies: { "zq-vite": "^4.0.0" } },
            "node_modules/zq-y/node_modules/zq-vite": { version: "4.2.0", dependencies: { "zq-esb": "^0.18.0" } },
            "node_modules/zq-y/node_modules/zq-esb": { version: "0.18.0" },
          },
        }),
      },
      "package-lock.json",
      [VSET, MOVE_X, REFRESH],
    ],
    [
      "confirmation (a): a workspace member moves the hoisted zq-x the root also uses",
      {
        "package.json": JSON.stringify({ name: "zq-root", workspaces: ["packages/m"], devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0" } }),
        "packages/m/package.json": JSON.stringify({ name: "zq-m", version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } }),
        "package-lock.json": JSON.stringify({
          lockfileVersion: 3,
          packages: {
            "": { name: "zq-root", workspaces: ["packages/m"], devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0" } },
            "packages/m": { name: "zq-m", version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } },
            "node_modules/zq-m": { resolved: "packages/m", link: true },
            ...base,
            "node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0" } },
            "node_modules/zq-x/node_modules/zq-vite": { version: "4.2.0", dependencies: { "zq-esb": "^0.18.0" } },
            "node_modules/zq-x/node_modules/zq-esb": { version: "0.18.0" },
          },
        }),
      },
      "package-lock.json",
      [VSET, { ...MOVE_X, dir: "packages/m" }, REFRESH],
    ],
    [
      "confirmation (b): pnpm, zq-y shares the importer's zq-x 1.0.0 snapshot",
      {
        "package.json": JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0", "zq-y": "^1.0.0" } }),
        "pnpm-lock.yaml": [
          "lockfileVersion: '9.0'",
          "",
          "importers:",
          "",
          "  .:",
          "    devDependencies:",
          "      zq-vite:",
          "        specifier: ^5.0.13",
          "        version: 5.0.13",
          "      zq-x:",
          "        specifier: ^1.0.0",
          "        version: 1.0.0",
          "      zq-y:",
          "        specifier: ^1.0.0",
          "        version: 1.0.0",
          "",
          "packages:",
          "",
          ...["zq-vite@5.0.13", "zq-vite@4.2.0", "zq-esb@0.19.8", "zq-esb@0.18.0", "zq-x@1.0.0", "zq-y@1.0.0"].flatMap((k) => [`  ${k}:`, "    resolution: {integrity: sha512-zq}", ""]),
          "snapshots:",
          "",
          "  zq-vite@5.0.13:",
          "    dependencies:",
          "      zq-esb: 0.19.8",
          "",
          "  zq-vite@4.2.0:",
          "    dependencies:",
          "      zq-esb: 0.18.0",
          "",
          "  zq-x@1.0.0:",
          "    dependencies:",
          "      zq-vite: 4.2.0",
          "",
          "  zq-y@1.0.0:",
          "    dependencies:",
          "      zq-x: 1.0.0",
          "",
          "  zq-esb@0.19.8: {}",
          "",
          "  zq-esb@0.18.0: {}",
          "",
        ].join("\n"),
      },
      "pnpm-lock.yaml",
      [step('pnpm up "zq-vite@^6.4.6"', "zq-vite", "5.0.13", "6.4.6"), step('pnpm up "zq-x@^2.0.0"', "zq-x", "1.0.0", "2.0.0"), step("pnpm update -r zq-vite --depth Infinity --no-save", "zq-esb", "0.19.8", "0.25.0")],
    ],
  ];
  for (const [name, files, lockfile, order] of shapes)
    it(`${name}: read against the lockfile, the refresh brings in zq-esb 0.21.5; held where it is its row's only command, left out (D3) beside its clean setter`, async () => {
      // Before (1a1761d, P6's ordered read): read clean and offered (review 21's confirmation run: clean true, held false).
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p7d-"));
      try {
        for (const [f, text] of Object.entries(files)) {
          fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
          fs.writeFileSync(path.join(root, f), text);
        }
        const intel = { getFixPathSources: () => sourcesOf(W) as never, lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, lockfile) : null), getProjectRoot: () => root };
        const refresh = order[order.length - 1];
        // D1: the refresh is its row's only command: read against the lockfile, it is held.
        const alone = esbRow([refresh.run]);
        const out = await withIntroducedAdvisories([alone], order, intel, Date.now() + 3_600_000);
        expect(out.readClean.has(stepKey(refresh))).toBe(false);
        expect(held(alone)).toBe(true);
        expect(alone.reasons.join(" | ")).toMatch(/zq-vite 4\.9\.9.*zq-esb 0\.21\.5/);
        // D3: beside its clean setter, the refresh leaves the row (not counted), and is still not read clean.
        const beside = esbRow([order[0].run, refresh.run]);
        const again = await withIntroducedAdvisories([beside], order, intel, Date.now() + 3_600_000);
        expect(again.readClean.has(stepKey(refresh))).toBe(false);
        expect(beside.commands.map((c) => c.run)).toEqual([order[0].run]);
        expect(refreshesLeftOutOf(beside)).toBe(1);
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    });
});

describe("review 21's generator and oracle under D1 and D3: no refresh read clean that its oracle finds dirty", () => {
  // The oracle (review 21's): each installed copy keeps its own requirement unless it is the copy an earlier step sets.
  // zq-y's nested zq-x 0.9.0 keeps "^4.0.0", which installs zq-vite 4.9.9 and the affected zq-esb 0.21.5: dirty when
  // nested, in any order; flat, every copy's requirement installs a clean release: clean.
  const W: World = {
    deps: {
      "zq-vite@4.2.0": { "zq-esb": "^0.18.0" },
      "zq-vite@4.9.9": { "zq-esb": "^0.21.0" },
      "zq-vite@5.0.13": { "zq-esb": "^0.19.3" },
      "zq-vite@6.4.6": { "zq-esb": "^0.25.0" },
      "zq-esb@0.21.5": {},
      "zq-esb@0.25.12": {},
      "zq-x@0.9.0": { "zq-vite": "^4.0.0" },
      "zq-x@1.0.0": { "zq-vite": "^4.0.0 || ^5.0.0" },
      "zq-x@2.0.0": { "zq-vite": "^6.0.0" },
      "zq-y@1.0.0": { "zq-x": "^0.9.0" },
    },
    versions: { "zq-vite": ["4.2.0", "4.9.9", "5.0.13", "6.4.6"], "zq-esb": ["0.18.0", "0.19.8", "0.21.5", "0.25.12"], "zq-x": ["0.9.0", "1.0.0", "2.0.0"], "zq-y": ["1.0.0"] },
    advisories: { "zq-esb": [adv("GHSA-zq67-aaaa-bbbb", "zq-esb", "0.20.0", "0.25.0")] },
  };
  const DECL = { "zq-vite": "^5.0.13", "zq-x": "^1.0.0", "zq-y": "^1.0.0" };
  const base = {
    "": { name: "zq-root", devDependencies: DECL },
    "node_modules/zq-vite": { version: "5.0.13", dependencies: { "zq-esb": "^0.19.3" } },
    "node_modules/zq-esb": { version: "0.19.8" },
    "node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0 || ^5.0.0" } },
  };
  const NESTED = {
    ...base,
    "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^0.9.0" } },
    "node_modules/zq-y/node_modules/zq-x": { version: "0.9.0", dependencies: { "zq-vite": "^4.0.0" } },
    "node_modules/zq-y/node_modules/zq-vite": { version: "4.2.0", dependencies: { "zq-esb": "^0.18.0" } },
    "node_modules/zq-y/node_modules/zq-esb": { version: "0.18.0" },
  };
  const FLAT = { ...base, "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } } };
  const VSET = step('npm install "zq-vite@^6.4.6"', "zq-vite", "5.0.13", "6.4.6");
  const EXACT = step("npm install zq-vite@6.4.6 --save-exact", "zq-vite", "5.0.13", "6.4.6");
  const MOVE_X = step('npm install "zq-x@^2.0.0"', "zq-x", "1.0.0", "2.0.0");
  const MOVE_X_EXACT = step("npm install zq-x@2.0.0 --save-exact", "zq-x", "1.0.0", "2.0.0");
  const OTHER = step("npm update zq-y", "zq-y", "1.0.0", "1.0.0");

  /**
   * `n` random orders from `seed0` (review 21's LCG and shuffle): the four counts, and what D3 did. World "review21" is the
   * review's; world "fastapi" is fastapi-frontend's shape, where the oracle is dirty only when the refresh runs before its
   * setter (the root's copy keeps "^5.0.13", which installs zq-vite 5.4.21); after it, the setter's copy is the one moved.
   */
  async function orders(seed0: number, n: number, world: "review21" | "fastapi" = "review21") {
    let seed = seed0;
    const rnd = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
    const mk = (packages: object) => {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p7r-"));
      fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: DECL }));
      fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
      return root;
    };
    const roots = { nested: mk(NESTED), flat: mk(FLAT), fastapi: project() };
    const t = { seed: seed0, orders: 0, cleanButOracleDirty: 0, heldButOracleClean: 0, cleanAndOracleClean: 0, heldAndOracleDirty: 0, leftOutByD3: 0, leftOutWithSetterReadCleanBefore: 0, overHeldWithoutD3: 0 };
    try {
      for (let i = 0; i < n && world === "fastapi"; i++) {
        const setter = rnd() < 0.5 ? SETTER : step("npm install zq-vite@6.4.6 --save-exact", "zq-vite", "5.0.13", "6.4.6");
        const pool: PlanStep[] = [setter, REFRESH, ...(rnd() < 0.5 ? [SWC_REFRESH] : []), ...(rnd() < 0.3 ? [step('npm install "zq-other@^2.0.0"', "zq-other", "1.0.0", "2.0.0")] : [])];
        for (let k = pool.length - 1; k > 0; k--) {
          const j = Math.floor(rnd() * (k + 1));
          [pool[k], pool[j]] = [pool[j], pool[k]];
        }
        const dirty = pool.indexOf(REFRESH) < pool.indexOf(setter);
        const esb = esbRow([setter.run, REFRESH.run]);
        const out = await withIntroducedAdvisories([esb], pool, intelOf(FASTAPI, roots.fastapi), Date.now() + 3_600_000);
        const clean = out.readClean.has(stepKey(REFRESH));
        t.orders++;
        if (clean && dirty) t.cleanButOracleDirty++;
        else if (!clean && !dirty) t.heldButOracleClean++;
        else if (clean) t.cleanAndOracleClean++;
        else t.heldAndOracleDirty++;
        if (refreshesLeftOutOf(esb) > 0) {
          t.leftOutByD3++;
          if (out.readClean.has(stepKey(setter)) && pool.indexOf(setter) < pool.indexOf(REFRESH) && esb.commands.some((c) => c.run === setter.run)) t.leftOutWithSetterReadCleanBefore++;
        }
        if (!clean && !dirty && refreshesLeftOutOf(esb) === 0) t.overHeldWithoutD3++;
      }
      for (let i = 0; i < n && world === "review21"; i++) {
        const nested = rnd() < 0.5;
        const setter = rnd() < 0.5 ? VSET : EXACT;
        const moveX = rnd() < 0.5 ? MOVE_X : MOVE_X_EXACT;
        const pool: PlanStep[] = [setter, REFRESH, ...(rnd() < 0.7 ? [moveX] : []), ...(rnd() < 0.3 ? [OTHER] : [])];
        for (let k = pool.length - 1; k > 0; k--) {
          const j = Math.floor(rnd() * (k + 1));
          [pool[k], pool[j]] = [pool[j], pool[k]];
        }
        const root = nested ? roots.nested : roots.flat;
        const esb = esbRow([setter.run, REFRESH.run]);
        const rows = [esb, { package: "zq-x", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: moveX.run }] }];
        const out = await withIntroducedAdvisories(rows, pool, intelOf(W, root), Date.now() + 3_600_000);
        const clean = out.readClean.has(stepKey(REFRESH));
        t.orders++;
        if (clean && nested) t.cleanButOracleDirty++;
        else if (!clean && !nested) t.heldButOracleClean++;
        else if (clean) t.cleanAndOracleClean++;
        else t.heldAndOracleDirty++;
        if (refreshesLeftOutOf(esb) > 0) {
          t.leftOutByD3++;
          if (out.readClean.has(stepKey(setter)) && pool.indexOf(setter) < pool.indexOf(REFRESH) && esb.commands.some((c) => c.run === setter.run)) t.leftOutWithSetterReadCleanBefore++;
        }
      }
    } finally {
      fs.rmSync(roots.nested, { recursive: true, force: true });
      fs.rmSync(roots.flat, { recursive: true, force: true });
      fs.rmSync(roots.fastapi, { recursive: true, force: true });
    }
    return { world, ...t };
  }

  it("review 21's seed and two fresh ones (PLAN_P7_ORDERS orders each, 150 by default): clean-but-dirty 0; each refresh D3 leaves out keeps its setter, read clean and before it", async () => {
    const n = Number(process.env.PLAN_P7_ORDERS ?? 150);
    const results = [await orders(0x5eed21, n), await orders(0x0c0ffee, n), await orders(0x1a1761d, n), await orders(0x5eed21, n, "fastapi"), await orders(0x0c0ffee, n, "fastapi")];
    if (process.env.PLAN_P7_OUT) fs.writeFileSync(process.env.PLAN_P7_OUT, JSON.stringify(results, null, 1));
    for (const t of results) {
      expect({ seed: t.seed, cleanButOracleDirty: t.cleanButOracleDirty }).toEqual({ seed: t.seed, cleanButOracleDirty: 0 });
      expect(t.leftOutWithSetterReadCleanBefore).toBe(t.leftOutByD3);
      expect(t.leftOutByD3).toBeGreaterThan(0);
      // An over-hold (the oracle clean, the refresh not read clean) is one D3 leaves out, keeping its setter: never a whole row held.
      expect(t.overHeldWithoutD3).toBe(0);
    }
  });
});

describe("R21M19: the fix-path stages keep 1.5 s of the call for the plan's tail (on an injected clock)", () => {
  const prior = process.env.FOURDA_CALL_BUDGET_MS;
  afterEach(() => {
    vi.useRealTimers();
    if (prior === undefined) delete process.env.FOURDA_CALL_BUDGET_MS;
    else process.env.FOURDA_CALL_BUDGET_MS = prior;
  });
  it("with 1.4 s left a stage starts no new work; with 2 s left it has 0.5 s", async () => {
    // Before (P4, 500 ms kept): with 1.4 s left a stage had 0.9 s, and formik's and uptime-kuma's calls ran past 20 s.
    vi.useFakeTimers({ toFake: ["Date"] });
    process.env.FOURDA_CALL_BUDGET_MS = "20000";
    const now = Date.now();
    expect(await runWithCallBudget(now - 18_600, async () => tailBudget(5_000))).toBe(0);
    expect(await runWithCallBudget(now - 18_000, async () => tailBudget(5_000))).toBe(500);
    expect(await runWithCallBudget(now - 10_000, async () => tailBudget(5_000))).toBe(5_000);
  });
});
