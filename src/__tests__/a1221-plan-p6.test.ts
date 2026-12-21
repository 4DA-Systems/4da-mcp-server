// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P6 (2026-12-21): review 21's two findings in P5's ordered refresh read, turned round. Made-up
 * `zq` names only, stubbed lookups, no network, no clock.
 *
 * Before the fix (b9536ac):
 * - F1 (the unsafe side): a parent an earlier step sets was taken as moved for EVERY copy of its name. The step moves the
 *   project's own copy only; zq-y's nested zq-x 0.9.0 keeps its zq-vite within "^4.0.0", which `npm update zq-vite` moves
 *   to 4.9.9 (a nested copy within its own range: 7.0.0 to 7.8.6 under "^7.0.0", npm 10.9.2). Its "^4.0.0" was replaced by
 *   zq-x 2.0.0's "^6.0.0", deduped, never read: the refresh read clean. Review 21's property: 166 of 1,500 orders.
 * - F2: the final check's last branch removed steps with no row left to hold and returned at once: a refresh read in order
 *   with a step just removed stayed in run_order under a key no longer in readClean.
 * - R21M19: PLAN_TAIL_RESERVE_MS back to 500 was alive under every test.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryAffects, advisoryRanges, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { readKeyOf, stepKey, withIntroducedAdvisories } from "../tools/upgrade-plan-introduced.js";
import { gateMajorSteps } from "../tools/upgrade-plan-major-gate.js";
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
  latest?: Record<string, string>;
}
function sourcesOf(w: World, asked: string[] = []) {
  return {
    releaseDependencies: async (n: string, v: string) => (asked.push(`deps:${n}@${v}`), w.deps[`${n}@${v}`] ?? null),
    releaseFacts: async (_e: string, n: string) => {
      const versions = w.versions[n];
      const latest = w.latest?.[n] ?? [...(versions ?? [])].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop() ?? null;
      return versions ? ({ versions, latest, lineNotices: {} } as never) : null;
    },
    packageAdvisories: async (_e: string, n: string) => w.advisories[n] ?? [],
    versionExists: async () => true,
    peerRanges: async (n: string, v: string) => ({ peers: w.peers?.[`${n}@${v}`] ?? {}, optional: [] }),
  };
}
const isHeld = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));

/**
 * The world: zq-vite 4.9.9 (the highest of the 4 line) brings in zq-esb 0.21.5, which GHSA-zq67 affects; the 5 and 6 lines
 * are clean. zq-x 2.0.0 (where the plan moves the project's own zq-x) requires zq-vite "^6.0.0"; the zq-x 0.9.0 that zq-y keeps
 * requires zq-vite "^4.0.0".
 */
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
  versions: {
    "zq-vite": ["4.2.0", "4.9.9", "5.0.13", "6.4.6"],
    "zq-esb": ["0.18.0", "0.19.8", "0.21.5", "0.25.12"],
    "zq-x": ["0.9.0", "1.0.0", "2.0.0"],
    "zq-y": ["1.0.0"],
  },
  advisories: { "zq-esb": [adv("GHSA-zq67-aaaa-bbbb", "zq-esb", "0.20.0", "0.25.0")] },
};

/** The project: its own zq-vite 5.0.13 and zq-x 1.0.0; zq-y 1.0.0 keeps its own zq-x 0.9.0, which keeps its own zq-vite 4.2.0. */
const LOCK = {
  lockfileVersion: 3,
  packages: {
    "": { name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0", "zq-y": "^1.0.0" } },
    "node_modules/zq-vite": { version: "5.0.13", dependencies: { "zq-esb": "^0.19.3" } },
    "node_modules/zq-esb": { version: "0.19.8" },
    "node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0 || ^5.0.0" } },
    "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^0.9.0" } },
    "node_modules/zq-y/node_modules/zq-x": { version: "0.9.0", dependencies: { "zq-vite": "^4.0.0" } },
    "node_modules/zq-y/node_modules/zq-vite": { version: "4.2.0", dependencies: { "zq-esb": "^0.18.0" } },
    "node_modules/zq-y/node_modules/zq-esb": { version: "0.18.0" },
  },
};

const SETTER = { dir: ".", run: 'npm install "zq-vite@^6.4.6"', crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
const MOVE_X = { dir: ".", run: 'npm install "zq-x@^2.0.0"', crosses_major: [{ package: "zq-x", from: "1.0.0", to: "2.0.0" }] };
const REFRESH = { dir: ".", run: "npm update zq-vite", crosses_major: [{ package: "zq-esb", from: "0.19.8", to: "0.25.0" }] };

function project(lock: object = LOCK) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r21-"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-x": "^1.0.0", "zq-y": "^1.0.0" } }));
  fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify(lock));
  return root;
}
const intelOf = (root: string, lockfile = "package-lock.json") => ({
  getFixPathSources: () => sourcesOf(W) as never,
  lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, lockfile) : null),
  getProjectRoot: () => root,
});
const rowsFor = (refresh: string) => [
  { package: "zq-esb", ecosystem: "npm", currentVersion: "0.19.8", reasons: [] as string[], commands: [{ dir: ".", run: SETTER.run }, { dir: ".", run: refresh }] },
  { package: "zq-x", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: MOVE_X.run }] },
];

describe("F1: a parent an earlier step sets is moved only for the copy that step's directory declares", () => {
  it("control: without the step that moves zq-x, the nested zq-x 0.9.0's \"^4.0.0\" is read on its own and the refresh is held (zq-vite 4.9.9 brings in zq-esb 0.21.5)", async () => {
    const root = project();
    try {
      const rows = rowsFor(REFRESH.run);
      const out = await withIntroducedAdvisories(rows, [SETTER, REFRESH], intelOf(root), Date.now() + 3_600_000);
      expect(out.readClean.has(stepKey(SETTER))).toBe(true);
      expect(isHeld(rows[0])).toBe(true);
      expect(rows[0].reasons.join(" | ")).toMatch(/zq-vite 4\.9\.9.*zq-esb 0\.21\.5/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  for (const [name, order] of [
    ["the parent moved after the setter", [SETTER, MOVE_X, REFRESH]],
    ["the parent moved before the setter", [MOVE_X, SETTER, REFRESH]],
  ] as const)
    it(`${name}: the project's zq-x is moved, zq-y's nested zq-x 0.9.0 is not; its "^4.0.0" is read and holds the refresh`, async () => {
      // Before the fix (b9536ac): read clean; the nested copy's range was replaced by zq-x 2.0.0's "^6.0.0".
      const root = project();
      try {
        const rows = rowsFor(REFRESH.run);
        const out = await withIntroducedAdvisories(rows, [...order], intelOf(root), Date.now() + 3_600_000);
        const key = readKeyOf(REFRESH, [...order], () => path.join(root, "package-lock.json"));
        expect({ clean: out.readClean.has(key), held: isHeld(rows[0]) }).toEqual({ clean: false, held: true });
        expect(rows[0].reasons.join(" | ")).toMatch(/if it installs zq-vite 4\.9\.9, that brings in .*zq-esb 0\.21\.5|installs zq-vite 4\.9\.9, which brings in .*zq-esb 0\.21\.5/);
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    });

  it("without the nested copy the moved project copy's new requirement is deduped and the refresh is clean (the fastapi-frontend shape stays)", async () => {
    const { "node_modules/zq-y/node_modules/zq-x": _nx, "node_modules/zq-y/node_modules/zq-vite": _nv, "node_modules/zq-y/node_modules/zq-esb": _ne, ...flat } = LOCK.packages;
    void [_nx, _nv, _ne];
    const root = project({ ...LOCK, packages: { ...flat, "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } } } });
    try {
      const rows = rowsFor(REFRESH.run);
      const order = [SETTER, MOVE_X, REFRESH];
      const out = await withIntroducedAdvisories(rows, order, intelOf(root), Date.now() + 3_600_000);
      expect(out.readClean.has(readKeyOf(REFRESH, order, () => path.join(root, "package-lock.json")))).toBe(true);
      expect(isHeld(rows[0])).toBe(false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("the safe side: where the moved copy cannot be told (the directory declares none; two copies of that version are parents), every copy keeps its own range", async () => {
    // The project does not declare zq-x (its zq-x 1.0.0, the only copy, is there for zq-y); the step that sets zq-x adds a declaration.
    const { "node_modules/zq-y/node_modules/zq-x": _nx, "node_modules/zq-y/node_modules/zq-vite": _nv, "node_modules/zq-y/node_modules/zq-esb": _ne, ...flat } = LOCK.packages;
    void [_nx, _nv, _ne];
    const undeclared = { ...LOCK, packages: { ...flat, "": { name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-y": "^1.0.0" } }, "node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0" } }, "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } } } };
    // Two copies of zq-x 1.0.0 are parents of zq-vite: the root's and one nested under zq-y.
    const twice = { ...LOCK, packages: { ...LOCK.packages, "node_modules/zq-y/node_modules/zq-x": { version: "1.0.0", dependencies: { "zq-vite": "^4.0.0" } } } };
    for (const [name, lock] of [["undeclared", undeclared], ["twice", twice]] as const) {
      const root = project(lock);
      try {
        const rows = rowsFor(REFRESH.run);
        await withIntroducedAdvisories(rows, [SETTER, MOVE_X, REFRESH], intelOf(root), Date.now() + 3_600_000);
        expect(isHeld(rows[0]), name).toBe(true);
        expect(rows[0].reasons.join(" | "), name).toMatch(/zq-vite 4\.9\.9.*zq-esb 0\.21\.5/);
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    }
  });
});

describe("F2: the final check's last branch leaves no step it has not judged under its key", () => {
  it("a step that moves a parent leaves run_order with no row to hold: the refresh read with it is looked at again in what is left", async () => {
    // Before the fix (b9536ac): the refresh stayed in run_order under a key naming the removed step, not in readClean.
    const root = project();
    try {
      const esb = rowsFor(REFRESH.run)[0];
      // MOVE_X has no row (rowsOfStep finds none), and its read is dirty: zq-x 2.0.0 brings in an affected release.
      const W2 = { ...W, deps: { ...W.deps, "zq-x@2.0.0": { "zq-vite": "^6.0.0", "zq-esb": "^0.21.0" } } };
      const { "node_modules/zq-y/node_modules/zq-x": _nx, "node_modules/zq-y/node_modules/zq-vite": _nv, "node_modules/zq-y/node_modules/zq-esb": _ne, ...flat } = LOCK.packages;
      void [_nx, _nv, _ne];
      fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ ...LOCK, packages: { ...flat, "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } } } }));
      const intel = { ...intelOf(root), getFixPathSources: () => sourcesOf(W2) as never };
      const lockfileOf = () => path.join(root, "package-lock.json");
      const seq = { run_order: [{ ...SETTER, n: 1 }, { ...MOVE_X, n: 2 }, { ...REFRESH, n: 3 }] };
      const readClean = new Set<string>();
      const out = await gateMajorSteps([esb], seq, readClean, {
        read: (steps, order) => withIntroducedAdvisories([esb], steps, intel, Date.now() + 3_600_000, order),
        keyOf: (s, ro) => readKeyOf(s, ro, lockfileOf),
        rebuild: async () => seq,
      });
      const unreadInFinal = out.run_order.filter((s) => s.crosses_major && !readClean.has(readKeyOf(s, out.run_order, lockfileOf))).map((s) => s.run);
      expect(unreadInFinal).toEqual([]);
      expect(out.run_order.map((s) => s.run)).not.toContain(MOVE_X.run);
      // Read again without zq-x's move: zq-x 1.0.0's "^4.0.0 || ^5.0.0" keeps a copy of the 5 line, which is clean: the refresh stays.
      expect(out.run_order.map((s) => s.run)).toEqual([SETTER.run, REFRESH.run]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

/**
 * The independent oracle for the property, from the generated world: the releases `npm update zq-vite` can bring in that
 * are not already judged through its setter. Run after the setter, the project's copy is the setter's (judged there); each
 * other installed copy of a parent keeps its own requirement unless THAT copy is the one an earlier step sets (the project's
 * zq-x, set by the zq-x step: then its requirement is zq-x 2.0.0's); npm keeps no copy for a requirement every release of
 * the setter's spec meets. Run before it (or with no setter), every recorded range is read.
 */
function oracleDirty(order: Array<{ run: string }>, nested: boolean, setterSpec: string): boolean {
  const at = (run: string) => order.findIndex((s) => s.run === run);
  const refreshAt = at(REFRESH.run);
  const setterAt = order.findIndex((s) => s.run.includes("zq-vite@"));
  const xAt = order.findIndex((s) => s.run.includes("zq-x@"));
  // `latest` (the highest here) when admitted, and the highest admitted: what a range of zq-vite can install.
  const cands = (range: string) => {
    const vs = W.versions["zq-vite"].filter((v) => npmRangeAdmits(range, v) === true).sort((a, b) => compareVersions(b, a, "npm"));
    return vs.length > 0 ? [vs[0]] : [];
  };
  // A zq-vite release is dirty when the zq-esb it requires is not one the lockfile holds and an advisory affects the release picked.
  const heldEsb = nested ? ["0.19.8", "0.18.0"] : ["0.19.8"];
  const dirtyRelease = (v: string) => {
    const esb = W.deps[`zq-vite@${v}`]?.["zq-esb"];
    if (heldEsb.some((h) => npmRangeAdmits(esb, h) === true)) return false;
    const pick = W.versions["zq-esb"].filter((x) => npmRangeAdmits(esb, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
    return W.advisories["zq-esb"].some((a) => advisoryAffects(a, pick, "npm"));
  };
  const xMovedBefore = xAt >= 0 && xAt < refreshAt;
  const parentRanges = [xMovedBefore ? (W.deps["zq-x@2.0.0"]["zq-vite"]) : (W.deps["zq-x@1.0.0"]["zq-vite"]), ...(nested ? [W.deps["zq-x@0.9.0"]["zq-vite"]] : [])];
  if (setterAt >= 0 && setterAt < refreshAt) {
    const own = cands(setterSpec);
    const apart = parentRanges.filter((r) => !own.every((c) => npmRangeAdmits(r, c) === true));
    return apart.some((r) => cands(r).some(dirtyRelease));
  }
  return ["^5.0.13", ...parentRanges].some((r) => cands(r).some(dirtyRelease));
}

describe("the property: review 21's generator, 1,500 random orders of a setter, a parent's move and a refresh, with and without a nested copy of the parent", () => {
  it("a refresh is read clean only when the oracle finds it clean, and held only when it does not (no over-hold)", async () => {
    let seed = 0x5eed21;
    const rnd = () => ((seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff);
    const EXACT = { dir: ".", run: "npm install zq-vite@6.4.6 --save-exact", crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
    const MOVE_X_EXACT = { dir: ".", run: "npm install zq-x@2.0.0 --save-exact", crosses_major: [{ package: "zq-x", from: "1.0.0", to: "2.0.0" }] };
    const OTHER = { dir: ".", run: "npm update zq-y", crosses_major: [{ package: "zq-y", from: "1.0.0", to: "1.0.0" }] };
    const { "node_modules/zq-y/node_modules/zq-x": _nx, "node_modules/zq-y/node_modules/zq-vite": _nv, "node_modules/zq-y/node_modules/zq-esb": _ne, ...flat } = LOCK.packages;
    void [_nx, _nv, _ne];
    const roots = { nested: project(LOCK), flat: project({ ...LOCK, packages: { ...flat, "node_modules/zq-y": { version: "1.0.0", dependencies: { "zq-x": "^1.0.0" } } } }) };
    const tally = { plans: 0, refreshReadInOrder: 0, parentMovedBefore: 0, cleanAndOracleDirty: 0, heldAndOracleClean: 0, cleanAndOracleClean: 0, heldAndOracleDirty: 0, examples: [] as string[] };
    try {
      for (let i = 0; i < 1500; i++) {
        const nested = rnd() < 0.5;
        const setter = rnd() < 0.5 ? SETTER : EXACT;
        const moveX = rnd() < 0.5 ? MOVE_X : MOVE_X_EXACT;
        const pool = [setter, REFRESH, ...(rnd() < 0.7 ? [moveX] : []), ...(rnd() < 0.3 ? [OTHER] : [])];
        for (let k = pool.length - 1; k > 0; k--) {
          const j = Math.floor(rnd() * (k + 1));
          [pool[k], pool[j]] = [pool[j], pool[k]];
        }
        const root = nested ? roots.nested : roots.flat;
        const rows = rowsFor(REFRESH.run);
        rows[0].commands = [{ dir: ".", run: setter.run }, { dir: ".", run: REFRESH.run }];
        rows[1].commands = [{ dir: ".", run: moveX.run }];
        const out = await withIntroducedAdvisories(rows, pool, intelOf(root), Date.now() + 3_600_000);
        const key = readKeyOf(REFRESH, pool, () => path.join(root, "package-lock.json"));
        const clean = out.readClean.has(key);
        const dirty = oracleDirty(pool, nested, setter === SETTER ? "^6.4.6" : "6.4.6");
        tally.plans++;
        if (key !== stepKey(REFRESH)) tally.refreshReadInOrder++;
        if (pool.indexOf(moveX) >= 0 && pool.indexOf(moveX) < pool.indexOf(REFRESH)) tally.parentMovedBefore++;
        if (clean && dirty) {
          tally.cleanAndOracleDirty++;
          if (tally.examples.length < 3) tally.examples.push(`${nested ? "nested" : "flat"}: ${pool.map((s) => s.run).join(" ; ")}`);
        } else if (!clean && !dirty) {
          tally.heldAndOracleClean++;
          if (tally.examples.length < 3) tally.examples.push(`over-hold ${nested ? "nested" : "flat"}: ${pool.map((s) => s.run).join(" ; ")} ${JSON.stringify(rows[0].reasons)}`);
        } else if (clean) tally.cleanAndOracleClean++;
        else tally.heldAndOracleDirty++;
      }
    } finally {
      fs.rmSync(roots.nested, { recursive: true, force: true });
      fs.rmSync(roots.flat, { recursive: true, force: true });
    }
    if (process.env.PLAN_P6_OUT) fs.writeFileSync(process.env.PLAN_P6_OUT, JSON.stringify(tally, null, 1));
    expect(tally.examples, tally.examples.join("\n")).toEqual([]);
    expect({ cleanAndOracleDirty: tally.cleanAndOracleDirty, heldAndOracleClean: tally.heldAndOracleClean }).toEqual({ cleanAndOracleDirty: 0, heldAndOracleClean: 0 });
    expect(tally.refreshReadInOrder).toBeGreaterThan(500);
    expect(tally.parentMovedBefore).toBeGreaterThan(300);
    expect(tally.cleanAndOracleClean).toBeGreaterThan(300);
    expect(tally.heldAndOracleDirty).toBeGreaterThan(300);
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
