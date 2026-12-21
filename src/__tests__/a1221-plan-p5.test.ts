// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P5 (2026-12-21): a refresh of a package that run_order runs after a step that sets it is read
 * as the order leaves the lockfile. Made-up `zq` names only, stubbed lookups, no network, no clock.
 *
 * Before the fix (0f4a621): fastapi-frontend 0.7.1's `npm update vite`, which run_order runs after
 * `npm install "@vitejs/plugin-react-swc@^3.7.2" "vite@^6.4.6"`, was read against package.json's "^5.0.13": "installs
 * vite 5.4.21, which brings in ... esbuild 0.21.5", an install that does not happen in that order. The esbuild row was
 * held, and the clean major step and both refreshes left run_order with it: 34 advisories left where 6.7.2 leaves 12.
 */

import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { readKeyOf, settersBefore, stepKey, withIntroducedAdvisories } from "../tools/upgrade-plan-introduced.js";
import { checkMajorSteps, gateMajorSteps } from "../tools/upgrade-plan-major-gate.js";
import { buildRunOrder, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import type { OsvVulnerability } from "../live/types.js";

const adv = (id: string, name: string, introduced: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;

interface World {
  deps: Record<string, Record<string, string>>;
  peers?: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
  latest?: Record<string, string>;
  deprecated?: Record<string, string[]>;
}
function sourcesOf(w: World, asked: string[] = []) {
  return {
    releaseDependencies: async (n: string, v: string) => (asked.push(`deps:${n}@${v}`), w.deps[`${n}@${v}`] ?? null),
    releaseFacts: async (_e: string, n: string) => {
      const versions = w.versions[n];
      const latest = w.latest?.[n] ?? [...(versions ?? [])].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop() ?? null;
      return versions ? ({ versions, latest, lineNotices: Object.fromEntries((w.deprecated?.[n] ?? []).map((v) => [v, "deprecated"])) } as never) : null;
    },
    packageAdvisories: async (_e: string, n: string) => w.advisories[n] ?? [],
    versionExists: async () => true,
    peerRanges: async (n: string, v: string) => ({ peers: w.peers?.[`${n}@${v}`] ?? {}, optional: [] }),
  };
}
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held });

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
  },
  peers: { "zq-swc@3.5.0": { "zq-vite": "^4 || ^5" }, "zq-swc@3.7.2": { "zq-vite": "^4 || ^5 || ^6" } },
  versions: { "zq-vite": ["5.0.13", "5.4.21", "6.4.6"], "zq-esb": ["0.19.8", "0.21.5", "0.25.12"], "zq-swc": ["3.5.0", "3.7.2"] },
  advisories: { "zq-esb": [adv("GHSA-zq67-aaaa-bbbb", "zq-esb", "0", "0.25.0")] },
};
const MERGED = 'npm install "zq-swc@^3.7.2" "zq-vite@^6.4.6"';
type Entry = { version: string; dependencies?: Record<string, string>; peerDependencies?: Record<string, string>; devDependencies?: Record<string, string>; inBundle?: boolean };

function project(packages: Record<string, Entry>) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p5-"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-swc": "^3.5.0" } }));
  fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": { name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-swc": "^3.5.0" } }, ...packages } }));
  return root;
}
const FASTAPI_LOCK: Record<string, Entry> = {
  "node_modules/zq-vite": { version: "5.0.13", dependencies: { "zq-esb": "^0.19.3" } },
  "node_modules/zq-swc": { version: "3.5.0", peerDependencies: { "zq-vite": "^4 || ^5" } },
  "node_modules/zq-esb": { version: "0.19.8" },
};
const intelOf = (W: World, root: string, lockfile = "package-lock.json", asked: string[] = []) => ({
  getFixPathSources: () => sourcesOf(W, asked) as never,
  lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, lockfile) : null),
  getProjectRoot: () => root,
});
/** The rows of fastapi-frontend's plan: vite's own move (merged with its peer's), and esbuild's, whose commands are that step and the two refreshes. */
function fastapiRows(): SequencedRow[] {
  const vite = { package: "zq-vite", ecosystem: "npm", currentVersion: "5.0.13", targetVersion: "6.4.6", action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run: MERGED }], upgradeCommands: [{ dir: ".", command: MERGED }] } as unknown as SequencedRow;
  const esb = {
    package: "zq-esb",
    ecosystem: "npm",
    currentVersion: "0.19.8",
    targetVersion: "0.25.0",
    action: "upgrade_parent",
    reasons: [],
    commands: [
      { dir: ".", run: MERGED },
      { dir: ".", run: "npm update zq-swc" },
      { dir: ".", run: "npm update zq-vite" },
    ],
  } as unknown as SequencedRow;
  return [vite, esb];
}
async function oneCall(rows: SequencedRow[], W: World, root: string, lockfile = "package-lock.json") {
  const intel = intelOf(W, root, lockfile);
  const lockfileOf = (dir: string) => (path.resolve(root, dir) === path.resolve(root) ? path.join(root, lockfile) : null);
  return checkMajorSteps(rows, sequence(rows), {
    read: (steps, order) => withIntroducedAdvisories(rows, steps, intel, Date.now() + 3_600_000, order),
    keyOf: (s, runOrder) => readKeyOf(s, runOrder, lockfileOf),
    rebuild: async () => sequence(rows),
  });
}

describe("P5: a refresh after a step that sets the same package, in the same lockfile, is read as the order leaves it", () => {
  it("fastapi-frontend's shape: `npm update zq-vite` after the step that sets zq-vite (and its peer's parent zq-swc) is clean; the esbuild row is not held; all three steps stay", async () => {
    // Before the fix (0f4a621): "`npm update zq-vite` installs zq-vite 5.4.21, which brings in ... zq-esb 0.21.5": the esbuild row held, run_order empty.
    const root = project(FASTAPI_LOCK);
    try {
      const rows = fastapiRows();
      const out = await oneCall(rows, FASTAPI, root);
      expect(out.sequence.run_order.map((s) => s.run)).toEqual([MERGED, "npm update zq-swc", "npm update zq-vite"]);
      expect(rows.map(held)).toEqual([false, false]);
      expect(rows[1].reasons).toEqual([]);
      // The refresh is read clean keyed with the steps before it.
      const refresh = out.sequence.run_order.find((s) => s.run === "npm update zq-vite")!;
      const key = readKeyOf(refresh, out.sequence.run_order, () => path.join(root, "package-lock.json"));
      expect(key).not.toBe(stepKey(refresh));
      expect(out.readClean.has(key)).toBe(true);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("another parent still requires the old line: its copy's range is read on its own, and the affected release it brings in holds the row, truly", async () => {
    const root = project({ ...FASTAPI_LOCK, "node_modules/zq-old": { version: "1.0.0", dependencies: { "zq-vite": "^5.0.0" } } });
    try {
      const rows = fastapiRows();
      const W: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-old@1.0.0": { "zq-vite": "^5.0.0" } }, versions: { ...FASTAPI.versions, "zq-old": ["1.0.0"] } };
      const out = await oneCall(rows, W, root);
      expect(held(rows[1])).toBe(true);
      expect(rows[1].reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in releases that advisories affect and that this project does not hold now: zq-esb 0\.21\.5 \(GHSA-zq67-aaaa-bbbb; required by zq-vite 5\.4\.21/);
      expect(out.sequence.run_order.map((s) => s.run)).not.toContain("npm update zq-vite");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("the step that sets zq-vite is held: run_order is built again without it, and the refresh is read against the lockfile and held as before", async () => {
    const root = project(FASTAPI_LOCK);
    try {
      const rows = fastapiRows();
      // zq-vite 6.4.6 now brings in an affected release itself.
      const W: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-vite@6.4.6": { "zq-esb": "^0.21.3" } } };
      const out = await oneCall(rows, W, root);
      expect(rows.map(held)).toEqual([true, true]);
      expect(rows[1].reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in/);
      expect(out.sequence.run_order).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("the refresh before the step that sets the package in run_order: read against the lockfile, as before", async () => {
    const root = project(FASTAPI_LOCK);
    try {
      const refresh = { dir: ".", run: "npm update zq-vite", crosses_major: [{ package: "zq-esb", from: "0.19.8", to: "0.25.0" }], fixes: ["npm:zq-esb"] };
      const setter = { dir: ".", run: MERGED, crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }], fixes: ["npm:zq-vite"] };
      const lockfileOf = () => path.join(root, "package-lock.json");
      expect(settersBefore(refresh, [refresh, setter], lockfileOf).size).toBe(0);
      expect(settersBefore(refresh, [setter, refresh], lockfileOf).get("zq-vite")).toBe(setter);
      const r = { package: "zq-esb", ecosystem: "npm", currentVersion: "0.19.8", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-vite" }] };
      const out = await withIntroducedAdvisories([r], [refresh, setter], intelOf(FASTAPI, root), Date.now() + 3_600_000);
      expect(out.readClean.has(stepKey(refresh))).toBe(false);
      expect(r.reasons[0]).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("a setter in another lockfile does not count; one a later step comes after does (the last before the refresh)", () => {
    const refresh = { dir: "app", run: "npm update zq-vite", crosses_major: [{ package: "zq-esb", from: "0.19.8", to: "0.25.0" }] };
    const elsewhere = { dir: "web", run: "npm install zq-vite@6.4.6 --save-exact", crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
    const here = { dir: "app", run: 'npm install "zq-vite@^6.4.6"', crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
    const lockfileOf = (dir: string) => `${dir}/package-lock.json`;
    expect(settersBefore(refresh, [elsewhere, refresh], lockfileOf).size).toBe(0);
    expect(settersBefore(refresh, [here, elsewhere, refresh], lockfileOf).get("zq-vite")).toBe(here);
    // A step inside its major is not read, so it is not one a refresh can count on: the refresh is read as before.
    const within = { dir: "app", run: 'npm install "zq-vite@^5.4.21"' };
    expect(settersBefore(refresh, [within, refresh], lockfileOf).size).toBe(0);
  });

  it("pnpm resolves each range apart: an importer still asking for the old line is read on its own; with none, the refresh is clean", async () => {
    const lock = (withMember: boolean) =>
      [
        "lockfileVersion: '9.0'",
        "",
        "importers:",
        "",
        "  .:",
        "    devDependencies:",
        "      zq-vite:",
        "        specifier: ^5.0.13",
        "        version: 5.0.13",
        ...(withMember ? ["", "  m1:", "    dependencies:", "      zq-vite:", "        specifier: ^5.0.0", "        version: 5.0.13"] : []),
        "",
        "packages:",
        "",
        "  zq-vite@5.0.13:",
        "    resolution: {integrity: sha512-zq}",
        "",
        "  zq-esb@0.19.8:",
        "    resolution: {integrity: sha512-zr}",
        "",
        "snapshots:",
        "",
        "  zq-vite@5.0.13:",
        "    dependencies:",
        "      zq-esb: 0.19.8",
        "",
        "  zq-esb@0.19.8: {}",
        "",
      ].join("\n");
    for (const withMember of [false, true]) {
      const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p5p-"));
      try {
        fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13" } }));
        fs.writeFileSync(path.join(root, "pnpm-lock.yaml"), lock(withMember));
        const vite = { package: "zq-vite", ecosystem: "npm", currentVersion: "5.0.13", targetVersion: "6.4.6", action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run: 'pnpm up "zq-vite@^6.4.6"' }], upgradeCommands: [{ dir: ".", command: 'pnpm up "zq-vite@^6.4.6"' }] } as unknown as SequencedRow;
        const esb = { package: "zq-esb", ecosystem: "npm", currentVersion: "0.19.8", targetVersion: "0.25.0", action: "upgrade_parent", reasons: [], commands: [{ dir: ".", run: 'pnpm up "zq-vite@^6.4.6"' }, { dir: ".", run: "pnpm update -r zq-vite --depth Infinity --no-save" }] } as unknown as SequencedRow;
        const rows = [vite, esb];
        const out = await oneCall(rows, FASTAPI, root, "pnpm-lock.yaml");
        if (!withMember) {
          expect(rows.map(held), "no member").toEqual([false, false]);
          expect(out.sequence.run_order.map((s) => s.run)).toEqual(['pnpm up "zq-vite@^6.4.6"', "pnpm update -r zq-vite --depth Infinity --no-save"]);
        } else {
          expect(held(esb), "member m1 asks ^5.0.0").toBe(true);
          expect(esb.reasons.join(" | ")).toMatch(/`pnpm update -r zq-vite --depth Infinity --no-save` installs zq-vite 5\.4\.21, which brings in .*zq-esb 0\.21\.5/);
        }
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    }
  });

  const VITE_ROW = () => fastapiRows()[1];
  const readRefresh = async (lock: Record<string, Entry>, W: World, steps: Array<{ dir: string; run: string; crosses_major?: Array<{ package: string; from: string; to: string }> }>, order?: { runOrder: typeof steps; readClean: Set<string> }) => {
    const root = project(lock);
    try {
      const r = VITE_ROW();
      const out = await withIntroducedAdvisories([r], steps, intelOf(W, root), Date.now() + 3_600_000, order);
      return { r, out };
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  };
  const SETTER = { dir: ".", run: MERGED, crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
  const REFRESH = { dir: ".", run: "npm update zq-vite", crosses_major: [{ package: "zq-esb", from: "0.19.8", to: "0.25.0" }] };

  it("in one pass: a setter read dirty leaves the refresh read against the lockfile (point 4); one read clean in an earlier round counts", async () => {
    const dirty: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-vite@6.4.6": { "zq-esb": "^0.21.3" } } };
    const a = await readRefresh(FASTAPI_LOCK, dirty, [SETTER, REFRESH]);
    expect(a.r.reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in/);
    // The gate reads the refresh alone, the setter read clean before: in order, clean.
    const b = await readRefresh(FASTAPI_LOCK, FASTAPI, [REFRESH], { runOrder: [SETTER, REFRESH], readClean: new Set([stepKey(SETTER)]) });
    expect(b.r.reasons).toEqual([]);
    expect(b.out.readClean.size).toBe(1);
    // ...and the gate passes that order and what it read clean to the pass.
    const root = project(FASTAPI_LOCK);
    try {
      const r = VITE_ROW();
      const intel = intelOf(FASTAPI, root);
      const lockfileOf = () => path.join(root, "package-lock.json");
      const out = await gateMajorSteps([r], { run_order: [{ ...SETTER, n: 1 }, { ...REFRESH, n: 2 }] }, new Set([stepKey(SETTER)]), {
        read: (steps, order) => withIntroducedAdvisories([r], steps, intel, Date.now() + 3_600_000, order),
        keyOf: (s, runOrder) => readKeyOf(s, runOrder, lockfileOf),
        rebuild: async () => ({ run_order: [] }),
      });
      expect(out.run_order.map((s) => s.run)).toEqual([MERGED, "npm update zq-vite"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("of several steps that set the package, the last before the refresh is the one its own copy follows", () => {
    const lockfileOf = () => "package-lock.json";
    const early = { dir: ".", run: 'npm install "zq-vite@^6.0.0"', crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.0.0" }] };
    expect(settersBefore(REFRESH, [early, SETTER, REFRESH], lockfileOf).get("zq-vite")).toBe(SETTER);
  });

  it("a copy bundled inside another package is no copy a refresh moves: its parent's range is not read", async () => {
    const lock = { ...FASTAPI_LOCK, "node_modules/zq-own": { version: "1.0.0", dependencies: { "zq-vite": "5.0.10" } }, "node_modules/zq-own/node_modules/zq-vite": { version: "5.0.10", inBundle: true } as Entry };
    const W: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-vite@5.0.10": { "zq-esb": "^0.21.0" } }, versions: { ...FASTAPI.versions, "zq-vite": ["5.0.10", "5.0.13", "5.4.21", "6.4.6"] } };
    const { r } = await readRefresh(lock, W, [SETTER, REFRESH]);
    expect(r.reasons).toEqual([]);
  });

  it("a parent an earlier step moves is taken at every release that step can install, with its own dependency or peer range", async () => {
    // zq-swc "^3.7.2" can install 3.7.2 (`latest`) and 3.9.0; 3.9.0's peer range keeps zq-vite on the 5 line.
    const W: World = { ...FASTAPI, peers: { ...FASTAPI.peers, "zq-swc@3.9.0": { "zq-vite": "^4 || ^5" } }, deps: { ...FASTAPI.deps, "zq-swc@3.9.0": {} }, versions: { ...FASTAPI.versions, "zq-swc": ["3.5.0", "3.7.2", "3.9.0"] }, latest: { "zq-swc": "3.7.2" } };
    const { r } = await readRefresh(FASTAPI_LOCK, W, [SETTER, REFRESH]);
    expect(r.reasons.join(" | ")).toMatch(/`npm update zq-vite` installs zq-vite 5\.4\.21, which brings in .*zq-esb 0\.21\.5/);
  });

  it("npm keeps one copy only for a range every release the setter's spec can install meets", async () => {
    // "^6.4.6" can install 6.4.6 (`latest`) and 6.9.0 (deprecated, the highest); a parent asks "^6.9.0 || ^5.4.0", which 6.4.6
    // does not meet: its copy is read on its own, and 5.4.21 (its highest not deprecated) brings in zq-esb 0.21.5.
    const W: World = {
      ...FASTAPI,
      deps: { ...FASTAPI.deps, "zq-vite@6.9.0": { "zq-esb": "^0.25.0" }, "zq-old@1.0.0": {} },
      versions: { ...FASTAPI.versions, "zq-vite": ["5.0.13", "5.4.21", "6.4.6", "6.9.0"], "zq-old": ["1.0.0"] },
      latest: { "zq-vite": "6.4.6" },
      deprecated: { "zq-vite": ["6.9.0"] },
    };
    const { r } = await readRefresh({ ...FASTAPI_LOCK, "node_modules/zq-old": { version: "1.0.0", dependencies: { "zq-vite": "^6.9.0 || ^5.4.0" } } }, W, [SETTER, REFRESH]);
    expect(r.reasons.join(" | ")).toMatch(/if it installs zq-vite 5\.4\.21, that brings in .*zq-esb 0\.21\.5/);
  });

  it("npm dedupes a range the setter's release meets; pnpm reads it apart (a parent asking ^6.0.0, whose highest 6.8.0 is dirty)", async () => {
    const W: World = { ...FASTAPI, deps: { ...FASTAPI.deps, "zq-vite@6.8.0": { "zq-esb": "^0.21.3" }, "zq-pp@1.0.0": { "zq-vite": "^6.0.0" } }, versions: { ...FASTAPI.versions, "zq-vite": ["5.0.13", "5.4.21", "6.4.6", "6.8.0"], "zq-pp": ["1.0.0"] }, latest: { "zq-vite": "6.4.6" } };
    const exact = { dir: ".", run: "npm install zq-vite@6.4.6 --save-exact", crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
    // No zq-swc here: its "^4 || ^5" would keep a copy of the 5 line (read on its own, and held), as it should.
    const { "node_modules/zq-swc": _swc, ...noSwc } = FASTAPI_LOCK;
    void _swc;
    const npm = await readRefresh({ ...noSwc, "node_modules/zq-pp": { version: "1.0.0", dependencies: { "zq-vite": "^6.0.0" } } }, W, [exact, REFRESH]);
    expect(npm.r.reasons).toEqual([]);
    // pnpm: the same parent, its range read on its own (pnpm-lock.yaml records no range: the parent's own, from the registry).
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p5q-"));
    try {
      fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", devDependencies: { "zq-vite": "^5.0.13", "zq-pp": "1.0.0" } }));
      fs.writeFileSync(
        path.join(root, "pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    devDependencies:\n      zq-vite:\n        specifier: ^5.0.13\n        version: 5.0.13\n      zq-pp:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  zq-vite@5.0.13:\n    resolution: {integrity: sha512-zq}\n\n  zq-pp@1.0.0:\n    resolution: {integrity: sha512-zp}\n\n  zq-esb@0.19.8:\n    resolution: {integrity: sha512-zr}\n\nsnapshots:\n\n  zq-vite@5.0.13:\n    dependencies:\n      zq-esb: 0.19.8\n\n  zq-pp@1.0.0:\n    dependencies:\n      zq-vite: 5.0.13\n\n  zq-esb@0.19.8: {}\n",
      );
      const pexact = { dir: ".", run: "pnpm up zq-vite@6.4.6", crosses_major: [{ package: "zq-vite", from: "5.0.13", to: "6.4.6" }] };
      const prefresh = { dir: ".", run: "pnpm update -r zq-vite --depth Infinity --no-save", crosses_major: [{ package: "zq-esb", from: "0.19.8", to: "0.25.0" }] };
      const r = { package: "zq-esb", ecosystem: "npm", currentVersion: "0.19.8", reasons: [] as string[], commands: [{ dir: ".", run: pexact.run }, { dir: ".", run: prefresh.run }] };
      await withIntroducedAdvisories([r], [pexact, prefresh], intelOf(W, root, "pnpm-lock.yaml"), Date.now() + 3_600_000);
      expect(r.reasons.join(" | ")).toMatch(/`pnpm update -r zq-vite --depth Infinity --no-save` can install zq-vite 6\.4\.6 or 6\.8\.0; if it installs zq-vite 6\.8\.0, that brings in .*zq-esb 0\.21\.5/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
