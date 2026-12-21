// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P3 (2026-12-21): review 18's findings, turned round. Made-up `zq` names only, stubbed
 * lookups, no network, no clock.
 *
 * Before the fix (7947c7e):
 * - F1: one package in one directory with three or more targets, the top two not clean: the gate's read round
 *   also held every other row that sets the package, with "was not read in this call (the step came into
 *   run_order after the check ...) (call upgrade_planner again ...)", although the step named was read; the
 *   lowest target's own step, clean, was never read or offered, on every call.
 * - F2: an exact pin of a prerelease or of a withdrawn (deprecated) release read as "installs nothing".
 * - F3: below a step's start the walk read the highest release a range admits; npm installs `latest`.
 * - F4: a merged step was read clean when one spec was (R18M20 lived); checkMajorSteps could ignore
 *   `changedBefore` (R18M05 lived).
 * - F5: pnpm (and Yarn) were said to install the highest release a range admits: "not established" for ever.
 *
 * Round P4 (review 20) changed what this file expects: addendum A ("new exposure only") is withdrawn (D1: a step that
 * brings in an affected release the lockfile does not hold is held again, as in 6.6.0), and what a step brings in is
 * read from every release a range can install, not one pick per package manager (D2). The property below reads its
 * oracle the same way and has review 20's shapes; a1221-plan-p4.test.ts holds the rest.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, advisoryAffects, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { introducedAdvisories, majorStepsOf, nearestLockfile, readKeyOf, rowsOfStep, stepKey, versionSets, walkLookups, withIntroducedAdvisories, MAX_NODES } from "../tools/upgrade-plan-introduced.js";
import { checkMajorSteps, gateMajorSteps } from "../tools/upgrade-plan-major-gate.js";
import { releaseSpecInstalls } from "../tools/upgrade-planner-installs.js";
import { buildRunOrder, type SequencedRow, type RunOrderStep } from "../tools/upgrade-plan-sequence.js";
import { overrideCommandsOf, recordOverrideCommands } from "../tools/upgrade-plan-overrides.js";
import type { OsvVulnerability } from "../live/types.js";

const adv = (id: string, name: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;

interface World {
  deps: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
  fail?: Set<string>;
  absent?: Set<string>;
  /** The `latest` dist-tag where it is not the highest release that is not a prerelease (P4). */
  latest?: Record<string, string>;
  /** Releases marked deprecated (a notice the withdrawal rule keeps: still listed). */
  deprecated?: Record<string, string[]>;
  /** Releases that bundle their own copies in their tarball (P4, D6). */
  bundles?: Record<string, string[]>;
}
/** The `latest` dist-tag of a package in a fake world: as set, else its highest release that is not a prerelease. */
const latestIn = (w: World, n: string): string | undefined => w.latest?.[n] ?? [...(w.versions[n] ?? [])].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop();
function sourcesOf(w: World, asked: string[] = []) {
  const answer = async <T>(key: string, value: T | undefined): Promise<T | null> => {
    asked.push(key);
    if (w.fail?.has(key)) throw new Error(`down: ${key}`);
    return value ?? null;
  };
  return {
    releaseDependencies: (n: string, v: string) => answer(`deps:${n}@${v}`, w.deps[`${n}@${v}`]),
    releaseFacts: async (_e: string, n: string) => {
      const versions = await answer(`facts:${n}`, w.versions[n]);
      return versions ? ({ versions, latest: latestIn(w, n) ?? null, lineNotices: Object.fromEntries((w.deprecated?.[n] ?? []).map((v) => [v, "deprecated"])) } as never) : null;
    },
    packageAdvisories: (_e: string, n: string) => answer(`advisories:${n}`, w.advisories[n] ?? []),
    versionExists: (_e: string, n: string, v: string) => answer(`exists:${n}`, v !== "latest" ? undefined : w.absent?.has(n) ? false : w.versions[n] ? true : undefined),
    releaseBundles: (n: string, v: string) => ({ bundled: w.bundles?.[`${n}@${v}`] ?? [], shrinkwrap: false }),
  };
}
const lockV3 = (pkgs: Record<string, string>) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...Object.fromEntries(Object.entries(pkgs).map(([k, v]) => [`node_modules/${k}`, { version: v }])) } });
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held });
/** The gate's words before the fix (7947c7e): they must never appear now. */
const OLD_GATE_WORDS = "was not read in this call (the step came into run_order after";
/** A reason that asks for another call now (planCallAdvice's reading), other than a lookup that failed ("in a minute"). */
const CALL_AGAIN_NOW = /(?<!\b(?:then|and) )\bcall upgrade_planner again\b(?! once\b)(?! in a minute)/i;

function directRow(pkg: string, from: string, to: string, dir = ".", spec = to, tool: "npm" | "pnpm" | "yarn" = "npm"): SequencedRow {
  const run =
    tool === "pnpm" ? `pnpm up ${pkg}@${spec}` : tool === "yarn" ? `yarn upgrade ${pkg}@${spec}` : spec === to ? `npm install ${pkg}@${to} --save-exact` : `npm install "${pkg}@${spec}"`;
  return { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "upgrade_direct", reasons: [], commands: [{ dir, run }], upgradeCommands: [{ dir, command: run }] } as SequencedRow;
}
function leverRow(pkg: string, from: string, to: string, lever: string, leverFrom: string, leverTo: string, dir = "."): SequencedRow {
  const run = `npm install ${lever}@${leverTo} --save-exact`;
  return {
    package: pkg,
    ecosystem: "npm",
    currentVersion: from,
    targetVersion: to,
    action: "upgrade_parent",
    reasons: [],
    commands: [{ dir, run }],
    parentUpgrades: [{ parent: lever, levers: [{ name: lever, version: leverFrom, to: leverTo, commands: [{ dir, command: run }] }] }],
  } as SequencedRow;
}

function tmpRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r18-"));
  for (const d of [".", "packages/a", "packages/b", "packages/p"]) {
    fs.mkdirSync(path.join(root, d), { recursive: true });
    fs.writeFileSync(path.join(root, d, "package.json"), JSON.stringify({ name: d === "." ? "zq-root" : `zq-${path.basename(d)}` }));
  }
  return root;
}
const intelOf = (W: World, root: string) => ({
  getFixPathSources: () => sourcesOf(W) as never,
  // The root's package-lock.json; packages/p's own pnpm-lock.yaml where a plan wrote one (P4's two-range shape).
  lockfileFor: (dir: string) =>
    path.resolve(dir) === path.resolve(root) ? path.join(root, "package-lock.json") : path.resolve(dir) === path.resolve(root, "packages/p") && fs.existsSync(path.join(root, "packages/p/pnpm-lock.yaml")) ? path.join(root, "packages/p/pnpm-lock.yaml") : null,
  getProjectRoot: () => root,
});

/** One call of the planner's sequence for major steps: the first build, checkMajorSteps (pass, rebuild, gate). */
async function oneCall(rows: SequencedRow[], W: World, root: string, deadline = () => Date.now() + 3_600_000) {
  const first = sequence(rows);
  const intel = intelOf(W, root);
  const reads: string[][] = [];
  // As the planner wires it (P5): the pass reads in run_order's order, and the gate keys a refresh after its setter with it.
  const out = await checkMajorSteps(rows, first, {
    read: (steps, order) => (reads.push(steps.map((s) => s.run)), withIntroducedAdvisories(rows, steps, intel, deadline(), order)),
    keyOf: (s, runOrder) => readKeyOf(s, runOrder, (dir) => nearestLockfile(intel, root, dir)),
    rebuild: async () => sequence(rows),
  });
  return { first, ...out, reads };
}

describe("R18-A1: several targets of one package in one directory", () => {
  // Four rows move the same parent to four releases of its next major (each row's own lowest fix).
  // The three highest bring in an affected release; the lowest is clean.
  const world = (): World => {
    const W: World = { deps: {}, versions: {}, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "2.0.0")] } };
    W.versions["zq-bad"] = ["1.0.0"];
    W.deps["zq-bad@1.0.0"] = {};
    W.versions["zq-par"] = ["1.0.0", "2.1.0", "2.2.0", "2.3.0", "2.4.0"];
    W.deps["zq-par@2.1.0"] = {};
    for (const v of ["2.2.0", "2.3.0", "2.4.0"]) W.deps[`zq-par@${v}`] = { "zq-bad": "^1.0.0" };
    for (const t of ["a", "b", "c", "d"]) W.versions[`zq-t${t}`] = ["1.0.0", "1.1.0"];
    return W;
  };
  const rowsOf = () => [leverRow("zq-ta", "1.0.0", "1.1.0", "zq-par", "1.0.0", "2.1.0"), leverRow("zq-tb", "1.0.0", "1.1.0", "zq-par", "1.0.0", "2.2.0"), leverRow("zq-tc", "1.0.0", "1.1.0", "zq-par", "1.0.0", "2.3.0"), leverRow("zq-td", "1.0.0", "1.1.0", "zq-par", "1.0.0", "2.4.0")];

  it("F1: the three affected releases are held for what they bring in; the clean lowest is read and offered, on every call", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-par": "1.0.0", "zq-ta": "1.0.0", "zq-tb": "1.0.0", "zq-tc": "1.0.0", "zq-td": "1.0.0" }));
      for (let call = 1; call <= 2; call++) {
        const rows = rowsOf();
        const r = await oneCall(rows, world(), root);
        expect(r.sequence.run_order.map((s) => s.run)).toEqual(["npm install zq-par@2.1.0 --save-exact"]);
        expect(r.readClean.has(stepKey(r.sequence.run_order[0]))).toBe(true);
        expect(held(rows[0])).toBe(false);
        for (const x of rows.slice(1)) expect(x.reasons.join(" | "), x.package).toMatch(/installs zq-par 2\.[234]\.0, which brings in releases that advisories affect/);
        for (const x of rows) expect(x.reasons.some((y) => y.includes(OLD_GATE_WORDS) || CALL_AGAIN_NOW.test(y)), x.package).toBe(false);
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("all four too large (a permanent limit): each row is held for its own step's size, said as permanent; none 'call again'", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-par": "1.0.0", "zq-ta": "1.0.0", "zq-tb": "1.0.0", "zq-tc": "1.0.0", "zq-td": "1.0.0" }));
      const W = world();
      const wide = Array.from({ length: MAX_NODES + 1 }, (_, i) => `zq-w${i}`);
      for (const x of wide) {
        W.versions[x] = ["1.0.0"];
        W.deps[`${x}@1.0.0`] = {};
      }
      for (const v of ["2.1.0", "2.2.0", "2.3.0", "2.4.0"]) W.deps[`zq-par@${v}`] = Object.fromEntries(wide.map((x) => [x, "^1.0.0"]));
      const rows = rowsOf();
      const r = await oneCall(rows, W, root);
      expect(r.sequence.run_order).toEqual([]);
      rows.forEach((x, i) => {
        expect(x.reasons.join(" | "), x.package).toMatch(new RegExp(`below zq-par 2\\.${i + 1}\\.0 was not read in full: it brings in more than 200 releases`));
        expect(x.reasons.some((y) => CALL_AGAIN_NOW.test(y))).toBe(false);
      });
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------------------------
// R18-A2: an independent generator over the planner's real sequence, pass and gate.
// ---------------------------------------------------------------------------------------------

function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  return { next, int, pick: <T>(xs: readonly T[]) => xs[int(0, xs.length - 1)], chance: (p: number) => next() < p };
}
type Outcome = "clean" | "found" | "known" | "fail" | "cannot" | "absent" | "too_large" | "nostart" | "dep-latest-below" | "dep-latest-deprecated" | "dep-latest-prerelease" | "bundles" | "dep-bundles";
const KINDS = ["direct", "caret", "three-targets", "shared-lever", "lever-overridden", "three-dirs", "pre-held", "pnpm", "yarn", "override", "latest-below", "latest-deprecated", "two-ranges-npm", "two-ranges-pnpm", "refresh-after-set"] as const;
/** A refresh step of a plan: the package it names, the ranges its lockfile records for it, the directory of that lockfile. */
/** `after`: a refresh run_order runs after the step that sets the package (P5): the setter's command and spec, the root's range, a parent's. */
type Refresh = { pkg: string; ranges: string[]; dir: string; after?: { setter: string; spec: string; parentRanges: string[]; holder: string } };

function plan(seed: number, root: string) {
  const r = rng(seed);
  const W: World = { deps: {}, versions: {}, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "2.0.0")] }, fail: new Set(["facts:zq-down"]), absent: new Set(["zq-gone"]), latest: {}, deprecated: {}, bundles: {} };
  // P4, D6: zq-bnd 1.0.0 bundles its own copy of zq-inner in its tarball: what it holds is not on the registry.
  W.versions["zq-bnd"] = ["1.0.0"];
  W.deps["zq-bnd@1.0.0"] = { "zq-inner": "^1.0.0" };
  W.bundles!["zq-bnd@1.0.0"] = ["zq-inner"];
  // zq-bad 1.0.0 is affected by GHSA-zq99, which the zq-bad 0.9.0 every plan's lockfile holds has too: bringing it in is
  // still bringing in an affected release the lockfile does not hold ("known": held since P4, D1, as in 6.6.0).
  // zq-new 1.0.0's GHSA-zq98 does not affect the zq-new 0.9.0 held ("found").
  W.versions["zq-bad"] = ["0.9.0", "1.0.0"];
  W.deps["zq-bad@1.0.0"] = {};
  W.deps["zq-bad@0.9.0"] = {};
  W.versions["zq-new"] = ["0.9.0", "1.0.0"];
  W.deps["zq-new@1.0.0"] = {};
  W.advisories["zq-new"] = [advIn("GHSA-zq98-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")];
  W.versions["zq-down"] = ["1.0.0"];
  // P4, D2: requirements whose `latest` is not the release npm's one pick reads. zq-dlb "^1.0.0": latest 1.0.0, 1.5.0
  // above it (Yarn Berry installs it); zq-dld "^1.0.0": latest 1.2.0 deprecated (pnpm installs it, npm 1.1.0); zq-dlp
  // "*": latest 2.0.0-alpha.1 (npm and pnpm install it). The release only another package manager installs brings in zq-new 1.0.0.
  const dirtyDeps = { "zq-new": "^1.0.0" };
  Object.assign(W.versions, { "zq-dlb": ["1.0.0", "1.5.0"], "zq-dld": ["1.0.0", "1.1.0", "1.2.0"], "zq-dlp": ["1.0.0", "2.0.0-alpha.1"] });
  Object.assign(W.latest!, { "zq-dlb": "1.0.0", "zq-dld": "1.2.0", "zq-dlp": "2.0.0-alpha.1" });
  W.deprecated!["zq-dld"] = ["1.2.0"];
  Object.assign(W.deps, { "zq-dlb@1.0.0": {}, "zq-dlb@1.5.0": dirtyDeps, "zq-dld@1.0.0": {}, "zq-dld@1.1.0": {}, "zq-dld@1.2.0": dirtyDeps, "zq-dlp@1.0.0": {}, "zq-dlp@2.0.0-alpha.1": dirtyDeps });
  const wide = Array.from({ length: MAX_NODES + 1 }, (_, i) => `zq-w${i}`);
  for (const x of wide) {
    W.versions[x] = ["1.0.0"];
    W.deps[`${x}@1.0.0`] = {};
  }
  const release = (pkg: string, v: string) => {
    if (W.deps[`${pkg}@${v}`] !== undefined) return;
    const o: Outcome = r.pick(["clean", "clean", "clean", "found", "known", "fail", "cannot", "absent", "too_large", "nostart", "dep-latest-below", "dep-latest-deprecated", "dep-latest-prerelease", "bundles", "dep-bundles"]);
    const deps: Record<Outcome, Record<string, string>> = {
      clean: {},
      nostart: {},
      found: { "zq-new": "^1.0.0" },
      known: { "zq-bad": "^1.0.0" },
      fail: { "zq-down": "^1.0.0" },
      cannot: { "zq-g": "github:zq/zq-g#v1" },
      absent: { "zq-gone": "^1.0.0" },
      too_large: Object.fromEntries(wide.map((x) => [x, "^1.0.0"])),
      "dep-latest-below": { "zq-dlb": "^1.0.0" },
      "dep-latest-deprecated": { "zq-dld": "^1.0.0" },
      "dep-latest-prerelease": { "zq-dlp": "*" },
      bundles: {},
      "dep-bundles": { "zq-bnd": "^1.0.0" },
    };
    W.deps[`${pkg}@${v}`] = deps[o];
    // The release itself bundles a copy (P4, D6).
    if (o === "bundles") W.bundles![`${pkg}@${v}`] = ["zq-inner"];
    if (o === "nostart") delete W.deps[`${pkg}@${v}`];
  };
  const addVersions = (pkg: string, vs: string[]) => {
    W.versions[pkg] = [...new Set([...(W.versions[pkg] ?? []), ...vs])].sort((a, b) => compareVersions(a, b, "npm"));
  };
  const rows: SequencedRow[] = [];
  const lock: Record<string, string> = { "zq-bad": "0.9.0", "zq-new": "0.9.0" };
  // Entries of package-lock.json that record what they require (the npm two-range shape's two parents).
  const parents: Record<string, { version: string; dependencies: Record<string, string> }> = {};
  // What the project's own package.json declares (the lockfile's root entry), for P5's shape.
  const declares: Record<string, string> = {};
  const pnpmCopies: string[] = [];
  const refreshes = new Map<string, Refresh>();
  const dirs = [".", "packages/a", "packages/b"];
  const kinds = new Set<string>();
  const refreshRow = (pkg: string, dir: string, run: string) =>
    ({ package: pkg, ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "lockfile_refresh", reasons: [], commands: [{ dir, run }] }) as unknown as SequencedRow;
  for (let i = 0, n = r.int(1, 6); i < n; i++) {
    const pkg = `zq-p${i}`;
    const kind = r.pick(KINDS);
    kinds.add(kind);
    const dir = r.pick(dirs);
    const from = r.pick(["1.2.0", "0.15.12", "1.0.0"]);
    const major = r.chance(0.8);
    const to = major ? (from.startsWith("0.") ? "0.25.0" : "2.1.0") : from.startsWith("0.") ? "0.15.20" : "1.9.0";
    addVersions(pkg, [from, to]);
    release(pkg, to);
    lock[pkg] = from;
    if (kind === "direct") rows.push(directRow(pkg, from, to, dir));
    else if (kind === "caret" || kind === "latest-below" || kind === "latest-deprecated") {
      // `^` can install the newest of the line: a higher release is published too. latest-below: `latest` is the
      // target, below it; latest-deprecated: `latest` is the higher one, and deprecated.
      const top = to.replace(/\.0$/, ".7");
      addVersions(pkg, [top]);
      release(pkg, top);
      if (kind === "latest-below") W.latest![pkg] = to;
      if (kind === "latest-deprecated") {
        W.latest![pkg] = top;
        W.deprecated![pkg] = [top];
      }
      rows.push(directRow(pkg, from, to, dir, `^${to}`));
    } else if (kind === "pnpm" || kind === "yarn") rows.push(directRow(pkg, from, to, dir, to, kind));
    else if (kind === "three-targets") {
      const ts = [to, to.replace(/\.(\d+)\.0$/, (_m, x: string) => `.${Number(x) + 2}.0`), to.replace(/\.(\d+)\.0$/, (_m, x: string) => `.${Number(x) + 4}.0`)];
      const fs3 = [from, from.replace(/\.\d+$/, ".1"), from.replace(/\.\d+$/, ".2")];
      addVersions(pkg, [...ts, ...fs3]);
      ts.forEach((t, k) => {
        release(pkg, t);
        rows.push(directRow(pkg, fs3[k], t, dir));
      });
    } else if (kind === "shared-lever") {
      // Three rows move one parent to three releases of its next major.
      const lever = `zq-l${i}`;
      const ts = ["2.1.0", "2.3.0", "2.5.0"].slice(0, r.int(2, 3));
      addVersions(lever, ["1.3.0", ...ts]);
      lock[lever] = "1.3.0";
      ts.forEach((t, k) => {
        release(lever, t);
        const own = `${pkg}-${k}`;
        addVersions(own, ["1.0.0", "1.1.0"]);
        lock[own] = "1.0.0";
        rows.push(leverRow(own, "1.0.0", "1.1.0", lever, "1.3.0", t, dir));
      });
    } else if (kind === "lever-overridden") {
      // The lever is itself the package of an override row on the same lockfile.
      const lever = `zq-l${i}`;
      addVersions(lever, ["1.3.0", "1.3.1", "2.0.0"]);
      lock[lever] = "1.3.0";
      release(lever, "1.3.1");
      release(lever, "2.0.0");
      rows.push(leverRow(pkg, from, to, lever, "1.3.0", "1.3.1", dir));
      const holder = { package: lever, ecosystem: "npm", currentVersion: "1.3.0", targetVersion: "2.0.0", action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
      recordOverrideCommands(holder, [{ format: "package-lock", dir: "." }], root, lever, "2.0.0", null);
      holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
      rows.push(holder);
    } else if (kind === "three-dirs") {
      // The same move in three directories of one lockfile: three steps, three keys.
      for (const d of dirs) rows.push(directRow(pkg, from, to, d));
    } else if (kind === "pre-held") {
      // Rows of a step already held by another reason before the pass (a target that is NOT a clean fix).
      const a = directRow(pkg, from, to, dir);
      a.reasons.push(`${pkg} ${to} exact-pins zq-x 1.0.0, which an advisory affects, so it is NOT a clean fix: confirm a release with dependency_check before pinning it`);
      const b = directRow(pkg, from.replace(/\.\d+$/, ".1"), to.replace(/\.0$/, ".3"), dir);
      addVersions(pkg, [from.replace(/\.\d+$/, ".1"), to.replace(/\.0$/, ".3")]);
      release(pkg, to.replace(/\.0$/, ".3"));
      rows.push(a, b);
    } else if (kind === "two-ranges-npm" || kind === "two-ranges-pnpm") {
      // Review 20, F1: one copy 7.5.4 that two parents (npm) or two members (pnpm) ask for with "^7.0.0" and "~7.5.0";
      // a refresh of it is marked crossing a major through the row it serves. pnpm resolves each range on its own.
      const s = `zq-s${i}`;
      addVersions(s, ["7.5.4", "7.5.9", "7.8.6"]);
      W.deps[`${s}@7.5.4`] = {};
      release(s, "7.5.9");
      release(s, "7.8.6");
      if (kind === "two-ranges-npm") {
        lock[s] = "7.5.4";
        parents[`zq-pa${i}`] = { version: "1.0.0", dependencies: { [s]: "^7.0.0" } };
        parents[`zq-pb${i}`] = { version: "1.0.0", dependencies: { [s]: "~7.5.0" } };
        const run = `npm update ${s}`;
        rows.push(refreshRow(`${pkg}-gl`, ".", run));
        refreshes.set(`.\0${run}`, { pkg: s, ranges: ["^7.0.0", "~7.5.0"], dir: "." });
      } else {
        pnpmCopies.push(s);
        const run = `pnpm update -r ${s} --depth Infinity --no-save`;
        rows.push(refreshRow(`${pkg}-gl`, "packages/p", run));
        refreshes.set(`packages/p\0${run}`, { pkg: s, ranges: ["^7.0.0", "~7.5.0"], dir: "packages/p" });
      }
    } else if (kind === "refresh-after-set") {
      // P5: zq-rasN 1.0.0, declared "^1.0.0", moved to "^2.0.0" by a row's step; a refresh of it (marked across a major by the
      // row it serves) runs after that step. The old line's 1.5.0 and the setter's 2.0.0 are clean, dirty or unread at random;
      // half the time another parent keeps "^1.0.0", so a copy of the old line stays nested under it.
      const S = `zq-ras${i}`;
      addVersions(S, ["1.0.0", "1.5.0", "2.0.0"]);
      W.deps[`${S}@1.0.0`] = {};
      release(S, "1.5.0");
      release(S, "2.0.0");
      lock[S] = "1.0.0";
      declares[S] = "^1.0.0";
      const parentRanges = r.chance(0.5) ? ["^1.0.0"] : [];
      if (parentRanges.length > 0) parents[`zq-rp${i}`] = { version: "1.0.0", dependencies: { [S]: "^1.0.0" } };
      const setter = directRow(S, "1.0.0", "2.0.0", ".", "^2.0.0");
      rows.push(setter);
      const run = `npm update ${S}`;
      rows.push(refreshRow(`${pkg}-ras`, ".", run));
      refreshes.set(`.\0${run}`, { pkg: S, ranges: ["^1.0.0", ...parentRanges], dir: ".", after: { setter: setter.commands[0].run, spec: "^2.0.0", parentRanges, holder: `${pkg}-ras` } });
    } else {
      const holder = { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
      recordOverrideCommands(holder, [{ format: "package-lock", dir }], root, pkg, to, null);
      holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
      rows.push(holder);
    }
  }
  // The lockfiles: the root's package-lock.json, and packages/p's pnpm-lock.yaml when a pnpm two-range shape needs it.
  const entries = { ...Object.fromEntries(Object.entries(lock).map(([k, v]) => [`node_modules/${k}`, { version: v }])), ...Object.fromEntries(Object.entries(parents).map(([k, v]) => [`node_modules/${k}`, v])) };
  fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": Object.keys(declares).length > 0 ? { dependencies: declares } : {}, ...entries } }));
  const pnpmLock = path.join(root, "packages/p/pnpm-lock.yaml");
  if (pnpmCopies.length === 0) fs.rmSync(pnpmLock, { force: true });
  else {
    const member = (spec: string) => ["    dependencies:", ...pnpmCopies.flatMap((s) => [`      ${s}:`, `        specifier: ${spec}`, "        version: 7.5.4"])];
    const text = ["lockfileVersion: '9.0'", "", "importers:", "", "  .: {}", "", "  m1:", ...member("^7.0.0"), "", "  m2:", ...member("~7.5.0"), "", "packages:", ""];
    for (const s of pnpmCopies) text.push(`  ${s}@7.5.4:`, "    resolution: {integrity: sha512-zq}", "");
    text.push("snapshots:", "");
    for (const s of pnpmCopies) text.push(`  ${s}@7.5.4: {}`, "");
    fs.writeFileSync(pnpmLock, text.join("\n"));
  }
  const heldIn = (dir: string) => new Map(dir === "packages/p" ? pnpmCopies.map((s) => [s, new Set(["7.5.4"])]) : Object.entries(lock).map(([n, v]) => [n, new Set([v])]));
  return { W, rows, lock, kinds, refreshes, heldIn, late: r.chance(0.06) };
}

/**
 * Every release a requirement can install in the fake world (P4, D2, written from the fake world, not by the
 * product's function): `latest` when the range admits it (an any-version range, a prerelease `latest` too), the
 * highest release it admits that is not deprecated, the highest it admits.
 */
function candidatesIn(W: World, pkg: string, range: string): string[] {
  const admitted = (W.versions[pkg] ?? []).filter((v) => npmRangeAdmits(range, v) === true).sort((a, b) => compareVersions(b, a, "npm"));
  const latest = latestIn(W, pkg);
  const deprecated = new Set(W.deprecated?.[pkg] ?? []);
  const out = new Set<string>();
  if (latest !== undefined && (admitted.includes(latest) || range.trim() === "*")) out.add(latest);
  const live = admitted.filter((v) => !deprecated.has(v));
  if (live.length > 0) out.add(live[0]);
  if (admitted.length > 0) out.add(admitted[0]);
  return [...out];
}

/** Independent oracle: from one release, one request at a time, every release each requirement not held can install; clean when none is affected. */
function oracleFrom(W: World, heldBy: Map<string, Set<string>>, pkg: string, version: string): boolean {
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  while (queue.length > 0) {
    const [n, v] = queue.shift()!;
    if (seen.has(`${n}@${v}`)) continue;
    if (seen.size >= MAX_NODES) return false;
    seen.add(`${n}@${v}`);
    const deps = W.deps[`${n}@${v}`];
    if (!deps) return false;
    // A release that bundles its own copies: what it holds is not read (D6).
    if ((W.bundles?.[`${n}@${v}`] ?? []).length > 0) return false;
    for (const [d, range] of Object.entries(deps)) {
      if ([...(heldBy.get(d) ?? [])].some((x) => npmRangeAdmits(range, x) === true)) continue;
      if (/^github:/.test(range) || !W.versions[d] || W.fail?.has(`facts:${d}`)) return false;
      for (const pick of candidatesIn(W, d, range)) {
        // The 6.6.0 rule (P4, D1): any affected release the lockfile does not hold, whatever other copies carry.
        if ((W.advisories[d] ?? []).some((a) => advisoryAffects(a, pick, "npm"))) return false;
        queue.push([d, pick]);
      }
    }
  }
  return true;
}

/** Whether every release `spec` (or each recorded range of a refresh) can install reads clean. */
function oracleClean(W: World, heldBy: Map<string, Set<string>>, pkg: string, specs: string | string[]): boolean {
  if (!W.versions[pkg]) return false;
  for (const spec of typeof specs === "string" ? [specs] : specs) {
    const starts = candidatesIn(W, pkg, spec);
    if (starts.length === 0 || !starts.every((v) => oracleFrom(W, heldBy, pkg, v))) return false;
  }
  return true;
}

describe("R2, the property with review 18's and review 20's shapes: 3,000 seeded plans", () => {
  it("no final major step unread (A, B); every release each of its specs can install clean (A); rows taken out say why (C); on time the gate holds no row whose own step reads clean (D); no row holds 'call again' on two identical calls (E)", async () => {
    const root = tmpRoot();
    const stats = { refreshAfterSet: 0, refreshAfterSetInOrder: 0, refreshAfterSetNested: 0, overHeld: 0, violARefresh: { npm: 0, pnpm: 0 }, bundlesHeld: 0, plans: 0, finalMajor: 0, finalRefresh: 0, violB: 0, violA: 0, violC: 0, gateHeldOnTime: 0, gateHeldCleanOnTime: 0, callAgainTwice: 0, oldWords: 0, late: 0, kinds: {} as Record<string, number>, violAByKind: {} as Record<string, number>, examples: [] as string[] };
    try {
      for (let k = 0; k < 3_000; k++) {
        const seed = 0x5eed0000 + k;
        const { W, rows, kinds, refreshes, heldIn, late } = plan(seed, root);
        if (late) stats.late++;
        for (const x of kinds) stats.kinds[x] = (stats.kinds[x] ?? 0) + 1;
        stats.plans++;
        const deadline = () => (late ? Date.now() - 1 : Date.now() + 3_600_000);
        const first = sequence(rows);
        const counted0 = new Set(first.counted);
        const { sequence: seq, readClean } = await oneCall(rows, W, root, deadline).then((x) => ({ sequence: x.sequence, readClean: x.readClean }));
        const finalOrder = (seq.run_order as RunOrderStep[]).map((s) => `${s.dir}\0${s.run}`);
        // P5's oracle: a refresh run after the step that sets its package installs, of the project's copy, what that step's
        // spec can install (judged with that step); of a parent's copy, what the parent's range can install when not every
        // release of the setter's spec meets it (npm keeps one copy otherwise). Run before it, or with no such step, it
        // installs what every recorded range can install.
        const inOrder = (refresh: Refresh, s: { dir: string; run: string }) => {
          if (!refresh.after) return false;
          const at = finalOrder.indexOf(`${s.dir}\0${s.run}`);
          const set = finalOrder.indexOf(`${s.dir}\0${refresh.after.setter}`);
          return set >= 0 && (at < 0 || set < at);
        };
        const refreshClean = (refresh: Refresh, s: { dir: string; run: string }) => {
          if (!inOrder(refresh, s)) return oracleClean(W, heldIn(refresh.dir), refresh.pkg, refresh.ranges);
          const own = candidatesIn(W, refresh.pkg, refresh.after!.spec);
          const apart = refresh.after!.parentRanges.filter((pr) => !own.every((c) => npmRangeAdmits(pr, c) === true));
          return apart.length === 0 || oracleClean(W, heldIn(refresh.dir), refresh.pkg, apart);
        };
        const cleanOf = (s: { dir: string; run: string }) => {
          const refresh = refreshes.get(`${s.dir}\0${s.run}`);
          if (refresh) return [refreshClean(refresh, s)];
          return versionSets(s.run).map((v) => oracleClean(W, heldIn("."), v.pkg, v.spec));
        };
        for (const s of seq.run_order as RunOrderStep[]) {
          if (!((s.crosses_major?.length ?? 0) > 0 && /^(?:npm|pnpm|yarn|bun) /.test(s.run))) continue;
          stats.finalMajor++;
          if (refreshes.has(`${s.dir}\0${s.run}`)) stats.finalRefresh++;
          if (!readClean.has(readKeyOf(s, seq.run_order, (dir) => nearestLockfile(intelOf(W, root), root, dir)))) {
            stats.violB++;
            if (stats.examples.length < 10) stats.examples.push(`B plan ${seed}: ${s.dir} ${s.run}`);
          }
          if (cleanOf(s).some((c) => !c)) {
            stats.violA++;
            if (refreshes.has(`${s.dir}\0${s.run}`)) stats.violARefresh[s.dir === "." ? "npm" : "pnpm"]++;
            for (const x of kinds) stats.violAByKind[x] = (stats.violAByKind[x] ?? 0) + 1;
            if (stats.examples.length < 10) stats.examples.push(`A plan ${seed} [${[...kinds].join(",")}]: ${s.dir} ${s.run}`);
          }
        }
        // C: a row the first build counted, whose command no final step runs, says why (held).
        const finalRuns = new Set((seq.run_order as RunOrderStep[]).map((s) => `${s.dir}\0${s.run}`));
        const finalSets = (seq.run_order as RunOrderStep[]).flatMap((s) => versionSets(s.run).map((v) => `${s.dir}\0${v.pkg}`));
        for (const row of counted0) {
          const runs = row.commands.some((c) => finalRuns.has(`${c.dir}\0${c.run}`) || versionSets(c.run).some((v) => finalSets.includes(`${c.dir}\0${v.pkg}`)));
          if (runs) continue;
          if (!held(row)) {
            stats.violC++;
            if (stats.examples.length < 10) stats.examples.push(`C plan ${seed}: ${row.package} ${row.commands.map((c) => c.run).join(";")} ${JSON.stringify(row.reasons)}`);
          }
        }
        // D: on time, a row the gate held is one whose own step the oracle does not read clean.
        if (!late) {
          const byGate = (y: string) => y.includes(OLD_GATE_WORDS) || (y.startsWith("NOT CHECKED: what `") && /brings in was not read(?:: run_order was built again| to the end in this call|: the call's time ran out before it was,)/.test(y));
          for (const g of rows.filter((x) => x.reasons.some(byGate))) {
            stats.gateHeldOnTime++;
            if (g.commands.every((c) => cleanOf(c).every(Boolean))) {
              stats.gateHeldCleanOnTime++;
              if (stats.examples.length < 10) stats.examples.push(`D plan ${seed}: ${g.package} ${JSON.stringify(g.reasons)}`);
            }
          }
          // E: an identical second call never holds again a row this one held "to call again" (now, not "in a minute").
          const askedAgain = rows.map((x, i) => (x.reasons.some((y) => CALL_AGAIN_NOW.test(y)) ? i : -1)).filter((i) => i >= 0);
          if (askedAgain.length > 0) {
            const again = plan(seed, root);
            await oneCall(again.rows, again.W, root, deadline);
            for (const i of askedAgain)
              if (again.rows[i].reasons.some((y) => CALL_AGAIN_NOW.test(y))) {
                stats.callAgainTwice++;
                if (stats.examples.length < 10) stats.examples.push(`E plan ${seed}: ${again.rows[i].package} ${JSON.stringify(again.rows[i].reasons)}`);
              }
          }
        }
        for (const x of rows) if (x.reasons.some((y) => y.includes(OLD_GATE_WORDS))) stats.oldWords++;
        // P5, F: no row is held for an install the plan's own order prevents (a refresh after its setter, clean in that order).
        for (const refresh of refreshes.values()) {
          if (!refresh.after) continue;
          stats.refreshAfterSet++;
          const s = { dir: refresh.dir, run: `npm update ${refresh.pkg}` };
          const holder = rows.find((x) => x.package === refresh.after!.holder)!;
          if (!inOrder(refresh, s)) continue;
          stats.refreshAfterSetInOrder++;
          if (refresh.after.parentRanges.length > 0) stats.refreshAfterSetNested++;
          if (held(holder) && !late && refreshClean(refresh, s)) {
            stats.overHeld++;
            if (stats.examples.length < 10) stats.examples.push(`F plan ${seed}: ${holder.package} ${JSON.stringify(holder.reasons)}`);
          }
        }
        for (const x of rows) if (x.reasons.some((y) => / bundles its own copies of zq-inner in its tarball: this check reads the registry, not tarballs/.test(y))) stats.bundlesHeld++;
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
    if (process.env.PLAN_P3_OUT) fs.writeFileSync(process.env.PLAN_P3_OUT, JSON.stringify(stats, null, 1));
    expect(stats.examples, stats.examples.join("\n")).toEqual([]);
    expect({ violA: stats.violA, violB: stats.violB, violC: stats.violC, gateHeldCleanOnTime: stats.gateHeldCleanOnTime, callAgainTwice: stats.callAgainTwice, oldWords: stats.oldWords }).toEqual({ violA: 0, violB: 0, violC: 0, gateHeldCleanOnTime: 0, callAgainTwice: 0, oldWords: 0 });
    expect(stats.finalMajor).toBeGreaterThan(1_000);
    expect(stats.finalRefresh).toBeGreaterThan(20);
    expect(stats.bundlesHeld).toBeGreaterThan(300);
    expect(stats.overHeld).toBe(0);
    expect(stats.refreshAfterSetInOrder).toBeGreaterThan(100);
    expect(stats.refreshAfterSetNested).toBeGreaterThan(50);
    for (const k of KINDS) expect(stats.kinds[k] ?? 0, k).toBeGreaterThan(200);
    expect(stats.late).toBeGreaterThan(100);
  }, 900_000);
});

describe("R18-H: what the authors' tests let through (surviving mutants R18M05, R18M20)", () => {
  it("R18M20: a merged step with one clean spec and one that brings in an affected release is not read clean", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-a": "1.0.0", "zq-b": "1.0.0" }));
      const W: World = { deps: { "zq-a@2.0.0": {}, "zq-b@3.0.0": { "zq-bad": "^1.0.0" }, "zq-bad@1.0.0": {} }, versions: { "zq-a": ["1.0.0", "2.0.0"], "zq-b": ["1.0.0", "3.0.0"], "zq-bad": ["1.0.0"] }, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "2.0.0")] } };
      const run = "npm install zq-a@2.0.0 zq-b@3.0.0 --save-exact";
      const a = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm install zq-a@2.0.0 --save-exact" }] };
      const b = { package: "zq-b", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm install zq-b@3.0.0 --save-exact" }] };
      const step = { dir: ".", run, crosses_major: [{ package: "zq-a", from: "1.0.0", to: "2.0.0" }, { package: "zq-b", from: "1.0.0", to: "3.0.0" }], fixes: ["npm:zq-a", "npm:zq-b"] };
      const out = await withIntroducedAdvisories([a, b], [step], intelOf(W, root), Date.now() + 3_600_000);
      expect(out.readClean.has(stepKey(step))).toBe(false);
      expect(held(b)).toBe(true);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("R18M05: a row an earlier pass changed (changedBefore) builds run_order again before the gate looks", async () => {
    let built = 0;
    const s = { n: 1, dir: ".", run: "npm install zq-a@1.1.0 --save-exact", fixes: ["npm:zq-a"] };
    await checkMajorSteps([], { run_order: [s] }, { read: async () => ({ changed: false, readClean: new Set() }), rebuild: async () => (built++, { run_order: [] }), changedBefore: true });
    expect(built).toBe(1);
  });
});

describe("R18-A3: the gate's direct removal", () => {
  it("a step whose rows are all already held is taken out with no new words: the rows' own reasons are the only record", async () => {
    const s = { n: 1, dir: ".", run: "npm install zq-a@2.0.0 --save-exact", crosses_major: [{ package: "zq-a", from: "1.0.0", to: "2.0.0" }], fixes: ["npm:zq-a"] };
    const r = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: ["x is NOT a clean fix: confirm a release with dependency_check before pinning it"], commands: [{ dir: ".", run: s.run }] };
    const out = await gateMajorSteps([r], { run_order: [s] }, new Set(), { read: async () => ({ changed: false, readClean: new Set() }), rebuild: async () => ({ run_order: [s] }) });
    expect(out.run_order).toEqual([]);
    expect(r.reasons.length).toBe(1);
  });
  it("majorStepsOf ignores a crosses_major step whose command does not start with the tool (a cd or env prefix)", () => {
    const steps = [{ dir: ".", run: "NODE_ENV=x npm install zq-a@2.0.0", crosses_major: [{ package: "zq-a", from: "1", to: "2" }] }, { dir: ".", run: "corepack pnpm up zq-b@2.0.0", crosses_major: [{ package: "zq-b", from: "1", to: "2" }] }];
    expect(majorStepsOf(steps)).toEqual([]);
  });
});

const advIn = (id: string, name: string, introduced: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;
const FAR = () => Date.now() + 60_000;

/** The facts the product's releaseFacts gives: `versions` without the withdrawn releases, `latest` the dist-tag. */
interface Pkg {
  versions: string[];
  withdrawn?: string[];
  latest: string;
  deps: Record<string, Record<string, string>>;
  advisories?: AdvisoryRanges[];
}
function wsources(world: Record<string, Pkg>, asked: string[]) {
  return {
    releaseDependencies: async (n: string, v: string) => (asked.push(`deps:${n}@${v}`), world[n]?.deps[v] ?? null),
    releaseFacts: async (_e: string, n: string) => {
      asked.push(`facts:${n}`);
      const p = world[n];
      return p ? ({ versions: p.versions, withdrawn: p.withdrawn ?? [], latest: p.latest, withdrawnWhy: {}, deprecatedLatest: null } as never) : null;
    },
    packageAdvisories: async (_e: string, n: string) => (asked.push(`advisories:${n}`), world[n]?.advisories ?? []),
    versionExists: async () => true,
  };
}


describe("F2, F3: below the start the walk reads what npm installs", () => {
  it("F2: an exact pin of a prerelease is read as written, and its advisory found", async () => {
    const asked: string[] = [];
    const world: Record<string, Pkg> = {
      "zq-top": { versions: ["2.0.0"], latest: "2.0.0", deps: { "2.0.0": { "zq-pre": "1.0.0-beta.3" } } },
      "zq-pre": { versions: ["0.9.0", "1.0.0-beta.3"], latest: "0.9.0", deps: { "1.0.0-beta.3": {} }, advisories: [advIn("GHSA-zq01-aaaa-bbbb", "zq-pre", "1.0.0-beta.1", "1.0.0")] },
    };
    const out = await introducedAdvisories(walkLookups(wsources(world, asked)), new Map(), "zq-top", "2.0.0", FAR());
    // npm installs zq-pre 1.0.0-beta.3 (an exact version is taken as it is), which the advisory affects.
    expect(out).toEqual([{ name: "zq-pre", version: "1.0.0-beta.3", ids: ["GHSA-zq01-aaaa-bbbb"], by: "zq-top@2.0.0" }]);
    expect(asked).toContain("deps:zq-pre@1.0.0-beta.3");
  });

  it("F2: an exact pin of a withdrawn (deprecated) release is read as written, and its advisory found", async () => {
    const asked: string[] = [];
    const world: Record<string, Pkg> = {
      "zq-top": { versions: ["2.0.0"], latest: "2.0.0", deps: { "2.0.0": { "zq-dep": "1.0.1" } } },
      // 1.0.1 deprecated ("security fix in 1.0.2"), withdrawn by the rule: not in `versions`.
      "zq-dep": { versions: ["1.0.0", "1.0.2"], withdrawn: ["1.0.1"], latest: "1.0.2", deps: { "1.0.1": {}, "1.0.2": {} }, advisories: [advIn("GHSA-zq02-aaaa-bbbb", "zq-dep", "1.0.1", "1.0.2")] },
    };
    const out = await introducedAdvisories(walkLookups(wsources(world, asked)), new Map(), "zq-top", "2.0.0", FAR());
    expect(out).toEqual([{ name: "zq-dep", version: "1.0.1", ids: ["GHSA-zq02-aaaa-bbbb"], by: "zq-top@2.0.0" }]);
    expect(asked).toContain("deps:zq-dep@1.0.1");
  });

  it("F3, P4: a range whose `latest` is below its highest release: the walk reads both (npm installs `latest`, Yarn Berry the highest)", async () => {
    const asked: string[] = [];
    const world: Record<string, Pkg> = {
      "zq-top": { versions: ["2.0.0"], latest: "2.0.0", deps: { "2.0.0": { "zq-tag": "^1.0.0" } } },
      // 1.3.0 published under another tag; `latest` is 1.2.0, which an advisory affects.
      "zq-tag": { versions: ["1.2.0", "1.3.0"], latest: "1.2.0", deps: { "1.2.0": {}, "1.3.0": {} }, advisories: [advIn("GHSA-zq03-aaaa-bbbb", "zq-tag", "1.2.0", "1.3.0")] },
    };
    // The start of the step resolves as npm does (releaseSpecInstalls prefers `latest`)...
    expect(releaseSpecInstalls("npm", "zq-tag", "^1.0.0", world["zq-tag"] as never)).toMatchObject({ version: "1.2.0" });
    // ...and below the start the walk reads every release the range can install (P4, D2): 1.2.0 affected, 1.3.0 read too.
    const out = await introducedAdvisories(walkLookups(wsources(world, asked)), new Map(), "zq-top", "2.0.0", FAR());
    expect(out).toEqual([{ name: "zq-tag", version: "1.2.0", ids: ["GHSA-zq03-aaaa-bbbb"], by: "zq-top@2.0.0" }]);
    expect(asked).toContain("deps:zq-tag@1.2.0");
    expect(asked).toContain("deps:zq-tag@1.3.0");
  });
});

describe("F4: the lines the review's mutants found untested, and the reinstall after an override", () => {
  it("the reinstall after an override (`npm install`, marked crosses_major through the override's row) is read from what the override sets", async () => {
    // Before the fix (7947c7e): `npm install` named no release: held for good ("a reinstall"), and the override row with it.
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-t": "1.0.0" }));
      for (const [deps, clean] of [[{}, true], [{ "zq-bad": "^1.0.0" }, false]] as const) {
        const W: World = { deps: { "zq-t@2.0.0": deps, "zq-bad@1.0.0": {} }, versions: { "zq-t": ["1.0.0", "2.0.0"], "zq-bad": ["1.0.0"] }, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "2.0.0")] } };
        const holder = { package: "zq-t", ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
        recordOverrideCommands(holder, [{ format: "package-lock", dir: "." }], root, "zq-t", "2.0.0", null);
        holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
        const r = await oneCall([holder], W, root);
        expect(majorStepsOf(r.first.run_order).map((s) => s.run)).toEqual(['npm pkg set "overrides.zq-t=2.0.0"', "npm install"]);
        if (clean) {
          expect(r.sequence.run_order.map((s) => s.run)).toEqual(['npm pkg set "overrides.zq-t=2.0.0"', "npm install"]);
          expect(holder.reasons).toEqual([]);
        } else {
          expect(r.sequence.run_order).toEqual([]);
          expect(holder.reasons.join(" | ")).toMatch(/^`npm pkg set "overrides\.zq-t=2\.0\.0"` installs zq-t 2\.0\.0, which brings in .*zq-bad 1\.0\.0/);
          expect(holder.reasons.join(" | ")).toMatch(/`npm install` installs zq-t 2\.0\.0, which brings in .*zq-bad 1\.0\.0/);
        }
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("R18M15, P4: a refresh is read at every release a recorded range can install: `latest` and the highest above it", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/zq-tw": { version: "1.0.0", dependencies: { "zq-su": "^3.0.0" } }, "node_modules/zq-su": { version: "3.0.0" } } }));
      const asked: string[] = [];
      // latest is 3.1.0 (the fake's highest that is not a prerelease); 3.2.0-rc.1 is above it and "^3.0.0" does not admit it.
      const W: World = { deps: { "zq-su@3.1.0": {}, "zq-su@3.2.0": {} }, versions: { "zq-su": ["3.0.0", "3.1.0", "3.2.0"] }, advisories: {} };
      const src = sourcesOf(W, asked);
      const intel = { ...intelOf(W, root), getFixPathSources: () => ({ ...src, releaseFacts: async (e: string, n: string) => (n === "zq-su" ? (asked.push("facts:zq-su"), { versions: ["3.0.0", "3.1.0", "3.2.0"], latest: "3.1.0" }) : src.releaseFacts(e, n)) }) as never };
      const r = { package: "zq-gl", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-su" }] };
      await withIntroducedAdvisories([r], [{ dir: ".", run: "npm update zq-su", crosses_major: [{ package: "zq-gl", from: "1.0.0", to: "2.0.0" }] }], intel as never, Date.now() + 3_600_000);
      expect(asked).toContain("deps:zq-su@3.1.0");
      expect(asked).toContain("deps:zq-su@3.2.0");
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("R18M19: a step no row's own command matches (a refresh of two packages) holds the rows it serves (`fixes`)", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-a": "1.0.0", "zq-b": "1.0.0" }));
      const a = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-a" }] };
      const b = { package: "zq-b", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-b" }] };
      const s = { dir: ".", run: "npm update zq-a zq-b", crosses_major: [{ package: "zq-a", from: "1.0.0", to: "2.0.0" }], fixes: ["npm:zq-a", "npm:zq-b"] };
      expect(rowsOfStep([a, b], s)).toEqual([a, b]);
      // The lockfile records no range of either: what the refresh installs is not established, and both rows say so.
      await withIntroducedAdvisories([a, b], [s], intelOf({ deps: {}, versions: { "zq-a": ["1.0.0"], "zq-b": ["1.0.0"] }, advisories: {} }, root), Date.now() + 3_600_000);
      for (const r of [a, b]) expect(r.reasons.join(" | ")).toMatch(/which release the refresh of zq-a installs was not established/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  describe("on an injected clock", () => {
    afterEach(() => vi.useRealTimers());
    it("R18M08: no lookup starts at the deadline itself (>=), only before it", async () => {
      vi.useFakeTimers({ toFake: ["Date"] });
      let started = 0;
      const src = { releaseDependencies: async () => (started++, {}), releaseFacts: async () => (started++, null), packageAdvisories: async () => (started++, []) };
      const at = walkLookups(src as never, 12, Date.now());
      void at.deps("zq-a", "1.0.0");
      const before = walkLookups(src as never, 12, Date.now() + 1);
      void before.deps("zq-a", "1.0.0");
      await Promise.resolve();
      expect(started).toBe(1);
    });
  });
});

describe("F5, P4: the words' pick per package manager, as measured (npm: `latest` unless deprecated; pnpm and Yarn classic: `latest` also when deprecated; Yarn Berry: the highest not deprecated)", () => {
  const facts = { versions: ["1.0.0", "1.3.9", "2.0.0", "3.0.2"], withdrawn: ["3.0.3"], latest: "1.3.9" } as never;
  it("a range that admits `latest` and releases above it", () => {
    expect(releaseSpecInstalls("npm", "zq-acc", ">=1.3.0", facts)).toMatchObject({ version: "1.3.9" });
    expect(releaseSpecInstalls("berry", "zq-acc", ">=1.3.0", facts)).toMatchObject({ version: "3.0.2" });
    expect(releaseSpecInstalls("pnpm", "zq-acc", ">=1.3.0", facts)).toMatchObject({ version: "1.3.9" });
    // Review 20 and P4 (q "*", measured): a deprecated `latest`: npm 2.0.3, pnpm 1.5.1, Yarn classic 1.5.1, Yarn Berry 2.0.3.
    const q = { versions: ["1.0.0", "1.5.1", "2.0.3"], latest: "1.5.1", lineNotices: { "1.5.1": "deprecated" } } as never;
    expect(["npm", "pnpm", "classic", "berry"].map((r) => (releaseSpecInstalls(r as "npm", "zq-q", "*", q) as { version: string }).version)).toEqual(["2.0.3", "1.5.1", "1.5.1", "2.0.3"]);
    // P4 (@types/node-fetch "^3.0.0", measured): `latest` 2.6.13 not admitted, 3.0.3 deprecated: npm, pnpm and Berry 3.0.2, Yarn classic 3.0.3.
    const nf = { versions: ["2.6.13", "3.0.0", "3.0.2", "3.0.3"], latest: "2.6.13", lineNotices: { "3.0.3": "deprecated" } } as never;
    expect(["npm", "pnpm", "classic", "berry"].map((r) => (releaseSpecInstalls(r as "npm", "zq-nf", "^3.0.0", nf) as { version: string }).version)).toEqual(["3.0.2", "3.0.2", "3.0.3", "3.0.2"]);
    expect(releaseSpecInstalls("npm", "zq-acc", "3.0.3", facts)).toMatchObject({ version: "3.0.3" });
    expect(releaseSpecInstalls("berry", "zq-acc", "3.0.3", facts)).toMatchObject({ version: "3.0.3" });
  });
  it("the plan's own words: `yarn upgrade` is Yarn classic's (npm's pick), `yarn up` Berry's, `yarn add` either (a release only where they agree)", async () => {
    const { readRangeCommand } = await import("../tools/upgrade-planner-installs.js");
    expect(readRangeCommand('yarn upgrade "zq-acc@^1.3.0"')).toMatchObject({ tool: "yarn", yarn: "classic" });
    expect(readRangeCommand('yarn up "zq-acc@^1.3.0"')).toMatchObject({ tool: "yarn", yarn: "berry" });
    expect(readRangeCommand('yarn add "zq-acc@^1.3.0"')?.yarn).toBeUndefined();
    const { rangeCommandInstalls } = await import("../tools/upgrade-planner-installs.js");
    const tagged = { versions: ["1.3.9", "1.4.0"], latest: "1.3.9" } as never;
    expect(rangeCommandInstalls('yarn upgrade "zq-acc@^1.3.0"', tagged)).toMatchObject({ version: "1.3.9" });
    expect(rangeCommandInstalls('yarn up "zq-acc@^1.3.0"', tagged)).toMatchObject({ version: "1.4.0" });
    expect(rangeCommandInstalls('pnpm up "zq-acc@^1.3.0"', tagged)).toMatchObject({ version: "1.3.9" });
    expect(rangeCommandInstalls('yarn add "zq-acc@^1.3.0"', tagged)).toEqual({ unknown: "Yarn classic installs 1.3.9 for it and Yarn Berry 1.4.0, and which Yarn this project uses was not read here" });
    expect(rangeCommandInstalls('yarn add "zq-acc@^1.3.0"', { versions: ["1.3.9"], latest: "1.3.9" } as never)).toMatchObject({ version: "1.3.9" });
  });
});

describe("the gate's words and whom it holds (P3)", () => {
  const stepOf = (run: string, pkg: string) => ({ n: 1, dir: ".", run, crosses_major: [{ package: pkg, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:${pkg}`] });
  const rowOf = (pkg: string, run: string) => ({ package: pkg, ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run }] });
  it("it holds only the rows whose own command is the step: a row that needs a lower release keeps it", async () => {
    const a = rowOf("zq-x", "npm install zq-x@2.1.0 --save-exact");
    const b = rowOf("zq-x", "npm install zq-x@2.3.0 --save-exact");
    const out = await gateMajorSteps([a, b], { run_order: [stepOf(b.commands[0].run, "zq-x")] }, new Set(), {
      read: async () => ({ changed: false, readClean: new Set() }),
      rebuild: async () => ({ run_order: [] }),
    });
    expect(out.run_order).toEqual([]);
    expect(held(b)).toBe(true);
    expect(held(a)).toBe(false);
  });
  it("with no time left the gate reads nothing: the step is held for the call's time at once, run_order is built once more, and what that brings in is held and taken out (P4, D3)", async () => {
    // Before P4 (7559e59): with no time left the gate still read and built run_order again, round after round, up to 12 times.
    let i = 0;
    let reads = 0;
    const rows = Array.from({ length: 20 }, (_, k) => rowOf(`zq-r${k + 1}`, `npm install zq-r${k + 1}@2.0.0 --save-exact`));
    const next = () => (i++, { run_order: [stepOf(`npm install zq-r${i}@2.0.0 --save-exact`, `zq-r${i}`)] });
    const out = await gateMajorSteps(rows, next(), new Set(), { read: async () => (reads++, { changed: true, readClean: new Set<string>() }), rebuild: async () => next(), timeLeft: () => false });
    expect(reads).toBe(0);
    expect(i).toBe(2);
    expect(out.run_order).toEqual([]);
    for (const k of [0, 1]) expect(rows[k].reasons[0]).toMatch(new RegExp(`^NOT CHECKED: what \`npm install zq-r${k + 1}@2\\.0\\.0 --save-exact\` brings in was not read: the call's time ran out before it was, .*\\(call upgrade_planner again: the lookups made so far are kept\\)`));
    expect(rows.slice(2).every((r) => r.reasons.length === 0)).toBe(true);
  });
  it("resolverOf: npm, pnpm and Yarn classic each their own pick (P4, measured); a Berry lockfile, Berry's", async () => {
    const { resolverOf } = await import("../tools/upgrade-planner-installs.js");
    expect([resolverOf("npm"), resolverOf("pnpm"), resolverOf("yarn"), resolverOf("yarn", true)]).toEqual(["npm", "pnpm", "classic", "berry"]);
  });
  it("P4, D2: below the start a requirement whose `latest` is below its highest is read at both, for every package manager (Bun's pick no longer 'cannot')", async () => {
    // Before the fix (7559e59): Bun's step said "cannot" (not measured); npm's, pnpm's and Yarn classic's read 1.2.0 only.
    const W: World = { deps: { "zq-top@2.0.0": { "zq-tag": "^1.0.0" }, "zq-tag@1.2.0": {}, "zq-tag@1.3.0": { "zq-new": "^1.0.0" }, "zq-new@1.0.0": {} }, versions: { "zq-tag": ["1.2.0", "1.3.0"], "zq-new": ["1.0.0"] }, advisories: { "zq-new": [advIn("GHSA-zq98-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")] }, latest: { "zq-tag": "1.2.0" } };
    expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map(), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual([{ name: "zq-new", version: "1.0.0", ids: ["GHSA-zq98-aaaa-bbbb"], by: "zq-tag@1.3.0" }]);
  });
  it("the dependents pass reads a reinstall after an override from what its rows set (it made a resolution beside it a hand edit)", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-t": "1.0.0", "zq-und": "5.20.0" }));
      const W: World = { deps: { "zq-t@2.0.0": {} }, versions: { "zq-t": ["1.0.0", "2.0.0"] }, advisories: {} };
      const holder = { package: "zq-t", ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
      recordOverrideCommands(holder, [{ format: "package-lock", dir: "." }], root, "zq-t", "2.0.0", null);
      holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
      const refresh = { package: "zq-und", ecosystem: "npm", action: "lockfile_refresh", currentVersion: "5.20.0", reasons: [] as string[] };
      recordOverrideCommands(refresh, [{ format: "package-lock", dir: "." }], root, "zq-und", "5.20.0", null);
      const steps = sequence([holder]).run_order;
      expect(majorStepsOf(steps).map((s) => s.run)).toContain("npm install");
      const { withIntroducedDependents } = await import("../tools/upgrade-plan-introduced.js");
      expect(await withIntroducedDependents([refresh, holder], steps, intelOf(W, root) as never, Date.now() + 3_600_000)).toBe(false);
      expect(refresh.reasons).toEqual([]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("addendum B: a refresh where the lockfile records no ranges (pnpm) is read from its installed parents' own ranges", () => {
  it("npm v1 (no `packages`): the parents' recorded requirements and the project's own range of a direct dependency", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", dependencies: { "zq-ex": "~4.18.0", "zq-par": "1.0.0" } }));
      fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 1, dependencies: { "zq-ex": { version: "4.18.0" }, "zq-par": { version: "1.0.0", requires: { "zq-ex": "<4.18.3 || >=5.0.0" } } } }));
      const asked: string[] = [];
      // P4, D2: each range read on its own (never one pick across them): the parent's admits `latest` 5.0.0, the project's
      // "~4.18.0" installs 4.18.3. Before (7559e59): one pick of what every range admits together, 4.18.2.
      const W: World = { deps: { "zq-ex@4.18.2": {}, "zq-ex@5.0.0": {} }, versions: { "zq-ex": ["4.17.0", "4.18.0", "4.18.2", "4.18.3", "4.21.2", "5.0.0"] }, advisories: {} };
      const r = { package: "zq-qs", ecosystem: "npm", currentVersion: "6.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-ex" }] };
      await withIntroducedAdvisories([r], [{ dir: ".", run: "npm update zq-ex", crosses_major: [{ package: "zq-qs", from: "6.0.0", to: "7.0.0" }] }], { ...intelOf(W, root), getFixPathSources: () => sourcesOf(W, asked) as never }, Date.now() + 3_600_000);
      expect(asked.filter((a) => a.startsWith("deps:zq-ex@")).sort()).toEqual(["deps:zq-ex@4.18.3", "deps:zq-ex@5.0.0"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });

  it("h3's shape: `pnpm update zq-ex --no-save`: the importer's range and a parent release's own requirement, each read at every release it can install (P4)", async () => {
    // Before the fix (7947c7e): "pnpm-lock.yaml records no range of zq-ex this check reads" (held for good).
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", dependencies: { "zq-ex": "~4.18.0", "zq-par": "1.0.0" } }));
      fs.writeFileSync(
        path.join(root, "pnpm-lock.yaml"),
        "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      zq-ex:\n        specifier: ~4.18.0\n        version: 4.18.0\n      zq-par:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  zq-ex@4.18.0:\n    resolution: {integrity: sha512-x}\n\n  zq-par@1.0.0:\n    resolution: {integrity: sha512-y}\n\nsnapshots:\n\n  zq-ex@4.18.0: {}\n\n  zq-par@1.0.0:\n    dependencies:\n      zq-ex: 4.18.0\n",
      );
      const asked: string[] = [];
      // The importer asks "~4.18.0" (4.18.x: 4.18.3), the parent "<4.18.3 || >=5.0.0" (`latest` 5.0.0): pnpm resolves each.
      const W: World = { deps: { "zq-par@1.0.0": { "zq-ex": "<4.18.3 || >=5.0.0" }, "zq-ex@4.18.2": {}, "zq-ex@4.18.3": {}, "zq-ex@5.0.0": {} }, versions: { "zq-ex": ["4.17.0", "4.18.0", "4.18.2", "4.18.3", "4.21.2", "5.0.0"], "zq-par": ["1.0.0"] }, advisories: {} };
      const intel = { getFixPathSources: () => sourcesOf(W, asked) as never, lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, "pnpm-lock.yaml") : null), getProjectRoot: () => root };
      const r = { package: "zq-qs", ecosystem: "npm", currentVersion: "6.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "pnpm update zq-ex --no-save" }] };
      const out = await withIntroducedAdvisories([r], [{ dir: ".", run: "pnpm update zq-ex --no-save", crosses_major: [{ package: "zq-qs", from: "6.0.0", to: "7.0.0" }] }], intel, Date.now() + 3_600_000);
      // The parent's own requirement read from the registry, and every release each range can install: 4.18.3 and 5.0.0.
      expect(asked).toContain("deps:zq-par@1.0.0");
      expect(asked.filter((a) => a.startsWith("deps:zq-ex@")).sort()).toEqual(["deps:zq-ex@4.18.3", "deps:zq-ex@5.0.0"]);
      expect(out.readClean.size).toBe(1);
      expect(r.reasons).toEqual([]);
      // A parent whose release does not declare it on the registry: not established, said.
      const W2: World = { ...W, deps: { ...W.deps, "zq-par@1.0.0": {} } };
      const r2 = { ...r, reasons: [] as string[] };
      await withIntroducedAdvisories([r2], [{ dir: ".", run: "pnpm update zq-ex --no-save", crosses_major: [{ package: "zq-qs", from: "6.0.0", to: "7.0.0" }] }], { ...intel, getFixPathSources: () => sourcesOf(W2) as never }, Date.now() + 3_600_000);
      expect(r2.reasons[0]).toMatch(/which release the refresh of zq-ex installs was not established \(zq-par 1\.0\.0 does not declare zq-ex on the registry\)/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});
