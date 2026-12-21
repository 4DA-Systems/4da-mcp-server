// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner's check of what a MAJOR step of run_order brings in (upgrade-plan-introduced.ts), finding P1
 * (the lead, 2026-12-21): a major step is either read to the end or says NOT CHECKED and is held out of
 * run_order; no path leaves it in run_order with nothing said. Made-up names only (`zq`), no network.
 *
 * Before the fix (80b72ed):
 * - A pass that began with no time left skipped every major step without a word (uptime-kuma's cold call:
 *   axios 0.27.2 -> 0.34.0 stayed in run_order, nothing said).
 * - A step in a workspace member's directory was skipped without a word: `lockfileFor(<member>)` is null
 *   (the lockfile is the root's), in this pass and in withIntroducedDependents.
 * - A lockfile that did not read: the step was skipped without a word.
 * - A step run_order merged from several rows' steps (`npm install a@2.0.0 b@3.0.0 --save-exact`): only its
 *   first spec was read, and no row matched the merged command, so it was skipped without a word.
 * - With the server's lookups off, the pass returned at once: every major step stayed in run_order, nothing said.
 * - A step that sets a package no row names (pnpm's declaration of a peer, `pnpm add -D "x@^2.0.0"`) was not
 *   a major step: its old version was looked for only in the rows.
 * - Override steps (`npm pkg set "overrides.x=2.0.0"`, the pnpm and Yarn forms) were not read as setting a version.
 * - A lookup that failed, or that a rate limit refused, said "the call's time ran out, or a release could not be
 *   read" and to call again at once; the two causes are now told apart, and the second says to wait a minute.
 * - The walk awaited one request at a time; it now asks ahead (WALK_CONCURRENCY) and reads the answers in the
 *   one-at-a-time order: the property below holds the result to the one-at-a-time walk's.
 */

import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, advisoryAffects, type AdvisoryRanges } from "../live/osv-ranges.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON, npmDirectCommand, directFix, pnpmCopyOverride } from "../live/fix-paths.js";
import { introducedAdvisories, majorStepsOf, nearestLockfile, versionSets, walkLookups, withIntroducedAdvisories, withIntroducedDependents, INTRODUCED_REASON, type Introduced, type PlanStep } from "../tools/upgrade-plan-introduced.js";
import { combineRuns } from "../tools/upgrade-plan-sequence.js";
import { recordOverrideCommands, overrideCommandsOf } from "../tools/upgrade-plan-overrides.js";
import { withOwnLockfileFlag } from "../tools/upgrade-plan-nested-lockfiles.js";
import { planCallAdvice, totals, type ProjectResult } from "../../bench/plan-exec/lib.mjs";
import { pnpmDeclareCommand } from "../tools/upgrade-planner-fixpaths.js";
import { gateReason } from "../tools/upgrade-plan-major-gate.js";
import type { OsvVulnerability } from "../live/types.js";

/** mulberry32: a seeded generator, so every run draws the same trees. */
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

const adv = (id: string, name: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;

/** A registry and OSV.dev in memory: release -> its dependencies; package -> its versions and advisories. */
interface World {
  deps: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
  /** Keys whose read fails (`deps:n@v`, `facts:n`, `advisories:n`). */
  fail: Set<string>;
  /** Names the registry does not have (its `latest` answers 404). */
  absent?: Set<string>;
}
function sourcesOf(w: World, delay: (key: string) => Promise<void> = async () => undefined, asked: string[] = []) {
  const answer = async <T>(key: string, value: T | undefined): Promise<T | null> => {
    asked.push(key);
    await delay(key);
    if (w.fail.has(key)) throw new Error(`down: ${key}`);
    return value ?? null;
  };
  return {
    releaseDependencies: (n: string, v: string) => answer(`deps:${n}@${v}`, w.deps[`${n}@${v}`]),
    releaseFacts: async (_e: string, n: string) => {
      const versions = await answer(`facts:${n}`, w.versions[n]);
      // The document's latest: its last release as listed.
      return versions ? ({ versions, latest: versions[versions.length - 1] } as never) : null;
    },
    packageAdvisories: (_e: string, n: string) => answer(`advisories:${n}`, w.advisories[n] ?? []),
    versionExists: (_e: string, n: string) => answer(`exists:${n}`, w.absent?.has(n) ? false : w.versions[n] ? true : undefined),
  };
}

// ---------------------------------------------------------------------------------------------
// The step: what it brings in, on a lockfile at the root.
// ---------------------------------------------------------------------------------------------

/** gh 6.0.0 requires hc "^2.2.0"; hc 2.2.3 requires und "^5.25.4"; und 5.29.0 is affected (cinny-desktop's shape). */
const CINNY: World = {
  deps: { "gh@6.0.0": { hc: "^2.2.0" }, "hc@2.2.3": { und: "^5.25.4" }, "und@5.29.0": {} },
  versions: { gh: ["5.1.1", "6.0.0"], hc: ["2.0.1", "2.2.3"], und: ["5.29.0", "6.0.0"] },
  advisories: { und: [adv("GHSA-2m5v-pch6-74hx", "und", "6.0.0")] },
  fail: new Set(),
};

function project(lock: string | null = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/gh": { version: "5.1.1" }, "node_modules/hc": { version: "2.0.1" } } })) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-unwalked-"));
  fs.mkdirSync(path.join(root, "packages", "a"), { recursive: true });
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", workspaces: ["packages/a"] }));
  fs.writeFileSync(path.join(root, "packages", "a", "package.json"), JSON.stringify({ name: "zq-a", dependencies: { gh: "5.1.1" } }));
  if (lock !== null) fs.writeFileSync(path.join(root, "package-lock.json"), lock);
  const intel = (w: World) => ({
    getFixPathSources: () => sourcesOf(w) as never,
    // Only the root holds a lockfile, as npm, pnpm and Yarn workspaces do.
    lockfileFor: (dir: string) => (lock !== null && path.resolve(dir) === path.resolve(root) ? path.join(root, "package-lock.json") : null),
    getProjectRoot: () => root,
  });
  return { root, intel, done: () => fs.rmSync(root, { recursive: true, force: true }) };
}
const row = (dir: string, run: string, pkg = "gh", from = "5.1.1") => ({ package: pkg, ecosystem: "npm", currentVersion: from, reasons: [] as string[], commands: [{ dir, run }] });
/** A step of run_order the sequence marks as crossing a major (R1: the pass reads exactly these). */
const step = (dir: string, run: string, pkg = "gh", from = "5.1.1", to = "6.0.0"): PlanStep => ({ dir, run, crosses_major: [{ package: pkg, from, to }] });
const FAR = () => Date.now() + 60_000;

describe("no major step is passed over with nothing said", () => {
  it("a pass with no time left: every major step says NOT CHECKED for time, and is held", async () => {
    const p = project();
    try {
      const r = row(".", "npm install gh@6.0.0 --save-exact");
      expect((await withIntroducedAdvisories([r], [step(".", r.commands[0].run)], p.intel(CINNY), Date.now() - 1)).changed).toBe(true);
      // No lookup starts after the deadline (R6): even which release the spec installs is not read.
      expect(r.reasons).toEqual([
        "NOT CHECKED: what `npm install gh@6.0.0 --save-exact` brings in was not read (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)",
      ]);
      expect(HELD_UNCLEAN_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      p.done();
    }
  });

  it("a lookup that failed (or that a rate limit refused) says to call again in a minute; one the deadline cut says the time ran out", async () => {
    const p = project();
    try {
      const failed = row(".", "npm install gh@6.0.0 --save-exact");
      await withIntroducedAdvisories([failed], [step(".", failed.commands[0].run)], p.intel({ ...CINNY, fail: new Set(["facts:und"]) }), FAR());
      expect(failed.reasons).toEqual([
        "NOT CHECKED: what `npm install gh@6.0.0 --save-exact` brings in below gh 6.0.0 was not read in full (a release could not be read: a registry or OSV.dev lookup failed or was refused by this server's rate limit), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again in a minute: the lookups made so far are kept)",
      ]);
      // A release's requirements (deps) or a requirement's releases (facts) that never answer: the deadline cuts the
      // read, whatever the machine's speed.
      const cuts: string[] = [];
      for (const key of ["deps:hc@2.2.3", "facts:und"]) {
        const cut = row(".", "npm install gh@6.0.0 --save-exact");
        const never = { ...p.intel(CINNY), getFixPathSources: () => sourcesOf(CINNY, (k) => (k === key ? new Promise<void>(() => undefined) : Promise.resolve())) as never };
        await withIntroducedAdvisories([cut], [step(".", cut.commands[0].run)], never as never, Date.now() + 30);
        expect(cut.reasons[0], key).toContain("(the call's time ran out before it was)");
        cuts.push(...cut.reasons);
      }
      for (const x of [...failed.reasons, ...cuts]) expect(HELD_UNCLEAN_REASON.test(x)).toBe(true);
    } finally {
      p.done();
    }
  });

  it("a workspace member's step is read against the root's lockfile: the cinny-desktop shape is caught", async () => {
    const p = project();
    try {
      expect(nearestLockfile(p.intel(CINNY), p.root, "packages/a")).toBe(path.join(p.root, "package-lock.json"));
      const r = row("packages/a", "npm install gh@6.0.0 --save-exact");
      expect((await withIntroducedAdvisories([r], [step("packages/a", r.commands[0].run)], p.intel(CINNY), FAR())).changed).toBe(true);
      expect(r.reasons.join(" | ")).toMatch(/^`npm install gh@6\.0\.0 --save-exact` in packages\/a installs gh 6\.0\.0, which brings in releases that advisories affect and that this project does not hold now: und 5\.29\.0 \(GHSA-2m5v-pch6-74hx; required by hc 2\.2\.3\)/);
      expect(HELD_UNCLEAN_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      p.done();
    }
  });

  it("a lockfile that does not read: NOT CHECKED, saying which and why", async () => {
    const p = project("{ not json");
    try {
      const r = row(".", "npm install gh@6.0.0 --save-exact");
      await withIntroducedAdvisories([r], [step(".", r.commands[0].run)], p.intel(CINNY), FAR());
      expect(r.reasons).toEqual([
        "NOT CHECKED: what `npm install gh@6.0.0 --save-exact` brings in was not read: package-lock.json could not be read (it does not parse, or names no package), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again once it reads). The step is left out of run_order",
      ]);
      expect(HELD_UNCLEAN_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      p.done();
    }
  });

  it("no lockfile in the step's directory or above it: NOT CHECKED, saying so", async () => {
    const p = project(null);
    try {
      const r = row("packages/a", "npm install gh@6.0.0 --save-exact");
      await withIntroducedAdvisories([r], [step("packages/a", r.commands[0].run)], p.intel(CINNY), FAR());
      expect(r.reasons[0]).toMatch(/^NOT CHECKED: what `npm install gh@6\.0\.0 --save-exact` in packages\/a brings in was not read: no npm, pnpm, Yarn or Bun lockfile was found in packages\/a or above it/);
      expect(HELD_UNCLEAN_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      p.done();
    }
  });

  it("a step run_order merged from two rows' steps: both packages are read, and each row is held for what its package brings in", async () => {
    const p = project(JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/gh": { version: "5.1.1" }, "node_modules/hc": { version: "2.0.1" }, "node_modules/zq-two": { version: "1.0.0" } } }));
    try {
      const w: World = { ...CINNY, deps: { ...CINNY.deps, "zq-two@3.0.0": { und: "^5.0.0" } }, versions: { ...CINNY.versions, "zq-two": ["1.0.0", "3.0.0"] } };
      const a = row(".", "npm install gh@6.0.0 --save-exact");
      const b = row(".", "npm install zq-two@3.0.0 --save-exact", "zq-two", "1.0.0");
      const merged = combineRuns([a.commands[0].run, b.commands[0].run])!;
      expect(merged).toBe("npm install gh@6.0.0 zq-two@3.0.0 --save-exact");
      await withIntroducedAdvisories([a, b], [step(".", merged)], p.intel(w), FAR());
      expect(a.reasons.join(" | ")).toMatch(/installs gh 6\.0\.0, which brings in .*und 5\.29\.0/);
      expect(b.reasons.join(" | ")).toMatch(/installs zq-two 3\.0\.0, which brings in .*und 5\.29\.0/);
    } finally {
      p.done();
    }
  });

  it("with the server's lookups off: NOT CHECKED, held (it was skipped with nothing said)", async () => {
    const p = project();
    try {
      const r = row(".", "npm install gh@6.0.0 --save-exact");
      const off = { ...p.intel(CINNY), getFixPathSources: () => null };
      await withIntroducedAdvisories([r], [step(".", r.commands[0].run)], off as never, FAR());
      expect(r.reasons[0]).toMatch(/^NOT CHECKED: what `npm install gh@6\.0\.0 --save-exact` brings in was not read: this server's registry and OSV\.dev lookups are off/);
      expect(HELD_UNCLEAN_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      p.done();
    }
  });

  it("the steps read are exactly the npm-family steps the sequence marks crosses_major (R1), whatever package of them crosses", () => {
    const marked = step(".", pnpmDeclareCommand("devDependencies", "gh", "6.0.0"));
    const lever = { dir: ".", run: "npm install zq-ntlm@1.3.1 --save-exact", crosses_major: [{ package: "zq-ax", from: "0.21.4", to: "0.34.0" }] };
    const inMajor = { dir: ".", run: "npm install zq-a@1.4.0 --save-exact" };
    const cargo = { dir: ".", run: "cargo update -p zq-c@1.0.0 --precise 2.0.0", crosses_major: [{ package: "zq-c", from: "1.0.0", to: "2.0.0" }] };
    expect(majorStepsOf([marked, lever, inMajor, cargo])).toEqual([marked, lever]);
  });

  it("withIntroducedDependents: a resolution in a member meets the member's major step (the root's lockfile)", async () => {
    const p = project();
    try {
      const r = { package: "und", ecosystem: "npm", action: "lockfile_refresh", currentVersion: "5.20.0", reasons: [] as string[] };
      recordOverrideCommands(r, [{ format: "package-lock", dir: "packages/a" }], p.root, "und", "5.20.0", null);
      expect(overrideCommandsOf(r).map((c) => c.command)).toContain('npm pkg set "overrides.und=5.20.0"');
      const major = row("packages/a", "npm install gh@6.0.0 --save-exact");
      expect(await withIntroducedDependents([r, major], [step("packages/a", major.commands[0].run)], p.intel(CINNY), FAR())).toBe(true);
      expect(r.reasons.find((x) => INTRODUCED_REASON.test(x))).toMatch(/hc 2\.2\.3 requires und "\^5\.25\.4", which 5\.20\.0 is outside/);
    } finally {
      p.done();
    }
  });
});

// ---------------------------------------------------------------------------------------------
// The walk asks ahead and reads in order: the property against the one-at-a-time walk.
// ---------------------------------------------------------------------------------------------

/**
 * The one-at-a-time walk, the model: one request awaited at a time. Written from the rules, not from the
 * walk's code: a release required twice is read once and counted once (R6); an `npm:` alias is followed to
 * its target; a git, tarball, file, link or workspace source, a dist-tag other than latest or a range that
 * cannot be judged is "cannot", a name the registry does not have "absent" (R4); a prerelease is never picked.
 */
type ModelView = Introduced[] | "unknown" | "too_large" | "cannot" | "absent";
const ELSEWHERE = /^(?:github:|git\+|git:|https?:|file:|link:|workspace:)/;
async function sequentialWalk(w: World, held: Map<string, Set<string>>, pkg: string, version: string, max = 80, asked: string[] = []): Promise<ModelView> {
  const src = sourcesOf(w, undefined, asked);
  const found: Introduced[] = [];
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  while (queue.length > 0) {
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    if (seen.has(key)) continue;
    if (seen.size >= max) return "too_large";
    seen.add(key);
    const deps = await src.releaseDependencies(n, v).catch(() => null);
    if (deps === null) return "unknown";
    for (const [d, written] of Object.entries(deps)) {
      const alias = /^npm:(@?[^@]+)@(.+)$/.exec(written);
      const [name, range] = alias ? [alias[1], alias[2]] : [d, written];
      if ([...(held.get(d) ?? [])].some((x) => npmRangeAdmits(range, x) === true)) continue;
      if (ELSEWHERE.test(range)) return "cannot";
      const [facts, listed] = await Promise.all([src.releaseFacts("npm", name).catch(() => null), src.packageAdvisories("npm", name).catch(() => null)]);
      if (!facts) return (await src.versionExists("npm", name).catch(() => null)) === false ? "absent" : "unknown";
      if (!listed) return "unknown";
      const { versions, latest } = facts as { versions: string[]; latest: string };
      let pick: string | undefined;
      if (range === "latest") pick = latest;
      else {
        if (versions.some((x) => npmRangeAdmits(range, x) === null)) return "cannot";
        // npm's pick (P3): `latest` when the range admits it, else the highest it admits (npm's own prerelease rule).
        const admitted = versions.filter((x) => npmRangeAdmits(range, x) === true);
        pick = admitted.includes(latest) ? latest : admitted.sort((a, b) => compareVersions(b, a, "npm"))[0];
      }
      if (!pick) continue;
      const ids = [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, pick!, "npm")).map((a) => a.id))].sort();
      if (ids.length > 0 && !found.some((f) => f.name === name && f.version === pick)) found.push({ name, version: pick, ids, by: key });
      queue.push([name, pick]);
    }
  }
  return found;
}

function randomWorld(r: ReturnType<typeof rng>): { w: World; held: Map<string, Set<string>> } {
  const names = Array.from({ length: r.int(3, 40) }, (_, i) => `zq-p${i}`);
  const w: World = { deps: {}, versions: {}, advisories: {}, fail: new Set(), absent: new Set() };
  for (const n of names) {
    const vs = [...new Set(Array.from({ length: r.int(1, 4) }, () => `${r.int(1, 3)}.${r.int(0, 3)}.${r.int(0, 3)}${r.chance(0.05) ? "-rc.1" : ""}`))];
    w.versions[n] = vs;
    for (const v of vs) {
      const deps: Record<string, string> = {};
      for (let k = 0, nd = r.int(0, 4); k < nd; k++) {
        const d = r.pick(names);
        // Mostly registry ranges; now and then an alias, "latest", a source that is not the registry, a dist-tag.
        deps[r.chance(0.04) ? `${d}-alias` : d] = r.chance(0.97)
          ? r.pick(["^1.0.0", "^2.0.0", "^3.0.0", "~2.1.0", "*", ">=9.0.0", "^1.0.0-rc.0 || ^2.0.0"])
          : r.pick([`npm:${d}@^2.0.0`, "latest", "github:zq/zq-g#v1", "file:../zq-local", "workspace:*", "next"]);
      }
      w.deps[`${n}@${v}`] = deps;
      if (r.chance(0.03)) w.fail.add(`deps:${n}@${v}`);
    }
    if (r.chance(0.3)) w.advisories[n] = [adv(`GHSA-zq${names.indexOf(n)}-aaaa-bbbb`, n, `${r.int(1, 3)}.${r.int(0, 3)}.0`)];
    if (r.chance(0.02)) w.fail.add(`facts:${n}`);
    if (r.chance(0.02)) w.fail.add(`advisories:${n}`);
  }
  // Names the registry does not have: required, and never listed.
  for (const n of names) if (r.chance(0.02)) {
    delete w.versions[n];
    w.absent!.add(n);
  }
  for (const k of Object.keys(w.deps)) if (!w.versions[k.slice(0, k.lastIndexOf("@"))]) delete w.deps[k];
  const held = new Map<string, Set<string>>();
  for (const n of names) if (w.versions[n] && r.chance(0.3)) held.set(n, new Set([r.pick(w.versions[n])]));
  return { w, held };
}

describe("the walk's result is the one-at-a-time walk's, whatever order the answers arrive in", () => {
  it("1,500 random trees, seeded, answers delayed at random (no clock: turns of the event loop), some failing", async () => {
    const r = rng(20261221);
    const counts: Record<string, number> = {};
    let asked = 0;
    let beyond = 0;
    for (let k = 0; k < 1_500; k++) {
      const { w, held } = randomWorld(r);
      if (Object.keys(w.deps).length === 0) continue;
      const root = r.pick(Object.keys(w.deps));
      const [pkg, version] = [root.slice(0, root.lastIndexOf("@")), root.slice(root.lastIndexOf("@") + 1)];
      const max = r.pick([80, 80, 6, 12, 4, 3]);
      const modelAsked: string[] = [];
      const want = await sequentialWalk(w, held, pkg, version, max, modelAsked);
      const delays = new Map<string, number>();
      const delay = async (key: string) => {
        if (!delays.has(key)) delays.set(key, r.int(0, 6));
        for (let t = 0; t < delays.get(key)!; t++) await new Promise((res) => setImmediate(res));
      };
      const seen: string[] = [];
      const lookups = walkLookups(sourcesOf(w, delay, seen) as never, r.int(1, 8));
      // A deadline an hour away: never reached (the answers take turns of the event loop, not time).
      const got = await introducedAdvisories(lookups, held, pkg, version, Date.now() + 3_600_000, max);
      const view = Array.isArray(got) ? got : got === "too_large" ? "too_large" : "cannot" in got ? "cannot" : "absent" in got ? "absent" : "unknown";
      expect(view, `tree ${k}`).toEqual(want);
      // Each request at most once per walk.
      expect(new Set(seen).size, `tree ${k}`).toBe(seen.length);
      // A walk that finished asked for exactly what the one-at-a-time walk asked for: asking ahead adds a request
      // only when the walk stops early (a failed read, or the size limit), for releases still queued.
      if (Array.isArray(want)) expect(new Set(seen), `tree ${k}`).toEqual(new Set(modelAsked));
      beyond += seen.filter((x) => !modelAsked.includes(x)).length;
      asked += seen.length;
      const kind = Array.isArray(want) ? (want.length > 0 ? "found" : "clean") : want;
      counts[kind] = (counts[kind] ?? 0) + 1;
    }
    for (const kind of ["found", "clean", "unknown", "too_large", "cannot", "absent"]) expect(counts[kind] ?? 0, kind).toBeGreaterThanOrEqual(25);
    expect(asked).toBeGreaterThan(0);
    if (process.env.PLAN_WALK_OUT) fs.writeFileSync(process.env.PLAN_WALK_OUT, JSON.stringify({ trees: 1_500, ...counts, requests: asked, beyondTheModel: beyond }));
  });

  it("asks ahead: what a queued release requires is asked for while the walk still waits on an earlier answer", async () => {
    const w: World = {
      deps: { "zq-root@1.0.0": { "zq-a": "^1.0.0", "zq-b": "^1.0.0" }, "zq-a@1.0.0": { "zq-x": "^1.0.0" }, "zq-b@1.0.0": {}, "zq-x@1.0.0": {} },
      versions: { "zq-a": ["1.0.0"], "zq-b": ["1.0.0"], "zq-x": ["1.0.0"] },
      advisories: {},
      fail: new Set(),
    };
    let open: () => void = () => undefined;
    const gate = new Promise<void>((res) => (open = res));
    const asked: string[] = [];
    const walk = introducedAdvisories(walkLookups(sourcesOf(w, (key) => (key === "facts:zq-b" ? gate : Promise.resolve()), asked) as never), new Map(), "zq-root", "1.0.0", Date.now() + 3_600_000);
    for (let t = 0; t < 50; t++) await new Promise((res) => setImmediate(res));
    // The walk is still on zq-root's second requirement (zq-b): zq-a 1.0.0's requirement zq-x is already asked for.
    expect(asked).toEqual(expect.arrayContaining(["deps:zq-a@1.0.0", "facts:zq-x", "advisories:zq-x"]));
    open();
    expect(await walk).toEqual([]);
  });

  it("never more than the bound in flight, and the bound is reached: a release's requirements are asked for together", async () => {
    const names = Array.from({ length: 10 }, (_, i) => `zq-w${i}`);
    const w: World = {
      deps: { "zq-root@1.0.0": Object.fromEntries(names.map((n) => [n, "^1.0.0"])), ...Object.fromEntries(names.map((n) => [`${n}@1.0.0`, {}])) },
      versions: Object.fromEntries(names.map((n) => [n, ["1.0.0"]])),
      advisories: {},
      fail: new Set(),
    };
    let running = 0;
    let most = 0;
    const delay = async () => {
      running++;
      most = Math.max(most, running);
      for (let t = 0; t < 3; t++) await new Promise((res) => setImmediate(res));
      running--;
    };
    expect(await introducedAdvisories(walkLookups(sourcesOf(w, delay) as never, 3), new Map(), "zq-root", "1.0.0", Date.now() + 3_600_000)).toEqual([]);
    expect(most).toBe(3);
  });
});

// ---------------------------------------------------------------------------------------------
// Every command form that sets a version, built from the emitters' own output.
// ---------------------------------------------------------------------------------------------

function fixtures() {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "4da-forms-"));
  const write = (rel: string, body: string) => {
    fs.mkdirSync(path.dirname(path.join(base, rel)), { recursive: true });
    fs.writeFileSync(path.join(base, rel), body);
  };
  const member = { name: "zq-m", dependencies: { "zq-a": "^1.0.0" }, devDependencies: { "zq-d": "1.0.0" }, optionalDependencies: { "zq-o": "~1.0.0" } };
  // Yarn classic and Berry workspaces: a member, and a Berry root that declares workspaces (with a peer-listed dev dependency).
  for (const [dir, lock] of [
    ["y1", "# yarn lockfile v1\n\n"],
    ["yb", "__metadata:\n  version: 8\n"],
  ] as const) {
    write(`${dir}/package.json`, JSON.stringify({ name: "zq-root", workspaces: ["m"], dependencies: { "zq-r": "^1.0.0" }, devDependencies: { "zq-p": "^1.0.0" }, peerDependencies: { "zq-p": "*" } }));
    write(`${dir}/yarn.lock`, lock);
    write(`${dir}/m/package.json`, JSON.stringify(member));
  }
  // Override targets: an npm, pnpm, Yarn and Bun project with nothing overridden yet.
  for (const f of ["npm", "pnpm", "yarn", "berry", "bun"]) write(`o-${f}/package.json`, JSON.stringify({ name: "zq-o", dependencies: { "zq-q": "^1.0.0" } }));
  write("o-pnpm/pnpm-lock.yaml", "lockfileVersion: '9.0'\n");
  write("o-pnpm/pnpm-workspace.yaml", "packages: []\n");
  return { base, done: () => fs.rmSync(base, { recursive: true, force: true }) };
}

describe("every command form the planner writes that sets a version is read as one", () => {
  it("each form, with the package moving 1.x -> 2.0.0, is a major step for its package", () => {
    const f = fixtures();
    try {
      const forms: Array<{ form: string; run: string; pkg: string }> = [];
      const cmd = (fix: unknown) => (fix as { command?: string } | null)?.command;
      const add = (form: string, run: string | null | undefined, pkg: string) => {
        expect(run, form).toBeTruthy();
        forms.push({ form, run: run!, pkg });
      };
      // fix-paths.ts npmDirectCommand: every manager, every operator, a plain and a scoped name.
      for (const manager of ["npm", "pnpm", "yarn1", "yarn-berry"] as const)
        for (const declared of ["1.0.0", "^1.0.0", "~1.0.0"]) for (const pkg of ["zq-a", "@zq/b"]) add(`npmDirectCommand ${manager} ${declared}`, npmDirectCommand(manager, declared, pkg, "2.0.0"), pkg);
      // upgrade-plan-nested-lockfiles.ts: npm in a lockfile inside a member carries --workspaces=false.
      for (const declared of ["1.0.0", "^1.0.0"]) add(`withOwnLockfileFlag npm ${declared}`, withOwnLockfileFlag(npmDirectCommand("npm", declared, "zq-a", "2.0.0")!), "zq-a");
      // fix-paths.ts directFix: `yarn workspace <m> add` (with --dev / --optional), and a Berry root's `yarn add` (with --dev).
      for (const dir of ["y1", "yb"]) {
        for (const [pkg, installed] of [
          ["zq-a", "1.0.0"],
          ["zq-d", "1.0.0"],
          ["zq-o", "1.0.0"],
        ] as const)
          add(`directFix ${dir} member ${pkg}`, cmd(directFix(path.join(f.base, dir, "m"), "npm", pkg, installed, "2.0.0")), pkg);
      }
      add("directFix berry root", cmd(directFix(path.join(f.base, "yb"), "npm", "zq-r", "1.0.0", "2.0.0")), "zq-r");
      add("directFix berry root, a peer-listed dev dependency", cmd(directFix(path.join(f.base, "yb"), "npm", "zq-p", "1.0.0", "2.0.0")), "zq-p");
      // upgrade-planner-fixpaths.ts: pnpm's declaration of a peer, in each section.
      for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) add(`pnpmDeclareCommand ${section}`, pnpmDeclareCommand(section, "zq-a", "2.0.0"), "zq-a");
      // upgrade-plan-sequence.ts combineRuns: steps of one tool and directory merged into one command.
      const singles = forms.filter((x) => !/yarn workspace|--dev|--optional|-D |-O /.test(x.run));
      for (const tool of ["npm install", "pnpm up", "yarn upgrade", "yarn up"]) {
        const same = singles.filter((x) => x.run.startsWith(`${tool} `) && !x.run.includes("--workspaces=false"));
        for (let i = 0; i + 1 < same.length; i++) {
          const merged = combineRuns([same[i].run.replace(same[i].pkg, "zq-first"), same[i + 1].run]);
          if (merged) add(`combineRuns ${tool}`, merged, same[i + 1].pkg);
        }
      }
      // upgrade-plan-overrides.ts: every lockfile format, bare and scoped to a parent.
      for (const [format, dir] of [
        ["package-lock", "o-npm"],
        ["pnpm", "o-pnpm"],
        ["yarn", "o-yarn"],
        ["yarn-berry", "o-berry"],
        ["bun", "o-bun"],
      ] as const) {
        for (const parents of [null, ["zq-q"]]) {
          const holder = { action: "override_or_replace" };
          recordOverrideCommands(holder, [{ format, dir }], f.base, "zq-t", "2.0.0", parents);
          for (const c of overrideCommandsOf(holder).filter((c) => c.command.startsWith("npm pkg set"))) add(`override ${format} ${parents ? "scoped" : "bare"}`, c.command, "zq-t");
        }
      }
      // fix-paths.ts pnpmCopyOverride: pnpm's override of one installed copy.
      add("pnpmCopyOverride", pnpmCopyOverride(path.join(f.base, "o-pnpm", "pnpm-lock.yaml"), "zq-t", "1.0.0", "2.0.0"), "zq-t");

      // Read: the pass starts a walk from every spec the step's command sets (versionSets), at the release it names.
      const table = forms.map((x) => ({ form: x.form, run: x.run, recognised: versionSets(x.run).some((v) => v.pkg === x.pkg && v.version === "2.0.0") }));
      expect(table.filter((t) => !t.recognised)).toEqual([]);
      // Every family of emitter is in the table (the census below holds the list of emitters to it).
      for (const family of ["npmDirectCommand", "withOwnLockfileFlag", "directFix", "pnpmDeclareCommand", "combineRuns", "override", "pnpmCopyOverride"]) expect(table.some((t) => t.form.startsWith(family)), family).toBe(true);
      expect(table.length).toBeGreaterThanOrEqual(50);
    } finally {
      f.done();
    }
  });

  it("a refresh and a reinstall set no version; a range is kept as written (what is read is what it installs, R3)", () => {
    for (const run of ["npm update zq-a", "pnpm update zq-a --no-save", "yarn up -R zq-a", "yarn upgrade zq-a", "npm install"]) expect(versionSets(run), run).toEqual([]);
    expect(versionSets('pnpm up "zq-a@^1.9.0"')).toEqual([{ pkg: "zq-a", version: "1.9.0", spec: "^1.9.0" }]);
    expect(versionSets('npm install "zq-my@~3.23.1"')).toEqual([{ pkg: "zq-my", version: "3.23.1", spec: "~3.23.1" }]);
    expect(versionSets("npm install zq-a@=2.0.0")).toEqual([{ pkg: "zq-a", version: "2.0.0", spec: "2.0.0" }]);
    expect(versionSets('npm pkg set "pnpm.overrides[@zq/b@1.0.0]=2.0.0" && pnpm install')).toEqual([{ pkg: "@zq/b", version: "2.0.0", spec: "2.0.0" }]);
    expect(versionSets('npm pkg set "resolutions.@zq/p/@zq/t=2.0.0" && yarn install')).toEqual([{ pkg: "@zq/t", version: "2.0.0", spec: "2.0.0" }]);
    expect(versionSets('npm pkg set "pnpm.overrides.zq-p>zq-t=^2.0.0"')).toEqual([{ pkg: "zq-t", version: "2.0.0", spec: "^2.0.0" }]);
  });

  it("census: the template sites that write an npm-family version-setting command are the emitters the table builds from", () => {
    const files = [
      "src/live/fix-paths.ts",
      ...fs
        .readdirSync("src/tools")
        .filter((f) => /^upgrade-plan/.test(f) && f.endsWith(".ts"))
        .map((f) => `src/tools/${f}`),
    ];
    const sites: string[] = [];
    for (const file of files) {
      const lines = fs.readFileSync(file, "utf-8").split("\n");
      lines.forEach((line) => {
        if (/^\s*(\*|\/\/|\/\*)/.test(line) || /startsWith\(|command === `/.test(line)) return;
        // A template that writes a command setting a version: a head, then a spec placeholder or a version after `@` or `=`.
        if (/[`"](?:npm install|pnpm up|pnpm add|yarn upgrade|yarn up|yarn add|yarn workspace|bun add) [^`]*(?:\$\{spec\}|@\^?\$\{)|[`"]npm pkg set \\?"[^`]*=\$\{/.test(line)) sites.push(`${file}:${line.trim().slice(0, 60)}`);
      });
    }
    // Each is built by an emitter in the table above. A new one fails here until the table reads it.
    expect(sites.map((s) => s.split(":")[0]).sort(), sites.join("\n")).toEqual(
      [
        // npmDirectCommand: npm (exact and ranged, one line), pnpm up, yarn upgrade, yarn up.
        ...Array(4).fill("src/live/fix-paths.ts"),
        // yarnMemberFix: Berry and classic `yarn workspace <m> add`.
        ...Array(2).fill("src/live/fix-paths.ts"),
        // pnpmCopyOverride.
        "src/live/fix-paths.ts",
        // recordOverrideCommands (Yarn classic chained, and the others).
        ...Array(2).fill("src/tools/upgrade-plan-overrides.ts"),
        // pnpmDeclareCommand.
        "src/tools/upgrade-planner-fixpaths.ts",
      ].sort(),
    );
  });
});

// ---------------------------------------------------------------------------------------------
// The plan-exec harness follows the plan's own advice, and says what it left.
// ---------------------------------------------------------------------------------------------

describe("bench/plan-exec calls the plan again as its rows say, and counts what stayed NOT CHECKED", () => {
  const plan = (...reasons: string[][]) => ({ vulnerabilityDataAvailable: true, recommendations: reasons.map((r) => ({ reasons: r })) });
  const TIME = "NOT CHECKED: what `npm install zq-a@2.0.0 --save-exact` brings in below zq-a 2.0.0 was not read in full (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)";
  const MINUTE = "NOT CHECKED: what `npm install zq-a@2.0.0 --save-exact` brings in below zq-a 2.0.0 was not read in full (a release could not be read: a registry or OSV.dev lookup failed or was refused by this server's rate limit), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again in a minute: the lookups made so far are kept)";
  it("asks again for a row that says to call again now, a minute later for one that says so, and not for one that waits on the user", () => {
    // Before (fullPlan, 80b72ed): asked again only while vulnerabilityDataAvailable was false.
    expect(planCallAdvice(plan([TIME], ["Transitive dependency: zq-b 1.0.0"]))).toEqual({ again: true, wait_ms: 0, not_checked: 1, call_again: 1 });
    expect(planCallAdvice(plan([MINUTE]))).toEqual({ again: true, wait_ms: 60_000, not_checked: 1, call_again: 1 });
    for (const waits of [
      "change pyproject.toml to \">=3.9\" (it is \">=3.8\" now) and call upgrade_planner again; or take the upgrade knowingly",
      "move the project to Yarn 3.0.0 or later (`yarn set version`), then call upgrade_planner again; this tool names no Yarn 1 command",
      "NOT CHECKED: what `npm install zq-a@2.0.0` brings in below zq-a 2.0.0 was not read in full: package-lock.json could not be read, so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again once it reads). The step is left out of run_order",
      "NOT CHECKED: ... more than 80 releases ... was NOT CHECKED (calling upgrade_planner again does not change that: the limit is the size of what the step brings in, not the call's time)",
    ])
      expect(planCallAdvice(plan([waits])).again, waits).toBe(false);
    expect(planCallAdvice({ vulnerabilityDataAvailable: false, recommendations: [] }).again).toBe(true);
    // P2: the permanent reasons ask nothing of a harness; the gate's asks for another call now.
    const permanent = "so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order";
    for (const head of [
      'NOT CHECKED: what `npm install zq-top@2.0.0 --save-exact` brings in below zq-top 2.0.0 was not read in full: zq-top 2.0.0 requires zq-g from "github:zq/zq-g#v1", which this check does not read (not a registry release, or a range or tag it cannot judge), ',
      "NOT CHECKED: what `npm install zq-top@2.0.0 --save-exact` brings in below zq-top 2.0.0 was not read in full: zq-top 2.0.0 requires zq-gone, and the registry has no package zq-gone, ",
      "NOT CHECKED: what `npm install zq-gh@6.0.0 --save-exact` brings in was not read: this check does not read bun.lockb (Bun's binary lockfile), so what it brings in could not be compared with what the project holds, and ",
      "NOT CHECKED: what `npm install` brings in was not read: the command names no release and no package this check reads (a reinstall), so what it installs is not established here, and ",
    ])
      expect(planCallAdvice(plan([head + permanent])), head).toEqual({ again: false, wait_ms: 0, not_checked: 1, call_again: 0 });
    // P3: the gate's words, each true for its cause: only the call's time asks for another call.
    const s1 = { dir: ".", run: "npm install zq-a@2.0.0 --save-exact" };
    expect(planCallAdvice(plan([gateReason(s1, "time")]))).toEqual({ again: true, wait_ms: 0, not_checked: 1, call_again: 1 });
    for (const cause of ["rounds", "unheld"] as const) expect(planCallAdvice(plan([gateReason(s1, cause)])), cause).toEqual({ again: false, wait_ms: 0, not_checked: 1, call_again: 0 });
    // P3 addendum A: what a step brings in that the project already has asks nothing, and is not NOT CHECKED.
    expect(planCallAdvice(plan(["`npm install zq-tw@2.2.0 --save-exact` installs zq-tw 2.2.0, which brings in zq-glob 7.2.3, which GHSA-c6wh-w8c3-cv3g affects as it affects the zq-glob 7.1.6 this project holds now: the step does not add an advisory this project does not have, and does not clear that one"]))).toEqual({ again: false, wait_ms: 0, not_checked: 0, call_again: 0 });
    // Addendum B: a parent's requirement that could not be read is "in a minute"; one not established, for good.
    expect(planCallAdvice(plan(["NOT CHECKED: what `pnpm update zq-ex --no-save` brings in was not read: which release the refresh of zq-ex installs was not established (zq-par 1.0.0 does not declare zq-ex on the registry), so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order"])).again).toBe(false);
  });
  it("sums the calls and the rows left NOT CHECKED over the corpus (reported, never gated)", () => {
    const project = (id: string, calls: number, left: number): ProjectResult => ({
      id,
      order_source: "run_order",
      counts: { steps: 1, steps_run: 1, steps_failed: 0, steps_refused: 0, steps_without_effect: 0, steps_lowering: 0, steps_lowering_earlier: 0 },
      advisories: { before: 10, after: 1 },
      prediction: { vulnerable_copies_before: 1, predicted_remaining: 0, remaining: 0, vulnerable_copies_after: 0 },
      plan_calls: calls,
      rows_not_checked_at_end: left,
    });
    expect(totals([project("zq-a", 2, 0), project("zq-b", 6, 3)])).toMatchObject({ plan_calls: 8, rows_not_checked_at_end: 3 });
  });
});

