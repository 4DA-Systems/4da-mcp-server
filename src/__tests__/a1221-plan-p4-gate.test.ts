// SPDX-License-Identifier: Apache-2.0
// Review 20's own generator for the gate (shapes the authors' property lacked: all-dirty, deep chains past the
// rounds, ping-pong, merged clean and dirty, an override's reinstall beside a direct step), through the real
// buildRunOrder, withIntroducedAdvisories and checkMajorSteps. Lookups stubbed; every name carries zq.
// Kept in round P4 with one change: its oracle no longer exempts an advisory another held copy carries (D1 withdrew
// "new exposure only"). On 7559e59 it held as pinned (0 unread, 0 dirty, 0 dropped, 0 "call again" on time).
import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, advisoryAffects, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { stepKey, versionSets, withIntroducedAdvisories, MAX_NODES } from "../tools/upgrade-plan-introduced.js";
import { checkMajorSteps, GATE_MAX_ROUNDS } from "../tools/upgrade-plan-major-gate.js";
import { buildRunOrder, type SequencedRow, type RunOrderStep } from "../tools/upgrade-plan-sequence.js";
import { overrideCommandsOf, recordOverrideCommands } from "../tools/upgrade-plan-overrides.js";
import type { OsvVulnerability } from "../live/types.js";

const advIn = (id: string, name: string, introduced: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;
interface World {
  deps: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
}
function sourcesOf(w: World, count: { n: number }) {
  return {
    releaseDependencies: async (n: string, v: string) => (count.n++, w.deps[`${n}@${v}`] ?? null),
    releaseFacts: async (_e: string, n: string) => {
      count.n++;
      const versions = w.versions[n];
      return versions ? ({ versions, latest: [...versions].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop() ?? null } as never) : null;
    },
    packageAdvisories: async (_e: string, n: string) => (count.n++, w.advisories[n] ?? []),
    versionExists: async () => true,
  };
}
const lockV3 = (pkgs: Record<string, string>) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...Object.fromEntries(Object.entries(pkgs).map(([k, v]) => [`node_modules/${k}`, { version: v }])) } });
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held });
const CALL_AGAIN_NOW = /(?<!\b(?:then|and) )\bcall upgrade_planner again\b(?! once\b)(?! in a minute)/i;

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
function directRow(pkg: string, from: string, to: string, dir = "."): SequencedRow {
  const run = `npm install ${pkg}@${to} --save-exact`;
  return { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "upgrade_direct", reasons: [], commands: [{ dir, run }], upgradeCommands: [{ dir, command: run }] } as SequencedRow;
}
function leverRow(pkg: string, from: string, to: string, lever: string, leverFrom: string, leverTo: string, dir = "."): SequencedRow {
  const run = `npm install ${lever}@${leverTo} --save-exact`;
  return { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "upgrade_parent", reasons: [], commands: [{ dir, run }], parentUpgrades: [{ parent: lever, levers: [{ name: lever, version: leverFrom, to: leverTo, commands: [{ dir, command: run }] }] }] } as SequencedRow;
}
function tmpRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r20g-"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root" }));
  return root;
}

type Kind = "all-dirty" | "deep-chain" | "ping-pong" | "merged" | "override-mix" | "clean-direct";
const KINDS: Kind[] = ["all-dirty", "deep-chain", "ping-pong", "merged", "override-mix", "clean-direct"];

function plan(seed: number, root: string) {
  const r = rng(seed);
  const W: World = { deps: { "zq-new@1.0.0": {} }, versions: { "zq-new": ["0.9.0", "1.0.0"] }, advisories: { "zq-new": [advIn("GHSA-zq98-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")] } };
  const lock: Record<string, string> = { "zq-new": "0.9.0" };
  const rows: SequencedRow[] = [];
  const kinds = new Set<Kind>();
  const dirty = (pkg: string, v: string) => (W.deps[`${pkg}@${v}`] = { "zq-new": "^1.0.0" });
  const clean = (pkg: string, v: string) => (W.deps[`${pkg}@${v}`] = {});
  const add = (pkg: string, vs: string[]) => (W.versions[pkg] = [...new Set([...(W.versions[pkg] ?? []), ...vs])].sort((a, b) => compareVersions(a, b, "npm")));
  for (let i = 0, n = r.int(1, 4); i < n; i++) {
    const kind = r.pick(KINDS);
    kinds.add(kind);
    const p = `zq-p${i}`;
    if (kind === "all-dirty" || kind === "deep-chain") {
      // k rows move one lever to k releases of its next major; all dirty, or all but the lowest.
      const k = kind === "deep-chain" ? r.int(GATE_MAX_ROUNDS + 1, GATE_MAX_ROUNDS + 4) : r.int(2, 8);
      const lever = `zq-l${i}`;
      const ts = Array.from({ length: k }, (_, j) => `2.${j + 1}.0`);
      add(lever, ["1.0.0", ...ts]);
      lock[lever] = "1.0.0";
      ts.forEach((t, j) => {
        if (kind === "deep-chain" && j === 0) clean(lever, t);
        else dirty(lever, t);
        const own = `${p}-${j}`;
        add(own, ["1.0.0", "1.1.0"]);
        lock[own] = "1.0.0";
        rows.push(leverRow(own, "1.0.0", "1.1.0", lever, "1.0.0", t));
      });
    } else if (kind === "ping-pong") {
      // Two levers; each one's higher target is dirty and its lower clean, and rows need both.
      for (const L of [`zq-a${i}`, `zq-b${i}`]) {
        add(L, ["1.0.0", "2.1.0", "2.5.0"]);
        lock[L] = "1.0.0";
        dirty(L, "2.5.0");
        clean(L, "2.1.0");
        for (const t of ["2.1.0", "2.5.0"]) {
          const own = `${L}-own-${t}`;
          add(own, ["1.0.0", "1.1.0"]);
          lock[own] = "1.0.0";
          rows.push(leverRow(own, "1.0.0", "1.1.0", L, "1.0.0", t));
        }
      }
    } else if (kind === "merged") {
      // One row whose command sets two packages: one clean, one dirty.
      const [a, b] = [`zq-ma${i}`, `zq-mb${i}`];
      add(a, ["1.0.0", "2.0.0"]);
      add(b, ["1.0.0", "2.0.0"]);
      lock[a] = "1.0.0";
      lock[b] = "1.0.0";
      clean(a, "2.0.0");
      if (r.chance(0.5)) dirty(b, "2.0.0");
      else clean(b, "2.0.0");
      const run = `npm install ${a}@2.0.0 ${b}@2.0.0 --save-exact`;
      rows.push({ package: a, ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run }], upgradeCommands: [{ dir: ".", command: run }] } as SequencedRow);
    } else if (kind === "override-mix") {
      // An override (pkg set + reinstall) and a direct major step in the same directory.
      const o = `zq-o${i}`;
      add(o, ["1.0.0", "2.0.0"]);
      lock[o] = "1.0.0";
      if (r.chance(0.5)) dirty(o, "2.0.0");
      else clean(o, "2.0.0");
      const holder = { package: o, ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
      recordOverrideCommands(holder, [{ format: "package-lock", dir: "." }], root, o, "2.0.0", null);
      holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
      rows.push(holder);
      const d = `zq-d${i}`;
      add(d, ["1.0.0", "2.0.0"]);
      lock[d] = "1.0.0";
      if (r.chance(0.5)) dirty(d, "2.0.0");
      else clean(d, "2.0.0");
      rows.push(directRow(d, "1.0.0", "2.0.0"));
    } else {
      add(p, ["1.0.0", "2.0.0"]);
      lock[p] = "1.0.0";
      clean(p, "2.0.0");
      rows.push(directRow(p, "1.0.0", "2.0.0"));
    }
  }
  return { W, rows, lock, kinds };
}

function oracleClean(W: World, heldBy: Map<string, Set<string>>, pkg: string, spec: string): boolean {
  const vs = W.versions[pkg] ?? [];
  const admitted = vs.filter((v) => npmRangeAdmits(spec, v) === true).sort((a, b) => compareVersions(b, a, "npm"));
  const start = admitted[0];
  if (!start) return false;
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, start]];
  while (queue.length > 0) {
    const [n, v] = queue.shift()!;
    if (seen.has(`${n}@${v}`)) continue;
    if (seen.size >= MAX_NODES) return false;
    seen.add(`${n}@${v}`);
    const deps = W.deps[`${n}@${v}`];
    if (!deps) return false;
    for (const [d, range] of Object.entries(deps)) {
      if ([...(heldBy.get(d) ?? [])].some((x) => npmRangeAdmits(range, x) === true)) continue;
      const pick = (W.versions[d] ?? []).filter((x) => npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (!pick) continue;
      // P4, D1: any affected release the lockfile does not hold, whatever other copies carry.
      if ((W.advisories[d] ?? []).some((a) => advisoryAffects(a, pick, "npm"))) return false;
      queue.push([d, pick]);
    }
  }
  return true;
}

describe("R20-C: review 20's generator for the gate, 3,000 plans", () => {
  it("invariants over all-dirty, deep-chain (past the rounds), ping-pong, merged clean+dirty, override+reinstall+direct", async () => {
    const root = tmpRoot();
    const st = { plans: 0, finalMajor: 0, notReadClean: 0, oracleDirty: 0, silentlyDropped: 0, callAgainOnTime: 0, roundsHeld: 0, roundsHeldOracleClean: 0, unheldWords: 0, maxReads: 0, kinds: {} as Record<string, number>, examples: [] as string[], deepCleanOffered: 0, deepPlans: 0 };
    try {
      for (let k = 0; k < 3_000; k++) {
        const seed = 0x20200000 + k;
        const { W, rows, lock, kinds } = plan(seed, root);
        for (const x of kinds) st.kinds[x] = (st.kinds[x] ?? 0) + 1;
        st.plans++;
        fs.writeFileSync(path.join(root, "package-lock.json"), lockV3(lock));
        const count = { n: 0 };
        const intel = { getFixPathSources: () => sourcesOf(W, count) as never, lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, "package-lock.json") : null), getProjectRoot: () => root };
        const first = sequence(rows);
        let reads = 0;
        const out = await checkMajorSteps(rows, first, { read: (steps) => (reads++, withIntroducedAdvisories(rows, steps, intel, Date.now() + 3_600_000)), rebuild: async () => sequence(rows), timeLeft: () => true });
        st.maxReads = Math.max(st.maxReads, reads);
        const heldBy = new Map(Object.entries(lock).map(([n, v]) => [n, new Set([v])]));
        for (const s of out.sequence.run_order as RunOrderStep[]) {
          if (!((s.crosses_major?.length ?? 0) > 0 && /^(?:npm|pnpm|yarn|bun) /.test(s.run))) continue;
          st.finalMajor++;
          if (!out.readClean.has(stepKey(s))) {
            st.notReadClean++;
            if (st.examples.length < 12) st.examples.push(`B ${seed}: ${s.run}`);
          }
          for (const v of versionSets(s.run))
            if (!oracleClean(W, heldBy, v.pkg, v.spec)) {
              st.oracleDirty++;
              if (st.examples.length < 12) st.examples.push(`A ${seed}: ${s.run} ${v.pkg}`);
            }
        }
        // Every row the first build counted that no final step runs says why.
        const finalRuns = new Set((out.sequence.run_order as RunOrderStep[]).map((s) => `${s.dir}\0${s.run}`));
        const finalSets = new Set((out.sequence.run_order as RunOrderStep[]).flatMap((s) => versionSets(s.run).map((v) => `${s.dir}\0${v.pkg}`)));
        for (const row of new Set(first.counted)) {
          const runs = row.commands.some((c) => finalRuns.has(`${c.dir}\0${c.run}`) || versionSets(c.run).some((v) => finalSets.has(`${c.dir}\0${v.pkg}`)));
          if (!runs && !held(row)) {
            st.silentlyDropped++;
            if (st.examples.length < 12) st.examples.push(`C ${seed}: ${row.package} ${row.commands.map((c) => c.run).join(";")} ${JSON.stringify(row.reasons)}`);
          }
        }
        for (const row of rows) {
          if (row.reasons.some((y) => CALL_AGAIN_NOW.test(y))) st.callAgainOnTime++;
          if (row.reasons.some((y) => y.includes("to the end in this call"))) st.unheldWords++;
          if (row.reasons.some((y) => y.includes(`built again ${GATE_MAX_ROUNDS} times`))) {
            st.roundsHeld++;
            if (row.commands.every((c) => versionSets(c.run).every((v) => oracleClean(W, heldBy, v.pkg, v.spec)))) st.roundsHeldOracleClean++;
          }
        }
        if (kinds.has("deep-chain")) {
          st.deepPlans++;
          if ((out.sequence.run_order as RunOrderStep[]).some((s) => /zq-l\d+@2\.1\.0/.test(s.run))) st.deepCleanOffered++;
        }
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
    if (process.env.R20_GATE_OUT) fs.writeFileSync(process.env.R20_GATE_OUT, JSON.stringify(st, null, 1));
    // Pinned as found (see the review): the safety invariants hold; a deep chain's clean lowest target is held "for good".
    expect({ notReadClean: st.notReadClean, oracleDirty: st.oracleDirty, silentlyDropped: st.silentlyDropped, callAgainOnTime: st.callAgainOnTime }).toEqual({ notReadClean: 0, oracleDirty: 0, silentlyDropped: 0, callAgainOnTime: 0 });
    expect(st.finalMajor).toBeGreaterThan(1_000);
    for (const k of KINDS) expect(st.kinds[k] ?? 0, k).toBeGreaterThan(300);
  }, 900_000);
});
