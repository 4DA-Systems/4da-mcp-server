// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P2 (2026-12-21): the claim "every step run_order marks `crosses_major` is read to
 * the end, or held as NOT CHECKED" made true by structure. Review 16 found it false by two paths: the pass
 * decided "crosses a major" by a rule of its own while the sequence marks `crosses_major` by another. Made-up
 * `zq` names only, stubbed lookups, no network.
 *
 * Before the fix (79e5eba):
 * - F1: a parent upgrade inside the parent's own major that moves the row's package across one
 *   (uptime-kuma: `npm install axios-ntlm@1.3.1 --save-exact`, axios 0.21.4 -> 0.34.0, crosses_major on the
 *   step) was not a major step for the pass (the lever's own versions, 1.3.0 -> 1.3.1): never read, nothing said.
 * - F2: two copies of a package on different lines: the step moving the OLD copy across a major was not read,
 *   because another copy was already on the target's line (`from.every(...)`).
 * - F3: a ranged spec was read at its floor (`npm install "mysql2@~3.23.1"` installs 3.23.4; 3.23.1 was read).
 * - F4: an `npm:` alias, a git, tarball or file source, a dist-tag read as "nothing below it", nothing said;
 *   the alias's own name was looked up; a name the registry does not have said "call again in a minute" for ever.
 * - F5: bun.lock "could not be read ... once it reads" (it was never read here); an npm lockfile v1 read as
 *   holding nothing (every requirement "not held now"); a damaged pnpm-lock.yaml or yarn.lock read as empty.
 * - F6: exactly 80 releases with one required twice said "more than 80".
 * - F7: queued lookups kept starting after the deadline.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, advisoryAffects, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import {
  introducedAdvisories,
  majorStepsOf,
  rowsOfStep,
  stepKey,
  versionSets,
  walkLookups,
  withIntroducedAdvisories,
  withIntroducedDependents,
  INTRODUCED_REASON,
  MAX_NODES,
  type PlanStep,
} from "../tools/upgrade-plan-introduced.js";
import { checkMajorSteps, gateMajorSteps, gateReason, GATE_MAX_ROUNDS } from "../tools/upgrade-plan-major-gate.js";
import { buildRunOrder, type SequencedRow, type RunOrderStep } from "../tools/upgrade-plan-sequence.js";
import { overrideCommandsOf, recordOverrideCommands } from "../tools/upgrade-plan-overrides.js";
import type { OsvVulnerability } from "../live/types.js";

const adv = (id: string, name: string, fixed: string, maintenance = false): AdvisoryRanges => {
  const a = advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;
  return maintenance ? { ...a, maintenance: true } : a;
};

/** A registry and OSV.dev in memory. */
interface World {
  deps: Record<string, Record<string, string>>;
  versions: Record<string, string[]>;
  advisories: Record<string, AdvisoryRanges[]>;
  fail?: Set<string>;
  absent?: Set<string>;
}
function sourcesOf(w: World, asked: string[] = [], delay: (key: string) => Promise<void> = async () => undefined) {
  const answer = async <T>(key: string, value: T | undefined): Promise<T | null> => {
    asked.push(key);
    await delay(key);
    if (w.fail?.has(key)) throw new Error(`down: ${key}`);
    return value ?? null;
  };
  return {
    releaseDependencies: (n: string, v: string) => answer(`deps:${n}@${v}`, w.deps[`${n}@${v}`]),
    releaseFacts: async (_e: string, n: string) => {
      const versions = await answer(`facts:${n}`, w.versions[n]);
      return versions ? ({ versions, latest: [...versions].sort((a, b) => compareVersions(a, b, "npm")).filter((v) => !isPrereleaseVersion(v, "npm")).pop() ?? null } as never) : null;
    },
    packageAdvisories: (_e: string, n: string) => answer(`advisories:${n}`, w.advisories[n] ?? []),
    // The registry is asked for the package's `latest`: any other probe has no answer here.
    versionExists: (_e: string, n: string, v: string) => answer(`exists:${n}`, v !== "latest" ? undefined : w.absent?.has(n) ? false : w.versions[n] ? true : undefined),
  };
}

const lockV3 = (pkgs: Record<string, string>) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...Object.fromEntries(Object.entries(pkgs).map(([k, v]) => [`node_modules/${k}`, { version: v }])) } });

/** A project with one lockfile at its root (members under packages/ have none of their own). */
function project(lockName: string | null, lockBody = "") {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p2-"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root" }));
  if (lockName) fs.writeFileSync(path.join(root, lockName), lockBody);
  const intel = (w: World, asked: string[] = []) => ({
    getFixPathSources: () => sourcesOf(w, asked) as never,
    lockfileFor: (dir: string) => (lockName && path.resolve(dir) === path.resolve(root) ? path.join(root, lockName) : null),
    getProjectRoot: () => root,
  });
  return { root, intel, done: () => fs.rmSync(root, { recursive: true, force: true }) };
}
const FAR = () => Date.now() + 60_000;
const step = (dir: string, run: string, pkg: string, from: string, to: string): PlanStep => ({ dir, run, crosses_major: [{ package: pkg, from, to }] });
const npmRow = (pkg: string, from: string | null, run: string, dir = ".") => ({ package: pkg, ecosystem: "npm", currentVersion: from, reasons: [] as string[], commands: [{ dir, run }] });

/** Rows as the planner gives the sequence: a direct upgrade. */
function directRow(pkg: string, from: string, to: string, dir = ".", spec = to): SequencedRow {
  const run = spec === to ? `npm install ${pkg}@${to} --save-exact` : `npm install "${pkg}@${spec}"`;
  return { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "upgrade_direct", reasons: [], commands: [{ dir, run }], upgradeCommands: [{ dir, command: run }] } as SequencedRow;
}
/** A parent upgrade: `lever` from..to (inside its major) moves the row's own package `pkg` from..to. */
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
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held });

describe("R1: the steps read are the sequence's own crosses_major steps (F1, F2)", () => {
  it("F1: a parent upgrade inside its major that moves the row's package across one is read, and held for what it brings in", async () => {
    const f = project("package-lock.json", lockV3({ "zq-ntlm": "1.3.0", "zq-ntlm/node_modules/zq-ax": "0.21.4", "zq-fd": "4.0.0" }));
    try {
      const W: World = {
        deps: { "zq-ntlm@1.3.1": { "zq-ax": "^1.2.0" }, "zq-ax@1.22.0": { "zq-fd": "^4.0.6" }, "zq-fd@4.0.6": {} },
        versions: { "zq-ntlm": ["1.3.0", "1.3.1"], "zq-ax": ["0.21.4", "1.22.0"], "zq-fd": ["4.0.0", "4.0.6"] },
        // Introduced in 4.0.1: the zq-fd 4.0.0 the lockfile holds is not affected, so 4.0.6 brings in an advisory the project does not have (P3, A).
        advisories: { "zq-fd": [advisoryRanges({ id: "GHSA-zq01-aaaa-bbbb", aliases: [], affected: [{ package: { name: "zq-fd", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "4.0.1" }, { fixed: "5.0.0" }] }] }] } as unknown as OsvVulnerability, "zq-fd", "npm")!] },
      };
      const rows = [leverRow("zq-ax", "0.21.4", "0.34.0", "zq-ntlm", "1.3.0", "1.3.1")];
      const built = sequence(rows).run_order;
      // The sequence marks it, through the row it serves: that is the one definition the pass reads.
      expect(majorStepsOf(built).map((s) => s.run)).toEqual(["npm install zq-ntlm@1.3.1 --save-exact"]);
      const read = await withIntroducedAdvisories(rows, built, f.intel(W), FAR());
      expect(read.readClean.size).toBe(0);
      expect(rows[0].reasons.join(" | ")).toMatch(/^`npm install zq-ntlm@1\.3\.1 --save-exact` installs zq-ntlm 1\.3\.1, which brings in releases that advisories affect and that this project does not hold now: zq-fd 4\.0\.6 \(GHSA-zq01-aaaa-bbbb; required by zq-ax 1\.22\.0\)/);
      expect(sequence(rows).run_order).toEqual([]);
    } finally {
      f.done();
    }
  });

  it("F2: the step that moves the old copy across a major is read although another copy is on the target's line", async () => {
    const f = project("package-lock.json", lockV3({ "zq-nf": "1.7.3", "zq-other/node_modules/zq-nf": "2.6.1" }));
    try {
      const W: World = { deps: { "zq-nf@2.6.7": { "zq-wu": "^5.0.0" }, "zq-wu@5.0.0": {} }, versions: { "zq-nf": ["1.7.3", "2.6.1", "2.6.7"], "zq-wu": ["5.0.0"] }, advisories: { "zq-wu": [adv("GHSA-zq02-aaaa-bbbb", "zq-wu", "6.0.0")] } };
      // np2's shape: member a holds 1.7.3, member b 2.6.1; one step per member directory.
      const rows = [directRow("zq-nf", "1.7.3", "2.6.7", "packages/a"), directRow("zq-nf", "2.6.1", "2.6.7", "packages/b")];
      const built = sequence(rows).run_order;
      expect(majorStepsOf(built).map((s) => `${s.dir} ${s.run}`)).toEqual(["packages/a npm install zq-nf@2.6.7 --save-exact"]);
      await withIntroducedAdvisories(rows, built, f.intel(W), FAR());
      expect(held(rows[0])).toBe(true);
      // The other copy's step is inside its major: not read, not held.
      expect(rows[1].reasons).toEqual([]);
    } finally {
      f.done();
    }
  });

  it("0.x: a move from 0.15 to 0.25 is a major (the sequence's rule), and is read", async () => {
    const f = project("package-lock.json", lockV3({ "zq-es": "0.15.12" }));
    try {
      const asked: string[] = [];
      const W: World = { deps: { "zq-es@0.25.0": {} }, versions: { "zq-es": ["0.15.12", "0.25.0"] }, advisories: {} };
      const rows = [directRow("zq-es", "0.15.12", "0.25.0")];
      const built = sequence(rows).run_order;
      expect(majorStepsOf(built)).toHaveLength(1);
      const read = await withIntroducedAdvisories(rows, built, f.intel(W, asked), FAR());
      expect(asked).toContain("deps:zq-es@0.25.0");
      expect([...read.readClean]).toEqual([stepKey(built[0])]);
    } finally {
      f.done();
    }
  });
});

describe("R3: what is read is what the spec installs (F3)", () => {
  it("a ranged spec is read at the release it installs, not at its floor", async () => {
    const f = project("package-lock.json", lockV3({ "zq-my": "2.3.3" }));
    try {
      const W: World = { deps: { "zq-my@3.23.1": {}, "zq-my@3.23.4": { "zq-bad": "^1.0.0" }, "zq-bad@1.0.0": {} }, versions: { "zq-my": ["2.3.3", "3.23.1", "3.23.4"], "zq-bad": ["1.0.0"] }, advisories: { "zq-bad": [adv("GHSA-zq03-aaaa-bbbb", "zq-bad", "2.0.0")] } };
      const run = 'npm install "zq-my@~3.23.1"';
      const r = npmRow("zq-my", "2.3.3", run);
      const asked: string[] = [];
      await withIntroducedAdvisories([r], [step(".", run, "zq-my", "2.3.3", "3.23.1")], f.intel(W, asked), FAR());
      expect(asked).toContain("deps:zq-my@3.23.4");
      expect(asked).not.toContain("deps:zq-my@3.23.1");
      expect(r.reasons[0]).toMatch(/^`npm install "zq-my@~3\.23\.1"` installs zq-my 3\.23\.4, which brings in .*zq-bad 1\.0\.0/);
    } finally {
      f.done();
    }
  });

  it("a release the spec installs that cannot be established holds the step, saying why (permanent)", async () => {
    const f = project("package-lock.json", lockV3({ "zq-my": "2.3.3" }));
    try {
      const run = 'npm install "zq-my@~9.0.0"';
      const r = npmRow("zq-my", "2.3.3", run);
      await withIntroducedAdvisories([r], [step(".", run, "zq-my", "2.3.3", "9.0.0")], f.intel({ deps: {}, versions: { "zq-my": ["2.3.3"] }, advisories: {} }), FAR());
      expect(r.reasons[0]).toMatch(/^NOT CHECKED: what `npm install "zq-my@~9\.0\.0"` brings in was not read: which release "~9\.0\.0" of zq-my installs was not established \(no release of zq-my the registry lists matches "~9\.0\.0"\), .*calling upgrade_planner again does not change that/);
      expect(held(r)).toBe(true);
    } finally {
      f.done();
    }
  });

  it("a refresh that crosses a major is read from the release it installs: npm's pick of what every range the lockfile records admits", async () => {
    const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { "zq-tw": "^3.4.1" } }, "node_modules/zq-tw": { version: "3.4.18", dependencies: { "zq-su": "^3.35.0" } }, "node_modules/zq-su": { version: "3.35.0", dependencies: { "zq-gl": "^10.3.10" } }, "node_modules/zq-gl": { version: "10.5.0" } } });
    const f = project("package-lock.json", lock);
    try {
      const W: World = { deps: { "zq-su@3.35.1": { "zq-tg": "^0.2.11" }, "zq-tg@0.2.15": {} }, versions: { "zq-su": ["3.34.0", "3.35.0", "3.35.1"], "zq-tg": ["0.2.11", "0.2.15"] }, advisories: {} };
      const asked: string[] = [];
      const r = npmRow("zq-gl", "10.5.0", "npm update zq-su");
      const out = await withIntroducedAdvisories([r], [step(".", "npm update zq-su", "zq-gl", "10.5.0", "11.1.0")], f.intel(W, asked), FAR());
      expect(asked).toContain("deps:zq-su@3.35.1");
      expect(out.readClean.size).toBe(1);
      expect(r.reasons).toEqual([]);
      // A lockfile that records no range of the refreshed package: which release it installs is not established.
      const none = project("package-lock.json", lockV3({ "zq-su": "3.35.0" }));
      try {
        const r2 = npmRow("zq-gl", "10.5.0", "npm update zq-su");
        await withIntroducedAdvisories([r2], [step(".", "npm update zq-su", "zq-gl", "10.5.0", "11.1.0")], none.intel(W), FAR());
        expect(r2.reasons[0]).toMatch(/^NOT CHECKED: what `npm update zq-su` brings in was not read: which release the refresh of zq-su installs was not established \(package-lock\.json records no range of zq-su this check reads, and no installed parent of it was found\), .*calling upgrade_planner again does not change that/);
      } finally {
        none.done();
      }
    } finally {
      f.done();
    }
  });

  it("a refresh: each range recorded is read at every release it can install (P4: never one release across them; a range no release meets: not established); Yarn's recorded ranges are read too", async () => {
    const W: World = { deps: { "zq-su@3.35.1": {}, "zq-su@3.34.2": {} }, versions: { "zq-su": ["3.34.2", "3.35.0", "3.35.1"] }, advisories: {} };
    const lockOf = (b: string) => JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/zq-tw": { version: "3.4.18", dependencies: { "zq-su": "^3.35.0" } }, "node_modules/zq-ot": { version: "1.0.0", dependencies: { "zq-su": b } }, "node_modules/zq-su": { version: "3.34.2" } } });
    // Before (7559e59): "no one release of zq-su meets every range the lockfile records for it (^3.35.0, ~3.34.0)", held for good.
    const f = project("package-lock.json", lockOf("~3.34.0"));
    try {
      const asked: string[] = [];
      const r = npmRow("zq-gl", "10.5.0", "npm update zq-su");
      const out = await withIntroducedAdvisories([r], [step(".", "npm update zq-su", "zq-gl", "10.5.0", "11.1.0")], f.intel(W, asked), FAR());
      expect(asked.filter((a) => a.startsWith("deps:zq-su@")).sort()).toEqual(["deps:zq-su@3.34.2", "deps:zq-su@3.35.1"]);
      expect(out.readClean.size).toBe(1);
    } finally {
      f.done();
    }
    const g = project("package-lock.json", lockOf("^4.0.0"));
    try {
      const r = npmRow("zq-gl", "10.5.0", "npm update zq-su");
      await withIntroducedAdvisories([r], [step(".", "npm update zq-su", "zq-gl", "10.5.0", "11.1.0")], g.intel(W), FAR());
      expect(r.reasons[0]).toMatch(/which release the refresh of zq-su installs was not established \(no release of zq-su the registry lists matches "\^4\.0\.0", a range the lockfile records for it\)/);
    } finally {
      g.done();
    }
    const y = project("yarn.lock", '# yarn lockfile v1\n\n\nzq-su@^3.35.0:\n  version "3.35.0"\n\nzq-gl@^10.3.10:\n  version "10.5.0"\n');
    try {
      const asked: string[] = [];
      const r = npmRow("zq-gl", "10.5.0", "yarn upgrade zq-su");
      const out = await withIntroducedAdvisories([r], [step(".", "yarn upgrade zq-su", "zq-gl", "10.5.0", "11.1.0")], y.intel(W, asked), FAR());
      expect(asked).toContain("deps:zq-su@3.35.1");
      expect(out.readClean.size).toBe(1);
    } finally {
      y.done();
    }
  });

  it("a command that names no package and no release (a reinstall) held, saying so (permanent)", async () => {
    const f = project("package-lock.json", lockV3({ "zq-t": "1.0.0" }));
    try {
      const r = npmRow("zq-aj", "7.2.4", "npm install");
      await withIntroducedAdvisories([r], [step(".", "npm install", "zq-aj", "7.2.4", "8.20.0")], f.intel({ deps: {}, versions: {}, advisories: {} }), FAR());
      expect(r.reasons[0]).toMatch(/^NOT CHECKED: what `npm install` brings in was not read: the command names no release and no package this check reads \(a reinstall\)/);
    } finally {
      f.done();
    }
  });
});

describe("R4: a requirement the walk cannot follow is never 'nothing below it' (F4)", () => {
  const top = (dep: string, spec: string, extra: Partial<World> = {}): World => ({ deps: { "zq-top@2.0.0": { [dep]: spec } }, versions: { "zq-top": ["1.0.0", "2.0.0"] }, advisories: {}, ...extra });
  it("an npm: alias is followed to its target; the alias's own name is never looked up", async () => {
    const W = top("zq-al", "npm:zq-vuln@^1.0.0", { versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-vuln": ["1.0.0"] }, deps: { "zq-top@2.0.0": { "zq-al": "npm:zq-vuln@^1.0.0" }, "zq-vuln@1.0.0": {} }, advisories: { "zq-vuln": [adv("GHSA-zq04-aaaa-bbbb", "zq-vuln", "2.0.0")] } });
    const asked: string[] = [];
    expect(await introducedAdvisories(walkLookups(sourcesOf(W, asked) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual([{ name: "zq-vuln", version: "1.0.0", ids: ["GHSA-zq04-aaaa-bbbb"], by: "zq-top@2.0.0" }]);
    expect(asked.some((a) => a.endsWith(":zq-al"))).toBe(false);
    // A copy held under the alias's folder that satisfies the target's range is kept.
    expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map([["zq-al", new Set(["1.0.0"])]]), "zq-top", "2.0.0", FAR())).toEqual([]);
  });
  it("git, tarball, file, link, workspace, a dist-tag, a range that cannot be judged: cannot, naming the requirement", async () => {
    for (const spec of ["github:zq/zq-g#v1", "https://example.invalid/zq-t-1.0.0.tgz", "file:../zq-local", "link:../zq-l", "workspace:*", "next", "1.0.0 - garbage"]) {
      const W = top("zq-g", spec, { versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-g": ["1.0.0"] } });
      expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map(), "zq-top", "2.0.0", FAR()), spec).toEqual({ cannot: { name: "zq-g", spec, by: "zq-top@2.0.0" } });
    }
    // "latest" is the document's own: read.
    const latest = top("zq-g", "latest", { versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-g": ["1.0.0", "1.2.0"] }, deps: { "zq-top@2.0.0": { "zq-g": "latest" }, "zq-g@1.2.0": {} } });
    const asked: string[] = [];
    expect(await introducedAdvisories(walkLookups(sourcesOf(latest, asked) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual([]);
    expect(asked).toContain("deps:zq-g@1.2.0");
  });
  it("an unreadable range is never satisfied by a held copy: it is said, not kept", async () => {
    const W = top("zq-g", "github:zq/zq-g#v1", { versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-g": ["1.0.0"] } });
    expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map([["zq-g", new Set(["1.0.0"])]]), "zq-top", "2.0.0", FAR())).toEqual({ cannot: { name: "zq-g", spec: "github:zq/zq-g#v1", by: "zq-top@2.0.0" } });
  });
  it("a name the registry does not have: absent, the same on every call (never 'in a minute'); a failed lookup: read", async () => {
    const W = top("zq-gone", "^1.0.0", { absent: new Set(["zq-gone"]) });
    for (let call = 0; call < 2; call++) expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual({ absent: { name: "zq-gone", by: "zq-top@2.0.0" } });
    const down = top("zq-down", "^1.0.0", { versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-down": ["1.0.0"] }, fail: new Set(["facts:zq-down"]) });
    expect(await introducedAdvisories(walkLookups(sourcesOf(down) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual({ unread: "read" });
  });
  it("a git requirement is said as such without a lookup, even when its name is not on the registry", async () => {
    const W = top("zq-g", "github:zq/zq-g#v1", { absent: new Set(["zq-g"]) });
    const asked: string[] = [];
    expect(await introducedAdvisories(walkLookups(sourcesOf(W, asked) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual({ cannot: { name: "zq-g", spec: "github:zq/zq-g#v1", by: "zq-top@2.0.0" } });
    expect(asked.filter((a) => a.endsWith(":zq-g"))).toEqual([]);
  });
  it("a step whose own package the registry does not have: said, permanent", async () => {
    const f = project("package-lock.json", lockV3({ "zq-nothere": "1.0.0" }));
    try {
      const run = "npm install zq-nothere@2.0.0 --save-exact";
      const r = npmRow("zq-nothere", "1.0.0", run);
      await withIntroducedAdvisories([r], [step(".", run, "zq-nothere", "1.0.0", "2.0.0")], f.intel({ deps: {}, versions: {}, advisories: {}, absent: new Set(["zq-nothere"]) }), FAR());
      expect(r.reasons[0]).toMatch(/^NOT CHECKED: what `npm install zq-nothere@2\.0\.0 --save-exact` brings in was not read: the step names zq-nothere, and the registry has no package zq-nothere, .*calling upgrade_planner again does not change that/);
    } finally {
      f.done();
    }
  });
  it("a range whose `latest` is below its highest release: both are read for every package manager (P4, D2; npm, pnpm and Yarn classic install `latest`, Yarn Berry the highest)", async () => {
    // Before the fix (7947c7e): pnpm's and Yarn's were "not established ... npm would install 2.0.0 and pnpm can install 2.1.0" (permanent).
    // Before P4 (7559e59): npm's, pnpm's and Yarn classic's read clean from 2.0.0 alone; Yarn Berry's held for 2.1.0.
    const W: World = { deps: { "zq-pn@2.0.0": {}, "zq-pn@2.1.0": { "zq-bad": "^1.0.0" }, "zq-bad@1.0.0": {} }, versions: { "zq-pn": ["1.0.0", "2.0.0", "2.1.0"], "zq-bad": ["1.0.0"] }, advisories: { "zq-bad": [adv("GHSA-zq11-aaaa-bbbb", "zq-bad", "2.0.0")] } };
    for (const [lockName, body, run, clean] of [
      ["package-lock.json", lockV3({ "zq-pn": "1.0.0" }), 'npm install "zq-pn@^2.0.0"', false],
      ["pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  zq-pn@1.0.0:\n    resolution: {integrity: x}\n", 'pnpm up "zq-pn@^2.0.0"', false],
      ["yarn.lock", '# yarn lockfile v1\n\n\nzq-pn@^1.0.0:\n  version "1.0.0"\n', 'yarn upgrade "zq-pn@^2.0.0"', false],
      ["yarn.lock", '__metadata:\n  version: 8\n\n"zq-pn@npm:^1.0.0":\n  version: 1.0.0\n  resolution: "zq-pn@npm:1.0.0"\n', 'yarn up "zq-pn@^2.0.0"', false],
    ] as const) {
      const f = project(lockName, body);
      try {
        const src = sourcesOf(W);
        const intel = { ...f.intel(W), getFixPathSources: () => ({ ...src, releaseFacts: async (e: string, n: string) => (n === "zq-pn" ? { versions: ["1.0.0", "2.0.0", "2.1.0"], latest: "2.0.0" } : src.releaseFacts(e, n)) }) as never };
        const r = npmRow("zq-pn", "1.0.0", run);
        const out = await withIntroducedAdvisories([r], [step(".", run, "zq-pn", "1.0.0", "2.0.0")], intel as never, FAR());
        expect(out.readClean.size === 1, run).toBe(clean);
        if (!clean) expect(r.reasons, run).toEqual([expect.stringMatching(/can install zq-pn 2\.0\.0 or 2\.1\.0; if it installs zq-pn 2\.1\.0, that brings in .*zq-bad 1\.0\.0/)]);
      } finally {
        f.done();
      }
    }
  });

  it("the reasons say what holds the step, and that calling again does not change it", async () => {
    const f = project("package-lock.json", lockV3({ "zq-top": "1.0.0" }));
    try {
      const run = "npm install zq-top@2.0.0 --save-exact";
      const git = npmRow("zq-top", "1.0.0", run);
      await withIntroducedAdvisories([git], [step(".", run, "zq-top", "1.0.0", "2.0.0")], f.intel(top("zq-g", "github:zq/zq-g#v1", { versions: { "zq-top": ["1.0.0", "2.0.0"] } })), FAR());
      expect(git.reasons).toEqual([
        'NOT CHECKED: what `npm install zq-top@2.0.0 --save-exact` brings in below zq-top 2.0.0 was not read in full: zq-top 2.0.0 requires zq-g from "github:zq/zq-g#v1", which this check does not read (not a registry release, or a range or tag it cannot judge), so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order',
      ]);
      const gone = npmRow("zq-top", "1.0.0", run);
      await withIntroducedAdvisories([gone], [step(".", run, "zq-top", "1.0.0", "2.0.0")], f.intel(top("zq-gone", "^1.0.0", { absent: new Set(["zq-gone"]) })), FAR());
      expect(gone.reasons).toEqual([
        "NOT CHECKED: what `npm install zq-top@2.0.0 --save-exact` brings in below zq-top 2.0.0 was not read in full: zq-top 2.0.0 requires zq-gone, and the registry has no package zq-gone, so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order",
      ]);
      for (const x of [...git.reasons, ...gone.reasons]) expect(HELD_UNCLEAN_REASON.test(x)).toBe(true);
    } finally {
      f.done();
    }
  });
});

describe("R5: lockfiles read as they are, and true words for the ones this check does not read (F5)", () => {
  // The step brings in zq-und "^5.25.4"; the project holds zq-und 5.29.0 (affected): read, it is kept (clean); unread, it would count as brought in.
  const W: World = { deps: { "zq-gh@6.0.0": { "zq-und": "^5.25.4" }, "zq-und@5.29.0": {} }, versions: { "zq-gh": ["5.1.1", "6.0.0"], "zq-und": ["5.29.0"] }, advisories: { "zq-und": [adv("GHSA-zq06-aaaa-bbbb", "zq-und", "6.0.0")] } };
  const run = "npm install zq-gh@6.0.0 --save-exact";
  const readWith = async (lockName: string, body: string) => {
    const f = project(lockName, body);
    try {
      const r = npmRow("zq-gh", "5.1.1", run);
      const out = await withIntroducedAdvisories([r], [step(".", run, "zq-gh", "5.1.1", "6.0.0")], f.intel(W), FAR());
      return { reasons: r.reasons, clean: out.readClean.size === 1 };
    } finally {
      f.done();
    }
  };
  it("npm v3, npm v1 (the `dependencies` tree), npm-shrinkwrap.json, pnpm v9/v6/v5, Yarn classic and Berry, bun.lock: what they hold is read", async () => {
    const both = { "zq-gh": "5.1.1", "zq-und": "5.29.0" };
    for (const [name, body] of [
      ["package-lock.json", lockV3(both)],
      ["package-lock.json", JSON.stringify({ lockfileVersion: 1, dependencies: { "zq-gh": { version: "5.1.1" }, "zq-und": { version: "5.29.0" } } })],
      ["npm-shrinkwrap.json", lockV3(both)],
      ["pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  zq-gh@5.1.1:\n    resolution: {integrity: x}\n\n  zq-und@5.29.0:\n    resolution: {integrity: x}\n"],
      ["pnpm-lock.yaml", "lockfileVersion: '6.0'\n\npackages:\n\n  /zq-gh@5.1.1:\n    resolution: {integrity: x}\n\n  /zq-und@5.29.0:\n    resolution: {integrity: x}\n"],
      ["pnpm-lock.yaml", "lockfileVersion: 5.4\n\npackages:\n\n  /zq-gh/5.1.1:\n    resolution: {integrity: x}\n\n  /zq-und/5.29.0:\n    resolution: {integrity: x}\n"],
      ["yarn.lock", '# yarn lockfile v1\n\n\nzq-gh@5.1.1:\n  version "5.1.1"\n\nzq-und@^5.25.4:\n  version "5.29.0"\n'],
      ["yarn.lock", '__metadata:\n  version: 8\n\n"zq-gh@npm:5.1.1":\n  version: 5.1.1\n  resolution: "zq-gh@npm:5.1.1"\n\n"zq-und@npm:^5.25.4":\n  version: 5.29.0\n  resolution: "zq-und@npm:5.29.0"\n'],
      ["bun.lock", JSON.stringify({ lockfileVersion: 1, workspaces: { "": { name: "zq-root", dependencies: { "zq-gh": "5.1.1" } } }, packages: { "zq-gh": ["zq-gh@5.1.1", "", { dependencies: { "zq-und": "^5.25.4" } }, "sha512-x"], "zq-und": ["zq-und@5.29.0", "", {}, "sha512-y"] } })],
    ] as const) {
      const got = await readWith(name, body);
      expect(got, `${name} ${body.slice(0, 40)}`).toEqual({ reasons: [], clean: true });
    }
  });
  it("an alias's folder holds its target: a requirement of the target that the copy satisfies is kept", async () => {
    const aliased = JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/zq-gh": { version: "5.1.1" }, "node_modules/zq-al": { name: "zq-und", version: "5.29.0" } } });
    expect(await readWith("package-lock.json", aliased)).toEqual({ reasons: [], clean: true });
  });
  it("a damaged pnpm-lock.yaml or yarn.lock, or JSON that does not parse, is unreadable, not empty", async () => {
    for (const [name, body] of [
      ["pnpm-lock.yaml", "\u0000\u0001 not yaml {{{"],
      ["yarn.lock", "garbage"],
      ["package-lock.json", "{ not json"],
      ["bun.lock", "{ not json"],
    ] as const) {
      const got = await readWith(name, body);
      expect(got.reasons[0], name).toMatch(new RegExp(`^NOT CHECKED: what \`npm install zq-gh@6\\.0\\.0 --save-exact\` brings in was not read: ${name.replace(".", "\\.")} could not be read \\(it does not parse, or names no package\\)`));
    }
  });
  it("Bun's binary lockfile: this check does not read it, said as permanent", async () => {
    const f = project(null);
    try {
      fs.writeFileSync(path.join(f.root, "bun.lockb"), Buffer.from([0, 1, 2, 3]));
      const r = npmRow("zq-gh", "5.1.1", 'npm pkg set "overrides.zq-gh=6.0.0" && bun install');
      await withIntroducedAdvisories([r], [step(".", 'npm pkg set "overrides.zq-gh=6.0.0" && bun install', "zq-gh", "5.1.1", "6.0.0")], f.intel(W), FAR());
      expect(r.reasons[0]).toBe(
        "NOT CHECKED: what `npm pkg set \"overrides.zq-gh=6.0.0\" && bun install` brings in was not read: this check does not read bun.lockb (Bun's binary lockfile), so what it brings in could not be compared with what the project holds, and whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order",
      );
    } finally {
      f.done();
    }
  });
});

describe("R6: the size limit and the deadline", () => {
  it("F6: exactly MAX_NODES releases (200 since P3), one required twice, are read in full; one more is too large", async () => {
    const tree = (n: number) => {
      const names = Array.from({ length: n - 1 }, (_, i) => `zq-c${i + 1}`);
      const W: World = { deps: { "zq-root@1.0.0": Object.fromEntries(names.map((x) => [x, "^1.0.0"])) }, versions: {}, advisories: {} };
      for (const x of names) {
        W.versions[x] = ["1.0.0"];
        W.deps[`${x}@1.0.0`] = x === "zq-c1" ? { "zq-c2": "^1.0.0" } : {};
      }
      return W;
    };
    expect(MAX_NODES).toBe(200);
    expect(await introducedAdvisories(walkLookups(sourcesOf(tree(MAX_NODES)) as never), new Map(), "zq-root", "1.0.0", FAR())).toEqual([]);
    expect(await introducedAdvisories(walkLookups(sourcesOf(tree(MAX_NODES + 1)) as never), new Map(), "zq-root", "1.0.0", FAR())).toBe("too_large");
  });

  describe("on an injected clock", () => {
    afterEach(() => vi.useRealTimers());
    it("F7: no lookup starts at or after the pass's deadline; those queued then are never started", async () => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date"] });
      // zq-root requires 30 packages, asked for together; two in flight at a time, each answering 350 ms after it starts.
      const names = Array.from({ length: 30 }, (_, i) => `zq-q${i}`);
      const starts: number[] = [];
      const later = <T>(v: T) =>
        new Promise<T>((res) => {
          starts.push(Date.now());
          setTimeout(() => res(v), 350);
        });
      const src = {
        releaseDependencies: (n: string) => later(n === "zq-root" ? Object.fromEntries(names.map((x) => [x, "^1.0.0"])) : {}),
        releaseFacts: () => later({ versions: ["1.0.0"] } as never),
        packageAdvisories: () => later([] as AdvisoryRanges[]),
      };
      const start = Date.now();
      const deadline = start + 2_000;
      let ended = -1;
      const walk = introducedAdvisories(walkLookups(src as never, 2, deadline), new Map(), "zq-root", "1.0.0", deadline).then((x) => ((ended = Date.now()), x));
      await vi.advanceTimersByTimeAsync(60_000);
      expect(await walk).toEqual({ unread: "time" });
      expect(ended - start).toBeLessThanOrEqual(2_000);
      // Started before the deadline: zq-root's at 0 ms, then two at a time at 350, 700, 1,050, 1,400 and 1,750 ms; none at or after it.
      expect(starts.length).toBe(11);
      expect(starts.filter((t) => t >= deadline)).toEqual([]);
    });
  });
});

describe("what a spec brings in holds the rows whose own command is the step", () => {
  it("two copies that need two releases of the new major: the step at the higher holds only its own row; the other keeps its release, which the gate reads", async () => {
    const f = project("package-lock.json", lockV3({ "zq-x": "1.0.0", "zq-y/node_modules/zq-x": "1.0.1" }));
    try {
      const W: World = {
        deps: { "zq-x@2.1.0": {}, "zq-x@2.3.0": { "zq-bad": "^1.0.0" }, "zq-bad@1.0.0": {} },
        versions: { "zq-x": ["1.0.0", "1.0.1", "2.1.0", "2.3.0"], "zq-bad": ["1.0.0"] },
        advisories: { "zq-bad": [adv("GHSA-zq10-aaaa-bbbb", "zq-bad", "2.0.0")] },
      };
      const rows = [directRow("zq-x", "1.0.0", "2.1.0"), directRow("zq-x", "1.0.1", "2.3.0")];
      const built = sequence(rows);
      expect(built.run_order.map((s) => s.run)).toEqual(["npm install zq-x@2.3.0 --save-exact"]);
      const out = await checkMajorSteps(rows, built, { read: (steps) => withIntroducedAdvisories(rows, steps, f.intel(W), FAR()), rebuild: async () => sequence(rows) });
      expect(held(rows[1])).toBe(true);
      expect(held(rows[0])).toBe(false);
      // Built again, run_order names 2.1.0: a step the first read never saw, read by the gate, clean.
      expect(out.sequence.run_order.map((s) => s.run)).toEqual(["npm install zq-x@2.1.0 --save-exact"]);
      expect(out.readClean.has(stepKey(out.sequence.run_order[0]))).toBe(true);
    } finally {
      f.done();
    }
  });
});

describe("the review's mutants that survived (RM05, RM06, RM07, RM10, RM12, RM20)", () => {
  it("a walk whose deadline has passed says the time ran out, even with every answer already at hand (it never works past its deadline)", async () => {
    const W: World = { deps: { "zq-top@2.0.0": { "zq-m": "^1.0.0" }, "zq-m@1.0.0": {} }, versions: { "zq-m": ["1.0.0"] }, advisories: {} };
    const lookups = walkLookups(sourcesOf(W) as never);
    expect(await introducedAdvisories(lookups, new Map(), "zq-top", "2.0.0", FAR())).toEqual([]);
    expect(await introducedAdvisories(lookups, new Map(), "zq-top", "2.0.0", Date.now() - 1)).toEqual({ unread: "time" });
  });
  it("RM07, P4: a prerelease the range names is one of the releases it can install (Yarn Berry takes the highest admitted); `latest` is read too", async () => {
    // "1.0.0-rc.2 || ^0.9.0" admits 1.0.0-rc.2, the newest, and `latest` 0.9.5. Before P4 (7559e59): 0.9.5 only.
    const W: World = { deps: { "zq-top@2.0.0": { "zq-p": "1.0.0-rc.2 || ^0.9.0" }, "zq-p@0.9.5": {}, "zq-p@1.0.0-rc.2": {} }, versions: { "zq-p": ["0.9.5", "1.0.0-rc.2"] }, advisories: { "zq-p": [adv("GHSA-zq07-aaaa-bbbb", "zq-p", "1.0.0")] } };
    const asked: string[] = [];
    const got = await introducedAdvisories(walkLookups(sourcesOf(W, asked) as never), new Map(), "zq-top", "2.0.0", FAR());
    expect(got).toEqual([
      { name: "zq-p", version: "0.9.5", ids: ["GHSA-zq07-aaaa-bbbb"], by: "zq-top@2.0.0" },
      { name: "zq-p", version: "1.0.0-rc.2", ids: ["GHSA-zq07-aaaa-bbbb"], by: "zq-top@2.0.0" },
    ]);
    expect(asked).toContain("deps:zq-p@1.0.0-rc.2");
    // A prerelease the range does not name is never a candidate (npm's own range check).
    const W2: World = { ...W, deps: { "zq-top@2.0.0": { "zq-p": "^0.9.0" }, "zq-p@0.9.5": {} }, versions: { "zq-p": ["0.9.5", "0.9.6-rc.1"] } };
    const asked2: string[] = [];
    await introducedAdvisories(walkLookups(sourcesOf(W2, asked2) as never), new Map(), "zq-top", "2.0.0", FAR());
    expect(asked2).not.toContain("deps:zq-p@0.9.6-rc.1");
  });
  it("RM05: a maintenance notice is not an advisory here", async () => {
    const W: World = { deps: { "zq-top@2.0.0": { "zq-m": "^1.0.0" }, "zq-m@1.0.0": {} }, versions: { "zq-m": ["1.0.0"] }, advisories: { "zq-m": [adv("GHSA-zq08-aaaa-bbbb", "zq-m", "2.0.0", true)] } };
    expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map(), "zq-top", "2.0.0", FAR())).toEqual([]);
  });
  it("RM10: a manifest-only row (no installed version) whose command is the step is held with it", async () => {
    const f = project("package-lock.json", lockV3({ "zq-gh": "5.1.1" }));
    try {
      const W: World = { deps: { "zq-gh@6.0.0": { "zq-und": "^5.0.0" }, "zq-und@5.29.0": {} }, versions: { "zq-gh": ["5.1.1", "6.0.0"], "zq-und": ["5.29.0"] }, advisories: { "zq-und": [adv("GHSA-zq09-aaaa-bbbb", "zq-und", "6.0.0")] } };
      const run = "npm install zq-gh@6.0.0 --save-exact";
      const manifestOnly = npmRow("zq-gh", null, run);
      await withIntroducedAdvisories([manifestOnly], [step(".", run, "zq-gh", "5.1.1", "6.0.0")], f.intel(W), FAR());
      expect(held(manifestOnly)).toBe(true);
    } finally {
      f.done();
    }
  });
  it("RM20: the dependents pass is held to its deadline: a lookup that never answers makes the resolution a hand edit, in time", async () => {
    const f = project("package-lock.json", lockV3({ "zq-gh": "5.1.1", "zq-und": "5.20.0" }));
    try {
      const W: World = { deps: { "zq-gh@6.0.0": { "zq-hc": "^2.2.0" } }, versions: { "zq-gh": ["5.1.1", "6.0.0"], "zq-hc": ["2.2.3"] }, advisories: {} };
      const r = { package: "zq-und", ecosystem: "npm", action: "lockfile_refresh", currentVersion: "5.20.0", reasons: [] as string[] };
      recordOverrideCommands(r, [{ format: "package-lock", dir: "." }], f.root, "zq-und", "5.20.0", null);
      const major = npmRow("zq-gh", "5.1.1", "npm install zq-gh@6.0.0 --save-exact");
      const never = { ...f.intel(W), getFixPathSources: () => sourcesOf(W, [], (k) => (k === "deps:zq-gh@6.0.0" ? new Promise<void>(() => undefined) : Promise.resolve())) as never };
      expect(await withIntroducedDependents([r, major], [step(".", major.commands[0].run, "zq-gh", "5.1.1", "6.0.0")], never as never, Date.now() + 30)).toBe(true);
      expect(r.reasons.find((x) => INTRODUCED_REASON.test(x))).toMatch(/was not established \(more than 200 releases, the call's time ran out, or one could not be read\)/);
    } finally {
      f.done();
    }
  }, 5_000);
});

// ---------------------------------------------------------------------------------------------
// R2: the gate.
// ---------------------------------------------------------------------------------------------

describe("R2: no npm-family crosses_major step of the final run_order is outside the steps read clean", () => {
  const s1 = { n: 1, dir: ".", run: "npm install zq-a@2.0.0 --save-exact", crosses_major: [{ package: "zq-a", from: "1.0.0", to: "2.0.0" }], fixes: ["npm:zq-a"] };
  it("a step the pass never read is read now; one still not read clean is held with the gate's own reason, and run_order built again", async () => {
    const r = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: s1.run }] };
    let built = 0;
    const out = await gateMajorSteps([r], { run_order: [s1] }, new Set(), {
      read: async () => ({ changed: false, readClean: new Set() }),
      rebuild: async () => (built++, { run_order: [] }),
    });
    expect(out.run_order).toEqual([]);
    expect(r.reasons).toEqual([gateReason(s1, "unheld")]);
    for (const cause of ["unheld", "rounds", "time"] as const) expect(HELD_UNCLEAN_REASON.test(gateReason(s1, cause))).toBe(true);
    expect(built).toBe(1);
  });
  it("a step read clean in the gate stays; a step with no row to hold leaves run_order itself", async () => {
    const kept = await gateMajorSteps([], { run_order: [{ ...s1 }] }, new Set(), { read: async (steps) => ({ changed: false, readClean: new Set(steps.map(stepKey)) }), rebuild: async () => ({ run_order: [] }) });
    expect(kept.run_order.map((s) => s.run)).toEqual([s1.run]);
    const other = { n: 2, dir: ".", run: "npm install zq-b@1.2.0 --save-exact", fixes: ["npm:zq-b"] };
    const stripped = await gateMajorSteps([], { run_order: [{ ...s1 }, other] }, new Set(), { read: async () => ({ changed: false, readClean: new Set() }), rebuild: async () => ({ run_order: [] }) });
    expect(stripped.run_order.map((s) => `${s.n} ${s.run}`)).toEqual([`1 ${other.run}`]);
  });
  it("bounded: a read that always holds a step and a build that always brings in another stop reading after GATE_MAX_ROUNDS rounds; the rest are held, saying so", async () => {
    let i = 0;
    let reads = 0;
    const next = () => {
      i++;
      return { run_order: [{ n: 1, dir: ".", run: `npm install zq-r${i}@2.0.0 --save-exact`, crosses_major: [{ package: `zq-r${i}`, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:zq-r${i}`] }] };
    };
    const rows = Array.from({ length: 30 }, (_, k) => ({ package: `zq-r${k + 1}`, ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: `npm install zq-r${k + 1}@2.0.0 --save-exact` }] }));
    // The read finds each step NOT a clean fix and holds its row: run_order built again names the next.
    const read = async (steps: PlanStep[]) => {
      reads++;
      for (const st of steps) for (const r of rows) if (r.commands[0].run === st.run) r.reasons.push(`zq is NOT a clean fix: confirm a release with dependency_check before pinning it`);
      return { changed: true, readClean: new Set<string>() };
    };
    // A gate that does not stop would build run_order without end: the test fails instead of hanging.
    const rebuild = async () => {
      if (i > rows.length + 5) throw new Error("the gate does not stop");
      return next();
    };
    const out = await gateMajorSteps(rows, next(), new Set(), { read, rebuild });
    expect(out.run_order).toEqual([]);
    expect(reads).toBe(GATE_MAX_ROUNDS);
    // Rows the reads held say what the read found; the next ones are held for the rounds, never "call again".
    expect(rows[GATE_MAX_ROUNDS - 1].reasons).toEqual(["zq is NOT a clean fix: confirm a release with dependency_check before pinning it"]);
    expect(rows[GATE_MAX_ROUNDS].reasons[0]).toMatch(/^NOT CHECKED: what `npm install zq-r13@2\.0\.0 --save-exact` brings in was not read: run_order was built again 12 times in this call as the steps above it were held, and this step came in after the last read, .*\(calling upgrade_planner again does not change that/);
    expect(rows[29].reasons[0]).toMatch(/run_order was built again 12 times/);
  });
});

// ---------------------------------------------------------------------------------------------
// R2, the property over the planner's own sequence: random plans, a walk that randomly finishes clean,
// finds an affected release, fails, cannot follow a requirement, meets a name the registry does not
// have, is too large, or runs out of time; holds that change which steps are merged.
// ---------------------------------------------------------------------------------------------

/** mulberry32. */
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

type Outcome = "clean" | "found" | "fail" | "cannot" | "absent" | "too_large" | "nostart";

/** A random plan: rows the planner would give the sequence, the lockfile they come from, and a world whose walks end as drawn. */
function randomPlan(r: ReturnType<typeof rng>, root: string) {
  const W: World = { deps: {}, versions: {}, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "2.0.0")] }, fail: new Set(["facts:zq-down"]), absent: new Set(["zq-gone"]) };
  W.versions["zq-bad"] = ["1.0.0"];
  W.deps["zq-bad@1.0.0"] = {};
  W.versions["zq-down"] = ["1.0.0"];
  const wide = Array.from({ length: MAX_NODES + 1 }, (_, i) => `zq-w${i}`);
  for (const x of wide) {
    W.versions[x] = ["1.0.0"];
    W.deps[`${x}@1.0.0`] = {};
  }
  const outcomes = new Map<string, Outcome>();
  const release = (pkg: string, v: string) => {
    const o: Outcome = r.pick(["clean", "clean", "clean", "found", "fail", "cannot", "absent", "too_large", "nostart"]);
    outcomes.set(`${pkg}@${v}`, o);
    W.deps[`${pkg}@${v}`] =
      o === "found" ? { "zq-bad": "^1.0.0" } : o === "fail" ? { "zq-down": "^1.0.0" } : o === "cannot" ? { "zq-g": "github:zq/zq-g#v1" } : o === "absent" ? { "zq-gone": "^1.0.0" } : o === "too_large" ? Object.fromEntries(wide.map((x) => [x, "^1.0.0"])) : {};
    if (o === "nostart") delete W.deps[`${pkg}@${v}`];
  };
  const rows: SequencedRow[] = [];
  const lock: Record<string, string> = {};
  const dirs = [".", "packages/a", "packages/b"];
  for (let i = 0, n = r.int(1, 6); i < n; i++) {
    const pkg = `zq-p${i}`;
    const kind = r.pick(["direct", "direct", "range", "lever", "two-lines", "override", "two-targets", "pnpm"]);
    const dir = r.pick(dirs);
    const major = r.chance(0.7);
    const from = r.pick(["1.2.0", "0.15.12", "1.0.0"]);
    const to = major ? (from.startsWith("0.") ? "0.25.0" : "2.1.0") : from.startsWith("0.") ? "0.15.20" : "1.9.0";
    W.versions[pkg] = [...new Set([from, to])].sort((a, b) => compareVersions(a, b, "npm"));
    release(pkg, to);
    lock[pkg] = from;
    if (kind === "direct") rows.push(directRow(pkg, from, to, dir));
    else if (kind === "pnpm") {
      const row = directRow(pkg, from, to, dir);
      const run = `pnpm up ${pkg}@${to}`;
      row.commands = [{ dir, run }];
      row.upgradeCommands = [{ dir, command: run }];
      rows.push(row);
    }
    else if (kind === "range") rows.push(directRow(pkg, from, to, dir, `~${to}`));
    else if (kind === "two-lines") {
      // np2: the old copy in one member, a copy already on the target's line in another.
      const other = dirs.find((d) => d !== dir)!;
      rows.push(directRow(pkg, from, to, dir), directRow(pkg, to.replace(/\.\d+$/, ".0"), to, other));
      W.versions[pkg] = [...new Set([...W.versions[pkg], to.replace(/\.\d+$/, ".0")])].sort((a, b) => compareVersions(a, b, "npm"));
    } else if (kind === "two-targets") {
      // Two copies in one directory need two releases of the new major: run_order takes the higher; held, the
      // lower one's step is what run_order is built with next (a step the pass never saw: the gate reads it).
      const higher = to.replace(/\.(\d+)\.0$/, (_m, minor: string) => `.${Number(minor) + 2}.0`);
      W.versions[pkg] = [...new Set([...W.versions[pkg], higher])].sort((a, b) => compareVersions(a, b, "npm"));
      release(pkg, higher);
      rows.push(directRow(pkg, from, to, dir), directRow(pkg, from.replace(/\.\d+$/, ".1"), higher, dir));
      W.versions[pkg] = [...new Set([...W.versions[pkg], from.replace(/\.\d+$/, ".1")])].sort((a, b) => compareVersions(a, b, "npm"));
    } else if (kind === "lever") {
      // uptime-kuma's axios-ntlm: the lever stays in its major, the row's own package crosses one.
      const lever = `zq-l${i}`;
      W.versions[lever] = ["1.3.0", "1.3.1"];
      release(lever, "1.3.1");
      lock[lever] = "1.3.0";
      rows.push(leverRow(pkg, from, to, lever, "1.3.0", "1.3.1", dir));
    } else {
      const holder = { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
      recordOverrideCommands(holder, [{ format: "package-lock", dir }], root, pkg, to, null);
      holder.commands = overrideCommandsOf(holder).map((c) => ({ dir: c.dir, run: c.command }));
      rows.push(holder);
    }
  }
  return { W, rows, lock, outcomes };
}

/** The oracle, independent of the pass: what the walk from `pkg`'s release for `spec` comes to, one request at a time. */
function oracleClean(W: World, heldBy: Map<string, Set<string>>, pkg: string, spec: string): boolean {
  const versions = W.versions[pkg];
  if (!versions) return false;
  const start = versions.filter((v) => npmRangeAdmits(spec, v) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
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
      if (/^github:/.test(range) || !W.versions[d] || W.fail?.has(`facts:${d}`)) return false;
      const pick = W.versions[d].filter((x) => npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (!pick) continue;
      if ((W.advisories[d] ?? []).some((a) => advisoryAffects(a, pick, "npm"))) return false;
      queue.push([d, pick]);
    }
  }
  return true;
}

describe("R2, property: over 2,000 random plans the final run_order holds no unread major step", () => {
  it("seeded plans through the planner's own sequence, pass and gate", async () => {
    const r = rng(20261221);
    const counts: Record<string, number> = {};
    let stepsChecked = 0;
    let takenOut = 0;
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p2-prop-"));
    for (const d of [".", "packages/a", "packages/b"]) {
      fs.mkdirSync(path.join(root, d), { recursive: true });
      fs.writeFileSync(path.join(root, d, "package.json"), JSON.stringify({ name: d === "." ? "zq-root" : `zq-${path.basename(d)}` }));
    }
    try {
      for (let k = 0; k < 2_000; k++) {
        const { W, rows, lock, outcomes } = randomPlan(r, root);
        fs.writeFileSync(path.join(root, "package-lock.json"), lockV3(lock));
        const intel = { getFixPathSources: () => sourcesOf(W) as never, lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, "package-lock.json") : null), getProjectRoot: () => root };
        // Now and then the pass has no time left at all.
        const late = r.chance(0.08);
        const deadline = () => (late ? Date.now() - 1 : Date.now() + 3_600_000);
        const first = sequence(rows);
        const counted0 = new Set(first.counted);
        // The planner's own order: the pass, run_order built again, the gate (checkMajorSteps).
        const { sequence: seq, readClean } = await checkMajorSteps(rows, first, { read: (steps) => withIntroducedAdvisories(rows, steps, intel, deadline()), rebuild: async () => sequence(rows) });
        const heldBy = new Map(Object.entries(lock).map(([n, v]) => [n, new Set([v])]));
        // The steps to hold to account, by the test's own reading of the rule (not the module's majorStepsOf).
        const marked = (seq.run_order as RunOrderStep[]).filter((s) => (s.crosses_major?.length ?? 0) > 0 && /^(?:npm|pnpm|yarn|bun) /.test(s.run));
        for (const s of marked) {
          stepsChecked++;
          // B: every one is in the set the pass read to the end and found clean.
          expect(readClean.has(stepKey(s)), `plan ${k}: ${s.dir} ${s.run}`).toBe(true);
          // A: the oracle agrees that what each spec installs brings in nothing affected.
          for (const v of versionSets(s.run)) expect(oracleClean(W, heldBy, v.pkg, v.spec), `plan ${k}: ${s.run} ${v.pkg}`).toBe(true);
        }
        // C: every row the first run_order counted whose command no final step runs is held, with a NOT CHECKED or NOT a clean fix.
        const runs = (row: SequencedRow) => (seq.run_order as RunOrderStep[]).some((s) => row.commands.some((c) => c.dir === s.dir && (c.run === s.run || versionSets(c.run).some((v) => versionSets(s.run).some((w) => w.pkg === v.pkg)))));
        for (const row of counted0) {
          if (runs(row)) continue;
          takenOut++;
          expect(held(row), `plan ${k}: ${row.package} ${JSON.stringify(row.reasons)}`).toBe(true);
        }
        // D: on time, the gate holds no step it could have read clean (it reads before it holds).
        if (!late)
          for (const row of rows)
            if (row.reasons.some((x) => x.includes("was not read in this call (the step came into run_order after")))
              for (const c of row.commands) for (const v of versionSets(c.run)) expect(oracleClean(W, heldBy, v.pkg, v.spec), `plan ${k}: the gate held ${c.run}`).toBe(false);
        for (const o of outcomes.values()) counts[o] = (counts[o] ?? 0) + 1;
        counts[late ? "late" : "on time"] = (counts[late ? "late" : "on time"] ?? 0) + 1;
      }
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
    for (const o of ["clean", "found", "fail", "cannot", "absent", "too_large", "nostart", "late"]) expect(counts[o] ?? 0, o).toBeGreaterThanOrEqual(50);
    expect(stepsChecked).toBeGreaterThan(500);
    expect(takenOut).toBeGreaterThan(500);
    if (process.env.PLAN_GATE_OUT) fs.writeFileSync(process.env.PLAN_GATE_OUT, JSON.stringify({ plans: 2_000, outcomes: counts, majorStepsKept: stepsChecked, rowsTakenOut: takenOut }));
  }, 300_000);
});

describe("rowsOfStep", () => {
  it("finds the rows of a merged step and of a step set at a higher version than one row's command", () => {
    const a = npmRow("zq-a", "1.0.0", "npm install zq-a@2.0.1 --save-exact");
    const b = npmRow("zq-b", "1.0.0", "npm install zq-b@3.0.0 --save-exact");
    const c = npmRow("zq-c", "1.0.0", "npm update zq-c");
    expect(rowsOfStep([a, b, c], { dir: ".", run: "npm install zq-a@2.0.3 zq-b@3.0.0 --save-exact" })).toEqual([a, b]);
    expect(rowsOfStep([a, b, c], { dir: "packages/a", run: "npm install zq-a@2.0.3 --save-exact" })).toEqual([]);
  });
});
