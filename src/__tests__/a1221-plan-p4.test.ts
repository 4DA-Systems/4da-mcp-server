// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P4 (2026-12-21): review 20's findings, turned round. Made-up `zq` names only, stubbed
 * lookups, no network, no clock. The numbers of the pick cases are q's and file-system-cache's, measured by review 20
 * with lockfile-only installs (npm, pnpm 10.34.6, Yarn Berry 4.12.0); the names are made up.
 *
 * Before the fix (7559e59):
 * - R20-E1: a refresh where the lockfile records no ranges was read from ONE release, npm's pick of what every
 *   range admits together; pnpm resolves each member's range on its own (`pnpm update` wrote semver 7.8.6 beside
 *   7.5.4), so a step that brings in an affected release through 7.8.6 was read clean.
 * - R20-pick: a requirement's release was one modelled pick per package manager: npm's skips a deprecated `latest`
 *   (pnpm installs it), and none took a prerelease `latest` for "*" (npm and pnpm install it); Bun "cannot".
 * - R20-A: a step that brought in an affected release was let through when another copy of the package carried the
 *   same advisory ("new exposure only", P3 addendum A); its note named copies the advisory does not affect (A1, A3),
 *   joined records through alias chains (A2) and maintenance notices (A2b), counted dev-only and other-platform
 *   copies (A4) and copies an earlier step removes (A5). Withdrawn (D1): such a step is held, as in 6.6.0.
 * - R20M15: pnpm and Bun reinstalls after an override could name no release again and no test failed.
 * - R20M06: the gate's `every` could be `some` (a round with one clean and one unclean step read again).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { advisoryRanges, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { BRINGS_AFFECTED_REASON, introducedAdvisories, majorStepsOf, stepKey, walkLookups, withIntroducedAdvisories } from "../tools/upgrade-plan-introduced.js";
import { checkMajorSteps, gateMajorSteps } from "../tools/upgrade-plan-major-gate.js";
import { releaseCandidates, releaseSpecInstalls } from "../tools/upgrade-planner-installs.js";
import { buildRunOrder, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { overrideCommandsOf, recordOverrideCommands } from "../tools/upgrade-plan-overrides.js";
import { yarnClassicIndex, yarnClassicVersions } from "../tools/upgrade-plan-runnable.js";
import { yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import type { OsvVulnerability } from "../live/types.js";

type Ev = Array<{ introduced?: string; fixed?: string }>;
const advR = (id: string, name: string, ranges: Ev[], aliases: string[] = [], summary = "x"): AdvisoryRanges =>
  advisoryRanges({ id, aliases, summary, affected: [{ package: { name, ecosystem: "npm" }, ranges: ranges.map((events) => ({ type: "SEMVER", events })) }] } as unknown as OsvVulnerability, name, "npm")!;
const adv = (id: string, name: string, introduced: string, fixed: string, aliases: string[] = []) => advR(id, name, [[{ introduced }, { fixed }]], aliases);

interface World {
  deps: Record<string, Record<string, string>>;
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
  };
}
type Entry = { version: string; dev?: boolean; os?: string[] };
const lockV3 = (pkgs: Record<string, string | Entry>) =>
  JSON.stringify({ lockfileVersion: 3, packages: { "": {}, ...Object.fromEntries(Object.entries(pkgs).map(([k, v]) => [`node_modules/${k}`, typeof v === "string" ? { version: v } : v])) } });
const held = (r: { reasons: string[] }) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
const sequence = (rows: SequencedRow[]) => buildRunOrder({ rows, totalRows: rows.length, heldUnclean: held });

function tmpRoot() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p4-"));
  fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root" }));
  return root;
}
const intelOf = (W: World, root: string, lockfile = "package-lock.json", asked: string[] = []) => ({
  getFixPathSources: () => sourcesOf(W, asked) as never,
  lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, lockfile) : null),
  getProjectRoot: () => root,
});
async function readOne(lock: Record<string, string | Entry>, W: World, run: string, pkg: string, from: string, to: string) {
  const root = tmpRoot();
  try {
    fs.writeFileSync(path.join(root, "package-lock.json"), lockV3(lock));
    const r = { package: pkg, ecosystem: "npm", currentVersion: from, reasons: [] as string[], commands: [{ dir: ".", run }] };
    const out = await withIntroducedAdvisories([r], [{ dir: ".", run, crosses_major: [{ package: pkg, from, to }] }], intelOf(W, root), Date.now() + 3_600_000);
    return { r, clean: out.readClean.size === 1 };
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

describe("R20-E1: a refresh is read at every release each recorded range can install, never one pick across them", () => {
  const pnpmLock = [
    "lockfileVersion: '9.0'",
    "",
    "importers:",
    "",
    "  .: {}",
    "",
    "  packages/a:",
    "    dependencies:",
    "      zq-s:",
    "        specifier: ^7.0.0",
    "        version: 7.5.4",
    "",
    "  packages/b:",
    "    dependencies:",
    "      zq-s:",
    "        specifier: ~7.5.0",
    "        version: 7.5.4",
    "",
    "packages:",
    "",
    "  zq-s@7.5.4:",
    "    resolution: {integrity: sha512-zq}",
    "",
    "snapshots:",
    "",
    "  zq-s@7.5.4: {}",
    "",
  ].join("\n");
  const W: World = {
    deps: { "zq-s@7.5.4": {}, "zq-s@7.5.9": {}, "zq-s@7.8.6": { "zq-new": "^1.0.0" }, "zq-new@1.0.0": {} },
    versions: { "zq-s": ["7.5.4", "7.5.9", "7.8.6"], "zq-new": ["1.0.0"] },
    advisories: { "zq-new": [adv("GHSA-zqn0-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")] },
  };
  it("pnpm, members asking ^7.0.0 and ~7.5.0 of one copy: 7.5.9 and 7.8.6 both read; the step is held for what 7.8.6 brings in", async () => {
    // Before the fix (7559e59): read clean from 7.5.9 alone (the one release both ranges admit), reasons [].
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "pnpm-lock.yaml"), pnpmLock);
      const run = "pnpm update -r zq-s --depth Infinity --no-save";
      const asked: string[] = [];
      const r = { package: "zq-s", ecosystem: "npm", currentVersion: "7.5.4", reasons: [] as string[], commands: [{ dir: ".", run }] };
      const out = await withIntroducedAdvisories([r], [{ dir: ".", run, crosses_major: [{ package: "zq-s", from: "7.5.4", to: "7.8.6" }] }], intelOf(W, root, "pnpm-lock.yaml", asked), Date.now() + 3_600_000);
      expect(out.readClean.size).toBe(0);
      expect(asked).toEqual(expect.arrayContaining(["deps:zq-s@7.5.9", "deps:zq-s@7.8.6"]));
      expect(r.reasons).toEqual([
        "`pnpm update -r zq-s --depth Infinity --no-save` can install zq-s 7.5.9 or 7.8.6; if it installs zq-s 7.8.6, that brings in releases that advisories affect and that this project does not hold now: zq-new 1.0.0 (GHSA-zqn0-aaaa-bbbb; required by zq-s 7.8.6), 1 advisory in all, so zq-s 7.8.6 is NOT a clean fix: confirm a release with dependency_check before pinning it",
      ]);
      expect(held(r)).toBe(true);
      expect(BRINGS_AFFECTED_REASON.test(r.reasons[0])).toBe(true);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("npm, two parents recording ^7.0.0 and ~7.5.0: the same two releases read (a superset of npm's one copy, never less)", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(
        path.join(root, "package-lock.json"),
        JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/zq-pa": { version: "1.0.0", dependencies: { "zq-s": "^7.0.0" } }, "node_modules/zq-pb": { version: "1.0.0", dependencies: { "zq-s": "~7.5.0" } }, "node_modules/zq-s": { version: "7.5.4" } } }),
      );
      const asked: string[] = [];
      const r = { package: "zq-gl", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-s" }] };
      const out = await withIntroducedAdvisories([r], [{ dir: ".", run: "npm update zq-s", crosses_major: [{ package: "zq-gl", from: "1.0.0", to: "2.0.0" }] }], intelOf(W, root, "package-lock.json", asked), Date.now() + 3_600_000);
      expect(out.readClean.size).toBe(0);
      expect(asked.filter((a) => a.startsWith("deps:zq-s@")).sort()).toEqual(["deps:zq-s@7.5.9", "deps:zq-s@7.8.6"]);
      expect(r.reasons[0]).toMatch(/^`npm update zq-s` can install zq-s 7\.5\.9 or 7\.8\.6; if it installs zq-s 7\.8\.6, that brings in /);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
});

describe("R20-pick: every release a range can install is read, whichever the package manager picks", () => {
  // q (review 20): versions 1.0.0 .. 2.0.3, `latest` 1.5.1 deprecated. npm "*" 2.0.3, pnpm 1.5.1, Berry 2.0.3.
  const q = { versions: ["1.0.0", "1.4.1", "1.5.1", "2.0.0", "2.0.3"], latest: "1.5.1", lineNotices: { "1.5.1": "deprecated" } } as never;
  // file-system-cache: `latest` 3.0.0-alpha.8, 3.0.0 published. npm and pnpm "*" 3.0.0-alpha.8, Berry 3.0.0.
  const fsc = { versions: ["2.4.4", "3.0.0-alpha.1", "3.0.0-alpha.8", "3.0.0"], latest: "3.0.0-alpha.8" } as never;
  it("q's shape: a deprecated `latest` (pnpm installs it) and the highest not deprecated (npm, Berry) are both candidates", () => {
    // Before the fix (7559e59): one pick, npm's: 2.0.3 for every package manager but Berry; pnpm's 1.5.1 never read.
    expect(releaseCandidates("*", q)).toEqual(["1.5.1", "2.0.3"]);
    expect(releaseCandidates(">=1.0.0", q)).toEqual(["1.5.1", "2.0.3"]);
    // "^1.0.0": `latest` 1.5.1 (deprecated) and the highest not deprecated, 1.4.1 here.
    expect(releaseCandidates("^1.0.0", q)).toEqual(["1.4.1", "1.5.1"]);
    expect(releaseCandidates("1.4.1", q)).toEqual(["1.4.1"]);
    // The words keep each package manager's measured pick.
    expect((releaseSpecInstalls("pnpm", "zq-q", "*", q) as { version: string }).version).toBe("1.5.1");
    expect((releaseSpecInstalls("npm", "zq-q", "*", q) as { version: string }).version).toBe("2.0.3");
  });
  it("file-system-cache's shape: a prerelease `latest` for \"*\" (npm and pnpm install it) and the highest (Berry) are both candidates", () => {
    // Before the fix (7559e59): npm's pick read 3.0.0; the 3.0.0-alpha.8 npm and pnpm install was never read.
    expect(releaseCandidates("*", fsc)).toEqual(["3.0.0-alpha.8", "3.0.0"]);
    expect(releaseCandidates("^3.0.0-alpha.1", fsc)).toEqual(["3.0.0-alpha.8", "3.0.0"]);
    expect(releaseCandidates(">=3.0.0-alpha.1 <3.0.0", fsc)).toEqual(["3.0.0-alpha.8"]);
    // A prerelease `latest` is a candidate of an any-version range only, as npm-pick-manifest has it.
    expect(releaseCandidates(">=2.0.0", fsc)).toEqual(["3.0.0"]);
  });
  it("@types/node-fetch's shape: `latest`, the highest not deprecated (Berry) and the highest, deprecated (Yarn classic for \"^3.0.0\", Bun)", () => {
    // P4, measured: "*": npm, pnpm and Yarn classic 2.6.13, Berry 3.0.2; "^3.0.0": Yarn classic 3.0.3.
    const nf = { versions: ["2.6.13", "3.0.0", "3.0.2", "3.0.3"], latest: "2.6.13", lineNotices: { "3.0.3": "deprecated" } } as never;
    expect(releaseCandidates("*", nf)).toEqual(["2.6.13", "3.0.2", "3.0.3"]);
    expect(releaseCandidates("^3.0.0", nf)).toEqual(["3.0.2", "3.0.3"]);
  });
  it("below a step: the prerelease `latest` of a \"*\" requirement is walked and its advisory found (the reason names it)", async () => {
    const W: World = {
      deps: { "zq-top@2.0.0": { "zq-fsc": "*" }, "zq-fsc@3.0.0-alpha.8": { "zq-new": "^1.0.0" }, "zq-fsc@3.0.0": {}, "zq-new@1.0.0": {} },
      versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-fsc": ["2.4.4", "3.0.0-alpha.8", "3.0.0"], "zq-new": ["1.0.0"] },
      advisories: { "zq-new": [adv("GHSA-zqn0-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")] },
      latest: { "zq-fsc": "3.0.0-alpha.8" },
    };
    expect(await introducedAdvisories(walkLookups(sourcesOf(W) as never), new Map(), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual([{ name: "zq-new", version: "1.0.0", ids: ["GHSA-zqn0-aaaa-bbbb"], by: "zq-fsc@3.0.0-alpha.8" }]);
  });
  it("at the start: a range command whose `latest` is deprecated reads both; a reason for the one that brings in names it", async () => {
    const W: World = {
      deps: { "zq-q@1.5.1": { "zq-new": "^1.0.0" }, "zq-q@2.0.3": {}, "zq-new@1.0.0": {} },
      versions: { "zq-q": ["1.0.0", "1.5.1", "2.0.3"], "zq-new": ["1.0.0"] },
      advisories: { "zq-new": [adv("GHSA-zqn0-aaaa-bbbb", "zq-new", "1.0.0", "2.0.0")] },
      latest: { "zq-q": "1.5.1" },
      deprecated: { "zq-q": ["1.5.1"] },
    };
    const { r, clean } = await readOne({ "zq-q": "1.0.0" }, W, 'pnpm add "zq-q@>=1.0.0"', "zq-q", "1.0.0", "2.0.3");
    expect(clean).toBe(false);
    expect(r.reasons).toHaveLength(1);
    expect(r.reasons[0]).toMatch(/^`pnpm add "zq-q@>=1\.0\.0"` can install zq-q 1\.5\.1 or 2\.0\.3; if it installs zq-q 1\.5\.1, that brings in .*zq-new 1\.0\.0/);
  });
});

describe("R20-A turned round (D1): a step that brings in an affected release the lockfile does not hold is held, whatever other copies carry", () => {
  it("R20-A1: held; the clause names only the held copy a record with the same id affects (zq-glob 7.1.6, not 10.3.0)", async () => {
    // Before the fix (7559e59): read clean, "which GHSA-zq01-aaaa-bbbb affects as it affects the zq-glob 7.1.6, 10.3.0 this project holds now".
    const W: World = {
      deps: { "zq-tw@2.0.0": { "zq-glob": "7.2.3" }, "zq-glob@7.2.3": {} },
      versions: { "zq-tw": ["1.0.0", "2.0.0"], "zq-glob": ["7.1.6", "7.2.3", "10.3.0"] },
      advisories: { "zq-glob": [adv("GHSA-zq01-aaaa-bbbb", "zq-glob", "0", "9.0.0"), adv("GHSA-zq02-aaaa-bbbb", "zq-glob", "10.0.0", "10.5.0")] },
    };
    const { r, clean } = await readOne({ "zq-tw": "1.0.0", "zq-a/node_modules/zq-glob": "7.1.6", "zq-glob": "10.3.0" }, W, "npm install zq-tw@2.0.0 --save-exact", "zq-tw", "1.0.0", "2.0.0");
    expect(clean).toBe(false);
    expect(r.reasons).toEqual([
      "`npm install zq-tw@2.0.0 --save-exact` installs zq-tw 2.0.0, which brings in releases that advisories affect and that this project does not hold now: zq-glob 7.2.3 (GHSA-zq01-aaaa-bbbb; required by zq-tw 2.0.0; GHSA-zq01-aaaa-bbbb also affects the zq-glob 7.1.6 the lockfile holds now), 1 advisory in all, so zq-tw 2.0.0 is NOT a clean fix: confirm a release with dependency_check before pinning it",
    ]);
  });
  it("R20-A2, A2b: an alias chain (and a link through a maintenance notice) joins nothing: held, and no held copy named", async () => {
    const notice = advisoryRanges(
      { id: "GHSA-zqm0-aaaa-bbbb", aliases: ["CVE-2099-0001", "CVE-2099-0002"], summary: "zq-d is unmaintained", database_specific: { informational: "unmaintained" }, affected: [{ package: { name: "zq-d", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] } as unknown as OsvVulnerability,
      "zq-d",
      "npm",
    )!;
    const link = adv("GHSA-zqy0-aaaa-bbbb", "zq-d", "9.0.0", "9.1.0", ["CVE-2099-0001", "CVE-2099-0002"]);
    for (const middle of [link, notice]) {
      const W: World = {
        deps: { "zq-p@2.0.0": { "zq-d": "3.0.0" }, "zq-d@3.0.0": {} },
        versions: { "zq-p": ["1.0.0", "2.0.0"], "zq-d": ["1.0.0", "3.0.0"] },
        advisories: { "zq-d": [adv("GHSA-zqx0-aaaa-bbbb", "zq-d", "0", "1.5.0", ["CVE-2099-0001"]), middle, adv("GHSA-zqz0-aaaa-bbbb", "zq-d", "2.0.0", "4.0.0", ["CVE-2099-0002"])] },
      };
      const { r, clean } = await readOne({ "zq-p": "1.0.0", "zq-q/node_modules/zq-d": "1.0.0" }, W, "npm install zq-p@2.0.0 --save-exact", "zq-p", "1.0.0", "2.0.0");
      expect(clean, middle.id).toBe(false);
      expect(r.reasons[0]).toContain("zq-d 3.0.0 (GHSA-zqz0-aaaa-bbbb; required by zq-p 2.0.0), 1 advisory in all");
    }
  });
  it("R20-A3 (path-to-regexp's records, OSV.dev 2026-12-21): held; GHSA-9wv6 does not affect the 0.1.12 held, so no copy is named", async () => {
    const p = "zq-ptr";
    const a37 = advR("GHSA-37ch-88jc-xwx2", p, [[{ introduced: "0" }, { fixed: "0.1.13" }]], ["CVE-2024-45296", "CVE-2026-4867", "GHSA-9wv6-86v2-598j"]);
    const a9w = advR("GHSA-9wv6-86v2-598j", p, [[{ introduced: "0.2.0" }, { fixed: "1.9.0" }], [{ introduced: "0" }, { fixed: "0.1.10" }], [{ introduced: "7.0.0" }, { fixed: "8.0.0" }], [{ introduced: "2.0.0" }, { fixed: "3.3.0" }], [{ introduced: "4.0.0" }, { fixed: "6.3.0" }]], ["CVE-2024-45296", "CVE-2026-4867", "GHSA-37ch-88jc-xwx2"]);
    const rhx = advR("GHSA-rhx6-c78j-4q9w", p, [[{ introduced: "0" }, { fixed: "0.1.12" }]], ["CVE-2024-52798"]);
    const W: World = { deps: { "zq-router@2.0.0": { [p]: "6.2.2" }, [`${p}@6.2.2`]: {} }, versions: { "zq-router": ["1.0.0", "2.0.0"], [p]: ["0.1.12", "6.2.2", "6.3.0"] }, advisories: { [p]: [a37, a9w, rhx] } };
    const { r, clean } = await readOne({ "zq-router": "1.0.0", [p]: "0.1.12" }, W, "npm install zq-router@2.0.0 --save-exact", "zq-router", "1.0.0", "2.0.0");
    expect(clean).toBe(false);
    expect(r.reasons[0]).toContain("zq-ptr 6.2.2 (GHSA-9wv6-86v2-598j; required by zq-router 2.0.0), 1 advisory in all");
  });
  it("R20-A4: a dev-only or other-platform held copy with the same advisory does not let a production copy through; the clause says only that the lockfile holds it", async () => {
    const W: World = { deps: { "zq-srv@2.0.0": { "zq-parse": "1.0.0" }, "zq-parse@1.0.0": {} }, versions: { "zq-srv": ["1.0.0", "2.0.0"], "zq-parse": ["0.9.0", "1.0.0", "1.1.0"] }, advisories: { "zq-parse": [adv("GHSA-zqd0-aaaa-bbbb", "zq-parse", "0", "1.1.0")] } };
    for (const entry of [{ version: "0.9.0", dev: true }, { version: "0.9.0", os: ["aix"] }] as Entry[]) {
      const { r, clean } = await readOne({ "zq-srv": "1.0.0", "zq-jest/node_modules/zq-parse": entry }, W, "npm install zq-srv@2.0.0 --save-exact", "zq-srv", "1.0.0", "2.0.0");
      expect(clean).toBe(false);
      expect(r.reasons[0]).toContain("zq-parse 1.0.0 (GHSA-zqd0-aaaa-bbbb; required by zq-srv 2.0.0; GHSA-zqd0-aaaa-bbbb also affects the zq-parse 0.9.0 the lockfile holds now)");
    }
  });
  it("R20-A5: a step that brings back a release an earlier step clears is held; the earlier step stays", async () => {
    // Before the fix (7559e59): both steps ran, the second with "does not add an advisory this project does not have".
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-tw": "1.0.0", "zq-glob": "7.1.6" }));
      const W: World = {
        deps: { "zq-tw@2.0.0": { "zq-glob": "7.2.3" }, "zq-glob@7.2.3": {}, "zq-glob@9.0.0": {} },
        versions: { "zq-tw": ["1.0.0", "2.0.0"], "zq-glob": ["7.1.6", "7.2.3", "9.0.0"] },
        advisories: { "zq-glob": [adv("GHSA-zq01-aaaa-bbbb", "zq-glob", "0", "9.0.0")], "zq-tw": [adv("GHSA-zq07-aaaa-bbbb", "zq-tw", "0", "2.0.0")] },
      };
      const mk = (pkg: string, from: string, to: string): SequencedRow => {
        const run = `npm install ${pkg}@${to} --save-exact`;
        return { package: pkg, ecosystem: "npm", currentVersion: from, targetVersion: to, action: "upgrade_direct", reasons: [], commands: [{ dir: ".", run }], upgradeCommands: [{ dir: ".", command: run }] } as SequencedRow;
      };
      const rows = [mk("zq-glob", "7.1.6", "9.0.0"), mk("zq-tw", "1.0.0", "2.0.0")];
      const intel = intelOf(W, root);
      const out = await checkMajorSteps(rows, sequence(rows), { read: (steps) => withIntroducedAdvisories(rows, steps, intel, Date.now() + 3_600_000), rebuild: async () => sequence(rows) });
      expect(out.sequence.run_order.map((s) => s.run)).toEqual(["npm install zq-glob@9.0.0 --save-exact"]);
      expect(held(rows[1])).toBe(true);
      expect(held(rows[0])).toBe(false);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("formik's and fastapi-frontend's shapes (P3 addendum A let them through): held again", async () => {
    const formik: World = {
      deps: { "zq-tw@2.2.0": { "zq-purge": "^4.0.0" }, "zq-purge@4.1.3": { "zq-glob": "^7.1.7" }, "zq-glob@7.2.3": {} },
      versions: { "zq-tw": ["1.9.6", "2.2.0"], "zq-purge": ["4.1.3"], "zq-glob": ["7.1.6", "7.2.3"] },
      advisories: { "zq-glob": [adv("GHSA-c6wh-w8c3-cv3g", "zq-glob", "0", "9.0.0")] },
    };
    const a = await readOne({ "zq-tw": "1.9.6", "zq-other/node_modules/zq-glob": "7.1.6" }, formik, "yarn upgrade zq-tw@2.2.0", "zq-tw", "1.9.6", "2.2.0");
    expect(a.clean).toBe(false);
    expect(a.r.reasons[0]).toContain("zq-glob 7.2.3 (GHSA-c6wh-w8c3-cv3g; required by zq-purge 4.1.3; GHSA-c6wh-w8c3-cv3g also affects the zq-glob 7.1.6 the lockfile holds now)");
    const fastapi: World = {
      deps: { "zq-vite@5.4.21": { "zq-esbuild": "^0.21.3" }, "zq-esbuild@0.21.5": {} },
      versions: { "zq-vite": ["4.5.0", "5.4.21"], "zq-esbuild": ["0.19.8", "0.21.5"] },
      advisories: { "zq-esbuild": [adv("GHSA-67mh-4wv8-2f99", "zq-esbuild", "0", "0.25.0")] },
    };
    const b = await readOne({ "zq-vite": "4.5.0", "zq-esbuild": "0.19.8" }, fastapi, "npm install zq-vite@5.4.21 --save-exact", "zq-vite", "4.5.0", "5.4.21");
    expect(b.clean).toBe(false);
  });
});

describe("R20M15: pnpm and Bun reinstalls after an override are read from what the override sets", () => {
  const W = (dirty: boolean): World => ({ deps: { "zq-t@2.0.0": dirty ? { "zq-bad": "^1.0.0" } : {}, "zq-bad@1.0.0": {} }, versions: { "zq-t": ["1.0.0", "2.0.0"], "zq-bad": ["1.0.0"] }, advisories: { "zq-bad": [adv("GHSA-zq99-aaaa-bbbb", "zq-bad", "0", "2.0.0")] } });
  const cases = [
    { format: "pnpm" as const, lockfile: "pnpm-lock.yaml", text: "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      zq-t:\n        specifier: 1.0.0\n        version: 1.0.0\n\npackages:\n\n  zq-t@1.0.0:\n    resolution: {integrity: sha512-zq}\n\nsnapshots:\n\n  zq-t@1.0.0: {}\n", install: "pnpm install" },
    { format: "bun" as const, lockfile: "bun.lock", text: JSON.stringify({ lockfileVersion: 1, workspaces: { "": { name: "zq-root", dependencies: { "zq-t": "1.0.0" } } }, packages: { "zq-t": ["zq-t@1.0.0", "", {}, "sha512-zq"] } }), install: "bun install" },
  ];
  for (const c of cases)
    it(`${c.install}: clean when what the override sets brings in nothing affected, held (naming the release) when it does`, async () => {
      // Before the fix of R20M15's line, `${c.install}` could name no release again (held for good, as P2) with no test failing.
      for (const dirty of [false, true]) {
        const root = tmpRoot();
        try {
          fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zq-root", dependencies: { "zq-t": "1.0.0" } }));
          fs.writeFileSync(path.join(root, c.lockfile), c.text);
          const holder = { package: "zq-t", ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "2.0.0", action: "override_or_replace", reasons: [] as string[] } as SequencedRow;
          recordOverrideCommands(holder, [{ format: c.format, dir: "." }], root, "zq-t", "2.0.0", null);
          holder.commands = overrideCommandsOf(holder).map((x) => ({ dir: x.dir, run: x.command }));
          const first = sequence([holder]);
          const runs = majorStepsOf(first.run_order).map((s) => s.run);
          expect(runs).toContain(c.install);
          const intel = intelOf(W(dirty), root, c.lockfile);
          const out = await checkMajorSteps([holder], first, { read: (steps) => withIntroducedAdvisories([holder], steps, intel, Date.now() + 3_600_000), rebuild: async () => sequence([holder]) });
          if (!dirty) {
            expect(holder.reasons).toEqual([]);
            expect(out.readClean.has(stepKey({ dir: ".", run: c.install }))).toBe(true);
          } else {
            expect(out.sequence.run_order).toEqual([]);
            expect(holder.reasons.join(" | ")).toContain(`\`${c.install}\` installs zq-t 2.0.0, which brings in releases that advisories affect and that this project does not hold now: zq-bad 1.0.0`);
          }
        } finally {
          fs.rmSync(root, { recursive: true, force: true });
        }
      }
    });
});

describe("R20M06: a round with one step read clean and one the read could not hold holds that one at once", () => {
  it("one read, then the gate's own words on the unheld step's rows; the clean step stays", async () => {
    const stepOf = (run: string, pkg: string) => ({ n: 1, dir: ".", run, crosses_major: [{ package: pkg, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:${pkg}`] });
    const a = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm install zq-a@2.0.0 --save-exact" }] };
    const b = { package: "zq-b", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm install zq-b@2.0.0 --save-exact" }] };
    const sa = stepOf(a.commands[0].run, "zq-a");
    const sb = { ...stepOf(b.commands[0].run, "zq-b"), n: 2 };
    let reads = 0;
    const out = await gateMajorSteps([a, b], { run_order: [sa, sb] }, new Set(), {
      // The read finds zq-a clean and leaves nothing on zq-b's row (a path the read could not hold).
      read: async () => (reads++, { changed: false, readClean: new Set([stepKey(sa)]) }),
      rebuild: async () => ({ run_order: [sa] }),
    });
    expect(reads).toBe(1);
    expect(b.reasons).toEqual(["NOT CHECKED: what `npm install zq-b@2.0.0 --save-exact` brings in was not read to the end in this call, so whether the releases it holds are affected was NOT CHECKED (run it yourself and then run vulnerability_scan). The step is left out of run_order"]);
    expect(a.reasons).toEqual([]);
    expect(out.run_order.map((s) => s.run)).toEqual([sa.run]);
  });
});

describe("D3 on an injected clock: a round of the gate starts only when the call has time for it", () => {
  const stepOf = (k: number) => ({ n: 1, dir: ".", run: `npm install zq-r${k}@2.0.0 --save-exact`, crosses_major: [{ package: `zq-r${k}`, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:zq-r${k}`] });
  for (const budget of [1_000, 2_000])
    it(`builds of run_order that take 300 ms, reads 50 ms, ${budget} ms left: the gate returns inside it, the unread steps held for the call's time`, async () => {
      // Before the fix (7559e59): no clock in the gate; 12 rounds of a read and a build, 4,200 ms of this clock.
      let t = 0;
      let k = 1;
      const rows = Array.from({ length: 20 }, (_, j) => ({ package: `zq-r${j + 1}`, ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: stepOf(j + 1).run }], in_run_order: true }));
      const read = async (steps: Array<{ run: string }>) => {
        t += 50;
        for (const st of steps) for (const r of rows) if (r.commands[0].run === st.run) r.reasons.push(`\`${st.run}\` installs ${r.package} 2.0.0, which brings in releases that advisories affect and that this project does not hold now: zq-new 1.0.0 (GHSA-zqn0-aaaa-bbbb; required by ${r.package} 2.0.0), 1 advisory in all, so ${r.package} 2.0.0 is NOT a clean fix: confirm a release with dependency_check before pinning it`);
        return { changed: true, readClean: new Set<string>() };
      };
      const rebuild = async () => {
        t += 300;
        k++;
        return { run_order: [stepOf(k)] };
      };
      const out = await gateMajorSteps(rows, { run_order: [stepOf(1)] }, new Set(), { read, rebuild, msLeft: () => budget - t, now: () => t, buildMs: 300 });
      expect(t).toBeLessThanOrEqual(budget);
      expect(out.run_order).toEqual([]);
      const forTime = rows.filter((r) => r.reasons.some((x) => /^NOT CHECKED: what `[^`]+` brings in was not read: the call's time ran out before it was, .*\(call upgrade_planner again: the lookups made so far are kept\)/.test(x)));
      const read_ = rows.filter((r) => r.reasons.some((x) => /is NOT a clean fix/.test(x)));
      // Every step that came into run_order was read and held, or held for the call's time; none is left in it unread.
      expect(read_.length + forTime.length).toBe(k);
      expect(forTime.length).toBeGreaterThan(0);
      // The step taken out with no build after it: its row is no longer counted in run_order.
      expect(rows[k - 1].in_run_order).toBe(false);
      expect(rows.slice(k).every((r) => r.reasons.length === 0)).toBe(true);
      expect([read_.length, forTime.length]).toEqual(budget === 1_000 ? [1, 1] : [3, 2]);
    });
  it("checkMajorSteps: with no time for its first read, nothing is read and the steps are held for the call's time", async () => {
    let t = 0;
    let reads = 0;
    const row = { package: "zq-r1", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: stepOf(1).run }] };
    const out = await checkMajorSteps([row], { run_order: [stepOf(1)] }, { read: async () => (reads++, { changed: false, readClean: new Set<string>() }), rebuild: async () => ((t += 10), { run_order: [] }), msLeft: () => 100 - t, now: () => t, buildMs: 40 });
    expect(reads).toBe(0);
    expect(out.sequence.run_order).toEqual([]);
    expect(row.reasons[0]).toMatch(/the call's time ran out before it was, .*call upgrade_planner again/);
  });
});

describe("D4: bench/plan-exec follows a whole call that ran out of its time as its answer says", () => {
  const OUT_OF_TIME = "NOT CHECKED: upgrade_planner did not finish within 20 s, so this call verified nothing; the absence of findings here is not a clean result. The lookups it started keep running and their answers are cached: make the same call again.";
  const timedOut = { isError: true, json: { error: OUT_OF_TIME, summary: OUT_OF_TIME, call_budget_exceeded: true }, text: OUT_OF_TIME };
  const plan = (reasons: string[]) => ({ isError: false, json: { recommendations: [{ reasons }] }, text: "{}" });
  const calls = (answers: Array<{ isError: boolean; json: unknown; text: string }>) => {
    let i = 0;
    return () => Promise.resolve(answers[Math.min(i++, answers.length - 1)]);
  };
  it("timed-out calls are made again and counted, within the six; a sixth that times out is an error; any other error throws", async () => {
    // Before the fix (7559e59): fullPlan threw on the first isError, and formik's project was an error.
    const { planAsAdvised, totals, wholeCallTimedOut } = await import("../../bench/plan-exec/lib.mjs");
    expect(wholeCallTimedOut(timedOut)).toBe(true);
    expect(wholeCallTimedOut({ ...timedOut, json: { ...timedOut.json, call_budget_exceeded: false } })).toBe(false);
    expect(wholeCallTimedOut({ isError: true, json: { error: "upgrade_planner failed: boom" }, text: "boom" })).toBe(false);
    const a = await planAsAdvised(calls([timedOut, timedOut, plan([])]));
    expect([a.calls, a.timedOut]).toEqual([3, 2]);
    const waited: number[] = [];
    const b = await planAsAdvised(calls([timedOut, plan(["NOT CHECKED: x (call upgrade_planner again in a minute: the lookups made so far are kept)"]), plan([])]), async (ms) => void waited.push(ms));
    expect([b.calls, b.timedOut, waited]).toEqual([3, 1, [60_000]]);
    await expect(planAsAdvised(calls([timedOut]))).rejects.toThrow(/last allowed call \(6 of 6\) ran out of its time/);
    await expect(planAsAdvised(calls([plan(["NOT CHECKED: y (call upgrade_planner again: the lookups made so far are kept)"]), timedOut]))).rejects.toThrow(/last allowed call \(6 of 6\)/);
    await expect(planAsAdvised(calls([{ isError: true, json: { error: "boom" }, text: "boom" }]))).rejects.toThrow(/upgrade_planner failed/);
    // Six calls that still say to call again: the sixth is the last, not an error.
    const c = await planAsAdvised(calls([plan(["NOT CHECKED: y (call upgrade_planner again: the lookups made so far are kept)"])]));
    expect([c.calls, c.timedOut, c.callAgain]).toEqual([6, 0, 1]);
    const project = (timed: number) => ({ id: "zq", counts: { steps: 0, steps_run: 0, steps_failed: 0, steps_refused: 0, steps_without_effect: 0, steps_lowering: 0, steps_lowering_earlier: 0 }, advisories: { before: 0, after: 0 }, prediction: { vulnerable_copies_before: 0, predicted_remaining: 0, remaining: 0, vulnerable_copies_after: 0 }, plan_calls: 3, plan_calls_timed_out: timed });
    expect(totals([project(2), project(1)] as never)).toMatchObject({ plan_calls: 6, plan_calls_timed_out: 3 });
  });
});

describe("D3: a Yarn classic yarn.lock is read once for every row (formik: 140 to 470 ms a call, read row by row)", () => {
  /** The reading before (7559e59), row by row: the oracle. */
  function oneByOne(content: string, name: string): string[] | null {
    if (/^__metadata:/m.test(content)) return null;
    const out = new Set<string>();
    for (const block of content.split(/\r?\n(?=\S)/)) {
      const first = block.split(/\r?\n/, 1)[0] ?? "";
      if (first.startsWith("#") || !first.trimEnd().endsWith(":")) continue;
      const specs = yarnHeaderSpecs(first);
      if (specs.some((s) => s.startsWith(`${name}@npm:`) || /@npm:/.test(s.slice(name.length + 1)))) return null;
      if (!specs.some((s) => s.startsWith(`${name}@`))) continue;
      const v = yarnBlockVersion(block);
      if (!v) return null;
      out.add(v);
    }
    return [...out];
  }
  it("the same versions as the row-by-row reading for every name, over 500 seeded lockfiles (aliases, scopes, entries with no version)", () => {
    let a = 0x5eed1234;
    const next = () => ((a = (Math.imul(a ^ (a >>> 15), 0x2c1b3c6d) + 0x6d2b79f5) >>> 0), a / 4294967296);
    const pick = <T>(xs: T[]) => xs[Math.floor(next() * xs.length)];
    const names = ["zq-a", "zq-ab", "zq-a-b", "@zq/a", "@zq/ab", "zq-string-width", "zq-string-width-cjs", "zq-q"];
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-p4y-"));
    let compared = 0;
    let nulls = 0;
    try {
      for (let k = 0; k < 500; k++) {
        const blocks: string[] = ["# yarn lockfile v1", ""];
        for (let b = 0, n = 1 + Math.floor(next() * 8); b < n; b++) {
          const name = pick(names);
          const specs = [`${name}@^${1 + Math.floor(next() * 3)}.0.0`];
          if (next() < 0.3) specs.push(`${name}@~${1 + Math.floor(next() * 3)}.1.0`);
          if (next() < 0.08) specs.push(`${pick(names)}@npm:${pick(names)}@^1.0.0`);
          const header = `${specs.map((x) => (x.startsWith("@") || x.includes(":") ? `"${x}"` : x)).join(", ")}:`;
          blocks.push(next() < 0.05 ? `${header}\n  resolved "x"\n` : `${header}\n  version "${1 + Math.floor(next() * 3)}.${Math.floor(next() * 3)}.0"\n`);
        }
        const file = path.join(dir, "yarn.lock");
        fs.writeFileSync(file, blocks.join("\n"));
        const index = yarnClassicIndex(file);
        const content = fs.readFileSync(file, "utf8");
        for (const n of names) {
          const want = oneByOne(content, n);
          const got = yarnClassicVersions(index, n);
          expect(got === null ? null : [...got].sort(), `${k} ${n}`).toEqual(want === null ? null : [...want].sort());
          compared++;
          if (want === null) nulls++;
        }
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    expect(compared).toBe(4_000);
    expect(nulls).toBeGreaterThan(200);
  });
});

describe("D6: a release that bundles its own copies, or ships its own lockfile, holds the step for good", () => {
  type Bundles = Record<string, { bundled: string[]; shrinkwrap: boolean }>;
  const withBundles = (w: World, b: Bundles) => ({ ...sourcesOf(w), releaseBundles: (n: string, v: string) => b[`${n}@${v}`] ?? { bundled: [], shrinkwrap: false } });
  const W: World = {
    deps: { "zq-top@2.0.0": { "zq-tap": "^15.0.0" }, "zq-tap@15.2.3": { "zq-ink": "^3.0.0" }, "zq-ink@3.2.0": {} },
    versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-tap": ["14.0.0", "15.2.3"], "zq-ink": ["3.2.0"] },
    advisories: {},
  };
  const tap = { "zq-tap@15.2.3": { bundled: ["zq-ink", "zq-treport", "@zq/react", "zq-import-jsx", "zq-react"], shrinkwrap: false } };
  it("below the start: a release that bundles is read no further, and says which names it bundles; above four, how many more", async () => {
    // Before the fix (7559e59): tap 15's bundled ws 7.5.5, browserslist 4.17.6 and more came in with http-server's step, which read clean.
    expect(await introducedAdvisories(walkLookups(withBundles(W, tap) as never), new Map(), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual({ ships: { name: "zq-tap", version: "15.2.3", ...tap["zq-tap@15.2.3"] } });
    // Without bundles the same tree reads clean.
    expect(await introducedAdvisories(walkLookups(withBundles(W, {}) as never), new Map(), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual([]);
    // A copy the lockfile holds that satisfies the requirement is kept and not read: its bundles are already installed.
    expect(await introducedAdvisories(walkLookups(withBundles(W, tap) as never), new Map([["zq-tap", new Set(["15.0.1"])]]), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual([]);
    // Not kept (the source answered nothing for a release it read): not read, "in a minute".
    expect(await introducedAdvisories(walkLookups({ ...sourcesOf(W), releaseBundles: () => null } as never), new Map(), "zq-top", "2.0.0", Date.now() + 3_600_000)).toEqual({ unread: "read" });
  });
  it("the words: bundles (named), ships its own lockfile, both, or the start itself; permanent; held", async () => {
    const { planCallAdvice } = await import("../../bench/plan-exec/lib.mjs");
    const cases: Array<[Bundles, string, string]> = [
      [tap, "npm install zq-top@2.0.0 --save-exact", "it brings in zq-tap 15.2.3, which bundles its own copies of zq-ink, zq-treport, @zq/react, zq-import-jsx (and 1 more) in its tarball"],
      [{ "zq-tap@15.2.3": { bundled: [], shrinkwrap: true } }, "npm install zq-top@2.0.0 --save-exact", "it brings in zq-tap 15.2.3, which ships its own lockfile"],
      [{ "zq-tap@15.2.3": { bundled: ["zq-ink"], shrinkwrap: true } }, "npm install zq-top@2.0.0 --save-exact", "it brings in zq-tap 15.2.3, which bundles its own copies of zq-ink in its tarball and ships its own lockfile"],
      [{ "zq-top@2.0.0": { bundled: ["zq-tap"], shrinkwrap: false } }, "npm install zq-top@2.0.0 --save-exact", "zq-top 2.0.0 itself bundles its own copies of zq-tap in its tarball"],
    ];
    for (const [b, run, words] of cases) {
      const root = tmpRoot();
      try {
        fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-top": "1.0.0" }));
        const r = { package: "zq-top", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run }] };
        const intel = { getFixPathSources: () => withBundles(W, b) as never, lockfileFor: (dir: string) => (path.resolve(dir) === path.resolve(root) ? path.join(root, "package-lock.json") : null), getProjectRoot: () => root };
        const out = await withIntroducedAdvisories([r], [{ dir: ".", run, crosses_major: [{ package: "zq-top", from: "1.0.0", to: "2.0.0" }] }], intel, Date.now() + 3_600_000);
        expect(out.readClean.size).toBe(0);
        expect(r.reasons).toEqual([
          `NOT CHECKED: what \`${run}\` brings in below zq-top 2.0.0 was not read in full: ${words}: this check reads the registry, not tarballs, so whether the copies it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order`,
        ]);
        expect(held(r)).toBe(true);
        expect(planCallAdvice({ recommendations: [r] })).toEqual({ again: false, wait_ms: 0, not_checked: 1, call_again: 0 });
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    }
  });
  describe("FixPathSources keeps what a release ships from the abbreviated document it already reads", () => {
    afterEach(() => vi.unstubAllGlobals());
    it("bundleDependencies (a list or true), bundledDependencies, _hasShrinkwrap; nothing asked of its own; null before the release is read", async () => {
      const { FixPathSources, releaseBundles } = await import("../live/fix-paths.js");
      const { LiveCache } = await import("../live/cache.js");
      const { RateLimiter, DEFAULT_RATE_LIMITS } = await import("../live/rate-limiter.js");
      const Database = (await import("./helpers/sqlite-database.js")).default;
      const asked: string[] = [];
      vi.stubGlobal("fetch", async (input: string | URL, init?: { headers?: Record<string, string> }) => {
        asked.push(`${String(input)} ${init?.headers?.Accept ?? ""}`);
        const versions = {
          "1.0.0": { dependencies: { "zq-a": "^1.0.0" }, bundleDependencies: ["zq-a"] },
          "1.1.0": { dependencies: { "zq-a": "^1.0.0", "zq-b": "^1.0.0" }, bundleDependencies: true },
          "1.2.0": { dependencies: { "zq-a": "^1.0.0" }, bundledDependencies: ["zq-a"] },
          "1.3.0": { dependencies: { "zq-a": "^1.0.0" }, _hasShrinkwrap: true },
          "1.4.0": { dependencies: { "zq-a": "^1.0.0" } },
        };
        return new Response(JSON.stringify({ name: "zq-bnd", "dist-tags": { latest: "1.4.0" }, versions }), { status: 200, headers: { "content-type": "application/json" } });
      });
      const s = new FixPathSources(new LiveCache(new Database(":memory:")), new RateLimiter(DEFAULT_RATE_LIMITS));
      expect(releaseBundles(s, "zq-bnd", "1.0.0")).toBeNull();
      expect(asked).toEqual([]);
      const got: Record<string, unknown> = {};
      for (const v of ["1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0"]) {
        expect(await s.releaseDependencies("zq-bnd", v)).not.toBeNull();
        got[v] = releaseBundles(s, "zq-bnd", v);
      }
      expect(got).toEqual({
        "1.0.0": { bundled: ["zq-a"], shrinkwrap: false },
        "1.1.0": { bundled: ["zq-a", "zq-b"], shrinkwrap: false },
        "1.2.0": { bundled: ["zq-a"], shrinkwrap: false },
        "1.3.0": { bundled: [], shrinkwrap: true },
        "1.4.0": { bundled: [], shrinkwrap: false },
      });
      // One request, the abbreviated document the walk already reads.
      expect(asked).toEqual(["https://registry.npmjs.org/zq-bnd application/vnd.npm.install-v1+json"]);
      // Kept for another sources object on the same cache (a later call's): read from the cache's record, asked of no one.
      const again = new FixPathSources((s as unknown as { cache: never }).cache, new RateLimiter(DEFAULT_RATE_LIMITS));
      expect(releaseBundles(again, "zq-bnd", "1.3.0")).toBeNull();
      expect(await again.releaseDependencies("zq-bnd", "1.3.0")).not.toBeNull();
      expect(releaseBundles(again, "zq-bnd", "1.3.0")).toEqual({ bundled: [], shrinkwrap: true });
      expect(asked).toHaveLength(1);
      // The walk reads it from the real sources (not only from a test world's own releaseBundles).
      expect(await introducedAdvisories(walkLookups(s), new Map(), "zq-bnd", "1.0.0", Date.now() + 3_600_000)).toEqual({ ships: { name: "zq-bnd", version: "1.0.0", bundled: ["zq-a"], shrinkwrap: false } });
    });
  });
});

describe("P4: the lines review 20's round added, each decided by a test", () => {
  it("D2, the dependents pass: a resolution is judged against every release a step can install, at the start and below it", async () => {
    // Before (7559e59): one pick at each level; a release only another package manager installs went unread.
    const { withIntroducedDependents } = await import("../tools/upgrade-plan-introduced.js");
    const worlds: Array<[string, World]> = [
      ["at the start", { deps: { "zq-top@2.0.0": {}, "zq-top@2.1.0": { "zq-und": "^6.0.0" }, "zq-und@6.0.0": {} }, versions: { "zq-top": ["1.0.0", "2.0.0", "2.1.0"], "zq-und": ["5.20.0", "6.0.0"] }, advisories: {}, latest: { "zq-top": "2.0.0" } }],
      ["below it", { deps: { "zq-top@2.0.0": { "zq-mid": "^1.0.0" }, "zq-mid@1.0.0": {}, "zq-mid@1.5.0": { "zq-und": "^6.0.0" }, "zq-und@6.0.0": {} }, versions: { "zq-top": ["1.0.0", "2.0.0"], "zq-mid": ["1.0.0", "1.5.0"], "zq-und": ["5.20.0", "6.0.0"] }, advisories: {}, latest: { "zq-mid": "1.0.0" } }],
    ];
    for (const [where, W] of worlds) {
      const root = tmpRoot();
      try {
        fs.writeFileSync(path.join(root, "package-lock.json"), lockV3({ "zq-top": "1.0.0", "zq-und": "5.10.0" }));
        const refresh = { package: "zq-und", ecosystem: "npm", action: "lockfile_refresh", currentVersion: "5.10.0", reasons: [] as string[] };
        recordOverrideCommands(refresh, [{ format: "package-lock", dir: "." }], root, "zq-und", "5.20.0", null);
        expect(overrideCommandsOf(refresh).length, where).toBeGreaterThan(0);
        const steps = [{ dir: ".", run: 'npm install "zq-top@^2.0.0"', crosses_major: [{ package: "zq-top", from: "1.0.0", to: "2.0.0" }] }];
        expect(await withIntroducedDependents([refresh], steps, intelOf(W, root) as never, Date.now() + 3_600_000), where).toBe(true);
        expect(refresh.reasons[0], where).toMatch(/requires zq-und "\^6\.0\.0", which 5\.20\.0 is outside/);
      } finally {
        fs.rmSync(root, { recursive: true, force: true });
      }
    }
  });
  it("D2, a refresh: a recorded range this check cannot judge is not established, said", async () => {
    const root = tmpRoot();
    try {
      fs.writeFileSync(path.join(root, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/zq-pa": { version: "1.0.0", dependencies: { "zq-s": "next" } }, "node_modules/zq-s": { version: "7.5.4" } } }));
      const W: World = { deps: { "zq-s@7.5.9": {} }, versions: { "zq-s": ["7.5.4", "7.5.9"] }, advisories: {} };
      const r = { package: "zq-gl", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm update zq-s" }] };
      await withIntroducedAdvisories([r], [{ dir: ".", run: "npm update zq-s", crosses_major: [{ package: "zq-gl", from: "1.0.0", to: "2.0.0" }] }], intelOf(W, root), Date.now() + 3_600_000);
      expect(r.reasons[0]).toMatch(/which release the refresh of zq-s installs was not established \(the range "next" of zq-s the lockfile records is one this check does not read\)/);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("D3, a step read after the pass's deadline opens nothing: no lockfile is not 'none' then, but the call's time", async () => {
    const root = tmpRoot();
    try {
      const r = { package: "zq-a", ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: "npm install zq-a@2.0.0 --save-exact" }] };
      const intel = { getFixPathSources: () => sourcesOf({ deps: {}, versions: {}, advisories: {} }) as never, lockfileFor: () => null, getProjectRoot: () => root };
      await withIntroducedAdvisories([r], [{ dir: ".", run: r.commands[0].run, crosses_major: [{ package: "zq-a", from: "1.0.0", to: "2.0.0" }] }], intel, Date.now() - 1);
      expect(r.reasons).toEqual(["NOT CHECKED: what `npm install zq-a@2.0.0 --save-exact` brings in was not read (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)"]);
    } finally {
      fs.rmSync(root, { recursive: true, force: true });
    }
  });
  it("D3, checkMajorSteps hands the gate what its own read cost: a slow first read leaves no round for the step it brings in", async () => {
    let t = 0;
    let reads = 0;
    const stepOf = (k: number) => ({ n: k, dir: ".", run: `npm install zq-r${k}@2.0.0 --save-exact`, crosses_major: [{ package: `zq-r${k}`, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:zq-r${k}`] });
    const rows = [1, 2].map((k) => ({ package: `zq-r${k}`, ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: stepOf(k).run }] }));
    const read = async () => {
      reads++;
      t += 600;
      rows[0].reasons.push("x is NOT a clean fix: confirm a release with dependency_check before pinning it");
      return { changed: true, readClean: new Set<string>() };
    };
    const out = await checkMajorSteps(rows, { run_order: [stepOf(1)] }, { read, rebuild: async () => ((t += 10), { run_order: [stepOf(2)] }), msLeft: () => 2_000 - t, now: () => t });
    // 1,390 ms left after the first round of 610 ms: another needs 3 x 610.
    expect(reads).toBe(1);
    expect(out.sequence.run_order).toEqual([]);
    expect(rows[1].reasons[0]).toMatch(/the call's time ran out before it was/);
  });
  it("D3, the gate measures its own reads and builds: with none measured before it, slow ones still stop the rounds in time", async () => {
    for (const [budget, readCost, buildCost] of [
      [1_000, 50, 300],
      [1_500, 400, 100],
    ]) {
      let t = 0;
      let k = 1;
      const stepOf = (j: number) => ({ n: 1, dir: ".", run: `npm install zq-r${j}@2.0.0 --save-exact`, crosses_major: [{ package: `zq-r${j}`, from: "1.0.0", to: "2.0.0" }], fixes: [`npm:zq-r${j}`] });
      const rows = Array.from({ length: 20 }, (_, j) => ({ package: `zq-r${j + 1}`, ecosystem: "npm", currentVersion: "1.0.0", reasons: [] as string[], commands: [{ dir: ".", run: stepOf(j + 1).run }] }));
      const read = async (steps: Array<{ run: string }>) => {
        t += readCost;
        for (const st of steps) for (const r of rows) if (r.commands[0].run === st.run) r.reasons.push("x is NOT a clean fix: confirm a release with dependency_check before pinning it");
        return { changed: true, readClean: new Set<string>() };
      };
      await gateMajorSteps(rows, { run_order: [stepOf(1)] }, new Set(), { read, rebuild: async () => ((t += buildCost), k++, { run_order: [stepOf(k)] }), msLeft: () => budget - t, now: () => t });
      expect(t, `${budget}`).toBeLessThanOrEqual(budget);
      expect(rows.filter((r) => r.reasons.some((x) => /NOT a clean fix/.test(x))).length, `${budget}`).toBe(1);
    }
  });
  it("D1's clause names at most two held copies, then how many more", async () => {
    const W: World = {
      deps: { "zq-tw@2.0.0": { "zq-glob": "7.2.3" }, "zq-glob@7.2.3": {} },
      versions: { "zq-tw": ["1.0.0", "2.0.0"], "zq-glob": ["7.1.5", "7.1.6", "7.1.7", "7.2.3"] },
      advisories: { "zq-glob": [adv("GHSA-zq01-aaaa-bbbb", "zq-glob", "0", "9.0.0")] },
    };
    const { r } = await readOne({ "zq-tw": "1.0.0", "zq-a/node_modules/zq-glob": "7.1.5", "zq-b/node_modules/zq-glob": "7.1.6", "zq-c/node_modules/zq-glob": "7.1.7" }, W, "npm install zq-tw@2.0.0 --save-exact", "zq-tw", "1.0.0", "2.0.0");
    expect(r.reasons[0]).toContain("; GHSA-zq01-aaaa-bbbb also affects the zq-glob 7.1.5 the lockfile holds now; GHSA-zq01-aaaa-bbbb also affects the zq-glob 7.1.6 the lockfile holds now; and 1 more copies of zq-glob it holds)");
  });
});
