// SPDX-License-Identifier: Apache-2.0
/**
 * The top of an upgrade_planner answer (fix round a1201): what a senior developer reads before
 * acting on it.
 *
 * - C5: starship v1.0.0's first plan on a cold cache had 3 run_order steps with 62 of its 140 rows
 *   "could not be checked in this call"; the second call had 60 steps. vulnerabilityDataAvailable
 *   was true and the note called the 3 steps "safe to run from the first step to the last", and
 *   nothing at the top said to call again. Now: INCOMPLETE first, with the count; `partial` true;
 *   no safe-to-run claim.
 * - C6: excalidraw's plan was 300,162 bytes with `summary` at byte 266,083 and `run_order` at
 *   267,625; major upgrades (multer 1 -> 2, happy-dom 9 -> 21, esbuild 0.18 -> 0.25) carried no
 *   mark on the step. Now summary and run_order come first, recommendations last, and every step
 *   that crosses a major says so (`crosses_major`, `review`) and is counted at the top.
 * - L1: a pnpm project whose pnpm-workspace.yaml sets `minimumReleaseAge` was told to run
 *   `pnpm update -r cross-spawn --depth Infinity` for 7.1.2, younger than the gate: it exits 0 and
 *   changes nothing (measured, pnpm 10.34.6). Now the step and the row say so, when it clears, and
 *   the exact `minimumReleaseAgeExclude` item that lets that one release through.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runWithCallBudget } from "../call-budget.js";
import { buildRunOrder, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
});
afterEach(() => {
  delete process.env.FOURDA_CALL_BUDGET_MS;
  h.dispose();
});

const DAY = 86_400_000;
const iso = (msAgo: number) => new Date(Date.now() - msAgo).toISOString();

/** Serve npm packuments with `time` (the harness serves none), and optionally delay OSV.dev's answers for some releases. */
function withTimesAndDelays(times: Record<string, Record<string, string>>, slow: (name: string, version: string) => number = () => 0, fullDocDown = false): void {
  const inner = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const accept = new Headers(init?.headers).get("accept") ?? "";
    // The full document (publish times) unreachable while the abbreviated one the fix paths read answers.
    if (fullDocDown && /^https:\/\/registry\.npmjs\.org\/[^/]+$/.test(url) && !accept.includes("vnd.npm.install-v1")) throw new TypeError("fetch failed");
    if (url.endsWith("/v1/querybatch")) {
      const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string }; version: string }> };
      const wait = Math.max(0, ...queries.map((q) => slow(q.package.name, q.version)));
      if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    }
    const res = await inner(input, init);
    const npm = /^https:\/\/registry\.npmjs\.org\/([^/]+)$/.exec(url);
    if (!npm || res.status !== 200) return res;
    const name = decodeURIComponent(npm[1]);
    if (!times[name]) return res;
    const body = (await res.json()) as Record<string, unknown>;
    return new Response(JSON.stringify({ ...body, time: { created: iso(400 * DAY), modified: iso(0), ...times[name] } }), { status: 200, headers: { "content-type": "application/json" } });
  });
}

/** A pnpm workspace whose root package depends on a parent that pins cross-spawn ^7.0.0 at 7.0.6, gated or not. */
function pnpmGated(gateMinutes: number | null, excludes: string[] = [], fullDocDown = false): void {
  h.ADVISORIES = { "cross-spawn": [adv("GHSA-ghv9-86vm-4v8m", "cross-spawn", fixedIn("7.1.2"), "npm", "HIGH")] };
  h.NPM = {
    "cross-spawn": { latest: "7.1.2", versions: { "7.0.6": {}, "7.1.0": {}, "7.1.1": {}, "7.1.2": {} } },
    "foreground-child": { latest: "3.3.1", versions: { "3.3.1": { dependencies: { "cross-spawn": "^7.0.6" } } } },
  };
  h.write("package.json", JSON.stringify({ name: "app", private: true, dependencies: { "foreground-child": "3.3.1" } }));
  const gate = gateMinutes === null ? "" : `minimumReleaseAge: ${gateMinutes}\n${excludes.length > 0 ? `minimumReleaseAgeExclude:\n${excludes.map((e) => `  - "${e}"`).join("\n")}\n` : ""}`;
  h.write("pnpm-workspace.yaml", `packages: []\n${gate}`);
  h.write(
    "pnpm-lock.yaml",
    [
      "lockfileVersion: '9.0'",
      "",
      "importers:",
      "",
      "  .:",
      "    dependencies:",
      "      foreground-child:",
      "        specifier: 3.3.1",
      "        version: 3.3.1",
      "",
      "packages:",
      "",
      "  cross-spawn@7.0.6:",
      "    resolution: {integrity: sha512-cs}",
      "",
      "  foreground-child@3.3.1:",
      "    resolution: {integrity: sha512-fc}",
      "",
      "snapshots:",
      "",
      "  cross-spawn@7.0.6: {}",
      "",
      "  foreground-child@3.3.1:",
      "    dependencies:",
      "      cross-spawn: 7.0.6",
      "",
    ].join("\n"),
  );
  withTimesAndDelays({ "cross-spawn": { "7.0.6": iso(700 * DAY), "7.1.0": iso(2.5 * DAY), "7.1.1": iso(2.2 * DAY), "7.1.2": iso(2 * DAY) } }, () => 0, fullDocDown);
}

type Step = { n: number; run: string; release_age?: Record<string, any>; crosses_major?: unknown[] };

describe("L1: the project's release-age gate on the plan's commands", () => {
  it("a refresh to a release younger than minimumReleaseAge says it exits 0 and changes nothing until it clears, and the exception line", async () => {
    pnpmGated(10080);
    const { result, step } = await h.plan();
    const row = step("cross-spawn");
    expect(row.refreshCommands).toMatchObject([{ dir: ".", command: "pnpm update -r cross-spawn --depth Infinity --no-save", release_age: { held: true, version: "7.1.2" } }]);
    const s = (result.run_order as Step[]).find((x) => x.run === "pnpm update -r cross-spawn --depth Infinity --no-save")!;
    expect(s.release_age).toMatchObject({ held: true, package: "cross-spawn", version: "7.1.2", gate: "minimumReleaseAge: 10080 in pnpm-workspace.yaml" });
    // 7.1.2 was published 2 days ago; a 7-day gate clears it 5 days from now.
    const clears = Date.parse(s.release_age!.clears_at);
    expect(Math.abs(clears - (Date.now() + 5 * DAY))).toBeLessThan(60_000);
    expect(s.release_age!.text).toContain("this command exits 0 and changes nothing: cross-spawn stays at 7.0.6");
    expect(s.release_age!.exception).toMatch(/^add `minimumReleaseAgeExclude:` with the item `- "cross-spawn@7\.1\.2"` under it to pnpm-workspace\.yaml, and keep it until the release clears: pnpm 11 and later check the lockfile/);
    // The row says it too, and the top counts it.
    expect((row.reasons as string[]).some((x) => x.includes("minimumReleaseAge: 10080") && x.includes("changes nothing"))).toBe(true);
    expect(result.summary).toMatch(/1 run_order step \(\d+\) installs a release younger than this project's own release-age gate/);
  });

  it("vulnerability_scan names the same hold on the command of its fix target", async () => {
    pnpmGated(10080);
    const scan = await h.scan({ response_format: "detailed" });
    const target = scan.fix_targets?.["cross-spawn@7.0.6"];
    expect(target?.commands).toMatchObject([{ dir: ".", command: "pnpm update -r cross-spawn --depth Infinity --no-save", release_age: { held: true, version: "7.1.2" } }]);
    expect(target.commands[0].release_age.text).toContain("this command exits 0 and changes nothing");
  });

  it("dependency_check says the project's gate holds the version back, in its reason", async () => {
    pnpmGated(10080);
    const { runDependencyCheck } = await import("../tools/dependency-check.js");
    const live = await h.live();
    const items = [{ ecosystem: "npm", package: "cross-spawn", from: "7.0.6", to: "7.1.2" }];
    const detailed = (await runDependencyCheck(null as never, { items, response_format: "detailed" }, live)) as Record<string, any>;
    expect(detailed.results[0].project_release_age).toMatchObject({ held: true, version: "7.1.2", gate: "minimumReleaseAge: 10080 in pnpm-workspace.yaml" });
    // The concise answer (the default) carries it in the reason.
    const out = (await runDependencyCheck(null as never, { items }, live)) as Record<string, any>;
    const item = out.results[0];
    expect(item.reason).toContain("project_release_age: pnpm-workspace.yaml sets minimumReleaseAge: 10080");
    expect(item.reason).toContain("pnpm will not install 7.1.2 before");
  });

  it("an existing exception for that release, or an older fix, or no gate: no hold, and the plan reads as before", async () => {
    pnpmGated(10080, ["cross-spawn@7.1.2"]);
    let { result } = await h.plan();
    expect((result.run_order as Step[]).some((s) => s.release_age)).toBe(false);
    h.dispose();
    h = createHarness();
    pnpmGated(null);
    ({ result } = await h.plan());
    expect((result.run_order as Step[]).some((s) => s.release_age)).toBe(false);
    expect(result.summary).not.toMatch(/release-age/);
    h.dispose();
    h = createHarness();
    pnpmGated(60); // one hour: 7.1.2 (2 days old) is past it
    ({ result } = await h.plan());
    expect((result.run_order as Step[]).some((s) => s.release_age)).toBe(false);
  });

  it("a gate is read, but the publish time could not be: NOT CHECKED, never silent", async () => {
    pnpmGated(10080, [], true);
    const { result } = await h.plan();
    const held = (result.run_order as Step[]).filter((s) => s.release_age);
    expect(held).toHaveLength(1);
    expect(held[0].release_age).toMatchObject({ held: null, package: "cross-spawn", version: "7.1.2", published_at: null, clears_at: null });
    expect(held[0].release_age!.text).toContain("could not be read in this call, so whether pnpm installs it now is NOT CHECKED");
    expect(result.summary).toMatch(/release-age gate and when its release was published could not be read: whether the gate holds it back is NOT CHECKED/);
  });
});

describe("C6: the plan as a document", () => {
  it("summary and run_order come first, recommendations last", async () => {
    pnpmGated(null);
    const { result } = await h.plan();
    const keys = Object.keys(result);
    expect(keys.slice(0, 6)).toEqual(["summary", "partial", "rows_not_checked", "run_order", "run_order_note", "after_run"]);
    expect(keys[keys.length - 1]).toBe("recommendations");
    const text = JSON.stringify(result);
    expect(text.indexOf('"summary"')).toBeLessThan(text.indexOf('"recommendations"'));
    expect(text.indexOf('"run_order"')).toBeLessThan(text.indexOf('"recommendations"'));
  });

  const row = (pkg: string, from: string, to: string, run: string, extra: Partial<SequencedRow> = {}, ecosystem = "npm"): SequencedRow => ({
    package: pkg,
    ecosystem,
    currentVersion: from,
    targetVersion: to,
    action: "upgrade_direct",
    reasons: [],
    commands: [{ dir: ".", run }],
    upgradeCommands: [{ dir: ".", command: run }],
    ...extra,
  });

  it.each([
    ["npm range to the next major", row("multer", "1.4.5-lts.1", "2.0.2", 'npm install "multer@^2.0.2"'), [{ package: "multer", from: "1.4.5-lts.1", to: "2.0.2" }]],
    ["a 0.x minor counts as a major", row("esbuild", "0.18.20", "0.25.0", "pnpm up \"esbuild@^0.25.0\""), [{ package: "esbuild", from: "0.18.20", to: "0.25.0" }]],
    ["an exact pin across a major", row("happy-dom", "9.20.3", "21.0.0", "npm install happy-dom@21.0.0 --save-exact"), [{ package: "happy-dom", from: "9.20.3", to: "21.0.0" }]],
    ["a cargo add across a major", row("git2", "0.13.25", "0.21.0", 'cargo add "git2@0.21.0"', {}, "crates.io"), [{ package: "git2", from: "0.13.25", to: "0.21.0" }]],
    ["a patch is not", row("ws", "8.17.0", "8.17.1", 'npm install "ws@^8.17.1"'), []],
    ["a minor above 1.0 is not", row("axios", "1.4.0", "1.12.0", 'npm install "axios@^1.12.0"'), []],
    [
      "an in-range refresh is not",
      { ...row("minimist", "1.2.5", "1.2.8", "npm update minimist"), action: "lockfile_refresh", upgradeCommands: undefined, refreshCommands: [{ dir: ".", command: "npm update minimist" }] },
      [],
    ],
    ["a go get on one major line is not", row("github.com/gorilla/websocket", "v1.4.2", "v1.5.3", "go get github.com/gorilla/websocket@v1.5.3", {}, "Go"), []],
  ])("%s", (_label, r, expected) => {
    const out = buildRunOrder({ rows: [r as SequencedRow], totalRows: 1, heldUnclean: () => false });
    expect(out.run_order).toHaveLength(1);
    const step = out.run_order[0];
    expect(step.crosses_major ?? []).toEqual(expected);
    if ((expected as unknown[]).length > 0) {
      expect(step.review).toMatch(/crosses a major version: .*Read upgrade_impact for .* before running this step\./);
      expect(out.run_order_note).toContain("Step 1 crosses a major version (crosses_major on the step): read upgrade_impact for it before running the script; the order is kept");
    } else {
      expect(step.review).toBeUndefined();
      expect(out.run_order_note).not.toContain("crosses a major");
    }
  });

  it("a refresh is marked only by the copies it serves (prettier: minimatch 3.1.2 refreshed, 9.0.2 waits on a parent)", () => {
    const refreshed: SequencedRow = { ...row("minimatch", "3.1.2", "3.1.4", "yarn up -R minimatch"), action: "lockfile_refresh", upgradeCommands: undefined, refreshCommands: [{ dir: ".", command: "yarn up -R minimatch" }] };
    const waiting: SequencedRow = { package: "minimatch", ecosystem: "npm", currentVersion: "9.0.2", targetVersion: "11.0.8", action: "upgrade_parent_unverified", reasons: [], commands: [] };
    const out = buildRunOrder({ rows: [refreshed, waiting], totalRows: 2, heldUnclean: () => false });
    expect(out.run_order.map((s) => s.run)).toEqual(["yarn up -R minimatch"]);
    expect(out.run_order[0].crosses_major).toBeUndefined();
  });

  it("a resolution step is marked only by the copies whose rows run it (excalidraw: postcss 8.4.8 served, 7.0.39 not)", () => {
    const served: SequencedRow = { package: "postcss", ecosystem: "npm", currentVersion: "8.4.8", targetVersion: "8.5.23", action: "lockfile_refresh", reasons: [], commands: [{ dir: "a", run: 'npm pkg set "resolutions.postcss=8.5.34"' }, { dir: "a", run: "yarn install" }] };
    const other: SequencedRow = { package: "postcss", ecosystem: "npm", currentVersion: "7.0.39", targetVersion: "8.5.23", action: "override_or_replace", reasons: [], commands: [] };
    const out = buildRunOrder({ rows: [served, other], totalRows: 2, heldUnclean: () => false });
    expect(out.run_order.some((s) => s.crosses_major)).toBe(false);
  });

  it("a parent upgrade that moves the lever across a major is marked on the lever's step", () => {
    const r: SequencedRow = {
      package: "postcss",
      ecosystem: "npm",
      currentVersion: "7.0.35",
      targetVersion: "8.4.31",
      action: "upgrade_parent",
      reasons: [],
      commands: [{ dir: ".", run: 'npm install "vuepress@^2.0.0"' }],
      parentUpgrades: [{ parent: "vuepress", levers: [{ name: "vuepress", version: "1.8.2", to: "2.0.0", commands: [{ dir: ".", command: 'npm install "vuepress@^2.0.0"' }] }] }],
    };
    const out = buildRunOrder({ rows: [r], totalRows: 1, heldUnclean: () => false });
    // And the row it serves, whose copy the step moves across a major too (fix round a1201, R3B: lit's npm update table moved ajv 7 -> 8 unmarked).
    expect(out.run_order[0].crosses_major).toEqual([{ package: "vuepress", from: "1.8.2", to: "2.0.0" }, { package: "postcss", from: "7.0.35", to: "8.4.31" }]);
  });
});

describe("C5: a plan this call's time cut short", () => {
  it("says INCOMPLETE first, with the count and to call again; partial is true; no safe-to-run claim", async () => {
    // A direct dependency with a fix; OSV.dev answers the installed release at once and its fix late,
    // past what this call's budget leaves for the target checks.
    h.ADVISORIES = { "lodash.template": [adv("GHSA-35jh-r3h4-6jhm", "lodash.template", fixedIn("4.5.1"), "npm", "HIGH")] };
    h.NPM = { "lodash.template": { latest: "4.5.1", versions: { "4.5.0": {}, "4.5.1": {} } } };
    h.npmProject({ "lodash.template": "^4.5.0" }, {}, { "lodash.template": { version: "4.5.0" } });
    withTimesAndDelays({}, (name, version) => (name === "lodash.template" && version === "4.5.1" ? 4_000 : 0));
    process.env.FOURDA_CALL_BUDGET_MS = "3000";
    const live = await h.live();
    const { executeUpgradePlanner } = await import("../tools/upgrade-planner.js");
    const result = (await runWithCallBudget(Date.now(), () => executeUpgradePlanner(null as never, { project_path: h.dir, max_recommendations: 50 }, live))) as Record<string, any>;
    expect(result.partial).toBe(true);
    expect(result.rows_not_checked).toBeGreaterThan(0);
    expect(result.summary).toMatch(/^INCOMPLETE: \d+ of the \d+ rows? shown (was|were) not checked in this call \(this call's time budget \(3 s\) ran out before it could check them\)/);
    expect(result.summary).toContain("Call upgrade_planner again");
    expect(result.run_order_note).not.toMatch(/safe to run/i);
    expect(JSON.stringify(result.summary)).not.toMatch(/safe to run/i);
  }, 20_000);

  it("a lookup that ran out of time inside a call with time to spare: partial until the set stops changing, never forever", async () => {
    const { BudgetWatch, decidePartial } = await import("../tools/upgrade-plan-review.js");
    const timed = (pkg: string) => ({ ecosystem: "npm", package: pkg, currentVersion: "1.0.0", action: "lockfile_refresh", risk: "high", reasons: [`whether the dependencies ${pkg} 2.0.0 holds are affected was NOT CHECKED (the OSV.dev lookup did not finish in time)`] });
    const persistent = { ecosystem: "npm", package: "z", currentVersion: "1.0.0", action: "upgrade_direct", risk: "high", reasons: ["NOT CHECKED: 2.0.0 was not confirmed free of z's known advisories, so no target is given"] };
    const key = `settling-${Date.now()}`;
    // First call: two time-marked rows, nothing remembered: partial ("settling").
    expect(decidePartial(key, [timed("a"), timed("b"), persistent], new BudgetWatch())).toEqual({ why: "settling", notChecked: 3 });
    // Second call: one settled; the set changed: still partial.
    expect(decidePartial(key, [timed("a"), persistent], new BudgetWatch())).toEqual({ why: "settling", notChecked: 2 });
    // Third call: the same set: not time, so not partial (the rows still say NOT CHECKED).
    expect(decidePartial(key, [timed("a"), persistent], new BudgetWatch())).toEqual({ why: null, notChecked: 2 });
    // A row with no time words never makes a plan partial on its own.
    expect(decidePartial(`${key}-2`, [persistent], new BudgetWatch())).toEqual({ why: null, notChecked: 1 });
  });

  it("a complete plan: partial false, no INCOMPLETE, the note as before", async () => {
    h.ADVISORIES = { "lodash.template": [adv("GHSA-35jh-r3h4-6jhm", "lodash.template", fixedIn("4.5.1"), "npm", "HIGH")] };
    h.NPM = { "lodash.template": { latest: "4.5.1", versions: { "4.5.0": {}, "4.5.1": {} } } };
    h.npmProject({ "lodash.template": "^4.5.0" }, {}, { "lodash.template": { version: "4.5.0" } });
    const { result } = await h.plan();
    expect(result.partial).toBe(false);
    expect(result.rows_not_checked).toBe(0);
    expect(result.summary).not.toMatch(/INCOMPLETE/);
    expect(result.run_order_note).toMatch(/^run_order is 1 step for 1 of the 1 row shown, to run from the first step to the last, each in the directory it names; the order is planned .* but this tool did not execute it/);
  });
});
