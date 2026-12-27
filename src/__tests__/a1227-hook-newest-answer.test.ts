// SPDX-License-Identifier: Apache-2.0
/**
 * Fourth review of 2026-12-27: the newest hold for a release holds every reading that installs it.
 *
 * F1: `npm@11.21.3` was answered proceed, then `<=11` answered avoid with 11.21.3 on its line, and the exact version stayed
 * cleared for the rest of its 24 hours: it was decided by its own answers alone (in 6.7.2 too). F4: an answer that judged
 * two releases, one `wait` and one that could not be checked, is `unknown`, and its `wait` was passed over. G1: a hold for a
 * Go module did not hold a package path inside it (in 6.7.2 too). F3: past the bound of locked releases the denial named the
 * very call that cannot clear the edit.
 */

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE, ledgerEntries, MAX_HELD, recordVerdicts, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { mergeCargoBare, mergeCargoPartial, mergeNpmPicks, type MergeItem } from "../tools/dependency-check-resolution.js";
import { MAX_LOCKED_JUDGED, runDependencyCheck } from "../tools/dependency-check.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-newest-"));
const home = join(root, "data");
const project = join(root, "project");
const saved: Record<string, string | undefined> = {};
let restore: () => void;
let net: Net;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => {
  restore();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  rmSync(home, { recursive: true, force: true });
  for (const dir of [home, project]) mkdirSync(dir, { recursive: true });
  for (const key of ["FOURDA_MCP_HOME", "GOPRIVATE"]) saved[key] = process.env[key];
  process.env.FOURDA_MCP_HOME = home;
  delete process.env.GOPRIVATE;
  net = emptyNet();
  stubNet(net);
});
afterEach(async () => {
  await recordVerdicts([]);
  vi.unstubAllGlobals();
  for (const [key, value] of Object.entries(saved)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

const read = (): LedgerEntry[] =>
  readFileSync(join(home, LEDGER_FILE), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as LedgerEntry);
const check = async (ecosystem: string, name: string, to: string, server = new LiveIntelligence(new Database(":memory:"))): Promise<LedgerEntry> => {
  await runDependencyCheck(noDb, { items: [{ ecosystem, package: name, to }] }, server);
  await recordVerdicts([]);
  return read().at(-1)!;
};
/** The denial's own text, or "" when the call goes ahead. */
const ask = (tool_name: string, tool_input: Record<string, unknown>): string => {
  const out = respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, Date.now(), 60_000);
  return out === "" ? "" : (JSON.parse(out) as { hookSpecificOutput: { permissionDecisionReason: string } }).hookSpecificOutput.permissionDecisionReason;
};
const bash = (command: string) => ask("Bash", { command });
const write = (file: string, content: string) => ask("Write", { file_path: join(project, file), content });
const crate = (versions: Record<string, number>) => ({
  versions: Object.entries(versions).map(([num, age]) => ({ num, created_at: daysAgo(age) })),
  sparse: Object.keys(versions).map((vers) => ({ name: "serde", vers, deps: [], features: {}, yanked: false, cksum: "0".repeat(64) })),
});
const put = (...lines: object[]) => writeFileSync(join(home, LEDGER_FILE), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
const line = (ecosystem: string, name: string, verdict: string, age: number, version: string, extra: Record<string, unknown> = {}) => ({
  sv: "6.7.3",
  t: new Date(Date.now() - age * 60_000).toISOString(),
  ecosystem,
  package: name,
  version,
  verdict,
  ...extra,
});

describe("F1, through dependency_check: an exact version is held by a later avoid for it, whatever that was asked as", () => {
  const npm = () => [write("package.json", '{"dependencies":{"left-pad":"1.3.0"}}'), bash("npm install left-pad@1.3.0")];
  it("npm: a pass for 1.3.0, then an avoid for <=1.3.9 that names it; asked again exactly with the advisory gone, it goes ahead", async () => {
    net.npm["left-pad"] = npmDoc("left-pad", { "1.2.0": { at: daysAgo(900) }, "1.3.0": { at: daysAgo(700) } });
    await check("npm", "left-pad", "1.3.0");
    expect(npm()).toEqual(["", ""]);
    net.osv = [advisory("GHSA-zq-test", "npm", "left-pad", "1.3.1", { severity: "HIGH" })];
    expect(await check("npm", "left-pad", "<=1.3.9")).toMatchObject({ version: "1.3.0", requested: "<=1.3.9", verdict: "avoid" });
    for (const out of npm()) {
      expect(out).toContain('dependency_check answered avoid for the release "1.3.0" (asked as "<=1.3.9")');
      expect(out).toContain('Its proceed for "1.3.0" at ');
      expect(out).toContain('Check "1.3.0" again with dependency_check');
    }
    net.osv = [];
    await check("npm", "left-pad", "1.3.0");
    expect(npm()).toEqual(["", ""]);
  });
  it("crates.io: =1.0.200 and an avoid for bare 1.0.200 that held it; not one that held the fresh pick alone", async () => {
    net.crates["serde"] = crate({ "1.0.200": 900, "1.0.230": 60 });
    const pinned = () => [write("Cargo.toml", '[dependencies]\nserde = "=1.0.200"\n'), bash("cargo add serde@=1.0.200")];
    await check("crates.io", "serde", "=1.0.200");
    net.osv = [advisory("GHSA-zq-new", "crates.io", "serde", null, { severity: "HIGH", introduced: "1.0.210" })];
    expect(await check("crates.io", "serde", "1.0.200")).toMatchObject({ verdict: "avoid", held: ["1.0.230"] });
    expect(pinned()).toEqual(["", ""]);
    net.osv = [advisory("GHSA-zq-old", "crates.io", "serde", "1.0.201", { severity: "HIGH" })];
    expect(await check("crates.io", "serde", "1.0.200")).toMatchObject({ verdict: "avoid", held: ["1.0.200"] });
    for (const out of pinned()) expect(out).toContain('answered avoid for the release "1.0.200" (asked as "1.0.200")');
  });
});

describe("F1, line by line", () => {
  const EXACT: Array<[string, string, string, string, string, string]> = [
    // ecosystem, name, release, another, the exact command, a range the hold was asked as
    ["npm", "left-pad", "1.3.0", "1.2.0", "npm install left-pad@1.3.0", "^1"],
    ["PyPI", "requests", "2.32.0", "2.31.0", "pip install requests==2.32.0", ">=2"],
    ["crates.io", "serde", "1.0.200", "1.0.199", "cargo add serde@=1.0.200", "^1"],
    ["Go", "golang.org/x/text", "v0.21.0", "v0.20.0", "go get golang.org/x/text@v0.21.0", "v0"],
  ];
  it.each(EXACT)("%s", (eco, name, release, other, command, range) => {
    const pass = line(eco, name, "proceed", 50, release);
    const hold = (verdict: string, version: string, extra: object = {}, age = 20) => line(eco, name, verdict, age, version, { requested: range, ...extra });
    const decide = (...lines: object[]) => {
      put(...lines);
      return bash(command);
    };
    expect(decide(pass)).toBe("");
    for (const verdict of ["avoid", "wait"]) expect(decide(pass, hold(verdict, release))).toContain(`dependency_check answered ${verdict} for the release "${release}" (asked as "${range}")`);
    // Named beside another release, held or not; and by a hold that lists fewer than it judged.
    expect(decide(pass, hold("avoid", other, { also: [release] }))).toContain("answered avoid");
    expect(decide(pass, hold("avoid", other, { also: [release], held: [release] }))).toContain("answered avoid");
    expect(decide(pass, hold("avoid", release, { also: [other], held: [other] }))).toBe("");
    expect(decide(pass, hold("avoid", other, { more: true }))).toContain("judged more releases than the ledger lists for it");
    // The other direction: a hold before the pass, one for another release, a pass or an unknown after.
    expect(decide(hold("avoid", release, {}, 55), pass)).toBe("");
    expect(decide(pass, hold("avoid", other))).toBe("");
    expect(decide(pass, hold("proceed", release))).toBe("");
    expect(decide(pass, hold("unknown", release))).toBe("");
    expect(decide(pass, hold("avoid", release), line(eco, name, "proceed", 10, release))).toBe("");
    // A pass that judged other releases too was given for this one: a hold for another says nothing of it.
    expect(decide({ ...pass, requested: "latest", also: [other], more: true }, hold("avoid", other))).toBe("");
  });
});

describe("F4: a wait beside a release that could not be checked", () => {
  it("through dependency_check: a bare version that was never published, whose fresh pick is now inside the hold", async () => {
    net.crates["serde"] = crate({ "1.0.200": 900, "1.0.230": 60 });
    const toml = (spec: string) => write("Cargo.toml", `[dependencies]\nserde = "${spec}"\n`);
    expect(await check("crates.io", "serde", "^1.0.210")).toMatchObject({ version: "1.0.230", verdict: "proceed" });
    expect(toml("^1.0.210")).toBe("");
    // The release's age is read again, and it is a day old (a list that was wrong, or a release replaced).
    net.crates["serde"] = crate({ "1.0.200": 900, "1.0.230": 1 });
    expect(await check("crates.io", "serde", "1.0.220")).toMatchObject({ version: "1.0.220", verdict: "unknown", also: ["1.0.230"], held: ["1.0.230"] });
    const out = toml("^1.0.210");
    expect(out).toContain('dependency_check held for the release "1.0.230" in an answer that is otherwise unknown (asked as "1.0.220")');
    expect(out).toContain('Check "^1.0.210" again with dependency_check');
    net.crates["serde"] = crate({ "1.0.200": 900, "1.0.230": 60 });
    await check("crates.io", "serde", "^1.0.210");
    expect(toml("^1.0.210")).toBe("");
  });
  it("the server's line: an unknown answer lists what it held, whole or not at all, and nothing when nothing was", () => {
    const held = (verdict: string, ...judged: Array<[string, string]>) => ledgerEntries([{ ecosystem: "npm", package: "x", to: "1.0.0", verdict, resolution: { judged: judged.map(([version, v]) => ({ version, verdict: v })) } }])[0].held;
    expect(held("unknown", ["1.0.0", "wait"], ["1.2.0", "unknown"])).toEqual(["1.0.0"]);
    // One release judged, beside one that is not even named.
    expect(held("unknown", ["1.0.0", "wait"])).toEqual(["1.0.0"]);
    expect(held("unknown", ["1.0.0", "proceed"], ["1.2.0", "unknown"])).toBeUndefined();
    // Whole or not at all: as many as the bound are listed (more than one answer holds), one more are not.
    expect(held("unknown", ...Array.from({ length: MAX_HELD }, (_, i): [string, string] => [`1.0.${i}`, "wait"]), ["2.0.0", "unknown"])).toHaveLength(MAX_HELD);
    expect(held("unknown", ...Array.from({ length: MAX_HELD + 1 }, (_, i): [string, string] => [`1.0.${i}`, "wait"]), ["2.0.0", "unknown"])).toBeUndefined();
    expect(held("proceed", ["1.0.0", "wait"], ["1.2.0", "proceed"])).toBeUndefined();
  });
  it("the merges keep what the finished check found", () => {
    const item = (to: string, verdict: string, extra: object = {}) =>
      ({ ecosystem: "npm", package: "x", to, to_requested: "^1", verdict, reason: `r-${verdict}`, signals: verdict === "unknown" ? [] : [{ id: "release_age", value: null, effect: verdict, evidence: "" }], ...extra }) as unknown as MergeItem;
    const pick = mergeNpmPicks(item("1.0.5", "wait"), item("1.0.9", "unknown"), "latest");
    expect(pick).toMatchObject({ verdict: "unknown", resolution: { judged: [{ version: "1.0.5", verdict: "wait" }, { version: "1.0.9", verdict: "unknown" }] } });
    expect(ledgerEntries([pick])[0]).toMatchObject({ verdict: "unknown", held: ["1.0.5"] });
    // A bare crates.io version cut short beside a caret check that finished.
    const bare = (caret: string) => mergeCargoBare(item("1.0.0", "unknown", { not_checked: "time_budget" }), item("1.0.9", caret), "1.0.0", "1.0.0");
    expect(ledgerEntries([bare("wait")])[0]).toMatchObject({ verdict: "unknown", also: ["1.0.9"], held: ["1.0.9"] });
    expect(bare("avoid")).toMatchObject({ verdict: "avoid" });
    // Neither judged: one answer, as before, which no longer says that both were judged.
    expect(bare("unknown").resolution).toBeUndefined();
    expect(bare("unknown").to_read_as).toContain("Neither was judged");
    // H3: what was cut short is said, and "Both were judged" only where both were.
    const cut = bare("wait") as MergeItem & { to_read_as: string };
    for (const text of [cut.reason, cut.to_read_as]) {
      expect(text).toContain("1.0.0 itself could not be checked, so only 1.0.9 was judged");
      expect(text).not.toContain("Both were judged");
    }
    const unresolved = mergeCargoBare(item("1.0.0", "proceed"), item("1.0.0", "unknown", { to_requested: undefined }), "1.0.0", "1.0.0") as MergeItem & { to_read_as: string };
    expect(unresolved.to_read_as).toContain("What a fresh resolve installs could not be determined, so only 1.0.0 was judged");
    const whole = mergeCargoBare(item("1.0.0", "proceed"), item("1.0.9", "wait"), "1.0.0", "1.0.0") as MergeItem & { to_read_as: string };
    for (const text of [whole.reason, whole.to_read_as]) expect(text).toContain("Both were judged");
    const partial = (locked: string) => mergeCargoPartial(item("1.0.9", "proceed"), [item("1.0.0", locked)], "1", "^1").reason;
    expect(partial("review")).toContain("Both were judged; the worse verdict stands.");
    expect(partial("unknown")).toContain("One of them could not be checked; the worse verdict stands.");
    expect(partial("unknown")).not.toContain("Both were judged");
    // H4: the bare version is the newest release too: one release, with what the caret check found when the exact one was cut.
    const newest = (exact: string, caret: string) => mergeCargoBare(item("1.0.9", exact, exact === "unknown" ? { not_checked: "time_budget" } : {}), item("1.0.9", caret), "1.0.9", "1.0.9");
    expect(newest("unknown", "wait")).toMatchObject({ verdict: "unknown", resolution: { judged: [{ version: "1.0.9", verdict: "wait" }] } });
    expect(ledgerEntries([newest("unknown", "wait")])[0]).toMatchObject({ verdict: "unknown", held: ["1.0.9"] });
    expect(newest("unknown", "avoid")).toMatchObject({ verdict: "avoid", resolution: { judged: [{ version: "1.0.9", verdict: "avoid" }] } });
    expect(newest("unknown", "proceed")).toMatchObject({ verdict: "unknown" });
    expect(ledgerEntries([newest("unknown", "proceed")])[0].held).toBeUndefined();
    expect(newest("review", "wait").resolution!.judged).toMatchObject([{ version: "1.0.9", verdict: "review" }]);
  });
  it("the hook: held by what an unknown line lists, and by nothing on one that lists nothing", () => {
    const pass = line("npm", "left-pad", "proceed", 50, "1.2.0", { requested: "^1" });
    const unknown = (extra: object, age = 20) => line("npm", "left-pad", "unknown", age, "1.0.0", { requested: "<=1.2", also: ["1.2.0"], ...extra });
    const range = (...lines: object[]) => {
      put(...lines);
      return bash("npm install left-pad@^1");
    };
    expect(range(pass, unknown({ held: ["1.2.0"] }))).toContain('held for the release "1.2.0" in an answer that is otherwise unknown');
    expect(range(pass, unknown({ held: ["1.0.0"] }))).toBe("");
    expect(range(pass, unknown({}))).toBe("");
    expect(range(pass, unknown({ more: true }))).toBe("");
    expect(range(unknown({ held: ["1.2.0"] }, 55), pass)).toBe("");
    // A pass whose list is cut is held by any later hold, this one included.
    expect(range({ ...pass, more: true }, unknown({ held: ["1.0.0"] }))).toContain("an answer that is otherwise unknown");
    expect(range({ ...pass, more: true }, unknown({}))).toBe("");
    // For the exact version too, and an unknown answer still clears nothing.
    put(line("npm", "left-pad", "proceed", 50, "1.2.0"), unknown({ held: ["1.2.0"] }));
    expect(bash("npm install left-pad@1.2.0")).toContain("otherwise unknown");
    put(unknown({ held: ["1.0.0"] }));
    expect(bash("npm install left-pad@1.2.0")).toContain("dependency_check");
  });
});

describe("G1: a hold for a Go module holds each path in it", () => {
  const MOD = "example.com/xcrypto";
  const get = (path: string, v = "v0.17.0") => bash(`go get ${path}@${v}`);
  it("through dependency_check: a pass for a package path, then an avoid for its module, and the other way round", async () => {
    net.go[MOD] = { info: { "v0.17.0": daysAgo(400) }, mods: { "*": `module ${MOD}\n` } };
    expect(await check("Go", `${MOD}/ssh/agent`, "v0.17.0")).toMatchObject({ package: `${MOD}/ssh/agent`, verdict: "proceed", go_module: MOD });
    expect(await check("Go", MOD, "v0.17.0")).toMatchObject({ package: MOD, verdict: "proceed" });
    expect([get(`${MOD}/ssh/agent`), get(MOD)]).toEqual(["", ""]);
    net.osv = [advisory("GHSA-zq-go", "Go", MOD, "0.18.0", { severity: "HIGH" })];
    expect(await check("Go", MOD, "v0.17.0")).toMatchObject({ verdict: "avoid" });
    expect(get(`${MOD}/ssh/agent`)).toContain(`(asked as "v0.17.0" of "${MOD}", the module this path is in)`);
    expect(get(MOD)).toContain("answered avoid");
    net.osv = [];
    await check("Go", `${MOD}/ssh/agent`, "v0.17.0");
    expect(get(`${MOD}/ssh/agent`)).toBe("");
    // The path's pass clears the path alone; the module keeps its own answer.
    expect(get(MOD)).toContain("answered avoid");
  });
  it("line by line: the module, its paths and a nested module are held; a neighbour, another version and an older hold are not", () => {
    const L = (path: string, verdict: string, age: number, extra: Record<string, unknown> = {}) => line("Go", path, verdict, age, "v0.17.0", extra);
    const decide = (path: string, ...lines: object[]) => {
      put(...lines);
      return get(path);
    };
    const ssh = `${MOD}/ssh`;
    const inMod = { go_module: MOD };
    for (const verdict of ["avoid", "wait"]) expect(decide(ssh, L(ssh, "proceed", 50, inMod), L(MOD, verdict, 20))).toContain(`answered ${verdict}`);
    // A hold asked for one path is for its module: for the module itself and for another path of it.
    expect(decide(MOD, L(MOD, "proceed", 50), L(ssh, "avoid", 20, inMod))).toContain(`of "${ssh}", a path in this module)`);
    expect(decide(`${MOD}/acme`, L(`${MOD}/acme`, "proceed", 50, inMod), L(ssh, "avoid", 20, inMod))).toContain(`of "${ssh}", in the module "${MOD}" that this path is in)`);
    // Fifth review (H1): a nested module that passed as a module of its own (no go_module on its line) is held by its own
    // module's holds, in whatever order the call wrote them, not by its parent's; and by no pass but its own cleared.
    const sdk = `${MOD}/sdk`;
    expect(decide(sdk, L(sdk, "proceed", 50), L(MOD, "avoid", 20))).toBe("");
    expect(decide(sdk, L(sdk, "review", 20), L(MOD, "avoid", 20))).toBe("");
    expect(decide(sdk, L(sdk, "proceed", 50), L(sdk, "avoid", 20))).toContain("answered avoid");
    expect(decide(sdk, L(sdk, "proceed", 50), L(`${sdk}/log`, "avoid", 20, { go_module: sdk }))).toContain("a path in this module");
    expect(decide(`${sdk}/log`, L(`${sdk}/log`, "proceed", 50, { go_module: sdk }), L(MOD, "avoid", 20))).toBe("");
    expect(decide(`${sdk}/log`, L(`${sdk}/log`, "proceed", 50, { go_module: sdk }), L(sdk, "avoid", 20))).toContain(`of "${sdk}", the module this path is in)`);
    // A field that cannot be true does not say which module the path is in: a hold of any module above it holds.
    for (const go_module of ["example.org/x", "", 7, null, `${MOD}/sd`]) expect(decide(sdk, L(sdk, "proceed", 50, { go_module }), L(MOD, "avoid", 20)), JSON.stringify(go_module)).toContain("answered avoid");
    expect(decide(`${MOD}/sdk`, L(MOD, "proceed", 20))).toContain("no dependency_check verdict");
    // (At a path boundary: a neighbour whose name starts with the module's is not inside it.)
    expect(decide(`${MOD}2`, L(`${MOD}2`, "proceed", 50, { go_module: "" }), L(MOD, "avoid", 20))).toBe("");
    // Not at a path boundary, not the parent of the module, not another version, not before the pass.
    expect(decide(`${MOD}2`, L(`${MOD}2`, "proceed", 50), L(MOD, "avoid", 20))).toBe("");
    expect(decide(MOD, L(MOD, "proceed", 50), L(`${MOD}/sdk`, "avoid", 20))).toBe("");
    expect(decide(ssh, L(ssh, "proceed", 50, inMod), { ...L(MOD, "avoid", 20), version: "v0.16.0" })).toBe("");
    expect(decide(ssh, L(MOD, "avoid", 55), L(ssh, "proceed", 50, inMod))).toBe("");
    // The order in the ledger, across the two names: the path's newer pass takes the module's hold back, not the module's pass.
    expect(decide(ssh, L(ssh, "proceed", 50, inMod), L(MOD, "avoid", 20), L(ssh, "proceed", 10, inMod))).toBe("");
    expect(decide(ssh, L(ssh, "proceed", 50, inMod), L(MOD, "avoid", 20), L(MOD, "proceed", 10))).toContain("answered avoid");
    // A go_module that does not hold the path it stands beside is not read.
    for (const go_module of ["example.com", "example.org/x", "", 7]) expect(decide(`${MOD}/acme`, L(`${MOD}/acme`, "proceed", 50, inMod), L("example.net/other", "avoid", 20, { go_module }))).toBe("");
    // In go.mod too, and in no other ecosystem.
    put(L(MOD, "proceed", 50), L(ssh, "avoid", 20, inMod));
    expect(write("go.mod", `module x.y/z\n\ngo 1.21\n\nrequire ${MOD} v0.17.0\n`)).toContain("answered avoid");
    put(line("npm", "@s/a", "proceed", 50, "1.0.0"), line("npm", "@s", "avoid", 20, "1.0.0"));
    expect(bash("npm install @s/a@1.0.0")).toBe("");
  });
});

describe("H1, through dependency_check: a parent module and its nested modules in one call", () => {
  it("the nested modules that pass go ahead beside the parent's avoid, in any order and asked again; the parent is held", async () => {
    const PARENT = "example.com/otel";
    const nested = [`${PARENT}/trace`, `${PARENT}/metric/log`];
    for (const path of [PARENT, ...nested]) net.go[path] = { info: { "v1.38.0": daysAgo(400) }, mods: { "*": `module ${path}\n` } };
    net.osv = [advisory("GHSA-zq-otel", "Go", PARENT, "1.39.0", { severity: "HIGH" })];
    const all = [...nested, PARENT];
    for (const order of [all, all, [...all].reverse()]) {
      await runDependencyCheck(noDb, { items: order.map((name) => ({ ecosystem: "Go", package: name, to: "v1.38.0" })) }, new LiveIntelligence(new Database(":memory:")));
      await recordVerdicts([]);
      const lines = read().slice(-3);
      for (const path of nested) {
        const own = lines.find((l) => l.package === path)!;
        expect(own.verdict, own.reason).toBe("proceed");
        expect(own.go_module).toBeUndefined();
        expect(bash(`go get ${path}@v1.38.0`), path).toBe("");
      }
      expect(write("go.mod", `module x.y/z\n\ngo 1.21\n\nrequire (\n\t${nested[0]} v1.38.0\n\t${nested[1]} v1.38.0\n)\n`)).toBe("");
      expect(bash(`go get ${PARENT}@v1.38.0`)).toContain("answered avoid");
    }
    // A nested module with no answer of its own is not cleared by anything here.
    expect(bash(`go get ${PARENT}/sdk@v1.38.0`)).toContain("no dependency_check verdict");
  });
});

describe("H2: a clock put back between a pass and a hold", () => {
  const now = Date.now();
  /** A line for left-pad 1.2.0 whose time is `at` ms from now, as the host's clock read then. */
  const L = (verdict: string, at: number, extra: Record<string, unknown> = {}) => ({ ...line("npm", "left-pad", verdict, 0, "1.2.0", extra), t: new Date(now + at).toISOString() });
  const S = 1000;
  const M = 60 * S;
  const exact = "npm install left-pad@1.2.0";
  const readings: Array<[string, string, Record<string, unknown>, Record<string, unknown>]> = [
    ["an exact version, held exactly", exact, {}, {}],
    ["an exact version, held as a range", exact, {}, { requested: "<=1.2" }],
    ["a range, held for its release", "npm install left-pad@^1", { requested: "^1" }, {}],
    ["a range, held for itself", "npm install left-pad@^1", { requested: "^1" }, { requested: "^1" }],
    ["a range, held for itself at another release", "npm install left-pad@^1", { requested: "^1" }, { requested: "^1", version: "1.1.0" }],
    ["a pass whose list is cut, held for another release", "npm install left-pad@^1", { requested: "^1", more: true }, { version: "1.1.0" }],
    ["a wait inside an unknown answer", "npm install left-pad@^1", { requested: "^1" }, { verdict: "unknown", held: ["1.2.0"], requested: "<=1.2" }],
  ];
  it.each(readings)("%s", (_label, command, asked, hold) => {
    const decide = (...lines: object[]) => {
      put(...lines);
      return bash(command);
    };
    for (const back of [1, S, M, 4 * M]) {
      // The pass was written first; the clock was put back; the hold carries the earlier time.
      expect(decide(L("proceed", -5 * M, asked), L("avoid", -5 * M - back, hold)), `back ${back} ms`).not.toBe("");
      // The same pair the other way round: the hold written first with the later time. One more check releases both.
      expect(decide(L("avoid", -5 * M, hold), L("proceed", -5 * M - back, asked)), `back ${back} ms, hold first`).not.toBe("");
      expect(decide(L("proceed", -5 * M, asked), L("avoid", -5 * M - back, hold), L("proceed", -S, asked))).toBe("");
      expect(decide(L("avoid", -5 * M, hold), L("proceed", -5 * M - back, asked), L("proceed", -S, asked))).toBe("");
    }
    // Where time and place agree nothing changed.
    expect(decide(L("avoid", -6 * M, hold), L("proceed", -5 * M, asked))).toBe("");
    expect(decide(L("proceed", -6 * M, asked), L("avoid", -5 * M, hold))).not.toBe("");
  });
  it("a range with no pass of its own: its ceiling's hold stands where time and place disagree", () => {
    const listed = { ...line("npm", "left-pad", "unknown", 0, "9.9.9", { not_checked: "private", private_rule: "listed" }), t: new Date(now - S).toISOString() };
    const range = (...lines: object[]) => {
      put(...lines, listed);
      return bash("npm install 'left-pad@<=1.2.0'");
    };
    expect(range(L("proceed", -5 * M), L("avoid", -6 * M))).toContain("answered avoid");
    expect(range(L("avoid", -5 * M), L("proceed", -6 * M))).toContain("answered avoid");
    expect(range(L("avoid", -6 * M), L("proceed", -5 * M))).toBe("");
  });
  it("a Go path and its module, whose lines stand under two names", () => {
    const MOD = "example.com/xcrypto";
    const G = (path: string, verdict: string, at: number, extra: Record<string, unknown> = {}) => ({ ...line("Go", path, verdict, 0, "v0.17.0", extra), t: new Date(now + at).toISOString() });
    const ssh = (at: number) => G(`${MOD}/ssh`, "proceed", at, { go_module: MOD });
    const get = (...lines: object[]) => {
      put(...lines);
      return bash(`go get ${MOD}/ssh@v0.17.0`);
    };
    expect(get(ssh(-5 * M), G(MOD, "avoid", -6 * M))).toContain("answered avoid");
    expect(get(G(MOD, "avoid", -5 * M), ssh(-6 * M))).toContain("answered avoid");
    expect(get(G(MOD, "avoid", -6 * M), ssh(-5 * M))).toBe("");
  });
  it("two passes, and two holds, are ordered by time as before", () => {
    put(L("avoid", -6 * M, { reason: "zq-first" }), L("wait", -7 * M, { reason: "zq-second" }));
    expect(bash(exact)).toContain("zq-first");
    // The newer pass by time is past its hour's window or not by its own time.
    put(L("proceed", -5 * M, { requested: "^1" }), L("proceed", -90 * M, { requested: "^1" }));
    expect(bash("npm install left-pad@^1")).toBe("");
  });
});

describe("F3: past the bound of locked releases, the denial says what to ask", () => {
  it.each(["1", "^1"])("serde = %j in a project that locks one release too many", async (spec) => {
    const locked = Array.from({ length: MAX_LOCKED_JUDGED + 1 }, (_, i) => `1.0.${100 + i}`);
    net.crates["serde"] = crate(Object.fromEntries([...locked, "1.0.900"].map((v, i) => [v, 900 - i])));
    const dir = join(root, "rust");
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n');
    const entry = (v: string) => `[[package]]\nname = "serde"\nversion = "${v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`;
    writeFileSync(join(dir, "Cargo.lock"), `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n${locked.map(entry).join("\n")}`);
    const server = () => {
      const live = new LiveIntelligence(new Database(":memory:"));
      const { entries, discovery } = scanProjectTree(dir);
      live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
      return live;
    };
    expect(await check("crates.io", "serde", spec, server())).toMatchObject({ verdict: "unknown" });
    const toml = (s: string) => write("Cargo.toml", `[dependencies]\nserde = "${s}"\n`);
    const out = toml(spec);
    expect(out).toContain('Ask for one release exactly (\\"=<version>\\"), or for a requirement that admits fewer of them.');
    expect(out).toContain(`Asking for "${spec}" again gets the same answer`);
    expect(out).not.toContain('dependency_check {"items"');
    await check("crates.io", "serde", "=1.0.110", server());
    expect(toml("=1.0.110")).toBe("");
    // Any other unknown answer names the call to make again, as before.
    put(line("crates.io", "serde", "unknown", 5, spec, { reason: "NOT CHECKED: crates.io did not answer" }));
    expect(toml(spec)).toContain('dependency_check {"items"');
  });
});
