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
import { LEDGER_FILE, ledgerEntries, recordVerdicts, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { mergeCargoBare, mergeNpmPicks, type MergeItem } from "../tools/dependency-check-resolution.js";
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
    expect(held("unknown", ...Array.from({ length: 21 }, (_, i): [string, string] => [`1.0.${i}`, "wait"]), ["2.0.0", "unknown"])).toBeUndefined();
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
    // Neither judged: one answer, as before.
    expect(bare("unknown").resolution).toBeUndefined();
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
    expect(get(`${MOD}/ssh/agent`)).toContain(`(asked as "v0.17.0" of "${MOD}", in the module "${MOD}" that this path is in)`);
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
    expect(decide(MOD, L(MOD, "proceed", 50), L(ssh, "avoid", 20, inMod))).toContain(`of "${ssh}", in the module "${MOD}"`);
    expect(decide(`${MOD}/acme`, L(`${MOD}/acme`, "proceed", 50, inMod), L(ssh, "avoid", 20, inMod))).toContain("answered avoid");
    // A nested module at the same version is held by its parent's hold (the closed side), and not cleared by its pass.
    expect(decide(`${MOD}/sdk`, L(`${MOD}/sdk`, "proceed", 50), L(MOD, "avoid", 20))).toContain("answered avoid");
    expect(decide(`${MOD}/sdk`, L(MOD, "proceed", 20))).toContain("no dependency_check verdict");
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
