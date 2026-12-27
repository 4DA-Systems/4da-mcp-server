// SPDX-License-Identifier: Apache-2.0
/**
 * Second review of 2026-12-27, N2: one answer can judge more than one release. `serde = "1.0.200"` is Cargo's ^1.0.200,
 * judged at 1.0.200 (what a Cargo.lock keeps) and at 1.0.230 (what a fresh resolve installs); an npm range is judged at
 * npm's pick and at the highest release it admits. The ledger line recorded one of the two, so an avoid recorded later for
 * the other did not hold the call, and cargo locked 1.0.230. The line now lists the others (`also`), and the hook holds on
 * a newer hold for any of them. Lines without the field read as before.
 *
 * Third review, T1: a hold is about the releases that were themselves held (`held`). An avoid for a bare 1.0.0 with
 * advisories also named the release a fresh resolve installs, and held a range answered proceed for that release in the
 * same call, however often it was asked again.
 *
 * Fifth part: a line lists at most 20 releases beside the one it records, and an answer for a crates.io `1` judges every
 * release the project's Cargo.lock holds. A line that is cut says so (`more`) and is read as speaking for every release.
 */

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { MAX_ALSO, MAX_HELD, LEDGER_FILE, ledgerEntries, recordVerdicts, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { runDependencyCheck } from "../tools/dependency-check.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-judged-"));
const home = join(root, "data");
const project = join(root, "project");
let outerHome: string | undefined;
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
  outerHome = process.env.FOURDA_MCP_HOME;
  process.env.FOURDA_MCP_HOME = home;
  net = emptyNet();
  const versions = { "1.0.200": 900, "1.0.210": 600, "1.0.230": 60 };
  net.crates["serde"] = {
    versions: Object.entries(versions).map(([num, age]) => ({ num, created_at: daysAgo(age) })),
    sparse: Object.keys(versions).map((vers) => ({ name: "serde", vers, deps: [], features: {}, yanked: false, cksum: "0".repeat(64) })),
  };
  stubNet(net);
});
afterEach(async () => {
  await recordVerdicts([]);
  vi.unstubAllGlobals();
  if (outerHome === undefined) delete process.env.FOURDA_MCP_HOME;
  else process.env.FOURDA_MCP_HOME = outerHome;
});

const read = (): LedgerEntry[] =>
  readFileSync(join(home, LEDGER_FILE), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as LedgerEntry);
/** One dependency_check call against the stubbed registries; its ledger lines. */
const check = async (to: string, ecosystem = "crates.io", name = "serde"): Promise<LedgerEntry> => {
  await runDependencyCheck(noDb, { items: [{ ecosystem, package: name, to }] }, new LiveIntelligence(new Database(":memory:")));
  await recordVerdicts([]);
  return read().at(-1)!;
};
/** One dependency_check call with several items of one package; the lines it wrote. */
const checkAll = async (ecosystem: string, name: string, ...to: string[]): Promise<LedgerEntry[]> => {
  await runDependencyCheck(noDb, { items: to.map((x) => ({ ecosystem, package: name, to: x })) }, new LiveIntelligence(new Database(":memory:")));
  await recordVerdicts([]);
  return read().slice(-to.length);
};
/** An advisory of one release alone. */
const only = (ecosystem: string, name: string, version: string) => {
  const a = advisory("GHSA-zq-test", ecosystem, name, version, { severity: "HIGH" });
  a.affected = [{ package: { ecosystem, name }, versions: [version], ranges: [{ type: "SEMVER", events: [{ introduced: version }, { last_affected: version }] }] }] as typeof a.affected;
  return a;
};
const ask = (tool_name: string, tool_input: Record<string, unknown>) => respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, Date.now(), 60_000);
const toml = (spec: string) => ask("Write", { file_path: join(project, "Cargo.toml"), content: `[dependencies]\nserde = "${spec}"\n` });

describe("through dependency_check itself", () => {
  it("the line for a bare Cargo version carries the release a fresh resolve installs; one for a range or an exact version carries none", async () => {
    expect(await check("1.0.200")).toMatchObject({ version: "1.0.200", requested: "1.0.200", verdict: "proceed", also: ["1.0.230"] });
    expect(await check("^1.0.200")).toMatchObject({ version: "1.0.230", requested: "^1.0.200", verdict: "proceed" });
    expect(await check("=1.0.200")).toMatchObject({ version: "1.0.200", verdict: "proceed" });
    expect(read().filter((e) => "also" in e)).toHaveLength(1);
    // The newest release asked bare is one release.
    expect(await check("1.0.230")).not.toHaveProperty("also");
  });
  it.each([
    ["the release installed, asked exactly", "=1.0.230"],
    ["the release installed, asked in Cargo's bare form", "1.0.230"],
    ["the release named, asked exactly", "=1.0.200"],
  ])("a pass for the bare version, then an avoid for %s: held", async (_label, asked) => {
    await check("1.0.200");
    expect(toml("1.0.200")).toBe("");
    const bad = asked.replace("=", "");
    const next = bad.replace(/\d+$/, (n) => String(Number(n) + 1));
    net.osv = [advisory("GHSA-zq-test", "crates.io", "serde", next, { severity: "HIGH" })];
    // The advisory is new since the first answer: only the release it affects is asked again, by a server that kept nothing.
    expect(await check(asked)).toMatchObject({ verdict: "avoid" });
    const out = toml("1.0.200");
    expect(out).toContain('"deny"');
    expect(out).toContain("dependency_check answered avoid");
    expect(ask("Bash", { command: "cargo add serde@1.0.200" })).toContain("dependency_check answered avoid");
  });
  it("the line for an npm range whose latest tag is not its highest release carries the highest", async () => {
    // npmDoc tags the last version given as latest: npm installs 1.2.0 for ^1, Yarn and pnpm can install 1.3.0.
    net.npm["left-pad"] = npmDoc("left-pad", { "1.3.0": { at: daysAgo(500) }, "1.2.0": { at: daysAgo(900) } });
    expect(await check("^1.0.0", "npm", "left-pad")).toMatchObject({ version: "1.2.0", requested: "^1.0.0", also: ["1.3.0"] });
  });
});

describe("T1, through dependency_check itself: a hold is about the releases that were held", () => {
  const both = (spec: string) => [toml(spec), ask("Bash", { command: `cargo add "serde@${spec}"` })];
  const goes = (spec: string) => expect(both(spec)).toEqual(["", ""]);
  const held = (spec: string, release: string) => {
    for (const out of both(spec)) expect(out).toContain(`dependency_check answered avoid for the release \\"${release}\\"`);
  };
  it("a range and an old bare version in one call: the range goes ahead, in either order and however often", async () => {
    net.osv = [only("crates.io", "serde", "1.0.200")];
    for (const order of [["^1.0.210", "1.0.200"], ["^1.0.210", "1.0.200"], ["1.0.200", "^1.0.210"]]) {
      const lines = await checkAll("crates.io", "serde", ...order);
      expect(lines.find((l) => l.requested === "^1.0.210")).toMatchObject({ version: "1.0.230", verdict: "proceed" });
      expect(lines.find((l) => l.requested === "1.0.200")).toMatchObject({ version: "1.0.200", verdict: "avoid", also: ["1.0.230"], held: ["1.0.200"] });
      goes("^1.0.210");
    }
    // The bare version itself is held.
    expect(toml("1.0.200")).toContain("dependency_check answered avoid at");
  });
  it("the same in two calls", async () => {
    net.osv = [only("crates.io", "serde", "1.0.200")];
    await checkAll("crates.io", "serde", "^1.0.210");
    await checkAll("crates.io", "serde", "1.0.200");
    goes("^1.0.210");
  });
  it("a bare version whose fresh pick is the one held: a range given for that pick is held, one given for the bare release is not", async () => {
    await checkAll("crates.io", "serde", "^1.0.210", "<=1.0.200");
    goes("^1.0.210");
    goes("<=1.0.200");
    net.osv = [only("crates.io", "serde", "1.0.230")];
    expect((await checkAll("crates.io", "serde", "1.0.200"))[0]).toMatchObject({ version: "1.0.200", verdict: "avoid", also: ["1.0.230"], held: ["1.0.230"] });
    held("^1.0.210", "1.0.230");
    goes("<=1.0.200");
  });
  it("an npm range with two picks, one of them held", async () => {
    net.npm["left-pad"] = npmDoc("left-pad", { "1.1.0": { at: daysAgo(1200) }, "1.3.0": { at: daysAgo(500) }, "1.2.0": { at: daysAgo(900) } });
    const write = (spec: string) => ask("Write", { file_path: join(project, "package.json"), content: JSON.stringify({ dependencies: { "left-pad": spec } }) });
    await checkAll("npm", "left-pad", "<=1.2.0", ">=1.3.0");
    expect([write("<=1.2.0"), write(">=1.3.0")]).toEqual(["", ""]);
    net.osv = [only("npm", "left-pad", "1.3.0")];
    expect((await checkAll("npm", "left-pad", "^1.0.0"))[0]).toMatchObject({ version: "1.2.0", verdict: "avoid", also: ["1.3.0"], held: ["1.3.0"] });
    expect(write("<=1.2.0")).toBe("");
    expect(write(">=1.3.0")).toContain('dependency_check answered avoid for the release \\"1.3.0\\" (asked as \\"^1.0.0\\")');
  });
});

describe("an answer that judged more releases than a line lists, through dependency_check with a Cargo.lock", () => {
  const LOCKED = Array.from({ length: 25 }, (_, i) => `1.0.${100 + i}`);
  /** A project whose Cargo.lock holds `locked` releases of serde, and a server that has scanned it. */
  const live = (locked: string[]): LiveIntelligence => {
    const dir = join(root, "rust");
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    const entry = (v: string) => `[[package]]\nname = "serde"\nversion = "${v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`;
    writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n');
    writeFileSync(join(dir, "Cargo.lock"), `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n${locked.map(entry).join("\n")}`);
    const server = new LiveIntelligence(new Database(":memory:"));
    const { entries, discovery } = scanProjectTree(dir);
    server.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
    return server;
  };
  const checkIn = async (locked: string[], to: string): Promise<LedgerEntry> => {
    await runDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "serde", to }] }, live(locked));
    await recordVerdicts([]);
    return read().at(-1)!;
  };
  const both = (spec: string) => [toml(spec), ask("Bash", { command: `cargo add "serde@${spec}"` })];
  const goes = (spec: string) => expect(both(spec)).toEqual(["", ""]);
  const heldBy = (spec: string, words: string) => {
    for (const out of both(spec)) {
      expect(out).toContain('"deny"');
      expect(out).toContain(words);
    }
  };
  beforeEach(() => {
    const versions = [...LOCKED, "1.0.230"];
    net.crates["serde"] = {
      versions: versions.map((num, i) => ({ num, created_at: daysAgo(900 - i) })),
      sparse: versions.map((vers) => ({ name: "serde", vers, deps: [], features: {}, yanked: false, cksum: "0".repeat(64) })),
    };
  });

  it("a pass lists every release it judged: a later avoid for one of them holds the range, one for a release it did not judge does not", async () => {
    const pass = await checkIn(LOCKED, "1");
    expect(pass).toMatchObject({ version: "1.0.230", requested: "1", verdict: "proceed" });
    // It was cut at 20 and marked `more`, which any later avoid for the crate holds (eighth pass of the hook's review, N2).
    expect(pass).not.toHaveProperty("more");
    expect(pass.also).toEqual(LOCKED);
    goes("1");
    // An avoid for a release the pass did not judge (not locked, not what a fresh resolve installs), in a call of its own
    // and in the same call as the pass: the range still goes ahead.
    net.osv = [only("crates.io", "serde", "1.0.90")];
    expect(await check("=1.0.90")).toMatchObject({ version: "1.0.90", verdict: "avoid" });
    goes("1");
    await runDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: "serde", to: "1" }, { ecosystem: "crates.io", package: "serde", to: "=1.0.90" }] }, live(LOCKED));
    await recordVerdicts([]);
    expect(read().slice(-2).map((e) => e.verdict)).toEqual(["proceed", "avoid"]);
    goes("1");
    // One for a release it did judge holds it.
    const one = LOCKED[22];
    net.osv = [only("crates.io", "serde", one)];
    expect(await check(`=${one}`)).toMatchObject({ version: one, verdict: "avoid" });
    for (const out of both("1")) expect(out).toContain('"deny"');
    // Asked again with the advisory gone, the range goes ahead: the avoid is before its answer now.
    net.osv = [];
    expect(await checkIn(LOCKED, "1")).toMatchObject({ verdict: "proceed" });
    goes("1");
  });
  it("an avoid that held more than the other list names: every one is listed, and what the same answer passed is not held", async () => {
    // Every locked release, and not the one a fresh resolve installs.
    const bad = advisory("GHSA-zq-test", "crates.io", "serde", "1.0.125", { severity: "HIGH" });
    net.osv = [bad];
    const hold = await checkIn(LOCKED, "1");
    expect(hold).toMatchObject({ version: "1.0.230", verdict: "avoid" });
    expect(hold).not.toHaveProperty("more");
    // It was left out past 20, and the line then held every release of serde (seventh pass of the hook's review, L2).
    expect(hold.held).toEqual(LOCKED);
    // One of the last five, which a line of 20 did not name.
    const left = LOCKED[22];
    writeFileSync(join(home, LEDGER_FILE), "");
    net.osv = [];
    expect(await check(`<=${left}`)).toMatchObject({ version: left, verdict: "proceed" });
    expect(await check("=1.0.230")).toMatchObject({ version: "1.0.230", verdict: "proceed" });
    goes(`<=${left}`);
    goes("=1.0.230");
    net.osv = [bad];
    await checkIn(LOCKED, "1");
    heldBy(`<=${left}`, `dependency_check answered avoid for the release \\"${left}\\"`);
    // The release a fresh resolve installs is none of those held: its own pass still counts.
    goes("=1.0.230");
  });
  it("an avoid that held one of 25 lists it, and holds a range passed for that one alone", async () => {
    await check("<=1.0.110");
    await check("<=1.0.124");
    goes("<=1.0.110");
    goes("<=1.0.124");
    net.osv = [only("crates.io", "serde", "1.0.124")];
    expect(await checkIn(LOCKED, "1")).toMatchObject({ verdict: "avoid", held: ["1.0.124"] });
    goes("<=1.0.110");
    heldBy("<=1.0.124", 'dependency_check answered avoid for the release \\"1.0.124\\"');
  });
  it("an ordinary answer, 2 or 4 releases judged, or 21: no mark", async () => {
    expect((await check("1.0.100")).also).toEqual(["1.0.230"]);
    expect(await checkIn(LOCKED.slice(0, 3), "1")).toMatchObject({ also: LOCKED.slice(0, 3), verdict: "proceed" });
    expect((await checkIn(LOCKED.slice(0, 20), "1")).also).toHaveLength(20);
    expect(read().filter((e) => "more" in e)).toEqual([]);
  });
});

describe("the server's line", () => {
  const held = (verdict: string, ...judged: Array<[string, string]>) => ledgerEntries([{ ecosystem: "npm", package: "x", to: "1.0.0", verdict, resolution: { judged: judged.map(([version, v]) => ({ version, verdict: v })) } }])[0].held;
  it("`held`: the judged releases whose own verdict is avoid or wait, on an avoid or a wait that judged more than one", () => {
    expect(held("avoid", ["1.0.0", "avoid"], ["1.2.0", "proceed"])).toEqual(["1.0.0"]);
    expect(held("wait", ["1.0.0", "review"], ["1.2.0", "wait"])).toEqual(["1.2.0"]);
    expect(held("avoid", ["1.0.0", "wait"], ["1.2.0", "avoid"], ["1.3.0", "unknown"])).toEqual(["1.0.0", "1.2.0"]);
    // A finding against the package: no release has the verdict of its own, so the line names none apart.
    expect(held("avoid", ["1.0.0", "proceed"], ["1.2.0", "proceed"])).toBeUndefined();
    expect(held("avoid", ["1.0.0", "avoid"])).toBeUndefined();
    expect(held("avoid")).toBeUndefined();
    // A hold says which releases it holds, and an unknown answer does (fourth review, F4: a1227-hook-newest-answer).
    for (const verdict of ["proceed", "review"]) expect(held(verdict, ["1.0.0", "avoid"], ["1.2.0", "proceed"])).toBeUndefined();
    // Whole or not at all: as many as the bound are listed, one more are not (no answer of the check holds that many).
    const many = (n: number) => held("avoid", ...Array.from({ length: n }, (_, i): [string, string] => [`1.0.${i}`, "avoid"]), ["2.0.0", "proceed"]);
    expect(many(MAX_HELD)).toHaveLength(MAX_HELD);
    expect(many(MAX_HELD + 1)).toBeUndefined();
  });
  it("`more`: the answer judged more releases than the line names, the one it records counted", () => {
    const more = (n: number) => ledgerEntries([item("1.0.0", Array.from({ length: n }, (_, i) => `1.0.${i}`))])[0];
    expect(more(MAX_ALSO + 1)).not.toHaveProperty("more");
    expect(more(MAX_ALSO + 1).also).toHaveLength(MAX_ALSO);
    expect(more(MAX_ALSO + 2)).toMatchObject({ more: true });
    // A release judged twice is one.
    expect(ledgerEntries([item("1.0.0", Array.from({ length: 3 * MAX_ALSO }, (_, i) => `1.0.${i % (MAX_ALSO + 1)}`))])[0]).not.toHaveProperty("more");
  });
  const item = (to: string, judged?: string[]) => ({ ecosystem: "npm", package: "x", to, to_requested: "^1", verdict: "proceed", ...(judged ? { resolution: { judged: judged.map((version) => ({ version })) } } : {}) });
  it("lists the other releases judged, each once, and no field when there is none", () => {
    expect(ledgerEntries([item("1.0.0", ["1.0.0", "1.2.0", "1.2.0"])])[0].also).toEqual(["1.2.0"]);
    for (const only of [item("1.0.0"), item("1.0.0", []), item("1.0.0", ["1.0.0"])]) expect(ledgerEntries([only])[0]).not.toHaveProperty("also");
  });
  it("is capped in count and in length, one line of text", () => {
    const many = ledgerEntries([item("1.0.0", Array.from({ length: 2 * MAX_ALSO }, (_, i) => `1.0.${i + 1}`))])[0].also!;
    expect(many).toHaveLength(MAX_ALSO);
    expect(many[0]).toBe("1.0.1");
    expect(ledgerEntries([item("1.0.0", ["9".repeat(1000)])])[0].also![0]).toHaveLength(300);
    expect(ledgerEntries([item("1.0.0", ["1.0.1\n1.0.2"])])[0].also).toEqual(["1.0.1 1.0.2"]);
  });
});

describe("the hook, on hand-written lines", () => {
  const line = (verdict: string, age: number, version: string, extra: Record<string, unknown> = {}) =>
    ({ sv: "6.7.3", t: new Date(Date.now() - age * 60_000).toISOString(), ecosystem: "npm", package: "left-pad", version, verdict, ...extra });
  const put = (...lines: object[]) => writeFileSync(join(home, LEDGER_FILE), lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
  const range = () => ask("Write", { file_path: join(project, "package.json"), content: '{"dependencies":{"left-pad":"^1"}}' });
  const pass = (also?: unknown) => line("proceed", 30, "1.2.0", { requested: "^1", ...(also === undefined ? {} : { also }) });
  const HELD = "dependency_check answered avoid";
  it("a newer hold for either release holds; one for neither does not", () => {
    for (const v of ["1.2.0", "1.3.0", "v1.3.0", "1.4.0"]) {
      put(pass(["1.3.0", "1.4.0"]), line("avoid", 20, v));
      expect(range(), v).toContain(HELD);
    }
    put(pass(["1.3.0", "1.4.0"]), line("avoid", 20, "1.1.0"));
    expect(range()).toBe("");
  });
  it("the other releases are compared as the registry compares versions, in either line", () => {
    put(pass(["v1.3.0"]), line("avoid", 20, "1.3.0"));
    expect(range()).toContain(HELD);
    put(pass(["1.3.0"]), line("avoid", 20, "1.0.0", { requested: "<=1.3.0", also: ["=1.3.0"] }));
    expect(range()).toContain(HELD);
  });
  it("a hold that judged two releases holds a pass for either", () => {
    put(pass(), line("avoid", 20, "1.0.0", { requested: "<=1.2.0", also: ["1.2.0"] }));
    expect(range()).toContain(HELD);
    put(pass(), line("avoid", 20, "1.0.0", { requested: "<=1.1.0", also: ["1.1.0"] }));
    expect(range()).toBe("");
  });
  it("a hold that says which releases it holds holds those alone, compared as the registry compares versions", () => {
    const hold = (held: unknown) => line("avoid", 20, "1.0.0", { requested: "1.0.0", also: ["1.2.0"], held });
    put(pass(), hold(["1.0.0"]));
    expect(range()).toBe("");
    for (const held of [["1.2.0"], ["1.0.0", "v1.2.0"]]) {
      put(pass(), hold(held));
      expect(range()).toContain(HELD);
    }
    // Without the field (an older server's line, or a finding against the package): each release the line names.
    put(pass(), hold(undefined));
    expect(range()).toContain(HELD);
    // The same moment: the order in the ledger decides. (Both lines from one value: two calls may read two milliseconds.)
    const same = pass();
    const at = (ms: number) => ({ ...hold(["1.2.0"]), t: new Date(Date.parse(same.t) + ms).toISOString() });
    put(same, at(0));
    expect(range()).toContain(HELD);
    put(at(0), same);
    expect(range()).toBe("");
    // Two moments: a hold later by its time or by its place stands (a clock put back; two servers that append in the other
    // order), and a pass lifts one it is later than by both.
    put(at(1), same);
    expect(range()).toContain(HELD);
    put(same, at(-1));
    expect(range()).toContain(HELD);
    put(at(-1), same);
    expect(range()).toBe("");
  });
  it("a hold's other releases take nothing back: an earlier hold of one stands", () => {
    put(pass(), line("avoid", 20, "1.2.0"), line("avoid", 10, "1.0.0", { also: ["1.2.0"], held: ["1.0.0"] }));
    expect(range()).toContain(HELD);
  });
  it("on a pass the field means nothing", () => {
    put(pass(["1.3.0"]), line("avoid", 20, "1.2.0"), { ...line("proceed", 10, "1.2.0"), held: ["1.9.9"] });
    expect(range()).toBe("");
  });
  it("a hold that says there were more, and lists none it held, is about every release; one that lists them is about those", () => {
    const hold = (extra: object, age = 20) => line("avoid", age, "1.0.0", { requested: "1.0.0", also: ["1.1.0"], ...extra });
    put(pass(), hold({ more: true }));
    expect(range()).toContain(HELD);
    put(pass(), hold({}));
    expect(range()).toBe("");
    put(pass(), hold({ more: true, held: ["1.1.0"] }));
    expect(range()).toBe("");
    put(pass(), hold({ more: true, held: ["1.2.0"] }));
    expect(range()).toContain(HELD);
    // Before the pass it holds nothing, and a later pass for the release takes it back.
    put(hold({ more: true }, 40), pass());
    expect(range()).toBe("");
    put(pass(), hold({ more: true }), line("proceed", 10, "1.2.0"));
    expect(range()).toBe("");
  });
  it("a pass that says there were more is held by any later hold of the package, whatever is passed after it but the range", () => {
    const more = { ...pass(["1.3.0"]), more: true };
    const other = line("avoid", 20, "1.1.0");
    put(more);
    expect(range()).toBe("");
    for (const lines of [[more, other], [more, line("wait", 20, "1.1.0")], [more, other, line("proceed", 10, "1.1.0")], [more, other, line("proceed", 10, "1.2.0")]]) {
      put(...lines);
      expect(range()).toMatch(/dependency_check answered (?:avoid|wait)/);
    }
    put(more, other, { ...more, t: line("proceed", 5, "1.2.0").t });
    expect(range()).toBe("");
    put(line("avoid", 40, "1.1.0"), more);
    expect(range()).toBe("");
    put(more, line("unknown", 20, "1.1.0"));
    expect(range()).toBe("");
    put(more, { ...other, package: "zq-other" });
    expect(range()).toBe("");
  });
  it("a later pass that says there were more takes back the holds of the releases it names, not of one it may have judged", () => {
    const later = (version: string) => line("proceed", 10, version, { requested: "1", also: ["1.1.0"], more: true });
    put(pass(), line("avoid", 20, "1.2.0"), later("1.0.0"));
    expect(range()).toContain(HELD);
    put(pass(), line("avoid", 20, "1.2.0"), later("1.2.0"));
    expect(range()).toBe("");
  });
  // Fourth review (F1): a hold that is about every release is about the exact version too.
  it("an exact version is held by a later hold that says there were more; its own pass that says so names it, and stands", () => {
    const exact = () => ask("Bash", { command: "npm install left-pad@1.2.0" });
    put(line("proceed", 30, "1.2.0", { more: true }), line("avoid", 20, "1.1.0", { requested: "1.1.x", more: true }));
    expect(exact()).toContain("so it counts for every release of");
    put(line("proceed", 30, "1.2.0", { more: true }), line("avoid", 20, "1.1.0"));
    expect(exact()).toBe("");
  });
  it("the denials for an answer that judged more than its line lists", () => {
    const said = () => (JSON.parse(range()) as { hookSpecificOutput: { permissionDecisionReason: string } }).hookSpecificOutput.permissionDecisionReason;
    const again = ' Check "^1" again with dependency_check: this edit goes ahead once that answers proceed or review.';
    put(pass(), line("avoid", 20, "1.0.0", { requested: "1.0.0", more: true, reason: "zq-reason" }));
    let out = said();
    expect(out).toContain('dependency_check answered avoid (asked as "1.0.0") at ');
    expect(out).toContain('recorded reason "zq-reason". That answer judged more releases than the ledger lists for it, so it counts for every release of "left-pad". Its proceed for "^1" at ');
    expect(out).toContain(` came before it.${again}`);
    put({ ...pass(), more: true }, line("wait", 20, "1.1.0"));
    out = said();
    expect(out).toContain('dependency_check answered wait (asked as "1.1.0") at ');
    expect(out).toContain(`judged more releases than the ledger lists for it, so a later avoid or wait for any release of "left-pad" counts against it.${again}`);
    // A hold for a release the pass does name says which.
    put({ ...pass(), more: true }, line("avoid", 20, "1.2.0"));
    expect(said()).toContain('answered avoid for the release "1.2.0"');
  });
  it("the denial names the release held, how the hold was asked, and the way out", () => {
    put(pass(["1.3.0"]), line("avoid", 20, "1.0.0", { requested: "1.0.0", also: ["1.3.0"], held: ["1.3.0"], reason: "zq-reason" }));
    const out = (JSON.parse(range()) as { hookSpecificOutput: { permissionDecisionReason: string } }).hookSpecificOutput.permissionDecisionReason;
    expect(out).toContain('- "left-pad" "^1" (npm): dependency_check answered avoid for the release "1.3.0" (asked as "1.0.0") at ');
    expect(out).toContain('recorded reason "zq-reason"');
    expect(out).toContain('Its proceed for "^1" at ');
    expect(out).toContain('was given for that release. Check "^1" again with dependency_check: this edit goes ahead once that answers proceed or review.');
    // A hold asked for the release itself says so; a range answered avoid itself keeps its own words.
    put(pass(), line("wait", 20, "1.2.0"));
    expect(range()).toContain('dependency_check answered wait for the release \\"1.2.0\\" (asked as \\"1.2.0\\")');
    put(line("avoid", 20, "1.2.0", { requested: "^1" }));
    expect(range()).toContain("dependency_check answered avoid at ");
    expect(range()).not.toContain("again with dependency_check");
  });
  it("an older line, without the field, reads as it did: the release it records", () => {
    put(pass(), line("avoid", 20, "1.3.0"));
    expect(range()).toBe("");
    put(pass(), line("avoid", 20, "1.2.0"));
    expect(range()).toContain(HELD);
  });
  it("a later pass takes back the hold of the release it names, not that of another", () => {
    put(pass(["1.3.0"]), line("avoid", 20, "1.2.0"), line("proceed", 10, "1.3.0"));
    expect(range()).toContain(HELD);
    put(pass(["1.3.0"]), line("avoid", 20, "1.3.0"), line("proceed", 10, "1.2.0"));
    expect(range()).toContain(HELD);
    put(pass(["1.3.0"]), line("avoid", 20, "1.3.0"), line("proceed", 10, "1.3.0"));
    expect(range()).toBe("");
  });
  it("the field clears nothing: a pass that also judged a release is no answer for that release", () => {
    put(pass(["1.3.0"]));
    expect(ask("Bash", { command: "npm install left-pad@1.3.0" })).toContain('"deny"');
  });
  it("a line whose field is no list of versions is no line the server wrote: the name's verdict is unknown", () => {
    for (const also of ["1.3.0", [1], { 0: "1.3.0" }, null, ["1.3.0", null]]) {
      put(pass(also));
      expect(range(), JSON.stringify(also)).toContain('"deny"');
    }
    put(pass([]));
    expect(range()).toBe("");
    // A damaged list of what a hold holds never reads as a hold of nothing (an empty one is not the server's either).
    for (const held of ["1.0.0", [1], {}, null, []]) {
      put(pass(), line("avoid", 20, "1.0.0", { also: ["1.1.0"], held }));
      expect(range(), JSON.stringify(held)).toContain("no dependency_check verdict");
    }
    for (const more of [false, "true", 1, null]) {
      put({ ...pass(), more });
      expect(range(), JSON.stringify(more)).toContain("no dependency_check verdict");
    }
  });
});
