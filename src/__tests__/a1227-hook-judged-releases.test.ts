// SPDX-License-Identifier: Apache-2.0
/**
 * Second review of 2026-12-27, N2: one answer can judge more than one release. `serde = "1.0.200"` is Cargo's ^1.0.200,
 * judged at 1.0.200 (what a Cargo.lock keeps) and at 1.0.230 (what a fresh resolve installs); an npm range is judged at
 * npm's pick and at the highest release it admits. The ledger line recorded one of the two, so an avoid recorded later for
 * the other did not hold the call, and cargo locked 1.0.230. The line now lists the others (`also`), and the hook holds on
 * a newer hold that names any of them. Lines without the field read as before.
 */

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE, ledgerEntries, recordVerdicts, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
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

describe("the server's line", () => {
  const item = (to: string, judged?: string[]) => ({ ecosystem: "npm", package: "x", to, to_requested: "^1", verdict: "proceed", ...(judged ? { resolution: { judged: judged.map((version) => ({ version })) } } : {}) });
  it("lists the other releases judged, each once, and no field when there is none", () => {
    expect(ledgerEntries([item("1.0.0", ["1.0.0", "1.2.0", "1.2.0"])])[0].also).toEqual(["1.2.0"]);
    for (const only of [item("1.0.0"), item("1.0.0", []), item("1.0.0", ["1.0.0"])]) expect(ledgerEntries([only])[0]).not.toHaveProperty("also");
  });
  it("is capped in count and in length, one line of text", () => {
    const many = ledgerEntries([item("1.0.0", Array.from({ length: 50 }, (_, i) => `1.0.${i + 1}`))])[0].also!;
    expect(many).toHaveLength(20);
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
  });
});
