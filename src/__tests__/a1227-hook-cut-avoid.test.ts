// SPDX-License-Identifier: Apache-2.0
/**
 * Sixth pass of the hook's review, 2026-12-27 (K1; in 6.7.2 too): an avoid given when the call's time ran out holds.
 *
 * A call that runs out of its time answers `avoid` for an item when a finding against it was already read. That answer
 * resolved nothing, so its ledger line records what was asked as `version`, with no `requested`. The hook read `version`
 * as the request on `unknown` lines only: the avoid for `^1` or `latest` was an answer for no reading at all, and the
 * pass an earlier call had given the same range went on counting. With two real lines of the server in the ledger, a real
 * Claude Code wrote `tokio = "^1"` within the hour of an avoid for it.
 *
 * Two things of the same class, found while fixing it. The line did not list the releases its finding names (they stood
 * in its reason alone), so an earlier pass for one of them, asked as an exact version, was not held. And a call with one
 * item is never cut item by item: its late answer is the dispatcher's, and the ledger held nothing for it until the
 * tool's own run ended, which is after the answer, or never when the process ends first.
 */

import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { callFinding, callFindingKey, judgedName, MAX_FINDING_RELEASES, noteCallFinding, noteCutFinding, noteJudgedAs, runWithCallBudget } from "../call-budget.js";
import { LEDGER_FILE, ledgerEntries, MAX_ALSO, MAX_HELD, recordVerdicts, type CheckedItem, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { lateAnswer, lateHolds, lateLedgerItems } from "../late-answer.js";
import { closeServerCacheDb } from "../live/cache.js";
import { LiveIntelligence } from "../live/index.js";
import { getLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool, LATE_LINE_WAIT_MS, lateLineWritten } from "../tool-dispatch.js";
import { noteListFacts, noteRegistryFacts, noteScanFacts } from "../tools/dependency-check-facts.js";
import { MAX_LOCKED_JUDGED, runDependencyCheck, validateItem } from "../tools/dependency-check.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-cut-avoid-"));
const home = join(root, "data");
const project = join(root, "project");
const KEYS = ["FOURDA_MCP_HOME", "FOURDA_CALL_BUDGET_MS", "FOURDA_PROJECT_DIR"] as const;
const saved: Record<string, string | undefined> = {};
let restore: () => void;
let priorLive: ReturnType<typeof getLiveIntelligence>;
let net: Net;
/**
 * The rows below are about an item that is cut WHILE it waits for a lookup that never answers. Whether the check has
 * come to that lookup when the call's time runs out depends on the machine: on GitHub's Windows runner, cold, it had
 * not within 3 s, and the row read "no line was written" (CI on 0d3c40c, 2026-12-27; the hook's reviewer had said so).
 * So the server's parts are run once before the rows, the time is longer than a cold start needs, and a row that
 * never came to the wait says THAT instead of failing on what it asserts.
 */
const CUT_MS = "5000";
const hung = { expected: false, at: 0 };
const NEVER = (): Promise<Response> => {
  hung.at ||= Date.now();
  return new Promise<Response>(() => undefined);
};
beforeAll(async () => {
  restore = onlineForTests();
  priorLive = getLiveIntelligence();
  // Once through the check and the briefing in time, so that what a first call loads and opens is not counted in a row's time.
  const warm = join(root, "warm");
  for (const dir of [join(warm, "data"), join(warm, "project")]) mkdirSync(dir, { recursive: true });
  const before = { home: process.env.FOURDA_MCP_HOME, dir: process.env.FOURDA_PROJECT_DIR };
  process.env.FOURDA_MCP_HOME = join(warm, "data");
  process.env.FOURDA_PROJECT_DIR = join(warm, "project");
  const warmNet = emptyNet();
  stubNet(warmNet);
  warmNet.npm["fixture-warm"] = npmDoc("fixture-warm", { "1.0.0": { at: daysAgo(900) } });
  const server = new LiveIntelligence(new Database(":memory:"));
  await runWithCallBudget(Date.now(), () => runDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "fixture-warm", to: "1.0.0" }] } as never, server));
  await runWithCallBudget(Date.now(), () => executeWhatShouldIKnow(noDb, { task: "add fixture-warm", project_path: join(warm, "project"), packages: [{ ecosystem: "npm", name: "fixture-warm", version: "latest", public: true }] } as never, server));
  await recordVerdicts([]);
  closeServerCacheDb();
  vi.unstubAllGlobals();
  for (const [key, value] of [["FOURDA_MCP_HOME", before.home], ["FOURDA_PROJECT_DIR", before.dir]] as const) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}, 60_000);
afterAll(() => {
  restore();
  setLiveIntelligence(priorLive as LiveIntelligence);
  // The briefing keeps the data folder's cache open: closed before the folder goes (Windows refuses to remove an open file).
  closeServerCacheDb();
  rmSync(root, { recursive: true, force: true });
});
beforeEach(() => {
  // A test that ran the briefing left the data folder's cache open: closed before the folder is made anew.
  closeServerCacheDb();
  rmSync(home, { recursive: true, force: true });
  for (const dir of [home, project]) mkdirSync(dir, { recursive: true });
  for (const key of KEYS) saved[key] = process.env[key];
  process.env.FOURDA_MCP_HOME = home;
  process.env.FOURDA_PROJECT_DIR = project;
  net = emptyNet();
  stubNet(net);
  hung.expected = false;
  hung.at = 0;
});
afterEach(async () => {
  await recordVerdicts([]);
  vi.unstubAllGlobals();
  if (hung.expected && hung.at === 0) throw new Error(`the lookup that never answers was not asked for before the call's ${Number(CUT_MS) / 1000} s ran out: this machine was too slow for the row, which says nothing about the code`);
  for (const key of KEYS) {
    if (saved[key] === undefined) delete process.env[key];
    else process.env[key] = saved[key];
  }
});

const read = (): LedgerEntry[] =>
  readFileSync(join(home, LEDGER_FILE), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as LedgerEntry);
/** The denial's own text, or "" when the call goes ahead. */
const ask = (tool_name: string, tool_input: Record<string, unknown>): string => {
  const out = respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, Date.now(), 60_000);
  return out === "" ? "" : (JSON.parse(out) as { hookSpecificOutput: { permissionDecisionReason: string } }).hookSpecificOutput.permissionDecisionReason;
};
const bash = (command: string) => ask("Bash", { command });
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
/** The line of an answer that ran out of time, as the server writes it: what was asked is its `version`. */
const cut = (ecosystem: string, name: string, age: number, asked: string, extra: Record<string, unknown> = {}, verdict = "avoid") =>
  line(ecosystem, name, verdict, age, asked, { not_checked: "time_budget", ...extra });

// ecosystem, name, the command, what was asked, the release the earlier pass picked
const RANGES: Array<[string, string, string, string, string]> = [
  ["npm", "zqp", "npm i zqp@^2", "^2", "2.0.0"],
  ["npm", "zqp", "npm i zqp", "latest", "2.0.0"],
  ["PyPI", "zqp", 'pip install "zqp>=2,<3"', ">=2,<3", "2.0.0"],
  ["crates.io", "zqp", "cargo add zqp@^2", "^2", "2.0.0"],
  ["Go", "zq.example/p", "go get zq.example/p@v1", "v1", "v1.2.0"],
  ["Go", "zq.example/p", "go get zq.example/p", "latest", "v1.2.0"],
];

describe("K1, line by line: a hold that records what was asked as its version", () => {
  it.each(RANGES)("%s %s, `%s`: a pass for %s, then an avoid for it given when the time ran out, holds the command", (eco, name, command, asked, pick) => {
    const pass = line(eco, name, "proceed", 20, pick, { requested: asked });
    put(pass);
    expect(bash(command)).toBe("");
    put(pass, cut(eco, name, 5, asked));
    expect(bash(command)).toContain("dependency_check answered avoid");
    // A `wait` written the same way holds too.
    put(pass, cut(eco, name, 5, asked, {}, "wait"));
    expect(bash(command)).not.toBe("");
    // The request is asked again and passes: the newer pass decides, as for every hold.
    put(pass, cut(eco, name, 5, asked), line(eco, name, "proceed", 1, pick, { requested: asked }));
    expect(bash(command)).toBe("");
  });

  it("an avoid for another range is no answer for this one, and an unknown line still decides nothing", () => {
    const pass = line("npm", "zqp", "proceed", 20, "2.0.0", { requested: "^2" });
    put(pass, cut("npm", "zqp", 5, "^3"));
    expect(bash("npm i zqp@^2")).toBe("");
    put(pass, cut("npm", "zqp", 5, "^2", {}, "unknown"));
    expect(bash("npm i zqp@^2")).toBe("");
  });

  it("a pass is not read that way: one for the exact release is no pass for the bare crates.io requirement of the same text", () => {
    // `=2.0.0` was passed (its line has no `requested`); a bare 2.0.0 is ^2.0.0, another reading, and was never asked.
    put(line("crates.io", "zqp", "proceed", 5, "2.0.0"));
    expect(bash("cargo add zqp@=2.0.0")).toBe("");
    expect(bash("cargo add zqp@2.0.0")).not.toBe("");
  });
});

describe("the releases a hold given out of time names", () => {
  it("an earlier pass for a release the line lists as held is held; one for another release is not", () => {
    const exact = (v: string, age: number) => line("npm", "zqp", "proceed", age, v);
    put(exact("2.0.0", 20), exact("2.0.1", 20), cut("npm", "zqp", 5, "^2", { held: ["2.0.0"] }));
    const held = bash("npm i zqp@2.0.0");
    expect(held).toContain('dependency_check answered avoid for the release "2.0.0" (asked as "^2")');
    expect(bash("npm i zqp@2.0.1")).toBe("");
    // Asked again by itself and passed: it goes ahead.
    put(exact("2.0.0", 20), cut("npm", "zqp", 5, "^2", { held: ["2.0.0"] }), exact("2.0.0", 1));
    expect(bash("npm i zqp@2.0.0")).toBe("");
  });

  it("a line that says there were more than it lists holds every release passed before it", () => {
    const exact = (v: string, age: number) => line("npm", "zqp", "proceed", age, v);
    put(exact("2.0.0", 20), exact("2.0.1", 20), cut("npm", "zqp", 5, "^2", { more: true }));
    expect(bash("npm i zqp@2.0.0")).not.toBe("");
    expect(bash("npm i zqp@2.0.1")).not.toBe("");
    put(exact("2.0.0", 20), cut("npm", "zqp", 5, "^2", { more: true }), exact("2.0.0", 1));
    expect(bash("npm i zqp@2.0.0")).toBe("");
  });
});

describe("the ledger line of a hold given when the time ran out", () => {
  const item = (to: string, finding: CheckedItem["finding"], verdict = "avoid"): CheckedItem => ({ ecosystem: "npm", package: "zqp", to, verdict, reason: "r", not_checked: "time_budget", ...(finding ? { finding } : {}) });
  const only = (i: CheckedItem) => {
    const [entry] = ledgerEntries([i]);
    return { version: entry.version, requested: entry.requested, held: entry.held, more: entry.more, not_checked: entry.not_checked };
  };

  it("lists the releases its finding names as held, and keeps what was asked as its version", () => {
    expect(only(item("^2", { releases: ["2.0.0", "2.0.1", "2.0.0"] }))).toEqual({ version: "^2", requested: undefined, held: ["2.0.0", "2.0.1"], more: undefined, not_checked: "time_budget" });
    expect(only(item("latest", { releases: ["2.0.0"] }))).toMatchObject({ version: "latest", held: ["2.0.0"] });
  });

  it("says there were more when they cannot be listed whole: more than the finding kept, none named, more than a line lists", () => {
    expect(only(item("^2", { releases: ["2.0.0"], more: true }))).toMatchObject({ held: undefined, more: true });
    expect(only(item("^2", { releases: [] }))).toMatchObject({ held: undefined, more: true });
    const many = Array.from({ length: MAX_HELD + 1 }, (_, i) => `2.0.${i}`);
    expect(only(item("^2", { releases: many }))).toMatchObject({ held: undefined, more: true });
    expect(only(item("^2", { releases: many.slice(0, MAX_HELD) })).held).toHaveLength(MAX_HELD);
  });

  it("adds nothing for an exact version whose finding names that version alone, and for one that is no avoid", () => {
    expect(only(item("2.0.0", { releases: ["2.0.0"] }))).toEqual({ version: "2.0.0", requested: undefined, held: undefined, more: undefined, not_checked: "time_budget" });
    for (const verdict of ["unknown", "wait", "review", "proceed"]) expect(only(item("^2", { releases: ["2.0.0"], more: true }, verdict)), verdict).toMatchObject({ held: undefined, more: undefined });
    // An exact version beside another release the finding names: both are listed.
    expect(only(item("2.0.0", { releases: ["2.0.0", "2.0.1"] })).held).toEqual(["2.0.0", "2.0.1"]);
  });

  // Seventh pass of the hook's review, L1: the briefing records the answers of the check for the packages a task
  // declares, and its line for an avoid cut by time held no release, because only dependency_check gave the ledger the finding.
  it("takes the finding kept beside the answer, whoever records the answer", () => {
    const answer = item("^2", undefined);
    noteCutFinding(answer, { verdict: "avoid", evidence: ["e"], releases: ["2.0.0", "2.0.1"] });
    expect(only(answer)).toMatchObject({ version: "^2", held: ["2.0.0", "2.0.1"], more: undefined });
    expect(Object.keys(answer)).not.toContain("finding");
    // The item's own finding, when it has one, is the one that counts (a late answer's).
    const both = item("^2", { releases: ["2.0.9"] });
    noteCutFinding(both, { verdict: "avoid", evidence: ["e"], releases: ["2.0.0"] });
    expect(only(both).held).toEqual(["2.0.9"]);
    // A copy of a cut answer is another object: its line says every release is held (no answer cut by time is copied today).
    expect(only({ ...answer })).toMatchObject({ held: undefined, more: true });
  });

  it("an avoid cut by time whose finding did not reach the line holds every release; one that was not cut adds nothing", () => {
    expect(only(item("^2", undefined))).toMatchObject({ held: undefined, more: true });
    expect(only({ ...item("^2", undefined) })).toMatchObject({ held: undefined, more: true });
    const whole: CheckedItem = { ecosystem: "npm", package: "zqp", to: "2.0.0", verdict: "avoid", reason: "r" };
    expect(ledgerEntries([whole])[0]).not.toHaveProperty("more");
    expect(ledgerEntries([{ ...whole, not_checked: "private" }])[0]).not.toHaveProperty("more");
  });

  // The same pass, L2: the releases an answer held were listed only up to the bound of the other list.
  it("a line lists every release one answer can have held or judged: more than the lockfiles' releases it judges and those asked for", () => {
    expect(MAX_HELD).toBeGreaterThanOrEqual(MAX_LOCKED_JUDGED + 2);
    // Eighth pass, N2: the same for the releases beside the one a line records, or a pass says `more` and is held by any later avoid.
    expect(MAX_ALSO).toBeGreaterThanOrEqual(MAX_LOCKED_JUDGED + 2);
  });
});

describe("a call's finding keeps the releases an avoid was read for", () => {
  const key = callFindingKey("npm", "zqp", "^2");
  const found = () => callFinding(key);

  it("each once, in the order read; a review-level finding names none; one noted with no release says there were more", async () => {
    await runWithCallBudget(Date.now(), async () => {
      noteCallFinding(key, "review", "low", "2.0.9");
      expect(found()).toMatchObject({ verdict: "review", releases: [] });
      expect(found()?.more).toBeUndefined();
      noteCallFinding(key, "avoid", "a", "2.0.0");
      noteCallFinding(key, "avoid", "b", "2.0.1");
      noteCallFinding(key, "avoid", "c", "2.0.0");
      expect(found()).toMatchObject({ verdict: "avoid", releases: ["2.0.0", "2.0.1"] });
      expect(found()?.more).toBeUndefined();
      noteCallFinding(key, "avoid", "d");
      expect(found()).toMatchObject({ releases: ["2.0.0", "2.0.1"], more: true });
      // Once said, it stays said: a release noted after it does not make the list whole again.
      noteCallFinding(key, "avoid", "e", "2.0.2");
      noteCallFinding(key, "review", "f", "2.0.3");
      expect(found()).toMatchObject({ releases: ["2.0.0", "2.0.1", "2.0.2"], more: true });
    });
  });

  it("at most MAX_FINDING_RELEASES by name, and then it says there were more", async () => {
    await runWithCallBudget(Date.now(), async () => {
      for (let i = 0; i < MAX_FINDING_RELEASES; i++) noteCallFinding(key, "avoid", "a", `2.0.${i}`);
      expect(found()?.releases).toHaveLength(MAX_FINDING_RELEASES);
      expect(found()?.more).toBeUndefined();
      noteCallFinding(key, "avoid", "a", "2.0.0");
      expect(found()?.more).toBeUndefined();
      noteCallFinding(key, "avoid", "a", "2.1.0");
      expect(found()?.releases).toHaveLength(MAX_FINDING_RELEASES);
      expect(found()?.more).toBe(true);
    });
  });

  it("every fact that is an avoid is noted with its release: withdrawn, malware and an advisory of the list, malware and a high advisory of the scan", async () => {
    const r = { ecosystem: "npm", package: "zqp", raw: "^2" };
    const releases = async (note: () => void) => runWithCallBudget(Date.now(), async () => (note(), { releases: found()?.releases, more: found()?.more, verdict: found()?.verdict }));
    expect(await releases(() => noteRegistryFacts(r, "2.0.0", { version: "2.0.0", publishedAt: null, withdrawn: "unpublished" } as never))).toEqual({ releases: ["2.0.0"], more: undefined, verdict: "avoid" });
    const listed = (malware: boolean) => [{ id: "GHSA-zq-0000-0001", spans: [], versions: ["2.0.1"], ...(malware ? { malware: true } : {}) }] as never;
    expect(await releases(() => noteListFacts(r, "2.0.1", listed(true)))).toEqual({ releases: ["2.0.1"], more: undefined, verdict: "avoid" });
    expect(await releases(() => noteListFacts(r, "2.0.1", listed(false)))).toEqual({ releases: ["2.0.1"], more: undefined, verdict: "avoid" });
    const scanned = (extra: object) => [{ vulnId: "GHSA-zq-0000-0002", summary: "", severity: "low", ...extra }] as never;
    expect(await releases(() => noteScanFacts(r, "2.0.2", scanned({ malware: true })))).toEqual({ releases: ["2.0.2"], more: undefined, verdict: "avoid" });
    expect(await releases(() => noteScanFacts(r, "2.0.3", scanned({ severity: "high" })))).toEqual({ releases: ["2.0.3"], more: undefined, verdict: "avoid" });
    // A low advisory asks for review at most: no release is held for it.
    expect(await releases(() => noteScanFacts(r, "2.0.4", scanned({})))).toEqual({ releases: [], more: undefined, verdict: "review" });
  });
});

/** `latest` is 4.17.1, with a high advisory; it brings in a dependency whose first-publish date is never answered. */
const SLOW = "fixture-cut-avoid";
const CLEAN = "fixture-no-advisory";
const NEW_DEP = "fixture-new-dependency";
function slowAvoid(): void {
  net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900), dependencies: { [NEW_DEP]: "^1.0.0" } } });
  net.npm[NEW_DEP] = npmDoc(NEW_DEP, { "1.0.0": { at: daysAgo(700) } });
  net.npm[CLEAN] = npmDoc(CLEAN, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
  net.osv.push(advisory("GHSA-high-0000-0001", "npm", SLOW, "4.19.0", { severity: "HIGH" }));
  const routed = globalThis.fetch;
  const fullPackument = (init?: RequestInit) => (init?.headers as Record<string, string> | undefined)?.Accept === "application/json";
  hung.expected = true;
  vi.stubGlobal("fetch", (input: string | URL, init?: RequestInit) => (String(input) === `https://registry.npmjs.org/${NEW_DEP}` && fullPackument(init) ? NEVER() : routed(input, init)));
}
const passes = () => [
  line("npm", SLOW, "proceed", 30, "4.17.1", { requested: "latest" }),
  line("npm", SLOW, "proceed", 30, "4.17.1"),
  line("npm", SLOW, "proceed", 30, "4.17.0"),
];

describe("through dependency_check: the time runs out with an avoid already read", () => {
  it("two items: the cut one answers avoid, its line lists the release, and the range and that release are held on earlier passes", async () => {
    slowAvoid();
    put(...passes());
    expect([bash(`npm i ${SLOW}`), bash(`npm i ${SLOW}@4.17.1`), bash(`npm i ${SLOW}@4.17.0`)]).toEqual(["", "", ""]);
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    const server = new LiveIntelligence(new Database(":memory:"));
    const out = await runWithCallBudget(Date.now(), () =>
      runDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: SLOW, to: "latest" }, { ecosystem: "npm", package: CLEAN, to: "2.1.3" }], response_format: "detailed" } as never, server),
    );
    const [slow, done] = (out as { results: Array<{ verdict: string; not_checked?: string; to: string }> }).results;
    expect(done.verdict).toBe("proceed");
    expect(slow).toMatchObject({ verdict: "avoid", not_checked: "time_budget", to: "latest" });
    // The answer itself is as it was: the releases are in its reason, and no field of it lists them.
    expect(Object.keys(slow)).not.toContain("finding");
    await recordVerdicts([]);
    const written = read().find((e) => e.package === SLOW && e.verdict === "avoid");
    expect(written).toMatchObject({ version: "latest", verdict: "avoid", held: ["4.17.1"], not_checked: "time_budget" });
    expect(written?.requested).toBeUndefined();
    expect(bash(`npm i ${SLOW}`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${SLOW}@4.17.1`)).toContain('dependency_check answered avoid for the release "4.17.1" (asked as "latest")');
    // The finding says nothing of 4.17.0, and its own pass still counts.
    expect(bash(`npm i ${SLOW}@4.17.0`)).toBe("");
  }, 20_000);

  it("one item, answered late by the dispatcher: the avoid is in the ledger with the answer, before the tool's own run has ended", async () => {
    slowAvoid();
    put(...passes());
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "npm", package: SLOW, to: "latest" }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }>; _meta?: { call_budget_exceeded?: boolean } };
    expect(answer._meta?.call_budget_exceeded).toBe(true);
    expect(answer.results[0].verdict).toBe("avoid");
    // Read at once, with nothing waited for: the line is written before the answer is given (the same pass, L3: it
    // was started first and landed 2 to 48 ms after). The tool's run is still waiting for the request that never
    // answers, so this line is the late answer's.
    const written = read().filter((e) => e.package === SLOW && e.verdict === "avoid");
    expect(written).toHaveLength(1);
    expect(written[0]).toMatchObject({ ecosystem: "npm", version: "latest", held: ["4.17.1"], not_checked: "time_budget" });
    expect(written[0].reason).toContain("GHSA-high-0000-0001");
    expect(bash(`npm i ${SLOW}`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${SLOW}@4.17.1`)).not.toBe("");
    expect(bash(`npm i ${SLOW}@4.17.0`)).toBe("");
  }, 20_000);
});

describe("the avoids of a late answer, as the ledger takes them", () => {
  it("only the items with an avoid in hand, by the name as it is compared, with what was asked and the releases", async () => {
    const holds = await runWithCallBudget(Date.now(), async () => {
      noteCallFinding(callFindingKey("npm", "zqp", "^2"), "avoid", "GHSA-zq affects zqp 2.0.0 (OSV.dev)", "2.0.0");
      noteCallFinding(callFindingKey("npm", "zq-low", "^1"), "review", "GHSA-zq-low affects zq-low 1.0.0 (OSV.dev)", "1.0.0");
      return lateHolds({ items: [{ ecosystem: "npm", package: ' "zqp" ', to: " ^2 " }, { ecosystem: "npm", package: "zq-low", to: "^1" }, { ecosystem: "npm", package: "zq-none", to: "1.0.0" }, null, "text", { ecosystem: "npm", to: "^2" }] });
    });
    expect(holds).toEqual([{ ecosystem: "npm", package: "zqp", to: "^2", verdict: "avoid", reason: "GHSA-zq affects zqp 2.0.0 (OSV.dev)", not_checked: "time_budget", finding: { verdict: "avoid", evidence: ["GHSA-zq affects zqp 2.0.0 (OSV.dev)"], releases: ["2.0.0"] } }]);
    expect(ledgerEntries(holds)[0]).toMatchObject({ package: "zqp", version: "^2", verdict: "avoid", held: ["2.0.0"], not_checked: "time_budget" });
  });

  it("none outside a call, and none for arguments that hold no list of items", async () => {
    expect(lateHolds({ items: [{ ecosystem: "npm", package: "zqp", to: "^2" }] })).toEqual([]);
    expect(await runWithCallBudget(Date.now(), async () => lateHolds({ items: "zqp" }))).toEqual([]);
  });

  // Seventh pass, L4 and the rules no test held.
  it("the ecosystem in any letter case and with blanks around it: the finding is found, and the line's ecosystem is trimmed", async () => {
    const got = await runWithCallBudget(Date.now(), async () => {
      noteCallFinding(callFindingKey("npm", "zqp", "^2"), "avoid", "GHSA-zq affects zqp 2.0.0 (OSV.dev)", "2.0.0");
      const args = { items: [{ ecosystem: " NPM ", package: "zqp", to: "^2" }] };
      return { holds: lateHolds(args), answer: lateAnswer("dependency_check", args, 1000) as { results: Array<{ verdict: string }> } };
    });
    expect(got.answer.results[0].verdict).toBe("avoid");
    expect(got.holds).toHaveLength(1);
    expect(got.holds[0].ecosystem).toBe("NPM");
    expect(callFindingKey("NPM", "zqp", "^2")).toBe(callFindingKey("npm", "zqp", "^2"));
    expect(callFindingKey("Crates.IO", "Serde_Json", "1")).toBe(callFindingKey("crates.io", "serde-json", "1"));
  });

  it("a Go package path: what was read about its module answers for the path, and the line says which module", async () => {
    const path = "zq.example/m/cmd/tool";
    const got = await runWithCallBudget(Date.now(), async () => {
      noteJudgedAs(callFindingKey("Go", path, "v1.2.0"), callFindingKey("Go", "zq.example/m", "v1.2.0"), "zq.example/m");
      noteCallFinding(callFindingKey("Go", "zq.example/m", "v1.2.0"), "avoid", "GO-zq affects zq.example/m v1.2.0 (OSV.dev)", "v1.2.0");
      const args = { items: [{ ecosystem: "Go", package: path, to: "v1.2.0" }, { ecosystem: "Go", package: "zq.example/other/cmd", to: "v1.2.0" }] };
      return { holds: lateHolds(args), answer: lateAnswer("dependency_check", args, 1000) as { results: Array<{ verdict: string }> }, own: callFinding(callFindingKey("Go", "zq.example/m", "v1.2.0")) };
    });
    expect(got.answer.results.map((r) => r.verdict)).toEqual(["avoid", "unknown"]);
    expect(got.holds).toHaveLength(1);
    expect(got.holds[0]).toMatchObject({ package: path, go_module: "zq.example/m", to: "v1.2.0", verdict: "avoid" });
    expect(ledgerEntries(got.holds)[0]).toMatchObject({ package: path, go_module: "zq.example/m", version: "v1.2.0", verdict: "avoid" });
    // The module asked by its own name has no other name, and its line names none.
    expect(got.own).toMatchObject({ verdict: "avoid" });
    const own = await runWithCallBudget(Date.now(), async () => {
      noteJudgedAs(callFindingKey("Go", "zq.example/m", "v1.2.0"), callFindingKey("Go", "zq.example/m", "v1.2.0"), "zq.example/m");
      noteCallFinding(callFindingKey("Go", "zq.example/m", "v1.2.0"), "avoid", "e", "v1.2.0");
      return lateHolds({ items: [{ ecosystem: "Go", package: "zq.example/m", to: "v1.2.0" }] });
    });
    expect(own[0]).not.toHaveProperty("go_module");
  });

  it("only dependency_check's late answer writes lines, whatever another tool's arguments are named", async () => {
    const got = await runWithCallBudget(Date.now(), async () => {
      noteCallFinding(callFindingKey("npm", "zqp", "^2"), "avoid", "e", "2.0.0");
      const args = { items: [{ ecosystem: "npm", package: "zqp", to: "^2" }] };
      return { check: lateLedgerItems("dependency_check", args), other: ["upgrade_planner", "what_should_i_know", "vulnerability_scan"].map((tool) => lateLedgerItems(tool, args)) };
    });
    expect(got.check).toHaveLength(1);
    expect(got.other).toEqual([[], [], []]);
  });
});

describe("through what_should_i_know: a declared package whose check ran out of time", () => {
  it("its line lists the release the finding names, as dependency_check's does, and that release is held on an earlier pass", async () => {
    slowAvoid();
    put(...passes());
    // Two packages asked the same way go to the check together, so the one that does not finish is cut by itself.
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    const server = new LiveIntelligence(new Database(":memory:"));
    await runWithCallBudget(Date.now(), () =>
      executeWhatShouldIKnow(noDb, { task: `add ${SLOW} and ${CLEAN}`, project_path: project, packages: [{ ecosystem: "npm", name: SLOW, version: "latest", public: true }, { ecosystem: "npm", name: CLEAN, version: "latest", public: true }] } as never, server),
    );
    await recordVerdicts([]);
    const written = read().filter((e) => e.package === SLOW && e.verdict === "avoid" && e.not_checked === "time_budget");
    expect(written.length).toBeGreaterThan(0);
    for (const entry of written) expect(entry).toMatchObject({ version: "latest", held: ["4.17.1"] });
    expect(bash(`npm i ${SLOW}@4.17.1`)).toContain('dependency_check answered avoid for the release "4.17.1"');
    expect(bash(`npm i ${SLOW}@4.17.0`)).toBe("");
  }, 30_000);
});

// Eighth pass of the hook's review (N1, N4 and its rules no test held).
describe("a Go package path whose check ran out of time", () => {
  const PATH = "zq.example/m/cmd/tool";
  const MODULE = "zq.example/m";
  /** The module at v1.2.0 with a high advisory; its list of versions is never answered, after the advisory was read. */
  function slowGo(): void {
    net.go[MODULE] = { info: { "v1.1.0": daysAgo(900), "v1.2.0": daysAgo(800) }, mods: { "*": `module ${MODULE}\n\ngo 1.21\n` } } as never;
    net.npm[CLEAN] = npmDoc(CLEAN, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
    net.osv.push(advisory("GO-2099-0001", "Go", MODULE, "1.3.0", { severity: "HIGH" }));
    const routed = globalThis.fetch;
    hung.expected = true;
    vi.stubGlobal("fetch", (input: string | URL, init?: RequestInit) => (String(input).endsWith(`${MODULE}/@v/list`) ? NEVER() : routed(input, init)));
  }
  const goPasses = () => [line("Go", MODULE, "proceed", 30, "v1.2.0"), line("Go", `${MODULE}/other`, "proceed", 30, "v1.2.0", { go_module: MODULE }), line("Go", PATH, "proceed", 30, "v1.2.0", { go_module: MODULE })];

  it("cut beside another item: the answer and its line name the module, and the module and its other paths are held", async () => {
    slowGo();
    put(...goPasses());
    expect([bash(`go get ${MODULE}@v1.2.0`), bash(`go get ${MODULE}/other@v1.2.0`)]).toEqual(["", ""]);
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    const server = new LiveIntelligence(new Database(":memory:"));
    const out = await runWithCallBudget(Date.now(), () => runDependencyCheck(noDb, { items: [{ ecosystem: "Go", package: PATH, to: "v1.2.0" }, { ecosystem: "npm", package: CLEAN, to: "2.1.3" }], response_format: "detailed" } as never, server));
    const [cutItem] = (out as { results: Array<{ verdict: string; not_checked?: string; package: string; go_module?: string }> }).results;
    expect(cutItem).toMatchObject({ package: PATH, verdict: "avoid", not_checked: "time_budget", go_module: MODULE });
    await recordVerdicts([]);
    expect(read().find((e) => e.package === PATH && e.verdict === "avoid")).toMatchObject({ version: "v1.2.0", go_module: MODULE, not_checked: "time_budget" });
    for (const what of [PATH, MODULE, `${MODULE}/other`]) expect(bash(`go get ${what}@v1.2.0`), what).toContain("dependency_check answered avoid");
  }, 20_000);

  it("the only item, answered late: avoid by what was read about its module at that version, and the line names the module", async () => {
    slowGo();
    put(...goPasses());
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "Go", package: PATH, to: "v1.2.0" }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }>; _meta?: { call_budget_exceeded?: boolean } };
    expect(answer._meta?.call_budget_exceeded).toBe(true);
    expect(answer.results[0].verdict).toBe("avoid");
    expect(read().find((e) => e.package === PATH && e.verdict === "avoid")).toMatchObject({ version: "v1.2.0", go_module: MODULE });
    expect(bash(`go get ${MODULE}@v1.2.0`)).toContain("dependency_check answered avoid");
  }, 20_000);
});

describe("an item written otherwise than the check reads it, answered late", () => {
  it("build metadata on the version: the finding read for the release is found, and the release is held", async () => {
    slowAvoid();
    put(...passes());
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "npm", package: ` "${SLOW}" `, to: "4.17.1+zqb" }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }> };
    expect(answer.results[0].verdict).toBe("avoid");
    // The line names the release as the check reads it: the label, which can name a private build, is not written (A2).
    const written = read().find((e) => e.package === SLOW && e.verdict === "avoid");
    expect(written).toMatchObject({ version: "4.17.1", not_checked: "time_budget" });
    expect(JSON.stringify(read())).not.toContain("zqb");
    expect(bash(`npm i ${SLOW}@4.17.1`)).not.toBe("");
  }, 20_000);

  // Ninth pass of the hook's review, A1: the line was written under the alias, the hook reads the entry as the package
  // it installs, and the edit went ahead after the caller had been told avoid.
  it("an npm alias: the line holds the package the alias installs, not a package by the alias's name", async () => {
    slowAvoid();
    const ALIAS = "zq-alias-of-it";
    put(...passes(), line("npm", ALIAS, "proceed", 30, "4.17.1"));
    expect(bash(`npm i ${ALIAS}@npm:${SLOW}@4.17.1`)).toBe("");
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "npm", package: ALIAS, to: `npm:${SLOW}@4.17.1` }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }> };
    expect(answer.results[0].verdict).toBe("avoid");
    const lines = read().filter((e) => e.verdict === "avoid");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ package: SLOW, version: "4.17.1", not_checked: "time_budget" });
    // The entry as a manifest or a command writes it is held, and so is the package under its own name; a package that
    // has the alias's name is not.
    expect(bash(`npm i ${ALIAS}@npm:${SLOW}@4.17.1`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${SLOW}@4.17.1`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${ALIAS}@4.17.1`)).toBe("");
  }, 20_000);

  it("an npm alias to a range: the line names the package and the range, and the entry is held", async () => {
    slowAvoid();
    const ALIAS = "zq-alias-of-it";
    put(...passes(), line("npm", SLOW, "proceed", 30, "4.17.1", { requested: "^4.17.0" }));
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "npm", package: ALIAS, to: `npm:${SLOW}@^4.17.0` }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }> };
    expect(answer.results[0].verdict).toBe("avoid");
    const lines = read().filter((e) => e.verdict === "avoid");
    expect(lines).toHaveLength(1);
    // The line is asked as the plain range, which is how the hook reads the entry (tenth pass, B1).
    expect(lines[0]).toMatchObject({ package: SLOW, version: "^4.17.0", held: ["4.17.1"], not_checked: "time_budget" });
    for (const what of [`${ALIAS}@npm:${SLOW}@^4.17.0`, `${SLOW}@^4.17.0`, `${SLOW}@4.17.1`]) expect(bash(`npm i ${what}`), what).toContain("dependency_check answered avoid");
  }, 20_000);

  it("an npm alias with no version: asked as latest, out of time too", async () => {
    slowAvoid();
    const ALIAS = "zq-alias-of-it";
    put(...passes());
    process.env.FOURDA_CALL_BUDGET_MS = CUT_MS;
    setLiveIntelligence(new LiveIntelligence(new Database(":memory:")));
    const result = await dispatchTool("dependency_check", null as never, { items: [{ ecosystem: "npm", package: ALIAS, to: `npm:${SLOW}` }] }, { startedAt: Date.now() });
    const answer = JSON.parse((result as { content: Array<{ text: string }> }).content[0].text) as { results: Array<{ verdict: string }> };
    expect(answer.results[0].verdict).toBe("avoid");
    const lines = read().filter((e) => e.verdict === "avoid");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatchObject({ package: SLOW, version: "latest", held: ["4.17.1"], not_checked: "time_budget" });
    for (const what of [`${ALIAS}@npm:${SLOW}`, SLOW, `${SLOW}@latest`]) expect(bash(`npm i ${what}`), what).toContain("dependency_check answered avoid");
  }, 20_000);

  // Tenth pass of the hook's review, B1 (in 6.7.2 too): a finished answer for an alias to a range was recorded as asked
  // under the alias's whole text, so the entry was neither held by its avoid nor cleared by its pass.
  it("an npm alias to a range, answered in time: its avoid holds the entry over an earlier pass that names another release, and its pass clears it", async () => {
    const ALIAS = "zq-alias-of-it";
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) } });
    net.npm[CLEAN] = npmDoc(CLEAN, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
    net.osv.push(advisory("GHSA-high-0000-0001", "npm", SLOW, "4.19.0", { severity: "HIGH" }));
    // An earlier pass for the same range, given when it picked another release.
    put(line("npm", SLOW, "proceed", 30, "4.17.0", { requested: "^4.17.0" }));
    expect(bash(`npm i ${ALIAS}@npm:${SLOW}@^4.17.0`)).toBe("");
    const server = new LiveIntelligence(new Database(":memory:"));
    const out = (await runDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: ALIAS, to: `npm:${SLOW}@^4.17.0` }, { ecosystem: "npm", package: ALIAS, to: `npm:${CLEAN}@^2.1.0` }, { ecosystem: "npm", package: ALIAS, to: `npm:${CLEAN}` }], response_format: "detailed" } as never, server)) as { results: Array<{ verdict: string; package: string; to: string; to_requested?: string }> };
    expect(out.results.map((r) => [r.package, r.verdict, r.to_requested])).toEqual([[SLOW, "avoid", "^4.17.0"], [CLEAN, "proceed", "^2.1.0"], [CLEAN, "proceed", "latest"]]);
    await recordVerdicts([]);
    expect(read().filter((e) => e.t > new Date(Date.now() - 60_000).toISOString()).map((e) => [e.package, e.verdict, e.requested])).toEqual([[SLOW, "avoid", "^4.17.0"], [CLEAN, "proceed", "^2.1.0"], [CLEAN, "proceed", "latest"]]);
    // The avoid holds the entry as a manifest or a command writes it, and the plain range.
    for (const what of [`${ALIAS}@npm:${SLOW}@^4.17.0`, `${SLOW}@^4.17.0`]) expect(bash(`npm i ${what}`), what).toContain("dependency_check answered avoid");
    // The passes clear the entries they were asked for: a range, and no version at all.
    expect(bash(`npm i ${ALIAS}@npm:${CLEAN}@^2.1.0`)).toBe("");
    expect(bash(`npm i ${ALIAS}@npm:${CLEAN}`)).toBe("");
  }, 20_000);

  // Eleventh pass of the hook's review (rules no test held, V3 and V4): the line of the tenth pass's fix had no row for
  // an alias to the package's own name, nor for one to a scoped package; either could have kept its whole text.
  it("an npm alias to its own name, and one to a scoped package: asked as the requirement, as every alias is", async () => {
    const ALIAS = "zq-alias-of-it";
    const SCOPED = "@fixture-scope/no-advisory";
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) } });
    net.npm[SCOPED] = npmDoc(SCOPED, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
    net.osv.push(advisory("GHSA-high-0000-0001", "npm", SLOW, "4.19.0", { severity: "HIGH" }));
    const server = new LiveIntelligence(new Database(":memory:"));
    const out = (await runDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: SLOW, to: `npm:${SLOW}@^4.17.0` }, { ecosystem: "npm", package: ALIAS, to: `npm:${SCOPED}@^2.1.0` }], response_format: "detailed" } as never, server)) as { results: Array<{ verdict: string; package: string; to_requested?: string }> };
    expect(out.results.map((r) => [r.package, r.verdict, r.to_requested])).toEqual([[SLOW, "avoid", "^4.17.0"], [SCOPED, "proceed", "^2.1.0"]]);
    await recordVerdicts([]);
    expect(read().map((e) => [e.package, e.verdict, e.requested])).toEqual([[SLOW, "avoid", "^4.17.0"], [SCOPED, "proceed", "^2.1.0"]]);
    // Through the hook, as a command writes each: the avoid holds the entry, the pass clears it.
    expect(bash(`npm i ${SLOW}@npm:${SLOW}@^4.17.0`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${ALIAS}@npm:${SCOPED}@^2.1.0`)).toBe("");
    // The alias's own name is no package: nothing was asked of the registry about it.
    expect(net.requests.filter((r) => r.includes(ALIAS))).toEqual([]);
  }, 20_000);

  it("a finding is found by the keys an item is judged under, one after the other, and a module's name with them", async () => {
    const got = await runWithCallBudget(Date.now(), async () => {
      const [written, checked, module] = [callFindingKey("Go", "zq.example/m/cmd", "v1.2.0+zq"), callFindingKey("Go", "zq.example/m/cmd", "v1.2.0"), callFindingKey("Go", "zq.example/m", "v1.2.0")];
      noteJudgedAs(written, checked);
      noteJudgedAs(checked, module, "zq.example/m");
      noteCallFinding(module, "avoid", "e", "v1.2.0");
      // A key that is judged under itself goes nowhere, and one nothing was noted for has no finding.
      noteJudgedAs(module, module, "zq.example/m");
      return { finding: callFinding(written)?.verdict, name: judgedName(written), own: judgedName(module), other: callFinding(callFindingKey("Go", "zq.example/m/cmd", "v1.1.0")) };
    });
    expect(got).toEqual({ finding: "avoid", name: "zq.example/m", own: undefined, other: undefined });
    expect(judgedName("outside a call")).toBeUndefined();
  });
});

// Eleventh pass of the hook's review, C0 (in 6.7.2 too): the briefing kept the answers of the packages a task declares by
// the name the check gave them. An alias is answered under the package it installs, so its answer was no declared item's:
// the briefing said avoid, nothing was recorded, and the hook let the entry through on an earlier pass.
describe("through what_should_i_know: a declared npm alias", () => {
  it("its avoid is recorded as dependency_check records it and holds the entry over an earlier pass; its pass clears the entry it was asked for", async () => {
    const [ONE, TWO] = ["zq-alias-of-it", "zq-other-alias"];
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) } });
    net.npm[CLEAN] = npmDoc(CLEAN, { "2.1.2": { at: daysAgo(900) }, "2.1.3": { at: daysAgo(800) } });
    net.osv.push(advisory("GHSA-high-0000-0001", "npm", SLOW, "4.19.0", { severity: "HIGH" }));
    // An earlier pass for the release the first alias installs, planted: the entry goes ahead on it. The second has none.
    put(line("npm", SLOW, "proceed", 30, "4.17.1"));
    expect(bash(`npm i ${ONE}@npm:${SLOW}@4.17.1`)).toBe("");
    expect(bash(`npm i ${TWO}@npm:${CLEAN}@^2.1.0`)).not.toBe("");
    const server = new LiveIntelligence(new Database(":memory:"));
    await runWithCallBudget(Date.now(), () =>
      executeWhatShouldIKnow(
        noDb,
        { task: "add the two dependencies", project_path: project, packages: [{ ecosystem: "npm", name: ONE, version: `npm:${SLOW}@4.17.1`, public: true }, { ecosystem: "npm", name: TWO, version: `npm:${CLEAN}@^2.1.0`, public: true }] } as never,
        server,
      ),
    );
    await recordVerdicts([]);
    const fresh = read().filter((e) => e.t > new Date(Date.now() - 60_000).toISOString());
    expect(fresh.map((e) => [e.package, e.verdict, e.requested ?? null])).toContainEqual([SLOW, "avoid", null]);
    expect(fresh.find((e) => e.package === SLOW)).toMatchObject({ version: "4.17.1" });
    expect(fresh.map((e) => [e.package, e.verdict, e.requested ?? null])).toContainEqual([CLEAN, "proceed", "^2.1.0"]);
    // No line is written under an alias's own name, and one line for each declared entry.
    expect(fresh.map((e) => e.package).sort()).toEqual([CLEAN, SLOW].sort());
    expect(bash(`npm i ${ONE}@npm:${SLOW}@4.17.1`)).toContain("dependency_check answered avoid");
    expect(bash(`npm i ${TWO}@npm:${CLEAN}@^2.1.0`)).toBe("");
    // An alias's own name is no package: nothing was asked of the registry or of OSV.dev about either.
    expect(net.requests.filter((r) => r.includes(ONE) || r.includes(TWO))).toEqual([]);
  }, 30_000);
});

// Eleventh pass of the hook's review, C1 (the 6.7.2 hook too): the server records a request as it was written, and a line
// counted only for the text the hook reads the entry as. An avoid asked as `*` did not hold an entry `*`, which is the
// reading latest here, beside an earlier pass for latest.
describe("an avoid or wait asked in another spelling of the request", () => {
  // ecosystem, name, the command, the request as this hook reads it, the release a pass for it named, the request spelled otherwise
  const SPELLED: Array<[string, string, string, string, string, string]> = [
    ["npm", "zqp", "npm i zqp", "latest", "2.0.0", "*"],
    ["npm", "zqp", "npm i zqp", "latest", "2.0.0", "Latest"],
    ["npm", "zqp", "npm i zqp", "latest", "2.0.0", ">=0.0.0"],
    ["npm", "zqp", "npm i 'zqp@*'", "*", "2.0.0", "latest"],
    ["npm", "zqp", "npm i zqp@2", "2", "2.0.0", "v2"],
    ["crates.io", "zqp", "cargo add zqp", "latest", "2.0.0", "*"],
    ["crates.io", "zqp", "cargo add zqp@1.0.200", "1.0.200", "1.0.200", "v1.0.200"],
    ["PyPI", "zqp", 'pip install "zqp==2.*"', "==2.*", "2.0.0", "2.*"],
    ["PyPI", "zqp", 'pip install "zqp==2.*"', "==2.*", "2.0.0", "2.x"],
    ["PyPI", "zqp", "pip install zqp", "latest", "2.0.0", "*"],
    ["Go", "zq.example/p", "go get zq.example/p@v1", "v1", "v1.2.0", "1"],
  ];
  it.each(SPELLED)("%s %s, `%s`: passed as %s (release %s), then held as %s, until a pass for the reading itself", (eco, name, command, reading, pick, other) => {
    const pass = line(eco, name, "proceed", 20, pick, { requested: reading });
    // The release the hold names is another than the pass's, so no rule about releases holds the call.
    const worse = pick.replace(/\d+$/, (d) => String(Number(d) + 1));
    put(pass);
    expect(bash(command)).toBe("");
    // As a finished answer records it, as one out of time does (what was asked is its version), and a wait.
    for (const hold of [line(eco, name, "avoid", 5, worse, { requested: other }), cut(eco, name, 5, other), line(eco, name, "wait", 5, worse, { requested: other })]) {
      put(pass, hold);
      const denied = bash(command);
      expect(denied).toContain(`dependency_check answered ${hold.verdict} (asked as ${JSON.stringify(other)}, another spelling of this request)`);
      expect(denied).toContain(`Check ${JSON.stringify(reading)} with dependency_check`);
      // Asked again as the denial says, and passed: the newer answer decides.
      put(pass, hold, line(eco, name, "proceed", 1, pick, { requested: reading }));
      expect(bash(command)).toBe("");
      // A pass asked in the other spelling is none for this reading (`*` is judged as a range, latest as one release).
      put(pass, hold, line(eco, name, "proceed", 1, pick, { requested: other }));
      expect(bash(command)).not.toBe("");
    }
    // Nor does such a pass clear anything by itself, as before.
    put(line(eco, name, "proceed", 5, pick, { requested: other }));
    expect(bash(command)).not.toBe("");
  });

  it("a request that is another one is no spelling of this one, and a hold that records no text of what was asked is an answer for no request", () => {
    const pass = line("npm", "zqp", "proceed", 20, "2.0.0", { requested: "latest" });
    for (const other of ["^2", "2.x", "next", "v2"]) {
      put(pass, line("npm", "zqp", "avoid", 5, "2.0.1", { requested: other }));
      expect(bash("npm i zqp"), other).toBe("");
    }
    put(pass, line("npm", "zqp", "avoid", 5, ""));
    expect(bash("npm i zqp")).toBe("");
  });
});


// Twelfth pass of the hook's review (2026-12-28). D1: more spellings of one request (an entry's own text among them);
// D2: a Cargo requirement with build metadata was never cleared; D3: an alias's own name in a task's prose was asked of
// the registry; and the rules of the round before that no row held (W2, W3, W4, W6).
describe("what the twelfth pass of the hook's review found", () => {
  // ecosystem, name, the command, the request as this hook reads it, the release a pass for it named, the request spelled otherwise
  const MORE: Array<[string, string, string, string, string, string]> = [
    // An empty clause, which Poetry allows: the hook asks for the requirement without it, the entry's own text has it.
    ["PyPI", "zqp", 'pip install "zqp>=2.30"', ">=2.30", "2.30.0", ">=2.30,"],
    ["PyPI", "zqp", 'pip install "zqp>=2.30"', ">=2.30", "2.30.0", ">=v2.30"],
    ["PyPI", "zqp", 'pip install "zqp>=2.30,<3"', ">=2.30,<3", "2.30.0", "<3,>=2.30"],
    // PyPI's series in every form the server reads as one.
    ["PyPI", "zqp", 'pip install "zqp==2.*"', "==2.*", "2.0.0", "==v2.*"],
    ["PyPI", "zqp", 'pip install "zqp==2.*"', "==2.*", "2.0.0", "v2.*"],
    ["PyPI", "zqp", 'pip install "zqp==2.*"', "==2.*", "2.0.0", "==2.X"],
    ["PyPI", "zqp", 'pip install "zqp==2.31.*"', "==2.31.*", "2.31.0", "2.31.*"],
    ["PyPI", "zqp", 'pip install "zqp==2.31.*"', "==2.31.*", "2.31.0", "2.31.x"],
    ["npm", "zqp", "npm i zqp@^4.17.0", "^4.17.0", "4.17.0", "^v4.17.0"],
    ["npm", "zqp", "npm i zqp@4", "4", "4.0.0", "4.x"],
    ["npm", "zqp", "npm i zqp@4.x", "4.x", "4.0.0", "4"],
    ["npm", "zqp", "npm i 'zqp@^1||^2'", "^1||^2", "2.0.0", "^2||^1"],
    ["crates.io", "zqp", "cargo add zqp@1.0", "1.0", "1.0.200", "^1.0"],
    ["crates.io", "zqp", "cargo add zqp@^1.0.200", "^1.0.200", "1.0.200", "1.0.200"],
    ["Go", "zq.example/p", "go get zq.example/p@v0", "v0", "v0.2.0", "v0.x"],
  ];
  it.each(MORE)("%s %s, `%s`: passed as %s (release %s), then held as %s, until a pass for the reading itself", (eco, name, command, reading, pick, other) => {
    const pass = line(eco, name, "proceed", 20, pick, { requested: reading });
    const worse = pick.replace(/\d+$/, (d) => String(Number(d) + 1));
    put(pass);
    expect(bash(command)).toBe("");
    for (const hold of [line(eco, name, "avoid", 5, worse, { requested: other }), cut(eco, name, 5, other)]) {
      put(pass, hold);
      const denied = bash(command);
      expect(denied).toContain(`dependency_check answered avoid (asked as ${JSON.stringify(other)}, another spelling of this request)`);
      expect(denied).toContain(`Check ${JSON.stringify(reading)} with dependency_check`);
      put(pass, hold, line(eco, name, "proceed", 1, pick, { requested: reading }));
      expect(bash(command)).toBe("");
      put(pass, hold, line(eco, name, "proceed", 1, pick, { requested: other }));
      expect(bash(command)).not.toBe("");
    }
  });

  it("two ranges that mean the same and are written otherwise are two requests, and Cargo's `1.2.*` is not its `1.2`", () => {
    const pass = line("npm", "zqp", "proceed", 20, "1.0.0", { requested: "^1.0.0" });
    put(pass, line("npm", "zqp", "avoid", 5, "1.0.1", { requested: ">=1.0.0 <2.0.0" }));
    expect(bash("npm i zqp@^1.0.0")).toBe("");
    put(line("crates.io", "zqp", "proceed", 20, "1.2.0", { requested: "1.2" }), line("crates.io", "zqp", "avoid", 5, "1.2.1", { requested: "1.2.*" }));
    expect(bash("cargo add zqp@1.2")).toBe("");
  });

  it("the denial names the call as the server takes it, not the entry's own text", () => {
    // Poetry's caret is asked of the server as the two bounds it stands for (the server refuses `^2.19` for PyPI).
    const manifest = { file_path: join(project, "pyproject.toml"), content: '[tool.poetry]\nname = "zq-app"\n[tool.poetry.dependencies]\nzqp = "^2.19"\n' };
    const pass = line("PyPI", "zqp", "proceed", 20, "2.19.0", { requested: ">=2.19,<3" });
    put(pass);
    expect(ask("Write", manifest)).toBe("");
    put(pass, line("PyPI", "zqp", "avoid", 5, "2.20.0", { requested: "<3,>=2.19" }));
    const denied = ask("Write", manifest);
    expect(denied).toContain('dependency_check answered avoid (asked as "<3,>=2.19", another spelling of this request)');
    expect(denied).toContain('Check ">=2.19,<3" with dependency_check');
  });

  it("a Cargo or npm version with build metadata is compared without it, in the call and in the ledger's lines", () => {
    const [name, written] = ["zq-sys", "2.0.16+zq.1.5.7"];
    const manifest = { file_path: join(project, "Cargo.toml"), content: `[package]\nname = "zq-app"\nversion = "0.1.0"\n[dependencies]\n${name} = "${written}"\n` };
    // The server's line for the bare requirement: asked without the label, the release as the registry publishes it.
    const pass = line("crates.io", name, "proceed", 20, written, { requested: "2.0.16" });
    put(pass);
    expect(bash(`cargo add ${name}@${written}`)).toBe("");
    expect(ask("Write", manifest)).toBe("");
    put(pass, line("crates.io", name, "avoid", 5, written, { requested: "2.0.16" }));
    expect(bash(`cargo add ${name}@${written}`)).toContain("dependency_check answered avoid");
    expect(ask("Write", manifest)).toContain("dependency_check answered avoid");
    // The exact form: its line names the published release, asked as the version without the label.
    put(line("crates.io", name, "proceed", 5, written, { requested: "=2.0.16" }));
    expect(bash(`cargo add ${name}@=${written}`)).toBe("");
    expect(bash(`cargo add ${name}@=2.0.16`)).toBe("");
    // A line an older server wrote (the release without its label), and a release that was never asked about.
    put(line("crates.io", name, "proceed", 5, "2.0.16"));
    expect(bash(`cargo add ${name}@=${written}`)).toBe("");
    expect(bash(`cargo add ${name}@=2.0.17+zq.1.5.7`)).not.toBe("");
    // One release, whichever way a line names it: a hold without the label holds a range's pass that names it with one,
    // and a hold with the label one that names it without.
    put(line("crates.io", name, "proceed", 20, written, { requested: "^2" }));
    expect(bash(`cargo add ${name}@^2`)).toBe("");
    put(line("crates.io", name, "proceed", 20, written, { requested: "^2" }), line("crates.io", name, "avoid", 5, "2.0.16"));
    expect(bash(`cargo add ${name}@^2`)).toContain("dependency_check answered avoid");
    put(line("crates.io", name, "proceed", 20, "2.0.16", { requested: "^2" }), line("crates.io", name, "avoid", 5, written, { requested: "=2.0.16" }));
    expect(bash(`cargo add ${name}@^2`)).toContain("dependency_check answered avoid");
    // npm passes over the label too, and the server records the version without it.
    put(line("npm", "zqp", "proceed", 5, "2.0.0"));
    expect(bash("npm i zqp@2.0.0+zq.7")).toBe("");
    put(line("npm", "zqp", "proceed", 20, "2.0.0"), line("npm", "zqp", "avoid", 5, "2.0.0"));
    expect(bash("npm i zqp@2.0.0+zq.7")).toContain("dependency_check answered avoid");
    // A Python local label names another build: it is not dropped. (Go's `+incompatible`: the thirteenth pass, below.)
    put(line("PyPI", "zqp", "proceed", 5, "1.0.0"));
    expect(bash('pip install "zqp==1.0.0+zq.5"')).not.toBe("");
  });

  // What the server judges of a text with a label is asked of the server itself, so that the two readings cannot part.
  const LABELLED: Array<[string, string, string]> = [
    ["crates.io", "cargo add zqp@1.0.0-rc.1+b5", "1.0.0-rc.1+b5"],
    ["crates.io", "cargo add zqp@=1.0.0-rc.1+b5", "=1.0.0-rc.1+b5"],
    ["npm", "npm i zqp@^2.0.0+zq.7", "^2.0.0+zq.7"],
    ["npm", "npm i zqp@1.0.0-rc.1+b5", "1.0.0-rc.1+b5"],
  ];
  it.each(LABELLED)("%s, `%s`: a line for what the server reads of %s clears the call, and an avoid for it holds it", (eco, command, written) => {
    const read = validateItem({ ecosystem: eco, package: "zqp", to: written }, 0);
    expect(read.raw).not.toContain("+");
    const version = read.target.kind === "exact" ? read.target.version : "2.0.1";
    const pass = line(eco, "zqp", "proceed", 20, version, { requested: read.raw });
    put(pass);
    expect(bash(command)).toBe("");
    put(pass, line(eco, "zqp", "avoid", 5, version, { requested: read.raw }));
    expect(bash(command)).toContain("dependency_check answered avoid");
  });

  it("through dependency_check: a crate published with build metadata is checked by its version, and its lines clear the entry", async () => {
    const name = "zq-sys";
    const published = ["2.0.15+zq.1.5.6", "2.0.16+zq.1.5.7"];
    net.crates[name] = { versions: published.map((num, i) => ({ num, created_at: daysAgo(900 - i * 100) })), sparse: published.map((vers) => ({ name, vers, deps: [], cksum: "0", features: {}, yanked: false })) };
    const manifest = { file_path: join(project, "Cargo.toml"), content: `[package]\nname = "zq-app"\nversion = "0.1.0"\n[dependencies]\n${name} = "2.0.16+zq.1.5.7"\n` };
    // With a ledger that holds no answer for the crate, the entry is held.
    put(line("npm", "zqp", "proceed", 5, "2.0.0"));
    expect(ask("Write", manifest)).toContain("no dependency_check verdict");
    const server = new LiveIntelligence(new Database(":memory:"));
    const out = (await runDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: name, to: "=2.0.16+zq.1.5.7" }, { ecosystem: "crates.io", package: name, to: "2.0.16+zq.1.5.7" }], response_format: "detailed" } as never, server)) as { results: Array<{ verdict: string; to: string }> };
    expect(out.results.map((r) => [r.verdict, r.to])).toEqual([["proceed", "2.0.16+zq.1.5.7"], ["proceed", "2.0.16+zq.1.5.7"]]);
    await recordVerdicts([]);
    expect(read().filter((e) => e.package === name).map((e) => [e.verdict, e.version, e.requested])).toEqual([["proceed", "2.0.16+zq.1.5.7", "=2.0.16"], ["proceed", "2.0.16+zq.1.5.7", "2.0.16"]]);
    // As a command writes each form, and as Cargo.toml does.
    expect(bash(`cargo add ${name}@=2.0.16+zq.1.5.7`)).toBe("");
    expect(bash(`cargo add ${name}@2.0.16+zq.1.5.7`)).toBe("");
    expect(bash(`cargo add ${name}@=2.0.16`)).toBe("");
    expect(ask("Write", manifest)).toBe("");
  }, 20_000);

  it("through what_should_i_know: a declared alias's own name, named in the task's prose, is asked of nobody", async () => {
    // `lodash-es` here is the project's word for the package the alias installs: read in prose, it was looked up as a package.
    const ALIAS = "lodash-es";
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) } });
    const server = new LiveIntelligence(new Database(":memory:"));
    await runWithCallBudget(Date.now(), () =>
      executeWhatShouldIKnow(noDb, { task: `add ${ALIAS} to package.json`, project_path: project, packages: [{ ecosystem: "npm", name: ALIAS, version: `npm:${SLOW}@4.17.1`, public: true }] } as never, server),
    );
    await recordVerdicts([]);
    expect(net.requests.filter((r) => r.includes(ALIAS))).toEqual([]);
    // What the alias installs is asked about.
    expect(net.requests.some((r) => r.includes(SLOW))).toBe(true);
  }, 30_000);
});

// Thirteenth pass of the hook's review (2026-12-28). E1: a Go release listed as `+incompatible`, asked for without the
// suffix, was never cleared; E2: a label after a letter; E3: a name a command installs beside an alias of that name; E4:
// the words of a hold whose line records no text of what was asked; and the rules of the round before that no row
// held (a wildcard written `*` or `X` or twice, every label of a range, the order of the clauses, `NPM:`, another
// ecosystem's package of an alias's name).
describe("what the thirteenth pass of the hook's review found", () => {
  it("Go: a release listed as +incompatible is one release, asked for with the suffix or without", () => {
    const M = "zq.example/p";
    // As the server writes it for `go get zq.example/p@v2.2.1`: the release with its suffix, what was asked beside it.
    const pass = line("Go", M, "proceed", 5, "v2.2.1+incompatible", { requested: "v2.2.1" });
    put(line("npm", "zqp", "proceed", 5, "2.0.0"));
    expect(bash(`go get ${M}@v2.2.1`)).not.toBe("");
    put(pass);
    expect(bash(`go get ${M}@v2.2.1`)).toBe("");
    expect(bash(`go get ${M}@v2.2.1+incompatible`)).toBe("");
    // A line that names it without the suffix (an older server's, or one written for the suffixed text) counts too.
    put(line("Go", M, "proceed", 5, "v2.2.1"));
    expect(bash(`go get ${M}@v2.2.1+incompatible`)).toBe("");
    // An avoid for it holds both forms, whichever way its line names the release.
    for (const hold of [line("Go", M, "avoid", 1, "v2.2.1+incompatible", { requested: "v2.2.1" }), line("Go", M, "avoid", 1, "v2.2.1+incompatible"), line("Go", M, "avoid", 1, "v2.2.1")]) {
      put(pass, hold);
      expect(bash(`go get ${M}@v2.2.1`), JSON.stringify(hold)).toContain("dependency_check answered avoid");
      expect(bash(`go get ${M}@v2.2.1+incompatible`), JSON.stringify(hold)).toContain("dependency_check answered avoid");
    }
    // Fourteenth pass (M2): so does a line whose version was written without its `v`, as one cut by time records it.
    put(pass, cut("Go", M, 1, "2.2.1+incompatible"));
    expect(bash(`go get ${M}@v2.2.1`)).toContain("dependency_check answered avoid");
    // Another release is another release. Any other text after the `+` is no Go version: the server refuses to check
    // it (a1228-crate-build-labels), and the call stays held.
    put(pass);
    expect(bash(`go get ${M}@v2.2.2`)).not.toBe("");
    expect(bash(`go get ${M}@v2.2.1+zq.5`)).not.toBe("");
  });

  // What the server judges of a text with a label is asked of the server itself, so that the two readings cannot part.
  // ecosystem, the command, what is written, the release a pass names
  const LETTERS: Array<[string, string, string, string]> = [
    ["crates.io", "cargo add zqp@=1.0.0-alpha+b5", "=1.0.0-alpha+b5", "1.0.0-alpha"],
    ["crates.io", "cargo add zqp@1.0.0-alpha+b5", "1.0.0-alpha+b5", "1.0.0-alpha"],
    ["npm", "npm i zqp@1.0.0-beta+b5", "1.0.0-beta+b5", "1.0.0-beta"],
    // Every label of a range is dropped, not the first alone.
    ["npm", "npm i 'zqp@>=1.0.0+zq.1 <2.0.0+zq.2'", ">=1.0.0+zq.1 <2.0.0+zq.2", "1.5.0"],
    // Fourteenth pass (M3): a label holds hyphens, and the line names the release as the registry does, with its label.
    ["crates.io", "cargo add zqp@=0.9.10+spec-1.1.0", "=0.9.10+spec-1.1.0", "0.9.10+spec-1.1.0"],
    ["crates.io", "cargo add zqp@0.9.10+spec-1.1.0", "0.9.10+spec-1.1.0", "0.9.10+spec-1.1.0"],
    // F3: a pre-release that ends in a hyphen.
    ["crates.io", "cargo add zqp@=1.0.0-alpha-+b5", "=1.0.0-alpha-+b5", "1.0.0-alpha-"],
    ["npm", "npm i zqp@1.0.0-beta-+b5", "1.0.0-beta-+b5", "1.0.0-beta-"],
  ];
  it.each(LETTERS)("%s, `%s`: a label after a letter, and every label of a range: a line for what the server reads of %s clears the call", (eco, command, written, pick) => {
    const read = validateItem({ ecosystem: eco, package: "zqp", to: written }, 0);
    expect(read.raw).not.toContain("+");
    const pass = line(eco, "zqp", "proceed", 20, pick, { requested: read.raw });
    put(pass);
    expect(bash(command)).toBe("");
    put(pass, line(eco, "zqp", "avoid", 5, pick, { requested: read.raw }));
    expect(bash(command)).toContain("dependency_check answered avoid");
  });

  // Fourteenth pass (F3): of two labels, which make no valid version, the hook and the server read the same text. (A
  // command that names one is held as not read, as before.)
  it.each(["1.0.0+a+b5", "1.0.0++b5"])("a package.json entry %s is compared as the server judges it", (written) => {
    const read = validateItem({ ecosystem: "npm", package: "zqp", to: written }, 0);
    expect(read.raw).toBe("1.0.0");
    const edit = () => ask("Write", { file_path: join(project, "package.json"), content: JSON.stringify({ dependencies: { zqp: written } }) });
    put(line("npm", "zqp", "proceed", 20, "1.0.0"));
    expect(edit()).toBe("");
    put(line("npm", "zqp", "proceed", 20, "1.0.0"), line("npm", "zqp", "avoid", 5, "1.0.0"));
    expect(edit()).toContain("dependency_check answered avoid");
    expect(bash(`npm i zqp@${written}`)).not.toBe("");
  });

  // npm 10.9.2's own parser, asked on 2026-12-28: `zqp@1.2.3+zq` is a version and `zqp@^1.2.3+zq` a range, the label
  // ignored; `zqp@1+zq.9`, `zqp@latest+zq`, `zqp@1.x+zq` and `zqp@^1+zq` are refused as tag names. pnpm, Yarn and Bun
  // parse for themselves, and a tag is a name that a publish token moves at will, so a text that is no version is never
  // read as the version or the tag it begins with: the wider label expression changes nothing here.
  it.each([
    ["1", "1.9.0", "npm i zqp@1", "npm i zqp@1+zq.9"],
    ["latest", "2.0.0", "npm i zqp", "npm i zqp@latest+zq"],
    ["1.x", "1.9.0", "npm i zqp@1.x", "npm i 'zqp@1.x+zq'"],
    ["^1", "1.9.0", "npm i 'zqp@^1'", "npm i 'zqp@^1+zq'"],
  ])("npm, a pass for %s: `%s` goes ahead, and `%s`, which is no version, stays held", (requested, pick, plain, plus) => {
    put(line("npm", "zqp", "proceed", 5, pick, { requested }));
    expect(bash(plain)).toBe("");
    expect(bash(plus)).not.toBe("");
  });

  it("a hold whose line records no text of what was asked holds the caret requirement of its version, and says what it records", () => {
    // One call asked `^1.6.0` and `=1.6.0`: the range passed with another release, the exact release was an avoid.
    const pass = line("crates.io", "zqp", "proceed", 20, "1.16.7", { requested: "^1.6.0" });
    const exact = line("crates.io", "zqp", "avoid", 5, "1.6.0");
    put(pass, exact);
    const denied = bash("cargo add zqp@^1.6.0");
    expect(denied).toContain('dependency_check answered avoid (recorded for "1.6.0", a release this entry admits)');
    // (Fourteenth pass, E4: `=1.6.0` is no other spelling of `^1.6.0`.)
    expect(denied).not.toMatch(/asked as|another spelling/);
    expect(denied).toContain('Check "^1.6.0" with dependency_check');
    // The bare requirement is held by the release itself, as it always was. The call the denial names lifts the hold.
    expect(bash("cargo add zqp@1.6.0")).toContain("dependency_check answered avoid");
    put(pass, exact, line("crates.io", "zqp", "proceed", 1, "1.16.7", { requested: "^1.6.0" }));
    expect(bash("cargo add zqp@^1.6.0")).toBe("");
    // The same kind of line is what a request that named no release leaves (a name the registry no longer serves, asked
    // as `^1`). Read as an exact release alone, it would not hold the entry `1`.
    const range = line("crates.io", "zqp", "proceed", 20, "1.4.0", { requested: "1" });
    put(range, line("crates.io", "zqp", "avoid", 5, "^1"));
    expect(bash("cargo add zqp@1")).toContain('dependency_check answered avoid (recorded for "^1", which is another spelling of this request)');
    // One cut by time records what was asked, and says so.
    put(range, cut("crates.io", "zqp", 5, "^1"));
    expect(bash("cargo add zqp@1")).toContain('dependency_check answered avoid (asked as "^1", another spelling of this request)');
  });

  // Fourteenth pass (F6): the README says which form is held for a crate published with build metadata.
  it("an avoid for the exact release of a crate published with a label holds the bare requirement, and not the caret one", () => {
    // As the server writes them: the release found is not the text asked for, so the line says what was asked.
    const exact = line("crates.io", "zqp", "avoid", 5, "2.0.16+zq.1", { requested: "=2.0.16" });
    put(line("crates.io", "zqp", "proceed", 20, "2.0.17+zq.2", { requested: "2.0.16" }), exact);
    expect(bash("cargo add zqp@2.0.16")).toContain("dependency_check answered avoid");
    put(line("crates.io", "zqp", "proceed", 20, "2.0.17+zq.2", { requested: "^2.0.16" }), exact);
    expect(bash("cargo add zqp@^2.0.16")).toBe("");
  });

  // ecosystem, name, the command, the request as this hook reads it, the release a pass for it named, the request spelled otherwise
  const WIDER: Array<[string, string, string, string, string, string]> = [
    ["npm", "zqp", "npm i zqp@4", "4", "4.0.0", "4.x.x"],
    ["npm", "zqp", "npm i zqp@4", "4", "4.0.0", "4.*"],
    ["npm", "zqp", "npm i zqp@4", "4", "4.0.0", "4.X"],
    ["Go", "zq.example/p", "go get zq.example/p@v0", "v0", "v0.2.0", "v0.*"],
    // The clauses are brought to one spelling before they are put in order: `^1` sorts after `<1.5`, and `1` before it.
    ["crates.io", "zqp", "cargo add 'zqp@1,<1.5'", "1,<1.5", "1.4.0", "^1,<1.5"],
  ];
  it.each(WIDER)("%s %s, `%s`: passed as %s (release %s), then held as %s, until a pass for the reading itself", (eco, name, command, reading, pick, other) => {
    const pass = line(eco, name, "proceed", 20, pick, { requested: reading });
    const worse = pick.replace(/\d+$/, (d) => String(Number(d) + 1));
    put(pass);
    expect(bash(command)).toBe("");
    put(pass, line(eco, name, "avoid", 5, worse, { requested: other }));
    expect(bash(command)).toContain(`dependency_check answered avoid (asked as ${JSON.stringify(other)}, another spelling of this request)`);
    put(pass, line(eco, name, "avoid", 5, worse, { requested: other }), line(eco, name, "proceed", 1, pick, { requested: reading }));
    expect(bash(command)).toBe("");
  });

  it("through what_should_i_know: a name a command installs is looked up, whatever a declaration calls an alias", async () => {
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.0": { at: daysAgo(950) }, "4.17.1": { at: daysAgo(900) } });
    // The requests that name `word` after a briefing for `task` beside the declaration of `word` as an alias (or of nothing).
    const asked = async (word: string, task: string, version: string | null = `npm:${SLOW}@4.17.1`): Promise<string[]> => {
      net.requests.length = 0;
      const packages = version === null ? [] : [{ ecosystem: "npm", name: word, version, public: true }];
      await runWithCallBudget(Date.now(), () => executeWhatShouldIKnow(noDb, { task, project_path: project, packages } as never, new LiveIntelligence(new Database(":memory:"))));
      await recordVerdicts([]);
      return net.requests.filter((r) => r.includes(word));
    };
    // Each name is asked about once in this file: an answer is kept for the process.
    // The control: with no declaration, a name in the task's prose is looked up.
    expect((await asked("date-fns", "add date-fns to package.json", null)).length).toBeGreaterThan(0);
    // Declared as an alias, the name in prose is the project's own word. One declared with `NPM:`, which the check takes
    // for no alias and refuses, is asked of nobody either.
    expect(await asked("lodash-es", "add lodash-es to package.json")).toEqual([]);
    expect(await asked("just-clone", "add just-clone to package.json", `NPM:${SLOW}@4.17.1`)).toEqual([]);
    // A command with no version installs the registry's package of that name: looked up.
    expect((await asked("flatmap-stream", "Run `npm install flatmap-stream`")).length).toBeGreaterThan(0);
    // A command that installs nothing names the project's word and no package to fetch: asked of nobody.
    expect(await asked("is-odd", "Run `npm uninstall is-odd`")).toEqual([]);
    // Another ecosystem's package of that name is no alias of npm's.
    expect((await asked("ordered-set", "Run `pip install ordered-set`")).some((r) => /pypi/i.test(r))).toBe(true);
  }, 90_000);

  // Fourteenth pass (M7, M8): what counts as installed with no version is an npm command that names none.
  it.each([
    ["a name installed with a version", "Run `npm install lodash-es@=4.17.21`"],
    ["beside another ecosystem's command that names none", "Run `npm install lodash-es@=4.17.21` and `pip install lodash-es`"],
  ])("through what_should_i_know: %s is judged at that version, and not once more as a package the task adds", async (_what, task) => {
    net.npm[SLOW] = npmDoc(SLOW, { "4.17.1": { at: daysAgo(900) } });
    net.npm["lodash-es"] = npmDoc("lodash-es", { "4.17.20": { at: daysAgo(950) }, "4.17.21": { at: daysAgo(900) } });
    const packages = [{ ecosystem: "npm", name: "lodash-es", version: `npm:${SLOW}@4.17.1`, public: true }];
    const answer = await runWithCallBudget(Date.now(), () => executeWhatShouldIKnow(noDb, { task, project_path: project, packages } as never, new LiveIntelligence(new Database(":memory:"))));
    await recordVerdicts([]);
    expect(answer.requested_versions?.map((r) => r.to)).toEqual(expect.arrayContaining(["=4.17.21", `npm:${SLOW}@4.17.1`]));
    expect((answer.new_packages ?? []).map((p) => p.name)).toEqual([]);
  }, 60_000);
});

// Fourteenth pass of the hook's review (F1, 2026-12-29). THESE ROWS PIN A KNOWN LIMIT (CHANGELOG.md, 6.7.3; in 6.7.2 too),
// not a wish: a change that closes it changes them on purpose. The second row is what such a change must not break.
describe("a finding against a package's name, and an earlier pass for another request of it", () => {
  const CRATE = "fixture-name-finding";
  /** The lines the server's own check writes for one item, `age` minutes ago. */
  const lines = async (ecosystem: string, name: string, to: string, age: number): Promise<LedgerEntry[]> => {
    const answer = await runDependencyCheck(noDb, { items: [{ ecosystem, package: name, to }], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")));
    await recordVerdicts([]);
    return ledgerEntries(answer.results as unknown as CheckedItem[], new Date(Date.now() - age * 60_000));
  };

  it("KNOWN LIMIT: a malware record on the name, answered for ^1, holds ^1 and not the =1.5.0 that passed before it", async () => {
    const versions = ["1.5.0", "1.6.0", "1.7.0"];
    net.crates[CRATE] = {
      versions: versions.map((num, i) => ({ num, created_at: daysAgo(900 - i * 50) })),
      sparse: versions.map((vers) => ({ name: CRATE, vers, deps: [], cksum: "0", features: {}, yanked: false })),
    };
    const passed = await lines("crates.io", CRATE, "=1.5.0", 300);
    expect(passed).toMatchObject([{ version: "1.5.0", verdict: "proceed" }]);
    net.osv = [advisory("MAL-2026-0002", "crates.io", CRATE, null, { severity: "CRITICAL" })];
    const malware = await lines("crates.io", CRATE, "^1", 5);
    expect(malware).toMatchObject([{ version: "1.7.0", requested: "^1", verdict: "avoid", reason: expect.stringContaining("the name itself, not one release of it") }]);
    // What the hook would need to hold more is not in the line.
    expect(malware[0]).not.toHaveProperty("more");
    put(...passed, ...malware);
    expect(bash(`cargo add ${CRATE}@^1`)).toContain("dependency_check answered avoid");
    // The same request written another way, and the release the line names, are held too.
    expect(bash(`cargo add ${CRATE}@1`)).toContain("dependency_check answered avoid");
    // The limit: let through until it is checked again.
    expect(bash(`cargo add ${CRATE}@=1.5.0`)).toBe("");
    put(...passed, ...malware, ...(await lines("crates.io", CRATE, "=1.5.0", 1)));
    expect(bash(`cargo add ${CRATE}@=1.5.0`)).toContain("dependency_check answered avoid");
  }, 60_000);

  it("a malware record on ONE release leaves the pass for another release good", async () => {
    // The signal of such an answer holds `malicious_package` as the one against a name does (chalk 5.6.1): a rule that
    // read that field alone as a finding against the name would hold 5.6.0 here.
    const name = "fixture-one-release";
    net.npm[name] = npmDoc(name, { "5.6.0": { at: daysAgo(400) }, "5.6.1": { at: daysAgo(60) }, "5.6.2": { at: daysAgo(59) } });
    net.osv = [advisory("MAL-2026-0009", "npm", name, "5.6.2", { introduced: "5.6.1", severity: "CRITICAL" })];
    const passed = await lines("npm", name, "5.6.0", 300);
    expect(passed).toMatchObject([{ version: "5.6.0", verdict: "proceed" }]);
    const malware = await lines("npm", name, "5.6.1", 5);
    expect(malware).toMatchObject([{ version: "5.6.1", verdict: "avoid", reason: expect.stringContaining("5.6.1 is a malicious release") }]);
    put(...passed, ...malware);
    expect(bash(`npm i ${name}@5.6.0`)).toBe("");
    expect(bash(`npm i ${name}@5.6.1`)).toContain("dependency_check answered avoid");
  }, 60_000);
});


describe("the late answer's wait for its line", () => {
  it("is no longer than its limit, whatever the disk does", async () => {
    const started = Date.now();
    await lateLineWritten(new Promise<void>(() => undefined), 40);
    expect(Date.now() - started).toBeLessThan(2_000);
    await lateLineWritten(Promise.resolve());
    expect(LATE_LINE_WAIT_MS).toBeLessThanOrEqual(1_000);
  }, 5_000);
});
