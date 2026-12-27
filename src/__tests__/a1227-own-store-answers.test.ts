// SPDX-License-Identifier: Apache-2.0
/**
 * What the user stored is given whole: `decision_memory` and `agent_memory` are not cut at the bound of an answer
 * (2026-12-27).
 *
 * The bound (answer-bound.ts, 256 KB) is for what a repository's files make an answer hold. It was applied to every
 * tool, and these two answer with as many rows as `limit` asks for and have no way to ask for the rows after a cut:
 * a `list` of 12,868 decisions gave 898, and the other 11,970 could be reached by no call. The environment harness
 * that writes decisions from several processes and reads them back through a fresh server found it on its first
 * run after the bound was merged. 6.7.2 gives them all.
 *
 * Nothing leaves the process: the store is a scratch folder.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { MAX_ANSWER_BYTES } from "../answer-bound.js";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { getLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";

const ENV = ["FOURDA_MCP_HOME", "FOURDA_DB_PATH", "FOURDA_DATA_DIR", "APPDATA", "XDG_DATA_HOME", "HOME", "FOURDA_PROJECT_DIR"] as const;
let saved: Record<string, string | undefined>;
let base: string;
let priorLive: ReturnType<typeof getLiveIntelligence>;

beforeAll(() => {
  priorLive = getLiveIntelligence();
});
afterAll(() => {
  setLiveIntelligence(priorLive as LiveIntelligence);
});

beforeEach(() => {
  saved = Object.fromEntries(ENV.map((k) => [k, process.env[k]]));
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-own-store-")));
  process.env.FOURDA_MCP_HOME = path.join(base, "home");
  delete process.env.FOURDA_DB_PATH;
  for (const k of ["FOURDA_DATA_DIR", "APPDATA", "XDG_DATA_HOME", "HOME"] as const) process.env[k] = path.join(base, "no-app");
  const project = path.join(base, "project");
  fs.mkdirSync(project, { recursive: true });
  process.env.FOURDA_PROJECT_DIR = project;
  const live = new LiveIntelligence(null);
  live.initFromProjectTree(project, [], null);
  setLiveIntelligence(live);
});

afterEach(() => {
  for (const k of ENV) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  try {
    fs.rmSync(base, { recursive: true, force: true });
  } catch {
    // Windows: the store may still be open; left for the temp cleaner.
  }
});

const textOf = (result: unknown): string => (result as { content: Array<{ text: string }> }).content[0].text;
const WORDS = "zq ".repeat(60).trim();
// A rationale of about 1 KB: 320 decisions are well past the bound, and the test writes 320 times, not 1,100 (as first
// written it took 21 s inside the whole suite on a loaded machine, past its 20 s: it timed nothing, it only wrote).
const LONG = "zq ".repeat(330).trim();
const DECISIONS = 320;

describe("an answer from the user's own store is not cut at 256 KB", () => {
  it("decision_memory list: 320 decisions of 1 KB asked for with a limit above that, every one is in the answer", async () => {
    const db = new FourDADatabase();
    for (let i = 0; i < DECISIONS; i++) {
      const stored = textOf(await dispatchTool("decision_memory", db, { action: "record", decision_type: "tech_choice", subject: `zq-subject-${i}`, decision: `${WORDS} ${i}`, rationale: LONG }));
      if (i === 0) expect(stored).toMatch(/success|recorded|stored/i);
    }
    const text = textOf(await dispatchTool("decision_memory", db, { action: "list", limit: 100000 }));
    expect(Buffer.byteLength(text, "utf8")).toBeGreaterThan(MAX_ANSWER_BYTES);
    const answer = JSON.parse(text) as { answer_cut?: unknown; decisions?: Array<{ subject: string }> };
    expect(answer.answer_cut).toBeUndefined();
    const subjects = new Set((answer.decisions ?? []).map((d) => d.subject));
    expect(subjects.size).toBe(DECISIONS);
    for (const i of [0, 159, DECISIONS - 1]) expect(subjects.has(`zq-subject-${i}`), `decision ${i}`).toBe(true);
    db.close?.();
  }, 60_000);

  it("check_decision_alignment: 120 stored decisions of 4 KB that reject what is asked, and the related ones are given whole", async () => {
    // Review E2 of 2026-12-27, F8: the tool reads the user's decisions and no file of a project, and has no paging.
    const db = new FourDADatabase();
    for (let i = 0; i < 120; i++) {
      await dispatchTool("decision_memory", db, { action: "record", decision_type: "tech_choice", subject: `zq caching rule ${i}`, decision: `do not use zqcache for case ${i} ${"x".repeat(1800)}`, rationale: "y".repeat(1800), alternatives_rejected: ["zqcache"], context_tags: ["zqcache"] });
    }
    const text = textOf(await dispatchTool("check_decision_alignment", db, { technology: "zqcache" }));
    expect(Buffer.byteLength(text, "utf8")).toBeGreaterThan(MAX_ANSWER_BYTES);
    expect(text).not.toContain('"answer_cut"');
    const answer = JSON.parse(text) as { aligned?: boolean; conflicts_total?: number };
    expect(answer.aligned).toBe(false);
    expect(answer.conflicts_total).toBe(120);
    db.close?.();
  }, 60_000);

  it("agent_memory recall: 400 memories of 1 KB asked for at once, every one is in the answer", async () => {
    const db = new FourDADatabase();
    const content = "zq memory ".repeat(100);
    for (let i = 0; i < 400; i++) await dispatchTool("agent_memory", db, { action: "store", subject: `zq-mem-${i}`, content, agent_type: "zq-agent" });
    const text = textOf(await dispatchTool("agent_memory", db, { action: "recall", query: "zq-mem", limit: 1000 }));
    expect(Buffer.byteLength(text, "utf8")).toBeGreaterThan(MAX_ANSWER_BYTES);
    expect(text).not.toContain('"answer_cut"');
    for (const i of [0, 199, 399]) expect(text.includes(`"zq-mem-${i}"`), `memory ${i}`).toBe(true);
    db.close?.();
  }, 60_000);
});
