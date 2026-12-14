// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, memory tools. decision_memory let a decision supersede itself, and two
 * supersede each other: both ended inactive, and a later check_decision_alignment found no
 * decision at all. `confidence` 2.5, -1 and 7 were stored. A 100 KB decision was stored and `list`
 * returned it whole (204,693 B). `limit: -1` listed everything, `limit: 1.5` answered SQLite's
 * "datatype mismatch", and 5,000 tags reached SQLite as one expression ("Expression tree is too
 * large"). agent_memory bounded its content (10 KB) and nothing else.
 *
 * Each of these is now refused with the field, its size and the limit, and nothing is stored or
 * changed. A row written before the limits is returned cut at them, and says so.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { validateToolArgs } from "../tool-args.js";
import { agentMemoryTool, executeAgentMemory } from "../tools/agent-memory.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { decisionMemoryTool, executeDecisionMemory } from "../tools/decision-memory.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-memory-"));
  db = new FourDADatabase(path.join(scratch, "standalone.db"));
});
afterEach(() => {
  db.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

// Tool answers are read as plain JSON.
const dm =async (params: Record<string, unknown>) => (await executeDecisionMemory(db, params as never)) as any;
const am = async (params: Record<string, unknown>) => (await executeAgentMemory(db, params as never)) as any;
const record = (subject: string, decision: string, alternatives_rejected: string[] = [], more: Record<string, unknown> = {}) =>
  dm({ action: "record", decision_type: "tech_choice", subject, decision, alternatives_rejected, ...more });
const decisions = () =>
  db.getRawDb().prepare("SELECT id, status, superseded_by, confidence, length(decision) AS chars FROM developer_decisions ORDER BY id").all() as Array<{ id: number; status: string; superseded_by: number | null; confidence: number; chars: number }>;
const states = () => decisions().map((d) => `${d.id}:${d.status}${d.superseded_by === null ? "" : `->${d.superseded_by}`}`).join(" ");
const memories = () => db.getRawDb().prepare("SELECT subject FROM agent_memory ORDER BY id").all() as Array<{ subject: string }>;
const conflictsWith = async (technology: string) => ((await executeCheckDecisionAlignment(db, { technology }, { lexicalOnly: true })) as any).conflicts.length as number;
const strings = (n: number, chars = 4) => Array.from({ length: n }, (_, i) => `e${i}`.padEnd(chars, "x"));

describe("decision_memory supersede: no decision replaces itself, and no two replace each other", () => {
  it("itself: refused, and the decision stays active (it was \"Decision 1 superseded by 1\")", async () => {
    await record("queue", "Use NATS", ["Kafka"]);
    const r = await dm({ action: "supersede", old_id: 1, new_id: 1 });
    expect(r.success).toBeUndefined();
    expect(r.error).toBe(
      'A decision cannot supersede itself: old_id and new_id are both 1. Nothing was changed. To retire decision 1 with no replacement, use action "update" with new_status "superseded"; to replace it, record the new decision and pass its id as new_id.',
    );
    expect(states()).toBe("1:active");
    expect(await conflictsWith("Kafka")).toBe(1);
  });

  it("each other: the second is refused, one decision stays in force, and a check still finds it (it found none)", async () => {
    await record("queue", "Use NATS", ["Kafka"]);
    await record("queue", "Use Kafka", ["NATS"]);
    expect((await dm({ action: "supersede", old_id: 1, new_id: 2 })).success).toBe(true);
    const r = await dm({ action: "supersede", old_id: 2, new_id: 1 });
    expect(r.success).toBeUndefined();
    expect(r.error).toBe(
      'Decision 1 is itself superseded by decision 2, so superseding 2 by 1 would leave each replaced by the other and none of them in force. Nothing was changed. To go back to decision 1, set it active first (action "update", id 1, new_status "active"), then supersede 2 by it.',
    );
    expect(states()).toBe("1:superseded->2 2:active");
    expect(await conflictsWith("NATS")).toBe(1);
  });

  it("a longer ring is refused the same way, and names the decisions between", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("queue", d);
    await dm({ action: "supersede", old_id: 1, new_id: 2 });
    await dm({ action: "supersede", old_id: 2, new_id: 3 });
    const r = await dm({ action: "supersede", old_id: 3, new_id: 1 });
    expect(r.error).toContain("Decision 1 is itself superseded by decision 3 (through 2), so superseding 3 by 1 would leave each replaced by the other");
    expect(r.error).toContain("Nothing was changed.");
    expect(states()).toBe("1:superseded->2 2:superseded->3 3:active");
  });

  it("going back is possible: an old decision set active again is no longer superseded, and can replace the other", async () => {
    await record("queue", "Use NATS", ["Kafka"]);
    await record("queue", "Use Kafka", ["NATS"]);
    await dm({ action: "supersede", old_id: 1, new_id: 2 });
    expect((await dm({ action: "update", id: 1, new_status: "active" })).success).toBe(true);
    // It was "1:active->2": active, and still pointing at the decision that replaced it.
    expect(states()).toBe("1:active 2:active");
    expect((await dm({ action: "supersede", old_id: 2, new_id: 1 })).success).toBe(true);
    expect(states()).toBe("1:active 2:superseded->1");
    expect(await conflictsWith("Kafka")).toBe(1);
    expect(await conflictsWith("NATS")).toBe(0);
  });

  it("a superseded decision can be pointed at another replacement, as before", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("queue", d);
    await dm({ action: "supersede", old_id: 1, new_id: 2 });
    expect(await dm({ action: "supersede", old_id: 1, new_id: 3 })).toEqual({ success: true, message: "Decision 1 superseded by 3" });
    expect(states()).toBe("1:superseded->3 2:active 3:active");
  });

  it("a replacement that is not in force itself is said in the answer", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("queue", d);
    await dm({ action: "update", id: 2, new_status: "superseded" });
    const r = await dm({ action: "supersede", old_id: 1, new_id: 2 });
    expect(r.success).toBe(true);
    expect(r.note).toBe("Decision 2 is not active (its status is superseded), so no active decision replaces 1.");
  });
});

describe("decision_memory confidence: a number from 0 to 1, or nothing is stored", () => {
  it.each([7, 2.5, 1.01, -1, -0.1, Number.NaN, Number.POSITIVE_INFINITY, "0.5"])("record with confidence %s is refused", async (confidence) => {
    const r = await record("queue", "Use NATS", [], { confidence });
    expect(r.success).toBeUndefined();
    expect(r.error).toMatch(/^"confidence" must be a number from 0 to 1; got .+\. Nothing was stored\.$/);
    expect(decisions()).toEqual([]);
  });

  it("says the number it got, and of another type only the type", async () => {
    expect((await record("q", "d", [], { confidence: 7 })).error).toBe('"confidence" must be a number from 0 to 1; got 7. Nothing was stored.');
    expect((await record("q", "d", [], { confidence: "0.5" })).error).toBe('"confidence" must be a number from 0 to 1; got a string. Nothing was stored.');
  });

  it("0, 1 and a value between are stored; left out, it is 0.8", async () => {
    for (const confidence of [0, 1, 0.35, undefined]) expect((await record("queue", "Use NATS", [], confidence === undefined ? {} : { confidence })).success).toBe(true);
    expect(decisions().map((d) => d.confidence)).toEqual([0, 1, 0.35, 0.8]);
  });

  it("update: 2.5 and -1 are refused and the stored value stays (they were stored); 0 and 0.4 are stored", async () => {
    await record("queue", "Use NATS", [], { confidence: 0.6 });
    for (const bad of [2.5, -1]) {
      const r = await dm({ action: "update", id: 1, new_confidence: bad });
      expect(r.success, String(bad)).toBeUndefined();
      expect(r.error, String(bad)).toBe(`"new_confidence" must be a number from 0 to 1; got ${bad}. Nothing was changed.`);
    }
    expect(decisions()[0].confidence).toBe(0.6);
    expect((await dm({ action: "update", id: 1, new_confidence: 0.4 })).success).toBe(true);
    expect(decisions()[0].confidence).toBe(0.4);
    expect((await dm({ action: "update", id: 1, new_confidence: 0 })).success).toBe(true);
    expect(decisions()[0].confidence).toBe(0);
  });
});

describe("decision_memory sizes: what is stored has a limit, and the refusal repeats nothing of the value", () => {
  const cases: Array<[name: string, more: Record<string, unknown>, error: string]> = [
    ["a 100,000-character decision", { decision: "z".repeat(100_000) }, '"decision" is 100,000 characters long; the limit is 4,000. Nothing was stored.'],
    ["a 4,001-character decision", { decision: "z".repeat(4001) }, '"decision" is 4,001 characters long; the limit is 4,000. Nothing was stored.'],
    ["a 4,001-character rationale", { rationale: "w".repeat(4001) }, '"rationale" is 4,001 characters long; the limit is 4,000. Nothing was stored.'],
    ["a 301-character subject", { subject: "s".repeat(301) }, '"subject" is 301 characters long; the limit is 300. Nothing was stored.'],
    ["31 alternatives", { alternatives_rejected: strings(31) }, '"alternatives_rejected" has 31 entries; the limit is 30. Nothing was stored.'],
    ["5,000 alternatives", { alternatives_rejected: strings(5000) }, '"alternatives_rejected" has 5,000 entries; the limit is 30. Nothing was stored.'],
    ["a 301-character alternative", { alternatives_rejected: ["ok", "a".repeat(301)] }, '"alternatives_rejected" entry 1 is 301 characters long; the limit is 300. Nothing was stored.'],
    ["an alternative that is no text", { alternatives_rejected: ["ok", 7] }, 'Every "alternatives_rejected" entry must be a string; entry 1 is not. Nothing was stored.'],
    ["31 tags", { context_tags: strings(31) }, '"context_tags" has 31 entries; the limit is 30. Nothing was stored.'],
    ["a 101-character tag", { context_tags: ["t".repeat(101)] }, '"context_tags" entry 0 is 101 characters long; the limit is 100. Nothing was stored.'],
  ];
  it.each(cases)("record with %s is refused and nothing is stored", async (_name, more, error) => {
    const r = await dm({ action: "record", decision_type: "tech_choice", subject: "queue", decision: "Use NATS", ...more });
    expect(r.success).toBeUndefined();
    expect(r.error).toBe(error);
    expect(decisions()).toEqual([]);
  });

  it("a record exactly at every limit is stored", async () => {
    const r = await dm({
      action: "record",
      decision_type: "tech_choice",
      subject: "s".repeat(300),
      decision: "d".repeat(4000),
      rationale: "r".repeat(4000),
      alternatives_rejected: strings(30, 300),
      context_tags: strings(30, 100),
      confidence: 1,
    });
    expect(r.success).toBe(true);
    expect(decisions()).toHaveLength(1);
  });

  it("update: a new decision or rationale over the limit is refused and the row stays (a 100 KB one was stored)", async () => {
    await record("queue", "Use NATS");
    expect((await dm({ action: "update", id: 1, new_decision: "u".repeat(100_000) })).error).toBe('"new_decision" is 100,000 characters long; the limit is 4,000. Nothing was changed.');
    expect((await dm({ action: "update", id: 1, new_rationale: "u".repeat(4001) })).error).toBe('"new_rationale" is 4,001 characters long; the limit is 4,000. Nothing was changed.');
    expect(decisions()[0].chars).toBe("Use NATS".length);
    expect((await dm({ action: "update", id: 1, new_decision: "u".repeat(4000) })).success).toBe(true);
    expect(decisions()[0].chars).toBe(4000);
  });
});

describe("decision_memory list: a limit is a whole number, and it says when it does not show everything", () => {
  // 0, 101 and 100,000 were refused here too, then read as 100; 6.7.1 served them, and they are served again as
  // asked (0 as the default, any other whole number with no cap: a1214-memory-limit-clamp.test.ts).
  it.each([-1, 1.5, "5"])("limit %s is refused (-1 listed everything; 1.5 answered \"datatype mismatch\")", async (limit) => {
    await record("queue", "Use NATS");
    const r = await dm({ action: "list", limit });
    expect(r.decisions).toBeUndefined();
    expect(r.error).toBe(`"limit" must be a whole number, 0 or more; got ${typeof limit === "number" ? limit : "a string"}. Leave it out, or pass 0, for the default (20). Nothing was read.`);
  });

  it("the published schema refuses a limit that is no number before the tool runs", () => {
    expect(validateToolArgs("decision_memory", decisionMemoryTool.inputSchema, { action: "list", limit: "5" })).toBe('decision_memory: "limit" must be a number, got string.');
    expect(validateToolArgs("agent_memory", agentMemoryTool.inputSchema, { action: "recall", query: "q", limit: "5" })).toBe('agent_memory: "limit" must be a number, got string.');
  });

  it("the default shows 20 of 25 and says so; 100 shows all, with no note", async () => {
    for (let i = 0; i < 25; i++) await record(`subject ${i}`, `decision ${i}`);
    const byDefault = await dm({ action: "list" });
    expect(byDefault.count).toBe(20);
    expect(byDefault.total).toBe(25);
    expect(byDefault.note).toBe("Showing the 20 most recently updated of 25 decisions. Pass a larger limit, or filter_type or filter_status, to see the others.");
    const all = await dm({ action: "list", limit: 100 });
    expect(Object.keys(all)).toEqual(["_meta", "decisions", "count"]);
    expect(all.count).toBe(25);
    expect((await dm({ action: "list", limit: 1 })).count).toBe(1);
  });

  it("more decisions than the limit: the note says how many match, and that a larger limit or a filter shows the others", async () => {
    const insert = db.getRawDb().prepare("INSERT INTO developer_decisions (decision_type, subject, decision, alternatives_rejected, context_tags, confidence, status) VALUES ('tech_choice', ?, 'd', '[]', '[]', 0.8, ?)");
    for (let i = 0; i < 120; i++) insert.run(`s${i}`, i < 110 ? "active" : "superseded");
    const r = await dm({ action: "list", limit: 100 });
    expect(r.count).toBe(100);
    expect(r.total).toBe(120);
    expect(r.note).toBe("Showing the 100 most recently updated of 120 decisions. Pass a larger limit, or filter_type or filter_status, to see the others.");
    const narrowed = await dm({ action: "list", limit: 100, filter_status: "superseded" });
    expect(narrowed.count).toBe(10);
    expect(narrowed.note).toBeUndefined();
    // And the note is true: the larger limit shows all 120.
    const all = await dm({ action: "list", limit: 120 });
    expect(all.count).toBe(120);
    expect(all.note).toBeUndefined();
  });

  it("a row stored before the limits is returned cut at them, and says which fields (one 100 KB decision made the list 200 KB)", async () => {
    db.getRawDb()
      .prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, context_tags, confidence, status) VALUES ('tech_choice', ?, ?, ?, ?, ?, 0.8, 'active')")
      .run("s".repeat(5000), "z".repeat(100_000), "w".repeat(100_000), JSON.stringify(strings(5000)), JSON.stringify(["t".repeat(50_000)]));
    await record("queue", "Use NATS", ["Kafka"]);
    const r = await dm({ action: "list" });
    expect(JSON.stringify(r).length).toBeLessThan(20_000);
    expect(r.decisions).toHaveLength(2);
    const small = r.decisions.find((d: any) => d.subject === "queue");
    const big = r.decisions.find((d: any) => d.subject !== "queue");
    expect(small.cut_fields).toBeUndefined();
    expect(small.decision).toBe("Use NATS");
    expect(big.decision).toBe(`${"z".repeat(4000)} [cut]`);
    expect(big.rationale).toBe(`${"w".repeat(4000)} [cut]`);
    expect(big.subject).toBe(`${"s".repeat(300)} [cut]`);
    expect(big.alternatives_rejected).toHaveLength(30);
    expect(big.context_tags).toEqual([`${"t".repeat(100)} [cut]`]);
    expect(big.cut_fields).toEqual([
      "subject: 5,000 characters stored, the first 300 shown",
      "decision: 100,000 characters stored, the first 4,000 shown",
      "rationale: 100,000 characters stored, the first 4,000 shown",
      "alternatives_rejected: 5,000 entries stored, the first 30 shown",
      "context_tags: an entry of 50,000 characters, the first 100 shown",
    ]);
  });
});

describe("agent_memory: every stored field and every limit is bounded", () => {
  const stores: Array<[name: string, more: Record<string, unknown>, error: string]> = [
    ["a 301-character subject", { subject: "s".repeat(301) }, '"subject" is 301 characters long; the limit is 300. Nothing was stored.'],
    ["31 tags", { context_tags: strings(31) }, '"context_tags" has 31 entries; the limit is 30. Nothing was stored.'],
    ["a 101-character tag", { context_tags: ["t".repeat(101)] }, '"context_tags" entry 0 is 101 characters long; the limit is 100. Nothing was stored.'],
    ["a 201-character session_id", { session_id: "x".repeat(201) }, '"session_id" is 201 characters long; the limit is 200. Nothing was stored.'],
    ["a 50,000-character agent_type", { agent_type: "a".repeat(50_000) }, '"agent_type" is 50,000 characters long; the limit is 200. Nothing was stored.'],
  ];
  it.each(stores)("store with %s is refused and nothing is stored", async (_name, more, error) => {
    const r = await am({ action: "store", subject: "deploy note", content: "use the blue pipeline", ...more });
    expect(r.success).toBeUndefined();
    expect(r.error).toBe(error);
    expect(memories()).toEqual([]);
  });

  it("a memory exactly at every limit is stored, and the 10 KB content limit stands", async () => {
    const atLimits = { action: "store", subject: "s".repeat(300), content: "c".repeat(10 * 1024), context_tags: strings(30, 100), session_id: "x".repeat(200), agent_type: "a".repeat(200) };
    expect((await am(atLimits)).success).toBe(true);
    expect((await am({ action: "store", subject: "big", content: "c".repeat(10 * 1024 + 1) })).error).toBe("Content too large: 10241 bytes exceeds 10240 byte limit (10KB)");
    expect(memories()).toHaveLength(1);
  });

  it.each([-1, 1.5])("recall, recall_by_tags and get_recent refuse limit %s", async (limit) => {
    await am({ action: "store", subject: "deploy note", content: "use the blue pipeline", context_tags: ["deploy"] });
    const said = (fallback: number) => `"limit" must be a whole number, 0 or more; got ${limit}. Leave it out, or pass 0, for the default (${fallback}). Nothing was read.`;
    for (const [params, fallback] of [
      [{ action: "recall", query: "deploy", limit }, 20],
      [{ action: "recall_by_tags", tags: ["deploy"], limit }, 20],
      [{ action: "get_recent", limit }, 50],
    ] as const) {
      const r = await am(params);
      expect(r.memories, params.action).toBeUndefined();
      expect(r.error, params.action).toBe(said(fallback));
    }
  });

  it("a limit of 1 and of 100 are served", async () => {
    for (let i = 0; i < 3; i++) await am({ action: "store", subject: `deploy note ${i}`, content: "use the blue pipeline", context_tags: ["deploy"] });
    expect((await am({ action: "recall", query: "deploy", limit: 1 })).count).toBe(1);
    expect((await am({ action: "recall_by_tags", tags: ["deploy"], limit: 100 })).count).toBe(3);
    expect((await am({ action: "get_recent", limit: 100, since: "2000-01-01" })).count).toBe(3);
  });

  it("recall_by_tags: 31 tags, or a 101-character one, is refused (5,000 answered \"Expression tree is too large\")", async () => {
    expect((await am({ action: "recall_by_tags", tags: strings(31) })).error).toBe('"tags" has 31 entries; the limit is 30. Nothing was read.');
    expect((await am({ action: "recall_by_tags", tags: strings(5000) })).error).toBe('"tags" has 5,000 entries; the limit is 30. Nothing was read.');
    expect((await am({ action: "recall_by_tags", tags: ["t".repeat(101)] })).error).toBe('"tags" entry 0 is 101 characters long; the limit is 100. Nothing was read.');
    expect((await am({ action: "recall_by_tags", tags: strings(30) })).error).toBeUndefined();
  });

  it("get_recent says when it does not show everything: 50 of 60 by default", async () => {
    const insert = db.getRawDb().prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, context_tags) VALUES ('s', 'a', 'context', ?, 'c', '[]')");
    for (let i = 0; i < 60; i++) insert.run(`note ${i}`);
    const r = await am({ action: "get_recent", since: "2000-01-01" });
    expect(r.count).toBe(50);
    expect(r.total).toBe(60);
    expect(r.note).toBe("Showing the 50 newest of 60 memories since 2000-01-01. Pass a larger limit, or filter_agent, to see the others.");
    const all = await am({ action: "get_recent", since: "2000-01-01", limit: 100 });
    expect(all.count).toBe(60);
    expect(all.total).toBeUndefined();
    expect(all.note).toBeUndefined();
    for (let i = 0; i < 50; i++) insert.run(`later note ${i}`);
    expect((await am({ action: "get_recent", since: "2000-01-01", limit: 100 })).note).toBe(
      "Showing the 100 newest of 110 memories since 2000-01-01. Pass a larger limit, or filter_agent, to see the others.",
    );
    // And the note is true: the larger limit shows all 110.
    expect((await am({ action: "get_recent", since: "2000-01-01", limit: 110 })).count).toBe(110);
  });

  it("get_recent refuses a `since` that is longer than any datetime, and repeats nothing of it", async () => {
    const r = await am({ action: "get_recent", since: "9".repeat(5000) });
    expect(r.memories).toBeUndefined();
    expect(r.error).toBe('"since" is 5,000 characters long; the limit is 64. Nothing was read.');
  });

  it("a memory stored before the limits is returned cut at them, and says which fields (get_recent was 401 KB for six memories)", async () => {
    db.getRawDb()
      .prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, context_tags) VALUES (?, ?, 'context', ?, 'use the blue pipeline', ?)")
      .run("x".repeat(50_000), "a".repeat(50_000), `deploy ${"s".repeat(5000)}`, JSON.stringify(strings(5000)));
    for (const r of [await am({ action: "get_recent", since: "2000-01-01" }), await am({ action: "recall", query: "deploy" })]) {
      expect(JSON.stringify(r).length).toBeLessThan(6000);
      const [m] = r.memories;
      expect(m.subject).toBe(`${`deploy ${"s".repeat(5000)}`.slice(0, 300)} [cut]`);
      expect(m.session_id).toBe(`${"x".repeat(200)} [cut]`);
      expect(m.context_tags).toHaveLength(30);
      expect(m.cut_fields).toEqual([
        "session_id: 50,000 characters stored, the first 200 shown",
        "agent_type: 50,000 characters stored, the first 200 shown",
        "subject: 5,007 characters stored, the first 300 shown",
        "context_tags: 5,000 entries stored, the first 30 shown",
      ]);
    }
  });
});
