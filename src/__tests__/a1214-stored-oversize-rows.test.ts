// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R8. A decision or memory stored by 6.7.1 (or by the 4DA app, which writes
 * the same tables) can be any size. `list` and the agent_memory recalls return such a row cut at
 * this server's limits, with `cut_fields`. The tools that repeat a decision elsewhere did not:
 * check_decision_alignment on a row with a 100 KB decision answered 933,028 B, decision_memory
 * check_alignment 932,668 B, and what_should_i_know repeated the row in its conflicts and its
 * relevant_wisdom.
 *
 * Now every tool that returns a stored text cuts it at the same limits and says so. The row is
 * still matched whole: a conflict found in an oversized row is found as before.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let db: FourDADatabase;
let scratch: string;
let h: Harness;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-oversize-"));
  db = new FourDADatabase(path.join(scratch, "standalone.db"));
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
  h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
});
afterEach(() => {
  h.dispose();
  db.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

// Tool answers are read as plain JSON.
const bytes = (answer: unknown) => Buffer.byteLength(JSON.stringify(answer));
const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as any;
const viaMemory = async (technology: string) => (await executeDecisionMemory(db, { action: "check_alignment", technology } as never)) as any;
const brief = async (task: string) => (await executeWhatShouldIKnow(db, { task, packages: [], project_path: h.dir } as never, await h.live())) as any;

/** A decision as an older version stored it: no limit on any field. */
function storeOld(row: { subject: string; decision: string; rationale?: string | null; rejected?: string[]; tags?: string[] }): number {
  const r = db
    .getRawDb()
    .prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, context_tags, confidence, status) VALUES ('tech_choice', ?, ?, ?, ?, ?, 0.8, 'active')")
    .run(row.subject, row.decision, row.rationale ?? null, JSON.stringify(row.rejected ?? []), JSON.stringify(row.tags ?? []));
  return Number(r.lastInsertRowid);
}
const BIG = { subject: `Queue ${"S".repeat(5_000)}`, decision: `Use NATS ${"d".repeat(100_000)}`, rationale: `ops ${"r".repeat(50_000)}`, rejected: ["Kafka", `RabbitMQ ${"a".repeat(5_000)}`] };
const CUT = ["subject: 5,006 characters stored, the first 300 shown", "decision: 100,009 characters stored, the first 4,000 shown", "rationale: 50,004 characters stored, the first 4,000 shown"];

describe("check_decision_alignment and decision_memory check_alignment cut an oversized stored row", () => {
  it("a conflict with a row whose decision is 100 KB: found as before, and the answer is a few KB (it was 933,028 B)", async () => {
    const id = storeOld(BIG);
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(bytes(r)).toBeLessThan(30_000);
    const [row] = r.relevant_decisions;
    expect(row.relationship).toBe("conflict");
    expect(row.subject).toBe(`${BIG.subject.slice(0, 300)} [cut]`);
    expect(row.decision).toBe(`${BIG.decision.slice(0, 4_000)} [cut]`);
    expect(row.rationale).toBe(`${BIG.rationale.slice(0, 4_000)} [cut]`);
    expect(row.cut_fields).toEqual(CUT);
    expect(r.conflicts[0].subject).toBe(row.subject);
    expect(r.conflicts[0].reason).toBe(`'Kafka' was rejected in favor of '${row.decision}' (rationale: ${row.rationale})`);
    expect(r.recommendation.length).toBeLessThan(9_000);
  });

  it("decision_memory check_alignment is the same answer (it was 932,668 B)", async () => {
    storeOld(BIG);
    const r = await viaMemory("Kafka");
    expect(r.aligned).toBe(false);
    expect(bytes(r)).toBeLessThan(30_000);
    expect(r.relevant_decisions[0].cut_fields).toEqual(CUT);
  });

  it("the oversized rejected alternative is the one asked about: the conflict stands and names it cut", async () => {
    storeOld(BIG);
    const r = await align(BIG.rejected[1]);
    expect(r.aligned).toBe(false);
    expect(r.conflicts[0].reason.startsWith(`'${BIG.rejected[1].slice(0, 300)} [cut]' was rejected in favor of 'Use NATS `)).toBe(true);
    // The caller's own `technology` comes back as sent (twice: the field and the recommendation); nothing stored comes back whole.
    expect(bytes(r)).toBeLessThan(40_000);
    expect(JSON.stringify(r)).not.toContain("d".repeat(4_001));
  });

  it("a rejected pattern in an oversized row: the reason is cut the same way", async () => {
    storeOld({ ...BIG, rejected: ["event sourcing"] });
    const r = await align("sqlite", "event sourcing");
    expect(r.conflicts).toHaveLength(1);
    expect(r.conflicts[0].reason).toBe(`Pattern 'event sourcing' was rejected in favor of '${BIG.decision.slice(0, 4_000)} [cut]' (rationale: ${BIG.rationale.slice(0, 4_000)} [cut])`);
    expect(bytes(r)).toBeLessThan(30_000);
  });

  it("fifty related oversized rows do not add up to megabytes", async () => {
    for (let i = 0; i < 50; i++) storeOld({ subject: `Queue ${i}`, decision: `Use NATS for queue ${i} ${"d".repeat(100_000)}`, rejected: ["Kafka"] });
    const r = await align("Kafka");
    expect(r.conflicts).toHaveLength(50);
    expect(bytes(r)).toBeLessThan(700_000);
  });

  it("a row within the limits is returned as it is, with no cut_fields", async () => {
    storeOld({ subject: "Queue", decision: "d".repeat(4_000), rationale: "r".repeat(4_000), rejected: ["Kafka"] });
    const r = await align("Kafka");
    expect(r.relevant_decisions[0]).toMatchObject({ subject: "Queue", decision: "d".repeat(4_000), rationale: "r".repeat(4_000) });
    expect(r.relevant_decisions[0].cut_fields).toBeUndefined();
    expect(r.conflicts[0].reason).toBe(`'Kafka' was rejected in favor of '${"d".repeat(4_000)}' (rationale: ${"r".repeat(4_000)})`);
  });
});

describe("what_should_i_know cuts an oversized stored row wherever it repeats it", () => {
  it("a task that names the rejected alternative: the conflict is found, and the briefing stays small", async () => {
    const id = storeOld(BIG);
    const r = await brief("Move the event queue to Kafka");
    expect(r.decision_conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(r.delegation_assessment.level).toBe("human_only");
    expect(r.decision_conflicts[0].reason).toBe(`'Kafka' was rejected in favor of '${BIG.decision.slice(0, 4_000)} [cut]' (rationale: ${BIG.rationale.slice(0, 4_000)} [cut])`);
    expect(bytes(r.decision_conflicts)).toBeLessThan(10_000);
    expect(bytes(r)).toBeLessThan(60_000);
    expect(JSON.stringify(r)).not.toContain("d".repeat(4_001));
    expect(JSON.stringify(r)).not.toContain("r".repeat(4_001));
    expect(JSON.stringify(r)).not.toContain("S".repeat(301));
  });

  it("relevant_wisdom: an oversized decision and an oversized memory are cut, and say which fields", async () => {
    storeOld({ subject: `Queue ${"S".repeat(5_000)}`, decision: `Use NATS for the event queue ${"d".repeat(100_000)}`, rationale: `ops ${"r".repeat(50_000)}` });
    db.getRawDb()
      .prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, context_tags) VALUES ('s', 'tester', ?, ?, ?, '[]')")
      .run("context", `event queue ${"M".repeat(5_000)}`, `the event queue needs a durable consumer ${"c".repeat(200_000)}`);
    const r = await brief("Add a consumer to the event queue");
    const decision = r.relevant_wisdom.find((w: any) => w.type === "decision");
    const memory = r.relevant_wisdom.find((w: any) => w.type === "memory:context");
    expect(decision.subject).toHaveLength(300 + " [cut]".length);
    expect(decision.detail.length).toBeLessThan(8_100);
    expect(decision.cut_fields).toEqual(["decision: 100,029 characters stored, the first 4,000 shown", "rationale: 50,004 characters stored, the first 4,000 shown", "subject: 5,006 characters stored, the first 300 shown"]);
    expect(memory.subject).toHaveLength(300 + " [cut]".length);
    expect(memory.detail).toHaveLength(10_240 + " [cut]".length);
    expect(memory.cut_fields).toEqual(["subject: 5,012 characters stored, the first 300 shown", "content: 200,041 characters stored, the first 10,240 shown"]);
    expect(bytes(r)).toBeLessThan(80_000);
  });

  it("rows within the limits are repeated as they are", async () => {
    storeOld({ subject: "Event queue", decision: "Use NATS for the event queue", rationale: "ops" });
    const r = await brief("Add a consumer to the event queue");
    expect(r.relevant_wisdom).toEqual([{ type: "decision", subject: "Event queue", detail: "Use NATS for the event queue Rationale: ops" }]);
  });
});
