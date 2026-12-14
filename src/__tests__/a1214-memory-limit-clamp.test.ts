// SPDX-License-Identifier: Apache-2.0
/**
 * The `limit` of decision_memory list and of agent_memory recall, recall_by_tags and get_recent.
 *
 * 6.7.1 read it as `params.limit || default`: 0 was the default and any other number was the
 * number of rows, so `limit: 100000` listed every decision. The bounds added on 2026-12-14 first
 * refused 0 and anything over 100, then (review 2026-12-15, R7) read anything over 100 as 100 with
 * a note. Neither tool has paging, so both made every row past the first 100 unreachable:
 * bench/env/concurrency.mjs wrote 11,260 decisions and a fresh server could list 100 of them.
 *
 * Now 0 (or no limit) is the default and any other whole number is honoured as asked, with no cap.
 * A negative number, a fraction and anything that is no number are still refused, with nothing
 * read (-1 listed everything; 1.5 answered SQLite's "datatype mismatch"). The size of an answer is
 * bounded per row, by the cuts a1214-memory-input-bounds.test.ts and a1214-stored-oversize-rows.test.ts cover.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { executeAgentMemory } from "../tools/agent-memory.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { readLimit } from "../tools/memory-input-bounds.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-limit-"));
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
const dm = async (params: Record<string, unknown>) => (await executeDecisionMemory(db, params as never)) as any;
const am = async (params: Record<string, unknown>) => (await executeAgentMemory(db, params as never)) as any;
/** `n` decisions, written in one transaction (the tool's own insert, without 120 calls). */
function decisions(n: number, status = "active"): void {
  const raw = db.getRawDb();
  const insert = raw.prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, context_tags, confidence, status) VALUES ('tech_choice', ?, ?, NULL, '[]', '[]', 0.8, ?)");
  raw.transaction(() => {
    for (let i = 0; i < n; i++) insert.run(`subject ${status} ${i}`, `Use option ${i}`, status);
  })();
}
function memories(n: number, agent = "tester"): void {
  const raw = db.getRawDb();
  const insert = raw.prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, context_tags) VALUES ('s', ?, 'context', ?, 'deploy with the blue pipeline', '[\"deploy\"]')");
  raw.transaction(() => {
    for (let i = 0; i < n; i++) insert.run(agent, `deploy note ${agent} ${i}`);
  })();
}
const subjects = (rows: Array<{ subject: string }>) => new Set(rows.map((row) => row.subject));

describe("readLimit", () => {
  it("left out, null or 0 is the default; any other whole number is itself, with no cap", () => {
    expect([readLimit(undefined, 20), readLimit(null, 20), readLimit(0, 50)]).toEqual([{ limit: 20 }, { limit: 20 }, { limit: 50 }]);
    expect([readLimit(1, 20), readLimit(100, 20), readLimit(101, 20), readLimit(1000, 20), readLimit(100_000, 20)]).toEqual([{ limit: 1 }, { limit: 100 }, { limit: 101 }, { limit: 1000 }, { limit: 100_000 }]);
  });

  it("a whole number SQLite cannot read as an integer asks for everything: the largest whole number it reads", () => {
    expect(readLimit(1e300, 20)).toEqual({ limit: Number.MAX_SAFE_INTEGER });
    expect(readLimit(Number.MAX_SAFE_INTEGER, 20)).toEqual({ limit: Number.MAX_SAFE_INTEGER });
  });

  it.each([[-1, "-1"], [1.5, "1.5"], [-0.5, "-0.5"], [Number.NaN, "NaN"], [Number.POSITIVE_INFINITY, "Infinity"], ["5", "a string"], [true, "a boolean"], [[5], "a object"]])("%s is refused, the value said only when it is a number", (value, said) => {
    expect(readLimit(value, 20)).toEqual({ error: `"limit" must be a whole number, 0 or more; got ${said}. Leave it out, or pass 0, for the default (20). Nothing was read.` });
  });
});

describe("decision_memory list", () => {
  it("limit 0 is the default of 20, as in 6.7.1", async () => {
    decisions(25);
    const r = await dm({ action: "list", limit: 0 });
    expect(r.error).toBeUndefined();
    expect(r.count).toBe(20);
    expect(r.total).toBe(25);
    expect(r.note).toBe("Showing the 20 most recently updated of 25 decisions. Pass a larger limit, or filter_type or filter_status, to see the others.");
  });

  it.each([120, 121, 1000, 100_000, 1e300])("limit %s over 120 decisions lists all 120, as in 6.7.1 (100 were returned, and the other 20 could not be reached)", async (limit) => {
    decisions(120);
    const r = await dm({ action: "list", limit });
    expect(r.error).toBeUndefined();
    expect(r.count).toBe(120);
    expect(subjects(r.decisions).size).toBe(120);
    expect(r.total).toBeUndefined();
    expect(r.note).toBeUndefined();
  });

  it("limit 101 over 120 decisions returns 101 and says how many match and how to see the others", async () => {
    decisions(120);
    const r = await dm({ action: "list", limit: 101 });
    expect(r.count).toBe(101);
    expect(r.decisions).toHaveLength(101);
    expect(r.total).toBe(120);
    expect(r.note).toBe("Showing the 101 most recently updated of 120 decisions. Pass a larger limit, or filter_type or filter_status, to see the others.");
  });

  it("every decision written can be listed again by one call with a large limit (the environment harness's read-back)", async () => {
    decisions(1500);
    decisions(15, "reconsidering");
    const all = await dm({ action: "list", limit: 100_000 });
    expect(all.count).toBe(1515);
    const listed = subjects(all.decisions);
    for (const i of [0, 99, 100, 101, 750, 1499]) expect(listed.has(`subject active ${i}`), `subject active ${i}`).toBe(true);
    expect(listed.has("subject reconsidering 14")).toBe(true);
    const narrowed = await dm({ action: "list", limit: 100_000, filter_status: "reconsidering" });
    expect(narrowed.count).toBe(15);
    expect(narrowed.note).toBeUndefined();
  });

  it("a limit that returns every match says nothing", async () => {
    decisions(7);
    expect((await dm({ action: "list", limit: 100 })).note).toBeUndefined();
    expect((await dm({ action: "list", limit: 1000 })).note).toBeUndefined();
    expect((await dm({ action: "list", limit: 5 })).note).toBe("Showing the 5 most recently updated of 7 decisions. Pass a larger limit, or filter_type or filter_status, to see the others.");
  });

  it.each([-1, 1.5, "5"])("limit %s is still refused, and nothing is read", async (limit) => {
    decisions(3);
    const r = await dm({ action: "list", limit });
    expect(r.decisions).toBeUndefined();
    expect(r.error).toMatch(/^"limit" must be a whole number, 0 or more; got .* Nothing was read\.$/);
  });
});

describe("agent_memory recall, recall_by_tags and get_recent", () => {
  it("limit 0 is each action's default", async () => {
    memories(60);
    const recall = await am({ action: "recall", query: "deploy", limit: 0 });
    const tagged = await am({ action: "recall_by_tags", tags: ["deploy"], limit: 0 });
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit: 0 });
    expect([recall.error, tagged.error, recent.error]).toEqual([undefined, undefined, undefined]);
    expect([recall.count, tagged.count, recent.count]).toEqual([20, 20, 50]);
    expect(recent.note).toBe("Showing the 50 newest of 60 memories since 2000-01-01. Pass a larger limit, or filter_agent, to see the others.");
    expect(recall.note).toBeUndefined();
  });

  it.each([130, 1000, 100_000, 1e300])("limit %s over 130 memories returns all 130 from each action, as in 6.7.1 (100 were returned)", async (limit) => {
    memories(130);
    const recall = await am({ action: "recall", query: "deploy", limit });
    const tagged = await am({ action: "recall_by_tags", tags: ["deploy"], limit });
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit });
    for (const [action, r] of Object.entries({ recall, tagged, recent })) {
      expect(r.error, action).toBeUndefined();
      expect(r.count, action).toBe(130);
      expect(subjects(r.memories).size, action).toBe(130);
      expect(r.note, action).toBeUndefined();
    }
    expect(recent.total).toBeUndefined();
  });

  it("limit 101 over 130 memories returns 101, and get_recent says how many there are and how to see the others", async () => {
    memories(130);
    expect((await am({ action: "recall", query: "deploy", limit: 101 })).count).toBe(101);
    expect((await am({ action: "recall_by_tags", tags: ["deploy"], limit: 101 })).count).toBe(101);
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit: 101 });
    expect(recent.count).toBe(101);
    expect(recent.total).toBe(130);
    expect(recent.note).toBe("Showing the 101 newest of 130 memories since 2000-01-01. Pass a larger limit, or filter_agent, to see the others.");
  });

  it("an agent's 500 memories are all recalled by one call with filter_agent and limit 1000 (the environment harness's read-back)", async () => {
    memories(500, "env-w0-0");
    memories(300, "env-w0-1");
    const r = await am({ action: "recall", query: "deploy", filter_agent: "env-w0-0", limit: 1000 });
    expect(r.count).toBe(500);
    const recalled = subjects(r.memories);
    for (const i of [0, 99, 100, 101, 499]) expect(recalled.has(`deploy note env-w0-0 ${i}`), `note ${i}`).toBe(true);
    expect(recalled.has("deploy note env-w0-1 0")).toBe(false);
  });

  it.each([-1, 1.5])("limit %s is still refused by all three", async (limit) => {
    memories(3);
    for (const params of [{ action: "recall", query: "deploy", limit }, { action: "recall_by_tags", tags: ["deploy"], limit }, { action: "get_recent", limit }]) {
      const r = await am(params);
      expect(r.memories, params.action).toBeUndefined();
      expect(r.error, params.action).toMatch(/^"limit" must be a whole number, 0 or more; got /);
    }
  });
});
