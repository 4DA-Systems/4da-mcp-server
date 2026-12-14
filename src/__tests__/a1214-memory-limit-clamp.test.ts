// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R7. The bounds on decision_memory and agent_memory refused a list `limit`
 * of 0, 101 and 1000 ("must be a whole number from 1 to 100 ... Nothing was read."). 6.7.1 served
 * all three: 0 as the default, the others as asked. A caller written against 6.7.1 got an error
 * where it used to get its list.
 *
 * Now 0 (or no limit) is the default, and a whole number over 100 is read as 100: the answer says
 * the limit that was used and how to reach what it left out. A negative number, a fraction and
 * anything that is no number are still refused, with nothing read.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { executeAgentMemory } from "../tools/agent-memory.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { LIMIT_MAX, readLimit } from "../tools/memory-input-bounds.js";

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
    for (let i = 0; i < n; i++) insert.run(`subject ${i}`, `Use option ${i}`, status);
  })();
}
function memories(n: number): void {
  const raw = db.getRawDb();
  const insert = raw.prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, context_tags) VALUES ('s', 'tester', 'context', ?, 'deploy with the blue pipeline', '[\"deploy\"]')");
  raw.transaction(() => {
    for (let i = 0; i < n; i++) insert.run(`deploy note ${i}`);
  })();
}

describe("readLimit", () => {
  it("left out, null or 0 is the default; 1 to 100 is itself; more is 100, said", () => {
    expect([readLimit(undefined, 20), readLimit(null, 20), readLimit(0, 50)]).toEqual([{ limit: 20 }, { limit: 20 }, { limit: 50 }]);
    expect([readLimit(1, 20), readLimit(100, 20)]).toEqual([{ limit: 1 }, { limit: 100 }]);
    expect(readLimit(101, 20)).toEqual({ limit: LIMIT_MAX, capNote: "limit 101 is more than one call returns, so the limit used is 100." });
    expect(readLimit(1000, 20)).toEqual({ limit: 100, capNote: "limit 1000 is more than one call returns, so the limit used is 100." });
  });

  it.each([[-1, "-1"], [1.5, "1.5"], [-0.5, "-0.5"], [Number.NaN, "NaN"], [Number.POSITIVE_INFINITY, "Infinity"], ["5", "a string"], [true, "a boolean"], [[5], "a object"]])("%s is refused, the value said only when it is a number", (value, said) => {
    expect(readLimit(value, 20)).toEqual({ error: `"limit" must be a whole number, 0 or more; got ${said}. Leave it out, or pass 0, for the default (20); one call returns at most 100. Nothing was read.` });
  });
});

describe("decision_memory list", () => {
  it("limit 0 is the default of 20, as in 6.7.1 (it was refused)", async () => {
    decisions(25);
    const r = await dm({ action: "list", limit: 0 });
    expect(r.error).toBeUndefined();
    expect(r.count).toBe(20);
    expect(r.total).toBe(25);
    expect(r.note).toBe("Showing the 20 most recently updated of 25 decisions. Pass a limit up to 100, or filter_type or filter_status, to see the others.");
  });

  it.each([101, 1000, 100_000])("limit %s returns 100 and says the limit used and how to reach the rest (it was refused)", async (limit) => {
    decisions(120);
    const r = await dm({ action: "list", limit });
    expect(r.error).toBeUndefined();
    expect(r.count).toBe(100);
    expect(r.decisions).toHaveLength(100);
    expect(r.total).toBe(120);
    expect(r.note).toBe(`limit ${limit} is more than one call returns, so the limit used is 100. Showing the 100 most recently updated of 120 decisions. One call returns at most 100: narrow the list with filter_type or filter_status to see the others.`);
  });

  it("limit 1000 over fewer decisions than 100: all of them, and the answer says so", async () => {
    decisions(7);
    const r = await dm({ action: "list", limit: 1000 });
    expect(r.count).toBe(7);
    expect(r.total).toBeUndefined();
    expect(r.note).toBe("limit 1000 is more than one call returns, so the limit used is 100. Every decision that matches is in this answer.");
  });

  it("the rest is reached as the note says: a filter narrows the list under the cap", async () => {
    decisions(110);
    decisions(15, "reconsidering");
    const r = await dm({ action: "list", limit: 1000, filter_status: "reconsidering" });
    expect(r.count).toBe(15);
    expect(r.note).toBe("limit 1000 is more than one call returns, so the limit used is 100. Every decision that matches is in this answer.");
  });

  it("a limit within 1 to 100 says nothing of a cap", async () => {
    decisions(7);
    expect((await dm({ action: "list", limit: 100 })).note).toBeUndefined();
    expect((await dm({ action: "list", limit: 5 })).note).toBe("Showing the 5 most recently updated of 7 decisions. Pass a limit up to 100, or filter_type or filter_status, to see the others.");
  });

  it.each([-1, 1.5, "5"])("limit %s is still refused, and nothing is read", async (limit) => {
    decisions(3);
    const r = await dm({ action: "list", limit });
    expect(r.decisions).toBeUndefined();
    expect(r.error).toMatch(/^"limit" must be a whole number, 0 or more; got .* Nothing was read\.$/);
  });
});

describe("agent_memory recall, recall_by_tags and get_recent", () => {
  it("limit 0 is each action's default (it was refused)", async () => {
    memories(60);
    const recall = await am({ action: "recall", query: "deploy", limit: 0 });
    const tagged = await am({ action: "recall_by_tags", tags: ["deploy"], limit: 0 });
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit: 0 });
    expect([recall.error, tagged.error, recent.error]).toEqual([undefined, undefined, undefined]);
    expect([recall.count, tagged.count, recent.count]).toEqual([20, 20, 50]);
    expect(recent.note).toBe("Showing the 50 newest of 60 memories since 2000-01-01. Pass a limit up to 100 to see more of them.");
    expect(recall.note).toBeUndefined();
  });

  it.each([101, 1000])("limit %s returns 100 and says so (it was refused)", async (limit) => {
    memories(130);
    const cap = `limit ${limit} is more than one call returns, so the limit used is 100.`;
    const recall = await am({ action: "recall", query: "deploy", limit });
    expect(recall.count).toBe(100);
    expect(recall.note).toBe(`${cap} These are the 100 best matches: a narrower query, filter_agent or more specific tags reaches the others.`);
    const tagged = await am({ action: "recall_by_tags", tags: ["deploy"], limit });
    expect(tagged.count).toBe(100);
    expect(tagged.note).toBe(`${cap} These are the 100 best matches: a narrower query, filter_agent or more specific tags reaches the others.`);
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit });
    expect(recent.count).toBe(100);
    expect(recent.total).toBe(130);
    expect(recent.note).toBe(`${cap} Showing the 100 newest of 130 memories since 2000-01-01: one call returns at most 100, newest first. The older ones are found with recall or recall_by_tags.`);
  });

  it("limit 1000 over three memories: all three, and the answer says so", async () => {
    memories(3);
    const cap = "limit 1000 is more than one call returns, so the limit used is 100.";
    expect((await am({ action: "recall", query: "deploy", limit: 1000 })).note).toBe(`${cap} Every memory that matches is in this answer.`);
    expect((await am({ action: "recall_by_tags", tags: ["deploy"], limit: 1000 })).note).toBe(`${cap} Every memory that matches is in this answer.`);
    const recent = await am({ action: "get_recent", since: "2000-01-01", limit: 1000 });
    expect(recent.count).toBe(3);
    expect(recent.note).toBe(`${cap} Every memory stored since then is in this answer.`);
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
