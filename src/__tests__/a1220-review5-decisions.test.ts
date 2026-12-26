// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20) of the decision fixes of this release (56c8463, 5c3bb32).
 *
 * 1. One malformed row blinded every check. Before the fix: one active row whose alternatives_rejected
 *    was valid JSON but no array (`null`, `"Redis"`, `{}`, `42`) made the scan of every rejected
 *    alternative throw (`.some` of a non-array) inside the read's try, so EVERY alignment check and
 *    every briefing answered NOT CHECKED ("... could not be read (Cannot read properties of null
 *    (reading 'some'))"; in app mode "update the app"), and a real conflict recorded in another row was
 *    never said. Up to 6.7.2 such a row threw only when it ranked in the first 50. Now an array gives
 *    its strings, a JSON string is one name, text that is no JSON is the names it lists, and anything
 *    else holds none.
 * 2. The conflict list had no bound. Before the fix: every active decision that rejects what is asked
 *    was listed in full. Measured on the built server: 50,000 active decisions with 5,000 rejecting
 *    Kafka: check_decision_alignment 1,592 KB with 5,000 conflicts; what_should_i_know 2,015 KB with
 *    12,500 decision_conflicts. Now the 50 most recently updated are listed and the total is said.
 * 3. The briefing's reason named a technology once per decision ("Kafka, Kafka, Kafka").
 * 4. Two lines no test read (the review's surviving mutants): the second alternative of a decision
 *    outside the ranked window, here; the hybrid path, in a1220-review5-decisions-hybrid.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { CONFLICTS_LISTED, DECISION_CONFLICTS_CUT_NOTE, executeCheckDecisionAlignment, taskNamedAlternatives } from "../tools/decision-enforcement.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { brokenTextRules } from "./helpers/a1137-text-rules.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1220-review5-decisions-"));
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

const insert = (subject: string, decision: string, alternatives: string | null) =>
  db
    .getRawDb()
    .prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, status) VALUES ('tech_choice', ?, ?, NULL, ?, 'active')")
    .run(subject, decision, alternatives).lastInsertRowid as number;

/** `n` active decisions that each reject `rejected`, each updated one second after the one before. */
function rejecting(n: number, rejected: string[], from = "2026-06-01T00:00:00Z"): number[] {
  const raw = db.getRawDb();
  const ins = raw.prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, status, created_at, updated_at) VALUES ('tech_choice', ?, ?, ?, ?, 'active', ?, ?)");
  const ids: number[] = [];
  raw.transaction(() => {
    for (let i = 1; i <= n; i++) {
      const at = new Date(Date.parse(from) + i * 1000).toISOString().slice(0, 19).replace("T", " ");
      ids.push(ins.run(`Queue ${i}`, `Use NATS for stream ${i}`, `Reason ${i} `.repeat(20), JSON.stringify(rejected), at, at).lastInsertRowid as number);
    }
  })();
  return ids;
}

const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as Record<string, any>;

describe("one malformed decision row no longer blinds every alignment check", () => {
  for (const bad of ["null", '"Redis"', '{"rejected":["Go"]}', "42", "[1, null, {}]", "true"]) {
    it(`a row whose alternatives_rejected is ${bad}: the Go decision in another row still conflicts`, async () => {
      const id = insert("Backend language", "Use Rust for backend services", JSON.stringify(["Go"]));
      insert("Cache", "Use Memcached", bad);
      const r = await align("Go");
      expect(r.not_checked).toBeUndefined();
      expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
      const prose = taskNamedAlternatives(db, "Rewrite the billing service in Go");
      expect(prose.unread).toBeUndefined();
      expect(prose.map((c) => c.decision_id)).toEqual([id]);
    });
  }

  it("a JSON string is the one name it holds", async () => {
    const id = insert("Cache", "Use Memcached", '"Redis"');
    const r = await align("Redis");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
  });

  it("text that is no JSON is the names it lists: a rejected alternative is honoured however it was written", async () => {
    const id = insert("Store", "Use Postgres", "Redis, MongoDB");
    for (const name of ["Redis", "MongoDB"]) {
      const r = await align(name);
      expect(r.aligned, name).toBe(false);
      expect(r.conflicts.map((c: any) => c.decision_id), name).toEqual([id]);
    }
    expect((await align("Postgres")).conflicts).toEqual([]);
    expect(taskNamedAlternatives(db, "Move the session store to MongoDB").map((c) => [c.technology, c.decision_id])).toEqual([["MongoDB", id]]);
  });

  it("an array keeps its strings and drops what is no string", async () => {
    const id = insert("Language", "Use Rust", JSON.stringify([7, null, "Go", { name: "Zig" }]));
    expect((await align("Go")).conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect((await align("Zig")).conflicts).toEqual([]);
  });

  it("an empty value, an empty string and blank text hold no alternative", async () => {
    insert("A", "Use A", "");
    insert("B", "Use B", '""');
    insert("C", "Use C", "   ");
    insert("D", "Use D", " , ,");
    const r = await align("Go");
    expect(r.not_checked).toBeUndefined();
    expect(r.conflicts).toEqual([]);
  });

  it("control: a database with no decisions is checked, never NOT CHECKED", async () => {
    const r = await align("Go");
    expect(r.not_checked).toBeUndefined();
    expect(r.recommendation).not.toMatch(/NOT CHECKED/);
  });
});

describe("the conflict list is bounded, and the total is said", () => {
  it("2,000 active decisions that reject Kafka: the 50 most recently updated are listed, and the answer says 2,000", async () => {
    const ids = rejecting(2000, ["Kafka"]);
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    expect(r.conflicts).toHaveLength(CONFLICTS_LISTED);
    expect(CONFLICTS_LISTED).toBe(50);
    expect(r.conflicts_total).toBe(2000);
    expect([...r.conflicts.map((c: any) => c.decision_id)].sort((a, b) => a - b)).toEqual(ids.slice(-50));
    expect(r.recommendation).toMatch(/^CONFLICT: Kafka was explicitly rejected\. /);
    expect(r.recommendation).toMatch(/ 2000 active decisions reject it; the 50 most recently updated are listed \(conflicts_total\)\.$/);
    // Every listed decision is a conflict, and none that rejects it is shown as merely related.
    expect(r.relevant_decisions.filter((d: any) => d.relationship === "conflict")).toHaveLength(50);
    expect(JSON.stringify(r).length).toBeLessThan(100_000);
  });

  it("exactly 50 that reject it: all are listed and no total is added", async () => {
    const ids = rejecting(50, ["Kafka"]);
    const r = await align("Kafka");
    expect([...r.conflicts.map((c: any) => c.decision_id)].sort((a, b) => a - b)).toEqual(ids);
    expect(r.conflicts_total).toBeUndefined();
    expect(r.recommendation).not.toMatch(/conflicts_total/);
  });

  it("51 that reject it: 50 listed, the oldest counted only", async () => {
    const ids = rejecting(51, ["Kafka"]);
    const r = await align("Kafka");
    expect([...r.conflicts.map((c: any) => c.decision_id)].sort((a, b) => a - b)).toEqual(ids.slice(1));
    expect(r.conflicts_total).toBe(51);
  });

  it("a pattern's rejections are counted with the technology's", async () => {
    rejecting(40, ["Kafka"]);
    rejecting(40, ["event sourcing"], "2026-07-01T00:00:00Z");
    const r = await align("Kafka", "event sourcing");
    expect(r.conflicts).toHaveLength(50);
    expect(r.conflicts_total).toBe(80);
  });

  it("the briefing's prose reading lists 50 and carries the total", () => {
    rejecting(120, ["Kafka"]);
    const found = taskNamedAlternatives(db, "Move the event bus to Kafka");
    expect(found).toHaveLength(50);
    expect(found.total).toBe(120);
    expect(taskNamedAlternatives(db, "Move the event bus to NATS").total).toBeUndefined();
  });

  it("a decision that rejects two names the task uses, one of them dismissed by the caller: only the other conflicts", () => {
    // The scan keeps a row when ANY of its alternatives is named and not dismissed, so the dismissed
    // one must be passed over again when the row's alternatives are listed (mutant D36 lived here).
    const id = insert("Platform", "Use Rust and Memcached", JSON.stringify(["Go", "Redis"]));
    const all = taskNamedAlternatives(db, "Rewrite the cache service in Go on top of Redis");
    expect(all.map((c) => [c.technology, c.decision_id])).toEqual([
      ["Go", id],
      ["Redis", id],
    ]);
    const without = taskNamedAlternatives(db, "Rewrite the cache service in Go on top of Redis", (name) => name.toLowerCase() === "redis");
    expect(without.map((c) => [c.technology, c.decision_id])).toEqual([["Go", id]]);
  });

  it("one decision that lists a name twice is one conflict", () => {
    const id = insert("Bus", "Use NATS", JSON.stringify(["Kafka", "kafka"]));
    const found = taskNamedAlternatives(db, "Move the event bus to Kafka");
    expect(found.map((c) => c.decision_id)).toEqual([id]);
    expect(found.total).toBeUndefined();
  });
});

describe("the second alternative of a decision outside the ranked window (the review's surviving mutant)", () => {
  it("a decision that rejected Redis and Go, then 500 newer decisions: Go still conflicts", async () => {
    const id = insert("Backend", "Use Rust for backend services", JSON.stringify(["Redis", "Go"]));
    db.getRawDb().prepare("UPDATE developer_decisions SET created_at = '2026-01-01 00:00:00', updated_at = '2026-01-01 00:00:00'").run();
    const raw = db.getRawDb();
    const ins = raw.prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, status, created_at, updated_at) VALUES ('tech_choice', ?, ?, NULL, '[]', 'active', ?, ?)");
    raw.transaction(() => {
      for (let i = 1; i <= 500; i++) {
        const at = new Date(Date.parse("2026-06-01T00:00:00Z") + i * 1000).toISOString().slice(0, 19).replace("T", " ");
        ins.run(`Convention ${i}`, `Name files in pattern ${i}`, at, at);
      }
    })();
    const r = await align("Go");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
  });
});

describe("a short pattern beside a technology still reaches the decisions that use it (mutant D37)", () => {
  it("a decision that USES Go, asked as the pattern beside an unrelated technology: it is listed as related", async () => {
    // The mutant ranked the technology alone and the two joined, never the pattern alone: joined, a name of
    // two letters is one word of a longer text and names nothing. Its old test used a decision that REJECTS
    // Go, which the scan of every rejected alternative finds whatever the ranking (5c3bb32), so the mutant
    // had been alive since then (the full mutation run of 2026-12-20 named it).
    // No word of the technology asked is in the decision: only the pattern can reach it.
    const id = insert("Queue language", "Use Go for queue consumers", JSON.stringify([]));
    const r = await align("caching layer", "go");
    expect(r.conflicts).toEqual([]);
    expect(r.relevant_decisions.map((d: any) => d.id)).toContain(id);
    // Asked by itself, the same decision is found too: the pattern is read as the name it is.
    expect((await align("go")).relevant_decisions.map((d: any) => d.id)).toContain(id);
  });
});

describe("what_should_i_know: bounded conflicts, a note, and each technology named once", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
    h.NPM.ms = { latest: "2.1.3", versions: { "2.1.3": {} } };
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
  });
  afterEach(() => h.dispose());

  it("120 decisions reject Kafka: 50 listed, the note says more exist, and the reason says Kafka once", async () => {
    rejecting(120, ["Kafka"]);
    const r = (await executeWhatShouldIKnow(db, { task: "Move the event bus to Kafka", packages: [], project_path: h.dir } as never, await h.live())) as Record<string, any>;
    expect(r.decision_conflicts).toHaveLength(50);
    expect(r.decision_conflicts_note).toBe(DECISION_CONFLICTS_CUT_NOTE);
    expect(r.delegation_assessment.level).toBe("human_only");
    expect(r.delegation_assessment.reason).toMatch(/^The task touches Kafka, which a recorded decision rejected\. A human decides whether to revisit it\./);
    expect(JSON.stringify(r).length).toBeLessThan(100_000);
    expect(brokenTextRules(r, { packages: [] })).toEqual([]);
  });

  it("three decisions reject Kafka: all listed, no note, Kafka once", async () => {
    rejecting(3, ["Kafka"]);
    const r = (await executeWhatShouldIKnow(db, { task: "Move the event bus to Kafka", packages: [], project_path: h.dir } as never, await h.live())) as Record<string, any>;
    expect(r.decision_conflicts).toHaveLength(3);
    expect(r.decision_conflicts_note).toBeUndefined();
    expect(r.delegation_assessment.reason).toMatch(/^The task touches Kafka, which a recorded decision rejected\. A human decides whether to revisit it\./);
  });

  it("a declared package 60 decisions reject, which the task's prose does not name: 50 listed, and the note", async () => {
    rejecting(60, ["ms"]);
    const r = (await executeWhatShouldIKnow(db, { task: "Bump the declared package", packages: [{ ecosystem: "npm", name: "ms", version: "2.1.3", public: true }], project_path: h.dir } as never, await h.live())) as Record<string, any>;
    expect(r.decision_conflicts).toHaveLength(50);
    expect(r.decision_conflicts.every((c: any) => c.technology === "ms")).toBe(true);
    expect(r.decision_conflicts_note).toBe(DECISION_CONFLICTS_CUT_NOTE);
  });

  it("two declared packages, 26 decisions reject each: 52 found, 50 listed, and the note", async () => {
    h.NPM.debug = { latest: "4.4.3", versions: { "4.4.3": {} } };
    h.npmProject({ ms: "2.1.3", debug: "4.4.3" }, {}, { ms: { version: "2.1.3" }, debug: { version: "4.4.3" } });
    rejecting(26, ["ms"]);
    rejecting(26, ["debug"], "2026-07-01T00:00:00Z");
    const r = (await executeWhatShouldIKnow(
      db,
      { task: "Bump the declared packages", packages: [{ ecosystem: "npm", name: "ms", version: "2.1.3", public: true }, { ecosystem: "npm", name: "debug", version: "4.4.3", public: true }], project_path: h.dir } as never,
      await h.live(),
    )) as Record<string, any>;
    expect(r.decision_conflicts).toHaveLength(50);
    expect(r.decision_conflicts_note).toBe(DECISION_CONFLICTS_CUT_NOTE);
    expect(r.delegation_assessment.reason).toMatch(/^The task touches ms, debug, which a recorded decision rejected\./);
  });

  it("a malformed row beside a real conflict: the briefing still finds the conflict and is not NOT CHECKED", async () => {
    const id = insert("Backend language", "Use Rust for backend services", JSON.stringify(["Go"]));
    insert("Cache", "Use Memcached", "null");
    const r = (await executeWhatShouldIKnow(db, { task: "Rewrite the billing service in Go", packages: [], project_path: h.dir } as never, await h.live())) as Record<string, any>;
    expect(r.decision_conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(JSON.stringify(r)).not.toMatch(/recorded decisions \(developer_decisions\) could not be read/);
    expect(r.delegation_assessment.level).toBe("human_only");
  });
});
