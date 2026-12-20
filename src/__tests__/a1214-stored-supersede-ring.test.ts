// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R9. decision_memory refuses a supersede that closes a ring, but a store
 * written by 6.7.1 (or by the 4DA app) can already hold one: two decisions that supersede each
 * other, or one superseded by itself. Every decision in it is inactive, so a check of Kafka against
 * two such decisions about the queue answered "No existing decisions found for 'Kafka'. No
 * conflicts detected", and `list` showed two superseded rows with no word that nothing replaced
 * them.
 *
 * Now `list` names each ring (`supersede_rings`), and the alignment check says that the decisions
 * that mention the technology are not in force, and how to repair it: set the one that should
 * stand to active. After that repair the check finds the decision again.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { ringNote, supersedeRings } from "../tools/decision-rings.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-ring-"));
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
const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as any;
const record = async (subject: string, decision: string, rejected: string[] = []) => (await dm({ action: "record", decision_type: "tech_choice", subject, decision, alternatives_rejected: rejected })).id as number;
/** What 6.7.1's supersede wrote, with none of today's refusals. */
const supersedeAsBefore = (oldId: number, newId: number) => db.getRawDb().prepare("UPDATE developer_decisions SET status = 'superseded', superseded_by = ? WHERE id = ?").run(newId, oldId);

const PAIR = 'Decisions 1 and 2 are each recorded as superseded by the other, so neither of them is in force. To repair it, set the one that should stand to active: action "update", id 1 or 2, new_status "active" (this clears what it was superseded by).';
const SELF = (id: number) => `Decision ${id} is recorded as superseded by itself, so it is not in force and no decision replaces it. To repair it, set it active if it should stand: action "update", id ${id}, new_status "active" (this clears what it was superseded by).`;

/** Queue: NATS (rejecting Kafka) and Kafka (rejecting NATS), each superseded by the other. Cache: superseded by itself. */
async function storedRings(): Promise<void> {
  await record("Queue", "Use NATS", ["Kafka"]);
  await record("Queue v2", "Use Kafka", ["NATS"]);
  await record("Database", "Use SQLite", ["MongoDB"]);
  await record("Cache", "Use Redis", ["Memcached"]);
  supersedeAsBefore(1, 2);
  supersedeAsBefore(2, 1);
  supersedeAsBefore(4, 4);
}

describe("list names a ring stored by an older version", () => {
  it("two decisions superseding each other and one superseding itself: both rings, by id, with the repair", async () => {
    await storedRings();
    const r = await dm({ action: "list" });
    expect(r.count).toBe(4);
    expect(r.supersede_rings).toEqual([
      { decision_ids: [1, 2], note: PAIR },
      { decision_ids: [4], note: SELF(4) },
    ]);
  });

  it("the rings are said whatever the filter shows", async () => {
    await storedRings();
    const r = await dm({ action: "list", filter_status: "active" });
    expect(r.decisions.map((d: any) => d.id)).toEqual([3]);
    expect(r.supersede_rings.map((ring: any) => ring.decision_ids)).toEqual([[1, 2], [4]]);
  });

  it("a longer ring is said with who supersedes whom", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("Queue", d);
    supersedeAsBefore(1, 2);
    supersedeAsBefore(2, 3);
    supersedeAsBefore(3, 1);
    const r = await dm({ action: "list" });
    expect(r.supersede_rings).toEqual([
      {
        decision_ids: [1, 2, 3],
        note: 'Decisions 1, 2 and 3 are recorded as superseded in a ring (1 by 2, 2 by 3, 3 by 1), so none of them is in force. To repair it, set the one that should stand to active: action "update", id 1 or 2 or 3, new_status "active" (this clears what it was superseded by).',
      },
    ]);
  });

  it("no ring, no field: a chain that ends in an active decision, and a decision set active again", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("Queue", d);
    await dm({ action: "supersede", old_id: 1, new_id: 2 });
    await dm({ action: "supersede", old_id: 2, new_id: 3 });
    expect((await dm({ action: "list" })).supersede_rings).toBeUndefined();
    expect(supersedeRings(db.getRawDb())).toEqual([]);
  });

  it("a ring with an active member is not one (a version that set a decision active left superseded_by in place)", async () => {
    await record("Queue", "Use NATS", ["Kafka"]);
    await record("Queue v2", "Use Kafka", ["NATS"]);
    supersedeAsBefore(1, 2);
    supersedeAsBefore(2, 1);
    db.getRawDb().prepare("UPDATE developer_decisions SET status = 'active' WHERE id = 2").run();
    expect(supersedeRings(db.getRawDb())).toEqual([]);
    expect((await align("NATS")).conflicts).toHaveLength(1);
  });

  it("a decision that leads into a ring is not part of it", async () => {
    for (const d of ["Use NATS", "Use Kafka", "Use Redis Streams"]) await record("Queue", d);
    supersedeAsBefore(1, 2);
    supersedeAsBefore(2, 3);
    supersedeAsBefore(3, 2);
    expect(supersedeRings(db.getRawDb()).map((ring) => ring.decision_ids)).toEqual([[2, 3]]);
  });

  it("ringNote repeats ids only", () => {
    expect(ringNote([7])).toBe(SELF(7));
    expect(ringNote([1, 2])).toBe(PAIR);
  });
});

describe("the alignment check says the decisions about the technology are not in force", () => {
  it("Kafka, rejected by one decision of a ring: NOT IN FORCE with the repair (it was \"No existing decisions found for 'Kafka'\")", async () => {
    await storedRings();
    const r = await align("Kafka");
    expect(r.relevant_decisions).toEqual([]);
    expect(r.conflicts).toEqual([]);
    expect(r.not_in_force).toEqual([{ decision_ids: [1, 2], note: PAIR }]);
    expect(r.recommendation).toBe(`NOT IN FORCE: no active decision mentions 'Kafka', but a recorded decision that is not in force does, so this check cannot say whether it was decided against. ${PAIR} Then check again.`);
    expect(r.recommendation).not.toMatch(/No existing decisions found|proceed/i);
  });

  it("decision_memory check_alignment says the same", async () => {
    await storedRings();
    const r = await dm({ action: "check_alignment", technology: "Kafka" });
    expect(r.not_in_force).toEqual([{ decision_ids: [1, 2], note: PAIR }]);
    expect(r.recommendation).toMatch(/^NOT IN FORCE: no active decision mentions 'Kafka'/);
  });

  it("a decision superseded by itself: said for the technology it rejected", async () => {
    await storedRings();
    const r = await align("Memcached");
    expect(r.not_in_force).toEqual([{ decision_ids: [4], note: SELF(4) }]);
    expect(r.recommendation).toBe(`NOT IN FORCE: no active decision mentions 'Memcached', but a recorded decision that is not in force does, so this check cannot say whether it was decided against. ${SELF(4)} Then check again.`);
  });

  it("a pattern a ring's decision rejected is found the same way", async () => {
    await record("Architecture", "Use a modular monolith", ["microservices"]);
    supersedeAsBefore(1, 1);
    const r = await align("sqlite", "microservices");
    expect(r.not_in_force).toEqual([{ decision_ids: [1], note: SELF(1) }]);
  });

  it("a technology no ring mentions answers as before, ring or no ring", async () => {
    await storedRings();
    const r = await align("Tailwind");
    expect(r.not_in_force).toBeUndefined();
    expect(r.recommendation).toBe("No existing decisions found for 'Tailwind'. No conflicts detected — proceed with caution.");
    const active = await align("MongoDB");
    expect(active.not_in_force).toBeUndefined();
    expect(active.conflicts).toHaveLength(1);
  });

  it("an active conflict beside a ring that mentions the same technology: the conflict leads, the ring is added", async () => {
    await storedRings();
    await record("Streaming", "Use Redpanda", ["Kafka"]);
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    expect(r.conflicts).toHaveLength(1);
    expect(r.recommendation).toMatch(/^CONFLICT: Kafka was explicitly rejected\. /);
    expect(r.recommendation.endsWith(`NOT IN FORCE: a recorded decision that mentions 'Kafka' is not counted above. ${PAIR}`)).toBe(true);
  });

  it("the repair the answer names works: the decision set active is found again, and the ring is gone", async () => {
    await storedRings();
    expect((await dm({ action: "update", id: 1, new_status: "active" })).success).toBe(true);
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([1]);
    expect(r.not_in_force).toBeUndefined();
    expect((await dm({ action: "list" })).supersede_rings).toEqual([{ decision_ids: [4], note: SELF(4) }]);
  });

  it("a store with no decisions table finds no ring, and the check answers NOT CHECKED (audit 2026-12-20, F-MEM-3)", async () => {
    db.getRawDb().exec("DROP TABLE developer_decisions");
    expect(supersedeRings(db.getRawDb())).toEqual([]);
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    expect(r.recommendation).toMatch(/^NOT CHECKED: this server's recorded decisions \(developer_decisions\) could not be read \(no such table: developer_decisions\)/);
  });
});
