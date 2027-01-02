// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20, F-MEM-4 and F-MEM-5: a decision that rejects what is asked is found whatever its
 * age or rank.
 *
 * check_decision_alignment read only the 500 most recently updated active decisions, and classified
 * only the 50 of them its lexical ranking put first. A decision that rejected Go stopped conflicting
 * once 500 newer decisions were recorded (f14-win500.mjs: "No conflicts found. Proceed with Go."),
 * and one that rejected Redis once 50 decisions that use Redis outranked it (r-mem-win50.mjs). The
 * briefing's prose reading (taskNamedAlternatives) read the same 500.
 *
 * Now the conflict pass reads every active decision's rejected alternatives; the ranked window
 * still decides what else is shown as related.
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
import { brokenTextRules } from "./helpers/a1137-text-rules.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1220-decision-windows-"));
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

const record = async (subject: string, decision: string, alternatives_rejected: string[] = [], extra: Record<string, unknown> = {}) =>
  ((await executeDecisionMemory(db, { action: "record", decision_type: "tech_choice", subject, decision, alternatives_rejected, ...extra } as never)) as { id: number }).id;

/** `n` active decisions, each updated after every earlier one (one second apart, from `from`). */
function newer(n: number, from: string, row: (i: number) => { subject: string; decision: string; rejected?: string[]; rationale?: string }) {
  const raw = db.getRawDb();
  const insert = raw.prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, status, created_at, updated_at) VALUES ('tech_choice', ?, ?, ?, ?, 'active', ?, ?)");
  raw.transaction(() => {
    for (let i = 1; i <= n; i++) {
      const at = new Date(Date.parse(from) + i * 1000).toISOString().slice(0, 19).replace("T", " ");
      const r = row(i);
      insert.run(r.subject, r.decision, r.rationale ?? null, JSON.stringify(r.rejected ?? []), at, at);
    }
  })();
}
const ageAll = (at: string) => db.getRawDb().prepare("UPDATE developer_decisions SET created_at = ?, updated_at = ?").run(at, at);

const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as Record<string, any>;

describe("F-MEM-4: a decision past the 500 most recently updated still conflicts", () => {
  it("a decision that rejected Go, then 500 newer decisions: Go is still a conflict (it was 'Proceed with Go')", async () => {
    const id = await record("Backend language", "Use Rust for backend services", ["Go"]);
    ageAll("2026-01-01 00:00:00");
    newer(500, "2026-06-01T00:00:00Z", (i) => ({ subject: `Convention ${i}`, decision: `Name files in pattern ${i}` }));
    const r = await align("Go");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(r.recommendation).toMatch(/^CONFLICT: Go was explicitly rejected\. Active decision: 'Backend language'/);
    expect(r.relevant_decisions.find((d: any) => d.id === id)?.relationship).toBe("conflict");
  });

  it("every page of the scan is read: rejecting decisions at the first, a middle and the last of 2,501 are all found", async () => {
    newer(2501, "2026-01-01T00:00:00Z", (i) => (i === 1 || i === 1500 || i === 2501 ? { subject: `Queue ${i}`, decision: `Use NATS ${i}`, rejected: ["Kafka"] } : { subject: `Convention ${i}`, decision: `Name files in pattern ${i}` }));
    const r = await align("Kafka");
    expect(r.aligned).toBe(false);
    // Newest first, as the window reads them.
    expect(r.conflicts.map((c: any) => c.subject)).toEqual(["Queue 2501", "Queue 1500", "Queue 1"]);
  });

  it("a superseded or rejected decision outside the window is no conflict (control)", async () => {
    const id = await record("Backend language", "Use Rust for backend services", ["Go"]);
    db.getRawDb().prepare("UPDATE developer_decisions SET status = 'superseded' WHERE id = ?").run(id);
    newer(500, "2026-06-01T00:00:00Z", (i) => ({ subject: `Convention ${i}`, decision: `Name files in pattern ${i}` }));
    expect((await align("Go")).conflicts).toEqual([]);
  });
});

describe("F-MEM-5: a decision past the 50 best-ranked still conflicts", () => {
  it("one decision rejected Redis, 50 that use Redis outrank it: Redis is still a conflict (it was 'Proceed with Redis')", async () => {
    const id = await record("Session store", "Use Memcached for sessions", ["Redis"]);
    ageAll("2026-01-01 00:00:00");
    newer(50, "2026-06-01T00:00:00Z", (i) => ({ subject: `Redis usage ${i}`, decision: `Use Redis for cache ${i}`, rationale: "Redis is fast" }));
    const r = await align("Redis");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    // The ranked window still decides what else is shown: the 50 it ranks, and the conflict.
    expect(r.relevant_decisions).toHaveLength(51);
    expect(r.relevant_decisions.filter((d: any) => d.relationship === "conflict").map((d: any) => d.id)).toEqual([id]);
  });

  it("a pattern a decision rejected is found past both windows", async () => {
    const id = await record("Architecture", "A modular monolith", ["microservices"]);
    ageAll("2026-01-01 00:00:00");
    newer(520, "2026-06-01T00:00:00Z", (i) => ({ subject: `Service ${i}`, decision: `Split service ${i}`, rationale: "microservices team boundary" }));
    const r = await align("Kubernetes", "microservices");
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(r.conflicts[0].reason).toMatch(/^Pattern 'microservices' was rejected/);
  });

  it("without a rejecting decision the window is as before: at most the 50 ranked (control)", async () => {
    newer(80, "2026-06-01T00:00:00Z", (i) => ({ subject: `Redis usage ${i}`, decision: `Use Redis for cache ${i}` }));
    const r = await align("Redis");
    expect(r.aligned).toBe(true);
    expect(r.relevant_decisions).toHaveLength(50);
  });
});

describe("what_should_i_know reads every active decision's rejected alternatives too", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
    h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
  });
  afterEach(() => h.dispose());

  it("'Rewrite the billing service in Go' with 500 newer decisions: the conflict is found, human_only", async () => {
    const id = await record("Backend language", "Use Rust for backend services", ["Go"]);
    ageAll("2026-01-01 00:00:00");
    newer(500, "2026-06-01T00:00:00Z", (i) => ({ subject: `Convention ${i}`, decision: `Name files in pattern ${i}` }));
    const r = (await executeWhatShouldIKnow(db, { task: "Rewrite the billing service in Go", packages: [], project_path: h.dir } as never, await h.live())) as Record<string, any>;
    expect(r.decision_conflicts.map((c: any) => [c.technology, c.decision_id])).toEqual([["Go", id]]);
    expect(r.delegation_assessment.level).toBe("human_only");
    expect(brokenTextRules(r, { packages: [] })).toEqual([]);
  });
});
