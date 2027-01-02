// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20, F-MEM-3: a read error answered "Proceed".
 *
 * Against the desktop app's database without a developer_decisions table (V1), or with one that has
 * no `superseded_by` column (V2), decision_memory recorded "Use Rust for backend services" (rejected:
 * Go), and check_decision_alignment then answered aligned: true, "No decision history available ...
 * Proceed with Go." A catch-all read the failed SELECT as "no decisions". what_should_i_know asked the
 * same check, read the same nothing, and could answer safe_to_delegate.
 *
 * Now a failed read answers NOT CHECKED: never aligned, never "proceed", with what could not be read
 * and why; the briefing is never safe_to_delegate on it and says so.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { FourDADatabase } from "../db.js";
import { NO_DECISION_CONFLICT } from "../tools/briefing-confirm.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { brokenTextRules } from "./helpers/a1137-text-rules.js";

const BASE = `
  CREATE TABLE schema_version (version INTEGER PRIMARY KEY);
  INSERT INTO schema_version (version) VALUES (124);
  CREATE TABLE source_items (id INTEGER PRIMARY KEY, source_type TEXT NOT NULL, source_id TEXT, url TEXT, title TEXT, content TEXT, created_at TEXT DEFAULT (datetime('now')));
  CREATE TABLE project_dependencies (project_path TEXT, manifest_type TEXT, package_name TEXT, version TEXT, is_dev INTEGER DEFAULT 0, is_direct INTEGER DEFAULT 1, language TEXT);
  CREATE TABLE interactions (id INTEGER PRIMARY KEY, item_id INTEGER, action_type TEXT, item_source TEXT, signal_strength REAL, timestamp TEXT);
  CREATE TABLE feedback (id INTEGER PRIMARY KEY, source_item_id INTEGER NOT NULL, relevant INTEGER NOT NULL, created_at TEXT DEFAULT (datetime('now')));
  CREATE TABLE agent_memory (id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, agent_type TEXT NOT NULL, memory_type TEXT NOT NULL, subject TEXT NOT NULL, content TEXT NOT NULL, context_tags TEXT DEFAULT '[]', created_at TEXT NOT NULL DEFAULT (datetime('now')), expires_at TEXT, promoted_to_decision_id INTEGER);
`;
/** V2: the table as an older app writes it, without `superseded_by`, which the check reads. */
const NO_SUPERSEDED_BY = `
  CREATE TABLE developer_decisions (id INTEGER PRIMARY KEY AUTOINCREMENT, decision_type TEXT NOT NULL, subject TEXT NOT NULL, decision TEXT NOT NULL, rationale TEXT, alternatives_rejected TEXT DEFAULT '[]', context_tags TEXT DEFAULT '[]', confidence REAL NOT NULL DEFAULT 0.8, status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now')));
  INSERT INTO developer_decisions (decision_type, subject, decision, alternatives_rejected) VALUES ('tech_choice', 'Backend language', 'Use Rust for backend services', '["Go"]');
`;

const VARIANTS = [
  { name: "V1: the app's database has no developer_decisions table", sql: BASE, detail: "no such table: developer_decisions", where: "has no table for decisions: one recorded through this server is kept in the server's own store, which this check does not read." },
  { name: "V2: its developer_decisions has no superseded_by column", sql: BASE + NO_SUPERSEDED_BY, detail: "no such column: superseded_by", where: "lacks what this check reads: update the app." },
] as const;

let scratch: string;
let db: FourDADatabase;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1220-decisions-unread-"));
});
afterEach(() => {
  db?.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

function appDb(sql: string): FourDADatabase {
  const file = path.join(scratch, "4da.db");
  const raw = new Database(file);
  raw.exec(sql);
  raw.close();
  db = new FourDADatabase(file);
  expect(db.isReadOnly).toBe(true);
  return db;
}

const align = async (technology: string) => (await executeCheckDecisionAlignment(db, { technology }, { lexicalOnly: true })) as Record<string, any>;

describe.each(VARIANTS)("F-MEM-3, $name", ({ sql, detail, where }) => {
  it("the decision is recorded, then the check answers NOT CHECKED, saying what could not be read: never aligned, never 'proceed'", async () => {
    appDb(sql);
    const recorded = (await executeDecisionMemory(db, { action: "record", decision_type: "tech_choice", subject: "Backend language", decision: "Use Rust for backend services", alternatives_rejected: ["Go"] } as never)) as Record<string, any>;
    expect(recorded.success).toBe(true);
    const r = await align("Go");
    expect(r.aligned).toBe(false);
    expect(r.conflicts).toEqual([]);
    expect(r.not_checked).toBe(`the desktop app's recorded decisions (developer_decisions) could not be read (${detail})`);
    expect(r.recommendation).toMatch(new RegExp(`^NOT CHECKED: the desktop app's recorded decisions \\(developer_decisions\\) could not be read \\(${detail}\\), so this check cannot say whether 'Go' was decided against\\. This is not a go-ahead`));
    expect(r.recommendation).not.toMatch(/Proceed|No conflicts found|No existing decisions found/);
    // Where the decision just recorded went, as decision_memory said it: the app's table (V2), or the server's store (V1).
    expect(r.recommendation.endsWith(` This version of the 4DA app's database ${where}`)).toBe(true);
    // The same answer through decision_memory's own entry point.
    const viaMemory = (await executeDecisionMemory(db, { action: "check_alignment", technology: "Go" } as never)) as Record<string, any>;
    expect(viaMemory.aligned).toBe(false);
    expect(viaMemory.recommendation).toMatch(/^NOT CHECKED: /);
  });

  describe("what_should_i_know", () => {
    let h: Harness;
    beforeEach(() => {
      h = createHarness();
      h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
      h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    });
    afterEach(() => h.dispose());
    const brief = async (task: string) => (await executeWhatShouldIKnow(db, { task, packages: [], project_path: h.dir } as never, await h.live())) as Record<string, any>;

    it("a task the briefing would clear is never safe_to_delegate, and the reason says the decisions were not read", async () => {
      appDb(sql);
      for (const task of ["Rename the config loader function and update its callers", "Rewrite the billing service in Go"]) {
        const r = await brief(task);
        expect(r.delegation_assessment.level, task).not.toBe("safe_to_delegate");
        expect(r.delegation_assessment.reason, task).toContain(`NOT CHECKED: the desktop app's recorded decisions (developer_decisions) could not be read (${detail}), so this briefing cannot say whether the task goes against a recorded decision.`);
        expect(r.delegation_assessment.reason, task).not.toContain(NO_DECISION_CONFLICT);
        expect(brokenTextRules(r, { packages: [] }), task).toEqual([]);
      }
    });

    it("control: the same task over decisions that can be read is cleared as before", async () => {
      db = new FourDADatabase(path.join(scratch, "standalone.db"));
      const r = await brief("Rename the config loader function and update its callers");
      expect(r.delegation_assessment.level).toBe("safe_to_delegate");
      expect(r.delegation_assessment.reason).toContain(NO_DECISION_CONFLICT);
      expect(r.delegation_assessment.reason).not.toMatch(/NOT CHECKED/);
    });
  });
});

describe("F-MEM-3 in this server's own store", () => {
  it("a store whose decisions table is gone says 'this server's' recorded decisions could not be read", async () => {
    db = new FourDADatabase(path.join(scratch, "standalone.db"));
    db.getRawDb().exec("DROP TABLE developer_decisions");
    const r = await align("Go");
    expect(r.aligned).toBe(false);
    expect(r.recommendation).toMatch(/^NOT CHECKED: this server's recorded decisions \(developer_decisions\) could not be read \(no such table: developer_decisions\)/);
    // The app's sentence is not said of the server's own store.
    expect(r.recommendation).not.toMatch(/4DA app's database/);
  });
});
