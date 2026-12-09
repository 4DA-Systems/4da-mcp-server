// SPDX-License-Identifier: Apache-2.0
/**
 * agent_memory: the expiry date of a stored memory (audit 2026-12-08, finding 27).
 *
 * `expires_at` was stored as given and compared as text with SQLite's `datetime('now')`
 * ("2026-12-09 03:14:46"). A value that is no date ("not-a-date") sorts after every date, so the
 * memory was returned forever. An ISO value with a `T` ("2026-12-09T01:00:00Z") sorts after the
 * same day's "2026-12-09 03:14:46", so a memory that expired earlier today was still returned
 * until the date changed. The store now refuses a value it cannot read as a date and keeps the
 * rest in the form the comparison reads (UTC, "YYYY-MM-DD HH:MM:SS").
 */

import Database from "./helpers/sqlite-database.js";
import { describe, expect, it } from "vitest";

import { FourDADatabase } from "../db.js";
import { executeAgentMemory } from "../tools/agent-memory.js";

const SCHEMA = `
  CREATE TABLE agent_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    agent_type TEXT NOT NULL,
    memory_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    content TEXT NOT NULL,
    context_tags TEXT DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    expires_at TEXT,
    promoted_to_decision_id INTEGER
  );
`;

type Raw = InstanceType<typeof Database>;
type Answer = { success?: boolean; error?: string; memories?: Array<{ subject: string }> };

function database(): { db: FourDADatabase; raw: Raw } {
  const raw = new Database(":memory:");
  raw.exec(SCHEMA);
  const db = Object.create(FourDADatabase.prototype) as FourDADatabase;
  (db as unknown as { db: Raw }).db = raw;
  return { db, raw };
}

const store = (db: FourDADatabase, subject: string, expires_at?: string) =>
  executeAgentMemory(db, { action: "store", agent_type: "claude", session_id: "s1", subject, content: "the build needs pnpm run build first", ...(expires_at === undefined ? {} : { expires_at }) }) as Promise<Answer>;
const stored = (raw: Raw) => (raw.prepare("SELECT subject, expires_at FROM agent_memory ORDER BY id").all() as Array<{ subject: string; expires_at: string | null }>);
const recalled = async (db: FourDADatabase) => (((await executeAgentMemory(db, { action: "recall", query: "build" })) as Answer).memories ?? []).map((m) => m.subject);
const iso = (msFromNow: number) => new Date(Date.now() + msFromNow).toISOString();

describe("agent_memory expires_at", () => {
  it("refuses a value that is no date, and stores nothing", async () => {
    const { db, raw } = database();
    for (const bad of ["not-a-date", "tomorrow", "2026-13-45", "12/09/2026", "1765000000"]) {
      const answer = await store(db, "build", bad);
      expect(answer.success, bad).toBeUndefined();
      expect(answer.error, bad).toBe('expires_at is not a date this tool reads: give an ISO 8601 date or datetime, such as "2027-01-31" or "2027-01-31T12:00:00Z". Nothing was stored.');
    }
    expect(stored(raw)).toEqual([]);
  });

  it("a memory that expired an hour ago is not recalled, though its ISO text sorts after today's date", async () => {
    const { db } = database();
    expect((await store(db, "build expired", iso(-3_600_000))).success).toBe(true);
    expect((await store(db, "build current", iso(3_600_000))).success).toBe(true);
    expect((await store(db, "build forever")).success).toBe(true);
    expect((await recalled(db)).sort()).toEqual(["build current", "build forever"]);
  });

  it("keeps the date in the form the comparison reads, in UTC", async () => {
    const { db, raw } = database();
    await store(db, "a", "2031-01-31T12:00:00+10:00");
    await store(db, "b", "2031-01-31");
    await store(db, "c", "2031-01-31T12:00:00.250Z");
    expect(stored(raw).map((r) => r.expires_at)).toEqual(["2031-01-31 02:00:00", "2031-01-31 00:00:00", "2031-01-31 12:00:00"]);
  });
});
