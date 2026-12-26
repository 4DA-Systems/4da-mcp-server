// SPDX-License-Identifier: Apache-2.0
/**
 * agent_memory get_recent: `since` is a date (audit 2026-12-20, F-MEM-6).
 *
 * `since` was compared as text with created_at, which SQLite stores as "YYYY-MM-DD HH:MM:SS" (UTC).
 * An ISO `since` ("2026-12-20T07:48:04.491Z", the form the schema asks for and the default takes)
 * has a "T" where the stored time has a space, and "T" sorts after the space: every memory stored on
 * since's own UTC date after since's time was left out. f17-amem-windows.mjs: a warning stored now,
 * asked with since = one hour ago, count 0; a memory stored 10 hours ago, the default since (24 hours
 * ago, on the same date), count 0.
 *
 * Now `since` is read as an ISO 8601 date or datetime (as expires_at is) and compared in the stored
 * form; a value that is no date is refused, as expires_at's is.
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
type Answer = { error?: string; count?: number; since?: string; memories?: Array<{ subject: string }> };

function database(): { db: FourDADatabase; raw: Raw } {
  const raw = new Database(":memory:");
  raw.exec(SCHEMA);
  const db = Object.create(FourDADatabase.prototype) as FourDADatabase;
  (db as unknown as { db: Raw }).db = raw;
  return { db, raw };
}

/** A memory as SQLite would have stored it `msAgo` milliseconds ago ("YYYY-MM-DD HH:MM:SS", UTC). */
function storedAgo(raw: Raw, subject: string, msAgo: number): void {
  const at = new Date(Date.now() - msAgo).toISOString().slice(0, 19).replace("T", " ");
  raw.prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, created_at) VALUES ('s1', 'claude', 'warning', ?, 'x', ?)").run(subject, at);
}

const recent = async (db: FourDADatabase, since?: string) => (await executeAgentMemory(db, { action: "get_recent", ...(since === undefined ? {} : { since }) })) as Answer;
const subjects = (a: Answer) => (a.memories ?? []).map((m) => m.subject);
const HOUR = 3600e3;

describe("agent_memory get_recent since", () => {
  it("an ISO since an hour ago returns a memory stored now (it returned none)", async () => {
    const { db } = database();
    await executeAgentMemory(db, { action: "store", agent_type: "claude", session_id: "s1", subject: "deploy warning", content: "do not run migrations" });
    const since = new Date(Date.now() - HOUR).toISOString();
    const a = await recent(db, since);
    expect(subjects(a)).toEqual(["deploy warning"]);
    expect(a.since).toBe(since);
  });

  it("the default (24 hours ago) returns a memory of 10 hours ago, and none of 30 hours ago", async () => {
    const { db, raw } = database();
    storedAgo(raw, "ten hours", 10 * HOUR);
    storedAgo(raw, "thirty hours", 30 * HOUR);
    expect(subjects(await recent(db))).toEqual(["ten hours"]);
  });

  it("every form of the same instant selects the same memories", async () => {
    const { db, raw } = database();
    storedAgo(raw, "two hours", 2 * HOUR);
    storedAgo(raw, "four hours", 4 * HOUR);
    const at = new Date(Date.now() - 3 * HOUR);
    const z = at.toISOString();
    const plus10 = new Date(at.getTime() + 10 * HOUR).toISOString().replace("Z", "+10:00");
    const minus0230 = new Date(at.getTime() - 2.5 * HOUR).toISOString().replace("Z", "-0230");
    const space = z.slice(0, 19).replace("T", " ");
    for (const since of [z, z.slice(0, 19), plus10, minus0230, space]) expect(subjects(await recent(db, since)), since).toEqual(["two hours"]);
  });

  it("a date alone is that day's start, UTC", async () => {
    const { db, raw } = database();
    raw.prepare("INSERT INTO agent_memory (session_id, agent_type, memory_type, subject, content, created_at) VALUES ('s1', 'claude', 'note', 'late on the 19th', 'x', '2026-12-19 23:59:00'), ('s1', 'claude', 'note', 'early on the 20th', 'x', '2026-12-20 00:00:30')").run();
    expect(subjects(await recent(db, "2026-12-20"))).toEqual(["early on the 20th"]);
    expect(subjects(await recent(db, "2026-12-19T23:00:00Z")).sort()).toEqual(["early on the 20th", "late on the 19th"]);
  });

  it("a since that is no date is refused, as expires_at's is, and nothing is read", async () => {
    const { db, raw } = database();
    storedAgo(raw, "now", 0);
    for (const bad of ["yesterday", "not-a-date", "2026-13-45", "12/20/2026", "1765000000", "2026-02-31"]) {
      const a = await recent(db, bad);
      expect(a.error, bad).toBe('since is not a date this tool reads: give an ISO 8601 date or datetime, such as "2027-01-31" or "2027-01-31T12:00:00Z". Nothing was read.');
      expect(a.memories, bad).toBeUndefined();
    }
  });
});
