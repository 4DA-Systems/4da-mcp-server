// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), a surviving mutant: with an embedding provider configured,
 * check_decision_alignment takes the hybrid path, and every test of "a decision that rejects what is
 * asked conflicts whatever its age or rank" (5c3bb32) ran the lexical one. Dropping the rejecting
 * decisions from the hybrid path brought back "Proceed" beside a decision that rejected the name, and
 * no test noticed.
 *
 * The provider is replaced here: the recall returns a ranking that leaves the rejecting decision out,
 * as a real one does when 50 other decisions rank above it. Nothing is sent anywhere.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../embeddings.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../embeddings.js")>()),
  getEmbeddingConfig: () => ({ provider: "ollama", model: "test-model", url: "http://127.0.0.1:9" }),
}));
const recall = vi.fn();
vi.mock("../tools/decision-recall.js", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../tools/decision-recall.js")>()),
  hybridDecisionRecall: (...args: unknown[]) => recall(...args),
}));

import { FourDADatabase } from "../db.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";

let db: FourDADatabase;
let scratch: string;
beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1220-review5-hybrid-"));
  db = new FourDADatabase(path.join(scratch, "standalone.db"));
  recall.mockReset();
});
afterEach(() => {
  db.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

const insert = (subject: string, decision: string, alternatives: string[]) =>
  db
    .getRawDb()
    .prepare("INSERT INTO developer_decisions (decision_type, subject, decision, rationale, alternatives_rejected, status) VALUES ('tech_choice', ?, ?, NULL, ?, 'active')")
    .run(subject, decision, JSON.stringify(alternatives)).lastInsertRowid as number;

describe("the hybrid path also classifies every decision that rejects what is asked", () => {
  it("the provider's ranking leaves the rejecting decision out: it still conflicts", async () => {
    const id = insert("Backend language", "Use Rust for backend services", ["Go"]);
    const other = insert("Cache", "Use Redis for sessions", []);
    recall.mockImplementation(async (_db: unknown, _query: string, rows: Array<{ id: number }>) => ({
      ranked: rows.filter((row) => row.id === other),
      semanticById: new Map<number, number>(),
      recall_mode: "hybrid",
    }));
    const r = (await executeCheckDecisionAlignment(db, { technology: "Go" })) as Record<string, any>;
    expect(recall).toHaveBeenCalledTimes(1);
    expect(r.recall_mode).toBe("hybrid");
    expect(r.aligned).toBe(false);
    expect(r.conflicts.map((c: any) => c.decision_id)).toEqual([id]);
    expect(r.recommendation).toMatch(/^CONFLICT: Go was explicitly rejected\./);
  });

  it("past 50 rejecting decisions the hybrid path lists 50 and says the total too", async () => {
    for (let i = 1; i <= 60; i++) insert(`Queue ${i}`, `Use NATS for stream ${i}`, ["Kafka"]);
    recall.mockImplementation(async () => ({ ranked: [], semanticById: new Map<number, number>(), recall_mode: "hybrid" }));
    const r = (await executeCheckDecisionAlignment(db, { technology: "Kafka" })) as Record<string, any>;
    expect(r.conflicts).toHaveLength(50);
    expect(r.conflicts_total).toBe(60);
  });
});
