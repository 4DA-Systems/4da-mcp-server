// SPDX-License-Identifier: Apache-2.0
/**
 * decision_memory tool
 *
 * Manage developer decisions - record, list, check alignment, update, and supersede.
 * Decisions persist and inform signal classification, tech radar, and agent context.
 */

import type { FourDADatabase } from "../db.js";
import { writeMeta, writerOf } from "../memory-store.js";
import { STORED_TEXT_UNTRUSTED } from "./agent-memory.js";
import { executeCheckDecisionAlignment } from "./decision-enforcement.js";
import { supersedeRings } from "./decision-rings.js";
import {
  ALTERNATIVE_MAX,
  DECISION_TEXT_MAX,
  LIMIT_MAX,
  NOT_CHANGED,
  NOT_STORED,
  RowCuts,
  SUBJECT_MAX,
  TAG_MAX,
  confidenceProblem,
  firstProblem,
  readLimit,
  listProblem,
  textProblem,
} from "./memory-input-bounds.js";

// ============================================================================
// Types
// ============================================================================

export interface DecisionMemoryParams {
  action: "record" | "list" | "check_alignment" | "update" | "supersede";
  // For record
  decision_type?:
    | "tech_choice"
    | "architecture"
    | "workflow"
    | "pattern"
    | "dependency";
  subject?: string;
  decision?: string;
  rationale?: string;
  alternatives_rejected?: string[];
  context_tags?: string[];
  confidence?: number;
  // For list
  filter_type?: string;
  filter_status?: string;
  limit?: number;
  // For check_alignment
  technology?: string;
  pattern?: string;
  // For update
  id?: number;
  new_decision?: string;
  new_rationale?: string;
  new_status?: "active" | "superseded" | "reconsidering";
  new_confidence?: number;
  // For supersede
  old_id?: number;
  new_id?: number;
}

interface DecisionRow {
  id: number;
  decision_type: string;
  subject: string;
  decision: string;
  rationale: string | null;
  alternatives_rejected: string;
  context_tags: string;
  confidence: number;
  status: string;
  superseded_by: number | null;
  created_at: string;
  updated_at: string;
}

// ============================================================================
// Tool Definition
// ============================================================================

export const decisionMemoryTool = {
  name: "decision_memory",
  description:
    "Manage developer decisions. Actions: record (create new decision), list (query decisions), check_alignment (check if tech/pattern conflicts with decisions), update (modify a decision), supersede (replace old decision with new one). Limits, each refused with nothing stored: confidence is a number from 0 to 1; a subject up to 300 characters, a decision and a rationale up to 4,000 each, up to 30 rejected alternatives (300 characters each) and 30 tags (100 each); list returns at most 100 decisions a call and says when there are more. A decision cannot supersede itself, nor one that already replaces it: to go back to an old decision, update it to active first.",
  inputSchema: {
    type: "object" as const,
    properties: {
      action: {
        type: "string",
        enum: ["record", "list", "check_alignment", "update", "supersede"],
        description: "Action to perform",
      },
      decision_type: {
        type: "string",
        enum: [
          "tech_choice",
          "architecture",
          "workflow",
          "pattern",
          "dependency",
        ],
        description: "Type of decision (for record)",
      },
      subject: {
        type: "string",
        description: "Subject of the decision (for record)",
      },
      decision: {
        type: "string",
        description: "The decision text (for record)",
      },
      rationale: {
        type: "string",
        description: "Why this decision was made (for record)",
      },
      alternatives_rejected: {
        type: "array",
        items: { type: "string" },
        description:
          "Alternatives that were considered and rejected (for record)",
      },
      context_tags: {
        type: "array",
        items: { type: "string" },
        description: "Tags for categorization (for record)",
      },
      confidence: {
        type: "number",
        description: "Confidence level 0-1 (for record)",
      },
      filter_type: {
        type: "string",
        description: "Filter by decision type (for list)",
      },
      filter_status: {
        type: "string",
        description:
          "Filter by status: active, superseded, reconsidering (for list)",
      },
      limit: {
        type: "number",
        description: "Max results, 1-100, default 20 (for list)",
      },
      technology: {
        type: "string",
        description: "Technology to check alignment for (check_alignment)",
      },
      pattern: {
        type: "string",
        description: "Architecture pattern to check alongside the technology (check_alignment)",
      },
      id: {
        type: "number",
        description: "Decision ID (for update)",
      },
      new_decision: {
        type: "string",
        description: "Updated decision text (for update)",
      },
      new_rationale: {
        type: "string",
        description: "Updated rationale (for update)",
      },
      new_status: {
        type: "string",
        enum: ["active", "superseded", "reconsidering"],
        description: "Updated status (for update)",
      },
      new_confidence: {
        type: "number",
        description: "Updated confidence 0-1 (for update)",
      },
      old_id: {
        type: "number",
        description: "ID of decision to supersede (for supersede)",
      },
      new_id: {
        type: "number",
        description:
          "ID of new decision that replaces old (for supersede)",
      },
    },
    required: ["action"],
  },
};

// ============================================================================
// Helpers
// ============================================================================

/** A stored decision as `list` returns it: a field longer than this tool's limits is cut there and named in `cut_fields`. */
function parseDecisionRow(row: DecisionRow) {
  const cuts = new RowCuts();
  return cuts.mark({
    ...row,
    subject: cuts.text("subject", row.subject, SUBJECT_MAX),
    decision: cuts.text("decision", row.decision, DECISION_TEXT_MAX),
    rationale: cuts.text("rationale", row.rationale, DECISION_TEXT_MAX),
    alternatives_rejected: cuts.list("alternatives_rejected", JSON.parse(row.alternatives_rejected || "[]") as string[], ALTERNATIVE_MAX),
    context_tags: cuts.list("context_tags", JSON.parse(row.context_tags || "[]") as string[], TAG_MAX),
  });
}

/** Decisions `list` returns when no limit is given. */
const LIST_DEFAULT = 20;

/** What `list` says when more decisions match than it returned. */
function listCutNote(shown: number, total: number, limit: number): string {
  const head = `Showing the ${shown} most recently updated of ${total.toLocaleString("en-US")} decisions.`;
  return limit < LIMIT_MAX
    ? `${head} Pass a limit up to ${LIMIT_MAX}, or filter_type or filter_status, to see the others.`
    : `${head} One call returns at most ${LIMIT_MAX}: narrow the list with filter_type or filter_status to see the others.`;
}

/** The ids reached from `from` by following `superseded_by`, `from` first (a ring already stored ends the walk). */
function replacementChain(raw: ReturnType<FourDADatabase["getRawDb"]>, from: number): number[] {
  const next = raw.prepare(`SELECT superseded_by FROM developer_decisions WHERE id = ?`);
  const chain = [from];
  let at = from;
  while (chain.length <= 1000) {
    const to = (next.get(at) as { superseded_by: number | null } | undefined)?.superseded_by;
    if (typeof to !== "number" || chain.includes(to)) break;
    chain.push(to);
    at = to;
  }
  return chain;
}

/** A stored status as a note says it: one this tool writes, never whatever text the column holds. */
const cleanStatus = (status: string) => (status === "superseded" || status === "reconsidering" ? status : "not one this tool writes");

// ============================================================================
// Execute
// ============================================================================

export function executeDecisionMemory(
  db: FourDADatabase,
  params: DecisionMemoryParams
): object | Promise<object> {
  const rawDb = db.getRawDb();

  switch (params.action) {
    case "record": {
      if (!params.subject || !params.decision) {
        return {
          error: "subject and decision are required for record action",
        };
      }
      // Audit 2026-12-14: confidence 7 and a 100 KB decision were stored. Refused before anything is written.
      const refused = firstProblem(
        textProblem("subject", params.subject, SUBJECT_MAX, NOT_STORED),
        textProblem("decision", params.decision, DECISION_TEXT_MAX, NOT_STORED),
        textProblem("rationale", params.rationale, DECISION_TEXT_MAX, NOT_STORED),
        listProblem("alternatives_rejected", params.alternatives_rejected, ALTERNATIVE_MAX, NOT_STORED),
        listProblem("context_tags", params.context_tags, TAG_MAX, NOT_STORED),
        confidenceProblem("confidence", params.confidence, NOT_STORED),
      );
      if (refused) return { error: refused };

      // The app's own developer_decisions table (separate write connection), or
      // the server's store when the app's schema cannot hold the row.
      const to = writerOf(db, "developer_decisions", ["decision_type", "subject", "decision", "rationale", "alternatives_rejected", "context_tags", "confidence", "status"]);
      const stmt = to.raw.prepare(
        `INSERT INTO developer_decisions
           (decision_type, subject, decision, rationale,
            alternatives_rejected, context_tags, confidence, status)
         VALUES (?, ?, ?, ?, ?, ?, ?, 'active')`
      );

      const result = stmt.run(
        params.decision_type || "tech_choice",
        params.subject,
        params.decision,
        params.rationale || null,
        JSON.stringify(params.alternatives_rejected || []),
        JSON.stringify(params.context_tags || []),
        params.confidence ?? 0.8
      );

      return {
        success: true,
        id: result.lastInsertRowid,
        message: `Decision recorded: ${params.subject}`,
        ...writeMeta(to),
      };
    }

    case "list": {
      // A whole number from 1 to 100: -1 listed everything, and 1.5 answered SQLite's "datatype mismatch".
      // 0 is the default and more than 100 is 100, said in the note (R7).
      const read = readLimit(params.limit, LIST_DEFAULT);
      if (read.error !== undefined) return { error: read.error };
      const { limit, capNote } = read;

      let where = ` FROM developer_decisions WHERE 1=1`;
      const sqlParams: (string | number)[] = [];

      if (params.filter_type) {
        where += ` AND decision_type = ?`;
        sqlParams.push(params.filter_type);
      }
      if (params.filter_status) {
        where += ` AND status = ?`;
        sqlParams.push(params.filter_status);
      }

      const rows = rawDb
        .prepare(
          `SELECT id, decision_type, subject, decision, rationale,
                  alternatives_rejected, context_tags, confidence,
                  status, superseded_by, created_at, updated_at${where} ORDER BY updated_at DESC LIMIT ?`
        )
        .all(...sqlParams, limit) as DecisionRow[];
      // A list that stops at its limit says so: 20 rows of 90 read as "these are the decisions".
      const total = rows.length < limit ? rows.length : (rawDb.prepare(`SELECT COUNT(*) AS n${where}`).get(...sqlParams) as { n: number }).n;

      // A ring stored by an older version: none of its decisions is in force, and the list says so (R9).
      const rings = supersedeRings(rawDb);

      return {
        _meta: { untrusted_text: STORED_TEXT_UNTRUSTED },
        decisions: rows.map(parseDecisionRow),
        count: rows.length,
        ...(rings.length > 0 ? { supersede_rings: rings } : {}),
        ...(total > rows.length
          ? { total, note: [capNote, listCutNote(rows.length, total, limit)].filter(Boolean).join(" ") }
          : capNote
            ? { note: `${capNote} Every decision that matches is in this answer.` }
            : {}),
      };
    }

    case "check_alignment": {
      if (!params.technology) {
        return {
          error: "technology is required for check_alignment action",
        };
      }
      // One implementation for both entry points. This action kept its own
      // copy, which ignored `pattern` and drifted from check_decision_alignment.
      return executeCheckDecisionAlignment(db, {
        technology: params.technology,
        pattern: params.pattern,
      });
    }

    case "update": {
      if (!params.id) {
        return { error: "id is required for update action" };
      }
      const refused = firstProblem(
        textProblem("new_decision", params.new_decision, DECISION_TEXT_MAX, NOT_CHANGED),
        textProblem("new_rationale", params.new_rationale, DECISION_TEXT_MAX, NOT_CHANGED),
        confidenceProblem("new_confidence", params.new_confidence, NOT_CHANGED),
      );
      if (refused) return { error: refused };

      const sets: string[] = [];
      const values: (string | number)[] = [];

      if (params.new_decision) {
        sets.push("decision = ?");
        values.push(params.new_decision);
      }
      if (params.new_rationale) {
        sets.push("rationale = ?");
        values.push(params.new_rationale);
      }
      if (params.new_status) {
        sets.push("status = ?");
        values.push(params.new_status);
        // A decision in force again is no longer replaced by another: it stayed "active, superseded
        // by 2", and superseding 2 by it then left the two pointing at each other.
        if (params.new_status === "active") sets.push("superseded_by = NULL");
      }
      if (params.new_confidence !== undefined && params.new_confidence !== null) {
        sets.push("confidence = ?");
        values.push(params.new_confidence);
      }

      if (sets.length === 0) {
        return { error: "No fields to update" };
      }

      sets.push("updated_at = datetime('now')");
      values.push(params.id);

      const updater = writerOf(db, "developer_decisions", ["id", "updated_at", ...sets.map((s) => s.split(" ")[0])]);
      const updated = updater.raw
        .prepare(
          `UPDATE developer_decisions SET ${sets.join(", ")} WHERE id = ?`
        )
        .run(...values);
      if (updated.changes === 0) {
        return { error: `No decision with id ${params.id}. Use action "list" to find ids.` };
      }

      return {
        success: true,
        message: `Decision ${params.id} updated`,
      };
    }

    case "supersede": {
      if (!params.old_id || !params.new_id) {
        return {
          error: "old_id and new_id are required for supersede action",
        };
      }
      const oldId = params.old_id;
      const newId = params.new_id;
      // Audit 2026-12-14: "Decision 4 superseded by 4" was accepted, and so were two decisions
      // superseding each other: both ended inactive, and a later check found no decision at all.
      if (oldId === newId) {
        return {
          error: `A decision cannot supersede itself: old_id and new_id are both ${oldId}. ${NOT_CHANGED} To retire decision ${oldId} with no replacement, use action "update" with new_status "superseded"; to replace it, record the new decision and pass its id as new_id.`,
        };
      }

      const exists = (id: number) =>
        rawDb.prepare(`SELECT 1 FROM developer_decisions WHERE id = ?`).get(id) !== undefined;
      const missing = [oldId, newId].filter((id) => !exists(id));
      if (missing.length > 0) {
        return { error: `No decision with id ${missing.join(" or ")}. Use action "list" to find ids.` };
      }
      const chain = replacementChain(rawDb, newId);
      const at = chain.indexOf(oldId);
      if (at > 0) {
        const between = chain.slice(1, at);
        return {
          error:
            `Decision ${newId} is itself superseded by decision ${oldId}${between.length > 0 ? ` (through ${between.join(", ")})` : ""}, so superseding ${oldId} by ${newId} would leave each replaced by the other and none of them in force. ${NOT_CHANGED} ` +
            `To go back to decision ${newId}, set it active first (action "update", id ${newId}, new_status "active"), then supersede ${oldId} by it.`,
        };
      }
      const replacement = rawDb.prepare(`SELECT status FROM developer_decisions WHERE id = ?`).get(newId) as { status: string } | undefined;

      writerOf(db, "developer_decisions", ["id", "status", "superseded_by", "updated_at"]).raw
        .prepare(
          `UPDATE developer_decisions
           SET status = 'superseded',
               superseded_by = ?,
               updated_at = datetime('now')
           WHERE id = ?`
        )
        .run(newId, oldId);

      return {
        success: true,
        message: `Decision ${oldId} superseded by ${newId}`,
        ...(replacement && replacement.status !== "active"
          ? { note: `Decision ${newId} is not active (its status is ${cleanStatus(replacement.status)}), so no active decision replaces ${oldId}.` }
          : {}),
      };
    }

    default:
      return { error: `Unknown action: ${params.action}` };
  }
}
