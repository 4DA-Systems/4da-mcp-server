// SPDX-License-Identifier: Apache-2.0
/**
 * check_decision_alignment tool
 *
 * The key tool AI agents call BEFORE suggesting major changes.
 * Checks if a technology or pattern aligns with the developer's active decisions.
 * Returns alignment status, relevant decisions, and any conflicts.
 *
 * Retrieval of "relevant decisions" is lexical by default and OPTIONALLY hybrid
 * (semantic) when an embedding provider is configured — so a decision that is a
 * paraphrase of the proposal surfaces even with no shared words. Hard conflict
 * detection ("X was explicitly rejected") stays lexical/alias-aware so semantic
 * similarity can never fabricate a grounded conflict; paraphrase risks are
 * reported separately as `possible_conflicts`.
 */

import type { FourDADatabase } from "../db.js";
import { rejectsAsked } from "./decision-name-match.js";
import { matchesRecallQuery, termAliases } from "./recall.js";
import { taskNamesTechnology, taskText } from "./technology-names.js";
import { getEmbeddingConfig } from "../embeddings.js";
import {
  rankDecisionsLexical,
  hybridDecisionRecall,
  POSSIBLE_CONFLICT_THRESHOLD,
} from "./decision-recall.js";
import { maxOf } from "../array-utils.js";
import { supersedeRings, type SupersedeRing } from "./decision-rings.js";
import { ALTERNATIVE_MAX, DECISION_TEXT_MAX, LIST_ENTRIES_MAX, RowCuts, SUBJECT_MAX } from "./memory-input-bounds.js";

// ============================================================================
// Types
// ============================================================================

export interface CheckDecisionAlignmentParams {
  technology: string;
  pattern?: string;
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

interface RelevantDecision {
  id: number;
  subject: string;
  decision: string;
  rationale: string | null;
  confidence: number;
  relationship: "aligned" | "conflict" | "related";
  /** The fields of the stored row that are longer than this server's limits and were cut here. */
  cut_fields?: string[];
}

interface DecisionConflict {
  decision_id: number;
  subject: string;
  reason: string;
}

interface PossibleConflict {
  decision_id: number;
  subject: string;
  similarity: number;
  reason: string;
}

interface AlignmentResult {
  aligned: boolean;
  technology: string;
  relevant_decisions: RelevantDecision[];
  conflicts: DecisionConflict[];
  /** Paraphrase risks: semantically close to a rejected alternative, not grounded. */
  possible_conflicts: PossibleConflict[];
  confidence: number;
  recommendation: string;
  recall_mode: "hybrid" | "ranked_lexical";
  /** Said when text that names a private package was kept from the embedding provider. */
  semantic_note?: string;
  /** Decisions that mention the technology and supersede each other, so that none of them is in force. */
  not_in_force?: SupersedeRing[];
  /** Set when the recorded decisions could not be read: what could not be read, and why. The answer is then NOT CHECKED. */
  not_checked?: string;
}

// ============================================================================
// Tool Definition
// ============================================================================

export const checkDecisionAlignmentTool = {
  name: "check_decision_alignment",
  description:
    "Check if a technology or pattern aligns with the developer's active decisions. Call BEFORE suggesting major tech changes. Returns alignment status, relevant decisions, and any conflicts. Pass the name itself (\"Go\", \"pg\", \"Kubernetes\"): a name of one or two characters is matched as a whole word, and common spellings reach the same decision (golang and Go; pg, postgres and PostgreSQL; k8s and Kubernetes; js and JavaScript). Inside a longer text, a word that is also English or a single letter (go, C, R) is read as a technology only where the text uses it as one (\"rewrite the service in Go\", not \"go ahead\"): best effort, so ask for the name when it matters. Matching is by words, not meaning: read each conflict's reason before acting on it.",
  inputSchema: {
    type: "object" as const,
    properties: {
      technology: {
        type: "string",
        description:
          "Technology name to check (e.g., 'postgresql', 'redis', 'Go')",
      },
      pattern: {
        type: "string",
        description:
          "Architecture pattern to check (e.g., 'microservices', 'event-driven')",
      },
    },
    required: ["technology"],
  },
};

// ============================================================================
// Helpers
// ============================================================================

/** Load active decisions (unranked); ranking/retrieval is layered on top. */
function loadActiveDecisions(
  rawDb: ReturnType<FourDADatabase["getRawDb"]>,
): DecisionRow[] {
  return rawDb
    .prepare(
      `SELECT id, decision_type, subject, decision, rationale,
              alternatives_rejected, context_tags, confidence,
              status, superseded_by, created_at, updated_at
       FROM developer_decisions
       WHERE status = 'active'
       ORDER BY updated_at DESC
       LIMIT 500`,
    )
    .all() as DecisionRow[];
}

/** The active decisions, or what could not be read and why. */
type ActiveDecisions = { rows: DecisionRow[]; unread: null } | { rows: null; unread: string };

/**
 * The active decisions. A read that fails (the desktop app's database without developer_decisions,
 * or without a column this check reads) is said, never taken as "no decisions": the check answered
 * "Proceed" over it, and what_should_i_know safe_to_delegate (audit 2026-12-20, F-MEM-3).
 */
function readActiveDecisions(db: FourDADatabase): ActiveDecisions {
  try {
    return { rows: loadActiveDecisions(db.getRawDb()), unread: null };
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    return { rows: null, unread: `${db.isReadOnly ? "the desktop app's" : "this server's"} recorded decisions (developer_decisions) could not be read (${detail})` };
  }
}

/** What a briefing says when the recorded decisions could not be read (what_should_i_know; F-MEM-3). */
export const decisionsNotCheckedLine = (unread: string): string =>
  `NOT CHECKED: ${unread}, so this briefing cannot say whether the task goes against a recorded decision.`;

/**
 * The answer when the recorded decisions could not be read: NOT CHECKED, never aligned and never
 * "proceed", in the words this check uses for a technology it cannot judge (withRings).
 */
function decisionsNotChecked(db: FourDADatabase, technology: string, unread: string): AlignmentResult {
  // Where a decision recorded now went (db.writerFor): the app's table, or with none the server's own store.
  const app = !db.isReadOnly
    ? ""
    : db.hasTable("developer_decisions")
      ? " This version of the 4DA app's database lacks what this check reads: update the app."
      : " This version of the 4DA app's database has no table for decisions: one recorded through this server is kept in the server's own store, which this check does not read.";
  return {
    aligned: false,
    technology,
    relevant_decisions: [],
    conflicts: [],
    possible_conflicts: [],
    confidence: 0,
    recommendation: `NOT CHECKED: ${unread}, so this check cannot say whether '${technology}' was decided against. This is not a go-ahead: ask the developer before relying on it.${app}`,
    recall_mode: "ranked_lexical",
    not_checked: unread,
  };
}

function parseAlts(row: DecisionRow): string[] {
  try {
    return JSON.parse(row.alternatives_rejected || "[]") as string[];
  } catch {
    return [];
  }
}

/**
 * Classify a decision row's relationship to the queried technology. Hard
 * conflicts require a literal/alias-aware match against rejected alternatives.
 */
function classifyRelationship(
  row: DecisionRow,
  tech: string,
): "aligned" | "conflict" | "related" {
  // As written, not in lower case: in a sentence the capital is what tells the language from the
  // verb ("rewrite the service in Go"); the matcher folds case itself (audit 2026-12-14, M3).
  // If the technology appears in rejected alternatives, it's a conflict
  const isRejected = parseAlts(row).some((alt) => rejectsAsked(alt, tech));
  if (isRejected) {
    return "conflict";
  }

  // If the technology matches the decision subject, it's aligned
  if (
    matchesRecallQuery(row.subject, tech) ||
    matchesRecallQuery(row.decision, tech)
  ) {
    return "aligned";
  }

  // Otherwise it's tangentially related
  return "related";
}

/**
 * The texts of a stored decision as an answer repeats them: cut at the limits decision_memory
 * stores under, with the cut fields named. A row written by 6.7.1 or by the 4DA app can be any
 * size, and only `list` cut it: a check that matched one row with a 100 KB decision answered
 * 932,668 B, and the briefing repeated the row in two places (review 2026-12-15, R8). The row is
 * matched whole; only what is returned is cut.
 */
function shownDecision(row: DecisionRow): { subject: string; decision: string; rationale: string | null; cut_fields: string[] } {
  const cuts = new RowCuts();
  return {
    subject: cuts.text("subject", row.subject, SUBJECT_MAX),
    decision: cuts.text("decision", row.decision, DECISION_TEXT_MAX),
    rationale: cuts.text("rationale", row.rationale, DECISION_TEXT_MAX),
    cut_fields: cuts.fields,
  };
}

/** One rejected alternative as an answer repeats it. */
const shownAlternative = (alt: string): string => new RowCuts().text("alternative", alt, ALTERNATIVE_MAX);

/** The sentence a conflict gives for one rejected alternative of a decision. */
function rejectedReason(rejected: string, row: DecisionRow): string {
  const shown = shownDecision(row);
  return `'${shownAlternative(rejected)}' was rejected in favor of '${shown.decision}' (rationale: ${shown.rationale || "none"})`;
}

/**
 * The rejected alternatives of active decisions that a task's prose names: "Rewrite the billing
 * service in Go" beside a decision that rejected Go, "Port the dashboard to Vue 3 and deploy on AWS
 * Lambda" beside two (audit 2026-12-14, M3: what_should_i_know asked the decisions about package
 * names only, so both tasks answered decision_conflicts: [] and, on a ready scan, safe_to_delegate).
 *
 * Read on this machine from the text (taskNamesTechnology), never ranked by an embedding. Best
 * effort, and it leans to silence: an alternative of more than three words is a sentence, not a
 * name, and "go ahead", "plan C" and "express the config" name nothing. `dismissed` says which
 * names the caller ruled out (not_packages).
 */
export function taskNamedAlternatives(
  db: FourDADatabase,
  task: string,
  dismissed: (name: string) => boolean = () => false,
): Array<{ technology: string; decision_id: number; reason: string }> & { unread?: string } {
  const read = readActiveDecisions(db);
  // Decisions that could not be read: nothing found, and the caller is told why (F-MEM-3).
  if (read.rows === null) return Object.assign([], { unread: read.unread });
  const rows = read.rows;
  const text = taskText(task);
  const out: Array<{ technology: string; decision_id: number; reason: string }> = [];
  for (const row of rows) {
    for (const alt of parseAlts(row)) {
      if (typeof alt !== "string" || dismissed(alt) || !taskNamesTechnology(text, alt, termAliases)) continue;
      if (out.some((c) => c.decision_id === row.id && c.technology.toLowerCase() === alt.toLowerCase())) continue;
      out.push({ technology: alt, decision_id: row.id, reason: rejectedReason(alt, row) });
    }
  }
  return out;
}

/** Build a human-readable recommendation string. */
function buildRecommendation(
  technology: string,
  conflicts: DecisionConflict[],
  relevantCount: number,
  possibleCount: number,
): string {
  if (conflicts.length > 0) {
    const first = conflicts[0];
    return (
      `CONFLICT: ${technology} was explicitly rejected. ` +
      `Active decision: '${first.subject}' — ${first.reason}`
    );
  }

  if (possibleCount > 0) {
    return (
      `No explicit conflict, but ${possibleCount} prior decision(s) are semantically ` +
      `close to '${technology}' and rejected alternatives — review before proceeding.`
    );
  }

  if (relevantCount === 0) {
    return `No existing decisions found for '${technology}'. No conflicts detected — proceed with caution.`;
  }
  return `No conflicts found. Proceed with ${technology}.`;
}

/**
 * Classify the retrieved decisions into aligned/conflict/related, derive hard and
 * possible (paraphrase) conflicts, and assemble the alignment result. Shared by
 * the lexical and hybrid retrieval paths.
 */
function assembleAlignment(
  params: CheckDecisionAlignmentParams,
  rows: DecisionRow[],
  semanticById: Map<number, number>,
  recallMode: "hybrid" | "ranked_lexical",
): AlignmentResult {
  const { technology, pattern } = params;

  const relevantDecisions: RelevantDecision[] = [];
  const conflicts: DecisionConflict[] = [];

  for (const row of rows) {
    const relationship = classifyRelationship(row, technology);

    const shown = shownDecision(row);
    relevantDecisions.push({
      id: row.id,
      subject: shown.subject,
      decision: shown.decision,
      rationale: shown.rationale,
      confidence: row.confidence,
      relationship,
      ...(shown.cut_fields.length > 0 ? { cut_fields: shown.cut_fields } : {}),
    });

    if (relationship === "conflict") {
      const rejectedAlt = parseAlts(row).find((alt) => rejectsAsked(alt, technology));
      conflicts.push({
        decision_id: row.id,
        subject: shown.subject,
        reason: rejectedReason(rejectedAlt || technology, row),
      });
    }
  }

  // Pattern rejected-alternative check (if a pattern was supplied separately).
  if (pattern) {
    for (const row of rows) {
      const patternRejected = parseAlts(row).some((alt) => rejectsAsked(alt, pattern));
      if (patternRejected && !conflicts.some((c) => c.decision_id === row.id)) {
        const shown = shownDecision(row);
        conflicts.push({
          decision_id: row.id,
          subject: shown.subject,
          reason: `Pattern '${pattern}' was rejected in favor of '${shown.decision}' (rationale: ${shown.rationale || "none"})`,
        });
        const existing = relevantDecisions.find((d) => d.id === row.id);
        if (existing && existing.relationship !== "conflict") {
          existing.relationship = "conflict";
        }
      }
    }
  }

  // Possible (paraphrase) conflicts: semantically close to a decision that rejected
  // alternatives, but NOT a literal match. Advisory only — never flips `aligned`.
  const possibleConflicts: PossibleConflict[] = [];
  for (const row of rows) {
    const sim = semanticById.get(row.id) ?? 0;
    if (sim < POSSIBLE_CONFLICT_THRESHOLD) continue;
    const alts = parseAlts(row);
    if (alts.length === 0) continue;
    if (conflicts.some((c) => c.decision_id === row.id)) continue;
    const named = alts.slice(0, LIST_ENTRIES_MAX).map((alt) => shownAlternative(String(alt)));
    possibleConflicts.push({
      decision_id: row.id,
      subject: shownDecision(row).subject,
      similarity: Math.round(sim * 1000) / 1000,
      reason: `'${technology}' is semantically close (${Math.round(sim * 100)}%) to a decision that rejected: ${named.join(", ")}${alts.length > named.length ? `, and ${alts.length - named.length} more` : ""}. Review before proceeding.`,
    });
  }

  const maxConfidence =
    relevantDecisions.length > 0
      ? maxOf(relevantDecisions.map((d) => d.confidence))
      : 0.5;

  return {
    aligned: conflicts.length === 0,
    technology,
    relevant_decisions: relevantDecisions,
    conflicts,
    possible_conflicts: possibleConflicts,
    confidence: maxConfidence,
    recommendation: buildRecommendation(
      technology,
      conflicts,
      relevantDecisions.length,
      possibleConflicts.length,
    ),
    recall_mode: recallMode,
  };
}

/**
 * The rings of decisions superseding each other (decision-rings.ts) in which a decision mentions
 * the technology, or rejected the pattern. Their decisions are not active, so the check above never
 * read them: without this it answers "No existing decisions found" for a technology two recorded
 * decisions are about (review 2026-12-15, R9).
 */
function ringsMentioning(rawDb: ReturnType<FourDADatabase["getRawDb"]>, params: CheckDecisionAlignmentParams): SupersedeRing[] {
  const rings = supersedeRings(rawDb);
  if (rings.length === 0) return [];
  const read = rawDb.prepare(
    `SELECT id, decision_type, subject, decision, rationale, alternatives_rejected, context_tags, confidence,
            status, superseded_by, created_at, updated_at
     FROM developer_decisions WHERE id = ?`,
  );
  const mentions = (id: number): boolean => {
    const row = read.get(id) as DecisionRow | undefined;
    if (!row) return false;
    const alts = parseAlts(row).filter((alt): alt is string => typeof alt === "string");
    return (
      alts.some((alt) => matchesRecallQuery(alt, params.technology) || (params.pattern ? matchesRecallQuery(alt, params.pattern) : false)) ||
      matchesRecallQuery(row.subject, params.technology) ||
      matchesRecallQuery(row.decision, params.technology)
    );
  };
  return rings.filter((ring) => ring.decision_ids.slice(0, 50).some(mentions));
}

/** The answer, with what it must say when decisions about the technology are in a ring. */
function withRings(result: AlignmentResult, rawDb: ReturnType<FourDADatabase["getRawDb"]>, params: CheckDecisionAlignmentParams): AlignmentResult {
  let rings: SupersedeRing[];
  try {
    rings = ringsMentioning(rawDb, params);
  } catch {
    return result;
  }
  if (rings.length === 0) return result;
  const notes = rings.map((ring) => ring.note).join(" ");
  const found = result.conflicts.length > 0 || result.possible_conflicts.length > 0 || result.relevant_decisions.length > 0;
  return {
    ...result,
    not_in_force: rings,
    recommendation: found
      ? `${result.recommendation} NOT IN FORCE: a recorded decision that mentions '${params.technology}' is not counted above. ${notes}`
      : `NOT IN FORCE: no active decision mentions '${params.technology}', but a recorded decision that is not in force does, so this check cannot say whether it was decided against. ${notes} Then check again.`,
  };
}

// ============================================================================
// Execute
// ============================================================================

export function executeCheckDecisionAlignment(
  db: FourDADatabase,
  params: CheckDecisionAlignmentParams,
  options: { lexicalOnly?: boolean } = {},
): AlignmentResult | Promise<AlignmentResult> {
  const rawDb = db.getRawDb();

  const read = readActiveDecisions(db);
  if (read.rows === null) return decisionsNotChecked(db, params.technology, read.unread);
  const candidates = read.rows;

  const query = [params.technology, params.pattern].filter(Boolean).join(" ");
  // lexicalOnly: what_should_i_know's decision-conflict check, which sends no task text for embedding (C1).
  const config = options.lexicalOnly ? null : getEmbeddingConfig();
  // With a pattern, each part is ranked by itself as well: joined, a name of one or two letters is
  // one word of a longer text, read as a name only where that text says so ("the worker go" names none).
  const alone = params.pattern ? [params.technology, params.pattern].flatMap((part) => rankDecisionsLexical(candidates, part, 50)) : [];
  const withParts = (rows: DecisionRow[]): DecisionRow[] => {
    const seen = new Set(rows.map((row) => row.id));
    const more = alone.filter((row) => !seen.has(row.id) && seen.add(row.id));
    return more.length > 0 ? [...rows, ...more] : rows;
  };

  // No provider -> synchronous lexical retrieval (classic behaviour).
  if (!config) {
    const rows = withParts(rankDecisionsLexical(candidates, query, 50));
    return withRings(assembleAlignment(params, rows, new Map(), "ranked_lexical"), rawDb, params);
  }

  // Provider configured -> hybrid retrieval (returns a Promise; dispatch awaits).
  return hybridDecisionRecall(db, query, candidates, 50, config).then(
    ({ ranked, semanticById, recall_mode, semantic_note }) => ({
      ...withRings(assembleAlignment(params, withParts(ranked), semanticById, recall_mode), rawDb, params),
      ...(semantic_note ? { semantic_note } : {}),
    }),
  );
}
