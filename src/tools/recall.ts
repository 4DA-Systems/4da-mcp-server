// SPDX-License-Identifier: Apache-2.0
/**
 * Ranked lexical recall for small local knowledge tables.
 *
 * This is not embedding search. It is a deterministic bridge that searches
 * all meaningful text fields and ranks matches until decision/memory
 * embeddings get their own schema and vec index.
 */

import { foldText, isAmbiguousShort, namesInProse, shortNameIn, shortWordsOf } from "./technology-names.js";

export interface RecallField<T> {
  name: string;
  weight: number;
  value: (row: T) => unknown;
}

export interface RankedRecall<T> {
  row: T;
  score: number;
  matched_fields: string[];
}

const STOP_WORDS = new Set([
  "about",
  "after",
  "again",
  "against",
  "before",
  "between",
  "from",
  "into",
  "should",
  "that",
  "their",
  "there",
  "this",
  "with",
  "would",
]);

const TERM_ALIASES: Record<string, string[]> = {
  auth: ["authentication", "authorization", "jwt", "oauth"],
  authentication: ["auth"],
  authorization: ["auth", "authz"],
  authz: ["authorization"],
};

/**
 * The spellings of one technology, each an alias of the others (audit 2026-12-14, M3: "golang" and
 * "k8s" reached no decision about Go or Kubernetes, and the js, ts and py entries were dead, since a
 * token under three characters was dropped before its alias was looked up).
 */
const NAME_GROUPS: string[][] = [
  ["go", "golang"],
  ["postgres", "postgresql", "pg"],
  ["kubernetes", "k8s"],
  ["javascript", "js"],
  ["typescript", "ts"],
  ["python", "py"],
  ["sqlite", "sqlite3"],
  ["node", "nodejs"],
  ["c#", "csharp"],
  ["c++", "cpp"],
  ["f#", "fsharp"],
  ["d", "dlang"],
  ["r", "rlang"],
  ["mongodb", "mongo"],
  ["vue", "vuejs"],
  ["react", "reactjs"],
  ["next", "nextjs"],
];
for (const group of NAME_GROUPS) {
  for (const name of group) TERM_ALIASES[name] = group.filter((other) => other !== name);
}

/** The other spellings of a folded token ("golang" for "go"); none for a token that has no alias. */
export function termAliases(token: string): string[] {
  // An own property only: "constructor" or "__proto__" in a task read Object.prototype members (round 7, C8).
  return Object.hasOwn(TERM_ALIASES, token) ? TERM_ALIASES[token] : [];
}

export function normalizeRecallText(input: unknown): string {
  return foldText(input);
}

interface QueryTerms {
  /** Tokens of three characters or more and their aliases: found as a whole word of a text, or inside one. */
  long: string[];
  /** Names of one or two characters ("go", "c", "qt", "js"): found only where a text names them (shortNameIn). */
  short: string[];
}

/**
 * The terms a query is matched by. A token of one or two characters was dropped: it is now a name
 * when it is the whole query ("Go", "R", "Qt"), and inside a longer query when the query uses it as
 * one: a word or letter ("go", "c") where the prose says so (namesInProse: "rewrite the service in
 * Go", never "go ahead"), any other ("qt", "pg") where it stands as a word of its own, so the "ts"
 * of "index.ts" and the "js" of "Node.js" are no names.
 */
function queryTerms(query: string): QueryTerms {
  const long = new Set<string>();
  const short = new Set<string>();
  const add = (term: string) => (term.length < 3 ? short : long).add(term);
  const tokens = [...new Set(normalizeRecallText(query).split(" "))];
  const text = String(query ?? "");
  let words: Set<string> | null = null;

  for (const token of tokens) {
    if (token.length >= 3) {
      if (STOP_WORDS.has(token)) continue;
    } else {
      if (!/[a-z]/.test(token)) continue;
      if (tokens.length > 1) {
        words ??= shortWordsOf(text);
        if (!words.has(token) || (isAmbiguousShort(token) && !namesInProse(text, token))) continue;
      }
    }
    add(token);
    for (const alias of termAliases(token)) add(alias);
  }

  return { long: [...long], short: [...short] };
}

/** The terms of three characters or more a query is matched by, with their aliases. */
export function recallTerms(query: string): string[] {
  return queryTerms(query).long;
}

export function matchesRecallQuery(text: unknown, query: string): boolean {
  return scoreRecallText(text, query) > 0;
}

export function rankRowsByRecall<T>(
  rows: T[],
  query: string,
  fields: RecallField<T>[],
  limit: number,
): RankedRecall<T>[] {
  const scoreText = createRelevanceScorer(query);
  const ranked = rows
    .map((row) => {
      let score = 0;
      const matched = new Set<string>();

      for (const field of fields) {
        const fieldScore = scoreText(safeValue(field, row));
        if (fieldScore > 0) {
          score += fieldScore * field.weight;
          matched.add(field.name);
        }
      }

      return { row, score, matched_fields: [...matched] };
    })
    .filter((item) => item.score > 0)
    .sort((a, b) => b.score - a.score);

  return ranked.slice(0, Math.max(1, limit));
}

function safeValue<T>(field: RecallField<T>, row: T): unknown {
  try {
    return field.value(row);
  } catch {
    return "";
  }
}

/**
 * Build a reusable relevance scorer for a single query. The query's normalized
 * phrase and alias-expanded terms are computed ONCE, so callers that score many
 * texts against the same query (ranking 300+ rows x 5 fields, or filtering a
 * briefing's advisories/windows/news) do not re-tokenize the query per text.
 *
 * Exported so every relevance check in the server shares one alias-aware scorer
 * instead of re-implementing substring matching (which silently drops aliases
 * like auth -> jwt).
 */
export function createRelevanceScorer(query: string): (text: unknown) => number {
  const phrase = normalizeRecallText(query);
  const hasPhrase = phrase.length >= 3;
  const { long: terms, short: names } = queryTerms(query);

  return (text: unknown): number => {
    if (!hasPhrase && terms.length === 0 && names.length === 0) return 0;

    const haystack = normalizeRecallText(text);
    if (!haystack) return 0;

    let score = 0;
    if (hasPhrase && haystack.includes(phrase)) {
      score += 4;
    }

    const haystackTerms = new Set(haystack.split(" "));
    for (const term of terms) {
      if (haystackTerms.has(term)) {
        score += 2;
      } else if (haystack.includes(term)) {
        score += 1;
      }
    }

    // A short name scores as a whole word does, and only where the text names it: "go" is in no
    // part of "Google" or "category", and "Go back to monthly releases" names no language.
    if (names.length > 0) {
      const original = Array.isArray(text) ? text.join("\n") : String(text);
      const words = shortWordsOf(original);
      for (const name of names) {
        if (shortNameIn(original, name, words)) score += 2;
      }
    }

    return score;
  };
}

function scoreRecallText(text: unknown, query: string): number {
  return createRelevanceScorer(query)(text);
}
