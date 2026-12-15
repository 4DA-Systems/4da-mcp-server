// SPDX-License-Identifier: Apache-2.0
/**
 * The bounds on what decision_memory and agent_memory store, read and return.
 *
 * Audit 2026-12-14 (memory tools): a decision of 100 KB was stored and `list` returned it whole
 * (204,693 B for one row); `confidence` 2.5, -1 and 7 were stored; `limit: -1` listed everything,
 * `limit: 1.5` answered SQLite's "datatype mismatch", and 5,000 tags reached SQLite as one
 * expression ("Expression tree is too large"). Only agent_memory's content was bounded (10 KB).
 *
 * Every input that is stored, or that sizes a query, has a limit here. A value over
 * it is refused with the field, its size and the limit, the answer says that nothing was stored
 * (or changed, or read), and nothing of the value is repeated. The number of rows a call returns
 * is the caller's `limit` and has no cap (readLimit). A row written before the limits
 * (or by another writer of the table: the 4DA app has its own) is returned cut at the same limits,
 * with the fields that were cut named beside it (`cut_fields`).
 *
 * A limit in characters counts Unicode code points (tool-args.ts characterCount), in the check, in
 * the count an answer states and in a cut: review 2026-12-15, R12.
 */

import { characterCount, longerThan } from "../tool-args.js";

/** A subject line (a decision's, a memory's). */
export const SUBJECT_MAX = 300;
/** A decision, and its rationale. */
export const DECISION_TEXT_MAX = 4_000;
/** Entries in a list: rejected alternatives, tags. */
export const LIST_ENTRIES_MAX = 30;
/** One rejected alternative. */
export const ALTERNATIVE_MAX = 300;
/** One tag. */
export const TAG_MAX = 100;
/** A session id, an agent type, a memory type. */
export const IDENTIFIER_MAX = 200;
/** A memory's content cut on the way out (the store refuses more than 10 KB, which is never more characters than this). */
export const CONTENT_MAX = 10 * 1024;
export const NOT_STORED = "Nothing was stored.";
export const NOT_CHANGED = "Nothing was changed.";
export const NOT_READ = "Nothing was read.";

const count = (n: number) => n.toLocaleString("en-US");

/** Why the text `name` is refused (no text, or longer than `max`); null when it fits or was not given. */
export function textProblem(name: string, value: unknown, max: number, outcome: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") return `"${name}" must be a string. ${outcome}`;
  if (!longerThan(value, max)) return null;
  return `"${name}" is ${count(characterCount(value))} characters long; the limit is ${count(max)}. ${outcome}`;
}

/** Why the list `name` is refused (no list, too many entries, an entry that is no text or longer than `maxChars`); null when it fits or was not given. */
export function listProblem(name: string, value: unknown, maxChars: number, outcome: string): string | null {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value)) return `"${name}" must be an array of strings. ${outcome}`;
  if (value.length > LIST_ENTRIES_MAX) return `"${name}" has ${count(value.length)} entries; the limit is ${LIST_ENTRIES_MAX}. ${outcome}`;
  for (let i = 0; i < value.length; i++) {
    const entry: unknown = value[i];
    if (typeof entry !== "string") return `Every "${name}" entry must be a string; entry ${i} is not. ${outcome}`;
    if (longerThan(entry, maxChars)) return `"${name}" entry ${i} is ${count(characterCount(entry))} characters long; the limit is ${count(maxChars)}. ${outcome}`;
  }
  return null;
}

/** A number is said as it is; anything else only by its type (a value may be a secret). */
const got = (value: unknown) => (typeof value === "number" ? String(value) : `a ${typeof value}`);

/** Why a confidence is refused: it is a number from 0 to 1, as the schema has always said. */
export function confidenceProblem(name: string, value: unknown, outcome: string): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value === "number" && Number.isFinite(value) && value >= 0 && value <= 1) return null;
  return `"${name}" must be a number from 0 to 1; got ${got(value)}. ${outcome}`;
}

/** A `limit` as a call uses it. */
export type LimitRead = { limit: number; error?: undefined } | { error: string };

/**
 * The rows one call returns, from its `limit`. Left out or 0 is the caller's default, and any
 * other whole number is honoured as asked, as 6.7.1 did. There is no paging, so a cap on the
 * number of rows made every row past it unreachable: the first versions of these bounds refused a
 * limit over 100, then read it as 100, and 11,160 of 11,260 decisions could no longer be listed
 * (bench/env/concurrency.mjs, 2026-12-14). What an answer weighs is bounded per row instead
 * (RowCuts). A number too large for SQLite to read as an integer asks for all of them, and is
 * passed as the largest whole number it reads. What no reading can serve is still refused: a
 * negative number listed everything, a fraction answered SQLite's "datatype mismatch", and
 * anything that is no number.
 */
export function readLimit(value: unknown, fallback: number): LimitRead {
  if (value === undefined || value === null || value === 0) return { limit: fallback };
  if (typeof value === "number" && Number.isInteger(value) && value >= 1) return { limit: Math.min(value, Number.MAX_SAFE_INTEGER) };
  return { error: `"limit" must be a whole number, 0 or more; got ${got(value)}. Leave it out, or pass 0, for the default (${fallback}). ${NOT_READ}` };
}

/** The first problem among several checks, or null. */
export function firstProblem(...problems: Array<string | null>): string | null {
  return problems.find((p) => p !== null) ?? null;
}

/** Collects what was cut from one stored row on its way out. */
export class RowCuts {
  readonly fields: string[] = [];

  /** A stored text, cut at `max` characters when it is longer (anything else is returned as it is). */
  text<T>(name: string, value: T, max: number): T | string {
    if (typeof value !== "string" || !longerThan(value, max)) return value;
    this.fields.push(`${name}: ${count(characterCount(value))} characters stored, the first ${count(max)} shown`);
    return cutAt(value, max);
  }

  /** A stored list of texts, cut at LIST_ENTRIES_MAX entries of `maxChars` characters each. */
  list<T>(name: string, value: T, maxChars: number): T | string[] {
    if (!Array.isArray(value)) return value;
    const kept = value.length > LIST_ENTRIES_MAX ? value.slice(0, LIST_ENTRIES_MAX) : value;
    const long = kept.filter((entry): entry is string => typeof entry === "string" && longerThan(entry, maxChars));
    if (kept === value && long.length === 0) return value;
    if (kept !== value) this.fields.push(`${name}: ${count(value.length)} entries stored, the first ${LIST_ENTRIES_MAX} shown`);
    if (long.length === 1) this.fields.push(`${name}: an entry of ${count(characterCount(long[0]))} characters, the first ${count(maxChars)} shown`);
    if (long.length > 1) this.fields.push(`${name}: ${long.length} entries longer than ${count(maxChars)} characters, the first ${count(maxChars)} of each shown`);
    return kept.map((entry: unknown) => (typeof entry === "string" && longerThan(entry, maxChars) ? cutAt(entry, maxChars) : entry)) as string[];
  }

  /** `row` with `cut_fields` beside it when anything was cut. */
  mark<R extends object>(row: R): R | (R & { cut_fields: string[] }) {
    return this.fields.length > 0 ? { ...row, cut_fields: this.fields } : row;
  }
}

/** The first `max` characters (code points: never half of a surrogate pair), marked as cut. */
function cutAt(text: string, max: number): string {
  let end = 0;
  for (let shown = 0; shown < max && end < text.length; shown++) {
    const unit = text.charCodeAt(end);
    const next = text.charCodeAt(end + 1);
    end += unit >= 0xd800 && unit <= 0xdbff && next >= 0xdc00 && next <= 0xdfff ? 2 : 1;
  }
  return `${text.slice(0, end)} [cut]`;
}
