// SPDX-License-Identifier: Apache-2.0
/**
 * Breaking changes that live in string literals: route and pattern syntax.
 *
 * Symbol matching cannot see these. axum 0.8 changed path parameters from
 * `/:single` and `/*many` to `/{single}` and `/{*many}`; a project's code
 * imports `Router`, and the old syntax sits only in strings like
 * `.route("/users/:id", ...)`. express 5 (path-to-regexp 8) and react-router
 * changed route syntax the same way.
 *
 * So: take the backticked syntax fragments on the "from" side of a breaking
 * entry ("changed from `/:single` ... to `/{single}`"), turn each into a shape
 * (identifiers become placeholders, punctuation stays literal: `/:\w+`), and
 * look for that shape inside string literals of the files that import the
 * package. Only fragments that are mostly syntax qualify; a code path like
 * `Router::route` or `res.json()` is symbol matching's job.
 */

import path from "node:path";

import type { ReportSection } from "./upgrade-impact-report.js";
import { projectReadFile, projectStat } from "../project-fs.js";
import { between } from "../text-runs.js";

/** Punctuation that makes a fragment syntax rather than a name. */
const SYNTAX_CHARS = /[/:*{}?$%@#<>]/g;
const WORD = /[A-Za-z_][\w-]*/g;
/** WORD, with a Rust raw identifier (`r#type`) read as one token. */
const WORD_OR_RAW = /r#[A-Za-z_]\w*|[A-Za-z_][\w-]*/g;

/**
 * The part of an entry that names the OLD syntax. "from X to Y" -> X;
 * "... instead of X" -> X; otherwise the text before the replacement is named
 * (";", "use", "instead", "in favour of", "replaced by/with", "->", "now").
 * Before 6.2.5 the whole entry was read when it had no "from ... to", so
 * thiserror 2's "`{r#type}` ... is no longer accepted; simply use ... `{type}`"
 * took the new `{type}` for the old syntax and flagged every `{name}` format
 * string in the project (audit 2026-10-12, B-7).
 */
function oldSide(text: string): string {
  const fromTo = between(text, /\bfrom\b/i, /\bto\b/gi);
  if (fromTo !== undefined) return fromTo;
  const insteadOf = /\binstead of\b([\s\S]*)$/i.exec(text);
  if (insteadOf) return insteadOf[1];
  const cut = /;|\binstead\b|\buse\b|\bin favou?r of\b|\breplaced? (?:by|with)\b|->|→|\bnow\b/i.exec(text);
  return cut ? text.slice(0, cut.index) : text;
}
const MAX_FILES = 300;
const MAX_FILE_BYTES = 512 * 1024;
const MAX_HITS_PER_ENTRY = 5;
/** Entries and literals compared per call: the comparison is entries x literals, and the report shows a few hundred entries at most. */
const MAX_CANDIDATE_ENTRIES = 400;
const MAX_LITERALS = 20_000;
/** Comparisons between hand-backs to the event loop, so a large project never holds it. */
const YIELD_EVERY = 20_000;

export interface LiteralHit {
  file: string;
  line: number;
  literal: string;
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Shapes of the syntax an entry says is going away. Only the text before
 * " to " when the entry reads "from X to Y", so the new syntax (which a
 * migrated project already uses) is never reported as needing a change.
 */
export function oldSyntaxShapes(entryText: string): RegExp[] {
  const scope = oldSide(entryText);
  const shapes: RegExp[] = [];
  for (const [, fragment] of scope.matchAll(/`([^`\s]{2,40})`/g)) {
    // A path or call (`Router::route`, `res.json()`, `a.b`) is a symbol, not syntax.
    if (/^[\w$.:]+(?:\(\))?$/.test(fragment) || fragment.includes("(")) continue;
    const syntax = fragment.match(SYNTAX_CHARS) ?? [];
    const words = fragment.match(WORD) ?? [];
    if (syntax.length < 2 || words.length === 0) continue;
    let pattern = "";
    let last = 0;
    for (const m of fragment.matchAll(WORD_OR_RAW)) {
      // (Bounded: tried from each letter of a long word in a literal, an unbounded one reads the word again from each.)
      // A Rust raw identifier keeps its `r#`: `{r#type}` is not any `{x#y}`.
      const placeholder = m[0].startsWith("r#") ? "r#[A-Za-z_]\\w{0,200}" : "[A-Za-z_][\\w-]{0,200}";
      pattern += escapeRegex(fragment.slice(last, m.index)) + placeholder;
      last = (m.index ?? 0) + m[0].length;
    }
    pattern += escapeRegex(fragment.slice(last));
    shapes.push(new RegExp(pattern));
  }
  return shapes;
}

/** What a quote of each kind opens, up to the quote that closes it or to where no such literal goes on. */
const LITERAL_BODY: Record<string, RegExp> = { '"': /"(?:[^"\\\n]|\\.)*/y, "'": /'(?:[^'\\\n]|\\.)*/y, "`": /`(?:[^`\\]|\\.)*/y };
/**
 * Every string literal as written, with where it starts. A quote that nothing closes is remembered with the place it was
 * read to: a later one of its kind before that place is an escaped one of the same text, so it closes nowhere either (one
 * expression read on from each: 80,000 characters of `\"` took seconds).
 */
export function* literalsIn(source: string): Generator<{ index: number; text: string }> {
  const openTo: Record<string, number> = { '"': 0, "'": 0, "`": 0 };
  const quote = /["'`]/g;
  for (let m = quote.exec(source); m; m = quote.exec(source)) {
    const [q, index] = [m[0], m.index];
    if (index < openTo[q]) continue;
    const body = LITERAL_BODY[q];
    body.lastIndex = index;
    const end = index + body.exec(source)![0].length;
    if (source[end] !== q) {
      openTo[q] = end;
      continue;
    }
    yield { index, text: source.slice(index, end + 1) };
    quote.lastIndex = end + 1;
  }
}

/** String literals of one source file, with their line numbers. */
export function stringLiterals(source: string): Array<{ text: string; line: number }> {
  const out: Array<{ text: string; line: number }> = [];
  // Line numbers are counted forward from the previous literal: one pass over the file, not one per literal.
  let line = 1;
  let counted = 0;
  for (const m of literalsIn(source)) {
    const start = m.index;
    for (let i = source.indexOf("\n", counted); i !== -1 && i < start; i = source.indexOf("\n", i + 1)) line++;
    counted = start;
    out.push({ text: m.text.slice(1, -1), line });
  }
  return out;
}

/**
 * Flag breaking/deprecation entries whose old syntax appears in a string
 * literal of a file that imports the package. Mutates the entries (adds
 * `touches_your_code` and `matched_literals`) and returns how many breaking
 * entries became touching, plus up to five example literals for the summary.
 */
export async function flagOldSyntax(
  sections: ReportSection[],
  files: Array<{ path: string }>,
  root: string | null,
): Promise<{ newlyTouching: number; examples: string[] }> {
  const candidates = sections
    .flatMap((s) => s.entries)
    .filter((e) => e.kind === "breaking" || e.kind === "deprecation")
    .map((entry) => ({ entry, shapes: [entry.text, ...(entry.details ?? [])].flatMap(oldSyntaxShapes) }))
    .filter((c) => c.shapes.length > 0)
    .slice(0, MAX_CANDIDATE_ENTRIES);
  if (!root || candidates.length === 0 || files.length === 0) return { newlyTouching: 0, examples: [] };

  const literals: Array<{ file: string; text: string; line: number }> = [];
  for (const file of files.slice(0, MAX_FILES)) {
    if (literals.length >= MAX_LITERALS) break;
    const abs = path.resolve(root, file.path);
    try {
      const stat = await projectStat(abs);
      if (stat.size > MAX_FILE_BYTES) continue;
      for (const lit of stringLiterals(await projectReadFile(abs, "utf8"))) {
        // Routes and patterns have no whitespace; code and prose inside strings do (a test
        // fixture in 4DA's watcher.rs holding Rust source matched `/*many` on the first live run).
        if (lit.text.length <= 200 && !/\s|\\[nrt]/.test(lit.text)) literals.push({ file: file.path, ...lit });
      }
    } catch {
      // A file that vanished since the scan is simply not searched.
    }
  }

  let newlyTouching = 0;
  const examples = new Set<string>();
  let compared = 0;
  for (const { entry, shapes } of candidates) {
    const hits: LiteralHit[] = [];
    for (const lit of literals) {
      if (hits.length >= MAX_HITS_PER_ENTRY) break;
      if (++compared % YIELD_EVERY === 0) await new Promise<void>((resolve) => setImmediate(resolve));
      if (shapes.some((s) => s.test(lit.text))) hits.push({ file: lit.file, line: lit.line, literal: lit.text.slice(0, 80) });
    }
    if (hits.length === 0) continue;
    if (entry.kind === "breaking" && !entry.touches_your_code) newlyTouching++;
    entry.touches_your_code = true;
    entry.matched_literals = hits;
    hits.forEach((h) => examples.size < 5 && examples.add(`"${h.literal}"`));
  }
  return { newlyTouching, examples: [...examples] };
}
