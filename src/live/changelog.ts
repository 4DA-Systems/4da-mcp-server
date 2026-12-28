// SPDX-License-Identifier: Apache-2.0
/**
 * Changelog discovery and parsing for `upgrade_impact`.
 *
 * Changelogs follow no schema, so the parser recognises the version-heading
 * styles actually found in registry archives rather than one spec:
 *   keep-a-changelog      `## [1.2.3] - 2024-01-01`
 *   conventional          `## [7.0.0](https://…/compare/…) (2025-06-24)`
 *   plain / prefixed      `## 1.2.3`, `# v1.2.3 (2024-01-01)`, `### Version 1.2.3`, `## fastembed 5.0.0`
 *   setext                `1.2.3` underlined with `===` / `---`
 *   reStructuredText      `Version 3.0.0` underlined (or over- and underlined)
 *                         with any of `= - ~ ^ * + # " '`, then `Released 2023-09-30`
 *   History.md (express)  `1.2.3 / 2020-01-01`
 * A heading only opens a section when the rest of it looks like a trailer
 * (date, link, "yanked") — `## Upgrading from 1.x` or `#### Rust 1.70 support`
 * must stay sub-headings, or a migration guide would split a release in two.
 *
 * Entries are bullets, numbered items and loose paragraph lines; indented
 * continuation lines join the entry above. Fenced code blocks and link
 * reference definitions are skipped: they are examples and URLs, not changes.
 */

import { compareVersionPrecedence } from "./semver-precedence.js";
import { classifyEntry, classifyHeading, sanitizeEntry, type EntryContext, type EntryKind } from "./changelog-classify.js";

/**
 * Version of the parser AND classifier output. A parsed changelog is cached
 * for 7 days per package version, so a fix to either one stays invisible
 * for a week unless this changes: bump it with every change to parseChangelog
 * or changelog-classify.ts that can alter a section or an entry's kind.
 */
export const CHANGELOG_PARSER_VERSION = 10;

export interface ChangelogEntry {
  kind: EntryKind;
  text: string;
  /**
   * The heading, label or parent bullet the entry sits under ("Removed", "remove",
   * "BREAKING: Functions that accept ..."). Without it "`rt::{Arbiter}` re-exports."
   * under actix-web's "Removed" reads as harmless, to an agent and to a rater alike.
   */
  under?: string;
  /**
   * Bullets nested under this entry (feature lists, "Breaking change: ..."
   * notes). They belong to the entry, not beside it: sqlx 0.9.0's Breaking
   * section has 23 top-level bullets, and counting every nested one reported
   * "83 entries flagged breaking" (2026-10-07). A nested bullet that is more
   * severe than its parent raises the parent's kind.
   */
  details?: string[];
}

export interface ChangelogSection {
  version: string;
  date: string | null;
  entries: ChangelogEntry[];
  /** Release notes the parser could not split into entries (prose, a code fence), kept raw and bounded (retriever first). */
  raw_text?: string;
  /**
   * The package the heading names, when it names one ("## debouncer-full 0.3.1" in notify's shared
   * CHANGELOG.md): ownSections keeps only the package's own. Internal to parsing; never shown.
   */
  name?: string;
}

const NAME_STEMS = ["changelog", "changes", "history", "releases", "release-notes", "release_notes", "releasenotes", "news"];
const NAME_EXTS = ["", ".md", ".markdown", ".txt", ".rst"];

/** True for a root-level basename that names a changelog (case-insensitive). */
export function isChangelogName(basename: string): boolean {
  const lower = basename.toLowerCase();
  return NAME_STEMS.some((stem) => NAME_EXTS.some((ext) => lower === stem + ext));
}

/**
 * The changelog among archive paths, preferring CHANGELOG over the others and
 * Markdown over plain text. Null when there is none.
 */
export function findChangelogFile(paths: Iterable<string>): string | null {
  let best: { path: string; rank: number } | null = null;
  for (const path of paths) {
    const base = path.split("/").filter(Boolean).pop() ?? "";
    if (!isChangelogName(base)) continue;
    const lower = base.toLowerCase();
    const stem = NAME_STEMS.findIndex((s) => lower.startsWith(s));
    const ext = NAME_EXTS.indexOf(lower.slice(NAME_STEMS[stem].length));
    const rank = stem * 10 + (ext === 1 || ext === 2 ? 0 : ext + 1);
    if (!best || rank < best.rank) best = { path, rank };
  }
  return best?.path ?? null;
}

// A PEP 440 pre-release written on the number ("20.0a0", "4.0rc1"; python-telegram-bot, H4) is part of the version.
const VERSION = String.raw`\d+\.\d+(?:\.\d+)?(?:(?:a|b|rc)\d+|-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?`;
const ISO_DATE = /\b(\d{4})[-/.](\d{2})[-/.](\d{2})\b/;
const MONTH_DATE =
  /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\.? \d{1,2}(?:st|nd|rd|th)?,? \d{4}\b|\b\d{1,2} (?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*,? \d{4}\b/i;

/** `[optional prefix] version rest`: prefix is a keyword, a `v`, or a package name. */
const HEADING = new RegExp(
  String.raw`^\[?(?:(version|release)\s+|([A-Za-z@][\w@/.-]*)(?:\s+|@))?\[?v?(${VERSION})\]?(.*)$`,
  "i",
);

/** `6.0.3 (2025-09-25)`: a version, then only a parenthesised date. */
const DATED_TITLE = new RegExp(String.raw`^v?(${VERSION})\s+\(([^()]{6,30})\)$`);

const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/** ISO date from a heading trailer: `2024-01-01`, `2024/01/01`, `August 1st, 2025`, `1 Aug 2025`. */
function extractDate(text: string): string | null {
  const iso = ISO_DATE.exec(text);
  if (iso) return `${iso[1]}-${iso[2]}-${iso[3]}`;
  const named = MONTH_DATE.exec(text)?.[0];
  if (!named) return null;
  const month = MONTHS.findIndex((m) => named.toLowerCase().includes(m)) + 1;
  const day = /\b(\d{1,2})(?:st|nd|rd|th)?\b(?!\d)/.exec(named.replace(/\d{4}/, ""))?.[1];
  const year = /\d{4}/.exec(named)?.[0];
  if (!month || !day || !year) return named;
  return `${year}-${String(month).padStart(2, "0")}-${day.padStart(2, "0")}`;
}

/**
 * Version and date from a heading's text, or null when it is not a release
 * heading. Exported for tests.
 */
export function parseVersionHeading(raw: string): { version: string; date: string | null; name?: string } | null {
  // Inline HTML is markup, not heading text: stripe writes
  // `## <a id="23-0-0"></a>23.0.0 - 2026-09-30`, and until 6.0.2 no stripe
  // release was found (changelog.found: false, 2026-10-07).
  const text = raw
    // A reStructuredText link as the title (PyJWT: `` `v2.4.0 <https://github.com/.../compare/2.3.0...2.4.0>`__ ``):
    // its text is the heading; the whole CHANGELOG.rst read as having no versions until this (H3).
    .replace(/`([^`<]*[^`<\s])\s*<[^<>`]*>`_{1,2}/g, "$1")
    // "[0.18.0, 2023-10-23]" (ruamel.yaml CHANGES) and "[2.0.0 Rc0]" (diesel): a bracketed version with a date or a spaced pre-release (H4).
    .replace(/^\[\s*(v?\d+\.\d+(?:\.\d+)?)\s*,\s*(?!\s)([^\]]*)\]/, "$1 ($2)")
    .replace(/^\[?\s*(v?\d+\.\d+(?:\.\d+)?)\s+(rc|beta|alpha|pre)\.?\s*(\d+)\s*\]?/i, (_m, v: string, tag: string, n: string) => `${v}-${tag.toLowerCase()}.${n}`)
    .replace(/<\/?[A-Za-z][^<>]*>/g, " ")
    .trim()
    .replace(/^\*\*|\*\*$/g, "")
    .trim()
    // "Changes in Version 4.7.2 (2024/05/07)" (pymongo), "Release notes for 2.1.0": the words before
    // the version keyword introduce it, as "Version 4.7.2" alone does.
    .replace(/^(?:changes|changelog|what'?s\s+new|release\s+notes?|news)\s+(?:in|for|of)\s+(?=(?:version|release)\s)/i, "");
  const m = HEADING.exec(text);
  if (!m) return null;
  const [, keyword, namePrefix, version, rest] = m;
  // A free-form name prefix needs a full x.y.z — "Rust 1.70" is prose, not a release.
  if (namePrefix && !keyword && !/^\d+\.\d+\.\d+/.test(version)) return null;
  const trailer = rest
    // (The closing bracket is optional and looked at after: with none left, no later opening is closed either.)
    .replace(/\]?\([^)]*(\)?)/g, (all, closed: string) => (closed ? " " : all))
    .replace(/\[[^\]]*(\]?)/g, (all, closed: string) => (closed ? " " : all))
    .replace(ISO_DATE, " ")
    .replace(MONTH_DATE, " ")
    .replace(/\b(?:yanked|unreleased|released|latest|stable|on)\b/gi, " ")
    .replace(/[-–—/:,.*_#()[\]<>|]/g, " ")
    .trim();
  if (trailer.split(/\s+/).filter(Boolean).length > 2) return null;
  return { version, date: extractDate(rest), ...(namePrefix ? { name: namePrefix } : {}) };
}

/**
 * An ATX heading `## text ##` as [level, text], parsed by hand in linear time.
 * The regex it replaces (`/^(#{1,6})\s+(.*?)\s*#*\s*$/`) was cubic on interior
 * whitespace: a 1,000-space heading in a package's CHANGELOG took over 20 s on
 * the event loop (audit 2026-10-12, B-10). Same result otherwise ("C#" reads "C").
 */
function parseAtx(line: string): [number, string] | null {
  const open = /^#{1,6}/.exec(line);
  if (!open) return null;
  const level = open[0].length;
  const after = line.slice(level);
  const body = after.trimStart();
  if (body.length === after.length) return null; // "#tag" or "#######": not a heading
  let end = body.length;
  while (end > 0 && /\s/.test(body[end - 1])) end--;
  while (end > 0 && body[end - 1] === "#") end--;
  while (end > 0 && /\s/.test(body[end - 1])) end--;
  return [level, body.slice(0, end)];
}

/**
 * Lines longer than this are cut before the line-shape regexes run, so every
 * one of them works on bounded input and a hostile line costs milliseconds.
 * No real heading, label or entry comes near it.
 */
const MAX_LINE = 4096;
/**
 * A setext / reStructuredText underline. `=` and `-` at any length (Markdown);
 * the other RST adornments need three, so a stray `**` is not a heading rule.
 */
const SETEXT_RULE = /^\s*(=+|-+|~{3,}|\^{3,}|\*{3,}|\+{3,}|#{3,}|"{3,}|'{3,})\s*$/;
/** `Released 2023-09-30`, `Released on 2024-01-01`, `Release date: ...`, `Unreleased`: a date line under an RST heading. */
const RELEASED_LINE = /^\s*(?:\*{0,2}(?:released|release date|date)\*{0,2}(?:\s+on)?\s*:?\s*(.*)|unreleased|\(unreleased\))\s*$/i;
const BULLET = /^(\s*)(?:[-*+•]|\d+[.)])\s+(?!\s)(.*)$/;
const LINK_DEF = /^\s*\[[^\]]+\]:\s*\S+/;
const FENCE = /^\s*(```|~~~)/;
const RULE = /^\s*(?:[-=*_]\s*){3,}$/;
/** A whole-line bold label ("**Breaking Changes:**") acts as a sub-heading. */
const BOLD_LABEL = /^\s*\*\*([^*]+)\*\*:?\s*$/;
/** A short unbulleted line ending in a colon: a label for what follows ("Security:", "Breaking changes:"). */
const PLAIN_LABEL = /^\s{0,3}([A-Za-z⚠][\w /&,'()⚠️-]{1,58}?)\s*:\s*$/;
/** A line that opens or closes layout markup rather than describing a change. */
const HTML_LAYOUT = /^<\/?(?:details|summary|div|p|br|hr|img|picture|source|table|tr|td|th|thead|tbody|center|sup|sub)\b/i;
/** The longest bullet read as a label, and the most of a bullet that is classified when it opens a list. */
const MAX_LABEL = 120;
const MAX_CLASSIFIED = 600;
/** A bullet that is only a label: "remove:", "**Breaking**:", "deps:". */
const LABEL_BULLET = /^\W*([A-Za-z][\w -]{0,30}?)\W*:\W*$/;

interface ParseState {
  sections: ChangelogSection[];
  current: ChangelogSection | null;
  /** ATX level of the heading that opened `current`; a non-release heading at or above it ends the section. */
  sectionLevel: number;
  headingKind: EntryContext | null;
  /** Context a parent bullet lends to the bullets nested under it, and that parent's indent. */
  parentKind: EntryContext | null;
  parentIndent: number | null;
  /** Text of the current sub-heading and of the parent bullet, for ChangelogEntry.under. */
  headingText: string | null;
  parentText: string | null;
  pending: {
    text: string;
    context: EntryContext | null;
    indent: number;
    under: string | null;
    /** An outermost bullet: nested bullets after it become its details. */
    outer?: boolean;
    /** A nested bullet: folded into this entry's details instead of becoming an entry. */
    into?: ChangelogEntry | null;
  } | null;
  /** The outermost-level bullet entry nested bullets currently belong to. */
  parentEntry: ChangelogEntry | null;
  /** The text is one release's notes: a heading that is not a release never ends it. */
  oneRelease?: boolean;
}

const KIND_SEVERITY: Record<EntryKind, number> = { breaking: 3, security: 2, deprecation: 1, change: 0 };
/** Nested lines kept per entry, and the length of each. */
const MAX_DETAILS = 12;
const MAX_DETAIL_CHARS = 200;

function flush(state: ParseState): void {
  const pending = state.pending;
  state.pending = null;
  if (!pending || !state.current) return;
  const text = sanitizeEntry(pending.text);
  // Layout markup is not a change: actix-web 4 wraps pre-release notes in
  // `<details> <summary>...</summary>`, and both lines were counted as removals.
  if (!text || HTML_LAYOUT.test(text)) return;
  const kind = classifyEntry(text, pending.context);
  if (pending.into) {
    const parent = pending.into;
    const details = (parent.details ??= []);
    if (details.length < MAX_DETAILS) details.push(sanitizeEntry(pending.text, MAX_DETAIL_CHARS));
    // "Breaking change: adds a DB type parameter" under a plain "fix: RawSql
    // lifetime issues" bullet makes the entry breaking.
    if (KIND_SEVERITY[kind] > KIND_SEVERITY[parent.kind]) parent.kind = kind;
    return;
  }
  const under = pending.under;
  const entry: ChangelogEntry = { kind, text, ...(under ? { under } : {}) };
  state.current.entries.push(entry);
  if (pending.outer) state.parentEntry = entry;
}

/**
 * Headings that name a kind of change (keep-a-changelog and conventional-commit
 * categories), as opposed to a new document part ("Migration guide", "Older releases").
 */
const CATEGORY_HEADING =
  /^\W*(added|changed|changes|deprecated|deprecations|removed|removals|fixed|fixes|bug ?fixes|security|features?|new features|enhancements?|improvements?|performance( improvements)?|breaking( changes?)?|break(ing)? changes?|⚠️?\s*breaking( changes?)?|dependencies|dependency updates|documentation|docs|internal|misc(ellaneous)?|other( changes)?|chores?|refactor(ing)?|reverts?|build|tests?)\W*$/i;

function isCategoryHeading(raw: string): boolean {
  return CATEGORY_HEADING.test(raw.trim());
}

function openSection(state: ParseState, heading: { version: string; date: string | null; name?: string }, level: number): void {
  flush(state);
  state.sectionLevel = level;
  state.current = { version: heading.version, date: heading.date, entries: [], ...(heading.name ? { name: heading.name } : {}) };
  state.sections.push(state.current);
  state.headingKind = null;
  state.parentKind = null;
  state.parentIndent = null;
  state.headingText = null;
  state.parentText = null;
  state.parentEntry = null;
}

/** A heading or parent bullet as context text: emphasis and code marks dropped, one line, at most 80 characters. */
function contextText(raw: string): string | null {
  return sanitizeEntry(raw.replace(/\*\*|__|`/g, "").replace(/:\s*$/, ""), 80) || null;
}

function addLine(state: ParseState, line: string): void {
  const bullet = BULLET.exec(line);
  if (bullet) {
    flush(state);
    const indent = bullet[1].length;
    const text = bullet[2];
    // The outermost bullet level of a list, wherever it is indented (express's
    // History.md lists sit at two spaces), lends context to bullets nested under it.
    const outer = state.parentIndent === null || indent <= state.parentIndent;
    if (outer) {
      state.parentIndent = indent;
      // A label-only bullet ("* remove:", "- Breaking:") is a heading for its children, not an entry.
      // A label is short; the pattern is not run on a long line (it is quadratic on a run of colons).
      const label = text.length <= MAX_LABEL ? LABEL_BULLET.exec(text) : null;
      if (label) {
        state.parentKind = classifyHeading(label[1]) ?? state.headingKind;
        state.parentText = contextText(label[1]);
        // A label's children are entries of their own, under the label.
        state.parentEntry = null;
        return;
      }
      // A breaking bullet lends "breaking" to its sub-points (date-fns 3.0: "**BREAKING**: Functions
      // that accept Interval arguments ..." with one nested bullet per affected function); one
      // ending in ":" lends any signalling kind.
      // Classified on what an entry can show (it is capped on output), not on a 4,096-character line.
      const own = classifyEntry(text.slice(0, MAX_CLASSIFIED), state.headingKind);
      state.parentKind = own === "breaking" || (/:\s*$/.test(text) && own !== "change") ? own : null;
      state.parentText = contextText(text);
    }
    const context = !outer && state.parentKind ? state.parentKind : state.headingKind;
    const under = !outer && state.parentText ? state.parentText : state.headingText;
    if (outer) state.parentEntry = null;
    state.pending = { text, context, indent, under, outer, into: outer ? null : state.parentEntry };
    return;
  }
  if (line.trim() === "") {
    flush(state);
    return;
  }
  if (state.pending && /^\s+\S/.test(line)) {
    state.pending.text += ` ${line.trim()}`;
    return;
  }
  if (state.pending && state.pending.indent === -1) {
    state.pending.text += ` ${line.trim()}`; // wrapped paragraph line
    return;
  }
  // An indented paragraph after a blank line continues the list item above it
  // (stripe 23.0.0: "* ⚠️ Remove ErrorType export", blank, "  Remove the ErrorType
  // interface ..."): a detail of that entry, not an entry of its own.
  if (!state.pending && state.parentEntry && /^\s{2,}\S/.test(line)) {
    state.pending = {
      text: line.trim(),
      context: state.parentKind ?? state.headingKind,
      indent: -2,
      under: state.headingText,
      into: state.parentEntry,
    };
    return;
  }
  flush(state);
  state.parentEntry = null;
  state.pending = { text: line, context: state.headingKind, indent: -1, under: state.headingText };
}

/** A heading that is not a release: a category inside the current release, or the end of it. */
function subHeading(state: ParseState, raw: string, level: number, setext = false): void {
  flush(state);
  // A setext title ends the release only from a strictly higher level: "text" over
  // "---" is also how a paragraph followed by a rule reads.
  if (setext && level >= state.sectionLevel) level = state.sectionLevel + 1;
  // "## Migration guide" after the last release must not be read as part of it.
  // A change-category heading ("## Changed", "## Breaking Changes") at the
  // release's own level is still inside it: date-fns 3.0.0 writes
  // "## v3.0.0" then "## Changed", and its ten BREAKING entries were dropped.
  // One release's notes (a GitHub release body) have no "after the last release": every heading in them is
  // inside it (ajv 7.0.0 opens "# The main changes" under the synthetic "# 7.0.0", and its 45 bullets were lost; H6).
  if (state.current && level <= state.sectionLevel && !isCategoryHeading(raw) && !state.oneRelease) state.current = null;
  state.headingKind = classifyHeading(raw);
  state.headingText = contextText(raw);
  state.parentKind = null;
  state.parentIndent = null;
  state.parentText = null;
  state.parentEntry = null;
}

/**
 * Setext / RST title level by adornment. Markdown fixes `=` at 1 and `-` at 2;
 * reStructuredText ranks adornments in the order a document first uses them,
 * so the rest rank below both, in a fixed order: close enough to compare a
 * sub-heading with the release title above it.
 */
function adornmentLevel(ch: string): number {
  const order = "=-~^*+#\"'";
  const i = order.indexOf(ch);
  return i === -1 ? 3 : i + 1;
}

/**
 * Time one changelog may take to parse. Real ones take milliseconds; this is the backstop for a
 * file built to be slow, because the parse runs on the event loop and nothing else answers
 * while it does.
 */
export const PARSE_BUDGET_MS = 1500;
/** What an answer says when a changelog parse stopped at PARSE_BUDGET_MS. */
export const CHANGELOG_INCOMPLETE_NOTE = "reading this changelog stopped at the time allowed for one file; sections after the last one listed were not read";

export interface ParsedChangelog {
  sections: ChangelogSection[];
  /** False when parsing stopped at the time allowance: sections after the last one returned were not read. */
  complete: boolean;
}

/** Parse a changelog into version sections, in document order (usually newest first). */
export function parseChangelog(text: string): ChangelogSection[] {
  return parseChangelogWithin(text).sections;
}

/**
 * parseChangelog under a time allowance. When it runs out, the sections read so far are returned
 * without the one being read (it may be cut mid-list), and `complete` is false. `now` is the
 * clock, injectable so the cut-off can be tested without waiting.
 */
export function parseChangelogWithin(text: string, budgetMs: number = PARSE_BUDGET_MS, now: () => number = Date.now, opts: { oneRelease?: boolean } = {}): ParsedChangelog {
  const deadline = now() + budgetMs;
  const lines = text
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((l) => (l.length > MAX_LINE ? l.slice(0, MAX_LINE) : l));
  const state: ParseState = {
    sections: [],
    current: null,
    sectionLevel: 0,
    headingKind: null,
    parentKind: null,
    parentIndent: null,
    headingText: null,
    parentText: null,
    pending: null,
    parentEntry: null,
    ...(opts.oneRelease ? { oneRelease: true } : {}),
  };
  let inFence = false;
  let inComment = false;

  for (let i = 0; i < lines.length; i++) {
    if ((i & 0x7f) === 0x7f && now() > deadline) {
      state.pending = null;
      return { sections: state.sections.slice(0, -1), complete: false };
    }
    const line = lines[i];
    if (FENCE.test(line)) {
      flush(state);
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    // HTML comments are skipped whole, including ones that span lines
    // (release tooling leaves `<!--\n  template notes\n-->` blocks in changelogs).
    const trimmed = line.trim();
    if (inComment) {
      if (trimmed.includes("-->")) inComment = false;
      continue;
    }
    if (trimmed.startsWith("<!--")) {
      if (!trimmed.slice(4).includes("-->")) inComment = true;
      continue;
    }
    if (LINK_DEF.test(line)) continue;

    // A version alone on its line, in brackets, as a heading (ruamel.yaml CHANGES: "[0.18.6, 2024-02-07]:"; H4).
    const plain = /^\[\s*v?\d+\.\d+[^\]\n]{0,40}\]:?\s*$/.exec(line);
    if (plain) {
      const heading = parseVersionHeading(line.replace(/:\s*$/, "").trim());
      if (heading) {
        openSection(state, heading, 2);
        continue;
      }
    }
    const atx = parseAtx(line);
    if (atx) {
      const [level, text] = atx;
      // A bare major as a release heading (glob's changelog: "## 13", "## 12", then "## 11.1"): read as
      // the line's first minor, X.0, as glob writes "## 11.0" (fix round a1201, H3). Level 2 and deeper only.
      // "## v9 2023-01-30" (go-redis) as well: a bare major with a date after it.
      const bare = level >= 2 ? /^v?(\d{1,4})(?:\s+\(?\d{4}-\d{2}-\d{2}\)?)?$/.exec(text.trim()) : null;
      const heading = bare ? { version: `${bare[1]}.0`, date: null } : parseVersionHeading(text);
      if (heading) openSection(state, heading, level);
      else subHeading(state, text, level);
      continue;
    }
    const next = lines[i + 1];
    if (next !== undefined && SETEXT_RULE.test(next) && line.trim() !== "" && !BULLET.test(line) && !SETEXT_RULE.test(line)) {
      const level = adornmentLevel(next.trim()[0]);
      const heading = parseVersionHeading(line);
      i++;
      if (heading) {
        openSection(state, heading, level);
        continue;
      }
      // A non-release setext / RST title is a sub-heading ("Breaking Changes" over
      // `~~~~`), as an ATX one is: it was an entry until parser version 3.
      subHeading(state, line, level, true);
      continue;
    }
    // `Released 2023-09-30` right under an RST release title is its date, not a change (flask, werkzeug, click).
    const released = state.current && state.current.entries.length === 0 && !state.pending ? RELEASED_LINE.exec(line) : null;
    if (released && (released[1] === undefined || extractDate(released[1]) || /^(?:unreleased|tbd|-)?$/i.test(released[1].trim()))) {
      if (released[1]) state.current!.date ??= extractDate(released[1]);
      continue;
    }
    // History.md style without an underline: `1.2.3 / 2020-01-01` alone on a line.
    const history = new RegExp(String.raw`^v?(${VERSION})\s+/\s+(?!\s)(.+)$`).exec(line.trim());
    if (history && extractDate(history[2])) {
      openSection(state, { version: history[1], date: extractDate(history[2]) }, 2);
      continue;
    }
    // A version and its date in parentheses, alone on a line after a blank one: a release title
    // with no underline at all. PyYAML's CHANGES has been written that way since 5.3, so 6.0's
    // "always require `Loader` arg to `yaml.load()`" was never read.
    const dated = (i === 0 || lines[i - 1].trim() === "") && line.length <= 80 ? DATED_TITLE.exec(line.trim()) : null;
    if (dated && extractDate(dated[2])) {
      openSection(state, { version: dated[1], date: extractDate(dated[2]) }, 2);
      continue;
    }
    if (RULE.test(line)) {
      flush(state);
      continue;
    }
    // A release as a top-level bullet with its changes nested under it
    // (indexmap's RELEASES.md: "- 2.0.0" then "  - **MSRV**: Rust 1.64.0 ...").
    const versionBullet = BULLET.exec(line);
    if (versionBullet && versionBullet[1].length === 0 && /^\[?v?\d/.test(versionBullet[2])) {
      const heading = parseVersionHeading(versionBullet[2]);
      if (heading && !/\s\w+\s\w+/.test(versionBullet[2].replace(ISO_DATE, "").replace(MONTH_DATE, ""))) {
        openSection(state, heading, 7);
        continue;
      }
    }
    // A whole-line label, bold or plain ("**Breaking Changes**", "BREAKING CHANGES:",
    // "Deprecations / Removals / API Changes:") is a sub-heading, not an entry.
    // Plain ones were entries until 2026-10-03: 6 of 17 false "breaking" flags
    // on the fresh corpus-4 panel (highlight.js 11, handlebars 4.6, ts-loader 9).
    const bold = BOLD_LABEL.exec(line) ?? PLAIN_LABEL.exec(line);
    if (bold && state.current) {
      flush(state);
      state.headingKind = classifyHeading(bold[1]);
      state.headingText = contextText(bold[1]);
      state.parentKind = null;
      state.parentIndent = null;
      state.parentText = null;
      state.parentEntry = null;
      continue;
    }
    if (state.current) addLine(state, line);
  }
  flush(state);
  return { sections: state.sections, complete: true };
}

/** A package name as headings write it: no scope or host, no Go major suffix, lower case, `_ . space` as `-`. */
function nameKey(name: string): string {
  const parts = name.toLowerCase().split("/").filter((p) => p && !/^vd+$/.test(p));
  return (parts.pop() ?? "").replace(/^@/, "").replace(/[_.s]+/g, "-");
}

/** True when a heading's package name names `pkg` ("debouncer-mini" for notify-debouncer-mini, "Flask" for flask). */
export function namesPackage(name: string, pkg: string): boolean {
  const n = nameKey(name);
  const p = nameKey(pkg);
  return n === p || p.endsWith(`-${n}`) || n.endsWith(`-${p}`);
}

/**
 * The sections that belong to `pkg`. A shared changelog whose headings name two or more packages
 * ("## debouncer-full 0.3.1", "## debouncer-mini 0.4.1", "## notify 6.1.1"; H6) holds every package of
 * the repository: a heading naming another one is not this package's release, and is dropped when
 * some heading names this one. Headings that name no package, and a file whose headings name only
 * one (a display name such as "Django 4.0"), are kept.
 */
export function ownSections(sections: ChangelogSection[], pkg: string): ChangelogSection[] {
  const names = new Set(sections.filter((s) => s.name).map((s) => nameKey(s.name!)));
  if (names.size < 2 || !sections.some((s) => s.name && namesPackage(s.name, pkg))) return sections;
  return sections.filter((s) => !s.name || namesPackage(s.name, pkg));
}

/** Version order: 1, -1, 0, or null when either side is unreadable. Semver precedence by default. */
export type VersionOrder = (a: string, b: string) => number | null;

/** True when `version` lies in (from, to] by `order`; unreadable versions are out. */
export function inRange(version: string, from: string, to: string, order: VersionOrder = compareVersionPrecedence): boolean {
  const lower = order(version, from);
  const upper = order(version, to);
  return lower !== null && upper !== null && lower > 0 && upper <= 0;
}

/**
 * Sections in (from, to], plus whether the changelog reaches both ends of the
 * range: its newest section is at or past `to`, and its oldest at or before
 * `firstInRange` (the earliest release the upgrade crosses). A changelog that
 * stopped being maintained two majors ago is reported as not covering the
 * range instead of silently presenting a partial history as the whole one.
 */
export function selectRange(
  sections: ChangelogSection[],
  from: string,
  to: string,
  firstInRange: string,
  order: VersionOrder = compareVersionPrecedence,
): { sections: ChangelogSection[]; coversRange: boolean } {
  const readable = sections.filter((s) => order(s.version, s.version) !== null);
  const selected = readable.filter((s) => inRange(s.version, from, to, order));
  const reachesTop = readable.some((s) => (order(s.version, to) ?? -1) >= 0);
  const reachesBottom = readable.some((s) => (order(s.version, firstInRange) ?? 1) <= 0);
  return { sections: selected, coversRange: selected.length > 0 && reachesTop && reachesBottom };
}
