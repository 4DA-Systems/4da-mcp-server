// SPDX-License-Identifier: Apache-2.0
/**
 * Migration and upgrade guides for `upgrade_impact`.
 *
 * Track E (2026-12-01): of 11 real major upgrades, the break that forced the code change was
 * written in a guide, not in a changelog, for SQLAlchemy 2.0 (`doc/build/changelog/migration_20.rst`,
 * shipped in the sdist and never read), golang-jwt v5 (`MIGRATION_GUIDE.md` in the module zip),
 * pydantic 2 (`docs/migration.md`), vitest 4 (`docs/guide/migration.md`) and zod 4
 * (`packages/docs/content/v4/changelog.mdx`). This module finds such files by path, reads them
 * as sections (Markdown, MDX and reStructuredText), and says which versions a path or heading
 * names. tools/upgrade-impact-guides.ts keeps the sections about the versions the upgrade crosses
 * and ranks them by what this project uses.
 *
 * A guide is third-party text: every heading and excerpt goes through sanitizeThirdParty before it
 * is shown, and `_meta.untrusted_text` names the fields.
 */

import { isChangelogName } from "./changelog.js";

// ---------------------------------------------------------------------------------------------
// Which files are guides
// ---------------------------------------------------------------------------------------------

// `.asciidoc` too: elasticsearch-py's guide is docs/guide/migration.asciidoc (H6).
const DOC_EXT = /\.(?:md|mdx|markdown|rst|txt|adoc|asciidoc)$/i;
// `whats_new.md` (fiber) as well as `whats-new.md`: the underscore form was never read (H3).
// `API_CHANGES_V5.md` (echo; H5) as well.
const GUIDE_WORD = /(?:migrat|upgrad|whats[-_]?new|what-s-new|breaking[-_ ]?changes?|api[-_ ]?changes)/i;
/** Directories whose files are not the project's own guide: tests, fixtures, vendored code, translations. */
const SKIP_SEGMENT = /^(?:node_modules|tests?|__tests__|fixtures?|vendor|third[-_]party|\.github|benchmarks?|i18n|locales?|translations?|site-packages)$/i;
const LOCALE = /^(?:zh|ja|ko|fr|de|es|pt|ru|it|tr|pl|uk|vi|id|cn|tw|zh-cn|zh-tw|zh-hans|zh-hant|pt-br|es-es|fr-fr|ja-jp|ko-kr|ru-ru|de-de)$/i;
/** How deep below the package (or repository) root a guide is looked for. */
const MAX_DEPTH = 6;

/** A major line (`v4`, `-4`), or a major.minor line (`2.0`, `2.x`, `migration_20`). */
export interface VersionLine {
  major: number;
  minor: number | null;
}

/** The version lines a path or heading names. A two-digit suffix (`migration_20`) is read both ways: 2.0 and 20. */
export function versionLines(text: string): VersionLine[] {
  const out: VersionLine[] = [];
  const lower = text.toLowerCase();
  // `v4`, `v4.0`, `v4.0.0`, `v2.x` (a patch number names the same line).
  for (const m of lower.matchAll(/(?:^|[^a-z0-9])v(\d{1,3})(?:\.(\d{1,3}|x)(?:\.\d{1,4})?)?(?![\d.]*\d)/g)) out.push({ major: Number(m[1]), minor: m[2] === undefined || m[2] === "x" ? null : Number(m[2]) });
  // `4.0`, `2.0.54`, `2.x`, not inside a longer dotted number.
  for (const m of lower.matchAll(/(?:^|[^\w.])(\d{1,3})\.(\d{1,3}|x)(?:\.\d{1,4})?(?![\d]|\.\d)/g)) out.push({ major: Number(m[1]), minor: m[2] === "x" ? null : Number(m[2]) });
  // `migration_20`, `whatsnew-14`: a two-digit suffix, at the end or before an extension.
  for (const m of lower.matchAll(/[a-z][_-](\d)(\d)(?=$|[^\w]|\.[a-z])/g)) {
    out.push({ major: Number(m[1]), minor: Number(m[2]) });
    out.push({ major: Number(`${m[1]}${m[2]}`), minor: null });
  }
  for (const m of lower.matchAll(/[a-z][_-](\d)(?=$|[^\w.]|\.[a-z])/g)) out.push({ major: Number(m[1]), minor: null });
  return out;
}

/** An upgrade as the guide reader sees it: semver-like readings of its ends. */
export interface UpgradeSpan {
  from: [number, number, number];
  to: [number, number, number];
}

export function parseSpan(from: string, to: string): UpgradeSpan | null {
  const read = (v: string): [number, number, number] | null => {
    const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(v.trim());
    return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : null;
  };
  const a = read(from);
  const b = read(to);
  return a && b ? { from: a, to: b } : null;
}

const cmp = (a: number[], b: number[]) => a[0] - b[0] || a[1] - b[1] || a[2] - b[2];

/** "crossed": the line's first release is in (from, to]; "from": the line is the installed major; else "other". */
export function lineRelation(line: VersionLine, span: UpgradeSpan): "crossed" | "from" | "other" {
  const start = [line.major, line.minor ?? 0, 0];
  if (cmp(start, span.from) > 0 && cmp(start, span.to) <= 0) return "crossed";
  // A major-only line names a whole major: `upgrading/v6` is the way out of 6.x.
  if (line.minor === null && line.major === span.from[0] && span.from[0] > 0) return "from";
  return "other";
}

/**
 * The line a text says it moves TO: `v6-to-v7`, `6_to_7`, "from 6.x to 7.x", "v6 -> v7" arrive at 7.
 * Null when the text names no move.
 */
export function arrivalLine(text: string): VersionLine | null {
  const lower = text.toLowerCase();
  const m = /(?:^|[^a-z0-9.])v?(\d{1,3})(?:\.(?:\d{1,3}|x))*(?:\s*(?:[-_][-_ ]*|(?<= ))to[-_ ]+|\s*(?:->|=>|\u2192)\s*)v?(\d{1,3})(?:\.(\d{1,3}|x))?/.exec(lower);
  if (!m) return null;
  return { major: Number(m[2]), minor: m[3] === undefined || m[3] === "x" ? null : Number(m[3]) };
}

/** The best relation among the lines a text names: crossed, then from, then other; none when it names no line. */
export function textRelation(text: string, span: UpgradeSpan): "crossed" | "from" | "other" | "none" {
  // A move names where it arrives: "v6 to v7" is about arriving at 7, so for 7 -> 8 it is another move,
  // not the way out of 7 (@sentry/node 7 -> 8 was offered docs/migration/v6-to-v7.md; fix round a1201, H2).
  const arrives = arrivalLine(text);
  if (arrives) return lineRelation(arrives, span) === "crossed" ? "crossed" : "other";
  const lines = versionLines(text);
  if (lines.length === 0) return "none";
  const rel = lines.map((l) => lineRelation(l, span));
  return rel.includes("crossed") ? "crossed" : rel.includes("from") ? "from" : "other";
}

/**
 * A guide by its path below the package or repository root: a documentation file whose name or
 * directory says migration, upgrade, what's new or breaking changes, or a changelog-named document
 * in a directory that names a version (`content/v4/changelog.mdx`). Tests, fixtures, vendored code
 * and translations are not.
 */
export function isGuidePath(rel: string): boolean {
  const parts = rel.split("/").filter(Boolean);
  if (parts.length === 0 || parts.length > MAX_DEPTH + 1) return false;
  const base = parts[parts.length - 1];
  if (!DOC_EXT.test(base)) return false;
  const dirs = parts.slice(0, -1);
  if (dirs.some((d) => SKIP_SEGMENT.test(d) || LOCALE.test(d) || d.startsWith("."))) return false;
  if (GUIDE_WORD.test(base) || dirs.some((d) => GUIDE_WORD.test(d))) return true;
  const stem = base.replace(DOC_EXT, "");
  return (isChangelogName(base) || /^(?:changelog|changes|release-?notes)$/i.test(stem)) && dirs.some((d) => versionLines(`/${d}`).length > 0);
}

/**
 * How well a guide's path fits the upgrade: 1 names a crossed line, 2 the installed major, 3 no
 * line; null names only other lines. The file name speaks first (`upgrading/v6.md` is the way out
 * of 6.x); a directory that names a version holds the documents FOR that version, so
 * `docs-v3/MIGRATION.md` (the way into v3) does not fit a v3 -> v4 upgrade.
 */
export function guideRank(rel: string, span: UpgradeSpan): 1 | 2 | 3 | null {
  const parts = rel.split("/").filter(Boolean);
  const stem = (parts.pop() ?? "").replace(DOC_EXT, "");
  const own = textRelation(stem, span);
  if (own !== "none") return own === "crossed" ? 1 : own === "from" ? 2 : null;
  const dirs = parts.map((d) => textRelation(`/${d}`, span)).filter((r) => r !== "none");
  if (dirs.length === 0) return 3;
  return dirs.includes("crossed") ? 1 : null;
}

/**
 * Order among guides of the same rank: the one naming the newest crossed line first (SQLAlchemy's
 * sdist ships migration_14 and migration_20 for a 1.3 -> 2.0 upgrade: 2.0's comes first), then a
 * migration or upgrade guide before a breaking-changes list, a what's-new page and a changelog.
 */
export function guideOrder(rel: string, span: UpgradeSpan): [number, number] {
  const crossed = versionLines(rel.replace(DOC_EXT, "")).filter((l) => lineRelation(l, span) === "crossed");
  const newest = crossed.reduce((n, l) => Math.max(n, l.major * 1000 + (l.minor ?? 0)), -1);
  const base = rel.split("/").pop() ?? rel;
  const word = /migrat|upgrad/i.test(base) ? 0 : /breaking/i.test(base) ? 1 : /whats[-_]?new|what-s-new/i.test(base) ? 2 : /migrat|upgrad/i.test(rel) ? 3 : 4;
  return [-newest, word];
}

// ---------------------------------------------------------------------------------------------
// Reading a guide as sections
// ---------------------------------------------------------------------------------------------

export interface DocSection {
  level: number;
  heading: string;
  /** Prose and inline code, without code blocks, as plain text (paragraphs separated by blank lines). */
  prose: string;
}

const FENCE = /^\s*(```|~~~)/;
/** Prose length past which a section's code lines are no longer added. */
const CODE_KEEP = 6000;
const RST_ADORN = /^([=\-~^"'`#*+:._])\1{2,}\s*$/;

/** Markdown/MDX inline markup to plain text: links to their text, tags and anchors dropped. */
function mdInline(text: string): string {
  return text
    // (Each closing bracket is optional and looked at after: with none left, no later opening is closed either.)
    .replace(/!\[[^\]]*(?:\](?:\([^)]*(\)?))?)?/g, (all, closed?: string) => (closed ? "" : all))
    .replace(/\[([^\]]+)(?:\](?:\([^)]*(\)?))?)?/g, (all, words: string, closed?: string) => (closed ? words : all))
    .replace(/\{#[\w-]+\}/g, "")
    .replace(/<\/?[A-Za-z][^<>]*>/g, " ")
    .replace(/\{\/\*(?:(?!\*\/\}).)*(\*\/\})?/g, (all, closed?: string) => (closed ? "" : all))
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/[ \t]+/g, " ")
    .trim();
}

/** reStructuredText inline markup to plain text: roles to their text, ``literals`` to `literals`. */
function rstInline(text: string): string {
  return text
    // A role's text: its explicit title (`Title <target>`), else the target without Sphinx's module-alias
    // prefix (:class:`_orm.DeclarativeBase` -> `DeclarativeBase`), the last part only after `~`.
    .replace(/:[\w.:+-]{1,200}:`(~?)\.?(?:_[A-Za-z]+\.)?([^`<]*[^`<\s])\s*(?:<[^>`]*>)?`/g, (_all, tilde: string, target: string) => `\`${tilde ? (target.split(".").pop() ?? target) : target}\``)
    .replace(/``([^`]+)``/g, "`$1`")
    .replace(/`([^`<]*[^`<\s])\s*<[^>`]+>`__?/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/[ \t]+/g, " ")
    .trim();
}

/** Sections of a Markdown or MDX document: ATX and setext headings; front matter, code blocks and MDX import lines skipped. */
export function parseMarkdownSections(text: string): DocSection[] {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const out: DocSection[] = [];
  let current: DocSection = { level: 0, heading: "", prose: "" };
  const push = () => {
    current.prose = current.prose.replace(/\n{3,}/g, "\n\n").trim();
    if (current.heading || current.prose) out.push(current);
  };
  let i = 0;
  if (lines[0]?.trim() === "---") {
    const end = lines.indexOf("---", 1);
    if (end > 0) i = end + 1;
  }
  let fence: string | null = null;
  for (; i < lines.length; i++) {
    const line = lines[i];
    const f = FENCE.exec(line);
    if (f) {
      fence = fence === null ? f[1] : fence === f[1] ? null : fence;
      continue;
    }
    if (fence) {
      // Code is kept, indented as code, so a guide's before/after lines reach the answer (H5).
      if (line.trim() !== "" && current.prose.length < CODE_KEEP) current.prose += `    ${line.trim()}\n`;
      continue;
    }
    if (/^\s*(?:import|export)\s.+(?:from\s|=)/.test(line)) continue;
    const atx = /^(#{1,6})\s+(.*?)\s*#*\s*$/.exec(line.slice(0, 2000));
    const next = lines[i + 1];
    const setext = !atx && line.trim() !== "" && next !== undefined && /^\s*(=+|-+)\s*$/.test(next) && !/^\s*[-*+]\s/.test(line) && next.trim().length >= 3;
    if (atx || setext) {
      push();
      current = { level: atx ? atx[1].length : next!.trim()[0] === "=" ? 1 : 2, heading: mdInline(atx ? atx[2] : line), prose: "" };
      if (setext) i++;
      continue;
    }
    current.prose += `${mdInline(line)}\n`;
  }
  push();
  return out;
}

/** Sections of a reStructuredText document: over- and underlined titles, levels in order of first use; literal blocks and directives skipped. */
export function parseRstSections(text: string): DocSection[] {
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const out: DocSection[] = [];
  const styles: string[] = [];
  let current: DocSection = { level: 0, heading: "", prose: "" };
  const push = () => {
    current.prose = current.prose.replace(/\n{3,}/g, "\n\n").trim();
    if (current.heading || current.prose) out.push(current);
  };
  /** Indent of a block being skipped (literal block, code directive), or null. */
  let skipIndent: number | null = null;
  let literalNext = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const indent = line.length - line.trimStart().length;
    if (skipIndent !== null) {
      // Code is kept (indented as code): prompt_toolkit's two forced lines were in a code block (H5).
      if (line.trim() === "" || indent > skipIndent) {
        if (line.trim() !== "" && current.prose.length < CODE_KEEP) current.prose += `    ${line.trim()}\n`;
        continue;
      }
      skipIndent = null;
    }
    const over = RST_ADORN.exec(line);
    const title = lines[i + 1];
    const under = lines[i + 2];
    // Overline, title, underline.
    if (over && title !== undefined && title.trim() !== "" && under !== undefined && RST_ADORN.test(under) && under.trim()[0] === over[1]) {
      push();
      const style = `o${over[1]}`;
      if (!styles.includes(style)) styles.push(style);
      current = { level: styles.indexOf(style) + 1, heading: rstInline(title.trim()), prose: "" };
      i += 2;
      continue;
    }
    // Title, underline at least as long as the title (3 at least).
    if (title !== undefined && line.trim() !== "" && indent === 0 && RST_ADORN.test(title) && title.trim().length >= Math.min(line.trim().length, 3) && !RST_ADORN.test(line)) {
      push();
      const style = `u${title.trim()[0]}`;
      if (!styles.includes(style)) styles.push(style);
      current = { level: styles.indexOf(style) + 1, heading: rstInline(line.trim()), prose: "" };
      i += 1;
      continue;
    }
    if (/^\s*\.\.\s+_[\w\s-]+:\s*$/.test(line)) continue;
    const directive = /^(\s*)\.\.\s+([\w:-]{1,200})::(.*)$/.exec(line);
    if (directive) {
      const name = directive[2].toLowerCase();
      // Admonitions hold prose; everything else (code, includes, tables of contents) is skipped.
      if (!/^(?:note|warning|tip|important|caution|attention|admonition|versionchanged|versionadded|deprecated|seealso)$/.test(name)) skipIndent = directive[1].length;
      else if (directive[3].trim()) current.prose += `${rstInline(directive[3].trim())}\n`;
      continue;
    }
    if (literalNext && line.trim() !== "" && indent > 0) {
      skipIndent = 0;
      literalNext = false;
      continue;
    }
    if (line.trim() !== "") literalNext = /::\s*$/.test(line);
    current.prose += `${rstInline(line.replace(/::\s*$/, ":"))}\n`;
  }
  push();
  return out;
}

export function parseGuideSections(path: string, text: string): DocSection[] {
  return /\.rst$/i.test(path) ? parseRstSections(text) : parseMarkdownSections(text);
}


/** A heading that opens upgrade advice inside a larger document: "Upgrading From uuid@3.x", "Migration guide". */
const UPGRADE_HEADING = /^(?:upgrad\w*|migrat\w*)\b|\b(?:upgrading|migrating|migration guide|upgrade guide|upgrade notes|breaking changes)\b/i;

/** GitHub's heading anchor: lower case, punctuation dropped, spaces as dashes. */
function slugOf(heading: string): string {
  return heading.toLowerCase().trim().replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/\s/g, "-");
}

/**
 * The upgrade sections of a document that is not itself a guide (a README: uuid's "Upgrading From
 * uuid@3.x", cron's "Upgrading to v3"), each with its sub-sections, as `<path>#<anchor>` documents.
 * The document's other parts are not read as a guide (H3: "no migration or upgrade guide" was said of
 * projects whose README holds one).
 */
export function upgradeSectionsOf(path: string, text: string): Array<{ path: string; text: string }> {
  const all = parseGuideSections(path, text);
  const out: Array<{ path: string; text: string }> = [];
  for (let i = 0; i < all.length && out.length < 4; i++) {
    const s = all[i];
    if (!s.heading || s.level === 0 || !UPGRADE_HEADING.test(s.heading)) continue;
    const parts = [s];
    let j = i + 1;
    for (; j < all.length && (all[j].level === 0 || all[j].level > s.level); j++) parts.push(all[j]);
    const body = parts.map((x) => `${x.heading ? `${"#".repeat(Math.max(1, x.level))} ${x.heading}\n\n` : ""}${x.prose}`).join("\n\n");
    if (body.replace(/\s+/g, "").length > s.heading.length + 40) out.push({ path: `${path}#${slugOf(s.heading)}`, text: body });
    i = j - 1;
  }
  return out;
}