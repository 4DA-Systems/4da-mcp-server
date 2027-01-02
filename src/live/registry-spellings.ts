// SPDX-License-Identifier: Apache-2.0
/**
 * The npm package managers' registry settings, read in every spelling their own parsers accept, and a
 * conservative net under those readers (review 5 of the privacy code, 2026-12-20).
 *
 * Four review rounds of the hold logic and two of this code taught one lesson: a reader that emulates a
 * tool's parser spelling by spelling keeps missing spellings, and every miss reads as PUBLIC, which sends
 * the project's private package names to OSV.dev, the registries and Hacker News. The review found twelve
 * more: an `.npmrc` `[section]` or `REGISTRY=` that overrode the private `registry=`, a lone CR as a line
 * end, `userconfig=` inside an `.npmrc`, Yarn 1's `.yarnrc`, `.yarnrc.yml` keys repeated, quoted, written as
 * a flow mapping or with the value on the next line, bunfig.toml's `[install.registry]` table and dotted
 * keys, pnpm's own rc file, escapes that turn the public host into userinfo.
 *
 * So each file is read twice:
 * 1. Precisely, as its tool's own parser reads it (npm's `ini` decode, Yarn 1's rc grammar, YAML, TOML):
 *    the setting the tool uses, and the scopes it maps. These give exact reasons.
 * 2. A net: EVERY setting whose key path is registry-like (any section or table, any letter case, quoted or
 *    dotted), and every line the parser could not place that names a URL beside a registry-like key. Any
 *    of them whose value, under any reading, is not a plain public registry URL makes npm private for the
 *    project (registryNetHits). A scope mapping the precise reader read is left to it (scope-wide).
 *
 * The error is one-sided on purpose: a setting no tool reads (a `registry=` under an unrelated section)
 * withholds a public project, with a reason that names the file and the setting.
 */

import { BOUND_WORDS, configTextBound, isJsSpace, MAX_CONFIG_KEY, MAX_CONFIG_NESTING, urlTokens, withoutPublishWords } from "./config-limits.js";
import { judgeRegistry, literalReading, type RegistryJudgement, type RegistryReader } from "./registry-env.js";
import { isPublicNpmRegistry, stripComment } from "./private-hosts.js";
import { mayNameSource, type SettingsKind } from "./hidden-source.js";
import { sourceByLines } from "./line-readers.js";
import { multilineEnd, tomlSyntaxProblem } from "./toml-syntax.js";

/** Physical lines, every line end the tools split on (CRLF, CR alone, LF). */
export const physicalLines = (content: string): string[] => {
  // One file is split by several readers in a row (the precise reader, then the net): the last split is kept.
  if (content !== lastSplit.text) lastSplit = { text: content, lines: content.split(/\r\n|\r|\n/) };
  return lastSplit.lines.slice();
};
let lastSplit: { text: string; lines: string[] } = { text: "", lines: [""] };

// ---------------------------------------------------------------------------------------------
// ini: npm's `ini` package (4.x) decode, as npm, pnpm and Yarn 1 read an `.npmrc`
// ---------------------------------------------------------------------------------------------

/** One `key=value` line of an ini file. */
export interface IniEntry {
  /** The `[section]` it is under; null at the top level (only top-level keys are npm settings). */
  section: string | null;
  /** The key as ini reads it (quotes, escapes and a trailing `[]` taken off). */
  key: string;
  /** The value as ini reads it (`unsafe`): quotes off, `\;` `\#` `\\` read, a `;` or `#` comment cut. Null for a key with no `=`. */
  value: string | null;
  /** The value's text as written after `=`, trimmed: another reader may take it as it is (pnpm keeps `\;`). */
  written: string | null;
  /** Index of its physical line. */
  line: number;
}

const iniQuoted = (v: string): boolean => (v.startsWith('"') && v.endsWith('"')) || (v.startsWith("'") && v.endsWith("'"));

/** ini's `unsafe`: a value or key as ini reads it. */
export function iniUnsafe(raw: string): string {
  const val = raw.trim();
  if (iniQuoted(val) && val.length >= 2) {
    const inner = val.startsWith("'") ? val.slice(1, -1) : val;
    try {
      const parsed: unknown = JSON.parse(inner);
      return typeof parsed === "string" ? parsed : String(parsed);
    } catch {
      return inner;
    }
  }
  let esc = false;
  let out = "";
  for (const c of val) {
    if (esc) {
      out += "\\;#".includes(c) ? c : `\\${c}`;
      esc = false;
    } else if (c === ";" || c === "#") break;
    else if (c === "\\") esc = true;
    else out += c;
  }
  if (esc) out += "\\";
  return out.trim();
}

const INI_LINE = /^\[([^\]]*)\]\s*$|^([^=]+)(=(.*))?$/i;

/**
 * Every entry of an ini file in order, duplicates kept, with the lines ini skips (`ignored`: a line that
 * is neither a comment nor `key=value` nor `[section]`). Lines split on CR, LF or both, as ini splits.
 */
export function iniEntries(content: string): { entries: IniEntry[]; ignored: number[] } {
  const entries: IniEntry[] = [];
  const ignored: number[] = [];
  let section: string | null = null;
  const lines = physicalLines(content);
  for (let n = 0; n < lines.length; n++) {
    const line = lines[n];
    if (!line || /^\s*[;#]/.test(line) || /^\s*$/.test(line)) continue;
    const m = INI_LINE.exec(line);
    if (!m) {
      ignored.push(n);
      continue;
    }
    if (m[1] !== undefined) {
      section = iniUnsafe(m[1]);
      continue;
    }
    const keyRaw = iniUnsafe(m[2]);
    const key = keyRaw.length > 2 && keyRaw.endsWith("[]") ? keyRaw.slice(0, -2) : keyRaw;
    entries.push({ section, key, value: m[3] ? iniUnsafe(m[4] ?? "") : null, written: m[3] ? (m[4] ?? "").trim() : null, line: n });
  }
  return { entries, ignored };
}

// ---------------------------------------------------------------------------------------------
// Yarn 1's `.yarnrc` (its lockfile grammar: `key value`, `key "value"`, `"key": "value"`, nesting)
// ---------------------------------------------------------------------------------------------

/** One `key value` of a Yarn 1 rc file. */
export interface Yarn1Entry {
  /** The key as written, quotes taken off (`--registry`, `@acme:registry`). */
  key: string;
  /** The value as Yarn 1 reads it (a quoted string JSON-decoded), null when none is on the line. */
  value: string | null;
  /** The value's text as written. */
  written: string | null;
  /** Indentation (0: a top-level setting). */
  indent: number;
  line: number;
}

/** A quoted Yarn 1 / JSON string at the start of `text`: its end and value, or null. */
function jsonStringAt(text: string): { end: number; value: string } | null {
  if (text[0] !== '"') return null;
  for (let i = 1; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === '"') {
      const body = text.slice(0, i + 1);
      try {
        return { end: i + 1, value: JSON.parse(body) as string };
      } catch {
        return { end: i + 1, value: body.slice(1, -1) };
      }
    }
  }
  return null;
}

/**
 * The entries of a Yarn 1 rc file. Yarn 1 reads it with its lockfile tokenizer: a bare word starts with a
 * letter, `/`, `.` or `-` and runs to a space, `:` or `,` (so an unquoted URL is not one value); a string is
 * a JSON string; `#` starts a comment; CR alone ends a line. `key:` with nothing after it opens a nested
 * block. Lines it cannot read are in `ignored`.
 */
export function yarn1RcEntries(content: string): { entries: Yarn1Entry[]; ignored: number[] } {
  const entries: Yarn1Entry[] = [];
  const ignored: number[] = [];
  const lines = physicalLines(content);
  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n];
    const indent = raw.length - raw.trimStart().length;
    let text = raw.trimStart();
    if (!text || text.startsWith("#")) continue;
    let key: string;
    const quotedKey = jsonStringAt(text);
    if (quotedKey) {
      key = quotedKey.value;
      text = text.slice(quotedKey.end);
    } else {
      const m = /^[^\s:,"#]+/.exec(text);
      if (!m) {
        ignored.push(n);
        continue;
      }
      key = m[0];
      text = text.slice(m[0].length);
    }
    text = text.replace(/^\s*:?\s*/, "");
    const quotedValue = jsonStringAt(text);
    let value: string | null = null;
    let written: string | null = null;
    if (quotedValue) {
      value = quotedValue.value;
      written = text.slice(0, quotedValue.end);
    } else {
      const m = /^[^\s#]+/.exec(text);
      if (m) {
        // Yarn 1 cuts a bare word at a `:` (an unquoted URL is not one value to it, and it then uses no
        // registry from the line); the word is taken whole here, so the net judges the URL written.
        written = m[0];
        value = m[0];
      }
    }
    entries.push({ key, value, written, indent, line: n });
  }
  return { entries, ignored };
}

// ---------------------------------------------------------------------------------------------
// TOML key paths (bunfig.toml): tables, dotted and quoted keys, inline tables
// ---------------------------------------------------------------------------------------------

/** One `key = value` of a TOML file, with its whole key path. */
export interface TomlPath {
  /**
   * Table and key segments, quotes taken off and a basic-string key's escapes read (`"registr\u0079"` is
   * `registry`: review 8, B8), case kept. An element of an array of tables (`[[tool.uv.index]]`, or an
   * inline `source = [{ ... }]`) is the segment `[n]`, n counting from 0.
   */
  path: string[];
  /** The value's text as written (a string still quoted), comments taken off, a value that spans lines joined with spaces. */
  value: string;
  line: number;
}

/** The end (exclusive) of the basic string whose opening quote is at `open`, or -1 when it does not close. */
function basicStringEnd(text: string, open: number): number {
  for (let i = open + 1; i < text.length; i++) {
    if (text[i] === "\\") i++;
    else if (text[i] === '"') return i + 1;
  }
  return -1;
}

/** Split `a."b.c".d` into its segments, quotes taken off, a basic string's escapes read. */
export function tomlKeySegments(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  let cur = "";
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      const end = basicStringEnd(text, i);
      if (end < 0) return [...out, cur + text.slice(i)].map((s) => s.trim());
      cur += tomlUnescape(text.slice(i + 1, end - 1));
      i = end;
    } else if (c === "'") {
      const close = text.indexOf(c, i + 1);
      if (close < 0) return [...out, cur + text.slice(i)].map((s) => s.trim());
      cur += text.slice(i + 1, close);
      i = close + 1;
    } else if (c === ".") {
      out.push(cur.trim());
      cur = "";
      i++;
    } else {
      cur += c;
      i++;
    }
  }
  out.push(cur.trim());
  return out;
}

/** The end of the TOML key at the start of `text` (before its `=`), or -1. */
function tomlKeyEnd(text: string): number {
  let quote: string | null = null;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (quote === '"' && c === "\\") i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "=") return i;
  }
  return -1;
}

/** Where a TOML value scan is: outside strings, or in a basic, literal, multi-line basic or multi-line literal string. */
const enum TomlMode {
  Normal,
  Basic,
  Literal,
  MultiBasic,
  MultiLiteral,
}

/** A scan of one TOML value across the lines it spans: where it is, its bracket depth, and the deepest it went. */
interface TomlScan {
  mode: TomlMode;
  depth: number;
  deepest: number;
  /** Set when a bracket closed that none had opened: the value is no TOML. */
  stray?: true;
}

/**
 * One line of a TOML value, scanned on from `scan`: the line without its comment (a `#` outside every
 * string), the scan moved to its end. A one-line string ends at the line's end. One pass, so a value that
 * spans many lines is read in time linear in its length (the old reading rescanned the whole value for
 * every line it added).
 */
function scanTomlLine(text: string, scan: TomlScan): string {
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    switch (scan.mode) {
      case TomlMode.Normal:
        if (c === "#") return text.slice(0, i);
        if (c === '"') {
          if (text.startsWith('"""', i)) {
            scan.mode = TomlMode.MultiBasic;
            i += 2;
          } else scan.mode = TomlMode.Basic;
        } else if (c === "'") {
          if (text.startsWith("'''", i)) {
            scan.mode = TomlMode.MultiLiteral;
            i += 2;
          } else scan.mode = TomlMode.Literal;
        } else if (c === "[" || c === "{") {
          scan.depth++;
          if (scan.depth > scan.deepest) scan.deepest = scan.depth;
        } else if (c === "]" || c === "}") {
          if (scan.depth === 0) scan.stray = true;
          else scan.depth--;
        }
        break;
      case TomlMode.Basic:
        if (c === "\\") i++;
        else if (c === '"') scan.mode = TomlMode.Normal;
        break;
      case TomlMode.Literal:
        if (c === "'") scan.mode = TomlMode.Normal;
        break;
      case TomlMode.MultiBasic:
        if (c === "\\") i++;
        else if (text.startsWith('"""', i)) {
          scan.mode = TomlMode.Normal;
          i = multilineEnd(text, i) - 1;
        }
        break;
      case TomlMode.MultiLiteral:
        if (text.startsWith("'''", i)) {
          scan.mode = TomlMode.Normal;
          i = multilineEnd(text, i) - 1;
        }
        break;
    }
  }
  if (scan.mode === TomlMode.Basic || scan.mode === TomlMode.Literal) scan.mode = TomlMode.Normal;
  return text;
}

const tomlValueOpen = (scan: TomlScan): boolean => scan.depth > 0 || scan.mode === TomlMode.MultiBasic || scan.mode === TomlMode.MultiLiteral;

/**
 * A TOML table header (`[a.b]`, `[[a."b"]]`, a comment after it allowed): its key segments and whether it
 * is an array of tables, or null for any other line. Read by position (the regular expression it replaces
 * was quadratic in a run of blanks inside the brackets: review 8, the MAJOR).
 */
export function tomlHeaderLine(line: string): { segments: string[]; array: boolean } | null {
  const text = line.trim();
  if (!text.startsWith("[")) return null;
  const array = text.startsWith("[[");
  let i = array ? 2 : 1;
  const start = i;
  for (; i < text.length; i++) {
    const c = text[i];
    if (c === '"') {
      const end = basicStringEnd(text, i);
      if (end < 0) return null;
      i = end - 1;
    } else if (c === "'") {
      const close = text.indexOf("'", i + 1);
      if (close < 0) return null;
      i = close;
    } else if (c === "]") break;
  }
  if (i >= text.length) return null;
  const key = text.slice(start, i).trim();
  if (!key) return null;
  i++;
  if (array) {
    if (text[i] !== "]") return null;
    i++;
  }
  const rest = text.slice(i).trimStart();
  if (rest !== "" && !rest.startsWith("#")) return null;
  return { segments: tomlKeySegments(key), array };
}

/** The index after the TOML string that opens at `i` (`"..."`, `'...'`, `"""..."""`, `'''...'''`), or the text's end when it does not close. */
function tomlStringEnd(text: string, i: number): number {
  if (text.startsWith('"""', i)) {
    for (let j = i + 3; j < text.length; j++) {
      if (text[j] === "\\") j++;
      else if (text.startsWith('"""', j)) return multilineEnd(text, j);
    }
    return text.length;
  }
  if (text.startsWith("'''", i)) {
    const close = text.indexOf("'''", i + 3);
    return close < 0 ? text.length : multilineEnd(text, close);
  }
  if (text[i] === '"') {
    const end = basicStringEnd(text, i);
    return end < 0 ? text.length : end;
  }
  const close = text.indexOf("'", i + 1);
  return close < 0 ? text.length : close + 1;
}

/** The inner text of a bracketed value (`{ ... }` or `[ ... ]`): from after its opening bracket to before the bracket that closes it. */
function bracketBody(value: string): string {
  let depth = 0;
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c === '"' || c === "'") {
      i = tomlStringEnd(value, i) - 1;
      continue;
    }
    if (c === "[" || c === "{") depth++;
    else if ((c === "]" || c === "}") && --depth === 0) return value.slice(1, i);
  }
  return value.slice(1);
}

/**
 * Every string of a TOML value (one string, or an array of them, nested arrays and inline tables
 * included), a basic string's escapes read. One pass.
 */
export function tomlValueStrings(value: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const c = value[i];
    if (c !== '"' && c !== "'") continue;
    const end = tomlStringEnd(value, i);
    const triple = value.startsWith('"""', i) || value.startsWith("'''", i);
    const inner = value.slice(i + (triple ? 3 : 1), Math.max(i + (triple ? 3 : 1), end - (triple ? 3 : 1)));
    out.push(c === '"' ? tomlUnescape(inner) : inner);
    i = end - 1;
  }
  return out;
}

/** The top-level `key = value` pairs of an inline table's body (`url = "x", token = "y"`), split at commas outside quotes and brackets. */
function inlinePairs(body: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (c === '"' || c === "'") i = tomlStringEnd(body, i) - 1;
    else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") depth--;
    else if (c === "," && depth === 0) {
      out.push(body.slice(start, i));
      start = i + 1;
    }
  }
  out.push(body.slice(start));
  return out.map((s) => s.trim()).filter(Boolean);
}

/** What tomlPaths read of a TOML file. */
export interface TomlRead {
  paths: TomlPath[];
  /** Every table the file writes, by a header or as an inline table, one that holds nothing (`[workspace]` alone) included. */
  tables: string[][];
  /** Lines that are no header, no `key = value`, no comment and not blank: the raw net reads them. */
  ignored: number[];
  /** Set when the file is past a bound (config-limits.ts BOUND_WORDS) or is not TOML (toml-syntax.ts): it was not read whole. */
  unread: string | null;
  /** `unread` is a bound: what the text holds was not looked at. */
  bounded?: true;
}

/** The most characters of a file that is no TOML that are looked through, and read a second time: such a file past it is not read. */
const MOST_LOOKED_THROUGH = 512 * 1024;

/**
 * Every key path of a TOML file: a table header's segments (an array of tables' element counted), then
 * the key's (dotted, quoted, escapes read), and an inline table's keys under it (`registry = { url = "..." }`
 * is `registry.url`), and each inline table of an array (`source = [{ url = "..." }]` is `source.[0].url`;
 * the array itself is a path too, with its whole text). A value that spans lines (an array, an inline
 * table, a multi-line string) is joined with spaces. A line that is no header and no `key = value` is in
 * `ignored`. One pass over the text (review 8, the MAJOR); a file past a size, line or nesting bound, or
 * whose last value never closes, is `unread` and its ecosystem fails closed. This is the one TOML reader
 * for every registry setting the rules read: bunfig.toml, pyproject.toml, uv.toml, Pipfile and
 * `.cargo/config.toml` (review 8, B5).
 *
 * `kind`: whose settings these are. A text that is not TOML and that could name no source of packages (hidden-source.ts) is
 * read as far as it goes, and is not `unread`; with no kind every such text is. For Bun, by what its parser takes.
 */
export function tomlPaths(content: string, kind?: SettingsKind): TomlRead {
  const read = readToml(content, kind === "bun");
  if (read.unread === null || kind === undefined || read.bounded || content.length > MOST_LOOKED_THROUGH || mayNameSource(content, kind) || sourceByLines(content, kind)) return read;
  const again = readToml(content, kind === "bun", true);
  return again.bounded ? again : { ...again, unread: null };
}

/**
 * A header of plain names, alone on its line: it ends a value that a slip left open, in a file that is no TOML and is read as
 * far as it goes. Else one bracket lost took the rest of the file for a list, and a source below it that the text test did not
 * know was sent with nobody asking (review of 2026-12-30, F1; 6.7.2 ended the value there too).
 */
const PLAIN_HEADER = /^\[\[?[ \t]*[A-Za-z0-9_-][A-Za-z0-9_."'@ \t-]*\]\]?(?:[ \t]*#.*)?$/;

function readToml(content: string, bun: boolean, recover = false): TomlRead {
  const paths: TomlPath[] = [];
  const tables: string[][] = [];
  const ignored: number[] = [];
  const bound = configTextBound(content);
  if (bound) return { paths, tables, ignored, unread: bound, bounded: true };
  const lines = physicalLines(content);
  let table: string[] = [];
  const arrays = new Map<string, number>();
  let unread: string | null = null;
  /** The keys written so far, each by the table it is in: which element of an array of tables that is counts too. */
  const written = new Map<string, string>();
  /** The names tables were opened by: one that is a key as well is written twice (`index = [ ... ]` and `[[tool.uv.index]]`). */
  const opened = new Set<string>();
  let inTable = "";
  let tooLong = false;
  const add = (path: string[], valueText: string, line: number) => {
    const value = valueText.trim();
    // Both sides of a conflict kept, no marker line left: `registry = "https://..."` twice in one table. Each reader takes one
    // of the two, and where that was the public one the company's was not seen: its crate was looked up with nobody asking,
    // where 6.7.2 withheld it (the last look at the check, F3, 2026-12-30). No tool reads a key written twice.
    const key = inTable + path.slice(table.length).map((part) => `\0${part}\u0001`).join("");
    if (key.length > MAX_CONFIG_KEY) {
      tooLong = true;
      return;
    }
    // (The same value twice hides nothing.)
    const before = written.get(key) ?? (opened.has(key) ? "[" : undefined);
    if (before !== undefined && before !== value) unread ??= `writes a key twice (line ${line + 1}), so it was not read`;
    written.set(key, value);
    if (value.startsWith("{")) tables.push(path);
    if (value.startsWith("{")) {
      for (const pair of inlinePairs(bracketBody(value))) {
        const eq = tomlKeyEnd(pair);
        if (eq > 0) add([...path, ...tomlKeySegments(pair.slice(0, eq))], pair.slice(eq + 1), line);
      }
      return;
    }
    paths.push({ path, value, line });
    if (value.startsWith("[")) {
      const elements = inlinePairs(bracketBody(value));
      for (const [k, element] of elements.entries()) if (element.startsWith("{")) add([...path, `[${k}]`], element, line);
    }
  };
  for (let n = 0; n < lines.length; n++) {
    const raw = lines[n];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const uneven = recover ? /^(\[\[?)([A-Za-z0-9_. \t-]+)\]\]?(?:[ \t]*#.*)?$/.exec(trimmed) : null;
    const header = tomlHeaderLine(trimmed) ?? (uneven && uneven[2].trim() ? { segments: tomlKeySegments(uneven[2].trim()), array: uneven[1] === "[[" } : null);
    if (header) {
      table = header.segments;
      if (header.array) {
        const key = table.join("\0");
        const k = arrays.get(key) ?? 0;
        arrays.set(key, k + 1);
        table = [...table, `[${k}]`];
      }
      inTable = elementOf(header.segments, arrays, n);
      const name = `${elementOf(header.segments.slice(0, -1), arrays, n)}\0${header.segments[header.segments.length - 1]}\u0001`;
      if (written.has(name)) unread ??= `writes a key twice (line ${n + 1}), so it was not read`;
      opened.add(name);
      tables.push(table);
      continue;
    }
    const eq = tomlKeyEnd(trimmed);
    if (eq <= 0) {
      // A table header that is not one (`[[tool.uv.index]`, a bracket missing): the keys below it were read into the
      // table before it, so the index it names was not seen, and its packages were looked up with nobody asking (the
      // last look at the six commits, F2, 2026-12-29; new in this release: 6.7.2 withheld them). No tool reads such a
      // file, and it is on its way to one that does: it is not read, and its ecosystem fails closed. A value that spans
      // lines never comes here (it is joined above), so in a file that is TOML no line here begins with a bracket.
      if (trimmed.startsWith("[")) unread = `has a table header that is not valid (line ${n + 1}), so it was not read`;
      ignored.push(n);
      continue;
    }
    // A value left open (an array, an inline table, a multi-line string) runs on to the lines below.
    const scan: TomlScan = { mode: TomlMode.Normal, depth: 0, deepest: 0 };
    let value = scanTomlLine(trimmed.slice(eq + 1), scan);
    const start = n;
    while (tomlValueOpen(scan) && n + 1 < lines.length && !(recover && PLAIN_HEADER.test(lines[n + 1].trim()))) value += ` ${scanTomlLine(lines[++n].trim(), scan)}`;
    if (scan.deepest > MAX_CONFIG_NESTING) return { paths, tables, ignored, unread: BOUND_WORDS.nesting, bounded: true };
    if (tomlValueOpen(scan)) unread = `has a value that is not closed (line ${start + 1}), so it was not read`;
    // The other half of the same slip: `zq-lib =  index = "corp" }`, the opening brace lost. The value read as a plain
    // one, the pin to the company's index was not seen, and the package was looked up with nobody asking (the lead's
    // sweep of broken files, 2026-12-29: of 3,822 forms, one of the three that this release sent and 6.7.2 withheld).
    else if (scan.stray) unread = `has a bracket that closes nothing (line ${start + 1}), so it was not read`;
    add([...table, ...tomlKeySegments(trimmed.slice(0, eq))], value, start);
    if (tooLong) return { paths, tables, ignored, unread: BOUND_WORDS.key, bounded: true };
  }
  // What this reader passes over is no longer passed over in silence: a line it could not place, an element behind a
  // comma that is not there, a header with a bracket lost. It reads what it can and asks the one check of the package
  // whether that was TOML (toml-syntax.ts); a file that is not is not read, whatever was broken in it. Three reviews in
  // a row had each found one more such slip, and each sent a private name with nobody asking (2026-12-29).
  const problem = unread === null ? tomlSyntaxProblem(content, { shown: false, bun }) : null;
  if (problem !== null) unread = `is not TOML (${problem}), so it was not read`;
  return { paths, tables, ignored, unread };
}

/**
 * Which table a header opens: its name, and for each array of tables on the way (`[[a]]`, then `[a.b]`) the element that is
 * open now, so that `[a.b]` below two elements of `a` is two tables. A name of more parts than any setting has is a table of its own (`line`): the work
 * for one header is the square of its parts.
 */
function elementOf(segments: string[], arrays: ReadonlyMap<string, number>, line: number): string {
  if (segments.length > 32) return `\u0001${line}`;
  let at = "";
  let prefix = "";
  for (const [i, segment] of segments.entries()) {
    prefix = i === 0 ? segment : `${prefix}\0${segment}`;
    at += `\0${segment}\u0001${arrays.get(prefix) ?? ""}`;
  }
  return at;
}

/**
 * How many dependencies a Cargo.toml or a pyproject.toml declares, in any spelling TOML has for them:
 * `[dependencies.<name>]`, `dependencies.<name>.version` at the root, `["dependencies"]`, `[dev_dependencies]`,
 * `[tool.poetry.dependencies.<name>]`, `[tool.poetry] dependencies = { .. }`, `[tool.uv.sources]`. The readers that
 * count a manifest's dependencies line by line see none of these, and a manifest with nothing counted was no
 * project: nothing read where its packages come from (cloud review 2026-12-22, F15). 0 when the file is not read
 * whole (its syntax problem is said elsewhere).
 */
export function tomlDependencyEntries(content: string, kind: "cargo" | "pyproject"): number {
  let read: TomlRead;
  try {
    read = tomlPaths(content);
  } catch {
    return 0;
  }
  if (read.unread) return 0;
  const segment = (s: string | undefined) => (s ?? "").toLowerCase().replace(/_/g, "-");
  const deps = (s: string | undefined) => /^(?:dev-|build-)?dependencies$/.test(segment(s));
  const seen = new Set<string>();
  let listed = 0;
  for (const { path: at, value } of read.paths) {
    const s = at.map(segment);
    // The lists of requirements too, which the line reader misses behind `[project] # a comment` (2027-01-02).
    if (kind === "pyproject" && /^(?:project\0dependencies|(?:project\0optional-dependencies|dependency-groups|tool\0pdm\0dev-dependencies)\0[^\0]+|tool\0uv\0dev-dependencies)$/.test(s.join("\0"))) listed += tomlValueStrings(value).length;
    // Where the dependency's own key is.
    let key = -1;
    if (kind === "cargo") key = deps(at[0]) ? 1 : s[0] === "workspace" && deps(at[1]) ? 2 : s[0] === "target" && deps(at[2]) ? 3 : -1;
    else if (s[0] === "tool" && s[1] === "poetry") key = s[2] === "dependencies" || s[2] === "dev-dependencies" ? 3 : s[2] === "group" && s[4] === "dependencies" ? 5 : -1;
    else if (s[0] === "tool" && s[1] === "uv" && s[2] === "sources") key = 3;
    if (key < 0 || at.length <= key || (kind === "pyproject" && s[key] === "python")) continue;
    seen.add(at.slice(0, key + 1).join("\0"));
  }
  return seen.size + listed;
}

/** A TOML string's text: a basic string with its escapes read, a literal or multi-line one as written; `$NAME` with no quotes as itself; null for no string. */
export function tomlStringValue(value: string, decode: boolean): string | null {
  const v = value.trim();
  const triple = /^("""|''')([\s\S]*?)\1/.exec(v);
  if (triple) return triple[1] === '"""' && decode ? tomlUnescape(triple[2]) : triple[2];
  const basic = /^"((?:[^"\\]|\\.)*)"/.exec(v);
  if (basic) return decode ? tomlUnescape(basic[1]) : basic[1];
  const literal = /^'([^']*)'/.exec(v);
  if (literal) return literal[1];
  // `url = $REGISTRY` in a bunfig.toml: Bun reads the string "$REGISTRY" and expands it, as it does the quoted one.
  return /^\$[A-Za-z_]\w*$/.test(v) ? v : null;
}

const TOML_ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\x1b", '"': '"', "\\": "\\" };

/** TOML basic-string escapes read (`\u0040`, `\U00000040`, and TOML 1.1's `\x40` and `\e`). */
export function tomlUnescape(text: string): string {
  return text.replace(/\\(u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|x[0-9A-Fa-f]{2}|[\s\S])/g, (m: string, e: string) => {
    if (e.length > 1) {
      const cp = parseInt(e.slice(1), 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return TOML_ESCAPES[e] ?? m;
  });
}

// ---------------------------------------------------------------------------------------------
// YAML double-quoted escapes (js-yaml, which Yarn 2+ parses .yarnrc.yml with)
// ---------------------------------------------------------------------------------------------

const YAML_ESCAPES: Record<string, string> = { "0": "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", N: "\x85", _: "\xa0", L: "\u2028", P: "\u2029" };

/** A YAML double-quoted scalar's escapes read (`\x40`, `\u0040`, `\U00000040`, `\/`...). */
export function yamlUnescape(text: string): string {
  return text.replace(/\\(x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}|[\s\S])/g, (m: string, e: string) => {
    if (e.length > 1) {
      const cp = parseInt(e.slice(1), 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : m;
    }
    return YAML_ESCAPES[e] ?? m;
  });
}

// ---------------------------------------------------------------------------------------------
// The net
// ---------------------------------------------------------------------------------------------

/**
 * Whether a key names a registry location: its last segment (after the final `:`, `.` or `_` run, a
 * leading `-` taken off) ends with `registry` or `registryServer`, any case. `registry`, `@acme:registry`,
 * `zq.registry`, `REGISTRY`, `--registry`, `npmRegistryServer`, `npmPublishRegistry` are; a nerf-darted
 * credential (`//registry.npmjs.org/:_authToken`) and `replace-registry-host` are not. A key that holds a
 * variable (`${KEY}`) may expand to one, and is.
 *
 * A key that starts with a URL (`//host/path/:field`, `https://host/path`) names the registry a setting is
 * FOR, never one to install from: only its field after the last `:` past the URL can name a setting, and a
 * URL with no field names none (audit 2026-12-22, F1/F2). Until then the variable rule above read GitLab's
 * documented credential line `//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=...`
 * as a registry setting, and the last-segment rule read Yarn's `npmRegistries` key for an Azure Artifacts
 * or JFrog feed (`//pkgs.dev.azure.com/acme/_packaging/feed/npm/registry`) as one: either withheld every npm
 * package of the project as "a registry setting this server does not read" (a public repository: 953
 * dependencies scanned by 6.7.2, none by the candidate). npm, pnpm, Yarn and Bun read both as credentials.
 */
export function registryLikeKey(key: string): boolean {
  const url = /^(?:[A-Za-z][A-Za-z0-9+.-]*:)?\/\//.exec(key);
  if (url) {
    const colon = key.lastIndexOf(":");
    if (colon < url[0].length || key.slice(colon + 1).includes("/")) return false;
    return registryLikeKey(key.slice(colon + 1));
  }
  if (key.includes("${")) return true;
  // No `registry` anywhere in it: its last segment cannot end with one.
  if (!/registry/i.test(key)) return false;
  const last = key.replace(/^-+/, "").split(/[:.]/).pop() ?? "";
  // A publish target (`npmPublishRegistry`, YARN_NPM_PUBLISH_REGISTRY) is where the project's own package
  // goes, not where its dependencies come from. Yarn's `npmAuditRegistry` is where `yarn npm audit` asks, and
  // npm 6's `metrics-registry` where it sent its own metrics: with either set, Yarn 3.8, 4.5 and 4.19, npm 6.14 and
  // 10.9 and pnpm 9.15 installed from the public registry, and every npm package of such a project was withheld
  // (conformance check of 2026-12-27; 6.7.2 checked them).
  return /registry(?:[-_]?server)?$/i.test(last) && !/publish|^(?:npmAudit|metrics[-_]?)registry$/i.test(last);
}

/** Where a URL token of the net ends: a space, a quote, `<`, `>`, a comma or a closing bracket. */
const URL_TOKEN_STOP = (c: number): boolean => isJsSpace(c) || c === 0x22 || c === 0x27 || c === 0x3c || c === 0x3e || c === 0x2c || c === 0x7d || c === 0x5d;

/** Every URL-like token on a line (a scheme, `://`, then up to a space, quote, comma or bracket), in linear time (config-limits.ts urlTokens). */
const lineUrls = (line: string): Array<{ at: number; url: string }> => urlTokens(line, URL_TOKEN_STOP);

/** Whether a line names a registry key outside its URLs (the word `registry`, any case; a publish target is not one). One pass. */
function mentionsRegistry(line: string): boolean {
  // Taking URLs and publish words out can only take `registry` out, never put it in (each is cut at a character
  // that stays), so a line without the word does not name it.
  if (!/registry/i.test(line)) return false;
  let rest = "";
  let last = 0;
  for (const t of lineUrls(line)) {
    rest += line.slice(last, t.at);
    last = t.at + t.url.length;
  }
  rest += line.slice(last);
  // Nor the two keys no package is installed from (registryLikeKey).
  return /registry/i.test(withoutPublishWords(rest.replace(/\bnpmAuditRegistry\b|^\s*metrics[-_]registry(?=\s*=)/gi, "")));
}

/** A set of line numbers, as the raw net asks it: whether one is in it. */
export interface LineSet {
  has(line: number): boolean;
}

/**
 * URLs a parser could not place, beside a registry-like key: on a line it skipped (`skipped`) that names
 * `registry` outside its URLs, or that is indented under one that does (a value on the next lines). The
 * raw half of the net: a file the precise reader could not follow fails closed when its text names a
 * registry that is not public (review 5: a value on the next line, a flow mapping, a block scalar).
 */
export function rawRegistryUrls(content: string, skipped: LineSet): Array<{ line: number; url: string }> {
  const lines = physicalLines(content);
  const out: Array<{ line: number; url: string }> = [];
  // The lines above each line that it is indented under, nearest last (one pass, a stack), and how many
  // of them name `registry` (`under`), so no line looks through the stack.
  const stack: Array<{ indent: number; registry: boolean }> = [];
  let under = 0;
  for (let n = 0; n < lines.length; n++) {
    const text = lines[n];
    if (!text.trim()) continue;
    const indent = text.length - text.trimStart().length;
    while (stack.length > 0 && stack[stack.length - 1].indent >= indent) if (stack.pop()?.registry) under--;
    // Only a line that names `registry` or is under one that does needs its comment cut.
    const code = under > 0 || /registry/i.test(text) ? stripComment(text) : text;
    const own = mentionsRegistry(code);
    if (skipped.has(n) && (own || under > 0)) {
      for (const t of lineUrls(code)) out.push({ line: n, url: t.url });
    }
    stack.push({ indent, registry: own });
    if (own) under++;
  }
  return out;
}

/** A setting the net found, with the readings it is judged under. */
export interface NetCandidate {
  /** The setting as it may be shown: the key path as written (`registry` under `[zq]`, `install.registry.url`). */
  setting: string;
  /** The value's readings: each is judged; one that is not a public registry is enough. */
  values: Array<string | null>;
  /** The readers its tool expands variables with. */
  readers: readonly RegistryReader[];
}

/**
 * A net candidate whose value is not a public registry: under its first reading (the tool's own) not a
 * plain public registry URL, or under any further reading a registry on another host. What it names, or
 * that it could not be read.
 */
export type NetHit = { setting: string; judged: Exclude<RegistryJudgement, { kind: "public" }>; raw: string };

/** A candidate's readers and the literal reading, one list per list of readers (judgeRegistry keeps its answers by the list). */
const withLiteralOf = new WeakMap<readonly RegistryReader[], RegistryReader[]>();
function withLiteral(readers: readonly RegistryReader[]): RegistryReader[] {
  let all = withLiteralOf.get(readers);
  if (!all) withLiteralOf.set(readers, (all = [...readers, literalReading]));
  return all;
}

/**
 * The candidates whose value is not, under every reading, a plain public registry URL (judgeRegistry with
 * plain-URL checking: an escape, userinfo or control character is never public). A value that is not a
 * string at all (`null`: a map, a list, no value) could not be read, and is a hit too.
 */
export function registryNetHits(candidates: readonly NetCandidate[], env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean = isPublicNpmRegistry): NetHit[] {
  const hits: NetHit[] = [];
  for (const c of candidates) {
    let worst: Exclude<RegistryJudgement, { kind: "public" }> | null = null;
    let raw = "";
    for (const [i, value] of c.values.entries()) {
      const judged: RegistryJudgement = value === null ? { kind: "unread", unset: [] } : judgeRegistry(value, withLiteral(c.readers), env, servesPublic);
      // The first reading is the tool's own (quotes and escapes read); a further one (the text as written)
      // counts only when it names another host: `x ;comment` written is no plain URL, and no tool reads it so.
      if (judged.kind === "public" || (i > 0 && judged.kind !== "private")) continue;
      if (!worst || (worst.kind === "unread" && judged.kind === "private")) {
        worst = judged;
        raw = value ?? "";
      }
    }
    if (worst) hits.push({ setting: c.setting, judged: worst, raw });
  }
  return hits;
}
