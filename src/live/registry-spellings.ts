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

import { judgeRegistry, literalReading, type RegistryJudgement, type RegistryReader } from "./registry-env.js";
import { isPublicNpmRegistry, stripComment } from "./private-hosts.js";

/** Physical lines, every line end the tools split on (CRLF, CR alone, LF). */
export const physicalLines = (content: string): string[] => content.split(/\r\n|\r|\n/);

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
  /** Table and key segments, quotes taken off, as written (case kept). */
  path: string[];
  /** The value's text as written (a string still quoted). */
  value: string;
  line: number;
}

/** Split `a."b.c".d` into its segments, quotes taken off. */
export function tomlKeySegments(text: string): string[] {
  const out: string[] = [];
  let i = 0;
  let cur = "";
  while (i < text.length) {
    const c = text[i];
    if (c === '"' || c === "'") {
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
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "=") return i;
  }
  return -1;
}

/** The top-level `key = value` pairs of an inline table's body (`url = "x", token = "y"`), split at commas outside quotes and brackets. */
function inlinePairs(body: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let start = 0;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (quote) {
      if (c === "\\" && quote === '"') i++;
      else if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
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

/**
 * Every key path of a TOML file: a table header's segments, then the key's (dotted, quoted), and an inline
 * table's keys under it (`registry = { url = "..." }` is `registry.url`). Multi-line values are joined by
 * tomlLines-style bracket counting; a line that is no header and no `key = value` is in `ignored`.
 */
export function tomlPaths(content: string): { paths: TomlPath[]; ignored: number[] } {
  const paths: TomlPath[] = [];
  const ignored: number[] = [];
  const lines = physicalLines(content);
  let table: string[] = [];
  const add = (prefix: string[], keyText: string, valueText: string, line: number, depth: number) => {
    const path = [...prefix, ...tomlKeySegments(keyText)];
    const value = valueText.trim();
    if (value.startsWith("{") && depth < 8) {
      const close = value.lastIndexOf("}");
      const body = value.slice(1, close > 0 ? close : value.length);
      for (const pair of inlinePairs(body)) {
        const eq = tomlKeyEnd(pair);
        if (eq > 0) add(path, pair.slice(0, eq), pair.slice(eq + 1), line, depth + 1);
      }
      return;
    }
    paths.push({ path, value, line });
  };
  for (let n = 0; n < lines.length; n++) {
    const line = stripComment(lines[n]).trim();
    if (!line) continue;
    const header = /^\[\[?\s*(.+?)\s*\]\]?$/.exec(line);
    if (header && !line.includes("=")) {
      table = tomlKeySegments(header[1]);
      continue;
    }
    const eq = tomlKeyEnd(line);
    if (eq <= 0) {
      ignored.push(n);
      continue;
    }
    let value = line.slice(eq + 1);
    // A value left open (an array, an inline table, a multi-line string) runs on to the lines below.
    const start = n;
    const open = () => {
      const triple = (value.match(/"""|'''/g) ?? []).length % 2 === 1;
      let depth = 0;
      let quote: string | null = null;
      for (let i = 0; i < value.length; i++) {
        const c = value[i];
        if (quote) {
          if (c === "\\" && quote === '"') i++;
          else if (c === quote) quote = null;
        } else if (c === '"' || c === "'") quote = c;
        else if (c === "[" || c === "{") depth++;
        else if (c === "]" || c === "}") depth--;
      }
      return triple || depth > 0;
    };
    while (open() && n + 1 < lines.length && n - start < 200) value += ` ${lines[++n].trim()}`;
    add(table, line.slice(0, eq), value, start, 0);
  }
  return { paths, ignored };
}

/** A TOML string's text: a basic string with its escapes read, a literal or multi-line one as written; null for no string. */
export function tomlStringValue(value: string, decode: boolean): string | null {
  const v = value.trim();
  const triple = /^("""|''')([\s\S]*?)\1/.exec(v);
  if (triple) return triple[1] === '"""' && decode ? tomlUnescape(triple[2]) : triple[2];
  const basic = /^"((?:[^"\\]|\\.)*)"/.exec(v);
  if (basic) return decode ? tomlUnescape(basic[1]) : basic[1];
  const literal = /^'([^']*)'/.exec(v);
  return literal ? literal[1] : null;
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
 */
export function registryLikeKey(key: string): boolean {
  if (key.includes("${")) return true;
  const last = key.replace(/^-+/, "").split(/[:.]/).pop() ?? "";
  // A publish target (`npmPublishRegistry`, YARN_NPM_PUBLISH_REGISTRY) is where the project's own package
  // goes, not where its dependencies come from.
  return /registry(?:[-_]?server)?$/i.test(last) && !/publish/i.test(last);
}

/** Every URL-like token on a line (a scheme, `://`, then up to a space, quote, comma or bracket). */
const URL_TOKEN = /[A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'<>,}\]]*/g;

/** Whether a line names a registry key outside its URLs (the word `registry`, any case; a publish target is not one). */
const mentionsRegistry = (line: string): boolean => /registry/i.test(line.replace(URL_TOKEN, "").replace(/[\w-]*publish[\w-]*/gi, ""));

/**
 * URLs a parser could not place, beside a registry-like key: on a line it skipped (`skipped`) that names
 * `registry` outside its URLs, or that is indented under one that does (a value on the next lines). The
 * raw half of the net: a file the precise reader could not follow fails closed when its text names a
 * registry that is not public (review 5: a value on the next line, a flow mapping, a block scalar).
 */
export function rawRegistryUrls(content: string, skipped: ReadonlySet<number>): Array<{ line: number; url: string }> {
  const lines = physicalLines(content);
  const out: Array<{ line: number; url: string }> = [];
  // The lines above each line that it is indented under, nearest last (one pass, a stack).
  const stack: Array<{ indent: number; registry: boolean }> = [];
  for (let n = 0; n < lines.length; n++) {
    const text = lines[n];
    if (!text.trim()) continue;
    const indent = text.length - text.trimStart().length;
    while (stack.length > 0 && stack[stack.length - 1].indent >= indent) stack.pop();
    const code = stripComment(text);
    const own = mentionsRegistry(code);
    if (skipped.has(n) && (own || stack.some((s) => s.registry))) {
      for (const m of code.matchAll(URL_TOKEN)) out.push({ line: n, url: m[0] });
    }
    stack.push({ indent, registry: own });
    if (stack.length > 256) stack.shift();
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
      const judged: RegistryJudgement = value === null ? { kind: "unread", unset: [] } : judgeRegistry(value, [...c.readers, literalReading], env, servesPublic);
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
