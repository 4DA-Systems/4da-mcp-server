// SPDX-License-Identifier: Apache-2.0
/**
 * JSON as Bun reads a package.json, where it is no JSON.
 *
 * npm 10.9.9, pnpm 10.29.3, Yarn 1.22.22, 3.8.7 and 4.19.0 stop at a package.json that is not JSON in UTF-8 (a UTF-8 mark
 * is passed over). Bun 1.3.14 stops at the same encodings and reads more: comments, a comma before a closing bracket, text
 * in single quotes, any Unicode blank, `\x` and `\v` escapes, a number for a key, and whatever follows the first value
 * (each run with no network, 2026-12-28). A dependency it takes from git in such a file is one this server's JSON reader
 * does not see. At a bare word for a key it prints "Expected string" and goes on with what it can. Of a name written twice
 * in one table it asked the host of the git source in both orders, so a value that says a source other than the registry
 * stands, whichever comes first.
 */

/** Deeper than this a value is not followed: the text is then not known. */
const MAX_DEPTH = 1_000;

/** Thrown for a text that nests past MAX_DEPTH (every other text that is no value gives undefined). */
export class LooseDepthError extends Error {}

const ESCAPES: Readonly<Record<string, string>> = { '"': '"', "\\": "\\", "/": "/", b: "\b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v" };
const NOTHING = Symbol("no value");
type Table = Record<string, unknown>;
const isTable = (v: unknown): v is Table => typeof v === "object" && v !== null && !Array.isArray(v);

/** A spec that says a place: a scheme, a path, or `owner/name`; never a version, a range or a tag (nor an alias of a registry package). */
const saysPlace = (v: unknown): boolean => typeof v === "string" && !/^\s*(?:npm|jsr|catalog):/i.test(v) && /[/:\\]/.test(v);

/** Keep `value` under `key`: the first value stands but for one that says a place, and a second table adds its entries. */
function keep(table: Table, key: string, value: unknown): void {
  if (!Object.hasOwn(table, key) || (saysPlace(value) && !saysPlace(table[key]) && !isTable(table[key]))) table[key] = value;
  else if (isTable(table[key]) && isTable(value)) for (const [k, v] of Object.entries(value)) keep(table[key] as Table, k, v);
}

/** The first value of `text`, or undefined when it begins with none that Bun reads. Read by position, once. `end.more`: set when something other than blanks and comments follows it. */
export function looseJson(text: string, end?: { more: boolean }): unknown {
  let at = 0;
  const lineEnds = (c: string) => c === "\n" || c === "\r" || c === "\u2028" || c === "\u2029";
  /** Past blanks and comments (one that nothing closes runs to the end, where no value is). */
  const skip = (): void => {
    for (;;) {
      while (at < text.length && text[at].trim() === "") at++;
      if (text.startsWith("//", at)) while (at < text.length && !lineEnds(text[at])) at++;
      else if (text.startsWith("/*", at)) {
        const end = text.indexOf("*/", at + 2);
        at = end < 0 ? text.length : end + 2;
      } else return;
    }
  };
  const quoted = (): string | null => {
    const quote = text[at++];
    let out = "";
    let from = at;
    for (; at < text.length; at++) {
      const c = text[at];
      if (c === quote) return out + text.slice(from, at++);
      if (c < " ") return null;
      if (c !== "\\") continue;
      out += text.slice(from, at);
      const e = text[++at] ?? "";
      const digits = e === "u" ? 4 : e === "x" ? 2 : 0;
      if (digits > 0) {
        const hex = text.slice(at + 1, at + 1 + digits);
        if (hex.length !== digits || !/^[0-9a-f]+$/i.test(hex)) return null;
        out += String.fromCharCode(Number.parseInt(hex, 16));
        at += digits;
      } else if (Object.hasOwn(ESCAPES, e)) out += ESCAPES[e];
      else return null;
      from = at + 1;
    }
    return null;
  };
  const isQuote = () => text[at] === '"' || text[at] === "'";
  /** A number, `true`, `false` or `null`: what it is does not matter here, only where it ends. */
  const word = (): boolean => {
    if (text[at] === "-") {
      at++;
      skip();
    }
    const from = at;
    while (at < text.length && /[\w.+-]/.test(text[at])) at++;
    const read = text.slice(from, at);
    return /^(?:\.?\d|true$|false$|null$)/.test(read);
  };
  /** A key with no quotes: a number, or a word (Bun complains of it and reads on). */
  const bare = (): boolean => {
    const from = at;
    if (word()) return true;
    at = from;
    while (at < text.length && /[\w$@/.-]/.test(text[at])) at++;
    return at > from;
  };
  const value = (depth: number): unknown => {
    if (depth > MAX_DEPTH) throw new LooseDepthError("nests too deep");
    skip();
    if (isQuote()) return quoted() ?? NOTHING;
    const open = text[at];
    if (open !== "{" && open !== "[") return word() ? null : NOTHING;
    const close = open === "{" ? "}" : "]";
    at++;
    const table: Table = Object.create(null) as Table;
    const list: unknown[] = [];
    for (;;) {
      skip();
      if (text[at] === close) break;
      if (open === "[") {
        const v = value(depth + 1);
        if (v === NOTHING) return NOTHING;
        list.push(v);
      } else {
        const from = at;
        const key = isQuote() ? quoted() : bare() ? text.slice(from, at) : null;
        skip();
        if (key === null || text[at++] !== ":") return NOTHING;
        const v = value(depth + 1);
        if (v === NOTHING) return NOTHING;
        keep(table, key, v);
      }
      skip();
      if (text[at] === ",") at++;
      else if (text[at] !== close) return NOTHING;
    }
    at++;
    return open === "{" ? table : list;
  };
  const read = value(0);
  skip();
  if (end && at < text.length) end.more = true;
  return read === NOTHING ? undefined : read;
}
