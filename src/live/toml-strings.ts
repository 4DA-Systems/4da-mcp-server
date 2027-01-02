// SPDX-License-Identifier: Apache-2.0
/**
 * Every string of a TOML text with its key and table, read by one tokenizer: for the readers that must know what cargo
 * reads (the paths cargo opens, cargo-paths.ts; a workspace's members, cargo-members.ts), whatever spelling the text uses.
 */

/** One string of a TOML text: the key it is the value of (the last part of a dotted key) and the table it is in. */
export interface TomlString {
  table: string;
  key: string;
  value: string;
}

export type Token = { t: "str"; v: string } | { t: "bare"; v: string } | { t: "p"; v: string } | { t: "nl" };

const ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\u001b", '"': '"', "\\": "\\" };

/** One token for each mark and for a line's end, whatever the text holds of them: 60 million of their own held the server for 12 s. */
const MARKS: Readonly<Record<string, Token>> = Object.fromEntries([..."=.[]{},"].map((v) => [v, Object.freeze({ t: "p", v })]));
const LINE_END: Token = Object.freeze({ t: "nl" });

/** The tokens of a TOML text; null for a string that is not closed or an escape TOML does not have. */
export function tomlTokens(text: string): Token[] | null {
  const out: Token[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "#") {
      while (i < text.length && text[i] !== "\n") i++;
      continue;
    }
    if (c === "\n") {
      out.push(LINE_END);
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    const mark = MARKS[c];
    if (mark) {
      out.push(mark);
      i++;
      continue;
    }
    if (c === '"' || c === "'") {
      const triple = text.startsWith(c.repeat(3), i);
      let j = i + (triple ? 3 : 1);
      if (triple && text.startsWith("\r\n", j)) j += 2;
      else if (triple && text[j] === "\n") j++;
      let v = "";
      for (;;) {
        if (j >= text.length) return null;
        if (triple ? text.startsWith(c.repeat(3), j) : text[j] === c) {
          if (triple) {
            // Up to two more quotes right before the closing three belong to the string.
            let extra = 0;
            while (extra < 2 && text[j + 3 + extra] === c) extra++;
            v += c.repeat(extra);
            j += 3 + extra;
          } else j++;
          break;
        }
        const ch = text[j];
        if (!triple && ch === "\n") return null;
        if (c === '"' && ch === "\\") {
          const e = text[j + 1] ?? "";
          if (triple && /[ \t\r\n]/.test(e)) {
            // A line-ending backslash: the newline and the blanks after it are dropped.
            let k = j + 1;
            while (k < text.length && /[ \t\r\n]/.test(text[k])) k++;
            j = k;
            continue;
          }
          if (ESCAPES[e] !== undefined) {
            v += ESCAPES[e];
            j += 2;
            continue;
          }
          const n = e === "u" ? 4 : e === "U" ? 8 : e === "x" ? 2 : 0;
          const hex = text.slice(j + 2, j + 2 + n);
          if (n === 0 || hex.length !== n || !/^[0-9A-Fa-f]+$/.test(hex) || parseInt(hex, 16) > 0x10ffff) return null;
          v += String.fromCodePoint(parseInt(hex, 16));
          j += 2 + n;
          continue;
        }
        v += ch;
        j++;
      }
      out.push({ t: "str", v });
      i = j;
      continue;
    }
    let j = i;
    while (j < text.length && !/[\s=.,[\]{}#"']/.test(text[j])) j++;
    if (j === i) return null;
    out.push({ t: "bare", v: text.slice(i, j) });
    i = j;
  }
  return out;
}

/**
 * Every string value of a TOML text, with its key and table (an array's strings carry the array's key; an inline
 * table's carry their own key, under the outer key's table). Null when the text is not TOML this reader reads: a
 * caller treats that as "the paths in it are not known".
 */
export function tomlStringValues(text: string, toks: Token[] | null = tomlTokens(text)): TomlString[] | null {
  if (!toks) return null;
  const values: TomlString[] = [];
  let k = 0;
  const at = (): Token | undefined => toks[k];
  const isP = (v: string): boolean => at()?.t === "p" && (at() as { v: string }).v === v;
  const skipNl = () => {
    while (at()?.t === "nl") k++;
  };
  const keyParts = (): string[] | null => {
    const parts: string[] = [];
    for (;;) {
      const tok = at();
      if (!tok || (tok.t !== "str" && tok.t !== "bare")) return null;
      parts.push(tok.v);
      k++;
      if (!isP(".")) return parts;
      k++;
    }
  };
  const value = (key: string, table: string, depth: number): boolean => {
    if (depth > 64) return false;
    const tok = at();
    if (!tok || tok.t === "nl") return false;
    if (tok.t === "str") {
      values.push({ table, key, value: tok.v });
      k++;
      return true;
    }
    if (tok.t === "p" && tok.v === "[") {
      k++;
      for (;;) {
        skipNl();
        if (isP("]")) {
          k++;
          return true;
        }
        if (!value(key, table, depth + 1)) return false;
        skipNl();
        if (isP(",")) k++;
        else if (!isP("]")) return false;
      }
    }
    if (tok.t === "p" && tok.v === "{") {
      k++;
      const inner = table ? `${table}.${key}` : key;
      for (;;) {
        skipNl();
        if (isP("}")) {
          k++;
          return true;
        }
        const parts = keyParts();
        if (!parts || !isP("=")) return false;
        k++;
        const sub = [inner, ...parts.slice(0, -1)].filter(Boolean).join(".");
        if (!value(parts[parts.length - 1], sub, depth + 1)) return false;
        skipNl();
        if (isP(",")) k++;
        else if (!isP("}")) return false;
      }
    }
    // A number, a boolean, a date or a time (spellings with "." or a blank in them are several tokens).
    let any = false;
    while (at() && (at()!.t === "bare" || isP("."))) {
      any = true;
      k++;
    }
    return any;
  };
  let table = "";
  for (;;) {
    skipNl();
    if (k >= toks.length) return values;
    if (isP("[")) {
      k++;
      const array = isP("[");
      if (array) k++;
      const parts = keyParts();
      if (!parts || !isP("]")) return null;
      k++;
      if (array) {
        if (!isP("]")) return null;
        k++;
      }
      table = parts.join(".");
    } else {
      const parts = keyParts();
      if (!parts || !isP("=")) return null;
      k++;
      const sub = [table, ...parts.slice(0, -1)].filter(Boolean).join(".");
      if (!value(parts[parts.length - 1], sub, 0)) return null;
    }
    if (k < toks.length && at()!.t !== "nl") return null;
  }
}
