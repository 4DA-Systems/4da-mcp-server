// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a text is TOML as far as a hand edit breaks it. Text only, and nothing is imported here: the reader of files
 * in a merge conflict (conflict-sides.ts) asks it, and the lockfile readers ask that reader (2026-12-29: asked through
 * lockfile-parsers.ts it made a ring of imports, and seven rows that count the reads of a file counted none).
 */

/** A TOML key on the left of `=`: bare, quoted, or dotted parts of either. */
const TOML_KEY = /^\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*'))*\s*=/;
/** A table header on one line: `[a.b]`, `[[a]]`, `[a."b c"]`, with an optional comment. As many brackets close it as open it. */
const TOML_HEADER = /^\s*(\[\[?)\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*'))*\s*(\]\]?)\s*(?:#.*)?$/;
/**
 * What Bun's parser takes in a bunfig.toml, and says nothing of: `@acme = "https://..."` under `[install.scopes]`, a scope with
 * no quotes, and any word as the string it spells (`linker = isolated`, `token = $NPM_TOKEN`). In the files of the other
 * tools, which stop at both, such a sign is a slip, and hid a source when it was let pass (the look at 6eee327).
 */
const withoutBunSigns = (key: string): string => key.replace(/[$@:]/g, "_");
const BUN_VALUE = /(?:[$A-Za-z_][\w$-]*|[+-]?(?:inf|nan)|[+-]?\d[\w.:+-]*(?: \d\d:[\w.:+-]*)?)(?=[\s,\]}#]|$)/y;
/**
 * The most characters looked at for one key or one table header. A key of a million parts (`a.a.a...`) ran the engine
 * out of its stack, and the check threw instead of answering (2026-12-29; in 6.7.2 too). The longest header in 5,272
 * real files, a `[target.'cfg(...)'.dependencies]`, has 838.
 */
const MOST_OF_A_KEY = 16_384;
/** A value that is no string and no bracket: a boolean, a number, a date or a time (a date and a time may stand a blank apart). No other word: a name whose quotes were lost is a pin or an index the reader would not see. */
const BARE_VALUE = /(?:true|false|[+-]?(?:inf|nan)|[+-]?\d[\w.:+-]*(?: \d\d:[\w.:+-]*)?)(?=[\s,\]}#]|$)/y;

/**
 * The index after a multi-line string's closing quotes, the first three of which are at `at`: the close is the last
 * three of a run of up to five (multilineClose). The reader of settings (registry-spellings.ts) asks it too: read there
 * as closed at the first three, the quote left over opened a string that swallowed the rest of the line, and a file
 * every tool reads was "not closed", its ecosystem NOT CHECKED (the last look at ten commits, F2, 2026-12-29).
 */
export function multilineEnd(text: string, at: number): number {
  let end = at + 3;
  while (end < at + 5 && text[end] === text[at]) end++;
  return end;
}

/**
 * Where a multi-line string that is open at `from` closes on `line` (the index just past its
 * delimiter), or -1. TOML 1.0: in a basic string (`"""`) a backslash escapes the next character
 * (`\"""` is not a close), and one or two quotes right before the closing three belong to the
 * string (`"""He said "hi""""`, `""""" `): the close is the last three of a run of up to five
 * (re-check 2026-11-24: both were called "not closed", a valid Cargo.toml then UNREADABLE).
 */
function multilineClose(line: string, from: number, triple: string): number {
  const quote = triple[0];
  for (let i = from; i < line.length; i++) {
    if (quote === '"' && line[i] === "\\") {
      i++;
      continue;
    }
    if (line.startsWith(triple, i)) return multilineEnd(line, i);
  }
  return -1;
}

/**
 * Why a text is not TOML, or null when nothing says so. Not a full parser: it checks what a hand edit or a merge
 * breaks. A table header left open, a line that is neither a header nor `key = value`, a string left open at the end
 * of its line, an array or inline table never closed (what made a project read as having no dependencies, review
 * 2026-11-24), and, between the brackets of a value, that every element is one value with a comma after it and every
 * entry of an inline table a key, `=` and one value.
 *
 * The last is what the reader of settings cannot see by itself: it splits a value at its commas and reads the first
 * value of each piece. Two indexes of `index = [...]` with the comma between them lost were one piece, and the second,
 * the company's, was dropped without a word; so was one behind a marker line a merge left there, and the pin of
 * `{ marker = "..." index = "corp" }`. The brackets balanced, the file read as public, and the package was looked up
 * with nobody asking, where 6.7.2 withheld it (the last look at ten commits, F1, 2026-12-29).
 *
 * What it passes though TOML forbids it: a bad escape inside a string, a table written twice, a number such as `1.`, which
 * change nothing of what a file says, and a key written twice, which the reader of settings refuses itself (tomlPaths). A line break and a last comma inside an inline table are
 * TOML since 1.1. Judged against Python's parser on every one-character break of the private-making settings files.
 *
 * `shown` false: without the text of the line, which in a settings file may hold a registry's address and its token.
 * `bun`: the text is a bunfig.toml (BUN_VALUE).
 */
export function tomlSyntaxProblem(content: string, how: { shown?: false; bun?: boolean } = {}): string | null {
  const BARE = how.bun ? BUN_VALUE : BARE_VALUE;
  /** The part of `line` a key or a header is looked for in, from `at`. */
  const keyPart = (line: string, at = 0): string => {
    const part = line.slice(at, at + MOST_OF_A_KEY);
    return how.bun ? withoutBunSigns(part) : part;
  };
  const excerpt = (line: string): string => (how.shown !== false ? ` (${line.slice(0, 60)})` : "");
  /** The brackets that are open now. */
  const open: string[] = [];
  /** What may stand next in a value: a value, a key of an inline table, that key's value, or what follows a value (a comma, a closing bracket). */
  let want: "value" | "key" | "value of a key" | "after" = "value";
  let multiline: string | null = null;
  // A CR alone ends a line too: Bun reads such a bunfig.toml, and the reader of settings splits so (physicalLines).
  const lines = content.split(/\r\n|\r|\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (multiline) {
      const end = multilineClose(line, 0, multiline);
      if (end < 0) continue;
      line = line.slice(end);
      multiline = null;
      want = "after";
    } else if (line === "=======") {
      // The divider of a merge conflict, outside a string: no TOML holds that line, inside an array or an inline table
      // that spans lines either. There a line's form was not looked at, so a conflict resolved by half inside such a
      // value read as a whole file, and the reader dropped the element after the divider: a company's index in
      // `index = [...]` was lost and its packages were looked up with nobody asking (the last look at the six commits,
      // F1, 2026-12-29; new in this release for uv's `index` and two forms of `[tool.uv.sources]`).
      return `line ${i + 1} is the divider of a merge conflict`;
    } else if (open.length === 0) {
      const t = line.trim();
      if (t === "" || t.startsWith("#")) continue;
      if (t.startsWith("[")) {
        const header = TOML_HEADER.exec(keyPart(t));
        if (!header || header[1].length !== header[2].length) return `line ${i + 1} is a table header that is not closed or not valid${excerpt(t)}`;
        continue;
      }
      const key = TOML_KEY.exec(keyPart(line));
      if (!key) return `line ${i + 1} is neither a table header nor \`key = value\`${excerpt(t)}`;
      line = line.slice(key[0].length);
      want = "value";
    }
    const notOne = `line ${i + 1} has a value that is not one TOML value (a comma, a quote or a bracket is missing there or before it)`;
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (ch === " " || ch === "\t") continue;
      if (ch === "#") break;
      if (ch === "]" || ch === "}") {
        if (open.length === 0) return `line ${i + 1} closes a bracket that was never opened`;
        if (open.pop() !== (ch === "]" ? "[" : "{") || want === "value of a key") return notOne;
        want = "after";
        continue;
      }
      if (want === "after") {
        if (ch !== "," || open.length === 0) return notOne;
        want = open[open.length - 1] === "{" ? "key" : "value";
        continue;
      }
      if (want === "key") {
        const key = TOML_KEY.exec(keyPart(line, j));
        if (!key) return notOne;
        j += key[0].length - 1;
        want = "value of a key";
        continue;
      }
      if (ch === "[" || ch === "{") {
        open.push(ch);
        want = ch === "{" ? "key" : "value";
        continue;
      }
      want = "after";
      if (ch === '"' || ch === "'") {
        const triple = line.slice(j, j + 3);
        if (triple === '"""' || triple === "'''") {
          const end = multilineClose(line, j + 3, triple);
          if (end < 0) {
            multiline = triple;
            break;
          }
          j = end - 1;
          continue;
        }
        let k = j + 1;
        while (k < line.length && line[k] !== ch) k += ch === '"' && line[k] === "\\" ? 2 : 1;
        if (k >= line.length) return `line ${i + 1} ends inside a string`;
        j = k;
        continue;
      }
      BARE.lastIndex = j;
      const bare = BARE.exec(line);
      if (!bare) return notOne;
      j += bare[0].length - 1;
    }
    // Nothing there, or a comment only (`replace-with = # "corp"`).
    if (open.length === 0 && !multiline && want !== "after") return `line ${i + 1} has no value after \`=\``;
  }
  if (multiline) return "a multi-line string is not closed at the end of the file";
  if (open.length > 0) return "an array or inline table is not closed at the end of the file";
  return null;
}
