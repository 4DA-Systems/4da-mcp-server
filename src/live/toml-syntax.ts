// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a text is TOML as far as a hand edit breaks it. Text only, and nothing is imported here: the reader of files
 * in a merge conflict (conflict-sides.ts) asks it, and the lockfile readers ask that reader (2026-12-29: asked through
 * lockfile-parsers.ts it made a ring of imports, and seven rows that count the reads of a file counted none).
 */

/** A TOML key on the left of `=`: bare, quoted, or dotted parts of either. */
const TOML_KEY = /^\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*'))*\s*=/;
/** A table header on one line: `[a.b]`, `[[a]]`, `[a."b c"]`, with an optional comment. */
const TOML_HEADER = /^\s*\[\[?\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')(?:\s*\.\s*(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*'))*\s*\]\]?\s*(?:#.*)?$/;

/**
 * Why a TOML manifest (Cargo.toml, pyproject.toml) is not valid TOML, or null when nothing says so.
 * Not a full parser: it checks what a hand edit breaks (a table header left open, an array or inline
 * table never closed, a string left open at the end of its line, a line that is neither a header nor
 * `key = value`), which is what made a project read as having no dependencies (review 2026-11-24).
 */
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
    if (line.startsWith(triple, i)) {
      let end = i + 3;
      while (end < line.length && line[end] === quote && end - i < 5) end++;
      return end;
    }
  }
  return -1;
}

export function tomlSyntaxProblem(content: string): string | null {
  let depth = 0;
  let multiline: string | null = null;
  const lines = content.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    let line = lines[i];
    if (multiline) {
      const end = multilineClose(line, 0, multiline);
      if (end < 0) continue;
      line = line.slice(end);
      multiline = null;
    } else if (line === "=======") {
      // The divider of a merge conflict, outside a string: no TOML holds that line, inside an array or an inline table
      // that spans lines either. There a line's form was not looked at, so a conflict resolved by half inside such a
      // value read as a whole file, and the reader dropped the element after the divider: a company's index in
      // `index = [...]` was lost and its packages were looked up with nobody asking (the last look at the six commits,
      // F1, 2026-12-29; new in this release for uv's `index` and two forms of `[tool.uv.sources]`).
      return `line ${i + 1} is the divider of a merge conflict`;
    } else if (depth === 0) {
      const t = line.trim();
      if (t === "" || t.startsWith("#")) continue;
      if (t.startsWith("[")) {
        if (!TOML_HEADER.test(t)) return `line ${i + 1} is a table header that is not closed or not valid (${t.slice(0, 60)})`;
        continue;
      }
      const key = TOML_KEY.exec(line);
      if (!key) return `line ${i + 1} is neither a table header nor \`key = value\` (${t.slice(0, 60)})`;
      line = line.slice(key[0].length);
      if (line.trim() === "") return `line ${i + 1} has no value after \`=\``;
    }
    for (let j = 0; j < line.length; j++) {
      const ch = line[j];
      if (ch === "#") break;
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
      if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") {
        depth--;
        if (depth < 0) return `line ${i + 1} closes a bracket that was never opened`;
      }
    }
  }
  if (multiline) return "a multi-line string is not closed at the end of the file";
  if (depth > 0) return "an array or inline table is not closed at the end of the file";
  return null;
}
