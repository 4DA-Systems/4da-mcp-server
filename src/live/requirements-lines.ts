// SPDX-License-Identifier: Apache-2.0
/**
 * A requirements file's lines as pip 25 reads them (pip/_internal/req/req_file.py), ported exactly where
 * the reading decides which index pip installs from (review 5, 2026-12-20).
 *
 * - preprocess: `content.splitlines()` (every line end Python knows), then join_lines: a line ending in
 *   `\` is joined to the next with NO space, and a comment line is never continued. The old reading
 *   joined a comment line ending in `\` to the line under it, and an `--index-url` there vanished into
 *   the comment (B7).
 * - ignore_comments: `#` at the start of a line or after whitespace starts a comment, cut before any
 *   length limit, so a long trailing comment no longer drops the option line before it (B8).
 * - break_args_options and shlex.split: options start at the first space-separated token that starts
 *   with `-`, and are split as a POSIX shell splits words, so `-r "base reqs.txt"` names one file.
 */

import { isJsSpace, urlTokens } from "./config-limits.js";
import { isPublicExtraPypiIndex, isPublicPypiIndex } from "./private-hosts.js";

/** Python's str.splitlines separators: \r\n, \n, \r, \v, \f, \x1c, \x1d, \x1e, \x85, \u2028, \u2029. */
// eslint-disable-next-line no-control-regex -- the separators Python's splitlines splits on, on purpose
const PY_LINE_END = /\r\n|[\n\r\v\f\x1c\x1d\x1e\x85\u2028\u2029]/;

/** A line without the backslashes at its ends (Python's `line.strip("\\")`), in linear time. */
function stripBackslashes(line: string): string {
  let start = 0;
  let end = line.length;
  while (start < end && line[start] === "\\") start++;
  while (end > start && line[end - 1] === "\\") end--;
  return line.slice(start, end);
}

/** Whether a line is a comment line (pip's `COMMENT_RE.match`: optional whitespace, then `#`). */
const isCommentLine = (line: string): boolean => /^\s*#/.test(line);

/**
 * pip's ignore_comments on one line: from the first `#` at the start or after whitespace to the end is a
 * comment (`COMMENT_RE.sub("", line)`), then the line is stripped. One pass, linear in the line.
 */
export function stripPipComment(line: string): string {
  for (let i = 0; i < line.length; i++) {
    if (line[i] === "#" && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i).trim();
  }
  return line.trim();
}

/**
 * pip's logical lines of a requirements file: split as Python's splitlines splits, joined as join_lines
 * joins (a comment line never continued, no space inserted), comments cut, blank lines dropped.
 */
export function pipLogicalLines(content: string): string[] {
  // The options reader and the net read the same file in a row: the last result is kept (review 8, S2).
  if (content === lastLogical.text) return lastLogical.lines.slice();
  const lines = logicalLinesOf(content);
  lastLogical = { text: content, lines };
  return lines.slice();
}
let lastLogical: { text: string; lines: string[] } = { text: "", lines: [] };

function logicalLinesOf(content: string): string[] {
  const out: string[] = [];
  let pending: string[] = [];
  const emit = (line: string) => {
    const text = stripPipComment(line);
    if (text) out.push(text);
  };
  for (const line of content.split(PY_LINE_END)) {
    const comment = isCommentLine(line);
    if (!line.endsWith("\\") || comment) {
      // join_lines prefixes a comment line with a space, so a pending line ends there.
      const text = comment ? ` ${line}` : line;
      if (pending.length > 0) {
        pending.push(text);
        emit(pending.join(""));
        pending = [];
      } else emit(text);
    } else pending.push(stripBackslashes(line));
  }
  if (pending.length > 0) emit(pending.join(""));
  return out;
}

/** The physical lines of a requirements file, comments cut: a second reading the net judges too. */
export function pipPhysicalLines(content: string): string[] {
  return content
    .split(PY_LINE_END)
    .map((line) => stripPipComment(isCommentLine(line) ? line : stripBackslashes(line)))
    .filter((l) => l);
}

/**
 * POSIX shlex.split (Python's, comments off): words split on whitespace, `'...'` literal, `"..."` with
 * `\` escaping `\`, `"`, `$` and a backquote, and `\` escaping any character outside quotes. Null when a
 * quote is left open (pip then fails on the line).
 */
export function shlexSplit(text: string): string[] | null {
  const words: string[] = [];
  let word = "";
  let inWord = false;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/\s/.test(c)) {
      if (inWord) {
        words.push(word);
        word = "";
        inWord = false;
      }
      i++;
    } else if (c === "'") {
      const close = text.indexOf("'", i + 1);
      if (close < 0) return null;
      word += text.slice(i + 1, close);
      inWord = true;
      i = close + 1;
    } else if (c === '"') {
      i++;
      let closed = false;
      while (i < text.length) {
        const d = text[i];
        if (d === "\\" && i + 1 < text.length && '\\"$`'.includes(text[i + 1])) {
          word += text[i + 1];
          i += 2;
        } else if (d === '"') {
          closed = true;
          i++;
          break;
        } else {
          word += d;
          i++;
        }
      }
      if (!closed) return null;
      inWord = true;
    } else if (c === "\\") {
      if (i + 1 < text.length) word += text[i + 1];
      inWord = true;
      i += 2;
    } else {
      word += c;
      inWord = true;
      i++;
    }
  }
  if (inWord) words.push(word);
  return words;
}

/**
 * pip's break_args_options, then shlex.split of the options: the option words of one logical line.
 * Options start at the first space-separated token that starts with `-` (the requirement before it is
 * not shlex-split, as pip does not). They are shlex-split when they hold a quote (`-r "base reqs.txt"`
 * names one file: review 5); otherwise split on whitespace, which keeps a backslash: pip's POSIX shlex
 * reads `-r sub\base.txt` as `subbase.txt` on Windows (pip 25.0.1 then fails to open it), and reading the
 * file named can only make more names private. A line whose quotes do not close is split on whitespace
 * too, so an option in it is still read (pip itself fails on the line).
 */
export function pipOptionWords(line: string): string[] {
  const tokens = line.split(" ");
  const first = tokens.findIndex((t) => t.startsWith("-"));
  if (first < 0) return [];
  const options = tokens.slice(first).join(" ");
  const plain = () => options.split(/\s+/).filter(Boolean);
  return /["']/.test(options) ? (shlexSplit(options) ?? plain()) : plain();
}

/** The index option a word of the net names (any letter case, any prefix pip would take), or null. */
function netIndexOption(word: string): { option: "--index-url" | "--extra-index-url" | "--find-links"; attached: string | null } | null {
  const lower = word.toLowerCase();
  if (lower.startsWith("--")) {
    const eq = lower.indexOf("=");
    const name = eq >= 0 ? lower.slice(2, eq) : lower.slice(2);
    const attached = eq >= 0 ? word.slice(eq + 1) : null;
    const prefixOf = (full: string, min: number) => name.length >= min && full.startsWith(name);
    if (prefixOf("index-url", 1) || prefixOf("pypi-url", 2) || name === "index") return { option: "--index-url", attached };
    if (prefixOf("extra-index-url", 2)) return { option: "--extra-index-url", attached };
    if (prefixOf("find-links", 1)) return { option: "--find-links", attached };
    return null;
  }
  const short = /^-([if])(?:=)?(.*)$/i.exec(word);
  if (short) return { option: short[1].toLowerCase() === "i" ? "--index-url" : "--find-links", attached: short[2] || null };
  return null;
}

/** Long options whose value is a file, a package or a build setting, never an index: a URL after them is not one. */
const NOT_INDEX_LONG = ["editable", "requirement", "constraint", "hash", "global-option", "config-settings"];

/** Whether an option word names a file, package or build option (`-e`, `-r`, `-c`, `-C`, `--hash`... and their prefixes). */
function notIndexOption(word: string): boolean {
  if (/^-[ercC]/.test(word)) return true;
  if (!word.startsWith("--")) return false;
  const name = word.slice(2).split("=")[0].toLowerCase();
  return name.length > 0 && NOT_INDEX_LONG.some((full) => full.startsWith(name));
}

/** Every URL-like token of a line (a scheme, `://`, then up to whitespace), in linear time: the regular expression it replaces was quadratic in a long word (review 8, the MAJOR). */
const lineUrlWords = (line: string): string[] => urlTokens(line, isJsSpace).map((t) => t.url);

/**
 * The net under the requirements reader: every index setting on any line, physical or as pip joins it,
 * in any letter case, any prefix pip takes, anywhere on the line, and any URL on an option line that is
 * not a file or package option. A value that is not public (pypi.org for an index that replaces it; a
 * public wheel index for one added beside it; never a local folder) is a hit. pip reads fewer spellings
 * than this (an upper-case option is an error to pip, and an option after a requirement is ignored): a
 * hit pip would not read withholds the file's names, which is the one-sided error this net is for.
 */
export function requirementsIndexNet(content: string): Array<{ option: string; written: string; value: string }> {
  const hits: Array<{ option: string; written: string; value: string }> = [];
  // Seen values per option, with no key string built per word (a line of a hundred thousand options made
  // the garbage collector the slowest part of the read: review 8, S2).
  const seen = new Map<string, Set<string>>();
  const hit = (option: string, written: string, value: string) => {
    let values = seen.get(option);
    if (!values) seen.set(option, (values = new Set()));
    if (!values.has(value)) {
      values.add(value);
      hits.push({ option, written, value });
    }
  };
  for (const line of new Set([...pipLogicalLines(content), ...pipPhysicalLines(content)])) {
    if (!line.includes("-") && !line.includes("://")) continue;
    const words = line.split(/\s+/).filter(Boolean);
    for (let i = 0; i < words.length; i++) {
      // The same option and value as the word pair before: already judged.
      if (i >= 2 && words[i] === words[i - 2] && words[i + 1] === words[i - 1]) continue;
      const found = netIndexOption(words[i]);
      if (!found) continue;
      const value = (found.attached ?? words[i + 1] ?? "").replace(/^["']|["']$/g, "");
      if (!value) continue;
      const isPublic = found.option === "--index-url" ? isPublicPypiIndex(value) : /^https?:\/\//i.test(value) && isPublicExtraPypiIndex(value);
      if (!isPublic) hit(found.option, words[i].startsWith("--") ? words[i].split("=")[0].slice(0, 40) : words[i].slice(0, 2), value);
    }
    const first = words[0] ?? "";
    if (first.startsWith("-") && !notIndexOption(first) && !netIndexOption(first)) {
      for (const url of lineUrlWords(line)) if (!isPublicExtraPypiIndex(url)) hit("--extra-index-url", first.split("=")[0].slice(0, 40), url);
    }
  }
  return hits;
}
