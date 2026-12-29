// SPDX-License-Identifier: Apache-2.0
/**
 * The readings of a template: a settings file written with the tags of Jinja or Liquid (cookiecutter, copier,
 * cargo-generate), which is no TOML until it is rendered. Text only, and nothing is imported here.
 *
 * A repository that keeps a project template holds a pyproject.toml or a Pipfile with `{% if %}` in it. No tool installs
 * from it, but it is a whole file and no broken one. Read as a broken settings file it withheld every PyPI name of the
 * repository: of 80 repositories made with one real template file each (from public repositories, 2026-12-30), 6.7.2
 * withheld a new public name in none, and candidates of 6.7.3 in 36 and then in 57.
 */

/** The most characters of a text read as a template, and the most readings of one. */
const MOST_TEMPLATE = 256 * 1024;
const MOST_READINGS = 16;

type Piece = { text: string } | { tag: "%" | "{" | "#"; word: string; lines: number };
const OPENS = new Set(["if", "unless", "for", "case"]);
const NEXT = new Set(["elif", "elsif", "elseif", "else", "when"]);
const CLOSES = new Set(["endif", "endunless", "endfor", "endcase"]);
const lineEnds = (text: string): number => text.split("\n").length - 1;

/** Where a tag that is open at `from` closes, its quoted strings passed over (`{{ "{{ x }}" }}`), or -1. A `{{ ... }}` closes on its own line. */
function tagEnd(text: string, from: number, close: string): number {
  if (close === "#}") return text.indexOf(close, from);
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (text.startsWith(close, i)) return i;
    if (c === "\n" && close === "}}") return -1;
    if (c !== '"' && c !== "'") continue;
    let j = i + 1;
    while (j < text.length && text[j] !== c && text[j] !== "\n") j += text[j] === "\\" ? 2 : 1;
    if (text[j] === c) i = j;
  }
  return -1;
}

/** The text and the tags of a template in their order; null for a text with no tag, or with one that does not close. */
function piecesOf(text: string): Piece[] | null {
  const out: Piece[] = [];
  let from = 0;
  for (let i = text.indexOf("{"); i >= 0; i = text.indexOf("{", i)) {
    const tag = text[i + 1];
    if (tag !== "%" && tag !== "{" && tag !== "#") {
      i++;
      continue;
    }
    const end = tagEnd(text, i + 2, tag === "{" ? "}}" : `${tag}}`);
    if (end < 0) return null;
    const inside = text.slice(i + 2, end);
    out.push({ text: text.slice(from, i) }, { tag, word: /^[-+~\s]*([A-Za-z]*)/.exec(inside)![1], lines: lineEnds(inside) });
    from = i = end + 2;
  }
  if (out.length === 0) return null;
  out.push({ text: text.slice(from) });
  return out;
}

/**
 * For each condition, by the place of its opening tag: how many readings each of its alternatives takes for the
 * conditions inside it to be read whole too (1 where it holds none). Null when the tags do not nest.
 */
function readingsOf(pieces: readonly Piece[]): { each: Map<number, number[]>; all: number } | null {
  const each = new Map<number, number[]>();
  /** The conditions that are open: the alternatives that are over, and the most readings a condition inside the present one takes. */
  const open: Array<{ at: number; over: number[]; inside: number }> = [];
  let all = 1;
  for (const [at, piece] of pieces.entries()) {
    if (!("tag" in piece) || piece.tag !== "%") continue;
    const top = open[open.length - 1];
    if (OPENS.has(piece.word)) open.push({ at, over: [], inside: 1 });
    else if (NEXT.has(piece.word)) {
      if (!top) return null;
      top.over.push(top.inside);
      top.inside = 1;
    } else if (CLOSES.has(piece.word)) {
      if (!top) return null;
      open.pop();
      const alternatives = [...top.over, top.inside];
      each.set(top.at, alternatives);
      const total = alternatives.reduce((a, b) => a + b, 0);
      const outer = open[open.length - 1];
      if (outer) outer.inside = Math.max(outer.inside, total);
      else all = Math.max(all, total);
    }
  }
  return open.length === 0 ? { each, all } : null;
}

/**
 * The text in its `turn`th reading: each condition writes the alternative that reading is for (its last, where it has
 * fewer), so a condition of one alternative is in every reading. A line of nothing but tags is a blank one. Elsewhere a `{{ ... }}` stands for a value or a
 * piece of a name and is written `0`, which TOML takes as both. Line ends that are left out are made up at the next one,
 * so that a line keeps its number.
 */
function rendered(pieces: readonly Piece[], each: ReadonlyMap<number, number[]>, turn: number): string {
  /** Per condition that is open: which alternative this reading takes, which one it is in, whether it is read at all, and the reading of what it holds. */
  const open: Array<{ take: number; at: number; outer: boolean; turn: number }> = [];
  const reading = (): boolean => {
    const top = open[open.length - 1];
    return top === undefined || (top.outer && top.at === top.take);
  };
  let owed = 0;
  let out = "";
  for (const [at, piece] of pieces.entries()) {
    if ("text" in piece) {
      if (!reading()) owed += lineEnds(piece.text);
      else if (owed > 0 && piece.text.includes("\n")) {
        out += piece.text.replace("\n", () => "\n".repeat(owed + 1));
        owed = 0;
      } else out += piece.text;
      continue;
    }
    owed += piece.lines;
    if (piece.tag === "{") out += reading() ? "\u0001" : "";
    else out += "\u0002";
    if (piece.tag !== "%") continue;
    const top = open[open.length - 1];
    if (OPENS.has(piece.word)) {
      const alternatives = each.get(at)!;
      let left = top ? top.turn : turn;
      let take = 0;
      while (take < alternatives.length - 1 && left >= alternatives[take]) left -= alternatives[take++];
      open.push({ take, at: 0, outer: reading(), turn: left });
    }
    else if (NEXT.has(piece.word) && top) top.at++;
    else if (CLOSES.has(piece.word)) open.pop();
  }
  return out
    .split("\n")
    // eslint-disable-next-line no-control-regex -- the two marks written above
    .map((line) => (/^[\s\u0001\u0002]*$/.test(line) ? "" : line.replaceAll("\u0001", "0").replaceAll("\u0002", "")))
    .join("\n");
}

/** The readings of a text as a template, as many as it takes for each alternative of each condition to stand in one; null for a text that is none. */
export function templateReadings(text: string): string[] | null {
  // eslint-disable-next-line no-control-regex -- the two marks `rendered` writes
  if (text.length > MOST_TEMPLATE || !/\{[%{#]/.test(text) || /[\u0001\u0002]/.test(text)) return null;
  const pieces = piecesOf(text);
  const needed = pieces && readingsOf(pieces);
  if (!pieces || !needed || needed.all > MOST_READINGS) return null;
  return Array.from({ length: needed.all }, (_, turn) => rendered(pieces, needed.each, turn));
}
