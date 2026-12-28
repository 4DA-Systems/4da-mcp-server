// SPDX-License-Identifier: Apache-2.0
/**
 * Three things a regular expression does in the square of a long text, done by position.
 *
 * `/\/+$/` is tried from every slash of a run that does not end the text, `/#.*$/` from every `#` of a line that holds a
 * lone carriage return after them, and `/^a = \[([\s\S]*?)\]/m` reads the rest of the file again from every head that
 * nothing closes: a line of 80,000 slashes in one `source` of a Cargo.lock held the server for 18 s (2026-12-28, in 6.7.2
 * too). Each function gives the answer of the expression it names, held against it on made-up texts in
 * a1228-text-runs.test.ts, and a1228-regex-runs-gate.test.ts refuses a new expression of the kind.
 */

/** Where the last line end inside `text` stands, -1 when it holds none (`.` in an expression reads past none of these four). */
export function lastLineEndIn(text: string): number {
  return Math.max(text.lastIndexOf("\n"), text.lastIndexOf("\r"), text.lastIndexOf("\u2028"), text.lastIndexOf("\u2029"));
}

/** `text.replace(/[chars]+$/, "")`: without the characters of `chars` it ends with. */
export function withoutEnd(text: string, chars: string): string {
  let end = text.length;
  while (end > 0 && chars.includes(text[end - 1])) end--;
  return end === text.length ? text : text.slice(0, end);
}

/**
 * `text.replace(/<start>.*$/, "")`: without the first `start` that no line end follows, and all after it (a comment to the
 * line's end, a version after a name). `start` is a global expression that takes a few characters.
 */
export function withoutTail(text: string, start: RegExp): string {
  const lineEnd = lastLineEndIn(text);
  for (const m of text.matchAll(start)) if (m.index + m[0].length > lineEnd) return text.slice(0, m.index);
  return text;
}

/**
 * `/<head>([\s\S]*?)<tail>/`: the text between the first `head` and the first `tail` after it, undefined when there is no
 * such pair. What follows no head's tail follows no later head's either, so one search each is enough. `tail` is global.
 */
export function between(text: string, head: RegExp, tail: RegExp): string | undefined {
  const at = head.exec(text);
  if (!at) return undefined;
  const from = at.index + at[0].length;
  tail.lastIndex = from;
  const end = tail.exec(text);
  tail.lastIndex = 0;
  return end ? text.slice(from, end.index) : undefined;
}

/**
 * `text.matchAll(/<head>([\s\S]*?)<tail>/g)`, each text between; with `most`, a head whose tail stands more than that many
 * characters on is passed over. Both expressions are global. The tail found for one head is kept for the next, so the
 * text is read once for each.
 */
export function* betweenAll(text: string, head: RegExp, tail: RegExp, most = Number.POSITIVE_INFINITY): Generator<string> {
  let end: { from: number; to: number } | null = null;
  for (let at = head.exec(text); at; at = head.exec(text)) {
    const from = at.index + at[0].length;
    if (!end || end.from < from) {
      tail.lastIndex = from;
      const m = tail.exec(text);
      if (!m) break;
      end = { from: m.index, to: m.index + m[0].length };
    }
    if (end.from - from > most) continue;
    yield text.slice(from, end.from);
    head.lastIndex = end.to;
  }
  head.lastIndex = tail.lastIndex = 0;
}
