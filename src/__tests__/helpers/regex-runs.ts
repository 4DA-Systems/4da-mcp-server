// SPDX-License-Identifier: Apache-2.0
/**
 * Reads a regular expression and says whether a backtracking engine can be made to take time in the square of one long
 * text, or worse (a1228-regex-runs-gate.test.ts). The expression is parsed and turned into the graph the engine walks;
 * three questions are asked of the graph, each about a piece of text `v` that can be repeated:
 *   - `run`: the search can start in every copy of `v` and still arrive in the same loop (`\/+$`, `(^|\s)#.*$`,
 *     `<[^>]+>`), so every start reads the rest again;
 *   - `neighbours`: two loops, one after the other, can both take `v` (`\s*[^:]*:`), so the copies are shared out
 *     between them in every way;
 *   - `split`: one loop can take the same text in two ways (`(a+)+`), so the ways double with each copy.
 * A loop after which the expression always matches is no finding: nothing makes the engine come back (`\s+`, `^\s*(.*)`).
 * `nested` is syntax only: a repeated group that holds a repetition, whether or not a text can be split two ways.
 *
 * Characters are judged on a sample (ASCII, line ends and a few others), so a class told apart only by a character
 * outside it is read as equal to its neighbour. A counted repetition of fewer than 1,000 is taken as short. A
 * lookahead or lookbehind of one character is honoured; what a longer one refuses is not used to acquit. A back
 * reference is read as its group is. An expression that could already match where it stands does not fail later, unless
 * it is global: then a short match may be taken after a long look, and the look is made again.
 */

/** `large`: the questions were given up after MOST_PLACES steps, so the expression is not judged and has to be listed. */
export type Finding = "run" | "neighbours" | "split" | "nested" | "large";
const MOST_PLACES = 400_000;

type Node =
  | { t: "char"; src: string }
  | { t: "cat"; xs: Node[] }
  | { t: "alt"; xs: Node[] }
  | { t: "rep"; x: Node; min: number; max: number }
  | { t: "assert"; kind: "^" | "$" | "b" | "B" }
  | { t: "look"; ahead: boolean; neg: boolean; x: Node };

/** The sample of characters a class is tried on. */
const SAMPLE = [...Array.from({ length: 128 }, (_, i) => String.fromCharCode(i)), "\u0085", "\u00a0", "\u00e9", "\u0130", "\u2019", "\u201c", "\u2014", "\u200b", "\u2028", "\u2192", "\u26a0", "\u3000", "\u4e2d", "\ufeff", "\ud83d"];
const LINE_ENDS = "\n\r\u2028\u2029";
/** A counted repetition of this many or more is taken as unbounded. */
const LONG = 1_000;

export function parse(source: string, flags: string): Node {
  let i = 0;
  const wide = /[uv]/.test(flags);
  const fail = (why: string): never => {
    throw new Error(`${why} at ${i} of ${source}`);
  };
  const charClass = (): string => {
    const from = i++;
    for (let depth = 1; depth > 0; i++) {
      if (i >= source.length) fail("a class is not closed");
      if (source[i] === "\\") i++;
      else if (source[i] === "[" && flags.includes("v")) depth++;
      else if (source[i] === "]") depth--;
    }
    return source.slice(from, i);
  };
  const escape = (): Node => {
    const from = i;
    const c = source[i + 1];
    if (c === "b" || c === "B") {
      i += 2;
      return { t: "assert", kind: c };
    }
    const m = /^\\(?:u\{[0-9a-fA-F]+\}|u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|c[A-Za-z]|[pP]\{[^}]*\}|k<[^>]*>|[1-9]\d*|[\s\S])/.exec(source.slice(i));
    if (!m) return fail("an escape is not read");
    i += m[0].length;
    const back = /^\\(?:k<([^>]*)>|([1-9]\d*))/.exec(m[0]);
    if (back) return groups[back[1] === undefined ? Number(back[2]) : (names.get(back[1]) ?? 0)] ?? { t: "char", src: "[^]" };
    return { t: "char", src: source.slice(from, i) };
  };
  const groups: Array<Node | null> = [null];
  const names = new Map<string, number>();
  const alternatives = (): Node => {
    const alts: Node[] = [];
    let xs: Node[] = [];
    for (;;) {
      if (i >= source.length || source[i] === ")") break;
      const c = source[i];
      if (c === "|") {
        i++;
        alts.push({ t: "cat", xs });
        xs = [];
        continue;
      }
      let atom: Node;
      if (c === "^" || c === "$") {
        i++;
        atom = { t: "assert", kind: c };
      } else if (c === "[") atom = { t: "char", src: charClass() };
      else if (c === "\\") atom = escape();
      else if (c === "(") {
        const open = /^\((?:\?(?:<([=!])|([=!])|:|<[^>]+>|[ims-]+:))?/.exec(source.slice(i))!;
        i += open[0].length;
        const number = open[0] === "(" || open[0].startsWith("(?<") && !open[1] ? groups.push(null) - 1 : 0;
        if (number && open[0] !== "(") names.set(open[0].slice(3, -1), number);
        const inner = alternatives();
        if (source[i] !== ")") fail("a group is not closed");
        i++;
        if (number) groups[number] = inner;
        const look = open[1] ?? open[2];
        atom = look ? { t: "look", ahead: open[1] === undefined, neg: look === "!", x: inner } : inner;
      } else {
        const whole = wide ? String.fromCodePoint(source.codePointAt(i)!) : c;
        i += whole.length;
        atom = { t: "char", src: c === "." ? "." : /[{}\]/]/.test(whole) ? `\\${whole}` : whole };
      }
      const q = /^(?:([*+?])|\{(\d+)(,?)(\d*)\})\??/.exec(source.slice(i));
      if (q) {
        i += q[0].length;
        const min = q[1] ? (q[1] === "+" ? 1 : 0) : Number(q[2]);
        const max = q[1] ? (q[1] === "?" ? 1 : Infinity) : q[3] ? (q[4] === "" ? Infinity : Number(q[4])) : min;
        atom = { t: "rep", x: atom, min, max: max >= LONG ? Infinity : max };
      }
      xs.push(atom);
    }
    alts.push({ t: "cat", xs });
    return alts.length === 1 ? alts[0] : { t: "alt", xs: alts };
  };
  const all = alternatives();
  if (i < source.length) fail("a group is closed twice");
  return all;
}

const unbounded = (n: Node): boolean => (n.t === "rep" ? n.max === Infinity || unbounded(n.x) : n.t === "cat" || n.t === "alt" ? n.xs.some(unbounded) : n.t === "look" ? unbounded(n.x) : false);
const nested = (n: Node, inLoop = false): boolean => {
  if (n.t === "rep") return (n.max === Infinity && inLoop) || nested(n.x, inLoop || n.max === Infinity);
  return n.t === "cat" || n.t === "alt" ? n.xs.some((x) => nested(x, inLoop)) : n.t === "look" ? nested(n.x, false) : false;
};

/** Whether a step without a character may be taken between the characters `prev` and `next` (-1: the text's start or end). */
type Guard = (prev: number, next: number) => boolean;

class Graph {
  readonly eps: Array<Array<{ to: number; guard?: Guard }>> = [];
  readonly chars: Array<Array<{ to: number; set: boolean[] }>> = [];
  /** Classes of the sample's characters that no part of the expression tells apart: one character of each. */
  readonly symbols: string[];
  private readonly sets = new Map<string, boolean[]>();
  readonly start: number;
  readonly accept: number;
  /** Where a lookaround's own text ends: the expression does not go on from there. */
  private readonly dead: number;
  /** Whether what stands before a character matters. */
  looksBack = false;
  private readonly flags: string;

  constructor(root: Node, flags: string) {
    this.flags = flags.replace(/[gymd]/g, "");
    const multi = flags.includes("m");
    const atoms = new Set<string>();
    const collect = (n: Node): void => {
      if (n.t === "char") atoms.add(n.src);
      else if (n.t === "cat" || n.t === "alt") n.xs.forEach(collect);
      else if (n.t === "rep" || n.t === "look") collect(n.x);
    };
    collect(root);
    const tests = [...atoms].map((src) => ({ src, re: new RegExp(`^(?:${src})$`, this.flags) }));
    const seen = new Map<string, string>();
    for (const c of SAMPLE) {
      const signature = `${tests.map((t) => (t.re.test(c) ? 1 : 0)).join("")}${/\w/.test(c) ? "w" : ""}${LINE_ENDS.includes(c) ? "l" : ""}`;
      if (!seen.has(signature)) seen.set(signature, c);
    }
    this.symbols = [...seen.values()];
    for (const t of tests) this.sets.set(t.src, this.symbols.map((c) => t.re.test(c)));
    const word = this.symbols.map((c) => /\w/.test(c));
    const line = this.symbols.map((c) => LINE_ENDS.includes(c));
    const at = (list: boolean[], s: number) => s >= 0 && list[s];
    const guards: Record<"^" | "$" | "b" | "B", Guard> = {
      "^": (p) => p === -1 || (multi && line[p]),
      $: (_p, n) => n === -1 || (multi && line[n]),
      b: (p, n) => at(word, p) !== at(word, n),
      B: (p, n) => at(word, p) === at(word, n),
    };
    this.dead = this.node();
    const build = (n: Node, from: number): number => {
      if (n.t === "char") {
        const to = this.node();
        this.chars[from].push({ to, set: this.sets.get(n.src)! });
        return to;
      }
      if (n.t === "cat") return n.xs.reduce((s, x) => build(x, s), from);
      if (n.t === "alt") {
        const to = this.node();
        for (const x of n.xs) {
          const s = this.node();
          this.eps[from].push({ to: s });
          this.eps[build(x, s)].push({ to });
        }
        return to;
      }
      if (n.t === "assert") {
        const to = this.node();
        if (n.kind !== "$") this.looksBack = true;
        this.eps[from].push({ to, guard: guards[n.kind] });
        return to;
      }
      if (n.t === "look") {
        const to = this.node();
        const one = this.oneOf(n.x);
        if (one) {
          if (!n.ahead) this.looksBack = true;
          this.eps[from].push({ to, guard: (p, nx) => at(one, n.ahead ? nx : p) !== n.neg });
        } else this.eps[from].push({ to });
        // What a lookahead reads is read again at every place it is asked, whether it holds or not.
        if (n.ahead && unbounded(n.x)) {
          const s = this.node();
          this.eps[from].push({ to: s });
          this.eps[build(n.x, s)].push({ to: this.dead });
        }
        return to;
      }
      let at_ = from;
      const copies = Math.min(n.min, 2);
      for (let k = 0; k < (n.max === Infinity ? copies - 1 : copies); k++) at_ = build(n.x, at_);
      if (n.max === Infinity) {
        const s = this.node();
        this.eps[at_].push({ to: s });
        const e = build(n.x, s);
        this.eps[e].push({ to: s });
        const to = this.node();
        this.eps[e].push({ to });
        if (n.min === 0) this.eps[at_].push({ to });
        return to;
      }
      const to = this.node();
      this.eps[at_].push({ to });
      for (let k = 0; k < Math.min(n.max - n.min, 2); k++) {
        at_ = build(n.x, at_);
        this.eps[at_].push({ to });
      }
      return to;
    };
    this.start = this.node();
    this.accept = build(root, this.start);
  }

  private node(): number {
    this.eps.push([]);
    return this.chars.push([]) - 1;
  }

  /** The set of a lookaround that reads one character; null when it is longer. */
  private oneOf(n: Node): boolean[] | null {
    if (n.t === "char") return this.sets.get(n.src)!;
    if (n.t === "cat") return n.xs.length === 1 ? this.oneOf(n.xs[0]) : null;
    if (n.t !== "alt") return null;
    const all = n.xs.map((x) => this.oneOf(x));
    return all.some((s) => s === null) ? null : this.symbols.map((_, i) => all.some((s) => s![i]));
  }

  private readonly steps = new Map<number, number[]>();
  /** Where the character `next` leads from `from` when `prev` came before it: once for every way to get there. */
  step(from: number, prev: number, next: number): number[] {
    const n = this.symbols.length + 1;
    const key = (from * n + (this.looksBack ? prev + 1 : 0)) * n + next + 1;
    let out = this.steps.get(key);
    if (out) return out;
    out = [];
    const path = new Set<number>();
    let visits = 0;
    const go = (s: number): void => {
      if (path.has(s) || ++visits > 20_000) return;
      path.add(s);
      for (const c of this.chars[s]) if (c.set[next]) out!.push(c.to);
      for (const e of this.eps[s]) if (!e.guard || e.guard(prev, next)) go(e.to);
      path.delete(s);
    };
    go(from);
    this.steps.set(key, out);
    return out;
  }

  /** Whether the expression matches here, with `prev` before and `next` after. */
  matches(from: Iterable<number>, prev: number, next: number): boolean {
    const seen = new Set<number>(from);
    for (const s of seen) {
      if (s === this.accept) return true;
      for (const e of this.eps[s]) if (!e.guard || e.guard(prev, next)) seen.add(e.to);
    }
    return false;
  }
}

/** Whether some text after the loop at `q` makes the expression fail there, so that the engine comes back. */
function canFail(g: Graph, q: number): boolean {
  const queue: Array<{ set: number[]; prev: number }> = [];
  const seen = new Set<string>();
  const add = (set: number[], prev: number) => {
    const key = `${set.join()}|${g.looksBack ? prev : 0}`;
    if (!seen.has(key)) {
      seen.add(key);
      queue.push({ set, prev });
    }
  };
  // The character before is one the loop's last part took; each is tried.
  g.symbols.forEach((_, c) => {
    if (g.chars.some((list) => list.some((e) => e.to === q && e.set[c]))) add([q], c);
  });
  for (const { set, prev } of queue) {
    if (seen.size > 3_000 || !set.length) return true;
    if (!g.matches(set, prev, -1)) return true;
    for (let c = 0; c < g.symbols.length; c++) if (!g.matches(set, prev, c)) add([...new Set(set.flatMap((s) => g.step(s, prev, c)))].sort((a, b) => a - b), c);
  }
  return false;
}

export function judge(source: string, flags = ""): Finding[] {
  const root = parse(source, flags);
  const out = new Set<Finding>();
  if (nested(root)) out.add("nested");
  const behind = (n: Node): boolean => (n.t === "look" ? (!n.ahead && unbounded(n.x)) || behind(n.x) : n.t === "rep" ? behind(n.x) : n.t === "cat" || n.t === "alt" ? n.xs.some(behind) : false);
  if (behind(root)) out.add("run");
  if (!unbounded(root)) return [...out];
  const g = new Graph(root, flags);
  const symbols = g.symbols.map((_, i) => i);
  const nodes = g.eps.length;
  // The loops: the places (just after a character) that a text can lead back to.
  const next = new Map<number, Set<number>>();
  const places = new Set(g.chars.flatMap((l) => l.map((e) => e.to)));
  for (const p of places) next.set(p, new Set(symbols.flatMap((c) => (g.looksBack ? symbols : [0]).flatMap((b) => g.step(p, b, c)))));
  const reach = new Map<number, Set<number>>();
  for (const p of places) {
    const r = new Set(next.get(p));
    for (const s of r) for (const t of next.get(s)!) r.add(t);
    reach.set(p, r);
  }
  const loops = [...places].filter((p) => reach.get(p)!.has(p));
  const failing = loops.filter((q) => canFail(g, q));
  const befores = g.looksBack ? symbols : [0];

  const START = nodes;
  let walked = 0;
  const places_ = nodes + 1;
  /** Whether one text leads each thread of `from` to its place in `to` by its own steps (START is the search, at any place). */
  const together = (from: number[], to: number[], within: Array<(s: number) => boolean>, differ = false): boolean => {
    for (const first of befores) {
      const seen = new Set<number>();
      const queue: Array<{ s: number[]; prev: number; d: number }> = [{ s: from, prev: first, d: 0 }];
      for (const at of queue) {
        for (const c of symbols) {
          // What could match before the loop is over does not fail (a global expression looks again all the same).
          if (!flags.includes("g") && at.s.some((s) => s !== START && g.matches([s], at.prev, c))) continue;
          const ways: number[][] = [];
          for (let i = 0; i < at.s.length; i++) {
            const s = at.s[i];
            const next = (s === START ? [START, ...g.step(g.start, at.prev, c)] : g.step(s, at.prev, c)).filter((t) => within[i](t));
            if (next.length === 0) break;
            ways.push(next);
          }
          if (ways.length < at.s.length) continue;
          const third = ways[2] ?? [0];
          for (let i = 0; i < ways[0].length; i++)
            for (let j = 0; j < ways[1].length; j++)
              for (const t of third) {
                const s = ways.length === 3 ? [ways[0][i], ways[1][j], t] : [ways[0][i], ways[1][j]];
                // Two ways to one place are two ways (`(a+)+`).
                const d = differ && (at.d === 1 || s[0] !== s[1] || i !== j) ? 1 : 0;
                if (s.every((x, k) => x === to[k]) && (!g.looksBack || c === first) && (!differ || d === 1)) return true;
                const id = (((s[0] * places_ + s[1]) * places_ + t) * symbols.length + (g.looksBack ? c : 0)) * 2 + d;
                if (seen.has(id)) continue;
                seen.add(id);
                if (++walked > MOST_PLACES) return false;
                queue.push({ s, prev: c, d });
              }
        }
      }
    }
    return false;
  };
  const to = (q: number) => (s: number) => s === START || s === q || reach.get(s)!.has(q);
  const around = (q: number) => (s: number) => s !== START && (s === q || (reach.get(q)!.has(s) && reach.get(s)!.has(q)));
  // Where one place of a loop is reached so, every place of it is: one of each is asked for the first two questions.
  const one = failing.filter((q, i) => !failing.slice(0, i).some((p) => around(q)(p)));
  if (!flags.includes("y") && one.some((q) => together([START, q], [q, q], [to(q), around(q)]))) out.add("run");
  if (one.some((q) => together([q, q], [q, q], [around(q), around(q)], true))) out.add("split");
  /** The characters a loop can take. */
  const takes = new Map(loops.map((p) => [p, new Set(symbols.filter((c) => befores.some((b) => g.step(p, b, c).some((t) => around(p)(t)))))]));
  const both = (p: number, q: number) => [...takes.get(p)!].some((c) => [...takes.get(q)!].some((d) => c === d));
  if (failing.some((q) => loops.some((p) => p !== q && reach.get(p)!.has(q) && !reach.get(q)!.has(p) && both(p, q) && together([p, p, q], [p, q, q], [around(p), to(q), around(q)])))) out.add("neighbours");
  if (walked > MOST_PLACES) out.add("large");
  return [...out];
}
