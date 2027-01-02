// SPDX-License-Identifier: Apache-2.0
/**
 * Made-up texts for one regular expression, built as the expression reads them: a walk through its parts, each class
 * giving one of its characters, and then a character put in, taken out or doubled (plain random characters meet an
 * expression too seldom to compare two of them).
 */
import { parse } from "./regex-runs.js";

const CHARS = [..." \t\n\r\u2028\u00a0aZ_z9310.-/\\\"'`<>()[]{}=:;,#@!?*+|^~$%&vx"];

export function sampler(literal: string, seed = 20261228): () => string {
  const end = literal.lastIndexOf("/");
  const flags = literal.slice(end + 1);
  const root = parse(literal.slice(1, end), flags);
  let state = seed;
  const rnd = () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
  const pick = <T,>(of: readonly T[]): T => of[Math.floor(rnd() * of.length)];
  const taken = new Map<string, string[]>();
  const charsOf = (src: string): string[] => {
    let list = taken.get(src);
    if (!list) {
      const re = new RegExp(`^(?:${src})$`, flags.replace(/[gmyd]/g, ""));
      taken.set(src, (list = [...CHARS, src.slice(-1)].filter((c) => re.test(c))));
    }
    return list;
  };
  type Node = ReturnType<typeof parse>;
  const walk = (n: Node): string => {
    if (n.t === "char") {
      const list = charsOf(n.src);
      return list.length > 0 ? pick(list) : "";
    }
    if (n.t === "cat") return n.xs.map(walk).join("");
    if (n.t === "alt") return walk(pick(n.xs));
    if (n.t === "rep") return Array.from({ length: n.min + Math.floor(rnd() * (Math.min(n.max, n.min + 3) - n.min + 1)) }, () => walk(n.x)).join("");
    return n.t === "look" && n.ahead && !n.neg && rnd() < 0.5 ? walk(n.x) : "";
  };
  return () => {
    let text = (rnd() < 0.3 ? pick([" ", "x", "\n", "a ", " ,"]) : "") + walk(root) + (rnd() < 0.4 ? walk(root) : "") + (rnd() < 0.3 ? pick([" ", "x", "\n", "\r", ",", '"']) : "");
    for (let k = Math.floor(rnd() * 3); k > 0; k--) {
      const at = Math.floor(rnd() * (text.length + 1));
      const change = rnd();
      text = change < 0.4 ? text.slice(0, at) + pick(CHARS) + text.slice(at) : text.slice(0, at) + text.slice(change < 0.7 ? at + 1 : Math.max(0, at - 1));
    }
    return text;
  };
}
