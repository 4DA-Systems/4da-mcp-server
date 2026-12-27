// SPDX-License-Identifier: Apache-2.0
/**
 * No tool's answer is over 256 KB of text, whatever the repository holds.
 *
 * What was measured to grow with a repository is bounded where it is written: the rows
 * (plan-row-limit.ts, vulnerability-scan-page.ts), the projects a row names (project-list.ts), the
 * length of a locked version (live/release-length.ts). This is the line behind them, for the shape
 * nobody measured and for the largest forms a caller can ask for: an answer still over the bound is
 * cut, list by list and from the end, until it fits. It stays valid JSON, `answer_cut` stands first
 * and says how much of which list is missing and how to ask for it, and the summary says so too.
 *
 * A command is never cut: a step or a row goes whole. run_order is cut from its end, so what is
 * left is still a script that runs from its first step; a row whose steps were cut is no longer
 * counted in it.
 */

import { maxOf } from "./array-utils.js";
import { yieldIfDue } from "./live/yield-point.js";

/** The most UTF-8 bytes one answer's text may have. */
export const MAX_ANSWER_BYTES = 256 * 1024;
/** Kept free for `answer_cut` and the sentence in the summary. */
const NOTE_BYTES = 4 * 1024;
/** A text is cut to no less than this: a path or a sentence stays whole, and its row or step goes instead. */
const SHORTEST_TEXT = 1000;
/** Lists named in `answer_cut`; the last entry counts the rest. */
const MAX_CUTS_NAMED = 12;
/** Fields that hold something to run, or a row's list of it: never cut, their row or step is left out whole. */
const RUNNABLE = new Set(["run", "command", "fix", "installFix", "commands", "upgradeCommands", "refreshCommands", "upgradeInstructions", "instruction", "parentUpgrades", "levers"]);
/** A summary that starts with one of these keeps its start: it is how an incomplete answer is told from a clean one. */
const SAYS_INCOMPLETE = /^(?:NOT CHECKED|STALE|INCOMPLETE)\b/;

const HOW: Record<string, string> = {
  upgrade_planner: "`package` plans one package, `project_path` one project, `risk_threshold` leaves out the lower risks; or run the steps shown and plan again",
  vulnerability_scan: '`package` returns one package\'s rows, `project_path` one project, `severity_filter` the graver ones; response_format: "detailed" pages with `limit` and `offset`',
  dependency_health: "`project_path` asks about one project",
  dependency_check: "ask with fewer items",
};
const HOW_ELSE = "ask with a narrower question: one package, one project (`project_path`) or a lower `limit`, where the tool takes them";

type Json = Record<string, unknown>;
const bytesOf = (value: unknown): number => Buffer.byteLength(JSON.stringify(value) ?? "", "utf8");
const count = (n: number) => n.toLocaleString("en-US");

/** All values that stand at one path of the answer ("recommendations[].reasons"), with their bytes. */
interface Place {
  path: string;
  key: string;
  bytes: number;
  lists: Array<{ owner: Json; key: string; items: unknown[] }>;
  texts: Array<{ owner: Json | unknown[]; key: string | number; text: string }>;
}

/** The places directly below the values of one place, keyed by path. */
function placesBelow(path: string, values: unknown[]): Map<string, { place: Place; values: unknown[] }> {
  const out = new Map<string, { place: Place; values: unknown[] }>();
  const at = (p: string, key: string) => {
    const got = out.get(p) ?? { place: { path: p, key, bytes: 0, lists: [], texts: [] }, values: [] };
    out.set(p, got);
    return got;
  };
  for (const value of values) {
    if (Array.isArray(value)) {
      value.forEach((item, i) => {
        const got = at(`${path}[]`, path.split(".").pop() ?? "");
        got.values.push(item);
        got.place.bytes += bytesOf(item);
        if (typeof item === "string") got.place.texts.push({ owner: value, key: i, text: item });
      });
    } else if (value !== null && typeof value === "object") {
      for (const [key, inner] of Object.entries(value as Json)) {
        const got = at(path === "" ? key : `${path}.${key}`, key);
        got.values.push(inner);
        got.place.bytes += bytesOf(inner);
        if (Array.isArray(inner)) got.place.lists.push({ owner: value as Json, key, items: inner });
        else if (typeof inner === "string") got.place.texts.push({ owner: value as Json, key, text: inner });
      }
    }
  }
  return out;
}

/**
 * Where the answer grows: from the top, down into the place that holds more than half of the bytes,
 * as long as there is one; the deepest list or text on the way that can still be cut.
 */
function whereItGrows(root: Json, done: ReadonlySet<string>): Place | null {
  let values: unknown[] = [root];
  let path = "";
  let total = bytesOf(root);
  let best: Place | null = null;
  for (let depth = 0; depth < 12; depth++) {
    const below = [...placesBelow(path, values).values()].sort((a, b) => b.place.bytes - a.place.bytes);
    const next = below.find((b) => !RUNNABLE.has(b.place.key) || b.place.lists.length > 0);
    if (!next || (best !== null && next.place.bytes * 2 < total)) break;
    const { place } = next;
    const cuttable = !done.has(place.path) && !RUNNABLE.has(place.key) && (place.lists.some((l) => l.items.length > 1) || place.texts.some((t) => t.text.length > SHORTEST_TEXT));
    if (cuttable) best = place;
    ({ values } = next);
    path = place.path;
    total = place.bytes;
  }
  return best ?? biggestLeft(root, done);
}

/** With nothing to cut on the way down, the biggest place at the top that is left. */
function biggestLeft(root: Json, done: ReadonlySet<string>): Place | null {
  const rest = [...placesBelow("", [root]).values()].map((b) => b.place).filter((p) => !done.has(p.path) && (p.lists.some((l) => l.items.length > 1) || p.texts.some((t) => t.text.length > SHORTEST_TEXT)));
  return rest.sort((a, b) => b.bytes - a.bytes)[0] ?? null;
}

interface Cut {
  path: string;
  shown: number;
  total: number;
  texts: boolean;
}

/** The first `n` characters of a text and its length; never half of a surrogate pair. */
function cutTo(text: string, n: number): string {
  const end = /[\uD800-\uDBFF]/.test(text[n - 1] ?? "") ? n - 1 : n;
  return `${text.slice(0, end)}... (${count(text.length)} characters)`;
}

/**
 * Shorten every list (or text) of `place` to the longest common length with which the answer loses `excess` bytes, but
 * a list to no less than `floor` bytes; as short as may be when no length does.
 */
function cutPlace(place: Place, wanted: number, floor: number): Cut {
  const excess = Math.min(wanted, Math.max(0, place.bytes - floor));
  const lists = place.lists.length > 0 && !(place.texts.length > 0 && place.lists.every((l) => l.items.length <= 1));
  if (lists) {
    const sizes = place.lists.map((l) => l.items.map((item) => bytesOf(item) + 1));
    const longest = maxOf(sizes.map((s) => s.length));
    const kept = (n: number) => sizes.reduce((sum, s) => sum + s.slice(0, n).reduce((a, b) => a + b, 0), 0);
    const all = kept(longest);
    let [lo, hi] = [1, longest];
    while (lo < hi) {
      const mid = Math.ceil((lo + hi) / 2);
      if (all - kept(mid) >= excess) lo = mid;
      else hi = mid - 1;
    }
    let total = 0;
    let shown = 0;
    for (const l of place.lists) {
      total += l.items.length;
      if (l.items.length > lo) l.owner[l.key] = l.items.slice(0, lo);
      shown += Math.min(lo, l.items.length);
    }
    return { path: place.path, shown, total, texts: false };
  }
  const saved = (n: number) => place.texts.reduce((sum, t) => sum + (t.text.length > n + 40 ? bytesOf(t.text) - bytesOf(cutTo(t.text, n)) : 0), 0);
  let [lo, hi] = [SHORTEST_TEXT, Math.max(SHORTEST_TEXT, maxOf(place.texts.map((t) => t.text.length)))];
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (saved(mid) >= excess) lo = mid;
    else hi = mid - 1;
  }
  let shortened = 0;
  for (const t of place.texts) {
    if (t.text.length <= lo + 40) continue;
    (t.owner as Json)[t.key as string] = cutTo(t.text, lo);
    shortened++;
  }
  return { path: place.path, shown: place.texts.length - shortened, total: place.texts.length, texts: true };
}

/** A plan whose run_order lost steps: the rows those steps serve are no longer counted in it. */
function uncountCutRows(plan: Json, before: unknown): void {
  if (!Array.isArray(before) || !Array.isArray(plan.run_order) || !Array.isArray(plan.recommendations)) return;
  const lost = new Set((before.slice(plan.run_order.length) as Array<{ fixes?: string[] }>).flatMap((s) => s.fixes ?? []));
  for (const r of plan.recommendations as Array<{ ecosystem?: string; package?: string; in_run_order?: boolean }>) {
    if (r.in_run_order === true && lost.has(`${r.ecosystem}:${r.package}`)) r.in_run_order = false;
  }
}

function cutWords(cuts: Cut[], tool: string): { summary: string; left_out: string[]; how: string } {
  const left = cuts.map((c) => (c.texts ? `${c.path}: ${count(c.total - c.shown)} of ${count(c.total)} text${c.total === 1 ? "" : "s"} shortened` : `${c.path}: ${count(c.shown)} of ${count(c.total)} shown`));
  const named = left.length > MAX_CUTS_NAMED ? [...left.slice(0, MAX_CUTS_NAMED), `and ${left.length - MAX_CUTS_NAMED} more places`] : left;
  const how = HOW[tool] ?? HOW_ELSE;
  return { summary: `ANSWER CUT at ${MAX_ANSWER_BYTES / 1024} KB, the most one answer holds (${named.slice(0, 3).join("; ")}${named.length > 3 ? "; ..." : ""}; answer_cut says what is left out). For the rest, ${how}.`, left_out: named, how };
}

/** What one place keeps of the answer while others can still be cut. */
const LEAST_SHARE = 0.4;
/** Rounds of cutting; each cuts one place, so an answer of many big lists takes several. */
const MAX_ROUNDS = 40;

/** `payload` as it is when its text fits, else cut to fit with `answer_cut` first. `text` is the payload's JSON. */
export async function boundAnswer(tool: string, payload: unknown, max = MAX_ANSWER_BYTES): Promise<{ payload: unknown; text: string }> {
  const text = JSON.stringify(payload);
  if (text === undefined || text.length * 3 <= max || Buffer.byteLength(text, "utf8") <= max) return { payload, text };
  const answer = (Array.isArray(payload) || payload === null || typeof payload !== "object" ? { items: JSON.parse(text) as unknown } : JSON.parse(text)) as Json;
  const stepsBefore = answer.run_order;
  const cuts = new Map<string, Cut>();
  let done = new Set<string>();
  const room = max - NOTE_BYTES;
  // First no place is cut below a share of the answer, so one long list is not emptied for another; then without that.
  let floor = room * LEAST_SHARE;
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const excess = bytesOf(answer) - room;
    if (excess <= 0) break;
    const place = whereItGrows(answer, done);
    if (!place) {
      if (floor === 0) break;
      [floor, done] = [0, new Set()];
      continue;
    }
    const cut = cutPlace(place, excess, floor);
    done.add(place.path);
    const had = cuts.get(cut.path);
    cuts.set(cut.path, had ? { ...cut, total: had.total } : cut);
    await yieldIfDue();
  }
  // What was cut inside a row that a later round left out whole is not worth a word of its own.
  uncountCutRows(answer, stepsBefore);
  const { summary, left_out, how } = cutWords([...cuts.values()].filter((c) => c.shown < c.total), tool);
  const had = typeof answer.summary === "string" ? answer.summary : "";
  let bounded: Json = {
    answer_cut: { bytes: MAX_ANSWER_BYTES, left_out, how },
    ...answer,
    ...(typeof answer.error === "string" ? {} : { summary: SAYS_INCOMPLETE.test(had) ? `${had} ${summary}` : `${summary} ${had}`.trimEnd() }),
  };
  let out = JSON.stringify(bounded);
  // Nothing left to shorten and still over: the answer is that it cannot be given, never one over the bound.
  if (Buffer.byteLength(out, "utf8") > max) {
    const message = `NOT CHECKED: ${tool}'s answer is over ${MAX_ANSWER_BYTES / 1024} KB and could not be shortened to fit, so none of it is given; the absence of findings here is not a clean result. To get one, ${how}.`;
    bounded = { error: message, summary: message, answer_cut: { bytes: MAX_ANSWER_BYTES, left_out: ["the whole answer"], how } };
    out = JSON.stringify(bounded);
  }
  return { payload: bounded, text: out };
}
