// SPDX-License-Identifier: Apache-2.0
/**
 * NOTES: how it reads; not part of the contract (what-should-i-know.ts THE CONTRACT).
 *
 * One time budget per tool call.
 *
 * Every lookup had its own timeout (15 s for OSV, up to 30 s for a registry
 * document, each retried once) and nothing bounded their sum. A cold
 * `dependency_check` for litellm or Django took 21 to 37 s; with OSV.dev
 * stalled one call took 49 s and then said OSV "did not answer within 15 s"
 * (audit 2026-11-11). An agent that waits that long has usually written the
 * version already.
 *
 * Now a call has CALL_BUDGET_MS in all, counted from the moment the request
 * arrived (the first call of a session also pays for the project scan):
 *
 * - The tools that wait for a project scan (vulnerability_scan,
 *   dependency_health, upgrade_planner) size their own waits from what is left
 *   (`withinCallBudget`), and answer with what they have: the parts that did
 *   not finish are NOT CHECKED, as they are for any OSV outage, never clean.
 * - When the budget ends while a call is waiting on a lookup, the dispatcher
 *   (`raceCallBudget`) answers in the tool's place: every item `unknown`, or
 *   NOT CHECKED, with the budget that was actually spent. It cannot cut a
 *   synchronous step: the readers check the deadline themselves between stages
 *   and between lines (briefing-snippets.ts, briefing-command-check.ts), and their
 *   cost is bounded by measurement (the CPU tests), not by the dispatcher.
 *
 * Nothing is aborted. The lookups a late call started run on to their own
 * timeouts and fill the caches, so the same call made again answers from
 * them. (Aborting them mid-scan would leave advisories without their records,
 * which the scanner grades "unknown" and caches.)
 *
 * FOURDA_CALL_BUDGET_MS overrides the default.
 */

import { AsyncLocalStorage } from "node:async_hooks";

const DEFAULT_CALL_BUDGET_MS = 20_000;

/** The budget of one tool call, in milliseconds. */
export function callBudgetMs(): number {
  const raw = Number(process.env.FOURDA_CALL_BUDGET_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_CALL_BUDGET_MS;
}

interface Budget {
  deadline: number;
  budgetMs: number;
  /** Facts read once per call (callMemo). */
  memo: Map<string, unknown>;
  /** Concrete negative findings already in hand, per checked item (noteCallFinding). */
  findings: Map<string, CallFinding>;
  /**
   * An item whose findings are kept under another key than the one its request gives (noteJudgedAs): the item as it
   * was written and as the check reads it, and a Go package path and its module, whose name is kept too.
   */
  judgedAs: Map<string, { key: string; name?: string }>;
  /** An item as the check reads it, by the key of the item as it was written (noteReadAs). */
  readAs: Map<string, ReadItem>;
  /** The registry's own words this call's sentences point to (untrusted-text.ts registryQuote). */
  quotes: Map<string, string>;
  /** Every host a request of this call was sent to, redirects included (http-utils.ts). */
  hosts: Set<string>;
}

/**
 * A finding a call already holds about one item before it finishes: the registry unpublished or
 * yanked the release, an advisory record (malware or not) affects it. When the call's budget ends
 * first, the answer keeps it (late-answer.ts, dependency_check's per-item time-budget result): an
 * avoid is the item's verdict, and a review-level finding is said first under an unknown:
 * chalk 5.6.1 came back `unknown` though npm's "unpublished" and OSV.dev's MAL- record were both
 * read, because one hanging /v1/vulns request held the call past its budget (r7).
 */
export interface CallFinding {
  verdict: "avoid" | "review";
  /** In this server's words; at most a few findings, each with its source. */
  evidence: string[];
  /**
   * The releases an avoid finding was read for, each once, in the order read (at most MAX_FINDING_RELEASES). An answer
   * that ran out of time judged no release to the end, so its ledger line lists these as the ones it holds
   * (check-ledger.ts cutHold; sixth pass of the hook's review, K1).
   */
  releases: string[];
  /** Set when an avoid finding was read for a release `releases` does not hold: noted with none, or past the bound. */
  more?: true;
}

/** How many releases one item's finding keeps by name: more than a ledger line lists (check-ledger.ts MAX_ALSO), and bounded. */
export const MAX_FINDING_RELEASES = 64;

/**
 * The finding of an item's answer that was cut by the call's time, by the answer: the answer names the releases the
 * finding is about in its reason alone, and its ledger line lists them (check-ledger.ts cutHold). Kept beside the answer,
 * which does not change, and asked for by the ledger itself, whoever records the answer: dependency_check attached it
 * to what it recorded and the briefing, which records the same answers for the packages a task declares, did not, so
 * its line for a time-cut avoid held no release (seventh pass of the hook's review, 2026-12-27, L1; in 6.7.2 too).
 */
const CUT_FINDINGS = new WeakMap<object, CallFinding>();
export function noteCutFinding(answer: object, finding: CallFinding): void {
  CUT_FINDINGS.set(answer, finding);
}
export function cutFindingOf(answer: object): CallFinding | undefined {
  return CUT_FINDINGS.get(answer);
}

/**
 * The key a finding is kept under: the item as the caller wrote it, the name as its registry
 * compares it. dependency_check checks a crate under its published spelling (`serde-json` is
 * serde_json), and a finding read under it still answers for the spelling asked (round 10, W2).
 * The ecosystem in lower case: the check takes `NPM` for npm, and the late answer, which is built from the request
 * as it was written, looked its finding up under `NPM` and answered `unknown` over an avoid already read (seventh
 * pass of the hook's review, 2026-12-27, L4).
 */
export function callFindingKey(ecosystem: unknown, pkg: unknown, to: unknown): string {
  const t = (v: unknown) => (typeof v === "string" ? v.trim() : "");
  const eco = t(ecosystem).toLowerCase();
  const name = eco === "crates.io" ? t(pkg).toLowerCase().replace(/_/g, "-") : t(pkg);
  return `${eco}\0${name}\0${t(to)}`;
}

/**
 * The item asked under `askedKey` is judged under `judgedKey`. Two kinds: a Go package path is judged as the module
 * that contains it (`name`), so its findings are kept under the module's key, and an answer built from the request
 * (the late answer) asked under the path and found none: `golang.org/x/crypto/ssh` answered `unknown` out of time
 * where its module answered `avoid` (seventh pass of the hook's review, L4). And the check reads an item otherwise
 * than it was written (build metadata and a PEP 440 label set aside, an `npm:` alias's target): `lodash 4.17.20+b`
 * answered `unknown` where `4.17.20` answered `avoid` (eighth pass, N4).
 */
export function noteJudgedAs(askedKey: string, judgedKey: string, name?: string): void {
  if (askedKey !== judgedKey) current.getStore()?.judgedAs.set(askedKey, { key: judgedKey, ...(name ? { name } : {}) });
}

/** An item as the check reads it: the ecosystem, the package it installs and the version or requirement it is for. */
export interface ReadItem {
  ecosystem: string;
  package: string;
  to: string;
}

/**
 * The item written under `askedKey` is read by the check as `read`. The answer given when the whole call is out of
 * time is built from the request, and so was its ledger line: for `"lodash-es": "npm:lodash@4.17.20"` the line said
 * `avoid` for a package `lodash-es` at a version `npm:lodash@4.17.20`. The hook reads that manifest entry as lodash
 * 4.17.20, found nothing against it, and let the edit through after the caller had been told `avoid`; and the line
 * held the real `lodash-es` 4.17.20, which nobody asked about (ninth pass of the hook's review, 2026-12-28, A1: new
 * with the finding being found at all for such an item, in a commit that was never published). A version written with
 * a build label reached the ledger with the label (A2). The line is written as the check reads the item, as the line
 * of an item cut beside another always was.
 */
export function noteReadAs(askedKey: string, read: ReadItem): void {
  current.getStore()?.readAs.set(askedKey, read);
}

/** The item written under `askedKey` as the check reads it, when this call has read it (noteReadAs). */
export function readAs(askedKey: string): ReadItem | undefined {
  return current.getStore()?.readAs.get(askedKey);
}

/** The keys an item asked under `askedKey` has its findings kept under: its own, then those it is judged under (three at most: the item as written, as the check reads it, and a Go path's module). */
function judgedKeys(store: Budget, askedKey: string): string[] {
  const keys = [askedKey];
  for (let step = store.judgedAs.get(askedKey); step !== undefined && keys.length < 3 && !keys.includes(step.key); step = store.judgedAs.get(step.key)) keys.push(step.key);
  return keys;
}

/** The module an item asked under `askedKey` is judged as, when it is a package path inside one (noteJudgedAs). */
export function judgedName(askedKey: string): string | undefined {
  const store = current.getStore();
  if (!store) return undefined;
  for (const key of judgedKeys(store, askedKey)) {
    const name = store.judgedAs.get(key)?.name;
    if (name) return name;
  }
  return undefined;
}

/** Keep a finding for this call; the worse verdict stands, and evidence accumulates (deduplicated). */
export function noteCallFinding(key: string, verdict: CallFinding["verdict"], evidence: string, release?: string): void {
  const findings = current.getStore()?.findings;
  if (!findings) return;
  const had = findings.get(key);
  const worst = had?.verdict === "avoid" || verdict === "avoid" ? "avoid" : "review";
  const all = [...(had?.evidence ?? [])];
  if (!all.includes(evidence)) all.push(evidence);
  // The releases an avoid was read for (a review-level finding holds nothing).
  const releases = [...(had?.releases ?? [])];
  let more = had?.more === true;
  if (verdict === "avoid") {
    if (release === undefined) more = true;
    else if (!releases.includes(release)) {
      if (releases.length < MAX_FINDING_RELEASES) releases.push(release);
      else more = true;
    }
  }
  findings.set(key, { verdict: worst, evidence: all.slice(0, 4), releases, ...(more ? { more: true as const } : {}) });
}

/** Keep third-party words for this call's top-level `quoted_from_registry` (first words kept per key). */
export function noteCallQuote(key: string, words: string): void {
  const quotes = current.getStore()?.quotes;
  if (quotes && !quotes.has(key)) quotes.set(key, words);
}

/** The words kept by noteCallQuote, or null when none (or outside a call). */
export function callQuotes(): Record<string, string> | null {
  const quotes = current.getStore()?.quotes;
  return quotes && quotes.size > 0 ? Object.fromEntries(quotes) : null;
}

/** The finding this call holds for an item, if any. */
export function callFinding(key: string): CallFinding | undefined {
  const store = current.getStore();
  if (!store) return undefined;
  for (const kept of judgedKeys(store, key)) {
    const finding = store.findings.get(kept);
    if (finding) return finding;
  }
  return undefined;
}

/** Record that a request of the running call went to `host` (no-op outside a call). */
export function noteCallHost(host: string): void {
  current.getStore()?.hosts.add(host);
}

/** The hosts the running call has sent a request to so far, sorted; empty outside a call or when it sent none. */
export function callHosts(): string[] {
  return [...(current.getStore()?.hosts ?? [])].sort();
}

/**
 * The hosts the running call has sent a request to, sorted: a record, not a derivation. Empty when
 * the call sent nothing; null outside a tool call, where nothing is recorded and an answer that
 * names its hosts falls back to deriving them.
 */
export function recordedCallHosts(): string[] | null {
  const hosts = current.getStore()?.hosts;
  return hosts ? [...hosts].sort() : null;
}

const current = new AsyncLocalStorage<Budget>();

/** Run `work` as one tool call whose budget started at `startedAt` (epoch ms). */
export function runWithCallBudget<T>(startedAt: number, work: () => Promise<T>): Promise<T> {
  const budgetMs = callBudgetMs();
  return current.run({ deadline: startedAt + budgetMs, budgetMs, memo: new Map(), findings: new Map(), judgedAs: new Map(), readAs: new Map(), quotes: new Map(), hosts: new Set() }, work);
}

/**
 * `compute()` once per tool call: inside a call the first answer for `key` is kept for the rest of
 * it; outside one (startup, tests calling a function directly) it is computed every time. For
 * facts a call reads as one snapshot, such as whether a lockfile changed: a scan stat-ed the same
 * lockfile thousands of times, a sixth of a fully cached scan (blind audit round 6).
 */
/**
 * Round 10, G4: the per-word scans of one call (the near-miss check) are bounded. A call runs at most
 * WORD_SCAN_CAP of them on distinct words not seen before, and none once its synchronous budget is spent
 * (WORD_SCAN_RESERVE_MS before the deadline). Past either, the scan is not run and the call is marked: the briefing
 * then says which bound it reached ("split the task") and holds review_needed. Without that sentence nothing more is
 * promised: the reading of the task stays best effort. Outside a call: no bound.
 */
export const WORD_SCAN_CAP = 4_000;
const WORD_SCAN_RESERVE_MS = 4_000;
const scans = new WeakMap<object, { n: number; cut: "cap" | "snippets" | "deadline" | null; words?: Set<string> }>();
export function mayScanWord(word?: string): boolean {
  const budget = current.getStore();
  if (!budget) return true;
  let s = scans.get(budget);
  if (!s) scans.set(budget, (s = { n: 0, cut: null }));
  // Round 15 (A2 note): the cap counts the call's own distinct words, whatever earlier calls left in a memo.
  if (word !== undefined) {
    const seen = (s.words ??= new Set<string>());
    if (seen.has(word)) return !s.cut;
    if (!s.cut && seen.size < WORD_SCAN_CAP) seen.add(word);
  }
  if (s.cut) return false;
  if (s.n >= WORD_SCAN_CAP) s.cut = "cap";
  else if (budget.deadline - Date.now() < WORD_SCAN_RESERVE_MS) s.cut = "deadline";
  if (s.cut) return false;
  s.n++;
  return true;
}
/**
 * Round 11, P4: the task readers (snippets, commands) mark the call the same way: past their own cap on the number
 * of snippets read (noteReadCut("snippets")), or when the synchronous budget is spent (readingStopped, checked in every
 * reader's outer loop). Outside a call neither ever stops anything.
 */
export function noteReadCut(kind: "cap" | "snippets" | "deadline"): void {
  const budget = current.getStore();
  if (!budget) return;
  let s = scans.get(budget);
  if (!s) scans.set(budget, (s = { n: 0, cut: null }));
  s.cut ??= kind;
}
export function readingStopped(): boolean {
  const budget = current.getStore();
  if (!budget) return false;
  const s = scans.get(budget);
  if (s?.cut) return true;
  if (budget.deadline - Date.now() < WORD_SCAN_RESERVE_MS) {
    noteReadCut("deadline");
    return true;
  }
  return false;
}

/** Why the running call stopped scanning words or reading the task (mayScanWord, noteReadCut), or null. */
export function wordScanCut(): "cap" | "snippets" | "deadline" | null {
  const budget = current.getStore();
  return budget ? (scans.get(budget)?.cut ?? null) : null;
}

export function callMemo<T>(key: string, compute: () => T): T {
  const memo = current.getStore()?.memo;
  if (!memo) return compute();
  if (memo.has(key)) return memo.get(key) as T;
  const value = compute();
  memo.set(key, value);
  return value;
}

/** Milliseconds left in the running call's budget; Infinity outside a tool call (startup warm-up, tests calling a tool directly). */
export function remainingCallBudgetMs(): number {
  const budget = current.getStore();
  return budget ? Math.max(0, budget.deadline - Date.now()) : Number.POSITIVE_INFINITY;
}

/**
 * `ms`, or less when the running call has less than that left after keeping `reserveMs` back for
 * what the tool still has to do afterwards. Never below zero.
 */
export function withinCallBudget(ms: number, reserveMs = 0): number {
  return Math.max(0, Math.min(ms, remainingCallBudgetMs() - reserveMs));
}

/** `work`, or `late()` when it has not settled within `ms` (it runs on; Infinity waits for it). */
export async function settleWithin<T>(work: Promise<T>, ms: number, late: () => T): Promise<T> {
  if (!Number.isFinite(ms)) return work;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<{ late: true }>((resolve) => {
    timer = setTimeout(() => resolve({ late: true }), Math.max(0, ms));
    timer.unref?.();
  });
  const settled = work.then((value) => ({ late: false as const, value }));
  try {
    const first = await Promise.race([settled, expired]);
    if (!first.late) return first.value;
    settled.catch(() => undefined);
    return late();
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** "20 s", "0.3 s", "40 ms": a budget as an answer states it (under 0.05 s it is in ms, never "0 s": blind audit round 3). */
export function secondsText(ms: number): string {
  if (ms < 50) return `${Math.max(0, Math.round(ms))} ms`;
  return `${Math.round(ms / 100) / 10} s`;
}

/** Below this, a wait is the budget running out, not a wait worth naming. */
const NEAR_ZERO_WAIT_MS = 100;

/**
 * Why a project's OSV.dev scan is missing from an answer, given how long the call could wait for
 * it. With FOURDA_CALL_BUDGET_MS at 1, 50 or 400 the wait is what is left of the budget, about 0,
 * and the answers said "did not finish within 0 ms" (blind audit round 4). At or near 0 the
 * sentence names the call's budget instead: it was used up before the scan could finish.
 */
export function scanUnfinishedText(waitMs: number, what = "the OSV.dev scan"): string {
  if (waitMs >= NEAR_ZERO_WAIT_MS) return `${what} did not finish within ${secondsText(waitMs)}, the time this call had for it`;
  const budgetMs = current.getStore()?.budgetMs ?? callBudgetMs();
  const source = Number(process.env.FOURDA_CALL_BUDGET_MS) > 0 ? ", from FOURDA_CALL_BUDGET_MS" : "";
  return `this call's time budget (${secondsText(budgetMs)}${source}) was used up before ${what} could finish`;
}

/**
 * `work`, or `late()` when the running call's budget ends first. `work` is not stopped: it runs on
 * and its result is dropped (its rejection too). Outside a tool call there is no deadline.
 */
export async function raceCallBudget<T>(work: Promise<T>, late: (budgetMs: number) => T): Promise<T> {
  const budget = current.getStore();
  if (!budget) return work;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const expired = new Promise<{ late: true }>((resolve) => {
    timer = setTimeout(() => resolve({ late: true }), Math.max(0, budget.deadline - Date.now()));
    timer.unref?.();
  });
  const settled = work.then((value) => ({ late: false as const, value }));
  try {
    const first = await Promise.race([settled, expired]);
    if (!first.late) return first.value;
    // Left running; whatever it ends with, nobody is waiting for it any more.
    settled.catch(() => undefined);
    return late(budget.budgetMs);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
