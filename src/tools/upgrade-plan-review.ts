// SPDX-License-Identifier: Apache-2.0
/**
 * What the top of an upgrade_planner answer says before a senior developer acts on it (fix round
 * a1201): whether the plan is complete, which steps the project's own release-age gate holds back,
 * and which steps cross a major version.
 *
 * C5 (partial plans). A call has one time budget (call-budget.ts). On a cold cache a large project's
 * plan runs out of it: starship v1.0.0's first plan (after a complete scan) had 3 run_order steps
 * and 62 of its 140 rows marked "could not be checked in this call" or NOT CHECKED, while the
 * second call, answered from the cache the first one's lookups filled, had 60 steps. The rows were
 * honest, but the top said nothing: vulnerabilityDataAvailable was true and the note called the
 * 3-step script "safe to run from the first step to the last". Now a row whose check did not finish
 * is counted (rowNotChecked), and when this call's time ran out (a budgeted stage used its whole
 * allowance, or the call ended with almost none of its budget left: BudgetWatch) the answer says
 * INCOMPLETE first, how many rows, and to call again; `partial` is true and run_order_note makes no
 * safe-to-run claim. A row that stays not checked when the call had time to spare (a parent graph
 * past a cap, a private parent, lookups off) is said on the row and in the summary as before: calling
 * again does not change it, so it never asks for another call.
 *
 * L1 (release-age gates). live/release-age.ts says, per command, when the project's own gate holds
 * back the release the command is meant to install; here that is read for every run_order step and
 * every row command, within a time bound, and counted for the summary.
 */

import { callBudgetMs, remainingCallBudgetMs, secondsText } from "../call-budget.js";
import { ensureRegistryClock } from "../live/clock-check.js";
import { commandHold, gateEcosystemOf, packagesToTime, readReleaseTimes, type RefreshTarget, type ReleaseAgeHold, type ReleasesReader, type ReleaseTimes, type TimesOf } from "../live/release-age.js";
import type { PlanCommand, RunOrderStep } from "./upgrade-plan-sequence.js";

// ---------------------------------------------------------------------------
// C5: rows not checked in this call, and whether the call's time ran out
// ---------------------------------------------------------------------------

/** The row fields read here: a structural subset of upgrade_planner's row. */
export interface ReviewRow {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  targetVersion: string | null;
  action: string;
  risk: string;
  reasons: string[];
  commands: PlanCommand[];
}

/**
 * The words this server puts on a row whose check did not finish: NOT CHECKED, NOT DETERMINED, a
 * check that "could not be" done or a release that "was not" examined or confirmed. Each source is
 * a sentence of this server's, not third-party text (registry words are quoted apart, in
 * quoted_from_registry). Kept to the server's own markers: a row that says only what it found is
 * never counted.
 */
const NOT_FINISHED = /\bNOT (?:CHECKED|DETERMINED)\b|\bcould not be (?:checked|compared|confirmed)\b|\b(?:was|were) not (?:examined|confirmed|checked)\b|\bnot confirmed free\b/;

/** Whether this row's check did not finish in this call (its advisories, its fix path, or its target). */
export function rowNotChecked(r: Pick<ReviewRow, "action" | "risk" | "reasons">): boolean {
  return r.action === "not_determined" || r.action === "not_checked" || r.risk === "unknown" || r.reasons.some((x) => NOT_FINISHED.test(x));
}

/** Below this much budget left when the plan is assembled, the call counts as having run out of time. */
const END_SLACK_MS = 2_500;
/** A stage that ended within this of its allowance used all of it. */
const STAGE_EDGE_MS = 50;

/**
 * Whether this call's time ran out on any of its budgeted stages: a stage that used its whole
 * allowance (its own lookups then answer NOT CHECKED and run on into the cache), or the call as a
 * whole ending with less than END_SLACK_MS left. Outside a tool call (tests that call the planner
 * directly) only the stages are measured.
 */
export class BudgetWatch {
  private cut = false;

  /** Run `work` with `budgetMs` and note whether it used all of it. */
  async stage<T>(budgetMs: number, work: (budgetMs: number) => Promise<T>): Promise<T> {
    const started = Date.now();
    try {
      return await work(budgetMs);
    } finally {
      if (Date.now() - started >= budgetMs - STAGE_EDGE_MS) this.cut = true;
    }
  }

  /** Note a stage the caller knows ran out (an answer that arrived late). */
  noteCut(): void {
    this.cut = true;
  }

  ranOut(): boolean {
    return this.cut || remainingCallBudgetMs() < END_SLACK_MS;
  }
}

/** The call's budget in words: "20 s". */
export function budgetWords(): string {
  return secondsText(callBudgetMs());
}

/** A not-checked row whose words say a lookup ran out of time (a per-lookup timeout inside a stage, not only the call's budget). */
const TIME_WORDS = /\bin time\b|\bin this call\b|\btime budget\b|\btime ran out\b|\bran out before\b/;

/** Per plan (project and parameters), the time-marked rows the previous call left not checked: at most this many plans kept. */
const MEMORY = new Map<string, string>();
const MEMORY_MAX = 64;

export type PartialWhy = "budget" | "settling" | null;

/**
 * Whether the plan is partial, and why. `budget`: the call's time ran out (BudgetWatch) with rows not
 * checked. `settling`: the call had time, but rows say a lookup ran out of time and their set differs
 * from what the previous call of this same plan left (starship v1.0.0: two rows a stage's own lookup
 * timeout left NOT DETERMINED in the second call were checked by the third). A set that did not
 * change between two calls is not time: it is never called partial again, so asking again always
 * ends (at most one call more than needed). `remember` false: a first look that leaves the previous call's set
 * as it is (the planner looks once before the passes that read its major steps, and decides after them).
 */
export function decidePartial(key: string, rows: Array<Pick<ReviewRow, "ecosystem" | "package" | "currentVersion" | "action" | "risk" | "reasons">>, watch: BudgetWatch, remember = true): { why: PartialWhy; notChecked: number } {
  const notChecked = rows.filter(rowNotChecked);
  const timed = notChecked.filter((r) => r.reasons.some((x) => TIME_WORDS.test(x)) || r.action === "not_determined").map((r) => `${r.ecosystem}:${r.package}@${r.currentVersion ?? ""}`).sort().join("\n");
  const before = MEMORY.get(key);
  if (remember) {
    MEMORY.delete(key);
    MEMORY.set(key, timed);
    while (MEMORY.size > MEMORY_MAX) MEMORY.delete(MEMORY.keys().next().value!);
  }
  if (notChecked.length === 0) return { why: null, notChecked: 0 };
  if (watch.ranOut()) return { why: "budget", notChecked: notChecked.length };
  if (timed !== "" && timed !== before) return { why: "settling", notChecked: notChecked.length };
  return { why: null, notChecked: notChecked.length };
}

/** Why the plan is partial, in words. */
export function partialWhyWords(why: Exclude<PartialWhy, null>): string {
  return why === "budget" ? `this call's time budget (${budgetWords()}) ran out before it could check them` : "lookups this call or the one before started are still finishing (some ran out of time)";
}

/** The first sentence of a plan this call could not finish checking. */
export function incompleteLead(notChecked: number, shown: number, steps: number, why: Exclude<PartialWhy, null>): string {
  const one = notChecked === 1;
  return (
    `INCOMPLETE: ${notChecked} of the ${shown} row${shown === 1 ? "" : "s"} shown ${one ? "was" : "were"} not checked in this call (${partialWhyWords(why)}), so ${one ? "its" : "their"} steps are missing from run_order (${steps} step${steps === 1 ? "" : "s"} now) or ${one ? "it names" : "they name"} no target. ` +
    `Call upgrade_planner again: the lookups started keep running and fill the cache, so the next call checks more; repeat until the summary no longer starts with INCOMPLETE (each row's reasons say what was not checked; a row that stays so is not about time)`
  );
}

// ---------------------------------------------------------------------------
// L1: the project's release-age gate on the plan's commands
// ---------------------------------------------------------------------------

/** Time the plan may spend reading publish times for the commands a gate applies to. */
export const RELEASE_AGE_BUDGET_MS = 3_000;

export interface PlanHolds {
  /** run_order step number -> the hold on it. */
  steps: Map<number, ReleaseAgeHold>;
}

/**
 * The release-age holds on run_order steps, from the publish times the rows' holds read
 * (withReleaseAgeHolds), plus any package only a merged step names. A refresh step is matched to
 * the rows it serves by package (their installed copy and target).
 */
export async function runOrderReleaseAgeHolds<R extends ReviewRow>(
  root: string,
  runOrder: RunOrderStep[],
  rows: R[],
  known: TimesOf,
  read: ReleasesReader | null,
  budgetMs: number,
  now = Date.now(),
): Promise<PlanHolds> {
  const steps = new Map<number, ReleaseAgeHold>();
  const gated = rows.filter((r) => r.ecosystem === "npm" || r.ecosystem === "PyPI");
  const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
  const targetsAmong = (served: R[]) => (name: string): RefreshTarget[] =>
    served.filter((r) => same(r.package, name) && r.currentVersion && r.targetVersion).map((r) => ({ from: r.currentVersion!, to: r.targetVersion! }));
  // The packages a gate applies to (a gate is set where their command runs), and of them those whose publish times the rows did not read.
  const timed = packagesToTime(root, runOrder.map((s) => ({ dir: s.dir, run: s.run })), targetsAmong(gated));
  const wanted = timed.filter((p) => !known(p.ecosystem, p.name));
  const more: Map<string, ReleaseTimes> = read && wanted.length > 0 ? await readReleaseTimes(wanted, read, Date.now() + budgetMs) : new Map();
  // A gate is judged against this host's clock. The rows' holds asked for the registries' time when no
  // reading stood (withReleaseAgeHolds); a gate that applies only to a merged step is judged here alone.
  if (read && timed.length > 0) await ensureRegistryClock(timed.map((p) => p.ecosystem), budgetMs);
  for (const s of runOrder) {
    const eco = gateEcosystemOf(s.run);
    if (!eco) continue;
    const served = gated.filter((r) => s.fixes.includes(`${r.ecosystem}:${r.package}`));
    const hold = commandHold(root, s.dir, s.run, targetsAmong(served), (name) => known(eco, name) ?? more.get(`${eco}\0${name}`), now);
    if (hold) steps.set(s.n, hold);
  }
  return { steps };
}

/** The summary sentence for the steps a release-age gate holds back (or whose hold was not checked). */
export function releaseAgeSentence(holds: PlanHolds): string | null {
  const held = [...holds.steps].filter(([, h]) => h.held === true);
  const unknown = [...holds.steps].filter(([, h]) => h.held === null && !h.host_clock);
  // Not checked because of this host's clock (live/release-age.ts): never worded as an unread publish time.
  const clock = [...holds.steps].filter(([, h]) => h.held === null && h.host_clock);
  const parts: string[] = [];
  if (held.length > 0) {
    const one = held.length === 1;
    const clears = held.map(([, h]) => h.clears_at).filter((c): c is string => c !== null).sort();
    const when = clears.length === 0 ? "until the gate's setting is moved (an absolute cutoff)" : one ? `before ${latestWords(clears[0])}` : `before the time each names (the last ${latestWords(clears[clears.length - 1])})`;
    parts.push(
      `${held.length} run_order step${one ? "" : "s"} (${andList(held.map(([n]) => String(n)))}) install${one ? "s" : ""} a release younger than this project's own release-age gate (release_age on the step): run now, ${one ? "it does" : "they do"} not install ${one ? "it" : "them"} ${when}; release_age.exception is the line that lets ${one ? "that release" : "each release"} through now`,
    );
  }
  if (unknown.length > 0) {
    const one = unknown.length === 1;
    parts.push(`${unknown.length} run_order step${one ? "" : "s"} (${andList(unknown.map(([n]) => String(n)))}) run${one ? "s" : ""} under this project's release-age gate and when ${one ? "its" : "their"} release was published could not be read: whether the gate holds ${one ? "it" : "them"} back is NOT CHECKED (release_age on the step)`);
  }
  if (clock.length > 0) {
    const one = clock.length === 1;
    const ways = [...new Set(clock.map(([, h]) => h.host_clock))];
    // A clock no registry answer could check (live/clock-check.ts) is said as that, never as a clock that is off.
    const unverified = ways.length === 1 && ways[0] === "unverified";
    const off = ways.length === 1 ? `${ways[0] === "ahead" ? "ahead of" : "behind"} the registries'` : "off against the registries'";
    parts.push(
      unverified
        ? `${clock.length} run_order step${one ? "" : "s"} (${andList(clock.map(([n]) => String(n)))}) run${one ? "s" : ""} under this project's release-age gate, and this host's clock could not be checked against the registries' time (release_age on the step says why), so no release's age was judged: whether the gate holds ${one ? "it" : "them"} back is NOT CHECKED. Call again when the registries answer with their time`
        : `${clock.length} run_order step${one ? "" : "s"} (${andList(clock.map(([n]) => String(n)))}) run${one ? "s" : ""} under this project's release-age gate, and this host's clock is ${off} (release_age on the step says by how much and how it is known), so no release's age was judged: whether the gate holds ${one ? "it" : "them"} back is NOT CHECKED. Set the host's clock and call again`,
    );
  }
  return parts.length > 0 ? parts.join(". ") : null;
}

function latestWords(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

/** The summary sentence for the steps that cross a major version. */
export function majorsSentence(runOrder: RunOrderStep[]): string | null {
  const majors = runOrder.filter((s) => s.crosses_major && s.crosses_major.length > 0);
  if (majors.length === 0) return null;
  const one = majors.length === 1;
  return `${majors.length} of the ${runOrder.length} run_order steps cross${one ? "es" : ""} a major version (step${one ? "" : "s"} ${andList(majors.map((s) => String(s.n)))}; crosses_major on the step): read upgrade_impact for ${one ? "it" : "each"} before running the script`;
}

function andList(items: string[]): string {
  return items.length <= 1 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}
