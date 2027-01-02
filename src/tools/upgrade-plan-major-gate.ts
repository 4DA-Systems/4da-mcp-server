// SPDX-License-Identifier: Apache-2.0
/**
 * The last word on run_order's major steps (P2, R2; P3, 2026-12-21): after the passes and the last build of
 * run_order, every npm-family step of the final run_order the sequence marks `crosses_major` must be one
 * this call read to the end and found clean (the `readClean` the pass returns, keyed by directory and
 * command). A step that is not, whatever brought it there (a build of run_order that names a lower release
 * once a higher one was held, a path upstream nobody thought of), is read now; a read that held rows builds
 * run_order again and the next round reads what that brought in, at most GATE_MAX_ROUNDS times. Only then,
 * or for a step the read could not hold, the gate holds the rows whose own command is the step, with words
 * true for the cause (GateCause), and a step with no row left to hold is taken out of run_order itself.
 * Review 18 (F1): the gate held, in the same round as its read, every row that set the package, with "came
 * into run_order after the check ... call again", also a row whose own lower release was clean and never
 * read; it said so on every call. A gap anywhere upstream becomes a NOT CHECKED, never a silent step.
 * P4 (D3): a round starts only when the call has time for it (GATE_TIME_MARGIN times the longest round so
 * far, measured in the call); otherwise the unread steps are held for the call's time ("call again"), run_order
 * is built once more if there is time for that, and what is still unread leaves it as it is.
 */

import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { majorStepsOf, rowsOfStep, stepKey, type PassResult, type PlanStep } from "./upgrade-plan-introduced.js";

/** Rounds in which the gate reads what a build of run_order brought in; each round that holds a row builds run_order again. */
export const GATE_MAX_ROUNDS = 12;

/** Why the gate holds a step: its read rounds were used up, the call's time ran out, or the read left nothing on its rows. */
export type GateCause = "rounds" | "time" | "unheld";

/** The reason the gate gives a step's own rows; each keeps "holds are affected was NOT CHECKED (" for HELD_UNCLEAN_REASON. */
export function gateReason(s: PlanStep, cause: GateCause): string {
  const head = `NOT CHECKED: what \`${s.run}\`${s.dir === "." ? "" : ` in ${s.dir}`} brings in was not read`;
  const tail = "so whether the releases it holds are affected was NOT CHECKED";
  if (cause === "time") return `${head}: the call's time ran out before it was, ${tail} (call upgrade_planner again: the lookups made so far are kept). The step is left out of run_order`;
  if (cause === "rounds")
    return `${head}: run_order was built again ${GATE_MAX_ROUNDS} times in this call as the steps above it were held, and this step came in after the last read, ${tail} (calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan). The step is left out of run_order`;
  return `${head} to the end in this call, ${tail} (run it yourself and then run vulnerability_scan). The step is left out of run_order`;
}

interface GateRow {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  reasons: string[];
  in_run_order?: boolean;
}

/**
 * A round of the gate (a read, and the build of run_order it may need) starts only when the call has at least this
 * many times the longest round so far left (P4, D3). Measured 2026-12-21 on formik (247 rows, cold): a build of
 * run_order took 2 to 17 ms, a read with no time left 6 to 57 ms (it still opens the lockfile); the margin covers a
 * loaded machine.
 */
export const GATE_TIME_MARGIN = 3;

export interface GateContext<S> {
  /** The pass, on the steps given, within run_order's order (D3 asks which step comes first): adds its reasons to their rows and gives back the steps it read clean. */
  read: (steps: PlanStep[], order?: { runOrder: readonly PlanStep[]; readClean: ReadonlySet<string> }) => Promise<PassResult>;
  /** P7, D3: rows whose refresh was left out for a step no longer in this run_order are judged again; true when a row changed. */
  revisit?: (runOrder: readonly PlanStep[]) => boolean;
  /** run_order built again from the rows as they are now. */
  rebuild: () => Promise<S>;
  /** Whether the call has time left to read (false: what is held is held for the call's time). */
  timeLeft?: () => boolean;
  /**
   * Milliseconds the call has left for the gate (its time less what it still does after the gate); none: no limit.
   * A round starts only when this covers GATE_TIME_MARGIN times the longest round so far (D3).
   */
  msLeft?: () => number;
  /** The longest build of run_order measured before the gate, in ms (the planner's first build). */
  buildMs?: number;
  /** The longest read measured before the gate, in ms (checkMajorSteps' own). */
  readMs?: number;
  /** The clock rounds are measured with (Date.now; a test's own). */
  now?: () => number;
}

/** The final run_order, with no npm-family `crosses_major` step outside `readClean` (which it adds to). */
export async function gateMajorSteps<S extends { run_order: Array<PlanStep & { n: number }> }>(rows: GateRow[], sequence: S, readClean: Set<string>, ctx: GateContext<S>): Promise<S> {
  const now = ctx.now ?? Date.now;
  // The longest read and the longest build of run_order in this call: what one more round can cost (D3).
  const longest = { read: ctx.readMs ?? 0, build: ctx.buildMs ?? 0 };
  const covers = (ms: number) => ctx.msLeft === undefined || ctx.msLeft() >= GATE_TIME_MARGIN * ms;
  const rebuild = async () => {
    const t = now();
    const built = await ctx.rebuild();
    longest.build = Math.max(longest.build, now() - t);
    return built;
  };
  // Once the gate has held steps for the call's time and built run_order again, what that build brings in is held and taken out as it is.
  let heldForTime = false;
  // P7, D3: a row whose refresh was left out for a step this run_order no longer has is held again (ctx.revisit). run_order
  // is built again when the call has time for a build; without, the row only leaves the count, its other steps staying
  // as the steps of a row the gate holds do. True when run_order was built again.
  const reopened = async (): Promise<boolean> => {
    if (!ctx.revisit?.(sequence.run_order)) return false;
    if (covers(longest.build)) {
      sequence = await rebuild();
      return true;
    }
    for (const r of rows) if (r.in_run_order === true && r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x))) r.in_run_order = false;
    return false;
  };
  for (let round = 0; ; round++) {
    if (await reopened()) continue;
    const unread = majorStepsOf(sequence.run_order).filter((s) => !readClean.has(stepKey(s)));
    if (unread.length === 0) return sequence;
    // A round starts only when the call can read and has time for it (D3: never time the call does not have).
    const time = ctx.timeLeft?.() !== false && covers(longest.read + longest.build);
    if (round < GATE_MAX_ROUNDS && time) {
      const t = now();
      const read = await ctx.read(unread, { runOrder: sequence.run_order, readClean });
      longest.read = Math.max(longest.read, now() - t);
      for (const k of read.readClean) readClean.add(k);
      // The read held rows: run_order is built again, and the next round reads what that brought in.
      if (read.changed) {
        sequence = await rebuild();
        continue;
      }
      if (unread.every((s) => readClean.has(stepKey(s)))) continue;
    }
    // The rounds are used up, the call's time is, or the read left nothing on a step's rows: the gate holds the rows whose own command is the step.
    const cause: GateCause = !time ? "time" : round < GATE_MAX_ROUNDS ? "unheld" : "rounds";
    const still = unread.filter((s) => !readClean.has(stepKey(s)));
    const heldRows: GateRow[] = [];
    for (const s of still) {
      const ofStep = rowsOfStep(rows, s);
      const own = ofStep.filter((r) => ((r as GateRow & { commands?: Array<{ dir: string; run: string }> }).commands ?? []).some((c) => c.dir === s.dir && c.run === s.run));
      for (const r of own.length > 0 ? own : ofStep) {
        if (r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x))) continue;
        r.reasons.push(gateReason(s, cause));
        heldRows.push(r);
      }
    }
    // No row left to hold for these steps, or no time for another build: they leave run_order here.
    if (heldRows.length === 0 || heldForTime || (cause === "time" && !covers(longest.build))) {
      const out = new Set(still.map(stepKey));
      const kept = sequence.run_order.filter((s) => !out.has(stepKey(s)));
      sequence.run_order.length = 0;
      kept.forEach((s, i) => {
        s.n = i + 1;
        sequence.run_order.push(s);
      });
      for (const r of heldRows) if (r.in_run_order === true) r.in_run_order = false;
      // D3: a step taken out here may be one a row's left-out refresh relied on.
      if (await reopened()) continue;
      return sequence;
    }
    if (cause === "time") heldForTime = true;
    sequence = await rebuild();
  }
}

/**
 * The planner's whole check of major steps, in the order it runs: the pass reads run_order's major steps
 * (withIntroducedAdvisories, given as `read`), run_order is built again when a row changed (or `changedBefore`,
 * an earlier pass changed one), and the gate holds whatever major step of what is built was not read clean.
 * The pass's own read is the gate's first round: it starts only when the call has time for it (D3); without,
 * the gate holds the steps for the call's time. Returns what is built and the steps read clean (for the gate's
 * later look).
 */
export async function checkMajorSteps<S extends { run_order: Array<PlanStep & { n: number }> }>(
  rows: GateRow[],
  sequence: S,
  ctx: GateContext<S> & { changedBefore?: boolean },
): Promise<{ sequence: S; readClean: Set<string> }> {
  const now = ctx.now ?? Date.now;
  const t = now();
  const first = ctx.timeLeft?.() !== false && (ctx.msLeft === undefined || ctx.msLeft() >= GATE_TIME_MARGIN * (ctx.buildMs ?? 0)) ? await ctx.read(majorStepsOf(sequence.run_order), { runOrder: sequence.run_order, readClean: new Set<string>() }) : { changed: false, readClean: new Set<string>() };
  const readMs = now() - t;
  let buildMs = ctx.buildMs ?? 0;
  let built = sequence;
  if (first.changed || ctx.changedBefore) {
    const b = now();
    built = await ctx.rebuild();
    buildMs = Math.max(buildMs, now() - b);
  }
  // The gate goes on measuring from what this first round cost.
  return { sequence: await gateMajorSteps(rows, built, first.readClean, { ...ctx, buildMs, readMs }), readClean: first.readClean };
}
