// SPDX-License-Identifier: Apache-2.0
/**
 * The last word on run_order's major steps (P2, R2, 2026-12-21): after the passes and the last build of
 * run_order, every npm-family step of the final run_order the sequence marks `crosses_major` must be one
 * this call read to the end and found clean (the `readClean` the pass returns, keyed by directory and
 * command). A step that is not, whatever brought it there (a build of run_order that merged commands
 * into a new one, a path upstream nobody thought of), is read now; one still not read clean is held
 * (its rows say NOT CHECKED, or NOT a clean fix) and run_order is built again. Bounded: GATE_READ_ROUNDS
 * rounds read, GATE_MAX_ROUNDS rounds in all; past them, or when no row can be held for a step, the
 * step is taken out of run_order itself. A gap anywhere upstream becomes a NOT CHECKED, never a
 * silent step: the planner's counterpart of the request guard.
 */

import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { majorStepsOf, rowsOfStep, stepKey, type PassResult, type PlanStep } from "./upgrade-plan-introduced.js";

/** Rounds in which the gate reads the major steps a build of run_order brought in (then it only holds them). */
export const GATE_READ_ROUNDS = 2;
/** Rounds in all: each holds at least one more row, and past them a step still unread is taken out of run_order itself. */
export const GATE_MAX_ROUNDS = 6;

/** The reason the gate gives a step's rows; it keeps "holds are affected was NOT CHECKED (" for HELD_UNCLEAN_REASON. */
export function gateReason(s: PlanStep): string {
  return `NOT CHECKED: what \`${s.run}\`${s.dir === "." ? "" : ` in ${s.dir}`} brings in was not read in this call (the step came into run_order after the check of what major steps bring in), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept). The step is left out of run_order`;
}

interface GateRow {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  reasons: string[];
}

export interface GateContext<S> {
  /** The pass, on the steps given: adds its reasons to their rows and gives back the steps it read clean. */
  read: (steps: PlanStep[]) => Promise<PassResult>;
  /** run_order built again from the rows as they are now. */
  rebuild: () => Promise<S>;
}

/** The final run_order, with no npm-family `crosses_major` step outside `readClean` (which it adds to). */
export async function gateMajorSteps<S extends { run_order: Array<PlanStep & { n: number }> }>(rows: GateRow[], sequence: S, readClean: Set<string>, ctx: GateContext<S>): Promise<S> {
  for (let round = 0; ; round++) {
    const unread = majorStepsOf(sequence.run_order).filter((s) => !readClean.has(stepKey(s)));
    if (unread.length === 0) return sequence;
    let changed = false;
    if (round < GATE_READ_ROUNDS) {
      const read = await ctx.read(unread);
      for (const k of read.readClean) readClean.add(k);
      changed = read.changed;
    }
    const still = unread.filter((s) => !readClean.has(stepKey(s)));
    if (still.length === 0) continue;
    for (const s of still) {
      for (const r of rowsOfStep(rows, s)) {
        if (r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x))) continue;
        r.reasons.push(gateReason(s));
        changed = true;
      }
    }
    if (!changed || round + 1 >= GATE_MAX_ROUNDS) {
      // No row left to hold for these steps, or the rounds are spent: they leave run_order here.
      const out = new Set(still.map(stepKey));
      const kept = sequence.run_order.filter((s) => !out.has(stepKey(s)));
      sequence.run_order.length = 0;
      kept.forEach((s, i) => {
        s.n = i + 1;
        sequence.run_order.push(s);
      });
      return sequence;
    }
    sequence = await ctx.rebuild();
  }
}

/**
 * The planner's whole check of major steps, in the order it runs: the pass reads run_order's major steps
 * (withIntroducedAdvisories, given as `read`), run_order is built again when a row changed (or `changedBefore`,
 * an earlier pass changed one), and the gate holds whatever major step of what is built was not read clean.
 * Returns what is built and the steps read clean (for the gate's later look).
 */
export async function checkMajorSteps<S extends { run_order: Array<PlanStep & { n: number }> }>(
  rows: GateRow[],
  sequence: S,
  ctx: GateContext<S> & { changedBefore?: boolean },
): Promise<{ sequence: S; readClean: Set<string> }> {
  const first = await ctx.read(majorStepsOf(sequence.run_order));
  const built = first.changed || ctx.changedBefore ? await ctx.rebuild() : sequence;
  return { sequence: await gateMajorSteps(rows, built, first.readClean, ctx), readClean: first.readClean };
}
