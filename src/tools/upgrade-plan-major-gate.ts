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
}

export interface GateContext<S> {
  /** The pass, on the steps given: adds its reasons to their rows and gives back the steps it read clean. */
  read: (steps: PlanStep[]) => Promise<PassResult>;
  /** run_order built again from the rows as they are now. */
  rebuild: () => Promise<S>;
  /** Whether the call has time left to read (false: what is held is held for the call's time). */
  timeLeft?: () => boolean;
}

/** The final run_order, with no npm-family `crosses_major` step outside `readClean` (which it adds to). */
export async function gateMajorSteps<S extends { run_order: Array<PlanStep & { n: number }> }>(rows: GateRow[], sequence: S, readClean: Set<string>, ctx: GateContext<S>): Promise<S> {
  for (let round = 0; ; round++) {
    const unread = majorStepsOf(sequence.run_order).filter((s) => !readClean.has(stepKey(s)));
    if (unread.length === 0) return sequence;
    if (round < GATE_MAX_ROUNDS) {
      const read = await ctx.read(unread);
      for (const k of read.readClean) readClean.add(k);
      // The read held rows: run_order is built again, and the next round reads what that brought in.
      if (read.changed) {
        sequence = await ctx.rebuild();
        continue;
      }
      if (unread.every((s) => readClean.has(stepKey(s)))) continue;
    }
    // The rounds are used up, or the read left nothing on a step's rows: the gate holds the rows whose own command is the step.
    const cause: GateCause = round < GATE_MAX_ROUNDS ? "unheld" : ctx.timeLeft?.() === false ? "time" : "rounds";
    const still = unread.filter((s) => !readClean.has(stepKey(s)));
    let held = false;
    for (const s of still) {
      const ofStep = rowsOfStep(rows, s);
      const own = ofStep.filter((r) => ((r as GateRow & { commands?: Array<{ dir: string; run: string }> }).commands ?? []).some((c) => c.dir === s.dir && c.run === s.run));
      for (const r of own.length > 0 ? own : ofStep) {
        if (r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x))) continue;
        r.reasons.push(gateReason(s, cause));
        held = true;
      }
    }
    if (!held) {
      // No row left to hold for these steps: they leave run_order here.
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
