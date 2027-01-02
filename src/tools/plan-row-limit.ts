// SPDX-License-Identifier: Apache-2.0
/**
 * How many rows one upgrade plan shows, and how to reach the ones it does not.
 *
 * Every row shown is worded and its fix path checked, so the number is the cost of the call and the
 * size of its answer. `max_recommendations` had no maximum and the answer itself said to raise it:
 * over 30,000 vulnerable packages, 1,000,000 of them asked for came to 14.76 MB, with 13 s in which
 * the server answered nothing else (audit 2026-12-27, D2; in 6.7.2 too). A larger number is no
 * error: the plan shows the most it may, and says so.
 */

export const DEFAULT_PLAN_ROWS = 20;
export const MAX_PLAN_ROWS = 200;

/** `max_recommendations` as a number of rows: 0 to MAX_PLAN_ROWS, the default when absent or not a count. */
export function planRowLimit(asked: number | undefined): number {
  if (asked === undefined || Number.isNaN(asked) || asked < 0) return DEFAULT_PLAN_ROWS;
  return Math.min(MAX_PLAN_ROWS, Math.floor(asked));
}

/** Step numbers named one by one in a sentence; past this many, the first ones and a count (the step says it itself). */
const MAX_STEPS_NAMED = 50;
const FIRST_STEPS_NAMED = 10;

/** "1, 2 and 3", and of more than 50 "1, 2, ..., 10 and 390 more". */
export function stepNumbers(steps: readonly number[]): string {
  if (steps.length > MAX_STEPS_NAMED) return `${steps.slice(0, FIRST_STEPS_NAMED).join(", ")} and ${steps.length - FIRST_STEPS_NAMED} more`;
  return steps.length <= 1 ? steps.join("") : `${steps.slice(0, -1).join(", ")} and ${steps[steps.length - 1]}`;
}

/** How to reach the rows a plan did not show: raise the limit while it can be raised, else narrow the plan. */
export function moreRowsHint(shown: number, total: number): string {
  const narrow = "`package` plans one package, and `risk_threshold` leaves out the lower risks";
  if (shown >= MAX_PLAN_ROWS) return `${MAX_PLAN_ROWS} is the most one answer shows; for the rest, ${narrow}`;
  if (total <= MAX_PLAN_ROWS) return `raise max_recommendations for the rest, up to ${MAX_PLAN_ROWS}`;
  return `raise max_recommendations for more, up to ${MAX_PLAN_ROWS}; past that, ${narrow}`;
}
