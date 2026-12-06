// SPDX-License-Identifier: Apache-2.0
/**
 * A row whose fix includes a step by hand (a Yarn 1 or Bun lockfile refresh no resolution replaces,
 * an instruction) is left out of run_order, which never claims a row it does not finish. Its reasons
 * must say so in those words, or the row reads as a fix: excalidraw v0.14.2's @babel/core 7.18.9 row
 * named `yarn upgrade` in two packages and a by-hand refresh of dev-docs/yarn.lock (where an exact
 * resolution is refused: @mdx-js/mdx pins 7.12.9), was rightly not in run_order, and still read as
 * fixed (fix round a1201, lane p1 gate). Runs after run_order is final; words only.
 */

import { overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { isManualStep } from "./upgrade-plan-sequence.js";

/** How the sentence this pass writes starts. */
export const HAND_EDIT_REASON = /^Part of this row's fix is a step by hand/;

const SAID = /not counted as fixed|not in run_order|left out of run_order|is a hand edit|No command is named/i;
const FIX_ACTIONS = new Set(["upgrade_direct", "lockfile_refresh", "upgrade_parent"]);

interface Row {
  action: string;
  reasons: string[];
  refreshCommands?: Array<{ dir: string; command: string }>;
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  parentUpgrades?: Array<{ refreshCommands?: Array<{ dir: string; command: string }> }>;
}

export function sayHandEdits(rows: Row[]): void {
  for (const r of rows) {
    if (!FIX_ACTIONS.has(r.action) || r.reasons.some((x) => SAID.test(x))) continue;
    const resolved = new Set(overrideCommandsOf(r).map((c) => c.dir));
    const manual = [...(r.refreshCommands ?? []), ...(r.parentUpgrades ?? []).flatMap((u) => u.refreshCommands ?? [])].filter((c) => isManualStep(c.command) && !resolved.has(c.dir)).map((c) => c.dir);
    const instructed = (r.upgradeInstructions ?? []).map((i) => i.dir);
    const dirs = [...new Set([...manual, ...instructed])];
    if (dirs.length === 0) continue;
    r.reasons.push(
      `Part of this row's fix is a step by hand (in ${dirs.join(", ")}; the reasons above say which), so the row is a hand edit: it is not in run_order and is not counted as fixed. Do that step with the row's commands, then run vulnerability_scan`,
    );
  }
}
