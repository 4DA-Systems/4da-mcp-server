// SPDX-License-Identifier: Apache-2.0
/**
 * A refresh left out of its rows (P7, D3, the lead's rule): a refresh a row is held for, of a package an earlier step
 * of run_order sets in the same lockfile and this call read clean, leaves the row and run_order; the row keeps its
 * other commands and is not counted as fixed (upgrade-plan-introduced.ts decides; this module keeps the record).
 * If a step it relied on leaves run_order later, the refresh goes back on the row and the row is held for it, as it
 * would have been without D3 (reopenLeftOutRefreshes, called by the gate).
 */

/** A step's identity in run_order: its directory and its command. */
export const stepKey = (s: { dir: string; run: string }): string => `${s.dir}\0${s.run}`;

type Listed = { dir: string; run?: string; command?: string };
interface LeftOut {
  dir: string;
  run: string;
  /** The steps (stepKey) the refresh was left out for: each must stay in run_order. */
  setters: string[];
  /** The hold the row would have had for the refresh. */
  held: string[];
  /** What the row was told instead. */
  said: string[];
  /** Where the command was taken from, to put it back where it was. */
  taken: Array<{ list: Listed[]; at: number; item: Listed }>;
}

const LEFT_OUT = new WeakMap<object, LeftOut[]>();

/** Every list of a row that names commands to run: `commands`, `upgradeCommands`, `refreshCommands`, and its parent upgrades' and levers'. */
function commandLists(row: object): Listed[][] {
  const r = row as {
    commands?: Listed[];
    upgradeCommands?: Listed[];
    refreshCommands?: Listed[];
    parentUpgrades?: Array<{ refreshCommands?: Listed[]; levers?: Array<{ commands?: Listed[] }> }>;
  };
  const lists = [r.commands, r.upgradeCommands, r.refreshCommands, ...(r.parentUpgrades ?? []).flatMap((u) => [u.refreshCommands, ...(u.levers ?? []).map((l) => l.commands)])];
  return lists.filter((l): l is Listed[] => Array.isArray(l));
}

/** Take the refresh `dir`/`run` off every command list of `row`, say `said` on it instead, and keep what is needed to undo it. */
export function leaveOut(row: { reasons: string[] }, dir: string, run: string, setters: string[], held: string[], said: string[]): void {
  const taken: LeftOut["taken"] = [];
  for (const list of commandLists(row))
    for (let at = list.length - 1; at >= 0; at--) {
      const item = list[at];
      if (item.dir === dir && (item.run ?? item.command) === run) {
        list.splice(at, 1);
        taken.push({ list, at, item });
      }
    }
  const told = said.filter((w) => !row.reasons.includes(w));
  for (const w of told) row.reasons.push(w);
  const drops = LEFT_OUT.get(row) ?? [];
  drops.push({ dir, run, setters, held, said: told, taken });
  LEFT_OUT.set(row, drops);
}

/** How many refresh commands were left out of a row: a row with one is not counted as fixed (run_order's `leftOutRefreshes`). */
export function refreshesLeftOutOf(row: object): number {
  return LEFT_OUT.get(row)?.length ?? 0;
}

/**
 * The refreshes left out of `rows`, judged again: where a step one was left out for is no longer in `runOrder` (the gate
 * took it out, or run_order built again no longer has it), the refresh goes back where it was on the row, the words that
 * replaced its hold go, and the hold comes back. True when a row changed.
 */
export function reopenLeftOutRefreshes(rows: readonly object[], runOrder: ReadonlyArray<{ dir: string; run: string }>): boolean {
  const present = new Set(runOrder.map(stepKey));
  let changed = false;
  for (const row of rows) {
    const drops = LEFT_OUT.get(row);
    if (!drops) continue;
    const r = row as { reasons: string[] };
    for (const d of drops.filter((x) => x.setters.some((k) => !present.has(k)))) {
      // Put back in the reverse of the order taken, so each lands at its own index.
      for (const t of [...d.taken].reverse()) if (!t.list.includes(t.item)) t.list.splice(Math.min(t.at, t.list.length), 0, t.item);
      for (let i = r.reasons.length - 1; i >= 0; i--) if (d.said.includes(r.reasons[i])) r.reasons.splice(i, 1);
      for (const h of d.held) if (!r.reasons.includes(h)) r.reasons.push(h);
      drops.splice(drops.indexOf(d), 1);
      changed = true;
    }
    if (drops.length === 0) LEFT_OUT.delete(row);
  }
  return changed;
}
