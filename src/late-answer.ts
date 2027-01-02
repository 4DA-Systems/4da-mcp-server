// SPDX-License-Identifier: Apache-2.0
/**
 * What a tool call answers when it ran out of its time budget (call-budget.ts).
 *
 * The dispatcher answers in the tool's place, so the answer is built from the
 * request alone and claims nothing: every `dependency_check` item is
 * `unknown` (or `avoid`, when an avoid finding was already read for it), and
 * every other tool gets an error that starts with NOT CHECKED, the words this
 * server uses wherever a result is incomplete. It states the budget that was
 * actually spent. Never a clean result, and never a partial one passed off as
 * whole.
 */

import { callFinding, callFindingKey, judgedName, readAs, secondsText, type CallFinding } from "./call-budget.js";
import type { CheckedItem } from "./check-ledger.js";
import { unquotePackageName } from "./tools/package-name.js";

const AGAIN = "The lookups it started keep running and their answers are cached: make the same call again.";

function text(value: unknown): string {
  return typeof value === "string" ? value.slice(0, 256) : "";
}

/** The answer for `tool`, called with `args`, after `budgetMs` without a result. */
export function lateAnswer(tool: string, args: Record<string, unknown>, budgetMs: number): Record<string, unknown> {
  const spent = secondsText(budgetMs);
  if (tool === "dependency_check" && Array.isArray(args.items)) {
    const items = args.items.filter((i): i is Record<string, unknown> => i !== null && typeof i === "object");
    const reason = `NOT CHECKED: the registry and advisory lookups for this call did not finish within ${spent}, so nothing about this version was verified. This is not a proceed. ${AGAIN}`;
    // What the call had already read stands: a finding in hand is said first, and an avoid is the item's verdict (r7).
    const found = items.map((i) => callFinding(callFindingKey(i.ecosystem, typeof i.package === "string" ? unquotePackageName(i.package) : i.package, i.to)));
    const verdicts = found.map(findingVerdict);
    const avoid = verdicts.filter((v) => v === "avoid").length;
    const unknown = verdicts.length - avoid;
    const tally = [...(avoid > 0 ? [`${avoid} avoid`] : []), ...(unknown > 0 ? [`${unknown} unknown`] : [])].join(", ");
    return {
      checked_at: new Date().toISOString(),
      summary: `NOT CHECKED: dependency_check did not finish within ${spent}; ${items.length} checked: ${tally}. Write none of these versions on this answer${avoid > 0 ? "; an avoid stands on what was already read" : ""}. ${AGAIN}`,
      results: items.map((i, k) => ({
        ecosystem: text(i.ecosystem),
        package: text(i.package),
        from: text(i.from) || null,
        to: text(i.to),
        verdict: verdicts[k],
        reason: found[k] ? findingReason(found[k]!, spent) : reason,
        signals: [],
      })),
      _meta: { call_budget_exceeded: true, call_budget_ms: budgetMs },
    };
  }
  const message = `NOT CHECKED: ${tool} did not finish within ${spent}, so this call verified nothing; the absence of findings here is not a clean result. ${AGAIN}`;
  return { error: message, summary: message, call_budget_exceeded: true, call_budget_ms: budgetMs };
}

/**
 * The items a late dependency_check answer says `avoid`, as the check ledger takes them, each with the releases its
 * finding names. The tool's own run records its verdicts when it ends, and that is after the answer: until then (for
 * good, when the process ends first) the ledger held no line for an avoid the caller had been given, and the pass an
 * earlier call gave the same request went on counting for the guard hook (the class of K1, sixth pass of the hook's
 * review, 2026-12-27; a call with one item is never cut item by item, so this answer is the one it gets).
 */
export function lateHolds(args: Record<string, unknown>): CheckedItem[] {
  if (!Array.isArray(args.items)) return [];
  const out: CheckedItem[] = [];
  for (const i of args.items as unknown[]) {
    if (i === null || typeof i !== "object") continue;
    const item = i as Record<string, unknown>;
    const name = typeof item.package === "string" ? unquotePackageName(item.package) : "";
    const key = callFindingKey(item.ecosystem, name, item.to);
    const found = callFinding(key);
    if (!name || found?.verdict !== "avoid") continue;
    // A Go package path is judged as its module, and the line says which, as the tool's own line does: the hook
    // counts the avoid for the module and every path inside it.
    const module = judgedName(key);
    // Named as the check reads the item (the package an npm alias installs, a version without its build label): the
    // hook reads a manifest entry the same way, and holds what the line names (call-budget.ts noteReadAs).
    const read = readAs(key);
    out.push({
      ecosystem: read?.ecosystem ?? text(item.ecosystem).trim(),
      package: read?.package ?? name.slice(0, 256),
      to: read?.to ?? text(item.to).trim(),
      verdict: "avoid",
      reason: found.evidence.join(" | "),
      not_checked: "time_budget",
      ...(module ? { go_module: module } : {}),
      finding: found,
    });
  }
  return out;
}

/** What the late answer of `tool` puts in the check ledger: the avoids of dependency_check, whose items are what the ledger holds; nothing for any other tool, whatever its arguments are named. */
export function lateLedgerItems(tool: string, args: Record<string, unknown>): CheckedItem[] {
  return tool === "dependency_check" ? lateHolds(args) : [];
}

/**
 * The verdict of an item whose check ran out of time: avoid when an avoid finding was already read,
 * otherwise unknown. A review-level finding in hand is not the verdict: the rest of the check did
 * not run, and review is a verdict the guard hook lets through (audit 2026-12-14, M1; up to 6.7.1
 * such an item answered review).
 */
export function findingVerdict(f: CallFinding | undefined): "avoid" | "unknown" {
  return f?.verdict === "avoid" ? "avoid" : "unknown";
}

/**
 * The reason of an item whose check ran out of time with a finding already in hand: the finding
 * first, then that the rest was not checked. Never a proceed, and never a review.
 */
export function findingReason(f: CallFinding, spent: string): string {
  const stands =
    f.verdict === "avoid"
      ? "but what was already read is enough: this is avoid, never a proceed"
      : "so the verdict is unknown: what was already read asks for review at least, and the rest was not verified. Never a proceed";
  return `${f.evidence.join(" | ")} | The rest of the check did not finish within ${spent} (NOT CHECKED), ${stands}. ${AGAIN}`;
}
