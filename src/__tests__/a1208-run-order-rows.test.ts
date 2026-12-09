// SPDX-License-Identifier: Apache-2.0
/**
 * Which rows run_order counts as fixed, said as data (audit 2026-12-08, finding 2).
 *
 * A step's `fixes` names packages, not copies. http-server has lodash 4.17.21 (a refresh moves it)
 * beside lodash 4.17.19, bundled inside tap and waiting on it: one step, `npm update lodash`, and
 * two rows of that name. A reader of the answer could not tell from the data which of them the
 * script is expected to clear, and the plan-execution harness counted both as promised, so every
 * copy the plan said would stay was scored as a broken promise (103 "targeted copies that stayed"
 * on 6.7.0, of which 55 had no command of their own). Each row now says it: `in_run_order`.
 */

import { describe, expect, it } from "vitest";

import { extractSteps, gateFindings, predictionCheck, totals, type ProjectResult } from "../../bench/plan-exec/lib.mjs";
import { buildRunOrder, sequencePlan, type SequencedRow } from "../tools/upgrade-plan-sequence.js";

const row = (pkg: string, version: string, action: string, runs: string[], extra: Partial<SequencedRow> = {}): SequencedRow => ({
  package: pkg,
  ecosystem: "npm",
  currentVersion: version,
  targetVersion: "4.18.1",
  action,
  reasons: [],
  commands: runs.map((run) => ({ dir: ".", run })),
  ...(runs.length > 0 && action === "lockfile_refresh" ? { refreshCommands: runs.map((command) => ({ dir: ".", command })) } : {}),
  ...extra,
});

const twoCopies = () => [row("lodash", "4.17.21", "lockfile_refresh", ["npm update lodash"]), row("lodash", "4.17.19", "waiting_on_upstream", [])];

describe("the rows run_order counts as fixed", () => {
  it("buildRunOrder returns them: the row with the step, not its namesake that waits on upstream", () => {
    const rows = twoCopies();
    const out = buildRunOrder({ rows, totalRows: 2, heldUnclean: () => false });
    expect(out.run_order.map((s) => s.run)).toEqual(["npm update lodash"]);
    expect(out.run_order[0].fixes).toEqual(["npm:lodash"]);
    expect(out.counted).toEqual([rows[0]]);
    expect(out.run_order_note).toMatch(/^run_order is 1 step for 1 of the 2 rows shown/);
  });

  it("sequencePlan writes in_run_order on every row, true only where the script counts the row", async () => {
    const rows = twoCopies();
    await sequencePlan(rows, { totalRows: 2, heldUnclean: () => false, budgetMs: 1000 });
    expect(rows.map((r) => r.in_run_order)).toEqual([true, false]);
  });

  it("a second pass takes the mark back from a row it no longer counts", async () => {
    const rows = twoCopies();
    await sequencePlan(rows, { totalRows: 2, heldUnclean: () => false, budgetMs: 1000 });
    await sequencePlan(rows, { totalRows: 2, heldUnclean: (r) => r.currentVersion === "4.17.21", budgetMs: 1000 });
    expect(rows.map((r) => r.in_run_order)).toEqual([false, false]);
  });

  it("a row whose steps are all withheld for an unsafe directory is not counted", () => {
    const rows = twoCopies();
    const out = buildRunOrder({ rows, totalRows: 2, heldUnclean: () => false, withheldSteps: (r) => (r === rows[0] ? 1 : 0) });
    expect(out.counted).toEqual([]);
  });
});

describe("the plan-execution harness holds the plan to its own claim", () => {
  const scanRow = (pkg: string, version: string, id: string) => ({ package: pkg, ecosystem: "npm", current_version: version, vuln_id: id, aliases: [] });
  const planRow = (version: string, extra: Record<string, unknown> = {}) => ({ package: "lodash", ecosystem: "npm", currentVersion: version, targetVersion: "4.18.1", reasons: [], ...extra });
  const runOrder = [{ n: 1, dir: ".", run: "npm update lodash", fixes: ["npm:lodash"] }];

  it("a step serves only the rows the plan marks in_run_order", () => {
    const got = extractSteps({ recommendations: [planRow("4.17.21", { in_run_order: true }), planRow("4.17.19", { in_run_order: false })], run_order: runOrder });
    expect(got.attribution).toBe("in_run_order");
    expect(got.steps[0].rows.map((r: { currentVersion: string }) => r.currentVersion)).toEqual(["4.17.21"]);
  });

  it("a plan that does not say (an older server) is read as before: every row of the package", () => {
    const got = extractSteps({ recommendations: [planRow("4.17.21"), planRow("4.17.19")], run_order: runOrder });
    expect(got.attribution).toBe("package_name");
    expect(got.steps[0].rows).toHaveLength(2);
  });

  it("the copy the plan said would stay is predicted to remain, not counted as a promise broken", () => {
    const { steps } = extractSteps({ recommendations: [planRow("4.17.21", { in_run_order: true }), planRow("4.17.19", { in_run_order: false })], run_order: runOrder });
    const got = predictionCheck({
      beforeRows: [scanRow("lodash", "4.17.21", "G1"), scanRow("lodash", "4.17.19", "G1")],
      afterRows: [scanRow("lodash", "4.17.19", "G1")],
      steps,
    });
    expect(got).toMatchObject({ predicted_remaining: 1, remaining: 1, planned_but_remained: [] });
  });

  it("a counted row whose copy is also bundled elsewhere is predicted to remain: the plan says that copy stays", () => {
    const { steps } = extractSteps({ recommendations: [planRow("4.17.21", { in_run_order: true, bundledCopies: [{ owner: "tap", ownerVersion: "14.11.0", action: "waiting_on_upstream" }] })], run_order: runOrder });
    const got = predictionCheck({ beforeRows: [scanRow("lodash", "4.17.21", "G1")], afterRows: [scanRow("lodash", "4.17.21", "G1")], steps });
    expect(got).toMatchObject({ predicted_remaining: 1, remaining: 1, planned_but_remained: [] });
  });

  it("a counted row whose copy stays is still a promise broken", () => {
    const { steps } = extractSteps({ recommendations: [planRow("4.17.21", { in_run_order: true })], run_order: runOrder });
    const got = predictionCheck({ beforeRows: [scanRow("lodash", "4.17.21", "G1")], afterRows: [scanRow("lodash", "4.17.21", "G1")], steps });
    expect(got).toMatchObject({ predicted_remaining: 0, remaining: 1, planned_but_remained: ["npm|lodash|4.17.21"] });
  });

  it("the gate fails a plan that does not say which rows it counts, when the thresholds ask for it", () => {
    const project = (attribution: string | undefined): ProjectResult => ({
      id: "p",
      order_source: "run_order",
      ...(attribution ? { attribution } : {}),
      counts: { steps: 1, steps_run: 1, steps_failed: 0, steps_refused: 0, steps_without_effect: 0, steps_lowering: 0, steps_lowering_earlier: 0 },
      advisories: { before: 10, after: 1 },
      prediction: { vulnerable_copies_before: 2, predicted_remaining: 1, remaining: 1, vulnerable_copies_after: 1 },
    });
    const gate = (ps: ProjectResult[]) => gateFindings(totals(ps), { require_attribution: "in_run_order" }, ps);
    expect(gate([project("in_run_order")])).toEqual([]);
    expect(gate([project("package_name")])).toEqual(["plans that do not say which rows run_order counts as fixed (in_run_order): p"]);
    expect(totals([project("in_run_order"), project("package_name")]).attributions).toEqual({ in_run_order: 1, package_name: 1 });
  });
});
