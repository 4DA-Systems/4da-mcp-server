// SPDX-License-Identifier: Apache-2.0
/**
 * run_order_note: "safe to run from the first to the last" is a claim about the order (no step
 * lowers what is installed or what an earlier step set), and it read as one about the result. The
 * note says it as an order claim and adds that an upgraded package's own dependencies below the
 * first level are not checked, so a scan follows the run.
 */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { MAX_NODES } from "../tools/upgrade-plan-introduced.js";
import { buildRunOrder, type SequencedRow } from "../tools/upgrade-plan-sequence.js";

const row = (pkg: string, action: string, runs: string[], extra: Partial<SequencedRow> = {}): SequencedRow => ({
  package: pkg,
  ecosystem: "npm",
  currentVersion: "1.0.0",
  targetVersion: "1.0.1",
  action,
  reasons: [],
  commands: runs.map((run) => ({ dir: ".", run })),
  ...extra,
});

describe("run_order_note", () => {
  it("states the order claim as one about order, and that the run is followed by a scan", () => {
    const out = buildRunOrder({ rows: [row("a", "upgrade_direct", ["npm install a@1.0.1 --save-exact"], { upgradeCommands: [{ dir: ".", command: "npm install a@1.0.1 --save-exact" }] })], totalRows: 1, heldUnclean: () => false });
    expect(out.run_order_note).toMatch(
      /^run_order is 1 step for 1 of the 1 row shown, to run from the first step to the last, each in the directory it names; the order is planned so that no step lowers a version that is installed or that an earlier step sets, but this tool did not execute it\. .*run vulnerability_scan again after the last step\. Order: /,
    );
    expect(out.run_order_note).toContain(
      ". Beyond the own advisories of the releases the plan names, what a step installs is checked only in part: for npm packages, a fix target and a lever's release are checked for the dependencies they hold one level down and for those dependencies' exact pins two levels down, and the release a range command installs in place of the target one level down; for crates.io, PyPI and Go, a direct upgrade (or the release a cargo range command installs in its place) is checked for what it requires; an npm, pnpm, Yarn or Bun step to a new major version is read for what the releases its command installs require, and so on down (at most 200 releases). Nothing else is: not the own advisories of the release an npm, pnpm, Yarn or Bun refresh resolves to, which the plan does not name, not what a refresh inside a major installs (a Poetry refresh's direct requirements excepted), not what a crates.io, PyPI or Go parent upgrade's release requires, nothing deeper, and not what the package manager's resolver picks besides, so run vulnerability_scan again after running it.",
    );
    expect(out.run_order_note).not.toContain("\n");
    // The number is the read's own bound. The note said 80 for three planner rounds after the bound became 200
    // (found on 2026-12-21 reading a plan the harness had received); the README's limits said 80 too.
    expect(out.run_order_note).toContain(`(at most ${MAX_NODES} releases)`);
    const readme = readFileSync(new URL("../../README.md", import.meta.url), "utf8");
    expect(readme).toContain(`a major upgrade that brings in more than ${MAX_NODES} releases`);
    expect(readme).not.toMatch(/brings in more than 80 releases/);
  });

  it("an empty script names no scan to follow it", () => {
    const out = buildRunOrder({ rows: [row("a", "waiting_on_upstream", [])], totalRows: 1, heldUnclean: () => false });
    expect(out.run_order_note).toMatch(/^run_order is empty/);
    expect(out.run_order_note).not.toContain("run vulnerability_scan again");
  });
});
