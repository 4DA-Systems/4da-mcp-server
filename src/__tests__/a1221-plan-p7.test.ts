// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner, round P7 (2026-12-21). No network; the one clock is injected.
 *
 * D2: what P6 added that does not depend on the ordered refresh read is kept: the fix-path stages keep 1.5 s of the
 * call for the plan's tail (tailBudget).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { tailBudget } from "../tools/upgrade-planner-fixpaths.js";
import { runWithCallBudget } from "../call-budget.js";

describe("R21M19: the fix-path stages keep 1.5 s of the call for the plan's tail (on an injected clock)", () => {
  const prior = process.env.FOURDA_CALL_BUDGET_MS;
  afterEach(() => {
    vi.useRealTimers();
    if (prior === undefined) delete process.env.FOURDA_CALL_BUDGET_MS;
    else process.env.FOURDA_CALL_BUDGET_MS = prior;
  });
  it("with 1.4 s left a stage starts no new work; with 2 s left it has 0.5 s", async () => {
    // Before (P4, 500 ms kept): with 1.4 s left a stage had 0.9 s, and formik's and uptime-kuma's calls ran past 20 s.
    vi.useFakeTimers({ toFake: ["Date"] });
    process.env.FOURDA_CALL_BUDGET_MS = "20000";
    const now = Date.now();
    expect(await runWithCallBudget(now - 18_600, async () => tailBudget(5_000))).toBe(0);
    expect(await runWithCallBudget(now - 18_000, async () => tailBudget(5_000))).toBe(500);
    expect(await runWithCallBudget(now - 10_000, async () => tailBudget(5_000))).toBe(5_000);
  });
});
