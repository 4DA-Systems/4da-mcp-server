// SPDX-License-Identifier: Apache-2.0
/**
 * `in_run_order` is the row's answer to "does the script count this copy as fixed": the README tells
 * the reader to check a rescan against the rows marked true. MagicMirror v2.26.0 (audit 2026-12-11,
 * Track C finding 3): `npm update ip` moved ip 1.1.8 to 1.1.9 and the row was `in_run_order: true`,
 * while its own reason said "1.1.9 remains affected by GHSA-2p57-rm9w-gvfp (no fix published)"; the
 * rescan listed ip 1.1.9. prop-types: elliptic 6.5.4 to 6.6.1 with GHSA-848j-6mx2-7j84 the same.
 *
 * The step is kept, since it clears the advisories a release fixes. The row is not counted as fixed:
 * `in_run_order` is false, `remainsAffectedBy` names what the target is still affected by, and the
 * row, the summary and run_order_note say the copy stays listed after the run.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = {
    socks: { latest: "2.7.1", versions: { "2.7.1": { dependencies: { ip: "^1.1.5" } } } },
    ip: { latest: "1.1.9", versions: { "1.1.8": {}, "1.1.9": {} } },
  };
  h.npmProject({ socks: "^2.7.1" }, {}, { socks: { version: "2.7.1", dependencies: { ip: "^1.1.5" } }, ip: { version: "1.1.8" } });
});
afterEach(() => h.dispose());

const FIXED = adv("GHSA-78xj-cgh5-2h22", "ip", fixedIn("1.1.9"));
/** No release fixes it: every version is affected. */
const UNFIXED = adv("GHSA-2p57-rm9w-gvfp", "ip", [{ introduced: "0" }]);
const reasonsOf = (row: Record<string, any>) => (row.reasons as string[]).join(" | ");

describe("a step whose target stays affected by an advisory with no published fix", () => {
  it("stays in run_order, and its row is not counted as fixed: in_run_order false, remainsAffectedBy, and the words", async () => {
    h.ADVISORIES = { ip: [FIXED, UNFIXED] };
    const { result, step } = await h.plan();
    const row = step("ip");
    expect(row).toMatchObject({ action: "lockfile_refresh", currentVersion: "1.1.8", targetVersion: "1.1.9" });
    // The step runs: it clears the advisory that has a fix.
    expect((result.run_order as Array<{ run: string; fixes: string[] }>).map((s) => s.run)).toEqual(["npm update ip"]);
    expect(row.remainsAffectedBy).toEqual(["GHSA-2p57-rm9w-gvfp"]);
    expect(row.in_run_order).toBe(false);
    expect(reasonsOf(row)).toContain("1.1.9 remains affected by GHSA-2p57-rm9w-gvfp (no fix published)");
    expect(reasonsOf(row)).toContain(
      "The step for this row is in run_order because it clears the advisories a release fixes; it does not clear GHSA-2p57-rm9w-gvfp, so a scan after the run still lists ip, at 1.1.9: the row is not counted as fixed (in_run_order is false)",
    );
    expect(result.summary).toMatch(/1 row a step of run_order moves stays listed after the run: its target is still affected by an advisory no release fixes \(remainsAffectedBy; not counted as fixed\)/);
    expect(result.summary).not.toMatch(/fixed by a lockfile refresh/);
    expect(result.run_order_note).toMatch(/1 row these steps move is not counted as fixed, because its target is still affected by an advisory no release fixes \(ip 1\.1\.8; remainsAffectedBy on the row\)/);
  });

  it("control: a target that clears every advisory is counted, and carries no remainsAffectedBy", async () => {
    h.ADVISORIES = { ip: [FIXED] };
    const { result, step } = await h.plan();
    const row = step("ip");
    expect(row).toMatchObject({ action: "lockfile_refresh", targetVersion: "1.1.9", in_run_order: true });
    expect(row.remainsAffectedBy).toBeUndefined();
    expect(result.summary).not.toMatch(/stays listed after the run/);
    expect(result.run_order_note).not.toMatch(/still affected by an advisory no release fixes/);
  });
});
