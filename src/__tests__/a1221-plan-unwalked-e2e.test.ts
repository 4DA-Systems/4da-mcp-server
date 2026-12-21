// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner end to end, on the stubbed network (made-up names only, `zq` and the planner harness's
 * short names): what a major step of run_order brings in is read, or the step says NOT CHECKED and is held.
 *
 * Before the fix (80b72ed):
 * - A workspace member's major step (`npm install gh@6.0.0 --save-exact` in packages/a, the lockfile at the
 *   root) was never read: it stayed in run_order with nothing said, although what it installs brings in an
 *   affected release (planperf/ws1's shape, with cinny-desktop's tree).
 * - A call whose pass had no time left (a request that never answers inside it) left the step in run_order
 *   with nothing said; it is now NOT CHECKED, held, and says the call's time ran out, and the plan is partial
 *   (its summary starts with INCOMPLETE: the decision was made before this pass and did not count the row).
 * - The second call reads from the cache what the first asked for: it asks only for what the first could not
 *   finish (counted requests, no clock).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";
import { clearTargetPeers } from "../tools/upgrade-plan-peers.js";
import { runWithCallBudget } from "../call-budget.js";
import { executeUpgradePlanner } from "../tools/upgrade-planner.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  clearTargetPeers();
});
afterEach(() => {
  delete process.env.FOURDA_CALL_BUDGET_MS;
  h.dispose();
});

const reasonsOf = (row: Record<string, any>) => (row.reasons as string[]).join(" | ");
const stepsFixing = (result: Record<string, any>, key: string) => (result.run_order as Array<{ dir: string; run: string; fixes: string[] }>).filter((s) => s.fixes.includes(key));

/** cinny-desktop's tree: gh 6.0.0 requires hc "^2.2.0", hc 2.2.3 requires `below` (und by default), und 5.29.0 is affected. */
function cinny(below = "und") {
  h.ADVISORIES = {
    gh: [adv("GHSA-0000-ghgh-0000", "gh", fixedIn("6.0.0"))],
    [below]: [adv("GHSA-2m5v-pch6-74hx", below, fixedIn("6.0.0"))],
  };
  h.NPM = {
    gh: { latest: "6.0.0", versions: { "5.1.1": { dependencies: { hc: "^2.0.1" } }, "6.0.0": { dependencies: { hc: "^2.2.0" } } } },
    hc: { latest: "2.2.3", versions: { "2.0.1": {}, "2.2.3": { dependencies: { [below]: "^5.25.4" } } } },
    und: { latest: "6.0.0", versions: { "5.29.0": {}, "6.0.0": {} } },
    ...(below !== "und" ? { [below]: { latest: "5.29.0", versions: { "5.29.0": {} } } } : {}),
  };
}

describe("a workspace member's major step is read against the root's lockfile", () => {
  it("the cinny-desktop shape inside packages/a: NOT a clean fix, held out of run_order", async () => {
    cinny();
    h.write("package.json", JSON.stringify({ name: "zq-ws", version: "1.0.0", private: true, workspaces: ["packages/a"] }));
    h.write("packages/a/package.json", JSON.stringify({ name: "zq-member", version: "1.0.0", dependencies: { gh: "5.1.1" } }));
    h.write(
      "package-lock.json",
      JSON.stringify({
        name: "zq-ws",
        lockfileVersion: 3,
        packages: {
          "": { name: "zq-ws", version: "1.0.0", workspaces: ["packages/a"] },
          "packages/a": { name: "zq-member", version: "1.0.0", dependencies: { gh: "5.1.1" } },
          "node_modules/zq-member": { resolved: "packages/a", link: true },
          "node_modules/gh": { version: "5.1.1", dependencies: { hc: "^2.0.1" } },
          "node_modules/hc": { version: "2.0.1" },
        },
      }),
    );
    const { result, step } = await h.plan();
    const row = step("gh");
    expect(row.upgradeCommands ?? row.commands, JSON.stringify(row)).toBeTruthy();
    expect(reasonsOf(row)).toMatch(/`npm install gh@6\.0\.0 --save-exact` in packages\/a installs gh 6\.0\.0, which brings in releases that advisories affect and that this project does not hold now: und 5\.29\.0 \(GHSA-2m5v-pch6-74hx; required by hc 2\.2\.3\)/);
    expect(stepsFixing(result, "npm:gh")).toHaveLength(0);
  });
});

describe("the call's time, and the next call", () => {
  const project = () => h.npmProject({ gh: "5.1.1" }, {}, { gh: { version: "5.1.1", dependencies: { hc: "^2.0.1" } }, hc: { version: "2.0.1" } });
  /** The registry's and OSV.dev's answers for `name` wait for `gate` (a request that does not answer inside the call). */
  function gated(name: string) {
    let open: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => (open = resolve));
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      if (url.startsWith(`https://registry.npmjs.org/${name}`) || (url === "https://api.osv.dev/v1/query" && body.includes(`"${name}"`))) await gate;
      return inner(input, init);
    });
    return { open };
  }

  it("a request inside the pass that never answers within the call: the step is NOT CHECKED for time and held, and the call returns", async () => {
    cinny("zq-deep");
    project();
    const g = gated("zq-deep");
    process.env.FOURDA_CALL_BUDGET_MS = "12000";
    const live = await h.live();
    const started = Date.now();
    const result = (await runWithCallBudget(started, () => executeUpgradePlanner(null as never, { project_path: h.dir, max_recommendations: 50 }, live))) as Record<string, any>;
    // The pass has the rest of the call less the reserve: the call still ends inside FOURDA_CALL_BUDGET_MS.
    expect(Date.now() - started).toBeLessThan(12_000);
    g.open();
    const row = result.recommendations.find((r: { package: string }) => r.package === "gh");
    expect(reasonsOf(row)).toMatch(/NOT CHECKED: what `npm install gh@6\.0\.0 --save-exact` brings in below gh 6\.0\.0 was not read in full \(the call's time ran out before it was\), so whether the releases it holds are affected was NOT CHECKED \(call upgrade_planner again: the lookups made so far are kept\)/);
    expect(stepsFixing(result, "npm:gh")).toHaveLength(0);
    // The plan says so at the top: the row was not checked in this call (before the fix the decision was made before
    // this pass, and the summary did not start with INCOMPLETE).
    expect(result.partial).toBe(true);
    expect(result.rows_not_checked).toBeGreaterThanOrEqual(1);
    expect(String(result.summary)).toMatch(/^INCOMPLETE: /);
  }, 30_000);

  it("the pass has the rest of the call, not the sequence's 3 s: an answer 4 s after the walk asks is read in the same call", async () => {
    // Before the fix the pass had 3 s (SEQUENCE_BUDGET_MS) of a 20 s call: a warm call with 16 s left held uptime-kuma's
    // axios step NOT CHECKED, call after call. The gate opens 4 s after the walk first asks for zq-deep, which is
    // after the pass began: past any 3 s from the pass's start, whatever the machine's speed.
    cinny("zq-deep");
    project();
    let opened = false;
    const inner = globalThis.fetch;
    let gate: Promise<void> | null = null;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      if (url.startsWith("https://registry.npmjs.org/zq-deep") || (url === "https://api.osv.dev/v1/query" && body.includes('"zq-deep"'))) {
        gate ??= new Promise<void>((resolve) => setTimeout(() => ((opened = true), resolve()), 4_000));
        await gate;
      }
      return inner(input, init);
    });
    process.env.FOURDA_CALL_BUDGET_MS = "40000";
    const live = await h.live();
    const result = (await runWithCallBudget(Date.now(), () => executeUpgradePlanner(null as never, { project_path: h.dir, max_recommendations: 50 }, live))) as Record<string, any>;
    expect(opened).toBe(true);
    const row = result.recommendations.find((r: { package: string }) => r.package === "gh");
    expect(reasonsOf(row)).toMatch(/installs gh 6\.0\.0, which brings in releases that advisories affect and that this project does not hold now: zq-deep 5\.29\.0/);
    expect(stepsFixing(result, "npm:gh")).toHaveLength(0);
  }, 60_000);

  it("two calls that leave the same row NOT CHECKED for time end it: the second is not called partial (the row still says so)", async () => {
    cinny("zq-deep");
    project();
    gated("zq-deep");
    process.env.FOURDA_CALL_BUDGET_MS = "12000";
    const live = await h.live();
    const call = () => runWithCallBudget(Date.now(), () => executeUpgradePlanner(null as never, { project_path: h.dir, max_recommendations: 50 }, live)) as Promise<Record<string, any>>;
    const first = await call();
    const second = await call();
    for (const r of [first, second]) expect(reasonsOf(r.recommendations.find((x: { package: string }) => x.package === "gh"))).toMatch(/the call's time ran out before it was/);
    expect(first.partial).toBe(true);
    expect(second.partial).toBe(false);
  }, 60_000);

  it("the next call asks only for what the first could not read, and finishes the walk", async () => {
    cinny("zq-deep");
    project();
    const g = gated("zq-deep");
    process.env.FOURDA_CALL_BUDGET_MS = "12000";
    const live = await h.live();
    const call = () => runWithCallBudget(Date.now(), () => executeUpgradePlanner(null as never, { project_path: h.dir, max_recommendations: 50 }, live)) as Promise<Record<string, any>>;
    const first = await call();
    expect(reasonsOf(first.recommendations.find((r: { package: string }) => r.package === "gh"))).toMatch(/the call's time ran out before it was/);
    g.open();
    const before = h.requests.length;
    const second = await call();
    const asked = h.requests.slice(before).filter((u) => /registry\.npmjs\.org\/(?:hc|und|zq-deep)/.test(u));
    // hc's document and its release were read by the first call: kept. Only zq-deep's are asked again (the first call's
    // requests for it were still waiting when it ended).
    expect(asked.filter((u) => !u.includes("zq-deep"))).toEqual([]);
    const row = second.recommendations.find((r: { package: string }) => r.package === "gh");
    expect(reasonsOf(row)).not.toMatch(/NOT CHECKED: what `npm install gh/);
    expect(reasonsOf(row)).toMatch(/installs gh 6\.0\.0, which brings in releases that advisories affect/);
    expect(first.partial).toBe(true);
    expect(second.partial).toBe(false);
  }, 30_000);
});
