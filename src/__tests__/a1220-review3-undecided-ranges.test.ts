// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 of 893e357: the security-fix exception decided on a fail-closed range reading.
 *
 * settledFixOf answers `none` (the young fix is let through the hold) when the range check finds no
 * release past the hold above `from` that is "safe". The range check reads advisories fail-closed
 * (osv-ranges.ts advisoryAffects): a range bound it cannot read (PYSEC-2024-264's
 * `last_affected: "2.9.0-NA"` on apache-airflow) makes EVERY release "affected" by the list, while
 * OSV.dev's own per-version answer (the batch query, which decides every verdict) names nothing.
 * Then no release is "safe" on the line, settledInRange is true, and the young release answers
 * proceed "and no release on its line past the hold above 1.0.0 is free of known advisories" while
 * 1.0.5, 100 days old, has no advisory by OSV.dev's answer and answers proceed when checked directly.
 *
 * That is not "shown that no release past the hold can stand in": the record cannot decide, which
 * the claim (D) says leaves the hold standing.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, affects, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import type { Signal } from "../tools/dependency-check-signals.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (items: unknown[]) =>
  (executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Result[] }>);
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;

/** The stub net, with OSV.dev's batch answer leaving out `unread` (OSV's own per-version matching does not read the bad bound as covering them). */
function stubWithBatchIgnoring(unread: string) {
  stubNet(net);
  const inner = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.includes("api.osv.dev/v1/querybatch")) {
        await inner(input, init); // recorded as asked
        const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string; ecosystem: string }; version: string }> };
        const results = queries.map((q) => ({
          vulns: net.osv.filter((v) => v.id !== unread && affects(v, q.package.ecosystem, q.package.name, q.version)).map((v) => ({ id: v.id, modified: "2026-01-01T00:00:00Z" })),
        }));
        return new Response(JSON.stringify({ results }), { status: 200, headers: { "content-type": "application/json" } });
      }
      return inner(input, init);
    }),
  );
}

describe("PyPI: an advisory whose range bound cannot be read does not make every settled release unusable", () => {
  beforeEach(() => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(100) }],
        "1.0.6": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "1.0.5": [], "1.0.6": [] },
    };
    net.osv = [
      // 1.0.0 is affected (fixed in 1.0.1): what 1.0.6 "fixes".
      advisory("PYSEC-2026-9001", "PyPI", "fixpy", "1.0.1", { severity: "HIGH" }),
      // A bound PEP 440 cannot read (PYSEC-2024-264 on apache-airflow ends at "2.9.0-NA"): the list
      // reads it fail-closed as covering every release; OSV.dev's own answer names it for none.
      advisory("PYSEC-2026-9002", "PyPI", "fixpy", null, {
        severity: "HIGH",
        extra: { affected: [{ package: { name: "fixpy", ecosystem: "PyPI" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { last_affected: "2.9.0-NA" }] }] }] } as never,
      }),
    ];
    stubWithBatchIgnoring("PYSEC-2026-9002");
  });

  it("the settled release 1.0.5 answers proceed when checked directly (OSV.dev names no advisory for it)", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.5" }])).results;
    expect(r.verdict).toBe("proceed");
  });

  it("so 1.0.6, published half a day ago, is not let through the hold as the only fix: not proceed", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.6" }])).results;
    // Before the fix: proceed, "no release on its line (==1.0.*) past the hold above 1.0.0 is free of known
    // advisories; a security fix is not held back", next to 1.0.5 that a direct check passes.
    expect(ageOf(r).effect, r.reason).not.toBe("proceed");
    expect(r.verdict).toBe("wait");
  });

  it("the same through a constraint: what it installs (1.0.6) is held", async () => {
    const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: ">=1.0,<1.1" }])).results;
    expect(r.to).toBe("1.0.6");
    expect(ageOf(r).effect, r.reason).not.toBe("proceed");
    expect(r.verdict).not.toBe("proceed");
  });
});
