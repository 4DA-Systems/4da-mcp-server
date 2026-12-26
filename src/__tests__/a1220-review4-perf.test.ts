// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967, performance (MINOR; the reviewer's repro, zz-review4-perf.test.ts, failing before the fix). checkRangeFacts computes the hold facts (every stable
 * release outside the range above `from` against every advisory, twice: advisoriesAffecting and
 * advisoryKnownToAffect) whenever `from`, `judged` and the hold function are given, which is every
 * range check with `from`: also when the judged release is not inside the hold, where settledFixOf is
 * never asked (releaseAgeSignal reads it only under 3 days). Measured on a fixture of 3,192 stable
 * npm releases (majors 1-38) and 150 advisories of 11 spans each, end to end through
 * executeDependencyCheck on this machine (3 runs each):
 *   {to "36.3.19" (affected, 300 days old)}            ~135 ms;  with from "1.0.0" ~350 ms (+215 ms, unused)
 *   {to "36.x"}                                         ~240 ms;  with from "1.0.0" ~615 ms (+375 ms)
 *   {to "36.3.20" (young)}                              ~190 ms;  with from "1.0.0" ~530 ms (+340 ms)
 * A narrow constraint with `from` builds the facts at each resolveTarget (resolveItems, then once per
 * judging round). Real packages of that size (electron: ~1,100 stable releases, ~3-4 spans per
 * advisory) are about a tenth of the fixture's work: tens of milliseconds, not seconds. The waste is
 * the facts built for a judged release outside the hold.
 */

import { describe, it, expect } from "vitest";
import { checkRangeFacts } from "../tools/dependency-check-versions.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";

const NOW = Date.parse("2026-12-01T12:00:00Z");
const iso = (d: number) => new Date(NOW - d * 86_400_000).toISOString();

describe("hold facts are built only for a judged release inside the hold", () => {
  it("an affected, settled `to` with `from`: no hold facts (nothing reads them)", () => {
    const index = {
      ecosystem: "npm",
      name: "fixture",
      createdAt: null,
      releases: Object.fromEntries(
        [
          ["1.0.0", 400],
          ["1.0.5", 300],
          ["2.0.0", 200],
          ["2.0.1", 100],
        ].map(([v, d]) => [v, { version: v, publishedAt: iso(d as number) }]),
      ),
    } as unknown as PackageReleaseIndex;
    const young = (v: string) => Date.parse(index.releases[v]?.publishedAt ?? "") > NOW - 3 * 86_400_000;
    const { holdFacts } = checkRangeFacts({ ecosystem: "npm", index, range: "2.x", basis: "same_line", advisories: [], from: "1.0.0", judged: "2.0.1", young });
    // Before the fix: the facts are built (every release outside the range above `from`, against every advisory).
    expect(holdFacts).toBeNull();
  });
});
