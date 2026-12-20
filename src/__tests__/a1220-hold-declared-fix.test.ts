// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold counts a settled release worse than a young one only by an advisory whose
 * record DECLARES the young one clear (osv-ranges.ts recordDeclaresClear: the young release lies in a
 * gap the record opens with a `fixed` event), never because the young release is merely outside what
 * a record lists; and it lets a young release through only when a record names exactly it as the
 * fixed release (v3, dependency-check-hold.ts L1).
 *
 * An advisory with no fix on record (a span closed by `last_affected`, or a record that only
 * enumerates its affected versions) covers no release published after it was written, so every new
 * release read "clear" of it. For a package whose settled releases carry such an advisory, any new
 * release read "free of an advisory every settled neighbour has": with no `from` it was let through
 * as having no settled safe release, and from an affected `from` as a security fix. That is the
 * release a stolen publish token produces, and no maintainer, reviewer or OSV record says it fixes
 * anything. A release is worse than the young one by an advisory only where the record declares the
 * young one clear (a fixed release at or below it); otherwise the
 * comparison is unknown, and the young release waits.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { holdFactsOf } from "../tools/dependency-check-versions.js";
import { advisoryRanges, recordDeclaresClear } from "../live/osv-ranges.js";
import type { OsvVulnerability } from "../live/types.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, RECORD_PUBLISHED, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
const advOf = (r: Result) => (r.signals as Array<{ id: string; value: Record<string, unknown> }>).find((s) => s.id === "advisories")!;

/** One npm advisory on `fixpkg` with the given ranges (events) and enumerated versions. */
const npmRecord = (id: string, ranges: Array<Array<Record<string, string>>>, versions?: string[]): OsvVulnerability =>
  ({
    id,
    aliases: [],
    published: RECORD_PUBLISHED,
    summary: `fixpkg advisory ${id}`,
    database_specific: { severity: "HIGH" },
    affected: [{ package: { name: "fixpkg", ecosystem: "npm" }, ...(ranges.length > 0 ? { ranges: ranges.map((events) => ({ type: "SEMVER", events })) } : {}), ...(versions ? { versions } : {}) }],
  }) as unknown as OsvVulnerability;

/** 1.0.0 to 1.0.3 settled; 1.0.4 half a day old. */
function history(): void {
  net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "1.0.2": { at: daysAgo(200) }, "1.0.3": { at: daysAgo(100) }, "1.0.4": { at: daysAgo(0.5) } });
}

const UNFIXED = "whose record does not declare 1.0.4 clear (1.0.4 is only outside the releases it lists, which is not a fix anyone declared)";
const LET_THROUGH = ["proceed", "review"];

describe.each([
  { record: "a span closed by `last_affected`", osv: () => npmRecord("GHSA-unfx-0000-0001", [[{ introduced: "0" }, { last_affected: "1.0.3" }]]) },
  { record: "only an enumerated list of affected versions", osv: () => npmRecord("GHSA-unfx-0000-0001", [], ["1.0.0", "1.0.1", "1.0.2", "1.0.3"]) },
])("H1, H2, H4: an advisory with no fix on record, $record, affects every settled release", ({ osv }) => {
  beforeEach(() => {
    history();
    net.osv = [osv()];
    stubNet(net);
  });

  it.each(["1.0.4", "latest", "1.x", "^1.0.0"])("H1/H4, no `from`, asked as %s: wait, naming no release to write, and saying the advisory names no fixed release", async (to) => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to });
    expect(r.to).toBe("1.0.4");
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).value.hold_waived).toBeUndefined();
    expect(ageOf(r).evidence).toContain(`4 other releases of fixpkg on its line (1.x) or below it that are past the hold are not shown worse than 1.0.4, and none can be named in its place (an advisory affects 4 of them ${UNFIXED}), so the hold stands.`);
    expect(r.reason).not.toContain("Settled release to write instead");
    expect(r.reason).not.toContain("so it can be written instead");
    expect(r.reason).not.toContain("Pin exactly");
    if (to === "1.0.4" || to === "latest") expect(r.reason).toContain("None of the releases that hold 1.0.4 back can be named to write instead (release_age says why)");
  });

  it.each(["1.0.4", "latest", "1.x"])("H2/H4, `from` 1.0.3, asked as %s: wait, not let through as a security fix, and the hold says why", async (to) => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to });
    expect(r.to).toBe("1.0.4");
    // The advisories signal still counts the advisory as fixed by the change (1.0.3 has it, 1.0.4 does not): unchanged.
    expect(advOf(r).value.fixed_by_this_change).toEqual(["GHSA-unfx-0000-0001"]);
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(LET_THROUGH).not.toContain(r.verdict);
    expect(ageOf(r).evidence).not.toContain("a security fix is not held back");
    expect(ageOf(r).evidence).not.toContain("It fixes GHSA-unfx-0000-0001");
    expect(ageOf(r).evidence).toContain(
      "GHSA-unfx-0000-0001 affects 1.0.3 and not 1.0.4, but its record names no fixed release for 1.0.3: 1.0.4 is only outside the releases it lists, which is not a fix anyone declared, so it is not let through as one.",
    );
  });
});

describe("H3, H5: the fix the record names lets the young release through, as before", () => {
  it("H3: `fixed 1.0.4`: let through with no `from` (no settled safe release) and from 1.0.3 (a security fix)", async () => {
    history();
    net.osv = [advisory("GHSA-fixd-0000-0003", "npm", "fixpkg", "1.0.4", { severity: "HIGH" })];
    stubNet(net);
    const fresh = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.4" });
    expect(ageOf(fresh)).toMatchObject({ effect: "proceed", value: { hold_waived: "no_settled_safe_release" } });
    expect(ageOf(fresh).evidence).toContain(
      "but the record of GHSA-fixd-0000-0003 names it as a fixed release, and every other release on its line (1.x) or below it that is past the hold (4 of them) is affected by an advisory of fixpkg whose record declares 1.0.4 clear (1.0.4 lies past a fixed release it names)",
    );
    const upgrade = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" });
    expect(ageOf(upgrade).effect).toBe("proceed");
    expect(ageOf(upgrade).evidence).toContain("but the record of GHSA-fixd-0000-0003 names it as the fixed release for 1.0.3, and every other release");
    expect(ageOf(upgrade).evidence).toContain("a security fix is not held back.");
  });

  it("H5: PyPI, a record with both an enumerated list and a range fixed at the young release: the fix it names (PyPI lets nothing inside the hold through: it waits, saying so)", async () => {
    const at = (d: number) => [{ upload_time_iso_8601: daysAgo(d) }];
    net.pypi.fixpy = { releases: { "1.0.0": at(400), "1.0.1": at(300), "1.0.2": at(200), "1.0.3": at(100), "1.0.4": at(0.5) }, requires: { "1.0.0": [], "1.0.1": [], "1.0.2": [], "1.0.3": [], "1.0.4": [] } };
    net.osv = [
      {
        id: "PYSEC-2026-8005",
        aliases: [],
        published: RECORD_PUBLISHED,
        summary: "fixpy advisory",
        database_specific: { severity: "HIGH" },
        affected: [
          {
            package: { name: "fixpy", ecosystem: "PyPI" },
            ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "1.0.4" }] }],
            versions: ["1.0.0", "1.0.1", "1.0.2", "1.0.3"],
          },
        ],
      } as unknown as OsvVulnerability,
    ];
    stubNet(net);
    // Up to v3.1 both were let through (hold_waived; "a security fix is not held back"). Review 10, R10-1:
    // PyPI lets nothing inside the hold through; the answer still says the record names it as the fix.
    const fresh = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    expect(fresh.effect).toBe("wait");
    expect(fresh.evidence).toContain("The record of PYSEC-2026-8005 names it as a fixed release, and no settled release on its line or below it can take its place, but on PyPI");
    const upgrade = await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.3", to: "1.0.4" });
    expect(ageOf(upgrade).effect).toBe("wait");
    expect(ageOf(upgrade).evidence).toContain("The record of PYSEC-2026-8005 names it as the fixed release for 1.0.3");
    expect(ageOf(upgrade).evidence).not.toContain("a security fix is not held back");
  });
});

describe("H6: one advisory the record declares fixed, another with no fix: the declared one decides", () => {
  it("each settled release is worse, and the young release is let through", async () => {
    history();
    net.osv = [advisory("GHSA-fixd-0000-0006", "npm", "fixpkg", "1.0.4", { severity: "HIGH" }), npmRecord("GHSA-unfx-0000-0006", [[{ introduced: "0" }, { last_affected: "1.0.3" }]])];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.4" });
    expect(ageOf(r)).toMatchObject({ effect: "proceed", value: { hold_waived: "no_settled_safe_release" } });
    const from = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" });
    expect(ageOf(from).effect).toBe("proceed");
    // Only the declared fix is called one; the other is said for what it is.
    expect(ageOf(from).evidence).toContain("but the record of GHSA-fixd-0000-0006 names it as the fixed release for 1.0.3, and");
    expect(ageOf(from).evidence).not.toContain("GHSA-unfx-0000-0006");
  });
});

describe("H7: `from` is worse by what it holds, and its only advisory the young release is outside of has no fix on record", () => {
  it("wait: not let through as a security fix", async () => {
    // 1.0.3 (installed) exact-pins heldep 1.0.0 (a high advisory); GHSA-unfx affects 1.0.3 with no fix on record; 1.0.4 holds nothing.
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.3": { at: daysAgo(100), dependencies: { heldep: "1.0.0" } }, "1.0.4": { at: daysAgo(0.5) } });
    net.npm.heldep = npmDoc("heldep", { "1.0.0": { at: daysAgo(900) }, "1.0.1": { at: daysAgo(800) } });
    net.osv = [npmRecord("GHSA-unfx-0000-0007", [[{ introduced: "0" }, { last_affected: "1.0.3" }]]), advisory("GHSA-held-0000-0007", "npm", "heldep", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" });
    expect(advOf(r).value.fixed_by_this_change).toEqual(["GHSA-unfx-0000-0007"]);
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("releases younger than 3 days are held so a compromised publish can be caught and pulled first.");
    expect(ageOf(r).evidence).toContain("GHSA-unfx-0000-0007 affects 1.0.3 and not 1.0.4, but its record names no fixed release for 1.0.3");
  });
});

describe("H8: the young release is below where the advisory opens: nothing is declared of it", () => {
  // GHSA-late affects 1.1.0 and up (no fix on record); 1.0.5, half a day old, is below 1.1.0. A record written
  // when the first release was 1.1.0 says nothing of a 1.0.5 published later: a publish token can publish a low
  // version number and point `latest` at it, and with every settled release in that range it was let through.
  const install = (withClean: boolean) => {
    net.npm.fixpkg = npmDoc("fixpkg", { ...(withClean ? { "1.0.0": { at: daysAgo(400) } } : {}), "1.1.0": { at: daysAgo(300) }, "1.2.0": { at: daysAgo(200) }, "1.0.5": { at: daysAgo(0.5) } });
    net.osv = [npmRecord("GHSA-late-0000-0008", [[{ introduced: "1.1.0" }, { last_affected: "1.2.0" }]])];
    stubNet(net);
  };

  it("a clean settled release below it stands in", async () => {
    install(true);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.5" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("1.0.0 on 1.0.5's line (1.x), past the hold, has no advisory or affected dependency that 1.0.5 is known to be free of, so it can be written instead.");
  });

  it("with no clean one, the young release waits: being below the releases a record lists is no fix either", async () => {
    install(false);
    for (const to of ["1.0.5", "~1.0.0"]) {
      const r = await check({ ecosystem: "npm", package: "fixpkg", to });
      expect(r.verdict, to).toBe("wait");
      expect(ageOf(r).effect, to).toBe("wait");
      expect((ageOf(r).value as { hold_waived?: string }).hold_waived, to).toBeUndefined();
    }
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.5" });
    expect(ageOf(r).evidence).toContain("2 other releases of fixpkg on its line (1.x) or below it that are past the hold are not shown worse than 1.0.5");
    expect(ageOf(r).evidence).toContain("an advisory affects 2 of them whose record does not declare 1.0.5 clear (1.0.5 is only outside the releases it lists, which is not a fix anyone declared)");
  });

  it("the same with a fix on record ABOVE the young release: still nothing declared of it, and the words stay true", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.1.0": { at: daysAgo(300) }, "1.2.0": { at: daysAgo(200) }, "1.3.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } });
    net.osv = [npmRecord("GHSA-late-0000-0009", [[{ introduced: "1.1.0" }, { fixed: "1.3.0" }]])];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.5" });
    // 1.3.0 is settled, on its line and carries no advisory: it stands in.
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("1.3.0 on 1.0.5's line (1.x), past the hold, has no advisory or affected dependency that 1.0.5 is known to be free of, so it can be written instead.");
  });

  it("the facts: unknown above it, since a range that opens above the young release declares nothing", () => {
    const index = {
      ecosystem: "npm",
      name: "fixpkg",
      createdAt: null,
      releases: Object.fromEntries(
        [
          ["1.0.0", 400],
          ["1.1.0", 300],
          ["1.2.0", 200],
          ["1.0.5", 0.5],
        ].map(([v, d]) => [v, { version: v, publishedAt: daysAgo(d as number) }]),
      ),
    } as unknown as PackageReleaseIndex;
    const late = advisoryRanges(npmRecord("GHSA-late-0000-0008", [[{ introduced: "1.1.0" }, { last_affected: "1.2.0" }]]), "fixpkg", "npm")!;
    const unfixed = advisoryRanges(npmRecord("GHSA-unfx-0000-0008", [[{ introduced: "0" }, { last_affected: "1.0.0" }]]), "fixpkg", "npm")!;
    const facts = holdFactsOf({ ecosystem: "npm", index, advisories: [late, unfixed], judged: "1.0.5", from: "1.0.0", young: (v) => v === "1.0.5" })!;
    const of = (v: string) => facts.releases.find((x) => x.version === v);
    // Above it, in a range that opens above it: the record declares nothing of 1.0.5.
    expect(of("1.1.0")).toMatchObject({ worse: "unknown", worseUnknown: { range: false, unfixed: true, holdings: false } });
    expect(of("1.2.0")).toMatchObject({ worse: "unknown", worseUnknown: { range: false, unfixed: true, holdings: false } });
    // 1.0.0: affected by an advisory with no fix on record, which 1.0.5 is only outside of.
    expect(of("1.0.0")).toMatchObject({ worse: "unknown", worseUnknown: { range: false, unfixed: true, holdings: false } });
    // From 1.0.0, no record names 1.0.5 as its fix: no named fix (L1).
    expect(facts.namedFix).toEqual([]);
    const fixed = advisoryRanges(npmRecord("GHSA-fixd-0000-0008", [[{ introduced: "0" }, { fixed: "1.0.5" }]]), "fixpkg", "npm")!;
    expect(holdFactsOf({ ecosystem: "npm", index, advisories: [fixed], judged: "1.0.5", from: "1.0.0", young: (v) => v === "1.0.5" })!.namedFix).toEqual(["GHSA-fixd-0000-0008"]);
  });
});

describe("recordDeclaresClear: the target lies in a gap the record opens with a `fixed` event", () => {
  const ranges = (osv: OsvVulnerability) => advisoryRanges(osv, "fixpkg", "npm")!;
  const span = (...events: Array<Array<Record<string, string>>>) => ranges(npmRecord("GHSA-decl", events));
  const declares = (a: ReturnType<typeof ranges>, target: string) => recordDeclaresClear(a, target, "npm");

  it.each([
    ["fixed at the target", span([{ introduced: "0" }, { fixed: "1.0.4" }]), "1.0.4", true],
    ["fixed below the target", span([{ introduced: "0" }, { fixed: "1.0.3" }]), "1.0.4", true],
    ["fixed above the target (the target is still affected)", span([{ introduced: "0" }, { fixed: "1.0.6" }]), "1.0.4", false],
    ["last_affected below the target", span([{ introduced: "0" }, { last_affected: "1.0.3" }]), "1.0.4", false],
    ["an open span, the target above it (affected)", span([{ introduced: "1.0.0" }]), "1.0.4", false],
    ["an open span, the target below where it opens", span([{ introduced: "1.0.0" }]), "0.9.0", false],
    ["a span with a fix, the target below where it opens", span([{ introduced: "1.0.0" }, { fixed: "1.0.3" }]), "0.9.0", false],
    ["a span opening at the target (affected)", span([{ introduced: "1.0.4" }, { last_affected: "1.0.9" }]), "1.0.4", false],
    ["a bound nobody can read", span([{ introduced: "0" }, { last_affected: "unknown-NA" }]), "1.0.4", false],
    ["a fix with no introduced (presumed)", span([{ fixed: "1.0.3" }]), "1.0.4", false],
    // Review 6, W1: tokio RUSTSEC-2025-0023's shape, one introduced/fixed pair per long-term line.
    ["several pairs: the target is the first pair's fix", span([{ introduced: "0.2.5" }, { fixed: "1.38.2" }, { introduced: "1.39.0" }, { fixed: "1.42.1" }]), "1.38.2", true],
    ["several pairs: in the gap after the second", span([{ introduced: "0.2.5" }, { fixed: "1.38.2" }, { introduced: "1.39.0" }, { fixed: "1.42.1" }]), "1.42.5", true],
    ["several pairs: inside the second (affected)", span([{ introduced: "0.2.5" }, { fixed: "1.38.2" }, { introduced: "1.39.0" }, { fixed: "1.42.1" }]), "1.40.0", false],
    ["a gap after a fix, then a range closed by last_affected below the target", span([{ introduced: "0" }, { fixed: "1.0.3" }], [{ introduced: "1.0.5" }, { last_affected: "1.0.6" }]), "1.0.9", false],
    ["a range closed by last_affected, then a later fixed pair the target is past", span([{ introduced: "0" }, { last_affected: "1.5.0" }], [{ introduced: "2.0.0" }, { fixed: "2.1.1" }]), "2.1.1", true],
    ["overlapping: last_affected reaching past the fix", span([{ introduced: "0" }, { last_affected: "1.5.0" }], [{ introduced: "1.0.0" }, { fixed: "1.2.0" }]), "2.0.0", false],
    ["overlapping: the fix reaching past last_affected", span([{ introduced: "0" }, { fixed: "1.0.0" }], [{ introduced: "0.5.0" }, { last_affected: "0.8.0" }]), "2.0.0", true],
    // At one version a last_affected bound reaches it and a fixed event stops short of it: the affected releases end there, at no fix.
    ["a fixed event and a last_affected bound at one version", span([{ introduced: "0" }, { fixed: "1.0.3" }], [{ introduced: "1.0.0" }, { last_affected: "1.0.3" }]), "1.0.4", false],
  ] as const)("%s", (_name, a, target, want) => {
    expect(declares(a, target)).toBe(want);
  });

  it("an enumerated list only, a GIT range only, and a listed release between the fix and the target: nothing declared", () => {
    expect(declares(ranges(npmRecord("GHSA-list", [], ["1.0.0", "1.0.1", "1.0.2", "1.0.3"])), "1.0.4")).toBe(false);
    const git = {
      id: "GHSA-git",
      aliases: [],
      summary: "git only",
      affected: [{ package: { name: "fixpkg", ecosystem: "npm" }, ranges: [{ type: "GIT", repo: "https://example.com/r", events: [{ introduced: "0" }, { fixed: "abc123" }] }], versions: ["1.0.2"] }],
    } as unknown as OsvVulnerability;
    expect(declares(ranges(git), "1.0.4")).toBe(false);
    // A range fixed at 1.0.3, and 1.0.3.x... listed above it: the nearest end below the target is a listed release.
    expect(declares(ranges(npmRecord("GHSA-mix", [[{ introduced: "0" }, { fixed: "1.0.2" }]], ["1.0.3"])), "1.0.4")).toBe(false);
    expect(declares(ranges(npmRecord("GHSA-mix", [[{ introduced: "0" }, { fixed: "1.0.2" }]], ["1.0.1"])), "1.0.4")).toBe(true);
  });

  it("a property of the record and the target alone: the release compared with plays no part", () => {
    const two = ranges(npmRecord("GHSA-two", [[{ introduced: "1.0.0" }, { fixed: "1.0.3" }], [{ introduced: "2.0.0" }, { last_affected: "2.0.5" }]]));
    expect(declares(two, "1.5.0")).toBe(true);
    expect(declares(two, "2.1.0")).toBe(false);
  });
});
