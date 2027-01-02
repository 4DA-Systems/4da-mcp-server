// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-20, third independent review (of 893e357, the security-fix exception as first narrowed):
 * mutants of the new rule that no test killed, and what the answer says beside the rule.
 *
 * - Above an affected `from`, the smallest release named is a settled one where one exists, also
 *   when a younger release with a lower version (a backport) is safe.
 * - "Pin exactly X" is never said for an X inside the hold, under any verdict.
 * - With nothing settled to write, a young release passed over is not said to be one
 *   dependency_check holds.
 * - A line of prereleases with one past the hold is no brand-new line.
 * - A release the project's Python cannot install stands in only for one that cannot be installed either.
 * - A young release with no `from` is let through only when every release past the hold beside it is
 *   worse, and says so, with the age, in the reason (it read "No advisory or age concern found").
 *   Since review 4 the same ruling decides it with `from` (dependency-check-hold.ts).
 * - A constraint that also admits the installed release says that writing it installs nothing new
 *   (audit 2026-12-08, 14).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import type { Signal } from "../tools/dependency-check-signals.js";
import { checkRangeFacts } from "../tools/dependency-check-versions.js";
import { conciseItem } from "../tools/dependency-check-concise.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
type History = Array<[string, number]>;
type Span = { introduced: string; fixed?: string };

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

/** npm `fixpkg` with one advisory of the given spans. */
function npmPackage(history: History, spans: Span[]): void {
  net.npm.fixpkg = npmDoc("fixpkg", Object.fromEntries(history.map(([v, d]) => [v, { at: daysAgo(d) }])));
  net.osv = spans.length
    ? [
        advisory("GHSA-r3r3-npm1-aaaa", "npm", "fixpkg", null, {
          severity: "HIGH",
          extra: { affected: [{ package: { name: "fixpkg", ecosystem: "npm" }, ranges: spans.map((s) => ({ type: "SEMVER", events: [{ introduced: s.introduced }, ...(s.fixed ? [{ fixed: s.fixed }] : [])] })) }] } as never,
        }),
      ]
    : [];
  stubNet(net);
}
type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "fixpkg", ...item }] } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;

describe("a constraint's picks above an affected `from`", () => {
  it("the smallest release above `from` is the settled fix, not a younger backport below it", async () => {
    // 1.0.0 and 1.1.0 affected; fixed in 1.1.1 (100 days ago) and, a day ago, in the 1.0.1 backport.
    npmPackage(
      [
        ["1.0.0", 400],
        ["1.1.0", 300],
        ["1.1.1", 100],
        ["1.2.0", 50],
        ["1.0.1", 1],
      ],
      [
        { introduced: "0", fixed: "1.0.1" },
        { introduced: "1.1.0", fixed: "1.1.1" },
      ],
    );
    const r = await check({ from: "1.0.0", to: "<1.1.0 || >=1.1.1" });
    expect(r.range_check).toMatchObject({ smallest_safe_upgrade: "1.1.1", too_new: ["1.0.1"] });
    expect(r.reason).not.toContain("Pin exactly 1.0.1");
  });
});

describe('"Pin exactly" is never said for a release inside the hold', () => {
  it("under an avoid as under a wait: what the range installs is affected, and the only safe release above `from` is a day old", async () => {
    // 1.0.3 clean and settled (installed); 1.0.5 affected, 10 days old; 1.0.4, clean, published a day ago.
    // (The last one listed carries npm's `latest` tag: 1.0.5.)
    npmPackage(
      [
        ["1.0.0", 400],
        ["1.0.3", 100],
        ["1.0.4", 1],
        ["1.0.5", 10],
      ],
      [{ introduced: "1.0.5" }],
    );
    const r = await check({ from: "1.0.3", to: "1.x" });
    expect(r).toMatchObject({ to: "1.0.5" });
    expect(["avoid", "review"]).toContain(r.verdict);
    expect(r.range_check).toMatchObject({ smallest_safe_upgrade: "1.0.4", too_new: ["1.0.4"] });
    expect(r.reason).not.toContain("Pin exactly");
    expect((conciseItem(r as never) as Result).reason).not.toContain("Pin exactly");
  });
});

describe("a young release passed over", () => {
  it("with no `from` and nothing past the hold: not said to be one dependency_check holds (the direct check may waive the hold)", async () => {
    npmPackage(
      [
        ["1.0.0", 2.5],
        ["1.0.1", 1.5],
        ["1.0.2", 0.5],
      ],
      [],
    );
    const r = await check({ to: "1.x" });
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: "1.0.0", newest_safe_in_range: "1.0.2", too_new: ["1.0.0", "1.0.1", "1.0.2"] });
    expect(r.range_check.too_new_note).toContain("1.0.1 is safe but published under 3 days ago, inside the release hold, so not named");
    expect(r.range_check.too_new_note).not.toContain("dependency_check says wait for");
  });
});

describe("no settled safe release (the waiver's ground, review 4's one ruling)", () => {
  // 1.0.0 to 1.0.2 affected and old; the fix, 1.0.3, is half a day old: every older release on its line has an advisory.
  const fresh: History = [
    ["1.0.0", 400],
    ["1.0.1", 300],
    ["1.0.2", 100],
    ["1.0.3", 0.5],
  ];

  it("with no `from`: waived, and the reason says so with the age (it read \"No advisory or age concern found\")", async () => {
    npmPackage(fresh, [{ introduced: "0", fixed: "1.0.3" }]);
    const r = await check({ to: "1.0.3" });
    expect(r.verdict).toBe("proceed");
    expect(ageOf(r).value).toMatchObject({ hold_waived: "no_settled_safe_release" });
    for (const reason of [r.reason, (conciseItem(r as never) as Result).reason]) {
      expect(reason).toContain("but the record of GHSA-r3r3-npm1-aaaa names it as a fixed release, and every other release on its line (1.x) or below it that is past the hold (3 of them) is affected by an advisory of fixpkg whose record declares 1.0.3 clear (1.0.3 lies past a fixed release it names)");
      expect(reason).toContain("Tell the user this version is 0.5 days old");
      expect(reason).not.toContain("No advisory or age concern found");
    }
  });

  it("with `from` the affected release: let through as the security fix no settled release carries, not by the waiver", async () => {
    npmPackage(fresh, [{ introduced: "0", fixed: "1.0.3" }]);
    const r = await check({ from: "1.0.2", to: "1.0.3" });
    expect(r.verdict).toBe("proceed");
    expect((ageOf(r).value as Record<string, unknown>).hold_waived).toBeUndefined();
    expect(ageOf(r).evidence).toContain("a security fix is not held back");
  });

  it("a clean, settled release on another line below it stands in, with `from` and without (it was waived, and answered proceed for a release half a day old)", async () => {
    // 1.9.0 clean and old; 2.0.0 affected and old; 2.0.1, clean, half a day old.
    npmPackage(
      [
        ["1.9.0", 400],
        ["2.0.0", 100],
        ["2.0.1", 0.5],
      ],
      [{ introduced: "2.0.0", fixed: "2.0.1" }],
    );
    const r = await check({ from: "1.9.0", to: "2.0.1" });
    expect(ageOf(r).effect).toBe("wait");
    expect((ageOf(r).value as Record<string, unknown>).hold_waived).toBeUndefined();
    expect(["wait"]).toContain(r.verdict);
    expect(ageOf(r).evidence).toContain("1.9.0, the installed release, is past the hold");
    // Asked with no `from`, as a new dependency: up to review 4 the waiver read 2.x alone ("every release
    // of 2.x older than that has a known advisory") and let 2.0.1 through. 1.9.0, below it, stands in.
    const fresh2 = await check({ to: "2.0.1" });
    expect(fresh2.verdict).toBe("wait");
    expect((ageOf(fresh2).value as Record<string, unknown>).hold_waived).toBeUndefined();
    // 2.0.1 is the fix the record names, and 1.9.0 can take its place: held like any other release.
    expect(ageOf(fresh2).evidence).toContain("names it as a fixed release, but 1.9.0 on another line (1.x), below 2.0.1, past the hold, has no advisory or affected dependency that 2.0.1 is known to be free of: a fix that a settled release can stand in for is held like any other release");
    expect(fresh2.reason).toContain("Settled release to write instead: 1.9.0, on another line (1.x), below 2.0.1");
  });
});

describe("a constraint that also admits the installed release", () => {
  const history: History = [
    ["1.0.0", 400],
    ["1.0.1", 300],
    ["1.0.2", 100],
  ];

  it("says that writing it installs nothing new, names the advisory the installed release keeps, and the release to pin", async () => {
    npmPackage(history, [{ introduced: "0", fixed: "1.0.1" }]);
    const r = await check({ from: "1.0.0", to: "^1.0.0" });
    expect(r).toMatchObject({ to: "1.0.2", verdict: "proceed" });
    expect(r.reason).toContain(
      "^1.0.0 also admits 1.0.0, the installed release, which GHSA-r3r3-npm1-aaaa affects: a lockfile that holds 1.0.0 keeps it, so writing the range alone installs nothing new. To move off 1.0.0, pin 1.0.1 exactly or refresh the lockfile for fixpkg.",
    );
    expect((conciseItem(r as never) as Result).reason).toContain("also admits 1.0.0, the installed release");
  });

  it("says nothing where the constraint leaves the installed release out, where it is what the range installs, or with no `from`", async () => {
    npmPackage(history, [{ introduced: "0", fixed: "1.0.1" }]);
    expect((await check({ from: "1.0.0", to: "^1.0.1" })).reason).not.toContain("also admits");
    expect((await check({ from: "1.0.2", to: "^1.0.0" })).reason).not.toContain("also admits");
    expect((await check({ to: "^1.0.0" })).reason).not.toContain("also admits");
    expect((await check({ from: "1.0.0", to: "1.0.2" })).reason).not.toContain("also admits");
  });

  it("an installed release no advisory affects: said without one", async () => {
    npmPackage(history, []);
    const r = await check({ from: "1.0.0", to: "^1.0.0" });
    expect(r.reason).toContain("^1.0.0 also admits 1.0.0, the installed release: a lockfile that holds 1.0.0 keeps it");
  });
});

describe("the hold's facts: lines of prereleases, and releases the project's Python cannot install", () => {
  const indexOf = (vs: History) => ({ name: "fixture", releases: Object.fromEntries(vs.map(([version, d]) => [version, { version, publishedAt: daysAgo(d) }])) }) as unknown as PackageReleaseIndex;

  it("a line whose only releases are prereleases, one of them past the hold, has a release past the hold", () => {
    // PyPI: a series' line (`==2.0.*`) admits its prereleases, and with no final release they are its candidates.
    const index = indexOf([
      ["1.9.0", 400],
      ["2.0.0rc1", 30],
      ["2.0.0rc2", 0.5],
      ["3.0.0", 200],
    ]);
    const { holdFacts } = checkRangeFacts({ ecosystem: "PyPI", index, range: "==2.0.*", basis: "same_line", advisories: [], from: "1.9.0", judged: "2.0.0rc2", allowPrerelease: true, young: (v) => v === "2.0.0rc2" });
    // Established by the prerelease past the hold, which stands in (a prerelease for a prerelease).
    expect(holdFacts).toMatchObject({ lineEstablished: true });
    expect(holdFacts!.releases.find((r) => r.version === "2.0.0rc1")).toMatchObject({ onLine: true, settled: "yes", worse: "no" });
  });

  it("a settled release the project's Python cannot install is not in the pool for one it can install, and an examined affected one is not worse (unknown)", () => {
    const index = indexOf([
      ["2.0.0", 400],
      ["2.0.1", 300],
      ["2.0.2", 200],
      ["2.0.3", 100],
      ["2.0.4", 1],
    ]);
    // 2.0.2 does not support the project's Python (and so was never examined); 2.0.3 was examined and requires an affected release.
    const python = { unsupported: (v: string) => v === "2.0.2", note: () => "note" };
    const held = { unsafe: (v: string) => v === "2.0.2" || v === "2.0.3", notChecked: (v: string) => v === "2.0.2", note: "note" };
    const { holdFacts } = checkRangeFacts({ ecosystem: "npm", index, range: "2.x", basis: "same_line", advisories: [], from: "2.0.1", judged: "2.0.4", young: (v) => v === "2.0.4", python, held });
    expect(holdFacts!.releases.map((r) => r.version)).toEqual(["2.0.1", "2.0.3"]);
    // What it requires never makes it worse (v3; review 6, R6-1): it holds more than 2.0.4, and is unknown.
    expect(holdFacts!.releases.find((r) => r.version === "2.0.3")).toMatchObject({ settled: "yes", worse: "unknown", worseUnknown: { holdsMore: true } });
  });
});
