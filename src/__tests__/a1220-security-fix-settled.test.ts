// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-19, F6: the security-fix exception to the release-age hold.
 *
 * Up to 6.7.2 a release inside the 3-day hold was let through whenever it fixed any advisory
 * affecting `from`: `{npm, next, from 14.1.0, to 16.5.3}` answered proceed 1.7 days after 16.5.3 was
 * published, "a security fix is not held back", while 16.5.2, past the hold, fixes the same
 * advisories. Most upgrades of an old popular package leave a version some advisory affects, so a
 * release published an hour ago passed the hold for most of them, and with a constraint the picks
 * above an affected `from` were not held at all (a release half a day old named `newest`, with no
 * `too_new`).
 *
 * The rule now: a young release that fixes an advisory affecting `from` is not held back only when
 * it is shown that no release past the hold above `from` (on its line, or in the range asked for)
 * is free of known advisories. Where one is, the answer is `wait` and names it. Where that was not
 * shown, the hold stands. On a line with no release past the hold at all (a new major published an
 * hour ago), a settled release on another line stands in: such a release "fixed" every advisory of
 * the lines before it for everyone upgrading from them, `latest` included. And the exception is for
 * an upgrade: a young release below `from` is held.
 *
 * One table over the four registries, as a1201-picks-obey-hold.test.ts.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import { releaseAgeSignal, type HoldWaiver, type Signal } from "../tools/dependency-check-signals.js";
import { settledFixOf, type SettledFix } from "../tools/dependency-check-reason.js";
import { checkRangeFacts, type HoldFacts, type RangeCheck } from "../tools/dependency-check-versions.js";
import { conciseItem } from "../tools/dependency-check-concise.js";
import type { Resolved } from "../tools/dependency-check-items.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const clearsAt = (age: number) => new Date(Date.parse(daysAgo(age)) + 3 * 86_400_000).toISOString();

type Eco = "npm" | "crates.io" | "PyPI" | "Go";
type History = Array<[string, number]>;
/** One advisory range: affected from `introduced` up to `fixed`. */
type Span = { introduced: string; fixed: string };

/** `v`: a release as the registry names it. `pin`: that release written as an exact pin. `line`: the line of 1.0.x as the answer names it. */
const CASES: Array<{ eco: Eco; pkg: string; range: string; line: string; id: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "fixpkg", range: "1.x", line: "1.x", id: "GHSA-f6f6-npm1-aaaa", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "fixcrate", range: "1", line: "1.x", id: "RUSTSEC-2026-9106", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "fixpy", range: ">=1.0,<1.1", line: "==1.0.*", id: "PYSEC-2026-9106", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/fixmod", range: "v1", line: "v1", id: "GO-2026-9106", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];

/** The same history on every registry, with one advisory of the given spans on each package. */
function install(net: Net, history: History, spans: Span[]) {
  net.npm.fixpkg = npmDoc("fixpkg", Object.fromEntries(history.map(([v, d]) => [v, { at: daysAgo(d) }])));
  net.crates.fixcrate = {
    versions: [...history].reverse().map(([num, d]) => ({ num, created_at: daysAgo(d) })),
    sparse: history.map(([vers]) => ({ name: "fixcrate", vers, deps: [], cksum: "0", features: {}, yanked: false })),
  };
  net.pypi.fixpy = {
    releases: Object.fromEntries(history.map(([v, d]) => [v, [{ upload_time_iso_8601: daysAgo(d) }]])),
    requires: Object.fromEntries(history.map(([v]) => [v, []])),
  };
  net.go["example.com/fixmod"] = {
    info: Object.fromEntries(history.map(([v, d]) => [`v${v}`, daysAgo(d)])),
    mods: { "*": "module example.com/fixmod\n\ngo 1.21\n" },
  };
  net.osv = CASES.map((c) =>
    advisory(c.id, c.eco, c.pkg, null, {
      severity: "HIGH",
      extra: {
        affected: [
          {
            package: { name: c.pkg, ecosystem: c.eco },
            ranges: spans.map((s) => ({ type: c.eco === "PyPI" ? "ECOSYSTEM" : "SEMVER", events: [{ introduced: s.introduced }, { fixed: s.fixed }] })),
          },
        ],
      } as never,
    }),
  );
}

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
  (executeDependencyCheck(noDb, { items } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW }) as unknown as Promise<{ results: Result[]; summary: string }>);
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;

/** 1.0.0 affected; 1.0.1 to 1.0.3 clean and past the hold; 1.0.4 and 1.0.5 clean inside it. */
const SETTLED_FIX: History = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 100],
  ["1.0.3", 5],
  ["1.0.4", 1.7],
  ["1.0.5", 0.5],
];

/** 1.0.0 clean and old; 1.0.1 to 1.0.3 affected; the fix, 1.0.4, and 1.0.5 are inside the hold. */
const YOUNG_FIX: History = SETTLED_FIX;
const YOUNG_FIX_SPANS: Span[] = [{ introduced: "1.0.1", fixed: "1.0.4" }];

describe.each(CASES)("$eco: a young release that fixes an advisory affecting `from`", ({ eco, pkg, range, line, id, v, pin }) => {
  describe("a release past the hold carries the same fix", () => {
    beforeEach(() => {
      install(net, SETTLED_FIX, [{ introduced: "0", fixed: "1.0.1" }]);
      stubNet(net);
    });

    it("the exact version is held: wait, and the settled release to write is named", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.5") }])).results;
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
      const age = ageOf(r);
      expect(age.effect).toBe("wait");
      expect(age.evidence).toContain(`under the 3-day hold. It fixes ${id} affecting ${v("1.0.0")}, and so does ${v("1.0.3")} on its line (${line}), which is past the hold with no known advisory`);
      expect(age.evidence).toContain("a fix that a settled release already carries is held like any other release");
      expect(age.evidence).toContain(`It clears the hold at ${clearsAt(0.5)}`);
      expect(age.evidence).not.toContain("is not held back");
      expect(age.value).toMatchObject({ days: 0.5, hold_clears_at: clearsAt(0.5) });
      expect(r.reason).toContain(`Settled release to write instead: ${v("1.0.3")}`);
      expect(r.range_check).toMatchObject({ newest_safe_in_range: v("1.0.3"), smallest_safe_upgrade: v("1.0.1"), too_new: [v("1.0.4"), v("1.0.5")] });
    });

    it("the concise answer says wait and names the settled release as safe.newest", async () => {
      const out = await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.5") }]);
      const c = conciseItem(out.results[0] as never) as Record<string, any>;
      expect(c.verdict).toBe("wait");
      expect(c.safe).toMatchObject({ newest: v("1.0.3") });
    });

    it("the settled release it names is not held: proceed, with the same `from`", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.3") }])).results;
      expect(r.verdict).toBe("proceed");
    });

    it("a constraint names settled fixes only, and what it installs is held", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: range }])).results;
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
      expect(r.range_check).toMatchObject({ smallest_safe_upgrade: v("1.0.1"), newest_safe_in_range: v("1.0.3"), too_new: [v("1.0.4"), v("1.0.5")] });
      expect(r.reason).toContain("inside the release hold (dependency_check says wait for them), so not named");
      expect(r.reason).toContain(`Pin exactly ${v("1.0.1")}; the range as written resolves to ${v("1.0.5")} (wait).`);
      expect(ageOf(r).evidence).toContain(`and so does ${v("1.0.3")} in ${range}, which is past the hold`);
    });

    it("without `from` nothing changed: the young exact version is wait and names the settled release", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, to: pin("1.0.5") }])).results;
      expect(r.verdict).toBe("wait");
      expect(ageOf(r).evidence).toContain("releases younger than 3 days are held so a compromised publish can be caught and pulled first");
      expect(r.reason).toContain(`Settled release to write instead: ${v("1.0.3")}`);
    });
  });

  describe("no release past the hold above `from` carries the fix", () => {
    beforeEach(() => {
      install(net, YOUNG_FIX, YOUNG_FIX_SPANS);
      stubNet(net);
    });

    // 1.0.0, clean and past the hold, is on the line: the hold waiver ("every older release has an
    // advisory") does not apply, so this proceed is the security-fix exception and nothing else.
    it.each(["1.0.4", "1.0.5"])("the exact fix %s is not held back, and the answer says why", async (to) => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin(to) }])).results;
      expect(r).toMatchObject({ to: v(to), verdict: "proceed" });
      const age = ageOf(r);
      expect(age.effect).toBe("proceed");
      expect(age.evidence).toContain(`under the 3-day hold, but it fixes ${id} affecting ${v("1.0.3")}, and no release on its line (${line}) past the hold above ${v("1.0.3")} is free of known advisories; a security fix is not held back.`);
      expect((age.value as Record<string, unknown>).hold_waived).toBeUndefined();
      expect(r.reason).toContain("a security fix is not held back");
    });

    it("a constraint keeps the young fix as its picks above `from`, and says they are inside the hold", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: range }])).results;
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "proceed" });
      // The newest pick is not 1.0.0, a settled release below `from`: that would be a downgrade.
      expect(r.range_check).toMatchObject({ smallest_safe_upgrade: v("1.0.4"), newest_safe_in_range: v("1.0.5"), smallest_safe_in_range: v("1.0.0"), too_new: [v("1.0.4"), v("1.0.5")] });
      expect(r.range_check.too_new_note).toContain(`${v("1.0.4")}, ${v("1.0.5")} are named because no settled safe release can take their place`);
      expect(r.range_check.too_new_note).toContain("says wait unless holding it back leaves only releases with a known advisory to write");
      expect(r.range_check.too_new_note).not.toContain("dependency_check says wait for");
      expect(ageOf(r).evidence).toContain(`no release in ${range} past the hold above ${v("1.0.3")} is free of known advisories; a security fix is not held back.`);
    });

    it("from the clean old release nothing is fixed, so the young release is held like any other", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.5") }])).results;
      expect(r.verdict).toBe("wait");
      expect(ageOf(r).evidence).toContain("releases younger than 3 days are held");
    });
  });

  it("a fresh backport below a settled fix on the same line is held, and the settled fix is named", async () => {
    if (eco === "PyPI") return; // PyPI lines are X.Y series: 1.1.x is another line there (below).
    // 1.0.0 and 1.1.0 affected; fixed in 1.1.1 (100 days ago) and, a day ago, in the 1.0.1 backport.
    install(
      net,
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
    stubNet(net);
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.1") }])).results;
    expect(r).toMatchObject({ to: v("1.0.1"), verdict: "wait" });
    expect(ageOf(r).evidence).toContain(`and so does ${v("1.2.0")} on its line (${line})`);
    expect(r.reason).toContain(`Settled release to write instead: ${v("1.2.0")}`);
  });
});

describe.each(CASES)("$eco: the release a constraint answer says to pin", ({ eco, pkg, range, v, pin }) => {
  beforeEach(() => {
    install(net, SETTLED_FIX, [{ introduced: "0", fixed: "1.0.1" }]);
    stubNet(net);
  });

  // `from` is the newest settled release, clean: above it only 1.0.4 and 1.0.5 exist, both inside the hold.
  it("is never one inside the hold: with nothing settled above `from`, none is said to be pinned", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: range }])).results;
    expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
    expect(r.range_check).toMatchObject({ smallest_safe_upgrade: v("1.0.4"), too_new: [v("1.0.4"), v("1.0.5")] });
    expect(r.reason).not.toContain("Pin exactly");
    expect(r.reason).toContain(`${v("1.0.4")} is named because no settled safe release can take its place`);
    // What it would have said to pin is held by a direct check.
    const [alone] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.4") }])).results;
    expect(alone.verdict).toBe("wait");
  });

  it("a settled release above `from` is still the one to pin", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.1"), to: range }])).results;
    expect(r.reason).toContain(`Pin exactly ${v("1.0.2")}; the range as written resolves to ${v("1.0.5")} (wait).`);
  });
});

/** `major`: the first release of a new line, as each registry numbers one (Go majors of 2 and up are other modules: v0 to v1 there). */
const NEW_LINE: Array<{ eco: Eco; pkg: string; old: string; fixedOld: string; young: string; line: string; range: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "fixpkg", old: "1.0.0", fixedOld: "1.0.1", young: "2.0.0", line: "2.x", range: "2.x", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "fixcrate", old: "1.0.0", fixedOld: "1.0.1", young: "2.0.0", line: "2.x", range: "2", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "fixpy", old: "1.0.0", fixedOld: "1.0.1", young: "1.1.0", line: "==1.1.*", range: "==1.1.*", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/fixmod", old: "0.9.0", fixedOld: "0.9.1", young: "1.0.0", line: "v1", range: "v1", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];

describe.each(NEW_LINE)("$eco: the first release of a new line, hours old", ({ eco, pkg, old, fixedOld, young, range, v, pin }) => {
  describe("a settled release on the line before it carries the fix", () => {
    beforeEach(() => {
      install(
        net,
        [
          [old, 400],
          [fixedOld, 300],
          [young, 0.5],
        ],
        [{ introduced: "0", fixed: fixedOld }],
      );
      stubNet(net);
    });

    it.each(["exact", "latest", "constraint"])("asked as %s: held, never let through as the line's own fix", async (kind) => {
      const to = kind === "exact" ? pin(young) : kind === "latest" ? "latest" : range;
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v(old), to }])).results;
      expect(r).toMatchObject({ to: v(young), verdict: "wait" });
      const age = ageOf(r);
      expect(age.effect).toBe("wait");
      expect(age.evidence).not.toContain("is not held back");
      expect(age.evidence).toContain(`It clears the hold at ${clearsAt(0.5)}`);
      if (eco === "Go") {
        // The Go proxy's list has no dates, and only the releases a call names are dated: the older release is not known to be past the hold.
        expect(age.evidence).toContain(`but it was not shown that no release past the hold carries the same fix (no publish date was read for 1 release of ${pkg} between ${v(old)} and ${v(young)} that no advisory is known to affect), so the hold stands.`);
      } else if (kind === "constraint" && (eco === "crates.io" || eco === "PyPI")) {
        // A constraint's answer examines what the releases in the range require, not those of other lines: not settled, so held.
        expect(age.evidence).toContain(
          `(1 release of ${pkg} between ${v(old)} and ${v(young)} is past the hold with no advisory known to affect it, and whether it carries the fix was not settled: an advisory's range cannot decide it, or what it holds or requires was not examined), so the hold stands.`,
        );
      } else {
        expect(age.evidence).toContain(`and so does ${v(fixedOld)}, which is past the hold with no known advisory, on the way from ${v(old)} to ${v(young)}: a fix that a settled release already carries is held like any other release`);
      }
    });

    it("the settled release on the line before it is not held", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v(old), to: pin(fixedOld) }])).results;
      expect(r.verdict).toBe("proceed");
    });
  });

  it("the new line is the only place the fix exists: not held back", async () => {
    // Every release of the old line is affected; the fix is the new line's first release.
    install(
      net,
      [
        [old, 400],
        [fixedOld, 300],
        [young, 0.5],
      ],
      [{ introduced: "0", fixed: young }],
    );
    stubNet(net);
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v(old), to: pin(young) }])).results;
    // A new major is a review of its own (upgrade_type); on PyPI the new line is a minor. The age is what is asked here.
    expect(r).toMatchObject({ to: v(young), verdict: eco === "PyPI" ? "proceed" : "review" });
    const age = ageOf(r);
    expect(age.effect).toBe("proceed");
    expect(age.evidence).toContain(`affecting ${v(old)}, and no release of ${pkg} past the hold above ${v(old)} is free of known advisories; a security fix is not held back.`);
  });
});

describe.each(CASES)("$eco: a young release below `from`", ({ eco, pkg, v, pin }) => {
  it("is held although it is clear of an advisory that affects `from`: the exception is for an upgrade", async () => {
    // 1.0.0 to 1.0.3 clean and old; 1.0.5 affected (introduced there); 1.0.4, clean, was published half a day ago.
    install(
      net,
      [
        ["1.0.0", 400],
        ["1.0.3", 100],
        ["1.0.5", 50],
        ["1.0.4", 0.5],
      ],
      [{ introduced: "1.0.5", fixed: "1.0.6" }],
    );
    stubNet(net);
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.5"), to: pin("1.0.4") }])).results;
    expect(r.verdict).not.toBe("proceed");
    expect(r.verdict).not.toBe("review");
    const age = ageOf(r);
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(`but it was not shown that no release past the hold carries the same fix (${v("1.0.4")} is not an upgrade from ${v("1.0.5")}), so the hold stands.`);
  });
});

it("a young release passed over where no settled one can be written is not said to be one dependency_check holds", async () => {
  // 1.0.1 to 1.0.3 affected; the fix 1.0.4 and two later releases are all inside the hold. Above
  // 1.0.3 the picks are 1.0.4 (smallest) and 1.0.6 (newest); 1.0.5 is neither, and a direct check
  // of it with this `from` does not hold it back either.
  install(net, [...SETTLED_FIX, ["1.0.6", 0.2]], YOUNG_FIX_SPANS);
  stubNet(net);
  const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.x" }])).results;
  expect(r.range_check).toMatchObject({ smallest_safe_upgrade: "1.0.4", newest_safe_in_range: "1.0.6", too_new: ["1.0.4", "1.0.5", "1.0.6"] });
  expect(r.range_check.too_new_note).toContain("1.0.5 is safe but published under 3 days ago, inside the release hold, so not named");
  expect(r.range_check.too_new_note).not.toContain("dependency_check says wait for");
  const [alone] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.5" }])).results;
  expect(alone.verdict).toBe("proceed");
  // With a settled fix above `from`, the same release is passed over for it, and a direct check holds it.
  install(net, [...SETTLED_FIX, ["1.0.6", 0.2]], [{ introduced: "0", fixed: "1.0.1" }]);
  const [held] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.x" }])).results;
  expect(held.range_check.too_new_note).toContain("1.0.4, 1.0.5, 1.0.6 are safe but published under 3 days ago, inside the release hold (dependency_check says wait for them), so not named");
});

it("PyPI: a settled fix on another X.Y series is not on the young fix's line, so the young fix is not held back", async () => {
  install(
    net,
    [
      ["1.0.0", 400],
      ["1.1.0", 300],
      ["1.1.1", 100],
      ["1.0.1", 1],
    ],
    [
      { introduced: "0", fixed: "1.0.1" },
      { introduced: "1.1.0", fixed: "1.1.1" },
    ],
  );
  stubNet(net);
  const [r] = (await check([{ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.1" }])).results;
  expect(r.verdict).toBe("proceed");
  expect(ageOf(r).evidence).toContain("no release on its line (==1.0.*) past the hold above 1.0.0 is free of known advisories; a security fix is not held back.");
});

// ---------------------------------------------------------------------------------------------
// The signal alone: what each state of the settled-fix fact answers.
// ---------------------------------------------------------------------------------------------

describe("releaseAgeSignal: the exception needs it shown that no settled release carries the fix", () => {
  const item = { ecosystem: "npm" as const, package: "fixture", from: "3.0.0", to: "3.1.0" };
  const release = (age: number): ReleaseRecord => ({ version: "3.1.0", publishedAt: daysAgo(age) }) as ReleaseRecord;
  const fixes: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: ["GHSA-high-0000-0021"] }, evidence: "none", effect: "proceed" };
  const nothingFixed: Signal = { ...fixes, value: { affecting_to: [], fixed_by_this_change: [] } };
  const none: SettledFix = { has: "none", where: "on its line (3.x)" };
  const settled: SettledFix = { has: "settled", version: "3.0.9", where: "on its line (3.x)" };
  const unread: SettledFix = { has: "unread", why: "what 4 releases past the hold on its line (3.x) hold or require was not examined" };
  const age = (advisories: Signal, fix?: SettledFix, waiver?: HoldWaiver, days = 1) => releaseAgeSignal(item, release(days), advisories, NOW, waiver, null, null, fix);

  it("none: proceed", () => {
    const s = age(fixes, none);
    expect(s.effect).toBe("proceed");
    expect(s.evidence).toBe(
      `3.1.0 was published 1 day ago (${daysAgo(1)}), under the 3-day hold, but it fixes GHSA-high-0000-0021 affecting 3.0.0, and no release on its line (3.x) past the hold above 3.0.0 is free of known advisories; a security fix is not held back.`,
    );
  });

  it("settled: wait, naming the release that carries the fix", () => {
    const s = age(fixes, settled);
    expect(s.effect).toBe("wait");
    expect(s.evidence).toContain("It fixes GHSA-high-0000-0021 affecting 3.0.0, and so does 3.0.9 on its line (3.x), which is past the hold with no known advisory");
    expect(s.value).toEqual({ days: 1, published_at: daysAgo(1), hold_clears_at: clearsAt(1) });
  });

  it("unread: wait, saying what was not shown", () => {
    const s = age(fixes, unread);
    expect(s.effect).toBe("wait");
    expect(s.evidence).toContain("but it was not shown that no release past the hold carries the same fix (what 4 releases past the hold on its line (3.x) hold or require was not examined), so the hold stands.");
    expect(s.evidence).toContain(`It clears the hold at ${clearsAt(1)}`);
  });

  it("a caller that passes nothing gets the hold, never the exception", () => {
    const s = age(fixes);
    expect(s.effect).toBe("wait");
    expect(s.evidence).toContain("(the other releases were not compared), so the hold stands.");
  });

  it("nothing fixed: the settled-fix fact changes nothing", () => {
    for (const fix of [none, settled, unread, undefined]) {
      const s = age(nothingFixed, fix);
      expect(s.effect).toBe("wait");
      expect(s.evidence).toContain("releases younger than 3 days are held so a compromised publish can be caught and pulled first");
    }
  });

  it("names at most three of the advisories fixed, and counts the rest", () => {
    const many: Signal = { ...fixes, value: { affecting_to: [], fixed_by_this_change: ["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d", "GHSA-e"] } };
    expect(age(many, none).evidence).toContain("but it fixes GHSA-a, GHSA-b, GHSA-c and 2 more affecting 3.0.0, and no release");
    expect(age(many, settled).evidence).toContain("It fixes GHSA-a, GHSA-b, GHSA-c and 2 more affecting 3.0.0, and so does 3.0.9");
    const four: Signal = { ...fixes, value: { affecting_to: [], fixed_by_this_change: ["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d"] } };
    expect(age(four, none).evidence).toContain("but it fixes GHSA-a, GHSA-b, GHSA-c and 1 more affecting 3.0.0, and no release");
    const three: Signal = { ...fixes, value: { affecting_to: [], fixed_by_this_change: ["GHSA-a", "GHSA-b", "GHSA-c"] } };
    expect(age(three, none).evidence).toContain("but it fixes GHSA-a, GHSA-b, GHSA-c affecting 3.0.0, and no release");
  });

  it("a release past the hold is proceed whatever the fact says", () => {
    for (const fix of [none, settled, unread, undefined]) expect(age(fixes, fix, undefined, 3.5).effect).toBe("proceed");
  });

  it("the hold waiver still answers where the exception is not shown (every older release has an advisory)", () => {
    const waiver: HoldWaiver = { line: "3.x", olderVulnerable: 4 };
    const s = age(fixes, unread, waiver);
    expect(s.effect).toBe("proceed");
    expect(s.value).toMatchObject({ hold_waived: "no_settled_safe_release" });
  });
});

// ---------------------------------------------------------------------------------------------
// The fact itself, from what the range check found.
// ---------------------------------------------------------------------------------------------

describe("settledFixOf: what the range check shows of a settled release with the fix", () => {
  const rc = (over: Partial<RangeCheck> = {}): RangeCheck => ({
    range: "3.x",
    basis: "same_line",
    releases_in_range: 5,
    vulnerable_in_range: 2,
    smallest_safe_in_range: "3.0.8",
    newest_safe_in_range: "3.0.9",
    safe_versions: ["3.0.8", "3.0.9", "3.1.0"],
    too_new: ["3.1.0"],
    ...over,
  });
  /** An established line with nothing in doubt and nothing on other lines. */
  const facts = (over: Partial<HoldFacts> = {}): HoldFacts => ({
    settledInRange: true,
    settledNotExamined: 0,
    undecidedInRange: 0,
    outsideBelow: 0,
    settledClearBelow: null,
    unsureBelow: 0,
    settledClearAbove: null,
    unsureAbove: 0,
    ...over,
  });
  const item = (over: Partial<Resolved> = {}): Resolved => ({ ecosystem: "npm", package: "fixture", from: "3.0.0", to: "3.1.0", rangeCheck: rc(), holdFacts: facts(), ...over }) as Resolved;
  /** The range check names no settled release above `from`: `to` itself is its newest safe one. */
  const noneNamed = (over: Partial<HoldFacts> = {}, more: Partial<Resolved> = {}) => item({ rangeCheck: rc({ newest_safe_in_range: "3.1.0" }), holdFacts: facts(over), ...more });
  const LINE = "on its line (3.x)";

  it("a settled safe release above `from`: settled, with where it was found", () => {
    expect(settledFixOf(item())).toEqual({ has: "settled", version: "3.0.9", where: LINE });
    expect(settledFixOf(item({ rangeCheck: rc({ basis: "requested", range: "^3.0.0" }) }))).toEqual({ has: "settled", version: "3.0.9", where: "in ^3.0.0" });
  });

  it("on a line with releases past the hold, the newest safe release is `to` itself, is young, or is not above `from`: none", () => {
    expect(settledFixOf(noneNamed())).toEqual({ has: "none", where: LINE });
    expect(settledFixOf(item({ rangeCheck: rc({ newest_safe_in_range: "3.0.9", too_new: ["3.0.9", "3.1.0"] }) }))).toEqual({ has: "none", where: LINE });
    expect(settledFixOf(item({ from: "3.0.9" }))).toEqual({ has: "none", where: LINE });
    expect(settledFixOf(item({ rangeCheck: rc({ newest_safe_in_range: null, smallest_safe_in_range: null }) }))).toEqual({ has: "none", where: LINE });
  });

  it("a settled clear release on another line ABOVE `to` does not stand in on an established line (a long-term-support line's own fresh fix)", () => {
    expect(settledFixOf(noneNamed({ settledClearAbove: "4.2.0", unsureAbove: 3 }))).toEqual({ has: "none", where: LINE });
  });

  it("a settled clear release on another line BETWEEN `from` and `to` stands in, whatever `to`'s line holds", () => {
    const between = { has: "settled", version: "2.9.4", where: LINE, elsewhere: "between" };
    expect(settledFixOf(noneNamed({ outsideBelow: 4, settledClearBelow: "2.9.4" }, { from: "2.0.0" }))).toEqual(between);
    // Also on a line with no release past the hold: the one on the way is the one named.
    expect(settledFixOf(noneNamed({ settledInRange: false, outsideBelow: 4, settledClearBelow: "2.9.4", settledClearAbove: "4.2.0" }, { from: "2.0.0" }))).toEqual(between);
  });

  it("with other lines on the way and none of their releases clear: none, and the words say both places", () => {
    expect(settledFixOf(noneNamed({ outsideBelow: 4 }, { from: "2.0.0" }))).toEqual({ has: "none", where: "on its line (3.x), or between 2.0.0 and 3.1.0 on another line," });
  });

  it("on a line with no release past the hold, a settled clear release anywhere above `from` stands in", () => {
    expect(settledFixOf(noneNamed({ settledInRange: false, settledClearAbove: "4.2.0" }))).toEqual({ has: "settled", version: "4.2.0", where: LINE, elsewhere: "new-line" });
  });

  it("on a line with no release past the hold and none clear anywhere: none, said of the whole package", () => {
    expect(settledFixOf(noneNamed({ settledInRange: false }))).toEqual({ has: "none", where: "of fixture" });
  });

  it("a release that may stand in (an advisory's range cannot decide it): unread, in the range, between, and above a new line", () => {
    expect(settledFixOf(noneNamed({ undecidedInRange: 2 }))).toEqual({ has: "unread", why: "the published ranges of fixture's advisories cannot decide 2 releases past the hold on its line (3.x)" });
    expect(settledFixOf(noneNamed({ outsideBelow: 3, unsureBelow: 1 }, { from: "2.0.0" }))).toEqual({
      has: "unread",
      why: "1 release of fixture between 2.0.0 and 3.1.0 is past the hold with no advisory known to affect it, and whether it carries the fix was not settled: an advisory's range cannot decide it, or what it holds or requires was not examined",
    });
    expect(settledFixOf(noneNamed({ settledInRange: false, unsureAbove: 2 }))).toEqual({
      has: "unread",
      why: "2 releases of fixture above 3.1.0 are past the hold with no advisory known to affect them, and whether one of them carries the fix was not settled: an advisory's range cannot decide them, or what they hold or require was not examined",
    });
    // Above `to`, an established line does not ask.
    expect(settledFixOf(noneNamed({ unsureAbove: 2 }))).toEqual({ has: "none", where: LINE });
  });

  it("Go: a release that may stand in is one with no date read", () => {
    const go = { ecosystem: "Go", package: "example.com/m", from: "v0.9.0", to: "v1.0.0" } as const;
    expect(settledFixOf(noneNamed({ settledInRange: false, outsideBelow: 2, unsureBelow: 2 }, { ...go, rangeCheck: rc({ range: "v1", newest_safe_in_range: "v1.0.0" }) }))).toEqual({
      has: "unread",
      why: "no publish date was read for 2 releases of example.com/m between v0.9.0 and v1.0.0 that no advisory is known to affect",
    });
  });

  it("`to` at or below `from`, or no `from`: unread (the exception is for an upgrade)", () => {
    expect(settledFixOf(item({ from: "3.2.0" }))).toEqual({ has: "unread", why: "3.1.0 is not an upgrade from 3.2.0" });
    expect(settledFixOf(item({ from: "3.1.0" }))).toEqual({ has: "unread", why: "3.1.0 is not an upgrade from 3.1.0" });
    expect(settledFixOf(item({ from: undefined }))).toEqual({ has: "unread", why: "3.1.0 is not an upgrade from the installed version" });
  });

  it("no range check, or none of its facts: unread", () => {
    const notCompared = { has: "unread", why: "the other releases of fixture could not be compared" };
    expect(settledFixOf(item({ rangeCheck: undefined }))).toEqual(notCompared);
    expect(settledFixOf(item({ holdFacts: null }))).toEqual(notCompared);
    expect(settledFixOf(item({ holdFacts: undefined }))).toEqual(notCompared);
  });

  it("an incomplete advisory list vouches for no settled release: unread", () => {
    const incomplete = { has: "unread", why: "OSV.dev's advisory list for fixture is incomplete" };
    const gap = { listGap: { ids: ["GHSA-x"], versions: ["3.0.9"] } } as never as Partial<Resolved>;
    expect(settledFixOf(item(gap))).toEqual(incomplete);
    expect(settledFixOf(item({ batchUnread: "HTTP 503" } as never))).toEqual(incomplete);
    expect(settledFixOf(noneNamed({ outsideBelow: 4, settledClearBelow: "2.9.4" }, { from: "2.0.0", ...gap }))).toEqual(incomplete);
    expect(settledFixOf(noneNamed({ settledInRange: false, settledClearAbove: "4.2.0" }, gap))).toEqual(incomplete);
    // With none named safe on that list either, none is: the gap cannot add a safe release.
    expect(settledFixOf(noneNamed({}, gap))).toEqual({ has: "none", where: LINE });
  });

  it("the newest safe release above `from` is one whose age was not judged: unread", () => {
    expect(settledFixOf(item({ rangeCheck: rc({ age_unread: ["3.0.9"] }) }))).toEqual({ has: "unread", why: "the age of 3.0.9 on its line (3.x) was not judged" });
    // At or below `from` it is no release to write, judged or not.
    expect(settledFixOf(item({ from: "3.0.9", rangeCheck: rc({ age_unread: ["3.0.9"] }) }))).toEqual({ has: "none", where: LINE });
  });

  it("settled releases above `from` that were never examined: unread, with the count", () => {
    expect(settledFixOf(noneNamed({ settledNotExamined: 1 }))).toEqual({ has: "unread", why: "what 1 release past the hold on its line (3.x) holds or requires was not examined" });
    const four = settledFixOf(item({ rangeCheck: rc({ newest_safe_in_range: null }), holdFacts: facts({ settledNotExamined: 4 }) }));
    expect(four).toEqual({ has: "unread", why: "what 4 releases past the hold on its line (3.x) hold or require was not examined" });
  });
});

describe("checkRangeFacts: what a range check finds about the hold above `from`", () => {
  // Two lines: 1.x (1.8.0, 1.9.0) and 2.x; 2.0.4 is a day old, the rest are old.
  const versions: History = [
    ["1.8.0", 600],
    ["1.9.0", 500],
    ["2.0.0", 400],
    ["2.0.1", 300],
    ["2.0.2", 200],
    ["2.0.3", 100],
    ["2.0.4", 1],
  ];
  const indexOf = (vs: History, undated: string[] = []) =>
    ({ name: "fixture", releases: Object.fromEntries(vs.map(([version, d]) => [version, undated.includes(version) ? { version } : { version, publishedAt: daysAgo(d) }])) }) as unknown as PackageReleaseIndex;
  const index = indexOf(versions);
  const young = (v: string) => v === "2.0.4";
  type Held = { unsafe: (v: string) => boolean; notChecked: (v: string) => boolean };
  /** One advisory over [introduced, fixed); `fixed: null` with `unreadable` leaves a bound no reader can place. */
  const adv = (id: string, introduced: string, fixed: string | null, unreadable = false) =>
    ({ id, spans: [{ introduced, fixed, lastAffected: unreadable ? "9.9-NA" : null, ...(unreadable ? { unread: "nothing" } : {}) }], versions: [], maintenance: false }) as never;
  const run = (opts: { held?: Held; from?: string; judged?: string | null; hold?: ((v: string) => boolean) | null; range?: string; idx?: PackageReleaseIndex; advisories?: never[] } = {}) => {
    const hold = opts.hold === undefined ? young : opts.hold;
    const judged = opts.judged === undefined ? "2.0.4" : opts.judged;
    return checkRangeFacts({
      ecosystem: "npm",
      index: opts.idx ?? index,
      range: opts.range ?? "2.x",
      basis: "same_line",
      advisories: opts.advisories ?? [],
      ...(opts.from ? { from: opts.from } : {}),
      ...(judged ? { judged } : {}),
      ...(opts.held ? { held: { ...opts.held, note: "note" } } : {}),
      ...(hold ? { young: hold } : {}),
    });
  };

  it("no facts without `from`, without the judged release, or without the hold", () => {
    expect(run().holdFacts).toBeNull();
    expect(run({ from: "2.0.1", judged: null }).holdFacts).toBeNull();
    expect(run({ from: "2.0.1", hold: null }).holdFacts).toBeNull();
    expect(run({ from: "2.0.1" }).holdFacts).not.toBeNull();
  });

  it("the answer's range check carries none of them", () => {
    const { rangeCheck } = run({ from: "2.0.1" });
    expect(Object.keys(rangeCheck).filter((k) => /settled|undated|unsure|undecided|outside|facts/i.test(k))).toEqual(["newest_safe_outside_range"].filter((k) => k in rangeCheck));
  });

  it("settledNotExamined: counted when no examined release past the hold above `from` is safe and some there were not examined", () => {
    const notChecked = (v: string) => v === "2.0.2" || v === "2.0.3";
    const { rangeCheck, holdFacts } = run({ held: { unsafe: notChecked, notChecked }, from: "2.0.1" });
    expect(holdFacts!.settledNotExamined).toBe(2);
    // 2.0.1, examined and safe, is `from` itself: nothing examined above it is past the hold.
    expect(rangeCheck.newest_safe_in_range).toBe("2.0.1");
  });

  it("settledNotExamined: 0 when an examined release past the hold above `from` is safe; releases at or below `from`, young ones and affected ones are not counted", () => {
    const one = (v: string) => v === "2.0.2";
    expect(run({ held: { unsafe: one, notChecked: one }, from: "2.0.1" }).holdFacts!.settledNotExamined).toBe(0);
    const below = (v: string) => v === "2.0.0" || v === "2.0.1";
    const examinedUnsafe = (v: string) => v === "2.0.2" || v === "2.0.3";
    expect(run({ held: { unsafe: (v) => below(v) || examinedUnsafe(v), notChecked: below }, from: "2.0.1" }).holdFacts!.settledNotExamined).toBe(0);
    const onlyYoung = (v: string) => v === "2.0.4";
    expect(run({ held: { unsafe: (v) => onlyYoung(v) || examinedUnsafe(v), notChecked: onlyYoung }, from: "2.0.1" }).holdFacts!.settledNotExamined).toBe(0);
    expect(run({ held: { unsafe: examinedUnsafe, notChecked: () => false }, from: "2.0.1" }).holdFacts!.settledNotExamined).toBe(0);
  });

  it("settledInRange: true where the range admits a release past the hold, false on a line whose every release is young", () => {
    expect(run({ from: "2.0.1" }).holdFacts!.settledInRange).toBe(true);
    const allYoung = (v: string) => v.startsWith("2.");
    expect(run({ from: "1.9.0", hold: allYoung }).holdFacts!.settledInRange).toBe(false);
  });

  it("undecidedInRange: a settled release above `from` that an unreadable range cannot decide is not counted as affected", () => {
    // One advisory affects 2.0.0 to 2.0.3 for certain (fixed in 2.0.4): nothing is undecided.
    expect(run({ from: "2.0.0", advisories: [adv("GHSA-firm", "2.0.0", "2.0.4")] }).holdFacts!.undecidedInRange).toBe(0);
    // One advisory whose upper bound cannot be read: every release reads as affected for naming a safe one,
    // and 2.0.1 to 2.0.3, past the hold above `from`, are not shown to be affected.
    const facts = run({ from: "2.0.0", advisories: [adv("PYSEC-na", "2.0.0", null, true)] });
    expect(facts.rangeCheck.newest_safe_in_range).toBeNull();
    expect(facts.holdFacts!.undecidedInRange).toBe(3);
    // Beside an advisory that affects them for certain, they are affected, not undecided.
    expect(run({ from: "2.0.0", advisories: [adv("PYSEC-na", "2.0.0", null, true), adv("GHSA-firm", "2.0.0", "2.0.4")] }).holdFacts!.undecidedInRange).toBe(0);
  });

  it("another line on the way: the newest clear release past the hold between `from` and the judged release", () => {
    expect(run({ from: "1.8.0" }).holdFacts).toMatchObject({ outsideBelow: 1, settledClearBelow: "1.9.0", unsureBelow: 0 });
    // Never `from` itself, a release below it, or one an advisory affects.
    expect(run({ from: "1.9.0" }).holdFacts).toMatchObject({ outsideBelow: 0, settledClearBelow: null });
    expect(run({ from: "1.8.0", advisories: [adv("GHSA-one", "0", "2.0.0")] }).holdFacts).toMatchObject({ outsideBelow: 1, settledClearBelow: null, unsureBelow: 0 });
    // One an unreadable range cannot decide, or with no date read, may stand in: unsure.
    expect(run({ from: "1.8.0", advisories: [adv("PYSEC-na", "0", null, true)] }).holdFacts).toMatchObject({ settledClearBelow: null, unsureBelow: 1 });
    expect(run({ from: "1.8.0", idx: indexOf(versions, ["1.9.0"]) }).holdFacts).toMatchObject({ settledClearBelow: null, unsureBelow: 1 });
    // A young one does not.
    expect(run({ from: "1.8.0", hold: (v) => v === "2.0.4" || v === "1.9.0" }).holdFacts).toMatchObject({ settledClearBelow: null, unsureBelow: 0 });
  });

  it("another line on the way: what it holds counts, as in the range", () => {
    const holdsAffected = (v: string) => v === "1.9.0";
    expect(run({ from: "1.8.0", held: { unsafe: holdsAffected, notChecked: () => false } }).holdFacts).toMatchObject({ settledClearBelow: null, unsureBelow: 0 });
    expect(run({ from: "1.8.0", held: { unsafe: holdsAffected, notChecked: holdsAffected } }).holdFacts).toMatchObject({ settledClearBelow: null, unsureBelow: 1 });
  });

  it("above the judged release, outside the range", () => {
    // Judged 1.9.0 on the line 1.x: the 2.x releases are another line above it.
    const facts = run({ from: "1.8.0", judged: "1.9.0", range: "1.x", hold: (v) => v === "1.9.0" });
    expect(facts.holdFacts).toMatchObject({ settledInRange: true, outsideBelow: 0, settledClearBelow: null, settledClearAbove: "2.0.4", unsureAbove: 0 });
    expect(run({ from: "1.8.0", judged: "1.9.0", range: "1.x", hold: (v) => v === "1.9.0", idx: indexOf(versions, ["2.0.2"]) }).holdFacts).toMatchObject({ settledClearAbove: "2.0.4", unsureAbove: 1 });
  });

  it("a prerelease, a withdrawn release and one the project's Python cannot install never stand in", () => {
    const more: History = [...versions, ["1.9.5-rc.1", 450]];
    expect(run({ from: "1.8.0", idx: indexOf(more) }).holdFacts).toMatchObject({ outsideBelow: 1, settledClearBelow: "1.9.0" });
    const withdrawn = { name: "fixture", releases: { ...index.releases, "1.9.0": { version: "1.9.0", publishedAt: daysAgo(500), withdrawn: "yanked" } } } as unknown as PackageReleaseIndex;
    expect(run({ from: "1.8.0", idx: withdrawn }).holdFacts).toMatchObject({ outsideBelow: 0, settledClearBelow: null });
    const python = { unsupported: (v: string) => v === "1.9.0", note: () => "note" };
    const { holdFacts } = checkRangeFacts({ ecosystem: "npm", index, range: "2.x", basis: "same_line", advisories: [], from: "1.8.0", judged: "2.0.4", young, python });
    expect(holdFacts).toMatchObject({ outsideBelow: 0, settledClearBelow: null });
  });
});
