// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-19, F6, as the release-age hold's one ruling decides it (review 4, 2026-12-20;
 * dependency-check-hold.ts).
 *
 * Up to 6.7.2 a release inside the 3-day hold was let through whenever it fixed any advisory
 * affecting `from`: `{npm, next, from 14.1.0, to 16.5.3}` answered proceed 1.7 days after 16.5.3 was
 * published, "a security fix is not held back", while 16.5.2, past the hold, fixes the same
 * advisories. The first fix (a security-fix exception beside a separate waiver for an item with no
 * `from`) was found wrong in its shape by review 4, and replaced by one rule, which review 6 rebuilt
 * on facts a publish token cannot produce (v3, dependency-check-hold.ts): a young release is let
 * through only when an advisory record names exactly it as the fixed release (with `from`, the fix
 * for `from`), the lists are whole, every settled release on its line or below it (on any line when
 * its line has no settled release), from `from` up, withdrawn ones included, is affected by an
 * advisory whose record declares it clear, and with no `from` at least one such release is settled.
 * A release above the named fix is never let through as one (review 6, R6-2): "the exact fix %s"
 * below asserted 1.0.5, above the named fix 1.0.4, let through; it now waits and names 1.0.4.
 *
 * One table over the four registries, as a1201-picks-obey-hold.test.ts. The rule's own branches are
 * in a1220-hold-rule.test.ts, and random histories against an oracle in a1220-hold-rule-oracle.test.ts.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import { holdRulingOf } from "../tools/dependency-check-reason.js";
import { checkRangeFacts, holdDatesWanted, holdFactsOf, standInCandidates, type HoldFacts, type HoldFactsInput, type RangeCheck } from "../tools/dependency-check-versions.js";
import type { HoldRelease, HoldRuling } from "../tools/dependency-check-hold.js";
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

/** The words for a release no worse than `to`, past the hold. */
const noWorse = (to: string) => `no advisory or affected dependency that ${to} is known to be free of`;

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
      // 1.0.5 is no named fix (the record names 1.0.1): the plain words, and the stand-in.
      expect(age.evidence).toContain(`releases younger than 3 days are held so a compromised publish can be caught and pulled first. ${v("1.0.3")} on ${v("1.0.5")}'s line (${line}), past the hold, has ${noWorse(v("1.0.5"))}, so it can be written instead.`);
      expect(age.evidence).toContain(`${id} affects ${v("1.0.0")} and not ${v("1.0.5")}, but the release its record names as fixed for ${v("1.0.0")} is ${v("1.0.1")}, not ${v("1.0.5")}`);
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

    it("a constraint names settled fixes only, and what it installs is held as the exact version is", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: range }])).results;
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
      expect(r.range_check).toMatchObject({ smallest_safe_upgrade: v("1.0.1"), newest_safe_in_range: v("1.0.3"), too_new: [v("1.0.4"), v("1.0.5")] });
      // The note says the young ones are inside the hold, and to check them: it does not say what a direct check answers.
      expect(r.reason).toContain("inside the release hold, so not named: check each with dependency_check before writing them");
      expect(r.reason).not.toContain("dependency_check says wait");
      expect(r.reason).toContain(`Pin exactly ${v("1.0.1")}; the range as written resolves to ${v("1.0.5")} (wait).`);
      // The range asked plays no part: the same release, on its line, as for the exact version.
      expect(ageOf(r).evidence).toContain(`${v("1.0.3")} on ${v("1.0.5")}'s line (${line}), past the hold, has ${noWorse(v("1.0.5"))}`);
    });

    it("without `from` the young exact version waits and names the settled release", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, to: pin("1.0.5") }])).results;
      expect(r.verdict).toBe("wait");
      expect(ageOf(r).evidence).toContain("releases younger than 3 days are held so a compromised publish can be caught and pulled first.");
      expect(ageOf(r).evidence).toContain(`${v("1.0.3")} on ${v("1.0.5")}'s line (${line}), past the hold, has ${noWorse(v("1.0.5"))}, so it can be written instead.`);
      expect(r.reason).toContain(`Settled release to write instead: ${v("1.0.3")}`);
    });
  });

  describe("no release past the hold above `from` carries the fix", () => {
    beforeEach(() => {
      install(net, YOUNG_FIX, YOUNG_FIX_SPANS);
      stubNet(net);
    });

    // Past the hold from 1.0.3 up there is only 1.0.3 itself, which the advisory affects: nothing settled
    // can take the young fix's place, and the record names 1.0.4 as the fix for 1.0.3.
    it("the exact fix 1.0.4, the release the record names, is not held back (PyPI: it waits), and the answer says why", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.4") }])).results;
      if (eco === "PyPI") {
        // Up to v3.1: proceed, "a security fix is not held back". Review 10, R10-1: PyPI lets nothing inside the hold through.
        expect(r).toMatchObject({ to: v("1.0.4"), verdict: "wait" });
        expect(ageOf(r).evidence).toContain(
          `under the 3-day hold. The record of ${id} names it as the fixed release for ${v("1.0.3")}, and no settled release on its line or below it, from ${v("1.0.3")} up, can take its place, but on PyPI no release inside the hold is let through, not even a fix: an upload token can add a file to any release, pip installs the file it prefers, and nothing tells that file from the maintainer's.`,
        );
        expect(r.reason).not.toContain("a security fix is not held back");
        return;
      }
      expect(r).toMatchObject({ to: v("1.0.4"), verdict: "proceed" });
      const age = ageOf(r);
      expect(age.effect).toBe("proceed");
      expect(age.evidence).toContain(
        `under the 3-day hold, but the record of ${id} names it as the fixed release for ${v("1.0.3")}, and every other release on its line (${line}) or below it, from ${v("1.0.3")} up, that is past the hold (1 of them) is affected by an advisory of ${pkg} whose record declares ${v("1.0.4")} clear (${v("1.0.4")} lies past a fixed release it names); a security fix is not held back.`,
      );
      expect((age.value as Record<string, unknown>).hold_waived).toBeUndefined();
      expect(r.reason).toContain("a security fix is not held back");
    });

    // Review 6, R6-2: up to the v3 rule 1.0.5 was let through as well ("at or above" the record's fix).
    it("1.0.5, above the named fix, waits, and names 1.0.4 to check", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.5") }])).results;
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
      const age = ageOf(r);
      expect(age.effect).toBe("wait");
      expect(age.evidence).not.toContain("is not held back");
      expect(age.evidence).toContain(`${id} affects ${v("1.0.3")} and not ${v("1.0.5")}, but the release its record names as fixed for ${v("1.0.3")} is ${v("1.0.4")}, not ${v("1.0.5")}`);
      expect(age.evidence).toContain(`${v("1.0.4")} is 1.7 days old and itself inside the hold: check ${v("1.0.4")} with dependency_check before writing it.`);
    });

    it("a constraint keeps the young fix as its picks above `from`, and says they are inside the hold", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: range }])).results;
      // What it installs, 1.0.5, is above the named fix: held (review 6, R6-2; up to v3 proceed).
      expect(r).toMatchObject({ to: v("1.0.5"), verdict: "wait" });
      // The newest pick is not 1.0.0, a settled release below `from`: that would be a downgrade.
      expect(r.range_check).toMatchObject({ smallest_safe_upgrade: v("1.0.4"), newest_safe_in_range: v("1.0.5"), smallest_safe_in_range: v("1.0.0"), too_new: [v("1.0.4"), v("1.0.5")] });
      expect(r.range_check.too_new_note).toContain(`${v("1.0.4")}, ${v("1.0.5")} are named because no settled safe release can take their place`);
      expect(r.range_check.too_new_note).toContain("inside the release hold: check each with dependency_check before writing them");
      expect(r.range_check.too_new_note).not.toContain("dependency_check says wait");
      expect(ageOf(r).evidence).toContain(`the release its record names as fixed for ${v("1.0.3")} is ${v("1.0.4")}, not ${v("1.0.5")}`);
    });

    it("from the clean old release nothing is fixed: held, and the installed release can be kept", async () => {
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: pin("1.0.5") }])).results;
      expect(r.verdict).toBe("wait");
      if (eco === "PyPI") {
        // What 1.0.0 requires is never asked of PyPI (its version is not named to the registry), so it is not named.
        expect(ageOf(r).evidence).toContain(`Another release of ${pkg} on its line (${line}) or below it, from ${v("1.0.0")} up, that is past the hold is not shown worse than ${v("1.0.5")}, and none can be named in its place (what it holds or requires (or what ${v("1.0.5")} does) was not examined), so the hold stands.`);
      } else {
        expect(ageOf(r).evidence).toContain("releases younger than 3 days are held");
        expect(ageOf(r).evidence).toContain(`${v("1.0.0")}, the installed release, is past the hold with ${noWorse(v("1.0.5"))}, so it can be kept.`);
        expect(r.reason).toContain(`${v("1.0.0")}, the installed release, is past the 3-day hold with ${noWorse(v("1.0.5"))}: keep it, or wait until ${v("1.0.5")} clears the hold.`);
      }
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
    // On its line, above it: the range check's own settled pick.
    expect(ageOf(r).evidence).toContain(`the record of ${CASES.find((c) => c.eco === eco)!.id} names it as the fixed release for ${v("1.0.0")}, but ${v("1.2.0")} on ${v("1.0.1")}'s line (${line}), past the hold, has ${noWorse(v("1.0.1"))}`);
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
const NEW_LINE: Array<{ eco: Eco; pkg: string; old: string; fixedOld: string; oldLine: string; young: string; line: string; range: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "fixpkg", old: "1.0.0", fixedOld: "1.0.1", oldLine: "1.x", young: "2.0.0", line: "2.x", range: "2.x", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "fixcrate", old: "1.0.0", fixedOld: "1.0.1", oldLine: "1.x", young: "2.0.0", line: "2.x", range: "2", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "fixpy", old: "1.0.0", fixedOld: "1.0.1", oldLine: "==1.0.*", young: "1.1.0", line: "==1.1.*", range: "==1.1.*", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/fixmod", old: "0.9.0", fixedOld: "0.9.1", oldLine: "v0", young: "1.0.0", line: "v1", range: "v1", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];

describe.each(NEW_LINE)("$eco: the first release of a new line, hours old", ({ eco, pkg, old, fixedOld, oldLine, young, range, v, pin }) => {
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

    it.each(["exact", "latest", "constraint"])("asked as %s: held, never let through as the line's own fix, and the release below it named", async (kind) => {
      const to = kind === "exact" ? pin(young) : kind === "latest" ? "latest" : range;
      const [r] = (await check([{ ecosystem: eco, package: pkg, from: v(old), to }])).results;
      expect(r).toMatchObject({ to: v(young), verdict: "wait" });
      const age = ageOf(r);
      expect(age.effect).toBe("wait");
      expect(age.evidence).not.toContain("is not held back");
      expect(age.evidence).toContain(`It clears the hold at ${clearsAt(0.5)}`);
      // Every registry alike, Go too (the release is dated before the ruling), and a constraint as the exact version.
      // The record names fixedOld, not the young release: no named fix, the plain words, and the stand-in.
      expect(age.evidence).toContain(`releases younger than 3 days are held so a compromised publish can be caught and pulled first. ${v(fixedOld)} on another line (${oldLine}), below ${v(young)}, past the hold, has ${noWorse(v(young))}, so it can be written instead.`);
      // On an exact version and `latest` the reason names it to write (review 4, F6), with where it is.
      if (kind !== "constraint") expect(r.reason).toContain(`Settled release to write instead: ${v(fixedOld)}, on another line (${oldLine}), below ${v(young)}, past the 3-day hold`);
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
    if (eco === "PyPI") {
      // Up to v3.1: proceed. Review 10, R10-1: PyPI lets nothing inside the hold through, and says the release is the fix.
      expect(r).toMatchObject({ to: v(young), verdict: "wait" });
      expect(ageOf(r).evidence).toContain(`names it as the fixed release for ${v(old)}, and no settled release of ${pkg}, from ${v(old)} up, can take its place, but on PyPI no release inside the hold is let through`);
      expect(r.reason).not.toContain("a security fix is not held back");
      return;
    }
    // A new major is a review of its own (upgrade_type). The age is what is asked here.
    expect(r).toMatchObject({ to: v(young), verdict: "review" });
    const age = ageOf(r);
    expect(age.effect).toBe("proceed");
    expect(age.evidence).toContain(`names it as the fixed release for ${v(old)}, and every other release of ${pkg}, from ${v(old)} up, that is past the hold (2 of them) is affected by an advisory of ${pkg} whose record declares ${v(young)} clear (${v(young)} lies past a fixed release it names); a security fix is not held back.`);
    // Under the review for the major too, the reason says it, with the age (review 4, F10).
    expect(r.reason).toContain("a security fix is not held back");
    expect(r.reason).toContain("0.5 days ago");
  });
});

describe.each(CASES)("$eco: a young release below `from`", ({ eco, pkg, v, pin }) => {
  it("is held although it is clear of an advisory that affects `from`: the ground with `from` is an upgrade", async () => {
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
    // From 1.0.5 up there is only 1.0.5, which the advisory affects. Its record opens above 1.0.4, so it
    // declares nothing of 1.0.4: 1.0.5 is not shown worse, and with `from` a release below it is never
    // let through anyway.
    expect(age.evidence).toContain(`Another release of ${pkg}`);
    expect(age.evidence).toContain(`an advisory affects it whose record does not declare ${v("1.0.4")} clear (${v("1.0.4")} is only outside the releases it lists, which is not a fix anyone declared)`);
    expect(age.evidence).toContain("so the hold stands.");
    expect(age.evidence).not.toContain("is not held back");
  });
});

it("a young release passed over where no settled one can be written: the note says to check it, never what a check answers", async () => {
  // 1.0.1 to 1.0.3 affected; the fix 1.0.4 and two later releases are all inside the hold. Above
  // 1.0.3 the picks are 1.0.4 (smallest) and 1.0.6 (newest); 1.0.5 is neither, and a direct check
  // of it with this `from` does not hold it back either.
  install(net, [...SETTLED_FIX, ["1.0.6", 0.2]], YOUNG_FIX_SPANS);
  stubNet(net);
  const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.x" }])).results;
  expect(r.range_check).toMatchObject({ smallest_safe_upgrade: "1.0.4", newest_safe_in_range: "1.0.6", too_new: ["1.0.4", "1.0.5", "1.0.6"] });
  expect(r.range_check.too_new_note).toContain("1.0.5 is safe but published under 3 days ago, inside the release hold, so not named: check it with dependency_check before writing it");
  expect(r.range_check.too_new_note).not.toContain("dependency_check says wait for");
  // Above the named fix 1.0.4: held (review 6, R6-2; up to v3 proceed).
  const [alone] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.5" }])).results;
  expect(alone.verdict).toBe("wait");
  // With a settled fix above `from`, the same releases are passed over for it, and the note says the same.
  install(net, [...SETTLED_FIX, ["1.0.6", 0.2]], [{ introduced: "0", fixed: "1.0.1" }]);
  const [held] = (await check([{ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.x" }])).results;
  expect(held.range_check.too_new_note).toContain("1.0.4, 1.0.5, 1.0.6 are safe but published under 3 days ago, inside the release hold, so not named: check each with dependency_check before writing them");
  expect(held.range_check.too_new_note).not.toContain("dependency_check says wait for");
});

it("PyPI: a settled fix on another X.Y series above the young fix is not in its neighbourhood: it is not named, and the young fix waits only because PyPI lets nothing inside the hold through", async () => {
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
  // Up to v3.1: proceed, "a security fix is not held back" (review 10, R10-1).
  expect(r.verdict).toBe("wait");
  expect(ageOf(r).evidence).toContain("names it as the fixed release for 1.0.0, and no settled release on its line or below it, from 1.0.0 up, can take its place, but on PyPI no release inside the hold is let through");
  expect(ageOf(r).evidence).not.toContain("1.1.1");
});

// ---------------------------------------------------------------------------------------------
// The signal alone: each ruling as release_age says it.
// ---------------------------------------------------------------------------------------------

describe("releaseAgeSignal: each ruling of the hold, in its words", () => {
  const item = { ecosystem: "npm" as const, package: "fixture", from: "3.0.0", to: "3.1.0" };
  const release = (age: number): ReleaseRecord => ({ version: "3.1.0", publishedAt: daysAgo(age) }) as ReleaseRecord;
  const fixes: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: ["GHSA-high-0000-0021"] }, evidence: "none", effect: "proceed" };
  const nothingFixed: Signal = { ...fixes, value: { affecting_to: [], fixed_by_this_change: [] } };
  /** The words every ruling carries: T named as the fix by GHSA-high's record. */
  const words = {
    line: "3.x",
    established: true,
    fix: "named" as const,
    namedFix: ["GHSA-high-0000-0021"],
    namedInformational: [] as string[],
    namedStale: [] as Array<{ id: string; daysBefore: number | null }>,
    twin: null,
    namedFixBelow: null,
    fixedForFrom: { "GHSA-high-0000-0021": ["3.1.0"] },
    leftOut: { prerelease: 0 },
  };
  const notNamed = { fix: "not_named" as const, namedFix: [], fixedForFrom: {} };
  const standIn = (s: Partial<HoldRelease> = {}, over: Partial<typeof words> | typeof notNamed = {}): HoldRuling => ({ ...words, ...over, ruling: "wait", ground: "stand_in", preferred: true, standIn: { version: "3.0.9", onLine: true, belowT: true, settled: "yes", worse: "no", line: "3.x", ...s } });
  const maybe: HoldRuling = { ...words, ruling: "wait", ground: "maybe", count: 3, noDate: 1, ageUnread: 0, fileAdded: 0, pythonUnread: 0, range: 1, unfixed: 1, holdings: 2, holdsMore: 0, knownAffected: 0, withdrawn: 0, farBack: 0 };
  const securityFix = (settled: number): HoldRuling => ({ ...words, ruling: "let_through", ground: "security_fix", settled });
  const waiver: HoldRuling = { ...words, ruling: "let_through", ground: "no_settled_safe_release", settled: 4 };
  const plain: HoldRuling = { ...words, ...notNamed, ruling: "wait", ground: "plain" };
  const notShown = (why: "list_incomplete" | "not_compared" | "releases_partial", over: Partial<typeof words> | typeof notNamed = {}): HoldRuling => ({ ...words, ...over, ruling: "wait", ground: "not_shown", why });
  const age = (advisories: Signal, ruling?: HoldRuling | null, days = 1, it: typeof item | Omit<typeof item, "from"> = item) => releaseAgeSignal(it, release(days), advisories, NOW, ruling, null, null);
  const AGE = `3.1.0 was published 1 day ago (${daysAgo(1)})`;
  const CLEARS = ` It clears the hold at ${clearsAt(1)}.`;
  const DECLARES = "is affected by an advisory of fixture whose record declares 3.1.0 clear (3.1.0 lies past a fixed release it names)";

  it("security fix: proceed, saying what was weighed", () => {
    const s = age(fixes, securityFix(2));
    expect(s.effect).toBe("proceed");
    expect(s.evidence).toBe(
      `${AGE}, under the 3-day hold, but the record of GHSA-high-0000-0021 names it as the fixed release for 3.0.0, and every other release on its line (3.x) or below it, from 3.0.0 up, that is past the hold (2 of them) ${DECLARES}; a security fix is not held back.`,
    );
    expect(s.value).toEqual({ days: 1, published_at: daysAgo(1) });
    // With nothing past the hold beside it, and on a line that is not established (every release of the package weighed).
    expect(age(fixes, { ...securityFix(0), established: false }).evidence).toContain(
      `but the record of GHSA-high-0000-0021 names it as the fixed release for 3.0.0, and no other release of fixture, from 3.0.0 up, is past the hold; a security fix is not held back.`,
    );
  });

  it("no settled safe release (no `from`): proceed, hold_waived, and the user is told the age", () => {
    const s = age(nothingFixed, waiver, 1, { ecosystem: "npm", package: "fixture", to: "3.1.0" });
    expect(s.effect).toBe("proceed");
    expect(s.value).toEqual({ days: 1, published_at: daysAgo(1), hold_waived: "no_settled_safe_release" });
    expect(s.evidence).toBe(
      `${AGE}, under the 3-day hold, but the record of GHSA-high-0000-0021 names it as a fixed release, and every other release on its line (3.x) or below it that is past the hold (4 of them) ${DECLARES}, so no settled release on its line or below it can take its place; a vulnerable release is the worse risk, so the hold is not applied. Tell the user this version is 1 day old.`,
    );
  });

  it("a stand-in: wait, naming it and where it is", () => {
    const s = age(fixes, standIn());
    expect(s.effect).toBe("wait");
    expect(s.value).toEqual({ days: 1, published_at: daysAgo(1), hold_clears_at: clearsAt(1) });
    expect(s.evidence).toBe(
      `${AGE}, under the 3-day hold, and the record of GHSA-high-0000-0021 names it as the fixed release for 3.0.0, but 3.0.9 on 3.1.0's line (3.x), past the hold, has ${noWorse("3.1.0")}: a fix that a settled release can stand in for is held like any other release, so a compromised publish can be caught and pulled first.${CLEARS}`,
    );
    expect(age(fixes, standIn({ onLine: false, line: "2.x" })).evidence).toContain("but 3.0.9 on another line (2.x), below 3.1.0, past the hold");
    expect(age(fixes, standIn({ version: "4.0.1", onLine: false, belowT: false, line: "4.x" })).evidence).toContain("but 4.0.1 on another line (4.x), past the hold");
    // No named fix: the plain words, and the stand-in as the release to write; `from` itself as the one to keep.
    expect(age(nothingFixed, standIn({}, notNamed)).evidence).toBe(
      `${AGE}; releases younger than 3 days are held so a compromised publish can be caught and pulled first. 3.0.9 on 3.1.0's line (3.x), past the hold, has ${noWorse("3.1.0")}, so it can be written instead.${CLEARS}`,
    );
    expect(age(nothingFixed, standIn({ version: "3.0.0" }, notNamed)).evidence).toContain(`3.0.0, the installed release, is past the hold with ${noWorse("3.1.0")}, so it can be kept.`);
  });

  it("maybe: wait, saying how many hold it back and why none is named", () => {
    expect(age(fixes, maybe).evidence).toBe(
      `${AGE}, under the 3-day hold, and the record of GHSA-high-0000-0021 names it as the fixed release for 3.0.0, but 3 other releases of fixture on its line (3.x) or below it, from 3.0.0 up, that are past the hold, or of an age not known, are not shown worse than 3.1.0, and none can be named in its place (no publish date was read for 1 of them; an advisory's range cannot decide 1 of them; an advisory affects 1 of them whose record does not declare 3.1.0 clear (3.1.0 is only outside the releases it lists, which is not a fix anyone declared); what 2 of them hold or require (or what 3.1.0 does) was not examined), so the hold stands.${CLEARS}`,
    );
    const one: HoldRuling = { ...words, ...notNamed, ruling: "wait", ground: "maybe", count: 1, noDate: 0, ageUnread: 1, fileAdded: 0, pythonUnread: 0, range: 0, unfixed: 0, holdings: 1, holdsMore: 0, knownAffected: 0, withdrawn: 0, farBack: 0 };
    expect(age(nothingFixed, one).evidence).toContain(
      `releases younger than 3 days are held so a compromised publish can be caught and pulled first. Another release of fixture on its line (3.x) or below it, from 3.0.0 up, that is of an age not known is not shown worse than 3.1.0, and none can be named in its place (the age of it was not judged on this host's clock; what it holds or requires (or what 3.1.0 does) was not examined), so the hold stands.`,
    );
    const withdrawn: HoldRuling = { ...one, ageUnread: 0, holdings: 0, withdrawn: 1, farBack: 1, holdsMore: 1 };
    expect(age(nothingFixed, withdrawn).evidence).toContain(
      "that is past the hold is not shown worse than 3.1.0, and none can be named in its place (it was withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes 3.1.0 can do; it is more than a major below 3.1.0 or more than 18 months old, too far back to name; it holds or requires an affected dependency that 3.1.0 does not, and what 3.1.0 holds is its publisher's choice, so that makes it no worse), so the hold stands.",
    );
  });

  it("not shown: wait, saying what was not shown; a caller that passes no ruling gets the hold", () => {
    expect(age(fixes, notShown("list_incomplete")).evidence).toContain(
      "names it as the fixed release for 3.0.0, but whether a release past the hold can take its place was not shown (OSV.dev's advisory list for fixture is incomplete), so the hold stands.",
    );
    expect(age(nothingFixed, notShown("not_compared", notNamed)).evidence).toContain("under the 3-day hold, and whether a release past the hold can take its place was not shown (the other releases of fixture could not be compared), so the hold stands.");
    expect(age(nothingFixed, notShown("releases_partial", notNamed)).evidence).toContain("(the release list of fixture was read in part, so not every published release could be compared), so the hold stands.");
    for (const none of [undefined, null]) {
      const s = age(fixes, none);
      expect(s.effect).toBe("wait");
      expect(s.evidence).toContain("(the other releases of fixture could not be compared), so the hold stands.");
    }
  });

  it("plain: wait, in the plain words", () => {
    expect(age(nothingFixed, plain).evidence).toBe(`${AGE}; releases younger than 3 days are held so a compromised publish can be caught and pulled first.${CLEARS}`);
  });

  it("a fix the signal counts but no record names `to` as: never called a fix, and said which release the record names", () => {
    // No fixed release for 3.0.0 on record.
    expect(age(fixes, plain).evidence).toBe(
      `${AGE}; releases younger than 3 days are held so a compromised publish can be caught and pulled first. GHSA-high-0000-0021 affects 3.0.0 and not 3.1.0, but its record names no fixed release for 3.0.0: 3.1.0 is only outside the releases it lists, which is not a fix anyone declared, so it is not let through as one.${CLEARS}`,
    );
    // A fixed release on record, below `to` (review 6, W2: "names no fixed release" was said where it named one).
    const below: HoldRuling = { ...plain, fixedForFrom: { "GHSA-high-0000-0021": ["3.0.5"] } };
    expect(age(fixes, below).evidence).toContain(" GHSA-high-0000-0021 affects 3.0.0 and not 3.1.0, but the release its record names as fixed for 3.0.0 is 3.0.5, not 3.1.0: only the release a record names as fixed is let through the hold as one.");
    // And the named fix itself inside the hold: said once, with its age, to check.
    const young: HoldRuling = { ...below, namedFixBelow: { version: "3.0.5", publishedAt: daysAgo(0.9) } };
    expect(age(fixes, young).evidence).toContain("not 3.1.0: only the release a record names as fixed is let through the hold as one. 3.0.5 is 0.9 days old and itself inside the hold: check 3.0.5 with dependency_check before writing it.");
    // With no `from`: the young named fix below, in full.
    expect(age(nothingFixed, young, 1, { ecosystem: "npm", package: "fixture", to: "3.1.0" }).evidence).toContain(
      " The release an advisory record names as fixed is 3.0.5, 0.9 days old and itself inside the hold, and 3.1.0 is above it: no release above the named fix is let through as one; check 3.0.5 with dependency_check before writing it.",
    );
  });

  it("a twin, and a PyPI file added to an old release: never the named fix, and said", () => {
    const twin: HoldRuling = { ...plain, fix: "twin", twin: "3.1.0+build.1" };
    expect(age(fixes, twin).evidence).toContain(" 3.1.0+build.1, another release of fixture, is the same version as 3.1.0 in npm's order, so neither is let through as the release an advisory record names as fixed.");
    // A record names 3.1.0 as fixed, but with a twin it is never called the fix, beside a stand-in or not.
    const twinStandIn = standIn({}, { fix: "twin", twin: "3.1.0+build.1" } as never);
    expect(age(fixes, twinStandIn).evidence).not.toContain("names it as");
    expect(age(fixes, twinStandIn).evidence).toContain("releases younger than 3 days are held so a compromised publish can be caught and pulled first. 3.0.9 on 3.1.0's line (3.x)");
    const added: HoldRuling = { ...plain, fix: "file_added" };
    const record = { version: "3.1.0", publishedAt: daysAgo(400), newestFileAt: daysAgo(0.5) } as ReleaseRecord;
    const s = releaseAgeSignal({ ...item, ecosystem: "PyPI" }, record, fixes, NOW, added, null, null);
    expect(s.effect).toBe("wait");
    expect(s.evidence).toBe(
      `3.1.0 was published 400 days ago (${daysAgo(400)}), and a file was added to it 0.5 days ago (${daysAgo(0.5)}): a file added to a release is installed like a new release, so it is held until that file is 3 days old, and never let through as a fix. It clears the hold at ${clearsAt(0.5)}.`,
    );
    expect(s.value).toEqual({ days: 400, published_at: daysAgo(400), newest_file_at: daysAgo(0.5), newest_file_days: 0.5, hold_clears_at: clearsAt(0.5) });
    // Even handed a let-through ruling, a release whose newest file is inside the hold is not past it: the ruling decides, and holdRulingOf never lets one through.
    expect(releaseAgeSignal({ ...item, ecosystem: "PyPI" }, { ...record, newestFileAt: daysAgo(3.5) }, fixes, NOW, added, null, null).effect).toBe("proceed");
  });

  it("names at most three of the records that name it as the fix, and counts the rest", () => {
    const many = (ids: string[]): HoldRuling => ({ ...securityFix(1), namedFix: ids });
    expect(age(fixes, many(["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d", "GHSA-e"])).evidence).toContain("but the record of GHSA-a, GHSA-b, GHSA-c and 2 more names it as the fixed release for 3.0.0, and every");
    expect(age(fixes, { ...standIn(), namedFix: ["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d", "GHSA-e"] }).evidence).toContain("and the record of GHSA-a, GHSA-b, GHSA-c and 2 more names it as the fixed release for 3.0.0, but 3.0.9");
    expect(age(fixes, many(["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d"])).evidence).toContain("but the record of GHSA-a, GHSA-b, GHSA-c and 1 more names it");
    expect(age(fixes, many(["GHSA-a", "GHSA-b", "GHSA-c"])).evidence).toContain("but the record of GHSA-a, GHSA-b, GHSA-c names it");
  });

  it("a release past the hold is proceed whatever the ruling says", () => {
    for (const ruling of [securityFix(1), waiver, standIn(), maybe, plain, notShown("not_compared"), undefined]) expect(age(fixes, ruling, 3.5).effect).toBe("proceed");
  });
});

// ---------------------------------------------------------------------------------------------
// The ruling's input, from what the range check found (dependency-check-reason.ts holdRulingOf).
// ---------------------------------------------------------------------------------------------

describe("holdRulingOf: the ruling's input from the item", () => {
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
  const rel = (version: string, settled: "yes" | "no", worse: "yes" | "no", onLine = true, publishedAt: string | null = daysAgo(100)): HoldRelease => ({ version, onLine, belowT: true, settled, worse, publishedAt });
  const facts = (releases: HoldRelease[], over: Partial<HoldFacts> = {}): HoldFacts => ({
    judged: "3.1.0",
    line: "3.x",
    lineEstablished: true,
    releases,
    namedFix: ["GHSA-x"],
    namedInformational: [],
    namedStale: [],
    leftOut: { prerelease: 0 },
    twin: null,
    judgedPublishedAt: daysAgo(1),
    judgedNewestFileAt: null,
    releasesPartial: false,
    namedFixBelow: null,
    fixedForFrom: {},
    ...over,
  });
  const item = (over: Partial<Resolved> = {}): Resolved => ({ ecosystem: "npm", package: "fixture", from: "3.0.0", to: "3.1.0", rangeCheck: rc(), holdFacts: facts([rel("3.0.0", "yes", "yes")]), ...over }) as Resolved;

  it("the range check's settled pick is the preferred stand-in", () => {
    const r = holdRulingOf(item({ holdFacts: facts([rel("3.0.8", "yes", "no"), rel("3.0.9", "yes", "no")]) }), NOW);
    expect(r).toMatchObject({ ground: "stand_in", standIn: { version: "3.0.9" }, preferred: true });
    // A young pick, or one at or below `from`, is not one: the newest on the line is named in its place.
    const young = holdRulingOf(item({ rangeCheck: rc({ too_new: ["3.0.9", "3.1.0"] }), holdFacts: facts([rel("3.0.8", "yes", "no"), rel("3.0.9", "no", "no")]) }), NOW);
    expect(young).toMatchObject({ standIn: { version: "3.0.8" }, preferred: false });
  });

  it("L1 from the facts: the named fix lets through with `from` above it; at or above `to`, or no record naming it, never", () => {
    const worse = facts([rel("3.0.0", "yes", "yes")]);
    expect(holdRulingOf(item({ holdFacts: worse }), NOW)).toMatchObject({ ground: "security_fix", fix: "named", namedFix: ["GHSA-x"] });
    expect(holdRulingOf(item({ holdFacts: worse, from: "3.2.0" }), NOW)).toMatchObject({ ground: "plain", fix: "not_upgrade" });
    expect(holdRulingOf(item({ holdFacts: worse, from: "3.1.0" }), NOW)).toMatchObject({ ground: "plain", fix: "not_upgrade" });
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes")], { namedFix: [] }) }), NOW)).toMatchObject({ ground: "plain", fix: "not_named" });
    // A twin: never.
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes")], { twin: "3.1.0+b" }) }), NOW)).toMatchObject({ ground: "plain", fix: "twin", twin: "3.1.0+b" });
    // No `from`: the settled releases beside it, all worse, let it through.
    expect(holdRulingOf(item({ holdFacts: worse, from: undefined }), NOW).ground).toBe("no_settled_safe_release");
  });

  it("a PyPI release that gained a file more than 10 minutes after its first: never let through, whatever the age of its first file", () => {
    const added = facts([rel("3.0.0", "yes", "yes")], { judgedPublishedAt: daysAgo(400), judgedNewestFileAt: daysAgo(0.5) });
    expect(holdRulingOf(item({ holdFacts: added }), NOW)).toMatchObject({ ground: "plain", fix: "file_added" });
    expect(holdRulingOf(item({ holdFacts: added, from: undefined }), NOW)).toMatchObject({ ground: "plain", fix: "file_added" });
    // Its first file inside the hold too (review 7, R7-1d: v3 let this through, the added file with it).
    const fresh = facts([rel("3.0.0", "yes", "yes")], { judgedPublishedAt: daysAgo(1), judgedNewestFileAt: daysAgo(0.5) });
    expect(holdRulingOf(item({ holdFacts: fresh }), NOW)).toMatchObject({ ground: "plain", fix: "file_added" });
    // No file added (the reader sets judgedNewestFileAt only past 10 minutes): the named fix.
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes")]) }), NOW)).toMatchObject({ ground: "security_fix" });
  });

  it("a PyPI neighbour whose first file is past the hold and that was given a file inside it holds `to` back, never named and never counted settled (review 7, R7-1)", () => {
    const given = (first: number) => ({ ...rel("3.0.5", "no", "no", true, daysAgo(first)), newestFileAt: daysAgo(0.4) });
    const r = holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes"), given(300)]) }), NOW);
    expect(r).toMatchObject({ ground: "maybe", count: 1, fileAdded: 1 });
    // Its first file inside the hold too: young, and it holds nothing back.
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes"), given(2)]) }), NOW).ground).toBe("security_fix");
    // Not a settled neighbour for L4 either: alone, with no `from`, the named fix waits.
    expect(holdRulingOf(item({ holdFacts: facts([{ ...given(300), worse: "yes" }]), from: undefined }), NOW).ground).toBe("plain");
  });

  it("the distance limits: a neighbour more than a major back or 18 months old is never named; the installed release is", () => {
    const old = facts([rel("3.0.0", "yes", "yes"), rel("3.0.5", "yes", "no", true, daysAgo(600))]);
    expect(holdRulingOf(item({ holdFacts: old }), NOW)).toMatchObject({ ground: "maybe", count: 1, farBack: 1 });
    const back = facts([rel("1.9.0", "yes", "no", false, daysAgo(100))], { judged: "3.1.0" });
    expect(holdRulingOf(item({ holdFacts: back, from: undefined }), NOW)).toMatchObject({ ground: "maybe", farBack: 1 });
    // One major back is within them.
    expect(holdRulingOf(item({ holdFacts: facts([rel("2.9.0", "yes", "no", false, daysAgo(100))]), from: undefined }), NOW)).toMatchObject({ ground: "stand_in", standIn: { version: "2.9.0" } });
    // The installed release, however old, is the one to keep.
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "no", true, daysAgo(900))]) }), NOW)).toMatchObject({ ground: "stand_in", standIn: { version: "3.0.0" } });
  });

  it("no facts, facts about another release, or a release list read in part: not shown", () => {
    for (const holdFacts of [null, undefined, facts([], { judged: "3.0.9" })]) expect(holdRulingOf(item({ holdFacts }), NOW)).toMatchObject({ ground: "not_shown", why: "not_compared" });
    expect(holdRulingOf(item({ holdFacts: facts([rel("3.0.0", "yes", "yes")], { releasesPartial: true }) }), NOW)).toMatchObject({ ground: "not_shown", why: "releases_partial" });
  });

  it("an incomplete advisory list: not shown, whatever the facts say", () => {
    const gap = { listGap: { ids: ["GHSA-x"], versions: ["3.0.9"] } } as never as Partial<Resolved>;
    expect(holdRulingOf(item(gap), NOW)).toMatchObject({ ground: "not_shown", why: "list_incomplete" });
    expect(holdRulingOf(item({ batchUnread: "HTTP 503" } as never), NOW)).toMatchObject({ ground: "not_shown", why: "list_incomplete" });
  });

  it("the line and whether it is established, and the words of L1, for the words", () => {
    expect(holdRulingOf(item({ holdFacts: facts([], { line: "3.x", lineEstablished: false }) }), NOW)).toMatchObject({ line: "3.x", established: false });
    const below = { version: "3.0.5", publishedAt: daysAgo(0.9) };
    expect(holdRulingOf(item({ holdFacts: facts([], { namedFix: [], namedFixBelow: below, fixedForFrom: { "GHSA-x": ["3.0.5"] } }) }), NOW)).toMatchObject({ namedFixBelow: below, fixedForFrom: { "GHSA-x": ["3.0.5"] } });
  });
});

// ---------------------------------------------------------------------------------------------
// The facts, from the whole release list (dependency-check-versions.ts holdFactsOf).
// ---------------------------------------------------------------------------------------------

describe("holdFactsOf: the pool, the line, the neighbourhood, and each release read against the judged one", () => {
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
  const indexOf = (vs: History, undated: string[] = [], extra: Record<string, Partial<ReleaseRecord>> = {}) =>
    ({
      ecosystem: "npm",
      name: "fixture",
      releases: Object.fromEntries(vs.map(([version, d]) => [version, { version, withdrawn: null, deprecated: null, ...(undated.includes(version) ? {} : { publishedAt: daysAgo(d) }), ...extra[version] }])),
    }) as unknown as PackageReleaseIndex;
  const index = indexOf(versions);
  const young = (v: string) => v === "2.0.4";
  /** One advisory over [introduced, fixed); `unreadable` adds a range no reader can place (every release undecided); `presumed`: a fix with no introduced. */
  const adv = (id: string, introduced: string, fixed: string | null, opts: { unreadable?: boolean; presumed?: boolean; published?: string | null } = {}) =>
    ({
      id,
      ...(opts.published === null ? {} : { published: opts.published ?? daysAgo(2) }),
      spans: [
        ...(opts.unreadable ? [{ introduced: "0", fixed: null, lastAffected: "9.9-NA", unread: "nothing" }] : []),
        ...(opts.unreadable && introduced === "" ? [] : [{ introduced, fixed, lastAffected: null, ...(opts.presumed ? { presumed: true } : {}) }]),
      ],
      versions: [],
      maintenance: false,
    }) as never;
  const facts = (over: Partial<HoldFactsInput> = {}) => holdFactsOf({ ecosystem: "npm", index, advisories: [], judged: "2.0.4", young, ...over })!;
  const of = (f: HoldFacts | null, v: string) => f?.releases.find((r) => r.version === v);
  const versionsOf = (f: HoldFacts | null) => f?.releases.map((r) => r.version);

  it("none for a judged release outside the hold (nothing reads them), and checkRangeFacts carries them only inside it", () => {
    expect(holdFactsOf({ ecosystem: "npm", index, advisories: [], judged: "2.0.3", young })).toBeNull();
    const range = (judged: string) => checkRangeFacts({ ecosystem: "npm", index, range: "2.x", basis: "same_line", advisories: [], from: "2.0.1", judged, young }).holdFacts;
    expect(range("2.0.3")).toBeNull();
    expect(range("2.0.4")).toMatchObject({ judged: "2.0.4", line: "2.x", lineEstablished: true });
    expect(checkRangeFacts({ ecosystem: "npm", index, range: "2.x", basis: "same_line", advisories: [], judged: "2.0.4" }).holdFacts).toBeNull();
  });

  it("the range plays no part: any range gives the same facts", () => {
    const by = (range: string) => checkRangeFacts({ ecosystem: "npm", index, range, basis: "requested", advisories: [], from: "1.8.0", judged: "2.0.4", young }).holdFacts;
    expect(by("^2.0.4")).toEqual(by(">=1.0.0"));
    expect(by("~2.0.4")).toEqual(facts({ from: "1.8.0" }));
  });

  it("the pool: from `from` up (`from` itself in it), never the judged release", () => {
    expect(versionsOf(facts({ from: "2.0.1" }))).toEqual(["2.0.1", "2.0.2", "2.0.3"]);
    expect(versionsOf(facts())).toEqual(["1.8.0", "1.9.0", "2.0.0", "2.0.1", "2.0.2", "2.0.3"]);
  });

  it("the pool: a prerelease only for a prerelease, a withdrawn release too (marked), and one the project's Python cannot install only for one that cannot either", () => {
    const pre = indexOf([...versions, ["2.0.3-rc.1", 150], ["2.1.0-beta.1", 0.5]]);
    expect(versionsOf(facts({ index: pre }))).not.toContain("2.0.3-rc.1");
    expect(versionsOf(facts({ index: pre, judged: "2.1.0-beta.1", young: (v) => v === "2.1.0-beta.1" }))).toContain("2.0.3-rc.1");
    // Review 6, R6-6: the token that publishes the young release withdraws the settled ones.
    const withdrawn = indexOf(versions, [], { "2.0.3": { withdrawn: "yanked" }, "2.0.2": { deprecated: "use 2.0.4" } });
    expect(of(facts({ index: withdrawn }), "2.0.3")).toMatchObject({ withdrawn: true, settled: "yes", worse: "no" });
    expect(of(facts({ index: withdrawn }), "2.0.2")).toMatchObject({ withdrawn: true });
    expect(of(facts({ index: withdrawn }), "2.0.1")).not.toHaveProperty("withdrawn");
    const python = (unsupported: string[]) => ({ unsupported: (v: string) => unsupported.includes(v) });
    expect(versionsOf(facts({ python: python(["2.0.3"]) }))).not.toContain("2.0.3");
    expect(versionsOf(facts({ python: python(["2.0.3", "2.0.4"]) }))).toContain("2.0.3");
  });

  it("the line is established by a settled release on it, wherever `from` is; a young or undated one does not establish it", () => {
    expect(facts({ from: "2.0.3" })).toMatchObject({ line: "2.x", lineEstablished: true });
    const allYoung = (v: string) => v.startsWith("2.");
    expect(facts({ young: allYoung })).toMatchObject({ lineEstablished: false });
    expect(facts({ index: indexOf(versions, ["2.0.0", "2.0.1", "2.0.2", "2.0.3"]) })).toMatchObject({ lineEstablished: false });
  });

  it("the neighbourhood: the line and below it; anywhere when the line is not established", () => {
    // Judged 1.9.0 (young) on 1.x: the 2.x releases above it are another line.
    const at19 = facts({ judged: "1.9.0", young: (v) => v === "1.9.0" });
    expect(versionsOf(at19)).toEqual(["1.8.0"]);
    const lone = facts({ judged: "1.9.0", young: (v) => v === "1.9.0" || v === "1.8.0" });
    expect(lone.lineEstablished).toBe(false);
    expect(versionsOf(lone)).toEqual(["1.8.0", "2.0.0", "2.0.1", "2.0.2", "2.0.3", "2.0.4"]);
    expect(of(lone, "2.0.3")).toMatchObject({ onLine: false, belowT: false, line: "2.x" });
    expect(of(at19, "1.8.0")).toMatchObject({ onLine: true, belowT: true, line: "1.x" });
  });

  it("settled: yes, no inside the hold, unknown with no date or an age not judged", () => {
    const f = facts({ index: indexOf(versions, ["2.0.2"]), ageUnread: (v) => v === "2.0.1", young: (v) => v === "2.0.4" || v === "2.0.3" });
    expect(of(f, "2.0.0")).toMatchObject({ settled: "yes" });
    expect(of(f, "2.0.3")).toMatchObject({ settled: "no" });
    expect(of(f, "2.0.2")).toMatchObject({ settled: "unknown", settledUnknown: "no_date" });
    expect(of(f, "2.0.1")).toMatchObject({ settled: "unknown", settledUnknown: "age_unread" });
  });

  it("worse by advisories: one affecting it whose record declares the judged release clear; unknown where a range cannot decide it; nothing where the judged release is not clear", () => {
    // 2.0.0 to 2.0.3 affected, fixed in 2.0.4: worse.
    const f = facts({ advisories: [adv("GHSA-firm", "2.0.0", "2.0.4")] });
    expect(of(f, "2.0.2")).toMatchObject({ worse: "yes" });
    expect(of(f, "1.9.0")).toMatchObject({ worse: "no" });
    // Affecting the judged release too (open): says nothing.
    expect(of(facts({ advisories: [adv("GHSA-open", "2.0.0", null)] }), "2.0.2")).toMatchObject({ worse: "no" });
    // A range nobody can read: the judged release is not shown clear, so it says nothing either.
    expect(of(facts({ advisories: [adv("PYSEC-na", "", null, { unreadable: true })] }), "2.0.2")).toMatchObject({ worse: "no" });
    // Presumed for 2.0.2 (a fix with no introduced), clear for the judged release: unknown.
    const presumed = of(facts({ advisories: [adv("GHSA-pres", "0", "2.0.3", { presumed: true })] }), "2.0.2");
    expect(presumed).toMatchObject({ worse: "unknown", worseUnknown: { range: true, holdings: false } });
    // Beside one that affects it for certain, worse.
    expect(of(facts({ advisories: [adv("GHSA-pres", "0", "2.0.3", { presumed: true }), adv("GHSA-firm", "2.0.0", "2.0.4")] }), "2.0.2")).toMatchObject({ worse: "yes" });
    // A maintenance notice says nothing.
    expect(of(facts({ advisories: [{ ...(adv("RUSTSEC-note", "2.0.0", "2.0.4") as object), maintenance: true } as never] }), "2.0.2")).toMatchObject({ worse: "no" });
  });

  it("what it holds never makes it worse (review 6, R6-1): an affected dependency the judged release does not hold, or one not examined, is unknown", () => {
    const held = (names: Record<string, string[] | null>) => ({ unsafe: () => false, note: "note", affectedNames: (v: string) => (v in names ? names[v] : []) });
    expect(of(facts({ held: held({ "2.0.2": ["qs"], "2.0.4": [] }) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { holdsMore: true, holdings: false } });
    expect(of(facts({ held: held({ "2.0.2": ["qs"], "2.0.4": ["qs", "cookie"] }) }), "2.0.2")).toMatchObject({ worse: "no" });
    expect(of(facts({ held: held({ "2.0.2": ["qs", "cookie"], "2.0.4": ["qs"] }) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { holdsMore: true } });
    expect(of(facts({ held: held({ "2.0.2": null }) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { range: false, holdings: true, holdsMore: false } });
    expect(of(facts({ held: held({ "2.0.2": ["qs"], "2.0.4": null }) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { holdings: true } });
    // Holding nothing affected, it is no worse whether the judged release was examined or not.
    expect(of(facts({ held: held({ "2.0.2": [], "2.0.4": null }) }), "2.0.2")).toMatchObject({ worse: "no" });
    // A filter that names nothing: affected against a clean judged release holds more, against an affected one unknown.
    const unnamed = (unsafe: string[], notChecked: string[] = []) => ({ unsafe: (v: string) => unsafe.includes(v), notChecked: (v: string) => notChecked.includes(v), note: "note" });
    expect(of(facts({ held: unnamed(["2.0.2"]) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { holdsMore: true } });
    expect(of(facts({ held: unnamed(["2.0.2", "2.0.4"]) }), "2.0.2")).toMatchObject({ worse: "unknown", worseUnknown: { holdings: true } });
    expect(of(facts({ held: unnamed([], ["2.0.2"]) }), "2.0.2")).toMatchObject({ worse: "unknown" });
    // Worse by an advisory, it stays worse whatever it holds.
    expect(of(facts({ advisories: [adv("GHSA-firm", "2.0.0", "2.0.4")], held: held({ "2.0.2": null }) }), "2.0.2")).toMatchObject({ worse: "yes" });
  });

  it("L1: the named fix (equal, never at or above), with `from` in the range it closes; a twin; the young named fix below", () => {
    const fixAt = (fixed: string, introduced = "0") => adv("GHSA-fix", introduced, fixed);
    expect(facts({ advisories: [fixAt("2.0.4")] }).namedFix).toEqual(["GHSA-fix"]);
    expect(facts({ advisories: [fixAt("2.0.3")] }).namedFix).toEqual([]);
    expect(facts({ advisories: [fixAt("2.0.4")], from: "2.0.1" }).namedFix).toEqual(["GHSA-fix"]);
    // `from` outside the range that fixed event closes: no fix of `from`.
    expect(facts({ advisories: [fixAt("2.0.4", "2.0.2")], from: "2.0.1" }).namedFix).toEqual([]);
    // A presumed range names nothing.
    expect(facts({ advisories: [adv("GHSA-pres", "0", "2.0.4", { presumed: true })] }).namedFix).toEqual([]);
    // A twin: another key equal to the judged one in the ecosystem's order.
    const twinned = indexOf([...versions, ["2.0.4+build.1", 0.5]]);
    expect(facts({ index: twinned }).twin).toBe("2.0.4+build.1");
    expect(facts().twin).toBeNull();
    // The young named fix below: 2.0.3 young, named as fixed; 2.0.4 judged.
    const below = facts({ advisories: [fixAt("2.0.3")], young: (v) => v === "2.0.4" || v === "2.0.3" });
    expect(below.namedFixBelow).toEqual({ version: "2.0.3", publishedAt: daysAgo(100) });
    // Settled, it is no young fix to name.
    expect(facts({ advisories: [fixAt("2.0.3")] }).namedFixBelow).toBeNull();
    // With `from`: the fix of `from`, above it.
    expect(facts({ advisories: [fixAt("2.0.3")], young: (v) => v === "2.0.4" || v === "2.0.3", from: "2.0.1" }).fixedForFrom).toEqual({ "GHSA-fix": ["2.0.3"] });
  });

  it("L2: a release list read in part is said; PyPI: the judged release's first and newest file", () => {
    expect(facts({ index: { ...index, partial: true } }).releasesPartial).toBe(true);
    expect(facts().releasesPartial).toBe(false);
    const added = indexOf(versions, [], { "2.0.4": { publishedAt: daysAgo(400), newestFileAt: daysAgo(0.5) } });
    expect(facts({ index: added })).toMatchObject({ judgedPublishedAt: daysAgo(400), judgedNewestFileAt: daysAgo(0.5) });
  });
});

describe("standInCandidates and holdDatesWanted: what is examined or dated before the ruling", () => {
  const versions: History = [
    ["1.7.0", 700],
    ["1.8.0", 600],
    ["1.9.0", 500],
    ["2.0.0", 400],
    ["2.0.1", 300],
    ["2.0.2", 200],
    ["2.0.3", 100],
    ["2.0.4", 1],
  ];
  const index = { ecosystem: "npm", name: "fixture", releases: Object.fromEntries(versions.map(([version, d]) => [version, { version, publishedAt: daysAgo(d), withdrawn: null, deprecated: null }])) } as unknown as PackageReleaseIndex;
  const young = (v: string) => v === "2.0.4";
  const input = (over: Partial<HoldFactsInput> = {}): HoldFactsInput => ({ ecosystem: "npm", index, advisories: [], judged: "2.0.4", young, ...over });

  it("the newest two on the line, and the newest two below it on other lines", () => {
    expect(standInCandidates(input())).toEqual(["2.0.3", "2.0.2", "1.9.0", "1.8.0"]);
  });

  it("none for a judged release outside the hold", () => {
    expect(standInCandidates(input({ judged: "2.0.3" }))).toEqual([]);
    expect(holdDatesWanted(input({ judged: "2.0.3" }))).toEqual([]);
  });

  it("never one inside the hold, one an advisory shows worse, one below `from`, a withdrawn one, or the installed release when it is not to be named", () => {
    const firm = { id: "GHSA-firm", spans: [{ introduced: "2.0.2", fixed: "2.0.4", lastAffected: null }], versions: [], maintenance: false } as never;
    expect(standInCandidates(input({ advisories: [firm] }))).toEqual(["2.0.1", "2.0.0", "1.9.0", "1.8.0"]);
    expect(standInCandidates(input({ young: (v) => v === "2.0.4" || v === "2.0.3" }))).toEqual(["2.0.2", "2.0.1", "1.9.0", "1.8.0"]);
    expect(standInCandidates(input({ from: "2.0.1" }))).toEqual(["2.0.3", "2.0.2"]);
    expect(standInCandidates(input({ from: "2.0.1" }), "2.0.2")).toEqual(["2.0.3", "2.0.1"]);
    const yanked = { ...index, releases: { ...index.releases, "2.0.3": { ...index.releases["2.0.3"], withdrawn: "yanked" } } } as PackageReleaseIndex;
    expect(standInCandidates(input({ index: yanked }))).toEqual(["2.0.2", "2.0.1", "1.9.0", "1.8.0"]);
  });

  it("elsewhere (above it on other lines) only when its line is not established", () => {
    // Judged 1.9.0, young, with 1.8.0 and 1.7.0 young too: 1.x is not established.
    const lone = input({ judged: "1.9.0", young: (v) => v.startsWith("1.") });
    expect(standInCandidates(lone)).toEqual(["2.0.4", "2.0.3"]);
    expect(standInCandidates(input({ judged: "1.9.0", young: (v) => v === "1.9.0" }))).toEqual(["1.8.0", "1.7.0"]);
  });

  it("Go: the undated ones among them, and the newest two on the line and below it", () => {
    const undated = { ...index, releases: Object.fromEntries(Object.entries(index.releases).map(([v, r]) => [v, v === "2.0.4" ? r : { version: v, withdrawn: null, deprecated: null }])) } as unknown as PackageReleaseIndex;
    expect(holdDatesWanted(input({ index: undated }))).toEqual(expect.arrayContaining(["2.0.3", "2.0.2"]));
    expect(holdDatesWanted(input({ index: undated })).every((v) => !undated.releases[v].publishedAt)).toBe(true);
    // Dated already: nothing to read.
    expect(holdDatesWanted(input())).toEqual([]);
  });
});

describe("a release that an advisory is known to affect, while the advisory's range cannot decide `to`", () => {
  // GHSA-...-pres: 1.0.0 to 1.0.2 affected (a range opened by `introduced`), and a second range with a
  // fix and no `introduced` (read as presumed from the beginning), which cannot decide 1.0.5. OSV.dev's
  // answer names it for 1.0.1 only. 1.0.1 is past the hold, and no advisory it has is one 1.0.5 is
  // known to be free of: it holds 1.0.5 back. A check of 1.0.1 alone answers avoid, so it is not named
  // (up to v3 it was named, with "check it with dependency_check before writing it").
  beforeEach(() => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.1": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } });
    net.osv = [
      advisory("GHSA-pres-0000-0001", "npm", "fixpkg", null, {
        severity: "HIGH",
        extra: {
          affected: [
            {
              package: { name: "fixpkg", ecosystem: "npm" },
              ranges: [
                { type: "SEMVER", events: [{ introduced: "1.0.0" }, { fixed: "1.0.3" }] },
                { type: "SEMVER", events: [{ fixed: "9.0.0" }] },
              ],
            },
          ],
        } as never,
      }),
    ];
    stubNet(net);
  });

  it("holds the young release, and never names it to write", async () => {
    const [r] = (await check([{ ecosystem: "npm", package: "fixpkg", to: "1.0.5" }])).results;
    expect(r).toMatchObject({ to: "1.0.5", verdict: "wait" });
    expect(ageOf(r).evidence).toContain("Another release of fixpkg on its line (1.x) or below it that is past the hold is not shown worse than 1.0.5, and none can be named in its place (an advisory affects it whose range cannot decide 1.0.5), so the hold stands.");
    expect(ageOf(r).evidence).not.toContain("so it can be written instead");
    expect(r.reason).not.toContain("Settled release to write instead");
    expect(r.reason).toContain("None of the releases that hold 1.0.5 back can be named to write instead (release_age says why): wait until 1.0.5 clears the hold.");
    const [alone] = (await check([{ ecosystem: "npm", package: "fixpkg", to: "1.0.1" }])).results;
    expect(alone.verdict).toBe("avoid");
  });
});
