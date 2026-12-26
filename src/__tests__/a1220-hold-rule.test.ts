// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's one ruling (dependency-check-hold.ts holdRuling), branch by branch, on
 * plain data. Two review rounds found blockers in the two exceptions it replaces (a security-fix
 * exception with `from`, a waiver without), the second found their shape wrong (review 4,
 * 2026-12-20), and review 6 found the let-through resting on facts a publish token produces: what a
 * release holds, which releases are withdrawn, any release at or above a record's fix, a release
 * list read in part. v3: L1 (T is the named fix), L2 (the facts are whole), L3 (nothing settled can
 * take its place, withdrawn releases counted), L4 (with no `from`, a settled neighbour). The
 * end-to-end cases are in a1220-hold-rule-oracle.test.ts and the a1220-review6 tests.
 */

import { describe, it, expect } from "vitest";
import { heldBackReasons, holdRuling, nameable, standInPlace, type HoldInput, type HoldRelease, type HoldRuling, type Tri } from "../tools/dependency-check-hold.js";

/** A release of the pool; on T's line and below T unless said otherwise. */
const rel = (version: string, settled: Tri, worse: Tri, over: Partial<HoldRelease> = {}): HoldRelease => ({
  version,
  onLine: true,
  belowT: true,
  settled,
  ...(settled === "unknown" ? { settledUnknown: "no_date" as const } : {}),
  worse,
  ...(worse === "unknown" ? { worseUnknown: { range: true } } : {}),
  ...over,
});

/** An established line, no `from`, T the named fix, the lists whole and the facts built. */
const input = (releases: HoldRelease[], over: Partial<HoldInput> = {}): HoldInput => ({
  releases,
  lineEstablished: true,
  line: "1.x",
  from: false,
  aboveFrom: false,
  namedFix: ["GHSA-named"],
  listIncomplete: false,
  factsBuilt: true,
  ...over,
});

const ground = (i: HoldInput) => holdRuling(i).ground;

describe("L2: not shown when the advisory list or the release list is not whole, or the facts were not built", () => {
  it("an incomplete advisory list waits, whatever the releases are, and is asked first", () => {
    const stand = [rel("1.0.3", "yes", "no")];
    expect(holdRuling(input(stand, { listIncomplete: true }))).toMatchObject({ ruling: "wait", ground: "not_shown", why: "list_incomplete" });
    expect(holdRuling(input([], { listIncomplete: true, factsBuilt: false }))).toMatchObject({ why: "list_incomplete" });
    // Not even the named fix with nothing beside it gets through.
    expect(holdRuling(input([], { listIncomplete: true, from: true, aboveFrom: true })).ruling).toBe("wait");
  });

  it("facts that were not built wait", () => {
    expect(holdRuling(input([rel("1.0.0", "yes", "yes")], { factsBuilt: false }))).toMatchObject({ ruling: "wait", ground: "not_shown", why: "not_compared" });
    expect(holdRuling(input([], { factsBuilt: false, from: true, aboveFrom: true })).ruling).toBe("wait");
  });

  it("a release list read in part waits (review 6, R6-3), even with every release read worse", () => {
    expect(holdRuling(input([rel("1.0.0", "yes", "yes")], { releasesPartial: true }))).toMatchObject({ ruling: "wait", ground: "not_shown", why: "releases_partial" });
    expect(holdRuling(input([rel("1.0.0", "yes", "yes")], { releasesPartial: true, from: true, aboveFrom: true })).ruling).toBe("wait");
  });
});

describe("L3: a neighbour that is not worse holds T back; it is named only when it can be", () => {
  it("each combination of settled and worse: settled yes or unknown, and worse no or unknown, holds T back", () => {
    const all: Tri[] = ["yes", "no", "unknown"];
    for (const settled of all) {
      for (const worse of all) {
        const r = holdRuling(input([rel("1.0.3", settled, worse)]));
        const holds = settled !== "no" && worse !== "yes";
        // Not held back: let through only on a settled neighbour (L4), every one worse.
        expect(r.ruling === "wait", `${settled}/${worse}`).toBe(!(settled === "yes" && worse === "yes"));
        expect(r.ground === "stand_in", `${settled}/${worse}`).toBe(settled === "yes" && worse === "no");
        if (holds && !(settled === "yes" && worse === "no")) expect(r.ground, `${settled}/${worse}`).toBe("maybe");
      }
    }
    expect(holdRuling(input([rel("1.0.3", "yes", "no")]))).toMatchObject({ ruling: "wait", ground: "stand_in", standIn: { version: "1.0.3" }, preferred: false });
  });

  it("a withdrawn release holds T back, and is never named (review 6, R6-6)", () => {
    const r = holdRuling(input([rel("1.0.0", "yes", "yes"), rel("1.0.2", "yes", "no", { withdrawn: true }), rel("1.0.3", "yes", "no", { withdrawn: true })]));
    expect(r).toMatchObject({ ruling: "wait", ground: "maybe", count: 2, withdrawn: 2 });
    // Beside one that can be named, that one is named.
    expect(holdRuling(input([rel("1.0.2", "yes", "no"), rel("1.0.3", "yes", "no", { withdrawn: true })]))).toMatchObject({ ground: "stand_in", standIn: { version: "1.0.2" } });
    // A withdrawn release worse than T is worse: it does not hold T back.
    expect(ground(input([rel("1.0.2", "yes", "yes", { withdrawn: true })]))).toBe("no_settled_safe_release");
  });

  it("one too far back holds T back, and is never named (review 6, W3)", () => {
    expect(holdRuling(input([rel("0.1.13", "yes", "no", { onLine: false, farBack: true })]))).toMatchObject({ ground: "maybe", count: 1, farBack: 1 });
  });

  it("one an advisory is known to affect while its range cannot decide T holds T back, and is never named", () => {
    expect(holdRuling(input([rel("1.0.1", "yes", "no", { knownAffected: true })]))).toMatchObject({ ground: "maybe", count: 1, knownAffected: 1 });
  });

  it("what it holds never makes it worse (review 6, R6-1): unknown, holding T back, never named", () => {
    const holdsMore = rel("1.0.2", "yes", "unknown", { worseUnknown: { holdsMore: true } });
    expect(holdRuling(input([rel("1.0.0", "yes", "yes"), holdsMore]))).toMatchObject({ ground: "maybe", count: 1, holdsMore: 1, holdings: 0 });
    expect(holdRuling(input([holdsMore], { from: true, aboveFrom: true }))).toMatchObject({ ground: "maybe" });
  });

  it("nameable: settled, not worse, nothing unknown, not withdrawn, not too far back", () => {
    expect(nameable(rel("1.0.3", "yes", "no"))).toBe(true);
    for (const over of [{ withdrawn: true }, { farBack: true }, { knownAffected: true }]) expect(nameable(rel("1.0.3", "yes", "no", over))).toBe(false);
    expect(nameable(rel("1.0.3", "unknown", "no"))).toBe(false);
    expect(nameable(rel("1.0.3", "yes", "unknown"))).toBe(false);
  });

  it("a stand-in outranks every ground for letting through, and L1 failing", () => {
    const releases = [rel("1.0.0", "yes", "yes"), rel("1.0.3", "yes", "no")];
    expect(ground(input(releases, { from: true, aboveFrom: true }))).toBe("stand_in");
    expect(ground(input(releases))).toBe("stand_in");
    expect(ground(input(releases, { namedFix: [] }))).toBe("stand_in");
  });

  it("names the range check's settled pick when it is a stand-in", () => {
    const releases = [rel("1.0.1", "yes", "no"), rel("1.0.2", "yes", "no"), rel("1.0.4", "yes", "no", { belowT: false })];
    expect(holdRuling(input(releases, { preferred: "1.0.1" }))).toMatchObject({ standIn: { version: "1.0.1" }, preferred: true });
    // A pick that is not a stand-in (worse unknown) is not named; the order below names one.
    const unsure = [rel("1.0.1", "yes", "unknown"), rel("1.0.2", "yes", "no")];
    expect(holdRuling(input(unsure, { preferred: "1.0.1" }))).toMatchObject({ standIn: { version: "1.0.2" }, preferred: false });
    // Nor one that cannot be named.
    expect(holdRuling(input([rel("1.0.1", "yes", "no", { withdrawn: true }), rel("1.0.2", "yes", "no")], { preferred: "1.0.1" }))).toMatchObject({ standIn: { version: "1.0.2" }, preferred: false });
    // One that is not in the pool at all is not named either.
    expect(holdRuling(input(releases, { preferred: "9.9.9" }))).toMatchObject({ standIn: { version: "1.0.4" }, preferred: false });
  });

  it("else the newest on T's line (above T too), else the newest below T, else the newest anywhere", () => {
    const line = [rel("0.9.0", "yes", "no", { onLine: false }), rel("1.0.1", "yes", "no"), rel("1.0.4", "yes", "no", { belowT: false }), rel("1.0.5", "yes", "yes", { belowT: false })];
    expect(holdRuling(input(line))).toMatchObject({ standIn: { version: "1.0.4" } });
    const below = [rel("0.8.0", "yes", "no", { onLine: false }), rel("0.9.0", "yes", "no", { onLine: false }), rel("1.0.1", "yes", "yes")];
    expect(holdRuling(input(below))).toMatchObject({ standIn: { version: "0.9.0" } });
    // A line that is not established: the neighbourhood is every release, above T on other lines too.
    const anywhere = [rel("1.0.1", "yes", "yes"), rel("3.0.0", "yes", "no", { onLine: false, belowT: false }), rel("3.1.0", "yes", "no", { onLine: false, belowT: false })];
    expect(holdRuling(input(anywhere, { lineEstablished: false }))).toMatchObject({ standIn: { version: "3.1.0" } });
  });

  it("on an established line, a release on another line above T is outside the neighbourhood", () => {
    const over = [rel("3.0.0", "yes", "no", { onLine: false, belowT: false })];
    expect(ground(input(over))).toBe("plain");
    expect(ground(input(over, { lineEstablished: false }))).toBe("stand_in");
    // Also for the named fix with `from`: it is not held for a newer line's settled release.
    expect(ground(input([rel("1.0.0", "yes", "yes"), ...over], { from: true, aboveFrom: true }))).toBe("security_fix");
  });

  it("the reasons none is named are counted, each release once in `count` and once per reason", () => {
    expect(holdRuling(input([rel("1.0.3", "yes", "unknown", { worseUnknown: { holdings: true } })]))).toMatchObject({ ruling: "wait", ground: "maybe", count: 1, noDate: 0, ageUnread: 0, range: 0, holdings: 1 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "no")]))).toMatchObject({ ground: "maybe", count: 1, noDate: 1 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "no", { settledUnknown: "age_unread" })]))).toMatchObject({ ground: "maybe", ageUnread: 1, noDate: 0 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "unknown", { worseUnknown: { range: true, holdings: true } })]))).toMatchObject({ ground: "maybe", count: 1, noDate: 1, range: 1, unfixed: 0, holdings: 1 });
    expect(holdRuling(input([rel("1.0.3", "yes", "unknown", { worseUnknown: { unfixed: true } })]))).toMatchObject({ ground: "maybe", count: 1, range: 0, unfixed: 1, holdings: 0 });
    const releases = [
      rel("1.0.1", "unknown", "no"),
      rel("1.0.2", "yes", "unknown", { worseUnknown: { range: true } }),
      rel("1.0.3", "unknown", "unknown", { worseUnknown: { holdings: true } }),
      rel("1.0.4", "no", "no"),
      rel("1.0.5", "unknown", "yes"),
      rel("1.0.6", "yes", "no", { withdrawn: true, farBack: true }),
    ];
    expect(holdRuling(input(releases))).toMatchObject({ ground: "maybe", count: 4, noDate: 2, ageUnread: 0, range: 1, holdings: 1, withdrawn: 1, farBack: 1 });
  });

  it("is not a release inside the hold, or one worse than T", () => {
    for (const r of [rel("1.0.3", "no", "unknown"), rel("1.0.3", "no", "no"), rel("1.0.3", "unknown", "yes"), rel("1.0.3", "yes", "yes")]) expect(ground(input([r]))).not.toBe("maybe");
  });
});

describe("L1: T is the named fix", () => {
  const worse = [rel("1.0.0", "yes", "yes"), rel("1.0.2", "yes", "yes"), rel("1.0.4", "no", "no")];

  it("no record names T as fixed: never let through, with `from` or without (review 6, R6-2)", () => {
    expect(holdRuling(input(worse, { namedFix: [] }))).toMatchObject({ ruling: "wait", ground: "plain", fix: "not_named" });
    expect(holdRuling(input(worse, { namedFix: [], from: true, aboveFrom: true }))).toMatchObject({ ruling: "wait", ground: "plain", fix: "not_named" });
  });

  it("a twin: never let through", () => {
    expect(holdRuling(input(worse, { twin: "1.0.5.0" }))).toMatchObject({ ruling: "wait", ground: "plain", fix: "twin", twin: "1.0.5.0" });
    expect(holdRuling(input(worse, { twin: "1.0.5+b", from: true, aboveFrom: true })).ruling).toBe("wait");
  });

  it("a PyPI release given a file inside the hold, its first past it: never let through", () => {
    expect(holdRuling(input(worse, { fileAdded: true }))).toMatchObject({ ruling: "wait", ground: "plain", fix: "file_added" });
    expect(holdRuling(input(worse, { fileAdded: true, from: true, aboveFrom: true })).ruling).toBe("wait");
  });

  it("with `from`: T must be above it", () => {
    expect(holdRuling(input(worse, { from: true, aboveFrom: false }))).toMatchObject({ ground: "plain", fix: "not_upgrade" });
  });

  it("the order it is read in: a file added, a twin, an upgrade, a record", () => {
    expect(holdRuling(input([], { fileAdded: true, twin: "x", from: true, aboveFrom: false, namedFix: [] })).fix).toBe("file_added");
    expect(holdRuling(input([], { twin: "x", from: true, aboveFrom: false, namedFix: [] })).fix).toBe("twin");
    expect(holdRuling(input([], { from: true, aboveFrom: false, namedFix: [] })).fix).toBe("not_upgrade");
    expect(holdRuling(input([], { from: true, aboveFrom: true, namedFix: [] })).fix).toBe("not_named");
    expect(holdRuling(input([], { from: true, aboveFrom: true })).fix).toBe("named");
  });
});

describe("L4 and the let-through", () => {
  const worse = [rel("1.0.0", "yes", "yes"), rel("1.0.2", "yes", "yes"), rel("1.0.4", "no", "no")];

  it("with `from`: the named fix above it, every neighbour inside the hold or worse", () => {
    expect(holdRuling(input(worse, { from: true, aboveFrom: true }))).toMatchObject({ ruling: "let_through", ground: "security_fix", settled: 2 });
    // With nothing settled beside it at all: still let through (holding back leaves `from`, which it fixes).
    expect(holdRuling(input([rel("1.0.4", "no", "no")], { from: true, aboveFrom: true }))).toMatchObject({ ground: "security_fix", settled: 0 });
  });

  it("without `from`: at least one settled release in the neighbourhood, each worse", () => {
    expect(holdRuling(input(worse))).toMatchObject({ ruling: "let_through", ground: "no_settled_safe_release", settled: 2 });
    // `aboveFrom` means nothing without `from`.
    expect(ground(input(worse, { aboveFrom: true }))).toBe("no_settled_safe_release");
    // Nothing settled (every release young, or none at all): the hold stands.
    expect(ground(input([rel("1.0.4", "no", "no"), rel("1.0.5", "no", "yes")]))).toBe("plain");
    expect(ground(input([]))).toBe("plain");
    // A neighbour of an age not known that is worse holds nothing back, and counts for nothing.
    expect(ground(input([rel("1.0.3", "unknown", "yes")]))).toBe("plain");
  });

  it("a settled release outside the neighbourhood is no ground", () => {
    const over = [rel("3.0.0", "yes", "yes", { onLine: false, belowT: false })];
    expect(ground(input(over))).toBe("plain");
    expect(ground(input(over, { lineEstablished: false }))).toBe("no_settled_safe_release");
  });
});

describe("what the ruling carries for its words", () => {
  it("T's line, whether it is established, and L1's standing, on every ruling", () => {
    for (const i of [input([], { listIncomplete: true }), input([rel("1.0.3", "yes", "no")]), input([rel("1.0.3", "unknown", "no")]), input([rel("1.0.0", "yes", "yes")]), input([])]) {
      expect(holdRuling({ ...i, line: "2.x", lineEstablished: false })).toMatchObject({ line: "2.x", established: false, fix: "named", namedFix: ["GHSA-named"], twin: null, namedFixBelow: null, fixedForFrom: {} });
    }
    expect(holdRuling({ ...input([]), line: undefined })).toMatchObject({ line: null });
    const below = { version: "1.0.4", publishedAt: "2026-12-01T00:00:00Z" };
    expect(holdRuling(input([], { namedFix: [], namedFixBelow: below, fixedForFrom: { "GHSA-a": ["1.0.4"] } }))).toMatchObject({ namedFixBelow: below, fixedForFrom: { "GHSA-a": ["1.0.4"] } });
  });

  it("where a stand-in is, in words", () => {
    expect(standInPlace(rel("1.0.3", "yes", "no"), "1.0.5", "1.x")).toBe("on 1.0.5's line (1.x)");
    expect(standInPlace(rel("1.0.5", "yes", "no", { onLine: false, line: "1.x" }), "2.0.1", "2.x")).toBe("on another line (1.x), below 2.0.1");
    expect(standInPlace(rel("0.13.17", "yes", "no", { onLine: false, belowT: false, line: "0.13.x" }), "0.14.0", "0.14.x")).toBe("on another line (0.13.x)");
    expect(standInPlace(rel("1.0.3", "yes", "no", { onLine: false, line: null }), "2.0.0", null)).toBe("on another line, below 2.0.0");
    expect(standInPlace(rel("1.0.3", "yes", "no"), "1.0.5", null)).toBe("on 1.0.5's line");
  });

  it("why none is named, one reason per kind, counted", () => {
    const m = holdRuling(input([rel("1.0.1", "yes", "no", { withdrawn: true }), rel("1.0.2", "yes", "no", { farBack: true })])) as Extract<HoldRuling, { ground: "maybe" }>;
    expect(heldBackReasons(m, "1.0.5")).toBe(
      "1 of them was withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes 1.0.5 can do; 1 of them is more than a major below 1.0.5 or more than 18 months old, too far back to name",
    );
    const one = holdRuling(input([rel("1.0.2", "yes", "unknown", { worseUnknown: { holdsMore: true } })])) as Extract<HoldRuling, { ground: "maybe" }>;
    expect(heldBackReasons(one, "1.0.5")).toBe("it holds or requires an affected dependency that 1.0.5 does not, and what 1.0.5 holds is its publisher's choice, so that makes it no worse");
  });
});
