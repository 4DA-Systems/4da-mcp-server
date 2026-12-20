// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's one ruling (dependency-check-hold.ts holdRuling), branch by branch, on
 * plain data. Two review rounds found blockers in the two exceptions it replaces (a security-fix
 * exception with `from`, a waiver without), and the second found their shape wrong: a settled
 * release was judged on its own rather than against `to`, prereleases never stood in, the waiver
 * read `to`'s line alone, and the range asked for changed the ruling (review 4, 2026-12-20). The
 * end-to-end cases are in a1220-hold-rule-oracle.test.ts and zz-review4's successors.
 */

import { describe, it, expect } from "vitest";
import { holdRuling, standInPlace, type HoldInput, type HoldRelease, type Tri } from "../tools/dependency-check-hold.js";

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

/** An established line, no `from`, the list complete and the facts built. */
const input = (releases: HoldRelease[], over: Partial<HoldInput> = {}): HoldInput => ({
  releases,
  lineEstablished: true,
  line: "1.x",
  from: false,
  aboveFrom: false,
  fixes: false,
  listIncomplete: false,
  factsBuilt: true,
  ...over,
});

const ground = (i: HoldInput) => holdRuling(i).ground;

describe("(a) not shown: the list is incomplete, or the facts were not built", () => {
  it("an incomplete advisory list waits, whatever the releases are, and is asked first", () => {
    const stand = [rel("1.0.3", "yes", "no")];
    expect(holdRuling(input(stand, { listIncomplete: true }))).toMatchObject({ ruling: "wait", ground: "not_shown", why: "list_incomplete" });
    expect(holdRuling(input([], { listIncomplete: true, factsBuilt: false }))).toMatchObject({ why: "list_incomplete" });
    // Not even a security fix with nothing beside it gets through.
    expect(holdRuling(input([], { listIncomplete: true, from: true, aboveFrom: true, fixes: true })).ruling).toBe("wait");
  });

  it("facts that were not built wait", () => {
    expect(holdRuling(input([rel("1.0.0", "yes", "yes")], { factsBuilt: false }))).toMatchObject({ ruling: "wait", ground: "not_shown", why: "not_compared" });
    expect(holdRuling(input([], { factsBuilt: false, from: true, aboveFrom: true, fixes: true })).ruling).toBe("wait");
  });
});

describe("(b) a stand-in: settled yes and worse no", () => {
  it("waits, and only that combination stands in", () => {
    const all: Tri[] = ["yes", "no", "unknown"];
    for (const settled of all) {
      for (const worse of all) {
        const r = holdRuling(input([rel("1.0.3", settled, worse)]));
        expect(r.ground === "stand_in", `${settled}/${worse}`).toBe(settled === "yes" && worse === "no");
      }
    }
    expect(holdRuling(input([rel("1.0.3", "yes", "no")]))).toMatchObject({ ruling: "wait", ground: "stand_in", standIn: { version: "1.0.3" }, preferred: false });
  });

  it("a stand-in outranks a security fix and the waiver's ground", () => {
    const releases = [rel("1.0.0", "yes", "yes"), rel("1.0.3", "yes", "no")];
    expect(ground(input(releases, { from: true, aboveFrom: true, fixes: true }))).toBe("stand_in");
    expect(ground(input(releases))).toBe("stand_in");
  });

  it("names the range check's settled pick when it is a stand-in", () => {
    const releases = [rel("1.0.1", "yes", "no"), rel("1.0.2", "yes", "no"), rel("1.0.4", "yes", "no", { belowT: false })];
    expect(holdRuling(input(releases, { preferred: "1.0.1" }))).toMatchObject({ standIn: { version: "1.0.1" }, preferred: true });
    // A pick that is not a stand-in (worse unknown) is not named; the order below names one.
    const unsure = [rel("1.0.1", "yes", "unknown"), rel("1.0.2", "yes", "no")];
    expect(holdRuling(input(unsure, { preferred: "1.0.1" }))).toMatchObject({ standIn: { version: "1.0.2" }, preferred: false });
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
    // Also for the security fix: it is not held for a newer line's settled release.
    expect(ground(input([rel("1.0.0", "yes", "yes"), ...over], { from: true, aboveFrom: true, fixes: true }))).toBe("security_fix");
  });
});

describe("(c) one that may be a stand-in: settled yes or unknown, worse no or unknown", () => {
  it("waits for each such combination, and counts why", () => {
    expect(holdRuling(input([rel("1.0.3", "yes", "unknown", { worseUnknown: { holdings: true } })]))).toMatchObject({ ruling: "wait", ground: "maybe", count: 1, noDate: 0, ageUnread: 0, range: 0, holdings: 1 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "no")]))).toMatchObject({ ground: "maybe", count: 1, noDate: 1 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "no", { settledUnknown: "age_unread" })]))).toMatchObject({ ground: "maybe", ageUnread: 1, noDate: 0 });
    expect(holdRuling(input([rel("1.0.3", "unknown", "unknown", { worseUnknown: { range: true, holdings: true } })]))).toMatchObject({ ground: "maybe", count: 1, noDate: 1, range: 1, unfixed: 0, holdings: 1 });
    // An advisory affects it and names no fixed release: T is only outside what its record lists.
    expect(holdRuling(input([rel("1.0.3", "yes", "unknown", { worseUnknown: { unfixed: true } })]))).toMatchObject({ ground: "maybe", count: 1, range: 0, unfixed: 1, holdings: 0 });
    // And it holds T even where every other release is worse and T fixes what affects `from`.
    const unfixed = [rel("1.0.0", "yes", "yes"), rel("1.0.3", "yes", "unknown", { worseUnknown: { unfixed: true } })];
    expect(ground(input(unfixed, { from: true, aboveFrom: true, fixes: true }))).toBe("maybe");
    expect(ground(input(unfixed))).toBe("maybe");
  });

  it("carries the declared fixes for the words, unchanged", () => {
    expect(holdRuling(input([], { declaredFixes: ["GHSA-a"] }))).toMatchObject({ declaredFixes: ["GHSA-a"] });
    expect(holdRuling(input([]))).not.toHaveProperty("declaredFixes");
  });

  it("several, each counted once in `count` and once per reason", () => {
    const releases = [
      rel("1.0.1", "unknown", "no"),
      rel("1.0.2", "yes", "unknown", { worseUnknown: { range: true } }),
      rel("1.0.3", "unknown", "unknown", { worseUnknown: { holdings: true } }),
      rel("1.0.4", "no", "no"),
      rel("1.0.5", "unknown", "yes"),
    ];
    expect(holdRuling(input(releases))).toMatchObject({ ground: "maybe", count: 3, noDate: 2, ageUnread: 0, range: 1, holdings: 1 });
  });

  it("outranks both grounds for letting through", () => {
    const releases = [rel("1.0.0", "yes", "yes"), rel("1.0.3", "unknown", "no")];
    expect(ground(input(releases, { from: true, aboveFrom: true, fixes: true }))).toBe("maybe");
    expect(ground(input(releases))).toBe("maybe");
  });

  it("is not a release inside the hold, or one worse than T", () => {
    for (const r of [rel("1.0.3", "no", "unknown"), rel("1.0.3", "no", "no"), rel("1.0.3", "unknown", "yes"), rel("1.0.3", "yes", "yes")]) expect(ground(input([r]))).not.toBe("maybe");
  });
});

describe("(d) let through", () => {
  const worse = [rel("1.0.0", "yes", "yes"), rel("1.0.2", "yes", "yes"), rel("1.0.4", "no", "no")];

  it("with `from`: T above it and fixing an advisory that affects it", () => {
    expect(holdRuling(input(worse, { from: true, aboveFrom: true, fixes: true }))).toMatchObject({ ruling: "let_through", ground: "security_fix", settled: 2 });
    // With nothing settled beside it at all: still let through (holding back leaves `from`, which it fixes).
    expect(holdRuling(input([rel("1.0.4", "no", "no")], { from: true, aboveFrom: true, fixes: true }))).toMatchObject({ ground: "security_fix", settled: 0 });
    // Not an upgrade, or fixing nothing: plain.
    expect(ground(input(worse, { from: true, aboveFrom: false, fixes: true }))).toBe("plain");
    expect(ground(input(worse, { from: true, aboveFrom: true, fixes: false }))).toBe("plain");
  });

  it("without `from`: at least one settled release in the neighbourhood, each worse", () => {
    expect(holdRuling(input(worse))).toMatchObject({ ruling: "let_through", ground: "no_settled_safe_release", settled: 2 });
    // `fixes` and `aboveFrom` mean nothing without `from`.
    expect(ground(input(worse, { fixes: true, aboveFrom: true }))).toBe("no_settled_safe_release");
    // Nothing settled (every release young, or none at all): the hold stands.
    expect(ground(input([rel("1.0.4", "no", "no"), rel("1.0.5", "no", "yes")]))).toBe("plain");
    expect(ground(input([]))).toBe("plain");
  });

  it("a settled release outside the neighbourhood is no ground", () => {
    const over = [rel("3.0.0", "yes", "yes", { onLine: false, belowT: false })];
    expect(ground(input(over))).toBe("plain");
    expect(ground(input(over, { lineEstablished: false }))).toBe("no_settled_safe_release");
  });
});

describe("(e) otherwise the plain hold", () => {
  it("waits", () => {
    expect(holdRuling(input([]))).toEqual({ ruling: "wait", ground: "plain", line: "1.x", established: true });
    expect(holdRuling(input([], { from: true }))).toMatchObject({ ruling: "wait", ground: "plain" });
  });
});

describe("what the ruling carries for its words", () => {
  it("T's line and whether it is established, on every ruling", () => {
    for (const i of [input([], { listIncomplete: true }), input([rel("1.0.3", "yes", "no")]), input([rel("1.0.3", "unknown", "no")]), input([rel("1.0.0", "yes", "yes")]), input([])]) {
      expect(holdRuling({ ...i, line: "2.x", lineEstablished: false })).toMatchObject({ line: "2.x", established: false });
    }
    expect(holdRuling({ ...input([]), line: undefined })).toMatchObject({ line: null });
  });

  it("where a stand-in is, in words", () => {
    expect(standInPlace(rel("1.0.3", "yes", "no"), "1.0.5", "1.x")).toBe("on 1.0.5's line (1.x)");
    expect(standInPlace(rel("1.0.5", "yes", "no", { onLine: false, line: "1.x" }), "2.0.1", "2.x")).toBe("on another line (1.x), below 2.0.1");
    expect(standInPlace(rel("0.13.17", "yes", "no", { onLine: false, belowT: false, line: "0.13.x" }), "0.14.0", "0.14.x")).toBe("on another line (0.13.x)");
    expect(standInPlace(rel("1.0.3", "yes", "no", { onLine: false, line: null }), "2.0.0", null)).toBe("on another line, below 2.0.0");
    expect(standInPlace(rel("1.0.3", "yes", "no"), "1.0.5", null)).toBe("on 1.0.5's line");
  });
});
