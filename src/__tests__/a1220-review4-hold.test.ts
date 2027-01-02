// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967 (the release-age hold as fixed after review 3): the reviewer's own repro tests
 * (zz-review4-hold.test.ts). Each states the correct behaviour, and each failed before the fix.
 *
 * F1 (BLOCKER) A stand-in is judged on its own advisories, absolutely, not against `to`'s: a settled
 *    release that carries the same fix and exactly the advisories `to` carries (an open low advisory,
 *    an exact pin of the same affected dependency, the same Python requirement) is not counted, so the
 *    young `to` is let through as "the fix no settled release carries": release_age proceed, item
 *    review (the guard hook lets review through).
 * F2 (BLOCKER) A prerelease `to` never has a stand-in (stand-ins are stable only): a beta half a day old
 *    answers proceed from an affected stable `from` while the previous beta, 100 days old, carries the
 *    same fix and answers proceed itself. Asked without `from`, the same beta waits.
 * F3 (BLOCKER, rule) The waiver (no `from`) reads `to`'s line alone: `latest` and a range that itself
 *    names a settled safe release (`>=1.0.0`, "Safe in >=1.0.0: newest 1.9.0") answer proceed for a
 *    release half a day old, "a vulnerable release is the worse risk", and in the range's answer
 *    "(dependency_check says wait for it)" beside that proceed.
 * F4 (ORDINARY) The same young release, asked as `1.0.5`, `=1.0.5` or `1.x`, proceeds (a long-term
 *    line's fresh fix is not held because a newer major carried it longer); asked as `^1.0.5`, `~1.0.5`
 *    or a bare crates.io `1.0.5` (how Cargo.toml writes every version) it waits, "on a line that new".
 * F5 (ORDINARY) too_new_note says "(dependency_check says wait for it)" of a release that
 *    dependency_check, asked with the same `from`, lets through.
 * F6 (MINOR) A wait because a settled release on another line carries the fix says "none is named
 *    to write instead", and attaches no range_check, while that release answers proceed.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import type { Signal } from "../tools/dependency-check-signals.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let net: Net;
let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>, live = new LiveIntelligence(new Database(":memory:"))) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, live, { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Signal[]).find((s) => s.id === "release_age")!;
/** What the guard hook lets through to an install. */
const LET_THROUGH = ["proceed", "review"];

function liveFor(files: Record<string, string>): LiveIntelligence {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz4-"));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), body);
  const live = new LiveIntelligence(new Database(":memory:"));
  vi.spyOn(live, "getProjectRoot").mockReturnValue(dir);
  return live;
}

describe("F1: a settled release that carries the same fix and nothing `to` does not carry stands in", () => {
  it("an open low advisory on both: the young release is held, not let through as review", async () => {
    // A (critical) affects 1.0.0, fixed in 1.0.5 (100 days old). B (low, no fix) affects 1.0.5 and the young 1.0.6.
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.5": { at: daysAgo(100) },
      "1.0.6": { at: daysAgo(0.5) },
    });
    net.osv = [
      advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.5", { severity: "CRITICAL" }),
      advisory("GHSA-bbbb-2222-0002", "npm", "fixpkg", null, { severity: "LOW", introduced: "1.0.5" }),
    ];
    stubNet(net);
    // 1.0.5 itself: review (B), as 1.0.6 would be once settled.
    expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" })).verdict).toBe("review");
    for (const to of ["1.0.6", "latest", "1.x"]) {
      const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to });
      expect(r.to).toBe("1.0.6");
      // Before the fix: release_age proceed ("no release on its line (1.x) past the hold above 1.0.0 is free of
      // known advisories; a security fix is not held back"), verdict review: let through.
      expect(ageOf(r).effect, `${to}: ${ageOf(r).evidence}`).toBe("wait");
      expect(LET_THROUGH).not.toContain(r.verdict);
    }
  });

  it("npm: both exact-pin the same affected dependency", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400), dependencies: { heldep: "1.2.3" } },
      "1.0.5": { at: daysAgo(100), dependencies: { heldep: "1.2.3" } },
      "1.0.6": { at: daysAgo(0.5), dependencies: { heldep: "1.2.3" } },
    });
    net.npm.heldep = npmDoc("heldep", { "1.2.3": { at: daysAgo(900) } });
    net.osv = [
      advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.5", { severity: "CRITICAL" }),
      advisory("GHSA-hhhh-3333-0003", "npm", "heldep", null, { severity: "MODERATE" }),
    ];
    stubNet(net);
    expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" })).verdict).toBe("review");
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.6" });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(LET_THROUGH).not.toContain(r.verdict);
  });

  it("PyPI: both need a newer Python than the project declares", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400), requires_python: ">=3.7" }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(100), requires_python: ">=3.10" }],
        "1.0.6": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.10" }],
      },
      requires: { "1.0.0": [], "1.0.5": [], "1.0.6": [] },
    };
    net.osv = [advisory("PYSEC-2026-7001", "PyPI", "fixpy", "1.0.5", { severity: "CRITICAL" })];
    stubNet(net);
    const live = liveFor({ "pyproject.toml": '[project]\nname = "app"\nrequires-python = ">=3.9"\n' });
    expect((await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.5" }, live)).verdict).toBe("review");
    const r = await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.6" }, live);
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(LET_THROUGH).not.toContain(r.verdict);
  });

  it("PyPI: the named fix, beside a settled release no worse that needs the same newer Python, is held for it", async () => {
    // 1.0.6, half a day old, is the release PYSEC-2026-7002 names as fixed for 1.0.0; 1.0.7, past the hold and
    // clear of it, needs Python 3.10 as 1.0.6 does, which the project (>=3.9) does not give either of them:
    // a release the project's Python cannot install stands in for one it cannot install either (v3, L3).
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400), requires_python: ">=3.7" }],
        "1.0.7": [{ upload_time_iso_8601: daysAgo(100), requires_python: ">=3.10" }],
        "1.0.6": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.10" }],
      },
      requires: { "1.0.0": [], "1.0.6": [], "1.0.7": [] },
    };
    net.osv = [advisory("PYSEC-2026-7002", "PyPI", "fixpy", "1.0.6", { severity: "CRITICAL" })];
    stubNet(net);
    const live = liveFor({ "pyproject.toml": '[project]\nname = "app"\nrequires-python = ">=3.9"\n' });
    const r = await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.0", to: "1.0.6" }, live);
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
    expect(ageOf(r).evidence).toContain("1.0.7 on 1.0.6's line (==1.0.*), past the hold");
  });
});

describe("F2: a prerelease `to` and a settled prerelease of the same series that carries the fix", () => {
  beforeEach(() => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.1.0-beta.1": { at: daysAgo(100) },
      "1.1.0-beta.2": { at: daysAgo(0.5) },
    });
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.1.0-beta.1", { severity: "HIGH" })];
    stubNet(net);
  });

  it("the young beta is held from 1.0.0, as it is with no `from`", async () => {
    expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.1.0-beta.1" })).verdict).toBe("proceed");
    expect((await check({ ecosystem: "npm", package: "fixpkg", to: "1.1.0-beta.2" })).verdict).toBe("wait");
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.1.0-beta.2" });
    // Before the fix: proceed, "no release on its line (1.x) past the hold above 1.0.0 is free of known advisories".
    expect(r.verdict, ageOf(r).evidence).toBe("wait");
  });
});

describe("F3: the waiver, with a settled clean release in the range asked or on the line before", () => {
  beforeEach(() => {
    // 1.9.0 clean, 400 days old; 2.0.0 affected (a 2.x-only advisory); its fix 2.0.1 is half a day old.
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.9.0": { at: daysAgo(400) },
      "2.0.0": { at: daysAgo(100) },
      "2.0.1": { at: daysAgo(0.5) },
    });
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "2.0.1", { severity: "HIGH", introduced: "2.0.0" })];
    stubNet(net);
  });

  it("a range that names 1.9.0 as its newest safe release does not answer proceed for the young 2.0.1 it installs", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: ">=1.0.0" });
    expect(r.range_check.newest_safe_in_range).toBe("1.9.0");
    // Before the fix: proceed, "a vulnerable release is the worse risk, so the hold is not applied", and in the
    // same answer "2.0.1 is safe but published under 3 days ago, inside the release hold (dependency_check says wait for it)".
    expect(r.verdict, r.reason).not.toBe("proceed");
  });

  it("`latest` for a new dependency: holding 2.0.1 back does not leave only releases with an advisory", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(r.to).toBe("2.0.1");
    expect(r.verdict, r.reason).not.toBe("proceed");
  });
});

describe("F4: one young release, one `from`: the verdict does not depend on how the constraint is spelled", () => {
  it("npm: `^1.0.5` and `~1.0.5` answer as `1.0.5` and `1.x` do", async () => {
    // A long-term line: 1.0.0 and 1.0.4 affected by A (fixed in 1.0.5, half a day old); 2.0.0 (100 days) is clean.
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.4": { at: daysAgo(200) },
      "2.0.0": { at: daysAgo(100) },
      "1.0.5": { at: daysAgo(0.5) },
    });
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.5", { severity: "HIGH" })];
    stubNet(net);
    const exact = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" });
    const line = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.x" });
    expect([exact.verdict, line.verdict]).toEqual(["proceed", "proceed"]);
    for (const to of ["^1.0.5", "~1.0.5"]) {
      const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to });
      expect(r.to).toBe("1.0.5");
      // Before the fix: wait, "while no release in ^1.0.5 is past the hold yet: on a line that new" (1.x has releases 400 days old).
      expect(ageOf(r).evidence).not.toContain("on a line that new");
      expect(r.verdict, `${to}: ${ageOf(r).evidence}`).toBe(exact.verdict);
    }
  });

  it("crates.io: a bare `1.0.5` (Cargo.toml's own spelling) answers as `=1.0.5` does", async () => {
    const line = (v: string) => ({ name: "fixcrate", vers: v, deps: [], features: {}, cksum: "x", yanked: false });
    net.crates.fixcrate = {
      versions: [
        { num: "1.0.0", created_at: daysAgo(400) },
        { num: "1.0.4", created_at: daysAgo(200) },
        { num: "2.0.0", created_at: daysAgo(100) },
        { num: "1.0.5", created_at: daysAgo(0.5) },
      ],
      sparse: ["1.0.0", "1.0.4", "2.0.0", "1.0.5"].map(line),
    };
    net.osv = [advisory("RUSTSEC-2026-0001", "crates.io", "fixcrate", "1.0.5", { severity: "HIGH" })];
    stubNet(net);
    const pinned = await check({ ecosystem: "crates.io", package: "fixcrate", from: "1.0.0", to: "=1.0.5" });
    expect(pinned.verdict).toBe("proceed");
    const bare = await check({ ecosystem: "crates.io", package: "fixcrate", from: "1.0.0", to: "1.0.5" });
    // Before the fix: wait ("^1.0.5: ... 1 release of fixcrate above 1.0.5 is past the hold ... whether it carries the fix was not settled").
    expect(bare.verdict, bare.reason).toBe(pinned.verdict);
  });
});

describe("F5: \"dependency_check says wait for it\" is said only of a release dependency_check holds", () => {
  it("the long-term line's young fix, passed over in a range over both lines", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.4": { at: daysAgo(200) },
      "2.0.0": { at: daysAgo(100) },
      "1.0.5": { at: daysAgo(0.5) },
    });
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.5", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: ">=1.0.0" });
    expect(r.range_check.too_new).toEqual(["1.0.5"]);
    const alone = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" });
    if (r.range_check.too_new_note.includes("dependency_check says wait for it")) expect(alone.verdict).toBe("wait");
    // Before the fix: the note says it, and the direct check answers proceed.
    expect(r.range_check.too_new_note).not.toContain("dependency_check says wait for it");
  });
});

describe("F6: a wait because a settled release between `from` and `to` carries the fix names that release", () => {
  it("the review-3 F1 fixture: 2.0.1 waits because of 1.0.5, and the answer names 1.0.5 to write", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "1.0.0": { at: daysAgo(400) },
      "1.0.5": { at: daysAgo(100) },
      "2.0.0": { at: daysAgo(50) },
      "2.0.1": { at: daysAgo(0.5) },
    });
    net.osv = [
      advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.1", { severity: "HIGH" }),
      advisory("GHSA-cccc-2222-0002", "npm", "fixpkg", "2.0.1", { severity: "HIGH", introduced: "2.0.0" }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.1" });
    expect(r.verdict).toBe("wait");
    expect((await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.5" })).verdict).toBe("proceed");
    // Before the fix: "No release on 2.0.1's line (2.x) above 1.0.0 is past the 3-day hold with no known advisory, so none is
    // named to write instead: wait until 2.0.1 clears the hold", with no range_check (so no `safe` in the concise form).
    expect(r.reason).not.toContain("none is named to write instead");
  });

  it("Go: the settled v0 release between `from` and `to` is never dated, so the wait can never name it", async () => {
    // v0.9.0 affected by A (fixed v0.9.1); v0.9.5, 100 days old, clean; v1.0.0 affected by a v1-only advisory; v1.0.1 half a day old.
    net.go["example.com/fixmod"] = {
      info: { "v0.9.0": daysAgo(400), "v0.9.5": daysAgo(100), "v1.0.0": daysAgo(50), "v1.0.1": daysAgo(0.5) },
      mods: { "*": "module example.com/fixmod\n\ngo 1.21\n" },
    };
    net.osv = [
      advisory("GO-2026-0001", "Go", "example.com/fixmod", "0.9.1", { severity: "HIGH" }),
      advisory("GO-2026-0002", "Go", "example.com/fixmod", "1.0.1", { severity: "HIGH", introduced: "1.0.0" }),
    ];
    stubNet(net);
    expect((await check({ ecosystem: "Go", package: "example.com/fixmod", from: "v0.9.0", to: "v0.9.5" })).verdict).toBe("proceed");
    const r = await check({ ecosystem: "Go", package: "example.com/fixmod", from: "v0.9.0", to: "v1.0.1" });
    expect(r.verdict).toBe("wait");
    // Before the fix: "no publish date was read for 1 release of example.com/fixmod between v0.9.0 and v1.0.1 that no advisory
    // is known to affect" and "none is named to write instead": one .info read would settle it (it is the read `to` got).
    expect(ageOf(r).evidence).toContain("v0.9.5");
  });
});
