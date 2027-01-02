// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, the clock leftovers of m3. The hold on the judged version says a wrong host
 * clock and judges no age from it (a1214-release-age-host-clock.test.ts). Three places still read
 * the clock unguarded:
 *
 * - the releases a constraint answer names (`safe`, `range_check`): on a host 10 days ahead a
 *   release 0.6 days old was named as the newest safe one with nothing said; on one behind, a
 *   release dated after the host's clock was "published under 3 days ago, inside the release hold";
 * - the project's own release-age gate (upgrade_planner's steps, vulnerability_scan's commands,
 *   dependency_check's project_release_age): held or not held was read off the same clock;
 * - new_dependencies: a dependency first published after the release that adds it was "first
 *   published -12.3 days before 2.0.0".
 *
 * Now none of them states or judges an age from a clock known to be off, each says which way it is
 * off and how that is known, and no negative age is printed. A right clock answers as before.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { commandHold, projectReleaseAgeHold, type ReleaseAgeHold, type ReleaseTimes } from "../live/release-age.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import { newDependenciesSignal } from "../tools/dependency-check-signals.js";
import { releaseAgeSentence } from "../tools/upgrade-plan-review.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const NOW = new Date("2026-12-14T00:00:00Z");
const at = (daysFromNow: number, now = NOW) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
const live = () => new LiveIntelligence(new Database(":memory:"));

/** A negative age, however it is written: "-396.3 days", "-1 day", `"age_days":-12.3`. */
const NEGATIVE_AGE = /-\d+(?:\.\d+)? days?|"age_days":-/;
const PKG = "fixture-lines";

/** The registries' answers carried a time `days` from this host's (negative: the host is ahead). */
const registriesSay = (days: number, host = "registry.npmjs.org") => noteServerClock(host, new Headers({ date: new Date(Date.now() + days * DAY).toUTCString() }));

let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  clearHostClock();
  clearNpmDownloadsMemo();
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearHostClock();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

type Answer = Awaited<ReturnType<typeof executeDependencyCheck>>;
type Checked = Answer["results"][number] & { range_check?: Record<string, unknown> };
const check = async (items: unknown[], now: Date): Promise<{ out: Answer; r: Checked }> => {
  const out = await executeDependencyCheck(noDb, { items } as never, live(), { now });
  return { out, r: out.results[0] as Checked };
};

describe("a constraint answer on a host whose clock the registries' answers say is off: no pick's age is judged", () => {
  /** 3.1.0 is 10.6 days old by the host's clock: 0.6 days old when that clock is 10 days ahead. */
  function lines(hostNow: Date, extra: (net: Net) => void = () => undefined): void {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900, hostNow) }, "3.1.0": { at: at(-10.6, hostNow) } });
    net.osv.push(advisory("GHSA-lowx-0000-0022", "npm", "fixture-unrelated", "1.0.1", { severity: "LOW" }));
    extra(net);
    stubNet(net);
  }

  it("10 days ahead: every release named is listed in age_unread, and the note says the clock (it named 3.1.0 as newest with nothing said)", async () => {
    const hostNow = new Date();
    lines(hostNow);
    registriesSay(-10);
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0", age_unread: ["3.0.0", "3.1.0"], host_clock: "ahead" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toMatch(
      /^this host's clock \(\S+\) is about 10 days ahead of the time the registries' own answers carried \(their Date header; registry\.npmjs\.org last\), so whether 3\.0\.0 and 3\.1\.0 are inside the 3-day release hold was not checked \(a release that looks past the hold on this clock may still be inside it\): set the host's clock and ask again before writing any of them$/,
    );
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Safe in 3.x: smallest 3.0.0, newest 3.1.0. this host's clock (");
    expect(r.reason).toContain("so whether 3.0.0 and 3.1.0 are inside the 3-day release hold was not checked");
    expect(JSON.stringify(out)).not.toMatch(/days ago|published under/);
    // The default (concise) answer carries it too.
    const concise = shapeDependencyCheck(out as never, undefined).results[0] as { safe: Record<string, unknown> };
    expect(concise.safe).toMatchObject({ smallest: "3.0.0", newest: "3.1.0", age_unread: ["3.0.0", "3.1.0"] });
  });

  it("the registries' answers carried the host's own time: the same constraint is answered as before", async () => {
    const hostNow = new Date();
    lines(hostNow);
    registriesSay(0);
    const { r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0" });
    expect(rc.age_unread).toBeUndefined();
    expect(rc.host_clock).toBeUndefined();
    expect(rc.too_new_note).toBeUndefined();
    expect(r.verdict).toBe("proceed");
    expect(r.reason).toContain("Safe in 3.x: smallest 3.0.0, newest 3.1.0.");
    expect(r.reason).not.toContain("was not checked");
  });

  it("400 days behind: a release is not called \"published under 3 days ago\" (it was, and was passed over)", async () => {
    const hostNow = new Date();
    lines(hostNow, (net) => {
      net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900, hostNow) }, "3.0.1": { at: at(-500, hostNow) }, "3.1.0": { at: at(-1, hostNow) } });
    });
    registriesSay(400);
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0", age_unread: ["3.0.0", "3.1.0"], host_clock: "behind" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toMatch(/^this host's clock \(\S+\) is about 400 days behind the time the registries' own answers carried \(their Date header; registry\.npmjs\.org last\), so whether 3\.0\.0 and 3\.1\.0 are inside the 3-day release hold was not checked: set the host's clock and ask again before writing any of them$/);
    expect(JSON.stringify(out)).not.toMatch(/published under 3 days ago|days ago/);
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("the release to pin is not one whose age was not judged (it said \"Pin exactly 3.1.0\")", async () => {
    const affected = (net: Net) => {
      net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900, hostNow) }, "3.1.0": { at: at(-10.6, hostNow) }, "3.2.0": { at: at(-10.2, hostNow) } });
      net.osv.push(advisory("GHSA-high-0000-0031", "npm", PKG, null, { introduced: "3.2.0", severity: "HIGH" }));
    };
    const hostNow = new Date();
    lines(hostNow, affected);
    registriesSay(-10);
    const ahead = (await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow)).r;
    expect(ahead.verdict).toBe("avoid");
    expect(ahead.range_check).toMatchObject({ newest_safe_in_range: "3.1.0", age_unread: ["3.0.0", "3.1.0"] });
    expect(ahead.reason).not.toContain("Pin exactly");
    expect(ahead.reason).toContain("set the host's clock and ask again before writing any of them");

    // A right clock: the settled safe release is the one to pin, as before.
    vi.unstubAllGlobals();
    clearHostClock();
    lines(hostNow, affected);
    registriesSay(0);
    const right = (await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow)).r;
    expect(right.reason).toContain("Pin exactly 3.1.0; the range as written resolves to 3.2.0 (avoid).");
    expect(right.range_check!.age_unread).toBeUndefined();
  });

  // Review 2026-12-15: named with a note was still an alternative offered on an unjudged age. It is withheld now, and said.
  it("no safe release in the range: the release outside it is not offered, and the reason says the clock (it was named bare, then named with a note)", async () => {
    const hostNow = new Date();
    lines(hostNow, (net) => {
      net.npm[PKG] = npmDoc(PKG, { "2.0.0": { at: at(-200, hostNow) }, "3.0.0": { at: at(-100, hostNow) } });
      net.osv.push(advisory("GHSA-high-0000-0032", "npm", PKG, null, { introduced: "3.0.0", severity: "HIGH" }));
    });
    registriesSay(-10);
    const { r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], hostNow);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: null, outside_age_unread: { version: "2.0.0" }, host_clock: "ahead" });
    expect(r.reason).not.toContain("Newest safe release outside it");
    expect(r.reason).toContain("2.0.0, a release outside it that fixture-lines's own advisories leave clear, is not offered as the alternative: this host's clock (");
    expect(r.reason).toContain("so its age was not judged (neither the 3-day release hold nor how far back it is). Set the host's clock and ask again.");
  });

  it("an exact version an advisory affects: the safe releases on its line are said the same way", async () => {
    const hostNow = new Date();
    lines(hostNow, (net) => {
      net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900, hostNow) }, "3.1.0": { at: at(-10.6, hostNow) }, "3.2.0": { at: at(-10.2, hostNow) } });
      net.osv.push(advisory("GHSA-high-0000-0031", "npm", PKG, null, { introduced: "3.2.0", severity: "HIGH" }));
    });
    registriesSay(-10);
    const { r } = await check([{ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.2.0" }], hostNow);
    expect(r.verdict).toBe("avoid");
    expect(r.range_check).toMatchObject({ basis: "same_line", smallest_safe_upgrade: "3.1.0", host_clock: "ahead" });
    expect(r.range_check!.age_unread).toContain("3.1.0");
    expect(r.reason).toContain("inside the 3-day release hold was not checked");
  });
});

describe("a constraint answer when a release is dated after the host's clock (no answer said the time)", () => {
  function future(extra: Record<string, { at: string }> = {}): void {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900) }, "3.0.1": { at: at(-400) }, ...extra, "3.1.0": { at: at(396.3) } });
    stubNet(net);
  }

  it("it is passed over for a settled release and listed in age_unread, never called young (it was too_new, \"published under 3 days ago\")", async () => {
    future();
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], NOW);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.0.1", age_unread: ["3.1.0"], host_clock: "behind" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toBe(
      `3.1.0 is dated after this host's clock (2026-12-14T00:00:00.000Z; 3.1.0 is dated ${at(396.3)}, about 396.3 days after it): the host clock is behind by at least that, or the registry's date is wrong, ` +
        "so whether it is inside the 3-day release hold was not checked: set the host's clock and ask again before writing it",
    );
    // The constraint installs 3.1.0, whose own check is unknown; the settled release is the one to pin.
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Pin exactly 3.0.1; the range as written resolves to 3.1.0 (unknown).");
    expect(JSON.stringify(out)).not.toMatch(/published under 3 days ago/);
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("a young release beside it is still said to be inside the hold: its own date is not after the clock", async () => {
    future({ "3.0.2": { at: at(-1) } });
    const { r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], NOW);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ newest_safe_in_range: "3.0.1", too_new: ["3.0.2"], age_unread: ["3.1.0"] });
    // The note says it is inside the hold and to check it, never what a check answers (review 4, F5).
    expect(rc.too_new_note).toContain("3.0.2 is safe but published under 3 days ago, inside the release hold, so not named: check it with dependency_check before writing it; 3.1.0 is dated after this host's clock");
  });

  it("with no settled release to take its place it stays named, and listed", async () => {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.1.0": { at: at(396.3) } });
    stubNet(net);
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], NOW);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: "3.1.0", newest_safe_in_range: "3.1.0", age_unread: ["3.1.0"], host_clock: "behind" });
    expect(r.range_check!.too_new).toBeUndefined();
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("an exact version an advisory affects: the safe release named on its line is a settled one, and the one dated after the clock is listed", async () => {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900) }, "3.0.5": { at: at(-400) }, "3.1.0": { at: at(396.3) }, "3.2.0": { at: at(-10) } });
    net.osv.push(advisory("GHSA-high-0000-0031", "npm", PKG, null, { introduced: "3.2.0", severity: "HIGH" }));
    stubNet(net);
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.2.0" }], NOW);
    expect(r.verdict).toBe("avoid");
    expect(r.range_check).toMatchObject({ basis: "same_line", smallest_safe_upgrade: "3.0.5", newest_safe_in_range: "3.0.5", age_unread: ["3.1.0"], host_clock: "behind" });
    expect(r.range_check!.too_new).toBeUndefined();
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("no safe release in the range: the one named outside it is a settled one, not the one dated after the clock", async () => {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "2.0.0": { at: at(-200) }, "2.1.0": { at: at(396.3) }, "3.0.0": { at: at(-100) } });
    net.osv.push(advisory("GHSA-high-0000-0032", "npm", PKG, null, { introduced: "3.0.0", severity: "HIGH" }));
    stubNet(net);
    const { out, r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], NOW);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: "2.0.0" });
    expect(r.reason).toContain("Newest safe release outside it: 2.0.0.");
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
    // The range check itself passes over 2.1.0. Were it to name 2.1.0, a later stage would withhold
    // it and find 2.0.0 again, and the answer would tell the reader to set a clock that is not the
    // reason for anything in it: only this field and sentence show the difference.
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.reason).not.toContain("is not offered as the alternative");
  });

  // crates.io names no release outside the range until what it requires has been judged, so the pick
  // is made by the search for a judged one: it passes over the release dated after the clock too.
  it("crates.io, no safe release in the range: the settled release outside it is named, with nothing said of the one dated after the clock", async () => {
    const line = (vers: string) => ({ name: "fixture-linecrate", vers, deps: [], cksum: "0", features: {}, yanked: false });
    const versions: Array<[string, number]> = [["2.0.0", -200], ["2.1.0", 396.3], ["3.0.0", -100]];
    const net: Net = emptyNet();
    net.crates["fixture-linecrate"] = { versions: versions.map(([num, days]) => ({ num, created_at: at(days) })).reverse(), sparse: versions.map(([vers]) => line(vers)) };
    net.osv.push(advisory("RUSTSEC-2026-9433", "crates.io", "fixture-linecrate", null, { introduced: "3.0.0", severity: "HIGH" }));
    stubNet(net);
    const { out, r } = await check([{ ecosystem: "crates.io", package: "fixture-linecrate", to: "^3.0" }], NOW);
    expect(r.range_check).toMatchObject({ smallest_safe_in_range: null, newest_safe_outside_range: "2.0.0" });
    expect(r.range_check!.outside_age_unread).toBeUndefined();
    expect(r.reason).toContain("Newest safe release outside it: 2.0.0.");
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("a release dated within the hour of the clock is young, as before (clocks are never exactly equal)", async () => {
    const net: Net = emptyNet();
    net.npm[PKG] = npmDoc(PKG, { "3.0.0": { at: at(-900) }, "3.1.0": { at: new Date(NOW.getTime() + 10 * 60_000).toISOString() } });
    stubNet(net);
    const { r } = await check([{ ecosystem: "npm", package: PKG, to: "3.x" }], NOW);
    expect(r.range_check).toMatchObject({ newest_safe_in_range: "3.0.0", too_new: ["3.1.0"] });
    expect(r.range_check!.age_unread).toBeUndefined();
  });
});

describe("vulnerability_scan: the release a yanked copy should move to, on a host whose clock is off", () => {
  const CRATE = "pinlite";
  const daysAgo = (n: number) => new Date(Date.now() - n * DAY).toISOString();
  function yankedProject(): { dir: string; live: () => LiveIntelligence } {
    const versions = [
      { v: "0.2.6", days: 800 },
      { v: "0.2.17", days: 300, yanked: true },
      { v: "0.2.19", days: 10.6 },
    ];
    const net: Net = emptyNet();
    net.crates[CRATE] = {
      versions: [...versions].reverse().map(({ v, days, yanked }) => ({ num: v, created_at: daysAgo(days), yanked: Boolean(yanked), ...(yanked ? { yank_message: "unsound: use 0.2.19" } : {}) })),
      sparse: versions.map(({ v, yanked }) => ({ name: CRATE, vers: v, deps: [], cksum: "0", features: {}, yanked: Boolean(yanked) })),
    };
    stubNet(net);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1214-clock-yank-"));
    dirs.push(dir);
    const entry = (name: string, version: string, registry = true) => ["[[package]]", `name = "${name}"`, `version = "${version}"`, ...(registry ? ['source = "registry+https://github.com/rust-lang/crates.io-index"'] : []), ""].join("\n");
    fs.writeFileSync(path.join(dir, "Cargo.toml"), `[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\n${CRATE} = "0.2"\n`);
    fs.writeFileSync(path.join(dir, "Cargo.lock"), ["version = 3", "", entry("app", "0.1.0", false), entry(CRATE, "0.2.17")].join("\n"));
    return {
      dir,
      live: () => {
        const l = new LiveIntelligence(new Database(":memory:"));
        const { entries, discovery } = scanProjectTree(dir);
        l.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
        return l;
      },
    };
  }
  const row = async (p: { dir: string; live: () => LiveIntelligence }) => {
    const scan = (await executeVulnerabilityScan(null, { project_path: p.dir, response_format: "detailed" }, p.live())) as unknown as { yanked_installed: { packages: Array<Record<string, unknown>> } };
    return scan.yanked_installed.packages[0];
  };

  it("10 days ahead: the release is named, with no command and the clock said (it named `cargo update ... --precise 0.2.19`)", async () => {
    const p = yankedProject();
    registriesSay(-10, "index.crates.io");
    const r = await row(p);
    expect(r).toMatchObject({ package: CRATE, current_version: "0.2.17", move_to: "0.2.19", age_not_checked: true });
    expect(r.commands).toBeUndefined();
    expect(r.move_to_note).toContain("Whether it is inside the 3-day release hold was NOT CHECKED (this host's clock (");
    expect(r.move_to_note).toContain("is about 10 days ahead of the time the registries' own answers carried");
    expect(r.move_to_note).toContain("check 0.2.19 with dependency_check before moving to it.");
  });

  it("a right clock: the command is named, as before", async () => {
    const p = yankedProject();
    registriesSay(0, "index.crates.io");
    const r = await row(p);
    expect(r).toMatchObject({ move_to: "0.2.19", commands: [{ dir: ".", command: `cargo update -p ${CRATE}@0.2.17 --precise 0.2.19` }] });
    expect(r.age_not_checked).toBeUndefined();
  });
});

describe("new_dependencies: a dependency first published after the release that adds it", () => {
  const item = { ecosystem: "npm", package: "fixture-main", from: "1.0.0", to: "2.0.0" } as never;
  const base = { record: { version: "1.0.0" }, note: "the release before it" } as never;
  const release = (publishedAt: string | null) => ({ version: "2.0.0", publishedAt }) as never;
  const created = (createdAt: string) => new Map([["fixture-newdep", { status: "ok", createdAt }]]) as never;
  const TO_AT = "2026-12-01T00:00:00.000Z";

  it("its date is said and it counts as new: never \"first published -12.3 days before 2.0.0\"", () => {
    const s = newDependenciesSignal(item, release(TO_AT), base, ["fixture-newdep"], created("2026-12-13T07:12:00.000Z"), NOW);
    expect(s.effect).toBe("review");
    expect(s.evidence).toBe(
      `2.0.0 adds fixture-newdep (first published 2026-12-13T07:12:00.000Z, after 2.0.0 was published (${TO_AT})) since 1.0.0. A brand-new or vanished package as a new dependency is how injected-dependency compromises arrive.`,
    );
    expect(JSON.stringify(s)).not.toMatch(NEGATIVE_AGE);
    expect((s.value as Array<Record<string, unknown>>)[0]).toMatchObject({ name: "fixture-newdep", first_published: "2026-12-13T07:12:00.000Z", age_days: null, newer_than: "release" });
  });

  it("a dependency published before the release is aged against the release, as before", () => {
    const young = newDependenciesSignal(item, release(TO_AT), base, ["fixture-newdep"], created("2026-11-26T00:00:00.000Z"), NOW);
    expect(young).toMatchObject({ effect: "review", value: [{ name: "fixture-newdep", age_days: 5 }] });
    expect(young.evidence).toContain("fixture-newdep (first published 5 days before 2.0.0)");
    const old = newDependenciesSignal(item, release(TO_AT), base, ["fixture-newdep"], created("2025-10-27T00:00:00.000Z"), NOW);
    expect(old).toMatchObject({ effect: "proceed", evidence: "2.0.0 adds fixture-newdep (first published 400 days before 2.0.0) since 1.0.0." });
  });

  it("a release with no publish time: the age is counted from the host's clock and said so (it read \"days before 2.0.0\", from the wall clock)", () => {
    const s = newDependenciesSignal(item, release(null), base, ["fixture-newdep"], created(at(-5)), NOW);
    expect(s.effect).toBe("review");
    expect(s.evidence).toContain("fixture-newdep (first published 5 days ago)");
  });

  it("a release with no publish time on a host whose clock is off: no age is judged, and the signal is unknown", () => {
    const s = newDependenciesSignal(item, release(null), base, ["fixture-newdep"], created(at(-400)), NOW, { direction: "ahead", ms: 10 * DAY, host: "registry.npmjs.org" });
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain(
      `fixture-newdep (first published ${at(-400)}; its age was not judged: this host's clock (2026-12-14T00:00:00.000Z) is about 10 days ahead of the time the registries' own answers carried (their Date header; registry.npmjs.org last))`,
    );
    expect(s.evidence).not.toMatch(/days (ago|before)/);
    expect((s.value as Array<Record<string, unknown>>)[0].age_days).toBeNull();
  });

  it("a release with no publish time, and a dependency dated after the host's clock: its date is said, it counts as new", () => {
    const s = newDependenciesSignal(item, release(null), base, ["fixture-newdep"], created(at(396.3)), NOW);
    expect(s.effect).toBe("review");
    expect(s.evidence).toContain(`fixture-newdep (first published ${at(396.3)}, after this host's clock (2026-12-14T00:00:00.000Z): the clock is behind, or the date is wrong)`);
    expect(JSON.stringify(s)).not.toMatch(NEGATIVE_AGE);
  });

  it("dependency_check: no negative age anywhere in the answer", async () => {
    const net: Net = emptyNet();
    net.npm["fixture-main"] = npmDoc("fixture-main", { "1.0.0": { at: at(-900) }, "2.0.0": { at: at(-14), dependencies: { "fixture-newdep": "^1.0.0" } } });
    net.npm["fixture-newdep"] = npmDoc("fixture-newdep", { "1.0.0": { at: at(-2) } });
    stubNet(net);
    const { out, r } = await check([{ ecosystem: "npm", package: "fixture-main", from: "1.0.0", to: "2.0.0" }], NOW);
    const added = r.signals.find((s) => s.id === "new_dependencies")!;
    expect(added.effect).toBe("review");
    expect(added.evidence).toContain(`fixture-newdep (first published ${at(-2)}, after 2.0.0 was published (${at(-14)}))`);
    expect(JSON.stringify(out)).not.toMatch(NEGATIVE_AGE);
  });

  it("dependency_check: a release the registry gives no publish time for, on a host 10 days ahead: the new dependency's age is not judged", async () => {
    const hostNow = new Date();
    const undated = { at: undefined as unknown as string, dependencies: { "fixture-newdep": "^1.0.0" } };
    const fixture = () => {
      const net: Net = emptyNet();
      net.npm["fixture-main"] = npmDoc("fixture-main", { "1.0.0": { at: at(-900, hostNow) }, "2.0.0": undated });
      net.npm["fixture-newdep"] = npmDoc("fixture-newdep", { "1.0.0": { at: at(-400, hostNow) } });
      stubNet(net);
    };
    const added = async () => (await check([{ ecosystem: "npm", package: "fixture-main", from: "1.0.0", to: "2.0.0" }], hostNow)).r.signals.find((s) => s.id === "new_dependencies")!;
    fixture();
    registriesSay(-10);
    const doubted = await added();
    expect(doubted.effect).toBe("unknown");
    expect(doubted.evidence).toContain(`fixture-newdep (first published ${at(-400, hostNow)}; its age was not judged: this host's clock (${hostNow.toISOString()}) is about 10 days ahead of the time the registries' own answers carried`);
    expect(doubted.evidence).not.toMatch(/days (ago|before)/);

    // A right clock: counted from the host's time, the one the answer was written at.
    vi.unstubAllGlobals();
    clearHostClock();
    fixture();
    registriesSay(0);
    const right = await added();
    expect(right.effect).toBe("proceed");
    expect(right.evidence).toContain("fixture-newdep (first published 400 days ago)");
  });
});

describe("upgrade_planner, vulnerability_scan and dependency_check on a gated project, when the registry's answers carry another time than the host's", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
  });
  afterEach(() => h.dispose());
  const ago = (days: number) => new Date(Date.now() - days * DAY).toISOString();
  const RUN = "pnpm update -r cross-spawn --depth Infinity --no-save";
  type Step = { n: number; run: string; release_age?: Record<string, unknown> };

  /** a1201-plan-top's project: a parent ranges cross-spawn ^7.0.6, 7.0.6 installed, 7.1.2 the fix; pnpm gates releases under 3 days. */
  function gated(publishedDaysAgo: number, registryOffsetDays: number | null): void {
    h.ADVISORIES = { "cross-spawn": [adv("GHSA-ghv9-86vm-4v8m", "cross-spawn", fixedIn("7.1.2"), "npm", "HIGH")] };
    h.NPM = {
      "cross-spawn": { latest: "7.1.2", versions: { "7.0.6": {}, "7.1.2": {} } },
      "foreground-child": { latest: "3.3.1", versions: { "3.3.1": { dependencies: { "cross-spawn": "^7.0.6" } } } },
    };
    h.write("package.json", JSON.stringify({ name: "app", private: true, dependencies: { "foreground-child": "3.3.1" } }));
    h.write("pnpm-workspace.yaml", "packages: []\nminimumReleaseAge: 4320\n");
    h.write(
      "pnpm-lock.yaml",
      ["lockfileVersion: '9.0'", "", "importers:", "", "  .:", "    dependencies:", "      foreground-child:", "        specifier: 3.3.1", "        version: 3.3.1", "", "packages:", "", "  cross-spawn@7.0.6:", "    resolution: {integrity: sha512-cs}", "", "  foreground-child@3.3.1:", "    resolution: {integrity: sha512-fc}", "", "snapshots:", "", "  cross-spawn@7.0.6: {}", "", "  foreground-child@3.3.1:", "    dependencies:", "      cross-spawn: 7.0.6", ""].join("\n"),
    );
    // The harness serves no publish times and no Date header: add both to the npm documents.
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const res = await inner(input, init);
      const npm = /^https:\/\/registry\.npmjs\.org\/([^/]+)$/.exec(String(input));
      if (!npm || res.status !== 200) return res;
      const body = (await res.json()) as Record<string, unknown>;
      const time = decodeURIComponent(npm[1]) === "cross-spawn" ? { "7.0.6": ago(700), "7.1.2": ago(publishedDaysAgo) } : {};
      const headers = new Headers({ "content-type": "application/json" });
      if (registryOffsetDays !== null) headers.set("date", new Date(Date.now() + registryOffsetDays * DAY).toUTCString());
      return new Response(JSON.stringify({ ...body, time: { created: ago(900), modified: ago(0), ...time } }), { status: 200, headers });
    });
  }

  it("upgrade_planner, host 10 days ahead: the step is NOT CHECKED against the gate, and the summary says the clock (the fix 0.6 days old read as past the gate, nothing said)", async () => {
    gated(10.6, -10);
    const { result, step } = await h.plan();
    const s = (result.run_order as Step[]).find((x) => x.run === RUN)!;
    expect(s.release_age).toMatchObject({ held: null, package: "cross-spawn", version: "7.1.2", clears_at: null, host_clock: "ahead", host_clock_off_by_days: 10, gate: "minimumReleaseAge: 4320 in pnpm-workspace.yaml" });
    expect(s.release_age!.text).toContain("is about 10 days ahead of the time the registries' own answers carried (their Date header; registry.npmjs.org last): whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED");
    expect(result.summary).toMatch(/1 run_order step \(\d+\) runs under this project's release-age gate, and this host's clock is ahead of the registries' \(release_age on the step says by how much and how it is known\), so no release's age was judged: whether the gate holds it back is NOT CHECKED\. Set the host's clock and call again/);
    expect((step("cross-spawn").reasons as string[]).some((x) => x.includes("minimumReleaseAge: 4320") && x.includes("NOT CHECKED"))).toBe(true);
    expect(JSON.stringify(result)).not.toMatch(NEGATIVE_AGE);
  });

  it("upgrade_planner, host 400 days behind: a fix one day old by this clock is not \"held until\" a time (it was)", async () => {
    gated(1, 400);
    const { result } = await h.plan();
    const s = (result.run_order as Step[]).find((x) => x.run === RUN)!;
    expect(s.release_age).toMatchObject({ held: null, clears_at: null, host_clock: "behind", host_clock_off_by_days: 400 });
    expect(String(s.release_age!.text)).not.toMatch(/until \d{4}/);
    expect(result.summary).toContain("this host's clock is behind the registries'");
    expect(result.summary).not.toContain("installs a release younger than this project's own release-age gate");
  });

  it("upgrade_planner, the registry's answers carry the host's time: held and past the gate, as before", async () => {
    gated(1, 0);
    const held = await h.plan();
    expect((held.result.run_order as Step[]).find((x) => x.run === RUN)!.release_age).toMatchObject({ held: true, version: "7.1.2" });
    expect(held.result.summary).toMatch(/1 run_order step \(\d+\) installs a release younger than this project's own release-age gate/);
    h.dispose();
    clearHostClock();
    h = createHarness();
    gated(10.6, 0);
    const past = await h.plan();
    expect((past.result.run_order as Step[]).some((x) => x.release_age)).toBe(false);
  });

  it("vulnerability_scan, host 10 days ahead: the fix target's command says the same", async () => {
    gated(10.6, -10);
    const scan = await h.scan({ response_format: "detailed" });
    const target = scan.fix_targets?.["cross-spawn@7.0.6"];
    expect(target?.commands).toMatchObject([{ dir: ".", command: RUN, release_age: { held: null, version: "7.1.2", host_clock: "ahead" } }]);
    expect(target.commands[0].release_age.text).toContain("is NOT CHECKED (pnpm reads this host's clock too");
  });

  it("dependency_check, host 10 days ahead: project_release_age is NOT CHECKED, in the reason", async () => {
    gated(10.6, -10);
    const { runDependencyCheck } = await import("../tools/dependency-check.js");
    const items = [{ ecosystem: "npm", package: "cross-spawn", from: "7.0.6", to: "7.1.2" }];
    const detailed = (await runDependencyCheck(null as never, { items, response_format: "detailed" }, await h.live())) as { results: Array<Record<string, any>> };
    expect(detailed.results[0].project_release_age).toMatchObject({ held: null, version: "7.1.2", host_clock: "ahead" });
    expect(detailed.results[0].reason).toContain("project_release_age: pnpm-workspace.yaml sets minimumReleaseAge: 4320");
    expect(detailed.results[0].reason).toContain("whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED");
  });
});

describe("the project's own release-age gate: a rolling gate is an age, and none is judged from a clock known to be off", () => {
  const T0 = Date.parse("2026-12-14T00:00:00Z");
  const iso = (daysFromT0: number) => new Date(T0 + daysFromT0 * DAY).toISOString();
  const AHEAD = { direction: "ahead", ms: 10 * DAY, host: "registry.npmjs.org" } as const;
  const BEHIND = { direction: "behind", ms: 400 * DAY, host: "registry.npmjs.org" } as const;
  const refresh = () => [{ from: "7.0.6", to: "7.1.2" }];
  const RUN = "pnpm add cross-spawn@7.1.2";
  let dir: string;
  const write = (file: string, body: string) => fs.writeFileSync(path.join(dir, file), body);
  const times = (publishedDaysFromT0: number): ReleaseTimes => ({ "7.0.6": "2024-11-18T13:59:52.000Z", "7.1.2": iso(publishedDaysFromT0) });
  /** The call with a seventh argument, what the registries' answers say of the clock. */
  const hold = (run: string, t: ReleaseTimes, clock: unknown, now = T0) => (commandHold as (...args: unknown[]) => ReleaseAgeHold | null)(dir, ".", run, refresh, () => t, now, clock);
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1214-clock-gate-"));
    dirs.push(dir);
    write("pnpm-workspace.yaml", "minimumReleaseAge: 4320\n");
  });

  it("10 days ahead: a release 10.6 days old by this clock is NOT CHECKED (it read as past the 3-day gate, and nothing was said)", () => {
    const h = hold(RUN, times(-10.6), AHEAD);
    expect(h).toMatchObject({ held: null, package: "cross-spawn", version: "7.1.2", published_at: iso(-10.6), clears_at: null, host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(h!.text).toContain(
      "cross-spawn 7.1.2 was published 2026-12-03 09:36 UTC, but this host's clock (2026-12-14 00:00 UTC) is about 10 days ahead of the time the registries' own answers carried (their Date header; registry.npmjs.org last): " +
        "whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED (pnpm reads this host's clock too, and what it does under a wrong clock was not measured). Set the host's clock and ask again; if the command is refused meanwhile, the gate held it back, and to take it now, add `minimumReleaseAgeExclude:`",
    );
    expect(h!.text).not.toMatch(/until \d{4}|will not install/);
  });

  it("400 days behind: a release one day old by this clock is not \"held until\" (it was)", () => {
    const h = hold(RUN, times(-1), BEHIND);
    expect(h).toMatchObject({ held: null, clears_at: null, host_clock: "behind", host_clock_off_by_days: 400 });
    expect(h!.text).toContain("is about 400 days behind the time the registries' own answers carried");
    expect(h!.text).not.toMatch(/until \d{4}|will not install/);
  });

  it("a release dated after the host's clock, with no answer saying the time: NOT CHECKED, the date said (it was held \"until\" a time a year on)", () => {
    const h = hold(RUN, times(396.3), null);
    expect(h).toMatchObject({ held: null, clears_at: null, host_clock: "behind", host_clock_off_by_days: 396.3 });
    expect(h!.text).toContain("cross-spawn 7.1.2 was published 2028-01-14 07:12 UTC, about 396.3 days after this host's clock (2026-12-14 00:00 UTC), so the host clock is behind by at least that, or the registry's date is wrong: whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED");
    expect(h!.text).not.toMatch(/until \d{4}|will not install/);
    expect(JSON.stringify(h)).not.toMatch(NEGATIVE_AGE);
  });

  it("a right clock: held, and past the gate, as before", () => {
    expect(hold(RUN, times(-1), null)).toMatchObject({ held: true, clears_at: iso(2) });
    expect(hold(RUN, times(-1), null)!.host_clock).toBeUndefined();
    expect(hold(RUN, times(-10.6), null)).toBeNull();
  });

  it("an absolute cutoff compares two dates and reads no clock: judged as before, whatever the clock", () => {
    fs.rmSync(path.join(dir, "pnpm-workspace.yaml"));
    write(".npmrc", "before=2026-11-26T00:00:00Z\n");
    const h = hold('npm install "cross-spawn@7.1.2"', times(-10.6), AHEAD);
    expect(h).toMatchObject({ held: true, clears_at: null });
    expect(h!.host_clock).toBeUndefined();
    expect(hold('npm install "cross-spawn@7.1.2"', { "7.1.2": "2026-11-20T00:00:00.000Z" }, AHEAD)).toBeNull();
  });

  it("dependency_check's project_release_age says the same", () => {
    const releases = Object.fromEntries(Object.entries(times(-10.6)).map(([v, publishedAt]) => [v, { publishedAt }]));
    const h = (projectReleaseAgeHold as (...args: unknown[]) => ReleaseAgeHold | null)(dir, "npm", "cross-spawn", "7.1.2", releases, T0, AHEAD);
    expect(h).toMatchObject({ held: null, host_clock: "ahead" });
    expect(h!.text).toContain("is NOT CHECKED (pnpm reads this host's clock too");
    expect(h!.text).toContain("if an install of it fails meanwhile, the gate held it back");
  });

  it("what the registries' answers said is read when the caller passes nothing", () => {
    registriesSay(-10);
    const now = Date.now();
    const h = commandHold(dir, ".", RUN, refresh, () => ({ "7.1.2": new Date(now - 10.6 * DAY).toISOString() }), now);
    expect(h).toMatchObject({ held: null, host_clock: "ahead", host_clock_off_by_days: 10 });
    clearHostClock();
    expect(commandHold(dir, ".", RUN, refresh, () => ({ "7.1.2": new Date(now - 10.6 * DAY).toISOString() }), now)).toBeNull();
  });

  it("upgrade_planner's summary words a clock hold as one, never as a publish time that could not be read", () => {
    const clockHold = { held: null, package: "cross-spawn", version: "7.1.2", published_at: iso(-10.6), clears_at: null, gate: "minimumReleaseAge: 4320 in pnpm-workspace.yaml", exception: "x", text: "x", host_clock: "ahead", host_clock_off_by_days: 10 } as unknown as ReleaseAgeHold;
    const s = releaseAgeSentence({ steps: new Map([[2, clockHold]]) })!;
    expect(s).toBe(
      "1 run_order step (2) runs under this project's release-age gate, and this host's clock is ahead of the registries' (release_age on the step says by how much and how it is known), so no release's age was judged: whether the gate holds it back is NOT CHECKED. Set the host's clock and call again",
    );
    // A publish time that was not read is still said as that.
    const unread = { ...clockHold, published_at: null, host_clock: undefined, host_clock_off_by_days: undefined } as unknown as ReleaseAgeHold;
    expect(releaseAgeSentence({ steps: new Map([[3, unread]]) })).toContain("when its release was published could not be read");
  });
});
