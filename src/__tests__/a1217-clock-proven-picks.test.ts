// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-17: the releases a constraint answer names, on a host whose clock is off.
 *
 * 6.7.2 judges no pick's age from such a clock: every dated release is "not judged", so `safe`
 * names the smallest and newest safe releases whatever their age and lists them all in
 * `age_unread`, and nothing is the release to pin (a1214-host-clock-picks.test.ts).
 *
 * A release the registries' own time proves past the hold (two hosts agreeing, the hold plus the
 * clock tolerance: a1217-clock-proven-age.test.ts) is past it on either clock, so it is settled for
 * the hold: a pick can be made among such releases, as on a right clock. A release that is not
 * proven past it is passed over for one that is, and is listed in `age_unread`, as before.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { shapeDependencyCheck } from "../tools/dependency-check-concise.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const PKG = "fixture-lines";
const at = (daysFromNow: number, now: Date) => new Date(now.getTime() + daysFromNow * DAY).toISOString();
/** One answer of `host` carried a time `offsetMs` from this host's (negative: the host is ahead). */
const hostSays = (offsetMs: number, host: string) => noteServerClock(host, new Headers({ date: new Date(Date.now() + offsetMs).toUTCString() }));
/** Two different hosts' answers carried it. */
const registriesSay = (offsetMs: number, hosts = ["registry.npmjs.org", "api.osv.dev"]) => hosts.forEach((host) => hostSays(offsetMs, host));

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
type Checked = Answer["results"][number] & { range_check?: Record<string, any> };
const check = async (item: unknown, now: Date): Promise<{ out: Answer; r: Checked }> => {
  const out = await executeDependencyCheck(noDb, { items: [item] } as never, new LiveIntelligence(new Database(":memory:")), { now });
  return { out, r: out.results[0] as Checked };
};

/** fixture-lines with these releases, each published `days` from `hostNow` by the host's clock. */
function lines(hostNow: Date, releases: Record<string, number>, extra: (net: Net) => void = () => undefined): void {
  const net: Net = emptyNet();
  net.npm[PKG] = npmDoc(PKG, Object.fromEntries(Object.entries(releases).map(([v, days]) => [v, { at: at(days, hostNow) }])));
  net.osv.push(advisory("GHSA-lowx-0000-0022", "npm", "fixture-unrelated", "1.0.1", { severity: "LOW" }));
  extra(net);
  stubNet(net);
}

describe("a constraint answer on a host two registries' answers say is 10 days ahead", () => {
  it("the picks are made among the releases proven past the hold, and the one that is not is listed (it named 3.1.0, 0.6 days old, as newest, and every pick as unread)", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.0.5": -400, "3.1.0": -10.6 });
    registriesSay(-10 * DAY);
    const { out, r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.0.5", age_unread: ["3.1.0"], host_clock: "ahead" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toMatch(
      /^this host's clock \(\S+\) is about 10 days ahead of the time the registries' own answers carried \(their Date header; api\.osv\.dev last\), so whether 3\.1\.0 is inside the 3-day release hold was not checked \(a release that looks past the hold on this clock may still be inside it\): set the host's clock and ask again before writing it; 3\.0\.0 and 3\.0\.5 are past the hold whichever clock is right \(their age was counted from the time the registries' answers carried\)$/,
    );
    // The range as written installs 3.1.0, whose own check is unknown; the proven release is the one to pin.
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Safe in 3.x: smallest 3.0.0, newest 3.0.5. this host's clock (");
    expect(r.reason).toContain("Pin exactly 3.0.5; the range as written resolves to 3.1.0 (unknown).");
    expect(JSON.stringify(out)).not.toMatch(/days ago|published under/);
    const concise = shapeDependencyCheck(out as never, undefined).results[0] as { safe: Record<string, unknown> };
    expect(concise.safe).toMatchObject({ smallest: "3.0.0", newest: "3.0.5", age_unread: ["3.1.0"] });
  });

  it("every release in the range proven past the hold: proceed, and nothing is listed as unread (it was unknown, both listed)", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.0.5": -400.05 });
    registriesSay(-10 * DAY);
    const { r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.0.5" });
    expect(rc.age_unread).toBeUndefined();
    expect(rc.host_clock).toBeUndefined();
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toBeUndefined();
    expect(r.verdict).toBe("proceed");
    // The clock is still said, by the release the range installs.
    expect(r.reason).toContain("is about 10 days ahead of the time the registries' own answers carried");
    expect(r.reason).toContain("at least 390 days, past the 3-day hold whichever clock is right.");
    expect(r.reason).toContain("Safe in 3.x: smallest 3.0.0, newest 3.0.5.");
    expect(r.reason).not.toContain("was not checked");
  });

  it("no release in the range is proven past the hold: named and listed as 6.7.2 does", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -12.9, "3.1.0": -10.6 });
    registriesSay(-10 * DAY);
    const { r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0", age_unread: ["3.0.0", "3.1.0"], host_clock: "ahead" });
    expect(rc.too_new_note).toMatch(/so whether 3\.0\.0 and 3\.1\.0 are inside the 3-day release hold was not checked \(a release that looks past the hold on this clock may still be inside it\): set the host's clock and ask again before writing any of them$/);
    expect(r.verdict).toBe("unknown");
    expect(r.reason).not.toContain("Pin exactly");
    expect(r.reason).not.toContain("whichever clock is right");
  });

  it("two hosts more than an hour apart prove nothing: every pick is listed, as 6.7.2 does, however old", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.0.5": -400, "3.1.0": -10.6 });
    hostSays(-10 * DAY, "registry.npmjs.org");
    hostSays(-10 * DAY - 2 * HOUR, "api.osv.dev");
    const { r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0", age_unread: ["3.0.0", "3.1.0"], host_clock: "ahead" });
    expect(rc.too_new_note).toMatch(/so whether 3\.0\.0 and 3\.1\.0 are inside the 3-day release hold was not checked \(a release that looks past the hold on this clock may still be inside it\): set the host's clock and ask again before writing any of them$/);
    expect(r.verdict).toBe("unknown");
    expect(r.reason).not.toContain("Pin exactly");
  });

  it("an exact version an advisory affects: the safe releases named on its line are ones proven past the hold (it named 3.1.5, 0.6 days old, as newest)", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.1.0": -400, "3.1.5": -10.6, "3.2.0": -10.2 }, (net) => {
      net.osv.push(advisory("GHSA-high-0000-0031", "npm", PKG, null, { introduced: "3.2.0", severity: "HIGH" }));
    });
    registriesSay(-10 * DAY);
    const { r } = await check({ ecosystem: "npm", package: PKG, from: "3.0.0", to: "3.2.0" }, hostNow);
    expect(r.verdict).toBe("avoid");
    expect(r.range_check).toMatchObject({ basis: "same_line", smallest_safe_in_range: "3.0.0", smallest_safe_upgrade: "3.1.0", newest_safe_in_range: "3.1.0", age_unread: ["3.1.5"], host_clock: "ahead" });
    expect(r.reason).toContain("smallest above 3.0.0 3.1.0, newest 3.1.0.");
    expect(r.reason).toContain("so whether 3.1.5 is inside the 3-day release hold was not checked");
  });
});

describe("a constraint answer on a host two registries' answers say is 5 hours behind", () => {
  it("a release 2 days old by the registries' time is passed over for one proven past the hold, and listed", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.0.5": -400, "3.1.0": -(2 - 5 / 24) });
    registriesSay(5 * HOUR);
    const { r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.0.5", age_unread: ["3.1.0"], host_clock: "behind" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toMatch(
      /^this host's clock \(\S+\) is about 5 hours behind the time the registries' own answers carried \(their Date header; api\.osv\.dev last\), so whether 3\.1\.0 is inside the 3-day release hold was not checked: set the host's clock and ask again before writing it; 3\.0\.0 and 3\.0\.5 are past the hold whichever clock is right \(their age was counted from the time the registries' answers carried\)$/,
    );
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Pin exactly 3.0.5; the range as written resolves to 3.1.0 (unknown).");
  });

  it("a release 2.9 days old by this clock and 3.1 by the registries' is named, never called young", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.1.0": -2.9 });
    registriesSay(5 * HOUR);
    const { out, r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.1.0" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.age_unread).toBeUndefined();
    expect(rc.too_new_note).toBeUndefined();
    expect(r.verdict).toBe("proceed");
    expect(r.reason).toContain("at least 3.1 days, past the 3-day hold whichever clock is right.");
    expect(JSON.stringify(out)).not.toMatch(/published under 3 days ago|days ago/);
  });
});

describe("a release dated after this host's clock while nothing calls the clock wrong", () => {
  it("it is passed over and listed as dated after the clock, as 6.7.2, though two hosts' answers carried a later time: their time is used only under a clock known to be off", async () => {
    const hostNow = new Date();
    lines(hostNow, { "3.0.0": -900, "3.0.1": -400, "3.1.0": 20 });
    // Two hosts 30 days after the host's clock and one answer carrying the host's own time: not
    // every reading puts the host behind, so the clock is not called wrong (live/host-clock.ts).
    registriesSay(30 * DAY);
    hostSays(0, "pypi.org");
    const { out, r } = await check({ ecosystem: "npm", package: PKG, to: "3.x" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "3.0.0", newest_safe_in_range: "3.0.1", age_unread: ["3.1.0"], host_clock: "behind" });
    expect(rc.too_new).toBeUndefined();
    expect(rc.too_new_note).toMatch(/^3\.1\.0 is dated after this host's clock \(\S+; 3\.1\.0 is dated \S+, about 20 days after it\): the host clock is behind by at least that, or the registry's date is wrong, so whether it is inside the 3-day release hold was not checked: set the host's clock and ask again before writing it$/);
    expect(r.verdict).toBe("unknown");
    expect(r.signals.find((s) => s.id === "release_age")!.evidence).toMatch(/^The registry gives 3\.1\.0's publish time as \S+, about 20 days after this host's clock/);
    expect(r.reason).toContain("Pin exactly 3.0.1; the range as written resolves to 3.1.0 (unknown).");
    expect(JSON.stringify(out)).not.toMatch(/whichever clock is right|days_at_least/);
  });
});

describe("PyPI: the newest release proven past the hold is examined, so it can be the newest pick", () => {
  // a1201-pypi-range-examined.test.ts on a host 10 days ahead: a call examines a few candidates at
  // each end of the range, and the newest few past the hold. The newest three here are inside it.
  const VERSIONS = Array.from({ length: 17 }, (_, i) => `1.44.${i}`);

  it("the newest pick is the newest release the registries' time proves past the hold (it was 1.44.16, 0.5 days old, every pick unread)", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    // By the host's clock 1.44.16 is 10.5 days old: 0.5 by the registries'. 1.44.13 is 3.5 by theirs.
    net.pypi.bigpy = {
      releases: { "1.43.9": [{ upload_time_iso_8601: at(-50, hostNow) }], ...Object.fromEntries(VERSIONS.map((v, i) => [v, [{ upload_time_iso_8601: at(-(26 - i + 0.5), hostNow) }]])) },
      requires: Object.fromEntries(["1.43.9", ...VERSIONS].map((v) => [v, []])),
    };
    net.osv = [advisory("PYSEC-2026-9101", "PyPI", "bigpy", "1.44.0", { severity: "HIGH" })];
    stubNet(net);
    registriesSay(-10 * DAY, ["pypi.org", "api.osv.dev"]);
    const { r } = await check({ ecosystem: "PyPI", package: "bigpy", to: "~=1.44.0" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "1.44.0", newest_safe_in_range: "1.44.13", host_clock: "ahead" });
    expect(rc.age_unread).toEqual(["1.44.14", "1.44.15", "1.44.16"]);
    expect(r.reason).toContain("Pin exactly 1.44.13; the range as written resolves to 1.44.16 (unknown).");
  });

  it("an exact version an advisory affects: the newest safe release on its line is the newest one proven past the hold (it was 1.44.15, 1 day old)", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    // 1.44.0 to 1.44.12 one a day, 1.44.12 4.5 days old by the registries' time; the three after it are inside the hold by that time.
    const hostAge = (i: number) => (i <= 12 ? 26 - i + 0.5 : { 13: 12.9, 14: 12, 15: 11, 16: 10.5 }[i]!);
    net.pypi.bigpy = {
      releases: Object.fromEntries(VERSIONS.map((v, i) => [v, [{ upload_time_iso_8601: at(-hostAge(i), hostNow) }]])),
      requires: Object.fromEntries(VERSIONS.map((v) => [v, []])),
    };
    net.osv = [advisory("PYSEC-2026-9102", "PyPI", "bigpy", null, { introduced: "1.44.16", severity: "HIGH" })];
    stubNet(net);
    registriesSay(-10 * DAY, ["pypi.org", "api.osv.dev"]);
    const { r } = await check({ ecosystem: "PyPI", package: "bigpy", from: "1.44.0", to: "1.44.16" }, hostNow);
    expect(r.verdict).toBe("avoid");
    const rc = r.range_check!;
    expect(rc).toMatchObject({ basis: "same_line", smallest_safe_upgrade: "1.44.1", newest_safe_in_range: "1.44.12", host_clock: "ahead" });
    expect(rc.age_unread).toEqual(["1.44.13", "1.44.14", "1.44.15"]);
  });
});

describe("Go: a version query on a host two hosts' answers say is 10 days ahead", () => {
  // The Go proxy's version list has no dates: each release a range check names is dated from its
  // own .info, and the check is made again (dependency-check-godates.ts).
  const MOD = "example.com/fixture/linemod";

  it("the newest pick is the newest release proven past the hold, and the one that is not is listed (it named v1.2.0, 0.6 days old)", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.go[MOD] = { info: { "v1.0.0": at(-400, hostNow), "v1.1.0": at(-200, hostNow), "v1.2.0": at(-10.6, hostNow) }, mods: { "*": `module ${MOD}\n\ngo 1.21\n` } };
    stubNet(net);
    registriesSay(-10 * DAY, ["proxy.golang.org", "api.osv.dev"]);
    const { r } = await check({ ecosystem: "Go", package: MOD, to: "v1" }, hostNow);
    const rc = r.range_check!;
    expect(rc).toMatchObject({ smallest_safe_in_range: "v1.0.0", newest_safe_in_range: "v1.1.0", age_unread: ["v1.2.0"], host_clock: "ahead" });
    expect(rc.too_new).toBeUndefined();
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Pin exactly v1.1.0; the range as written resolves to v1.2.0 (unknown).");
  });
});

describe("vulnerability_scan: the release a yanked copy should move to, on a host two registries' answers say is 10 days ahead", () => {
  const CRATE = "pinlite";
  const daysAgo = (n: number) => new Date(Date.now() - n * DAY).toISOString();
  /** a1214-host-clock-picks.test.ts's project: 0.2.17 is locked and yanked; `newest` dates 0.2.19. */
  function yankedProject(newestDaysAgo: number): { dir: string; live: () => LiveIntelligence } {
    const versions = [
      { v: "0.2.6", days: 800 },
      { v: "0.2.17", days: 300, yanked: true },
      { v: "0.2.19", days: newestDaysAgo },
    ];
    const net: Net = emptyNet();
    net.crates[CRATE] = {
      versions: [...versions].reverse().map(({ v, days, yanked }) => ({ num: v, created_at: daysAgo(days), yanked: Boolean(yanked), ...(yanked ? { yank_message: "unsound: use 0.2.19" } : {}) })),
      sparse: versions.map(({ v, yanked }) => ({ name: CRATE, vers: v, deps: [], cksum: "0", features: {}, yanked: Boolean(yanked) })),
    };
    stubNet(net);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1217-clock-yank-"));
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

  it("a release to move to that is proven past the hold gets its command (it had none: age_not_checked)", async () => {
    const p = yankedProject(60);
    registriesSay(-10 * DAY, ["index.crates.io", "api.osv.dev"]);
    const r = await row(p);
    expect(r).toMatchObject({ package: CRATE, current_version: "0.2.17", move_to: "0.2.19", commands: [{ dir: ".", command: `cargo update -p ${CRATE}@0.2.17 --precise 0.2.19` }] });
    expect(r.age_not_checked).toBeUndefined();
  });

  it("one 0.6 days old by the registries' time still has no command, as 6.7.2", async () => {
    const p = yankedProject(10.6);
    registriesSay(-10 * DAY, ["index.crates.io", "api.osv.dev"]);
    const r = await row(p);
    expect(r).toMatchObject({ package: CRATE, current_version: "0.2.17", move_to: "0.2.19", age_not_checked: true });
    expect(r.commands).toBeUndefined();
    expect(r.move_to_note).toContain("Whether it is inside the 3-day release hold was NOT CHECKED (this host's clock (");
  });
});
