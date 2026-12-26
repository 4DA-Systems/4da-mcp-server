// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-20: two small defects the audit of 2026-12-19 listed and left.
 *
 * 1. `host_clock_off_by_days` was rounded to one decimal. A clock is called off from one hour, and
 *    1 h to 1 h 12 min is 0.0 days at one decimal: an answer said `host_clock: "ahead"` beside
 *    `host_clock_off_by_days: 0`.
 * 2. Go: a named release whose publish date the proxy did not give is listed in `age_unread` with
 *    "the Go proxy gave no publish date for ...". Under a host clock known to be off, the note was
 *    rewritten for the clock and that sentence was dropped, and the undated release was listed
 *    among those to "set the host's clock" for.
 */

import { describe, it, expect } from "vitest";
import { daysOff, clockOffByDays, type HostClockSkew } from "../live/host-clock.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import { noteUnreadAges } from "../tools/dependency-check-clock.js";
import { noteUndatedPicks } from "../tools/dependency-check-godates.js";
import type { RangeCheck } from "../tools/dependency-check-versions.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";

const MIN = 60_000;
const DAY = 86_400_000;
const NOW = new Date("2026-12-01T12:00:00Z");
const ago = (days: number) => new Date(NOW.getTime() - days * DAY).toISOString();

describe("a clock offset in days is never 0 for a clock that is off", () => {
  it("one decimal as before, two where one would read 0", () => {
    expect(daysOff(396.3 * DAY)).toBe(396.3);
    expect(daysOff(10 * DAY)).toBe(10);
    expect(daysOff(5 * 60 * MIN)).toBe(0.2);
    expect(daysOff(72 * MIN)).toBe(0.1);
    // 61 to 71 minutes: 0.0 at one decimal.
    expect(daysOff(71 * MIN)).toBe(0.05);
    expect(daysOff(65 * MIN)).toBe(0.05);
    expect(daysOff(61 * MIN)).toBe(0.04);
    expect(daysOff(0)).toBe(0);
  });

  it("the field of a clock 65 minutes off", () => {
    const clock: HostClockSkew = { direction: "ahead", ms: 65 * MIN, host: "registry.npmjs.org" };
    expect(clockOffByDays(clock)).toEqual({ host_clock_off_by_days: 0.05 });
    expect(clockOffByDays({ direction: "unverified", ms: 0, host: "registry.npmjs.org" })).toEqual({});
  });

  it("release_age under such a clock, and for a release dated 65 minutes after the host's clock", () => {
    const item = { ecosystem: "npm" as const, package: "fixture", to: "3.1.0" };
    const none: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "none", effect: "proceed" };
    const release = (at: string): ReleaseRecord => ({ version: "3.1.0", publishedAt: at }) as ReleaseRecord;
    const ahead: HostClockSkew = { direction: "ahead", ms: 65 * MIN, host: "registry.npmjs.org" };
    const underClock = releaseAgeSignal(item, release(ago(10)), none, NOW, undefined, ahead, null);
    expect(underClock.effect).toBe("unknown");
    expect(underClock.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 0.05 });
    const dated = releaseAgeSignal(item, release(new Date(NOW.getTime() + 65 * MIN).toISOString()), none, NOW);
    expect(dated.effect).toBe("unknown");
    expect(dated.value).toMatchObject({ host_clock: "behind", host_clock_off_by_days: 0.05 });
  });
});

describe("Go: a named release with no publish date keeps what is said of it under a clock that is off", () => {
  const MODULE = "example.com/audit/widget";
  /** v1.0.0 and v1.1.0 dated; v1.2.0 named with no date read. */
  const index = (): PackageReleaseIndex =>
    ({
      ecosystem: "Go",
      name: MODULE,
      createdAt: null,
      releases: {
        "v1.0.0": { version: "v1.0.0", publishedAt: ago(400) },
        "v1.1.0": { version: "v1.1.0", publishedAt: ago(1) },
        "v1.2.0": { version: "v1.2.0", publishedAt: null },
      },
    }) as unknown as PackageReleaseIndex;
  const rangeCheck = (): RangeCheck => ({
    range: "v1",
    basis: "requested",
    releases_in_range: 3,
    vulnerable_in_range: 0,
    smallest_safe_in_range: "v1.1.0",
    newest_safe_in_range: "v1.2.0",
    safe_versions: ["v1.0.0", "v1.1.0", "v1.2.0"],
  });
  const ahead: HostClockSkew = { direction: "ahead", ms: 5 * 60 * MIN, host: "proxy.golang.org" };

  it("both sentences stand, and the undated release is not among those to set the clock for", () => {
    const rc = rangeCheck();
    noteUndatedPicks(rc, ["v1.2.0"]);
    expect(rc.too_new_note).toContain("the Go proxy gave no publish date for v1.2.0 in this call");
    noteUnreadAges(rc, index(), NOW, ahead, null);
    expect(rc.host_clock).toBe("ahead");
    expect(rc.age_unread).toEqual(["v1.1.0", "v1.2.0"]);
    const [clockPart, goPart] = rc.too_new_note!.split("; the Go proxy gave");
    expect(clockPart).toContain("so whether v1.1.0 is inside the 3-day release hold was not checked");
    expect(clockPart).not.toContain("v1.2.0");
    expect(goPart).toContain("no publish date for v1.2.0 in this call, so whether it is inside the 3-day release hold was not checked: check it with dependency_check before writing it");
  });

  it("with nothing to say of the clock, the Go sentence is untouched", () => {
    const rc = { ...rangeCheck(), smallest_safe_in_range: "v1.0.0" };
    const idx = index();
    // Only v1.0.0 (400 days old) and the undated v1.2.0 are named: nothing is listed for the clock...
    noteUndatedPicks(rc, ["v1.2.0"]);
    const before = rc.too_new_note;
    noteUnreadAges(rc, idx, NOW, null, null);
    expect(rc.too_new_note).toBe(before);
    expect(rc.age_unread).toEqual(["v1.2.0"]);
  });

  it("a dated release under the off clock is still said for the clock, with no Go sentence when none is undated", () => {
    const rc = { ...rangeCheck(), newest_safe_in_range: "v1.1.0", safe_versions: ["v1.0.0", "v1.1.0"] };
    noteUnreadAges(rc, index(), NOW, ahead, null);
    expect(rc.age_unread).toEqual(["v1.1.0"]);
    expect(rc.too_new_note).not.toContain("the Go proxy gave no publish date");
  });
});
