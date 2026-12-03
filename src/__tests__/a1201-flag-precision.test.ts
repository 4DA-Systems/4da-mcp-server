// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, Track E finding 4: on real majors, 17 of 76 entries `upgrade_impact` flagged breaking were
 * not (Track E's rater, 2026-12-01; lane u2's own labels count 16, see fixtures/a1201/flag-sample.json `why`).
 * The misses fell into classes with a rule each:
 *   - a heading written with HTML entities ("### &nbsp;&nbsp;&nbsp;🐞 Bug Fixes", vitest's release bodies) was
 *     read as no heading, so bug fixes were classified as bare lines (4 entries);
 *   - additions filed under a removal heading ("API changes: ...", rand 0.9) (3);
 *   - a note that a change was reverted, or a thing brought back (express 5.2.1, zod 4.6.6 and 4.5.0,
 *     pydantic 2.12.3) (4);
 *   - "incompatible" describing data, not the change (pgx 5.0.2, pydantic 2.12.0) (2);
 *   - an error relaxed to a warning (pydantic 2.12.3) (1);
 *   - an entry saying the API accepts and rejects exactly what it did before, under a "⚠" heading (zod) (1);
 *   - a pointer to the migration guide under "Migration" (express 5.0.0) (1).
 *
 * Each entry is rebuilt in the structure it was published in (release, sub-heading, label bullet, nested
 * details) and parsed by the real parser, so heading, label and detail rules apply as in the tool. Every
 * truly breaking entry of the sample must stay flagged. G3 (g3-breaking-precision.test.ts) is the recall and
 * precision check on the held-out panel; its flagged set is unchanged by these rules.
 */

import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as path from "node:path";
import { parseChangelog } from "../live/changelog.js";
import { classifyEntry, classifyHeading } from "../live/changelog-classify.js";

interface SampleEntry {
  case: string;
  version: string;
  heading?: string;
  label?: string;
  text: string;
  details?: string[];
  gold: "breaking" | "not_breaking";
  why: string;
}

const SAMPLE = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "a1201", "flag-sample.json"), "utf8")) as SampleEntry[];

/** The entry as its changelog or release body lays it out. */
function rebuild(e: SampleEntry): string {
  const lines = [`# ${e.version}`, ""];
  if (e.heading) lines.push(`### ${e.heading}`, "");
  if (e.label) lines.push(`- **${e.label}**:`, `  - ${e.text}`);
  else {
    lines.push(`- ${e.text}`);
    for (const d of e.details ?? []) lines.push(`  - ${d}`);
  }
  return lines.join("\n");
}

function kindOf(e: SampleEntry): string {
  const entries = parseChangelog(rebuild(e)).flatMap((s) => s.entries);
  expect(entries).toHaveLength(1);
  return entries[0].kind;
}

describe("a1201: the real-majors sample of flagged entries (Track E, 2026-12-01)", () => {
  it("has 76 entries, from 8 upgrades", () => {
    expect(SAMPLE).toHaveLength(76);
    expect(new Set(SAMPLE.map((e) => e.case)).size).toBe(8);
  });

  it.each(SAMPLE.filter((e) => e.gold === "breaking").map((e) => [`${e.case} ${e.version}: ${e.text.slice(0, 70)}`, e] as const))(
    "stays flagged: %s",
    (_name, e) => {
      expect(kindOf(e)).toBe("breaking");
    },
  );

  it.each(SAMPLE.filter((e) => e.gold === "not_breaking").map((e) => [`${e.case} ${e.version}: ${e.text.slice(0, 70)}`, e] as const))(
    "is no longer flagged: %s",
    (_name, e) => {
      expect(kindOf(e)).not.toBe("breaking");
    },
  );
});

describe("a1201: each class, beyond the sample", () => {
  it("reads a heading written with HTML entities as the heading it is", () => {
    expect(classifyHeading("&nbsp;&nbsp;&nbsp;🐞 Bug Fixes")).toBe("fixes");
    expect(classifyHeading("&nbsp;🏎 Performance")).toBe("additive");
    expect(classifyHeading("&nbsp;&nbsp;🚨 Breaking Changes")).toBe("breaking");
    expect(classifyHeading("Removed&nbsp;APIs")).toBe("removal");
  });

  it.each([
    // [text, context, expected]
    ["Add fn `Foo::bar` implementing `std::io::Write`", "removal", "change"],
    ["Add `Widget::paint` and `Widget::size`", "removal", "change"],
    ["Add `pub` module `lib::shapes`, moving `Circle` there", "removal", "breaking"],
    ["Add `Frame::new` and remove `Frame::create`", "removal", "breaking"],
    ["Add trait `CryptoBlockRng: BlockRngCore`; make `trait CryptoRng: RngCore` (#1273)", "removal", "breaking"],
    ["Remove `Frame::create`", "removal", "breaking"],
  ] as const)("an addition under a removal heading: %s", (text, ctx, expected) => {
    expect(classifyEntry(text, ctx)).toBe(expected);
  });

  it.each([
    ["The previous release included an erroneous breaking change to the parser. It has been reverted in this release.", null, "change"],
    ["Revert the removal of `Client::close`", null, "change"],
    ["Back in functional form after being removed in v3.", null, "change"],
    ["`Client::shutdown` is back as a method after being removed in 2.0.", null, "change"],
    ["The change to the default timeout was rolled back.", null, "change"],
    ["Reverted the `parse()` signature change from 2.1.0", "removal", "change"],
    ["Remove `Client::close`", null, "breaking"],
    ["**breaking:** Remove `Client::close`, reverting to the 1.x API", "breaking", "breaking"],
  ] as const)("a revert or restoration: %s", (text, ctx, expected) => {
    expect(classifyEntry(text, ctx)).toBe(expected);
  });

  it.each([
    ["Allow scanning NULL even if the column and field types are incompatible", "change"],
    ["Raise an error if an incompatible `core-lib` version is installed", "change"],
    ["This is an incompatible change: `connect()` now takes a config", "breaking"],
    ["The wire format is incompatible with previous releases", "breaking"],
    ["`Session` is now incompatible with `OldStore`", "breaking"],
    ["Backwards-incompatible: options are keyword-only", "breaking"],
  ] as const)("incompatibility of the change, not of data: %s", (text, expected) => {
    expect(classifyEntry(text, null)).toBe(expected);
  });

  it.each([
    ["Raise a warning when a validator has an invalid function signature. We decided to emit a deprecation warning instead.", "deprecation"],
    ["Passing positional options now warns instead of raising", "change"],
    ["The function signature of `connect()` changed: `timeout` is required", "breaking"],
  ] as const)("an error relaxed to a warning: %s", (text, expected) => {
    expect(classifyEntry(text, null)).toBe(expected);
  });

  it.each([
    ["The pattern was rewritten without lookaheads, so `email()` accepts and rejects exactly what it did before.", "breaking", "change"],
    ["Be sure to check out our migration guide for instructions on how to update your applications from v4 to v5.", "breaking", "change"],
    ["See the upgrade guide for details.", null, "change"],
    ["This release includes a few minor breaking changes. Read the upgrade guide.", null, "breaking"],
    ["See the migration guide: `connect()` now takes a config object", "breaking", "breaking"],
    ["Error maps run on the first read of the error", "breaking", "breaking"],
  ] as const)("the entry's own words under a breaking heading: %s", (text, ctx, expected) => {
    expect(classifyEntry(text, ctx)).toBe(expected);
  });

  it.each([
    ["Rename `collect` to `import`, remove `prepare`", "breaking"],
    ["`groupId` was renamed to `groupOrder`", "breaking"],
    ["**pool**: Rename `groupId` to `groupOrder` in error message", "change"],
    ["Rename internal `_helper` to `_util`", "change"],
    ["Fix renaming of `foo` to `bar` in generated code", "change"],
    ["Remove orphaned route when the same module is mocked twice", "change"],
    ["Drop vite 8.beta support", "change"],
    ["**utils**: Remove ast export", "breaking"],
    ["Remove `parseAst` and `walk` exports", "breaking"],
    ["Remove unused export", "change"],
    ["Remove loupe dependencies from `optimizeDeps.include` for browser mode", "change"],
    ["Remove `onCancel` when worker is terminated", "change"],
  ] as const)("under a fixes heading: %s", (text, expected) => {
    expect(classifyEntry(text, "fixes")).toBe(expected);
  });
});
