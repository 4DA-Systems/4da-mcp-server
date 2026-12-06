// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1, round 6: the fifth blind set's false statements were bookkeeping that
 * contradicted the answer's own data, and "touches your code" was still wrong. The invariants live in
 * tools/upgrade-impact-check.ts (fatal under tests); here each is shown failing and repaired, and the
 * strict relevance rule is a table drawn from the five blind sets.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { checkAnswer } from "../tools/upgrade-impact-check.js";
import { relevantSymbols, shapeChangelog } from "../tools/upgrade-impact-report.js";
import { guideKind, memberShapedNames } from "../tools/upgrade-impact-guides.js";
import { isGuidePath, parseGuideSections, parseSpan } from "../live/upgrade-guides.js";
import { declaredInManifests } from "../tools/upgrade-impact-project.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

describe("an answer never contradicts its own data", () => {
  const base = {
    summary: "x 1.0.0 -> 2.0.0: 1 major version, 3 releases, this tool's reading flagged 2 entries as breaking (read the notes: the flags are not the size of the change).",
    versions_between: [{ version: "1.1.0", published: "2024-01-01T00:00:00Z" }, { version: "1.2.0", published: "2024-02-01T00:00:00Z" }, { version: "2.0.0", published: "2024-03-01T00:00:00Z" }],
    breaking_changes_count: 2,
    changelog_sources: [{ source: "archive", status: "covers", result: "CHANGELOG.md: covers the range (3 releases)" }],
  };
  const section = (version: string, n: number, date: string | null = null) => ({ version, date, entries: Array.from({ length: n }, (_, i) => ({ kind: i === 0 ? "breaking" : "change", text: `e${i}` })) });

  it("covers_range is true only when every listed release has a section (hpm: 1 of 7; H5)", () => {
    const a = { ...base, changelog: { found: true, file: "CHANGELOG.md", covers_range: true, covers_range_means: "x", sections: [section("2.0.0", 2, "2024-03-01")] } };
    const r = checkAnswer(a);
    expect(r.violations[0]).toMatch(/covers_range true, but 2 of the 3 listed releases have no section/);
    expect(r.answer.changelog).toMatchObject({ covers_range: false, covers_range_note: "notes were found for 1 of the 3 listed releases" });
    expect(r.answer.changelog.covers_range_means).toBeUndefined();
  });

  it("a release listed as having no entries is not one shown with entries (nom 8.0.0; H5)", () => {
    const a = { ...base, changelog: { found: true, file: "C", covers_range: false, sections: [section("2.0.0", 28, "2024-03-01")], releases_not_shown: ["2.0.0: no entries", "1.2.0: no entries"] } };
    const r = checkAnswer(a);
    expect(r.answer.changelog.releases_not_shown).toEqual(["2.0.0: shown above", "1.2.0: no entries"]);
  });

  it("a pointer to raw_documents needs the block (turf related packages; H5)", () => {
    const a = { ...base, changelog: { found: false }, related_packages: [{ package: "@t/a", changelog_sources: [{ source: "archive", status: "raw", result: "CHANGES: could not be split by version; the text around 7.0.0 is returned raw in raw_documents (x)" }] }] };
    const r = checkAnswer(a);
    expect(r.violations).toHaveLength(1);
    expect(r.answer.related_packages[0].changelog_sources[0].result).toMatch(/is returned raw \(call upgrade_impact for this package to read it\)/);
  });

  it("a guide's counts are the file's; a date is the registry's; a file is not labelled GitHub releases (click, cheerio; H5)", () => {
    const a = {
      ...base,
      changelog: { found: true, file: "History.md", covers_range: false, sections: [section("2.0.0", 2, "2019-04-06")] },
      changelog_sources: [{ source: "GitHub releases", status: "part", result: "History.md: has sections for 1 of the 3 releases in the range, not all" }],
      migration_guides: [{ path: "docs/upgrading.rst", headings: ["# a", "## b", "## c"], headings_total: 1, sections: [{}], sections_total: 4, sections_left_out: 0 }],
    };
    const r = checkAnswer(a);
    expect(r.answer.migration_guides[0]).toMatchObject({ headings_total: 3, sections_left_out: 3 });
    expect(r.answer.changelog.sections[0].date).toBe("2024-03-01");
    expect(r.answer.changelog_sources[0].source).toBe("repository file");
  });

  it("'X has no release notes of its own' is never said of a release shown with entries (cheerio 1.0.0; H5)", () => {
    const a = { ...base, changelog: { found: true, file: "C", covers_range: false, sections: [section("2.0.0", 3, "2024-03-01")], prerelease_note: "2.0.0 has no release notes of its own; the notes of its pre-releases (2.0.0-rc.1) are shown, marked prerelease" } };
    expect(checkAnswer(a).answer.changelog.prerelease_note).toBeUndefined();
  });

  it("a clean answer passes untouched", () => {
    const a = { ...base, changelog: { found: true, file: "CHANGELOG.md", covers_range: true, sections: [section("2.0.0", 2, "2024-03-01"), section("1.2.0", 1, "2024-02-01")], releases_not_shown: ["1.1.0: no entries"] } };
    expect(checkAnswer(a).violations).toEqual([]);
  });
});

describe("touches your code: the strict rule, as a table from the five blind sets", () => {
  it.each([
    // [entry text, symbols the project imports from the package, package, expected matches]
    ["`turf.bbox` now returns a 4-item array", ["turf", "bbox"], "@turf/turf", ["bbox"]],
    ["Use the `Sec-WebSocket-Protocol` header for subprotocols", ["WebSocket"], "ws", []],
    ["`WebSocket.close()` now waits for the close frame", ["WebSocket"], "ws", ["WebSocket"]],
    ["`Router` is now generic over the state", ["Router"], "axum", ["Router"]],
    ["the `nom` crate is now `no_std` by default", ["nom"], "nom", []],
  ] as const)("%s", (text, symbols, pkg, expected) => {
    expect(relevantSymbols(text, [...symbols], pkg)).toEqual(expected);
  });

  it("a generic method on another object does not count (`db.session.commit()`, Flask-SQLAlchemy; H5)", () => {
    expect(memberShapedNames("call `db.session.commit()` after `flush()`", new Set(["SQLAlchemy"]))).toEqual([]);
    expect(memberShapedNames("`SQLAlchemy.get_engine()` was removed", new Set(["SQLAlchemy"]))).toEqual(["get_engine"]);
  });

  it("thanks and new-contributor lines are dropped and never counted (H5)", () => {
    const shaped = shapeChangelog([{ version: "2.0.0", date: null, entries: [{ kind: "deprecation", text: "Thanks to new contributor @x" }, { kind: "breaking", text: "Removed `old()`" }] }], [], "concise");
    expect(shaped.deprecations).toBe(0);
    expect(shaped.sections[0].entries.map((e) => e.text)).toEqual(["Removed `old()`"]);
  });
});

describe("guides address users upgrading to the major arrived at", () => {
  const span = parseSpan("7.1.2", "8.0.0")!;
  it.each([
    ["docs/upgrading.rst", "Upgrading to 7.0\n================\n\nRead this when moving to 7.0.\n", null],
    ["RELEASE_CHECKLIST.md", "# Release checklist\n\nTag, publish.\n", null],
    ["docs/upgrading.rst", "Upgrading to 8.0\n================\n\nRead this when moving to 8.0.\n", "versions"],
  ] as const)("%s", (p, text, kind) => {
    expect(guideKind(p, parseGuideSections(p, text), 3, span, "click")).toBe(kind);
  });
  it("echo's API_CHANGES_V5.md is a guide path", () => {
    expect(isGuidePath("API_CHANGES_V5.md")).toBe(true);
  });
});

describe("the not-a-dependency refusal says when a manifest declares the package (click; H5)", () => {
  it("finds the declaring line", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-decl-"));
    dirs.push(root);
    fs.writeFileSync(path.join(root, "setup.cfg"), "[options]\ninstall_requires =\n    click>=7.0\n    requests\n");
    expect(declaredInManifests(root, "click")).toEqual([{ file: "setup.cfg", line: "click>=7.0" }]);
    expect(declaredInManifests(root, "flask")).toEqual([]);
  });
});
