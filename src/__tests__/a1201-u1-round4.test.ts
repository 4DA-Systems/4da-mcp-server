// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1, round 4: the defects under the third blind set's false statements, one
 * class each. The whole-answer checks are in a1201-truth-harness.test.ts.
 */

import { describe, expect, it } from "vitest";
import { parseChangelogWithin } from "../live/changelog.js";
import { anyReleaseNotesVersion } from "../live/upgrade-sources.js";
import { parseSpan, upgradeSectionsOf, isGuidePath } from "../live/upgrade-guides.js";
import { findNotesPointer } from "../live/notes-pointer.js";
import { crossedMajorStarts } from "../tools/upgrade-impact-changelog.js";
import { distinctiveName } from "../tools/upgrade-impact-report.js";
import { removesUnnamedDeprecations } from "../tools/upgrade-impact.js";
import { memberShapedNames, shapeGuides } from "../tools/upgrade-impact-guides.js";

describe("changelogs the parser missed", () => {
  it("numpy's doc/changelog/2.0.0-changelog.rst is a per-release notes file", () => {
    expect(anyReleaseNotesVersion("doc/changelog/2.0.0-changelog.rst")).toBe("2.0.0");
    expect(anyReleaseNotesVersion("docs/releasenotes/10.0.0.rst")).toBe("10.0.0");
    expect(anyReleaseNotesVersion("doc/changelog/README.rst")).toBeNull();
  });

  it("glob's bare major headings (## 13, ## 12) are releases; a ## 1 in prose position is level 2 only", () => {
    const { sections } = parseChangelogWithin("# changeglob\n\n## 13\n\n- Move the CLI out to `glob-bin`.\n\n## 12\n\n- Remove `--shell`.\n\n## 11.1\n\n- x\n");
    expect(sections.map((s) => s.version)).toEqual(["13.0", "12.0", "11.1"]);
  });

  it("PyJWT's reStructuredText link titles (`v2.4.0 <url>`__) are version headings", () => {
    const rst = "Changelog\n=========\n\n`v2.0.0 <https://github.com/jpadilla/pyjwt/compare/1.7.1...2.0.0>`__\n-----------------------------------------------------------------------\n\nChanged\n~~~~~~~\n\n- Dropped deprecated ``verify`` param in ``jwt.decode(...)``\n";
    const { sections } = parseChangelogWithin(rst);
    expect(sections[0]).toMatchObject({ version: "2.0.0" });
    expect(sections[0].entries[0].text).toMatch(/Dropped deprecated ``verify`` param/);
  });
});

describe("a guide that is a section of a larger document", () => {
  it("README 'Upgrading ...' sections become guides; the rest of the README does not", () => {
    const readme = "# uuid\n\nIntro.\n\n## API\n\nCalls.\n\n## Upgrading From uuid@3.x\n\nDeep requiring like `require('uuid/v4')` is no longer supported.\n\n### Deep Requires Now Deprecated\n\nUse named exports.\n\n## License\n\nMIT\n";
    const docs = upgradeSectionsOf("README.md", readme);
    expect(docs.map((d) => d.path)).toEqual(["README.md#upgrading-from-uuid3x"]);
    expect(docs[0].text).toMatch(/Deep Requires Now Deprecated/);
    expect(docs[0].text).not.toMatch(/License/);
  });

  it("fiber's docs/whats_new.md is a guide path (the underscore form)", () => {
    expect(isGuidePath("docs/whats_new.md")).toBe(true);
  });
});

describe("versions come from the registry's list", () => {
  it("uuid 3.4.0 -> 8.3.2 crosses 7 and 8 (no 4, 5 or 6 was published)", () => {
    expect(crossedMajorStarts(parseSpan("3.4.0", "8.3.2")!, "8.3.2", ["7.0.0-beta.0", "7.0.0", "7.0.3", "8.0.0", "8.3.2"])).toEqual(["7.0.0", "8.0.0"]);
  });
  it("a line published only as pre-releases is named by its first pre-release, never by an unpublished X.0.0", () => {
    expect(crossedMajorStarts(parseSpan("7.3.11", "9.4.0")!, "9.4.0", ["9.0.0-alpha.1", "9.0.0-beta.0", "9.1.0", "9.4.0"])).toEqual(["9.0.0-alpha.1"]);
  });
});

describe("a link is a pointer to the differences only when upstream says so and the target is such a document", () => {
  it("prettier 3.0.0-alpha.0's link to one bullet's file is not a pointer", () => {
    const sections = [{ version: "3.0.0-alpha.0", date: null, entries: [{ kind: "breaking" as const, text: "Breaking: drop support for Flow comment types (see https://github.com/prettier/prettier/blob/main/changelog_unreleased/api/13220.md)" }] }];
    expect(findNotesPointer(sections, "prettier", "prettier")).toBeNull();
  });
});

describe("relevance needs code that is this package's", () => {
  it("prop and variable words do not count; a member or call written as code does", () => {
    expect(["props", "title", "content", "secondary", "start", "decode"].map(distinctiveName)).toEqual([false, false, false, false, false, false]);
    expect(["is_ajax", "getServerSideProps", "Connect"].map(distinctiveName)).toEqual([true, true, true]);
    // Round 6: a call or member read counts only when distinctive or called on a name imported from the package.
    expect(memberShapedNames("drops `.errors`; use `jwt.decode()`; the `title` prop; `Spanned::start`; `db.session.commit()`", new Set(["jwt"]))).toEqual(["decode"]);
    expect(memberShapedNames("`Spanned::start`", new Set(["Spanned"]))).toEqual(["start"]);
  });

  it("a guide section naming only `props` and `title` does not touch a project that uses those words", () => {
    const span = parseSpan("7.3.11", "9.4.0")!;
    const guide = { origin: "repository" as const, path: "docs/upgrade-to-v9.md", text: "# Upgrade to v9\n\n## Accordion props\n\nThe `title` and `content` props are removed.\n" };
    const shaped = shapeGuides([guide], { span, symbols: ["Box"], projectNames: new Set(["props", "title", "content"]), format: "concise" });
    expect(shaped[0].sections.every((s) => !s.touches_your_code)).toBe(true);
  });
});

describe("an entry about deprecation warnings or the docs is not a removal of deprecated code", () => {
  it.each([
    ["Drop deprecation warnings (#515) by @jpadilla", false],
    ["Remove deprecated arguments from docs (#544) by @jdufresne", false],
    ["Remove code that issued deprecation warnings in version 0.15.", true],
    ["Remove previously deprecated code. :pr:`2276`", true],
  ])("%s -> %s", (text, expected) => {
    expect(removesUnnamedDeprecations(text)).toBe(expected);
  });
});