// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u7: the five kinds of false statement the sixth blind set (H6, 16 real major
 * upgrades) found that the self-check did not cover. Each kind is closed at its source and as an
 * invariant in tools/upgrade-impact-check.ts. Here every invariant is shown catching the statement
 * H6 quoted (verbatim), and the sources are tested on the real upstream text. Harness worlds
 * h6-ajv, h6-debouncer and h6-elasticsearch (a1201-truth-harness) run the whole tool on real documents.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { checkAnswer } from "../tools/upgrade-impact-check.js";
import { shapeChangelog } from "../tools/upgrade-impact-report.js";
import { ownSections, parseChangelog, type ChangelogSection } from "../live/changelog.js";
import { classifyEntry, classifyHeading, hasSecurityEvidence } from "../live/changelog-classify.js";
import { cutAtLine, releasesToSections } from "../live/github-releases.js";
import { rawExcerpt } from "../live/raw-retrieval.js";

const WORLDS = path.join(process.cwd(), "test-fixtures", "a1201-truth");
const read = (id: string, f: string) => fs.readFileSync(path.join(WORLDS, id, f), "utf8");
const between = (n: number) => Array.from({ length: n }, (_, i) => ({ version: `1.${i}.0`, published: null }));
const entry = (text: string, kind = "change", under?: string) => ({ kind, text, ...(under ? { under } : {}) });

describe("kind 1: K of N count one set (ajv 68 of 47, celery 25 of 18, gitlab 269, debouncer 3 vs 2, faker 6 vs 1)", () => {
  it.each([
    ["GitHub releases: has sections for 68 of the 47 releases in the range, not all", 47],
    ["GitHub releases: has sections for 44 of the 42 releases in the range, not all", 42],
    ["GitHub releases: has sections for 25 of the 18 releases in the range, not all", 18],
    ["gitlab.com/gitlab-org/api/client-go/v2@v2.36.0/CHANGELOG.md: covers the range (269 releases)", 42],
    ["CHANGELOG.md: covers the range (3 releases)", 2],
    ["package/CHANGELOG.md: covers the range (6 releases)", 1],
  ])("%s, against %i listed", (result, n) => {
    const a = { versions_between: between(n), changelog: { found: false }, changelog_sources: [{ source: "GitHub releases", status: "part", result }] };
    const r = checkAnswer(a);
    expect(r.violations.join("\n")).toMatch(/but the range lists/);
    const fixed = String(r.answer.changelog_sources[0].result);
    const m = /(\d+) of the (\d+)|covers the range \((\d+)/.exec(fixed)!;
    expect(Number(m[1] ?? m[3])).toBeLessThanOrEqual(n);
  });

  it("a related package's K never exceeds its N (actix-http 75 of 53)", () => {
    const a = { changelog: { found: false }, related_packages: [{ package: "actix-http", changelog_sources: [{ source: "archive", status: "part", result: "actix-http-3.22.2/CHANGES.md: has sections for 75 of the 53 releases in the range, not all" }] }] };
    expect(checkAnswer(a).violations).toHaveLength(1);
  });
});

describe("kind 2: statements about raw text are borne out by the answer's own blocks", () => {
  it("the versions 'the text around' names are in raw_documents (typeorm); the retriever names only those its text holds", () => {
    const a = {
      changelog: { found: false },
      raw_documents: [{ source: "repository", path: "CHANGELOG.md", status: "could not be split by version", text: "# Changelog\n\n## 0.3.11 (2022-12-03)\n\n* fix: something", versions_mentioned: ["0.3.0"], omitted_chars: 190687 }],
      changelog_sources: [{ source: "repository file", status: "raw", result: "CHANGELOG.md: could not be split by version; the text around 0.3.0, 0.3.1, 0.3.2, 0.3.3 is returned raw in raw_documents (CHANGELOG.md: has sections for 11 of the 12 releases in the range, not all)" }],
    };
    const r = checkAnswer(a);
    expect(r.violations.join("\n")).toMatch(/text around 0\.3\.0, 0\.3\.1, 0\.3\.2, 0\.3\.3 is returned raw, but raw_documents does not hold them/);
    // The source: a budget that ends before any mention names none of them.
    const doc = `# Changelog\n\n${"* a line of an early release\n".repeat(400)}## 0.3.0\n\n* the change\n`;
    expect(rawExcerpt(doc, ["0.3.0"], 100)).toBeNull();
    const ex = rawExcerpt("# Changelog\n\n## 0.3.1\n\n* fix\n\n## 0.3.0\n\n* change\n", ["0.3.0", "0.3.1", "0.3.2"], 4000)!;
    expect(ex.versions_mentioned).toEqual(["0.3.0", "0.3.1"]);
  });

  it("a file the answer split is not one that 'could not be split by version' (sentry-sdk, ginkgo)", () => {
    const a = {
      changelog: { found: true, file: "github.com/onsi/ginkgo/v2@v2.29.0/CHANGELOG.md", sections: [{ version: "2.23.2", date: null, entries: [entry("x")] }], releases_not_shown: ["2.23.1: no entries"] },
      raw_documents: [{ source: "package archive", path: "CHANGELOG.md", status: "could not be split by version", text: "## 2.23.1\n\n## 🚨 For users on MacOS 🚨\n\n### Fixes\n\n- make it clearer that you need to pass a filename", versions_mentioned: ["v2.23.1"], omitted_chars: 1 }],
      changelog_sources: [{ source: "archive", status: "raw", result: "CHANGELOG.md, docs/MIGRATING_TO_V2.md: could not be split by version; the text around v2.23.1 is returned raw in raw_documents (x)" }],
    };
    const r = checkAnswer(a);
    const all = r.violations.join("\n");
    expect(all).toMatch(/says CHANGELOG\.md could not be split by version, but the answer shows its sections/);
    expect(all).toMatch(/releases_not_shown says "2\.23\.1: no entries", but raw_documents holds a section for 2\.23\.1/);
    expect(r.answer.changelog_sources[0].result).toMatch(/^CHANGELOG\.md: split by version, but no entries were read for some releases; docs\/MIGRATING_TO_V2\.md: could not be split by version/);
    expect(r.answer.raw_documents[0].status).toBe("split by version, no entries read for these versions");
  });

  it("'same entries as' is not claimed (node-fetch betas, whose bodies differ)", () => {
    const a = { changelog: { found: true, file: "x", sections: [{ version: "3.0.0-beta.10", date: null, entries: [entry("ESM only")] }], releases_not_shown: ["3.0.0-beta.9: same entries as 3.0.0-beta.10 (shown there)"] } };
    const r = checkAnswer(a);
    expect(r.violations).toHaveLength(1);
    expect(r.answer.changelog.releases_not_shown[0]).toBe("3.0.0-beta.9: each entry also appears under 3.0.0-beta.10");
  });

  it("raw text is cut at a line end and says so (elasticsearch, koanf)", () => {
    const body = read("h6-elasticsearch", "body-elasticsearch-py-v8.0.0.md");
    const cut = cutAtLine(body, 2000);
    expect(cut.length).toBeLessThan(body.length);
    const [kept, note] = [cut.slice(0, cut.lastIndexOf("\n")), cut.slice(cut.lastIndexOf("\n") + 1)];
    expect(body.startsWith(kept)).toBe(true);
    expect(body[kept.length] === "\n" || body.slice(kept.length).startsWith("\n") || /\s/.test(body[kept.length])).toBe(true);
    expect(note).toMatch(/^\[cut here: [\d,]+ more characters are in the release notes\]$/);
    const old = { changelog: { found: true, file: "x", sections: [{ version: "8.6.0", date: null, entries: [], raw_text: body.slice(0, 2000) }] } };
    expect(checkAnswer(old).violations.join("\n")).toMatch(/raw_text stops at 2000 characters with no note/);
  });
});

describe("kind 3: a release body is read whole, and the omitted figures add up (ajv 7.0.0, elasticsearch 8.0.0)", () => {
  const ajv = releasesToSections([{ tag_name: "v7.0.0", body: read("h6-ajv", "body-ajv-v7.0.0.md"), published_at: "2020-12-15T00:00:00Z" }], "ajv", null);
  const es = releasesToSections([{ tag_name: "v8.0.0", body: read("h6-elasticsearch", "body-elasticsearch-py-v8.0.0.md"), published_at: "2022-02-10T00:00:00Z" }], "elasticsearch", null);

  it("every list item of the body is read (a '# heading' inside one release no longer ends it)", () => {
    expect(ajv[0].entries.length).toBeGreaterThanOrEqual(40);
    expect(ajv[0].entries.find((e) => /draft-04 is removed/.test(e.text))?.kind).toBe("breaking");
    expect(es[0].entries.length).toBeGreaterThanOrEqual(20);
    expect(es[0].entries.some((e) => /Removed support for Python 2\.7/.test(e.text))).toBe(true);
  });

  it("a body with list items the parse did not read keeps its raw text beside the entries", () => {
    const body = "Intro.\n\n- one\n- two\n- three\n" + "\n```\n- fenced, not an item\n```\n";
    const s = releasesToSections([{ tag_name: "v1.0.0", body, published_at: null }], "x", null)[0];
    expect(s.raw_text).toBeUndefined();
    // Fourteen nested points under one entry: the entry keeps twelve, so the body is kept raw too.
    const nested = `- Removed the old API, these functions are gone\n${Array.from({ length: 14 }, (_, i) => `  - \`fn${i}\``).join("\n")}\n`;
    const t = releasesToSections([{ tag_name: "v2.0.0", body: nested, published_at: null }], "x", null)[0];
    expect(t.raw_text).toContain("fn13");
  });

  it("the global plain figure is the sum of omitted_changes, and the old one is caught", () => {
    const sections: ChangelogSection[] = Array.from({ length: 60 }, (_, i) => ({ version: `1.${60 - i}.0`, date: null, entries: Array.from({ length: 8 }, (_, j) => ({ kind: "change" as const, text: `release ${i} change ${j} with some words` })) }));
    const shaped = shapeChangelog(sections, [], "concise");
    const sum = shaped.sections.reduce((n, s) => n + (s.omitted_changes ?? 0), 0);
    expect(shaped.truncated).toContain(`${sum} plain changes were left out`);
    const a = { changelog: { found: true, file: "x", truncated: "concise output is capped at 150 entries; every breaking, security and deprecation entry is shown, and 88 plain changes were left out", sections: [{ version: "8.20.0", date: null, entries: [entry("a")], omitted_changes: 2 }], releases_not_shown: ["8.17.1: 3 plain left out"] } };
    const r = checkAnswer(a);
    expect(r.violations.join("\n")).toMatch(/truncated says 88 plain changes were left out, the releases' omitted_changes add up to 5/);
  });
});

describe("kind 4: a shared changelog's headings of another package are not this package's (notify)", () => {
  const sections = parseChangelog(read("h6-debouncer", "notify-CHANGELOG.md"));

  it("only the headings that name this package, or none, are its releases", () => {
    const own = ownSections(sections, "notify-debouncer-mini").map((s) => s.version);
    expect(own).toContain("0.4.1");
    expect(own).not.toContain("0.3.1");
    expect(own).not.toContain("6.1.1");
    // A file whose headings name one package (a display name) keeps them all.
    const single = parseChangelog("## Django 4.0.0\n\n- a\n\n## Django 3.2.0\n\n- b\n");
    expect(ownSections(single, "dj")).toHaveLength(2);
  });

  it("a section the registry does not list says so", () => {
    const a = { versions_between: [{ version: "0.4.0", published: null }, { version: "0.4.1", published: null }], changelog: { found: true, file: "CHANGELOG.md", sections: [{ version: "0.4.0", date: null, entries: [entry("x")] }, { version: "0.3.1", date: null, entries: [entry("CHANGE: remove serde binary experiment opt-out", "breaking")] }] } };
    const r = checkAnswer(a);
    expect(r.violations.join("\n")).toMatch(/section 0\.3\.1 is not a release in versions_between and does not say so/);
    expect(r.answer.changelog.sections[1].not_in_registry).toBe(true);
  });
});

describe("kind 5: 'security' is a fix with evidence, not the word (elasticsearch, gitlab, node-fetch)", () => {
  it.each([
    ["Added the `refresh` parameter to the `security.create_service_token` API.", "Security", "change"],
    ["Added the **experimental** `security.has_privileges_user_profile` API", "Security", "change"],
    ["feat: Add GraphQL API support for security attributes and categories", "Features", "change"],
    ["feat(hooks): Add project hook support for vulnerability events and branch filter strategy", "Features", "change"],
    ["docs: Create SECURITY.md by @JamieSlome in https://github.com/node-fetch/node-fetch/pull/1445", "What's Changed", "change"],
    ["Recommended to upgrade, to not leak sensitive cookie and authentication header information to 3th party host", "Security patch release", "security"],
    ["Bump undici to 5.28.4 to fix CVE-2024-30260", null, "security"],
    ["Fix a prototype pollution vulnerability in merge()", null, "security"],
  ])("%s", (text, under, kind) => {
    expect(classifyEntry(text, under ? classifyHeading(under) : null)).toBe(kind);
    expect(hasSecurityEvidence(text, under)).toBe(kind === "security");
  });

  it("an entry marked security without evidence is caught, and the count follows", () => {
    const a = { security_fixes_count: 3, changelog: { found: true, file: "x", sections: [{ version: "8.3.2", date: null, entries: [entry("Added the `refresh` parameter to the `security.create_service_token` API.", "security", "Security"), entry("Fix CVE-2022-1234", "security")] }] } };
    const r = checkAnswer(a);
    expect(r.violations).toHaveLength(1);
    expect(r.answer.security_fixes_count).toBe(2);
  });
});

describe("extra: an AsciiDoc guide is a guide (elasticsearch docs/guide/migration.asciidoc)", () => {
  it.each(["docs/guide/migration.asciidoc", "docs/guide/migration.adoc"])("%s", async (p) => {
    const { isGuidePath } = await import("../live/upgrade-guides.js");
    expect(isGuidePath(p)).toBe(true);
  });
});

describe("kind 5, the Security API namespace: a changed API under a 'Security' heading is not a fix", () => {
  it.each([
    ["Changed the `security.activate_user_profile` API from **beta** to **stable**", "change"],
    ["Updated `requests` to 2.31.0", "security"],
  ])("%s", (text, kind) => {
    expect(classifyEntry(text, classifyHeading("Security"))).toBe(kind);
  });
});
