// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1, round 2: classes the blind set (Track H) found in the round-1 build.
 * 1. "the archive ships no changelog file" while it ships one below a documentation folder
 *    (pymongo `doc/changelog.rst`, pytest `doc/en/changelog.rst` behind a root stub) or as one notes
 *    file per release (Django `docs/releases/4.0.txt`).
 * 2. A documentation file about a feature named "migration" (Django's database migrations) offered
 *    as an upgrade guide; general upgrade advice not labelled as such.
 * 3. A guide's sections naming what the project calls cut for size (mongo-driver v2).
 * 4. An in-range "Remove previously deprecated code" with the names only in an older section (Werkzeug 3).
 * Offline (helpers/a1201-world.ts).
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { analyzeUpgradeImpact } from "../tools/upgrade-impact.js";
import { createUpgradeNet, getArchiveDocs, type RegistryIndex } from "../live/upgrade-sources.js";
import { parseVersionHeading } from "../live/changelog.js";
import { parseGuideSections, parseSpan } from "../live/upgrade-guides.js";
import { guideKind, shapeGuides } from "../tools/upgrade-impact-guides.js";
import { shapeChangelog } from "../tools/upgrade-impact-report.js";
import { npmPackage, tgz, world } from "./helpers/a1201-world.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));

function sdist(files: Record<string, string>) {
  const w = world();
  const url = "https://files.pythonhosted.org/packages/zq/zqpy-4.2.0.tar.gz";
  w.routes[url] = () => new Response(new Uint8Array(tgz(Object.fromEntries(Object.entries(files).map(([k, v]) => [`zqpy-4.2.0/${k}`, v])))));
  const index: RegistryIndex = { name: "zqpy", ecosystem: "PyPI", versions: [{ version: "4.2.0", published: null, tarball: url }], repository: null };
  return getArchiveDocs(createUpgradeNet(null, w.fetch), index, index.versions[0]);
}

describe("an archive's changelog below its root is read, and never denied", () => {
  it("reads `Changes in Version X` headings (pymongo's form)", () => {
    expect(parseVersionHeading("Changes in Version 4.7.2 (2024/05/07)")).toEqual({ version: "4.7.2", date: "2024-05-07" });
    expect(parseVersionHeading("Changes in the pipeline")).toBeNull();
  });

  it.each([
    ["a changelog in doc/ and none at the root (pymongo)", { "doc/changelog.rst": "Changelog\n=========\n\nChanges in Version 4.2.0\n------------------------\n\n- Removed ``Cursor.count``.\n\nChanges in Version 3.12.0\n-------------------------\n\n- x\n" }, "doc/changelog.rst", null],
    ["a root stub pointing into doc/en/ (pytest)", { "CHANGELOG.rst": "Changelog\n=========\n\nThe changelog is at doc/en/changelog.rst.\n", "doc/en/changelog.rst": "pytest 4.2.0 (2024-09-01)\n=========================\n\n- Removed the old thing.\n\npytest 3.0.0 (2020-01-01)\n=========================\n\n- x\n" }, "doc/en/changelog.rst", /the root CHANGELOG\.rst has no release sections of its own/],
  ] as const)("%s", async (_label, files, file, note) => {
    const docs = await sdist(files);
    expect(docs.changelog).toMatchObject({ found: true, file });
    expect(docs.changelog.sections?.[0].version).toBe("4.2.0");
    if (note) expect(docs.changelog.note).toMatch(note);
  });

  it("reads one notes file per release as one changelog, the file name giving the version (Django)", async () => {
    const notes = (v: string, body: string) => `${"=".repeat(24)}\nZqPy ${v} release notes\n${"=".repeat(24)}\n\n${body}\n`;
    const docs = await sdist({
      "docs/releases/4.0.txt": notes("4.0", "Features removed in 4.0\n=======================\n\n* ``ugettext()`` and ``ugettext_lazy()`` are removed.\n* The ``{% ifnotequal %}`` tag is removed.\n"),
      "docs/releases/4.1.txt": notes("4.1", "What's new\n==========\n\n* A feature.\n"),
      "docs/releases/1.0.txt": notes("1.0", "* Too old to read.\n"),
      "docs/releases/index.txt": "Release notes\n=============\n",
    });
    expect(docs.changelog).toMatchObject({ found: true, file: "docs/releases/ (one notes file per release)" });
    expect(docs.changelog.sections?.map((s) => s.version)).toEqual(["4.1", "4.0"]);
    const removed = docs.changelog.sections?.find((s) => s.version === "4.0")?.entries[0];
    expect(removed).toMatchObject({ kind: "breaking", under: "Features removed in 4.0" });
    expect(removed?.text).toMatch(/ugettext\(\)/);
  });

  it("says a changelog is there but unreadable, never that the archive ships none", async () => {
    const docs = await sdist({ "doc/changelog.rst": "Our changes, in prose only.\n" });
    expect(docs.changelog.found).toBe(false);
    expect(docs.changelog.reason).toBe("doc/changelog.rst has no version headings this parser recognises");
  });
});

describe("only a guide to moving between versions of the package is offered as one", () => {
  const span = parseSpan("3.2.25", "4.2.20")!;
  it.each([
    ["docs/topics/migrations.txt", "Migrations\n==========\n\nMigrations are Django's way of propagating changes you make to your models.\n", null],
    ["docs/ref/migration-operations.txt", "Migration Operations\n====================\n\nOperations for database migrations.\n", null],
    ["docs/howto/writing-migrations.txt", "How to create database migrations\n=================================\n\nText.\n", null],
    ["docs/howto/upgrade-version.txt", "How to upgrade Django to a newer version\n========================================\n\nRead the release notes.\n", "general"],
    ["doc/migrate-to-zqpy4.rst", "ZqPy 4 Migration Guide\n======================\n\nRemoved things.\n", "versions"],
  ] as const)("%s: %s", (p, text, kind) => {
    expect(guideKind(p, parseGuideSections(p, text), 3, span, "zqpy")).toBe(kind);
  });

  it("a feature document whose name has 'migration' in it is not in the answer; general advice says what it is", () => {
    const docs = [
      { origin: "archive" as const, path: "docs/topics/migrations.txt", text: "Migrations\n==========\n\nMigrations propagate model changes. ``makemigrations`` creates them.\n" },
      { origin: "archive" as const, path: "docs/howto/upgrade-version.txt", text: "How to upgrade Django to a newer version\n========================================\n\nRead the release notes of each version.\n" },
    ];
    const shaped = shapeGuides(docs, { span, symbols: [], projectNames: new Set(["makemigrations"]), format: "concise", pkg: "zqpy" });
    expect(shaped.map((g) => g.path)).toEqual(["docs/howto/upgrade-version.txt"]);
    expect(shaped[0]).toMatchObject({ kind: "general", kind_note: expect.stringMatching(/not a guide to the versions this upgrade crosses/) });
  });
});

describe("a guide's sections naming what the project calls win over size limits", () => {
  it("every telling section is shown, excerpts shortened to fit, and the heading list is complete", () => {
    const filler = Array.from({ length: 30 }, (_, i) => `## Topic ${i}\n\nThe ${"general ".repeat(60)}text ${i}.\n`).join("\n");
    const guide = `# Migration Guide 2.0\n\n${filler}\n## Connect\n\nThe \`context.Context\` parameter has been removed from \`mongo.Connect()\`.\n\n## Primitive Package\n\nThe \`bson/primitive\` package has been merged into the \`bson\` package.\n`;
    const shaped = shapeGuides([{ origin: "archive", path: "docs/migration-2.0.md", text: guide }], { span: parseSpan("v1.9.0", "v2.10.0")!, symbols: [], projectNames: new Set(["Connect", "primitive."]), format: "concise" });
    const headings = shaped[0].sections.map((s) => s.heading);
    expect(headings).toEqual(expect.arrayContaining(["Connect", "Primitive Package"]));
    expect(shaped[0].headings).toHaveLength(33);
    expect(shaped[0].sections.find((s) => s.heading === "Primitive Package")?.text).toMatch(/merged into the `bson` package/);
  });
});

describe("a removal naming a method the code calls touches the code", () => {
  it("``HttpRequest.is_ajax()`` is removed: touches a project calling request.is_ajax(); qualifiers never match", () => {
    const sections = [{ version: "4.0", date: null, entries: [
      { kind: "breaking" as const, text: "The ``HttpRequest.is_ajax()`` method is removed." },
      { kind: "breaking" as const, text: "The ``django.db.models.query_utils.InvalidQuery`` exception class is removed." },
    ] }];
    const shaped = shapeChangelog(sections, [], "concise", [], { calledNames: new Set(["is_ajax", "models", "django"]) });
    const entries = shaped.sections[0].entries;
    expect(entries.find((e) => /is_ajax/.test(e.text))).toMatchObject({ touches_your_code: true, matched_symbols: ["is_ajax"] });
    expect(entries.find((e) => /InvalidQuery/.test(e.text))?.touches_your_code).toBeUndefined();
  });
});

describe("removed 'previously deprecated code': the deprecations announced before the installed version", () => {
  it("names the deprecations of the installed major that the project's code uses, labelled as announced earlier", async () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-werk-"));
    dirs.push(root);
    fs.writeFileSync(path.join(root, "app.js"), 'import { url_quote } from "zqwerk";\nexport const r = (resp) => resp.charset + url_quote("x");\n');
    const w = world();
    const changelog = [
      "## 3.0.0", "", "- Remove previously deprecated code.", "",
      "## 2.3.8", "", "- fix", "",
      "## 2.3.0", "", "- Deprecate the `zqwerk.urls` module: `url_quote` and the rest.", "- The `Response.charset` attribute is deprecated.", "- Refactor the cookie code.", "",
      "## 1.0.0", "", "- Deprecate `old_quote`, used by `url_quote`.", "",
    ].join("\n");
    npmPackage(w, "zqwerk", { versions: { "2.3.8": { date: "2025-01-01T00:00:00Z" }, "3.0.0": { date: "2025-06-01T00:00:00Z", files: { "package/CHANGELOG.md": changelog } } } });
    const r = (await analyzeUpgradeImpact({ package: "zqwerk", ecosystem: "npm", from_version: "2.3.8", to_version: "3.0.0" }, { net: createUpgradeNet(null, w.fetch), projectRoot: root, installed: [], offline: false, github: "off" })) as Record<string, any>;
    expect(r.deprecations_removed.entries.map((e: { version: string; text: string }) => `${e.version}: ${e.text}`)).toEqual([
      "2.3.0: Deprecate the `zqwerk.urls` module: `url_quote` and the rest.",
      "2.3.0: The `Response.charset` attribute is deprecated.",
    ]);
    expect(r.deprecations_removed.note).toMatch(/^3\.0\.0 removes code deprecated earlier without naming it\. These deprecations were announced at or before 2\.3\.8/);
    expect(r.summary).toMatch(/2 deprecations announced before 2\.3\.8 that your code uses are likely removed in 3\.0\.0, whose notes remove deprecated code without naming it/);
  });
});
