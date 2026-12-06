// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1, round 3: classes the second blind set (Track H2) found.
 * 1. A nested module's copy (a tools go.mod's indirect /v2) answered as the from-version.
 * 4. "has no GitHub release" when the page cap stopped the read before the range.
 * 5. A guide "v6 to v7" offered for 7 -> 8; a same-repository package the project depends on that
 *    has no release on the target's line not said.
 * 6. Release notes that point to another document for the differences, or say "rewritten", read as complete.
 * 7. Per-release notes files in the repository; removals of unnamed deprecations in real wordings.
 * 9. A bare common method name (`Spanned::start`) marking an entry as touching the project.
 * Offline (helpers/a1201-world.ts).
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, describe, expect, it, vi } from "vitest";
import { analyzeUpgradeImpact, goModules, removesUnnamedDeprecations, type InstalledDep } from "../tools/upgrade-impact.js";
import { createUpgradeNet, releaseNotesSections } from "../live/upgrade-sources.js";
import { createGithubSession, resetGithubMemory, resetGithubShared } from "../live/github-client.js";
import { MAX_PAGES, resetReleasePages } from "../live/github-releases.js";
import { repositoryReleaseNotes } from "../live/github-repo.js";
import { findLeftBehind } from "../live/upgrade-related.js";
import { findNotesPointer, pointedSection, saysRewrite } from "../live/notes-pointer.js";
import { guideRank, parseSpan, textRelation } from "../live/upgrade-guides.js";
import { shapeGuides } from "../tools/upgrade-impact-guides.js";
import { shapeChangelog } from "../tools/upgrade-impact-report.js";
import { compareVersions } from "../live/version-compare.js";
import { npmPackage, release, world } from "./helpers/a1201-world.js";

const dirs: string[] = [];
afterAll(() => dirs.forEach((d) => fs.rmSync(d, { recursive: true, force: true })));
afterEach(() => {
  vi.unstubAllGlobals();
  resetGithubMemory();
  resetGithubShared();
  resetReleasePages();
});
const api = (repo: string, rest: string) => `https://api.github.com/repos/${repo}/${rest}`;
const raw = (repo: string, ref: string, p: string) => `https://raw.githubusercontent.com/${repo}/${ref}/${p}`;

describe("1. the copy the importing code's own module requires is the from-version", () => {
  it("a tools module's indirect /v2 is another copy, said by file; the answer is the v1 -> v2 upgrade", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-gomods-"));
    dirs.push(root);
    const tools = path.join(root, "hack", "tools");
    fs.mkdirSync(tools, { recursive: true });
    fs.writeFileSync(path.join(root, "go.mod"), "module example.com/prowq\n\ngo 1.22\n\nrequire github.com/zq/lru v1.0.2\n");
    fs.writeFileSync(path.join(tools, "go.mod"), "module example.com/prowq/hack/tools\n\ngo 1.22\n\nrequire github.com/zq/lru/v2 v2.0.7 // indirect\n");
    const installed: InstalledDep[] = [
      { name: "github.com/zq/lru/v2", version: "v2.0.7", ecosystem: "Go", isDirect: false, sourceDirs: [tools] },
      { name: "github.com/zq/lru", version: "v1.0.2", ecosystem: "Go", isDirect: true, sourceDirs: [root] },
    ];
    const g = goModules("github.com/zq/lru/v2", installed, "v2.0.7", root);
    expect(g.fromModule).toBe("github.com/zq/lru");
    expect(g.targetModule).toBe("github.com/zq/lru/v2");
    expect(g.otherModules).toEqual([{ module: "github.com/zq/lru/v2", version: "v2.0.7", go_mod: "hack/tools/go.mod", requirement: "indirect" }]);
    expect(g.choiceNote).toBe(
      "This project's code imports github.com/zq/lru (v1.0.2, required directly by go.mod); github.com/zq/lru/v2 is only an indirect requirement of hack/tools/go.mod (v2.0.7). This answers the upgrade from github.com/zq/lru v1.0.2 to github.com/zq/lru/v2.",
    );
  });

  it("when the root module itself requires the /vN path, that copy answers", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-gomods-"));
    dirs.push(root);
    fs.writeFileSync(path.join(root, "go.mod"), "module example.com/q\n\nrequire github.com/zq/lru/v2 v2.0.5\n");
    const g = goModules("github.com/zq/lru/v2", [{ name: "github.com/zq/lru/v2", version: "v2.0.5", ecosystem: "Go", isDirect: true, sourceDirs: [root] }], "v2.0.7", root);
    expect(g).toMatchObject({ fromModule: "github.com/zq/lru/v2", targetModule: "github.com/zq/lru/v2" });
    expect(g.choiceNote).toBeUndefined();
  });
});

describe("4. a read the page cap stopped is never 'no GitHub release'", () => {
  function oaiLike(tagRoute: boolean) {
    const w = world();
    npmPackage(w, "zqoai", {
      repository: { url: "git+https://github.com/zq/zqoai.git" },
      versions: { "0.28.1": { date: "2023-09-01T00:00:00Z" }, "1.0.0": { date: "2023-11-06T00:00:00Z" }, "1.3.5": { date: "2023-11-29T00:00:00Z" } },
    });
    // Four full pages of newer 1.x releases: the range starts on page 5.
    for (let p = 1; p <= MAX_PAGES; p++) {
      w.routes[api("zq/zqoai", `releases?per_page=100&page=${p}`)] = () => Response.json(Array.from({ length: 100 }, (_, i) => release(`v1.${900 - p * 100 - i}.0`, "2025-09-01", "- x")));
    }
    if (tagRoute) w.routes[api("zq/zqoai", "releases/tags/v1.0.0")] = () => Response.json(release("v1.0.0", "2023-11-06", "### Breaking\n- `openai.Completion` is removed: use `client.completions.create`"));
    return w;
  }
  const params = { package: "zqoai", ecosystem: "npm" as const, from_version: "0.28.1", to_version: "1.3.5" };
  const run = (w: ReturnType<typeof world>) =>
    analyzeUpgradeImpact(params, { net: createUpgradeNet(null, w.fetch), projectRoot: null, installed: [], offline: false, github: "anonymous" }) as Promise<Record<string, any>>;

  it("says how far it read, in the source status and the summary", async () => {
    const r = await run(oaiLike(false));
    const gh = r.changelog_sources.find((s: { source: string }) => s.source === "GitHub releases");
    expect(gh.status).toBe("cut");
    expect(gh.result).toMatch(/were not read past page 4 \(100 per page\), which is newer than this range: whether zq\/zqoai has release notes for zqoai between 0\.28\.1 and 1\.3\.5 is not known/);
    expect(JSON.stringify(r)).not.toMatch(/has no GitHub release/);
    expect(r.summary).toMatch(/no changelog for these releases was read \(.*GitHub releases: not read past page 4, before this range/);
  });

  it("reads the first release of the crossed major by tag, and says the rest may be missing", async () => {
    const w = oaiLike(true);
    const r = await run(w);
    expect(r.changelog.sections.map((s: { version: string }) => s.version)).toContain("1.0.0");
    expect(r.changelog.incomplete).toMatch(/release pages not read past page 4 \(100 per page\), which stopped before the oldest release of this range; 1 release of the range read by tag/);
    expect(w.api().filter((u) => u.includes("/releases/tags/")).length).toBeLessThanOrEqual(6);
  });
});

describe("5. a guide is about the version it arrives at; a sibling left on the old line is said", () => {
  const span = parseSpan("7.114.0", "8.2.1")!;
  it("'v6 to v7' is another move for 7 -> 8; 'from 7.x to 8.x' is this one", () => {
    expect(textRelation("v6-to-v7", span)).toBe("other");
    expect(guideRank("docs/migration/v6-to-v7.md", span)).toBeNull();
    expect(textRelation("Upgrading from 7.x to 8.x", span)).toBe("crossed");
    expect(textRelation("v7-to-v8", span)).toBe("crossed");
    expect(guideRank("docs/migration/v6-to-v7.md", parseSpan("6.19.0", "7.1.0")!)).toBe(1);
  });

  it("the guide for the crossed major comes first and the others are not offered", () => {
    const docs = [
      { origin: "repository" as const, path: "docs/migration/v6-to-v7.md", text: "# Upgrading from 6.x to 7.x\n\n## Removed `Severity`\n\nUse strings.\n" },
      { origin: "repository" as const, path: "docs/migration/feedback.md", text: "# Feedback widget\n\nHow to migrate the feedback widget.\n" },
      { origin: "repository" as const, path: "MIGRATION.md", text: "# Upgrading from 7.x to 8.x\n\n## Removal of `@zq/integrations`\n\nIntegrations are now functions exported from the SDK.\n" },
    ];
    const shaped = shapeGuides(docs, { span, symbols: [], projectNames: new Set(), format: "concise", pkg: "@zq/node" });
    expect(shaped.map((g) => g.path)).toEqual(["MIGRATION.md"]);
  });

  it("names a same-repository dependency of the project that has no release on the target's line", async () => {
    const w = world();
    const repo = { url: "git+https://github.com/zq/zq-sdk.git" };
    npmPackage(w, "@zq/integrations", { repository: repo, versions: { "7.114.0": { date: "2024-05-01T00:00:00Z" }, "7.120.3": { date: "2024-10-01T00:00:00Z" } } });
    npmPackage(w, "@zq/tracing", { repository: repo, versions: { "7.114.0": { date: "2024-05-01T00:00:00Z" }, "8.2.1": { date: "2024-05-20T00:00:00Z" } } });
    npmPackage(w, "@zq/elsewhere", { repository: { url: "git+https://github.com/zq/other.git" }, versions: { "7.0.0": { date: "2024-01-01T00:00:00Z" } } });
    const found = await findLeftBehind({
      net: createUpgradeNet(null, w.fetch),
      ecosystem: "npm",
      pkg: "@zq/node",
      repository: repo.url,
      to: "8.2.1",
      installed: [
        { name: "@zq/integrations", version: "7.114.0", ecosystem: "npm", isDirect: true },
        { name: "@zq/tracing", version: "7.114.0", ecosystem: "npm", isDirect: true },
        { name: "@zq/elsewhere", version: "7.0.0", ecosystem: "npm", isDirect: true },
      ],
    });
    expect(found).toEqual([{ name: "@zq/integrations", installed: "7.114.0", newest: "7.120.3", repository: repo.url }]);
  });
});

describe("6. notes that point elsewhere for the differences", () => {
  const notes = [
    { version: "2.0.0", date: null, entries: [
      { kind: "change" as const, text: "This version of go-toml has been rebuilt from the ground up." },
      { kind: "change" as const, text: "The readme contains a [list of differences](https://github.com/zq/ztoml/tree/v2#migrating-from-v1) between v1 and v2 to be aware of when upgrading." },
    ] },
  ];
  it("finds the pointer, the anchor and the rewrite", () => {
    expect(findNotesPointer(notes, "zq", "ztoml")).toMatchObject({ version: "2.0.0", path: "README.md", anchor: "migrating-from-v1", quote: expect.stringMatching(/^The readme contains a \[list of differences\]/) });
    expect(saysRewrite(notes)).toBe(true);
    // A component rewritten is not the package rewritten (sentry 8.0.0-beta: "Rewrite ... to use OpenTelemetry").
    expect(saysRewrite([{ version: "8.0.0-beta.1", date: null, entries: [{ kind: "change", text: "feat(core): Rewrite the span exporter to use OpenTelemetry (#10000)" }] }])).toBe(false);
    // The first stable release's pointer wins over a pre-release's.
    const beta = { version: "2.0.0-beta.5", date: null, entries: [{ kind: "change" as const, text: "See the readme for the differences between v1 and v2." }] };
    expect(findNotesPointer([...notes, beta], "zq", "ztoml")?.version).toBe("2.0.0");
    expect(findNotesPointer([{ version: "2.0.0", date: null, entries: [{ kind: "change", text: "See https://github.com/zq/ztoml/tree/v2 for the code." }] }], "zq", "ztoml")).toBeNull();
  });

  it("reads the anchored section with its sub-sections, nothing else", () => {
    const readme = "# ztoml\n\nIntro.\n\n## Migrating from v1\n\nDifferences.\n\n### Decoding\n\n`Decoder.SetTagName` is removed.\n\n## License\n\nMIT\n";
    const section = pointedSection("README.md", readme, "migrating-from-v1");
    expect(section).toMatch(/^## Migrating from v1\n\nDifferences\./);
    expect(section).toMatch(/SetTagName/);
    expect(section).not.toMatch(/License/);
  });

  it("follows the pointer at the release's tag and says the entries are not the full list", async () => {
    const w = world();
    w.routes["https://proxy.golang.org/github.com/zq/ztoml/v2/@v/list"] = () => new Response("v2.0.0\nv2.1.0\n");
    for (const v of ["v2.0.0", "v2.1.0"]) w.routes[`https://proxy.golang.org/github.com/zq/ztoml/v2/@v/${v}.info`] = () => Response.json({ Version: v, Time: v === "v2.0.0" ? "2022-05-01T00:00:00Z" : "2022-08-01T00:00:00Z" });
    w.routes["https://proxy.golang.org/github.com/zq/ztoml/@v/list"] = () => new Response("v1.9.5\n");
    // The module-path check (go-path.ts) fetches through the global fetch: served by this world too, so a
    // made-up module never reaches the real proxy (round 4: round 3 sent it there; privacy rule).
    w.routes["https://proxy.golang.org/github.com/zq/ztoml/v2/@latest"] = () => Response.json({ Version: "v2.1.0" });
    w.routes["https://proxy.golang.org/github.com/zq/ztoml/v2/@v/v2.1.0.mod"] = () => new Response("module github.com/zq/ztoml/v2\n");
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => w.fetch(String(input), init));
    w.routes["https://proxy.golang.org/github.com/zq/ztoml/@v/v1.9.5.info"] = () => Response.json({ Version: "v1.9.5", Time: "2021-04-01T00:00:00Z" });
    w.routes[api("zq/ztoml", "releases?per_page=100&page=1")] = () =>
      Response.json([release("v2.1.0", "2022-08-01", "- fix"), release("v2.0.0", "2022-05-01", notes[0].entries.map((e) => `- ${e.text}`).join("\n"))]);
    w.routes[raw("zq/ztoml", "v2.0.0", "README.md")] = () => new Response("# ztoml\n\n## Migrating from v1\n\n### Decoding\n\n`Decoder.SetTagName` is removed.\n");
    const r = (await analyzeUpgradeImpact(
      { package: "github.com/zq/ztoml/v2", ecosystem: "Go", from_version: "v1.9.5", to_version: "v2.1.0" },
      { net: createUpgradeNet(null, w.fetch), projectRoot: null, installed: [], offline: false, github: "anonymous" },
    )) as Record<string, any>;
    expect(r.error).toBeUndefined();
    expect(r.migration_guides?.[0]).toMatchObject({ path: "README.md#migrating-from-v1", ref: "v2.0.0" });
    // Upstream's line quoted, this tool's reading said as such; no "not the full list" inference (fix round a1201, H3).
    expect(r.notes_point_elsewhere).toMatch(/^the 2\.0\.0 release notes say: "The readme contains a \[list of differences\]\(https:\/\/github\.com\/zq\/ztoml\/tree\/v2#migrating-from-v1\) between v1 and v2[^"]*"; this tool read README\.md#migrating-from-v1 at v2\.0\.0 and shows it in migration_guides$/);
  });
});

describe("7. per-release notes in the repository; unnamed removals of deprecations", () => {
  it("reads the range's notes files from the repository listing, the crossed major's first release first", async () => {
    const w = world();
    w.routes[raw("zq/zpil", "10.1.0", "docs/releasenotes/10.0.0.rst")] = () => new Response("10.0.0\n------\n\nBackwards incompatible changes\n==============================\n\nRemoved ``Image.LINEAR``\n^^^^^^^^^^^^^^^^^^^^^^^^\n\nUse ``Image.Resampling.BILINEAR``.\n");
    w.routes[raw("zq/zpil", "10.1.0", "docs/releasenotes/10.1.0.rst")] = () => new Response("10.1.0\n------\n\nOther changes\n=============\n\nA fix.\n");
    const s = createGithubSession(createUpgradeNet(null, w.fetch), "anonymous");
    const listing = { paths: ["docs/releasenotes/9.5.0.rst", "docs/releasenotes/10.0.0.rst", "docs/releasenotes/10.1.0.rst", "docs/releasenotes/index.rst"], truncated: false };
    const r = await repositoryReleaseNotes(s, { owner: "zq", repo: "zpil" }, { kind: "tag", ref: "10.1.0", dir: "" } as never, listing, { from: "9.5.0", to: "10.1.0", order: (a, b) => compareVersions(a, b, "PyPI"), ecosystem: "PyPI" });
    expect(r).toMatchObject({ found: true, file: "docs/releasenotes/ (one notes file per release)" });
    expect(r?.sections?.map((x) => x.version)).toEqual(["10.1.0", "10.0.0"]);
    expect(JSON.stringify(r?.sections)).toMatch(/Image\.LINEAR/);
  });

  it("a removal listed only in a notes table reads as a removal, row by row with the column headings", () => {
    const text = [
      "10.0.0", "------", "", "Backwards Incompatible Changes", "==============================", "",
      "Font size and offset methods", "^^^^^^^^^^^^^^^^^^^^^^^^^^^^", "",
      "Several functions for computing the size of rendered text have been removed:", "",
      "=============================  ==========================",
      "Removed                        Use instead",
      "=============================  ==========================",
      "``ImageDraw.textsize()``       ``ImageDraw.textbbox()``",
      "``ImageFont.getsize()``        ``ImageFont.getbbox()``",
      "=============================  ==========================", "",
    ].join("\n");
    const { sections } = releaseNotesSections([{ text, version: "10.0.0" }], "PyPI");
    const rows = sections[0].entries.filter((e) => e.text.startsWith("Removed:"));
    expect(rows.map((e) => e.text)).toEqual(["Removed: ``ImageDraw.textsize()``; Use instead: ``ImageDraw.textbbox()``", "Removed: ``ImageFont.getsize()``; Use instead: ``ImageFont.getbbox()``"]);
    expect(rows.every((e) => e.kind === "breaking" && e.under === "Font size and offset methods")).toBe(true);
  });

  // Wordings from the upstream texts of Track E, H and H2 (Werkzeug, Flask, Pillow, Sentry, jest, pytest, moby, marshmallow).
  it.each([
    ["Remove previously deprecated code. :pr:`2276`", true],
    ["Remove deprecations for Pillow 10.0.0 #7059, #7080 [hugovk, radarhere]", true],
    ["feat(bun/v8): Remove all deprecations from Bun SDK (#10971)", true],
    ["The following old deprecated code was removed. :issue:`2385`", true],
    ["Removed deprecated module functionality.", true],
    ["Remove code that issued deprecation warnings in version 0.15.", true],
    ["completed removal of things that were deprecated in version 1.2 or", true],
    ["feat(node): Remove deprecated/duplicate/unused definitions (#11120)", true],
    ["Deprecated and removed features, see [Deprecated Features](https://github.com/docker/cli/blob/v28.0.0/docs/deprecated.md).", true],
    ["`[@jest/environment]` [**BREAKING**] Remove deprecated `jest.genMockFromModule()` ([#15042](https://github.com/jestjs/jest/pull/15042))", false],
    ["feat(core): Remove deprecated `scope.applyToEvent()` method (#10842)", false],
    ["``marshmallow.pprint`` is deprecated and will be removed in marshmallow 4 (:issue:`1588`).", false],
    ["- :issue:`3238`: Option ``--no-print-logs`` is deprecated and meant to be removed in a future release.", false],
    ["**PytestRemovedIn8Warning deprecation warnings are now errors by default.**", false],
    ["`pkg/directory.Size()` function is deprecated, an will be removed in the next release.", false],
  ])("%s -> %s", (text, expected) => {
    expect(removesUnnamedDeprecations(text)).toBe(expected);
  });
});

describe("9. a bare common method name does not mark an entry as touching the code", () => {
  it("`Spanned::start` does not touch a project calling some other .start(); ``HttpRequest.is_ajax()`` does", () => {
    const shaped = shapeChangelog(
      [{ version: "0.6.0", date: null, entries: [
        { kind: "breaking", text: "`Spanned::start` removed in favor of `Spanned::span().start`" },
        { kind: "breaking", text: "The ``HttpRequest.is_ajax()`` method is removed." },
      ] }],
      [],
      "concise",
      [],
      { calledNames: new Set(["start", "is_ajax"]) },
    );
    const e = shaped.sections[0].entries;
    expect(e.find((x) => /Spanned/.test(x.text))?.touches_your_code).toBeUndefined();
    expect(e.find((x) => /is_ajax/.test(x.text))?.touches_your_code).toBe(true);
  });
});
