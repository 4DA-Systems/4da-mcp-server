// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1: where upgrade_impact looks for what upstream wrote about a major.
 *
 * Track E (2026-12-01): on 11 real major upgrades the default answer named the break that forced
 * the code change clearly in 1. The cause was where it looked: the root of the registry archive
 * only, and GitHub only on request. These tests hold the class, offline (helpers/a1201-world.ts):
 * - GitHub is read by default, and how it is read (token, never, deadline, rate limit) is stated;
 * - release pages are read to a date bound that holds for interleaved release lines (zod 3.25.x
 *   beside 4.x), and a crossed major without X.0.0 notes gets its pre-release notes, labelled;
 * - the package's changelog file in its repository is read at the release's commit or tag,
 *   package directory first;
 * - a same-repository dependency that crosses a major is reported with its own changelog
 *   (react-router-dom -> react-router, axum -> axum-core);
 * - a patch or minor upgrade whose archive changelog covers it spends nothing on GitHub.
 */

import { afterEach, describe, expect, it } from "vitest";
import { analyzeUpgradeImpact, type InstalledDep, type UpgradeImpactParams } from "../tools/upgrade-impact.js";
import { createUpgradeNet, type UpgradeCache } from "../live/upgrade-sources.js";
import { resetGithubMemory, resetGithubShared } from "../live/github-client.js";
import { MAX_PAGES, resetReleasePages } from "../live/github-releases.js";
import type { GithubMode } from "../env-flags.js";
import { npmPackage, release, world, type World } from "./helpers/a1201-world.js";

afterEach(() => {
  resetGithubMemory();
  resetGithubShared();
  resetReleasePages();
  delete process.env.GITHUB_TOKEN;
});

function run(w: World, params: UpgradeImpactParams, opts: { github?: GithubMode; installed?: InstalledDep[]; cache?: UpgradeCache } = {}) {
  return analyzeUpgradeImpact(params, {
    net: createUpgradeNet(opts.cache ?? null, w.fetch),
    projectRoot: null,
    installed: opts.installed ?? [],
    offline: false,
    github: opts.github ?? "anonymous",
  }) as Promise<Record<string, any>>;
}

const SHA = "a".repeat(40);
const api = (repo: string, rest: string) => `https://api.github.com/repos/${repo}/${rest}`;
const raw = (repo: string, ref: string, path: string) => `https://raw.githubusercontent.com/${repo}/${ref}/${path}`;

// ---------------------------------------------------------------- releases: the paging bound

describe("release pages are read to a date bound that holds for interleaved release lines", () => {
  /**
   * zod's shape: 3.25.x kept being released beside 4.x, so page 1 holds 4.x releases and late 3.25.x
   * ones; v4.0.0 does not exist as a release; v4.0.0-beta is on page 2. 6.6.0 stopped at the first
   * page holding a tag at or below `from` and never reached it.
   */
  function zodLike(pageTwo: boolean) {
    const w = world();
    npmPackage(w, "zqzod", {
      repository: { url: "git+https://github.com/zq/zqzod.git" },
      versions: {
        "3.25.75": { date: "2025-07-07T00:00:00Z" },
        "3.25.76": { date: "2025-07-08T00:00:00Z" },
        "4.0.0-beta.1": { date: "2025-04-10T00:00:00Z" },
        "4.0.1": { date: "2025-07-10T00:00:00Z" },
        "4.1.0": { date: "2025-08-01T00:00:00Z", gitHead: SHA },
      },
    });
    const page1 = [
      release("v4.1.0", "2025-08-01", "### Features\n- `z.thing()` added"),
      release("v4.0.1", "2025-07-10", "- Fixed `.parse` typing"),
      release("v3.25.76", "2025-07-08", "- Backported a fix"),
      // 97 more 3.25.x releases fill page 1, older than 4.0.1 but newer than the beta.
      ...Array.from({ length: 97 }, (_, i) => release(`v3.25.${74 - i}`, `2025-06-${String(28 - (i % 27)).padStart(2, "0")}`, "- fix")),
    ];
    const page2 = [release("v4.0.0-beta", "2025-04-10", "### Breaking changes\n- drops `.errors`: use `.issues`"), release("v3.24.0", "2025-03-01", "- x")];
    w.routes[api("zq/zqzod", "releases?per_page=100&page=1")] = () => Response.json(page1);
    if (pageTwo) w.routes[api("zq/zqzod", "releases?per_page=100&page=2")] = () => Response.json(page2);
    return w;
  }

  it("reaches the crossed major's pre-release notes on page 2, and labels them", async () => {
    const w = zodLike(true);
    const r = await run(w, { package: "zqzod", ecosystem: "npm", from_version: "3.25.76", to_version: "4.1.0" });
    expect(r.changelog.source).toBe("github-releases");
    const beta = r.changelog.sections.find((s: { version: string }) => s.version === "4.0.0-beta");
    expect(beta).toMatchObject({ prerelease: true });
    expect(beta.entries[0].text).toMatch(/drops `\.errors`/);
    expect(r.changelog.prerelease_note).toMatch(/^4\.0\.0-beta\.1 has no release notes of its own; the notes of its pre-releases \(4\.0\.0-beta\) are shown, marked prerelease/);
    expect(w.api().filter((u) => u.includes("/releases?")).length).toBe(2);
  });

  it("says the notes are incomplete when the page cap ends the read first", async () => {
    const w = zodLike(false);
    // Every page is full and every release newer than the bound: the cap, not the bound, stops the read.
    for (let p = 2; p <= MAX_PAGES; p++) {
      w.routes[api("zq/zqzod", `releases?per_page=100&page=${p}`)] = () => Response.json(Array.from({ length: 100 }, (_, i) => release(`v3.20.${p * 100 + i}`, "2025-05-01", "- x")));
    }
    const r = await run(w, { package: "zqzod", ecosystem: "npm", from_version: "3.25.76", to_version: "4.1.0" });
    expect(w.api().filter((u) => u.includes("/releases?")).length).toBe(MAX_PAGES);
    expect(r.changelog.incomplete).toMatch(new RegExp(`release pages not read past page ${MAX_PAGES} \\(100 per page\\), which stopped before the oldest release of this range`));
  });
});

// ---------------------------------------------------------------- the repository's changelog file

describe("the package's changelog file in its repository", () => {
  const CHANGELOG = "# Changelog\n\n## 2.0.0\n\n### Breaking\n- `open()` removed; use `connect()`\n\n## 1.5.0\n\n- added `x`\n";

  function monorepo(opts: { gitHead?: string; tag?: string }) {
    const w = world();
    npmPackage(w, "zqmono", {
      repository: { url: "git+https://github.com/zq/mono.git", directory: "packages/zqmono" },
      versions: { "1.4.0": { date: "2025-01-01T00:00:00Z" }, "1.5.0": { date: "2025-02-01T00:00:00Z" }, "2.0.0": { date: "2025-03-01T00:00:00Z", ...(opts.gitHead ? { gitHead: opts.gitHead } : {}) } },
    });
    const ref = opts.gitHead ?? opts.tag ?? "HEAD";
    w.routes[api("zq/mono", `git/trees/${ref}?recursive=1`)] = () =>
      Response.json({ tree: [{ path: "CHANGELOG.md", type: "blob" }, { path: "packages/zqmono/CHANGELOG.md", type: "blob" }, { path: "packages/zqmono/package.json", type: "blob" }], truncated: false });
    w.routes[raw("zq/mono", ref, "packages/zqmono/CHANGELOG.md")] = () => new Response(CHANGELOG);
    w.routes[raw("zq/mono", ref, "CHANGELOG.md")] = () => new Response("# Monorepo\n\n## 9.9.9\n- other package\n");
    if (opts.tag) w.routes[raw("zq/mono", opts.tag, "packages/zqmono/package.json")] = () => new Response("{}");
    return w;
  }

  it.each([
    ["the commit npm records (gitHead)", { gitHead: SHA }, SHA],
    ["the release's tag, confirmed by its manifest", { tag: "v2.0.0" }, "v2.0.0"],
  ])("reads it at %s, from the package's directory before the root", async (_label, opts, ref) => {
    const w = monorepo(opts);
    const r = await run(w, { package: "zqmono", ecosystem: "npm", from_version: "1.4.0", to_version: "2.0.0" });
    expect(r.changelog).toMatchObject({ found: true, source: "repository-file", file: "packages/zqmono/CHANGELOG.md", covers_range: true, url: `https://github.com/zq/mono/blob/${ref}/packages/zqmono/CHANGELOG.md` });
    expect(r.breaking_changes_count).toBe(1);
    expect(w.raw()).toContain(raw("zq/mono", ref, "packages/zqmono/CHANGELOG.md"));
    expect(r.summary).toMatch(/\(from packages\/zqmono\/CHANGELOG\.md in the repository\)/);
    expect(r._meta.sources).toEqual(expect.arrayContaining(["api.github.com", "raw.githubusercontent.com", "registry.npmjs.org"]));
    // One listing request: the file itself comes from raw.githubusercontent.com, which GitHub does not count.
    expect(w.api().length).toBeLessThanOrEqual(2);
  });

  it("falls back to the default branch, and says the answer may describe later changes", async () => {
    const w = monorepo({});
    const r = await run(w, { package: "zqmono", ecosystem: "npm", from_version: "1.4.0", to_version: "2.0.0" });
    expect(r.changelog.source).toBe("repository-file");
    expect(r.changelog.incomplete).toMatch(/default branch.*may describe changes made after 2\.0\.0/);
    expect(r.changelog_sources.find((s: { source: string }) => s.source === "repository file").result).toMatch(/default branch/);
  });

  it("does not say 'no changelog in the package archive' when the repository had one; it says what each place gave", async () => {
    const w = monorepo({ gitHead: SHA });
    const r = await run(w, { package: "zqmono", ecosystem: "npm", from_version: "1.4.0", to_version: "2.0.0" });
    expect(r.summary).not.toMatch(/no changelog in the package archive/);
    // A major upgrade also looks for a migration guide in the same listing.
    expect(r.changelog_sources.map((s: { source: string; status: string }) => `${s.source}:${s.status}`)).toEqual(["archive:none", "repository file:covers", "repository guides:none"]);
  });
});

// ---------------------------------------------------------------- what GitHub costs

describe("GitHub is cheap to read and cheap to fail", () => {
  it("a minor upgrade whose archive changelog covers it never contacts GitHub", async () => {
    const w = world();
    npmPackage(w, "zqcovered", {
      repository: { url: "git+https://github.com/zq/covered.git" },
      versions: {
        "1.1.0": { date: "2025-01-01T00:00:00Z" },
        "1.2.0": { date: "2025-02-01T00:00:00Z", files: { "package/CHANGELOG.md": "## 1.2.0\n- added `y`\n\n## 1.1.0\n- first\n" } },
      },
    });
    const r = await run(w, { package: "zqcovered", ecosystem: "npm", from_version: "1.1.0", to_version: "1.2.0" });
    expect(r.changelog).toMatchObject({ found: true, covers_range: true });
    expect(w.calls.filter((u) => /github/.test(new URL(u).host))).toEqual([]);
    expect(r.github_fallback).toBeUndefined();
  });

  it("a major upgrade with nothing in the archive spends at most 3 api.github.com requests and says how many", async () => {
    const w = world();
    npmPackage(w, "zqmajor", {
      repository: { url: "git+https://github.com/zq/major.git" },
      versions: { "1.0.0": { date: "2025-01-01T00:00:00Z" }, "2.0.0": { date: "2025-06-01T00:00:00Z", gitHead: SHA } },
    });
    w.routes[api("zq/major", `git/trees/${SHA}?recursive=1`)] = () => Response.json({ tree: [{ path: "README.md", type: "blob" }], truncated: false });
    w.routes[api("zq/major", "releases?per_page=100&page=1")] = () =>
      new Response(JSON.stringify([release("v2.0.0", "2025-06-01", "## Breaking\n- removed `old()`")]), { headers: { "x-ratelimit-remaining": "57", "x-ratelimit-limit": "60", "x-ratelimit-reset": "1999999999" } });
    const r = await run(w, { package: "zqmajor", ecosystem: "npm", from_version: "1.0.0", to_version: "2.0.0" });
    expect(r.changelog.source).toBe("github-releases");
    expect(w.api().length).toBeLessThanOrEqual(3);
    expect(r.github_fallback.requests).toMatch(new RegExp(`^${w.api().length} api\\.github\\.com requests?; .*57 of 60 API requests left this hour`));
  });

  it("stops reading releases after a page whose tags name no version of the package", async () => {
    const w = world();
    npmPackage(w, "zqrel", {
      repository: { url: "git+https://github.com/zq/rel.git" },
      versions: { "1.3.0": { date: "2020-01-01T00:00:00Z" }, "2.0.5": { date: "2025-06-01T00:00:00Z", gitHead: SHA } },
    });
    // Tagged rel_2_0_5 and the like: no tag reads as a version of zqrel, on this page or any later one.
    for (let p = 1; p <= MAX_PAGES; p++) w.routes[api("zq/rel", `releases?per_page=100&page=${p}`)] = () => Response.json(Array.from({ length: 100 }, (_, i) => release(`rel_2_0_${p * 100 + i}`, "2024-01-01", "- x")));
    const r = await run(w, { package: "zqrel", ecosystem: "npm", from_version: "1.3.0", to_version: "2.0.5" });
    expect(w.api().filter((u) => u.includes("/releases?")).length).toBe(1);
    expect(r.changelog_sources.find((s: { source: string }) => s.source === "GitHub releases").result).toMatch(/^read 100 releases of zq\/rel \(1 page\); their tags \(rel_2_0_100, rel_2_0_101, .*, \.\.\.\) could not be mapped to versions of zqrel between 1\.3\.0 and 2\.0\.5, by name or by publish date$/);
  });

  it("concise lists releases with no entry shown in one line each, not as empty sections; detailed keeps them", async () => {
    const w = world();
    const changelog = Array.from({ length: 120 }, (_, i) => `## 1.${120 - i}.0\n\n- ${"Improved the thing that does work ".repeat(4)}${i}\n`).join("\n") + "\n## 1.0.0\n\n- first\n";
    npmPackage(w, "zqlong", {
      versions: Object.fromEntries([["1.0.0", { date: "2024-01-01T00:00:00Z" }], ...Array.from({ length: 120 }, (_, i) => [`1.${i + 1}.0`, { date: "2025-01-01T00:00:00Z", ...(i === 119 ? { files: { "package/CHANGELOG.md": changelog } } : {}) }])]),
    });
    const concise = await run(w, { package: "zqlong", ecosystem: "npm", from_version: "1.0.0", to_version: "1.120.0" }, { github: "off" });
    expect(concise.changelog.sections.every((s: { entries: unknown[] }) => s.entries.length > 0)).toBe(true);
    expect(concise.changelog.releases_not_shown.length).toBe(120 - concise.changelog.sections.length);
    expect(concise.changelog.releases_not_shown[0]).toMatch(/^1\.\d+\.0: 1 plain left out$/);
    expect(concise.changelog.releases_not_shown_note).toMatch(/response_format "detailed" lists them/);
    const detailed = await run(w, { package: "zqlong", ecosystem: "npm", from_version: "1.0.0", to_version: "1.120.0", response_format: "detailed" }, { github: "off" });
    expect(detailed.changelog.sections).toHaveLength(120);
    expect(detailed.changelog.releases_not_shown).toBeUndefined();
  });

  it("a call that runs out of its GitHub allowance names what it did not read", async () => {
    const w = world();
    npmPackage(w, "zqslow", {
      repository: { url: "git+https://github.com/zq/slow.git" },
      versions: { "1.0.0": { date: "2025-01-01T00:00:00Z" }, "2.0.0": { date: "2025-06-01T00:00:00Z", gitHead: SHA } },
    });
    const r = await analyzeUpgradeImpact(
      { package: "zqslow", ecosystem: "npm", from_version: "1.0.0", to_version: "2.0.0" },
      { net: createUpgradeNet(null, w.fetch), projectRoot: null, installed: [], offline: false, github: "anonymous" },
    ) as Record<string, any>;
    // With an allowance (FOURDA_CALL_BUDGET_MS reaches it through withinCallBudget) of zero, nothing is asked.
    expect(r.github_fallback.enabled).toBe(true);
    const zero = await (async () => {
      const prev = process.env.FOURDA_CALL_BUDGET_MS;
      const { runWithCallBudget } = await import("../call-budget.js");
      process.env.FOURDA_CALL_BUDGET_MS = "1";
      try {
        resetGithubShared();
        const w2 = world({ ...w.routes });
        return { w2, r: (await runWithCallBudget(Date.now(), () => run(w2, { package: "zqslow", ecosystem: "npm", from_version: "1.0.0", to_version: "2.0.0" }))) };
      } finally {
        if (prev === undefined) delete process.env.FOURDA_CALL_BUDGET_MS;
        else process.env.FOURDA_CALL_BUDGET_MS = prev;
      }
    })();
    expect(zero.w2.api()).toEqual([]);
    expect(zero.r.github_fallback.not_read.join(" ")).toMatch(/the time this call allows for GitHub ran out/);
  });
});

// ---------------------------------------------------------------- same-repository packages

describe("a same-repository dependency that crosses a major is reported with its own changelog", () => {
  const CORE_CHANGELOG = [
    "## 7.1.0", "", "- Add `useThing`", "",
    "## 7.0.0", "", "### Major Changes", "", "- Expose the router promises from these APIs:", "  - `useNavigate()`", "  - `useSubmit`", "",
    "## 6.3.0", "", "- fix",
  ].join("\n");

  function domAndCore() {
    const w = world();
    const repository = { url: "git+https://github.com/zq/router.git" };
    // The thin re-export: no changelog of its own, depends on the core at exactly 7.1.0.
    npmPackage(w, "zq-router-dom", {
      repository: { ...repository, directory: "packages/zq-router-dom" },
      versions: {
        "6.3.0": { date: "2025-01-01T00:00:00Z", deps: { "zq-router": "6.3.0" } },
        "7.1.0": { date: "2025-06-01T00:00:00Z", deps: { "zq-router": "7.1.0" } },
      },
    });
    npmPackage(w, "zq-router", {
      repository: { ...repository, directory: "packages/zq-router" },
      versions: {
        "6.3.0": { date: "2025-01-01T00:00:00Z" },
        "7.0.0": { date: "2025-05-01T00:00:00Z" },
        "7.1.0": { date: "2025-06-01T00:00:00Z", files: { "package/CHANGELOG.md": CORE_CHANGELOG } },
        // A newer release on the line: the exact pin, not this, is what installs.
        "7.1.2": { date: "2025-07-01T00:00:00Z", files: { "package/CHANGELOG.md": CORE_CHANGELOG } },
      },
    });
    return w;
  }

  const installed: InstalledDep[] = [
    { name: "zq-router-dom", version: "6.3.0", ecosystem: "npm", isDirect: true },
    { name: "zq-router", version: "6.3.0", ecosystem: "npm", isDirect: false },
  ];

  it("react-router-dom's case: the break written under the core's name is in the answer", async () => {
    const w = domAndCore();
    const r = await run(w, { package: "zq-router-dom", ecosystem: "npm", to_version: "7.1.0" }, { installed, github: "off" });
    expect(r.related_packages).toHaveLength(1);
    const core = r.related_packages[0];
    expect(core).toMatchObject({ package: "zq-router", from_version: "6.3.0", to_version: "7.1.0" });
    expect(core.reason).toMatch(/zq-router-dom 7\.1\.0 requires zq-router 7\.1\.0, published from the same repository \(git\+https:\/\/github\.com\/zq\/router\.git\); this project has zq-router 6\.3\.0 installed/);
    const entry = core.changelog.sections.flatMap((s: { entries: Array<{ text: string; details?: string[] }> }) => s.entries).find((e: { text: string }) => /router promises/.test(e.text));
    expect(entry.kind).toBe("breaking");
    expect(entry.details).toContain("`useNavigate()`");
    expect(r.summary).toMatch(/also zq-router 6\.3\.0 -> 7\.1\.0 \(same repository, required by zq-router-dom 7\.1\.0\)/);
  });

  it("is not reported when the project's installed copy is already on the required major, or comes from another repository", async () => {
    const w = domAndCore();
    const same = await run(w, { package: "zq-router-dom", ecosystem: "npm", to_version: "7.1.0" }, { installed: [installed[0], { name: "zq-router", version: "7.0.0", ecosystem: "npm", isDirect: false }], github: "off" });
    expect(same.related_packages).toBeUndefined();
    const w2 = domAndCore();
    w2.routes["https://registry.npmjs.org/zq-router"] = () =>
      Response.json({ name: "zq-router", repository: { url: "git+https://github.com/someone-else/router.git" }, time: { "7.1.0": "2025-06-01T00:00:00Z" }, versions: { "7.1.0": { dist: { tarball: "https://registry.npmjs.org/zq-router/-/zq-router-7.1.0.tgz" } } } });
    const other = await run(w2, { package: "zq-router-dom", ecosystem: "npm", to_version: "7.1.0" }, { installed, github: "off" });
    expect(other.related_packages).toBeUndefined();
  });

  it("axum's case on crates.io: a `^` requirement on a same-repository crate across a 0.x major", async () => {
    const w = world();
    const UA_REPO = "https://github.com/zq/web";
    const crate = (name: string, versions: string[]) =>
      Response.json({ crate: { name, repository: UA_REPO }, versions: versions.map((num, i) => ({ num, created_at: `2025-0${i + 1}-01T00:00:00Z` })) });
    w.routes["https://crates.io/api/v1/crates/zqweb"] = () => crate("zqweb", ["0.6.20", "0.8.9"]);
    w.routes["https://crates.io/api/v1/crates/zqweb-core"] = () => crate("zqweb-core", ["0.3.4", "0.5.5", "0.5.6"]);
    w.routes["https://crates.io/api/v1/crates/zqweb/0.8.9/dependencies"] = () => Response.json({ dependencies: [{ crate_id: "zqweb-core", req: "^0.5.5", kind: "normal", optional: false }, { crate_id: "zqbytes", req: "^1", kind: "normal", optional: false }] });
    const { tgz } = await import("./helpers/a1201-world.js");
    w.routes["https://static.crates.io/crates/zqweb/zqweb-0.8.9.crate"] = () => new Response(new Uint8Array(tgz({ "zqweb-0.8.9/CHANGELOG.md": "# 0.8.0\n\n- **breaking:** removed `Server`\n\n# 0.7.0\n\n- x\n" })));
    w.routes["https://static.crates.io/crates/zqweb-core/zqweb-core-0.5.6.crate"] = () =>
      new Response(new Uint8Array(tgz({ "zqweb-core-0.5.6/CHANGELOG.md": "# 0.5.0\n\n- **breaking:** Replace `#[async_trait]` with return-position `impl Trait`\n\n# 0.4.0\n\n- x\n" })));
    const r = await run(w, { package: "zqweb", ecosystem: "crates.io", from_version: "0.6.20", to_version: "0.8.9" }, {
      installed: [{ name: "zqweb-core", version: "0.3.4", ecosystem: "crates.io", isDirect: false }, { name: "zqbytes", version: "1.2.0", ecosystem: "crates.io", isDirect: false }],
      github: "off",
    });
    expect(r.related_packages?.[0]).toMatchObject({ package: "zqweb-core", from_version: "0.3.4", to_version: "0.5.6" });
    expect(JSON.stringify(r.related_packages[0].changelog.sections)).toMatch(/async_trait/);
  });
});
