// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1: the reproduction, kept as the first test. Written against the API the
 * 6.6.0 line and the fix share (analyzeUpgradeImpact with an injected fetch), with GitHub allowed in
 * both spellings of the context (6.6.0's `githubChangelog: true`, 6.7.0's `github: "token"`), so it
 * fails on behaviour, not on a missing module, before the fix (measured on integrate/a1201, c08dbe4:
 * 4 of 4 failed) and passes after.
 *
 * Each case is one of Track E's misses (2026-12-01), shrunk to its cause:
 * 1. zod: a crossed major's notes sit on release page 2 behind interleaved older-line releases;
 * 2. SQLAlchemy: the sdist ships its migration guide below doc/, and only root files were read;
 * 3. react-router-dom: the break is in a same-repository dependency's changelog;
 * 4. a monorepo package whose changelog is a file in its repository directory, not a release.
 */

import { afterEach, describe, expect, it } from "vitest";
import { analyzeUpgradeImpact, type InstalledDep, type UpgradeImpactParams } from "../tools/upgrade-impact.js";
import { createUpgradeNet } from "../live/upgrade-sources.js";
import { npmPackage, release, tgz, world, type World } from "./helpers/a1201-world.js";

afterEach(async () => {
  // 6.7.0 keeps GitHub facts in the process; 6.6.0 has no such module, so the reset is optional.
  const client = await import("../live/github-client.js").catch(() => null);
  client?.resetGithubMemory?.();
  client?.resetGithubShared?.();
  const releases = (await import("../live/github-releases.js")) as Record<string, unknown>;
  if (typeof releases.resetReleasePages === "function") (releases.resetReleasePages as () => void)();
});

function run(w: World, params: UpgradeImpactParams, installed: InstalledDep[] = []) {
  const ctx = { net: createUpgradeNet(null, w.fetch), projectRoot: null, installed, offline: false, githubChangelog: true, github: "token" };
  return analyzeUpgradeImpact(params, ctx as Parameters<typeof analyzeUpgradeImpact>[1]) as Promise<Record<string, any>>;
}

describe("Track E's misses, shrunk to their causes", () => {
  it("1. interleaved release lines: the crossed major's pre-release notes on page 2 are read", async () => {
    const w = world();
    npmPackage(w, "zqzod", {
      repository: { url: "git+https://github.com/zq/zqzod.git" },
      versions: { "3.25.76": { date: "2025-07-08T00:00:00Z" }, "4.0.0-beta.1": { date: "2025-04-10T00:00:00Z" }, "4.1.0": { date: "2025-08-01T00:00:00Z" } },
    });
    const page1 = [release("v4.1.0", "2025-08-01", "- `z.thing()` added"), release("v3.25.76", "2025-07-08", "- fix"), ...Array.from({ length: 98 }, (_, i) => release(`v3.25.${70 - i}`, "2025-06-01", "- fix"))];
    w.routes["https://api.github.com/repos/zq/zqzod/releases?per_page=100&page=1"] = () => Response.json(page1);
    w.routes["https://api.github.com/repos/zq/zqzod/releases?per_page=100&page=2"] = () => Response.json([release("v4.0.0-beta", "2025-04-10", "### Breaking changes\n- drops `.errors`")]);
    const r = await run(w, { package: "zqzod", ecosystem: "npm", from_version: "3.25.76", to_version: "4.1.0" });
    expect(JSON.stringify(r.changelog?.sections ?? [])).toMatch(/drops `\.errors`/);
  });

  it("2. a migration guide below the archive's documentation folder is read", async () => {
    const w = world();
    const sdist = "https://files.pythonhosted.org/packages/zq/zqsql-2.0.5.tar.gz";
    w.routes["https://pypi.org/pypi/zqsql/json"] = () =>
      Response.json({
        info: { name: "zqsql", project_urls: {} },
        releases: {
          "1.3.24": [{ packagetype: "sdist", url: "https://files.pythonhosted.org/packages/zq/zqsql-1.3.24.tar.gz", upload_time_iso_8601: "2021-01-01T00:00:00Z" }],
          "2.0.5": [{ packagetype: "sdist", url: sdist, upload_time_iso_8601: "2024-01-01T00:00:00Z" }],
        },
      });
    w.routes[sdist] = () => new Response(new Uint8Array(tgz({ "zqsql-2.0.5/doc/build/changelog/migration_20.rst": "Migration to 2.0\n================\n\nexecute() method more strict\n----------------------------\n\nPlain strings are no longer accepted; use text().\n" })));
    const r = await run(w, { package: "zqsql", ecosystem: "PyPI", from_version: "1.3.24", to_version: "2.0.5" });
    expect(JSON.stringify(r.migration_guides ?? [])).toMatch(/Plain strings are no longer accepted/);
    expect(r.summary).not.toMatch(/no changelog in the package archive/);
  });

  it("3. a break written under a same-repository dependency's name is reported", async () => {
    const w = world();
    const repository = { url: "git+https://github.com/zq/router.git" };
    npmPackage(w, "zq-router-dom", { repository, versions: { "6.3.0": { date: "2025-01-01T00:00:00Z", deps: { "zq-router": "6.3.0" } }, "7.1.0": { date: "2025-06-01T00:00:00Z", deps: { "zq-router": "7.1.0" } } } });
    npmPackage(w, "zq-router", {
      repository,
      versions: { "6.3.0": { date: "2025-01-01T00:00:00Z" }, "7.1.0": { date: "2025-06-01T00:00:00Z", files: { "package/CHANGELOG.md": "## 7.0.0\n\n### Major Changes\n\n- `useNavigate()` now returns a promise\n" } } },
    });
    const installed: InstalledDep[] = [{ name: "zq-router-dom", version: "6.3.0", ecosystem: "npm", isDirect: true }, { name: "zq-router", version: "6.3.0", ecosystem: "npm", isDirect: false }];
    const r = await run(w, { package: "zq-router-dom", ecosystem: "npm", to_version: "7.1.0" }, installed);
    expect(JSON.stringify(r.related_packages ?? [])).toMatch(/useNavigate\(\)` now returns a promise/);
  });

  it("4. a monorepo package's changelog file in its repository directory is read at the release", async () => {
    const w = world();
    const sha = "c".repeat(40);
    npmPackage(w, "zqmono", {
      repository: { url: "git+https://github.com/zq/mono.git", directory: "packages/zqmono" },
      versions: { "1.4.0": { date: "2025-01-01T00:00:00Z" }, "1.5.0": { date: "2025-02-01T00:00:00Z", gitHead: sha } },
    });
    w.routes[`https://api.github.com/repos/zq/mono/git/trees/${sha}?recursive=1`] = () => Response.json({ tree: [{ path: "packages/zqmono/CHANGELOG.md", type: "blob" }] });
    w.routes[`https://raw.githubusercontent.com/zq/mono/${sha}/packages/zqmono/CHANGELOG.md`] = () => new Response("## 1.5.0\n\n- removed `legacy()`\n\n## 1.4.0\n\n- x\n");
    w.routes["https://api.github.com/repos/zq/mono/releases?per_page=100&page=1"] = () => Response.json([]);
    const r = await run(w, { package: "zqmono", ecosystem: "npm", from_version: "1.4.0", to_version: "1.5.0" });
    expect(r.changelog).toMatchObject({ found: true, covers_range: true });
    expect(JSON.stringify(r.changelog.sections)).toMatch(/removed `legacy\(\)`/);
  });
});
