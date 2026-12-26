// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F10: a package from a repository composer.json declares, whose locked URLs
 * are on a public code host.
 *
 * composerPrivate called a locked package private when one of its URLs was on a host that is neither
 * Packagist nor a public code host, or lay under a declared repository's own URL. A `composer`
 * repository (Satis, a company server) often serves packages whose files stay on github.com or
 * bitbucket.org. Composer 2.8.12 locked such a package from a declared repository, with Packagist
 * switched off, as the first entry below (its lock, copied); the server called it public and sent its
 * name to OSV.dev. What tells the two apart is in the lock: Composer writes Packagist's
 * `notification-url` into every entry Packagist served (checked with real Composer on psr/log and
 * psr/container the same day), and into none it took from the declared repository.
 */
import { describe, expect, it } from "vitest";
import { composerRepositories, readComposerLock } from "../live/lockfile-parsers-rbphp.js";

const FROM_DECLARED = {
  name: "zq/audit-private",
  version: "1.0.0",
  source: { type: "git", url: "https://github.com/zq-private-example/audit-private.git", reference: "a".repeat(40) },
  dist: { type: "zip", url: `https://api.github.com/repos/zq-private-example/audit-private/zipball/${"a".repeat(40)}`, reference: "a".repeat(40), shasum: "" },
  type: "library",
};
const FROM_PACKAGIST = {
  name: "psr/log",
  version: "3.0.0",
  source: { type: "git", url: "https://github.com/php-fig/log.git", reference: "fe5ea303b0887d5caefd3d431c3e61ad47037001" },
  dist: { type: "zip", url: "https://api.github.com/repos/php-fig/log/zipball/fe5ea303b0887d5caefd3d431c3e61ad47037001", reference: "fe5ea303b0887d5caefd3d431c3e61ad47037001", shasum: "" },
  "notification-url": "https://packagist.org/downloads/",
  type: "library",
};
const privateNames = (repositories: unknown, packages: unknown[] = [FROM_DECLARED, FROM_PACKAGIST]) =>
  readComposerLock({ packages, "packages-dev": [] }, composerRepositories(repositories === undefined ? {} : { repositories })).privateIndex.map((p) => p.name);

describe("a package from a declared repository whose files are on a public code host", () => {
  it.each([
    ["a composer repository, array form", [{ type: "composer", url: "https://repo.zq-private.example" }]],
    ["a composer repository with Packagist switched off", [{ type: "composer", url: "https://repo.zq-private.example" }, { "packagist.org": false }]],
    ["a composer repository, object form", { zq: { type: "composer", url: "https://repo.zq-private.example" }, "packagist.org": false }],
    ["a composer repository limited to some names", [{ type: "composer", url: "https://repo.zq-private.example", only: ["zq/*"] }]],
    ["a local composer repository", [{ type: "composer", url: "file:///srv/zq/repo" }]],
    ["a vcs repository written as an scp address", [{ type: "vcs", url: "git@github.com:zq-private-example/audit-private.git" }]],
    ["a vcs repository written with ssh://", [{ type: "vcs", url: "ssh://git@github.com/zq-private-example/audit-private.git" }]],
    ["a vcs repository written with www.", [{ type: "vcs", url: "https://www.github.com/zq-private-example/audit-private" }]],
    ["a package repository (an inline definition, no URL)", [{ type: "package", package: { name: "zq/audit-private", version: "1.0.0", dist: { type: "zip", url: FROM_DECLARED.dist.url } } }]],
  ])("%s: the package is private, and Packagist's own package is not", (_name, repositories) => {
    expect(privateNames(repositories)).toEqual(["zq/audit-private"]);
  });

  it("the locked URLs on bitbucket.org, and a source-only entry, are private too", () => {
    const bitbucket = { ...FROM_DECLARED, source: { type: "git", url: "https://bitbucket.org/zq-private-example/audit-private.git", reference: "b".repeat(40) }, dist: { type: "zip", url: `https://bitbucket.org/zq-private-example/audit-private/get/${"b".repeat(40)}.zip`, reference: "b".repeat(40), shasum: "" } };
    const sourceOnly = { name: "zq/audit-private", version: "1.0.0", source: FROM_DECLARED.source, type: "library" };
    const repositories = [{ type: "composer", url: "https://repo.zq-private.example" }];
    expect(privateNames(repositories, [bitbucket, FROM_PACKAGIST])).toEqual(["zq/audit-private"]);
    expect(privateNames(repositories, [sourceOnly, FROM_PACKAGIST])).toEqual(["zq/audit-private"]);
  });

  it("with no repository declared, an entry with no notification address is still Packagist's (older locks)", () => {
    expect(privateNames(undefined)).toEqual([]);
    expect(privateNames([])).toEqual([]);
  });

  it("switching Packagist off, or naming Packagist itself, declares no other repository", () => {
    expect(privateNames([{ "packagist.org": false }])).toEqual([]);
    expect(privateNames({ "packagist.org": false })).toEqual([]);
    expect(privateNames([{ type: "composer", url: "https://repo.packagist.org" }])).toEqual([]);
  });

  it("what was private before is private for the same reason", () => {
    const satis = { name: "zq/on-satis", version: "2.0.0", dist: { type: "zip", url: "https://repo.zq-private.example/dist/zq/on-satis/2.0.0.zip" } };
    const read = readComposerLock({ packages: [satis, FROM_PACKAGIST], "packages-dev": [] }, composerRepositories({ repositories: [{ type: "composer", url: "https://repo.zq-private.example" }] }));
    expect(read.privateIndex.map((p) => [p.name, p.registry])).toEqual([["zq/on-satis", expect.stringContaining("repo.zq-private.example")]]);
  });
});
