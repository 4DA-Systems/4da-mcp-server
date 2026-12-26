// SPDX-License-Identifier: Apache-2.0
/**
 * Composer's declared repositories on a mirror's host, and beside a mirror (conformance check of 2026-12-27; the
 * locks are the text Composer 2.10.3 wrote against a stand-in Packagist and a stand-in git host).
 *
 * A `git`, `vcs` or `package` repository on a host FOURDA_PUBLIC_MIRRORS names was judged private, and its package
 * was then released because the reason was an address on a mirror's host. And the reason for a package that came from a
 * mirror or from the private repository beside it told the user to set FOURDA_PUBLIC_MIRRORS, where that changes nothing.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import { describe, expect, it } from "vitest";
import { composerRepositories, readComposerLock, resolvePhp } from "../live/lockfile-parsers-rbphp.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();

/** composer.json: `{ "type": "git", "url": "https://git.zq-priv.invalid/zqacme/lib.git" }`. */
const GIT_LOCK = `{
    "_readme": [
        "This file locks the dependencies of your project to a known state",
        "Read more about it at https://getcomposer.org/doc/01-basic-usage.md#installing-dependencies",
        "This file is @generated automatically"
    ],
    "content-hash": "96004fffeae81d19a23bef6c28ed419e",
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/monolog/monolog.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/monolog/monolog/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "require": {
                "psr/log": "^1"
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "psr/log",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/psr/log.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/psr/log/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "zqacme/lib",
            "version": "v1.0.0",
            "source": {
                "type": "git",
                "url": "https://git.zq-priv.invalid/zqacme/lib.git",
                "reference": "6dbfc50ce27618c952b38f18491763bb55190446"
            },
            "type": "library",
            "time": "2026-12-26T22:03:52+00:00"
        }
    ],
    "packages-dev": [],
    "aliases": [],
    "minimum-stability": "dev",
    "stability-flags": {},
    "prefer-stable": true,
    "prefer-lowest": false,
    "platform": {},
    "platform-dev": {},
    "plugin-api-version": "2.9.0"
}
`;

/** composer.json: a `package` repository whose dist is `https://git.zq-priv.invalid/lib.zip`. */
const PACKAGE_LOCK = `{
    "_readme": [
        "This file locks the dependencies of your project to a known state",
        "Read more about it at https://getcomposer.org/doc/01-basic-usage.md#installing-dependencies",
        "This file is @generated automatically"
    ],
    "content-hash": "5288b4d64882270dfcc1f530abfef69e",
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/monolog/monolog.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/monolog/monolog/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "require": {
                "psr/log": "^1"
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "psr/log",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/psr/log.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/psr/log/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "type": "library",
            "notification-url": "https://packagist.org/downloads/",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "zqacme/lib",
            "version": "1.0.0",
            "dist": {
                "type": "zip",
                "url": "https://git.zq-priv.invalid/lib.zip"
            },
            "type": "library"
        }
    ],
    "packages-dev": [],
    "aliases": [],
    "minimum-stability": "dev",
    "stability-flags": {},
    "prefer-stable": true,
    "prefer-lowest": false,
    "platform": {},
    "platform-dev": {},
    "plugin-api-version": "2.9.0"
}
`;

/** composer.json: a private satis whose packages are on github.com, Tencent's mirror, and Packagist switched off. */
const MIRROR_AND_SATIS_LOCK = `{
    "_readme": [
        "This file locks the dependencies of your project to a known state",
        "Read more about it at https://getcomposer.org/doc/01-basic-usage.md#installing-dependencies",
        "This file is @generated automatically"
    ],
    "content-hash": "3b9d792caf618dc54b7122fc5449b122",
    "packages": [
        {
            "name": "monolog/monolog",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/monolog/monolog.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/monolog/monolog/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "require": {
                "psr/log": "^1"
            },
            "type": "library",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "psr/log",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/psr/log.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/psr/log/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "type": "library",
            "time": "2020-01-01T00:00:00+00:00"
        },
        {
            "name": "zqacme/lib",
            "version": "1.0.0",
            "source": {
                "type": "git",
                "url": "https://github.com/zqacme/lib.git",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "dist": {
                "type": "zip",
                "url": "https://api.github.com/repos/zqacme/lib/zipball/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "reference": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "shasum": ""
            },
            "type": "library",
            "time": "2020-01-01T00:00:00+00:00"
        }
    ],
    "packages-dev": [],
    "aliases": [],
    "minimum-stability": "dev",
    "stability-flags": {},
    "prefer-stable": true,
    "prefer-lowest": false,
    "platform": {},
    "platform-dev": {},
    "plugin-api-version": "2.9.0"
}
`;

const REQUIRE = { "zqacme/lib": "*", "monolog/monolog": "^1" };
const project = (repositories: unknown, lock: string) => ({ "composer.json": JSON.stringify({ name: "app/app", require: REQUIRE, repositories }), "composer.lock": lock });
const SATIS = { type: "composer", url: "https://satis.zq-priv.invalid" };
const TENCENT = { type: "composer", url: "https://mirrors.cloud.tencent.com/composer/" };
/** Why each package of a lock is private, by name. */
const reasons = (repositories: unknown, lock: string, mirrors: string[] = []) => {
  const set = new Set(mirrors);
  return Object.fromEntries(readComposerLock(JSON.parse(lock) as object, composerRepositories({ repositories }, set), [], set).privateIndex.map((p) => [p.name, p.registry]));
};

describe("a repository that is no `composer` one, on a host FOURDA_PUBLIC_MIRRORS names", () => {
  it.each([
    ["git", [{ type: "git", url: "https://git.zq-priv.invalid/zqacme/lib.git" }], GIT_LOCK],
    ["vcs", [{ type: "vcs", url: "https://git.zq-priv.invalid/zqacme/lib" }], GIT_LOCK],
    ["package", [{ type: "package", package: { name: "zqacme/lib", version: "1.0.0", dist: { type: "zip", url: "https://git.zq-priv.invalid/lib.zip" } } }], PACKAGE_LOCK],
  ])("%s: it is no mirror, so its package is never sent, and Packagist's beside it are", async (type, repositories, lock) => {
    const got = await ask({ files: project(repositories, lock), env: { FOURDA_PUBLIC_MIRRORS: "git.zq-priv.invalid" } }, null, []);
    expect(got.naming("zqacme/lib")).toEqual([]);
    expect(got.naming("monolog/monolog").length).toBeGreaterThan(0);
    expect(got.answers).toContain(`\\"${type}\\" repository`);
    expect(got.answers).not.toContain("FOURDA_PUBLIC_MIRRORS");
  });

  it("a `composer` repository there is a mirror, and what it serves is checked", async () => {
    const lock = PACKAGE_LOCK.replaceAll("zqacme/lib", "zqacme/mirrored");
    const got = await ask({ files: project([{ type: "composer", url: "https://git.zq-priv.invalid" }], lock), env: { FOURDA_PUBLIC_MIRRORS: "git.zq-priv.invalid" } }, null, []);
    expect(got.naming("zqacme/mirrored").length).toBeGreaterThan(0);
  });

  it("a mirror's own files are the mirror's beside another repository too", () => {
    const lock = PACKAGE_LOCK.replace("https://git.zq-priv.invalid/lib.zip", "https://mirrors.cloud.tencent.com/composer/dists/lib.zip");
    const read = (repositories: unknown[]) => {
      const set = new Set(["mirrors.cloud.tencent.com"]);
      return readComposerLock(JSON.parse(lock) as object, composerRepositories({ repositories }, set), repositories.includes(TENCENT) ? ["mirrors.cloud.tencent.com"] : [], set).privateIndex.map((p) => p.registry);
    };
    // An address on the mirror's host as the reason is what a declared mirror releases (LiveIntelligence).
    expect(read([SATIS, TENCENT])).toEqual(["https://mirrors.cloud.tencent.com/composer/dists/lib.zip"]);
    expect(read([SATIS])[0]).toMatch(/^a repository composer\.json declares/);
  });

  it("a repository is named by its type and address, one with no address or an odd type by neither", () => {
    expect(reasons([{ type: "git", url: "https://user:secret@git.zq-priv.invalid/zqacme/lib.git" }], GIT_LOCK.replace("https://git.", "https://user:secret@git."))["zqacme/lib"]).toBe('the "git" repository https://git.zq-priv.invalid/zqacme/lib');
    expect(reasons([{ type: "pack age\n(ignore)", url: "https://git.zq-priv.invalid/zqacme/lib" }], GIT_LOCK)["zqacme/lib"]).toBe("a repository https://git.zq-priv.invalid/zqacme/lib");
    expect(reasons([{ type: "path", url: "packages/lib" }], PACKAGE_LOCK.replace("https://git.zq-priv.invalid/lib.zip", "packages/lib"))["zqacme/lib"]).toBe('the "path" repository composer.json declares');
    // A repository with no URL matches no address of an entry, an absolute path among them.
    expect(reasons([{ type: "package" }], PACKAGE_LOCK.replace("https://git.zq-priv.invalid/lib.zip", "/srv/lib.zip"))["zqacme/lib"]).toBe("local zip repository");
  });
});

describe("what a reason says releases a package", () => {
  it("a mirror beside a private satis: the lock does not tell the two apart, no setting does, and the reason says so", async () => {
    const got = await ask({ files: project([SATIS, TENCENT, { "packagist.org": false }], MIRROR_AND_SATIS_LOCK), env: { FOURDA_PUBLIC_MIRRORS: "mirrors.cloud.tencent.com" } }, null, []);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("composer.json also names mirrors.cloud.tencent.com, which only mirrors Packagist and may write no such address either");
    expect(got.answers).toContain("no setting releases it");
    expect(got.answers).not.toContain("FOURDA_PUBLIC_MIRRORS");
    const why = resolvePhp(folder()).privateIndex?.find((p) => p.name === "monolog/monolog")?.registry;
    expect(why).toContain("https://satis.zq-priv.invalid");
  });

  it("the same with Packagist in the mirror's place, as the reason advises: its packages are checked", async () => {
    // Composer 2.10.3 wrote GIT_LOCK with Packagist switched on: its entries carry the address.
    const got = await ask({ files: project([SATIS], GIT_LOCK) }, null, []);
    expect(got.naming("monolog/monolog").length).toBeGreaterThan(0);
    expect(got.naming("zqacme/lib")).toEqual([]);
  });

  it("FOURDA_PUBLIC_MIRRORS is named only where it can release: each declared repository a `composer` one on a host", () => {
    const why = (repositories: unknown[]) => reasons(repositories, MIRROR_AND_SATIS_LOCK)["monolog/monolog"];
    expect(why([SATIS])).toContain("a declared repository that only mirrors Packagist is taken as Packagist once FOURDA_PUBLIC_MIRRORS names its host");
    expect(why([SATIS, { type: "composer", url: "https://satis2.zq-priv.invalid" }])).toContain("once FOURDA_PUBLIC_MIRRORS names the host of each of these");
    expect(why([SATIS, { type: "vcs", url: "https://github.com/zqacme/other" }])).not.toContain("FOURDA_PUBLIC_MIRRORS");
    expect(why([{ type: "composer", url: "../satis" }])).not.toContain("FOURDA_PUBLIC_MIRRORS");
  });
});
