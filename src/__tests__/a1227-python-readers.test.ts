// SPDX-License-Identifier: Apache-2.0
/**
 * pipenv's and PDM's sources, read as the tools read them (conformance check of 2026-12-27). Each lockfile below is the
 * text the tool named beside it wrote, run against a stand-in index that logged which host each package came from.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { resolvePython } from "../live/lockfile-parsers-pygo.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();
const PIPFILE = (sources: string, packages: string) => `${sources}[packages]\n${packages}\n\n[dev-packages]\n`;
const PYPI = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n';
const CORP = '[[source]]\nname = "zq"\nurl = "https://pypi.zq-priv.invalid/simple"\nverify_ssl = true\n\n';

/** pipenv 2021.5.29: zq-lib is pinned to the private source; zq-dep, which it requires, was found there too (pypi.org answered 404). */
const OLD_LOCK = `{
    "_meta": {
        "hash": {
            "sha256": "0bcd91d491a6020d65285fd2bfb39670b85a09de1c7861f91de9ef6d6c794d6e"
        },
        "pipfile-spec": 6,
        "requires": {},
        "sources": [
            {
                "name": "pypi",
                "url": "https://pypi.org/simple",
                "verify_ssl": true
            },
            {
                "name": "zq",
                "url": "https://pypi.zq-priv.invalid/simple",
                "verify_ssl": true
            }
        ]
    },
    "default": {
        "idna": {
            "hashes": [
                "sha256:267664d86a8f77093095a334ba2bea0e0800816c8de1b4d19a0a2997012b93db"
            ],
            "version": "==1.0.0"
        },
        "requests": {
            "hashes": [
                "sha256:790bcddcf2dacecce0f8a2f9a1d62747869d96e1cc41cf8c2d7f582efeb4e953"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        },
        "zq-dep": {
            "hashes": [
                "sha256:d9f7ff1a7e16836e0a869f72dae43107f69f32b3183eeacbbf77dbaca6477a44"
            ],
            "version": "==1.0.0"
        },
        "zq-lib": {
            "hashes": [
                "sha256:2294fa4853bb6b9ba87a3487d390003ffb7a3ce2548b6d2a5fc6ca87bdc6fe36"
            ],
            "index": "zq",
            "version": "==1.0.0"
        }
    },
    "develop": {}
}
`;

/** pipenv 2026.17.4 with PIPENV_PYPI_MIRROR set: every package came from the mirror, and the lock says pypi.org. */
const MIRROR_LOCK = `{
    "_meta": {
        "hash": {
            "sha256": "bf007cb5fabbd66fb7760258a7a98527afb197a2ba3ed87f81eff366445609a8"
        },
        "pipfile-spec": 6,
        "requires": {},
        "sources": [
            {
                "name": "pypi",
                "url": "https://pypi.org/simple",
                "verify_ssl": true
            }
        ]
    },
    "default": {
        "idna": {
            "hashes": [
                "sha256:267664d86a8f77093095a334ba2bea0e0800816c8de1b4d19a0a2997012b93db"
            ],
            "version": "==1.0.0"
        },
        "requests": {
            "hashes": [
                "sha256:790bcddcf2dacecce0f8a2f9a1d62747869d96e1cc41cf8c2d7f582efeb4e953"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        },
        "zq-lib": {
            "hashes": [
                "sha256:72d02e510b5c2a31d823607fadd136d352709c1168e47cca15ee04a84d506dfe"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        }
    },
    "develop": {}
}
`;

/** pipenv 2026.17.4, the one source pypi.org. */
const PUBLIC_LOCK = `{
    "_meta": {
        "hash": {
            "sha256": "8b8dfe383cda8e22d95623518c911b7d5cf28acb8fccd4b7d8dc67fce444b6d3"
        },
        "pipfile-spec": 6,
        "requires": {},
        "sources": [
            {
                "name": "pypi",
                "url": "https://pypi.org/simple",
                "verify_ssl": true
            }
        ]
    },
    "default": {
        "idna": {
            "hashes": [
                "sha256:267664d86a8f77093095a334ba2bea0e0800816c8de1b4d19a0a2997012b93db"
            ],
            "version": "==1.0.0"
        },
        "requests": {
            "hashes": [
                "sha256:790bcddcf2dacecce0f8a2f9a1d62747869d96e1cc41cf8c2d7f582efeb4e953"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        }
    },
    "develop": {}
}
`;

describe("a Pipfile.lock entry with no `index`", () => {
  const files = { Pipfile: PIPFILE(PYPI + CORP, 'requests = "==1.0.0"\nzq-lib = {version = "==1.0.0", index = "zq"}'), "Pipfile.lock": OLD_LOCK };

  it("beside a second source that is not public: it may have come from there, so it is never sent, and the reason says what the lock does not", async () => {
    const got = await ask({ files }, "PyPI", ["zq-dep", "zq-lib", "idna"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("Pipfile.lock does not say which index it came from, and one of the sources it lists is https://pypi.zq-priv.invalid/simple");
    expect(got.answers).toContain("Pipfile.lock installs it from https://pypi.zq-priv.invalid/simple, not the public registry");
  });

  it("the source declared a mirror of pypi.org: checked", async () => {
    const got = await ask({ files, env: { FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" } }, "PyPI", ["idna"]);
    expect(got.naming("idna").length).toBeGreaterThan(0);
  });

  it("a third source that no mirror covers: the declared mirror does not release the entry", async () => {
    const lock = OLD_LOCK.replace('"verify_ssl": true\n            }\n        ]', '"verify_ssl": true\n            },\n            { "name": "zq2", "url": "https://pypi2.zq-priv.invalid/simple", "verify_ssl": true }\n        ]');
    expect(lock).toContain("pypi2.zq-priv.invalid");
    const got = await ask({ files: { ...files, "Pipfile.lock": lock }, env: { FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" } }, "PyPI", ["zq-dep"]);
    expect(got.naming("zq-dep")).toEqual([]);
    expect(got.answers).toContain("https://pypi2.zq-priv.invalid/simple");
  });

  it("an `index` the lock does not list says no more than none", async () => {
    const got = await ask({ files: { ...files, "Pipfile.lock": OLD_LOCK.replace('"version": "==1.0.0"\n        },\n        "zq-lib"', '"index": "gone",\n            "version": "==1.0.0"\n        },\n        "zq-lib"') } }, "PyPI", ["zq-dep"]);
    expect(got.naming("zq-dep")).toEqual([]);
  });

  it("a source with no name is one of them", async () => {
    const got = await ask({ files: { ...files, "Pipfile.lock": OLD_LOCK.replace('                "name": "zq",\n', "") } }, "PyPI", ["zq-dep"]);
    expect(got.naming("zq-dep")).toEqual([]);
  });

  it.each([
    ["pypi.org the only source", PUBLIC_LOCK],
    ["a public wheel index the second one", OLD_LOCK.replace("https://pypi.zq-priv.invalid/simple", "https://download.pytorch.org/whl/cpu")],
  ])("%s: it is pypi.org's, and looked up", async (_name, lock) => {
    const got = await ask({ files: { Pipfile: PIPFILE(PYPI, 'requests = "==1.0.0"'), "Pipfile.lock": lock } }, "PyPI", ["idna"]);
    expect(got.naming("idna").length).toBeGreaterThan(0);
  });

  it("the first source private: the package is that one's, as pipenv takes it, and the reason says so", async () => {
    const lock = PUBLIC_LOCK.replace("https://pypi.org/simple", "https://pypi.zq-priv.invalid/simple");
    const got = await ask({ files: { Pipfile: PIPFILE(CORP, 'requests = "==1.0.0"'), "Pipfile.lock": lock } }, "PyPI", ["idna"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("Pipfile.lock installs it from https://pypi.zq-priv.invalid/simple, not the public registry");
    expect(got.answers).not.toContain("does not say which index");
  });
});

describe("PIPENV_PYPI_MIRROR beside a Pipfile.lock", () => {
  const files = { Pipfile: PIPFILE(PYPI, 'zq-lib = "==1.0.0"\nrequests = "==1.0.0"'), "Pipfile.lock": MIRROR_LOCK };

  it("pipenv takes every package from it, one not in the lock yet too: nothing is sent, and the reason names the variable and the host only", async () => {
    const got = await ask({ files, env: { PIPENV_PYPI_MIRROR: "https://zquser:zqsecret@pypi.zq-priv.invalid/zqtoken/simple" } }, "PyPI", ["zq-lib", "idna", "zq-not-yet"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("pipenv installs from https://pypi.zq-priv.invalid in place of pypi.org (PIPENV_PYPI_MIRROR");
    expect(got.answers).not.toMatch(/zqsecret|zqtoken|zquser/);
  });

  it.each([
    ["not set", {}],
    ["set to pypi.org", { PIPENV_PYPI_MIRROR: "https://pypi.org/simple" }],
    ["on a host FOURDA_PUBLIC_MIRRORS names", { PIPENV_PYPI_MIRROR: "https://pypi.zq-priv.invalid/simple", FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" }],
  ])("%s: looked up as before", async (_name, env) => {
    const got = await ask({ files, env: env as Record<string, string> }, "PyPI", ["idna"]);
    expect(got.naming("idna").length).toBeGreaterThan(0);
  });

  it("a value that is no URL is not known, so private", async () => {
    const got = await ask({ files, env: { PIPENV_PYPI_MIRROR: "zq mirror" } }, "PyPI", ["idna"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).not.toContain("zq mirror");
  });

  it("a lock with no pypi.org source never uses it: the package keeps its own reason", async () => {
    const lock = PUBLIC_LOCK.replace("https://pypi.org/simple", "https://pypi2.zq-priv.invalid/simple");
    const got = await ask({ files: { Pipfile: PIPFILE(CORP, 'requests = "==1.0.0"'), "Pipfile.lock": lock }, env: { PIPENV_PYPI_MIRROR: "https://pypi.zq-priv.invalid/simple" } }, "PyPI", ["idna"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("Pipfile.lock installs it from https://pypi2.zq-priv.invalid/simple");
    expect(got.answers).not.toContain("PIPENV_PYPI_MIRROR");
  });

  it("beside a second private source, a package not in the lock yet would come from the mirror: withheld", async () => {
    const got = await ask({ files: { ...files, "Pipfile.lock": OLD_LOCK }, env: { PIPENV_PYPI_MIRROR: "https://pypi2.zq-priv.invalid/simple" } }, "PyPI", ["zq-not-yet"]);
    expect(got.sent).toEqual([]);
  });

  it("each package of the lock is recorded with where it comes from, and so is the lock", async () => {
    await ask({ files, env: { PIPENV_PYPI_MIRROR: "https://pypi.zq-priv.invalid/simple" } }, null, []);
    const read = resolvePython(folder());
    expect(read.privateIndex?.map((p) => [p.name, p.registry, p.wide])).toEqual(["idna", "requests", "zq-lib"].map((n) => [n, "https://pypi.zq-priv.invalid", "PIPENV_PYPI_MIRROR"]));
    expect(read.registryWide).toEqual([{ file: path.join(folder(), "Pipfile.lock"), registry: "https://pypi.zq-priv.invalid", setting: "PIPENV_PYPI_MIRROR" }]);
  });
});
