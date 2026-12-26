// SPDX-License-Identifier: Apache-2.0
/**
 * Round 39: places where the hook was DEFAULT ALLOW for something it does not know (an independent
 * blind check, review-hook34), and the closures of the default-allow audit (Part B).
 * A1: a requirement array under a [tool] table the hook does not read went ahead unjudged
 *     ([tool.scikit-build] build.requires, which pip installs): any [tool] namespace is now read
 *     (PY_RESOLVER_TOOLS), inert (PY_INERT_TOOLS) or held; the other top-level tables likewise.
 * A2: a Write at a drive-relative path on another drive (`Q:.npmrc`) was compared against an empty
 *     file: a Write whose file the hook cannot tell for certain, or cannot read, is held as not read.
 * A3: no environment-variable table of an environment manager is inert.
 * A4: the go line is compared in the go command's own order (go/version.Compare).
 * A5: a changed Cargo [replace] key judges the crate's entries again.
 * A6: Poetry's group `optional` and .cargo/config.toml's `net.retry` are inert.
 * Part B: lifecycle scripts, devEngines.runtime, packageExtensions and workspaces keys, Cargo's
 *     top-level keys and build script, uv source and Poetry entry keys, pnpm catalogs, go trailers.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { goVersionPairs, hookOrder } from "../../bench/hook-diff/go-order.mjs";
import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const mod = hook as unknown as Record<string, unknown>;

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

const AVOID_IDNA = { ecosystem: "PyPI", package: "idna", version: "2.5", verdict: "avoid", reason: "test avoid" };
const SKB = '[build-system]\nrequires = ["scikit-build-core==0.10.7"]\nbuild-backend = "scikit_build_core.build"\n\n[project]\nname = "demo"\nversion = "0.1.0"\n';
const NOT_READ_TOOL = (table: string) => `under pyproject.toml's [${table}] table, which this hook does not read`;

describe("A1: a [tool] table the hook does not read is held, by default deny", () => {
  it.each([
    ["build.requires (the reviewer's proof file)", '\n[tool.scikit-build]\nbuild.requires = ["idna==2.5"]\n'],
    ["[tool.scikit-build.build] requires", '\n[tool.scikit-build.build]\nrequires = ["idna==2.5"]\n'],
    ["[[tool.scikit-build.overrides]]", '\n[[tool.scikit-build.overrides]]\nif.python-version = ">=3.9"\nbuild.requires = ["idna==2.5"]\n'],
    ["an inline table at the top", 'tool = { scikit-build = { build = { requires = ["idna==2.5"] } } }\n'],
    ["a quoted namespace", '\n[tool."scikit-build"]\nbuild.requires = ["six==1.10.0"]\n'],
  ])("%s: denied, saying the hook does not read the table and the user can make the edit", (_label, add) => {
    s.ledger([AVOID_IDNA]);
    const f = s.file("pyproject.toml", SKB);
    const after = add.startsWith("tool =") ? `${add}\n${SKB}` : `${SKB}${add}`;
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(NOT_READ_TOOL("tool.scikit-build"));
    expect(r.text).toContain("The user can make this edit themselves");
  });
  it("the same with CRLF line ends, and as an Edit that adds the key", () => {
    const f = s.file("pyproject.toml", SKB);
    expect(s.write(f, `${SKB}\n[tool.scikit-build]\nbuild.requires = ["idna==2.5"]\n`.replace(/\n/g, "\r\n")).decision).toBe("deny");
    const r = s.edit(f, 'version = "0.1.0"\n', 'version = "0.1.0"\n\n[tool.scikit-build]\nbuild.requires = ["idna==2.5"]\n');
    expect(r.decision, r.text).toBe("deny");
  });
  it("a key removed from such a table is held too; one left as it was holds nothing", () => {
    s.ledger([{ ecosystem: "PyPI", package: "six", version: "1.17.0", verdict: "proceed" }]);
    const before = `${SKB}dependencies = ["six==1.16.0"]\n\n[tool.scikit-build]\nwheel.packages = ["src/demo"]\n`;
    const f = s.file("pyproject.toml", before);
    const removed = s.write(f, before.replace('wheel.packages = ["src/demo"]\n', ""));
    expect(removed.decision).toBe("deny");
    expect(removed.text).toContain("removes or changes");
    expect(s.write(f, before.replace("six==1.16.0", "six==1.17.0")).decision).toBe("allow");
  });
  // About 125 runs of the hook, each with a worker since round 44.
  it("each namespace on PY_INERT_TOOLS takes a new key; a key on PY_INERT_TOOL_RUN_KEYS under it is held", { timeout: 120_000 }, () => {
    const f = s.file("pyproject.toml", SKB);
    for (const tool of mod.PY_INERT_TOOLS as string[]) {
      const r = s.write(f, `${SKB}\n[tool.${JSON.stringify(tool)}]\nzq-setting = ["idna==2.5"]\n`);
      expect(r.decision, `${tool}: ${r.text}`).toBe("allow");
    }
    for (const [tool, key] of [["pylint", "init-hook"], ["commitizen", "pre_bump_hooks"], ["bumpversion", "setup_hooks"], ["setuptools_scm", "git_describe_command"]]) {
      const r = s.write(f, `${SKB}\n[tool.${tool}.main]\n${key} = "pip install idna==2.5"\n`);
      expect(r.decision, `${tool}.${key}`).toBe("deny");
      expect(r.text).toContain("a command or code this edit adds or changes");
    }
  });
  it("PY_INERT_TOOLS holds no environment manager, task runner, wheel builder or unread build backend", () => {
    const inert = mod.PY_INERT_TOOLS as string[];
    for (const t of ["tox", "nox", "poe", "cibuildwheel", "maturin", "scikit-build", "meson-python", "hatch", "uv", "poetry", "pdm", "pixi", "rye", "setuptools"]) expect(inert, t).not.toContain(t);
    expect(Object.isFrozen(inert)).toBe(true);
    expect(Object.isFrozen(mod.PY_RESOLVER_TOOLS)).toBe(true);
    expect(Object.isFrozen(mod.PY_INERT_TOOL_RUN_KEYS)).toBe(true);
    for (const t of mod.PY_RESOLVER_TOOLS as string[]) expect(inert).not.toContain(t);
  });
  it.each([
    ["a top-level table no tool documents", '\n[zq-table]\nrequires = ["idna==2.5"]\n', "[zq-table] table"],
    ["a [project] key PEP 621 does not define", 'zq-requires = ["idna==2.5"]\n', "[project] table"],
    ["a dotted key under optional-dependencies", '\n[project.optional-dependencies]\ndev.extra = ["idna==2.5"]\n', "[project.optional-dependencies] table"],
    ["build-system backend-path (an in-tree backend)", null, "[build-system] table"],
  ])("%s: held", (_label, add, says) => {
    const f = s.file("pyproject.toml", SKB);
    const after = add === null ? SKB.replace('build-backend = "scikit_build_core.build"\n', 'build-backend = "backend"\nbackend-path = ["_build"]\n') : `${SKB}${add}`;
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(says);
  });
  it("a build backend changed in an existing table is held; project metadata goes ahead", () => {
    const f = s.file("pyproject.toml", SKB);
    // Round 41 (F1): a build backend changed in an existing [build-system] table is held (another
    // backend reads other tables and files for the requirements; a1125-w2-hook-round41).
    expect(s.write(f, SKB.replace('"scikit_build_core.build"', '"scikit_build_core.setuptools.build_meta"')).decision).toBe("deny");
    expect(s.write(f, `${SKB}description = "x"\nkeywords = ["a"]\n\n[project.urls]\nHome = "https://example.com"\n`).decision).toBe("allow");
  });
  it("rye and pixi: their dependency arrays are judged as before; their other keys are held", () => {
    s.ledger([{ ecosystem: "PyPI", package: "six", version: "1.16.0", verdict: "proceed" }]);
    const f = s.file("pyproject.toml", SKB);
    expect(s.write(f, `${SKB}\n[tool.rye]\ndev-dependencies = ["six==1.16.0"]\n`).decision).toBe("allow");
    expect(s.write(f, `${SKB}\n[tool.pixi.pypi-dependencies]\nsix = "==1.16.0"\n`).decision).toBe("allow");
    expect(s.write(f, `${SKB}\n[tool.pixi.pypi-dependencies]\nsix = { version = "==1.16.0", extras = ["x"] }\n`).decision).toBe("allow");
    for (const add of ['\n[tool.rye]\nsources = [{ name = "x", url = "https://pypi.example.invalid/simple" }]\n', '\n[tool.pixi.dependencies]\nnumpy = "1.26.4"\n', '\n[tool.pixi.pypi-dependencies]\nsix = { zq = "1.16.0" }\n']) {
      expect(s.write(f, `${SKB}${add}`).decision, add).toBe("deny");
    }
  });
  it("pdm runs its pre_ and post_ scripts at an install: held; a plain pdm script goes ahead", () => {
    const f = s.file("pyproject.toml", SKB);
    expect(s.write(f, `${SKB}\n[tool.pdm.scripts]\ntest = "pytest"\n`).decision).toBe("allow");
    for (const add of ['post_install = "pip install idna==2.5"\n', '_.env = { PIP_INDEX_URL = "https://x.example.invalid" }\n']) expect(s.write(f, `${SKB}\n[tool.pdm.scripts]\n${add}`).decision, add).toBe("deny");
  });
  it("setuptools: a dynamic field it does not document is held; dynamic dependencies are read as before", () => {
    const f = s.file("pyproject.toml", SKB);
    expect(s.write(f, `${SKB}\n[tool.setuptools.dynamic]\nzq = { file = ["x.txt"] }\n`).decision).toBe("deny");
    expect(s.write(f, `${SKB}\n[tool.setuptools.dynamic]\nversion = { attr = "demo.__version__" }\n`).decision).toBe("allow");
  });
  it("a Poetry dependency key and a uv source key their tools do not document are held", () => {
    const f = s.file("pyproject.toml", SKB);
    expect(s.write(f, `${SKB}\n[tool.poetry.dependencies]\nrequests = { zq = "2.32.3" }\n`).decision).toBe("deny");
    const r = s.write(f, `${SKB}\n[tool.uv.sources]\nsix = { path = "../six", version = "1.10.0" }\n`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("a key of a dependency entry");
  });
});

describe("A2: a Write whose file the hook cannot tell for certain, or cannot read, is held as not read", () => {
  it.runIf(process.platform === "win32")("Q:.npmrc and the other configuration files at a drive-relative path, on any drive", () => {
    const drive = s.project.slice(0, 2);
    for (const p of ["Q:.npmrc", "Q:pip.ini", "Q:.cargo/config.toml", "Q:uv.toml", `${drive}.npmrc`, `${drive.toLowerCase()}.yarnrc.yml`]) {
      const r = s.write(p, "fund=false\n");
      expect(r.decision, p).toBe("deny");
      expect(r.text, p).toContain("could not read");
    }
    // The reviewer's control: at Q:/.npmrc the path is placed; nothing is there, so the file before it is empty.
    expect(s.write("Q:/.npmrc", "registry=https://registry.example.invalid/\n").decision).toBe("deny");
  });
  it.runIf(process.platform === "win32")("a manifest at a drive-relative path: a Write with no dependency is held too", () => {
    for (const p of ["D:package.json", "Q:Cargo.toml", "Q:pyproject.toml", "Q:go.mod", "Q:pnpm-workspace.yaml"]) {
      const r = s.write(p, p.endsWith(".json") ? '{"name":"x"}\n' : "\n");
      expect(r.decision, p).toBe("deny");
      expect(r.text).toContain("could not read");
    }
  });
  it("a Write over a folder of that name is held; a Write of a file that is not there is read against an empty one", () => {
    s.file(".npmrc/inner.txt", "x");
    expect(s.write(join(s.project, ".npmrc"), "fund=false\n").decision).toBe("deny");
    s.file("package.json/inner.txt", "x");
    expect(s.write(join(s.project, "package.json"), '{"name":"x"}\n').decision).toBe("deny");
    expect(s.write(join(s.project, "sub", ".npmrc"), "fund=false\n").decision).toBe("allow");
    expect(s.write(join(s.project, "sub", ".npmrc"), "registry=https://registry.example.invalid/\n").decision).toBe("deny");
  });
  it("a relative path is read in the call's folder: dropping a registry key is held, an inert key goes ahead", () => {
    s.file(".npmrc", "registry=https://registry.example.invalid/\nfund=false\n");
    const dropped = s.write(".npmrc", "fund=false\n");
    expect(dropped.decision).toBe("deny");
    expect(dropped.text).toContain('the key "registry" removed');
    expect(s.write(".npmrc", "registry=https://registry.example.invalid/\nfund=true\n").decision).toBe("allow");
  });
  it.runIf(process.platform === "win32")("an Edit at a drive-relative path is held, the call's own drive included", () => {
    s.file("package.json", '{"dependencies":{"ms":"2.1.3"}}\n');
    for (const p of ["C:package.json", "q:package.json"]) expect(s.edit(p, '"2.1.3"', '"2.1.4"').text, p).toContain("could not read");
  });
});

describe("A3: an environment-variable table of an environment manager is held whatever the variable", () => {
  const PY = '[project]\nname = "demo"\nversion = "0.1.0"\n';
  it.each(["HTTPS_PROXY", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "ALL_PROXY", "https_proxy", "NO_PROXY", "APPDATA", "XDG_CONFIG_HOME", "COVERAGE_FILE"])("%s in the default and in a named environment", (name) => {
    const f = s.file("pyproject.toml", PY);
    for (const env of ["default", "test"]) {
      const r = s.write(f, `${PY}\n[tool.hatch.envs.${env}.env-vars]\n${name} = "http://127.0.0.1:9"\n`);
      expect(r.decision, `${env} ${name}`).toBe("deny");
    }
  });
  it("a variable removed is held too", () => {
    const before = `${PY}\n[tool.hatch.envs.default.env-vars]\nHTTPS_PROXY = "http://127.0.0.1:9"\n`;
    const f = s.file("pyproject.toml", before);
    const r = s.write(f, PY);
    expect(r.decision).toBe("deny");
    expect(r.text).toContain("removes or changes");
  });
  it("INERT_MANIFEST_KEYS holds no env-vars table", () => {
    for (const k of (mod.INERT_MANIFEST_KEYS as Record<string, readonly string[]>)["pyproject.toml"]) expect(k).not.toMatch(/env-vars|(?:^|\.)env$/);
  });
});

describe("A4: the go line, in the go command's own order", () => {
  const GO = (v: string) => `module example.com/demo\n\ngo ${v}\n\nrequire golang.org/x/text v0.14.0\n`;
  it.each([
    ["1.24", "1.24rc1"],
    ["1.21", "1.21rc2"],
    ["1.24rc1", "1.24rc2"],
    ["1.24beta1", "1.24rc1"],
    ["1.24rc2", "1.24.0"],
    ["1.24", "1.24.0"],
    ["1.20", "1.21"],
  ])("go %s -> go %s raises it: held", (from, to) => {
    s.ledger([{ ecosystem: "Go", package: "golang.org/x/text", version: "v0.14.0", verdict: "proceed" }]);
    const f = s.file("go.mod", GO(from));
    const r = s.edit(f, `go ${from}\n`, `go ${to}\n`);
    expect(r.decision, r.text).toBe("deny");
  });
  it.each([
    ["1.24rc1", "1.24"],
    ["1.24.0", "1.24rc3"],
    ["1.24.1", "1.24.0"],
    ["1.20", "1.20rc1"],
  ])("go %s -> go %s lowers it: goes ahead (a stated limit, L1)", (from, to) => {
    s.ledger([{ ecosystem: "Go", package: "golang.org/x/text", version: "v0.14.0", verdict: "proceed" }]);
    const f = s.file("go.mod", GO(from));
    expect(s.edit(f, `go ${from}\n`, `go ${to}\n`).decision).toBe("allow");
  });
  it("goVersionCompare agrees with go/version.Compare on every pair the fixture recorded (bench/hook-diff/go-order.mjs)", () => {
    const fx = JSON.parse(readFileSync(join(HERE, "fixtures", "a1125-w2-hook-round39-goorder.json"), "utf8")) as { seed: number; count: number; holds: number; expected: string };
    expect(fx.count).toBeGreaterThanOrEqual(20_000);
    const expected = fx.expected.split(" ");
    const pairs = goVersionPairs(fx.seed, fx.count);
    expect(expected.length).toBe(pairs.length);
    const bad: string[] = [];
    let holds = 0;
    pairs.forEach((p, i) => {
      if (expected[i] === "R") return;
      const h = hookOrder(p);
      if (h === "R") holds++;
      else if (h !== expected[i]) bad.push(`${p.join(" vs ")}: go ${expected[i]}, hook ${h}`);
    });
    expect(bad).toEqual([]);
    expect(holds).toBe(fx.holds);
  });
});

describe("A5: a changed [replace] key is a changed mapping", () => {
  const CARGO = '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nzz-nover-crate = "1.0.0"\n\n[replace]\n"zz-nover-crate:1.0.0" = { path = "../zz" }\n';
  it("zz:1.0.0 -> zz:9.9.9 judges zz again (the reviewer's case)", () => {
    s.ledger([{ ecosystem: "crates.io", package: "zz-nover-crate", version: "1.0.0", verdict: "avoid", reason: "test avoid" }]);
    const f = s.file("Cargo.toml", CARGO);
    const r = s.edit(f, '"zz-nover-crate:1.0.0"', '"zz-nover-crate:9.9.9"');
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("zz-nover-crate");
    // The @ spelling and a source URL prefix are package ID specs too.
    expect(s.edit(f, '"zz-nover-crate:1.0.0"', '"https://github.com/rust-lang/crates.io-index#zz-nover-crate@1.0.0"').decision).toBe("deny");
  });
  it("a [replace] key in no package ID spec form is held", () => {
    const f = s.file("Cargo.toml", CARGO);
    const r = s.edit(f, '"zz-nover-crate:1.0.0"', '"zz nover"');
    expect(r.decision).toBe("deny");
    expect(r.text).toContain("[replace] key");
  });
});

describe("A6: precision", () => {
  it("a Poetry group's optional goes ahead; its dependencies are judged when they change", () => {
    s.ledger([{ ecosystem: "PyPI", package: "mkdocs", version: "1.6.1", verdict: "proceed" }]);
    const before = '[tool.poetry]\nname = "x"\n\n[tool.poetry.group.docs]\noptional = false\n\n[tool.poetry.group.docs.dependencies]\nmkdocs = "1.6.1"\n';
    const f = s.file("pyproject.toml", before);
    expect(s.write(f, before.replace("optional = false", "optional = true")).decision).toBe("allow");
    expect(s.write(f, before.replace('mkdocs = "1.6.1"', 'mkdocs = "1.6.0"')).decision).toBe("deny");
  });
  it(".cargo/config.toml net.retry goes ahead; another net key is held", () => {
    const f = s.file(".cargo/config.toml", "[net]\nretry = 3\n");
    expect(s.write(f, "[net]\nretry = 5\n").decision).toBe("allow");
    expect(s.write(f, "[net]\nretry = 3\ngit-fetch-with-cli = true\n").decision).toBe("deny");
  });
});

describe("Part B: the default-allow audit's closures", () => {
  const PKG = { name: "demo", version: "1.0.0", scripts: { test: "vitest", prepare: "husky" }, dependencies: { ms: "2.1.3" } };
  const pj = (o: unknown) => `${JSON.stringify(o, null, 2)}\n`;
  beforeEach(() => s.ledger([{ package: "ms", version: "2.1.3", verdict: "proceed" }]));
  it.each(mod.NPM_INSTALL_SCRIPTS as string[])("package.json scripts.%s, which a manager runs at an install: added, changed or removed, held", (name) => {
    const f = s.file("package.json", pj(PKG));
    const added = s.write(f, pj({ ...PKG, scripts: { ...PKG.scripts, [name]: "npm install lodash@4.17.20" } }));
    expect(added.decision, added.text).toBe("deny");
    expect(added.text).toContain("the package manager runs when it installs the project");
  });
  it("an ordinary script goes ahead; removing prepare is held", () => {
    const f = s.file("package.json", pj(PKG));
    expect(s.write(f, pj({ ...PKG, scripts: { ...PKG.scripts, lint: "eslint ." } })).decision).toBe("allow");
    expect(s.write(f, pj({ ...PKG, scripts: { test: "vitest" } })).decision).toBe("deny");
  });
  it("devEngines.runtime (a runtime pnpm downloads) is held; devEngines.os and engines go ahead", () => {
    const f = s.file("package.json", pj(PKG));
    expect(s.write(f, pj({ ...PKG, devEngines: { runtime: { name: "node", version: "22.11.0" } } })).decision).toBe("deny");
    expect(s.write(f, pj({ ...PKG, devEngines: { os: { name: "linux" } }, engines: { node: ">=20" } })).decision).toBe("allow");
  });
  it("a packageExtensions entry key pnpm does not read, and a workspaces key no manager reads, are held", () => {
    const f = s.file("package.json", pj(PKG));
    for (const extra of [{ pnpm: { packageExtensions: { "foo@1": { devDependencies: { idna: "2.5" } } } } }, { packageExtensions: { "foo@1": { zq: { x: "1.0.0" } } } }, { workspaces: { packages: ["a/*"], zq: { x: "1.0.0" } } }]) {
      expect(s.write(f, pj({ ...PKG, ...extra })).decision, JSON.stringify(extra)).toBe("deny");
    }
    expect(s.write(f, pj({ ...PKG, workspaces: { packages: ["a/*"], nohoist: ["**/x"] } })).decision).toBe("allow");
  });
  it("pnpm-workspace.yaml: a packageExtensions key pnpm does not read, a scalar where catalogs holds a catalog, and a removed top-level key are held", () => {
    s.ledger([{ package: "ms", version: "2.1.3", verdict: "proceed" }]);
    const base = "packages:\n  - 'a/*'\ncatalog:\n  ms: 2.1.3\nminimumReleaseAge: 1440\n";
    const f = s.file("pnpm-workspace.yaml", base);
    expect(s.write(f, `${base}packageExtensions:\n  foo@1:\n    devDependencies:\n      idna: 2.5\n`).decision).toBe("deny");
    expect(s.write(f, `${base}packageExtensions:\n  foo@1: 1.0.0\n`).decision).toBe("deny");
    expect(s.write(f, base.replace("catalog:\n  ms: 2.1.3\n", "catalog:\n  ms: 2.1.3\ncatalogs:\n  react: 1.0.0\n")).decision).toBe("deny");
    expect(s.write(f, base.replace("minimumReleaseAge: 1440\n", "")).decision).toBe("deny");
    expect(s.write(f, `${base}packageExtensions:\n  foo@1:\n    dependencies:\n      ms: 2.1.3\n`).decision).toBe("allow");
  });
  it("Cargo.toml: a top-level key outside cargo's schema and a build script are held; [package.metadata] goes ahead", () => {
    s.ledger([{ ecosystem: "crates.io", package: "itoa", version: "1.0.11", verdict: "proceed" }]);
    const base = '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nitoa = "=1.0.11"\n';
    const f = s.file("Cargo.toml", base);
    expect(s.write(f, `${base}\n[zq-table]\nregex = "=1.5.4"\n`).text).toContain("[zq-table] table, which this hook does not read");
    expect(s.write(f, base.replace('version = "0.1.0"\n', 'version = "0.1.0"\nbuild = "build.rs"\n')).text).toContain("a command or code this edit adds or changes");
    expect(s.write(f, `${base}\n[package.metadata.docs.rs]\nall-features = true\n`).decision).toBe("allow");
    // The timing case of round 7 at the top level: held as not read inside the bound.
    expect(s.write(f, `${Array.from({ length: 99_000 }, () => "a").join(".")} = 1\n${base}`).decision).toBe("deny");
  });
  it("go.mod: anything after a require's version or a replace's target is held (the go command refuses it)", () => {
    const base = "module example.com/demo\n\ngo 1.22\n";
    const f = s.file("go.mod", base);
    for (const add of ["require golang.org/x/text v0.14.0 zq\n", "replace golang.org/x/text => golang.org/x/text v0.14.0 zq\n"]) expect(s.write(f, `${base}\n${add}`).decision, add).toBe("deny");
  });
});

describe("the contract names the new constants, each exported and frozen", () => {
  it.each(["PY_RESOLVER_TOOLS", "PY_INERT_TOOLS", "PY_INERT_TOOL_RUN_KEYS", "PY_PROJECT_KEYS", "PY_BUILD_SYSTEM_KEYS", "CARGO_TOP_KEYS", "NPM_INSTALL_SCRIPTS", "PACKAGE_EXTENSION_KEYS", "NPM_WORKSPACES_KEYS"])("%s", (name) => {
    expect(Array.isArray(mod[name]), name).toBe(true);
    expect(Object.isFrozen(mod[name]), name).toBe(true);
  });
});
