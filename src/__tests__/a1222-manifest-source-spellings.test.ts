// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F7, F8 and F9: a dependency's private source in the TOML spellings the two
 * line readers did not read.
 *
 * cargoManifestPrivate and pyprojectManifestPrivate read Cargo.toml and pyproject.toml line by line
 * and knew a few shapes: a one-line inline table, a `[dependencies.<name>]` table, a dotted key under
 * a dependency header. Every other spelling of the same TOML named a private registry, index or git
 * source that the package manager used and this server did not see, so with no lockfile the
 * package's name went to the public registry and OSV.dev. Each spelling below was run against the
 * real tool on 2026-12-22: Poetry 2.4.3 (its own pool: the dependency is searched only in the
 * explicit source), uv 0.11.32 (`uv lock --offline -vv` asks the private index) and cargo 1.97.0
 * (`cargo metadata --offline`: "location searched: `zq` index"). Both readers now go through
 * tomlPaths, the reader every other registry setting already uses.
 */
import { describe, expect, it } from "vitest";
import { cargoManifestPrivate, pyprojectManifestPrivate } from "../live/private-packages.js";

const INDEX = "https://pypi.zq-private.example/simple";
const POETRY_HEAD = `[tool.poetry]\nname = "zq-app"\nversion = "0.1.0"\n\n`;
const POETRY_SOURCE = `\n[[tool.poetry.source]]\nname = "zq"\nurl = "${INDEX}"\npriority = "explicit"\n`;
const UV_HEAD = `[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["zq-audit-private-pkg==1.0.0"]\n\n[[tool.uv.index]]\nname = "zq"\nurl = "${INDEX}"\nexplicit = true\n\n`;
const names = (found: Array<{ name: string }>) => found.map((f) => f.name);

describe("Poetry: a dependency pinned to an explicit source, in every spelling Poetry reads (F7)", () => {
  it.each([
    ["the one-line inline table (read before)", `[tool.poetry.dependencies]\nzq-audit-private-pkg = { version = "1.0.0", source = "zq" }\n`],
    ["the [tool.poetry.dependencies.<name>] table", `[tool.poetry.dependencies]\npython = ">=3.9"\n\n[tool.poetry.dependencies.zq-audit-private-pkg]\nversion = "1.0.0"\nsource = "zq"\n`],
    ["dotted keys", `[tool.poetry.dependencies]\nzq-audit-private-pkg.version = "1.0.0"\nzq-audit-private-pkg.source = "zq"\n`],
    ["a list of constraints on one line", `[tool.poetry.dependencies]\nzq-audit-private-pkg = [{ version = "1.0.0", source = "zq" }]\n`],
    ["a list of constraints over lines", `[tool.poetry.dependencies]\nzq-audit-private-pkg = [\n  { version = "1.0.0", source = "zq", python = ">=3.9,<3.12" },\n  { version = "1.1.0", source = "zq", python = ">=3.12" },\n]\n`],
    ["a quoted \"source\" key", `[tool.poetry.dependencies]\nzq-audit-private-pkg = { version = "1.0.0", "source" = "zq" }\n`],
    ["a literal 'source' key and value", `[tool.poetry.dependencies]\nzq-audit-private-pkg = { version = '1.0.0', 'source' = 'zq' }\n`],
    ["a multi-line string value", `[tool.poetry.dependencies]\nzq-audit-private-pkg = { version = "1.0.0", source = """zq""" }\n`],
    ["a group's [..dependencies.<name>] table", `[tool.poetry.group.dev.dependencies.zq-audit-private-pkg]\nversion = "1.0.0"\nsource = "zq"\n`],
    ["a group's dependencies as an inline table", `[tool.poetry.group.dev]\ndependencies = { zq-audit-private-pkg = { version = "1.0.0", source = "zq" } }\n`],
    ["a quoted header part", `[tool.poetry."dependencies"]\nzq-audit-private-pkg = { version = "1.0.0", source = "zq" }\n`],
    ["blanks in the header", `[ tool . poetry . dependencies ]\nzq-audit-private-pkg = { version = "1.0.0", source = "zq" }\n`],
    ["dependencies as an inline table under [tool.poetry]", `[tool.poetry]\ndependencies = { zq-audit-private-pkg = { version = "1.0.0", source = "zq" } }\n`],
    ["PEP 621 dependencies with the source in Poetry's table", `[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["zq-audit-private-pkg==1.0.0"]\n\n[tool.poetry.dependencies.zq-audit-private-pkg]\nsource = "zq"\n`],
    ["PEP 621 dependencies with a dotted source", `[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["zq-audit-private-pkg==1.0.0"]\n\n[tool.poetry.dependencies]\nzq-audit-private-pkg.source = "zq"\n`],
  ])("%s", (_name, deps) => {
    const head = deps.includes("[tool.poetry]\n") ? "" : POETRY_HEAD;
    const found = pyprojectManifestPrivate(`${head}${deps}${POETRY_SOURCE}`);
    expect(names(found)).toContain("zq-audit-private-pkg");
    expect(found.find((f) => f.name === "zq-audit-private-pkg")?.registry).toContain("pypi.zq-private.example");
  });

  it.each([
    ["a git dependency in its own table", `[tool.poetry.dependencies.zq-audit-private-pkg]\ngit = "https://git.zq-private.example/zq.git"\n`],
    ["a git dependency with a dotted key", `[tool.poetry.dependencies]\nzq-audit-private-pkg.git = "https://git.zq-private.example/zq.git"\n`],
    ["a git dependency in a list", `[tool.poetry.dependencies]\nzq-audit-private-pkg = [{ git = "https://git.zq-private.example/zq.git" }]\n`],
    ["a url dependency in its own table", `[tool.poetry.dependencies.zq-audit-private-pkg]\nurl = "https://files.zq-private.example/zq_audit_private_pkg-1.0.0-py3-none-any.whl"\n`],
    ["a path dependency in its own table", `[tool.poetry.dependencies.zq-audit-private-pkg]\npath = "../zq"\n`],
  ])("a direct source: %s", (_name, deps) => {
    expect(names(pyprojectManifestPrivate(`${POETRY_HEAD}${deps}`))).toContain("zq-audit-private-pkg");
  });

  it("a dependency with no source, and one pinned to a source that is pypi.org, name nothing", () => {
    expect(pyprojectManifestPrivate(`${POETRY_HEAD}[tool.poetry.dependencies]\npython = ">=3.9"\nrequests = "2.31.0"\n\n[tool.poetry.dependencies.urllib3]\nversion = "2.0.0"\n${POETRY_SOURCE}`)).toEqual([]);
    expect(pyprojectManifestPrivate(`${POETRY_HEAD}[tool.poetry.dependencies.requests]\nversion = "2.31.0"\nsource = "pypi-again"\n\n[[tool.poetry.source]]\nname = "pypi-again"\nurl = "https://pypi.org/simple"\npriority = "explicit"\n`)).toEqual([]);
  });

  it("only the pinned dependency is named, not its neighbours", () => {
    const found = pyprojectManifestPrivate(`${POETRY_HEAD}[tool.poetry.dependencies]\nrequests = "2.31.0"\n\n[tool.poetry.dependencies.zq-audit-private-pkg]\nversion = "1.0.0"\nsource = "zq"\n${POETRY_SOURCE}`);
    expect(names(found)).toEqual(["zq-audit-private-pkg"]);
  });
});

describe("uv: a package pinned to an explicit index or a direct source, in every spelling uv reads (F8)", () => {
  it.each([
    ["the inline table (read before)", `[tool.uv.sources]\nzq-audit-private-pkg = { index = "zq" }\n`],
    ["the [tool.uv.sources.<name>] table (read before)", `[tool.uv.sources.zq-audit-private-pkg]\nindex = "zq"\n`],
    ["a dotted key", `[tool.uv.sources]\nzq-audit-private-pkg.index = "zq"\n`],
    ["sources as an inline table under [tool.uv]", `[tool.uv]\nsources = { zq-audit-private-pkg = { index = "zq" } }\n`],
    ["sources.<name>.index under [tool.uv]", `[tool.uv]\nsources.zq-audit-private-pkg.index = "zq"\n`],
    ["sources.<name> = { .. } under [tool.uv]", `[tool.uv]\nsources.zq-audit-private-pkg = { index = "zq" }\n`],
    ["uv.sources under [tool]", `[tool]\nuv.sources.zq-audit-private-pkg = { index = "zq" }\n`],
    ["a quoted \"index\" key", `[tool.uv.sources]\nzq-audit-private-pkg = { "index" = "zq" }\n`],
    ["a literal 'index' key and value", `[tool.uv.sources]\nzq-audit-private-pkg = { 'index' = 'zq' }\n`],
    ["a multi-line literal value", `[tool.uv.sources]\nzq-audit-private-pkg = { index = '''zq''' }\n`],
    ["a multi-line basic value", `[tool.uv.sources]\nzq-audit-private-pkg = { index = """zq""" }\n`],
    ["a list with markers", `[tool.uv.sources]\nzq-audit-private-pkg = [\n  { index = "zq", marker = "sys_platform == 'linux'" },\n  { index = "zq", marker = "sys_platform != 'linux'" },\n]\n`],
  ])("%s", (_name, sources) => {
    const found = pyprojectManifestPrivate(`${UV_HEAD}${sources}`);
    expect(names(found)).toContain("zq-audit-private-pkg");
    expect(found.find((f) => f.name === "zq-audit-private-pkg")?.registry).toContain("pypi.zq-private.example");
  });

  it("the root spelling: tool.uv.sources.<name>.index with no header", () => {
    const found = pyprojectManifestPrivate(`tool.uv.sources.zq-audit-private-pkg.index = "zq"\n\n${UV_HEAD}`);
    expect(names(found)).toContain("zq-audit-private-pkg");
  });

  it.each([
    ["a dotted git key", `[tool.uv.sources]\nzq-audit-private-pkg.git = "https://git.zq-private.example/zq"\n`],
    ["git inside sources = { .. } under [tool.uv]", `[tool.uv]\nsources = { zq-audit-private-pkg = { git = "https://git.zq-private.example/zq" } }\n`],
    ["sources.<name>.git under [tool.uv]", `[tool.uv]\nsources.zq-audit-private-pkg.git = "https://git.zq-private.example/zq"\n`],
    ["a quoted \"git\" key", `[tool.uv.sources]\nzq-audit-private-pkg = { "git" = "https://git.zq-private.example/zq" }\n`],
    ["a dotted url key", `[tool.uv.sources]\nzq-audit-private-pkg.url = "https://files.zq-private.example/zq_audit_private_pkg-1.0.0-py3-none-any.whl"\n`],
    ["a workspace member", `[tool.uv.sources]\nzq-audit-private-pkg.workspace = true\n`],
  ])("a direct source: %s", (_name, sources) => {
    expect(names(pyprojectManifestPrivate(`${UV_HEAD}${sources}`))).toContain("zq-audit-private-pkg");
  });

  it("an index that is pypi.org, and a package with no source, name nothing", () => {
    expect(pyprojectManifestPrivate(`[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["requests==2.31.0"]\n\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nexplicit = true\n\n[tool.uv.sources]\nrequests.index = "pypi"\n`)).toEqual([]);
    expect(pyprojectManifestPrivate(UV_HEAD)).toEqual([]);
  });
});

describe("Cargo.toml: a dependency from another registry or git, in every spelling cargo reads (F9)", () => {
  const HEAD = `[package]\nname = "zq-app"\nversion = "0.1.0"\nedition = "2021"\n\n`;
  it.each([
    ["the inline table (read before)", `[dependencies]\nzq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["the [dependencies.<name>] table (read before)", `[dependencies.zq-crate]\nversion = "1.0.0"\nregistry = "zq"\n`],
    ["a quoted \"registry\" key", `[dependencies]\nzq-crate = { version = "1.0.0", "registry" = "zq" }\n`],
    ["a literal 'registry' key", `[dependencies]\nzq-crate = { version = "1.0.0", 'registry' = 'zq' }\n`],
    ["a multi-line string value", `[dependencies]\nzq-crate = { version = "1.0.0", registry = """zq""" }\n`],
    ["dotted at the root", `dependencies.zq-crate.version = "1.0.0"\ndependencies.zq-crate.registry = "zq"\n`],
    ["dependencies.<name> = { .. } at the root", `dependencies.zq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["dependencies = { .. } at the root", `dependencies = { zq-crate = { version = "1.0.0", registry = "zq" } }\n`],
    ["a quoted header", `["dependencies"]\nzq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["a quoted header with the name", `["dependencies".zq-crate]\nversion = "1.0.0"\nregistry = "zq"\n`],
    ["[dev_dependencies], which cargo still reads", `[dev_dependencies]\nzq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["[build_dependencies], which cargo still reads", `[build_dependencies]\nzq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["[target] with an inline cfg table", `[target]\n"cfg(unix)" = { dependencies = { zq-crate = { version = "1.0.0", registry = "zq" } } }\n`],
    ["[target.'cfg(unix)'.dependencies] (read before)", `[target.'cfg(unix)'.dependencies]\nzq-crate = { version = "1.0.0", registry = "zq" }\n`],
    ["[workspace] with dependencies = { .. }", `[workspace]\ndependencies = { zq-crate = { version = "1.0.0", registry = "zq" } }\n`],
  ])("a registry: %s", (_name, deps) => {
    const text = deps.startsWith("dependencies") ? `${deps}\n${HEAD}` : `${HEAD}${deps}`;
    expect(cargoManifestPrivate(text)).toEqual([{ name: "zq-crate", registry: "zq" }]);
  });

  it.each([
    ["a quoted \"git\" key", `[dependencies]\nzq-crate = { "git" = "https://git.zq-private.example/zq" }\n`],
    ["git dotted at the root", `dependencies.zq-crate.git = "https://git.zq-private.example/zq"\n`],
    ["[patch] with crates-io = { .. }", `[patch]\ncrates-io = { zq-crate = { git = "https://git.zq-private.example/zq" } }\n`],
    ["patch.crates-io.<name>.git at the root", `patch.crates-io.zq-crate.git = "https://git.zq-private.example/zq"\n`],
    ["[patch.crates-io] (read before)", `[patch.crates-io]\nzq-crate = { git = "https://git.zq-private.example/zq" }\n`],
  ])("git: %s", (_name, deps) => {
    const text = /^(?:dependencies|patch)\./.test(deps) ? `${deps}\n${HEAD}` : `${HEAD}${deps}`;
    expect(cargoManifestPrivate(text)).toEqual([{ name: "zq-crate", registry: "https://git.zq-private.example/zq" }]);
  });

  it("a renamed dependency names both its key and its package", () => {
    expect(names(cargoManifestPrivate(`${HEAD}[dependencies]\nalias = { version = "1.0.0", "registry" = "zq", package = "zq-crate" }\n`))).toEqual(["alias", "zq-crate"]);
  });

  it("a path dependency is still local code, with its path", () => {
    expect(cargoManifestPrivate(`${HEAD}[dependencies]\nzq-crate = { "path" = "../zq" }\n`)).toEqual([{ name: "zq-crate", registry: "the local path ../zq", path: "../zq" }]);
  });

  it("a plain version, crates-io by name, and a table that only looks like one name nothing", () => {
    expect(cargoManifestPrivate(`${HEAD}[dependencies]\nserde = "1.0"\nrand = { version = "0.8", registry = "crates-io" }\n\n[package.metadata.zq]\ndependencies = "see docs"\n\n[features]\ndefault = []\n`)).toEqual([]);
  });

  it("a manifest whose last value never closes is not read, and says so by throwing", () => {
    expect(() => cargoManifestPrivate(`${HEAD}[dependencies]\nzq-crate = { version = "1.0.0", registry = "zq"\n`)).toThrow();
    expect(() => pyprojectManifestPrivate(`[tool.uv.sources]\nzq-audit-private-pkg = { index = "zq"\n`)).toThrow();
  });
});

describe("Poetry: a dependency written as dotted keys is that dependency, not one named after its key (F7)", () => {
  it("name.version and name.source are the fields of `name`", async () => {
    const { poetryRequirements, poetryLockedNames } = await import("../live/poetry-requirements.js");
    const content = `[tool.poetry.dependencies]\npython = ">=3.9"\nrequests = "2.31.0"\nzq-audit-private-pkg.version = "1.0.0"\nzq-audit-private-pkg.source = "zq"\n"zope.interface" = "5.4.0"\n\n[tool.poetry.group.dev.dependencies]\nzq-dev-tool.git = "https://git.zq-private.example/zq-dev-tool.git"\n`;
    const read = poetryRequirements(content);
    expect(read.map((r) => r.text).sort()).toEqual(["requests==2.31.0", "zope.interface==5.4.0", "zq-audit-private-pkg==1.0.0", "zq-dev-tool @ git+https://git.zq-private.example/zq-dev-tool.git"].sort());
    expect(read.find((r) => r.text.startsWith("zq-dev-tool"))?.dev).toBe(true);
    // No package is called after a key: nothing ends in `.version`, `-version`, `.source` or `.git`.
    expect(read.some((r) => /[.-](?:version|source|git)\b/.test(r.text.split(/[=@ ]/)[0]))).toBe(false);
    expect(poetryLockedNames(content).sort()).toEqual(["requests", "zope.interface"]);
  });

  it("python.version is still the project's Python, not a package", async () => {
    const { poetryRequirements } = await import("../live/poetry-requirements.js");
    expect(poetryRequirements(`[tool.poetry.dependencies]\npython.version = ">=3.9"\n`)).toEqual([]);
  });
});
