// SPDX-License-Identifier: Apache-2.0
/**
 * What the cloud review's patches (2026-12-22) do that no test held, found by writing a mutant for each of their
 * lines on 2026-12-27: a mutant that survives names a behaviour nothing would notice the loss of. In each case
 * below the patch was right, and only the test was missing.
 */
import { describe, expect, it } from "vitest";

import { pyprojectByLines } from "../live/line-readers.js";
import { cargoManifestPrivate, pyprojectManifestPrivate } from "../live/private-packages.js";

const names = (found: Array<{ name: string }>) => found.map((f) => f.name);
const HEAD = `[package]\nname = "zq-app"\nversion = "0.1.0"\nedition = "2021"\n\n`;
const INDEX = "https://cargo.zq-private.example/git/index";

describe("Cargo.toml: a dependency's registry named by its index URL (`registry-index`)", () => {
  // The key cargo itself writes into the manifest of a packaged crate for a dependency from another registry.
  it.each([
    ["an inline table", `[dependencies]\nzq-by-index = { version = "1.0.0", registry-index = "${INDEX}" }\n`],
    ["its own table", `[dependencies.zq-by-index]\nversion = "1.0.0"\nregistry-index = "${INDEX}"\n`],
    ["with an underscore, which the reader takes as the same key", `[dependencies]\nzq-by-index = { version = "1.0.0", registry_index = "${INDEX}" }\n`],
    ["a dev dependency", `[dev-dependencies]\nzq-by-index = { version = "1.0.0", registry-index = "${INDEX}" }\n`],
  ])("%s: the crate is not crates.io's", (_name, deps) => {
    const found = cargoManifestPrivate(`${HEAD}${deps}`);
    expect(names(found)).toEqual(["zq-by-index"]);
    expect(found[0].registry).toBe(INDEX);
  });

  it("crates.io's own index named that way is crates.io", () => {
    expect(cargoManifestPrivate(`${HEAD}[dependencies]\nserde = { version = "1.0.0", registry-index = "https://github.com/rust-lang/crates.io-index" }\n`)).toEqual([]);
  });

  it("`registry` is read first when a dependency writes both", () => {
    const found = cargoManifestPrivate(`${HEAD}[dependencies]\nzq-both = { version = "1.0.0", registry = "zq", registry-index = "${INDEX}" }\n`);
    expect(found).toEqual([{ name: "zq-both", registry: "zq" }]);
  });
});

const POETRY = `[tool.poetry]\nname = "zq-app"\nversion = "0.1.0"\n\n`;
const PRIVATE_SOURCE = `\n[[tool.poetry.source]]\nname = "zq"\nurl = "https://pypi.zq-private.example/simple"\npriority = "explicit"\n`;

describe("pyproject.toml: what the rewritten reader does that no test held", () => {
  it("Poetry's older [tool.poetry.dev-dependencies] table: a package pinned to a private source there is withheld", () => {
    const found = pyprojectManifestPrivate(`${POETRY}[tool.poetry.dev-dependencies]\nzq-dev-tool = { version = "1.0.0", source = "zq" }\n${PRIVATE_SOURCE}`);
    expect(names(found)).toEqual(["zq-dev-tool"]);
    expect(found[0].registry).toContain("pypi.zq-private.example");
    // And as its own table under it.
    expect(names(pyprojectManifestPrivate(`${POETRY}[tool.poetry.dev-dependencies.zq-dev-tool]\nversion = "1.0.0"\nsource = "zq"\n${PRIVATE_SOURCE}`))).toEqual(["zq-dev-tool"]);
  });

  it("a package installed from a local file (`file = ...`) is local code, never asked of pypi.org", () => {
    const found = pyprojectManifestPrivate(`${POETRY}[tool.poetry.dependencies]\nzq-from-file = { file = "../dist/zq_from_file-1.0.0-py3-none-any.whl" }\n`);
    expect(found).toEqual([{ name: "zq-from-file", registry: "the local path ../dist/zq_from_file-1.0.0-py3-none-any.whl", local: true }]);
  });

  it.each([
    ["Poetry, a source the file does not declare", `${POETRY}[tool.poetry.dependencies]\nzq-undeclared = { version = "1.0.0", source = "zq-elsewhere" }\n`, 'the "zq-elsewhere" source'],
    ["uv, an index the file does not declare", `[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["zq-undeclared==1.0.0"]\n\n[tool.uv.sources]\nzq-undeclared = { index = "zq-elsewhere" }\n`, 'the "zq-elsewhere" index'],
  ])("%s: it is not pypi.org as far as anything here knows, so the package is withheld", (_name, content, registry) => {
    expect(pyprojectManifestPrivate(content)).toEqual([{ name: "zq-undeclared", registry }]);
  });

  it.each([
    ["Poetry", `${POETRY}[tool.poetry.dependencies]\nzq-no-url = { version = "1.0.0", source = "zq" }\n\n[[tool.poetry.source]]\nname = "zq"\npriority = "explicit"\n`, 'the "zq" source'],
    ["uv", `[project]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["zq-no-url==1.0.0"]\n\n[tool.uv.sources]\nzq-no-url = { index = "zq" }\n\n[[tool.uv.index]]\nname = "zq"\nexplicit = true\n`, 'the "zq" index'],
  ])("%s: a source declared with a name and no URL is not pypi.org either", (_name, content, registry) => {
    expect(pyprojectManifestPrivate(content)).toEqual([{ name: "zq-no-url", registry }]);
  });
});

describe("pyprojectManifestPrivate: an index this server knows no address of is not pypi.org", () => {
  // In spellings 6.7.2's line readers do not know: where they do, they give the same name and hide what this reader does (2026-12-30).
  const TAKES = '[tool.uv.sources]\nzz-new.index = "corp"\n';
  it.each([
    ["named and not declared", TAKES],
    ["declared with no address", `[[tool.uv.index]]\nname = "corp"\n${TAKES}`],
  ])("%s", (_what, text) => {
    expect(pyprojectByLines(text)).toEqual([]);
    expect(pyprojectManifestPrivate(text)).toEqual([{ name: "zz-new", registry: 'the "corp" index' }]);
  });
  it("a dependency taken from a file, in Poetry's dotted spelling", () => {
    const text = '[tool.poetry.dependencies]\nzz-new.file = "../zz-new.whl"\n';
    expect(pyprojectByLines(text)).toEqual([]);
    expect(pyprojectManifestPrivate(text)).toEqual([{ name: "zz-new", registry: "the local path ../zz-new.whl", local: true }]);
  });
  it("declared as pypi.org's, it is public", () => {
    expect(pyprojectManifestPrivate(`[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.org/simple"\n${TAKES}`)).toEqual([]);
  });
});
