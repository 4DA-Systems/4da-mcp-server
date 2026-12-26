// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, B5 / S5 (2026-12-21): one TOML reader for every TOML configuration, with a net under each.
 *
 * pyproject.toml (`[tool.uv]`, Poetry, PDM), uv.toml, Pipfile and `.cargo/config.toml` were read by line
 * readers, and every TOML spelling they did not follow read as the public registry: uv 0.6.8 installed from
 * `tool.uv.index-url` at the root, `[tool]` / `uv.index-url`, `[tool.uv]` / `pip.index-url` and uv.toml
 * `pip.index-url`; cargo 1.97 from `source.crates-io.replace-with` at the root, `[source]` /
 * `crates-io.replace-with` and `"""zq"""` (10 and 11 attempted requests in the reviewer's recorder run). Now
 * each is read through the TOML path reader (registry-spellings.ts tomlPaths: dotted keys, root-level full
 * paths, quoted and escaped keys, multi-line strings, arrays of inline tables), and under each a net: any
 * key path whose last segments name an index, a registry, a `url` under one, or `replace-with`, whose value
 * is not a known public location, keeps that ecosystem private. YAML and TOML keys are unescaped before they
 * are matched (B8).
 *
 * Before the fix every private case here read as public. No request is made. Made-up hosts carry `zq`.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { npmConfigFilePrivate, PrivatePackageRules } from "../live/private-packages.js";
import { cargoConfigFacts, cargoConfigPrivate, pipfilePrivate, pythonTomlSettings } from "../live/private-configs.js";
import { tomlPaths, tomlValueStrings } from "../live/registry-spellings.js";

const INDEX = "https://pypi.zqcorp.dev/simple";
const CRATES = "sparse+https://cargo.zqcorp.dev/index/";
const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-toml-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

let n = 0;
const wide = (eco: string, files: Record<string, string>): string | null => {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  for (const [f, t] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), t);
  }
  fs.mkdirSync(home, { recursive: true });
  const env = { HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home, XDG_CONFIG_DIRS: path.join(base, "none"), ProgramData: path.join(base, "pd"), CARGO_HOME: path.join(home, ".cargo"), GOENV: "off", UV_NO_CONFIG: "1" };
  return PrivatePackageRules.read([dir], env).ecosystemWide(eco, dir, false);
};

describe("the TOML path reader", () => {
  it("reads dotted keys, root-level full paths, quoted keys with escapes, multi-line strings and arrays of tables", () => {
    const { paths } = tomlPaths('a.b.c = "1"\n[t]\n"k\\u0065y".x = """m\nl"""\n[[arr]]\nu = "2"\n[[arr]]\nu = "3"\ns = [{ url = "4" }, { url = "5" }]\n');
    const at = (...p: string[]) => paths.find((x) => x.path.join("|") === p.join("|"))?.value;
    expect(at("a", "b", "c")).toBe('"1"');
    expect(at("t", "key", "x")).toBe('"""m l"""');
    expect(at("arr", "[0]", "u")).toBe('"2"');
    expect(at("arr", "[1]", "u")).toBe('"3"');
    expect(at("arr", "[1]", "s", "[1]", "url")).toBe('"5"');
  });
  it("keeps a `#` inside a multi-line string, drops one outside every string", () => {
    const { paths } = tomlPaths('a = """x # y\nz""" # comment\nb = ["p", # c\n "q"]\n');
    expect(paths.find((p) => p.path[0] === "a")?.value).toBe('"""x # y z"""');
    expect(tomlValueStrings(paths.find((p) => p.path[0] === "b")?.value ?? "")).toEqual(["p", "q"]);
  });
});

describe("uv, Poetry, PDM: every spelling uv 0.6.8 and the others read (B5)", () => {
  const PRIVATE_LAYOUTS: Array<[string, Record<string, string>]> = [
    ["pyproject `tool.uv.index-url` at the root", { "pyproject.toml": `tool.uv.index-url = "${INDEX}"\n[project]\nname = "x"\n` }],
    ["pyproject `[tool]` / `uv.index-url`", { "pyproject.toml": `[tool]\nuv.index-url = "${INDEX}"\n` }],
    ["pyproject `[tool.uv]` / `pip.index-url`", { "pyproject.toml": `[tool.uv]\npip.index-url = "${INDEX}"\n` }],
    ["pyproject `[tool.uv.pip]` / `index-url`", { "pyproject.toml": `[tool.uv.pip]\nindex-url = "${INDEX}"\n` }],
    ["pyproject `[tool.uv]` / `index-url` as a multi-line string", { "pyproject.toml": `[tool.uv]\nindex-url = """${INDEX}"""\n` }],
    ["pyproject `[tool.\"uv\"]` / a quoted, escaped key", { "pyproject.toml": `[tool."uv"]\n"index\\u002durl" = "${INDEX}"\n` }],
    ["pyproject `extra-index-url` as an array over lines", { "pyproject.toml": `[tool.uv]\nextra-index-url = [\n  "https://download.pytorch.org/whl/cpu",\n  "${INDEX}",\n]\n` }],
    ["pyproject `[[tool.uv.index]]` default", { "pyproject.toml": `[[tool.uv.index]]\nname = "zq"\nurl = "${INDEX}"\ndefault = true\n` }],
    ["pyproject `index = [{ ... }]` inline", { "pyproject.toml": `[tool.uv]\nindex = [{ name = "zq", url = "${INDEX}" }]\n` }],
    ["pyproject `tool.uv.find-links` at the root", { "pyproject.toml": 'tool.uv.find-links = ["./wheels"]\n' }],
    ["pyproject `[tool.uv]` / `no-index = true`", { "pyproject.toml": "[tool.uv]\nno-index = true\n" }],
    ["uv.toml `pip.index-url` at the root", { "uv.toml": `pip.index-url = "${INDEX}"\n` }],
    ["uv.toml `[[index]]`", { "uv.toml": `[[index]]\nurl = "${INDEX}"\n` }],
    ["pyproject `[tool.poetry]` / `source = [{ ... }]`", { "pyproject.toml": `[tool.poetry]\nsource = [{ name = "zq", url = "${INDEX}", priority = "primary" }]\n` }],
    ["pyproject `[[tool.poetry.source]]` supplemental", { "pyproject.toml": `[[tool.poetry.source]]\nname = "zq"\nurl = "${INDEX}"\npriority = "supplemental"\n` }],
    ["pyproject `[tool.pdm]` / `source = [{ ... }]`", { "pyproject.toml": `[tool.pdm]\nsource = [{ name = "zq", url = "${INDEX}" }]\n` }],
    ["pyproject `[[tool.pdm.source]]`", { "pyproject.toml": `[[tool.pdm.source]]\nname = "zq"\nurl = "${INDEX}"\n` }],
  ];
  for (const [name, files] of PRIVATE_LAYOUTS) it(`${name}: private`, () => expect(wide("PyPI", files)).not.toBeNull());

  const PUBLIC_LAYOUTS: Array<[string, Record<string, string>]> = [
    ["an explicit uv index (PyTorch)", { "pyproject.toml": '[[tool.uv.index]]\nname = "pytorch-cpu"\nurl = "https://download.pytorch.org/whl/cpu"\nexplicit = true\n' }],
    ["a non-explicit PyTorch index (a public wheel index, added beside pypi.org)", { "pyproject.toml": '[[tool.uv.index]]\nname = "pytorch-cpu"\nurl = "https://download.pytorch.org/whl/cpu"\n' }],
    ["uv sources naming an index (`index = \"pytorch\"`, a reference, no location)", { "pyproject.toml": '[tool.uv.sources]\ntorch = [{ index = "pytorch-cpu" }]\n[[tool.uv.index]]\nname = "pytorch-cpu"\nurl = "https://download.pytorch.org/whl/cpu"\nexplicit = true\n' }],
    ["an explicit Poetry source", { "pyproject.toml": `[[tool.poetry.source]]\nname = "zq"\nurl = "${INDEX}"\npriority = "explicit"\n` }],
    ["uv index-strategy and keyring settings", { "pyproject.toml": '[tool.uv]\nindex-strategy = "unsafe-best-match"\nkeyring-provider = "subprocess"\n' }],
    ["a publish URL (where the project goes, not where its dependencies come from)", { "pyproject.toml": `[tool.uv]\npublish-url = "https://upload.zqcorp.dev/legacy/"\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\npublish-url = "https://upload.zqcorp.dev/"\n` }],
    ["PEP 621 URLs and a direct reference (per package, read elsewhere)", { "pyproject.toml": '[project]\nname = "x"\ndependencies = ["requests>=2"]\n[project.urls]\nHomepage = "https://example.com"\n' }],
    ["pypi.org written as uv's index-url", { "pyproject.toml": '[tool.uv]\nindex-url = "https://pypi.org/simple"\n' }],
    ["an explicit private uv index beside a default one (serves only the packages pinned to it)", { "pyproject.toml": `[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\ndefault = true\n[[tool.uv.index]]\nname = "zq"\nurl = "${INDEX}"\nexplicit = true\n` }],
    ["a uv source naming one wheel by URL (that package only: manifestPrivateSources')", { "pyproject.toml": '[tool.uv.sources]\nzq-lib = { url = "https://files.zqcorp.dev/zq_lib-1.0-py3-none-any.whl" }\n' }],
    ["Hatch's publish index (where the project is uploaded)", { "pyproject.toml": '[tool.hatch.publish.index.repos.zq]\nurl = "https://upload.zqcorp.dev/legacy/"\n' }],
  ];
  for (const [name, files] of PUBLIC_LAYOUTS) it(`${name}: public`, () => expect(wide("PyPI", files)).toBeNull());
});

describe("the net under the pyproject and uv.toml reader: other tools' index settings (maybe)", () => {
  for (const [name, text] of [
    ["pixi's pypi-options", `[tool.pixi.pypi-options]\nindex-url = "${INDEX}"\nextra-index-urls = ["${INDEX}"]\n`],
    ["pip-tools' index-url", `[tool.pip-tools]\nindex-url = "${INDEX}"\n`],
    ["rye's sources", `[tool.rye]\nsources = [{ name = "zq", url = "${INDEX}" }]\n`],
    ["a PIP_INDEX_URL in an environment table", `[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = "${INDEX}"\n`],
    ["a uv index written as a table, not an array", `[tool.uv.index]\nurl = "${INDEX}"\n`],
    ["`INDEX-URL` in another case", `[tool.uv]\nINDEX_URL = "${INDEX}"\n`],
  ] as const) {
    it(`${name}: private, the setting named, "may install"`, () => {
      const got = pythonTomlSettings(text, "pyproject").settings;
      expect(got.length, name).toBeGreaterThan(0);
      const why = wide("PyPI", { "pyproject.toml": text }) ?? "";
      expect(why).toMatch(/may install it from/);
    });
  }
});

describe("Pipfile through the TOML path reader", () => {
  it("`source = [{ ... }]` inline and `[[source]]` with escapes: private, the declared names listed", () => {
    expect(pipfilePrivate(`source = [{ name = "zq", url = "${INDEX}", verify_ssl = true }]\n[packages]\nsix = "*"\n`)).toMatchObject({ indexes: [INDEX], names: ["six"] });
    expect(pipfilePrivate(`[[source]]\nname = "zq"\n"u\\u0072l" = "${INDEX}"\n[packages]\nzq-core = "*"\n`).indexes).toEqual([INDEX]);
  });
  it("a package pinned to a public source by `index` is not one of them", () => {
    const got = pipfilePrivate(`[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n[[source]]\nname = "zq"\nurl = "${INDEX}"\n[packages]\nsix = { version = "*", index = "pypi" }\nzq-core = { version = "*", index = "zq" }\n`);
    expect(got.names).toEqual(["zq-core"]);
  });
  it("the net: an index location under another key", () => {
    expect(pipfilePrivate(`[pipenv]\nPIP_INDEX_URL = "${INDEX}"\n[packages]\nsix = "*"\n`).net.length).toBe(1);
    expect(wide("PyPI", { Pipfile: `[pipenv]\nPIP_INDEX_URL = "${INDEX}"\n[packages]\nsix = "*"\n` })).toMatch(/may install it from/);
  });
  it("public: pypi.org's source only", () => {
    expect(wide("PyPI", { Pipfile: '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n[packages]\nsix = "*"\n' })).toBeNull();
  });
});

describe("Cargo's configuration: every spelling cargo 1.97 read (B5)", () => {
  for (const [name, cfg] of [
    ["dotted keys at the root", `source.crates-io.replace-with = "zq"\nsource.zq.registry = "${CRATES}"\n`],
    ["dotted keys under [source]", `[source]\ncrates-io.replace-with = "zq"\nzq.registry = "${CRATES}"\n`],
    ["inline tables under [source]", `[source]\ncrates-io = { replace-with = "zq" }\nzq = { registry = "${CRATES}" }\n`],
    ["multi-line strings", `[source.crates-io]\nreplace-with = """zq"""\n[source.zq]\nregistry = """${CRATES}"""\n`],
    ["literal strings and quoted keys", `[source."crates-io"]\n'replace-with' = 'zq'\n[source.zq]\nregistry = '${CRATES}'\n`],
    ["a named registry's index", `[source.crates-io]\nreplace-with = "zq"\n[registries]\nzq = { index = "${CRATES}" }\n`],
    ["a git replacement", '[source.crates-io]\nreplace-with = "zq"\n[source.zq]\ngit = "https://git.zqcorp.dev/crates"\n'],
    ["the net: the old `[registry] index`", `[registry]\nindex = "${CRATES}"\n`],
    ["the net: `replace-with` outside a source", '[source]\nreplace-with = "zq"\n'],
  ] as const) {
    it(`${name}: private`, () => expect(wide("crates.io", { ".cargo/config.toml": cfg })).not.toBeNull());
  }
  for (const [name, cfg] of [
    ["vendoring", '[source.crates-io]\nreplace-with = "vendored-sources"\n\n[source.vendored-sources]\ndirectory = "vendor"\n'],
    ["sparse protocol and net settings", '[registries.crates-io]\nprotocol = "sparse"\n[net]\ngit-fetch-with-cli = true\n'],
    ["a named registry nothing replaces crates.io with (its crates are private by Cargo.lock)", `[registries.zq]\nindex = "${CRATES}"\n[registry]\ndefault = "zq"\n`],
    ["crates.io's own index named", '[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://index.crates.io/"\n'],
  ] as const) {
    it(`${name}: public`, () => expect(wide("crates.io", { ".cargo/config.toml": cfg })).toBeNull());
  }
  it("the nearer file's replacement wins, as cargo merges them (a farther vendoring does not hide a nearer private one)", () => {
    const near = { file: "near", content: '[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "sparse+https://cargo.zqcorp.dev/"\n' };
    const far = { file: "far", content: '[source.crates-io]\nreplace-with = "vendored"\n[source.vendored]\ndirectory = "vendor"\n' };
    expect(cargoConfigPrivate([near, far], {}).mirror?.url).toMatch(/cargo\.zqcorp\.dev/);
  });
  it("[patch] tables in every spelling", () => {
    expect(cargoConfigFacts('[patch.crates-io]\nzq-a = { git = "https://git.zqcorp.dev/a" }\n[patch.crates-io.zq-b]\nregistry = "zq"\n[patch."https://github.com/x/y"]\nzq-c = { package = "zq-real", git = "https://git.zqcorp.dev/c" }\n').patched.map((p) => p.name)).toEqual(["zq-a", "zq-b", "zq-real"]);
  });
});

describe("a Cargo file that could not be read whole, given to the merge itself", () => {
  it("is not crates.io", () => {
    expect(cargoConfigPrivate([{ file: "c", content: `a = ${"{ b = ".repeat(40)}1${" }".repeat(40)}\n` }], {}).mirror?.unread).toBe(true);
  });
});

describe("YAML and TOML keys are unescaped before they are matched (B8)", () => {
  it("a pnpm-workspace.yaml key with an escape (js-yaml reads it)", () => {
    expect(wide("npm", { "pnpm-workspace.yaml": '"regi\\x73try": https://npm.zqcorp.dev/\n' })).toMatch(/npm\.zqcorp\.dev/);
  });
  it("a .yarnrc.yml key with an escape, an explicit key, a bunfig key with an escape", () => {
    expect(npmConfigFilePrivate("yarnrc", '"npm\\x52egistryServer": "https://npm.zqcorp.dev/"\n', {})).toBe(true);
    expect(npmConfigFilePrivate("yarnrc", "? npmRegistryServer\n: https://npm.zqcorp.dev/\n", {})).toBe(true);
    expect(npmConfigFilePrivate("yarnrc", "? npmRegistryServer\n: https://registry.yarnpkg.com\n", {})).toBe(false);
    expect(npmConfigFilePrivate("bunfig", '[install]\n"r\\u0065gistry" = "https://npm.zqcorp.dev/"\n', {})).toBe(true);
    expect(npmConfigFilePrivate("bunfig", '[install]\n"r\\u0065gistry" = "https://registry.npmjs.org/"\n', {})).toBe(false);
  });
});
