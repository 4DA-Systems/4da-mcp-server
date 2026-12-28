// SPDX-License-Identifier: Apache-2.0
/**
 * Every file a privacy decision is read from, with each key or line form that can make a name private, and the text git
 * writes for a merge of two of them (a1228-conflict-class.test.ts says what holds this table whole).
 */

export const NPM = "https://npm.zq-priv.invalid/";
const PYPI = "https://pypi.zq-priv.invalid/simple";
const CRATES = "sparse+https://cargo.zq-priv.invalid/index/";
const GIT = "git+https://git.zq-priv.invalid/l.git";
const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
export const PKG = J({ name: "x", version: "1.0.0", dependencies: { ms: "^2.0.0" } });
const PYPROJECT = '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["flask"]\n';
const CARGO = '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\n';
const POETRY = (body: string) => `[tool.poetry]\nname = "x"\nversion = "0.1.0"\n${body}`;

export interface Input {
  id: string;
  eco: "npm" | "PyPI" | "crates.io" | "Go";
  file: string;
  /** The whole file with `priv` or a public value in the place that decides. */
  text: (value: string) => string;
  priv: string;
  /** Two public values, so that the key changes on both sides of a merge. */
  pub: [string, string];
  beside?: Record<string, string>;
  /** The private name, zq-lib when not given, and a public one that the private value does not withhold with it (null: it withholds every name). */
  name?: string;
  open?: string | null;
}
/** A setting that stands for every package of the project: no other name is looked up beside it. */
const wide = null;
/** A uv workspace whose lock lists the member `a` and holds nothing it adds. */
const UV_BESIDE = { "pyproject.toml": '[project]\nname = "x"\nversion = "1"\ndependencies = ["idna"]\n[tool.uv.workspace]\nmembers = ["w/*"]\n', "uv.lock": 'version = 1\n\n[[package]]\nname = "x"\nversion = "1"\nsource = { editable = "." }\n\n[[package]]\nname = "a"\nversion = "1"\nsource = { editable = "w/a" }\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n' };
const lock = { npm: J({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" } } }) };

export const INPUTS: Input[] = [
  // npm, pnpm, Yarn, Bun: settings.
  { id: "npmrc registry", eco: "npm", file: ".npmrc", text: (v) => `fund=false\nregistry=${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "npmrc scope", eco: "npm", file: ".npmrc", text: (v) => `@zqorg:registry=${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, name: "@zqorg/lib", open: "lodash" },
  { id: "npmrc userconfig", eco: "npm", file: ".npmrc", text: (v) => `userconfig=${v}\n`, priv: "./zq.npmrc", pub: ["./a.npmrc", "./b.npmrc"], beside: { "package.json": PKG, "zq.npmrc": `registry=${NPM}\n`, "a.npmrc": "fund=false\n", "b.npmrc": "fund=false\n" }, open: wide },
  { id: "yarnrc registry", eco: "npm", file: ".yarnrc", text: (v) => `registry "${v}"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "yarnrc.yml npmRegistryServer", eco: "npm", file: ".yarnrc.yml", text: (v) => `nodeLinker: pnp\nnpmRegistryServer: "${v}"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "yarnrc.yml npmScopes", eco: "npm", file: ".yarnrc.yml", text: (v) => `npmScopes:\n  zqorg:\n    npmRegistryServer: "${v}"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, name: "@zqorg/lib", open: "lodash" },
  { id: "yarn environment file", eco: "npm", file: ".env.yarn", text: (v) => `ZQ_REGISTRY=${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG, ".yarnrc.yml": 'npmRegistryServer: "${ZQ_REGISTRY:-https://registry.npmjs.org}"\n' }, open: wide },
  { id: "bunfig registry", eco: "npm", file: "bunfig.toml", text: (v) => `[install]\nregistry = "${v}"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "bunfig scope", eco: "npm", file: "bunfig.toml", text: (v) => `[install.scopes]\nzqorg = "${v}"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, name: "@zqorg/lib", open: "lodash" },
  { id: "bun dotenv", eco: "npm", file: ".env", text: (v) => `GREETING=hello\nBUN_CONFIG_REGISTRY=${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "pnpm-workspace registries", eco: "npm", file: "pnpm-workspace.yaml", text: (v) => `packages:\n  - "p"\nregistries:\n  default: ${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "pnpm-workspace registry of a scope", eco: "npm", file: "pnpm-workspace.yaml", text: (v) => `packages:\n  - "p"\nregistries:\n  "@zqorg": ${v}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, name: "@zqorg/lib", open: "lodash" },
  // pnpm-workspace.yaml: where packages come from, at the root and below it.
  ...["", "s/"].flatMap((at): Input[] => {
    const root: Record<string, string> = at ? { "package.json": J({ name: "r" }) } : {};
    const place = at ? "below the root" : "at the root";
    return [
      { id: `pnpm-workspace packages, ${place}`, eco: "npm", file: `${at}pnpm-workspace.yaml`, text: (v) => `packages:\n  - "${v}"\n`, priv: "p", pub: ["a", "b"], beside: { ...root, [`${at}package.json`]: PKG, [`${at}p/package.json`]: J({ name: "zq-p" }), [`${at}a/package.json`]: J({ name: "zq-a" }) }, name: "zq-p", open: "lodash" },
      { id: `pnpm-workspace catalog, ${place}`, eco: "npm", file: `${at}pnpm-workspace.yaml`, text: (v) => `packages:\n  - "p"\ncatalog:\n  zq-lib: ${v}\n`, priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: { ...root, [`${at}package.json`]: J({ name: "x", dependencies: { "zq-lib": "catalog:" } }) }, open: "lodash" },
      { id: `pnpm-workspace catalogs, ${place}`, eco: "npm", file: `${at}pnpm-workspace.yaml`, text: (v) => `packages:\n  - "p"\ncatalogs:\n  q:\n    zq-lib: ${v}\n`, priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: { ...root, [`${at}package.json`]: J({ name: "x", dependencies: { "zq-lib": "catalog:q" } }) }, open: "lodash" },
      { id: `pnpm-workspace overrides, ${place}`, eco: "npm", file: `${at}pnpm-workspace.yaml`, text: (v) => `packages:\n  - "p"\noverrides:\n  zq-lib: ${v}\n`, priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: { ...root, [`${at}package.json`]: PKG }, open: "lodash" },
      { id: `package.json dependency, ${place}`, eco: "npm", file: `${at}package.json`, text: (v) => J({ name: "x", dependencies: { ms: "^2.0.0", "zq-lib": v } }), priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: root, open: "lodash" },
      { id: `package.json overrides, ${place}`, eco: "npm", file: `${at}package.json`, text: (v) => J({ name: "x", dependencies: { ms: "^2.0.0" }, overrides: { "zq-lib": v } }), priv: "file:../zq", pub: ["^1.0.0", "^1.1.0"], beside: root, open: "lodash" },
      { id: `package.json workspaces, ${place}`, eco: "npm", file: `${at}package.json`, text: (v) => J({ name: "x", dependencies: { ms: "^2.0.0" }, workspaces: [v] }), priv: "p", pub: ["a", "b"], beside: { ...root, [`${at}p/package.json`]: J({ name: "zq-p" }) }, name: "zq-p", open: "lodash" },
      { id: `package.json catalog, ${place}`, eco: "npm", file: `${at}package.json`, text: (v) => J({ name: "x", workspaces: { packages: ["p"], catalog: { "zq-lib": v } }, dependencies: { "zq-lib": "catalog:" } }), priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: root, open: "lodash" },
    ];
  }),
  { id: "package.json of a member, beside a lockfile", eco: "npm", file: "m/package.json", text: (v) => J({ name: "m", dependencies: { "zq-lib": v } }), priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: { "package.json": J({ name: "r", workspaces: ["m"] }), "package-lock.json": lock.npm }, open: "lodash" },
  { id: "package.json beside a lockfile", eco: "npm", file: "package.json", text: (v) => J({ name: "x", dependencies: { "zq-lib": v } }), priv: GIT, pub: ["^1.0.0", "^1.1.0"], beside: { "package-lock.json": lock.npm }, open: "lodash" },
  { id: "package-lock.json", eco: "npm", file: "package-lock.json", text: (v) => J({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/zq-lib": { version: "1.0.0", resolved: `${v}zq-lib/-/zq-lib-1.0.0.tgz` } } }), priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "yarn.lock", eco: "npm", file: "yarn.lock", text: (v) => `# yarn lockfile v1\n\n\nzq-lib@^1.0.0:\n  version "1.0.0"\n  resolved "${v}zq-lib/-/zq-lib-1.0.0.tgz#aaaa"\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "pnpm-lock.yaml", eco: "npm", file: "pnpm-lock.yaml", text: (v) => `lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      zq-lib:\n        specifier: ^1.0.0\n        version: 1.0.0\npackages:\n  zq-lib@1.0.0:\n    resolution: {integrity: sha512-x, tarball: ${v}zq-lib/-/zq-lib-1.0.0.tgz}\nsnapshots:\n  zq-lib@1.0.0: {}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  { id: "bun.lock", eco: "npm", file: "bun.lock", text: (v) => `{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "x" } },\n  "packages": {\n    "zq-lib": ["zq-lib@1.0.0", "${v}", {}, "sha512-x"],\n  }\n}\n`, priv: NPM, pub: ["https://registry.npmjs.org/", "https://registry.yarnpkg.com/"], beside: { "package.json": PKG }, open: wide },
  // Python.
  { id: "uv.toml index-url", eco: "PyPI", file: "uv.toml", text: (v) => `index-url = "${v}"\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "pyproject.toml": PYPROJECT }, open: wide },
  { id: "uv.toml index", eco: "PyPI", file: "uv.toml", text: (v) => `[[index]]\nurl = "${v}"\ndefault = true\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "pyproject.toml": PYPROJECT }, open: wide },
  ...["", "s/"].flatMap((at): Input[] => {
    const beside: Record<string, string> = at ? { "package.json": J({ name: "r" }) } : {};
    const place = at ? "below the root" : "at the root";
    const pub: [string, string] = ["https://pypi.org/simple", "https://pypi.org/simple/"];
    return [
      { id: `pyproject uv index, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => `${PYPROJECT}[[tool.uv.index]]\nname = "c"\nurl = "${v}"\ndefault = true\n`, priv: PYPI, pub, beside, open: wide },
      { id: `pyproject Poetry source, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => POETRY(`[tool.poetry.dependencies]\npython = "*"\nflask = "3"\n[[tool.poetry.source]]\nname = "c"\nurl = "${v}"\n`), priv: PYPI, pub, beside, open: wide },
      { id: `pyproject PDM source, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => `${PYPROJECT}[[tool.pdm.source]]\nname = "pypi"\nurl = "${v}"\n`, priv: PYPI, pub, beside, open: wide },
      { id: `pyproject direct reference, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => `[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["zq-lib${v}"]\n`, priv: ` @ ${GIT}`, pub: [">=1", ">=2"], beside, open: "requests" },
      { id: `pyproject uv source, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => `[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["zq-lib"]\n[tool.uv.sources]\nzq-lib = { ${v} }\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nexplicit = true\n`, priv: 'git = "https://git.zq-priv.invalid/l.git"', pub: ['index = "pypi"', "index = 'pypi'"], beside, open: "requests" },
      { id: `pyproject Poetry dependency, ${place}`, eco: "PyPI", file: `${at}pyproject.toml`, text: (v) => POETRY(`[tool.poetry.dependencies]\npython = "*"\nzq-lib = ${v}\n`), priv: '{ path = "../zq" }', pub: ['"^1"', '"^1.1"'], beside, open: "requests" },
    ];
  }),
  { id: "Pipfile source", eco: "PyPI", file: "Pipfile", text: (v) => `[[source]]\nname = "c"\nurl = "${v}"\nverify_ssl = true\n[packages]\nflask = "*"\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], open: wide },
  { id: "Pipfile git", eco: "PyPI", file: "Pipfile", text: (v) => `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n[packages]\nzq-lib = ${v}\n`, priv: '{ git = "https://git.zq-priv.invalid/l.git" }', pub: ['"*"', '"==1.0.0"'], open: "requests" },
  { id: "Pipfile path", eco: "PyPI", file: "Pipfile", text: (v) => `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n[packages]\nzq-lib = ${v}\n`, priv: '{ path = "../zq" }', pub: ['"*"', '"==1.0.0"'], open: "requests" },
  { id: "Pipfile file", eco: "PyPI", file: "Pipfile", text: (v) => `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n[packages]\nzq-lib = ${v}\n`, priv: '{ file = "../zq-1.0.0-py3-none-any.whl" }', pub: ['"*"', '"==1.0.0"'], open: "requests" },
  { id: "pyproject uv source, of a member beside a uv.lock", eco: "PyPI", file: "w/a/pyproject.toml", text: (v) => `[project]\nname = "a"\nversion = "1"\ndependencies = ["zq-lib"]\n[tool.uv.sources]\nzq-lib = { ${v} }\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nexplicit = true\n`, priv: 'git = "https://git.zq-priv.invalid/l.git"', pub: ['index = "pypi"', "index = 'pypi'"], beside: UV_BESIDE, open: "requests" },
  { id: "pyproject direct reference, of a member beside a uv.lock", eco: "PyPI", file: "w/a/pyproject.toml", text: (v) => `[project]\nname = "a"\nversion = "1"\ndependencies = ["zq-lib${v}"]\n`, priv: ` @ ${GIT}`, pub: [">=1", ">=2"], beside: UV_BESIDE, open: "requests" },
  { id: "pyproject uv index, of a member beside a uv.lock", eco: "PyPI", file: "w/a/pyproject.toml", text: (v) => `[project]\nname = "a"\nversion = "1"\ndependencies = ["idna"]\n[[tool.uv.index]]\nname = "c"\nurl = "${v}"\ndefault = true\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: UV_BESIDE, open: wide },
  { id: "pipenv dotenv", eco: "PyPI", file: ".env", text: (v) => `PIPENV_PYPI_MIRROR=${v}\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { Pipfile: '[packages]\nflask = "*"\n' }, open: wide },
  { id: "pip.conf of a virtual environment", eco: "PyPI", file: process.platform === "win32" ? ".venv/pip.ini" : ".venv/pip.conf", text: (v) => `[global]\nindex-url = ${v}\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "requirements.txt": "flask==3.0.0\n", ".venv/pyvenv.cfg": "home = /x\n" }, open: wide },
  { id: "requirements index", eco: "PyPI", file: "requirements.txt", text: (v) => `--index-url ${v}\nflask==3.0.0\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], open: wide },
  { id: "requirements include", eco: "PyPI", file: "base.txt", text: (v) => `--index-url ${v}\nflask==3.0.0\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "requirements.txt": "-r base.txt\nidna==3.0\n" }, open: wide },
  { id: "requirements constraint", eco: "PyPI", file: "c.txt", text: (v) => `--index-url ${v}\nflask==3.0.0\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "requirements.txt": "-c c.txt\nidna==3.0\n" }, open: wide },
  { id: "requirements reference", eco: "PyPI", file: "requirements.txt", text: (v) => `flask==3.0.0\nzq-lib${v}\n`, priv: ` @ ${GIT}`, pub: ["==1.0.0", "==1.1.0"], open: "requests" },
  { id: "uv.lock", eco: "PyPI", file: "uv.lock", text: (v) => `version = 1\n\n[[package]]\nname = "zq-lib"\nversion = "1.0.0"\nsource = { registry = "${v}" }\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "pyproject.toml": PYPROJECT }, open: wide },
  { id: "poetry.lock", eco: "PyPI", file: "poetry.lock", text: (v) => `[[package]]\nname = "zq-lib"\nversion = "1.0.0"\noptional = false\npython-versions = "*"\nfiles = []\n\n[package.source]\ntype = "legacy"\nurl = "${v}"\nreference = "c"\n\n[metadata]\nlock-version = "2.0"\npython-versions = "*"\ncontent-hash = "a"\n`, priv: PYPI, pub: ["https://pypi.org/simple", "https://pypi.org/simple/"], beside: { "pyproject.toml": POETRY('[tool.poetry.dependencies]\npython = "*"\n') }, open: wide },
  { id: "pdm.lock", eco: "PyPI", file: "pdm.lock", text: (v) => `[metadata]\nlock_version = "4.5"\n\n[[package]]\nname = "zq-lib"\nversion = "1.0.0"\n${v}\n`, priv: 'git = "https://git.zq-priv.invalid/l.git"', pub: ['summary = "a"', 'summary = "b"'], beside: { "pyproject.toml": PYPROJECT }, open: "requests" },
  { id: "Pipfile.lock", eco: "PyPI", file: "Pipfile.lock", text: (v) => J({ _meta: { hash: { sha256: "a" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }, { name: "c", url: PYPI, verify_ssl: true }, { name: "mirror", url: "https://pypi.org/simple/", verify_ssl: true }] }, default: { "zq-lib": { version: "==1.0.0", index: v } }, develop: {} }), priv: "c", pub: ["pypi", "mirror"], beside: { Pipfile: '[packages]\nflask = "*"\n' }, open: wide },
  // Cargo.
  { id: "Cargo configuration source", eco: "crates.io", file: ".cargo/config.toml", text: (v) => `[source.crates-io]\nreplace-with = "p"\n[source.p]\nregistry = "${v}"\n`, priv: CRATES, pub: ["sparse+https://index.crates.io/", "https://github.com/rust-lang/crates.io-index"], beside: { "Cargo.toml": CARGO, "src/lib.rs": "" }, open: wide },
  { id: "Cargo configuration patch", eco: "crates.io", file: ".cargo/config.toml", text: (v) => `[patch.crates-io]\nzq-lib = { ${v} }\n`, priv: 'git = "https://git.zq-priv.invalid/l.git"', pub: ['version = "1"', 'version = "2"'], beside: { "Cargo.toml": CARGO, "src/lib.rs": "" }, open: "rand" },
  { id: "Cargo.toml registry", eco: "crates.io", file: "Cargo.toml", text: (v) => `${CARGO}zq-lib = ${v}\n`, priv: '{ version = "1", registry = "corp" }', pub: ['"1"', '"1.0.1"'], beside: { "src/lib.rs": "" }, open: "rand" },
  { id: "Cargo.toml patch", eco: "crates.io", file: "Cargo.toml", text: (v) => `${CARGO}[patch.crates-io]\nzq-lib = { ${v} }\n`, priv: 'path = "../zq"', pub: ['version = "1"', 'version = "2"'], beside: { "src/lib.rs": "" }, open: "rand" },
  { id: "Cargo.toml of a member", eco: "crates.io", file: "m/Cargo.toml", text: (v) => `[package]\nname = "m"\nversion = "0.1.0"\n[dependencies]\nzq-lib = ${v}\n`, priv: '{ git = "https://git.zq-priv.invalid/l.git" }', pub: ['"1"', '"1.0.1"'], beside: { "Cargo.toml": '[workspace]\nmembers = ["m"]\n', "m/src/lib.rs": "" }, open: "rand" },
  { id: "Cargo.toml below the root", eco: "crates.io", file: "s/Cargo.toml", text: (v) => `${CARGO}zq-lib = ${v}\n`, priv: '{ git = "https://git.zq-priv.invalid/l.git" }', pub: ['"1"', '"1.0.1"'], beside: { "package.json": J({ name: "r" }) }, open: "rand" },
  { id: "Cargo.lock", eco: "crates.io", file: "Cargo.lock", text: (v) => `version = 3\n\n[[package]]\nname = "x"\nversion = "0.1.0"\ndependencies = ["zq-lib"]\n\n[[package]]\nname = "zq-lib"\nversion = "1.0.0"\nsource = "${v}"\nchecksum = "aa"\n`, priv: CRATES, pub: ["registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io/"], beside: { "Cargo.toml": CARGO, "src/lib.rs": "" }, open: wide },
  // Go.
  { id: "go.mod replace", eco: "Go", file: "go.mod", text: (v) => `module example.com/x\n\ngo 1.22\n\nrequire example.com/zq/lib v1.0.0\n\nreplace example.com/zq/lib => ${v}\n`, priv: "./lib", pub: ["example.com/zq/lib v1.0.1", "example.com/zq/lib v1.0.2"], beside: { "lib/go.mod": "module example.com/zq/lib\n" }, name: "example.com/zq/lib", open: wide },
  { id: "go.work replace", eco: "Go", file: "go.work", text: (v) => `go 1.22\n\nuse .\n\nreplace example.com/zq/lib => ${v}\n`, priv: "./.lib", pub: ["example.com/zq/lib v1.0.1", "example.com/zq/lib v1.0.2"], beside: { "go.mod": "module example.com/x\n\ngo 1.22\n" }, name: "example.com/zq/lib", open: wide },
];

export type Style = "merge" | "diff3" | "zdiff3" | "crlf";
/** The text git writes for a merge of two files that differ from `base` in one place: common lines stay, the rest is one block. */
export function merged(base: string, ours: string, theirs: string, style: Style = "merge"): string {
  const [b, o, t] = [base, ours, theirs].map((x) => x.split("\n"));
  let head = 0;
  while (head < Math.min(b.length, o.length, t.length) && o[head] === t[head] && b[head] === o[head]) head++;
  let tail = 0;
  while (tail < Math.min(b.length, o.length, t.length) - head && o[o.length - 1 - tail] === t[t.length - 1 - tail] && b[b.length - 1 - tail] === o[o.length - 1 - tail]) tail++;
  const middle = (x: string[]) => x.slice(head, x.length - tail);
  const lines = [...o.slice(0, head), "<<<<<<< HEAD", ...middle(o), ...(style === "diff3" || style === "zdiff3" ? ["||||||| base", ...middle(b)] : []), "=======", ...middle(t), ">>>>>>> feature/x", ...o.slice(o.length - tail)];
  return lines.join(style === "crlf" ? "\r\n" : "\n");
}
