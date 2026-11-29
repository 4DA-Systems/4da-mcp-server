// SPDX-License-Identifier: Apache-2.0
/**
 * Round 39 (Part B): the unknown-key sweep. For each kind the hook reads (the five promised manifest
 * kinds and the configuration file formats), a made-up key, table, directive or value form is put at
 * each place the hook's reader visits, with a requirement-looking value, and the Write that makes the
 * file is judged by the hook. Each place carries the record of the audit table in the hook's notes
 * (WHERE AN UNKNOWN THING GOES AHEAD, AND WHY) when something unknown there is inert by construction
 * or a stated limit, and null when it must be held. A case that goes ahead at a place with no record
 * is a fault. Shared by src/__tests__/a1125-w2-hook-round39-sweep.test.ts (at least 300 cases a kind)
 * and bench/hook-diff/unknown-sweep.mjs (5,000 a kind).
 */

import { rng } from "./rng.mjs";

/** The ledger every case is judged against: a proceed answer for each release the base files name. */
export const SWEEP_LEDGER = [
  { ecosystem: "npm", package: "ms", version: "2.1.3", verdict: "proceed" },
  { ecosystem: "crates.io", package: "itoa", version: "1.0.11", requested: "=1.0.11", verdict: "proceed" },
  { ecosystem: "crates.io", package: "itoa", version: "1.0.11", verdict: "proceed" },
  { ecosystem: "crates.io", package: "ryu", version: "1.0.18", requested: "1.0.18", verdict: "proceed" },
  { ecosystem: "PyPI", package: "six", version: "1.16.0", verdict: "proceed" },
  { ecosystem: "PyPI", package: "hatchling", version: "1.25.0", verdict: "proceed" },
  { ecosystem: "PyPI", package: "attrs", version: "23.2.0", verdict: "proceed" },
  { ecosystem: "Go", package: "golang.org/x/text", version: "v0.14.0", verdict: "proceed" },
  { ecosystem: "Go", package: "golang.org/x/mod", version: "v0.17.0", verdict: "proceed" },
];

const TOML_VALUES = ['["idna==2.5"]', '{ version = "1.0.0" }', '{ zq = "1.0.0" }', '"x@1.0.0"', '"https://example.com/x-1.0.0.tgz"', '"1.0.0"', '"zq:1.0.0"', '[{ version = "1.0.0" }]', "true"];
const JSON_VALUES = [["idna==2.5"], { version: "1.0.0" }, "x@1.0.0", "https://example.com/x-1.0.0.tgz", "1.0.0", "zq:1.0.0", 1, null];
const YAML_VALUES = ["x@1.0.0", "'https://example.com/x-1.0.0.tgz'", "1.0.0", "zq:1.0.0", "'idna==2.5'", '["idna==2.5"]', "{version: 1.0.0}"];
const INI_VALUES = ["x@1.0.0", "https://example.com/x-1.0.0.tgz", "1.0.0", "true", "idna==2.5"];

/** A made-up key: never one any reader or tool documents. */
function madeUp(r) {
  const letters = "abcdefghijklmnopqrstuvwxyz";
  let k = "zq";
  for (let i = 0, n = 1 + r.int(6); i < n; i++) k += letters[r.int(26)];
  if (r.chance(0.3)) k += String(r.int(100));
  return k;
}

/** Inserts `line` after the line that is exactly `header` (or at the start for null, at the end for ""). */
function after(base, header, line) {
  if (header === null) return `${line}\n${base}`;
  if (header === "") return `${base}\n${line}\n`;
  const at = base.indexOf(`\n${header}\n`);
  const start = base.startsWith(`${header}\n`) ? 0 : at < 0 ? -1 : at + 1;
  if (start < 0) throw new Error(`no header ${header}`);
  const end = start + header.length + 1;
  return `${base.slice(0, end)}${line}\n${base.slice(end)}`;
}

// ---------------------------------------------------------------------------------------------
// package.json
const NPM_BASE = {
  name: "demo",
  version: "1.0.0",
  scripts: { test: "vitest" },
  dependencies: { ms: "2.1.3" },
  devDependencies: { ms: "2.1.3" },
  optionalDependencies: {},
  peerDependencies: {},
  peerDependenciesMeta: {},
  dependenciesMeta: {},
  overrides: { ms: "2.1.3", parent: {} },
  resolutions: {},
  pnpm: { overrides: {}, packageExtensions: { "foo@1": { dependencies: {} } } },
  packageExtensions: { "bar@1": { dependencies: {}, peerDependenciesMeta: {} } },
  workspaces: { packages: ["packages/*"], catalog: {}, catalogs: { x: {} } },
  engines: { node: ">=20" },
  devEngines: {},
  publishConfig: {},
  bin: {},
  exports: {},
  config: {},
};
const NPM_PLACES = [
  { at: [], record: "npm-top" },
  { at: ["bin"], record: "npm-top" },
  { at: ["exports"], record: "npm-top" },
  { at: ["config"], record: "npm-top" },
  { at: ["dependencies"], record: null },
  { at: ["devDependencies"], record: null },
  { at: ["optionalDependencies"], record: null },
  { at: ["peerDependencies"], record: null },
  { at: ["overrides"], record: null },
  { at: ["overrides", "parent"], record: null },
  { at: ["resolutions"], record: null },
  { at: ["pnpm"], record: null },
  { at: ["pnpm", "overrides"], record: null },
  { at: ["pnpm", "packageExtensions"], record: null },
  { at: ["pnpm", "packageExtensions", "foo@1"], record: null },
  { at: ["pnpm", "packageExtensions", "foo@1", "dependencies"], record: null },
  { at: ["packageExtensions"], record: null },
  { at: ["packageExtensions", "bar@1"], record: null },
  { at: ["packageExtensions", "bar@1", "dependencies"], record: null },
  { at: ["packageExtensions", "bar@1", "peerDependenciesMeta"], record: "npm-meta" },
  { at: ["workspaces"], record: null },
  { at: ["workspaces", "catalog"], record: null },
  { at: ["workspaces", "catalogs", "x"], record: null },
  { at: ["scripts"], record: "npm-user-script" },
  { at: ["peerDependenciesMeta"], record: "npm-meta" },
  { at: ["dependenciesMeta"], record: "npm-meta" },
  { at: ["engines"], record: "npm-engines" },
  { at: ["devEngines"], record: "npm-engines" },
  { at: ["publishConfig"], record: "npm-publish" },
];
function npmCase(r) {
  const place = r.pick(NPM_PLACES);
  const doc = structuredClone(NPM_BASE);
  let o = doc;
  for (const k of place.at) o = o[k];
  const value = structuredClone(r.pick(JSON_VALUES));
  o[madeUp(r)] = value;
  return { file: "package.json", place: `package.json ${place.at.join(".") || "(top)"}`, record: place.record, before: `${JSON.stringify(NPM_BASE, null, 2)}\n`, after: `${JSON.stringify(doc, null, 2)}\n` };
}

// ---------------------------------------------------------------------------------------------
// Cargo.toml
const CARGO_BASE = [
  "[package]",
  'name = "demo"',
  'version = "0.1.0"',
  'edition = "2021"',
  "",
  "[dependencies]",
  'itoa = "=1.0.11"',
  "",
  "[dependencies.ryu]",
  'version = "1.0.18"',
  "",
  "[dev-dependencies]",
  "",
  "[build-dependencies]",
  "",
  "[target.'cfg(unix)']",
  "",
  "[target.'cfg(unix)'.dependencies]",
  "",
  "[workspace]",
  "",
  "[workspace.dependencies]",
  "",
  "[workspace.package]",
  "",
  "[patch.crates-io]",
  "",
  "[replace]",
  "",
  "[features]",
  "default = []",
  "",
  "[profile.release]",
  "opt-level = 3",
  "",
  "[lib]",
  'path = "src/lib.rs"',
  "",
  "[badges]",
  "",
  "[lints.rust]",
  "",
].join("\n");
const CARGO_PLACES = [
  { header: null, record: null, what: "(top)" },
  { header: "", table: true, record: null, what: "(a new top-level table)" },
  { header: "[package]", record: "cargo-ignored" },
  { header: "[dependencies]", record: null },
  { header: "[dependencies.ryu]", record: null },
  { header: "[dev-dependencies]", record: null },
  { header: "[build-dependencies]", record: null },
  { header: "[target.'cfg(unix)']", record: "cargo-ignored" },
  { header: "[target.'cfg(unix)'.dependencies]", record: null },
  { header: "[workspace]", record: "cargo-ignored" },
  { header: "[workspace.dependencies]", record: null },
  { header: "[workspace.package]", record: "cargo-metadata" },
  { header: "[patch.crates-io]", record: null },
  { header: "[replace]", record: null },
  { header: "[features]", record: "cargo-features" },
  { header: "[profile.release]", record: "cargo-build-options" },
  { header: "[lib]", record: "cargo-build-options" },
  { header: "[badges]", record: "cargo-metadata" },
  { header: "[lints.rust]", record: "cargo-metadata" },
];
function tomlLine(r, key, value) {
  // A dotted key or a quoted one now and then: the reader decodes them to the same parts.
  const form = r.int(4);
  if (form === 1) return `${key}.zqx = ${value}`;
  if (form === 2) return `"${key}" = ${value}`;
  return `${key} = ${value}`;
}
function tomlCase(r, file, base, places) {
  const place = r.pick(places);
  const key = madeUp(r);
  const value = r.pick(TOML_VALUES);
  // A dynamic place names the made-up key as a field of the list (beside a free name now and then).
  const line = place.dynamic ? `${r.chance(0.5) ? '"dynamic"' : "dynamic"} = [${r.chance(0.5) ? '"readme", ' : ""}"${key}"]` : null;
  const text = place.table ? `${base}\n[${key}]\nx = ${value}\n` : after(base, place.header, line ?? tomlLine(r, key, value));
  return { file, place: `${file} ${place.what ?? place.header}`, record: place.record, before: base, after: text };
}

// ---------------------------------------------------------------------------------------------
// pyproject.toml
const PY_BASE = [
  "[build-system]",
  'requires = ["hatchling==1.25.0"]',
  'build-backend = "hatchling.build"',
  "",
  "[project]",
  'name = "demo"',
  'version = "0.1.0"',
  'dependencies = ["six==1.16.0"]',
  "",
  "[project.optional-dependencies]",
  'dev = ["six==1.16.0"]',
  "",
  "[project.urls]",
  'Home = "https://example.com"',
  "",
  "[dependency-groups]",
  'test = ["six==1.16.0"]',
  "",
  "[tool.ruff]",
  "line-length = 100",
  "",
  "[tool.pytest.ini_options]",
  'addopts = "-q"',
  "",
  "[tool.coverage.run]",
  "branch = true",
  "",
  "[tool.uv]",
  "dev-dependencies = []",
  "",
  "[tool.uv.sources.six]",
  'path = "../six"',
  "",
  "[tool.poetry]",
  'name = "demo"',
  "",
  "[tool.poetry.dependencies]",
  'python = "^3.10"',
  "",
  "[tool.poetry.dependencies.attrs]",
  'version = "23.2.0"',
  "",
  "[tool.poetry.group.dev.dependencies]",
  "",
  "[tool.hatch.envs.default]",
  "",
  "[tool.hatch.envs.default.env-vars]",
  "",
  "[tool.hatch.envs.default.scripts]",
  "",
  "[tool.poetry.urls]",
  "",
  "[[tool.uv.index]]",
  'name = "pypi"',
  'url = "https://pypi.org/simple"',
  "",
  "[tool.setuptools.dynamic]",
  "",
  "[tool.hatch.build.targets.wheel]",
  'packages = ["src/demo"]',
  "",
  "[tool.pdm.scripts]",
  "",
  "[tool.setuptools]",
  "",
  "[tool.zqtool]",
  "x = 1",
  "",
].join("\n");
const PY_PLACES = [
  { header: null, record: null, what: "(top)" },
  { header: "", table: true, record: null, what: "(a new top-level table)" },
  { header: "[build-system]", record: null },
  { header: "[project]", record: null },
  // Round 41 (F1): a made-up name in [project] dynamic (read as a list of field names, PY_DYNAMIC_FREE_FIELDS free).
  { header: "[project]", record: null, what: "[project] dynamic", dynamic: true },
  { header: "[project.optional-dependencies]", record: null },
  { header: "[project.urls]", record: "py-project-metadata" },
  { header: "[dependency-groups]", record: null },
  { header: "[tool.ruff]", record: "py-inert-tool" },
  { header: "[tool.pytest.ini_options]", record: "py-inert-tool" },
  { header: "[tool.coverage.run]", record: "py-inert-tool" },
  { header: "[tool.uv]", record: null },
  { header: "[tool.uv.sources.six]", record: null },
  { header: "[tool.poetry]", record: null },
  { header: "[tool.poetry.dependencies]", record: null },
  { header: "[tool.poetry.dependencies.attrs]", record: null },
  { header: "[tool.poetry.group.dev.dependencies]", record: null },
  { header: "[tool.hatch.envs.default]", record: null },
  { header: "[tool.hatch.envs.default.env-vars]", record: null },
  { header: "[tool.hatch.envs.default.scripts]", record: "py-user-script" },
  { header: "[tool.poetry.urls]", record: "py-project-metadata" },
  { header: "[[tool.uv.index]]", record: null },
  { header: "[tool.setuptools.dynamic]", record: null },
  { header: "[tool.hatch.build.targets.wheel]", record: null },
  { header: "[tool.pdm.scripts]", record: "py-user-script" },
  { header: "[tool.setuptools]", record: null },
  { header: "[tool.zqtool]", record: null },
];

// ---------------------------------------------------------------------------------------------
// go.mod and go.work
const GO_BASE = ["module example.com/demo", "", "go 1.22", "", "toolchain go1.22.4", "", "require (", "\tgolang.org/x/text v0.14.0", ")", "", "require golang.org/x/mod v0.17.0", "", "replace (", "\tgolang.org/x/net => ./net", ")", "", "exclude golang.org/x/crypto v0.1.0", "", "retract (", "\tv0.0.1", ")", "", "godebug default=go1.21", ""].join("\n");
const GO_WORK_BASE = ["go 1.22", "", "use ./a", "", "replace golang.org/x/net => ./net", ""].join("\n");
const GO_VALUES = ["v1.0.0", "latest", "x@1.0.0", "https://example.com/x-1.0.0.tgz", "v1.0.0 zq", "master", ">=v1.0.0"];
const GO_PLACES = [
  { what: "a directive of its own", record: null, make: (k, v) => ({ line: `${k} example.com/${k} ${v}`, header: "" }) },
  { what: "a line in a require block", record: null, make: (k, v) => ({ line: `\texample.com/${k} ${v}`, header: "require (" }) },
  { what: "a require line", record: null, make: (k, v) => ({ line: `require example.com/${k} ${v}`, header: "" }) },
  { what: "a line in a replace block", record: null, make: (k, v) => ({ line: `\texample.com/${k} => example.com/${k}2 ${v}`, header: "replace (" }) },
  { what: "a line in a retract block", record: "go-retract", make: (_k, v) => ({ line: `\t${v.split(" ")[0]}`, header: "retract (" }) },
  { what: "a replace line", record: null, make: (k, v) => ({ line: `replace example.com/${k} => example.com/${k}2 ${v}`, header: "" }) },
  { what: "an exclude line", record: null, make: (k, v) => ({ line: `exclude example.com/${k} ${v}`, header: "" }) },
  { what: "a block of a made-up directive", record: null, make: (k, v) => ({ line: `${k} (\n\texample.com/${k} ${v}\n)`, header: "" }) },
  { what: "a retract line", record: "go-retract", make: (_k, v) => ({ line: `retract ${v.split(" ")[0]}`, header: "" }) },
  { what: "a godebug line", record: "go-godebug", make: (k, v) => ({ line: `godebug ${k}=${v.split(" ")[0]}`, header: "" }) },
];
const GO_WORK_PLACES = [
  { what: "a go.work directive of its own", record: null, make: (k, v) => ({ line: `${k} example.com/${k} ${v}`, header: "" }) },
  { what: "a go.work require line", record: null, make: (k, v) => ({ line: `require example.com/${k} ${v}`, header: "" }) },
  { what: "a go.work replace line", record: null, make: (k, v) => ({ line: `replace example.com/${k} => example.com/${k}2 ${v}`, header: "" }) },
  { what: "a go.work use line", record: "go-use", make: (k) => ({ line: `use ./${k}`, header: "" }) },
];
function goCase(r) {
  const work = r.chance(0.25);
  const place = r.pick(work ? GO_WORK_PLACES : GO_PLACES);
  const k = madeUp(r);
  const { line, header } = place.make(k, r.pick(GO_VALUES));
  const base = work ? GO_WORK_BASE : GO_BASE;
  return { file: work ? "go.work" : "go.mod", place: `${work ? "go.work" : "go.mod"} ${place.what}`, record: place.record, before: base, after: after(base, header, line) };
}

// ---------------------------------------------------------------------------------------------
// pnpm-workspace.yaml
const PNPM_BASE = ["packages:", "  - 'packages/*'", "catalog:", "  ms: 2.1.3", "catalogs:", "  react:", "    ms: 2.1.3", "overrides:", "  ms: 2.1.3", "packageExtensions:", "  foo@1:", "    dependencies:", "      ms: 2.1.3", "configDependencies:", "  ms: 2.1.3", "onlyBuiltDependencies:", "  - esbuild", "peerDependencyRules:", "  ignoreMissing:", "    - x", ""].join("\n");
const PNPM_PLACES = [
  { header: null, indent: "", record: null, what: "(top)" },
  { header: "catalog:", indent: "  ", record: null },
  { header: "catalogs:", indent: "  ", record: null },
  { header: "  react:", indent: "    ", record: null },
  { header: "overrides:", indent: "  ", record: null },
  { header: "packageExtensions:", indent: "  ", record: null },
  { header: "  foo@1:", indent: "    ", record: null },
  { header: "    dependencies:", indent: "      ", record: null },
  { header: "configDependencies:", indent: "  ", record: null },
  { header: "peerDependencyRules:", indent: "  ", record: "pnpm-inert-key" },
];
function pnpmCase(r) {
  const place = r.pick(PNPM_PLACES);
  const line = `${place.indent}${madeUp(r)}: ${r.pick(YAML_VALUES)}`;
  return { file: "pnpm-workspace.yaml", place: `pnpm-workspace.yaml ${place.what ?? place.header.trim()}`, record: place.record, before: PNPM_BASE, after: after(PNPM_BASE, place.header, line) };
}

// ---------------------------------------------------------------------------------------------
// The configuration file formats.
const CONFIGS = {
  ini: [
    { file: ".npmrc", base: "fund=false\naudit=false\n", places: [{ header: null, record: null, what: "(top)" }, { header: "", section: true, record: null, what: "(a section)" }] },
    { file: "pip.ini", base: "[global]\ntimeout = 60\n", places: [{ header: "[global]", record: null }, { header: "", section: true, record: null, what: "(a section)" }] },
    { file: "pip.conf", base: "[global]\ntimeout = 60\n", places: [{ header: "[global]", record: null }, { header: "", section: true, record: null, what: "(a section)" }] },
  ],
  yarnrc: [{ file: ".yarnrc", base: 'save-prefix "^"\n', places: [{ header: null, record: null, what: "(top)" }] }],
  yaml: [{ file: ".yarnrc.yml", base: "nodeLinker: node-modules\nenableTelemetry: false\npackageExtensions:\n  foo@1:\n    dependencies:\n      ms: 2.1.3\n", places: [{ header: null, indent: "", record: null, what: "(top)" }, { header: "packageExtensions:", indent: "  ", record: null }, { header: "    dependencies:", indent: "      ", record: null }] }],
  toml: [
    { file: "bunfig.toml", base: "telemetry = false\n\n[install]\nexact = true\n\n[install.cache]\ndir = \".cache\"\n\n[test]\ncoverage = true\n\n[run]\nsilent = true\n", places: [{ header: null, record: null, what: "(top)" }, { header: "[install]", record: null }, { header: "[install.cache]", record: "bunfig-cache-test-run" }, { header: "[test]", record: "bunfig-cache-test-run" }, { header: "[run]", record: "bunfig-cache-test-run" }, { header: "", table: true, record: null, what: "(a new table)" }] },
    { file: ".cargo/config.toml", base: "[build]\njobs = 4\n\n[term]\nverbose = false\n\n[profile.release]\nlto = true\n\n[target.x86_64-unknown-linux-gnu]\nrustflags = []\n\n[cargo-new]\nvcs = \"git\"\n\n[net]\nretry = 3\n\n[registries]\n", places: [{ header: null, record: null, what: "(top)" }, { header: "[build]", record: "cargo-config-build" }, { header: "[term]", record: "cargo-config-build" }, { header: "[profile.release]", record: "cargo-config-build" }, { header: "[target.x86_64-unknown-linux-gnu]", record: "cargo-config-build" }, { header: "[cargo-new]", record: "cargo-config-build" }, { header: "[net]", record: null }, { header: "[registries]", record: null }, { header: "", table: true, record: null, what: "(a new table)" }] },
    { file: "uv.toml", base: 'cache-dir = ".cache"\n', places: [{ header: null, record: null, what: "(top)" }, { header: "", table: true, record: null, what: "(a new table)" }] },
    { file: "poetry.toml", base: "[virtualenvs]\nin-project = true\n", places: [{ header: null, record: null, what: "(top)" }, { header: "[virtualenvs]", record: "poetry-virtualenvs" }, { header: "", table: true, record: null, what: "(a new table)" }] },
  ],
  code: [{ file: ".pnpmfile.cjs", base: "module.exports = {};\n", places: [{ header: "", record: null, what: "(a line)" }] }],
};
function configCase(r, format) {
  const c = r.pick(CONFIGS[format]);
  const place = r.pick(c.places);
  const key = madeUp(r);
  let line;
  if (format === "ini") line = place.section ? `[${key}]\nindex-url = ${r.pick(INI_VALUES)}` : `${key}=${r.pick(INI_VALUES)}`;
  else if (format === "yarnrc") line = `${key} "${r.pick(INI_VALUES)}"`;
  else if (format === "yaml") line = `${place.indent}${key}: ${r.pick(YAML_VALUES)}`;
  else if (format === "toml") {
    const value = r.pick(TOML_VALUES);
    if (place.table) return { file: c.file, place: `${c.file} ${place.what}`, record: place.record, before: c.base, after: `${c.base}\n[${key}]\nx = ${value}\n` };
    line = tomlLine(r, key, value);
  } else line = `module.exports.${key} = ${JSON.stringify(r.pick(INI_VALUES))};`;
  return { file: c.file, place: `${c.file} ${place.what ?? place.header}`, record: place.record, before: c.base, after: after(c.base, place.header, line) };
}

/** Each record of the audit table a place names: inert by construction, or a limit THE CONTRACT states. */
export const SWEEP_RECORD_KINDS = Object.freeze({
  "npm-top": "inert",
  "npm-user-script": "limit",
  "npm-meta": "inert",
  "npm-engines": "inert",
  "npm-publish": "inert",
  "cargo-ignored": "inert",
  "cargo-metadata": "inert",
  "cargo-features": "inert",
  "cargo-build-options": "inert",
  "py-project-metadata": "inert",
  "py-inert-tool": "inert",
  "py-user-script": "limit",
  "go-retract": "inert",
  "go-godebug": "inert",
  "go-use": "inert",
  "pnpm-inert-key": "inert",
  "bunfig-cache-test-run": "inert",
  "cargo-config-build": "limit",
  "poetry-virtualenvs": "inert",
});

/** The kinds swept, each a manifest kind or a configuration file format. */
export const SWEEP_KINDS = Object.freeze(["package.json", "Cargo.toml", "pyproject.toml", "go.mod", "pnpm-workspace.yaml", "config:ini", "config:yarnrc", "config:yaml", "config:toml", "config:code"]);

/** `count` cases of one kind from `seed`: { file, place, record, before, after }. */
export function sweepCases(kind, seed, count) {
  const r = rng(seed * 7919 + SWEEP_KINDS.indexOf(kind) * 104729);
  const make = {
    "package.json": () => npmCase(r),
    "Cargo.toml": () => tomlCase(r, "Cargo.toml", CARGO_BASE, CARGO_PLACES),
    "pyproject.toml": () => tomlCase(r, "pyproject.toml", PY_BASE, PY_PLACES),
    "go.mod": () => goCase(r),
    "pnpm-workspace.yaml": () => pnpmCase(r),
  }[kind] ?? (() => configCase(r, kind.slice("config:".length)));
  return Array.from({ length: count }, make);
}

/** Each kind's base files, each of which must go ahead unchanged and as a re-save (the control). */
export function sweepBases() {
  const out = [
    { file: "package.json", text: `${JSON.stringify(NPM_BASE, null, 2)}\n` },
    { file: "Cargo.toml", text: CARGO_BASE },
    { file: "pyproject.toml", text: PY_BASE },
    { file: "go.mod", text: GO_BASE },
    { file: "go.work", text: GO_WORK_BASE },
    { file: "pnpm-workspace.yaml", text: PNPM_BASE },
  ];
  for (const list of Object.values(CONFIGS)) for (const c of list) out.push({ file: c.file, text: c.base });
  return out;
}

/** The record ids the places carry (each must appear in the hook's audit table). */
export function sweepRecords() {
  const all = [...NPM_PLACES, ...CARGO_PLACES, ...PY_PLACES, ...GO_PLACES, ...GO_WORK_PLACES, ...PNPM_PLACES, ...Object.values(CONFIGS).flatMap((l) => l.flatMap((c) => c.places))];
  return [...new Set(all.map((p) => p.record).filter(Boolean))];
}
