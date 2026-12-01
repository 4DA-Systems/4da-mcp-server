// SPDX-License-Identifier: Apache-2.0
/**
 * Round 40 (Part B): the inertness oracle. Each INERT_MANIFEST_KEYS entry for pyproject.toml, and the
 * Cargo and package.json key classes the notes record as inert, is a claim that the real tool fetches,
 * installs and runs the same things with and without the key. This script tests the claim with the
 * real tools: for each key it makes a tiny throwaway project, runs the tool with the key absent and
 * with the key set to one to three plausible values, and compares THE SET OF DISTRIBUTIONS the tool
 * fetches (name and version), read from the tool's own verbose output or lock file.
 *
 *   node bench/hook-diff/inert-oracle.mjs --scratch <folder> [--only py|cargo|npm] [--jobs 6]
 *
 * Every run is sandboxed inside the scratch folder: its own caches (PIP_CACHE_DIR, UV_CACHE_DIR,
 * CARGO_HOME, npm and pnpm caches and stores), no user configuration (PIP_CONFIG_FILE is the null
 * device, UV_NO_CONFIG=1, npm's user config a file in the scratch folder, HOME, USERPROFILE, APPDATA,
 * LOCALAPPDATA and XDG folders pointed into it), --no-input, scripts disabled where the tool has such
 * a switch. Only well-known public packages are named. The result table goes to
 * src/__tests__/fixtures/a1125-w2-hook-round40-inert-oracle.json, which a1125-w2-hook-round40 reads.
 * It is not run by the test suite (it needs the network and the real tools).
 */

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
/** `--match <text>`: only the pyproject keys that hold it are run again (the other rows are kept). */
let MATCH = null;
const FIXTURE = join(HERE, "..", "..", "src", "__tests__", "fixtures", "a1125-w2-hook-round40-inert-oracle.json");

/** The pinned, well-known public build backends (each at least a few months old). */
export const BACKENDS = Object.freeze({
  hatchling: { requires: ["hatchling==1.27.0"], backend: "hatchling.build" },
  "pdm-backend": { requires: ["pdm-backend==2.4.3"], backend: "pdm.backend" },
  setuptools: { requires: ["setuptools==75.8.0"], backend: "setuptools.build_meta" },
  "flit-core": { requires: ["flit_core==3.10.1"], backend: "flit_core.buildapi" },
  "poetry-core": { requires: ["poetry-core==2.1.2"], backend: "poetry.core.masonry.api" },
  uv: { requires: ["hatchling==1.27.0"], backend: "hatchling.build" },
});

/** A key path as a TOML table header and the last key: `tool.hatch.build.targets.*.include` -> `[tool.hatch.build.targets.wheel]`, `include`. */
function splitKey(key) {
  const parts = key.split(".").map((p) => (p === "*" ? "wheel" : p));
  return { table: parts.slice(0, -1), last: parts[parts.length - 1] };
}
const header = (parts) => `[${parts.map((p) => (/^[A-Za-z0-9_-]+$/.test(p) ? p : JSON.stringify(p))).join(".")}]`;

/**
 * The pyproject cases: for each key on INERT_MANIFEST_KEYS (and the round 40 candidates taken off it),
 * the backend it belongs to and one to three values (TOML text). `base` is TOML added to both the
 * project without the key and the project with it; `project` replaces [project] lines where a key
 * needs a dynamic field; `files` are extra files of the project.
 */
export function pyCases(inertList) {
  const cases = [];
  const S = (s) => JSON.stringify(s);
  const values = {
    // Poetry (poetry-core 2, [project] present)
    "tool.poetry.name": [S("app")],
    "tool.poetry.version": [S("0.1.0")],
    "tool.poetry.description": [S("A demo")],
    "tool.poetry.authors": ['["A <a@example.com>"]'],
    "tool.poetry.maintainers": ['["A <a@example.com>"]'],
    "tool.poetry.license": [S("MIT")],
    "tool.poetry.readme": [S("README.md")],
    "tool.poetry.homepage": [S("https://example.com")],
    "tool.poetry.repository": [S("https://example.com/repo")],
    "tool.poetry.documentation": [S("https://example.com/docs")],
    "tool.poetry.keywords": ['["demo"]'],
    "tool.poetry.classifiers": ['["Topic :: Utilities"]'],
    "tool.poetry.packages": ['[{ include = "app" }]'],
    "tool.poetry.include": ['["README.md"]'],
    "tool.poetry.exclude": ['["app/data.txt"]'],
    "tool.poetry.scripts": ['{ app = "app:main" }'],
    "tool.poetry.urls": ['{ Home = "https://example.com" }'],
    "tool.poetry.package-mode": ["true", "false"],
    "tool.poetry.extras": ["{ }"],
    "tool.poetry.group.*.optional": ["true", "false"],
    // setuptools
    "tool.setuptools.packages": ['["app"]', '{ find = { include = ["app*"] } }'],
    "tool.setuptools.package-dir": ['{ "" = "." }'],
    "tool.setuptools.py-modules": ['["mod"]'],
    "tool.setuptools.include-package-data": ["true", "false"],
    "tool.setuptools.package-data": ['{ app = ["*.txt"] }'],
    "tool.setuptools.exclude-package-data": ['{ app = ["*.txt"] }'],
    "tool.setuptools.zip-safe": ["false", "true"],
    "tool.setuptools.platforms": ['["any"]'],
    "tool.setuptools.license-files": ['["LICENSE"]'],
    "tool.setuptools.script-files": ['["scripts/run.sh"]'],
    // hatchling
    "tool.hatch.version": ['{ path = "app/__init__.py" }'],
    "tool.hatch.envs.default.scripts": ['{ test = "pytest" }'],
    "tool.hatch.build.hooks.vcs.version-file": [S("app/_version.py")],
    "tool.hatch.build.hooks.vcs.template": [S("v = {version!r}\n")],
    // pdm-backend
    "tool.pdm.version": ['{ source = "file", path = "app/__init__.py" }'],
    "tool.pdm.build.includes": ['["app"]'],
    "tool.pdm.build.excludes": ['["app/data.txt"]'],
    "tool.pdm.build.source-includes": ['["README.md"]'],
    "tool.pdm.build.package-dir": [S(".")],
    "tool.pdm.build.is-purelib": ["true", "false"],
    "tool.pdm.build.editable-backend": [S("path"), S("editables")],
    "tool.pdm.build.wheel-data": ['{ scripts = ["scripts/run.sh"] }'],
    "tool.pdm.scripts": ['{ test = "pytest" }'],
    // flit-core
    "tool.flit.module": ['{ name = "app" }'],
    "tool.flit.sdist": ['{ include = ["README.md"], exclude = ["app/data.txt"] }'],
    // uv
    "tool.uv.managed": ["true", "false"],
    "tool.uv.package": ["true", "false"],
    "tool.uv.default-groups": ['["dev"]', "[]", '["dev", "test"]'],
    "tool.uv.cache-dir": [S(".uv-cache-oracle")],
    "tool.uv.cache-keys": ['[{ file = "pyproject.toml" }]'],
    "tool.uv.required-version": [S(">=0.5")],
    "tool.uv.workspace": ['{ members = [] }', '{ members = ["packages/*"] }'],
    "tool.uv.conflicts": ["[]"],
    "tool.uv.python-preference": [S("system"), S("only-managed")],
    "tool.uv.python-downloads": [S("never"), S("automatic")],
    "tool.uv.native-tls": ["true", "false"],
    "tool.uv.link-mode": [S("copy")],
    "tool.uv.compile-bytecode": ["true", "false"],
    "tool.uv.concurrent-downloads": ["2"],
    "tool.uv.concurrent-builds": ["2"],
    "tool.uv.concurrent-installs": ["2"],
  };
  // The hatchling build options, on [tool.hatch.build] and on a target ([tool.hatch.build.targets.wheel]).
  const hatchBuild = {
    include: ['["app"]'],
    exclude: ['["app/data.txt"]'],
    packages: ['["app"]'],
    "only-include": ['["app"]'],
    sources: ['{ "" = "" }'],
    artifacts: ['["app/data.txt"]'],
    "only-packages": ["true", "false"],
    "force-include": ['{ "README.md" = "app/README.md" }'],
    reproducible: ["true", "false"],
    "skip-excluded-dirs": ["true", "false"],
    "ignore-vcs": ["true", "false"],
    directory: [S("dist-oracle")],
    "dev-mode-dirs": ['["."]'],
    "dev-mode-exact": ["true", "false"],
    "core-metadata-version": [S("2.3")],
    "shared-data": ['{ "README.md" = "share/app/README.md" }'],
    "shared-scripts": ['{ "scripts/run.sh" = "run.sh" }'],
    "extra-metadata": ['{ "README.md" = "README.md" }'],
    "strict-naming": ["true", "false"],
    "macos-max-compat": ["true", "false"],
    "bypass-selection": ["true", "false"],
    "support-legacy": ["true", "false"],
    "sbom-files": ['["LICENSE"]'],
    versions: ['["standard"]'],
  };
  for (const [k, v] of Object.entries(hatchBuild)) {
    if (k !== "versions") values[`tool.hatch.build.${k}`] = v;
    values[`tool.hatch.build.targets.*.${k}`] = v;
  }
  const backendOf = (key) => {
    const ns = key.split(".")[1];
    return { poetry: "poetry-core", setuptools: "setuptools", hatch: "hatchling", pdm: "pdm-backend", flit: "flit-core", uv: "uv" }[ns] ?? null;
  };
  const keys = [...new Set([...inertList, ...ROUND40_CANDIDATES])];
  for (const key of keys) {
    const backend = backendOf(key);
    const vals = values[key];
    if (!backend || !vals) {
      cases.push({ key, backend, values: [], notRun: backend ? "no value written for this key in the oracle" : "no backend for this namespace" });
      continue;
    }
    const c = { key, backend, values: vals, base: "", project: null, files: {} };
    if (key.startsWith("tool.hatch.build.hooks.vcs.")) c.requiresExtra = ["hatch-vcs==0.4.0"];
    // A dynamic version needs its source: without the key the version is static, with it dynamic.
    if (key === "tool.hatch.version" || key === "tool.pdm.version") c.projectWith = { version: null, dynamic: '["version"]' };
    if (key === "tool.hatch.build.hooks.vcs.template") c.base = '[tool.hatch.build.hooks.vcs]\nversion-file = "app/_version.py"\n';
    if (key === "tool.poetry.group.*.optional") c.base = '[tool.poetry.group.wheel.dependencies]\niniconfig = "2.0.0"\n';
    if (key === "tool.setuptools.py-modules") {
      c.files["mod.py"] = "X = 1\n";
      c.base = '[tool.setuptools]\npackages = ["app"]\n';
    }
    if (key.startsWith("tool.setuptools.") && key !== "tool.setuptools.py-modules" && key !== "tool.setuptools.packages") c.base = '[tool.setuptools]\npackages = ["app"]\n';
    if (key === "tool.uv.workspace") c.files["packages/member/pyproject.toml"] = '[project]\nname = "member"\nversion = "0.1.0"\ndependencies = ["tomli==2.2.1"]\n\n[build-system]\nrequires = ["hatchling==1.27.0"]\nbuild-backend = "hatchling.build"\n';
    if (key === "tool.uv.workspace") c.files["packages/member/member/__init__.py"] = "";
    cases.push(c);
    // The reviewer's form of tool.uv.package: a project with no [build-system] table, where uv falls back to a default backend.
    if (key === "tool.uv.package") cases.push({ ...c, noBuildSystem: true, label: "no [build-system]" });
  }
  return cases;
}
/** Round 40 (F2, Part B): the keys taken off INERT_MANIFEST_KEYS this round, run so the table shows why. */
export const ROUND40_CANDIDATES = Object.freeze(["tool.pdm.build.editable-backend", "tool.hatch.build.dev-mode-exact", "tool.hatch.build.targets.*.dev-mode-exact", "tool.uv.package", "tool.uv.python-preference"]);

/** The pyproject.toml text of a case, with `value` set for its key (null: the key absent). */
export function pyText(c, value) {
  const b = BACKENDS[c.backend];
  const requires = [...b.requires, ...(c.requiresExtra ?? [])];
  const project = (value !== null ? c.projectWith : null) ?? c.project ?? { version: '"0.1.0"' };
  const lines = [...(c.noBuildSystem ? [] : ["[build-system]", `requires = ${JSON.stringify(requires)}`, `build-backend = ${JSON.stringify(b.backend)}`, ""]), "[project]", 'name = "app"'];
  if (project.version) lines.push(`version = ${project.version}`);
  if (project.dynamic) lines.push(`dynamic = ${project.dynamic}`);
  lines.push('description = "Oracle project"', 'dependencies = ["six==1.16.0"]', "");
  if (c.backend === "uv") lines.push("[dependency-groups]", 'dev = ["iniconfig==2.0.0"]', 'test = ["colorama==0.4.6"]', "");
  let text = `${lines.join("\n")}\n${c.base ?? ""}`;
  if (value !== null) {
    const { table, last } = splitKey(c.key);
    const line = `${/^[A-Za-z0-9_-]+$/.test(last) ? last : JSON.stringify(last)} = ${value}`;
    // The key goes into its table where the base already opens it (a table is declared once).
    const head = `\n${header(table)}\n`;
    text = text.includes(head) ? text.replace(head, `${head}${line}\n`) : `${text}${head}${line}\n`;
  }
  return text;
}

const BASE_FILES = {
  "app/__init__.py": '__version__ = "0.1.0"\n\ndef main():\n    return 0\n',
  "app/data.txt": "data\n",
  "README.md": "# app\n",
  LICENSE: "MIT\n",
  "scripts/run.sh": "#!/bin/sh\necho run\n",
};

function sandboxEnv(scratch, extra = {}) {
  const sb = join(scratch, "sb");
  const d = (x) => {
    const p = join(sb, x);
    mkdirSync(p, { recursive: true });
    return p;
  };
  const userrc = join(d("home"), ".npmrc");
  if (!existsSync(userrc)) writeFileSync(userrc, "");
  const env = {
    PATH: process.env.PATH,
    SystemRoot: process.env.SystemRoot,
    SYSTEMROOT: process.env.SYSTEMROOT,
    ComSpec: process.env.ComSpec,
    PATHEXT: process.env.PATHEXT,
    TEMP: d("tmp"),
    TMP: d("tmp"),
    HOME: d("home"),
    USERPROFILE: d("home"),
    APPDATA: d("appdata"),
    LOCALAPPDATA: d("localappdata"),
    XDG_CONFIG_HOME: d("xdg-config"),
    XDG_CACHE_HOME: d("xdg-cache"),
    XDG_DATA_HOME: d("xdg-data"),
    PIP_CONFIG_FILE: process.platform === "win32" ? "NUL" : "/dev/null",
    PIP_CACHE_DIR: d("pipcache"),
    PIP_NO_INPUT: "1",
    PIP_DISABLE_PIP_VERSION_CHECK: "1",
    PYTHONNOUSERSITE: "1",
    UV_NO_CONFIG: "1",
    PROGRAMDATA: d("programdata"),
    ALLUSERSPROFILE: d("programdata"),
    UV_CACHE_DIR: d("uvcache"),
    UV_PYTHON_INSTALL_DIR: d("uvpython"),
    UV_TOOL_DIR: d("uvtools"),
    UV_NO_PROGRESS: "1",
    CARGO_HOME: d("cargo"),
    CARGO_TERM_COLOR: "never",
    // The installed toolchain is only read (which cargo to run); the registry index and caches are CARGO_HOME's.
    RUSTUP_HOME: process.env.RUSTUP_HOME,
    RUSTUP_TOOLCHAIN: process.env.RUSTUP_HOME ? "stable" : undefined,
    npm_config_cache: d("npmcache"),
    npm_config_userconfig: userrc,
    npm_config_ignore_scripts: "true",
    npm_config_audit: "false",
    npm_config_fund: "false",
    npm_config_update_notifier: "false",
    npm_config_store_dir: d("pnpmstore"),
    PNPM_HOME: d("pnpmhome"),
    COREPACK_ENABLE_DOWNLOAD_PROMPT: "0",
    COREPACK_HOME: d("corepack"),
    COREPACK_DEFAULT_TO_LATEST: "0",
    ...extra,
  };
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  return env;
}

/** A run that failed on the network (an index that answered nothing), tried again up to twice. */
async function runTool(cmd, args, cwd, env, timeout = 600_000) {
  for (let attempt = 0; ; attempt++) {
    const r = await runOnce(cmd, args, cwd, env, timeout);
    if (r.code === 0 || attempt >= 2 || !/from versions: none|No matching distribution|Connection|timed out|Failed to fetch|failed to download|network/i.test(r.out)) return r;
  }
}
function runOnce(cmd, args, cwd, env, timeout) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { cwd, env, shell: process.platform === "win32" && !/\.exe$/i.test(cmd), windowsHide: true });
    let out = "";
    child.stdout.on("data", (b) => (out += b));
    child.stderr.on("data", (b) => (out += b));
    const timer = setTimeout(() => child.kill(), timeout);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, out });
    });
    child.on("error", (e) => {
      clearTimeout(timer);
      resolve({ code: -1, out: String(e) });
    });
  });
}

const norm = (n) => n.toLowerCase().replace(/[-_.]+/g, "-");
/** The distributions pip says it installed (build environments included), as name==version, the project itself left out. */
function pipSet(out) {
  const set = new Set();
  for (const m of out.matchAll(/Successfully installed (.+)/g)) {
    // The final environment (the one the project itself is installed into) apart from the build environments.
    const where = /(?:^|\s)(?:app|member)-\d/.test(m[1]) ? "install" : "build";
    for (const item of m[1].trim().split(/\s+/)) {
      const at = item.lastIndexOf("-");
      const name = norm(item.slice(0, at));
      if (name !== "app" && name !== "member") set.add(`${where}:${name}==${item.slice(at + 1)}`);
    }
  }
  return set;
}
/** uv: the packages of uv.lock, the ones its output says it selected or installed, and a Python it downloaded. */
function uvSet(out, dir) {
  const set = new Set();
  // Each kind tagged apart: what uv resolved (select), locked (lock), installed into the project
  // environment (install), and a Python interpreter it downloaded (python).
  for (const m of out.matchAll(/Selecting: ([A-Za-z0-9._-]+)==([^\s\[]+)/g)) set.add(`select:${norm(m[1])}==${m[2]}`);
  for (const m of out.matchAll(/^\s*\+ ([A-Za-z0-9._-]+)==([^\s(]+)/gm)) set.add(`install:${norm(m[1])}==${m[2]}`);
  for (const m of out.matchAll(/(?:Downloading|Downloaded|Installed|Installing|Fetching) (cpython-[^\s`]+)/gi)) set.add(`python:${m[1].toLowerCase()}`);
  for (const m of out.matchAll(/Installed Python ([0-9][^\s]*)/g)) set.add(`python:${m[1]}`);
  const lock = join(dir, "uv.lock");
  if (existsSync(lock)) for (const m of readFileSync(lock, "utf8").matchAll(/\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"/g)) set.add(`lock:${norm(m[1])}==${m[2]}`);
  for (const x of [...set]) if (/^[a-z]+:(?:app|member)==/.test(x)) set.delete(x);
  return set;
}

async function pyRun(scratch, c, value, label, command) {
  const dir = join(scratch, "py", `${c.key.replace(/[^A-Za-z0-9]+/g, "_")}${c.noBuildSystem ? "_nobs" : ""}__${label}__${command.replace(/[^A-Za-z0-9]+/g, "_")}`);
  rmSync(dir, { recursive: true, force: true });
  for (const [f, t] of Object.entries({ ...BASE_FILES, ...(c.files ?? {}) })) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    writeFileSync(join(dir, f), t);
  }
  writeFileSync(join(dir, "pyproject.toml"), pyText(c, value));
  // uv reads [tool.uv] settings from the project only without UV_NO_CONFIG (which would make every
  // settings row vacuous); the user and system configuration stay out of reach (APPDATA, XDG and
  // PROGRAMDATA point into the scratch folder, and no uv.toml or pyproject.toml stands above it).
  // A managed Python is installed per run (one a run downloaded must not hide the next run's download).
  const env = c.backend === "uv" ? { ...sandboxEnv(scratch), UV_NO_CONFIG: undefined, UV_PYTHON_INSTALL_DIR: join(dir, "_python") } : sandboxEnv(scratch);
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  const py = process.env.ORACLE_PYTHON ?? "python";
  let r;
  if (command === "pip wheel") r = await runTool(py, ["-m", "pip", "wheel", ".", "--no-deps", "--no-input", "-v", "-w", join(dir, "_wheel")], dir, env);
  else if (command === "pip install -e") {
    const venv = join(dir, ".venv");
    const mk = await runTool(py, ["-m", "venv", "--without-pip", venv], dir, env);
    if (mk.code !== 0) return { ok: false, set: new Set(), out: mk.out };
    const vpy = join(venv, process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
    r = await runTool(py, ["-m", "pip", "--python", vpy, "install", "--no-input", "-v", "-e", "."], dir, env);
  } else if (command === "uv sync") r = await runTool("uv", ["sync", "-v", "--no-progress"], dir, env);
  else if (command === "uv build") r = await runTool("uv", ["build", "-v", "--no-progress", "-o", join(dir, "_dist")], dir, env);
  writeFileSync(join(dir, "_oracle-output.txt"), r.out);
  const set = command.startsWith("pip") ? pipSet(r.out) : uvSet(r.out, dir);
  return { ok: r.code === 0, set, out: r.out };
}

async function pool(tasks, jobs) {
  const results = new Array(tasks.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: jobs }, async () => {
      while (next < tasks.length) {
        const i = next++;
        results[i] = await tasks[i]();
      }
    }),
  );
  return results;
}

const diff = (a, b) => ({ added: [...b].filter((x) => !a.has(x)).sort(), removed: [...a].filter((x) => !b.has(x)).sort() });
/** The requirement names a pyproject text declares in a quoted `name==version` (the oracle's projects pin every requirement). */
const declaredNames = (text) => new Set([...text.matchAll(/"([A-Za-z0-9._-]+)==[^"]+"/g)].map((m) => norm(m[1])));
/**
 * A row's result: equal; fewer (the tool fetched or installed less with the key: nothing new);
 * declared (it also installed or locked requirements that this same file declares, which the hook
 * judges where they are declared, and nothing else); differs (a distribution, a version or a Python
 * the file does not declare).
 */
function classify(d, declared) {
  if (d.added.length === 0 && d.removed.length === 0) return "equal";
  if (d.added.length === 0) return "fewer";
  const name = (x) => norm(x.replace(/^[a-z]+:/, "").split("==")[0]);
  return d.added.every((x) => !x.startsWith("python:") && !x.startsWith("select:") && declared.has(name(x))) ? "declared" : "differs";
}

async function pyOracle(scratch, jobs, inertList) {
  const cases = pyCases(inertList).filter((c) => MATCH === null || c.key.includes(MATCH));
  const rows = [];
  const tasks = [];
  const commandsOf = (c) => (c.backend === "uv" ? ["uv sync", "uv build"] : ["pip wheel", "pip install -e"]);
  for (const c of cases) {
    if (c.notRun) {
      rows.push({ file: "pyproject.toml", key: c.key, backend: c.backend, command: null, value: null, result: "not run", why: c.notRun });
      continue;
    }
    for (const command of commandsOf(c)) {
      tasks.push(async () => {
        const base = await pyRun(scratch, c, null, "absent", command);
        const out = [];
        for (const [i, v] of c.values.entries()) {
          const r = await pyRun(scratch, c, v, `v${i}`, command);
          const row = { file: "pyproject.toml", key: c.key, backend: c.backend, command, value: v, ...(c.label ? { variant: c.label } : {}) };
          if (!base.ok) Object.assign(row, { result: "refused", why: "the project without the key did not build", tail: base.out.slice(-400) });
          else if (!r.ok) Object.assign(row, { result: "refused", why: "the tool refused the project with the key", tail: r.out.slice(-400) });
          else {
            const d = diff(base.set, r.set);
            Object.assign(row, { result: classify(d, declaredNames(pyText(c, v))), ...d, base: [...base.set].sort() });
          }
          out.push(row);
          process.stderr.write(`${row.result} ${c.key} ${command} ${v}\n`);
        }
        return out;
      });
    }
  }
  for (const r of await pool(tasks, jobs)) rows.push(...r);
  return rows;
}

/** Cargo: the [cargo-*] classes, each with keys of its class; the Cargo.lock package set compared. */
export const CARGO_CASES = Object.freeze([
  ["cargo-build-options", "[profile.release]\nopt-level = 3\n"],
  ["cargo-build-options", "[profile.release]\nlto = true\ncodegen-units = 1\n"],
  ["cargo-build-options", "[profile.dev]\ndebug = false\n"],
  ["cargo-build-options", "[profile.dev.package.itoa]\nopt-level = 3\n"],
  ["cargo-build-options", '[profile.ci]\ninherits = "release"\n'],
  ["cargo-build-options", '[lib]\nname = "app"\npath = "src/lib.rs"\n'],
  ["cargo-build-options", '[[bin]]\nname = "app-cli"\npath = "src/main.rs"\n'],
  ["cargo-build-options", '[[example]]\nname = "ex"\npath = "examples/ex.rs"\n'],
  ["cargo-build-options", '[[test]]\nname = "t"\npath = "tests/t.rs"\n'],
  ["cargo-build-options", '[[bench]]\nname = "b"\npath = "benches/b.rs"\nharness = false\n'],
  ["cargo-features", "[features]\ndefault = []\n"],
  ["cargo-features", "[features]\nfast = []\n"],
  ["cargo-features", '[features]\ndefault = ["fast"]\nfast = []\n'],
  ["cargo-features", '[features]\nnopanic = ["itoa/no-panic"]\n'],
  ["cargo-features", '[features]\nstd = ["memchr?/std"]\n'],
  ["cargo-metadata", '[workspace.package]\nversion = "0.2.0"\nedition = "2021"\n'],
  ["cargo-metadata", '[badges]\nmaintenance = { status = "actively-developed" }\n'],
  ["cargo-metadata", '[lints.rust]\nunsafe_code = "forbid"\n'],
  ["cargo-metadata", '[lints.clippy]\npedantic = { level = "warn", priority = -1 }\n'],
  ["cargo-ignored", "[package.metadata.docs.rs]\nall-features = true\n"],
  ["cargo-ignored", '[package.metadata.oracle]\nrequires = ["serde"]\n'],
  ["cargo-ignored", 'PACKAGE:zq-unknown-key = "serde"\n'],
  ["cargo-ignored", 'PACKAGE:description = "x"\nlicense = "MIT"\nkeywords = ["a"]\n'],
  ["cargo-ignored", 'PACKAGE:publish = false\n'],
  ["cargo-ignored", 'PACKAGE:links = "oracle"\n'],
  ["cargo-ignored", "[workspace.metadata.oracle]\nx = 1\n"],
  ["cargo-ignored", '[target.\'cfg(windows)\']\nzq-unknown = "serde"\n'],
]);
const CARGO_BASE = '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\nREST\n[dependencies]\nitoa = "=1.0.11"\nmemchr = { version = "=2.7.4", optional = true }\n\n[workspace]\n';
function cargoText(addition) {
  if (addition === null) return CARGO_BASE.replace("REST\n", "");
  if (addition.startsWith("PACKAGE:")) return CARGO_BASE.replace("REST\n", addition.slice(8));
  let text = CARGO_BASE.replace("REST\n", "");
  // A [workspace.*] table goes under the [workspace] the base already has.
  return `${text}\n${addition}`;
}
async function cargoOracle(scratch, jobs) {
  const env = sandboxEnv(scratch);
  const lockSet = (dir) => {
    const p = join(dir, "Cargo.lock");
    if (!existsSync(p)) return null;
    return new Set([...readFileSync(p, "utf8").matchAll(/\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"/g)].map((m) => `${m[1]}==${m[2]}`).filter((x) => !x.startsWith("app==")));
  };
  const one = async (label, text) => {
    const dir = join(scratch, "cargo", label);
    rmSync(dir, { recursive: true, force: true });
    for (const f of ["src/lib.rs", "src/main.rs", "examples/ex.rs", "tests/t.rs", "benches/b.rs"]) {
      mkdirSync(dirname(join(dir, f)), { recursive: true });
      writeFileSync(join(dir, f), f.endsWith("lib.rs") ? "" : "fn main() {}\n");
    }
    writeFileSync(join(dir, "Cargo.toml"), text);
    const r = await runTool("cargo", ["generate-lockfile"], dir, env);
    return { ok: r.code === 0, set: lockSet(dir), out: r.out };
  };
  const base = await one("absent", cargoText(null));
  const tasks = CARGO_CASES.map(([cls, add], i) => async () => {
    const r = await one(`c${i}`, cargoText(add));
    const row = { file: "Cargo.toml", key: add.replace(/^PACKAGE:/, "[package] ").trim(), class: cls, command: "cargo generate-lockfile" };
    if (!base.ok || !r.ok) return { ...row, result: "refused", why: !base.ok ? "the project without the key did not resolve" : "cargo refused the project with the key", tail: (base.ok ? r : base).out.slice(-400) };
    const d = diff(base.set, r.set);
    return { ...row, result: d.added.length === 0 && d.removed.length === 0 ? "equal" : "differs", ...d, base: [...base.set].sort() };
  });
  return pool(tasks, jobs);
}

/** package.json: a generated key of each recorded class; the lockfile package set of npm and pnpm compared. */
export const NPM_CASES = Object.freeze([
  ["npm-top", { description: "x" }],
  ["npm-top", { keywords: ["a"] }],
  ["npm-top", { license: "MIT" }],
  ["npm-top", { author: "A <a@example.com>" }],
  ["npm-top", { repository: { type: "git", url: "https://github.com/example/app.git" } }],
  ["npm-top", { homepage: "https://example.com" }],
  ["npm-top", { bugs: { url: "https://example.com/issues" } }],
  ["npm-top", { funding: "https://example.com/fund" }],
  ["npm-top", { main: "index.js" }],
  ["npm-top", { module: "index.mjs" }],
  ["npm-top", { types: "index.d.ts" }],
  ["npm-top", { exports: { ".": "./index.js" } }],
  ["npm-top", { bin: { app: "cli.js" } }],
  ["npm-top", { files: ["dist"] }],
  ["npm-top", { type: "module" }],
  ["npm-top", { sideEffects: false }],
  ["npm-top", { browser: { "./index.js": "./browser.js" } }],
  ["npm-top", { config: { port: "8080" } }],
  ["npm-top", { directories: { lib: "lib" } }],
  ["npm-top", { contributors: ["B <b@example.com>"] }],
  ["npm-top", { default: { dependencies: { "is-number": "7.0.0" } } }],
  ["npm-top", { $schema: "https://json.schemastore.org/package.json" }],
  ["npm-top", { version: "2.0.0" }],
  ["npm-top", { name: "app-renamed" }],
  ["npm-top", { bundleDependencies: ["ms"] }],
  ["npm-top", { trustedDependencies: ["ms"] }],
  ["npm-top", { private: true }],
  ["npm-top", { installConfig: { hoistingLimits: "workspaces" } }],
  ["npm-top", { flat: true }],
  ["npm-meta", { peerDependenciesMeta: { ms: { optional: true } } }],
  ["npm-meta", { dependenciesMeta: { ms: { injected: true } } }],
  ["npm-meta", { dependenciesMeta: { "is-number": { injected: true } } }],
  ["npm-engines", { engines: { node: ">=18" } }],
  ["npm-engines", { engines: { node: ">=18", pnpm: ">=8" } }],
  ["npm-engines", { devEngines: { cpu: { name: "x64", onFail: "warn" } } }],
  ["npm-engines", { devEngines: { os: { name: "win32", onFail: "warn" } } }],
  ["npm-publish", { publishConfig: { access: "public" } }],
  ["npm-publish", { publishConfig: { registry: "https://registry.npmjs.org/" } }],
  ["npm-publish", { publishConfig: { tag: "next", directory: "dist" } }],
  ["npm-publish", { publishConfig: { dependencies: { "is-number": "7.0.0" } } }],
]);
/** pnpm, pinned, run through corepack into the sandbox's own COREPACK_HOME. */
export const PNPM = "pnpm@10.34.6";
async function npmOracle(scratch, jobs) {
  const env = sandboxEnv(scratch);
  const base = { name: "app", version: "1.0.0", dependencies: { ms: "2.1.3" } };
  const lockSet = (dir, manager) => {
    const p = join(dir, manager === "npm" ? "package-lock.json" : "pnpm-lock.yaml");
    if (!existsSync(p)) return null;
    const t = readFileSync(p, "utf8");
    if (manager === "npm") {
      const lock = JSON.parse(t);
      return new Set(Object.entries(lock.packages ?? {}).filter(([k]) => k.startsWith("node_modules/")).map(([k, v]) => `${k.replace(/^.*node_modules\//, "")}==${v.version}`));
    }
    const packages = t.split(/\npackages:\n/)[1]?.split(/\n\S/)[0] ?? "";
    return new Set([...packages.matchAll(/^ {2}'?(@?[^@\s']+)@([^:'\s]+)'?:/gm)].map((m) => `${m[1]}==${m[2]}`));
  };
  const one = async (label, manager, doc) => {
    const dir = join(scratch, "npm", `${label}-${manager}`);
    rmSync(dir, { recursive: true, force: true });
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "package.json"), `${JSON.stringify(doc, null, 2)}\n`);
    const args = manager === "npm" ? ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"] : ["install", "--lockfile-only", "--ignore-scripts"];
    const r = manager === "npm" ? await runTool("npm", args, dir, env) : await runTool("corepack", [PNPM, ...args], dir, env);
    return { ok: r.code === 0, set: lockSet(dir, manager), out: r.out };
  };
  const rows = [];
  for (const manager of ["npm", "pnpm"]) {
    const b = await one("absent", manager, base);
    const tasks = NPM_CASES.map(([cls, add], i) => async () => {
      const r = await one(`k${i}`, manager, { ...base, ...add });
      const row = { file: "package.json", key: JSON.stringify(add), class: cls, command: manager === "npm" ? "npm install --package-lock-only --ignore-scripts" : "pnpm install --lockfile-only --ignore-scripts" };
      if (!b.ok || !r.ok || !b.set || !r.set) return { ...row, result: "refused", why: !b.ok ? "the project without the key did not resolve" : "the manager refused the project with the key", tail: (b.ok ? r : b).out.slice(-400) };
      const d = diff(b.set, r.set);
      return { ...row, result: d.added.length === 0 && d.removed.length === 0 ? "equal" : "differs", ...d, base: [...b.set].sort() };
    });
    rows.push(...(await pool(tasks, jobs)));
  }
  return rows;
}

function versions(scratch) {
  const env = sandboxEnv(scratch);
  const v = (cmd, args) => {
    const r = spawnSync(cmd, args, { env, encoding: "utf8", shell: process.platform === "win32" });
    return `${r.stdout ?? ""}${r.stderr ?? ""}`.trim().split("\n")[0];
  };
  return { python: v(process.env.ORACLE_PYTHON ?? "python", ["--version"]), pip: v(process.env.ORACLE_PYTHON ?? "python", ["-m", "pip", "--version"]).replace(/ from .*\(/, " ("), uv: v("uv", ["--version"]), cargo: v("cargo", ["--version"]), npm: v("npm", ["--version"]), pnpm: v("corepack", [PNPM, "--version"]), node: process.version, backends: Object.fromEntries(Object.entries(BACKENDS).map(([k, b]) => [k, b.requires.join(" ")])), hatchVcs: "hatch-vcs==0.4.0" };
}

if (process.argv[1]?.endsWith("inert-oracle.mjs")) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(`--${name}`);
    return i >= 0 ? process.argv[i + 1] : fallback;
  };
  const scratch = arg("scratch", null);
  if (!scratch) throw new Error("--scratch <folder> is required: every run happens inside it");
  mkdirSync(scratch, { recursive: true });
  const jobs = Number(arg("jobs", "6"));
  const only = arg("only", "all");
  MATCH = arg("match", null);
  const hook = await import("../../plugin/hooks/manifest-edit.mjs");
  const inert = [...hook.INERT_MANIFEST_KEYS["pyproject.toml"]];
  const prior = existsSync(FIXTURE) ? JSON.parse(readFileSync(FIXTURE, "utf8")) : { rows: [] };
  const keep = prior.rows.filter((r) => only !== "all" && !((only === "py" ? r.file === "pyproject.toml" : only === "cargo" ? r.file === "Cargo.toml" : r.file === "package.json") && (MATCH === null || String(r.key).includes(MATCH))));
  const rows = [...keep];
  if (only === "all" || only === "py") rows.push(...(await pyOracle(scratch, jobs, inert)));
  if (only === "all" || only === "cargo") rows.push(...(await cargoOracle(scratch, jobs)));
  if (only === "all" || only === "npm") rows.push(...(await npmOracle(scratch, jobs)));
  for (const r of rows) delete r.base;
  const fixture = { generated: new Date().toISOString().slice(0, 10), tools: versions(scratch), round40Candidates: ROUND40_CANDIDATES, rows };
  writeFileSync(FIXTURE, `${JSON.stringify(fixture, null, 1)}\n`);
  const count = (f) => rows.filter(f).length;
  console.log(JSON.stringify({ rows: rows.length, equal: count((r) => r.result === "equal"), differs: count((r) => r.result === "differs"), refused: count((r) => r.result === "refused"), notRun: count((r) => r.result === "not run") }));
}
