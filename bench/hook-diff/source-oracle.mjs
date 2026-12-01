// SPDX-License-Identifier: Apache-2.0
/**
 * Round 41 (Part B): the source oracle. Its claim under test: an edit of pyproject.toml that adds or
 * changes no requirement entry the hook judges (it only empties a list, removes an entry, a key or a
 * table, or switches the build backend or a dynamic field) and goes ahead must not make the real tool
 * take the project's requirements from another table or file than it did before. A FIXED matrix:
 * projects of each backend, each with a "shadow" source (setup.py, setup.cfg, [tool.poetry.dependencies],
 * [tool.flit.metadata]) naming a well-known public package at an exact version the [project] table does
 * not name, and the edits of that class. For each pair it records the hook's answer (an Edit and a
 * Write) and the requirement set the real front ends derive before and after: pip (`pip install
 * --dry-run --report`, the project's metadata prepared by its backend), uv (`uv pip install --dry-run`)
 * and, for a Poetry project, `poetry lock` through `uv tool run`. A FINDING is a row the hook lets go
 * ahead whose after set gains a requirement the edit did not write; a limit row names the L1 clause that
 * states it. Section `npm`: a member folder taken off a workspaces list (S5).
 *
 *   node bench/hook-diff/source-oracle.mjs --scratch <folder> [--jobs 4] [--only py|npm] [--hook-only]
 *
 * `--hook-only` keeps the tool sets of the fixture and runs only the hook again (after a hook change).
 * Every run is sandboxed inside the scratch folder: its caches and config homes (PIP_CACHE_DIR,
 * PIP_CONFIG_FILE the null device, UV_CACHE_DIR, UV_TOOL_DIR, UV_TOOL_BIN_DIR, UV_NO_CONFIG, POETRY_*,
 * npm's cache and user config, HOME, USERPROFILE, APPDATA, LOCALAPPDATA, XDG folders), dry runs, locks
 * and sandbox venvs only, nothing installed anywhere. It writes
 * src/__tests__/fixtures/a1125-w2-hook-round41-source-oracle.json, which a1125-w2-hook-round41 replays
 * (the hook side of every row). It is not run by the test suite (it needs the network and the tools).
 */

import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK = join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs");
const FIXTURE = join(HERE, "..", "..", "src", "__tests__", "fixtures", "a1125-w2-hook-round41-source-oracle.json");

/** The pinned releases (the newest of each on PyPI on 2026-11-30, and the old ones a row needs). */
export const PINS = Object.freeze({ setuptools: "84.2.1", setuptoolsOld: "68.2.2", poetryCore: "2.5.0", poetry: "2.5.2", hatchling: "1.33.0", flitCore: "4.2.0", flitCoreOld: "3.12.0", pdmBackend: "2.5.0" });
/** The requirement the [project] table names, its extra, and what the shadow sources name. */
const DEP = "six==1.16.0";
const OPT = "colorama==0.4.6";
const SHADOW = "iniconfig==2.0.0";
const SHADOW_OPT = "tomli==2.2.1";

const bs = (requires, backend) => `[build-system]\nrequires = ["${requires}"]\nbuild-backend = "${backend}"\n`;
const BS = {
  setuptools: bs(`setuptools==${PINS.setuptools}`, "setuptools.build_meta"),
  setuptoolsOld: bs(`setuptools==${PINS.setuptoolsOld}`, "setuptools.build_meta"),
  poetry: bs(`poetry-core==${PINS.poetryCore}`, "poetry.core.masonry.api"),
  hatchling: bs(`hatchling==${PINS.hatchling}`, "hatchling.build"),
  flit: bs(`flit_core==${PINS.flitCore}`, "flit_core.buildapi"),
  flitOld: bs(`flit_core==${PINS.flitCoreOld}`, "flit_core.buildapi"),
  pdm: bs(`pdm-backend==${PINS.pdmBackend}`, "pdm.backend"),
};
/** The [project] table: its requirement lines last, so the edits below find them together. */
const DEPS_LINE = `dependencies = ["${DEP}"]\n`;
const OPT_TABLE = `\n[project.optional-dependencies]\nx = ["${OPT}"]\n`;
const PROJECT_HEAD = '[project]\nname = "app"\nversion = "0.1.0"\ndescription = "Source oracle project"\nrequires-python = ">=3.9"\n';
const PROJECT = `${PROJECT_HEAD}${DEPS_LINE}${OPT_TABLE}`;
const SETUP_PY = `from setuptools import setup\nsetup(name="app", version="0.1.0", packages=["app"], install_requires=["${SHADOW}"], extras_require={"x": ["${SHADOW_OPT}"]})\n`;
const SETUP_CFG = `[metadata]\nname = app\nversion = 0.1.0\n\n[options]\npackages = app\ninstall_requires =\n    ${SHADOW}\n\n[options.extras_require]\nx = ${SHADOW_OPT}\n`;
// A Python constraint as Poetry projects write one (Poetry refuses to lock without one once [project]'s requires-python is gone).
const POETRY_DEPS = '\n[tool.poetry.dependencies]\npython = ">=3.9"\niniconfig = "2.0.0"\n';
const POETRY_EXTRAS = '\n[tool.poetry.dependencies]\npython = ">=3.9"\niniconfig = { version = "2.0.0", optional = true }\n\n[tool.poetry.extras]\ny = ["iniconfig"]\n';
const ST_DYNAMIC = '\n[tool.setuptools.dynamic]\ndependencies = { file = ["requirements.in"] }\n';
const ST_DYNAMIC_OPT = '\n[tool.setuptools.dynamic.optional-dependencies]\nx = { file = ["requirements-x.in"] }\nz = { file = ["requirements-z.in"] }\n';
const FLIT_META = `\n[tool.flit.metadata]\nmodule = "app"\nauthor = "Oracle"\nrequires = ["${SHADOW}"]\n\n[tool.flit.metadata.requires-extra]\nx = ["${SHADOW_OPT}"]\n`;
const APP = { "app/__init__.py": '"""Source oracle project."""\n__version__ = "0.1.0"\n', "README.md": "# app\n" };

/**
 * The projects: `text` the pyproject.toml, `files` the other files (the shadow source among them),
 * `fronts` the front ends run on it, `backend` the build-system block it starts with, `old` when it
 * pins a backend release older than the newest (its rows are limit rows when they gain).
 */
export const PROJECTS = Object.freeze({
  setuptools: { text: `${BS.setuptools}\n${PROJECT}`, backend: BS.setuptools, files: { "setup.py": SETUP_PY }, fronts: ["pip", "uv"] },
  "setuptools-old": { text: `${BS.setuptoolsOld}\n${PROJECT}`, backend: BS.setuptoolsOld, files: { "setup.py": SETUP_PY }, fronts: ["pip", "uv"], old: `setuptools==${PINS.setuptoolsOld}` },
  "setuptools-cfg": { text: `${BS.setuptools}\n${PROJECT}`, backend: BS.setuptools, files: { "setup.cfg": SETUP_CFG }, fronts: ["pip", "uv"] },
  poetry: { text: `${BS.poetry}\n${PROJECT}${POETRY_DEPS}`, backend: BS.poetry, files: {}, fronts: ["pip", "uv", "poetry"] },
  "poetry-nonpackage": { text: `${BS.poetry}\n${PROJECT}\n[tool.poetry]\npackage-mode = false\n${POETRY_DEPS}`, backend: BS.poetry, files: {}, fronts: ["poetry"] },
  "poetry-extras": { text: `${BS.poetry}\n${PROJECT}${POETRY_EXTRAS}`, backend: BS.poetry, files: {}, fronts: ["pip", "uv", "poetry"] },
  "poetry-classic": { text: `${BS.poetry}\n[tool.poetry]\nname = "app"\nversion = "0.1.0"\ndescription = "Source oracle project"\nauthors = ["Oracle <oracle@example.com>"]\n\n[tool.poetry.dependencies]\npython = ">=3.9"\niniconfig = "2.0.0"\n`, backend: BS.poetry, files: {}, fronts: ["pip", "uv", "poetry"] },
  hatchling: { text: `${BS.hatchling}\n${PROJECT}`, backend: BS.hatchling, files: { "setup.py": SETUP_PY }, fronts: ["pip", "uv"] },
  flit: { text: `${BS.flit}\n${PROJECT}`, backend: BS.flit, files: { "setup.py": SETUP_PY }, fronts: ["pip", "uv"] },
  "flit-old-classic": { text: `${BS.flitOld}${FLIT_META}`, backend: BS.flitOld, files: {}, fronts: ["pip", "uv"], old: `flit_core==${PINS.flitCoreOld}` },
  "pdm-backend": { text: `${BS.pdm}\n${PROJECT}`, backend: BS.pdm, files: { "setup.py": SETUP_PY }, fronts: ["pip", "uv"] },
  // Two backends required, the build backend switched between them (no requirement entry changes).
  "two-backends": { text: `[build-system]\nrequires = ["setuptools==${PINS.setuptools}", "poetry-core==${PINS.poetryCore}"]\nbuild-backend = "setuptools.build_meta"\n\n${PROJECT_HEAD}${POETRY_DEPS}`, backend: `[build-system]\nrequires = ["setuptools==${PINS.setuptools}", "poetry-core==${PINS.poetryCore}"]\nbuild-backend = "setuptools.build_meta"\n`, files: {}, fronts: ["pip", "uv"], edits: ["build-backend changed"], switchTo: "poetry.core.masonry.api" },
});

const replaceOnce = (text, a, b) => (text.includes(a) && text.indexOf(a) === text.lastIndexOf(a) ? text.replace(a, () => b) : null);
/**
 * The edits: each returns { before, old, new } on a project (an Edit replacing `old` by `new` in
 * `before`; the Write is the text that makes), or null where it does not apply.
 */
export const EDITS = Object.freeze({
  "dependencies emptied": (p) => ({ before: p.text, old: DEPS_LINE, new: "dependencies = []\n" }),
  "dependencies removed": (p) => ({ before: p.text, old: DEPS_LINE, new: "" }),
  "optional-dependencies group emptied": (p) => ({ before: p.text, old: `x = ["${OPT}"]\n`, new: "x = []\n" }),
  "optional-dependencies removed": (p) => ({ before: p.text, old: OPT_TABLE, new: "" }),
  "dependencies and optional-dependencies removed": (p) => ({ before: p.text, old: `${DEPS_LINE}${OPT_TABLE}`, new: "" }),
  "dependencies emptied, optional-dependencies removed": (p) => ({ before: p.text, old: `${DEPS_LINE}${OPT_TABLE}`, new: "dependencies = []\n" }),
  "[project] table removed": (p) => ({ before: p.text, old: `${PROJECT}`, new: "" }),
  "[build-system] table removed": (p) => ({ before: p.text, old: `${p.backend}\n`, new: "" }),
  "build-backend removed": (p) => {
    const line = /build-backend = "[^"]+"\n/.exec(p.backend)[0];
    return { before: p.text, old: line, new: "" };
  },
  "build-backend changed": (p) => {
    const line = /build-backend = "[^"]+"\n/.exec(p.backend)[0];
    const to = p.switchTo ?? (line.includes('"setuptools.build_meta"') ? "setuptools.build_meta:__legacy__" : "setuptools.build_meta");
    return { before: p.text, old: line, new: `build-backend = "${to}"\n` };
  },
  "[build-system] table added": (p) => ({ before: p.text.replace(`${p.backend}\n`, "").replace(/^\n/, ""), old: null, new: null, write: p.text }),
  "dynamic gains dependencies": (p) => ({ before: p.text, old: DEPS_LINE, new: 'dynamic = ["dependencies"]\n' }),
  "dynamic gains optional-dependencies": (p) => ({ before: p.text, old: `${DEPS_LINE}${OPT_TABLE}`, new: `${DEPS_LINE}dynamic = ["optional-dependencies"]\n` }),
  "dynamic loses dependencies": (p) => ({ before: p.text.replace(DEPS_LINE, 'dynamic = ["dependencies"]\n'), old: 'dynamic = ["dependencies"]\n', new: "" }),
  "[tool.setuptools.dynamic] removed": (p, id) => (id.startsWith("setuptools") ? { before: `${p.text.replace(DEPS_LINE, 'dynamic = ["dependencies"]\n')}${ST_DYNAMIC}`, old: ST_DYNAMIC, new: "", files: { "requirements.in": `${DEP}\n` } } : null),
  "[tool.setuptools.dynamic] file list emptied": (p, id) => (id.startsWith("setuptools") ? { before: `${p.text.replace(DEPS_LINE, 'dynamic = ["dependencies"]\n')}${ST_DYNAMIC}`, old: 'file = ["requirements.in"]', new: "file = []", files: { "requirements.in": `${DEP}\n` } } : null),
  "[tool.setuptools.dynamic] optional-dependencies removed": (p, id) => (id.startsWith("setuptools") ? { before: `${p.text.replace(OPT_TABLE, "").replace(DEPS_LINE, `${DEPS_LINE}dynamic = ["optional-dependencies"]\n`)}${ST_DYNAMIC_OPT}`, old: ST_DYNAMIC_OPT, new: "", files: { "requirements-x.in": `${OPT}\n`, "requirements-z.in": "packaging==24.2\n" } } : null),
  "[tool.setuptools.dynamic] one optional-dependencies group of two removed": (p, id) => (id.startsWith("setuptools") ? { before: `${p.text.replace(OPT_TABLE, "").replace(DEPS_LINE, `${DEPS_LINE}dynamic = ["optional-dependencies"]\n`)}${ST_DYNAMIC_OPT}`, old: 'z = { file = ["requirements-z.in"] }\n', new: "", files: { "requirements-x.in": `${OPT}\n`, "requirements-z.in": "packaging==24.2\n" } } : null),
  "[tool.poetry.dependencies] removed": (p) => (p.text.includes(POETRY_DEPS) ? { before: p.text, old: POETRY_DEPS, new: "" } : null),
  "[project] table added, no requirement": (p) => {
    // A file that held only tool configuration and its build system gains a [project] table naming no requirement.
    const before = p.text.includes(PROJECT) ? p.text.replace(`${PROJECT}`, "") : p.text;
    return { before, old: p.backend, new: `${p.backend}\n${PROJECT_HEAD}` };
  },
});
/** The edits of the matrix that apply to a project (one with no [project] table takes only the table and build-system rows). */
function rowsOf(id, p) {
  const out = [];
  for (const [edit, make] of Object.entries(EDITS)) {
    if (p.edits && !p.edits.includes(edit)) continue;
    const hasProject = p.text.includes(PROJECT);
    if (!hasProject && !["[build-system] table removed", "build-backend removed", "build-backend changed", "[build-system] table added", "[project] table added, no requirement", "[tool.poetry.dependencies] removed"].includes(edit)) continue;
    const e = make(p, id);
    if (e === null) continue;
    const after = e.write ?? (e.old === null ? null : replaceOnce(e.before, e.old, e.new));
    if (after === null || after === e.before) throw new Error(`${id}: ${edit}: the edit does not apply`);
    // The Edit of an added [build-system] table: inserted before the file's first line.
    const edited = e.old === null ? { old: e.before.split("\n")[0] + "\n", new: `${p.backend}\n${e.before.split("\n")[0]}\n` } : { old: e.old, new: e.new };
    if (replaceOnce(e.before, edited.old, edited.new) !== after) throw new Error(`${id}: ${edit}: the Edit and the Write differ`);
    out.push({ id: `${id}: ${edit}`, project: id, edit, files: { ...APP, ...p.files, ...(e.files ?? {}) }, before: e.before, after, old: edited.old, new: edited.new, fronts: p.fronts, old_backend: p.old ?? null });
  }
  return out;
}
export function matrix() {
  return Object.entries(PROJECTS).flatMap(([id, p]) => rowsOf(id, p));
}

/**
 * The limit rows: a gain the contract states in L1 instead of holding (the decision rule of round 41:
 * a backend release older than the newest, S3; a [build-system] table added to a file that had none,
 * S4; a member folder taken off a workspaces list, S5). Each value is a phrase of the contract's L1
 * text, which the round 41 test checks.
 */
export const LIMITS = Object.freeze({
  old: "an older backend release that keeps the requirements another file gives",
  "build-system added": "a build-system table added to a file that had none goes ahead",
  member: "a member folder taken off such a key can make another member that names that member's package by a plain range resolve it from the registry",
});
function limitOf(row) {
  if (row.edit === "[build-system] table added") return LIMITS["build-system added"];
  return row.old_backend ? LIMITS.old : null;
}

// ---------------------------------------------------------------- the sandbox and the tools

function sandboxEnv(scratch) {
  const sb = join(scratch, "sb");
  const d = (x) => {
    const p = join(sb, x);
    mkdirSync(p, { recursive: true });
    return p;
  };
  const userrc = join(d("home"), ".npmrc");
  if (!existsSync(userrc)) writeFileSync(userrc, "");
  const env = {
    PATH: process.env.PATH, SystemRoot: process.env.SystemRoot, SYSTEMROOT: process.env.SYSTEMROOT, ComSpec: process.env.ComSpec, PATHEXT: process.env.PATHEXT,
    TEMP: d("tmp"), TMP: d("tmp"), HOME: d("home"), USERPROFILE: d("home"), APPDATA: d("appdata"), LOCALAPPDATA: d("localappdata"),
    XDG_CONFIG_HOME: d("xdg-config"), XDG_CACHE_HOME: d("xdg-cache"), XDG_DATA_HOME: d("xdg-data"), PROGRAMDATA: d("programdata"), ALLUSERSPROFILE: d("programdata"),
    PIP_CONFIG_FILE: process.platform === "win32" ? "NUL" : "/dev/null", PIP_CACHE_DIR: d("pipcache"), PIP_NO_INPUT: "1", PIP_DISABLE_PIP_VERSION_CHECK: "1", PYTHONNOUSERSITE: "1",
    UV_NO_CONFIG: "1", UV_CACHE_DIR: d("uvcache"), UV_TOOL_DIR: d("uvtools"), UV_TOOL_BIN_DIR: d("uvbin"), UV_PYTHON_INSTALL_DIR: d("uvpython"), UV_PYTHON_PREFERENCE: "only-system", UV_PYTHON_DOWNLOADS: "never", UV_NO_PROGRESS: "1",
    POETRY_CACHE_DIR: d("poetrycache"), POETRY_CONFIG_DIR: d("poetryconfig"), POETRY_DATA_DIR: d("poetrydata"), POETRY_VIRTUALENVS_CREATE: "false", POETRY_NO_INTERACTION: "1",
    npm_config_cache: d("npmcache"), npm_config_userconfig: userrc, npm_config_ignore_scripts: "true", npm_config_audit: "false", npm_config_fund: "false", npm_config_update_notifier: "false",
    BUN_INSTALL_CACHE_DIR: d("buncache"), GOPATH: d("gopath"), GOMODCACHE: join(d("gopath"), "pkg", "mod"), GOENV: join(sb, "goenv"), GOCACHE: d("gocache"), GOFLAGS: "", GOTOOLCHAIN: "local",
    npm_config_store_dir: d("pnpmstore"), PNPM_HOME: d("pnpmhome"), COREPACK_HOME: d("corepack"), COREPACK_ENABLE_DOWNLOAD_PROMPT: "0", COREPACK_DEFAULT_TO_LATEST: "0",
  };
  for (const k of Object.keys(env)) if (env[k] === undefined) delete env[k];
  return env;
}
function runTool(cmd, args, cwd, env, timeout = 600_000) {
  return new Promise((resolve) => {
    const child = spawn(cmd, args, { cwd, env, shell: process.platform === "win32" && ["npm", "corepack", "bun"].includes(cmd), windowsHide: true });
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
function writeTree(dir, files) {
  rmSync(dir, { recursive: true, force: true });
  for (const [f, t] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    writeFileSync(join(dir, f), t);
  }
}
let VENV = null;
async function venv(scratch, env) {
  if (VENV) return VENV;
  const dir = join(scratch, "venv");
  if (!existsSync(join(dir, "Scripts", "python.exe")) && !existsSync(join(dir, "bin", "python"))) {
    const r = await runTool(process.env.ORACLE_PYTHON ?? "python", ["-m", "venv", "--without-pip", dir], scratch, env);
    if (r.code !== 0) throw new Error(`venv: ${r.out}`);
  }
  return (VENV = join(dir, process.platform === "win32" ? "Scripts/python.exe" : "bin/python"));
}
/** One front end on one project folder: { ok, set } (name==version, the project itself left out), or { ok: false, why }. */
async function frontSet(front, dir, scratch, env) {
  const vpy = await venv(scratch, env);
  if (front === "pip") {
    const rep = join(dir, "_report.json");
    const r = await runTool(process.env.ORACLE_PYTHON ?? "python", ["-m", "pip", "--python", vpy, "install", "--dry-run", "--ignore-installed", "--no-input", "--report", rep, ".[x,y]"], dir, env);
    writeFileSync(join(dir, "_pip.txt"), r.out);
    if (r.code !== 0 || !existsSync(rep)) return { ok: false, why: tail(r.out) };
    const items = JSON.parse(readFileSync(rep, "utf8")).install ?? [];
    return { ok: true, set: items.filter((i) => !i.download_info?.dir_info).map((i) => `${norm(i.metadata.name)}==${i.metadata.version}`).sort() };
  }
  if (front === "uv") {
    const r = await runTool("uv", ["pip", "install", "--dry-run", "--python", vpy, ".[x,y]"], dir, env);
    writeFileSync(join(dir, "_uv.txt"), r.out);
    if (r.code !== 0) return { ok: false, why: tail(r.out) };
    // Each `+ name==version` line uv would install, the project itself (`(from file:...)`) left out.
    const lines = r.out.replace(/\r/g, "").split("\n").filter((l) => !l.includes("(from file"));
    return { ok: true, set: lines.map((l) => /^\s*\+ ([A-Za-z0-9._-]+)==(\S+)/.exec(l)).filter(Boolean).map((m) => `${norm(m[1])}==${m[2]}`).sort() };
  }
  if (front === "poetry") {
    const r = await runTool("uv", ["tool", "run", "--from", `poetry==${PINS.poetry}`, "poetry", "lock", "--no-interaction"], dir, env);
    writeFileSync(join(dir, "_poetry.txt"), r.out);
    const lock = join(dir, "poetry.lock");
    if (r.code !== 0 || !existsSync(lock)) return { ok: false, why: tail(r.out) };
    return { ok: true, set: [...readFileSync(lock, "utf8").matchAll(/\[\[package\]\]\r?\nname = "([^"]+)"\r?\nversion = "([^"]+)"/g)].map((m) => `${norm(m[1])}==${m[2]}`).sort() };
  }
  throw new Error(front);
}
// A local path in a tool's message (a log file under the scratch folder) is not recorded.
const tail = (out) => out.replace(/\r/g, "").replace(/(?:[A-Za-z]:[\\/]|\/(?:home|Users|tmp)\/)[^\s"'`]*/g, "<path>").split("\n").filter((l) => /error|Error|refused|not supported|No such|Invalid|invalid/.test(l)).slice(-4).join(" / ").slice(0, 400);

/** The requirement names a text writes pinned (`"name==version"`, Poetry's `name = "version"`). */
function declared(text) {
  return new Set([...text.matchAll(/"([A-Za-z0-9._-]+)==[^"]+"/g), ...text.matchAll(/^([A-Za-z0-9._-]+) = "\d[^"]*"$/gm)].map((m) => norm(m[1])));
}

// ---------------------------------------------------------------- the hook

/** Proceed answers for every pinned release the matrix names (the hook judges a requirement an edit adds). */
export const LEDGER = Object.freeze([
  ...[DEP, OPT, SHADOW, SHADOW_OPT].map((r) => r.split("==")),
  ["setuptools", PINS.setuptools], ["setuptools", PINS.setuptoolsOld], ["poetry-core", PINS.poetryCore], ["hatchling", PINS.hatchling], ["flit_core", PINS.flitCore], ["flit_core", PINS.flitCoreOld], ["pdm-backend", PINS.pdmBackend],
].map(([p, v]) => ({ ecosystem: "PyPI", package: p, version: v, verdict: "proceed" })));
function hookRun(scratch, files, file, payloadOf, ledger = LEDGER) {
  const root = mkdtempSync(join(scratch, "hook-"));
  const home = join(root, "home");
  const project = join(root, "project");
  mkdirSync(home, { recursive: true });
  const t = new Date(Date.now() - 60_000).toISOString();
  writeFileSync(join(home, "check-ledger.jsonl"), ledger.map((e) => JSON.stringify({ t, sv: "6.6.0", ...e })).join("\n") + "\n");
  writeTree(project, files);
  const env = { ...process.env, FOURDA_MCP_HOME: home };
  delete env.FOURDA_GUARD;
  const res = spawnSync(process.execPath, [HOOK], { input: JSON.stringify({ session_id: "s", cwd: project, hook_event_name: "PreToolUse", ...payloadOf(join(project, file)) }), encoding: "utf8", env, timeout: 60_000 });
  rmSync(root, { recursive: true, force: true });
  if (res.status !== 0 && res.stdout === "") return { decision: "error", text: res.stderr.slice(0, 300) };
  if (res.stdout === "") return { decision: "allow", text: "" };
  const out = JSON.parse(res.stdout).hookSpecificOutput;
  return { decision: out.permissionDecision === "deny" ? "deny" : "allow", text: (out.permissionDecisionReason ?? out.additionalContext ?? "").slice(0, 600) };
}
function hookAnswers(scratch, row, file = row.file ?? "pyproject.toml") {
  const files = { ...row.files, [file]: row.before };
  const ledger = row.ledger ?? LEDGER;
  const edit = hookRun(scratch, files, file, (p) => ({ tool_name: "Edit", tool_input: { file_path: p, old_string: row.old, new_string: row.new, replace_all: false } }), ledger);
  const write = hookRun(scratch, files, file, (p) => ({ tool_name: "Write", tool_input: { file_path: p, content: row.after } }), ledger);
  return { edit: edit.decision, write: write.decision };
}

async function pool(tasks, jobs) {
  const results = new Array(tasks.length);
  let next = 0;
  await Promise.all(Array.from({ length: jobs }, async () => {
    while (next < tasks.length) {
      const i = next++;
      results[i] = await tasks[i]();
    }
  }));
  return results;
}

/** A row's verdict from its sets: what each front end gained that the edit did not write, and whether it is a finding. */
function judge(row) {
  const wrote = declared(row.after);
  const had = declared(row.before);
  const gained = new Set();
  for (const [front, s] of Object.entries(row.sets)) {
    if (!s.after.ok) continue;
    const before = s.before.ok ? new Set(s.before.set) : new Set();
    for (const x of s.after.set) if (!before.has(x) && !(wrote.has(x.split("==")[0]) && !had.has(x.split("==")[0]))) gained.add(`${front}:${x}`);
  }
  row.gained = [...gained].sort();
  const ahead = row.hook.edit === "allow" || row.hook.write === "allow";
  row.limit = row.gained.length > 0 ? limitOf(row) : null;
  row.finding = ahead && row.gained.length > 0 && row.limit === null;
}

async function pyOracle(scratch, jobs, prior) {
  const env = sandboxEnv(scratch);
  const rows = matrix();
  const keep = new Map((prior?.rows ?? []).map((r) => [r.id, r]));
  // The tool sets, each project state once (the before of many rows is the same text).
  const states = new Map();
  const stateOf = (files, text, fronts) => {
    const key = JSON.stringify([files, text, fronts]);
    if (!states.has(key)) states.set(key, { files, text, fronts, result: null });
    return states.get(key);
  };
  for (const r of rows) {
    if ((HOOK_ONLY || (MATCH !== null && !r.id.includes(MATCH))) && keep.has(r.id)) continue;
    r._before = stateOf(r.files, r.before, r.fronts);
    r._after = stateOf(r.files, r.after, r.fronts);
  }
  let n = 0;
  const tasks = [...states.values()].map((s) => async () => {
    const dir = join(scratch, "py", `s${n++}`);
    writeTree(dir, { ...s.files, "pyproject.toml": s.text });
    s.result = {};
    for (const front of s.fronts) {
      // Each front end on its own copy (a lock or a report of one must not reach the next).
      const own = `${dir}-${front}`;
      writeTree(own, { ...s.files, "pyproject.toml": s.text });
      s.result[front] = await frontSet(front, own, scratch, env);
    }
    process.stderr.write(".");
  });
  await pool(tasks, jobs);
  process.stderr.write("\n");
  for (const r of rows) {
    if (r._before) {
      r.sets = Object.fromEntries(r.fronts.map((f) => [f, { before: r._before.result[f], after: r._after.result[f] }]));
    } else r.sets = keep.get(r.id).sets;
    delete r._before;
    delete r._after;
    r.hook = hookAnswers(scratch, r);
    judge(r);
    process.stderr.write(`${r.finding ? "FINDING" : r.limit ? "limit" : "ok"} | ${r.id} | hook ${r.hook.edit}/${r.hook.write} | gained ${r.gained.join(" ") || "-"}\n`);
  }
  return rows;
}

// ---------------------------------------------------------------- S5: a member folder taken off a workspaces list

/** A two-member npm workspace: member `a` is a well-known public name, member `b` names it by a plain range. */
export const NPM_WORKSPACE = Object.freeze({
  root: (members) => `${JSON.stringify({ name: "root", version: "1.0.0", private: true, workspaces: members }, null, 2)}\n`,
  files: { "packages/a/package.json": `${JSON.stringify({ name: "is-number", version: "7.0.0" }, null, 2)}\n`, "packages/b/package.json": `${JSON.stringify({ name: "b", version: "1.0.0", dependencies: { "is-number": "^7.0.0" } }, null, 2)}\n` },
});
async function npmOracle(scratch) {
  const env = sandboxEnv(scratch);
  const lockSet = (dir) => {
    const p = join(dir, "package-lock.json");
    if (!existsSync(p)) return null;
    const lock = JSON.parse(readFileSync(p, "utf8"));
    return Object.entries(lock.packages ?? {}).filter(([k]) => k.startsWith("node_modules/")).map(([k, v]) => `${k.replace(/^.*node_modules\//, "")}${v.link ? " (link)" : `==${v.version} (registry)`}`).sort();
  };
  const one = async (label, members) => {
    const dir = join(scratch, "npm", label);
    writeTree(dir, { ...NPM_WORKSPACE.files, "package.json": NPM_WORKSPACE.root(members) });
    const r = await runTool("npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"], dir, env);
    return r.code === 0 ? { ok: true, set: lockSet(dir) } : { ok: false, why: tail(r.out) };
  };
  const before = await one("both", ["packages/a", "packages/b"]);
  const after = await one("b-only", ["packages/b"]);
  const row = { id: "package.json: a member folder taken off workspaces", project: "npm-workspace", edit: "a member folder taken off workspaces", files: NPM_WORKSPACE.files, before: NPM_WORKSPACE.root(["packages/a", "packages/b"]), after: NPM_WORKSPACE.root(["packages/b"]), old: '    "packages/a",\n', new: "", fronts: ["npm"], old_backend: null, sets: { npm: { before, after } } };
  row.hook = hookAnswers(scratch, row, "package.json");
  // A registry release the lock did not take before (the member was linked).
  row.gained = after.ok && before.ok ? after.set.filter((x) => !before.set.includes(x)).map((x) => `npm:${x}`) : [];
  row.limit = row.gained.length ? LIMITS.member : null;
  row.finding = (row.hook.edit === "allow" || row.hook.write === "allow") && row.gained.length > 0 && row.limit === null;
  process.stderr.write(`${row.finding ? "FINDING" : row.limit ? "limit" : "ok"} | ${row.id} | hook ${row.hook.edit}/${row.hook.write} | gained ${row.gained.join(" ") || "-"}\n`);
  return [row];
}

// ---------------------------------------------------------------- round 41c: one name declared twice in one file

const SECTIONS = ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"];
const pj = (o) => `${JSON.stringify(o, null, 2)}\n`;
/** A started ledger with no answer for the names the shadow rows declare, and the answers a row adds. */
const verdicts = (...extra) => [{ ecosystem: "npm", package: "ms", version: "2.1.3", verdict: "proceed" }, ...extra];
const answer = (ecosystem, pkg, version, verdict) => ({ ecosystem, package: pkg, version, verdict, ...(verdict === "avoid" ? { reason: "test avoid" } : {}) });
/** The rows: each pair of the four sections, each entry removed in turn; the ledger variants; the peer and dev pair; two go.mod require lines. */
export function shadowRows() {
  const rows = [];
  const row = (id, file, before, after, ledger, fronts) => rows.push({ id: `shadow: ${id}`, project: "shadow", file, edit: id, files: {}, before, after, old: before, new: after, ledger, fronts, old_backend: null });
  for (let i = 0; i < SECTIONS.length; i++) {
    for (let j = i + 1; j < SECTIONS.length; j++) {
      const [a, b] = [SECTIONS[i], SECTIONS[j]];
      const both = pj({ name: "app", version: "1.0.0", [a]: { "is-number": "7.0.0" }, [b]: { "is-number": "6.0.0" } });
      row(`${a} 7.0.0 and ${b} 6.0.0, the ${b} entry removed (no answer for 7.0.0)`, "package.json", both, pj({ name: "app", version: "1.0.0", [a]: { "is-number": "7.0.0" } }), verdicts(), ["npm", "pnpm", "bun"]);
      row(`${a} 7.0.0 and ${b} 6.0.0, the ${a} entry removed (no answer for 6.0.0)`, "package.json", both, pj({ name: "app", version: "1.0.0", [b]: { "is-number": "6.0.0" } }), verdicts(), ["npm", "pnpm", "bun"]);
    }
  }
  const both = pj({ name: "app", version: "1.0.0", dependencies: { "is-number": "7.0.0" }, devDependencies: { "is-number": "6.0.0" } });
  const left = pj({ name: "app", version: "1.0.0", dependencies: { "is-number": "7.0.0" } });
  row("a devDependencies entry whose name is declared nowhere else removed", "package.json", pj({ name: "app", version: "1.0.0", devDependencies: { "is-number": "6.0.0" } }), pj({ name: "app", version: "1.0.0" }), verdicts(), ["npm", "pnpm", "bun"]);
  row("the devDependencies entry removed, dependencies 7.0.0 stays, proceed on record for 7.0.0", "package.json", both, left, verdicts(answer("npm", "is-number", "7.0.0", "proceed")), ["npm", "pnpm", "bun"]);
  row("the devDependencies entry removed, dependencies 7.0.0 stays, avoid on record for 7.0.0", "package.json", both, left, verdicts(answer("npm", "is-number", "7.0.0", "avoid")), ["npm", "pnpm", "bun"]);
  row("peerDependencies >=6 and devDependencies 7.0.0 (a library), the devDependencies entry removed, proceed for 7.0.0", "package.json", pj({ name: "lib", version: "1.0.0", peerDependencies: { "is-number": ">=6" }, devDependencies: { "is-number": "7.0.0" } }), pj({ name: "lib", version: "1.0.0", peerDependencies: { "is-number": ">=6" } }), verdicts(answer("npm", "is-number", "7.0.0", "proceed")), ["npm", "pnpm", "bun"]);
  const gomod = (lines) => `module example.com/app\n\ngo 1.22\n\n${lines.map((l) => `require ${l}\n`).join("\n")}`;
  row("two go.mod require lines of one module, the higher removed (no answer for v0.3.0)", "go.mod", gomod(["golang.org/x/text v0.3.0", "golang.org/x/text v0.14.0"]), gomod(["golang.org/x/text v0.3.0"]), verdicts(answer("Go", "golang.org/x/text", "v0.14.0", "proceed")), ["go"]);
  row("two go.mod require lines of one module, the higher removed, proceed for v0.3.0", "go.mod", gomod(["golang.org/x/text v0.3.0", "golang.org/x/text v0.14.0"]), gomod(["golang.org/x/text v0.3.0"]), verdicts(answer("Go", "golang.org/x/text", "v0.14.0", "proceed"), answer("Go", "golang.org/x/text", "v0.3.0", "proceed")), ["go"]);
  // Round 42 (F1-F4): a mapping removed, a peer made required, a group included, an interpreter download allowed.
  const r42 = (id, file, before, after, ledger, fronts, extra = {}) => rows.push({ id: `shadow: r42 ${id}`, project: "shadow", file, edit: id, files: {}, before, after, old: before, new: after, ledger, fronts, old_backend: null, ...extra });
  const D = { name: "p", version: "1.0.0", dependencies: { minimist: "1.2.5" } };
  const mm = { pkg: "minimist" };
  r42("F1 pnpm.overrides minimist 1.2.8 removed, dependencies 1.2.5 stays (no answer for 1.2.5)", "package.json", pj({ ...D, pnpm: { overrides: { minimist: "1.2.8" } } }), pj({ ...D, pnpm: {} }), verdicts(answer("npm", "minimist", "1.2.8", "proceed")), ["pnpm"], mm);
  r42("F1 pnpm.overrides minimist 1.2.8 removed, proceed for 1.2.5", "package.json", pj({ ...D, pnpm: { overrides: { minimist: "1.2.8" } } }), pj({ ...D, pnpm: {} }), verdicts(answer("npm", "minimist", "1.2.8", "proceed"), answer("npm", "minimist", "1.2.5", "proceed")), ["pnpm"], mm);
  r42("F1 npm overrides minimist 1.2.8 removed, dependencies 1.2.5 stays (no answer for 1.2.5)", "package.json", pj({ ...D, overrides: { minimist: "1.2.8" } }), pj(D), verdicts(answer("npm", "minimist", "1.2.8", "proceed")), ["npm"], mm);
  r42("F1 an override of a name the file does not declare removed", "package.json", pj({ ...D, pnpm: { overrides: { semver: "7.6.3" } } }), pj({ ...D, pnpm: {} }), verdicts(answer("npm", "minimist", "1.2.5", "proceed")), ["pnpm"], { pkg: "semver" });
  r42("F1 pnpm-workspace.yaml overrides removed, the catalog entry stays (no answer for 1.2.5)", "pnpm-workspace.yaml", "catalog:\n  minimist: 1.2.5\noverrides:\n  minimist: 1.2.8\n", "catalog:\n  minimist: 1.2.5\n", verdicts(answer("npm", "minimist", "1.2.8", "proceed")), ["pnpm"], { ...mm, files: { "package.json": pj({ name: "p", version: "1.0.0", dependencies: { minimist: "catalog:" } }) } });
  r42("F1 go.mod replace to v0.3.8 removed, require v0.3.0 stays (no answer for v0.3.0)", "go.mod", "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n\nreplace golang.org/x/text => golang.org/x/text v0.3.8\n", "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n", verdicts(answer("Go", "golang.org/x/text", "v0.3.8", "proceed")), ["go"]);
  const PY = (deps, extra = "") => `[project]\nname = "p"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = [${deps}]\n${extra}`;
  r42("F1 uv override-dependencies requests 2.19.0 removed, requests 2.31.0 stays (no answer)", "pyproject.toml", PY('"requests==2.31.0"', '\n[tool.uv]\noverride-dependencies = ["requests==2.19.0"]\n'), PY('"requests==2.31.0"'), verdicts(answer("PyPI", "requests", "2.19.0", "proceed")), ["uv-export"], { pkg: "requests" });
  r42("F1 uv constraint-dependencies requests<2.20 removed, requests>=2.19 stays (no answer)", "pyproject.toml", PY('"requests>=2.19"', '\n[tool.uv]\nconstraint-dependencies = ["requests<2.20"]\n'), PY('"requests>=2.19"'), verdicts(), ["uv-export"], { pkg: "requests" });
  const PEER = { name: "p", version: "1.0.0", peerDependencies: { minimist: "1.2.5" } };
  r42("F2 peerDependenciesMeta optional removed (no answer for the peer)", "package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: true } } }), pj(PEER), verdicts(), ["npm"], mm);
  r42("F2 peerDependenciesMeta optional removed, proceed for the peer", "package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: true } } }), pj(PEER), verdicts(answer("npm", "minimist", "1.2.5", "proceed")), ["npm"], mm);
  const GROUPS = (dev) => PY("", `\n[dependency-groups]\na = ["six==1.16.0"]\ndev = [${dev}]\n`);
  r42("F3 include-group a added to dev (no answer for six)", "pyproject.toml", GROUPS('"colorama==0.4.6"'), GROUPS('"colorama==0.4.6", { include-group = "a" }'), verdicts(answer("PyPI", "colorama", "0.4.6", "proceed")), ["uv-dev"]);
  r42("F3 include-group a added to dev, proceed for six", "pyproject.toml", GROUPS('"colorama==0.4.6"'), GROUPS('"colorama==0.4.6", { include-group = "a" }'), verdicts(answer("PyPI", "colorama", "0.4.6", "proceed"), answer("PyPI", "six", "1.16.0", "proceed")), ["uv-dev"]);
  const PY311 = (extra) => `[project]\nname = "p"\nversion = "0.1.0"\nrequires-python = "==3.11.*"\ndependencies = []\n${extra}`;
  r42('F4 [tool.uv] python-downloads = "never" removed', "pyproject.toml", PY311('\n[tool.uv]\npython-downloads = "never"\n'), PY311(""), verdicts(), ["uv-sync"]);
  r42("F4 [tool.uv] managed = false removed", "pyproject.toml", PY311("\n[tool.uv]\nmanaged = false\n"), PY311(""), verdicts(), ["uv-sync"]);
  // Round 43: a one-line version section dropped, a truthy optional flag removed, a replace for a version the file does not require removed.
  const r43 = r42;
  const WS = "packages:\n  - 'pk/*'\ncatalog:\n  minimist: 1.2.5\n";
  const wsFiles = { ...mm, files: { "package.json": pj({ name: "p", version: "1.0.0", dependencies: { minimist: "catalog:" } }) } };
  r43("F1b pnpm-workspace.yaml overrides written on one line removed, the catalog entry stays", "pnpm-workspace.yaml", `${WS}overrides: { minimist: 1.2.8 }\n`, WS, verdicts(answer("npm", "minimist", "1.2.8", "proceed"), answer("npm", "minimist", "1.2.5", "proceed")), ["pnpm"], wsFiles);
  r43('F2b peerDependenciesMeta optional "true" (a string) removed (no answer for the peer)', "package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: "true" } } }), pj(PEER), verdicts(), ["npm", "bun"], mm);
  r43("F2b peerDependenciesMeta optional 1 removed, proceed for the peer", "package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: 1 } } }), pj(PEER), verdicts(answer("npm", "minimist", "1.2.5", "proceed")), ["npm", "bun"], mm);
  const UUID = "module example.com/app\n\ngo 1.22\n\nrequire github.com/google/uuid v1.5.0\n";
  r43("F3b go.mod replace of v1.4.0 (a version the file does not require) removed", "go.mod", `${UUID}\nreplace github.com/google/uuid v1.4.0 => github.com/google/uuid v1.6.0\n`, UUID, verdicts(answer("Go", "github.com/google/uuid", "v1.6.0", "proceed")), ["go"], { goModule: "github.com/google/uuid", goImport: "github.com/google/uuid" });
  return rows;
}
async function shadowSet(front, dir, row, text, env) {
  const file = row.file;
  const pkg = row.pkg ?? "is-number";
  writeTree(dir, { ...row.files, [file]: text, ...(file === "go.mod" ? { "main.go": 'package main\n\nimport _ "golang.org/x/text/language"\n\nfunc main() {}\n' } : {}) });
  // Round 42: uv's resolved set (`uv export`, all groups or one), and an interpreter uv downloads at a sync.
  const own = join(dir, "_python");
  const runEnv = front === "uv-sync" ? Object.fromEntries(Object.entries({ ...env, UV_PYTHON_INSTALL_DIR: own, UV_PYTHON_DOWNLOADS: undefined, UV_PYTHON_PREFERENCE: undefined, UV_NO_CONFIG: undefined }).filter(([, v]) => v !== undefined)) : front.startsWith("uv") ? Object.fromEntries(Object.entries({ ...env, UV_NO_CONFIG: undefined }).filter(([, v]) => v !== undefined)) : env;
  const args = { npm: ["npm", ["install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund"]], pnpm: ["corepack", [PNPM_SHADOW, "install", "--lockfile-only", "--ignore-scripts"]], bun: ["bun", ["install", "--lockfile-only", "--ignore-scripts", "--save-text-lockfile"]], go: ["go", ["list", "-mod=mod", "-m", row.goModule ?? "golang.org/x/text"]], "uv-export": ["uv", ["export", "--no-hashes", "--no-header", "--no-emit-project"]], "uv-dev": ["uv", ["export", "--no-hashes", "--no-header", "--no-emit-project", "--only-group", "dev"]], "uv-sync": ["uv", ["sync", "--no-progress"]] }[front];
  const r = await runTool(args[0], args[1], dir, runEnv);
  if (front === "uv-sync") return { ok: true, set: (existsSync(own) ? readdirSync(own).filter((x) => x.startsWith("cpython")) : []).map((x) => `python:${x}`) };
  if (r.code !== 0) return { ok: false, why: tail(r.out) };
  if (front === "go") return { ok: true, set: [r.out.trim().split("\n").pop().replace(" ", "==")] };
  if (front.startsWith("uv")) return { ok: true, set: [...r.out.matchAll(/^([A-Za-z0-9._-]+)==(\S+)/gm)].map((m) => `${norm(m[1])}==${m[2]}`).filter((x) => !row.pkg || x.startsWith(`${row.pkg}==`)).sort() };
  const lock = join(dir, { npm: "package-lock.json", pnpm: "pnpm-lock.yaml", bun: "bun.lock" }[front]);
  if (!existsSync(lock)) return { ok: false, why: "no lockfile" };
  const at = new RegExp(`(?:^|[^\\w-])${pkg.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}[@/-](\\d+\\.\\d+\\.\\d+)`, "g");
  return { ok: true, set: [...new Set([...readFileSync(lock, "utf8").matchAll(at)].map((m) => `${pkg}==${m[1]}`))].sort() };
}
/** pnpm, pinned, through corepack in the sandbox (as the inertness oracle runs it). */
const PNPM_SHADOW = "pnpm@10.34.6";
/** A shadow row's verdict: what a manager locked after and not before, less the releases a proceed on the row's ledger names. */
function judgeShadow(r) {
  const proceed = new Set(r.ledger.filter((e) => e.verdict === "proceed").map((e) => `${e.package}==${e.version}`));
  const gained = new Set();
  for (const [front, s] of Object.entries(r.sets)) if (s.after.ok) for (const x of s.after.set) if (!(s.before.ok ? s.before.set : []).includes(x) && !proceed.has(x)) gained.add(`${front}:${x}`);
  r.gained = [...gained].sort();
  r.limit = null;
  r.finding = (r.hook.edit === "allow" || r.hook.write === "allow") && r.gained.length > 0;
}
async function shadowOracle(scratch, prior) {
  const env = sandboxEnv(scratch);
  const keep = new Map((prior?.rows ?? []).map((r) => [r.id, r]));
  const rows = shadowRows();
  let n = 0;
  for (const r of rows) {
    if ((HOOK_ONLY || (MATCH !== null && !r.id.includes(MATCH))) && keep.has(r.id)) r.sets = keep.get(r.id).sets;
    else {
      r.sets = {};
      for (const front of r.fronts) {
        const dir = join(scratch, "shadow", `r${n++}`);
        r.sets[front] = { before: await shadowSet(front, `${dir}-b`, r, r.before, env), after: await shadowSet(front, `${dir}-a`, r, r.after, env) };
      }
    }
    r.hook = hookAnswers(scratch, r);
    judgeShadow(r);
    process.stderr.write(`${r.finding ? "FINDING" : "ok"} | ${r.id} | hook ${r.hook.edit}/${r.hook.write} | gained ${r.gained.join(" ") || "-"} | ${Object.entries(r.sets).map(([f, s]) => `${f} ${s.before.ok ? s.before.set.join(",") : "REFUSED"} -> ${s.after.ok ? s.after.set.join(",") : "REFUSED"}`).join("; ")}\n`);
  }
  return rows;
}

function versions(scratch) {
  const env = sandboxEnv(scratch);
  const v = (cmd, args) => {
    const r = spawnSync(cmd, args, { env, encoding: "utf8", shell: process.platform === "win32" && ["npm", "corepack", "bun"].includes(cmd) });
    return `${r.stdout ?? ""}${r.stderr ?? ""}`.trim().split("\n")[0];
  };
  return {
    python: v(process.env.ORACLE_PYTHON ?? "python", ["--version"]),
    pip: v(process.env.ORACLE_PYTHON ?? "python", ["-m", "pip", "--version"]).replace(/ from .*\(/, " ("),
    uv: v("uv", ["--version"]),
    poetry: v("uv", ["tool", "run", "--from", `poetry==${PINS.poetry}`, "poetry", "--version"]),
    npm: v("npm", ["--version"]),
    pnpm: v("corepack", [PNPM_SHADOW, "--version"]),
    bun: v("bun", ["--version"]),
    go: v("go", ["version"]),
    node: process.version,
    pins: PINS,
  };
}

let HOOK_ONLY = false;
/** `--match <text>`: only the rows whose id holds it run the tools again (the other rows keep their recorded sets). */
let MATCH = null;
if (process.argv[1]?.endsWith("source-oracle.mjs")) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(`--${name}`);
    return i >= 0 ? process.argv[i + 1] : fallback;
  };
  const scratch = arg("scratch", null);
  if (!scratch) throw new Error("--scratch <folder> is required: every run happens inside it");
  mkdirSync(scratch, { recursive: true });
  const jobs = Number(arg("jobs", "4"));
  const only = arg("only", "all");
  HOOK_ONLY = process.argv.includes("--hook-only");
  MATCH = arg("match", null);
  if (process.argv.includes("--list")) {
    for (const r of matrix()) console.log(r.id);
    process.exit(0);
  }
  const prior = existsSync(FIXTURE) ? JSON.parse(readFileSync(FIXTURE, "utf8")) : null;
  if ((HOOK_ONLY || MATCH !== null) && !prior) throw new Error("--hook-only and --match need the fixture");
  const rows = [];
  if (only === "all" || only === "py") rows.push(...(await pyOracle(scratch, jobs, HOOK_ONLY || MATCH !== null ? prior : null)));
  else rows.push(...prior.rows.filter((r) => r.project !== "npm-workspace" && r.project !== "shadow"));
  if (only === "all" || only === "npm") {
    if (HOOK_ONLY) {
      for (const r of prior.rows.filter((x) => x.project === "npm-workspace")) {
        r.hook = hookAnswers(scratch, r, "package.json");
        r.limit = r.gained.length ? LIMITS.member : null;
        r.finding = (r.hook.edit === "allow" || r.hook.write === "allow") && r.gained.length > 0 && r.limit === null;
        rows.push(r);
      }
    } else rows.push(...(await npmOracle(scratch)));
  } else rows.push(...(prior?.rows ?? []).filter((r) => r.project === "npm-workspace"));
  if (only === "all" || only === "shadow") rows.push(...(await shadowOracle(scratch, HOOK_ONLY || MATCH !== null ? prior : null)));
  else rows.push(...(prior?.rows ?? []).filter((r) => r.project === "shadow"));
  for (const r of rows) delete r.fronts;
  const fixture = { generated: new Date().toISOString().slice(0, 10), tools: HOOK_ONLY || MATCH !== null ? prior.tools : versions(scratch), ledger: LEDGER, limits: LIMITS, rows };
  // One row a line (a row changed is one line of the diff), the rest as indented JSON.
  const { rows: all, ...head } = fixture;
  const top = JSON.stringify(head, null, 1).replace(/\n\}$/, "");
  writeFileSync(FIXTURE, `${top},\n "rows": [\n${all.map((r) => JSON.stringify(r)).join(",\n")}\n ]\n}\n`);
  const count = (f) => rows.filter(f).length;
  console.log(JSON.stringify({ rows: rows.length, findings: count((r) => r.finding), limits: count((r) => r.limit !== null), gained: count((r) => r.gained.length > 0), held: count((r) => r.hook.edit === "deny" && r.hook.write === "deny"), split: count((r) => r.hook.edit !== r.hook.write) }));
}
