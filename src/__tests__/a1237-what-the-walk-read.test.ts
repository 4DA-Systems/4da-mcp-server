// SPDX-License-Identifier: Apache-2.0
/**
 * Every file the walk goes by is watched, not the pyproject.toml alone: a `.gitignore` that named a folder for a while and a
 * Cargo.lock that was empty for one call were on no list afterwards, and what they had hidden was read by nobody (review of
 * 2026-12-31, Y1 and Y3). A folder the walk passes over keeps its private names. And two names a file on disk still says are
 * private: a uv workspace root's for its members with no lockfile (Y2), and that of a member whose package.json is cut off (Y4).
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { anySignatureChanged, oneLookEach, signatureMap } from "../live/file-signature.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard } from "../live/private-guard.js";
import type { FileSignature } from "../live/file-signature.js";
import { unlockedManifestSources, withLockAbove, type GroupResolution } from "../live/resolution.js";
import { manifestPrivateSources } from "../live/private-packages.js";
import { findWorkspaceRoot, scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1237-walk-")));
  live = new LiveIntelligence(null);
});
afterEach(() => {
  live.dispose();
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
/** Longer than a tick of the clock the disk stamps with. */
const pause = () => new Promise((done) => setTimeout(done, 20));
const write = async (files: Record<string, string | null>) => {
  await pause();
  for (const [file, text] of Object.entries(files)) {
    if (text === null) {
      fs.rmSync(path.join(root, file));
      continue;
    }
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
};
const walk = (from = root) => {
  const { entries, discovery } = scanProjectTree(from, undefined, { signFolders: true });
  return { groups: treeResolutionGroups(entries), discovery };
};
const start = (from = root) => live.readProject(from, () => walk(from));
const call = async () => {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
};
const why = (ecosystem: string, name: string) => live.runInContext(() => live.lookupPrivateReason(ecosystem, name));
const rows = () => live.getAuditDeps().map((d) => d.name).sort();
const manifest = (name: string, dependencies?: Record<string, string>, more = {}) => JSON.stringify({ name, version: "1.0.0", ...(dependencies ? { dependencies } : {}), ...more });
const PROJECT = '[project]\nname = "api"\nversion = "1"\n';
const GIT = '[tool.uv.sources]\nzq-p = { git = "https://zq.invalid/p" }\n';

describe("a folder .gitignore names for a while, one of its files edited meanwhile (Y1)", () => {
  const REV = "a".repeat(40);
  const kinds: Array<[string, string, string, Record<string, string>, string]> = [
    ["pyproject.toml", "PyPI", "zq-p", { "api/pyproject.toml": `${PROJECT}dependencies = ["flask==1.0", "zq-p"]\n${GIT}` }, "api/pyproject.toml"],
    ["requirements.txt", "PyPI", "zq-p", { "api/requirements.txt": "flask==1.0\nzq-p @ git+https://zq.invalid/p\n" }, "api/requirements.txt"],
    ["a requirements file with a private index", "PyPI", "zq-p", { "api/requirements.txt": "--index-url https://pypi.zz.invalid/simple\nzq-p==1.0\n" }, "api/requirements.txt"],
    ["a name with no version beside a private index", "PyPI", "zq-p", { "api/requirements.txt": "--index-url https://pypi.zz.invalid/simple\nzq-p\n" }, "api/requirements.txt"],
    ["go.mod", "Go", "zq.invalid/p", { "api/go.mod": "module zq.invalid/api\n\nrequire zq.invalid/p v1.0.0\n\nreplace zq.invalid/p => ../p\n" }, "api/go.mod"],
    ["Cargo.lock", "crates.io", "zq-p", { "api/Cargo.toml": '[package]\nname = "api"\nversion = "1.0.0"\n[dependencies]\nzq-p = { git = "https://zq.invalid/p" }\n', "api/Cargo.lock": `version = 3\n[[package]]\nname = "zq-p"\nversion = "1.0.0"\nsource = "git+https://zq.invalid/p#${REV}"\n` }, "api/Cargo.toml"],
    ["package.json with no lockfile", "npm", "zq-p", { "api/package.json": manifest("api", { "zq-p": "git+https://zq.invalid/p.git" }) }, "api/package.json"],
  ];
  for (const ignored of [".gitignore", ".git/info/exclude"]) {
    it.each(kinds)(`${ignored}: %s`, async (_kind, ecosystem, name, files, edited) => {
      await write({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": manifest("r", { ms: "0.7.0" }), [ignored]: "node_modules/\n", ...files });
      start();
      expect(why(ecosystem, name)).not.toBeNull();
      await write({ [ignored]: "node_modules/\napi/\n" });
      await call();
      expect(why(ecosystem, name)).not.toBeNull();
      await write({ [edited]: `${files[edited]}\n` });
      await call();
      expect(why(ecosystem, name)).not.toBeNull();
      expect(why(ecosystem, "zq-other")).toBeNull();
      // Another walk that passes over it.
      await write({ [ignored]: "node_modules/\napi/\nother/\n", "new/package.json": manifest("n", { debug: "4.0.0" }) });
      await call();
      expect(why(ecosystem, name)).not.toBeNull();
      await write({ [ignored]: "node_modules/\n" });
      await call();
      expect(why(ecosystem, name)).not.toBeNull();
      // From the project again, not from what was kept: with the source gone the name is free.
      expect(live.getDiscovery()?.projectDirs).toContain(path.join(root, "api"));
    });
  }

  it.each([
    ["uv.lock", "PyPI", { "api/pyproject.toml": `${PROJECT}dependencies = ["zq-p"]\n${GIT}`, "api/uv.lock": 'version = 1\n[[package]]\nname = "zq-p"\nversion = "1"\nsource = { git = "https://zq.invalid/p" }\n' }],
    ["Cargo.lock", "crates.io", { "api/Cargo.toml": kinds[5][3]["api/Cargo.toml"], "api/Cargo.lock": kinds[5][3]["api/Cargo.lock"] }],
  ] as Array<[string, string, Record<string, string>]>)("its %s deleted after a call: the manifest says it still (Z3)", async (lock, ecosystem, files) => {
    await write({ "package.json": manifest("r", { ms: "0.7.0" }), ".gitignore": "x/\n", ...files });
    start();
    await write({ ".gitignore": "x/\napi/\n" });
    await call();
    await write({ [`api/${lock}`]: null, ".gitignore": "x/\napi/\ny/\n" });
    await call();
    resetPrivateGuard();
    expect(why(ecosystem, "zq-p")).not.toBeNull();
  });

  it.each(["zq-p @ git+https://zq.invalid/p\n", "--index-url https://pypi.zz.invalid/simple\nzq-p\n"])("a name kept for an ignored folder is free once its file is gone: %j", async (text) => {
    await write({ "package.json": manifest("r", { ms: "0.7.0" }), ".gitignore": "x/\n", "api/requirements.txt": text });
    start();
    await write({ ".gitignore": "x/\napi/\n" });
    await call();
    expect(why("PyPI", "zq-p")).not.toBeNull();
    await write({ "api/requirements.txt": null, ".gitignore": "x/\ny/\n" });
    await call();
    resetPrivateGuard();
    expect(why("PyPI", "zq-p")).toBeNull();
  });
});

describe("a project lost for one call is scanned again (Y3)", () => {
  it("Cargo.lock empty, the server started in a member", async () => {
    const lock = 'version = 3\n[[package]]\nname = "a"\nversion = "1.0.0"\ndependencies = ["serde"]\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n';
    await write({ "Cargo.toml": '[workspace]\nmembers = ["a"]\n', "Cargo.lock": lock, "a/Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\nserde = "1"\n', "a/src/lib.rs": "" });
    const from = path.join(root, "a");
    start(from);
    expect(rows()).toEqual(["serde"]);
    await write({ "Cargo.lock": "" });
    await call();
    await write({ "Cargo.lock": lock });
    await call();
    expect(rows()).toEqual(["serde"]);
  });

  it("a root package.json with no dependency for one call, no lockfile, a second manifest below it", async () => {
    await write({ "package.json": manifest("r", { ms: "0.7.0" }), "pk/w/package.json": manifest("w", { debug: "^4.0.0" }) });
    start();
    const before = rows();
    expect(before).toContain("ms");
    await write({ "package.json": manifest("r") });
    await call();
    expect(rows()).not.toContain("ms");
    await write({ "package.json": manifest("r", { ms: "0.7.0" }) });
    await call();
    expect(rows()).toEqual(before);
  });
});

describe("a uv workspace with no lockfile (Y2)", () => {
  const ROOT = `[project]\nname = "root"\nversion = "1"\ndependencies = ["six==1.0"]\n[tool.uv.workspace]\nmembers = ["pk/*"]\n${GIT}`;
  const member = (more = "") => `[project]\nname = "w"\nversion = "1"\ndependencies = ["zq-p", "flask"]\n${more}`;

  it("a name the root takes from git is withheld for a member, from the start; the member's others are not", async () => {
    await write({ "pyproject.toml": ROOT, "pk/w/pyproject.toml": member(), "pk/v/pyproject.toml": member() });
    start();
    expect(why("PyPI", "zq-p")).toContain("git");
    expect(why("PyPI", "flask")).toBeNull();
    // The root's file edited in place: each member goes by it as it is now.
    await write({ "pyproject.toml": ROOT.replaceAll("zq-p", "zq-r") });
    await call();
    resetPrivateGuard();
    expect(why("PyPI", "zq-r")).not.toBeNull();
    expect(why("PyPI", "zq-p")).toBeNull();
  });

  it.each([["deleted", null], ["empty", ""]])("uv.lock %s while the server runs", async (_how, text) => {
    const lock = 'version = 1\n[[package]]\nname = "root"\nversion = "1"\nsource = { virtual = "." }\n[[package]]\nname = "w"\nversion = "1"\nsource = { editable = "pk/w" }\n[[package]]\nname = "zq-p"\nversion = "1"\nsource = { git = "https://zq.invalid/p" }\n';
    await write({ "pyproject.toml": ROOT, "uv.lock": lock, "pk/w/pyproject.toml": member() });
    start();
    expect(why("PyPI", "zq-p")).not.toBeNull();
    await write({ "uv.lock": text });
    await call();
    expect(why("PyPI", "zq-p")).not.toBeNull();
  });

  // As uv 0.6.8 takes them, asked with a package in a local folder (2026-12-31).
  const PLAIN = '[project]\nname = "w"\nversion = "1"\ndependencies = ["zq-p==1.0"]\n';
  const ws = (keys: string) => ROOT.replace('members = ["pk/*"]', keys);
  const rule: Array<[string, boolean, Record<string, string>]> = [
    ["a member", true, { "pyproject.toml": ROOT, "pk/w/pyproject.toml": PLAIN }],
    ["a member, the source a folder", true, { "pyproject.toml": ROOT.replace(/zq-p = .*/, 'zq-p = { path = "vendor/p" }'), "pk/w/pyproject.toml": PLAIN }],
    ["a member, the source an explicit index", true, { "pyproject.toml": `${ROOT.replace(/zq-p = .*/, 'zq-p = { index = "own" }')}\n[[tool.uv.index]]\nname = "own"\nurl = "https://pypi.zz.invalid/simple"\nexplicit = true\n`, "pk/w/pyproject.toml": PLAIN }],
    ["a member of a root with no [project]", true, { "pyproject.toml": ROOT.slice(ROOT.indexOf("[tool.uv.workspace]")), "pk/w/pyproject.toml": PLAIN }],
    ["a member below a folder that only speaks of a workspace", true, { "pyproject.toml": ws('members = ["pk/**"]'), "pk/a/pyproject.toml": `${PROJECT}[tool.uv.sources]\nmylib = { workspace = true }\n`, "pk/a/w/pyproject.toml": PLAIN }],
    ...["git", "index"].map((kind): [string, boolean, Record<string, string>] => [`a member with an old uv.lock of its own that does not hold it (${kind})`, true, {
      "pyproject.toml": kind === "git" ? ROOT : `${ROOT.replace(/zq-p = .*/, 'zq-p = { index = "own" }')}\n[[tool.uv.index]]\nname = "own"\nurl = "https://pypi.zz.invalid/simple"\nexplicit = true\n`,
      "pk/w/pyproject.toml": PLAIN, "pk/w/uv.lock": 'version = 1\n[[package]]\nname = "six"\nversion = "1"\nsource = { registry = "https://pypi.org/simple" }\n' }]),
    ["a folder no pattern names, one with a class of letters", false, { "pyproject.toml": ws('members = ["pk/[!_]*"]'), "examples/demo/pyproject.toml": PLAIN }],
    ["a member by a path with ..", true, { "pyproject.toml": ws('members = ["x/../pk/*"]'), "pk/w/pyproject.toml": PLAIN }],
    ["a member of a root whose table has an escape", true, { "pyproject.toml": ROOT.replace("[tool.uv.workspace]", '[tool.uv."work\\u0073pace"]'), "pk/w/pyproject.toml": PLAIN }],
    ["a member by a class of letters", true, { "pyproject.toml": ws('members = ["pk/[w]"]'), "pk/w/pyproject.toml": PLAIN }],
    ["two levels down, by **", true, { "pyproject.toml": ws('members = ["pk/**"]'), "pk/a/w/pyproject.toml": PLAIN }],
    ["a folder no pattern names", false, { "pyproject.toml": ROOT, "examples/demo/pyproject.toml": PLAIN }],
    ["one level too deep", false, { "pyproject.toml": ROOT, "pk/a/w/pyproject.toml": PLAIN }],
    ["excluded", false, { "pyproject.toml": ws('members = ["pk/*"]\nexclude = ["pk/w"]'), "pk/w/pyproject.toml": PLAIN }],
    ...[["pk/*", false], ["p*", false], ["pk/**", false], ["**/w", false], ["./pk/w", true], ["pk/w/", true], ["PK/W", true], ["pk", true]].map(
      ([out, counts]): [string, boolean, Record<string, string>] => [`a member with exclude ${out}`, counts as boolean, { "pyproject.toml": ws(`members = ["pk/*"]\nexclude = ["${out}"]`), "pk/w/pyproject.toml": PLAIN }],
    ),
    ["a member with a poetry.lock of its own", false, { "pyproject.toml": ROOT, "pk/w/pyproject.toml": PLAIN, "pk/w/poetry.lock": '[[package]]\nname = "zq-p"\nversion = "1.0"\n' }],
    ["no members", false, { "pyproject.toml": ws(""), "pk/w/pyproject.toml": PLAIN }],
    ["a requirements file, no project of uv's", false, { "pyproject.toml": ROOT, "pk/w/requirements.txt": "zq-p==1.0\n" }],
    ["a member that takes it from pypi.org itself", false, { "pyproject.toml": ROOT, "pk/w/pyproject.toml": `${PLAIN}[tool.uv.sources]\nzq_p = { index = "pypi" }\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n` }],
    ["a workspace root of its own", false, { "pyproject.toml": ROOT, "pk/w/pyproject.toml": `${PLAIN}[tool.uv.workspace]\nmembers = ["x/*"]\n` }],
    ["a member of a workspace nearer than that", false, { "pyproject.toml": ws('members = ["pk/**"]'), "pk/a/pyproject.toml": `${PROJECT}[tool.uv.workspace]\nmembers = ["w"]\n`, "pk/a/w/pyproject.toml": PLAIN }],
  ];
  it.each(rule)("the root's source counts for %s: %s", async (_what, counts, files) => {
    await write(files);
    start();
    expect(why("PyPI", "zq-p") !== null).toBe(counts);
  });

  it.each([["deleted", null], ["empty", ""]])("the server started in the member, uv.lock %s (Z2)", async (_how, text) => {
    const lock = 'version = 1\n[[package]]\nname = "root"\nversion = "1"\nsource = { virtual = "." }\n[[package]]\nname = "w"\nversion = "1"\nsource = { editable = "pk/w" }\n[[package]]\nname = "zq-p"\nversion = "1"\nsource = { git = "https://zq.invalid/p" }\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": ROOT, "uv.lock": lock, "pk/w/pyproject.toml": member() });
    start(path.join(root, "pk/w"));
    expect(why("PyPI", "zq-p")).not.toBeNull();
    await write({ "uv.lock": text });
    await call();
    resetPrivateGuard();
    expect([why("PyPI", "zq-p") !== null, why("PyPI", "flask")]).toEqual([true, null]);
    // The root's file, above the folder the server started in, is watched.
    await write({ "pyproject.toml": ROOT.replaceAll("zq-p", "flask") });
    await call();
    expect(why("PyPI", "flask")).not.toBeNull();
  });

  it.each([".", "pk/w"])("a root that is damaged, the server started in %s: the name is withheld", async (from) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": `${ROOT}\n[tool.x\n`, "pk/w/pyproject.toml": PLAIN });
    start(path.join(root, from));
    expect(why("PyPI", "zq-p")).not.toBeNull();
  });

  const conflict = (line: string, other: string) => `<<<<<<< HEAD\n${line}\n=======\n${other}\n>>>>>>> b`;
  const SOURCE = 'zq-p = { git = "https://zq.invalid/p" }';
  it.each(
    [
      ["elsewhere", ROOT.replace('version = "1"', conflict('version = "1"', 'version = "2"'))],
      ["at the source, ours", ROOT.replace(SOURCE, conflict(SOURCE, 'zq-o = { git = "https://zq.invalid/o" }'))],
      ["at the source, theirs", ROOT.replace(SOURCE, conflict('zq-o = { git = "https://zq.invalid/o" }', SOURCE))],
      ["at the members", ROOT.replace('members = ["pk/*"]', conflict('members = ["pk/*"]', 'members = ["libs/*"]'))],
      ["half written", `${ROOT}\n<<<<<<< HEAD\n[tool.x`],
    ].flatMap(([how, text]) => [".", "pk/w"].map((from) => [how, from, text])),
  )("a root with a merge conflict %s, the server started in %s: the name is withheld", async (_how, from, text) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": text, "pk/w/pyproject.toml": PLAIN });
    start(path.join(root, from));
    expect(why("PyPI", "zq-p")).not.toBeNull();
  });

  it("the sources of a folder above that is no workspace root say nothing of the projects below it, as in uv", async () => {
    await write({ "pyproject.toml": ROOT.replace('[tool.uv.workspace]\nmembers = ["pk/*"]\n', ""), "pk/w/pyproject.toml": '[project]\nname = "w"\nversion = "1"\ndependencies = ["zq-p==1.0"]\n' });
    start();
    expect(why("PyPI", "zq-p")).toBeNull();
  });
});

describe("a workspace member whose package.json is broken keeps its name (Y4, Z5)", () => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { ms: "1.0.0" } }, "node_modules/ms": { version: "1.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-1.0.0.tgz", integrity: "sha512-x" } } });
  const base = { "package.json": manifest("s", { ms: "1.0.0" }, { workspaces: ["pk/*"] }), "package-lock.json": lock };
  const shown: Array<[string, string]> = [
    ["cut off", '{"name":"zq-m","version":"1.0.0","dep'],
    ["cut off, NULs in place of the rest", '{"name":"zq-m","version":"1.0.0","dep\0\0\0'],
    ["the name escaped", '{ "name": "\\u007aq-m", '],
    ["a comment before the name", '{ /* { */ "name": /* own */ "zq-m", // }\n'],
    ["other names before it", '{ "author": { "name": "chalk" }, "keywords": ["name"], "description": "name", "name": "zq-m", '],
  ];
  it.each([...shown, ["cut inside the name", '{ "name": "zq-'], ["empty", ""]])("%s, while the server runs", async (_how, text) => {
    await write({ ...base, "pk/w/package.json": manifest("zq-m", { ms: "1.0.0" }) });
    start();
    expect(why("npm", "zq-m")).not.toBeNull();
    await write({ "pk/w/package.json": text });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-m")).toContain("pk/w");
    expect([why("npm", "ms"), why("npm", "chalk")]).toEqual([null, null]);
  });
  // A2: a slip while a dependency is written that the lockfile does not hold yet.
  const DEPS = '"dependencies": { "ms": "1.0.0", "zq-g": "git+ssh://git@zq.invalid/g.git", "zq-f": "file:../../v" } }';
  const slips: Array<[string, string]> = [
    ["a comma left out", `{ "name": "zq-m" "version": "1.0.0", ${DEPS}`],
    ["the last brace left out", `{ "name": "zq-m", "version": "1.0.0", ${DEPS}`.slice(0, -1)],
    ["empty", ""],
  ];
  it.each(slips.flatMap(([how, text]) => [".", "pk/w"].map((from) => [how, from, text])))("%s, started in %s: what it takes from git or a folder is withheld, and free once the file says otherwise", async (_how, from, text) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...base, "pk/w/package.json": `{ "name": "zq-m", "version": "1.0.0", ${DEPS}` });
    start(path.join(root, from));
    const all = () => ["zq-m", "zq-g", "zq-f"].map((name) => why("npm", name) !== null);
    expect(all()).toEqual([true, true, true]);
    await write({ "pk/w/package.json": text });
    await call();
    resetPrivateGuard();
    expect(all()).toEqual([true, true, true]);
    expect(why("npm", "ms")).toBeNull();
    await write({ "pk/w/package.json": manifest("zq-m", { "zq-g": "1.0.0" }) });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-g")).toBeNull();
  });

  // A reading in part never takes the place of a whole one (B1, B2): the reader of Bun stops at the first closing brace too many, and a
  // conflict is read one side after the other.
  const GIT_G = '"zq-g": "git+ssh://git@zq.invalid/g.git"';
  const headed = (deps: string) => `{\n  "name": "zq-m",\n  "version": "1.0.0",\n  "dependencies": {\n    "ms": "1.0.0",\n${deps}\n  }\n}\n`;
  const sides = (ours: string, theirs: string) => headed(`<<<<<<< HEAD\n${ours}\n=======\n${theirs}\n>>>>>>> b`);
  const braces = `{ "name": "zq-m", "version": "1.0.0", "scripts": { "build": "tsc" }}, "dependencies": { "ms": "1.0.0", ${GIT_G} } }`;
  const steps: Array<[string, string[]]> = [
    ["a brace too many", [braces]],
    ["a brace too many, then a comma less", [braces, braces.replace('"1.0.0", "scripts"', '"1.0.0" "scripts"')]],
    ["a conflict, the dependency on our side, then a comma left out", [sides(GIT_G, '"chalk": "5.0.0"'), headed(`${GIT_G}\n"chalk": "5.0.0"`)]],
    ["a conflict, the dependency on their side, then a comma left out", [sides('"chalk": "5.0.0"', GIT_G), headed(`"chalk": "5.0.0"\n${GIT_G}`)]],
    ["a conflict, then empty", [sides(GIT_G, '"chalk": "5.0.0"'), ""]],
  ];
  const everywhere = steps.flatMap(([how, texts]) => [".", "pk/w"].map((from) => [how, from, texts] as const));
  it.each(everywhere)("%s, started in %s: what the member takes from git is withheld until the file is whole and says otherwise", async (_how, from, texts) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...base, "pk/w/package.json": headed(GIT_G) });
    start(path.join(root, from));
    expect(why("npm", "zq-g")).not.toBeNull();
    for (const text of texts) {
      await write({ "pk/w/package.json": text });
      await call();
      resetPrivateGuard();
      expect([why("npm", "zq-g") !== null, why("npm", "zq-m") !== null, why("npm", "ms")]).toEqual([true, true, null]);
    }
    await write({ "pk/w/package.json": headed('"zq-g": "1.0.0"') });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-g")).toBeNull();
  });
  it("a member that is moved while a comma is missing: what its text shows to come from git is withheld (B7)", async () => {
    await write({ ...base, "pk/w/package.json": headed(GIT_G) });
    start();
    await write({ "pk/w/package.json": headed(`${GIT_G}\n"chalk": "5.0.0"`) });
    await call();
    fs.renameSync(path.join(root, "pk", "w"), path.join(root, "pk", "v"));
    await call();
    resetPrivateGuard();
    expect([why("npm", "zq-g") !== null, why("npm", "zq-m") !== null, why("npm", "ms")]).toEqual([true, true, null]);
  });
  it("a member only Bun reads, in single quotes: what it takes from git is withheld from the first call", async () => {
    await write({ ...base, "pk/w/package.json": "{ 'name': 'zq-m', 'version': '1.0.0', 'dependencies': { 'zq-g': 'git+ssh://git@zq.invalid/g.git' } }" });
    start();
    expect(why("npm", "zq-g")).toContain("git");
  });
  const forms: Array<[string, string]> = [["a path", "/opt/zq"], ["a home path", "~/zq"], ["a drive", "C:\\x\\zq"], ["a folder with a blank", "file:../../my v"], ["a folder, backslashes", "file:..\\..\\v"], ["exec", "exec:./x.js"], ["an alias", "npm:zq-real@1.0.0"], ["owner and name", "zqorg/zq"]];
  it.each(forms)("a member with a comma missing, read for the first time: what its text shows to come from %s is withheld (C2, C3)", async (_how, spec) => {
    await write({ ...base, "pk/w/package.json": headed(`"zq-g": ${JSON.stringify(spec)}\n"chalk": "5.0.0"`) });
    start();
    expect([why("npm", "zq-g") !== null, why("npm", "ms"), why("npm", "chalk")]).toEqual([true, null, null]);
  });
  it("a shim of a public package the file requires by version is no source of it, a git source beside a version is (C4)", async () => {
    await write({ "package.json": manifest("s", {}, { workspaces: ["pk/*"] }), "pk/w/package.json": `{ "name": "w", "browser": { "lodash": "./shims/lodash.js" }, "peerDependencies": { "zq-g": "1.0.0" } "dependencies": { "lodash": "4.17.0", ${GIT_G} } }` });
    start();
    expect([why("npm", "lodash"), why("npm", "zq-g") !== null]).toEqual([null, true]);
  });
  it("a manifest only Bun reads, with comments, is a whole one: what it no longer takes from git is free", async () => {
    await write({ ...base, "pk/w/package.json": `// ours\n${headed(`${GIT_G},`)}` });
    start();
    expect(why("npm", "zq-g")).not.toBeNull();
    await write({ "pk/w/package.json": `// ours\n${headed('"chalk": "5.0.0",')}// end\n` });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-g")).toBeNull();
  });
  it.each([".", "pk/v"])("the same slips in the root's package.json, started in %s", async (from) => {
    const text = (deps: string, more = "") => `{ "name": "s", "version": "1.0.0", "scripts": { "build": "tsc" }${more}, "workspaces": ["pk/*"], "overrides": { "zq-o": "git+ssh://git@zq.invalid/o.git" }, "dependencies": { "ms": "1.0.0", ${deps} } }\n`;
    const all = () => ["zq-m", "zq-g", "zq-o"].map((name) => why("npm", name) !== null);
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...base, "package.json": text(GIT_G), "pk/w/package.json": manifest("zq-m", { ms: "1.0.0" }), "pk/v/package.json": manifest("v", { "zq-m": "1.0.0" }) });
    start(path.join(root, from));
    for (const slip of [text(GIT_G), text(GIT_G, "}"), text(`\n<<<<<<< HEAD\n${GIT_G}\n=======\n"chalk": "5.0.0"\n>>>>>>> b\n`), text(`${GIT_G} "chalk": "5.0.0"`)]) {
      await write({ "package.json": slip });
      await call();
      resetPrivateGuard();
      expect(all(), slip).toEqual([true, true, true]);
    }
    await write({ "package.json": text('"zq-g": "1.0.0"') });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-g")).toBeNull();
  });

  // The root's own package.json: with a member the lockfile does not hold yet as the folder the server starts in.
  const ROOT_TEXT = JSON.stringify({ name: "s", version: "1.0.0", workspaces: ["pk/*"], overrides: { "zq-o": "git+ssh://git@zq.invalid/o.git" }, dependencies: { ms: "1.0.0", "zq-g": "git+ssh://git@zq.invalid/g.git" } });
  it.each([".", "pk/v"].flatMap((from) => [["cut off", ROOT_TEXT.slice(0, 40)], ["empty", ""], ["the last brace left out", ROOT_TEXT.slice(0, -1)]].map(([how, text]) => [how, from, text])))("the root's package.json %s, started in %s", async (_how, from, text) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...base, "package.json": ROOT_TEXT, "pk/w/package.json": manifest("zq-m", { ms: "1.0.0" }), "pk/v/package.json": manifest("v", { "zq-m": "1.0.0" }) });
    start(path.join(root, from));
    const all = () => ["zq-m", "zq-g", "zq-o"].map((name) => why("npm", name) !== null);
    expect(all()).toEqual([true, true, true]);
    await write({ "package.json": text });
    await call();
    resetPrivateGuard();
    expect(all()).toEqual([true, true, true]);
    await write({ "package.json": JSON.stringify({ name: "s", version: "1.0.0", workspaces: ["pk/*"], dependencies: { "zq-g": "1.0.0" } }) });
    await call();
    resetPrivateGuard();
    expect(why("npm", "zq-g")).toBeNull();
  });

  it.each(shown)("%s, from the start", async (_how, text) => {
    await write({ ...base, "pk/w/package.json": text });
    start();
    expect(why("npm", "zq-m")).toContain("pk/w");
    expect([why("npm", "ms"), why("npm", "chalk")]).toEqual([null, null]);
  });
});

it("one check looks once at a path, however many lists hold it, and the next check looks again", async () => {
  await write({ f: "1" });
  const file = path.join(root, "f");
  const seen = signatureMap([file]);
  const both = () => oneLookEach(() => {
    const first = anySignatureChanged(seen);
    fs.writeFileSync(file, first ? "3" : "22");
    return [first, anySignatureChanged(seen)];
  });
  expect(both()).toEqual([false, false]);
  expect(both()).toEqual([true, true]);
});

describe("every file the walk opens is in its record", () => {
  const LAYOUT: Record<string, string> = {
    "package.json": manifest("r", undefined, { workspaces: ["pk/*"] }), "lerna.json": "{}", "pnpm-workspace.yaml": "packages:\n  - pk/*\n", ".gitignore": "zz/\n", ".git/info/exclude": "yy/\n",
    "pk/w/package.json": manifest("w", { ms: "1" }), "pk/w/.gitignore": "k\n", "py/pyproject.toml": PROJECT, "py/uv.lock": "version = 1\n", "py/setup.py": "", "py/setup.cfg": "", "po/pyproject.toml": '[tool.poetry]\nname = "a"\n', "po/poetry.lock": "",
    "req/requirements.txt": "-r base.txt\nsix\n", "req/base.txt": "idna\n", "req/constraints.txt": "", "pf/Pipfile": "", "pf/Pipfile.lock": "{}", "go/go.mod": "module x\n", "go/go.sum": "", "go/go.work": "go 1.22\nuse ./m\n", "go/m/go.mod": "module y\n",
    "rs/Cargo.toml": '[workspace]\nmembers = ["a"]\n', "rs/Cargo.lock": "", "rs/a/Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n', "rb/Gemfile": "", "rb/Gemfile.lock": "", "php/composer.json": "{}", "php/composer.lock": "{}",
    "np/package.json": "{}", "np/package-lock.json": "{}", "np/.npmrc": "", "ya/package.json": "{}", "ya/yarn.lock": "", "pn/package.json": "{}", "pn/pnpm-lock.yaml": "", "bu/package.json": "{}", "bu/bun.lock": "", "none/x.txt": "",
  };
  it.each([".", "rs/a", "pk/w", "np", "py", "go/m", "none"])("started in %s", async (from) => {
    await write(LAYOUT);
    const nodeFs = createRequire(import.meta.url)("node:fs") as unknown as Record<string, (...args: unknown[]) => unknown>;
    const real = new Map(["openSync", "readFileSync"].map((name) => [name, nodeFs[name]]));
    const opened = new Set<string>();
    for (const [name, call] of real) {
      nodeFs[name] = (...args) => {
        const at = path.resolve(String(args[0]));
        if (typeof args[0] === "string" && at.startsWith(root)) opened.add(at);
        return call(...args);
      };
    }
    syncBuiltinESMExports();
    let read: string[];
    try {
      read = Object.keys(walk(path.join(root, from)).discovery.readFiles ?? {});
    } finally {
      for (const [name, call] of real) nodeFs[name] = call;
      syncBuiltinESMExports();
    }
    expect(opened.size).toBeGreaterThan(0);
    expect([...opened].filter((file) => !read.includes(file))).toEqual([]);
  });
});

describe("the server started in a module of a go.work with a merge conflict (A1)", () => {
  const WORK = "go 1.21\n\nuse (\n\t./cmd\n\t./m\n)\n";
  const both = (a: string, b: string) => `<<<<<<< HEAD\n${a}=======\n${b}>>>>>>> b\n`;
  const mods = { ".git/HEAD": "ref: refs/heads/main\n", "cmd/go.mod": "module github.com/zqorg/cmd\n\ngo 1.21\n\nrequire github.com/zqorg/m v1.0.0\n", "m/go.mod": "module github.com/zqorg/m\n\ngo 1.21\n" };
  const kinds: Array<[string, string]> = [
    ["in the go line", WORK.replace("go 1.21\n", both("go 1.21\n", "go 1.22\n"))],
    ["over the whole file", both(WORK, `${WORK}// c\n`)],
    ["in another use line", `${WORK}${both("use ./x\n", "use ./y\n")}`],
    ["that takes the module out on one side", WORK.replace("\t./cmd\n", both("\t./cmd\n", ""))],
  ];
  it.each(kinds)("%s: the workspace's other module is withheld, from the start and while the server runs", async (_where, text) => {
    await write({ ...mods, "go.work": WORK });
    start(path.join(root, "cmd"));
    expect(why("Go", "github.com/zqorg/m")).not.toBeNull();
    await write({ "go.work": text });
    await call();
    resetPrivateGuard();
    expect(why("Go", "github.com/zqorg/m")).not.toBeNull();
    start(path.join(root, "cmd"));
    expect(why("Go", "github.com/zqorg/m")).not.toBeNull();
  });
});

describe("a file that ends in NULs, as the disk leaves one when the power goes: what its text shows is withheld", () => {
  const G = { ".git/HEAD": "ref: refs/heads/main\n" };
  const mod = "module github.com/zqorg/r\n\ngo 1.21\n\nrequire (\n\tgithub.com/pkg/errors v0.9.1\n\tgithub.com/zqorg/m v1.0.0\n)\n\nreplace github.com/zqorg/m => ../m\n";
  const crate = (name: string) => `[package]\nname = "${name}"\nversion = "1.0.0"\nedition = "2021"\n\n[dependencies]\nserde = "1"\n`;
  const cargoRoot = '[workspace]\nmembers = ["a", "b"]\n\n[workspace.dependencies]\nzq-c = { git = "https://zq.invalid/c" }\n';
  const kinds: Array<[string, string, string, "Go" | "crates.io", string, Record<string, string>]> = [
    ["go.mod", ".", "go.mod", "Go", "github.com/zqorg/m", { "go.mod": mod }],
    ["its own module in a go.mod", ".", "go.mod", "Go", "github.com/zqorg/r", { "go.mod": mod }],
    ["a sub-project's go.mod", ".", "api/go.mod", "Go", "github.com/zqorg/m", { "package.json": manifest("r", { ms: "0.7.0" }), "api/go.mod": mod }],
    ["go.work above a module", "cmd", "go.work", "Go", "github.com/zqorg/m", { "go.work": "go 1.21\n\nuse (\n\t./cmd\n\t./m\n)\n", "cmd/go.mod": "module github.com/zqorg/cmd\n\ngo 1.21\n\nrequire github.com/zqorg/m v1.0.0\n", "m/go.mod": "module github.com/zqorg/m\n\ngo 1.21\n" }],
    ["the workspace's Cargo.toml above a crate", "b", "Cargo.toml", "crates.io", "zq-c", { "Cargo.toml": cargoRoot, "a/Cargo.toml": crate("a"), "b/Cargo.toml": crate("b") }],
  ];
  it.each(kinds)("%s", async (_what, from, file, ecosystem, name, files) => {
    await write({ ...G, ...files });
    start(path.join(root, from));
    expect(why(ecosystem, name)).not.toBeNull();
    await write({ [file]: `${files[file]}\0\0` });
    await call();
    resetPrivateGuard();
    expect(why(ecosystem, name)).not.toBeNull();
    start(path.join(root, from));
    expect(why(ecosystem, name)).not.toBeNull();
    await write({ [file]: files[file] });
    await call();
    expect([why("Go", "github.com/pkg/errors"), why("crates.io", "serde")]).toEqual([null, null]);
  });

  it("the member crates a workspace's Cargo.toml still lists, and what they take from git, started in another member (B9)", async () => {
    await write({ ...G, "Cargo.toml": `${cargoRoot}\0\0`, "a/Cargo.toml": crate("a"), "b/Cargo.toml": `${crate("zq-mem")}zq-dep = { git = "https://zq.invalid/dep" }\n` });
    start(path.join(root, "a"));
    expect(["zq-mem", "zq-dep", "zq-c", "serde"].map((name) => why("crates.io", name) !== null)).toEqual([true, true, true, false]);
  });

  it("two that name each other as their root end in an answer (C5)", async () => {
    await write({ ...G, "a/Cargo.toml": `${crate("a").replace('edition = "2021"', 'edition = "2021"\nworkspace = "../b"')}\0\0`, "b/Cargo.toml": `${crate("zq-b").replace('edition = "2021"', 'edition = "2021"\nworkspace = "../a"')}\0\0` });
    start(path.join(root, "a"));
    const reason = why("crates.io", "serde");
    expect(reason).toContain("Cargo.toml");
    expect(reason).not.toContain("RangeError");
    expect(why("npm", "ms")).toBeNull();
  });
  it("eighteen nested ones are each read once", async () => {
    const deep = Array.from({ length: 18 }, (_, i) => `d${i}`);
    const files = Object.fromEntries(deep.map((_, i) => [`${deep.slice(0, i).map((d) => `${d}/`).join("")}Cargo.toml`, `${crate(`zq-n${i}`)}\0\0`]));
    await write({ ...G, ...files, [`${deep.join("/")}/Cargo.toml`]: crate("last") });
    start(path.join(root, ...deep));
    expect([why("crates.io", "serde"), why("crates.io", "zq-n0") !== null, why("crates.io", "zq-n17") !== null]).toEqual([null, true, true]);
  });

  it("a Cargo.toml above that is a template, no TOML, withholds nothing of a crate below it", async () => {
    await write({ ...G, "Cargo.toml": "[package]\nname = {{ name }}\n", "b/Cargo.toml": crate("b") });
    start(path.join(root, "b"));
    expect(why("crates.io", "serde")).toBeNull();
  });
});

it("a crate a member inherits before the root defines it is checked as soon as the root does (B4)", async () => {
  const top = (more: string) => `[workspace]\nmembers = ["a"]\n\n[workspace.dependencies]\nserde = "1"\n${more}`;
  await write({ "Cargo.toml": top(""), "a/Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n\n[dependencies]\nlibc = { workspace = true }\n' });
  start();
  await call();
  expect(why("crates.io", "libc")).toContain("does not define it");
  await write({ "Cargo.toml": top('libc = "1"\n') });
  await call();
  expect(why("crates.io", "libc")).toBeNull();
});

describe("a server started in a workspace member, the lockfile of the root coming and going (C1)", () => {
  // As a request is judged: with what other projects of this process are known to take from elsewhere.
  const asked = (name: string) => live.runInContext(() => live.lookupPrivateReason("npm", name) ?? guardRefusalReason("npm", name));
  const top = manifest("s", {}, { workspaces: ["pk/*"] });
  const entry = (name: string) => ({ version: "1.0.0", resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity: "sha512-x" });
  const locked = JSON.stringify({ name: "s", lockfileVersion: 3, packages: { "": { name: "s", workspaces: ["pk/*"] }, "node_modules/a": { resolved: "pk/a", link: true }, "pk/a": { name: "a", version: "1.0.0", dependencies: { ms: "1.0.0" } }, "node_modules/b": { resolved: "pk/b", link: true }, "pk/b": { name: "b", version: "1.0.0" }, "node_modules/ms": entry("ms") } });
  const files = { ".git/HEAD": "ref: refs/heads/main\n", "package.json": top, "pk/a/package.json": manifest("a", { ms: "1.0.0" }), "pk/b/package.json": manifest("b", {}) };
  const withGit = manifest("b", { lodash: "github:zqorg/lodash" });
  it("a public name taken from git for a while is checked again once nothing takes it from there", async () => {
    await write(files);
    start(path.join(root, "pk", "a"));
    await write({ "pk/b/package.json": withGit });
    await call();
    expect(asked("lodash")).not.toBeNull();
    await write({ "pk/b/package.json": manifest("b", {}), "package-lock.json": locked });
    await call();
    expect(asked("lodash")).toBeNull();
  });
  it("and stays withheld while something does", async () => {
    await write(files);
    start(path.join(root, "pk", "a"));
    await write({ "pk/b/package.json": withGit });
    await call();
    await write({ "package-lock.json": locked });
    await call();
    expect(asked("lodash")).not.toBeNull();
    fs.rmSync(path.join(root, "package-lock.json"));
    await call();
    expect(asked("lodash")).not.toBeNull();
  });
});

describe("a Poetry or PDM member below the project's lockfile (D1)", () => {
  const poetry = (name: string, dependencies: string, more = "") => `[tool.poetry]\nname = "${name}"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "^3.9"\n${dependencies}${more}`;
  const pdm = (name: string, dependencies: string[], more = "") => `[project]\nname = "${name}"\nversion = "0.1.0"\ndependencies = ${JSON.stringify(dependencies)}\n${more}`;
  const locked = (name: string, more = "") => `[[package]]\nname = "${name}"\nversion = "1.0"\n${more}\n`;
  const source = (tool: string) => `\n[[tool.${tool}.source]]\nname = "own"\nurl = "https://pypi.zq.invalid/simple"\n`;
  const kinds: Array<[string, string, string, string, string, string]> = [
    ["Poetry", "poetry.lock", `${locked("app-a", '\n[package.source]\ntype = "directory"\nurl = "pk/a"\n')}${locked("six")}[metadata]\nlock-version = "2.0"\n`, poetry("r", 'app-a = { path = "pk/a" }\n'), poetry("app-a", 'six = "^1"\nzq-x = { git = "https://zq.invalid/x.git" }\n'), poetry("app-a", 'six = "^1"\nidna = "^3"\n', source("poetry"))],
    ["PDM", "pdm.lock", `[metadata]\nlock_version = "4.5.0"\n\n${locked("app-a", 'path = "./pk/a"\n')}${locked("six")}`, pdm("r", []), pdm("app-a", ["six", "zq-x @ git+https://zq.invalid/x.git"]), pdm("app-a", ["six", "idna"], source("pdm"))],
  ];
  for (const from of [".", "pk/a"]) {
    it.each(kinds)(`%s, started in ${from}: what the member takes from git and the lockfile lacks is withheld when the lockfile appears`, async (_kind, lock, text, top, member) => {
      await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": top, "pk/a/pyproject.toml": member });
      start(path.join(root, from));
      expect(why("PyPI", "zq-x")).not.toBeNull();
      await write({ [lock]: text });
      await call();
      expect([why("PyPI", "zq-x") !== null, why("PyPI", "six")]).toEqual([true, null]);
    });
    it.each(kinds)(`%s, started in ${from}: an index of the member's own withholds no package of the project`, async (_kind, lock, text, top, _member, indexed) => {
      await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": top, "pk/a/pyproject.toml": indexed, [lock]: text });
      start(path.join(root, from));
      expect(["six", "idna", "attrs"].map((name) => why("PyPI", name))).toEqual([null, null, null]);
    });
  }
  it.each(["PyPI", "pypi"])("Poetry's own name for pypi.org, %s, is no private source, in a member or alone", async (name) => {
    const [, lock, text, top] = kinds[0];
    const asked = `flask = { version = "^1", source = "${name}" }\nzq-c = { version = "^1", source = "corp" }\n`;
    const declared = '\n[[tool.poetry.source]]\nname = "PyPI"\npriority = "primary"\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": top, [lock]: text, "pk/a/pyproject.toml": poetry("app-a", asked) });
    start();
    expect([why("PyPI", "flask"), why("PyPI", "zq-c") !== null]).toEqual([null, true]);
    await write({ "pk/a/pyproject.toml": poetry("app-a", asked, declared) });
    await call();
    expect([why("PyPI", "flask"), why("PyPI", "zq-c") !== null]).toEqual([null, true]);
    await write({ "pk/a/pyproject.toml": poetry("app-a", asked, `${declared}url = "https://pypi.zq.invalid/simple"\n`) });
    await call();
    expect(why("PyPI", "flask")).not.toBeNull();
  });
  it("the rest of a member's folder is read only when its own file or another there may say more: 9 ms each, 2 s in a project of 300 (G3)", async () => {
    const own = kinds[0][4];
    const nul = String.fromCharCode(0);
    const read = async (files: Record<string, string>) => {
      fs.rmSync(path.join(root, "a"), { recursive: true, force: true });
      await write(files);
      const inputs = new Map<string, FileSignature>();
      const { heard } = unlockedManifestSources(root, [{ path: "a/pyproject.toml", ecosystem: "PyPI", named: true }], [], inputs);
      return [[...inputs.keys()].some((file) => path.basename(file) === "poetry.lock"), heard !== undefined];
    };
    expect(await read({ "a/pyproject.toml": own, "a/README.md": "x", "a/src/x.py": "" })).toEqual([false, false]);
    expect(await read({ "a/pyproject.toml": own, "a/requirements.txt": "six==1.16.0\n" })).toEqual([true, false]);
    expect(await read({ "a/pyproject.toml": own, "a/requirements.txt": `zq-c==1.0\n${nul}${nul}` })).toEqual([true, true]);
    expect(await read({ "a/pyproject.toml": own, Pipfile: "", "a/Pipfile": "[packages]\n" })).toEqual([true, false]);
    expect((await read({ "a/pyproject.toml": `${own}[broken\n` }))[0]).toBe(true);
    expect(await read({ "a/pyproject.toml": `${own}<<<<<<< a\nx = 1\n` })).toEqual([true, true]);
    expect(await read({ "a/pyproject.toml": own.replace("[tool.poetry]", `[tool${nul}poetry]`) })).toEqual([true, true]);
  });
  it("such an index read from one side of a merge conflict counts, as in any other project", async () => {
    const indexed = kinds[0][5];
    const read = () => unlockedManifestSources(root, [{ path: "a/pyproject.toml", ecosystem: "PyPI", named: true }], []).unread.length;
    await write({ "a/pyproject.toml": indexed });
    expect(read()).toBe(0);
    await write({ "a/pyproject.toml": `<<<<<<< ours\n${indexed}=======\n${kinds[0][4]}>>>>>>> theirs\n` });
    expect(read()).toBe(1);
  });
});

describe("the root moved down to a member when the lockfile was deleted: what its own file no longer says is free (D5)", () => {
  const pnpm = (spec: string) => ({ "pnpm-lock.yaml": `lockfileVersion: '9.0'\n\nimporters:\n\n  .: {}\n\n  pk/a:\n    dependencies:\n      lodash:\n        specifier: ${spec}\n        version: link:../../v/lodash\n\n  pk/b: {}\n` });
  it("a name the member itself took from a folder", async () => {
    const taken = manifest("a", { lodash: "file:../../v/lodash" });
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": manifest("s"), "pnpm-workspace.yaml": "packages:\n  - 'pk/*'\n", "pk/a/package.json": taken, "pk/b/package.json": manifest("b", { "zq-b": "github:zqorg/b" }), ...pnpm("file:../../v/lodash") });
    start(path.join(root, "pk", "a"));
    await write({ "pnpm-lock.yaml": null });
    await call();
    expect(why("npm", "lodash")).not.toBeNull();
    await write({ "pk/a/package.json": manifest("a", { lodash: "^4.0.0" }) });
    await call();
    expect([why("npm", "lodash"), why("npm", "zq-b") !== null]).toEqual([null, true]);
    await write({ "pk/a/package.json": taken });
    await call();
    expect(why("npm", "lodash")).not.toBeNull();
  });
});

describe("a broken package.json, moved: a path beside a version of the same name (D2, D3)", () => {
  const top = manifest("s", {}, { workspaces: ["pk/*"] });
  const moved = async (text: string) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": top, "pk/a/package.json": manifest("a"), "pk/w/package.json": manifest("w") });
    start();
    fs.rmSync(path.join(root, "pk", "w"), { recursive: true });
    await write({ "pk/v/package.json": text });
    await call();
  };
  it.each(["../../v/zq-p", "zqorg/zq-p"])("taken from %s to develop with, its range given to the peers: withheld", async (spec) => {
    await moved(`{ "name": "w" "devDependencies": { "zq-p": "${spec}" }, "peerDependencies": { "zq-p": "^1.0.0" } }`);
    expect(why("npm", "zq-p")).not.toBeNull();
  });
  it("in a table whose brace is on the next line, and in one inside another", async () => {
    await moved('{ "name": "w" "peerDependencies": { "zq-p": "1", "zq-o": "1" }, "devDependencies":\n{ "zq-p": "../p" }, "overrides": { "x": { "zq-o": "../o" } } }');
    expect([why("npm", "zq-p") !== null, why("npm", "zq-o") !== null]).toEqual([true, true]);
  });
  it.each(['"x: "1", "zq-p": "../p"', '"x": 1", "zq-p": "../p"', 'x": "1", "zq-p": "../p"'])("one quote missing before it on its line: %s", async (line) => {
    await moved(`{ "name": "w", "dependencies": { ${line} }, "peerDependencies": { "zq-p": "1" } }`);
    expect(why("npm", "zq-p")).not.toBeNull();
  });
  it.each(['"devDependencies: {', 'devDependencies": {', '"devDependencies" {', '"devDependencies":\t{'])("a quote or the colon of its table's name missing: %s", async (head) => {
    await moved(`{ "name": "w", ${head} "zq-p": "../../v/zq-p" }, "peerDependencies": { "zq-p": "1" }`);
    expect(why("npm", "zq-p")).not.toBeNull();
  });
  it("a brace after a word that only ends as a table's name does is no table's", async () => {
    await moved(`{ "name": "w", "my-dependencies: { "zq-p": "./shims/p.js" }, "peerDependencies": { "zq-p": "1" }`);
    expect(why("npm", "zq-p")).toBeNull();
  });
  it.each(["4.0.0-alpha.8", "catalog:", "^4.0.0 || ^5.0.0-next.1", "latest"])("a field of the name of a public package the file requires as %s is no source of it", async (range) => {
    await moved(`{ "name": "w" "devDependencies": { "prettier": "${range}", "x": "{" }, "prettier": "../../prettier.config.js" }`);
    expect(why("npm", "prettier")).toBeNull();
  });
});

describe("a private crate just added, its Cargo.lock behind, and one slip in the Cargo.toml (H1)", () => {
  const crate = (name: string, more = "") => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n${more || 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'}\n`;
  const lock = `version = 3\n\n${crate("serde")}${crate("w", 'dependencies = [\n "serde",\n]\n')}`;
  const text = (taken: string, serde = 'serde = "1') => `[package]\nname = "w"\nversion = "1.0.0"\n\n[dependencies]\n${serde}\n${taken}\n`;
  const forms: Array<[string, string]> = [
    ["git", 'zq-a = { git = "https://zq.invalid/a" }'],
    ["git on GitHub", 'zq-a = { git = "https://github.com/zqorg/a" }'],
    ["another registry", 'zq-a = { version = "1", registry = "corp" }'],
    ["another registry, by its index", 'zq-a = { version = "1", registry-index = "sparse+https://zq.invalid/i/" }'],
    ["a folder", 'zq-a = { path = "../a" }'],
    ["a folder beside an empty address", 'zq-a = { git = "", path = "../a" }'],
    ["renamed", 'other = { package = "zq-a", version = "1", registry = "corp" }'],
    ["a dotted key", 'zq-a.git = "https://zq.invalid/a"\nzq-a.branch = "m"'],
    ["a quoted dotted key", '"zq-a".path = "../a"'],
    ["a table of its own", '\n[dependencies.zq-a]\nversion = "1"\nregistry = "corp"'],
    ["a table of its own, before another", '\n[build-dependencies.zq-a]\ngit = "https://zq.invalid/a"\n\n[features]'],
    ["for one platform", "\n[target.'cfg(unix)'.dev-dependencies]\nzq-a = { git = \"https://zq.invalid/a\" }"],
    ["a patch", '\n[patch.crates-io]\nzq-a = { git = "https://zq.invalid/a" }'],
    ["a patch of an address", '\n[patch."https://github.com/zqorg/x"]\nzq-a = { path = "../a" }'],
    ["a patch in a table of its own", '\n[patch.crates-io.zq-a]\npath = "../a"'],
  ];
  it.each(forms)("%s: withheld, alone and in a member, and the crate the lockfile holds is not", async (_form, taken) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": text(taken) });
    start();
    expect([why("crates.io", "zq-a") !== null, why("crates.io", "serde")]).toEqual([true, null]);
    await write({ "Cargo.toml": '[workspace]\nmembers = ["pk/*"]\n', "pk/w/Cargo.toml": text(taken) });
    live = new LiveIntelligence(null);
    resetPrivateGuard();
    start();
    expect([why("crates.io", "zq-a") !== null, why("crates.io", "serde")]).toEqual([true, null]);
  });
  it.each([['serde written twice', 'serde = "1"\nserde = "1"'], ["a line that is none", 'serde = "1"\nx']])("%s, while the server runs", async (_slip, serde) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": text("", 'serde = "1"') });
    start();
    expect(why("crates.io", "zq-a")).toBeNull();
    await write({ "Cargo.toml": text(forms[0][1], serde) });
    await call();
    expect([why("crates.io", "zq-a") !== null, why("crates.io", "serde")]).toEqual([true, null]);
  });
  it("a crate from crates.io in such a file is looked up", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": text('anyhow = { version = "1", registry = "crates-io" }\nrand = "0.8"\n\n[package.metadata.x]\nitoa = { path = "y" }') });
    start();
    expect(["anyhow", "rand", "itoa"].map((name) => why("crates.io", name))).toEqual([null, null, null]);
  });
  const whole = (taken: string) => text(taken, 'serde = "1"');
  const roots = (last: string, members = 'members = ["pk/*"]') => `[workspace]\n${members}\n${last}\n`;
  const SOUND = 'resolver = "2"';
  const taken = `${forms[0][1]}\nzq-b = { version = "1", registry = "corp" }\nzq-c = { path = "../c" }\nrand = "0.8"`;
  const names = () => [...["zq-a", "zq-b", "zq-c"].map((name) => why("crates.io", name) !== null), ...["rand", "serde", "itoa"].map((name) => why("crates.io", name))];
  const held = [true, true, true, null, null, null];
  it.each([
    ["a quote lost", 'resolver = "2', undefined, "pk"],
    ["a line of junk", `${SOUND}\nx`, undefined, "pk"],
    ["NULs at its end", `${SOUND}\n\0\0`, undefined, "pk"],
    ["the list's own quote lost", SOUND, 'members = [pk/*"]', "pk"],
    ["the list's own bracket lost", SOUND, 'members = "pk/*"]', "pk"],
    ["the list's own name cut", `${SOUND}\nx`, 'embers = ["pk/*"]', "pk"],
    ["a member in a folder the walk does not enter", 'resolver = "2', 'members = ["vendor/w"]', "vendor"],
    ["the same, the key in quotes", 'resolver = "2', '"members" = ["vendor/w"]', "vendor"],
    ["the same, beside a piece this server refuses", 'resolver = "2', 'members = ["pk/v.", "vendor/w"]', "vendor"],
  ])("the slip in the workspace's root and the crates in a member that is whole (J1), %s", async (_slip, line, members, folder) => {
    const member = `${folder}/w/Cargo.toml`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(line, members), [member]: whole(taken) });
    start();
    // Those of the project no lockfile holds yet, and one nobody names: only what a file takes from elsewhere is withheld.
    // (With NULs the file is no text, and every crate the lockfile does not hold is.)
    const broken = () => (line.includes("\0") ? names().slice(0, 3) : names());
    expect(broken()).toEqual(line.includes("\0") ? held.slice(0, 3) : held);
    // Broken while the server runs, the crates added after that; and repaired.
    const sound = folder === "pk" ? undefined : 'members = ["vendor/w"]';
    await write({ "Cargo.toml": roots(SOUND, sound), [member]: whole("") });
    live = new LiveIntelligence(null);
    resetPrivateGuard();
    start();
    await write({ "Cargo.toml": roots(line, members) });
    await call();
    await write({ [member]: whole(taken) });
    await call();
    expect(broken()).toEqual(line.includes("\0") ? held.slice(0, 3) : held);
    await write({ "Cargo.toml": roots(SOUND, sound) });
    await call();
    expect(names()).toEqual(held);
  });
  it.each([
    ["one that ends in a dot", '"pk/v.", "vendor/w"'],
    ["one cargo stops at", '"pk/a**", "vendor/w"'],
    ["one of 4,200 characters", `"vendor/w", "${"q".repeat(4_200)}"`],
    ["more than are read at once", `${Array.from({ length: 2_100 }, (_, n) => `"pk/n${n}"`).join(", ")}, "vendor/w"`],
  ])("a root that reads and lists a member this server refuses: the others are read, %s", async (_piece, list) => {
    const excluded = 'zq-x = { git = "https://zq.invalid/x" }';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\nexclude = ["vendor/x"]`, `members = [${list}, "vendor/x*"]`), "vendor/w/Cargo.toml": whole(taken), "vendor/x/Cargo.toml": whole(excluded).replace(/name = "[^"]*"/, 'name = "x"') });
    start();
    // (The crate of a member the root excludes is none of the project's.)
    expect([...names(), why("crates.io", "zq-x")]).toEqual([...held, null]);
  });
  it("a root with more members than are read says that a crate they may name is not known", async () => {
    const more = Object.fromEntries(Array.from({ length: 2_060 }, (_, n) => [`pk/n${n}/Cargo.toml`, `[package]\nname = "n${n}"\nversion = "1.0.0"\n`]));
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(SOUND), "pk/w/Cargo.toml": whole(taken), ...more });
    start();
    expect(["zq-a", "zq-b", "zq-c"].map((name) => why("crates.io", name) !== null)).toEqual([true, true, true]);
  });
  it("a member read for its sources because its root is broken is not listed as one with no lockfile", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\nx`), "pk/w/Cargo.toml": whole(taken) });
    const { discovery } = scanProjectTree(root);
    expect((discovery.unlockedManifests ?? []).map((m) => m.path)).not.toContain("pk/w/Cargo.toml");
  });
  it("a template with a lockfile of its own says nothing of a crate of the project (K2)", async () => {
    const template = `${whole("")}{% if async %}\ntokio = "1"\n{% endif %}\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": whole(""), "template/Cargo.lock": lock, "template/Cargo.toml": template });
    start();
    expect(["itoa", "tokio", "serde"].map((name) => why("crates.io", name))).toEqual([null, null, null]);
  });
  it("a manifest that takes more folders than one reading follows says what it names itself (J2)", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": whole(`${Array.from({ length: 2_500 }, (_, n) => `zq-p${n} = { path = "c/p${n}" }`).join("\n")}\n${forms[0][1]}`) });
    start();
    expect([why("crates.io", "zq-a") !== null, why("crates.io", "serde"), why("crates.io", "itoa")]).toEqual([true, null, null]);
  });
  const company = '\n[workspace.dependencies]\nserde = "1"\nzq-a = { git = "https://zq.invalid/a" }\n';
  it.each([
    ["the root names a private crate, a quote lost", "", `${company}tokio = "1\n`, ""],
    ["the root names a private crate, a line of junk", "", `${company}x\n`, ""],
    ["the same in an example's root", "examples/demo/", `${company}x\n`, ""],
    ["nothing private, one mark of a conflict, a member that takes its sibling by a path", "", ">>>>>>> feature\n", 'core1 = { path = "../core1" }\n'],
    ["the same, NULs at its end", "", "\n\0\0\0", 'core1 = { path = "../core1" }\n'],
  ])("a new public crate beside a root that does not read is checked (review A1, A2), %s", async (_case, at, last, more) => {
    const own: Record<string, string> = at === "" ? {} : { "Cargo.lock": lock, "Cargo.toml": whole("") };
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...own, [`${at}Cargo.lock`]: lock, [`${at}Cargo.toml`]: roots(`${SOUND}\n${last}`), [`${at}pk/w/Cargo.toml`]: whole(more), [`${at}pk/core1/Cargo.toml`]: '[package]\nname = "core1"\nversion = "1.0.0"\n' });
    start();
    expect(["itoa", "serde"].map((name) => why("crates.io", name))).toEqual([null, null]);
    expect(why("crates.io", "zq-a") !== null).toBe(last.includes("zq-a"));
  });
  it.each([
    ["a line of a template", '{% if db %}sqlx = "0.8"{% endif %}\n', null],
    ["one mark of a conflict", 'sqlx = "0.8"\n>>>>>>> feature\n', null],
    ["a line of junk", "x\n", null],
    ["NULs at its end, its line whole", 'sqlx = "0.8"\n\0\0\0', null],
    ["NULs in place of its line", "\0\0\0\0\0\0", "does not define it"],
    ["its line takes it from git", 'sqlx = { git = "https://zq.invalid/a" }\nx\n', "https://zq.invalid"],
    ["a root that reads and does not have it", "", "does not define it"],
  ])("a crate a member inherits from its root (review B), %s", async (_case, last, reason) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\n\n[workspace.dependencies]\nserde = "1"\n${last}`), "pk/w/Cargo.toml": whole("sqlx = { workspace = true }\n") });
    start();
    if (reason === null) expect(why("crates.io", "sqlx")).toBeNull();
    else expect(why("crates.io", "sqlx")).toContain(reason);
    // With no Cargo.lock beside it, nothing shows which crates are crates.io's.
    await write({ "Cargo.lock": null });
    await call();
    expect(why("crates.io", "sqlx")).not.toBeNull();
  });
  it.each([
    ["the root broken", "x\n", true],
    ["the root whole", "", true],
  ])("a crate the lockfile takes from crates.io is checked though an excluded crate takes it from git (review X), %s", async (_case, last, checked) => {
    const fuzz = '[package]\nname = "fuzz"\nversion = "1.0.0"\n\n[dependencies]\nserde = { git = "https://github.com/serde-rs/serde" }\nzq-f = { git = "https://zq.invalid/f" }\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\nexclude = ["pk/fuzz"]\n${last}`), "pk/w/Cargo.toml": whole(taken), "pk/fuzz/Cargo.toml": fuzz });
    start();
    expect(why("crates.io", "serde") === null).toBe(checked);
    expect(names()).toEqual(held);
    if (last !== "") expect(why("crates.io", "zq-f")).toContain("https://zq.invalid");
  });
  it.each([
    ["a member the lockfile holds", "api", false],
    ["a crate it does not hold yet (R)", "other", false],
  ])("a broken root and a crate the lockfile takes from crates.io that a manifest takes from git: %s", async (_case, crate, checked) => {
    const member = `[package]\nname = "${crate}"\nversion = "1.0.0"\n\n[dependencies]\nserde = { git = "https://zq.invalid/s" }\n${taken}\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": `${lock}\n[[package]]\nname = "api"\nversion = "1.0.0"\n`, "Cargo.toml": roots(`${SOUND}\nx`), "pk/w/Cargo.toml": member });
    start();
    expect(why("crates.io", "serde") === null).toBe(checked);
    expect(names().slice(0, 3)).toEqual([true, true, true]);
    const found = manifestPrivateSources(path.join(root, "pk", "w"), "crates.io").map((p) => p.name);
    expect(found).toEqual(expect.arrayContaining(["zq-a", "zq-b", "zq-c"]));
    expect(found.includes("serde")).toBe(!checked);
  });
  it.each([["a line of junk", "x"], ["NULs at its end", "\0\0"]])("what the lines of the broken root take from git is withheld, the lockfile behind: %s", async (_slip, last) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\n[workspace.dependencies]\nserde = { git = "https://zq.invalid/s" }\n${last}`), "pk/w/Cargo.toml": '[package]\nname = "w"\nversion = "1.0.0"\n' });
    start();
    expect(why("crates.io", "serde")).toContain("https://zq.invalid");
    expect(manifestPrivateSources(root, "crates.io").map((p) => p.name)).toContain("serde");
  });
  it.each([
    ["[worksace.dependencies]\nZ", ""],
    ["[workspce.dependencies.zq-a]\ngit = \"https://zq.invalid/a\"", ""],
    ["[workspace.metadata.tool.dependencies]\nZ", ""],
    ["", "[targt.'cfg(unix)'.dependencies]\nZ"],
    ["", "[package.dev-dependencies]\nZ"],
    ["[worksace.dependencies]\nx = { package = \"zq-a\", git = \"https://zq.invalid/a\" }", ""],
  ])("a private crate below a header no cargo table has: %j %j", async (inRoot, inMember) => {
    const Z = 'zq-a = { version = "1", registry = "corp" }';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\n\n${inRoot.replace("Z", Z)}`), "pk/w/Cargo.toml": `${whole("")}\n${inMember.replace("Z", Z)}\n` });
    start();
    expect(why("crates.io", "zq-a")).not.toBeNull();
    expect(["serde", "itoa"].map((name) => why("crates.io", name))).toEqual([null, null]);
  });
  it("a root that begins in one encoding and ends in another withholds no new crate (review Y)", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(SOUND), "pk/w/Cargo.toml": whole('core1 = { path = "../core1" }'), "pk/core1/Cargo.toml": '[package]\nname = "core1"\nversion = "1.0.0"\n' });
    fs.writeFileSync(path.join(root, "Cargo.toml"), Buffer.concat([Buffer.from("\ufeff[workspace]\n", "utf16le"), Buffer.from('members = ["pk/*"]\n')]));
    start();
    expect(why("crates.io", "itoa")).toBeNull();
  });
  it("a broken root with 1,100 members that are not there, and the one that counts last (review Z)", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": lock, "Cargo.toml": roots(`${SOUND}\nx`, `members = [${Array.from({ length: 1_100 }, (_, n) => `"pk/n${n}"`).join(", ")}, "vendor/w"]`), "vendor/w/Cargo.toml": whole(taken) });
    start();
    expect(names()).toEqual(held);
  });
});

describe("one damaged file of a workspace (review of 2027-01-01, L, U, M, R)", () => {
  const PUBLIC = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const crate = (name: string, source = PUBLIC) => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n${source}\n`;
  const member = (name: string, more = "") => `[package]\nname = "${name}"\nversion = "1.0.0"\n\n[dependencies]\nserde = "1"\n${more}`;
  const WORKSPACE = '[workspace]\nmembers = ["crates/*"]\n';
  const project = (name: string) => `[project]\nname = "${name}"\nversion = "1.0.0"\n`;
  const poetry = (name: string) => `[tool.poetry]\nname = "${name}"\nversion = "1.0.0"\n`;
  const held = (ecosystem: string, names: string[]) => names.filter((name) => why(ecosystem, name) !== null);

  const LOCKS: Array<[string, string, string, Record<string, string>]> = [
    ["Cargo.lock", "crates.io", `version = 4\n\n${crate("api", "")}${crate("serde")}${crate("zq-a", 'source = "git+https://zq.invalid/a#0123456789012345678901234567890123456789"\n')}`, { "Cargo.toml": WORKSPACE, "crates/api/Cargo.toml": member("api") }],
    ["uv.lock", "PyPI", 'version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\nsource = { editable = "crates/api" }\n\n[[package]]\nname = "flask"\nversion = "1.0"\nsource = { registry = "https://pypi.org/simple" }\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\nsource = { registry = "https://zq.invalid/simple" }\n', { "pyproject.toml": `${project("r")}[tool.uv.workspace]\nmembers = ["crates/*"]\n`, "crates/api/pyproject.toml": project("api") }],
    ["poetry.lock", "PyPI", '[[package]]\nname = "api"\nversion = "1.0.0"\n\n[package.source]\ntype = "directory"\nurl = "crates/api"\n\n[[package]]\nname = "flask"\nversion = "1.0"\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\n\n[package.source]\ntype = "legacy"\nurl = "https://zq.invalid/simple"\nreference = "corp"\n\n[metadata]\nlock-version = "2.0"\n', { "pyproject.toml": `${poetry("r")}[tool.poetry.dependencies]\napi = { path = "crates/api" }\n`, "crates/api/pyproject.toml": poetry("api") }],
    ["pdm.lock", "PyPI", '[metadata]\nlock_version = "4.5"\n\n[[package]]\nname = "api"\nversion = "1.0.0"\npath = "./crates/api"\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\ngit = "https://zq.invalid/a"\n', { "pyproject.toml": project("r"), "crates/api/pyproject.toml": project("api") }],
  ];
  for (const [slip, damage] of [["whole", ""], ["a conflict mark left", ">>>>>>> feature\n"], ["NULs at its end", "\0\0\0"]]) {
    it.each(LOCKS)(`the server started in a member, the %s above it: ${slip}`, async (lock, ecosystem, text, files) => {
      await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [lock]: `${text}${damage}` });
      start(path.join(root, "crates", "api"));
      expect(why(ecosystem, "zq-a")).not.toBeNull();
      expect(live.getDiscovery()?.workspace?.root).toBe(root);
    });
  }
  it.each(LOCKS)("the server started in a member, the %s above it past the bound of its kind (B1)", async (lock, ecosystem, text, files) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [lock]: `${`# ${"x".repeat(98)}\n`.repeat(70_000)}${text}` });
    start(path.join(root, "crates", "api"));
    expect(why(ecosystem, "zq-a")).not.toBeNull();
    expect(live.getDiscovery()?.workspace?.root).toBe(root);
  });
  it.each(LOCKS)("a member of the %s in a conflict for a while, the server started in it (B2)", async (lock, ecosystem, text, files) => {
    const file = Object.keys(files).find((name) => name.startsWith("crates/"))!;
    const own = lock === "poetry.lock" ? '\n[[tool.poetry.source]]\nname = "corp"\nurl = "https://zq.invalid/simple"\n' : lock === "pdm.lock" ? '\n[[tool.pdm.source]]\nname = "corp"\nurl = "https://zq.invalid/simple"\n' : "";
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [lock]: text, [file]: `${files[file]}${own}` });
    start(path.join(root, "crates", "api"));
    expect(held(ecosystem, ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    for (const conflict of ["<<<<<<< HEAD\n=======\n# b\n>>>>>>> feature\n", "<<<<<<< HEAD\n", ">>>>>>> feature\n", "\0\0\0"]) {
      await write({ [file]: `${files[file]}${own}${conflict}` });
      await call();
      expect(live.getDiscovery()?.workspace?.root).toBe(root);
      expect(why(ecosystem, "zq-a")).not.toBeNull();
      await write({ [file]: `${files[file]}${own}` });
      await call();
      expect(held(ecosystem, ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    }
  });
  it.each(LOCKS.slice(1).flatMap(([lock, , text, files]) => [[lock, text, files, "from its private line on", 0], [lock, text, files, "whole", 1]] as const))("a member of the %s overwritten with NULs, the server started in the root (B3)", async (lock, text, files, _much, all) => {
    const file = "crates/api/pyproject.toml";
    const lost = 'dependencies = ["zq-new"]\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [lock]: text, [file]: all ? "\0".repeat(90) : `${files[file]}${"\0".repeat(lost.length)}` });
    start();
    expect(held("PyPI", ["zq-new", "zq-a"])).toEqual(["zq-new", "zq-a"]);
  });
  it("a damaged lockfile above that does not show the project is not its own", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.toml": '[workspace]\nmembers = ["other"]\nexclude = ["crates"]\n', "Cargo.lock": `version = 4\n\n${crate("other", "")}>>>>>>> feature\n`, "other/Cargo.toml": member("other"), "crates/api/Cargo.toml": member("api") });
    start(path.join(root, "crates", "api"));
    expect(live.getDiscovery()?.workspace).toBeUndefined();
    expect(held("crates.io", ["serde", "itoa"])).toEqual([]);
  });

  const PDM = LOCKS[3][2];
  const SLIPPED: Array<[string, string, (text: string) => string]> = [
    ["a comma missing", "pdm.lock", (text) => text.replace('"flask",', '"flask"')],
    ["a line of junk", "pdm.lock", (text) => `${text}x\n`],
    ["a line of junk", "poetry.lock", (text) => `${text}x\n`],
    ["a quote lost", "poetry.lock", (text) => text.replace('flask = "1"', 'flask = "1')],
    ["a line of junk, an exact version", "pdm.lock", (text) => `${text.replace('"zq-a"', '"zq-a==1.0.0"')}x\n`],
  ];
  it.each(SLIPPED)("a member with %s is a member of the %s still: what that takes from git is not sent", async (_slip, lock, damage) => {
    const poetryLock = LOCKS[2][2].replace('type = "legacy"\nurl = "https://zq.invalid/simple"\nreference = "corp"', 'type = "git"\nurl = "https://zq.invalid/a"');
    const member = lock === "pdm.lock" ? '[project]\nname = "api"\nversion = "1.0.0"\ndependencies = [\n  "flask",\n  "zq-a",\n]\n' : `${poetry("api")}[tool.poetry.dependencies]\nflask = "1"\nzq-a = "1"\n`;
    const file = "crates/api/pyproject.toml";
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": LOCKS[lock === "pdm.lock" ? 3 : 2][3]["pyproject.toml"], [lock]: lock === "pdm.lock" ? PDM : poetryLock, [file]: damage(member) });
    let walks = 0;
    const counted = () => (walks++, walk());
    live.readProject(root, counted);
    expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    expect(rows()).not.toContain("zq-a");
    expect(live.getDiscovery()?.unlockedManifests?.map((m) => m.path)).toEqual([file]);
    // It is no project that waits for a walk: a call that finds nothing changed walks nothing.
    await call();
    await call();
    expect(walks).toBe(1);
    for (const text of [member, damage(member), member]) {
      await write({ [file]: text });
      await call();
      expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    }
  });
  it("a damaged member that is written again inside a call, which walks nothing: its plain names are no project's still", async () => {
    const file = "crates/api/pyproject.toml";
    const member = (more: string) => `${project("api")}dependencies = ["zq-a==1.0.0"${more}]\nx\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": PDM, [file]: member("") });
    start();
    await call();
    expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    await live.beginCall(callMark());
    await write({ [file]: member(', "attrs==1.0.0"') });
    live.refreshIfLockfilesChanged();
    expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    expect(rows()).not.toContain("zq-a");
  });
  it("a damaged PDM member with an index of its own: new names are withheld while it is damaged, and no longer", async () => {
    const file = "crates/api/pyproject.toml";
    const member = `${project("api")}dependencies = ["flask"]\n[[tool.pdm.source]]\nname = "c"\nurl = "https://zq.invalid/s"\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": PDM, [file]: member });
    start();
    await call();
    expect(held("PyPI", ["zz-public"])).toEqual([]);
    await write({ [file]: `${member}x\n` });
    await call();
    await call();
    expect(held("PyPI", ["zz-public"])).toEqual(["zz-public"]);
    await write({ [file]: member });
    await call();
    await call();
    expect(held("PyPI", ["zz-public"])).toEqual([]);
  });
  const NAMES: Array<[string, (text: string) => string]> = [
    ["a quote of its name lost", (text) => text.replace('name = "api"', 'name = "api')],
    ["no name", (text) => text.replace('name = "api"\n', "")],
    ["its name half typed", (text) => text.replace('name = "api"', 'name = "ap"')],
  ];
  const MEMBER_OF = ["uv.lock", "poetry.lock", "pdm.lock"].flatMap((lock) => NAMES.flatMap(([what, damage]) => ["", "crates/api"].map((from): [string, string, string, (text: string) => string] => [what, lock, from, damage])));
  it.each(MEMBER_OF)("a member with %s is the %s's by its folder: what that takes from git is not sent (started in /%s)", async (_what, lock, from, damage) => {
    const entry = (name: string, more: string) => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n${more}\n`;
    const text: Record<string, string> = {
      "uv.lock": `version = 1\n\n${entry("api", 'source = { editable = "crates/api" }\n')}${entry("zq-a", 'source = { git = "https://zq.invalid/a" }\n')}`,
      "poetry.lock": `${entry("api", '\n[package.source]\ntype = "directory"\nurl = "crates/api"\n')}${entry("zq-a", '\n[package.source]\ntype = "git"\nurl = "https://zq.invalid/a"\n')}[metadata]\nlock-version = "2.0"\n`,
      "pdm.lock": `${entry("api", 'path = "./crates/api"\n')}${entry("zq-a", 'git = "https://zq.invalid/a"\n')}`,
    };
    const poetic = lock === "poetry.lock";
    const member = poetic ? `${poetry("api")}[tool.poetry.dependencies]\nzq-a = "1.0.0"\n` : `${project("api")}dependencies = ["zq-a==1.0.0"]\n`;
    const top = poetic ? `${poetry("r")}[tool.poetry.dependencies]\napi = { path = "crates/api" }\n` : `${project("r")}${lock === "uv.lock" ? '[tool.uv.workspace]\nmembers = ["crates/*"]\n' : ""}`;
    const file = "crates/api/pyproject.toml";
    const at = path.join(root, from);
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": top, [lock]: text[lock], [file]: damage(member) });
    // (A server started in it that never read its name takes it for a project by itself, as 6.7.2 does: known first, damaged then.)
    if (from !== "") await write({ [file]: member });
    start(at);
    for (const next of [member, damage(member), member]) {
      expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
      expect(rows()).not.toContain("zq-a");
      await write({ [file]: next });
      await call();
      await call();
    }
    expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
  });
  const CRATE_LOCK = 'version = 4\n\n[[package]]\nname = "api"\nversion = "1.0.0"\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\nsource = "git+https://zq.invalid/a#1"\n';
  const LISTED = 'members = ["crates/*"]';
  it.each([
    ["the members list, known before its name was damaged", LISTED, "", NAMES[0][1], true, true],
    ["the members list, known before it had no name", LISTED, "", NAMES[1][1], true, true],
    ["the members list, known before its name was half typed", LISTED, "", NAMES[2][1], true, true],
    ["a path of the root, known before", "", '[dependencies]\napi = { version = "1", path = "./crates/api/" }\n', NAMES[2][1], true, true],
    ["nobody: a new crate no lockfile holds yet (B)", LISTED, "", NAMES[2][1], false, false],
    ["nobody: its name is damaged from the start", LISTED, "", NAMES[0][1], false, false],
    ["nobody: its name is in single quotes", LISTED, "", (text: string) => text.replace('"api"', "'api'"), false, false],
    ["nobody: a path in a comment (E)", "", '[dependencies]\n# api = { path = "crates/api" }\n', NAMES[1][1], true, false],
    ["nobody: another folder is listed", 'members = ["pk/*"]', "", NAMES[1][1], true, false],
    ["nobody: it is excluded", `${LISTED}\nexclude = ["crates/api"]`, "", NAMES[1][1], true, false],
    ["nobody: its folder is excluded", `${LISTED}\nexclude = ["./crates/"]`, "", NAMES[1][1], true, false],
    ["nobody: it is a workspace of its own", LISTED, "", (text: string) => `${NAMES[1][1](text)}[workspace]\n`, true, false],
  ])("a server started in a crate whose own name does not say it is a member, taken by %s", async (_who, members, more, damage, before, member) => {
    const crate = '[package]\nname = "api"\nversion = "1.0.0"\n[dependencies]\nzq-a = "=1.0.0"\n';
    const at = path.join(root, "crates", "api");
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": CRATE_LOCK, "Cargo.toml": `[workspace]\n${members}\n${more}`, "crates/api/Cargo.toml": crate });
    if (before) expect(findWorkspaceRoot(at)).toHaveProperty("redirect");
    await write({ "crates/api/Cargo.toml": damage(crate) });
    const found = findWorkspaceRoot(at);
    expect(found !== null && "redirect" in found).toBe(member);
    if (!member) return;
    start(at);
    expect(held("crates.io", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    expect(rows()).not.toContain("zq-a");
  });
  it.each([["single quotes", "name = 'api'"], ["no name", ""], ["a cut quote", 'name = "api']])("a server started in a crate with %s reads the .cargo/config.toml beside it: what that registry serves is not sent", async (_how, name) => {
    const crate = `[package]\n${name}\nversion = "1.0.0"\n[dependencies]\nzq-b = "=1.0.0"\n`;
    const config = '[source.crates-io]\nreplace-with = "c"\n[source.c]\nregistry = "sparse+https://zq.invalid/i/"\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": CRATE_LOCK, "Cargo.toml": `[workspace]\n${LISTED}\n`, "crates/api/Cargo.toml": crate, "crates/api/.cargo/config.toml": config });
    start(path.join(root, "crates", "api"));
    expect(held("crates.io", ["zq-b"])).toEqual(["zq-b"]);
    expect(rows()).not.toContain("zq-b");
  });
  const UNREAD: Array<[string, string]> = [["no [project]", '[build-system]\nrequires = ["setuptools"]\n'], ["an indented name", '[project]\n  name = "api"\n  version = "1"\n  dependencies = ["attrs==20.1.0"]\n'], ["a quoted key", '[project]\n"name" = "api"\nversion = "1"\ndependencies = ["attrs==20.1.0"]\n'], ["a cut quote", '[project]\nname = "api\nversion = "1"\n'], ["a name in a file in a conflict", '[project]\nname = "api"\nversion = "1"\n<<<<<<< a\n[tool.a]\nx = 1\n=======\n[tool.a]\nx = 2\n>>>>>>> b\n']];
  const INDEX = 'url = "https://zq.invalid/s"\ndefault = true\n';
  const BESIDE: Array<[string, string, Record<string, string>]> = [["an index in the file", `[[tool.uv.index]]\n${INDEX}`, {}], ["a uv.toml", "", { "uv.toml": `[[index]]\n${INDEX}` }]];
  it.each(["libs/api", "vendor/api"].flatMap((folder) => UNREAD.flatMap(([what, text]) => BESIDE.map(([which, more, files]): [string, string, string, string, Record<string, string>] => [folder, what, which, text + more, files]))))("a server started in %s, a Python folder the uv.lock lists, with %s, reads %s there: what that serves is not sent (RV40, 1)", async (folder, what, _which, text, files) => {
    const lock = `version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\nsource = { editable = "${folder}" }\n`;
    const top = `${project("r")}dependencies = ["api"]\n[tool.uv.sources]\napi = { path = "${folder}", editable = true }\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "uv.lock": lock, "pyproject.toml": top, [`${folder}/pyproject.toml`]: text, ...Object.fromEntries(Object.entries(files).map(([name, body]) => [`${folder}/${name}`, body])) });
    const at = path.join(root, folder);
    expect(findWorkspaceRoot(at) ?? {}).not.toHaveProperty("redirect");
    start(at);
    expect(held("PyPI", ["zq-b"])).toEqual(["zq-b"]);
    await write({ [`${folder}/pyproject.toml`]: `${text}# edited\n` });
    await call();
    await call();
    expect(held("PyPI", ["zq-b"]), what).toEqual(["zq-b"]);
  });
  it("its exact version of a public package is scanned there", async () => {
    const lock = 'version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\nsource = { editable = "vendor/api" }\n';
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "uv.lock": lock, "pyproject.toml": project("r"), "vendor/api/pyproject.toml": UNREAD[1]![1] });
    start(path.join(root, "vendor", "api"));
    expect(rows()).toContain("attrs");
  });
  // (By the name in the damaged text: the lockfile gives no folder for it, or the workspace's list does not show it.)
  it.each([
    ["Python", "pyproject.toml", { "uv.lock": 'version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\n', "pyproject.toml": project("r") }, project("api")],
    ["Cargo", "Cargo.toml", { "Cargo.lock": CRATE_LOCK, "Cargo.toml": '[workspace]\nmembers = ["pk/*"]\n' }, '[package]\nname = "api"\nversion = "1.0.0"\n'],
  ] as Array<[string, string, Record<string, string>, string]>)("a %s member this server knew is its workspace's through a conflict, also where only its name says so", async (_what, name, above, text) => {
    const at = path.join(root, "crates", "api");
    const open = `${text}<<<<<<< a\n=======\n>>>>>>> b\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...above, [`crates/api/${name}`]: open });
    expect(findWorkspaceRoot(at) ?? {}).not.toHaveProperty("redirect");
    await write({ [`crates/api/${name}`]: text });
    expect(findWorkspaceRoot(at)).toHaveProperty("redirect");
    await write({ [`crates/api/${name}`]: open });
    expect(findWorkspaceRoot(at)).toHaveProperty("redirect");
  });
  // Which project a server reads, by the folder it is started in: 6.7.2's own rule (compared with it over 30,000 random starts, RV41). Moved to the
  // root on more than that, a start leaves its own settings read by nobody, and what only they keep back was sent.
  const START: Array<[string, string, string, Record<string, string>]> = [
    ["uv", "uv.lock", "pyproject.toml", { "uv.lock": 'version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\nsource = { editable = "crates/api" }\n', "pyproject.toml": project("r"), "crates/api/pyproject.toml": project("api") }],
    ["Poetry", "poetry.lock", "pyproject.toml", { "poetry.lock": '[[package]]\nname = "api"\nversion = "1.0.0"\n\n[package.source]\ntype = "directory"\nurl = "crates/api"\n', "pyproject.toml": project("r"), "crates/api/pyproject.toml": project("api") }],
    ["PDM", "pdm.lock", "pyproject.toml", { "pdm.lock": '[[package]]\nname = "api"\nversion = "1.0.0"\npath = "./crates/api"\n', "pyproject.toml": project("r"), "crates/api/pyproject.toml": project("api") }],
    ["Cargo", "Cargo.lock", "Cargo.toml", { "Cargo.lock": CRATE_LOCK, "Cargo.toml": `[workspace]\n${LISTED}\n`, "crates/api/Cargo.toml": '[package]\nname = "api"\nversion = "1.0.0"\n' }],
    ["pnpm", "pnpm-lock.yaml", "", { "pnpm-lock.yaml": "lockfileVersion: '9.0'\n\nimporters:\n\n  crates/api:\n    dependencies: {}\n", "package.json": '{"name":"r"}\n', "crates/api/package.json": '{"name":"api"}\n' }],
    ["Go", "go.work", "", { "go.work": "go 1.22\n\nuse (\n\t./crates/api\n)\n", "crates/api/go.mod": "module zq.invalid/api\n\ngo 1.22\n" }],
  ];
  const MARKS = "<<<<<<< a\n=======\n>>>>>>> b\n";
  const STARTS = START.flatMap(([tool, lock, manifest, files]) => [lock, ...(manifest ? [`crates/api/${manifest}`] : [])].map((file): [string, string, Record<string, string>] => [tool, file, files]));
  it.each(STARTS)("%s: a start with %s in a conflict is moved to the root only if it was known there; one with NULs is, as in 6.7.2", async (_tool, file, files) => {
    const at = path.join(root, "crates", "api");
    const moved = () => "redirect" in (findWorkspaceRoot(at) ?? {});
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [file]: files[file] + MARKS });
    expect(moved()).toBe(false);
    await write({ [file]: `${files[file]}\0\0\0\0` });
    expect(moved()).toBe(true);
    await write({ [file]: files[file] + MARKS });
    expect(moved()).toBe(true);
  });
  it.each([["uv", 0, { "uv.toml": '[[index]]\nurl = "https://zq.invalid/s"\ndefault = true\n' }, "PyPI"], ["Cargo", 3, { ".cargo/config.toml": '[source.crates-io]\nreplace-with = "c"\n[source.c]\nregistry = "sparse+https://zq.invalid/i/"\n' }, "crates.io"]] as Array<[string, number, Record<string, string>, string]>)("%s: what the settings beside the start keep back is not sent while the lockfile above is in a conflict (RV41, 1)", async (_tool, which, beside, ecosystem) => {
    const [, lock, , files] = START[which]!;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, [lock]: files[lock] + MARKS, ...Object.fromEntries(Object.entries(beside).map(([name, text]) => [`crates/api/${name}`, text])) });
    start(path.join(root, "crates", "api"));
    expect(held(ecosystem, ["zq-b"])).toEqual(["zq-b"]);
  });
  it("a name only the root's package-lock.json shows private is not sent from a crate whose Cargo.toml ends in NULs (RV41, 2)", async () => {
    const files = START[3]![3];
    const lock = JSON.stringify({ name: "r", lockfileVersion: 3, packages: { "": { name: "r", dependencies: { "zq-n": "1.0.0" } }, "node_modules/zq-n": { version: "1.0.0", resolved: "https://zq.invalid/s/zq-n/-/zq-n-1.0.0.tgz" } } });
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, "crates/api/Cargo.toml": `${files["crates/api/Cargo.toml"]}\0\0\0\0`, "package.json": '{"name":"r","dependencies":{"zq-n":"1.0.0"}}\n', "package-lock.json": lock, "crates/api/package.json": '{"name":"x","dependencies":{"zq-n":"1.0.0"}}\n' });
    start(path.join(root, "crates", "api"));
    expect(held("npm", ["zq-n"])).toEqual(["zq-n"]);
  });
  const RENAMED: Array<[string, (text: string) => string]> = [["under another name", NAMES[2][1]], ["with a line of junk", (text) => `${text}x\n`]];
  it.each(RENAMED)("a member %s is a project of its own in all but the names the lockfile takes from git (RV38: A, C, D, F)", async (_how, damage) => {
    const file = "crates/api/pyproject.toml";
    const lock = '[[package]]\nname = "api"\nversion = "1.0.0"\npath = "./crates/api"\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\ngit = "https://zq.invalid/a"\n';
    const member = `${project("api")}dependencies = ["zq-a==1.0.0", "attrs==20.1.0"]\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": lock, [file]: damage(member) });
    start();
    // Its exact version of a public package no lockfile holds is checked; the scan is not sent the lockfile's git package.
    expect(rows()).toContain("attrs");
    expect(rows()).not.toContain("zq-a");
    expect(held("PyPI", ["zq-a", "attrs", "zz-public"])).toEqual(["zq-a"]);
    // An index of its own, in its file or in a settings file beside it, is in force while it is so, and no longer.
    for (const own of <Array<Record<string, string>>>[{ [file]: `${member}[[tool.pdm.source]]\nname = "c"\nurl = "https://zq.invalid/s"\n` }, { [file]: member, "crates/api/uv.toml": '[[index]]\nurl = "https://zq.invalid/s"\ndefault = true\n' }]) {
      await write({ ...own, [file]: damage(own[file] as string) });
      await call();
      await call();
      expect(held("PyPI", ["attrs", "zz-public"])).toEqual(["attrs", "zz-public"]);
      await write(own);
      await call();
      await call();
      expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    }
  });
  // (A call walks the project again; the refresh inside one reads only the group whose file changed, and the member's stays as it was.)
  it.each([["the next call", () => call()], ["a refresh, which walks nothing", () => live.refreshIfLockfilesChanged()]])("the lockfile takes the name from PyPI by %s: the member's exact version of it is checked again", async (_by, next) => {
    const file = "crates/api/pyproject.toml";
    const lock = (more: string) => `[[package]]\nname = "api"\nversion = "1.0.0"\npath = "./crates/api"\n${more}`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": lock('\n[[package]]\nname = "attrs"\nversion = "1.0.0"\ngit = "https://zq.invalid/a"\n'), [file]: `${project("ap")}dependencies = ["attrs==20.1.0"]\n` });
    start();
    expect(rows()).not.toContain("attrs");
    await write({ "pdm.lock": lock("") });
    await next();
    expect(rows()).toContain("attrs");
  });
  it.each([
    ["a private index alone", 'zq-a', ['source = { registry = "https://zq.invalid/simple" }'], false],
    ["git, and PyPI for another version", "attrs", ['source = { git = "https://zq.invalid/a" }', 'source = { registry = "https://pypi.org/simple" }'], true],
  ])("the uv.lock takes the name from %s: a damaged member's exact version of it is checked only where PyPI is one of its places", async (_from, name, sources, checked) => {
    const held = sources.map((source, i) => `\n[[package]]\nname = "${name}"\nversion = "${i + 1}.0.0"\n${source}\n`).join("");
    const lock = `version = 1\n\n[[package]]\nname = "api"\nversion = "1.0.0"\nsource = { editable = "crates/api" }\n${held}`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": `${project("r")}[tool.uv.workspace]\nmembers = ["crates/*"]\n`, "uv.lock": lock, "crates/api/pyproject.toml": `${project("ap")}dependencies = ["${name}==20.1.0"]\n` });
    start();
    expect(live.getAuditDeps().some((d) => d.name === name && d.version === "20.1.0")).toBe(checked);
  });
  it("a name left out of a member for the lockfile's sake is back once the lockfile no longer takes it from elsewhere, the member not read again", () => {
    const lock = path.join(root, "pdm.lock");
    const above = { group: { dir: root, language: "python", deps: [], devDeps: [] }, resolved: [], audit: [], privateIndex: [{ name: "Attrs", version: null, registry: "https://zq.invalid/a", file: lock }] };
    const dep = { ecosystem: "PyPI", name: "attrs", version: "20.1.0" };
    const member = { group: { dir: path.join(root, "api"), language: "python", deps: ["attrs"], devDeps: [], member: true }, resolved: [dep], audit: [dep], privateIndex: [] };
    const first = withLockAbove([above, member] as unknown as GroupResolution[]);
    expect([first[1].group.deps, first[1].resolved, first[1].audit]).toEqual([[], [], []]);
    const again = withLockAbove([{ ...first[0], privateIndex: [] }, withLockAbove(first)[1]]);
    expect([again[1].group.deps, again[1].resolved, again[1].audit]).toEqual([["attrs"], [dep], [dep]]);
  });
  it("a pyproject.toml with no project below a lockfile that does not hold it points to none", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": PDM, "tools/x/pyproject.toml": "[tool.ruff]\nline-length = 100\n" });
    expect(findWorkspaceRoot(path.join(root, "tools", "x"))).toBeNull();
  });
  const PLACES: Array<[string, string, string]> = [
    ["git", 'zq-new = { git = "https://zq.invalid/a" }\n', "x\n"],
    ["a folder", 'zq-new = { path = "../zq-new" }\n', "x\n"],
    ["a file", 'zq-new = {file="../zq-new.whl"}\n', "x\n"],
    ["an address", '[tool.poetry.dependencies.zq-new]\nurl = "https://zq.invalid/a.whl"\n', "x\n"],
    ["git, by a dotted key", 'zq-new.git = "https://zq.invalid/a"\n', "x\n"],
  ];
  it.each(PLACES)("a damaged Poetry member that takes a name from %s, which the lockfile does not hold yet: not sent", async (_place, line, slip) => {
    const member = `${poetry("api")}[tool.poetry.dependencies]\nflask = "1"\n${line}`;
    const file = "crates/api/pyproject.toml";
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": LOCKS[2][3]["pyproject.toml"], "poetry.lock": LOCKS[2][2], [file]: member + slip });
    for (const from of [root, path.join(root, "crates", "api")]) {
      start(from);
      // What the lockfile installs from its index is checked; a new name is not.
      expect(held("PyPI", ["zq-new", "zz-public"])).toEqual(["zq-new", "zz-public"]);
      expect(rows()).not.toContain("zq-new");
    }
    for (const text of [member, member + slip, member]) {
      await write({ [file]: text });
      await call();
      expect(held("PyPI", ["zq-new"])).toEqual(["zq-new"]);
    }
  });
  // (flask, which the lockfile holds, with them: a pdm.lock need not say which index a package is from, and the file that may is damaged.)
  const MEMBERS: Array<[string, string[], string, string[]]> = [
    ["Mercurial", ["zq-new @ hg+https://zq.invalid/a"], "", ["flask", "zq-new", "zz-public"]],
    ["a folder by a variable", ["zq-new @ {root:uri}/../zq"], "", ["flask", "zq-new", "zz-public"]],
    ["a folder, editable", [], '[tool.pdm.dev-dependencies]\ndev = ["-e file:///${PROJECT_ROOT}/../zq#egg=zq-new"]\n', ["flask", "zq-new", "zz-public"]],
    ["a page of a code host", ["zq-new @ https://github.com/acme/zq-new/archive/refs/tags/v1"], "", ["zq-new"]],
    ["nowhere but PyPI", [], "", []],
    ["nowhere, in a file of 17 KB", [], `[tool.ruff.lint.per-file-ignores]\n${Array.from({ length: 500 }, (_, i) => `"src/pkg/module_${i}.py" = ["E501"]\n`).join("")}`, []],
    ["nowhere, with the links of a project", [], '[project.urls]\nRepository = "https://github.com/a/b"\nSource = "https://github.com/a/b"\n', []],
  ];
  it.each(MEMBERS)("a damaged PDM member that takes a name from %s: new names are withheld only where it may name a place (H1, H3, A, B)", async (_from, requirements, more, withheld) => {
    const names = ["flask", ...requirements].map((name) => `"${name}"`).join(", ");
    const lock = `${PDM}\n[[package]]\nname = "flask"\nversion = "1.0"\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": lock, "crates/api/pyproject.toml": `${project("api")}dependencies = [${names}]\n${more}x\n` });
    start();
    expect(held("PyPI", ["flask", "zq-new", "zz-public"])).toEqual(withheld);
  });
  it.each([
    ["a stray line", (text: string) => Buffer.from(`${text}x\n`)],
    ["a line in UTF-16 at its end", (text: string) => Buffer.concat([Buffer.from(text), Buffer.from("# x\r\n", "utf16le")])],
  ])("the pyproject.toml of a project by itself with %s, and a path of a tool's: a name of PyPI is checked", async (_slip, damage) => {
    const file = "other/pyproject.toml";
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), [file]: project("other") });
    fs.writeFileSync(path.join(root, file), damage(`${project("other")}\n[tool.hatch.version]\npath = "a.py"\n`));
    start();
    expect(held("PyPI", ["zz-public"])).toEqual([]);
  });
  it.each([["uv.lock", 1], ["pdm.lock", 3]] as const)("the server started in the root, the %s past its size: what it takes from git for a member is not sent", async (lock, at) => {
    const [, ecosystem, text, files] = LOCKS[at];
    const member = `${project("api")}dependencies = ["flask", "zq-a"]\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", ...files, "crates/api/pyproject.toml": member, [lock]: `${`# ${"x".repeat(98)}\n`.repeat(70_000)}${text}` });
    start();
    expect(held(ecosystem, ["zq-a"])).toEqual(["zq-a"]);
    expect(rows()).not.toContain("zq-a");
    await write({ [lock]: text });
    await call();
    expect(held(ecosystem, ["zq-a", "flask"])).toEqual(["zq-a"]);
  });
  it("the lockfile in a conflict for a while: a PDM member's own index does not stay (B2)", async () => {
    const member = `${project("api")}dependencies = ["flask"]\n\n[[tool.pdm.source]]\nname = "corp"\nurl = "https://zq.invalid/simple"\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "pyproject.toml": project("r"), "pdm.lock": PDM, "crates/api/pyproject.toml": member });
    start();
    expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    for (const text of [`<<<<<<< HEAD\n${PDM}=======\n${PDM}# b\n>>>>>>> feature\n`, `${PDM}>>>>>>> feature\n`]) {
      await write({ "pdm.lock": text });
      await call();
      await write({ "pdm.lock": PDM });
      await call();
      expect(held("PyPI", ["zq-a", "zz-public"])).toEqual(["zq-a"]);
    }
  });

  const mixed = (text: string) => Buffer.concat([Buffer.from(text), Buffer.from('log = "0.4"\r\n', "utf16le")]);
  it.each([
    ["NULs at its end", (text: string) => Buffer.from(`${text}\0\0\0`)],
    ["a line in UTF-16 at its end", mixed],
    ["UTF-16 with a plain line at its end", (text: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(text, "utf16le"), Buffer.from('log = "0.4"\n')])],
    ["a merge conflict left open", (text: string) => Buffer.from(`${text}<<<<<<< HEAD\nx = 1\n`)],
  ])("a fuzz crate with its own workspace beside a root with %s (U)", async (_slip, damage) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.lock": `version = 4\n\n${crate("core1", "")}${crate("serde")}`, "crates/core/Cargo.toml": member("core1"), "fuzz/Cargo.toml": `${member("fuzz", 'core1 = { path = "../crates/core" }\n')}\n[workspace]\nmembers = ["."]\n` });
    fs.writeFileSync(path.join(root, "Cargo.toml"), damage(`${WORKSPACE}exclude = ["fuzz"]\n`));
    start();
    expect(held("crates.io", ["serde", "itoa"])).toEqual([]);
  });

  it.each(["patch", "path"])("a tool's table in a crate taken by %s says nothing of the project (M)", async (by) => {
    const table = '\n[package.metadata.x.dependencies]\nrand = { git = "https://github.com/rust-random/rand" }\n';
    await write({
      ".git/HEAD": "ref: refs/heads/main\n",
      "Cargo.toml": by === "patch" ? `${WORKSPACE}\n[patch.crates-io]\nlog = { path = "vendor/log" }\n` : WORKSPACE,
      "Cargo.lock": `version = 4\n\n${crate("api", "")}${crate("log", "")}${crate("rand")}${crate("serde")}`,
      "crates/api/Cargo.toml": member("api", `rand = "0.8"\n${by === "path" ? 'log = { path = "../../vendor/log" }\n' : ""}`),
      "vendor/log/Cargo.toml": member("log", table),
    });
    start();
    expect(held("crates.io", ["rand", "serde"])).toEqual([]);
    expect(rows()).toContain("rand");
  });

  it("an example in a description is no dependency, a tool's table below it", async () => {
    const text = `[package]\nname = "api"\nversion = "1.0.0"\ndescription = """\n[dependencies]\nitoa = { path = "q" }\n"""\n\n[dependencies]\nrand = "0.8"\n\n[package.metadata.x.dependencies]\nlog = "1"\n`;
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.toml": WORKSPACE, "Cargo.lock": `version = 4\n\n${crate("api", "")}${crate("serde")}`, "crates/api/Cargo.toml": text });
    start();
    expect(held("crates.io", ["serde", "log", "itoa"])).toEqual([]);
  });

  const SLIPS: Array<[string, string]> = [["a lost quote", '[workspace.dependencies]\ntokio = "1\n'], ["a line of junk", "x\n"], ["a conflict mark left", ">>>>>>> f\n"]];
  for (const from of [".", "crates/api"]) {
    it.each(SLIPS)(`a member the lockfile does not hold yet, the root with %s, started in ${from} (R)`, async (_slip, damage) => {
      await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.toml": `${WORKSPACE}${damage}`, "Cargo.lock": `version = 4\n\n${crate("api-old", "")}${crate("serde")}${crate("zq-a")}`, "crates/api/Cargo.toml": member("api", 'zq-a = { version = "1", registry = "corp" }\n') });
      start(path.join(root, from));
      expect(held("crates.io", ["zq-a", "serde", "itoa"])).toEqual(["zq-a"]);
    });
  }
  it.each(SLIPS)("what an excluded crate takes from git, the root with %s (X)", async (_slip, damage) => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.toml": `${WORKSPACE}exclude = [\n  "crates/old",\n]\n${damage}`, "Cargo.lock": `version = 4\n\n${crate("api", "")}${crate("serde")}${crate("rand")}`, "crates/api/Cargo.toml": member("api"), "crates/old/Cargo.toml": member("old", 'rand = { git = "https://github.com/rust-random/rand" }\n') });
    start();
    expect(held("crates.io", ["rand", "serde", "itoa"])).toEqual([]);
  });
  it("an excluded crate the lockfile holds is the project's", async () => {
    await write({ ".git/HEAD": "ref: refs/heads/main\n", "Cargo.toml": `${WORKSPACE}exclude = ["crates/old"]\nx\n`, "Cargo.lock": `version = 4\n\n${crate("api", "")}${crate("old", "")}${crate("serde")}${crate("rand")}`, "crates/api/Cargo.toml": member("api", 'old = { path = "../old" }\n'), "crates/old/Cargo.toml": member("old", 'rand = { git = "https://zq.invalid/rand" }\n') });
    start();
    expect(held("crates.io", ["rand", "serde", "itoa"])).toEqual(["rand"]);
  });

  // A crate of the workspace that is an npm package or a Go module too is a folder of its own, its registry beside it (RV42).
  const OWN_LOCK: Array<[string, Record<string, string>]> = [
    ["package-lock.json", { "crates/api/package.json": manifest("x", { ms: "2.0.0" }), "crates/api/package-lock.json": JSON.stringify({ name: "x", lockfileVersion: 3, packages: { "": { name: "x", version: "1.0.0", dependencies: { ms: "2.0.0" } }, "node_modules/ms": { version: "2.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-2.0.0.tgz" } } }) }],
    ["go.sum", { "crates/api/go.mod": "module zz.test/api\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n", "crates/api/go.sum": "golang.org/x/text v0.3.0 h1:x=\n" }],
  ];
  const DAMAGES: Array<[string, (text: string) => string]> = [["a conflict mark left", (text) => `${text}>>>>>>> topic\n`], ["NULs at its end", (text) => `${text}\0\0\0\0`]];
  const replaced = (host: string) => `[source.crates-io]\nreplace-with = "c"\n[source.c]\nregistry = "sparse+https://${host}/"\n`;
  const own = (files: Record<string, string>, host = "zq.invalid") => ({
    ".git/HEAD": "ref: refs/heads/main\n",
    "Cargo.toml": WORKSPACE,
    "Cargo.lock": `version = 4\n\n${crate("api", "")}${crate("serde")}${crate("zq-c")}${crate("rand")}`,
    "crates/api/.cargo/config.toml": replaced(host),
    "crates/api/Cargo.toml": member("api", 'zq-c = "=1.0.0"\nz2 = { version = "1", package = "zq-d" }\n'),
    ...files,
  });
  for (const from of [".", "crates/api"]) {
    for (const [lock, files] of OWN_LOCK) {
      it.each(DAMAGES)(`what a crate with its own registry and ${lock} takes, its Cargo.toml with %s, started in ${from}`, async (_slip, damage) => {
        const all = own(files);
        const text = all["crates/api/Cargo.toml"];
        await write({ ...all, "crates/api/Cargo.toml": damage(text) });
        start(path.join(root, from));
        expect(held("crates.io", ["zq-c", "zq-d", "rand"])).toEqual(["zq-c", "zq-d"]);
        expect(why("crates.io", "zq-c")).toMatch(/Cargo\.toml .*then ask again/);
        // (Kept as the crates they are.)
        expect([...(live as unknown as { heardNames: Map<string, string> }).heardNames.keys()].sort()).toEqual(["crates.io\0serde", "crates.io\0z2", "crates.io\0zq-c", "crates.io\0zq-d"]);
        // Repaired, damaged again, and whole while the server runs: withheld all along, and the crate the others take is not.
        for (const now of [text, damage(text), text]) {
          await write({ "crates/api/Cargo.toml": now });
          await call();
          expect(held("crates.io", ["zq-c", "rand"])).toEqual(["zq-c"]);
        }
        expect(why("crates.io", "zq-c")).not.toContain("then ask again");
      });
    }
  }
  it.each(DAMAGES)("a Cargo.toml with %s, repaired between the reading of its names and of its registry", async (_slip, damage) => {
    const all = own(OWN_LOCK[0][1]);
    const text = all["crates/api/Cargo.toml"];
    await write({ ...all, "crates/api/Cargo.toml": damage(text) });
    let walks = 0;
    // (Each time it is walked, so that no reading again finds it whole.)
    live.readProject(root, () => {
      fs.writeFileSync(path.join(root, "crates/api/Cargo.toml"), damage(`${"# x\n".repeat(++walks)}${text}`));
      const walked = walk(root);
      fs.writeFileSync(path.join(root, "crates/api/Cargo.toml"), text);
      return walked;
    });
    expect(why("crates.io", "zq-c")).toContain("cargo replaces crates.io");
  });
  const FORMS: Array<[string, string, string]> = [
    ["a header with blanks about its dot", '[dependencies . zq-c]\nversion = "=1.0.0"\n', replaced("zq.invalid")],
    ["a line of 70,000 characters", `zq-c = { version = "=1.0.0", features = ["${"x".repeat(70_000)}"] }\n`, replaced("zq.invalid")],
    ["its folder alone, no registry beside it", 'zq-c = { path = "../../../c" }\n', ""],
    ["its folder alone, under blanks", '[dependencies . zq-c]\npath = "../../../c"\n', ""],
  ];
  for (const from of [".", "crates/api"]) {
    for (const [slip, damage] of DAMAGES) {
      it.each(FORMS)(`a crate taken by %s, the Cargo.toml with ${slip}, started in ${from} (RV43)`, async (_form, line, config) => {
        const text = member("api", line);
        const rust = { "crates/api/.cargo/config.toml": config, "crates/api/Cargo.toml": text };
        await write({ ...own(OWN_LOCK[1][1]), ...rust, "crates/api/Cargo.toml": damage(text) });
        start(path.join(root, from));
        expect(held("crates.io", ["zq-c", "rand"])).toEqual(["zq-c"]);
        for (const now of [text, damage(text)]) {
          await write({ "crates/api/Cargo.toml": now });
          await call();
          expect(held("crates.io", ["zq-c", "rand"])).toEqual(["zq-c"]);
        }
      });
    }
  }
  it.each(DAMAGES)("a crate that replaces crates.io with a public copy of it, or with nothing, its Cargo.toml with %s, withholds nothing", async (_slip, damage) => {
    for (const config of [replaced("index.crates.io"), ""]) {
      const all = own(OWN_LOCK[0][1]);
      await write({ ...all, "crates/api/.cargo/config.toml": config, "crates/api/Cargo.toml": damage(all["crates/api/Cargo.toml"]) });
      start();
      expect(held("crates.io", ["zq-c", "serde", "rand"])).toEqual([]);
    }
  });
});
