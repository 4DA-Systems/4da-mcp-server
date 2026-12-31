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
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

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

  it("a name kept for an ignored folder is free once its file is gone", async () => {
    await write({ "package.json": manifest("r", { ms: "0.7.0" }), ".gitignore": "x/\n", "api/requirements.txt": "zq-p @ git+https://zq.invalid/p\n" });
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

  it("the sources of a folder above that is no workspace root say nothing of the projects below it, as in uv", async () => {
    await write({ "pyproject.toml": ROOT.replace('[tool.uv.workspace]\nmembers = ["pk/*"]\n', ""), "pk/w/pyproject.toml": '[project]\nname = "w"\nversion = "1"\ndependencies = ["zq-p==1.0"]\n' });
    start();
    expect(why("PyPI", "zq-p")).toBeNull();
  });
});

it.each([["cut off", ""], ["cut off, NULs in place of the rest", "\0\0\0"]])("a workspace member whose package.json is %s keeps its name (Y4)", async (_how, rest) => {
  const lock = JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { ms: "1.0.0" } }, "node_modules/ms": { version: "1.0.0", resolved: "https://registry.npmjs.org/ms/-/ms-1.0.0.tgz", integrity: "sha512-x" } } });
  await write({ "package.json": manifest("s", { ms: "1.0.0" }, { workspaces: ["pk/*"] }), "package-lock.json": lock, "pk/w/package.json": manifest("zq-m", { ms: "1.0.0" }) });
  start();
  expect(why("npm", "zq-m")).not.toBeNull();
  await write({ "pk/w/package.json": `{"name":"zq-m","version":"1.0.0","dep${rest}` });
  await call();
  resetPrivateGuard();
  expect(why("npm", "zq-m")).toContain("pk/w");
  expect(why("npm", "ms")).toBeNull();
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
