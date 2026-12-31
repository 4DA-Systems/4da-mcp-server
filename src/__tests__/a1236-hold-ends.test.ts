// SPDX-License-Identifier: Apache-2.0
/**
 * What a file that is gone said stands for a moment, and not for the life of the server (hold.ts): a branch without the
 * `.npmrc` of the one before left every npm package NOT CHECKED until a restart (review of 2026-12-31, W1). And a package that an
 * edit in place takes out of its workspace is read for itself from the next call on (W2).
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { goneForGood, HOLD, holdMark, holdWords } from "../live/hold.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

const ms = HOLD.ms;
let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1236-hold-")));
  live = new LiveIntelligence(null);
});
afterEach(() => {
  HOLD.ms = ms;
  live.dispose();
  resetPrivateGuard();
  for (const dir of [root, `${root}-aside`]) fs.rmSync(dir, { recursive: true, force: true });
});
/** Longer than a tick of the clock the disk stamps with. */
const pause = () => new Promise((resolve) => setTimeout(resolve, 20));
const write = async (files: Record<string, string>) => {
  await pause();
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
};
const remove = async (...files: string[]) => {
  await pause();
  for (const file of files) fs.rmSync(path.join(root, file), { recursive: true });
};
const walk = () => {
  const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
  return { groups: treeResolutionGroups(entries), discovery };
};
const call = async () => {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
};
const why = (ecosystem: string, name: string) => live.runInContext(() => live.lookupPrivateReason(ecosystem, name));
/** The hold is over by the next call. */
const over = async () => {
  HOLD.ms = 1;
  await pause();
};
const ROOT = {
  ".git/HEAD": "ref: refs/heads/main\n",
  "package.json": '{"name":"a","dependencies":{"ms":"2.1.3"}}',
  "package-lock.json": JSON.stringify({ lockfileVersion: 3, packages: { "": { dependencies: { ms: "2.1.3" } }, "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz" } } }),
};
const INDEX = "--index-url https://pypi.zz.invalid/simple\nzq-own==1.0\n";
const audited = () => live.getAuditDeps().map((d) => d.name).sort();

describe("a settings file or a folder that is gone from a project that is there", () => {
  it.each([
    ["the root's .npmrc", { ".npmrc": "registry=https://npm.zz.invalid/\n" }, [".npmrc"], ["npm", "debug"]],
    ["a member's .npmrc, with its folder", { "svc/package.json": '{"name":"s"}', "svc/.npmrc": "@zq:registry=https://npm.zz.invalid/\n" }, ["svc"], ["npm", "@zq/own"]],
    ["a Cargo configuration", { "Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\nserde = "1"\n', ".cargo/config.toml": '[source.crates-io]\nreplace-with = "own"\n[source.own]\nregistry = "https://cargo.zz.invalid/index"\n' }, [".cargo"], ["crates.io", "rand"]],
    ["a sub-project with an index", { "requirements.txt": "flask==1.0\n", "api/requirements.txt": INDEX }, ["api"], ["PyPI", "django"]],
    ["a requirements file with an index, its folder a project still", { "requirements.txt": "flask==1.0\n", "api/requirements.txt": INDEX, "api/package.json": '{"name":"api"}' }, ["api/requirements.txt"], ["PyPI", "django"]],
    ["a sub-project whose index is in an include outside it", { "requirements.txt": "flask==1.0\n", "api/requirements.txt": "-r ../more/base.in\nzq-own==1.0\n", "more/base.in": "--index-url https://pypi.zz.invalid/simple\n" }, ["api"], ["PyPI", "django"]],
  ] as const)("%s: withheld at first, with the end of it said, and public after it", async (_what, files, gone, [ecosystem, name]) => {
    await write({ ...ROOT, ...files });
    await live.readProjectYielding(root, walk);
    expect(why(ecosystem, name)).not.toBeNull();
    await remove(...gone);
    await call();
    expect(why(ecosystem, name)).toContain(holdWords());
    await call();
    expect(why(ecosystem, name)).toContain("no longer there");
    await over();
    await call();
    expect(why(ecosystem, name)).toBeNull();
    expect(audited()).toContain("ms");
    // Back: read again.
    HOLD.ms = ms;
    await write(files);
    await call();
    expect(why(ecosystem, name)).not.toBeNull();
    expect(why(ecosystem, name)).not.toContain("no longer there");
  });

  it("the whole project away, as on a drive that is not connected: withheld for as long as that lasts", async () => {
    await write({ ...ROOT, ".npmrc": "@zq:registry=https://npm.zz.invalid/\n", "api/requirements.txt": INDEX });
    await live.readProjectYielding(root, walk);
    await pause();
    fs.renameSync(root, `${root}-aside`);
    await call();
    await over();
    for (let i = 0; i < 3; i++) await call();
    expect([why("npm", "@zq/own") === null, why("PyPI", "django") === null]).toEqual([false, false]);
    fs.renameSync(`${root}-aside`, root);
    await call();
    expect([why("npm", "@zq/own") === null, why("PyPI", "django") === null, why("npm", "debug")]).toEqual([false, false, null]);
  });

  it("the project's folder empty, as while it is cloned again: withheld for as long as that lasts", async () => {
    await write({ ...ROOT, ".npmrc": "@zq:registry=https://npm.zz.invalid/\n", "api/requirements.txt": INDEX });
    await live.readProjectYielding(root, walk);
    await remove(...fs.readdirSync(root).filter((name) => name !== ".git"));
    await call();
    await over();
    for (let i = 0; i < 3; i++) await call();
    expect([why("npm", "@zq/own") === null, why("PyPI", "zq-own") === null]).toEqual([false, false]);
  });

  it("a file of the folder above, once that is no part of the project any more", async () => {
    const above = { "pnpm-workspace.yaml": "packages:\n  - svc\n", "requirements/dev.txt": INDEX, "svc/package.json": ROOT["package.json"] };
    await write({ ...ROOT, ...above });
    const inSvc = () => {
      const { entries, discovery } = scanProjectTree(path.join(root, "svc"), undefined, { signFolders: true });
      return { groups: treeResolutionGroups(entries), discovery };
    };
    await live.readProjectYielding(path.join(root, "svc"), inSvc);
    expect(live.getProjectRoot()).toBe(root);
    expect(why("PyPI", "django")).not.toBeNull();
    await remove("pnpm-workspace.yaml", "requirements");
    await call();
    expect(live.getProjectRoot()).toBe(path.join(root, "svc"));
    expect(why("PyPI", "django")).toContain("no longer there");
    await over();
    await call();
    expect(why("PyPI", "django")).toBeNull();
  });

  it("a walk for something else, while a sub-project is waited for, does not start the wait anew", async () => {
    await write({ ...ROOT, "requirements.txt": "flask==1.0\n", "api/requirements.txt": INDEX });
    await live.readProjectYielding(root, walk);
    await remove("api");
    await call();
    const inside = live as unknown as { awayGroups: Map<string, { awayAt?: number }>; generation: number };
    const since = () => [...inside.awayGroups.values()].map((g) => g.awayAt);
    const first = since();
    expect(first).toEqual([expect.any(Number)]);
    const read = inside.generation;
    await write({ "web/package.json": '{"name":"web"}' });
    await call();
    expect(inside.generation).not.toBe(read);
    expect(since()).toEqual(first);
  });

  it("each of two files is waited for from when it went", async () => {
    await write({ ...ROOT, ".npmrc": "@zq:registry=https://npm.zz.invalid/\n" });
    await live.readProjectYielding(root, walk);
    await remove(".npmrc");
    await call();
    await over();
    await call();
    expect(why("npm", "@zq/own")).toBeNull();
    HOLD.ms = ms;
    await write({ ".npmrc": "@zq:registry=https://npm.zz.invalid/\n" });
    await call();
    await remove(".npmrc");
    await call();
    expect(why("npm", "@zq/own")).toContain("no longer there");
  });
});

describe("a settings file outside the project", () => {
  const KEEP = process.env.PIP_CONFIG_FILE;
  afterEach(() => {
    if (KEEP === undefined) delete process.env.PIP_CONFIG_FILE;
    else process.env.PIP_CONFIG_FILE = KEEP;
  });
  it.each([
    ["the file, its folder left empty", "cfg/pip.ini"],
    ["the file with its folder", "cfg"],
  ])("%s: withheld at first, and public after the hold (it was withheld until a restart)", async (_what, gone) => {
    await write({ "p/.git/HEAD": "ref: refs/heads/main\n", "p/requirements.txt": "flask==1.0\n", "cfg/pip.ini": "[global]\nindex-url = https://pypi.zz.invalid/simple\n" });
    process.env.PIP_CONFIG_FILE = path.join(root, "cfg", "pip.ini");
    const inP = () => {
      const { entries, discovery } = scanProjectTree(path.join(root, "p"), undefined, { signFolders: true });
      return { groups: treeResolutionGroups(entries), discovery };
    };
    await live.readProjectYielding(path.join(root, "p"), inP);
    expect(why("PyPI", "django")).not.toBeNull();
    await remove(gone);
    await call();
    expect(why("PyPI", "django")).toContain("no longer there");
    await over();
    await call();
    expect(why("PyPI", "django")).toBeNull();
  });
});

describe("goneForGood", () => {
  it("asks for the time, for the place the file was in, and for a file that is not there", async () => {
    await write({ "there.npmrc": "x", "sub/x": "" });
    HOLD.ms = 1_000;
    const long = holdMark() - 2_000;
    const file = path.join(root, "sub", ".npmrc");
    expect(goneForGood(file, long, [])).toBe(true);
    expect(goneForGood(file, holdMark(), [])).toBe(false);
    // In a project whose own folder is there, or is not.
    const inNoFolder = path.join(root, "away", ".npmrc");
    expect(goneForGood(inNoFolder, long, [root])).toBe(true);
    expect(goneForGood(inNoFolder, long, [path.join(root, "away")])).toBe(false);
    // In no project: the nearest folder above it that is there, whatever it holds.
    expect(goneForGood(inNoFolder, long, [path.join(root, "aw"), path.join(root, "sub")])).toBe(true);
    fs.mkdirSync(path.join(root, "pip"));
    expect(goneForGood(path.join(root, "pip", "pip.ini"), long, [])).toBe(true);
    expect(goneForGood(path.join(root, "pip", "pip.ini"), long, [path.join(root, "pip")])).toBe(false);
    // A folder that is a file now holds nothing, and the one above it is there.
    expect(goneForGood(path.join(root, "there.npmrc", "deep", "pip.ini"), long, [])).toBe(true);
    expect(goneForGood(path.join(root, "there.npmrc"), long, [root])).toBe(false);
    // A project that is being cloned again: its folder is empty, or holds git's own alone.
    const again = path.join(root, "again");
    fs.mkdirSync(path.join(again, ".git"), { recursive: true });
    expect(goneForGood(path.join(again, ".npmrc"), long, [again])).toBe(false);
    fs.writeFileSync(path.join(again, "package.json"), "{}");
    expect(goneForGood(path.join(again, ".npmrc"), long, [again])).toBe(true);
  });
});

describe("a package an edit in place takes out of its workspace", () => {
  const GIT = "git+ssh://git@zq.invalid/x.git";
  it.each([
    ["npm", { "package.json": '{"name":"a","workspaces":["packages/*"],"dependencies":{"ms":"2.1.3"}}', "packages/web/package.json": `{"name":"web","dependencies":{"zq-own":"${GIT}"}}` }, { "package.json": ROOT["package.json"] }],
    ["pnpm", { "pnpm-workspace.yaml": "packages:\n  - packages/*\n", "packages/web/package.json": `{"name":"web","dependencies":{"zq-own":"${GIT}"}}` }, { "pnpm-workspace.yaml": "packages:\n  - libs/*\n" }],
  ] as const)("%s: its git dependency is withheld", async (_what, files, edit) => {
    await write({ ...ROOT, ...files });
    await live.readProjectYielding(root, walk);
    expect(why("npm", "zq-own")).not.toBeNull();
    await write(edit);
    await call();
    expect(why("npm", "zq-own")).not.toBeNull();
    await call();
    expect(why("npm", "zq-own")).not.toBeNull();
    expect(why("npm", "debug")).toBeNull();
  });
});

describe("a pyproject.toml that is no project for one call, then whole again in place", () => {
  const WHOLE = '[project]\nname = "api"\nversion = "1"\ndependencies = ["zq-p"]\n\n[tool.uv.sources]\nzq-p = { git = "https://zq.invalid/p" }\n';
  it.each([
    ["empty, below the root", "api/pyproject.toml", ""],
    ["its tool settings alone, below the root", "api/pyproject.toml", "[tool.ruff]\nline-length = 100\n"],
    ["empty, in the root", "pyproject.toml", ""],
  ])("%s: its git dependency is withheld from the next call on", async (_what, file, part) => {
    await write({ ...ROOT, [file]: WHOLE });
    await live.readProjectYielding(root, walk);
    expect(why("PyPI", "zq-p")).toContain("git");
    await write({ [file]: part });
    await call();
    await write({ [file]: WHOLE });
    await call();
    expect(why("PyPI", "zq-p")).toContain("git");
  });

  it("one that was no project from the start and becomes one", async () => {
    await write({ ...ROOT, "api/pyproject.toml": "[tool.ruff]\n" });
    await live.readProjectYielding(root, walk);
    expect(why("PyPI", "zq-p")).toBeNull();
    await write({ "api/pyproject.toml": WHOLE });
    await call();
    expect(why("PyPI", "zq-p")).toContain("git");
    // And at rest nothing is read again.
    const inside = live as unknown as { generation: number };
    await call();
    const read = inside.generation;
    for (let i = 0; i < 3; i++) await call();
    expect(inside.generation).toBe(read);
  });
});
