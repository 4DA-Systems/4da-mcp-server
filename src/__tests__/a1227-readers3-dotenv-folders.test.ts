// SPDX-License-Identifier: Apache-2.0
/**
 * What a folder that holds a dotenv file costs (review C2 of 2026-12-27, F5; new in 6.7.3).
 *
 * A monorepo has a `.env` in every package. Each such folder was asked for every settings file there is, and all their
 * signatures were taken again at every call: with 3,000 of them a ping waited 12 s at the start and every later call took
 * a second, 4.7 s and 0.03 s in 6.7.2. A member's folder is listed now and only what it holds is opened. Counted in file
 * system calls, never by a clock.
 *
 * Every such folder is still looked at on every call. The first form of this fix looked at those that hold a dotenv file
 * and no other settings file in turn, 128 a call: a registry written into the .env of one package of 3,000 while the
 * server runs was then noticed up to 24 calls later, and the names it makes private were looked up meanwhile. The lead
 * took the look back (0.3 ms a folder on Windows) for the promise that a settings file is read on the next call.
 */
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { callMark, LiveIntelligence, PROJECT_FOLDER, type ProjectWalk, WATCH_BOUND } from "../live/index.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { scanProjectTree, SETTINGS_FOLDERS, treeResolutionGroups } from "../project-tree.js";

let dir: string;
const watch = WATCH_BOUND.folders;
const settings = SETTINGS_FOLDERS.bound;
const HOME = () => ({ HOME: path.join(dir, "home"), USERPROFILE: path.join(dir, "home") });
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-envs-")));
});
afterEach(() => {
  WATCH_BOUND.folders = watch;
  SETTINGS_FOLDERS.bound = settings;
  fs.rmSync(dir, { recursive: true, force: true });
});
const put = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
};
/** `put` in a later tick of the file system's clock, so that the folder's time is another one. */
const later = (rel: string, text: string) => {
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
  put(rel, text);
};
const PRIVATE = "BUN_CONFIG_REGISTRY=https://npm.zq-priv.invalid/\n";
/** `n` packages with a `.env` each; their folders. */
const members = (n: number): string[] =>
  Array.from({ length: n }, (_, i) => {
    put(`apps/a${i}/package.json`, "{}");
    put(`apps/a${i}/.env`, "A=1\n");
    return path.join(dir, `apps/a${i}`);
  });

/** The paths below `apps/` that lstat was asked for while `run` ran. */
function looked(run: () => void): string[] {
  const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
  const real = nodeFs.lstatSync;
  const out: string[] = [];
  nodeFs.lstatSync = ((p: unknown, ...rest: unknown[]) => {
    out.push(path.relative(dir, String(p)).split(path.sep).join("/"));
    return (real as (...a: unknown[]) => unknown)(p, ...rest);
  }) as typeof nodeFs.lstatSync;
  syncBuiltinESMExports();
  try {
    run();
  } finally {
    nodeFs.lstatSync = real;
    syncBuiltinESMExports();
  }
  return [...new Set(out.filter((p) => p.startsWith("apps/")))];
}

describe("a member's folder is asked for the settings files it holds, and no other", () => {
  it("one with a .env: that file alone, at the reading", () => {
    const [a] = members(1);
    put("apps/b/.npmrc", "@zqs:registry=https://npm.zq-priv.invalid/\n");
    let rules: PrivatePackageRules | null = null;
    const files = looked(() => {
      rules = PrivatePackageRules.read([dir], HOME(), [a, path.join(dir, "apps/b")]);
    }).filter((p) => /^apps\/.\d?\//.test(p));
    expect(files.sort()).toEqual(["apps/a0/.env", "apps/a0/package.json", "apps/b/.npmrc"]);
    expect((rules as unknown as PrivatePackageRules).reasonFor("npm", "@zqs/x")).toContain(".npmrc");
  });

  it("one that cannot be listed is asked for each: what it holds is not known", () => {
    const [a] = members(1);
    put("apps/a0/.npmrc", "@zqs:registry=https://npm.zq-priv.invalid/\n");
    const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
    const real = nodeFs.readdirSync;
    nodeFs.readdirSync = ((p: unknown, ...rest: unknown[]) => {
      if (String(p) === a) throw Object.assign(new Error("EACCES"), { code: "EACCES" });
      return (real as (...x: unknown[]) => unknown)(p, ...rest);
    }) as typeof nodeFs.readdirSync;
    syncBuiltinESMExports();
    try {
      expect(PrivatePackageRules.read([dir], HOME(), [a]).reasonFor("npm", "@zqs/x")).toContain(".npmrc");
    } finally {
      nodeFs.readdirSync = real;
      syncBuiltinESMExports();
    }
  });

  it("a settings file under the name YARN_RC_FILENAME gives is read, with a folder in the name too", () => {
    const [a] = members(1);
    for (const name of ["zq.yml", "conf/zq.yml"]) {
      put(`apps/a0/${name}`, 'npmScopes:\n  zqs:\n    npmRegistryServer: "https://npm.zq-priv.invalid/"\n');
      const rules = PrivatePackageRules.read([dir], { ...HOME(), YARN_RC_FILENAME: name }, [a]);
      expect(rules.reasonFor("npm", "@zqs/x"), name).toContain("zq.yml");
      // It is a settings file like another: looked at on every call.
      put(`apps/a0/${name}`, "npmScopes: {}\n");
      expect(rules.stale(), name).toBe(true);
      const again = PrivatePackageRules.read([dir], { ...HOME(), YARN_RC_FILENAME: name }, [a]);
      later("apps/a0/new.txt", "");
      expect(again.stale(), `${name}: the folder`).toBe(true);
      fs.rmSync(path.join(dir, "apps/a0/new.txt"));
      fs.rmSync(path.join(dir, "apps/a0", name));
    }
  });

  it("a member that is one of the project's folders or a folder above it is asked for everything there, as ever", () => {
    put(".npmrc", "@zqs:registry=https://npm.zq-priv.invalid/\n");
    put("apps/a/package.json", "{}");
    const rules = PrivatePackageRules.read([path.join(dir, "apps/a")], HOME(), [dir]);
    expect(rules.reasonFor("npm", "@zqs/x")).toContain(".npmrc");
    later("bunfig.toml", '[install.scopes]\nzqb = "https://npm.zq-priv.invalid/"\n');
    expect(rules.stale()).toBe(true);
    // And on every call, a dotenv file there or not.
    put("one/package.json", "{}");
    put("one/.env", "A=1\n");
    const both = PrivatePackageRules.read([path.join(dir, "one")], HOME(), [path.join(dir, "one")]);
    put("one/.env", PRIVATE);
    expect(both.stale()).toBe(true);
    // Asked of the disk for each settings file, never by the folder's listing: the look for one that is not there is made.
    put("apps/own/package.json", "{}");
    const own = path.join(dir, "apps/own");
    expect(looked(() => PrivatePackageRules.read([own], HOME(), [own]))).toContain("apps/own/.npmrc");
    // (A member that is no folder of the project is asked by its listing: the same look is not made.)
    put("apps/other/package.json", "{}");
    expect(looked(() => PrivatePackageRules.read([own], HOME(), [path.join(dir, "apps/other")]))).not.toContain("apps/other/.npmrc");
  });

  it("a member with a Pipfile.lock and no Pipfile: the .env beside it is pipenv's", () => {
    put("apps/p/Pipfile.lock", "{}");
    put("apps/p/.env", "PIPENV_PYPI_MIRROR=https://pypi.zq-priv.invalid/simple\n");
    const p = path.join(dir, "apps/p");
    expect(PrivatePackageRules.read([dir], HOME(), [p]).ecosystemWide("PyPI", p, true)).toContain("PIPENV_PYPI_MIRROR");
  });
});

describe("a folder recorded for its dotenv file alone is looked at on every call, like every other", () => {
  it("a file that changes, appears or goes is seen on the next call", () => {
    const all = members(5);
    const read = () => PrivatePackageRules.read([dir], HOME(), all);
    let rules = read();
    expect(rules.stale()).toBe(false);
    put("apps/a4/.env", `A=1\n${PRIVATE}`);
    expect(rules.stale()).toBe(true);
    rules = rules.reread(HOME());
    expect(rules.ecosystemWide("npm", all[4], false)).toContain("BUN_CONFIG_REGISTRY");
    expect(rules.stale()).toBe(false);
    later("apps/a3/.npmrc", "@zqs:registry=https://npm.zq-priv.invalid/\n");
    expect(rules.stale(), "a settings file appears in the folder").toBe(true);
    expect(rules.reread(HOME()).reasonFor("npm", "@zqs/x")).toContain(".npmrc");
  });

  it("however many there are: every one on one call, and a registry written into the last is seen on the next", () => {
    const all = members(200);
    const rules = PrivatePackageRules.read([dir], HOME(), all);
    const seen = looked(() => expect(rules.stale()).toBe(false)).filter((p) => p.endsWith("/.env"));
    expect(new Set(seen).size).toBe(200);
    put("apps/a199/.env", PRIVATE);
    expect(rules.stale()).toBe(true);
    expect(rules.reread(HOME()).ecosystemWide("npm", all[199], false)).toContain("BUN_CONFIG_REGISTRY");
  });

  it("a folder that holds another settings file too is looked at on every call", () => {
    const all = members(2);
    for (const [i, name] of [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "pnpm-workspace.yaml", "Pipfile", "Pipfile.lock"].entries()) {
      put(`b${i}/package.json`, "{}");
      put(`b${i}/.env`, "A=1\n");
      put(`b${i}/${name}`, "");
      all.push(path.join(dir, `b${i}`));
    }
    put("c/package.json", "{}");
    put("c/.env", "A=1\n");
    fs.mkdirSync(path.join(dir, "c/.cargo"));
    all.push(path.join(dir, "c"));
    const rules = PrivatePackageRules.read([dir], HOME(), all);
    later("apps/a0/new.txt", "");
    expect(rules.stale(), "a folder with a dotenv file alone").toBe(true);
    for (const d of all.slice(2)) {
      const again = PrivatePackageRules.read([dir], HOME(), all);
      later(path.relative(dir, path.join(d, "new.txt")), "");
      expect(again.stale(), d).toBe(true);
    }
  });

  it("a registry its .env set stays in force while the folder is away", () => {
    const all = members(1);
    put("apps/a0/.env", PRIVATE);
    const rules = PrivatePackageRules.read([dir], HOME(), all);
    fs.renameSync(path.join(dir, "apps"), path.join(dir, "away"));
    const again = rules.reread(HOME());
    expect(again.ecosystemWide("npm", all[0], false) ?? again.npmRegistryFor(all[0])?.from).toContain("BUN_CONFIG_REGISTRY");
  });
});

describe("the live layer's watch set", () => {
  const walk: ProjectWalk = () => {
    const tree = scanProjectTree(dir);
    return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
  };

  it("holds a folder with a .env and no other settings file under the bound of the project folders, one with an .npmrc whatever the bound", async () => {
    put("package.json", '{"name":"r"}');
    members(4);
    put("apps/n/package.json", "{}");
    put("apps/n/.npmrc", "fund=false\n");
    expect(scanProjectTree(dir).discovery.dotenvOnlyDirs?.map((d) => path.basename(d)).sort()).toEqual(["a0", "a1", "a2", "a3"]);
    WATCH_BOUND.folders = 1;
    const live = new LiveIntelligence(null);
    live.readProject(dir, walk);
    const asked: string[] = [];
    const real = PROJECT_FOLDER.signature;
    PROJECT_FOLDER.signature = (d) => (asked.push(path.basename(d)), real(d));
    try {
      await live.beginCall(callMark());
    } finally {
      PROJECT_FOLDER.signature = real;
      live.dispose();
    }
    expect(asked.sort()).toEqual([path.basename(dir), "apps", "n"].sort());
  });

  it("past the bound of settings folders the answer says which files count, the .env among them", () => {
    put("package.json", '{"name":"r"}');
    members(3);
    SETTINGS_FOLDERS.bound = 2;
    const live = new LiveIntelligence(null);
    live.readProject(dir, walk);
    expect(live.registryPrivate("npm")).toContain("(.npmrc, .yarnrc, .yarnrc.yml, bunfig.toml, Pipfile, pnpm-workspace.yaml, a .cargo folder, or a .env file beside a package.json, which Bun loads)");
    live.dispose();
  });
});
