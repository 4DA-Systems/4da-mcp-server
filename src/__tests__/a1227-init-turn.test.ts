// SPDX-License-Identifier: Apache-2.0
/**
 * The first call's reading of a project gives the event loop a turn between the walk of the project tree and the
 * reading of every folder's registry settings (2026-12-27).
 *
 * Both are one step each, and 6.7.3 reads more settings files in each folder than 6.7.2 did: with nothing between
 * them, a first `vulnerability_scan` on 250 projects left a ping unanswered for 2.5 s (0.9 s in 6.7.2) on the test
 * machine, and for 5.7 s while a test suite ran beside it. The pause point is the first of the steps that apply the
 * groups, so a synchronous read runs straight through it and the two cannot disagree on a result.
 *
 * Nothing leaves the process: the project is a folder with a manifest and a lockfile, and no tool is called.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { PrivatePackageRules, virtualenvConfigFiles } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let scratch: string;
let project: string;
let order: string[];

beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-turn-"));
  project = path.join(scratch, "project");
  fs.mkdirSync(project);
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies: { "zq-dep": "1.0.0" } }));
  fs.writeFileSync(
    path.join(project, "package-lock.json"),
    JSON.stringify({ name: "zq-app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-app", version: "1.0.0", dependencies: { "zq-dep": "1.0.0" } }, "node_modules/zq-dep": { version: "1.0.0", resolved: "https://registry.npmjs.org/zq-dep/-/zq-dep-1.0.0.tgz" } } }),
  );
  order = [];
  const reread = PrivatePackageRules.prototype.reread;
  vi.spyOn(PrivatePackageRules.prototype, "reread").mockImplementation(function (this: PrivatePackageRules, ...args: Parameters<typeof reread>) {
    order.push("settings");
    return reread.apply(this, args);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

/** A walk that takes longer than one slice, and asks for the event loop's next turn as it ends. */
function walkThen(onTurn: () => void): ProjectWalk {
  return () => {
    const tree = scanProjectTree(project);
    const until = performance.now() + 40;
    while (performance.now() < until) {
      // Held, as a walk of many folders holds it.
    }
    order.push("walk");
    setImmediate(() => {
      order.push("turn");
      onTurn();
    });
    return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
  };
}

describe("the first reading of a project: a turn of the event loop between the walk and the settings", () => {
  it("read in steps: the walk, then a turn, then the settings of every folder", async () => {
    const live = new LiveIntelligence(null);
    expect(await live.readProjectYielding(project, walkThen(() => undefined))).toBe(true);
    expect(order.slice(0, 3)).toEqual(["walk", "turn", "settings"]);
    expect(live.isInitialized()).toBe(true);
  });

  it("read in one go (a caller that cannot wait): no turn is taken, and the reading is the same", async () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walkThen(() => undefined))).toBe(true);
    expect(order).toEqual(["walk", "settings"]);
    expect(live.isInitialized()).toBe(true);
    const stepped = new LiveIntelligence(null);
    order = [];
    expect(await stepped.readProjectYielding(project, walkThen(() => undefined))).toBe(true);
    expect(stepped.getProjectRoot()).toBe(live.getProjectRoot());
    expect(stepped.getResolvedDeps()).toEqual(live.getResolvedDeps());
    expect(stepped.getResolvedDeps().map((d) => d.name)).toEqual(["zq-dep"]);
    expect(stepped.getPrivateDependencies()).toEqual(live.getPrivateDependencies());
  });

  it("a reading in one go that runs in that turn takes over: the one in steps stops there and reads no settings of its own", async () => {
    const live = new LiveIntelligence(null);
    let took = false;
    const plain: ProjectWalk = () => {
      const tree = scanProjectTree(project);
      return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
    };
    const stepped = await live.readProjectYielding(
      project,
      walkThen(() => {
        took = live.readProject(project, plain);
      }),
    );
    expect(took).toBe(true);
    expect(stepped).toBe(false);
    expect(order).toEqual(["walk", "turn", "settings"]);
    expect(live.isInitialized()).toBe(true);
  });
});

describe("a project already read, walked again by a call: no turn between the walk and the settings", () => {
  it("a new sub-project found by the walk: its settings are read in the walk's own turn, before any other call can begin", async () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walkThen(() => undefined))).toBe(true);
    await new Promise((resolve) => setImmediate(resolve));
    // A sub-project with settings of its own appears: the root folder changed, and the walk reports another shape.
    const sub = path.join(project, "zq-sub");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "package.json"), JSON.stringify({ name: "zq-sub", version: "1.0.0", dependencies: { "zq-dep": "1.0.0" } }));
    fs.writeFileSync(path.join(sub, "package-lock.json"), JSON.stringify({ name: "zq-sub", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-sub", version: "1.0.0" } } }));
    fs.writeFileSync(path.join(sub, ".npmrc"), "@zq:registry=https://npm.zq-company.invalid/\n");
    order = [];
    await live.beginCall(callMark());
    await new Promise((resolve) => setImmediate(resolve));
    expect(order.slice(0, 2)).toEqual(["walk", "settings"]);
    expect(order.indexOf("turn")).toBeGreaterThan(order.indexOf("settings"));
    // And the name the new settings make private is private for the next call.
    expect(live.lookupPrivateReason("npm", "@zq/anything")).toMatch(/^@zq is mapped to a private registry in /);
  });
});

describe("a call that begins while the project is being read again waits for that reading", () => {
  it("the second call of two sent together is not begun from a half-read project", async () => {
    const live = new LiveIntelligence(null);
    // What the second call finds when it is let through: the names the layer has resolved by then.
    const begun: { second: Promise<string[]> | null } = { second: null };
    /** Read through a function: the checker does not take the value for the one last assigned here. */
    const secondCall = (): Promise<string[]> | null => begun.second;
    const walk = walkThen(() => {
      // A turn of the event loop inside the reading (it pauses between two groups): the second call begins here.
      begun.second ??= live.beginCall(callMark()).then(() => live.getResolvedDeps().map((d) => d.name).sort());
    });
    expect(live.readProject(project, walk)).toBe(true);
    await new Promise((resolve) => setImmediate(resolve));
    begun.second = null;
    // A sub-project with a lockfile of its own appears: the next call walks again and reads another group.
    const sub = path.join(project, "zq-sub");
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, "package.json"), JSON.stringify({ name: "zq-sub", version: "1.0.0", dependencies: { "zq-sub-dep": "1.0.0" } }));
    fs.writeFileSync(
      path.join(sub, "package-lock.json"),
      JSON.stringify({ name: "zq-sub", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-sub", version: "1.0.0", dependencies: { "zq-sub-dep": "1.0.0" } }, "node_modules/zq-sub-dep": { version: "1.0.0", resolved: "https://registry.npmjs.org/zq-sub-dep/-/zq-sub-dep-1.0.0.tgz" } } }),
    );
    await live.beginCall(callMark());
    expect(secondCall()).not.toBeNull();
    // It began inside the reading and was let through at its end: it sees both projects, never the first alone.
    expect(await secondCall()).toEqual(["zq-dep", "zq-sub-dep"]);
    expect(live.getResolvedDeps().map((d) => d.name).sort()).toEqual(["zq-dep", "zq-sub-dep"]);
  });
});

describe("the settings step asks a folder for a virtual environment under a conventional name with one look", () => {
  const require = createRequire(import.meta.url);
  const realFs = require("node:fs") as typeof fs;
  const lstat = realFs.lstatSync;
  let looks: string[];

  beforeEach(() => {
    looks = [];
    realFs.lstatSync = ((p: fs.PathLike, ...rest: unknown[]) => {
      looks.push(String(p));
      return (lstat as (...a: unknown[]) => unknown)(p, ...rest);
    }) as typeof fs.lstatSync;
    syncBuiltinESMExports();
  });

  afterEach(() => {
    realFs.lstatSync = lstat;
    syncBuiltinESMExports();
  });

  /** The looks below `folder` that one reading of its virtual environments makes. */
  const looksIn = (folder: string): string[] => {
    looks.length = 0;
    virtualenvConfigFiles([folder]);
    return looks.filter((p) => path.resolve(p).startsWith(folder + path.sep));
  };

  it("a folder with none: one look for each conventional name, not four", () => {
    const names = [".venv", "venv", "env", ".env", "virtualenv", ".virtualenv", "venv3", ".conda", "conda-env"];
    expect(looksIn(project).map((p) => path.relative(project, p)).sort()).toEqual([...names].sort());
  });

  it("an environment under a conventional name and one under a name of its own are both found, with their pip settings", () => {
    fs.mkdirSync(path.join(project, ".venv"));
    fs.writeFileSync(path.join(project, ".venv", "pyvenv.cfg"), "home = /usr/bin\n");
    fs.mkdirSync(path.join(project, "zq-own-env", "conda-meta"), { recursive: true });
    fs.mkdirSync(path.join(project, "venv"));
    fs.mkdirSync(path.join(project, "docs"));
    expect(virtualenvConfigFiles([project]).map((f) => path.relative(project, f).replace(/\\/g, "/")).sort()).toEqual([".venv/pip.conf", ".venv/pip.ini", "zq-own-env/pip.conf", "zq-own-env/pip.ini"]);
  });

  it("a conventional name that is a file, or a link to a folder that is one: as before", () => {
    fs.writeFileSync(path.join(project, ".env"), "ZQ=1\n");
    fs.mkdirSync(path.join(scratch, "elsewhere"));
    fs.writeFileSync(path.join(scratch, "elsewhere", "pyvenv.cfg"), "home = /usr/bin\n");
    let linked = true;
    try {
      fs.symlinkSync(path.join(scratch, "elsewhere"), path.join(project, "venv"), "junction");
    } catch {
      linked = false; // No right to make a link here: the file half of the test still runs.
    }
    const found = virtualenvConfigFiles([project]).map((f) => path.relative(project, f).replace(/\\/g, "/")).sort();
    expect(found).toEqual(linked ? ["venv/pip.conf", "venv/pip.ini"] : []);
  });
});
