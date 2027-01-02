// SPDX-License-Identifier: Apache-2.0
/**
 * Review C2 of 2026-12-27, F6: what a plan asked again for every row.
 *
 * 400 to 700 direct npm packages with an advisory each, in 15 to 40 projects with a lockfile each: a plan of 200 rows
 * left a ping unanswered for 5.0 to 6.3 s and a scan for 4.0 to 5.1 s (6.7.2: 14 s and 8.6 s on the same machine).
 * Two causes. The index of a lockfile's parents was kept for 8 lockfiles, and a row names up to 10 projects, so with
 * more than 8 lockfiles every row read and parsed its lockfiles again. And for every row the plan asked again which
 * package manager a folder uses (up to 21 existence checks), which lockfile holds it, which workspace members a
 * lockfile lists (every entry gone through, every member's package.json read) and which lockfile a step writes.
 *
 * Each of these is the folder's, not the row's: it is worked out once for the running tool call, and the cache keeps
 * as many small indexes as weigh little, the eight there were whatever they weigh.
 *
 * Nothing leaves the process: no tool is called.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { runWithCallBudget } from "../call-budget.js";
import { directFix } from "../live/fix-paths.js";
import { cachedLockfileEdges, cachedLockfileIndexes, clearLockfileParentCache, DECLARATION_WEIGHT, INDEX_CACHE, lockfileParentIndex, lockfileParentReads } from "../live/lockfile-parents.js";
import { jsStepProtocol } from "../tools/upgrade-plan-protocol.js";
import { withMemberMismatches } from "../tools/upgrade-planner-members.js";

// Existence checks and opens, counted on node's own fs by the file's name.
const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
const real = { existsSync: nodeFs.existsSync, openSync: nodeFs.openSync };
const asked = { exists: new Map<string, number>(), opens: new Map<string, number>() };
const bump = (map: Map<string, number>, key: unknown) => map.set(path.basename(String(key)), (map.get(path.basename(String(key))) ?? 0) + 1);

let dir: string;
const kept = { ...INDEX_CACHE };

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-rows-")));
  nodeFs.existsSync = ((f: unknown) => (bump(asked.exists, f), real.existsSync(f as fs.PathLike))) as typeof nodeFs.existsSync;
  nodeFs.openSync = ((f: unknown, ...rest: unknown[]) => (bump(asked.opens, f), (real.openSync as (...a: unknown[]) => number)(f, ...rest))) as typeof nodeFs.openSync;
  syncBuiltinESMExports();
  clearLockfileParentCache();
});

afterEach(() => {
  nodeFs.existsSync = real.existsSync;
  nodeFs.openSync = real.openSync;
  syncBuiltinESMExports();
  Object.assign(INDEX_CACHE, kept);
  clearLockfileParentCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
};
const names = (n: number) => Array.from({ length: n }, (_, i) => `zq-n${i}`);
const entry = (name: string, version = "1.0.0") => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz` });
/** A project of its own in `rel` with `n` direct dependencies and its package-lock.json; the lockfile's path. */
const project = (rel: string, n: number): string => {
  const dependencies = Object.fromEntries(names(n).map((name) => [name, "^1.0.0"]));
  write(`${rel}/package.json`, JSON.stringify({ name: `zq-${rel.replace(/\W/g, "-")}`, version: "1.0.0", dependencies }));
  write(`${rel}/package-lock.json`, JSON.stringify({ name: "zq", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq", version: "1.0.0", dependencies }, ...Object.fromEntries(names(n).map((name) => [`node_modules/${name}`, entry(name)])) } }));
  return path.join(dir, rel, "package-lock.json");
};
/** Run as one tool call runs: what is the folder's is worked out once in it. */
const inOneCall = <T,>(work: () => T): Promise<T> => runWithCallBudget(Date.now(), async () => work());

describe("the index of a lockfile's parents is kept for more than eight lockfiles when they are small", () => {
  it("twelve small lockfiles asked in turn, twice: each is read once", () => {
    const files = Array.from({ length: 12 }, (_, i) => project(`p${i}`, 10));
    const before = lockfileParentReads();
    for (const file of files) expect(lockfileParentIndex(file)).not.toBeNull();
    for (const file of files) expect(lockfileParentIndex(file)).not.toBeNull();
    expect(lockfileParentReads() - before).toBe(12);
    expect(cachedLockfileIndexes()).toBe(12);
  });

  /** Five direct dependencies that each require one shared package: six packages, ten edges. */
  const sharing = (rel: string): string => {
    const direct = names(5);
    const dependencies = Object.fromEntries(direct.map((name) => [name, "^1.0.0"]));
    write(`${rel}/package.json`, JSON.stringify({ name: "zq", version: "1.0.0", dependencies }));
    write(
      `${rel}/package-lock.json`,
      JSON.stringify({
        name: "zq",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: { "": { name: "zq", version: "1.0.0", dependencies }, ...Object.fromEntries(direct.map((name) => [`node_modules/${name}`, { ...entry(name), dependencies: { "zq-shared": "^1.0.0" } }])), "node_modules/zq-shared": entry("zq-shared") },
      }),
    );
    return path.join(dir, rel, "package-lock.json");
  };

  it("past what the extra indexes may weigh the least recently used go, and no further", () => {
    const files = Array.from({ length: 12 }, (_, i) => sharing(`p${i}`));
    lockfileParentIndex(files[0]);
    const one = cachedLockfileEdges();
    // An index weighs its edges, not its packages: six packages here, ten edges (five from the project, five to the shared one).
    expect(one).toBe(10);
    INDEX_CACHE.extraEdges = 10 * one;
    for (const file of files) lockfileParentIndex(file);
    expect(cachedLockfileIndexes()).toBe(10);
    expect(cachedLockfileEdges()).toBe(10 * one);
    // The two that went are the two asked first; the last ten are answered without a read.
    const before = lockfileParentReads();
    for (const file of files.slice(2)) lockfileParentIndex(file);
    expect(lockfileParentReads()).toBe(before);
    lockfileParentIndex(files[0]);
    expect(lockfileParentReads()).toBe(before + 1);
  });

  it("a Yarn index weighs its declarations too: lockfiles with no edge between their packages are not kept for nothing", () => {
    // Review E2 of 2026-12-27, F5: 64 yarn.lock files of 20,000 entries with no dependencies weighed 0 and held 732 MB.
    const yarn = (rel: string, n: number): string => {
      write(`${rel}/package.json`, JSON.stringify({ name: `zq-${rel}`, version: "1.0.0" }));
      write(`${rel}/yarn.lock`, "# yarn lockfile v1\n\n" + names(n).map((name) => `${name}@^1.0.0:\n  version "1.0.0"\n  resolved "https://registry.yarnpkg.com/${name}/-/${name}-1.0.0.tgz#0000"\n`).join("\n"));
      return path.join(dir, rel, "yarn.lock");
    };
    const files = Array.from({ length: 12 }, (_, i) => yarn(`y${i}`, 50));
    expect(lockfileParentIndex(files[0])?.resolve?.("zq-n7", "^1.0.0")).toBe("1.0.0");
    const one = cachedLockfileEdges();
    // No package requires another and the project declares none: no edge, 50 declarations.
    expect(one).toBe(50 * DECLARATION_WEIGHT);
    // Every declaration is weighed, however many (review F2 of 2026-12-27: weighed only up to 1,000, no test noticed).
    clearLockfileParentCache();
    lockfileParentIndex(yarn("big", 2_500));
    expect(cachedLockfileEdges()).toBe(2_500 * DECLARATION_WEIGHT);
    clearLockfileParentCache();
    lockfileParentIndex(files[0]);
    INDEX_CACHE.extraEdges = 10 * one;
    for (const file of files) lockfileParentIndex(file);
    expect(cachedLockfileIndexes()).toBe(10);
    expect(cachedLockfileEdges()).toBe(10 * one);
  });

  it("the eight there were are kept whatever they weigh", () => {
    const files = Array.from({ length: 12 }, (_, i) => project(`p${i}`, 10));
    INDEX_CACHE.extraEdges = 0;
    for (const file of files) lockfileParentIndex(file);
    expect(cachedLockfileIndexes()).toBe(8);
  });

  it("and never more than the most, however little they weigh", () => {
    const files = Array.from({ length: 12 }, (_, i) => project(`p${i}`, 1));
    INDEX_CACHE.most = 10;
    for (const file of files) lockfileParentIndex(file);
    expect(cachedLockfileIndexes()).toBe(10);
  });
});

describe("what is the folder's is asked once for a tool call, however many rows ask", () => {
  it("the package manager: 60 fixes look for a yarn.lock as often as 6", async () => {
    project(".", 60);
    const looks = async (n: number) => {
      asked.exists.clear();
      const fixes = await inOneCall(() => names(n).map((name) => directFix(dir, "npm", name, "1.0.0", "1.0.5")));
      return { yarn: asked.exists.get("yarn.lock") ?? 0, fixes };
    };
    const few = await looks(6);
    const many = await looks(60);
    expect(few.yarn).toBeGreaterThan(0);
    expect(many.yarn).toBe(few.yarn);
    // The fix is the one each got before.
    expect(many.fixes.map((f) => (f as { command?: string } | null)?.command)).toEqual(names(60).map((name) => `npm update ${name}`));
  });

  it("two folders in one call are two answers: npm's in one, Yarn's in the other", async () => {
    project("with-npm", 1);
    project("with-yarn", 1);
    fs.rmSync(path.join(dir, "with-yarn", "package-lock.json"));
    write("with-yarn/yarn.lock", '# yarn lockfile v1\n\n\nzq-n0@^1.0.0:\n  version "1.0.0"\n');
    const command = (rel: string) => (directFix(path.join(dir, rel), "npm", "zq-n0", "1.0.0", "1.0.5") as { command?: string } | null)?.command;
    const [npm, yarn] = await inOneCall(() => [command("with-npm"), command("with-yarn")]);
    expect(npm).toBe("npm update zq-n0");
    expect(yarn).toMatch(/^yarn upgrade zq-n0/);
  });

  it("kept for the call and no longer: a yarn.lock that appears is the next call's, not this one's", async () => {
    project(".", 2);
    const command = (name: string) => (directFix(dir, "npm", name, "1.0.0", "1.0.5") as { command?: string } | null)?.command;
    const yarnLock = () => write("yarn.lock", '# yarn lockfile v1\n\n\nzq-n0@^1.0.0:\n  version "1.0.0"\n\nzq-n1@^1.0.0:\n  version "1.0.0"\n');
    const within = await inOneCall(() => {
      const first = command("zq-n0");
      yarnLock();
      return [first, command("zq-n1")];
    });
    expect(within).toEqual(["npm update zq-n0", "npm update zq-n1"]);
    // The next call, and a question outside any call, find the folder as it is now.
    expect(await inOneCall(() => command("zq-n0"))).toMatch(/^yarn upgrade zq-n0/);
    fs.rmSync(path.join(dir, "yarn.lock"));
    expect(command("zq-n0")).toBe("npm update zq-n0");
    yarnLock();
    expect(command("zq-n0")).toMatch(/^yarn upgrade zq-n0/);
  });

  /** A workspace: the root's lockfile lists two members; `a` declares zq-n0 at a range its locked copy does not meet. */
  const workspace = () => {
    write("package.json", JSON.stringify({ name: "zq-root", version: "1.0.0", workspaces: ["packages/*"] }));
    write("packages/a/package.json", JSON.stringify({ name: "zq-a", version: "1.0.0", dependencies: { "zq-n0": "^2.0.0" } }));
    write("packages/b/package.json", JSON.stringify({ name: "zq-b", version: "1.0.0", dependencies: { "zq-n1": "^1.0.0" } }));
    write(
      "package-lock.json",
      JSON.stringify({
        name: "zq-root",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "zq-root", version: "1.0.0", workspaces: ["packages/*"] },
          "packages/a": { name: "zq-a", version: "1.0.0", dependencies: { "zq-n0": "^1.0.0" } },
          "packages/b": { name: "zq-b", version: "1.0.0", dependencies: { "zq-n1": "^1.0.0" } },
          "node_modules/zq-a": { resolved: "packages/a", link: true },
          "node_modules/zq-b": { resolved: "packages/b", link: true },
          ...Object.fromEntries(names(40).map((name) => [`node_modules/${name}`, entry(name)])),
        },
      }),
    );
  };
  const row = (name: string) => ({ package: name, ecosystem: "npm", action: "upgrade_direct", currentVersion: "1.0.0", targetVersion: "1.0.5", reasons: [] as string[] });

  it("a lockfile's members: 40 rows open each member's package.json as often as 4, and find the lockfile as often", async () => {
    workspace();
    const cost = async (n: number) => {
      asked.exists.clear();
      asked.opens.clear();
      const rows = names(n).map(row);
      await inOneCall(() => rows.forEach((r) => withMemberMismatches(r, [dir, path.join(dir, "packages", "a")], dir)));
      return { opens: asked.opens.get("package.json") ?? 0, exists: asked.exists.get("package-lock.json") ?? 0, rows };
    };
    const few = await cost(4);
    const many = await cost(40);
    expect(few.opens).toBe(2);
    expect(many.opens).toBe(2);
    expect(many.exists).toBe(few.exists);
    // What a row is told is what it was told: the member whose manifest asks for more than the lockfile holds.
    expect(many.rows[0].reasons.join(" ")).toMatch(/packages\/a\/package\.json declares zq-n0 "\^2\.0\.0", which does not admit the 1\.0\.0 package-lock\.json holds/);
    expect(many.rows[1].reasons).toEqual([]);
    expect(many.rows[39].reasons).toEqual([]);
  });

  it("the lockfile a step writes: 40 steps in one folder look for it as often as 4", async () => {
    project(".", 40);
    const looks = async (n: number) => {
      asked.exists.clear();
      const steps = await inOneCall(() => names(n).map((name) => jsStepProtocol(dir, ".", `npm install ${name}@1.0.5 --save-exact`)));
      return { exists: asked.exists.get("package-lock.json") ?? 0, steps };
    };
    const few = await looks(4);
    const many = await looks(40);
    expect(few.exists).toBeGreaterThan(0);
    expect(many.exists).toBe(few.exists);
    expect(many.steps.every((s) => s !== null && JSON.stringify(s).includes("package-lock.json"))).toBe(true);
  });
});
