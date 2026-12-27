// SPDX-License-Identifier: Apache-2.0
/**
 * Two things the lead found reading its own round-4 fixes again (2026-12-27), with a wider fuzz of workspaces than the
 * review's (the audit's out/re2-merged/s/ws-fuzz2.mjs and shadow-probe.mjs):
 *
 * 1. A workspace inside a workspace. A member is given its root's answer, and that root may itself be a member of a
 *    root above it. Each member's answer used to hold both. When a root's answer became one that is added once
 *    (d43ede7), the outer root's was added only when the inner root's own manifest was among those read, and it is not
 *    always: the manifests with no lockfile are read up to a bound, those that declare a dependency first.
 * 2. An entry that does not say where a name comes from (an alias key, a catalog entry that could not be read) was kept
 *    as the first entry for the name and hid a later one that does: `{ "x": "npm:other@1" }` in one member and
 *    `{ "x": "file:../x" }` in the next. The reading of the manifests with no lockfile leaves the first kind out, so the
 *    name was in no answer at all; a project read with its members kept the alias key, which stays inside its project,
 *    so another project in the tree looked the name up. In every candidate of 6.7.3 (6.7.2 reads no such manifest).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { unlockedManifestSources } from "../live/resolution.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeDependencyHealth } from "../tools/dependency-health.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let dir: string;
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-shadow-")));
  fs.mkdirSync(path.join(dir, ".git"));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const write = (rel: string, body: unknown) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), typeof body === "string" ? body : JSON.stringify(body));
};
/** What a reading of these manifests withholds: `name <- file: source`, in the order given. */
const read = (...manifests: string[]) =>
  unlockedManifestSources(dir, manifests.map((file) => ({ path: file, ecosystem: "npm" })), []).entries.map((e) => `${e.entry.name} <- ${path.relative(dir, e.entry.file).split(path.sep).join("/")}: ${e.entry.registry}`);
const of = (rows: string[], name: string) => rows.filter((row) => row.startsWith(`${name} <- `));

describe("a workspace inside a workspace: a member is given the answer of every root above it", () => {
  /** `outer` lists `outer/inner` as a member and takes a name from a path; `inner` (a pnpm-workspace.yaml) lists `m`. */
  const nested = () => {
    write("outer/package.json", { name: "zq-outer", private: true, workspaces: ["inner"], dependencies: { "zq-top": "file:../vendor/zq-top" } });
    write("outer/inner/package.json", { name: "zq-inner", private: true });
    write("outer/inner/pnpm-workspace.yaml", 'packages:\n  - "m"\n');
    write("outer/inner/m/package.json", { name: "zq-m", version: "1.0.0", dependencies: { lodash: "^4.17.21" } });
  };

  it("the outer root's too, when the inner root is not among the manifests read", () => {
    nested();
    const rows = read("outer/inner/m/package.json");
    expect(of(rows, "zq-top")).toEqual(["zq-top <- outer/package.json: the local path file:../vendor/zq-top"]);
    expect(of(rows, "zq-inner")).toEqual(["zq-inner <- outer/package.json: a workspace member (inner)"]);
    expect(of(rows, "zq-m")).toEqual(["zq-m <- outer/inner/package.json: a workspace member (m)"]);
    expect(of(rows, "lodash")).toEqual([]);
  });

  it("each root's answer once, whichever of the manifests is read first", () => {
    nested();
    const orders = [
      ["outer/inner/m/package.json", "outer/inner/package.json"],
      ["outer/inner/package.json", "outer/inner/m/package.json"],
      ["outer/package.json", "outer/inner/package.json", "outer/inner/m/package.json"],
      ["outer/inner/m/package.json", "outer/inner/package.json", "outer/package.json"],
    ];
    for (const order of orders) {
      const rows = read(...order);
      for (const name of ["zq-top", "zq-inner", "zq-m"]) expect(of(rows, name), `${name} in ${order.join(", ")}`).toHaveLength(1);
    }
  });

  it("three roots deep", () => {
    write("a/package.json", { name: "zq-a", private: true, dependencies: { "zq-from-a": "github:zq-org/zq-from-a" } });
    write("a/pnpm-workspace.yaml", 'packages:\n  - "b"\n');
    write("a/b/package.json", { name: "zq-b", private: true });
    write("a/b/pnpm-workspace.yaml", 'packages:\n  - "c"\n');
    write("a/b/c/package.json", { name: "zq-c", private: true });
    write("a/b/c/pnpm-workspace.yaml", 'packages:\n  - "m"\n');
    write("a/b/c/m/package.json", { name: "zq-m", version: "1.0.0" });
    const rows = read("a/b/c/m/package.json");
    expect(of(rows, "zq-from-a")).toHaveLength(1);
    for (const name of ["zq-b", "zq-c", "zq-m"]) expect(of(rows, name), name).toHaveLength(1);
  });
});

describe("an entry that does not say where a name comes from never hides one that does", () => {
  /** A root whose first member has `first` for zq-x and whose second has `second`. */
  const two = (first: string, second: string) => {
    write("package.json", { name: "zq-root", private: true, workspaces: ["p/*"] });
    write("p/a/package.json", { name: "zq-pa", version: "1.0.0", dependencies: { "zq-x": first } });
    write("p/b/package.json", { name: "zq-pb", version: "1.0.0", dependencies: { "zq-x": second } });
  };

  it("one member aliases the name and the next takes it from a path: the root's answer holds the path", () => {
    two("npm:lodash@^4.17.21", "file:../../vendor/zq-x");
    // By the root itself, and by the first member, which is given its root's answer.
    for (const asked of ["package.json", "p/a/package.json"]) expect(of(read(asked), "zq-x"), asked).toEqual(["zq-x <- p/b/package.json: the local path file:../../vendor/zq-x"]);
  });

  it("a catalog entry that cannot be read, then git", () => {
    two("catalog:nowhere", "git+https://git.zq-priv.invalid/zq-x.git");
    expect(of(read("package.json"), "zq-x")).toEqual(["zq-x <- p/b/package.json: git (git+https://git.zq-priv.invalid/zq-x.git)"]);
  });

  it("one manifest with the alias in one table and the path in another (which of the two a package manager takes differs by manager)", () => {
    write("package.json", { name: "zq-one", version: "1.0.0", dependencies: { "zq-x": "npm:lodash@^4.17.21" }, devDependencies: { "zq-x": "file:./vendor/zq-x" } });
    expect(of(read("package.json"), "zq-x")).toEqual(["zq-x <- package.json: the local path file:./vendor/zq-x"]);
  });

  it("a member with an alias key for a name its root takes from a path is still given the root's entry", () => {
    write("package.json", { name: "zq-root", private: true, workspaces: ["p/*"], dependencies: { "zq-x": "file:./vendor/zq-x" } });
    write("p/a/package.json", { name: "zq-pa", version: "1.0.0", dependencies: { "zq-x": "npm:lodash@^4.17.21" } });
    expect(of(read("p/a/package.json"), "zq-x")).toEqual(["zq-x <- package.json: the local path file:./vendor/zq-x"]);
  });

  it("an override that forces the name to a path stands over an alias a member declares", () => {
    write("package.json", { name: "zq-root", private: true, workspaces: ["p/*"], overrides: { "zq-x": "file:./vendor/zq-x" } });
    write("p/a/package.json", { name: "zq-pa", version: "1.0.0", dependencies: { "zq-x": "npm:lodash@^4.17.21" } });
    expect(of(read("package.json"), "zq-x")).toEqual(["zq-x <- package.json: the local path file:./vendor/zq-x, forced by \"overrides\" in package.json"]);
  });

  it("a source met first stays: an alias after it does not replace it", () => {
    two("file:../../vendor/zq-x", "npm:lodash@^4.17.21");
    expect(of(read("package.json"), "zq-x")).toEqual(["zq-x <- p/a/package.json: the local path file:../../vendor/zq-x"]);
  });

  it("alone, an alias key and a catalog entry that cannot be read are left out of this reading, as before", () => {
    write("package.json", { name: "zq-one", version: "1.0.0", dependencies: { "zq-key": "npm:lodash@^4.17.21", "zq-cat": "catalog:nowhere" } });
    const rows = read("package.json");
    expect(of(rows, "zq-key")).toEqual([]);
    expect(of(rows, "zq-cat")).toEqual([]);
    expect(of(rows, "lodash")).toEqual([]);
  });
});

describe("a project read with its members: the alias key of one member does not keep the path of another to the project", () => {
  let h: Harness;
  beforeEach(() => {
    resetPrivateGuard();
    h = createHarness();
    h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
    h.write(".git/HEAD", "ref: refs/heads/main\n");
  });
  afterEach(() => {
    h.dispose();
    resetPrivateGuard();
  });
  const liveIn = (at: string): LiveIntelligence => {
    const li = new LiveIntelligence(new Database(":memory:"));
    const { entries, discovery } = scanProjectTree(at);
    li.initFromProjectTree(at, treeResolutionGroups(entries), discovery);
    return li;
  };
  const check = async (live: LiveIntelligence, pkg: string) => ((await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: pkg, to: "1.0.1" }] }, live)) as { results: Array<{ not_checked?: string; reason: string }> }).results[0];

  it("another project in the tree does not look the name up", async () => {
    h.write("a/package.json", JSON.stringify({ name: "zq-a", version: "1.0.0", private: true, workspaces: ["p/*"] }));
    h.write("a/p/one/package.json", JSON.stringify({ name: "zq-one", version: "1.0.0", dependencies: { "zq-x": "npm:ms@2.1.3" } }));
    h.write("a/p/two/package.json", JSON.stringify({ name: "zq-two", version: "1.0.0", dependencies: { "zq-x": "file:../../vendor/zq-x" } }));
    h.write("b/package.json", JSON.stringify({ name: "zq-b", version: "1.0.0", dependencies: { ms: "2.1.3" } }));
    const a = liveIn(path.join(h.dir, "a"));
    await executeDependencyHealth(null, {}, a);
    const inside = await check(a, "zq-x");
    expect(inside.reason).toMatch(/^NOT CHECKED \(not a registry release\)/);
    const elsewhere = await check(liveIn(path.join(h.dir, "b")), "zq-x");
    expect(elsewhere.not_checked).toBe("private");
    expect(elsewhere.reason).toMatch(/^NOT CHECKED \(not a registry release\)/);
    // An alias key alone still stays inside its project (a651-withheld-names-scoped).
    expect(h.requests.filter((url: string) => url.includes("zq-x"))).toEqual([]);
  });
});
