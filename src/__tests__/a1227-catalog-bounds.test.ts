// SPDX-License-Identifier: Apache-2.0
/**
 * Review F2 of 2026-12-27 (the readers after round 4), the catalogs.
 *
 * F1, new in d43ede7. The catalogs a reading finds are kept by the folder they apply to, and the answer of a search was
 * kept for every folder the search passed. A search looks at 32 folders and then stops; "no catalog" from a search that
 * stopped there was kept for folders higher up as well, which are within reach of one the search never looked at. A
 * member 34 folders below the catalog took it away from a member 5 below: its `catalog:` dependency that the catalog
 * takes from git was looked up (6 requests), and with the workspace at the project's root its `lodash: catalog:` read
 * NOT CHECKED.
 *
 * F4, new in 6.7.3. 511 folders with no lockfile that each hold their own `pnpm-workspace.yaml` with a catalog of
 * 5,000 entries held a ping for 6.2 s (20,000 entries: 18.8 s). One reading reads catalog files up to a bound; past it
 * a file is not read, says so, and in the reading of the manifests with no lockfile every npm name is withheld.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CATALOG_READING, CATALOGS_PAST_BOUND, npmCatalogsFor, type CatalogMemo } from "../live/npm-catalog.js";
import { PAST_UNLOCKED_READING, UNLOCKED_READING, unlockedManifestSources } from "../live/resolution.js";
import { projectBytesRead } from "../live/text-file.js";

let dir: string;
const bound = CATALOG_READING.bytes;
const unlockedBound = UNLOCKED_READING.bytes;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-catalogs-")));
  fs.mkdirSync(path.join(dir, ".git"));
});
afterEach(() => {
  CATALOG_READING.bytes = bound;
  UNLOCKED_READING.bytes = unlockedBound;
  fs.rmSync(dir, { recursive: true, force: true });
});
const write = (rel: string, body: unknown) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), typeof body === "string" ? body : JSON.stringify(body));
};
const down = (levels: number) => Array.from({ length: levels }, () => "d").join("/");
const GIT = "git+https://git.zq-priv.invalid/zq-lib.git";

describe("a search for a catalog that stopped at its bound of folders is the asking folder's answer alone", () => {
  const FAR = `${down(34)}/m`;
  const NEAR = `${down(4)}/n`;
  beforeEach(() => {
    write("pnpm-workspace.yaml", `packages:\n  - '**'\ncatalog:\n  zq-lib: ${GIT}\n  lodash: ^4.17.21\n`);
    write("package.json", { name: "zq-root", private: true });
    for (const member of [FAR, NEAR]) write(`${member}/package.json`, { name: `zq-${member.endsWith("m") ? "far" : "near"}`, version: "1.0.0", dependencies: { "zq-lib": "catalog:", lodash: "catalog:" } });
  });

  it("the member within reach finds the catalog, whichever of the two asks first", () => {
    for (const order of [[FAR, NEAR], [NEAR, FAR]]) {
      const memo: CatalogMemo = new Map();
      const got = new Map(order.map((member) => [member, npmCatalogsFor(path.join(dir, member), memo)]));
      expect(got.get(NEAR)!.file, order.join(" then ")).toBe(path.join(dir, "pnpm-workspace.yaml"));
      expect(got.get(NEAR)!.lookup("default", "zq-lib")).toBe(GIT);
      expect(got.get(NEAR)!.lookup("default", "lodash")).toBe("^4.17.21");
    }
    // The member out of reach, asked first, finds none; and with nothing kept, each asks for itself as before.
    expect(npmCatalogsFor(path.join(dir, FAR), new Map()).file).toBeNull();
    expect(npmCatalogsFor(path.join(dir, FAR)).file).toBeNull();
    expect(npmCatalogsFor(path.join(dir, NEAR)).lookup("default", "zq-lib")).toBe(GIT);
  });

  it("a folder the search passed is given the answer when one was found, and when the search reached the top of the disk", () => {
    const memo: CatalogMemo = new Map();
    npmCatalogsFor(path.join(dir, NEAR), memo);
    // Every folder between the member and the catalog has the catalog's answer, with no search of its own.
    for (const levels of [4, 3, 2, 1]) expect(memo.get(path.join(dir, down(levels)))?.file, `${levels} down`).toBe(path.join(dir, "pnpm-workspace.yaml"));
    // A search that ends at the top: "none" for every folder on the way (a drive's root has no catalog here).
    const top: CatalogMemo = new Map();
    const root = path.parse(dir).root;
    const nowhere = path.join(root, `zq-no-such-folder-${process.pid}`, "x");
    const answer = npmCatalogsFor(nowhere, top);
    expect([...top.keys()]).toEqual([nowhere, path.dirname(nowhere), root]);
    for (const folder of top.keys()) expect(top.get(folder), folder).toBe(answer);
    // A search that stopped at the bound keeps "none" for the asking folder, and for no folder above it.
    const far: CatalogMemo = new Map();
    npmCatalogsFor(path.join(dir, FAR), far);
    expect([...far.keys()]).toEqual([path.join(dir, FAR)]);
  });

  it("through the reading of the manifests with no lockfile: the private name is withheld and the public one is not", () => {
    for (const order of [[FAR, NEAR], [NEAR, FAR]]) {
      const read = unlockedManifestSources(dir, order.map((member) => ({ path: `${member}/package.json`, ecosystem: "npm" })), []);
      const lib = read.entries.filter((e) => e.entry.name === "zq-lib");
      expect(lib.map((e) => e.entry.registry), order.join(" then ")).toContain(`git (${GIT}), from the catalog (catalog:)`);
      expect(read.entries.filter((e) => e.entry.name === "lodash")).toEqual([]);
      expect(read.unread).toEqual([]);
    }
  });
});

describe("the catalog files of one reading are read up to a bound", () => {
  /** `n` folders, each with its own pnpm-workspace.yaml (a catalog that takes zq-lib<i> from git) and one member. */
  const workspaces = (n: number) => {
    for (let i = 0; i < n; i++) {
      write(`w${i}/pnpm-workspace.yaml`, `packages:\n  - 'm'\ncatalog:\n  zq-lib${i}: ${GIT}\n${[0, 1, 2, 3].map((k) => `  filler-${i}-${k}: ^1.0.0 # ${"x".repeat(60)}\n`).join("")}`);
      write(`w${i}/package.json`, { name: `zq-w${i}`, private: true });
      write(`w${i}/m/package.json`, { name: `zq-w${i}-m`, version: "1.0.0", dependencies: { [`zq-lib${i}`]: "catalog:" } });
    }
    return Array.from({ length: n }, (_, i) => ({ path: `w${i}/m/package.json`, ecosystem: "npm" }));
  };
  const sizeOfOne = () => fs.statSync(path.join(dir, "w0/pnpm-workspace.yaml")).size;

  it("inside it every catalog is read", () => {
    const manifests = workspaces(4);
    const read = unlockedManifestSources(dir, manifests, []);
    for (let i = 0; i < 4; i++) expect(read.entries.filter((e) => e.entry.name === `zq-lib${i}`), `zq-lib${i}`).toHaveLength(1);
    expect(read.unread).toEqual([]);
  });

  it("past it a file is not read and says so, and every npm name is withheld by the reading of the manifests with no lockfile", () => {
    const manifests = workspaces(4);
    CATALOG_READING.bytes = sizeOfOne() * 2 + 10;
    const memo: CatalogMemo = new Map();
    const got = [0, 1, 2, 3].map((i) => npmCatalogsFor(path.join(dir, `w${i}/m`), memo));
    expect(got.map((c) => c.error)).toEqual([undefined, undefined, CATALOGS_PAST_BOUND, CATALOGS_PAST_BOUND]);
    expect(got[2].file).toBe(path.join(dir, "w2/pnpm-workspace.yaml"));
    expect(got[2].lookup("default", "zq-lib2")).toBeUndefined();
    // Asked again in the same reading, the answer is the one kept: nothing is counted twice.
    expect(npmCatalogsFor(path.join(dir, "w1/m"), memo).lookup("default", "zq-lib1")).toBe(GIT);
    const read = unlockedManifestSources(dir, manifests, []);
    expect(read.entries.filter((e) => /^zq-lib[01]$/.test(e.entry.name))).toHaveLength(2);
    expect(read.unread.map((u) => [u.ecosystem, path.relative(dir, u.entry.file).split(path.sep).join("/"), u.entry.unread])).toEqual([
      ["npm", "w2/pnpm-workspace.yaml", "was not read, because the catalog files read for this project are more than this server reads in one reading"],
      ["npm", "w3/pnpm-workspace.yaml", "was not read, because the catalog files read for this project are more than this server reads in one reading"],
    ]);
  });

  // Second review of the readers (2026-12-28): rules no test held.
  it("is 4 MB of catalog files, and 8 MB of files for the manifests of one ecosystem", () => {
    expect([CATALOG_READING.bytes, UNLOCKED_READING.bytes]).toEqual([4 * 1024 * 1024, 8 * 1024 * 1024]);
  });

  it("a file past the bound is not counted: a smaller one after it is read", () => {
    workspaces(2);
    write("t/pnpm-workspace.yaml", `packages:\n  - 'm'\ncatalog:\n  zq-libt: ${GIT}\n`);
    write("t/package.json", { name: "zq-t", private: true });
    write("t/m/package.json", { name: "zq-t-m", version: "1.0.0", dependencies: { "zq-libt": "catalog:" } });
    CATALOG_READING.bytes = sizeOfOne() + fs.statSync(path.join(dir, "t/pnpm-workspace.yaml")).size + 10;
    const memo: CatalogMemo = new Map();
    const got = ["w0/m", "w1/m", "t/m"].map((member) => npmCatalogsFor(path.join(dir, member), memo));
    expect(got.map((c) => c.error)).toEqual([undefined, CATALOGS_PAST_BOUND, undefined]);
    expect(got[2].lookup("default", "zq-libt")).toBe(GIT);
  });

  it("without a kept answer each call reads for itself: the bound is one reading's", () => {
    workspaces(3);
    CATALOG_READING.bytes = sizeOfOne() + 10;
    for (const i of [0, 1, 2]) expect(npmCatalogsFor(path.join(dir, `w${i}/m`)).lookup("default", `zq-lib${i}`)).toBe(GIT);
  });
});

describe("the reading of the manifests with no lockfile reads up to a bound, whichever of its readers reads", () => {
  // Second review of the readers (2026-12-28), a rule no test held: one broken manifest must not undo the bound.
  it("what is read for a manifest that could not be read counts as well", () => {
    write("f0/package.json", `{"name":"zq-f0","x":"${"\u0000".repeat(15_000)}"}`);
    for (const i of [1, 2, 3]) write(`f${i}/package.json`, { name: `zq-f${i}`, version: "1.0.0", dependencies: { [`zq-local${i}`]: "file:../vendor/x" } });
    const manifests = [0, 1, 2, 3].map((i) => ({ path: `f${i}/package.json`, ecosystem: "npm" }));
    UNLOCKED_READING.bytes = 12 * 1024;
    const read = unlockedManifestSources(dir, manifests, []);
    // The first holds NUL characters in a text, where every package manager stops, so it hides nothing (third review, P7b);
    // the bound is met by reading it, and none after it is read.
    expect(read.unread.map((u) => [path.basename(path.dirname(u.entry.file)), u.entry.unread === PAST_UNLOCKED_READING])).toEqual([["f1", true], ["f2", true], ["f3", true]]);
    expect(read.entries).toEqual([]);
    // And one that is itself given as not read: a conflict with a block left open.
    fs.writeFileSync(path.join(dir, "f0/package.json"), `<<<<<<< HEAD\n{"name":"zq-f0","x":"${"x".repeat(15_000)}"}\n`);
    const open = unlockedManifestSources(dir, manifests, []);
    expect(open.unread.filter((u) => u.entry.unread !== PAST_UNLOCKED_READING).map((u) => path.basename(path.dirname(u.entry.file)))).toContain("f0");
    expect([...new Set(open.unread.filter((u) => u.entry.unread === PAST_UNLOCKED_READING).map((u) => path.basename(path.dirname(u.entry.file))))]).toEqual(["f1", "f2", "f3"]);
    expect(open.entries.filter((e) => e.entry.name.startsWith("zq-local"))).toEqual([]);
  });

  /** `n` folders with a package.json that takes a name from a path, and a file of `kb` kilobytes that the readers of a workspace read. */
  const folders = (n: number, kb: number) => {
    for (let i = 0; i < n; i++) {
      write(`f${i}/package.json`, { name: `zq-f${i}`, version: "1.0.0", dependencies: { [`zq-local${i}`]: "file:../vendor/x" } });
      write(`f${i}/pnpm-workspace.yaml`, `packages:\n  - "."\n${"# filler filler filler filler filler filler filler filler filler\n".repeat(kb * 16)}`);
    }
    return Array.from({ length: n }, (_, i) => ({ path: `f${i}/package.json`, ecosystem: "npm" }));
  };

  it("what is read is counted in bytes, by the one function that reads a file", () => {
    const manifests = folders(2, 4);
    const before = projectBytesRead();
    unlockedManifestSources(dir, manifests, []);
    // Each folder's workspace file is read at least once, whole.
    expect(projectBytesRead() - before).toBeGreaterThan(2 * 4 * 1024);
  });

  it("inside the bound every manifest is read; past it the rest are given as not read, with why, and nothing more is read", () => {
    const manifests = folders(6, 4);
    const all = unlockedManifestSources(dir, manifests, []);
    expect(all.unread).toEqual([]);
    expect(all.entries.map((e) => e.entry.name).sort()).toEqual([0, 1, 2, 3, 4, 5].map((i) => `zq-local${i}`));
    // Room for about two folders' files.
    UNLOCKED_READING.bytes = 20 * 1024;
    const before = projectBytesRead();
    const some = unlockedManifestSources(dir, manifests, []);
    const read = projectBytesRead() - before;
    const names = some.entries.map((e) => e.entry.name);
    expect(names).toContain("zq-local0");
    expect(names).not.toContain("zq-local5");
    expect(some.unread.length).toBeGreaterThanOrEqual(2);
    expect(some.unread.length + names.length).toBe(6);
    for (const u of some.unread) expect(u).toMatchObject({ ecosystem: "npm", entry: { unread: PAST_UNLOCKED_READING, registry: "a manifest that was not read" } });
    expect(some.unread.at(-1)!.entry.file).toBe(path.join(dir, "f5", "package.json"));
    // The manifest that crossed the bound was read whole, and none after it: far less than all six.
    expect(read).toBeLessThan(UNLOCKED_READING.bytes + 3 * 5 * 1024);
    // Every manifest is still one whose change is looked for.
    expect(some.files).toHaveLength(6);
  });
});
