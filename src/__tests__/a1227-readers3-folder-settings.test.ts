// SPDX-License-Identifier: Apache-2.0
/**
 * The settings of a folder that holds a manifest and no lockfile, for Cargo, Yarn 1 and a package.json that declares
 * nothing that is counted, and settings files in another letter case (review C2 of 2026-12-27, F3 and the letter case;
 * in 6.7.2 too).
 *
 * What the tools did: cargo 1.97 beside such a `.cargo/config.toml` searched the replacement of crates.io, Yarn 1.22.22
 * with such a `.yarnrc` asked only the private host, npm 10.9.9 installed a peer dependency from the private registry of
 * the `.npmrc` beside it, and npm on Windows read a `.NPMRC`. The server sent the name in 6 or 7 requests.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { fileNameKey, holdsFile } from "../live/file-names.js";
import { holdsRegistrySettings, scanProjectTree, treeResolutionGroups, UNLOCKED_READ } from "../project-tree.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();
const ROOT = { "package.json": '{"name":"root"}' };
const CRATE = '[package]\nname = "x"\nversion = "0.1.0"\n\n[dependencies]\nzq-lib = "1"\n';
const REPLACED = '[source.crates-io]\nreplace-with = "p"\n[source.p]\nregistry = "sparse+https://cargo.zq-priv.invalid/"\n';
const NPM = "https://npm.zq-priv.invalid/";
const APP = '{"name":"x","dependencies":{"zq-lib":"1.0.0"}}';
const bound = UNLOCKED_READ.bound;
afterEach(() => {
  UNLOCKED_READ.bound = bound;
});

const put = (files: Record<string, string>) => {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(folder(), file)), { recursive: true });
    fs.writeFileSync(path.join(folder(), file), text);
  }
};
const walk: ProjectWalk = () => {
  const tree = scanProjectTree(folder());
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};
const discovery = () => scanProjectTree(folder()).discovery;

describe("a manifest with no lockfile below the root, and the settings its tool reads there", () => {
  it.each([
    ["Cargo: .cargo beside the manifest", "crates.io", { "t/x/Cargo.toml": CRATE, "t/x/.cargo/config.toml": REPLACED }, "cargo replaces crates.io"],
    ["Cargo: .cargo in the folder above it", "crates.io", { "t/x/Cargo.toml": CRATE, "t/.cargo/config.toml": REPLACED }, "cargo replaces crates.io"],
    ["Yarn 1: .yarnrc", "npm", { "t/x/package.json": APP, "t/x/.yarnrc": `registry "${NPM}"\n` }, ".yarnrc"],
    ["npm: a package.json with only peerDependencies", "npm", { "t/x/package.json": '{"name":"x","peerDependencies":{"zq-lib":"1.0.0"}}', "t/x/.npmrc": `registry=${NPM}\n` }, ".npmrc"],
    ["npm: a package.json that declares nothing yet", "npm", { "t/x/package.json": '{"name":"x"}', "t/x/.npmrc": `registry=${NPM}\n` }, ".npmrc"],
  ] as const)("%s: the name is never sent, and the reason names the setting", async (_name, ecosystem, files, said) => {
    const got = await ask({ files: { ...ROOT, ...files } as Record<string, string> }, ecosystem, ["zq-lib"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain(said);
  });

  it.each([
    ["a .cargo that replaces nothing", "crates.io", { "t/x/Cargo.toml": CRATE, "t/x/.cargo/config.toml": "[net]\nretry = 2\n" }],
    ["a .cargo in a folder beside it", "crates.io", { "t/x/Cargo.toml": CRATE, "t/y/.cargo/config.toml": REPLACED }],
    ["a .yarnrc with the public registry", "npm", { "t/x/package.json": APP, "t/x/.yarnrc": 'registry "https://registry.yarnpkg.com"\n' }],
  ] as const)("%s: a name is looked up", async (_name, ecosystem, files) => {
    expect((await ask({ files: { ...ROOT, ...files } as Record<string, string> }, ecosystem, ["zq-new"])).naming("zq-new").length).toBeGreaterThan(0);
  });
});

describe("which manifests with no lockfile are read for their sources", () => {
  it("every Cargo.toml and package.json in no group, one that declares nothing too; what an answer lists and counts stays", () => {
    put({
      ...ROOT,
      "a/package.json": '{"type":"module"}',
      "b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\n',
      "c/package.json": APP,
      "d/package.json": '{"name":"d","dependencies":{"ms":"2.0.0"}}',
      "d/package-lock.json": '{"name":"d","lockfileVersion":3,"packages":{"":{"name":"d","dependencies":{"ms":"2.0.0"}}}}',
      "d/Cargo.toml": '[package]\nname = "d"\nversion = "0.1.0"\n',
      // Groups of their own: one by its dependencies beside a lockfile of another kind, one by its lockfile alone.
      "f/package.json": '{"name":"f","dependencies":{"ms":"2.0.0"}}',
      "f/go.mod": "module zq.invalid/f\n\ngo 1.22\n",
      "g/package.json": '{"name":"g"}',
      "g/package-lock.json": '{"name":"g","lockfileVersion":3,"packages":{"":{"name":"g"}}}',
    });
    const got = discovery();
    expect(got.unlockedForSources?.map((m) => `${m.ecosystem} ${m.path}`).sort()).toEqual(["crates.io b/Cargo.toml", "crates.io d/Cargo.toml", "npm a/package.json", "npm c/package.json", "npm package.json"]);
    expect(got.unlockedManifests?.map((m) => m.path)).toEqual(["c/package.json"]);
    expect(got.unlockedManifestsCount).toBe(1);
  });

  it("one that could not be read is there once, and listed as before", () => {
    const conflict = "<<<<<<< ours\n=======\n>>>>>>> theirs\n";
    put({ ...ROOT, "a/package.json": conflict, "b/Cargo.toml": conflict });
    expect(discovery().unlockedForSources?.map((m) => m.path).sort()).toEqual(["a/package.json", "b/Cargo.toml", "package.json"]);
    expect(discovery().unlockedManifests?.map((m) => m.unreadable !== undefined)).toEqual([true, true]);
  });

  it("the members of a workspace with no lockfile that declare nothing do not each read all the others", () => {
    const N = 20;
    put({ "package.json": '{"name":"r","workspaces":["p/*"]}', ...Object.fromEntries(Array.from({ length: N }, (_, i) => [`p/m${i}/package.json`, `{"name":"zq-m${i}"}`])) });
    const listed = walk();
    const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
    const real = nodeFs.lstatSync;
    let asked = 0;
    nodeFs.lstatSync = ((p: unknown, ...rest: unknown[]) => {
      if (/[\\/]p[\\/]m\d+[\\/]package\.json$/.test(String(p))) asked++;
      return (real as (...a: unknown[]) => unknown)(p, ...rest);
    }) as typeof nodeFs.lstatSync;
    syncBuiltinESMExports();
    const live = new LiveIntelligence(null);
    try {
      live.readProject(folder(), () => listed);
    } finally {
      nodeFs.lstatSync = real;
      syncBuiltinESMExports();
    }
    // Every member is still known as a local package, through the root.
    expect(live.lookupPrivateReason("npm", "zq-m7")).toContain("a workspace member");
    live.dispose();
    // Nine looks for each (a file looked at again is compared with its first look: a1235); eleven or more when each is read for its
    // own sources too (2026-12-28: a file read in one reading is kept for all of it).
    expect(asked).toBeLessThan(N * 10);
  });

  it("a server started in such a member knows the others by the workspace root above it", () => {
    put({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": '{"name":"r","workspaces":["p/*"]}', "p/a/package.json": '{"name":"zq-a"}', "p/b/package.json": '{"name":"zq-b"}' });
    const at = path.join(folder(), "p", "a");
    const live = new LiveIntelligence(null);
    live.readProject(at, () => {
      const tree = scanProjectTree(at);
      return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
    });
    expect(live.lookupPrivateReason("npm", "zq-b")).toContain("a workspace member");
    live.dispose();
  });

  it("a member a lockfile above holds is in that group, whatever it declares; one that is not there is read by nobody", () => {
    put({
      "package.json": '{"name":"r","workspaces":["p/*"]}',
      "package-lock.json": '{"name":"r","lockfileVersion":3,"packages":{"":{"name":"r","workspaces":["p/*"]},"p/a":{"name":"a"},"node_modules/a":{"resolved":"p/a","link":true}}}',
      "p/a/package.json": '{"name":"a"}',
      "Cargo.toml": '[workspace]\nmembers = ["c"]\n',
      "Cargo.lock": 'version = 4\n\n[[package]]\nname = "c"\nversion = "0.1.0"\n',
      "c/Cargo.toml": '[package]\nname = "c"\nversion = "0.1.0"\n',
    });
    expect(discovery().unlockedForSources).toBeUndefined();
  });

  it("those that declare a dependency come first: any number of the others takes no place from one", async () => {
    UNLOCKED_READ.bound = 3;
    const examples = Object.fromEntries(Array.from({ length: 6 }, (_, i) => [`ex/a${i}/package.json`, '{"type":"module"}']));
    const got = await ask({ files: { ...ROOT, ...examples, "zz/package.json": '{"name":"z","dependencies":{"zq-git":"git+https://git.zq-priv.invalid/x.git"}}' } }, "npm", ["zq-git"]);
    expect(got.naming("zq-git")).toEqual([]);
    const listed = discovery().unlockedForSources?.map((m) => m.path) ?? [];
    expect(listed).toHaveLength(3);
    expect(listed[0]).toBe("zz/package.json");
  });

  it("a workspace root that names its own crate and declares nothing is listed for its members, one with an empty table, or no table, is not", () => {
    put({ ...ROOT, "w/Cargo.toml": '[package]\nname = "w"\nversion = "0.1.0"\n\n[workspace]\nmembers = ["m"]\n', "e/Cargo.toml": '[package]\nname = "e"\nversion = "0.1.0"\n\n[workspace]\n', "i/Cargo.toml": 'workspace = 3\n\n[package]\nname = "i"\nversion = "0.1.0"\n' });
    expect(discovery().unlockedManifests?.map((m) => m.path)).toEqual(["w/Cargo.toml"]);
  });
});

describe("a manifest that declared nothing when the server read it (review C1 of 2026-12-27, F2)", () => {
  const PRIVATE = '\n[dependencies]\nzq-late = { version = "1", registry = "zq" }\n';
  const BARE = '[package]\nname = "m"\nversion = "0.1.0"\n';
  it.each([
    ["a crate below the root", { "sub/Cargo.toml": BARE }, "sub/Cargo.toml", BARE + PRIVATE, "crates.io"],
    ["a member of a root with no dependency anywhere", { "Cargo.toml": '[workspace]\nmembers = ["m"]\n', "m/Cargo.toml": BARE }, "m/Cargo.toml", BARE + PRIVATE, "crates.io"],
    ["the root's own crate", { "Cargo.toml": BARE }, "Cargo.toml", BARE + PRIVATE, "crates.io"],
    ["a package.json below the root", { "sub/package.json": '{"name":"s"}' }, "sub/package.json", '{"name":"s","dependencies":{"zq-late":"git+https://git.zq-priv.invalid/x.git"}}', "npm"],
    ["a package.json that forces it with an override", { "sub/package.json": '{"name":"s"}' }, "sub/package.json", '{"name":"s","overrides":{"zq-late":"git+https://git.zq-priv.invalid/x.git"}}', "npm"],
  ])("%s, edited while the server runs: the crate or package is private on the next call", async (_name, files, edited, text, ecosystem) => {
    put({ ...ROOT, ...(files as Record<string, string>) });
    const live = new LiveIntelligence(null);
    live.readProject(folder(), walk);
    expect(live.lookupPrivateReason(ecosystem, "zq-late")).toBeNull();
    fs.writeFileSync(path.join(folder(), edited), text);
    await live.beginCall(callMark());
    expect(live.lookupPrivateReason(ecosystem, "zq-late")).toContain(path.basename(edited));
    live.dispose();
  });

  it("a pnpm workspace root with a package.json that says nothing is read for its members", () => {
    put({ ...ROOT, "w/package.json": '{"private":true}', "w/pnpm-workspace.yaml": 'packages:\n  - "p/*"\n', "w/p/a/package.json": '{"name":"zq-member"}' });
    const live = new LiveIntelligence(null);
    live.readProject(folder(), walk);
    expect(live.lookupPrivateReason("npm", "zq-member")).toContain("a workspace member");
    live.dispose();
  });
});

describe("a settings file in another letter case", () => {
  it("is the same file on Windows and macOS, and another one on Linux", () => {
    for (const platform of ["win32", "darwin"] as const) {
      expect(fileNameKey(".NPMRC", platform)).toBe(".npmrc");
      expect(holdsRegistrySettings([".NPMRC"], platform), platform).toBe(true);
      expect(holdsRegistrySettings(["pipfile"], platform), platform).toBe(true);
      expect(holdsRegistrySettings(["package.json", ".Env"], platform), platform).toBe(true);
      expect(holdsRegistrySettings([".Env"], platform), platform).toBe(false);
    }
    expect(fileNameKey(".NPMRC", "linux")).toBe(".NPMRC");
    expect(holdsRegistrySettings([".NPMRC", "pipfile"], "linux")).toBe(false);
    expect(holdsRegistrySettings(["package.json", ".Env"], "linux")).toBe(false);
    for (const name of [".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "Pipfile", "pnpm-workspace.yaml", ".cargo"]) for (const platform of ["linux", "win32"] as const) expect(holdsRegistrySettings([name], platform), name).toBe(true);
    expect(holdsFile(["README.md"], new Set([".npmrc"]), "win32")).toBe(false);
  });

  it.skipIf(process.platform !== "win32" && process.platform !== "darwin").each([
    [".NPMRC", `registry=${NPM}\n`],
    [".Env", `BUN_CONFIG_REGISTRY=${NPM}\n`],
  ])("%s beside a package.json with no lockfile: the name is never sent", async (file, text) => {
    expect((await ask({ files: { ...ROOT, "t/x/package.json": APP, [`t/x/${file}`]: text } }, "npm", ["zq-lib"])).sent).toEqual([]);
  });
});
