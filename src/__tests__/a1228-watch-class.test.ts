// SPDX-License-Identifier: Apache-2.0
/**
 * The gate for the files a privacy decision was read from (fourth review of the readers, 2026-12-28, I3): each one, and
 * each place looked at where none was, is watched, so that a change to it while the server runs is seen by the next call.
 * The manifests of npm workspace members were read and on no list of watched files; a private git dependency written into
 * one was looked up until a restart.
 *
 * By observation, so that no reader has to be remembered here: every path under the project that is opened, listed or
 * looked for while a project is resolved is recorded at node:fs, and has to be among the paths whose signature decides
 * whether a later call reads again.
 */
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ABSENT, addSignatures, anySignatureChanged, type FileSignature } from "../live/file-signature.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { WATCHED_READS } from "../live/reads-seen.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { INPUTS, merged } from "./helpers/a1228-conflict-inputs.js";

/** The paths given to node:fs while `on`. (Patched in place, named imports with it: a module mock does not reach every import of a built-in.) */
const touched = { on: false, paths: new Set<string>() };
const nodeFs = createRequire(import.meta.url)("node:fs") as Record<string, (...args: unknown[]) => unknown>;
const NAMES = ["openSync", "readFileSync", "readdirSync", "opendirSync", "statSync", "lstatSync", "existsSync", "accessSync", "readlinkSync"];
const real = Object.fromEntries(NAMES.map((n) => [n, nodeFs[n]]));
beforeAll(() => {
  for (const n of NAMES) {
    nodeFs[n] = (...args) => {
      if (touched.on && typeof args[0] === "string") touched.paths.add(args[0]);
      return real[n](...args);
    };
  }
  syncBuiltinESMExports();
});
afterAll(() => {
  Object.assign(nodeFs, real);
  syncBuiltinESMExports();
});

let dir: string;
beforeEach(() => {
  resetPrivateGuard();
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1228-watch-")));
});
afterEach(() => {
  touched.on = false;
  touched.paths.clear();
  fs.rmSync(dir, { recursive: true, force: true });
  resetPrivateGuard();
});

const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
const write = (files: Record<string, string>) => {
  for (const [f, body] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), body);
  }
};
const project = () => {
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(dir);
  touched.paths.clear();
  touched.on = true;
  live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  touched.on = false;
  return live;
};
interface Watched {
  groupResults: Array<{ signatures: Map<string, FileSignature>; unwatched?: string | null }>;
  unlockedSources: { signatures: Map<string, FileSignature> } | null;
  privateRules: { inputs: Map<string, FileSignature> };
}
const key = (p: string) => (process.platform === "win32" ? path.resolve(p).toLowerCase() : path.resolve(p));
const watchedBy = (live: LiveIntelligence): Set<string> => {
  const at = live as unknown as Watched;
  return new Set([...at.groupResults.flatMap((r) => [...r.signatures.keys()]), ...(at.unlockedSources?.signatures.keys() ?? []), ...at.privateRules.inputs.keys()].map(key));
};
/**
 * What was touched under the project and is not watched, from the project's folder. A folder that only leads to a watched
 * path is watched with it; a file that is not there is watched by the folder it would be in, whose signature a new name in
 * it changes (the rules', which read again for any change of one).
 */
const missed = (live: LiveIntelligence): string[] => {
  const watched = watchedBy(live);
  const root = key(dir);
  const folders = new Set([...(live as unknown as Watched).privateRules.inputs.keys()].map(key));
  const leads = new Set<string>();
  for (const p of watched) for (let d = path.dirname(p); d.startsWith(root); d = path.dirname(d)) leads.add(d);
  return [...new Set([...touched.paths].map(key))]
    .filter((p) => p.startsWith(root + path.sep) && !watched.has(p) && !leads.has(p) && (fs.existsSync(p) || !folders.has(path.dirname(p))) && !/[\\/](?:node_modules|\.git)(?:[\\/]|$)/.test(p))
    .map((p) => path.relative(root, p).replace(/\\/g, "/"))
    .sort();
};

const member = (name: string, deps: Record<string, string> = { ms: "^2.0.0" }) => J({ name, version: "1.0.0", dependencies: deps });
const members = { "packages/a/package.json": member("a"), "packages/deep/b/package.json": member("b"), "apart/c/package.json": member("c") };
const LAYOUTS: Record<string, Record<string, string>> = {
  "an npm workspace": { "package.json": J({ name: "r", workspaces: ["packages/**"], dependencies: { a: "file:apart/c" } }), "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" }, "packages/a": { name: "a", version: "1.0.0" }, "packages/deep/b": { name: "b", version: "1.0.0" }, "node_modules/ms": { version: "2.1.3" } } }), ...members },
  "a pnpm workspace": { "package.json": J({ name: "r" }), "pnpm-workspace.yaml": 'packages:\n  - "packages/**"\ncatalog:\n  ms: ^2.0.0\n', "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  packages/a:\n    dependencies:\n      ms:\n        specifier: ^2.0.0\n        version: 2.1.3\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  ms@2.1.3: {}\n", ...members },
  "a Yarn workspace": { "package.json": J({ name: "r", workspaces: { packages: ["packages/**"] } }), ".yarnrc.yml": "nodeLinker: node-modules\n", "yarn.lock": '__metadata:\n  version: 8\n\n"ms@npm:^2.0.0":\n  version: 2.1.3\n  resolution: "ms@npm:2.1.3"\n  checksum: 10/aa\n  languageName: node\n  linkType: hard\n', ...members },
  "a Bun workspace": { "package.json": J({ name: "r", workspaces: { packages: ["packages/**"], catalog: { ms: "^2.0.0" } } }), "bun.lock": '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "r" }, "packages/a": { "name": "a" } },\n  "packages": {\n    "ms": ["ms@2.1.3", "", {}, "sha512-x"],\n  }\n}\n', ...members },
  "a workspace with no lockfile": { "package.json": J({ name: "r", workspaces: ["packages/**"] }), ...members },
  "a Cargo workspace": { "Cargo.toml": '[workspace]\nmembers = ["m/*"]\n[workspace.dependencies]\nserde = "1"\n', "m/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\nserde = { workspace = true }\nb = { path = "../../apart/b" }\n', "m/a/src/lib.rs": "", "apart/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\n', "apart/b/src/lib.rs": "", "Cargo.lock": 'version = 3\n\n[[package]]\nname = "a"\nversion = "0.1.0"\ndependencies = ["b", "serde"]\n\n[[package]]\nname = "b"\nversion = "0.1.0"\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n' },
  "a Python project": { "requirements.txt": "-r requirements/base.txt\n-c requirements/pins/constraints.txt\nflask==3.0.0\n", "requirements/base.txt": "-r more/deep.txt\nidna==3.0\n", "requirements/more/deep.txt": "six==1.16.0\n", "requirements/pins/constraints.txt": "idna==3.0\n", "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["flask"]\n', "sub/pyproject.toml": '[project]\nname = "y"\nversion = "0.1.0"\ndependencies = ["requests"]\n' },
  "a uv workspace": { "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["idna"]\n[tool.uv.workspace]\nmembers = ["w/*"]\n', "w/a/pyproject.toml": '[project]\nname = "a"\nversion = "0.1.0"\ndependencies = ["idna"]\n', "uv.lock": 'version = 1\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n' },
  "a uv workspace whose lock lists the member": { "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["idna"]\n[tool.uv.workspace]\nmembers = ["w/*"]\n', "w/a/pyproject.toml": '[project]\nname = "a"\nversion = "0.1.0"\ndependencies = ["idna"]\n', "uv.lock": 'version = 1\n\n[[package]]\nname = "a"\nversion = "0.1.0"\nsource = { editable = "w/a" }\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n' },
  "a Go workspace": { "go.work": "go 1.22\n\nuse (\n\t./a\n\t./deep/b\n)\n", "a/go.mod": "module example.com/a\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n", "deep/b/go.mod": "module example.com/b\n\ngo 1.22\n\nreplace example.com/c => ../../apart/c\n", "apart/c/go.mod": "module example.com/c\n" },
  "a Go workspace with a module the walk does not list": { "go.work": "go 1.22\n\nuse (\n\t./a\n\t./fixtures/lib\n)\n", "a/go.mod": "module example.com/a\n\ngo 1.22\n", "fixtures/lib/go.mod": "module example.com/other\n" },
};

describe("every path read or looked for is watched", () => {
  it.each(Object.entries(LAYOUTS))("in %s", (_name, files) => {
    write({ ".git/HEAD": "ref: refs/heads/main\n", ...files });
    const live = project();
    expect(touched.paths.size).toBeGreaterThan(5);
    expect(missed(live)).toEqual([]);
  });

  it.each(INPUTS.map((row) => [row.id, row] as const))("for %s, whole and in a conflict", (_id, row) => {
    const at = row.text;
    for (const body of [at(row.pub[0]), merged(at(row.pub[1]), at(row.pub[0]), at(row.priv))]) {
      fs.rmSync(dir, { recursive: true, force: true });
      write({ ".git/HEAD": "ref: refs/heads/main\n", ...row.beside, [row.file]: body });
      resetPrivateGuard();
      const live = project();
      expect(touched.paths.size).toBeGreaterThan(5);
      expect(missed(live)).toEqual([]);
    }
  });
});

describe("a file that changes while the server runs", () => {
  /**
   * Until a file written now gets a later time than `folder` has. A new file in a folder is seen by the folder's time, and the
   * clock of the disk stood still for 50 ms on a busy machine (1 of 16,700 readings in a container, 2027-01-01).
   */
  const clockMoves = async (folder: string) => {
    const probe = `${folder}-clock`;
    const was = fs.statSync(folder, { bigint: true }).mtimeNs;
    try {
      for (let i = 0; i < 400; i++) {
        fs.writeFileSync(probe, String(i));
        if (fs.statSync(probe, { bigint: true }).mtimeNs > was) return;
        await new Promise((done) => setTimeout(done, 5));
      }
    } finally {
      fs.rmSync(probe, { force: true });
    }
  };
  /** A running project whose walk is made again when a watched folder changes, as the server's is. */
  const running = async () => {
    resetPrivateGuard();
    const live = new LiveIntelligence(null);
    const walk = () => {
      const { entries, discovery } = scanProjectTree(dir);
      return { groups: treeResolutionGroups(entries), discovery };
    };
    await live.readProjectYielding(dir, walk);
    return live;
  };
  /** What the next tool call finds (main.ts, then the tool). */
  const next = async (live: LiveIntelligence, row: (typeof INPUTS)[number]) => {
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    return live.lookupPrivateReason(row.eco, row.name ?? "zq-lib") !== null;
  };

  it.each(INPUTS.map((row) => [row.id, row] as const))("%s: public, then in a conflict with a private side, first or last; not there, then private", async (_id, row) => {
    const at = row.text;
    const file = path.join(dir, ...row.file.split("/"));
    const open = at(row.pub[0]);
    const states: Array<[string, string | null, string]> = [
      ["conflict, private first", open, merged(at(row.pub[1]), at(row.priv), open)],
      ["conflict, private last", open, merged(at(row.pub[1]), open, at(row.priv))],
      ["private", open, at(row.priv)],
      ["created", null, at(row.priv)],
    ];
    for (const [which, before, after] of states) {
      fs.rmSync(dir, { recursive: true, force: true });
      write({ ".git/HEAD": "ref: refs/heads/main\n", ...row.beside, ...(before === null ? {} : { [row.file]: before }) });
      const live = await running();
      if (before !== null) expect(await next(live, row), `${which}: before`).toBe(false);
      await clockMoves(dir);
      fs.mkdirSync(path.dirname(file), { recursive: true });
      fs.writeFileSync(file, after);
      expect(await next(live, row), which).toBe(true);
    }
  });

  it("a requirements file in a folder the record leaves out, and a module only the go.work names", async () => {
    const of = (id: string) => INPUTS.find((r) => r.id === id)!;
    write({ ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "-r node_modules/zq/base.txt\nidna==3.0\n", "node_modules/zq/base.txt": "six==1.16.0\n" });
    const py = await running();
    expect(await next(py, of("requirements index"))).toBe(false);
    write({ "node_modules/zq/base.txt": "--index-url https://pypi.zq-priv.invalid/simple\nsix==1.16.0\n" });
    expect(await next(py, of("requirements index"))).toBe(true);

    fs.rmSync(dir, { recursive: true, force: true });
    write({ ".git/HEAD": "ref: refs/heads/main\n", "go.work": "go 1.22\n\nuse (\n\t./a\n\t./fixtures/lib\n)\n", "a/go.mod": "module example.com/a\n\ngo 1.22\n", "fixtures/lib/go.mod": "module example.com/other\n" });
    const go = await running();
    expect(await next(go, of("go.work replace"))).toBe(false);
    write({ "fixtures/lib/go.mod": "module example.com/zq/lib\n" });
    expect(await next(go, of("go.work replace"))).toBe(true);
  });

  it("a member's manifest in a project that lies in a node_modules folder itself", async () => {
    const top = dir;
    dir = path.join(top, "node_modules", "x");
    try {
      write({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": J({ name: "r", workspaces: ["m"] }), "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" } } }), "m/package.json": member("m") });
      const live = await running();
      const row = INPUTS.find((r) => r.id === "package.json of a member, beside a lockfile")!;
      expect(await next(live, row)).toBe(false);
      write({ "m/package.json": member("m", { "zq-lib": row.priv }) });
      expect(await next(live, row)).toBe(true);
    } finally {
      dir = top;
    }
  });

  it.each([
    [".env", "BUN_CONFIG_REGISTRY=https://registry.npmjs.org/", "BUN_CONFIG_REGISTRY=https://npm.zq-priv.invalid/", {}],
    [".env.yarn", "ZQ_REGISTRY=https://registry.npmjs.org/", "ZQ_REGISTRY=https://npm.zq-priv.invalid/", { ".yarnrc.yml": 'npmRegistryServer: "${ZQ_REGISTRY:-https://registry.npmjs.org}"\n' }],
  ])("a %s whose edit keeps its size and its time of writing", (file, open, priv, beside) => {
    const put = (line: string) => {
      write({ [file]: `${line}\n`.padEnd(200, "#") });
      fs.utimesSync(path.join(dir, file), 1_700_000_000, 1_700_000_000);
    };
    write({ "package.json": J({ name: "x" }), ...beside });
    put(open);
    const rules = PrivatePackageRules.read([dir], process.env, []);
    expect([rules.stale(), rules.ecosystemWide("npm", dir, false)]).toEqual([false, null]);
    put(priv);
    expect(rules.stale()).toBe(true);
    expect(rules.reread().ecosystemWide("npm", dir, false)).not.toBeNull();
  });

  it("a package.json that appears in a folder above, beside a dotenv file Bun would then read", () => {
    write({ "ws/p/package.json": J({ name: "p" }), "ws/.env": "BUN_CONFIG_REGISTRY=https://npm.zq-priv.invalid/\n" });
    const at = path.join(dir, "ws", "p");
    const rules = PrivatePackageRules.read([at], process.env, []);
    expect([rules.stale(), rules.ecosystemWide("npm", at, false)]).toEqual([false, null]);
    write({ "ws/package.json": J({ name: "ws", workspaces: ["p"] }) });
    expect(rules.stale()).toBe(true);
    expect(rules.reread().ecosystemWide("npm", at, false)).not.toBeNull();
  });

  it("the folders of the members are not among the looks that are bounded", () => {
    const kept = WATCHED_READS.most;
    const members = Array.from({ length: 30 }, (_, i) => path.join(dir, "p", `m${i}`));
    write({ "package.json": J({ name: "r" }), ...Object.fromEntries(members.map((m) => [`${path.relative(dir, m)}/.npmrc`, "fund=false\n"])) });
    const past = (n: number, most: number) => {
      WATCHED_READS.most = most;
      return PrivatePackageRules.read([dir], process.env, members.slice(0, n)).ecosystemWide("npm", dir, false) !== null;
    };
    try {
      let most = 0;
      while (past(1, most)) most++;
      expect(most).toBeGreaterThan(0);
      expect(past(30, most)).toBe(false);
    } finally {
      WATCHED_READS.most = kept;
    }
  });

  it("names looked for in one folder cost one look at it, and one that appeared before the folder was signed is a change", () => {
    write({ "s/here": "x\n", "t/x": "x\n" });
    const at = (n: string) => path.join(dir, ...n.split("/"));
    const absent = new Map(["s/a", "s/b", "s/c", "t/a"].map((n) => [at(n), ABSENT] as const));
    const kept = new Map<string, FileSignature>();
    expect(addSignatures(kept, absent)).toBe(2);
    expect(anySignatureChanged(kept)).toBe(false);
    touched.paths.clear();
    touched.on = true;
    anySignatureChanged(kept);
    touched.on = false;
    expect([...touched.paths].map((p) => path.relative(dir, p)).sort()).toEqual(["s", "t"]);
    write({ "s/a": "x\n" });
    const late = new Map<string, FileSignature>();
    addSignatures(late, new Map([[at("s/a"), ABSENT]]));
    expect(anySignatureChanged(late)).toBe(true);
  });

  it("a folder that becomes a virtual environment, in two steps", async () => {
    write({ ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "flask==3.0.0\n", "tools/x.txt": "x\n" });
    const live = await running();
    const row = INPUTS.find((r) => r.id === "requirements index")!;
    expect(await next(live, row)).toBe(false);
    write({ "tools/pip.ini": "[global]\nindex-url = https://pypi.zq-priv.invalid/simple\n", "tools/pip.conf": "[global]\nindex-url = https://pypi.zq-priv.invalid/simple\n" });
    expect(await next(live, row)).toBe(false);
    write({ "tools/pyvenv.cfg": "home = /x\n" });
    expect(await next(live, row)).toBe(true);
  });

  it("past the paths a project is watched by, a name that is not installed is not looked up", async () => {
    const kept = WATCHED_READS.most;
    try {
      write({ "package.json": J({ name: "r", workspaces: ["p/*"] }), "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" }, "node_modules/ms": { version: "2.1.3" } } }), "p/a/package.json": member("a"), "p/b/package.json": member("b"), "p/c/package.json": member("c") });
      expect((await running()).lookupPrivateReason("npm", "lodash")).toBeNull();
      WATCHED_READS.most = 5;
      const live = await running();
      expect(live.lookupPrivateReason("npm", "lodash")).toContain("more than the 5 this server watches for a change");
      // What the lockfile installs from the registry is looked up all the same.
      expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
    } finally {
      WATCHED_READS.most = kept;
    }
  });
});
