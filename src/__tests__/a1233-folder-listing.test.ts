// SPDX-License-Identifier: Apache-2.0
/**
 * One listing of a folder in place of seventy looks at it (review of 2026-12-31, Y2), and a lockfile written again from
 * the public registry (Y1).
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { FOLDER_LISTED } from "../live/config-limits.js";
import { ABSENT, fileSignature } from "../live/file-signature.js";
import { listedAbsent, listedName, listedSignature, withFoldersListed } from "../live/folder-listing.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { readRuleFile } from "../live/text-file.js";
import { existsBelow } from "../path-links.js";
import { projectExists } from "../project-fs.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
const kept = { ...FOLDER_LISTED };
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1233-listing-")));
});
afterEach(() => {
  Object.assign(FOLDER_LISTED, kept);
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
function write(files: Record<string, string>): void {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
}
const settled = () => new Promise((resolve) => setTimeout(resolve, kept.settledMs + 60));

/** Runs `run` with every raw look at the disk (lstat, stat, exists, opendir) told to \`seen\` first. */
function watching<T>(seen: (call: string, file: string) => void, run: () => T): T {
  const raw = createRequire(import.meta.url)("node:fs") as Record<string, (...args: unknown[]) => unknown>;
  const names = ["lstatSync", "statSync", "existsSync", "opendirSync"];
  const own = names.map((name) => raw[name]);
  names.forEach((name, i) => {
    raw[name] = function (this: unknown, ...args: unknown[]) {
      seen(name, String(args[0]));
      return own[i].apply(this, args);
    };
  });
  syncBuiltinESMExports();
  try {
    return run();
  } finally {
    names.forEach((name, i) => (raw[name] = own[i]));
    syncBuiltinESMExports();
  }
}

describe("what a listing says is not in a folder", () => {
  const inFolder = <T>(entries: string[], run: (at: (name: string) => string) => T): T =>
    withFoldersListed([root], () => ({ signature: "before", names: new Set(entries.map(listedName)) }), () => run((name) => path.join(root, name)));

  it("a plain name that is not listed is not there, nor is anything below it", () => {
    inFolder(["uv.toml"], (at) => {
      for (const name of ["Pipfile", ".cargo", ".cargo/config.toml", ".venv/a/pip.ini"]) expect(listedAbsent(at(name)), name).toBe(true);
    });
  });
  it("a name listed under any case, or folded by the file system, is asked of the disk", () => {
    inFolder(["PIPFILE", ".Cargo", "\u212Ait", "ba\u017Fe", "uv\u200D.toml"], (at) => {
      for (const name of ["Pipfile", ".cargo", ".cargo/config.toml", "kit", "base", "uv.toml"]) expect(listedAbsent(at(name)), name).toBe(false);
    });
  });
  it("a name that is not plain text, a device, a path with .. and one too deep are asked of the disk", () => {
    inFolder([], (at) => {
      for (const name of ["PIPFI~1", "Pipfile.", "Pipfile ", "a:b", "nul", "con.txt", "COM1", "ké", "a/b/c/d", ".venv/nul/x"]) expect(listedAbsent(at(name)), name).toBe(false);
      expect(listedAbsent(root + path.sep + "a" + path.sep + ".." + path.sep + "Pipfile")).toBe(false);
    });
  });
  it("nothing is known of a folder that is not listed, of one whose listing failed, or once the reading is over", () => {
    inFolder([], () => expect(listedAbsent(path.join(path.dirname(root), "Pipfile"))).toBe(false));
    withFoldersListed([root], () => null, () => {
      expect(listedAbsent(path.join(root, "Pipfile"))).toBe(false);
      expect(listedSignature(root)).toBeNull();
    });
    expect(() => inFolder([], () => { throw new Error("stop"); })).toThrow("stop");
    expect(listedAbsent(path.join(root, "Pipfile"))).toBe(false);
  });
  it("every reader of the rules goes by it, and a listed folder's signature is the one from before", () => {
    write({ Pipfile: "[packages]\n", ".venv/pyvenv.cfg": "" });
    inFolder([], (at) => {
      expect(projectExists(at("Pipfile"))).toBe(false);
      expect(readRuleFile(at("Pipfile")).state).toBe("absent");
      expect(existsBelow(at(".venv/pyvenv.cfg"), root)).toBe(false);
      expect(fileSignature(at("Pipfile"))).toBe(ABSENT);
      expect(fileSignature(root)).toBe("before");
    });
    expect(projectExists(path.join(root, "Pipfile"))).toBe(true);
    expect(fileSignature(root)).not.toBe("before");
  });
});

describe("the rules read with a listing of each folder", () => {
  const dirs = () => ["a", "b", "c"].map((name) => path.join(root, name));
  const looks = (): number => {
    const own = path.join(root, "b");
    let n = 0;
    watching((call, file) => {
      if (call !== "opendirSync" && (file === own || file.startsWith(own + path.sep))) n++;
    }, () => PrivatePackageRules.read([root, ...dirs()], {}));
    return n;
  };
  it("asks the disk a handful of times about a folder that holds no settings file, not seventy", async () => {
    write({ "a/x": "", "b/x": "", "c/x": "" });
    await settled();
    expect(looks()).toBeLessThanOrEqual(4);
  });
  it("a folder changed a moment ago, or with too many entries, is asked name by name", async () => {
    write({ "a/x": "", "b/x": "", "b/y": "", "b/z": "", "c/x": "" });
    await settled();
    FOLDER_LISTED.settledMs = 60 * 60 * 1000;
    expect(looks()).toBeGreaterThan(30);
    Object.assign(FOLDER_LISTED, kept, { most: 2 });
    expect(looks()).toBeGreaterThan(30);
    FOLDER_LISTED.most = 3;
    expect(looks()).toBeLessThanOrEqual(4);
  });
  it("a settings file written into a folder right after it was listed is a change the next look sees", async () => {
    write({ "a/x": "", "b/x": "", "c/x": "" });
    await settled();
    const own = path.join(root, "b");
    let opened = false;
    let done = false;
    const rules = watching((call, file) => {
      if (done) return;
      if (call === "opendirSync" && file === own) opened = true;
      else if (opened) {
        done = true;
        fs.writeFileSync(path.join(own, "uv.toml"), 'index-url = "https://pypi.zz.invalid/simple"\n');
      }
    }, () => PrivatePackageRules.read([root, ...dirs()], {}));
    expect(done).toBe(true);
    expect(rules.stale(process.env)).toBe(true);
  });
  it("finds every settings file it found before", async () => {
    write({ "a/Pipfile": '[[source]]\nname = "zz"\nurl = "https://pypi.zz.invalid/simple"\n[packages]\nzz-own = "*"\n', "b/.npmrc": "@zz-scope:registry=https://npm.zz.invalid/\n", "c/.cargo/config.toml": '[registries.zz]\nindex = "https://cargo.zz.invalid/index"\n' });
    await settled();
    const listed = PrivatePackageRules.read([root, ...dirs()], {});
    FOLDER_LISTED.most = -1;
    const asked = PrivatePackageRules.read([root, ...dirs()], {});
    for (const [ecosystem, name] of [["PyPI", "zz-own"], ["npm", "@zz-scope/a"], ["npm", "ms"]] as const) expect(listed.reasonFor(ecosystem, name), name).toBe(asked.reasonFor(ecosystem, name));
    expect(listed.reasonFor("npm", "@zz-scope/a")).not.toBeNull();
  });
});

describe("a lockfile written again from the public registry", () => {
  let live: LiveIntelligence;
  beforeEach(() => {
    live = new LiveIntelligence(null);
  });
  afterEach(() => live.dispose());
  const walk = () => {
    const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
    return { groups: treeResolutionGroups(entries), discovery };
  };
  const call = async () => {
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
  };
  const manifest = (names: string[]) => JSON.stringify({ name: "a", dependencies: Object.fromEntries(names.map((n) => [n, "1.0.0"])) });
  const lock = (host: string, names = ["ms"]) =>
    JSON.stringify({ name: "a", lockfileVersion: 3, packages: { "": { dependencies: Object.fromEntries(names.map((n) => [n, "1.0.0"])) }, ...Object.fromEntries(names.map((n) => [`node_modules/${n}`, { version: "1.0.0", resolved: `https://${host}/${n}/-/${n}-1.0.0.tgz` }])) } });
  const PUBLIC = "registry.npmjs.org";
  const PRIVATE = "npm.zz.invalid";
  const held = (name = "ms") => live.lookupPrivateReason("npm", name) !== null;
  const project = (dir: string, host: string) => ({ [`${dir}/package.json`]: manifest(["ms"]), [`${dir}/package-lock.json`]: lock(host) });

  it("opens its packages at the next call", async () => {
    write({ ".git/HEAD": "ref: refs/heads/main\n", "package.json": manifest(["ms"]), "package-lock.json": lock(PRIVATE) });
    await live.readProjectYielding(root, walk);
    expect(held()).toBe(true);
    write({ "package-lock.json": lock(PUBLIC) });
    await call();
    expect(held()).toBe(false);
    write({ "package-lock.json": lock(PRIVATE) });
    await call();
    expect(held()).toBe(true);
  });
  const PIN = { ".git/HEAD": "ref: refs/heads/main\n" };
  it("opens nothing while another lockfile shows the private host, or is there and cannot be read", async () => {
    write({ ...PIN, ...project("a", PRIVATE), ...project("b", PRIVATE), ...project("c", PUBLIC) });
    await live.readProjectYielding(root, walk);
    write({ "a/package-lock.json": lock(PUBLIC) });
    await call();
    expect(held()).toBe(true);
    // Half written, as an install leaves it for a moment.
    write({ "b/package-lock.json": lock(PRIVATE).slice(0, 90) });
    await call();
    expect(held()).toBe(true);
    write({ "b/package-lock.json": lock(PUBLIC) });
    await call();
    expect(held()).toBe(false);
  });
  it.each([
    ["holds the package no more", () => write({ "b/package.json": manifest(["other"]), "b/package-lock.json": lock(PUBLIC, ["other"]) })],
    ["has lost its lockfile", () => fs.rmSync(path.join(root, "b/package-lock.json"))],
    ["is gone", () => fs.rmSync(path.join(root, "b"), { recursive: true })],
  ])("opens them where the folder that showed the mirror %s and another lockfile installs them", async (_what, change) => {
    write({ ...PIN, ...project("a", PRIVATE), ...project("b", PRIVATE) });
    await live.readProjectYielding(root, walk);
    expect(held()).toBe(true);
    write({ "a/package-lock.json": lock(PUBLIC) });
    change();
    await call();
    expect(held()).toBe(false);
  });
  // An entry of the same name that is no registry copy, beside the registry copy the mirror served (V1).
  const REGISTRY = "https://registry.npmjs.org";
  const nested = (host: string) => ({
    "node_modules/debug": { version: "4.3.4", resolved: `${REGISTRY}/debug/-/debug-4.3.4.tgz` },
    "node_modules/debug/node_modules/ms": { version: "1.0.0", resolved: `https://${host}/ms/-/ms-1.0.0.tgz` },
  });
  const beside = (dir: string, dependency: string, packages: object) => {
    const dependencies = { debug: "4.3.4", ms: dependency };
    return { [`${dir}package.json`]: JSON.stringify({ name: "a", dependencies }), [`${dir}package-lock.json`]: JSON.stringify({ name: "a", lockfileVersion: 3, packages: { "": { dependencies }, ...packages } }) };
  };
  const alias = (dir: string, host: string) => beside(dir, "npm:lodash@4.17.21", { ...nested(host), "node_modules/ms": { name: "lodash", version: "4.17.21", resolved: `${REGISTRY}/lodash/-/lodash-4.17.21.tgz` } });
  const local = (dir: string, host: string) => beside(dir, "file:vendor/ms", { ...nested(host), "node_modules/ms": { resolved: "vendor/ms", link: true }, "vendor/ms": { version: "3.0.0" } });
  it.each([
    ["an alias key in its lockfile", (host: string) => alias("", host)],
    ["a local folder in its lockfile", (host: string) => local("", host)],
    ["an alias key in another folder", (host: string) => ({ ...project("a", host), ...alias("svc/", PUBLIC) })],
    ["a local folder in another folder", (host: string) => ({ ...project("a", host), ...local("svc/", PUBLIC) })],
  ])("opens a package that %s has the name of", async (_what, files) => {
    write({ ...PIN, ...files(PRIVATE) });
    await live.readProjectYielding(root, walk);
    expect(held()).toBe(true);
    write(files(PUBLIC));
    await call();
    expect(held()).toBe(false);
  });
  it("opens a crate that a path crate of another version has the name of", async () => {
    const crate = (name: string, version: string, source: string) => `[[package]]\nname = "${name}"\nversion = "${version}"\n${source ? `source = "${source}"\n` : ""}`;
    const files = (index: string) => ({
      "Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\nserde = { path = "serde" }\n',
      "Cargo.lock": `version = 3\n${crate("a", "1.0.0", "")}${crate("serde", "2.0.0", "")}${crate("serde", "1.0.1", `registry+${index}`)}`,
      "serde/Cargo.toml": '[package]\nname = "serde"\nversion = "2.0.0"\n',
    });
    write({ ...PIN, ...files("https://crates.zz.invalid/index") });
    await live.readProjectYielding(root, walk);
    expect(live.lookupPrivateReason("crates.io", "serde")).not.toBeNull();
    write(files("https://github.com/rust-lang/crates.io-index"));
    await call();
    expect(live.lookupPrivateReason("crates.io", "serde")).toBeNull();
  });
  it("what is asked while the set is built is not answered from the old set afterwards", async () => {
    write({ ...PIN, "package.json": manifest(["ms"]), "package-lock.json": lock(PUBLIC) });
    await live.readProjectYielding(root, walk);
    const inner = live as unknown as { rebuildDependencySetSteps(): Generator<void>; auditDeps: { name: string }[]; publicNames: Set<string> | null };
    const real = inner.auditDeps;
    inner.auditDeps = [];
    let pauses = 0;
    for (const _ of { [Symbol.iterator]: () => inner.rebuildDependencySetSteps() }) {
      pauses++;
      live.installsPublicly("npm", "ms");
    }
    expect(pauses).toBeGreaterThan(0);
    expect(real.map((d) => d.name)).toEqual(["ms"]);
    expect(live.installsPublicly("npm", "ms")).toBe(true);
  });
  it("opens nothing where a manifest alone names the package, its lockfile deleted", async () => {
    write({ ...PIN, "package.json": manifest(["ms"]), "package-lock.json": lock(PRIVATE) });
    await live.readProjectYielding(root, walk);
    fs.rmSync(path.join(root, "package-lock.json"));
    await call();
    expect(held()).toBe(true);
  });
  it("a public lockfile beside a private one does not end the finding: with both gone the manifests alone say nothing", async () => {
    write({ ...PIN, "package.json": manifest(["ms"]), "package-lock.json": lock(PUBLIC), ...project("b", PRIVATE) });
    await live.readProjectYielding(root, walk);
    for (const dir of [".", "b"]) fs.rmSync(path.join(root, dir, "package-lock.json"));
    await call();
    expect(held()).toBe(true);
  });
  it("a pinned requirements file in the lockfile's place counts, a pyproject.toml by itself does not", async () => {
    const pyproject = '[project]\nname = "a"\nversion = "1"\ndependencies = ["zz-lib==1.0"]\n';
    write({ ...PIN, "pyproject.toml": pyproject, "uv.lock": 'version = 1\n[[package]]\nname = "a"\nversion = "1"\nsource = { virtual = "." }\n[[package]]\nname = "zz-lib"\nversion = "1.0"\nsource = { registry = "https://pypi.zz.invalid/simple" }\n' });
    await live.readProjectYielding(root, walk);
    const python = () => live.lookupPrivateReason("PyPI", "zz-lib") !== null;
    expect(python()).toBe(true);
    fs.rmSync(path.join(root, "uv.lock"));
    await call();
    expect(python()).toBe(true);
    write({ "requirements.txt": "zz-lib==1.0\n" });
    await call();
    expect(python()).toBe(false);
  });
});
