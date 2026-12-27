// SPDX-License-Identifier: Apache-2.0
/**
 * The crates cargo takes from a folder by another way than a `path` dependency: a configuration's `[patch]` and `paths`,
 * and a manifest's `[replace]` (reviews F2 and F3 of 2026-12-28; every name here was sent by 6.7.2 too). What cargo does
 * was run with cargo 1.97, offline: a nearer file's value wins, and a relative folder is taken from the one that holds the
 * configuration's folder, for an included file too.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { cargoConfigFacts, patchesOverFiles } from "../live/private-configs.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { cargoManifestPrivate, PrivatePackageRules } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let base: string;
let dir: string;
beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo5-")));
  dir = path.join(base, "p");
  write(".git/HEAD", "x\n");
  resetPrivateGuard();
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));
const at = (...rel: string[]) => path.join(dir, ...rel);
const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
  fs.writeFileSync(at(rel), text);
};
const pkg = (name: string, rest = "") => `[package]\nname = "${name}"\nversion = "1.0.0"\n${rest}`;
const ACME = (name: string) => `[dependencies]\n${name} = { version = "1", registry = "acme" }\n`;
const PATCH = (folder: string) => `[patch.crates-io]\na = { path = "${folder}" }\n`;
const walk: ProjectWalk = () => {
  const tree = scanProjectTree(dir);
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};
const started = () => {
  const live = new LiveIntelligence(null);
  expect(live.readProject(dir, walk)).toBe(true);
  return live;
};
const why = (name: string) => started().lookupPrivateReason("crates.io", name);
const rulesOf = (dirs = [dir], home = path.join(base, "home")) => PrivatePackageRules.read(dirs, { HOME: home, USERPROFILE: home });
const LOCK = (...names: string[]) => `version = 4\n\n[[package]]\nname = "app"\nversion = "1.0.0"\n${names.map((n) => `\n[[package]]\nname = "${n}"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "0"\n`).join("")}`;

describe("a [patch] whose package a nearer file replaces (F2)", () => {
  const facts = (...texts: string[]) => texts.map((text, i) => ({ file: `f${i}`, facts: cargoConfigFacts(text) }));
  const FAR = '[patch.crates-io.foo]\npath = "ext/y"\npackage = "zq-old"\n';
  const NEAR = '[patch.crates-io.foo]\npackage = "zq-y"\n';

  it("both the crate cargo builds and the one the farther file names are withheld", () => {
    write(".cargo/config.toml", FAR);
    write("b/.cargo/config.toml", NEAR);
    const rules = rulesOf([at("b")]);
    for (const name of ["zq-y", "zq-old"]) expect(rules.reasonFor("crates.io", name), name).toBe(`${at(".cargo", "config.toml")} patches it from the local path ext/y, not crates.io`);
  });

  it("of two places the nearer is said, which is the one cargo takes", () => {
    expect(patchesOverFiles(facts('[patch.crates-io.foo]\npath = "near"\n', FAR, NEAR))).toEqual([{ name: "zq-y", registry: "the local path near", file: "f0" }]);
  });
});

describe("a crate a configuration takes from a folder (F3)", () => {
  beforeEach(() => write("Cargo.toml", pkg("app", '[dependencies]\na = "1"\n')));

  it.each([
    ["a patch", { ".cargo/config.toml": PATCH("vendor/a") }],
    ["the list of overrides", { ".cargo/config.toml": 'paths = ["vendor/a"]\n' }],
    ["a patch in an included file, taken from the folder above the file's own", { ".cargo/config.toml": 'include = ["../cfg/i.toml"]\n', "cfg/i.toml": PATCH("vendor/a") }],
  ])("%s: what its manifest takes from a private registry is withheld", (_what, files) => {
    for (const [rel, text] of Object.entries(files)) write(rel, text);
    write("vendor/a/Cargo.toml", pkg("a", `${ACME("zq-x")}b = { path = "../b" }\n`));
    write("vendor/b/Cargo.toml", pkg("b", ACME("zq-deep")));
    expect(why("zq-x")).toBe(`${at("vendor", "a", "Cargo.toml")} installs it from the "acme" registry, not the public registry`);
    expect(why("zq-deep")).toContain(at("vendor", "b", "Cargo.toml"));
    expect(why("serde")).toBeNull();
  });

  it("one in CARGO_HOME, for a folder of the project; and none outside the project is read", () => {
    const home = path.join(base, "home");
    fs.mkdirSync(path.join(home, ".cargo"), { recursive: true });
    fs.writeFileSync(path.join(home, ".cargo", "config.toml"), PATCH("../p/vendor/a"));
    write("vendor/a/Cargo.toml", pkg("a", ACME("zq-x")));
    expect(rulesOf().reasonFor("crates.io", "zq-x")).toContain("acme");
    fs.writeFileSync(path.join(home, ".cargo", "config.toml"), PATCH("../out/a"));
    fs.mkdirSync(path.join(base, "out", "a"), { recursive: true });
    fs.writeFileSync(path.join(base, "out", "a", "Cargo.toml"), pkg("a", ACME("zq-x")));
    expect(rulesOf().reasonFor("crates.io", "zq-x")).toBeNull();
  });

  it("the configuration, and the manifest it leads to, changed while the server runs", async () => {
    write("vendor/a/Cargo.toml", pkg("a"));
    const live = started();
    const next = async () => {
      await live.beginCall(callMark());
      live.refreshIfLockfilesChanged();
      return live.lookupPrivateReason("crates.io", "zq-x");
    };
    write(".cargo/config.toml", PATCH("vendor/a"));
    expect(await next()).toBeNull();
    write("vendor/a/Cargo.toml", pkg("a", ACME("zq-x")));
    expect(await next()).toContain("acme");
  });

  it("a crate the Cargo.lock takes from crates.io is looked up, though the folder's manifest has it by a path; one it does not hold is not", () => {
    write(".cargo/config.toml", PATCH("vendor/a"));
    write("vendor/a/Cargo.toml", pkg("a", '[dev-dependencies]\na-derive = { version = "1", path = "../a-derive" }\nzq-l = { path = "../l" }\n'));
    write("Cargo.lock", LOCK("a-derive"));
    const rules = rulesOf();
    expect(rules.reasonFor("crates.io", "a-derive")).toBeNull();
    expect(rules.reasonFor("crates.io", "zq-l")).toContain("installs it from the local path ../l");
    // Written over in place: no folder changes with it.
    expect(rules.stale()).toBe(false);
    fs.writeFileSync(at("Cargo.lock"), LOCK("serde"));
    expect(rules.stale()).toBe(true);
    expect(rulesOf().reasonFor("crates.io", "a-derive")).not.toBeNull();
  });

  it("the project's own workspace is not read once more for it, and a folder that cannot be read closes only for a private source", () => {
    write("Cargo.toml", '[workspace]\nmembers = ["m"]\nexclude = ["vendor"]\n');
    write("m/Cargo.toml", pkg("m", ACME("zq-m")));
    write(".cargo/config.toml", PATCH("in/a"));
    write("in/a/Cargo.toml", pkg("a"));
    // Read with the manifests of the project, not by the rules.
    expect(rulesOf().reasonFor("crates.io", "zq-m")).toBeNull();
    expect(why("zq-m")).toContain("acme");
    write("in/a/Cargo.toml", `${pkg("a")}x = [\n[dependencies]\ny = "1"\n`);
    expect(rulesOf().ecosystemWide("crates.io", dir, false)).toBeNull();
    write("in/a/Cargo.toml", `${pkg("a")}x = [\n[dependencies]\ny = { registry = "acme" }\n`);
    expect(rulesOf().ecosystemWide("crates.io", dir, false)).toContain(at("in", "a", "Cargo.toml"));
  });

  it("more folders than are read withhold the crates of the configuration's folder, and say so", () => {
    write("c/.cargo/config.toml", `[patch.crates-io]\n${Array.from({ length: 1_000 }, (_, i) => `p${i} = { path = "v/p${i}" }\n`).join("")}`);
    const rules = rulesOf([dir, at("c")]);
    expect(rules.ecosystemWide("crates.io", at("c"), false)).toContain("takes crates from more folders than this server reads");
    expect(rules.ecosystemWide("crates.io", dir, false)).toBeNull();
  });
});

describe("a crate `[replace]` takes from a folder (F3)", () => {
  it.each(["a:1.0.0", "a@1.0.0", "https://github.com/rust-lang/crates.io-index#a@1.0.0", "registry+https://github.com/rust-lang/crates.io-index#a:1.0.0"])("%s: the crate is local, and its folder is read", (id) => {
    expect(cargoManifestPrivate(`[replace]\n"${id}" = { path = "vendor/a" }\n`)).toEqual([{ name: "a", registry: "the local path vendor/a", path: "vendor/a" }]);
    write("Cargo.toml", pkg("app", `[dependencies]\na = "1"\n[replace]\n"${id}" = { path = "vendor/a" }\n`));
    write("vendor/a/Cargo.toml", pkg("a", ACME("zq-x")));
    expect(why("zq-x")).toContain("acme");
  });
});
