// SPDX-License-Identifier: Apache-2.0
/**
 * What cargo takes from a folder beside the project, and no more (reviews G3 and G4 of 2026-12-28).
 *
 * G4: a project patched one crate of a vendored workspace, and the crate's dev-dependencies and workspace siblings were
 * withheld, public crates that 6.7.2 looks up and that cargo would take from crates.io. G3 (in 6.7.2 too): a `paths`
 * override may name a folder above the crate, and the private crate its manifest names was sent. Every row was run with
 * cargo 1.97, offline.
 *
 * One rule is not cargo's: a crate that a manifest says comes from another registry, or from git on a host of its own, is
 * private by that file's own words, also where cargo does not need the crate (a dev-dependency of the taken one) or the
 * file (the other members of its workspace), and stays withheld. Every other name of those is looked up.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { manifestPrivateSources, MAX_CARGO_CONFIGS_BYTES, PrivatePackageRules } from "../live/private-packages.js";
import { RULES_READING } from "../live/text-file.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let base: string;
let dir: string;
beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo6-")));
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
const lay = (files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) write(rel, text);
};
const pkg = (name: string, rest = "") => `[package]\nname = "${name}"\nversion = "1.0.0"\n${rest}`;
const ZQ = 'zq-x = { version = "1", registry = "acme" }\n';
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
const rulesOf = (dirs = [dir]) => PrivatePackageRules.read(dirs, { HOME: path.join(base, "home"), USERPROFILE: path.join(base, "home") });
const PUBLIC = "registry+https://github.com/rust-lang/crates.io-index";
const locked = (name: string, source: string | null = PUBLIC) => `\n[[package]]\nname = "${name}"\nversion = "1.0.0"\n${source ? `source = "${source}"\n` : ""}`;

/** The ways to have cargo take crate `a` from `folder`: the configuration, and what the project's manifest says. */
const WAYS = {
  "a configuration's [patch]": (folder: string) => ({ ".cargo/config.toml": `[patch.crates-io]\na = { path = "${folder}" }\n`, "Cargo.toml": pkg("app", '[dependencies]\na = "1"\n') }),
  "[patch] in Cargo.toml": (folder: string) => ({ "Cargo.toml": pkg("app", `[workspace]\n[dependencies]\na = "1"\n[patch.crates-io]\na = { path = "${folder}" }\n`) }),
  "[replace]": (folder: string) => ({ "Cargo.toml": pkg("app", `[dependencies]\na = "1"\n[replace]\n"a:1.0.0" = { path = "${folder}" }\n`) }),
  "`paths`": (folder: string) => ({ ".cargo/config.toml": `paths = ["${folder}"]\n`, "Cargo.toml": pkg("app", '[dependencies]\na = "1"\n') }),
  "a path dependency of a project with no workspace": (folder: string) => ({ "Cargo.toml": pkg("app", `[dependencies]\na = { path = "${folder}" }\n`) }),
  "a path dependency the workspace excludes": (folder: string) => ({ "Cargo.toml": pkg("app", `[workspace]\nexclude = ["vendor"]\n[dependencies]\na = { path = "${folder}" }\n`) }),
};
const ways = Object.entries(WAYS);

describe.each(ways)("%s", (_way, project) => {
  it.each([
    ["dependencies", true],
    ["build-dependencies", true],
    ['target."cfg(unix)".dependencies', true],
    ["dev-dependencies", false],
    ["dev_dependencies", false],
    ['target."cfg(unix)".dev-dependencies', false],
  ])("[%s] of the crate: taken %s", (table, taken) => {
    lay({ ...project("vendor/a"), "vendor/a/Cargo.toml": pkg("a", `[${table}]\nsib = { version = "1", path = "../sib" }\nhub = { git = "https://github.com/x/hub" }\nzq-git = { git = "https://git.invalid/x" }\n${ZQ}`) });
    const live = started();
    for (const name of ["sib", "hub"]) expect(live.lookupPrivateReason("crates.io", name) !== null, name).toBe(taken);
    for (const name of ["zq-x", "zq-git"]) expect(live.lookupPrivateReason("crates.io", name), name).not.toBeNull();
  });

  it("the members of its own workspace: all of one it depends on by a path; of the others what they say is private", () => {
    lay({
      ...project("vendor/w/a"),
      "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a", "m", "beside", "dev"]\n[workspace.dependencies]\nother = { path = "other" }\nzq-other = { registry = "acme", version = "1" }\nzq-shared = { registry = "acme", version = "1", package = "zq-real" }\ndevshared = { path = "devshared" }\nn = { path = "n" }\n[patch.crates-io]\npatched = { path = "patched" }\n`,
      "vendor/w/a/Cargo.toml": pkg("a", '[dependencies]\nm = { path = "../m" }\nzq-shared.workspace = true\nn = { workspace = true }\n[dev-dependencies]\ndev = { path = "../dev", version = "1" }\ndevshared.workspace = true\n'),
      "vendor/w/m/Cargo.toml": pkg("m", `[dependencies]\n${ZQ}[dev-dependencies]\nmdev = { path = "../mdev" }\n`),
      "vendor/w/n/Cargo.toml": pkg("n", '[dependencies]\nzq-n = { registry = "acme", version = "1" }\nnn = { path = "../nn" }\n'),
      "vendor/w/beside/Cargo.toml": pkg("beside", '[dependencies]\nzq-beside = { registry = "acme", version = "1" }\n'),
      "vendor/w/dev/Cargo.toml": pkg("dev", '[dependencies]\nzq-dev = { registry = "acme", version = "1" }\n'),
    });
    const live = started();
    const withheld = (names: string[]) => names.filter((name) => live.lookupPrivateReason("crates.io", name) !== null);
    const taken = ["zq-x", "m", "zq-shared", "zq-real", "n", "zq-n", "nn", "zq-other", "zq-beside", "zq-dev"];
    expect(withheld(taken)).toEqual(taken);
    expect(withheld(["beside", "dev", "mdev", "other", "devshared", "patched"])).toEqual([]);
    expect(live.lookupPrivateReason("crates.io", "zq-beside")).toBe(`${at("vendor", "w", "beside", "Cargo.toml")} installs it from the "acme" registry, not the public registry`);
  });

  it("a sibling cargo does not take: a crate it has by a path, from a public code host or from crates.io, and its own name, are looked up", () => {
    lay({
      ...project("vendor/w/a"),
      "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "c/*"]\n[patch.crates-io]\nzq-patched = { git = "https://git.invalid/x" }\n',
      "vendor/w/a/Cargo.toml": pkg("a", '[dev-dependencies]\nout = { path = "../../out" }\n'),
      "vendor/w/c/sib/Cargo.toml": pkg("sib", `[dependencies]\nbeside = { path = "../beside", version = "1" }\nhub = { git = "https://github.com/x/hub" }\nplain = "1"\n[dev-dependencies]\n${ZQ}`),
      "vendor/w/c/beside/Cargo.toml": pkg("beside"),
      "vendor/out/Cargo.toml": pkg("out", '[dependencies]\nzq-out = { registry = "acme", version = "1" }\nfar = { path = "../far" }\n'),
      "vendor/far/Cargo.toml": pkg("far", '[dependencies]\nzq-far = { git = "ssh://git@git.invalid/x" }\n'),
    });
    const live = started();
    // Below a `paths` override cargo looks for crates in every folder a path names, so what `out` takes counts whole there.
    for (const name of ["sib", "beside", "hub", "plain", "out"]) expect(live.lookupPrivateReason("crates.io", name), name).toBeNull();
    expect(live.lookupPrivateReason("crates.io", "far") !== null).toBe(_way === "`paths`");
    for (const [name, file] of [["zq-x", "w/c/sib"], ["zq-patched", "w"], ["zq-out", "out"], ["zq-far", "far"]]) expect(live.lookupPrivateReason("crates.io", name), name).toContain(at("vendor", ...file.split("/"), "Cargo.toml"));
  });

  it("a sibling that cannot be parsed withholds the crates only where its text names a private source", () => {
    lay({ ...project("vendor/w/a"), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "bad"]\n', "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/bad/Cargo.toml": `${pkg("bad")}x = [\n[dependencies]\ny = "1"\n` });
    expect(why("serde")).toBeNull();
    write("vendor/w/bad/Cargo.toml", `${pkg("bad")}x = [\n[dependencies]\ny = { registry = "acme" }\n`);
    expect(why("serde")).toContain("bad");
  });

  it("in a project with a Cargo.lock too (review G4's own layout)", () => {
    lay({
      ...project("vendor/w/a"),
      "Cargo.lock": `version = 4\n${locked("app", null)}${locked("bytes")}${locked("a", null)}`,
      "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "a-util", "a-stream"]\n',
      "vendor/w/a/Cargo.toml": pkg("a", '[dependencies]\nbytes = "1"\n[dev-dependencies]\na-test = "0.4"\na-util = { version = "0.7", path = "../a-util" }\na-stream = { version = "0.1", path = "../a-stream" }\n'),
      "vendor/w/a-util/Cargo.toml": pkg("a-util"),
      "vendor/w/a-stream/Cargo.toml": pkg("a-stream"),
    });
    const live = started();
    for (const name of ["a-util", "a-stream", "a-test", "bytes"]) expect(live.lookupPrivateReason("crates.io", name), name).toBeNull();
    expect(live.lookupPrivateReason("crates.io", "a")).not.toBeNull();
  });
});

describe("a path dependency below the workspace's root is a member, and its dev-dependencies are taken", () => {
  const DEV = pkg("a", '[dev-dependencies]\nzq-x = { path = "../x" }\n');
  it.each<[string, Record<string, string>]>([
    ["of the root package", { "Cargo.toml": pkg("app", '[workspace]\n[dependencies]\na = { path = "vendor/a" }\n') }],
    ["of a member", { "Cargo.toml": '[workspace]\nmembers = ["m"]\n', "m/Cargo.toml": pkg("m", '[dependencies]\na = { path = "../vendor/a" }\n') }],
    ["inherited from the root's table", { "Cargo.toml": pkg("app", '[workspace]\n[workspace.dependencies]\na = { path = "vendor/a" }\n[dependencies]\na.workspace = true\n') }],
    ["patched as well, in the same manifest", { "Cargo.toml": pkg("app", '[workspace]\n[patch.crates-io]\na = { path = "vendor/a" }\n[dependencies]\na = { path = "vendor/a" }\n') }],
  ])("%s", (_what, files) => {
    lay({ ...files, "vendor/a/Cargo.toml": DEV });
    expect(why("zq-x")).toContain("../x");
  });

  it("asked in the member, whose root is above it", () => {
    lay({ "Cargo.toml": '[workspace]\nmembers = ["m"]\n', "m/Cargo.toml": pkg("m", '[dependencies]\na = { path = "../vendor/a" }\n'), "vendor/a/Cargo.toml": DEV, "m/Cargo.lock": "version = 4\n" });
    expect(why("zq-x")).toContain("../x");
  });
});

describe.each([["members", "[workspace]\n"], ["no members", ""]])("crates taken by a path that are %s", (_what, workspace) => {
  it("each is read once, by two links to it too, and two that take each other end", () => {
    lay({
      "Cargo.toml": pkg("app", `${workspace}[dependencies]\nx = { path = "j/c" }\ny = { path = "k/c" }\na = { path = "vendor/a" }\n`),
      "m/c/Cargo.toml": pkg("c", '[dependencies]\nzq-c = { version = "1", registry = "acme" }\n'),
      "vendor/a/Cargo.toml": pkg("a", `[dependencies]\nb = { path = "../b" }\n${ZQ}`),
      "vendor/b/Cargo.toml": pkg("b", '[dependencies]\na = { path = "../a" }\n'),
    });
    for (const l of ["j", "k"]) fs.symlinkSync(at("m"), at(l), "junction");
    const names = manifestPrivateSources(dir, "crates.io").map((entry) => entry.name);
    expect(names.filter((name) => name.startsWith("zq-")).sort()).toEqual(["zq-c", "zq-x"]);
  });
});

describe("a `paths` override above the crate (G3)", () => {
  const TAKES = pkg("a", `[dependencies]\n${ZQ}`);
  const given = (folder = "vendor") => lay({ ".cargo/config.toml": `paths = ["${folder}"]\n`, "Cargo.toml": pkg("app", '[workspace]\nexclude = ["vendor", ".h"]\n[dependencies]\na = "1"\n') });

  it.each([
    ["vendor/a", true],
    ["vendor/x/y/z/a", true],
    ["vendor/target/a", true],
    ["vendor/node_modules/a", true],
    ["vendor/p/tests/a", true],
    ["vendor/p/target/a", false],
    ["vendor/.hid/a", false],
    ["vendor/sub/in/a", false],
  ])("the crate in %s: taken %s", (folder, taken) => {
    given();
    lay({ "vendor/p/Cargo.toml": pkg("p"), "vendor/sub/.git/HEAD": "x\n", [`${folder}/Cargo.toml`]: TAKES });
    expect(rulesOf().reasonFor("crates.io", "zq-x") !== null).toBe(taken);
  });

  it("the folder it names may start with a dot or hold a `.git`, and a link below it is not followed", () => {
    given(".h");
    lay({ ".h/.git/HEAD": "x\n", ".h/a/Cargo.toml": TAKES });
    expect(rulesOf().reasonFor("crates.io", "zq-x")).toContain("acme");
    given();
    lay({ "real/b/Cargo.toml": pkg("b", '[dependencies]\nzq-b = { registry = "acme", version = "1" }\n'), "vendor/p/Cargo.toml": pkg("p") });
    fs.symlinkSync(at("real"), at("vendor", "l"), "junction");
    expect(rulesOf().reasonFor("crates.io", "zq-b")).toBeNull();
  });

  it("a sibling added to the workspace of a patched crate while the server runs is read at the next call", async () => {
    lay({ ...WAYS["a configuration's [patch]"]("vendor/w/a"), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["*"]\n', "vendor/w/a/Cargo.toml": pkg("a") });
    const live = started();
    expect(live.lookupPrivateReason("crates.io", "zq-x")).toBeNull();
    write("vendor/w/b/Cargo.toml", pkg("b", `[dependencies]\n${ZQ}`));
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("crates.io", "zq-x")).toContain("acme");
  });

  it("a crate added below it while the server runs is read at the next call", async () => {
    given();
    lay({ "vendor/x/p/Cargo.toml": pkg("p") });
    const live = started();
    expect(live.lookupPrivateReason("crates.io", "zq-x")).toBeNull();
    write("vendor/x/a/Cargo.toml", TAKES);
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("crates.io", "zq-x")).toContain("acme");
  });

  it("more folders than are read withhold the crates, with the reason", () => {
    given();
    for (let i = 0; i < 60; i++) for (let k = 0; k < 60; k++) fs.mkdirSync(at("vendor", `d${i}`, `e${k}`), { recursive: true });
    expect(rulesOf().ecosystemWide("crates.io", dir, false)).toContain("takes crates from more folders than this server reads");
  });
});

describe("what is said, and what the Cargo.lock decides, of such a crate", () => {
  const PATCH = '[patch.crates-io]\na = { path = "vendor/a" }\n';
  const SIBLING = pkg("a", '[dependencies]\nsib = { version = "1", path = "../sib" }\n');

  it("a manifest that could not be read withholds every crate, with the file (review RF1, K5)", () => {
    lay({ "Cargo.toml": pkg("app"), ".cargo/config.toml": PATCH, "vendor/a/Cargo.toml": `${pkg("a", `[dependencies]\n${ZQ}`)}[package.metadata]\nx = "${"a".repeat(300_000)}"\n` });
    expect(rulesOf().ecosystemWide("crates.io", dir, false)).toContain(at("vendor", "a", "Cargo.toml"));
  });

  it.each(["\n", "\r\n"])("a crate the lock takes from crates.io is looked up, its lines ending in %j (K8)", (end) => {
    lay({ ".cargo/config.toml": PATCH, "vendor/a/Cargo.toml": SIBLING });
    expect(rulesOf().reasonFor("crates.io", "sib")).not.toBeNull();
    write("Cargo.lock", `version = 4\n${locked("sib")}`.replaceAll("\n", end));
    expect(rulesOf().reasonFor("crates.io", "sib")).toBeNull();
  });

  it("each lock takes its own size of what is read of them, and no settings file's (K1)", () => {
    lay({ ".cargo/config.toml": PATCH, "vendor/a/Cargo.toml": SIBLING, "Cargo.lock": `version = 4\n${locked("other")}`, "q/Cargo.lock": `version = 4\n${locked("sib")}` });
    expect(rulesOf([dir, at("q")]).reasonFor("crates.io", "sib")).toBeNull();
    // Past the bound of all of them a lock is not read, and the crate stays withheld.
    write("Cargo.lock", `version = 4\n${locked("other")}#`.padEnd(MAX_CARGO_CONFIGS_BYTES - 20, "x"));
    expect(rulesOf([dir, at("q")]).reasonFor("crates.io", "sib")).not.toBeNull();
  });

  it("the lock is read though the settings files' own bound is smaller than it", () => {
    lay({ ".cargo/config.toml": PATCH, "vendor/a/Cargo.toml": SIBLING, "Cargo.lock": `version = 4\n${locked("sib")}#${"x".repeat(200 * 1024)}\n` });
    const before = { ...RULES_READING };
    try {
      // Room for every settings file here and any of the machine's own (/etc/pip.conf), and far less than the lock.
      Object.assign(RULES_READING, { bytes: 16 * 1024, floor: 0 });
      expect(rulesOf().reasonFor("crates.io", "a")).not.toBeNull();
      expect(rulesOf().reasonFor("crates.io", "sib")).toBeNull();
    } finally {
      Object.assign(RULES_READING, before);
    }
  });
});
