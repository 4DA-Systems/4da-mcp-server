// SPDX-License-Identifier: Apache-2.0
/**
 * Cargo's configuration files, what the third review of the Cargo side found (review C1 of 2026-12-27).
 *
 * F3 (in 6.7.2 too): a `[patch]` that takes a crate from a folder, written in a configuration file, was not read, and
 * the crate was sent. F4 (Windows; in 6.7.2 too): an optional include named from a drive's current folder was passed
 * over as absent. F6: files that several configurations include were read once for each. F7: the fingerprint of the
 * rules left out why an include was not read. M1: the user's own configuration may include a file elsewhere in the
 * home. What cargo does with each was run with cargo 1.97.0, offline (audit-1227/fix-c3/s/cargo-says.mjs).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

/** Reads of each file by the one reader of rule files. */
const reads = vi.hoisted(() => new Map<string, number>());
vi.mock("../live/text-file.js", async (original) => {
  const actual = await original<typeof import("../live/text-file.js")>();
  return { ...actual, readRuleFile: (file: string, limit?: { bytes: number; words: string }) => (reads.set(file, (reads.get(file) ?? 0) + 1), actual.readRuleFile(file, limit)) };
});
vi.resetModules();
const { cargoConfigFacts, cargoConfigPrivate, cargoIncludeProblem } = await import("../live/private-configs.js");
const { CONFIG_READERS, MAX_CARGO_CONFIGS_BYTES, PrivatePackageRules } = await import("../live/private-packages.js");
const { setPathReachPlatformForTests } = await import("../path-reach.js");

const PRIVATE = `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "sparse+https://cargo.zq-private.invalid/index/"\n`;
const HARMLESS = "[net]\nretry = 3\n";

let top: string;
beforeEach(() => {
  top = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo3-")));
  reads.clear();
});
afterEach(() => {
  setPathReachPlatformForTests(null);
  vi.restoreAllMocks();
  fs.rmSync(top, { recursive: true, force: true });
});
const write = (files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(top, rel)), { recursive: true });
    fs.writeFileSync(path.join(top, rel), text);
  }
};
const project = () => path.join(top, "proj");
const env = (cargoHome = path.join(top, "home", ".cargo"), home = path.join(top, "home")) => ({ HOME: home, USERPROFILE: home, CARGO_HOME: cargoHome });
const rulesOf = (files: Record<string, string>, dirs = [project()], environment = env()) => {
  write({ "proj/Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n', ...files });
  return PrivatePackageRules.read(dirs, environment);
};
const why = (files: Record<string, string>, environment = env()) => rulesOf(files, [project()], environment).ecosystemWide("crates.io", project(), false);

describe("a [patch] in a Cargo configuration (F3)", () => {
  const patched = (text: string) => cargoConfigFacts(text).patched;

  it.each([
    ["inline", '[patch.crates-io]\nzq-x = { path = "../zq-x" }\n'],
    ["a table of its own", '[patch.crates-io.zq-x]\npath = "../zq-x"\n'],
    ["dotted at the root", 'patch.crates-io.zq-x.path = "../zq-x"\n'],
    ["the registry by its URL", '[patch."https://github.com/rust-lang/crates.io-index"]\nzq-x = { path = "../zq-x" }\n'],
    ["another registry than crates-io", '[patch.acme]\nzq-x = { path = "../zq-x" }\n'],
    ["a version beside it", '[patch.crates-io]\nzq-x = { version = "1", path = "../zq-x" }\n'],
    ["a registry beside it, which the folder wins over", '[patch.crates-io]\nzq-x = { registry = "acme", path = "../zq-x" }\n'],
    ["crates-io itself beside it", '[patch.crates-io]\nzq-x = { registry = "crates-io", path = "../zq-x" }\n'],
    ["renamed: the crate is the one `package` names", '[patch.crates-io]\nother = { package = "zq-x", path = "../zq-x" }\n'],
  ])("that takes the crate from a folder, %s: private, with the folder", (_name, text) => {
    expect(patched(text)).toEqual([{ name: "zq-x", registry: "the local path ../zq-x" }]);
  });

  it("from git or another registry, as before; from crates.io, and one that names no place, not at all", () => {
    expect(patched('[patch.crates-io]\nzq-x = { git = "https://git.zq.invalid/x" }\n')).toEqual([{ name: "zq-x", registry: "https://git.zq.invalid/x" }]);
    expect(patched('[patch.crates-io]\nzq-x = { version = "1", registry = "acme" }\n')).toEqual([{ name: "zq-x", registry: 'the "acme" registry' }]);
    expect(patched('[patch.crates-io]\nserde = { version = "1", registry = "crates-io" }\nanyhow = "1"\n')).toEqual([]);
  });

  it("a long folder is cut in the words", () => {
    expect(patched(`[patch.crates-io]\nzq-x = { path = "${"y".repeat(5_000)}" }\n`)[0].registry).toBe(`the local path ${"y".repeat(200)}`);
  });

  it.each<[string, Record<string, string>]>([
    ["in the project's file", { "proj/.cargo/config.toml": '[patch.crates-io]\nzq-x = { path = "../zq-x" }\n' }],
    ["in a file it includes", { "proj/.cargo/config.toml": 'include = ["i.toml"]\n', "proj/.cargo/i.toml": '[patch.crates-io]\nzq-x = { path = "../zq-x" }\n' }],
  ])("%s withholds the crate, and no other", (_name, files) => {
    const rules = rulesOf(files);
    expect(rules.reasonFor("crates.io", "zq_x")).toMatch(/patches it from the local path \.\.\/zq-x, not crates\.io$/);
    expect(rules.reasonFor("crates.io", "serde")).toBeNull();
  });
});

describe("an include named from a drive's current folder (F4)", () => {
  it("is not looked for on Windows, and is an ordinary name elsewhere", () => {
    for (const written of ["C:priv.toml", "c:sub/priv.toml", "C:..\\priv.toml"]) {
      expect(cargoIncludeProblem(written, "win32"), written).toMatch(/by a drive's letter without a folder/);
      expect(cargoIncludeProblem(written, "linux"), written).toBeNull();
    }
    for (const written of ["C:\\zq\\priv.toml", "C:/zq/priv.toml", "priv.toml", "../priv.toml", "\\priv.toml"]) expect(cargoIncludeProblem(written, "win32"), written).toBeNull();
  });

  it("an optional one leaves crates.io not known, where it was passed over as absent", () => {
    setPathReachPlatformForTests("win32");
    expect(why({ "proj/.cargo/config.toml": '[[include]]\npath = "C:priv.toml"\noptional = true\n', "proj/priv.toml": PRIVATE })).toMatch(/names a file by a drive's letter without a folder/);
  });
});

describe("each file read once, and all of them under one bound (F6)", () => {
  /** `levels` nested folders whose configurations each include the same files, kept in the deepest. */
  const nested = (levels: number, texts: string[]) => {
    const files: Record<string, string> = {};
    const deep = Array(levels).fill("a").join("/");
    texts.forEach((text, i) => (files[`proj/${deep}/i${i}.toml`] = text));
    for (let i = 1; i <= levels; i++) files[`proj/${Array(i).fill("a").join("/")}/.cargo/config.toml`] = `include = [${texts.map((_, k) => `"../${"a/".repeat(levels - i)}i${k}.toml"`).join(", ")}]\n`;
    return { files, dirs: Array.from({ length: levels }, (_, i) => path.join(project(), ...Array<string>(i + 1).fill("a"))) };
  };

  it("a file five nested configurations include is read once and parsed once, and applies under each", () => {
    const parsed = vi.spyOn(CONFIG_READERS, "cargoConfig");
    const { files, dirs } = nested(5, [PRIVATE, HARMLESS]);
    const rules = rulesOf(files, [project(), ...dirs]);
    expect([0, 1].map((i) => reads.get(path.join(dirs[4], `i${i}.toml`)))).toEqual([1, 1]);
    expect(parsed).toHaveBeenCalledTimes(5 + 2);
    for (const dir of dirs) expect(rules.ecosystemWide("crates.io", dir, false), dir).toContain("cargo.zq-private.invalid");
    expect(rules.ecosystemWide("crates.io", project(), false)).toBeNull();
  });

  it("two configurations over one file: an include that cannot be read in one does not spoil the other", () => {
    // `x.toml` names `../y.toml`, inside the outer folder and outside the inner one.
    const rules = rulesOf(
      { "proj/.cargo/config.toml": 'include = ["../a/x.toml"]\n', "proj/a/.cargo/config.toml": 'include = ["../x.toml"]\n', "proj/a/x.toml": 'include = ["../y.toml"]\n', "proj/y.toml": HARMLESS },
      [project(), path.join(top, "proj", "a")],
    );
    expect(rules.ecosystemWide("crates.io", project(), false)).toBeNull();
    expect(rules.ecosystemWide("crates.io", path.join(project(), "a"), false)).toMatch(/names a file outside the folder this configuration is for/);
  });

  const comment = (bytes: number) => `# zq\n${"# aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n".repeat(Math.floor(bytes / 64))}`;
  const PART = Math.floor(MAX_CARGO_CONFIGS_BYTES / 4);

  it("past the bound of all of them together a configuration is not read, its folder's crates are withheld, and the reason says so", () => {
    const files: Record<string, string> = {};
    const dirs: string[] = [];
    for (let i = 0; i < 6; i++) {
      files[`proj/p${i}/.cargo/config.toml`] = comment(PART - 1_000);
      dirs.push(path.join(project(), `p${i}`));
    }
    const rules = rulesOf(files, dirs);
    const said = dirs.map((dir) => rules.ecosystemWide("crates.io", dir, false));
    expect(said.slice(0, 4)).toEqual([null, null, null, null]);
    for (const reason of said.slice(4)) expect(reason).toContain("config.toml takes Cargo's configuration files past 6 MB together, the most this server reads of them for one project, so it was not read");
  });

  it("the same of an included file; a file on its own past its own bound still says that one", () => {
    const { files, dirs } = nested(1, Array(6).fill(comment(PART - 1_000)));
    expect(rulesOf(files, dirs).ecosystemWide("crates.io", dirs[0], false)).toMatch(/names a file that takes Cargo's configuration files past 6 MB together/);
    expect(why({ "proj/.cargo/config.toml": comment(5 * 1024 * 1024) })).toContain("is larger than 4 MB");
  });

  it("asked of the files by name: 200 folders do not each merge every table of the configuration above them", () => {
    let asked = 0;
    const sources = new Map(Array.from({ length: 50 }, (_, i) => [`s${i}`, { registry: "https://x.invalid/", replaceWith: null, git: null, copy: false }] as const));
    const walked = new Proxy(sources, { get: (target, key) => (key === Symbol.iterator || key === "entries" || key === "forEach" ? (asked++, Reflect.get(target, key).bind(target)) : typeof Reflect.get(target, key) === "function" ? Reflect.get(target, key).bind(target) : Reflect.get(target, key)) });
    cargoConfigPrivate([{ file: "c", content: "", facts: { ...cargoConfigFacts(""), sources: walked } }], {});
    expect(asked).toBe(0);
  });
});

describe("the fingerprint of the rules (F7)", () => {
  it("an optional include that appears and is not TOML is another set of rules, and one that is still absent is not", () => {
    const files = { "proj/.cargo/config.toml": '[[include]]\npath = "i.toml"\noptional = true\n' };
    const before = rulesOf(files);
    expect(before.stale(env())).toBe(false);
    expect(before.reread(env()).fingerprint()).toBe(before.fingerprint());
    write({ "proj/.cargo/i.toml": '[source.crates-io\nreplace-with = """zq' });
    expect(before.stale(env())).toBe(true);
    const after = before.reread(env());
    expect(after.ecosystemWide("crates.io", project(), false)).toMatch(/names a file that /);
    expect(after.fingerprint()).not.toBe(before.fingerprint());
  });

  it("an include that is not there and not optional, then created with nothing in it: another set of rules, and crates are checked", () => {
    const before = rulesOf({ "proj/.cargo/config.toml": 'include = ["i.toml"]\n' });
    expect(before.ecosystemWide("crates.io", project(), false)).toMatch(/is not there and is not `optional`/);
    write({ "proj/.cargo/i.toml": "" });
    const after = before.reread(env());
    expect(after.ecosystemWide("crates.io", project(), false)).toBeNull();
    expect(after.fingerprint()).not.toBe(before.fingerprint());
  });

  it("a configuration whose text changes is another set of rules, however long it is", () => {
    const text = (last: string) => `${"# zq\n".repeat(20_000)}${last}`;
    const before = rulesOf({ "proj/.cargo/config.toml": text(HARMLESS) });
    write({ "proj/.cargo/config.toml": text("[net]\nretry = 4\n") });
    expect(before.reread(env()).fingerprint()).not.toBe(before.fingerprint());
    expect(before.fingerprint().length).toBeLessThan(2_000);
  });
});

describe("the user's own configuration includes a file elsewhere in the home (M1)", () => {
  const DOTFILES = 'include = ["../dotfiles/work.toml"]\n';

  it("it is followed: what it sets is known, a public outcome and a private one", () => {
    expect(why({ "home/.cargo/config.toml": DOTFILES, "home/dotfiles/work.toml": HARMLESS })).toBeNull();
    write({ "home/dotfiles/work.toml": PRIVATE });
    expect(why({})).toContain("cargo.zq-private.invalid");
  });

  it("with CARGO_HOME outside the home the file may be in either, and nowhere else", () => {
    const elsewhere = env(path.join(top, "tools", "cargo"));
    const from = (include: string) => why({ "tools/cargo/config.toml": `include = ["${include}"]\n`, "home/dotfiles/work.toml": HARMLESS, "tools/work.toml": HARMLESS, "tools/cargo/work.toml": HARMLESS }, elsewhere);
    expect(from("../../home/dotfiles/work.toml")).toBeNull();
    expect(from("work.toml")).toBeNull();
    expect(from("../work.toml")).toMatch(/names a file outside your home folder/);
  });

  it("a project's configuration, and one of a folder above it, keep their own folder", () => {
    expect(why({ "proj/.cargo/config.toml": 'include = ["../../home/dotfiles/work.toml"]\n', "home/dotfiles/work.toml": HARMLESS })).toMatch(/names a file outside the folder this configuration is for/);
  });

  it("CARGO_HOME inside the project's repository may be the repository's: its own folder only", () => {
    const inProject = env(path.join(top, "proj", "sub", ".cargo"));
    const files = { "proj/.git/HEAD": "x\n", "proj/sub/Cargo.toml": "", "proj/sub/.cargo/config.toml": 'include = ["../../../home/dotfiles/work.toml"]\n', "home/dotfiles/work.toml": HARMLESS };
    write({ "proj/Cargo.toml": "", ...files });
    // The server reads the folder that holds it, or another folder of the same repository.
    for (const dir of [project(), path.join(project(), "other")]) {
      expect(PrivatePackageRules.read([dir], inProject).ecosystemWide("crates.io", null, false), dir).toMatch(/names a file outside the folder of this file/);
    }
  });

  it("a project that is the home folder: the configuration in it is the user's own", () => {
    write({ "home/.cargo/config.toml": DOTFILES, "home/dotfiles/work.toml": HARMLESS });
    expect(PrivatePackageRules.read([path.join(top, "home")], env()).ecosystemWide("crates.io", null, false)).toBeNull();
  });

  it("never a file on another machine", () => {
    expect(why({ "home/.cargo/config.toml": 'include = ["//198.51.100.7/zq/work.toml"]\n' })).toMatch(/on another machine, which this server never opens/);
  });
});

describe("include forms where cargo stops: what they name is not known", () => {
  // cargo 1.97: "missing field `path`", "expected a boolean, but found string", and a TOML error at the empty item.
  it.each([
    ["a table with no path", '[[include]]\noptional = true\n[[include]]\npath = "i.toml"\n'],
    ["an inline table with no path", 'include = [{ optional = true }, "i.toml"]\n'],
    ["an `optional` that is no boolean", '[[include]]\npath = "i.toml"\noptional = "yes"\n'],
    ["an item that is no string", 'include = [7, "i.toml"]\n'],
    ["an item that is an empty string", 'include = ["", "i.toml"]\n'],
  ])("%s", (_name, text) => {
    expect(why({ "proj/.cargo/config.toml": text, "proj/.cargo/i.toml": HARMLESS, "proj/.cargo/j.toml": HARMLESS })).toMatch(/in a form this server does not follow/);
  });

  it("an empty item in the list: no TOML", () => {
    expect(why({ "proj/.cargo/config.toml": 'include = ["i.toml", , "j.toml"]\n', "proj/.cargo/i.toml": HARMLESS, "proj/.cargo/j.toml": HARMLESS })).toMatch(/is not TOML \(line 1 has a value that is not one TOML value/);
  });
});
