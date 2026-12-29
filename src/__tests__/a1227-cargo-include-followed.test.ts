// SPDX-License-Identifier: Apache-2.0
/**
 * A Cargo configuration's `include` is followed (the lead's finding L11, 2026-12-27).
 *
 * The cloud review's F11 made any `include` say "crates.io is not known to be used", which is right for a file nobody
 * read and cost a real repository everything: pnpm's own `.cargo/config.toml` ends with
 *
 *     # >>> pnpm-managed cargo sources >>>
 *     [[include]]
 *     path = "../.pnpm/crates/config.toml"
 *     optional = true
 *
 * and a clone holds no such file, so cargo uses crates.io, and every crate of the repository was reported as not
 * checked where 6.7.2 checked them (the matrix of real repositories, setup G08).
 *
 * What cargo does with the key was run with cargo 1.97.0, offline, each file replacing crates.io with a source of its
 * own (scripts/cargo-include of the audit): a list of strings, a list of tables or the two mixed; a plain string is
 * refused; paths are relative to the folder of the file that names them and must end in `.toml`; a file that is not
 * there stops cargo unless it is `optional`; files that name each other stop it; the file's own value wins, then the
 * LAST file it lists, each before the files it names in turn.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cargoConfigFacts, CARGO_INCLUDE_NOT_FOLLOWED } from "../live/private-configs.js";
import { PrivatePackageRules } from "../live/private-packages.js";

const PRIVATE = `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "sparse+https://cargo.zq-private.example/index/"\n`;
const OTHER = `[source.crates-io]\nreplace-with = "zqb"\n[source.zqb]\nregistry = "sparse+https://cargo.zq-other.example/index/"\n`;
const MIRROR = `[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://rsproxy.cn/index/"\n`;
const PNPM = `[alias]\ncodecov = "llvm-cov nextest"\n\n# >>> pnpm-managed cargo sources >>>\n[[include]]\npath = "../.pnpm/crates/config.toml"\noptional = true\n# <<< pnpm-managed cargo sources <<<\n`;

let top: string;
beforeEach(() => {
  top = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-include-"));
});
afterEach(() => fs.rmSync(top, { recursive: true, force: true }));

const write = (files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    const file = path.join(top, rel);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  }
};
const project = () => path.join(top, "proj");
const rulesOf = (files: Record<string, string>) => {
  write({ "proj/Cargo.toml": `[package]\nname = "app"\nversion = "0.1.0"\n`, ...files });
  return PrivatePackageRules.read([project()], { HOME: path.join(top, "home"), USERPROFILE: path.join(top, "home"), CARGO_HOME: path.join(top, "home", ".cargo") });
};
/** Why every crate of the project is withheld, or null when crates.io is what cargo uses. */
const why = (files: Record<string, string>) => rulesOf(files).ecosystemWide("crates.io", project(), false);

describe("an include whose files are read: crates.io is known to be used, or known not to be", () => {
  it.each<[string, Record<string, string>]>([
    ["pnpm's own configuration, the file a clone does not hold", { "proj/.cargo/config.toml": PNPM }],
    ["the same with the file there, setting no source", { "proj/.cargo/config.toml": PNPM, "proj/.pnpm/crates/config.toml": `[net]\nretry = 3\n` }],
    ["an included file that replaces crates.io with a public mirror", { "proj/.cargo/config.toml": `include = ["extra.toml"]\n`, "proj/.cargo/extra.toml": MIRROR }],
    ["an empty list", { "proj/.cargo/config.toml": `include = []\n` }],
    ["a file that names an optional one in turn, which is not there", { "proj/.cargo/config.toml": `include = ["a.toml"]\n`, "proj/.cargo/a.toml": `include = [{ path = "b.toml", optional = true }]\n` }],
    ["two files, the LAST of which sets the public mirror", { "proj/.cargo/config.toml": `include = ["priv.toml", "pub.toml"]\n`, "proj/.cargo/priv.toml": PRIVATE, "proj/.cargo/pub.toml": MIRROR }],
    ["the file's own value, a public mirror, over what it includes", { "proj/.cargo/config.toml": `include = ["priv.toml"]\n${MIRROR}`, "proj/.cargo/priv.toml": PRIVATE }],
    ["an included file's own value over the one it names in turn", { "proj/.cargo/config.toml": `include = ["a.toml"]\n`, "proj/.cargo/a.toml": `include = ["../extra/b.toml"]\n${MIRROR}`, "proj/extra/b.toml": PRIVATE }],
  ])("%s: crates are checked", (_name, files) => {
    expect(why(files)).toBeNull();
  });

  it.each<[string, Record<string, string>, string]>([
    ["an included file that replaces crates.io with a private registry", { "proj/.cargo/config.toml": `include = ["extra.toml"]\n`, "proj/.cargo/extra.toml": PRIVATE }, "cargo.zq-private.example"],
    ["pnpm's shape, the file there and replacing crates.io", { "proj/.cargo/config.toml": PNPM, "proj/.pnpm/crates/config.toml": PRIVATE }, "cargo.zq-private.example"],
    ["a table inline, and a list of the two kinds", { "proj/.cargo/config.toml": `include = ["a.toml", { path = "b.toml", optional = true }]\n`, "proj/.cargo/a.toml": `[net]\nretry = 3\n`, "proj/.cargo/b.toml": PRIVATE }, "cargo.zq-private.example"],
    ["two files, the LAST of which sets the private registry", { "proj/.cargo/config.toml": `include = ["pub.toml", "priv.toml"]\n`, "proj/.cargo/priv.toml": PRIVATE, "proj/.cargo/pub.toml": MIRROR }, "cargo.zq-private.example"],
    ["two private files: the last one's registry is named", { "proj/.cargo/config.toml": `include = ["a.toml", "b.toml"]\n`, "proj/.cargo/a.toml": PRIVATE, "proj/.cargo/b.toml": OTHER }, "cargo.zq-other.example"],
    ["the file's own private registry over a mirror it includes", { "proj/.cargo/config.toml": `include = ["pub.toml"]\n${PRIVATE}`, "proj/.cargo/pub.toml": MIRROR }, "cargo.zq-private.example"],
    ["a file two steps away", { "proj/.cargo/config.toml": `include = ["a.toml"]\n`, "proj/.cargo/a.toml": `include = ["../extra/b.toml"]\n`, "proj/extra/b.toml": PRIVATE }, "cargo.zq-private.example"],
    ["a file of the user's own configuration, beside it", { "home/.cargo/config.toml": `include = ["corp.toml"]\n`, "home/.cargo/corp.toml": PRIVATE }, "cargo.zq-private.example"],
  ])("%s: every crate is withheld, and the registry is named", (_name, files, host) => {
    const reason = why(files);
    expect(reason).toContain(host);
    expect(reason).not.toContain("this server does not read");
  });
});

describe("an include that is not followed leaves crates.io not known, with why", () => {
  it.each<[string, Record<string, string>, RegExp]>([
    ["a file that is not there and is not optional (cargo stops)", { "proj/.cargo/config.toml": `include = ["nope.toml"]\n` }, /names a file that is not there and is not `optional`/],
    ["the same as a table", { "proj/.cargo/config.toml": `[[include]]\npath = "nope.toml"\noptional = false\n` }, /names a file that is not there and is not `optional`/],
    ["a file outside the project", { "proj/.cargo/config.toml": `include = ["../../outside.toml"]\n`, "outside.toml": `[net]\nretry = 3\n` }, /names a file outside the folder this configuration is for/],
    ["an absolute path outside it", { "proj/.cargo/config.toml": `include = ["/zq/elsewhere/x.toml"]\n` }, /names a file outside the folder this configuration is for/],
    ["a file on another machine", { "proj/.cargo/config.toml": `include = ['\\\\198.51.100.7\\share\\x.toml']\n` }, /on another machine, which this server never opens/],
    ["the same with slashes", { "proj/.cargo/config.toml": `include = ["//198.51.100.7/share/x.toml"]\n` }, /on another machine, which this server never opens/],
    ["a name that does not end in .toml (cargo stops)", { "proj/.cargo/config.toml": `include = ["extra.txt"]\n`, "proj/.cargo/extra.txt": `[net]\nretry = 3\n` }, /does not end in `\.toml`/],
    ["a plain string (cargo stops)", { "proj/.cargo/config.toml": `include = "extra.toml"\n`, "proj/.cargo/extra.toml": `[net]\nretry = 3\n` }, /in a form this server does not follow/],
    ["another spelling of the key", { "proj/.cargo/config.toml": `Include = ["extra.toml"]\n`, "proj/.cargo/extra.toml": `[net]\nretry = 3\n` }, /in a form this server does not follow/],
    ["files that name each other (cargo stops)", { "proj/.cargo/config.toml": `include = ["a.toml"]\n`, "proj/.cargo/a.toml": `include = ["config.toml"]\n` }, /name each other/],
    ["a file that is no TOML", { "proj/.cargo/config.toml": `include = ["a.toml"]\n`, "proj/.cargo/a.toml": `[registries]\ncorp = { index = """never\nclosed\n` }, /names a file that /],
    ["a file of the user's configuration outside the home folder", { "home/.cargo/config.toml": `include = ["../../corp.toml"]\n`, "corp.toml": `[net]\nretry = 3\n` }, /names a file outside your home folder/],
  ])("%s", (_name, files, said) => {
    const reason = why(files);
    expect(reason).toMatch(said);
    expect(reason).toContain("so what they set is not known and crates.io is not known to be used");
  });

  it("more files than are read", () => {
    const files: Record<string, string> = { "proj/.cargo/config.toml": `include = ["f0.toml"]\n` };
    for (let i = 0; i < 9; i++) files[`proj/.cargo/f${i}.toml`] = `include = ["f${i + 1}.toml"]\n`;
    files["proj/.cargo/f9.toml"] = `[net]\nretry = 3\n`;
    expect(why(files)).toMatch(/name more than 8 files/);
    // Eight are read.
    const eight: Record<string, string> = { "proj/.cargo/config.toml": `include = ["f0.toml"]\n` };
    for (let i = 0; i < 7; i++) eight[`proj/.cargo/f${i}.toml`] = `include = ["f${i + 1}.toml"]\n`;
    eight["proj/.cargo/f7.toml"] = PRIVATE;
    fs.rmSync(path.join(top, "proj"), { recursive: true, force: true });
    expect(why(eight)).toContain("cargo.zq-private.example");
  });

  it("a private registry a file names still decides beside an include that is not followed", () => {
    const reason = why({ "proj/.cargo/config.toml": `include = ["nope.toml"]\n${PRIVATE}` });
    expect(reason).toContain("cargo.zq-private.example");
  });

  it("a public mirror beside an include that is not followed is not known to be where cargo ends", () => {
    expect(why({ "proj/.cargo/config.toml": `include = ["nope.toml"]\n${MIRROR}` })).toMatch(/is not there and is not `optional`/);
  });
});

describe("the included files are files of the rules", () => {
  it("an optional file that appears is a change of the rules, and so is a change to one that was read", () => {
    const rules = rulesOf({ "proj/.cargo/config.toml": PNPM });
    expect(rules.ecosystemWide("crates.io", project(), false)).toBeNull();
    expect(rules.stale()).toBe(false);
    write({ "proj/.pnpm/crates/config.toml": PRIVATE });
    expect(rules.stale()).toBe(true);
    const again = PrivatePackageRules.read([project()], { HOME: path.join(top, "home"), USERPROFILE: path.join(top, "home"), CARGO_HOME: path.join(top, "home", ".cargo") });
    expect(again.ecosystemWide("crates.io", project(), false)).toContain("cargo.zq-private.example");
    expect(again.stale()).toBe(false);
    // A second later, so that the file's time moves on every file system.
    const file = path.join(top, "proj/.pnpm/crates/config.toml");
    fs.writeFileSync(file, `[net]\nretry = 3\n`);
    fs.utimesSync(file, new Date(Date.now() + 5000), new Date(Date.now() + 5000));
    expect(again.stale()).toBe(true);
  });

  it("the reader of one file alone still fails closed: only a caller that read every file takes the reason off", () => {
    const facts = cargoConfigFacts(PNPM);
    expect(facts.includes).toEqual([{ path: "../.pnpm/crates/config.toml", optional: true }]);
    expect(facts.includesNotRead).toBe(CARGO_INCLUDE_NOT_FOLLOWED);
    expect(cargoConfigFacts(`[net]\nretry = 3\n`).includesNotRead).toBeUndefined();
  });
});

describe("an included file that is edited in place", () => {
  it("is read again, also when the edit keeps its size and its time of writing (a restore, a tool that sets the time back)", () => {
    const extra = path.join(project(), ".cargo", "extra.toml");
    const put = (text: string) => {
      write({ "proj/.cargo/extra.toml": text.padEnd(200, "#") });
      fs.utimesSync(extra, 1_700_000_000, 1_700_000_000);
    };
    put(MIRROR);
    const rules = rulesOf({ "proj/.cargo/config.toml": 'include = ["extra.toml"]\n' });
    expect(rules.stale()).toBe(false);
    put(PRIVATE);
    expect(rules.stale()).toBe(true);
  });
});
