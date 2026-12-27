// SPDX-License-Identifier: Apache-2.0
/**
 * Which crate names are the project's own, and what an answer says of one (reviews E5, E6, E7 and M1 of 2026-12-27; each
 * name was sent by 6.7.2 too).
 *
 * E7: a crate's own name was read line by line, and five spellings cargo takes gave none. E6: cargo merges the `[patch]`
 * tables of its configuration files, and each file was judged alone. M1: a patch the lockfile records as not used was no
 * name at all. E5: a crate folder of the repository was said to be what the project installs, which cargo did in none of
 * four layouts. What cargo does was run with cargo 1.97, offline.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_CONFIG_NESTING } from "../live/config-limits.js";
import { LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { cargoConfigFacts, patchesOverFiles } from "../live/private-configs.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { cargoPackageName, lockEntryReason, manifestPrivateSources, NOT_REGISTRY_MARK, PrivatePackageRules } from "../live/private-packages.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo4-names-")));
  write(".git/HEAD", "x\n");
  resetPrivateGuard();
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));
const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
};
const at = (...rel: string[]) => path.join(dir, ...rel);
const pkg = (name: string, rest = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\n${rest}`;
const walk: ProjectWalk = () => {
  const tree = scanProjectTree(dir);
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};
/** Why the server does not look a crate up, in the project as it is written. */
const why = (name: string) => {
  const live = new LiveIntelligence(null);
  expect(live.readProject(dir, walk)).toBe(true);
  return live.lookupPrivateReason("crates.io", name);
};

/** Each a Cargo.toml whose crate cargo 1.97 calls `zq-y` (`cargo metadata --offline`), null where it stops. */
const SPELLINGS: Array<[string, string, string | null]> = [
  ["a table and a key", '[package]\nname = "zq-y"\n', "zq-y"],
  ["a dotted key at the top", 'package.name = "zq-y"\npackage.version = "0.1.0"\n', "zq-y"],
  ["an inline table", 'package = { version = "0.1.0", name = "zq-y" }\n', "zq-y"],
  ["the old name of the table", '[project]\nname = "zq-y"\n', "zq-y"],
  ["the old name, dotted", 'project.name = "zq-y"\n', "zq-y"],
  ["both tables: the new one's", '[project]\nname = "zq-z"\n[package]\nname = "zq-y"\n', "zq-y"],
  ["quoted, with a literal string", "[\"package\"]\n\"name\" = 'zq-y'\n", "zq-y"],
  ["an escape in the keys", '["pack\\u0061ge"]\n"n\\u0061me" = "zq-y"\n', "zq-y"],
  ["an escape in the name", '[package]\nname = "zq\\u002dy"\n', "zq-y"],
  ["a longer escape", '[package]\nname = "zq\\U0000002dy"\n', "zq-y"],
  ["a multi-line string", '[package]\nname = """zq-y"""\n', "zq-y"],
  ["one that starts on the next line", '[package]\nname = """\nzq-y"""\n', "zq-y"],
  ["a literal one that starts on the next line", "[package]\r\nname = '''\r\nzq-y'''\r\n", "zq-y"],
  ["one with an escape", '[package]\nname = """zq\\u002dy"""\n', "zq-y"],
  ["one whose line goes on", '[package]\nname = """zq-\\\n   y"""\n', "zq-y"],
  ["one whose lines go on over an empty one", '[package]\nname = """\\\n  zq\\\n\n  -y\\\n  """\n', "zq-y"],
  ["another case of the table: no package to cargo", '[Package]\nname = "zq-y"\n', null],
  ["a name in another table", '[package.metadata]\nname = "zq-y"\n[[bin]]\nname = "zq-b"\n', null],
];

describe("a crate's own name, in every spelling cargo takes (E7)", () => {
  it.each(SPELLINGS)("%s", (_what, text, name) => {
    expect(cargoPackageName(tomlPaths(text).paths)).toBe(name);
  });

  it("is withheld when asked about, in a crate folder nothing takes", () => {
    write("Cargo.toml", pkg("app", '[workspace]\nexclude = ["tools"]\n'));
    write("tools/y/Cargo.toml", 'package = { name = "zq-y", version = "0.1.0" }\n');
    expect(why("zq-y")).toContain("tools");
  });
});

describe("a crate folder this repository holds (E5)", () => {
  const SAID = (file: string) => `${file}: this repository holds a crate of that name, which is not a registry release, so the name was not sent; cargo may still take one from crates.io where a manifest requires it without a \`path\`, and a Cargo.lock that holds the crate says which it is`;

  it("the answer says that it is there, not that anything installs it", () => {
    write("Cargo.toml", pkg("app", '[workspace]\nexclude = ["third_party"]\n[dependencies]\nzq-x = "1"\n'));
    write("third_party/zq-x/Cargo.toml", pkg("zq-x"));
    expect(why("zq-x")).toBe(SAID(at("third_party", "zq-x", "Cargo.toml")));
    expect(SAID("f")).toContain(NOT_REGISTRY_MARK); // What makes the answer and the ledger say "not a registry release".
  });

  it("so for a workspace member; a path dependency is installed from its folder, and said so", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["m"]\n`);
    write("m/Cargo.toml", pkg("zq-m", '[dependencies]\nzq-p = { path = "../p" }\n'));
    const reasons = Object.fromEntries(manifestPrivateSources(dir, "crates.io").map((p) => [p.name, lockEntryReason(p)]));
    expect(reasons["zq-m"]).toBe(SAID(at("m", "Cargo.toml")));
    expect(reasons["zq-p"]).toBe(`${at("m", "Cargo.toml")} installs it from the local path ../p: not a registry release, so it was not looked up`);
  });

  it("a Cargo.lock that takes the name from crates.io decides: it is looked up", () => {
    write("Cargo.toml", pkg("app", '[workspace]\nexclude = ["third_party"]\n[dependencies]\nzq-x = "1"\n'));
    write("Cargo.lock", 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "zq-x",\n]\n\n[[package]]\nname = "zq-x"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n');
    write("third_party/zq-x/Cargo.toml", pkg("zq-x"));
    expect(why("zq-x")).toBeNull();
  });
});

describe("one [patch] entry split over two configuration files (E6)", () => {
  const facts = (...texts: string[]) => texts.map((text, i) => ({ file: `f${i}`, facts: cargoConfigFacts(text) }));
  const PLACE = '[patch.crates-io.foo]\npath = "../ext/zq-y"\n';
  const NAME = '[patch.crates-io.foo]\npackage = "zq-y"\n';

  it("the package one names and the place the other gives, whichever is nearer", () => {
    expect(patchesOverFiles(facts(PLACE, NAME))).toEqual([{ name: "zq-y", registry: "the local path ../ext/zq-y", file: "f0" }]);
    expect(patchesOverFiles(facts(NAME, PLACE))).toEqual([{ name: "zq-y", registry: "the local path ../ext/zq-y", file: "f1" }]);
    expect(patchesOverFiles(facts('patch.crates-io = { foo = { git = "https://git.invalid/x" } }\n', NAME)).map((p) => p.name)).toEqual(["zq-y"]);
  });

  it("not two entries, nor a place that is crates.io", () => {
    expect(patchesOverFiles(facts(PLACE, NAME.replace("foo", "bar")))).toEqual([]);
    expect(patchesOverFiles(facts(PLACE, NAME.replace("crates-io", "acme")))).toEqual([]);
    expect(patchesOverFiles(facts('[patch.crates-io.foo]\nregistry = "crates-io"\n', NAME))).toEqual([]);
  });

  it("one that is whole in a file is that file's, and its place another file's `package` too (review F2 of 2026-12-28)", () => {
    const [whole] = facts(PLACE + 'package = "zq-y"\n');
    expect(whole.facts.patched).toEqual([{ name: "zq-y", registry: "the local path ../ext/zq-y" }]);
    expect(patchesOverFiles(facts(PLACE + 'package = "zq-y"\n', NAME.replace("zq-y", "zq-w")))).toEqual([{ name: "zq-w", registry: "the local path ../ext/zq-y", file: "f0" }]);
  });

  it("the crate is withheld, with the file that says where it comes from", () => {
    write("a/.cargo/config.toml", PLACE);
    write(".cargo/config.toml", NAME);
    const rules = PrivatePackageRules.read([at("a")], { HOME: at("home"), USERPROFILE: at("home") });
    expect(rules.reasonFor("crates.io", "zq-y")).toBe(`${at("a", ".cargo", "config.toml")} patches it from the local path ../ext/zq-y, not crates.io`);
    expect(rules.reasonFor("crates.io", "serde")).toBeNull();
  });
});

describe("a Cargo configuration past the reader's bounds (R6)", () => {
  it.each([
    ["nesting", `[a]\nb = ${"[".repeat(MAX_CONFIG_NESTING + 1)}${"]".repeat(MAX_CONFIG_NESTING + 1)}\n`],
    ["a line", `[a]\nb = "${"x".repeat(2_000_000)}"\n`],
  ])("%s: every crate below it is withheld, with the file and the reason", (_what, text) => {
    write("a/.cargo/config.toml", text);
    const rules = PrivatePackageRules.read([at("a")], { HOME: at("home"), USERPROFILE: at("home") });
    expect(rules.ecosystemWide("crates.io", at("a"), false)).toContain(at("a", ".cargo", "config.toml"));
  });
});

describe("a patch a Cargo.lock records as not used (M1)", () => {
  const LOCK = (...rest: string[]) => `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n${rest.join("")}`;
  const UNUSED = (name: string) => `\n[[patch.unused]]\nname = "${name}"\nversion = "1.0.0"\n`;

  it("is the project's own crate, and said as that; a crate the lockfile installs stays looked up", () => {
    write("Cargo.toml", pkg("app", '[dependencies]\nserde = "1"\n'));
    write("Cargo.lock", LOCK(UNUSED("zq-y"), UNUSED("serde")));
    expect(why("zq-y")).toBe(`${at("Cargo.lock")} records a \`[patch]\` that nothing took for it (\`[[patch.unused]]\`), the project's own copy of the crate and not a registry release, so it was not looked up`);
    expect(why("serde")).toBeNull();
    expect(why("anyhow")).toBeNull();
  });
});
