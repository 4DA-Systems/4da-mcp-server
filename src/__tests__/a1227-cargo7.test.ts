// SPDX-License-Identifier: Apache-2.0
/**
 * What the manifests beside a taken crate say is private, and what of them could not be read (third review of the Cargo
 * side, 2026-12-28: H1, its note on `publish`, and five rules that no test held).
 *
 * H1: a sibling of a patched crate wrote `zq-x = { version = "1", path = "../zq-x", registry = "acme" }`, as a workspace that
 * publishes to its own registry writes its dependencies. Only an entry with no `path` counted as taken from another
 * registry, and the name was sent.
 *
 * A folder that cannot be listed is made by replacing the call that lists it, so the rows hold on every system.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const unlistable = new Set<string>();
vi.mock("../path-links.js", async (original) => {
  const actual = await original<typeof import("../path-links.js")>();
  return { ...actual, listJudgedFolder: (dir: string) => (unlistable.has(path.resolve(dir)) ? "unreadable" : actual.listJudgedFolder(dir)) };
});
vi.mock("../project-fs.js", async (original) => {
  const actual = await original<typeof import("../project-fs.js")>();
  const projectReaddirSync = ((dir: string, options: never) => {
    if (unlistable.has(path.resolve(dir))) throw Object.assign(new Error("EACCES: permission denied, scandir"), { code: "EACCES" });
    return actual.projectReaddirSync(dir, options);
  }) as typeof actual.projectReaddirSync;
  return { ...actual, projectReaddirSync };
});
// The setup of the suite has loaded the reader already: it is loaded again, over the calls replaced above.
vi.resetModules();
const { manifestPrivateSources, PrivatePackageRules } = await import("../live/private-packages.js");

let base: string;
let dir: string;
beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo7-")));
  dir = path.join(base, "p");
  unlistable.clear();
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));
const at = (...rel: string[]) => path.join(dir, ...rel);
const lay = (files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
    fs.writeFileSync(at(rel), text);
  }
};
const pkg = (name: string, rest = "", own = "") => `[package]\nname = "${name}"\nversion = "1.0.0"\n${own}${rest}`;
const ZQ = '[dependencies]\nzq-x = { version = "1", registry = "acme" }\n';
/** Too long to be read, whatever it says. */
const LONG = `[package.metadata]\nx = "${"a".repeat(300_000)}"\n`;
const patched = (folder: string) => ({ "Cargo.toml": pkg("app", '[dependencies]\na = "1"\n'), ".cargo/config.toml": `[patch.crates-io]\na = { path = "${folder}" }\n` });
const rules = () => PrivatePackageRules.read([dir], { HOME: path.join(base, "home"), USERPROFILE: path.join(base, "home") });
const why = (name: string) => rules().reasonFor("crates.io", name);
const all = () => rules().ecosystemWide("crates.io", dir, false);

describe("a dependency with a `path` that names another registry too (H1)", () => {
  const BOTH = 'zq-x = { version = "1", path = "../zq-x", registry = "acme" }\n';
  /** The three places, each with the manifest that says it. */
  const places = (entry: string): Array<[string, string, Record<string, string>]> => [
    ["a sibling's dependency", "vendor/w/b", { "vendor/w/b/Cargo.toml": pkg("b", `[dependencies]\n${entry}`) }],
    ["a dev-dependency of the patched crate", "vendor/w/a", { "vendor/w/a/Cargo.toml": pkg("a", `[dev-dependencies]\n${entry}`) }],
    ["the workspace's table", "vendor/w", { "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a", "b"]\n[workspace.dependencies]\n${entry}` }],
  ];
  const workspace = { ...patched("vendor/w/a"), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "b"]\n', "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/zq-x/Cargo.toml": pkg("zq-x") };

  it.each(places(BOTH))("%s: withheld, with the file and the registry", (_place, file, more) => {
    lay({ ...workspace, ...more });
    expect(why("zq-x")).toBe(`${at(...file.split("/"), "Cargo.toml")} installs it from the "acme" registry, not the public registry`);
  });

  it.each(places('zq-x = { version = "1", path = "../zq-x", registry-index = "sparse+https://acme.invalid/i/" }\n'))("%s, by `registry-index`: withheld", (_place, _file, more) => {
    lay({ ...workspace, ...more });
    expect(why("zq-x")).toContain("acme.invalid");
  });

  it.each(places('zq-x = { version = "1", path = "../zq-x", git = "https://git.invalid/x" }\n'))("%s, with `git` on a private host in its place: withheld", (_place, _file, more) => {
    lay({ ...workspace, ...more });
    expect(why("zq-x")).toContain("git.invalid");
  });

  it.each(places('zq-x = { version = "1", git = "https://github.com/x/x", registry = "acme" }\n'))("%s, from GitHub and with the registry: withheld", (_place, _file, more) => {
    lay({ ...workspace, ...more });
    expect(why("zq-x")).toContain("acme");
  });

  it.each(places('serde = { version = "1", path = "../serde", registry = "crates-io" }\nhub = { path = "../hub", git = "https://github.com/x/hub" }\nplain = { path = "../plain" }\n'))("%s, with crates.io, GitHub or nothing beside the path: looked up", (_place, _file, more) => {
    lay({ ...workspace, ...more });
    for (const name of ["serde", "hub", "plain"]) expect(why(name), name).toBeNull();
  });

  it("in a dev-dependency the folder is read for its private names, and nothing else of it is withheld", () => {
    lay({ ...workspace, "vendor/w/a/Cargo.toml": pkg("a", `[dev-dependencies]\n${BOTH}`), "vendor/w/zq-x/Cargo.toml": pkg("zq-x", '[dependencies]\nsib = { version = "1", path = "../sib" }\nzq-y = { version = "1", registry = "acme" }\n') });
    expect(why("sib")).toBeNull();
    expect(why("zq-y")).toContain("acme");
  });
});

describe("a crate cargo does not take, by its own `publish`", () => {
  const sibling = (publish: string, root = "") => lay({ ...patched("vendor/w/a"), "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a", "zq-x"]\n${root}`, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/zq-x/Cargo.toml": pkg("zq-x", "", publish) });

  it.each([
    ["a list with another registry", 'publish = ["acme"]\n', ""],
    ["a list over several lines", 'publish = [\n  # ours\n  "acme",\n]\n', ""],
    ["its workspace's list", "publish.workspace = true\n", '[workspace.package]\npublish = ["acme"]\n'],
    ["its workspace's list, by an inline table", "publish = { workspace = true }\n", '[workspace.package]\npublish = ["acme"]\n'],
  ])("%s: its name is withheld", (_what, publish, root) => {
    sibling(publish, root);
    expect(why("zq-x")).toBe(`${at("vendor", "w", "zq-x", "Cargo.toml")} publishes it to the "acme" registry, not the public registry`);
  });

  it.each([
    ["no `publish`", "", ""],
    ["`false`, which names no registry", "publish = false\n", ""],
    ["an empty list, which is the same", "publish = []\n", ""],
    ["a list that holds crates.io", 'publish = ["acme", "crates-io"]\n', ""],
    ["a list that holds crates.io's index", 'publish = ["acme", "https://index.crates.io/"]\n', ""],
    ["its workspace's `false`", "publish.workspace = true\n", "[workspace.package]\npublish = false\n"],
    ["its workspace's list, which it does not take", "", '[workspace.package]\npublish = ["acme"]\n'],
  ])("%s: looked up", (_what, publish, root) => {
    sibling(publish, root);
    expect(why("zq-x")).toBeNull();
  });

  it("a manifest that cannot be parsed still says it", () => {
    sibling('publish = ["acme"]\nx = [\n');
    expect(why("zq-x")).toContain("publishes it to");
    // And nothing else is withheld for it: it is no workspace root.
    expect(all()).toBeNull();
  });

  it("a crate below a `paths` folder too", () => {
    lay({ "Cargo.toml": pkg("app"), ".cargo/config.toml": 'paths = ["vendor"]\n', "vendor/x/Cargo.toml": pkg("zq-x", "", 'publish = ["acme"]\n'), "vendor/y/Cargo.toml": pkg("y") });
    expect(why("zq-x")).toContain("publishes it to");
    expect(why("y")).toBeNull();
  });
});

describe("what could not be read of a taken crate withholds, with the file", () => {
  it("a folder below `paths` that cannot be listed (Y3)", () => {
    lay({ "Cargo.toml": pkg("app"), ".cargo/config.toml": 'paths = ["vendor"]\n', "vendor/x/a/Cargo.toml": pkg("a", ZQ) });
    expect(all()).toBeNull();
    unlistable.add(at("vendor", "x"));
    expect(all()).toContain(`${at("vendor", "x")} is named by a Cargo configuration's \`paths\` and could not be listed`);
  });

  it("the names it inherits from a root that is not there, not read or on a network path (Y6)", () => {
    const takes = "[dependencies]\nzq-x.workspace = true\n";
    lay({ ...patched("vendor/w/a"), "vendor/w/a/Cargo.toml": pkg("a", takes, 'workspace = "../none"\n') });
    expect(why("zq-x")).toContain("inherited from a workspace root (`workspace = true`) that was not read");
    lay({ "vendor/w/a/Cargo.toml": pkg("a", takes), "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a"]\n${LONG}` });
    expect(why("zq-x")).toContain("that was not read");
    // Its text alone is judged: nothing asks that machine.
    lay({ "vendor/w/a/Cargo.toml": pkg("a", takes, 'workspace = "//192.0.2.1/s/w"\n') });
    expect(why("zq-x")).toContain("network path");
  });

  it("a root above it, also where it inherits nothing: what that root and its members make private is not known (Y6)", () => {
    lay({ ...patched("vendor/w/a"), "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b", ZQ), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a"]\n' });
    expect(all()).toBeNull();
    lay({ "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a", "b"]\n${LONG}` });
    expect(all()).toContain(at("vendor", "w", "Cargo.toml"));
    lay({ "vendor/w/Cargo.toml": '[ workspace ]\nmembers = ["a", "b"]\nx = [\n[workspace.dependencies]\nzq = { registry = "acme" }\n' });
    expect(all()).toContain(at("vendor", "w", "Cargo.toml"));
    lay({ "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a"]\n', "vendor/w/a/Cargo.toml": pkg("a", "", 'workspace = "//192.0.2.1/s/w"\n') });
    expect(all()).toContain("is in a workspace whose root was not read");
  });

  it("a root that `package.workspace` names in another folder", () => {
    lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a", "", 'workspace = "../root"\n'), "vendor/root/Cargo.toml": `[workspace]\nmembers = ["../a"]\n${LONG}` });
    expect(all()).toContain(at("vendor", "root", "Cargo.toml"));
    // Its first line does not show that it is a root.
    lay({ "vendor/root/Cargo.toml": `[ workspace ]\nmembers = ["../a"]\n${LONG}` });
    expect(all()).toContain(at("vendor", "root", "Cargo.toml"));
  });

  it("a root on a network path in Windows' own form, which nothing asks (review 4, I5)", () => {
    for (const written of ["\\??\\UNC\\192.0.2.1\\s", "/??/UNC/192.0.2.1/s", "\\\\?\\UNC\\192.0.2.1\\s", "\\\\192.0.2.1\\s"]) {
      lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a", "", `workspace = '${written}'\n`) });
      expect(all(), written).toContain("is on a network path, which this server never opens");
    }
  });

  it("a root that cannot be parsed and names only where its members are published (review 4, I4)", () => {
    const root = (rest: string) => lay({ ...patched("vendor/w/a"), "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("zq-x", "", "publish.workspace = true\n"), "vendor/w/Cargo.toml": `[workspace]\nmembers = ["a", "b"]\nx = \n${rest}` });
    root('[workspace.package]\npublish = ["acme"]\n');
    expect(all()).toContain(at("vendor", "w", "Cargo.toml"));
    root('[workspace.package]\npublish = [\n  "acme",\n]\n');
    expect(all()).toContain(at("vendor", "w", "Cargo.toml"));
    for (const none of ["", "[workspace.package]\npublish = false\n", '[workspace.package]\npublish = ["acme", "crates-io"]\n']) {
      root(none);
      expect(all(), none).toBeNull();
    }
  });

  it("where its workspace publishes it, when the root is not read", () => {
    lay({ ...patched("vendor/w/a"), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "b"]\n', "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("zq-x", "", 'workspace = "../none"\npublish.workspace = true\n') });
    expect(why("zq-x")).toContain("published where its workspace's root says");
  });

  it("the members of its workspace that cannot be listed (Y11)", () => {
    lay({ ...patched("vendor/w/a"), "vendor/w/Cargo.toml": '[workspace]\nmembers = ["a", "c/*"]\n', "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/c/b/Cargo.toml": pkg("b", ZQ) });
    expect(why("zq-x")).toContain("acme");
    unlistable.add(at("vendor", "w", "c"));
    expect(all()).toContain(`${at("vendor", "w", "Cargo.toml")} has a \`members\` pattern over a folder that could not be listed`);
  });
});

describe("a crate the project's own Cargo.lock takes from crates.io (review 4, I1)", () => {
  const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";
  const locked = (name: string, source: string) => `version = 4\n\n[[package]]\nname = "${name}"\nversion = "1.0.0"\nsource = "${source}"\n`;
  const APP = pkg("app", '[dependencies]\na = "1"\nutil-x = "1"\n[patch.crates-io]\na = { path = "vendor/w/a" }\n');
  const WS = '[workspace]\nmembers = ["a", "b", "u"]\n';
  /** What a manifest that cargo does not take says of `util-x`. */
  const SAYS: Array<[string, Record<string, string>]> = [
    ["a member's own `publish`", { "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n') }],
    ["its workspace's `publish`", { "vendor/w/Cargo.toml": `${WS}[workspace.package]\npublish = ["acme"]\n`, "vendor/w/u/Cargo.toml": pkg("util-x", "", "publish.workspace = true\n") }],
    ["the `publish` of a root that was not read", { "vendor/w/u/Cargo.toml": pkg("util-x", "", 'workspace = "../none"\npublish.workspace = true\n') }],
    ["a third member's registry", { "vendor/w/b/Cargo.toml": pkg("b", '[dependencies]\nutil-x = { version = "1", registry = "acme" }\n') }],
    ["a third member's registry beside a path", { "vendor/w/b/Cargo.toml": pkg("b", '[dependencies]\nutil-x = { version = "1", path = "../u", registry = "acme" }\n') }],
    ["a dev-dependency of the patched crate", { "vendor/w/a/Cargo.toml": pkg("a", '[dev-dependencies]\nutil-x = { version = "1", registry = "acme" }\n') }],
  ];
  const project = (more: Record<string, string>) => lay({ "Cargo.toml": APP, "vendor/w/Cargo.toml": WS, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/u/Cargo.toml": pkg("util-x"), ...more });
  const names = (inputs?: Map<string, never>) => manifestPrivateSources(dir, "crates.io", { within: dir, inputs }).map((entry) => entry.name);

  it.each(SAYS)("%s: the lock decides", (_what, more) => {
    project({ ...more, "Cargo.lock": locked("util_x", CRATES_IO) });
    const inputs = new Map<string, never>();
    expect(names(inputs)).not.toContain("util-x");
    expect([...inputs.keys()]).toContain(at("Cargo.lock"));
    // From another registry, or with no lock, the file's word stands.
    lay({ "Cargo.lock": locked("util-x", "sparse+https://acme.invalid/i/") });
    expect(names()).toContain("util-x");
    fs.rmSync(at("Cargo.lock"));
    expect(names()).toContain("util-x");
  });

  it("what cargo takes from the folder stays withheld: the crate, one it needs by a path and one it needs from a registry", () => {
    const need = '[dependencies]\nutil-x = { version = "1", path = "../u" }\nzq-x = { version = "1", registry = "acme" }\n';
    project({ "vendor/w/a/Cargo.toml": pkg("a", need), "Cargo.lock": ["a", "util-x", "zq-x"].map((name) => locked(name, CRATES_IO)).join("\n") });
    expect(names()).toEqual(expect.arrayContaining(["a", "util-x", "zq-x"]));
  });

  it("the lock is the workspace root's: asked in a member, and never one that lies in the member", () => {
    const member = pkg("app", '[dependencies]\nm = { path = "../vendor/w/a" }\n');
    lay({ "Cargo.toml": '[workspace]\nmembers = ["app"]\nexclude = ["vendor"]\n', "app/Cargo.toml": member, "vendor/w/Cargo.toml": WS, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n') });
    const asked = () => manifestPrivateSources(at("app"), "crates.io", { within: dir }).map((entry) => entry.name);
    lay({ "app/Cargo.lock": locked("util-x", CRATES_IO) });
    expect(asked()).toContain("util-x");
    fs.rmSync(at("app", "Cargo.lock"));
    lay({ "Cargo.lock": locked("util-x", CRATES_IO) });
    expect(asked()).not.toContain("util-x");
    // A manifest on the way to the root that is not read: the lock beside it says what is crates.io's (review of 2027-01-01, X).
    lay({ "Cargo.toml": `[workspace]\nmembers = ["app"]\nexclude = ["vendor"]\n${LONG}` });
    expect(asked()).not.toContain("util-x");
    // With none beside it, which lock cargo takes is not known: one in the member decides nothing.
    fs.rmSync(at("Cargo.lock"));
    lay({ "app/Cargo.lock": locked("util-x", CRATES_IO) });
    expect(asked()).toContain("util-x");
  });

  it("a workspace root goes by its own lock, not by one of a root above it (A4)", () => {
    project({ "../Cargo.toml": '[workspace]\nmembers = []\n', "../Cargo.lock": locked("util-x", CRATES_IO), "Cargo.toml": `${APP}[workspace]\n`, "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n') });
    expect(names()).toContain("util-x");
  });

  it("a dash in the one and an underscore in the other are one crate (A2)", () => {
    project({ "vendor/w/u/Cargo.toml": pkg("util_x", "", 'publish = ["acme"]\n'), "Cargo.lock": locked("util-x", CRATES_IO) });
    expect(names()).not.toContain("util_x");
  });

  it("where the project's root is on a network path no lock is asked: cargo's is the one beside that root (A3)", () => {
    project({ "Cargo.toml": APP.replace("[dependencies]", 'workspace = "//192.0.2.1/s/w"\n[dependencies]'), "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n'), "Cargo.lock": locked("util-x", CRATES_IO) });
    expect(names()).toContain("util-x");
  });

  it("the vendored workspace's own lock decides nothing, for a configuration's patch (A1)", () => {
    lay({ ...patched("vendor/w/a"), "vendor/w/Cargo.toml": WS, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n'), "vendor/w/Cargo.lock": locked("util-x", CRATES_IO) });
    expect(why("util-x")).toContain("publishes it to");
  });

  it("two projects of one reading over the same folder each go by their own lock", () => {
    const app = (name: string) => pkg(name, `[workspace]\n[dependencies]\nm = { path = "../vendor/w/a" }\n`);
    lay({ "p1/Cargo.toml": app("p1"), "p2/Cargo.toml": app("p2"), "p1/Cargo.lock": locked("util-x", CRATES_IO), "vendor/w/Cargo.toml": WS, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/u/Cargo.toml": pkg("util-x", "", 'publish = ["acme"]\n') });
    const shared = { within: dir, manifests: new Map(), given: new Set<never>() };
    expect(manifestPrivateSources(at("p1"), "crates.io", shared).map((entry) => entry.name)).not.toContain("util-x");
    expect(manifestPrivateSources(at("p2"), "crates.io", shared).map((entry) => entry.name)).toContain("util-x");
  });
});

// The sixth pass of the first review of the fixes (K2, 2026-12-29). A round of this branch that was never published
// read a lock that holds a name "from crates.io alone" as older than the patch, and withheld the name where cargo takes
// the patched crate from a folder. cargo 1.97 writes exactly such a lock itself, and it is current: an OPTIONAL path
// dependency of the patched crate whose feature is off is not locked, and the public crate of that name, which the
// project takes from crates.io, was left out of the scan where 6.7.2 checks it. Whether a lock is current is nothing
// this server can see, so the lock decides, as it does for cargo.
describe("the project's own Cargo.lock decides for what a patched crate names too (review 6, K2)", () => {
  const CRATES_IO = "registry+https://github.com/rust-lang/crates.io-index";
  const entry = (name: string, version: string, source = "") => `\n[[package]]\nname = "${name}"\nversion = "${version}"\n${source && `source = "${source}"\n`}`;
  const WS = '[workspace]\nmembers = ["a", "b", "x"]\n';
  const PUB = 'publish = ["acme"]\n';
  const APP = pkg("app", '[dependencies]\na = "1"\nutil-x = "1"\n');
  const OPT = '[dependencies]\nutil-x = { version = "1", path = "../x", optional = true }\n';
  /** As cargo 1.97 writes it, offline: the patched crate from the folder, util-x from crates.io alone. */
  const CURRENT = `version = 4\n${entry("a", "1.0.0")}${entry("app", "1.0.0")}${entry("util-x", "1.0.0", CRATES_IO)}`;
  /** The names given as private whatever the registry holds: a local copy alone leaves the registry's to be checked. */
  const names = () => manifestPrivateSources(dir, "crates.io", { within: dir }).filter((found) => !found.local).map((found) => found.name);
  const project = (more: Record<string, string>, lock: string) => lay({ "vendor/w/Cargo.toml": WS, "vendor/w/a/Cargo.toml": pkg("a"), "vendor/w/b/Cargo.toml": pkg("b"), "vendor/w/x/Cargo.toml": pkg("util-x"), "Cargo.lock": lock, ...more });
  /** The four ways the fork says that util-x is its own, each with the dependency optional. */
  const OPTIONAL: Array<[string, Record<string, string>]> = [
    ["each crate of the fork says where it is published", { "vendor/w/a/Cargo.toml": pkg("a", OPT, PUB), "vendor/w/x/Cargo.toml": pkg("util-x", "", PUB) }],
    ["the fork's workspace says it", { "vendor/w/Cargo.toml": `${WS}[workspace.package]\n${PUB}`, "vendor/w/a/Cargo.toml": pkg("a", OPT, "publish.workspace = true\n"), "vendor/w/x/Cargo.toml": pkg("util-x", "", "publish.workspace = true\n") }],
    ["a registry beside the path, no `publish`", { "vendor/w/a/Cargo.toml": pkg("a", '[dependencies]\nutil-x = { version = "1", path = "../x", registry = "acme", optional = true }\n') }],
    ["inherited from the workspace's table", { "vendor/w/Cargo.toml": `${WS}[workspace.dependencies]\nutil-x = { version = "1", path = "x", registry = "acme" }\n`, "vendor/w/a/Cargo.toml": pkg("a", "[dependencies]\nutil-x = { workspace = true, optional = true }\n") }],
  ];

  it.each(OPTIONAL)("[patch] in Cargo.toml, an optional path dependency of the patched crate, %s: the public crate is checked", (_what, more) => {
    project({ ...more, "Cargo.toml": `${APP}[patch.crates-io]\na = { path = "vendor/w/a" }\n` }, CURRENT);
    expect(names()).not.toContain("util-x");
  });

  it.each(OPTIONAL)("a configuration's [patch], %s: the same", (_what, more) => {
    project({ ...more, "Cargo.toml": APP, ".cargo/config.toml": '[patch.crates-io]\na = { path = "vendor/w/a" }\n' }, CURRENT);
    expect(why("util-x")).toBeNull();
  });

  // THE KNOWN LIMIT (changelog). A lock older than the patch: cargo would now take zq-x from the folder and write the
  // lock anew. The server reads the lock as it stands, and a name the lock lists from crates.io is checked, as in 6.7.2.
  it("a lock older than the patch decides in the same way: the known limit, as in 6.7.2", () => {
    const STALE = `version = 4\n${entry("app", "1.0.0")}${entry("zq-x", "1.0.0", CRATES_IO)}`;
    const files = { "vendor/w/a/Cargo.toml": pkg("a", '[dependencies]\nzq-x = { version = "1", path = "../x" }\n'), "vendor/w/x/Cargo.toml": pkg("zq-x", "", PUB), "Cargo.toml": `${pkg("app", '[dependencies]\na = "1"\n')}[patch.crates-io]\na = { path = "vendor/w/a" }\n` };
    project(files, STALE);
    expect(names()).not.toContain("zq-x");
    // With no lock the manifest's word stands, and so it does for a lock that takes the name from another registry.
    fs.rmSync(at("Cargo.lock"));
    expect(names()).toContain("zq-x");
    lay({ "Cargo.lock": `version = 4\n${entry("app", "1.0.0")}${entry("zq-x", "1.0.0", "sparse+https://acme.invalid/i/")}` });
    expect(names()).toContain("zq-x");
  });
});


describe("which folders are read", () => {
  it("a manifest above the project that was not read is not read for what it makes private", () => {
    const NAMES = '[package]\nx = [\n[dependencies]\nzq = { registry = "acme" }\n';
    // By a configuration, named by the crate; and above a project whose manifest takes the crate by its path.
    lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a", "", 'workspace = "../../../outer"\n'), "../outer/Cargo.toml": NAMES });
    expect(all()).toBeNull();
    lay({ "Cargo.toml": pkg("app", '[dependencies]\na = { path = "vendor/a" }\n'), "vendor/a/Cargo.toml": pkg("a"), "../Cargo.toml": NAMES });
    expect(manifestPrivateSources(dir, "crates.io", { within: dir }).filter((entry) => entry.unread !== undefined)).toEqual([]);
  });

  it("none outside the folder this server reads, whatever a taken crate's `path` says (Y10)", () => {
    lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a", '[dependencies]\nout = { path = "../../../out" }\nin = { path = "../in" }\n'), "vendor/in/Cargo.toml": pkg("in", '[dependencies]\nzq-in = { registry = "acme" }\n'), "../out/Cargo.toml": pkg("out", ZQ) });
    const inputs = new Map();
    const names = manifestPrivateSources(at("vendor", "a"), "crates.io", { within: dir, inputs, taken: "crate" }).map((entry) => entry.name);
    expect(names).toContain("zq-in");
    expect(names).toContain("out");
    expect(names).not.toContain("zq-x");
    expect([...inputs.keys()].filter((file) => file.startsWith(path.join(base, "out")))).toEqual([]);
  });

  it("a workspace outside it, which a taken crate names as its own, is said without its folder", () => {
    lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a", "", 'workspace = "../../../outer"\n'), "../outer/Cargo.toml": '[workspace]\nmembers = ["m"]\n[workspace.dependencies]\nzq-t = { version = "1", registry = "acme" }\n', "../outer/m/Cargo.toml": pkg("zq-m", ZQ, 'publish.workspace = true\n') });
    for (const name of ["zq-t", "zq-x"]) expect(why(name), name).toBe('Cargo.toml (above the folder this server reads) installs it from the "acme" registry, not the public registry');
    lay({ "../outer/Cargo.toml": '[workspace]\nmembers = ["m"]\n[workspace.package]\npublish = ["acme"]\n' });
    expect(why("zq-m")).toBe('Cargo.toml (above the folder this server reads) publishes it to the "acme" registry, not the public registry');
  });

  it("one that a `[patch]` and `paths` both give is read as each of them (Y13)", () => {
    lay({ ...patched("vendor/a"), "vendor/a/Cargo.toml": pkg("a"), "vendor/a/deep/b/Cargo.toml": pkg("b", ZQ) });
    expect(why("zq-x")).toBeNull();
    lay({ ".cargo/config.toml": 'paths = ["vendor/a"]\n[patch.crates-io]\na = { path = "vendor/a" }\n' });
    expect(why("zq-x")).toContain("acme");
  });
});
