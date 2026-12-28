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
    ["its workspace's `false`", "publish.workspace = true\n", "[workspace.package]\npublish = false\n"],
    ["its workspace's list, which it does not take", "", '[workspace.package]\npublish = ["acme"]\n'],
  ])("%s: looked up", (_what, publish, root) => {
    sibling(publish, root);
    expect(why("zq-x")).toBeNull();
  });

  it("a manifest that cannot be parsed still says it", () => {
    sibling('publish = ["acme"]\nx = [\n');
    expect(why("zq-x")).toContain("publishes it to");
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

describe("which folders are read", () => {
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
