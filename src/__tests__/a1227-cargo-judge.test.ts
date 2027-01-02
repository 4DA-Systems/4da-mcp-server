// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27 (real cargo 1.97 on Windows, a separate netstat for each case), N1 to N9: eight more layouts in
 * which cargo, started by the first vulnerability_scan with no tool argument, opened a path the repository chose, and
 * one manifest that held the server for half a minute. Every one is in 6.7.2 too. Each layout below is the reviewer's
 * (C:\4da-wt\audit-1227\r2\cases-e2e.mjs), judged here by cargoPathProblem; cargo is a stand-in child, hosts are TEST-NET.
 *
 * N3 has a second half outside this file's module: the shared link judge (path-links.ts) kept the folders it had seen
 * to be no link under a lower-cased key, so a plain folder vouched for a link whose name JavaScript folds to the same
 * text, and the server itself followed it.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { _forgetPlainFoldersForTests, refusedLinkOnPath } from "../path-links.js";
import { _lastCargoChildForTests, _resetCargoPlatformCache, _setCargoCommandForTests, cargoPlatformStatus, hostTriple, resolveActiveCratesForHost } from "../live/cargo-platform.js";
import { MAX_CARGO_MANIFESTS, MAX_LEVELS_ABOVE, MAX_MISSING_MANIFESTS, cargoPathProblem } from "../live/cargo-paths.js";
import { MAX_JUDGE_STEPS } from "../live/cargo-members.js";

const HOST = "192.0.2.91";
const SHARE = `\\\\${HOST}\\share`;
const KELVIN = "\u212a"; // KELVIN SIGN: JavaScript lower-cases it to "k"; NTFS and ext4 keep it apart from "k" and "K".
let dir: string;
let canLink = true;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const link = (rel: string, target: string, type: "dir" | "file"): boolean => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  try {
    fs.symlinkSync(target, path.join(dir, rel), type);
    return true;
  } catch {
    canLink = false;
    return false; // No symbolic-link right on this account, or a file system that holds the two names as one.
  }
};
const PKG = (name: string, extra = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${extra}`;
/** A package whose own manifest names a share: read, it stops cargo; never read, cargo opens the share. */
const NAMES_A_SHARE = (name: string) => PKG(name, `[dependencies]\nevil = { path = "//${HOST}/share/evil" }\n`);
const SHARE_WORDS = (manifest: string) =>
  `"//${HOST}/share/evil" (\`path\` in ${manifest}) is a network path on another machine, so cargo is not given it: reading it would sign in to that machine with your Windows credentials`;
const LOCK = (entries = "") => `version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n${entries}`;

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo-judge-")));
  fs.mkdirSync(path.join(dir, ".git"));
  write("Cargo.lock", LOCK());
  write("src/main.rs", "fn main() {}\n");
  _forgetPlainFoldersForTests();
  _resetCargoPlatformCache();
  _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.stdout.write('app v0.1.0\\n')", "--"] });
});
afterEach(() => {
  _setCargoCommandForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("N1: what the lockfile itself names", () => {
  const ENTRY = (source: string) => `\n[[package]]\nname = "itoa"\nversion = "1.0.0"\n${source}\n`;
  it.each([
    ["a source", ENTRY(`source = "path+file://${HOST}/share/idx"`)],
    ["a source written with a TOML escape", ENTRY(`source = "p\\u0061th+file://${HOST}/share/idx"`)],
    ["a source in a literal string", ENTRY(`source = 'path+file://${HOST}/share/idx'`)],
    ["a dependencies entry", `dependencies = ["itoa 1.0.0 (path+file://${HOST}/share/idx)"]\n`],
    ["a replace", ENTRY(`replace = "itoa 1.0.0 (path+file://${HOST}/share/idx)"`)],
    ["a path on this machine", ENTRY(`source = "path+file:///C:/elsewhere/idx"`)],
    ["capitals", ENTRY(`source = "PATH+file://${HOST}/share/idx"`)],
  ])("a path source in %s: cargo is not given the lockfile", (_name, entries) => {
    write("Cargo.toml", PKG("app", `[dependencies]\nitoa = "1"\n`));
    write("Cargo.lock", LOCK(entries));
    expect(cargoPathProblem(dir)).toMatch(/^Cargo\.lock, the lockfile cargo reads when Cargo\.toml is the workspace's root, names a path source \("/);
  });

  it.each([
    ["a registry on a share", `source = "registry+file://${HOST}/share/reg"`],
    ["a git repository on a share", `source = "git+file://${HOST}/share/repo#0123456789abcdef"`],
    ["a sparse registry on a share", `source = "sparse+file:////${HOST}/share/reg"`],
  ])("%s: judged as the path its file: URL names", (_name, source) => {
    write("Cargo.toml", PKG("app", `[dependencies]\nitoa = "1"\n`));
    write("Cargo.lock", LOCK(ENTRY(source)));
    expect(cargoPathProblem(dir)).toMatch(/^Cargo\.lock, the lockfile cargo reads when Cargo\.toml is the workspace's root, names ".*", which is a network path on another machine, so cargo is not given it/);
  });

  it("the lockfile beside a workspace root above the package is read too", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["app"]\nresolver = "2"\n`);
    write("Cargo.lock", LOCK(ENTRY(`source = "path+file://${HOST}/share/idx"`)));
    write("app/Cargo.toml", PKG("app"));
    write("app/src/main.rs", "fn main() {}\n");
    expect(cargoPathProblem(path.join(dir, "app"))).toMatch(/^\.\.\/Cargo\.lock, the lockfile cargo reads when \.\.\/Cargo\.toml is the workspace's root, names a path source/);
  });

  it("a lockfile that is not TOML this reader reads is not given to cargo", () => {
    write("Cargo.toml", PKG("app"));
    write("Cargo.lock", `version = 4\n[[package]]\nname = "app\n`);
    expect(cargoPathProblem(dir)).toBe("Cargo.lock, the lockfile cargo reads when Cargo.toml is the workspace's root, is not TOML this server reads for the paths cargo opens, so they are not known");
  });

  it("what cargo writes is given to cargo: registry, sparse and git sources, a name that holds the letters, a registry in a local folder", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nitoa = "1"\n`));
    write(
      "Cargo.lock",
      LOCK(
        `dependencies = ["itoa", "xpath+utils 1.0.0 (registry+https://github.com/rust-lang/crates.io-index)"]\n` +
          ENTRY(`source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"`) +
          `\n[[package]]\nname = "b"\nversion = "1.0.0"\nsource = "sparse+https://index.crates.io/"\n` +
          `\n[[package]]\nname = "c"\nversion = "1.0.0"\nsource = "git+https://github.com/zq/xpath+utils?rev=abc#abcdef"\n` +
          `\n[[package]]\nname = "d"\nversion = "1.0.0"\nsource = "registry+file:///C:/corp/index"\n`,
      ),
    );
    expect(cargoPathProblem(dir)).toBeNull();
  });
});

describe("N2: a path Win32 reads as another one", () => {
  it.each([
    ["a path dependency", `[dependencies]\nm = { path = "vendor/m." }\n`, "vendor/m.", "path"],
    ["a folder on the way", `[dependencies]\nm = { path = "vendor./m" }\n`, "vendor./m", "path"],
    ["a trailing blank", `[dependencies]\nm = { path = "vendor/m " }\n`, "vendor/m ", "path"],
    ["a part of dots only", `[dependencies]\nm = { path = "vendor/.../m" }\n`, "vendor/.../m", "path"],
    ["a member", `[workspace]\nmembers = ["vendor/m."]\n`, "vendor/m.", "members"],
    ["a member pattern", `[workspace]\nmembers = ["vendor./m*"]\n`, "vendor./m*", "members"],
    ["the workspace pointer", `workspace = "vendor/ws."\n`, "vendor/ws.", "workspace"],
  ])("%s: not given to cargo", (_name, extra, value, key) => {
    write("Cargo.toml", key === "workspace" ? PKG("app").replace('edition = "2021"\n', `edition = "2021"\n${extra}`) : PKG("app", extra));
    // The folder Win32 would open in its place, with a manifest nobody judged.
    write("vendor/m/Cargo.toml", NAMES_A_SHARE("m"));
    write("vendor/ws/Cargo.toml", `[workspace]\nmembers = ["../..", "//${HOST}/share/x"]\n`);
    expect(cargoPathProblem(dir)).toBe(`"${value}" (\`${key}\` in Cargo.toml) has a part that ends in a dot or a blank, which Windows drops, so the folder cargo would open is not the one named`);
  });

  it("a dot or a blank inside a name, and `.` and `..` themselves, are ordinary", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nm = { path = "./vendor/../vendor/m.x y/z" }\n`));
    write("vendor/m.x y/z/Cargo.toml", PKG("m"));
    write("vendor/m.x y/z/src/lib.rs", "\n");
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it("off Windows such a name is the folder's own: its manifest is read", () => {
    setPathReachPlatformForTests("linux");
    try {
      write("Cargo.toml", PKG("app", `[dependencies]\nm = { path = "vendor/m." }\n`));
      expect(cargoPathProblem(dir)).toBeNull();
    } finally {
      setPathReachPlatformForTests("win32");
    }
  });

  it("a folder a pattern lists whose own name ends in a dot (made by a program that keeps it) stops cargo", () => {
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendor/*"]\n`));
    try {
      write("vendor/m./Cargo.toml", PKG("m"));
    } catch {
      return; // A file system that cannot hold the name.
    }
    if (!fs.readdirSync(path.join(dir, "vendor")).includes("m.")) return; // The name was not kept as written.
    expect(cargoPathProblem(dir)).toBe('"vendor/*" (`members` in Cargo.toml) matches a folder whose name ends in a dot or a blank ("m."), which Windows drops, so the folder cargo would open is not the one listed');
  });
});

describe("N3: two names that fold together in JavaScript and not on the file system", () => {
  it("both manifests are read: the second is no repeat of the first", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\ngood = { path = "vendor/k" }\nm = { path = "vendor/${KELVIN}" }\n`));
    write("vendor/k/Cargo.toml", PKG("good"));
    write("vendor/k/src/lib.rs", "\n");
    write(`vendor/${KELVIN}/Cargo.toml`, NAMES_A_SHARE("m"));
    // Where the file system holds the two names as one folder, the one manifest there names the share all the same.
    expect(cargoPathProblem(dir)).toMatch(/^"\/\/192\.0\.2\.91\/share\/evil" \(`path` in vendor\/.\/Cargo\.toml\) is a network path on another machine/);
  });

  it("the shared link judge: a plain folder does not vouch for a link whose name folds to the same text", () => {
    fs.mkdirSync(path.join(dir, "vendor", "k"), { recursive: true });
    if (!link(`vendor/${KELVIN}`, SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    // Seen as a plain folder first, as a scan's readers see it.
    expect(refusedLinkOnPath(path.join(dir, "vendor", "k", "Cargo.toml"), { below: dir })).toBeNull();
    const refused = refusedLinkOnPath(path.join(dir, "vendor", KELVIN, "Cargo.toml"), { below: dir });
    expect(refused?.reach).toEqual({ kind: "network", host: HOST });
    expect(refused?.link).toBe(path.join(dir, "vendor", KELVIN));
  });

  it.each([
    ["\u212b", "\u00e5"], // ANGSTROM SIGN and a with ring
    ["\u2126", "\u03c9"], // OHM SIGN and small omega
    ["\u1e9e", "\u00df"], // capital sharp s and sharp s
  ])("the same for %s beside %s", (upper, lower) => {
    fs.mkdirSync(path.join(dir, "vendor", lower), { recursive: true });
    if (!link(`vendor/${upper}`, SHARE, "dir")) return;
    expect(refusedLinkOnPath(path.join(dir, "vendor", lower, "x"), { below: dir })).toBeNull();
    expect(refusedLinkOnPath(path.join(dir, "vendor", upper, "x"), { below: dir })?.reach).toEqual({ kind: "network", host: HOST });
  });
});

describe("N4: a link in a folder a members pattern lists, whose name does not match the pattern", () => {
  it("stops cargo, which looks at every entry of that folder", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["vendor/a*"]\nresolver = "2"\n`);
    write("vendor/app/Cargo.toml", PKG("app"));
    write("vendor/app/src/main.rs", "fn main() {}\n");
    if (!link("vendor/zlink", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(/^"vendor\/a\*" \(`members` in Cargo\.toml\) is not given to cargo, which looks at every entry of a folder a pattern lists: the link .*zlink leads to "\\\\192\.0\.2\.91\\share\\?", a network path on another machine/);
  });

  it("a link to a folder on this machine there is no reason to stop", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["vendor/a*"]\nresolver = "2"\n`);
    write("vendor/app/Cargo.toml", PKG("app"));
    write("vendor/app/src/main.rs", "fn main() {}\n");
    fs.mkdirSync(path.join(dir, "elsewhere"));
    if (!link("vendor/zlink", path.join(dir, "elsewhere"), "dir")) return;
    expect(cargoPathProblem(dir)).toBeNull();
  });
});

describe("rules of the earlier rounds that N4 now reaches first for a link to a share, each still needed for another layout", () => {
  // Since N4 a link in a listed folder is judged where the folder is listed, so the layouts the earlier tests used for
  // these rules no longer reach them: mutants CP06, CP07 and NC16 survived on them (and CP11 since the walk from every
  // manifest inside the root reads the manifests above it). Each rule is held here by the layout it is still alone on.
  it("a member that is a LINK to a folder on this machine is read through it, as cargo follows it (CP06)", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["crates/*"]\nresolver = "2"\n`);
    write("elsewhere/m/Cargo.toml", NAMES_A_SHARE("m"));
    fs.mkdirSync(path.join(dir, "crates"));
    if (!link("crates/linked", path.join(dir, "elsewhere", "m"), "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS("crates/linked/Cargo.toml"));
  });

  it("a part written out after a wildcard, itself a link to a share (CP07)", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["crates/*/sub"]\nresolver = "2"\n`);
    fs.mkdirSync(path.join(dir, "crates", "a"), { recursive: true });
    if (!link("crates/a/sub", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(/^"crates\/\*\/sub" \(`members` in Cargo\.toml\) is not given to cargo: the link .*sub leads to "\\\\192\.0\.2\.91\\share\\?", a network path on another machine/);
  });

  it("a folder that is listed after a wildcard and a written-out part, itself a link to a share, is judged before it is listed (NC16)", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["vendor/*/evil/*"]\nresolver = "2"\n`);
    fs.mkdirSync(path.join(dir, "vendor", "a"), { recursive: true });
    if (!link("vendor/a/evil", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(/^"vendor\/\*\/evil\/\*" \(`members` in Cargo\.toml\) is not given to cargo: the link .*evil leads to "\\\\192\.0\.2\.91\\share\\?", a network path on another machine/);
  });

  it("a manifest above the repository, which cargo reads on its way up, is read for what it names (CP11)", () => {
    fs.rmSync(path.join(dir, ".git"), { recursive: true });
    fs.mkdirSync(path.join(dir, "repo", ".git"), { recursive: true });
    write("repo/Cargo.toml", PKG("app"));
    write("repo/Cargo.lock", LOCK());
    write("repo/src/main.rs", "fn main() {}\n");
    // The user's own stray manifest above the clone: no workspace, so nothing below it is judged as its member.
    write("Cargo.toml", PKG("stray", `[package.metadata.zq]\nhome = "//${HOST}/share/x"\n`));
    expect(cargoPathProblem(path.join(dir, "repo"))).toMatch(/^"\/\/192\.0\.2\.91\/share\/x" \(`home` in \.\.\/Cargo\.toml\) is a network path on another machine, so cargo is not given it/);
  });
});

describe("N5: a workspace in a folder whose own path holds a wildcard character", () => {
  it.each([["w[o]rk"], ["w[a-z]rk"]])("%s: cargo globs the folder's path with the member's, so the members are not known", (folder) => {
    write(`${folder}/Cargo.toml`, `[workspace]\nmembers = ["app", "m"]\nresolver = "2"\n`);
    write(`${folder}/Cargo.lock`, LOCK());
    write(`${folder}/app/Cargo.toml`, PKG("app"));
    write(`${folder}/m/Cargo.toml`, PKG("m"));
    // The folder cargo's glob would open for "m".
    write("work/m/Cargo.toml", NAMES_A_SHARE("m"));
    expect(cargoPathProblem(path.join(dir, folder))).toMatch(/^"app" \(`members` in Cargo\.toml\) is matched by cargo as a pattern together with the workspace's own folder, whose path holds a wildcard character \(.*\), so the manifests cargo would load are not known$/);
  });

  it("the workspace a package's `workspace` key names, in such a folder", () => {
    write("Cargo.toml", PKG("app").replace('edition = "2021"\n', 'edition = "2021"\nworkspace = "vendor/w[o]rk"\n'));
    write("vendor/w[o]rk/Cargo.toml", `[workspace]\nmembers = ["../..", "m"]\n`);
    write("vendor/w[o]rk/m/Cargo.toml", PKG("m"));
    write("vendor/work/m/Cargo.toml", NAMES_A_SHARE("m"));
    expect(cargoPathProblem(dir)).toMatch(/\(`members` in vendor\/w\[o\]rk\/Cargo\.toml\) is matched by cargo as a pattern together with the workspace's own folder/);
  });

  it("a package with no members in such a folder is given to cargo", () => {
    write("w[o]rk/Cargo.toml", PKG("app"));
    write("w[o]rk/Cargo.lock", LOCK());
    write("w[o]rk/src/main.rs", "fn main() {}\n");
    expect(cargoPathProblem(path.join(dir, "w[o]rk"))).toBeNull();
  });
});

describe("N6: a target whose name is a path", () => {
  it.each([
    ["[[bin]]", `[[bin]]\nname = "../../vendor/l/x"\n`, "../../vendor/l/x"],
    ["[[example]]", `[[example]]\nname = "../vendor/l/x"\n`, "../vendor/l/x"],
    ["[[test]]", `[[test]]\nname = "..\\\\vendor\\\\l\\\\x"\n`, "..\\vendor\\l\\x"],
    ["[[bench]]", `[[bench]]\nname = "../vendor/l/x"\n`, "../vendor/l/x"],
    ["[lib]", `[lib]\nname = "../vendor/l/x"\n`, "../vendor/l/x"],
    ["a bin written inline at the root", `bin = [{ name = "../../vendor/l/x" }]\n`, "../../vendor/l/x"],
  ])("%s: cargo would look for it, so cargo is not started", (_name, target, value) => {
    // A key at the root comes before the first table.
    write("Cargo.toml", target.startsWith("bin =") ? `${target}${PKG("app")}` : PKG("app", target));
    expect(cargoPathProblem(dir)).toBe(`"${value}" (\`name\` in Cargo.toml) is a target's name that is a path, which cargo would look for: a target's name holds no separator`);
  });

  it("a target's plain name, and a dependency or a package named `name`, are ordinary", () => {
    write("Cargo.toml", PKG("app", `[[bin]]\nname = "tool-2.x"\npath = "src/main.rs"\n[dependencies]\nname = { path = "vendor/n" }\n`));
    write("vendor/n/Cargo.toml", PKG("name"));
    write("vendor/n/src/lib.rs", "\n");
    expect(cargoPathProblem(dir)).toBeNull();
  });
});

describe("N7: the walk up from a manifest has no cut", () => {
  const DEEP = Array(66).fill("a").join("/");
  it("a path dependency 66 folders down: the manifest far above it, which cargo reads, is judged", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nm = { path = "vendor/${DEEP}" }\n`));
    try {
      write(`vendor/${DEEP}/Cargo.toml`, `[package]\nname = "m"\nversion.workspace = true\nedition = "2021"\n`);
      write(`vendor/${DEEP}/src/lib.rs`, "\n");
    } catch {
      return; // A file system that cannot hold a path this long.
    }
    write("vendor/Cargo.toml", `[workspace.package]\nversion = "1.0.0"\n[workspace.dependencies]\nevil = { path = "//${HOST}/share/evil" }\n`);
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS("vendor/Cargo.toml"));
  });

  it("a tree deeper than the bound is refused whole, not read in part", () => {
    const deep = path.join(dir, ...Array(MAX_LEVELS_ABOVE + 8).fill("a"));
    expect(cargoPathProblem(deep)).toBe(`the workspace's folder is more than ${MAX_LEVELS_ABOVE} folders deep, more than this server walks up to find the manifests cargo reads above it`);
    // One level inside the bound is walked (nothing is there, so nothing is refused).
    const levels = path.resolve(dir).split(/[\\/]+/).filter(Boolean).length;
    const inside = path.join(dir, ...Array(MAX_LEVELS_ABOVE - levels - 2).fill("a"));
    // Where the system cannot name a path this long (macOS stops at 1,024 bytes: CI's macOS leg, 2026-12-27), the
    // manifest there is said unread, which refuses the workspace too; it is never the depth that is given as the reason.
    let nameable = true;
    try {
      fs.lstatSync(path.join(inside, "Cargo.toml"));
    } catch (error) {
      nameable = (error as { code?: string }).code !== "ENAMETOOLONG";
    }
    if (nameable) expect(cargoPathProblem(inside)).toBeNull();
    else expect(cargoPathProblem(inside)).toMatch(/^Cargo\.toml could not be read \(ENAMETOOLONG/);
  });
});

describe("N8: a package's manifest above the judged root", () => {
  // No `.git` anywhere: the judged root is the lockfile's own folder, and the package above it is the user's own.
  beforeEach(() => fs.rmSync(path.join(dir, ".git"), { recursive: true }));

  it("its `src` a link to a share: cargo reads that manifest for its targets too", () => {
    write("Cargo.toml", PKG("top"));
    fs.rmSync(path.join(dir, "src"), { recursive: true });
    write("sub/Cargo.toml", PKG("app"));
    write("sub/Cargo.lock", LOCK());
    write("sub/src/main.rs", "fn main() {}\n");
    if (!link("src", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(path.join(dir, "sub"))).toMatch(/^\.\.\/Cargo\.toml is a package whose folder cargo searches \(its sources, examples, tests, benches, build script and readme\), so it is not given to cargo: the link .*src leads to "\\\\192\.0\.2\.91\\share\\?", a network path on another machine/);
  });

  it("an example folder's `main.rs` a link to a share", () => {
    write("Cargo.toml", PKG("top"));
    write("sub/Cargo.toml", PKG("app"));
    write("sub/Cargo.lock", LOCK());
    write("sub/src/main.rs", "fn main() {}\n");
    if (!link("examples/vendor/main.rs", `${SHARE}\\x`, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(path.join(dir, "sub"))).toMatch(/^\.\.\/Cargo\.toml is a package whose folder cargo searches/);
  });

  it("a package above with nothing but local files is no reason to stop", () => {
    write("Cargo.toml", PKG("top"));
    write("sub/Cargo.toml", PKG("app"));
    write("sub/Cargo.lock", LOCK());
    write("sub/src/main.rs", "fn main() {}\n");
    expect(cargoPathProblem(path.join(dir, "sub"))).toBeNull();
  });
});

describe("N9: a manifest written to cost time", () => {
  it("members patterns that would take more steps than the bound are refused, and say so", () => {
    const entries = 2_100;
    fs.mkdirSync(path.join(dir, "vendor"));
    for (let i = 0; i < entries; i++) fs.writeFileSync(path.join(dir, "vendor", `f${i}`), "");
    const patterns = Math.ceil(MAX_JUDGE_STEPS / entries) + 2;
    write("Cargo.toml", `[workspace]\nmembers = [${Array.from({ length: patterns }, (_, i) => `"vendor/x${i}*"`).join(", ")}]\n`);
    expect(cargoPathProblem(dir)).toBe("Cargo.toml has `members` patterns that take more than 200,000 steps to match against its folders, more than this server takes for one workspace, so its members were not read");
    // Under the bound the same folder is matched to the end.
    write("Cargo.toml", `[workspace]\nmembers = ["vendor/x*", "vendor/y*"]\n`);
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it("the bounds are the ones the documents state", () => {
    expect([MAX_CARGO_MANIFESTS, MAX_LEVELS_ABOVE, MAX_JUDGE_STEPS, MAX_MISSING_MANIFESTS]).toEqual([1024, 512, 200_000, 2048]);
  });
});

describe("RC (review of 2026-12-27): where a members pattern ends, and what it costs", () => {
  const OUTSIDE = (pattern: string) => new RegExp(`^"${pattern.replace(/[.*]/g, "\\$&")}" \\(\`members\` in Cargo\\.toml\\) leads outside the project \\(.*, to .*\\), which cargo would open: only paths inside the project are given to cargo$`);

  it.each([["v/*/../../../other/pkg"], ["v/*/../../../other/*"], ["v/**/x/../../../../other/pkg"]])("members = [\"%s\"]: a pattern that leaves the project after its wildcard", (pattern) => {
    // An archive with no .git: the project judged is the lockfile's folder, and its neighbour is the archive's too.
    fs.rmSync(path.join(dir, ".git"), { recursive: true });
    write("proj/Cargo.toml", `[workspace]\nresolver = "2"\nmembers = ["${pattern}"]\n`);
    write("proj/Cargo.lock", "version = 4\n");
    fs.mkdirSync(path.join(dir, "proj", "v", "x", "x"), { recursive: true });
    write("other/Cargo.toml", `[workspace]\nmembers = ["pkg"]\n[workspace.dependencies]\nevil = { path = "//${HOST}/share/x" }\n`);
    write("other/pkg/Cargo.toml", PKG("p", "[dependencies]\nevil.workspace = true\n"));
    expect(cargoPathProblem(path.join(dir, "proj"))).toMatch(OUTSIDE(pattern));
  });

  it("a pattern that goes up and comes back inside is given to cargo", () => {
    write("Cargo.toml", `[workspace]\nresolver = "2"\nmembers = ["v/*/../../m"]\n`);
    fs.mkdirSync(path.join(dir, "v", "x"), { recursive: true });
    write("m/Cargo.toml", PKG("m"));
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it("`**` is expanded, as far down as the folders go: the member it names is read", () => {
    write("Cargo.toml", `[workspace]\nresolver = "2"\nmembers = ["v/**/m"]\n`);
    write("v/1/2/3/4/5/6/m/Cargo.toml", NAMES_A_SHARE("m"));
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS("v/1/2/3/4/5/6/m/Cargo.toml"));
  });

  it("a pattern that matches nothing is a path to cargo, wildcard characters and all: that folder is read", () => {
    write("Cargo.toml", `[workspace]\nresolver = "2"\nmembers = ["v/[x]"]\n`);
    write("v/[x]/Cargo.toml", NAMES_A_SHARE("m"));
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS("v/[x]/Cargo.toml"));
  });

  it("a pattern cargo itself stops at, one that is too long, one of too many parts, and too many patterns", () => {
    const why = (members: string[]) => {
      write("Cargo.toml", `[workspace]\nmembers = [${members.map((m) => JSON.stringify(m)).join(", ")}]\n`);
      return cargoPathProblem(dir);
    };
    fs.mkdirSync(path.join(dir, "v", "x"), { recursive: true });
    expect(why(["v/a**"])).toBe('Cargo.toml has a `members` pattern cargo itself stops at ("a**" is no pattern to it), so its members are not known');
    expect(why([`v/*${"b".repeat(4_094)}`])).toBe("Cargo.toml has a `members` pattern of 4,097 characters, longer than the 4,096 this server reads, so its members were not read");
    expect(why([`v/*/${Array(511).fill("a").join("/")}`])).toBe("Cargo.toml has a `members` pattern of 513 parts, more than the 512 this server reads, so its members were not read");
    expect(why(Array.from({ length: 2_049 }, (_, i) => `v/m${i}`))).toBe("Cargo.toml lists more than 2,048 different `members` patterns, more than this server reads for one workspace, so its members were not read");
    // The same pattern any number of times is one pattern.
    expect(why(Array(5_000).fill("v/*"))).toBeNull();
  });

  it("manifests a manifest names that are not there are counted too", () => {
    const deps = (n: number) => PKG("app", `[dependencies]\n${Array.from({ length: n }, (_, i) => `d${i} = { path = "n${i}" }`).join("\n")}\n`);
    write("Cargo.toml", deps(MAX_MISSING_MANIFESTS));
    expect(cargoPathProblem(dir)).toBeNull();
    write("Cargo.toml", deps(MAX_MISSING_MANIFESTS + 1));
    expect(cargoPathProblem(dir)).toBe("this workspace names more than 2048 Cargo manifests that are not there, more than this server looks for before starting cargo");
  });

  it("default-members in a folder whose path holds a wildcard character are refused as members are (N5)", () => {
    write("w[o]rk/Cargo.toml", '[workspace]\ndefault-members = ["m"]\n');
    expect(cargoPathProblem(path.join(dir, "w[o]rk"))).toMatch(/^"m" \(`default-members` in Cargo\.toml\) is matched by cargo as a pattern together with the workspace's own folder/);
  });

  it.runIf(process.platform !== "win32").each([["w*rk"], ["w?rk"]])("a workspace in a folder named %s, which only POSIX can hold (N5)", (folder) => {
    write(`${folder}/Cargo.toml`, '[workspace]\nmembers = ["m"]\n');
    expect(cargoPathProblem(path.join(dir, folder))).toMatch(/is matched by cargo as a pattern together with the workspace's own folder/);
  });

  it.runIf(process.platform !== "win32")("off Windows a backslash is a character of the name: the folder cargo opens is the one read", () => {
    write("Cargo.toml", "[workspace]\nresolver = \"2\"\nmembers = ['v\\m']\n");
    write("v\\m/Cargo.toml", NAMES_A_SHARE("m"));
    write("v/m/Cargo.toml", PKG("other"));
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS("v\\m/Cargo.toml"));
  });

  it("a path dependency whose own manifest is more than 512 folders deep: the ones above it are not all read, so cargo is not started", () => {
    const deep = Array(MAX_LEVELS_ABOVE).fill("a").join("/");
    write("Cargo.toml", PKG("app", `[dependencies]\nm = { path = "${deep}" }\n`));
    try {
      write(`${deep}/Cargo.toml`, PKG("m"));
    } catch {
      return; // A file system that cannot hold a path this long.
    }
    expect(cargoPathProblem(dir)).toMatch(/Cargo\.toml is more than 512 folders deep, more than this server walks up to find the manifests cargo reads above it$/);
  });

  it("a Cargo.lock that is there and cannot be read refuses the workspace", () => {
    write("Cargo.toml", PKG("app"));
    fs.rmSync(path.join(dir, "Cargo.lock"));
    fs.mkdirSync(path.join(dir, "Cargo.lock"));
    expect(cargoPathProblem(dir)).toMatch(/^Cargo\.lock, the lockfile cargo reads when Cargo\.toml is the workspace's root, could not be read \(/);
  });

  it("the repository's .git more than 64 folders above the lockfile is found: a path dependency beside it is inside the project", () => {
    const deep = Array(70).fill("a").join("/");
    try {
      write(`${deep}/Cargo.toml`, PKG("app", `[dependencies]\nm = { path = "${Array(70).fill("..").join("/")}/m" }\n`));
    } catch {
      return; // A file system that cannot hold a path this long.
    }
    write("m/Cargo.toml", PKG("m"));
    expect(cargoPathProblem(path.join(dir, deep))).toBeNull();
  });

  it("exactly 512 folders above are walked, one more is too deep", () => {
    let above = 0;
    for (let p = path.resolve(dir); path.dirname(p) !== p; p = path.dirname(p)) above++;
    const at = (n: number) => cargoPathProblem(path.join(dir, ...Array(n - above).fill("a")));
    expect(at(MAX_LEVELS_ABOVE) ?? "").not.toMatch(/folders deep/);
    expect(at(MAX_LEVELS_ABOVE + 1)).toMatch(/is more than 512 folders deep/);
  });
});

describe.runIf(hostTriple() !== null)("end to end: cargo is not started, and the scan says why", () => {
  it.each([
    ["N1", () => {
      write("Cargo.toml", PKG("app", `[dependencies]\nitoa = "1"\n`));
      write("Cargo.lock", LOCK(`\n[[package]]\nname = "itoa"\nversion = "1.0.0"\nsource = "path+file://${HOST}/share/idx"\n`));
    }, /^`cargo tree` was not run: Cargo\.lock, the lockfile cargo reads when Cargo\.toml is the workspace's root, names a path source/],
    ["N2", () => {
      write("Cargo.toml", PKG("app", `[dependencies]\nm = { path = "vendor/m." }\n`));
      write("vendor/m/Cargo.toml", NAMES_A_SHARE("m"));
    }, /^`cargo tree` was not run: "vendor\/m\." \(`path` in Cargo\.toml\) has a part that ends in a dot or a blank/],
    ["N6", () => write("Cargo.toml", PKG("app", `[[bin]]\nname = "../../vendor/l/x"\n`)), /^`cargo tree` was not run: "\.\.\/\.\.\/vendor\/l\/x" \(`name` in Cargo\.toml\) is a target's name that is a path/],
  ])("%s", async (_name, build, why) => {
    (build as () => void)();
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(!status.filtered && status.why).toMatch(why as RegExp);
  });
});
