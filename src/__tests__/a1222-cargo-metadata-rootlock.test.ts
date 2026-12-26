// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22 (independent, on 0c73361), F1 and F2. Both are in 6.7.2 too, and both let cargo, started by
 * the first vulnerability_scan with no tool argument, open a path the repository chose.
 *
 * F1: cargoPathProblem took a string for a path only when its table had no part named `metadata`. That was meant for
 * `[package.metadata]` and `[workspace.metadata]`, which cargo never reads, but it matched a dependency NAMED
 * `metadata` too (`[dependencies] metadata = { path = "vendor/m" }`: the table is `dependencies.metadata`). Such a
 * dependency's manifest was never read and its path was held to no rule, so `vendor/m/Cargo.toml` could name a share
 * (cargo 1.97, measured: `openat("//192.0.2.77/share/evil/Cargo.toml")`), or the path could lead outside the project
 * or through a link to a share.
 *
 * F2: the lockfile cargo reads is the workspace ROOT's. A root that is a package has every link in its folder judged
 * (packageLinkProblem); a virtual root (`[workspace]` only) had none, so a `Cargo.lock` beside it that is a link to a
 * share was followed by cargo (measured: statx and openat of `<root>/Cargo.lock` before anything else). The root is
 * the one a package's `workspace = "vendor/ws"` names, in a folder the start-up walk does not judge, or it is above a
 * folder that is a repository of its own (a submodule), above which the walk reads nothing. (A root above the server's
 * folder inside one repository is stopped earlier: the walk judges the links of the folders above, up to `.git`.)
 *
 * F3: cargo expands `members` with the glob crate, which also reads classes (`[ab]`, `[a-z]`, `[!x]`) and whose `?` is
 * one character. The judge's matcher knew `*` and `?` only, and counted UTF-16 units: `members = ["vendo[r]/evil"]`
 * named a folder that is not there, and `members = ["vendor/?"]` did not match a folder named with one character
 * outside the basic plane. Either way no member was read, and cargo loaded the member's manifest (measured:
 * `openat(".../vendor/<U+1F600>/Cargo.toml")`, and the share that manifest names).
 *
 * cargo is a stand-in child (_setCargoCommandForTests), as in a1222-cargo-targets. Hosts are TEST-NET.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { _lastCargoChildForTests, _resetCargoPlatformCache, _setCargoCommandForTests, cargoPlatformStatus, hostTriple, resolveActiveCratesForHost } from "../live/cargo-platform.js";
import { cargoPathProblem } from "../live/cargo-paths.js";

const HOST = "192.0.2.77";
const SHARE = `\\\\${HOST}\\share`;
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
    return false; // No symbolic-link right on this account: the case is skipped.
  }
};
const PKG = (name: string, extra = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${extra}`;
/** A package whose own manifest names a share: read, it stops cargo; never read, cargo opens the share. */
const NAMES_A_SHARE = (name: string) => PKG(name, `[dependencies]\nevil = { path = "//${HOST}/share/evil" }\n`);

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-cargo-metadata-")));
  fs.mkdirSync(path.join(dir, ".git"));
  write("Cargo.lock", "version = 4\n");
  write("src/main.rs", "fn main() {}\n");
  _resetCargoPlatformCache();
  _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.stdout.write('app v0.1.0\\n')", "--"] });
});
afterEach(() => {
  _setCargoCommandForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

/** [label, what the root manifest holds after its [package] table] */
const NAMED_METADATA: Array<[string, string]> = [
  ["an inline table in [dependencies]", `[dependencies]\nmetadata = { path = "vendor/m" }\n`],
  ["a [dependencies.metadata] table", `[dependencies.metadata]\npath = "vendor/m"\n`],
  ["a dotted key", `[dependencies]\nmetadata.path = "vendor/m"\n`],
  ["a renamed package under that key", `[dependencies]\nmetadata = { path = "vendor/m", package = "innocent" }\n`],
  ["[dev-dependencies]", `[dev-dependencies]\nmetadata = { path = "vendor/m" }\n`],
  ["[build-dependencies]", `[build-dependencies]\nmetadata = { path = "vendor/m" }\n`],
  ["a target's dependencies", `[target.'cfg(windows)'.dependencies]\nmetadata = { path = "vendor/m" }\n`],
  ["[patch.crates-io]", `[patch.crates-io]\nmetadata = { path = "vendor/m" }\n`],
];

describe("F1: a path dependency named `metadata` is a path dependency", () => {
  it.each(NAMED_METADATA)("%s: its manifest is read, and a share it names stops cargo", (_label, deps) => {
    write("Cargo.toml", PKG("app", deps));
    write("vendor/m/Cargo.toml", NAMES_A_SHARE("metadata"));
    write("vendor/m/src/lib.rs", "\n");
    expect(cargoPathProblem(dir)).toBe(
      `"//${HOST}/share/evil" (\`path\` in vendor/m/Cargo.toml) is a network path on another machine, so cargo is not given it: reading it would sign in to that machine with your Windows credentials`,
    );
  });

  it("[workspace.dependencies] metadata, inherited by a member", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["app"]\nresolver = "2"\n[workspace.dependencies]\nmetadata = { path = "vendor/m" }\n`);
    write("app/Cargo.toml", PKG("app", `[dependencies]\nmetadata = { workspace = true }\n`));
    write("app/src/main.rs", "fn main() {}\n");
    write("vendor/m/Cargo.toml", NAMES_A_SHARE("metadata"));
    expect(cargoPathProblem(dir)).toMatch(/^"\/\/192\.0\.2\.77\/share\/evil" \(`path` in vendor\/m\/Cargo\.toml\) is a network path on another machine/);
  });

  it("its path is held to the rules of any path: not outside the project, not absolute", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nmetadata = { path = "../../outside" }\n`));
    expect(cargoPathProblem(dir)).toMatch(/^"\.\.\/\.\.\/outside" \(`path` in Cargo\.toml\) leads outside the project /);
    write("Cargo.toml", PKG("app", `[dependencies.metadata]\npath = "/abs/elsewhere"\n`));
    expect(cargoPathProblem(dir)).toMatch(/^"\/abs\/elsewhere" \(`path` in Cargo\.toml\) is an absolute path/);
  });

  it("its path is not followed through a link to a share", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nmetadata = { path = "vendor/l/m" }\n`));
    if (!link("vendor/l", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    // Windows reads a folder link to a share's root back with a closing separator (`\\host\share\`); other platforms as written.
    expect(cargoPathProblem(dir)).toMatch(/^"vendor\/l\/m" \(`path` in Cargo\.toml\) is not given to cargo: the link .*l leads to "\\\\192\.0\.2\.77\\share\\?", a network path on another machine/);
  });

  it.runIf(hostTriple() !== null)("end to end: the scan's platform filter does not start cargo, and says why", async () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nmetadata = { path = "vendor/m" }\n`));
    write("vendor/m/Cargo.toml", NAMES_A_SHARE("metadata"));
    const crates = await resolveActiveCratesForHost(dir, 10_000);
    expect(crates).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(!status.filtered && status.why).toMatch(/^`cargo tree` was not run: "\/\/192\.0\.2\.77\/share\/evil" \(`path` in vendor\/m\/Cargo\.toml\) is a network path/);
  });

  it("what cargo never reads is still no path: [package.metadata] and [workspace.metadata], in every spelling", () => {
    write(
      "Cargo.toml",
      PKG(
        "app",
        `[package.metadata.docs.rs]\npath = "../../outside"\nmembers = ["/abs"]\n[workspace]\n[workspace.metadata.release]\npath = "../../also-outside"\nworkspace = "/abs"\n`,
      ),
    );
    expect(cargoPathProblem(dir)).toBeNull();
    write("Cargo.toml", `package = { name = "app", version = "0.1.0", metadata = { x = { path = "../../outside" } } }\nworkspace.metadata.y.path = "/abs"\n`);
    expect(cargoPathProblem(dir)).toBeNull();
    write("Cargo.toml", `[project]\nname = "app"\nversion = "0.1.0"\n[project.metadata]\npath = "../../outside"\n`);
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it("a share named under [package.metadata] is still refused as a spelling, whatever its key", () => {
    write("Cargo.toml", PKG("app", `[package.metadata.x]\nanything = "//${HOST}/share/x"\n`));
    expect(cargoPathProblem(dir)).toMatch(/^"\/\/192\.0\.2\.77\/share\/x" \(`anything` in Cargo\.toml\) is a network path on another machine/);
  });
});

describe("F2: the workspace root's Cargo.lock is judged, also beside a virtual root", () => {
  const esc = (text: string) => text.replace(/[.*+?^$()|[\]{}\\]/g, "\\$&");
  const LOCK_WORDS = (lock: string, manifest: string) =>
    new RegExp(
      `^${esc(lock)} is the lockfile cargo reads when ${esc(manifest)} is the workspace's root, so the workspace is not given to cargo: the link .*Cargo\\.lock leads to "${esc(`${SHARE}\\Cargo.lock`)}", a network path on another machine`,
    );

  it("a virtual root above a folder that is a repository of its own (a submodule): the start-up walk reads nothing above it", () => {
    fs.mkdirSync(path.join(dir, "app", ".git"), { recursive: true });
    write("app/Cargo.toml", PKG("app"));
    write("app/Cargo.lock", "version = 4\n");
    write("app/src/main.rs", "fn main() {}\n");
    write("Cargo.toml", `[workspace]\nmembers = ["app"]\nresolver = "2"\n`);
    fs.rmSync(path.join(dir, "Cargo.lock"));
    if (!link("Cargo.lock", `${SHARE}\\Cargo.lock`, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(path.join(dir, "app"))).toMatch(LOCK_WORDS("../Cargo.lock", "../Cargo.toml"));
  });

  it("the root a package's `workspace` key names, in a folder the start-up walk does not read", () => {
    write("Cargo.toml", PKG("app", `workspace = "vendor/ws"\n`));
    write("vendor/ws/Cargo.toml", `[workspace]\nmembers = ["../.."]\nresolver = "2"\n`);
    if (!link("vendor/ws/Cargo.lock", `${SHARE}\\Cargo.lock`, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(LOCK_WORDS("vendor/ws/Cargo.lock", "vendor/ws/Cargo.toml"));
  });

  it.runIf(hostTriple() !== null)("end to end: cargo is not started", async () => {
    write("Cargo.toml", PKG("app", `workspace = "vendor/ws"\n`));
    write("vendor/ws/Cargo.toml", `[workspace]\nmembers = ["../.."]\nresolver = "2"\n`);
    if (!link("vendor/ws/Cargo.lock", `${SHARE}\\Cargo.lock`, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(!status.filtered && status.why).toMatch(/^`cargo tree` was not run: vendor\/ws\/Cargo\.lock is the lockfile cargo reads/);
  });

  it("a Cargo.lock that is a link to a local file, and a workspace with no link at all, are still given to cargo", () => {
    write("app/Cargo.toml", PKG("app"));
    write("app/Cargo.lock", "version = 4\n");
    write("app/src/main.rs", "fn main() {}\n");
    write("Cargo.toml", `[workspace]\nmembers = ["app"]\nresolver = "2"\n`);
    expect(cargoPathProblem(path.join(dir, "app"))).toBeNull();
    write("locks/Cargo.lock", "version = 4\n");
    fs.rmSync(path.join(dir, "Cargo.lock"));
    if (!link("Cargo.lock", path.join(dir, "locks", "Cargo.lock"), "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(path.join(dir, "app"))).toBeNull();
  });
});

describe("F3: a `members` pattern names the folders cargo's glob names, or cargo is not started", () => {
  const SHARE_WORDS = (manifest: string) =>
    `"//${HOST}/share/evil" (\`path\` in ${manifest}) is a network path on another machine, so cargo is not given it: reading it would sign in to that machine with your Windows credentials`;

  it.each([["vendo[r]/evil"], ["vendor/[a-z]vil"], ["vendor/[!x]*"], ["[v]endor/e?il"], ["vendor/evi[l]"]])("members = [\"%s\"]: a class is not expanded, so cargo is not given the workspace", (pattern) => {
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["${pattern}"]\n`));
    write("vendor/evil/Cargo.toml", NAMES_A_SHARE("evilmember"));
    write("vendor/evil/src/lib.rs", "\n");
    expect(cargoPathProblem(dir)).toBe(`"${pattern}" (\`members\` in Cargo.toml) uses a "[...]" class, which this server does not expand, so the manifests cargo would load are not known`);
  });

  it("default-members with a class is refused the same way", () => {
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendor/evil"]\ndefault-members = ["vendo[r]/evil"]\n`));
    write("vendor/evil/Cargo.toml", PKG("evilmember"));
    expect(cargoPathProblem(dir)).toMatch(/^"vendo\[r\]\/evil" \(`default-members` in Cargo\.toml\) uses a "\[\.\.\.\]" class/);
  });

  it("`?` is one character, also one outside the basic plane: the member is read", () => {
    const name = "\u{1F600}"; // one character, two UTF-16 units
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendor/?"]\n`));
    try {
      write(`vendor/${name}/Cargo.toml`, NAMES_A_SHARE("evilmember"));
    } catch {
      return; // A file system that cannot hold the name: nothing to match.
    }
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS(`vendor/${name}/Cargo.toml`));
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendor/*?"]\n`));
    expect(cargoPathProblem(dir)).toBe(SHARE_WORDS(`vendor/${name}/Cargo.toml`));
    // Two characters are not one.
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendor/?"]\n`));
    fs.renameSync(path.join(dir, "vendor", name), path.join(dir, "vendor", `${name}${name}`));
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it.runIf(hostTriple() !== null)("end to end: cargo is not started for a class pattern, and the scan says why", async () => {
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["vendo[r]/evil"]\n`));
    write("vendor/evil/Cargo.toml", NAMES_A_SHARE("evilmember"));
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(!status.filtered && status.why).toBe('`cargo tree` was not run: "vendo[r]/evil" (`members` in Cargo.toml) uses a "[...]" class, which this server does not expand, so the manifests cargo would load are not known');
  });

  it("`*` and `?` still expand as before: ordinary workspaces are given to cargo", () => {
    write("Cargo.toml", PKG("app", `[workspace]\nmembers = ["crates/*", "c?", "g/*/inner"]\n`));
    for (const m of ["crates/a", "crates/.hidden", "c1", "g/x/inner"]) {
      write(`${m}/Cargo.toml`, PKG(m.replace(/[^a-z0-9]/g, "")));
      write(`${m}/src/lib.rs`, "\n");
    }
    expect(cargoPathProblem(dir)).toBeNull();
    // Each of them is read: a share named in any one stops cargo.
    for (const m of ["crates/a", "crates/.hidden", "c1", "g/x/inner"]) {
      write(`${m}/Cargo.toml`, NAMES_A_SHARE("m"));
      expect(cargoPathProblem(dir), m).toBe(SHARE_WORDS(`${m}/Cargo.toml`));
      write(`${m}/Cargo.toml`, PKG("m"));
    }
  });
});
