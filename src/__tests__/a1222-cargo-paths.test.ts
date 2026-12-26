// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, S3: cargo is not started for a workspace whose manifests name, as a path cargo opens on its own,
 * a network or device path, an absolute path, one outside the project, or one through a link that is not followed.
 * The scan then says what it says when cargo is absent (not platform-filtered), with that reason. An ordinary
 * workspace with path dependencies inside the project runs cargo as before.
 *
 * cargo is replaced by a stand-in child (`node -e`, _setCargoCommandForTests) that prints one crate: a started cargo
 * is seen as a child process (_lastCargoChildForTests), never by the clock. Hosts are TEST-NET (198.51.100.x).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { _lastCargoChildForTests, _resetCargoPlatformCache, _setCargoCommandForTests, cargoPlatformStatus, hostTriple, resolveActiveCratesForHost } from "../live/cargo-platform.js";
import { cargoPathProblem, MAX_CARGO_MANIFESTS, stringReach } from "../live/cargo-paths.js";
import { tomlStringValues } from "../live/toml-strings.js";
import { following, installFsSeam, through } from "./helpers/fs-reach-seam.js";

const HOST = "198.51.100.22";
let dir: string;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const PKG = (name: string, extra = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${extra}`;
const LOCK = 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n';

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-cargo-")));
  fs.mkdirSync(path.join(dir, ".git"));
  write("Cargo.lock", LOCK);
  _resetCargoPlatformCache();
  // A stand-in cargo: prints one crate line, as `cargo tree --prefix none` does.
  _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.stdout.write('app v0.1.0\\nitoa v1.0.0\\n')", "--"] });
});
afterEach(() => {
  _setCargoCommandForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

const UNC = `//${HOST}/share/x`;
/** [label, root Cargo.toml, extra files] */
const REFUSED: Array<[string, string, Record<string, string>?]> = [
  ["a path dependency on a share", PKG("app", `[dependencies]\nevil = { path = "${UNC}" }\n`)],
  ["a dev-dependency", PKG("app", `[dev-dependencies]\nevil = { path = "${UNC}" }\n`)],
  ["a build-dependency in a table of its own", PKG("app", `[build-dependencies.evil]\npath = "${UNC}"\n`)],
  ["a target-specific dependency", PKG("app", `[target.'cfg(unix)'.dependencies]\nevil = { path = "${UNC}" }\n`)],
  ["a dotted key", PKG("app", `[dependencies]\nevil.path = "${UNC}"\n`)],
  ["[workspace.dependencies]", PKG("app", `[workspace]\n[workspace.dependencies]\nevil = { path = "${UNC}" }\n[dependencies]\nevil = { workspace = true }\n`)],
  ["[patch.crates-io]", PKG("app", `[patch.crates-io]\nitoa = { path = "${UNC}" }\n`)],
  ["[replace]", PKG("app", `[replace]\n"itoa:1.0.0" = { path = "${UNC}" }\n`)],
  ["workspace members", `[workspace]\nmembers = ["${UNC}"]\n`],
  ["workspace default-members", `[workspace]\nmembers = ["a"]\ndefault-members = ["${UNC}"]\n`, { "a/Cargo.toml": PKG("a") }],
  ["package.workspace", PKG("app", `workspace = "${UNC}"\n`)],
  ["the TOML-escaped UNC spelling", PKG("app", `[dependencies]\nevil = { path = "\\\\\\\\${HOST}\\\\share\\\\x" }\n`)],
  ["a unicode-escaped UNC spelling", PKG("app", `[dependencies]\nevil = { path = "\\u005c\\u005c${HOST}\\u005cshare" }\n`)],
  ["a literal string", PKG("app", `[dependencies]\nevil = { path = '\\\\${HOST}\\share' }\n`)],
  ["the device namespace", PKG("app", `[dependencies]\nevil = { path = "//./UNC/${HOST}/share" }\n`)],
  ["GLOBALROOT", PKG("app", `[dependencies]\nevil = { path = "//?/GLOBALROOT/Device/Mup/${HOST}/share" }\n`)],
  ["a git file URL on a share", PKG("app", `[dependencies]\nevil = { git = "file://${HOST}/share/repo" }\n`)],
  ["an absolute local path", PKG("app", `[dependencies]\nevil = { path = "C:/elsewhere/evil" }\n`)],
  ["a POSIX-absolute path", PKG("app", `[dependencies]\nevil = { path = "/opt/evil" }\n`)],
  ["a path outside the project", PKG("app", `[dependencies]\nevil = { path = "../../outside" }\n`)],
  ["an absolute path inside the project", PKG("app", "[dependencies]\nevil = { path = \"ABS\" }\n")],
  ["a member's own path dependency on a share", `[workspace]\nmembers = ["crates/*"]\n`, { "crates/a/Cargo.toml": PKG("a", `[dependencies]\nevil = { path = "${UNC}" }\n`) }],
  ["a path dependency's own path dependency on a share", PKG("app", `[dependencies]\nmid = { path = "mid" }\n`), { "mid/Cargo.toml": PKG("mid", `[dependencies]\nevil = { path = "${UNC}" }\n`) }],
  ["a manifest that is not TOML this reader reads", PKG("app", `[dependencies]\nevil = { path = "${UNC}"\n`)],
];

describe("S3: cargo is not started for a manifest that would make it open a path it must not", () => {
  it.runIf(hostTriple() !== null).each(REFUSED)("%s: cargo is not started, and the scan says why", async (_label, toml, extra) => {
    write("Cargo.toml", toml.replace("ABS", path.join(dir, "inner").replace(/\\/g, "/")));
    for (const [rel, body] of Object.entries(extra ?? {})) write(rel, body);
    const seam = installFsSeam((p) => p.includes(HOST));
    let crates;
    try {
      crates = await resolveActiveCratesForHost(dir, 10_000);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(crates).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(status.filtered).toBe(false);
    expect(!status.filtered && status.why).toMatch(/^`cargo tree` was not run: /);
  });

  it.runIf(hostTriple() !== null)("an ordinary workspace, with members and path dependencies inside the project, still runs cargo", async () => {
    write("Cargo.toml", `[workspace]\nmembers = ["crates/*", "tools/cli"]\nexclude = ["crates/old"]\n\n[workspace.dependencies]\nshared = { path = "crates/shared", version = "0.1" }\n\n[patch.crates-io]\nitoa = { path = "vendor/itoa" }\n`);
    write("crates/shared/Cargo.toml", PKG("shared", `description = """A crate.\nWith "quotes" and a \\\nline end."""\nkeywords = ["con", "aux"]\n\n[lib]\npath = "src/lib.rs"\n\n[dependencies]\nitoa = "1" # a comment\nserde = { version = "1.0", features = ["derive"], optional = true }\n`));
    write("crates/app/Cargo.toml", PKG("app", `[dependencies]\nshared = { workspace = true }\nlocal = { path = "../local" }\n[[example]]\nname = "e"\npath = "../../../shared-examples/e.rs"\n[package.metadata.tool]\npath = "/usr/share/tool"\n[target.'cfg(windows)'.dependencies]\nwinapi = "0.3"\n[[bin]]\nname = "b"\npath = "src/main.rs"\n[package.metadata.deb]\nassets = [["target/release/b", "/usr/bin/", "755"]]\n[profile.release]\nlto = true\nopt-level = 3\ndate = 1979-05-27T07:32:00Z\n`));
    write("crates/local/Cargo.toml", PKG("local"));
    write("tools/cli/Cargo.toml", PKG("cli"));
    write("vendor/itoa/Cargo.toml", PKG("itoa"));
    expect(cargoPathProblem(dir)).toBeNull();
    const crates = await resolveActiveCratesForHost(dir, 10_000);
    expect(_lastCargoChildForTests()).not.toBeNull();
    expect(crates && [...crates].sort()).toEqual(["app", "itoa"]);
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: true });
  });

  it("the words: what was refused, where, and why", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nevil = { path = "${UNC}" }\n`));
    expect(cargoPathProblem(dir)).toBe(`"${UNC}" (\`path\` in Cargo.toml) is a network path on another machine, so cargo is not given it: reading it would sign in to that machine with your Windows credentials`);
    write("Cargo.toml", PKG("app", `[dependencies]\nevil = { path = "../../outside" }\n`));
    expect(cargoPathProblem(dir)).toMatch(/^"\.\.\/\.\.\/outside" \(`path` in Cargo\.toml\) leads outside the project \(.*\), which cargo would open: only paths inside the project are given to cargo$/);
  });

  it("a path dependency through a folder link to a share is not given to cargo", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nevil = { path = "vendor/evil" }\n`));
    try {
      fs.symlinkSync(`\\\\${HOST}\\share\\x`, path.join(dir, "vendor"), "dir");
    } catch {
      return;
    }
    const link = path.join(dir, "vendor");
    const seam = installFsSeam((p, fn) => p.includes(HOST) || (through(p, link) && (following(fn) || !through(link, p))));
    let problem;
    try {
      problem = cargoPathProblem(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(problem).toMatch(/^"vendor\/evil" \(`path` in Cargo\.toml\) is not given to cargo: the link .*vendor leads to ".*", a network path on another machine/);
  });

  it("a member folder that is a link to a share is not followed", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["crates/*"]\n`);
    fs.mkdirSync(path.join(dir, "crates"));
    const link = path.join(dir, "crates", "evil");
    try {
      fs.symlinkSync(`\\\\${HOST}\\share\\x`, link, "dir");
    } catch {
      return; // No symbolic-link right on this account: the other cases still run.
    }
    const seam = installFsSeam((p, fn) => p.includes(HOST) || (through(p, link) && (following(fn) || !through(link, p))));
    let problem;
    try {
      problem = cargoPathProblem(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(problem).toMatch(/^"crates\/\*" \(`members` in Cargo\.toml\) is not given to cargo: the link .*evil leads to ".*198\.51\.100\.22.*", a network path on another machine/);
  });

  it(`a workspace of exactly ${MAX_CARGO_MANIFESTS} manifests is given to cargo: folders above them with no Cargo.toml are not counted (review E, E4)`, () => {
    // zed (248 members) was refused at a usual clone depth: every Cargo.toml path looked for above the lockfile and above
    // each member counted toward the bound, most of them not there.
    write("Cargo.toml", `[workspace]\nmembers = ["c/*/*"]\n`);
    for (let i = 0; i < MAX_CARGO_MANIFESTS - 1; i++) write(`c/g${i % 7}/m${i}/Cargo.toml`, PKG(`m${i}`));
    expect(cargoPathProblem(dir)).toBeNull();
  }, 120_000);

  it(`a workspace of more than ${MAX_CARGO_MANIFESTS} manifests is not given to cargo`, () => {
    // One pattern past the bound, and (each pattern under it) members whose path dependencies take the count past it.
    write("Cargo.toml", `[workspace]\nmembers = ["c/*"]\n`);
    for (let i = 0; i <= MAX_CARGO_MANIFESTS; i++) write(`c/m${i}/Cargo.toml`, PKG(`m${i}`));
    expect(cargoPathProblem(dir)).toMatch(new RegExp(`matches more than ${MAX_CARGO_MANIFESTS} folders`));
    fs.rmSync(path.join(dir, "c"), { recursive: true });
    const half = Math.ceil(MAX_CARGO_MANIFESTS / 2) + 1;
    for (let i = 0; i < half; i++) {
      write(`c/m${i}/Cargo.toml`, PKG(`m${i}`, `[dependencies]\nd${i} = { path = "../../d/d${i}" }\n`));
      write(`d/d${i}/Cargo.toml`, PKG(`d${i}`));
    }
    expect(cargoPathProblem(dir)).toBe(`this workspace would load more than ${MAX_CARGO_MANIFESTS} Cargo manifests, more than this server judges before starting cargo`);
  }, 120_000);

  it("a workspace root above the manifest (the one cargo looks for) is judged too", () => {
    fs.rmSync(path.join(dir, "Cargo.lock"));
    write("Cargo.toml", `[workspace]\nmembers = ["sub", "${UNC}"]\n`);
    write("sub/Cargo.toml", PKG("sub"));
    write("sub/Cargo.lock", LOCK);
    expect(cargoPathProblem(path.join(dir, "sub"))).toMatch(/^"\/\/198\.51\.100\.22\/share\/x" \(`members` in \.\.\/Cargo\.toml\) is a network path/);
  });
});

describe("the TOML reader and the URL rule", () => {
  it("reads every string with its key and table", () => {
    expect(tomlStringValues(`a = "x" # c\n[t.'q.k']\nb.c = ['y', """z\nw"""]\nd = { e = "v", f = [1, 2.5, "g"] }\n[[arr]]\nh = 'i'\n`)).toEqual([
      { table: "", key: "a", value: "x" },
      { table: "t.q.k.b", key: "c", value: "y" },
      { table: "t.q.k.b", key: "c", value: "z\nw" },
      { table: "t.q.k.d", key: "e", value: "v" },
      { table: "t.q.k.d", key: "f", value: "g" },
      { table: "arr", key: "h", value: "i" },
    ]);
    expect(tomlStringValues(`a = "\\\\\\\\h\\\\s"`)).toEqual([{ table: "", key: "a", value: "\\\\h\\s" }]);
    expect(tomlStringValues(`a = "\\u005c"`)).toEqual([{ table: "", key: "a", value: "\\" }]);
    for (const bad of [`a = "open`, `a = "\\q"`, `a = { b = "c"`, `[t`, `a "b"`, `a = "x" b = "y"`]) expect(tomlStringValues(bad), bad).toBeNull();
  });

  it("a file: URL is judged by the path it names", () => {
    expect(stringReach(`file://${HOST}/share/x`).kind).toBe("network");
    expect(stringReach(`file:////${HOST}/share/x`).kind).toBe("network");
    expect(stringReach("file:///C:/x").kind).toBe("local");
    expect(stringReach("file://localhost/C:/x").kind).toBe("local");
    expect(stringReach(`file://${HOST}%2Fshare`).kind).toBe("network");
    expect(stringReach("https://github.com/x/y").kind).toBe("local");
  });
});
