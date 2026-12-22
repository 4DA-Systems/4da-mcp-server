// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, review C, C1 (in 6.7.2 too): cargo does not only open the manifests cargoPathProblem judged. For
 * every package it loads it infers the targets, the build script and the readme by fixed names (`src/lib.rs`,
 * `src/main.rs`, the listings of `src/bin`, `examples`, `tests`, `benches` and each folder entry's `main.rs`,
 * `build.rs`, `README.md`). A path dependency in `vendor/` (a folder the start-up walk does not judge) whose `src`,
 * `examples`, `README.md` or `build.rs` was a link to `\\host\share` passed every manifest rule; the first
 * vulnerability_scan started cargo and cargo followed the link (netstat: 203.0.113.202:445 SYN_SENT from PID 4).
 *
 * Now every link where cargo looks inside a package is judged before cargo is started: one to a network path or a
 * device stops cargo, with the scan saying why; a link to a local folder does not. cargo is a stand-in child
 * (_setCargoCommandForTests): a started cargo is seen as a child process, never by the clock. Hosts are TEST-NET.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { _lastCargoChildForTests, _resetCargoPlatformCache, _setCargoCommandForTests, cargoPlatformStatus, hostTriple, resolveActiveCratesForHost } from "../live/cargo-platform.js";
import { cargoPathProblem } from "../live/cargo-paths.js";
import { following, installFsSeam, through } from "./helpers/fs-reach-seam.js";

const HOST = "203.0.113.77";
const SHARE = `\\\\${HOST}\\share\\x`;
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
    return false; // No symbolic-link right on this account: the case is skipped (the grammar and the walk are tested elsewhere).
  }
};
const PKG = (name: string, extra = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${extra}`;
const LOCK = 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n\n[[package]]\nname = "foo"\nversion = "0.1.0"\n';

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-cargo-targets-")));
  fs.mkdirSync(path.join(dir, ".git"));
  write("Cargo.lock", LOCK);
  write("src/main.rs", "fn main() {}\n");
  _resetCargoPlatformCache();
  _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.stdout.write('app v0.1.0\\nfoo v0.1.0\\n')", "--"] });
});
afterEach(() => {
  _setCargoCommandForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

/** [label, the package folder (a path dependency of the root package), the link in it, its kind, files the package also holds] */
const ROUTES: Array<[string, string, string, "dir" | "file", string[]]> = [
  ["src (review C's proof)", "vendor/foo", "src", "dir", []],
  ["examples", "vendor/foo", "examples", "dir", ["src/lib.rs"]],
  ["tests", "vendor/foo", "tests", "dir", ["src/lib.rs"]],
  ["benches", "vendor/foo", "benches", "dir", ["src/lib.rs"]],
  ["README.md", "vendor/foo", "README.md", "file", ["src/lib.rs"]],
  ["README (no extension)", "vendor/foo", "README", "file", ["src/lib.rs"]],
  ["build.rs", "vendor/foo", "build.rs", "file", ["src/lib.rs"]],
  ["src/lib.rs", "vendor/foo", "src/lib.rs", "file", []],
  ["src/bin", "vendor/foo", "src/bin", "dir", ["src/lib.rs"]],
  ["a binary in src/bin", "vendor/foo", "src/bin/tool.rs", "file", ["src/lib.rs"]],
  ["an example file", "vendor/foo", "examples/e.rs", "file", ["src/lib.rs"]],
  ["a test file", "vendor/foo", "tests/t.rs", "file", ["src/lib.rs"]],
  ["a bench file", "vendor/foo", "benches/b.rs", "file", ["src/lib.rs"]],
  ["an example folder's main.rs", "vendor/foo", "examples/demo/main.rs", "file", ["src/lib.rs"]],
  ["a test folder entry itself", "vendor/foo", "tests/it", "dir", ["src/lib.rs"]],
  ["a fixture folder's crate (review C's second place)", "tests/foo", "src", "dir", []],
];

describe("C1: a link to a share where cargo looks inside a package stops cargo before it starts", () => {
  it.each(ROUTES)("%s: not given to cargo, nothing followed, and the words say where", (_label, pkg, rel, kind, files) => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "${pkg}" }\n`));
    write(`${pkg}/Cargo.toml`, PKG("foo"));
    for (const f of files) write(`${pkg}/${f}`, "\n");
    if (!link(`${pkg}/${rel}`, SHARE, kind)) {
      expect(canLink).toBe(false);
      return;
    }
    const at = path.join(dir, pkg, rel);
    const seam = installFsSeam((p, fn) => p.includes(HOST) || (through(p, at) && (following(fn) || !through(at, p))));
    let problem: string | null;
    try {
      problem = cargoPathProblem(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(problem).toBe(
      `${pkg}/Cargo.toml is a package whose folder cargo searches (its sources, examples, tests, benches, build script and readme), so it is not given to cargo: the link ${at} leads to "${SHARE}", a network path on another machine: following it would sign in to that machine with your Windows credentials, so it is not followed`,
    );
  });

  it.runIf(hostTriple() !== null)("end to end: the scan's platform filter does not start cargo, and says why", async () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "vendor/foo" }\n`));
    write("vendor/foo/Cargo.toml", PKG("foo"));
    if (!link("vendor/foo/src", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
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
    expect(!status.filtered && status.why).toMatch(/^`cargo tree` was not run: vendor\/foo\/Cargo\.toml is a package whose folder cargo searches .* a network path on another machine/);
  });

  it("the package beside the lockfile is judged too (a link in the project's own src/bin)", () => {
    write("Cargo.toml", PKG("app"));
    if (!link("src/bin", SHARE, "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(/^Cargo\.toml is a package whose folder cargo searches .*the link .*bin leads to/);
  });

  it("a device path is refused as well (this machine's pipe share)", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "vendor/foo" }\n`));
    write("vendor/foo/Cargo.toml", PKG("foo"));
    if (!link("vendor/foo/README.md", "\\\\localhost\\pipe\\wkssvc", "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(dir)).toMatch(/README\.md leads to "\\\\localhost\\pipe\\wkssvc", a Windows device-namespace path/);
  });
});

describe("review E, E3: the workspace cargo takes above the lockfile when no `.git` is there, or the lockfile is in a submodule (in 6.7.2 too)", () => {
  // cargo does not stop at `.git`: started on app/Cargo.toml it takes the nearest manifest above with a [workspace] as the
  // root and loads every member, so a member in vendor/ whose src is a link to a share was followed (review E: 192.0.2.71
  // to .78, SYN_SENT on 445 from PID 4). That manifest was taken as the user's and read for its spellings only.
  const layout = (top: string, appGit: "file" | "none") => {
    fs.rmSync(path.join(dir, ".git"), { recursive: true });
    fs.rmSync(path.join(dir, "Cargo.lock"));
    write("Cargo.toml", top);
    write("app/Cargo.toml", PKG("app"));
    write("app/Cargo.lock", LOCK);
    write("app/src/main.rs", "fn main() {}\n");
    if (appGit === "file") write("app/.git", "gitdir: ../.git/modules/app\n");
    write("vendor/evil/Cargo.toml", PKG("evil"));
    return link("vendor/evil/src", SHARE, "dir");
  };
  const WS = '[workspace]\nmembers = ["app", "vendor/evil"]\n';
  for (const appGit of ["file", "none"] as const) {
    it(`a member in vendor/ whose src is a link to a share (app's .git: ${appGit})`, () => {
      if (!layout(WS, appGit)) {
        expect(canLink).toBe(false);
        return;
      }
      expect(cargoPathProblem(path.join(dir, "app"))).toMatch(/^\.\.\/vendor\/evil\/Cargo\.toml is a package whose folder cargo searches .*203\.0\.113\.77/);
    });
  }
  it("the workspace table spelled with an escape (cargo's TOML reads it as [workspace])", () => {
    if (!layout('["\\u0077orkspace"]\nmembers = ["app", "vendor/evil"]\n', "file")) {
      expect(canLink).toBe(false);
      return;
    }
    expect(cargoPathProblem(path.join(dir, "app"))).toMatch(/vendor\/evil\/Cargo\.toml is a package whose folder cargo searches/);
  });
  it("end to end: cargo is not started and nothing reaches the share", async () => {
    if (!layout(WS, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    const app = path.join(dir, "app");
    const seam = installFsSeam((p) => p.includes(HOST));
    let crates;
    try {
      crates = await resolveActiveCratesForHost(app, 10_000);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(crates).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
  });
  it("an ordinary workspace above a submodule is read and passes", () => {
    fs.rmSync(path.join(dir, ".git"), { recursive: true });
    fs.rmSync(path.join(dir, "Cargo.lock"));
    write("Cargo.toml", '[workspace]\nmembers = ["app", "vendor/ok"]\n');
    write("app/Cargo.toml", PKG("app"));
    write("app/Cargo.lock", LOCK);
    write("app/src/main.rs", "fn main() {}\n");
    write("app/.git", "gitdir: ../.git/modules/app\n");
    write("vendor/ok/Cargo.toml", PKG("ok"));
    write("vendor/ok/src/lib.rs", "\n");
    expect(cargoPathProblem(path.join(dir, "app"))).toBeNull();
  });
});

describe("C1: an ordinary package, with links to local folders, is still given to cargo", () => {
  it("vendored crates with src, examples, tests, benches, build.rs and a readme, and no links", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "vendor/foo" }\n`));
    write("vendor/foo/Cargo.toml", PKG("foo"));
    for (const f of ["src/lib.rs", "src/bin/tool.rs", "src/bin/multi/main.rs", "examples/e.rs", "examples/demo/main.rs", "tests/t.rs", "tests/data/fixture.json", "benches/b.rs", "build.rs", "README.md"]) write(`vendor/foo/${f}`, "\n");
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it("a package whose src, examples and readme are links to local folders and files", () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "vendor/foo" }\n`));
    write("vendor/foo/Cargo.toml", PKG("foo"));
    write("shared/src/lib.rs", "\n");
    write("shared/examples/demo/main.rs", "\n");
    write("shared/README.md", "\n");
    if (!link("vendor/foo/src", path.join(dir, "shared", "src"), "dir")) {
      expect(canLink).toBe(false);
      return;
    }
    link("vendor/foo/examples", path.join("..", "..", "shared", "examples"), "dir");
    link("vendor/foo/README.md", path.join(dir, "shared", "README.md"), "file");
    expect(cargoPathProblem(dir)).toBeNull();
  });

  it.runIf(hostTriple() !== null)("end to end: cargo still runs for it", async () => {
    write("Cargo.toml", PKG("app", `[dependencies]\nfoo = { path = "vendor/foo" }\n`));
    write("vendor/foo/Cargo.toml", PKG("foo"));
    write("vendor/foo/src/lib.rs", "\n");
    write("vendor/foo/build.rs", "fn main() {}\n");
    const crates = await resolveActiveCratesForHost(dir, 10_000);
    expect(_lastCargoChildForTests()).not.toBeNull();
    expect(crates && [...crates].sort()).toEqual(["app", "foo"]);
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: true });
  });
});

describe("review D, D1: the manifests cargo opens above a path dependency, and a package under the old [project] table (in 6.7.2 too)", () => {
  // cargo 1.97 still loads `[project]` as a package, and a path dependency that is no member of a workspace and inherits a
  // field (`version.workspace = true`) makes cargo look for its workspace from its own folder up: it opens every Cargo.toml
  // between it and the root. Each layout made cargo connect to the share (netstat, review D: 198.51.100.205 to .217).
  const ROOT_PKG = PKG("app", '\n[dependencies]\nfoo = { path = "vendor/foo" }\n');
  it("a package under [project] whose src is a link to a share", () => {
    write("Cargo.toml", ROOT_PKG);
    write("vendor/foo/Cargo.toml", '[project]\nname = "foo"\nversion = "0.1.0"\nedition = "2021"\n');
    if (!link("vendor/foo/src", SHARE, "dir")) return;
    expect(cargoPathProblem(dir)).toMatch(/vendor\/foo\/Cargo\.toml is a package whose folder cargo searches .*the link .*src leads to "\\\\203\.0\.113\.77/);
  });
  it("the manifest above an inheriting path dependency is a file link to a share", () => {
    write("Cargo.toml", ROOT_PKG);
    write("vendor/foo/Cargo.toml", '[package]\nname = "foo"\nversion.workspace = true\nedition = "2021"\n');
    write("vendor/foo/src/lib.rs", "");
    if (!link("vendor/Cargo.toml", `\\\\${HOST}\\share\\Cargo.toml`, "file")) return;
    expect(cargoPathProblem(dir)).toMatch(/vendor\/Cargo\.toml/);
    expect(cargoPathProblem(dir)).toMatch(/203\.0\.113\.77/);
  });
  it("the manifest above an inheriting path dependency names a share in [workspace.dependencies]", () => {
    write("Cargo.toml", ROOT_PKG);
    write("vendor/Cargo.toml", `[workspace]\nmembers = []\n\n[workspace.package]\nversion = "0.1.0"\n\n[workspace.dependencies]\nbar = { path = "//${HOST}/share/bar" }\n`);
    write("vendor/foo/Cargo.toml", '[package]\nname = "foo"\nversion.workspace = true\nedition = "2021"\n\n[dependencies]\nbar.workspace = true\n');
    write("vendor/foo/src/lib.rs", "");
    expect(cargoPathProblem(dir)).toMatch(/\(`path` in vendor\/Cargo\.toml\).*network path/);
  });
  it("an ordinary manifest above a path dependency is read and passes", () => {
    write("Cargo.toml", ROOT_PKG);
    write("vendor/Cargo.toml", '[workspace]\nmembers = []\n\n[workspace.package]\nversion = "0.1.0"\n');
    write("vendor/foo/Cargo.toml", '[package]\nname = "foo"\nversion.workspace = true\nedition = "2021"\n');
    write("vendor/foo/src/lib.rs", "");
    expect(cargoPathProblem(dir)).toBeNull();
  });
});
