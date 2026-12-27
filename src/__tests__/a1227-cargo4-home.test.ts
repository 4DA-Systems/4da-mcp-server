// SPDX-License-Identifier: Apache-2.0
/**
 * Where cargo is not started at all, because it would read the repository's own configuration (review E1 of 2026-12-27,
 * the lead's decision; in 6.7.2 too).
 *
 * cargo reads `.cargo/config.toml` in the folder it runs in and in every folder above it, and CARGO_HOME's; rustup looks
 * for `rust-toolchain.toml` the same way. This server runs cargo in its data folder, below the home. With HOME=/app and
 * the project in /app/svc the repository's `/app/.cargo/config.toml` was read, and the program its `rustc` names was run.
 * (Until then such a home gave cargo from CARGO_HOME's `bin` alone: review C1's M5.)
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { activeCratesInFlight, activeCratesForHost, CARGO_HOME_IN_PROJECT, CARGO_HOME_IS_PROJECT, CARGO_PROJECT_IN_HOME, cargoPlaceInside, cargoPlaceProblem, cargoPlatformRecheckDue, cargoPlatformStatus, findCargo, _resetCargoPlatformCache, _setCargoCommandForTests, _setCargoTreeHostForTests } from "../live/cargo-platform.js";

const NAME = process.platform === "win32" ? "cargo.exe" : "cargo";
let base: string;
let home: string;
beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo4-home-")));
  home = folder("home");
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

const folder = (...parts: string[]) => {
  const at = path.join(base, ...parts);
  fs.mkdirSync(at, { recursive: true });
  return at;
};
const git = (at: string) => fs.mkdirSync(path.join(at, ".git"), { recursive: true });
/** A folder that holds a cargo. */
const program = (...parts: string[]) => {
  const at = folder(...parts);
  fs.writeFileSync(path.join(at, NAME), "#!/bin/sh\n", { mode: 0o755 });
  return at;
};
const envOf = (named: string, more: NodeJS.ProcessEnv = {}): NodeJS.ProcessEnv => ({ HOME: named, USERPROFILE: named, ...more });
/** Why cargo is not started for `dir` with this home, run in the home's data folder unless `cwd` says another. */
const why = (dir: string, more: NodeJS.ProcessEnv = {}, cwd = path.join(home, ".local", "share", "4da-mcp", "cargo-resolve")) => cargoPlaceProblem(dir, envOf(home, more), process.platform, cwd);
const RUN_FOLDER = cargoPlaceInside("the folder it would run in (in this server's data folder)", "FOURDA_MCP_HOME");

describe("the home folder may be the repository", () => {
  it("the project is the home folder, or one above it", () => {
    expect(why(home)).toBe(CARGO_HOME_IS_PROJECT);
    expect(why(base)).toBe(CARGO_HOME_IN_PROJECT);
  });

  it("a folder of a home kept in git, with no repository of its own, wherever cargo would run", () => {
    git(home);
    const svc = folder("home", "svc");
    expect(why(svc)).toBe(CARGO_PROJECT_IN_HOME);
    expect(why(svc, { CARGO_HOME: folder("rust"), RUSTUP_HOME: folder("rustup") }, folder("data"))).toBe(CARGO_PROJECT_IN_HOME);
  });

  it("no cargo is taken there either, from CARGO_HOME's bin or from a folder outside", () => {
    const tools = program("tools");
    const find = (dir: string, at: string) => findCargo(dir, envOf(home, { PATH: at }));
    expect(find(home, program("home", ".cargo", "bin"))).toEqual({ why: CARGO_HOME_IS_PROJECT });
    expect(find(home, tools)).toEqual({ why: CARGO_HOME_IS_PROJECT });
  });

  it("a home written through a link is the same home", (ctx) => {
    git(home);
    const svc = folder("home", "svc");
    const through = path.join(base, "through");
    try {
      fs.symlinkSync(home, through, "junction");
    } catch {
      ctx.skip(); // No right to make one on this account.
    }
    expect(cargoPlaceProblem(svc, envOf(through))).toBe(CARGO_PROJECT_IN_HOME);
    expect(cargoPlaceProblem(path.join(through, "svc"), envOf(home))).toBe(CARGO_PROJECT_IN_HOME);
  });
});

describe("a folder written with a Windows short name", () => {
  // CI's Windows runner has its temp folder as C:\Users\RUNNER~1\...; no disk is asked for these names, so the rule holds on every system's run.
  const LONG = "C:\\Users\\runneradmin";
  const SHORT = "C:\\Users\\RUNNER~1";
  const real = (file: string) => file.replace(SHORT, LONG);
  const ask = (dir: string, named: string, cwd: string, more: NodeJS.ProcessEnv = {}) => cargoPlaceProblem(dir, { USERPROFILE: named, ...more }, "win32", cwd, { real, exists: () => false, text: () => null });

  it.each([[SHORT, LONG], [LONG, SHORT], [SHORT, SHORT]])("the home as %s and the project as %s are one", (named, started) => {
    expect(ask(started, named, "D:\\data")).toBe(CARGO_HOME_IS_PROJECT);
    expect(ask(`${started}\\work`, named, `${named}\\AppData\\Local\\4da-mcp\\cargo-resolve`)).toBeNull();
  });

  it.each([[SHORT, LONG], [LONG, SHORT], [SHORT, SHORT]])("a data folder below %s is in the project below %s", (data, project) => {
    expect(ask(`${project}\\work`, "D:\\home", `${data}\\work\\.data`)).toBe(RUN_FOLDER);
    expect(ask(`${project}\\work`, "D:\\home", "D:\\data", { CARGO_HOME: `${data}\\work\\.cargo` })).toBe(cargoPlaceInside("CARGO_HOME", "CARGO_HOME"));
  });
});

describe("an ordinary home keeps the platform filter", () => {
  it("a project with a repository of its own, in a home kept in git or not; one with none in a home that is none", () => {
    const work = folder("home", "work", "p");
    const tools = program("home", ".local", "bin");
    expect(why(work)).toBeNull();
    git(home);
    git(work);
    expect(why(work)).toBeNull();
    expect(findCargo(work, envOf(home, { PATH: tools }))).toEqual({ file: path.join(tools, NAME), searchPath: tools });
    // A folder of that repository is in it, not in the home's.
    expect(why(folder("home", "work", "p", "crates", "a"))).toBeNull();
    // The repository's own program folder is passed over, as ever.
    expect((findCargo(work, envOf(home, { PATH: program("home", "work", "p", "bin") })) as { why: string }).why).toContain("a repository's own file is never run as cargo");
  });

  it("a project beside a home kept in git", () => {
    git(home);
    expect(why(folder("other"))).toBeNull();
  });

  it("a linked worktree of a repository in such a home, whose `.git` is a file that leads there", () => {
    git(home);
    fs.writeFileSync(path.join(folder("home", "wt"), ".git"), `gitdir: ${path.join(home, "repo", ".git", "worktrees", "wt")}\n`);
    expect(why(path.join(home, "wt"))).toBeNull();
  });
});

describe("a repository around the project that holds a folder cargo reads from", () => {
  it("the folder it would run in, CARGO_HOME, RUSTUP_HOME: each is named, with the variable that moves it", () => {
    const repo = folder("repo");
    git(repo);
    const svc = folder("repo", "svc");
    expect(why(svc)).toBeNull();
    expect(why(svc, {}, path.join(repo, ".data", "cargo-resolve"))).toBe(RUN_FOLDER);
    expect(why(svc, { CARGO_HOME: path.join(repo, ".cargo-home") })).toBe(cargoPlaceInside("CARGO_HOME", "CARGO_HOME"));
    expect(why(svc, { RUSTUP_HOME: path.join(repo, ".rustup") })).toBe(cargoPlaceInside("RUSTUP_HOME", "RUSTUP_HOME"));
    // cargo takes a relative one from the folder it runs in, which is this server's.
    expect(why(svc, { CARGO_HOME: ".cargo" })).toBeNull();
    expect(RUN_FOLDER).toContain("set FOURDA_MCP_HOME for this server to a folder outside the repository");
  });

  it("a project with no repository: its own folder is one", () => {
    const p = folder("p");
    expect(why(p, {}, path.join(p, ".data"))).toBe(RUN_FOLDER);
    expect(why(p, {}, `${p}-data`)).toBeNull();
  });

  it("a repository farther up: around one inside it, and around a home that lies in it", () => {
    git(folder("repo"));
    git(folder("repo", "sub"));
    expect(why(path.join(base, "repo", "sub"), {}, path.join(base, "repo", "data"))).toBe(RUN_FOLDER);
    // HOME=/repo/home, the project in /repo/svc.
    const inner = folder("repo", "home");
    expect(cargoPlaceProblem(folder("repo", "svc"), envOf(inner), process.platform, path.join(inner, ".local"))).toBe(RUN_FOLDER);
    // Its programs are the outer repository's too.
    expect(findCargo(path.join(base, "repo", "sub"), envOf(home, { PATH: program("repo", "bin") }))).toHaveProperty("why");
  });

  it("a submodule of a repository that is the home folder is part of that one", () => {
    git(home);
    fs.writeFileSync(path.join(folder("home", "sub"), ".git"), "gitdir: ../.git/modules/sub\n");
    expect(why(path.join(home, "sub"))).toBe(CARGO_PROJECT_IN_HOME);
  });

  it("a data folder or a project that reaches the repository through a link is inside it", (ctx) => {
    const repo = folder("repo");
    git(repo);
    const svc = folder("repo", "svc");
    const data = path.join(base, "data");
    const way = path.join(base, "way");
    try {
      fs.symlinkSync(folder("repo", "d"), data, "junction");
      fs.symlinkSync(svc, way, "junction");
    } catch {
      ctx.skip();
    }
    // Not there yet: judged through the folder that is.
    expect(why(svc, {}, path.join(data, "cargo-resolve"))).toBe(RUN_FOLDER);
    expect(why(way, {}, path.join(repo, "d", "cargo-resolve"))).toBe(RUN_FOLDER);
  });
});

describe("the scan", () => {
  const VARS = ["HOME", "USERPROFILE", "FOURDA_MCP_HOME", "CARGO_HOME", "RUSTUP_HOME", "FOURDA_CARGO_TREE"] as const;
  const before = Object.fromEntries(VARS.map((k) => [k, process.env[k]]));
  afterEach(() => {
    for (const k of VARS) if (before[k] === undefined) delete process.env[k];
      else process.env[k] = before[k];
    _setCargoCommandForTests(null);
    _setCargoTreeHostForTests(null);
    _resetCargoPlatformCache();
  });

  it("starts nothing in such a layout, says why, and does not ask again for the same files; beside it, it starts cargo", async () => {
    const mark = path.join(base, "started.txt");
    fs.writeFileSync(path.join(base, "stand-in.cjs"), `require("fs").appendFileSync(${JSON.stringify(mark)}, "x"); console.log("app v0.1.0");\n`);
    const project = (...at: string[]) => {
      const dir = folder(...at);
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n');
      fs.writeFileSync(path.join(dir, "Cargo.lock"), 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n');
      return dir;
    };
    git(home);
    for (const k of VARS) delete process.env[k];
    Object.assign(process.env, envOf(home, { FOURDA_MCP_HOME: path.join(home, "data") }));
    _resetCargoPlatformCache();
    _setCargoTreeHostForTests("linux");
    _setCargoCommandForTests({ file: process.execPath, prefix: [path.join(base, "stand-in.cjs")] });
    const inHome = project("home", "svc");
    expect(activeCratesForHost(inHome)).toBeNull();
    expect(activeCratesInFlight(inHome)).toBeNull();
    expect(cargoPlatformStatus(inHome)).toEqual({ filtered: false, why: CARGO_PROJECT_IN_HOME });
    expect(cargoPlatformRecheckDue(inHome)).toBe(false);
    expect(fs.existsSync(mark)).toBe(false);
    const other = project("other");
    activeCratesForHost(other);
    await activeCratesInFlight(other);
    expect(fs.existsSync(mark)).toBe(true);
    expect(cargoPlatformStatus(other)).toEqual({ filtered: true });
  });
});
