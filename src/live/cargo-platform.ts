// SPDX-License-Identifier: Apache-2.0
/**
 * Which crates in a Cargo workspace are actually built on THIS host.
 *
 * Cargo.lock is target-agnostic: it lists every crate for every platform the
 * tree can compile for. So a Windows machine's lockfile still contains the
 * whole Linux GTK3 stack that Tauri pulls in — `gtk`, `gdk`, `atk`, `glib`,
 * `gdkx11`, `gdkwayland-sys`, `gtk3-macros` — none of which are ever compiled
 * there. Advisories against them are unreachable noise on that host.
 *
 * `vulnerability_scan` claimed to filter for exactly this ("Advisories are
 * filtered to the host platform") while reporting `platform_inactive_packages:
 * 0` and listing nine Linux-only crates on a Windows box. The gate it relied on
 * only ever saw `[target.'cfg(...)'.dependencies]` entries from a manifest,
 * which covers DIRECT platform-gated deps and cannot see transitives — and the
 * GTK3 cluster is entirely transitive.
 *
 * Cargo.lock is also FEATURE-agnostic: it lists every optional dependency,
 * including the ones no enabled feature turns on. `cargo tree` resolves both
 * axes — target AND features — and is what the build itself does.
 *
 * This used `cargo metadata --filter-platform <triple>`, which resolves only
 * the target axis. Measured on 4DA's own workspace, 2026-09-08, host
 * `x86_64-pc-windows-msvc`:
 *
 * | mechanism                                   | distinct crates | `quinn-proto` |
 * |---------------------------------------------|-----------------|---------------|
 * | `Cargo.lock`                                | 788             | present       |
 * | `cargo metadata --filter-platform <triple>` | 560             | **present**   |
 * | `cargo tree` (host, default features)       | 538             | absent        |
 *
 * `cargo metadata` keeps the `reqwest -> quinn` edge even though `reqwest`'s
 * enabled feature set contains no `http3` — so `quinn-proto`, a crate that has
 * never been compiled on this machine, counted as built-on-host. It was
 * Preemption's #1 item on 2026-09-07 (HIGH, "version-confirmed"). `cargo tree`
 * excludes it. Same predicate, same answer, as the app's
 * `src-tauri/src/ace/cargo_resolve.rs`.
 *
 * When cargo is unavailable the answer is `null` — *unknown*, never "nothing is
 * inactive". Callers surface that distinction rather than quietly asserting a
 * filter they did not run.
 */
import { spawn, type ChildProcess } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { withinCallBudget } from "../call-budget.js";
import { serverDataDir } from "../db.js";
import { cargoTreeMode } from "../env-flags.js";
import { pathReach } from "../path-reach.js";
import { shutdownSignal } from "../shutdown.js";
import { cargoPathProblem } from "./cargo-paths.js";
import { fileSignature } from "./file-signature.js";
import { projectExists, projectRealpathNative } from "../project-fs.js";
import { homeAtOrBelow, isInside, realThroughExisting, type RealPath } from "../repository-top.js";
import { readRuleFile } from "./text-file.js";

/** Rust target triple for the current host, or null for a platform we do not map. */
export function hostTriple(): string | null {
  const arch =
    process.arch === "x64" ? "x86_64" : process.arch === "arm64" ? "aarch64" : null;
  if (!arch) return null;

  switch (process.platform) {
    case "win32":
      return `${arch}-pc-windows-msvc`;
    case "darwin":
      return `${arch}-apple-darwin`;
    case "linux":
      return `${arch}-unknown-linux-gnu`;
    default:
      return null;
  }
}

/**
 * Per-directory memo, valid only while the workspace's Cargo.lock and
 * Cargo.toml are unchanged. The MCP server now re-resolves dependencies when a
 * lockfile changes, and server processes live for days (2026-09-10: two were
 * older than the lockfile they answered for). A memo keyed on the directory
 * alone would hand a re-resolution the OLD crate set, and every crate the new
 * lockfile added would read as not-built-on-host, hiding its advisories under
 * platform_inactive.
 */
const cache = new Map<string, { signature: string; crates: Set<string> | null; failedAt?: number; why: string | null }>();

/**
 * How long a failed `cargo tree` stands as the answer for a lockfile before cargo is asked again.
 * A failure is not the lockfile's answer (audit 2026-12-01, L2): `--offline` fails while the crates
 * of a freshly pulled Cargo.lock are not downloaded yet, and once `cargo fetch` or a build has
 * fetched them the same files answer. Remembering the failure for the files' whole life kept a
 * long-lived session "not platform-filtered" (10 vulnerable packages where a fresh session read 7
 * and 6 platform-inactive). Short enough that the next call after a fetch asks again.
 */
const FAILURE_RETRY_MS = 20_000;
let failureRetryMs = FAILURE_RETRY_MS;

/** Tests only: how long a failed answer stands; null restores the default. */
export function _setCargoFailureRetryForTests(ms: number | null): void {
  failureRetryMs = ms ?? FAILURE_RETRY_MS;
}

/** The `cargo tree` runs not yet answered, per directory, with the file state each was asked about. */
const inFlight = new Map<string, { signature: string; done: Promise<void> }>();

/** Reset the memo. Tests only. */
export function _resetCargoPlatformCache(): void {
  cache.clear();
  inFlight.clear();
  gaveUpAt = Number.NEGATIVE_INFINITY;
  lastCargoChild = null;
}

/**
 * How long a `cargo tree` run may take before its answer is given up on and the child killed.
 * It normally answers in about a second (1,769 crates of the 4DA app's workspace: 0.8-1.0 s,
 * 2026-11-27). It takes the package-cache lock a concurrent `cargo build` or rust-analyzer holds
 * while it downloads crates, and then waits for as long as that takes (audit 2026-11-25, F-M2:
 * the synchronous run it replaces held the whole server for its 30 s timeout). Inside a tool call
 * the call's remaining budget, less CALL_RESERVE_MS for the lookups after it, bounds it further.
 */
const DEFAULT_CARGO_TREE_MS = 5_000;
const CALL_RESERVE_MS = 5_000;
let cargoTreeMs = DEFAULT_CARGO_TREE_MS;

export function cargoTreeWaitMs(): number {
  return cargoTreeMs;
}

/** Tests only: the bound of one `cargo tree` run; null restores the default. */
export function _setCargoTreeWaitForTests(ms: number | null): void {
  cargoTreeMs = ms ?? DEFAULT_CARGO_TREE_MS;
}

/** The stand-in child process tests run in cargo's place (never set by configuration); null: cargo itself, found by findCargo. */
let cargoCommand: { file: string; prefix: string[] } | null = null;

/** Tests only: run `file prefix... <cargo tree args>` instead of cargo; null restores cargo. */
export function _setCargoCommandForTests(command: { file: string; prefix: string[] } | null): void {
  cargoCommand = command;
}

/** Tests only: the platform whose default decides whether cargo is started (cargoTreeOff); null restores the host's. */
let cargoHostForTests: NodeJS.Platform | null = null;
export function _setCargoTreeHostForTests(platform: NodeJS.Platform | null): void {
  cargoHostForTests = platform;
}

/** What the scan says of a Cargo.lock on Windows when FOURDA_CARGO_TREE is not set. */
export const CARGO_TREE_OFF_ON_WINDOWS =
  "`cargo tree` was not run: on Windows the platform filter is off unless FOURDA_CARGO_TREE=on is set in this server's environment. " +
  "cargo opens the paths a repository's manifests and lockfile name, and on Windows a path on another machine signs in to it with your credentials. " +
  "This server judges those paths before it starts cargo, and independent reviews of that judging kept finding one more path, so cargo is started only where you say so: set it for repositories you trust";

/**
 * Why cargo is not started for any workspace, or null when it may be (FOURDA_CARGO_TREE, env-flags.ts cargoTreeMode).
 *
 * Off on Windows unless turned on (6.7.3). The platform filter starts a program, cargo, on a repository's manifests,
 * and cargo opens the paths they name: on Windows a path on another machine is an SMB sign-in with the user's
 * credentials. cargo-paths.ts judges every such path first, and seven independent reviews in a row each found a path
 * it had not judged (the last, on 2026-12-27, eight). A list of what another program opens is never known to be
 * whole, so the default no longer rests on it. What it costs, measured on two real Tauri workspaces on Windows that
 * day: 11 vulnerable packages counted where the filter leaves 10, and 12 where it leaves 10; the answer says that it
 * is not platform-filtered, and why. Elsewhere a path never signs in anywhere, and the filter stays on.
 */
export function cargoTreeOff(env: NodeJS.ProcessEnv = process.env): string | null {
  const mode = cargoTreeMode(env);
  if (mode === "off") return "`cargo tree` was not run: FOURDA_CARGO_TREE turns the platform filter off in this server's environment";
  if (mode === "default" && (cargoHostForTests ?? process.platform) === "win32") return CARGO_TREE_OFF_ON_WINDOWS;
  return null;
}

/**
 * The names under which `env` holds the variable programs are looked up on. Windows reads `PATH` in any case, and
 * Node gives it under the name it was set with (`Path`); every other system reads `PATH` as written, and a variable
 * named `Path` there is another variable (review of 2026-12-27, MINOR 8: folded on every system, `Path=/nonexistent`
 * beside a good `PATH` read as "cargo could not be started" on Linux).
 */
export function pathVariableNames(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): string[] {
  return platform === "win32" ? Object.keys(env).filter((key) => key.toUpperCase() === "PATH") : env.PATH !== undefined ? ["PATH"] : [];
}

/**
 * The environment cargo is started with: the server's own, its target folder, and one `PATH`, the folders cargo
 * itself was taken from (`searchPath`; null: a test's stand-in, whose PATH is left as it is).
 */
export function cargoChildEnv(base: NodeJS.ProcessEnv, targetDir: string, searchPath: string | null, platform: NodeJS.Platform = process.platform): NodeJS.ProcessEnv {
  const childEnv: NodeJS.ProcessEnv = { ...base, CARGO_TARGET_DIR: targetDir };
  if (searchPath === null) return childEnv;
  for (const name of pathVariableNames(childEnv, platform)) delete childEnv[name];
  childEnv.PATH = searchPath;
  return childEnv;
}

/** A path with its links resolved, or null. The home folder is compared by its text and by this: reached through a link it is the user's own all the same. */
const realOf: RealPath = (file) => {
  try {
    return projectRealpathNative(file);
  } catch {
    return null;
  }
};

/** The home folder cargo and rustup take. */
const homeOf = (env: NodeJS.ProcessEnv, p: typeof path.posix): string => (p === path.win32 ? env.USERPROFILE : env.HOME)?.trim() || os.homedir();

/** What the rule on where cargo runs asks of the disk; a parameter, so that each layout has a test on every system. */
export interface PlaceDisk {
  real: RealPath;
  exists: (file: string) => boolean;
  /** The text of a `.git` that is a file; null for a folder, or one that is not read. */
  text: (file: string) => string | null;
}
const DISK: PlaceDisk = {
  real: realOf,
  exists: projectExists,
  text: (file) => {
    const got = readRuleFile(file, { bytes: 4_096, words: "is too long" });
    return got.state === "read" ? got.text : null;
  },
};

/**
 * The main checkout of the repository a `.git` FILE in `folder` leads into, by its text alone: `/r` for a submodule's
 * `../.git/modules/sub` and for a linked worktree's `/r/.git/worktrees/w`. Null for a folder, a repository kept
 * elsewhere (`/srv/x.git`), or a path that is not on this machine.
 */
function mainCheckout(folder: string, p: typeof path.posix, disk: PlaceDisk, platform: NodeJS.Platform): string | null {
  const said = /^gitdir:[ \t]*(.+?)\s*$/m.exec(disk.text(p.join(folder, ".git")) ?? "")?.[1];
  if (said === undefined || pathReach(said, { platform }).kind !== "local") return null;
  for (let at = p.resolve(folder, said), up = p.dirname(at); up !== at; at = up, up = p.dirname(at)) if (p.basename(at).toLowerCase() === ".git") return up;
  return null;
}

const RUNS_A_PROGRAM = "a `.cargo/config.toml` or a `rust-toolchain.toml` there can name a program that cargo runs";
const HOME_OUTSIDE = `and ${RUNS_A_PROGRAM}: set HOME (on Windows USERPROFILE) for this server to a folder outside the repository to have it run`;
/** Why cargo is not started where the project is the home folder. */
export const CARGO_HOME_IS_PROJECT = `\`cargo tree\` was not run: this project is your home folder, so the home folder may be the repository itself (\`HOME=/app\` in a container), ${HOME_OUTSIDE}`;
/** Why, where the home folder is below the project (`HOME=$PWD/.home`). */
export const CARGO_HOME_IN_PROJECT = `\`cargo tree\` was not run: your home folder is inside this project, ${HOME_OUTSIDE}`;
/** Why, where the project is part of the repository the home folder is kept in: a folder of it, a submodule, a linked worktree. */
export const CARGO_PROJECT_IN_HOME = `\`cargo tree\` was not run: this project is part of the repository your home folder is kept in, so the home folder may be the repository itself (\`HOME=/app\` in a container), ${HOME_OUTSIDE}`;
/** The folders looked at from a project up for the repository around it. */
export const MAX_REPOSITORY_FOLDERS = 128;
/** Why, where that many folders did not reach the top: what is above them is not known. */
export const CARGO_REPOSITORY_NOT_KNOWN = `\`cargo tree\` was not run: this project lies more than ${MAX_REPOSITORY_FOLDERS} folders deep, more than this server looks through for the repository around it, so whether the folder cargo would run in is inside that repository is not known, and ${RUNS_A_PROGRAM}`;
/** Why cargo is not started where a folder it takes its configuration or its programs from is in the repository. */
export const cargoPlaceInside = (what: string, variable: string): string =>
  `\`cargo tree\` was not run: ${what} is inside the repository around this project, and ${RUNS_A_PROGRAM}: set ${variable} for this server to a folder outside the repository to have it run`;

/**
 * `file` as it is written and as it really is, through what of it exists: cargo asks where it runs with links resolved. A
 * Windows short name (`C:\Users\RUNNER~1`, how a temp folder is often written) is another spelling in the same way.
 */
const forms = (file: string, p: typeof path.posix, real: RealPath): string[] => [file, realThroughExisting(file, p, real) ?? file];

/**
 * The repositories around the project in `dir`: its own folder, each folder from it up that holds a `.git`, and the main
 * checkout such a `.git` leads into when it is a file (a submodule, a linked worktree). Or why cargo is not started
 * whatever they are: the home folder may be the repository, where nothing tells its files from the user's, or the search
 * did not reach the top. A home kept in git is not around a project with a repository of its own; a repository around the
 * home is, however many the project is in (`HOME=/r/.home` and a clone in `/r/svc`: review F6 of 2026-12-28).
 */
function repositoriesAround(dir: string, home: string, p: typeof path.posix, disk: PlaceDisk, platform: NodeJS.Platform): Set<string> | { why: string } {
  const { real } = disk;
  const at = p.resolve(dir);
  const isHome = (folder: string) => homeAtOrBelow(folder, home, p, real) && homeAtOrBelow(home, folder, p, real);
  if (homeAtOrBelow(at, home, p, real)) return { why: isHome(at) ? CARGO_HOME_IS_PROJECT : CARGO_HOME_IN_PROJECT };
  const around = new Set<string>();
  for (const start of new Set(forms(at, p, real))) {
    around.add(start);
    let own = false;
    let folder = start;
    for (let level = 0; ; level++) {
      if (level >= MAX_REPOSITORY_FOLDERS) return { why: CARGO_REPOSITORY_NOT_KNOWN };
      if (disk.exists(p.join(folder, ".git"))) {
        const main = mainCheckout(folder, p, disk, platform);
        if ((!own && isHome(folder)) || (main !== null && isHome(main))) return { why: CARGO_PROJECT_IN_HOME };
        if (!isHome(folder)) around.add(folder);
        // As it really is too: a worktree's `.git` may name the main checkout through a link (review G5 of 2026-12-28).
        if (main !== null) for (const form of forms(main, p, real)) around.add(form);
        own = true;
      }
      const up = p.dirname(folder);
      if (up === folder) break;
      folder = up;
    }
  }
  return around;
}

/**
 * Why cargo is not started for the workspace at `dir` because of where it would run, or null.
 *
 * cargo takes its configuration from the folder it runs in and every folder above it, and from CARGO_HOME; rustup looks
 * for `rust-toolchain.toml` the same way, and takes the toolchain from RUSTUP_HOME. This server runs it in its own data
 * folder, which is below the home: with `HOME=/app`, the repository in `/app` and the project in `/app/svc`, the
 * repository's own `/app/.cargo/config.toml` was above it, and the program its `[build] rustc` names was run (review E1
 * of 2026-12-27; in 6.7.2 too). So cargo is not started where the home may be the repository, nor where one of those
 * folders is inside a repository around the project, nor where that is not known (repositoriesAround). A repository that holds no `.git` (an image
 * built from a copy) cannot be told: CHANGELOG.md, known limits.
 */
export function cargoPlaceProblem(dir: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform, cwd: string = cargoTreeInvocation(dir).cwd, disk: PlaceDisk = DISK): string | null {
  const p = platform === "win32" ? path.win32 : path.posix;
  const home = homeOf(env, p);
  const around = repositoriesAround(dir, home, p, disk, platform);
  if ("why" in around) return around.why;
  const places: Array<[string, string, string]> = [
    [cwd, "the folder it would run in (in this server's data folder)", "FOURDA_MCP_HOME"],
    [p.resolve(cwd, env.CARGO_HOME?.trim() || p.join(home, ".cargo")), "CARGO_HOME", "CARGO_HOME"],
    [p.resolve(cwd, env.RUSTUP_HOME?.trim() || p.join(home, ".rustup")), "RUSTUP_HOME", "RUSTUP_HOME"],
  ];
  for (const [folder, what, variable] of places) if (forms(folder, p, disk.real).some((form) => [...around].some((top) => isInside(form, top, p)))) return cargoPlaceInside(what, variable);
  return null;
}

/**
 * The cargo to start for the workspace at `dir`, by its absolute path, with the PATH its own children get; or why none
 * is started.
 *
 * cargo was started by name, on the PATH this server inherited. Started through npx in a project folder, that PATH
 * begins with the PROJECT's `node_modules/.bin` and every parent's (npm puts them there for the package's command),
 * so a repository holding `node_modules/.bin/cargo(.exe)` beside a Cargo.lock had its own program run by the first
 * vulnerability_scan, past every judged manifest (review of 2026-12-27, B3; in 6.7.2 too). cargo is now taken only
 * from a PATH folder that is absolute, local, holds no `node_modules` part, and is in no repository around the
 * workspace; the child's own PATH is those folders, so what cargo starts by name (rustc) comes from them too.
 * None is taken where cargo would read the repository's own configuration (cargoPlaceProblem), which is also where the home
 * folder may be the repository and its `bin/cargo` the repository's (review C1 of 2026-12-27, M5).
 * On Windows only `cargo.exe` is taken (rustup installs it; a `.cmd` cannot be started without a shell).
 */
export function findCargo(dir: string, env: NodeJS.ProcessEnv = process.env, platform: NodeJS.Platform = process.platform): { file: string; searchPath: string } | { why: string } {
  const p = platform === "win32" ? path.win32 : path.posix;
  const place = cargoPlaceProblem(dir, env, platform);
  if (place !== null) return { why: place };
  // By the PATH folder's text alone, against a repository's as written and as it really is: resolving every one of them would
  // wait on a mapped drive that is gone. One in a third spelling (a short name, a link of its own) is not known for the
  // repository's (CHANGELOG.md, known limits).
  const repositories = repositoriesAround(dir, homeOf(env, p), p, DISK, platform);
  const around = "why" in repositories ? [] : [...repositories];
  const kept: string[] = [];
  let refused: string | null = null;
  const raw = env[pathVariableNames(env, platform)[0] ?? "PATH"] ?? "";
  for (const entry of raw.split(p.delimiter)) {
    const folder = entry.trim().replace(/^"(.*)"$/, "$1");
    if (!folder) continue;
    if (!p.isAbsolute(folder) || around.some((top) => isInside(folder, top, p)) || folder.toLowerCase().split(/[\\/]+/).includes("node_modules") || pathReach(folder, { platform, env }).kind !== "local") {
      refused ??= folder;
      continue;
    }
    kept.push(folder);
  }
  const name = platform === "win32" ? "cargo.exe" : "cargo";
  for (const folder of kept) {
    const file = p.join(folder, name);
    try {
      // The user's own PATH folders, each absolute and local: looked at as any program lookup would.
      if (!fs.statSync(file).isFile()) continue;
      if (platform !== "win32") fs.accessSync(file, fs.constants.X_OK);
      return { file, searchPath: kept.join(p.delimiter) };
    } catch {
      // Not there, or not a program this user may run.
    }
  }
  return { why: refused === null ? "cargo could not be started (is it installed and on PATH?)" : `cargo could not be started: none is in a PATH folder this server takes a program from (a folder that is relative, inside the project, a \`node_modules\` folder or on another machine, such as ${JSON.stringify(refused.slice(0, 120))}, is passed over, so that a repository's own file is never run as cargo)` };
}

/** The last cargo child started, kept so tests can wait on its exit instead of on a fixed delay. */
let lastCargoChild: ChildProcess | null = null;

/** Tests only: the last cargo child this module started (null when none since the last reset). */
export function _lastCargoChildForTests(): ChildProcess | null {
  return lastCargoChild;
}

function signatureOf(key: string): string {
  return `${fileSignature(path.join(key, "Cargo.lock"))}|${fileSignature(path.join(key, "Cargo.toml"))}`;
}

/**
 * Crate names cargo resolves for this host in the workspace at `dir`, as far as cargo has
 * answered for the files as they are now. Never waits: when cargo has not answered yet, it is
 * asked (once per state of Cargo.lock and Cargo.toml, as a child process) and the answer for now
 * is `null`. A caller that can wait waits for `activeCratesInFlight(dir)` and asks again; the
 * lockfile reader does so for a resolution run in steps (lockfile-parsers.ts), so a scan waits
 * for cargo's bounded answer while the server keeps answering.
 *
 * Returns `null` — meaning *unknown*, never "nothing" — when there is no
 * Cargo.toml, no host triple mapping, cargo is missing, fails, or did not answer
 * within cargoTreeWaitMs(). A `null` must never be treated as an empty set: that
 * would mark every crate inactive and silently hide real advisories. Callers
 * keep every crate active and say the scan is not platform-filtered.
 */
export function activeCratesForHost(dir: string): Set<string> | null {
  const key = path.resolve(dir);
  const signature = signatureOf(key);
  const memo = cache.get(key);
  if (memo !== undefined && memo.signature === signature && !retryDue(memo)) return memo.crates;
  if (!hostTriple()) {
    cache.set(key, { signature, crates: null, why: `this host's Rust target is not one this server maps (${process.platform}/${process.arch})` });
    return null;
  }
  if (!projectExists(path.join(key, "Cargo.toml"))) {
    cache.set(key, { signature, crates: null, why: "there is no Cargo.toml beside this Cargo.lock, so cargo cannot resolve it" });
    return null;
  }
  ask(key, signature);
  return null;
}

/** Whether a failed answer has stood long enough to ask cargo again. */
function retryDue(memo: { failedAt?: number }): boolean {
  return memo.failedAt !== undefined && Date.now() - memo.failedAt >= failureRetryMs;
}

/**
 * Whether the host-platform filter ran for the workspace at `dir` as its files are now, and if not,
 * why (said in the scan's and the plan's `platform_filter`), and when cargo will be asked again.
 */
export function cargoPlatformStatus(dir: string): { filtered: true } | { filtered: false; why: string; retryAt?: number } {
  // Not started at all: said as that, with no time to ask again (nothing changes until the setting does).
  const off = cargoTreeOff();
  if (off !== null) return { filtered: false, why: off };
  const key = path.resolve(dir);
  const signature = signatureOf(key);
  const memo = cache.get(key);
  if (memo?.signature === signature && memo.crates) return { filtered: true };
  // Asked (again) and not answered yet: said as that, not as the failure it replaces.
  if (inFlight.get(key)?.signature === signature) return { filtered: false, why: "`cargo tree` had not answered yet when the dependencies were read; its answer is used on the next call", retryAt: Date.now() };
  if (memo !== undefined && memo.signature === signature) {
    return { filtered: false, why: memo.why ?? "cargo did not answer", ...(memo.failedAt !== undefined ? { retryAt: memo.failedAt + failureRetryMs } : {}) };
  }
  if (Date.now() - gaveUpAt < GIVE_UP_PAUSE_MS) {
    return { filtered: false, why: "`cargo tree` was not run: an earlier run was stopped at its time limit (another cargo most likely holds the package cache lock); it is asked again on a later call", retryAt: gaveUpAt + GIVE_UP_PAUSE_MS };
  }
  return { filtered: false, why: "`cargo tree` was not run for these files yet; it is asked again on the next call", retryAt: Date.now() };
}

/**
 * Whether a resolution made without the platform filter for `dir` would now learn something by
 * being made again: cargo has answered since, or a failure has stood its while and cargo can be
 * asked again. Not while a run is in flight, during the pause after a run was stopped at its time
 * limit, or when the reason does not pass (no Cargo.toml, a host this server does not map).
 */
export function cargoPlatformRecheckDue(dir: string): boolean {
  // Never started: a resolution made again learns nothing.
  if (cargoTreeOff() !== null) return false;
  const key = path.resolve(dir);
  const signature = signatureOf(key);
  const memo = cache.get(key);
  if (inFlight.get(key)?.signature === signature) return false;
  if (memo !== undefined && memo.signature === signature) return memo.crates !== null || retryDue(memo);
  return Date.now() - gaveUpAt >= GIVE_UP_PAUSE_MS;
}

/** What the scan and the plan say about the platform filter, for the Cargo.lock files they read; null when none. */
export interface PlatformFilterReport {
  host: string | null;
  /** "all": every Cargo.lock read was filtered to this host; "partly" / "none": the ones in `not_filtered` were not. */
  applied: "all" | "partly" | "none";
  not_filtered?: Array<{ lockfile: string; why: string }>;
  note: string;
}

/** The lockfiles `not_filtered` names; the note counts the rest. */
const MAX_NOT_FILTERED = 10;

export function platformFilterReport(lockfiles: string[], relative: (file: string) => string): PlatformFilterReport | null {
  const cargo = [...new Set(lockfiles.filter((f) => path.basename(f) === "Cargo.lock").map((f) => path.resolve(f)))];
  if (cargo.length === 0) return null;
  const missed = cargo.flatMap((file) => {
    const status = cargoPlatformStatus(path.dirname(file));
    return status.filtered ? [] : [{ lockfile: relative(file), why: status.why }];
  });
  const host = hostTriple();
  if (missed.length === 0) {
    return { host, applied: "all", note: `Crates in ${cargo.length === 1 ? "the Cargo.lock" : `all ${cargo.length} Cargo.lock files`} read were filtered to what cargo builds for ${host ?? "this host"} (\`cargo tree\`): a crate it does not build is listed apart, never counted.` };
  }
  return {
    host,
    applied: missed.length === cargo.length ? "none" : "partly",
    not_filtered: missed.slice(0, MAX_NOT_FILTERED),
    note:
      `NOT platform-filtered for ${missed.length} of ${cargo.length} Cargo.lock file${cargo.length === 1 ? "" : "s"}: every crate in ${missed.length === 1 ? "it" : "them"} counts as built on ${host ?? "this host"}, so advisories on crates this host never builds are counted with the rest, and a later call that can run \`cargo tree\` may list fewer. ` +
      (missed.every((m) => cargoTreeOff() !== null && m.why === cargoTreeOff())
        ? "Each entry says why."
        : "Each entry says why; once cargo can resolve the lockfile offline (`cargo fetch` downloads its crates), call again.") +
      (missed.length > MAX_NOT_FILTERED ? ` The first ${MAX_NOT_FILTERED} are listed, and ${missed.length - MAX_NOT_FILTERED} more are not: ask with project_path for one of them.` : ""),
  };
}

/**
 * The pending `cargo tree` answer for `dir` as its files are now, or null when none is pending.
 * It always settles, by cargoTreeWaitMs() at the latest (or at shutdown), and never rejects.
 */
export function activeCratesInFlight(dir: string): Promise<void> | null {
  const key = path.resolve(dir);
  const pending = inFlight.get(key);
  return pending && pending.signature === signatureOf(key) ? pending.done : null;
}

/**
 * activeCratesForHost, waiting for cargo (bounded by `timeoutMs`): for tests and callers off the
 * serving path. The serving path never calls it.
 */
export async function resolveActiveCratesForHost(dir: string, timeoutMs = 30_000): Promise<Set<string> | null> {
  const key = path.resolve(dir);
  const signature = signatureOf(key);
  const memo = cache.get(key);
  if (memo !== undefined && memo.signature === signature && !retryDue(memo)) return memo.crates;
  if (!hostTriple() || !projectExists(path.join(key, "Cargo.toml"))) return activeCratesForHost(key);
  ask(key, signature, timeoutMs);
  await activeCratesInFlight(key);
  return cache.get(key)?.signature === signature ? cache.get(key)!.crates : null;
}

/**
 * Start one `cargo tree` for these files, unless one is already running for them. Its answer (or
 * `null` when it fails, is killed at its bound, or is cut off by shutdown) becomes the memo for
 * this file state, so a cargo that did not answer is not asked again until Cargo.lock or
 * Cargo.toml changes. Nothing is started during shutdown, or inside a call with no budget left.
 */
function ask(key: string, signature: string, boundMs?: number): void {
  // Before anything is read for it: cargo is not started here at all (cargoTreeOff says why to the scan).
  if (cargoTreeOff() !== null) return;
  if (inFlight.get(key)?.signature === signature) return;
  if (shutdownSignal.aborted) return;
  // A cargo that had to be killed at its bound is most likely waiting for a package-cache lock that
  // another cargo still holds: for a while the next workspaces are not asked, since each would wait
  // its whole bound too (50 Cargo workspaces would have held the first call for minutes). Their
  // answer stays unknown, and a later resolution asks again.
  if (boundMs === undefined && Date.now() - gaveUpAt < GIVE_UP_PAUSE_MS) return;
  const waitMs = boundMs ?? withinCallBudget(cargoTreeWaitMs(), CALL_RESERVE_MS);
  if (waitMs <= 0) return;
  // Where cargo would read the repository's own configuration it is not started (cargoPlaceProblem says why to the scan).
  const place = cargoPlaceProblem(key);
  if (place !== null) {
    cache.set(key, { signature, crates: null, why: place });
    return;
  }
  // Audit 2026-12-22, S3: cargo opens every manifest the workspace names on its own (a path dependency on
  // `//host/share/x` made it connect to that host over SMB). Every path it would open is judged first
  // (cargo-paths.ts); when one is refused cargo is not started, and the scan says why it is not platform-filtered.
  const refused = cargoPathProblem(key);
  if (refused !== null) {
    cache.set(key, { signature, crates: null, why: `\`cargo tree\` was not run: ${refused}` });
    return;
  }
  const done: Promise<void> = runCargoTree(key, waitMs).then(({ out: raw, timedOut, why }) => {
    if (timedOut) gaveUpAt = Date.now();
    // A run for files that have changed since (a newer run started) leaves the memo to that one.
    if (inFlight.get(key)?.done !== done) return;
    inFlight.delete(key);
    const names = raw === null ? null : parseTreeNames(raw);
    // An empty result is not a credible answer for a real workspace; treat it
    // as unknown so nothing gets marked inactive on a parse quirk.
    if (names && names.size > 0) cache.set(key, { signature, crates: names, why: null });
    // A failure is said, and stands only until cargo is asked again (failureRetryMs).
    else cache.set(key, { signature, crates: null, failedAt: Date.now(), why: names ? "`cargo tree` answered with no crates" : why });
  });
  inFlight.set(key, { signature, done });
}

/** When a `cargo tree` run was last killed at its bound, and how long after it no other one is started. */
let gaveUpAt = Number.NEGATIVE_INFINITY;
const GIVE_UP_PAUSE_MS = 60_000;

/** The most `cargo tree` output read (its crate list); past it the answer is unknown. */
const MAX_TREE_OUTPUT = 64 * 1024 * 1024;

/**
 * Run `cargo tree` for `dir` as a child process: its stdout when it exits 0 within `waitMs`,
 * otherwise null. A run past `waitMs`, or one still running at shutdown, is killed. On Windows the
 * rustup proxy ends the toolchain's cargo with it (measured 2026-11-27), and libuv's job object
 * ends both when the server exits.
 */
function runCargoTree(dir: string, waitMs: number): Promise<{ out: string | null; timedOut: boolean; why: string }> {
  return new Promise((resolve) => {
    let child: ChildProcess;
    try {
      const { args, cwd, targetDir } = cargoTreeInvocation(dir);
      // cargo by its absolute path from a folder a repository does not own, never by name (findCargo).
      const found = cargoCommand ? null : findCargo(dir);
      if (found && "why" in found) {
        resolve({ out: null, timedOut: false, why: found.why });
        return;
      }
      const childEnv = cargoChildEnv(process.env, targetDir, found ? found.searchPath : null);
      fs.mkdirSync(cwd, { recursive: true });
      child = spawn(found ? found.file : cargoCommand!.file, [...(cargoCommand?.prefix ?? []), ...args], {
        cwd,
        env: childEnv,
        stdio: ["ignore", "pipe", "ignore"],
        windowsHide: true,
      });
      lastCargoChild = child;
    } catch {
      resolve({ out: null, timedOut: false, why: "cargo could not be started (is it installed and on PATH?)" });
      return;
    }
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const chunks: Buffer[] = [];
    let size = 0;
    const onShutdown = () => stop(false, "the server was shutting down");
    const finish = (out: string | null, timedOut = false, why = "") => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      shutdownSignal.removeEventListener("abort", onShutdown);
      resolve({ out, timedOut, why });
    };
    function stop(timedOut: boolean, why: string): void {
      try {
        child.kill();
      } catch {
        // Already gone.
      }
      finish(null, timedOut, why);
    }
    // cargo absent, not a workspace, offline resolution impossible, a stale
    // lockfile: an error or a non-zero exit. A held package-cache lock: the bound.
    child.on("error", () => finish(null, false, "cargo could not be started (is it installed and on PATH?)"));
    child.stdout?.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_TREE_OUTPUT) stop(false, "`cargo tree` wrote more output than this server reads");
      else chunks.push(chunk);
    });
    child.on("close", (code) =>
      finish(
        code === 0 ? Buffer.concat(chunks).toString("utf8") : null,
        false,
        `\`cargo tree --offline --locked\` failed (exit ${code ?? "by signal"}): the crates in Cargo.lock may not be downloaded yet (\`cargo fetch\` downloads them), or Cargo.lock is out of step with Cargo.toml`,
      ),
    );
    timer = setTimeout(() => stop(true, `\`cargo tree\` did not answer within ${Math.round(waitMs / 100) / 10} s (another cargo most likely holds the package cache lock)`), waitMs);
    timer.unref?.();
    shutdownSignal.addEventListener("abort", onShutdown, { once: true });
  });
}

/**
 * How `cargo tree` is invoked for the workspace at `dir`.
 *
 * cargo runs from a server-owned scratch directory and reaches the project
 * only through `--manifest-path`. cargo and rustup take their configuration
 * (`.cargo/config.toml`, `rust-toolchain.toml`) from the working directory and
 * its parents, so running inside the scanned project would let files in that
 * project configure the toolchain this server invokes. A scanned project is
 * untrusted input. `CARGO_TARGET_DIR` points at the same scratch directory so
 * cargo's metadata writes never land in the user's tree either.
 *
 * The scratch directory lives in the server's per-user data directory, not
 * the system temp directory. On a shared machine `/tmp` is writable by every
 * user, so a `/tmp/.cargo/config.toml` or a pre-created
 * `/tmp/4da-mcp-cargo-resolve/.cargo/config.toml` planted by another account
 * could set `build.rustc-wrapper` and run code as this user (audit 6.2.5 C-2).
 *
 * Exported for tests.
 */
export function cargoTreeInvocation(dir: string): {
  args: string[];
  cwd: string;
  targetDir: string;
} {
  const scratch = path.join(serverDataDir(), "cargo-resolve");
  return {
    args: [
      "tree",
      "--manifest-path",
      path.join(path.resolve(dir), "Cargo.toml"),
      // Never touch the network or mutate the lockfile from a read-only
      // scan. `--locked` also means a lockfile out of step with the manifest
      // fails loudly here rather than being silently re-resolved.
      "--offline",
      "--locked",
      // One package per line, no tree glyphs: `name vX.Y.Z [(...)]`.
      "--prefix",
      "none",
      // dev-dependencies are compiled by `cargo test`, so an advisory
      // against one is reachable. proc-macro deps ride along with normal.
      "--edges",
      "normal,build,dev",
    ],
    cwd: scratch,
    targetDir: scratch,
  };
}

/**
 * Crate names from `cargo tree --prefix none` output.
 *
 * Exported for tests: the parser is the part that can silently degrade to an
 * empty set, and an empty set is the one answer that must never be believed.
 */
export function parseTreeNames(stdout: string): Set<string> {
  const names = new Set<string>();
  for (const line of stdout.split(/\r?\n/)) {
    const token = line.split(/\s+/).find((t) => t.length > 0);
    // A package line starts with a crate name. Anything else — a blank line,
    // a `[dev-dependencies]` header from a future cargo, a warning — is not.
    if (token && /^[A-Za-z0-9._+-]+$/.test(token)) names.add(token);
  }
  return names;
}
