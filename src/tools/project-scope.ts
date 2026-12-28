// SPDX-License-Identifier: Apache-2.0
/**
 * Which project a planning or briefing answer is about.
 *
 * Measured 2026-10-07: upgrade_planner called from the 4DA app repository returned the 4DA
 * app's cross-project plan, and its top steps were for navcal, verax and
 * 4da-ledger. upgrade_planner and what_should_i_know now take `project_path`:
 * omitted, it is the project the server was started for (FOURDA_PROJECT_DIR,
 * else the working directory) when that directory is a project; `"*"` asks
 * for every project.
 */

import * as os from "node:os";
import * as path from "node:path";
import type { FourDADatabase } from "../db.js";
import { getServerCacheDb } from "../live/cache.js";
import { LiveIntelligence } from "../live/index.js";
import { projectFileStat } from "../live/text-file.js";
import { refusedLinkOnPath, refusedLinkWords } from "../path-links.js";
import { pathReach } from "../path-reach.js";
import { nearestProjectAbove, scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { projectRealpathNative, projectStatSync } from "../project-fs.js";
import { withoutEnd } from "../text-runs.js";

/** Files that make a directory a project (manifests and lockfiles of the supported ecosystems). */
const PROJECT_MARKERS = [
  "package.json",
  "Cargo.toml",
  "pyproject.toml",
  "setup.py",
  "requirements.txt",
  "Pipfile",
  "go.mod",
  "pnpm-lock.yaml",
  "package-lock.json",
  "yarn.lock",
  "bun.lock",
  "Cargo.lock",
  "poetry.lock",
  "uv.lock",
];

export const ALL_PROJECTS = "*";

/** The project the server was started for: FOURDA_PROJECT_DIR (an unsubstituted "${...}" template is ignored), else cwd. */
export function serverProjectDir(): string {
  const dir = process.env.FOURDA_PROJECT_DIR?.trim();
  if (dir && !dir.includes("${")) return dir;
  return process.cwd();
}

/** `given` as an absolute path: a relative one is taken from the server's project (serverProjectDir), never from the folder the process runs in. */
export function resolveAgainstProject(given: string): string {
  return path.resolve(serverProjectDir(), given);
}

/** True when `dir` holds a manifest or lockfile of a supported ecosystem. */
export function isProjectDir(dir: string): boolean {
  // A marker that is a link to a network path or a device is not followed (projectFileStat; audit 2026-12-22).
  return PROJECT_MARKERS.some((m) => {
    try {
      return projectFileStat(path.join(dir, m)).isFile();
    } catch {
      return false;
    }
  });
}

/** Lowercased, forward slashes, no trailing slash: the form the app's plan stores project paths in. */
export function normalizeProjectPath(p: string): string {
  return withoutEnd(path.resolve(p).replace(/\\/g, "/").toLowerCase(), "/");
}

/** True when `candidate` is `root` or inside it. */
export function isWithin(candidate: string, root: string): boolean {
  const c = normalizeProjectPath(candidate);
  const r = normalizeProjectPath(root);
  return c === r || c.startsWith(`${r}/`);
}

/** POSIX directories that are the system's own, by exact path (a project may well live below /opt, /var or /usr/local/src). */
const POSIX_SYSTEM_DIRS = [
  "/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/usr/libexec", "/usr/share", "/usr/include", "/usr/local",
  "/bin", "/sbin", "/lib", "/lib64", "/etc", "/var", "/opt", "/home", "/mnt", "/media",
  "/Users", "/Library", "/Applications", "/Volumes", "/private", "/private/var", "/private/etc", "/cores",
];
/** POSIX trees no project lives in: the directory and everything below it. */
const POSIX_SYSTEM_TREES = ["/proc", "/sys", "/dev", "/boot", "/run", "/System"];

/**
 * Why `dir` is not scanned, when it is an operating-system directory or a filesystem root; null
 * for anything else. The sentence starts with the quoted path, so a caller can put "project_path"
 * or nothing before it.
 *
 * `project_path` was unconfined, and a server is started wherever its host happens to be
 * (`C:\Windows\System32` for many Windows hosts, `/` for a macOS app). A scan of System32 read
 * the clones that had landed there and sent 2,122 package pairs to OSV.dev and the registries
 * (audit 2026-11-11, M15). Refused: a drive or filesystem root; Windows' own directory and
 * everything below it; the roots of Program Files, ProgramData and Users; on POSIX the system's
 * own directories by exact path and the kernel/system trees whole.
 */
/**
 * Why `dir` is not opened, when it is a Windows path to another machine or into the device
 * namespace (path-reach.ts: every UNC spelling, `\\.\UNC\`, `\\?\GLOBALROOT\...`, WebDAV, NT object
 * paths); null otherwise. Judged from the text alone, before the filesystem is touched: opening
 * such a path makes Windows sign in to that host with the user's credentials, and `project_path`
 * is an argument an agent can be talked into passing. `\\.\UNC\h\s`, `//./UNC/h/s`,
 * `\\?\GLOBALROOT\Device\Mup\h\s`, `\\?\\UNC\h` and `\\?\UNC\\h` passed the earlier check, which took
 * `?` and `.` for local hosts, and were stat'ed: an SMB connection before the refusal (audit
 * 2026-12-22, S2).
 */
export function networkPathProblem(dir: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): string | null {
  const reach = pathReach(dir, options);
  if (reach.kind === "network") {
    return `"${dir}" is a network path on another machine, not a local project, so it is not opened: reading it would sign in to that machine with your Windows credentials. Map the share to a drive letter (or copy the project to this machine) and pass that path as project_path.`;
  }
  if (reach.kind === "device") {
    return `"${dir}" is a Windows device-namespace path (it can name a device, a pipe or another machine), not a local project, so it is not opened. Pass project_path with the absolute path of your project's root (or set FOURDA_PROJECT_DIR for the server).`;
  }
  return null;
}

/**
 * Why `dir` is not opened when the path itself is local but leads through a link (a symbolic
 * link or junction, such as one a cloned repository holds) whose target is a network path or a
 * device (path-links.ts); null otherwise. Each component is lstat'ed and each link's target judged
 * from its text before it is followed.
 */
export function linkedPathProblem(dir: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): string | null {
  const refused = refusedLinkOnPath(dir, options);
  if (!refused) return null;
  return `"${dir}" is not opened: ${refusedLinkWords(refused)}. Pass project_path with the absolute path of your project's root on this machine.`;
}

export function systemDirectoryProblem(dir: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): string | null {
  const network = networkPathProblem(dir, options);
  if (network) return network;
  // Judged in every spelling that names the same directory: the check was lexical, and
  // `\\127.0.0.1\C$\Windows\System32` (2,119 dependencies scanned), `\\?\C:\Windows`,
  // `\\localhost\C$\Windows` and `C:\PROGRA~1` all passed it (blind audit round 3, should-fix 3).
  const platform = options.platform ?? process.platform;
  if (platform === "win32" && /^[\\/]{2}\.[\\/]/.test(dir)) {
    return `"${dir}" is a Windows device path, not a project, so it is not scanned. Pass project_path with the absolute path of your project's root (or set FOURDA_PROJECT_DIR for the server).`;
  }
  for (const form of sameDirectoryForms(dir, platform, options.platform === undefined)) {
    const why = lexicalSystemDirectoryProblem(form, options);
    if (why) return form === dir ? why : why.replace(`"${form}"`, `"${dir}" (${form})`);
    // A WSL distribution's files reached from Windows (`\\wsl$\Ubuntu\etc`, `\\wsl.localhost\...`)
    // are judged as the POSIX paths they are, and its /mnt/<drive> as that Windows drive (blind audit round 4).
    const posix = platform === "win32" ? wslPosixPath(form) : null;
    if (posix !== null) {
      const drive = /^\/mnt\/([a-z])(?:\/(.*))?$/i.exec(posix);
      const asLinux = lexicalSystemDirectoryProblem(posix, { platform: "linux", env: {} });
      const asDrive = drive && drive[2] ? lexicalSystemDirectoryProblem(`${drive[1].toUpperCase()}:\\${drive[2].replace(/\//g, "\\")}`, options) : null;
      const found = asLinux ?? asDrive;
      if (found) return found.replace(/^"[^"]*"/, `"${dir}" (${posix} in WSL)`);
    }
  }
  return null;
}

/**
 * systemDirectoryProblem's sentence about the directory the server was started in. It read
 * `The server was started in "C:\Windows" is the Windows directory, ...` (blind audit round 4);
 * now `The server's directory "C:\Windows" is the Windows directory, ...`.
 */
export function serverDirectoryRefusal(refused: string): string {
  return `The server's directory ${refused}`;
}

/** The POSIX path inside a WSL distribution that `\\wsl$\<distro>\x` or `\\wsl.localhost\<distro>\x` names; null for any other path. */
function wslPosixPath(dir: string): string | null {
  const m = /^[\\/]{2}(?:wsl\$|wsl\.localhost)[\\/]+[^\\/]+(?:[\\/]+(?![\\/])(.*))?$/i.exec(dir);
  if (!m) return null;
  const rest = withoutEnd((m[1] ?? "").replace(/\\/g, "/"), "/");
  return `/${rest}`;
}

/**
 * The spellings of one directory: as given; on Windows without a `\\?\` prefix, and an
 * administrative share (`\\host\C$\x`) as the drive path it shares; and, on the live filesystem,
 * its real path (8.3 short names expanded, links followed).
 */
function sameDirectoryForms(dir: string, platform: NodeJS.Platform, live: boolean): string[] {
  const forms = new Set<string>();
  const add = (d: string | null | undefined) => {
    if (!d) return;
    forms.add(d);
    if (platform !== "win32") return;
    const unprefixed = d.replace(/^[\\/]{2}\?[\\/]UNC[\\/]/i, "\\\\").replace(/^[\\/]{2}\?[\\/]/, "");
    forms.add(unprefixed);
    const share = /^[\\/]{2}[^\\/]+[\\/]([a-z])\$(?:[\\/](.*))?$/i.exec(unprefixed);
    if (share) forms.add(`${share[1].toUpperCase()}:\\${(share[2] ?? "").replace(/\//g, "\\")}`);
  };
  add(dir);
  if (live) {
    for (const d of [...forms]) {
      try {
        add(projectRealpathNative(d));
      } catch {
        // Not there, or not readable: the spellings above still stand.
      }
    }
  }
  return [...forms];
}

function lexicalSystemDirectoryProblem(dir: string, options: { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv } = {}): string | null {
  const platform = options.platform ?? process.platform;
  const env = options.env ?? process.env;
  const p = platform === "win32" ? path.win32 : path.posix;
  if (!p.isAbsolute(dir)) return null;
  const caseless = platform === "win32" || platform === "darwin";
  const norm = (x: string) => {
    const clean = withoutEnd(p.normalize(x), "\\/");
    return caseless ? clean.toLowerCase() : clean;
  };
  const at = norm(dir);
  const within = (root: string) => at === norm(root) || at.startsWith(`${norm(root)}${p.sep}`);
  let what: string | null = null;
  if (at === norm(p.parse(p.normalize(dir)).root)) what = platform === "win32" ? "a drive root" : "the filesystem root";
  else if (platform === "win32") {
    const drive = env.SystemDrive || "C:";
    const windows = env.SystemRoot || env.windir || `${drive}\\Windows`;
    const users = `${drive}\\Users`;
    const exact = [
      env.ProgramFiles || `${drive}\\Program Files`,
      env["ProgramFiles(x86)"] || `${drive}\\Program Files (x86)`,
      env.ProgramData || `${drive}\\ProgramData`,
      users,
      // The shared and template profiles: no one's project (blind audit round 4).
      env.PUBLIC || `${users}\\Public`,
      `${users}\\Public`,
      `${users}\\Default`,
      `${users}\\Default User`,
      `${users}\\All Users`,
    ];
    // Trees Windows keeps for itself on every drive: the recycle bin, restore points, recovery.
    const driveRoot = p.parse(p.normalize(dir)).root;
    const trees = ["$Recycle.Bin", "System Volume Information", "Recovery", "Config.Msi"].map((t) => p.join(driveRoot, t));
    if (within(windows)) what = at === norm(windows) ? "the Windows directory" : `an operating-system directory (inside ${windows})`;
    else if (trees.some(within)) what = `an operating-system directory (inside ${trees.find(within)})`;
    else if (exact.some((d) => at === norm(d))) what = "an operating-system directory";
  } else if (POSIX_SYSTEM_TREES.some(within)) what = `an operating-system directory (inside ${POSIX_SYSTEM_TREES.find(within)})`;
  else if (POSIX_SYSTEM_DIRS.some((d) => at === norm(d))) what = "an operating-system directory";
  // WSL mounts each Windows drive at /mnt/<letter>.
  else if (/^\/mnt\/[a-z]$/.test(at)) what = "a drive root";
  if (!what) {
    // The user's home directory holds every project they have: scanned as one "project" it is the
    // same walk as a drive root. With `options.env` given, only that environment is read.
    const home = platform === "win32" ? env.USERPROFILE : env.HOME;
    const homeDir = home || (options.env === undefined ? os.homedir() : "");
    if (homeDir && p.isAbsolute(homeDir) && at === norm(homeDir)) what = "your home directory";
  }
  if (!what) return null;
  return `"${dir}" is ${what}, not a project, so it is not scanned: a scan there would read every lockfile below it and send each package name and version to OSV.dev and the registries. Pass project_path with the absolute path of your project's root (or set FOURDA_PROJECT_DIR for the server).`;
}

export type ProjectScope =
  | { kind: "project"; path: string; source: "argument" | "server_project" }
  | { kind: "all"; reason: string }
  | { kind: "error"; error: string };

/**
 * The scope for one call. An explicit path must be a directory on this
 * machine; `"*"` is every project; omitted, the server's project when it is
 * one, otherwise every project (a server started in a home directory has no
 * project to narrow to).
 */
export function resolveProjectScope(projectPath: string | undefined): ProjectScope {
  const given = projectPath?.trim();
  if (given === ALL_PROJECTS) return { kind: "all", reason: 'project_path "*" asks for every project' };
  if (given) {
    // Before anything is opened: a path on another machine is refused from its text alone.
    const network = networkPathProblem(given);
    if (network) return { kind: "error", error: `project_path ${network}` };
    // A relative path is one inside the project the server was started for, not inside the folder the server happens to
    // run in: started by the launcher (launcher.ts) or by a host with its own folder, that folder is the server's data
    // folder or the host's, and `project_path: "."` then named it. Measured on 2026-12-27 through setup's entry and
    // the Gemini extension's: "." answered "no lockfile or manifest was found" for a project that has them, and ".."
    // scanned the extension's own checkout. Started in the project itself, the two folders are one, as before.
    const abs = resolveAgainstProject(given);
    // A local path that leads through a link to another machine: refused before the stat follows it.
    const linked = linkedPathProblem(abs);
    if (linked) return { kind: "error", error: `project_path ${linked}` };
    let isDir = false;
    try {
      isDir = projectStatSync(abs).isDirectory();
    } catch {
      isDir = false;
    }
    if (!isDir) {
      return {
        kind: "error",
        error: `project_path "${given}" is not a directory on this machine. Pass the absolute path of a project root, "*" for every project, or omit it for ${serverProjectDir()}.`,
      };
    }
    const refused = systemDirectoryProblem(abs);
    if (refused) return { kind: "error", error: `project_path ${refused}` };
    return { kind: "project", path: abs, source: "argument" };
  }
  const own = serverProjectDir();
  if (isProjectDir(own)) return { kind: "project", path: path.resolve(own), source: "server_project" };
  // Started below a project's own folder (src/lib): that project.
  const above = nearestProjectAbove(own);
  if (above) return { kind: "project", path: above, source: "server_project" };
  return { kind: "all", reason: `the server's directory ${own} is not a project (no manifest or lockfile)` };
}

/**
 * The live layer for `scope`: the server's own when it already covers that
 * root, otherwise a fresh one resolved from the project tree at that path (as
 * vulnerability_scan does for its `project_path`).
 */
export function liveIntelFor<T extends Pick<LiveIntelligence, "getProjectRoot">>(
  liveIntel: T | null,
  db: FourDADatabase | null,
  scope: ProjectScope,
): T | LiveIntelligence | null {
  if (scope.kind !== "project" || !liveIntel) return liveIntel;
  const root = liveIntel.getProjectRoot();
  if (root && normalizeProjectPath(root) === normalizeProjectPath(scope.path)) return liveIntel;
  // A scope the server did not start for: resolve that tree. The connection
  // is only used for its cache (LiveCache never writes to the app's database).
  let raw;
  try {
    raw = db?.getRawDb();
  } catch {
    raw = undefined;
  }
  const scoped = new LiveIntelligence(raw ?? getServerCacheDb());
  // Never throws: a walk or a resolution that throws leaves the layer FAILED, and every tool answers NOT CHECKED with why (review 9, F1).
  scoped.readProject(scope.path, () => {
    const { entries, discovery } = scanProjectTree(scope.path);
    return { groups: treeResolutionGroups(entries), discovery };
  });
  return scoped;
}
