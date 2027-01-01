// SPDX-License-Identifier: Apache-2.0
/**
 * Every independently-locked project under a root, for standalone scanning.
 *
 * A repository root is often not where its lockfiles live: 4DA keeps
 * `src-tauri/Cargo.lock`, `relay/Cargo.lock`, `site/pnpm-lock.yaml` beside a
 * root `pnpm-lock.yaml`. Standalone mode used to read the root directory only,
 * so `npx @4da/mcp-server` started at the repo root never scanned the Rust
 * code at all (measured 2026-10-02: 0 of src-tauri's 791 crates). The desktop
 * app does not have this problem — it records each dependency's own manifest
 * directory — so this is the standalone counterpart of that inventory.
 *
 * A directory joins when it holds a lockfile (or go.mod / a requirements
 * file, which carry exact versions themselves). Workspace members that share
 * their root's lockfile are covered by the root.
 *
 * WHAT IS NOT READ IS ALWAYS SAID (2026-11-11). A lockfile is what is
 * installed, whatever .gitignore says about committing it, so the rule is
 * "label, never suppress":
 * - a lockfile that .gitignore lists, in an ordinary directory, is scanned
 *   (a project whose .gitignore named `package-lock.json` read "5
 *   dependencies, 0 vulnerable" while backend/package-lock.json held 750
 *   packages and 171 advisories);
 * - a dot-directory is an ordinary directory (`.github/actions/x`,
 *   `.design-system`, `.vscode/extensions/x`): scanned, unless it is one of
 *   the kinds below; so is `build/`, `dist/` or `out/` that the repository
 *   does not ignore (microsoft/vscode's `build/npm/gyp/`);
 * - a directory .gitignore excludes is not scanned (it is as often a scratch
 *   clone or a sibling tool as the project's own code, and its advisories
 *   would be reported as the project's), but every lockfile in it is listed
 *   by path (`discovery.skipped`, reason `gitignored_directory`);
 * - directories of installed code, a tool's build output or cache, and
 *   editor or agent state (EXCLUDED_DIRS) are never scanned: what they hold
 *   is a copy of something else. One the repository does not ignore is
 *   searched, and every lockfile in it is listed (reason
 *   `excluded_directory`); one it ignores is left out as it says, except that
 *   a lockfile sitting directly in an ignored `vendor/`, `target/` or `venv/`
 *   is listed (reason `output_directory`). Version-control data is never
 *   entered;
 * - test-fixture directories are counted, not scanned (FIXTURE_DIRS);
 * - a manifest with no lockfile beside it, and which no lockfile above
 *   holds as a workspace member, is listed (`unlockedManifests`): its
 *   dependencies were resolved nowhere.
 * A scan never reads as clean while a lockfile it found was not read.
 *
 * Bounded (MAX_DEPTH levels below the root, MAX_PROJECTS projects), and the
 * bound is never silent. langchain keeps 108 lockfiles up to three levels
 * down; the old bounds (depth 2, 64 projects) read 64 and dropped 44 with no
 * trace in any answer (2026-10-10). Past a bound the walk keeps going without
 * scanning, up to MAX_WALK_DIRS directories, so `discovery` can name every
 * lockfile that was left out and say why.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { IgnoreRules } from "./gitignore.js";
import { holdsFile } from "./live/file-names.js";
import { ABSENT, fileSignature, ofFolder, type FileSignature } from "./live/file-signature.js";
import { withReadsNoted } from "./live/reads-seen.js";
import { refusedLinkOnPath, type RefusedLink } from "./path-links.js";
import { tomlSyntaxProblem } from "./live/lockfile-parsers.js";
import { goWorkRootFor, isRequirementsFileName } from "./live/lockfile-parsers-pygo.js";
import { cargoMembersByLines, keepMemberPass, oneMemberPass } from "./live/cargo-members.js";
import { hasMergeConflict, readRuleFile, readTextFile } from "./live/text-file.js";
import { maxLockfileBytes } from "./live/bounded-read.js";
import { unreadPart } from "./live/unread-file.js";
import { tomlDependencyEntries, tomlPaths } from "./live/registry-spellings.js";
import { parsePyprojectDependencies, tomlTable } from "./project-manifests.js";
import { scanCurrentProject, type ProjectScanResult } from "./project-scanner.js";
import { startWalkBudget, walkBudgetNote } from "./walk-budget.js";
import { projectExists, projectReaddirSync, projectRealpathNative, projectStatSync } from "./project-fs.js";
import { withoutEnd } from "./text-runs.js";

const LOCK_MARKERS = [
  "package-lock.json",
  "npm-shrinkwrap.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "bun.lock",
  // Bun's binary lockfile cannot be read, but a directory that holds one is a project, and the answer says so.
  "bun.lockb",
  "Cargo.lock",
  "poetry.lock",
  "uv.lock",
  "pdm.lock",
  "Pipfile.lock",
  "go.mod",
  "Gemfile.lock",
  "gems.locked",
  "composer.lock",
];

/** The ecosystem (as the project scanner names it) a lockfile pins. */
const LOCK_ECOSYSTEM: Record<string, string> = {
  "package-lock.json": "npm",
  "npm-shrinkwrap.json": "npm",
  "pnpm-lock.yaml": "npm",
  "yarn.lock": "npm",
  "bun.lock": "npm",
  "bun.lockb": "npm",
  "Cargo.lock": "rust",
  "poetry.lock": "python",
  "uv.lock": "python",
  "pdm.lock": "python",
  "Pipfile.lock": "python",
  "go.mod": "go",
  "Gemfile.lock": "ruby",
  "gems.locked": "ruby",
  "composer.lock": "php",
};

/**
 * Directories excluded by their name: never scanned. Each holds a copy of
 * something that is not this project's own dependency set: installed code, a
 * tool's build output or cache, or the state of an editor or agent (worktree
 * copies of whole repositories: 4DA's `.claude/worktrees` held 55). One the
 * repository does not ignore is searched (bounded), and every lockfile in it
 * is listed (reason `excluded_directory`); one it ignores is left out as it
 * says. Names that are as often a project's own folder (`build`, `dist`,
 * `out`, `coverage`, `.vscode`, `.idea`) are not here: microsoft/vscode keeps
 * real projects in `build/npm/gyp/`, `build/win32/` and `.vscode/extensions/*`.
 */
const EXCLUDED_DIRS = new Set([
  // installed code
  "node_modules", "bower_components", "jspm_packages", "site-packages", "vendor", "Pods",
  ".venv", "venv", ".tox", ".nox", ".eggs", "__pycache__", ".bundle",
  // a tool's build output
  "target", ".next", ".nuxt", ".output", ".svelte-kit", ".turbo",
  ".parcel-cache", ".angular", ".vercel", ".netlify", ".serverless", ".docusaurus", ".expo", ".dart_tool", ".gradle", ".nx",
  // caches
  ".cache", ".pnpm-store", ".yarn", ".npm", ".pnpm", ".bun", ".cargo", ".rustup",
  ".mypy_cache", ".pytest_cache", ".ruff_cache", ".terraform",
  // editor and agent state
  ".claude", ".codex", ".cursor", ".worktrees", ".vscode-test", ".vscode-server",
]);

/** Version-control data: no working files, so never entered or searched. */
const VCS_DIRS = new Set([".git", ".hg", ".svn"]);

/** Never walked as part of the project: EXCLUDED_DIRS and VCS_DIRS. */
const isNeverWalked = (name: string) => EXCLUDED_DIRS.has(name) || VCS_DIRS.has(name);

/**
 * EXCLUDED_DIRS names that are also ordinary folder names. When the repository
 * ignores one, a lockfile sitting directly in it is still listed (reason
 * `output_directory`).
 */
const AMBIGUOUS_OUTPUT_DIRS = new Set(["vendor", "target", "venv"]);

/** Directories searched inside directories excluded by name, a budget of its own (node_modules alone can hold tens of thousands). */
export const MAX_EXCLUDED_WALK_DIRS = 2_000;

/**
 * Directories whose lockfiles are test data, not the project's dependencies:
 * a scan of the 4DA app repository's Rust tree read the 4DA conformance corpus
 * (tests/conformance/cases, 10,000+ vendored packages) as the app's own
 * (audit A3, 2026-10-12). Left out by default, counted and named in the
 * answer (`not_scanned`), and scanned on request (include_test_fixtures).
 */
const FIXTURE_DIRS = new Set([
  "fixtures", "__fixtures__", "testdata", "test-data", "test-fixtures", "__tests__", "tests", "test", "conformance",
]);

/** Whether a path is a directory (following links), false when it cannot be stat'ed. */
function isDirectoryPath(p: string): boolean {
  try {
    return projectStatSync(p).isDirectory();
  } catch {
    return false;
  }
}

/** Above this a setup.py or setup.cfg is not read to see whether it declares dependencies. */
const MAX_SETUP_BYTES = 256 * 1024;

/** Whether a setup.py or setup.cfg declares runtime dependencies of its own (`install_requires`). */
function declaresInstallRequires(file: string): boolean {
  try {
    const stat = projectStatSync(file);
    return stat.isFile() && stat.size <= MAX_SETUP_BYTES && /\binstall_requires\b/.test(readTextFile(file));
  } catch {
    return false;
  }
}

/**
 * Manifests and lockfiles this server does not read, by file name: those of
 * ecosystems it has no reader for, and files of ecosystems it does read in a
 * form it does not (conda's environment.yml, setup.py's install_requires, a
 * PEP 751 pylock.toml). Reported as `not_covered` so an empty or clean answer
 * is never read as "no dependencies" (audit A2: a Maven or .NET project was
 * told "No manifest files found... run from your project root"; audit
 * 2026-11-11: environment.yml and setup.py beside a lockfile went unmentioned).
 * `dir` lets setup.py / setup.cfg be opened: one that declares nothing is not listed.
 */
export function unsupportedEcosystem(name: string, names: string[], dir?: string): string | null {
  if (name === "pom.xml") return "Maven";
  if (/^build\.gradle(\.kts)?$/.test(name) || name === "gradle.lockfile") return "Maven (Gradle)";
  if (/\.(cs|fs|vb)proj$/i.test(name) || name === "packages.lock.json" || name === "packages.config" || name === "Directory.Packages.props") return "NuGet";
  if (name === "pubspec.lock") return "Pub";
  if (name === "mix.lock") return "Hex";
  if (name === "Package.resolved") return "SwiftPM";
  if (name === "Podfile.lock") return "CocoaPods";
  if (name === "conan.lock") return "ConanCenter";
  // Its npm: and jsr: packages are resolved nowhere else: a Deno project's whole tree goes unchecked.
  if (name === "deno.lock") return "Deno (deno.lock is not read)";
  if (name === "renv.lock") return "CRAN";
  if (name === "Gemfile" && !names.includes("Gemfile.lock")) return "RubyGems (Gemfile with no Gemfile.lock)";
  // Bundler's other pair: gems.rb locks to gems.locked (resolveRuby reads either lockfile).
  if (name === "gems.rb" && !names.includes("gems.locked") && !names.includes("Gemfile.lock")) return "RubyGems (gems.rb with no gems.locked)";
  if (name === "composer.json" && !names.includes("composer.lock")) return "Packagist (composer.json with no composer.lock)";
  if (/^environment\.ya?ml$/i.test(name)) return "Conda (environment.yml is not read)";
  if (/^pylock(\.[^.]+)?\.toml$/.test(name)) return "PyPI (pylock.toml, PEP 751, is not read)";
  if (name === "Pipfile" && !names.includes("Pipfile.lock")) return "PyPI (Pipfile with no Pipfile.lock)";
  if ((name === "setup.py" || name === "setup.cfg") && dir && declaresInstallRequires(path.join(dir, name))) {
    return `PyPI (${name}: install_requires is not read)`;
  }
  return null;
}

/** Entries listed in `notCovered`; the count covers the rest. */
const MAX_LISTED_NOT_COVERED = 25;

/**
 * Measured on langchain (108 lockfiles, up to 3 levels down; 2026-10-10):
 * the walk plus every project scan takes about 2 s. Depth 4 covers it with a
 * level to spare; 256 projects is 2.4x its count.
 * Round 20: depth 8. A monorepo with an example app at depth 5 left 10% of ordinary briefings incomplete; the walk
 * visits the same folders at any depth (it is bounded by MAX_WALK_DIRS), so on a 5,060-folder tree depth 4 cost 719 ms
 * of CPU and depth 8 625 ms (61 projects instead of 21; MAX_PROJECTS still bounds them).
 */
export const MAX_DEPTH = 8;
export const MAX_PROJECTS = 256;
/** Directories visited in total, scanned or not: the hard cap on the walk itself. */
const MAX_WALK_DIRS = 20_000;
/**
 * Directories visited inside gitignored directories, a budget of its own: a
 * large ignored tree (a data folder, a scratch clone) must not use up the
 * walk of the project itself.
 */
const MAX_IGNORED_WALK_DIRS = 5_000;
/** Lockfile paths listed in `discovery.skipped`; the count covers the rest. */
const MAX_LISTED_SKIPS = 50;
/**
 * Registry configuration files whose directory is recorded (`discovery.registryConfigDirs`). A Pipfile
 * too: one with a private `[[source]]` and no lockfile is no resolution group, and its packages are
 * private wherever they are named (R8, B4). So are Yarn 1's `.yarnrc` and the `.cargo` folder, which cargo looks for in
 * the folder of a manifest and in every folder above it: beside a manifest with no lockfile neither was read, and the
 * names of that manifest were looked up (review C2 of 2026-12-27, F3; in 6.7.2 too).
 */
const REGISTRY_CONFIG_FILES = new Set([".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml", "Pipfile", "pnpm-workspace.yaml", ".cargo"]);
/**
 * The dotenv files Bun loads before `bun install` (live/dotenv-registry.ts BUN_DOTENV_FILES, which a test holds this
 * equal to): beside a package.json one of them is a registry configuration file too. A folder that held only those two
 * was no folder the rules read, and a registry set there let the project's names be looked up (reported by the second
 * fix of the readers, 2026-12-27; in 6.7.2 too).
 */
export const BUN_DOTENV_NAMES: ReadonlySet<string> = new Set([".env", ".env.local", ".env.production", ".env.production.local"]);
/** Whether a folder with these entries holds a registry configuration file, as the file system finds one (live/file-names.ts). */
export function holdsRegistrySettings(names: readonly string[], platform: NodeJS.Platform = process.platform): boolean {
  return holdsFile(names, REGISTRY_CONFIG_FILES, platform) || (names.includes("package.json") && holdsFile(names, BUN_DOTENV_NAMES, platform));
}
/**
 * At most this many such directories are read for private scopes: the private-package rules' bound (MAX_RULE_DIRS).
 * Past it `registryConfigDirsTruncated` is set and the live layer withholds every name (one could be private by a
 * folder not read). It was 500, past which the rest went unread, silently.
 */
export const MAX_REGISTRY_CONFIG_DIRS = 4096;
/** The bound in force (MAX_REGISTRY_CONFIG_DIRS; a test lowers it to reach past it with a few folders). */
export const SETTINGS_FOLDERS = { bound: MAX_REGISTRY_CONFIG_DIRS };
/**
 * A file that makes its folder a project directory (`discovery.projectDirs`): a manifest of any ecosystem this server
 * reads, or a lockfile (lockfilesIn). A settings file added later to such a folder is read once the folder changes.
 */
const PROJECT_MANIFESTS = new Set(["package.json", "pyproject.toml", "Pipfile", "setup.py", "setup.cfg", "Cargo.toml", "go.mod", "go.work"]);
const isProjectManifest = (name: string) => PROJECT_MANIFESTS.has(name) || /^requirements[\w.-]*\.(txt|in)$/i.test(name);
/** At most this many project directories are listed (past it the live layer's watch bound has closed its rules). */
export const MAX_PROJECT_DIRS = 4096;
/**
 * Manifests listed in `discovery.unlockedManifests`, of each of two kinds: a Cargo.toml or package.json, which is read
 * for the private sources it names (unlockedManifestSources), and any other. The count covers the rest. With one count
 * for both, 25 pyproject.toml left a Cargo.toml after them unread, and a crate it takes from a private registry was
 * sent when asked about (conformance check of 2026-12-27).
 */
const MAX_LISTED_UNLOCKED = 25;
/**
 * How many Cargo.toml and package.json manifests with no lockfile are read for the private sources they name
 * (`discovery.unlockedForSources`): more than an answer lists. With the 25 that are listed as the ones that were
 * read, a repository of 30 crates that keep no lockfile (a library does not commit one) left the 26th unread, and a
 * crate it takes from a private registry was looked up when asked about (the second review's end-to-end layouts 9 and
 * 13, 2026-12-27; in 6.7.2 none was read). Reading one is a file read and a parse; the bound is for the repository
 * that holds thousands.
 *
 * One that declares no dependency is among them, whatever an answer lists: it may name its dependencies in a table that
 * is not counted (`peerDependencies`, which npm installs), the settings of its folder are asked through it, and one that
 * declares nothing yet is where an agent adds the first dependency while the server runs (reviews C1 F2 and C2 F3 of
 * 2026-12-27; in 6.7.2 too). Those take the places the others leave: thousands of `{ "type": "module" }` in a
 * repository's examples push no manifest with a dependency past the bound. So does the pyproject.toml of a project that a
 * uv.lock above holds, which is read for its sources alone.
 */
export const UNLOCKED_READ = { bound: 512 };

export interface ProjectTreeEntry {
  dir: string;
  scan: ProjectScanResult;
}

/**
 * Why a lockfile found was not scanned: past a bound, inside a directory
 * .gitignore excludes, directly inside an ignored build-output directory,
 * inside a directory excluded by its name, holding a merge conflict, behind a
 * link that leads outside the root, or in a directory that could not be read.
 */
export type SkipReason =
  | "depth"
  | "project_limit"
  | "gitignored_directory"
  | "output_directory"
  | "excluded_directory"
  | "merge_conflict"
  | "symlink_outside_root"
  /** A directory the walk could not list (its path ends in `/`): what it holds is not known. */
  | "unreadable";

/** What the walk left out, so an answer can say it is partial. */
export interface TreeDiscovery {
  /** Projects scanned (the root included). */
  projects: number;
  maxDepth: number;
  maxProjects: number;
  /** Lockfiles found but not scanned, relative to the root (the first MAX_LISTED_SKIPS). */
  skipped: Array<{ path: string; reason: SkipReason }>;
  /** Every lockfile found but not scanned (`skipped` may list fewer). */
  skippedCount: number;
  /** Round 19, Q2: `skippedCount` by reason (every one counted, not only the listed ones). */
  skippedByReason?: Partial<Record<SkipReason, number>>;
  /**
   * Of `skippedCount`, the files holding a merge conflict (reason `merge_conflict`, added by the
   * live layer: withMergeConflicts). lockfileProblemNotes words them, so discoveryNote does not.
   */
  mergeConflictCount?: number;
  /** True when the walk itself stopped at MAX_WALK_DIRS: lockfiles beyond it were not even counted. */
  walkTruncated: boolean;
  /** Set when the walk stopped on its time budget rather than at MAX_WALK_DIRS (walk-budget.ts). */
  walkStopped?: "time_budget";
  /** True when the search inside gitignored directories stopped at MAX_IGNORED_WALK_DIRS. */
  ignoredWalkTruncated?: boolean;
  /** True when the search inside directories excluded by name stopped at its bound (MAX_EXCLUDED_WALK_DIRS). */
  excludedWalkTruncated?: boolean;
  /** Manifests and lockfiles of ecosystems this server does not read (the first MAX_LISTED_NOT_COVERED), relative to the root. */
  notCovered?: Array<{ path: string; ecosystem: string }>;
  /** Every such file found (`notCovered` may list fewer). */
  notCoveredCount?: number;
  /** Lockfiles under test-fixture directories, left out unless include_test_fixtures was set. */
  fixtures?: { count: number; dirs: string[] };
  /**
   * Manifests that declare dependencies, in a directory with no lockfile,
   * which no lockfile above holds as a workspace member (the first
   * MAX_LISTED_UNLOCKED of each kind), relative to the root. Nothing resolved them, so
   * nothing of theirs was checked.
   */
  /** `unreadable`: the manifest could not be parsed, so what it declares is unknown. */
  unlockedManifests?: Array<{ path: string; ecosystem: string; dependencies: number; unreadable?: string }>;
  /** Every Cargo.toml and package.json with no lockfile and in no group, one that declares nothing too, read for the private sources it names: UNLOCKED_READ.bound of them, those that declare a dependency first (`unlockedManifests` lists fewer). */
  unlockedForSources?: Array<{ path: string; ecosystem: string; unread?: true; named?: true }>;
  /** Of `unlockedManifests`, each pyproject.toml whose folder or project a Python lockfile above holds all the same: damaged, or under another name than the lockfile's. */
  lockedMembers?: string[];
  /** Every such manifest found (`unlockedManifests` may list fewer). */
  unlockedManifestsCount?: number;
  /** Lockfiles that were scanned although .gitignore lists them, relative to the root. */
  gitignoredScanned?: string[];
  /**
   * Directories below the root holding a package-registry configuration (`.npmrc`, `.yarnrc.yml`,
   * `bunfig.toml`), absolute. A member's private scope is private for the whole project, lockfile
   * or not (live/private-packages.ts; blind audit round 4).
   */
  registryConfigDirs?: string[];
  /** Set when more folders hold such a settings file than are listed (SETTINGS_FOLDERS.bound): the rest go unread. */
  registryConfigDirsTruncated?: boolean;
  /** Those of registryConfigDirs that hold no settings file but a dotenv file Bun loads: the live layer watches them as project folders, not every one on every call. */
  dotenvOnlyDirs?: string[];
  /**
   * Every directory below the root holding a manifest or a lockfile (a group's directory, a workspace member's, an
   * unlocked manifest's), with a settings file or not, absolute: the places the live layer watches for a settings file
   * or a project added later (LiveIntelligence's watch set; review 17, F1). The first MAX_PROJECT_DIRS.
   */
  projectDirs?: string[];
  /**
   * The signature (file-signature.ts) of each of those folders, of the folders holding a settings file, of their parents
   * and of the root, taken just before the walk listed it: a file created in one after it was listed changes it, so the
   * live layer sees it on its next call, also in a folder this walk found first.
   */
  dirSignatures?: Record<string, string>;
  /**
   * Every file the walk read, with its signature from before (`signFolders`): what the walk found, and what it passed over, was
   * decided by them. One that made no group is in no other list. A pyproject.toml that was empty for a moment, a Cargo.lock that
   * was, a `.gitignore` that named a folder for a while: changed in place, which no folder's signature shows, each was read by
   * nobody afterwards, and a private git dependency was sent, or a project no longer scanned (2026-12-31, X1, Y1, Y3).
   */
  readFiles?: Record<string, FileSignature>;
  /** Set when the walk was started in a folder with no manifest and read the nearest project above it (nearestProjectAbove). */
  projectAbove?: { root: string; startedIn: string };
  /** Set when the walk was asked for a workspace member and read the workspace root instead (findWorkspaceRoot). */
  workspace?: WorkspaceRedirect;
  /**
   * The nearest lockfile above the root of a kind the root's manifests use, when the root has none
   * of its own and that lockfile could not be confirmed to hold it as a workspace member: named, not
   * read. `path` is absolute.
   */
  ancestorLockfile?: { path: string; kind: string };
}

/** A scan started in a workspace member, redirected to the workspace root whose lockfile pins it. */
export interface WorkspaceRedirect {
  /** Absolute: the workspace root that was read. */
  root: string;
  /** Absolute: the member the scan was started in. */
  startedIn: string;
  /** The file that holds the member, relative to `root`: its lockfile, or go.work. */
  lockfile: string;
  /** pnpm, npm, Yarn, Bun, Cargo, uv, Poetry, PDM or go.work. */
  kind: string;
}

export { isRequirementsFileName };

/** The lockfiles (and exact-pin files) that make a directory a project, by name. */
export function lockfilesIn(dir: string, listing?: string[]): string[] {
  let names: string[];
  try {
    names = listing ?? projectReaddirSync(dir);
  } catch {
    return [];
  }
  const found = names.filter((n) => LOCK_MARKERS.includes(n) || isRequirementsFileName(n));
  // pip-compile-multi and similar keep the pins in a requirements/ folder (superset: requirements/base.txt).
  // A `requirements` link whose target is a network path or a device is not listed (audit 2026-12-22, S6).
  if (names.includes("requirements") && !refusedLinkOnPath(path.join(dir, "requirements"), { below: dir })) {
    try {
      for (const n of projectReaddirSync(path.join(dir, "requirements"))) if (/\.txt$/i.test(n) && !/^syntax_test_/i.test(n)) found.push(`requirements/${n}`);
    } catch {
      // a file named "requirements"
    }
  }
  return found;
}

/** The ecosystem a lockfile name (as lockfilesIn returns it) pins, or null. */
function lockEcosystem(name: string): string | null {
  return LOCK_ECOSYSTEM[name] ?? (isRequirementsFileName(name) || name.startsWith("requirements/") ? "python" : null);
}

/** Workspace patterns read per directory; a manifest with more is not a real one. */
const MAX_WORKSPACE_PATTERNS = 200;

/** `*` and `?` within one path segment, without a regex (a pattern from a cloned repository must not be able to stall the walk). */
function segmentMatches(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === text[t])) {
      p++;
      t++;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p++;
      mark = t;
    } else if (star >= 0) {
      p = star + 1;
      t = ++mark;
    } else return false;
  }
  while (p < pattern.length && pattern[p] === "*") p++;
  return p === pattern.length;
}

/** A workspace glob (`packages/*`, `apps/**`, `tools/cli`) against a `/`-separated relative path: `**` spans directories. */
export function workspaceGlobMatches(pattern: string, relPath: string): boolean {
  const want = withoutEnd(pattern.replace(/^\.\//, ""), "/").split("/").filter(Boolean);
  const have = relPath.split("/").filter(Boolean);
  // reachable[j]: the pattern so far can end at have[0..j).
  let reachable = new Array<boolean>(have.length + 1).fill(false);
  reachable[0] = true;
  for (const segment of want) {
    const next = new Array<boolean>(have.length + 1).fill(false);
    if (segment === "**") {
      let seen = false;
      for (let j = 0; j <= have.length; j++) {
        seen ||= reachable[j];
        next[j] = seen;
      }
    } else {
      for (let j = 0; j < have.length; j++) if (reachable[j] && segmentMatches(segment, have[j])) next[j + 1] = true;
    }
    reachable = next;
  }
  return reachable[have.length];
}

/**
 * What the lockfiles of one directory cover below it. A manifest in a
 * subdirectory is pinned by a lockfile above only when it is one of that
 * lockfile's workspace members; any other manifest there was resolved by
 * nothing. kairos-mvp keeps a root package-lock.json (5 packages) and a
 * frontend/package.json with 22 dependencies and no lockfile: the root's
 * lockfile says nothing about them (2026-11-11).
 *
 * Read lazily, once: most directories with a lockfile have no manifest-only
 * directory below them.
 */
class LockCover {
  private js: { include: string[]; exclude: string[]; locked: Set<string> } | null = null;
  private cargo: Set<string> | null = null;
  private python: { names: Set<string>; folders: Set<string> } | null = null;

  constructor(
    private readonly dir: string,
    /** Relative to the walk's root ("" for the root itself). */
    readonly rel: string,
    private readonly locks: string[],
    /** Asked for a start folder (findWorkspaceRoot): whether this process knew it to be a member. Null for a folder of the walk. */
    private readonly known: boolean | null = null,
  ) {}

  private has(ecosystem: string): boolean {
    return this.locks.some((name) => lockEcosystem(name) === ecosystem);
  }

  private read(name: string): string {
    try {
      return readTextFile(path.join(this.dir, name));
    } catch {
      // A lockfile with a conflict mark left in it, or NULs, is still the one of the workspace: taken for one that does not hold
      // the member, the server started there read the member alone, and sent a name only the lockfile shows to be private
      // (review of 2027-01-01, L: Cargo, uv, Poetry, PDM). The root is read instead, which says the lockfile was not read.
      return this.known === null ? "" : shownText(path.join(this.dir, name), this.known);
    }
  }

  /** npm, pnpm, Yarn and Bun: the member directory matches a `workspaces` (package.json) or `packages` (pnpm-workspace.yaml) pattern. */
  coversPackageJson(memberRel: string): boolean {
    if (!this.has("npm")) return false;
    if (!this.js) {
      const patterns: string[] = [];
      try {
        const workspaces = (JSON.parse(this.read("package.json") || "{}") as { workspaces?: unknown }).workspaces;
        const list = Array.isArray(workspaces) ? workspaces : Array.isArray((workspaces as { packages?: unknown } | undefined)?.packages) ? (workspaces as { packages: unknown[] }).packages : [];
        for (const p of list) if (typeof p === "string") patterns.push(p);
      } catch {
        // no readable package.json: no workspaces declared there
      }
      let inPackages = false;
      for (const line of this.read("pnpm-workspace.yaml").split(/\r?\n/)) {
        if (/^\S/.test(line)) inPackages = /^packages:\s*$/.test(line);
        else if (inPackages) {
          const item = /^\s*-\s*(?:'([^']*)'|"([^"]*)"|(\S.*))$/.exec(line.trimEnd());
          const value = item ? (item[1] ?? item[2] ?? item[3]) : null;
          if (value) patterns.push(value);
        }
      }
      const kept = patterns.slice(0, MAX_WORKSPACE_PATTERNS).map((p) => p.trim()).filter((p) => p.length > 0 && p.length <= 512);
      this.js = { include: kept.filter((p) => !p.startsWith("!")), exclude: kept.filter((p) => p.startsWith("!")).map((p) => p.slice(1)), locked: this.lockedDirectories() };
    }
    const { include, exclude, locked } = this.js;
    if (locked.has(memberRel)) return true;
    return include.some((p) => workspaceGlobMatches(p, memberRel)) && !exclude.some((p) => workspaceGlobMatches(p, memberRel));
  }

  /**
   * The directories the lockfile itself names as its own: package-lock.json
   * keys every workspace and `file:` link target by its path (`packages/a`,
   * `lib`), pnpm-lock.yaml lists them under `importers:`. Their dependencies
   * are resolved in that lockfile whatever the workspace patterns say.
   */
  private lockedDirectories(): Set<string> {
    const dirs = new Set<string>();
    for (const name of ["package-lock.json", "npm-shrinkwrap.json"]) {
      if (!this.locks.includes(name)) continue;
      try {
        const packages = (JSON.parse(this.read(name) || "{}") as { packages?: Record<string, unknown> }).packages ?? {};
        for (const key of Object.keys(packages)) if (key && !key.includes("node_modules")) dirs.add(withoutEnd(key, "/"));
      } catch {
        // unreadable: resolveNpm reports it
      }
    }
    if (this.locks.includes("pnpm-lock.yaml")) {
      let inImporters = false;
      for (const line of this.read("pnpm-lock.yaml").split(/\r?\n/)) {
        if (/^\S/.test(line)) inImporters = /^importers:\s*$/.test(line);
        else if (inImporters) {
          const key = /^ {2}(?:'([^']+)'|"([^"]+)"|([^\s:'"][^:]*)):\s*$/.exec(line);
          const dir = key ? (key[1] ?? key[2] ?? key[3]) : null;
          if (dir && dir !== ".") dirs.add(withoutEnd(dir.replace(/^\.\//, ""), "/"));
        }
      }
    }
    return dirs;
  }

  private crates: boolean | null = null;

  /**
   * Whether the Cargo.toml beside the lockfile can say which crates are its members. Their manifests are read through it and
   * nobody else reads them: of one that is not TOML, or could not be read, a private crate just added in a member that is
   * whole was sent (review of 2027-01-01, J1). (With no Cargo.toml there, nothing changes.)
   */
  readsItsCrates(): boolean {
    if (this.crates === null) {
      try {
        this.crates = tomlSyntaxProblem(readTextFile(path.join(this.dir, "Cargo.toml"))) === null;
      } catch (error) {
        this.crates = (error as { code?: unknown }).code === "ENOENT";
      }
    }
    return this.crates;
  }

  /** Cargo: the lockfile holds the crate as a local package (a workspace member or path dependency has no `source`). */
  coversCrate(name: string): boolean {
    if (!this.has("rust")) return false;
    if (!this.cargo) {
      this.cargo = new Set();
      for (const block of this.read("Cargo.lock").split(/^\[\[package\]\]\s*$/m).slice(1)) {
        const body = block.split(/^\[/m)[0];
        const crate = /^name\s*=\s*"([^"]*)"/m.exec(body)?.[1];
        if (crate && !/^source\s*=/m.test(body)) this.cargo.add(crate);
      }
    }
    return this.cargo.has(name);
  }

  /**
   * Cargo: the workspace in the directory takes `memberRel` for a member, or its root manifest takes it by its path. A Cargo.lock names no
   * folder, so of a crate whose own `name` line is damaged or half typed it does not say that it is a member, and a server started in that
   * crate read it alone and sent a name the lockfile takes from git (2027-01-01).
   */
  listsCrateFolder(memberRel: string): boolean {
    if (!this.has("rust")) return false;
    const root = this.read("Cargo.toml");
    if (cargoMembersByLines(root, "exclude").some((p) => `${memberRel}/`.startsWith(`${path.posix.normalize(p).replace(/\/$/, "")}/`))) return false;
    if (cargoMembersByLines(root).some((p) => workspaceGlobMatches(p, memberRel))) return true;
    const lines = root.split("\n").filter((line) => !line.trimStart().startsWith("#"));
    return lines.flatMap((line) => line.split(/\bpath = "/).slice(1)).some((rest) => path.posix.normalize(rest.slice(0, Math.max(0, rest.indexOf('"')))).replace(/\/$/, "") === memberRel);
  }

  /**
   * Python: one of the directory's lockfiles holds the project, by its name or as the folder `memberRel` (a uv or Poetry workspace member, a path
   * dependency). The folder, because the name is not always there to read: by the name alone a member whose own `name` line was damaged, or
   * half typed, was a project of its own, and the scan sent the plain name the lockfile takes from git (2027-01-01).
   */
  coversPythonProject(name: string | null, memberRel: string | null): boolean {
    if (!this.has("python")) return false;
    if (!this.python) {
      this.python = { names: new Set(), folders: new Set() };
      for (const lock of ["uv.lock", "poetry.lock", "pdm.lock"]) {
        if (!this.locks.includes(lock)) continue;
        // (By what a damaged one shows, wherever it is asked: of a member let go for the length of a conflict the index stayed in force.)
        for (const block of (this.read(lock) || (this.known === null ? shownText(path.join(this.dir, lock), true) : "")).split(/^\[\[package\]\]\s*$/m).slice(1)) {
          const project = /^name\s*=\s*"([^"]*)"/m.exec(block.split(/^\[/m)[0])?.[1];
          if (project) this.python.names.add(project.trim().toLowerCase().replace(/[-_.]+/g, "-"));
          // uv: `source = { editable = "a/b" }`; PDM: `path = "./a/b"`; Poetry: `url = "a/b"` in [package.source].
          const folder = /^(?:source = \{ (?:editable|virtual|directory) = "([^"]*)"|(?:path|url) = "([^"]*)")/m.exec(block);
          if (folder) this.python.folders.add(path.posix.normalize(folder[1] ?? folder[2]).replace(/\/$/, ""));
        }
      }
    }
    return (memberRel !== null && this.python.folders.has(memberRel)) || (name !== null && this.python.names.has(name.trim().toLowerCase().replace(/[-_.]+/g, "-")));
  }

  /** coversPythonProject, where a uv.lock is among the directory's lockfiles. */
  coversUvProject(name: string): boolean {
    return this.locks.includes("uv.lock") && this.coversPythonProject(name, null);
  }
}

/** The path of `rel` below `base` (both relative to the walk's root). */
function below(base: string, rel: string): string {
  return base ? rel.slice(base.length + 1) : rel;
}

/**
 * The manifests in a directory with no lockfile of its own that declare
 * dependencies no lockfile above pins: the file, the ecosystem and how many
 * dependencies it declares. A manifest that declares nothing (a package.json
 * that only sets `"type": "module"`) and a workspace member of a lockfile
 * above (`covers`) are not listed.
 */
/**
 * Whether `content` may write `word` as a key: it holds the word, or a backslash, with which a quoted key can spell it.
 * The two readers below each parse the whole file, and both ran for every manifest that declares nothing: 40 such
 * `Cargo.toml` files of 3.9 MB took the walk 10.4 s, its whole budget, where 6.7.2 took 4 to 7 s (review E1 of the
 * round-3 fixes, E4). A manifest that cannot hold what a reader looks for is not parsed for it.
 */
const mayWrite = (content: string, word: RegExp): boolean => word.test(content) || content.includes("\\");

/** Whether a Cargo.toml has a `workspace` table with anything in it, in any form TOML writes one. */
const declaresCargoWorkspace = (content: string): boolean => {
  if (!mayWrite(content, /workspace/)) return false;
  const { paths, unread } = tomlPaths(content);
  return unread === null && paths.some((p) => p.path[0] === "workspace" && p.path.length > 1);
};

/** A manifest no lockfile pins. `bare`: it declares no dependency that is counted, or it is the pyproject.toml of a project a uv.lock above holds, so it is read for its sources and never listed. */
type UnlockedManifest = { name: string; ecosystem: string; dependencies: number; unreadable?: string; bare?: true; named?: true; held?: true };

/** Whether nothing that is a file stands at the path whose reading threw `error` (a folder of that name): no tool takes anything from it. */
const noFileThere = (error: unknown): boolean => unreadPart(error).kind === "nothing";

function unlockedManifestsIn(dir: string, rel: string, names: string[], covers: LockCover[]): UnlockedManifest[] {
  const out: UnlockedManifest[] = [];
  /** A manifest that is there and is not read (past the size bound, or a link that is not followed): what it declares is not known. */
  const unread = (name: string, ecosystem: string, error: unknown) => {
    out.push({ name, ecosystem, dependencies: 0, unreadable: `it could not be read: ${error instanceof Error ? error.message.slice(0, 200) : "an error"}` });
  };
  const read = (name: string, ecosystem?: string) => {
    try {
      return readTextFile(path.join(dir, name));
    } catch (error) {
      if (ecosystem !== undefined && (error as { code?: unknown }).code !== "ENOENT" && !(ecosystem === "PyPI" && noFileThere(error))) unread(name, ecosystem, error);
      return null;
    }
  };
  if (names.includes("package.json")) {
    const text = read("package.json", "npm");
    try {
      const pkg = JSON.parse(text ?? "{}") as Record<string, unknown>;
      const count = ["dependencies", "devDependencies", "optionalDependencies"].reduce(
        (n, field) => n + (pkg[field] && typeof pkg[field] === "object" ? Object.keys(pkg[field] as object).length : 0),
        0,
      );
      if (text !== null && !covers.some((c) => c.coversPackageJson(below(c.rel, rel)))) out.push({ name: "package.json", ecosystem: "npm", dependencies: count, ...(count === 0 ? { bare: true as const } : {}) });
    } catch {
      // Not JSON: what it declares is unknown, which is not "nothing" (review 2026-11-24): listed, unread.
      if (!covers.some((c) => c.coversPackageJson(below(c.rel, rel)))) out.push({ name: "package.json", ecosystem: "npm", dependencies: 0, unreadable: "it is not valid JSON" });
    }
  }
  if (names.includes("Cargo.toml")) {
    const text = read("Cargo.toml", "crates.io");
    const content = text ?? "";
    const broken = tomlSyntaxProblem(content);
    if (broken) out.push({ name: "Cargo.toml", ecosystem: "crates.io", dependencies: 0, unreadable: `it is not valid TOML: ${broken}` });
    let table = "";
    let count = 0;
    let crate: string | null = null;
    for (const line of content.split(/\r?\n/)) {
      const header = /^\s*\[([^\]]+)\]\s*$/.exec(line);
      if (header) table = header[1].trim();
      else if (/(?:^|\.)(?:dev-|build-)?dependencies$/.test(table) && /^\s*[A-Za-z_][\w-]*\s*[=.]/.test(line)) count++;
      else if (table === "package") crate ??= /^\s*name\s*=\s*"([^"]*)"/.exec(line)?.[1] ?? null;
    }
    // Dependencies in a spelling the lines above do not count (`[dependencies.<name>]`, `[dev_dependencies]`): F15.
    // (That reader folds the case of a table's name, so the word is looked for in any case.)
    if (!broken && count === 0 && mayWrite(content, /dependencies/i)) count = tomlDependencyEntries(content, "cargo");
    const covered = crate !== null && covers.some((c) => c.coversCrate(crate as string));
    if (!broken && count > 0 && !covered) out.push({ name: "Cargo.toml", ecosystem: "crates.io", dependencies: count });
    // In the lockfile, and its root says nothing of it: read for its sources, and not said to have no lockfile.
    else if (!broken && count > 0 && !covers.some((c) => c.coversCrate(crate as string) && c.readsItsCrates())) out.push({ name: "Cargo.toml", ecosystem: "crates.io", dependencies: count, bare: true });
    // A workspace root that declares nothing itself: its members' manifests say where their crates come from, and a
    // member whose list could not be read, or one in a folder this walk does not enter (`vendor/`, `target/`), is
    // reached only through it. Listed, so that the private-source rules read it with its members (the lead's check
    // of 2026-12-27: such a root was read by nobody, and a private crate of a member was looked up).
    else if (!broken && count === 0 && declaresCargoWorkspace(content)) out.push({ name: "Cargo.toml", ecosystem: "crates.io", dependencies: 0 });
    else if (!broken && count === 0 && !covered && text !== null) out.push({ name: "Cargo.toml", ecosystem: "crates.io", dependencies: 0, bare: true });
  }
  if (names.includes("pyproject.toml")) {
    const held = (content: string): boolean => covers.some((c) => c.coversPythonProject(pythonProjectOf(content), below(c.rel, rel)));
    const named = (content: string): boolean => {
      const project = pythonProjectOf(content);
      return project !== null && covers.some((c) => c.coversPythonProject(project, null));
    };
    try {
      const content = read("pyproject.toml", "PyPI") ?? "";
      const broken = tomlSyntaxProblem(content);
      if (broken) {
        // A member of a project above is one with a comma missing too. Taken for a project of its own, the plain name it gives counted
        // for a package of PyPI, and the lockfile's word that it is from git for nothing: the scan sent it (2027-01-01; in 6.7.2 too).
        out.push({ name: "pyproject.toml", ecosystem: "PyPI", dependencies: 0, unreadable: `it is not valid TOML: ${broken}`, ...(held(content) ? { held: true as const } : {}) });
        return out;
      }
      const declared = parsePyprojectDependencies(content);
      // Or dependencies in a spelling that reader does not name (`[tool.poetry.dependencies.<name>]`): F15.
      const count = declared.deps.length + declared.devDeps.length || tomlDependencyEntries(content, "pyproject");
      const project = pythonProjectOf(content);
      if (count > 0 && !named(content)) out.push({ name: "pyproject.toml", ecosystem: "PyPI", dependencies: count, ...(held(content) ? { held: true as const } : {}) });
      // A project a lockfile above lists: its own file says where a dependency comes from that the lock does not hold yet, and
      // nobody read it (uv: fifth review of the readers, U1, 2026-12-29; Poetry and PDM: a private git dependency of a member was
      // sent once a poetry.lock older than it appeared at the root, review of 2026-12-31, D1). `named`: of a Poetry or PDM member only
      // the sources it gives by name; an index of its own is not the root's, and would withhold every package no lockfile holds.
      else if (named(content)) out.push({ name: "pyproject.toml", ecosystem: "PyPI", dependencies: count, bare: true, ...(covers.some((c) => c.coversUvProject(project as string)) ? {} : { named: true as const }) });
    } catch {
      // unreadable: nothing can be said about it
    }
  }
  return out;
}

/** Levels searched above a directory for its workspace root when no git repository encloses it. */
const MAX_WORKSPACE_PARENTS = 6;
/** Levels searched above a directory for the `.git` of the repository that encloses it. */
const MAX_REPOSITORY_PARENTS = 64;

/** The kind of workspace a lockfile (or go.work) belongs to, as an answer names it. */
const WORKSPACE_KIND: Record<string, string> = {
  "npm-shrinkwrap.json": "npm",
  "package-lock.json": "npm",
  "pnpm-lock.yaml": "pnpm",
  "yarn.lock": "Yarn",
  "bun.lock": "Bun",
  "bun.lockb": "Bun",
  "Cargo.lock": "Cargo",
  "uv.lock": "uv",
  "poetry.lock": "Poetry",
  "pdm.lock": "PDM",
  "go.work": "go.work",
};

const caselessPaths = process.platform === "win32" || process.platform === "darwin";
const samePath = (a: string, b: string) => (caselessPaths ? a.toLowerCase() === b.toLowerCase() : a === b);

/**
 * The directories above `dir` its workspace root may be in, nearest first: up to the root of the
 * git repository that encloses it, and never past it; with no repository, at most
 * MAX_WORKSPACE_PARENTS levels and never the home directory, anything above it, or a filesystem
 * root (a stray lockfile in a home directory belongs to no project below it). None when `dir` is a
 * repository root itself.
 */
export function workspaceSearchDirs(dir: string): string[] {
  if (projectExists(path.join(dir, ".git"))) return [];
  const above: string[] = [];
  for (let at = dir, level = 0; level < MAX_REPOSITORY_PARENTS; level++) {
    const parent = path.dirname(at);
    if (parent === at) break;
    above.push(parent);
    if (projectExists(path.join(parent, ".git"))) return above;
    at = parent;
  }
  const home = path.resolve(os.homedir());
  const out: string[] = [];
  for (const candidate of above.slice(0, MAX_WORKSPACE_PARENTS)) {
    const prefix = candidate.endsWith(path.sep) ? candidate : `${candidate}${path.sep}`;
    if (path.dirname(candidate) === candidate || samePath(candidate, home) || (caselessPaths ? home.toLowerCase() : home).startsWith(caselessPaths ? prefix.toLowerCase() : prefix)) break;
    out.push(candidate);
  }
  return out;
}

/**
 * What a file above or beside the start folder shows, for the question which workspace a member belongs to (and, as of a `known` start, for the
 * crates a damaged Cargo.toml names, which are withheld: heardCrates in live/index.ts). Of a start this process
 * knew to be a member (`known`): both sides of a conflict and what stands beside NULs, so that it is not let go for the length of the damage.
 * Of any other, what 6.7.2 reads there: a file in a conflict says nothing, one with NULs what stands beside them. A start moved to the
 * workspace's root on more than that leaves its own settings read by nobody, and what only they keep back was sent (reviews of 2027-01-02).
 * Up to the bound for any file, not its kind's (a Cargo.lock of 7 MB was taken for one that does not hold the member: 2027-01-01, B1).
 */
export function shownText(file: string, known: boolean): string {
  const got = readRuleFile(file, { bytes: maxLockfileBytes(""), words: "", uncounted: true, pastItsKind: true });
  const text = got.state === "read" ? got.text : got.state === "unreadable" && got.bytes ? got.bytes.toString("utf8") : "";
  return known ? text.replaceAll("\0", "") : hasMergeConflict(text) ? "" : text;
}

/** The manifest in `file`, or what a damaged one shows (shownText). */
function memberText(file: string, known: boolean): string {
  try {
    return readTextFile(file);
  } catch {
    return shownText(file, known);
  }
}

/** The `[package] name` of the Cargo.toml in `dir`, or null. */
function crateNameIn(dir: string, known: boolean): string | null {
  try {
    return /^[^\S\n\r\u2028\u2029]*name\s*=\s*"([^"\n]+)"/m.exec(tomlTable(memberText(path.join(dir, "Cargo.toml"), known), "package") ?? "")?.[1] ?? null;
  } catch {
    return null;
  }
}

/** The project name of the pyproject.toml in `dir` (`[project]` or `[tool.poetry]`), or null. */
function pythonProjectIn(dir: string, known: boolean): string | null {
  try {
    const content = memberText(path.join(dir, "pyproject.toml"), known);
    return pythonProjectOf(content);
  } catch {
    return null;
  }
}

const pythonProjectOf = (content: string): string | null => /^name\s*=\s*["']([^"'\n]+)["']/m.exec(tomlTable(content, "project") ?? tomlTable(content, "tool.poetry") ?? "")?.[1] ?? null;

/**
 * The start folders this process has found to be members, each with its place below the workspace. A member whose name is changed while the
 * server runs (half typed, and saved) is that workspace's still, where the lockfile or the workspace lists its folder; read alone, a name the
 * lockfile takes from git was sent (2027-01-01). One under another name from the start may be a new package: it is read alone, as in 6.7.2.
 */
const knownMembers = new Set<string>();
const memberKey = (start: string, rel: string): string => `${start}\0${rel}`;
const knownMember = (start: string, rel: string): boolean => knownMembers.has(memberKey(start, rel));
function noteMember(start: string, rel: string): void {
  if (knownMembers.size < 1_000) knownMembers.add(memberKey(start, rel));
}

/**
 * Where a scan started in `dir` belongs when `dir` is a workspace member with no lockfile of its
 * own: the nearest directory above it (workspaceSearchDirs) whose lockfile holds it as a member,
 * by what that workspace declares (pnpm-workspace.yaml or `workspaces` patterns and the
 * lockfile's own importers, a Cargo.lock local package, a uv/Poetry/PDM lock package, a go.work
 * `use`). Failing that, the nearest lockfile above of a kind `dir`'s manifests use, unconfirmed:
 * it is named and never read. Null when neither applies.
 */
export function findWorkspaceRoot(dir: string): { redirect: WorkspaceRedirect } | { unconfirmed: { path: string; kind: string } } | null {
  const start = path.resolve(dir);
  let names: string[];
  try {
    names = projectReaddirSync(start);
  } catch {
    return null;
  }
  const own = new Set(lockfilesIn(start, names).map(lockEcosystem));
  const wantsJs = names.includes("package.json") && !own.has("npm");
  const wantsRust = names.includes("Cargo.toml") && !own.has("rust");
  const wholeCrate = wantsRust ? crateNameIn(start, false) : null;
  // By its folder a crate or a Python project is the workspace's only where this process knew it to be: at the workspace's root its own settings
  // (.cargo/config.toml, uv.toml, an index) may be read by nobody, and a name from the registry they set was sent (2027-01-01, 2027-01-02). (A workspace root of its own is a member of none.)
  const lists = (cover: LockCover, rel: string): boolean => knownMember(start, rel) && cover.listsCrateFolder(rel) && !/^[ \t]{0,64}\[workspace/m.test(memberText(path.join(start, "Cargo.toml"), true));
  const wantsPython = names.includes("pyproject.toml") && !own.has("python");
  const wholeProject = wantsPython ? pythonProjectIn(start, false) : null;
  // A Go module's go.mod is its own, but the go.work that uses it decides what is built.
  const wantsGo = names.includes("go.mod") && !names.includes("go.work") && [...own].every((e) => e === "go");
  if (!wantsJs && !wantsRust && !wantsPython && !wantsGo) return null;
  const work = wantsGo ? goWorkRootFor(start, (file) => memberText(file, knownMember(start, path.relative(path.dirname(file), start).replace(/\\/g, "/")))) : null;
  let unconfirmed: { path: string; kind: string } | null = null;
  for (const ancestor of workspaceSearchDirs(start)) {
    const rel = path.relative(ancestor, start).replace(/\\/g, "/");
    const known = knownMember(start, rel);
    const crate = wholeCrate ?? (wantsRust && known ? crateNameIn(start, true) : null);
    const project = wholeProject ?? (wantsPython && known ? pythonProjectIn(start, true) : null);
    const locks = lockfilesIn(ancestor);
    const cover = new LockCover(ancestor, "", locks, known);
    const candidates: Array<{ lockfile: string; member: () => boolean; nameless?: boolean }> = [];
    if (wantsJs) {
      const lockfile = ["npm-shrinkwrap.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"].find((n) => locks.includes(n));
      if (lockfile) candidates.push({ lockfile, member: () => cover.coversPackageJson(rel) });
    }
    if (wantsRust && locks.includes("Cargo.lock")) candidates.push({ lockfile: "Cargo.lock", member: () => (crate !== null && cover.coversCrate(crate)) || lists(cover, rel), nameless: crate === null });
    if (wantsPython) {
      const lockfile = ["uv.lock", "poetry.lock", "pdm.lock"].find((n) => locks.includes(n));
      if (lockfile) candidates.push({ lockfile, member: () => cover.coversPythonProject(project, known ? rel : null), nameless: project === null });
    }
    if (wantsGo && projectExists(path.join(ancestor, "go.work"))) {
      candidates.push({ lockfile: "go.work", member: () => work !== null && samePath(path.resolve(work), path.join(ancestor, "go.work")) });
    }
    for (const { lockfile, member, nameless } of candidates) {
      if (member()) {
        noteMember(start, rel);
        return { redirect: { root: ancestor, startedIn: start, lockfile, kind: WORKSPACE_KIND[lockfile] ?? lockfile } };
      }
      if (!nameless) unconfirmed ??= { path: path.join(ancestor, lockfile), kind: WORKSPACE_KIND[lockfile] ?? lockfile };
    }
  }
  return unconfirmed ? { unconfirmed } : null;
}

/** The sentence an answer leads with when the scan was started in a workspace member and read the workspace root, or null. */
export function workspaceNote(discovery: TreeDiscovery | null): string | null {
  const ws = discovery?.workspace;
  const above = discovery?.projectAbove;
  if (!ws && above) return `Started in ${path.relative(above.root, above.startedIn).replace(/\\/g, "/") || above.startedIn}, a folder with no manifest inside the project at ${above.root}: that project was read (project_root).`;
  if (!ws) return null;
  const member = path.relative(ws.root, ws.startedIn).replace(/\\/g, "/") || ws.startedIn;
  const why = ws.kind === "go.work" ? "it is built as part of that workspace's go.work" : `its dependencies are pinned in that workspace's ${ws.lockfile}`;
  return `Started in ${member}, a member of the ${ws.kind} workspace at ${ws.root}: ${why}, so the workspace root was read (project_root).`;
}

/**
 * The root (always) and every locked project below it, each with its own
 * scan, plus everything the walk found and did not scan (see the header:
 * label, never suppress). Started in a workspace member whose lockfile is in
 * the workspace root above it, the workspace root is walked instead and
 * `discovery.workspace` says so; a lockfile above that could not be confirmed
 * to hold it is named (`discovery.ancestorLockfile`), never read.
 */
/** A manifest or lockfile of a supported ecosystem, by file name. */
const PROJECT_FILES = ["package.json", "Cargo.toml", "pyproject.toml", "requirements.txt", "Pipfile", "setup.py", "go.mod", "Gemfile", "gems.rb", "composer.json"];

function holdsProject(dir: string): boolean {
  let names: string[];
  try {
    names = projectReaddirSync(dir);
  } catch {
    return false;
  }
  return names.some((n) => PROJECT_FILES.includes(n)) || lockfilesIn(dir, names).length > 0;
}

/** Levels nearestProjectAbove climbs at most. */
const MAX_CLIMB = 3;

/** A project of an ecosystem this server does not read: it is a project of its own, never the inside of one above. */
function foreignProject(dir: string): boolean {
  let names: string[];
  try {
    names = projectReaddirSync(dir);
  } catch {
    return false;
  }
  return names.some((n) => /^(?:pom\.xml|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|build\.sbt|mix\.exs|Package\.swift|pubspec\.yaml|CMakeLists\.txt|deno\.jsonc?|.+\.(?:csproj|fsproj|vbproj|sln))$/i.test(n));
}

/**
 * Whether a folder below `dir` (a few levels, a bounded number of folders) holds a manifest or
 * lockfile: then `dir` is a folder of projects, scanned as it is, never the inside of one. Past the
 * bound the answer is yes (do not climb).
 */
function projectBelow(dir: string): boolean {
  let queue = [dir];
  let seen = 0;
  for (let depth = 0; depth < 4 && queue.length > 0; depth++) {
    const next: string[] = [];
    for (const d of queue) {
      let entries: fs.Dirent[];
      try {
        entries = projectReaddirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        if (!e.isDirectory() || e.name === "node_modules" || e.name.startsWith(".")) continue;
        if (++seen > 400) return true;
        const sub = path.join(d, e.name);
        if (holdsProject(sub)) return true;
        next.push(sub);
      }
    }
    queue = next;
  }
  return false;
}

/**
 * The nearest directory above `dir` that holds a manifest or lockfile, when `dir` holds none:
 * started in `packages/a/src/lib` or `crates/a/src/bin`, the project is the folder above it, and
 * nothing was known there (re-check 2026-11-24: siblings and path crates asked about were sent).
 * Within workspaceSearchDirs's bounds (inside the git repository, never at or above home). Null
 * when `dir` is a project itself or nothing above it is.
 */
export function nearestProjectAbove(dir: string): string | null {
  const start = path.resolve(dir);
  if (holdsProject(start) || foreignProject(start) || projectBelow(start)) return null;
  // At most a few levels (`src/lib`, `src/bin`), and never past a folder that is a project of an
  // ecosystem this server does not read (a Maven or Gradle project is its own project).
  // Only inside a git repository, and never above its root: workspaceSearchDirs ends at the folder
  // holding `.git` when there is one; without one nothing above the start is read (check of round 2,
  // b-nogit: a parent outside any repository became the project).
  const above = workspaceSearchDirs(start);
  const repoRoot = above[above.length - 1];
  if (!repoRoot || !projectExists(path.join(repoRoot, ".git"))) return null;
  for (const ancestor of above.slice(0, MAX_CLIMB)) {
    if (holdsProject(ancestor)) return ancestor;
    if (foreignProject(ancestor)) return null;
  }
  return null;
}

/**
 * Thrown by the walk when a folder it reads holds a link (a junction or symbolic link) whose target, as its text says,
 * is a network path on another machine or a Windows device path (path-reach.ts), or a link that cannot be judged.
 * The live layer is then FAILED (init-failure.ts words the reason): nothing of the project is read, every name is
 * withheld and every tool answers NOT CHECKED.
 *
 * Audit 2026-12-22, S6: a repository holding `vendor-shared -> \\host\share\x` made the start-up walk resolve the link
 * (realpathSync.native) and list its target, so Windows connected to that host over SMB and signed in with the user's
 * credentials (vulnerability_scan then timed out after 24.3 s). Why the whole project and not the link alone: a link is
 * followed by every call on a path through it, an lstat included, and more than a hundred readers open fixed file names
 * in the project's folders (and through workspace globs) without the walk; skipping the link would leave all of them to
 * follow it. Only folders the walk reads are judged: links inside an excluded or ignored folder (node_modules) are listed
 * by name and never followed.
 */
export class LinkNotFollowedError extends Error {
  constructor(readonly refused: RefusedLink) {
    super(refused.reach === null ? "a link that could not be judged was not followed" : "a link whose target is a network path or a device was not followed");
    // Where the judge gave up (the link could not be read, or leads through more links or names than are walked), the
    // reason says that, and not where the link leads (init-failure.ts).
    this.name = refused.reach === null ? "LinkNotJudged" : "LinkNotFollowed";
  }
}

/** The first link among `children` (a listing of `dir`) that is not followed (path-links.ts), or null. Reads only the links' own targets. */
export function refusedLinkAmong(dir: string, children: readonly fs.Dirent[]): RefusedLink | null {
  for (const child of children) {
    if (!child.isSymbolicLink()) continue;
    const refused = refusedLinkOnPath(path.join(dir, child.name), { below: dir });
    if (refused) return { ...refused, met: path.join(dir, child.name) };
  }
  return null;
}

/** Throws LinkNotFollowedError when `dir` holds a link that is not followed; a folder that cannot be listed holds none it would read. */
function judgeLinksIn(dir: string): void {
  let children: fs.Dirent[];
  try {
    children = projectReaddirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  const refused = refusedLinkAmong(dir, children);
  if (refused) throw new LinkNotFollowedError(refused);
}

export function scanProjectTree(
  root: string,
  limits: { maxDepth: number; maxProjects: number; maxExcludedDirs?: number } = { maxDepth: MAX_DEPTH, maxProjects: MAX_PROJECTS },
  options: { includeFixtures?: boolean; signFolders?: boolean } = {},
): { entries: ProjectTreeEntry[]; discovery: TreeDiscovery } {
  // One reading of each Cargo workspace's members for the walk, kept for the start of the live layer on what it gives.
  return oneMemberPass(() => {
    const reads = new Map<string, FileSignature>();
    const tree = options.signFolders ? withReadsNoted(root, reads, () => scanTree(root, limits, options)) : scanTree(root, limits, options);
    // (Not a folder, nor a file that was not there: the folders' own signatures say what is in them.)
    if (options.signFolders) tree.discovery.readFiles = { ...Object.fromEntries([...reads].filter(([, signature]) => signature !== ABSENT && !ofFolder(signature))), ...tree.discovery.readFiles };
    keepMemberPass(tree.discovery);
    return tree;
  });
}

function scanTree(
  root: string,
  limits: { maxDepth: number; maxProjects: number; maxExcludedDirs?: number },
  options: { includeFixtures?: boolean; signFolders?: boolean },
): { entries: ProjectTreeEntry[]; discovery: TreeDiscovery } {
  // Before any file of the project or of a folder above it (up to the repository's root, which the search for a
  // workspace reads) is opened: their links are judged by their targets' text (audit 2026-12-22, S6).
  for (const dir of [root, ...workspaceSearchDirs(path.resolve(root))]) judgeLinksIn(dir);
  const above = nearestProjectAbove(root);
  if (above) {
    const inner = scanProjectTree(above, limits, options);
    return inner.discovery.workspace ? inner : { entries: inner.entries, discovery: { ...inner.discovery, projectAbove: { root: above, startedIn: path.resolve(root) } } };
  }
  const found = findWorkspaceRoot(root);
  if (found && "redirect" in found) {
    const tree = walkProjectTree(found.redirect.root, limits, options);
    return { entries: tree.entries, discovery: { ...tree.discovery, workspace: found.redirect } };
  }
  const tree = walkProjectTree(root, limits, options);
  return found ? { entries: tree.entries, discovery: { ...tree.discovery, ancestorLockfile: found.unconfirmed } } : tree;
}

function walkProjectTree(
  root: string,
  limits: { maxDepth: number; maxProjects: number; maxExcludedDirs?: number },
  options: { includeFixtures?: boolean; signFolders?: boolean },
): { entries: ProjectTreeEntry[]; discovery: TreeDiscovery } {
  const entries: ProjectTreeEntry[] = [{ dir: root, scan: scanCurrentProject(root) }];
  const ignore = new IgnoreRules(root);
  const budget = startWalkBudget(ignore);
  const skipped: TreeDiscovery["skipped"] = [];
  let skippedCount = 0;
  const skippedByReason: Partial<Record<SkipReason, number>> = {};
  let visited = 0;
  let walkTruncated = false;
  let ignoredVisited = 0;
  let ignoredWalkTruncated = false;
  const maxExcludedDirs = limits.maxExcludedDirs ?? MAX_EXCLUDED_WALK_DIRS;
  let excludedVisited = 0;
  let excludedWalkTruncated = false;
  const notCovered: Array<{ path: string; ecosystem: string }> = [];
  let notCoveredCount = 0;
  const fixtures = { count: 0, dirs: [] as string[] };
  const unlocked: NonNullable<TreeDiscovery["unlockedManifests"]> = [];
  const forSources: NonNullable<TreeDiscovery["unlockedForSources"]> = [];
  const lockedMembers: string[] = [];
  /** The ones that declare no dependency: read in the places the others leave. */
  const bareForSources: typeof forSources = [];
  /** The two manifests in the folder of a project that is scanned: one with neither a lockfile of its kind nor a dependency makes no group. */
  const noteBareInProject = (rel: string, names: string[], locks: string[], scan: ProjectScanResult) => {
    for (const [name, language, ecosystem] of [["package.json", "npm", "npm"], ["Cargo.toml", "rust", "crates.io"]] as const) {
      if (names.includes(name) && !scan.depsByEcosystem[language] && !locks.some((lock) => lockEcosystem(lock) === language)) bareForSources.push({ path: rel ? `${rel}/${name}` : name, ecosystem });
    }
  };
  let unlockedCount = 0;
  const gitignoredScanned: string[] = [];
  const registryConfigDirs: string[] = [];
  const dotenvOnlyDirs: string[] = [];
  let registryConfigDirsTruncated = false;
  const noteRegistryConfig = (dir: string, names: string[]) => {
    if (!holdsRegistrySettings(names)) return;
    if (registryConfigDirs.length < SETTINGS_FOLDERS.bound) {
      registryConfigDirs.push(dir);
      if (!holdsFile(names, REGISTRY_CONFIG_FILES)) dotenvOnlyDirs.push(dir);
    }
    else registryConfigDirsTruncated = true;
  };
  /** A folder whose pyproject.toml could not be read: the rules read it for the names in its bytes (private-packages.ts), so it counts as one that holds settings. */
  const noteUnreadPyproject = (dir: string) => {
    if (registryConfigDirs.at(-1) === dir) return;
    if (registryConfigDirs.length >= SETTINGS_FOLDERS.bound) registryConfigDirsTruncated = true;
    else registryConfigDirs.push(dir);
  };
  const projectDirs: string[] = [];
  const noteProjectDir = (dir: string, names: string[], locks: string[]) => {
    if (projectDirs.length < MAX_PROJECT_DIRS && (locks.length > 0 || names.some(isProjectManifest))) projectDirs.push(dir);
  };
  const noteSkipped = (lockPath: string, reason: SkipReason) => {
    skippedCount++;
    skippedByReason[reason] = (skippedByReason[reason] ?? 0) + 1;
    if (skipped.length < MAX_LISTED_SKIPS) skipped.push({ path: lockPath, reason });
  };
  // Listed whether or not .gitignore names the file: a manifest nobody commits still declares what gets installed.
  const noteUnsupported = (dir: string, rel: string, names: string[]) => {
    for (const name of names) {
      const ecosystem = unsupportedEcosystem(name, names, dir);
      if (!ecosystem) continue;
      notCoveredCount++;
      if (notCovered.length < MAX_LISTED_NOT_COVERED) notCovered.push({ path: rel ? `${rel}/${name}` : name, ecosystem });
    }
  };
  // One directory listing per directory: it decides both whether the
  // directory is a project and which children to descend into.
  // Each folder's signature before it is listed (TreeDiscovery.dirSignatures), for the live layer's walk only
  // (`signFolders`): one stat call per folder listed, 2,200 on a tree of 2,000 folders.
  const signatures = new Map<string, string>();
  const listing = (dir: string): fs.Dirent[] | null => {
    const key = path.resolve(dir);
    if (options.signFolders && !signatures.has(key)) signatures.set(key, fileSignature(dir));
    try {
      return projectReaddirSync(dir, { withFileTypes: true });
    } catch {
      return null;
    }
  };
  // Test-fixture lockfiles: counted, never scanned (unless asked for).
  const countFixtures = (dir: string, children: fs.Dirent[]) => {
    for (const child of children) {
      if (!child.isDirectory() || isNeverWalked(child.name)) continue;
      if (++visited > MAX_WALK_DIRS || budget.spent()) {
        walkTruncated = true;
        return;
      }
      const sub = path.join(dir, child.name);
      const grandchildren = listing(sub);
      if (!grandchildren) continue;
      fixtures.count += lockfilesIn(sub, grandchildren.map((g) => g.name)).length;
      countFixtures(sub, grandchildren);
      if (walkTruncated) return;
    }
  };
  // A directory .gitignore excludes: not scanned, but every lockfile in it is named.
  const listIgnored = (dir: string, rel: string) => {
    if (budget.spent()) {
      walkTruncated = true;
      return;
    }
    if (++ignoredVisited > MAX_IGNORED_WALK_DIRS) {
      ignoredWalkTruncated = true;
      return;
    }
    const children = listing(dir);
    if (!children) return;
    for (const name of lockfilesIn(dir, children.map((c) => c.name))) noteSkipped(`${rel}/${name}`, "gitignored_directory");
    noteRegistryConfig(dir, children.map((c) => c.name));
    for (const child of children) {
      if (!child.isDirectory() || isNeverWalked(child.name)) continue;
      listIgnored(path.join(dir, child.name), `${rel}/${child.name}`);
      if (ignoredWalkTruncated || walkTruncated) return;
    }
  };
  // An excluded name that may be an ordinary folder, which the repository ignores: one look, no descent.
  const peekOutputDir = (dir: string, rel: string) => {
    const children = listing(dir);
    if (!children) return;
    for (const name of lockfilesIn(dir, children.filter((c) => c.isFile()).map((c) => c.name))) noteSkipped(`${rel}/${name}`, "output_directory");
  };
  // A directory excluded by its name that the repository does not ignore: not scanned, every lockfile in it named.
  const listExcluded = (dir: string, rel: string) => {
    if (budget.spent()) {
      walkTruncated = true;
      return;
    }
    if (++excludedVisited > maxExcludedDirs) {
      excludedWalkTruncated = true;
      return;
    }
    const children = listing(dir);
    if (!children) return;
    for (const name of lockfilesIn(dir, children.map((c) => c.name))) noteSkipped(`${rel}/${name}`, "excluded_directory");
    for (const child of children) {
      if (!child.isDirectory() || VCS_DIRS.has(child.name)) continue;
      const childRel = `${rel}/${child.name}`;
      // Excluded by its name and by the repository: left out as both say.
      if (ignore.ignores(childRel, true)) continue;
      listExcluded(path.join(dir, child.name), childRel);
      if (excludedWalkTruncated || walkTruncated) return;
    }
  };
  // Real paths, so a directory reached through a junction or symbolic link is walked once and a link never loops.
  const realKey = (p: string) => (process.platform === "win32" || process.platform === "darwin" ? p.toLowerCase() : p);
  const realOf = (p: string): string | null => {
    try {
      return projectRealpathNative(p);
    } catch {
      return null;
    }
  };
  const realRoot = realOf(root) ?? path.resolve(root);
  const rootPrefix = realKey(realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`);
  const inRoot = (real: string) => realKey(real) === realKey(realRoot) || realKey(real).startsWith(rootPrefix);
  const walked = new Set<string>([realKey(realRoot)]);
  // Behind a link that leads outside the root: not scanned, every lockfile there named. No further link is followed.
  const listOutside = (dir: string, rel: string, real: string) => {
    if (budget.spent()) {
      walkTruncated = true;
      return;
    }
    if (++excludedVisited > maxExcludedDirs) {
      excludedWalkTruncated = true;
      return;
    }
    const children = listing(dir);
    if (!children) return;
    for (const name of lockfilesIn(dir, children.map((c) => c.name))) noteSkipped(`${rel}/${name}`, "symlink_outside_root");
    for (const child of children) {
      // The root's own directories are walked as the root's (a link to an ancestor leads back into it).
      if (!child.isDirectory() || isNeverWalked(child.name) || inRoot(path.join(real, child.name))) continue;
      listOutside(path.join(dir, child.name), `${rel}/${child.name}`, path.join(real, child.name));
      if (excludedWalkTruncated || walkTruncated) return;
    }
  };
  // The lockfiles above a directory: a manifest below is covered only by one it is a workspace member of (LockCover).
  const walk = (dir: string, rel: string, depth: number, children: fs.Dirent[], covers: LockCover[], dirReal: string) => {
    for (const child of children) {
      const link = child.isSymbolicLink();
      if (!child.isDirectory() && !link) continue;
      const childRel = rel ? `${rel}/${child.name}` : child.name;
      const sub = path.join(dir, child.name);
      if (VCS_DIRS.has(child.name)) continue;
      if (EXCLUDED_DIRS.has(child.name)) {
        if (!ignore.ignores(childRel, true)) listExcluded(sub, childRel);
        else if (AMBIGUOUS_OUTPUT_DIRS.has(child.name)) peekOutputDir(sub, childRel);
        if (walkTruncated) return;
        continue;
      }
      let real = path.join(dirReal, child.name);
      if (link) {
        // A junction or symbolic link, judged with its folder's listing (refusedLinkAmong): its target is local.
        // One to a file is read as that file (lockfilesIn); one that leads nowhere holds nothing.
        const target = realOf(sub);
        if (target === null || !isDirectoryPath(target)) continue;
        if (!inRoot(target)) {
          listOutside(sub, childRel, target);
          if (walkTruncated) return;
          continue;
        }
        real = target;
      }
      // Walked already, through its own path or another link (and a link to an ancestor of it).
      if (walked.has(realKey(real))) continue;
      if (++visited > MAX_WALK_DIRS || budget.spent()) {
        walkTruncated = true;
        return;
      }
      if (ignore.ignores(childRel, true)) {
        // Listed once: a link into it later is not followed.
        walked.add(realKey(real));
        listIgnored(sub, childRel);
        continue;
      }
      const grandchildren = listing(sub);
      if (!grandchildren) {
        // What it holds is not known: named, never passed over as empty.
        noteSkipped(`${childRel}/`, "unreadable");
        continue;
      }
      // Its own links, before any file in it is opened (its .gitignore, manifests, lockfiles): S6.
      const refusedHere = refusedLinkAmong(sub, grandchildren);
      if (refusedHere) throw new LinkNotFollowedError(refusedHere);
      walked.add(realKey(real));
      if (!options.includeFixtures && FIXTURE_DIRS.has(child.name.toLowerCase())) {
        const before = fixtures.count;
        fixtures.count += lockfilesIn(sub, grandchildren.map((g) => g.name)).length;
        countFixtures(sub, grandchildren);
        if (fixtures.count > before && fixtures.dirs.length < 10) fixtures.dirs.push(childRel);
        if (walkTruncated) return;
        continue;
      }
      // A .gitignore is only read where one exists.
      if (grandchildren.some((g) => g.name === ".gitignore")) ignore.load(childRel);
      const names = grandchildren.map((g) => g.name);
      noteUnsupported(sub, childRel, names);
      noteRegistryConfig(sub, names);
      // Every lockfile, .gitignore-listed or not: it is what is installed.
      const locks = lockfilesIn(sub, names);
      noteProjectDir(sub, names, locks);
      const here = locks.length > 0 ? [...covers, new LockCover(sub, childRel, locks)] : covers;
      if (locks.length > 0) {
        const reason = depth > limits.maxDepth ? "depth" : entries.length >= limits.maxProjects ? "project_limit" : null;
        if (reason === null) {
          const scan = scanCurrentProject(sub);
          entries.push({ dir: sub, scan });
          noteBareInProject(childRel, names, locks, scan);
          for (const name of locks) if (ignore.ignores(`${childRel}/${name}`, false)) gitignoredScanned.push(`${childRel}/${name}`);
        } else {
          for (const name of locks) noteSkipped(`${childRel}/${name}`, reason);
        }
      } else {
        // No lockfile here: a manifest is covered only when a lockfile above holds it as a workspace member.
        for (const manifest of unlockedManifestsIn(sub, childRel, names, here)) {
          const readForSources = (name: string) => /(?:^|\/)(?:Cargo\.toml|package\.json)$/.test(name);
          // (A pyproject.toml that reads is a group of its own; one that does not may still hide a private index: third review, H3;
          // and one a uv.lock covers is no group, so its sources are read here: U1.)
          if (readForSources(manifest.name) || manifest.unreadable !== undefined || manifest.bare) (manifest.bare ? bareForSources : forSources).push({ path: `${childRel}/${manifest.name}`, ecosystem: manifest.ecosystem, ...(manifest.unreadable !== undefined ? { unread: true as const } : {}), ...(manifest.named ? { named: true as const } : {}) });
          if (manifest.name === "pyproject.toml" && manifest.unreadable !== undefined) noteUnreadPyproject(sub);
          if (manifest.bare) continue;
          unlockedCount++;
          if (manifest.held) lockedMembers.push(`${childRel}/${manifest.name}`);
          const listed = unlocked.filter((u) => readForSources(u.path) === readForSources(manifest.name)).length;
          if (listed < MAX_LISTED_UNLOCKED) unlocked.push({ path: `${childRel}/${manifest.name}`, ecosystem: manifest.ecosystem, dependencies: manifest.dependencies, ...(manifest.unreadable ? { unreadable: manifest.unreadable } : {}) });
        }
      }
      walk(sub, childRel, depth + 1, grandchildren, here, real);
      if (walkTruncated) return;
    }
  };
  const rootListing = listing(root) ?? [];
  const rootNames = rootListing.filter((d) => d.isFile()).map((d) => d.name);
  noteUnsupported(root, "", rootNames);
  const rootLocks = lockfilesIn(root, rootListing.map((d) => d.name));
  for (const name of rootLocks) if (ignore.ignores(name, false)) gitignoredScanned.push(name);
  noteBareInProject("", rootNames, rootLocks, entries[0].scan);
  walk(root, "", 1, rootListing, rootLocks.length > 0 ? [new LockCover(root, "", rootLocks)] : [], realRoot);
  const unlockedForSources = [...forSources, ...bareForSources].slice(0, UNLOCKED_READ.bound);
  const watchedSignatures = (): Record<string, string> => {
    const top = path.resolve(root);
    const out: Record<string, string> = {};
    for (const d of [top, ...projectDirs, ...registryConfigDirs]) {
      for (let up = path.resolve(d); ; up = path.dirname(up)) {
        const signature = signatures.get(up);
        if (signature !== undefined) out[up] = signature;
        if (up === top || path.dirname(up) === up || !up.startsWith(top)) break;
      }
    }
    return out;
  };
  return {
    entries,
    discovery: {
      projects: entries.length,
      maxDepth: limits.maxDepth,
      maxProjects: limits.maxProjects,
      skipped,
      skippedCount,
      skippedByReason,
      walkTruncated,
      ...(budget.stopped ? { walkStopped: "time_budget" as const } : {}),
      ...(ignoredWalkTruncated ? { ignoredWalkTruncated } : {}),
      ...(excludedWalkTruncated ? { excludedWalkTruncated } : {}),
      ...(notCoveredCount > 0 ? { notCovered, notCoveredCount } : {}),
      ...(fixtures.count > 0 ? { fixtures } : {}),
      ...(unlockedCount > 0 ? { unlockedManifests: unlocked, unlockedManifestsCount: unlockedCount } : {}),
      ...(unlockedForSources.length > 0 ? { unlockedForSources } : {}),
      ...(lockedMembers.length > 0 ? { lockedMembers } : {}),
      ...(gitignoredScanned.length > 0 ? { gitignoredScanned } : {}),
      ...(registryConfigDirs.length > 0 ? { registryConfigDirs } : {}),
      ...(dotenvOnlyDirs.length > 0 ? { dotenvOnlyDirs } : {}),
      ...(registryConfigDirsTruncated ? { registryConfigDirsTruncated } : {}),
      ...(projectDirs.length > 0 ? { projectDirs } : {}),
      ...(options.signFolders ? { dirSignatures: watchedSignatures() } : {}),
    },
  };
}

const walkedDiscovery = new Map<string, TreeDiscovery>();

/**
 * The walk's report for `root`, taken once per process. For answers that
 * had no walk recorded and must not claim "nothing here" unchecked (H3):
 * vulnerability_scan's "nothing found" message and dependency_health's
 * nothing-checked answer. Re-walking on every call cost a full tree walk per
 * call (review of H3, 2026-10-18).
 */
export function discoveryFor(root: string): TreeDiscovery {
  const key = path.resolve(root).toLowerCase();
  let found = walkedDiscovery.get(key);
  if (!found) {
    found = scanProjectTree(root).discovery;
    walkedDiscovery.set(key, found);
  }
  return found;
}

/** A lockfile problem as the notes read it (lockfile-types.ts LockfileProblem). */
export type LockfileProblemLike = { file: string; error: string; skipped?: number; partial?: true; conflict?: true; refused?: true; notCrossChecked?: true; mergeConflict?: true; agreed?: number; behindManifest?: true; interior?: true };

/**
 * The kinds, kept apart: a file that could not be read (UNREADABLE), one read
 * but not all of it (PARTIAL: entries skipped, `skipped`, audit L5; or
 * truncated or damaged, `partial`), a requirements include refused because it
 * points outside the project (`refused`, B-11), a second lockfile that
 * disagrees with the one that was read (`conflict`), one read whole but not
 * compared with the manifests that declare its dependencies (`notCrossChecked`),
 * and one holding git merge-conflict markers, never read (`mergeConflict`,
 * listed as not scanned rather than as unreadable).
 */
export function splitLockfileProblems<P extends LockfileProblemLike>(problems: P[]): { unreadable: P[]; partial: P[]; refused: P[]; conflicts: P[]; uncrossed: P[]; mergeConflicts: P[] } {
  const isPartial = (p: P) => Boolean(p.skipped) || p.partial === true;
  const other = (p: P) => p.refused === true || p.conflict === true || p.notCrossChecked === true || p.mergeConflict === true;
  return {
    unreadable: problems.filter((p) => !isPartial(p) && !other(p)),
    partial: problems.filter((p) => isPartial(p) && !other(p)),
    refused: problems.filter((p) => p.refused === true && !p.mergeConflict),
    conflicts: problems.filter((p) => p.conflict === true && !p.mergeConflict),
    uncrossed: problems.filter((p) => p.notCrossChecked === true && !p.refused && !p.conflict && !p.mergeConflict),
    mergeConflicts: problems.filter((p) => p.mergeConflict === true),
  };
}

/**
 * The walk's report with the files the live layer found holding a merge conflict added to
 * `skipped` (reason `merge_conflict`), paths relative to `root`: coverage lists them with the
 * lockfiles left out, once each. A report with none is returned as it is.
 */
export function withMergeConflicts(discovery: TreeDiscovery | null, conflicted: LockfileProblemLike[], root: string): TreeDiscovery | null {
  const rel = (file: string) => path.relative(root, file).replace(/\\/g, "/") || path.basename(file);
  const known = new Set((discovery?.skipped ?? []).map((s) => s.path));
  const added = [...new Set(conflicted.filter((p) => p.mergeConflict).map((p) => rel(p.file)))].filter((p) => !known.has(p));
  if (added.length === 0) return discovery;
  const base: TreeDiscovery = discovery ?? { projects: 0, maxDepth: MAX_DEPTH, maxProjects: MAX_PROJECTS, skipped: [], skippedCount: 0, walkTruncated: false };
  const skipped = [...added.map((p) => ({ path: p, reason: "merge_conflict" as const })), ...base.skipped].slice(0, Math.max(MAX_LISTED_SKIPS, added.length));
  return { ...base, skipped, skippedCount: base.skippedCount + added.length, mergeConflictCount: (base.mergeConflictCount ?? 0) + added.length };
}

/** Whether `file` has a lockfile's name (not a manifest's, such as package.json or pyproject.toml). */
export function isLockfileName(file: string): boolean {
  const base = file.split(/[\\/]/).pop() ?? file;
  return /^(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|deno\.lock|Cargo\.lock|poetry\.lock|uv\.lock|pdm\.lock|Pipfile\.lock|go\.sum|Gemfile\.lock|gems\.locked|composer\.lock)$/.test(base);
}

/**
 * One wording for every tool (vulnerability_scan, dependency_health,
 * upgrade_planner). `show` renders a path (the scan shows it relative).
 */
export function lockfileProblemNotes(problems: LockfileProblemLike[], show: (file: string) => string = (f) => f): string[] {
  const listed = (ps: LockfileProblemLike[]) => `${ps.slice(0, 3).map((p) => `${show(p.file)} (${p.error})`).join("; ")}${ps.length > 3 ? "; ..." : ""}`;
  const { unreadable, partial, refused, conflicts, uncrossed, mergeConflicts: conflicted } = splitLockfileProblems(problems);
  const notes: string[] = [];
  // A requirements file whose sides pin something alike was read as far as they agree.
  const agreed = conflicted.filter((p) => p.agreed);
  const mergeConflicts = conflicted.filter((p) => !p.agreed);
  if (agreed.length > 0) notes.push(`NOT CHECKED (merge conflict): ${listed(agreed)}.`);
  if (mergeConflicts.length > 0) {
    const n = mergeConflicts.length;
    const files = `${mergeConflicts.slice(0, 3).map((p) => show(p.file)).join(", ")}${n > 3 ? ", ..." : ""}`;
    notes.push(
      `NOT CHECKED (merge conflict): ${n} file${n === 1 ? " holds" : "s hold"} git merge-conflict markers (${files}), so neither side was read and nothing ${n === 1 ? "it pins or declares" : "they pin or declare"} was checked: resolve the conflict (reinstall to regenerate a lockfile), then scan again.`,
    );
  }
  if (unreadable.length > 0) {
    // A manifest (package.json, pyproject.toml, ...) can be the file that could not be read: "lockfile" only when each one is.
    const kind = unreadable.every((p) => isLockfileName(p.file)) ? "lockfile" : "file";
    notes.push(
      `UNREADABLE: ${unreadable.length} ${kind}${unreadable.length === 1 ? "" : "s"} could not be read, so ${unreadable.length === 1 ? "its" : "their"} dependencies were not checked: ${listed(unreadable)}.`,
    );
  }
  const skippedEntries = partial.filter((p) => !p.partial);
  // Whole as far as it goes and only lacking what its manifest declares: older than the manifest,
  // never "not read to the end" (audit 2026-11-25; the error names the manifest and the names).
  const behind = partial.filter((p) => p.partial && p.behindManifest);
  const interior = partial.filter((p) => p.partial && !p.behindManifest && p.interior);
  const damaged = partial.filter((p) => p.partial && !p.behindManifest && !p.interior);
  if (skippedEntries.length > 0) {
    notes.push(`PARTIAL: ${skippedEntries.length} lockfile${skippedEntries.length === 1 ? " was" : "s were"} read with entries skipped: ${listed(skippedEntries)}.`);
  }
  if (damaged.length > 0) {
    notes.push(`PARTIAL: ${damaged.length} lockfile${damaged.length === 1 ? " was" : "s were"} NOT read to the end: ${listed(damaged)}.`);
  }
  if (interior.length > 0) {
    notes.push(`PARTIAL: ${interior.length} lockfile${interior.length === 1 ? " lacks an entry" : "s lack entries"} another package needs: ${listed(interior)}.`);
  }
  if (behind.length > 0) {
    notes.push(`PARTIAL: ${behind.length} lockfile${behind.length === 1 ? " is older than its manifest" : "s are older than their manifests"}: ${listed(behind)}.`);
  }
  if (refused.length > 0) {
    notes.push(`REFUSED: ${refused.length} requirements include${refused.length === 1 ? " was" : "s were"} not read: ${listed(refused)}.`);
  }
  if (conflicts.length > 0) {
    notes.push(
      `CONFLICT: ${conflicts.length} lockfile${conflicts.length === 1 ? "" : "s"} beside the one that was read ${conflicts.length === 1 ? "was" : "were"} not used: ${listed(conflicts)}.`,
    );
  }
  if (uncrossed.length > 0) {
    notes.push(`NOT CROSS-CHECKED: ${uncrossed.length} lockfile${uncrossed.length === 1 ? " was" : "s were"} not cross-checked against the manifests that declare its dependencies: ${listed(uncrossed)}.`);
  }
  return notes;
}

/**
 * The files whose problems make a scan's coverage incomplete: every problem lockfileProblemNotes
 * words, and vulnerability_scan's coverage puts every one of those notes in and says `complete:
 * false`. upgrade_planner's `vulnerabilityDataAvailable` reads the same list, so the two answers
 * cannot disagree about a lockfile (they did for a conflicted go.sum: review of 6.5.1, 2026-11-24).
 */
export function incompleteLockfiles(problems: LockfileProblemLike[]): string[] {
  // A lockfile read whole and only not compared with its manifest left nothing unread: a note, not a gap.
  const gaps = problems.filter((p) => !(p.notCrossChecked && !p.refused && !p.conflict && !p.mergeConflict));
  if (lockfileProblemNotes(gaps).length === 0) return [];
  return [...new Set(gaps.map((p) => p.file))];
}

/** Kept for its importers (upgrade_planner): lockfileProblemNotes. */
export function unreadableNotes(problems: LockfileProblemLike[]): string[] {
  return lockfileProblemNotes(problems);
}

/** What a scan left out on purpose or cannot read: ecosystems it does not cover, and test fixtures. */
export function exclusionNotes(discovery: TreeDiscovery | null): string[] {
  const notes: string[] = [];
  const unsupported = discovery?.notCoveredCount ?? 0;
  if (unsupported > 0) {
    const ecosystems = [...new Set((discovery?.notCovered ?? []).map((n) => n.ecosystem.split(" ")[0]))].join(", ");
    const listed = (discovery?.notCovered ?? []).slice(0, 3).map((n) => n.path).join(", ");
    notes.push(
      `NOT COVERED: ${unsupported} manifest/lockfile${unsupported === 1 ? "" : "s"} of ecosystems or formats this server does not read (${ecosystems}): ${listed}${unsupported > 3 ? ", ..." : ""}. Their dependencies were not checked at all; see not_covered.`,
    );
  }
  const fixtures = discovery?.fixtures;
  if (fixtures && fixtures.count > 0) {
    notes.push(
      `Not scanned: ${fixtures.count} test-fixture lockfile${fixtures.count === 1 ? "" : "s"} under ${fixtures.dirs.slice(0, 3).join(", ")}${fixtures.dirs.length > 3 ? ", ..." : ""} (pass include_test_fixtures: true to scan them).`,
    );
  }
  return notes;
}

/** Why lockfiles were found and not scanned, in the order the reasons are worded. */
const SKIP_WORDING: Array<[SkipReason, (d: TreeDiscovery) => string]> = [
  ["depth", (d) => `deeper than ${d.maxDepth} levels`],
  ["project_limit", (d) => `past the ${d.maxProjects}-project limit`],
  ["gitignored_directory", () => "in a directory .gitignore excludes"],
  ["output_directory", () => "directly inside a build-output directory"],
  ["excluded_directory", () => "inside installed code, a tool's build output or cache, or an editor's or agent's state (node_modules, target, .venv, .claude ...), which is never scanned"],
  ["symlink_outside_root", () => "behind a link (a junction or symbolic link) that leads outside the project"],
  ["unreadable", () => "in a directory that could not be read, so what it holds is not known"],
];

/** One sentence for an answer, or null when nothing was left out. */
export function discoveryNote(discovery: TreeDiscovery | null): string | null {
  if (!discovery) return null;
  const unlocked = discovery.unlockedManifestsCount ?? 0;
  // Files holding a merge conflict are worded with the lockfile problems (lockfileProblemNotes), once.
  const skippedCount = discovery.skippedCount - (discovery.mergeConflictCount ?? 0);
  const skipped = discovery.skipped.filter((s) => s.reason !== "merge_conflict");
  const ancestor = discovery.ancestorLockfile;
  if (skippedCount === 0 && !discovery.walkTruncated && !discovery.ignoredWalkTruncated && !discovery.excludedWalkTruncated && unlocked === 0 && !ancestor) return null;
  const parts: string[] = [];
  if (ancestor) {
    parts.push(
      `a lockfile above this directory (${ancestor.path}) was NOT read: this directory could not be confirmed as one of its workspace members, so what it pins was not taken for this project's dependencies; pass project_path=${path.dirname(ancestor.path)} if that is the project, or generate a lockfile here`,
    );
  }
  if (skippedCount > 0) {
    const why = SKIP_WORDING.filter(([reason]) => skipped.some((s) => s.reason === reason))
      .map(([, words]) => words(discovery))
      .join(" or ");
    const listed = skipped.slice(0, 5).map((s) => s.path).join(", ");
    parts.push(
      `${skippedCount} lockfile${skippedCount === 1 ? " was" : "s were"} found but NOT scanned (${why}): ${listed}${skippedCount > 5 ? ", ..." : ""}; pass project_path to scan one of them`,
    );
  }
  if (unlocked > 0) {
    const listed = (discovery.unlockedManifests ?? []).slice(0, 5).map((m) => m.path).join(", ");
    parts.push(
      `${unlocked} manifest${unlocked === 1 ? " has" : "s have"} no lockfile beside ${unlocked === 1 ? "it" : "them"} and ${unlocked === 1 ? "is" : "are"} no workspace member of one above (${listed}${unlocked > 5 ? ", ..." : ""}), so the dependencies ${unlocked === 1 ? "it declares" : "they declare"} were not resolved and NOT checked; generate a lockfile there`,
    );
    const broken = (discovery.unlockedManifests ?? []).filter((m) => m.unreadable);
    if (broken.length > 0) parts.push(`${broken.slice(0, 5).map((m) => `${m.path} (${m.unreadable})`).join(", ")} could not be parsed, so what ${broken.length === 1 ? "it declares" : "they declare"} is not known: fix ${broken.length === 1 ? "it" : "them"}, then scan again`);
  }
  if (discovery.walkTruncated) parts.push(discovery.walkStopped ? walkBudgetNote() : `the directory walk stopped after ${MAX_WALK_DIRS} directories, so lockfiles beyond that were not counted`);
  if (discovery.ignoredWalkTruncated) {
    parts.push(`the search of gitignored directories stopped after ${MAX_IGNORED_WALK_DIRS} directories, so lockfiles deeper in them were not counted`);
  }
  if (discovery.excludedWalkTruncated) {
    parts.push(
      `the search of directories excluded by name (node_modules, target, .venv ...) and of links that lead outside the project stopped after ${MAX_EXCLUDED_WALK_DIRS} directories, so lockfiles deeper in them were not counted`,
    );
  }
  return `Partial scan: ${parts.join("; ")}.`;
}

/** Lockfiles that make an ecosystem scannable in a directory even when no direct dependency was parsed. */
const LOCKS_BY_LANGUAGE: Record<string, string[]> = {
  // bun.lockb cannot be read, but its group is what reports that it is there and unread.
  npm: ["package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"],
  rust: ["Cargo.lock"],
  python: ["poetry.lock", "uv.lock", "pdm.lock", "Pipfile.lock"],
  go: ["go.mod"],
  ruby: ["Gemfile.lock", "gems.locked"],
  php: ["composer.lock"],
};

/**
 * Resolution groups for the live layer: one per (project directory, ecosystem).
 * A lockfile whose manifest declared nothing the scanner could read still gets
 * a group, so its installed packages are scanned (as transitives) rather than
 * silently dropped.
 */
export function treeResolutionGroups(entries: ProjectTreeEntry[]): Array<{
  dir: string;
  language: string;
  deps: string[];
  devDeps: string[];
  targets: Record<string, string>;
  namesRead?: ReadonlyMap<string, FileSignature>;
}> {
  return entries.flatMap(({ dir, scan }) => {
    const byLanguage = { ...scan.depsByEcosystem };
    const present = lockfilesIn(dir);
    const pins = present.some((n) => isRequirementsFileName(n) || n.startsWith("requirements/"));
    for (const [language, locks] of Object.entries(LOCKS_BY_LANGUAGE)) {
      const pinned = language === "python" && pins;
      if (!byLanguage[language] && (pinned || locks.some((lock) => present.includes(lock)))) {
        byLanguage[language] = { deps: [], devDeps: [] };
      }
    }
    // A manifest whose every dependency is in a spelling the scanner does not name is a project too: with no group,
    // the registry, index, git or path each dependency names was never read, and asked about by name it was sent
    // to the public registry (cloud review 2026-12-22, F15).
    for (const [language, manifest, kind] of [["rust", "Cargo.toml", "cargo"], ["python", "pyproject.toml", "pyproject"]] as const) {
      if (byLanguage[language]) continue;
      try {
        if (projectExists(path.join(dir, manifest)) && tomlDependencyEntries(readTextFile(path.join(dir, manifest)), kind) > 0) byLanguage[language] = { deps: [], devDeps: [] };
      } catch {
        // Not readable: nothing can be said about it here.
      }
    }
    return Object.entries(byLanguage).map(([language, { deps, devDeps }]) => ({
      dir,
      language,
      deps,
      devDeps,
      targets: scan.depTargets,
      ...(scan.namesRead ? { namesRead: scan.namesRead } : {}),
    }));
  });
}
