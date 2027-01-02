// SPDX-License-Identifier: Apache-2.0
/**
 * Live Intelligence Coordinator
 *
 * Orchestrates vulnerability scanning and headline fetching.
 * Manages cache lifecycle and offline fallback.
 *
 * Privacy: sends package names/versions and tech keywords, never a private package name
 * (private-packages.ts: a scope mapped to a private registry, GOPRIVATE, a private Cargo or PyPI
 * index, FOURDA_PRIVATE_PACKAGES). Set FOURDA_OFFLINE=true to disable all network calls.
 */

import { addSignatures, anySignatureChanged, fileSignature, oneLookEach, signatureMap, type FileSignature } from "./file-signature.js";
import * as path from "node:path";
import type { SqliteDatabase } from "../sqlite-driver.js";
import { LiveCache } from "./cache.js";
import { RateLimiter, DEFAULT_RATE_LIMITS } from "./rate-limiter.js";
import { OsvScanner, type AdvisorySource } from "./osv-scanner.js";
import { HNFetcher } from "./hn-fetcher.js";
import { NpmRegistry } from "./npm-registry.js";
import { CratesRegistry } from "./crates-registry.js";
import { PyPIRegistry } from "./pypi-registry.js";
import { GoRegistry } from "./go-registry.js";
import { NpmPackumentReader } from "./npm-packument.js";
import { CratesVersionsReader } from "./crates-versions.js";
import { PypiReleasesReader } from "./pypi-releases.js";
import { GoReleasesReader } from "./go-releases.js";
import { FixPathSources } from "./fix-paths.js";
import type { CheckEcosystem, ReleaseMetadataSource } from "./release-metadata.js";
import { fetchRegistryHealthFor } from "./registry-health.js";
import { commonPathRoot, dedupeDependencies, dedupeDependenciesSteps, emptyVulnResult } from "./dependency-set.js";
import { unknownPackageJson } from "./unread-package.js";
import { bothSides, bothSidesSteps, notAllRead } from "./conflict-sides.js";
import { goneForGood, holdMark, holdWords } from "./hold.js";
import { notingReads, withReadsNoted } from "./reads-seen.js";
import { groupIsStale, readInTwoStates, resolveGroup, resolveGroupSteps, unlockedManifestSourcesSteps, unlockedPythonGroups, withDeclaredNames, withLockAbove, type GroupResolution, type ResolutionGroup } from "./resolution.js";
import { runSteps, runStepsYielding, STEP_MASK, type Steps, wholeTurn, yieldIfDue } from "./yield-point.js";
import { mapEcosystem } from "./version-resolver.js";
import { oneMemberPass, takeMemberPass, type MemberPass } from "./cargo-members.js";
import type { CargoManifestsRead, CargoRootsRead } from "./private-packages.js";
import { uvRootsRead } from "./uv-workspace.js";
import { normalizePythonName } from "./lockfile-parsers-pygo.js";
import { isLockfileName, SETTINGS_FOLDERS, shownText, withMergeConflicts, type TreeDiscovery } from "../project-tree.js";
import { applyInstanceDevScope } from "./dev-scope.js";
import { isDevOnlyCopy } from "./severity-scope.js";
import type { HeardNames, LockfileProblem, UncheckableDependency, UnpinnedRequirements } from "./lockfile-types.js";
import {
  goWorkModules,
  insideDir,
  lockEntryReason,
  lockfileRegistryWide,
  entryFile,
  manifestPrivateSources,
  normName,
  npmLockPrivateSources,
  npmLockPrivateSourcesSteps,
  onDeclaredMirror,
  PrivatePackageRules,
  pythonLocalPackages,
  requirementsWideReason,
  indexNotReadLabel,
  type PrivateDependency,
  type PrivateIndexEntry,
  type PrivateKind,
  unreadRuleReason,
} from "./private-packages.js";
import { PrivateAwareFixPathSources } from "./private-fix-sources.js";
import { isInside } from "../repository-top.js";
import { guardRefusalReason, leaveNonRegistryRoot, nameForms, serverAnswersToken, NOT_REGISTRY_MARK, nonRegistryElsewhere, nonRegistryProjectCount, privateShortIndex, unreadFileElsewhere, registerPrivateNames, rememberedPrivate, rememberedPrivateCount, foundPublicAgain, rememberPrivateName, setNonRegistryNames, shortKey, unregisterPrivateNames, withPrivateContext, guardEpoch } from "./private-guard.js";
import type {
  InstallDriftRecord,
  ResolutionProvenance,
  ResolutionSourceRecord,
  ResolvedDependency,
  RegistryPackageInfo,
  VulnerabilityScanResult,
  LiveHeadline,
  LiveIntelligenceStatus,
} from "./types.js";
import { isOfflineMode } from "../env-flags.js";
import { errorKind, initFailureReason, noProjectReason, ProjectFolderAway, type InitStep } from "./init-failure.js";
import { unsafeDirLabel } from "./shell-safe.js";
import { projectExists } from "../project-fs.js";
import { readManifestText } from "./text-file.js";
import { cargoNamesShown } from "../project-scanner.js";
import { unreadRemedy } from "./unread-file.js";
import { withoutEnd } from "../text-runs.js";
import { pushAll } from "../array-utils.js";

/**
 * How a project is listed again when a failed init is retried (LiveIntelligence.retryInit): its resolution groups
 * and the walk's report, read afresh (the server walks the tree again; a caller with no walk gives the same groups).
 */
export type ProjectWalk = () => { groups: ResolutionGroup[]; discovery: TreeDiscovery | null };

export type {
  VulnerabilityScanResult,
  VulnerabilityEntry,
  LiveHeadline,
  LiveIntelligenceStatus,
  RegistryPackageInfo,
  DependencyHealthResult,
  InstallDriftRecord,
  ResolutionProvenance,
} from "./types.js";

/** Minimum gap between vulnerability warmup attempts after an offline result. */
const WARMUP_RETRY_MS = 60_000;
/** Every ecosystem a private rule can name: privateReason judges a name under all of them. */
const ALL_PRIVATE_ECOSYSTEMS = ["npm", "crates.io", "PyPI", "Go", "RubyGems", "Packagist"];
/** privateMatch's answers for one state of everything they are read from (LiveIntelligence.keptMatches). */
interface KeptMatches {
  state: unknown[];
  matches: Map<string, { ecosystem: string; why: string } | null>;
  /** The characters of the kept answers' keys. */
  chars: number;
}

/**
 * How many of privateMatch's answers are kept for one state (keptMatches), and how many characters
 * their names may hold in all: past either they are made afresh each time (250,000 names of 512
 * characters would hold 270 MB; review 9).
 */
const MATCHES_KEPT = 250_000;
const MATCHES_KEPT_CHARS = 8_000_000;

/**
 * The one stat call per watched folder a read layer makes per call (the watch set, lookForChanges): through this object
 * only, so a test counts the calls and proves no walk runs while nothing watched changed.
 */
export const PROJECT_FOLDER = { signature: (dir: string): string => fileSignature(dir) };

/**
 * How many folders a layer watches at most, besides the start folder, the root, every folder holding a settings file and
 * each of their parents, which are always watched (one stat call each per call: past it, a project folder is not watched,
 * and a settings file added to it is read at the next walk: nothing is withheld for it). A test lowers it.
 */
export const WATCH_BOUND = { folders: 1024 };

/**
 * What a walk reports that decides what the layer reads: each group (its folder and kind), the folders holding a
 * settings file, the manifests no lockfile holds (the listed ones: only those are read). A walk that reports the same is
 * read no further: a project folder with no lockfile and no settings (a member added before `npm install`) changes
 * nothing read.
 */
function walkShape(listed: ReturnType<ProjectWalk>): string {
  const key = (d: string) => path.resolve(d);
  return JSON.stringify([
    listed.groups.map((g) => `${g.language}|${key(g.dir)}`).sort(),
    listOf(listed.discovery?.registryConfigDirs).map(key).sort(),
    listOf(listed.discovery?.unlockedManifests).map((m) => m.path).sort(),
    listOf(listed.discovery?.unlockedForSources).map((m) => m.path).sort(),
    listed.discovery?.lockedMembers ?? [],
  ]);
}

/** A manifest no lockfile holds (TreeDiscovery). `unread`, `unreadable`: it did not read when the project was walked. */
type ListedManifest = { path: string; ecosystem: string; unread?: true; unreadable?: string; changed?: true; named?: true };
/** What a reading of the manifests that are no group gave, put in place with the groups it was read with (applyGroupsSteps). */
type UnlockedRead = { sources: LiveIntelligence["unlockedSources"]; pass: MemberPass };
const isUnreadPython = (m: ListedManifest): boolean => m.ecosystem === "PyPI" && (m.unread === true || m.unreadable !== undefined);

/** The fields of a package.json that say where a dependency comes from, or name other manifests that do. */
const NPM_SOURCE_FIELD = /dependencies|workspaces|overrides|resolutions|catalog|^pnpm$/i;

/**
 * Whether the package.json at `rel`, below the root, has nothing its sources could be read from: `{ "type": "module" }`,
 * of which a repository of examples holds hundreds. It is watched and its folder's settings are asked, and the reading
 * of its sources, which looks for the workspace around it, is left out until it has such a field: every member of a
 * workspace that keeps no lockfile read all the others. False for the root's own, and wherever that is not certain.
 */
function takesFromNowhere(root: string, rel: string): boolean {
  const dir = path.dirname(rel);
  if (path.basename(rel) !== "package.json" || dir === "." || projectExists(path.join(root, dir, "pnpm-workspace.yaml"))) return false;
  try {
    const manifest: unknown = JSON.parse(readManifestText(path.resolve(root, rel)));
    return typeof manifest === "object" && manifest !== null && !Object.keys(manifest).some((field) => NPM_SOURCE_FIELD.test(field));
  } catch {
    return false;
  }
}

/** A walk's list, or none: what the walk reports is read, never trusted to be well formed (a step after it judges that). */
function listOf<T>(list: readonly T[] | undefined): readonly T[] {
  return Array.isArray(list) ? list : [];
}

/** A private name of a folder the walk passes over, with one file that gives it (LiveIntelligence.namesLeftOut). */
interface LeftOutName {
  why: string;
  file: string;
  dir: string;
}
/** Those of a project, by ecosystem and name. */
type LeftOut = ReadonlyMap<string, LeftOutName[]>;

/** A group read before (LiveIntelligence.knownGroups): its folder, ecosystem, the registry-wide reason its own files gave and the file it came from. */
interface KnownGroup {
  dir: string;
  ecosystem: string;
  wide: string | null;
  from?: string;
  unread?: true;
  /** Since when it is away (holdMark). */
  awayAt?: number;
}

/** A group's identity across readings: its folder and its kind (a folder may hold one of each ecosystem). */
function groupKey(g: { dir: string; language: string }): string {
  return `${path.resolve(g.dir)}\0${g.language}`;
}

/** The registry-wide reason and its file, as a known group keeps them. */
function groupWideFrom(found: { why: string; from?: string } | null): { wide: string | null; from?: string } {
  return found ? { wide: found.why, ...(found.from ? { from: path.resolve(found.from) } : {}) } : { wide: null };
}

/** The groups' folders, for the settings reader: those it knows for good, and a member's (ResolutionGroup.member), read while it is a group. */
const rulesDirs = (groups: ReadonlyArray<{ dir: string; member?: true }>): { dirs: string[]; passing: string[] } => ({ dirs: groups.filter((g) => !g.member).map((g) => g.dir), passing: groups.filter((g) => g.member).map((g) => g.dir) });

/** The manifests a Python lockfile above holds all the same, by the walk's path. */
const heldMembers = (discovery: TreeDiscovery | null): ReadonlySet<string> => new Set(discovery?.lockedMembers ?? []);

/** Whether a walk found anything to read: a locked group, or a Python manifest with no lockfile (unlockedPythonGroups). */
function foundProject(listed: ReturnType<ProjectWalk>): boolean {
  return listed.groups.length > 0 || (listed.discovery?.unlockedManifests?.length ?? 0) > 0;
}

/**
 * How long a finished scan may stand in for a new one. The server lives as
 * long as the IDE that started it: with no limit, a scan taken on Monday
 * morning answered `what_should_i_know`, `upgrade_planner` and
 * `dependency_health` on Friday as long as no lockfile had changed, however
 * many advisories OSV published in between (audit 2026-11-11, T7). One hour
 * is the life of an OSV answer in the cache (osv-scanner.ts OSV_CACHE_TTL):
 * past it the scan is taken again.
 */
export const MAX_STORED_SCAN_AGE_MS = 60 * 60 * 1000;

/**
 * A count that only grows, for the whole process: each tool call's start (main.ts) and each failure take the next
 * value, so whether a failure came before a call is read from the count, never from a clock. The gate compared
 * wall-clock times, and a host clock set back after a failure stopped every retry until it passed the failure time
 * (review 11, F3). Two marks are never equal.
 */
let marks = 0;
export function callMark(): number {
  return ++marks;
}
/** The last mark taken (the call running now, when one is). */
function currentMark(): number {
  return marks;
}

/** The project root of a walk started in `started`: the workspace root it read, the project above it, or the folder itself. */
function projectRootOf(started: string, discovery: TreeDiscovery | null): string {
  return discovery?.workspace?.root ?? discovery?.projectAbove?.root ?? started;
}

export class LiveIntelligence {
  private db: SqliteDatabase | null;
  private cache: LiveCache;
  private rateLimiter: RateLimiter;
  private osvScanner: OsvScanner;
  private hnFetcher: HNFetcher;
  private npmRegistry: NpmRegistry;
  private cratesRegistry: CratesRegistry;
  private pypiRegistry: PyPIRegistry;
  private goRegistry: GoRegistry;
  private npmPackuments: NpmPackumentReader;
  private cratesVersions: CratesVersionsReader;
  private pypiReleases: PypiReleasesReader;
  private goReleases: GoReleasesReader;
  private fixPathSources: PrivateAwareFixPathSources;
  private enabled: boolean;

  private lastVulnScan: VulnerabilityScanResult | null = null;
  /** Whether the stored scan included direct devDependencies. */
  private lastVulnScanIncludesDev = false;
  /**
   * Order of scan REQUESTS. A scan's result is stored only if no later request
   * has stored one already: the init warmup (runtime scope) used to finish
   * after an agent's `include_dev` scan and replace it, so `upgrade_planner`
   * read a scan without the dev dependencies the agent had just scanned and
   * sent node-fetch 2.6.0 to the ESM-only 3.3.2 with no advisories (2 of 6
   * runs, 2026-10-03 pre-publish verification).
   */
  private scanRequests = 0;
  /** Scans running now, by generation, scope and path: a request for one of them awaits it. */
  private scansInFlight = new Map<string, Promise<VulnerabilityScanResult>>();
  private storedScanRequest = 0;
  private lastHeadlines: LiveHeadline[] = [];
  /** Why the last headline fetch read nothing, when it did not (ecosystem_pulse says so). */
  private headlineError: string | null = null;
  private resolvedDeps: ResolvedDependency[] = [];
  private auditDeps: ResolvedDependency[] = [];
  /** What the machine says is private (private-packages.ts), for the project in use. */
  private privateRules: PrivatePackageRules;
  /** Audit copies left out of every lookup because their names are private, each with why. */
  private privateDeps: PrivateDependency[] = [];
  /** The same copies as resolved (dev scope and all), for scoping them like a scan. */
  private privateAudit: ResolvedDependency[] = [];
  /** npm groups: packages their lockfile installs from a non-public registry host (`resolved`). */
  private npmLockPrivate = new Map<GroupResolution, PrivateIndexEntry[]>();
  /** Groups whose manifest takes packages from a private registry or index (manifestPrivateSources). */
  private manifestPrivate = new Map<GroupResolution, PrivateIndexEntry[]>();
  /**
   * The same for the Cargo.toml and package.json manifests the walk listed with no lockfile, which are no group
   * (unlockedManifestSources; cloud review 2026-12-22, F15): by ecosystem and normalised name, with what it was read
   * from, and each manifest's signature as it was read (refreshUnlockedSources). Replaced whole, never changed in
   * place: the answers kept for a reading are kept for this object (keptMatches).
   */
  private unlockedSources: { index: Map<string, PrivateIndexEntry>; unread: Map<string, { why: string; file: string }>; signatures: Map<string, FileSignature>; root: string; manifests: readonly ListedManifest[]; known: ResolutionGroup[]; conflicts?: ReadonlyMap<string, "whole" | "open">; heard?: Array<{ dir: string; heard: HeardNames }>; repaired: boolean } | null = null;
  /** Local code a group's go.work, uv.lock or poetry.lock names with its directory (PrivateIndexEntry.at). */
  private localPackages = new Map<GroupResolution, PrivateIndexEntry[]>();
  /** The project's own packages recognised in the dependency set, by `${ecosystem}\0${normalised name}`. */
  private ownPackages = new Set<string>();
  /**
   * Every name a group declares, resolves or lists, by `${ecosystem}\0${normalised name}`, when its
   * ecosystem's registry, index or proxy is not public (PrivatePackageRules.ecosystemWide), with why.
   */
  private wideNames = new Map<string, string>();
  /** The names the files of a folder with one that is not read take from elsewhere (heardPrivate), whoever else installs them. */
  private heardNames = new Map<string, string>();
  /**
   * Per ecosystem, why a name this project does not install yet is private: the first group whose
   * package manager would fetch any name of it from a source that is not public (registryPrivate).
   */
  private registryWide = new Map<string, string>();
  /** groupRegistryReason for each group's installed packages, computed once per dependency set (privateReasonIn runs per dependency). */
  private groupWide = new Map<GroupResolution, string>();
  /** For a group whose groupWide reason is a lockfile or manifest that could not be read: that file. */
  private groupUnread = new Map<GroupResolution, string>();
  /** A private reason that stems only from a file that could not be read -> that file (withheldUnreadableFile). */
  private unreadReasons = new Map<string, string>();
  /** Private reasons that name an index nobody read: a requirements include not read, a value that is no URL (indexNotRead). */
  private indexNotReadReasons = new Set<string>();
  /** privateReason's indexes (lockPrivateIndex); reset by rebuildDependencySet. */
  private lockPrivateIndexes = new WeakMap<GroupResolution, Map<string, Map<string, PrivateIndexEntry[]>>>();
  private publicNames: Set<string> | null = null;
  private privateSet: Map<string, string> | null = null;
  /** privateShortIndex of this project, reset with privateSet. */
  private privateShorts: ReturnType<typeof privateShortIndex> | null = null;
  private initialized = false;
  /**
   * The layer's state (init-failure.ts): not yet read (`initialized` false, no failure), read (`initialized`),
   * or FAILED (this is set): reading the project threw. While FAILED every name of every ecosystem is withheld
   * with this reason and the dependency set is empty; nothing but an init that finishes clears it (review 9, F1).
   */
  private failure: { reason: string; at: number; step: InitStep; kind: string } | null = null;
  /** The step reading the project is at now, named when it throws (failClosed). */
  private initStep: InitStep = "walking the project tree";
  /** What retryInit reads while FAILED: the folder the init started in and how its groups are listed again. */
  private rereadWith: { started: string; walk: ProjectWalk } | null = null;
  /** Whether the start folder was there when the last walk began. */
  private startedThere = false;
  /** A retry running now: a call that arrives meanwhile awaits it and never starts another. */
  private retrying: Promise<boolean> | null = null;
  /**
   * The watch set (review 17): the project's root and start folder, every folder any walk reported as a project's or as
   * holding a settings file, and each of their parents up to the root, with the signature one stat call saw at the walk.
   * Never shrinks: a folder away is watched for its return. Bounded by MAX_RULE_DIRS (past it the rules fail closed).
   */
  private watched = new Map<string, string>();
  /** What the last walk reported (walkShape): a walk that reports the same is read no further. */
  private lastShape: string | null = null;
  /** The call mark whose start checked the rules and the watch set: the same call's tool refresh does not check again. */
  private checkedInCall: number | null = null;
  /**
   * Every group a successful reading has read, by folder, with its ecosystem and the registry-wide reason it gave (a
   * requirements `--index-url`, a lockfile all from one private host). A group whose folder is away at a later reading
   * is kept (awayGroups), so a new name of its ecosystem stays withheld until the folder is back (review 17, F2).
   */
  private knownGroups = new Map<string, KnownGroup>();
  private awayGroups = new Map<string, KnownGroup>();
  /** knownDirsWide's answers for one reading of the rules. */
  private dirsWide: { rules: PrivatePackageRules; manifests: ReadonlyArray<{ path: string; ecosystem: string }> | null; byEcosystem: Map<string, string | null> } | null = null;
  /**
   * Bumped by every resolution that starts: an init run in steps (initFromProjectTreeYielding)
   * stops at its next pause once another one has started, so it never writes over a newer set.
   */
  private initRun = 0;
  private projectRoot: string | null = null;
  /** One entry per resolution group: its inputs, result, and the file signatures that say when it went stale. */
  private groupResults: GroupResolution[] = [];
  /** The project-tree walk's report of what it left out, when the groups came from one. */
  private discovery: TreeDiscovery | null = null;
  /** When the dependency set in use was assembled: at init, or at the last re-resolution. */
  private resolvedAt: string | null = null;
  /**
   * Bumped by every re-resolution. A scan started under an older generation
   * describes a dependency set that no longer exists: it may still be handed
   * to the call that asked for it, but it is never stored or served later.
   */
  private generation = 0;
  /**
   * The background vulnerability scan started at server init. Tools that need
   * scan data before answering (`what_should_i_know`) await this through
   * `ensureVulnerabilities` instead of reading the cache and finding it empty.
   */
  private warmup: Promise<VulnerabilityScanResult> | null = null;
  /** When the last warmup came back offline; gates the retry so an offline host is not re-probed on every call. */
  private warmupFailedAt: number | null = null;
  /** When the warmup in `warmup` was started: one older than MAX_STORED_SCAN_AGE_MS is not reused. */
  private warmupStartedAt: number | null = null;

  /**
   * `advisorySource` replaces OSV.dev for vulnerability scans (the conformance
   * harness passes pinned records). A source that needs no network keeps
   * scanning enabled under FOURDA_OFFLINE; nothing else changes.
   */
  constructor(db: SqliteDatabase | null, options: { advisorySource?: AdvisorySource } = {}) {
    this.db = db;
    this.enabled = !isOfflineMode() || options.advisorySource?.network === false;
    this.cache = new LiveCache(db);
    this.privateRules = PrivatePackageRules.read([]);
    this.rateLimiter = new RateLimiter(DEFAULT_RATE_LIMITS);
    this.osvScanner = new OsvScanner(this.cache, this.rateLimiter, options.advisorySource);
    this.hnFetcher = new HNFetcher(this.cache, this.rateLimiter);
    this.npmRegistry = new NpmRegistry(this.cache, this.rateLimiter);
    this.cratesRegistry = new CratesRegistry(this.cache, this.rateLimiter);
    this.pypiRegistry = new PyPIRegistry(this.cache, this.rateLimiter);
    this.goRegistry = new GoRegistry(this.cache, this.rateLimiter);
    this.npmPackuments = new NpmPackumentReader(this.cache, this.rateLimiter);
    this.cratesVersions = new CratesVersionsReader(this.cache, this.rateLimiter);
    this.pypiReleases = new PypiReleasesReader(this.cache, this.rateLimiter);
    this.goReleases = new GoReleasesReader(this.cache, this.rateLimiter);
    // Fix-path lookups (upgrade_planner, held dependencies) refuse private names (private-fix-sources.ts),
    // and the HTTP choke point refuses any request naming one this layer knows (private-guard.ts).
    this.fixPathSources = new PrivateAwareFixPathSources(this.cache, this.rateLimiter, this);
    // Weakly: a request made for this layer runs in its context, which holds it (private-guard.ts).
    // The server's own layer is also held strongly (live-singleton.ts).
    registerPrivateNames(this);
  }

  /** Advisory, registry and parent-requirement lookups for fix paths; null when offline. */
  getFixPathSources(): FixPathSources | null {
    return this.enabled ? this.fixPathSources : null;
  }

  /**
   * The lockfile one manifest directory resolved this ecosystem from, or null
   * when it resolved from a manifest or nothing. `dir` is spelled as the
   * resolution group spells it (the scan's sourceDirs).
   */
  lockfileFor(dir: string, ecosystem: string): string | null {
    for (const r of this.groupResults) {
      if (r.group.dir === dir && mapEcosystem(r.group.language) === ecosystem && r.source?.kind === "lockfile") return r.source.path;
    }
    return null;
  }

  /**
   * Initialize with project data. Call once after project scan.
   * @deprecated Use initFromMultiEcosystem for correct per-ecosystem resolution.
   */
  initFromProject(
    projectPath: string,
    deps: string[],
    devDeps: string[],
    language: string,
  ): void {
    const groups = [{ dir: projectPath, language, deps, devDeps, targets: {} }];
    this.rereadWith = { started: projectPath, walk: () => ({ groups, discovery: null }) };
    this.applyGroups(groups, projectPath);
  }

  /**
   * Initialize with per-ecosystem project data. Resolves versions per language
   * so Rust crates go to crates.io, npm packages to npm, etc.
   * Call once after project scan.
   */
  initFromMultiEcosystem(
    projectPath: string,
    depsByEcosystem: Record<string, { deps: string[]; devDeps: string[] }>,
    depTargets: Record<string, string> = {},
  ): void {
    const groups = Object.entries(depsByEcosystem).map(([language, { deps, devDeps }]) => ({
      dir: projectPath,
      language,
      deps,
      devDeps,
      targets: depTargets,
    }));
    this.rereadWith = { started: projectPath, walk: () => ({ groups, discovery: null }) };
    this.applyGroups(groups, projectPath);
  }

  /**
   * Initialize from every independently-locked project under `root` (see
   * project-tree.ts): each group resolves from its own directory and keeps
   * its manifest's platform targets; `root` is the reported project root.
   */
  initFromProjectTree(started: string, groups: ResolutionGroup[], discovery: TreeDiscovery | null = null, walk?: ProjectWalk): void {
    this.rereadWith = { started, walk: walk ?? (() => ({ groups, discovery })) };
    this.initStep = "walking the project tree";
    try {
      this.initFromProjectTreeOf(started, groups, discovery);
    } catch (error) {
      // Also when applyGroups failed closed itself (failClosed sets the rules once and words the same step).
      this.failClosed(projectRootOf(started, discovery), groups, discovery?.registryConfigDirs ?? [], error);
      throw error;
    }
  }

  /**
   * Enter FAILED (init-failure.ts): reading the project threw. Nothing it read is kept: the dependency set and
   * every index built from it are emptied, and the stored scan and the warmup dropped, so no answer stands on a
   * half-built set. Every name of every ecosystem is withheld with the reason (privateReason, ecosystemPrivate),
   * whatever the rules say. The rules are failed rules (every ecosystem private, whatever folders they name), and
   * nothing reads them again while FAILED (refreshPrivateRules returns at once): only an init that finishes replaces
   * them, with a whole read. Review 8, B7 left rules for the start folder only; the next call's refresh read those
   * again, succeeded, and sent a private name from then on (review 9, F1).
   */
  private failClosed(root: string | null, groups: ReadonlyArray<{ dir: string; member?: true }>, memberDirs: string[], error: unknown): void {
    const given = rulesDirs([...groups, ...this.groupResults.map((r) => r.group)]);
    const dirs = [...new Set([...(root ? [root] : []), ...(this.projectRoot ? [this.projectRoot] : []), ...given.dirs])];
    // Through the one reading (PrivatePackageRules.reread): a failure keeps every directory known and the last rules read.
    this.privateRules = this.privateRules.reread(process.env, { dirs, passing: given.passing, memberDirs, failure: error });
    // A walk stopped at a link names the link it met, from the project's folder (init-failure.ts).
    const met = (error as { refused?: { met?: unknown } } | null)?.refused?.met;
    const from = root ?? this.projectRoot;
    const link = typeof met === "string" && from ? unsafeDirLabel(path.relative(from, met).split(path.sep).join("/") || ".") : null;
    this.failure = { reason: initFailureReason(this.initStep, errorKind(error), link), at: callMark(), step: this.initStep, kind: errorKind(error) };
    // A reading that is paused ends here: it went on, finished on these failed rules and said the project was read, and public names
    // stayed withheld until a restart (review of 2026-12-31).
    this.initRun++;
    this.initialized = false;
    if (root) this.projectRoot = root;
    this.groupResults = [];
    this.resolvedDeps = [];
    this.auditDeps = [];
    this.privateDeps = [];
    this.privateAudit = [];
    this.npmLockPrivate = new Map();
    this.manifestPrivate = new Map();
    this.localPackages = new Map();
    this.ownPackages = new Set();
    this.wideNames = new Map();
    this.heardNames = new Map();
    this.registryWide = new Map();
    this.groupWide = new Map();
    this.groupUnread = new Map();
    this.unreadReasons = new Map();
    this.indexNotReadReasons = new Set();
    this.lockPrivateIndexes = new WeakMap();
    this.publicNames = null;
    this.privateSet = null;
    this.privateShorts = null;
    this.resolvedAt = null;
    this.generation++;
    this.lastVulnScan = null;
    this.warmup = null;
    this.warmupFailedAt = null;
  }

  /** Why every name is withheld because reading the project failed (the layer is FAILED), or null: read, or not yet read. */
  initFailure(): string | null {
    return this.failure?.reason ?? null;
  }

  /**
   * While FAILED: read the whole project again (the walk, the rules, every group, the dependency set), in steps
   * so pings are answered meanwhile. A call that arrives while a retry runs awaits that one: never two at once.
   * True when the project was read (the layer left FAILED).
   */
  retryInit(): Promise<boolean> {
    const again = this.rereadWith;
    if (!this.failure || !again) return Promise.resolve(false);
    if (!this.retrying) this.readingSince = currentMark();
    this.retrying ??= this.retryOnce(again).finally(() => {
      this.retrying = null;
    });
    return this.retrying;
  }

  private retryOnce({ started, walk }: { started: string; walk: ProjectWalk }): Promise<boolean> {
    return this.readProjectYielding(started, walk, true);
  }

  /** The walk, run as the first step of reading the project; null (FAILED) when it throws. */
  private listProject(started: string, walk: ProjectWalk): ReturnType<ProjectWalk> | null {
    this.rereadWith = { started, walk };
    this.startedThere = projectExists(started);
    // The watched folders as they are before the walk lists them: a change during the walk is seen on the next call.
    const before = new Map([...new Set([...this.watched.keys(), path.resolve(started)])].map((d) => [d, PROJECT_FOLDER.signature(d)]));
    this.initStep = "walking the project tree";
    let listed: ReturnType<ProjectWalk>;
    try {
      listed = walk();
    } catch (error) {
      this.failClosed(this.projectRoot ?? started, [], [], error);
      return null;
    }
    this.watchWalk(started, listed, before);
    return listed;
  }

  /** Adds what a walk reported to the watch set, with the signatures seen before it listed them. */
  private watchWalk(started: string, listed: ReturnType<ProjectWalk>, before: ReadonlyMap<string, string>): void {
    const root = path.resolve(projectRootOf(started, listed.discovery));
    // Each parent up to the root, nearest last: a folder created beside one (a new member, a new sub-project) changes it.
    const parents = (d: string): string[] => {
      const out: string[] = [];
      for (let up = path.dirname(d); insideDir(root, up) && up !== d; up = path.dirname(up)) {
        out.unshift(up);
        if (up === root) break;
      }
      return out;
    };
    const sign = (d: string) => before.get(d) ?? listed.discovery?.dirSignatures?.[d] ?? PROJECT_FOLDER.signature(d);
    // Always watched: the start folder, the root, every folder holding a settings file and each of its parents. One that
    // holds a dotenv file and no other is a project folder like the others below: a monorepo has a `.env` in every
    // package, and the rules look at those folders in turn themselves (PrivatePackageRules.stale).
    const dotenvOnly = new Set(listOf(listed.discovery?.dotenvOnlyDirs));
    const settings = listOf(listed.discovery?.registryConfigDirs).filter((d) => !dotenvOnly.has(d)).map((d) => path.resolve(d));
    for (const d of [path.resolve(started), root, ...settings.flatMap((s) => [...parents(s), s])]) this.watched.set(d, sign(d));
    // Then, up to WATCH_BOUND in all, in this order: the parents of project folders (where a new member or sub-project
    // appears), the groups' folders, the other project folders, each in the walk's order. A folder past it is not watched
    // (review 19, F1: a monorepo of 1,400 members with examples was closed whole, though nothing in it was private).
    const projects = listOf(listed.discovery?.projectDirs).map((d) => path.resolve(d));
    for (const d of [...projects.flatMap(parents), ...listed.groups.map((g) => path.resolve(g.dir)), ...projects]) {
      if (this.watched.has(d)) continue;
      if (this.watched.size >= WATCH_BOUND.folders) break;
      // A folder this walk found first: its signature before the walk listed it (a file created in it since is a change).
      this.watched.set(d, sign(d));
    }
    for (const [d, sig] of before) if (this.watched.has(d)) this.watched.set(d, sig);
    this.walkRead = new Map(Object.entries(listed.discovery?.readFiles ?? {}));
    this.visited = listed.discovery ? new Set([root, ...projects, ...listed.groups.map((g) => path.resolve(g.dir)), ...listOf(listed.discovery.unlockedManifests).map((m) => path.dirname(path.resolve(root, m.path)))]) : null;
    // More folders hold a settings file than the rules read: one not read could make any name private, so every name is
    // withheld, now and at every later reading, until a restart.
    if (listed.discovery?.registryConfigDirsTruncated) {
      const bound = SETTINGS_FOLDERS.bound.toLocaleString("en-US");
      this.privateRules = this.privateRules.reread(process.env, { closeFor: `more than ${bound} folders of this project hold registry or index settings (.npmrc, .yarnrc, .yarnrc.yml, bunfig.toml, Pipfile, pnpm-workspace.yaml, a .cargo folder, or a .env file beside a package.json, which Bun loads); this server reads ${bound}, so a package one of the others makes private could not be told apart: no package is treated as public (start the server in a folder with fewer, then restart it)` });
    }
    this.lastShape = walkShape(listed);
    // A group a walk listed that no reading has read yet (the reading failed): if its folder goes away before one does,
    // what it installs from where is not known, so its ecosystem is withheld until it is back (awayWide), never public.
    for (const g of listed.groups) if (!this.knownGroups.has(groupKey(g))) this.knownGroups.set(groupKey(g), { dir: path.resolve(g.dir), ecosystem: mapEcosystem(g.language), wide: null, unread: true });
  }

  /**
   * The server's init (main.ts): `walk` lists the project (the tree walk), then its groups are read. Never throws:
   * a throw in either step leaves the layer FAILED, and each later call reads it again with the same walk
   * (retryInit). True when the project was read.
   */
  readProject(started: string, walk: ProjectWalk): boolean {
    const listed = this.listProject(started, walk);
    if (!listed) return false;
    try {
      this.initFromProjectTree(started, listed.groups, listed.discovery, walk);
      return true;
    } catch {
      return false;
    }
  }

  /**
   * readProject in steps (initFromProjectTreeYielding). False when FAILED, or when a synchronous init took over meanwhile.
   * `retry` (retryInit): a walk that finds no project has not read the one that failed (its folder gone, or an empty
   * folder in its place: a re-clone, `rm -rf` then `mkdir`, a sync restore). The layer stays FAILED with the same reason
   * and the next call tries again; a project left with no manifest at all stays FAILED until a restart (review 14, F1).
   */
  async readProjectYielding(started: string, walk: ProjectWalk, retry = false): Promise<boolean> {
    const listed = this.listProject(started, walk);
    if (!listed) return false;
    // A turn for the event loop between the walk and the reading of every folder's settings: each is one step, and with
    // nothing between them a first call held the server for both (250 projects: 2.5 s with no answer to a ping, 0.9 s in
    // 6.7.2, which read fewer settings files in each folder). Only here: this is the first reading, which every call
    // waits for (main.ts), or a retry while FAILED, when every name is withheld. A reading in one go that ran in that
    // turn has read the project: this one stops, as at every later pause.
    const run = this.initRun;
    const turn = yieldIfDue();
    if (turn) {
      await turn;
      if (this.initRun !== run) return false;
    }
    return this.readListed(started, walk, listed, retry);
  }

  /** readProjectYielding past its walk (a re-walk that found a different project reads it so too). */
  private async readListed(started: string, walk: ProjectWalk, listed: ReturnType<ProjectWalk>, retry: boolean): Promise<boolean> {
    if (retry && !foundProject(listed)) {
      // FAILED still; the reason now says the project was not found there, and what to do (review 15, F5).
      if (this.failure) this.failure = { ...this.failure, reason: noProjectReason(this.failure.step, this.failure.kind, started) };
      return false;
    }
    try {
      // True only when the init finished, which leaves FAILED (applyGroupsSteps).
      return await this.initFromProjectTreeYielding(started, listed.groups, listed.discovery, walk);
    } catch {
      return false;
    }
  }

  /**
   * The top of every tool call (main.ts), before the tool runs; `calledAt` is the call's callMark, taken when it began.
   * FAILED: the project is read again (retryInit), at most once per call: not when the layer failed after
   * `calledAt` (this call's own init just tried), and joining a retry already running. Otherwise the private rules are read again when a file they came from
   * changed (refreshPrivateRules: stat calls only). Settles when that is done; never rejects.
   */
  beginCall(calledAt: number): Promise<void> {
    // Another call looked in this very turn (several sent at once): this one looks in a turn of its own (ownTurn).
    if (this.lookedThisTurn) return this.ownTurn().then(() => this.beginNow(calledAt));
    this.lookedThisTurn = true;
    void this.ownTurn().then(() => {
      this.lookedThisTurn = false;
    });
    return this.beginNow(calledAt);
  }
  private lookedThisTurn = false;
  /** The last mark taken when the reading that runs, or ran last, began: a call with that mark or an earlier one began before it. */
  private readingSince = -1;
  /** The rules were checked in this very turn: a call that began since (its mark is the last) changes nothing about that. */
  private checkedThisTurn = false;

  private beginNow(calledAt: number): Promise<void> {
    // A retry that read the project may have been running before this call began (retryInit joins it): the call then
    // looks for itself, as one that waited for a reading does (lookForChanges).
    if (this.failure) return this.failure.at >= calledAt ? Promise.resolve() : this.retryInit().then((read) => (read ? this.lookForChanges(calledAt) : undefined));
    // The rules and the watch set are checked here once; this call's tool refresh does not check the rules again (F4).
    this.checkedInCall = calledAt;
    // One that had to take a turn of its own may find a reading running that began after it did: that one is enough (lookForChanges).
    if (this.initialized) return this.lookForChanges(calledAt);
    this.refreshPrivateRules();
    return Promise.resolve();
  }

  /**
   * The watch set (review 17): one stat call per watched folder. When one differs from what the last walk saw (a folder
   * appeared, went, or had an entry added, removed or renamed), the project is walked again, at most once per call. A walk
   * that reports what the last one did is read no further; one that reports another project, groups, member folders or
   * settings folders is read again as a retry reads it, which never makes the layer know less (PrivatePackageRules.reread,
   * awayGroups). A walk that finds no project at all (its folder away, or empty) keeps what was read. Before it, a layer
   * with groups never walked again: a settings file added to a member folder that had none, a new member, a new
   * sub-project, and a sub-project back after a FAILED recovery were never read (review 17, F1, F2).
   */
  private lookForChanges(calledAt: number): Promise<void> {
    // A reading that began after this call did is one it may be answered from, running still or done by the time this call
    // had its turn: done, it was walked once more for nothing (on Linux, where a small project is read within a turn).
    const enough = this.readingSince >= calledAt;
    // The project is being read again for another call: this one waits for that reading. It began after the reading's
    // walk, which recorded the folders as they are now, so by itself it would find nothing changed and be answered from
    // a reading that is not finished: the new rules beside the groups of before, as each pause between two groups left
    // it (in 6.7.2 too). The rules are read in the walk's own turn for the same reason (applyGroupsSteps).
    // After the wait the call looks for itself, once. The reading it waited for walked before the call began, so what
    // changed between the two is not in it: a second folder that appeared while the first was being read, with a
    // lockfile that takes a name from a private host, was read by nobody, and the call that began after it sent the
    // name (review E2 of 2026-12-27, F1; in 6.7.2 too). Once is enough: a reading the call then starts or joins began
    // after the call did, and under folders that keep changing a call ends after two readings at most.
    if (this.retrying) {
      const reading = this.retrying;
      return reading.then(() => this.ownTurn()).then(() => (enough ? undefined : this.lookForChanges(calledAt)));
    }
    const again = this.rereadWith;
    // (A manifest or lockfile edited in place, too: which manifests are in no group is for the walk to say, and a package taken out of a
    // workspace by such an edit was read by nobody, and its private git dependency sent. Review of 2026-12-31, W2; in 6.7.2 too.)
    if (!again || enough || !oneLookEach(() => this.watchChanged() || this.unreadPythonChanged() || this.groupResults.some(groupIsStale))) {
      this.refreshPrivateRules();
      this.checkedThisTurn = true;
      setImmediate(() => {
        this.checkedThisTurn = false;
      });
      return Promise.resolve();
    }
    this.readingSince = currentMark();
    this.retrying ??= this.walkAgain(again).finally(() => {
      this.retrying = null;
    });
    return this.retrying.then(() => this.ownTurn());
  }

  /**
   * Calls sent at once, and calls that waited for one reading, go on one after the other, each in a turn of its own: each may
   * read the rules, or the project, again, and with nothing between them a ping waited for all of it (4.5 s to 10 s during a
   * checkout; review of 2026-12-31, X2).
   */
  private ownTurn(): Promise<void> {
    return (this.turns = this.turns.then(wholeTurn));
  }
  private turns: Promise<void> = Promise.resolve();

  /** Every file the last walk read, as it was before (TreeDiscovery.readFiles). */
  private walkRead: Map<string, FileSignature> = new Map();
  /** The folders of a project the last walk came to; null when what listed the groups was no walk. */
  private visited: ReadonlySet<string> | null = null;
  /** By ecosystem and name: what a folder the walk no longer comes to takes from a source that is not public (namesLeftOut). */
  private leftOut: LeftOut = new Map();

  /**
   * The names of projects that were read and that the walk now passes over, their folders still there (a `.gitignore` that names one,
   * for a while or for good). Their files say what they said: a private git dependency of one was sent once the folder was ignored,
   * where a server that walks once withheld it (review of 2026-12-31, Y1). Kept until the walk comes to the folder again, or every
   * file that gave the name is gone (with the first alone, the lockfile deleted freed a name the manifest gives too: Z3). A file in
   * a folder the walk comes to speaks for itself, whichever folder's project gave the name: with the root moved down to a member,
   * what that member no longer took from a folder stayed withheld (D5).
   */
  private namesLeftOut(projectRoot: string | null, present: ReadonlySet<string>): LeftOut {
    const out = new Map<string, LeftOutName[]>();
    const { visited, projectRoot: before } = this;
    if (visited === null || projectRoot === null || before === null || !(insideDir(projectRoot, before) || insideDir(before, projectRoot))) return out;
    const add = (key: string, name: LeftOutName) => {
      const had = out.get(key);
      if (visited.has(name.dir) || visited.has(path.dirname(path.resolve(name.file))) || had?.some((one) => one.file === name.file) || !projectExists(name.file)) return;
      if (had) had.push(name);
      else out.set(key, [name]);
    };
    for (const [key, given] of this.leftOut) for (const name of given) add(key, name);
    for (const r of this.groupResults) {
      const dir = path.resolve(r.group.dir);
      if (present.has(groupKey(r.group)) || visited.has(dir)) continue;
      const ecosystem = mapEcosystem(r.group.language);
      for (const p of this.lockPrivateOf(r)) if (p.name && !p.unread) add(`${ecosystem}\0${normName(ecosystem, p.name)}`, { why: lockEntryReason(p), file: entryFile(p), dir });
      const wide = this.groupWide.get(r);
      const from = this.groupFilesWide(r)?.from ?? dir;
      if (wide) for (const name of [...r.group.deps, ...r.group.devDeps, ...r.audit.map((d) => d.name)]) add(`${ecosystem}\0${normName(ecosystem, name)}`, { why: wide, file: from, dir });
    }
    for (const [key, p] of this.unlockedSources?.index ?? []) add(key, { why: lockEntryReason(p), file: entryFile(p), dir: path.dirname(path.resolve(entryFile(p))) });
    return out;
  }

  /** Whether a watched folder's signature, or that of a file the walk read, differs from the one its walk recorded (stat calls only). */
  private watchChanged(): boolean {
    if (anySignatureChanged(this.walkRead)) return true;
    for (const [dir, seen] of this.watched) if (PROJECT_FOLDER.signature(dir) !== seen) return true;
    return false;
  }

  /**
   * Whether a file changed that decides on a pyproject.toml that is no group: one that was not read, damaged or past its
   * size. Repaired in place, which no watched folder shows, it is one: with no walk its sources were in no reading, and
   * its names were sent (2026-12-30).
   */
  private unreadPythonChanged(): boolean {
    const read = this.unlockedSources;
    return this.walkDue || (read !== null && read.manifests.some(isUnreadPython) && anySignatureChanged(read.signatures));
  }

  /** Such a change was met by a reading that walks no project (refreshUnlockedSources): the next call walks it. */
  private walkDue = false;

  private async walkAgain({ started, walk }: { started: string; walk: ProjectWalk }): Promise<boolean> {
    const before = this.lastShape;
    const asOf = this.unlockedSources ? signatureMap(this.unlockedSources.signatures.keys()) : null;
    const listed = this.listProject(started, walk);
    if (!listed) return false;
    // The same report: nothing more is read than the rules that changed.
    if (this.lastShape === before) {
      // A turn for the event loop after each step (6 s with no answer to a ping in a project of 300 folders). A call that
      // begins meanwhile waits for this reading (lookForChanges).
      const run = this.initRun;
      await wholeTurn();
      // (Not where another reading of the project took over in that turn.)
      if (!(await runStepsYielding(this.refreshUnlockedSteps(true), () => this.initRun === run, false))) return false;
      await wholeTurn();
      // A file that changed since this walk began may not be as it read it: the next call walks again.
      this.walkDue = asOf !== null && anySignatureChanged(asOf);
      if (this.leftOut.size > 0) this.leftOut = this.namesLeftOut(this.projectRoot, new Set(this.groupResults.map((r) => groupKey(r.group))));
      this.refreshPrivateRules();
      await wholeTurn();
      return true;
    }
    this.walkDue = false;
    // No project where it was (rule 1: a walk that finds none has not read it): the groups read stand, but a folder holding
    // a settings file that walk reported is read (a settings file added while the only sub-project is away was never read).
    if (this.groupResults.length > 0 && !foundProject(listed)) {
      this.refreshPrivateRules({ memberDirs: listOf(listed.discovery?.registryConfigDirs) });
      return true;
    }
    return this.readListed(started, walk, listed, false);
  }

  private initFromProjectTreeOf(started: string, groups: ResolutionGroup[], discovery: TreeDiscovery | null): void {
    // Started in a workspace member, the walk read the workspace root: that is the project root; started
    // below a project's own folder, that project.
    const root = projectRootOf(started, discovery);
    // A pyproject.toml in a subfolder with no lockfile is a group too (unlockedPythonGroups): its
    // index rules apply to its names and its dependencies are listed, never sent (pre-publish round 10, W4).
    const unlocked = unlockedPythonGroups(root, discovery?.unlockedManifests ?? [], groups, heldMembers(discovery));
    const all = unlocked.length > 0 ? [...groups, ...unlocked] : groups;
    this.applyGroups(all, root, discovery?.registryConfigDirs ?? [], this.noteUnlockedSources(root, discovery, all));
    this.discovery = discovery;
  }

  /**
   * initFromProjectTree, giving the event loop a turn whenever a slice is due (runStepsYielding):
   * the same resolution, so a `ping` sent with the first tool call is answered while a
   * 150,000-entry lockfile is read (it waited 2.3 s; pre-publish round 10, W11). False, with the
   * set left to the resolution that superseded it, when a synchronous init ran meanwhile.
   */
  async initFromProjectTreeYielding(started: string, groups: ResolutionGroup[], discovery: TreeDiscovery | null = null, walk?: ProjectWalk): Promise<boolean> {
    this.rereadWith = { started, walk: walk ?? (() => ({ groups, discovery })) };
    this.initStep = "walking the project tree";
    let run = this.initRun;
    const root = projectRootOf(started, discovery);
    try {
      const unlocked = unlockedPythonGroups(root, discovery?.unlockedManifests ?? [], groups, heldMembers(discovery));
      const all = unlocked.length > 0 ? [...groups, ...unlocked] : groups;
      const unlockedSteps = this.noteUnlockedSources(root, discovery, all);
      run = ++this.initRun;
      const steps = this.applyGroupsSteps(all, root, discovery?.registryConfigDirs ?? [], unlockedSteps);
      const done = await runStepsYielding(steps, () => this.initRun === run, false);
      if (done) this.discovery = discovery;
      return done;
    } catch (error) {
      // As initFromProjectTree: FAILED (every name withheld). A run a newer one took over never throws: it stops at
      // its next pause, before another step runs (runStepsYielding).
      this.failClosed(root, groups, discovery?.registryConfigDirs ?? [], error);
      throw error;
    }
  }

  /**
   * Manifests with no lockfile beside them, whose ranged dependencies were not
   * scanned: their versions are declared ranges, not installs.
   */
  getUnresolvedManifests(): Array<{ dir: string; manifest: string; ranges: number; pinned: number }> {
    return this.groupResults.flatMap((r) => (r.unresolved ? [{ dir: r.group.dir, ...r.unresolved }] : []));
  }

  /**
   * Dependencies the lockfiles install from git, a URL or a local archive.
   * They are not registry releases, so they were never sent to OSV under the
   * registry package's name: listed so their absence from the findings is not
   * read as "no advisories".
   */
  getUncheckableDependencies(): UncheckableDependency[] {
    const seen = new Set<string>();
    return this.groupResults
      .flatMap((r) => r.uncheckable ?? [])
      .filter((u) => {
        const key = `${u.file.toLowerCase()}|${u.name}|${u.version ?? ""}|${u.kind}`;
        return !seen.has(key) && (seen.add(key), true);
      });
  }

  /** PyPI requirements with no pinned version anywhere in their directory (`pydantic>=2.0.0`): nothing to check, by file. */
  getUnpinnedRequirements(): UnpinnedRequirements[] {
    const byFile = new Map<string, Set<string>>();
    for (const r of this.groupResults) {
      for (const { file, names } of r.unpinned ?? []) {
        const set = byFile.get(file) ?? new Set<string>();
        for (const name of names) set.add(name);
        byFile.set(file, set);
      }
    }
    return [...byFile].map(([file, names]) => ({ file, names: [...names] }));
  }

  /**
   * Lockfiles present in a resolved directory that could not be read, each with the reason: one
   * problem per file, and beside it the note that it was not cross-checked against its manifests,
   * which is no read problem and never stands in for one.
   */
  getLockfileProblems(): LockfileProblem[] {
    const seen = new Set<string>();
    const key = (p: LockfileProblem) => `${p.file}\0${p.notCrossChecked ? "uncrossed" : "read"}`;
    const problems = this.groupResults.flatMap((r) => r.problems ?? []).filter((p) => !seen.has(key(p)) && (seen.add(key(p)), true));
    return [...problems, ...this.conflictProblems(problems)];
  }

  /** The conflicts the readers of manifests met last (rebuildDependencySet). */
  private manifestConflicts: ReadonlyArray<ReadonlyMap<string, "whole" | "open">> = [];

  /**
   * Every file of the project in a merge conflict that says where packages come from and that neither a group nor the
   * walk names: a settings file (`.npmrc`, `.yarnrc.yml`, `uv.toml`, ...), a pnpm-workspace.yaml below the root.
   */
  private conflictProblems(named: readonly LockfileProblem[]): LockfileProblem[] {
    const root = this.projectRoot;
    if (root === null) return [];
    const known = new Set([...named.map((p) => path.resolve(p.file)), ...(this.discovery?.unlockedManifests ?? []).filter((m) => m.unreadable).map((m) => path.resolve(root, m.path))]);
    const met = [this.privateRules.conflicts, ...this.groupResults.flatMap((r) => (r.conflicts ? [r.conflicts] : [])), ...this.manifestConflicts, ...(this.unlockedSources?.conflicts ? [this.unlockedSources.conflicts] : [])];
    const out = new Map<string, LockfileProblem>();
    for (const [file, kind] of met.flatMap((m) => [...m])) {
      const at = path.resolve(file);
      if (known.has(at) || !insideDir(root, at)) continue;
      const error = kind === "whole" ? "it holds git merge-conflict markers, so each of its two sides was read for where packages come from, and what either says is in force: resolve the conflict, then scan again" : "it holds git merge-conflict markers and could not be read as two whole files, so what it sets is not known: resolve the conflict, then scan again";
      out.set(at, { file: at, mergeConflict: true, agreed: 1, error });
    }
    return [...out.values()];
  }

  /**
   * `read`, a second reading of the group's files, with every path it opens or looks for among those the group watches
   * (reads-seen.ts; Cargo's reader names its own). One that is not as the group was read from is read again by the next call: a
   * lockfile moved away for that moment and back held nothing private, and nothing had changed since (review of 2026-12-31, S2).
   */
  private noted<T>(r: GroupResolution, read: () => T): T {
    return withReadsNoted(r.group.dir, r.signatures, read, mapEcosystem(r.group.language) === "crates.io" ? "known" : "all");
  }

  /**
   * What the project-tree walk left out (lockfiles past its bounds), with every file the resolution
   * found holding a merge conflict (reason `merge_conflict`); null when the set did not come from a
   * walk and no file holds one.
   */
  getDiscovery(): TreeDiscovery | null {
    const conflicted = this.getLockfileProblems().filter((p) => p.mergeConflict);
    if (conflicted.length === 0) return this.discovery;
    return withMergeConflicts(this.discovery, conflicted, this.projectRoot ?? commonPathRoot(this.groupResults.map((r) => r.group.dir)) ?? process.cwd());
  }

  /**
   * Test seam: initialize from dependency groups that each carry their own
   * resolution directory, for a test that already knows its groups. No
   * production code calls it: the server always initializes from the
   * project-tree walk (initFromProjectTree), with or without the app's
   * database. Each group
   * resolves versions from its own lock file; dependencies are deduplicated by
   * ecosystem+name+version so a crate shared across workspaces is scanned once.
   * No walk record is kept, so coverage notes are absent.
   */
  initFromDependencyGroups(
    groups: Array<{ dir: string; language: string; deps: string[]; devDeps: string[] }>,
  ): void {
    // Each resolver stamps `sourceDirs: [dir]` at the point of resolution, so
    // the dedupe can union provenance instead of discarding it.
    const listed = groups.map((g) => ({ ...g, targets: {} }));
    const root = commonPathRoot(groups.map((g) => g.dir));
    this.rereadWith = root ? { started: root, walk: () => ({ groups: listed, discovery: null }) } : null;
    this.unlockedSources = null;
    this.applyGroups(listed, root);
  }

  /** Read where the dependencies of the manifests with no lockfile that are no group come from (unlockedManifestSources), as steps. Never throws. */
  private *noteUnlockedSources(root: string, discovery: TreeDiscovery | null, known: ResolutionGroup[]): Steps<UnlockedRead> {
    // The ones the walk gives to be read (more than it lists for an answer); a walk that gives none, the ones it lists.
    const given: readonly ListedManifest[] = discovery?.unlockedForSources ?? discovery?.unlockedManifests ?? [];
    // A pyproject.toml that read when the project was walked and made no group a moment later was damaged, or away, in between.
    // It is one that was not read, whatever the walk said: taken for whole, its sources were in no reading, and once it was
    // whole again its names were sent until the server stopped (2026-12-31). The next walk is read whole, though it says the same.
    const grouped = new Set(known.filter((g) => mapEcosystem(g.language) === "PyPI").map((g) => path.resolve(g.dir)));
    const missed = new Set(listOf(discovery?.unlockedManifests).filter((m) => m.ecosystem === "PyPI" && path.basename(m.path) === "pyproject.toml" && !grouped.has(path.dirname(path.resolve(root, m.path)))).map((m) => m.path));
    for (const m of given) if (isUnreadPython(m)) missed.delete(m.path);
    if (missed.size > 0) this.lastShape = null;
    const manifests = [...given.filter((m) => !missed.has(m.path)), ...[...missed].map((p): ListedManifest => ({ path: p, ecosystem: "PyPI", unread: true }))];
    const pass = takeMemberPass(discovery) ?? new Map();
    return { pass, sources: manifests.length > 0 ? yield* this.readUnlockedSources(root, manifests, known, pass) : null };
  }

  /** The Cargo workspace members read for the start that is under way (the walk's reading of them), until the set is built. */
  private memberPass: MemberPass | null = null;

  private *readUnlockedSources(root: string, manifests: readonly ListedManifest[], known: ResolutionGroup[], pass?: MemberPass): Steps<LiveIntelligence["unlockedSources"]> {
    try {
      // Signatures first: a write that lands while a manifest is read still reads as a change.
      // A pyproject.toml that reads is a group, whose rules are read as a group's: only one that was not read is here, or one a lockfile above covers.
      const python = new Set(known.filter((g) => mapEcosystem(g.language) === "PyPI").map((g) => path.resolve(g.dir)));
      const listed = manifests.filter((m) => {
        const base = path.basename(m.path);
        return (m.ecosystem === "crates.io" && base === "Cargo.toml") || (m.ecosystem === "npm" && base === "package.json") || (m.ecosystem === "PyPI" && base === "pyproject.toml" && !python.has(path.dirname(path.resolve(root, m.path))));
      });
      if (listed.length === 0) return null;
      const signatures = signatureMap(listed.map((m) => path.resolve(root, m.path)));
      // One the walk could not read that would be a group now was repaired since. No reading had it as either, its signature was the
      // new one, and its names were sent until the server stopped (review of 2026-12-31, W1). It is heard as one that changed inside
      // a call, and the next call walks. (Judged as a reading makes a group of it: a walk then does, and this ends.)
      const repaired = new Set<ListedManifest>();
      for (const m of listed) {
        if (!isUnreadPython(m) || m.changed) continue;
        if (unlockedPythonGroups(root, [m], []).length > 0) repaired.add(m);
        yield;
      }
      const looked = new Map<string, FileSignature>();
      const sourced = withReadsNoted(root, looked, () => listed.filter((m) => !takesFromNowhere(root, m.path)).map((m) => (repaired.has(m) ? { ...m, changed: true as const } : m)));
      addSignatures(signatures, looked);
      const read = yield* unlockedManifestSourcesSteps(root, sourced, known, signatures, pass);
      const index = new Map<string, PrivateIndexEntry>();
      for (const { ecosystem, entry } of read.entries) {
        const key = `${ecosystem}\0${normName(ecosystem, entry.name)}`;
        if (!index.has(key)) index.set(key, entry);
      }
      // One that was not read: what its folder installs from is not known, for any name of the ecosystem (registryPrivate).
      const unread = new Map<string, { why: string; file: string }>();
      for (const { ecosystem, entry } of read.unread) if (!unread.has(ecosystem)) unread.set(ecosystem, { why: unreadRuleReason(entryFile(entry), entry.unread ?? "could not be read", ecosystem), file: entryFile(entry) });
      return { index, unread, signatures, root, manifests: listed, known, repaired: repaired.size > 0, ...(read.conflicts ? { conflicts: read.conflicts } : {}), ...(read.heard ? { heard: read.heard } : {}) };
    } catch {
      return null;
    }
  }

  /**
   * A manifest of unlockedSources that changed since it was read: read again (stat calls only; once per tool call).
   * `walked`: the project was just walked and its shape is the same. Without, a pyproject.toml that did not read may be one of a
   * group now, and the walk that makes it one comes with the next call. Until then what its folder's files say is heard, damaged
   * or not: the refresh a tool makes inside a call met a repair first, and the names were sent (2026-12-30).
   */
  private *refreshUnlockedSteps(walked = false): Steps<true> {
    const kept = this.unlockedSources;
    if (!kept || !(anySignatureChanged(kept.signatures) || (walked && this.walkDue))) return true;
    const due = !walked && this.rereadWith !== null && kept.manifests.some(isUnreadPython);
    const read = yield* this.readUnlockedSources(kept.root, due ? kept.manifests.map((m) => (isUnreadPython(m) ? { ...m, changed: true as const } : m)) : kept.manifests, kept.known);
    this.walkDue = due;
    this.unlockedSources = read && { ...read, manifests: kept.manifests };
    if (kept.heard || this.unlockedSources?.heard) this.noteHeard();
    return true;
  }

  private applyGroups(groups: ResolutionGroup[], projectRoot: string | null, memberConfigDirs: string[] = [], unlocked?: Steps<UnlockedRead>): void {
    this.initRun++;
    try {
      runSteps(this.applyGroupsSteps(groups, projectRoot, memberConfigDirs, unlocked));
    } catch (error) {
      this.failClosed(projectRoot, groups, memberConfigDirs, error);
      throw error;
    }
  }

  /** applyGroups as steps (runSteps / runStepsYielding, pre-publish round 10, W11); true when done. `unlocked`: noteUnlockedSources. */
  private *applyGroupsSteps(groups: ResolutionGroup[], projectRoot: string | null, memberConfigDirs: string[], unlocked?: Steps<UnlockedRead>): Steps<true> {
    // No pause point before the rules are read. A project already read is walked again by the call that finds a watched
    // folder changed (walkAgain), and the walk records the new signatures: a second call that began in a turn given here
    // would find nothing changed and be answered from the rules of before the walk, though the walk had already found
    // the settings file that makes its name private. The first reading pauses in readProjectYielding instead.
    // The rules never throw: a reader that fails makes its ecosystems private (review 8, B7). Read through the one reading
    // (PrivatePackageRules.reread): every directory an earlier walk gave stays an input, and what the last rules said is
    // held while its source is missing. Built from nothing here, a re-walk forgot both (review 15, F1, F2).
    const given = rulesDirs(groups);
    this.privateRules = this.privateRules.reread(process.env, { dirs: [...new Set([...(projectRoot ? [projectRoot] : []), ...given.dirs])], passing: given.passing, memberDirs: memberConfigDirs });
    // Everything else this reading finds is put in place in one step, at its end (nextReading).
    const rules = this.privateRules;
    const begun = this.generation;
    const next = this.nextReading();
    let read: UnlockedRead | null = null;
    if (unlocked) {
      yield;
      read = yield* unlocked;
      yield;
    }
    // A group read before that is no group now is kept, with the registry-wide reason its own files gave, while its folder
    // is away or the file that reason came from is missing (a requirements file deleted, or the folder now another
    // ecosystem's project: review 19, F4); one whose folder and file are there but is no group now was changed, and is
    // forgotten (review 17, F2). The groups read before as they are now (a lockfile refresh may have changed one since).
    next.knownGroups = new Map(this.knownGroups);
    for (const r of this.groupResults) next.knownGroups.set(groupKey(r.group), { dir: path.resolve(r.group.dir), ecosystem: mapEcosystem(r.group.language), ...groupWideFrom(this.groupFilesWide(r)) });
    const present = new Set(groups.map(groupKey));
    next.awayGroups = new Map([...next.knownGroups].filter(([key, g]) => !present.has(key) && (!projectExists(g.dir) || (g.from !== undefined && !projectExists(g.from)))).map(([key, g]): [string, KnownGroup] => [key, { ...g, awayAt: this.awayGroups.get(key)?.awayAt ?? holdMark() }]));
    next.leftOut = this.namesLeftOut(projectRoot, present);
    const results: GroupResolution[] = [];
    const onStep = (step: InitStep) => {
      this.initStep = step;
    };
    // Each group knows the folder this server reads: a requirements include there is read for its
    // index options (resolvePython), and a re-resolution of the group keeps it (withDeclaredNames).
    for (const group of projectRoot ? groups.map((g) => ({ ...g, scanRoot: projectRoot })) : groups) {
      results.push(yield* resolveGroupSteps(group, onStep));
      yield;
    }
    next.groupResults = results;
    if (read) {
      next.unlockedSources = read.sources;
      next.memberPass = read.pass;
      next.walkDue = read.sources?.repaired === true;
      // One that was not read and changed while the groups were is heard in this reading, not from the next call on.
      if (read.sources?.manifests.some(isUnreadPython)) runSteps(next.refreshUnlockedSteps());
    }
    // Before the set is built: which packages are the project's own is judged against its root.
    next.projectRoot = projectRoot;
    yield* next.rebuildDependencySetSteps();
    next.knownGroups = new Map([...[...next.knownGroups].filter(([key]) => next.awayGroups.has(key)), ...results.map((r): [string, KnownGroup] => [groupKey(r.group), { dir: path.resolve(r.group.dir), ecosystem: mapEcosystem(r.group.language), ...groupWideFrom(next.groupFilesWide(r)) }])]);
    // A call in flight that read the rules or a lockfile again while this reading was paused knew more than it: once more, of these groups.
    const overtaken = this.generation !== begun || this.privateRules !== rules;
    // A group whose files were read in two states: its versions from a lockfile, and nothing private in it, which was away by then.
    const torn = results.some(readInTwoStates);
    if (projectRoot !== null && !projectExists(projectRoot)) {
      // The project's folder away: what was read of it before stands (folderAway), and the next call that finds it walks it
      // whole. Put in place, the half that was read stood for as long as the folder was away, and its private names were sent.
      if (this.initialized) {
        this.lastShape = null;
        this.walkDue = true;
        return true;
      }
      // The first reading, of a folder that was there: nothing was read before that could stand. Gone before the first file was
      // read, no file was there at any look, and the project was one that installs nothing private (review of 2026-12-31, T2).
      if (this.startedThere) {
        // Every name is withheld until the whole project is read, so nothing need be said of the groups this walk listed: kept, one that
        // is not part of the project when it is back closed its ecosystem until a restart (T3).
        for (const [key, g] of this.knownGroups) if (g.unread) this.knownGroups.delete(key);
        throw new ProjectFolderAway();
      }
    }
    const before = this.projectRoot;
    this.putInPlace(next);
    // Only a folder that holds the last one: one below it has not read what is beside it.
    if (before !== null && projectRoot !== null && before !== projectRoot && isInside(before, projectRoot, path)) leaveNonRegistryRoot(before, this);
    this.initialized = true;
    // Read: out of FAILED (only an init that finishes gets here).
    this.failure = null;
    // In the same turn: no call is answered from a reading of two states.
    if ((overtaken || torn) && !this.refreshIfLockfilesChanged()) this.rebuildOrFail();
    return true;
  }

  /**
   * The dependency set, private names taken out of it (private-packages.ts): what no lookup may
   * send. They are kept in `privateDeps` so every answer says they were not checked.
   */
  private rebuildDependencySet(): void {
    const next = this.nextReading();
    runSteps(next.rebuildDependencySetSteps());
    this.putInPlace(next);
  }

  /**
   * What a reading finds, apart from this layer until all of it is there (putInPlace): it reads as this layer does where it
   * has set nothing itself, and what it sets is its own. A reading pauses, and wrote each part into the layer as it went:
   * a call in flight that asked about any name at a pause was answered from half of it, and kept an index made from that
   * half, which the set was then built from: a name that yarn.lock takes from a private host was sent from then on; one
   * that read a lockfile again at a pause had its newer set written over by the older (review of 2026-12-31, W1 to W5).
   */
  private nextReading(): LiveIntelligence {
    const next = Object.create(this) as LiveIntelligence;
    // The step a reading is at is the layer's own, whoever does the work: failClosed names it.
    Object.defineProperty(next, "initStep", { get: () => this.initStep, set: (step: InitStep) => (this.initStep = step) });
    return next;
  }

  /** Puts a finished reading in place, whole and in one turn, and drops what was answered from the one before. */
  private putInPlace(next: LiveIntelligence): void {
    // A walk that a call in flight found due meanwhile is due still.
    const walkDue = this.walkDue || next.walkDue;
    Object.assign(this, next, { walkDue });
    this.resolvedAt = new Date().toISOString();
    // The scan of the set before says nothing of this one: dropped here, by whatever builds a set. Each caller did it for
    // itself, and the walk of a running server did not: after a pull that added a folder, a package moved to a vulnerable
    // version was called clean (review of 2026-12-31, X1).
    this.generation++;
    this.lastVulnScan = null;
    this.warmup = null;
    this.warmupFailedAt = null;
  }

  /**
   * The steps that build the dependency set, pausing between its passes (pre-publish round 10, W11). Run on a nextReading,
   * never on the layer itself. No pause after the set is assembled: what this process remembers of names changes with it.
   */
  private *rebuildDependencySetSteps(): Steps<void> {
    this.initStep = "classifying private names";
    this.groupResults = withLockAbove(this.groupResults);
    this.lockPrivateIndexes = new WeakMap();
    this.publicNames = null;
    this.privateSet = null;
    this.privateShorts = null;
    this.npmLockPrivate = new Map();
    for (const r of this.groupResults) {
      if (mapEcosystem(r.group.language) !== "npm") continue;
      const found = yield* notingReads(r.group.dir, r.signatures, npmLockPrivateSourcesSteps(r.group.dir, this.privateRules.publicMirrors), "known");
      // A lockfile in a merge conflict is read by its sides too: an entry both sides write has the place of the last one in the whole text.
      const conflicted = (r.problems ?? []).some((p) => p.mergeConflict && isLockfileName(p.file));
      this.npmLockPrivate.set(r, conflicted ? [...found, ...withReadsNoted(r.group.dir, r.signatures, () => bothSides(() => npmLockPrivateSources(r.group.dir, this.privateRules.publicMirrors)), "known").answers.flat()] : found);
    }
    yield;
    // A private registry or index the manifest itself names (Cargo `registry =`, uv `index =`,
    // Poetry `source =`): private with no lockfile too (blind audit round 4).
    // npm: a dependency package.json (or the lockfile) takes from a path, git, a URL or a link is no
    // registry release, and its name may be the company's own: withheld from dependency_check,
    // upgrade_impact, the briefing and the pulse as Cargo `path`/`git` crates are, as local code, so
    // a registry copy of the same name elsewhere in the tree is still checked (review 2026-11-24).
    const npmNotRegistry = (r: GroupResolution): PrivateIndexEntry[] =>
      (r.notRegistry ?? []).map((d) => ({ name: d.name, version: null, registry: d.from, file: d.file, local: true as const, ...(d.at ? { at: d.at } : {}), ...(d.aliasKey ? { aliasKey: true as const } : {}), ...(d.unknownSource ? { unknownSource: true as const } : {}) }));
    // A lockfile says where a crate comes from: one whose workspace root was not read is then known.
    const lockSays = (r: GroupResolution, p: PrivateIndexEntry) => p.unknownSource === true && r.source?.kind === "lockfile" && r.audit.some((d) => d.version !== null && normName(d.ecosystem, d.name) === normName(d.ecosystem, p.name));
    const memberPass = this.memberPass;
    this.memberPass = null;
    // Each manifest in a merge conflict by its sides (conflict-sides.ts): the second reading shares nothing the first parsed.
    let ours = true;
    const manifests = yield* bothSidesSteps(() => {
      const roots: CargoRootsRead = new Map();
      const read: CargoManifestsRead = new Map();
      const uvRoots = uvRootsRead();
      const shared = ours ? memberPass : new Map();
      ours = false;
      return oneMemberPass(() => this.groupResults.map((r) => this.noted(r, () => manifestPrivateSources(r.group.dir, mapEcosystem(r.group.language), { within: r.group.scanRoot, roots, manifests: read, inputs: r.signatures, uvRoots }))), shared);
    });
    this.manifestPrivate = new Map(
      this.groupResults
        .map((r, i): [GroupResolution, PrivateIndexEntry[]] => [r, [...manifests.answers.flatMap((a) => a[i]).filter((p) => !lockSays(r, p)), ...npmNotRegistry(r), ...(mapEcosystem(r.group.language) === "npm" ? this.noted(r, () => unknownPackageJson(r.group.dir)) : [])]])
        .filter(([, list]) => list.length > 0),
    );
    // go.work modules (never sent: the workspace's copy is built) and Python local packages, with
    // where each is, read inside the project only.
    const local = yield* bothSidesSteps(() =>
      this.groupResults.map((r) => {
        const ecosystem = mapEcosystem(r.group.language);
        return ecosystem === "Go" ? this.noted(r, () => goWorkModules(r.group.dir, this.projectRoot ?? r.group.dir)) : ecosystem === "PyPI" ? this.noted(r, () => pythonLocalPackages(r.group.dir)) : [];
      }),
    );
    this.localPackages = new Map(this.groupResults.map((r, i) => [r, local.answers.flatMap((a) => a[i])] as const).filter(([, list]) => list.length > 0));
    this.manifestConflicts = [manifests.conflicts, local.conflicts];
    // (npm's manifests are read, and judged so, with their group: resolveGroupSteps.)
    const partly = notAllRead(manifests) ?? notAllRead(local);
    // A name this project takes from a path, git, a URL or its workspace is withheld when another
    // project is asked about it (a briefing for project B named it: privacy review 2026-11-24,
    // cross-lock3), while this project still declares it so: the list is replaced on every rebuild.
    // Alias keys stay inside this project (private-guard.ts nonRegistryElsewhere).
    const nonRegistryRoot = this.projectRoot ?? this.groupResults[0]?.group.dir ?? null;
    const nonRegistryEntries: Array<{ ecosystem: string; name: string; why: string; unreadFile?: string }> = [];
    if (nonRegistryRoot) {
      for (const [r, list] of [...this.manifestPrivate, ...this.localPackages]) {
        for (const p of list) {
          // A name whose source could not be determined (a catalog that could not be read) is withheld
          // in other projects too (check of round 2: it was left out and a briefing for B sent it).
          if (!p.name || p.unread || p.aliasKey) continue;
          nonRegistryEntries.push({
            ecosystem: mapEcosystem(r.group.language),
            name: p.name,
            // A catalog that could not be read is not a non-registry source: say what it is (final check).
            why: p.unknownSource ? `in ${nonRegistryRoot}, ${p.name} is ${p.registry}, so it was not looked up` : `${NOT_REGISTRY_MARK}: in ${nonRegistryRoot}, ${p.name} comes from ${p.registry}, so it was not looked up`,
          });
        }
      }
    }
    yield;
    // A registry, index or proxy that is not public and is consulted for any name: every name the
    // group knows, ranged and unpinned ones included, so no tool sends one (R7, 2). A requirements
    // `--index-url` / extra index / find-links and a lockfile that installs everything from one
    // private host are the same kind of reason (pre-publish round 10, W4).
    this.wideNames = new Map();
    this.heardNames = new Map();
    this.registryWide = new Map();
    this.groupWide = new Map();
    this.groupUnread = new Map();
    this.unreadReasons = new Map();
    // The reasons, as requirementsWideReason words them for the group and for each pin, that name an
    // index nobody read: the answers say what has it read, never a mirror to declare (indexNotRead).
    this.indexNotReadReasons = new Set();
    for (const r of this.groupResults) {
      for (const w of [...(r.registryWide ?? []), ...(r.privateIndex ?? []).flatMap((p) => (p.wide ? [{ file: p.file, setting: p.wide, registry: p.registry, indexUnknown: p.indexUnknown }] : []))]) {
        if (w.indexUnknown || indexNotReadLabel(w.registry)) this.indexNotReadReasons.add(requirementsWideReason(w.file, w.setting, w.registry, w.indexUnknown));
      }
    }
    for (const r of this.groupResults) {
      const ecosystem = mapEcosystem(r.group.language);
      const forNewFound = this.groupRegistryReason(r, false);
      const forNew = forNewFound?.why;
      if (forNew && !this.registryWide.has(ecosystem)) this.registryWide.set(ecosystem, forNew);
      // More was read for the group than is watched: a name it does not install may be one a file names by now.
      const notKnown = r.unwatched ?? (ecosystem === "npm" ? null : partly);
      if (notKnown && !this.registryWide.has(ecosystem)) this.registryWide.set(ecosystem, unreadRuleReason(r.group.dir, notKnown, ecosystem));
      if (forNewFound?.unreadFile) this.unreadReasons.set(forNewFound.why, forNewFound.unreadFile);
      const found = this.groupRegistryReason(r, Boolean(r.indexRecorded));
      if (!found) continue;
      const why = found.why;
      this.groupWide.set(r, why);
      if (found.unreadFile) {
        this.groupUnread.set(r, found.unreadFile);
        this.unreadReasons.set(why, found.unreadFile);
      }
      const names = [
        ...r.group.deps,
        ...r.group.devDeps,
        ...r.resolved.map((d) => d.name),
        ...r.audit.map((d) => d.name),
        ...(r.unpinned ?? []).flatMap((u) => u.names),
        ...(r.uncheckable ?? []).map((u) => u.name),
      ];
      for (const name of names) {
        const k = `${ecosystem}\0${normName(ecosystem, name)}`;
        if (!this.wideNames.has(k)) this.wideNames.set(k, why);
      }
      yield;
    }
    const key = (dep: { ecosystem: string; name: string; version: string | null }) => `${dep.ecosystem}\0${dep.name}\0${dep.version ?? ""}`;
    const privateWhy = new Map<string, { why: string; kind: PrivateKind; unreadable_file?: string; wideOnly?: true }>();
    // The names a group's own lockfile installs from a private host: this project found them private itself (below).
    const fromOwnLockfile = new Set<string>();
    const isPublic = (r: GroupResolution, dep: ResolvedDependency) => {
      const found = this.privateReasonIn(r, dep.ecosystem, dep.name, dep.version);
      // A name private only by a registry-wide setting and private by name in another group: the name decides.
      if (found && (!privateWhy.has(key(dep)) || (privateWhy.get(key(dep))?.wideOnly && !found.wideOnly))) privateWhy.set(key(dep), found);
      if (found && r.source?.kind === "lockfile" && this.lockPrivateIndex(r, dep.ecosystem).has(normName(dep.ecosystem, dep.name))) fromOwnLockfile.add(`${dep.ecosystem}\0${dep.name}`);
      return !found;
    };
    const resolvedOpen: ResolvedDependency[] = [];
    for (const r of this.groupResults) for (const dep of r.resolved) if (isPublic(r, dep)) resolvedOpen.push(dep);
    this.initStep = "building the dependency set";
    this.resolvedDeps = yield* dedupeDependenciesSteps(resolvedOpen);
    this.initStep = "classifying private names";
    // Every copy the lockfiles hold, in their order, split as it is checked: no wrapper object per
    // copy and no filtered copies of the list (150,000 of each for a 150,000-entry lockfile), with a
    // pause every STEP_MASK + 1 copies (pre-publish round 10, W11).
    const auditOpen: ResolvedDependency[] = [];
    const auditPrivate: ResolvedDependency[] = [];
    // The project's own packages are not dependencies: neither checked nor unchecked, never sent.
    this.ownPackages = new Set();
    let step = 0;
    for (const r of this.groupResults) {
      for (const entry of this.lockPrivateOf(r)) {
        if (entry.local && entry.at !== undefined && this.insideProject(r, entry.at)) this.ownPackages.add(`${mapEcosystem(r.group.language)}\0${normName(mapEcosystem(r.group.language), entry.name)}`);
      }
      for (const dep of r.audit) {
        if ((++step & STEP_MASK) === 0) yield;
        if (isPublic(r, dep)) auditOpen.push(dep);
        else if (!this.ownPackageIn(r, dep)) auditPrivate.push(dep);
      }
    }
    this.initStep = "building the dependency set";
    this.auditDeps = yield* dedupeDependenciesSteps(auditOpen);
    this.privateAudit = yield* dedupeDependenciesSteps(auditPrivate);
    this.initStep = "classifying private names";
    this.privateDeps = this.privateAudit.map((dep) => ({
      ecosystem: dep.ecosystem,
      name: dep.name,
      version: dep.version,
      why: privateWhy.get(key(dep))?.why ?? "private",
      kind: privateWhy.get(key(dep))?.kind ?? "name",
      ...(privateWhy.get(key(dep))?.unreadable_file ? { unreadable_file: privateWhy.get(key(dep))!.unreadable_file } : {}),
    }));
    // Private for the rest of the process, for every project (private-guard.ts, blind audit round 5, 4).
    // A private-registry name is private for the rest of the process; a name the lockfile installs from
    // a path, git or a URL joins this project's non-registry list instead (replaced on every rebuild).
    for (const p of this.privateDeps) {
      const unreadPipfile = this.privateRules.unreadPipfileIn(p.why);
      // In other projects too while this one's file does not read, as for a lockfile that was not read (below).
      if (unreadPipfile) nonRegistryEntries.push({ ecosystem: p.ecosystem, name: p.name, why: p.why, ...(unreadPipfile.gone ? {} : { unreadFile: unreadPipfile.file }) });
      else if (p.why.includes(NOT_REGISTRY_MARK)) nonRegistryEntries.push({ ecosystem: p.ecosystem, name: p.name, why: `${NOT_REGISTRY_MARK}: in ${nonRegistryRoot}, ${p.name}: ${p.why}` });
      // With this project's root when its own lockfile showed the private host: its lockfile gone and its manifest still
      // naming the package, the name is no public package of it (rememberedPrivate; privacy round 9, found by the oracle).
      // Not one private only because this project's registry serves any name (its pip index, its npm registry=) or
      // because the rules could not be read (a failure is such a reason, for every name of its ecosystems): that
      // registry is never applied to another project's request, and remembered, the name stayed withheld everywhere
      // after the setting was removed or read again (a second project's `requests` after its pip index went: round 9,
      // the oracle on Linux; `ms` after the rules read again: review 17, F3).
      else if (!privateWhy.get(key(p))?.wideOnly) rememberPrivateName(p.ecosystem, p.name, p.why, fromOwnLockfile.has(`${p.ecosystem}\0${p.name}`) ? this.projectRoot : null);
    }
    // One the project installs from the public registry by now is its own finding no longer.
    if (this.projectRoot) foundPublicAgain(this.projectRoot, (ecosystem, name) => this.installsPubliclyNow(ecosystem, name));
    // A name withheld because a lockfile beside it could not be read is withheld in other projects
    // too, with the same file named (check of round 2).
    for (const [k, why] of this.wideNames) {
      const file = this.unreadReasons.get(why);
      const [ecosystem, name] = k.split("\0");
      if (file && name) nonRegistryEntries.push({ ecosystem, name, why, unreadFile: file });
    }
    pushAll(nonRegistryEntries, this.noteHeard());
    if (nonRegistryRoot) setNonRegistryNames(nonRegistryRoot, nonRegistryEntries);
  }

  /** heardPrivate and heardCrates of every folder that has such a file, kept for the names asked about. */
  private noteHeard(): ReturnType<LiveIntelligence["heardPrivate"]> {
    const folders = [...this.groupResults.flatMap((r) => (r.heard ? [{ dir: r.group.dir, heard: r.heard }] : [])), ...(this.unlockedSources?.heard ?? [])];
    const entries = [...folders.flatMap(({ dir, heard }) => this.heardPrivate(dir, heard)), ...this.groupResults.flatMap((r) => this.heardCrates(r))];
    this.heardNames = new Map();
    for (const e of entries) {
      const k = `${e.ecosystem}\0${normName(e.ecosystem, e.name)}`;
      if (!this.heardNames.has(k)) this.heardNames.set(k, e.why);
    }
    return entries;
  }

  /**
   * The names a folder with a file that is not read takes from a source that is not public, as far as its files say
   * (HeardNames): each entry of its own, and every name where a source serves any. Withheld whoever else installs them.
   */
  private heardPrivate(dir: string, heard: HeardNames): Array<{ ecosystem: string; name: string; why: string; unreadFile: string }> {
    const mirrors = this.privateRules.publicMirrors;
    const every = heard.past ? this.groupResults.filter((r) => mapEcosystem(r.group.language) === "PyPI").flatMap((r) => [...r.group.deps, ...r.group.devDeps, ...r.audit.map((d) => d.name)]) : [];
    const wide = heard.past || heard.wide.some((w) => !onDeclaredMirror(w, mirrors)) || this.privateRules.ecosystemWide("PyPI", dir, false) !== null;
    const names = [...heard.entries.filter((p) => p.name !== "" && !onDeclaredMirror(p, mirrors)).map((p) => p.name), ...(wide ? [...heard.names, ...every] : [])];
    const why = `${unreadRuleReason(heard.file, heard.reason, "PyPI")}; ${heard.remedy}, then ask again`;
    this.unreadReasons.set(why, heard.file);
    return names.map((name) => ({ ecosystem: "PyPI", name, why, unreadFile: heard.file }));
  }

  /**
   * The same for crates: the names a Cargo.toml that is not read (a conflict mark left in it, NULs) shows, each judged as the
   * names of a whole one are. Its group has none (one repaired meanwhile gives them again: withDeclaredNames), so nobody
   * judged them, and a private crate that the Cargo.lock of the workspace lists under crates.io, as cargo writes a replaced
   * source, was sent. 6.7.2 read past the damage. By one reader and one judge with a whole file: written for a registry
   * beside it alone, the first form of this left out a crate taken by its `path` (reviews of 2027-01-02).
   */
  private heardCrates(r: GroupResolution): Array<{ ecosystem: string; name: string; why: string; unreadFile: string }> {
    if (mapEcosystem(r.group.language) !== "crates.io") return [];
    const file = path.join(r.group.dir, "Cargo.toml");
    try {
      readManifestText(file);
      return [];
    } catch (error) {
      const why = `${unreadRuleReason(file, (error as Error).message.replace(`${file} `, ""), "crates.io")}; ${unreadRemedy(error, "Cargo.toml", "make the file readable for this server")}, then ask again`;
      // (That the file is not read is no reason here to withhold a name: a setting that serves any crate is.)
      const wide = this.privateRules.ecosystemWide("crates.io", r.group.dir, false) !== null;
      const isPrivate = (name: string) => {
        const found = this.privateReasonIn(r, "crates.io", name, null);
        return found !== null && (wide || !found.wideOnly);
      };
      const names = cargoNamesShown(shownText(file, true)).filter(isPrivate);
      if (names.length > 0) this.unreadReasons.set(why, file);
      return names.map((name) => ({ ecosystem: "crates.io", name, why, unreadFile: file }));
    }
  }

  /**
   * Take out of the dependency set every copy the request guard would refuse (a name another
   * project's scan found private, a spelling the per-group rules did not read), each with why, so a
   * scan never hands the guard a batch it refuses. A refused batch failed whole: every public
   * dependency came back NOT CHECKED and the summary said "OSV.dev unreachable" (blind audit round 5, 2).
   */
  private takeOutRefused(): void {
    // The server's layer judges this layer's requests too (serverWhy), when this is not that layer: its answers are part
    // of the state a kept "nothing refused" stands for. A scan made for another project skipped this whole check, kept
    // the bare name of the server's private scope, and the guard then refused the batch (review 14, F4).
    const server = serverAnswersToken(this);
    // Nothing anywhere can make a name private: no rule, no private or non-registry entry in this
    // project's files (a git dependency set aside as not checkable is one, and is in no privateDeps:
    // audit 2026-12-08, finding 3), nothing remembered, nothing another project takes from elsewhere,
    // no server's layer beside this one.
    if (
      server === null &&
      this.privateRules.empty &&
      this.privateDeps.length === 0 &&
      rememberedPrivateCount() === 0 &&
      nonRegistryProjectCount() === 0 &&
      this.wideNames.size === 0 &&
      (this.unlockedSources?.index.size ?? 0) === 0 &&
      (this.unlockedSources?.unread.size ?? 0) === 0 &&
      this.groupResults.every((r) => this.lockPrivateOf(r).length === 0)
    ) {
      return;
    }
    // Asked as this project's own request, the guard reads this layer and the names remembered for
    // the process, nothing else: the very state privateMatch's answers are kept for (keptMatches,
    // whose holder is replaced whenever any of it changes). Where nothing was refused in that state,
    // nothing is refused in it now. Asked again of every dependency on every call, a scan of 30,000
    // dependencies under any rule at all (a server started by `pnpm run` has pnpm's own @jsr scope)
    // took 106 ms where 6.7.2 took 48 (review 9, F2).
    const state = this.keptMatches();
    if (this.nothingRefusedIn?.state === state && this.nothingRefusedIn.server === server) return;
    const refused = new Map<string, string>();
    // Remembered for the process: what this layer's own rules found private. Not a name the guard refused through the
    // server's layer (it judges it live: remembered, it stayed withheld after the server's rule was gone; round 9, found
    // by the oracle). (A name of an ecosystem whose rules cannot be read is not here: the set took it out already.)
    const ownFinding = new Set<string>();
    const key = (d: { ecosystem: string; name: string }) => `${d.ecosystem}\0${d.name}`;
    this.runInContext(() => {
      for (const d of this.auditDeps) {
        if (refused.has(key(d))) continue;
        // This layer's own reading, then the guard's (the very question it asks of the request), so the two cannot disagree.
        const mine = this.privateReason(d.ecosystem, d.name);
        const why = mine ?? guardRefusalReason(d.ecosystem, d.name);
        if (why) refused.set(key(d), why);
        if (mine) ownFinding.add(key(d));
      }
    });
    if (refused.size === 0) {
      this.nothingRefusedIn = { state, server };
      return;
    }
    const out = this.auditDeps.filter((d) => refused.has(key(d)));
    this.auditDeps = this.auditDeps.filter((d) => !refused.has(key(d)));
    this.resolvedDeps = this.resolvedDeps.filter((d) => !refused.has(key(d)));
    this.privateAudit = dedupeDependencies([...this.privateAudit, ...out]);
    this.privateDeps = [...this.privateDeps, ...out.map((d) => ({ ecosystem: d.ecosystem, name: d.name, version: d.version, why: refused.get(key(d)) ?? "private", kind: "name" as const }))];
    for (const d of out) if (ownFinding.has(key(d))) rememberPrivateName(d.ecosystem, d.name, refused.get(key(d)) ?? "private");
    this.publicNames = null;
    this.privateSet = null;
    this.privateShorts = null;
  }

  /**
   * The state in which takeOutRefused last found nothing to take out: this layer's (keptMatches' holder, by identity)
   * and the server's layer's (serverAnswersToken; null when none judges this layer).
   */
  private nothingRefusedIn: { state: KeptMatches; server: object | null } | null = null;

  /** Whether `dir` is inside the scanned project (the group's own directory when no project is set). */
  private insideProject(r: GroupResolution, dir: string): boolean {
    return insideDir(this.projectRoot ?? r.group.dir, dir);
  }

  /**
   * Whether a dependency of this group is the project's own package: every entry for its name is
   * local code and one of them is inside the project (a Cargo workspace crate or `path =` crate, a
   * go.work module, a uv workspace member or local package). The copy must be that local one: a
   * versioned copy (a registry release of the same name) is a dependency, except for a go.work
   * module, which the go command builds from the workspace whatever version is required. Local code
   * outside the project, git and private-registry packages stay private dependencies.
   */
  private ownPackageIn(r: GroupResolution, dep: ResolvedDependency): boolean {
    const entries = this.lockPrivateIndex(r, dep.ecosystem).get(normName(dep.ecosystem, dep.name)) ?? [];
    if (entries.length === 0 || !entries.every((p) => p.local)) return false;
    if (dep.version !== null && !entries.some((p) => p.workspace)) return false;
    return entries.some((p) => p.at !== undefined && this.insideProject(r, p.at));
  }

  /** The names a group's lockfile holds at a version, as their registries compare names: read once for a resolution. */
  private lockedNamesOf(r: GroupResolution): ReadonlySet<string> {
    let names = this.lockedNames.get(r);
    if (!names) this.lockedNames.set(r, (names = new Set(r.audit.filter((dep) => dep.version !== null).map((dep) => normName(dep.ecosystem, dep.name)))));
    return names;
  }
  private readonly lockedNames = new WeakMap<GroupResolution, ReadonlySet<string>>();

  /**
   * Why a dependency of this group is private, and the kind of reason, or null: its lockfile's
   * source, then a source that serves any name, then the name rules.
   */
  private privateReasonIn(r: GroupResolution, ecosystem: string, name: string, version: string | null): { why: string; kind: PrivateKind; unreadable_file?: string; wideOnly?: true } | null {
    const fromLock = this.lockPrivateIndex(r, ecosystem)
      .get(normName(ecosystem, name))
      // A local entry a manifest names (no version) says nothing about a registry copy a lockfile
      // installs; a go.work module does: the workspace's copy is built whatever version is required.
      // Passed over ONLY where the lockfile holds a copy of that name: a dependency just added by its `path`, which the
      // lockfile does not hold yet because the package manager has not run since, is local code and nothing else.
      // Passed over there too, its name counted as one this project installs from the registry, and dependency_health
      // and upgrade_planner asked the registry about it with nobody naming it (sixth pass of the first review of the
      // fixes, K4, 2026-12-29; in 6.7.2 too; Cargo `path` crates and uv `path` sources).
      ?.find((p) => (p.version === null || version === null || p.version === version) && !(p.local && p.version === null && !p.workspace && r.source?.kind === "lockfile" && this.lockedNamesOf(r).has(normName(ecosystem, name))));
    // A registry, index or proxy that is not public and serves any name: pip's configured index or
    // an extra one (for what a requirements file installs), uv's, Poetry's, npm's default registry,
    // GOPROXY, a Cargo source replacement (PrivatePackageRules.ecosystemWide), a requirements option,
    // a lockfile that installs everything from one private host (groupRegistryReason).
    // Where the lock records each package's index, that says nothing of a name it does not hold: a dependency just added to
    // pyproject.toml is judged as any new name is (fifth review of the readers, V1, 2026-12-29; in 6.7.2 too).
    const wide = mapEcosystem(r.group.language) === ecosystem ? (this.groupWide.get(r) ?? (r.indexRecorded && version === null && !this.lockedNamesOf(r).has(normName(ecosystem, name)) ? (this.groupRegistryReason(r, false)?.why ?? null) : null)) : null;
    if (fromLock?.wide) return { why: requirementsWideReason(fromLock.file, fromLock.wide, fromLock.registry, fromLock.indexUnknown), kind: "registry" };
    // One whose source is not known is so by the files as they are: remembered for the process, a public crate written in a member
    // before the root defined it stayed withheld after the root did (review of 2026-12-31, B4; 6.7.2 checked it).
    if (fromLock) return { why: lockEntryReason(fromLock), kind: wide && !fromLock.local ? "registry" : "name", ...(fromLock.unknownSource ? { wideOnly: true as const } : {}) };
    if (wide) {
      const unread = this.groupUnread.get(r);
      return unread ? { why: wide, kind: "registry", unreadable_file: unread, wideOnly: true } : { why: wide, kind: "registry", wideOnly: true };
    }
    const byName = this.privateRules.reasonFor(ecosystem, name);
    if (!byName) return null;
    // By the text of a Pipfile that was not read: withheld with the file named, and not remembered past it.
    const unread = this.privateRules.unreadPipfileIn(byName);
    return unread ? { why: byName, kind: "registry", ...(unread.gone ? {} : { unreadable_file: unread.file }), wideOnly: true } : { why: byName, kind: "name" };
  }

  /**
   * Why the package manager of this group would fetch ANY name of its ecosystem from a source that
   * is not public, or null: its configuration (PrivatePackageRules.ecosystemWide; `indexRecorded`
   * as there), a requirements `--index-url` / extra index / find-links location, or a lockfile that
   * installs every package from one private host that no name rule explains. A reason of this kind
   * makes a name not installed yet private; a scope, GOPRIVATE or a per-package index does not
   * (a project whose only npm packages are `@acme/*` checked no new name at all: pre-publish round 10, W4).
   */
  private groupRegistryReason(r: GroupResolution, indexRecorded: boolean): { why: string; unreadFile?: string } | null {
    const config = this.privateRules.ecosystemWide(mapEcosystem(r.group.language), r.group.dir, indexRecorded);
    if (config) return { why: config };
    return this.groupFilesWide(r, indexRecorded);
  }

  /**
   * groupRegistryReason from the group's own files only (a requirements option, a lockfile all from one private host), not
   * from a settings file the rules read: those are held by the rules while missing (awayGroups keeps only this; kept with
   * the user's pip index, it stayed withheld after that index was removed while the group was away: round 9, the oracle).
   */
  private groupFilesWide(r: GroupResolution, indexRecorded = false): { why: string; unreadFile?: string; from?: string } | null {
    const ecosystem = mapEcosystem(r.group.language);
    const mirrors = this.privateRules.publicMirrors;
    // An option that speaks only for a package whose index no lockfile records (unrecordedOnly) says nothing where every one is recorded.
    const option = (r.registryWide ?? []).find((w) => !onDeclaredMirror(w, mirrors) && !(w.unrecordedOnly && indexRecorded));
    if (option) return { why: requirementsWideReason(option.file, option.setting, option.registry, option.indexUnknown), from: option.file };
    // A manifest that could not be read matters when no lockfile records where each package comes from.
    const unreadManifest = r.source?.kind === "lockfile" ? [] : (this.manifestPrivate.get(r) ?? []).filter((p) => p.unread !== undefined);
    // A go.work that could not be read: which modules the workspace builds is not known.
    const unreadLocal = (this.localPackages.get(r) ?? []).filter((p) => p.unread !== undefined);
    const fromLockfile = [...(r.privateIndex ?? []), ...(this.npmLockPrivate.get(r) ?? []), ...unreadManifest, ...unreadLocal].filter((p) => mirrors.size === 0 || !onDeclaredMirror(p, mirrors));
    if (fromLockfile.length === 0) return null;
    const pinned = new Set((this.manifestPrivate.get(r) ?? []).map((p) => normName(ecosystem, p.name)));
    const why = lockfileRegistryWide(
      ecosystem,
      fromLockfile,
      r.audit.filter((d) => d.ecosystem === ecosystem).map((d) => d.name),
      (n) => pinned.has(normName(ecosystem, n)) || this.privateRules.reasonFor(ecosystem, n) !== null,
    );
    // lockfileRegistryWide gives a file that could not be read as the reason before any other; one
    // whose text names a source that is not public makes the names private, not merely unread.
    const unread = fromLockfile.find((p) => p.unread !== undefined);
    const seen = fromLockfile.some((p) => p.privateSeen);
    return why === null ? null : unread && !seen ? { why, unreadFile: entryFile(unread), from: fromLockfile[0].file } : { why, from: fromLockfile[0].file };
  }

  /**
   * Why a package name is private for this project, or null: the name rules (a scope mapped to a
   * private registry, GOPRIVATE, FOURDA_PRIVATE_PACKAGES), then any lockfile that installs it
   * from a private registry or index. dependency_check asks this before any lookup.
   */
  privateReason(ecosystem: string, name: string): string | null {
    // FAILED: every name of every ecosystem, with why (init-failure.ts; review 9, F1). Past the watch bound the same.
    if (this.failure) return this.failure.reason;
    return this.closedReason() ?? this.privateMatch(ecosystem, name)?.why ?? null;
  }

  /**
   * Why every name is withheld because the project has more folders than the layer watches, or null: as while it cannot
   * be read (initFailure), for every project's request but a package that project itself installs publicly (serverWhy).
   */
  closedReason(): string | null {
    return this.privateRules.closedReason();
  }

  /** privateReason with no ecosystem said: privateMatch tries every ecosystem whichever it is asked first (PrivateNameSource.privateAnywhere). */
  privateAnywhere(name: string): string | null {
    if (this.failure) return this.failure.reason;
    return this.closedReason() ?? this.privateMatch("npm", name)?.why ?? null;
  }

  /**
   * privateReason, with the ecosystem whose rule or lockfile makes the name private (the briefing
   * reported a PyPI-private name as `npm`: blind audit round 5, 5).
   */
  privateMatch(ecosystem: string, name: string): { ecosystem: string; why: string } | null {
    const kept = this.keptMatches();
    const key = `${ecosystem}\0${name}`;
    const hit = kept.matches.get(key);
    if (hit !== undefined) return hit;
    const match = this.privateMatchNow(ecosystem, name);
    if (kept.matches.size < MATCHES_KEPT && name.length <= 512 && kept.chars + key.length <= MATCHES_KEPT_CHARS) {
      kept.matches.set(key, match);
      kept.chars += key.length;
    }
    return match;
  }

  /**
   * Every reason this project's own reading has for the name, under every ecosystem, each with the ecosystem it holds
   * the name private in (PrivateNameSource.privateMatches): its rules and lockfiles for every form of the name, the bare
   * name of a private scope, the short name of a private package. Not the names remembered for the process, nor what
   * other projects take from elsewhere: the guard reads those itself. Nor the scan's private set (privateSetReason): a
   * name it adds by a registry-wide reason is remembered for the process, which the guard judges by the same rule, and
   * one taken from git, a path or a URL is read here exactly (review 15: M15-04 could change no answer). The server's
   * layer, read state (serverWhy).
   */
  privateMatches(ecosystem: string, name: string): Array<{ ecosystem: string; why: string }> {
    const forms = nameForms(name);
    const out: Array<{ ecosystem: string; why: string }> = [];
    for (const eco of [ecosystem, ...ALL_PRIVATE_ECOSYSTEMS.filter((e) => e !== ecosystem)]) {
      for (const form of forms) {
        const why = this.privateReasonExact(eco, form);
        if (why) out.push({ ecosystem: eco, why });
      }
    }
    const scope = this.privateScopeFragment(forms);
    if (scope) out.push({ ecosystem: "npm", why: scope });
    const short = this.privateShortName(forms);
    if (short) out.push(short);
    return out;
  }

  /** The holder of this layer's kept answers: replaced whenever anything they were read from is (PrivateNameSource.answersToken). */
  answersToken(): object {
    return this.keptMatches();
  }

  /** How many of privateMatch's answers are kept now, and the characters of their names (tests assert the bounds). */
  privateMatchesKept(): { answers: number; chars: number } {
    const kept = this.keptMatches();
    return { answers: kept.matches.size, chars: kept.chars };
  }

  /**
   * privateMatch's answers for the state they were made in. A scan asks about every dependency on
   * every call, twice (its own reading, then the guard's, which asks this layer again), and each
   * answer reads every form of the name under every ecosystem: with any private rule at all,
   * 30,000 dependencies cost 0.6 s a call, where the call took 20 ms before (measured on Linux
   * under `pnpm run`, 2026-12-21: pnpm gives every script its own `@jsr` scope registry, so every
   * server it starts has a rule). The answers are dropped whenever anything they were read from is
   * replaced or grows: the rules, the dependency set, the resolution, the names withheld
   * registry-wide, and (guardEpoch) every name remembered private or taken from a non-registry
   * source by any project in this process. A name is never called public on an answer made before
   * such a change.
   */
  private keptMatches(): KeptMatches {
    // The resolution by its generation and the time it was built, not by the array that holds it:
    // refreshIfLockfilesChanged maps that array afresh at the top of every call, changed or not.
    const state: unknown[] = [
      this.privateRules,
      this.generation,
      this.resolvedAt,
      this.initialized,
      this.projectRoot,
      this.unlockedSources,
      this.auditDeps,
      this.resolvedDeps,
      this.privateAudit,
      this.privateDeps,
      this.wideNames,
      this.wideNames.size,
      this.heardNames,
      this.leftOut,
      this.unreadReasons,
      this.unreadReasons.size,
      this.indexNotReadReasons,
      this.indexNotReadReasons.size,
      guardEpoch(),
    ];
    const held = this.matchesKept;
    if (held && held.state.length === state.length && held.state.every((v, i) => v === state[i])) return held;
    this.matchesKept = { state, matches: new Map(), chars: 0 };
    return this.matchesKept;
  }

  private matchesKept: KeptMatches | null = null;

  private privateMatchNow(ecosystem: string, name: string): { ecosystem: string; why: string } | null {
    // Any form of the name a registry could read as it (`npm:x`, `x@1.0.0`, `x[extra]`, a URL...),
    // under any ecosystem: the name is the secret, whichever registry it would be sent to.
    // `{npm, omega-internal-risk}` (private on PyPI) and `{PyPI, acme-crypto-core}` (a private
    // crate) reached OSV.dev and the registries (blind audit round 3, should-fix 2).
    const forms = nameForms(name);
    // One exception: a name this project takes from git, a path or a URL in ONE ecosystem is not that
    // ecosystem's registry package, and says nothing about the package of the same name this project
    // installs from the public registry of ANOTHER ecosystem. A git "minimist" in uv.lock made npm's
    // minimist private too, the scan's own filter did not see it, and the guard refused the whole
    // OSV.dev batch (audit 2026-12-08, finding 3). A name a private registry serves stays withheld
    // under every ecosystem: there the name itself is the secret.
    // Judged for the one form whose reason matched, never for the name as a whole: `minimist zqgitsecret`
    // is several forms, and the public one must not lift the withholding of the other.
    // Nor does a name in the text of a Pipfile that was not read say anything of an npm package or a crate this project
    // installs from its public registry: `url` stands in every Pipfile.
    const notThisPackage = (eco: string, form: string, why: string) =>
      eco !== ecosystem && (why.includes(NOT_REGISTRY_MARK) || this.privateRules.unreadPipfileIn(why) !== null) && this.installsPublicly(ecosystem, form);
    for (const eco of [ecosystem, ...ALL_PRIVATE_ECOSYSTEMS.filter((e) => e !== ecosystem)]) {
      for (const form of forms) {
        const why = this.privateReasonExact(eco, form) ?? this.privateSetReason(eco, form);
        if (why && !notThisPackage(eco, form, why)) return { ecosystem: eco, why };
      }
    }
    const scope = this.privateScopeFragment(forms);
    if (scope) return { ecosystem: "npm", why: scope };
    const short = this.privateShortName(forms);
    if (short) return short;
    // Found private by any scan in this process, for any project (blind audit round 5, 4).
    const remembered = rememberedPrivate(name, (eco, n) => this.installsPublicly(eco, n), this.projectRoot);
    if (remembered) return remembered;
    return nonRegistryElsewhere(name, this.projectRoot, (eco, n, why) => this.declaresFromRegistry(eco, n) || notThisPackage(eco, n, why));
  }

  /**
   * A bare private scope used as a package name: `zqxacme` when `.npmrc` maps `@zqxacme` to a
   * private registry. It names the private organisation as surely as `@zqxacme/vault-core` does,
   * and went to OSV.dev and registry.npmjs.org (blind audit round 5, 1). Only the exact scope name:
   * suffixes and other fragments (`omega-internal` of `zqx-omega-internal`) are ordinary public
   * names (`internal`, `core`, `utils`), and refusing them would block public packages. A project
   * that installs the bare name from the public registry still asks about it.
   */
  private privateScopeFragment(forms: string[]): string | null {
    for (const form of forms) {
      if (form.includes("/")) continue;
      const bare = form.replace(/^@/, "").toLowerCase();
      if (!bare) continue;
      const file = this.privateRules.privateScopeFile(`@${bare}`);
      if (file && !this.installsPublicly("npm", bare)) return `the bare name of the private scope @${bare} (mapped to a private registry in ${file})`;
    }
    return null;
  }

  /**
   * The short name of one of this project's private packages, in any form of the name
   * (privateShortIndex): `zqsecretlib` for the private `@zqvault/zqsecretlib`, under any ecosystem.
   * A form the project installs from a public registry is that public package.
   */
  private privateShortName(forms: string[]): { ecosystem: string; why: string } | null {
    if (this.privateDeps.length === 0) return null;
    this.privateShorts ??= privateShortIndex(this.privateDeps, this.auditDeps);
    for (const form of forms) {
      if (/\s/.test(form) || ALL_PRIVATE_ECOSYSTEMS.some((eco) => this.installsPublicly(eco, form))) continue;
      const hit = this.privateShorts.get(shortKey(form));
      if (hit) return { ecosystem: hit.ecosystem, why: `the short name of the private package ${hit.name} (${hit.why})` };
    }
    return null;
  }

  /**
   * Whether this project declares `name` (normalised for `ecosystem`) as a registry dependency: installed
   * from the public registry, a direct row (a declared range with no lockfile included), or an
   * unpinned requirement.
   */
  declaresFromRegistry(ecosystem: string, name: string): boolean {
    if (this.installsPublicly(ecosystem, name)) return true;
    const n = normName(ecosystem, name);
    if (this.resolvedDeps.some((d) => d.ecosystem === ecosystem && normName(ecosystem, d.name) === n)) return true;
    return this.groupResults.some((r) => mapEcosystem(r.group.language) === ecosystem && (r.unpinned ?? []).some((u) => u.names.some((x) => normName(ecosystem, x) === n)));
  }

  /**
   * Whether the project as it was just read installs `name` from the public registry, for a name one of its lockfiles had
   * shown to come from a private host (foundPublicAgain). The set just built says so: it holds the name as public and has no
   * private copy of it. Asked by a rule of its own, an alias, a workspace member or a `path` entry of the same name beside
   * the registry copy kept the package NOT CHECKED until a restart (review of 2026-12-31, V1; 6.7.2 checks it). And a
   * lockfile or a requirements file holds it: where nothing but a manifest names it, its lockfile deleted, a private
   * dependency was sent (privacy round 9). What names no host (pnpm's lockfile, npm's without `resolved`, a pin) is taken
   * for the public registry, as everywhere else and in 6.7.2: also while the lockfile that named the private host is half
   * written, for a name only that lockfile holds.
   */
  private installsPubliclyNow(ecosystem: string, name: string): boolean {
    if (!this.installsPublicly(ecosystem, name) || this.privateSetReason(ecosystem, name) !== null) return false;
    return this.groupResults.some(
      (r) => mapEcosystem(r.group.language) === ecosystem && this.lockedNamesOf(r).has(name) && (r.source?.kind === "lockfile" || r.sources.some((s) => s.kind === "manifest" && /\.(?:txt|in)$/i.test(s.path))),
    );
  }

  /** Whether this project installs `name` (normalised for `ecosystem`) from the public registry. */
  installsPublicly(ecosystem: string, name: string): boolean {
    this.publicNames ??= new Set(this.auditDeps.map((d) => `${d.ecosystem}\0${normName(d.ecosystem, d.name)}`));
    return this.publicNames.has(`${ecosystem}\0${normName(ecosystem, name)}`);
  }

  /**
   * Why the scan's own private set holds this name, or null. That set applies every rule, PIP_INDEX_URL
   * and pip's config file included; privateReasonExact did not read those, so dependency_check,
   * upgrade_impact and the briefing sent a pin the scan had just called private (blind audit round 3, B1).
   */
  private privateSetReason(ecosystem: string, name: string): string | null {
    this.privateSet ??= new Map(this.privateDeps.map((p) => [`${p.ecosystem}\0${normName(p.ecosystem, p.name)}`, p.why]));
    return this.privateSet.get(`${ecosystem}\0${normName(ecosystem, name)}`) ?? null;
  }

  /**
   * privateReasonExactOne, and for Go every module path the name is a package of. A package path
   * under a private module is that module's code: under a private GOPROXY with
   * `github.com/acme/core` installed, `github.com/acme/core/sub/pkg` went to proxy.golang.org and
   * OSV.dev (R8, B5). The longest module path wins, as in go: a nearer module this project installs
   * from the public proxy makes the path public.
   */
  private privateReasonExact(ecosystem: string, name: string): string | null {
    const own = this.privateReasonExactOne(ecosystem, name);
    if (own || ecosystem !== "Go" || this.installsPublicly("Go", name)) return own;
    const segments = name.split("/");
    for (let k = segments.length - 1; k >= 1; k--) {
      const prefix = segments.slice(0, k).join("/");
      if (this.installsPublicly("Go", prefix)) return null;
      const why = this.privateReasonExactOne("Go", prefix) ?? this.privateSetReason("Go", prefix);
      if (why) return `a package of the private module ${prefix} (${why})`;
    }
    return null;
  }

  /**
   * privateReason, and for a lookup that names its ecosystem (dependency_check, upgrade_impact given
   * an ecosystem, a registry or OSV.dev request) the project's registry, index or proxy for that
   * ecosystem when it is not public: any name may be published only there, installed here or not
   * (ecosystemPrivate). Not for a guessed ecosystem: the briefing's and HN's terms are judged by
   * privateReason alone, or every word of a task would be private.
   */
  /**
   * Whether a private-registry rule covers this name, decided from the rules themselves (the kind
   * the check ledger records, check-ledger.ts withheldKind): a FOURDA_PRIVATE_PACKAGES pattern, an
   * npm scope mapped to a private registry, a GOPRIVATE / GONOPROXY / GONOSUMDB pattern, a Pipfile
   * [[source]], a configured registry, index or proxy that is not public, or a requirements file's
   * `--index-url` / extra index. Not: a git, path, file:, tarball, link:, workspace, alias or catalog
   * source, a Cargo named registry or `[patch]`, a lockfile that installs from another host, a file
   * that could not be read. Never decided from a reason's text, which quotes repository text (round
   * 3 of the hook review, item 2: a spec `"file:./FOURDA_PRIVATE_PACKAGES lists x"` made the
   * server record "private").
   */
  privateRegistryRuleCovers(ecosystem: string, name: string): boolean {
    // FAILED: no rule is known to cover it; the ledger records "local_source", which the hook holds (check-ledger.ts).
    if (this.failure || !ALL_PRIVATE_ECOSYSTEMS.includes(ecosystem)) return false;
    const dirs = [this.projectRoot, ...this.groupResults.filter((r) => mapEcosystem(r.group.language) === ecosystem).map((r) => r.group.dir)];
    if (dirs.some((d) => this.privateRules.registryConfigured(ecosystem, d))) return true;
    // A requirements file of the project that sets an index or find-links: the same fact that
    // withholds a name it does not list yet (registryPrivate), so recorded private, as 6.5.0 did
    // (final check: such a name was recorded local_source, which the hook holds for ever).
    const wide = this.registryWide.get(ecosystem);
    if (wide && !this.unreadReasons.has(wide)) return true;
    for (const eco of [ecosystem, ...ALL_PRIVATE_ECOSYSTEMS.filter((e) => e !== ecosystem)]) {
      for (const form of nameForms(name)) {
        if (this.privateRules.registryRuleCovers(eco, form)) return true;
        const n = normName(eco, form);
        for (const r of this.groupResults) {
          if (mapEcosystem(r.group.language) !== eco) continue;
          if (this.lockPrivateIndex(r, eco).get(n)?.some((h) => h.wide !== undefined)) return true;
        }
      }
    }
    return false;
  }

  /**
   * Q3 (round 20 of the hook lane): where a private record applies. The user's own list
   * (FOURDA_PRIVATE_PACKAGES) is "listed" and applies in every project; any other private rule (a
   * registry, index, scope or proxy of this project) applies only inside this project's root.
   */
  privateRecordScope(ecosystem: string, name: string): { rule: "listed" | "named" | "registry-wide"; dir: string | null; host: string | null; config?: string; maybe?: true } {
    // Round 22 (S1): why the name is private, from the rules themselves (PrivatePackageRules.privateRuleKind).
    const dirs = [...new Set([...(this.projectRoot ? [this.projectRoot] : []), ...this.groupResults.filter((r) => mapEcosystem(r.group.language) === ecosystem).map((r) => r.group.dir)])];
    for (const form of nameForms(name)) {
      const kind = this.privateRules.privateRuleKind(ecosystem, form, dirs);
      if (kind.rule !== "registry-wide") return kind;
    }
    return this.privateRules.privateRuleKind(ecosystem, name, dirs);
  }

  lookupPrivateReason(ecosystem: string, name: string): string | null {
    return this.privateReason(ecosystem, name) ?? this.ecosystemPrivate(ecosystem, name);
  }

  /**
   * Whether `why` (a reason this project gave, as lookupPrivateReason returned it) withholds a name
   * because the index it would come from is not known: an include of a requirements file that was not
   * read, or an index value that is no URL. Such an answer says what has the index read; a mirror to
   * declare or a private registry to ask is advice nobody can follow there.
   */
  indexNotRead(why: string): boolean {
    // FAILED: where any package comes from is not known; the answers say what to do, never a mirror to declare.
    return (this.failure !== null && why === this.failure.reason) || this.indexNotReadReasons.has(why);
  }

  /**
   * The lockfile (or manifest) that could not be read when it is the whole of a private reason
   * this project gave (`why`, as lookupPrivateReason returned it), else null. Such a name is
   * withheld because where it is installed from is not known, not because it is private: the
   * answer says to repair the file, not to ask a private registry (the scan says it so since 6.5.0).
   */
  withheldUnreadableFile(why: string): string | null {
    const unlocked = [...(this.unlockedSources?.unread.values() ?? [])].find((u) => u.why === why);
    const pipfile = this.privateRules.unreadPipfileIn(why);
    return this.unreadReasons.get(why) ?? unlocked?.file ?? (pipfile && !pipfile.gone ? pipfile.file : null) ?? unreadFileElsewhere(why);
  }

  /**
   * Why a name looked up in `ecosystem` is private because the project's default registry, index or
   * proxy for it is not public, or null. Under a private registry a name not yet installed went to
   * the public one (npm, PyPI, Go and Cargo alike): asking about it reveals it, and is the first step
   * of a dependency-confusion install (R8). A name this project installs from the public registry
   * is public. The configuration is the project root's (its directory and above, the user's, the
   * environment's), never a sibling project's.
   */
  ecosystemPrivate(ecosystem: string, name: string): string | null {
    if (!ALL_PRIVATE_ECOSYSTEMS.includes(ecosystem)) return null;
    if (nameForms(name).some((form) => this.installsPublicly(ecosystem, form))) return null;
    return this.registryPrivate(ecosystem);
  }

  /**
   * THE policy for a name this project does not install yet, in one place: the request guard
   * (private-guard.ts, through ecosystemPrivate), lookupPrivateReason (dependency_check,
   * upgrade_impact given an ecosystem) and the briefing all ask it (pre-publish round 10, W4). Why
   * any name looked up in `ecosystem` is private, or null: the project root's configuration (its
   * directory and above, the user's, the environment's), else any group of that ecosystem whose
   * package manager would fetch any name from a source that is not public (groupRegistryReason).
   * Only a REGISTRY-kind reason counts: a scope, a GOPRIVATE pattern or a per-package index makes
   * only the names it covers private. Until round 10 a requirements file's `--index-url` was not
   * read here, and `{PyPI, zqxpy-new}` reached OSV.dev and pypi.org.
   */
  registryPrivate(ecosystem: string): string | null {
    if (this.failure) return this.failure.reason;
    return this.privateRules.ecosystemWide(ecosystem, this.projectRoot, false) ?? this.registryWide.get(ecosystem) ?? this.unlockedSources?.unread.get(ecosystem)?.why ?? this.awayWide(ecosystem) ?? this.knownDirsWide(ecosystem);
  }

  /**
   * A registry-wide setting read for a folder that is no group now (away, or no longer holding a project): it stays in
   * force while its file is there, and is held while the file is missing (a walk never makes the layer know less). Asked
   * for the server's own lookups only, as every registry-wide reason; kept per reading of the rules.
   */
  private knownDirsWide(ecosystem: string): string | null {
    const manifests = this.unlockedSources?.manifests ?? null;
    if (this.dirsWide?.rules !== this.privateRules || this.dirsWide.manifests !== manifests) this.dirsWide = { rules: this.privateRules, manifests, byEcosystem: new Map() };
    const kept = this.dirsWide.byEcosystem.get(ecosystem);
    if (kept !== undefined) return kept;
    let why: string | null = null;
    for (const d of this.privateRules.knownDirs()) {
      why = this.privateRules.ecosystemWide(ecosystem, d, false);
      if (why) break;
    }
    // A manifest with no lockfile is a project too, and no group: what the settings of its folder make of the registry
    // holds for a package that is not installed yet, as a group's do. A private `registry=` in the `.npmrc` beside such
    // a package.json (or in a dotenv file Bun loads there) let a name declared only there be looked up (reported by
    // the second fix of the readers, 2026-12-27; in 6.7.2 too).
    if (!why) {
      for (const m of manifests ?? []) {
        if (m.ecosystem !== ecosystem) continue;
        // The manifest is named by its path below the root that was walked.
        why = this.privateRules.ecosystemWide(ecosystem, path.resolve(this.unlockedSources?.root ?? "", path.dirname(m.path)), false);
        if (why) break;
      }
    }
    // A Pipfile alone in a folder below the root, there and not read (PrivatePackageRules.unreadPipfile).
    why ??= this.privateRules.unreadPipfile(ecosystem);
    this.dirsWide.byEcosystem.set(ecosystem, why);
    return why;
  }

  /** The registry-wide reason a group whose folder is away gave for `ecosystem`, kept until it is back (awayGroups). */
  private awayWide(ecosystem: string): string | null {
    for (const [key, g] of this.awayGroups) {
      if (g.ecosystem !== ecosystem) continue;
      // Its folder, or the file the reason came from, is gone for good (hold.ts).
      const gone = projectExists(g.dir) && g.from !== undefined ? g.from : g.dir;
      if (goneForGood(gone, g.awayAt ?? 0, this.projectRoot === null ? [] : [this.projectRoot])) {
        this.awayGroups.delete(key);
        this.knownGroups.delete(key);
        continue;
      }
      if (g.unread) return `the project in ${g.dir} was found but not read before its folder went away: what it installs from where is not known, so no ${ecosystem} package is treated as public until it is back ${holdWords()}`;
      if (g.wide) return `${g.wide} (read from ${gone}, which is no longer there: kept until it is back ${holdWords()})`;
    }
    return null;
  }

  /** The directories whose npm registry the notice is about: every npm group's, else the project root's. */
  private npmNoticeDirs(): Array<string | null> {
    const npm = this.groupResults.filter((r) => mapEcosystem(r.group.language) === "npm").map((r) => r.group.dir);
    if (npm.length > 0) return npm;
    return this.groupResults.length === 0 ? [this.projectRoot] : [];
  }

  private privateReasonExactOne(ecosystem: string, name: string): string | null {
    const byName = this.privateRules.reasonFor(ecosystem, name);
    if (byName) return byName;
    // Every spelling the registry treats as the same name (`acme_core`, `Acme-Core`; review of #64, X1).
    const n = normName(ecosystem, name);
    // A name this project ALSO installs from the public registry is public (a git fork of serde
    // beside serde itself): asking about it reveals nothing.
    this.publicNames ??= new Set(this.auditDeps.map((d) => `${d.ecosystem}\0${normName(d.ecosystem, d.name)}`));
    const heard = this.heardNames.get(`${ecosystem}\0${n}`);
    if (this.publicNames.has(`${ecosystem}\0${n}`)) return heard ?? null;
    const wide = this.wideNames.get(`${ecosystem}\0${n}`);
    if (wide) return wide;
    for (const r of this.groupResults) {
      if (mapEcosystem(r.group.language) !== ecosystem) continue;
      const hit = this.lockPrivateIndex(r, ecosystem).get(n)?.[0];
      if (hit) return hit.wide ? requirementsWideReason(hit.file, hit.wide, hit.registry, hit.indexUnknown) : lockEntryReason(hit);
    }
    // A manifest with no lockfile that is no group names where this comes from (F15).
    const unlocked = this.unlockedSources?.index.get(`${ecosystem}\0${n}`);
    return unlocked ? lockEntryReason(unlocked) : (heard ?? this.leftOut.get(`${ecosystem}\0${n}`)?.[0].why ?? null);
  }

  /**
   * A group's private lockfile entries by normalised name. privateReason runs for every name in
   * every outgoing request, and once per dependency while the set is built: scanning the whole
   * dependency list each time made a 40,000-dependency scan take 34 s with the event loop blocked
   * (blind audit 2026-11-14, F3). Indexes are rebuilt with the dependency set.
   */
  private lockPrivateIndex(r: GroupResolution, ecosystem: string): Map<string, PrivateIndexEntry[]> {
    let byEco = this.lockPrivateIndexes.get(r);
    if (!byEco) this.lockPrivateIndexes.set(r, (byEco = new Map()));
    let index = byEco.get(ecosystem);
    if (!index) {
      index = new Map();
      for (const p of this.lockPrivateOf(r)) {
        const k = normName(ecosystem, p.name);
        const list = index.get(k);
        if (list) list.push(p);
        else index.set(k, [p]);
      }
      byEco.set(ecosystem, index);
    }
    return index;
  }

  /** What a group's lockfiles install from a private source: the readers' entries, and npm's `resolved` hosts. */
  private lockPrivateOf(r: GroupResolution): PrivateIndexEntry[] {
    const npm = this.npmLockPrivate.get(r) ?? [];
    const manifest = [...(this.manifestPrivate.get(r) ?? []), ...(this.localPackages.get(r) ?? [])];
    const all = npm.length > 0 || manifest.length > 0 ? [...(r.privateIndex ?? []), ...npm, ...manifest] : (r.privateIndex ?? []);
    // A host FOURDA_PUBLIC_MIRRORS declares a mirror of the public registry serves public packages,
    // whether a lockfile, a requirements file or the configuration names it (R7: one policy).
    const mirrors = this.privateRules.publicMirrors;
    return mirrors.size === 0 ? all : all.filter((p) => !onDeclaredMirror(p, mirrors));
  }

  /** Private names a fix-path lookup was refused for in this process, with why. */
  getPrivateRefusals(): ReadonlyMap<string, string> {
    return this.fixPathSources.refusals;
  }

  /**
   * Re-read the private-package rules when a file they came from (`.npmrc`, `.yarnrc.yml`, the
   * `go env -w` file) or the environment behind them changed, and rebuild the dependency set with
   * them. Stat calls only; called at the top of every tool call. True when anything changed.
   */
  refreshPrivateRules(more?: { memberDirs: readonly string[] }): boolean {
    // FAILED: the failed rules are never read again here (they would come back narrower: no lockfile host, no
    // requirements index); only an init that finishes leaves FAILED (retryInit; review 9, F1).
    // A file or folder the rules came from that is gone (the root or a member's folder away, an emptied root) keeps its
    // rules in force beside the fresh read (PrivatePackageRules.reread: the held set; review 14, F2).
    // The manifests with no lockfile that are no group, read again when one changed (F15): here, at the top of every call.
    if (!this.failure) runSteps(this.refreshUnlockedSteps());
    if (this.failure || (!more && !this.privateRules.stale())) return false;
    const before = this.privateRules.fingerprint();
    this.privateRules = this.privateRules.reread(process.env, more ?? {});
    // A file rewritten with the same rules (a touched .npmrc) changes nothing: the dependency set
    // and the stored scan stand. Dropping them anyway lost a scan to a test worker rewriting the
    // shared empty .npmrc (CI run 43253624606).
    if (this.privateRules.fingerprint() === before) return false;
    // A group whose lockfiles changed since it was resolved (its folder away, the project's own included) is not built
    // again here from that resolution: with its lockfiles unread, a name they install from a private host joined the
    // public set (round 7). refreshIfLockfilesChanged resolves such a group again, then builds the set.
    if (this.initialized && !oneLookEach(() => this.groupResults.some(groupIsStale))) {
      // A rebuild that throws leaves a set half built: FAILED instead (it withholds every name; failClosed has
      // already done what follows).
      this.rebuildOrFail();
    }
    return true;
  }

  /**
   * The project's folder does not exist at this instant: the dependency set read from it stands until it is back
   * (refreshIfLockfilesChanged). Its rules have the held set (PrivatePackageRules.reread).
   */
  private folderAway(): boolean {
    return this.projectRoot !== null && !projectExists(this.projectRoot);
  }

  /** rebuildDependencySet; when it throws, FAILED (failClosed). */
  private rebuildOrFail(): void {
    try {
      this.rebuildDependencySet();
    } catch (error) {
      this.failClosed(this.projectRoot, this.groupResults.map((r) => r.group), this.discovery?.registryConfigDirs ?? [], error);
    }
  }

  /** The notice for an `.npmrc` default registry that is not public (PrivatePackageRules.npmRegistryNotice), or null. */
  getRegistryNotice(): string | null {
    // FAILED: each answer gives the failure itself; the failed rules' "registry configuration could not be read" would misname it.
    if (this.failure) return null;
    const notices = [
      this.privateRules.npmRegistryNotice(this.npmNoticeDirs()),
      this.pipExtraNotice(),
      // A registry read as public only because of a variable of this server's environment (review 5).
      this.privateRules.envRegistryNote(),
    ].filter((n): n is string => Boolean(n));
    return notices.length > 0 ? notices.join(" ") : null;
  }

  /** pip extra indexes that are not public, from pip's configuration or a requirements file (S4). */
  private pipExtraNotice(): string | null {
    const fromFiles = this.groupResults.flatMap((r) => (r.extraIndexes ?? []).map((e) => e.index));
    const usesPip = this.groupResults.some((r) => mapEcosystem(r.group.language) === "PyPI");
    return PrivatePackageRules.pipExtraNotice([...fromFiles, ...(usesPip ? this.privateRules.pipExtra : [])]);
  }

  /** Dependencies left out of every lookup because they are private, each with why. */
  getPrivateDependencies(): PrivateDependency[] {
    return this.privateDeps;
  }

  /** The same copies as resolved (with their directories): read from the lockfiles, never sent. */
  getPrivateAuditDeps(): ResolvedDependency[] {
    return this.privateAudit;
  }

  /** How many of the project's own packages (workspace members, local packages inside it) were recognised and left out of the dependencies. */
  getOwnPackageCount(): number {
    return this.ownPackages.size;
  }

  /** The private part of a scan in this scope, attached to its result so every answer reports it. */
  private withPrivate(scan: VulnerabilityScanResult, includeDev: boolean): VulnerabilityScanResult {
    const notice = this.getRegistryNotice();
    const own = this.ownPackages.size;
    const result = notice || own > 0 ? { ...scan, ...(notice ? { registryNotice: notice } : {}), ...(own > 0 ? { ownPackages: own } : {}) } : scan;
    if (this.privateAudit.length === 0) return result;
    const scoped = applyInstanceDevScope(this.db, this.privateAudit);
    const inScope = includeDev ? scoped : scoped.filter((d) => !isDevOnlyCopy(d));
    if (inScope.length === 0) return result;
    const why = new Map(this.privateDeps.map((p) => [`${p.ecosystem}\0${p.name}\0${p.version ?? ""}`, p]));
    const of = (d: ResolvedDependency) => why.get(`${d.ecosystem}\0${d.name}\0${d.version ?? ""}`);
    // Withheld only because a lockfile or manifest could not be read: counted and named apart, so
    // the answer says the file is unreadable instead of calling public names private.
    const unread = inScope.filter((d) => of(d)?.unreadable_file);
    const root = this.projectRoot;
    const shown = (file: string) => (root && insideDir(root, file) ? path.relative(root, file).replace(/\\/g, "/") || path.basename(file) : file);
    return {
      ...result,
      privateExcluded: {
        count: inScope.length,
        dependencies: inScope.slice(0, 50).map((d) => ({
          ecosystem: d.ecosystem,
          name: d.name,
          version: d.version,
          why: of(d)?.why ?? "private",
          kind: of(d)?.kind ?? "name",
          ...(of(d)?.unreadable_file ? { unreadable_file: shown(of(d)!.unreadable_file!) } : {}),
        })),
        ...(unread.length > 0
          ? { unreadable: { count: unread.length, names: unread.slice(0, 5).map((d) => d.name), files: [...new Set(unread.map((d) => shown(of(d)!.unreadable_file!)))] } }
          : {}),
      },
    };
  }

  /**
   * Re-resolve every group whose inputs changed since they were read (a
   * lockfile rewritten, created or deleted; the fallback manifest; for npm,
   * the node_modules install state), and drop every answer that described the
   * old set: the stored scan and the warmup. Returns true when anything was
   * re-resolved. Stat calls only, so it is cheap enough for the top of every
   * tool call. A process that started before a `git pull` no longer answers
   * for the dependency set it saw at startup.
   */
  /** Bumped by every re-resolution: a caller that read the set before an await can tell whether it moved since. */
  getGeneration(): number {
    return this.generation;
  }

  refreshIfLockfilesChanged(): boolean {
    // The folder away: the set read before stands (its rules are held by PrivatePackageRules.reread).
    if (this.folderAway()) return false;
    // This call's start checked the rules already (beginCall): once per call (review 17, F4: 898 stat calls, 6.7.2 440).
    // Not while the project is being read again: the check is then that other call's, and not done yet.
    const checked = this.retrying === null && this.checkedInCall !== null && (this.checkedThisTurn || this.checkedInCall === currentMark());
    this.checkedInCall = null;
    const rulesChanged = checked ? false : this.refreshPrivateRules();
    // FAILED: `initialized` is false (failClosed), so nothing is re-resolved; only a retry of the whole init reads it again.
    if (!this.initialized || this.groupResults.length === 0) return rulesChanged;
    let changed = false;
    const onStep = (step: InitStep) => {
      this.initStep = step;
    };
    try {
      const stale = new Set(oneLookEach(() => this.groupResults.filter(groupIsStale)));
      this.groupResults = this.groupResults.map((result) => {
        if (!stale.has(result)) return result;
        changed = true;
        // With the names the manifest declares now: a dependency added or removed is a row or is gone.
        return resolveGroup(withDeclaredNames(result.group), onStep);
      });
    } catch (error) {
      // A re-resolution that throws: FAILED, as at init (review 9, F1); the next call reads the project again.
      this.failClosed(this.projectRoot, this.groupResults.map((r) => r.group), this.discovery?.registryConfigDirs ?? [], error);
      return true;
    }
    if (!changed) return rulesChanged;
    this.rebuildOrFail();
    return true;
  }

  /** When the dependency set in use was resolved, and from which files. Null before init. */
  getResolutionProvenance(): ResolutionProvenance | null {
    if (!this.initialized || !this.resolvedAt) return null;
    const seen = new Set<string>();
    const sources: ResolutionSourceRecord[] = [];
    for (const result of this.groupResults) {
      for (const source of result.sources) {
        if (seen.has(source.path)) continue;
        seen.add(source.path);
        sources.push(source);
      }
    }
    return { resolvedAt: this.resolvedAt, sources };
  }

  /** npm direct dependencies whose installed copy differs from the lockfile, per manifest directory. */
  getInstallDrift(): InstallDriftRecord[] {
    return this.groupResults.flatMap((r) => r.drift);
  }

  /**
   * Root directory the dependency set was resolved from, or null before init.
   * For multi-manifest (grouped) init this is the deepest common ancestor of
   * the group directories — honest scope reporting for tool output, instead
   * of whatever `process.cwd()` happens to be.
   */
  getProjectRoot(): string | null {
    return this.projectRoot;
  }

  /**
   * The Python projects the project-tree walk resolved, one per directory, with the names their
   * manifests declare (PEP 503 normalised): where dependency_check finds the Python a package's
   * project declares. Empty before init or when no group is a Python one.
   */
  getPythonProjects(): Array<{ dir: string; names: ReadonlySet<string> }> {
    const byDir = new Map<string, Set<string>>();
    for (const r of this.groupResults) {
      if (mapEcosystem(r.group.language) !== "PyPI") continue;
      const names = byDir.get(r.group.dir) ?? new Set<string>();
      for (const name of [...r.group.deps, ...r.group.devDeps]) names.add(normalizePythonName(name));
      byDir.set(r.group.dir, names);
    }
    return [...byDir].map(([dir, names]) => ({ dir, names }));
  }

  /**
   * Run vulnerability scan (returns cached if fresh, fetches otherwise).
   *
   * Without `includeDev`, every dev-only copy is left out (severity-scope.ts
   * isDevOnlyCopy: a direct devDependency, or a transitive whose every path
   * is a dev one), the population dependency_health and upgrade_planner leave
   * out too. A copy of unknown scope stays: it must not be hidden.
   */
  /**
   * Run `fn` as a request made for this project (private-guard.ts): every lookup it makes is
   * judged by this project's private rules, not another project's.
   */
  runInContext<T>(fn: () => T): T {
    return withPrivateContext(this, fn);
  }

  /** Forget this layer's private rules in the HTTP guard (it is no longer used). */
  dispose(): void {
    unregisterPrivateNames(this);
  }

  /**
   * `deadline` (epoch ms): when the calling tool must answer. Advisory records not read by then are
   * NOT CHECKED in this result and are read on after it (osv-scanner.ts details); such a result is
   * not kept as the project's current scan.
   */
  async scanVulnerabilities(
    projectPath: string,
    options?: { includeDev?: boolean; forceRefresh?: boolean; deadline?: number },
  ): Promise<VulnerabilityScanResult> {
    // Asked about the workspace member the walk was started in: the answer is about the workspace root it read.
    const ws = this.discovery?.workspace;
    const norm = (p: string) => withoutEnd(p.replace(/\\/g, "/"), "/").toLowerCase();
    const reported = ws && norm(projectPath) === norm(ws.startedIn) ? ws.root : projectPath;
    // FAILED: nothing is scanned, and the result is no clean one (offline, with why).
    if (this.failure) return emptyVulnResult(reported, true, { count: 0, reason: this.failure.reason });
    return this.runInContext(() => this.scanVulnerabilitiesIn(reported, options));
  }

  /**
   * Whether a lockfile (or a requirements file's exact pins) was read for this project: false when
   * every version this layer holds is a manifest's declaration, or nothing was read. The one
   * question dependency_health, upgrade_planner and what_should_i_know ask, so they agree.
   */
  wasLockfileRead(): boolean {
    return this.groupResults.some((r) => r.sources.some((s) => s.kind === "lockfile" || s.kind === "manifest"));
  }

  private async scanVulnerabilitiesIn(
    projectPath: string,
    options?: { includeDev?: boolean; forceRefresh?: boolean; deadline?: number },
  ): Promise<VulnerabilityScanResult> {
    // Offline (FOURDA_OFFLINE) the scan still runs, from the cache alone: OsvScanner's cacheOnly
    // mode asks nothing, states every cached answer's age, and leaves a dependency without one
    // NOT CHECKED (pre-publish round 10, W5).

    // Names the guard would refuse are taken out first, each with why (takeOutRefused).
    this.takeOutRefused();
    // Read at scan time, not init time: the app rewrites its inventory on
    // every rescan, and the freshest determination is the one to grade by.
    const scoped = applyInstanceDevScope(this.db, this.auditDeps);
    const deps = options?.includeDev ? scoped : scoped.filter((d) => !isDevOnlyCopy(d));

    if (deps.length === 0) {
      return this.withPrivate(emptyVulnResult(projectPath, false), options?.includeDev ?? false);
    }

    // A forced refresh asks OSV.dev again about this scan's dependencies only, and replaces a
    // cached answer when the new one arrives (OsvScanner.scan `refresh`): no other cached answer
    // is touched, and none is dropped first. Offline it cannot fetch, so it keeps to the cache.
    const refresh = Boolean(options?.forceRefresh && this.enabled);

    // The same scan already running (the startup warm-up, or a second call
    // while the first is out) is awaited, not repeated. A forced refresh
    // always runs its own.
    const shareKey = `${this.generation}\u0000${options?.includeDev ? "dev" : "runtime"}\u0000${projectPath}`;
    const running = options?.forceRefresh ? undefined : this.scansInFlight.get(shareKey);
    if (running) return running;
    const scan = this.runScan(deps, projectPath, options?.includeDev ?? false, refresh, options?.deadline);
    if (!options?.forceRefresh) {
      this.scansInFlight.set(shareKey, scan);
      void scan.finally(() => this.scansInFlight.delete(shareKey));
    }
    return scan;
  }

  private async runScan(deps: ResolvedDependency[], projectPath: string, includeDev: boolean, refresh = false, deadline?: number): Promise<VulnerabilityScanResult> {
    const generation = this.generation;
    const request = ++this.scanRequests;
    try {
      const result = this.withPrivate(await this.osvScanner.scan(deps, projectPath, { cacheOnly: !this.enabled, refresh, ...(deadline !== undefined ? { deadline } : {}) }), includeDev);
      // A scan cut short by its call's deadline is that call's answer only: the records it did not
      // read are being read on, and the next scan has them.
      if (generation === this.generation && request > this.storedScanRequest && !result.detailsInBackground) {
        this.lastVulnScan = result;
        this.lastVulnScanIncludesDev = includeDev;
        this.storedScanRequest = request;
      }
      return result;
    } catch (error) {
      // The scanner reports unreachable dependencies itself; reaching here is
      // an unexpected failure. Nothing was checked, and the answer says so
      // (it used to hand back the last scan or an empty one, read as clean).
      const reason = `the scan failed (${error instanceof Error ? error.message.slice(0, 120) : String(error)})`;
      return this.withPrivate({ ...emptyVulnResult(projectPath, true, { count: deps.length, reason }), ecosystemsScanned: [...new Set(deps.map((d) => d.ecosystem))] }, includeDev);
    }
  }

  /**
   * Start the vulnerability scan in the background without blocking startup.
   * Never rejects: a failed scan resolves to an empty OFFLINE result so the
   * warmup can be awaited by anyone. Idempotent while a warmup is in flight.
   *
   * Before this existed, full-database mode initialised the dependency set
   * and warmed headlines but never scanned, so `lastVulnScan` stayed null
   * until some tool happened to call `vulnerability_scan` — and the first
   * `what_should_i_know` of a session read an empty cache and reported
   * "safe_to_delegate" for a task naming a package with an open advisory.
   */
  startVulnerabilityWarmup(projectPath: string): void {
    if (this.warmup) return;
    this.warmupFailedAt = null;
    this.warmupStartedAt = Date.now();
    this.warmup = this.scanVulnerabilities(projectPath).catch((error) =>
      emptyVulnResult(projectPath, true, { count: this.auditDeps.length, reason: `the scan failed (${String(error).slice(0, 120)})` }),
    );
  }

  /**
   * A usable vulnerability scan, or null. Re-resolves first when a lockfile
   * changed. Returns the stored scan when one exists, otherwise awaits the
   * warmup (starting one if none is running) for at most `timeoutMs`. Null
   * means the scan is not available: disabled, still running past the
   * deadline, finished offline (an offline scan makes no clean-dependency
   * claims, so it cannot support a "safe" verdict), or overtaken by a
   * re-resolution while it ran. Never throws. A timed-out warmup keeps running
   * so a later call can use it.
   */
  async ensureVulnerabilities(
    projectPath: string,
    timeoutMs: number,
    options?: { includeDev?: boolean },
  ): Promise<VulnerabilityScanResult | null> {
    // Offline there is no current scan: null, as before. With none stored, the cache-only scan
    // (local reads, no lookup) is run and stored, so a caller falling back to getVulnerabilities
    // reads the cached answers with their age, never as a current all-clear (pre-publish round 10, W5).
    if (!this.enabled) {
      if (!this.getVulnerabilities()) await this.scanVulnerabilities(projectPath, { includeDev: options?.includeDev ?? false });
      return null;
    }
    this.refreshIfLockfilesChanged();
    // A scan past its hour is not an answer about today's advisories: scan again (bounded, below).
    this.dropExpiredScan();
    const wantDev = options?.includeDev ?? false;
    if (this.lastVulnScan && !this.lastVulnScan.offline && (!wantDev || this.lastVulnScanIncludesDev)) {
      return this.lastVulnScan;
    }
    // A caller that needs direct devDependencies covered (a briefing whose task
    // names a dev dependency) cannot use the runtime-scope warmup: it reported
    // "vulnerabilities: []" for node-fetch 2.6.0, which has two advisories
    // (2026-10-03 pre-publish verification). Scan at the wider scope, bounded.
    if (wantDev) return this.awaitScan(this.scanVulnerabilities(projectPath, { includeDev: true }), timeoutMs);

    if (!this.warmup) {
      if (this.warmupFailedAt !== null && Date.now() - this.warmupFailedAt < WARMUP_RETRY_MS) {
        return null;
      }
      this.startVulnerabilityWarmup(projectPath);
    }
    const pending = this.warmup;
    if (!pending) return null;
    const generation = this.generation;

    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), Math.max(0, timeoutMs));
    });
    try {
      const settled = await Promise.race([pending, deadline]);
      if (settled === null) return null; // still scanning; keep the warmup alive
      // Re-resolved while waiting: that scan describes a set that no longer exists.
      if (generation !== this.generation) return null;
      const result = this.lastVulnScan ?? settled;
      if (result.offline) {
        // Failed or rate-limited: allow a fresh attempt after the backoff.
        this.warmup = null;
        this.warmupFailedAt = Date.now();
        return null;
      }
      return result;
    } catch {
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  /** A scan's result within `timeoutMs`, or null when it times out, comes back offline, or is overtaken by a re-resolution. */
  private async awaitScan(
    pending: Promise<VulnerabilityScanResult>,
    timeoutMs: number,
  ): Promise<VulnerabilityScanResult | null> {
    const generation = this.generation;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const deadline = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), Math.max(0, timeoutMs));
    });
    try {
      const settled = await Promise.race([pending, deadline]);
      if (settled === null || generation !== this.generation || settled.offline) return null;
      return settled;
    } catch {
      return null;
    } finally {
      if (timer !== undefined) clearTimeout(timer);
    }
  }

  /**
   * Fetch relevant headlines for the user's tech stack.
   */
  async fetchHeadlines(techStack: string[]): Promise<LiveHeadline[]> {
    return this.runInContext(() => this.fetchHeadlinesIn(techStack));
  }

  private async fetchHeadlinesIn(techStack: string[]): Promise<LiveHeadline[]> {
    if (!this.enabled) return [];
    // A private package name is never a search term (private-packages.ts): private by any rule, in
    // any ecosystem, in any spelling (privateReason reads every form under every ecosystem).
    const privateNames = new Set(this.privateDeps.map((p) => p.name.toLowerCase()));
    const terms = techStack.filter((t) => !privateNames.has(t.toLowerCase()) && !this.privateReason("npm", t));
    if (terms.length === 0) return [];

    try {
      this.lastHeadlines = await this.hnFetcher.fetch(terms);
      this.headlineError = null;
      return this.lastHeadlines;
    } catch (err) {
      this.headlineError = err instanceof Error ? err.message : String(err);
      return this.lastHeadlines; // Return last known
    }
  }

  /**
   * The last vulnerability scan (from memory, no network), or null when there
   * is none or it is older than MAX_STORED_SCAN_AGE_MS: an expired scan is
   * never handed out as the current state.
   */
  getVulnerabilities(): VulnerabilityScanResult | null {
    return this.lastVulnScan && !this.scanExpired(this.lastVulnScan) ? this.lastVulnScan : null;
  }

  /** Whether the stored scan covered direct devDependencies (false when there is none). */
  lastScanIncludesDev(): boolean {
    return this.getVulnerabilities() !== null && this.lastVulnScanIncludesDev;
  }

  /** True when a scan was taken more than MAX_STORED_SCAN_AGE_MS ago (or carries no readable time). */
  private scanExpired(scan: VulnerabilityScanResult): boolean {
    const takenAt = Date.parse(scan.scannedAt);
    return !Number.isFinite(takenAt) || Date.now() - takenAt > MAX_STORED_SCAN_AGE_MS;
  }

  /** Forget the stored scan, and the warmup behind it, once they have outlived MAX_STORED_SCAN_AGE_MS. */
  private dropExpiredScan(): void {
    if (this.lastVulnScan && this.scanExpired(this.lastVulnScan)) this.lastVulnScan = null;
    if (this.warmup && this.warmupStartedAt !== null && Date.now() - this.warmupStartedAt > MAX_STORED_SCAN_AGE_MS) {
      this.warmup = null;
      this.warmupFailedAt = null;
    }
  }

  /**
   * Get last headlines (from cache/memory, no network).
   */
  /** Why the last headline fetch read nothing, or null when it answered. */
  getHeadlineError(): string | null {
    return this.headlineError;
  }

  getHeadlines(): LiveHeadline[] {
    return this.lastHeadlines;
  }

  /**
   * Get resolved dependencies with versions.
   */
  getResolvedDeps(): ResolvedDependency[] {
    return this.resolvedDeps;
  }

  getAuditDeps(): ResolvedDependency[] {
    return this.auditDeps;
  }

  isEnabled(): boolean {
    return this.enabled;
  }

  /**
   * Whether vulnerability answers can be read with live lookups off: from the cache alone, each
   * with its age, never as a current all-clear (pre-publish round 10, W5). True whenever lookups
   * are off; an empty cache then leaves every dependency NOT CHECKED.
   */
  answersFromCache(): boolean {
    return !this.enabled;
  }

  /** Read: an init finished, and the layer is not FAILED since (failClosed sets `initialized` false). */
  isInitialized(): boolean {
    return this.initialized;
  }

  async fetchRegistryHealth(deps: ResolvedDependency[]): Promise<RegistryPackageInfo[]> {
    return this.runInContext(() => this.fetchRegistryHealthIn(deps));
  }

  private async fetchRegistryHealthIn(deps: ResolvedDependency[]): Promise<RegistryPackageInfo[]> {
    // Registries are read at call time (not captured at construction) so a
    // test can substitute one.
    return fetchRegistryHealthFor(
      deps,
      { npm: this.npmRegistry, crates: this.cratesRegistry, pypi: this.pypiRegistry, go: this.goRegistry },
      this.enabled,
    );
  }

  /** Per-release registry readers for dependency_check (name-only requests). */
  getReleaseSources(): Record<CheckEcosystem, ReleaseMetadataSource> {
    // Every read runs as made for this project (private-guard.ts).
    const scoped = (reader: ReleaseMetadataSource): ReleaseMetadataSource => ({
      getReleases: (name, wanted) => this.runInContext(() => reader.getReleases(name, wanted)),
      getCreatedAt: (name) => this.runInContext(() => reader.getCreatedAt(name)),
      ...(reader.getRequirements ? { getRequirements: (name: string, version: string) => this.runInContext(() => reader.getRequirements!(name, version)) } : {}),
    });
    return { npm: scoped(this.npmPackuments), "crates.io": scoped(this.cratesVersions), PyPI: scoped(this.pypiReleases), Go: scoped(this.goReleases) };
  }


  /**
   * OSV advisories for explicit (ecosystem, name, version) triples that need
   * not be in the project, e.g. a version an agent is about to install. Same
   * scanner, cache and rate limit as vulnerability_scan; never touches the
   * stored project scan. Disabled or failed yields an `offline` result.
   */
  async queryAdvisories(deps: ResolvedDependency[], options: { refresh?: boolean } = {}): Promise<VulnerabilityScanResult> {
    return this.runInContext(() => this.queryAdvisoriesIn(deps, options.refresh === true));
  }

  /**
   * Drop the cached batch answers for these releases, fresh and expired: one that contradicts what
   * OSV.dev's own advisory list says about the same release is never answered from again (round 8, B7).
   */
  forgetAdvisoryAnswers(deps: ReadonlyArray<Pick<ResolvedDependency, "ecosystem" | "name" | "version">>): void {
    this.osvScanner.forget(deps);
  }

  private async queryAdvisoriesIn(deps: ResolvedDependency[], refresh = false): Promise<VulnerabilityScanResult> {
    // Offline: answered from the cache alone, each answer's age stated (OsvScanner cacheOnly; W5).
    // A private name is never asked about (a held dependency of a private parent): it has no
    // answer, so the result is not checked for it, never clean.
    const priv = deps.filter((d) => this.privateReason(d.ecosystem, d.name));
    const open = priv.length > 0 ? deps.filter((d) => !priv.includes(d)) : deps;
    let result: VulnerabilityScanResult;
    try {
      result = open.length > 0 ? await this.osvScanner.scan(open, "dependency_check", { cacheOnly: !this.enabled, refresh: refresh && this.enabled }) : emptyVulnResult("dependency_check", false);
    } catch (error) {
      return emptyVulnResult("dependency_check", true, { count: deps.length, reason: `the scan failed (${String(error).slice(0, 120)})` });
    }
    if (priv.length === 0) return result;
    const names = [...new Set(priv.map((d) => d.name))];
    return {
      ...result,
      offline: true,
      totalScanned: result.totalScanned + priv.length,
      unchecked: (result.unchecked ?? 0) + priv.length,
      uncheckedReason: [result.uncheckedReason, `${names.slice(0, 3).join(", ")}${names.length > 3 ? ", ..." : ""} ${names.length === 1 ? "is" : "are"} private and not sent`].filter(Boolean).join("; "),
    };
  }

  getStatus(): LiveIntelligenceStatus {
    return {
      enabled: this.enabled,
      offline: !this.enabled,
      lastOsvRefresh: this.lastVulnScan?.scannedAt || null,
      lastHnRefresh: this.lastHeadlines.length > 0 ? new Date().toISOString() : null,
      cachedVulnCount: this.lastVulnScan?.totalVulnerable || 0,
      cachedHeadlineCount: this.lastHeadlines.length,
    };
  }
}
