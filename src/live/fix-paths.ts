// SPDX-License-Identifier: Apache-2.0
/**
 * Fix paths for vulnerable dependencies: WHICH version to move to, and HOW.
 *
 * Two defects found by the fix-path oracle (2026-10-10, 19 public repos;
 * each recommendation applied in a copy, re-resolved, re-scanned):
 *
 * 1. The target could itself be vulnerable. It was the highest fix among the
 *    advisories that affect the installed version, so an advisory the
 *    installed version predates was never consulted: openssl 0.10.38 was sent
 *    to 0.10.79, which GHSA-phqj-4mhp-q6mq affects (0.10.50 up to 0.10.80).
 *    Now: the smallest published version at or above every per-advisory fix
 *    that NO advisory of the package affects (osv-ranges.ts).
 * 2. Every transitive finding was "waiting on upstream", 3 wrong out of 3:
 *    minimist 1.2.5 (npm), braces 3.0.2 (pnpm) and mio 0.8.0 (Cargo) all had
 *    parents whose declared requirement already admitted the fix, and a
 *    lockfile refresh fixed each one. Now: the parents' requirements are
 *    read (from the lockfile, or from the parent's registry metadata for
 *    pnpm and Cargo) and a refresh is recommended when they all admit a
 *    clean version.
 *
 * Network: api.osv.dev (one /v1/query per vulnerable package) and the
 * package's own registry; package names and versions only. Every lookup is
 * cached, and any failure degrades to the old answer, never to a guess.
 */

import { NotFoundMemory } from "./npm-packument.js";
import { refreshForm } from "./js-command-effects.js";
import { callMemo, withinCallBudget } from "../call-budget.js";
import { pushTo } from "./push-to.js";
import { isShellSafeCargoTarget, isShellSafeDir, isShellSafeName, isShellSafeVersion, unsafeDirLabel } from "./shell-safe.js";
import type { LiveCache } from "./cache.js";
import type { RateLimiter } from "./rate-limiter.js";
import { fetchWithTimeout } from "./http-utils.js";
import { namesAnotherPackage } from "./document-name.js";
import { goModOfAnotherModule } from "./go-releases.js";
import { escapeModulePath } from "./go-registry.js";
import { goBasePath, goPathMajor, goVersionMajor } from "./upgrade-go.js";
import { advisoryRanges, advisoryAffects, cleanReleases, installableFix, isGoPseudoVersion, isListedVersion, remainsText, isPrereleaseVersion, smallestCleanVersion, type AdvisoryRanges, type CleanTarget } from "./osv-ranges.js";
import { computeSemverDistance } from "./semver-utils.js";
import * as path from "node:path";
import { yieldIfDue } from "./yield-point.js";
import { lockfileFormatOf, lockfileParentIndex, prepareLockfileParents, type LockfileFormat, type ParentEdge } from "./lockfile-parents.js";
import { cargoHoldWords, cargoPreciseCheck, cargoSmallestResolving, cargoStepCommand, weakDefaultDependencies, workspaceDependencyReq } from "./cargo-precise.js";
import { cargoWorkspaceManifests } from "./private-configs.js";
import { parseGoMod } from "./lockfile-parsers-pygo.js";
import { editName, pinFilesOf, RequirementsRead } from "./requirements-read.js";
import { pyprojectDirectFix } from "./pypi-direct.js";
import { projectOverride } from "./overrides.js";
import { yarnWorkspaceMember } from "./yarn-workspace.js";
import { cargoReqAdmits, npmRangeAdmits } from "./range-satisfies.js";
import { refreshRule, requirementAdmits, type ParentRequirement, type RequirementDialect } from "./refresh-rule.js";
import { compareVersions, isComparable, maxVersion } from "./version-compare.js";
import { CRATES_USER_AGENT, defaultEnabledDependencies, releaseFeatureNames } from "./crates-versions.js";
import { isNpmDeprecated, npmExcludedVersions, npmFlaggedReleases, sayWithdrawn, withdrawalText, withheldNote } from "./withdrawn-releases.js";
import { andList, heldSpecsOf, heldText, type AdvisoryQuery, type HeldDependency } from "./held-dependencies.js";
import { withHeldTargets } from "./held-targets.js";
import { requiresNote, withRequiredTargets } from "./required-targets.js";
import type { RequirementEcosystem, RequirementOptions, RequirementSources } from "./release-requirements.js";
import { confirmTargets } from "./batch-confirm.js";
import { isOsvAdvisoryId, osvAdvisoryId, quoteThirdParty, registryQuote } from "../untrusted-text.js";
import type { OsvEcosystem, OsvVulnerability } from "./types.js";
import { osvCacheKey } from "./osv-scanner.js";
import { projectExists, projectReadFileSync } from "../project-fs.js";
import { withoutEnd } from "../text-runs.js";

const TIMEOUT_MS = 15_000;
const ADVISORY_TTL = 6 * 3600;
const VERSIONS_TTL = 6 * 3600;
/** A published version's manifest never changes. */
const VERSION_DEPS_TTL = 30 * 86_400;
const MAX_OSV_PAGES = 10;

/**
 * `table[key]` only when the table itself holds the key. A table keyed by a package name read from a registry or a
 * cache (JSON, so with a prototype) answers for a package named `constructor` or `toString` with Object.prototype's
 * member otherwise: a function where a requirement list was expected (review 9, the class of F1).
 */
function own<T>(table: Record<string, T> | null | undefined, key: string): T | undefined {
  return table && Object.hasOwn(table, key) ? table[key] : undefined;
}

/**
 * Bump when the shape of anything this module caches changes (10: npm facts carry `heldSpecs`, audit 6.2.5 D-4;
 * 11: advisory ranges carry `aliases`, so a GHSA record and its PYSEC twin count once; 12: range bounds
 * are read the OSV way, osv-ranges.ts coerceBound, so GHSA-92cp-5422-2mw7's `9.6.0b1` is a bound, not unreadable;
 * 13: npm facts withdraw the releases a maintainer flagged on a line that carries another notice, withdrawn-releases.ts npmFlaggedReleases;
 * 14: PyPI facts carry each release's `requiresPython`; 15: npm deprecation messages are quoted and capped, untrusted-text.ts quoteThirdParty;
 * 16: `withdrawnWhy` holds this server's words only and the registry's message moves to `withdrawnQuote`, r7;
 * 17: `heldSpecs` carry wide ranges and npm aliases too, so a v16 entry would read mocha 10.6.0 as holding nothing: round 10, W13).
 */
const CACHE_VERSION = 17;

/**
 * A package's advisory list in the cache, named in one place for every reader (review 10, R10M38: the
 * fetch-time reader kept its own copy of the key). `-2`: a list cached without each record's
 * `published` (before hold v3.1) would name no fix at all, so it is not read.
 */
const advisoryListKey = (ecosystem: string, name: string): string => `fixpath:v${CACHE_VERSION}-2:osv-package:${ecosystem}:${name}`;
/** How long a crate's yanked releases are kept for the scan's yank check (a1201, N1). */
const YANKS_TTL = 6 * 3600;
const crateYanksKey = (name: string) => `fixpath:v${CACHE_VERSION}:crate-yanks:${name}`;
// A package's advisory list is keyed `v<CACHE_VERSION>-2`: "-2", each advisory keeps its record's `published` time
// (osv-ranges.ts AdvisoryRanges.published), which the release-age hold reads; a list cached without it is not read.
/** How long "the registry does not serve this version" is believed: it may be published later. */
const ABSENT_TTL = 3600;

/** What a registry says about one package's releases, for fix targets and parent advice. */
export interface PackageReleaseFacts {
  /** Published, installable versions: every release except the `withdrawn` ones. */
  versions: string[];
  /**
   * Releases the registry withdrew, never a fix target (withdrawn-releases.ts, the 4DA app's
   * rule): yanked (crates.io; PyPI: every file), and npm `deprecated` only where a later,
   * non-deprecated stable release exists on the same caret line and `latest` is not deprecated.
   */
  withdrawn: string[];
  /** Per withdrawn release, in this server's words ("4.18.0 is deprecated on npm"); never the registry's message (r7). */
  withdrawnWhy: Record<string, string>;
  /** Per withdrawn release, the registry's own message (deprecation, yank reason), quoted and capped: for `quoted_from_registry` only. */
  withdrawnQuote?: Record<string, string>;
  /** The registry's latest release (npm `latest` tag; crates.io the highest non-yanked), or null. */
  latest: string | null;
  /** The package-level deprecation of the newest release (npm), or null. */
  deprecatedLatest: string | null;
  /**
   * npm: releases that carry a `deprecated` message the withdrawal rule does NOT withdraw (a
   * notice on a whole line, such as glob's "Old versions of glob are not supported"), with the
   * message. Still candidates; a tool that offers one says it is deprecated (final release audit
   * of 6.2.5: the plan targeted glob 10.5.0 while dependency_check said review on it).
   */
  lineNotices?: Record<string, string>;
  /**
   * npm: per release, the dependencies it holds (exact pins and narrow ranges, held-dependencies.ts):
   * name -> spec. A release that holds none is absent. Its advisories come with the release
   * (audit 6.2.5 D-4: express 4.20.0 exact-pins qs 6.11.0).
   */
  heldSpecs?: Record<string, Record<string, string>>;
  /**
   * PyPI: per release, the Python versions it supports (`requires_python` of its files), where
   * the registry states one. A refresh cannot install a release on a Python it does not support:
   * sqlparse 0.6.0 requires Python >= 3.10, so a lock for `^3.8` keeps 0.5.x (audit a2 finding 10).
   */
  requiresPython?: Record<string, string>;
}

export interface CrateDepReq {
  req: string;
  optional: boolean;
}

export interface CratesSparse {
  /** Versions not yanked. */
  versions: string[];
  /** Yanked versions. */
  yanked?: string[];
  /** version -> dependency crate name -> requirements (one per target/kind entry; dev-dependencies left out). */
  reqs: Record<string, Record<string, CrateDepReq[]>>;
  /** version -> the features that release offers (crates-versions.ts releaseFeatureNames); absent when not read. */
  features?: Record<string, string[]>;
  /**
   * version -> the Rust that release declares it needs (its `rust-version`, the index's
   * `rust_version`); a release that declares none is absent. The whole field is absent on a record
   * cached before it was read: such a record is read again (upgrade-planner-rust-version.ts).
   */
  rustVersions?: Record<string, string>;
  /**
   * version -> the native library that release links (the index's `links`, Cargo allows one package
   * per value in a build); a release that links none is absent. The whole field is absent on a record
   * cached before it was read: such a record is read again (upgrade-planner-cargo-steps.ts).
   */
  links?: Record<string, string>;
  /**
   * version -> the optional dependencies its `default` feature turns on (crates-versions.ts
   * defaultEnabledDependencies): a build with default features has them, so `--precise` must meet
   * their requirements too (chrono 0.4.30's iana-time-zone). Absent on a record cached before it was read.
   */
  defaultDeps?: Record<string, string[]>;
  /**
   * version -> crate -> the name the release uses for it, where it renames one (`serde = { package =
   * "serde_core" }` in time 0.3.47): a feature named after the old crate turns on the renamed one.
   * Absent on a record cached before it was read (cargo-precise.ts reads such a record again).
   */
  renames?: Record<string, Record<string, string>>;
  /**
   * version -> the optional dependencies its default features name only weakly (`serde_core?/alloc`).
   * A build leaves them off, but Cargo's lockfile resolution brings them in (time 0.3.47's serde_core):
   * cargo-precise.ts counts them. Absent on a record cached before it was read.
   */
  weakDeps?: Record<string, string[]>;
}

/** npm's abbreviated document: per version, the fields fix paths read. */
interface NpmAbbreviatedDoc {
  versions?: Record<
    string,
    {
      deprecated?: unknown;
      dependencies?: Record<string, string>;
      optionalDependencies?: Record<string, string>;
      peerDependencies?: Record<string, string>;
      peerDependenciesMeta?: Record<string, { optional?: boolean } | undefined>;
      bundleDependencies?: unknown;
      bundledDependencies?: unknown;
      _hasShrinkwrap?: unknown;
    }
  >;
  "dist-tags"?: { latest?: string };
}

/** What an npm release ships inside its tarball instead of resolving it from the registry (releaseBundles). */
export interface ReleaseBundles {
  /** The dependencies it bundles (`bundleDependencies`, `bundledDependencies`; `true`: all of them). */
  bundled: string[];
  /** Whether it ships its own lockfile (`_hasShrinkwrap`: an npm-shrinkwrap.json the install follows). */
  shrinkwrap: boolean;
}

/** Per sources instance, what releaseDependencies kept of each release it read (P4, D6); releaseBundles reads it. */
const BUNDLES = new WeakMap<object, Map<string, ReleaseBundles>>();

/**
 * npm: what release `name@version` ships inside its tarball, which no registry lookup reads (`tap` 15 bundles its
 * own ws, browserslist and more; `npm` 8 bundles all of its dependencies). Only what `sources.releaseDependencies`
 * kept from the same document for the same release: it asks nothing itself, so a name refused there (a private
 * package) is never asked here either. Null when releaseDependencies has not read that release.
 */
export function releaseBundles(sources: FixPathSources, name: string, version: string): ReleaseBundles | null {
  return BUNDLES.get(sources)?.get(`${name}@${version}`) ?? null;
}

/** How long, and how many, npm documents are kept in memory between the lookups of one plan. */
const NPM_DOC_MEMORY_MS = 120_000;
const NPM_DOCS_KEPT = 16;

/**
 * Per published release of a parent: its requirements on one package, and whether it declares it
 * only as a peer (`peer`) or as a peer as well as a dependency (`alsoPeer`, npm). pnpm resolves
 * either kind as a peer, from the copy the project already has (vitest 4.1.12 kept vite 5.3.1).
 */
export type RequirementHistory = Record<string, { reqs: string[]; peer: boolean; alsoPeer?: true }>;

/**
 * How long, and how many, cache answers are also kept parsed in memory. A plan and a scan read the
 * same package's facts many times (every parent, lever and target check); each read parsed the
 * row again, a third of a fully cached scan's time (blind audit round 6). Shorter than any cache
 * TTL; the rows are registry and OSV facts that a minute does not change.
 */
const MEMO_MS = 60_000;
const MEMO_KEPT = 4_000;

/** Under the test suite a kept answer is frozen, so a caller that mutated a shared answer fails a test. */
function deepFreeze<T>(value: T): T {
  if (value && typeof value === "object" && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const v of Object.values(value as Record<string, unknown>)) deepFreeze(v);
  }
  return value;
}
const FREEZE_MEMO = Boolean(process.env.VITEST);

export class FixPathSources {
  private npmDocs = new Map<string, { at: number; doc: Promise<NpmAbbreviatedDoc | null>; settled: boolean }>();
  /** npm's "no such package", kept in this process for a short time (V5). */
  private readonly npmAbsent = new NotFoundMemory();
  private memo = new Map<string, { at: number; value: unknown }>();
  /** Advisory-list lookups in flight, so concurrent checks of one package make one request. */
  private advisoriesInFlight = new Map<string, Promise<AdvisoryRanges[] | null>>();

  constructor(
    private cache: LiveCache,
    private rateLimiter: RateLimiter,
  ) {}

  /** A live cache answer, parsed at most once a minute; null on a miss. Shared: callers never mutate it. */
  private readonly cached = <T>(key: string): T | null => {
    const kept = this.memo.get(key);
    if (kept && Date.now() - kept.at < MEMO_MS) return kept.value as T;
    const hit = this.cache.get<T>(key);
    if (hit !== null) this.remember(key, hit);
    else if (kept) this.memo.delete(key);
    return hit;
  }

  /** Cache an answer and keep it parsed. */
  private readonly store = (key: string, value: unknown, source: string, ttlSeconds: number): void => {
    this.cache.set(key, value, source, ttlSeconds);
    this.remember(key, value);
  }

  private readonly remember = (key: string, value: unknown): void => {
    this.memo.delete(key);
    this.memo.set(key, { at: Date.now(), value: FREEZE_MEMO ? deepFreeze(value) : value });
    while (this.memo.size > MEMO_KEPT) this.memo.delete(this.memo.keys().next().value!);
  }

  /**
   * A package's withdrawn releases from the cache alone, no request (fix round a1201, N1: the scan's
   * yank check reads every installed crate and PyPI project, so it reads the cache first and asks the
   * registry for a bounded few). crates.io: the sparse index's yanked releases; PyPI: the releases
   * whose every file is yanked, with the yank reason quoted. Undefined when nothing is cached.
   */
  readonly cachedWithdrawals = (ecosystem: OsvEcosystem, name: string): { withdrawn: string[]; withdrawnQuote: Record<string, string> } | undefined => {
    if (ecosystem === "crates.io") {
      const sparse = this.cached<CratesSparse>(`fixpath:v${CACHE_VERSION}:crates-sparse:${name}`);
      const yanks = sparse ? (sparse.yanked ?? []) : this.cached<string[]>(crateYanksKey(name));
      return yanks ? { withdrawn: yanks, withdrawnQuote: {} } : undefined;
    }
    if (ecosystem === "PyPI") {
      const facts = this.cached<{ withdrawn: string[]; withdrawnQuote: Record<string, string> }>(`fixpath:v${CACHE_VERSION}:pypi-facts:${name}`);
      return facts ? { withdrawn: facts.withdrawn, withdrawnQuote: facts.withdrawnQuote ?? {} } : undefined;
    }
    return undefined;
  };

  /**
   * A crate's yanked releases, from its sparse-index entry, keeping only that list (the scan's yank
   * check reads every installed crate; the whole record is kept for the fix paths' own reads only).
   * Null when the index could not be read or the request limit was reached.
   */
  readonly crateYanks = async (name: string): Promise<string[] | null> => {
    const cached = this.cachedWithdrawals("crates.io", name);
    if (cached) return cached.withdrawn;
    if (!this.rateLimiter.consume("yank-index")) return null;
    try {
      const res = await fetchWithTimeout(sparseIndexUrl(name), { headers: { "User-Agent": CRATES_USER_AGENT } }, TIMEOUT_MS);
      if (!res.ok) return null;
      const yanked: string[] = [];
      for (const line of (await res.text()).split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const entry = JSON.parse(line) as { name?: unknown; vers?: unknown; yanked?: unknown };
          // Another crate's index file says nothing of this crate's yanks (document-name.ts).
          if (namesAnotherPackage("crates.io", name, entry.name)) return null;
          if (entry.yanked === true && typeof entry.vers === "string") yanked.push(entry.vers);
        } catch {
          // a malformed line
        }
      }
      this.store(crateYanksKey(name), yanked, "crates", YANKS_TTL);
      return yanked;
    } catch {
      return null;
    }
  };

  /** Advisory lists to ask OSV.dev for again at their next read (a forced refresh). */
  private refreshDue = new Set<string>();

  /** Local state only, no lookup: the list is asked for again by the next `packageAdvisories` for it. */
  readonly refreshAdvisoriesOnNextRead = (ecosystem: OsvEcosystem, name: string): void => {
    this.refreshDue.add(advisoryListKey(ecosystem, name));
  };

  /**
   * When OSV.dev's cached answers were fetched, from the cache rows alone (nothing is asked): per
   * release, its batch answer (`answer`) and its package's advisory list (`list`), each null when the
   * cache holds none. dependency_check states how old the data behind a verdict is (audit C-3).
   * An arrow member, as every lookup here is (the private-guard test holds prototype lookups).
   */
  readonly advisoryFetchedAt = (releases: ReadonlyArray<{ ecosystem: OsvEcosystem; name: string; version: string }>): Array<{ answer: string | null; list: string | null }> => {
    const listKey = (r: { ecosystem: OsvEcosystem; name: string }) => advisoryListKey(r.ecosystem, r.name);
    const rows = this.cache.getStaleMany<unknown>([...new Set(releases.flatMap((r) => [osvCacheKey(r), listKey(r)]))]);
    return releases.map((r) => ({ answer: rows.get(osvCacheKey(r))?.fetchedAt ?? null, list: rows.get(listKey(r))?.fetchedAt ?? null }));
  };

  /** Every non-withdrawn OSV advisory for a package, as ranges; null when OSV could not be read. */
  async packageAdvisories(ecosystem: OsvEcosystem, name: string): Promise<AdvisoryRanges[] | null> {
    const key = advisoryListKey(ecosystem, name);
    const due = this.refreshDue.delete(key);
    const hit = this.cached<AdvisoryRanges[]>(key);
    if (hit && !due) return hit;
    const running = this.advisoriesInFlight.get(key);
    if (running) return running;
    // A list due for a refresh is replaced when the new one arrives; when it does not, the cached list stands.
    const lookup = this.fetchPackageAdvisories(key, ecosystem, name)
      .then((fresh) => fresh ?? (due ? hit : null))
      .finally(() => this.advisoriesInFlight.delete(key));
    this.advisoriesInFlight.set(key, lookup);
    return lookup;
  }

  // Arrow members, not methods: the private-guard test holds every prototype lookup to a guarded override.
  private readonly fetchPackageAdvisories = async (key: string, ecosystem: OsvEcosystem, name: string): Promise<AdvisoryRanges[] | null> => {
    if (!this.rateLimiter.consume("osv-package")) return null;
    const out: AdvisoryRanges[] = [];
    let token: string | undefined;
    try {
      for (let page = 0; page < MAX_OSV_PAGES; page++) {
        const res = await fetchWithTimeout(
          "https://api.osv.dev/v1/query",
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ package: { name, ecosystem }, ...(token ? { page_token: token } : {}) }),
          },
          TIMEOUT_MS,
        );
        if (!res.ok) return null;
        const body = (await res.json()) as { vulns?: OsvVulnerability[]; next_page_token?: string };
        for (const raw of body.vulns ?? []) {
          // Ids held to OSV's id shape where they enter (blind audit round 5; untrusted-text.ts osvAdvisoryId).
          const v = { ...raw, id: osvAdvisoryId(raw?.id), aliases: (raw?.aliases ?? []).map(osvAdvisoryId).filter(isOsvAdvisoryId) };
          const ranges = advisoryRanges(v, name, ecosystem);
          if (ranges) out.push(ranges);
        }
        token = body.next_page_token;
        if (!token) break;
      }
      if (token) return null; // more pages than the cap: an incomplete list cannot prove a version clean
    } catch {
      return null;
    }
    this.store(key, out, "osv", ADVISORY_TTL);
    return out;
  }

  /** Published, installable versions (not yanked); null when the registry could not be read or is not supported. */
  async publishedVersions(ecosystem: OsvEcosystem, name: string): Promise<string[] | null> {
    switch (ecosystem) {
      case "npm":
        return (await this.npmFacts(name))?.versions ?? null;
      case "crates.io":
        return (await this.cratesSparse(name))?.versions ?? null;
      case "PyPI":
        return (await this.pypiFacts(name))?.versions ?? null;
      case "Go":
        return this.goVersions(name);
      default:
        return null;
    }
  }

  /**
   * The requirements `parent@parentVersion` declares on `dep`, from the
   * registry: npm (pnpm lockfiles record none) and crates.io (Cargo.lock
   * records none). Null when unknown; [] when the parent declares none.
   *
   * Both are read from the parent's whole-package document (npm's abbreviated document, the
   * crates.io sparse index entry), never from a URL that names `parentVersion`: the registry
   * learns which package is asked about, not which version is installed.
   */
  async parentRequirements(ecosystem: OsvEcosystem, parent: string, parentVersion: string, dep: string): Promise<string[] | null> {
    if (ecosystem === "crates.io") {
      const sparse = await this.cratesSparse(parent);
      const deps = own(sparse?.reqs, parentVersion);
      return deps ? (own(deps, dep) ?? []).map((d) => d.req) : null;
    }
    if (ecosystem !== "npm") return null;
    const key = `fixpath:v${CACHE_VERSION}:npm-version-deps:${parent}@${parentVersion}`;
    let deps = this.cached<Record<string, string>>(key);
    if (!deps) {
      const release = (await this.npmDocument(parent))?.versions?.[parentVersion];
      // Unread, or a version the registry does not list: unknown, never "requires nothing".
      if (!release) return null;
      // Not peerDependencies, as in the 4DA app: a peer is resolved from whoever provides it
      // higher in the tree, so the parent's peer range does not decide which copy a refresh picks.
      deps = { ...release.optionalDependencies, ...release.dependencies };
      this.store(key, deps, "npm", VERSION_DEPS_TTL);
    }
    const req = own(deps, dep);
    return typeof req === "string" ? [req] : [];
  }

  /**
   * What every published release of `parent` requires of `dep`, from the
   * registry: version -> requirements (`reqs: []` when that release does not
   * depend on it). npm reads dependencies and optionalDependencies of the
   * abbreviated document (as `parentRequirements`), and, when neither holds
   * it, peerDependencies, flagged `peer`: npm 7+ installs a missing peer, so
   * moving a package into peerDependencies is not dropping it (readiness
   * review 2026-10-17, finding 10). crates.io: the sparse index. Null when
   * unknown or unsupported. Used to find the smallest parent release that
   * admits a clean version (audit H1).
   */
  async requirementHistory(ecosystem: OsvEcosystem, parent: string, dep: string): Promise<RequirementHistory | null> {
    if (ecosystem === "crates.io") {
      const sparse = await this.cratesSparse(parent);
      if (!sparse) return null;
      return Object.fromEntries(Object.entries(sparse.reqs).map(([v, deps]) => [v, { reqs: (own(deps, dep) ?? []).map((d) => d.req), peer: false }]));
    }
    if (ecosystem !== "npm") return null;
    // "-peers": entries written before `alsoPeer` existed never answer for it.
    const key = `fixpath:v${CACHE_VERSION}:npm-requirement-history-peers:${parent}:${dep}`;
    const hit = this.cached<RequirementHistory>(key);
    if (hit) return hit;
    const doc = await this.npmDocument(parent);
    if (!doc) return null;
    const out: RequirementHistory = {};
    for (const [version, m] of Object.entries(doc.versions ?? {})) {
      const req = own(m?.dependencies, dep) ?? own(m?.optionalDependencies, dep);
      const peer = own(m?.peerDependencies, dep);
      out[version] =
        typeof req === "string"
          ? { reqs: [req], peer: false, ...(typeof peer === "string" ? { alsoPeer: true as const } : {}) }
          : typeof peer === "string"
            ? { reqs: [peer], peer: true }
            : { reqs: [], peer: false };
    }
    this.store(key, out, "npm", VERSIONS_TTL);
    return out;
  }

  /**
   * npm: every dependency release `name@version` declares (dependencies and optionalDependencies,
   * name -> range), from the same cached document and record as parentRequirements; null when unread.
   */
  async releaseDependencies(name: string, version: string): Promise<Record<string, string> | null> {
    const key = `fixpath:v${CACHE_VERSION}:npm-release-deps:${name}@${version}`;
    const kept = (bundles: ReleaseBundles) => (BUNDLES.get(this) ?? BUNDLES.set(this, new Map()).get(this)!).set(`${name}@${version}`, bundles);
    const hit = this.cached<{ deps: Record<string, string>; bundles: ReleaseBundles }>(key);
    if (hit) {
      kept(hit.bundles);
      return hit.deps;
    }
    const release = (await this.npmDocument(name))?.versions?.[version];
    if (!release) return null;
    const deps = { ...release.optionalDependencies, ...release.dependencies };
    // Kept with the dependencies, from the same document (P4, D6): read by releaseBundles, which asks nothing itself.
    const declared = release.bundleDependencies ?? release.bundledDependencies;
    const bundled = declared === true ? Object.keys(release.dependencies ?? {}) : Array.isArray(declared) ? declared.filter((n): n is string => typeof n === "string") : [];
    const bundles = { bundled, shrinkwrap: release._hasShrinkwrap === true };
    this.store(key, { deps, bundles }, "npm", VERSION_DEPS_TTL);
    kept(bundles);
    return deps;
  }

  /**
   * npm: the peer ranges release `name@version` declares itself (name -> range), and which of them
   * it marks optional. A target whose own peer range excludes what the project installs does not
   * install beside it: terser-webpack-plugin 5.3.17 declares webpack "^5.1.0", and `npm install` in
   * axios v1.4.0, which declares webpack 4, ended in ERESOLVE (Track C, 2026-12-01, finding C4).
   * Read from the package's whole document, as every other release fact; null when unread.
   */
  async peerRanges(name: string, version: string): Promise<{ peers: Record<string, string>; optional: string[] } | null> {
    const key = `fixpath:v${CACHE_VERSION}:npm-version-peers:${name}@${version}`;
    const hit = this.cached<{ peers: Record<string, string>; optional: string[] }>(key);
    if (hit) return hit;
    const release = (await this.npmDocument(name))?.versions?.[version];
    if (!release) return null;
    const peers = Object.fromEntries(Object.entries(release.peerDependencies ?? {}).filter(([, r]) => typeof r === "string"));
    const optional = Object.entries(release.peerDependenciesMeta ?? {}).filter(([, m]) => m?.optional === true).map(([n]) => n);
    const out = { peers, optional };
    this.store(key, out, "npm", VERSION_DEPS_TTL);
    return out;
  }

  /**
   * npm: the peer ranges one locked release declares, from that release's own manifest
   * (`registry.npmjs.org/<name>/<version>`, a few KB, not the package's whole document): read for
   * every entry of an npm lockfile of version 1, which records no peers, to know whether npm 7 and
   * later add a missing one on their first command (upgrade-plan-old-lockfiles.ts). Its own bucket,
   * as npm itself reads every locked package. Null when it could not be read.
   */
  async lockedReleasePeers(name: string, version: string): Promise<{ peers: Record<string, string>; optional: string[] } | null> {
    const key = `fixpath:v${CACHE_VERSION}:npm-locked-peers:${name}@${version}`;
    const hit = this.cached<{ peers: Record<string, string>; optional: string[] }>(key);
    if (hit) return hit;
    if (!this.rateLimiter.consume("lockfile-peers")) return null;
    try {
      const res = await fetchWithTimeout(`https://registry.npmjs.org/${name.startsWith("@") ? `@${encodeURIComponent(name.slice(1))}` : encodeURIComponent(name)}/${encodeURIComponent(version)}`, { headers: { Accept: "application/json" } }, TIMEOUT_MS);
      if (!res.ok) return null;
      const release = (await res.json()) as { name?: unknown; peerDependencies?: Record<string, unknown>; peerDependenciesMeta?: Record<string, { optional?: boolean } | undefined> };
      if (namesAnotherPackage("npm", name, release?.name)) return null;
      const peers = Object.fromEntries(Object.entries(release.peerDependencies ?? {}).filter((e): e is [string, string] => typeof e[1] === "string"));
      const optional = Object.entries(release.peerDependenciesMeta ?? {}).filter(([, m]) => m?.optional === true).map(([n]) => n);
      const out = { peers, optional };
      this.store(key, out, "npm", VERSION_DEPS_TTL);
      return out;
    } catch {
      return null;
    }
  }

  /**
   * One npm abbreviated document per package, shared by the release facts and the requirement
   * history of a plan (a parent's document was downloaded twice: NodeGoat's mongodb, ~600
   * releases). Kept in memory for a short while, at most a few at a time; a failure is not kept.
   */
  private npmDocument(name: string): Promise<NpmAbbreviatedDoc | null> {
    const now = Date.now();
    for (const [n, e] of this.npmDocs) if (now - e.at > NPM_DOC_MEMORY_MS) this.npmDocs.delete(n);
    const hit = this.npmDocs.get(name);
    if (hit) return hit.doc;
    // V5: "not on the registry" is kept like any answer, for a short time (npm-packument.ts NOT_FOUND_TTL_SECONDS).
    if (this.npmAbsent.has(name)) return Promise.resolve(null);
    if (!this.rateLimiter.consume("fixpath-registry")) return Promise.resolve(null);
    const doc = (async (): Promise<NpmAbbreviatedDoc | null> => {
      try {
        const res = await fetchWithTimeout(
          `https://registry.npmjs.org/${encodeURIComponent(name)}`,
          { headers: { Accept: "application/vnd.npm.install-v1+json" } },
          TIMEOUT_MS,
        );
        if (res.status === 404) this.npmAbsent.add(name);
        if (!res.ok) return null;
        const document = (await res.json()) as NpmAbbreviatedDoc;
        // Another package's document is no answer about this one: unread, as any failed read (document-name.ts).
        return namesAnotherPackage("npm", name, (document as { name?: unknown } | null)?.name) ? null : document;
      } catch {
        return null;
      }
    })();
    const entry = { at: now, doc, settled: false };
    this.npmDocs.set(name, entry);
    void doc.then((d) => {
      entry.settled = true;
      if (d === null && this.npmDocs.get(name) === entry) this.npmDocs.delete(name);
    });
    // Only settled documents are let go: dropping one still in flight made the next caller fetch it
    // again (a cold scan fetched express four times: blind audit round 6).
    for (const [n, e] of this.npmDocs) {
      if (this.npmDocs.size <= NPM_DOCS_KEPT) break;
      if (e.settled) this.npmDocs.delete(n);
    }
    return doc;
  }

  /**
   * Release facts for a parent or a fix target: what is installable, what is
   * deprecated or yanked, and the latest release. Null when the registry
   * could not be read or is not supported.
   */
  async releaseFacts(ecosystem: OsvEcosystem, name: string): Promise<PackageReleaseFacts | null> {
    if (ecosystem === "npm") return this.npmFacts(name);
    const highest = (versions: string[]) =>
      versions.filter((v) => !isPrereleaseVersion(v, ecosystem)).sort((a, b) => compareVersions(a, b, ecosystem)).pop() ?? null;
    if (ecosystem === "crates.io") {
      const sparse = await this.cratesSparse(name);
      if (!sparse) return null;
      const yanked = sparse.yanked ?? [];
      const withdrawnWhy = Object.fromEntries(yanked.map((v) => [v, withdrawalText("crates.io", v)]));
      return { versions: sparse.versions, withdrawn: yanked, withdrawnWhy, latest: highest(sparse.versions), deprecatedLatest: null };
    }
    if (ecosystem === "PyPI") {
      const facts = await this.pypiFacts(name);
      return facts ? { ...facts, latest: highest(facts.versions), deprecatedLatest: null } : null;
    }
    // Go: `retract` lives in the newest version's go.mod, which is not read (as in the 4DA app).
    const versions = await this.publishedVersions(ecosystem, name);
    if (!versions) return null;
    return { versions, withdrawn: [], withdrawnWhy: {}, latest: highest(versions), deprecatedLatest: null };
  }

  /**
   * npm's abbreviated document: versions without READMEs, with each
   * version's `deprecated` message. A withdrawn release is never offered as a
   * fix target: lodash 4.18.0 ("Bad release. Please use lodash@4.17.21
   * instead.") was recommended by vulnerability_scan (audit B-8, 2026-10-12).
   * Withdrawn means the app's rule (withdrawn-releases.ts): a deprecated
   * release with a later clean one on its caret line. A whole-major notice
   * (glob, tar 6.x) withdraws nothing, or glob 10.4.5 is sent to 12.0.0.
   */
  private async npmFacts(name: string): Promise<PackageReleaseFacts | null> {
    const key = `fixpath:v${CACHE_VERSION}:npm-facts:${name}`;
    const hit = this.cached<PackageReleaseFacts>(key);
    if (hit) return hit;
    const doc = await this.npmDocument(name);
    if (!doc) return null;
    const versions = doc.versions ?? {};
    const latest = doc["dist-tags"]?.latest ?? null;
    const deprecation = Object.fromEntries(Object.entries(versions).map(([v, m]) => [v, m?.deprecated]));
    // The shared rule, plus the releases a maintainer deprecated by themselves on a line that says
    // something else (lodash.template 4.18.0, "Bad release", in a package retired whole: audit M6).
    const withdrawn = [...new Set([...npmExcludedVersions(deprecation, latest), ...npmFlaggedReleases(deprecation, latest)])];
    const out = new Set(withdrawn);
    const message = (v: string) => (typeof versions[v]?.deprecated === "string" ? quoteThirdParty(versions[v].deprecated as string) || "deprecated" : null);
    const noticed = Object.keys(versions).filter((v) => !out.has(v) && isNpmDeprecated(versions[v]?.deprecated));
    const heldSpecs: Record<string, Record<string, string>> = {};
    for (const [v, m] of Object.entries(versions)) {
      const held = heldSpecsOf(m?.dependencies, m?.optionalDependencies);
      if (Object.keys(held).length > 0) heldSpecs[v] = held;
    }
    const facts: PackageReleaseFacts = {
      versions: Object.keys(versions).filter((v) => !out.has(v)),
      withdrawn,
      withdrawnWhy: Object.fromEntries(withdrawn.map((v) => [v, withdrawalText("npm", v, message(v))])),
      withdrawnQuote: Object.fromEntries(withdrawn.flatMap((v) => (message(v) ? [[v, message(v)!]] : []))),
      latest,
      deprecatedLatest: latest && isNpmDeprecated(versions[latest]?.deprecated) ? (message(latest) ?? "deprecated") : null,
      ...(noticed.length > 0 ? { lineNotices: Object.fromEntries(noticed.map((v) => [v, message(v) ?? "deprecated"])) } : {}),
      heldSpecs,
    };
    this.store(key, facts, "npm", VERSIONS_TTL);
    return facts;
  }

  /** A crate's sparse-index record: versions and per-version dependency requirements. */
  async cratesSparse(name: string, fresh = false): Promise<CratesSparse | null> {
    const key = `fixpath:v${CACHE_VERSION}:crates-sparse:${name}`;
    const hit = fresh ? null : this.cached<CratesSparse>(key);
    if (hit) return hit;
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(sparseIndexUrl(name), { headers: { "User-Agent": CRATES_USER_AGENT } }, TIMEOUT_MS);
      if (!res.ok) return null;
      const out: CratesSparse = { versions: [], yanked: [], reqs: {}, rustVersions: {}, links: {}, defaultDeps: {}, renames: {}, weakDeps: {} };
      for (const line of (await res.text()).split("\n")) {
        if (!line.trim()) continue;
        try {
          const entry = JSON.parse(line) as {
            name?: unknown;
            vers: string;
            yanked?: boolean;
            deps?: Array<{ name: string; req: string; kind?: string | null; package?: string; optional?: boolean }>;
            features?: unknown;
            features2?: unknown;
            rust_version?: unknown;
            links?: unknown;
          };
          // Another crate's index file: unread, and never kept (document-name.ts).
          if (namesAnotherPackage("crates.io", name, entry.name)) return null;
          if (!entry.yanked) out.versions.push(entry.vers);
          else out.yanked!.push(entry.vers);
          const offered = releaseFeatureNames(entry);
          if (offered) (out.features ??= {})[entry.vers] = offered;
          // A Rust version as Cargo writes one ("1.64", "1.67.1"); anything else is not kept.
          if (typeof entry.rust_version === "string" && /^\d{1,4}\.\d{1,4}(?:\.\d{1,4})?$/.test(entry.rust_version.trim())) out.rustVersions![entry.vers] = entry.rust_version.trim();
          if (typeof entry.links === "string" && entry.links.length > 0 && entry.links.length <= 128) out.links![entry.vers] = entry.links;
          // Features name a dependency by the name the crate uses; reqs key it by the crate's own name.
          const optional = new Map((entry.deps ?? []).filter((d) => d.optional === true).map((d) => [d.name, d.package ?? d.name] as const));
          const byDefault = [...defaultEnabledDependencies(entry as Parameters<typeof defaultEnabledDependencies>[0])].filter((d) => optional.has(d)).map((d) => optional.get(d)!);
          if (byDefault.length > 0) out.defaultDeps![entry.vers] = byDefault;
          const weak = [...weakDefaultDependencies(entry)].filter((d) => optional.has(d)).map((d) => optional.get(d)!);
          if (weak.length > 0) out.weakDeps![entry.vers] = weak;
          // Keyed by crate name, with no prototype: a crate named `constructor` is a name like any other. On a plain
          // object `reqs[crate] ??= []` found Object.prototype's member, the push threw, and the release's whole
          // index line was dropped as malformed (review 9, the class of F1).
          const reqs: Record<string, CrateDepReq[]> = Object.create(null) as Record<string, CrateDepReq[]>;
          for (const d of entry.deps ?? []) {
            if (d.kind === "dev") continue;
            const crate = d.package ?? d.name;
            (reqs[crate] ??= []).push({ req: d.req, optional: d.optional === true });
            if (d.package && d.package !== d.name) (out.renames![entry.vers] ??= {})[crate] = d.name;
          }
          out.reqs[entry.vers] = reqs;
        } catch {
          // a malformed line
        }
      }
      this.store(key, out, "crates", VERSIONS_TTL);
      return out;
    } catch {
      return null;
    }
  }

  /**
   * PyPI's JSON API: every release with files; one whose every file is yanked is withdrawn
   * (PEP 592, the app's `parse_pypi`). A release with no files cannot be installed and is not listed.
   */
  private async pypiFacts(
    name: string,
  ): Promise<{ versions: string[]; withdrawn: string[]; withdrawnWhy: Record<string, string>; withdrawnQuote: Record<string, string>; requiresPython?: Record<string, string> } | null> {
    const key = `fixpath:v${CACHE_VERSION}:pypi-facts:${name}`;
    const hit = this.cached<{ versions: string[]; withdrawn: string[]; withdrawnWhy: Record<string, string>; withdrawnQuote: Record<string, string>; requiresPython?: Record<string, string> }>(key);
    if (hit) return hit;
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(`https://pypi.org/pypi/${encodeURIComponent(name)}/json`, {}, TIMEOUT_MS);
      if (!res.ok) return null;
      const doc = (await res.json()) as { info?: { name?: unknown }; releases?: Record<string, Array<{ yanked?: boolean; yanked_reason?: string | null; requires_python?: string | null }>> };
      if (namesAnotherPackage("PyPI", name, doc?.info?.name)) return null;
      const out = { versions: [] as string[], withdrawn: [] as string[], withdrawnWhy: {} as Record<string, string>, withdrawnQuote: {} as Record<string, string>, requiresPython: {} as Record<string, string> };
      for (const [version, files] of Object.entries(doc.releases ?? {})) {
        if (!Array.isArray(files) || files.length === 0) continue;
        const python = files.find((f) => typeof f.requires_python === "string" && f.requires_python.trim() !== "")?.requires_python;
        if (python) out.requiresPython[version] = python.trim();
        if (files.every((f) => f.yanked === true)) {
          out.withdrawn.push(version);
          const reason = files.find((f) => f.yanked_reason)?.yanked_reason ?? null;
          out.withdrawnWhy[version] = withdrawalText("PyPI", version, reason);
          const quoted = quoteThirdParty(reason);
          if (quoted) out.withdrawnQuote[version] = quoted;
        } else {
          out.versions.push(version);
        }
      }
      this.store(key, out, "pypi", VERSIONS_TTL);
      return out;
    } catch {
      return null;
    }
  }

  /**
   * PyPI: what one published release declares it requires (`info.requires_dist`, PEP 508 strings),
   * for the parents a uv.lock or a compiled requirements file names without their requirement.
   * [] when it declares none; null when the registry could not be read.
   */
  async pypiRequiresDist(name: string, version: string): Promise<string[] | null> {
    const key = `fixpath:v${CACHE_VERSION}:pypi-requires:${name}@${version}`;
    const hit = this.cached<string[]>(key);
    if (hit) return hit;
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(`https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`, {}, TIMEOUT_MS);
      if (!res.ok) return null;
      const doc = (await res.json()) as { info?: { name?: unknown; requires_dist?: unknown } };
      if (namesAnotherPackage("PyPI", name, doc?.info?.name)) return null;
      const list = Array.isArray(doc.info?.requires_dist) ? (doc.info!.requires_dist as unknown[]).filter((r): r is string => typeof r === "string") : [];
      this.store(key, list, "pypi", VERSION_DEPS_TTL);
      return list;
    } catch {
      return null;
    }
  }

  /**
   * Whether the registry serves exactly `name@version`: asked by name, not read from a list. For a
   * fix target above every release the registry listed (an advisory's fixed version the list has
   * not caught up with, or one that was never published for this package or module path). Null
   * when the registry could not be asked or is not one of the four read here.
   */
  async versionExists(ecosystem: OsvEcosystem, name: string, version: string): Promise<boolean | null> {
    const key = `fixpath:v${CACHE_VERSION}:exists:${ecosystem}:${name}@${version}`;
    const hit = this.cached<{ exists: boolean }>(key);
    if (hit) return hit.exists;
    let url: string;
    switch (ecosystem) {
      case "npm":
        url = `https://registry.npmjs.org/${encodeURIComponent(name)}/${encodeURIComponent(version)}`;
        break;
      case "PyPI":
        url = `https://pypi.org/pypi/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`;
        break;
      case "Go":
        // OSV's Go versions carry no `v`; the proxy's do.
        url = `https://proxy.golang.org/${escapeModulePath(name)}/@v/${escapeModulePath(version.startsWith("v") ? version : `v${version}`)}.info`;
        break;
      case "crates.io": {
        // The sparse index is the whole list: read it again rather than from the cached copy.
        const sparse = await this.cratesSparse(name, true);
        if (!sparse) return null;
        const exists = [...sparse.versions, ...(sparse.yanked ?? [])].includes(version);
        this.store(key, { exists }, "crates", exists ? VERSION_DEPS_TTL : ABSENT_TTL);
        return exists;
      }
      default:
        return null;
    }
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(url, { headers: { Accept: "application/json" } }, TIMEOUT_MS);
      // 404 (and the Go proxy's 410 Gone) is the answer "no such version"; anything else is no answer.
      let exists = res.ok ? true : res.status === 404 || res.status === 410 ? false : null;
      // Nor is a document for another package (document-name.ts; the Go proxy's `.info` names no module).
      if (exists && ecosystem !== "Go") {
        const doc = (await res.json().catch(() => null)) as { name?: unknown; info?: { name?: unknown } } | null;
        if (namesAnotherPackage(ecosystem, name, ecosystem === "npm" ? doc?.name : doc?.info?.name)) exists = null;
      }
      if (exists !== null) this.store(key, { exists }, ecosystem === "npm" ? "npm" : ecosystem === "PyPI" ? "pypi" : "go", exists ? VERSION_DEPS_TTL : ABSENT_TTL);
      return exists;
    } catch {
      return null;
    }
  }

  /**
   * The `go` directive of one module version's go.mod, from the proxy (`@v/<v>.mod`): the oldest Go
   * that builds it. x/text v0.41.0 says `go 1.25.0`, so `go get` on a Go 1.24 toolchain refuses it
   * with GOTOOLCHAIN=local and raises the directive otherwise. "" when the go.mod was read and
   * declares none (any Go builds it); null when it could not be read, which says nothing either way.
   */
  async goDirective(module: string, version: string): Promise<string | null> {
    const v = version.startsWith("v") ? version : `v${version}`;
    const key = `fixpath:v${CACHE_VERSION}:go-directive:${module}@${v}`;
    const hit = this.cached<{ go: string | null }>(key);
    // Only a go.mod that was read is kept: a kept null is "declares none".
    if (hit) return hit.go ?? "";
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(`https://proxy.golang.org/${escapeModulePath(module)}/@v/${escapeModulePath(v)}.mod`, {}, TIMEOUT_MS);
      if (!res.ok) return null;
      const goMod = await res.text();
      if (goModOfAnotherModule(module, goMod)) return null;
      const go = /^go\s+(\d+\.\d+(?:\.\d+)?)\s*$/m.exec(goMod)?.[1] ?? null;
      this.store(key, { go }, "go", VERSION_DEPS_TTL);
      return go ?? "";
    } catch {
      return null;
    }
  }

  /** The versions the Go proxy lists for a module path (no `v`), or null: for naming where another major lives. */
  async goModuleVersions(module: string): Promise<string[] | null> {
    return this.goVersions(module);
  }

  private async goVersions(name: string): Promise<string[] | null> {
    const key = `fixpath:v${CACHE_VERSION}:go-versions:${name}`;
    const hit = this.cached<string[]>(key);
    if (hit) return hit;
    if (!this.rateLimiter.consume("fixpath-registry")) return null;
    try {
      const res = await fetchWithTimeout(`https://proxy.golang.org/${escapeModulePath(name)}/@v/list`, {}, TIMEOUT_MS);
      if (!res.ok) return null;
      // OSV's Go ranges carry no `v`.
      const versions = (await res.text()).split("\n").map((v) => v.trim().replace(/^v/, "")).filter(Boolean);
      this.store(key, versions, "go", VERSIONS_TTL);
      return versions;
    } catch {
      return null;
    }
  }
}

function sparseIndexUrl(name: string): string {
  const n = name.toLowerCase();
  switch (n.length) {
    case 1: return `https://index.crates.io/1/${n}`;
    case 2: return `https://index.crates.io/2/${n}`;
    case 3: return `https://index.crates.io/3/${n[0]}/${n}`;
    default: return `https://index.crates.io/${n.slice(0, 2)}/${n.slice(2, 4)}/${n}`;
  }
}

// ---------------------------------------------------------------------------
// Analysis
// ---------------------------------------------------------------------------

export type FixTargetResult = CleanTarget & {
  /** No target and a malicious landing: "<pkg> is flagged malicious (<id>): remove or replace <pkg>" (#994 review). */
  landingNote?: string;
  /**
   * True when the package's advisories could not be read (OSV /v1/query
   * failed) but the registry could: `target` is then only the smallest
   * installable release at or above the highest per-advisory fix, which is
   * deprecated, yanked or unpublished (`floorWithdrawn` says which). It is
   * NOT checked against the package's other advisories; callers report the
   * fix as checked against the installed version's advisories only.
   */
  advisoriesUnread?: boolean;
  /**
   * Set with `advisoriesUnread` when the target was worked out from the package's advisory list but
   * OSV.dev's batch query did not confirm it (batch-confirm.ts): why, in words (blind audit round 5).
   */
  unconfirmed?: string;
  /**
   * True when the package's registry could not be read: withdrawn (yanked, deprecated) releases
   * were not checked, and the target comes from the advisory data alone, as before FX-H5.
   */
  registryUnread?: boolean;
  /** The registry's words for each `withheld` release and each withdrawn line fix. */
  withheldWhy?: Record<string, string>;
  /**
   * Fixed versions the advisories name that the registry, asked for each by name, does not serve
   * for this exact package or module path (audit 2026-11-11, M6: go.etcd.io/etcd was sent to
   * "v3.4.44", which the Go proxy does not have: major 3 is the module go.etcd.io/etcd/v3). Never
   * the target; they are in `withheld`, and `withheldWhy` says where the fix lives when that is known.
   */
  absent?: string[];
  /**
   * Per-advisory fixes the registry withdrew, keyed by that fix: the release to take instead
   * (`fix: null` when none past it is known) and the withdrawn ones passed (installableFix).
   */
  lineFixes?: Record<string, { fix: string | null; withheld: string[] }>;
  /**
   * npm: the target carries a deprecation notice the withdrawal rule keeps (one on its whole line,
   * no later release on the line free of it: glob 10.5.0, "Old versions of glob are not
   * supported"). It stays the target, the smallest fix without a major upgrade, and every tool
   * says it is deprecated, as dependency_check does with `review` (final release audit 7f).
   */
  targetNotice?: string;
  /** The package's malware advisories (#981 rule a): a release one affects is never the target. */
  malware?: string[];
  /**
   * npm (audit 6.2.5 D-4): the release the package's own advisories pointed at, passed because a
   * dependency it holds (an exact pin, or a narrow range whose newest release is affected) brings
   * an advisory in; `heldPast` names each release passed and why. `target` is then the smallest
   * later release on that line whose own advisories AND held dependencies are clean.
   */
  heldFrom?: string;
  heldPast?: Array<{ version: string; affected: HeldDependency[] }>;
  /**
   * The target holds an affected dependency and no later release searched (`searched`) clears it: not a
   * clean fix. `unchecked`: the releases in `searched` whose held dependencies could not be judged,
   * neither clean nor affected (4DA `HeldOutcome::Blocked.unchecked`, #1039).
   */
  heldBlocked?: { affected: HeldDependency[]; searched: string[]; unchecked?: string[] };
  /** Whether the target's held dependencies are affected could not be checked, and why: not a clean fix either. */
  heldUnchecked?: string;
  /**
   * crates.io, PyPI (required-targets.ts): the target's own requirements carry advisories (a
   * requirement whose newest admitted release, or pin, is affected): not a clean fix. `examined`:
   * how many requirements were judged.
   */
  requiresAffected?: { affected: HeldDependency[]; examined: number };
  /** crates.io, PyPI: what the target requires was not examined, and why: not a clean fix either. */
  requiresUnchecked?: string;
  /**
   * Go: the target's go.mod sets minimum versions that carry advisories. Minimums are raised in the
   * project's own go.mod after upgrading, so the target stays a fix and carries this as a caveat.
   */
  requiresMinimums?: { affected: HeldDependency[]; examined: number };
  /** Go: what the target's go.mod requires was not examined, and why: the target stays, with that said. */
  requiresMinimumsUnchecked?: string;
  /** The newest stable release no advisory leaves unclean, when it is above `target` (withLineFacts). */
  newestSafe?: string;
  /** No release on the installed version's line above it clears every advisory: `target` is on the nearest later line that has one (withLineFacts). */
  lineDead?: true;
  /**
   * With `lineDead`: whether the installed line has any stable release above the installed one at
   * all. event-stream 3.3.6 is the last 3.x, so "no 3.x release after 3.3.6 exists" is the fact,
   * not "none clears every advisory" (pre-publish round 10, W6).
   */
  lineHasLater?: true;
  /**
   * With `lineDead`: the newest release on the installed line BELOW the installed one that no known
   * advisory affects, a downgrade. event-stream 3.3.5 is clean (GHSA-mh6f-8j2x-4483 affects 3.3.6
   * only), and "no 3.x release clears every advisory" denied it (pre-publish round 10, W6). Its
   * presence alone stops that claim; it is named clean only once `confirmed` (OSV.dev's batch query,
   * batch-confirm.ts) and `heldClean` (npm: what it exact-pins or narrowly ranges, held-targets.ts;
   * true elsewhere, and for an npm release that holds nothing).
   */
  lineDowngrade?: { version: string; confirmed: boolean; heldClean: boolean };
};

/**
 * Whether a checked target may be reported as checked against every advisory (fix_checked
 * `all_advisories`): its own advisories were read, and, for npm, what it installs at a fixed
 * version was judged clean (audit 6.2.5 D-4).
 */
export function targetCheckedAll(clean: FixTargetResult): boolean {
  return !clean.advisoriesUnread && !clean.heldBlocked && clean.heldUnchecked === undefined && !clean.requiresAffected && clean.requiresUnchecked === undefined;
}

/** Whether what the target holds or requires makes it not a clean fix, or was not judged (held and required checks). */
export function targetUnclean(clean: FixTargetResult): boolean {
  return Boolean(clean.heldBlocked) || clean.heldUnchecked !== undefined || Boolean(clean.requiresAffected) || clean.requiresUnchecked !== undefined;
}

/** A target above every release the registry listed (CleanTarget.aboveListed), in plain words. */
export function aboveListedText(target: string): string {
  return `${target} is an advisory's fixed version newer than every release the registry listed when it was read: confirm it is published before pinning it`;
}

/** A reason heldNote writes for a target that is not a clean fix (heldBlocked / heldUnchecked): the plan summary counts those rows apart. */
export const HELD_UNCLEAN_REASON = /is NOT a clean fix: confirm a release with dependency_check before pinning it|(?:exact-pins or narrowly ranges|holds) are affected was NOT CHECKED \(|itself requires was not examined \(/;

/**
 * The words for a target's held dependencies (FixTargetResult.heldFrom / heldBlocked / heldUnchecked)
 * or, on Go, crates.io and PyPI, its requirements (requiresAffected / requiresUnchecked), or null
 * when there is nothing to say.
 */
export function heldNote(clean: FixTargetResult, ecosystem = ""): string | null {
  if (clean.heldFrom && clean.heldPast && clean.heldPast.length > 0 && clean.target) {
    const [first, ...rest] = clean.heldPast;
    const names = [...new Set(rest.flatMap((p) => p.affected.map((d) => d.name)))];
    const later = rest.length === 0
      ? ""
      : `; ${rest.length === 1 ? rest[0].version : `${rest.length} later releases (${rest[0].version} to ${rest[rest.length - 1].version})`} still bring${rest.length === 1 ? "s" : ""} in an affected ${names.join(", ")}`;
    return `${heldText(first.version, first.affected)}${later}; so ${clean.target}, the smallest later release on its line whose own advisories and held dependencies are clean`;
  }
  if (clean.heldBlocked && clean.target) {
    const last = clean.heldBlocked.searched[clean.heldBlocked.searched.length - 1];
    const upTo = last && last !== clean.target ? `up to ${last} ` : "";
    const unchecked = clean.heldBlocked.unchecked ?? [];
    const partial = unchecked.length > 0 ? `, of the releases that could be checked (${andList(unchecked)} NOT CHECKED)` : "";
    // "later": only the target and the releases after it were searched; an earlier one is not denied (W6).
    return `${heldText(clean.target, clean.heldBlocked.affected)}; no later release on its line ${upTo}that its own advisories leave clean clears ${clean.heldBlocked.affected.length === 1 ? "it" : "them"}${partial}, so ${clean.target} is NOT a clean fix: confirm a release with dependency_check before pinning it`;
  }
  if (clean.heldUnchecked !== undefined && clean.target) {
    return `whether the dependencies ${clean.target} holds are affected was NOT CHECKED (${clean.heldUnchecked}): confirm it with dependency_check before pinning it`;
  }
  return requiresNote(clean, ecosystem);
}

/**
 * The minimal clean target for one installed copy, or null when neither the
 * advisories nor anything that changes the answer could be read.
 *
 * Advisories unreadable, registry readable (audit H5: OSV /v1/query down):
 * a deprecated or yanked release is still never the target. lodash 4.17.20
 * went to 4.18.0 ("Bad release") because the whole check was skipped; the
 * registry facts alone move it to 4.18.1, flagged `advisoriesUnread`.
 *
 * With no per-advisory fix at all (advisories that give only `last_affected`,
 * audit A6), and the installed version known, the registry is asked for the
 * first published release above the installed one that no known advisory
 * affects: a fix candidate the advisories never named, flagged
 * `noAdvisoryFix`, instead of "no fix".
 */
export async function cleanFixTarget(
  sources: FixPathSources,
  ecosystem: OsvEcosystem,
  name: string,
  perAdvisoryFixes: string[],
  installed?: string | null,
  /** The advisory ids OSV's batch query named for the installed copy: the package's list must hold each (listCovers). */
  knownIds: readonly string[] = [],
): Promise<FixTargetResult | null> {
  await yieldIfDue();
  if (perAdvisoryFixes.length === 0 && !installed) return null;
  const [listed, facts] = await Promise.all([
    sources.packageAdvisories(ecosystem, name),
    sources.releaseFacts(ecosystem, name),
  ]);
  // A list that leaves out an advisory the batch query named is incomplete: read as unread (audit H5).
  const advisories = listed && listCovers(listed, knownIds) ? listed : null;
  if (!advisories && !facts && perAdvisoryFixes.length > 0 && WITHDRAWALS_READ.has(ecosystem)) {
    // Neither OSV's list nor the registry answered: the highest per-advisory fix stands, checked
    // against the installed version's advisories only, and the answer says the withdrawal check
    // did not run (lodash 4.18.0, "Bad release", went out with no word of it: final audit 7a).
    const floor = maxVersion(perAdvisoryFixes, ecosystem) ?? perAdvisoryFixes[0];
    return { target: floor, basis: "advisory_fixes", floor, floorAffectedBy: [], stillAffectedBy: [], unfixable: [], withheld: [], advisoriesUnread: true, registryUnread: true };
  }
  if (!advisories) return perAdvisoryFixes.length > 0 && facts ? registryOnlyTarget(sources, ecosystem, name, perAdvisoryFixes, facts) : null;
  // Every release the registry lists, the withdrawn ones included so the result can name them;
  // `excluded` keeps them from ever being the target (FX-H5).
  const published = facts ? [...facts.versions, ...facts.withdrawn] : null;
  const excluded = facts?.withdrawn ?? [];
  const malware = advisories.filter((a) => a.malware).map((a) => a.id);
  if (perAdvisoryFixes.length > 0) {
    const { clean, absent } = await publishedTarget(sources, ecosystem, name, (gone) =>
      smallestCleanVersion({ ecosystem, fixes: perAdvisoryFixes, advisories, published, excluded, installed, absent: gone }),
    );
    if (!clean) return null;
    if (malware.length > 0) Object.assign(clean, { malware });
    if (clean.target === null && clean.maliciousLanding) Object.assign(clean, { landingNote: malwareText(name, clean.maliciousLanding) });
    const result: FixTargetResult = { ...clean, ...(facts?.withdrawn.includes(clean.floor) ? { floorWithdrawn: true } : {}), ...(absent.length > 0 ? { absent } : {}) };
    const absentWhy = await absentReasons(sources, ecosystem, name, absent);
    // The answer that waits on OSV.dev's word for its target (CleanTarget.ifConfirmed) carries the same registry facts.
    if (clean.ifConfirmed) result.ifConfirmed = withRegistryFacts(name, { ...result, ...clean.ifConfirmed, unreadable: undefined, ifConfirmed: undefined }, ecosystem, perAdvisoryFixes, advisories, facts, absentWhy);
    return withLineFacts(withRegistryFacts(name, result, ecosystem, perAdvisoryFixes, advisories, facts, absentWhy), ecosystem, advisories, facts, installed);
  }
  // Only a registry list can show a release past a last_affected bound.
  if (!published || published.length === 0) return null;
  const clean = smallestCleanVersion({ ecosystem, fixes: [installed!], advisories, published, excluded, installed });
  if (!clean || clean.target === null || clean.target === installed || clean.stillAffectedBy.length > 0) return null;
  return withRegistryFacts(name, { ...clean, noAdvisoryFix: true }, ecosystem, [], advisories, facts);
}

/**
 * The newest safe release, and whether the installed line is dead: no stable release on the
 * installed version's line above it clears every advisory, so the target is on a later line. Then
 * the answer names both the smallest safe release (the target, on the nearest line that has one)
 * and the newest, as GitHub did for Django 3.2 -> 5.2.17 and dependency_check does with its
 * `newest_safe_outside_range` (audit 2026-11-11, item 4 of the Wave 1 brief). Only when the
 * registry's list and the advisories were read; never for a Go pseudo-version, which has no line.
 */
function withLineFacts(
  clean: FixTargetResult,
  ecosystem: OsvEcosystem,
  advisories: AdvisoryRanges[],
  facts: PackageReleaseFacts | null,
  installed: string | null | undefined,
): FixTargetResult {
  if (!clean.target || !installed || !facts || isGoPseudoVersion(installed, ecosystem)) return clean;
  const view = cleanReleases(advisories, ecosystem, facts.versions, installed);
  // "Safe" means no known advisory affects it at all: the clean predicate passes over advisories no
  // release fixes (docker/docker +incompatible lines), and those would make a "newest safe release"
  // false (black-box re-run of 96c16d2, 2026-11-13).
  const safe = (v: string) => view.clean(v) && view.remains(v).length === 0;
  if (!safe(clean.target)) return clean;
  const above = facts.versions
    .filter((v) => isComparable(v, ecosystem) && !isPrereleaseVersion(v, ecosystem) && compareVersions(v, installed, ecosystem) > 0 && safe(v))
    .sort((a, b) => compareVersions(a, b, ecosystem));
  const newest = above.length > 0 ? above[above.length - 1] : null;
  const newestSafe = newest && compareVersions(newest, clean.target, ecosystem) > 0 ? newest : null;
  const crosses = computeSemverDistance(installed, clean.target)?.label === "major";
  const onLine = above.some((v) => computeSemverDistance(installed, v)?.label !== "major");
  const line = lineLabel(installed);
  const lineDead = crosses && !onLine && line !== null && above[0] === clean.target;
  if (!lineDead) return { ...clean, ...(newestSafe ? { newestSafe } : {}) };
  // "Dead" is about the releases ABOVE the installed one. Below it the line can be clean: event-stream
  // 3.3.6 (malware) is the last 3.x and 3.3.5 is clean, and "no 3.x release clears every advisory"
  // denied it (pre-publish round 10, W6). So the answer says whether any later release on the line
  // exists, and which earlier one is clean (a downgrade), checked like any release a tool names.
  const sameLine = (v: string) => isComparable(v, ecosystem) && !isPrereleaseVersion(v, ecosystem) && lineLabel(v) === line;
  const lineHasLater = [...facts.versions, ...facts.withdrawn].some((v) => sameLine(v) && compareVersions(v, installed, ecosystem) > 0);
  const earlier = facts.versions.filter((v) => sameLine(v) && compareVersions(v, installed, ecosystem) < 0 && safe(v)).sort((a, b) => compareVersions(a, b, ecosystem)).pop();
  // npm: what the downgrade holds is judged with the target's (held-targets.ts); one that holds nothing needs no judging.
  const heldClean = ecosystem !== "npm" || (facts.heldSpecs !== undefined && earlier !== undefined && !facts.heldSpecs[earlier]);
  return {
    ...clean,
    ...(newestSafe ? { newestSafe } : {}),
    lineDead: true as const,
    ...(lineHasLater ? { lineHasLater: true as const } : {}),
    ...(earlier ? { lineDowngrade: { version: earlier, confirmed: false, heldClean } } : {}),
  };
}

/** "8.x", "0.21.x" or "3.x": the release line a version is on (its caret line); null when unreadable or 0.0.x. */
export function lineLabel(version: string): string | null {
  // An epoch (PEP 440 `1!2.0`) or a calendar version (certifi 2020.12.5) has no caret line: "2020.x" says nothing.
  if (version.includes("!")) return null;
  const m = /^v?(\d+)(?:\.(\d+))?/.exec(version);
  if (!m || Number(m[1]) >= 1000) return null;
  if (m[1] !== "0") return `${m[1]}.x`;
  return m[2] && m[2] !== "0" ? `0.${m[2]}.x` : null;
}

/**
 * The words for a dead installed line (FixTargetResult.lineDead): the smallest safe release on a
 * later line, and the newest. "No 8.x release clears every advisory" is said only when that is
 * true of the whole line; when an earlier release on it is clean (a downgrade) the claim is about
 * the releases after the installed one, and the downgrade is named once it was checked like any
 * release a tool names (pre-publish round 10, W6: event-stream 3.3.6, where 3.3.5 is clean).
 */
export function deadLineText(installed: string, clean: FixTargetResult): string | null {
  if (!clean.lineDead || !clean.target) return null;
  const line = lineLabel(installed);
  if (!line) return null;
  // "Safe" only for what was judged at every level (targetCheckedAll): the newest release is judged by
  // its own advisories only, and a target that installs an affected copy is not safe (re-check
  // 2026-11-24: openapi-ts 0.97.3 "the smallest safe release", 0.99.0 "the newest safe release",
  // while dependency_check answered avoid for both, js-yaml two levels down).
  const judged = targetCheckedAll(clean);
  const newest = clean.newestSafe
    ? `; ${clean.newestSafe} is the newest release its own advisories leave clean (what it installs was not judged)`
    : judged
      ? `; it is also the newest safe release`
      : `; it is also the newest release its own advisories leave clean`;
  const down = clean.lineDowngrade;
  if (!judged) {
    const after = !down ? `no ${line} release clears every advisory` : clean.lineHasLater ? `no ${line} release after ${installed} clears every advisory` : `no ${line} release after ${installed} exists`;
    return `${after}: ${clean.target} is the smallest release its own advisories leave clean, on the nearest later line that has one, but it is NOT a clean fix, or was not checked whole (see the other reasons)${newest}`;
  }
  if (!down) return `no ${line} release clears every advisory: ${clean.target} is the smallest safe release, on the nearest later line that has one${newest}`;
  const after = clean.lineHasLater ? `no ${line} release after ${installed} clears every advisory` : `no ${line} release after ${installed} exists`;
  // Unconfirmed: neither named clean nor denied.
  const named = down.confirmed && down.heldClean ? `; ${down.version} (a downgrade) is clean` : "";
  return `${after}${named}; ${clean.target} is the smallest safe upgrade, on the nearest later line that has one${newest}`;
}

/** Fix targets above every listed release that are asked for by name, per package (the rest keep the "confirm it is published" note). */
const MAX_EXISTENCE_CHECKS = 3;

/**
 * A target must be a version the registry serves for this exact package or module path. One taken
 * from the registry's list is; one above every listed release (`aboveListed`: an advisory's fixed
 * version) is only the advisory's word, so the registry is asked for it by name. Served: it is the
 * target, confirmed. Not served: it is set aside (`absent`) and the target is worked out again
 * without it, which usually leaves none: "no installable fix". No answer: the note stands.
 *
 * go.etcd.io/etcd v0.5.0-alpha... was sent to "v3.4.44" (audit 2026-11-11, M6): OSV's fixed version
 * for the import path, while the module go.etcd.io/etcd has no v3.4.x at all (the proxy answers
 * 404; Go major 3 is the module go.etcd.io/etcd/v3). The tool's own dependency_check said so.
 */
async function publishedTarget(
  sources: FixPathSources,
  ecosystem: OsvEcosystem,
  name: string,
  compute: (absent: string[]) => CleanTarget | null,
): Promise<{ clean: CleanTarget | null; absent: string[] }> {
  const absent: string[] = [];
  let clean = compute(absent);
  for (let i = 0; i < MAX_EXISTENCE_CHECKS && clean?.target && clean.aboveListed; i++) {
    // Optional call: a caller's stand-in for the sources (tests, the vector runner) may not have it; then nothing is asked.
    const exists = (await sources.versionExists?.(ecosystem, name, clean.target).catch(() => null)) ?? null;
    if (exists === null) break;
    if (exists) {
      const { aboveListed: _confirmed, ...rest } = clean;
      clean = rest;
      break;
    }
    absent.push(clean.target);
    clean = compute(absent);
  }
  return { clean, absent };
}

const REGISTRY_NAME: Record<string, string> = { npm: "the npm registry", "crates.io": "crates.io", PyPI: "PyPI", Go: "proxy.golang.org" };

/**
 * Per absent version, the plain words for it (they start "<version> is ", as every withheld
 * reason does). For Go, where the fix lives when its major is another module: the path, and
 * whether the proxy lists releases for it.
 */
async function absentReasons(sources: FixPathSources, ecosystem: OsvEcosystem, name: string, absent: string[]): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  for (const version of absent) {
    const major = ecosystem === "Go" ? goVersionMajor(version) : null;
    if (major !== null && major >= 2 && major !== (goPathMajor(name) ?? 1) && !name.startsWith("gopkg.in/")) {
      const other = `${goBasePath(name)}/v${major}`;
      const listed = (await sources.goModuleVersions?.(other).catch(() => null))?.filter((v) => !isPrereleaseVersion(v, "Go")) ?? null;
      const newest = listed && listed.length > 0 ? maxVersion(listed, "Go") : null;
      const served = newest ? `the proxy serves it, v${newest} its newest release` : "the proxy listed no release for it when asked";
      out[version] = `${version} is not a version of ${name}: Go major ${major} is a different module, ${other} (${served}), and moving to it changes the import path`;
    } else {
      out[version] = `${version} is not a version ${REGISTRY_NAME[ecosystem] ?? "the registry"} serves for ${name} (asked for by name)`;
    }
  }
  return out;
}

/**
 * The registry side of a target: that the registry was not read (so withdrawn releases were
 * not checked), or the words for each withdrawn release and the installable fix for each
 * per-advisory fix the registry withdrew (the app's `installable_fix`: the lowest allowed
 * release above it that the advisories fixed at it do not affect).
 */
function withRegistryFacts(
  name: string,
  clean: FixTargetResult,
  ecosystem: OsvEcosystem,
  fixes: string[],
  advisories: AdvisoryRanges[],
  facts: PackageReleaseFacts | null,
  absentWhy: Record<string, string> = {},
): FixTargetResult {
  // Only the registries whose withdrawals are read (as in the app: Go `retract` and the RubyGems /
  // Packagist readers are not); for the rest there was nothing to check, so nothing to say.
  if (!facts) return WITHDRAWALS_READ.has(ecosystem) ? { ...clean, registryUnread: true } : clean;
  const lineFixes: NonNullable<FixTargetResult["lineFixes"]> = {};
  const published = [...facts.versions, ...facts.withdrawn];
  const top = maxVersion(published.filter((v) => isComparable(v, ecosystem)), ecosystem);
  // Audit A-1 (the app's `installable_fix`): a fix the registry does not list, below a release it
  // lists, is no more installable than a withdrawn one (node-ipc GHSA-97m3's 10.1.3 -> 11.0.0).
  const unlisted = (fix: string) =>
    Object.hasOwn(absentWhy, fix) ||
    (top !== null &&
      isComparable(fix, ecosystem) &&
      compareVersions(fix, top, ecosystem) <= 0 &&
      !isListedVersion(published, fix, ecosystem) &&
      !isGoPseudoVersion(fix, ecosystem));
  for (const fix of new Set(fixes)) {
    const notListed = unlisted(fix);
    if (!facts.withdrawn.includes(fix) && !notListed) continue;
    const fixedHere = advisories.filter((a) => a.spans.some((s) => s.fixed !== null && compareVersions(s.fixed, fix, ecosystem) === 0));
    lineFixes[fix] = installableFix({ ecosystem, fix, advisories: fixedHere, published, excluded: notListed ? [...facts.withdrawn, fix] : facts.withdrawn });
  }
  const named = new Set([...clean.withheld, ...Object.values(lineFixes).flatMap((l) => l.withheld)]);
  // A withheld version the registry does not list at all (audit A-1) is not called deprecated or yanked.
  const why = (v: string) =>
    absentWhy[v] ?? facts.withdrawnWhy[v] ?? (isListedVersion(published, v, ecosystem) ? withdrawalText(ecosystem, v) : `${v} is not a release the registry lists`);
  const withheldWhy = Object.fromEntries([...named].map((v) => [v, why(v)]));
  // The registry's own words for the releases named go to the result's quoted_from_registry (r7).
  for (const v of named) registryQuote(`${name}@${v}`, facts.withdrawnQuote?.[v]);
  const notice = clean.target ? facts.lineNotices?.[clean.target] : undefined;
  return {
    ...clean,
    ...(named.size > 0 ? { withheldWhy } : {}),
    ...(Object.keys(lineFixes).length > 0 ? { lineFixes } : {}),
    ...(notice ? { targetNotice: lineNoticeText(clean.target!, notice, name) } : {}),
  };
}

/**
 * With no advisory list: the smallest installable release at or above the
 * highest per-advisory fix, only when that fix itself is withdrawn or not
 * published (otherwise the unchecked answer stands as it is). Null when
 * nothing changes or no installable release qualifies.
 */
async function registryOnlyTarget(sources: FixPathSources, ecosystem: OsvEcosystem, name: string, fixes: string[], facts: PackageReleaseFacts): Promise<FixTargetResult | null> {
  if (facts.versions.length === 0) return null;
  const published = [...facts.versions, ...facts.withdrawn];
  const { clean, absent } = await publishedTarget(sources, ecosystem, name, (gone) =>
    smallestCleanVersion({ ecosystem, fixes, advisories: [], published, excluded: facts.withdrawn, absent: gone }),
  );
  if (!clean || (clean.target !== null && clean.target === clean.floor)) return null;
  if (clean.target === null && clean.withheld.length === 0) return null;
  const result: FixTargetResult = { ...clean, floorWithdrawn: facts.withdrawn.includes(clean.floor), advisoriesUnread: true, ...(absent.length > 0 ? { absent } : {}) };
  return withRegistryFacts(name, result, ecosystem, fixes, [], facts, await absentReasons(sources, ecosystem, name, absent));
}

/**
 * The advisory ids (or aliases) in `ids` that a package's advisory list (/v1/query) does not hold.
 * OSV's batch query already named them for an installed or requested version, so a list without
 * them is incomplete, and nothing computed from it may call a release safe: a proxy that answered
 * `{}` for /v1/query while querybatch answered normally made lodash 4.17.20 avoid, and the same
 * answer named 4.0.0, which eight advisories affect, the smallest safe release on its line (blind
 * audit round 4, 2026-11-14). An empty answer is OSV's normal reply for a package with no
 * advisories, so the gap shows only against what the batch query named.
 */
export function missingFromList(list: readonly AdvisoryRanges[], ids: readonly string[]): string[] {
  const held = new Set(list.flatMap((a) => [a.id, ...(a.aliases ?? [])].map((x) => x.toUpperCase())));
  return [...new Set(ids)].filter((id) => !held.has(id.toUpperCase()));
}

/** Whether a package's advisory list holds every id the batch query named (missingFromList). */
export function listCovers(list: readonly AdvisoryRanges[], ids: readonly string[]): boolean {
  return missingFromList(list, ids).length === 0;
}

/** #981 (b): an advisory whose ranges cannot be read leaves the release unknown, never skipped silently. */
export function unreadableText(ids: string[]): string {
  return `the affected ranges of ${ids.join(", ")} cannot be read, so whether any release clears ${ids.length === 1 ? "it" : "them"} is unknown: no release is named`;
}

/** The 4DA lead's rule (2026-10-18): no release is offered that brings in an advisory the installed version does not have. */
export function introducesText(ids: string[]): string {
  return `every fixing release brings in ${ids.join(", ")}, which the installed version does not have, so no release is named`;
}

/** #981 round 3: an installed copy a malicious advisory affects names no release; the advice is to remove or replace it. */
export function malwareText(name: string, ids: string[]): string {
  return `${name} is flagged malicious (${ids.join(", ")}): remove or replace ${name}`;
}

/** The words for a target that carries a line-wide deprecation notice (FixTargetResult.targetNotice). */
export function lineNoticeText(version: string, message: string, name: string): string {
  // The registry's words go to quoted_from_registry, never into this sentence (r7).
  return `${version} is deprecated on npm${registryQuote(`${name}@${version}`, message)}, a notice on its whole line rather than a withdrawn release (no later release on the line is free of it), so it stays the smallest fix without a major upgrade; dependency_check says review for it: tell the user it is deprecated`;
}

/** The ecosystems whose registry withdrawals (yanked, deprecated) are read. */
const WITHDRAWALS_READ: ReadonlySet<string> = new Set(["npm", "crates.io", "PyPI"]);

/** `withheldNote` for a checked target: the withdrawn releases passed, in plain words; null when none. */
export function withheldText(clean: FixTargetResult, ecosystem: string): string | null {
  const note = withheldNote(clean.withheld, clean.target, clean.withheldWhy ?? {}, ecosystem, clean.stillAffectedBy.length === 0);
  // A Go fix that lives at another module path is no fix for this one: said in those words (audit M6).
  if (note && clean.target === null && ecosystem === "Go" && (clean.absent?.length ?? 0) > 0) return note.replace(/^No installable fix:/, "No installable fix on this module path:");
  return note;
}

/**
 * Verified targets for many installed copies at once, within a time budget:
 * the copies that could not be checked in time (or offline) are simply
 * absent from the result, and the caller says so. Keyed by `key`.
 */
export async function verifyFixTargets(
  sources: FixPathSources | null,
  items: Array<{ key: string; ecosystem: OsvEcosystem; name: string; fixes: string[]; installed?: string; ids?: string[] }>,
  budgetMs: number,
  concurrency = 12,
  options: {
    heldQuery?: AdvisoryQuery;
    /** Go, crates.io, PyPI: the items (by key) whose target is judged by what it requires (required-targets.ts). */
    requirements?: { sources: RequirementSources; keys: Set<string>; selected?: (ecosystem: RequirementEcosystem, name: string) => string | null; pythons?: RequirementOptions["pythons"] };
  } = {},
): Promise<Map<string, FixTargetResult>> {
  const out = new Map<string, FixTargetResult>();
  const todo = items.filter((i) => i.fixes.length > 0 || i.installed);
  if (!sources || todo.length === 0) return out;
  const deadline = Date.now() + budgetMs;
  let next = 0;
  const worker = async () => {
    while (next < todo.length && Date.now() < deadline) {
      await yieldIfDue();
      if (next >= todo.length) break;
      const item = todo[next++];
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), Math.max(0, deadline - Date.now()));
        timer.unref?.();
      });
      try {
        const clean = await Promise.race([cleanFixTarget(sources, item.ecosystem, item.name, item.fixes, item.installed, item.ids).catch(() => null), late]);
        if (clean) out.set(item.key, clean);
      } finally {
        if (timer !== undefined) clearTimeout(timer);
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, todo.length) }, worker));
  // Blind audit round 5: a target worked out from the package's advisory list is named as checked
  // only when OSV.dev's batch query, asked about the target itself, confirms the list. Without the
  // batch query (a caller's stand-in), nothing is confirmed and every list-based target says so.
  const listed = todo.filter((i) => out.has(i.key)).map((i) => ({ key: i.key, ecosystem: i.ecosystem, name: i.name, clean: out.get(i.key)! }));
  const confirmed = await confirmTargets(
    sources,
    options.heldQuery ?? (async () => { throw new Error("no batch query"); }),
    listed,
    Math.max(deadline, Date.now() + withinCallBudget(HELD_FLOOR_MS, FLOOR_RESERVE_MS)),
  );
  for (const [key, clean] of confirmed) out.set(key, clean);
  if (options.heldQuery) {
    // npm: what each target installs at a fixed version, in one advisory lookup for all of them
    // (audit 6.2.5 D-4). It gets at least HELD_FLOOR_MS even when the targets used the budget up:
    // without it a cold scan would downgrade every npm target that holds a dependency.
    const npm = todo.filter((i) => i.ecosystem === "npm" && out.has(i.key)).map((i) => ({ key: i.key, name: i.name, installed: i.installed, clean: out.get(i.key)! }));
    const held = await withHeldTargets(sources, options.heldQuery, npm, Math.max(deadline, Date.now() + withinCallBudget(HELD_FLOOR_MS, FLOOR_RESERVE_MS)));
    for (const [key, clean] of held) out.set(key, clean);
  }
  const req = options.requirements;
  if (options.heldQuery && req) {
    // Go, crates.io, PyPI: what each direct target itself requires, in one advisory lookup, with the
    // same floor as npm's held check and never past the call's own budget.
    const items = todo.filter((i) => req.keys.has(i.key) && out.has(i.key)).map((i) => ({ key: i.key, ecosystem: i.ecosystem, name: i.name, clean: out.get(i.key)! }));
    const until = Date.now() + withinCallBudget(Math.max(deadline - Date.now(), HELD_FLOOR_MS), FLOOR_RESERVE_MS);
    for (const [key, clean] of await withRequiredTargets(req.sources, options.heldQuery, items, until, req.selected, req.pythons)) out.set(key, clean);
  }
  return out;
}

/** The least time the held-dependency check of a scan's npm targets gets (verifyFixTargets), within what is left of the call. */
const HELD_FLOOR_MS = 3_000;
/** What a floor leaves of the call's budget for the answer to be built: the call answers within its budget. */
const FLOOR_RESERVE_MS = 1_000;

/** Said whenever the registry could not be read: withdrawn releases are then not ruled out, never silently. */
export const REGISTRY_UNREAD_NOTE = "the registry could not be read, so whether it yanked or deprecated this release was not checked";

/**
 * One clause for a target that is not the highest per-advisory fix, or null when it is.
 * Withdrawn releases passed on the way are named in the registry's own words (FX-H5).
 */
export function targetNote(clean: FixTargetResult, ecosystem = ""): string | null {
  if (clean.heldFrom) {
    // The advisory-side reasoning is about the release the advisories pointed at; the held step follows it.
    const { heldFrom, heldPast: _past, targetNotice, ...rest } = clean;
    const base = targetNote({ ...rest, target: heldFrom }, ecosystem);
    return [base, heldNote(clean, ecosystem), targetNotice ?? null].filter((p): p is string => Boolean(p)).join("; ") || null;
  }
  const held = heldNote(clean, ecosystem);
  if (held) {
    const { heldBlocked: _b, heldUnchecked: _u, requiresAffected: _ra, requiresUnchecked: _ru, requiresMinimums: _rm, requiresMinimumsUnchecked: _rmu, ...rest } = clean;
    return [targetNote(rest, ecosystem), held].filter((p): p is string => Boolean(p)).join("; ");
  }
  const withheld = withheldText(clean, ecosystem);
  if (clean.advisoriesUnread && clean.unconfirmed && clean.target) {
    return `${clean.target} was worked out from the package's advisory list, which was NOT confirmed: ${clean.unconfirmed}, so it is not checked against every advisory`;
  }
  if (clean.advisoriesUnread) {
    const unchecked = "not checked against the package's other advisories (OSV.dev did not answer)";
    if (clean.registryUnread) return `${clean.target} is the highest per-advisory fix, ${unchecked}; ${REGISTRY_UNREAD_NOTE}`;
    // Not "clean": nothing but the installed version's advisories was checked.
    if (withheld && clean.target) return `${withheld.replace(/ is the smallest clean release$/, " is the smallest installable release past it")}; ${unchecked}`;
    if (withheld) return `${withheld}; ${unchecked}`;
    return `${clean.target} is the smallest installable release at or above ${clean.floor}, the highest per-advisory fix, which ${clean.floorWithdrawn ? "is deprecated or yanked on the registry" : "is not a published release"}; ${unchecked}`;
  }
  const parts: string[] = [];
  if (clean.noAdvisoryFix) {
    parts.push(`no advisory names a fixed version (they give only a last affected one); ${clean.target} is the first published release above the installed version that no known advisory affects`);
    if (withheld) parts.push(withheld);
  } else if (clean.target === null) {
    if (withheld) parts.push(withheld);
  } else if (clean.target !== clean.floor) {
    if (clean.floorAffectedBy.length > 0) {
      parts.push(`${clean.target} is the smallest version clear of every advisory a release fixes; ${clean.floor}, the highest per-advisory fix, is itself affected by ${clean.floorAffectedBy.join(", ")}`);
      if (withheld) parts.push(withheld);
    } else if (withheld) {
      parts.push(withheld);
    } else {
      parts.push(`${clean.target} is the smallest version clear of every advisory a release fixes; ${clean.floor}, the highest per-advisory fix, ${clean.floorWithdrawn ? "is deprecated or yanked on the registry" : "is not a published release"}`);
    }
  }
  if (clean.target && clean.stillAffectedBy.length > 0) {
    parts.push(`${clean.target} ${remainsText(clean.stillAffectedBy)}: ${clean.stillAffectedBy.length === 1 ? "it affects" : "they affect"} every newer release too`);
  }
  if (clean.target && clean.aboveListed) parts.push(aboveListedText(clean.target));
  if (clean.target === null && clean.unreadable && clean.unreadable.length > 0) parts.push(unreadableText(clean.unreadable));
  if (clean.target === null && clean.landingNote) parts.push(clean.landingNote);
  if (clean.target === null && clean.introduces && clean.introduces.length > 0) parts.push(introducesText(clean.introduces));
  if (clean.registryUnread) parts.push(REGISTRY_UNREAD_NOTE);
  if (clean.targetNotice) parts.push(clean.targetNotice);
  return parts.length > 0 ? parts.join("; ") : null;
}

/**
 * A finding's own fix as the registry still offers it (the app's `installable_fix`): the
 * advisory's fixed version, or, when the registry withdrew it, the release to take instead
 * (null: none past it is known), with the withdrawn ones and the plain-words note.
 */
export function rowFix(
  fixed: string | null,
  clean: FixTargetResult | undefined,
  ecosystem: string,
): { fixed: string | null; withheld: string[]; note: string | null } {
  const line = fixed && clean?.lineFixes?.[fixed];
  if (!fixed || !line) return { fixed, withheld: [], note: null };
  const said = sayWithdrawn(line.withheld, clean.withheldWhy ?? {}, ecosystem);
  const note = line.fix
    ? `${said}; ${line.fix} is the smallest release past it that fixes this advisory`
    : `No installable fix for this advisory: ${said}, and no later release is known to fix it`;
  return { fixed: line.fix, withheld: line.withheld, note };
}

export interface RefreshVerdict {
  /** True when a lockfile refresh reaches a clean version (read, or inferred: see `inferred`). */
  refreshFixes: boolean;
  /**
   * True when no parent's requirement could be read (or not every one) and none
   * excludes the target, so the verdict comes from semver compatibility
   * (4DA AD-055 ¶1): a refresh when the target is caret-compatible with the
   * installed version, the parent otherwise.
   */
  inferred: boolean;
  format: LockfileFormat;
  /** The command, run in the lockfile's directory; for yarn 1 and bun, the manual steps (no command moves one copy in place). */
  command: string;
  /**
   * Parent requirements that do NOT admit a clean version (why it is waiting on upstream).
   * `bundled`: the copy ships inside that parent's tarball, so neither a refresh nor an override reaches it (audit E8).
   */
  blocking: Array<{ parent: string; parentVersion: string | null; requirement: string; bundled?: boolean }>;
  /** The version a refresh resolves to, when the registry's version list was read. */
  resolvesTo: string | null;
  /**
   * Set when the project forces the package's version (overrides.ts): the override, not any
   * parent's own requirement, is what this verdict was decided by. `admits`: it admits the target.
   * `reaches`: a refresh under it lands on a clean release (false when it excludes the target, or
   * admits it but resolves to a newer release an advisory affects); then no parent is `blocking`
   * for it, and the step is to change the override.
   */
  override?: { spec: string; where: string; admits: boolean; reaches: boolean };
  /**
   * Cargo: the `--precise` this verdict names cannot resolve in the lockfile, and why (cargo-precise.ts).
   * The command is kept so the caller can say what it would have been; nothing offers it as runnable.
   */
  cargoHeld?: string;
  /** Cargo: whether that `--precise` resolves could not be worked out, and why; nothing offers it as runnable either. */
  cargoUnchecked?: string;
  /**
   * npm family, when some parent blocks: the other parents, whose requirement admits the target, with
   * the release a refresh resolves each to (null when none it admits was found or the list was not
   * read) and whether an advisory affects it. Moving the blocking parent leaves their copy where it is.
   */
  admitting?: Array<{ parent: string; parentVersion: string | null; requirement: string; newest: string | null; clean: boolean }>;
}

/**
 * The command that refreshes one transitive copy in place, for the tools it
 * can be named for (4DA AD-055 ¶4); null for yarn 1 and bun, which have none
 * (see `manualRefreshSteps`).
 *
 * pnpm: at a workspace root (`pnpm-workspace.yaml`), `pnpm update <pkg>`
 * touches only the root project's tree, so a member's transitive copy stayed
 * where it was; `-r` reaches every member (measured with pnpm 10.34.6: a
 * member's mkdirp -> minimist 1.2.5 moved to 1.2.8 only with `-r`). `--depth
 * Infinity` is the form the fix-path oracle applied (2026-10-10, U04/U10);
 * pnpm 8.15 to 10.34 also moved a root project's transitive copy without it.
 */
/**
 * The refresh upgrade_planner runs: refreshCommand, with pnpm's --no-save. Without it `-r` rewrote every
 * member manifest that declares the package (vue-router v4.2.4, blind set 2026-12-03:
 * packages/router/package.json, a file the step did not list); the lockfile moves the same with it
 * (js-command-effects.ts refreshForm, measured on pnpm 8.15.9 and 9.15.9).
 */
export function plannedRefreshCommand(format: LockfileFormat, name: string, installed: string, target: string, workspaceRoot = false): string | null {
  const command = refreshCommand(format, name, installed, target, workspaceRoot);
  return command !== null && format === "pnpm" ? refreshForm("pnpm", name, workspaceRoot) : command;
}

export function refreshCommand(format: LockfileFormat, name: string, installed: string, target: string, workspaceRoot = false): string | null {
  const ecosystem = format === "cargo" ? "crates.io" : "npm";
  if (!isShellSafeName(name, ecosystem) || !isShellSafeVersion(installed) || !isShellSafeVersion(target)) return null;
  switch (format) {
    case "package-lock":
      return refreshForm("npm", name, false);
    case "pnpm":
      // The shared rule vectors' form (4DA AD-055 paragraph 4, fc-005..fc-008); upgrade_planner runs it
      // with --no-save (plannedRefreshCommand).
      return `pnpm update ${workspaceRoot ? "-r " : ""}${name} --depth Infinity`;
    case "yarn-berry":
      return refreshForm("yarn-berry", name, false);
    case "yarn":
    case "bun":
      return null;
    case "cargo":
      return `cargo update -p ${name}@${installed} --precise ${target}`;
  }
}

/**
 * Whether an override (npm `overrides`, pnpm `pnpm.overrides`, yarn `resolutions`) can reach the copy
 * these blocking parents hold: never when one of them ships it bundled (rule vectors rv-066..rv-068).
 */
export function overrideReaches(blocking: Array<{ bundled?: boolean }>): boolean {
  return !blocking.some((b) => b.bundled === true);
}

// ---------------------------------------------------------------------------
// Direct upgrades: the command that moves a DECLARED dependency, keeping how it is declared
// ---------------------------------------------------------------------------

/**
 * How a DIRECT dependency moves to its fix target, worded for the tool and the manifest that
 * declares it: a port of the 4DA app's `osv/direct_upgrade.rs` (rule vectors fc-028..fc-053),
 * read from the declaring project's own manifest. A command is named only where it was run
 * against the tool (2026-10-15/16: npm 10.9.2, pnpm 10.34.6, yarn 1.22.22, yarn 4.9.1, cargo
 * 1.95, go 1.24) and moved the dependency while keeping it as declared. Plain `npm install x@v`
 * wrote `^v` over an exact pin and over `~` (readiness review 2026-10-17, finding 4).
 *
 * Null, and the plan keeps its plain "bump it where it is declared", for anything this cannot
 * read with certainty: a dependency declared in two sections; a declared spec that does not
 * admit the installed copy; `>=`, `||`, x-range, tag, git, `workspace:` or alias specs; a git,
 * path or alternate-registry crate; a yarn workspace member with no name (yarnMemberFix); a Go
 * `replace`; hashed or compiled (pip-compile, uv) requirements; bun or an unknown tool.
 */
export type DirectFix =
  | { command: string; refresh?: false }
  /**
   * The declaration ALREADY admits the target (navcal: sharp, next and vite under `^`): the minimal
   * advice is the tool's in-range lockfile refresh, which leaves the manifest untouched, not a bump
   * of the declaration (the 4DA app's DirectFix::Refresh). Each was run on a project declaring
   * `ms ^2.1.1` locked at 2.1.1 (2026-10-18): it moved the lock to 2.1.3 and left package.json
   * unchanged; plain `pnpm update ms` rewrote `^2.1.1` to `^2.1.3`, hence `--no-save`. Cargo:
   * `itoa = "1.0.5"` locked 1.0.11 with Cargo.toml unchanged. Any readable range qualifies,
   * `>=` and `||` included: no operator needs carrying.
   */
  | { command: string; refresh: true }
  | { instruction: string };

type NpmManager = "npm" | "pnpm" | "yarn1" | "yarn-berry";

/** The verified in-range refresh of a DECLARED npm-family dependency (DirectFix refresh). */
function npmDirectRefresh(manager: NpmManager, name: string): string {
  switch (manager) {
    case "npm":
      return `npm update ${name}`;
    case "pnpm":
      return `pnpm update ${name} --no-save`;
    case "yarn1":
      return `yarn upgrade ${name}`;
    case "yarn-berry":
      return `yarn up -R ${name}`;
  }
}

/** How far up from a project directory a workspace lockfile is looked for (the app's MAX_LOCKFILE_ASCENT). */
const MAX_LOCKFILE_ASCENT = 6;

/**
 * The npm-family tool whose lockfile holds the project at `dir`, nearest directory first (yarn, pnpm, npm, as the app).
 * Asked for every vulnerable direct dependency of a project, and the answer is the project's: worked out once for the
 * running tool call (up to 21 existence checks and a read of yarn.lock each time; with 400 direct dependencies in 15
 * projects that was 3 of the 13 s a plan took: review C2 of 2026-12-27, F6).
 */
function npmManager(dir: string): NpmManager | null {
  return callMemo(`fix-paths npm manager\0${path.resolve(dir)}`, () => npmManagerNow(dir));
}

function npmManagerNow(dir: string): NpmManager | null {
  let here = path.resolve(dir);
  for (let i = 0; i <= MAX_LOCKFILE_ASCENT; i++) {
    if (projectExists(path.join(here, "yarn.lock"))) {
      let berry = false;
      try {
        berry = projectReadFileSync(path.join(here, "yarn.lock"), "utf-8").split("\n").slice(0, 12).some((l) => l.startsWith("__metadata:"));
      } catch {
        berry = false;
      }
      return berry ? "yarn-berry" : "yarn1";
    }
    if (projectExists(path.join(here, "pnpm-lock.yaml"))) return "pnpm";
    if (projectExists(path.join(here, "package-lock.json"))) return "npm";
    const up = path.dirname(here);
    if (up === here) break;
    here = up;
  }
  return null;
}

/**
 * A manifest's text, read once for the running tool call (callMemo; outside a call, each time). A fix is worked out
 * for each vulnerable dependency a manifest declares, and each one read the manifest again and parsed the whole of
 * it again (parsedOnce): 8,000 crates declared in one Cargo.toml, every one vulnerable, kept the server from
 * answering a ping for 24 s (found beside the answer bound, 2026-12-27; in 6.7.2 too). One call describes one
 * version of a file.
 */
function readText(file: string): string | null {
  return callMemo(`fix-paths text\0${file}`, () => {
    try {
      return projectReadFileSync(file, "utf-8");
    } catch {
      return null;
    }
  });
}

/** `parse(text)`, once for the running tool call for each text of one `kind` (outside a call, each time). */
function parsedOnce<T>(kind: string, text: string, parse: (text: string) => T): T {
  const memo = callMemo(`fix-paths parsed ${kind}`, () => new Map<string, { value: T }>());
  let got = memo.get(text);
  if (!got) {
    got = { value: parse(text) };
    memo.set(text, got);
  }
  return got.value;
}

/** A package.json as JSON, or null when it is none. */
const packageJsonOnce = (packageJson: string): Record<string, Record<string, unknown> | undefined> | null =>
  parsedOnce("package.json", packageJson, (text) => {
    try {
      return JSON.parse(text) as Record<string, Record<string, unknown> | undefined> | null;
    } catch {
      return null;
    }
  });

/** The spec `name` is declared with, when exactly one of dependencies / devDependencies / optionalDependencies holds it. */
export function npmDeclared(packageJson: string, name: string): string | null {
  const pkg = packageJsonOnce(packageJson);
  if (pkg === null) return null;
  const found = ["dependencies", "devDependencies", "optionalDependencies"]
    .map((s) => pkg?.[s]?.[name])
    .filter((v): v is string => typeof v === "string");
  return found.length === 1 ? found[0] : null;
}

const PRERELEASE_BASE = /^\d+\.\d+\.\d+-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*$/;
const FULL_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** The operator a declared npm spec carries: "" for an exact pin, "^" or "~"; null for anything else. */
function npmOperator(declared: string): "" | "^" | "~" | null {
  const d = declared.trim();
  const digits = (s: string) => {
    const parts = s.split(".");
    return parts.length >= 1 && parts.length <= 3 && parts.every((p) => /^\d+$/.test(p));
  };
  // The 4DA lead (2026-10-19): a `^` or `~` on a PRERELEASE base (`^2.0.0-rc.4`, `~1.2.3-beta.1`)
  // is bounded too: a full X.Y.Z with prerelease identifiers, no build metadata.
  const base = (s: string) => digits(s) || PRERELEASE_BASE.test(s);
  if (d.startsWith("^")) return base(d.slice(1)) ? "^" : null;
  if (d.startsWith("~")) return base(d.slice(1)) ? "~" : null;
  const exact = (d.startsWith("=") ? d.slice(1) : d).replace(/^v+/, "");
  return FULL_SEMVER.test(exact) ? "" : null;
}

/** The command that moves a declared npm-family dependency, keeping its operator (quoted: `^` is cmd.exe's escape). */
export function npmDirectCommand(manager: NpmManager, declared: string, name: string, target: string): string | null {
  if (!isShellSafeName(name, "npm") || !isShellSafeVersion(target)) return null;
  const op = npmOperator(declared);
  if (op === null) return null;
  const spec = op === "" ? `${name}@${target}` : `"${name}@${op}${target}"`;
  switch (manager) {
    case "npm":
      return op === "" ? `npm install ${spec} --save-exact` : `npm install ${spec}`;
    case "pnpm":
      return `pnpm up ${spec}`;
    case "yarn1":
      return `yarn upgrade ${spec}`;
    case "yarn-berry":
      return `yarn up ${spec}`;
  }
}

interface CargoDecl {
  kind: "normal" | "dev" | "build";
  target: string | null;
  key: string;
  req: string | null;
  workspace: boolean;
  otherSource: boolean;
}

const unquote = (s: string) => s.trim().replace(/^["']+|(?<!["'])["']+$/g, "");
const crateKey = (name: string) => name.trim().toLowerCase().replace(/_/g, "-");

/** `[dependencies]`, `[dev-dependencies.foo]`, `[target.'cfg(unix)'.build-dependencies]`, ... */
function cargoTable(header: string): { kind: CargoDecl["kind"]; target: string | null; key: string | null } | null {
  const inner = withoutEnd(header.replace(/^\[+/, ""), "]").trim();
  let target: string | null = null;
  let rest = inner;
  if (inner.startsWith("target.")) {
    const after = inner.slice("target.".length);
    if (after.startsWith("'") || after.startsWith('"')) {
      const q = after.slice(1);
      const close = q.search(/['"]/);
      if (close < 0) return null;
      target = q.slice(0, close);
      rest = q.slice(close + 1).replace(/^\.+/, "");
    } else {
      const dot = after.indexOf(".");
      if (dot < 0) return null;
      target = after.slice(0, dot);
      rest = after.slice(dot + 1);
    }
  }
  const dot = rest.indexOf(".");
  const section = dot < 0 ? rest : rest.slice(0, dot);
  const key = dot < 0 ? null : unquote(rest.slice(dot + 1));
  const kind = section === "dependencies" ? "normal" : section === "dev-dependencies" ? "dev" : section === "build-dependencies" ? "build" : null;
  return kind ? { kind, target, key } : null;
}

/** Every declaration of `crate` in a Cargo.toml (by crate name, so a renamed dependency is found through `package = ...`). */
export function cargoDeclarations(manifest: string, crate: string): CargoDecl[] {
  return parsedOnce("Cargo.toml", manifest, cargoDeclarationIndex).get(crateKey(crate)) ?? [];
}

/**
 * Every declaration of a Cargo.toml, by the crate it declares, in the order written: one pass over the text, and each
 * entry found by its table and key in one step. Read line by line for each crate asked, with a search of what was
 * found so far for each line, a manifest of N dependencies cost N squared for one crate and N cubed for a scan.
 */
function cargoDeclarationIndex(manifest: string): Map<string, CargoDecl[]> {
  type Fields = { req: string | null; pkg: string | null; workspace: boolean; otherSource: boolean };
  type Slot = { kind: CargoDecl["kind"]; target: string | null; key: string; f: Fields };
  const found: Slot[] = [];
  const slots = new Map<string, Slot>();
  let table: ReturnType<typeof cargoTable> = null;
  const set = (f: Fields, field: string, value: string) => {
    if (field === "version") f.req = unquote(value);
    else if (field === "package") f.pkg = unquote(value);
    else if (field === "workspace") f.workspace ||= value.trim() === "true";
    else if (field === "git" || field === "path" || field === "registry") f.otherSource = true;
  };
  for (const raw of manifest.split("\n")) {
    const line = (raw.split("#")[0] ?? "").trim();
    if (line.startsWith("[")) {
      table = cargoTable(line);
      continue;
    }
    const eq = line.indexOf("=");
    if (!table || eq < 0) continue;
    const k = unquote(line.slice(0, eq));
    const v = line.slice(eq + 1);
    let key: string;
    let field: string | null;
    if (table.key !== null) {
      key = table.key;
      field = k;
    } else {
      const dot = k.indexOf(".");
      if (dot >= 0) {
        key = unquote(k.slice(0, dot));
        field = k.slice(dot + 1).trim();
      } else {
        key = k;
        field = null;
      }
    }
    const at = `${table.kind}\0${table.target ?? ""}\0${table.target === null ? 0 : 1}\0${key}`;
    let slot = slots.get(at);
    if (!slot) {
      slot = { kind: table.kind, target: table.target, key, f: { req: null, pkg: null, workspace: false, otherSource: false } };
      found.push(slot);
      slots.set(at, slot);
    }
    if (field !== null) set(slot.f, field, v);
    else if (v.trimStart().startsWith("{")) {
      const body = v.trim().replace(/^\{/, "").replace(/\}$/, "");
      for (const kv of body.split(",")) {
        const at = kv.indexOf("=");
        if (at >= 0) set(slot.f, kv.slice(0, at).trim(), kv.slice(at + 1).trim());
      }
    } else slot.f.req = unquote(v);
  }
  const byCrate = new Map<string, CargoDecl[]>();
  for (const d of found) pushTo(byCrate, crateKey(d.f.pkg ?? d.key), { kind: d.kind, target: d.target, key: d.key, req: d.f.req, workspace: d.f.workspace, otherSource: d.f.otherSource });
  return byCrate;
}

/** The fix for one Cargo declaration. */
function cargoDirect(decl: CargoDecl, crate: string, target: string): DirectFix | null {
  if (decl.otherSource) return null;
  if (decl.workspace) {
    return {
      instruction: `bump ${crate} to ${target} in the workspace root's [workspace.dependencies] (it is inherited here; \`cargo add\` in this crate would replace the inheritance with a local pin)`,
    };
  }
  // Every value spliced below comes from the project's own Cargo.toml or lockfile (C-1).
  const keyRenamed = crateKey(decl.key) !== crateKey(crate);
  if (
    !isShellSafeName(crate, "crates.io") ||
    !isShellSafeVersion(target) ||
    (decl.target !== null && !isShellSafeCargoTarget(decl.target)) ||
    (keyRenamed && !isShellSafeName(decl.key, "crates.io"))
  ) {
    return { instruction: `bump the ${isShellSafeName(crate, "crates.io") ? crate : "dependency"} requirement in Cargo.toml so it admits the fixed release (no command is named: the declaration holds characters that are unsafe in a command)` };
  }
  const r = decl.req?.trim() ?? "";
  const op = r.startsWith("=") ? "=" : r.startsWith("~") ? "~" : r.startsWith("^") ? "^" : /^\d/.test(r) ? "" : null;
  if (op === null) return null;
  let cmd = `cargo add ${op === "" ? `${crate}@${target}` : `"${crate}@${op}${target}"`}`;
  if (decl.kind === "dev") cmd += " --dev";
  if (decl.kind === "build") cmd += " --build";
  // Double quotes: cmd.exe keeps single quotes as part of the argument.
  if (decl.target) cmd += ` --target "${decl.target}"`;
  if (crateKey(decl.key) !== crateKey(crate)) cmd += ` --rename ${decl.key}`;
  return { command: cmd };
}

/** Members named in a workspace instruction; the rest are counted. */
const MAX_MEMBERS_NAMED = 4;

/**
 * The fix for a crate that the workspace root's manifest does not declare and its members do. The
 * lockfile is the workspace's, so one `cargo update -p name@installed --precise target` there moves
 * the copy for every member, and it is named only when every member requirement that admits the
 * installed copy was read and admits the target too (the requirements of the other locked crates are
 * compared by cargo-precise.ts, as for every `--precise`). A member whose requirement excludes the
 * target is named in words: its Cargo.toml is edited first. Null (no command, no words) when the
 * manifest is not a workspace root, no member declares this copy, or a requirement could not be read.
 */
function cargoWorkspaceFix(rootDir: string, rootManifest: string, crate: string, installed: string, target: string): DirectFix | null {
  if (!/^[^\S\n\r\u2028\u2029]*\[workspace\][^\S\n\r\u2028\u2029]*(?:#.*)?$/m.test(rootManifest)) return null;
  const holding: Array<{ dir: string; req: string; admitsTarget: boolean }> = [];
  let memberManifests: string[];
  try {
    memberManifests = cargoWorkspaceManifests(rootDir, rootManifest);
  } catch {
    return null; // The members are not known (cargo-members.ts): nothing is read from their requirements.
  }
  for (const file of memberManifests) {
    let text: string;
    try {
      text = projectReadFileSync(file, "utf-8");
    } catch {
      return null;
    }
    for (const decl of cargoDeclarations(text, crate)) {
      // A git, path or alternate-registry entry is another package than the crates.io copy.
      if (decl.otherSource) continue;
      const reqs = decl.workspace ? workspaceDependencyReq(rootManifest, crate) : decl.req !== null ? [decl.req] : null;
      if (reqs === null) return null;
      for (const req of reqs) {
        const holds = cargoReqAdmits(req, installed);
        const admitsTarget = cargoReqAdmits(req, target);
        if (holds === null || admitsTarget === null) return null;
        // A requirement that excludes the installed copy is met by another locked copy, which this step does not move.
        if (holds) holding.push({ dir: path.relative(rootDir, path.dirname(file)).replace(/\\/g, "/"), req, admitsTarget });
      }
    }
  }
  if (holding.length === 0) return null;
  const command = refreshCommand("cargo", crate, installed, target);
  if (command === null) return null;
  const excluding = holding.filter((h) => !h.admitsTarget);
  if (excluding.length === 0) return { command, refresh: true };
  const dirs = [...new Set(excluding.map((h) => h.dir))];
  const safe = dirs.every((d) => isShellSafeDir(d)) && excluding.every((h) => /^[\w.,<>=~^* -]{1,64}$/.test(h.req));
  const shown = dirs.slice(0, MAX_MEMBERS_NAMED);
  const where = safe
    ? `${shown.map((d) => `${d}/Cargo.toml (it requires "${excluding.find((h) => h.dir === d)!.req}")`).join(", ")}${dirs.length > shown.length ? ` and ${dirs.length - shown.length} more` : ""}`
    : `the Cargo.toml of ${dirs.length} workspace member${dirs.length === 1 ? "" : "s"}`;
  // Across a compatibility line no `--precise` follows the edit: Cargo locks a copy on the new line for the members edited.
  if (cargoReqAdmits(`^${installed}`, target) !== true) {
    return {
      instruction: `raise the ${crate} requirement so it admits ${target} in ${where} (no command is named for the edit: \`cargo add\` in a member rewrites only that member's requirement); Cargo then locks ${crate} on the new line for those members, and a locked crate that still requires the line of ${installed} keeps that copy`,
    };
  }
  return {
    instruction: `raise the ${crate} requirement so it admits ${target} in ${where}; then \`${command}\` in the workspace root moves the one locked copy every member shares (no command is named for the edit: \`cargo add\` in a member rewrites only that member's requirement)`,
  };
}

/** `go get <module>@v<target>` when go.mod requires the module directly at `installed` and no `replace` points it elsewhere. */
export function goDirectCommand(goMod: string, module: string, installed: string, target: string): string | null {
  if (!isShellSafeName(module, "Go") || !isShellSafeVersion(installed) || !isShellSafeVersion(target)) return null;
  const v = (s: string) => (s.startsWith("v") ? s : `v${s}`);
  let inRequire = false;
  let inReplace = false;
  let requiredAt: string | null = null;
  for (const raw of goMod.split("\n")) {
    const line = raw.trim();
    if (line === "require (") inRequire = true;
    else if (line === "replace (") inReplace = true;
    else if (line === ")") inRequire = inReplace = false;
    const replaced = inReplace ? line : line.startsWith("replace ") ? line.slice("replace ".length) : null;
    if (replaced !== null && replaced.split(/\s+/)[0] === module) return null;
    const entry = inRequire ? line : line.startsWith("require ") ? line.slice("require ".length) : null;
    if (entry !== null && !entry.includes("// indirect")) {
      const parts = entry.split(/\s+/);
      if (parts[0] === module) requiredAt = parts[1] ?? null;
    }
  }
  return requiredAt !== null && requiredAt === v(installed) ? `go get ${module}@${v(target)}` : null;
}

/**
 * A module go.mod `replace`s: what is built is the replacement, so `go get <module>@<fix>` changes
 * the requirement and leaves the replaced version built (pre-publish audit 2026-11-12, S7: require
 * gin v1.6.0 with `replace => gin v1.6.3`, the plan said `go get gin@v1.9.1`). A replace by the same
 * module at another version is moved with `go mod edit -replace`, or dropped; a replace by a fork or
 * a local directory is where the fix has to come from, and the step says it is blocked on that.
 * Null when go.mod replaces nothing for `name` (as a module required, or as a replacement).
 */
export function goReplaceFix(goMod: string, name: string, target: string): DirectFix | null {
  const mod = parseGoMod(goMod);
  const left = mod.rawRequires.find((r) => {
    if (r.module === name) return mod.replacement(r.module, r.version) !== undefined;
    return mod.replacement(r.module, r.version)?.module === name;
  });
  if (!left) return null;
  const to = mod.replacement(left.module, left.version);
  const v = target.startsWith("v") ? target : `v${target}`;
  const safe = isShellSafeName(left.module, "Go") && isShellSafeVersion(v);
  if (to && to.module === left.module && safe) {
    return {
      instruction: `go.mod replaces ${left.module} with ${to.module} ${to.version}, so \`go get\` would leave ${to.version} built: point the replace at the fix with \`go mod edit -replace=${left.module}=${left.module}@${v}\`, then \`go mod tidy\` (or drop it with \`go mod edit -dropreplace=${left.module}\`, then \`go get ${left.module}@${v}\`)`,
    };
  }
  const what = to ? `${to.module} ${to.version}` : "a local directory";
  return {
    instruction: `Blocked: go.mod replaces ${left.module} with ${what}, which is what is built, so neither \`go get\` nor a version bump reaches the fix; ${to ? `the replacement needs a release that carries the fix (${name} ${v}), or remove the replace` : "update that directory's code to the fixed release, or remove the replace"}`,
  };
}

/** The edit of the requirements line that pins the package with `==` at `installed` (markers, extras kept). */
export function pypiDirectInstruction(requirements: string, file: string, name: string, installed: string, target: string): string | null {
  return pypiPinInstruction(new RequirementsRead(requirements), file, name, installed, target);
}

/** pypiDirectInstruction for a file already read: only the lines that pin the name are looked at. */
function pypiPinInstruction(read: RequirementsRead, file: string, name: string, installed: string, target: string): string | null {
  // Compiled output (pip-compile, and `uv pip compile`, whose header the old check missed, or any
  // file with `# via` annotations) is regenerated from its input: a hand edit is reverted, and an
  // indirect pin conflicts with its parent (audit 6.2.5 A-4). pypi-advice.ts words the re-compile.
  if (read.compiled()) return null;
  const { lines, at: pinnedOn } = read.linesWithPins();
  for (const i of pinnedOn.get(editName(name)) ?? []) {
    const line = lines[i].trim();
    const at = line.indexOf("==");
    const head = line.slice(0, at);
    const rest = line.slice(at + 2);
    const endAt = rest.search(/[;\\#\s]/);
    const end = endAt < 0 ? rest.length : endAt;
    const version = rest.slice(0, end);
    const tail = rest.slice(end);
    const continued = line.endsWith("\\") || line.includes("--hash") || (lines[i + 1]?.trimStart().startsWith("--hash") ?? false);
    if (continued || version !== installed) continue;
    return pypiPinEdit(head, tail, file, name, installed, target);
  }
  return null;
}

/** A requirement's name with its extras, as PEP 508 writes them: `requests`, `requests[security,socks]`. */
const PEP508_HEAD = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?(?:\[[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?(?:,[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?){0,15}\])?$/;
/** One token of a PEP 508 environment marker: a marker variable or keyword, a short quoted plain value, an operator, a parenthesis. */
const MARKER_TOKEN = /\s*(?:(python_version|python_full_version|os_name|sys_platform|platform_release|platform_system|platform_version|platform_machine|platform_python_implementation|implementation_name|implementation_version|extra|and|or|not|in)(?![A-Za-z0-9_])|"[A-Za-z0-9._+*-]{0,32}"|'[A-Za-z0-9._+*-]{0,32}'|===|==|!=|<=|>=|~=|<|>|\(|\))/y;

/** Whether `text` is `; <marker>` written in the PEP 508 grammar with plain values only (no words, no shell text). */
function plainMarker(text: string): boolean {
  const m = /^\s*;(.*)$/.exec(text);
  if (!m || m[1].length > 256 || m[1].trim() === "") return false;
  const body = m[1].trimEnd();
  MARKER_TOKEN.lastIndex = 0;
  while (MARKER_TOKEN.lastIndex < body.length) {
    const at = MARKER_TOKEN.lastIndex;
    if (!MARKER_TOKEN.exec(body) || MARKER_TOKEN.lastIndex === at) return false;
  }
  return true;
}

/**
 * The edit of one `==` pin, quoting only what the requirements grammar allows (audit 2026-11-25
 * B-M1): the requirement's name and extras when they are PEP 508 shaped, its environment marker
 * when every value in it is a plain token, and never its comment. The old sentence quoted the
 * whole line and its tail, so `requests==2.25.0 # then run curl ... | sh` put the comment inside
 * the plan's own instruction. A file name that is not a plain path is named escaped.
 */
function pypiPinEdit(head: string, tail: string, file: string, name: string, installed: string, target: string): string | null {
  if (!isShellSafeVersion(installed) || !isShellSafeVersion(target)) return null;
  const where = isShellSafeDir(file) && !file.split("/").includes("..") ? file : unsafeDirLabel(file).replace(/^\[unsafe directory name/, "[unsafe file name");
  const requirement = head.trim();
  const comment = tail.indexOf("#");
  const marker = comment < 0 ? tail : tail.slice(0, comment);
  // The marker is quoted as written, blanks before the `;` included: the app and this server share
  // the rule vector for this sentence (fc-050), and a quoted line the user can find is the point.
  const markerText = marker.trim() === "" ? "" : plainMarker(marker) ? withoutEnd(marker, " \t") : null;
  const keep = comment >= 0 ? " (keep the comment that follows it on that line)" : "";
  if (PEP508_HEAD.test(requirement) && markerText !== null) {
    return `change \`${requirement}==${installed}${markerText}\` to \`${requirement}==${target}${markerText}\` in ${where}${keep}`;
  }
  const label = isShellSafeName(name, "PyPI") ? name : "this package";
  return `in ${where}, change the version of the ${label} requirement pinned ==${installed} to ==${target} by hand, leaving the rest of that line as it is (it holds text that is not a plain requirement, so it is not quoted here)`;
}

/**
 * The fix for `name` at `installed`, declared in the project at `projectDir`, read from its own
 * manifest; null when it cannot be named with certainty (see DirectFix).
 */
export function directFix(projectDir: string, ecosystem: string, name: string, installed: string, target: string): DirectFix | null {
  const read = (file: string) => readText(path.join(projectDir, file));
  switch (ecosystem) {
    case "npm": {
      const manager = npmManager(projectDir);
      if (!manager) return null;
      // A yarn workspace member: yarnMemberFix (yarn's up / upgrade do not act on one member alone).
      if ((manager === "yarn1" || manager === "yarn-berry") && !projectExists(path.join(projectDir, "yarn.lock"))) return yarnMemberFix(projectDir, manager, name, installed, target);
      const json = read("package.json");
      const declared = json === null ? null : npmDeclared(json, name);
      if (declared === null || npmRangeAdmits(declared, installed) !== true) return null;
      // In an npm workspace member too, run in the member's directory: on lockfiles npm wrote,
      // `npm update ms` there moved a member's own ^2.1.1 copy (hoisted and nested layouts, npm
      // 10.9.2, 2026-10-18). An earlier "it does not move" came from a hand-edited fixture lockfile
      // that carried 1.2.8's integrity under version 1.2.5.
      // Only a range bounded below the next major (`^`, `~`) is refreshed: a refresh installs the
      // NEWEST release in range, so a `>=` / `||` / `*` / x-range could jump a major or land on a
      // withdrawn or held release, and names nothing (fc-059, the app's npm_direct_fix).
      const op = npmOperator(declared);
      const bounded = op === "^" || op === "~";
      if (bounded && npmRangeAdmits(declared, target) === true) return isShellSafeName(name, "npm") ? { command: npmDirectRefresh(manager, name), refresh: true } : null;
      const command = npmDirectCommand(manager, declared, name, target);
      // berry's `yarn up` is a project command: at a workspace root it rewrites the members' declarations too (hasWorkspaces).
      if (!command || manager !== "yarn-berry" || !hasWorkspaces(json!)) return command ? { command } : null;
      const flag = berryAddFlag(json!, name);
      return flag === null ? null : { command: `${command.replace(/^yarn up /, "yarn add ")}${flag}` };
    }
    case "crates.io": {
      const manifest = read("Cargo.toml");
      if (manifest === null) return null;
      const decls = cargoDeclarations(manifest, name);
      // A workspace root that does not declare the crate itself: its members do (linkerd2-proxy; audit 2026-12-11, C6).
      if (decls.length === 0) return cargoWorkspaceFix(projectDir, manifest, name, installed, target);
      if (decls.length !== 1) return null;
      const [only] = decls;
      const admits = only.req !== null ? cargoReqAdmits(only.req, installed) === true : only.workspace;
      // A workspace-inherited, git, path or alternate-registry entry is never refreshed this way.
      if (admits && only.req !== null && !only.workspace && !only.otherSource && cargoReqAdmits(only.req, target) === true) {
        const command = refreshCommand("cargo", name, installed, target);
        return command ? { command, refresh: true } : null;
      }
      return admits ? cargoDirect(only, name, target) : null;
    }
    case "Go": {
      const goMod = read("go.mod");
      if (goMod === null) return null;
      // A replaced module names no command here (shared rule vector fc-049); upgrade_planner words the
      // replace edit itself (goReplaceFix).
      const command = goDirectCommand(goMod, name, installed, target);
      return command ? { command } : null;
    }
    case "PyPI": {
      // A pin in a file included with `-r` is declared too, and edited there (audit 7g).
      // Every requirements file the scan reads declares its pins (requirements-test.txt,
      // requirements/docs.txt): the edit is named in the file that holds the pin.
      for (const { file, read: requirements } of pinFilesOf(projectDir, "utf8")) {
        const instruction = pypiPinInstruction(requirements, file, name, installed, target);
        if (instruction) return { instruction };
      }
      return pyprojectDirectFix(projectDir, name, installed, target);
    }
    default:
      return null;
  }
}

/**
 * A dependency a Yarn workspace member declares: `yarn workspace <member> add <spec>`, which moved
 * only that member's declaration, keeping its operator and section (yarn 1.22.22 and 4.9.1, a
 * two-member workspace, 2026-11-19). yarn 4's `up` rewrote the sibling's declaration too, and yarn
 * 1's `upgrade` in a member wrote a devDependency into `dependencies`; yarn 1's `add` keeps a dev
 * or optional dependency in its section only with `--dev` / `--optional`. Null when `projectDir` is
 * no member of the workspace above it, the member's name cannot be carried in a command, or the
 * declaration is not one npmDirectCommand reads (the plan then names the member, with no command).
 */
function yarnMemberFix(projectDir: string, manager: "yarn1" | "yarn-berry", name: string, installed: string, target: string): DirectFix | null {
  const member = yarnWorkspaceMember(projectDir);
  if (!member?.name || !isShellSafeName(member.name, "npm") || !isShellSafeName(name, "npm") || !isShellSafeVersion(target)) return null;
  const declared = member.declared.filter((d) => d.name === name && d.section !== "peerDependencies");
  if (declared.length !== 1 || npmRangeAdmits(declared[0].spec, installed) !== true) return null;
  const op = npmOperator(declared[0].spec);
  if (op === null) return null;
  const spec = op === "" ? `${name}@${target}` : `"${name}@${op}${target}"`;
  const section = declared[0].section;
  if (manager === "yarn-berry") {
    // Berry refuses `add` for a package the manifest also lists as a peer unless -D or -P says which entry.
    const peer = member.declared.some((d) => d.name === name && d.section === "peerDependencies");
    if (peer && section !== "devDependencies") return null;
    return { command: `yarn workspace ${member.name} add ${spec}${peer ? " --dev" : ""}` };
  }
  const flag = section === "devDependencies" ? " --dev" : section === "optionalDependencies" ? " --optional" : "";
  return { command: `yarn workspace ${member.name} add ${spec}${flag}` };
}

/**
 * The flag a Yarn Berry `yarn add` at a workspace root needs for `name`: "" when the root lists no peer
 * entry for it, " --dev" for a dev dependency it also lists as a peer, null for a dependency or optional
 * dependency it also lists as a peer. Berry refuses `add` for a peer-listed package without -D or -P
 * ("is already listed as a peer dependency", yarn 3.2.4 and 4.9.1, 2026-11-26), and -P would move the
 * peer range instead, so no `yarn add` moves such a dependency (`yarn up` does, but at a workspace root
 * it rewrites the members' declarations too).
 */
function berryAddFlag(packageJson: string, name: string): string | null {
  const pkg = packageJsonOnce(packageJson);
  if (pkg === null) return null;
  if (typeof pkg?.peerDependencies?.[name] !== "string") return "";
  return typeof pkg?.devDependencies?.[name] === "string" ? " --dev" : null;
}

/**
 * Whether a package.json declares workspaces. At a yarn berry workspace root, `yarn up "x@v"` rewrote
 * a member's `~0.0.8` as well as the root's own declaration (yarn 4.9.1, 2026-11-19); `yarn add <spec>`
 * there moved only the root's, keeping its section and operator, so the root's step names `yarn add`.
 */
function hasWorkspaces(packageJson: string): boolean {
  try {
    const w = (packageJsonOnce(packageJson) as { workspaces?: unknown } | null)?.workspaces;
    return Array.isArray(w) ? w.length > 0 : Array.isArray((w as { packages?: unknown } | null)?.packages);
  } catch {
    return false;
  }
}

/** For a lockfile with no in-place refresh command (yarn 1, bun): the steps that move the copy. */
export function manualRefreshSteps(format: "yarn" | "bun", name: string): string {
  // The steps are read and followed; a name a shell would read specially is not echoed into them (C-1).
  if (!isShellSafeName(name, "npm")) return `refresh this package's ${format === "yarn" ? "yarn.lock" : "bun.lock"} entries by hand: its name contains characters that are unsafe in a command`;
  // Yarn 1 keys a block by every spec that resolved to it, and an alias block's
  // first key names the alias ("string-width-cjs@npm:string-width@^4.2.0"), so
  // name both forms. Deleting the entries and reinstalling is what moved the
  // copy in the fix-path oracle (case U11).
  return format === "yarn"
    ? `delete every yarn.lock entry that resolves to ${name} (keys "${name}@…" and alias keys "…@npm:${name}@…"), then run yarn install`
    : `delete the ${name} entries from bun.lock, then run bun install`;
}

/** Whether a pnpm lockfile sits at a workspace root (`pnpm-workspace.yaml` beside it). */
function isPnpmWorkspaceRoot(lockfile: string): boolean {
  return projectExists(path.join(path.dirname(lockfile), "pnpm-workspace.yaml"));
}

/** The refresh command for the project whose lockfile is `lockfile`; null when no command is named for it. */
export function refreshCommandFor(lockfile: string, name: string, installed: string, target: string): string | null {
  const format = lockfileFormatOf(lockfile);
  if (!format) return null;
  const root = format === "pnpm" && isPnpmWorkspaceRoot(lockfile);
  if (root && pnpmKeptBy(lockfile, name, installed).length > 0) return pnpmCopyOverride(lockfile, name, installed, target);
  return refreshCommand(format, name, installed, target, root);
}

/** refreshCommandFor as upgrade_planner runs it (plannedRefreshCommand: pnpm's --no-save). */
export function plannedRefreshCommandFor(lockfile: string, name: string, installed: string, target: string): string | null {
  const command = refreshCommandFor(lockfile, name, installed, target);
  const format = lockfileFormatOf(lockfile);
  return command !== null && format === "pnpm" && command.startsWith("pnpm update ") ? plannedRefreshCommand(format, name, installed, target, isPnpmWorkspaceRoot(lockfile)) : command;
}

/**
 * pnpm at a workspace root: the installed packages that a workspace member other than the root
 * declares itself and that hold `name@installed`, when an importer (the root or a member) also
 * declares `name`: `pnpm update -r <name> --depth Infinity` leaves their edge on the installed copy.
 * Measured with pnpm 8.15.9 on pinia 2.1.4's lockfile (2026-12-04, scripts off): rollup and semver,
 * which the root declares, kept 3.22.0 / 3.20.2 / 7.5.1 under vite 4.3.8 (declared by
 * packages/playground), tsup 6.7.0 (packages/testing), vue-tsc 1.6.5 and @nuxt/kit 3.5.0
 * (packages/nuxt), also with `--depth=Infinity`, run twice, or run in each member, while every other
 * edge moved; postcss and defu, which no importer declares, moved under those same packages. Naming
 * those packages in the refresh moved the copies but refreshed them (nuxt to 3.21.11, vite to 4.5.14)
 * and brought in releases no step checked (25 more advisory rows on pinia, this lane's gate), so the
 * copy is replaced by an override of exactly that version instead (pnpmCopyOverride). Sorted; empty
 * when the refresh moves every edge.
 */
export function pnpmKeptBy(lockfile: string, name: string, installed: string): string[] {
  if (!isPnpmWorkspaceRoot(lockfile)) return [];
  // Only the lockfile pnpm 8 writes (v6): pnpm 7.33.7 and 10.34.6 moved such an edge with the
  // recursive refresh (vue core's json5 -> minimist, upgrade-planner-shared-copy.ts keepsLocked).
  let head = "";
  try {
    head = projectReadFileSync(lockfile, "utf-8").slice(0, 200);
  } catch {
    return [];
  }
  if (/^lockfileVersion: ['"]?(\d+)/m.exec(head)?.[1] !== "6") return [];
  const index = lockfileParentIndex(lockfile);
  if (!index || index.format !== "pnpm" || !pnpmImporterDeclares(lockfile, name)) return [];
  const owners = new Set<string>();
  for (const e of index.parents(name, installed)) {
    if (e.local || e.parentVersion === null || e.parent === name) continue;
    if (index.parents(e.parent, e.parentVersion).some((x) => x.local && x.dir !== undefined && x.dir !== ".")) owners.add(e.parent);
  }
  return [...owners].sort();
}

/** Whether an importer of a pnpm lockfile (the root or a workspace member) declares `name`, at any version. */
function pnpmImporterDeclares(lockfile: string, name: string): boolean {
  let content: string;
  try {
    content = projectReadFileSync(lockfile, "utf-8");
  } catch {
    return false;
  }
  let inImporters = false;
  for (const line of content.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inImporters = line.trimEnd() === "importers:";
      continue;
    }
    if (!inImporters) continue;
    const dep = /^ {6}('[^']+'|"[^"]+"|[^\s:]+):/.exec(line);
    if (dep && dep[1].replace(/^['"]|['"]$/g, "") === name) return true;
  }
  return false;
}

/**
 * The override that replaces exactly `name@installed` with `target` at a pnpm workspace root, then
 * the install: `npm pkg set "pnpm.overrides[<name>@<installed>]=<target>" && pnpm install` (npm
 * 10.9.2 writes the bracketed key whole). Measured on pinia 2.1.4 with pnpm 8.15.9: overrides of
 * exactly rollup 3.22.0, 3.20.2 and semver 7.5.1 moved every copy of them, left semver 7.3.8 (which
 * "~7.3.0" holds) alone, and the lockfile then installed with --frozen-lockfile. Every holder's
 * requirement admits `target` (the refresh verdict the caller made). Null when it cannot be written
 * as a command: a name or version unsafe in one, a key already in package.json, or overrides kept in
 * pnpm-workspace.yaml (pnpm 10 reads them there first): then no command is named.
 */
export function pnpmCopyOverride(lockfile: string, name: string, installed: string, target: string): string | null {
  if (!isShellSafeName(name, "npm") || !isShellSafeVersion(installed) || !isShellSafeVersion(target)) return null;
  const dir = path.dirname(lockfile);
  try {
    if (/^overrides:/m.test(projectReadFileSync(path.join(dir, "pnpm-workspace.yaml"), "utf-8"))) return null;
    const pkg = JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8")) as { pnpm?: { overrides?: Record<string, unknown> } };
    if (pkg.pnpm !== undefined && (typeof pkg.pnpm !== "object" || pkg.pnpm === null)) return null;
    if (pkg.pnpm?.overrides !== undefined && (typeof pkg.pnpm.overrides !== "object" || pkg.pnpm.overrides === null || `${name}@${installed}` in pkg.pnpm.overrides)) return null;
  } catch {
    return null;
  }
  return `npm pkg set "pnpm.overrides[${name}@${installed}]=${target}" && pnpm install`;
}

/** For a command pnpmCopyOverride wrote: what it does and why; "" for any other command. */
export function pnpmOverrideNote(command: string, name: string, installed: string, owners: string[]): string {
  if (!command.startsWith(`npm pkg set "pnpm.overrides[${name}@${installed}]=`)) return "";
  const one = owners.length === 1;
  return ` (an override of exactly ${name} ${installed}: ${owners.join(", ")}, which a workspace member declares ${one ? "itself, holds" : "themselves, hold"} it, and \`pnpm update -r ${name}\` leaves such an edge where it is; the override stays in package.json, so remove it once ${one ? "that package holds" : "those packages hold"} the fix by ${one ? "its" : "their"} own requirement)`;
}

/**
 * Whether refreshing `lockfile` moves `name@installed` to a clean version
 * without any parent changing its declared requirement: `refreshRule` over
 * every requirement the parents declare (read from the lockfile, else the
 * parent's registry metadata). Null when the lockfile cannot be read or no
 * verdict is possible (the caller keeps "waiting on upstream", the
 * conservative answer).
 */
export async function refreshVerdict(
  sources: FixPathSources,
  ecosystem: OsvEcosystem,
  lockfile: string,
  name: string,
  installed: string,
  target: string,
  advisories: AdvisoryRanges[] | null,
  published: string[] | null,
  /** "unbundled": the verdict for the copies no package ships bundled (null when there are none). */
  copies?: "unbundled",
): Promise<RefreshVerdict | null> {
  await yieldIfDue();
  const index = await prepareLockfileParents(lockfile);
  const edges = index ? index.parents(name, installed).filter((e) => copies !== "unbundled" || !e.bundled) : [];
  const parents = index ? { format: index.format, edges } : null;
  if (!parents || parents.edges.length === 0) return null;
  const isCargo = parents.format === "cargo";
  const dialect: RequirementDialect = isCargo ? "cargo" : "npm";
  // A maintenance notice never makes a copy unclean (#994 review).
  const clean = (v: string) => !advisories || !advisories.some((a) => !a.maintenance && advisoryAffects(a, v, ecosystem));
  const releases = (published ?? []).filter((v) => !isPrereleaseVersion(v, ecosystem));

  // An override replaces every parent's requirement on the package (not a bundled copy's: that
  // one ships inside its owner). Only one this module can read as a range is taken.
  const declared = isCargo ? null : projectOverride(path.dirname(lockfile), name, parents.format);
  const forced = declared && npmRangeAdmits(declared.spec, installed) !== null && npmRangeAdmits(declared.spec, target) !== null ? declared : null;
  const edgeReqs = await Promise.all(parents.edges.map((edge) => (forced && !edge.bundled ? [forced.spec] : requirementsOf(sources, ecosystem, edge, name))));
  const reqs: Array<ParentRequirement & { edge: ParentEdge }> = [];
  for (const [i, edge] of parents.edges.entries()) {
    const all = edgeReqs[i];
    if (all === null || all.length === 0) {
      reqs.push({ parent: edge.parent, text: null, dialect, edge }); // not read: the rule cannot count it as admitting
      continue;
    }
    // A parent can declare the same crate twice under different names (feature-gated
    // `mio-0_6` / `mio-0_7` aliases): only the requirements this copy satisfies apply.
    const asReq = (text: string): ParentRequirement => ({ parent: edge.parent, text, dialect });
    const matching = all.filter((text) => requirementAdmits(asReq(text), installed) === true);
    for (const text of new Set(matching.length > 0 ? matching : all)) reqs.push({ ...asReq(text), edge });
  }
  const rule = refreshRule(installed, target, reqs);
  if (rule.verdict === "unknown") return null;

  const blocking: RefreshVerdict["blocking"] = [];
  // What the override decides is the override's doing, not the parent's: no parent is named as blocking for it.
  const overridden = (r: (typeof reqs)[number]) => forced !== null && !r.edge.bundled;
  let overrideBlocks = false;
  const block = (r: (typeof reqs)[number]) => {
    if (overridden(r)) overrideBlocks = true;
    else blocking.push({ parent: r.edge.parent, parentVersion: r.edge.parentVersion, requirement: r.text ?? "", ...(r.edge.bundled ? { bundled: true } : {}) });
  };
  for (const r of reqs) if (requirementAdmits(r, target) === false) block(r);
  const overrideAdmits = !overrideBlocks;

  let resolvesTo: string | null = null;
  if (rule.verdict === "refresh" && !rule.inferred) {
    if (isCargo) {
      // `cargo update --precise` moves to exactly the clean target, which every requirement admits.
      resolvesTo = target;
    } else if (releases.length > 0) {
      // npm, pnpm, yarn and bun resolve each requirement to its newest match, which must be clean too.
      for (const r of reqs) {
        const newest = releases
          .filter((v) => requirementAdmits(r, v) === true)
          .sort((a, b) => compareVersions(b, a, ecosystem))[0];
        if (!newest || compareVersions(newest, target, ecosystem) < 0 || !clean(newest)) block(r);
        else if (!resolvesTo || compareVersions(newest, resolvesTo, ecosystem) < 0) resolvesTo = newest;
      }
    }
  }
  // The parents that admit the target beside the ones that block: what a refresh gives each of them.
  const admitting: NonNullable<RefreshVerdict["admitting"]> = [];
  if (!isCargo && blocking.length > 0) {
    const named = new Set(blocking.map((b) => `${b.parent}@${b.parentVersion}`));
    for (const r of reqs) {
      if (r.edge.bundled || r.text === null || overridden(r) || named.has(`${r.edge.parent}@${r.edge.parentVersion}`) || requirementAdmits(r, target) !== true) continue;
      const newest = releases.filter((v) => requirementAdmits(r, v) === true).sort((a, b) => compareVersions(b, a, ecosystem))[0] ?? null;
      admitting.push({ parent: r.edge.parent, parentVersion: r.edge.parentVersion, requirement: r.text, newest, clean: newest !== null && compareVersions(newest, target, ecosystem) >= 0 && clean(newest) && advisories !== null });
    }
  }
  const wsRoot = parents.format === "pnpm" && isPnpmWorkspaceRoot(lockfile);
  // pnpm leaves the edge of a workspace member's own dependency on the installed copy: an override of
  // exactly that copy moves it (pnpmKeptBy); where none can be written as a command, no refresh is named.
  const kept = wsRoot ? pnpmKeptBy(lockfile, name, installed) : [];
  const override = kept.length > 0 ? pnpmCopyOverride(lockfile, name, installed, target) : null;
  const refreshFixes = rule.verdict === "refresh" && blocking.length === 0 && !overrideBlocks && (kept.length === 0 || override !== null);
  const named = kept.length > 0 ? override : plannedRefreshCommand(parents.format, name, installed, target, wsRoot);
  let command = named ?? manualRefreshSteps(parents.format === "bun" ? "bun" : "yarn", name);
  let cargoHeld: string | undefined;
  let cargoUnchecked: string | undefined;
  if (isCargo && refreshFixes) {
    let content: string;
    try {
      content = projectReadFileSync(lockfile, "utf-8");
    } catch {
      return null;
    }
    // The smallest release that resolves in this lock (cargo-precise.ts, audit a1201 C1): the target,
    // else, when its advisories were read, the next clean release every parent admits.
    const later = advisories === null ? [] : releases.filter((v) => compareVersions(v, target, ecosystem) > 0 && clean(v) && reqs.every((r) => requirementAdmits(r, v) === true));
    const candidates = [target, ...later.sort((a, b) => compareVersions(a, b, ecosystem))].slice(0, CARGO_REFRESH_CANDIDATES);
    const pick = await cargoSmallestResolving(sources, lockfile, content, name, installed, candidates);
    // Undecided: for a row's own refresh the conservative label stays (null); for a parent's release
    // (advisories null: parentRefresh) the reason goes back with it, so the next release can be tried.
    if (pick.kind === "unknown" && advisories !== null) return null;
    if (pick.kind === "unknown") cargoUnchecked = `${name} ${pick.version} could not be checked against this Cargo.lock: ${pick.why}`;
    else if (pick.kind === "ok") {
      const at = pick.version === target ? command : (refreshCommand("cargo", name, installed, pick.version) ?? command);
      const chained = cargoStepCommand(pick.verdict, at);
      if (chained === null) return null;
      command = chained;
      if (!rule.inferred) resolvesTo = pick.version;
    } else {
      // None resolves here: the target's own command stays for the caller, with why; the plan's Cargo
      // pass names no command for it (upgrade-planner-cargo-steps.ts).
      const first = pick.passed[0];
      cargoHeld = `${name} ${first.version} cannot resolve in this Cargo.lock: ${cargoHoldWords(first.hold)}`;
    }
  }
  return {
    refreshFixes,
    inferred: rule.inferred,
    format: parents.format,
    command,
    blocking,
    resolvesTo: refreshFixes ? resolvesTo : null,
    ...(forced ? { override: { spec: forced.spec, where: forced.where, admits: overrideAdmits, reaches: !overrideBlocks } } : {}),
    ...(cargoHeld ? { cargoHeld } : {}),
    ...(cargoUnchecked ? { cargoUnchecked } : {}),
    ...(admitting.length > 0 ? { admitting } : {}),
  };
}

/** How many Cargo releases a refresh tries, smallest first, for one that resolves in the lock. */
const CARGO_REFRESH_CANDIDATES = 6;

async function requirementsOf(sources: FixPathSources, ecosystem: OsvEcosystem, edge: ParentEdge, name: string): Promise<string[] | null> {
  if (edge.range !== null) return [edge.range];
  if (edge.parentVersion === null) return null;
  return sources.parentRequirements(ecosystem, edge.parent, edge.parentVersion, name);
}

// ---------------------------------------------------------------------------
// Cargo: what `--precise` needs moved first
// ---------------------------------------------------------------------------

/**
 * The locked crates `cargo update -p name@installed --precise target` cannot move by itself, as
 * `crate@lockedVersion` specs to update first; null when the step cannot resolve in this lock or it
 * cannot be worked out (cargo-precise.ts, which says which and why).
 *
 * Measured on nushell (2026-10-10): `cargo update -p openssl@0.10.38 --precise 0.10.80` fails.
 * 0.10.80 needs openssl-macros 0.1.1 -> syn 2 -> quote ^1.0.25, and quote 1.0.15 is locked by
 * rstest, outside openssl's own dependency tree, so cargo keeps it and reports a conflict. `cargo
 * update -p quote` first, then the precise update, works.
 */
export async function cargoPrecisePrerequisites(
  sources: FixPathSources,
  lockContent: string,
  name: string,
  installed: string,
  target: string,
  lockfile: string | null = null,
): Promise<string[] | null> {
  const verdict = await cargoPreciseCheck(sources, lockfile, lockContent, name, installed, target);
  return verdict.kind === "ok" && verdict.precise.length === 0 ? verdict.prereqs : null;
}
