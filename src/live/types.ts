// SPDX-License-Identifier: Apache-2.0

import type { PrivateDependency } from "./private-packages.js";

export type OsvEcosystem =
  | "npm"
  | "crates.io"
  | "PyPI"
  | "Go"
  | "Maven"
  | "NuGet"
  | "RubyGems"
  | "Packagist"
  | "Pub";

/** The reinstall command that brings node_modules back in line with a directory's lockfile. */
export type InstallFixCommand = "pnpm install" | "npm ci" | "yarn install" | "bun install";

export interface ResolvedDependency {
  name: string;
  version: string | null;
  ecosystem: OsvEcosystem;
  isDev: boolean;
  isDirect: boolean;
  devScopeKnown: boolean;
  /** Target spec gating this dep (e.g. `cfg(windows)`), or null if unconditional. */
  target: string | null;
  /** False when `target` is not active on the host platform (advisory is not relevant). */
  platformActive: boolean;
  /**
   * Manifest directories this exact (ecosystem, name, version) resolved from.
   *
   * A scan root can span several independent workspaces — `src-tauri/`,
   * `relay/`, `victauri-gauntlet/` all sit under one repo and pin their own
   * versions. Without this, dedupe collapsed them and the report named a
   * vulnerable version with no way to say WHICH workspace pinned it, so a
   * patched primary crate looked vulnerable because a sibling lagged.
   */
  sourceDirs: string[];
  /**
   * The `sourceDirs` whose own lockfile holds this exact copy WITHOUT building it on this host,
   * while another directory's does (dependency-set.ts): platform activity is a fact about one
   * lockfile, not about a name and a version. Absent when every directory agrees.
   */
  platformInactiveDirs?: string[];
  /**
   * npm DIRECT deps resolved from a lockfile only: the version node_modules
   * actually holds (walking up for hoisted workspaces), or null when it is not
   * installed or unreadable. Undefined when the check did not run (another
   * ecosystem, no node_modules, or versions read from a manifest).
   */
  installedVersion?: string | null;
  /**
   * Set on the extra audit entry that asks OSV about an INSTALLED version the
   * lockfile does not pin: the lockfile's version of the same package. The
   * entry exists so `vulnerable_installed` is OSV's answer, not a guess.
   */
  installDriftOf?: string;
  /** On drift entries: the command that reinstalls from the lockfile. */
  installFix?: InstallFixCommand;
  /**
   * Set when no lockfile pins this dependency: the requirement the manifest
   * declares ("^1.2.0"). `version` is then that range's floor, NOT an
   * installed version, and the dependency is never sent to OSV as if it were.
   */
  declaredRange?: string;
}

/**
 * One npm direct dependency whose installed copy differs from its lockfile.
 * `dir` is the manifest directory, spelled as the resolution group spells it.
 */
export interface InstallDriftRecord {
  package: string;
  dir: string;
  lockfileVersion: string;
  installedVersion: string;
  fix: InstallFixCommand;
  isDev: boolean;
  /**
   * The requirement package.json writes for it, when the lockfile's version does not meet it and the reinstall resolves
   * it again (pnpm, Yarn, Bun; `npm ci` refuses such a lockfile): the reinstall then installs a release the lockfile does
   * not hold (review A of the 2026-12-22 fix round).
   */
  resolvesAgainFor?: string;
}

/** A file one resolution group read its versions from. */
export interface ResolutionSourceRecord {
  /** Absolute path. */
  path: string;
  /** lockfile = exact versions; manifest = exact requirement pins; declared_ranges = no lockfile, range floors only. */
  kind: "lockfile" | "manifest" | "declared_ranges";
  /** Modification time when it was read, or null if it vanished since. */
  mtimeMs: number | null;
}

/** When the dependency set in use was assembled, and from which files. */
export interface ResolutionProvenance {
  resolvedAt: string;
  sources: ResolutionSourceRecord[];
}

/**
 * An OSV record. The `/v1/querybatch` endpoint returns only `{ id, modified }`
 * per vulnerability (a lightweight index); the rich fields are populated only
 * after hydrating each advisory via `/v1/vulns/{id}`. Hence every field beyond
 * `id` is optional — consumers must tolerate the un-hydrated shape.
 */
export interface OsvVulnerability {
  id: string;
  summary?: string;
  details?: string;
  aliases?: string[];
  severity?: Array<{ type: string; score: string }>;
  affected?: Array<{
    /** Optional in the OSV schema: an entry with only GIT ranges has no package (EEF-CVE-2026-56812). */
    package?: { name: string; ecosystem: string };
    ranges: Array<{
      type: string;
      events: Array<{ introduced?: string; fixed?: string; last_affected?: string; limit?: string }>;
    }>;
    /** Versions listed explicitly, in addition to (or instead of) the ranges. */
    versions?: string[];
    /**
     * RustSec puts `informational` (unmaintained | unsound | notice; null for a vulnerability) here, per
     * package, with the exploit `categories` it files the advisory under and its `cvss` vector.
     */
    database_specific?: { informational?: string | null; categories?: string[] | null; cvss?: string | null };
  }>;
  references?: Array<{ type: string; url: string }>;
  /** GitHub-advisory severity label: LOW | MODERATE | HIGH | CRITICAL; `cwe_ids` (CWE-506 = malicious code). */
  database_specific?: { severity?: string; cwe_ids?: string[]; informational?: string | null };
  /** Set (to an RFC3339 timestamp) when the advisory has been withdrawn/retracted. */
  withdrawn?: string;
  published?: string;
  modified?: string;
}

export interface VulnerabilityEntry {
  package: string;
  currentVersion: string;
  ecosystem: OsvEcosystem;
  isDev: boolean;
  isDirect: boolean;
  devScopeKnown: boolean;
  vulnId: string;
  aliases: string[];
  severity: "critical" | "high" | "medium" | "low" | "unknown";
  cvssScore: number | null;
  /**
   * Set when `severity` is not this record's own: it rates nothing (Go's
   * records) and names a GHSA alias, whose rating it took (osv-scanner.ts
   * rateFromAliases). The alias's id.
   */
  severityFrom?: string;
  /** A malicious-package record (malware.ts isMalware: a MAL- id or alias, or CWE-506). */
  malware?: boolean;
  /**
   * Whether the record makes this a maintenance notice for this package
   * (maintenance.ts isMaintenanceRecord: a stated `informational` class decides, the
   * wording only when none is stated). Absent only on foreign or stub entries, which
   * fall back to the summary wording; the scan cache key moved to osv:v3 so entries
   * cached by 6.2.4 without it are never read (osv:v4 since CVSS v4.0 grades and OSV-read range
   * bounds changed what an entry holds; osv:v5 since round-4 text cleaning and malware reading; osv:v6 since round-5 advisory-id validation and release-level malware; osv:v7 since summaries are capped at
   * ADVISORY_SUMMARY_MAX and quoted, and a record already in hand grades an advisory whose /v1/vulns fetch failed;
   * osv:v9 since RustSec's malicious class and "removed from ... for malicious code" read as malware (round 8, B3); v8 since an alias with whitespace or a control character inside is dropped, not glued into one id, r7).
   */
  maintenance?: boolean;
  /**
   * Set when OSV matched this advisory but its record could not be fetched:
   * only the id is known. `severity` is then `unknown` and `fixedVersion`
   * null because nothing was read, not because the advisory is ungraded or
   * unfixed. Such a row is never cached, never dropped by a severity filter,
   * and never worded as "no fix published".
   */
  detailUnavailable?: true;
  /**
   * With `detailUnavailable`: the record was not asked for at all in this scan (its limit on
   * record requests, or the time it had for them), which is not OSV.dev failing to return it.
   */
  detailNotAsked?: true;
  /** With `detailNotAsked`: the call's time ran out first, and the record is being read after it (record-queue.ts). */
  detailReadingOn?: true;
  summary: string;
  fixedVersion: string | null;
  published: string;
  references: string[];
  /** Target spec gating the affected dep, or null if unconditional. */
  target: string | null;
  /** False when the affected dep is not active on the host platform. */
  platformActive: boolean;
  /**
   * Manifest directories that pin this vulnerable version. Answers the first
   * question a reader asks — *which project do I go fix?* — which a flat
   * package-name list cannot.
   */
  sourceDirs: string[];
  /** The `sourceDirs` that lock this copy without building it on this host (ResolvedDependency.platformInactiveDirs). */
  platformInactiveDirs?: string[];
  /**
   * Set when this row is about an INSTALLED version the lockfile does not pin
   * (node_modules drift): the lockfile's version of the same package.
   */
  installDriftOf?: string;
  /** On drift rows: the command that reinstalls from the lockfile. */
  installFix?: InstallFixCommand;
}

export interface VulnerabilityScanResult {
  scannedAt: string;
  projectPath: string;
  ecosystemsScanned: string[];
  totalScanned: number;
  totalVulnerable: number;
  /** Vulnerable packages that are NOT active on the host platform (relevance noise). */
  platformInactiveVulnerable: number;
  bySeverity: { critical: number; high: number; medium: number; low: number; unknown: number };
  vulnerabilities: VulnerabilityEntry[];
  /** Dependencies OSV answered for and found no advisory on (unchecked ones are never counted clean). */
  cleanCount: number;
  scanDurationMs: number;
  cached: boolean;
  /** True when any dependency has no advisory answer (`unchecked` > 0), or lookups are disabled. */
  offline: boolean;
  /**
   * Dependencies with NO advisory answer: OSV.dev could not be reached, failed,
   * timed out, or the query budget ran out, and no earlier answer was cached.
   * Their absence from `vulnerabilities` means nothing. Absent (= 0) on older
   * stubs.
   */
  unchecked?: number;
  /**
   * Which dependencies those are: `ecosystem\0name\0version` each (r7: a planner row whose own
   * answer is missing must not read as low risk with a clean newest release). Absent when none.
   */
  uncheckedDependencies?: string[];
  /** Why `unchecked` dependencies have no answer, in words; null when every one was answered. */
  uncheckedReason?: string | null;
  /**
   * Dependencies left out because their names are private (private-packages.ts): never sent, so
   * nothing is known about them. `dependencies` lists at most 50, each with why.
   */
  privateExcluded?: {
    count: number;
    dependencies: PrivateDependency[];
    /** Of `count`, those withheld only because a lockfile or manifest could not be read: how many, the first names, and the files (project-relative). */
    unreadable?: { count: number; names: string[]; files: string[] };
  };
  /** The project's own packages recognised (workspace members, local packages inside it): not dependencies, so in no count. */
  ownPackages?: number;
  /** An `.npmrc` default registry that is not public: unscoped names are still looked up publicly (private-packages.ts). */
  registryNotice?: string;
  /** Dependencies answered from an OSV answer older than the 1 h cache life, because a fresh query failed. */
  staleAnswers?: number;
  /** Why fresh answers were not had for the `staleAnswers` dependencies. */
  staleReason?: string;
  /** fetched_at (SQLite UTC, "YYYY-MM-DD HH:MM:SS") of the oldest stale answer used. */
  staleOldestFetchedAt?: string | null;
  /**
   * Live lookups are off (FOURDA_OFFLINE): OSV.dev was not asked, and every answer in this result
   * (counted in `staleAnswers`) is a cached one, fresh or past its 1 h life; `staleExpired` of them
   * are past it. Without a cached answer a dependency is unchecked (pre-publish round 10, W5).
   */
  cacheOnly?: true;
  staleExpired?: number;
  /**
   * The scan was asked to refresh (force_refresh) and OSV.dev gave no new answer for the
   * `staleAnswers` dependencies: the cached answers were kept and stand in for them.
   */
  refreshFailed?: true;
  /**
   * Ids of advisories OSV matched whose record it did not return (rows with
   * `detailUnavailable`). Their severity and fix version are not known, so
   * the scan is not a complete answer: absent when every record was read.
   */
  detailsUnchecked?: string[];
  /** How many of `detailsUnchecked` the scan did not ask for at all, and why, in words (absent when none). */
  detailsNotAsked?: number;
  detailsUncheckedReason?: string;
  /**
   * Of those, how many are being read after this call because its time ran out (requests still out,
   * or queued: record-queue.ts); the next call answers them from the cache. Absent when none.
   */
  detailsInBackground?: number;
  /** Of those, how many the call ran out of time for and could not hand on (the background queue was full). */
  detailsNotQueued?: number;
  /** Records rated from a GHSA alias, and those that name one but stay unknown (cap, time budget, no answer), with why. */
  aliasSeverity?: AliasSeverityReport;
  /**
   * Requests to OSV.dev made for this scan (its own, or a concurrent scan's that carried its
   * dependencies): 0 when every answer came from the cache. Absent on a result no network scan
   * produced (a stub, a scan that did not finish), where what was sent is not known from here.
   */
  osvRequests?: number;
  /**
   * Installed copies at npm's security-placeholder version (`0.0.N-security`) of a name a
   * malicious-package record covers. Not in `vulnerabilities` (the placeholder is not the
   * malware) and never in `cleanCount`: the step is removing the dependency. Absent when none.
   */
  securityPlaceholders?: SecurityPlaceholder[];
}

/** One installed copy that claims to be npm's empty placeholder for a name taken down as malware. */
export interface SecurityPlaceholder {
  ecosystem: OsvEcosystem;
  package: string;
  version: string;
  /** The malicious-package records that name the package, sorted. */
  ids: string[];
  isDirect: boolean;
  isDev: boolean;
  devScopeKnown: boolean;
  sourceDirs: string[];
}

export interface AliasSeverityReport {
  /** Records whose severity came from their GHSA alias. */
  rated: number;
  /** GHSA alias ids that could not be read (cap, time budget, no answer): they never lower a grade. */
  unresolved: string[];
  /** Record ids that name a GHSA alias and are still unknown: no alias of theirs could be read or graded. */
  ungraded: string[];
  /** Why `unresolved` or `ungraded` is not empty; null when both are. */
  reason: string | null;
}

/** How much of a dependency set OSV actually answered for. */
export interface VulnerabilityCoverage {
  complete: false;
  /** Dependencies sent for checking. */
  total_dependencies: number;
  /** Dependencies with an advisory answer (fresh or stale). */
  checked_dependencies: number;
  /** Dependencies with NO answer: nothing is known about their advisories. */
  unchecked_dependencies: number;
  /** Dependencies answered only from an expired cached answer (a fresh query failed); present when any were. */
  stale_dependencies?: number;
  /** Advisories matched whose record OSV did not return: severity and fix version unknown; present when any were. */
  details_unchecked?: number;
  /** Private dependencies never sent (not counted in total_dependencies); present when any were. */
  private_dependencies?: number;
  /** The first of them, each with why it is private. */
  private_dependency_list?: PrivateDependency[];
  /** VulnerabilityScanResult.registryNotice, when the answer is incomplete for another reason too. */
  registry_notice?: string;
  /** Why, in words ("OSV.dev unreachable (fetch failed)", "live lookups disabled (FOURDA_OFFLINE=true)"). */
  reason: string;
  /** One line to read first; never a clean result. */
  note: string;
}

export interface LiveHeadline {
  id: string;
  title: string;
  url: string | null;
  source: "hacker_news";
  points: number;
  comments: number;
  published: string;
  relevanceScore: number;
  relevanceReason: string;
}

export interface LiveIntelligenceStatus {
  enabled: boolean;
  offline: boolean;
  lastOsvRefresh: string | null;
  lastHnRefresh: string | null;
  cachedVulnCount: number;
  cachedHeadlineCount: number;
}

// =============================================================================
// Registry Package Info (Phase 2)
// =============================================================================

export interface RegistryPackageInfo {
  name: string;
  ecosystem: OsvEcosystem;
  currentVersion: string | null;
  latestVersion: string | null;
  latestStableVersion: string | null;
  versionsBehind: SemverDistance | null;
  deprecated: boolean;
  deprecationMessage: string | null;
  lastPublished: string | null;
  license: string | null;
  weeklyDownloads: number | null;
  isDev: boolean;
  fetchError: string | null;
  /**
   * No lockfile: the declared requirement ("^1.2.0"); `currentVersion` is then
   * its floor, not an installed version.
   */
  declaredRange?: string;
  /**
   * The version node_modules actually holds, present only when it differs
   * from `currentVersion` (the lockfile's). Several differing installs across
   * workspaces are listed comma-separated.
   */
  installedVersion?: string;
  /**
   * dependency_health: present when `latestStableVersion` is NOT offered as an upgrade: an advisory
   * affects it or the registry withdrew it. The newest release above `currentVersion` that is
   * neither (null when none), which `versionsBehind` is then measured to.
   */
  latestSafeVersion?: string | null;
  /** dependency_health: why `latestStableVersion` is not offered, or that it could not be checked. */
  latestStableNote?: string;
}

export interface SemverDistance {
  major: number;
  minor: number;
  patch: number;
  label: "up-to-date" | "patch" | "minor" | "major";
}

export interface DependencyHealthResult {
  scannedAt: string;
  projectPath: string;
  ecosystemsScanned: string[];
  /**
   * Direct dependencies checked against their registries (the rows in
   * `dependencies`; devDependencies only with include_dev). Freshness,
   * deprecation and `outdatedCount` / `deprecatedCount` are over these.
   */
  totalDeps: number;
  /** Installed packages (direct and transitive) the vulnerability scan covered: what `vulnerableCount` ranges over. */
  treeDeps?: number;
  /** Of `vulnerableCount`, the packages a manifest declares directly. Null when the check is incomplete. */
  vulnerableDirectCount?: number | null;
  /** The penalties the score subtracts from 100, and how each is computed. Absent when the score is withheld. */
  healthScoreBasis?: { vulnerabilities: number; outdated: number; deprecated: number; note: string };
  outdatedCount: number;
  deprecatedCount: number;
  /**
   * Distinct packages with an advisory that is built on this host and is not a
   * maintenance notice — the same set `vulnerability_scan` reports as
   * `total_vulnerable_packages`, so the two tools agree over one scan.
   */
  /**
   * Distinct vulnerable packages across the full installed tree (`treeDeps`),
   * the same set vulnerability_scan reports as `total_vulnerable_packages`
   * for the same scope. It can exceed `totalDeps`, which counts direct
   * dependencies only. Null when any dependency could not be checked.
   */
  vulnerableCount: number | null;
  /**
   * Distinct advisories the scan returned (records naming each other, such as
   * a GHSA and its PYSEC twin, are one advisory per installed copy, as in
   * vulnerability_scan), before the platform and maintenance splits. Present
   * so nothing is hidden by the `vulnerableCount` filter: the difference is
   * platform-inactive packages and unmaintained-dependency notices.
   */
  advisoryCount: number;
  /** Null when vulnerability data is missing or incomplete: a score computed without it would read as healthier than it is. */
  healthScore: number | null;
  /**
   * Why `healthScore` is null: OSV gave no answer for some dependencies, a
   * lockfile could not be read, or nothing was resolved at all. Absent when
   * there is a score.
   */
  /** `lockfile_partial`: a lockfile was read only in part (older than its manifest, truncated, entries skipped) or conflicts with the one read. */
  withheldReason?: "vulnerability_data_incomplete" | "lockfile_unreadable" | "nothing_checked" | "no_lockfile" | "lockfile_partial";
  /**
   * Present when the score is over the checked part only: a lockfile read with
   * entries skipped (PARTIAL) or a requirements include refused (REFUSED).
   * The counts are lower bounds; `notes` say what is missing.
   */
  scoreCoverage?: { complete: false; basis: "checked_part"; notes: string[] };
  /** Records graded from a GHSA alias, and those still unknown, as in vulnerability_scan's `_meta.alias_severity`. */
  aliasSeverity?: AliasSeverityReport;
  /** Present when the vulnerability check is incomplete: what was not checked and why. */
  vulnerabilityCoverage?: VulnerabilityCoverage;
  dependencies: RegistryPackageInfo[];
  /**
   * Advisories (not packages) on the full tree by their own grade, over the same actionable set: the
   * same counts as vulnerability_scan's `advisory_by_severity` for the same scope. `unknown` counts the
   * ungraded ones, which were left out of every bucket before (pygoat: 186 counted of 187).
   */
  vulnerabilitySummary: { critical: number; high: number; medium: number; low: number; unknown: number } | null;
  summary: string;
  scanDurationMs: number;
  cached: boolean;
}
