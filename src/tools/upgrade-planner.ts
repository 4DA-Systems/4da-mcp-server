// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_planner tool
 *
 * The plan for a project is always computed here, from the lockfiles on disk
 * (`provenance.mode: "lockfile_engine"`), with or without the 4DA app: version
 * freshness, vulnerability data and deprecation status. With the app's
 * database attached, `app_plan_check` says how the app's stored plan compares
 * (app-plan-check.ts); it never replaces this plan. The one exception is the
 * all-projects scope with the app attached: only the app's stored plan covers
 * every project, so it is returned as the app's (`provenance.mode:
 * "app_plan"`, ./app-plan.ts), labelled as not checked against the disk and
 * stale whenever anything shows it is.
 *
 * Honesty contract (Phase 0 hardening):
 * - Transitive CVEs are surfaced as `waiting_on_upstream` steps instead of
 *   being counted-but-never-recommended. No dependency-graph parsing happens
 *   here — parent mapping is the desktop core's job; the honest label is ours.
 * - Output carries its provenance: computed here from the lockfiles on disk,
 *   at the time of the call.
 * - `projectPath` reports the directory set the dependencies were actually
 *   resolved from, not whatever `process.cwd()` happens to be.
 * - When no vulnerability scan has run, the planner runs one (bounded); if it
 *   cannot finish, the plan says it is CVE-blind instead of ranking silently.
 * - When node_modules holds a different version than the lockfile, the row
 *   says so (`installedVersion`) and a reinstall is the step when nothing
 *   else about the lockfile's version needs changing.
 */

import { markPrivateParents } from "./upgrade-planner-private.js";
import { pushAll } from "../array-utils.js";
import type { FourDADatabase } from "../db.js";
import type { LiveIntelligence } from "../live/index.js";
import { isActionableVulnerability, isMaintenanceNotice } from "../live/maintenance.js";
import { computeSemverDistance } from "../live/semver-utils.js";
import { compareVersions, inEcosystemForm, maxVersion, namesPackage } from "../live/version-compare.js";
import { formatAppPlan, readAppPlan, type AppPlanResult } from "./app-plan.js";
import { checkAllProjectsPlan, checkProjectPlan, planFormatNote, serverPlanFacts, type AppPlanCheck } from "./app-plan-check.js";
import { dirsLabel, driftFor } from "./install-drift-notes.js";
import { emptyAnswerNote } from "./package-presence.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { ALL_PROJECTS, liveIntelFor, resolveProjectScope, serverDirectoryRefusal, systemDirectoryProblem } from "./project-scope.js";
import { FIX_PATH_UNDETERMINED, judgeDirectRequirements, reconcileDirectTargets, settleTransitiveBreaking, verifyFixPaths, type FixPathInput, type ParentUpgrade } from "./upgrade-planner-fixpaths.js";
import { builtDirs, fixInputOf, TRANSITIVE_PENDING } from "./fix-verdicts.js";
import { groupAdvisories } from "../live/advisory-groups.js";
import { HELD_UNCLEAN_REASON } from "../live/fix-paths.js";
import { MAX_REQUIRED_TARGETS, REQUIRES_AFFECTED_REASON, REQUIRES_CAP_REASON, REQUIRES_UNEXAMINED_REASON } from "../live/required-targets.js";
import { unconfirmedTargetNote, withholdUnconfirmedTargets } from "./unconfirmed-targets.js";
import { dedupeParentCommands } from "./upgrade-planner-dedupe.js";
import { SHARED_COPY_REASON, withdrawUnrunMoves } from "./upgrade-planner-shared-copy.js";
import { withIntroducedAdvisories, withIntroducedDependents } from "./upgrade-plan-introduced.js";
import { refreshesLeftOutOf, reopenLeftOutRefreshes } from "./upgrade-plan-left-out.js";
import { checkMajorSteps, gateMajorSteps } from "./upgrade-plan-major-gate.js";
import { aimAtNestedMemberLockfiles } from "./upgrade-plan-nested-lockfiles.js";
import { hasOldYarn, oldYarnLead, unknownYarnNote, withheldOnOldYarn } from "./upgrade-plan-yarn-version.js";
import { judgeOldLockfiles, oldLockfilesLead, oldLockfilesOf, refusedWhy, withheldOnOldLockfiles } from "./upgrade-plan-old-lockfiles.js";
import { HAND_EDIT_REASON, sayHandEdits } from "./upgrade-planner-hand-edits.js";
import { isDevOnlyCopy, rankedSeverity } from "../live/severity-scope.js";
import { discoveryNote, exclusionNotes, incompleteLockfiles, unreadableNotes } from "../project-tree.js";
import { vulnerabilityCoverage } from "../live/scan-coverage.js";
import { uncheckedOfferNote, vetOfferedReleases } from "../live/offered-release.js";
import { registryQuote } from "../untrusted-text.js";
import type { ResolvedDependency, VulnerabilityCoverage, VulnerabilityEntry, VulnerabilityScanResult } from "../live/types.js";
import { remainingCallBudgetMs, scanUnfinishedText, withinCallBudget } from "../call-budget.js";
import { attachCommands, sequencePlan, STAYS_LISTED_START, type PlanCommand, type RunOrderStep } from "./upgrade-plan-sequence.js";

/** A row whose step runs while an advisory with no published fix still affects its target (sequencePlan writes the reason). */
const staysListedAfterRun = (r: { reasons: string[] }) => r.reasons.some((x) => x.startsWith(STAYS_LISTED_START));
import { AFTER_RUN, protocolOf } from "./upgrade-plan-protocol.js";
import { DEFAULT_PLAN_ROWS, MAX_PLAN_ROWS, moreRowsHint, planRowLimit } from "./plan-row-limit.js";
import { addYankedToPlan, yankedInstalledBlock, type YankedBlock } from "./yanked-advice.js";
import { withGoVendorSteps } from "./upgrade-planner-pygo.js";
import { CargoMoveBook, cargoDependencyReader, cargoRunOrderSettler, hasCargoKeptParent, hasCargoPrecondition, withCargoKeptCopies, withCargoStepPreconditions, withYankedCargoChecks } from "./upgrade-planner-cargo-steps.js";
import { firstProjects, leaveProjectsOut, MAX_PROJECTS_NAMED, projectsLeftOutOf } from "./project-list.js";
import { explainCommandlessRows, NO_COMMAND_REASON_START } from "./upgrade-planner-commandless.js";
import { rustVersionRunOrderNote, rustVersionSummary, toolchainPinNote, withRustVersions, type RustVersionNeed } from "./upgrade-planner-rust-version.js";
import { declaredNpmOperator, hasUnsafeDir, withheldStepsOf, staleLocksNote, uvWorkspaces, withholdUnsafeDirs, withoutOwnPackageUpgrades, hasSelfRequiringTarget, withoutSelfRequiringTargets, withPythonFloorHolds, withPythonSupport, withUvWorkspaceLocks, withYarnClassicResolutions, workspaceOwnNames } from "./upgrade-plan-runnable.js";
import { escapeUnsafeDirs, isShellSafeCargoTarget, isShellSafeDir, liveUnsafeDirs } from "../live/shell-safe.js";
import { uncheckedDependenciesLine, uncheckedSourcesOf, walkNotReadNote } from "./coverage-gap-lead.js";
import { BudgetWatch, decidePartial, incompleteLead, majorsSentence, partialWhyWords, releaseAgeSentence, runOrderReleaseAgeHolds, RELEASE_AGE_BUDGET_MS } from "./upgrade-plan-review.js";
import { withReleaseAgeHolds, type ReleaseAgeHold, type ReleasesReader } from "../live/release-age.js";
import { platformFilterReport, type PlatformFilterReport } from "../live/cargo-platform.js";

/** The plan's `platform_filter` field, present when a Cargo.lock was read (a1201 L2). */
const withPlatformFilter = (report: PlatformFilterReport | null) => (report ? { platform_filter: report } : {});
import * as path from "node:path";

export interface UpgradePlannerParams {
  include_dev?: boolean;
  max_recommendations?: number;
  risk_threshold?: "all" | "low" | "medium" | "high" | "critical";
  package?: string;
  /** Project directory to plan for; "*" for every project. Default: the server's project, when it is one. */
  project_path?: string;
}

interface UpgradeRecommendation {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  /**
   * Where to upgrade to. With a vulnerability: the SMALLEST version that fixes
   * every fixable advisory on the installed line, not the newest major (which
   * sent node-fetch 2.6.1 to the ESM-only 3.x when 2.6.7 fixes both CVEs).
   * Otherwise the latest stable release.
   */
  targetVersion: string | null;
  /** Latest stable release, when it differs from the target. */
  latestVersion?: string | null;
  /** Distance from currentVersion to targetVersion. */
  upgradeType: "patch" | "minor" | "major" | "unknown";
  /**
   * "unknown": OSV.dev gave no answer for this copy, so its advisories are not known (r7: it read
   * "low"). Ranked and filtered with "critical": incomplete coverage never lowers a row.
   */
  risk: "low" | "medium" | "high" | "critical" | "unknown";
  reasons: string[];
  breaking: boolean;
  isDev: boolean;
  /** Whether this package is declared in a manifest (direct) or only present via the lockfile (transitive). */
  scope: "direct" | "transitive";
  /**
   * Direct deps you can bump yourself; `lockfile_refresh` = transitive, and
   * every parent's declared requirement already admits a clean version, so
   * `refreshCommands` fixes it (`refreshInferred` when that is inferred from
   * semver because a requirement could not be read); `waiting_on_upstream` =
   * transitive, and a parent's requirement excludes every clean version (or
   * none could be read and the target leaves the semver-compatible range);
   * `reinstall` = the lockfile's version is fine
   * but node_modules holds another one, so the fix is `installFix`;
   * `upgrade_parent` = transitive, a parent's requirement excludes every clean
   * version and a newer release of that parent exists: `parentUpgrades` names
   * the smallest release whose own requirement admits a clean version (read
   * from the registry), through the direct dependency it arrives by when the
   * parent is transitive, or the parent's newest release to check when its
   * requirements could not be read;
   * `override_or_replace` = transitive, a parent's requirement excludes every
   * clean version and that parent will not move (deprecated, already at its
   * latest release, or no release up to the latest admits one): force the version (npm `overrides`, pnpm
   * `pnpm.overrides`, yarn `resolutions`, Cargo `[patch]`) or replace the parent;
   * `no_fix_available` = vulnerable with no fixed release to move to;
   * `not_built_on_this_host` = every advisory is against code this host never compiles: kept apart
   * from this host's steps and never counted with them, with the fix for where it IS built on the
   * row (`whenBuilt`, `appliesWhenBuiltFor` and the usual commands);
   * `upgrade_parent_unverified` = transitive, a parent release that admits a clean version exists,
   * but no release of the declared dependency that brings it in was verified (every lever's `to`
   * is null): `parentUpgrades` says what to check; nothing is counted as fixed;
   * `remove_dependency` = the installed copy is flagged malicious and no later release is clean of
   * it (crossenv: 1.0.0 and 1.0.1 are malware), or the installed version is a placeholder and every
   * newer release is known-affected: remove or replace the dependency. A malware record with a
   * clean later release (fsevents 1.2.9, MAL-2023-462, clean from 1.2.11) is an upgrade instead;
   * `hold_current` = no advisory affects the installed version, and every newer release is
   * known-affected or withdrawn: stay on it (the reasons say why);
   * `not_checked` = OSV.dev gave no answer for the installed copy (risk "unknown") and no newer
   * release is offered: its advisories are not known, so it is neither vulnerable nor clean;
   * `not_determined` = transitive and vulnerable, but how it is fixed was not established in this
   * call: the registry or the lockfile could not be read, live lookups are off, the time budget ran
   * out, or it arrives through a private parent that is never looked up. Never counted as waiting
   * on upstream, which is said only once the paths to the fix were read and found blocked.
   * Every release a row offers, the newest one included, is checked against the package's
   * advisories and the registry's withdrawals, as dependency_check checks one.
   */
  action:
    | "upgrade_direct"
    | "lockfile_refresh"
    | "upgrade_parent"
    | "upgrade_parent_unverified"
    | "waiting_on_upstream"
    | "override_or_replace"
    | "reinstall"
    | "no_fix_available"
    | "not_built_on_this_host"
    | "remove_dependency"
    | "hold_current"
    | "not_checked"
    | "not_determined";
  /** upgrade_parent / override_or_replace: the parent release that admits a clean version, per blocking parent that can move. */
  parentUpgrades?: ParentUpgrade[];
  /**
   * For a vulnerable package: whether the target was checked against EVERY
   * known advisory of the package and judged a clean fix (`all_advisories`),
   * or not (`installed_advisories_only`): the lookups failed or ran out of
   * time (the target may then be affected by an advisory the installed
   * version predates), or, for npm, the target pins an affected dependency or
   * what it pins could not be checked (the reasons say which; audit 6.2.5 D-4).
   */
  fixPathChecked?: "all_advisories" | "installed_advisories_only";
  /** crates.io: releases this row installs that need a newer Rust than the manifest's rust-version declares (upgrade-planner-rust-version.ts). */
  needsNewerRust?: RustVersionNeed[];
  /**
   * Releases the registry withdrew (crates.io/PyPI yanked; npm deprecated with a later clean
   * release on its line) that targetVersion steps over, or, with no target, the only releases
   * that fixed it: "no installable fix", not "no fix published". The reasons say why (FX-H5).
   */
  withheld?: string[];
  /** lockfile_refresh: the command to run, per lockfile directory. */
  refreshCommands?: Array<{ dir: string; command: string }>;
  /** lockfile_refresh of the copies installed on their own: the copies other packages bundle, which wait on their owner (upgrade-planner-fixpaths.ts). */
  bundledCopies?: Array<{ owner: string; ownerVersion: string | null; action: "waiting_on_upstream" }>;
  /**
   * Whether run_order counts this row as fixed: true when its steps, once run, are expected to move this
   * installed copy to a release clear of the row's advisories (a copy named in bundledCopies stays). False for
   * a row with nothing to run, a hand edit, a held step, a command that is not the whole fix, or a step whose
   * target an advisory with no published fix still affects (remainsAffectedBy: the step is in run_order, and a
   * scan after it still lists the copy). A step's `fixes` names packages; this field says which copy of a
   * package the step is for.
   */
  in_run_order?: boolean;
  /** The advisories that still affect targetVersion and every newer release: no release fixes them, so the copy stays listed after its step. */
  remainsAffectedBy?: string[];
  /**
   * upgrade_direct: the command that moves the declared dependency to
   * targetVersion where it is declared, per lockfile directory (npm install,
   * pnpm up, yarn upgrade / yarn up, cargo add with --dev for a
   * dev-dependency). Absent for tools no command is named for. `installs`: the release a command
   * written with a range installs, when that is not targetVersion; it was checked as the target was
   * (a command whose release could not be checked names the target exactly instead).
   */
  upgradeCommands?: Array<{ dir: string; command: string; refresh?: true; installs?: string }>;
  /**
   * upgrade_direct: a manifest edit where no single verified command makes it (a workspace-inherited
   * crate, a requirements.txt pin). Also on a PyPI row, direct or transitive, whose pin sits in a
   * compiled requirements file: the re-compile with `--upgrade-package` (audit 6.2.5 A-4).
   */
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  /**
   * lockfile_refresh: true when not every parent's requirement could be read
   * (none read excludes the target) and the target is semver-compatible with
   * the installed version, so the refresh is inferred rather than read.
   */
  refreshInferred?: boolean;
  /** False when the dependency is gated behind a target spec not active on this host (label, never suppressed). */
  platformActive: boolean;
  /**
   * not_built_on_this_host: where the copy is built, so where its fix applies: the target spec
   * that gates it (`cfg(unix)`), or "a target other than <this host's triple>" when cargo builds it
   * for no target here.
   */
  appliesWhenBuiltFor?: string[];
  /**
   * not_built_on_this_host: the action that fixes the copy where it is built (upgrade_direct,
   * lockfile_refresh, upgrade_parent, override_or_replace, ...), whose commands this row carries;
   * "not_determined" when that could not be read.
   */
  whenBuilt?: string;
  /** npm: the version node_modules holds, when it differs from `currentVersion` (the lockfile's). */
  installedVersion?: string;
  /** npm: the command that reinstalls from the lockfile, when `installedVersion` is set. */
  installFix?: string;
  /** The requirement package.json writes that the lockfile's version does not meet: the reinstall resolves it again (review A, 2026-12-22). */
  reinstallResolvesTo?: string;
  /** No lockfile: the manifest's declared requirement; `currentVersion` is its floor, not an install. */
  declaredRange?: string;
  /** Private packages this transitive step arrives through: never looked up, so its fix path is not checked (upgrade-planner-private.ts). */
  privateParents?: Array<{ parent: string; why: string }>;
  /** Every command this row tells the developer to run, as data (upgrade-plan-sequence.ts); empty when its reasons say why nothing is run. */
  commands: PlanCommand[];
}

/**
 * The plan, in the order it is serialised: what to read first (summary, whether the plan is
 * complete, the script and what it leaves out) before the rows, which can be hundreds of KB on a
 * large project (excalidraw v0.14.2: 300,162 bytes, its summary at byte 266,083; fix round a1201, C6).
 */
export interface UpgradePlanResult {
  summary: string;
  /**
   * True when time ran out before every row shown was checked (the call's budget, or a lookup inside
   * it whose rows differ from the previous call's: upgrade-plan-review.ts decidePartial): rows of it
   * have no step in run_order or name no target. Call upgrade_planner again; the lookups started fill
   * the cache, so the next call checks more (fix round a1201, C5).
   */
  partial: boolean;
  /** Rows shown whose check did not finish in this call (their reasons say what was not checked), whatever the cause. */
  rows_not_checked: number;
  /** The rows shown as one script (upgrade-plan-sequence.ts); called safe to run only when the plan is not partial. */
  run_order: Array<RunOrderStep & { release_age?: ReleaseAgeHold }>;
  /** What run_order covers (the rows shown) and what it leaves out, and why. */
  run_order_note: string;
  /** What to do when the steps have run, and what the plan cannot promise (upgrade-plan-protocol.ts). */
  after_run: string;
  generatedAt: string;
  projectPath: string;
  totalDeps: number;
  quickWins: number;
  breakingChanges: number;
  waitingOnUpstream: number;
  /** Transitive steps whose fix path was not established (action `not_determined`): unread, not blocked. */
  fixPathNotDetermined: number;
  /** Transitive steps a lockfile refresh fixes (every parent already admits a clean version); a row with `bundledCopies` counts here and in waitingOnUpstream. */
  lockfileRefreshes: number;
  /** Transitive steps fixed by upgrading the parent that pins them (`parentUpgrades` names the release). */
  parentUpgradeSteps: number;
  /** False unless OSV answered for EVERY dependency in scope: a plan over missing or partial data is not CVE-aware. */
  vulnerabilityDataAvailable: boolean;
  /** Present when the vulnerability check is missing or incomplete: what was not checked and why. */
  vulnerabilityCoverage?: VulnerabilityCoverage;
  provenance: {
    mode: "lockfile_engine";
    note: string;
  };
  /** Whether each Cargo.lock read was filtered to the crates this host builds, and why not where it was not (cargo-platform.ts). */
  platform_filter?: PlatformFilterReport;
  /** Last: every row shown, with its reasons and commands. */
  recommendations: UpgradeRecommendation[];
  /** With the 4DA app's database attached: how the app's stored plan compares with this plan (app-plan-check.ts). */
  app_plan_check?: AppPlanCheck;
  /** Installed versions the registry yanked, apart from the advisories, each with the release to move to (yanked-advice.ts, a1201 N1). */
  yanked_installed?: YankedBlock;
  /** The project the plan covers, or null when it is not narrowed to one. */
  projectScope?: string | null;
  /**
   * Set when every project was asked for (project_path "*", or a server started outside a project)
   * and only the server's own project could be planned: the app's stored plan, the only one that
   * covers every project, could not be read. `reason` says why (audit 2026-11-25 G-3).
   */
  allProjects?: { covered: false; reason: string };
}

/** Time the plan spends checking the newer releases its rows offer against their advisories. */
const OFFER_CHECK_BUDGET_MS = 10_000;
/** Time run_order may spend reading the go.mod of the `go get` targets it combines. */
const SEQUENCE_BUDGET_MS = 3_000;
/**
 * What each of the two passes that read a major step's tree (upgrade-plan-introduced.ts) may take: the
 * rest of the call, less what run_order's second build and the rest still need (INTRODUCED_RESERVE_MS:
 * 2 s, and a sequence budget). They had the sequence's 3 s. Measured 2026-12-21 (real registries): a
 * warm call of 4 s, with 16 s of its 20 s left, still held uptime-kuma's axios step as NOT CHECKED for
 * time, call after call; and webpack-dev-server 6.0.0's walk takes 16 to 24 s of lookups by itself.
 * Finite: a deadline of Infinity fires at once (setTimeout).
 */
const INTRODUCED_BUDGET_MS = 15_000;
const INTRODUCED_RESERVE_MS = 2_000 + SEQUENCE_BUDGET_MS;
/**
 * What the call still does after the gate on run_order's major steps (P4, D3): the release-age holds, the
 * answer and its JSON. Measured 2026-12-21 on formik (247 rows, a 300 KB answer): 60 to 70 ms from the gate's
 * end to the answer leaving the server; kept at several times that for a loaded machine.
 */
const GATE_AFTER_MS = 500;
/** How the reason starts for a row whose target clears none of its advisories. */
const NOT_A_FIX_START = `${NO_COMMAND_REASON_START}: it is NOT a fix, `;
/** How the reason starts for a row whose target could not be checked against its advisories in this call. */
const NOT_ESTABLISHED_START = `${NO_COMMAND_REASON_START}: whether `;
/** Time the uv pins' requirements may take to be judged on the project's lowest Python. */
const PYTHON_FLOOR_BUDGET_MS = 4_000;
/** Time the check that a target clears any of its row's advisories may take. */
const NOT_A_FIX_BUDGET_MS = 4_000;
/** Time the Cargo steps may spend reading what their targets require (upgrade-planner-cargo-steps.ts). */
const CARGO_STEP_BUDGET_MS = 10_000;
/** Reading the peers of every release a version 1 npm lockfile holds (upgrade-plan-old-lockfiles.ts); a later call finishes from the cache. */
const OLD_LOCKFILE_PEERS_BUDGET_MS = 15_000;
/** Time the Cargo rows may spend reading the rust-version of releases not already in the cache. */
const RUST_VERSION_BUDGET_MS = 4_000;

/** The newer release a registry row would offer (its latest stable), or null when it offers none. */
function offeredUpgrade(dep: { ecosystem: string; currentVersion: string | null; latestStableVersion: string | null; latestVersion: string | null }): string | null {
  const latest = dep.latestStableVersion || dep.latestVersion;
  if (!latest || !dep.currentVersion) return null;
  return compareVersions(latest, dep.currentVersion, dep.ecosystem) > 0 ? latest : null;
}

/**
 * How long a plan waits for its own OSV scan before answering CVE-blind (the scan keeps running).
 * Inside a tool call the wait is what the call's budget has left (call-budget.ts), less
 * PLAN_RESERVE_MS for the registry rows and fix paths that follow.
 */
const PLANNER_SCAN_TIMEOUT_MS = 60_000;
const PLAN_RESERVE_MS = 9_000;

const PROVENANCE_NOTE = "Computed by this server from the project's lockfiles on disk, with live registry and OSV.dev lookups.";
/** Added with the 4DA app attached: its stored plan is compared, never relayed. */
const APP_ATTACHED_NOTE = "The 4DA app's stored plan is never used in its place; app_plan_check says how it compares.";

export const upgradePlannerTool = {
  name: "upgrade_planner",
  description:
    "Ranked dependency upgrade plan for one project — call before upgrading, adding, or auditing any dependency to pick the safest order. `project_path` picks the project (default: the one the server was started in; \"*\" for every project). The plan is computed by this server from the project's lockfiles on disk, with or without the 4DA desktop app (provenance lockfile_engine). With the app's database attached, `app_plan_check` says how the app's stored plan compares (agrees; differs, with up to 10 `differences`; not_comparable when its plan format is one this server does not read, its advisory data is more than 24 hours old, or a lockfile changed after it was generated; no_plan); the app's plan never replaces this one. The exception is project_path \"*\" with the app attached: the answer is then the app's stored plan across every project it tracks (provenance app_plan, `app_plan_check.status` unverified, not checked against the lockfiles on disk); when \"*\" is asked and no app plan can be read (no app attached, none stored, a newer plan format), the answer covers only the server's own project, its summary starts with NOT CHECKED saying so and why, `allProjects` is { covered: false, reason } and vulnerabilityDataAvailable is false. The app's plan: per package the ecosystem, each installed version with its minimum clean target, upgrade type, the projects that hold it, the mechanism (manifest_bump, lockfile_refresh, parent_update, blocked_upstream, lockfile_or_parent_update, mixed, no_fix) and `next_step` in words, `stale` when past its expiry, when its advisory data is more than 24 hours old, or when a lockfile of a project it covers changed after it. The plan: the smallest version that fixes each vulnerability (direct and transitive), checked against every known advisory of the package, whether a lockfile refresh already reaches it (lockfile_refresh with the command) or a parent blocks it: upgrade_parent with `parentUpgrades` naming the smallest parent release whose requirement admits a clean version (through the direct dependency it arrives by), override_or_replace with the override syntax when no parent release will (deprecated, already latest, or none admits one), waiting_on_upstream only when the paths were read and a parent the project cannot move blocks them, not_determined when the fix path could not be read (registry or lockfile unread, lookups off, out of time: unknown, never waiting); direct steps carry `upgradeCommands` and are raised to the release that also clears the transitives they pin; a copy bundled inside its owner waits on the owner; a Cargo row whose release needs a newer Rust than the manifest's rust-version says so in `needsNewerRust` (the step stays: the build on the declared Rust is what fails); dev-only rows are included and labelled `isDev`, as in vulnerability_scan; deprecation and version distance; it runs the OSV scan itself when none has run. When OSV.dev could not answer for every dependency, `vulnerabilityDataAvailable` is false, `vulnerabilityCoverage` counts the unchecked ones and the summary starts with \"NOT CHECKED\", a row with no answer and nothing newer to move to is action not_checked (never counted as vulnerable or clean): the plan then misses whatever those dependencies carry. The same two hold when the project declares or installs a dependency that was not checked beside the ones that were (a requirement with no pinned version, a git or URL dependency, a manifest with no lockfile, an ecosystem or format this server does not read, a lockfile past a bound of the directory walk): the summary names it. The answer leads with `summary`, `partial`, `rows_not_checked` and `run_order`; `recommendations` comes last. When time ran out before every row shown was checked (the call's budget, or a lookup inside it whose rows differ from the previous call's), `partial` is true, the summary starts with INCOMPLETE (how many rows, and to call again: the lookups started fill the cache, so the next call checks more; two calls that leave the same rows end it) and run_order is not called safe to run. A run_order step that moves a package across a major version (a 0.x minor counts) carries `crosses_major` and `review` (read upgrade_impact first), and the summary counts them; a step whose release is younger than the project's own release-age gate (pnpm `minimumReleaseAge` in pnpm-workspace.yaml) carries `release_age`: what the command does until the release clears the gate (a refresh exits 0 and changes nothing), when that is, and the exact `minimumReleaseAgeExclude` item that lets that one release through now; when this host's clock is known to be off against the registries' (or the release is dated after it), a minimum-age gate is NOT CHECKED (`held: null`, `host_clock`) and no time is given. Each run_order step names the files it changes (`changes`, project-relative) and, where a failed command can leave one edited (`cargo add`, a JavaScript install that sets a version, `npm pkg set`), how to put exactly that back (`if_it_fails`; a Cargo `--precise` step's says a failure leaves the lockfile as it was); `after_run` says to call vulnerability_scan again when the steps have run, and what the plan cannot promise. A Cargo `--precise` step carries the pre-update its target needs (read from the crates.io index) and is a command only when its target resolves in the lockfile: every requirement it brings in can be met together with the locked crates outside what it moves, a pre-update reaches what it needs (`cargo update -p` where that reliably gets there, else a `--precise` pre-update of its own), and nothing is lowered (a parent moved by a refresh goes to the smallest fixing release that resolves; otherwise the words name what holds the crate); a Cargo.lock cargo does not use (no Cargo.toml beside it, or a workspace member's own) gets no command; Cargo moves run a crate before the crates that depend on it, every uv upgrade of one lockfile is one `uv lock`, and a step whose precondition cannot be established (a `cargo add` whose old and new lines would link one native library, a uv release that requires another version of the project itself) is words in upgradeInstructions, not a command. A directory walk that stopped before reading the whole project (its directory bound or time budget) makes the plan incomplete the same way. A step in a directory whose name is not a plain path (shell metacharacters, a leading \"-\", control or invisible characters) names no command and no directory: that step is withheld (its reasons name the directory escaped), the row's steps in other directories stay in run_order, and the row is not counted as fixed. `package` narrows the plan to one package. Privacy: the plan may query public registries and OSV with package names and versions; it never sends source code.",
  inputSchema: {
    type: "object" as const,
    properties: {
      include_dev: {
        type: "boolean",
        description:
          "Dev-only packages (labelled isDev). Default (unset): vulnerable devDependencies and dev-only transitive packages are planned, as in vulnerability_scan; true also checks every devDependency for newer releases and deprecation; false leaves dev-only packages out and the summary counts them.",
      },
      max_recommendations: {
        type: "number",
        description: `Max recommendations to return, at most ${MAX_PLAN_ROWS}. Default: ${DEFAULT_PLAN_ROWS}`,
      },
      risk_threshold: {
        type: "string",
        enum: ["all", "low", "medium", "high", "critical"],
        description: "Only show upgrades at or above this risk level. Default: all",
      },
      package: {
        type: "string",
        description: "Plan for this one package only (exact name, any ecosystem). Default: every dependency.",
      },
      project_path: {
        type: "string",
        description:
          "Project directory to plan for, from its lockfiles on disk. \"*\" for every project: with the 4DA app attached, the app's stored plan across every project it tracks (not checked against the lockfiles). Default: the project the server was started in, when that directory is a project.",
      },
    },
  },
};

const RISK_LEVELS: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3, unknown: 3 };

const byText = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0);

/**
 * critical > high > medium > low, then runtime before dev-only, then fixable now (direct) before
 * transitive, then non-breaking first (quick wins); then a total tiebreak (ecosystem, package,
 * directories, version), so which tied rows max_recommendations shows never depends on the order
 * the lookups returned them in.
 */
function planOrder(dirsOf: (r: UpgradeRecommendation) => string): (a: UpgradeRecommendation, b: UpgradeRecommendation) => number {
  return (a, b) => {
    const riskDiff = RISK_LEVELS[b.risk] - RISK_LEVELS[a.risk];
    if (riskDiff !== 0) return riskDiff;
    if (a.isDev !== b.isDev) return a.isDev ? 1 : -1;
    if (a.scope !== b.scope) return a.scope === "direct" ? -1 : 1;
    if (a.breaking !== b.breaking) return a.breaking ? 1 : -1;
    const av = a.currentVersion ?? "";
    const bv = b.currentVersion ?? "";
    return byText(a.ecosystem, b.ecosystem) || byText(a.package, b.package) || byText(dirsOf(a), dirsOf(b)) || compareVersions(av, bv, a.ecosystem) || byText(av, bv);
  };
}

/**
 * The grade a row ranks by: the scope-adjusted severity vulnerability_scan presents (transitive
 * caps critical at high; dev-only drops one level), over the 4DA app's base urgency (an ungraded
 * advisory medium, a MAL- record high: severity-scope.ts rankedSeverity). A dev-only medium is low,
 * as the scan presents it; it used to stay medium. Ranking on the raw grade let dev-only criticals
 * push a runtime high out of max_recommendations (readiness review 2026-10-17, finding 6).
 */
function hasVulns(vulns: VulnerabilityEntry[] | undefined): boolean {
  return Boolean(vulns && vulns.length > 0);
}

function riskOf(entries: VulnerabilityEntry[]): UpgradeRecommendation["risk"] {
  const tiers = entries.map((v) => rankedSeverity(v));
  for (const t of ["critical", "high", "medium"] as const) if (tiers.includes(t)) return t;
  return "low";
}

/** Distance between the installed and target versions (patch/minor/major), or unknown. */
function upgradeTypeBetween(current: string | null, target: string | null): UpgradeRecommendation["upgradeType"] {
  if (!current || !target) return "unknown";
  const distance = computeSemverDistance(current, target);
  return !distance || distance.label === "up-to-date" ? "unknown" : distance.label;
}

function higherRisk(
  a: UpgradeRecommendation["risk"],
  b: UpgradeRecommendation["risk"],
): UpgradeRecommendation["risk"] {
  return RISK_LEVELS[b] > RISK_LEVELS[a] ? b : a;
}

export async function executeUpgradePlanner(
  db: FourDADatabase | null,
  params: UpgradePlannerParams,
  liveIntel: LiveIntelligence | null,
): Promise<UpgradePlanResult | AppPlanResult> {
  const scope = resolveProjectScope(params.project_path);
  if (scope.kind === "error") throw new Error(scope.error);
  const scopePath = scope.kind === "project" ? scope.path : null;
  // The desktop app's database, when it is the one attached (not this server's own store).
  const app = db && !db.isStandalone ? db : null;
  const appPlan = app ? readAppPlan(app) : null;
  // Every project: only the app's stored plan covers more than one, so it is the answer, labelled
  // as the app's and not checked against the disk, and stale whenever anything shows it is.
  if (app && scope.kind === "all" && appPlan?.kind === "plan") return formatAppPlan(appPlan, params, checkAllProjectsPlan(app, appPlan));
  // One project: this server's own plan from the lockfiles on disk, in every mode. The live layer
  // already covers the server's own project; only an explicit project_path elsewhere resolves another tree.
  const scoped =
    scope.kind === "project" && scope.source === "argument"
      ? (liveIntelFor(liveIntel, db, scope) as LiveIntelligence | null)
      : liveIntel;
  const plan = await executeStandalonePlanner(params, scoped);
  const result: UpgradePlanResult = { ...plan, projectScope: scopePath ?? plan.projectPath };
  // Every project was asked for and only this one is planned: said first, never a silent narrowing
  // (the desktop app's Brief hand-off relies on "*" meaning every project; audit 2026-11-25 G-3).
  // Only when the caller asked for every project ("*"): a server started outside a project (or in a
  // folder of sub-projects, or a root whose manifests this server does not read) answers as before.
  if (scope.kind === "all" && params.project_path?.trim() === ALL_PROJECTS) {
    const why = !app
      ? "the 4DA desktop app's database is not attached, so there is no stored plan to read"
      : appPlan?.kind === "absent" && appPlan.cause === "format"
        ? (appPlan.formatNote ?? planFormatNote(appPlan.found)).replace(/[.]$/, "")
        : `the 4DA app's stored plan could not be read: ${appPlan?.kind === "absent" ? appPlan.reason : "no plan"}`;
    const lead = `NOT CHECKED: ${scope.reason}, and only the 4DA app's stored plan covers more than one: ${why}. What follows covers only ${plan.projectPath}, not every project`;
    result.summary = `${lead}. ${result.summary}`;
    result.vulnerabilityDataAvailable = false;
    result.allProjects = { covered: false, reason: why };
  }
  if (!app || !appPlan) return rowsLast(result);
  return rowsLast({
    ...result,
    provenance: { mode: "lockfile_engine", note: `${PROVENANCE_NOTE} ${APP_ATTACHED_NOTE}` },
    app_plan_check: checkProjectPlan(app, appPlan, scopePath ?? plan.projectPath, serverPlanFacts(plan, scoped), params),
  });
}

/** The same plan with `recommendations` serialised last, after every field added to it (C6). */
function rowsLast(plan: UpgradePlanResult): UpgradePlanResult {
  const { recommendations, ...rest } = plan;
  return { ...rest, recommendations } as UpgradePlanResult;
}

async function executeStandalonePlanner(
  params: UpgradePlannerParams,
  liveIntel: LiveIntelligence | null,
): Promise<UpgradePlanResult> {
  // A server started in an operating-system directory scanned nothing (project-scope.ts): said, not "0 recommendations".
  const refused = liveIntel?.getProjectRoot() ? systemDirectoryProblem(liveIntel.getProjectRoot()!) : null;
  // A long-lived server must not plan from the versions it read at startup:
  // re-resolve if a lockfile (or node_modules) changed. Stat calls only. Before the check below: a
  // re-resolution that throws leaves the layer FAILED (review 9, F1).
  if (liveIntel?.isInitialized() && !refused) liveIntel.refreshIfLockfilesChanged();
  // The project could not be read (the layer is FAILED): nothing was planned or sent (review 9, F1).
  const failed = liveIntel?.initFailure?.() ?? null;
  if (!liveIntel || !liveIntel.isInitialized() || refused) {
    return {
      summary: refused
        ? `Nothing was planned. ${serverDirectoryRefusal(refused)}`
        : failed
          ? `NOT CHECKED: ${failed}. Nothing was planned.`
          : "No project detected. Run from a directory with package.json, Cargo.toml, pyproject.toml, or go.mod.",
      partial: false,
      rows_not_checked: 0,
      run_order: [],
      run_order_note: "run_order is empty: nothing was planned.",
      after_run: AFTER_RUN,
      generatedAt: new Date().toISOString(),
      projectPath: liveIntel?.getProjectRoot() ?? process.cwd(),
      totalDeps: 0,
      quickWins: 0,
      breakingChanges: 0,
      waitingOnUpstream: 0,
      fixPathNotDetermined: 0,
      lockfileRefreshes: 0,
      parentUpgradeSteps: 0,
      vulnerabilityDataAvailable: false,
      provenance: { mode: "lockfile_engine", note: PROVENANCE_NOTE },
      recommendations: [],
    };
  }


  // Dev dependencies by default, as vulnerability_scan (A8): leaving them out hid 30 of navcal's
  // 34 vulnerable versions, vitest's critical among them (readiness audit H4).
  const includeDev = params.include_dev ?? true;
  const only = params.package?.trim();
  const named = (name: string, ecosystem: string) => !only || namesPackage(only, name, ecosystem);
  let deps = liveIntel.getResolvedDeps();
  if (only) deps = deps.filter((d) => named(d.name, d.ecosystem));
  const devDirect = includeDev ? [] : deps.filter((d) => d.isDev);
  if (!includeDev) deps = deps.filter((d) => !d.isDev);
  const drift = liveIntel.getInstallDrift();
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  // One snapshot of the set per call, read with the rows: a plan in flight while another call
  // re-resolved the set answered with rows from the old set and lockfile problems from the new one
  // (review 2026-11-24, p-race.mjs). A set that moves during the call is said, never mixed.
  const startGeneration = liveIntel.getGeneration();
  const problemsAtStart = liveIntel.getLockfileProblems();
  const discoveryAtStart = liveIntel.getDiscovery();
  const lockfileReadAtStart = liveIntel.wasLockfileRead();
  // A dependency the project itself declares or installs that no check reached, beside files that
  // were read (coverage-gap-lead.ts): the plan said vulnerabilityDataAvailable: true and "0
  // recommendations" over a requirement with no pinned version or a git install (audit 2026-12-14,
  // M4). With no lockfile read at all, the plan's own no-lockfile lead says it.
  const uncheckedAtStart = lockfileReadAtStart ? uncheckedDependenciesLine(uncheckedSourcesOf(liveIntel), (file) => relativeDir(file, root)) : null;
  const auditAtStart = liveIntel.getAuditDeps();
  // a1201 (N1): installed versions the registry yanked, planned apart from the advisories
  // (yanked-advice.ts); read while the vulnerability data loads, from the same cached records.
  const yankedPending = yankedInstalledBlock(liveIntel, root, { includeDev, ...(only ? { only: (name: string, ecosystem: string) => named(name, ecosystem) } : {}) }).catch(() => null);

  // Vulnerability data at the plan's scope, loaded here (bounded) when no scan
  // has run. Telling the agent to "run vulnerability_scan first" made the first
  // plan of every session CVE-blind (2026-10-03 agent eval). A plan that
  // includes dev dependencies must not read a scan that left them out, so
  // ensureVulnerabilities rescans at the wider scope when needed.
  const scanWaitMs = withinCallBudget(PLANNER_SCAN_TIMEOUT_MS, PLAN_RESERVE_MS);
  // Whether this call's time ran out on any stage below: then rows it could not check make the plan partial (C5).
  const watch = new BudgetWatch();
  const vulnResult = (await watch.stage(scanWaitMs, (ms) => liveIntel.ensureVulnerabilities(root, ms, { includeDev }))) ?? liveIntel.getVulnerabilities();
  // include_dev: false: the summary counts the vulnerable devDependencies it left out, when the
  // scan read them; otherwise how many it did not check (readiness review 2026-10-17, finding 10).
  const devScanned = devDirect.length > 0 && liveIntel.lastScanIncludesDev();
  const devVulnerable = new Set(
    (vulnResult?.vulnerabilities ?? []).filter((v) => v.isDirect && v.isDev && !isMaintenanceNotice(v)).map((v) => `${v.ecosystem}\0${v.package}\0${v.currentVersion}`),
  );
  const devDirectLeftOut = devScanned ? devDirect.filter((d) => devVulnerable.has(`${d.ecosystem}\0${d.name}\0${d.version}`)).length : 0;
  const devDirectUnchecked = devScanned ? 0 : devDirect.length;

  // Registry rows (freshness, deprecation) for direct deps. By default a devDependency gets one
  // only when it is vulnerable: fetching every dev tool's registry document (typescript,
  // @types/node, vite...) more than doubled navcal's lookups for rows no advisory asks for.
  // include_dev: true checks every devDependency's freshness too.
  const vulnerableNames = new Set((vulnResult?.vulnerabilities ?? []).filter((v) => !isMaintenanceNotice(v)).map((v) => `${v.ecosystem}\0${v.package}`));
  const registryDeps =
    params.include_dev === undefined ? deps.filter((d) => !d.isDev || vulnerableNames.has(`${d.ecosystem}\0${d.name}`)) : deps;
  const devFreshnessSkipped = deps.length - registryDeps.length;
  // Fetch registry data (live lookups for direct deps; cached where fresh)
  const registryData = await liveIntel.fetchRegistryHealth(registryDeps);
  // Every newer release a row offers is checked as dependency_check checks one (offered-release.ts):
  // crossenv 0.0.2-security was sent to 1.0.1, the malware itself (final release audit of 6.2.5).
  const offerSources = liveIntel.getFixPathSources();
  const offeredReleases = registryData
    .filter((d) => offeredUpgrade(d) !== null)
    .map((d) => ({ key: `${d.ecosystem}\0${d.name}\0${d.currentVersion ?? "unknown"}`, ecosystem: d.ecosystem, name: d.name, installed: d.currentVersion, offered: offeredUpgrade(d)! }));
  const offers = await watch.stage(withinCallBudget(OFFER_CHECK_BUDGET_MS, PLAN_RESERVE_MS / 2), (ms) => vetOfferedReleases(offerSources, offeredReleases, ms, undefined, (d) => liveIntel.queryAdvisories(d)));
  // Complete vulnerability data only: a partial scan (OSV.dev unreachable or
  // rate limited for some dependencies) ranks what it found and says the rest
  // is unchecked; it never claims the plan is CVE-aware (6.2.4 said
  // vulnerabilityDataAvailable: true over 10,568 unchecked dependencies).
  const scopeTotal = auditAtStart.filter((d) => includeDev || !isDevOnlyCopy(d)).length;
  const coverage = vulnerabilityCoverage(vulnResult, {
    enabled: liveIntel.isEnabled(),
    expectedTotal: scopeTotal,
    notLoaded: `${scanUnfinishedText(scanWaitMs)}, or OSV.dev was unreachable`,
  });
  // A project whose only manifests are ones this server does not read (pom.xml), or could not read
  // (an unparseable package.json, a damaged lockfile), has no data at all (audit 6.2.5 A-6).
  const nothingReadable =
    (vulnResult?.totalScanned ?? 0) === 0 && ((discoveryAtStart?.notCoveredCount ?? 0) > 0 || problemsAtStart.length > 0);
  // Any lockfile problem that makes vulnerability_scan's coverage.complete false (a merge conflict,
  // a file that could not be parsed or was read in part, a refused include, a second lockfile that
  // disagrees, one not cross-checked; go.sum included), whatever ecosystem it is: the plan is no
  // CVE-aware one either. One source for both (incompleteLockfiles): 6.5.0 said true beside a
  // conflicted Cargo.lock, and the 6.5.1 candidate beside a conflicted go.sum (review 2026-11-24).
  const lockfilesNotRead = incompleteLockfiles(problemsAtStart).length;
  // No lockfile read: declared ranges are not installs, so there is no vulnerability data to plan by.
  // A manifest below the root with no lockfile (manifests_without_lockfile): what it declares was
  // never resolved or checked, so the scan says coverage.complete false and the plan must not say
  // CVE-aware either (review 2026-11-24: a subdirectory package.json with no lockfile).
  const manifestsUnlocked = discoveryAtStart?.unlockedManifestsCount ?? 0;
  const setMoved = liveIntel.getGeneration() !== startGeneration;
  // A walk that stopped before it reached every directory left lockfiles unread and uncounted: a
  // plan over the part it read is not CVE-aware for the project (audit 2026-11-25 F-B1).
  const walkNote = walkNotReadNote(discoveryAtStart);
  const vulnerabilityDataAvailable =
    vulnResult !== null && coverage === null && !nothingReadable && lockfileReadAtStart && lockfilesNotRead === 0 && manifestsUnlocked === 0 && !setMoved && walkNote === null && uncheckedAtStart === null;
  // Keyed by ecosystem + name + INSTANCE version. A name-only key attached every
  // instance's CVEs to whichever row asked first: the direct anyhow 1.0.104 was
  // charged with RUSTSEC-2026-0190 (fixed in 1.0.103 — it isn't affected) while
  // the actually-vulnerable transitive anyhow 1.0.102 was hidden by the
  // direct-name skip below. Scan entries are created per scanned instance, so
  // the instance version is exact.
  const instanceKey = (ecosystem: string, name: string, version: string | null) =>
    `${ecosystem}\0${name}\0${version ?? "unknown"}`;
  // Copies OSV.dev gave no answer for: their advisories are unknown, never "none" (r7).
  const unanswered = new Set(vulnResult?.uncheckedDependencies ?? []);
  const vulnsByPackage = new Map<string, VulnerabilityEntry[]>();
  // "X is unmaintained" (RUSTSEC informational) is not a CVE and has nothing
  // to upgrade to; it was counted as "1 known CVE" on paste, ttf-parser and
  // five unic-* crates. Counted separately, never ranked.
  const maintenanceNotices = new Set<string>();
  if (vulnResult) {
    for (const v of vulnResult.vulnerabilities) {
      if (!named(v.package, v.ecosystem)) continue;
      if (isMaintenanceNotice(v)) {
        maintenanceNotices.add(`${v.package}@${v.currentVersion}`);
        continue;
      }
      const key = instanceKey(v.ecosystem, v.package, v.currentVersion);
      if (!vulnsByPackage.has(key)) vulnsByPackage.set(key, []);
      vulnsByPackage.get(key)!.push(v);
    }
  }

  // Build recommendations — direct deps (registry-informed)
  const recommendations: UpgradeRecommendation[] = [];
  const directPackages = new Set<string>();
  // Per vulnerable step: the per-advisory fixes and where it is pinned, for fix-path verification.
  const fixPathInputs = new Map<UpgradeRecommendation, Omit<FixPathInput, "step">>();
  // Per reinstall row: the directories whose node_modules drifted, where its command runs.
  const installDirsOf = new Map<UpgradeRecommendation, string[]>();

  for (const dep of registryData) {
    directPackages.add(instanceKey(dep.ecosystem, dep.name, dep.currentVersion));
    const reasons: string[] = [];
    let risk: UpgradeRecommendation["risk"] = "low";
    const registryLatest = dep.latestStableVersion || dep.latestVersion;
    // The newest release this row may offer: the registry's latest, unless an advisory affects it or
    // the registry withdrew it; then the newest release above the installed one that is neither.
    const offered = offeredUpgrade(dep);
    const vet = offered ? offers.get(instanceKey(dep.ecosystem, dep.name, dep.currentVersion)) : undefined;
    const offerNote = offered ? (vet ? vet.note : offerSources ? uncheckedOfferNote(dep.name, offered) : null) : null;
    const latestStable = vet?.checked && vet.note ? vet.safe : registryLatest;
    const noSafeUpgrade = Boolean(offered && vet?.checked && vet.note && vet.safe === null);
    let targetVersion = latestStable;
    let platformActive = true;
    let fixable = false;

    // Check vulnerabilities
    const vulns = vulnsByPackage.get(instanceKey(dep.ecosystem, dep.name, dep.currentVersion));
    // One advisory per alias group: GHSA + PYSEC records of one issue counted twice (django 96 for 51, M1).
    const groups = groupAdvisories(vulns);
    const unfixedGroups = groups.filter((g) => !g.members.some((m) => m.fixedVersion));
    if (vulns && vulns.length > 0) {
      reasons.push(vulnerabilitiesReason(groups));
      if (vulns.every((v) => !v.platformActive)) {
        // Code this host never compiles is not this host's exposure: listed,
        // never ranked as high (openssl topped the plan on Windows).
        platformActive = false;
        risk = "low";
        reasons.push("Affected code is gated behind a target not active on this platform");
      } else {
        risk = riskOf(vulns.filter((v) => v.platformActive));
      }

      const elsewhere = notBuiltIn(vulns, root);
      if (platformActive && elsewhere) reasons.push(elsewhere);

      // The smallest version that fixes every fixable advisory: each
      // fixedVersion is already the fix on the installed release line.
      const fixedVersions = vulns.map((v) => v.fixedVersion).filter((f): f is string => Boolean(f));
      if (fixedVersions.length > 0) {
        targetVersion = maxVersion(fixedVersions, dep.ecosystem);
        fixable = true;
        if (unfixedGroups.length > 0) reasons.push(noFixReason(unfixedGroups.length));
      }
    }

    // Check deprecation
    if (dep.deprecated) {
      if (risk === "low") risk = "high";
      // The registry's words, quoted and capped inside this server's sentence (blind audit round 5).
      // The registry's words go to quoted_from_registry, never into this server's reason (r7).
      reasons.push(`Package is deprecated${dep.deprecationMessage ? registryQuote(dep.name, dep.deprecationMessage) : ""}`);
    }

    // Check version distance: to the release this row may offer, not to a known-affected latest.
    const behind = latestStable === registryLatest ? dep.versionsBehind : latestStable && dep.currentVersion ? computeSemverDistance(dep.currentVersion, latestStable) : null;
    if (behind && behind.label !== "up-to-date") {
      const d = behind;
      if (d.label === "major" && d.major === 0) {
        // A 0.x bump: breaking under caret rules, though the major number is unchanged.
        const n = d.minor > 0 ? d.minor : d.patch;
        const unit = d.minor > 0 ? "minor version" : "patch";
        reasons.push(`${n} 0.x ${unit}${n !== 1 ? (unit === "patch" ? "es" : "s") : ""} behind (breaking: below 1.0 a ${unit === "patch" ? "0.0.x patch" : "minor"} bump is a major one)`);
        if (risk === "low") risk = "medium";
      } else if (d.label === "major") {
        reasons.push(`${d.major} major version${d.major !== 1 ? "s" : ""} behind`);
        if (risk === "low") risk = "medium";
      } else if (d.label === "minor") {
        reasons.push(`${d.minor} minor version${d.minor !== 1 ? "s" : ""} behind`);
      } else if (d.label === "patch") {
        reasons.push(`${d.patch} patch${d.patch !== 1 ? "es" : ""} behind`);
      }
    }

    // Install drift: node_modules holds another version than this lockfile
    // row, and until a reinstall the installed copy's advisories are the real
    // exposure. Without this, a patched, up-to-date lockfile version had no
    // reasons and the row was skipped, so a vulnerable installed copy never
    // appeared in the plan at all.
    const lockfileReasons = reasons.length;
    const drifted = dep.ecosystem === "npm" ? driftFor(drift, dep.name, dep.currentVersion) : [];
    let installedVersion: string | undefined;
    let installFix: string | undefined;
    let reinstallResolvesTo: string | undefined;
    if (drifted.length > 0) {
      installedVersion = [...new Set(drifted.map((r) => r.installedVersion))].join(", ");
      installFix = drifted[0].fix;
      const where = dirsLabel(drifted.map((r) => r.dir), (d) => relativeDir(d, root));
      reasons.push(`node_modules has ${installedVersion}, not the lockfile's ${dep.currentVersion} — run \`${installFix}\` in ${where}`);
      // package.json asks for more than the lockfile holds: the reinstall resolves it again (review A, 2026-12-22).
      const again = drifted.find((r) => r.resolvesAgainFor !== undefined);
      if (again) {
        reinstallResolvesTo = again.resolvesAgainFor;
        reasons.push(`package.json asks for "${again.resolvesAgainFor}", which the lockfile's ${dep.currentVersion} does not meet, so \`${installFix}\` resolves it again and installs a release the lockfile does not hold`);
      }
      for (const installed of new Set(drifted.map((r) => r.installedVersion))) {
        const installedVulns = vulnsByPackage.get(instanceKey("npm", dep.name, installed));
        if (!installedVulns || installedVulns.length === 0) continue;
        const installedGroups = groupAdvisories(installedVulns);
        reasons.push(
          `The installed ${installed} has ${installedGroups.length} known CVE${installedGroups.length !== 1 ? "s" : ""} (${installedGroups.map((g) => g.best.vulnId).join(", ")})`,
        );
        risk = higherRisk(risk, riskOf(installedVulns));
      }
    }

    // Every newer release is known-affected or withdrawn: the row says so (crossenv: remove it).
    if (noSafeUpgrade && offerNote) reasons.push(offerNote);
    // r7: OSV.dev gave no answer for this copy. Its advisories are unknown: the row is listed, its
    // risk is unknown (never the "low" an empty answer reads as), and the release it would move to
    // was not confirmed, so it is named only in a NOT CHECKED reason, never in targetVersion.
    // r8: the same when the whole scan did not finish within the call (vulnResult null): every row's
    // advisories are unknown, so none may read "low" and drop out of risk_threshold "high".
    const noAnswer = !(vulns && vulns.length > 0) && (vulnResult === null || unanswered.has(instanceKey(dep.ecosystem, dep.name, dep.currentVersion)));
    if (noAnswer) {
      risk = "unknown";
      const why = vulnResult === null ? "the OSV.dev scan did not finish within this call" : (vulnResult.uncheckedReason ?? "the query failed");
      reasons.unshift(`NOT CHECKED: OSV.dev gave no answer for ${dep.name} ${dep.currentVersion ?? ""}`.trimEnd() + ` (${why}), so its advisories are not known; this is not a clean result`);
    }
    // A newer release offered without being confirmed free of the package's advisories (OSV.dev's
    // batch query failed, or the check ran out of time) is named only in that reason (#80's rule).
    const unconfirmedOffer = Boolean(offered && !hasVulns(vulns) && (!vet || !vet.checked) && targetVersion);
    // Skip if no upgrade needed (no vuln, not deprecated, not behind, no drift => no reasons)
    if (reasons.length === 0) continue;
    // The newer release it would have offered was replaced or could not be checked: said, never silent.
    if (offerNote && !noSafeUpgrade) reasons.push(offerNote);
    if (dep.declaredRange) {
      reasons.push(`No lockfile: ${dep.currentVersion} is the floor of the declared range "${dep.declaredRange}", not an installed version`);
    }

    // Never recommend a downgrade: when the current version is a prerelease
    // AHEAD of the latest stable (rsa 0.10.0-rc.18 vs stable 0.9.10), the
    // stable line is not an upgrade target.
    if (
      targetVersion &&
      dep.currentVersion &&
      compareVersions(dep.currentVersion, targetVersion, dep.ecosystem) >= 0
    ) {
      targetVersion = null;
    }

    if (unconfirmedOffer) {
      reasons.unshift(unconfirmedTargetNote(dep.name, targetVersion, null));
      if (offerNote && !reasons.includes(offerNote)) reasons.push(offerNote);
      targetVersion = null;
    }
    const upgradeType = upgradeTypeBetween(dep.currentVersion, targetVersion);
    // Drift is the only problem: the lockfile's version is the target, and
    // reinstalling it is the whole step.
    const reinstallOnly = drifted.length > 0 && lockfileReasons === 0;
    const vulnerable = Boolean(vulns && vulns.length > 0);
    const action: UpgradeRecommendation["action"] = reinstallOnly
      ? "reinstall"
      : vulnerable && !platformActive
        ? "not_built_on_this_host"
        : vulnerable && !fixable
          ? "no_fix_available"
          : !vulnerable && noSafeUpgrade
            ? vet?.holding
              ? "remove_dependency"
              : "hold_current"
            : targetVersion || unconfirmedOffer
              ? "upgrade_direct"
              : // No advisory is known because OSV.dev never answered, not because none exists: never
                // "no_fix_available", which the summary counts as "vulnerable with no fixed release
                // yet" (pre-publish round 10, W8: three unchecked rows read as three vulnerable).
                noAnswer
                ? "not_checked"
                : "no_fix_available";

    const rec: UpgradeRecommendation = {
      package: dep.name,
      ecosystem: dep.ecosystem,
      currentVersion: dep.currentVersion,
      // A vulnerable row with no fix names no release (its newest is affected too): the parent_release
      // vectors' own_target is null there (pr-006, request 2.88.0), and verifyFixPaths names one only
      // when a release past a last_affected bound is clean.
      targetVersion: reinstallOnly ? dep.currentVersion : action === "no_fix_available" ? null : targetVersion,
      ...(latestStable && latestStable !== targetVersion ? { latestVersion: latestStable } : {}),
      upgradeType: action === "no_fix_available" ? "unknown" : upgradeType,
      risk,
      reasons,
      breaking: action !== "no_fix_available" && upgradeType === "major",
      isDev: dep.isDev,
      scope: "direct",
      action,
      platformActive,
      ...(action === "not_built_on_this_host" && vulns ? { appliesWhenBuiltFor: builtFor(vulns) } : {}),
      ...(installedVersion ? { installedVersion, installFix } : {}),
      ...(reinstallResolvesTo ? { reinstallResolvesTo } : {}),
      ...(dep.declaredRange ? { declaredRange: dep.declaredRange } : {}),
      commands: [],
    };
    recommendations.push(rec);
    if (installFix) {
      const first = firstProjects(drifted.map((r) => r.dir), root);
      installDirsOf.set(rec, first.dirs.map((d) => relativeDir(d, root)));
      leaveProjectsOut(rec, first.more);
    }
    if (fixable && !reinstallOnly && action === "upgrade_direct" && vulns) {
      // The manifest directories that declare it: where its upgrade command runs (audit E8).
      fixPathInputs.set(rec, {
        fixes: vulns.map((v) => v.fixedVersion).filter((f): f is string => Boolean(f)),
        sourceDirs: builtDirs(vulns),
        unfixed: unfixedGroups.map((g) => ({ id: g.best.vulnId, ids: [...g.ids] })),
        ids: vulns.map((v) => v.vulnId),
      });
    } else if (vulnerable && action === "no_fix_available") {
      fixPathInputs.set(rec, { fixes: [], sourceDirs: [] });
    } else if (vulnerable && action === "not_built_on_this_host" && fixable && vulns) {
      // Its target is checked like any other: never a yanked or withdrawn release (audit 2026-11-11).
      fixPathInputs.set(rec, fixInputOf(vulns));
    }
  }

  // Transitive vulnerable packages — previously counted in scan totals but
  // never recommended. Surfaced as waiting_on_upstream with honest labels.
  // The skip is instance-aware: a transitive instance at a DIFFERENT version
  // than a same-named direct dep is its own finding (anyhow 1.0.102 transitive
  // beside anyhow 1.0.104 direct), not a duplicate of the direct row.
  let devTransitiveLeftOut = 0;
  // A copy a workspace member (or a root optional or peer section) declares is direct, but not one
  // of the root's resolved rows above: it is planned below, as a direct row.
  const rootDirect = new Set(liveIntel.getResolvedDeps().filter((d) => d.isDirect).map((d) => instanceKey(d.ecosystem, d.name, d.version)));
  const devDeclaredSkipped = new Set<string>();
  if (vulnResult) {
    const transitive = new Map<string, typeof vulnResult.vulnerabilities>();
    const devSkipped = new Set<string>();
    for (const v of vulnResult.vulnerabilities) {
      if (v.isDirect && (v.installDriftOf || rootDirect.has(instanceKey(v.ecosystem, v.package, v.currentVersion)))) continue;
      if (!named(v.package, v.ecosystem)) continue;
      if (isMaintenanceNotice(v)) continue;
      if (directPackages.has(instanceKey(v.ecosystem, v.package, v.currentVersion))) continue;
      const key = instanceKey(v.ecosystem, v.package, v.currentVersion);
      if (!includeDev && isDevOnlyCopy(v)) {
        (v.isDirect ? devDeclaredSkipped : devSkipped).add(key);
        continue;
      }
      if (!transitive.has(key)) transitive.set(key, []);
      transitive.get(key)!.push(v);
    }

    devTransitiveLeftOut = [...devSkipped].filter((k) => !transitive.has(k)).length;
    for (const k of devDeclaredSkipped) if (transitive.has(k)) devDeclaredSkipped.delete(k);
    for (const entries of transitive.values()) {
      const first = entries[0];
      const fixedVersions = entries.map((e) => e.fixedVersion).filter((f): f is string => Boolean(f));
      const platformActive = !entries.every((e) => !e.platformActive);
      const groups = groupAdvisories(entries);
      // Declared by a manifest of the project, as vulnerability_scan builds the same step (fix-verdicts.ts stepOf).
      const declared = entries.some((e) => e.isDirect === true);
      const reasons = declared ? [vulnerabilitiesReason(groups)] : [vulnerabilitiesReason(groups), TRANSITIVE_PENDING];
      if (!platformActive) {
        reasons.push("Affected code is gated behind a target not active on this platform");
      }
      const target = fixedVersions.length > 0 ? maxVersion(fixedVersions, first.ecosystem) : null;
      const elsewhere = notBuiltIn(entries, root);
      if (platformActive && elsewhere) reasons.push(elsewhere);

      const rec: UpgradeRecommendation = {
        package: first.package,
        ecosystem: first.ecosystem,
        currentVersion: first.currentVersion,
        targetVersion: target,
        upgradeType: upgradeTypeBetween(first.currentVersion, target),
        risk: platformActive ? riskOf(entries.filter((e) => e.platformActive)) : "low",
        reasons,
        breaking: declared && upgradeTypeBetween(first.currentVersion, target) === "major",
        isDev: entries.every((e) => e.isDev),
        scope: declared ? "direct" : "transitive",
        action: !platformActive ? "not_built_on_this_host" : target ? (declared ? "upgrade_direct" : "waiting_on_upstream") : "no_fix_available",
        platformActive,
        ...(!platformActive ? { appliesWhenBuiltFor: builtFor(entries) } : {}),
        commands: [],
      };
      recommendations.push(rec);
      // The same input vulnerability_scan verifies for this copy (fix-verdicts.ts): one answer per finding.
      // A copy not built on this host is checked too, for its target only (never a yanked release).
      if (rec.action === "waiting_on_upstream" || rec.action === "upgrade_direct" || rec.action === "no_fix_available" || (rec.action === "not_built_on_this_host" && target)) {
        fixPathInputs.set(rec, fixInputOf(entries));
      }
    }
  }

  // Defensive dedupe: identical (ecosystem, package, version, scope) rows can
  // still arrive when upstream dep lists carry duplicates. Keep the first.
  const seenRecs = new Set<string>();
  const deduped = recommendations.filter((r) => {
    const key = `${r.ecosystem}\0${r.package}\0${r.currentVersion ?? ""}\0${r.scope}`;
    if (seenRecs.has(key)) return false;
    seenRecs.add(key);
    return true;
  });

  // Filter by risk threshold
  const threshold = params.risk_threshold ?? "all";
  const filtered = threshold === "all"
    ? deduped
    : deduped.filter((r) => RISK_LEVELS[r.risk] >= RISK_LEVELS[threshold]);

  // Sort: critical > high > medium > low, then fixable-now (direct) before
  // waiting-on-upstream (transitive), then non-breaking first (quick wins), then a total tiebreak.
  const dirsOf = (r: UpgradeRecommendation) => [...new Set((fixPathInputs.get(r)?.sourceDirs ?? []).map((d) => relativeDir(d, root)))].sort().join("\n");
  const order = planOrder(dirsOf);
  filtered.sort(order);

  const rowLimit = planRowLimit(params.max_recommendations);
  const limited = filtered.slice(0, rowLimit);
  // Verify the fix path of every vulnerable step the plan returns: a target
  // no advisory affects, and whether a lockfile refresh already reaches it.
  const verifiedInputs = limited.filter((r) => fixPathInputs.has(r)).map((r) => ({ step: r, ...fixPathInputs.get(r)! }));
  const unverified = await verifyFixPaths(verifiedInputs, liveIntel);
  // A direct bump must not stop at a release that still pins a vulnerable transitive a slightly
  // newer release clears (express 4.20.0 still pins path-to-regexp 0.1.10; audit H1).
  await reconcileDirectTargets(limited, verifiedInputs, liveIntel);
  // Go, crates.io, PyPI: a direct target is judged by what the release itself requires (required-targets.ts).
  await judgeDirectRequirements(limited, liveIntel);
  // A transitive fix that needs a major upgrade of what the project declares is breaking.
  settleTransitiveBreaking(limited);
  // One command per move: two parents reached through one direct dependency name its upgrade once (r7).
  dedupeParentCommands(limited);
  // A fix path through a private parent was never looked up: said first, never a proceed (upgrade-planner-private.ts).
  markPrivateParents(limited, (r) => fixPathInputs.get(r)?.sourceDirs ?? [], liveIntel);
  // The targets' own advisories, asked now so the answer is in by the time markTargetsThatFixNothing
  // needs it (below, after the Cargo and Python stages): asked last, with whatever budget was left,
  // it was cut on 59 of starship's 140 rows on a cold first call (fix round a1201, C5). The same
  // query later joins this one or reads its cached answer (osv-scanner.ts inFlight); nothing else changes.
  const vulnsOfRow = (r: UpgradeRecommendation) => (vulnsByPackage.get(instanceKey(r.ecosystem, r.package, r.currentVersion)) ?? []).filter((v) => v.platformActive);
  const targetDeps = targetsToConfirm(limited, vulnsOfRow);
  if (targetDeps.length > 0) void liveIntel.queryAdvisories(targetDeps).catch(() => undefined);
  limited.sort(order);
  // Go module versions carry their `v` in every field, as currentVersion does (audit 7e).
  for (const r of limited) {
    r.targetVersion = inEcosystemForm(r.ecosystem, r.targetVersion);
    if (r.latestVersion !== undefined) r.latestVersion = inEcosystemForm(r.ecosystem, r.latestVersion);
  }
  // A target OSV.dev did not confirm clean is named only in a NOT CHECKED reason, never in targetVersion.
  withholdUnconfirmedTargets(limited);
  // A fix path that was not read is not determined; "waiting on upstream" is kept for the paths read and found blocked.
  markUndetermined(limited);
  // A copy this host does not build: its fix is on the row, labelled with where it applies.
  labelOtherTargets(limited);
  // What a command can do here: a uv workspace member's own uv.lock is not the one uv uses, the
  // workspace's own packages are not upgraded from the registry, and a uv pin whose release needs a
  // newer Python than the project supports is a hand step first (upgrade-plan-runnable.ts).
  const uvSpaces = uvWorkspaces(root);
  const staleUvLocks = withUvWorkspaceLocks(limited, root, uvSpaces);
  withoutOwnPackageUpgrades(limited, workspaceOwnNames(root, uvSpaces));
  withYarnClassicResolutions(limited, root);
  await withPythonSupport(limited, root, liveIntel.getFixPathSources());
  // A uv target that requires the project itself at another version cannot lock (upgrade-plan-runnable.ts).
  await withoutSelfRequiringTargets(limited, root, liveIntel.getFixPathSources());
  // A uv pin whose requirement resolves, on the project's lowest Python, to an affected release is held (upgrade-plan-runnable.ts).
  const pyRows = limited.some((r) => r.ecosystem === "PyPI");
  const cargoRows = limited.some((r) => r.ecosystem === "crates.io");
  const floorHolds = (ms: number) =>
    withPythonFloorHolds(limited, root, liveIntel.getFixPathSources(), (deps) => liveIntel.queryAdvisories(deps), Date.now() + ms, (name, version) =>
      (vulnResult?.vulnerabilities ?? []).filter((v) => v.ecosystem === "PyPI" && v.package === name && v.currentVersion === version && !isMaintenanceNotice(v)),
    );
  // Each budgeted stage is watched only where it has rows to work on (a stage with nothing to do is never "cut").
  if (pyRows) await watch.stage(withinCallBudget(PYTHON_FLOOR_BUDGET_MS, 500), floorHolds);
  else await floorHolds(withinCallBudget(PYTHON_FLOOR_BUDGET_MS, 500));
  // A Cargo step that installs a release needing a newer Rust than the project's rust-version says so (upgrade-planner-rust-version.ts).
  const rustVersions = (ms: number) => withRustVersions(limited, root, liveIntel, ms);
  // A Cargo step's preconditions, read before it is named: the pre-update a `--precise` needs, and
  // a `cargo add` whose two lines would link one native library (upgrade-planner-cargo-steps.ts).
  // What each checked Cargo step moves, so run_order is written against the lock as the steps before leave it.
  const cargoBook = new CargoMoveBook();
  const cargoSteps = (ms: number) => withCargoStepPreconditions(limited, root, liveIntel.getFixPathSources(), Date.now() + ms, cargoBook);
  if (cargoRows) {
    await watch.stage(withinCallBudget(RUST_VERSION_BUDGET_MS, 500), rustVersions);
    await watch.stage(withinCallBudget(CARGO_STEP_BUDGET_MS, 500), cargoSteps);
  } else {
    await rustVersions(withinCallBudget(RUST_VERSION_BUDGET_MS, 500));
    await cargoSteps(withinCallBudget(CARGO_STEP_BUDGET_MS, 500));
  }
  // A `cargo add` across a line while another locked crate keeps the old copy fixes only the project's own (upgrade-planner-cargo-steps.ts).
  withCargoKeptCopies(limited, root, (r) => fixPathInputs.has(r as UpgradeRecommendation));
  // A target that clears none of the row's advisories is not a fix: no step serves it and it is not
  // counted as fixed (gh cli v2.14.0: gorilla/websocket v1.4.2 -> v1.5.3 was listed under a go get's
  // `fixes`; GO-2026-6278 affects 1.5.3 again). Asked of OSV.dev for the target itself (cached).
  if (await markTargetsThatFixNothing(limited, vulnsOfRow, (deps) => liveIntel.queryAdvisories(deps), withinCallBudget(NOT_A_FIX_BUDGET_MS, 500))) watch.noteCut();
  // A directory name comes from the repository: a step in one that is not a plain path names no
  // command and no directory, only words (audit 2026-11-25 B-B1; shell-safe.ts isShellSafeDir).
  const unsafeDirs = withholdUnsafeDirs(limited, installDirsOf);
  // A version 1 npm lockfile, which npm 7 and later rewrite on their first command: nothing runs there (upgrade-plan-old-lockfiles.ts).
  // Refused only where the first npm 7+ command adds a peer the lockfile never recorded, or that could not be read (fix round a1201, R3B).
  const v1Files = oldLockfilesOf(limited, root);
  const v1Sources = v1Files.length > 0 && liveIntel.isEnabled() ? liveIntel.getFixPathSources() : null;
  const v1Verdicts = v1Files.length > 0 ? await judgeOldLockfiles(v1Files, v1Sources ? (n, v) => v1Sources.lockedReleasePeers(n, v) : null, Date.now() + withinCallBudget(OLD_LOCKFILE_PEERS_BUDGET_MS, 500)) : new Map();
  const oldLockfiles = withheldOnOldLockfiles(limited, root, v1Verdicts);
  const oldLockfilesWhy = refusedWhy([...v1Verdicts].find(([abs]) => oldLockfiles.includes(relativeDir(abs, root)))?.[1]);
  // A Yarn older than 3.0.0 has no `yarn up -R`: the command is withheld where the project says which Yarn it runs (upgrade-plan-yarn-version.ts).
  const oldYarn = withheldOnOldYarn(limited, root);
  // A command whose release is younger than the project's own release-age gate: the command carries
  // `release_age` and the row says what it does until then (live/release-age.ts; fix round a1201, L1).
  // Publish times are read only for packages a gate applies to.
  const releaseSources = liveIntel.isEnabled() ? liveIntel.getReleaseSources() : null;
  const npmReleases: ReleasesReader | null = releaseSources ? (ecosystem, name) => releaseSources[ecosystem].getReleases(name, []) : null;
  const ageTimes = await withReleaseAgeHolds(limited, root, npmReleases, Date.now() + withinCallBudget(RELEASE_AGE_BUDGET_MS, 500));
  // A Go module that vendors its dependencies re-vendors after its go get steps (upgrade-planner-pygo.ts).
  withGoVendorSteps(limited, root);
  // A lockfile inside a workspace member: npm acts on it only with --workspaces=false (upgrade-plan-nested-lockfiles.ts).
  aimAtNestedMemberLockfiles(limited, root);
  // Every command a row names, as data, from the fields its words were built from (all passes done).
  attachCommands(limited, (r) => ({ root, installDirs: installDirsOf.get(r) }));
  // A direct upgrade with nothing to run says why, and the hand step that takes it.
  explainCommandlessRows(limited, (r) => fixPathInputs.has(r));
  // Targets that pin (or narrowly range) an affected dependency, or whose held dependencies could not be
  // judged (D-4): checked, NOT clean fixes, counted on their own and never as fixed by the step they
  // ride on (an upgrade, a refresh, a parent upgrade; 6.2.6 second review I1).
  const heldUnclean = (r: (typeof limited)[number]) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x));
  const notAFix = (r: (typeof limited)[number]) => r.reasons.some((x) => x.startsWith(NOT_A_FIX_START) || x.startsWith(NOT_ESTABLISHED_START));
  const heldRows = limited.filter(heldUnclean);
  // Not counted as fixed: a target that is not a clean fix, or a step in a directory whose name is not safe in a command.
  const notCounted = (r: (typeof limited)[number]) => heldUnclean(r) || refreshesLeftOutOf(r) > 0 || notAFix(r) || hasUnsafeDir(r) || projectsLeftOutOf(r) > 0 || hasCargoPrecondition(r) || hasCargoKeptParent(r) || hasSelfRequiringTarget(r) || staysListedAfterRun(r) || hasOldYarn(r);
  const unsafeRows = limited.filter(hasUnsafeDir);
  const withheldTotal = unsafeRows.reduce((n, r) => n + withheldStepsOf(r), 0);
  // The rows shown as one script safe to run top to bottom (upgrade-plan-sequence.ts).
  const declaredNpm = new Set(
    [...liveIntel.getResolvedDeps(), ...(liveIntel.getAuditDeps() as Array<{ ecosystem: string; name: string; version: string | null; isDirect?: boolean }>)]
      .filter((d) => d.isDirect && d.ecosystem === "npm")
      .map((d) => `${d.name}\0${d.version}`),
  );
  // Rows whose check did not finish in this call; the plan is partial when time ran out on them (C5). A first look
  // for run_order's first build: the decision is made after the passes that read its major steps (below), whose
  // rows can say NOT CHECKED for time (P1, 2026-12-21: they were not counted, and the summary did not say INCOMPLETE).
  const planKey = JSON.stringify([root, includeDev, only ?? null, threshold, rowLimit]);
  let decided = decidePartial(planKey, limited, watch, false);
  const yanked = await yankedPending;
  // A yanked crate's --precise goes through the same Cargo checks as the rows' (a1201 lane cargo), and its
  // steps are sequenced with the rows' (a1201 lane r3a): appended after them, they named versions earlier
  // steps had moved (helix, neovide).
  await withYankedCargoChecks(yanked, root, liveIntel.getFixPathSources(), Date.now() + withinCallBudget(CARGO_STEP_BUDGET_MS, 500), cargoBook);
  const yankedCargo = (yanked?.packages ?? []).filter((y) => y.ecosystem === "crates.io" && (y.commands?.length ?? 0) > 0 && y.commands!.every((c) => /^cargo update -p /.test(c.command)));
  const sequenceOnce = () =>
    sequencePlan(limited, {
      totalRows: filtered.length,
      heldUnclean: (r) => r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x) || x.startsWith(NOT_A_FIX_START)),
      goSource: liveIntel.getReleaseSources().Go,
      pypiSource: liveIntel.getReleaseSources().PyPI,
      root,
      peers: { root, lockfileFor: (dir) => liveIntel.lockfileFor(dir, "npm"), isDirect: (name, version) => declaredNpm.has(`${name}\0${version}`) },
      declaredOperator: (dir, name) => declaredNpmOperator(root, dir, name),
      withheldSteps: withheldStepsOf,
      leftOutRefreshes: refreshesLeftOutOf,
      projectsLeftOut: projectsLeftOutOf,
      cargoDependsOn: cargoDependencyReader(root),
      extraSteps: yankedCargo.map((y) => ({ fix: `crates.io:${y.package}`, commands: y.commands!.map((c) => ({ dir: c.dir, run: c.command })) })),
      settleCargo: cargoRunOrderSettler(root, cargoBook),
      ...(decided.why ? { incomplete: { rows: decided.notChecked, why: partialWhyWords(decided.why) } } : {}),
      budgetMs: withinCallBudget(SEQUENCE_BUDGET_MS, 500),
    });
  const built = Date.now();
  let sequence = await sequenceOnce();
  const buildMs = Date.now() - built;
  // A row cleared of other holders only because another row's step moves them counts on that step
  // being in run_order; when it is not, the row is judged again and run_order built again (lane p1, C3).
  // An unscoped resolution a major step of run_order in the same lockfile may meet (upgrade-plan-introduced.ts).
  const withdrawn = await withdrawUnrunMoves(limited, liveIntel, sequence.run_order, Date.now() + withinCallBudget(SEQUENCE_BUDGET_MS, 2000));
  const introducedDeadline = () => Date.now() + withinCallBudget(INTRODUCED_BUDGET_MS, INTRODUCED_RESERVE_MS);
  const introduced = await withIntroducedDependents(limited, sequence.run_order, liveIntel, introducedDeadline());
  // A major step of run_order is read to the end and found clean, or held (upgrade-plan-introduced.ts); no step of the
  // final run_order that crosses a major is one this call did not read clean, whatever brought it there (P2, R2:
  // upgrade-plan-major-gate.ts).
  const read = (steps: Parameters<typeof withIntroducedAdvisories>[1], order?: Parameters<typeof withIntroducedAdvisories>[4]) => withIntroducedAdvisories(limited, steps, liveIntel, introducedDeadline(), order);
  // P7, D3: a row whose refresh was left out for a step that later leaves run_order is held again.
  const revisit = (runOrder: Parameters<typeof reopenLeftOutRefreshes>[1]) => reopenLeftOutRefreshes(limited, runOrder);
  // The gate's own words: held for the call's time when no time is left to read. A round of it starts only when the
  // call has time for it after what the call still does once the gate is done (P4, D3: GATE_AFTER_MS).
  const timeLeft = () => withinCallBudget(INTRODUCED_BUDGET_MS, INTRODUCED_RESERVE_MS) > 0;
  const msLeft = () => remainingCallBudgetMs() - GATE_AFTER_MS;
  const checked = await checkMajorSteps(limited, sequence, { read, revisit, rebuild: sequenceOnce, timeLeft, msLeft, buildMs, changedBefore: withdrawn || introduced });
  sequence = checked.sequence;
  const gate = async (next: Awaited<ReturnType<typeof sequenceOnce>>) => gateMajorSteps(limited, next, checked.readClean, { read, revisit, rebuild: sequenceOnce, timeLeft, msLeft, buildMs });
  const early = decided;
  decided = decidePartial(planKey, limited, watch);
  const rowsNotChecked = decided.notChecked;
  const partial = decided.why !== null;
  // Built again when the call ran short of time between the two looks (the stages above are each held to the
  // call's budget): run_order then says it is not safe to run; the gate looks at what is built.
  if (decided.why !== early.why) sequence = await gate(await sequenceOnce());
  // A fix row partly by hand says so on the row, not only in run_order_note (upgrade-planner-hand-edits.ts).
  sayHandEdits(limited);
  // A direct upgrade after which other packages keep an affected copy of the package fixes only the project's own (upgrade-planner-shared-copy.ts).
  // A uv refresh with no version pinned, run inside the one `uv lock` of its lockfile: the resolver decides (upgrade-plan-sequence.ts).
  unpinnedInMergedUvLock(limited, sequence.run_order);
  // A step whose release is younger than the project's own release-age gate says so, with when it clears and the
  // line that lets it through now (live/release-age.ts; fix round a1201, L1); the rows said it above.
  const ageHolds = await runOrderReleaseAgeHolds(root, sequence.run_order, limited, ageTimes, npmReleases, withinCallBudget(RELEASE_AGE_BUDGET_MS / 2, 300));
  const sharedLeft = (r: (typeof limited)[number]) => r.reasons.some((x) => SHARED_COPY_REASON.test(x));
  const directRows = limited.filter((r) => r.scope === "direct" && r.action === "upgrade_direct" && !notCounted(r) && r.targetVersion !== null);
  // A direct row partly by hand (another lockfile's copy, a workspace member, a locked copy no command
  // moves) is not "upgradable directly": it is counted apart, as it is in run_order_note (round 1 summary miscount).
  const handLeft = (r: (typeof limited)[number]) => !sharedLeft(r) && r.reasons.some((x) => HAND_EDIT_REASON.test(x) || /not counted as fixed/.test(x));
  const upgrades = directRows.filter((r) => !sharedLeft(r) && !handLeft(r));
  const partlyDirect = directRows.filter(sharedLeft).length;
  const partlyByHand = directRows.filter(handLeft).length;
  // Rows whose advisories OSV.dev did not answer for, or whose newer release was not confirmed (r7).
  const unknownRisk = limited.filter((r) => r.risk === "unknown").length;
  const unconfirmedNewer = limited.filter((r) => r.scope === "direct" && r.action === "upgrade_direct" && r.targetVersion === null && r.fixPathChecked === undefined && !heldUnclean(r)).length;
  const quickWins = upgrades.filter((r) => !r.breaking).length;
  const breakingChanges = upgrades.filter((r) => r.breaking).length;
  // A refresh row with a bundled copy (`bundledCopies`) is a real refresh AND leaves a vulnerable
  // copy waiting on its owner: it counts in both, and the summary says so, never as fully fixed.
  const partlyBundled = limited.filter((r) => r.action === "lockfile_refresh" && (r.bundledCopies?.length ?? 0) > 0).length;
  const waitingOnUpstream = limited.filter((r) => r.action === "waiting_on_upstream").length + partlyBundled;
  const fixPathNotDetermined = limited.filter((r) => r.action === "not_determined").length;
  const lockfileRefreshes = limited.filter((r) => r.action === "lockfile_refresh" && !notCounted(r)).length;
  const refreshesPartlyBundled = limited.filter((r) => r.action === "lockfile_refresh" && !notCounted(r) && (r.bundledCopies?.length ?? 0) > 0).length;
  const parentUpgradeSteps = limited.filter((r) => r.action === "upgrade_parent" && !notCounted(r)).length;
  const devOnly = limited.filter((r) => r.isDev).length;
  const overrides = limited.filter((r) => r.action === "override_or_replace").length;
  const reinstalls = limited.filter((r) => r.action === "reinstall" && !hasUnsafeDir(r) && projectsLeftOutOf(r) === 0).length;
  const noFix = limited.filter((r) => r.action === "no_fix_available").length;
  const inactive = limited.filter((r) => r.action === "not_built_on_this_host").length;
  const unverifiedParents = limited.filter((r) => r.action === "upgrade_parent_unverified").length;
  const removals = limited.filter((r) => r.action === "remove_dependency").length;
  const holds = limited.filter((r) => r.action === "hold_current").length;

  // Summary
  const parts: string[] = [];
  if (coverage) parts.push(`${coverage.note} This plan ranks only what the checked part showed`);
  parts.push(
    filtered.length > limited.length
      ? // The counts that follow describe the rows shown, not the whole plan (audit 6.2.5 D-6: 6 waiting shown vs 43 real).
        `Showing ${limited.length} of ${filtered.length} recommendations (${moreRowsHint(limited.length, filtered.length)}); the counts below are for the ${limited.length} shown`
      : `${limited.length} recommendation${limited.length !== 1 ? "s" : ""}`,
  );
  // What a developer must know before running run_order, said before the counts (fix round a1201, L1 and C6).
  const heldByAge = releaseAgeSentence(ageHolds);
  if (heldByAge) parts.push(heldByAge);
  const majors = majorsSentence(sequence.run_order);
  if (majors) parts.push(majors);
  if (upgrades.length > 0) parts.push(`${upgrades.length} upgradable directly (${quickWins} non-breaking, ${breakingChanges} crossing a major version)`);
  if (partlyDirect > 0) {
    parts.push(
      `${partlyDirect} direct upgrade${partlyDirect !== 1 ? "s" : ""} that move${partlyDirect === 1 ? "s" : ""} only this project's own copy: other packages keep an affected copy on the old line, moved by hand (their reasons say which; not counted as fixed, not in run_order)`,
    );
  }
  if (partlyByHand > 0) parts.push(`${partlyByHand} direct upgrade${partlyByHand !== 1 ? "s" : ""} partly by hand (${partlyByHand === 1 ? "its reasons say" : "their reasons say"} which step; not counted as fixed, not in run_order)`);
  if (reinstalls > 0) parts.push(`${reinstalls} need only a reinstall (node_modules behind the lockfile)`);
  if (lockfileRefreshes > 0) {
    parts.push(
      `${lockfileRefreshes} transitive, fixed by a lockfile refresh (every parent already admits a clean version)${refreshesPartlyBundled > 0 ? `, ${refreshesPartlyBundled} of them only partly: a bundled copy stays, waiting on the package that bundles it (bundledCopies), and is counted as waiting on upstream too` : ""}`,
    );
  }
  if (parentUpgradeSteps > 0) parts.push(`${parentUpgradeSteps} transitive, fixed by upgrading the parent that pins it (parentUpgrades names the release)`);
  const keptParents = limited.filter((r) => r.action === "upgrade_parent" && hasCargoKeptParent(r)).length;
  if (keptParents > 0) {
    parts.push(
      `${keptParents} transitive whose parent upgrade leaves the old parent copy in Cargo.lock: other crates still require it, so the copy under it stays (${keptParents === 1 ? "its reasons say" : "their reasons say"} which; not counted as fixed, not in run_order)`,
    );
  }
  // A row whose refresh was left out (P7, D3): its other steps run, and it is counted apart from every "fixed" count.
  const leftOutRows = limited.filter((r) => refreshesLeftOutOf(r) > 0).length;
  if (leftOutRows > 0) {
    parts.push(
      `${leftOutRows} row${leftOutRows === 1 ? "" : "s"} whose refresh was left out of run_order: read against the lockfile as it is, it brings in an affected release, and run after an earlier step of run_order it may not (${leftOutRows === 1 ? "its reasons say" : "their reasons say"} which; not counted as fixed; ${leftOutRows === 1 ? "its" : "their"} other steps are in run_order)`,
    );
  }
  // A copy more projects hold than a row is worked out for: its steps run, and it is counted apart (project-list.ts).
  const wideRows = limited.filter((r) => projectsLeftOutOf(r) > 0).length;
  if (wideRows > 0) {
    parts.push(
      `${wideRows} row${wideRows === 1 ? "" : "s"} of a copy more than ${MAX_PROJECTS_NAMED} projects hold: worked out for the first ${MAX_PROJECTS_NAMED} of them, with the count of the rest in ${wideRows === 1 ? "its" : "their"} reasons (not counted as fixed; plan the others with project_path)`,
    );
  }
  // A step that runs and leaves the copy listed: counted apart from every "fixed" count (audit 2026-12-11, C3).
  const stillListed = limited.filter(staysListedAfterRun).length;
  if (stillListed > 0) {
    parts.push(
      `${stillListed} row${stillListed === 1 ? "" : "s"} a step of run_order moves stay${stillListed === 1 ? "s" : ""} listed after the run: ${stillListed === 1 ? "its target is" : "their targets are"} still affected by an advisory no release fixes (remainsAffectedBy; not counted as fixed)`,
    );
  }
  if (unverifiedParents > 0) {
    parts.push(
      `${unverifiedParents} transitive, a parent release that admits a clean version exists but no release of the declared dependency that brings it in was verified (parentUpgrades says what to check; not counted as fixed)`,
    );
  }
  if (waitingOnUpstream > 0) parts.push(`${waitingOnUpstream} transitive, waiting on upstream${partlyBundled > 0 ? ` (${partlyBundled} a bundled copy beside a refresh that fixes the copies that are not bundled)` : ""}`);
  if (fixPathNotDetermined > 0) {
    parts.push(
      `${fixPathNotDetermined} transitive, fix path not determined (the registry or the lockfile could not be read, live lookups are off, or time ran out): unread, not blocked, so ask again before deciding`,
    );
  }
  // "later": only releases above the installed copy were judged; an earlier one is not denied (W6).
  if (removals > 0) parts.push(`${removals} to remove or replace: no later release is clean of the malware or advisories affecting the installed copy`);
  if (holds > 0) parts.push(`${holds} to keep where ${holds === 1 ? "it is" : "they are"}: every newer release is known-affected or withdrawn`);
  if (overrides > 0) parts.push(`${overrides} transitive, blocked by a parent that will not move (deprecated, already its latest release, or no release admits a clean version): override the version or replace the parent`);
  if (heldRows.length > 0) {
    parts.push(
      `${heldRows.length} row${heldRows.length !== 1 ? "s" : ""} held: the fix target is NOT a clean fix (its release exact-pins, narrowly ranges or holds a range whose newest release is affected, or its step brings in an affected release), or the check could not be finished (see each row's reasons: they say which, and what settles it: dependency_check, another call, or running the step yourself and then vulnerability_scan)`,
    );
  }
  // Go, crates.io, PyPI: which of those the target's own requirements decided, and how many were not examined (required-targets.ts).
  const requiresAffected = heldRows.filter((r) => r.reasons.some((x) => REQUIRES_AFFECTED_REASON.test(x))).length;
  const requiresUnexamined = heldRows.filter((r) => r.reasons.some((x) => REQUIRES_UNEXAMINED_REASON.test(x)));
  if (requiresAffected > 0) {
    parts.push(`${requiresAffected} of them because the target's own requirements (a Go go.mod, a crate's or PyPI release's requirements) carry advisories: the reasons name which, how many, and what to raise afterwards`);
  }
  if (requiresUnexamined.length > 0) {
    const capped = requiresUnexamined.filter((r) => r.reasons.some((x) => REQUIRES_CAP_REASON.test(x))).length;
    parts.push(
      `${requiresUnexamined.length} target${requiresUnexamined.length !== 1 ? "s" : ""} whose own requirements were not examined${capped > 0 ? ` (${capped} past the ${MAX_REQUIRED_TARGETS} a call examines)` : ""}: not a clean fix until dependency_check examines ${requiresUnexamined.length === 1 ? "it" : "them"}`,
    );
  }
  if (unsafeRows.length > 0) {
    parts.push(
      `${unsafeRows.length} with ${withheldTotal} step${withheldTotal === 1 ? "" : "s"} withheld because ${withheldTotal === 1 ? "it" : "they"} would run in a directory whose name is not safe to put in a command (it holds characters a shell reads as code): no command or directory is named there and the reasons name it escaped; ${unsafeRows.length === 1 ? "its steps" : "their steps"} in other directories stay in run_order, and ${unsafeRows.length === 1 ? "it is" : "they are"} not counted as fixed`,
    );
  }
  const newerRust = rustVersionSummary(limited);
  if (newerRust) parts.push(newerRust);
  if (unverified > 0) parts.push(`${unverified} fix target${unverified !== 1 ? "s" : ""} checked only against the installed version's advisories (offline, or OSV or the registry did not answer in time; see fixPathChecked)`);
  if (unknownRisk > 0) parts.push(`${unknownRisk} NOT CHECKED: OSV.dev gave no answer for ${unknownRisk === 1 ? "it" : "them"}, so ${unknownRisk === 1 ? "its" : "their"} advisories are not known (risk "unknown", not low)`);
  if (unconfirmedNewer > 0) parts.push(`${unconfirmedNewer} newer release${unconfirmedNewer !== 1 ? "s" : ""} NOT CHECKED against advisories, so no targetVersion is given (run dependency_check before writing one)`);
  if (noFix > 0) parts.push(`${noFix} vulnerable with no fixed release yet`);
  if (inactive > 0) {
    const targets = [...new Set(limited.filter((r) => r.action === "not_built_on_this_host").flatMap((r) => r.appliesWhenBuiltFor ?? []))];
    parts.push(`${inactive} vulnerable only in code not built on this host (the fix on each row applies when you build for its target: ${targets.join("; ")})`);
  }
  const criticalCount = limited.filter((r) => r.risk === "critical").length;
  if (criticalCount > 0) parts.push(`${criticalCount} critical`);
  if (devOnly > 0) parts.push(`${devOnly} dev-only (isDev)`);
  // The population, worded as dependency_health and vulnerability_scan word it (finding 6).
  if (vulnResult) parts.push(populationNote(vulnResult.vulnerabilities, auditAtStart, includeDev, named));
  // A workspace member's vulnerable devDependency is one too.
  const devDeclaredLeftOut = devDirectLeftOut + devDeclaredSkipped.size;
  if (devDeclaredLeftOut + devTransitiveLeftOut + devDirectUnchecked > 0) {
    const left: string[] = [];
    if (devDeclaredLeftOut > 0) left.push(`${devDeclaredLeftOut} vulnerable devDependenc${devDeclaredLeftOut !== 1 ? "ies" : "y"}`);
    if (devDirectUnchecked > 0) left.push(`${devDirectUnchecked} devDependenc${devDirectUnchecked !== 1 ? "ies" : "y"} not checked for vulnerabilities`);
    if (devTransitiveLeftOut > 0) left.push(`${devTransitiveLeftOut} dev-only vulnerable transitive cop${devTransitiveLeftOut !== 1 ? "ies" : "y"}`);
    parts.push(`include_dev: false left out ${left.join(" and ")} (the default, true, plans them)`);
  }
  if (devFreshnessSkipped > 0) {
    parts.push(
      `${devFreshnessSkipped} devDependenc${devFreshnessSkipped !== 1 ? "ies" : "y"} with no known vulnerability ${devFreshnessSkipped !== 1 ? "were" : "was"} not checked for newer releases or deprecation (include_dev: true checks them)`,
    );
  }
  if (maintenanceNotices.size > 0) {
    parts.push(`${maintenanceNotices.size} unmaintained-package notice${maintenanceNotices.size !== 1 ? "s" : ""} not ranked (no fix exists; see vulnerability_scan maintenance_notices)`);
  }
  const partialDiscovery = discoveryNote(discoveryAtStart);
  if (partialDiscovery) parts.push(partialDiscovery.replace(/[.]$/, ""));
  // Ecosystems not read, test fixtures left out, lockfiles that could not be read: never silent.
  for (const note of [...exclusionNotes(discoveryAtStart), ...unreadableNotes(problemsAtStart)]) parts.push(note.replace(/[.]$/, ""));
  // What the project declares or installs that was never checked leads, in the scan's own sentence (M4).
  if (uncheckedAtStart) parts.unshift(uncheckedAtStart.replace(/[.]$/, ""));
  if (walkNote) parts.unshift(walkNote.replace(/[.]$/, ""));
  if (setMoved) parts.unshift("NOT CHECKED: the dependency set changed while this plan was computed (a lockfile or manifest changed), so its rows and its notes may describe different files; plan again");
  const nothing = (yanked?.packages.length ?? 0) > 0
    ? `no known vulnerability to plan from${vulnerabilityDataAvailable ? "" : " (the vulnerability data is incomplete)"}, but the registry yanked it: see yanked_installed for the release to move to`
    : vulnerabilityDataAvailable ? "nothing to upgrade (no known vulnerability, deprecation, or newer release of a direct dependency)" : "no vulnerability data to plan from";
  if (only && limited.length === 0) parts.push(emptyAnswerNote(only, liveIntel, includeDev, nothing));
  // An answer that starts with NOT CHECKED or STALE is incomplete (the server's instructions): a plan
  // whose vulnerability data is not complete says so first, never after its counts.
  if (!vulnerabilityDataAvailable && !INCOMPLETE.test(parts[0] ?? "")) {
    const said = parts.filter((p) => INCOMPLETE.test(p));
    const rest = parts.filter((p) => !INCOMPLETE.test(p));
    parts.length = 0;
    if (said.length === 0) parts.push(notCheckedLead(lockfileReadAtStart, nothingReadable, { osvMissing: vulnResult === null || coverage !== null, lockfilesNotRead, manifestsUnlocked }));
    pushAll(parts, said);
    pushAll(parts, rest);
  }
  if (oldLockfiles.length > 0) parts.unshift(oldLockfilesLead(oldLockfiles, oldLockfilesWhy));
  const oldYarnSays = oldYarnLead(oldYarn);
  if (oldYarnSays) parts.unshift(oldYarnSays);
  // A plan this call's time budget cut short says so before anything else, with the count and what to do (C5).
  if (decided.why) parts.unshift(incompleteLead(rowsNotChecked, limited.length, sequence.run_order.length, decided.why));

  // What to read first comes first: the rows, which can be most of the bytes, come last (C6); yanked_installed
  // (addYankedToPlan) is added after them and rowsLast moves the rows back to the end.
  const reviewSaid = new Map<string, number>();
  const answer: UpgradePlanResult = addYankedToPlan({
    summary: parts.join(". ") + ".",
    partial,
    rows_not_checked: rowsNotChecked,
    // Each step names the files it changes and, where a failure can leave one edited, how to put it back; a step
    // crossing a major or held back by the project's release-age gate says so on the step.
    run_order: sequence.run_order.map((s) => {
      const hold = ageHolds.steps.get(s.n);
      // In a plan of many projects the same move stands once per project: what to read before it is said at the first (project-list.ts).
      const firstSaid = wideRows > 0 && s.review !== undefined ? (reviewSaid.get(s.review) ?? null) : null;
      if (s.review !== undefined && firstSaid === null) reviewSaid.set(s.review, s.n);
      return {
        n: s.n,
        dir: s.dir,
        run: s.run,
        ...(s.crosses_major ? { crosses_major: s.crosses_major, review: firstSaid === null ? s.review : `The same move as step ${firstSaid}: read its review before running this step.` } : {}),
        ...(hold ? { release_age: hold } : {}),
        ...protocolOf(root, s.dir, s.run),
        fixes: s.fixes,
      };
    }),
    run_order_note: [sequence.run_order_note, staleUvLocks.length > 0 ? staleLocksNote(staleUvLocks) : null, rustVersionRunOrderNote(limited, sequence.run_order), toolchainPinNote(sequence.run_order, root), unknownYarnNote(sequence.run_order, root)]
      .filter((s): s is string => Boolean(s))
      .join(" "),
    after_run: AFTER_RUN,
    generatedAt: new Date().toISOString(),
    projectPath: liveIntel.getProjectRoot() ?? vulnResult?.projectPath ?? process.cwd(),
    totalDeps: deps.length,
    quickWins,
    breakingChanges,
    waitingOnUpstream,
    fixPathNotDetermined,
    lockfileRefreshes,
    parentUpgradeSteps,
    vulnerabilityDataAvailable,
    ...(coverage ? { vulnerabilityCoverage: coverage } : {}),
    provenance: { mode: "lockfile_engine", note: PROVENANCE_NOTE },
    ...withPlatformFilter(platformFilterReport((liveIntel.getResolutionProvenance()?.sources ?? []).map((s) => s.path), (f) => relativeDir(f, root))),
    recommendations: limited,
  }, yanked, root, new Set(yankedCargo.map((y) => `crates.io:${y.package}`)));
  // Every unsafe directory the answer can name in prose (a reason, a note, a lockfile problem) is
  // named escaped; command fields are left alone (none is named in such a directory).
  const proseDirs = new Set(unsafeDirs);
  const addDir = (dir: string) => {
    const rel = relativeDir(dir, root);
    if (!isShellSafeDir(rel)) proseDirs.add(rel);
  };
  for (const d of auditAtStart) for (const s of d.sourceDirs ?? []) addDir(s);
  for (const v of vulnResult?.vulnerabilities ?? []) for (const s of [...(v.sourceDirs ?? []), ...(v.platformInactiveDirs ?? [])]) addDir(s);
  for (const r of drift) addDir(r.dir);
  for (const p of problemsAtStart) addDir(path.dirname(p.file));
  for (const s of [...(discoveryAtStart?.skipped ?? []), ...(discoveryAtStart?.unlockedManifests ?? []), ...(discoveryAtStart?.notCovered ?? [])]) addDir(path.posix.dirname(s.path.replace(/\\/g, "/")));
  for (const d of liveUnsafeDirs(liveIntel, root)) proseDirs.add(d);
  return escapeUnsafeDirs(answer, proseDirs);
}

/** A summary sentence that marks the answer incomplete. */
const INCOMPLETE = /^(?:NOT CHECKED|STALE)\b/;

/** The first sentence of a plan whose vulnerability data is not complete, when no other part already says why. */
function notCheckedLead(lockfileRead: boolean, nothingReadable: boolean, why: { osvMissing: boolean; lockfilesNotRead: number; manifestsUnlocked: number }): string {
  if (!lockfileRead) {
    return "NOT CHECKED: no lockfile was read, so no installed version is known and none was checked for advisories (a declared range is not an install); generate the lockfile, then plan again";
  }
  if (nothingReadable) return "NOT CHECKED: nothing found here could be read as a dependency this server checks (the notes below say why)";
  // Say why, and whether calling again can change it (fix round a1201, R3B: lit's plan opened with the bare
  // sentence over 30 test-fixture manifests without a lockfile, which no second call reads).
  const causes: string[] = [];
  const m = why.manifestsUnlocked;
  if (m > 0) causes.push(`${m} manifest${m === 1 ? " has" : "s have"} no lockfile, so what ${m === 1 ? "it declares" : "they declare"} was never resolved to installed versions or checked`);
  const l = why.lockfilesNotRead;
  if (l > 0) causes.push(`${l} lockfile${l === 1 ? " was" : "s were"} not read in full`);
  const fixed = causes.length > 0 ? `${causes.join(", and ")} (the notes below name them); calling upgrade_planner again will not change that` : "";
  if (!why.osvMissing && fixed) return `NOT CHECKED: this plan's vulnerability data is not complete: ${fixed}. The rows and run_order cover the lockfiles that were read`;
  const osv = "some OSV.dev answers are missing (calling upgrade_planner again can complete them)";
  return fixed ? `NOT CHECKED: this plan's vulnerability data is not complete: ${osv}; and ${fixed}` : `NOT CHECKED: this plan's vulnerability data is not complete: ${osv}, so a missing row or a low risk is not a clean result`;
}

/** A Cargo `cfg(...)` whose string values are plain tokens: `cfg(target_os = "linux")`, `cfg(all(unix, target_arch = "x86_64"))`. */
const PLAIN_CFG = /^cfg\((?:[A-Za-z0-9_(), =]|"[A-Za-z0-9_.-]{0,64}")*\)$/;

/** Where a copy this host does not build IS built, in words: its declared target spec, or any target but this host's. */
function builtFor(entries: VulnerabilityEntry[]): string[] {
  const specs = [...new Set(entries.filter((e) => !e.platformActive).map((e) => e.target).filter((t): t is string => Boolean(t)))];
  const words = specs.map((spec) => {
    const triple = /^not built for (\S+)$/.exec(spec)?.[1];
    if (triple) return /^[A-Za-z0-9_.-]{1,128}$/.test(triple) ? `a target other than ${triple}` : "a target other than this host's";
    // A target header comes from the repository's Cargo.toml: quoted only as a plain cfg (its string
    // values plain tokens), never `cfg(target_os = "$(...)")` (audit 2026-11-25 B, hostile cargo-target).
    return isShellSafeCargoTarget(spec) || (spec.length <= 256 && PLAIN_CFG.test(spec)) ? spec : "a target whose cfg is not quoted here (it holds text that is not a plain cfg value; read it in Cargo.toml)";
  });
  return words.length > 0 ? [...new Set(words)] : ["another target"];
}

/**
 * The reason that carries a not-built-here row's fix: what to do where the copy is built, with the
 * commands the row holds. The row keeps its own action and count; nothing here is this host's step.
 */
function labelOtherTargets(rows: UpgradeRecommendation[]): void {
  for (const r of rows) {
    if (r.action !== "not_built_on_this_host" || !r.appliesWhenBuiltFor) continue;
    const pending = r.reasons.indexOf(TRANSITIVE_PENDING);
    if (pending >= 0) r.reasons[pending] = "Transitive dependency — not declared in your manifest";
    const named = [...(r.upgradeCommands ?? []), ...(r.refreshCommands ?? [])].map((c) => "`" + c.command + "` in " + c.dir);
    const edits = (r.upgradeInstructions ?? []).map((i) => i.instruction);
    const run = named.length + edits.length > 0 ? ` (${[...named, ...edits].join("; ")})` : "";
    const copy = `${r.package} ${r.currentVersion ?? ""}`.trimEnd();
    const how = !r.targetVersion
      ? "no release is named for it (the reasons above say why)"
      : r.whenBuilt === "upgrade_direct"
        ? `upgrade ${copy} to ${r.targetVersion}${run}`
        : r.whenBuilt === "lockfile_refresh"
          ? `a lockfile refresh moves ${copy} to ${r.targetVersion}${run}`
          : r.whenBuilt === "upgrade_parent"
            ? `upgrade the parent that pins ${copy} (the reasons above and parentUpgrades name the release)`
            : r.whenBuilt === "upgrade_parent_unverified"
              ? `a parent of ${copy} has to move, and no release of it was verified (parentUpgrades says what to check)`
              : r.whenBuilt === "override_or_replace"
                ? `force ${copy} to ${r.targetVersion} with an override, or replace the parent that pins it (the reasons above say how)`
                : r.whenBuilt === "waiting_on_upstream"
                  ? `${copy} waits on a parent release (the reasons above say which)`
                  : `${r.targetVersion} is the release to move ${copy} to; how it is reached there was NOT DETERMINED in this call (the registry or the lockfile could not be read, or time ran out): ask again`;
    r.reasons.push(`Applies when you build for ${r.appliesWhenBuiltFor.join(", ")}: this host does not compile ${r.package}, so this is not one of its steps; where that target is built or deployed, ${how}`);
  }
}

/** What a transitive row says in place of its pending reason once its fix path is known to be undetermined. */
const NOT_DETERMINED_REASON =
  "Transitive dependency — not declared in your manifest. How it is fixed (a lockfile refresh, a parent upgrade or an override) was NOT DETERMINED in this call";
const NOT_DETERMINED_WHY =
  ": the registry or the lockfile could not be read, live lookups are off, or the time budget ran out. Unread is not blocked: call upgrade_planner again (answers are cached); never bump it directly";

/**
 * "Waiting on upstream" says the paths to the fix were read and a parent the project cannot move
 * blocks them. A transitive row still carrying its pending reason was never decided (nothing
 * could be read, or only part), and one that arrives through a private parent was never looked
 * up: both are `not_determined`.
 */
function markUndetermined(rows: UpgradeRecommendation[]): void {
  for (const r of rows) {
    if (r.scope !== "transitive" || r.action !== "waiting_on_upstream") continue;
    const at = r.reasons.indexOf(TRANSITIVE_PENDING);
    if (at < 0 && !r.privateParents) continue;
    r.action = "not_determined";
    // The lookups that did run say what they read (FIX_PATH_UNDETERMINED); otherwise the general causes.
    const said = r.privateParents !== undefined || r.reasons.some((x) => x.startsWith(FIX_PATH_UNDETERMINED));
    if (at >= 0) r.reasons[at] = `${NOT_DETERMINED_REASON}${said ? "" : NOT_DETERMINED_WHY}`;
  }
}

/**
 * "Planned over N vulnerable packages (M installed copies) in the full tree of T installed
 * (K dev-only copies left out)": the same population, counted the same way, as
 * dependency_health's vulnerableCount and vulnerability_scan's total_vulnerable_packages.
 */
function populationNote(
  vulns: VulnerabilityEntry[],
  tree: Array<{ name: string; ecosystem: string; version: string | null; isDev: boolean; devScopeKnown?: boolean }>,
  includeDev: boolean,
  named: (name: string, ecosystem: string) => boolean,
): string {
  const active = vulns.filter((v) => isActionableVulnerability(v) && (includeDev || !isDevOnlyCopy(v)) && named(v.package, v.ecosystem));
  const packages = new Set(active.map((v) => `${v.ecosystem}\0${v.package}`)).size;
  const copies = new Set(active.map((v) => `${v.ecosystem}\0${v.package}\0${v.currentVersion}`)).size;
  const versioned = tree.filter((d) => d.version !== null);
  const devOnly = versioned.filter((d) => isDevOnlyCopy(d)).length;
  const total = includeDev ? versioned.length : versioned.length - devOnly;
  const dev = devOnly > 0 ? (includeDev ? "; dev-only copies included" : `; ${devOnly.toLocaleString("en-US")} dev-only cop${devOnly === 1 ? "y" : "ies"} left out`) : "";
  return `Planned over ${packages} vulnerable package${packages !== 1 ? "s" : ""} (${copies} installed cop${copies !== 1 ? "ies" : "y"}) in the full tree of ${total.toLocaleString("en-US")} installed${dev ? ` (${dev.slice(2)})` : ""}`;
}

/**
 * Platform activity is per lockfile (dependency-set.ts): the directories that lock this copy
 * without building it on this host, so the row's commands are read as being for the others.
 */
function notBuiltIn(entries: VulnerabilityEntry[], root: string): string | null {
  const unbuilt = new Set(entries.flatMap((e) => e.platformInactiveDirs ?? []));
  if (unbuilt.size === 0) return null;
  const dirs = [...unbuilt].map((d) => relativeDir(d, root)).sort();
  const built = builtDirs(entries).map((d) => relativeDir(d, root)).sort();
  return `Built on this host in ${dirsLabel(built, (d) => d)} only: ${dirsLabel(dirs, (d) => d)} lock${dirs.length === 1 ? "s" : ""} the same version without building it here, so this step is not about ${dirs.length === 1 ? "it" : "them"}`;
}

/** "N known vulnerabilities (ids)", one per alias group. */
function vulnerabilitiesReason(groups: ReturnType<typeof groupAdvisories>): string {
  const n = groups.length;
  return `${n} known vulnerabilit${n !== 1 ? "ies" : "y"} (${groups.map((g) => g.best.vulnId).join(", ")})`;
}

/** Before the fix path is checked; verifyFixPaths rewrites it once the target is known (M2). */
function noFixReason(n: number): string {
  return `${n} of them ${n === 1 ? "has" : "have"} no published fix`;
}

/**
 * Rows with a step whose target is still affected by every advisory on the installed copy: no step
 * is given for them (their commands go) and the reason says why; a row whose target's advisories
 * could not be read keeps its step.
 */
/** The rows markTargetsThatFixNothing asks about: a step that moves the copy to a target, on a copy with advisories. */
function rowsToConfirm(rows: UpgradeRecommendation[], vulnsOf: (r: UpgradeRecommendation) => VulnerabilityEntry[]): UpgradeRecommendation[] {
  const stepped = (r: UpgradeRecommendation) =>
    Boolean(r.upgradeCommands?.length || r.refreshCommands?.length || r.parentUpgrades?.some((u) => u.refreshCommands?.length || u.levers.some((l) => l.commands?.length)));
  return rows.filter((r) => r.targetVersion && r.targetVersion !== r.currentVersion && vulnsOf(r).length > 0 && stepped(r));
}

/** The targets of those rows, as the dependencies OSV.dev is asked about. */
function targetsToConfirm(rows: UpgradeRecommendation[], vulnsOf: (r: UpgradeRecommendation) => VulnerabilityEntry[]): ResolvedDependency[] {
  return rowsToConfirm(rows, vulnsOf).map((r) => ({ name: r.package, version: r.targetVersion, ecosystem: r.ecosystem as ResolvedDependency["ecosystem"], isDev: false, isDirect: false, devScopeKnown: true, target: null, platformActive: true, sourceDirs: [] }));
}

/** Returns true when OSV.dev's answer did not arrive within `budgetMs` (the rows asked then have no step). */
export async function markTargetsThatFixNothing(
  rows: UpgradeRecommendation[],
  vulnsOf: (r: UpgradeRecommendation) => VulnerabilityEntry[],
  query: (deps: ResolvedDependency[]) => Promise<VulnerabilityScanResult>,
  budgetMs: number,
): Promise<boolean> {
  const asked = rowsToConfirm(rows, vulnsOf);
  if (asked.length === 0) return false;
  const deps = targetsToConfirm(asked, vulnsOf);
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve(null);
    }, Math.max(0, budgetMs));
    timer.unref?.();
  });
  const answer = await Promise.race([query(deps).catch(() => null), late]);
  clearTimeout(timer);
  const unanswered = new Set(answer?.uncheckedDependencies ?? []);
  // Three outcomes, never two: a target OSV.dev did not answer for in this call has no step (not established).
  const notEstablished = (r: UpgradeRecommendation, why: string) => {
    const text = `${NOT_A_FIX_START.replace("it is NOT a fix, ", "")}whether ${r.package} ${r.targetVersion} clears any advisory on ${r.package} ${r.currentVersion ?? ""}`.trimEnd() + ` could not be checked in this call (${why}), so no step is given and it is not counted as fixed; call upgrade_planner again`;
    if (!r.reasons.includes(text)) r.reasons.push(text);
    dropSteps(r);
  };
  for (const r of asked) {
    const key = `${r.ecosystem}\0${r.package}\0${r.targetVersion}`;
    if (!answer) {
      notEstablished(r, "OSV.dev did not answer in time");
      continue;
    }
    if (unanswered.has(key)) {
      notEstablished(r, `OSV.dev gave no answer for ${r.package} ${r.targetVersion}`);
      continue;
    }
    const atTarget = answer.vulnerabilities.filter((v) => v.ecosystem === r.ecosystem && v.package === r.package && v.currentVersion === r.targetVersion);
    const named = new Set(atTarget.flatMap((v) => [v.vulnId, ...v.aliases]));
    const own = vulnsOf(r);
    if (own.length === 0 || !own.every((v) => named.has(v.vulnId) || v.aliases.some((a) => named.has(a)))) continue;
    const ids = [...new Set(own.map((v) => v.vulnId))];
    const text = `${NOT_A_FIX_START}since ${r.package} ${r.targetVersion} is still affected by ${ids.join(", ")}, every advisory on ${r.package} ${r.currentVersion ?? ""}`.trimEnd() + ": no step is given for it and it is not counted as fixed";
    if (!r.reasons.includes(text)) r.reasons.push(text);
    dropSteps(r);
  }
  return answer === null && timedOut;
}

/** Takes every command off a row (its words stay). */
function dropSteps(r: UpgradeRecommendation): void {
  delete r.upgradeCommands;
  delete r.refreshCommands;
  for (const u of r.parentUpgrades ?? []) {
    delete u.refreshCommands;
    for (const l of u.levers) delete l.commands;
  }
}

/** How the reason unpinnedInMergedUvLock writes starts. */
const UNPINNED_UV_START = "uv: no version is pinned for ";

/**
 * A PyPI row whose step is a plain `uv lock --upgrade-package <name>` (no version) that run_order
 * merges into one `uv lock` with other upgrades: the version it lands on is the joint resolution's,
 * which can stop below what a refresh on its own reaches (crewAI 0.86.0: cryptography landed on
 * 45.0.7, the row's own refresh said 50.0.2). The row's words say so instead of naming an outcome
 * the step cannot promise; the command is not changed.
 */
export function unpinnedInMergedUvLock(rows: UpgradeRecommendation[], runOrder: RunOrderStep[]): void {
  const merged = runOrder.filter((s) => s.run.startsWith("uv lock ") && (s.run.match(/--upgrade-package /g) ?? []).length > 1);
  if (merged.length === 0) return;
  for (const r of rows) {
    if (r.ecosystem !== "PyPI") continue;
    const plain = `uv lock --upgrade-package ${r.package}`;
    const step = merged.find((s) => s.fixes.includes(`PyPI:${r.package}`) && r.commands.some((c) => c.dir === s.dir && c.run === plain));
    if (!step) continue;
    const others = (step.run.match(/--upgrade-package /g) ?? []).length - 1;
    const said = `${UNPINNED_UV_START}${r.package} in run_order's step ${step.n}: it runs in one \`uv lock\` with ${others} other upgrade${others === 1 ? "" : "s"}, where the resolver decides the version it lands on and can stop below what a refresh on its own reaches (another package's pin can cap it); vulnerability_scan after the run says where it landed, and upgrade_planner plans again from there`;
    r.reasons = r.reasons.map((x) =>
      x.replace(/ \(a refresh resolves it to ([^)]{1,300})\)/g, " (on its own, a refresh resolves it to $1; in run_order the resolver decides, see below)").replace(/ \(a fresh resolve picks ([^)]{1,300})\)/g, " (on its own, a fresh resolve picks $1; in run_order the resolver decides, see below)"),
    );
    if (!r.reasons.includes(said)) r.reasons.push(said);
  }
}
