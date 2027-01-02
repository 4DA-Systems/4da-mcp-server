// SPDX-License-Identifier: Apache-2.0
/**
 * Fix-path verification for upgrade_planner steps (see live/fix-paths.ts):
 * the target must clear EVERY known advisory of the package, and a
 * transitive step is "waiting on upstream" only when a parent's declared
 * requirement actually excludes every clean version AND nothing about the
 * parent's releases could be read.
 *
 * When a parent blocks the refresh and has a newer release, the step names
 * the move (readiness audit H1, 2026-10-16; the 4DA app's
 * `evidence/upgrade_parent.rs::parent_move`): the smallest parent release
 * whose own declared requirement admits a clean version, read from the
 * registry, and that is itself clear of the parent's own advisories; then
 * the dependency the project DECLARES that moves it, the parent itself or
 * every declared dependency it arrives through (readiness review
 * 2026-10-17). A parent the walk cannot tie to a declaration names no lever
 * and no command: `npm install <transitive>@v` would add it as a direct
 * dependency. When the new requirement still admits the installed copy, an
 * install keeps that copy (npm 10.9.2, checked 2026-10-17: express 4.21.2 ->
 * 4.22.0 kept path-to-regexp 0.1.12 under `~0.1.12`), so the step names the
 * refresh that follows.
 *
 * Runs on the steps the plan returns, within a time budget, each on a draft
 * of its step: a lookup that runs out of time never writes to the step
 * afterwards. A step whose lookups fail or run out of time keeps its
 * unverified answer and says so in `fixPathChecked`.
 */

import { isOfflineMode } from "../env-flags.js";
import * as path from "node:path";
import type { LiveIntelligence } from "../live/index.js";
import {
  aboveListedText,
  cleanFixTarget,
  deadLineText,
  directFix,
  goReplaceFix,
  lineLabel,
  heldNote,
  manualRefreshSteps,
  overrideReaches,
  pnpmKeptBy,
  pnpmOverrideNote,
  plannedRefreshCommandFor,
  refreshVerdict,
  REGISTRY_UNREAD_NOTE,
  targetNote,
  targetUnclean,
  targetCheckedAll,
  introducesText,
  malwareText,
  unreadableText,
  withheldText,
  type FixPathSources,
  type FixTargetResult,
  type PackageReleaseFacts,
  type RefreshVerdict,
  type RequirementHistory,
} from "../live/fix-paths.js";
import { isRequirementEcosystem, requirementSources } from "../live/release-requirements.js";
import { requiresNote, selectedGoModules, withRequiredTargets } from "../live/required-targets.js";
import { lockfileParentIndex, prepareLockfileParents, readLockfileParents, type LockfileFormat, type ParentEdge } from "../live/lockfile-parents.js";
import { advisoryAffects, cleanReleases, isPrereleaseVersion, remainsText, type AdvisoryRanges } from "../live/osv-ranges.js";
import { projectOverride } from "../live/overrides.js";
import { registryQuote } from "../untrusted-text.js";
import { pypiCompiledInstruction, pypiPinnedTogether } from "../live/pypi-advice.js";
import { PYPI_NO_COMMAND, pypiNoCommandReason } from "../live/pypi-direct.js";
import { requirementAdmits, type RequirementDialect } from "../live/refresh-rule.js";
import { compareVersions } from "../live/version-compare.js";
import { computeSemverDistance } from "../live/semver-utils.js";
import type { OsvEcosystem } from "../live/types.js";
import { withHeldTargets } from "../live/held-targets.js";
import { confirmTargets, listConfirmed } from "../live/batch-confirm.js";
import { heldAdvisories, heldText, heldVerb, HELD_CANDIDATES, type AdvisoryQuery, type HeldCheck, type HeldDependency } from "../live/held-dependencies.js";
import { carryProjectsLeftOut, firstProjects, leaveMembersOut, leaveProjectsOut, listedMembers, MAX_PROJECTS_NAMED } from "./project-list.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { withinCallBudget } from "../call-budget.js";
import { aimAtDeclaringMembers } from "./declaring-members.js";
import { pygoRefreshOrUpstream } from "./upgrade-planner-pygo.js";
import { pythonParentMove } from "./upgrade-planner-pyparent.js";
import { isShellSafeName, isShellSafeVersion } from "../live/shell-safe.js";
import { yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { withCargoFeatures } from "./upgrade-planner-cargo-features.js";
import { withLeverHolds } from "./upgrade-planner-lever-holds.js";
import { withInstalledReleases } from "./upgrade-planner-installs.js";
import { withSharedCopies } from "./upgrade-planner-shared-copy.js";
import { yieldIfDue } from "../live/yield-point.js";
import { projectPythons } from "./dependency-check-python.js";
import { carryOverrideCommands, recordOverrideCommands } from "./upgrade-plan-overrides.js";
import { readTargetPeers } from "./upgrade-plan-peers.js";
import { withLockstepFamilies } from "./upgrade-planner-lockstep.js";
import { withMemberMismatches } from "./upgrade-planner-members.js";
import { projectExists, projectReadFileSync } from "../project-fs.js";
import { pushTo } from "../live/push-to.js";

/** One dependency the project declares that moves a blocking parent. */
export interface ParentLever {
  name: string;
  version: string;
  /** The release of it that brings the fix in; null when it could not be worked out (the reason says what to check). */
  to: string | null;
  /** True when `to` crosses a major version (a 0.x minor counts). */
  breaking: boolean;
  /**
   * The command that moves it to `to`, per declaring project directory (the declared operator kept).
   * `installs`: the release a range command installs when it is not `to`, checked as `to` was
   * (upgrade-planner-installs.ts).
   */
  commands?: Array<{ dir: string; command: string; refresh?: true; installs?: string }>;
  /** A manifest edit, where no single verified command makes it (a workspace-inherited crate, a requirements pin). */
  instructions?: Array<{ dir: string; instruction: string }>;
  /** Set only when `to` was lifted above it (one release per dependency): the lever's OWN smallest release that brings the fix in. */
  smallest?: string;
  /** Through a transitive parent: the parent's smallest release that admits a clean copy, which the lever must bring in at least. */
  floor?: string;
  /** Through a transitive parent: the parent release `to` brings in. */
  brings?: string;
  /**
   * Set when this lever names no release although the parent's release is known (the app's
   * per-lever ParentStanding, pr-011): it is flagged malicious, every release that would bring the
   * fix in brings in an advisory it lacks, none does, or it is already at its latest release.
   */
  outcome?: "malicious" | StuckOutcome;
  /**
   * Set instead of `commands` when another parent's lever on this step already carries the same
   * commands (upgrade-planner-dedupe.ts): the parent whose lever does. Run them once.
   */
  sameCommandsAs?: string;
}

/**
 * One blocking parent that can move: the release of it that admits a clean
 * version of the package, and the declared dependencies that move it.
 */
export interface ParentUpgrade {
  /** The installed parent whose requirement excludes every clean version. */
  parent: string;
  from: string;
  /** The smallest release of `parent` clear of its own advisories whose requirement admits a clean version (raised to the one release its lever names); null when its requirements could not be read, or when it leaves the tree (`goesAway`). */
  to: string | null;
  /** True when `to` crosses a major version of `parent` (mongodb 2.2.36 -> 3.1.3). */
  breaking: boolean;
  /** `to`'s requirement on the package; null when `to` no longer depends on it. Absent when `to` is null. */
  requirement?: string | null;
  /** True when `to` declares the package only as a peer dependency (npm 7+ installs it). */
  peer?: boolean;
  /** The version `to`'s requirement resolves the package to (its newest match), when the registry's version list was read. */
  resolvesTo?: string | null;
  /** When `to` is null: the parent's newest release, which may or may not admit a clean version. */
  latest?: string;
  /** Set only when `to` was lifted above it (one release per dependency): the parent's own smallest release that admits a clean copy. */
  smallest?: string;
  /**
   * The parent will not move (no release admits a clean version, or it is already its newest), but
   * every declared dependency it arrives through has a release that no longer brings it in: the
   * levers name those releases, and the vulnerable copy goes away from that path with them (`to`
   * is then null, as the parent leaves the tree).
   */
  goesAway?: boolean;
  /**
   * What the project declares and bumps: the parent itself when a manifest declares it, else
   * every declared dependency it arrives through (at most three; `moreLevers` counts the
   * rest). Empty when none could be tied to a declaration: then `leverUnknown` says why and
   * no command is named.
   */
  levers: ParentLever[];
  moreLevers?: number;
  leverUnknown?: string;
  /**
   * Set when the project declares `parent` itself and other installed packages hold the same copy
   * with a requirement that excludes `to`: they keep the old parent, and the vulnerable copy with
   * it. `total` counts every holder (the project's declaration is one); `named` those the levers'
   * releases move. The step is a fix only when the two are equal.
   */
  paths?: { total: number; named: number };
  /**
   * The refresh to run after the lever's install: the new requirement still admits the
   * installed copy, which an install keeps (npm 10.9.2), so the install alone does not fix it.
   * With `refreshOnly`: the whole move, first the parent's own refresh.
   */
  refreshCommands?: Array<{ dir: string; command: string }>;
  /**
   * True when every installed parent of `parent` already admits `to` (parentRefresh): nothing the
   * project declares is upgraded, `levers` is empty, and `refreshCommands` is the fix.
   */
  refreshOnly?: true;
}

/** The planner fields this step reads and rewrites. */
export interface FixPathStep {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  targetVersion: string | null;
  latestVersion?: string | null;
  upgradeType: "patch" | "minor" | "major" | "unknown";
  reasons: string[];
  breaking: boolean;
  scope: "direct" | "transitive";
  action: string;
  /** How the target was checked: against every advisory of the package, or only the installed version's. */
  fixPathChecked?: "all_advisories" | "installed_advisories_only";
  /** lockfile_refresh: the command per lockfile directory. */
  refreshCommands?: Array<{ dir: string; command: string }>;
  /** lockfile_refresh: true when not every parent's requirement could be read and the verdict comes from semver compatibility. */
  refreshInferred?: boolean;
  /**
   * lockfile_refresh of the copies of this version installed on their own: the copies other
   * packages ship bundled, which the refresh does not move, each waiting on its owner's release.
   */
  bundledCopies?: Array<{ owner: string; ownerVersion: string | null; action: "waiting_on_upstream" }>;
  /** The advisories that still affect targetVersion and every newer release (no release fixes them): the copy stays listed after the step. */
  remainsAffectedBy?: string[];
  /** upgrade_direct: the command that moves the declared dependency to targetVersion, per declaring project directory (`installs`: ParentLever.commands). */
  upgradeCommands?: Array<{ dir: string; command: string; refresh?: true; installs?: string }>;
  /** upgrade_direct: a manifest edit where no single verified command makes it. */
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  /** upgrade_parent / override_or_replace: the releases of the blocking parents that admit a clean version. */
  parentUpgrades?: ParentUpgrade[];
  /**
   * Releases the registry withdrew (yanked, deprecated) that the target steps over; with no
   * target, the only releases that fixed it (FX-H5). The reasons say which and why.
   */
  withheld?: string[];
  isDev?: boolean;
  /**
   * On a `not_built_on_this_host` step: the action that fixes the copy where it is built
   * (upgrade_direct, lockfile_refresh, upgrade_parent, ...), whose commands the step carries;
   * "not_determined" when that could not be read.
   */
  whenBuilt?: string;
}

export interface FixPathInput {
  step: FixPathStep;
  /** Per-advisory fixes on the installed line (each advisory's own fixedVersion). */
  fixes: string[];
  /** Manifest directories that pin this copy (the scan's sourceDirs). */
  sourceDirs: string[];
  /** Advisories (one per alias group) that name no fixed version: `id` to print, `ids` every id of the group (M2). */
  unfixed?: Array<{ id: string; ids: string[] }>;
  /** Every advisory id the scan named for this copy: the package's advisory list must hold each (fix-paths.ts listCovers). */
  ids?: string[];
}

type Intel = Pick<LiveIntelligence, "getFixPathSources" | "lockfileFor" | "getProjectRoot" | "getResolvedDeps"> &
  Partial<Pick<LiveIntelligence, "queryAdvisories" | "getReleaseSources" | "getAuditDeps" | "getPythonProjects">>;

/** Time a parent's or lever's advisory list may spend being confirmed by the batch query (batch-confirm.ts). */
const LIST_CONFIRM_MS = 5_000;
/** Time one npm step may spend judging what its target holds at a fixed version (audit 6.2.5 D-4). */
const HELD_BUDGET_MS = 5_000;
/** Time the plan's range commands may spend having the release each installs checked. */
const INSTALLS_BUDGET_MS = 8_000;

/**
 * Total time the plan spends verifying fix paths before answering with what it has; less when the
 * tool call's own budget has less left (call-budget.ts), so the plan answers inside it.
 */
const FIX_PATH_BUDGET_MS = 25_000;
/** Time the direct targets may spend on their own advisories when one is raised for a transitive. */
const RECONCILE_BUDGET_MS = 5_000;
/**
 * What the plan still does after the last of these stages, kept back from each of them (it was 500 ms): the
 * synchronous passes over the rows, run_order's builds, the checks of its major steps and the answer. Measured
 * 2026-12-21 (P4, D3): 0.12 to 0.31 s on uptime-kuma and formik on a quiet machine, up to 0.7 s on a loaded one,
 * where 500 ms left formik and uptime-kuma calls past the call's 20 s ("did not finish ... verified nothing").
 */
export const PLAN_TAIL_RESERVE_MS = 1_500;

/** What a fix-path stage may spend of `ms`: the call's time left, less PLAN_TAIL_RESERVE_MS kept for the plan's tail. */
export const tailBudget = (ms: number): number => withinCallBudget(ms, PLAN_TAIL_RESERVE_MS);
const CONCURRENCY = 12;
/** Blocking parents whose releases are looked up, per step. */
const MAX_PARENTS = 5;
/** Lockfile entries visited when looking for the declared dependencies a parent arrives through. */
const MAX_THROUGH_NODES = 40;
/** Declared dependencies named per parent ("and N more" past it). */
const MAX_LEVERS = 3;

const TRANSITIVE_REASON = /^Transitive dependency — /;
const NO_FIX_REASON = /^\d+ of them (?:has|have) no published fix$/;

/**
 * For a lever with a named release: whether another release of it also brings the fix in (with
 * the requirement it then has on the package, for a parent that is its own lever), so that one
 * bump can serve both its own row and this one (reconcileDirectTargets). Null when it does not.
 */
const LEVER_ADMITS = new WeakMap<ParentLever, (version: string) => { requirement?: string | null; resolvesTo?: string | null } | null>();

/** `held`: checked, but the target holds an affected dependency or that could not be judged (D-4): not a clean fix. */
type Outcome = "verified" | "unverified" | "held" | "failed";

/** Verify and rewrite the steps in place. Returns how many could not be verified (offline, failure, budget). */
export async function verifyFixPaths(inputs: FixPathInput[], liveIntel: Intel, budgetMs = withinCallBudget(FIX_PATH_BUDGET_MS, RECONCILE_BUDGET_MS / 2)): Promise<number> {
  const sources = liveIntel.getFixPathSources();
  // A step with no per-advisory fix ("no_fix_available") is still looked up: its advisories
  // may give only a last_affected bound with a clean release above it (A6).
  // Runtime steps first (stable: plan order within each): with dev-only rows in the plan
  // (audit H4), NodeGoat's 104 dev rows ran express's own steps past the budget.
  // A copy many projects hold is worked out for the first ten of them (project-list.ts).
  const projectRoot = liveIntel.getProjectRoot() ?? process.cwd();
  for (const i of inputs) {
    const first = firstProjects(i.sourceDirs, projectRoot);
    if (first.more === 0) continue;
    i.sourceDirs = first.dirs;
    leaveProjectsOut(i.step, first.more);
  }
  const todo = inputs
    .filter((i) => (i.fixes.length > 0 || i.step.action === "no_fix_available") && i.step.currentVersion)
    // Then code this host does not build: its targets are checked last, when the budget allows.
    .sort((a, b) => Number(a.step.action === "not_built_on_this_host") - Number(b.step.action === "not_built_on_this_host") || Number(a.step.isDev === true) - Number(b.step.isDev === true));
  if (!sources) {
    for (const i of todo) i.step.fixPathChecked = "installed_advisories_only";
    return todo.length;
  }
  const deadline = Date.now() + budgetMs;
  // One held-dependency lookup per row, through the scanner's cache and rate limit. Batching the rows
  // in flight into one query was tried (6.2.6 delta audit F4) and reverted: one failed or slow batch
  // then marked every row in it NOT CHECKED (second review N1, N2).
  const heldQuery = liveIntel.queryAdvisories ? liveIntel.queryAdvisories.bind(liveIntel) : null;
  let unverified = 0;
  let next = 0;
  const leftOver: FixPathInput[] = [];
  const worker = async () => {
    while (next < todo.length) {
      await yieldIfDue();
      if (next >= todo.length) break;
      const input = todo[next++];
      const remaining = deadline - Date.now();
      if (remaining <= 0) leftOver.push(input);
      // On a draft: when the budget runs out first, the lookups still in flight write to the
      // draft, never to the step (readiness review 2026-10-17, finding 9).
      const draft = structuredClone(input.step);
      const outcome: Outcome = remaining > 0 ? await withTimeout(verifyOne({ ...input, step: draft }, sources, liveIntel, heldQuery), remaining, "failed") : "failed";
      if (outcome !== "failed") commit(input.step, draft);
      if (outcome !== "verified") input.step.fixPathChecked = "installed_advisories_only";
      // A held-unclean target was checked: it is not one OSV or the registry did not answer for (delta audit F5).
      if (outcome !== "verified" && outcome !== "held") unverified++;
    }
  };
  await Promise.all(Array.from({ length: Math.min(CONCURRENCY, todo.length) }, worker));
  warmInBackground(leftOver, sources, liveIntel, heldQuery);
  return unverified;
}

/** Rows being worked out after their call returned, by step identity: one background pass each. */
const WARMING = new Set<string>();
/** A background pass stops starting rows after this long. */
const WARM_BUDGET_MS = 60_000;
const WARM_CONCURRENCY = 4;
let warmEnabled = true;

/** Tests turn the background pass off where they count requests per call (on by default). */
export function setFixPathWarming(enabled: boolean): void {
  warmEnabled = enabled;
}

/**
 * Rows the call's budget left unstarted are worked out after it returns, on a draft that is thrown
 * away: their lookups land in the cache, and the same scan made again answers from it. Without
 * this a second scan of an unchanged project still asked 18 requests (8.7 s) and a third 4 more
 * (js-nest-npm3, pre-publish round 7): every row past the deadline was started only by the next
 * call, which again ran out of time. The same lookups the call would have made, through the same
 * cache, rate limit and private-name guard; nothing else is sent.
 */
function warmInBackground(rows: FixPathInput[], sources: FixPathSources, liveIntel: Intel, heldQuery: AdvisoryQuery | null): void {
  if (!warmEnabled || rows.length === 0) return;
  const keyOf = (i: FixPathInput) => `${i.step.ecosystem}\0${i.step.package}\0${i.step.currentVersion}`;
  const mine = rows.filter((i) => !WARMING.has(keyOf(i)));
  if (mine.length === 0) return;
  for (const i of mine) WARMING.add(keyOf(i));
  const stopAt = Date.now() + WARM_BUDGET_MS;
  let next = 0;
  const worker = async () => {
    while (next < mine.length && Date.now() < stopAt) {
      await yieldIfDue();
      const input = mine[next++];
      if (!input) break;
      try {
        await withTimeout(verifyOne({ ...input, step: structuredClone(input.step) }, sources, liveIntel, heldQuery), Math.max(0, stopAt - Date.now()), "failed" as Outcome);
      } catch {
        // a background pass never surfaces anything
      } finally {
        WARMING.delete(keyOf(input));
      }
    }
  };
  void Promise.all(Array.from({ length: Math.min(WARM_CONCURRENCY, mine.length) }, worker)).finally(() => {
    for (const i of mine) WARMING.delete(keyOf(i));
  });
}

/** Make `step` equal to `draft`, keeping the object (the planner keys its inputs by it). */
function commit(step: FixPathStep, draft: FixPathStep): void {
  for (const key of Object.keys(step) as Array<keyof FixPathStep>) if (!(key in draft)) delete step[key];
  Object.assign(step, draft);
  carryOverrideCommands(draft, step);
  carryProjectsLeftOut(draft, step);
  const standings = STANDINGS.get(draft);
  if (standings) STANDINGS.set(step, standings);
}

async function withTimeout<T>(work: Promise<T>, ms: number, late: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(late), ms);
  });
  try {
    return await Promise.race([work.catch(() => late), timeout]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

/** Every release that fixes the package was withdrawn by its registry: nothing to upgrade to (FX-H5). */
function noInstallableFix(step: FixPathStep): void {
  step.targetVersion = null;
  step.upgradeType = "unknown";
  step.breaking = false;
  step.action = "no_fix_available";
  delete step.upgradeCommands;
  delete step.upgradeInstructions;
}

function setTarget(step: FixPathStep, target: string): void {
  step.targetVersion = target;
  const d = step.currentVersion ? computeSemverDistance(step.currentVersion, target) : null;
  step.upgradeType = !d || d.label === "up-to-date" ? "unknown" : d.label;
  if (step.scope === "direct") step.breaking = step.upgradeType === "major";
}

async function verifyOne(input: FixPathInput, sources: FixPathSources, liveIntel: Intel, heldQuery: AdvisoryQuery | null): Promise<Outcome> {
  await yieldIfDue();
  const { step } = input;
  // A direct copy a workspace member declares moves in that member's directory (declaring-members.ts).
  await aimAtDeclaringMembers(input, liveIntel);
  const ecosystem = step.ecosystem as OsvEcosystem;
  // #981 round 3: an installed copy flagged malicious names no release at all: remove or replace it.
  const own = step.currentVersion ? await sources.packageAdvisories(ecosystem, step.package).catch(() => null) : null;
  const malicious = own ? cleanReleases(own, ecosystem, []).maliciousAt(step.currentVersion!) : [];
  let clean = await cleanFixTarget(sources, ecosystem, step.package, input.fixes, step.currentVersion, input.ids ?? []);
  // Blind audit round 5: a target from the package's advisory list is checked only when OSV.dev's
  // batch query, asked about the target itself, confirms the list (batch-confirm.ts).
  if (clean?.target || clean?.ifConfirmed) {
    const query: AdvisoryQuery = heldQuery ?? (async () => { throw new Error("no batch query"); });
    clean = (await confirmTargets(sources, query, [{ key: "step", ecosystem, name: step.package, clean }], Date.now() + HELD_BUDGET_MS)).get("step") ?? clean;
  }
  // npm: a target that exact-pins (or narrowly ranges) an affected dependency installs it: express
  // 4.20.0 and qs 6.11.0 (audit 6.2.5 D-4). The same check vulnerability_scan runs on its targets,
  // on every row: a transitive copy's target is the floor its parents' levers must admit, so a
  // release that pins an affected dependency is no floor either (serve-static 1.16.0 exact-pins send
  // 0.18.0, so 1.16.1: shared rule vector pr-007, 4DA #1039).
  if (clean?.target && ecosystem === "npm" && heldQuery) {
    const held = await withHeldTargets(sources, heldQuery, [{ key: "step", name: step.package, installed: step.currentVersion, clean }], Date.now() + HELD_BUDGET_MS);
    clean = held.get("step") ?? clean;
  }
  const heldUnclean = clean ? targetUnclean(clean) : false;
  // Code this host never builds still names a release, and it is checked like any other: the plan
  // named crypto-bigint 0.7.6, which crates.io yanked, for a crate not built on Windows (audit
  // 2026-11-11). The target is settled first; then how it is reached where the copy IS built, kept
  // apart from this host's steps under `whenBuilt`.
  if (step.action === "not_built_on_this_host") {
    const outcome = inactiveTarget(step, clean, ecosystem);
    if (outcome === "verified" && clean?.target && !heldUnclean) await fixWhereBuilt(input, sources, liveIntel, clean.target, clean.unfixable);
    return outcome;
  }
  if (malicious.length > 0) {
    step.reasons.push(malwareText(step.package, malicious));
    // A malware record with a fixed release (MAL-2023-462: fsevents 1.2.9-1.2.10, clean from
    // 1.2.11) is escaped by moving to a release clean of it and of every other advisory; only
    // with no such release is the copy removed or replaced (audit 6.2.5 D-3). The clean
    // predicate never skips malware (osv-ranges cleanReleases), so a target here is clean of it.
    if (!clean?.target || clean.stillAffectedBy.length > 0 || clean.advisoriesUnread) {
      noInstallableFix(step);
      step.action = "remove_dependency";
      step.fixPathChecked = "all_advisories";
      return "verified";
    }
  }
  if (input.fixes.length === 0) {
    // No advisory names a fix: the answer stays "no fix" unless the registry has a clean release past the bound.
    if (!clean?.noAdvisoryFix || !clean.target) {
      // #981 (a)/(b): malware is never "no fix yet" but remove-or-replace; unreadable ranges are said.
      const all = (await sources.packageAdvisories(ecosystem, step.package).catch(() => null)) ?? [];
      const view = cleanReleases(all, ecosystem, (await sources.publishedVersions(ecosystem, step.package).catch(() => null)) ?? []);
      if (view.unreadable.length > 0) {
        step.reasons.push(`No release is named: ${unreadableText(view.unreadable)}`);
      }
      return "verified";
    }
    step.fixPathChecked = "all_advisories";
    step.reasons.push(
      `No advisory names a fixed version (they give only a last affected one); ${clean.target} is the first published release above ${step.currentVersion} that no known advisory affects`,
    );
    const passed = withheldText(clean, ecosystem);
    if (passed) {
      step.withheld = clean.withheld;
      step.reasons.push(passed);
    }
    const heldWords = heldNote(clean, ecosystem);
    if (heldWords) step.reasons.push(heldWords);
    setTarget(step, clean.target);
    step.breaking = step.scope === "direct" && step.upgradeType === "major";
    step.action = step.scope === "direct" ? "upgrade_direct" : "waiting_on_upstream";
    if (step.scope === "transitive" && step.currentVersion) await refreshOrUpstream(input, sources, liveIntel, clean.target, clean.unfixable);
    withUpgradeCommands(input, liveIntel);
    await withGoDirective(input, sources);
    return heldUnclean ? "held" : "verified";
  }
  if (!clean) return "failed";
  const withheld = withheldText(clean, ecosystem);
  if (clean.withheld.length > 0) step.withheld = clean.withheld;
  if (clean.advisoriesUnread && (clean.target || withheld)) {
    // H5: OSV did not list the advisories, the registry answered. The highest per-advisory fix
    // is withdrawn (lodash 4.18.0, "Bad release"), so it is never the target; the step still
    // counts as checked against the installed version's advisories only.
    step.reasons.push(
      clean.unconfirmed
        ? `${clean.target} is the smallest release ${step.package}'s advisory list leaves clean, NOT confirmed: ${clean.unconfirmed}`
        : clean.registryUnread
        ? `${clean.target} is the highest per-advisory fix; neither the package's other advisories nor its registry could be read: ${REGISTRY_UNREAD_NOTE}`
        : withheld
          ? `${withheld}; the package's other advisories could not be read`
          : `${clean.target} is the smallest installable release at or above ${clean.floor}, the highest per-advisory fix, which ${clean.floorWithdrawn ? "is deprecated or yanked on the registry" : "is not a published release"}; the package's other advisories could not be read`,
    );
    if (clean.target) {
      setTarget(step, clean.target);
      if (step.latestVersion === step.targetVersion) delete step.latestVersion;
    } else {
      noInstallableFix(step);
    }
    withUpgradeCommands(input, liveIntel);
    return "unverified";
  }
  step.fixPathChecked = "all_advisories";
  // FX-H5: the registry could not be read, so the target is the advisory data's alone. Said, never silent.
  if (clean.registryUnread) step.reasons.push(`The ${step.package} registry could not be read: ${REGISTRY_UNREAD_NOTE.replace(/^the registry could not be read, so /, "")}`);

  if (clean.target === null && withheld) {
    // Every release that fixes it was withdrawn: "no installable fix", never "no fix published" (the app's Upgrade Plan).
    step.reasons.push(withheld);
    noInstallableFix(step);
    return "verified";
  }
  if (clean.target === null && clean.maliciousLanding && clean.maliciousLanding.length > 0) {
    // #994 review: a malicious landing is reported as malware, never as "brings in MAL-x".
    step.reasons.push(`No release is named: ${malwareText(step.package, clean.maliciousLanding)}`);
    if (clean.introduces && clean.introduces.length > 0) step.reasons.push(`It also cannot move: ${introducesText(clean.introduces)}`);
    noInstallableFix(step);
    return "verified";
  }
  if (clean.target === null && clean.introduces && clean.introduces.length > 0) {
    // Never introduce an advisory: no release, no command, and why.
    step.reasons.push(`No release is named: ${introducesText(clean.introduces)}`);
    noInstallableFix(step);
    return "verified";
  }
  if (clean.target === null && clean.unreadable && clean.unreadable.length > 0) {
    // #981 (b): unknown, never skipped silently: no release, no command.
    step.reasons.push(`No release is named: ${unreadableText(clean.unreadable)}`);
    noInstallableFix(step);
    return "verified";
  }
  if (clean.target === null) {
    // "from <floor> up": only releases at or above the highest per-advisory fix were judged; an
    // earlier one (a downgrade) can be clean and is not denied (pre-publish round 10, W6).
    step.reasons.push(
      `No published release from ${clean.floor} up clears every known advisory: ${clean.floor}, the highest per-advisory fix, is still affected by ${clean.stillAffectedBy.join(", ")}`,
    );
    step.targetVersion = null;
    step.upgradeType = "unknown";
    step.breaking = false;
    step.action = "no_fix_available";
    return "verified";
  }
  if (clean.stillAffectedBy.length > 0) {
    // The row is not counted as fixed by the step that moves it there (upgrade-plan-sequence.ts).
    step.remainsAffectedBy = [...clean.stillAffectedBy];
    step.reasons.push(
      `${clean.target} ${remainsText(clean.stillAffectedBy)}; ${clean.stillAffectedBy.join(", ")} also affect${clean.stillAffectedBy.length === 1 ? "s" : ""} ${clean.target} and every newer release: no published version fixes ${clean.stillAffectedBy.length === 1 ? "it" : "them"}`,
    );
  }
  rewriteNoFixReason(input, clean);
  // The advisory-side reasons are about the release the advisories pointed at; a held step follows them.
  if ((clean.heldFrom ?? clean.target) !== clean.floor) {
    if (clean.floorAffectedBy.length > 0 || !withheld) {
      const why = clean.floorAffectedBy.length > 0
        ? `is itself affected by ${clean.floorAffectedBy.join(", ")}`
        : clean.floorWithdrawn
          ? "is deprecated or yanked on the registry"
          : "is not a published release";
      step.reasons.push(
        `${clean.heldFrom ?? clean.target} is the smallest ${clean.basis === "registry" ? "published " : ""}version clear of every advisory a release fixes (${clean.floor}, the highest per-advisory fix, ${why})`,
      );
    }
    // The withdrawn releases passed, in the registry's words: "4.18.0 is deprecated on npm (...); 4.18.1 is the smallest clean release".
    if (withheld) step.reasons.push(withheld);
  }
  const heldWords = heldNote(clean, ecosystem);
  if (heldWords) step.reasons.push(heldWords);
  if (clean.aboveListed) step.reasons.push(aboveListedText(clean.target));
  if (step.targetVersion !== clean.target) setTarget(step, clean.target);
  if (step.latestVersion === step.targetVersion) delete step.latestVersion;
  // A deprecation notice on the target's whole line: still the target, and said (audit 7f).
  if (clean.targetNotice) step.reasons.push(clean.targetNotice);

  if (step.scope === "transitive" && step.action === "waiting_on_upstream" && step.currentVersion) {
    await refreshOrUpstream(input, sources, liveIntel, clean.target, clean.unfixable);
  }
  withLineWords(step, clean);
  withUpgradeCommands(input, liveIntel);
  await withTransitiveCopies(input, sources, liveIntel, clean.target, clean.unfixable);
  await withGoDirective(input, sources);
  // Held dependencies affected with no clean release found, or not checked: never "all_advisories".
  return heldUnclean ? "held" : "verified";
}

/** A reason withGoDirective wrote. */
const GO_DIRECTIVE_REASON = /needs a newer Go than go\.mod's go|requires go >= \S+ and go\.mod says go/;

/**
 * Go, a direct upgrade: when the fixed release's go.mod declares a newer Go than a go.mod it lands
 * in, `go get` raises the go directive, and an older toolchain under GOTOOLCHAIN=local refuses it.
 * The indirect step says the same from the same proxy read (upgrade-planner-pygo.ts goRaise). A
 * go.mod that could not be read is said, not taken as "no newer Go needed".
 */
async function withGoDirective(input: FixPathInput, sources: FixPathSources): Promise<void> {
  // Written once per target: a second call for the same target adds nothing.
  const { step } = input;
  if (step.ecosystem !== "Go" || step.scope !== "direct" || step.action !== "upgrade_direct" || !step.targetVersion) return;
  const stated = [...new Set(input.sourceDirs)]
    .map((dir) => /^go\s+(\d+\.\d+(?:\.\d+)?)\s*$/m.exec(readGoMod(dir) ?? "")?.[1])
    .filter((go): go is string => go !== undefined)
    .sort((a, b) => compareVersions(a, b, "PyPI"));
  const oldest = stated[0];
  if (!oldest) return;
  const release = `${step.package} v${step.targetVersion.replace(/^v/, "")}`;
  const needs = await sources.goDirective(step.package, step.targetVersion).catch(() => null);
  if (step.reasons.some((r) => r.includes(release) && GO_DIRECTIVE_REASON.test(r))) return;
  if (needs === null) {
    step.reasons.push(`whether ${release} needs a newer Go than go.mod's go ${oldest} was NOT CHECKED (its go.mod could not be read from the Go proxy): if it does, go get raises the go directive, and an older Go with GOTOOLCHAIN=local refuses it`);
  } else if (needs !== "" && compareVersions(needs, oldest, "PyPI") > 0) {
    step.reasons.push(`${release} requires go >= ${needs} and go.mod says go ${oldest}, so go get also raises the go directive to ${needs} (a Go older than ${needs} with GOTOOLCHAIN=local refuses it: install Go ${needs} or later first)`);
  }
}

/**
 * A dead installed line: the smallest safe release (the target, on the nearest later line) and the
 * newest safe one, both named (Django 3.2 -> 5.2.17, newest 6.1.3; jsonwebtoken 8.5.1 -> 9.0.0,
 * newest 9.0.3). `latestVersion` carries the newest safe release when no other row field does.
 * Only where the project picks the release: a direct row, or a transitive one it must force
 * (override_or_replace). A refresh or a parent upgrade decides a transitive copy's version, and a
 * "newest safe" path-to-regexp 9.0.0 beside express's 0.1.13 only invites a wrong bump.
 */
function withLineWords(step: FixPathStep, clean: FixTargetResult): void {
  if (step.scope !== "direct" && step.action !== "override_or_replace") return;
  const dead = step.currentVersion ? deadLineText(step.currentVersion, clean) : null;
  if (dead) step.reasons.push(dead.charAt(0).toUpperCase() + dead.slice(1));
  if (clean.newestSafe && clean.newestSafe !== step.targetVersion && step.latestVersion === undefined) step.latestVersion = clean.newestSafe;
}

/**
 * A copy this host does not build is still built somewhere (another target, a deployment), and is
 * fixed there the way a built copy is: the declared dependency's command, the refresh, or the
 * parent's move. Worked out as for a built copy and left on the row with `whenBuilt` naming the
 * step; the row keeps its own action, so it is never counted among this host's fixes.
 */
async function fixWhereBuilt(input: FixPathInput, sources: FixPathSources, liveIntel: Intel, target: string, unfixable: string[]): Promise<void> {
  const { step } = input;
  if (!step.currentVersion) return;
  step.action = step.scope === "direct" ? "upgrade_direct" : "waiting_on_upstream";
  if (step.scope === "transitive") await refreshOrUpstream(input, sources, liveIntel, target, unfixable);
  withUpgradeCommands(input, liveIntel);
  // Still pending: nothing was decided for it (its parents or the registry could not be read).
  const pending = step.scope === "transitive" && step.action === "waiting_on_upstream" && step.reasons.some((r) => TRANSITIVE_REASON.test(r));
  step.whenBuilt = pending ? "not_determined" : step.action;
  step.action = "not_built_on_this_host";
}

/** A row for code this host does not build: its target checked against every advisory and the registry's withdrawals. */
function inactiveTarget(step: FixPathStep, clean: FixTargetResult | null, ecosystem: OsvEcosystem): Outcome {
  if (!clean) return "failed";
  if (clean.withheld.length > 0) step.withheld = clean.withheld;
  if (clean.target === null) {
    const why = withheldText(clean, ecosystem) ?? targetNote(clean, ecosystem);
    step.targetVersion = null;
    step.upgradeType = "unknown";
    step.breaking = false;
    step.reasons.push(why ?? (clean.stillAffectedBy.length > 0 ? `No published release from ${clean.floor} up clears every known advisory: ${clean.floor} is still affected by ${clean.stillAffectedBy.join(", ")}` : "No release is named"));
  } else if (step.targetVersion !== clean.target) {
    const note = targetNote(clean, ecosystem);
    setTarget(step, clean.target);
    if (note) step.reasons.push(note.charAt(0).toUpperCase() + note.slice(1));
  }
  if (clean.target) withLineWords(step, clean);
  if (clean.advisoriesUnread) return "unverified";
  step.fixPathChecked = "all_advisories";
  return "verified";
}

/**
 * "N of them have no published fix" is true only of the advisories that still affect the target.
 * One that gives only a last affected version below the target is resolved by it (M2: pyjwt
 * PYSEC-2025-183, last_affected 2.10.1, target 2.15.0).
 */
function rewriteNoFixReason(input: FixPathInput, clean: FixTargetResult): void {
  const { step } = input;
  const at = step.reasons.findIndex((r) => NO_FIX_REASON.test(r));
  if (at < 0 || !clean.target || !input.unfixed || input.unfixed.length === 0) return;
  const still = input.unfixed.filter((u) => u.ids.some((id) => clean.stillAffectedBy.includes(id)));
  const past = input.unfixed.filter((u) => !still.includes(u));
  const parts: string[] = [];
  if (still.length > 0) {
    parts.push(
      `${still.length} of them ${still.length === 1 ? "has" : "have"} no published fix (${still.map((u) => u.id).join(", ")} also affect${still.length === 1 ? "s" : ""} ${clean.target})`,
    );
  }
  if (past.length > 0) {
    parts.push(
      `${past.map((u) => u.id).join(", ")} name${past.length === 1 ? "s" : ""} no fixed version (only a last affected one); ${clean.target} is past ${past.length === 1 ? "it" : "them"}`,
    );
  }
  step.reasons[at] = parts.join("; ");
}

/**
 * The fix for a declared dependency in each project directory that declares it, read from that
 * project's own manifest (the declared operator kept; nothing named where it cannot be read
 * with certainty: live/fix-paths.ts directFix).
 */
function declaredFixes(
  liveIntel: Pick<LiveIntelligence, "getProjectRoot">,
  ecosystem: string,
  name: string,
  installed: string,
  target: string,
  dirs: string[],
): Pick<ParentLever, "commands" | "instructions"> {
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const commands: Array<{ dir: string; command: string; refresh?: true }> = [];
  const instructions: Array<{ dir: string; instruction: string }> = [];
  for (const dir of [...new Set(dirs)]) {
    const fix = directFix(dir, ecosystem, name, installed, target);
    if (fix && "command" in fix) commands.push({ dir: relativeDir(dir, root), command: fix.command, ...(fix.refresh ? { refresh: true as const } : {}) });
    else if (fix) instructions.push({ dir: relativeDir(dir, root), instruction: fix.instruction });
  }
  return { ...(commands.length > 0 ? { commands } : {}), ...(instructions.length > 0 ? { instructions } : {}) };
}

function readGoMod(dir: string): string | null {
  try {
    return projectReadFileSync(path.join(dir, "go.mod"), "utf-8");
  } catch {
    return null;
  }
}

/** upgrade_direct: name the command that moves the declared dependency, per declaring project (audit E8). */
function withUpgradeCommands(input: FixPathInput, liveIntel: Pick<LiveIntelligence, "getProjectRoot">): void {
  const { step } = input;
  if (withCompiledPypi(input, liveIntel)) return;
  if (step.action !== "upgrade_direct" || step.scope !== "direct" || !step.targetVersion || !step.currentVersion) return;
  const fixes = declaredFixes(liveIntel, step.ecosystem, step.package, step.currentVersion, step.targetVersion, input.sourceDirs);
  if (step.ecosystem === "npm") yarnClassicEveryEntry(step, fixes, liveIntel.getProjectRoot() ?? process.cwd());
  delete step.upgradeCommands;
  delete step.upgradeInstructions;
  if (fixes.commands) step.upgradeCommands = fixes.commands;
  if (fixes.instructions) step.upgradeInstructions = fixes.instructions;
  // An npm workspace member whose lockfile does not hold what it declares, or whose folder is gone (upgrade-planner-members.ts).
  if (step.ecosystem === "npm") withMemberMismatches(step, input.sourceDirs, liveIntel.getProjectRoot() ?? process.cwd());
  if (step.ecosystem === "Go" && !fixes.commands && !fixes.instructions) {
    // go.mod replaces the module: `go get` would leave the replacement built (audit 2026-11-12, S7).
    const root = liveIntel.getProjectRoot() ?? process.cwd();
    const replaced = [...new Set(input.sourceDirs)].flatMap((dir) => {
      const goMod = readGoMod(dir);
      const fix = goMod === null ? null : goReplaceFix(goMod, step.package, step.targetVersion!);
      return fix && "instruction" in fix ? [{ dir: relativeDir(dir, root), instruction: fix.instruction }] : [];
    });
    if (replaced.length > 0) {
      step.upgradeInstructions = replaced;
      for (const r of replaced) if (!step.reasons.includes(r.instruction)) step.reasons.push(r.instruction);
    }
  }
  // A direct PyPI row always says how it moves, or why no command is named for it.
  step.reasons = step.reasons.filter((r) => !r.startsWith(PYPI_NO_COMMAND));
  if (step.ecosystem === "PyPI" && !fixes.commands && !fixes.instructions) step.reasons.push(pypiNoCommandReason(input.sourceDirs, step.package, step.targetVersion));
  if (step.ecosystem === "PyPI" && step.upgradeInstructions) {
    // An `==` edit of a file that pins everything is not independently safe: 4 of pygoat's 15
    // did not resolve against the other pins, nor did all 15 (audit 6.2.5 A-4). Said, per edit.
    const root = liveIntel.getProjectRoot() ?? process.cwd();
    for (const dir of [...new Set(input.sourceDirs)]) {
      const together = pypiPinnedTogether(dir, step.package, step.currentVersion);
      const at = together ? step.upgradeInstructions.find((i) => i.dir === relativeDir(dir, root)) : undefined;
      if (at && together) at.instruction = `${at.instruction}; ${together}`;
    }
  }
  // Every fix on the row an in-range refresh: said in the app's words, not as a bump.
  step.reasons = step.reasons.filter((r) => !r.startsWith(REFRESH_ROW) && !r.endsWith(REFRESH_LABEL));
  const cmds = fixes.commands ?? [];
  const list = (cs: typeof cmds) => cs.map((c) => `\`${c.command}\`${cmds.length > 1 ? ` in ${c.dir}` : ""}`).join("; ");
  if (cmds.length > 0 && cmds.every((c) => c.refresh) && !fixes.instructions) step.reasons.push(`${REFRESH_ROW}: ${list(cmds)}`);
  else if (cmds.some((c) => c.refresh)) step.reasons.push(`${list(cmds.filter((c) => c.refresh))}${REFRESH_LABEL}`);
}

/**
 * A declared npm dependency whose copy is also installed, as a transitive dependency, in another
 * lockfile of the repository that no manifest of this row declares it in: the upgrade's commands
 * run where it is declared and never reach that copy. excalidraw v0.14.2: @babel/core 7.18.9 is
 * declared by src/packages/excalidraw and src/packages/utils, and dev-docs/yarn.lock holds the same
 * version under @docusaurus/core ("^7.18.6"); the row ran `yarn upgrade` in the two packages and
 * dev-docs kept 7.18.9 (lane p1, C3 sub-class B2). Where every parent there admits the target, the
 * lockfile's refresh joins the row; otherwise the row says what holds that copy and is a hand edit.
 */
async function withTransitiveCopies(input: FixPathInput, sources: FixPathSources, liveIntel: Intel, target: string, unfixable: string[]): Promise<void> {
  const { step } = input;
  if (step.ecosystem !== "npm" || step.scope !== "direct" || step.action !== "upgrade_direct" || !step.currentVersion) return;
  const installed = step.currentVersion;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  // A workspace member's directory has no lockfile of its own: the nearest one above it holds it.
  const lockOf = (dir: string) => {
    for (let d = dir; ; d = path.dirname(d)) {
      const l = liveIntel.lockfileFor(d, "npm");
      if (l !== null || path.relative(root, d) === "" || path.dirname(d) === d) return l;
    }
  };
  const named = [...(step.upgradeCommands ?? []), ...(step.upgradeInstructions ?? [])];
  // Nothing is named at all: explainCommandlessRows says why, for every directory.
  if (named.length === 0) return;
  const covered = new Set(named.map((c) => lockOf(path.resolve(root, c.dir))).filter((l): l is string => l !== null));
  const others = new Map<string, string>();
  for (const dir of new Set(input.sourceDirs)) {
    const l = lockOf(dir);
    if (l !== null && !covered.has(l) && !others.has(l)) others.set(l, dir);
  }
  if (others.size === 0) return;
  const [all, published] = await Promise.all([sources.packageAdvisories("npm", step.package).catch(() => null), sources.publishedVersions("npm", step.package).catch(() => null)]);
  const advisories = all?.filter((a) => !unfixable.includes(a.id)) ?? null;
  for (const [lockfile, dir] of others) {
    // Declared there after all (the project or a workspace member): the declaration's own step moves it.
    if ((await prepareLockfileParents(lockfile))?.parents(step.package, installed).some((e) => e.local)) continue;
    const where = relativeDir(dir, root);
    const file = path.basename(lockfile);
    const verdict = await refreshVerdict(sources, "npm", lockfile, step.package, installed, target, advisories, published).catch(() => null);
    if (verdict?.refreshFixes) {
      const command = { dir: where, command: verdict.command };
      step.refreshCommands = [...(step.refreshCommands ?? []).filter((c) => !(c.dir === command.dir && c.command === command.command)), command];
      const to = verdict.resolvesTo ? ` (a refresh resolves it to ${verdict.resolvesTo})` : "";
      const text = `${where === "." ? file : `${where}/${file}`} also holds ${step.package} ${installed}, as a transitive dependency no manifest there declares, and the upgrade above does not move it; every parent there already admits ${target}${to}, so a lockfile refresh moves it: \`${verdict.command}\` in ${where}`;
      if (!step.reasons.includes(text)) step.reasons.push(text);
      continue;
    }
    const why =
      verdict === null
        ? "what its parents there require could not be read"
        : verdict.blocking.length > 0
          ? verdict.blocking.slice(0, 3).map((b) => (b.bundled ? `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} ships it bundled` : `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} requires "${b.requirement}"`)).join(", ") + (verdict.blocking.length > 3 ? ` and ${verdict.blocking.length - 3} more` : "")
          : "whether a lockfile refresh there reaches a clean version was not established";
    const text = `${where === "." ? file : `${where}/${file}`} also holds ${step.package} ${installed}, as a transitive dependency no manifest there declares (${why}), and the upgrade above does not move it: its fix there is that parent's upgrade or an override (vulnerability_scan or upgrade_planner on ${where} says which), so this row is not counted as fixed and is a hand edit, not in run_order`;
    if (!step.reasons.includes(text)) step.reasons.push(text);
    const instruction = `move the transitive copy of ${step.package} ${installed} in ${where} (${why}), then run vulnerability_scan`;
    step.upgradeInstructions = [...(step.upgradeInstructions ?? []).filter((i) => i.instruction !== instruction), { dir: where, instruction }];
  }
}

/** The header specs of every yarn.lock (classic) entry that resolves to `name@version`. */
function yarnClassicEntriesAt(lockfile: string, name: string, version: string): string[][] {
  let content: string;
  try {
    content = projectReadFileSync(lockfile, "utf-8");
  } catch {
    return [];
  }
  if (/^__metadata:/m.test(content)) return [];
  const out: string[][] = [];
  for (const block of content.split(/\r?\n(?=\S)/)) {
    const first = block.split(/\r?\n/, 1)[0] ?? "";
    if (first.startsWith("#") || !first.trimEnd().endsWith(":")) continue;
    const specs = yarnHeaderSpecs(first);
    const named = specs.some((s) => s.startsWith(`${name}@`) && !s.slice(name.length + 1).startsWith("npm:"));
    if (named && yarnBlockVersion(block) === version) out.push(specs);
  }
  return out;
}

/**
 * Yarn classic keys a yarn.lock entry by every range that resolves to it, and `yarn upgrade <name>`
 * re-resolves only the range the manifest declares: zustand's one entry
 * `"@babel/core@^7.11.6", "@babel/core@^7.12.3", "@babel/core@^7.19.6"` kept the vulnerable 7.19.6
 * for the two transitive ranges after `yarn upgrade @babel/core` (yarn 1.22.22, 2026-11-23). When
 * any other range of the package resolves to the same version, in that entry or another, the
 * in-range refresh is the hand step that moves every one (delete them, then `yarn install`).
 */
function yarnClassicEveryEntry(step: FixPathStep, fixes: Pick<ParentLever, "commands" | "instructions">, root: string): void {
  if (!fixes.commands || !step.currentVersion) return;
  const keep: NonNullable<ParentLever["commands"]> = [];
  for (const c of fixes.commands) {
    const entries = c.refresh && c.command === `yarn upgrade ${step.package}` ? yarnClassicEntriesAt(path.join(path.resolve(root, c.dir), "yarn.lock"), step.package, step.currentVersion) : [];
    const ranges = entries.flat().filter((spec) => spec.startsWith(`${step.package}@`));
    if (ranges.length <= 1) {
      keep.push(c);
      continue;
    }
    const steps = manualRefreshSteps("yarn", step.package);
    fixes.instructions = [...(fixes.instructions ?? []), { dir: c.dir, instruction: steps }];
    const why = `yarn.lock${c.dir === "." ? "" : ` in ${c.dir}`} holds ${step.package} ${step.currentVersion} under ${entries.length === 1 ? `one entry keyed by ${ranges.length} ranges` : `${entries.length} entries`} (${entries.map((e) => `"${e.join(", ")}"`).join("; ")}), and \`yarn upgrade ${step.package}\` moves only the one its declared range keys, so the others would keep ${step.currentVersion}: ${steps}`;
    if (!step.reasons.includes(why)) step.reasons.push(why);
  }
  if (keep.length > 0) fixes.commands = keep;
  else delete fixes.commands;
}

/**
 * A PyPI step whose pin sits in a compiled requirements file (`uv pip compile`, `pip-compile`):
 * moved by re-compiling from the input with `--upgrade-package`, never by editing the output, and
 * for an indirect pin (`# via requests`) the row is transitive (audit 6.2.5 A-4). True when the
 * step was worded here; the action stays as verified (a transitive one keeps the conservative
 * waiting_on_upstream: no parent's requirement was read).
 */
function withCompiledPypi(input: FixPathInput, liveIntel: Pick<LiveIntelligence, "getProjectRoot">): boolean {
  const { step } = input;
  if (step.ecosystem !== "PyPI" || !step.targetVersion || !step.currentVersion) return false;
  if (!(step.action === "upgrade_direct" || (step.scope === "transitive" && (step.action === "waiting_on_upstream" || step.action === "lockfile_refresh")))) return false;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const instructions: Array<{ dir: string; instruction: string }> = [];
  for (const dir of [...new Set(input.sourceDirs)]) {
    const instruction = pypiCompiledInstruction(dir, step.package, step.currentVersion, step.targetVersion);
    if (instruction) instructions.push({ dir: relativeDir(dir, root), instruction });
  }
  if (instructions.length === 0) return false;
  delete step.upgradeCommands;
  step.upgradeInstructions = instructions;
  if (step.scope === "transitive") {
    const at = step.reasons.findIndex((r) => TRANSITIVE_REASON.test(r));
    const text = "Transitive dependency — a compiled requirements file pins it only because other packages require it; re-compiling with the upgrade moves it (upgradeInstructions), and the resolver says when a parent blocks it";
    if (at >= 0) step.reasons[at] = text;
    // Already decided from its parents' requirements (upgrade-planner-pygo.ts): that reason stands.
    else if (!step.reasons.some((r) => r.startsWith("Transitive dependency"))) step.reasons.push(text);
  }
  return true;
}

/** A row whose every fix is an in-range refresh (the app's wording). */
const REFRESH_ROW = "Fixable now with a lockfile refresh (the declared range already admits the fix)";

type Blocking = RefreshVerdict["blocking"][number] & { lockfile: string; format: LockfileFormat };

async function refreshOrUpstream(input: FixPathInput, sources: FixPathSources, liveIntel: Intel, target: string, unfixable: string[]): Promise<void> {
  const { step } = input;
  const ecosystem = step.ecosystem as OsvEcosystem;
  const installed = step.currentVersion!;
  if (ecosystem === "PyPI" || ecosystem === "Go") {
    // Their lockfiles record parents differently (or not at all): upgrade-planner-pygo.ts.
    const all = await sources.packageAdvisories(ecosystem, step.package).catch(() => null);
    const fixable = all?.filter((a) => !unfixable.includes(a.id)) ?? null;
    await pygoRefreshOrUpstream(step, input.sourceDirs, sources, liveIntel, target, fixable, async (found) => {
      // A blocking parent the project declares is the project's to move, not something to wait for.
      const move = await pythonParentMove({
        pkg: step.package,
        installed,
        target,
        found,
        sources,
        intel: liveIntel,
        advisories: fixable,
        declaredFixes: (name, from, to, dirs) => declaredFixes(liveIntel, ecosystem, name, from, to, dirs),
      });
      if (!move) return false;
      if (move.kind === "undetermined") {
        step.reasons.push(`${FIX_PATH_UNDETERMINED}${move.text}`);
        return true;
      }
      delete step.refreshCommands;
      if (move.kind === "move" && move.refresh) {
        // Every blocking parent moves by its own refresh: a lockfile refresh, never a parent upgrade (as for npm, M7).
        step.action = "lockfile_refresh";
        const commands: Array<{ dir: string; command: string }> = [];
        for (const u of move.upgrades) for (const c of u.refreshCommands ?? []) if (!commands.some((x) => x.dir === c.dir && x.command === c.command)) commands.push(c);
        step.refreshCommands = commands;
        delete step.parentUpgrades;
      } else {
        step.action = move.kind === "unverified" ? "upgrade_parent_unverified" : "upgrade_parent";
        step.parentUpgrades = move.upgrades;
      }
      const at = step.reasons.findIndex((r) => TRANSITIVE_REASON.test(r));
      const text = `Transitive dependency${move.kind === "unverified" ? ", not verified" : ""}: ${move.text}`;
      if (at >= 0) step.reasons[at] = text;
      else step.reasons.push(text);
      return true;
    });
    return;
  }
  const lockfiles = [...new Set(input.sourceDirs)]
    .map((dir) => ({ dir, lockfile: liveIntel.lockfileFor(dir, ecosystem) }))
    .filter((l): l is { dir: string; lockfile: string } => l.lockfile !== null);
  if (lockfiles.length === 0) return;
  // Index each lockfile's parents once, yielding while it builds; every lookup below reads the index.
  const indexes = new Map(await Promise.all(lockfiles.map(async (l) => [l.lockfile, await prepareLockfileParents(l.lockfile)] as const)));
  if (memberUpgrade(input, lockfiles, liveIntel, target)) return;

  // An advisory no release fixes cannot make a refresh target unclean: every target has it.
  const [all, published] = await Promise.all([
    sources.packageAdvisories(ecosystem, step.package),
    sources.publishedVersions(ecosystem, step.package),
  ]);
  const advisories = all?.filter((a) => !unfixable.includes(a.id)) ?? null;
  const results = await Promise.all(
    lockfiles.map(async ({ dir, lockfile }) => ({
      dir,
      lockfile,
      verdict: await refreshVerdict(sources, ecosystem, lockfile, step.package, installed, target, advisories, published),
    })),
  );
  // Unknown for one lockfile: the conservative label stays.
  if (results.some((r) => r.verdict === null)) return;
  const verdicts = results as Array<{ dir: string; lockfile: string; verdict: RefreshVerdict }>;

  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const where = (dir: string) => relativeDir(dir, root);
  const reasonAt = step.reasons.findIndex((r) => TRANSITIVE_REASON.test(r));
  const replaceReason = (text: string) => {
    if (reasonAt >= 0) step.reasons[reasonAt] = text;
    else step.reasons.push(text);
  };

  // The project's own override decides, and it excludes the fix: no parent to move and no override
  // to add. The one that is there has to change (the app's parent_override; audit 2026-11-11).
  const overrideBlocked = verdicts.filter((v) => v.verdict.override && !v.verdict.override.reaches);
  if (overrideBlocked.length > 0) {
    step.action = "override_or_replace";
    delete step.refreshCommands;
    replaceReason(
      `Transitive dependency: ${overrideBlocked
        .map((v) => {
          const o = v.verdict.override!;
          const effect = o.admits ? `admits ${target}, but a refresh under it resolves to a newer release that an advisory affects` : `excludes ${target}`;
          return `${o.where}${verdicts.length > 1 ? ` (${where(v.dir)})` : ""} already forces ${step.package} to "${o.spec}", which replaces every parent's own requirement and ${effect}`;
        })
        .join("; ")}. Change that entry to "${target}" (or a range whose newest release is clean), then reinstall; no parent needs to move and no new override is needed`,
    );
    const parentsOf = verdicts.flatMap((v) => indexes.get(v.lockfile)?.parents(step.package, installed) ?? []).filter((e) => !e.local && e.range);
    forcedAcrossMajor(step, installed, target, parentsOf.map((e) => `${e.parent}${e.parentVersion ? ` ${e.parentVersion}` : ""} requires "${e.range}"`));
    return;
  }
  if (verdicts.every((v) => v.verdict.refreshFixes)) {
    step.action = "lockfile_refresh";
    step.refreshCommands = verdicts.map((v) => ({ dir: where(v.dir), command: v.verdict.command }));
    // Cargo (a1201 C1): no release the parents admit resolves in this lockfile. The command stays for the
    // plan's Cargo pass, which names none for it and says what holds the crate (upgrade-planner-cargo-steps.ts).
    const cargoHeld = verdicts.flatMap((v) => (v.verdict.cargoHeld ? [v.verdict.cargoHeld] : []));
    if (cargoHeld.length > 0) {
      replaceReason(`Transitive dependency: every parent's declared requirement admits ${target}, but no ${step.package} release they admit resolves in this Cargo.lock, so a lockfile refresh cannot fix it here (the Cargo reason says what holds it)`);
      return;
    }
    if (verdicts.some((v) => v.verdict.inferred)) {
      // 4DA AD-055 ¶1: nothing readable falls back to semver compatibility, and says so.
      step.refreshInferred = true;
      replaceReason(
        `Transitive dependency: not every parent's requirement on ${step.package} could be read, and none that was excludes ${target}; ${target} is semver-compatible with ${installed}, so a lockfile refresh should reach it (inferred, not read from the parents): ${verdicts.map((v) => `\`${v.verdict.command}\` in ${where(v.dir)}`).join("; ")}`,
      );
      return;
    }
    const resolves = verdicts.map((v) => v.verdict.resolvesTo).filter((v): v is string => v !== null);
    const to = resolves.length > 0 ? ` (a refresh resolves it to ${[...new Set(resolves)].join(", ")})` : "";
    const forced = verdicts.filter((v) => v.verdict.override);
    if (forced.length === verdicts.length) {
      // Said as what it is: the override is the requirement, whatever the parents declare.
      const entries = [...new Set(forced.map((v) => `${v.verdict.override!.where} forces ${step.package} to "${v.verdict.override!.spec}"`))];
      replaceReason(
        `Transitive dependency: ${entries.join("; ")}, which replaces every parent's own requirement and already admits ${target}${to}, so a lockfile refresh is enough, no parent upgrade and no new override: ${verdicts.map((v) => `\`${v.verdict.command}\` in ${where(v.dir)}`).join("; ")}`,
      );
      return;
    }
    replaceReason(
      `Transitive dependency: every parent's declared requirement already admits ${target}${to}, so a lockfile refresh is enough, no parent upgrade: ${verdicts.map((v) => `\`${v.verdict.command}\` in ${where(v.dir)}${pnpmOverrideNote(v.verdict.command, step.package, installed, pnpmKeptBy(v.lockfile, step.package, installed))}`).join("; ")}`,
    );
    return;
  }
  // Inferred from semver with nothing read that blocks: the conservative label and its reason stay.
  if (verdicts.every((v) => v.verdict.blocking.length === 0)) return;
  // One blocking parent per lockfile: the same parent in three lockfiles is moved in each of them.
  // Keyed without the lockfile, excalidraw v0.14.2's compression 1.7.4 ("~1.0.2") in `.`, dev-docs
  // and src/packages/excalidraw was judged and moved in `.` only, and dev-docs kept on-headers 1.0.2
  // (lane p1, C3 sub-class B3).
  const seen = new Set<string>();
  const blocking: Blocking[] = verdicts
    .flatMap((v) => v.verdict.blocking.map((b) => ({ ...b, lockfile: v.lockfile, format: v.verdict.format })))
    .filter((b) => {
      const key = `${b.lockfile}\0${b.parent} ${b.parentVersion} ${b.requirement}`;
      return !seen.has(key) && Boolean(seen.add(key));
    });
  const shownBlocking = [...new Map(blocking.map((b) => [`${b.parent} ${b.parentVersion} ${b.requirement} ${b.bundled === true}`, b])).values()];
  const named = shownBlocking
    .slice(0, 3)
    .map((b) =>
      b.bundled
        ? `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} ships it bundled at ${b.requirement}`
        : `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} requires "${b.requirement}"`,
    )
    .join(", ");
  const more = shownBlocking.length > 3 ? ` and ${shownBlocking.length - 3} more` : "";
  // The lockfiles where every parent already admits the fix: their refresh is part of the row's fix.
  // Without it, prettier 3.0.0's lodash 4.17.21 row moved the root's copy (a parent upgrade) and left
  // website/yarn.lock's, whose parents all admit 4.18.1, untouched (lane p1, C3 sub-class B1).
  const plainRefreshes = verdicts.filter((v) => v.verdict.blocking.length === 0 && v.verdict.refreshFixes).map((v) => ({ dir: where(v.dir), command: v.verdict.command }));
  const undecided = verdicts.filter((v) => v.verdict.blocking.length === 0 && !v.verdict.refreshFixes).map((v) => where(v.dir));
  const plainText = () =>
    plainRefreshes.length === 0
      ? ""
      : `; in ${plainRefreshes.map((c) => c.dir).join(", ")} every parent already admits ${target}, so a lockfile refresh moves that copy: ${plainRefreshes.map((c) => `\`${c.command}\` in ${c.dir}`).join("; ")}`;
  const withPlainRefreshes = () => {
    if (plainRefreshes.length === 0) return;
    const all = [...(step.refreshCommands ?? [])];
    for (const c of plainRefreshes) if (!all.some((x) => x.dir === c.dir && x.command === c.command)) all.push(c);
    step.refreshCommands = all;
  };
  // In a lockfile where a parent blocks, the parents beside it whose requirement admits the fix keep
  // their copy when only that parent moves: react-spring v9.7.1 (blind set, 2026-12-03) ran
  // `yarn up -R express` for serve-static 1.15.0 and two @react-native-community packages ("^1.13.1")
  // kept it. Their refresh joins the row when it reaches a clean release; otherwise the row says so.
  const withSiblingRefreshes = () => {
    for (const v of verdicts) {
      const siblings = v.verdict.blocking.length > 0 ? (v.verdict.admitting ?? []) : [];
      if (siblings.length === 0) continue;
      const dir = where(v.dir);
      const one = siblings.length === 1;
      const names = `${siblings.slice(0, 4).map((s) => `${s.parent}${s.parentVersion ? ` ${s.parentVersion}` : ""} ("${s.requirement}")`).join(", ")}${siblings.length > 4 ? ` and ${siblings.length - 4} more` : ""}`;
      const head = `In ${dir}, ${names} also ${one ? "holds" : "hold"} ${step.package} ${installed} through ${one ? "a requirement" : "requirements"} that ${one ? "admits" : "admit"} ${target}, and moving the parent above leaves ${one ? "its" : "their"} copy where it is`;
      const command = v.verdict.command;
      if (siblings.every((s) => s.clean) && !command.startsWith("npm pkg set ")) {
        const to = [...new Set(siblings.map((s) => s.newest!))].sort((a, b) => compareVersions(a, b, ecosystem));
        const all = [...(step.refreshCommands ?? [])];
        if (!all.some((c) => c.dir === dir && c.command === command)) all.push({ dir, command });
        step.refreshCommands = all;
        const text = `${head}, so this row also refreshes ${step.package} there: \`${command}\` in ${dir} resolves ${one ? "it" : "them"} to ${step.package} ${to.join(", ")}, which no advisory affects`;
        if (!step.reasons.includes(text)) step.reasons.push(text);
        continue;
      }
      const bad = siblings.find((s) => !s.clean)!;
      const why = bad.newest === null ? `no release "${bad.requirement}" admits was read` : `"${bad.requirement}" resolves to ${step.package} ${bad.newest}, which is below the fix or affected by an advisory`;
      const text = `${head}, and a refresh there does not clear it (${why}), so this row is not counted as fixed and is a hand edit, not in run_order`;
      if (!step.reasons.includes(text)) step.reasons.push(text);
      const instruction = `after moving the parent above, move the copy of ${step.package} ${installed} that ${one ? `${siblings[0].parent} keeps` : `${siblings.length} other packages keep`} in ${dir} (${why}), then run vulnerability_scan`;
      step.upgradeInstructions = [...(step.upgradeInstructions ?? []).filter((i) => i.instruction !== instruction), { dir, instruction }];
    }
  };
  // A bundled copy ships inside its owner's tarball: no lockfile refresh and no override reaches it
  // (npm 10.9.2, checked 2026-10-15), so the only moves are a new owner release or replacing the owner.
  if (!overrideReaches(blocking)) {
    const owners = [...new Set(blocking.filter((b) => b.bundled).map((b) => b.parent))];
    const bundledWords = `A bundled copy ships inside its owner's package, so neither a lockfile refresh nor an override can move it to ${target}: ${owners.join(", ")} must release a version that ships ${step.package} >= ${target}, or be replaced`;
    // The same version installed on its own is a copy of its own: when its parents admit the fix,
    // its refresh is the step, and the bundled copy's wait is said beside it.
    const own = await Promise.all(lockfiles.map(async (l) => ({ ...l, verdict: await refreshVerdict(sources, ecosystem, l.lockfile, step.package, installed, target, advisories, published, "unbundled") })));
    const loose = own.filter((o): o is typeof o & { verdict: RefreshVerdict } => o.verdict !== null);
    if (loose.length > 0 && loose.every((o) => o.verdict.refreshFixes && !o.verdict.inferred)) {
      const bundled = blocking.filter((b) => b.bundled);
      step.action = "lockfile_refresh";
      step.refreshCommands = loose.map((o) => ({ dir: where(o.dir), command: o.verdict.command }));
      step.bundledCopies = bundled
        .map((b) => ({ owner: b.parent, ownerVersion: b.parentVersion, action: "waiting_on_upstream" as const }))
        .filter((c, i, all) => all.findIndex((x) => x.owner === c.owner && x.ownerVersion === c.ownerVersion) === i);
      const resolves = [...new Set(loose.map((o) => o.verdict.resolvesTo).filter((v): v is string => v !== null))];
      replaceReason(
        `Transitive dependency: the ${step.package} ${installed} copies that are not bundled have parents whose declared requirements already admit ${target}${resolves.length > 0 ? ` (a refresh resolves them to ${resolves.join(", ")})` : ""}, so a lockfile refresh moves them (${step.refreshCommands.map((c) => `\`${c.command}\` in ${c.dir}`).join("; ")}); the bundled copy stays: ${bundled.slice(0, 3).map(blockingText).join(", ")}. ${bundledWords}`,
      );
      return;
    }
    step.action = "waiting_on_upstream";
    replaceReason(`Transitive dependency, waiting on upstream: ${named}${more}. ${bundledWords}`);
    return;
  }

  // What each blocking parent can do: move to a release that admits a clean version (H1), or
  // nothing (deprecated, already latest, no release admits one: A4), or unknown.
  // A maintenance notice never makes a copy unclean (#994 review).
  const clean = (v: string) => !advisories || !advisories.some((a) => !a.maintenance && advisoryAffects(a, v, ecosystem));
  const releases = (published ?? []).filter((v) => !isPrereleaseVersion(v, ecosystem));
  const ctx: MoveContext = {
    sources,
    intel: liveIntel,
    ecosystem,
    pkg: step.package,
    installed,
    target,
    clean,
    releases,
    readers: new Map(),
    leftOut: new Map(),
    advisories: new Map(),
  };
  // At most MAX_PARENTS distinct parents, each in every lockfile that holds it.
  const firstParents = [...new Set(blocking.filter((b) => b.parentVersion !== null).map((b) => `${b.parent}@${b.parentVersion}`))].slice(0, MAX_PARENTS);
  const considered = blocking.filter((b) => b.parentVersion !== null && firstParents.includes(`${b.parent}@${b.parentVersion}`));
  const standings = await Promise.all(considered.map((b) => parentStanding(ctx, b)));
  for (const [name, more] of ctx.leftOut) leaveMembersOut(step, name, more);
  STANDINGS.set(step, considered.map((b, i) => ({ parent: b.parent, from: b.parentVersion!, standing: standings[i] })));
  const malicious = standings.filter((s): s is Extract<Standing, { kind: "malicious" }> => s.kind === "malicious");
  if (malicious.length > 0) {
    // #981 round 3: a parent or lever flagged malicious: no release is named, no command given.
    step.action = "override_or_replace";
    step.targetVersion = null;
    step.upgradeType = "unknown";
    delete step.refreshCommands;
    replaceReason(`Transitive dependency: ${named}${more}; ${malicious.map((m) => m.text).join("; ")}`);
    return;
  }
  const stuck = standings.filter((s): s is Extract<Standing, { kind: "stuck" }> => s.kind === "stuck");
  const moves = standings.filter((s): s is Extract<Standing, { kind: "move" }> => s.kind === "move");
  if (moves.length > 0) step.parentUpgrades = moves.map((m) => m.upgrade);

  if (stuck.length > 0) {
    // A parent that will not move makes "waiting on upstream" a dead end (A4, request 2.88.2):
    // the step is an override of the transitive, or replacing that parent.
    step.action = "override_or_replace";
    const others = moves.length > 0 ? `. The other parents can move: ${moves.map((m) => m.text).join("; ")}` : "";
    replaceReason(
      `Transitive dependency: ${named}${more}, and ${stuck.map((s) => s.text).join("; ")}, so no parent release will widen it. Force ${step.package} to ${target}: ${recordedOverrideHints(step, verdicts, step.package, target, root, overrideScope(liveIntel, verdicts, indexes, step.package, installed, input.sourceDirs))}; or replace the parent${others}`,
    );
    forcedAcrossMajor(step, installed, target, blocking.map(blockingText));
    return;
  }
  const held = moves.flatMap((m) => m.upgrade.levers.filter((l) => l.outcome !== undefined));
  if (held.length > 0) {
    // The parent's release is named, but a declared dependency it arrives through names none of
    // its own (pr-011): the step is an override of the transitive, or replacing that dependency,
    // the app's "replace <lever>, or force <pkg> >= <target> with <override>".
    step.action = "override_or_replace";
    replaceReason(
      `Transitive dependency: ${moves.map((m) => m.text).join("; ")}. Force ${step.package} to ${target}: ${recordedOverrideHints(step, verdicts, step.package, target, root, overrideScope(liveIntel, verdicts, indexes, step.package, installed, input.sourceDirs))}; or replace ${[...new Set(held.map((l) => l.name))].join(", ")}`,
    );
    forcedAcrossMajor(step, installed, target, blocking.map(blockingText));
    return;
  }
  if (moves.length > 0 && moves.length === blocking.length && moves.every((m) => m.refresh)) {
    // Every blocking parent is itself moved by a refresh: the step is a lockfile refresh, with the
    // exact commands, never a parent upgrade (audit 2026-11-11, M7).
    const commands: Array<{ dir: string; command: string }> = [];
    for (const m of moves) for (const c of m.upgrade.refreshCommands ?? []) if (!commands.some((x) => x.dir === c.dir && x.command === c.command)) commands.push(c);
    step.refreshCommands = commands;
    withPlainRefreshes();
    withSiblingRefreshes();
    delete step.parentUpgrades;
    if (undecided.length > 0) {
      // A lockfile whose refresh was not decided either way: the row does not say it is fixed there.
      step.action = "upgrade_parent_unverified";
      step.parentUpgrades = moves.map((m) => m.upgrade);
      replaceReason(`Transitive dependency, not verified: ${uniqueTexts(moves)}${plainText()}; in ${undecided.join(", ")} whether a lockfile refresh reaches a clean version was not established, so this is not counted as fixed: refresh ${step.package} there and run vulnerability_scan`);
      return;
    }
    step.action = "lockfile_refresh";
    replaceReason(`Transitive dependency: ${uniqueTexts(moves)}${plainText()}`);
    return;
  }
  if (moves.length > 0 && moves.length === blocking.length) {
    // Fixed by upgrading the parent only when every move names the release of what the project
    // declares; a lever with no release (to: null) is a check, not a fix (final audit 7c: victauri
    // rand through tauri, NodeGoat braces and nconf through forever).
    // And only when the levers cover every holder of the parent: one path moved is not the copy fixed.
    const everyPath = (m: (typeof moves)[number]) => !m.upgrade.paths || m.upgrade.paths.named === m.upgrade.paths.total;
    const verified = undecided.length === 0 && moves.every((m) => m.refresh || (m.upgrade.levers.length > 0 && m.upgrade.levers.every((l) => l.to !== null) && everyPath(m)));
    step.action = verified ? "upgrade_parent" : "upgrade_parent_unverified";
    withPlainRefreshes();
    withSiblingRefreshes();
    const partial = moves.some((m) => m.upgrade.paths !== undefined);
    const texts = `${uniqueTexts(moves)}${plainText()}`;
    replaceReason(
      verified
        ? `Transitive dependency: ${texts}`
        : undecided.length > 0 && moves.every((m) => m.refresh || (m.upgrade.levers.length > 0 && m.upgrade.levers.every((l) => l.to !== null) && everyPath(m)))
          ? `Transitive dependency, not verified: ${texts}; in ${undecided.join(", ")} whether a lockfile refresh reaches a clean version was not established, so this is not counted as fixed: refresh ${step.package} there and run vulnerability_scan`
          : partial
            ? `Transitive dependency, not verified: ${texts}. Not every path to ${step.package} ${installed} has a release that moves it, so this is not counted as fixed: check what is named above before upgrading`
            : `Transitive dependency, not verified: ${texts}. No release of what this project declares was verified to bring the fixed parent in, so this is not counted as fixed: check the releases named above before upgrading`,
    );
    return;
  }
  const unknownWhy = standings.flatMap((s) => (s.kind === "unknown" && s.text ? [s.text] : []));
  const known = `${unknownWhy.length > 0 ? `; ${unknownWhy.join("; ")}` : ""}${moves.length > 0 ? `; meanwhile ${moves.map((m) => m.text).join("; ")}` : ""}`;
  // A parent whose releases were read and judged affected was checked: "could not be read" was false
  // for mocha 10.8.2's serialize-javascript row (pre-publish round 10, W16).
  const unknowns = standings.filter((s) => s.kind === "unknown");
  const judged = unknowns.length > 0 && unknowns.every((s) => s.kind === "unknown" && s.checked);
  if (standings.length === blocking.length && judged) {
    replaceReason(
      `Transitive dependency, waiting on upstream: ${named}${more}, so a refresh cannot reach a clean version, and each parent release checked that admits a clean version brings in an affected dependency${known}`,
    );
    return;
  }
  // Not read is not blocked: the pending reason stays (the step is undecided, and every tool says
  // so), with what was read and what was not beside it.
  const unread = considered.filter((_, i) => standings[i].kind === "unknown" && (standings[i] as { unread?: true }).unread).map((b) => b.parent);
  const why =
    unread.length > 0
      ? `the registry gave no answer for the releases of ${[...new Set(unread)].join(", ")}`
      : standings.length < blocking.length
        ? "the releases of some parents were not checked"
        : "what a parent's releases hold could not be judged";
  step.reasons.push(
    `${FIX_PATH_UNDETERMINED}${named}${more}, so a lockfile refresh cannot reach a clean version; whether a parent release admits one was not established (${why})${known}`,
  );
}

/**
 * How a reason starts when a transitive step's fix path was read in part and not decided. The
 * step keeps its pending reason beside it, so no tool reads it as waiting on upstream.
 */
export const FIX_PATH_UNDETERMINED = "Fix path NOT DETERMINED: ";

/** The moves' sentences, each once (one parent judged in several lockfiles can read the same). */
function uniqueTexts(moves: Array<{ text: string }>): string {
  return [...new Set(moves.map((m) => m.text))].join("; ");
}

/** "request 2.88.2 requires "^3.3.2"", or the bundled form. */
function blockingText(b: Blocking): string {
  return b.bundled
    ? `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} ships it bundled at ${b.requirement}`
    : `${b.parent}${b.parentVersion ? ` ${b.parentVersion}` : ""} requires "${b.requirement}"`;
}

/**
 * A forced version (an override, a resolution, a Cargo [patch]) that crosses a major version of
 * what the parents declare is breaking, and the step says so: "Force uuid to 11.1.1" under request
 * 2.88.2 read `breaking: false`, while request does `require('uuid/v4')` and uuid 11 removed that
 * export (audit 2026-11-11). The parent was written against the old major; nothing checked it runs
 * on the new one. Below 1.0 a minor bump is a major one (0.21 -> 0.22).
 */
function forcedAcrossMajor(step: FixPathStep, installed: string, target: string, declared: string[]): void {
  if (!isMajor(installed, target)) return;
  step.breaking = true;
  const who = [...new Set(declared)].slice(0, 3);
  const line = lineLabel(installed) ?? installed;
  const one = who.length === 1;
  step.reasons.push(
    `Breaking: forcing ${step.package} from ${installed} to ${target} crosses a major version of what ${one ? "its parent declares" : "its parents declare"}${who.length > 0 ? ` (${who.join(", ")})` : ""}; ${one ? "that parent was" : "they were"} written against ${step.package} ${line}, and an API removed or changed in ${target} breaks ${one ? "it" : "them"} at run time, so test ${one ? "its" : "their"} code paths after forcing it`,
  );
}

/**
 * After the levers are settled (reconcileDirectTargets): a transitive step whose fix needs a
 * major upgrade of what the project declares is breaking. `breaking` said false for a step whose
 * only move was "upgrade mongodb 2.2.36 -> 3.1.3 (a major upgrade)".
 */
export function settleTransitiveBreaking(steps: FixPathStep[]): void {
  for (const s of steps) {
    const how = s.action === "not_built_on_this_host" ? s.whenBuilt : s.action;
    if (s.scope !== "transitive" || (how !== "upgrade_parent" && how !== "upgrade_parent_unverified")) continue;
    const ups = s.parentUpgrades ?? [];
    if (ups.some((u) => !u.refreshOnly && (u.levers.length > 0 ? u.levers.some((l) => l.breaking) : u.breaking))) s.breaking = true;
  }
}

/**
 * A copy a workspace member's own manifest declares (packages/a devDependencies minimist ^1.2.5)
 * is a declared dependency of that member, not a transitive "not declared in your manifest", and
 * it moves where it is declared: npm 10.9.2 left minimist 1.2.5 in place for `npm update minimist`
 * run at the root and in the member, and moved it with `npm install "minimist@^1.2.6"` run in the
 * member's directory, keeping it in devDependencies (checked 2026-10-18; final release audit,
 * finding 3). Taken only when every other parent's requirement already admits the target, so the
 * member's bump is the whole step. True when the step was rewritten.
 */
function memberUpgrade(input: FixPathInput, lockfiles: Array<{ dir: string; lockfile: string }>, liveIntel: Intel, target: string): boolean {
  const { step } = input;
  const members: Array<{ dir: string; rel: string; section: string; range: string | null }> = [];
  for (const { lockfile } of lockfiles) {
    const parents = readLockfileParents(lockfile, step.package, step.currentVersion!);
    if (!parents) return false;
    const dialect: RequirementDialect = parents.format === "cargo" ? "cargo" : "npm";
    for (const e of parents.edges) {
      if (e.local && e.dir && e.dir !== ".") {
        members.push({ dir: path.join(path.dirname(lockfile), e.dir), rel: e.dir, section: e.section ?? "dependencies", range: e.range });
      } else if (e.range === null || requirementAdmits({ parent: e.parent, text: e.range, dialect }, target) !== true) {
        return false;
      }
    }
  }
  if (members.length === 0) return false;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const first = firstProjects(members.map((m) => m.dir), root);
  input.sourceDirs = first.dirs;
  leaveMembersOut(step, step.package, first.more);
  step.scope = "direct";
  step.action = "upgrade_direct";
  step.breaking = step.upgradeType === "major";
  const where = listedMembers(members.map((m) => `${relativeDir(m.dir, root)}/package.json (${m.section}${m.range ? ` "${m.range}"` : ""})`));
  const text = `Declared by workspace member${members.length === 1 ? "" : "s"} ${where}, not by the project root: move it to ${target} where it is declared, in that member's directory`;
  const at = step.reasons.findIndex((r) => TRANSITIVE_REASON.test(r));
  if (at >= 0) step.reasons[at] = text;
  else step.reasons.push(text);
  return true;
}

/** Per step: what each blocking parent could do (the parent_release vector runner reads it). */
const STANDINGS = new WeakMap<FixPathStep, Array<{ parent: string; from: string; standing: Standing }>>();

/**
 * Each blocking parent of a planned step, in the app's ParentStanding terms: a release (the parent
 * upgrade), or deprecated / latest / none_admits / unread / undecided / malicious.
 */
export function parentOutcomes(step: FixPathStep): Array<{ parent: string; from: string; outcome: string; upgrade?: ParentUpgrade }> {
  return (STANDINGS.get(step) ?? []).map(({ parent, from, standing }) => ({
    parent,
    from,
    outcome:
      standing.kind === "move"
        ? "release"
        : standing.kind === "stuck"
          ? (standing.outcome ?? "none_admits")
          : standing.kind === "malicious"
            ? "malicious"
            : standing.undecided
              ? "undecided"
              : "unread",
    ...(standing.kind === "move" ? { upgrade: standing.upgrade } : {}),
  }));
}

interface MoveContext {
  sources: FixPathSources;
  intel: Intel;
  ecosystem: OsvEcosystem;
  pkg: string;
  /** The vulnerable copy's version. */
  installed: string;
  target: string;
  /** Not affected by any advisory a release fixes. */
  clean: (version: string) => boolean;
  /** The package's installable, non-prerelease versions; [] when unknown. */
  releases: string[];
  /** One parsed lockfile per path, for the walk up to the declared dependencies. */
  readers: Map<string, ((name: string, version: string) => ParentEdge[]) | null>;
  /** Declared dependencies more places of one lockfile declare than are named, with how many more. */
  leftOut: Map<string, number>;
  /** A parent's or lever's own advisories, looked up once per step. */
  advisories: Map<string, Promise<AdvisoryRanges[] | null>>;
}

/** The 4DA app's ParentStanding names, for what a parent cannot do (parent_release vectors). */
export type StuckOutcome = "deprecated" | "latest" | "none_admits" | "introduces";

type Standing =
  | { kind: "stuck"; text: string; outcome?: StuckOutcome }
  /** `refresh`: the parent moves by a lockfile refresh alone (parentRefresh); no declared dependency is upgraded. */
  | { kind: "move"; upgrade: ParentUpgrade; text: string; refresh?: true }
  /**
   * `checked`: the parent's releases were read and each one judged holds something affected (W16).
   * `unread`: the registry gave no answer for the parent's releases, so nothing about them is known.
   */
  | { kind: "unknown"; text?: string; undecided?: boolean; checked?: boolean; unread?: true }
  /** The installed parent or lever is flagged malicious: the row names no release (#981 round 3). */
  | { kind: "malicious"; text: string };

/** The declared dependencies a parent arrives through, or why none can be named. */
type Route =
  | { kind: "direct"; dirs: string[] }
  | { kind: "through"; levers: Array<{ name: string; version: string; adjacent: boolean; dirs: string[]; heldOver?: string }>; more: number }
  | { kind: "unknown"; why: string };

/**
 * A parent's or lever's own advisories, and its NEWEST release by the 4DA H1 review's rule (#981,
 * 8b): the highest stable release the registry has not withdrawn (facts.versions keeps the
 * withdrawal rule, 8a) that no advisory of the package affects, by the predicate dependency_check
 * decides by (advisoriesAffecting). Without the advisories, the highest stable non-withdrawn one.
 * A release is clean when no advisory affects it; an advisory that affects every release leaves
 * no newest, and then none is clean.
 */
async function ownClean(
  ctx: MoveContext,
  name: string,
  facts: PackageReleaseFacts,
  installed?: string,
): Promise<{ clean: (v: string) => boolean; read: boolean; any: boolean; newest: string | null; unreadable: string[]; remains: (v: string) => string[]; maliciousAt: (v: string) => string[]; introducedAt: (v: string) => string[]; cleanButIntroduced: (v: string) => boolean }> {
  let pending = ctx.advisories.get(name);
  if (!pending) {
    pending = ctx.sources.packageAdvisories(ctx.ecosystem, name).catch(() => null);
    ctx.advisories.set(name, pending);
  }
  const listed = await pending;
  // Blind audit round 5: the list calls releases clean only when OSV.dev's batch query, asked about
  // the installed release and the newest one, answered and named nothing the list left out.
  const asked = [...(installed ? [installed] : []), ...(newestOf(facts.versions, ctx.ecosystem) ? [newestOf(facts.versions, ctx.ecosystem)!] : [])];
  const advisories = listed && (await listConfirmed(ctx.intel.queryAdvisories?.bind(ctx.intel), listed, ctx.ecosystem, name, asked, Date.now() + LIST_CONFIRM_MS)) ? listed : null;
  if (!advisories) return { clean: () => true, read: false, any: false, newest: newestOf(facts.versions, ctx.ecosystem), unreadable: [], remains: () => [], maliciousAt: () => [], introducedAt: () => [], cleanButIntroduced: () => false };
  // The one clean-release predicate (#981): malware never skipped, unreadable ranges unknown, a
  // genuinely unfixed advisory skipped and said (osv-ranges.ts cleanReleases).
  const view = cleanReleases(advisories, ctx.ecosystem, facts.versions, installed);
  return { clean: view.clean, read: true, any: advisories.some((a) => !a.maintenance), newest: view.newest, unreadable: view.unreadable, remains: view.remains, maliciousAt: view.maliciousAt, introducedAt: view.introducedAt, cleanButIntroduced: view.cleanButIntroduced };
}

/** The project directories whose manifests declare `name` at `version` (the resolution's direct rows). */
function declaredDirs(intel: Intel, ecosystem: string, name: string, version: string): string[] {
  return [
    ...new Set(
      intel
        .getResolvedDeps()
        .filter((d) => d.isDirect && d.ecosystem === ecosystem && d.name === name && d.version === version)
        .flatMap((d) => d.sourceDirs ?? []),
    ),
  ];
}

/**
 * The project directories that declare `name@version`: the resolution's direct rows, plus each
 * workspace member whose own manifest the lockfile shows declaring it (its devDependencies too).
 */
function localDeclarers(ctx: MoveContext, lockfile: string, edges: ParentEdge[], name: string, version: string): string[] {
  const members = edges.filter((e) => e.local && e.dir && e.dir !== ".").map((e) => path.join(path.dirname(lockfile), e.dir!));
  const all = [...new Set([...declaredDirs(ctx.intel, ctx.ecosystem, name, version), ...members])];
  if (all.length <= MAX_PROJECTS_NAMED) return all;
  // Many projects declare it: those this lockfile holds, or the project itself when it names none, ten at most (project-list.ts).
  const root = ctx.intel.getProjectRoot() ?? process.cwd();
  const top = path.resolve(path.dirname(lockfile));
  const own = all.filter((dir) => path.resolve(dir) === top || path.resolve(dir).startsWith(top + path.sep));
  const first = firstProjects(own.length > 0 ? own : all, root);
  if (first.more > 0) ctx.leftOut.set(name, Math.max(first.more, ctx.leftOut.get(name) ?? 0));
  return first.dirs;
}

function isMajor(from: string, to: string): boolean {
  return computeSemverDistance(from, to)?.label === "major";
}

function commandText(lever: ParentLever): string {
  const cmds = lever.commands ?? [];
  if (cmds.length === 0) return "";
  return ` (${cmds.map((c) => `\`${c.command}\`${cmds.length > 1 ? ` in ${c.dir}` : ""}${c.refresh ? REFRESH_LABEL : ""}`).join("; ")})`;
}

/** A refresh among a row's fixes (the declaration already admits the target), in the app's words. */
const REFRESH_LABEL = " (a lockfile refresh: the declared range already admits it)";

/** The manifest section of `dir`/package.json that declares `name`, or null. */
function declaredSection(dir: string, name: string): "dependencies" | "devDependencies" | "optionalDependencies" | null {
  try {
    const pkg = JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8")) as Record<string, Record<string, unknown> | undefined>;
    for (const s of ["dependencies", "devDependencies", "optionalDependencies"] as const) if (typeof pkg[s]?.[name] === "string") return s;
  } catch {
    return null;
  }
  return null;
}

/** The `pnpm add` that declares `pkg` at `^floor` in `section` (upgrade-plan-introduced.ts reads its form). */
export function pnpmDeclareCommand(section: string, pkg: string, floor: string): string {
  const flag = section === "devDependencies" ? "-D " : section === "optionalDependencies" ? "-O " : "";
  return `pnpm add ${flag}"${pkg}@^${floor}"`;
}

/**
 * pnpm takes a package a release lists under peerDependencies (alone, or beside dependencies) from
 * the copy the project already has, even one outside the peer range: after `pnpm up
 * "vitest@^4.1.12"` vitest's vite stayed 5.3.1, and neither `pnpm update vite --depth Infinity` nor
 * `pnpm up "vite@^6.4.5"` moved it; declaring it did, `pnpm add -D "vite@^6.4.5"` (pnpm 9.3.0 on
 * h3's lockfile, 2026-11-23). The declaring command, in each directory whose manifest declares
 * `holder` (the release that takes `pkg` as a peer), in the section `holder` is in; none outside
 * pnpm, or when `holder`'s release does not list `pkg` as a peer.
 *
 * pnpm 7 on eslint-config's lockfile did move it, to 8.3.8, what a fresh resolve of vitest 4.1.12's
 * "^6.0.0 || ^7.0.0 || ^8.0.0" picks, and `pnpm add -D "vite@^6.4.5"` then lowered it to 6.4.6
 * (2026-11-23). So `floor` is that fresh-resolve release when one is known (it is checked clean):
 * the declaration lands where the parent upgrade can leave it, never below.
 */
function pnpmPeerDeclare(
  ctx: MoveContext,
  b: Blocking,
  entry: RequirementHistory[string] | undefined,
  holder: string,
  pkg: string,
  floor: string,
  dirs: string[],
): Array<{ dir: string; command: string }> {
  if (b.format !== "pnpm" || !entry || !(entry.peer || entry.alsoPeer)) return [];
  if (!isShellSafeName(pkg, "npm") || !isShellSafeVersion(floor)) return [];
  const root = ctx.intel.getProjectRoot() ?? process.cwd();
  const out: Array<{ dir: string; command: string }> = [];
  for (const dir of [...new Set(dirs)]) {
    const section = declaredSection(dir, holder);
    if (section === null) continue;
    out.push({ dir: relativeDir(dir, root), command: pnpmDeclareCommand(section, pkg, floor) });
  }
  return out;
}

/** The release a peer declaration names: what a fresh resolve of the parent's requirement picks, when known and not below the target. */
function peerFloor(resolvesTo: string | null, target: string, ecosystem: string): string {
  return resolvesTo !== null && compareVersions(resolvesTo, target, ecosystem) > 0 ? resolvesTo : target;
}

/** The words for pnpmPeerDeclare's commands. */
function peerDeclareText(holder: string, release: string, pkg: string, installed: string, commands: Array<{ command: string }>): string {
  if (commands.length === 0) return "";
  return `; ${holder} ${release} lists ${pkg} as a peer dependency, and pnpm takes a peer from the copy the project already has, so it keeps ${pkg} ${installed} after that upgrade: then declare it, ${commands.map((c) => `\`${c.command}\``).join(", ")}`;
}

/** The refresh that moves `name` from `installed` inside the ranges, in the lockfile's directory. */
function refreshFor(ctx: MoveContext, b: Blocking, name: string, installed: string, target: string): { dir: string; command: string } {
  const root = ctx.intel.getProjectRoot() ?? process.cwd();
  const dir = relativeDir(path.dirname(b.lockfile), root);
  const command =
    plannedRefreshCommandFor(b.lockfile, name, installed, target) ?? manualRefreshSteps(b.format === "bun" ? "bun" : "yarn", name);
  return { dir, command };
}

/**
 * How a move is rendered, kept per parent upgrade so that one release per dependency
 * (reconcileDirectTargets) can lift a lever and rewrite EVERYTHING derived from its release: the
 * text, the parent's `to` / `requirement` / `resolvesTo`, the lever's commands, and whether a
 * refresh must follow (final release audit, findings 4 and 7b). `render` takes the lever releases
 * to use and returns the new text, or null when one of them does not bring the fix in.
 */
const MOVES = new WeakMap<ParentUpgrade, { text: string; render: (lifts: ReadonlyMap<string, string>) => string | null }>();

/** "admits path-to-regexp 0.1.13 (a fresh resolve picks 0.1.13)", or, when the requirement does not admit the target itself, what it resolves to (audit 7d). */
function admitsWords(ctx: MoveContext, requirement: string, dialect: RequirementDialect, resolvesTo: string | null, peer = false): string {
  const peerNote = peer ? " (npm 7+ installs a missing peer)" : "";
  if (requirementAdmits({ parent: "", text: requirement, dialect }, ctx.target) === true) {
    return `admits ${ctx.pkg} ${ctx.target}${peerNote}${resolvesTo ? ` (a fresh resolve picks ${resolvesTo})` : ""}`;
  }
  // "~2.75" does not admit request 2.68.0; it resolves to 2.75.x, which is clean (audit 7d).
  return `resolves ${ctx.pkg} to ${resolvesTo ?? "a release"}, a release at or above ${ctx.target} that no advisory with a fix affects${peerNote}`;
}

/** Every other parent edge of the vulnerable copy admits the target: only then does a refresh after this parent's move reach it (7b). */
async function othersAdmitTarget(ctx: MoveContext, b: Blocking, parent: string, from: string): Promise<{ any: boolean; all: boolean }> {
  const others = (parentsReader(ctx, b.lockfile)?.(ctx.pkg, ctx.installed) ?? []).filter((e) => !(e.parent === parent && e.parentVersion === from));
  if (others.length === 0) return { any: false, all: true };
  const dialect: RequirementDialect = b.format === "cargo" ? "cargo" : "npm";
  for (const e of others) {
    const reqs = e.range !== null ? [e.range] : e.parentVersion !== null ? await ctx.sources.parentRequirements(ctx.ecosystem, e.parent, e.parentVersion, ctx.pkg).catch(() => null) : null;
    if (!reqs || reqs.length === 0 || reqs.some((text) => requirementAdmits({ parent: e.parent, text, dialect }, ctx.target) !== true)) return { any: true, all: false };
  }
  return { any: true, all: true };
}

/** Another installed package that holds the same copy of a parent the project also declares. */
interface OtherHolder {
  name: string;
  version: string;
  /** Its requirements on the parent; null when they could not be read, or the copy ships inside its package. */
  reqs: string[] | null;
  bundled: boolean;
  /** The declared dependencies that move it, each with the release found for it (none: the caller names what to check). */
  via: Array<{ l: { name: string; version: string; dirs: string[] }; hop: Extract<ThroughHop, { kind: "found" }> | null; held?: Exclude<ThroughHop, { kind: "found" }> }>;
  /** Why no release, or not every one, is named for it. */
  why?: string;
}

/** Other holders of one parent copy whose requirements are read (the rest are counted, and named as not examined). */
const MAX_OTHER_HOLDERS = 12;

/** Whether a holder's every requirement on the parent admits parent release `v`: it then shares the project's upgraded copy. */
function holderAdmits(h: OtherHolder, dialect: RequirementDialect, v: string): boolean {
  return h.reqs !== null && h.reqs.every((text) => requirementAdmits({ parent: h.name, text, dialect }, v) === true);
}

/**
 * The installed packages, other than the project and its workspace members, that hold
 * `parent@from`. For each one whose requirement excludes parent release `release`: the declared
 * dependency that moves it and the release of that dependency that brings a fixed parent in, found
 * as for a transitive parent (throughRelease). mkdirp 0.5.1 is declared by the project and pinned
 * by mocha 7.1.0; mocha 7.1.2 brings in mkdirp 0.5.5.
 */
async function otherHolders(
  ctx: MoveContext,
  b: Blocking,
  parent: string,
  from: string,
  facts: PackageReleaseFacts,
  history: RequirementHistory,
  dialect: RequirementDialect,
  parentClean: (version: string) => boolean,
  release: string,
): Promise<OtherHolder[]> {
  const out: OtherHolder[] = [];
  const seen = new Set<string>();
  let lookups = 0;
  for (const e of parentsReader(ctx, b.lockfile)?.(parent, from) ?? []) {
    if (e.local || e.parentVersion === null || seen.has(`${e.parent}@${e.parentVersion}`)) continue;
    seen.add(`${e.parent}@${e.parentVersion}`);
    const examined = out.length < MAX_OTHER_HOLDERS;
    const reqs =
      !examined || e.bundled ? null : e.range !== null ? [e.range] : await ctx.sources.parentRequirements(ctx.ecosystem, e.parent, e.parentVersion, parent).catch(() => null);
    const holder: OtherHolder = { name: e.parent, version: e.parentVersion, reqs: reqs && reqs.length > 0 ? reqs : null, bundled: e.bundled === true, via: [] };
    out.push(holder);
    if (holderAdmits(holder, dialect, release)) continue;
    if (!examined) {
      holder.why = "it was not examined";
      continue;
    }
    if (holder.bundled) {
      holder.why = `only a ${e.parent} release that ships a fixed copy moves it`;
      continue;
    }
    const route = findRoute(ctx, b.lockfile, e.parent, e.parentVersion);
    if (route.kind === "unknown") {
      holder.why = route.why;
      continue;
    }
    if (route.kind === "through") {
      // Declared dependencies further up: what each must bring in is said, not which release of it does.
      holder.via = route.levers.map((l) => ({ l, hop: null }));
      if (route.more > 0) holder.why = `${route.more} more declared ${route.more === 1 ? "dependency brings" : "dependencies bring"} it in`;
      continue;
    }
    const l = { name: e.parent, version: e.parentVersion, dirs: route.dirs };
    if (lookups++ >= MAX_LEVERS) {
      holder.via = [{ l, hop: null }];
      continue;
    }
    const hop = await throughRelease(ctx, l, parent, from, facts, history, dialect, parentClean);
    if (hop?.kind === "found") holder.via = [{ l, hop }];
    else if (hop?.kind === "malicious") holder.via = [{ l, hop: null, held: hop }];
    else if (hop?.kind === "stuck") {
      // It cannot bring a fixed parent in; it may still drop the parent from its own requirements.
      const drop = await dropRelease(ctx, l, parent, dialect);
      holder.via = [
        drop
          ? { l, hop: { kind: "found", version: drop.version, brings: null, keepsParent: false, admitsAt: (v) => (drop.drops(v) ? { brings: null, keepsParent: false } : null) } }
          : { l, hop: null, held: hop },
      ];
    } else holder.via = [{ l, hop: null }];
  }
  return out;
}

/**
 * The words, levers and refreshes for the holders a parent upgrade leaves behind (`kept`), at the
 * lever releases in `lifts`. `named` counts the holders every one of whose declared dependencies
 * has a release named: only then is the path covered. Null when a lifted release no longer brings
 * the fix in.
 */
function alsoThrough(
  ctx: MoveContext,
  b: Blocking,
  kept: OtherHolder[],
  parent: string,
  from: string,
  floor: string,
  lifts: ReadonlyMap<string, string>,
): { texts: string[]; levers: ParentLever[]; refreshes: Array<{ dir: string; command: string }>; paths: number; named: number } | null {
  const texts: string[] = [];
  const levers: ParentLever[] = [];
  const refreshes: Array<{ dir: string; command: string }> = [];
  let named = 0;
  for (const h of kept) {
    const holds = h.bundled ? `which ships its own copy of ${parent}` : h.reqs ? `which requires ${parent} "${h.reqs.join('", "')}"` : `whose requirement on ${parent} could not be read`;
    const ways: string[] = [];
    let covered = h.via.length > 0 && !h.why;
    for (const { l, hop, held } of h.via) {
      const shared = levers.find((x) => x.name === l.name && x.version === l.version);
      if (held || !hop) {
        covered = false;
        if (!shared) levers.push({ name: l.name, version: l.version, to: null, breaking: false, ...(held ? { outcome: held.kind === "malicious" ? ("malicious" as const) : held.outcome } : {}) });
        ways.push(
          !held
            ? `upgrade ${l.name} to a release that brings in ${parent} >= ${floor} (check that it does)`
            : held.kind === "malicious"
              ? `${held.text}; no ${l.name} upgrade is named`
              : held.outcome === "introduces"
                ? held.text
                : `${held.text}: replace ${l.name}`,
        );
        continue;
      }
      const v = lifts.get(l.name) ?? hop.version;
      const at = v === hop.version ? { brings: hop.brings, keepsParent: hop.keepsParent } : (hop.admitsAt(v) as { brings: string | null; keepsParent: boolean } | null);
      if (!at) return null;
      const lever: ParentLever = shared ?? {
        name: l.name,
        version: l.version,
        to: v,
        breaking: isMajor(l.version, v),
        ...(v !== hop.version ? { smallest: hop.version } : {}),
        ...(at.brings !== null ? { floor, brings: at.brings } : {}),
        ...declaredFixes(ctx.intel, ctx.ecosystem, l.name, l.version, v, l.dirs),
      };
      if (!shared) {
        LEVER_ADMITS.set(lever, hop.admitsAt as (version: string) => { requirement?: string | null; resolvesTo?: string | null } | null);
        levers.push(lever);
      }
      let after = "";
      if (at.keepsParent && at.brings) {
        // Its new requirement still admits the old parent, which an install keeps: the parent's refresh follows.
        const r = refreshFor(ctx, b, parent, from, at.brings);
        if (!refreshes.some((x) => x.dir === r.dir && x.command === r.command)) refreshes.push(r);
        after = `; its requirement still admits ${parent} ${from}, which an install keeps, so then run \`${r.command}\``;
      }
      ways.push(
        at.brings === null
          ? `${l.name} ${v} no longer brings in ${parent}: upgrade ${l.name} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}`
          : `${l.name} ${v} ${v === hop.version ? `is the smallest ${l.name} release that brings in` : `(the smallest that does is ${hop.version}) brings in`} ${parent} ${at.brings}: upgrade ${l.name} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}${after}`,
      );
    }
    if (h.why) ways.push(h.via.length > 0 ? h.why : `no command is named for it (${h.why})`);
    if (covered) named++;
    texts.push(`${h.name} ${h.version}, ${holds} and keeps ${parent} ${from} after that upgrade: ${ways.join("; ")}`);
  }
  return { texts, levers, refreshes, paths: kept.length, named };
}

/**
 * A lever release that takes the blocking parent out of the path altogether: the smallest
 * release of `lever` (clear of its own advisories) whose requirements name neither `parent` nor
 * the package, or name the package at a requirement that admits a clean version. xsv's memoffset
 * 0.2.1 and lock_api 0.1.3 arrive through crossbeam-channel 0.2.4 -> crossbeam-epoch /
 * parking_lot; crossbeam-channel 0.4.4 depends only on crossbeam-utils and maybe-uninit, so they go
 * away with it, where the plan said to point [patch.crates-io] at a fork (final audit, finding 5).
 */
async function dropRelease(ctx: MoveContext, lever: { name: string; version: string }, parent: string, dialect: RequirementDialect): Promise<{ version: string; drops: (v: string) => boolean } | null> {
  const [facts, viaParent, direct] = await Promise.all([
    ctx.sources.releaseFacts(ctx.ecosystem, lever.name).catch(() => null),
    ctx.sources.requirementHistory(ctx.ecosystem, lever.name, parent).catch(() => null),
    ctx.sources.requirementHistory(ctx.ecosystem, lever.name, ctx.pkg).catch(() => null),
  ]);
  if (!facts || !viaParent || !direct) return null;
  const own = await ownClean(ctx, lever.name, facts, lever.version);
  if (own.unreadable.length > 0) return null;
  const drops = (v: string) => {
    const p = viaParent[v];
    const d = direct[v];
    return p !== undefined && d !== undefined && p.reqs.length === 0 && own.clean(v) && (d.reqs.length === 0 || admitsClean(ctx, d.reqs, dialect) !== null);
  };
  const version = facts.versions
    .filter((v) => !isPrereleaseVersion(v, ctx.ecosystem) && compareVersions(v, lever.version, ctx.ecosystem) > 0)
    .sort((a, b) => compareVersions(a, b, ctx.ecosystem))
    .find(drops);
  return version ? { version, drops } : null;
}

/**
 * A parent that will not move (no release admits a clean version, or it is already its newest)
 * still need not be overridden when every declared dependency it arrives through has a release
 * that drops it from the path (dropRelease): the step names that release instead.
 */
async function goesAway(ctx: MoveContext, b: Blocking, parent: string, from: string, route: Route, stuckText: string, outcome: StuckOutcome): Promise<Standing> {
  if (route.kind !== "through" || route.more > 0 || !route.levers.every((l) => l.adjacent)) return { kind: "stuck", text: stuckText, outcome };
  const dialect: RequirementDialect = b.format === "cargo" ? "cargo" : "npm";
  const found = await Promise.all(route.levers.map((l) => dropRelease(ctx, l, parent, dialect)));
  if (found.some((f) => f === null)) return { kind: "stuck", text: stuckText, outcome };
  const upgrade: ParentUpgrade = { parent, from, to: null, breaking: false, requirement: null, goesAway: true, levers: [] };
  const hops = route.levers.map((l, i) => ({ l, drop: found[i]! }));
  const render = (lifts: ReadonlyMap<string, string>): string | null => {
    const texts: string[] = [];
    const levers: ParentLever[] = [];
    for (const { l, drop } of hops) {
      const version = lifts.get(l.name) ?? drop.version;
      if (version !== drop.version && !drop.drops(version)) return null;
      const lever: ParentLever = {
        name: l.name,
        version: l.version,
        to: version,
        breaking: isMajor(l.version, version),
        ...declaredFixes(ctx.intel, ctx.ecosystem, l.name, l.version, version, l.dirs),
      };
      LEVER_ADMITS.set(lever, (v) => (drop.drops(v) ? {} : null));
      levers.push(lever);
      const smallest = version === drop.version ? `${l.name} ${version} is the smallest ${l.name} release` : `${l.name} ${version}, like ${drop.version}, the smallest ${l.name} release that does, is a release`;
      texts.push(
        `${smallest} whose requirements no longer bring in ${parent}, so ${ctx.pkg} ${ctx.installed} goes away from that path with ${l.name} ${version}: upgrade ${l.name} to ${version}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}`,
      );
    }
    upgrade.levers = levers;
    return `${stuckText}, but ${parent} arrives through ${leverList(route)}: ${texts.join("; ")}`;
  };
  const text = render(new Map())!;
  MOVES.set(upgrade, { text, render });
  return { kind: "move", upgrade, text };
}

async function parentStanding(ctx: MoveContext, b: Blocking): Promise<Standing> {
  await yieldIfDue();
  const { sources, ecosystem, pkg, target } = ctx;
  const parent = b.parent;
  const from = b.parentVersion!;
  const facts = await sources.releaseFacts(ecosystem, parent).catch(() => null);
  if (!facts) return { kind: "unknown", unread: true };
  // 8a/8b (the 4DA H1 review): candidates follow the fix-target withdrawal rule (facts.versions:
  // an npm deprecated release only when a later clean one is on its line, nothing when `latest` is
  // deprecated), and "newest" is the highest stable non-withdrawn release, not the `latest` tag.
  // A deprecated package is not stuck by that alone: its releases are judged like any other's.
  // The registry's words go to quoted_from_registry, never into the sentence (r7).
  const deprecated = facts.deprecatedLatest ? `${parent} is deprecated${registryQuote(parent, facts.deprecatedLatest)}, and ` : "";
  const route = findRoute(ctx, b.lockfile, parent, from);
  const own = await ownClean(ctx, parent, facts, from);
  if (own.unreadable.length > 0) return { kind: "unknown", undecided: true, text: `${parent}'s own advisories cannot be judged: ${unreadableText(own.unreadable)}` };
  if (own.maliciousAt(from).length > 0) return { kind: "malicious", text: malwareText(parent, own.maliciousAt(from)) };
  const newest = own.newest;
  // The app's `standing` order (parent_release vectors): a package whose latest release is
  // deprecated is retired whole (Standing::Deprecated, pr-006); the installed parent at or above
  // its latest release (the `latest` tag, else its highest) can move nowhere (Standing::Latest).
  // The withdrawal rule (8a) withdraws none of a retired package's releases; that decides the
  // copy's own targets, not this move.
  if (facts.deprecatedLatest) {
    return goesAway(ctx, b, parent, from, route, `${parent} is deprecated${registryQuote(parent, facts.deprecatedLatest)}`, "deprecated");
  }
  const latestOf = facts.latest ?? newestOf(facts.versions, ecosystem);
  if (latestOf && compareVersions(from, latestOf, ecosystem) >= 0) {
    return goesAway(ctx, b, parent, from, route, `${parent} ${from} is already its latest release`, "latest");
  }
  if (!newest || compareVersions(from, newest, ecosystem) >= 0) {
    return goesAway(ctx, b, parent, from, route, `no ${parent} release above ${from} is clear of ${parent}'s own advisories`, "none_admits");
  }

  const dialect: RequirementDialect = b.format === "cargo" ? "cargo" : "npm";
  const excludes = requirementAdmits({ parent, text: b.requirement, dialect }, target) === false;
  const head = `${parent} ${from} requires "${b.requirement}", ${excludes ? `which excludes ${pkg} ${target}` : `under which a refresh does not reach a clean ${pkg}`}`;
  const history = await sources.requirementHistory(ecosystem, parent, pkg).catch(() => null);

  if (!history) {
    // The app's ParentStanding::Newer: a newer release exists, whether it admits the fix is open.
    const upgrade: ParentUpgrade = { parent, from, to: null, breaking: false, ...(newest ? { latest: newest } : {}), levers: [] };
    let advice: string;
    if (route.kind === "direct") {
      upgrade.levers = [{ name: parent, version: from, to: null, breaking: false }];
      advice = `upgrade ${parent} (${newest ? `${parent} ${newest} is its newest release; ` : ""}check that it admits ${pkg} >= ${target})`;
    } else if (route.kind === "through") {
      upgrade.levers = route.levers.map((l) => ({ name: l.name, version: l.version, to: null, breaking: false }));
      if (route.more > 0) upgrade.moreLevers = route.more;
      advice = `${parent} arrives through ${leverList(route)}: upgrade ${route.levers.length + route.more === 1 ? "it" : "each"} to a release that brings in a ${parent} that admits ${pkg} >= ${target}, and check that it does`;
    } else {
      upgrade.leverUnknown = route.why;
      advice = `which of this project's dependencies brings ${parent} ${from} in could not be worked out (${route.why}); bump the one that does to a release that brings in a ${parent} that admits ${pkg} >= ${target}`;
    }
    return { kind: "move", upgrade, text: `${head}; ${parent}'s release requirements could not be read: ${advice}` };
  }

  const smallestOwn = smallestAdmitting(ctx, facts, from, history, dialect, own.clean);
  // Round 8 (B6): an npm parent release is named only once what it exact-pins or narrowly ranges
  // was judged clean: the first admitting release (smallest first) that holds nothing affected.
  // With the registry failing for express's own dependencies the scan and the plan said
  // `npm install express@4.22.0` (and 4.20.0, which pins an affected qs) where a healthy run names
  // 4.22.3. One whose held dependencies could not be judged, before any clean one: NOT CHECKED,
  // no release and no command.
  const heldPick = smallestOwn ? await heldCleanAdmitting(ctx, parent, facts, admittingReleases(ctx, facts, from, history, dialect, own.clean, true), from) : null;
  if (heldPick && heldPick.kind !== "clean") {
    // "affected" was checked: no NOT CHECKED on it (pre-publish round 10, W16).
    const checked = heldPick.kind === "affected";
    return { kind: "unknown", undecided: true, ...(checked ? { checked } : {}), text: `${checked ? "" : "NOT CHECKED: "}${heldPick.text}; no ${parent} release is named and no command is given. Run dependency_check on a ${parent} release before installing it` };
  }
  const found = heldPick?.kind === "clean" ? heldPick.release : smallestOwn;
  if (!found) {
    // Parity decision 2 (pr-010): a release would admit the fix but brings in an advisory the
    // installed parent does not have. No release is named, and the reason says which.
    const blocked = admittingReleases(ctx, facts, from, history, dialect, (v) => !own.clean(v) && own.cleanButIntroduced(v), true);
    if (blocked.length > 0) {
      // #994 review: the union over every blocked admitting release, sorted.
      const ids = [...new Set(blocked.flatMap((x) => own.introducedAt(x.version)))].sort();
      return goesAway(ctx, b, parent, from, route, `${deprecated}${introducesText(ids).replace(/, so no release is named$/, "")}`, "introduces");
    }
    const clause = own.any ? ` both admits a clean ${pkg} (>= ${target}) and is clear of ${parent}'s own advisories` : ` admits a clean ${pkg} (>= ${target})`;
    return goesAway(ctx, b, parent, from, route, `${deprecated}no ${parent} release up to ${newest ?? "its latest"}${clause}`, "none_admits");
  }
  const clauseOf = (found: NonNullable<typeof smallestOwn>) =>
    found.requirement === null
      ? `${parent} ${found.version} is the smallest ${parent} release that no longer depends on ${pkg}`
      : `${parent} ${found.version} is the smallest ${parent} release whose ${found.peer ? "peer " : ""}requirement "${found.requirement}" ${admitsWords(ctx, found.requirement, dialect, found.resolvesTo, found.peer)}`;
  const requirementClause = clauseOf(found);
  // A release taken although it holds affected dependencies: the ones the installed release holds
  // too. Named, so the move is never read as clean of them.
  const carried = heldPick?.kind === "clean" ? (heldPick.carried ?? []) : [];
  const carriedClause =
    carried.length > 0
      ? `; ${parent} ${heldText(found.version, carried)}, as ${parent} ${from} does, so this upgrade brings in no advisory the project does not already have and does not fix ${carried.length === 1 ? "that one" : "those"} (${carried.length === 1 ? "its own row says" : "their own rows say"} how)`
      : "";
  const ownClause =
    (!own.read
      ? `; not checked against ${parent}'s own advisories (OSV.dev did not answer)`
      : own.remains(found.version).length > 0
        ? `, though ${parent} ${found.version} ${remainsText(own.remains(found.version))}`
        : own.any
          ? `, and no advisory of ${parent} affects it`
          : "") +
    // A package retired as a whole keeps its releases installable (8a); the move says it is deprecated.
    (facts.deprecatedLatest ? ` (${parent} is deprecated${registryQuote(parent, facts.deprecatedLatest)})` : "") +
    carriedClause;
  const upgrade: ParentUpgrade = {
    parent,
    from,
    to: found.version,
    breaking: isMajor(from, found.version),
    requirement: found.requirement,
    ...(found.peer ? { peer: true } : {}),
    resolvesTo: found.resolvesTo,
    levers: [],
  };
  const others = await othersAdmitTarget(ctx, b, parent, from);
  /** What the package's requirement is at a parent release, for the refresh and the fields (7b). */
  const pkgAt = (v: string) => {
    const entry = history[v];
    const ok = entry !== undefined && own.clean(v) ? admitsClean(ctx, entry.reqs, dialect) : null;
    return ok ? { requirement: entry!.reqs[0] ?? null, peer: entry!.peer, resolvesTo: ok.resolvesTo, keepsInstalled: ok.keepsInstalled } : null;
  };
  /**
   * The refresh to run after an install that brings in parent release `v`: when its requirement
   * still admits the installed copy (an install keeps it, npm 10.9.2), or when it drops the package
   * while another parent still holds the copy; never when another parent's requirement keeps the
   * copy below the target, where `npm update` cannot reach it (micromatch: the other parents require
   * ^3 and the target is 4.0.8; final audit 7b).
   */
  const refreshAt = (v: string): Array<{ dir: string; command: string }> => {
    const at = pkgAt(v);
    if (!at || !others.all) return [];
    return at.keepsInstalled || (at.requirement === null && others.any) ? [refreshFor(ctx, b, pkg, ctx.installed, target)] : [];
  };
  const keepsText = (r: Array<{ command: string }>, requirement: string | null) =>
    r.length === 0
      ? ""
      : `; ${requirement === null ? `another parent still holds ${pkg} ${ctx.installed}` : `${pkg} ${ctx.installed} still satisfies "${requirement}"`}, and an install keeps a copy that satisfies it, so then run ${r.map((c) => `\`${c.command}\``).join(", then ")}`;
  /** The parent's fields at the release it is moved to. */
  const setParentAt = (v: string) => {
    const at = pkgAt(v);
    upgrade.to = v;
    upgrade.breaking = isMajor(from, v);
    if (at) {
      upgrade.requirement = at.requirement;
      upgrade.resolvesTo = at.resolvesTo;
      if (at.peer) upgrade.peer = true;
      else delete upgrade.peer;
    }
  };
  const atText = (v: string) => {
    if (v === found.version) return "";
    const at = pkgAt(v);
    if (!at) return "";
    return at.requirement === null
      ? ` (${parent} ${v} no longer depends on ${pkg} either)`
      : ` (${parent} ${v} requires "${at.requirement}", which ${admitsWords(ctx, at.requirement, dialect, at.resolvesTo)})`;
  };

  // The rule (audit 2026-11-11, M7): when every installed parent of this parent already admits a
  // release of it that fixes the package, the parent moves by a lockfile refresh, and nothing the
  // project declares is upgraded. The search below starts ABOVE each installed lever, so it named
  // "tailwindcss 3.4.19 is the smallest tailwindcss release that brings in sucrase 3.35.1" while
  // the installed tailwindcss 3.4.18 requires sucrase ^3.35.0 and `npm update sucrase` fixes it.
  // Not for a parent the project declares itself: its move is already worded from its own
  // declaration, run where it is declared, with the in-range refresh when the range admits it
  // (the app's parent_release pr-001: `npm update express`).
  const viaRefresh = route.kind === "direct" ? null : await parentRefresh(ctx, b, parent, from, facts, (v) => pkgAt(v) !== null);
  if (viaRefresh) {
    setParentAt(viaRefresh.resolvesTo);
    upgrade.refreshOnly = true;
    const refreshes = [viaRefresh.command];
    for (const r of refreshAt(viaRefresh.resolvesTo)) if (!refreshes.some((x) => x.dir === r.dir && x.command === r.command)) refreshes.push(r);
    upgrade.refreshCommands = refreshes;
    const at = pkgAt(viaRefresh.resolvesTo);
    const resolved = viaRefresh.resolvesTo === found.version ? "" : ` (a refresh resolves ${parent} to ${viaRefresh.resolvesTo}${atText(viaRefresh.resolvesTo).replace(/^ \(/, ": ").replace(/\)$/, "")})`;
    const after =
      refreshes.length > 1
        ? `; ${at?.requirement == null ? `another parent still holds ${pkg} ${ctx.installed}` : `${pkg} ${ctx.installed} still satisfies "${at.requirement}", and an install keeps a copy that satisfies it`}, so then run ${refreshes.slice(1).map((c) => `\`${c.command}\``).join(", then ")}`
        : "";
    return {
      kind: "move",
      upgrade,
      refresh: true,
      text: `${head}; ${requirementClause}${ownClause}. ${viaRefresh.clause}${resolved}, so a lockfile refresh is enough and nothing this project declares has to be upgraded: \`${viaRefresh.command.command}\` in ${viaRefresh.command.dir}${after}`,
    };
  }

  if (route.kind === "direct") {
    // The project's own declaration is one holder of this parent copy. Another installed package
    // whose requirement excludes the release the project moves to keeps the old parent, and the
    // vulnerable copy with it: each such path is named with what moves it. Cargo holds one copy per
    // compatibility line, so there the resolver refuses the upgrade instead and nothing is kept.
    const co = dialect === "cargo" ? [] : await otherHolders(ctx, b, parent, from, facts, history, dialect, own.clean, found.version);
    const coveredAt = (v: string) => co.filter((h) => holderAdmits(h, dialect, v));
    const render = (lifts: ReadonlyMap<string, string>): string | null => {
      const v = lifts.get(parent) ?? found.version;
      if (!pkgAt(v)) return null;
      const lever: ParentLever = { name: parent, version: from, to: v, breaking: isMajor(from, v), ...declaredFixes(ctx.intel, ecosystem, parent, from, v, route.dirs) };
      // Another release of the parent serves this row only when it leaves no further holder behind.
      LEVER_ADMITS.set(lever, (x) => (coveredAt(found.version).every((h) => holderAdmits(h, dialect, x)) ? pkgAt(x) : null));
      const also = alsoThrough(ctx, b, co.filter((h) => !holderAdmits(h, dialect, v)), parent, from, found.version, lifts);
      if (!also) return null;
      upgrade.levers = [lever, ...also.levers];
      if (also.paths > 0) upgrade.paths = { total: 1 + co.length, named: 1 + co.length - also.paths + also.named };
      else delete upgrade.paths;
      setParentAt(v);
      // `smallest` is the smallest release that admits a clean copy (the shared parent_release
      // vectors), even when what it holds lifts the move past it (round 8, B6).
      const smallestNamed = smallestOwn?.version ?? found.version;
      if (v !== smallestNamed) upgrade.smallest = smallestNamed;
      else delete upgrade.smallest;
      const refreshes = refreshAt(v);
      const declares = pnpmPeerDeclare(ctx, b, history[v], parent, pkg, peerFloor(pkgAt(v)?.resolvesTo ?? null, target, ecosystem), route.dirs);
      const allRefreshes = [...also.refreshes.filter((r) => !refreshes.some((x) => x.dir === r.dir && x.command === r.command)), ...refreshes, ...declares];
      if (allRefreshes.length > 0) upgrade.refreshCommands = allRefreshes;
      else delete upgrade.refreshCommands;
      const heldLift =
        smallestOwn && smallestOwn.version !== found.version && v === found.version
          ? `; ${parent} ${found.version}, not ${smallestOwn.version}: ${smallestOwn.version} brings in a dependency with a known advisory (an exact pin, or a range whose newest admitted release is affected), and ${found.version} is the smallest release past it whose held dependencies ${carried.length > 0 ? "bring in none the installed release lacks" : "are clean"}`
          : "";
      const paths = also.paths > 0 ? `. That upgrade alone covers ${1 + co.length - also.paths} of ${1 + co.length} paths to ${pkg} ${ctx.installed}: it is also installed through ${also.texts.join("; and through ")}` : "";
      return `${head}; ${heldLift ? clauseOf(smallestOwn!) : requirementClause}${ownClause}${heldLift}: upgrade ${parent} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${atText(v)}${commandText(lever)}${keepsText(refreshes, pkgAt(v)?.requirement ?? null)}${peerDeclareText(parent, v, pkg, ctx.installed, declares)}${paths}`;
    };
    const text = render(new Map())!;
    MOVES.set(upgrade, { text, render });
    return { kind: "move", upgrade, text };
  }
  if (route.kind === "unknown") {
    upgrade.leverUnknown = route.why;
    const refreshes = refreshAt(found.version);
    if (refreshes.length > 0) upgrade.refreshCommands = refreshes;
    return {
      kind: "move",
      upgrade,
      text: `${head}; ${requirementClause}${ownClause}. Which of this project's dependencies brings ${parent} ${from} in could not be worked out (${route.why}), so no command is named: bump the one that does to a release that brings in ${parent} >= ${found.version}${keepsText(refreshes, found.requirement)}`,
    };
  }

  // The parent is transitive: each declared dependency it arrives through must bring in a fixed release.
  // The app's per-lever standing (pr-011): the parent's release stays named; a lever that cannot
  // bring it in carries its own outcome and names no release of its own.
  const hops: Array<{ l: (typeof route.levers)[number]; hop: Extract<ThroughHop, { kind: "found" }> | null; held?: Exclude<ThroughHop, { kind: "found" }> }> = [];
  for (const l of route.levers) {
    const hop = l.adjacent ? await throughRelease(ctx, l, parent, from, facts, history, dialect, own.clean) : null;
    if (hop?.kind === "malicious") {
      hops.push({ l, hop: null, held: hop });
      continue;
    }
    if (hop?.kind === "stuck") {
      // The lever cannot bring in a fixed parent; it may still drop the parent from the path.
      const drop = await dropRelease(ctx, l, parent, dialect);
      if (!drop) {
        hops.push({ l, hop: null, held: hop });
        continue;
      }
      hops.push({ l, hop: { kind: "found", version: drop.version, brings: null, keepsParent: false, admitsAt: (v) => (drop.drops(v) ? { brings: null, keepsParent: false } : null) } });
      continue;
    }
    hops.push({ l, hop });
  }
  const newestOfLever = new Map<string, string | null>();
  for (const { l, hop, held } of hops) {
    if (!hop && !held) {
      const f = await sources.releaseFacts(ecosystem, l.name).catch(() => null);
      newestOfLever.set(l.name, f ? (await ownClean(ctx, l.name, f, l.version)).newest : null);
    }
  }
  // pnpm: whether a lever's release takes the parent as a peer (pnpmPeerDeclare); a cached read.
  const leverHistory = new Map<string, RequirementHistory | null>();
  if (b.format === "pnpm") for (const { l, hop } of hops) if (hop) leverHistory.set(l.name, await sources.requirementHistory(ecosystem, l.name, parent).catch(() => null));
  const many = route.levers.length + route.more > 1;
  const tail = route.more > 0 ? `; and ${route.more} more declared ${route.more === 1 ? "dependency brings" : "dependencies bring"} it in, each of which must move the same way` : "";
  const render = (lifts: ReadonlyMap<string, string>): string | null => {
    const leverTexts: string[] = [];
    const levers: ParentLever[] = [];
    const refreshes: Array<{ dir: string; command: string }> = [];
    let brought: string | null = null;
    for (const { l, hop, held } of hops) {
      if (held) {
        levers.push({ name: l.name, version: l.version, to: null, breaking: false, outcome: held.kind === "malicious" ? "malicious" : held.outcome });
        leverTexts.push(
          held.kind === "malicious"
            ? `${held.text}; no ${l.name} upgrade is named`
            : held.outcome === "introduces"
              ? held.text
              : `${held.text}: replace ${l.name}`,
        );
        continue;
      }
      if (!hop) {
        levers.push({ name: l.name, version: l.version, to: null, breaking: false });
        const latest = newestOfLever.get(l.name) ?? null;
        const over = l.heldOver ? `${l.heldOver}; ` : "";
        leverTexts.push(`upgrade ${l.name} to a release that brings in ${parent} >= ${found.version} (${over}${latest ? `${l.name} ${latest} is its newest release; ` : ""}check that it does)`);
        continue;
      }
      const v = lifts.get(l.name) ?? hop.version;
      const at = v === hop.version ? { brings: hop.brings, keepsParent: hop.keepsParent } : (hop.admitsAt(v) as { brings: string | null; keepsParent: boolean } | null);
      if (!at) return null;
      const lever: ParentLever = {
        name: l.name,
        version: l.version,
        to: v,
        breaking: isMajor(l.version, v),
        ...(v !== hop.version ? { smallest: hop.version } : {}),
        ...(at.brings !== null ? { floor: found.version, brings: at.brings } : {}),
        ...declaredFixes(ctx.intel, ecosystem, l.name, l.version, v, l.dirs),
      };
      LEVER_ADMITS.set(lever, hop.admitsAt as (version: string) => { requirement?: string | null; resolvesTo?: string | null } | null);
      levers.push(lever);
      if (at.keepsParent && at.brings) {
        const r = refreshFor(ctx, b, parent, from, at.brings);
        if (!refreshes.some((x) => x.command === r.command)) refreshes.unshift(r);
      }
      const declares = at.brings === null ? [] : pnpmPeerDeclare(ctx, b, leverHistory.get(l.name)?.[v], l.name, parent, found.version, l.dirs);
      for (const d of declares) if (!refreshes.some((x) => x.dir === d.dir && x.command === d.command)) refreshes.push(d);
      const peerWords = peerDeclareText(l.name, v, parent, from, declares);
      if (at.brings && (!brought || compareVersions(at.brings, brought, ecosystem) > 0)) brought = at.brings;
      const lifted = v !== hop.version;
      const smallest = lifted ? `${l.name} ${v} (the smallest that does is ${hop.version})` : `${l.name} ${v} is the smallest ${l.name} release that`;
      leverTexts.push(
        at.brings === null
          ? `${smallest} no longer brings in ${parent}, so ${pkg} ${ctx.installed} goes away from that path: upgrade ${l.name} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}`
          : lifted
            ? // #981 round 3: the lever's own smallest release, then the release its own upgrade moves to.
              `${l.name} ${hop.version} is the smallest ${l.name} release that brings in a ${parent} that admits it, and ${l.name} ${v}, the release ${l.name}'s own upgrade moves to, also brings in ${parent} ${at.brings} (>= ${parent} ${found.version})${at.keepsParent ? ` (its requirement still admits ${parent} ${from}, which an install keeps)` : ""}: upgrade ${l.name} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}${peerWords}`
            : `${smallest} brings in ${parent} ${at.brings}${at.brings === found.version ? "" : ` (>= ${found.version})`}${at.keepsParent ? ` (its requirement still admits ${parent} ${from}, which an install keeps)` : ""}: upgrade ${l.name} to ${v}${lever.breaking ? " (a major upgrade)" : ""}${commandText(lever)}${peerWords}`,
      );
    }
    upgrade.levers = levers;
    if (route.more > 0) upgrade.moreLevers = route.more;
    // The package's requirement at the parent release the levers bring in, not at the smallest one.
    const atParent = brought ?? found.version;
    for (const r of refreshAt(atParent)) if (!refreshes.some((x) => x.command === r.command)) refreshes.push(r);
    if (refreshes.length > 0) upgrade.refreshCommands = refreshes;
    else delete upgrade.refreshCommands;
    return `${head}; ${requirementClause}${ownClause}. ${parent} arrives through ${leverList(route)}${many ? ", each of which must move" : ""}: ${leverTexts.join("; ")}${tail}${keepsText(refreshes, pkgAt(atParent)?.requirement ?? found.requirement)}`;
  };
  const text = render(new Map())!;
  MOVES.set(upgrade, { text, render });
  return { kind: "move", upgrade, text };
}

/**
 * Whether a lockfile refresh alone moves the blocking parent to a release that fixes the package:
 * every installed parent of it (every lockfile edge: a dependency's declared requirement, the
 * project's or a workspace member's own declaration, or the project's override) admits one.
 *
 * npm, pnpm, Yarn and Bun resolve each requirement to its newest match, so each newest match must
 * be above the installed parent and `fixes` (clear of the parent's own advisories, with a
 * requirement that admits a clean package or none at all). Cargo moves to exactly one version: the
 * smallest fixing release every requirement admits, through refreshVerdict (which also names the
 * crates `--precise` needs moved first). Null when any requirement is unread, a copy is bundled, or
 * one holder does not admit a fixing release: the caller then looks for what must be upgraded.
 */
async function parentRefresh(
  ctx: MoveContext,
  b: Blocking,
  parent: string,
  from: string,
  facts: PackageReleaseFacts,
  fixes: (version: string) => boolean,
): Promise<{ resolvesTo: string; clause: string; command: { dir: string; command: string } } | null> {
  const edges = parentsReader(ctx, b.lockfile)?.(parent, from) ?? [];
  if (edges.length === 0 || edges.some((e) => e.bundled)) return null;
  const isCargo = b.format === "cargo";
  const dialect: RequirementDialect = isCargo ? "cargo" : "npm";
  const declared = isCargo ? null : projectOverride(path.dirname(b.lockfile), parent, b.format);
  const forced = declared && requirementAdmits({ parent, text: declared.spec, dialect }, from) !== null ? declared : null;
  const releases = facts.versions.filter((v) => !isPrereleaseVersion(v, ctx.ecosystem) && compareVersions(v, from, ctx.ecosystem) > 0);
  const held: Array<{ text: string; words: string }> = [];
  if (forced) held.push({ text: forced.spec, words: `${forced.where} forces ${parent} to "${forced.spec}"` });
  else {
    for (const e of edges) {
      const all = e.range !== null ? [e.range] : e.parentVersion !== null ? await ctx.sources.parentRequirements(ctx.ecosystem, e.parent, e.parentVersion, parent).catch(() => null) : null;
      if (!all || all.length === 0) return null;
      // A parent can declare the same crate twice under different names: the requirements this copy satisfies apply.
      const matching = all.filter((text) => requirementAdmits({ parent: e.parent, text, dialect }, from) === true);
      for (const text of new Set(matching.length > 0 ? matching : all)) {
        held.push({ text, words: e.local ? `this project's own declaration "${text}"` : `${e.parent}${e.parentVersion ? ` ${e.parentVersion}` : ""} requires "${text}"` });
      }
    }
  }
  const admits = (text: string, v: string) => requirementAdmits({ parent, text, dialect }, v) === true;
  let resolvesTo: string | null = null;
  /** Cargo: fixing releases passed over because they cannot resolve in this lockfile (a1201 C1), in words. */
  const unresolvable: string[] = [];
  let cargoCommand: string | null = null;
  if (isCargo) {
    // The smallest fixing release that resolves in this lock, not the smallest whose requirement admits the fix:
    // starship's zbus 1.9.2 brings nix 0.20.2, which needs a bitflags below the locked 1.3.2 (cargo-precise.ts).
    const CARGO_PARENT_CANDIDATES = 6;
    for (const v of releases.sort((x, y) => compareVersions(x, y, ctx.ecosystem)).filter((x) => fixes(x) && held.every((h) => admits(h.text, x))).slice(0, CARGO_PARENT_CANDIDATES)) {
      const verdict = await refreshVerdict(ctx.sources, ctx.ecosystem, b.lockfile, parent, from, v, null, facts.versions).catch(() => null);
      if (!verdict?.refreshFixes || verdict.inferred) return null;
      if (verdict.cargoHeld || verdict.cargoUnchecked) {
        unresolvable.push((verdict.cargoHeld ?? verdict.cargoUnchecked)!);
        continue;
      }
      resolvesTo = v;
      cargoCommand = verdict.command;
      break;
    }
  } else {
    for (const h of held) {
      const newest = releases.filter((v) => admits(h.text, v)).sort((x, y) => compareVersions(y, x, ctx.ecosystem))[0];
      if (!newest || !fixes(newest)) return null;
      if (resolvesTo === null || compareVersions(newest, resolvesTo, ctx.ecosystem) < 0) resolvesTo = newest;
    }
  }
  if (resolvesTo === null) return null;
  let command = refreshFor(ctx, b, parent, from, resolvesTo);
  if (cargoCommand !== null) command = { dir: command.dir, command: cargoCommand };
  const words = [...new Set(held.map((h) => h.words))];
  const shown = words.slice(0, 3).join(", ");
  const clause =
    (forced
      ? `${shown}, which replaces every parent's own requirement and admits it`
      : `${words.length === 1 ? "The one installed parent" : "Every installed parent"} of ${parent} already admits it (${shown}${words.length > 3 ? `, and ${words.length - 3} more` : ""})`) +
    (unresolvable.length > 0 ? `; ${unresolvable.join("; ")}` : "");
  return { resolvesTo, clause, command };
}

function leverList(route: Extract<Route, { kind: "through" }>): string {
  const names = route.levers.map((l) => `${l.name} ${l.version}`);
  const total = route.levers.length + route.more;
  const list = names.length <= 1 ? names.join("") : `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
  return `${list}${route.more > 0 ? ` (and ${route.more} more)` : ""}, ${total === 1 ? "a direct dependency" : "direct dependencies"}`;
}

function newestOf(versions: string[], ecosystem: string): string | null {
  return versions.filter((v) => !isPrereleaseVersion(v, ecosystem)).sort((a, b) => compareVersions(a, b, ecosystem)).pop() ?? null;
}

/**
 * Whether a parent release's requirements on the package admit a clean version: every
 * requirement's newest match (what a fresh resolution picks) is at or above the target and
 * clean. Without the package's version list, the requirement must admit the target itself.
 * `keepsInstalled` when a requirement still admits the installed copy: an install then keeps
 * it (npm 10.9.2), and only a refresh reaches the clean one.
 */
function admitsClean(ctx: MoveContext, reqs: string[], dialect: RequirementDialect): { resolvesTo: string | null; keepsInstalled: boolean } | null {
  if (reqs.length === 0) return { resolvesTo: null, keepsInstalled: false };
  let resolvesTo: string | null = null;
  let keepsInstalled = false;
  for (const text of reqs) {
    const req = { parent: "", text, dialect };
    if (ctx.releases.length > 0) {
      const newest = ctx.releases.filter((v) => requirementAdmits(req, v) === true).sort((a, b) => compareVersions(b, a, ctx.ecosystem))[0];
      if (!newest || compareVersions(newest, ctx.target, ctx.ecosystem) < 0 || !ctx.clean(newest)) return null;
      if (resolvesTo === null || compareVersions(newest, resolvesTo, ctx.ecosystem) < 0) resolvesTo = newest;
    } else if (requirementAdmits(req, ctx.target) !== true) {
      return null;
    }
    if (requirementAdmits(req, ctx.installed) === true) keepsInstalled = true;
  }
  return { resolvesTo, keepsInstalled };
}

type Admitting = ReturnType<typeof admittingReleases>[number];

/** Whether the installed release already holds the very copy `d` names (same package, same version): a move to a release that holds `d` brings in nothing new. */
function alreadyHeld(installed: HeldDependency[], d: HeldDependency): boolean {
  return installed.some((i) => i.name === d.name && i.version === d.version);
}

/**
 * npm: the first of `admitting` (smallest first, at most HELD_CANDIDATES) whose held dependencies
 * (exact pins, narrow ranges: held-dependencies.ts) were judged clean; "unchecked" when one that
 * could not be judged comes first, "affected" when every one judged holds something affected.
 * Null (no gate) outside npm or without a batch lookup.
 *
 * When none is clean, the smallest one whose every affected dependency is a copy the installed
 * release `from` holds too (same package, same version) is taken, with what it carries over
 * (`carried`): it fixes this copy and brings in no advisory the project lacks. mocha 7.1.1 pins
 * the same diff, debug and js-yaml as the installed 7.1.0 and moves yargs-parser to its fix.
 */
async function heldCleanAdmitting(
  ctx: MoveContext,
  parent: string,
  facts: PackageReleaseFacts,
  admitting: Admitting[],
  from: string,
): Promise<{ kind: "clean"; release: Admitting; carried?: HeldDependency[] } | { kind: "unchecked" | "affected"; text: string } | null> {
  const query = ctx.intel.queryAdvisories?.bind(ctx.intel);
  if (ctx.ecosystem !== "npm" || !query || admitting.length === 0) return null;
  const candidates = admitting.slice(0, HELD_CANDIDATES);
  const judged = candidates.filter((c) => facts.heldSpecs?.[c.version]);
  const checks = judged.length > 0
    ? await heldAdvisories(ctx.sources, query, judged.map((c) => ({ key: c.version, specs: facts.heldSpecs![c.version] })), Date.now() + HELD_BUDGET_MS).catch(() => null)
    : new Map<string, HeldCheck>();
  for (const c of candidates) {
    if (!facts.heldSpecs?.[c.version]) return { kind: "clean", release: c }; // holds nothing at a fixed version
    const check = checks?.get(c.version);
    if (!check || check.status === "unchecked") {
      return { kind: "unchecked", text: `${parent} ${c.version} admits a clean ${ctx.pkg}, but whether what it holds (its exact pins and ranges) is affected could not be checked (${check?.status === "unchecked" ? check.reason : isOfflineMode() ? "live lookups are off: FOURDA_OFFLINE=true, so the registry and OSV.dev were not asked" : "the check did not finish"})` };
    }
    if (check.affected.length === 0) return { kind: "clean", release: c };
  }
  const last = candidates[candidates.length - 1].version;
  // Every one was read and judged: the words say what each holds (a pin, a range whose newest
  // release is affected), never "could not be read" (pre-publish round 10, W16).
  const affectedOf = (v: string) => (checks?.get(v) as { affected: HeldDependency[] } | undefined)?.affected ?? [];
  // What the installed release holds is judged the same way: an affected dependency it already
  // holds is carried over by a move, not brought in by it.
  const installedSpecs = facts.heldSpecs?.[from];
  const installed = installedSpecs
    ? (await heldAdvisories(ctx.sources, query, [{ key: from, specs: installedSpecs }], Date.now() + HELD_BUDGET_MS).catch(() => null))?.get(from)
    : undefined;
  if (installed?.status === "checked" && installed.affected.length > 0) {
    for (const c of candidates) {
      const affected = affectedOf(c.version);
      if (affected.some((d) => !alreadyHeld(installed.affected, d))) continue;
      // The rest of what it holds must be judged clean on its own: an affected dependency
      // answers a check before an unread one does (heldAdvisories).
      const rest = Object.fromEntries(Object.entries(facts.heldSpecs![c.version]).filter(([name]) => !affected.some((d) => d.name === name)));
      const others =
        Object.keys(rest).length === 0
          ? ({ status: "checked", affected: [] } as HeldCheck)
          : (await heldAdvisories(ctx.sources, query, [{ key: c.version, specs: rest }], Date.now() + HELD_BUDGET_MS).catch(() => null))?.get(c.version);
      if (others?.status === "checked" && others.affected.length === 0) return { kind: "clean", release: c, carried: affected };
    }
  }
  // Named first in the example: what a release brings in that the installed one does not hold.
  const broughtBy = (v: string) => (installed?.status === "checked" ? affectedOf(v).filter((d) => !alreadyHeld(installed.affected, d)) : []);
  const exampleOf = (v: string) => (broughtBy(v).length > 0 ? [...broughtBy(v), ...affectedOf(v).filter((d) => !broughtBy(v).includes(d))] : affectedOf(v));
  const all = candidates.flatMap((c) => affectedOf(c.version));
  // Only the first HELD_CANDIDATES admitting releases are judged: the words never claim more (final check).
  const cut = admitting.length > candidates.length ? ` (the first ${candidates.length} of ${admitting.length}; later ones were not checked)` : "";
  const span = candidates.length === 1 ? `the ${parent} release ${last}${cut}` : `every ${parent} release from ${candidates[0].version} to ${last}${cut}`;
  return { kind: "affected", text: `${span} that admits a clean ${ctx.pkg} ${heldVerb(all)} (${heldText(candidates[0].version, exampleOf(candidates[0].version))})` };
}

/** The smallest installable release of a parent above `from`, clear of its own advisories, whose requirement admits a clean version. */
function smallestAdmitting(
  ctx: MoveContext,
  facts: PackageReleaseFacts,
  from: string,
  history: RequirementHistory,
  dialect: RequirementDialect,
  ownClean: (version: string) => boolean,
): { version: string; requirement: string | null; peer: boolean; resolvesTo: string | null; keepsInstalled: boolean } | null {
  return admittingReleases(ctx, facts, from, history, dialect, ownClean, false)[0] ?? null;
}

/** The installable releases of a parent above `from` that pass `ownClean` and admit a clean version, smallest first; only the first unless `all`. */
function admittingReleases(
  ctx: MoveContext,
  facts: PackageReleaseFacts,
  from: string,
  history: RequirementHistory,
  dialect: RequirementDialect,
  ownClean: (version: string) => boolean,
  all: boolean,
): Array<{ version: string; requirement: string | null; peer: boolean; resolvesTo: string | null; keepsInstalled: boolean }> {
  const found: Array<{ version: string; requirement: string | null; peer: boolean; resolvesTo: string | null; keepsInstalled: boolean }> = [];
  const candidates = facts.versions
    .filter((v) => !isPrereleaseVersion(v, ctx.ecosystem) && compareVersions(v, from, ctx.ecosystem) > 0)
    .sort((a, b) => compareVersions(a, b, ctx.ecosystem));
  for (const version of candidates) {
    const entry = history[version];
    if (entry === undefined || !ownClean(version)) continue;
    const ok = admitsClean(ctx, entry.reqs, dialect);
    if (!ok) continue;
    found.push({ version, requirement: entry.reqs[0] ?? null, peer: entry.peer, ...ok });
    if (!all) break;
  }
  return found;
}

type ThroughHop =
  | { kind: "found"; version: string; brings: string | null; keepsParent: boolean; admitsAt: (version: string) => object | null }
  | { kind: "stuck"; text: string; outcome: StuckOutcome }
  | { kind: "malicious"; text: string };

/**
 * The smallest release of the declared dependency `lever`, clear of its own advisories, that
 * brings in a `parent` release clear of the parent's advisories whose requirement admits a
 * clean package: the lever's requirement on `parent` resolves (newest match) to it. `keepsParent`
 * when that requirement still admits the installed parent (an install keeps it; a refresh of
 * the parent follows). Stuck when every release was read and none does; null when not readable.
 * Candidates follow the fix-target withdrawal rule and "newest" is the highest stable release (8a/8b).
 */
async function throughRelease(
  ctx: MoveContext,
  lever: { name: string; version: string },
  parent: string,
  parentFrom: string,
  parentFacts: PackageReleaseFacts,
  parentHistory: RequirementHistory,
  dialect: RequirementDialect,
  parentClean: (version: string) => boolean,
): Promise<ThroughHop | null> {
  const [facts, history] = await Promise.all([
    ctx.sources.releaseFacts(ctx.ecosystem, lever.name).catch(() => null),
    ctx.sources.requirementHistory(ctx.ecosystem, lever.name, parent).catch(() => null),
  ]);
  if (!facts || !history) return null;
  const own = await ownClean(ctx, lever.name, facts, lever.version);
  if (own.unreadable.length > 0) return null; // #981 (b): unknown, never a release named
  if (own.maliciousAt(lever.version).length > 0) return { kind: "malicious", text: malwareText(lever.name, own.maliciousAt(lever.version)) };
  const newest = own.newest;
  if (!newest || compareVersions(lever.version, newest, ctx.ecosystem) >= 0) {
    const atLatest = !facts.latest || compareVersions(lever.version, facts.latest, ctx.ecosystem) >= 0;
    return { kind: "stuck", outcome: atLatest ? "latest" : "none_admits", text: atLatest ? `${lever.name} ${lever.version} is already its latest release` : `no ${lever.name} release above ${lever.version} is clear of ${lever.name}'s own advisories` };
  }
  const parentReleases = parentFacts.versions.filter((v) => !isPrereleaseVersion(v, ctx.ecosystem));
  const brought = (v: string, leverOk: (v: string) => boolean = own.clean): { brings: string; keepsParent: boolean } | null => {
    const entry = history[v];
    if (!entry || entry.reqs.length !== 1 || !leverOk(v)) return null;
    const req = { parent: lever.name, text: entry.reqs[0], dialect };
    const brings = parentReleases.filter((p) => requirementAdmits(req, p) === true).sort((a, b) => compareVersions(b, a, ctx.ecosystem))[0];
    if (!brings || compareVersions(brings, parentFrom, ctx.ecosystem) <= 0 || !parentClean(brings)) return null;
    const pkgReqs = parentHistory[brings];
    if (pkgReqs === undefined || admitsClean(ctx, pkgReqs.reqs, dialect) === null) return null;
    return { brings, keepsParent: requirementAdmits(req, parentFrom) === true };
  };
  const candidates = facts.versions
    .filter((v) => !isPrereleaseVersion(v, ctx.ecosystem) && compareVersions(v, lever.version, ctx.ecosystem) > 0)
    .sort((a, b) => compareVersions(a, b, ctx.ecosystem));
  for (const version of candidates) {
    const hit = brought(version);
    if (hit) return { kind: "found", version, ...hit, admitsAt: (v) => brought(v) };
  }
  // Parity decision 2 (pr-010), for a lever: a release that would bring the fix in, blocked only
  // by an advisory the installed lever does not have, is not offered, and the reason says which.
  const blocked = candidates.filter((v) => !own.clean(v) && own.cleanButIntroduced(v) && brought(v, own.cleanButIntroduced));
  if (blocked.length > 0) {
    const ids = [...new Set(blocked.flatMap((v) => own.introducedAt(v)))].sort();
    return { kind: "stuck", outcome: "introduces", text: `no ${lever.name} release is named: ${introducesText(ids).replace(/, so no release is named$/, "")}` };
  }
  const deprecated = facts.deprecatedLatest ? `${lever.name} is deprecated${registryQuote(lever.name, facts.deprecatedLatest)}, and ` : "";
  return { kind: "stuck", outcome: "none_admits", text: `${deprecated}no ${lever.name} release up to ${newest ?? "its latest"} brings in a ${parent} that admits a clean ${ctx.pkg}` };
}


/**
 * The lockfile's parents of one entry, from its parent index: built once per lockfile version and
 * shared by every step and call (lockfile-parents.ts). Re-parsing per step and re-walking the
 * whole file per lookup blocked the event loop for seconds (blind audit round 6).
 */
function parentsReader(ctx: MoveContext, lockfile: string): ((name: string, version: string) => ParentEdge[]) | null {
  if (ctx.readers.has(lockfile)) return ctx.readers.get(lockfile)!;
  const index = lockfileParentIndex(lockfile);
  const reader = index ? (n: string, v: string) => index.parents(n, v) : null;
  ctx.readers.set(lockfile, reader);
  return reader;
}

/**
 * Whether the manager of `lockfile` keeps every other holder's locked copy of a package when the
 * project's declaration of it moves: Yarn 1 keys an entry by each range and re-resolves only the
 * declared one (zustand, yarn 1.22.22, 2026-11-23); Yarn Berry and pnpm at a workspace root keep a
 * locked copy for an edge the step does not name (upgrade-planner-shared-copy.ts keepsLocked).
 */
function holdersKeepOld(lockfile: string): boolean {
  const format = lockfileParentIndex(lockfile)?.format;
  return format === "yarn" || format === "yarn-berry" || (format === "pnpm" && projectExists(path.join(path.dirname(lockfile), "pnpm-workspace.yaml")));
}

/** A requirement that admits only `version` itself ("2.0.0-rc.1", "=1.2.3"): no upgrade of the copy satisfies it. */
function exactPin(range: string | null, version: string): boolean {
  return range !== null && range.trim().replace(/^=\s*/, "").replace(/^v/, "") === version;
}

/**
 * The declared dependencies a parent moves through (the app's `Through`). `direct` only when the
 * lockfile has the project or a workspace member requiring it AND a manifest the plan read
 * declares it; `through` with EVERY declared dependency above it (walked to the first declared
 * one on each path), when the walk finishes within its bound; otherwise `unknown`, with why.
 * Treating "not found" as "direct" named `npm install <transitive>@v`, which adds a transitive
 * as a direct dependency (readiness review 2026-10-17, finding 1).
 */
function findRoute(ctx: MoveContext, lockfile: string, parent: string, version: string): Route {
  const read = parentsReader(ctx, lockfile);
  if (!read) return { kind: "unknown", why: "the lockfile could not be read" };
  const start = read(parent, version);
  if (start.some((e) => e.local)) {
    const dirs = localDeclarers(ctx, lockfile, start, parent, version);
    return dirs.length > 0 ? { kind: "direct", dirs } : { kind: "unknown", why: `no manifest this plan read declares ${parent} ${version}` };
  }
  if (start.length === 0) return { kind: "unknown", why: `the lockfile names no parent of ${parent} ${version}` };
  type Node = { name: string; version: string; adjacent: boolean; heldOver?: string };
  const found = new Map<string, Node & { dirs: string[] }>();
  const undeclared: string[] = [];
  const queue: Node[] = start.filter((e) => e.parentVersion !== null).map((e) => ({ name: e.parent, version: e.parentVersion!, adjacent: true }));
  const seen = new Set<string>([`${parent}@${version}`]);
  const keepsOld = holdersKeepOld(lockfile);
  while (queue.length > 0) {
    if (seen.size >= MAX_THROUGH_NODES) {
      return { kind: "unknown", why: `the walk up the lockfile stopped after ${MAX_THROUGH_NODES} entries before it reached every declared dependency above ${parent}` };
    }
    const node = queue.shift()!;
    const key = `${node.name}@${node.version}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const edges = read(node.name, node.version);
    if (edges.some((e) => e.local)) {
      const dirs = localDeclarers(ctx, lockfile, edges, node.name, node.version);
      if (dirs.length > 0) {
        if (!found.has(key)) found.set(key, { ...node, dirs });
        // Upgrading the declaration moves the project's own copy of it, not the one other installed
        // packages hold where their requirement pins it, or where their manager keeps their locked
        // entry (Yarn 1, Yarn Berry, a pnpm workspace root): that copy, and the path to the package
        // through it, stays. excalidraw v0.14.2 dev-docs: @docusaurus/core 2.0.0-rc.1 is declared and
        // also pinned "2.0.0-rc.1" by ten @docusaurus packages under preset-classic; after `yarn upgrade
        // @docusaurus/core@3.0.0` they kept core 2.x, wait-on 6.0.1 and axios 0.25.0 (lane p1, C3 D).
        for (const e of edges) {
          if (e.local || e.parentVersion === null || !(keepsOld || exactPin(e.range, node.version))) continue;
          queue.push({ name: e.parent, version: e.parentVersion, adjacent: false, heldOver: node.heldOver ?? `on this path ${e.parent} ${e.parentVersion} ${e.range ? `requires ${node.name} "${e.range}"` : `holds ${node.name} ${node.version}`}, so it keeps ${node.name} ${node.version}, which upgrading ${node.name} alone leaves in place` });
        }
        continue;
      }
      undeclared.push(key);
    }
    if (edges.length === 0) undeclared.push(key);
    for (const e of edges) if (!e.local && e.parentVersion !== null) queue.push({ name: e.parent, version: e.parentVersion, adjacent: false, ...(node.heldOver ? { heldOver: node.heldOver } : {}) });
  }
  if (undeclared.length > 0 || found.size === 0) {
    return { kind: "unknown", why: found.size === 0 ? `no declared dependency above ${parent} in the lockfile` : `${undeclared[0]} leads to no declared dependency` };
  }
  const levers = [...found.values()];
  return { kind: "through", levers: levers.slice(0, MAX_LEVERS), more: Math.max(0, levers.length - MAX_LEVERS) };
}

/**
 * One release per dependency across ALL rows (final release audit of 6.2.5, finding 4; readiness
 * review 2026-10-17, finding 2). NodeGoat named express-session 1.18.1 on the cookie row, 1.18.2 on
 * the on-headers row and 1.19.0 on its own row (and 1.18.1 still requires on-headers ~1.0.2,
 * which is vulnerable); xsv named crossbeam-channel 0.4.4 on its own row and 0.5.0 as a lever.
 *
 * Per declared dependency, the release is the highest of what its rows need (each lever's
 * release, its own row's target) that
 * - crosses no major the installed version is not already crossed by a row's only fix (a row
 *   whose only fix is across a major makes the release breaking, and it is flagged);
 * - no advisory of the dependency affects (the predicate dependency_check decides by);
 * - still brings in every lever's fix (each lever's own check at that release).
 * Every row that names the dependency then gives that release and that command, and everything
 * derived from the release is recomputed at it (the parent's requirement and resolvesTo, the
 * refresh that follows or not: 7b). A dependency for which no release passes is left as it is,
 * and its rows say why.
 *
 * The advisory lookups are bounded (RECONCILE_BUDGET_MS); a release that could not be checked in
 * time is not chosen, and nothing is written after the budget runs out.
 */
/** Looks up what a raised npm release holds (undefined: it could not be asked). Writes nothing: the caller applies it within its budget. */
async function raisedHolds(own: FixPathStep, release: string, liveIntel: Intel, sources: ReturnType<Intel["getFixPathSources"]>, deadline: number): Promise<HeldCheck | undefined> {
  const query = liveIntel.queryAdvisories?.bind(liveIntel);
  const facts = sources ? await sources.releaseFacts("npm", own.package).catch(() => null) : null;
  const specs = facts?.heldSpecs?.[release];
  if (facts?.heldSpecs && !specs) return { status: "checked", affected: [] };
  if (sources && query && specs) return (await heldAdvisories(sources, query, [{ key: release, specs }], Math.min(deadline, Date.now() + HELD_BUDGET_MS)).catch(() => null))?.get(release);
  return undefined;
}

/** Judges what a raised npm release holds: clean, it is checked against every advisory; else NOT CHECKED or not a clean fix, with the reason. */
function judgeRaisedHolds(own: FixPathStep, release: string, check: HeldCheck | undefined | "late"): void {
  if (check !== "late" && check?.status === "checked" && check.affected.length === 0) {
    own.fixPathChecked = "all_advisories";
    return;
  }
  // Not clean, or not judged: the target is withheld downstream (withholdUnconfirmedTargets).
  own.fixPathChecked = "installed_advisories_only";
  const why = check === "late" ? "the planner's time budget ran out before it finished" : check?.status === "unchecked" ? check.reason : "the registry or OSV.dev could not be asked";
  own.reasons.push(
    check !== "late" && check?.status === "checked"
      ? `${heldText(release, check.affected)}: installing ${release} installs them, so ${release} is NOT a clean fix: confirm a release with dependency_check before pinning it`
      : `whether the dependencies ${release} holds are affected was NOT CHECKED (${why}): confirm it with dependency_check before pinning it`,
  );
}

/**
 * Go, crates.io, PyPI: each direct upgrade's final target (after reconcileDirectTargets raised it)
 * judged by what that release itself requires, as dependency_check judges it: gin v1.9.1's go.mod
 * requires old x/crypto, x/net and protobuf, so "upgrade to v1.9.1" is not a clean fix. A target
 * whose requirements carry advisories, or could not be read, is no longer checked against every
 * advisory (its targetVersion is withheld downstream) and its reasons say which, how many and what
 * to raise, or that they were not examined. One advisory lookup for all of them, at most
 * MAX_REQUIRED_TARGETS per call (required-targets.ts), within the call's budget.
 */
export async function judgeDirectRequirements(steps: FixPathStep[], liveIntel: Intel, budgetMs = tailBudget(HELD_BUDGET_MS)): Promise<void> {
  const sources = liveIntel.getFixPathSources();
  const query = liveIntel.queryAdvisories?.bind(liveIntel);
  if (!sources || !query || !liveIntel.getReleaseSources) return;
  const rows = steps.filter(
    (s) => s.scope === "direct" && s.action === "upgrade_direct" && s.targetVersion && s.fixPathChecked === "all_advisories" && isRequirementEcosystem(s.ecosystem),
  );
  if (rows.length === 0) return;
  const items = rows.map((s, i) => ({ key: String(i), ecosystem: s.ecosystem, name: s.package, clean: { target: s.targetVersion } as FixTargetResult }));
  const judged = await withRequiredTargets(
    requirementSources(liveIntel.getReleaseSources(), sources),
    query,
    items,
    Date.now() + budgetMs,
    selectedGoModules([...liveIntel.getResolvedDeps(), ...(liveIntel.getAuditDeps?.() ?? [])]),
    // Each package's own project's Python, as dependency_check judges it.
    rows.some((s) => s.ecosystem === "PyPI") ? projectPythons(liveIntel.getPythonProjects?.() ?? [], liveIntel.getProjectRoot() ?? process.cwd()).coversOf : null,
  );
  for (const [key, clean] of judged) {
    const step = rows[Number(key)];
    const words = requiresNote(clean, step.ecosystem);
    if (!words) continue;
    step.reasons.push(words);
    // Go minimums are a caveat on a kept target; a crates.io or PyPI requirement that is affected or not examined withholds it.
    if (!targetCheckedAll(clean)) step.fixPathChecked = "installed_advisories_only";
  }
}

/** At most this many raised releases' held checks run at once (pre-publish round 10, W16). */
const RAISED_HOLDS_CONCURRENCY = 4;

export async function reconcileDirectTargets(steps: FixPathStep[], inputs: FixPathInput[], liveIntel: Intel, budgetMs = tailBudget(RECONCILE_BUDGET_MS)): Promise<void> {
  await reconcileTargets(steps, inputs, liveIntel, budgetMs);
  // The releases are final here: an npm lever release is judged by what it holds, and a Cargo
  // upgrade whose target lacks a feature the manifest enables is not a command alone.
  await withLeverHolds(steps, liveIntel, Date.now() + tailBudget(HELD_BUDGET_MS));
  await withCargoFeatures(steps, liveIntel);
  // A range command installs the release its package manager picks: that release is checked as the
  // target was, or the command names the target exactly (upgrade-planner-installs.ts).
  await withInstalledReleases(steps, liveIntel, Date.now() + tailBudget(INSTALLS_BUDGET_MS));
  // Packages released together at one version are not split across majors (upgrade-planner-lockstep.ts).
  withLockstepFamilies(steps, liveIntel);
  // A direct upgrade moves only the project's own copy: copies other packages keep are said (upgrade-planner-shared-copy.ts).
  // Beside it, the own peer ranges of every release a step installs, which run_order's peer rule reads
  // (upgrade-plan-peers.ts): read at the same time, so a first call on a cold cache waits for neither twice.
  const deadline = Date.now() + withinCallBudget(HELD_BUDGET_MS, Math.max(2000, PLAN_TAIL_RESERVE_MS));
  await Promise.all([withSharedCopies(steps, inputs, liveIntel, deadline), readTargetPeers(steps, liveIntel.getFixPathSources(), deadline)]);
}

async function reconcileTargets(steps: FixPathStep[], inputs: FixPathInput[], liveIntel: Intel, budgetMs: number): Promise<void> {
  const deadline = Date.now() + budgetMs;
  const sources = liveIntel.getFixPathSources();
  const key = (eco: string, name: string, version: string) => `${eco}\0${name}\0${version}`;
  type Use = { step: FixPathStep; lever: ParentLever; upgrade: ParentUpgrade };
  const leversOf = new Map<string, { eco: string; name: string; version: string; uses: Use[] }>();
  for (const s of steps) {
    for (const u of s.parentUpgrades ?? []) {
      for (const lever of u.levers) {
        if (!lever.to) continue;
        const k = key(s.ecosystem, lever.name, lever.version);
        const entry = leversOf.get(k) ?? { eco: s.ecosystem, name: lever.name, version: lever.version, uses: [] };
        entry.uses.push({ step: s, lever, upgrade: u });
        leversOf.set(k, entry);
      }
    }
  }
  if (leversOf.size === 0) return;
  const ownRows = new Map<string, FixPathStep>();
  for (const s of steps) {
    if (s.scope === "direct" && s.action === "upgrade_direct" && s.currentVersion && s.targetVersion && leversOf.has(key(s.ecosystem, s.package, s.currentVersion))) {
      ownRows.set(key(s.ecosystem, s.package, s.currentVersion), s);
    }
  }
  const fixRow = (s: FixPathStep) => inputs.some((i) => i.step === s);

  // Look up, bounded, then write: nothing is written once the budget has run out.
  const looked = await withTimeout(
    Promise.all(
      [...leversOf.values()].map(async (d) => {
        const [listed, facts] = sources
          ? await Promise.all([sources.packageAdvisories(d.eco as OsvEcosystem, d.name).catch(() => null), sources.releaseFacts(d.eco as OsvEcosystem, d.name).catch(() => null)])
          : [null, null];
        // Blind audit round 5: only a list the batch query confirms calls a release clean (batch-confirm.ts).
        const advisories = listed && (await listConfirmed(liveIntel.queryAdvisories?.bind(liveIntel), listed, d.eco as OsvEcosystem, d.name, [d.version], Date.now() + LIST_CONFIRM_MS)) ? listed : null;
        // The one clean-release predicate (#981), over the dependency's own release list.
        return [key(d.eco, d.name, d.version), advisories ? cleanReleases(advisories, d.eco, facts?.versions ?? [], d.version) : null] as const;
      }),
    ),
    budgetMs,
    null,
  );
  const advisoriesOf = new Map<string, ReturnType<typeof cleanReleases> | null>(looked ?? []);

  const lifted = new Map<ParentUpgrade, Map<string, string>>();
  const raised: Array<{ own: FixPathStep; release: string }> = [];
  const notes = new Map<FixPathStep, string[]>();
  const note = (s: FixPathStep, text: string) => pushTo(notes, s, text);
  for (const [k, d] of leversOf) {
    const own = ownRows.get(k);
    const eco = d.eco;
    const cmp = (a: string, b: string) => compareVersions(a, b, eco);
    const needs = [...d.uses.map((u) => u.lever.to!), ...(own && fixRow(own) ? [own.targetVersion!] : [])];
    // The releases its rows NEED: each lever's, and its own row's when that row is a fix (the app's
    // row_target). A freshness row's newest release is not a need: it follows the release chosen.
    const candidates = [...new Set(needs)].sort((a, b) => cmp(b, a));
    const majorNeed = needs.filter((n) => isMajor(d.version, n));
    const minimum = needs.reduce((m, n) => (cmp(n, m) > 0 ? n : m), needs[0]);
    const advisories = advisoriesOf.get(k);
    // Without the dependency's advisories, only a release this plan already checked (its own
    // vulnerable row's verified target) can be chosen.
    const verified = new Set(own && fixRow(own) ? [own.targetVersion!] : []);
    const allowed = (c: string) => {
      if (cmp(c, minimum) < 0) return false;
      if (isMajor(d.version, c) && !majorNeed.some((n) => !isMajor(n, c))) return false;
      if (advisories) {
        if (!advisories.clean(c)) return false;
      } else if (!verified.has(c)) {
        return false;
      }
      return d.uses.every((u) => cmp(c, u.lever.to!) === 0 || (cmp(c, u.lever.to!) > 0 && (LEVER_ADMITS.get(u.lever)?.(c) ?? null) !== null));
    };
    const release = candidates.find(allowed) ?? null;
    if (!release && own && !advisories && cmp(minimum, own.targetVersion!) > 0) {
      own.reasons.push(
        `${own.package} ${own.targetVersion} still requires a vulnerable ${[...new Set(d.uses.map((u) => u.step.package))].join(", ")}; ${minimum} admits a clean version, but it could not be checked against ${own.package}'s own advisories in time`,
      );
      continue;
    }
    if (!release) {
      const named = [...new Set(d.uses.map((u) => `${u.lever.to} (${u.step.package} row)`))];
      for (const u of d.uses) {
        note(u.step, `${d.name} has no one release for every row that names it: ${named.join(", ")}${own ? `, and ${own.targetVersion} on its own row` : ""}; no single release ${advisories === null || advisories === undefined ? "could be checked against its advisories in time" : "is clear of its advisories and brings each fix in without crossing a further major"}`);
      }
      continue;
    }
    // Its own row.
    if (own && own.targetVersion !== release) {
      const old = own.targetVersion!;
      const why = fixRow(own)
        ? `${own.package} ${old} still requires a vulnerable ${[...new Set(d.uses.filter((u) => cmp(u.lever.to!, old) > 0).map((u) => u.step.package))].join(", ")}`
        : `${old} is its newest release, but the rows that name ${own.package} need ${release}`;
      own.reasons.push(
        `${release}, not ${old}: one release of ${own.package} for every row that names it (${why}); no advisory of ${own.package} affects ${release}${isMajor(old, release) ? `, a major upgrade from ${old}` : ""}`,
      );
      // A row's only fix across a major raises the row, flagged, never silently (the 4DA lead, 2026-10-18).
      if (isMajor(old, release)) {
        const children = [...new Set(d.uses.filter((u) => u.lever.to === release && isMajor(d.version, release)).map((u) => u.step.package))];
        if (children.length > 0) own.reasons.push(`the only release of ${own.package} that fixes ${children.join(", ")} is ${release}, a major upgrade`);
      }
      if (!fixRow(own) && cmp(old, release) > 0) own.latestVersion = old;
      setTarget(own, release);
      if (own.latestVersion === own.targetVersion) delete own.latestVersion;
      // npm: the raised release is a fix only once what it holds is judged too. par 1.0.1 required
      // child "^1.0.0" with every 1.x affected, and a raise past it was named on its own advisories
      // alone; now it is checked against every advisory only when its held dependencies are clean
      // (pre-publish round 10, W13). Judged after this loop, all at once and within the budget
      // (pre-publish round 10, W16): awaited here, one row at a time and 5 s each, they outran it.
      if (eco === "npm") raised.push({ own, release });
      let input = inputs.find((i) => i.step === own);
      if (!input) {
        const first = firstProjects(declaredDirs(liveIntel, eco, own.package, own.currentVersion!), liveIntel.getProjectRoot() ?? process.cwd());
        input = { step: own, fixes: [], sourceDirs: first.dirs };
        leaveProjectsOut(own, first.more);
      }
      withUpgradeCommands(input, liveIntel);
      // Go: the go-directive note is about the final target; one written for the target it replaced is dropped.
      if (eco === "Go" && sources) {
        const was = `${own.package} v${old.replace(/^v/, "")}`;
        own.reasons = own.reasons.filter((r) => !(r.includes(was) && GO_DIRECTIVE_REASON.test(r)));
        await withGoDirective(input, sources);
      }
    }
    // Every lever that names it.
    for (const u of d.uses) {
      if (u.lever.to === release) continue;
      const lifts = lifted.get(u.upgrade) ?? new Map<string, string>();
      lifts.set(d.name, release);
      lifted.set(u.upgrade, lifts);
      note(u.step, `${d.name} ${release}, not ${u.lever.to}: one release of ${d.name} for every row that names it${own ? ", its own row included" : ""}, and ${release} also brings this fix in`);
    }
  }

  // The raised releases' held checks, bounded in number and by what is left of the budget: one that
  // did not finish is NOT CHECKED and its target withheld, never clean (pre-publish round 10, W16).
  const checks = new Array<HeldCheck | undefined | "late">(raised.length).fill("late");
  let next = 0;
  const worker = async () => {
    while (next < raised.length) {
      const i = next++;
      const left = deadline - Date.now();
      if (left <= 0) return;
      checks[i] = await withTimeout<HeldCheck | undefined | "late">(raisedHolds(raised[i].own, raised[i].release, liveIntel, sources, deadline), left, "late");
    }
  };
  if (raised.length > 0) await Promise.all(Array.from({ length: Math.min(RAISED_HOLDS_CONCURRENCY, raised.length) }, worker));
  for (const [i, r] of raised.entries()) judgeRaisedHolds(r.own, r.release, checks[i]);

  // Re-render each lifted move at its new releases, replacing its text where the step says it.
  for (const s of steps) {
    for (const u of s.parentUpgrades ?? []) {
      const lifts = lifted.get(u);
      const move = MOVES.get(u);
      if (!lifts || !move) continue;
      const before = move.text;
      const after = move.render(lifts);
      if (after === null) continue;
      s.reasons = s.reasons.map((r) => r.split(before).join(after));
      MOVES.set(u, { text: after, render: move.render });
    }
  }
  for (const [s, texts] of notes) {
    for (const t of texts) if (!s.reasons.includes(t)) s.reasons.push(t);
  }
}


/**
 * How to force one transitive version, per lockfile format, in the project whose lockfile it is:
 * `dir` is that lockfile's directory relative to the root. An override is read only beside the
 * lockfile (the workspace root), so outside the root the snippet names the file and where to
 * install: a root snippet changed nothing in zustand's examples/demo.
 */
export function overrideHint(format: LockfileFormat, name: string, target: string, dir = "."): string {
  const file = (manifest: string) => (dir === "." ? manifest : `${dir}/${manifest}`);
  const there = dir === "." ? "" : ` in ${dir}`;
  switch (format) {
    case "package-lock":
      return `npm: add "overrides": { "${name}": "${target}" } to ${file("package.json")} (npm 8.3+), then npm install${there}`;
    case "pnpm":
      return `pnpm: add "pnpm": { "overrides": { "${name}": "${target}" } } to ${file("package.json")} (or overrides: in ${file("pnpm-workspace.yaml")}), then pnpm install${there}`;
    case "yarn":
    case "yarn-berry":
      return `yarn: add "resolutions": { "${name}": "${target}" } to ${file("package.json")}, then yarn install${there}`;
    case "bun":
      return `bun: add "overrides": { "${name}": "${target}" } to ${file("package.json")}, then bun install${there}`;
    case "cargo":
      return `Cargo cannot select a version outside the parent's requirement; point [patch.crates-io] ${name} at a fork or path that carries the fix${dir === "." ? "" : ` (in ${file("Cargo.toml")})`}`;
  }
}

/** overrideHints, with the same snippet recorded as commands where a plain command writes it (upgrade-plan-overrides.ts). */
function recordedOverrideHints(step: FixPathStep, verdicts: Array<{ lockfile: string; verdict: { format: LockfileFormat } }>, name: string, target: string, root: string, scope: OverrideScope | null): string {
  const lockfiles = [...new Map(verdicts.map((v) => [v.lockfile, { format: v.verdict.format, dir: relativeDir(path.dirname(v.lockfile), root) }])).values()];
  recordOverrideCommands(step, lockfiles, root, name, target, scope && scope.others.length > 0 && scope.parents.length > 0 ? scope.parents : null);
  return overrideHints(verdicts, name, target, root, scope);
}

/** One override snippet per lockfile the step's copies are in, each naming that lockfile's project. */
function overrideHints(verdicts: Array<{ lockfile: string; verdict: { format: LockfileFormat } }>, name: string, target: string, root: string, scope: OverrideScope | null = null): string {
  return [...new Set(verdicts.map((v) => scopedOverrideHint(v.verdict.format, name, target, relativeDir(path.dirname(v.lockfile), root), scope)))].join("; ");
}

/** The vulnerable copy's own parents, and the other versions of the package the lockfile holds. */
interface OverrideScope {
  parents: string[];
  others: string[];
}

/**
 * An exact override replaces the requirement of EVERY copy of the package: http-server's
 * `"cross-spawn": "6.0.6"` forced the 7.0.6 copies under foreground-child and
 * istanbul-lib-processinfo (which require ^7) down to 6.0.6. When the lockfile holds other versions,
 * the snippet is scoped to the vulnerable copy's parents where the tool can scope one (npm nested
 * `overrides`, pnpm `parent>name`, Yarn classic `parent/name`); for Yarn Berry and Bun it says which
 * copies the override also forces.
 */
function scopedOverrideHint(format: LockfileFormat, name: string, target: string, dir: string, scope: OverrideScope | null): string {
  if (!scope || scope.others.length === 0 || scope.parents.length === 0) return overrideHint(format, name, target, dir);
  const file = dir === "." ? "package.json" : `${dir}/package.json`;
  const there = dir === "." ? "" : ` in ${dir}`;
  const others = `${name} ${scope.others.join(", ")}`;
  const scoped = `scoped to ${scope.parents.join(", ")}: a bare "${name}" entry would also force ${others}, which this lockfile holds too, to ${target}`;
  switch (format) {
    case "package-lock":
      return `npm: add "overrides": { ${scope.parents.map((p) => `"${p}": { "${name}": "${target}" }`).join(", ")} } to ${file} (npm 8.3+), then npm install${there} (${scoped})`;
    case "pnpm":
      return `pnpm: add "pnpm": { "overrides": { ${scope.parents.map((p) => `"${p}>${name}": "${target}"`).join(", ")} } } to ${file}, then pnpm install${there} (${scoped})`;
    case "yarn":
      return `yarn: add "resolutions": { ${scope.parents.map((p) => `"${p}/${name}": "${target}"`).join(", ")} } to ${file}, then yarn install${there} (${scoped})`;
    default:
      return `${overrideHint(format, name, target, dir)} (it applies to every copy: it also forces ${others}, which this lockfile holds too, to ${target}; check they run on it)`;
  }
}

/** The scope of an override for one step: its copy's parents in each lockfile, and the package's other installed versions there. */
function overrideScope(liveIntel: Intel, verdicts: Array<{ lockfile: string }>, indexes: Map<string, { parents(name: string, version: string): ParentEdge[] } | null>, name: string, installed: string, sourceDirs: string[]): OverrideScope | null {
  const edges = verdicts.flatMap((v) => indexes.get(v.lockfile)?.parents(name, installed) ?? []);
  if (edges.length === 0 || edges.some((e) => e.local || e.bundled)) return null;
  const dirs = new Set(sourceDirs.map((d) => path.resolve(d).toLowerCase()));
  const others = [
    ...new Set(
      (liveIntel.getAuditDeps?.() ?? [])
        .filter((d) => d.ecosystem === "npm" && d.name === name && d.version && d.version !== installed && (d.sourceDirs ?? []).some((s) => dirs.has(path.resolve(s).toLowerCase())))
        .map((d) => d.version!),
    ),
  ].sort((a, b) => compareVersions(a, b, "npm"));
  return { parents: [...new Set(edges.map((e) => e.parent))].sort(), others };
}

/** Whether release `version` of a lever still brings its row's fix in; null when that is not known for this lever. */
export function leverBringsAt(lever: ParentLever, version: string): boolean | null {
  const admits = LEVER_ADMITS.get(lever);
  return admits ? admits(version) !== null : null;
}

/** What release `version` of a lever brings in, as the move worked it out; undefined when not known for this lever, null when it does not bring the fix in. */
export interface LeverBrings {
  /** Through a transitive parent: the parent release it brings in (null: it no longer brings the parent in). */
  brings?: string | null;
  /** Through a transitive parent: its requirement still admits the installed parent, which an install keeps. */
  keepsParent?: boolean;
  /** The parent itself: its requirement on the package (null: it no longer depends on it). */
  requirement?: string | null;
  resolvesTo?: string | null;
  /** The parent itself: its requirement still admits the installed copy, which an install keeps. */
  keepsInstalled?: boolean;
}
export function leverAt(lever: ParentLever, version: string): LeverBrings | null | undefined {
  const admits = LEVER_ADMITS.get(lever);
  return admits ? ((admits(version) as LeverBrings | null) ?? null) : undefined;
}

/**
 * Re-render a parent upgrade with its levers at the releases in `lifts`, rewriting the step's words
 * where they say it (as reconcileDirectTargets does). False, and nothing changed, when a lifted
 * release no longer brings the fix in or the move was not rendered here.
 */
export function liftMove(step: FixPathStep, upgrade: ParentUpgrade, lifts: ReadonlyMap<string, string>): boolean {
  const move = MOVES.get(upgrade);
  if (!move) return false;
  const after = move.render(lifts);
  if (after === null) return false;
  step.reasons = step.reasons.map((r) => r.split(move.text).join(after));
  MOVES.set(upgrade, { text: after, render: move.render });
  return true;
}
