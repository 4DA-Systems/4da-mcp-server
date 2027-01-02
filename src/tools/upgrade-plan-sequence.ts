// SPDX-License-Identifier: Apache-2.0
/**
 * The plan as data: every command a row tells the developer to run, as `{ dir, run }`.
 *
 * `commands` is taken from the same row fields the row's sentences are built from (the direct
 * upgrade, the lockfile refresh, the parent's levers and the refresh after them, the reinstall, a
 * compiled requirements file's re-compile), after every pass that rewrites them, so the data and
 * the words never disagree. `dir` is project-relative, "." for the root. A compound command is one
 * entry per command, in order. A step the developer does by hand (deleting yarn.lock or bun.lock
 * entries, editing a manifest) is not a command: it stays in the row's reasons and
 * `upgradeInstructions`, and `commands` holds only what can be run. An override that does not
 * cross a major of what its parents declare is a command where one writes it exactly
 * (`npm pkg set "overrides.<name>=<version>"`, then the install: upgrade-plan-overrides.ts).
 */

import * as path from "node:path";
import { pushAll } from "../array-utils.js";
import { normalizePythonName } from "../live/lockfile-parsers-pygo.js";
import { pypiCompileCommand } from "../live/pypi-advice.js";
import type { ReleaseMetadataSource } from "../live/release-metadata.js";
import { isShellSafeDir, isShellSafeName, isShellSafeVersion, unsafeDirLabel } from "../live/shell-safe.js";
import { computeSemverDistance } from "../live/semver-utils.js";
import { compareVersions } from "../live/version-compare.js";
import { goJointTargets, type GoJoint } from "./upgrade-plan-go-joint.js";
import { pythonRelocks, type PyJoint, type PyRelock } from "./upgrade-plan-py-joint.js";
import { moreRowsHint, stepNumbers } from "./plan-row-limit.js";
import { overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { peerConflictReader, type PeerContext } from "./upgrade-plan-peers.js";
import { npmLockfileOf } from "./upgrade-planner-members.js";
import { pushTo } from "../live/push-to.js";

export interface PlanCommand {
  /** Project-relative directory the command runs in; "." for the root. */
  dir: string;
  run: string;
}

interface CommandField {
  dir: string;
  command: string;
}

/** The row fields read here: a structural subset of upgrade_planner's row. */
export interface CommandRow {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  targetVersion: string | null;
  refreshCommands?: CommandField[];
  upgradeCommands?: CommandField[];
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  parentUpgrades?: Array<{ levers: Array<{ commands?: CommandField[] }>; refreshCommands?: CommandField[] }>;
  installFix?: string;
  /** The requirement package.json writes that the lockfile's version does not meet: the reinstall resolves it again. */
  reinstallResolvesTo?: string;
  commands?: PlanCommand[];
  action?: string;
  /** True when the row's target crosses a major (an override then forces it past what its parents were written for). */
  breaking?: boolean;
}

/**
 * The hand-edit steps live/fix-paths.ts `manualRefreshSteps` writes where a lockfile has no refresh
 * command (Yarn 1, Bun): instructions, never commands.
 */
const MANUAL_STEP = /^(?:delete every yarn\.lock entry |delete the .+ entries from bun\.lock|refresh this package's (?:yarn|bun)\.lock entries by hand)/;

export function isManualStep(text: string): boolean {
  return MANUAL_STEP.test(text);
}

const YARN_RESOLUTION_STEP = /^npm pkg set "resolutions\.[^"=]+=[^"]+"(?: && npm pkg set "resolutions\.[^"=]+=[^"]+")* && yarn install$/;

/** One command per entry: `a && b` (the Cargo pre-update before `--precise`) is two, run in order. */
function splitCompound(command: string): string[] {
  // A Yarn classic resolution and its install stay one step: a `yarn upgrade` placed between them
  // fails with "Outdated lockfile" (hyper v3.4.1 app/, lane p1 round 2; upgrade-plan-overrides.ts).
  if (YARN_RESOLUTION_STEP.test(command)) return [command];
  return command
    .split(" && ")
    .map((c) => c.trim())
    .filter((c) => c.length > 0);
}

export interface CommandContext {
  /** The project root the row's directories are relative to. */
  root: string;
  /** Where node_modules drifted from the lockfile, for a reinstall row (relative directories). */
  installDirs?: string[];
}

/**
 * The commands of one row, in the order the row gives them: the direct upgrade; then every lever
 * of every blocking parent, then the refreshes that follow them (a refresh runs on the tree the
 * levers leave); then the row's own refresh; then the reinstall.
 */
export function rowCommands(row: CommandRow, ctx: CommandContext): PlanCommand[] {
  const out: PlanCommand[] = [];
  const add = (dir: string, command: string) => {
    // A directory whose name is not a plain path gets no command (audit 2026-11-25 B-B1): the row's reasons say it in words.
    if (isManualStep(command) || !isShellSafeDir(dir)) return;
    for (const run of splitCompound(command)) if (!out.some((c) => c.dir === dir && c.run === run)) out.push({ dir, run });
  };
  for (const c of row.upgradeCommands ?? []) add(c.dir, c.command);
  for (const u of row.parentUpgrades ?? []) for (const l of u.levers) for (const c of l.commands ?? []) add(c.dir, c.command);
  for (const u of row.parentUpgrades ?? []) for (const c of u.refreshCommands ?? []) add(c.dir, c.command);
  for (const c of row.refreshCommands ?? []) add(c.dir, c.command);
  for (const c of compiledCommands(row, ctx.root)) add(c.dir, c.command);
  if (row.action !== "override_or_replace" || row.breaking !== true) for (const c of overrideCommandsOf(row)) add(c.dir, c.command);
  if (row.installFix) for (const dir of ctx.installDirs && ctx.installDirs.length > 0 ? ctx.installDirs : ["."]) add(dir, row.installFix);
  return out;
}

/**
 * A PyPI row whose pin sits in a compiled requirements file: the re-compile its instruction names
 * (`uv pip compile ... --upgrade-package "x==v"`), from the same reader the instruction is worded by.
 */
function compiledCommands(row: CommandRow, root: string): CommandField[] {
  if (row.ecosystem !== "PyPI" || !row.upgradeInstructions || !row.currentVersion || !row.targetVersion) return [];
  const out: CommandField[] = [];
  for (const i of row.upgradeInstructions) {
    const command = pypiCompileCommand(path.resolve(root, i.dir), row.package, row.currentVersion, row.targetVersion);
    if (command && i.instruction.includes(command)) out.push({ dir: i.dir, command });
  }
  return out;
}

/** Set `commands` on every row (possibly empty: the row's reasons then say why nothing is run). */
export function attachCommands<R extends CommandRow>(rows: R[], ctx: (row: R) => CommandContext): void {
  for (const r of rows) r.commands = rowCommands(r, ctx(r));
}

// ---------------------------------------------------------------------------
// run_order: the rows shown as one script, ordered so that no step lowers what is installed or
// what an earlier step sets (called safe to run only when every row shown was checked in the call)
// ---------------------------------------------------------------------------

export interface RunOrderStep {
  n: number;
  dir: string;
  run: string;
  /** The packages this step moves across a major version (a 0.x minor counts), from the installed version the rows read. */
  crosses_major?: MajorCrossing[];
  /** With crosses_major: what to read before running this step. */
  review?: string;
  /** Project-relative files the step changes (upgrade-plan-protocol.ts). */
  changes?: string[];
  /** How to put back what the step can leave edited when it fails (upgrade-plan-protocol.ts); absent when a failure writes nothing. */
  if_it_fails?: string;
  /** "ecosystem:package" of the rows this step serves. */
  fixes: string[];
}

/** The row fields the sequencer reads: a structural subset of upgrade_planner's row. */
export interface SequencedRow extends CommandRow {
  action: string;
  reasons: string[];
  parentUpgrades?: Array<{
    /** The transitive parent the levers move (vite, for esbuild's row). */
    parent?: string;
    levers: Array<{ name: string; version: string; to: string | null; commands?: CommandField[]; instructions?: unknown[]; sameCommandsAs?: string }>;
    refreshCommands?: CommandField[];
  }>;
  commands: PlanCommand[];
  /** Whether run_order counts this row as fixed by its steps (sequencePlan writes it on every row). */
  in_run_order?: boolean;
  /** The advisories no release fixes that still affect the row's target: its step runs, and the row is not counted as fixed. */
  remainsAffectedBy?: string[];
}

/** Whether the row's target is still affected by an advisory no release fixes: a scan after its step still lists the copy. */
const staysListed = (r: SequencedRow) => (r.remainsAffectedBy?.length ?? 0) > 0;

/** How the reason starts on a row whose step runs and does not clear every advisory. */
export const STAYS_LISTED_START = "The step for this row is in run_order because it clears the advisories a release fixes; it does not clear ";

/**
 * Whether the row's commands are its whole fix: no part of it is a hand edit (a yarn.lock or
 * bun.lock edit, a manifest edit, a lever with no command). A row that is partly by hand is left
 * out of run_order, which never claims to serve a row it does not finish.
 */
function wholeByCommand(r: SequencedRow): boolean {
  if (r.commands.length === 0) return false;
  const refreshes = [...(r.refreshCommands ?? []), ...(r.parentUpgrades ?? []).flatMap((u) => u.refreshCommands ?? [])];
  // A hand refresh is covered where the row's resolution commands run in that directory (upgrade-plan-runnable.ts).
  const resolved = new Set(overrideCommandsOf(r).map((c) => c.dir));
  if (refreshes.some((c) => isManualStep(c.command) && !resolved.has(c.dir))) return false;
  if ((r.upgradeInstructions ?? []).some((i) => !resolved.has(i.dir) && !r.commands.some((c) => c.dir === i.dir && i.instruction.includes(c.run)))) return false;
  return (r.parentUpgrades ?? []).every((u) => u.levers.every((l) => l.to === null || Boolean(l.commands?.length) || l.sameCommandsAs !== undefined));
}

/** What a command does, read from the forms live/fix-paths.ts and its neighbours write. */
type Parsed =
  | { kind: "set"; tool: string; pkg: string; version: string; flags: string }
  | { kind: "refresh"; tool: string; pkg: string }
  | { kind: "goget"; mods: Array<{ module: string; version: string }> }
  | { kind: "tidy" }
  | { kind: "vendor" }
  | { kind: "precise"; pkg: string; from: string; to: string }
  | { kind: "pre"; specs: string[] }
  | { kind: "compile"; head: string; upgrades: Array<{ pkg: string; version: string }> }
  | { kind: "uvlock"; pkg: string; version: string | null }
  | { kind: "reinstall" }
  | { kind: "other" };

const SPEC = String.raw`"?((?:@[^/\s"@]+\/)?[^@\s"]+)@[=^~]?([^"\s]+)"?`;
const SET_FORMS: Array<[RegExp, string]> = [
  // `--workspaces=false`: a lockfile inside a workspace member (upgrade-plan-nested-lockfiles.ts).
  [new RegExp(`^npm install ${SPEC}(?: --save-exact)?(?: --workspaces=false)?$`), "npm"],
  [new RegExp(`^pnpm up ${SPEC}$`), "pnpm"],
  // `--dev`: a Berry root `yarn add` for a dev dependency the manifest also lists as a peer (fix-paths.ts berryAddFlag).
  [new RegExp(`^yarn (?:upgrade|up|add) ${SPEC}(?: --dev)?$`), "yarn"],
];
const REFRESH_FORMS: Array<[RegExp, string]> = [
  [/^npm update (\S+)(?: --workspaces=false)?$/, "npm"],
  // `--depth Infinity --no-save`: every edge of a copy pnpm keeps at a workspace root (upgrade-planner-shared-copy.ts).
  [/^pnpm update (?:-r )?(\S+) (?:--no-save|--depth Infinity(?: --no-save)?)$/, "pnpm"],
  [/^yarn (?:upgrade|up -R) (\S+)$/, "yarn"],
  [/^uv lock --upgrade-package (\S+)$/, "uv"],
  [/^poetry update (\S+)$/, "poetry"],
];

export function parseCommand(run: string): Parsed {
  if (/^(?:npm ci|npm install|pnpm install|yarn install|yarn|bun install)$/.test(run) || /^npm (?:ci|install) --workspaces=false$/.test(run)) return { kind: "reinstall" };
  for (const [form, tool] of SET_FORMS) {
    const m = form.exec(run);
    if (m) return { kind: "set", tool, pkg: m[1], version: m[2], flags: "" };
  }
  const member = new RegExp(`^yarn workspace (\\S+) add ${SPEC}( --dev| --optional)?$`).exec(run);
  if (member) return { kind: "set", tool: "yarn", pkg: member[2], version: member[3], flags: `workspace ${member[1]}` };
  const pnpmAdd = new RegExp(`^pnpm add (-D |-O )?${SPEC}$`).exec(run);
  if (pnpmAdd) return { kind: "set", tool: "pnpm", pkg: pnpmAdd[2], version: pnpmAdd[3], flags: "" };
  const uv = /^uv lock --upgrade-package ([A-Za-z0-9._-]+)(?:==(\S+))?$/.exec(run);
  if (uv) return { kind: "uvlock", pkg: uv[1], version: uv[2] ?? null };
  for (const [form, tool] of REFRESH_FORMS) {
    const m = form.exec(run);
    if (m) return { kind: "refresh", tool, pkg: m[1] };
  }
  const add = /^cargo add "?([A-Za-z0-9_-]+)@[=^~]?([^"\s]+)"?((?: .+)?)$/.exec(run);
  if (add) return { kind: "set", tool: "cargo", pkg: add[1], version: add[2], flags: add[3].trim() };
  const precise = /^cargo update -p ([A-Za-z0-9_-]+)@(\S+) --precise (\S+)$/.exec(run);
  if (precise) return { kind: "precise", pkg: precise[1], from: precise[2], to: precise[3] };
  const pre = /^cargo update((?: -p \S+)+)$/.exec(run);
  if (pre) return { kind: "pre", specs: pre[1].trim().split(/\s+/).filter((s) => s !== "-p") };
  const goget = /^go get ([^\s@]+@\S+(?: [^\s@]+@\S+)*)$/.exec(run);
  if (goget) return { kind: "goget", mods: goget[1].split(" ").map((a) => ({ module: a.slice(0, a.lastIndexOf("@")), version: a.slice(a.lastIndexOf("@") + 1) })) };
  if (run === "go mod tidy") return { kind: "tidy" };
  if (run === "go mod vendor") return { kind: "vendor" };
  const compile = /^((?:uv pip compile \S+ -o \S+)|(?:pip-compile \S+ --output-file \S+))((?: --upgrade-package "[^"=<>]+(?:==|>=)[^"]+")+)$/.exec(run);
  if (compile) {
    // `"x>=v"`: a locked package the re-compile frees no lower than v, or a pin raised to v (compileRun).
    const upgrades = [...compile[2].matchAll(/--upgrade-package "([^"=<>]+)(?:==|>=)([^"]+)"/g)].map((m) => ({ pkg: m[1], version: m[2] }));
    return { kind: "compile", head: compile[1], upgrades };
  }
  return { kind: "other" };
}

const ECOSYSTEM_OF_TOOL: Record<string, string> = { npm: "npm", pnpm: "npm", yarn: "npm", cargo: "crates.io", go: "Go", compile: "PyPI" };

/**
 * Priority among steps no ordering rule ties (lower first): Cargo's pre-updates and --precise
 * moves, then upgrades, then in-range refreshes, then what follows them. A refresh moves a copy up
 * within the ranges that hold it, so run after an upgrade it never lowers what the upgrade set; an
 * upgrade run after a refresh can (fastapi-frontend: @hey-api/openapi-ts 0.97.3 pins, through
 * @hey-api/json-schema-ref-parser 1.4.2, js-yaml 4.1.1, below the 4.3.2 `npm update js-yaml` had set).
 */
const PHASE = { pre: 0, precise: 1, set: 2, compile: 2, uvlock: 2, goget: 2, other: 2, refresh: 3, tidy: 4, vendor: 5, reinstall: 5 } as const;

/** The npm-family tools whose steps are ordered by the lockfile they act on. */
const JS_TOOLS = new Set(["npm", "pnpm", "yarn", "bun"]);
/** An override or resolution written by `npm pkg set` (upgrade-plan-overrides.ts). */
// `pnpm.overrides[<name>@<version>]`: an override of exactly one copy (fix-paths.ts pnpmCopyOverride).
const OVERRIDE_SET = /^npm pkg set "(?:overrides|resolutions|pnpm\.overrides)[.[]/;
/** An npm override scoped to a parent's subtree: `npm pkg set "overrides.<parent>.<name>=<version>"`. */
const SCOPED_NPM_OVERRIDE = /^npm pkg set "overrides\.[^".=]+\.[^"=]+=/;

/** One step of the script, merged from every row command that does the same thing. */
interface Node {
  key: string;
  dir: string;
  phase: number;
  /** For the deterministic order: tool and package, then the command. */
  label: string;
  fixes: Set<string>;
  render: () => string | null;
}

/** A merged version-setting command: every row's candidate, the highest kept. */
interface SetState {
  ecosystem: string;
  candidates: Array<{ version: string; run: string; fix: string; row: SequencedRow }>;
  chosen(): { version: string; run: string };
}

export interface RunOrderOptions {
  /** The rows the plan returns, in its order. */
  rows: SequencedRow[];
  /** How many rows the plan has in all (more than `rows` when max_recommendations cut it). */
  totalRows: number;
  /** Whether a row's target is not a clean fix (it holds an affected dependency): never run as one. */
  heldUnclean: (row: SequencedRow) => boolean;
  /**
   * Go: what a module release's own go.mod requires (module -> minimum version); null when it could
   * not be read, undefined when it was not looked up.
   */
  goRequires?: (module: string, version: string) => Map<string, string> | null | undefined;
  /** Go: per directory, the named modules other targets' module graphs require higher (upgrade-plan-go-joint.ts). */
  goJoint?: (dir: string) => GoJoint | undefined;
  /**
   * Python: one re-lock's pins checked together (upgrade-plan-py-joint.ts), by directory and the
   * command head (`pip-compile in --output-file out`, `uv pip compile in -o out`, or "uv lock").
   */
  pyJoint?: (dir: string, head: string) => PyJoint | undefined;
  /** Python: why a directory's uv.lock cannot be read by uv itself (it contradicts itself); null when it can. */
  uvLockBroken?: (dir: string) => string | null;
  /** How setting `pkg` to `version` in `dir` breaks a peer range installed direct dependencies declare (which, and why); null when it does not. */
  peerConflict?: (dir: string, pkg: string, version: string) => PeerConflict | null;
  /** The operator of `name`'s declaration in `dir`/package.json ("^", "~", "" for an exact pin); null when it is not declared there or not read. */
  declaredOperator?: (dir: string, name: string) => string | null;
  /**
   * Steps taken off a row because they would run in a directory whose name is not safe in a command
   * (upgrade-plan-runnable.ts withholdUnsafeDirs): its other steps still run; the note says how many were withheld.
   */
  withheldSteps?: (row: SequencedRow) => number;
  /**
   * Refresh commands taken off a row because they were read against the lockfile as it is, not as an earlier step
   * leaves it (upgrade-plan-introduced.ts, P7 D3): its other steps still run; the row is not counted as fixed.
   */
  leftOutRefreshes?: (row: SequencedRow) => number;
  /** Projects that hold a row's copy and that the row leaves out (project-list.ts): its steps run, and it is not counted as fixed. */
  projectsLeftOut?: (row: SequencedRow) => number;
  /**
   * The npm-family lockfile (absolute path) that holds the project at a step's directory; null when
   * none. Commands of one row on different lockfiles are not ordered against each other, and an
   * override or resolution runs before the version-setting steps on its own lockfile.
   */
  jsLockfileOf?: (dir: string) => string | null;
  /**
   * Cargo: whether `dependent` (name@version) depends on `dependency` in the lockfile of `dir`'s
   * project. A `--precise` step moves the dependencies its new release needs, so a dependency is
   * moved first and a later step never names a version an earlier one already moved.
   */
  cargoDependsOn?: (dir: string, dependent: string, dependency: string) => boolean;
  /**
   * Cargo steps no row owns (a yanked crate's move, yanked-advice.ts), each list in its own order:
   * merged and ordered with the rows' steps, so a pre-update or a `--precise` move is named once and
   * runs before the steps that would otherwise move its crate away (a1201 lane r3a: appended after
   * neovide's `cargo add lru@0.18.2`, `cargo update -p ahash@0.7.6 --precise 0.7.7` found ahash 0.7.6 gone).
   */
  extraSteps?: Array<{ fix: string; commands: PlanCommand[] }>;
  /** Cargo: the ordered steps rewritten against the lock as each earlier step leaves it (upgrade-planner-cargo-steps.ts cargoRunOrderSettler). */
  settleCargo?: (steps: Array<{ dir: string; run: string; fixes: Set<string> }>) => { steps: Array<{ dir: string; run: string; fixes: Set<string> }>; notes: string[] };
  /**
   * Set when rows shown were not checked within the call's time budget (upgrade-plan-review.ts):
   * the note then says the script is incomplete and makes no claim that it is safe to run.
   */
  incomplete?: { rows: number; why: string };
}

export interface PeerConflict {
  /** The installed direct dependencies whose peer range on the package excludes the version. */
  holders: string[];
  /** "@vitest/coverage-v8 1.6.0 declares "1.6.0"", per holder. */
  who: string;
  /** The sentence for the row when the step cannot run with them. */
  text: string;
}

export interface RunOrder {
  run_order: RunOrderStep[];
  run_order_note: string;
  /** Rows left out because a command of theirs breaks a peer range, with why (the planner says it on the row). */
  peerBlocked: Map<SequencedRow, string>;
  /**
   * The rows the script counts as fixed: a fix this host runs by command, not left out for a peer range or a
   * re-lock, no step of it withheld, a step of the script names its package, and no advisory without a fix
   * still affects its target. `fixes` on a step names
   * packages, so two copies of one package (one refreshed, one bundled and waiting) are told apart only here.
   */
  counted: SequencedRow[];
  /** The rows a step of the script moves to a target an advisory with no published fix still affects: not counted. */
  stillListed: SequencedRow[];
}

/** The actions whose commands are the whole fix on this host (the ones the summary counts as fixed). */
const FIX_ACTIONS = new Set(["upgrade_direct", "lockfile_refresh", "upgrade_parent", "reinstall"]);

/** A row whose commands are its whole fix on this host: a fix action, or an override whose snippet is written as commands (not one whose only commands are a parent lever that leaves other paths). */
const isRunnable = (opts: Pick<RunOrderOptions, "heldUnclean">) => (r: SequencedRow) =>
  (FIX_ACTIONS.has(r.action) || (r.action === "override_or_replace" && r.breaking !== true && overrideCommandsOf(r).length > 0)) && !opts.heldUnclean(r) && wholeByCommand(r) && (r.action !== "upgrade_direct" || r.targetVersion !== null);

/** A row left out because part of its fix is done by hand: a manifest or lockfile edit, an override, a lever with no command. */
function isHandEdit(r: SequencedRow): boolean {
  if (r.action === "override_or_replace") return r.reasons.some((x) => /^Transitive dependency.*\bForce \S+ to \S+: /.test(x));
  if ((r.upgradeInstructions ?? []).length > 0) return true;
  if ([...(r.refreshCommands ?? []), ...(r.parentUpgrades ?? []).flatMap((u) => u.refreshCommands ?? [])].some((c) => isManualStep(c.command))) return true;
  return (r.parentUpgrades ?? []).some((u) => u.levers.some((l) => l.to !== null && !l.commands?.length && l.sameCommandsAs === undefined && (l.instructions?.length ?? 0) > 0));
}

const keyOf = (r: SequencedRow) => `${r.ecosystem}:${r.package}`;
const copyOf = (r: SequencedRow) => `${r.package}${r.currentVersion ? ` ${r.currentVersion}` : ""}`;

/** The installed version of each package a row's version-setting command moves, per directory. */
function installedVersions(rows: SequencedRow[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  const note = (dir: string, pkg: string, version: string | null) => {
    if (!version) return;
    const k = `${dir}\0${pkg}`;
    pushTo(out, k, version);
  };
  for (const r of rows) {
    for (const c of r.upgradeCommands ?? []) note(c.dir, r.package, r.currentVersion);
    for (const u of r.parentUpgrades ?? []) for (const l of u.levers) for (const c of l.commands ?? []) note(c.dir, l.name, l.version);
  }
  return out;
}

/**
 * The rows shown as one script (DESIGN 3): one version-setting command per package per directory,
 * at the highest version any row needs; nothing set below what is installed; every `go get` of one
 * module directory in one command, without naming a module below what another target's go.mod
 * requires of it; Cargo pre-updates and `--precise` moves that name a crate version once; each row's
 * own order kept (a parent before the refreshes that follow it); a step whose target breaks a peer
 * range left out with its rows. Rows that are not a fix this host runs by command are left out and
 * named in the note. The order is total: two identical plans give the same script.
 */
export function buildRunOrder(opts: RunOrderOptions): RunOrder {
  const peerBlocked = new Map<SequencedRow, string>();
  const runnable = opts.rows.filter(isRunnable(opts));
  // A re-lock pin another package holds, and a uv.lock uv cannot read, leave their rows out (a1201 blind set).
  const relockHeld = pythonRelockHeld(runnable, opts);
  for (const [row, why] of relockHeld) peerBlocked.set(row, why);
  const groups: string[][] = [];
  const extra: ExtraSet[] = [];
  let graph = buildGraph(runnable.filter((r) => !relockHeld.has(r)), opts, groups, extra);
  // A target that breaks a peer range runs in one command with the holder's own upgrade when the
  // script upgrades the holder too, or a row moves the holder to a release that brings the target
  // in; otherwise its rows are left out entirely and the rest re-merged.
  for (let round = 0; round < 6 && opts.peerConflict; round++) {
    const live = runnable.filter((r) => !peerBlocked.has(r));
    const found = graph.conflicts(opts.peerConflict, holderMoves(live, opts));
    if (found.blocked.size === 0 && found.combine.length === 0) break;
    for (const [row, why] of found.blocked) peerBlocked.set(row, why);
    for (const e of found.extra) if (!extra.some((x) => x.key === e.key)) extra.push(e);
    for (const pair of found.combine) joinGroup(groups, pair);
    graph = buildGraph(
      runnable.filter((r) => !peerBlocked.has(r)),
      opts,
      groups,
      extra.filter((e) => e.rows.some((r) => !peerBlocked.has(r))),
    );
  }
  let ordered = graph.order();
  if (opts.settleCargo) {
    const settled = opts.settleCargo(ordered);
    ordered = settled.steps;
    pushAll(graph.notes, settled.notes);
  }
  // Never a step in a directory whose name is not a plain path, whatever produced it.
  const steps: RunOrderStep[] = ordered
    .filter((n) => isShellSafeDir(n.dir))
    .map((n, i) => {
      const fixes = [...n.fixes].sort();
      // A step that crosses a major says so on the step (fix round a1201, C6): the order puts upgrades first.
      const crossings = stepCrossings({ dir: n.dir, run: n.run, fixes }, opts.rows);
      return { n: i + 1, dir: n.dir, run: n.run, ...(crossings.length > 0 ? { crosses_major: crossings, review: majorReview(crossings) } : {}), fixes };
    });
  const note = runOrderNote(opts, runnable, peerBlocked, steps, graph.notes, relockHeld);
  const stepped = new Set(steps.flatMap((s) => s.fixes));
  const moved = runnable.filter((r) => !peerBlocked.has(r) && (opts.withheldSteps?.(r) ?? 0) === 0 && (opts.leftOutRefreshes?.(r) ?? 0) === 0 && stepped.has(keyOf(r)));
  // A target an advisory with no fix still affects: the step stays (it clears the others), the row is not counted (audit 2026-12-11, C3).
  const counted = moved.filter((r) => !staysListed(r));
  // Nor is a row of a copy more projects hold than its steps reach (project-list.ts).
  const whole = counted.filter((r) => (opts.projectsLeftOut?.(r) ?? 0) === 0);
  return { run_order: steps, run_order_note: note, peerBlocked, counted: whole, stillListed: moved.filter(staysListed) };
}

/** One package a step moves across a major version. */
export interface MajorCrossing {
  package: string;
  from: string;
  to: string;
}

/** "multer 1.4.5-lts.1 -> 2.0.2 crosses a major version: ..." */
function majorReview(crossings: MajorCrossing[]): string {
  const moves = crossings.map((c) => `${c.package} ${c.from} -> ${c.to}`);
  const one = crossings.length === 1;
  return `${andList(moves)} cross${one ? "es" : ""} a major version: breaking changes are expected. Read upgrade_impact for ${andList(crossings.map((c) => `${c.package} ${c.to}`))} (what changes and the files that import ${one ? "it" : "them"}) before running this step.`;
}

/** Every `name@version` spec of a version-setting command, with the operator it is written with. */
const SPECS = /"?((?:@[^/\s"@]+\/)?[^@\s"-][^@\s"]*)@([=^~]?)v?([0-9][^"\s]*)"?/g;

/**
 * The packages a run_order step moves across a major version (a 0.x minor, or a 0.0.x patch, counts,
 * as upgrade_impact and dependency_check count it): each package the step names, from the
 * installed version the rows read in its directory (a row's own copy, or a lever's), to the release
 * the command names, or for a refresh to the target of the rows it serves.
 */
export function stepCrossings(step: { dir: string; run: string; fixes: string[] }, rows: SequencedRow[]): MajorCrossing[] {
  const out = namedCrossings(step, rows);
  // A reinstall sets no version itself: it installs what the manifest and lockfile say when it runs.
  const reinstall = parseCommand(step.run).kind === "reinstall";
  // Every other copy the plan knows this step moves: the rows it serves, whatever package each names (fix round
  // a1201, R3B: lit's `npm update table` moved ajv 7.2.4 -> 8.20.0, and `npm update tachometer` jsonwebtoken 8 -> 9,
  // with the step unmarked, since only the package the command names was compared).
  for (const r of rowsServedBy(step, rows)) {
    if (r.ecosystem !== "npm") continue;
    // Audit 2026-12-22 (N1): a reinstall moves a row's copy to the row's target only when a command of that row
    // in its directory sets a version for it to install (an override or resolution written before it). A row whose
    // reinstall is the fix for node_modules behind the lockfile (installFix) sets nothing: the reinstall brings
    // the installed copy to the lockfile's version, not to a newer major the row names as its target. Marked, the
    // step was read by the major-step check as naming no release, held as NOT CHECKED, and taken out of run_order
    // with every row it served (6.7.2 kept the step and only said "read upgrade_impact" for an upgrade it did not make).
    if (reinstall && !r.commands.some((c) => c.dir === step.dir && setsAVersion(c.run))) {
      // Unless package.json asks for more than the lockfile holds (pnpm, Yarn, Bun then resolve it again; npm ci refuses):
      // the reinstall then installs within that requirement, across a major when its floor is on another line (review A).
      const floor = r.reinstallResolvesTo === undefined ? null : /(?<!\d)\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/.exec(r.reinstallResolvesTo)?.[0];
      if (r.currentVersion && floor && !out.some((c) => c.package === r.package && c.from === r.currentVersion) && computeSemverDistance(r.currentVersion, floor)?.label === "major") {
        out.push({ package: r.package, from: r.currentVersion, to: floor });
      }
      continue;
    }
    if (!r.currentVersion || !r.targetVersion || out.some((c) => c.package === r.package && c.from === r.currentVersion)) continue;
    if (computeSemverDistance(r.currentVersion, r.targetVersion)?.label === "major") out.push({ package: r.package, from: r.currentVersion, to: r.targetVersion });
  }
  return out;
}

/**
 * Whether a row's command sets a version for a later reinstall to install: a version-setting command, or an
 * override or resolution an `npm pkg set` writes. The same commands upgrade-plan-introduced.ts `versionSets`
 * reads a reinstall's releases from (a1222-reinstall-step.test.ts holds the two together).
 */
export function setsAVersion(run: string): boolean {
  return parseCommand(run).kind === "set" || /npm pkg set "(?:overrides\.|pnpm\.overrides\.|pnpm\.overrides\[|resolutions\.)[^"=]+=[^"]+"/.test(run);
}

/** The rows whose own commands include this very step. */
function rowsServedBy(step: { dir: string; run: string; fixes: string[] }, rows: SequencedRow[]): SequencedRow[] {
  return rows.filter((r) => step.fixes.includes(keyOf(r)) && r.commands.some((c) => c.dir === step.dir && c.run === step.run));
}

/** The packages the step's own command names, across a major. */
function namedCrossings(step: { dir: string; run: string; fixes: string[] }, rows: SequencedRow[]): MajorCrossing[] {
  const out: MajorCrossing[] = [];
  const add = (pkg: string, from: string | null | undefined, to: string | null | undefined) => {
    if (!from || !to || out.some((c) => c.package === pkg && c.from === from)) return;
    if (computeSemverDistance(from, to)?.label === "major") out.push({ package: pkg, from, to });
  };
  // The copies this very step moves: rows whose own commands include it. `fixes` names packages, not copies, and
  // another copy of the package (prettier's minimatch 9.0.2, a parent upgrade with no command) is not moved by a
  // refresh of the 3.1.2 copy.
  const served = rowsServedBy(step, rows);
  // What is installed of `pkg`: the copies rows in this directory move, then any row's copy of it.
  const installedOf = (pkg: string, ecosystem: string): string[] => {
    const here = new Set<string>();
    for (const r of rows) {
      const inDir = r.commands.some((c) => c.dir === step.dir);
      if (r.package === pkg && r.ecosystem === ecosystem && r.currentVersion && inDir) here.add(r.currentVersion);
      for (const u of r.parentUpgrades ?? []) for (const l of u.levers) if (l.name === pkg && (l.commands ?? []).some((c) => c.dir === step.dir)) here.add(l.version);
    }
    if (here.size === 0) for (const r of rows) if (r.package === pkg && r.ecosystem === ecosystem && r.currentVersion) here.add(r.currentVersion);
    return [...here];
  };
  const tool = step.run.split(" ")[0];
  const p = parseCommand(step.run);
  if (p.kind === "refresh") {
    const eco = p.tool === "uv" || p.tool === "poetry" ? "PyPI" : "npm";
    for (const r of served) if (r.package === p.pkg && r.ecosystem === eco) add(r.package, r.currentVersion, r.targetVersion);
    return out;
  }
  if (p.kind === "precise") {
    add(p.pkg, p.from, p.to);
    return out;
  }
  if (p.kind === "goget") {
    for (const m of p.mods) for (const from of installedOf(m.module, "Go")) add(m.module, from, m.version);
    return out;
  }
  if (p.kind === "compile") {
    for (const u of p.upgrades) for (const from of installedOf(u.pkg, "PyPI")) add(u.pkg, from, u.version);
    return out;
  }
  if (tool === "uv") {
    // `name==v`, or `"name>=v"` for a pin another moved release requires higher (it lands on v or later).
    for (const m of step.run.matchAll(/--upgrade-package "?([A-Za-z0-9._-]+)(?:==|>=)([^\s"]+)"?/g)) for (const from of installedOf(m[1], "PyPI")) add(m[1], from, m[2]);
    return out;
  }
  const override = /^npm pkg set "(?:overrides|resolutions|pnpm\.overrides)\.(?:[^"=]+\.)?((?:@[^/".=]+\/)?[^".=]+)=([^"]+)"$/.exec(step.run);
  if (override) {
    for (const r of served) if (r.package === override[1] && r.ecosystem === "npm") add(r.package, r.currentVersion, override[2].replace(/^[=^~]/, ""));
    return out;
  }
  if (["npm", "pnpm", "yarn", "cargo"].includes(tool) && /^(?:npm install|pnpm (?:up|add)|yarn (?:upgrade|up|add|workspace)|cargo add) /.test(step.run)) {
    const eco = tool === "cargo" ? "crates.io" : "npm";
    for (const m of step.run.matchAll(SPECS)) for (const from of installedOf(m[1], eco)) add(m[1], from, m[3]);
  }
  return out;
}

/**
 * A holder's upgrade the script adds to keep a peer range: a row names the holder as a lever that
 * brings in the package whose target breaks the holder's installed peer range (esbuild's row:
 * @vitejs/plugin-react-swc 3.5.0 to 3.7.2, by an in-range `npm update`, beside vite 6.4.5), so the
 * holder's new release admits it, and the two install in one command.
 */
interface ExtraSet {
  key: string;
  dir: string;
  pkg: string;
  version: string;
  run: string;
  rows: SequencedRow[];
}

type HolderMoves = Map<string, { version: string; run: string }>;

/** `dir\0tool\0holder\0pkg` -> the release a row's lever moves the holder to so that it brings `pkg` in, as a command that sets it. */
function holderMoves(rows: SequencedRow[], opts: RunOrderOptions): HolderMoves {
  const out: HolderMoves = new Map();
  for (const r of rows) {
    for (const u of r.parentUpgrades ?? []) {
      if (!u.parent) continue;
      for (const l of u.levers) {
        if (!l.to || !isShellSafeName(l.name, "npm") || !isShellSafeVersion(l.to)) continue;
        for (const c of l.commands ?? []) {
          const p = parseCommand(c.command);
          if (p.kind !== "refresh" || p.pkg !== l.name || (p.tool !== "npm" && p.tool !== "pnpm")) continue;
          const op = opts.declaredOperator?.(c.dir, l.name);
          if (op !== "^" && op !== "~") continue;
          const k = `${c.dir}\0${p.tool}\0${l.name}\0${u.parent}`;
          const held = out.get(k);
          if (held && compareVersions(held.version, l.to, "npm") >= 0) continue;
          out.set(k, { version: l.to, run: `${p.tool === "npm" ? "npm install" : "pnpm up"} "${l.name}@${op}${l.to}"` });
        }
      }
    }
  }
  return out;
}

interface Graph {
  /** Rows whose step breaks a peer range it cannot run with the holder's upgrade, pairs of steps to run as one, and holder upgrades added for them. */
  conflicts(
    peerConflict: NonNullable<RunOrderOptions["peerConflict"]>,
    moves: HolderMoves,
  ): { blocked: Map<SequencedRow, string>; combine: Array<[string, string]>; extra: ExtraSet[] };
  order(): Array<{ dir: string; run: string; fixes: Set<string> }>;
  notes: string[];
}

/** Put two version-setting steps in one group (one command), merging the groups they are in. */
function joinGroup(groups: string[][], [a, b]: [string, string]): void {
  const ga = groups.find((g) => g.includes(a));
  const gb = groups.find((g) => g.includes(b));
  if (ga && ga === gb) return;
  if (ga && gb) {
    pushAll(ga, gb.filter((k) => !ga.includes(k)));
    groups.splice(groups.indexOf(gb), 1);
  } else if (ga) ga.push(b);
  else if (gb) gb.push(a);
  else groups.push([a, b]);
}

/**
 * One command for several version-setting commands of one tool in one directory: the same command
 * with every spec (`pnpm up "vitest@^4.1.12" "@vitest/coverage-v8@^4.1.11"`). Null when they differ
 * in anything but the spec (`npm install a@1 --save-exact` beside `npm install "b@^2"`).
 */
export function combineRuns(runs: string[]): string | null {
  const parts = runs.map((r) => /^(.*?) ("?(?:@[^/\s"@]+\/)?[^@\s"]+@[^"\s]+"?)((?: -\S+)*)$/.exec(r));
  if (parts.some((p) => !p)) return null;
  const [first] = parts as RegExpExecArray[];
  if (!(parts as RegExpExecArray[]).every((p) => p[1] === first[1] && p[3] === first[3])) return null;
  return `${first[1]} ${(parts as RegExpExecArray[]).map((p) => p[2]).join(" ")}${first[3]}`;
}

function buildGraph(rows: SequencedRow[], opts: RunOrderOptions, groups: string[][], extra: ExtraSet[] = []): Graph {
  const nodes = new Map<string, Node>();
  const sets = new Map<string, SetState>();
  const edges = new Map<string, Set<string>>();
  const notes: string[] = [];
  const installed = installedVersions(rows);
  const goNodes = new Map<string, Map<string, { version: string; fixes: Set<string> }>>();
  const compiles = new Map<string, Map<string, string>>();
  const uvLocks = new Map<string, Map<string, string | null>>();
  const pres = new Map<string, string[]>();
  const precises = new Map<string, { pkg: string; from: string; to: string }>();
  const preOwners = new Map<string, Set<string>>();

  const node = (key: string, dir: string, phase: number, label: string, render: () => string | null): Node => {
    let n = nodes.get(key);
    if (!n) {
      n = { key, dir, phase, label, fixes: new Set(), render };
      nodes.set(key, n);
    }
    return n;
  };
  const edge = (from: string, to: string) => {
    if (from === to) return;
    edges.set(from, (edges.get(from) ?? new Set()).add(to));
  };

  // npm-family lockfile of a JS command's directory (null: not a JS command, or not known).
  const jsLock = new Map<string, string | null>();
  const lockOf = (c: PlanCommand): string | null => {
    if (!opts.jsLockfileOf || !JS_TOOLS.has(c.run.split(" ")[0])) return null;
    if (!jsLock.has(c.dir)) jsLock.set(c.dir, opts.jsLockfileOf(c.dir));
    return jsLock.get(c.dir) ?? null;
  };
  const overrideNodes: Array<{ key: string; lock: string; row: SequencedRow }> = [];
  const scopedNodes: Array<{ key: string; lock: string; row: SequencedRow }> = [];
  const setNodes: Array<{ key: string; lock: string; row: SequencedRow }> = [];
  const npmRefreshNodes: Array<{ key: string; lock: string; row: SequencedRow }> = [];
  for (const row of rows) {
    const fix = keyOf(row);
    let previous: { key: string; lock: string | null } | null = null;
    for (const c of row.commands) {
      const p = parseCommand(c.run);
      const n = place(p, c, row, fix);
      n.fixes.add(fix);
      const lock = lockOf(c);
      // The row's own order holds within one lockfile; two lockfiles are two projects (formik: the
      // root's install ran last, and website's resolution after it, past website's upgrades).
      if (previous && !(previous.lock !== null && lock !== null && previous.lock !== lock)) edge(previous.key, n.key);
      previous = { key: n.key, lock };
      if (lock !== null && SCOPED_NPM_OVERRIDE.test(c.run)) scopedNodes.push({ key: n.key, lock, row });
      else if (lock !== null && OVERRIDE_SET.test(c.run)) overrideNodes.push({ key: n.key, lock, row });
      if (lock !== null && p.kind === "set") setNodes.push({ key: n.key, lock, row });
      if (lock !== null && p.kind === "refresh" && p.tool === "npm") npmRefreshNodes.push({ key: n.key, lock, row });
    }
  }
  // An override or resolution runs before the version-setting steps of other rows on its lockfile:
  // an install never takes a copy past the forced release for a later install to force it down.
  // Only a row whose fix on that lockfile is the override alone leads: a row that also sets a version
  // there keeps its own order, and no two rows' edges can then form a cycle.
  const rowSets = (r: SequencedRow, lock: string) => setNodes.some((s) => s.row === r && s.lock === lock);
  // An override node one row places after its own version step (the same command text merges rows) never leads.
  const follows = new Set(overrideNodes.filter((o) => rowSets(o.row, o.lock)).map((o) => o.key));
  // npm: an `overrides` entry in the root package.json, written or installed, stops npm 10 from moving a hoisted
  // copy with `npm update` (measured, fix round a1201 R3B, fix/r3b/measure: npm 10.9.9 left semver 7.3.5 in a
  // small workspace and @xmldom/xmldom 0.8.6 in lit after `npm pkg set "overrides.left-pad=1.3.0"`, with or
  // without an install between; npm 11.21.3 moved both). lit's plan wrote its overrides at step 60 and its
  // 42 later refreshes in member directories changed nothing. So on npm every refresh and every
  // version-setting step of other rows on that lockfile runs before an npm override, not after it.
  const npmOverride = (key: string) => /^npm pkg set "overrides[.[]/.test(nodes.get(key)?.render() ?? "");
  for (const o of [...overrideNodes, ...scopedNodes]) {
    if (!npmOverride(o.key)) continue;
    for (const s of [...setNodes, ...npmRefreshNodes]) if (s.lock === o.lock && s.row !== o.row && s.key !== o.key) edge(s.key, o.key);
  }
  for (const o of overrideNodes) {
    if (follows.has(o.key) || npmOverride(o.key)) continue;
    for (const s of setNodes) if (s.lock === o.lock && s.key !== o.key) edge(o.key, s.key);
  }
  // An npm override scoped to a parent (`overrides.request.qs`) stops `npm update` from moving any
  // package inside that parent's subtree, applied or not (npm 10.9.2, starship v1.0.0 docs/:
  // `npm update jsprim` under request said "up to date" and left json-schema 0.2.3; run first, it
  // moved jsprim to 1.4.2 and the override and install after it landed too). So the npm refreshes
  // on its lockfile run before it.
  for (const o of scopedNodes) for (const r of npmRefreshNodes) if (r.lock === o.lock && r.row !== o.row && r.key !== o.key) edge(r.key, o.key);
  for (const e of extra) {
    const p = parseCommand(e.run);
    if (p.kind !== "set") continue;
    for (const row of e.rows.filter((r) => rows.includes(r))) place(p, { dir: e.dir, run: e.run }, row, keyOf(row)).fixes.add(keyOf(row));
  }
  // Cargo steps no row owns (RunOrderOptions.extraSteps): merged with the rows' pre-updates and moves.
  for (const x of opts.extraSteps ?? []) {
    let previous: string | null = null;
    for (const c of x.commands) {
      const p = parseCommand(c.run);
      if (p.kind !== "precise" && p.kind !== "pre") continue;
      const n = place(p, c, null, x.fix);
      n.fixes.add(x.fix);
      if (previous) edge(previous, n.key);
      previous = n.key;
    }
  }

  function place(p: Parsed, c: PlanCommand, row: SequencedRow | null, fix: string): Node {
    switch (p.kind) {
      case "set": {
        const key = `${c.dir}\0set\0${p.tool}\0${p.pkg}\0${p.flags}`;
        const state = sets.get(key) ?? newSet(ECOSYSTEM_OF_TOOL[p.tool] ?? "npm");
        sets.set(key, state);
        if (row) state.candidates.push({ version: p.version, run: c.run, fix, row });
        const group = groups.find((g) => g.includes(key));
        if (group) {
          // Run as one command with the steps it must not run without (rule e).
          return node(`group\0${[...group].sort().join("\u0001")}`, c.dir, PHASE.set, `${p.tool} ${[...group].map((k) => k.split("\0")[3]).sort().join(" ")}`, () => {
            const members = group.filter((k) => sets.has(k)).sort();
            if (members.some((k) => setRun(k) === null)) return null;
            return combineRuns(members.map((k) => setRun(k)!));
          });
        }
        return node(key, c.dir, PHASE.set, `${p.tool} ${p.pkg}`, () => setRun(key));
      }
      case "refresh":
        // Merged only when identical: `pnpm update x --no-save` and `pnpm update x --depth Infinity`
        // move different copies, and an in-range refresh never lowers what another step sets.
        return node(`${c.dir}\0refresh\0${c.run}`, c.dir, PHASE.refresh, `${p.tool} ${p.pkg}`, () => c.run);
      case "goget": {
        const key = `${c.dir}\0goget`;
        const mods = goNodes.get(c.dir) ?? new Map();
        goNodes.set(c.dir, mods);
        for (const m of p.mods) {
          const held = mods.get(m.module);
          if (!held || compareVersions(m.version, held.version, "Go") > 0) mods.set(m.module, { version: m.version, fixes: new Set([...(held?.fixes ?? []), fix]) });
          else held.fixes.add(fix);
        }
        return node(key, c.dir, PHASE.goget, "go get", () => goGet(c.dir, mods, opts, notes));
      }
      case "tidy": {
        const key = `${c.dir}\0tidy`;
        if (goNodes.has(c.dir)) edge(`${c.dir}\0goget`, key);
        return node(key, c.dir, PHASE.tidy, "go mod tidy", () => "go mod tidy");
      }
      case "vendor":
        // Once per module directory, after every go get and go mod tidy there (edges below).
        return node(`${c.dir}\0vendor`, c.dir, PHASE.vendor, "go mod vendor", () => "go mod vendor");
      case "precise": {
        const key = `${c.dir}\0precise\0${p.pkg}@${p.from}`;
        const held = precises.get(key);
        if (!held || compareVersions(p.to, held.to, "crates.io") > 0) precises.set(key, p);
        return node(key, c.dir, PHASE.precise, `cargo ${p.pkg}`, () => {
          const chosen = precises.get(key)!;
          return `cargo update -p ${chosen.pkg}@${chosen.from} --precise ${chosen.to}`;
        });
      }
      case "pre": {
        const key = `${c.dir}\0pre`;
        const specs = pres.get(c.dir) ?? [];
        for (const s of p.specs) if (!specs.includes(s)) specs.push(s);
        pres.set(c.dir, specs);
        for (const s of p.specs) preOwners.set(`${c.dir}\0${s}`, (preOwners.get(`${c.dir}\0${s}`) ?? new Set()).add(fix));
        return node(key, c.dir, PHASE.pre, "cargo update", () => {
          // A crate version another step moves with --precise is not pre-updated too: the second would find it gone.
          const left = specs.filter((s) => !precises.has(`${c.dir}\0precise\0${s}`));
          return left.length > 0 ? `cargo update ${left.map((s) => `-p ${s}`).join(" ")}` : null;
        });
      }
      case "compile": {
        const key = `${c.dir}\0compile\0${p.head}`;
        const ups = compiles.get(key) ?? new Map<string, string>();
        compiles.set(key, ups);
        for (const u of p.upgrades) {
          const held = ups.get(u.pkg);
          if (!held || compareVersions(u.version, held, "PyPI") > 0) ups.set(u.pkg, u.version);
        }
        return node(key, c.dir, PHASE.compile, p.head, () => compileRun(c.dir, p.head, ups, opts, notes));
      }
      case "uvlock": {
        // Every uv row of one lockfile in ONE `uv lock`: uv resolves every pin at once, so no pin can
        // lower what another step's resolution raised (crewAI 0.86.0: `mem0ai==2.0.18` after
        // `litellm==1.100.4` had brought mem0ai 2.2.1 in). A pin beats a plain upgrade of the same
        // package (its release was checked); of two pins the higher stays.
        const key = `${c.dir}\0uvlock`;
        const ups = uvLocks.get(key) ?? new Map<string, string | null>();
        uvLocks.set(key, ups);
        const held = ups.get(p.pkg);
        if (held === undefined || (p.version !== null && (held === null || compareVersions(p.version, held, "PyPI") > 0))) ups.set(p.pkg, p.version);
        return node(key, c.dir, PHASE.uvlock, "uv lock", () => {
          const joint = opts.pyJoint?.(c.dir, "uv lock");
          if (joint?.incomplete) notes.push(`what the pins of ${dirWords(c.dir)}'s uv lock require of each other and of the locked packages was not read in full (${joint.unread.join("; ")}): if uv reports no solution, the package it names holds a pin`);
          // A pin a moved release requires higher is named with the version it must at least reach: named bare, uv
          // keeps it inside its locked parent's range (crewAI 0.86.0: starlette went to 0.41.3 for a 1.3.1 pin).
          const arg = (pkg: string, v: string | null) => {
            const up = v === null ? undefined : joint?.raised.get(normalizePythonName(pkg));
            if (v === null) return pkg;
            if (!up) return `${pkg}==${v}`;
            const to = compareVersions(up.to, v, "PyPI") > 0 ? up.to : v;
            notes.push(`${pkg} is named at ${to} or later in ${dirWords(c.dir)}'s uv lock, above its target ${v}: ${up.why}`);
            return `"${pkg}>=${to}"`;
          };
          return `uv lock ${[...ups].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)).map(([pkg, v]) => `--upgrade-package ${arg(pkg, v)}`).join(" ")}`;
        });
      }
      case "reinstall":
        return node(`${c.dir}\0reinstall\0${c.run}`, c.dir, PHASE.reinstall, c.run, () => c.run);
      case "other":
        return node(`${c.dir}\0other\0${c.run}`, c.dir, PHASE.other, c.run, () => c.run);
    }
  }

  /** A version-setting step's command at its chosen version; null when that is below a version installed there (rule b). */
  function setRun(key: string): string | null {
    const state = sets.get(key)!;
    const [dir, , , pkg] = key.split("\0");
    const chosen = state.chosen();
    const below = (installed.get(`${dir}\0${pkg}`) ?? []).find((v) => compareVersions(chosen.version, v, state.ecosystem) < 0);
    return below ? null : chosen.run;
  }

  // A vendoring module's `go mod vendor` after every go get and go mod tidy of its directory (upgrade-planner-pygo.ts withGoVendorSteps).
  for (const n of nodes.values()) {
    if (!n.key.endsWith("\0vendor") || n.label !== "go mod vendor") continue;
    for (const k of [`${n.dir}\0goget`, `${n.dir}\0tidy`]) if (nodes.has(k)) edge(k, n.key);
  }
  // A pre-update before every --precise of its directory; a crate it no longer names moves by its own --precise first.
  for (const [dir] of pres) {
    for (const [key, p] of precises) {
      if (!key.startsWith(`${dir}\0`)) continue;
      edge(`${dir}\0pre`, key);
      for (const [other] of precises) if (other !== key && preOwners.has(`${dir}\0${p.pkg}@${p.from}`) && other.startsWith(`${dir}\0`)) edge(key, other);
    }
  }
  // A crate before the crates that depend on it (wave 2, 2b: crossbeam-utils before crossbeam-epoch).
  if (opts.cargoDependsOn) {
    for (const [ka, a] of precises) {
      const dir = ka.slice(0, ka.indexOf("\0"));
      for (const [kb, b] of precises) {
        if (ka === kb || !kb.startsWith(`${dir}\0`)) continue;
        if (opts.cargoDependsOn(dir, `${a.pkg}@${a.from}`, `${b.pkg}@${b.from}`)) edge(kb, ka);
      }
    }
  }
  for (const [key, ups] of uvLocks) {
    if (ups.size < 2) continue;
    const dir = key.slice(0, key.indexOf("\0"));
    notes.push(
      `the ${ups.size} uv upgrades of ${dirWords(dir)} run as one \`uv lock\`, so no pin lowers a version another upgrade's resolution raised; when it fails uv writes nothing: then run the rows' own commands one at a time and leave out the one that fails`,
    );
  }
  for (const [key, state] of sets) {
    const chosen = state.chosen();
    const [dir, , , pkg] = key.split("\0");
    const versions = [...new Set(state.candidates.map((c) => c.version))].sort((a, b) => compareVersions(a, b, state.ecosystem));
    if (versions.length > 1) {
      const lower = [...new Set(state.candidates.filter((c) => c.version !== chosen.version).map((c) => copyOf(c.row)))];
      notes.push(
        `${pkg} is set once in ${dirWords(dir)}, at ${chosen.version}, for rows that named ${andList(versions)}: the highest any row needs, so no step lowers what another sets; that it also brings in the fix of ${andList(lower)}, whose ${lower.length === 1 ? "row" : "rows"} named a lower release, was not confirmed (re-scan after running)`,
      );
    }
    if (setRun(key) === null) notes.push(`${pkg} ${chosen.version} is not run in ${dirWords(dir)}: a newer ${pkg} is installed there`);
  }

  return {
    notes,
    conflicts(peerConflict, moves) {
      const blocked = new Map<SequencedRow, string>();
      const combine: Array<[string, string]> = [];
      const added: ExtraSet[] = [];
      for (const [key, state] of sets) {
        const [dir, , tool, pkg] = key.split("\0");
        if (tool !== "npm" && tool !== "pnpm" && tool !== "yarn") continue;
        const chosen = state.chosen().version;
        const conflict = peerConflict(dir, pkg, chosen);
        if (!conflict) continue;
        // Each holder the script upgrades too runs in the same command; one it does not leaves the step out.
        const group = groups.find((g) => g.includes(key)) ?? [key];
        const pending: Array<[string, string]> = [];
        let together = true;
        const adding: ExtraSet[] = [];
        for (const holder of conflict.holders) {
          let other = [...sets.keys()].find((k) => {
            const [d, , t, n] = k.split("\0");
            return d === dir && t === tool && n === holder;
          });
          if (other && group.includes(other)) continue;
          const move = other ? undefined : moves.get(`${dir}\0${tool}\0${holder}\0${pkg}`);
          if (move) {
            other = `${dir}\0set\0${tool}\0${holder}\0`;
            adding.push({ key: other, dir, pkg: holder, version: move.version, run: move.run, rows: state.candidates.map((c) => c.row) });
          }
          const runOf = (k: string) => (sets.has(k) ? setRun(k) : (adding.find((a) => a.key === k)?.run ?? null));
          const runs = other ? [...new Set([...group, other])].map(runOf) : [];
          if (!other || runs.some((r) => r === null) || combineRuns(runs as string[]) === null) {
            together = false;
            break;
          }
          pending.push([key, other]);
        }
        if (!together) for (const c of state.candidates) blocked.set(c.row, conflict.text);
        else {
          pushAll(combine, pending);
          pushAll(added, adding);
          notes.push(`${pkg} ${chosen} runs in one command with ${andList(conflict.holders)} in ${dirWords(dir)}, which the script upgrades too: installed, ${conflict.who}, a peer range that excludes ${chosen}`);
        }
      }
      return { blocked, combine, extra: added };
    },
    order: () => topological(nodes, edges),
  };
}

function newSet(ecosystem: string): SetState {
  const state: SetState = {
    ecosystem,
    candidates: [],
    chosen() {
      let best = state.candidates[0];
      for (const c of state.candidates) if (compareVersions(c.version, best.version, ecosystem) > 0) best = c;
      return { version: best.version, run: best.run };
    },
  };
  return state;
}

/**
 * One `go get` for a module directory. A module whose target another named release's go.mod already
 * requires at or above is not named: that release selects it, and naming the lower target would
 * downgrade the other one (glow: x/sys v0.44.0 after x/crypto v0.59.0, which requires v0.50.0).
 */
function goGet(dir: string, mods: Map<string, { version: string; fixes: Set<string> }>, opts: RunOrderOptions, notes: string[]): string {
  const names = [...mods.keys()].sort();
  const dropped = new Set<string>();
  const unread: string[] = [];
  for (const m of names) {
    for (const other of names) {
      if (other === m || dropped.has(other)) continue;
      const requires = opts.goRequires?.(other, mods.get(other)!.version);
      if (requires === null && !unread.includes(other)) unread.push(other);
      const min = requires?.get(m);
      if (min && compareVersions(min, mods.get(m)!.version, "Go") >= 0) {
        dropped.add(m);
        notes.push(`${m} is not named in ${dirWords(dir)}'s go get: ${other} ${mods.get(other)!.version}'s go.mod requires ${min}, at or above its target ${mods.get(m)!.version}, so the go get selects it`);
        break;
      }
    }
  }
  if (names.length > 1 && unread.length > 0) {
    notes.push(`the go.mod of ${andList(unread.map((u) => `${u} ${mods.get(u)!.version}`))} could not be read, so whether ${unread.length === 1 ? "it requires" : "they require"} another named module above its target was not checked: if go get reports a conflict, raise that module to the version it names`);
  }
  const kept = names.filter((m) => !dropped.has(m));
  // What the targets require of each other through their module graphs, which Go resolves together: a
  // named version below that is refused ("indirectly requires ..., not ..."; frp v0.48.0, a1201 blind set).
  const joint = names.length > 1 ? opts.goJoint?.(dir) : undefined;
  const at = (m: string) => {
    const r = joint?.raised.get(m);
    return r && compareVersions(r.version, mods.get(m)!.version, "Go") > 0 ? r : null;
  };
  for (const m of kept) {
    const r = at(m);
    if (r) notes.push(`${m} is named at ${r.version} in ${dirWords(dir)}'s go get, above its target ${mods.get(m)!.version}: ${r.by}'s module graph requires ${r.version}, and Go refuses a named version below what the others require`);
  }
  if (joint?.incomplete) notes.push(`the module graphs of ${dirWords(dir)}'s go get targets were not read in full, so whether one requires another above its named version was not checked: if go get reports "indirectly requires", name that module at the version it gives`);
  return `go get ${kept.map((m) => `${m}@${at(m)?.version ?? mods.get(m)!.version}`).join(" ")}`;
}

/**
 * A compiled requirements file's re-compile: every pin, and each locked package a pin needs moved,
 * freed no lower than its locked version (upgrade-plan-py-joint.ts; aider v0.40.0 in the a1201 blind
 * set: pip-compile keeps every pin it is not told to upgrade, and litellm 1.100.4 needs newer openai).
 */
function compileRun(dir: string, head: string, ups: Map<string, string>, opts: RunOrderOptions, notes: string[]): string {
  const joint = opts.pyJoint?.(dir, head);
  const pins = [...ups].map(([pkg, v]) => {
    const up = joint?.raised.get(normalizePythonName(pkg));
    if (!up) return `--upgrade-package "${pkg}==${v}"`;
    notes.push(`${pkg} is named at ${up.to} or later in ${dirWords(dir)}'s re-compile, above its target ${v}: ${up.why}`);
    return `--upgrade-package "${pkg}>=${up.to}"`;
  });
  const frees = [...(joint?.free ?? new Map<string, { at: string; why: string }>())].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  for (const [pkg, f] of frees) notes.push(`${pkg} is freed in ${dirWords(dir)}'s re-compile, no lower than its locked ${f.at}: ${f.why}`);
  if (joint?.incomplete) notes.push(`what the pins of ${dirWords(dir)}'s re-compile require of each other and of the locked packages was not read in full (${joint.unread.join("; ")}): if pip reports conflicting dependencies, free the package it names with --upgrade-package`);
  return `${head} ${[...pins, ...frees.map(([pkg, f]) => `--upgrade-package "${pkg}>=${f.at}"`)].join(" ")}`;
}

/**
 * Rows whose re-lock cannot run as planned: a pin a locked package holds (no release of it admits
 * the pin, upgrade-plan-py-joint.ts), or a uv.lock uv itself refuses to read.
 */
function pythonRelockHeld(rows: SequencedRow[], opts: RunOrderOptions): Map<SequencedRow, string> {
  const out = new Map<SequencedRow, string>();
  if (!opts.pyJoint && !opts.uvLockBroken) return out;
  for (const r of rows) {
    for (const c of r.commands) {
      const p = parseCommand(c.run);
      if (p.kind === "uvlock") {
        const broken = opts.uvLockBroken?.(c.dir) ?? null;
        if (broken) {
          out.set(r, `${dirWords(c.dir)}'s uv.lock contradicts itself (${broken}): uv refuses to read it, so its uv lock step cannot run and the row is not counted as fixed. Regenerate the lockfile first (move uv.lock aside and run uv lock, then compare), then run upgrade_planner again`);
          break;
        }
      }
      const named = p.kind === "compile" ? { head: p.head, pkgs: p.upgrades.map((u) => u.pkg) } : p.kind === "uvlock" ? { head: "uv lock", pkgs: [p.pkg] } : null;
      const why = named && named.pkgs.map((pkg) => opts.pyJoint?.(c.dir, named.head)?.held.get(normalizePythonName(pkg))).find((w) => w !== undefined);
      if (why) {
        out.set(r, `not in ${dirWords(c.dir)}'s re-lock and not counted as fixed: ${why}`);
        break;
      }
    }
  }
  return out;
}

/**
 * Kahn's order over the steps: every row's own order is an edge; among the steps free to run, the
 * lowest phase, then the root before other directories, then tool, package and command. A cycle
 * (two rows ordering the same pair both ways) runs the rest in that same order.
 */
function topological(nodes: Map<string, Node>, edges: Map<string, Set<string>>): Array<{ dir: string; run: string; fixes: Set<string> }> {
  // Each step is rendered once: a Go step's render also writes its notes.
  const text = new Map<string, string>();
  for (const n of nodes.values()) {
    const run = n.render();
    if (run !== null) text.set(n.key, run);
  }
  const live = [...nodes.values()].filter((n) => text.has(n.key));
  const indegree = new Map(live.map((n) => [n.key, 0]));
  for (const [from, tos] of edges) if (text.has(from)) for (const to of tos) if (text.has(to)) indegree.set(to, indegree.get(to)! + 1);
  const rank = (n: Node) => [n.phase, n.dir === "." ? "" : n.dir, n.label, text.get(n.key)!] as const;
  const before = (a: Node, b: Node) => {
    const x = rank(a);
    const y = rank(b);
    for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
    return 0;
  };
  const sorted = [...live].sort(before);
  const out: Node[] = [];
  const done = new Set<string>();
  while (out.length < live.length) {
    const next = sorted.find((n) => !done.has(n.key) && indegree.get(n.key) === 0) ?? sorted.find((n) => !done.has(n.key))!;
    out.push(next);
    done.add(next.key);
    for (const to of edges.get(next.key) ?? []) if (indegree.has(to)) indegree.set(to, indegree.get(to)! - 1);
  }
  return out.map((n) => ({ dir: n.dir, run: text.get(n.key)!, fixes: n.fixes }));
}

function dirWords(dir: string): string {
  return dir === "." ? "the project root" : unsafeDirLabel(dir);
}

function andList(items: string[]): string {
  return items.length <= 1 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

export interface SequenceContext {
  totalRows: number;
  heldUnclean: (row: SequencedRow) => boolean;
  /** The Go release reader (each release's own go.mod), for one `go get` per module directory. */
  goSource?: Pick<ReleaseMetadataSource, "getRequirements"> | null;
  /** The PyPI release reader and the project root, for a Python re-lock's pins checked together. */
  pypiSource?: Pick<ReleaseMetadataSource, "getRequirements" | "getReleases"> | null;
  root?: string;
  peers?: PeerContext;
  /** RunOrderOptions.declaredOperator. */
  declaredOperator?: RunOrderOptions["declaredOperator"];
  /** RunOrderOptions.withheldSteps. */
  withheldSteps?: RunOrderOptions["withheldSteps"];
  /** RunOrderOptions.leftOutRefreshes. */
  leftOutRefreshes?: RunOrderOptions["leftOutRefreshes"];
  /** RunOrderOptions.projectsLeftOut. */
  projectsLeftOut?: RunOrderOptions["projectsLeftOut"];
  /** RunOrderOptions.cargoDependsOn. */
  cargoDependsOn?: RunOrderOptions["cargoDependsOn"];
  /** RunOrderOptions.extraSteps. */
  extraSteps?: RunOrderOptions["extraSteps"];
  /** RunOrderOptions.settleCargo. */
  settleCargo?: RunOrderOptions["settleCargo"];
  /** RunOrderOptions.incomplete. */
  incomplete?: RunOrderOptions["incomplete"];
  /** Time the go.mod reads may take. */
  budgetMs: number;
}

/** Every Python re-lock the rows name: one per directory and command head, with every pin there. */
function relocksOf(rows: SequencedRow[]): PyRelock[] {
  const out = new Map<string, PyRelock>();
  for (const r of rows) {
    if (!FIX_ACTIONS.has(r.action)) continue;
    for (const c of r.commands) {
      const p = parseCommand(c.run);
      const head = p.kind === "compile" ? p.head : p.kind === "uvlock" ? "uv lock" : null;
      if (head === null) continue;
      const key = `${c.dir}\0${head}`;
      const relock = out.get(key) ?? { dir: c.dir, head, pins: new Map<string, string>() };
      out.set(key, relock);
      const pins = p.kind === "compile" ? p.upgrades : p.kind === "uvlock" && p.version !== null ? [{ pkg: p.pkg, version: p.version }] : [];
      for (const u of pins) {
        const had = relock.pins.get(u.pkg);
        if (!had || compareVersions(u.version, had, "PyPI") > 0) relock.pins.set(u.pkg, u.version);
      }
    }
  }
  return [...out.values()];
}

/** At most this many go.mod files are read per plan to combine its `go get` targets. */
const MAX_GO_MOD_READS = 24;

/**
 * What each `go get` target's own go.mod requires, for the module directories where the plan names
 * more than one module (one is never combined with anything). The reads go through the Go release
 * reader's cache and rate limit, and the private-name guard every release read runs under.
 */
async function goRequirements(rows: SequencedRow[], source: SequenceContext["goSource"], deadline: number): Promise<Pick<RunOrderOptions, "goRequires" | "goJoint">> {
  if (!source?.getRequirements) return {};
  const perDir = new Map<string, Set<string>>();
  for (const r of rows) {
    if (!FIX_ACTIONS.has(r.action)) continue;
    for (const c of r.commands) {
      const p = parseCommand(c.run);
      if (p.kind !== "goget") continue;
      const set = perDir.get(c.dir) ?? new Set<string>();
      for (const m of p.mods) set.add(`${m.module}@${m.version}`);
      perDir.set(c.dir, set);
    }
  }
  const wanted = [...new Set([...perDir.values()].filter((s) => new Set([...s].map((x) => x.slice(0, x.lastIndexOf("@")))).size > 1).flatMap((s) => [...s]))].sort().slice(0, MAX_GO_MOD_READS);
  if (wanted.length === 0) return {};
  const read = new Map<string, Map<string, string> | null>();
  await Promise.all(
    wanted.map(async (key) => {
      const at = key.lastIndexOf("@");
      const left = deadline - Date.now();
      if (left <= 0) return void read.set(key, null);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<null>((resolve) => (timer = setTimeout(() => resolve(null), left)));
      const answer = await Promise.race([source.getRequirements!(key.slice(0, at), key.slice(at + 1)).catch(() => null), late]);
      if (timer !== undefined) clearTimeout(timer);
      read.set(key, answer && answer.status === "ok" ? new Map(answer.data.requirements.map((q) => [q.name, q.spec.startsWith("v") ? q.spec : `v${q.spec}`])) : null);
    }),
  );
  // The targets computed together, from each one's module graph (upgrade-plan-go-joint.ts).
  const targets = new Map<string, Map<string, string>>();
  for (const [dir, set] of perDir) {
    const t = new Map<string, string>();
    for (const x of set) {
      const at = x.lastIndexOf("@");
      const [m, v] = [x.slice(0, at), x.slice(at + 1)];
      if (!t.has(m) || compareVersions(v, t.get(m)!, "Go") > 0) t.set(m, v);
    }
    if (t.size > 1) targets.set(dir, t);
  }
  const readMod = async (module: string, version: string) => {
    const left = deadline - Date.now();
    if (left <= 0) return null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<null>((resolve) => (timer = setTimeout(() => resolve(null), left)));
    const answer = await Promise.race([source.getRequirements!(module, version).catch(() => null), late]);
    if (timer !== undefined) clearTimeout(timer);
    return answer && answer.status === "ok" ? new Map(answer.data.requirements.map((q) => [q.name, q.spec.startsWith("v") ? q.spec : `v${q.spec}`])) : null;
  };
  const joint = await goJointTargets(targets, readMod);
  return { goRequires: (module, version) => read.get(`${module}@${version}`), goJoint: (dir) => joint.get(dir) };
}

/**
 * run_order for the rows the plan returns, with the go.mod reads it needs; a row left out for a peer
 * range says so in its reasons, as rule (e) asks.
 */
export async function sequencePlan(rows: SequencedRow[], ctx: SequenceContext): Promise<{ run_order: RunOrderStep[]; run_order_note: string }> {
  const deadline = Date.now() + ctx.budgetMs;
  const [{ goRequires, goJoint }, py] = await Promise.all([goRequirements(rows, ctx.goSource, deadline), ctx.root ? pythonRelocks(relocksOf(rows), ctx.root, ctx.pypiSource, deadline) : undefined]);
  const peers = ctx.peers;
  // A workspace member's directory holds no lockfile of its own: npm acts on the nearest one above it (lit's
  // packages/benchmarks: its `npm update tachometer` changes the root package-lock.json), so its steps are ordered
  // with that lockfile's (fix round a1201, R3B).
  const jsLockfileOf = peers ? (dir: string) => peers.lockfileFor(path.resolve(peers.root, dir)) ?? npmLockfileOf(path.resolve(peers.root, dir), peers.root) : undefined;
  const result = buildRunOrder({ rows, totalRows: ctx.totalRows, heldUnclean: ctx.heldUnclean, goRequires, goJoint, ...(py ?? {}), peerConflict: peers ? peerConflictReader(peers) : undefined, declaredOperator: ctx.declaredOperator, withheldSteps: ctx.withheldSteps, leftOutRefreshes: ctx.leftOutRefreshes, projectsLeftOut: ctx.projectsLeftOut, cargoDependsOn: ctx.cargoDependsOn, extraSteps: ctx.extraSteps, settleCargo: ctx.settleCargo, jsLockfileOf, incomplete: ctx.incomplete });
  for (const [row, why] of result.peerBlocked) if (!row.reasons.includes(why)) row.reasons.push(why);
  // Said on every row, so a pass that no longer counts a row takes the mark back (the planner sequences twice
  // when a row is judged again).
  const counted = new Set(result.counted);
  for (const row of rows) row.in_run_order = counted.has(row);
  // The step runs and the copy stays listed: said on the row, which is where in_run_order is read.
  const listed = new Set(result.stillListed);
  for (const row of rows) {
    row.reasons = row.reasons.filter((x) => !x.startsWith(STAYS_LISTED_START));
    if (!listed.has(row)) continue;
    const ids = row.remainsAffectedBy ?? [];
    row.reasons.push(
      `${STAYS_LISTED_START}${ids.join(", ")}, so a scan after the run still lists ${row.package}${row.targetVersion ? `, at ${row.targetVersion}` : ""}: the row is not counted as fixed (in_run_order is false) and nothing published clears ${ids.length === 1 ? "that advisory" : "those advisories"}`,
    );
  }
  return { run_order: result.run_order, run_order_note: result.run_order_note };
}

/** At most this many copies are named per group in the note; the rest are counted. */
const NAMED_PER_GROUP = 6;
/** At most this many merge and Go notes are spelled out; the rest are counted. */
const MAX_NOTES = 12;

function named(rows: SequencedRow[]): string {
  const shown = rows.slice(0, NAMED_PER_GROUP).map(copyOf);
  return `${shown.join(", ")}${rows.length > NAMED_PER_GROUP ? ` and ${rows.length - NAMED_PER_GROUP} more` : ""}`;
}

/** What the script covers (the rows shown that a command fixes here) and what it leaves out, by why. */
function runOrderNote(opts: RunOrderOptions, runnable: SequencedRow[], peerBlocked: Map<SequencedRow, string>, stepList: RunOrderStep[], notes: string[], relockHeld: Map<SequencedRow, string> = new Map()): string {
  const steps = stepList.length;
  const cargoMoves = stepList.some((s) => s.run.startsWith("cargo update "));
  const ran = runnable.filter((r) => !peerBlocked.has(r));
  const parts: string[] = [];
  const shown = opts.rows.length;
  const order = `${cargoMoves ? "Cargo's pre-updates and `--precise` moves before anything else in their directory (a crate before the crates that depend on it; each `--precise` names the version it moves, so it fails rather than lowers one an earlier step moved), then " : ""}upgrades first, then in-range refreshes (which never lower what an upgrade set), and every parent upgrade before the refreshes that follow it`;
  const missing = opts.incomplete;
  if (missing && missing.rows > 0) {
    // A partial plan is never called safe to run (fix round a1201, C5): the rows not checked have no step here.
    const rows = `${missing.rows} row${missing.rows === 1 ? " was" : "s were"} not checked in this call (${missing.why}) and ${missing.rows === 1 ? "has" : "have"} no step here`;
    parts.push(
      steps === 0
        ? `run_order is empty and INCOMPLETE: ${rows}; call upgrade_planner again`
        : `run_order is INCOMPLETE: ${steps} step${steps === 1 ? "" : "s"} for ${ran.length} of the ${shown} row${shown === 1 ? "" : "s"} shown, while ${rows}; call upgrade_planner again before running it. The steps are ordered so that no step lowers a version that is installed or that an earlier step sets, each in the directory it names: ${order}`,
    );
  } else {
    parts.push(
      steps === 0
        ? `run_order is empty: none of the ${shown} row${shown === 1 ? "" : "s"} shown is fixed on this host by a command`
        : // Not "safe to run" (fix round a1201, R3B): the order is planned, never executed by this tool, and a row is
          // counted fixed only for a command form measured to move its copy (live/js-command-effects.ts).
          `run_order is ${steps} step${steps === 1 ? "" : "s"} for ${ran.length} of the ${shown} row${shown === 1 ? "" : "s"} shown, to run from the first step to the last, each in the directory it names; the order is planned so that no step lowers a version that is installed or that an earlier step sets, but this tool did not execute it. A row is counted as fixed only where the step's command is expected to move that copy (for npm, pnpm and Yarn, by command forms measured on public fixtures); run vulnerability_scan again after the last step. Order: ${order}`,
    );
  }
  // The steps to review before running the script, said apart from the order, which stays (fix round a1201, C6).
  const majors = stepList.filter((s) => s.crosses_major);
  if (majors.length > 0) {
    const one = majors.length === 1;
    parts.push(
      `${one ? "Step" : "Steps"} ${stepNumbers(majors.map((s) => s.n))} cross${one ? "es" : ""} a major version (crosses_major on the step): read upgrade_impact for ${one ? "it" : "each"} before running the script; the order is kept, since later steps can depend on ${one ? "it" : "them"}`,
    );
  }
  // What is checked below a step, said as it is (review 21's last read, 2026-12-21: the sentence had claimed one
  // level for every upgraded package, where a crates.io, PyPI or Go parent upgrade and what a refresh installs get none).
  // held-second-level.ts: an npm target's dependencies' exact pins are judged; nothing deeper is.
  if (steps > 0) parts.push("Beyond the own advisories of the releases the plan names, what a step installs is checked only in part: for npm packages, a fix target and a lever's release are checked for the dependencies they hold one level down and for those dependencies' exact pins two levels down, and the release a range command installs in place of the target one level down; for crates.io, PyPI and Go, a direct upgrade (or the release a cargo range command installs in its place) is checked for what it requires; an npm, pnpm, Yarn or Bun step to a new major version is read for what the releases its command installs require, and so on down (at most 200 releases). Nothing else is: not the own advisories of the release an npm, pnpm, Yarn or Bun refresh resolves to, which the plan does not name, not what a refresh inside a major installs (a Poetry refresh's direct requirements excepted), not what a crates.io, PyPI or Go parent upgrade's release requires, nothing deeper, and not what the package manager's resolver picks besides, so run vulnerability_scan again after running it");
  if (opts.totalRows > shown) parts.push(`it covers only the rows shown, not the other ${opts.totalRows - shown} (${moreRowsHint(shown, opts.totalRows)})`);
  const forced = ran.filter((r) => overrideCommandsOf(r).length > 0);
  if (forced.length > 0) parts.push(`${forced.length} of them force a version with an override or resolution written by \`npm pkg set\` (${named(forced)}): it applies to every copy its key names, so re-scan after running`);
  const lingering = ran.filter((r) => staysListed(r) && stepList.some((s) => s.fixes.includes(keyOf(r))));
  if (lingering.length > 0) {
    const one = lingering.length === 1;
    parts.push(`${lingering.length} row${one ? "" : "s"} these steps move ${one ? "is" : "are"} not counted as fixed, because ${one ? "its target is" : "their targets are"} still affected by an advisory no release fixes (${named(lingering)}; remainsAffectedBy on the row): the step clears the other advisories and the copy stays listed`);
  }
  const leftOut = ran.filter((r) => (opts.leftOutRefreshes?.(r) ?? 0) > 0);
  if (leftOut.length > 0) {
    const one = leftOut.length === 1;
    parts.push(`${leftOut.length} row${one ? "" : "s"} here ${one ? "is" : "are"} not counted as fixed: a refresh ${one ? "it names was" : "they name were"} left out, read against the lockfile as it is rather than as the steps before ${one ? "it" : "them"} leave it (${named(leftOut)}; ${one ? "its reasons say" : "their reasons say"} which, and what to do after the run)`);
  }
  const wide = ran.filter((r) => (opts.projectsLeftOut?.(r) ?? 0) > 0);
  if (wide.length > 0) {
    const one = wide.length === 1;
    parts.push(`${wide.length} row${one ? "" : "s"} here ${one ? "is" : "are"} not counted as fixed: more projects hold the copy than ${one ? "its" : "their"} steps reach (${named(wide)}; ${one ? "its reasons say" : "their reasons say"} how many): plan each of the others with project_path`);
  }
  const inScript = new Set(runnable);
  const withheld = (r: SequencedRow) => opts.withheldSteps?.(r) ?? 0;
  // Steps that would run in a directory whose name is not safe in a command are withheld; the
  // row's steps elsewhere stay in the script (audit 2026-11-25 blind check: one odd directory
  // emptied run_order for the whole package).
  const partly = ran.filter((r) => withheld(r) > 0);
  const withheldTotal = opts.rows.reduce((n, r) => n + withheld(r), 0);
  if (withheldTotal > 0) {
    const one = withheldTotal === 1;
    const tail = partly.length > 0 ? `; ${partly.length} row${partly.length === 1 ? " is" : "s are"} here only for ${partly.length === 1 ? "its" : "their"} other directories and ${partly.length === 1 ? "is" : "are"} not counted as fixed (${named(partly)})` : "";
    parts.push(`${withheldTotal} step${one ? " was" : "s were"} withheld because ${one ? "it" : "they"} would run in a directory whose name is not safe to put in a command (it holds characters a shell reads as code; the rows' reasons name it, escaped): do ${one ? "it" : "them"} by hand${tail}`);
  }
  const unsafe = opts.rows.filter((r) => withheld(r) > 0 && !inScript.has(r));
  // Each row is named once, in the first group that holds it: one with every step withheld there.
  const rows = opts.rows.filter((r) => !unsafe.includes(r));
  const eligible = (r: SequencedRow) => !inScript.has(r) && !opts.heldUnclean(r) && (FIX_ACTIONS.has(r.action) || r.action === "override_or_replace") && (r.action !== "upgrade_direct" || r.targetVersion !== null);
  const hand = rows.filter((r) => eligible(r) && isHandEdit(r));
  // The script alone does not finish the job: what is left to edit by hand is counted and named.
  if (hand.length > 0) parts.push(`${hand.length} row${hand.length === 1 ? " is a hand edit" : "s are hand edits"} and ${hand.length === 1 ? "is" : "are"} not in this script: ${named(hand)} (a manifest or lockfile edit, or an override that crosses a major; ${hand.length === 1 ? "its reasons say" : "their reasons say"} what to edit)`);
  const groups: Array<[string, SequencedRow[]]> = [
    ["have their steps in a directory whose name is not safe to put in a command (handled by hand; their reasons name it, escaped)", unsafe],
    ["name no command for their fix (their reasons say why)", rows.filter((r) => eligible(r) && !isHandEdit(r) && r.action !== "override_or_replace")],
    ["name no confirmed target (NOT CHECKED; their reasons say why)", rows.filter((r) => r.action === "upgrade_direct" && r.targetVersion === null && !opts.heldUnclean(r))],
    ["are held (a target that is NOT a clean fix, because it holds or brings in an affected release, or a check that could not be finished; their reasons say which and what to do)", rows.filter((r) => FIX_ACTIONS.has(r.action) && opts.heldUnclean(r))],
    ["are not counted as fixed by their commands (override_or_replace, upgrade_parent_unverified: check their reasons first)", rows.filter((r) => (r.action === "override_or_replace" && !inScript.has(r) && !hand.includes(r)) || r.action === "upgrade_parent_unverified")],
    ["apply where the code is built, not on this host (not_built_on_this_host)", rows.filter((r) => r.action === "not_built_on_this_host")],
    [
      "have nothing to run (waiting on upstream, no fix, not determined, not checked, hold, or remove)",
      rows.filter((r) => !FIX_ACTIONS.has(r.action) && !["override_or_replace", "upgrade_parent_unverified", "not_built_on_this_host"].includes(r.action)),
    ],
    ["break a peer range an installed dependency declares (their reasons say which and what to upgrade with them)", [...peerBlocked.keys()].filter((r) => !relockHeld.has(r))],
    ["cannot be re-locked as planned (another locked package holds the pin, or the lockfile contradicts itself; their reasons say which)", [...relockHeld.keys()]],
  ];
  const left = groups.filter(([, rows]) => rows.length > 0).map(([why, rows]) => `${rows.length} that ${why}: ${named(rows)}`);
  if (left.length > 0) parts.push(`Left out: ${left.join("; ")}`);
  const said = [...new Set(notes)];
  pushAll(parts, said.slice(0, MAX_NOTES));
  if (said.length > MAX_NOTES) parts.push(`and ${said.length - MAX_NOTES} more such notes`);
  return `${parts.join(". ")}.`;
}
