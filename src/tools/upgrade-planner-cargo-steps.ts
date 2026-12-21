// SPDX-License-Identifier: Apache-2.0
/**
 * Cargo steps whose preconditions are read before they are named (wave 2, design 2b), so that a
 * step either works on the lockfile it will meet or is not a command:
 *
 * - Every `cargo update -p name@installed --precise target` gets the pre-update it needs: the
 *   target release's own requirements (sparse index) against the locked versions
 *   (fix-paths.ts cargoPrecisePrerequisites). starship v1.0.0: chrono 0.4.30 needs iana-time-zone,
 *   which needs core-foundation-sys ^0.8.3 while 0.8.2 is locked; tempfile 3.4.0 needs fastrand
 *   ^1.6.0 while 1.5.0 is locked. Only the refresh path had it; a direct upgrade's and a parent
 *   lever's `--precise` did not, and both failed. When the requirements cannot be read in time, the
 *   step is words with the reason, not a command.
 * - A `cargo add` across an incompatible line while another locked crate still requires the old
 *   line, where both lines link the same native library (`links`): Cargo allows one package per
 *   native library in a build, so the command cannot resolve (git2 0.21 beside shadow-rs's git2
 *   0.13: both libgit2-sys lines link "git2"). No command: words naming the crate to move first.
 * - The order of `--precise` steps in run_order: a crate is moved before the crates that depend
 *   on it (cargoDependsOn), because `--precise` on a crate also moves the dependencies its new
 *   release needs, and a later step naming such a dependency at its old version finds nothing
 *   (crossbeam-epoch before crossbeam-utils, openssl before openssl-src).
 */

import * as path from "node:path";
import { pushAll } from "../array-utils.js";
import { cargoHoldWords, cargoPreciseCheck, cargoPreciseKept, cargoStepCommand, type CargoHold, type CargoMove, type CargoPreciseVerdict } from "../live/cargo-precise.js";
import type { FixPathSources } from "../live/fix-paths.js";
import { parseCargoLockPackages } from "../live/lockfile-parsers.js";
import { cargoReqAdmits } from "../live/range-satisfies.js";
import { isShellSafeName, isShellSafeVersion } from "../live/shell-safe.js";
import { compareVersions } from "../live/version-compare.js";
import { isPrereleaseVersion } from "../live/osv-ranges.js";
import { projectExists, projectReadFileSync } from "../project-fs.js";

/** How the reasons this pass writes start: a row with one is not counted as fixed by a command. */
export const CARGO_STEP_REASON_START = "Cargo: no command is named for ";
const CARGO_STEP_REASON = /^Cargo: no command is named for /;

export function hasCargoPrecondition(row: { reasons: string[] }): boolean {
  return row.reasons.some((r) => CARGO_STEP_REASON.test(r));
}

type Field = { dir: string; command: string };
type Instruction = { dir: string; instruction: string };

/** The row fields this pass reads and rewrites (a structural subset of upgrade_planner's row). */
export interface CargoStepRow {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  reasons: string[];
  upgradeCommands?: Array<Field & { refresh?: true; installs?: string }>;
  upgradeInstructions?: Instruction[];
  refreshCommands?: Field[];
  parentUpgrades?: Array<{
    levers: Array<{ name: string; version: string; to: string | null; commands?: Array<Field & { refresh?: true; installs?: string }>; instructions?: Instruction[] }>;
    refreshCommands?: Field[];
  }>;
}

const PRECISE = /^cargo update -p ([A-Za-z0-9_-]+)@(\S+) --precise (\S+)$/;
const ADD = /^cargo add "?([A-Za-z0-9_-]+)@[=^~]?([^"\s]+)"?(?: .*)?$/;

/** Cargo's compatibility line: one copy per line per lockfile ("1", "0.10", "0.0.3"). */
function cargoLine(version: string): string {
  const [major, minor, patch] = version.split(/[.+-]/);
  return major !== "0" ? major : minor !== "0" ? `0.${minor}` : `0.0.${patch}`;
}

/** The nearest Cargo.lock at or above `dir` (inside `root`); null when there is none. */
export function cargoLockFor(root: string, dir: string): string | null {
  const top = path.resolve(root);
  let at = path.resolve(top, dir);
  for (let i = 0; i < 32; i++) {
    const file = path.join(at, "Cargo.lock");
    if (projectExists(file)) return file;
    const r = path.relative(top, at);
    if (r === "" || r.startsWith("..") || path.isAbsolute(r)) return null;
    at = path.dirname(at);
  }
  return null;
}

function readText(file: string): string | null {
  try {
    return projectReadFileSync(file, "utf8");
  } catch {
    return null;
  }
}

/** A lockfile's packages and its edges, `name@version` keyed. */
interface CargoGraph {
  packages: ReturnType<typeof parseCargoLockPackages>;
  /** name -> locked versions */
  locked: Map<string, string[]>;
  /** name@version -> name@version of its dependencies */
  deps: Map<string, string[]>;
}

function graphOf(content: string): CargoGraph {
  const packages = parseCargoLockPackages(content);
  const locked = new Map<string, string[]>();
  for (const p of packages) locked.set(p.name, [...(locked.get(p.name) ?? []), p.version]);
  const deps = new Map<string, string[]>();
  for (const p of packages) {
    const out: string[] = [];
    for (const d of p.dependencies) {
      const [n, v] = d.split(" ");
      const version = v ?? (locked.get(n)?.length === 1 ? locked.get(n)![0] : null);
      if (version) out.push(`${n}@${version}`);
    }
    deps.set(`${p.name}@${p.version}`, out);
  }
  return { packages, locked, deps };
}

/**
 * Whether `dependent` (name@version) depends, directly or not, on `dependency` in the lockfile at
 * or above `dir`; for run_order's order of `--precise` steps. Reads each lockfile once.
 */
export function cargoDependencyReader(root: string): (dir: string, dependent: string, dependency: string) => boolean {
  const graphs = new Map<string, CargoGraph | null>();
  const closures = new Map<string, Set<string>>();
  const graphFor = (dir: string): { file: string; graph: CargoGraph } | null => {
    const file = cargoLockFor(root, dir);
    if (!file) return null;
    if (!graphs.has(file)) {
      const text = readText(file);
      graphs.set(file, text === null ? null : graphOf(text));
    }
    const graph = graphs.get(file);
    return graph ? { file, graph } : null;
  };
  return (dir, dependent, dependency) => {
    const g = graphFor(dir);
    if (!g) return false;
    const key = `${g.file}\0${dependent}`;
    let seen = closures.get(key);
    if (!seen) {
      seen = new Set<string>();
      const stack = [...(g.graph.deps.get(dependent) ?? [])];
      while (stack.length > 0 && seen.size < 5000) {
        const k = stack.pop()!;
        if (seen.has(k)) continue;
        seen.add(k);
        for (const d of g.graph.deps.get(k) ?? []) stack.push(d);
      }
      closures.set(key, seen);
    }
    return seen.has(dependency);
  };
}

/** A conflict on a native library: the crate that keeps the old line, and the library both lines link. */
interface LinksConflict {
  holder: string;
  holderVersion: string;
  library: string;
  sys: string;
  oldSys: string;
  newSys: string;
}

const MAX_WALK = 60;
const LIBRARY = /^[A-Za-z0-9_.+-]{1,64}$/;

/**
 * For `cargo add crate@target` over `installed` on another compatibility line: a locked crate (not
 * the project's own) that keeps requiring `installed`, and a crate both trees need on different
 * lines that links the same native library. Three outcomes, never two: a check that could not finish
 * (the deadline, a failed index read, the walk's bound) is "unknown", never "none" (lead, wave 2:
 * under a slow crates.io the unfinished check read as no conflict and `cargo add git2@0.21.0` ran).
 */
type LinksVerdict = { kind: "conflict"; conflict: LinksConflict } | { kind: "none" } | { kind: "unknown"; why: string };

async function linksConflict(sources: FixPathSources, graph: CargoGraph, crate: string, installed: string, target: string, deadline: number): Promise<LinksVerdict> {
  const from = `${crate}@${installed}`;
  const holder = graph.packages.find((p) => p.source !== null && (graph.deps.get(`${p.name}@${p.version}`) ?? []).includes(from));
  // No other locked crate keeps the old line: the old copy leaves with the upgrade, so nothing can clash.
  if (!holder) return { kind: "none" };
  // The old copy's own tree stays with it.
  const oldTree = new Map<string, string>();
  const seen = new Set<string>();
  const stack = [from];
  while (stack.length > 0) {
    if (seen.size >= 400) return { kind: "unknown", why: `${crate} ${installed}'s locked tree is larger than this check reads` };
    const k = stack.pop()!;
    if (seen.has(k)) continue;
    seen.add(k);
    const at = k.lastIndexOf("@");
    if (!oldTree.has(k.slice(0, at))) oldTree.set(k.slice(0, at), k.slice(at + 1));
    for (const d of graph.deps.get(k) ?? []) stack.push(d);
  }
  const sparse = async (name: string) => {
    if (Date.now() > deadline) return null;
    const left = deadline - Date.now();
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), left);
      timer.unref?.();
    });
    const read = async () => {
      const hit = await sources.cratesSparse(name).catch(() => null);
      // A record cached before `links` was read cannot answer: read again, and an unanswered read is unknown.
      if (hit && hit.links === undefined) {
        const fresh = await sources.cratesSparse(name, true).catch(() => null);
        return fresh && fresh.links !== undefined ? fresh : null;
      }
      return hit;
    };
    const out = await Promise.race([read(), late]);
    clearTimeout(timer);
    return out;
  };
  const unread = (name: string) => ({ kind: "unknown" as const, why: Date.now() > deadline ? `the crates.io index did not answer for ${name} within this call's time` : `the crates.io index could not be read for ${name}` });
  const visited = new Set<string>();
  const queue: Array<[string, string]> = [[crate, target]];
  while (queue.length > 0) {
    const [name, version] = queue.shift()!;
    if (visited.has(`${name}@${version}`)) continue;
    visited.add(`${name}@${version}`);
    if (visited.size > MAX_WALK) return { kind: "unknown", why: `${crate} ${target} brings in more new crates than this check reads (${MAX_WALK})` };
    const record = await sparse(name);
    if (!record) return unread(name);
    const reqs = record.reqs[version];
    if (!reqs) return { kind: "unknown", why: `the crates.io index lists no requirements for ${name} ${version}` };
    for (const [dep, entries] of Object.entries(reqs)) {
      const lockedVersions = graph.locked.get(dep) ?? [];
      for (const { req, optional } of entries) {
        if (optional && lockedVersions.length === 0) continue;
        if (lockedVersions.some((v) => cargoReqAdmits(req, v) === true)) continue;
        const depRecord = await sparse(dep);
        if (!depRecord) return unread(dep);
        const best = depRecord.versions
          .filter((v) => !isPrereleaseVersion(v, "crates.io") && cargoReqAdmits(req, v) === true)
          .sort((a, b) => compareVersions(b, a, "crates.io"))[0];
        if (!best) return { kind: "unknown", why: `no release of ${dep} matches ${name} ${version}'s requirement "${req}"` };
        const old = oldTree.get(dep);
        const library = depRecord.links?.[best];
        if (old && cargoLine(old) !== cargoLine(best) && library && depRecord.links?.[old] === library) {
          return { kind: "conflict", conflict: { holder: holder.name, holderVersion: holder.version, library, sys: dep, oldSys: old, newSys: best } };
        }
        if (!visited.has(`${dep}@${best}`)) queue.push([dep, best]);
      }
    }
  }
  return { kind: "none" };
}

function linksUnknownWords(crate: string, installed: string, target: string, why: string): string {
  const safeWhy = why.replace(/[^\x20-\x7e]/g, "?");
  return (
    `\`cargo add ${crate}@${target}\`: the check that ${crate} ${target} and the ${crate} ${installed} another locked crate keeps do not link the same native library (Cargo allows one per build) could not be finished in this call (${safeWhy}), so the command is not given. ` +
    `Call upgrade_planner again; or run it knowingly, and if cargo reports "links to the native library", put back the requirement the step changed (if_it_fails) and move the crate that keeps ${crate} ${installed} first`
  );
}

function linksWords(crate: string, installed: string, target: string, c: LinksConflict): string {
  const safe = [c.holder, c.sys].every((n) => isShellSafeName(n, "crates.io")) && [c.holderVersion, c.oldSys, c.newSys].every(isShellSafeVersion);
  const library = LIBRARY.test(c.library) ? `"${c.library}"` : "the same native library";
  if (!safe) {
    return `\`cargo add ${crate}@${target}\`: another locked crate still requires ${crate} ${installed}'s line, and both lines link ${library}, which Cargo allows once per build, so the command cannot resolve. Move the crate that requires ${crate} ${installed} first, then upgrade ${crate}`;
  }
  return (
    `\`cargo add ${crate}@${target}\`: ${c.holder} ${c.holderVersion} still requires ${crate} on its ${cargoLine(installed)} line, so ${crate} ${installed} stays in the build beside ${target}; ` +
    `${crate} ${installed} brings in ${c.sys} ${c.oldSys} and ${crate} ${target} needs ${c.sys} ${c.newSys}, and both link the native library ${library}, which Cargo allows once per build, so cargo refuses it ("failed to select a version for ${c.sys}"). ` +
    `Upgrade ${c.holder} first to a release that requires ${crate} ${cargoLine(target)} (or no ${crate}), or remove it; then upgrade ${crate}`
  );
}

function preciseWords(name: string, installed: string, target: string, why: string | null = null): string {
  // The check's own reason when it gave one (a1201: "the index did not answer" was said for every kind of unknown).
  const reason = why === null ? "the crates.io index did not answer for every crate it needs in time" : why.replace(/[^\x20-\x7e]/g, "?").slice(0, 300);
  return (
    `\`cargo update -p ${name}@${installed} --precise ${target}\`: what ${name} ${target} requires could not be compared with the locked versions in this call (${reason}), so whether it resolves here, and what must move first, is not known. ` +
    `Run it, and if cargo reports that it failed to select a version for a crate, run \`cargo update -p <that crate>\` first and then run it again`
  );
}

/** A `--precise` that cannot resolve in this lockfile (cargo-precise.ts): what holds it, and what moves it. */
function heldWords(name: string, installed: string, target: string, hold: CargoHold, holders: string[]): string {
  const parents = holders.length > 0 ? `${holders.slice(0, 3).join(", ")}${holders.length > 3 ? ` (and ${holders.length - 3} more)` : ""}` : null;
  return (
    `\`cargo update -p ${name}@${installed} --precise ${target}\`: it cannot resolve in this Cargo.lock: ${cargoHoldWords(hold)} (cargo would stop with "failed to select a version for ${isShellSafeName(hold.crate, "crates.io") ? hold.crate : "a crate"}"). ` +
    (parents
      ? `What requires ${name} ${installed} (${parents}) has to move to a release that takes a ${name} which resolves here, or the crate that holds ${isShellSafeName(hold.crate, "crates.io") ? hold.crate : "it"} has to move first`
      : `The crate that holds ${isShellSafeName(hold.crate, "crates.io") ? hold.crate : "it"} has to move first`)
  );
}

/** How the reason starts on a transitive row whose parent upgrade leaves the old parent copy locked. */
export const CARGO_KEPT_PARENT_START = "Cargo: the old copy stays: ";

/** Whether withCargoKeptCopies found a parent upgrade of the row that leaves the old parent copy: not counted as fixed. */
export function hasCargoKeptParent(row: { reasons: string[] }): boolean {
  return row.reasons.some((r) => r.startsWith(CARGO_KEPT_PARENT_START));
}

/** Holders named per row; the rest are counted. */
const MAX_KEPT_NAMED = 4;

/**
 * A `cargo add crate@target` across a compatibility line changes the project's own requirement and
 * nothing else: every other locked crate that requires `crate` on the old line keeps its locked
 * copy, so the lockfile holds both lines afterwards. vaultwarden 1.25.0 (audit 2026-12-11, C5):
 * `cargo add diesel@2.3.10` exited 0 and diesel 1.4.8 stayed for migrations_internals 1.4.1; cookie
 * 0.16.0 stayed for rocket_http and cookie_store, idna 0.2.3 for cookie_store, publicsuffix and
 * trust-dns-proto, ring 0.16.20 likewise, while each row was counted as fixed.
 *
 * Read from Cargo.lock alone (its edges name the copy each crate uses). A registry or git crate
 * that depends on the old copy cannot be reached only through that copy (the lockfile's graph of
 * such crates has no cycles), so it stays when only the project's requirement moves, and its locked
 * copy with it. The row then says which crates keep the copy and is a hand edit, as an npm row whose
 * copy other packages keep is (upgrade-planner-shared-copy.ts): the command stays on the row, out of
 * run_order. A parent upgrade whose `cargo add` leaves the old parent copy locked leaves the row's
 * own copy under it too. Whether another step of the plan moves those crates is not modeled.
 */
export function withCargoKeptCopies(rows: CargoStepRow[], root: string, applies: (row: CargoStepRow) => boolean = () => true): void {
  const graphs = new Map<string, CargoGraph | null>();
  const graphAt = (dir: string) => {
    const file = cargoLockFor(root, dir);
    if (!file) return null;
    if (!graphs.has(file)) {
      const text = readText(file);
      graphs.set(file, text === null ? null : graphOf(text));
    }
    return graphs.get(file) ?? null;
  };
  /** The locked crates, other than the project's own, that require `crate@installed`. */
  const holdersOf = (dir: string, crate: string, installed: string): string[] => {
    const graph = graphAt(dir);
    if (!graph) return [];
    const from = `${crate}@${installed}`;
    return graph.packages
      .filter((p) => p.source !== null && (graph.deps.get(`${p.name}@${p.version}`) ?? []).includes(from))
      .map((p) => `${p.name} ${p.version}`)
      .filter((t) => /^[A-Za-z0-9_.+ -]{1,100}$/.test(t));
  };
  const namedList = (holders: string[]) => `${holders.slice(0, MAX_KEPT_NAMED).join(", ")}${holders.length > MAX_KEPT_NAMED ? ` and ${holders.length - MAX_KEPT_NAMED} more` : ""}`;
  for (const row of rows) {
    if (row.ecosystem !== "crates.io" || !applies(row)) continue;
    const say = (text: string) => {
      if (!row.reasons.includes(text)) row.reasons.push(text);
    };
    const instruct = (dir: string, instruction: string) => {
      row.upgradeInstructions = [...(row.upgradeInstructions ?? []).filter((i) => !(i.dir === dir && i.instruction === instruction)), { dir, instruction }];
    };
    for (const c of row.upgradeCommands ?? []) {
      const add = ADD.exec(c.command);
      const installed = row.currentVersion;
      if (!add || add[1] !== row.package || !installed || cargoLine(installed) === cargoLine(add[2])) continue;
      const holders = holdersOf(c.dir, add[1], installed);
      if (holders.length === 0) continue;
      const [crate, target] = [add[1], add[2]];
      const one = holders.length === 1;
      say(
        `Other packages that use this copy of ${crate} keep one on its old line after this upgrade: ${namedList(holders)} ${one ? "requires" : "require"} ${crate} ${installed} in Cargo.lock, and \`cargo add\` changes only this project's own requirement, ` +
          `so Cargo keeps ${crate} ${installed} for ${one ? "it" : "them"} beside the new copy (one copy per compatibility line: ${cargoLine(installed)} and ${cargoLine(target)}). ` +
          `Upgrading ${crate} moves only this project's own copy: ${crate} ${installed} stays in Cargo.lock until ${one ? "that crate moves" : "those crates move"} to a release that requires ${crate} ${cargoLine(target)} (or no ${crate}); whether another step of this plan moves ${one ? "it" : "them"} was not worked out. ` +
          `So this row is not counted as fixed and is a hand edit, not in run_order`,
      );
      instruct(c.dir, `after upgrading ${crate}, ${crate} ${installed} remains in Cargo.lock for ${namedList(holders)}: upgrade ${one ? "that crate" : "those crates"} to a release that requires ${crate} ${cargoLine(target)} (or remove ${one ? "it" : "them"}), then run vulnerability_scan`);
    }
    for (const u of row.parentUpgrades ?? []) {
      for (const lever of u.levers) {
        for (const c of lever.commands ?? []) {
          const add = ADD.exec(c.command);
          if (!add || add[1] !== lever.name || cargoLine(lever.version) === cargoLine(add[2])) continue;
          const holders = holdersOf(c.dir, lever.name, lever.version);
          if (holders.length === 0) continue;
          const one = holders.length === 1;
          const copy = `${row.package}${row.currentVersion ? ` ${row.currentVersion}` : ""}`;
          say(
            `${CARGO_KEPT_PARENT_START}the upgrade of ${lever.name} changes only this project's own requirement, and ${namedList(holders)} ${one ? "requires" : "require"} ${lever.name} ${lever.version} in Cargo.lock, ` +
              `so Cargo keeps ${lever.name} ${lever.version} beside the new copy, and with it the ${copy} it brings in. ` +
              `${copy} stays in Cargo.lock until ${one ? "that crate moves" : "those crates move"} to a release that requires ${lever.name} ${cargoLine(add[2])} (or no ${lever.name}); whether another step of this plan moves ${one ? "it" : "them"} was not worked out. ` +
              `So this row is not counted as fixed and is a hand edit, not in run_order`,
          );
          instruct(c.dir, `after upgrading ${lever.name}, ${lever.name} ${lever.version} remains in Cargo.lock for ${namedList(holders)}, and ${copy} under it: upgrade ${one ? "that crate" : "those crates"} to a release that requires ${lever.name} ${cargoLine(add[2])} (or remove ${one ? "it" : "them"}), then run vulnerability_scan`);
        }
      }
    }
  }
}

const WORKSPACE_TABLE = /^\s*\[workspace\]\s*(?:#.*)?$/m;

/** A `[workspace]` table's `members` or `exclude` patterns, as written. */
function workspaceList(manifest: string, key: "members" | "exclude"): string[] {
  const at = manifest.search(WORKSPACE_TABLE);
  if (at < 0) return [];
  const body = manifest.slice(at).split(/\n\s*\[(?!\s*")/)[0] ?? "";
  const list = new RegExp(`(?:^|\\n)\\s*${key}\\s*=\\s*\\[([\\s\\S]*?)\\]`).exec(body);
  return list ? [...list[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1].replace(/\\/g, "/").replace(/\/+$/, "")).slice(0, 300) : [];
}

/** Whether a workspace pattern (`crates/*`, `linux/uhid-sys`) names the relative directory `rel`. */
function patternNames(pattern: string, rel: string): boolean {
  const p = pattern.replace(/^\.\//, "").split("/");
  const r = rel.split("/");
  if (p.length !== r.length) return false;
  return p.every((seg, i) => new RegExp(`^${seg.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, "[^/]*").replace(/\?/g, "[^/]")}$`).test(r[i]));
}

/**
 * Why the Cargo.lock nearest a step's directory is not the one cargo uses there, or null when it is
 * (a1201 C9). cargo works on the nearest Cargo.toml at or above the directory and locks the whole
 * workspace in its root's Cargo.lock: rust-u2f's `linux/Cargo.lock` has no manifest beside it, and
 * `u2f-core/Cargo.lock` belongs to a workspace member, so neither is read by a build, and a command
 * run there acts on the root's lockfile, where the versions differ.
 */
export function unusedLockWords(root: string, dir: string): string | null {
  const lock = cargoLockFor(root, dir);
  if (!lock) return null;
  const top = path.resolve(root);
  const lockDir = path.dirname(lock);
  const rel = (p: string) => path.relative(top, p).replace(/\\/g, "/") || ".";
  const relLock = rel(lock);
  const safe = (s: string) => (/^[A-Za-z0-9_./-]{1,200}$/.test(s) ? s : "this folder");
  // The package cargo works on: the nearest Cargo.toml at or above the step's directory.
  let pkgDir: string | null = null;
  for (let at = path.resolve(top, dir), i = 0; i < 32; i++) {
    if (projectExists(path.join(at, "Cargo.toml"))) {
      pkgDir = at;
      break;
    }
    const r = path.relative(top, at);
    if (r === "" || r.startsWith("..") || path.isAbsolute(r)) break;
    at = path.dirname(at);
  }
  if (!pkgDir) return `${safe(relLock)} has no Cargo.toml beside it or above it in this project, so cargo never reads it and a build does not install what it lists; no command is named for it (remove it if it is left over)`;
  // Its workspace root: itself when it declares [workspace], else the nearest one above that lists it as a member.
  let wsRoot = pkgDir;
  const own = readText(path.join(pkgDir, "Cargo.toml")) ?? "";
  if (!WORKSPACE_TABLE.test(own)) {
    for (let at = path.dirname(pkgDir), i = 0; i < 32; i++) {
      const r = path.relative(top, at);
      if (r.startsWith("..") || path.isAbsolute(r)) break;
      const text = readText(path.join(at, "Cargo.toml"));
      if (text !== null && WORKSPACE_TABLE.test(text)) {
        const member = path.relative(at, pkgDir).replace(/\\/g, "/");
        if (workspaceList(text, "members").some((m) => patternNames(m, member)) && !workspaceList(text, "exclude").some((m) => patternNames(m, member))) wsRoot = at;
        break;
      }
      if (r === "") break;
      at = path.dirname(at);
    }
  }
  if (path.resolve(wsRoot) === path.resolve(lockDir)) return null;
  const used = path.join(wsRoot, "Cargo.lock");
  if (pkgDir !== lockDir) {
    return `${safe(relLock)} has no Cargo.toml beside it: cargo run in ${safe(rel(path.resolve(top, dir)))} works on ${safe(rel(path.join(pkgDir, "Cargo.toml")))} and its workspace's ${safe(rel(used))}, so ${safe(relLock)} is not what a build installs and no command is named for it (remove it if it is left over)`;
  }
  return `${safe(rel(pkgDir))} is a member of the workspace at ${safe(rel(wsRoot))}, which locks it in ${safe(rel(used))}: cargo does not read ${safe(relLock)}, so it is not what a build installs and no command is named for it (the workspace's own rows cover what is installed)`;
}

/**
 * The yanked crates' `cargo update -p … --precise …` steps (yanked_installed, yanked-advice.ts) put through the
 * same checks as the rows' (it resolves in this lock, the lockfile is the one cargo uses): a step that does not
 * resolve is no command and its note says why; one that needs pre-updates gets them, one command each, in order.
 */
export async function withYankedCargoChecks(
  block: { packages: Array<{ ecosystem: string; package: string; current_version: string; move_to_note: string; commands?: Array<{ dir: string; command: string }> }> } | null,
  root: string,
  sources: FixPathSources | null,
  deadline: number,
  book?: CargoMoveBook,
): Promise<void> {
  for (const y of block?.packages ?? []) {
    if (y.ecosystem !== "crates.io" || !y.commands?.length) continue;
    const row: CargoStepRow = { package: y.package, ecosystem: "crates.io", currentVersion: y.current_version, reasons: [], upgradeCommands: y.commands.map((c) => ({ ...c })) };
    await withCargoStepPreconditions([row], root, sources, deadline, book);
    const kept = (row.upgradeCommands ?? []).flatMap((c) => c.command.split(" && ").map((command) => ({ dir: c.dir, command })));
    if (kept.length > 0) y.commands = kept;
    else delete y.commands;
    const words = row.reasons.filter((r) => r.startsWith(CARGO_STEP_REASON_START) || r.startsWith(CARGO_ASSUMED_START));
    if (words.length > 0) y.move_to_note = `${y.move_to_note} ${words.join(" ")}`;
  }
}

/**
 * What each checked Cargo command moves in its lockfile, as cargo-precise.ts modeled it on the
 * ORIGINAL lock: a `--precise` step's crate and the copies its move takes along, and where each
 * plain pre-update was checked to land. run_order reads it to know the lock as it will be when each
 * step runs (cargoRunOrderSettler).
 */
export class CargoMoveBook {
  private readonly precise = new Map<string, CargoMove[]>();
  private readonly plain = new Map<string, string>();

  record(lockfile: string, verdict: Extract<CargoPreciseVerdict, { kind: "ok" }>, crate: string, from: string, to: string): void {
    this.precise.set(`${lockfile}\0${crate}@${from}>${to}`, verdict.moves ?? [{ crate, from, to }]);
    for (const p of verdict.precise) if (p.moves) this.precise.set(`${lockfile}\0${p.crate}@${p.from}>${p.to}`, p.moves);
    for (const [spec, landing] of Object.entries(verdict.prereqTo ?? {})) this.plain.set(`${lockfile}\0${spec}`, landing);
  }

  movesOf(lockfile: string, crate: string, from: string, to: string): CargoMove[] | undefined {
    return this.precise.get(`${lockfile}\0${crate}@${from}>${to}`);
  }

  plainTo(lockfile: string, spec: string): string | undefined {
    return this.plain.get(`${lockfile}\0${spec}`);
  }
}

/** A run_order step as the sequencer holds it before numbering. */
export interface SettleStep {
  dir: string;
  run: string;
  fixes: Set<string>;
}

const PLAIN_UPDATE = /^cargo update((?: -p \S+)+)$/;

/**
 * run_order's Cargo steps against the lock as it will be when each runs (fix round a1201, lane r3a).
 * Each step was checked, and its pre-updates computed, on the ORIGINAL Cargo.lock; run in sequence, an
 * earlier step can already have moved a crate a later one names (helix 23.05: `cargo update -p
 * syn@2.0.15 --precise 2.0.119` three times, the second and third failing with "did not match any
 * packages"; `-p proc-macro2@1.0.56` after a quote move had taken it to 1.0.107). Walking the steps in
 * order, applying what each moves (CargoMoveBook; a step the book does not hold moves its own crate):
 * a `-p name@version` that will no longer exist is re-pointed at the version that will be there, or
 * the step is left out when its target is already reached (its rows then count on the step that
 * moves it); a plain pre-update of a copy already moved, or already named, is left out. After a step
 * whose effect is not modeled (`cargo add`), later steps on that lock are kept as planned.
 */
export function cargoRunOrderSettler(root: string, book: CargoMoveBook | null): (steps: SettleStep[]) => { steps: SettleStep[]; notes: string[] } {
  return (steps) => {
    const states = new Map<string, { locked: Map<string, string[]>; mover: Map<string, SettleStep>; named: Set<string>; unmodeled: boolean } | null>();
    const out: SettleStep[] = [];
    const left: string[] = [];
    const repointed: string[] = [];
    for (const s of steps) {
      const file = s.run.startsWith("cargo ") ? cargoLockFor(root, s.dir) : null;
      if (file && !states.has(file)) {
        const text = readText(file);
        const locked = new Map<string, string[]>();
        if (text !== null) for (const p of parseCargoLockPackages(text)) locked.set(p.name, [...(locked.get(p.name) ?? []), p.version]);
        states.set(file, text === null ? null : { locked, mover: new Map(), named: new Set(), unmodeled: false });
      }
      const st = file ? states.get(file) : null;
      if (!file || !st || st.unmodeled) {
        out.push(s);
        continue;
      }
      const has = (n: string, v: string) => (st.locked.get(n) ?? []).includes(v);
      const onLine = (n: string, v: string) => (st.locked.get(n) ?? []).find((x) => cargoLine(x) === cargoLine(v));
      const apply = (m: CargoMove, by: SettleStep) => {
        if (!has(m.crate, m.from) || m.from === m.to) return;
        st.locked.set(m.crate, [...(st.locked.get(m.crate) ?? []).filter((x) => x !== m.from && x !== m.to), m.to]);
        st.mover.set(`${m.crate}@${m.to}`, by);
      };
      /** The rows of a step left out count on the step that moves the copy it named. */
      const handOver = (from: SettleStep, n: string, now: string | undefined) => {
        const to = now ? st.mover.get(`${n}@${now}`) : undefined;
        if (to) for (const f of from.fixes) to.fixes.add(f);
      };
      const precise = PRECISE.exec(s.run);
      const plain = precise ? null : PLAIN_UPDATE.exec(s.run);
      if (!precise && !plain) {
        // `cargo add` and the like: what they move is not modeled here, so later steps stay as planned.
        st.unmodeled = true;
        out.push(s);
        continue;
      }
      if (precise) {
        const [, n, from, to] = precise;
        if (has(n, from)) {
          out.push(s);
          for (const m of book?.movesOf(file, n, from, to) ?? [{ crate: n, from, to }]) apply(m, s);
          continue;
        }
        const now = onLine(n, from);
        if (now && compareVersions(now, to, "crates.io") >= 0) {
          handOver(s, n, now);
          left.push(`\`${s.run}\` (an earlier step takes ${n} ${from} to ${now})`);
          continue;
        }
        if (now && isShellSafeVersion(now)) {
          const moved: SettleStep = { ...s, run: `cargo update -p ${n}@${now} --precise ${to}` };
          out.push(moved);
          apply({ crate: n, from: now, to }, moved);
          for (const m of book?.movesOf(file, n, from, to) ?? []) if (m.crate !== n) apply(m, moved);
          repointed.push(`\`${s.run}\` names ${n} ${now} (an earlier step takes ${n} ${from} there)`);
          continue;
        }
        // No copy on that line is left: nothing remains for the step to move.
        left.push(`\`${s.run}\` (an earlier step removes ${n} ${from})`);
        continue;
      }
      const specs = plain![1].trim().split(/\s+/).filter((x) => x !== "-p");
      const keep: string[] = [];
      for (const spec of specs) {
        const at = spec.lastIndexOf("@");
        if (at <= 0) {
          keep.push(spec);
          continue;
        }
        const [n, v] = [spec.slice(0, at), spec.slice(at + 1)];
        // Named by an earlier pre-update already, or moved by an earlier step (to the newest release the
        // crates keeping it admit, as the check found): a second update of it adds nothing.
        if (st.named.has(spec)) continue;
        if (!has(n, v)) {
          handOver(s, n, onLine(n, v));
          continue;
        }
        keep.push(spec);
        st.named.add(spec);
      }
      if (keep.length === 0) {
        left.push(`\`${s.run}\` (an earlier step already moves what it names)`);
        continue;
      }
      const kept: SettleStep = keep.length === specs.length ? s : { ...s, run: `cargo update ${keep.map((p) => `-p ${p}`).join(" ")}` };
      if (kept !== s) repointed.push(`\`${s.run}\` keeps only ${keep.join(", ")} (an earlier step moves the rest)`);
      out.push(kept);
      for (const spec of keep) {
        const at = spec.lastIndexOf("@");
        const landing = at > 0 ? book?.plainTo(file, spec) : undefined;
        if (landing) apply({ crate: spec.slice(0, at), from: spec.slice(at + 1), to: landing }, kept);
      }
    }
    const notes: string[] = [];
    const list = (xs: string[]) => `${xs.slice(0, 4).join("; ")}${xs.length > 4 ? `; and ${xs.length - 4} more` : ""}`;
    if (left.length > 0) notes.push(`${left.length} Cargo step${left.length === 1 ? " is" : "s are"} left out because an earlier step of this script already moves the crate ${left.length === 1 ? "it names" : "they name"} at least as far (the earlier step serves ${left.length === 1 ? "its rows" : "their rows"}): ${list(left)}`);
    if (repointed.length > 0) notes.push(`${repointed.length} Cargo step${repointed.length === 1 ? " is" : "s are"} written against the lock as the earlier steps leave it: ${list(repointed)}`);
    return { steps: out, notes };
  };
}

/** One command's judgement: kept (maybe with pre-updates, maybe with a note for the row), words, or untouched (null). */
type Judged = { command: string; note?: string } | { words: string } | null;

/** The start of the row reason that names what a Cargo check took as given. */
export const CARGO_ASSUMED_START = "Cargo: the check of ";

/** The holders whose requirement a check took as `^locked` (cargo-precise.ts), said on the row. */
function assumedWords(command: string, assumed: string[]): string {
  const names = assumed.filter((a) => /^[A-Za-z0-9_.+ -]{1,100}$/.test(a));
  const list = names.length > 0 ? `${names.slice(0, 4).join(", ")}${names.length > 4 ? ` and ${names.length - 4} more` : ""}` : "some locked crates";
  return (
    `${CARGO_ASSUMED_START}\`${command}\` took ${list} to accept any release compatible with the copy each has locked: ${names.length === 1 ? "it comes" : "they come"} from git or a path, and the crates.io index does not hold ${names.length === 1 ? "its" : "their"} requirements. ` +
    `If cargo stops with "failed to select a version", one of them pins that crate: cargo writes nothing then, and this row stays listed`
  );
}

/**
 * Rewrites the rows' Cargo commands (see the module comment). `deadline` bounds the index reads.
 */
export async function withCargoStepPreconditions(rows: CargoStepRow[], root: string, sources: FixPathSources | null, deadline: number, book?: CargoMoveBook): Promise<void> {
  const graphs = new Map<string, { file: string; content: string; graph: CargoGraph } | null>();
  const lockOf = (dir: string) => {
    const file = cargoLockFor(root, dir);
    if (!file) return null;
    if (!graphs.has(file)) {
      const content = readText(file);
      graphs.set(file, content === null ? null : { file, content, graph: graphOf(content) });
    }
    return graphs.get(file) ?? null;
  };
  const prereqsCache = new Map<string, Promise<CargoPreciseVerdict | null>>();
  /** The fix of one command: kept (maybe with a pre-update), or taken off as words. */
  const judge = async (c: Field): Promise<Judged> => {
    // A lockfile cargo does not use here: what it lists is not what a build installs (a1201 C9).
    const unused = unusedLockWords(root, c.dir);
    if (unused) return { words: `\`${c.command}\`: ${unused}` };
    if (c.command.includes("&&")) {
      // Already carries its pre-updates (the refresh that named it checked it): only what that check
      // assumed is said, from the check it kept.
      const last = PRECISE.exec(c.command.slice(c.command.lastIndexOf(" && ") + 4));
      const lock = lockOf(c.dir);
      const kept = last && lock && sources ? await (cargoPreciseKept(sources, lock.file, lock.content, last[1], last[2], last[3]) ?? null) : null;
      if (kept?.kind === "ok" && last && lock) book?.record(lock.file, kept, last[1], last[2], last[3]);
      return kept?.kind === "ok" && kept.assumed ? { command: c.command, note: assumedWords(c.command, kept.assumed) } : null;
    }
    const precise = PRECISE.exec(c.command);
    if (precise) {
      const [, name, installed, target] = precise;
      const lock = lockOf(c.dir);
      if (!lock || !sources) return { words: preciseWords(name, installed, target) };
      const key = `${c.dir}\0${c.command}`;
      if (!prereqsCache.has(key)) {
        const left = deadline - Date.now();
        prereqsCache.set(
          key,
          left <= 0
            ? // Past the deadline only a check already made (by the refresh that named this step) is used.
              (cargoPreciseKept(sources, lock.file, lock.content, name, installed, target) ?? Promise.resolve(null))
            : Promise.race([
                cargoPreciseCheck(sources, lock.file, lock.content, name, installed, target).catch(() => null),
                new Promise<null>((resolve) => setTimeout(() => resolve(null), left).unref?.()),
              ]),
        );
      }
      const verdict = await prereqsCache.get(key)!;
      if (verdict?.kind === "held") {
        const holders = lock.graph.packages
          .filter((p) => (lock.graph.deps.get(`${p.name}@${p.version}`) ?? []).includes(`${name}@${installed}`))
          .map((p) => (p.source === null ? `this project's ${p.name}` : `${p.name} ${p.version}`))
          .filter((t) => /^[A-Za-z0-9_.' +-]{1,100}$/.test(t));
        return { words: heldWords(name, installed, target, verdict.hold, holders) };
      }
      if (verdict?.kind !== "ok") return { words: preciseWords(name, installed, target, verdict?.kind === "unknown" ? verdict.why : null) };
      book?.record(lock.file, verdict, name, installed, target);
      const chained = cargoStepCommand(verdict, c.command);
      if (chained === null) return { words: preciseWords(name, installed, target, "a crate it needs moved first has a name or version that is not safe in a command") };
      const note = verdict.assumed ? assumedWords(chained, verdict.assumed) : undefined;
      return chained === c.command && !note ? null : { command: chained, ...(note ? { note } : {}) };
    }
    const add = ADD.exec(c.command);
    if (add) {
      const [, crate, target] = add;
      const lock = lockOf(c.dir);
      const versions = lock?.graph.locked.get(crate) ?? [];
      // The copy the command replaces: on another line than the target (an in-line move keeps one copy).
      for (const installed of versions) {
        if (cargoLine(installed) === cargoLine(target)) continue;
        const verdict = sources && lock ? await linksConflict(sources, lock.graph, crate, installed, target, deadline) : { kind: "unknown" as const, why: "live lookups are off" };
        if (verdict.kind === "conflict") return { words: linksWords(crate, installed, target, verdict.conflict) };
        if (verdict.kind === "unknown") return { words: linksUnknownWords(crate, installed, target, verdict.why) };
      }
    }
    return null;
  };
  // Every command's checks start at once and share the deadline: one after another, the last ones
  // of a large project ran out of time under a slow index and were left as words.
  const judged = new Map<string, Promise<Judged>>();
  const judgeOnce = (c: Field) => {
    const key = `${c.dir}\0${c.command}`;
    if (!judged.has(key)) judged.set(key, judge(c));
    return judged.get(key)!;
  };
  const all: Field[] = [];
  for (const row of rows) {
    if (row.ecosystem !== "crates.io") continue;
    pushAll(all, [...(row.upgradeCommands ?? []), ...(row.refreshCommands ?? []), ...(row.parentUpgrades ?? []).flatMap((u) => [...u.levers.flatMap((l) => l.commands ?? []), ...(u.refreshCommands ?? [])])]);
  }
  await Promise.all(all.map((c) => judgeOnce(c)));
  for (const row of rows) {
    if (row.ecosystem !== "crates.io") continue;
    const said = new Set(row.reasons);
    const say = (text: string) => {
      if (!said.has(text)) row.reasons.push(text);
      said.add(text);
    };
    /** Applies the judgement to one list of commands; the words go to `instructions`. */
    const rework = async <T extends Field>(list: T[] | undefined, instructions: Instruction[]): Promise<T[] | undefined> => {
      if (!list) return list;
      const kept: T[] = [];
      for (const c of list) {
        const j = await judgeOnce(c);
        if (j === null) kept.push(c);
        else if ("command" in j) {
          kept.push({ ...c, command: j.command });
          if (j.note) say(j.note);
        } else {
          instructions.push({ dir: c.dir, instruction: `no command: ${j.words}` });
          say(`${CARGO_STEP_REASON_START}${j.words}`);
        }
      }
      return kept;
    };
    const own: Instruction[] = [];
    const up = await rework(row.upgradeCommands, own);
    if (up !== undefined) {
      if (up.length > 0) row.upgradeCommands = up;
      else delete row.upgradeCommands;
    }
    const refresh = await rework(row.refreshCommands, own);
    if (refresh !== undefined) {
      if (refresh.length > 0) row.refreshCommands = refresh;
      else delete row.refreshCommands;
    }
    for (const u of row.parentUpgrades ?? []) {
      for (const lever of u.levers) {
        const words: Instruction[] = [];
        const cmds = await rework(lever.commands, words);
        if (cmds !== undefined) {
          if (cmds.length > 0) lever.commands = cmds;
          else delete lever.commands;
        }
        if (words.length > 0) lever.instructions = [...(lever.instructions ?? []), ...words];
      }
      const after = await rework(u.refreshCommands, own);
      if (after !== undefined) {
        if (after.length > 0) u.refreshCommands = after;
        else delete u.refreshCommands;
      }
    }
    if (own.length > 0) row.upgradeInstructions = [...(row.upgradeInstructions ?? []), ...own];
  }
}
