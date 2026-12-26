// SPDX-License-Identifier: Apache-2.0
/**
 * Whether `cargo update -p name@installed --precise target` resolves in a Cargo.lock, read from the
 * lockfile and the crates.io index (the sparse records the planner already reads); cargo is never
 * run in the user's project.
 *
 * The 2026-12-01 assessment (Track C, C1) ran the plans: `cargo update -p zbus@1.9.1 --precise 1.9.2`
 * exited 101 on starship v1.0.0, loqui-iced and solo2-gui, `cargo update -p nix@0.20.0 --precise
 * 0.20.2` on loqui-iced, and `cargo update -p cxx@1.0.90 --precise 1.0.195` on gitui v0.23.0. The
 * planner had asked only "does the target's requirement admit the fix", never "does the target
 * resolve in this lock". What Cargo does (measured 2026-12-04, cargo 1.97, on a copy of gitui):
 *
 * - `--precise` unlocks the installed release and its whole locked dependency tree (`moved` here).
 *   Every other locked crate stays at its version. A copy in the moved tree that crates outside it
 *   also depend on (bitflags 1.3.2 under zbus, held by starship's nix 0.23, clap, git2, openssl) can
 *   move, but only to a release each of those crates' requirements admits, and Cargo keeps one copy
 *   per compatible line. nix 0.20.2 needs bitflags ">=1.1.0, <1.3.0" and nix 0.23.0 needs "^1.3.1":
 *   no bitflags 1.x meets both, so the step cannot resolve. zbus 1.9.3 (nix 0.22.3) does.
 * - A copy outside the moved tree is moved first by a pre-update (`cargo update -p crate@locked`).
 *   That plain update keeps every copy it shares with crates outside its own tree where it is: it
 *   took cxx-build 1.0.90 to 1.0.92 and no further, since 1.0.93 needs syn 2 and syn 2 a newer
 *   proc-macro2 than the shared 1.0.51. cxx 1.0.195 requires cxx-build "=1.0.195" (a build
 *   dependency under `cfg(any())`, which Cargo still resolves: a lockfile is target-independent),
 *   so the pre-update cannot make room. A copy only the updated crate uses moves with it (clap took
 *   its pinned clap_builder from 4.1.14 to 4.6.10).
 *
 * Three answers, never two: the pre-updates the step needs (`ok`), why it cannot resolve in this
 * lock (`held`), or that it could not be worked out (`unknown`: an index record or a holder's
 * requirement that could not be read, a walk past its bound). A step that would lower a locked
 * crate is `held` too: the plan never lowers a version.
 */

import * as path from "node:path";
import { createHash } from "node:crypto";
import { pushAll } from "../array-utils.js";
import { cargoDeclarations, type CratesSparse } from "./fix-paths.js";
import { parseCargoLockPackages } from "./lockfile-parsers.js";
import { isPrereleaseVersion } from "./osv-ranges.js";
import { cargoReqAdmits } from "./range-satisfies.js";
import { compareVersions } from "./version-compare.js";
import { projectFileStat } from "./text-file.js";
import { refusedLinkOnPath } from "../path-links.js";
import { projectReadFileSync, projectReaddirSync } from "../project-fs.js";

/** The one read this module makes: a crate's sparse-index record (FixPathSources.cratesSparse). */
export interface CargoIndexReader {
  cratesSparse(name: string, fresh?: boolean): Promise<CratesSparse | null>;
}

/** A locked crate whose requirement keeps a copy in place, as the plan quotes it. */
export interface CargoHolder {
  name: string;
  /** Null for the project itself or a workspace member. */
  version: string | null;
  req: string;
}

/** Why `--precise` cannot resolve in this lock. */
export interface CargoHold {
  /** The crate the move cannot settle, and its locked copy on the line the move needs. */
  crate: string;
  locked: string;
  /** The requirement the moved tree brings in, and the release that brings it. */
  need: string;
  by: string;
  byVersion: string;
  /**
   * `holders`: in the moved tree, and crates outside it keep it on a release the requirement excludes.
   * `kept`: outside the moved tree, and what the crates that depend on it require admits no release
   * that meets it. `lowers`: only a release below the locked one meets it.
   */
  why:
    | { kind: "holders"; holders: CargoHolder[]; more: number }
    | { kind: "kept"; holders: CargoHolder[]; more: number }
    | { kind: "lowers"; to: string }
    /** `pinned`: crates that depend on the copy the step moves require a release that excludes `target`. */
    | { kind: "pinned"; target: string; holders: CargoHolder[]; more: number };
  /** Set when the hold is in the `--precise` pre-update this step needs: which crate, and what required it. */
  via?: { crate: string; locked: string; need: string; by: string; byVersion: string };
}

/** A locked copy a command moves, as this check models it. */
export interface CargoMove {
  crate: string;
  from: string;
  to: string;
}

/** A `cargo update -p crate@from --precise to` the step needs run before it. */
export interface CargoPrePrecise {
  crate: string;
  from: string;
  to: string;
  /** What this pre-update moves, as checked: its crate and the copies its move takes along. */
  moves?: CargoMove[];
}

/**
 * `ok`: the plain pre-update specs (`crate@locked`, one `cargo update -p a -p b` first) and the
 * `--precise` pre-updates (in order, after it) the step needs; then the step resolves.
 */
export type CargoPreciseVerdict =
  | {
      kind: "ok";
      prereqs: string[];
      precise: CargoPrePrecise[];
      /** The step moves a copy crates outside its tree also depend on (a plain `cargo update` may stop short of it). */
      movesShared?: true;
      /** Crates (git, a path, another registry) whose requirement was not read and was taken as `^locked`. */
      assumed?: string[];
      /**
       * What the step itself moves, as this check models it: its crate, and the copies in its locked tree
       * its new release needs moved (each to the newest release every crate keeping it admits).
       */
      moves?: CargoMove[];
      /** Each plain pre-update (`crate@locked`) and the release it was checked to reach. */
      prereqTo?: Record<string, string>;
    }
  | { kind: "held"; hold: CargoHold }
  | { kind: "unknown"; why: string };

/** How many crates one walk reads before it answers unknown (each is one cached index record). */
const MAX_WALK = 150;
/** How deep pre-updates of pre-updates are checked; deeper, a plain pre-update is trusted for a floor only. */
const MAX_DEPTH = 2;
/** How many releases a `--precise` pre-update tries, newest first. */
const MAX_PRE_TRIES = 3;
/** How many pre-update checks one step's check makes before it answers unknown. */
const MAX_NESTED = 40;

const CRATES_IO_SOURCE = /^(?:registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|sparse\+https:\/\/index\.crates\.io\/?)$/;

/**
 * The optional dependencies (by the name the release uses) that its default features name only as
 * `x?/feature`. A build leaves them off; Cargo's lockfile resolution brings them in: time 0.3.47's
 * "alloc" (default -> std -> alloc) says `serde_core?/alloc`, and `cargo update -p time --precise
 * 0.3.47` resolved serde_core and failed on the serde_derive it pins (loqui-iced, measured 2026-12-04).
 */
export function weakDefaultDependencies(line: { features?: unknown; features2?: unknown }): Set<string> {
  const features = new Map<string, string[]>();
  for (const table of [line.features, line.features2]) {
    if (!table || typeof table !== "object" || Array.isArray(table)) continue;
    for (const [name, values] of Object.entries(table as Record<string, unknown>)) {
      if (Array.isArray(values)) features.set(name, [...(features.get(name) ?? []), ...values.filter((v): v is string => typeof v === "string")]);
    }
  }
  const weak = new Set<string>();
  const seen = new Set<string>();
  const stack = ["default"];
  while (stack.length > 0 && seen.size < 1_000) {
    const feature = stack.pop()!;
    if (seen.has(feature)) continue;
    seen.add(feature);
    for (const value of features.get(feature) ?? []) {
      if (value.startsWith("dep:")) continue;
      const slash = value.indexOf("/");
      if (slash > 0) {
        if (value[slash - 1] === "?") weak.add(value.slice(0, slash - 1));
      } else stack.push(value);
    }
  }
  return weak;
}

/** Cargo's compatibility line: one copy per line per lockfile ("1", "0.10", "0.0.3"). */
export function cargoLine(version: string): string {
  const [major, minor, patch] = version.split(/[.+-]/);
  return major !== "0" ? major : minor !== "0" ? `0.${minor}` : `0.0.${patch}`;
}

const admits = (req: string, version: string) => cargoReqAdmits(req, version) === true;
/** `table[key]` when the key is the table's own: a crate named `constructor` is not Object's constructor (review 9). */
function ownEntry<T>(table: Record<string, T> | undefined, key: string): T | undefined {
  return table !== undefined && Object.hasOwn(table, key) ? table[key] : undefined;
}
const keyOf = (name: string, version: string) => `${name}@${version}`;
const splitKey = (key: string): [string, string] => {
  const at = key.lastIndexOf("@");
  return [key.slice(0, at), key.slice(at + 1)];
};

/** The lockfile as a graph keyed `name@version`. */
interface LockGraph {
  /** name -> locked versions */
  locked: Map<string, string[]>;
  /** key -> the lock's `source` (null: the project or a workspace member) */
  source: Map<string, string | null>;
  deps: Map<string, string[]>;
  holders: Map<string, string[]>;
}

function graphOf(content: string): LockGraph {
  const packages = parseCargoLockPackages(content);
  const locked = new Map<string, string[]>();
  const source = new Map<string, string | null>();
  for (const p of packages) {
    locked.set(p.name, [...(locked.get(p.name) ?? []), p.version]);
    source.set(keyOf(p.name, p.version), p.source);
  }
  const deps = new Map<string, string[]>();
  const holders = new Map<string, string[]>();
  for (const p of packages) {
    const from = keyOf(p.name, p.version);
    const out: string[] = [];
    for (const d of p.dependencies) {
      const [n, v] = d.split(" ");
      const version = v ?? (locked.get(n)?.length === 1 ? locked.get(n)![0] : null);
      if (!version) continue;
      const to = keyOf(n, version);
      out.push(to);
      holders.set(to, [...(holders.get(to) ?? []), from]);
    }
    deps.set(from, out);
  }
  return { locked, source, deps, holders };
}

function closureOf(graph: LockGraph, roots: Iterable<string>): Set<string> {
  const seen = new Set<string>();
  const stack = [...roots];
  while (stack.length > 0) {
    const k = stack.pop()!;
    if (seen.has(k)) continue;
    seen.add(k);
    for (const d of graph.deps.get(k) ?? []) stack.push(d);
  }
  return seen;
}

/**
 * `--precise` pre-updates in the order they can run: a crate before the crates whose locked trees
 * hold it, since moving those moves it too and its own step would then find its version gone
 * (starship: futures-util's --precise moved quote 1.0.9, and `-p quote@1.0.9` after it failed).
 * The sequencer orders steps of different rows by the same rule (cargoDependsOn).
 */
function dependenciesFirst(g: LockGraph, list: CargoPrePrecise[]): CargoPrePrecise[] {
  const seen = new Set<string>();
  const unique = list.filter((p) => {
    const k = keyOf(p.crate, p.from);
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const trees = new Map(unique.map((p) => [keyOf(p.crate, p.from), closureOf(g, [keyOf(p.crate, p.from)])]));
  const left = [...unique];
  const out: CargoPrePrecise[] = [];
  while (left.length > 0) {
    // One whose tree holds none of the others left goes next; a cycle keeps the order given.
    const i = left.findIndex((p) => !left.some((q) => q !== p && trees.get(keyOf(p.crate, p.from))!.has(keyOf(q.crate, q.from))));
    pushAll(out, left.splice(i < 0 ? 0 : i, 1));
  }
  return out;
}

// ---------------------------------------------------------------------------
// What a workspace member requires (its own Cargo.toml)
// ---------------------------------------------------------------------------

function readText(file: string): string | null {
  try {
    // Judged first (audit 2026-12-22): a folder or file link to a network path or a device is not followed.
    projectFileStat(file);
    return projectReadFileSync(file, "utf8");
  } catch {
    return null;
  }
}

/** The `[package] name` of a manifest, or null. */
function packageName(manifest: string): string | null {
  let inPackage = false;
  for (const raw of manifest.split("\n")) {
    const line = (raw.split("#")[0] ?? "").trim();
    if (line.startsWith("[")) {
      inPackage = line === "[package]";
      continue;
    }
    if (!inPackage) continue;
    const m = /^name\s*=\s*["']([^"']+)["']$/.exec(line);
    if (m) return m[1];
  }
  return null;
}

/** `[workspace] members` patterns, as written. */
function workspaceMembers(manifest: string): string[] {
  const at = manifest.search(/^\s*\[workspace\]\s*$/m);
  if (at < 0) return [];
  const body = manifest.slice(at).split(/\n\s*\[(?!\s*")/)[0] ?? "";
  const list = /members\s*=\s*\[([\s\S]*?)\]/.exec(body);
  if (!list) return [];
  return [...list[1].matchAll(/["']([^"']+)["']/g)].map((m) => m[1]).slice(0, 200);
}

/** Member directories of a workspace root: plain paths and one-level `dir/*` patterns. */
function memberDirs(root: string, patterns: string[]): string[] {
  const out: string[] = [];
  for (const p of patterns) {
    if (p.includes("..") || path.isAbsolute(p)) continue;
    if (/^[^*?[\]]+$/.test(p)) out.push(path.join(root, p));
    else if (/^[^*?[\]]*\*$/.test(p)) {
      const parent = path.join(root, p.slice(0, -1));
      if (refusedLinkOnPath(parent, { below: root, systemFiles: true })) continue;
      try {
        for (const e of projectReaddirSync(parent, { withFileTypes: true })) if (e.isDirectory()) out.push(path.join(parent, e.name));
      } catch {
        // an unreadable pattern adds nothing
      }
    }
    if (out.length > 300) break;
  }
  return out;
}

/** The `[workspace.dependencies]` requirement of `dep` in the root manifest, or null. */
export function workspaceDependencyReq(root: string, dep: string): string[] | null {
  // Read as a `[dependencies]` table: every other table is renamed away.
  const asDeps = root
    .split("\n")
    .map((line) => {
      const head = /^\s*\[([^\]]+)\]\s*(?:#.*)?$/.exec(line);
      if (!head) return line;
      const name = head[1].trim();
      return name === "workspace.dependencies" ? "[dependencies]" : name.startsWith("workspace.dependencies.") ? `[dependencies.${name.slice("workspace.dependencies.".length)}]` : "[not-dependencies]";
    })
    .join("\n");
  const reqs = cargoDeclarations(asDeps, dep).filter((d) => !d.otherSource && d.req !== null).map((d) => d.req!);
  return reqs.length > 0 ? reqs : null;
}

/** A workspace's manifests (read once per check): the root's text, and member name -> manifest text. */
export function memberManifests(lockDir: string): { root: string | null; members: Map<string, string> } {
  const members = new Map<string, string>();
  const root = readText(path.join(lockDir, "Cargo.toml"));
  if (root === null) return { root, members };
  const own = packageName(root);
  if (own) members.set(own, root);
  // Listed members, and path dependencies inside the workspace (Cargo makes them members too:
  // starship's `starship_module_config_derive = { path = "..." }`), followed from each manifest read.
  const top = path.resolve(lockDir);
  const queue: Array<[string, string]> = [[top, root], ...memberDirs(lockDir, workspaceMembers(root)).map((d) => [path.resolve(d), ""] as [string, string])];
  const seen = new Set<string>([top]);
  while (queue.length > 0 && seen.size < 300) {
    const [dir, known] = queue.shift()!;
    const text = known || readText(path.join(dir, "Cargo.toml"));
    if (!text) continue;
    const name = packageName(text);
    if (name && !members.has(name)) members.set(name, text);
    for (const m of text.matchAll(/\bpath\s*=\s*["']([^"']+)["']/g)) {
      const at = path.resolve(dir, m[1]);
      const rel = path.relative(top, at);
      if (rel.startsWith("..") || path.isAbsolute(rel) || seen.has(at)) continue;
      seen.add(at);
      queue.push([at, ""]);
    }
  }
  return { root, members };
}

// ---------------------------------------------------------------------------
// The check
// ---------------------------------------------------------------------------

class Unknown extends Error {}

class Check {
  private readonly graph: LockGraph;
  private readonly records = new Map<string, Promise<CratesSparse | null>>();
  private manifests: ReturnType<typeof memberManifests> | null = null;
  private nestedRuns = 0;

  constructor(
    private readonly sources: CargoIndexReader,
    content: string,
    private readonly lockDir: string | null,
  ) {
    this.graph = graphOf(content);
  }

  private record(name: string): Promise<CratesSparse | null> {
    let hit = this.records.get(name);
    if (!hit) {
      hit = (async () => {
        let r = await this.sources.cratesSparse(name).catch(() => null);
        // A record cached before the default features were read is read again (chrono 0.4.30 needs iana-time-zone by default).
        // So is one cached before renamed dependencies were kept (time 0.3.47's `serde` is serde_core).
        if (r && (r.defaultDeps === undefined || r.renames === undefined || r.weakDeps === undefined)) r = await this.sources.cratesSparse(name, true).catch(() => null);
        return r;
      })();
      this.records.set(name, hit);
    }
    return hit;
  }

  private async requirementsOf(crate: string, version: string): Promise<Record<string, Array<{ req: string; optional: boolean }>>> {
    const r = await this.record(crate);
    const reqs = ownEntry(r?.reqs, version);
    if (!r || !reqs) throw new Unknown(r ? `the crates.io index lists no requirements for ${crate} ${version}` : `the crates.io index could not be read for ${crate}`);
    return reqs;
  }

  /**
   * The optional dependencies a release of `crate` builds with: those its `default` feature turns
   * on, and those a locked copy of `crate` already depends on (a feature the build enables).
   */
  private async enabledOptional(crate: string, version: string): Promise<Set<string>> {
    const r = await this.record(crate);
    // What the default features turn on, and what they name weakly, which the lockfile resolution brings in.
    const out = new Set([...(ownEntry(r?.defaultDeps, version) ?? []), ...(ownEntry(r?.weakDeps, version) ?? [])]);
    const used = new Set<string>();
    for (const v of this.graph.locked.get(crate) ?? []) for (const d of this.graph.deps.get(keyOf(crate, v)) ?? []) used.add(splitKey(d)[0]);
    for (const d of used) out.add(d);
    // A dependency the release renames is on when the locked copy used a crate of that name: the
    // feature is the name (time 0.3.7 used serde; 0.3.47's `serde` is the serde_core package).
    for (const [dep, local] of Object.entries(ownEntry(r?.renames, version) ?? {})) if (used.has(local)) out.add(dep);
    return out;
  }

  private async releasesMatching(dep: string, req: string): Promise<string[]> {
    const r = await this.record(dep);
    if (!r) throw new Unknown(`the crates.io index could not be read for ${dep}`);
    return r.versions.filter((v) => !isPrereleaseVersion(v, "crates.io") && admits(req, v)).sort((a, b) => compareVersions(b, a, "crates.io"));
  }

  /** What `holder` (a lock key) requires of `dep`; every requirement it has that admits the locked copy. */
  private async holderReqs(holder: string, dep: string, lockedVersion: string): Promise<string[]> {
    const [name, version] = splitKey(holder);
    const src = this.graph.source.get(holder) ?? null;
    let reqs: string[] | null = null;
    if (src === null) {
      if (this.lockDir) {
        this.manifests ??= memberManifests(this.lockDir);
        const manifest = this.manifests.members.get(name);
        if (manifest) {
          const decls = cargoDeclarations(manifest, dep).filter((d) => !d.otherSource);
          const found: string[] = [];
          let unread = decls.length === 0;
          for (const d of decls) {
            if (d.workspace) {
              const root = this.manifests.root;
              const w = root === null ? null : workspaceDependencyReq(root, dep);
              if (w) pushAll(found, w);
              else unread = true;
            } else if (d.req !== null) found.push(d.req);
          }
          reqs = unread ? null : found;
        }
      }
    } else if (CRATES_IO_SOURCE.test(src)) {
      const r = await this.record(name);
      // Own keys only: a crate named `constructor` read Object's constructor and `.map` threw (review 9).
      const entries = ownEntry(ownEntry(r?.reqs, version), dep);
      reqs = entries && entries.length > 0 ? entries.map((e) => e.req) : null;
    }
    if (!reqs || reqs.length === 0) {
      // A crates.io release whose record did not answer: unknown, and asking again may answer.
      if (src !== null && CRATES_IO_SOURCE.test(src)) throw new Unknown(`what ${name} ${version} requires of ${dep} could not be read`);
      // From git, another registry or a path whose manifest was not found: the index does not hold its
      // requirements. Taken as a compatible release of what it locks, and said on the step; a hold never
      // rests on it (holdOn). Unknown for every such holder lost loqui-iced's tokio, chrono and
      // notify-rust steps, which 6.6.0 offered unchecked and which ran.
      this.assumed.add(src === null ? name : `${name} ${version}`);
      this.assumedKeys.add(holder);
      return [`^${lockedVersion}`];
    }
    const matching = reqs.filter((r) => admits(r, lockedVersion));
    return matching.length > 0 ? matching : reqs;
  }

  /** Holders whose requirement was taken as `^locked` (git, another registry, or an unread path manifest). */
  readonly assumed = new Set<string>();
  private readonly assumedKeys = new Set<string>();

  /** A hold resting on a requirement that was not read is not stated: unknown instead. */
  private holdOn(blocking: string[], dep: string): void {
    const assumed = blocking.find((h) => this.assumedKeys.has(h));
    if (assumed) {
      const [n, v] = splitKey(assumed);
      throw new Unknown(`whether ${n}${this.graph.source.get(assumed) === null ? "" : ` ${v}`} admits the ${dep} release this step needs could not be read: it comes from git or a path, whose requirements the crates.io index does not hold`);
    }
  }

  /** `--precise`: the pre-updates it needs, or why it cannot resolve. Throws Unknown. */
  async run(name: string, installed: string, target: string, depth = 0): Promise<CargoPreciseVerdict> {
    const g = this.graph;
    const rootKey = keyOf(name, installed);
    // The crates that depend on the copy this step moves keep requiring it, and Cargo keeps one copy per
    // line for all of them: each must admit the target. neovide 0.10.4 (a1201 blind set): flexi_logger
    // 0.22.6 requires time "=0.3.9", so `cargo update -p time@0.3.9 --precise 0.3.47` failed to select a
    // version; only the project's own requirement ("0.3.9") had been read.
    const rootHeld = await Promise.all((g.holders.get(rootKey) ?? []).map(async (h) => ({ h, reqs: await this.holderReqs(h, name, installed) })));
    const pinning = rootHeld.filter((x) => !x.reqs.every((r) => admits(r, target)));
    if (pinning.length > 0) {
      // One read as `^locked` (git, a path) that excludes the target: unknown, never a hold.
      this.holdOn(pinning.map((x) => x.h), name);
      const shown = pinning.map((x) => {
        const [hn, hv] = splitKey(x.h);
        return { name: hn, version: g.source.get(x.h) === null ? null : hv, req: x.reqs.find((r) => !admits(r, target)) ?? x.reqs[0] };
      });
      return {
        kind: "held",
        hold: { crate: name, locked: installed, need: shown[0].req, by: shown[0].name, byVersion: shown[0].version ?? "", why: { kind: "pinned", target, holders: shown.slice(0, 3), more: Math.max(0, shown.length - 3) } },
      };
    }
    const moved = closureOf(g, [rootKey]);
    // The copies the build will hold, per crate and line: the lock's, then what this move places.
    const placed = new Map<string, Map<string, string>>();
    for (const [n, vs] of g.locked) placed.set(n, new Map(vs.map((v) => [cargoLine(v), v])));
    placed.get(name)?.delete(cargoLine(installed));
    if (!placed.has(name)) placed.set(name, new Map());
    placed.get(name)!.set(cargoLine(target), target);
    /** Requirements met on a line so far, so a later one is met together with them. */
    const lineNeeds = new Map<string, string[]>();
    /** Locked copies outside the moved tree a pre-update must move, and what they must reach. */
    const preNeeds = new Map<string, { dep: string; locked: string; needs: Array<{ req: string; by: string; byVersion: string }> }>();

    const visited = new Set<string>();
    let movesShared = false;
    /** Copies in the moved tree this walk moved: their old release's requirements no longer bind. */
    const walkMoved = new Set<string>();
    /** Pre-updates the walk itself found it needs (a holder that pins a copy, moved first). */
    const walkPrereqs: string[] = [];
    const walkPrecise: CargoPrePrecise[] = [];
    /** What the step itself moves (for the plan's lock state between steps), and where each plain pre-update was checked to land. */
    const stepMoves: CargoMove[] = [{ crate: name, from: installed, to: target }];
    const prereqTo = new Map<string, string>();
    const queue: Array<[string, string]> = [[name, target]];
    while (queue.length > 0) {
      const [crate, version] = queue.shift()!;
      const at = keyOf(crate, version);
      if (visited.has(at)) continue;
      visited.add(at);
      if (visited.size > MAX_WALK) throw new Unknown(`${name} ${target} brings in more crates than this check reads (${MAX_WALK})`);
      const reqs = await this.requirementsOf(crate, version);
      const enabled = await this.enabledOptional(crate, version);
      // Read every record this release may need at once (each is one index read, kept for the check):
      // one after another, a cold first plan spent its call's time waiting on them (a1201 gate).
      for (const [dep, entries] of Object.entries(reqs)) if (entries.some((e) => !e.optional || enabled.has(dep))) void this.record(dep);
      for (const [dep, entries] of Object.entries(reqs)) {
        for (const { req, optional } of entries) {
          // An optional dependency no default feature and no locked copy turns on: a feature this build does not enable.
          if (optional && !enabled.has(dep)) continue;
          if ([...(placed.get(dep)?.values() ?? [])].some((v) => admits(req, v))) continue;
          const matching = await this.releasesMatching(dep, req);
          if (matching.length === 0) throw new Unknown(`no release of ${dep} matches ${crate} ${version}'s requirement "${req}"`);
          let hold: CargoHold | null = null;
          let settled = false;
          for (const line of [...new Set(matching.map(cargoLine))]) {
            const onLine = matching.filter((v) => cargoLine(v) === line);
            const lockedHere = (g.locked.get(dep) ?? []).find((v) => cargoLine(v) === line);
            const needKey = `${dep}#${line}`;
            const earlier = lineNeeds.get(needKey) ?? [];
            if (!lockedHere) {
              // No locked copy on this line: a new one, at the newest release every requirement on the line admits.
              const pick = onLine.find((v) => earlier.every((r) => admits(r, v)));
              if (!pick) continue;
              if (!placed.has(dep)) placed.set(dep, new Map());
              placed.get(dep)!.set(line, pick);
              lineNeeds.set(needKey, [...earlier, req]);
              queue.push([dep, pick]);
              settled = true;
              break;
            }
            const lockedKey = keyOf(dep, lockedHere);
            if (moved.has(lockedKey)) {
              // In the moved tree: it may move, within what the crates that keep it in the build require of
              // it: those outside the tree, and those inside it that stay (crates outside hold them) and that
              // this walk does not move. Cargo keeps such a holder where it is: serde 1.0.136 stayed and its
              // "=1.0.136" kept serde_derive (loqui-iced, time 0.3.47).
              const stays = (h: string) => !moved.has(h) || (h !== rootKey && !walkMoved.has(h) && (g.holders.get(h) ?? []).some((hh) => !moved.has(hh)));
              const outside = (g.holders.get(lockedKey) ?? []).filter(stays);
              const held = await Promise.all(outside.map(async (h) => ({ h, reqs: await this.holderReqs(h, dep, lockedHere) })));
              const fits = (v: string) => earlier.every((r) => admits(r, v)) && held.every((x) => x.reqs.every((r) => admits(r, v)));
              const pick = onLine.find(fits);
              if (!pick) {
                const blocking = held.filter((x) => !onLine.some((v) => x.reqs.every((r) => admits(r, v))));
                // The holders that pin it move first, by their own --precise, when a release of theirs takes it where it must go.
                if (blocking.length > 0 && depth < MAX_DEPTH) {
                  const moves = await this.moveHolders({ dep, locked: lockedHere, needs: [...earlier, req].map((r) => ({ req: r })) }, blocking, held, depth);
                  const others = held.filter((x) => !blocking.includes(x));
                  const lands = moves ? onLine.find((v) => admits(req, v) && earlier.every((r) => admits(r, v)) && others.every((x) => x.reqs.every((r) => admits(r, v)))) : undefined;
                  if (moves && lands && compareVersions(lands, lockedHere, "crates.io") >= 0) {
                    pushAll(walkPrereqs, moves.prereqs);
                    pushAll(walkPrecise, moves.precise);
                    for (const [k, v] of moves.prereqTo) prereqTo.set(k, v);
                    placed.get(dep)!.set(line, lands);
                    lineNeeds.set(needKey, [...earlier, req]);
                    walkMoved.add(lockedKey);
                    if (lands !== lockedHere) {
                      queue.push([dep, lands]);
                      stepMoves.push({ crate: dep, from: lockedHere, to: lands });
                    }
                    settled = true;
                    break;
                  }
                }
                this.holdOn((blocking.length > 0 ? blocking : held).map((x) => x.h), dep);
                const shown = (blocking.length > 0 ? blocking : held).map((x) => {
                  const [hn, hv] = splitKey(x.h);
                  return { name: hn, version: g.source.get(x.h) === null ? null : hv, req: x.reqs[0] };
                });
                hold = { crate: dep, locked: lockedHere, need: req, by: crate, byVersion: version, why: { kind: "holders", holders: shown.slice(0, 3), more: Math.max(0, shown.length - 3) } };
                continue;
              }
              if (compareVersions(pick, lockedHere, "crates.io") < 0) {
                hold = { crate: dep, locked: lockedHere, need: req, by: crate, byVersion: version, why: { kind: "lowers", to: pick } };
                continue;
              }
              placed.get(dep)!.set(line, pick);
              lineNeeds.set(needKey, [...earlier, req]);
              if (pick !== lockedHere) {
                walkMoved.add(lockedKey);
                queue.push([dep, pick]);
                stepMoves.push({ crate: dep, from: lockedHere, to: pick });
                // A copy crates outside this tree share, moved: a plain update gets there only if the resolver tries it first.
                if (outside.length > 0) movesShared = true;
              }
              settled = true;
              break;
            }
            // Outside the moved tree: Cargo keeps it, so a pre-update moves it first (how far, below).
            const entry = preNeeds.get(lockedKey) ?? { dep, locked: lockedHere, needs: [] };
            entry.needs.push({ req, by: crate, byVersion: version });
            preNeeds.set(lockedKey, entry);
            settled = true;
            break;
          }
          if (!settled) {
            if (hold) return { kind: "held", hold };
            throw new Unknown(`no release of ${dep} fits ${crate} ${version}'s requirement "${req}" together with the others on its line`);
          }
        }
      }
    }

    // Locked copies outside the moved tree: a pre-update moves each first. How far a plain `cargo
    // update -p crate@locked` goes is the resolver's choice, which this check cannot tell (it took
    // futures-util 0.3.17 to 0.3.34 and moved the proc-macro2 it shares, but kept the proc-macro2
    // cxx-build shares and stopped cxx-build at 1.0.92, short of the "=1.0.195" cxx needed). So the
    // pre-update is a `--precise` of its own, to the newest release that meets every requirement,
    // that the crates depending on the copy admit, and that resolves, checked as a step the same way.
    // Past MAX_DEPTH a plain pre-update is named, as before this check, for floors only.
    const plain = new Set<string>(walkPrereqs);
    /** The release a plain pre-update was checked to reach. */
    const plainNewest = new Map<string, string>();
    const precise: CargoPrePrecise[] = [...walkPrecise];
    /** What a plain pre-update checked as a step of its own moves, for when it becomes a --precise. */
    const plainMoves = new Map<string, CargoMove[]>();
    type Decision =
      | { kind: "plain"; key: string; newest: string | null; expect: string; moves?: CargoMove[] }
      | { kind: "precise"; prereqs: string[]; prereqTo: Map<string, string>; precise: CargoPrePrecise[] }
      | { kind: "stop"; verdict: CargoPreciseVerdict };
    const decide = async (lockedKey: string, entry: { dep: string; locked: string; needs: Array<{ req: string; by: string; byVersion: string }> }): Promise<Decision> => {
      const holders = g.holders.get(lockedKey) ?? [];
      const held = await Promise.all(holders.map(async (h) => ({ h, reqs: await this.holderReqs(h, entry.dep, entry.locked) })));
      const r = await this.record(entry.dep);
      if (!r) throw new Unknown(`the crates.io index could not be read for ${entry.dep}`);
      const admitted = r.versions
        .filter((v) => !isPrereleaseVersion(v, "crates.io") && compareVersions(v, entry.locked, "crates.io") > 0 && held.every((x) => x.reqs.every((q) => admits(q, v))))
        .sort((a, b) => compareVersions(b, a, "crates.io"));
      const meets = (v: string) => entry.needs.every((n) => admits(n.req, v));
      const fitting = admitted.filter(meets);
      if (fitting.length === 0) {
        const first = entry.needs.find((n) => !admitted.some((v) => admits(n.req, v))) ?? entry.needs[0];
        const blocking = held.filter((x) => !(r.versions ?? []).some((v) => admits(first.req, v) && x.reqs.every((q) => admits(q, v))));
        // A copy its holder pins (serde 1.0.136 pins serde_derive "=1.0.136"): the holder moves first, to a
        // release whose pin meets the requirement, checked as a step (loqui-iced's time 0.3.47 needs
        // serde_core, which pins serde_derive "=1.0.229").
        if (blocking.length > 0 && depth < MAX_DEPTH) {
          const moved = await this.moveHolders(entry, blocking, held, depth);
          if (moved) return moved;
        }
        this.holdOn((blocking.length > 0 ? blocking : held).map((x) => x.h), entry.dep);
        const shown = (blocking.length > 0 ? blocking : held).map((x) => {
          const [hn, hv] = splitKey(x.h);
          return { name: hn, version: g.source.get(x.h) === null ? null : hv, req: x.reqs[0] };
        });
        return { kind: "stop", verdict: { kind: "held", hold: { crate: entry.dep, locked: entry.locked, need: first.req, by: first.by, byVersion: first.byVersion, why: { kind: "kept", holders: shown.slice(0, 3), more: Math.max(0, shown.length - 3) } } } };
      }
      if (depth >= MAX_DEPTH) {
        // Deeper than this check goes: the plain pre-update, as before this check existed, only when the
        // newest release the dependents admit meets every requirement.
        if (!meets(admitted[0])) throw new Unknown(`${entry.dep} ${entry.locked} has to move to a release that ${entry.needs[0].by} ${entry.needs[0].byVersion} requires below its newest, deeper than this check follows`);
        return { kind: "plain", key: lockedKey, newest: null, expect: admitted[0] };
      }
      // A plain pre-update when it reliably gets there: the newest release the dependents admit meets every
      // requirement, resolves, needs nothing moved first, and moves no copy shared outside its own tree.
      if (meets(admitted[0])) {
        const newest = await this.nested(entry.dep, entry.locked, admitted[0], depth);
        if (newest.kind === "ok" && !newest.movesShared && newest.prereqs.length === 0 && newest.precise.length === 0) {
          return { kind: "plain", key: lockedKey, newest: admitted[0], expect: admitted[0], ...(newest.moves ? { moves: newest.moves } : {}) };
        }
      }
      // A `--precise` pre-update: the newest release that meets every requirement and resolves.
      let last: CargoPreciseVerdict | null = null;
      for (const v of fitting.slice(0, MAX_PRE_TRIES)) {
        last = await this.nested(entry.dep, entry.locked, v, depth);
        if (last.kind === "ok") {
          return { kind: "precise", prereqs: last.prereqs, prereqTo: new Map(Object.entries(last.prereqTo ?? {})), precise: [...last.precise, { crate: entry.dep, from: entry.locked, to: v, ...(last.moves ? { moves: last.moves } : {}) }] };
        }
      }
      if (!last || last.kind === "held") {
        const n = entry.needs[0];
        return { kind: "stop", verdict: last?.kind === "held" ? { kind: "held", hold: { ...last.hold, via: { crate: entry.dep, locked: entry.locked, need: n.req, by: n.by, byVersion: n.byVersion } } } : { kind: "unknown", why: `no release of ${entry.dep} that meets what ${n.by} ${n.byVersion} requires was checked` } };
      }
      return { kind: "stop", verdict: last };
    };
    // Every pre-update is decided at once (each its own index reads); the first that stops, in order, answers.
    const decisions = await Promise.all(
      [...preNeeds].map(([k, e]) => decide(k, e).catch((err: unknown): Decision => {
        if (err instanceof Unknown) return { kind: "stop", verdict: { kind: "unknown", why: err.message } };
        throw err;
      })),
    );
    for (const d of decisions) {
      if (d.kind === "stop") return d.verdict;
      if (d.kind === "plain") {
        plain.add(d.key);
        prereqTo.set(d.key, d.expect);
        if (d.newest) plainNewest.set(d.key, d.newest);
        if (d.moves) plainMoves.set(d.key, d.moves);
      } else {
        for (const p of d.prereqs) plain.add(p);
        for (const [k, v] of d.prereqTo) prereqTo.set(k, v);
        pushAll(precise, d.precise);
      }
    }
    // A crate a --precise pre-update moves is not also pre-updated plainly: the second would find it gone.
    for (const p of precise) plain.delete(keyOf(p.crate, p.from));
    // The plain pre-update runs first: one whose tree holds a --precise target could move it away, so it
    // becomes a --precise to the release it was checked at.
    const targets = new Set(precise.map((p) => keyOf(p.crate, p.from)));
    for (const k of [...plain]) {
      const to = plainNewest.get(k);
      if (to && [...closureOf(g, [k])].some((x) => x !== k && targets.has(x))) {
        plain.delete(k);
        const [crate, from] = splitKey(k);
        const moves = plainMoves.get(k);
        precise.push({ crate, from, to, ...(moves ? { moves } : {}) });
      }
    }
    const landing = Object.fromEntries([...plain].filter((k) => prereqTo.has(k)).map((k) => [k, prereqTo.get(k)!]));
    return {
      kind: "ok",
      prereqs: [...plain].sort(),
      precise: dependenciesFirst(g, precise),
      ...(movesShared ? { movesShared: true as const } : {}),
      moves: stepMoves,
      ...(Object.keys(landing).length > 0 ? { prereqTo: landing } : {}),
    };
  }

  /**
   * The holders that keep `entry.dep` where its requirement cannot be met, each moved by its own
   * `--precise` to the newest release its own dependents admit whose requirement brings a release of
   * the crate that meets it (the newest the other holders admit too), checked as a step. Null when one
   * of them cannot move so, or its requirements were not read.
   */
  private async moveHolders(
    entry: { dep: string; locked: string; needs: Array<{ req: string }> },
    blocking: Array<{ h: string; reqs: string[] }>,
    held: Array<{ h: string; reqs: string[] }>,
    depth: number,
  ): Promise<{ kind: "precise"; prereqs: string[]; prereqTo: Map<string, string>; precise: CargoPrePrecise[] } | null> {
    const g = this.graph;
    const prereqs: string[] = [];
    const prereqTo = new Map<string, string>();
    const precise: CargoPrePrecise[] = [];
    const others = held.filter((x) => !blocking.includes(x));
    const depRecord = await this.record(entry.dep);
    if (!depRecord) return null;
    for (const b of blocking) {
      const src = g.source.get(b.h) ?? null;
      if (this.assumedKeys.has(b.h) || src === null || !CRATES_IO_SOURCE.test(src)) return null;
      const [hn, hv] = splitKey(b.h);
      const hrec = await this.record(hn);
      if (!hrec) return null;
      let theirs: string[][];
      try {
        theirs = await Promise.all((g.holders.get(b.h) ?? []).map((h) => this.holderReqs(h, hn, hv)));
      } catch (e) {
        if (e instanceof Unknown) return null;
        throw e;
      }
      const candidates = hrec.versions
        .filter((v) => !isPrereleaseVersion(v, "crates.io") && compareVersions(v, hv, "crates.io") > 0 && theirs.every((reqs) => reqs.every((q) => admits(q, v))))
        .sort((x, y) => compareVersions(y, x, "crates.io"))
        .slice(0, MAX_PRE_TRIES * 2);
      let moved = false;
      for (const v of candidates) {
        const pins = (ownEntry(ownEntry(hrec.reqs, v), entry.dep) ?? []).map((e) => e.req);
        if (pins.length === 0) continue;
        const lands = depRecord.versions
          .filter((x) => !isPrereleaseVersion(x, "crates.io") && pins.every((q) => admits(q, x)) && others.every((o) => o.reqs.every((q) => admits(q, x))))
          .sort((x, y) => compareVersions(y, x, "crates.io"))[0];
        if (!lands || compareVersions(lands, entry.locked, "crates.io") < 0 || !entry.needs.every((n) => admits(n.req, lands))) continue;
        const nested = await this.nested(hn, hv, v, depth);
        if (nested.kind !== "ok") continue;
        pushAll(prereqs, nested.prereqs);
        for (const [k, to] of Object.entries(nested.prereqTo ?? {})) prereqTo.set(k, to);
        pushAll(precise, nested.precise);
        precise.push({ crate: hn, from: hv, to: v, ...(nested.moves ? { moves: nested.moves } : {}) });
        moved = true;
        break;
      }
      if (!moved) return null;
    }
    return { kind: "precise", prereqs, prereqTo, precise };
  }

  /** `cargo update -p crate@from --precise to` checked as a step of its own, one level deeper. */
  private async nested(crate: string, from: string, to: string, depth: number): Promise<CargoPreciseVerdict> {
    if (++this.nestedRuns > MAX_NESTED) throw new Unknown(`the pre-updates this step needs took more checks than this check makes (${MAX_NESTED})`);
    try {
      return await this.run(crate, from, to, depth + 1);
    } catch (e) {
      if (e instanceof Unknown) return { kind: "unknown", why: e.message };
      throw e;
    }
  }
}

/** Checks kept for a minute per index reader, so the planner's passes ask once per step. */
const kept = new WeakMap<object, Map<string, { at: number; verdict: Promise<CargoPreciseVerdict> }>>();
const KEPT_MS = 60_000;
const KEPT_MAX = 500;

/**
 * Whether `cargo update -p name@installed --precise target` resolves in the lock `content` (at
 * `lockfile`, whose directory holds the workspace's manifests; null when unknown).
 */
export function cargoPreciseCheck(sources: CargoIndexReader, lockfile: string | null, content: string, name: string, installed: string, target: string): Promise<CargoPreciseVerdict> {
  let byReader = kept.get(sources);
  if (!byReader) kept.set(sources, (byReader = new Map()));
  const key = `${lockfile ?? ""}\0${createHash("sha1").update(content).digest("hex")}\0${name}@${installed}>${target}`;
  const now = Date.now();
  const hit = byReader.get(key);
  if (hit && now - hit.at < KEPT_MS) return hit.verdict;
  const check = new Check(sources, content, lockfile ? path.dirname(lockfile) : null);
  const verdict = check
    .run(name, installed, target)
    .then((v): CargoPreciseVerdict => (v.kind === "ok" && check.assumed.size > 0 ? { ...v, assumed: [...check.assumed].sort() } : v))
    .catch((e: unknown): CargoPreciseVerdict => ({ kind: "unknown", why: e instanceof Unknown ? e.message : "the check failed" }));
  if (byReader.size >= KEPT_MAX) for (const [k, v] of byReader) if (now - v.at >= KEPT_MS || byReader.size >= KEPT_MAX) byReader.delete(k);
  byReader.set(key, { at: now, verdict });
  return verdict;
}

/** A check already made for these inputs within the last minute, or null: never starts one. */
export function cargoPreciseKept(sources: CargoIndexReader, lockfile: string | null, content: string, name: string, installed: string, target: string): Promise<CargoPreciseVerdict> | null {
  const hit = kept.get(sources)?.get(`${lockfile ?? ""}\0${createHash("sha1").update(content).digest("hex")}\0${name}@${installed}>${target}`);
  return hit && Date.now() - hit.at < KEPT_MS ? hit.verdict : null;
}

/**
 * The first of `candidates` (ascending) whose `--precise` resolves; the ones passed over, held
 * (`passed`) or undecided (`unchecked`, said as such, never as not resolving).
 */
export async function cargoSmallestResolving(
  sources: CargoIndexReader,
  lockfile: string | null,
  content: string,
  name: string,
  installed: string,
  candidates: string[],
): Promise<
  | { kind: "ok"; version: string; verdict: Extract<CargoPreciseVerdict, { kind: "ok" }>; passed: Array<{ version: string; hold: CargoHold }>; unchecked: Array<{ version: string; why: string }> }
  | { kind: "held"; passed: Array<{ version: string; hold: CargoHold }> }
  | { kind: "unknown"; why: string; version: string }
> {
  const passed: Array<{ version: string; hold: CargoHold }> = [];
  // An undecided release is passed over and said (`unchecked`), never called one that does not resolve.
  const unchecked: Array<{ version: string; why: string }> = [];
  for (const version of candidates) {
    const v = await cargoPreciseCheck(sources, lockfile, content, name, installed, version);
    if (v.kind === "ok") return { kind: "ok", version, verdict: v, passed, unchecked };
    if (v.kind === "held") passed.push({ version, hold: v.hold });
    else unchecked.push({ version, why: v.why });
  }
  return unchecked.length > 0 ? { kind: "unknown", why: unchecked[0].why, version: unchecked[0].version } : { kind: "held", passed };
}

// ---------------------------------------------------------------------------
// Words
// ---------------------------------------------------------------------------

const SAFE_NAME = /^[A-Za-z0-9_-]{1,64}$/;
const SAFE_VERSION = /^[0-9A-Za-z.+-]{1,64}$/;
const SAFE_REQ = /^[0-9A-Za-z.,*^~<>=+ -]{1,80}$/;
const nameText = (s: string) => (SAFE_NAME.test(s) ? s : "a crate");
const versionText = (s: string) => (SAFE_VERSION.test(s) ? s : "?");
const reqText = (s: string) => (SAFE_REQ.test(s) ? `"${s}"` : "its requirement");

/** Why a hold keeps the step from resolving, in words (no command). */
export function cargoHoldText(hold: CargoHold): string {
  const crate = nameText(hold.crate);
  if (hold.why.kind === "pinned") {
    const w = hold.why;
    const who = w.holders.map((h) => `${h.version === null ? `this project's ${nameText(h.name)}` : `${nameText(h.name)} ${versionText(h.version)}`} requires ${crate} ${reqText(h.req)}`).join(", ");
    const more = w.more > 0 ? `, and ${w.more} more locked crate${w.more === 1 ? "" : "s"}` : "";
    const one = w.holders.length + w.more === 1;
    return `${who}${more}, which excludes ${crate} ${versionText(w.target)}: Cargo keeps one ${crate} ${cargoLine(hold.locked)}.x for every crate that depends on it, so the locked ${crate} ${versionText(hold.locked)} cannot move to ${versionText(w.target)} until ${one ? "that crate moves" : "those crates move"} to a release that admits it`;
  }
  const head = `${nameText(hold.by)} ${versionText(hold.byVersion)} requires ${crate} ${reqText(hold.need)}`;
  const line = cargoLine(hold.locked);
  switch (hold.why.kind) {
    case "holders": {
      const who = hold.why.holders.map((h) => `${h.version === null ? `this project's ${nameText(h.name)}` : `${nameText(h.name)} ${versionText(h.version)}`} requires ${reqText(h.req)}`).join(", ");
      const more = hold.why.more > 0 ? `, and ${hold.why.more} more locked crate${hold.why.more === 1 ? "" : "s"}` : "";
      return `${head}, while the locked ${crate} ${versionText(hold.locked)} is also required by crates outside what this update moves (${who}${more}), and Cargo allows one ${crate} ${line}.x in a build, so no ${crate} release meets both`;
    }
    case "lowers":
      return `${head}, which only a release below the locked ${crate} ${versionText(hold.locked)} meets (${versionText(hold.why.to)}); this plan does not lower a locked crate`;
    case "kept": {
      const who = hold.why.holders.map((h) => `${h.version === null ? `this project's ${nameText(h.name)}` : `${nameText(h.name)} ${versionText(h.version)}`} requires ${reqText(h.req)}`).join(", ");
      const more = hold.why.more > 0 ? `, and ${hold.why.more} more locked crate${hold.why.more === 1 ? "" : "s"}` : "";
      return `${head}; the locked ${crate} ${versionText(hold.locked)} is kept by crates outside what this update moves (${who}${more}), and no ${crate} release they admit meets that requirement`;
    }
  }
}

/** A hold in words, with the pre-update it was found in. */
export function cargoHoldWords(hold: CargoHold): string {
  if (!hold.via) return cargoHoldText(hold);
  const v = hold.via;
  return `${nameText(v.by)} ${versionText(v.byVersion)} requires ${nameText(v.crate)} ${reqText(v.need)}, so ${nameText(v.crate)} ${versionText(v.locked)} has to move first, and that move cannot resolve here: ${cargoHoldText(hold)}`;
}

const SPEC = /^[A-Za-z0-9_-]+@[0-9A-Za-z.+_-]+$/;

/**
 * The step's command with the pre-updates its verdict names before it:
 * `cargo update -p a -p b && cargo update -p c@x --precise y && <step>`. Null when a name or a
 * version is not one that is safe in a command.
 */
export function cargoStepCommand(verdict: Extract<CargoPreciseVerdict, { kind: "ok" }>, step: string): string | null {
  if (verdict.prereqs.some((p) => !SPEC.test(p))) return null;
  if (verdict.precise.some((p) => !SAFE_NAME.test(p.crate) || !SAFE_VERSION.test(p.from) || !SAFE_VERSION.test(p.to))) return null;
  const parts = [
    ...(verdict.prereqs.length > 0 ? [`cargo update ${verdict.prereqs.map((p) => `-p ${p}`).join(" ")}`] : []),
    ...verdict.precise.map((p) => `cargo update -p ${p.crate}@${p.from} --precise ${p.to}`),
    step,
  ];
  return parts.join(" && ");
}
