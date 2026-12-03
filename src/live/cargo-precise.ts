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

import * as fs from "node:fs";
import * as path from "node:path";
import { createHash } from "node:crypto";
import { pushAll } from "../array-utils.js";
import { cargoDeclarations, type CratesSparse } from "./fix-paths.js";
import { parseCargoLockPackages } from "./lockfile-parsers.js";
import { isPrereleaseVersion } from "./osv-ranges.js";
import { cargoReqAdmits } from "./range-satisfies.js";
import { compareVersions } from "./version-compare.js";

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
  why:
    | { kind: "holders"; holders: CargoHolder[]; more: number }
    | { kind: "lowers"; to: string }
    | { kind: "reach"; reach: string };
}

export type CargoPreciseVerdict = { kind: "ok"; prereqs: string[] } | { kind: "held"; hold: CargoHold } | { kind: "unknown"; why: string };

/** How many crates one walk reads before it answers unknown (each is one cached index record). */
const MAX_WALK = 150;
/** How many evaluations the pre-update reach may make before it answers unknown. */
const MAX_REACH_STEPS = 4_000;
/** How many releases of a crate new to a line are tried, newest first, when reach looks for one that fits. */
const FRESH_TRIES = 25;
/** How many releases above the locked one the reach looks at, newest first. */
const MAX_REACH_CANDIDATES = 250;

const CRATES_IO_SOURCE = /^(?:registry\+https:\/\/github\.com\/rust-lang\/crates\.io-index|sparse\+https:\/\/index\.crates\.io\/?)$/;

/** Cargo's compatibility line: one copy per line per lockfile ("1", "0.10", "0.0.3"). */
export function cargoLine(version: string): string {
  const [major, minor, patch] = version.split(/[.+-]/);
  return major !== "0" ? major : minor !== "0" ? `0.${minor}` : `0.0.${patch}`;
}

const admits = (req: string, version: string) => cargoReqAdmits(req, version) === true;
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

// ---------------------------------------------------------------------------
// What a workspace member requires (its own Cargo.toml)
// ---------------------------------------------------------------------------

function readText(file: string): string | null {
  try {
    return fs.readFileSync(file, "utf8");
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
      try {
        for (const e of fs.readdirSync(parent, { withFileTypes: true })) if (e.isDirectory()) out.push(path.join(parent, e.name));
      } catch {
        // an unreadable pattern adds nothing
      }
    }
    if (out.length > 300) break;
  }
  return out;
}

/** The `[workspace.dependencies]` requirement of `dep` in the root manifest, or null. */
function workspaceDependencyReq(root: string, dep: string): string[] | null {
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
function memberManifests(lockDir: string): { root: string | null; members: Map<string, string> } {
  const members = new Map<string, string>();
  const root = readText(path.join(lockDir, "Cargo.toml"));
  if (root === null) return { root, members };
  const own = packageName(root);
  if (own) members.set(own, root);
  for (const dir of memberDirs(lockDir, workspaceMembers(root))) {
    const text = readText(path.join(dir, "Cargo.toml"));
    const name = text === null ? null : packageName(text);
    if (text !== null && name && !members.has(name)) members.set(name, text);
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
  private reachSteps = 0;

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
        if (r && r.defaultDeps === undefined) r = await this.sources.cratesSparse(name, true).catch(() => null);
        return r;
      })();
      this.records.set(name, hit);
    }
    return hit;
  }

  private async requirementsOf(crate: string, version: string): Promise<Record<string, Array<{ req: string; optional: boolean }>>> {
    const r = await this.record(crate);
    const reqs = r?.reqs[version];
    if (!r || !reqs) throw new Unknown(r ? `the crates.io index lists no requirements for ${crate} ${version}` : `the crates.io index could not be read for ${crate}`);
    return reqs;
  }

  /**
   * The optional dependencies a release of `crate` builds with: those its `default` feature turns
   * on, and those a locked copy of `crate` already depends on (a feature the build enables).
   */
  private async enabledOptional(crate: string, version: string): Promise<Set<string>> {
    const out = new Set((await this.record(crate))?.defaultDeps?.[version] ?? []);
    for (const v of this.graph.locked.get(crate) ?? []) for (const d of this.graph.deps.get(keyOf(crate, v)) ?? []) out.add(splitKey(d)[0]);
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
      const entries = r?.reqs[version]?.[dep];
      reqs = entries && entries.length > 0 ? entries.map((e) => e.req) : null;
    }
    if (!reqs || reqs.length === 0) throw new Unknown(`what ${name}${src === null ? "" : ` ${version}`} requires of ${dep} could not be read`);
    const matching = reqs.filter((r) => admits(r, lockedVersion));
    return matching.length > 0 ? matching : reqs;
  }

  /** `--precise`: the pre-updates it needs, or why it cannot resolve. Throws Unknown. */
  async run(name: string, installed: string, target: string): Promise<CargoPreciseVerdict> {
    const g = this.graph;
    const moved = closureOf(g, [keyOf(name, installed)]);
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
    const queue: Array<[string, string]> = [[name, target]];
    while (queue.length > 0) {
      const [crate, version] = queue.shift()!;
      const at = keyOf(crate, version);
      if (visited.has(at)) continue;
      visited.add(at);
      if (visited.size > MAX_WALK) throw new Unknown(`${name} ${target} brings in more crates than this check reads (${MAX_WALK})`);
      const reqs = await this.requirementsOf(crate, version);
      const enabled = await this.enabledOptional(crate, version);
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
              // In the moved tree: it may move, within what every crate outside that tree requires of it.
              const outside = (g.holders.get(lockedKey) ?? []).filter((h) => !moved.has(h));
              const held = await Promise.all(outside.map(async (h) => ({ h, reqs: await this.holderReqs(h, dep, lockedHere) })));
              const fits = (v: string) => earlier.every((r) => admits(r, v)) && held.every((x) => x.reqs.every((r) => admits(r, v)));
              const pick = onLine.find(fits);
              if (!pick) {
                const blocking = held.filter((x) => !onLine.some((v) => x.reqs.every((r) => admits(r, v))));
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
              if (pick !== lockedHere) queue.push([dep, pick]);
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

    if (preNeeds.size === 0) return { kind: "ok", prereqs: [] };
    // The pre-update is one `cargo update -p a -p b ...`: each named crate's tree is unlocked with it.
    const named = new Set(preNeeds.keys());
    const unlocked = closureOf(g, named);
    for (const entry of preNeeds.values()) {
      const reach = await this.reach(entry.dep, entry.locked, named, unlocked);
      const missed = entry.needs.find((n) => !admits(n.req, reach));
      if (missed) return { kind: "held", hold: { crate: entry.dep, locked: entry.locked, need: missed.req, by: missed.by, byVersion: missed.byVersion, why: { kind: "reach", reach } } };
    }
    return { kind: "ok", prereqs: [...named].sort() };
  }

  /**
   * The release a plain `cargo update -p dep@locked` (with the other pre-updates in `named`) moves
   * `dep` to: the newest one every crate that depends on it admits and whose own requirements are met
   * without moving a copy those updates share with crates outside their trees.
   */
  private async reach(dep: string, locked: string, named: Set<string>, unlocked: Set<string>): Promise<string> {
    const g = this.graph;
    const lockedKey = keyOf(dep, locked);
    const holders = (g.holders.get(lockedKey) ?? []).filter((h) => !named.has(h));
    const held = await Promise.all(holders.map((h) => this.holderReqs(h, dep, locked)));
    const r = await this.record(dep);
    if (!r) throw new Unknown(`the crates.io index could not be read for ${dep}`);
    const candidates = r.versions
      .filter((v) => !isPrereleaseVersion(v, "crates.io") && compareVersions(v, locked, "crates.io") > 0 && held.every((reqs) => reqs.every((q) => admits(q, v))))
      .sort((a, b) => compareVersions(b, a, "crates.io"))
      .slice(0, MAX_REACH_CANDIDATES);
    const namedCrates = new Set([...named].map((k) => splitKey(k)[0]));
    const memo = new Map<string, boolean>();
    for (const v of candidates) if (await this.fitsInPlace(dep, v, namedCrates, unlocked, memo)) return v;
    return locked;
  }

  /** Whether `crate@version`'s requirements are met by what stays (see reach); new crates are walked the same way. */
  private async fitsInPlace(crate: string, version: string, named: Set<string>, unlocked: Set<string>, memo: Map<string, boolean>): Promise<boolean> {
    const at = keyOf(crate, version);
    const known = memo.get(at);
    if (known !== undefined) return known;
    if (++this.reachSteps > MAX_REACH_STEPS) throw new Unknown(`how far a pre-update reaches took more steps than this check makes (${MAX_REACH_STEPS})`);
    memo.set(at, true); // a cycle reads as met while it is being decided
    const g = this.graph;
    const reqs = await this.requirementsOf(crate, version);
    const enabled = await this.enabledOptional(crate, version);
    let ok = true;
    outer: for (const [dep, entries] of Object.entries(reqs)) {
      for (const { req, optional } of entries) {
        if (optional && !enabled.has(dep)) continue;
        if ((g.locked.get(dep) ?? []).some((v) => admits(req, v))) continue;
        if (named.has(dep)) continue; // moved by the same pre-update
        const matching = await this.releasesMatching(dep, req);
        let met = false;
        for (const line of [...new Set(matching.map(cargoLine))]) {
          const onLine = matching.filter((v) => cargoLine(v) === line);
          const lockedHere = (g.locked.get(dep) ?? []).find((v) => cargoLine(v) === line);
          if (lockedHere) {
            const k = keyOf(dep, lockedHere);
            // A copy only the updated trees use moves with them; one shared with other crates stays.
            const privateCopy = unlocked.has(k) && (g.holders.get(k) ?? []).every((h) => unlocked.has(h));
            if (!privateCopy) continue;
            if (await this.fitsInPlace(dep, onLine[0], named, unlocked, memo)) {
              met = true;
              break;
            }
            continue;
          }
          for (const v of onLine.slice(0, FRESH_TRIES)) {
            if (await this.fitsInPlace(dep, v, named, unlocked, memo)) {
              met = true;
              break;
            }
          }
          if (met) break;
        }
        if (!met) {
          ok = false;
          break outer;
        }
      }
    }
    memo.set(at, ok);
    return ok;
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
  const verdict = new Check(sources, content, lockfile ? path.dirname(lockfile) : null)
    .run(name, installed, target)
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
 * The smallest of `candidates` (ascending) whose `--precise` resolves; the holds of the ones passed
 * over. Stops at the first unknown: a later release is never named as the smallest that resolves
 * while an earlier one is undecided.
 */
export async function cargoSmallestResolving(
  sources: CargoIndexReader,
  lockfile: string | null,
  content: string,
  name: string,
  installed: string,
  candidates: string[],
): Promise<{ kind: "ok"; version: string; prereqs: string[]; passed: Array<{ version: string; hold: CargoHold }> } | { kind: "held"; passed: Array<{ version: string; hold: CargoHold }> } | { kind: "unknown"; why: string }> {
  const passed: Array<{ version: string; hold: CargoHold }> = [];
  for (const version of candidates) {
    const v = await cargoPreciseCheck(sources, lockfile, content, name, installed, version);
    if (v.kind === "unknown") return v;
    if (v.kind === "ok") return { kind: "ok", version, prereqs: v.prereqs, passed };
    passed.push({ version, hold: v.hold });
  }
  return { kind: "held", passed };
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
    case "reach":
      return `${head}; the locked ${crate} ${versionText(hold.locked)} is kept by crates outside what this update moves, and \`cargo update -p ${crate}@${versionText(hold.locked)}\` moves it to ${versionText(hold.why.reach)} at most here (its later releases need crates newer than copies this lockfile shares with other crates), which that requirement excludes`;
  }
}
