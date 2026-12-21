// SPDX-License-Identifier: Apache-2.0
/**
 * What a step of run_order that crosses a major brings in (P1 and P2, 2026-12-21).
 *
 * The steps read are exactly the npm-family steps of run_order the sequence marks `crosses_major`
 * (majorStepsOf: one definition, the sequence's own; a second rule here passed over axios-ntlm's
 * step in uptime-kuma, whose lever stays in its major while it moves axios across one, and the step
 * that moves the old copy of a package two copies of which are on different lines). From every spec
 * the step's command sets, every release that spec can install (releaseCandidates: `latest`, the highest
 * not deprecated, the highest; P4, D2: one pick modelled per package manager missed what pnpm and npm
 * really install) is read with what it brings in, breadth first, at most MAX_NODES releases, and below
 * it every release each requirement can install. The step is clean only if all of them are. A step read
 * to the end and found clean is in the pass's `readClean`; any other
 * holds its rows (NOT CHECKED, or NOT a clean fix) and so leaves run_order, and gateMajorSteps
 * (upgrade-plan-major-gate.ts) holds whatever step of the final run_order is not in `readClean`.
 *
 * Also here: an unscoped override or resolution a plan writes for a refresh (`npm pkg set
 * "resolutions.<name>=<pin>"`) applies to every package that requires `<name>` at every later install,
 * also to the packages a major step of the same plan brings in. excalidraw v0.14.2 dev-docs (Track C,
 * 2026-12-01, C2): `resolutions.postcss-selector-parser=6.1.6` was right for the lockfile as it was,
 * but the same plan's `yarn upgrade @docusaurus/core@3.0.0` brought in packages that require
 * postcss-selector-parser "^7.0.0", and Yarn forced 6.1.6 on them with only a warning
 * (withIntroducedDependents).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { pushAll } from "../array-utils.js";
import { readBunLock } from "../live/bun-lockfile.js";
import { FixPathSources, HELD_UNCLEAN_REASON, releaseBundles, type PackageReleaseFacts, type ReleaseBundles } from "../live/fix-paths.js";
import { nonRegistrySource, parsePnpmKey, yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { byDeadline } from "../live/held-dependencies.js";
import type { LiveIntelligence } from "../live/index.js";
import { readPackageLock } from "../live/lockfile-parsers.js";
import { readLockfileParents, type ParentEdge } from "../live/lockfile-parents.js";
import { InstanceSet } from "../live/lockfile-types.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { advisoryAffects, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { releaseCandidates } from "./upgrade-planner-installs.js";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";
import { declaredInstalled } from "./upgrade-plan-peers.js";

type Intel = Pick<LiveIntelligence, "getFixPathSources" | "lockfileFor" | "getProjectRoot">;

/**
 * Releases read per spec of a major step (the release it installs and what that brings in). It was 80. Measured
 * 2026-12-21 (real registries, cold, 12 in flight; addendum C), the whole walk reads: @vitejs/plugin-legacy 6.0.2
 * in uptime-kuma 123 releases (7.9 s, 367 lookups), webpack-dev-server 6.0.0 118 (8.5 s), node-sass 7.0.2 104
 * (7.8 s; it brings in 2 affected releases), jest 29.7.0 75, vite 6.4.6 58 to 64 (53 of them @esbuild/* and
 * @rollup/rollup-* platform packages), webpack 5.114.1 48, next 15.5.31 47. 200 reads them all, the largest with
 * 1.6 times its size to spare, at about 3 lookups a release: about 13 s cold for 200, inside a pass's 15 s; one
 * walk of 200 uses two thirds of a minute's OSV.dev lists (300), and a lookup the rate limit refuses is "call again
 * in a minute", never for good.
 */
export const MAX_NODES = 200;

/**
 * Registry and OSV.dev requests one pass keeps in flight at once, over all its walks. The walk awaited one
 * request at a time (P1, 2026-12-21: uptime-kuma's axios 0.34.0 needs 26 releases read, about 3 per
 * second), so a step's walk seldom finished in its 3 s. Measured the same day, real registries, cold,
 * webpack-dev-server 6.0.0 (about 300 lookups): 11.9 s at 6 (dependency_check's bound), 7.6 s at 8, 5.5
 * to 6.6 s at 12, 4.5 s at 16, 4.0 s at 24. 12 takes most of the gain with half the whole npm documents
 * (several MB each) of 24 downloading at once; the per-minute rate limits bound the total either way. The
 * answers are read in the order the one-at-a-time walk reads them, so the result does not depend on the
 * bound or on which answer arrives first (introducedAdvisories).
 */
export const WALK_CONCURRENCY = 12;

/** How the reason withIntroducedDependents writes starts. */
export const INTRODUCED_REASON = /^The resolution this row writes also applies to what /;

interface Row {
  package: string;
  ecosystem: string;
  action?: string;
  currentVersion: string | null;
  reasons: string[];
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
}

/** A step of run_order, as the sequence gives it. */
export interface PlanStep {
  dir: string;
  run: string;
  crosses_major?: ReadonlyArray<{ package: string; from: string; to: string }>;
  /** "ecosystem:package" of the rows the step serves. */
  fixes?: string[];
}

/** A step's key in `readClean`: its directory and its command. */
export const stepKey = (s: { dir: string; run: string }): string => `${s.dir}\0${s.run}`;

// Written alone, or chained to its install (a Yarn classic resolution is one step with its `yarn install`).
const UNSCOPED = /^npm pkg set "(?:resolutions|overrides|pnpm\.overrides)\.([^"=]+)=([^"]+)"(?: && (?:npm|pnpm|yarn|bun) install)?$/;

/**
 * A command that sets versions: its head, then one spec or more (several when run_order merged steps), then flags.
 * Every form the planner writes is in a1221-plan-unwalked.test.ts's table, built from the emitters' own output, and
 * its census fails when a new template site appears. The planner writes no Bun command that sets a version (a Bun
 * step is `bun install`, or an override chained to it), so none is read here.
 */
const SET_HEAD = /^(?:npm install|pnpm up|pnpm add(?: -[DO])?|yarn (?:upgrade|up|add)|yarn workspace \S+ add)((?: "?(?:@[^/\s"@]+\/)?[^@\s"-][^@\s"]*@[^"\s]+"?)+)((?: --?\S+)*)$/;
const SPEC = /"?((?:@[^/\s"@]+\/)?[^@\s"]+)@([=^~]?)([^"\s]+)"?/g;
/** An override or resolution an `npm pkg set` writes: `overrides.x`, `overrides.p.x`, `pnpm.overrides.p>x`, `resolutions.p/x`, `pnpm.overrides[x@1.0.0]`. */
const SET_OVERRIDE = /npm pkg set "(overrides\.|pnpm\.overrides\.|pnpm\.overrides\[|resolutions\.)([^"=]+)=([^"]+)"/g;

/** The package an override key names: the last of its path (`.` for npm, `>` for pnpm, `/` for Yarn), or the name before `@` in pnpm's `[x@1.0.0]`. */
function overrideName(prefix: string, key: string): string {
  if (prefix === "pnpm.overrides[") {
    const k = key.replace(/\]$/, "");
    const at = k.indexOf("@", k.startsWith("@") ? 1 : 0);
    return at > 0 ? k.slice(0, at) : k;
  }
  if (prefix === "pnpm.overrides.") return key.slice(key.lastIndexOf(">") + 1);
  if (prefix === "overrides.") return key.split(".").pop()!;
  // Yarn: `p/x`, `p/@t/x`, `@s/p/x`, `@s/p/@t/x`.
  const scoped = key.lastIndexOf("/@");
  if (scoped >= 0) return key.slice(scoped + 1);
  const parts = key.split("/");
  return key.startsWith("@") ? (parts.length > 2 ? parts[parts.length - 1] : key) : parts[parts.length - 1];
}

/**
 * Every package and version a run_order step sets: each spec of a version-setting command (several
 * when run_order merged the steps of one tool and directory: `pnpm up "a@^2.0.0" "b@^3.0.0"`), and
 * each override or resolution an `npm pkg set` writes. `version` is the release named (the floor of a
 * range), `spec` the spec as written ("~3.23.1": what the package manager resolves). Empty for a
 * command that sets no version (a refresh, a reinstall, a hand step).
 */
export function versionSets(run: string): Array<{ pkg: string; version: string; spec: string }> {
  const head = SET_HEAD.exec(run);
  if (head) return [...head[1].matchAll(SPEC)].map((m) => ({ pkg: m[1], version: m[3], spec: `${m[2] === "=" ? "" : m[2]}${m[3]}` }));
  return [...run.matchAll(SET_OVERRIDE)].map((m) => ({ pkg: overrideName(m[1], m[2]), version: m[3].replace(/^[=^~]/, ""), spec: m[3].replace(/^=/, "") }));
}

/** The steps this check reads: exactly the npm-family steps of run_order the sequence marks as crossing a major (R1). */
export function majorStepsOf<S extends PlanStep>(runOrder: readonly S[]): S[] {
  return runOrder.filter((s) => (s.crosses_major?.length ?? 0) > 0 && /^(?:npm|pnpm|yarn|bun) /.test(s.run));
}

/**
 * The rows whose commands make a step: a command equal to it, or one that sets a package it sets in the
 * same directory (run_order merges one tool's commands of a directory, at the highest version a row
 * needs); else the rows it serves (`fixes`) with a command in its directory.
 */
const commandsOf = (r: Row) => (r as Row & { commands?: Array<{ dir: string; run: string }> }).commands ?? [];

export function rowsOfStep<R extends Row>(rows: R[], s: PlanStep): R[] {
  const sets = new Set(versionSets(s.run).map((v) => v.pkg));
  const exact = rows.filter((r) => r.ecosystem === "npm" && commandsOf(r).some((c) => c.dir === s.dir && (c.run === s.run || versionSets(c.run).some((v) => sets.has(v.pkg)))));
  if (exact.length > 0) return exact;
  const fixes = new Set(s.fixes ?? []);
  return rows.filter((r) => r.ecosystem === "npm" && fixes.has(`${r.ecosystem}:${r.package}`) && commandsOf(r).some((c) => c.dir === s.dir));
}

/**
 * The npm-family lockfile that holds `rel` (relative to the project root): its own, or the nearest one
 * above it up to the root (a workspace member's directory has none of its own: npm, pnpm and Yarn keep
 * the members in the root's). Null when none is found. upgrade-planner-shared-copy.ts reads it too.
 */
export function nearestLockfile(liveIntel: Pick<LiveIntelligence, "lockfileFor">, root: string, rel: string): string | null {
  for (let dir = path.resolve(root, rel); ; dir = path.dirname(dir)) {
    const l = liveIntel.lockfileFor(dir, "npm");
    if (l !== null || path.relative(root, dir) === "" || path.dirname(dir) === dir) return l;
  }
}

/** A bun.lockb (Bun's binary lockfile, which the scan does not read) at or above `rel`, up to the root. */
function bunBinaryLockfile(root: string, rel: string): string | null {
  for (let dir = path.resolve(root, rel); ; dir = path.dirname(dir)) {
    if (fs.existsSync(path.join(dir, "bun.lockb"))) return path.join(dir, "bun.lockb");
    if (path.relative(root, dir) === "" || path.dirname(dir) === dir) return null;
  }
}

type Facts = Pick<PackageReleaseFacts, "versions"> & Partial<PackageReleaseFacts>;

/** The requests a walk makes, each made once per pass and at most WALK_CONCURRENCY in flight; null when not read. */
export interface WalkLookups {
  deps(name: string, version: string): Promise<Record<string, string> | null>;
  facts(name: string): Promise<Facts | null>;
  advisories(name: string): Promise<AdvisoryRanges[] | null>;
  /** Whether the registry has the package at all (its `latest` resolves): false is an answer, null none. */
  exists(name: string): Promise<boolean | null>;
  /** What a release `deps` has read ships in its tarball (D6); null when not kept. Sources that read no tarball facts: nothing. */
  bundles(name: string, version: string): ReleaseBundles | null;
  /** The peer ranges a release declares itself (P5: a parent an earlier step moves, at its new release); null when not read. */
  peers(name: string, version: string): Promise<Record<string, string> | null>;
}

/** Sources other than FixPathSources (the tests' worlds) may say what a release ships themselves. */
type BundleSource = { releaseBundles?: (name: string, version: string) => ReleaseBundles | null };

const NO_BUNDLES: ReleaseBundles = { bundled: [], shrinkwrap: false };

/**
 * The pass's lookups: each made once, at most `limit` in flight, none started at or after `deadline` (R6:
 * one not started is never answered, and the walk, which reads every answer held to the same deadline,
 * says the time ran out). One in flight at the deadline runs to its end, and its answer is kept in the
 * cache for the next call: the walk no longer waits on it.
 */
export function walkLookups(
  sources: Pick<FixPathSources, "releaseDependencies" | "releaseFacts" | "packageAdvisories"> & Partial<Pick<FixPathSources, "versionExists" | "peerRanges">> & BundleSource,
  limit = WALK_CONCURRENCY,
  deadline = Number.POSITIVE_INFINITY,
): WalkLookups {
  let running = 0;
  let closed = false;
  const waiting: Array<() => void> = [];
  const limited = <T>(task: () => Promise<T | null>): Promise<T | null> =>
    new Promise<T | null>((resolve) => {
      const start = () => {
        if (closed || Date.now() >= deadline) {
          closed = true;
          waiting.length = 0;
          return;
        }
        running++;
        task()
          .catch(() => null)
          .then(resolve, () => resolve(null))
          .finally(() => {
            running--;
            waiting.shift()?.();
          });
      };
      if (running < limit) start();
      else waiting.push(start);
    });
  const memo = <T>(map: Map<string, Promise<T | null>>, key: string, task: () => Promise<T | null>) => {
    let p = map.get(key);
    if (!p) map.set(key, (p = limited(task)));
    return p;
  };
  const deps = new Map<string, Promise<Record<string, string> | null>>();
  const facts = new Map<string, Promise<Facts | null>>();
  const advisories = new Map<string, Promise<AdvisoryRanges[] | null>>();
  const exists = new Map<string, Promise<boolean | null>>();
  const peers = new Map<string, Promise<Record<string, string> | null>>();
  return {
    deps: (n, v) => memo(deps, `${n}@${v}`, () => sources.releaseDependencies(n, v)),
    facts: (n) => memo(facts, n, () => sources.releaseFacts("npm", n)),
    advisories: (n) => memo(advisories, n, () => sources.packageAdvisories("npm", n)),
    exists: (n) => memo(exists, n, async () => (sources.versionExists ? sources.versionExists("npm", n, "latest") : null)),
    bundles: (n, v) => (sources instanceof FixPathSources ? releaseBundles(sources, n, v) : sources.releaseBundles ? sources.releaseBundles(n, v) : NO_BUNDLES),
    // A source with no peer reader (a test's world) declares none.
    peers: (n, v) => memo(peers, `${n}@${v}`, async () => (sources.peerRanges ? ((await sources.peerRanges(n, v))?.peers ?? null) : {})),
  };
}

/** Why a walk stopped before the end. */
export type Unread =
  /** The call's time ran out, or a lookup failed or a rate limit refused it. */
  | { unread: "time" | "read" }
  /** A requirement this check cannot follow (R4): a source that is not a registry release, a dist-tag, a range it cannot judge. */
  | { cannot: { name: string; spec: string; by: string } }
  /** A requirement whose name the registry does not have (R4). */
  | { absent: { name: string; by: string } }
  /** A release that bundles its own copies, or ships its own lockfile (D6): what it holds is in its tarball, not on the registry. */
  | { ships: { name: string; version: string } & ReleaseBundles };

/** What a read held to the deadline gives when the deadline came first (never a lookup's own answer). */
const LATE = Symbol("late");

/** A requirement as npm follows it: an `npm:` alias installs its target, under its own folder name (`as`). */
export function followRequirement(as: string, range: string): { as: string; name: string; range: string } {
  const alias = /^npm:((?:@[^/@\s]+\/)?[^@\s]+)(?:@(.*))?$/.exec(range.trim());
  return alias ? { as, name: alias[1], range: alias[2] === undefined || alias[2] === "" ? "latest" : alias[2] } : { as, name: as, range };
}

/** A requirement from a git, tarball, file, link or workspace source: never a registry release. */
const fromElsewhere = (range: string) => nonRegistrySource(range, range) !== null;

/**
 * Every release a registry range can install (releaseCandidates: `latest` when admitted, the highest not
 * deprecated, the highest; an exact pin as written, a deprecated or a prerelease one included); "latest" is
 * the document's latest. `unreadable` when the range cannot be judged against one of the releases (a
 * dist-tag other than latest, a form range-satisfies does not read). Empty for a readable range no
 * published release meets (the install would fail: nothing comes in).
 */
function candidatesFor(range: string, facts: Facts): string[] | "unreadable" {
  const every = [...new Set([...facts.versions, ...(facts.withdrawn ?? [])])];
  if (range.trim() === "latest") return facts.latest && every.includes(facts.latest) ? [facts.latest] : "unreadable";
  if (every.some((x) => npmRangeAdmits("*", x) !== null && npmRangeAdmits(range, x) === null)) return "unreadable";
  return releaseCandidates(range, facts);
}

/** Every requirement what `pkg@version` brings in declares (name -> who requires it, with which range), breadth first; "unknown" when not read in full. */
async function closureOf(lookups: WalkLookups, pkg: string, version: string, deadline: number): Promise<Map<string, Array<{ by: string; range: string }>> | "unknown"> {
  const reqs = new Map<string, Array<{ by: string; range: string }>>();
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  while (queue.length > 0) {
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    if (seen.has(key)) continue;
    if (seen.size >= MAX_NODES || Date.now() >= deadline) return "unknown";
    seen.add(key);
    // Each read is held to the deadline: one slow registry answer never keeps the call past it.
    const deps = await byDeadline(lookups.deps(n, v), deadline, null);
    if (deps === null) return "unknown";
    const wanted = Object.entries(deps).map(([d, range]) => followRequirement(d, range));
    // What this release requires is asked for at once (bounded); the answers are read in order below.
    for (const q of wanted) if (!fromElsewhere(q.range)) void lookups.facts(q.name);
    for (const q of wanted) {
      reqs.set(q.name, [...(reqs.get(q.name) ?? []), { by: key, range: q.range }]);
      if (fromElsewhere(q.range)) return "unknown";
      const facts = await byDeadline(lookups.facts(q.name), deadline, null);
      if (!facts) return "unknown";
      const picks = candidatesFor(q.range, facts);
      if (picks === "unreadable") return "unknown";
      for (const pick of picks) {
        void lookups.deps(q.name, pick);
        queue.push([q.name, pick]);
      }
    }
  }
  return reqs;
}

/** A lockfile kind this check does not read, in words. */
type Unsupported = { unsupported: string };

/**
 * Every `name -> versions` an npm-family lockfile holds (an alias under its folder name too); null when
 * it does not read, or reads to no package at all while it is not empty (a damaged pnpm-lock.yaml or
 * yarn.lock read as holding nothing counted every requirement as brought in).
 */
function installedVersions(lockfile: string): Map<string, Set<string>> | Unsupported | null {
  const base = path.basename(lockfile);
  if (base === "bun.lockb") return { unsupported: "Bun's binary lockfile" };
  let text: string;
  try {
    text = fs.readFileSync(lockfile, "utf-8");
  } catch {
    return null;
  }
  const out = new Map<string, Set<string>>();
  const add = (n: string, v: string | null) => {
    if (v) (out.get(n) ?? out.set(n, new Set()).get(n)!).add(v);
  };
  const instances = (set: InstanceSet) => {
    for (const i of set.toArray()) add(i.name, i.version);
  };
  try {
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      const lock = JSON.parse(text) as { packages?: Record<string, { version?: string; link?: boolean; name?: string }>; dependencies?: Record<string, unknown> };
      if (lock.packages) {
        for (const [k, e] of Object.entries(lock.packages)) {
          const at = k.lastIndexOf("node_modules/");
          if (at < 0 || e.link) continue;
          add(k.slice(at + "node_modules/".length), e.version ?? null);
          // An alias's folder holds its target: both names hold the release.
          if (e.name) add(e.name, e.version ?? null);
        }
      } else if (lock.dependencies) instances(readPackageLock(lock as Parameters<typeof readPackageLock>[0]).instances);
    } else if (base === "bun.lock") {
      const set = new InstanceSet();
      readBunLock(text, new Map(), set);
      instances(set);
    } else if (base === "pnpm-lock.yaml") {
      for (const m of text.matchAll(/^ {2}(\S[^\n]*?):\s*$/gm)) {
        const p = parsePnpmKey(m[1]);
        if (p) add(p[0], p[1]);
      }
    } else if (base === "yarn.lock") {
      for (const block of text.split(/\r?\n(?=\S)/)) {
        const first = block.split(/\r?\n/, 1)[0] ?? "";
        if (first.startsWith("#") || first.startsWith("__metadata") || !first.trimEnd().endsWith(":")) continue;
        const spec = yarnHeaderSpecs(first)[0] ?? "";
        const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
        if (at > 0) add(spec.slice(0, at), yarnBlockVersion(block));
      }
    } else return { unsupported: base };
  } catch {
    return null;
  }
  return out.size === 0 && text.trim() !== "" ? null : out;
}

/** A reinstall: npm, pnpm, Yarn or Bun installing what the manifest and lockfile say now. */
const REINSTALL = /^(?:npm (?:install|ci)|pnpm install|yarn(?: install)?|bun install)(?: --workspaces=false)?$/;

/** The packages a refresh step names: `npm update a b`, `pnpm update -r a --depth Infinity`, `yarn up -R a`, `yarn upgrade a`. */
function refreshedPackages(run: string): string[] {
  const m = /^(?:npm update|pnpm update|yarn up|yarn upgrade)((?: \S+)+)$/.exec(run);
  if (!m) return [];
  const words = m[1].trim().split(" ");
  return words.filter((w, i) => !w.startsWith("-") && !/^(?:Infinity|\d+)$/.test(w) && words[i - 1] !== "--depth");
}

/** The step of `before` (the last one) that sets `pkg` in the lockfile `lockfile`, with its spec; null when none does. */
function lastSetter(pkg: string, before: readonly PlanStep[], lockfile: string, lockfileOf: (dir: string) => string | null): { step: PlanStep; spec: string } | null {
  for (let i = before.length - 1; i >= 0; i--) {
    const set = versionSets(before[i].run).find((v) => v.pkg === pkg);
    if (set && lockfileOf(before[i].dir) === lockfile) return { step: before[i], spec: set.spec };
  }
  return null;
}

/**
 * For a refresh step of run_order, the major step before it that sets a package it refreshes in the same lockfile, per
 * package (the last such step). P5: `npm update vite` after `npm install "vite@^6.4.6"` refreshes vite within ^6.4.6,
 * which that step's read already walked, not within the "^5.0.13" package.json says before it runs.
 */
export function settersBefore(s: PlanStep, runOrder: readonly PlanStep[], lockfileOf: (dir: string) => string | null): Map<string, PlanStep> {
  const out = new Map<string, PlanStep>();
  if (versionSets(s.run).length > 0) return out;
  const refreshed = refreshedPackages(s.run);
  const at = runOrder.findIndex((x) => stepKey(x) === stepKey(s));
  const lockfile = lockfileOf(s.dir);
  if (refreshed.length === 0 || at < 0 || lockfile === null) return out;
  const majors = majorStepsOf(runOrder.slice(0, at));
  for (const pkg of refreshed) {
    const set = lastSetter(pkg, majors, lockfile, lockfileOf);
    if (set) out.set(pkg, set.step);
  }
  return out;
}

/**
 * A step's key in `readClean`. A refresh read after the steps that set what it refreshes (settersBefore) was read
 * against what those steps and every step that sets a version before it in the same lockfile leave: its key names
 * them, so a run_order built again without one of them reads it again (P5).
 */
export function readKeyOf(s: PlanStep, runOrder: readonly PlanStep[], lockfileOf: (dir: string) => string | null): string {
  if (settersBefore(s, runOrder, lockfileOf).size === 0) return stepKey(s);
  const lockfile = lockfileOf(s.dir);
  const at = runOrder.findIndex((x) => stepKey(x) === stepKey(s));
  const before = runOrder.slice(0, at).filter((x) => versionSets(x.run).length > 0 && lockfileOf(x.dir) === lockfile);
  return [stepKey(s), ...before.map(stepKey)].join("\0after\0");
}

/**
 * Every range the lockfile records for `pkg` (what its dependents, the project and its members ask of it):
 * npm's package-lock.json v2/v3 and Yarn's yarn.lock record them; null for a lockfile that does not
 * (pnpm records resolved versions, npm v1 and Bun are not read for this here).
 */
function rangesFor(lockfile: string, pkg: string): string[] | null {
  const base = path.basename(lockfile);
  let text: string;
  try {
    text = fs.readFileSync(lockfile, "utf-8");
  } catch {
    return null;
  }
  try {
    if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
      const lock = JSON.parse(text) as { packages?: Record<string, Record<string, Record<string, string> | undefined>> };
      if (!lock.packages) return null;
      const out: string[] = [];
      for (const [k, e] of Object.entries(lock.packages)) {
        const own = !k.includes("node_modules/");
        for (const field of ["dependencies", "optionalDependencies", "peerDependencies", ...(own ? ["devDependencies"] : [])]) {
          const r = e?.[field]?.[pkg];
          if (typeof r === "string") out.push(r);
        }
      }
      return out;
    }
    if (base === "yarn.lock") {
      const out: string[] = [];
      for (const block of text.split(/\r?\n(?=\S)/)) {
        const first = block.split(/\r?\n/, 1)[0] ?? "";
        for (const spec of yarnHeaderSpecs(first)) {
          const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
          if (at > 0 && spec.slice(0, at) === pkg) out.push(spec.slice(at + 1).replace(/^npm:/, ""));
        }
      }
      return out;
    }
  } catch {
    return null;
  }
  return null;
}

/** The release a refresh installs of `pkg`: npm's pick among the releases every range the lockfile records for it admits; why not, when none or several. */
/**
 * The ranges the installed parents of `pkg` declare, where the lockfile records versions but not ranges
 * (pnpm, npm v1, Bun): each parent release's own requirement of it, read from the registry (the requirement
 * the fix paths read), and the manifest's own range where it is a direct dependency (P3, addendum B: h3's
 * `pnpm update express --no-save` was held for good, "pnpm-lock.yaml records no range of express").
 */
async function parentRanges(lookups: WalkLookups, lockfile: string, pkg: string, versions: readonly string[], deadline: number): Promise<string[] | Unread | { installs: string }> {
  const out: string[] = [];
  for (const v of versions) {
    const read = readLockfileParents(lockfile, pkg, v);
    if (!read) return { installs: `the parents of ${pkg} ${v} could not be read from ${path.basename(lockfile)}` };
    for (const e of read.edges) {
      if (e.range) out.push(e.range);
      else if (!e.local && e.parentVersion) {
        const deps = await byDeadline<Record<string, string> | null | typeof LATE>(lookups.deps(e.parent, e.parentVersion), deadline, LATE);
        if (deps === LATE) return { unread: "time" };
        if (deps === null) return { unread: "read" };
        const r = deps[pkg];
        if (r === undefined) return { installs: `${e.parent} ${e.parentVersion} does not declare ${pkg} on the registry` };
        out.push(r);
      }
    }
  }
  // The project's own range where it declares the package itself (an npm v1 or Bun lockfile records no edge for it).
  const declared = declaredRange(path.dirname(lockfile), pkg);
  if (declared !== null) out.push(declared);
  return out;
}

/** The range the manifest in `dir` declares for `pkg` (dependencies, devDependencies, optionalDependencies); null when it declares none. */
function declaredRange(dir: string, pkg: string): string | null {
  try {
    const manifest = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf-8")) as Record<string, Record<string, unknown> | undefined>;
    for (const section of ["dependencies", "devDependencies", "optionalDependencies"]) {
      const r = manifest[section]?.[pkg];
      if (typeof r === "string") return r;
    }
  } catch {
    return null;
  }
  return null;
}

/**
 * The releases a refresh can install of `pkg`: for each distinct range the lockfile records for it, or its
 * installed parents and the project declare, the releases that range can install (releaseCandidates), all of
 * them. Never one pick across the ranges together (review 20, F1: pnpm resolves each parent's range on its own;
 * two members asking semver for "^7.0.0" and "~7.5.0" of one copy 7.5.4 got 7.8.6 AND 7.5.4 from `pnpm update`,
 * where npm's one pick of what both admit read 7.5.x only).
 */
async function refreshStartsOf(lookups: WalkLookups, lockfile: string, pkg: string, deadline: number, versions: readonly string[] = []): Promise<string[] | Unread | { installs: string }> {
  const recorded = rangesFor(lockfile, pkg);
  const fromParents = recorded === null ? await parentRanges(lookups, lockfile, pkg, versions, deadline) : recorded;
  if (!Array.isArray(fromParents)) return fromParents;
  const ranges = [...new Set(fromParents)];
  if (ranges.length === 0) return { installs: `${path.basename(lockfile)} records no range of ${pkg} this check reads, and no installed parent of it was found` };
  const facts = await byDeadline<Facts | null | typeof LATE>(lookups.facts(pkg), deadline, LATE);
  if (facts === LATE) return { unread: "time" };
  if (!facts) return { unread: "read" };
  const out = new Set<string>();
  for (const r of ranges) {
    const picks = candidatesFor(r, facts);
    if (picks === "unreadable") return { installs: `the range "${r}" of ${pkg} the lockfile records is one this check does not read` };
    if (picks.length === 0) return { installs: `no release of ${pkg} the registry lists matches "${r}", a range the lockfile records for it` };
    for (const v of picks) out.add(v);
  }
  return [...out].sort((a, b) => compareVersions(a, b, "npm"));
}

/** How a refresh of one package resolves its parents' ranges: npm keeps one copy where it can; pnpm and Yarn resolve each range apart. */
const dedupesRefresh = (lockfile: string) => /^(?:package-lock|npm-shrinkwrap)\.json$/.test(path.basename(lockfile));

/**
 * The releases a refresh of `pkg` that runs after `setter` (an earlier step of run_order that sets `pkg` in the same
 * lockfile, read clean in this call) can install that its read has not walked (P5, the lead's rule):
 * 1. the project's own copy is refreshed within the setter's spec: those releases are the setter's, already read;
 * 2. npm: a parent's range every one of those releases meets needs no copy of its own (npm keeps one); a parent an
 *    earlier step sets is taken at every release that step can install, with that release's own requirement (or peer
 *    range) of `pkg` from the registry;
 * 3. any other parent's range keeps a copy within it: its releases are read, each range on its own;
 * pnpm and Yarn resolve each range apart: every parent's range other than the setter's own spec is read on its own.
 */
async function orderedRefreshStartsOf(
  lookups: WalkLookups,
  lockfile: string,
  root: string,
  pkg: string,
  setter: PlanStep,
  before: readonly PlanStep[],
  lockfileOf: (dir: string) => string | null,
  versions: readonly string[],
  deadline: number,
): Promise<string[] | Unread | { installs: string }> {
  const spec = versionSets(setter.run).find((v) => v.pkg === pkg)!.spec;
  const factsOf = async (name: string): Promise<Facts | { unread: "time" | "read" }> => {
    const f = await byDeadline<Facts | null | typeof LATE>(lookups.facts(name), deadline, LATE);
    return f === LATE ? { unread: "time" } : f === null ? { unread: "read" } : f;
  };
  const facts = await factsOf(pkg);
  if ("unread" in facts) return facts;
  const own = candidatesFor(spec, facts);
  if (own === "unreadable") return { installs: `"${spec}", the range the step before it sets ${pkg} to, is one this check does not read` };
  const ownDir = path.relative(path.dirname(lockfile), path.resolve(root, setter.dir)).replace(/\\/g, "/") || ".";
  const ranges: string[] = [];
  const edges: ParentEdge[] = [];
  for (const v of versions) {
    const read = readLockfileParents(lockfile, pkg, v);
    if (!read) return { installs: `the parents of ${pkg} ${v} could not be read from ${path.basename(lockfile)}` };
    pushAll(edges, read.edges);
  }
  // The copy of a parent an earlier step moves: the one that step's directory declares (P6, F1: a copy of the same name nested
  // under another package keeps its version and its requirement). Where it cannot be told (that directory declares none, or
  // two copies of that version are parents here), no copy is taken as moved: every one keeps its own range.
  const movedCopy = (parent: string, dir: string): string | null => {
    const v = declaredInstalled(lockfile, path.resolve(root, dir), parent);
    return v !== null && edges.filter((x) => !x.local && x.parent === parent && x.parentVersion === v).length === 1 ? v : null;
  };
  {
    for (const e of edges) {
      // A bundled copy no refresh moves; the project's own declaration is the setter's spec now.
      if (e.bundled || (e.local && (e.dir ?? ".") === ownDir)) continue;
      const setsParent = e.local ? null : lastSetter(e.parent, before, lockfile, lockfileOf);
      const moved = setsParent && e.parentVersion !== null && movedCopy(e.parent, setsParent.step.dir) === e.parentVersion ? setsParent : null;
      if (moved) {
        const pf = await factsOf(e.parent);
        if ("unread" in pf) return pf;
        const releases = candidatesFor(moved.spec, pf);
        if (releases === "unreadable") return { installs: `"${moved.spec}", the range an earlier step sets ${e.parent} to, is one this check does not read` };
        for (const pv of releases) {
          const [deps, peers] = await Promise.all([
            byDeadline<Record<string, string> | null | typeof LATE>(lookups.deps(e.parent, pv), deadline, LATE),
            byDeadline<Record<string, string> | null | typeof LATE>(lookups.peers(e.parent, pv), deadline, LATE),
          ]);
          if (deps === LATE || peers === LATE) return { unread: "time" };
          if (deps === null || peers === null) return { unread: "read" };
          const r = deps[pkg] ?? peers[pkg];
          if (r !== undefined) ranges.push(r);
        }
        continue;
      }
      if (e.range !== null) ranges.push(e.range);
      else if (!e.local && e.parentVersion) {
        const deps = await byDeadline<Record<string, string> | null | typeof LATE>(lookups.deps(e.parent, e.parentVersion), deadline, LATE);
        if (deps === LATE) return { unread: "time" };
        if (deps === null) return { unread: "read" };
        if (deps[pkg] === undefined) return { installs: `${e.parent} ${e.parentVersion} does not declare ${pkg} on the registry` };
        ranges.push(deps[pkg]);
      }
    }
  }
  // npm keeps the project's copy for a range every release the setter's spec can install meets; pnpm and Yarn do not.
  const apart = [...new Set(ranges)].filter((r) => (dedupesRefresh(lockfile) ? !own.every((c) => npmRangeAdmits(r, c) === true) : r !== spec));
  const out = new Set<string>();
  for (const r of apart) {
    const picks = candidatesFor(r, facts);
    if (picks === "unreadable") return { installs: `the range "${r}" of ${pkg} the lockfile records is one this check does not read` };
    if (picks.length === 0) return { installs: `no release of ${pkg} the registry lists matches "${r}", a range the lockfile records for it` };
    for (const x of picks) out.add(x);
  }
  return [...out].sort((a, b) => compareVersions(a, b, "npm"));
}

/** A release a step brings in that an advisory affects, and who requires it. */
export interface Introduced {
  name: string;
  version: string;
  ids: string[];
  by: string;
}

/**
 * What installing `pkg@version` brings in that the lockfile does not hold and an advisory affects, breadth
 * first: a requirement an installed copy already satisfies is kept (npm, pnpm and Yarn keep a locked copy
 * that satisfies it) and not read further; any other is read at every release it can install (candidatesFor;
 * an `npm:` alias at its target's). Unread when not read in full: the deadline, a lookup that failed, a requirement
 * this check cannot follow, a name the registry does not have. "too_large" when one release more than
 * `maxNodes` would have to be read (a release required twice is read once, and counted once).
 *
 * The requests are made ahead of the walk (WALK_CONCURRENCY at most in flight, each once: `lookups`),
 * and the walk reads their answers in the order the one-at-a-time walk asked for them: the same
 * `found`, in the same order, the same `by`, and "too_large" at the same size, whichever answer
 * arrives first (a1221-plan-unwalked.test.ts, the property against the one-at-a-time walk).
 */
export async function introducedAdvisories(
  lookups: WalkLookups,
  held: Map<string, Set<string>>,
  pkg: string,
  version: string,
  deadline: number,
  maxNodes = MAX_NODES,
): Promise<Introduced[] | Unread | "too_large"> {
  const found: Introduced[] = [];
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  // A read the deadline cut is "time"; a lookup that answered null (refused by a rate limit, or failed) is "read".
  // The clock is not asked: a timer can fire a millisecond before Date.now() reaches the deadline.
  const lost = (late: boolean): Unread => ({ unread: late ? "time" : "read" });
  // An unreadable range is never satisfied by a held copy (=== true): it is followed, and said.
  const wantedOf = (deps: Record<string, string>) =>
    Object.entries(deps)
      .map(([d, range]) => followRequirement(d, range))
      .filter((q) => ![...(held.get(q.as) ?? [])].some((x) => npmRangeAdmits(q.range, x) === true));
  // A release the walk will read is asked for as soon as it is known, and what it requires as soon as its
  // requirements arrive: the walk then waits on the slowest answer of a level, not on each answer in turn.
  const ahead = (n: string, v: string) => {
    void lookups.deps(n, v).then((deps) => {
      for (const q of deps ? wantedOf(deps) : []) {
        if (fromElsewhere(q.range)) continue;
        void lookups.facts(q.name);
        void lookups.advisories(q.name);
      }
    });
  };
  ahead(pkg, version);
  while (queue.length > 0) {
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    // A release required twice is read once: it is dropped before the size is counted (R6).
    if (seen.has(key)) continue;
    // The size limit is not the clock: a later call reads the same releases and stops at the same place.
    if (seen.size >= maxNodes) return "too_large";
    if (Date.now() >= deadline) return { unread: "time" };
    seen.add(key);
    const deps = await byDeadline<Record<string, string> | null | typeof LATE>(lookups.deps(n, v), deadline, LATE);
    if (deps === LATE || deps === null) return lost(deps === LATE);
    // A release that bundles its own copies or ships its own lockfile installs what no registry lookup reads (D6:
    // tap 15 brought ws 7.5.5, browserslist 4.17.6 and more into http-server in its tarball, and nothing said so).
    const ships = lookups.bundles(n, v);
    if (ships === null) return lost(false);
    if (ships.bundled.length > 0 || ships.shrinkwrap) return { ships: { name: n, version: v, ...ships } };
    for (const q of wantedOf(deps)) {
      // A git, tarball, file, link or workspace source: not a registry release, and not read (R4).
      if (fromElsewhere(q.range)) return { cannot: { name: q.as, spec: deps[q.as], by: key } };
      const [facts, listed] = await Promise.all([
        byDeadline<Facts | null | typeof LATE>(lookups.facts(q.name), deadline, LATE),
        byDeadline<AdvisoryRanges[] | null | typeof LATE>(lookups.advisories(q.name), deadline, LATE),
      ]);
      if (facts === LATE || listed === LATE) return lost(true);
      if (!facts) {
        // A name the registry does not have is an answer, and the same on every call (R4); any other failure is not.
        const there = await byDeadline<boolean | null | typeof LATE>(lookups.exists(q.name), deadline, LATE);
        if (there === LATE) return lost(true);
        return there === false ? { absent: { name: q.name, by: key } } : lost(false);
      }
      if (!listed) return lost(false);
      const picks = candidatesFor(q.range, facts);
      if (picks === "unreadable") return { cannot: { name: q.as, spec: deps[q.as], by: key } };
      // Every release the requirement can install is read: the package manager installs one of them.
      for (const pick of picks) {
        const ids = [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, pick, "npm")).map((a) => a.id))].sort();
        if (ids.length > 0 && !found.some((f) => f.name === q.name && f.version === pick)) found.push({ name: q.name, version: pick, ids, by: key });
        ahead(q.name, pick);
        queue.push([q.name, pick]);
      }
    }
  }
  return found;
}

/** How the reason a step that brings in affected releases gets starts: the one release it installs, or one of several it can (D2). */
export const BRINGS_AFFECTED_REASON = /^`[^`]+`(?: in \S+)?(?: installs \S+ \S+, which| can install \S+ [^;]+; if it installs \S+ \S+, that) brings in /;

/** A release a step brings in, and the copies of that package the step's lockfile holds now that a record with one of the same ids affects too. */
interface Brought extends Introduced {
  alsoHeld?: Array<{ version: string; ids: string[] }>;
}

/** What one release a spec can install came to: `of` is every release that spec can install (one, mostly). */
interface Outcome {
  pkg: string;
  spec: string;
  installs: string | null;
  of: string[];
  result: Brought[] | Unread | "too_large" | { installs: string };
}

/** What reading one major step came to. */
type StepRead =
  | { kind: "clean" }
  | { kind: "late" }
  | { kind: "off" }
  | { kind: "none" }
  | { kind: "unreadable"; lockfile: string }
  | { kind: "unsupported"; lockfile: string; what: string }
  | { kind: "nospec" }
  | { kind: "specs"; outcomes: Outcome[] };

/** What the pass gives back: whether a row changed, and the steps it read to the end and found clean (stepKey). */
export interface PassResult {
  changed: boolean;
  readClean: Set<string>;
}

/**
 * Reads the major steps of `runOrder` (majorStepsOf), side by side under one bound (WALK_CONCURRENCY),
 * and holds every one not read to the end and found clean: its rows (rowsOfStep) say why, NOT CHECKED
 * or NOT a clean fix (HELD_UNCLEAN_REASON reads both), so run_order built again leaves the step out.
 * A step that brings in a release an advisory affects, which the lockfile does not hold now, is held,
 * whatever advisories other copies of that package already carry (the 6.6.0 rule; P4, D1).
 * cinny-desktop v2.2.6 (blind set, 2026-12-03): `npm install @actions/github@6.0.0 --save-exact` cleared
 * one advisory and brought in undici 5.29.0 and @fastify/busboy 2.1.1 through @actions/http-client
 * "^2.2.0", two levels below it, with 18 advisory rows.
 */
export async function withIntroducedAdvisories(
  rows: Row[],
  runOrder: readonly PlanStep[],
  liveIntel: Intel,
  deadline: number,
  order?: { runOrder: readonly PlanStep[]; readClean: ReadonlySet<string> },
): Promise<PassResult> {
  const readClean = new Set<string>();
  const steps = majorStepsOf(runOrder);
  if (steps.length === 0) return { changed: false, readClean };
  const sources = liveIntel.getFixPathSources();
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const lookups = sources ? walkLookups(sources, WALK_CONCURRENCY, deadline) : null;
  // The order the steps run in (the whole run_order when the gate reads a few of them), and what it read clean before.
  const context = order?.runOrder ?? runOrder;
  const lockfileOf = (dir: string) => nearestLockfile(liveIntel, root, dir);
  const setters = new Map(steps.map((s) => [s, settersBefore(s, context, lockfileOf)]));
  // A reinstall (`npm install` after an override is written) installs what its rows' own steps in that directory set:
  // the rows run_order is built from, not one already held (its override is no longer written).
  const setBy = (s: PlanStep) =>
    rowsOfStep(rows, s)
      .filter((r) => !r.reasons.some((x) => HELD_UNCLEAN_REASON.test(x)))
      .flatMap((r) => commandsOf(r).filter((c) => c.dir === s.dir).flatMap((c) => versionSets(c.run)));
  // Each lockfile is read once per pass, not once per step (P4, D3: formik's yarn.lock, 0.6 MB, took 6 to 57 ms a read).
  const lockfiles = new Map<string, ReturnType<typeof installedVersions>>();
  const heldIn = (lockfile: string) => (lockfiles.has(lockfile) ? lockfiles.get(lockfile)! : lockfiles.set(lockfile, installedVersions(lockfile)).get(lockfile)!);
  // P5: a refresh after a step that sets what it refreshes is read once that step's read is known (it is read as the
  // order leaves the lockfile only when that step is read clean, in this pass or before it).
  const first = steps.filter((s) => setters.get(s)!.size === 0);
  const later = steps.filter((s) => setters.get(s)!.size > 0);
  let changed = false;
  const settle = (s: PlanStep, read: StepRead, key: string) => {
    const texts = reasonsFor(s, read, root);
    if (texts.length === 0) {
      readClean.add(key);
      return;
    }
    const ofStep = rowsOfStep(rows, s);
    // What a spec brings in goes on the rows whose own command is the step (a row that needs a lower release of the
    // package keeps its own, and run_order built again names that release, which the gate reads); of a merged step
    // or of a reinstall that sets nothing itself (the `npm install` several overrides share), on the rows that set
    // that package. The step's own reasons (its lockfile, lookups off) go on all its rows.
    const own = versionSets(s.run).length > 0 ? ofStep.filter((r) => commandsOf(r).some((c) => c.dir === s.dir && c.run === s.run)) : [];
    for (const { text, pkg } of texts) {
      const ofSpec = pkg === null ? [] : own.length > 0 ? own : ofStep.filter((r) => commandsOf(r).some((c) => c.dir === s.dir && versionSets(c.run).some((v) => v.pkg === pkg)));
      for (const r of ofSpec.length > 0 ? ofSpec : ofStep) {
        if (r.reasons.includes(text)) continue;
        r.reasons.push(text);
        changed = true;
      }
    }
  };
  const firstReads = await Promise.all(first.map((s) => readStep(s, lookups, liveIntel, root, deadline, setBy(s), heldIn)));
  first.forEach((s, i) => settle(s, firstReads[i], stepKey(s)));
  const cleanBefore = (e: PlanStep) => readClean.has(stepKey(e)) || (order?.readClean.has(stepKey(e)) ?? false);
  const laterReads = await Promise.all(
    later.map((s) => {
      const set = setters.get(s)!;
      // Point 4: a setter not read clean leaves run_order when it is built again; until then the refresh is read as before.
      if (![...set.values()].every(cleanBefore)) return readStep(s, lookups, liveIntel, root, deadline, setBy(s), heldIn);
      const at = context.findIndex((x) => stepKey(x) === stepKey(s));
      return readStep(s, lookups, liveIntel, root, deadline, setBy(s), heldIn, { setters: set, before: context.slice(0, at), lockfileOf });
    }),
  );
  later.forEach((s, i) => settle(s, laterReads[i], [...setters.get(s)!.values()].every(cleanBefore) ? readKeyOf(s, context, lockfileOf) : stepKey(s)));
  return { changed, readClean };
}

/** Reads one major step: its lockfile, then from every spec it sets every release that spec can install, each walked. */
async function readStep(
  s: PlanStep,
  lookups: WalkLookups | null,
  liveIntel: Intel,
  root: string,
  deadline: number,
  setByRows: Array<{ pkg: string; spec: string }>,
  heldIn: (lockfile: string) => ReturnType<typeof installedVersions>,
  ordered?: { setters: Map<string, PlanStep>; before: readonly PlanStep[]; lockfileOf: (dir: string) => string | null },
): Promise<StepRead> {
  if (lookups === null) return { kind: "off" };
  // No time left: nothing is opened or asked (a read at the deadline still parsed the lockfile, D3).
  if (Date.now() >= deadline) return { kind: "late" };
  const lockfile = nearestLockfile(liveIntel, root, s.dir) ?? bunBinaryLockfile(root, s.dir);
  if (lockfile === null) return { kind: "none" };
  const held = heldIn(lockfile);
  if (held === null) return { kind: "unreadable", lockfile };
  if (!(held instanceof Map)) return { kind: "unsupported", lockfile, what: held.unsupported };
  const specs = versionSets(s.run);
  // A refresh names no release: it installs, of each package it names, what each range recorded for it admits.
  const refreshed = specs.length === 0 ? refreshedPackages(s.run) : [];
  // A reinstall names nothing: it installs what the step's rows set in that directory (P3: the `npm install`, `pnpm
  // install` or `bun install` after an override was held as naming no release, and its override row with it).
  const reinstalled = specs.length === 0 && refreshed.length === 0 && REINSTALL.test(s.run) ? [...new Map(setByRows.map((v) => [`${v.pkg}@${v.spec}`, v])).values()] : [];
  if (specs.length === 0 && refreshed.length === 0 && reinstalled.length === 0) return { kind: "nospec" };
  const starts = specs.length > 0 ? specs : reinstalled.length > 0 ? reinstalled : refreshed.map((pkg) => ({ pkg, spec: "" }));
  const outcomes = (
    await Promise.all(
      starts.map(async ({ pkg, spec }): Promise<Outcome[]> => {
        const setter = ordered?.setters.get(pkg);
        const at =
          specs.length > 0 || reinstalled.length > 0
            ? await startsOf(lookups, pkg, spec, deadline)
            : setter && ordered
              ? await orderedRefreshStartsOf(lookups, lockfile, root, pkg, setter, ordered.before, ordered.lockfileOf, [...(held.get(pkg) ?? [])], deadline)
              : await refreshStartsOf(lookups, lockfile, pkg, deadline, [...(held.get(pkg) ?? [])]);
        if (!Array.isArray(at)) return [{ pkg, spec, installs: null, of: [], result: at }];
        // Each release the spec can install is walked as a start of its own: the step is clean only if every one is.
        return Promise.all(at.map(async (v) => ({ pkg, spec, installs: v, of: at, result: await withHeldCopies(await introducedAdvisories(lookups, held, pkg, v, deadline), lookups, held) })));
      }),
    )
  ).flat();
  if (outcomes.every((o) => Array.isArray(o.result) && o.result.length === 0)) return { kind: "clean" };
  return { kind: "specs", outcomes };
}

/**
 * For the words only (D1): each release brought in, with the copies of its package the lockfile holds now that a
 * record with one of the same ids affects too (never an alias, another record or another lockfile's copy).
 */
async function withHeldCopies(result: Introduced[] | Unread | "too_large", lookups: WalkLookups, held: Map<string, Set<string>>): Promise<Brought[] | Unread | "too_large"> {
  if (!Array.isArray(result)) return result;
  return Promise.all(
    result.map(async (f): Promise<Brought> => {
      const listed = (await lookups.advisories(f.name)) ?? [];
      const alsoHeld = [...(held.get(f.name) ?? [])]
        .sort((a, b) => compareVersions(a, b, "npm"))
        .flatMap((version) => {
          const ids = f.ids.filter((id) => listed.some((a) => a.id === id && advisoryAffects(a, version, "npm")));
          return ids.length > 0 ? [{ version, ids }] : [];
        });
      return alsoHeld.length > 0 ? { ...f, alsoHeld } : f;
    }),
  );
}

/** Every release `spec` can install now (releaseCandidates), or why it is not known. */
async function startsOf(lookups: WalkLookups, pkg: string, spec: string, deadline: number): Promise<string[] | Unread | { installs: string }> {
  const facts = await byDeadline<Facts | null | typeof LATE>(lookups.facts(pkg), deadline, LATE);
  if (facts === LATE) return { unread: "time" };
  if (!facts) {
    const there = await byDeadline<boolean | null | typeof LATE>(lookups.exists(pkg), deadline, LATE);
    if (there === LATE) return { unread: "time" };
    return there === false ? { absent: { name: pkg, by: "the step" } } : { unread: "read" };
  }
  const picks = releaseCandidates(spec, facts);
  return picks.length > 0 ? picks : { installs: `no release of ${pkg} the registry lists matches "${spec}"` };
}

const PERMANENT = "calling upgrade_planner again does not change that; to take the step, run it yourself and then run vulnerability_scan";

/** The reasons a step not read clean gives its rows; empty when it was read to the end and is clean. Every one keeps "holds are affected was NOT CHECKED (" or "is NOT a clean fix": HELD_UNCLEAN_REASON reads them. */
function reasonsFor(s: PlanStep, read: StepRead, root: string): Array<{ text: string; pkg: string | null }> {
  const at = s.dir === "." ? "" : ` in ${s.dir}`;
  const whole = `NOT CHECKED: what \`${s.run}\`${at} brings in was not read`;
  const lock = (l: string) => path.relative(root, l).replace(/\\/g, "/") || path.basename(l);
  const tail = "The step is left out of run_order";
  const all = (text: string) => [{ text, pkg: null }];
  switch (read.kind) {
    case "clean":
      return [];
    case "late":
      return all(`${whole} (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)`);
    case "off":
      return all(`${whole}: this server's registry and OSV.dev lookups are off, so whether the releases it holds are affected was NOT CHECKED (run it yourself and then run vulnerability_scan). ${tail}`);
    case "none":
      return all(`${whole}: no npm, pnpm, Yarn or Bun lockfile was found in ${s.dir} or above it, so what it brings in could not be compared with what the project holds, and whether the releases it holds are affected was NOT CHECKED (run it yourself and then run vulnerability_scan). ${tail}`);
    case "unreadable":
      return all(`${whole}: ${lock(read.lockfile)} could not be read (it does not parse, or names no package), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again once it reads). ${tail}`);
    case "unsupported":
      return all(`${whole}: this check does not read ${lock(read.lockfile)} (${read.what}), so what it brings in could not be compared with what the project holds, and whether the releases it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`);
    case "nospec":
      return all(`${whole}: the command names no release and no package this check reads (a reinstall), so what it installs is not established here, and whether the releases it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`);
    case "specs":
      return read.outcomes.flatMap((o) => specReason(s, at, o).map((text) => ({ text, pkg: o.pkg })));
  }
}

/** "; GHSA-x also affects the glob 7.1.6 the lockfile holds now": only copies a record with the same id affects (D1). */
function heldCopiesWords(f: Brought): string {
  const copies = f.alsoHeld ?? [];
  const named = copies.slice(0, 2).map((h) => `; ${h.ids.join(", ")} also affect${h.ids.length === 1 ? "s" : ""} the ${f.name} ${h.version} the lockfile holds now`);
  return named.join("") + (copies.length > 2 ? `; and ${copies.length - 2} more copies of ${f.name} it holds` : "");
}

function specReason(s: PlanStep, at: string, o: Outcome): string[] {
  const { result } = o;
  // Where the spec can install more than one release, the words name the one this outcome read (D2).
  const several = o.of.length > 1;
  if (Array.isArray(result)) {
    if (result.length === 0) return [];
    const ids = new Set(result.flatMap((f) => f.ids));
    const shown = result.slice(0, 4).map((f) => `${f.name} ${f.version} (${f.ids.slice(0, 3).join(", ")}${f.ids.length > 3 ? ` and ${f.ids.length - 3} more` : ""}; required by ${f.by.replace(/@([^@]*)$/, " $1")}${heldCopiesWords(f)})`);
    const installs = several ? `can install ${o.pkg} ${o.of.join(" or ")}; if it installs ${o.pkg} ${o.installs}, that` : `installs ${o.pkg} ${o.installs}, which`;
    return [
      `\`${s.run}\`${at} ${installs} brings in releases that advisories affect and that this project does not hold now: ${shown.join(", ")}${result.length > 4 ? ` and ${result.length - 4} more` : ""}, ${ids.size} advisor${ids.size === 1 ? "y" : "ies"} in all, so ${o.pkg} ${o.installs} is NOT a clean fix: confirm a release with dependency_check before pinning it`,
    ];
  }
  const which = several ? `, one of the releases it can install (${o.of.join(", ")}),` : "";
  const below = o.installs === null ? `what \`${s.run}\`${at} brings in was not read` : `what \`${s.run}\`${at} brings in below ${o.pkg} ${o.installs}${which} was not read in full`;
  const head = `NOT CHECKED: ${below}`;
  const tail = "The step is left out of run_order";
  if (result === "too_large")
    return [`${head}: it brings in more than ${MAX_NODES} releases, which is more than this check reads, so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that: the limit is the size of what the step brings in, not the call's time). The step is left out of run_order; to take it, run it yourself and then run vulnerability_scan`];
  if ("installs" in result)
    return [`${head}: which release ${o.spec === "" ? "the refresh" : `"${o.spec}"`} of ${o.pkg} installs was not established (${result.installs}), so whether the releases it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`];
  if ("cannot" in result)
    return [`${head}: ${result.cannot.by.replace(/@([^@]*)$/, " $1")} requires ${result.cannot.name} from "${result.cannot.spec}", which this check does not read (not a registry release, or a range or tag it cannot judge), so whether the releases it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`];
  if ("absent" in result)
    return [`${head}: ${result.absent.by === "the step" ? "the step names" : `${result.absent.by.replace(/@([^@]*)$/, " $1")} requires`} ${result.absent.name}, and the registry has no package ${result.absent.name}, so whether the releases it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`];
  if ("ships" in result) {
    const { name, version, bundled, shrinkwrap } = result.ships;
    const what = [
      ...(bundled.length > 0 ? [`bundles its own copies of ${bundled.slice(0, 4).join(", ")}${bundled.length > 4 ? ` (and ${bundled.length - 4} more)` : ""} in its tarball`] : []),
      ...(shrinkwrap ? ["ships its own lockfile"] : []),
    ].join(" and ");
    const who = name === o.pkg && version === o.installs ? `${name} ${version} itself` : `it brings in ${name} ${version}, which`;
    return [`${head}: ${who} ${what}: this check reads the registry, not tarballs, so whether the copies it holds are affected was NOT CHECKED (${PERMANENT}). ${tail}`];
  }
  return result.unread === "time"
    ? [`${head} (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)`]
    : [`${head} (a release could not be read: a registry or OSV.dev lookup failed or was refused by this server's rate limit), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again in a minute: the lookups made so far are kept)`];
}

/**
 * Rows whose unscoped resolution a major step of run_order in the same lockfile's directory may meet:
 * judged, and made hand edits where it does or could not be read. True when a row changed (run_order
 * is built again).
 */
export async function withIntroducedDependents(rows: Row[], runOrder: readonly PlanStep[], liveIntel: Intel, deadline: number): Promise<boolean> {
  const sources = liveIntel.getFixPathSources();
  if (!sources) return false;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  // A workspace member's step and its resolution are judged against the lockfile above them (nearestLockfile).
  const lockOf = (dir: string) => nearestLockfile(liveIntel, root, dir);
  const steps = majorStepsOf(runOrder);
  if (steps.length === 0) return false;
  const lookups = walkLookups(sources, WALK_CONCURRENCY, deadline);
  // What a step sets: its specs; a reinstall's, what its rows set in that directory (as withIntroducedAdvisories reads it).
  const setsOf = (s: PlanStep) => {
    const own = versionSets(s.run);
    return own.length > 0 || !REINSTALL.test(s.run) ? own : rowsOfStep(rows, s).flatMap((r) => commandsOf(r).filter((c) => c.dir === s.dir).flatMap((c) => versionSets(c.run)));
  };
  const closures = new Map<string, Promise<Awaited<ReturnType<typeof closureOf>>>>();
  // What a step brings in: from every spec it sets, every release that spec can install (unknown when any is not established).
  const closure = (s: PlanStep) => {
    const k = stepKey(s);
    if (!closures.has(k))
      closures.set(
        k,
        (async () => {
          const merged = new Map<string, Array<{ by: string; range: string }>>();
          const specs = setsOf(s);
          if (specs.length === 0) return "unknown" as const;
          for (const { pkg, spec } of specs) {
            const starts = await startsOf(lookups, pkg, spec, deadline);
            if (!Array.isArray(starts)) return "unknown" as const;
            for (const start of starts) {
              const reqs = await closureOf(lookups, pkg, start, deadline);
              if (reqs === "unknown") return reqs;
              for (const [name, list] of reqs) merged.set(name, [...(merged.get(name) ?? []), ...list]);
            }
          }
          return merged;
        })(),
      );
    return closures.get(k)!;
  };
  let changed = false;
  for (const r of rows) {
    if (r.ecosystem !== "npm" || r.action === "override_or_replace" || r.reasons.some((x) => INTRODUCED_REASON.test(x))) continue;
    for (const c of overrideCommandsOf(r)) {
      const m = UNSCOPED.exec(c.command);
      if (!m || m[1].includes(".")) continue;
      const [, name, pin] = m;
      const lockfile = lockOf(c.dir);
      const meets = steps.filter((s) => lockfile !== null && lockOf(s.dir) === lockfile && !setsOf(s).some((v) => v.pkg === name));
      let hit: { s: PlanStep; why: string } | null = null;
      for (const s of meets) {
        const reqs = await closure(s);
        const found = reqs === "unknown" ? "unknown" : ((reqs.get(name) ?? []).find((q) => npmRangeAdmits(q.range, pin) === false) ?? null);
        if (found === null) continue;
        hit = {
          s,
          why:
            found === "unknown"
              ? `whether one of them requires ${name} outside ${pin} was not established (more than ${MAX_NODES} releases, the call's time ran out, or one could not be read)`
              : `${found.by.replace(/@([^@]*)$/, " $1")} requires ${name} "${found.range}", which ${pin} is outside`,
        };
        break;
      }
      if (!hit) continue;
      r.reasons.push(
        `The resolution this row writes also applies to what this plan's step \`${hit.s.run}\`${hit.s.dir === "." ? "" : ` in ${hit.s.dir}`} brings in (a major upgrade), and ${hit.why}: the package manager forces the pinned release on it anyway, so the resolution is not written and this row is a hand edit, not counted as fixed. Refresh ${name} by hand after that upgrade instead, and run vulnerability_scan`,
      );
      dropOverrideCommands(r as Row & { commands?: Array<{ dir: string; run: string }> }, c.dir);
      changed = true;
      break;
    }
  }
  return changed;
}
