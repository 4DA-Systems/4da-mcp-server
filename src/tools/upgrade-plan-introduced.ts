// SPDX-License-Identifier: Apache-2.0
/**
 * What a step of run_order that crosses a major brings in (P1 and P2, 2026-12-21).
 *
 * The steps read are exactly the npm-family steps of run_order the sequence marks `crosses_major`
 * (majorStepsOf: one definition, the sequence's own; a second rule here passed over axios-ntlm's
 * step in uptime-kuma, whose lever stays in its major while it moves axios across one, and the step
 * that moves the old copy of a package two copies of which are on different lines). From every spec
 * the step's command sets, the release that spec installs (releaseSpecInstalls, the resolution the
 * plan's "installs X, not Y" words use) is read with what it brings in, breadth first, at most
 * MAX_NODES releases. A step read to the end and found clean is in the pass's `readClean`; any other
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
import { readBunLock } from "../live/bun-lockfile.js";
import type { FixPathSources, PackageReleaseFacts } from "../live/fix-paths.js";
import { nonRegistrySource, parsePnpmKey, yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { byDeadline } from "../live/held-dependencies.js";
import type { LiveIntelligence } from "../live/index.js";
import { readPackageLock } from "../live/lockfile-parsers.js";
import { InstanceSet } from "../live/lockfile-types.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { advisoryAffects, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { releaseSpecInstalls } from "./upgrade-planner-installs.js";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";

type Intel = Pick<LiveIntelligence, "getFixPathSources" | "lockfileFor" | "getProjectRoot">;

/** Releases read per spec of a major step (the release it installs and what that brings in). */
export const MAX_NODES = 80;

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

/** The npm-family tool whose resolver installs a step's specs (Bun's override steps: resolved as pnpm's are). */
function toolOf(run: string): "npm" | "pnpm" | "yarn" {
  const chained = / && (npm|pnpm|yarn|bun) install$/.exec(run)?.[1];
  const tool = chained ?? run.split(" ")[0];
  return tool === "yarn" ? "yarn" : tool === "pnpm" || tool === "bun" ? "pnpm" : "npm";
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
}

/**
 * The pass's lookups: each made once, at most `limit` in flight, none started at or after `deadline` (R6:
 * one not started is never answered, and the walk, which reads every answer held to the same deadline,
 * says the time ran out). One in flight at the deadline runs to its end, and its answer is kept in the
 * cache for the next call: the walk no longer waits on it.
 */
export function walkLookups(
  sources: Pick<FixPathSources, "releaseDependencies" | "releaseFacts" | "packageAdvisories"> & Partial<Pick<FixPathSources, "versionExists">>,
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
  return {
    deps: (n, v) => memo(deps, `${n}@${v}`, () => sources.releaseDependencies(n, v)),
    facts: (n) => memo(facts, n, () => sources.releaseFacts("npm", n)),
    advisories: (n) => memo(advisories, n, () => sources.packageAdvisories("npm", n)),
    exists: (n) => memo(exists, n, async () => (sources.versionExists ? sources.versionExists("npm", n, "latest") : null)),
  };
}

/** Why a walk stopped before the end. */
export type Unread =
  /** The call's time ran out, or a lookup failed or a rate limit refused it. */
  | { unread: "time" | "read" }
  /** A requirement this check cannot follow (R4): a source that is not a registry release, a dist-tag, a range it cannot judge. */
  | { cannot: { name: string; spec: string; by: string } }
  /** A requirement whose name the registry does not have (R4). */
  | { absent: { name: string; by: string } };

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
 * The release a registry range installs, newest first and never a prerelease; "latest" is the
 * document's latest. `unreadable` when the range cannot be judged against one of the releases (a
 * dist-tag other than latest, a form range-satisfies does not read). Undefined for a readable range no
 * published release meets (the install would fail: nothing comes in).
 */
function releaseFor(range: string, facts: Facts): string | "unreadable" | undefined {
  if (range.trim() === "latest") return facts.latest && facts.versions.includes(facts.latest) ? facts.latest : "unreadable";
  const judged = facts.versions.filter((x) => npmRangeAdmits("*", x) !== null).map((x) => [x, npmRangeAdmits(range, x)] as const);
  if (judged.some(([, a]) => a === null)) return "unreadable";
  return judged
    .filter(([x, a]) => a === true && !isPrereleaseVersion(x, "npm"))
    .map(([x]) => x)
    .sort((a, b) => compareVersions(b, a, "npm"))[0];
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
      const pick = releaseFor(q.range, facts);
      if (pick === "unreadable") return "unknown";
      if (pick) {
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

/** The packages a refresh step names: `npm update a b`, `pnpm update -r a --depth Infinity`, `yarn up -R a`, `yarn upgrade a`. */
function refreshedPackages(run: string): string[] {
  const m = /^(?:npm update|pnpm update|yarn up|yarn upgrade)((?: \S+)+)$/.exec(run);
  if (!m) return [];
  const words = m[1].trim().split(" ");
  return words.filter((w, i) => !w.startsWith("-") && !/^(?:Infinity|\d+)$/.test(w) && words[i - 1] !== "--depth");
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
async function refreshStartOf(lookups: WalkLookups, lockfile: string, pkg: string, deadline: number): Promise<string | Unread | { installs: string }> {
  const ranges = rangesFor(lockfile, pkg);
  if (ranges === null || ranges.length === 0) return { installs: `${path.basename(lockfile)} records no range of ${pkg} this check reads` };
  const facts = await byDeadline<Facts | null | typeof LATE>(lookups.facts(pkg), deadline, LATE);
  if (facts === LATE) return { unread: "time" };
  if (!facts) return { unread: "read" };
  const admitted = facts.versions.filter((v) => !isPrereleaseVersion(v, "npm") && ranges.every((r) => npmRangeAdmits(r, v) === true));
  if (admitted.length === 0) return { installs: `no one release of ${pkg} meets every range the lockfile records for it (${[...new Set(ranges)].join(", ")})` };
  return facts.latest && admitted.includes(facts.latest) ? facts.latest : admitted.sort((a, b) => compareVersions(b, a, "npm"))[0];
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
 * that satisfies it) and not read further; any other resolves to the newest release it admits (an `npm:`
 * alias to its target). Unread when not read in full: the deadline, a lookup that failed, a requirement
 * this check cannot follow, a name the registry does not have. "too_large" when one release more than
 * `maxNodes` would have to be read (a release required twice is read once, and counted once).
 *
 * The requests are made ahead of the walk (WALK_CONCURRENCY at most in flight, each once: `lookups`),
 * and the walk reads their answers in the order the one-at-a-time walk asked for them: the same
 * `found`, in the same order, the same `by`, and "too_large" at the same size, whichever answer
 * arrives first (a1221-plan-unwalked.test.ts, the property against the one-at-a-time walk).
 */
export async function introducedAdvisories(lookups: WalkLookups, held: Map<string, Set<string>>, pkg: string, version: string, deadline: number, maxNodes = MAX_NODES): Promise<Introduced[] | Unread | "too_large"> {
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
      const pick = releaseFor(q.range, facts);
      if (pick === "unreadable") return { cannot: { name: q.as, spec: deps[q.as], by: key } };
      if (!pick) continue;
      const ids = [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, pick, "npm")).map((a) => a.id))].sort();
      if (ids.length > 0 && !found.some((f) => f.name === q.name && f.version === pick)) found.push({ name: q.name, version: pick, ids, by: key });
      ahead(q.name, pick);
      queue.push([q.name, pick]);
    }
  }
  return found;
}

/** How the reason a step that brings in affected releases gets starts. */
export const BRINGS_AFFECTED_REASON = /^`[^`]+`(?: in \S+)? installs \S+ \S+, which brings in /;

/** What reading one major step came to. */
type StepRead =
  | { kind: "clean" }
  | { kind: "off" }
  | { kind: "none" }
  | { kind: "unreadable"; lockfile: string }
  | { kind: "unsupported"; lockfile: string; what: string }
  | { kind: "nospec" }
  | { kind: "specs"; outcomes: Array<{ pkg: string; spec: string; installs: string | null; result: Introduced[] | Unread | "too_large" | { installs: string } }> };

/** What the pass gives back: whether a row changed, and the steps it read to the end and found clean (stepKey). */
export interface PassResult {
  changed: boolean;
  readClean: Set<string>;
}

/**
 * Reads the major steps of `runOrder` (majorStepsOf), side by side under one bound (WALK_CONCURRENCY),
 * and holds every one not read to the end and found clean: its rows (rowsOfStep) say why, NOT CHECKED
 * or NOT a clean fix (HELD_UNCLEAN_REASON reads both), so run_order built again leaves the step out.
 * cinny-desktop v2.2.6 (blind set, 2026-12-03): `npm install @actions/github@6.0.0 --save-exact` cleared
 * one advisory and brought in undici 5.29.0 and @fastify/busboy 2.1.1 through @actions/http-client
 * "^2.2.0", two levels below it, with 18 advisory rows.
 */
export async function withIntroducedAdvisories(rows: Row[], runOrder: readonly PlanStep[], liveIntel: Intel, deadline: number): Promise<PassResult> {
  const readClean = new Set<string>();
  const steps = majorStepsOf(runOrder);
  if (steps.length === 0) return { changed: false, readClean };
  const sources = liveIntel.getFixPathSources();
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const lookups = sources ? walkLookups(sources, WALK_CONCURRENCY, deadline) : null;
  const reads = await Promise.all(steps.map((s) => readStep(s, lookups, liveIntel, root, deadline)));
  let changed = false;
  steps.forEach((s, i) => {
    const texts = reasonsFor(s, reads[i], root);
    if (texts.length === 0) {
      readClean.add(stepKey(s));
      return;
    }
    const ofStep = rowsOfStep(rows, s);
    // What a spec brings in holds the rows whose own command is the step (a row that needs a lower release of the
    // package keeps its own, and run_order built again names that release, which the gate reads); of a merged
    // step, the rows that set that package. The step's own reasons (its lockfile, lookups off) hold all its rows.
    const exact = ofStep.filter((r) => commandsOf(r).some((c) => c.dir === s.dir && c.run === s.run));
    for (const { text, pkg } of texts) {
      const ofSpec = pkg === null ? [] : exact.length > 0 ? exact : ofStep.filter((r) => commandsOf(r).some((c) => c.dir === s.dir && versionSets(c.run).some((v) => v.pkg === pkg)));
      for (const r of ofSpec.length > 0 ? ofSpec : ofStep) {
        if (r.reasons.includes(text)) continue;
        r.reasons.push(text);
        changed = true;
      }
    }
  });
  return { changed, readClean };
}

/** Reads one major step: its lockfile, then from every spec it sets the release that spec installs, walked. */
async function readStep(s: PlanStep, lookups: WalkLookups | null, liveIntel: Intel, root: string, deadline: number): Promise<StepRead> {
  if (lookups === null) return { kind: "off" };
  const lockfile = nearestLockfile(liveIntel, root, s.dir) ?? bunBinaryLockfile(root, s.dir);
  if (lockfile === null) return { kind: "none" };
  const held = installedVersions(lockfile);
  if (held === null) return { kind: "unreadable", lockfile };
  if (!(held instanceof Map)) return { kind: "unsupported", lockfile, what: held.unsupported };
  const specs = versionSets(s.run);
  // A refresh names no release: it installs, of each package it names, what every range the lockfile records for it admits.
  const refreshed = specs.length === 0 ? refreshedPackages(s.run) : [];
  if (specs.length === 0 && refreshed.length === 0) return { kind: "nospec" };
  const tool = toolOf(s.run);
  const starts = specs.length > 0 ? specs : refreshed.map((pkg) => ({ pkg, spec: "" }));
  const outcomes = await Promise.all(
    starts.map(async ({ pkg, spec }) => {
      const start = specs.length > 0 ? await startOf(lookups, tool, pkg, spec, deadline) : await refreshStartOf(lookups, lockfile, pkg, deadline);
      if (typeof start !== "string") return { pkg, spec, installs: null, result: start };
      return { pkg, spec, installs: start, result: await introducedAdvisories(lookups, held, pkg, start, deadline) };
    }),
  );
  return outcomes.every((o) => Array.isArray(o.result) && o.result.length === 0) ? { kind: "clean" } : { kind: "specs", outcomes };
}

/** The release `spec` installs now (R3: releaseSpecInstalls, the plan's own resolution), or why it is not known. */
async function startOf(lookups: WalkLookups, tool: "npm" | "pnpm" | "yarn", pkg: string, spec: string, deadline: number): Promise<string | Unread | { installs: string }> {
  const facts = await byDeadline<Facts | null | typeof LATE>(lookups.facts(pkg), deadline, LATE);
  if (facts === LATE) return { unread: "time" };
  if (!facts) {
    const there = await byDeadline<boolean | null | typeof LATE>(lookups.exists(pkg), deadline, LATE);
    if (there === LATE) return { unread: "time" };
    return there === false ? { absent: { name: pkg, by: "the step" } } : { unread: "read" };
  }
  const pick = releaseSpecInstalls(tool, pkg, spec, facts);
  return "unknown" in pick ? { installs: pick.unknown } : pick.version;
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

function specReason(s: PlanStep, at: string, o: Extract<StepRead, { kind: "specs" }>["outcomes"][number]): string[] {
  const { result } = o;
  if (Array.isArray(result)) {
    if (result.length === 0) return [];
    const ids = new Set(result.flatMap((f) => f.ids));
    const shown = result.slice(0, 4).map((f) => `${f.name} ${f.version} (${f.ids.slice(0, 3).join(", ")}${f.ids.length > 3 ? ` and ${f.ids.length - 3} more` : ""}; required by ${f.by.replace(/@([^@]*)$/, " $1")})`);
    return [
      `\`${s.run}\`${at} installs ${o.pkg} ${o.installs}, which brings in releases that advisories affect and that this project does not hold now: ${shown.join(", ")}${result.length > 4 ? ` and ${result.length - 4} more` : ""}, ${ids.size} advisor${ids.size === 1 ? "y" : "ies"} in all, so ${o.pkg} ${o.installs} is NOT a clean fix: confirm a release with dependency_check before pinning it`,
    ];
  }
  const below = o.installs === null ? `what \`${s.run}\`${at} brings in was not read` : `what \`${s.run}\`${at} brings in below ${o.pkg} ${o.installs} was not read in full`;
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
  const closures = new Map<string, Promise<Awaited<ReturnType<typeof closureOf>>>>();
  // What a step brings in: from every spec it sets, the release that spec installs (unknown when any is not established).
  const closure = (s: PlanStep) => {
    const k = stepKey(s);
    if (!closures.has(k))
      closures.set(
        k,
        (async () => {
          const merged = new Map<string, Array<{ by: string; range: string }>>();
          const specs = versionSets(s.run);
          if (specs.length === 0) return "unknown" as const;
          for (const { pkg, spec } of specs) {
            const start = await startOf(lookups, toolOf(s.run), pkg, spec, deadline);
            if (typeof start !== "string") return "unknown" as const;
            const reqs = await closureOf(lookups, pkg, start, deadline);
            if (reqs === "unknown") return reqs;
            for (const [name, list] of reqs) merged.set(name, [...(merged.get(name) ?? []), ...list]);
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
      const meets = steps.filter((s) => lockfile !== null && lockOf(s.dir) === lockfile && !versionSets(s.run).some((v) => v.pkg === name));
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
