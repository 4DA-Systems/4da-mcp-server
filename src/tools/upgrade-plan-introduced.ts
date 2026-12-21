// SPDX-License-Identifier: Apache-2.0
/**
 * An unscoped override or resolution a plan writes for a refresh (`npm pkg set
 * "resolutions.<name>=<pin>"`) applies to every package that requires `<name>` at every later install,
 * also to the packages another step of the same plan brings in. excalidraw v0.14.2 dev-docs (Track C,
 * 2026-12-01, C2): `resolutions.postcss-selector-parser=6.1.6` was right for the lockfile as it was,
 * but the same plan's `yarn upgrade @docusaurus/core@3.0.0` brought in packages that require
 * postcss-selector-parser "^7.0.0", and Yarn forced 6.1.6 on them with only a warning.
 *
 * After run_order is built, for each such entry and each step of run_order in the same lockfile's
 * directory that moves a package across a major, the release that step installs is read with what it
 * depends on (the newest release each range admits, as npm and Yarn pick), breadth first, at most
 * MAX_NODES releases. A release there that requires `<name>` outside `<pin>`, or a walk that could not
 * finish, makes the row a hand edit, not counted as fixed, with the reason. Upgrades inside a major are
 * not read here (vulnerability_scan after the run reads what they brought in).
 */

import * as fs from "node:fs";
import * as path from "node:path";
import type { FixPathSources } from "../live/fix-paths.js";
import { parsePnpmKey, yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { byDeadline } from "../live/held-dependencies.js";
import type { LiveIntelligence } from "../live/index.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { advisoryAffects, isPrereleaseVersion, type AdvisoryRanges } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";

type Intel = Pick<LiveIntelligence, "getFixPathSources" | "lockfileFor" | "getProjectRoot">;

/** Releases read per major step (the step's own release and what it brings in). */
const MAX_NODES = 80;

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

/** How the reason this pass writes starts. */
export const INTRODUCED_REASON = /^The resolution this row writes also applies to what /;

interface Row {
  package: string;
  ecosystem: string;
  action?: string;
  currentVersion: string | null;
  reasons: string[];
  upgradeInstructions?: Array<{ dir: string; instruction: string }>;
  parentUpgrades?: Array<{ levers: Array<{ name: string; version: string }> }>;
}

// Written alone, or chained to its install (a Yarn classic resolution is one step with its `yarn install`).
const UNSCOPED = /^npm pkg set "(?:resolutions|overrides|pnpm\.overrides)\.([^"=]+)=([^"]+)"(?: && (?:npm|pnpm|yarn|bun) install)?$/;

/**
 * A command that sets versions: its head, then one spec or more (several when run_order merged steps), then flags.
 * Every form the planner writes is in a1221-plan-unwalked.test.ts's table, built from the emitters' own output, and
 * its census fails when a new template site appears. The planner writes no Bun command that sets a version (a Bun
 * step is `bun install`, or an override chained to it), so none is read here.
 */
const SET_HEAD = /^(?:npm install|pnpm up|pnpm add(?: -[DO])?|yarn (?:upgrade|up|add)|yarn workspace \S+ add)((?: "?(?:@[^/\s"@]+\/)?[^@\s"-][^@\s"]*@[^"\s]+"?)+)((?: --?\S+)*)$/;
const SPEC = /"?((?:@[^/\s"@]+\/)?[^@\s"]+)@[=^~]?([^"\s]+)"?/g;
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
 * each override or resolution an `npm pkg set` writes (the pin as written). Empty for a command that
 * sets no version (a refresh, a reinstall, a hand step).
 */
export function versionSets(run: string): Array<{ pkg: string; version: string }> {
  const head = SET_HEAD.exec(run);
  if (head) return [...head[1].matchAll(SPEC)].map((m) => ({ pkg: m[1], version: m[2] }));
  return [...run.matchAll(SET_OVERRIDE)].map((m) => ({ pkg: overrideName(m[1], m[2]), version: m[3].replace(/^[=^~]/, "") }));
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

/** The requests a walk makes, each made once per pass and at most WALK_CONCURRENCY in flight; null when not read. */
export interface WalkLookups {
  deps(name: string, version: string): Promise<Record<string, string> | null>;
  facts(name: string): Promise<{ versions: string[] } | null>;
  advisories(name: string): Promise<AdvisoryRanges[] | null>;
}

export function walkLookups(sources: Pick<FixPathSources, "releaseDependencies" | "releaseFacts" | "packageAdvisories">, limit = WALK_CONCURRENCY): WalkLookups {
  let running = 0;
  const waiting: Array<() => void> = [];
  const limited = <T>(task: () => Promise<T | null>): Promise<T | null> =>
    new Promise<T | null>((resolve) => {
      const start = () => {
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
  const facts = new Map<string, Promise<{ versions: string[] } | null>>();
  const advisories = new Map<string, Promise<AdvisoryRanges[] | null>>();
  return {
    deps: (n, v) => memo(deps, `${n}@${v}`, () => sources.releaseDependencies(n, v)),
    facts: (n) => memo(facts, n, () => sources.releaseFacts("npm", n)),
    advisories: (n) => memo(advisories, n, () => sources.packageAdvisories("npm", n)),
  };
}

const lineOf = (v: string) => {
  const m = /^v?(\d+)\.(\d+)/.exec(v);
  return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : v;
};

/** Why a walk stopped before the end: the call's time ran out, or a release (or its advisories) could not be read. */
export type Unread = { unread: "time" | "read" };

/** What a read held to the deadline gives when the deadline came first (never a lookup's own answer). */
const LATE = Symbol("late");

/** Every requirement what `pkg@version` brings in declares (name -> who requires it, with which range), breadth first; Unread when not read in full. */
async function closureOf(lookups: WalkLookups, pkg: string, version: string, deadline: number): Promise<Map<string, Array<{ by: string; range: string }>> | "unknown"> {
  const reqs = new Map<string, Array<{ by: string; range: string }>>();
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  while (queue.length > 0) {
    if (seen.size >= MAX_NODES || Date.now() >= deadline) return "unknown";
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    if (seen.has(key)) continue;
    seen.add(key);
    // Each read is held to the deadline: one slow registry answer never keeps the call past it.
    const deps = await byDeadline(lookups.deps(n, v), deadline, null);
    if (deps === null) return "unknown";
    // What this release requires is asked for at once (bounded); the answers are read in order below.
    for (const d of Object.keys(deps)) void lookups.facts(d);
    for (const [d, range] of Object.entries(deps)) {
      reqs.set(d, [...(reqs.get(d) ?? []), { by: key, range }]);
      const facts = await byDeadline(lookups.facts(d), deadline, null);
      if (!facts) return "unknown";
      // A range that names no registry release (a git or file spec): nothing below it is read.
      const pick = facts.versions.filter((x) => !isPrereleaseVersion(x, "npm") && npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (pick) {
        void lookups.deps(d, pick);
        queue.push([d, pick]);
      }
    }
  }
  return reqs;
}

/** Every `name -> versions` an npm-family lockfile holds, read from its text; null when it cannot be read. */
function installedVersions(lockfile: string): Map<string, Set<string>> | null {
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
  const base = path.basename(lockfile);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
    try {
      const lock = JSON.parse(text) as { packages?: Record<string, { version?: string; link?: boolean }> };
      for (const [k, e] of Object.entries(lock.packages ?? {})) {
        const at = k.lastIndexOf("node_modules/");
        if (at >= 0 && !e.link) add(k.slice(at + "node_modules/".length), e.version ?? null);
      }
    } catch {
      return null;
    }
    return out;
  }
  if (base === "pnpm-lock.yaml") {
    for (const m of text.matchAll(/^ {2}(\S[^\n]*?):\s*$/gm)) {
      const p = parsePnpmKey(m[1]);
      if (p) add(p[0], p[1]);
    }
    return out;
  }
  if (base === "yarn.lock") {
    for (const block of text.split(/\r?\n(?=\S)/)) {
      const first = block.split(/\r?\n/, 1)[0] ?? "";
      if (first.startsWith("#") || first.startsWith("__metadata") || !first.trimEnd().endsWith(":")) continue;
      const spec = yarnHeaderSpecs(first)[0] ?? "";
      const at = spec.indexOf("@", spec.startsWith("@") ? 1 : 0);
      if (at > 0) add(spec.slice(0, at), yarnBlockVersion(block));
    }
    return out;
  }
  return null;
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
 * that satisfies it) and not read further; any other resolves to the newest release it admits. Unread
 * when not read in full (the deadline, or a release or its advisories could not be read), "too_large"
 * past MAX_NODES releases.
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
  const wantedOf = (deps: Record<string, string>) => Object.entries(deps).filter(([d, range]) => ![...(held.get(d) ?? [])].some((x) => npmRangeAdmits(range, x) === true));
  // A release the walk will read is asked for as soon as it is known, and what it requires as soon as its
  // requirements arrive: the walk then waits on the slowest answer of a level, not on each answer in turn.
  const ahead = (n: string, v: string) => {
    void lookups.deps(n, v).then((deps) => {
      for (const [d] of deps ? wantedOf(deps) : []) {
        void lookups.facts(d);
        void lookups.advisories(d);
      }
    });
  };
  ahead(pkg, version);
  while (queue.length > 0) {
    // The size limit is not the clock: a later call reads the same releases and stops at the same place.
    if (seen.size >= maxNodes) return "too_large";
    if (Date.now() >= deadline) return { unread: "time" };
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const deps = await byDeadline<Record<string, string> | null | typeof LATE>(lookups.deps(n, v), deadline, LATE);
    if (deps === LATE || deps === null) return lost(deps === LATE);
    const wanted = wantedOf(deps);
    for (const [d, range] of wanted) {
      const [facts, listed] = await Promise.all([
        byDeadline<Awaited<ReturnType<WalkLookups["facts"]>> | typeof LATE>(lookups.facts(d), deadline, LATE),
        byDeadline<AdvisoryRanges[] | null | typeof LATE>(lookups.advisories(d), deadline, LATE),
      ]);
      if (facts === LATE || listed === LATE || !facts || !listed) return lost(facts === LATE || listed === LATE);
      const pick = facts.versions.filter((x) => !isPrereleaseVersion(x, "npm") && npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (!pick) continue;
      const ids = [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, pick, "npm")).map((a) => a.id))].sort();
      if (ids.length > 0 && !found.some((f) => f.name === d && f.version === pick)) found.push({ name: d, version: pick, ids, by: key });
      ahead(d, pick);
      queue.push([d, pick]);
    }
  }
  return found;
}

/** How the reason withIntroducedAdvisories writes starts. */
export const BRINGS_AFFECTED_REASON = /^`[^`]+`(?: in \S+)? installs \S+ \S+, which brings in /;

/**
 * A major step of run_order that brings in releases advisories affect, which the project does not have
 * now, is not offered as a clean fix. cinny-desktop v2.2.6 (blind set, 2026-12-03): `npm install
 * @actions/github@6.0.0 --save-exact` cleared one advisory and brought in undici 5.29.0 and
 * @fastify/busboy 2.1.1 through @actions/http-client "^2.2.0", two levels below it, with 18 advisory rows.
 * The parent check reads one level (what a release pins and the newest of each range); this reads what
 * the step installs, breadth first, bounded. Every row whose commands run that step is held (its target
 * is NOT a clean fix) and says what it brings in; a walk that could not finish is said on the rows and
 * the step stays. True when a row changed (run_order is built again).
 */
export async function withIntroducedAdvisories(rows: Row[], runOrder: Array<{ dir: string; run: string }>, liveIntel: Intel, deadline: number): Promise<boolean> {
  const sources = liveIntel.getFixPathSources();
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const majors = majorSteps(rows, runOrder, (dir) => nearestLockfile(liveIntel, root, dir));
  if (majors.length === 0) return false;
  // Every major step is read, side by side under one bound (WALK_CONCURRENCY): no step is passed over
  // with nothing said (P1, 2026-12-21: a call with no time left, a workspace member's step, a lockfile
  // that did not read, each left the step in run_order unread).
  const lookups = sources ? walkLookups(sources) : null;
  const results = await Promise.all(
    majors.map(async (s): Promise<Introduced[] | Unread | "too_large" | { lockfile: "none" | "unreadable" } | "off"> => {
      if (lookups === null) return "off";
      if (s.lockfile === null) return { lockfile: "none" };
      const held = installedVersions(s.lockfile);
      if (held === null) return { lockfile: "unreadable" };
      return introducedAdvisories(lookups, held, s.pkg, s.version, deadline);
    }),
  );
  let changed = false;
  majors.forEach((s, i) => {
    const found = results[i];
    // The rows that run this step: those whose commands are it, or set the same package in the same directory (a merged step).
    const served = rows.filter(
      (r) => r.ecosystem === "npm" && (r as Row & { commands?: Array<{ dir: string; run: string }> }).commands?.some((c) => c.dir === s.dir && (c.run === s.run || versionSets(c.run).some((v) => v.pkg === s.pkg && v.version === s.version))),
    );
    const at = s.dir === "." ? "" : ` in ${s.dir}`;
    const add = (text: string) => {
      for (const r of served) {
        if (r.reasons.includes(text)) continue;
        r.reasons.push(text);
        changed = true;
      }
    };
    if (Array.isArray(found)) {
      if (found.length === 0) return;
      const ids = new Set(found.flatMap((f) => f.ids));
      const shown = found.slice(0, 4).map((f) => `${f.name} ${f.version} (${f.ids.slice(0, 3).join(", ")}${f.ids.length > 3 ? ` and ${f.ids.length - 3} more` : ""}; required by ${f.by.replace(/@([^@]*)$/, " $1")})`);
      add(`\`${s.run}\`${at} installs ${s.pkg} ${s.version}, which brings in releases that advisories affect and that this project does not hold now: ${shown.join(", ")}${found.length > 4 ? ` and ${found.length - 4} more` : ""}, ${ids.size} advisor${ids.size === 1 ? "y" : "ies"} in all, so ${s.pkg} ${s.version} is NOT a clean fix: confirm a release with dependency_check before pinning it`);
      return;
    }
    // Not read is never clean: the step is held. Every wording keeps "holds are affected was NOT CHECKED (":
    // HELD_UNCLEAN_REASON reads it to hold the step. cinny-desktop under load (2026-12-04 re-run): the walk ran
    // out of time, the step stayed, and the 18 advisory rows it brings in came in.
    const head = `NOT CHECKED: what \`${s.run}\`${at} brings in below ${s.pkg} ${s.version} was not read in full`;
    const lock = (l: string | null) => (l ? path.relative(root, l).replace(/\\/g, "/") || path.basename(l) : "");
    add(
      found === "off"
        ? `${head}: this server's registry and OSV.dev lookups are off, so whether the releases it holds are affected was NOT CHECKED (run it yourself and then run vulnerability_scan). The step is left out of run_order`
        : found === "too_large"
        ? `${head}: it brings in more than ${MAX_NODES} releases, which is more than this check reads, so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that: the limit is the size of what the step brings in, not the call's time). The step is left out of run_order; to take it, run it yourself and then run vulnerability_scan`
        : "lockfile" in found
          ? found.lockfile === "none"
            ? `${head}: no npm, pnpm, Yarn or Bun lockfile was found in ${s.dir} or above it, so what it brings in could not be compared with what the project holds, and whether the releases it holds are affected was NOT CHECKED (run it yourself and then run vulnerability_scan). The step is left out of run_order`
            : `${head}: ${lock(s.lockfile)} could not be read, so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again once it reads). The step is left out of run_order`
          : found.unread === "time"
            ? `${head} (the call's time ran out before it was), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)`
            : `${head} (a release could not be read: a registry or OSV.dev lookup failed or was refused by this server's rate limit), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again in a minute: the lookups made so far are kept)`,
    );
  });
  return changed;
}

/** The version-setting steps of run_order that move an npm package across a major, one per package each sets, with their lockfile. */
export function majorSteps(rows: Row[], runOrder: Array<{ dir: string; run: string }>, lockOf: (dir: string) => string | null): Array<{ dir: string; run: string; lockfile: string | null; pkg: string; version: string }> {
  const installed = new Map<string, string[]>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    if (r.currentVersion) installed.set(r.package, [...(installed.get(r.package) ?? []), r.currentVersion]);
    for (const u of r.parentUpgrades ?? []) for (const l of u.levers) installed.set(l.name, [...(installed.get(l.name) ?? []), l.version]);
  }
  const held = new Map<string, Map<string, Set<string>> | null>();
  const heldIn = (lockfile: string | null) => {
    if (lockfile === null) return null;
    if (!held.has(lockfile)) held.set(lockfile, installedVersions(lockfile));
    return held.get(lockfile)!;
  };
  return runOrder.flatMap((s) =>
    versionSets(s.run).flatMap(({ pkg, version }) => {
      const lockfile = lockOf(s.dir);
      // What no row names (a peer a step declares, a parent a lever moves) is read from the lockfile it moves.
      const from = installed.get(pkg) ?? [...(heldIn(lockfile)?.get(pkg) ?? [])];
      return from.length > 0 && from.every((v) => lineOf(v) !== lineOf(version)) ? [{ dir: s.dir, run: s.run, lockfile, pkg, version }] : [];
    }),
  );
}

/**
 * Rows whose unscoped resolution a major step of run_order in the same lockfile's directory may meet:
 * judged, and made hand edits where it does or could not be read. True when a row changed (run_order
 * is built again).
 */
export async function withIntroducedDependents(rows: Row[], runOrder: Array<{ dir: string; run: string }>, liveIntel: Intel, deadline: number): Promise<boolean> {
  const sources = liveIntel.getFixPathSources();
  if (!sources) return false;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  // A workspace member's step and its resolution are judged against the lockfile above them (nearestLockfile).
  const lockOf = (dir: string) => nearestLockfile(liveIntel, root, dir);
  const majors = majorSteps(rows, runOrder, lockOf);
  if (majors.length === 0) return false;
  const lookups = walkLookups(sources);
  const closures = new Map<string, Promise<Awaited<ReturnType<typeof closureOf>>>>();
  const closure = (pkg: string, version: string) => {
    const k = `${pkg}@${version}`;
    if (!closures.has(k)) closures.set(k, closureOf(lookups, pkg, version, deadline));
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
      const meets = majors.filter((s) => s.lockfile !== null && s.lockfile === lockfile && s.pkg !== name);
      let hit: { s: (typeof majors)[number]; why: string } | null = null;
      for (const s of meets) {
        const reqs = await closure(s.pkg, s.version);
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
