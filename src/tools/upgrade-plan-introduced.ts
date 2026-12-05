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
import { advisoryAffects, isPrereleaseVersion } from "../live/osv-ranges.js";
import { compareVersions } from "../live/version-compare.js";
import { dropOverrideCommands, overrideCommandsOf } from "./upgrade-plan-overrides.js";

type Intel = Pick<LiveIntelligence, "getFixPathSources" | "lockfileFor" | "getProjectRoot">;

/** Releases read per major step (the step's own release and what it brings in). */
const MAX_NODES = 80;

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
const SET = /^(?:npm install|pnpm up|pnpm add(?: -[DO])?|yarn (?:upgrade|up|add)|yarn workspace \S+ add) "?((?:@[^/\s"@]+\/)?[^@\s"]+)@[=^~]?([^"\s]+)"?/;

const lineOf = (v: string) => {
  const m = /^v?(\d+)\.(\d+)/.exec(v);
  return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : v;
};

/** Every requirement what `pkg@version` brings in declares (name -> who requires it, with which range), breadth first; "unknown" when not read in full. */
async function closureOf(sources: FixPathSources, pkg: string, version: string, deadline: number): Promise<Map<string, Array<{ by: string; range: string }>> | "unknown"> {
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
    const deps = await byDeadline(sources.releaseDependencies(n, v).catch(() => null), deadline, null);
    if (deps === null) return "unknown";
    for (const [d, range] of Object.entries(deps)) {
      reqs.set(d, [...(reqs.get(d) ?? []), { by: key, range }]);
      const facts = await byDeadline(sources.releaseFacts("npm", d).catch(() => null), deadline, null);
      if (!facts) return "unknown";
      // A range that names no registry release (a git or file spec): nothing below it is read.
      const pick = facts.versions.filter((x) => !isPrereleaseVersion(x, "npm") && npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (pick) queue.push([d, pick]);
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
interface Introduced {
  name: string;
  version: string;
  ids: string[];
  by: string;
}

/**
 * What installing `pkg@version` brings in that the lockfile does not hold and an advisory affects, breadth
 * first: a requirement an installed copy already satisfies is kept (npm, pnpm and Yarn keep a locked copy
 * that satisfies it) and not read further; any other resolves to the newest release it admits. "unknown"
 * when not read in full (more than MAX_NODES releases, a release or its advisories could not be read).
 */
async function introducedAdvisories(sources: FixPathSources, held: Map<string, Set<string>>, pkg: string, version: string, deadline: number): Promise<Introduced[] | "unknown" | "too_large"> {
  const found: Introduced[] = [];
  const seen = new Set<string>();
  const queue: Array<[string, string]> = [[pkg, version]];
  while (queue.length > 0) {
    // The size limit is not the clock: a later call reads the same releases and stops at the same place.
    if (seen.size >= MAX_NODES) return "too_large";
    if (Date.now() >= deadline) return "unknown";
    const [n, v] = queue.shift()!;
    const key = `${n}@${v}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const deps = await byDeadline(sources.releaseDependencies(n, v).catch(() => null), deadline, null);
    if (deps === null) return "unknown";
    for (const [d, range] of Object.entries(deps)) {
      if ([...(held.get(d) ?? [])].some((x) => npmRangeAdmits(range, x) === true)) continue;
      const [facts, listed] = await Promise.all([
        byDeadline(sources.releaseFacts("npm", d).catch(() => null), deadline, null),
        byDeadline(sources.packageAdvisories("npm", d).catch(() => null), deadline, null),
      ]);
      if (!facts || !listed) return "unknown";
      const pick = facts.versions.filter((x) => !isPrereleaseVersion(x, "npm") && npmRangeAdmits(range, x) === true).sort((a, b) => compareVersions(b, a, "npm"))[0];
      if (!pick) continue;
      const ids = [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, pick, "npm")).map((a) => a.id))].sort();
      if (ids.length > 0 && !found.some((f) => f.name === d && f.version === pick)) found.push({ name: d, version: pick, ids, by: key });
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
  if (!sources) return false;
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const majors = majorSteps(rows, runOrder, (dir) => liveIntel.lockfileFor(path.resolve(root, dir), "npm"));
  let changed = false;
  for (const s of majors) {
    if (s.lockfile === null || Date.now() >= deadline) continue;
    const held = installedVersions(s.lockfile);
    if (held === null) continue;
    const found = await introducedAdvisories(sources, held, s.pkg, s.version, deadline);
    const served = rows.filter((r) => r.ecosystem === "npm" && (r as Row & { commands?: Array<{ dir: string; run: string }> }).commands?.some((c) => c.dir === s.dir && c.run === s.run));
    if (served.length === 0) continue;
    const at = s.dir === "." ? "" : ` in ${s.dir}`;
    if (found === "unknown" || found === "too_large") {
      // Not read is never clean: the step is held, and the next call (its lookups cached) reads further.
      // Both wordings keep "holds are affected was NOT CHECKED (": HELD_UNCLEAN_REASON reads it to hold the step.
      // cinny-desktop under load (2026-12-04 re-run): the walk ran out of time, the step stayed, and the
      // 18 advisory rows it brings in came in.
      const head = `NOT CHECKED: what \`${s.run}\`${at} brings in below ${s.pkg} ${s.version} was not read in full`;
      const text =
        found === "too_large"
          ? `${head}: it brings in more than ${MAX_NODES} releases, which is more than this check reads, so whether the releases it holds are affected was NOT CHECKED (calling upgrade_planner again does not change that: the limit is the size of what the step brings in, not the call's time). The step is left out of run_order; to take it, run it yourself and then run vulnerability_scan`
          : `${head} (the call's time ran out, or a release could not be read), so whether the releases it holds are affected was NOT CHECKED (call upgrade_planner again: the lookups made so far are kept)`;
      for (const r of served) {
        if (r.reasons.includes(text)) continue;
        r.reasons.push(text);
        changed = true;
      }
      continue;
    }
    if (found.length === 0) continue;
    const ids = new Set(found.flatMap((f) => f.ids));
    const shown = found.slice(0, 4).map((f) => `${f.name} ${f.version} (${f.ids.slice(0, 3).join(", ")}${f.ids.length > 3 ? ` and ${f.ids.length - 3} more` : ""}; required by ${f.by.replace(/@([^@]*)$/, " $1")})`);
    const text = `\`${s.run}\`${at} installs ${s.pkg} ${s.version}, which brings in releases that advisories affect and that this project does not hold now: ${shown.join(", ")}${found.length > 4 ? ` and ${found.length - 4} more` : ""}, ${ids.size} advisor${ids.size === 1 ? "y" : "ies"} in all, so ${s.pkg} ${s.version} is NOT a clean fix: confirm a release with dependency_check before pinning it`;
    for (const r of served) {
      if (r.reasons.includes(text)) continue;
      r.reasons.push(text);
      changed = true;
    }
  }
  return changed;
}

/** The version-setting steps of run_order that move an npm package across a major, with their lockfile. */
function majorSteps(rows: Row[], runOrder: Array<{ dir: string; run: string }>, lockOf: (dir: string) => string | null): Array<{ dir: string; run: string; lockfile: string | null; pkg: string; version: string }> {
  const installed = new Map<string, string[]>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    if (r.currentVersion) installed.set(r.package, [...(installed.get(r.package) ?? []), r.currentVersion]);
    for (const u of r.parentUpgrades ?? []) for (const l of u.levers) installed.set(l.name, [...(installed.get(l.name) ?? []), l.version]);
  }
  return runOrder.flatMap((s) => {
    const m = SET.exec(s.run);
    if (!m) return [];
    const from = installed.get(m[1]) ?? [];
    return from.length > 0 && from.every((v) => lineOf(v) !== lineOf(m[2])) ? [{ dir: s.dir, run: s.run, lockfile: lockOf(s.dir), pkg: m[1], version: m[2] }] : [];
  });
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
  const lockOf = (dir: string) => liveIntel.lockfileFor(path.resolve(root, dir), "npm");
  const majors = majorSteps(rows, runOrder, lockOf);
  if (majors.length === 0) return false;
  const closures = new Map<string, Promise<Awaited<ReturnType<typeof closureOf>>>>();
  const closure = (pkg: string, version: string) => {
    const k = `${pkg}@${version}`;
    if (!closures.has(k)) closures.set(k, closureOf(sources, pkg, version, deadline));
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
              ? `whether one of them requires ${name} outside ${pin} was not established (more than ${MAX_NODES} releases, or one could not be read)`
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
