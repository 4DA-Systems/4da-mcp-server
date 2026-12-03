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

import * as path from "node:path";
import type { FixPathSources } from "../live/fix-paths.js";
import { byDeadline } from "../live/held-dependencies.js";
import type { LiveIntelligence } from "../live/index.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { isPrereleaseVersion } from "../live/osv-ranges.js";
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

const UNSCOPED = /^npm pkg set "(?:resolutions|overrides|pnpm\.overrides)\.([^"=]+)=([^"]+)"$/;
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
  // The installed version of each package a row names, to tell a step that crosses a major.
  const installed = new Map<string, string[]>();
  for (const r of rows) {
    if (r.ecosystem !== "npm") continue;
    if (r.currentVersion) installed.set(r.package, [...(installed.get(r.package) ?? []), r.currentVersion]);
    for (const u of r.parentUpgrades ?? []) for (const l of u.levers) installed.set(l.name, [...(installed.get(l.name) ?? []), l.version]);
  }
  const majors = runOrder.flatMap((s) => {
    const m = SET.exec(s.run);
    if (!m) return [];
    const from = installed.get(m[1]) ?? [];
    return from.length > 0 && from.every((v) => lineOf(v) !== lineOf(m[2])) ? [{ dir: s.dir, run: s.run, lockfile: lockOf(s.dir), pkg: m[1], version: m[2] }] : [];
  });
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
