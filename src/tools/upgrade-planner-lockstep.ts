// SPDX-License-Identifier: Apache-2.0
/**
 * Packages released together from one repository at one version (a lockstep family: Docusaurus,
 * Angular, Babel's own packages) are never split across majors by a plan. excalidraw v0.14.2
 * dev-docs (Track C, 2026-12-01, C2): one plan moved @docusaurus/core to 3.0.0 (the axios row's
 * lever) and @docusaurus/preset-classic to 2.3.1 (the eta row's), leaving one site on two majors of
 * one framework; the preset's plugins pin core "2.3.1", so core 2.3.1 stayed installed beside 3.0.0.
 *
 * A family is read from the lockfile: installed packages at one version that require one another at
 * exactly that version (preset-classic 2.0.0-rc.1 -> plugin-content-docs "2.0.0-rc.1" -> core
 * "2.0.0-rc.1"), or that both require the same package of their npm scope at exactly it
 * (@sentry/browser and @sentry/integrations 6.2.5 -> @sentry/utils "6.2.5": Track C's 6.6.0 run left
 * excalidraw on @sentry/browser 7 beside @sentry/integrations 6); pnpm records no ranges, so there one npm scope at one version, linked by edges, is
 * read as the pin. Of a family, the members a manifest declares move together. A step that moves one
 * member across a major while another declared member ends on another major is not offered: an
 * upgrade_direct row becomes a hand edit, an upgrade_parent row is not verified, and the reason says
 * which members and what moves them together. No network.
 */

import * as path from "node:path";
import type { LiveIntelligence } from "../live/index.js";
import { lockfileParentIndex, type ParentIndex } from "../live/lockfile-parents.js";
import { compareVersions } from "../live/version-compare.js";
import { declaredInstalled } from "./upgrade-plan-peers.js";
import type { FixPathStep } from "./upgrade-planner-fixpaths.js";
import { relativeDir } from "./vulnerability-scan-format.js";
import { projectReadFileSync } from "../project-fs.js";

type Intel = Pick<LiveIntelligence, "lockfileFor" | "getProjectRoot">;

/** How the reason this pass writes starts. */
export const LOCKSTEP_REASON = /^Lockstep family split: /;

/** A release line: the major, or `0.minor` below 1.0 (a prerelease is on its major's line). */
function lineOf(v: string): string {
  const m = /^v?(\d+)\.(\d+)/.exec(v);
  return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : v;
}

function exactAt(range: string | null, version: string): boolean {
  return range !== null && range.trim().replace(/^=\s*/, "").replace(/^v/, "") === version;
}

const scopeOf = (name: string) => (name.startsWith("@") ? name.slice(0, name.indexOf("/")) : null);

/** The most packages one family is followed to. */
const MAX_FAMILY = 200;

/** The installed packages at `version` that pin `name` there, and so on up (one family). */
function pinners(index: ParentIndex, name: string, version: string): Set<string> {
  const out = new Set<string>([name]);
  const queue = [name];
  while (queue.length > 0 && out.size < MAX_FAMILY) {
    const n = queue.shift()!;
    for (const e of index.parents(n, version)) {
      if (e.local || e.parentVersion !== version || out.has(e.parent)) continue;
      const pinned = e.range !== null ? exactAt(e.range, version) : index.format === "pnpm" && scopeOf(e.parent) !== null && scopeOf(e.parent) === scopeOf(n);
      if (!pinned) continue;
      out.add(e.parent);
      queue.push(e.parent);
      if (out.size >= MAX_FAMILY) break;
    }
  }
  return out;
}

/**
 * The packages of `name`'s own npm scope that `name@version` requires at exactly that version (its
 * children in the family): @sentry/browser 6.2.5 and @sentry/integrations 6.2.5 pin no each other,
 * but both pin @sentry/utils and @sentry/types "6.2.5". Read from the lockfile's text for the names,
 * for every package of a scope at one version together: asked for one at a time, a scope of N packages was gone
 * through N times (audit 2026-12-27, D1's class).
 */
function childrenReader(index: ParentIndex, scoped: Map<string, Set<string>>): (name: string, version: string) => Set<string> {
  const byParent = new Map<string, Map<string, Set<string>>>();
  return (name, version) => {
    const scope = scopeOf(name);
    if (scope === null) return new Set();
    const key = `${scope}\0${version}`;
    let children = byParent.get(key);
    if (!children) {
      byParent.set(key, (children = new Map()));
      for (const c of scoped.get(scope) ?? []) {
        for (const e of index.parents(c, version)) {
          if (e.parent === c || scopeOf(e.parent) !== scope || e.parentVersion !== version || !(e.range !== null ? exactAt(e.range, version) : index.format === "pnpm")) continue;
          const of = children.get(e.parent);
          if (of) of.add(c);
          else children.set(e.parent, new Set([c]));
        }
      }
    }
    return children.get(name) ?? new Set();
  };
}

interface DeclaredFamily {
  installed: string;
  /** The packages that pin it, itself included (pinners). */
  family: Set<string>;
  children: Set<string>;
}

/** The declared packages of one directory with their families, found by any package a family holds: a plan asks per move. */
class DeclaredFamilies {
  private readonly all = new Map<string, DeclaredFamily>();
  private readonly order = new Map<string, number>();
  private readonly holding = new Map<string, string[]>();

  add(name: string, d: DeclaredFamily): void {
    this.order.set(name, this.all.size);
    this.all.set(name, d);
    for (const [kind, set] of [["family", d.family], ["child", d.children]] as const) {
      for (const x of set) {
        const key = `${kind}\0${d.installed}\0${x}`;
        const names = this.holding.get(key);
        if (names) names.push(name);
        else this.holding.set(key, [name]);
      }
    }
  }

  get(name: string): DeclaredFamily | undefined {
    return this.all.get(name);
  }

  /** The other packages declared at `own`'s version whose pinners, or whose pinned children, include one of its own, in declared order. */
  relatedTo(name: string, own: DeclaredFamily): string[] {
    const out = new Set<string>();
    for (const x of own.family) for (const n of this.holding.get(`family\0${own.installed}\0${x}`) ?? []) out.add(n);
    for (const x of own.children) for (const n of this.holding.get(`child\0${own.installed}\0${x}`) ?? []) out.add(n);
    out.delete(name);
    return [...out].sort((a, b) => this.order.get(a)! - this.order.get(b)!);
  }
}

/** The dependencies a manifest declares (every section that installs). */
function declaredNames(dir: string): string[] {
  try {
    const pkg = JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8")) as Record<string, Record<string, unknown> | undefined>;
    return [...new Set(["dependencies", "devDependencies", "optionalDependencies"].flatMap((s) => Object.keys(pkg[s] ?? {})))];
  } catch {
    return [];
  }
}

interface Move {
  row: FixPathStep;
  dir: string;
  name: string;
  from: string;
  to: string;
  kind: "direct" | "lever";
}

/** The version-setting moves the rows' commands make: a direct upgrade, a named lever of a verified parent upgrade. */
function movesOf(steps: FixPathStep[]): Move[] {
  const out: Move[] = [];
  for (const s of steps) {
    if (s.ecosystem !== "npm") continue;
    if (s.action === "upgrade_direct" && s.scope === "direct" && s.currentVersion && s.targetVersion) {
      for (const c of s.upgradeCommands ?? []) if (!c.refresh) out.push({ row: s, dir: c.dir, name: s.package, from: s.currentVersion, to: c.installs ?? s.targetVersion, kind: "direct" });
    }
    if (s.action !== "upgrade_parent") continue;
    for (const u of s.parentUpgrades ?? []) {
      for (const l of u.levers) {
        if (l.to === null) continue;
        for (const c of l.commands ?? []) if (!c.refresh) out.push({ row: s, dir: c.dir, name: l.name, from: l.version, to: c.installs ?? l.to, kind: "lever" });
      }
    }
  }
  return out;
}

export function withLockstepFamilies(steps: FixPathStep[], liveIntel: Intel): void {
  const root = liveIntel.getProjectRoot() ?? process.cwd();
  const moves = movesOf(steps);
  if (!moves.some((m) => lineOf(m.from) !== lineOf(m.to))) return;
  // The version each declared package ends on, per directory: the highest any step sets.
  const final = new Map<string, string>();
  for (const m of moves) {
    const k = `${m.dir}\0${m.name}`;
    const held = final.get(k);
    if (!held || compareVersions(m.to, held, "npm") > 0) final.set(k, m.to);
  }
  const families = new Map<string, DeclaredFamilies>();
  const familyIn = (dir: string) => {
    const hit = families.get(dir);
    if (hit) return hit;
    const out = new DeclaredFamilies();
    families.set(dir, out);
    const abs = path.resolve(root, dir);
    const lockfile = liveIntel.lockfileFor(abs, "npm");
    const index = lockfile ? lockfileParentIndex(lockfile) : null;
    if (!lockfile || !index) return out;
    let text = "";
    try {
      text = projectReadFileSync(lockfile, "utf-8");
    } catch {
      return out;
    }
    // Every scoped name the lockfile mentions, read once per lockfile.
    const scoped = new Map<string, Set<string>>();
    for (const n of text.match(/@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*/g) ?? []) {
      const s = n.slice(0, n.indexOf("/"));
      (scoped.get(s) ?? scoped.set(s, new Set()).get(s)!).add(n);
    }
    const pinnedChildren = childrenReader(index, scoped);
    // A family is installed at one version, the one a move of this directory leaves: no other declared package is compared.
    const left = new Set(moves.filter((m) => m.dir === dir && lineOf(m.from) !== lineOf(m.to)).map((m) => m.from));
    for (const name of declaredNames(abs)) {
      const installed = declaredInstalled(lockfile, abs, name);
      if (installed && left.has(installed)) out.add(name, { installed, family: pinners(index, name, installed), children: pinnedChildren(name, installed) });
    }
    return out;
  };
  const withheld = new Set<FixPathStep>();
  for (const m of moves) {
    if (withheld.has(m.row) || lineOf(m.from) === lineOf(m.to)) continue;
    const declared = familyIn(m.dir);
    const own = declared.get(m.name);
    if (!own || own.installed !== m.from) continue;
    // Declared members of its family: they pin it (or one another) at its installed version, or it pins them.
    const behind = declared
      .relatedTo(m.name, own)
      .map((n) => ({ name: n, ends: final.get(`${m.dir}\0${n}`) ?? own.installed }))
      .filter((x) => lineOf(x.ends) !== lineOf(m.to));
    if (behind.length === 0) continue;
    const where = m.dir === "." ? "the project root" : relativeDir(path.resolve(root, m.dir), root);
    const left = behind.map((b) => `${b.name} ${b.ends}${b.ends === m.from ? "" : " (this plan moves it there)"}`).join(", ");
    const names = [m.name, ...behind.map((b) => b.name)].join(", ");
    const text = `Lockstep family split: ${m.name} ${m.from} is released together with ${behind.map((b) => b.name).join(", ")} (installed at one version, they require one another, or the same packages of their scope, at exactly ${m.from}), and moving ${m.name} to ${m.to} in ${where} leaves ${left} on another major line: one project would install two majors of one framework. Upgrade ${names} together, each to a release on ${m.to}'s major line that dependency_check confirms; this plan names no such step, so this move is left out of run_order and the row is not counted as fixed`;
    if (!m.row.reasons.includes(text)) m.row.reasons.push(text);
    if (m.kind === "lever") m.row.action = "upgrade_parent_unverified";
    else {
      const instruction = `upgrade ${names} together in ${where}, each to a release on ${m.to}'s major line, then run vulnerability_scan`;
      m.row.upgradeInstructions = [...(m.row.upgradeInstructions ?? []).filter((i) => i.instruction !== instruction), { dir: m.dir, instruction }];
    }
    withheld.add(m.row);
  }
}
