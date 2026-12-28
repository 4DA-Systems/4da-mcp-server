// SPDX-License-Identifier: Apache-2.0
/**
 * Peer ranges installed packages declare, read from the lockfile where its format records them
 * (package-lock v2/v3 `packages`, pnpm `packages:`, Yarn Berry entries), for run_order's rule that
 * a target leaving a peer range an installed direct dependency holds never runs on its own: vite
 * 6.4.5 against @vitejs/plugin-react-swc 3.5.0's peer "^4 || ^5" exited 0 with a warning, and the
 * next eight npm commands of the plan failed with ERESOLVE.
 *
 * Package-lock v1 and Yarn classic record no peer ranges: nothing is said for them there.
 *
 * And a target's OWN peer ranges (readTargetPeers, from the registry through the fix-path sources,
 * before run_order is built): a release that declares a peer range the project's installed
 * declaration falls outside does not install beside it. axios v1.4.0 (Track C, 2026-12-01, C4):
 * `npm install "terser-webpack-plugin@^5.3.17"` ended in ERESOLVE, since 5.3.17 declares webpack
 * "^5.1.0" and the project declares webpack 4; the row was counted as fixed.
 */

import * as path from "node:path";
import { callMemo } from "../call-budget.js";
import { parsePnpmKey } from "../live/js-lockfile-readers.js";
import { lockfileParentIndex } from "../live/lockfile-parents.js";
import { requirementAdmits } from "../live/refresh-rule.js";
import { projectReadFileSync } from "../project-fs.js";
import { withoutTail } from "../text-runs.js";

export interface PeerHolder {
  holder: string;
  holderVersion: string;
  range: string;
}

/** dependency name -> the installed packages that declare a peer range on it. */
export type PeerIndex = Map<string, PeerHolder[]>;

function push(index: PeerIndex, dep: string, h: PeerHolder): void {
  const list = index.get(dep);
  if (list) list.push(h);
  else index.set(dep, [h]);
}

const unquote = (s: string) => s.trim().replace(/^['"]|['"]$/g, "");

/** package-lock.json v2/v3: every `packages` entry's peerDependencies. */
function packageLockPeers(content: string): PeerIndex {
  const index: PeerIndex = new Map();
  let lock: { packages?: Record<string, { name?: string; version?: string; peerDependencies?: Record<string, unknown> }> };
  try {
    lock = JSON.parse(content);
  } catch {
    return index;
  }
  for (const [where, entry] of Object.entries(lock.packages ?? {})) {
    if (!where || !entry?.peerDependencies || typeof entry.version !== "string") continue;
    const at = where.lastIndexOf("node_modules/");
    const holder = entry.name ?? (at >= 0 ? where.slice(at + "node_modules/".length) : null);
    if (!holder) continue;
    for (const [dep, range] of Object.entries(entry.peerDependencies)) if (typeof range === "string") push(index, dep, { holder, holderVersion: entry.version, range });
  }
  return index;
}

/** pnpm-lock.yaml: the `peerDependencies:` block of each `packages:` entry (v5, v6 and v9 keys). */
function pnpmPeers(content: string): PeerIndex {
  const index: PeerIndex = new Map();
  let inPackages = false;
  let entry: [string, string] | null = null;
  let inPeers = false;
  for (const line of content.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inPackages = line.trimEnd() === "packages:";
      entry = null;
      inPeers = false;
      continue;
    }
    if (!inPackages) continue;
    const top = /^ {2}(\S.*):\s*$/.exec(line);
    if (top) {
      entry = parsePnpmKey(top[1]);
      inPeers = false;
      continue;
    }
    const field = /^ {4}(\S[^:]*):/.exec(line);
    if (field) {
      inPeers = field[1] === "peerDependencies";
      continue;
    }
    const item = /^ {6}('[^']+'|"[^"]+"|[^\s:]+):\s*(?!\s)(.+)$/.exec(line);
    if (item && inPeers && entry) push(index, unquote(item[1]), { holder: entry[0], holderVersion: entry[1], range: unquote(item[2]) });
  }
  return index;
}

/** Yarn Berry yarn.lock: each entry's `peerDependencies:` block, named by its `resolution:`. */
function berryPeers(content: string): PeerIndex {
  const index: PeerIndex = new Map();
  for (const block of content.split(/\r?\n(?=\S)/)) {
    const resolution = /^ {2}resolution: "?((?:@[^\s/@"]+\/)?[^\s/@"]+)@npm:([^"\s]+)"?/m.exec(block);
    if (!resolution) continue;
    const peers = /^ {2}peerDependencies:\r?\n((?: {4}.*\r?\n)*(?: {4}.*)?)/m.exec(block);
    if (!peers) continue;
    for (const line of peers[1].split(/\r?\n/)) {
      const item = /^ {4}('[^']+'|"[^"]+"|[^\s:]+):\s*(?!\s)(.+)$/.exec(line);
      if (item) push(index, unquote(item[1]), { holder: resolution[1], holderVersion: resolution[2], range: unquote(item[2]) });
    }
  }
  return index;
}

/** The peer ranges a lockfile records; empty for a format that records none or a file that cannot be read. */
export function lockfilePeers(lockfile: string): PeerIndex {
  let content: string;
  try {
    content = projectReadFileSync(lockfile, "utf-8");
  } catch {
    return new Map();
  }
  const base = path.basename(lockfile);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") return packageLockPeers(content);
  if (base === "pnpm-lock.yaml") return pnpmPeers(content);
  if (base === "yarn.lock" && /^__metadata:/m.test(content)) return berryPeers(content);
  return new Map();
}

export interface PeerContext {
  root: string;
  /** The npm-family lockfile that holds the project at an absolute directory, or null. */
  lockfileFor: (dir: string) => string | null;
  /** Whether `name@version` is a direct dependency the project declares. */
  isDirect: (name: string, version: string) => boolean;
}

/** A release's own peer ranges (name -> range), as the registry lists them; null when unread. */
type OwnPeers = { peers: Record<string, string>; optional: string[] } | null;

/**
 * The peer ranges each release a plan's step installs declares itself, read before run_order is
 * built (readTargetPeers) and kept for the process: a release's peer ranges never change. Bounded.
 */
const TARGET_PEERS = new Map<string, OwnPeers>();
const TARGET_PEERS_KEPT = 4_000;

interface PeerSource {
  peerRanges(name: string, version: string): Promise<OwnPeers>;
}

/** The npm releases a row's commands set (a direct upgrade's target and the release its range installs, each lever's release). */
function settingReleases(row: { ecosystem: string; package: string; action?: string; targetVersion: string | null; upgradeCommands?: Array<{ refresh?: true; installs?: string }>; parentUpgrades?: Array<{ levers: Array<{ name: string; to: string | null; commands?: Array<{ refresh?: true; installs?: string }> }> }> }): Array<[string, string]> {
  if (row.ecosystem !== "npm") return [];
  const out: Array<[string, string]> = [];
  if (row.targetVersion && (row.upgradeCommands ?? []).some((c) => !c.refresh)) out.push([row.package, row.targetVersion]);
  for (const c of row.upgradeCommands ?? []) if (c.installs) out.push([row.package, c.installs]);
  for (const u of row.parentUpgrades ?? []) {
    for (const l of u.levers) {
      if (l.to && (l.commands ?? []).some((c) => !c.refresh)) out.push([l.name, l.to]);
      for (const c of l.commands ?? []) if (c.installs) out.push([l.name, c.installs]);
    }
  }
  return out;
}

/**
 * Read the own peer ranges of every npm release the rows' commands install, within `deadline`. A
 * release not read in time is not judged here (as before this check existed): run_order then keeps
 * the step, and the install itself is what refuses it.
 */
export async function readTargetPeers(rows: Array<Parameters<typeof settingReleases>[0]>, sources: PeerSource | null, deadline: number): Promise<void> {
  if (!sources) return;
  const wanted = [...new Set(rows.flatMap(settingReleases).map(([n, v]) => `${n}@${v}`))].filter((k) => !TARGET_PEERS.has(k));
  await Promise.all(
    wanted.map(async (k) => {
      const at = k.lastIndexOf("@");
      const left = deadline - Date.now();
      if (left <= 0) return;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<undefined>((resolve) => (timer = setTimeout(() => resolve(undefined), left)));
      const read = await Promise.race([sources.peerRanges(k.slice(0, at), k.slice(at + 1)).catch(() => undefined), late]);
      if (timer !== undefined) clearTimeout(timer);
      if (read === undefined || read === null) return;
      TARGET_PEERS.set(k, read);
      while (TARGET_PEERS.size > TARGET_PEERS_KEPT) TARGET_PEERS.delete(TARGET_PEERS.keys().next().value!);
    }),
  );
}

/** Tests: forget what readTargetPeers read. */
export function clearTargetPeers(): void {
  TARGET_PEERS.clear();
}

/** A pnpm-lock.yaml's `importers`: per project folder, the version it installs of each package that project declares. */
function pnpmImporters(content: string): Map<string, Map<string, string>> {
  const out = new Map<string, Map<string, string>>();
  let inImporters = false;
  let current: Map<string, string> | null = null;
  let dep: string | null = null;
  // The first version a name is given stands.
  const set = (version: string) => {
    if (current && dep !== null && !current.has(dep)) current.set(dep, version);
  };
  for (const line of content.split(/\r?\n/)) {
    if (/^\S/.test(line)) {
      inImporters = line.trimEnd() === "importers:";
      continue;
    }
    if (!inImporters) continue;
    const imp = /^ {2}(\S.*):\s*$/.exec(line);
    if (imp) {
      const key = unquote(imp[1]);
      current = out.get(key) ?? new Map<string, string>();
      out.set(key, current);
      dep = null;
      continue;
    }
    const d = /^ {6}('[^']+'|"[^"]+"|[^\s:]+):\s*(?!\s)(.*)$/.exec(line);
    if (d) {
      dep = unquote(d[1]);
      // pnpm v5: `name: version` on one line.
      if (d[2].trim() && !/^\{/.test(d[2].trim())) set(withoutTail(withoutTail(unquote(d[2]), /\(/g), /_/g));
      continue;
    }
    const v = /^ {8}version:\s*(?!\s)(.+)$/.exec(line);
    if (v) set(withoutTail(unquote(v[1]), /\(/g));
  }
  return out;
}

/**
 * The version of `name` a project (`projectDir`) declares and its lockfile installs for it; null
 * when it does not declare `name` or the lockfile does not say. package-lock v2/v3 `packages`,
 * pnpm `importers`, yarn.lock through its declared range.
 */
export function declaredInstalled(lockfile: string, projectDir: string, name: string): string | null {
  // Read once per tool call, not once per name (P4, D3: the lockstep check asked for each of uptime-kuma's ~100
  // declared names and parsed its package-lock.json each time, 0.5 to 1 s of the call's last 2.5 s, call after call).
  const content = callMemo(`declared-installed-text:${lockfile}`, () => {
    try {
      return projectReadFileSync(lockfile, "utf-8");
    } catch {
      return null;
    }
  });
  if (content === null) return null;
  const rel = path.relative(path.dirname(lockfile), projectDir).split(path.sep).join("/");
  const base = path.basename(lockfile);
  if (base === "package-lock.json" || base === "npm-shrinkwrap.json") {
    try {
      type Lock = { packages?: Record<string, { version?: string; dependencies?: Record<string, string>; devDependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }> };
      const lock = callMemo(`declared-installed-json:${lockfile}`, () => JSON.parse(content) as Lock);
      const own = lock.packages?.[rel];
      if (!own || ![own.dependencies, own.devDependencies, own.optionalDependencies].some((s) => typeof s?.[name] === "string")) return null;
      return lock.packages?.[`${rel ? `${rel}/` : ""}node_modules/${name}`]?.version ?? lock.packages?.[`node_modules/${name}`]?.version ?? null;
    } catch {
      return null;
    }
  }
  if (base === "pnpm-lock.yaml") {
    const importers = callMemo(`declared-installed-pnpm:${lockfile}`, () => pnpmImporters(content));
    return importers.get(rel === "" ? "." : rel)?.get(name) ?? null;
  }
  if (base === "yarn.lock") {
    let spec: unknown;
    try {
      const pkg = callMemo(`declared-installed-manifest:${projectDir}`, () => JSON.parse(projectReadFileSync(path.join(projectDir, "package.json"), "utf-8")) as Record<string, Record<string, unknown> | undefined>);
      // Own keys only: a package named `constructor` read Object's constructor from the first section (review 9).
      const own = (section: Record<string, unknown> | undefined) => (section && Object.hasOwn(section, name) ? section[name] : undefined);
      spec = own(pkg.dependencies) ?? own(pkg.devDependencies) ?? own(pkg.optionalDependencies);
    } catch {
      return null;
    }
    if (typeof spec !== "string") return null;
    return lockfileParentIndex(lockfile)?.resolve?.(name, spec) ?? null;
  }
  return null;
}

/** package-lock v2/v3: the version of the copy of `name` a project's own node_modules holds (its own, else the root's); null when none. */
function npmHoisted(lockfile: string, projectDir: string, name: string): string | null {
  const base = path.basename(lockfile);
  if (base !== "package-lock.json" && base !== "npm-shrinkwrap.json") return null;
  try {
    const lock = callMemo(`npm-hoisted-json:${lockfile}`, () => JSON.parse(projectReadFileSync(lockfile, "utf-8")) as { packages?: Record<string, { version?: string }> });
    const rel = path.relative(path.dirname(lockfile), projectDir).split(path.sep).join("/");
    return lock.packages?.[`${rel ? `${rel}/` : ""}node_modules/${name}`]?.version ?? lock.packages?.[`node_modules/${name}`]?.version ?? null;
  } catch {
    return null;
  }
}

/**
 * `pkg` `version`'s own peer ranges against what the project in `projectDir` declares and installs:
 * the packages it declares outside those ranges, with the sentence for a row that cannot run.
 */
function ownPeerConflict(lockfile: string, projectDir: string, pkg: string, version: string): { holders: string[]; who: string; text: string } | null {
  const own = TARGET_PEERS.get(`${pkg}@${version}`);
  if (!own) return null;
  const outside: Array<{ name: string; range: string; installed: string; held?: string }> = [];
  for (const [name, range] of Object.entries(own.peers)) {
    if (name === pkg) continue;
    const declared = declaredInstalled(lockfile, projectDir, name);
    if (declared !== null) {
      if (requirementAdmits({ parent: pkg, text: range, dialect: "npm" }, declared) === false) outside.push({ name, range, installed: declared });
      continue;
    }
    // npm resolves the peer from the copy where the target lands (the project's node_modules); a
    // copy there that another package requires outside the peer range cannot be replaced: ERESOLVE.
    const hoisted = npmHoisted(lockfile, projectDir, name);
    if (hoisted === null || requirementAdmits({ parent: pkg, text: range, dialect: "npm" }, hoisted) !== false) continue;
    const probes = [...range.matchAll(/(?<!\d)\d+\.\d+\.\d+(?:-[0-9A-Za-z.]+)?/g)].map((m) => m[0]).filter((p) => requirementAdmits({ parent: pkg, text: range, dialect: "npm" }, p) === true);
    const blocker = (lockfileParentIndex(lockfile)?.parents(name, hoisted) ?? []).find(
      (e) => !e.local && e.range !== null && probes.length > 0 && probes.every((p) => requirementAdmits({ parent: e.parent, text: e.range!, dialect: "npm" }, p) === false),
    );
    if (blocker) outside.push({ name, range, installed: hoisted, held: `${blocker.parent}${blocker.parentVersion ? ` ${blocker.parentVersion}` : ""} requires "${blocker.range}"` });
  }
  if (outside.length === 0) return null;
  const holders = outside.map((o) => o.name);
  const who = outside.map((o) => `${pkg} ${version} declares a peer range ${o.name} "${o.range}", and ${o.name} ${o.installed} is installed${o.held ? ` (${o.held})` : ""}`).join("; ");
  const names = holders.join(", ");
  const one = holders.length === 1;
  return {
    holders,
    who,
    text: `${who}: ${pkg} ${version} does not install beside ${one ? "it" : "them"} (npm refuses the install with ERESOLVE; pnpm and Yarn install it with an unmet-peer warning, and it then runs against a ${names} it does not support). Upgrade ${names} to a release inside ${one ? "that range" : "those ranges"} first, as ${one ? "its own step" : "their own steps"} (a major upgrade where the range is on a later major), or in the same command; this plan names no such step, so this step is left out of run_order and is not counted as fixed`,
  };
}

/**
 * How setting `pkg` to `version` in `dir` breaks a peer range installed direct dependencies declare
 * on it (which ones, and the sentence for a row that cannot run with them), or null. Read once per
 * lockfile per plan. Also the other way round: `pkg` `version`'s OWN peer range on a package this
 * project declares and installs outside it (readTargetPeers read it): npm refuses the install with
 * ERESOLVE; then the holder named is that package, which the script may upgrade in the same command.
 */
export function peerConflictReader(ctx: PeerContext): (dir: string, pkg: string, version: string) => { holders: string[]; who: string; text: string } | null {
  const indexes = new Map<string, PeerIndex>();
  return (dir, pkg, version) => {
    const lockfile = ctx.lockfileFor(path.resolve(ctx.root, dir));
    if (!lockfile) return null;
    let index = indexes.get(lockfile);
    if (!index) {
      index = lockfilePeers(lockfile);
      indexes.set(lockfile, index);
    }
    const held = (index.get(pkg) ?? []).filter(
      (h) => h.holder !== pkg && ctx.isDirect(h.holder, h.holderVersion) && requirementAdmits({ parent: h.holder, text: h.range, dialect: "npm" }, version) === false,
    );
    if (held.length === 0) return ownPeerConflict(lockfile, path.resolve(ctx.root, dir), pkg, version);
    const who = [...new Set(held.map((h) => `${h.holder} ${h.holderVersion} declares "${h.range}"`))].join(", ");
    const holders = [...new Set(held.map((h) => h.holder))];
    const names = holders.join(", ");
    return {
      holders,
      who,
      text: `${pkg} ${version} leaves a peer range an installed direct dependency holds on it (${who}): installing it alone breaks ${names}, and npm then refuses later installs with ERESOLVE. Upgrade ${names} in the same command to a release whose peer range admits ${pkg} ${version}; this plan names no such release, so this step is left out of run_order`,
    };
  };
}
