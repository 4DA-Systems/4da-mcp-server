// SPDX-License-Identifier: Apache-2.0
/**
 * An override (npm `overrides`, pnpm `pnpm.overrides`, Yarn and Bun `resolutions` / `overrides`)
 * as commands, where a plain command writes exactly the snippet the row's words give:
 * `npm pkg set "overrides.<name>=<version>"` (npm 7.24+ edits package.json and nothing else), then
 * the install that applies it, in the directory of the lockfile it is for. The snippet's own scope
 * is kept (npm `parent.name`, pnpm `parent>name`, Yarn classic `parent/name`).
 *
 * None is given, and the override stays a hand step, when the key could not be written as a path
 * (`npm pkg set` reads `.` as nesting, so a name with a dot is not one), when package.json already
 * has an entry the new one would collide with, or when the snippet forces every copy across lines
 * the lockfile holds (Yarn Berry and Bun cannot scope one).
 */

import * as path from "node:path";
import { yarnBlockVersion, yarnHeaderSpecs } from "../live/js-lockfile-readers.js";
import { lockfileParentIndex, type LockfileFormat } from "../live/lockfile-parents.js";
import { npmRangeAdmits } from "../live/range-satisfies.js";
import { isShellSafeName, isShellSafeVersion } from "../live/shell-safe.js";
import { rootOverrideOfDeclared } from "../live/js-command-effects.js";
import { projectExists, projectReadFileSync } from "../project-fs.js";

export interface OverrideCommand {
  dir: string;
  command: string;
}

const COMMANDS = new WeakMap<object, OverrideCommand[]>();

/** The commands recorded for a row's override snippet; empty when none could be written. */
export function overrideCommandsOf(row: object): OverrideCommand[] {
  return COMMANDS.get(row) ?? [];
}

/** The entry at `keys` of `dir`/package.json: "absent", "object", or "value" (a string or anything else). */
function entryAt(dir: string, keys: string[]): "absent" | "object" | "value" | "unreadable" {
  let node: unknown;
  try {
    node = JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8"));
  } catch {
    return "unreadable";
  }
  for (const k of keys) {
    if (node === null || typeof node !== "object" || Array.isArray(node)) return "value";
    // Own keys only: an override path through a package named `constructor` is no member every object has (review 9).
    if (!Object.hasOwn(node, k)) return "absent";
    node = (node as Record<string, unknown>)[k];
  }
  return node !== null && typeof node === "object" && !Array.isArray(node) ? "object" : "value";
}

/** Whether `dir`/package.json declares `name` itself with a spec other than exactly `target`. */
function declaresOtherwise(dir: string, name: string, target: string): boolean {
  try {
    const pkg = JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8")) as Record<string, Record<string, unknown> | undefined>;
    return ["dependencies", "devDependencies", "optionalDependencies"].some((s) => {
      const section = pkg?.[s];
      const spec = section && Object.hasOwn(section, name) ? section[name] : undefined;
      return spec !== undefined && spec !== target;
    });
  } catch {
    return false;
  }
}

/** One override's commands for one lockfile directory; null when it is not written as commands. */
function commandsFor(format: LockfileFormat, root: string, dir: string, name: string, target: string, parents: string[] | null): OverrideCommand[] | null {
  const plain = (n: string) => isShellSafeName(n, "npm") && !n.includes(".");
  if (!plain(name) || !isShellSafeVersion(target) || (parents && !parents.every(plain))) return null;
  const abs = path.resolve(root, dir);
  const paths: string[][] =
    format === "package-lock"
      ? parents
        ? parents.map((p) => ["overrides", p, name])
        : [["overrides", name]]
      : format === "pnpm"
        ? (parents ?? [null]).map((p) => ["pnpm", "overrides", p ? `${p}>${name}` : name])
        : format === "yarn"
          ? (parents ?? [null]).map((p) => ["resolutions", p ? `${p}/${name}` : name])
          : format === "yarn-berry" && !parents
            ? [["resolutions", name]]
            : format === "bun" && !parents
              ? [["overrides", name]]
              : [];
  if (paths.length === 0) return null;
  // npm refuses a bare override of a package the project itself declares at another spec: "EOVERRIDE
  // Override for semver@7.3.5 conflicts with direct dependency" (npm 10.9.9, 2026-12-04,
  // src/__tests__/fixtures/a1201-js-command-effects.json). That override is a hand edit.
  if (format === "package-lock" && !parents && declaresOtherwise(abs, name, target)) return null;
  // Every key above the new one is an object or absent, and the new one is not there yet.
  for (const keys of paths) {
    if (entryAt(abs, keys) !== "absent") return null;
    for (let i = 1; i < keys.length; i++) if (!["absent", "object"].includes(entryAt(abs, keys.slice(0, i)))) return null;
  }
  // pnpm 10 reads overrides from pnpm-workspace.yaml first: there the snippet is a hand edit.
  if (format === "pnpm" && projectExists(path.join(abs, "pnpm-workspace.yaml")) && /^overrides:/m.test(projectReadFileSync(path.join(abs, "pnpm-workspace.yaml"), "utf-8"))) return null;
  // Yarn classic: the resolution and its install are one step. Written apart, a `yarn upgrade` of
  // another row that run_order placed between them failed with "Outdated lockfile. Please run `yarn
  // install`" (hyper v3.4.1 app/, blind set re-run 2026-12-04, lane p1 round 2).
  if (format === "yarn") return [{ dir, command: `${paths.map((keys) => `npm pkg set "${keys.join(".")}=${target}"`).join(" && ")} && yarn install` }];
  const install = format === "package-lock" ? "npm install" : format === "pnpm" ? "pnpm install" : format === "bun" ? "bun install" : "yarn install";
  return [...paths.map((keys) => ({ dir, command: `npm pkg set "${keys.join(".")}=${target}"` })), { dir, command: install }];
}

/**
 * Record a row's override snippet as commands, one set per lockfile it names (each in that
 * lockfile's directory, relative to `root`); `parents` is the snippet's scope, null for a bare entry.
 * Nothing is recorded unless every lockfile's snippet could be written.
 */
export function recordOverrideCommands(row: object, lockfiles: Array<{ format: LockfileFormat; dir: string }>, root: string, name: string, target: string, parents: string[] | null): void {
  const out: OverrideCommand[] = [];
  // A row that is not an override (a refresh written as an exact resolution) forces nothing past what
  // a dependent declares: an entry that would is no command, and the row's refresh stays a hand step.
  const refreshLike = (row as { action?: string }).action !== "override_or_replace";
  for (const l of lockfiles) {
    if (refreshLike && parents === null && outsideDeclared(path.resolve(root, l.dir), l.format, name, target).length > 0) {
      COMMANDS.delete(row);
      return;
    }
    const cmds = commandsFor(l.format, root, l.dir, name, target, parents);
    if (!cmds) {
      COMMANDS.delete(row);
      return;
    }
    for (const c of cmds) if (!out.some((x) => x.dir === c.dir && x.command === c.command)) out.push(c);
  }
  if (out.length > 0) COMMANDS.set(row, out);
  else COMMANDS.delete(row);
}

const LOCKFILE_OF: Partial<Record<LockfileFormat, string>> = { "package-lock": "package-lock.json", yarn: "yarn.lock", "yarn-berry": "yarn.lock", pnpm: "pnpm-lock.yaml", bun: "bun.lock" };

/** Every version of `name` a lockfile holds (package-lock `packages`, yarn.lock entries); empty when not read here. */
function heldVersions(lockfile: string, format: LockfileFormat, name: string): string[] {
  let content: string;
  try {
    content = projectReadFileSync(lockfile, "utf-8");
  } catch {
    return [];
  }
  const out = new Set<string>();
  if (format === "package-lock") {
    try {
      const lock = JSON.parse(content) as { packages?: Record<string, { version?: string; name?: string }> };
      for (const [where, e] of Object.entries(lock.packages ?? {})) if ((where.endsWith(`node_modules/${name}`) || e.name === name) && typeof e.version === "string") out.add(e.version);
    } catch {
      return [];
    }
  } else if (format === "yarn" || format === "yarn-berry") {
    for (const block of content.split(/\r?\n(?=\S)/)) {
      const first = block.split(/\r?\n/, 1)[0] ?? "";
      if (first.startsWith("#") || !first.trimEnd().endsWith(":")) continue;
      if (!yarnHeaderSpecs(first).some((s) => s.startsWith(`${name}@`))) continue;
      const v = yarnBlockVersion(block);
      if (v) out.add(v);
    }
  }
  return [...out];
}

/**
 * The dependents in the lockfile of `dir` whose declared range on `name` excludes `target` (the
 * project's own declaration included): an unscoped override or resolution would force `target` on
 * them anyway, and Yarn only warns. excalidraw dev-docs held @babel/core 7.12.9 under @mdx-js/mdx's
 * exact "7.12.9"; a `resolutions.@babel/core=7.29.16` written as a refresh would have forced it.
 * pnpm lockfiles record no ranges: nothing is said for them here.
 */
export function outsideDeclared(dir: string, format: LockfileFormat, name: string, target: string): string[] {
  const file = LOCKFILE_OF[format];
  if (!file) return [];
  const lockfile = path.join(dir, file);
  const index = lockfileParentIndex(lockfile);
  if (!index) return [];
  const out: string[] = [];
  // Yarn classic leaves the root project's own declaration where it is under a resolution (it is not
  // forced; its own row's step moves it): js-command-effects.ts rootOverrideOfDeclared.
  const rootName = format === "yarn" && rootOverrideOfDeclared("yarn-classic") === "kept" ? manifestName(dir) : null;
  for (const v of heldVersions(lockfile, format, name)) {
    for (const e of index.parents(name, v)) {
      if (e.range === null || e.bundled) continue;
      if (rootName !== null && e.local && (e.parent === rootName || e.parent === ".")) continue;
      if (npmRangeAdmits(e.range, target) === false) out.push(`${e.parent}${e.parentVersion ? ` ${e.parentVersion}` : ""} requires "${e.range}"`);
    }
  }
  return [...new Set(out)];
}

/** The `name` of `dir`/package.json, else "." (how a lockfile index names a project without one). */
function manifestName(dir: string): string {
  try {
    const n = (JSON.parse(projectReadFileSync(path.join(dir, "package.json"), "utf-8")) as { name?: unknown }).name;
    return typeof n === "string" && n !== "" ? n : ".";
  } catch {
    return ".";
  }
}

/** Forget a row's override commands in one directory (the row's `commands` drop them too): its refresh is then a hand step again. */
export function dropOverrideCommands(row: { commands?: Array<{ dir: string; run: string }> }, dir: string): void {
  const kept = (COMMANDS.get(row) ?? []).filter((c) => c.dir !== dir);
  const dropped = (COMMANDS.get(row) ?? []).filter((c) => c.dir === dir);
  if (kept.length > 0) COMMANDS.set(row, kept);
  else COMMANDS.delete(row);
  if (row.commands) row.commands = row.commands.filter((c) => !dropped.some((d) => d.dir === c.dir && d.command === c.run));
}

/** Carry a draft row's recorded commands to the row it is committed to (the planner verifies rows on drafts). */
export function carryOverrideCommands(from: object, to: object): void {
  const cmds = COMMANDS.get(from);
  if (cmds) COMMANDS.set(to, cmds);
  else COMMANDS.delete(to);
}
