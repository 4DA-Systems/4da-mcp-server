// SPDX-License-Identifier: Apache-2.0
/**
 * The crates.io releases the project's lockfiles hold, and which lockfile holds each.
 *
 * Cargo keeps a locked release a requirement admits, so dependency_check judges those releases
 * beside the one a fresh resolve installs. They come from every Cargo.lock below the folder this
 * server reads, since the call does not say which manifest the requirement goes into, and an answer
 * called each of them "your Cargo.lock": the lockfile of an example held the requirement of the
 * root project, and the advice, run in the root, could not clear it (review of 2026-12-27, finding
 * 5). An answer names the lockfile, and says for which project its verdict is.
 */

import { callMemo } from "../call-budget.js";
import type { LiveIntelligence } from "../live/index.js";
import { isShellSafeDir, unsafeDirLabel } from "../live/shell-safe.js";
import { parseSemverPrecedence, type SemverPrecedence } from "../live/semver-precedence.js";
import { crateReqAdmits } from "./dependency-check-versions.js";
import { relativeDir } from "./vulnerability-scan-format.js";

/** Lockfiles and folders named for one release; the rest are counted. */
const MAX_LOCKFILES_NAMED = 3;

/** Folders below the project root whose Cargo.lock holds a release, "." for the root itself, which comes first. */
export type LockedIn = readonly string[];

/** crates.io folds case and "-"/"_" in a crate's name. */
const fold = (name: string) => name.toLowerCase().replace(/_/g, "-");

export class LockedCrates {
  /** Folded name, then version, to the folders that lock it. */
  private readonly byName = new Map<string, Map<string, Set<string>>>();
  /** Folded name to its versions as they were read, each parsed once however many of the call's items ask about the crate. */
  private readonly parsed = new Map<string, Array<{ version: string; v: SemverPrecedence }>>();
  /** Whether the project root itself is a Cargo project: only then is a verdict said "for the root project". */
  readonly rootIsCargo: boolean;

  /**
   * The index of this layer's locked crates, made once per call: a call's items are each judged on their own, and a walk of
   * the whole locked list for each of 25 held the server for 4 s on 120,000 releases (review of 2026-12-27, finding 7).
   */
  static of(liveIntel: LiveIntelligence | null): LockedCrates {
    if (!liveIntel?.isInitialized?.()) return new LockedCrates(null);
    const made = callMemo("locked-crates", () => new WeakMap<object, LockedCrates>());
    // The list itself is the key: another project's layer, or a set read again meanwhile, is another list.
    const list = liveIntel.getAuditDeps();
    const known = made.get(list);
    if (known) return known;
    const index = new LockedCrates(liveIntel);
    made.set(list, index);
    return index;
  }

  private constructor(liveIntel: LiveIntelligence | null) {
    let rootIsCargo = false;
    if (liveIntel?.isInitialized?.()) {
      const root = liveIntel.getProjectRoot?.() ?? null;
      const names = new Map<string, string>();
      const relative = (dir: string) => {
        let name = names.get(dir);
        if (name === undefined) names.set(dir, (name = root === null ? "." : relativeDir(dir, root)));
        return name;
      };
      for (const deps of [liveIntel.getResolvedDeps(), liveIntel.getAuditDeps()]) {
        for (const d of deps) {
          if (d.ecosystem !== "crates.io") continue;
          const dirs = root === null ? ["."] : (d.sourceDirs ?? []).map(relative);
          rootIsCargo ||= dirs.includes(".");
          if (d.version === null) continue;
          const name = fold(d.name);
          let versions = this.byName.get(name);
          if (!versions) this.byName.set(name, (versions = new Map()));
          let held = versions.get(d.version);
          if (!held) versions.set(d.version, (held = new Set()));
          for (const dir of dirs) held.add(dir);
        }
      }
    }
    this.rootIsCargo = rootIsCargo;
  }

  /** The releases of `name` the requirement admits that a lockfile holds, in the order they were read. */
  versionsIn(name: string, req: string): string[] {
    const key = fold(name);
    let versions = this.parsed.get(key);
    if (!versions) {
      versions = [];
      for (const version of this.byName.get(key)?.keys() ?? []) {
        const v = parseSemverPrecedence(version);
        if (v) versions.push({ version, v });
      }
      this.parsed.set(key, versions);
    }
    return versions.filter(({ v }) => crateReqAdmits(req, v) === true).map(({ version }) => version);
  }

  /** The folders whose Cargo.lock holds `name` at `version`, the root first. */
  heldIn(name: string, version: string): LockedIn {
    const dirs = [...(this.byName.get(fold(name))?.get(version) ?? [])];
    return dirs.length === 0 ? ["."] : dirs.sort((a, b) => Number(b === ".") - Number(a === ".") || (a < b ? -1 : a > b ? 1 : 0));
  }
}

/** A folder as a sentence names it: one whose name is not a plain path only escaped (shell-safe.ts). */
const folderName = (dir: string) => (dir === "." ? "the project root" : isShellSafeDir(dir) ? dir : unsafeDirLabel(dir));

/** "a", "a and b", "a, b and c", "a, b, c and 4 more". */
function listed(items: string[]): string {
  const more = items.length - MAX_LOCKFILES_NAMED;
  if (more > 0) return `${items.slice(0, MAX_LOCKFILES_NAMED).join(", ")} and ${more} more`;
  return items.length <= 1 ? items.join("") : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

export const foldersText = (dirs: LockedIn): string => listed(dirs.map(folderName));

/** "your Cargo.lock" for the one in the folder the server reads from, every other by its path below it. */
export const lockfilesText = (dirs: LockedIn): string => listed(dirs.map((dir) => (dir === "." ? "your Cargo.lock" : `${folderName(dir)}/Cargo.lock`)));

/** Whether only the root's own Cargo.lock is spoken of: the words are then the ones one project always had. */
export const onlyRoot = (dirs: LockedIn): boolean => dirs.every((dir) => dir === ".");
