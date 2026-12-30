// SPDX-License-Identifier: Apache-2.0
/**
 * The shape every lockfile reader returns, shared by lockfile-parsers.ts,
 * lockfile-parsers-pygo.ts and js-lockfile-readers.ts.
 */

import type { EnvExpanded } from "./env-text.js";
import type { PrivateIndexEntry } from "./private-packages.js";

/** One installed copy of a package. `dev` is undefined when the lockfile does not say. */
export interface PackageInstance {
  name: string;
  version: string;
  dev?: boolean;
}

/** Versions read from one directory, and the file they came from. */
export interface VersionSource {
  /** The version a direct dependency of this name resolves to. */
  versions: Map<string, string>;
  /** Every installed copy, deduplicated by name@version. */
  instances: PackageInstance[];
  /** Absolute path of the file the versions were read from, or null when none exists. */
  source: string | null;
  /**
   * `lockfile` = exact versions; `manifest` = exact pins from a requirements
   * file; `declared_ranges` = a manifest with no lockfile (package.json,
   * Cargo.toml): its versions are the floors of declared ranges, not installs.
   */
  kind: SourceKind | null;
  /** Every further file read for this ecosystem in this directory (Python reads several). */
  extraSources?: string[];
  /** declared_ranges: the declared requirement per name ("^1.2.0"), for names whose version is only a floor. */
  ranges?: Map<string, string>;
  /**
   * The direct dependencies the lockfile itself names (Gemfile.lock
   * DEPENDENCIES, composer.json require / require-dev), for ecosystems whose
   * manifest the project scanner does not read.
   */
  direct?: { deps: string[]; devDeps: string[] };
  /** Lockfiles present here that could not be read, and why: never a silent "no lockfile". */
  problems?: LockfileProblem[];
  /**
   * Dependencies the lockfile installs from git, a URL or a local archive.
   * They are not registry releases, so the registry package's advisories do
   * not describe them: never sent to OSV under that name, always listed.
   */
  uncheckable?: UncheckableDependency[];
  /**
   * npm family: names the lockfile installs from somewhere other than a registry, local code
   * included (a link or workspace member, a `file:` directory, git, a URL, a local archive). A
   * direct dependency of such a name that the lockfile installs from no registry is not looked up
   * by its name, whatever spec package.json gives it (resolution.ts).
   */
  elsewhere?: string[];
  /**
   * Packages the lockfile installs from a registry or index that is not the public one (Cargo
   * `source = "registry+https://..."` other than crates.io, or git; a uv / poetry / Pipfile index
   * other than pypi.org): private, never sent anywhere (private-packages.ts).
   */
  privateIndex?: PrivateIndexEntry[];
  /** PyPI: `--extra-index-url` indexes a requirements file adds beside pypi.org (not public ones). */
  extraIndexes?: Array<{ file: string; index: string }>;
  /**
   * PyPI: requirements files whose `--index-url`, extra index or find-links location is not public,
   * with the option: pip may fetch any name of that install from it (pre-publish round 10, W4).
   * `indexUnknown`: set instead when an include of the file was not read, so the index is not known
   * (the whole reason; `setting` is then the include). `through`: set when the file wrote the location with a
   * `${NAME}` read from this server's environment; `registry` is then the location as written, and this holds
   * what it reads as here for the declared-mirror decision only (PrivateIndexEntry.through). `unrecordedOnly`: the
   * option says nothing of a package whose index the lockfile records; it stands for one that is not installed yet (a
   * source a Pipfile.lock lists, with no Pipfile beside it).
   */
  registryWide?: Array<{ file: string; registry: string; setting: string; indexUnknown?: string; through?: EnvExpanded; unrecordedOnly?: true }>;
  /**
   * PyPI: the include files read (or looked for, inside the folder this server reads) for their
   * index options, beyond `source` and `extraSources`: a change to any of them changes which names
   * are private, so the resolution watches them (resolveGroupSteps).
   */
  inputs?: string[];
  /**
   * PyPI: every file read records the index each package came from (uv.lock, poetry.lock,
   * Pipfile.lock), so the configured indexes need not be judged for them. Not set when a pdm.lock
   * (which records none) or a requirements file was read (R8, B4).
   */
  indexRecorded?: true;
  /** PyPI: what a requirements file here that is damaged, or the files beside one past its size, say of where names come from (HeardNames). */
  heard?: HeardNames;
  /**
   * npm aliases the lockfile installs at the top level: the name the manifest
   * declares (`my-lodash`) to the registry package it is (`lodash`).
   */
  aliases?: Map<string, string>;
  /**
   * npm family: every copy a manifest of this lockfile declares, the project's own or a workspace
   * member's, as the lockfile resolves it. Such a copy is a direct dependency wherever it is declared.
   */
  declared?: DeclaredDependency[];
  /**
   * Set when the reader graded the scope of every copy itself (an npm-family lockfile whose runtime
   * roots it could read). A copy it left ungraded is then of unknown scope even when a manifest
   * lists the name under devDependencies: a runtime path to it could not be ruled out.
   */
  scopeGraded?: true;
  /**
   * PyPI: requirement names with no exact version anywhere in this directory
   * (`pydantic>=2.0.0`, a bare `requests`), by the file that lists them.
   * There is no installed version to ask about, so they are not checked.
   */
  unpinned?: UnpinnedRequirements[];
}

/** A copy the project's own manifests declare (see VersionSource.declared). */
export interface DeclaredDependency {
  /** The registry package (an alias is named by the package behind it). */
  name: string;
  version: string;
  /** True when a `dependencies`, `optionalDependencies` or `peerDependencies` section declares it anywhere; false when only `devDependencies` do. */
  runtime: boolean;
}

/** A dependency that is not a registry release (see VersionSource.uncheckable). */
export interface UncheckableDependency {
  name: string;
  /** The version its own manifest states, when the lockfile records one. It is not a registry release of that version. */
  version: string | null;
  kind: "git" | "url" | "file";
  /** Absolute path of the lockfile or requirements file that names it. */
  file: string;
}

/** Requirements with no pinned version, per file (see VersionSource.unpinned). */
export interface UnpinnedRequirements {
  /** Absolute path. */
  file: string;
  names: string[];
}

/** A lockfile that exists but could not be read, or not all of it, or that disagrees with the one that was read. */
export interface LockfileProblem {
  /** Absolute path. */
  file: string;
  /** Why, in words ("merge-conflict markers", "invalid JSON: ..."). */
  error: string;
  /**
   * Set when the file WAS read except for this many entries (a yarn.lock line
   * past the length cap): a partial read, not an unreadable file.
   */
  skipped?: number;
  /**
   * Set when the file was read but not to its end: truncated or damaged. How
   * many entries were lost is not known (`skipped`, when set, is a lower bound).
   */
  partial?: true;
  /**
   * Set when nothing is wrong with reading: another lockfile in the same
   * directory was read instead, and this one pins a different set (or could
   * not be compared). One of the two is stale; the scan cannot tell which.
   */
  conflict?: true;
  /** Set for a requirements include refused because it points outside the project (B-11): a policy, not damage. */
  refused?: true;
  /**
   * Set when the file holds git merge-conflict markers: it was not read (but see `agreed`), and coverage lists
   * it as not scanned (reason `merge_conflict`), never as unreadable or partial.
   */
  mergeConflict?: true;
  /**
   * Set with `mergeConflict` where `error` says what was read of the file: for a requirements file whose sides were read each
   * by itself, how many pins both agree on (those were checked, and what the sides pin differently was not); for a settings
   * file, 1.
   */
  agreed?: number;
  /**
   * Set when the file was read whole but not compared with the package.json files that declare
   * its dependencies (a declared name with no entry may be a workspace member, and the member list
   * could not be read whole): not damage, and nothing in the file was left unread.
   */
  notCrossChecked?: true;
  /**
   * Set with `partial` for a file that is whole as far as it goes and only lacks what its manifest
   * declares (written before the manifest changed, or cut cleanly between two entries): worded as
   * older than its manifest, not as read up to damage.
   */
  behindManifest?: true;
  /**
   * Set with `partial` for a file read whole in which an entry another package needs is missing (a
   * package named as a dependency with no entry of its own): worded as that, never as read up to a
   * cut (review of the 2026-11-25 fix round, item 5).
   */
  interior?: true;
  /** The ecosystem whose resolution reported it (stamped by resolveVersionSource), for ecosystem_filter. */
  ecosystem?: string;
}

/**
 * A lockfile read, but not all of what it should hold: what was read was checked, the rest was
 * not. `missing` is a lower bound on the entries lost. `behindManifest` is for a file that is
 * whole as far as it goes and only lacks what the manifest beside it declares (cut cleanly
 * between two entries, or written before the manifest changed).
 */
export function partialRead(file: string, reason: string, missing = 0, behindManifest: boolean | "interior" = false): LockfileProblem {
  const consequence =
    behindManifest === "interior"
      ? "The whole file was read and what it holds was checked; what the missing entries would install was not: regenerate the lockfile"
      : behindManifest
        ? "What it holds was checked; the dependencies it does not hold were not: regenerate the lockfile"
        : "It was read up to the damage only, so the packages after it were not checked: regenerate the lockfile";
  const kind = behindManifest === "interior" ? { interior: true as const } : behindManifest ? { behindManifest: true as const } : {};
  return { file, partial: true, ...(missing > 0 ? { skipped: missing } : {}), ...kind, error: `${reason}. ${consequence}` };
}

/** `could not be read (<the system's reason>)`: the wording for a file that exists and cannot be opened. */
export function unreadableReason(error: unknown): string {
  return `could not be read (${error instanceof Error ? error.message.slice(0, 160) : String(error).slice(0, 160)})`;
}

/** What a folder's files say of names when one of them is not read as its tool reads it: for withholding them, never for a version to check. */
export interface HeardNames {
  /** The file that is not read, why (completing "<file> ..."), and what to do. */
  file: string;
  reason: string;
  remedy: string;
  /** The packages they take from a source that is not public. */
  entries: PrivateIndexEntry[];
  /** Every package they name. */
  names: string[];
  /** The requirements options that make each of those private. */
  wide: NonNullable<VersionSource["registryWide"]>;
  /** More text is in them than is read through: any PyPI name may be one of theirs. */
  past?: true;
}

export type SourceKind = "lockfile" | "manifest" | "declared_ranges";

export function emptySource(): VersionSource {
  return { versions: new Map(), instances: [], source: null, kind: null };
}

/**
 * Collects instances deduplicated by name@version. A copy seen as runtime
 * anywhere stays runtime; dev is only claimed when every sighting says dev,
 * and unknown when any sighting does not say.
 */
export class InstanceSet {
  private byKey = new Map<string, PackageInstance>();

  /** `key` is `${name}\0${version}`, passed when the caller holds it already: one string per instance, not two (pre-publish round 10, W9). */
  add(name: string, version: string, dev?: boolean, key = `${name}\0${version}`): void {
    const existing = this.byKey.get(key);
    if (!existing) {
      this.byKey.set(key, dev === undefined ? { name, version } : { name, version, dev });
      return;
    }
    if (existing.dev === undefined || dev === undefined) delete existing.dev;
    else existing.dev = existing.dev && dev;
  }

  get size(): number {
    return this.byKey.size;
  }

  toArray(): PackageInstance[] {
    return [...this.byKey.values()];
  }
}

export function found(
  versions: Map<string, string>,
  instances: InstanceSet | PackageInstance[],
  source: string,
  kind: SourceKind,
  extra: Pick<VersionSource, "extraSources" | "ranges" | "direct" | "uncheckable" | "aliases" | "unpinned" | "problems" | "privateIndex" | "extraIndexes" | "registryWide" | "inputs" | "indexRecorded" | "declared" | "scopeGraded"> = {},
): VersionSource {
  return {
    versions,
    instances: Array.isArray(instances) ? instances : instances.toArray(),
    source,
    kind,
    ...extra,
  };
}
