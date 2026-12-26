// SPDX-License-Identifier: Apache-2.0
/**
 * Per-release registry metadata, normalised across npm, crates.io, PyPI and Go.
 *
 * `dependency_check` judges ONE proposed version against the one installed
 * (or, for a new dependency, against the previous release on the same line).
 * That needs facts the version-freshness readers never kept: when each release
 * was published, who/what published it, whether it runs install scripts, and
 * which runtime dependencies it pulls in. Both registry readers project their
 * raw responses into this shape so the signal logic never sees a registry's
 * wire format.
 *
 * Privacy: every npm, crates.io and PyPI request behind this shape carries
 * the package NAME only; versions are selected locally from the full release
 * list. The Go module proxy lists versions without dates, so a Go release's
 * date is read from its own `/@v/<version>.info` (the proxy `go get` itself
 * downloads from), for the versions being judged only.
 */

/**
 * Publish trust of one release.
 * 2 = published by a registry-verified trusted publisher (npm
 *     `_npmUser.trustedPublisher`, crates.io `trustpub_data`).
 * 1 = carries a provenance attestation (npm `dist.attestations`).
 * 0 = neither: a token / hand publish.
 */
export type TrustLevel = 0 | 1 | 2;

export interface ReleaseRecord {
  version: string;
  /** ISO publish time, or null when the registry does not say. PyPI: the release's first file. */
  publishedAt: string | null;
  /**
   * PyPI: the upload time of the release's newest file, when it was uploaded more than 10 minutes
   * after its first (`publishedAt`; pypi-releases.ts FILE_ADDED_AFTER_MS: an sdist and its wheels,
   * minutes apart, are one upload). A publish token can add a file (a wheel for a platform or Python
   * the release did not have, which pip prefers over the sdist) to any release, and that file is
   * installed like a new release: the release-age hold dates the release by it (heldSince; review 6,
   * R6-5), never lets it through as a fix (review 7, R7-1d), and while it is inside the hold the
   * release still holds a young one back without standing in for it (R7-1). Absent elsewhere.
   */
  newestFileAt?: string;
  /**
   * PyPI: the upload time of one of the release's files does not read, so the release is not dated
   * (`publishedAt` null; pypi-releases.ts, review 10, R10M39): that file could have been added today.
   * The answer says so (review 12, R12-3). Absent elsewhere.
   */
  fileTimeUnread?: true;
  /**
   * PyPI, with `fileTimeUnread`: the upload time of the newest file whose time does read. Inside the
   * hold, it makes the release inside it whatever the other file's time (review 14, H2): `to` waits
   * and a neighbour is not settled. Absent elsewhere.
   */
  newestReadFileAt?: string;
  /**
   * Go: the version's commit time, set when the proxy first stored the version later than that
   * (`publishedAt` is then the time it was stored: go-releases.ts), and when the read that says
   * when it was stored failed (`publishedAt` is then null: the commit time is no publish time).
   * Absent elsewhere.
   */
  committedAt?: string;
  trust: TrustLevel;
  /** Human label for the trust evidence, e.g. "trusted publisher (github)". */
  trustEvidence: string;
  /** npm: install-time lifecycle scripts declared (preinstall/install/postinstall, or a gypfile). Null elsewhere. */
  installScripts: string[] | null;
  /** npm deprecation message, or null. */
  deprecated: string | null;
  /**
   * crates.io / PyPI: yanked (PyPI: every file of the release). npm: unpublished
   * (listed in `time` but gone from `versions`). Go: retracted by a `retract`
   * directive in the module's latest go.mod.
   */
  withdrawn: "yanked" | "unpublished" | "retracted" | null;
  /** Runtime dependency NAMES (npm dependencies + optionalDependencies; crates normal + build). Null when unknown or not read (PyPI, Go). */
  dependencies: string[] | null;
  /**
   * PyPI: the Python versions the release supports (its files' `requires_python`, PEP 440); null
   * when it declares none. Absent elsewhere, and where it was not read.
   */
  requiresPython?: string | null;
  /** PyPI: the release declares a Python requirement that does not read as a specifier. */
  requiresPythonUnreadable?: true;
  /** PyPI: its files declare different readable requirements; it supports a Python any of them admits (project-python.ts). */
  requiresPythonAny?: string[];
}

/** The registries dependency_check reads. */
export type CheckEcosystem = "npm" | "crates.io" | "PyPI" | "Go";

export interface PackageReleaseIndex {
  ecosystem: CheckEcosystem;
  name: string;
  /** When the package itself was first published, or null. */
  createdAt: string | null;
  releases: Record<string, ReleaseRecord>;
  /**
   * npm: the `latest` dist-tag. A package whose latest release is deprecated
   * withdraws no deprecated release (withdrawn-releases.ts). Absent elsewhere.
   */
  latest?: string | null;
  /**
   * Go: the module is deprecated by its author (a "Deprecated:" comment on the `module` directive of
   * the newest release's go.mod, go-releases.ts parseModuleDeprecation): every release of the module
   * path, not one. `message` is third-party text, sanitised; quoted wherever it is shown.
   */
  moduleDeprecated?: { message: string; in: string | null };
  /**
   * Go: the module was renamed. The go.mod of its newest listed version (`in`) declares another
   * module path (`to`, a module path: go-releases.ts goModModulePath). The versions whose own go.mod
   * still declares this path install as before; `in` itself does not (the go command refuses it).
   */
  moduleRenamed?: { to: string; in: string };
  /**
   * crates.io: the release list was read in part (paging stopped once the versions asked about were
   * seen), so it is not every published release. The release-age hold's ruling is not shown on it
   * (dependency-check-hold.ts L2; review 6, R6-3): a settled release below the pages read can take a
   * young release's place. Absent when the list is whole.
   */
  partial?: true;
}

/**
 * When a release last changed, for the release-age hold: its publish time, or (PyPI) its newest
 * file's upload time when that is later (ReleaseRecord.newestFileAt). Null when neither is given.
 */
export function heldSince(release: Pick<ReleaseRecord, "publishedAt" | "newestFileAt"> | undefined): string | null {
  if (!release) return null;
  const first = release.publishedAt;
  const newest = release.newestFileAt;
  if (!newest || !Number.isFinite(Date.parse(newest))) return first;
  if (!first || !Number.isFinite(Date.parse(first))) return first;
  return Date.parse(newest) > Date.parse(first) ? newest : first;
}

/** A read this server did not make because its own request limit for that registry was reached (rate-limiter.ts). */
export interface OwnLimitRefusal {
  /** The registry the limit is for, as a sentence names it ("the Go proxy"). */
  registry: string;
  /** Whole seconds until the read could be made. */
  retryAfterSeconds: number;
}

/**
 * The outcome of one registry read: data, a definite "no such package", or "could not reach it".
 * `ownLimit`: the read was never sent, this server's own limit held it back (the registry is not at
 * fault). `withdrawalsUnread`: the release list was read but the file that lists its withdrawals
 * (Go: the newest go.mod's `retract` directives) was not, named here; no release is judged then.
 */
export type RegistryLookup<T> =
  | { status: "ok"; data: T }
  | { status: "not_found"; detail: string }
  | { status: "unreachable"; detail: string; ownLimit?: OwnLimitRefusal; withdrawalsUnread?: string };

/**
 * One requirement a release declares on another package of its registry: a crates.io dependency
 * (sparse index), a PyPI `requires_dist` entry, or a `require` line of a Go release's go.mod.
 * Both strings are registry identifiers a reader has validated, never free text.
 */
export interface ReleaseRequirement {
  /** The required package, crate or module. */
  name: string;
  /** The requirement as published: a Cargo requirement, a PEP 440 specifier set ("" admits any release), or for Go the minimum version. */
  spec: string;
  /** Go: the line is marked `// indirect`. */
  indirect?: true;
  /** PyPI: an environment marker (Python version, platform) decides whether it is installed. */
  conditional?: true;
  /** PyPI: that marker in canonical PEP 508 form (pep508-marker.ts); absent when it did not parse. */
  marker?: string;
}

/** What one release requires, as its registry publishes it. */
export interface ReleaseRequirements {
  requirements: ReleaseRequirement[];
  /**
   * Declared requirements that are not a package of this registry with a readable version
   * requirement (a direct URL, another registry, a name or requirement that is not one): never
   * judged, and counted so an answer can say so.
   */
  unreadable: number;
}

/** What dependency_check needs from a registry. Live readers and test fakes both implement it. */
export interface ReleaseMetadataSource {
  /**
   * What one published release requires (crates.io, PyPI, Go): the dependencies an install of it
   * brings in. Absent on a source that does not read them (npm: the packument's held specs,
   * held-dependencies.ts). `not_found`: the registry does not serve that release.
   */
  getRequirements?(name: string, version: string): Promise<RegistryLookup<ReleaseRequirements>>;
  /**
   * The package's release index. `wanted` names the versions the caller is
   * about to read; a reader that pages (crates.io) may stop once it has them
   * and the release just below `wanted[0]` on its line.
   */
  getReleases(name: string, wanted: string[]): Promise<RegistryLookup<PackageReleaseIndex>>;
  /** When a package was first published (for a newly introduced transitive dependency). */
  getCreatedAt(name: string): Promise<RegistryLookup<string | null>>;
}
