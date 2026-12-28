// SPDX-License-Identifier: Apache-2.0
/**
 * Network sources for `upgrade_impact`: registry version index, the target
 * version's changelog (read from its registry archive) and OSV advisories.
 *
 * Hosts: the package's own registry (registry.npmjs.org; crates.io +
 * static.crates.io; pypi.org + files.pythonhosted.org; proxy.golang.org) and
 * api.osv.dev; and, since 6.7.0 by default (Decision 34 item 4, superseding
 * Decision 1 option A), GitHub for the repository the registry names, when
 * the archive's changelog does not cover the range or a major upgrade looks
 * for guides (github-client.ts; FOURDA_GITHUB_CHANGELOG=false turns it off).
 * Every request goes through `UpgradeNet`, which records the host so
 * `_meta.sources` is a fact, not a claim, and which tests replace with a
 * fake fetch.
 *
 * Request budget per call: index (1) + archive (1) + OSV for from/to (2) = 4,
 * each cached (index 6 h, parsed changelog and guides 7 d, OSV 1 h); a major
 * upgrade adds the target's dependency list (1) and the registry entries of
 * dependencies that cross a major with it (upgrade-related.ts). The npm
 * packument is large (vite's is ~39 MB, measured 2026-10-02), so only a
 * reduced index is cached — never the raw document.
 */

import { compareVersionPrecedence, parseSemverPrecedence } from "./semver-precedence.js";
import { osvAdvisoryId, quoteThirdParty, thirdPartyTimestamp, thirdPartyUrl, URL_MAX } from "../untrusted-text.js";
import { isMalwareRecord } from "./malware.js";
import { ArchiveError, defaultFetch, displayArchivePath, fetchArchiveBytes, gunzipArchive, readTarTextFiles, stoppedAtLimit, type FetchFn } from "./package-archive.js";
import { isGuidePath, upgradeSectionsOf } from "./upgrade-guides.js";
import { isChangelogByContent } from "./raw-retrieval.js";
import { registryEchoedName, registryVersionText } from "./registry-fields.js";
import { ANOTHER_PACKAGE, namesAnotherPackage } from "./document-name.js";
import { CHANGELOG_INCOMPLETE_NOTE, CHANGELOG_PARSER_VERSION, findChangelogFile, isChangelogName, parseChangelogWithin, type ChangelogSection, type VersionOrder } from "./changelog.js";
import { compareVersions, isComparable } from "./version-compare.js";
import { isPrereleaseVersion } from "./osv-ranges.js";
import { looksLikeZip, readZipRootTextFiles, readZipTextFiles } from "./zip-archive.js";
import { loadPypiIndex, normalizePypiName, PYPI_NAME } from "./upgrade-pypi.js";
import { GO_MODULE, goZipUrl, loadGoIndex } from "./upgrade-go.js";
import { heldSpecsOf } from "./held-dependencies.js";
import { lastLineEndIn } from "../text-runs.js";

export type UpgradeEcosystem = "npm" | "crates.io" | "PyPI" | "Go";
export const UPGRADE_ECOSYSTEMS: readonly UpgradeEcosystem[] = ["npm", "crates.io", "PyPI", "Go"];

/** Version order for an ecosystem: semver precedence (npm, crates.io, Go without its `v`), PEP 440 (PyPI). Null = unreadable. */
export function versionOrder(ecosystem: UpgradeEcosystem): VersionOrder {
  if (ecosystem === "npm" || ecosystem === "crates.io") return compareVersionPrecedence;
  return (a, b) => (isComparable(a, ecosystem) && isComparable(b, ecosystem) ? compareVersions(a, b, ecosystem) : null);
}

/** Readable as a version in this ecosystem. */
export function isReadableVersion(version: string, ecosystem: UpgradeEcosystem): boolean {
  if (ecosystem === "npm" || ecosystem === "crates.io") return parseSemverPrecedence(version) !== null;
  return version !== "0" && isComparable(version, ecosystem);
}

/** A prerelease in this ecosystem's own terms (PEP 440 `a`/`b`/`rc`/`.dev`; semver `-x`; a Go pseudo-version). */
export function isPrerelease(version: string, ecosystem: UpgradeEcosystem): boolean {
  if (ecosystem === "npm" || ecosystem === "crates.io") return (parseSemverPrecedence(version)?.prerelease.length ?? 0) > 0;
  return isPrereleaseVersion(version, ecosystem);
}

/** Package-name identity: crates.io folds `-`/`_`, PyPI normalises per PEP 503, npm and Go are exact. */
export function sameUpgradeName(a: string, b: string, ecosystem: string): boolean {
  if (ecosystem === "crates.io") return a.replace(/-/g, "_") === b.replace(/-/g, "_");
  if (ecosystem === "PyPI") return normalizePypiName(a) === normalizePypiName(b);
  return a === b;
}

/** crates.io refuses API requests without a descriptive User-Agent. */
export const CRATES_USER_AGENT = "4da-mcp-server (https://4da.ai; upgrade_impact)";

const INDEX_TTL = 6 * 3600;
const CHANGELOG_TTL = 7 * 86_400;
const INCOMPLETE_TTL = 3600;
const INCOMPLETE_NOTE = CHANGELOG_INCOMPLETE_NOTE;
const OSV_TTL = 3600;
const CACHE_SOURCE = "upgrade-impact";
const INDEX_TIMEOUT_MS = 30_000;
const OSV_TIMEOUT_MS = 10_000;

export interface PublishedVersion {
  version: string;
  published: string | null;
  deprecated?: string;
  yanked?: boolean;
  /** Archive URL (npm `dist.tarball`, PyPI sdist); crates and Go archives are derived from name + version. */
  tarball?: string;
}

export interface RegistryIndex {
  /** The registry's canonical spelling (crates.io folds `-`/`_`). */
  name: string;
  ecosystem: UpgradeEcosystem;
  versions: PublishedVersion[];
  repository: string | null;
  /** Links the project itself labels as its changelog (PyPI `project_urls`). */
  changelogLinks?: string[];
  /** npm: releases listed in `time` that the registry no longer serves (unpublished). */
  unpublished?: string[];
  /**
   * npm: per release, the dependencies it exact-pins or narrowly ranges (held-dependencies.ts
   * heldSpecsOf); a release that holds none is absent. Installing the target installs them, so
   * upgrade_impact judges them too (pre-publish round 10, W6: express 4.21.2 pins qs 6.13.0).
   */
  heldSpecs?: Record<string, Record<string, string>>;
}

export interface ChangelogResult {
  found: boolean;
  file?: string;
  sections?: ChangelogSection[];
  reason?: string;
  /** Where the sections came from: the registry archive, the changelog file in the repository, GitHub releases, or a changelog file a PyPI project links. */
  source?: "archive" | "repository-file" | "github-releases" | "github-file";
  /** The page the sections were read from (repository file, releases page, linked file). */
  url?: string;
  /** The document's text as fetched, when it came from the repository: returned raw when it cannot be split by version. */
  rawText?: string;
  /** Where the changelog was found when not at the archive root (a documentation folder, per-release notes files). */
  note?: string;
  /** Present when the changelog was not read to its end (changelog.ts parseChangelogWithin). */
  incomplete?: string;
}

/** The cache surface used here; `LiveCache` satisfies it. */
export interface UpgradeCache {
  get<T>(key: string): T | null;
  set(key: string, data: unknown, source: string, ttlSeconds: number): void;
}

/** Network + cache seam. `contacted` collects every host actually requested. */
export interface UpgradeNet {
  fetch: FetchFn;
  cache: UpgradeCache | null;
  contacted: Set<string>;
}

export function createUpgradeNet(cache: UpgradeCache | null, fetchFn: FetchFn = defaultFetch): UpgradeNet {
  const contacted = new Set<string>();
  return {
    contacted,
    cache,
    fetch: (url, init, timeoutMs) => {
      contacted.add(new URL(url).host);
      return fetchFn(url, init, timeoutMs);
    },
  };
}

const NPM_NAME = /^(?:@[a-z0-9-~][a-z0-9-._~]*\/)?[a-z0-9-~][a-z0-9-._~]*$/i;
const CRATE_NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;

export function isValidPackageName(name: string, ecosystem: UpgradeEcosystem): boolean {
  switch (ecosystem) {
    case "npm":
      return NPM_NAME.test(name) && name.length <= 214;
    case "crates.io":
      return CRATE_NAME.test(name);
    case "PyPI":
      return PYPI_NAME.test(name);
    case "Go":
      return GO_MODULE.test(name) && name.length <= 300 && !name.split("/").some((p) => p === "." || p === "..");
  }
}

async function cached<T>(net: UpgradeNet, key: string, ttl: number, load: () => Promise<T>): Promise<T> {
  const hit = net.cache?.get<T>(key);
  if (hit !== null && hit !== undefined) return hit;
  const value = await load();
  net.cache?.set(key, value, CACHE_SOURCE, ttl);
  return value;
}

interface NpmPackument {
  name?: string;
  versions?: Record<string, { deprecated?: unknown; dist?: { tarball?: string }; dependencies?: Record<string, unknown>; optionalDependencies?: Record<string, unknown> }>;
  time?: Record<string, string>;
  repository?: unknown;
}

interface CratesCrateResponse {
  crate?: { name?: string; repository?: string | null };
  versions?: Array<{ num?: string; created_at?: string; yanked?: boolean }>;
}

function repositoryUrl(repo: unknown): string | null {
  const raw = typeof repo === "string" ? repo : repo && typeof repo === "object" && typeof (repo as { url?: unknown }).url === "string" ? (repo as { url: string }).url : null;
  if (raw === null) return null;
  // The publisher's words: a repository is a short URL or `owner/repo`, never 5,000 characters or
  // a line break with text after it (r7: both came back whole in release_notes_url and
  // github_fallback.how_to_enable). Anything else names no repository.
  const trimmed = raw.trim();
  // eslint-disable-next-line no-control-regex
  if (trimmed === "" || trimmed.length > URL_MAX || /[\s\u0000-\u001f\u007f-\u009f]/.test(trimmed)) return null;
  return trimmed;
}

async function loadNpmIndex(net: UpgradeNet, name: string): Promise<RegistryIndex | null> {
  const url = `https://registry.npmjs.org/${name.replaceAll("/", "%2F")}`;
  const res = await net.fetch(url, { headers: { Accept: "application/json" } }, INDEX_TIMEOUT_MS);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`npm registry HTTP ${res.status} for ${name}`);
  const doc = (await res.json()) as NpmPackument;
  // Another package's document is no version list of this one (document-name.ts): a failed read, never kept.
  if (namesAnotherPackage("npm", name, doc?.name)) throw new Error(`npm registry ${ANOTHER_PACKAGE} (asked for ${name})`);
  const versions = Object.entries(doc.versions ?? {}).map(([version, meta]) => {
    const entry: PublishedVersion = { version, published: doc.time?.[version] ?? null };
    if (typeof meta.deprecated === "string" && meta.deprecated) entry.deprecated = quoteThirdParty(meta.deprecated) || "deprecated";
    if (meta.dist?.tarball) entry.tarball = meta.dist.tarball;
    return entry;
  });
  // Releases npm lists in `time` but no longer serves: unpublished (chalk 5.6.1, the September 2025
  // hijack). A refusal to analyse one says so instead of "not published" (r7).
  const served = new Set(Object.keys(doc.versions ?? {}));
  const unpublished = Object.keys(doc.time ?? {}).filter((v) => v !== "created" && v !== "modified" && !served.has(v) && parseSemverPrecedence(v) !== null);
  const heldSpecs: Record<string, Record<string, string>> = {};
  for (const [version, meta] of Object.entries(doc.versions ?? {})) {
    const held = heldSpecsOf(meta?.dependencies, meta?.optionalDependencies);
    if (Object.keys(held).length > 0) heldSpecs[version] = held;
  }
  return { name: doc.name ?? name, ecosystem: "npm", versions, repository: repositoryUrl(doc.repository), heldSpecs, ...(unpublished.length > 0 ? { unpublished } : {}) };
}

async function loadCratesIndex(net: UpgradeNet, name: string): Promise<RegistryIndex | null> {
  const url = `https://crates.io/api/v1/crates/${encodeURIComponent(name)}`;
  const headers = { Accept: "application/json", "User-Agent": CRATES_USER_AGENT };
  const res = await net.fetch(url, { headers }, INDEX_TIMEOUT_MS);
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`crates.io HTTP ${res.status} for ${name}`);
  const doc = (await res.json()) as CratesCrateResponse;
  if (namesAnotherPackage("crates.io", name, doc?.crate?.name)) throw new Error(`crates.io ${ANOTHER_PACKAGE} (asked for ${name})`);
  const versions = (doc.versions ?? [])
    .filter((v): v is { num: string; created_at?: string; yanked?: boolean } => typeof v.num === "string")
    .map((v) => {
      const entry: PublishedVersion = { version: v.num, published: v.created_at ?? null };
      if (v.yanked) entry.yanked = true;
      return entry;
    });
  return { name: doc.crate?.name ?? name, ecosystem: "crates.io", versions, repository: repositoryUrl(doc.crate?.repository) };
}

/** Registry index with versions in ascending precedence order (unreadable versions dropped). Null = unknown package. */
export async function getRegistryIndex(
  net: UpgradeNet,
  ecosystem: UpgradeEcosystem,
  name: string,
): Promise<RegistryIndex | null> {
  const keyName =
    ecosystem === "crates.io" ? name.replace(/-/g, "_") : ecosystem === "PyPI" ? normalizePypiName(name) : name;
  // v2 (r7): npm indexes carry `unpublished`, and `repository` is held to a URL's shape and length.
  // v3 (pre-publish round 10, W6): npm indexes carry `heldSpecs`; a v2 entry has none, which would read as "holds nothing".
  // v4 (pre-publish round 10, W13): `heldSpecs` carry wide ranges and npm aliases; a v3 entry misses them.
  const key = `upgrade-impact:index:v4:${ecosystem}:${keyName}`;
  const index = await cached(net, key, INDEX_TTL, () => {
    switch (ecosystem) {
      case "npm":
        return loadNpmIndex(net, name);
      case "crates.io":
        return loadCratesIndex(net, name);
      case "PyPI":
        return loadPypiIndex(net, name);
      case "Go":
        return loadGoIndex(net, name);
    }
  });
  if (!index) return null;
  const order = versionOrder(ecosystem);
  // Held to their shapes here, where fresh and cached indexes both pass: a version is a version,
  // a publication time is a date, and the package is the one that was asked for.
  const versions = index.versions
    .filter((v) => registryVersionText(v.version) !== null && isReadableVersion(v.version, ecosystem))
    .map((v) => ({ ...v, published: thirdPartyTimestamp(v.published) || null }))
    .sort((a, b) => order(a.version, b.version) ?? 0);
  // crates.io answers `serde_json` for `serde-json` and PyPI its own capitalisation; a document
  // that names a different package redirects neither the advisory lookup nor the cache row.
  const canonical = registryEchoedName(
    name,
    index.name,
    (n) => isValidPackageName(n, ecosystem),
    (a, b) => (ecosystem === "crates.io" ? sameUpgradeName(a.toLowerCase(), b.toLowerCase(), ecosystem) : sameUpgradeName(a, b, ecosystem)),
  );
  return { ...index, name: canonical, versions };
}

const ARCHIVE_HOSTS = new Set(["registry.npmjs.org", "static.crates.io", "files.pythonhosted.org", "proxy.golang.org"]);

/** The registry archive URL for one version, or null when it is not on the package's own registry. */
export function archiveUrl(index: RegistryIndex, version: PublishedVersion): string | null {
  const url =
    index.ecosystem === "crates.io"
      ? `https://static.crates.io/crates/${index.name}/${index.name}-${version.version}.crate`
      : index.ecosystem === "Go"
        ? goZipUrl(index.name, version.version)
        : version.tarball;
  if (!url) return null;
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && ARCHIVE_HOSTS.has(parsed.host) ? url : null;
  } catch {
    return null;
  }
}

/** Cache key of one version's parsed changelog; it carries CHANGELOG_PARSER_VERSION. */
export function changelogCacheKey(ecosystem: string, name: string, version: string): string {
  return `upgrade-impact:changelog:p${CHANGELOG_PARSER_VERSION}:${ecosystem}:${name}:${version}`;
}

/** What one version's registry archive holds for upgrade_impact: its changelog, its guides, where it was built from. */
export interface ArchiveDocs {
  changelog: ChangelogResult;
  /** Migration / upgrade guides (upgrade-guides.ts isGuidePath), path below the package root. */
  guides: Array<{ path: string; text: string }>;
  /** crates.io `.cargo_vcs_info.json`: the commit the crate was packaged from and its directory in the repository. */
  vcs: { sha: string; dir: string } | null;
  /** The archive could not be read at all (network): guides and vcs are unknown, not absent. */
  unread?: boolean;
  /**
   * Text files at the root or in a docs folder that are changelogs by name or by content (they name
   * two or more versions of the package: jwx `Changes`, `Changes-v2.md`; H4), whether or not the
   * parser can split them. resolveChangelog returns the range's raw text of those it cannot split.
   */
  documents?: Array<{ path: string; text: string }>;
  /** PyPI: the import names the archive shows (`*.egg-info/top_level.txt`, else its top-level packages). */
  pyTopLevel?: string[];
}

/** Guide text kept per archive, in all (the parsed form is cached for a week). */
const MAX_GUIDE_TEXT = 2 * 1024 * 1024;

/** Archive docs cache key: carries the guide reader's version as the changelog key carries the parser's. */
function archiveDocsKey(ecosystem: string, name: string, version: string): string {
  return `upgrade-impact:archive-docs:g5:${ecosystem}:${name}:${version}`;
}

/** The documentation-folder pass reads many small files (Django ships one notes file per release). */
const DEEPER_LIMITS = { files: 200, bytes: 8 * 1024 * 1024 };
const DOC_DIR = /^(?:doc|docs|documentation|doc-src|site)$/i;
const NOTES_DIR = /^(?:releases?|release[-_]?notes|changelogs?|changes|news|whatsnew)$/i;
const NOTES_EXT = /\.(?:rst|txt|md|markdown)$/i;

/** A changelog-named file below a documentation folder, at most four levels down (`doc/changelog.rst`, `doc/en/changelog.rst`). */
export function isDocChangelogPath(rel: string): boolean {
  const parts = rel.split("/").filter(Boolean);
  if (parts.length < 2 || parts.length > 4 || !DOC_DIR.test(parts[0])) return false;
  const base = parts[parts.length - 1];
  return isChangelogName(base) || /^(?:changelog|changes|history|news|release[-_]?notes)\.(?:rst|md|txt|markdown)$/i.test(base);
}

/**
 * The version a per-release notes file names (`docs/releases/4.0.txt` -> 4.0), when it sits in a
 * release-notes folder and is not newer than the target; only the target's major and the two
 * before it are read (the folder can hold hundreds). Null otherwise.
 */
export function releaseNotesVersion(rel: string, target: string): string | null {
  const v = anyReleaseNotesVersion(rel);
  if (!v) return null;
  const t = /^v?(\d+)/.exec(target);
  const major = Number(v.split(".")[0]);
  if (!t || major > Number(t[1]) || major < Number(t[1]) - 2) return null;
  return v;
}

/**
 * Per-release notes files as one changelog, newest first: each file is that release's section, its
 * own titles read as sub-headings (Django `docs/releases/4.0.txt`, Pillow `docs/releasenotes/10.0.0.rst`).
 */
export function releaseNotesSections(notes: Array<{ text: string; version: string }>, ecosystem: UpgradeEcosystem): { sections: ChangelogSection[]; complete: boolean } {
  const order = versionOrder(ecosystem);
  const sections: ChangelogSection[] = [];
  const deadline = Date.now() + 3000;
  let complete = true;
  for (const n of notes) {
    if (Date.now() > deadline) {
      complete = false;
      break;
    }
    const parsed = parseChangelogWithin(`# ${n.version}\n\n${notesAsSubheadings(n.text)}`);
    sections.push({ version: n.version, date: null, entries: parsed.sections.flatMap((s) => s.entries) });
  }
  sections.sort((a, b) => order(b.version, a.version) ?? 0);
  return { sections, complete };
}

/**
 * One release's notes file with its reStructuredText titles as Markdown sub-headings (`##` and deeper,
 * in the order the adornments first appear), and its own title (the version, "Django 4.0 release
 * notes") dropped: a title that names a version would otherwise open a section of its own and leave
 * the changes under "Backwards Incompatible Changes" outside any release (Pillow 10.0.0.rst).
 */
export function notesAsSubheadings(text: string): string {
  const lines = simpleTablesAsRows(text.replace(/\r\n?/g, "\n")).split("\n");
  const ADORN = /^([=\-~^"'`#*+:._])\1{2,}\s*$/;
  const levels: string[] = [];
  const out: string[] = [];
  let titled = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const over = ADORN.test(line) && i + 2 < lines.length && lines[i + 1].trim() !== "" && ADORN.test(lines[i + 2]) && lines[i + 2].trim()[0] === line.trim()[0];
    const under = !ADORN.test(line) && line.trim() !== "" && i + 1 < lines.length && ADORN.test(lines[i + 1]) && lines[i + 1].trim().length >= Math.min(3, line.trim().length);
    if (!over && !under) {
      out.push(line);
      continue;
    }
    const title = over ? lines[i + 1].trim() : line.trim();
    const key = `${over ? "o" : "u"}${(over ? line : lines[i + 1]).trim()[0]}`;
    if (!levels.includes(key)) levels.push(key);
    i += over ? 2 : 1;
    // The file's own title: the first heading when it names the version or says "release notes".
    if (!titled && (/^v?\d+(?:\.\d+)+\b/.test(title) || /release notes|what.?s new/i.test(title))) {
      titled = true;
      continue;
    }
    titled = true;
    out.push(`${"#".repeat(Math.min(6, levels.indexOf(key) + 2))} ${title}`);
  }
  return out.join("\n");
}

/**
 * reStructuredText simple tables as one bullet per row, each cell labelled with its column heading:
 * Pillow 10.0.0's "Removed | Use instead" table becomes "- Removed: ``ImageDraw.textsize()``; Use
 * instead: ...", so a removal listed only in a table reads as one (it read as one run-on paragraph).
 */
export function simpleTablesAsRows(text: string): string {
  const lines = text.split("\n");
  const BORDER = /^\s*=+(?:\s+=+)+\s*$/;
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!BORDER.test(lines[i])) {
      out.push(lines[i]);
      continue;
    }
    // Column spans from the border; the header runs to the second border, the rows to the third.
    const spans: Array<[number, number]> = [];
    for (const m of lines[i].matchAll(/=+/g)) spans.push([m.index ?? 0, (m.index ?? 0) + m[0].length]);
    const second = lines.findIndex((l, n) => n > i && BORDER.test(l));
    const third = second > 0 ? lines.findIndex((l, n) => n > second && BORDER.test(l)) : -1;
    if (second < 0) {
      out.push(lines[i]);
      continue;
    }
    const cells = (line: string) =>
      spans.map(([a], k) => line.slice(a, k === spans.length - 1 ? undefined : spans[k + 1][0]).trim());
    const hasHeader = third > 0;
    const header = hasHeader ? cells(lines.slice(i + 1, second).join(" ")) : null;
    const rows = lines.slice(hasHeader ? second + 1 : i + 1, hasHeader ? third : second).filter((l) => l.trim() !== "");
    out.push("");
    for (const row of rows) {
      const c = cells(row);
      out.push(`- ${c.map((v, k) => (header?.[k] ? `${header[k]}: ${v}` : v)).filter((v) => v.replace(/^[^:]*:\s*$/, "") !== "").join("; ")}`);
    }
    out.push("");
    i = hasHeader ? third : second;
  }
  return out.join("\n");
}

/** Root and docs-folder text files read for changelogs by content (H4: jwx `Changes`, `Changes-v2.md`, `NEWS`). */
const TEXT_DOC_LIMITS = { files: 80, bytes: 6 * 1024 * 1024 };
const MAX_DOCUMENT_TEXT = 1536 * 1024;
const CHANGELOG_LIKE = /^(?:change(?:log|s)?|history|news|release[-_ ]?notes|whats[-_]?new)(?:[-_. ].*)?$/i;
/** A file named as a changelog in any of the common spellings: `Changes`, `Changes-v2.md`, `NEWS`, `HISTORY.rst`. */
export function isChangelogLikeName(base: string): boolean {
  return CHANGELOG_LIKE.test(base) && (!base.includes(".") || /\.(?:md|markdown|rst|txt)$/i.test(base));
}
function isTextDoc(rel: string): boolean {
  const parts = rel.split("/").filter(Boolean);
  if (parts.length === 0 || parts.length > 2 || (parts.length === 2 && !/^docs?$/i.test(parts[0]))) return false;
  const base = parts[parts.length - 1];
  if (/^(?:license|licence|copying|notice|authors|contributors|code_of_conduct|security|makefile|dockerfile)/i.test(base)) return false;
  return !base.includes(".") || /\.(?:md|markdown|rst|txt)$/i.test(base);
}
/** PyPI: `<name>.egg-info/top_level.txt`, and the `__init__.py` of each top-level package. */
const PY_TOP_LIMITS = { files: 200, bytes: 512 * 1024 };
function isPyTopFile(rel: string): boolean {
  return /^(?:[^/]+\.egg-info\/top_level\.txt|(?:src\/)?[A-Za-z_][\w]*\/__init__\.py|[A-Za-z_]\w*\.py)$/.test(rel) && !/^(?:setup|conftest|noxfile|tasks)\.py$/.test(rel);
}
function pyTopLevelOf(files: ReadonlyMap<string, string>, zipRoot: string | null): string[] | undefined {
  const rels = [...files.keys()].map((p) => (zipRoot && p.startsWith(zipRoot) ? p.slice(zipRoot.length) : p.split("/").slice(1).join("/")));
  const top = [...files].find(([p]) => /\.egg-info\/top_level\.txt$/.test(p));
  if (top) {
    const names = top[1].split(/\r?\n/).map((s) => s.trim()).filter((s) => /^[A-Za-z_][\w]*$/.test(s));
    if (names.length > 0) return names;
  }
  const pkgs = rels.map((r) => /^(?:src\/)?([A-Za-z_]\w*)\/__init__\.py$/.exec(r)?.[1] ?? /^([A-Za-z_]\w*)\.py$/.exec(r)?.[1]).filter((s): s is string => Boolean(s) && !(s as string).startsWith("_") && !/^(?:tests?|docs?|examples?|benchmarks?)$/i.test(s as string));
  return pkgs.length > 0 ? [...new Set(pkgs)] : undefined;
}

/** The archive's or repository's own README at its root (README.md, README.rst, README). */
export function isRootReadme(rel: string): boolean {
  return /^readme(?:\.(?:md|markdown|rst|txt))?$/i.test(rel);
}

/** A per-release notes file of any version (`docs/releasenotes/10.0.0.rst`): its version, else null. */
export function anyReleaseNotesVersion(rel: string): string | null {
  const parts = rel.split("/").filter(Boolean);
  if (parts.length < 2 || parts.length > 5 || !NOTES_DIR.test(parts[parts.length - 2])) return null;
  const base = parts[parts.length - 1];
  // `4.0.txt`, `10.0.0.rst`, numpy's `2.0.0-changelog.rst`, `v1.2.0-notes.md`, `changelog-1.2.0.md`.
  const m = NOTES_EXT.test(base) ? /^(?:v|changelog[-_]|release[-_]?notes[-_]|release[-_])?v?(\d+(?:\.\d+){1,3})(?:[-_](?:changelog|changes|notes|release[-_]?notes))?$/i.exec(base.replace(NOTES_EXT, "")) : null;
  return m ? m[1] : null;
}

/** The changelog the documentation-folder pass found: a changelog file, else the per-release notes as one changelog. */
function deeperChangelog(
  deeper: ReadonlyMap<string, string>,
  zipRoot: string | null,
  ecosystem: UpgradeEcosystem,
  rootFile: string | null,
  target: string,
): { result: ChangelogResult; complete: boolean } | null {
  const relOf = (p: string) => (zipRoot && p.startsWith(zipRoot) ? p.slice(zipRoot.length) : p.split("/").slice(1).join("/") || p);
  const entries = [...deeper].map(([p, text]) => ({ rel: relOf(p), text }));
  const stub = rootFile ? ` (the root ${rootFile.split("/").pop()} has no release sections of its own)` : "";
  const docs = entries.filter((e) => isDocChangelogPath(e.rel)).sort((a, b) => a.rel.split("/").length - b.rel.split("/").length || a.rel.localeCompare(b.rel));
  for (const doc of docs) {
    const parsed = parseChangelogWithin(doc.text);
    if (parsed.sections.length === 0) continue;
    const file = displayArchivePath(doc.rel);
    return { result: { found: true, file, sections: parsed.sections, source: "archive", ...(stub ? { note: `read from ${file}${stub}` } : {}), ...(parsed.complete ? {} : { incomplete: INCOMPLETE_NOTE }) }, complete: parsed.complete };
  }
  const notes = entries.map((e) => ({ ...e, version: releaseNotesVersion(e.rel, target) })).filter((e): e is { rel: string; text: string; version: string } => e.version !== null);
  if (notes.length === 0) return null;
  const { sections, complete } = releaseNotesSections(notes, ecosystem);
  const dir = displayArchivePath(notes[0].rel.split("/").slice(0, -1).join("/"));
  const file = `${dir}/ (one notes file per release)`;
  return {
    result: { found: true, file, sections, source: "archive", note: `the project writes one release-notes file per release in ${dir}/; each file is read as that release's section${stub}`, ...(complete ? {} : { incomplete: INCOMPLETE_NOTE }) },
    complete,
  };
}

/** Parsed changelog shipped inside one version's archive (cached 7 days per version). */
export async function getChangelog(net: UpgradeNet, index: RegistryIndex, version: PublishedVersion): Promise<ChangelogResult> {
  return (await getArchiveDocs(net, index, version)).changelog;
}

/** The `.cargo_vcs_info.json` a crate archive carries at its root, read as {sha, dir} when it is one. */
export function readCargoVcsInfo(text: string | undefined): { sha: string; dir: string } | null {
  if (!text) return null;
  try {
    const doc = JSON.parse(text) as { git?: { sha1?: unknown }; path_in_vcs?: unknown };
    const sha = doc.git?.sha1;
    const dir = typeof doc.path_in_vcs === "string" ? doc.path_in_vcs : "";
    if (typeof sha !== "string" || !/^[0-9a-f]{40}$/.test(sha)) return null;
    // A directory is plain path segments, never `..` or an absolute path.
    if (dir.length > 200 || !/^(?:[\w.@+-]+(?:\/[\w.@+-]+)*)?$/.test(dir) || dir.split("/").some((d) => d === ".." || d === ".")) return { sha, dir: "" };
    return { sha, dir };
  } catch {
    return null;
  }
}

/**
 * One version's archive, read once: the changelog at its root (cached 7 days per version and
 * parser version), the migration guides anywhere in it (root and documentation folders: a
 * SQLAlchemy sdist ships `doc/build/changelog/migration_20.rst`, a golang-jwt module zip
 * `MIGRATION_GUIDE.md`), and a crate's `.cargo_vcs_info.json`.
 */
export async function getArchiveDocs(net: UpgradeNet, index: RegistryIndex, version: PublishedVersion): Promise<ArchiveDocs> {
  const url = archiveUrl(index, version);
  if (!url) {
    return {
      changelog: {
        found: false,
        reason:
          index.ecosystem === "PyPI" && !version.tarball
            ? `${version.version} has no source distribution on PyPI (wheels only), so there is no archive changelog to read`
            : "the version's archive is not hosted on the package's own registry",
      },
      guides: [],
      vcs: null,
    };
  }
  // The parser version is in the key: a parser fix must not wait out the 7-day TTL.
  const key = changelogCacheKey(index.ecosystem, index.name, version.version);
  const docsKey = archiveDocsKey(index.ecosystem, index.name, version.version);
  const hit = net.cache?.get<ChangelogResult>(key);
  const docsHit = net.cache?.get<{ guides: ArchiveDocs["guides"]; vcs: ArchiveDocs["vcs"]; documents?: ArchiveDocs["documents"]; pyTopLevel?: string[] }>(docsKey);
  if (hit && docsHit) return { changelog: hit, guides: docsHit.guides, vcs: docsHit.vcs, documents: docsHit.documents ?? [], ...(docsHit.pyTopLevel ? { pyTopLevel: docsHit.pyTopLevel } : {}) };

  const headers: Record<string, string> = index.ecosystem === "crates.io" ? { "User-Agent": CRATES_USER_AGENT } : {};
  let files: ReadonlyMap<string, string>;
  let docs: ReadonlyMap<string, string>;
  // A Go module zip holds its files under `<module>@<version>/`; a zip sdist and every tar one directory deep.
  const zipRoot = index.ecosystem === "Go" ? `${index.name}@${version.version}/` : null;
  const isDocFile = (rel: string) => isGuidePath(rel) || rel === ".cargo_vcs_info.json" || isRootReadme(rel);
  // The changelog may live below a documentation folder (pymongo `doc/changelog.rst`, pytest
  // `doc/en/changelog.rst` behind a root stub) or be one notes file per release (Django
  // `docs/releases/4.0.txt`): read in a pass of their own, with room for many small files.
  const isDeeper = (rel: string) => isDocChangelogPath(rel) || releaseNotesVersion(rel, version.version) !== null;
  let deeper: ReadonlyMap<string, string>;
  let texts: ReadonlyMap<string, string>;
  let pyFiles: ReadonlyMap<string, string> = new Map();
  try {
    const bytes = await fetchArchiveBytes(url, net.fetch, headers);
    if (looksLikeZip(bytes)) {
      files = readZipRootTextFiles(bytes, isChangelogName, zipRoot);
      docs = readZipTextFiles(bytes, isDocFile, zipRoot);
      deeper = readZipTextFiles(bytes, isDeeper, zipRoot, DEEPER_LIMITS);
      texts = readZipTextFiles(bytes, isTextDoc, zipRoot, TEXT_DOC_LIMITS);
      if (index.ecosystem === "PyPI") pyFiles = readZipTextFiles(bytes, isPyTopFile, zipRoot, PY_TOP_LIMITS);
    } else {
      const tar = gunzipArchive(bytes);
      files = readTarTextFiles(tar, (rel) => !rel.includes("/") && isChangelogName(rel));
      docs = readTarTextFiles(tar, isDocFile);
      deeper = readTarTextFiles(tar, isDeeper, DEEPER_LIMITS);
      texts = readTarTextFiles(tar, isTextDoc, TEXT_DOC_LIMITS);
      if (index.ecosystem === "PyPI") pyFiles = readTarTextFiles(tar, isPyTopFile, PY_TOP_LIMITS);
    }
  } catch (err) {
    const result = { found: false, reason: `could not read the ${version.version} archive: ${(err as Error).message}` };
    // A published archive never changes, so a cap or format refusal is permanent;
    // a network failure is not, and must not be remembered for a week.
    if (err instanceof ArchiveError) {
      net.cache?.set(key, result, CACHE_SOURCE, CHANGELOG_TTL);
      net.cache?.set(docsKey, { guides: [], vcs: null }, CACHE_SOURCE, CHANGELOG_TTL);
      return { changelog: result, guides: [], vcs: null };
    }
    return { changelog: result, guides: [], vcs: null, unread: true };
  }
  // The changelog may live below a documentation folder (pymongo `doc/changelog.rst`, pytest
  // `doc/en/changelog.rst` behind a root stub) or be one notes file per release (Django
  // `docs/releases/4.0.txt`). Read in their own pass, with room for many small files.
  const guides: ArchiveDocs["guides"] = [];
  let vcs: ArchiveDocs["vcs"] = null;
  let kept = 0;
  for (const [archivePath, text] of docs) {
    const rel = zipRoot && archivePath.startsWith(zipRoot) ? archivePath.slice(zipRoot.length) : archivePath.split("/").slice(1).join("/") || archivePath;
    if (rel === ".cargo_vcs_info.json") {
      vcs = readCargoVcsInfo(text);
      continue;
    }
    if (kept + text.length > MAX_GUIDE_TEXT) continue;
    kept += text.length;
    // A README is not a guide; its "Upgrading ..." sections are, each by itself (uuid's README; H3).
    if (isRootReadme(rel)) {
      for (const sec of upgradeSectionsOf(displayArchivePath(rel), text)) guides.push(sec);
      continue;
    }
    // The path is shown, so it is held to plain segments as a changelog path is (displayArchivePath).
    guides.push({ path: displayArchivePath(rel), text });
  }
  // Changelogs by name or by content, kept whole (bounded) for raw retrieval of what cannot be split.
  const all = index.versions.map((v) => v.version);
  const documents: NonNullable<ArchiveDocs["documents"]> = [];
  let docBytes = 0;
  for (const [archivePath, text] of texts) {
    const rel = zipRoot && archivePath.startsWith(zipRoot) ? archivePath.slice(zipRoot.length) : archivePath.split("/").slice(1).join("/") || archivePath;
    const base = rel.split("/").pop() ?? rel;
    // A README, PKG-INFO or METADATA names versions in install notes and badges: not a changelog by content (ruamel.yaml; H4).
    if (!CHANGELOG_LIKE.test(base) && (/^(?:readme|pkg-info|metadata|setup\.cfg)/i.test(base) || !isChangelogByContent(text, all))) continue;
    if (docBytes + text.length > MAX_DOCUMENT_TEXT) continue;
    docBytes += text.length;
    documents.push({ path: displayArchivePath(rel), text });
  }
  const pyTopLevel = pyTopLevelOf(pyFiles, zipRoot);
  net.cache?.set(docsKey, { guides, vcs, documents, ...(pyTopLevel ? { pyTopLevel } : {}) }, CACHE_SOURCE, CHANGELOG_TTL);
  const extra = { documents, ...(pyTopLevel ? { pyTopLevel } : {}) };
  if (hit) return { changelog: hit, guides, vcs, ...extra };
  const archivePath = findChangelogFile(files.keys());
  const parsed = archivePath ? parseChangelogWithin(files.get(archivePath) ?? "") : { sections: [], complete: true };
  const sections = parsed.sections;
  // The path is shown, so it is the plain one or the basename alone (package-archive.ts
  // displayArchivePath): the directory part of an archive path is the packer's free text.
  const file = archivePath ? displayArchivePath(archivePath) : null;
  // A read that stopped at the archive limits did not see every changelog-named file, so
  // "none" or "no headings" is said of the files read, not of the archive.
  const unseen = stoppedAtLimit(files) ? `the ${version.version} archive holds more changelog-named files than are read` : null;
  // Nothing usable at the root (none, or a stub): the changelog below a documentation folder, else per-release notes.
  if (sections.length === 0 && parsed.complete) {
    const fallback = deeperChangelog(deeper, zipRoot, index.ecosystem, file, version.version);
    if (fallback) {
      net.cache?.set(key, fallback.result, CACHE_SOURCE, fallback.complete ? CHANGELOG_TTL : INCOMPLETE_TTL);
      return { changelog: fallback.result, guides, vcs, ...extra };
    }
  }
  // A changelog by content or by a looser name (ruamel.yaml `CHANGES`, jwx `Changes-v2.md`; H4): parsed when it can be.
  if (sections.length === 0) {
    for (const d of documents) {
      const p2 = parseChangelogWithin(d.text);
      if (p2.sections.length < 2) continue;
      const fromDoc: ChangelogResult = { found: true, file: d.path, sections: p2.sections, source: "archive", ...(p2.complete ? {} : { incomplete: INCOMPLETE_NOTE }) };
      net.cache?.set(key, fromDoc, CACHE_SOURCE, p2.complete ? CHANGELOG_TTL : INCOMPLETE_TTL);
      return { changelog: fromDoc, guides, vcs, ...extra };
    }
  }
  // Never "ships no changelog" when one is there below a documentation folder and could not be read as releases.
  const docOnly = [...deeper.keys()].map((p) => (zipRoot && p.startsWith(zipRoot) ? p.slice(zipRoot.length) : p.split("/").slice(1).join("/"))).find(isDocChangelogPath);
  const result: ChangelogResult = !file
    ? docOnly
      ? { found: false, file: displayArchivePath(docOnly), reason: `${displayArchivePath(docOnly)} has no version headings this parser recognises` }
      : { found: false, reason: unseen ?? `looked in the ${version.version} archive (its root, documentation folders and release-notes folders): no changelog file found` }
    : sections.length === 0
      ? {
          found: false,
          file,
          reason: parsed.complete
            ? `${file} has no version headings this parser recognises${unseen ? `, and ${unseen}` : ""}`
            : `${file} could not be read within the time allowed for one changelog`,
        }
      : { found: true, file, sections, source: "archive", ...(parsed.complete ? {} : { incomplete: INCOMPLETE_NOTE }) };
  // A cut-off parse depends on how busy the machine was, so it is not remembered for a week.
  net.cache?.set(key, result, CACHE_SOURCE, parsed.complete ? CHANGELOG_TTL : INCOMPLETE_TTL);
  return { changelog: result, guides, vcs, ...extra };
}

/** OSV advisory ids affecting one version, or null when OSV could not be reached. */
export async function getOsvAdvisories(
  net: UpgradeNet,
  ecosystem: UpgradeEcosystem,
  name: string,
  version: string,
): Promise<string[] | null> {
  const key = `upgrade-impact:osv:${ecosystem}:${name}:${version}`;
  const hit = net.cache?.get<string[]>(key);
  if (hit) return hit;
  try {
    const res = await net.fetch(
      "https://api.osv.dev/v1/query",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ package: { name, ecosystem }, version }),
      },
      OSV_TIMEOUT_MS,
    );
    if (!res.ok) return null;
    const body = (await res.json()) as { vulns?: Array<{ id?: string }> };
    // Held to OSV's id shape (blind audit round 5); one that is not an id still counts.
    const ids = [...new Set((body.vulns ?? []).map((v) => osvAdvisoryId(v?.id)))];
    net.cache?.set(key, ids, CACHE_SOURCE, OSV_TTL);
    return ids;
  } catch {
    return null;
  }
}

/**
 * The advisories OSV.dev lists for one exact release, and which of them are malicious-package
 * records (malware.ts isMalwareRecord over the whole record); null when OSV.dev could not be read.
 * Asked only when upgrade_impact refuses a target (not published, or not newer), so the refusal
 * says what is known about it (r7: chalk 5.6.1 came back only "not published on npm").
 */
export async function getOsvRecordFacts(
  net: UpgradeNet,
  ecosystem: UpgradeEcosystem,
  name: string,
  version: string,
): Promise<{ ids: string[]; malware: string[] } | null> {
  try {
    const res = await net.fetch(
      "https://api.osv.dev/v1/query",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ package: { name, ecosystem }, version }) },
      OSV_TIMEOUT_MS,
    );
    if (!res.ok) return null;
    const body = (await res.json()) as { vulns?: Array<Parameters<typeof isMalwareRecord>[0] | null> };
    const records = (body.vulns ?? []).filter((v): v is NonNullable<typeof v> => v !== null && typeof v === "object");
    const ids = [...new Set(records.map((v) => osvAdvisoryId(v.id)))];
    const malware = [...new Set(records.filter((v) => isMalwareRecord(v)).map((v) => osvAdvisoryId(v.id)))];
    return { ids, malware };
  } catch {
    return null;
  }
}

/**
 * Release-notes page derived from the registry's own `repository` field: a
 * GitHub repo becomes `https://github.com/<owner>/<repo>/releases`; any other
 * https repository URL is returned as-is; anything else is null.
 */
export function releaseNotesUrl(repository: string | null): string | null {
  if (!repository) return null;
  const raw = repository.trim();
  const shorthand = /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(raw);
  const gh = shorthand ?? /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?=[/#?]|$)/i.exec(raw.slice(lastLineEndIn(raw) + 1));
  if (gh) return thirdPartyUrl(`https://github.com/${gh[1]}/${gh[2].replace(/\.git$/, "")}/releases`);
  const https = raw.replace(/^git\+/, "");
  // Held to a URL's shape and length like every third-party URL (r7).
  return /^https:\/\//i.test(https) ? thirdPartyUrl(https.replace(/\.git$/, "")) : null;
}
