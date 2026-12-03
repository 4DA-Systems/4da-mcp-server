// SPDX-License-Identifier: Apache-2.0
/**
 * A package's repository on GitHub, for `upgrade_impact`: where the target release sits in it,
 * its changelog file and its migration guides.
 *
 * Where the release sits (the ref every file is read at), best first:
 * 1. the commit the registry records: npm `gitHead`, a crate's `.cargo_vcs_info.json`, the Go
 *    proxy's origin hash;
 * 2. the release's tag (`v1.2.3`, `1.2.3`, `pkg@1.2.3`, a Go module's `sub/v1.2.3`), confirmed by
 *    reading the package's manifest at that tag from raw.githubusercontent.com (not counted
 *    against the API limit);
 * 3. the default branch, and then every answer built from it says so: it may describe changes
 *    made after the release.
 *
 * One api.github.com request lists the repository at that ref (`git/trees/<ref>?recursive=1`);
 * the listing is kept to the paths that matter here (changelog-named files, guides). Files are
 * then read from raw.githubusercontent.com. The package's own directory comes first
 * (`repository.directory`, `path_in_vcs`, a Go module's subdirectory), then the root.
 */

import { CHANGELOG_INCOMPLETE_NOTE, findChangelogFile, isChangelogName, parseChangelogWithin } from "./changelog.js";
import { githubApi, githubRaw, GithubUnavailable, sharedFetch, type GithubSession } from "./github-client.js";
import { guideRank, isGuidePath, type UpgradeSpan } from "./upgrade-guides.js";
import type { ChangelogResult, UpgradeEcosystem } from "./upgrade-sources.js";

const CACHE_SOURCE = "upgrade-impact";
/** Guide files read from one repository, per upgrade. */
export const MAX_REPO_GUIDES = 3;
/** The most of one guide that is kept. */
const MAX_GUIDE_CHARS = 512 * 1024;
const SHARED_MS = 10 * 60_000;

export interface Repo {
  owner: string;
  repo: string;
}

export interface RepoWhere {
  ref: string;
  kind: "commit" | "tag" | "default-branch";
  /** The package's directory in the repository ("" for the root). */
  dir: string;
}

/** The caveat every answer read from the default branch carries. */
export function defaultBranchNote(version: string): string {
  return `read from the repository's default branch, because neither the commit nor the tag of ${version} could be found: it may describe changes made after ${version}`;
}

/** How long what was read at a ref may be kept: a commit never changes, a tag rarely, a branch often. */
function refTtl(kind: RepoWhere["kind"]): number {
  return kind === "commit" ? 7 * 86_400 : kind === "tag" ? 86_400 : 3600;
}

/** The manifest a package's directory holds, to confirm a tag names this release. */
function manifestsOf(ecosystem: UpgradeEcosystem): string[] {
  switch (ecosystem) {
    case "npm":
      return ["package.json"];
    case "crates.io":
      return ["Cargo.toml"];
    case "Go":
      return ["go.mod"];
    case "PyPI":
      return ["pyproject.toml", "setup.py"];
  }
}

/** Tag spellings a release of `pkg` may carry. */
export function tagCandidates(pkg: string, version: string, ecosystem: UpgradeEcosystem, tagPrefix: string | null): string[] {
  if (ecosystem === "Go") return [tagPrefix ? `${tagPrefix}/${version}` : version];
  const bare = version.replace(/^v/, "");
  const name = pkg.split("/").pop() ?? pkg;
  const tags = [`v${bare}`, bare, `${pkg}@${bare}`];
  if (name !== pkg) tags.push(`${name}@${bare}`);
  tags.push(`${name}-v${bare}`, `${name}-${bare}`);
  return [...new Set(tags)].filter((t) => t.length <= 200 && !/[\s~^:?*[\\]|\.\.|\/\/|^\/|\/$/.test(t));
}

/**
 * Where the target release sits: its commit when known, else the first tag whose manifest
 * raw.githubusercontent.com serves, else the default branch.
 */
export async function locateRelease(
  s: GithubSession,
  repo: Repo,
  opts: { sha: string | null; dir: string; pkg: string; version: string; ecosystem: UpgradeEcosystem; tagPrefix: string | null },
): Promise<RepoWhere> {
  if (opts.sha) return { ref: opts.sha, kind: "commit", dir: opts.dir };
  const key = `locate:${repo.owner}/${repo.repo}:${opts.ecosystem}:${opts.pkg}:${opts.version}`;
  return sharedFetch(key, SHARED_MS, async () => {
    const tags = tagCandidates(opts.pkg, opts.version, opts.ecosystem, opts.tagPrefix);
    const manifest = manifestsOf(opts.ecosystem)[0];
    const at = (tag: string) => githubRaw(s, repo.owner, repo.repo, tag, opts.dir ? `${opts.dir}/${manifest}` : manifest, `the tag of ${opts.version}`).then((t) => t !== null, () => false);
    const found = await Promise.all(tags.map(at));
    let hit = tags.find((_, i) => found[i]);
    // A Python project may keep setup.py and no pyproject.toml at the root.
    if (!hit && opts.ecosystem === "PyPI") {
      const second = await Promise.all(tags.slice(0, 2).map((tag) => githubRaw(s, repo.owner, repo.repo, tag, "setup.py", `the tag of ${opts.version}`).then((t) => t !== null, () => false)));
      hit = tags.slice(0, 2).find((_, i) => second[i]);
    }
    return hit ? { ref: hit, kind: "tag" as const, dir: opts.dir } : { ref: "HEAD", kind: "default-branch" as const, dir: opts.dir };
  });
}

export interface RepoListing {
  /** Changelog-named files and guide candidates, as paths from the repository root. */
  paths: string[];
  /** GitHub cut the listing (very large repositories): files beyond it were not seen. */
  truncated: boolean;
}

/** The repository listing at `ref`, kept to the paths that matter here. Null when GitHub has no such ref. */
export async function listRepository(s: GithubSession, repo: Repo, where: RepoWhere): Promise<RepoListing | null> {
  const cacheKey = `upgrade-impact:github-tree:v1:${repo.owner}/${repo.repo}@${where.ref}`;
  const cached = s.net.cache?.get<RepoListing>(cacheKey);
  if (cached) return cached;
  return sharedFetch(`tree:${repo.owner}/${repo.repo}@${where.ref}`, SHARED_MS, async () => {
    const { status, json } = await githubApi(s, `/repos/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/git/trees/${encodeURIComponent(where.ref)}?recursive=1`, `the listing of ${repo.owner}/${repo.repo}`);
    if (status === 404 || !json || typeof json !== "object") return null;
    const doc = json as { tree?: Array<{ path?: unknown; type?: unknown }>; truncated?: unknown };
    const paths = (Array.isArray(doc.tree) ? doc.tree : [])
      .filter((e) => e?.type === "blob" && typeof e.path === "string" && e.path.length <= 300)
      .map((e) => e.path as string)
      .filter((p) => {
        const parts = p.split("/");
        return (parts.length <= 5 && isChangelogName(parts[parts.length - 1])) || isGuidePath(p);
      });
    const listing: RepoListing = { paths, truncated: doc.truncated === true };
    s.net.cache?.set(cacheKey, listing, CACHE_SOURCE, refTtl(where.kind));
    return listing;
  });
}

/** github.com page of a file at a ref, for a person to open. */
export function blobUrl(repo: Repo, where: RepoWhere, path: string): string {
  return `https://github.com/${repo.owner}/${repo.repo}/blob/${where.ref}/${path}`;
}

/**
 * The package's changelog file in its repository: in the package's directory first, then at the
 * root. Read and parsed like an archive changelog. Not found is a result with a reason.
 */
export async function repositoryChangelog(s: GithubSession, repo: Repo, where: RepoWhere, listing: RepoListing): Promise<ChangelogResult & { path?: string }> {
  const inDir = (dir: string) => listing.paths.filter((p) => (dir ? p.startsWith(`${dir}/`) && !p.slice(dir.length + 1).includes("/") : !p.includes("/")));
  const path = (where.dir ? findChangelogFile(inDir(where.dir)) : null) ?? findChangelogFile(inDir(""));
  const at = where.kind === "default-branch" ? "the default branch" : where.ref.length === 40 ? `commit ${where.ref.slice(0, 12)}` : where.ref;
  if (!path) {
    const places = where.dir ? `${where.dir}/ or the root` : "the root";
    return { found: false, reason: `github.com/${repo.owner}/${repo.repo} has no changelog file in ${places} at ${at}${listing.truncated ? " (GitHub cut the listing of this large repository; a file beyond it was not seen)" : ""}` };
  }
  const cacheKey = `upgrade-impact:github-file:v1:${repo.owner}/${repo.repo}@${where.ref}:${path}`;
  const cached = s.net.cache?.get<ChangelogResult & { path?: string }>(cacheKey);
  if (cached) return cached;
  const text = await githubRaw(s, repo.owner, repo.repo, where.ref, path, `${path} at ${at}`);
  if (text === null) return { found: false, reason: `${path} could not be read at ${at}` };
  const parsed = parseChangelogWithin(text);
  const url = blobUrl(repo, where, path);
  const result: ChangelogResult & { path?: string } =
    parsed.sections.length === 0
      ? { found: false, file: path, url, reason: parsed.complete ? `${path} has no version headings this parser recognises` : `${path} could not be read within the time allowed for one changelog` }
      : { found: true, file: path, path, url, sections: parsed.sections, source: "repository-file", ...(parsed.complete ? {} : { incomplete: CHANGELOG_INCOMPLETE_NOTE }) };
  if (parsed.complete) s.net.cache?.set(cacheKey, result, CACHE_SOURCE, refTtl(where.kind));
  return result;
}

export interface RepoGuide {
  path: string;
  text: string;
  url: string;
}

/**
 * The repository's migration guides for this upgrade: guide paths that name a crossed version,
 * then the installed major, then none; the package's own directory and documentation before
 * another package's directory in a monorepo (which is skipped). At most MAX_REPO_GUIDES are read.
 */
export async function repositoryGuides(s: GithubSession, repo: Repo, where: RepoWhere, listing: RepoListing, span: UpgradeSpan): Promise<RepoGuide[]> {
  const parentOfDir = where.dir.includes("/") ? `${where.dir.slice(0, where.dir.lastIndexOf("/"))}/` : null;
  const candidates = listing.paths
    .filter((p) => isGuidePath(p))
    // In a monorepo, another package's directory holds another package's guides.
    .filter((p) => !parentOfDir || !p.startsWith(parentOfDir) || p.startsWith(`${where.dir}/`) || /(?:^|\/)docs?\//.test(p.slice(parentOfDir.length)))
    .map((p) => ({ p, rank: guideRank(p, span) }))
    .filter((c): c is { p: string; rank: 1 | 2 | 3 } => c.rank !== null)
    .sort((a, b) => a.rank - b.rank || Number(!a.p.startsWith(`${where.dir}/`)) - Number(!b.p.startsWith(`${where.dir}/`)) || a.p.split("/").length - b.p.split("/").length || a.p.localeCompare(b.p))
    .slice(0, MAX_REPO_GUIDES);
  const read = await Promise.all(
    candidates.map(async ({ p }) => {
      const cacheKey = `upgrade-impact:github-guide:v1:${repo.owner}/${repo.repo}@${where.ref}:${p}`;
      const cached = s.net.cache?.get<RepoGuide>(cacheKey);
      if (cached) return cached;
      try {
        const text = await githubRaw(s, repo.owner, repo.repo, where.ref, p, `guide ${p}`);
        if (text === null) return null;
        const guide = { path: p, text: text.slice(0, MAX_GUIDE_CHARS), url: blobUrl(repo, where, p) };
        s.net.cache?.set(cacheKey, guide, CACHE_SOURCE, refTtl(where.kind));
        return guide;
      } catch (err) {
        if (err instanceof GithubUnavailable) throw err;
        return null;
      }
    }),
  );
  return read.filter((g): g is RepoGuide => g !== null);
}
