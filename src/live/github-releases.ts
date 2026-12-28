// SPDX-License-Identifier: Apache-2.0
/**
 * GitHub releases as a changelog for `upgrade_impact`, and a changelog FILE a PyPI project links
 * from `project_urls` when that file is on GitHub.
 *
 * Read by default since 6.7.0 (github-client.ts: anonymous unless FOURDA_GITHUB_CHANGELOG=true,
 * never with FOURDA_GITHUB_CHANGELOG=false). GitHub learns the repository and which releases
 * were read, nothing else.
 *
 * What is parsed is what the project itself published as release notes: the release body
 * (Markdown), read by the same parser and classifier as an archive changelog, one section per
 * release whose tag names a version of this package. A docs page (HTML) is never parsed.
 *
 * Paging. Releases come newest first, 100 a page. Projects that keep two lines alive publish
 * them interleaved: zod 3.25.76 sits near the end of page 1 among 4.x releases and v4.0.0-beta on
 * page 2, vitest 3.2.7 above v4.0.0. Stopping at the first release at or below `from` (6.6.0)
 * never reached the crossed major's notes. The stop is now a date: the earliest publish time the
 * registry gives any version in (from, to], less SINCE_SLACK_MS; without one, the old rule. When
 * MAX_PAGES ends the read first, the answer says the notes are incomplete.
 */

import {
  CHANGELOG_INCOMPLETE_NOTE,
  CHANGELOG_PARSER_VERSION,
  isChangelogName,
  PARSE_BUDGET_MS,
  parseChangelogWithin,
  type ChangelogSection,
  type ParsedChangelog,
  type VersionOrder,
} from "./changelog.js";
import { MAX_FILE_BYTES } from "./package-archive.js";
import type { ChangelogResult } from "./upgrade-sources.js";
import { pushAll } from "../array-utils.js";
import { githubApi, githubRaw, GithubUnavailable, type GithubSession } from "./github-client.js";
import { lastLineEndIn } from "../text-runs.js";

export const GITHUB_CHANGELOG_ENV = "FOURDA_GITHUB_CHANGELOG";
const CACHE_SOURCE = "upgrade-impact";
/** A range whose target release is published: release notes rarely change after. */
const FOUND_TTL = 24 * 3600;
const MISS_TTL = 3600;
const PER_PAGE = 100;
/** Pages of releases one repository is read to (anonymous budget: about 3 API requests a major upgrade). */
export const MAX_PAGES = 4;
/** A GitHub release is often created a little before the registry publish it announces. */
const SINCE_SLACK_MS = 14 * 86_400_000;
/** Releases of one repository are shared by the calls of this process for this long. */
const SHARED_RELEASES_MS = 10 * 60_000;
/** The most of one release body that is kept (a body is Markdown; vitest 4.0.0's is 31 KB). */
const MAX_BODY_CHARS = 256 * 1024;

/** `owner/repo` of a GitHub URL (https, git+https, git@, shorthand), or null. */
export function parseGithubRepo(url: string | null | undefined): { owner: string; repo: string } | null {
  if (!url) return null;
  const raw = url.trim();
  const m =
    /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(raw) ??
    /github\.com[/:]([\w.-]+)\/([\w.-]+?)(?:\.git)?(?=[/#?]|$)/i.exec(raw.slice(lastLineEndIn(raw) + 1));
  if (!m) return null;
  const repo = m[2].replace(/\.git$/, "");
  if (!repo || m[1] === "." || repo === "." || repo === "..") return null;
  // GitHub's own limits: an owner is at most 39 letters, digits and hyphens, a repository name at
  // most 100 characters. A 5,000-character "owner" from a registry came back whole in
  // github_fallback.how_to_enable (r7).
  if (!/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$/.test(m[1]) || repo.length > 100) return null;
  return { owner: m[1], repo };
}

interface GithubRelease {
  tag_name?: string;
  name?: string | null;
  body?: string | null;
  draft?: boolean;
  published_at?: string | null;
  created_at?: string | null;
  html_url?: string;
}

const KNOWN_TAG_PREFIX = /^(?:v|version[-_]?|release[-_]?|rel[-_]?)?$/i;

/**
 * The version a release tag names for this package, or null when the tag is
 * another package's (monorepos) or not a version. `tagPrefix` is a Go
 * module's subdirectory (`service/s3`): its tags are `service/s3/v1.2.3`.
 */
export function versionFromTag(tag: string, pkg: string, tagPrefix: string | null): string | null {
  let rest = tag.trim();
  // Real tags are short; the version regex below is superlinear on long ones (B-10).
  if (rest.length > 256) return null;
  if (tagPrefix) {
    if (!rest.startsWith(`${tagPrefix}/`)) return null;
    rest = rest.slice(tagPrefix.length + 1);
  }
  const m = /^(.*?)(\d+\.\d+(?:\.\d+)*(?:[-.+]?[0-9A-Za-z][0-9A-Za-z.+-]*)?)$/.exec(rest);
  if (!m) return null;
  const prefix = m[1];
  if (KNOWN_TAG_PREFIX.test(prefix)) return m[2];
  // A monorepo tag: `pkg@1.2.3`, `pkg-v1.2.3`, `@scope/pkg@1.2.3`, `pkg/v1.2.3`.
  const fold = (s: string) => s.toLowerCase().replace(/[^a-z0-9]+/g, "");
  const bare = prefix.replace(/(?:[@/_-]v?|v)$/i, "");
  const name = pkg.split("/").pop() ?? pkg;
  return fold(bare) === fold(pkg) || fold(bare) === fold(name) ? m[2] : null;
}

/** Release-body lines that are bookkeeping, not changes. */
const NOISE = /made their first contribution|^\W*full changelog\W|^\W*(?:new )?contributors?\W*$/i;

/** The most of one release body kept raw on its section. */
const RAW_SECTION_CHARS = 2000;

/**
 * Text cut to at most `max` characters at a line end (a space when one line is longer), with a last
 * line that says it was cut: elasticsearch's and koanf's notes ended mid-word with no note (H6).
 */
export function cutAtLine(text: string, max: number): string {
  if (text.length <= max) return text;
  let end = text.lastIndexOf("\n", max);
  if (end < max / 2) end = text.lastIndexOf(" ", max);
  if (end <= 0) end = max;
  const kept = text.slice(0, end).trimEnd();
  return `${kept}\n${CUT_MARK} ${(text.length - kept.length).toLocaleString("en-US")} more characters are in the release notes]`;
}

/** How a cut raw text says so (upgrade-impact-check.ts looks for it). */
export const CUT_MARK = "[cut here:";

/** List items of a Markdown body outside code fences and HTML comments; labels ("* remove:") are not items. */
function listItems(body: string): number {
  let n = 0;
  let fence = false;
  let comment = false;
  for (const line of body.replace(/\r\n?/g, "\n").split("\n")) {
    if (/^\s*(```|~~~)/.test(line)) {
      fence = !fence;
      continue;
    }
    if (fence) continue;
    if (comment) {
      if (line.includes("-->")) comment = false;
      continue;
    }
    if (/^\s*<!--/.test(line) && !line.includes("-->")) comment = true;
    const m = /^\s*(?:[-*+•]|\d+[.)])\s+(\S.{0,200})/.exec(line);
    if (m && !/^\W*[A-Za-z][\w -]{0,30}?\W*:\W*$/.test(m[1])) n++;
  }
  return n;
}

/** One section per release that names a version of this package, entries parsed from its notes. */
export function releasesToSections(releases: GithubRelease[], pkg: string, tagPrefix: string | null): ChangelogSection[] {
  return releasesToSectionsWithin(releases, pkg, tagPrefix).sections;
}

/**
 * releasesToSections under one changelog's parse time allowance (PARSE_BUDGET_MS) for all the
 * release notes together. When it runs out, the release being read and those after it are left
 * out and `complete` is false.
 */
export function releasesToSectionsWithin(releases: GithubRelease[], pkg: string, tagPrefix: string | null): ParsedChangelog {
  const sections: ChangelogSection[] = [];
  const deadline = Date.now() + PARSE_BUDGET_MS;
  for (const r of releases) {
    if (r.draft || typeof r.tag_name !== "string") continue;
    const version = versionFromTag(r.tag_name, pkg, tagPrefix);
    if (!version) continue;
    const date = (r.published_at ?? r.created_at ?? "").slice(0, 10) || null;
    const left = deadline - Date.now();
    if (left <= 0) return { sections, complete: false };
    // A synthetic heading makes the body one release; a body that repeats its own
    // version heading opens the same version again, and those entries are kept too.
    // One release's notes: a heading in the body never ends the release (ajv 7.0.0, elasticsearch 8.0.0; H6).
    const parsed = parseChangelogWithin(`# ${version}\n\n${(r.body ?? "").slice(0, MAX_FILE_BYTES)}`, left, Date.now, { oneRelease: true });
    if (!parsed.complete) return { sections, complete: false };
    const own = parsed.sections.filter((s, i) => i === 0 || s.version.replace(/^v/, "") === version.replace(/^v/, ""));
    // Every list item of the body is an entry, a detail of one, a label, or bookkeeping; when fewer
    // were read than the body has, the body is kept raw beside them, so a lost item is never silent.
    const read = own.reduce((n, s) => n + s.entries.reduce((m, e) => m + 1 + (e.details?.length ?? 0), 0), 0);
    const lost = listItems((r.body ?? "").slice(0, MAX_FILE_BYTES)) - read;
    let entries = own
      .flatMap((s) => s.entries)
      .filter((e) => !NOISE.test(e.text) && !(e.under && /^\W*new contributors\W*$/i.test(e.under)));
    // A body the parser reads as empty is not an empty release (jwx writes its notes inside a code
    // fence; H4): the fence is opened and read again, and failing that the body is kept as one raw entry.
    const body = (r.body ?? "").trim();
    if (entries.length === 0 && body.replace(/```\w*/g, "").trim().length > 0) {
      const unfenced = parseChangelogWithin(`# ${version}\n\n${body.replace(/^```\w*\s*$/gm, "").slice(0, MAX_FILE_BYTES)}`, Math.max(1, deadline - Date.now()));
      entries = unfenced.sections.flatMap((s) => s.entries).filter((e) => !NOISE.test(e.text));
    }
    // Still nothing split out: the notes are kept raw on the section (a prose-only release body), never dropped.
    // List items the parse did not read: the body is kept raw beside the entries. Cut only at a line end, saying so.
    const raw = (entries.length === 0 || lost > 0) && body.replace(/```\w*/g, "").trim().length > 0 ? cutAtLine(body.replace(/```\w*/g, "").trim(), RAW_SECTION_CHARS) : null;
    sections.push({ version, date, entries, ...(raw ? { raw_text: raw } : {}) });
  }
  return { sections, complete: true };
}

/** A repository's releases as read so far: newest first, and whether the read reached the end or the bound. */
export interface ReleasePages {
  releases: GithubRelease[];
  pages: number;
  /** The last page was short: every release of the repository is here. */
  exhausted: boolean;
}

function releaseTime(r: GithubRelease): number {
  const t = Date.parse(r.published_at ?? r.created_at ?? "");
  return Number.isFinite(t) ? t : Number.NaN;
}

/** Release pages read in this process, per repository, and the reads in progress (one at a time per repository). */
const readPages = new Map<string, { at: number; state: ReleasePages }>();
const readLocks = new Map<string, Promise<unknown>>();

/** Tests: forget the release pages read in this process. */
export function resetReleasePages(): void {
  readPages.clear();
  readLocks.clear();
}

/**
 * Release pages of `owner/repo`, newest first, until `enough(pagesSoFar)` holds, the list ends or
 * MAX_PAGES. Shared by the calls of this process for SHARED_RELEASES_MS: a sibling package from the
 * same repository waits for a read in progress and continues from the pages already in hand.
 */
async function readReleasePages(s: GithubSession, owner: string, repo: string, enough: (p: ReleasePages) => boolean): Promise<ReleasePages> {
  const key = `${owner}/${repo}`.toLowerCase();
  const prev = readLocks.get(key) ?? Promise.resolve();
  const run = prev.catch(() => undefined).then(() => extendReleasePages(s, key, owner, repo, enough));
  readLocks.set(key, run);
  try {
    return await run;
  } finally {
    if (readLocks.get(key) === run) readLocks.delete(key);
  }
}

async function extendReleasePages(s: GithubSession, key: string, owner: string, repo: string, enough: (p: ReleasePages) => boolean): Promise<ReleasePages> {
  const kept = readPages.get(key);
  const fresh = kept !== undefined && Date.now() - kept.at < SHARED_RELEASES_MS;
  const startedAt = fresh ? kept.at : Date.now();
  let state: ReleasePages = fresh ? kept.state : { releases: [], pages: 0, exhausted: false };
  while (!state.exhausted && state.pages < MAX_PAGES && (state.pages === 0 || !enough(state))) {
    const page = state.pages + 1;
    const { status, json } = await githubApi(s, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases?per_page=${PER_PAGE}&page=${page}`, `releases page ${page} of ${owner}/${repo}`);
    if (status === 404) throw new Error(`github.com/${owner}/${repo} answered 404 to the releases API (not found or private)`);
    if (!Array.isArray(json)) throw new Error("GitHub API returned an unexpected releases payload");
    const batch = (json as GithubRelease[]).map((r) => ({
      tag_name: r?.tag_name,
      name: null,
      body: typeof r?.body === "string" ? r.body.slice(0, MAX_BODY_CHARS) : null,
      draft: r?.draft,
      published_at: r?.published_at,
      created_at: r?.created_at,
    }));
    const releases: GithubRelease[] = [...state.releases];
    pushAll(releases, batch);
    state = { releases, pages: page, exhausted: batch.length < PER_PAGE };
    // The deeper read replaces the shared one, so the next caller starts from here.
    readPages.set(key, { at: startedAt, state });
    if (readPages.size > 32) readPages.delete(readPages.keys().next().value as string);
  }
  return state;
}

export interface GithubFallbackInput {
  pkg: string;
  ecosystem: string;
  repository: string | null;
  /** Changelog links the project published (PyPI `project_urls`). */
  changelogLinks?: string[];
  from: string;
  to: string;
  /** Go: the module's subdirectory in its repository, which prefixes its tags. */
  tagPrefix?: string | null;
  order: VersionOrder;
  /** The earliest registry publish time of a version in (from, to]: where the paging may stop. */
  since?: string | null;
  /** The registry versions in (from, to], oldest first: read by tag when the paging stops before them. */
  rangeVersions?: string[];
  /** Registry versions in (from, to] with their publish times: releases whose tags name no version are matched by date. */
  registryDates?: Array<[string, string | null]>;
}

/** Releases read by tag when the page cap stopped the paging before the range (openai: 1.x is on page 5). */
const TAG_PROBES = 6;

/** The in-range versions worth a tag read, most telling first: the first release of each crossed major, the target, then newest first. */
export function tagProbeOrder(versions: string[], from: string, to: string): string[] {
  const major = (v: string) => /^v?(\d+)/.exec(v)?.[1] ?? "";
  const starts: string[] = [];
  let last = major(from);
  for (const v of versions) {
    if (major(v) !== last) starts.push(v);
    last = major(v);
  }
  const rest = [...versions].reverse();
  return [...new Set([...starts, to, ...rest])];
}

async function releasesByTag(s: GithubSession, owner: string, repo: string, versions: string[], tagPrefix: string | null): Promise<GithubRelease[]> {
  const out: GithubRelease[] = [];
  let spent = 0;
  let withV = true;
  for (const version of versions) {
    const bare = version.replace(/^v(?=\d)/, "");
    const forms: boolean[] = withV ? [true, false] : [false, true];
    for (const v of forms) {
      if (spent >= TAG_PROBES) return out;
      spent++;
      const tag = `${tagPrefix ?? ""}${v ? "v" : ""}${bare}`;
      const { status, json } = await githubApi(s, `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/releases/tags/${encodeURIComponent(tag)}`, `release ${tag} of ${owner}/${repo}`);
      if (status !== 200 || !json || typeof json !== "object") continue;
      const r = json as GithubRelease;
      out.push({ tag_name: r.tag_name, name: null, body: typeof r.body === "string" ? r.body.slice(0, MAX_BODY_CHARS) : null, draft: r.draft, published_at: r.published_at, created_at: r.created_at });
      withV = v;
      break;
    }
  }
  return out;
}

/** `https://github.com/o/r/blob/<ref>/<path>` (or raw.githubusercontent.com) as owner/repo/ref/path, when it names a changelog file. */
export function rawChangelogUrl(link: string): string | null {
  let m = /^https:\/\/github\.com\/([\w.-]+)\/([\w.-]+)\/(?:blob|raw)\/([^?#]+)$/i.exec(link.trim());
  let rawUrl: string | null = m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3]}` : null;
  if (!rawUrl) {
    m = /^https:\/\/raw\.githubusercontent\.com\/[\w.-]+\/[\w.-]+\/[^?#]+$/i.exec(link.trim());
    rawUrl = m ? link.trim() : null;
  }
  if (!rawUrl) return null;
  const base = rawUrl.split("/").pop() ?? "";
  return isChangelogName(base) ? rawUrl : null;
}

function inRangeCount(sections: ChangelogSection[], from: string, to: string, order: VersionOrder): number {
  return sections.filter((s) => (order(s.version, from) ?? 0) > 0 && (order(s.version, to) ?? 1) <= 0).length;
}

export function githubCacheKey(kind: string, where: string, input: GithubFallbackInput): string {
  return `upgrade-impact:github:p${CHANGELOG_PARSER_VERSION}:${kind}:${where}:${input.tagPrefix ?? ""}:${input.ecosystem}:${input.pkg}:${input.from}:${input.to}`;
}

/** A changelog file a PyPI project links on GitHub, read from raw.githubusercontent.com. */
async function linkedChangelog(s: GithubSession, input: GithubFallbackInput, reasons: string[]): Promise<ChangelogResult | null> {
  for (const link of input.changelogLinks ?? []) {
    const raw = rawChangelogUrl(link);
    if (!raw) continue;
    const key = githubCacheKey("file", raw, input);
    const hit = s.net.cache?.get<ChangelogResult>(key);
    if (hit) return hit;
    const [owner, repo, ...rest] = raw.replace("https://raw.githubusercontent.com/", "").split("/");
    try {
      // `rest` is <ref...>/<path...>: the ref is the first segment (a branch or tag with a `/` reads as a path; GitHub resolves it the same way).
      const text = await githubRaw(s, owner, repo, rest[0], rest.slice(1).join("/"), `the changelog the project links (${link})`);
      if (text === null) {
        reasons.push(`the changelog the project links (${link}) was not found`);
        continue;
      }
      const { sections, complete } = parseChangelogWithin(text);
      if (inRangeCount(sections, input.from, input.to, input.order) > 0) {
        const result: ChangelogResult = { found: true, file: raw.split("/").pop(), sections, source: "github-file", url: link, ...(complete ? {} : { incomplete: CHANGELOG_INCOMPLETE_NOTE }) };
        s.net.cache?.set(key, result, CACHE_SOURCE, complete ? FOUND_TTL : MISS_TTL);
        return result;
      }
      reasons.push(complete ? `the changelog the project links (${link}) has no section for these releases` : `the changelog the project links (${link}) could not be read within the time allowed for one changelog`);
    } catch (err) {
      if (err instanceof GithubUnavailable) throw err;
      reasons.push(`the changelog the project links could not be read: ${(err as Error).message}`);
    }
  }
  return null;
}

/**
 * Release notes for the range: a GitHub changelog file the project links (PyPI), then the
 * repository's releases. Returns a not-found result with the reason (no GitHub repository, rate
 * limit, no matching releases). `pagesRead` and `pagesCapped` say how deep the releases were read.
 */
export async function getGithubChangelog(s: GithubSession, input: GithubFallbackInput): Promise<ChangelogResult & { pagesCapped?: boolean }> {
  const reasons: string[] = [];
  try {
    const linked = await linkedChangelog(s, input, reasons);
    if (linked) return linked;
  } catch (err) {
    return { found: false, reason: (err as Error).message };
  }

  const repo = parseGithubRepo(input.repository);
  if (!repo) {
    reasons.push("the package names no GitHub repository, so there are no GitHub releases to read");
    return { found: false, reason: reasons.join("; ") };
  }
  const where = `${repo.owner}/${repo.repo}`;
  const key = githubCacheKey("releases", where, input);
  const hit = s.net.cache?.get<ChangelogResult & { pagesCapped?: boolean }>(key);
  if (hit) return hit;
  const releasesUrl = `https://github.com/${where}/releases`;
  const tagPrefix = input.tagPrefix ?? null;
  const since = input.since ? Date.parse(input.since) - SINCE_SLACK_MS : Number.NaN;
  // The bound: the date, when the registry gives one; otherwise a release at or below `from` (6.6.0's rule).
  const enough = (p: ReleasePages): boolean => {
    // A full page whose tags name no version of this package (SQLAlchemy tags `rel_2_0_54`): the
    // next pages are tagged the same way, so reading on spends the API limit for nothing.
    if (p.releases.length > 0 && !p.releases.some((r) => typeof r.tag_name === "string" && versionFromTag(r.tag_name, input.pkg, tagPrefix) !== null)) return true;
    if (Number.isFinite(since)) {
      const oldest = p.releases.length > 0 ? releaseTime(p.releases[p.releases.length - 1]) : Number.NaN;
      return Number.isFinite(oldest) && oldest < since;
    }
    return p.releases.some((r) => {
      const v = typeof r.tag_name === "string" ? versionFromTag(r.tag_name, input.pkg, tagPrefix) : null;
      return v !== null && (input.order(v, input.from) ?? 1) <= 0;
    });
  };
  try {
    const pages = await readReleasePages(s, repo.owner, repo.repo, enough);
    const capped = !pages.exhausted && !enough(pages);
    // The page cap stopped short of the range: the range's own releases by tag (a few requests) instead of more pages.
    let tagged: GithubRelease[] = [];
    if (capped && input.rangeVersions?.length) {
      const seen = new Set(pages.releases.map((r) => r.tag_name));
      tagged = (await releasesByTag(s, repo.owner, repo.repo, tagProbeOrder(input.rangeVersions, input.from, input.to), tagPrefix).catch((err: unknown) => {
        if (err instanceof GithubUnavailable) throw err;
        return [] as GithubRelease[];
      })).filter((r) => !seen.has(r.tag_name));
    }
    let all = tagged.length > 0 ? [...pages.releases, ...tagged] : pages.releases;
    let { sections, complete } = releasesToSectionsWithin(all, input.pkg, tagPrefix);
    let hits = inRangeCount(sections, input.from, input.to, input.order);
    // Tags that name no version in the registry's spelling (three.js `r155` for 0.155.0; H4): a release
    // published within two days of one registry version in the range is read as that version, said so.
    let byDate: string[] = [];
    const unmapped = all.filter((r) => typeof r.tag_name === "string" && versionFromTag(r.tag_name, input.pkg, tagPrefix) === null);
    if (hits === 0 && unmapped.length > 0 && input.registryDates?.length) {
      const mapped: GithubRelease[] = [];
      for (const r of unmapped) {
        const t = releaseTime(r);
        if (!Number.isFinite(t)) continue;
        // The line of the version(s) published within two days, read as that line's FIRST release (three.js
        // r130 is 0.130.0, not its last patch; H5); two lines within the window is no match.
        const near = input.registryDates.filter(([, d]) => d && Math.abs(Date.parse(d) - t) <= 2 * 86_400_000);
        const lineOf = (v: string) => /^v?(\d+)\.(\d+)/.exec(v)?.slice(1, 3).join(".") ?? v;
        const lines = [...new Set(near.map(([v]) => (/^v?0\./.test(v) ? lineOf(v) : v.split(".")[0])))];
        if (lines.length !== 1) continue;
        const first = input.registryDates
          .filter(([v]) => (/^v?0\./.test(v) ? lineOf(v) : v.split(".")[0]) === lines[0])
          .sort((a, b) => input.order(a[0], b[0]) ?? 0)[0][0];
        mapped.push({ ...r, tag_name: first });
        byDate.push(`${r.tag_name} as ${first}`);
      }
      if (mapped.length > 0) {
        all = mapped;
        ({ sections, complete } = releasesToSectionsWithin(mapped, input.pkg, null));
        hits = inRangeCount(sections, input.from, input.to, input.order);
      }
    }
    if (hits === 0) byDate = [];
    const tagNames = unmapped.slice(0, 8).map((r) => r.tag_name as string);
    const cut = capped
      ? `release pages not read past page ${MAX_PAGES} (${PER_PAGE} per page), which stopped before the oldest release of this range${tagged.length > 0 ? `; ${tagged.length} release${tagged.length === 1 ? "" : "s"} of the range read by tag` : ""}, so other releases in the range may have notes not read`
      : null;
    // Never "has no GitHub release" when the read stopped before the range: what is known is how far it read.
    const missed = !complete
      ? `the release notes of ${where} could not be read within the time allowed for one changelog`
      : capped
        ? `the releases of ${where} were not read past page ${MAX_PAGES} (${PER_PAGE} per page), which is newer than this range: whether ${where} has release notes for ${input.pkg} between ${input.from} and ${input.to} is not known`
        : unmapped.length > 0
          ? `read ${pages.releases.length} release${pages.releases.length === 1 ? "" : "s"} of ${where} (${pages.pages} page${pages.pages === 1 ? "" : "s"}); their tags (${tagNames.join(", ")}${unmapped.length > tagNames.length ? ", ..." : ""}) could not be mapped to versions of ${input.pkg} between ${input.from} and ${input.to}, by name or by publish date`
          : `read ${pages.releases.length} release${pages.releases.length === 1 ? "" : "s"} of ${where} (${pages.pages} page${pages.pages === 1 ? "" : "s"}, to the end of the list or back past this range): none is tagged for ${input.pkg} between ${input.from} and ${input.to}`;
    const result: ChangelogResult & { pagesCapped?: boolean } =
      hits > 0
        ? {
            found: true,
            file: "GitHub releases",
            sections,
            source: "github-releases",
            url: releasesUrl,
            ...(complete && !cut ? {} : { incomplete: cut ?? CHANGELOG_INCOMPLETE_NOTE }),
            ...(capped ? { pagesCapped: true } : {}),
            ...(byDate.length > 0 ? { note: `${byDate.length} release${byDate.length === 1 ? "" : "s"} matched to a version by publish date, not by tag (${byDate.slice(0, 5).join("; ")}${byDate.length > 5 ? "; ..." : ""})` } : {}),
          }
        : { found: false, url: releasesUrl, reason: [...reasons, missed].join("; ") };
    const targetFound = sections.some((sec) => input.order(sec.version, input.to) === 0);
    // A cut-off parse depends on how busy the machine was, so it is kept only briefly.
    s.net.cache?.set(key, result, CACHE_SOURCE, complete && targetFound && !capped ? FOUND_TTL : MISS_TTL);
    return result;
  } catch (err) {
    // A rate limit or network failure is not remembered here (github-client.ts remembers it for the process).
    return { found: false, url: releasesUrl, reason: [...reasons, `GitHub releases could not be read: ${(err as Error).message}`].join("; ") };
  }
}
