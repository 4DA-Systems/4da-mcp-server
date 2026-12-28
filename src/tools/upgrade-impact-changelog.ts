// SPDX-License-Identifier: Apache-2.0
/**
 * Which changelog `upgrade_impact` reports, which migration guides it found, and what it says
 * about every source it read or could not read.
 *
 * Changelog sources, in order; a later one replaces an earlier one only when it covers more of
 * the range:
 *   1. the changelog at the root of the target version's registry archive;
 *   2. the package's changelog file in its repository, read at the release's commit or tag
 *      (github-repo.ts), package directory first, then the root;
 *   3. the repository's GitHub releases (github-releases.ts).
 * Each is read only when the ones before it do not cover the range: a patch or minor upgrade whose
 * archive changelog covers it never contacts GitHub.
 *
 * On a major upgrade two more things are looked for:
 * - migration and upgrade guides: those in the archive (root and documentation folders), else
 *   those in the repository (upgrade-guides.ts decides what a guide is);
 * - for each crossed major whose X.0.0 has no notes in the chosen changelog (zod has no v4.0.0
 *   release at all), the notes of X.0.0 or of its pre-releases from GitHub releases, marked as
 *   such.
 *
 * GitHub is read by default, anonymously (Decision 34 item 4, 2026-12-04; github-client.ts).
 * With FOURDA_GITHUB_CHANGELOG=false nothing is asked of it and the answer says what was not
 * read and how to allow it. Nothing is ever guessed in place of a changelog.
 */

import { pushAll } from "../array-utils.js";
import { quoteThirdParty } from "../untrusted-text.js";
import { rawExcerpt } from "../live/raw-retrieval.js";
import { ownSections, selectRange, type ChangelogSection, type VersionOrder } from "../live/changelog.js";
import { githubSpendText, raiseLimitText, type GithubSession } from "../live/github-client.js";
import { GITHUB_CHANGELOG_ENV, getGithubChangelog, parseGithubRepo } from "../live/github-releases.js";
import { defaultBranchNote, listRepository, locateRelease, repositoryChangelog, repositoryGuides, repositoryReleaseNotes, type RepoWhere } from "../live/github-repo.js";
import { guideRank, type UpgradeSpan } from "../live/upgrade-guides.js";
import { getArchiveDocs, isPrerelease, type ChangelogResult, type PublishedVersion, type RegistryIndex, type UpgradeNet } from "../live/upgrade-sources.js";
import type { GuideDoc } from "./upgrade-impact-guides.js";
import { findNotesPointer, pointedSection, readPointed, saysRewrite } from "../live/notes-pointer.js";
import { withoutTail } from "../text-runs.js";

export interface ResolvedChangelog {
  /**
   * Documents in hand that could not be split by version for this range (retriever first, round 5):
   * their raw text around every mention of a range version, bounded, with the path.
   */
  rawDocuments?: RawDocument[];
  /** PyPI: the import names the target's archive shows (top_level.txt or its packages). */
  pyTopLevel?: string[];
  /** Said when the crossed major's notes point to another document for the differences, or say the package was rewritten. */
  pointsElsewhere?: string;
  changelog: ChangelogResult;
  range: { sections: ChangelogSection[]; coversRange: boolean };
  /** Present when GitHub was asked, or would have been asked had FOURDA_GITHUB_CHANGELOG allowed it. */
  github_fallback?: Record<string, unknown>;
  /** Migration guides found in the archive and the repository, unranked (upgrade-impact-guides.ts shapes them). */
  guides: GuideDoc[];
  /** Every source read, or that could not be read, in this server's words. */
  sources: SourceRecord[];
  /** Versions whose sections were added from GitHub releases because the chosen changelog had no notes for them. */
  supplemented: string[];
  /** Set when a crossed major's X.0.0 has no notes of its own; says what is shown in its place. */
  prereleaseNote?: string;
}

export interface SourceRecord {
  source: "archive" | "archive guides" | "repository file" | "repository guides" | "repository" | "GitHub releases" | "linked document" | "repository release notes";
  where: string;
  /** covers / part / none: what a changelog source gave; found: guides; unread: it could not be read. */
  status: "covers" | "part" | "none" | "found" | "unread" | "cut" | "raw";
  result: string;
}

export interface ChangelogRequest {
  net: UpgradeNet;
  index: RegistryIndex;
  target: PublishedVersion;
  from: string;
  to: string;
  firstInRange: string;
  order: VersionOrder;
  /** How GitHub is read in this call; null when FOURDA_GITHUB_CHANGELOG=false. */
  github: GithubSession | null;
  /** Repository to read (Go: the proxy's VCS origin when known). */
  repository: string | null;
  /** Go: the module's tag prefix in its repository. */
  tagPrefix?: string | null;
  /** The commit the release was published from, when its registry records it (npm gitHead, Go origin hash). */
  sha?: string | null;
  /** The package's directory in its repository (npm repository.directory, Go subdirectory). */
  dir?: string | null;
  /** The same two facts read on demand (npm's version document is asked for only when the repository is read). */
  facts?: () => Promise<{ sha: string | null; dir: string | null } | null>;
  /** The earliest registry publish time of a version in (from, to]: where reading releases may stop. */
  since?: string | null;
  /** Registry versions in (from, to], oldest first: GitHub releases read by tag past the page cap. */
  rangeVersions?: string[];
  /** Versions of the package published under another name or module path (Go: the old major's module). */
  knownVersions?: string[];
  /** Every registry version in (from, to], pre-releases included, oldest first: the crossed majors are read from it. */
  publishedInRange?: string[];
  /** The upgrade's span when it crosses a major (guides and pre-release notes are looked for); null otherwise. */
  span: UpgradeSpan | null;
}

type RangeView = { sections: ChangelogSection[]; coversRange: boolean; inRange?: number; of?: number; others?: number };

function rangeOf(result: ChangelogResult & { pagesCapped?: boolean }, req: ChangelogRequest): RangeView {
  if (!result.found || !result.sections) return { sections: [], coversRange: false };
  // A shared changelog's headings that name another package of the repository are not this one's (H6).
  const r = selectRange(ownSections(result.sections, req.index.name), req.from, req.to, req.firstInRange, req.order);
  // Only the sections strictly inside (from, to] are the range's (nom said "covers the range (2 releases)" for 1; H5).
  const inside = r.sections.filter((s) => (req.order(s.version, req.from) ?? 1) > 0 && (req.order(s.version, req.to) ?? 1) <= 0);
  // "Covers the range" means a section for every release in versions_between, by the registry's list
  // (http-proxy-middleware said it for 1 of 7; H5). Releases read by tag past the page cap never cover it.
  const listed = req.rangeVersions ?? [];
  // K of N count one set, the listed releases: a section for a pre-release or for a version the list does
  // not hold is a separate, labelled number ("68 of the 47" counted ajv's betas in K; H6).
  const matched = listed.filter((v) => inside.some((s) => req.order(s.version, v) === 0)).length;
  const others = listed.length === 0 ? 0 : inside.filter((s) => !listed.some((v) => req.order(s.version, v) === 0)).length;
  const every = listed.length === 0 || matched === listed.length;
  return { sections: r.sections, coversRange: r.coversRange && every && !result.pagesCapped, inRange: listed.length === 0 ? inside.length : matched, of: listed.length, others };
}

function statusOf(result: ChangelogResult, range: { sections: ChangelogSection[]; coversRange: boolean }): SourceRecord["status"] {
  return !result.found ? (/not read past page/i.test(result.reason ?? "") ? "cut" : /could not be read|could not be reached|rate limit|ran out/i.test(result.reason ?? "") ? "unread" : "none") : range.coversRange ? "covers" : range.sections.length > 0 ? "part" : "none";
}

function describe(result: ChangelogResult, range: RangeView): string {
  if (!result.found) return result.reason ?? "no changelog";
  const n = range.inRange ?? range.sections.length;
  const o = range.others ?? 0;
  const also = o > 0 ? `; notes for ${o} other version${o === 1 ? "" : "s"} in the range (pre-releases, or versions versions_between does not list) were read too` : "";
  if (range.coversRange) return `${result.file ?? "changelog"}: covers the range (${n} release${n === 1 ? "" : "s"})${also}`;
  if (n === 0) return `${result.file ?? "changelog"}: no section for these releases${also}`;
  return `${result.file ?? "changelog"}: has sections for ${n}${range.of ? ` of the ${range.of}` : ""} releases in the range, not all${also}`;
}

/** How many major lines (0.x: minor lines) other than `from`'s have a published version in the list: uncapped (three.js 0.128 -> 0.185 crosses 57). */
export function countMajorLines(published: string[], from: string): number {
  const lineOf = (v: string) => {
    const m = /^v?(\d+)\.(\d+)/.exec(v);
    return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : null;
  };
  const own = lineOf(from);
  return new Set(published.map(lineOf).filter((l): l is string => l !== null && l !== own)).size;
}

/** X.0.0 of every major the upgrade crosses (0.x: every minor), written as the target is (Go keeps its `v`). */
export function crossedMajorStarts(span: UpgradeSpan, to: string, published?: string[]): string[] {
  // From the registry's own version list when given: a major with no published release is never named
  // (uuid 3 -> 8 has no 4, 5 or 6; fix round a1201, H3). The line's X.0.0 when published, else its first release.
  if (published) {
    const lineOf = (v: string) => {
      const m = /^v?(\d+)\.(\d+)/.exec(v);
      return m ? (m[1] === "0" ? `0.${m[2]}` : m[1]) : null;
    };
    const fromLine = lineOf(`${span.from[0]}.${span.from[1]}`);
    const out: string[] = [];
    const seen = new Set<string>();
    for (const v of published) {
      const line = lineOf(v);
      if (!line || line === fromLine || seen.has(line)) continue;
      seen.add(line);
      const same = published.filter((x) => lineOf(x) === line);
      const zero = same.find((x) => /^v?\d+\.\d+\.0$/.test(x) && (line.startsWith("0.") || /^v?\d+\.0\.0$/.test(x)));
      // X.0.0 itself, or X.0.0 when only its pre-releases are published (their notes stand in for it),
      // else the line's first stable release, else its first release.
      const zeroPre = same.find((x) => /^v?(\d+)\.0\.0-/.test(x) && !line.startsWith("0."));
      // Never a version outside the list: X.0.0 unpublished in the range is not named (cheerio "1.0.0 has no
      // release notes of its own" for a 1.0.0-rc.9 target; H5); its first pre-release stands for the line.
      out.push(zero ?? zeroPre ?? same.find((x) => !/-/.test(x)) ?? same[0]);
    }
    return out.slice(0, 20);
  }
  const v = /^v/.test(to) ? "v" : "";
  const [a, b] = span.from;
  const [x, y] = span.to;
  const out: string[] = [];
  if (a === 0 && x === 0) for (let m = b + 1; m <= y && out.length < 20; m++) out.push(`${v}0.${m}.0`);
  else for (let m = Math.max(a + 1, 1); m <= x && out.length < 20; m++) out.push(`${v}${m}.0.0`);
  return out;
}

const baseOf = (version: string) => version.replace(/^(v?\d+(?:\.\d+)*)[^]*$/, "$1");

/** A section belongs to X.0.0 when it is X.0.0 or one of its pre-releases. */
function belongsTo(version: string, start: string, order: VersionOrder): boolean {
  // A start that is itself a pre-release (the line's first published release) takes the others of its X.Y.Z.
  return order(version, start) === 0 || order(baseOf(version), start) === 0 || baseOf(version).replace(/^v/, "") === baseOf(start).replace(/^v/, "");
}

function hasOwnNotes(sections: ChangelogSection[], start: string, order: VersionOrder): boolean {
  return sections.some((s) => order(s.version, start) === 0 && s.entries.length > 0);
}

function offBlock(repo: { owner: string; repo: string } | null, links: string[]): Record<string, unknown> {
  const where = repo ? `github.com/${repo.owner}/${repo.repo}` : links.length > 0 ? "the changelog the project links on GitHub" : null;
  return where
    ? {
        enabled: false,
        how_to_enable: `${GITHUB_CHANGELOG_ENV} is set to off, so GitHub was not asked. Unset it (GitHub is then read without credentials) or set it to true (GITHUB_TOKEN is then sent) to read the changelog, migration guides and release notes on ${where}. GitHub receives the repository name and which files and releases are read, nothing else.`,
      }
    : { enabled: false, note: `The registry entry names no GitHub repository, so turning GitHub on would not find release notes either; see release_notes_url.` };
}

export async function resolveChangelog(req: ChangelogRequest): Promise<ResolvedChangelog> {
  const sources: SourceRecord[] = [];
  const archiveWhere = `${req.index.name} ${req.to} registry archive`;
  const repo = parseGithubRepo(req.repository);
  /** Where the release sits in its repository, and the listing there (one api.github.com request). */
  const locateAndList = async (s: GithubSession, r: { owner: string; repo: string }, vcs: { sha: string; dir: string } | null): Promise<{ where: RepoWhere; listing: Awaited<ReturnType<typeof listRepository>> }> => {
    const facts = req.facts ? await req.facts().catch(() => null) : null;
    const opts = { sha: req.sha ?? facts?.sha ?? vcs?.sha ?? null, dir: (req.dir ?? facts?.dir ?? vcs?.dir ?? "").replace(/^\/+|(?<!\/)\/+$/g, ""), pkg: req.index.name, version: req.to, ecosystem: req.index.ecosystem, tagPrefix: req.tagPrefix ?? null };
    let where = await locateRelease(s, r, opts);
    let listing = await listRepository(s, r, where);
    // A recorded commit GitHub does not have (published from an unpushed checkout): the release's tag instead.
    if (!listing && where.kind === "commit") {
      where = await locateRelease(s, r, { ...opts, sha: null });
      listing = await listRepository(s, r, where);
    }
    return { where, listing };
  };
  // A major upgrade nearly always needs the repository's listing (its guides, its changelog file), so
  // it is asked for while the archive downloads; a crate names its commit only inside the archive.
  const early = req.github && repo && req.span && req.index.ecosystem !== "crates.io" ? locateAndList(req.github, repo, null) : null;
  early?.catch(() => undefined);
  const archive = await getArchiveDocs(req.net, req.index, req.target);
  let chosen = archive.changelog;
  let range = rangeOf(chosen, req);
  sources.push({ source: "archive", where: archiveWhere, status: archive.unread ? "unread" : statusOf(chosen, range), result: describe(chosen, range) });
  const guides: GuideDoc[] = archive.guides.map((g) => ({ origin: "archive", path: g.path, text: g.text }));
  if (req.span && archive.guides.length > 0) sources.push({ source: "archive guides", where: archiveWhere, status: "found", result: `${archive.guides.length} guide file${archive.guides.length === 1 ? "" : "s"}: ${archive.guides.slice(0, 4).map((g) => g.path).join(", ")}${archive.guides.length > 4 ? ", ..." : ""}` });
  const span = req.span;
  // Guides: the archive's when it ships one that fits the upgrade; the repository is looked in only when it does not.
  const archiveGuide = span !== null && archive.guides.some((g) => guideRank(g.path, span) !== null);
  const needFile = !range.coversRange;
  const needGuides = span !== null && !archiveGuide;
  const starts = span ? crossedMajorStarts(span, req.to, req.publishedInRange ?? req.rangeVersions) : [];
  const gaps = () => starts.filter((x) => !hasOwnNotes(range.sections, x, req.order));
  const links = (req.index.changelogLinks ?? []).filter((l) => /^https:\/\/(?:github\.com|raw\.githubusercontent\.com)\//i.test(l));
  const supplemented: string[] = [];

  let repoFileDoc: { path: string; text: string; parsed: ChangelogResult } | null = null;
  const finish = (r: ResolvedChangelog): ResolvedChangelog => ({ ...withRawDocuments(r, archive.documents ?? [], repoFileDoc, req, [archive.changelog, repoFileDoc?.parsed ?? null]), ...(archive.pyTopLevel ? { pyTopLevel: archive.pyTopLevel } : {}) });
  if (!needFile && !needGuides && gaps().length === 0 && !early) return finish({ changelog: chosen, range, guides, sources, supplemented });
  // GitHub off: said when the changelog is what it would have found (as before 6.7.0); a guide alone is not worth the line.
  if (!req.github) return finish({ changelog: chosen, range, guides, sources, supplemented, ...(needFile ? { github_fallback: offBlock(repo, links) } : {}), ...prerelease(range, starts, req) });
  const s = req.github;
  const used: string[] = [];

  if (repo && (needFile || needGuides)) {
    const repoName = `github.com/${repo.owner}/${repo.repo}`;
    try {
      const { where, listing } = await (early ?? locateAndList(s, repo, archive.vcs));
      const at = where.kind === "default-branch" ? "the default branch" : where.kind === "commit" ? `commit ${where.ref.slice(0, 12)} (${req.to})` : `tag ${where.ref}`;
      if (!listing) sources.push({ source: "repository", where: repoName, status: "unread", result: `GitHub answered "not found" for the listing of ${repoName} at ${at} (missing or private)` });
      else {
        const found = where;
        const [file, repoGuides] = await Promise.all([
          needFile ? repositoryChangelog(s, repo, found, listing, { from: req.from, to: req.to, order: req.order, ecosystem: req.index.ecosystem, pkg: req.index.name }).catch((err: Error) => ({ found: false, reason: err.message }) as ChangelogResult) : Promise.resolve(null),
          needGuides && span ? repositoryGuides(s, repo, found, listing, span).catch((err: Error) => {
            sources.push({ source: "repository guides", where: `${repoName} at ${at}`, status: "unread", result: `could not be read: ${err.message}` });
            return [];
          }) : Promise.resolve([]),
        ]);
        const caveat = found.kind === "default-branch" ? `; ${defaultBranchNote(req.to)}` : "";
        if (file) {
          if (file.rawText && file.file) repoFileDoc = { path: file.file, text: file.rawText, parsed: file };
          const fileRange = rangeOf(file, req);
          sources.push({ source: "repository file", where: `${repoName} at ${at}`, status: statusOf(file, fileRange), result: `${describe(file, fileRange)}${caveat}` });
          if (file.found && (fileRange.coversRange || fileRange.sections.length > range.sections.length)) {
            chosen = found.kind === "default-branch" ? { ...file, incomplete: [file.incomplete, defaultBranchNote(req.to)].filter(Boolean).join("; ") } : file;
            range = fileRange;
            used.push("repository changelog file");
          }
        }
        // One notes file per release beside the changelog (Pillow `docs/releasenotes/10.0.0.rst`, where
        // CHANGES.rst only says "Remove deprecations for Pillow 10.0.0"): the crossed majors' first
        // releases are read from them and their entries added to those releases.
        if (span && starts.length > 0 && !(chosen.file ?? "").includes("one notes file per release")) {
          const notes = await repositoryReleaseNotes(s, repo, found, listing, { from: req.from, to: req.to, order: req.order, ecosystem: req.index.ecosystem }, (v) => starts.some((x) => belongsTo(v, x, req.order))).catch(() => null);
          if (notes?.found && notes.sections && notes.sections.length > 0) {
            const merged = range.sections.map((sec) => ({ ...sec, entries: [...sec.entries] }));
            let added = 0;
            for (const n of notes.sections) {
              const same = merged.find((sec) => req.order(sec.version, n.version) === 0);
              const fresh = n.entries.filter((e) => !same?.entries.some((x) => x.text === e.text));
              if (fresh.length === 0) continue;
              added += fresh.length;
              if (same) pushAll(same.entries, fresh);
              else merged.push({ ...n, entries: fresh });
            }
            if (added > 0) {
              merged.sort((a, b) => req.order(b.version, a.version) ?? 0);
              range = { sections: merged, coversRange: range.coversRange };
              used.push(`release-notes files in ${notes.path ?? "the repository"}`);
            }
            sources.push({ source: "repository release notes", where: `${repoName} at ${at}`, status: "found", result: `${notes.file}: ${notes.sections.map((x) => x.version).join(", ")} read${added > 0 ? `, ${added} entries added to those releases` : ", nothing beyond the changelog"}` });
          }
        }
        if (needGuides) {
          sources.push({ source: "repository guides", where: `${repoName} at ${at}`, status: repoGuides.length > 0 ? "found" : "none", result: repoGuides.length > 0 ? `${repoGuides.map((g) => g.path).join(", ")}${caveat}` : `looked for documents named for migrating, upgrading or what's new, and for such sections in the README and what's-new pages, in ${repoName} at ${at}: none found for these versions` });
          for (const g of repoGuides) guides.push({ origin: "repository", path: g.path, text: g.text, url: g.url, ref: found.ref, ...(found.kind === "default-branch" ? { refNote: defaultBranchNote(req.to) } : {}) });
          if (repoGuides.length > 0) used.push("repository guides");
        }
      }
    } catch (err) {
      sources.push({ source: "repository", where: repoName, status: "unread", result: `could not be read: ${(err as Error).message}` });
    }
  }

  const missing = gaps();
  if ((repo || links.length > 0) && (!range.coversRange || missing.length > 0)) {
    const gh = await getGithubChangelog(s, {
      pkg: req.index.name,
      ecosystem: req.index.ecosystem,
      repository: req.repository,
      changelogLinks: req.index.changelogLinks,
      from: req.from,
      to: req.to,
      tagPrefix: req.tagPrefix ?? null,
      order: req.order,
      since: req.since ?? null,
      ...(req.rangeVersions ? { rangeVersions: req.rangeVersions } : {}),
      registryDates: req.index.versions.filter((v) => (req.order(v.version, req.from) ?? 0) > 0 && (req.order(v.version, req.to) ?? 1) <= 0).map((v) => [v.version, v.published] as [string, string | null]),
    });
    // A release whose tag names a version the registry does not list for this package is another
    // package's (windows-rs tags 0.48.5 for windows-targets; H3): left out, and the rest are said to be
    // a repository's shared notes, which may describe its other packages.
    if (gh.found && gh.sections) {
      // A pre-release tag spelled differently from the registry (v4.0.0-beta vs 4.0.0-beta.1) counts when the registry has its X.Y.Z line.
      const base = (v: string) => withoutTail(v.replace(/^v/, ""), /[-+]/g);
      const bare = (v: string) => v.replace(/^v/, "").replace(/\+incompatible$/, "");
      // Go: the old module's versions count too (fiber v2.52.x beside /v3), and a tag spells v25.0.13 for v25.0.13+incompatible.
      const all = [...req.index.versions.map((x) => x.version), ...(req.knownVersions ?? [])];
      const known = (v: string) => all.some((x) => req.order(x, v) === 0 || bare(x) === bare(v) || (/-/.test(v) && base(x) === base(v)));
      const foreign = gh.sections.filter((sec) => !known(sec.version)).map((sec) => sec.version);
      if (foreign.length > 0) {
        gh.sections = gh.sections.filter((sec) => known(sec.version));
        gh.note = `${foreign.length} tagged release${foreign.length === 1 ? "" : "s"} of this repository (${foreign.slice(0, 5).join(", ")}${foreign.length > 5 ? ", ..." : ""}) ${foreign.length === 1 ? "is" : "are"} not ${foreign.length === 1 ? "a version" : "versions"} of ${req.index.name} in the registry and ${foreign.length === 1 ? "is" : "are"} left out; the repository's tags are shared, so the notes kept may also describe other packages published from it`;
        if (gh.sections.length === 0) Object.assign(gh, { found: false, reason: gh.note });
      }
    }
    const ghRange = rangeOf(gh, req);
    sources.push({ source: gh.source === "github-file" ? "repository file" : "GitHub releases", where: gh.url ?? (repo ? `https://github.com/${repo.owner}/${repo.repo}/releases` : "GitHub"), status: statusOf(gh, ghRange), result: `${describe(gh, ghRange)}${gh.incomplete ? ` (${gh.incomplete})` : ""}${gh.found && gh.note ? `; ${gh.note}` : ""}` });
    if (gh.found) {
      if (!range.coversRange && (ghRange.coversRange || ghRange.sections.length > range.sections.length)) {
        chosen = gh;
        range = ghRange;
        used.push(gh.source === "github-file" ? "the changelog the project links on GitHub" : "GitHub release notes");
      } else if (missing.length > 0) {
        // The chosen changelog has no notes for a crossed X.0.0: its own or its pre-releases' from the releases.
        const add = ghRange.sections.filter((sec) => missing.some((x) => belongsTo(sec.version, x, req.order)) && !range.sections.some((r) => req.order(r.version, sec.version) === 0));
        if (add.length > 0) {
          const merged = [...range.sections, ...add].sort((a, b) => req.order(b.version, a.version) ?? 0);
          range = { sections: merged, coversRange: range.coversRange };
          pushAll(supplemented, add.map((a) => a.version));
          used.push("GitHub release notes for the crossed major");
        }
      }
    }
  } else if (!repo && links.length === 0 && (needFile || needGuides)) {
    sources.push({ source: "repository", where: req.repository ?? "(none)", status: "none", result: "the registry entry names no GitHub repository, so neither its changelog file, its guides nor its release notes could be read" });
  }

  // The crossed major's notes point to a document for the list of differences (go-toml 2.0.0: the README),
  // or say the package was rewritten: the pointed section is read as a guide, and the entries are not the full list.
  let pointsElsewhere: string | undefined;
  if (span && repo && range.sections.length > 0) {
    const majorNotes = range.sections.filter((sec) => starts.some((x) => belongsTo(sec.version, x, req.order)));
    const pointer = findNotesPointer(majorNotes, repo.owner, repo.repo);
    const rewrite = saysRewrite(majorNotes);
    if (pointer) {
      try {
        const read = await readPointed(s, repo.owner, repo.repo, pointer, req.tagPrefix ?? null);
        const section = read ? pointedSection(pointer.path, read.text, pointer.anchor) : null;
        const shown = `${pointer.path}${pointer.anchor ? `#${pointer.anchor}` : ""}`;
        if (read && section) {
          guides.unshift({ origin: "repository", path: shown, text: section, url: `https://github.com/${repo.owner}/${repo.repo}/blob/${read.ref}/${pointer.path}${pointer.anchor ? `#${pointer.anchor}` : ""}`, ref: read.ref, refNote: `linked from the ${pointer.version} release notes`, pointed: true });
          sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo} at ${read.ref}`, status: "found", result: `${shown}: linked from the ${pointer.version} release notes ("${quoteThirdParty(pointer.quote.slice(0, 160)) || pointer.quote.slice(0, 160)}")` });
          used.push(`${shown}, linked from the release notes`);
        } else {
          sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo}`, status: "none", result: `${shown} is linked from the ${pointer.version} release notes; ${read ? "the linked section was not found in it" : "it could not be read at the release's tag"}` });
        }
        pointsElsewhere = `the ${pointer.version} release notes say: "${quoteThirdParty(pointer.quote) || pointer.quote}"${read && section ? `; this tool read ${shown} at ${read.ref} and shows it in migration_guides` : ""}`;
      } catch (err) {
        sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo}`, status: "unread", result: `could not be read: ${(err as Error).message}` });
      }
    } else if (rewrite) {
      const said = majorNotes.flatMap((sec) => sec.entries.filter((e) => saysRewrite([{ ...sec, entries: [e] }])).map((e) => ({ v: sec.version, text: e.text })))[0];
      if (said) pointsElsewhere = `the ${said.v} notes say: "${quoteThirdParty(said.text.slice(0, 240)) || said.text.slice(0, 240)}"`;
    }
  }

  const block: Record<string, unknown> = {
    enabled: true,
    mode: s.mode === "token" ? "token (GITHUB_TOKEN sent when set)" : "anonymous (no credentials sent)",
    used: used.length > 0,
    ...(used.length > 0 ? { contributed: used } : {}),
    ...(chosen.source && chosen.source !== "archive" ? { source: chosen.source, url: chosen.url } : {}),
    requests: githubSpendText(s),
    ...(s.unavailable ? { unavailable: s.unavailable } : {}),
    ...(s.skipped.length > 0 ? { not_read: s.skipped.map((x) => `${x}: the time this call allows for GitHub ran out`) } : {}),
    ...(!repo && links.length === 0 ? { note: "The registry entry names no GitHub repository; see release_notes_url." } : {}),
  };
  if (s.unavailable && s.mode === "anonymous" && !/raise the limit/.test(s.unavailable)) block.how_to_raise = raiseLimitText(s.mode);
  return finish({ changelog: chosen, range, guides, sources, supplemented, github_fallback: block, ...prerelease(range, starts, req), ...(pointsElsewhere ? { pointsElsewhere } : {}) });
}

/** The note for crossed majors whose X.0.0 has no notes of its own, saying what stands in for them. */
function prerelease(range: { sections: ChangelogSection[] }, starts: string[], req: ChangelogRequest): { prereleaseNote?: string } {
  // Without any notes for the range there is nothing to stand in for X.0.0; the answer says the changelog is missing.
  if (range.sections.length === 0) return {};
  const notes: string[] = [];
  for (const x of starts) {
    if (hasOwnNotes(range.sections, x, req.order)) continue;
    const pre = range.sections.filter((s) => s.entries.length > 0 && isPrerelease(s.version, req.index.ecosystem) && belongsTo(s.version, x, req.order)).map((s) => s.version);
    notes.push(pre.length > 0 ? `${x} has no release notes of its own; the notes of its pre-releases (${pre.slice(0, 4).join(", ")}${pre.length > 4 ? ", ..." : ""}) are shown, marked prerelease` : `the notes read have no section for ${x}, the first published release of its line`);
  }
  return notes.length > 0 ? { prereleaseNote: notes.join("; ") } : {};
}

export interface RawDocument {
  source: "package archive" | "repository";
  path: string;
  /** Could not be split at all, or split with no entries read for the versions named (a heading-less mention, a section read as empty). */
  status: "could not be split by version" | "split by version, no entries read for these versions";
  /** The top of the document and the lines around each mention of a range version. */
  text: string;
  versions_mentioned: string[];
  omitted_chars: number;
}

/** Raw text kept per document and per answer (concise answers stay well under 50 KB). */
const RAW_PER_DOC = 3_500;
const RAW_DOCS = 3;

/**
 * Retriever first: a document the tool holds whose text names a range version, but whose versions
 * the parser could not split out for this range, is returned raw (rawExcerpt) instead of being
 * summarised as "none". The place's status becomes "raw", and its sentence says so.
 */
function withRawDocuments(r: ResolvedChangelog, archiveDocs: Array<{ path: string; text: string }>, repoFile: { path: string; text: string } | null, req: ChangelogRequest, parses: Array<ChangelogResult | null>): ResolvedChangelog {
  const same = (a: string, b: string) => a === b || a.endsWith(`/${b}`) || b.endsWith(`/${a}`);
  // The parse of this document, when it was split into version sections (sentry-sdk's, ginkgo's CHANGELOG.md; H6).
  const splitOf = (path: string) => parses.find((c) => c?.found && c.file && (c.sections?.length ?? 0) > 0 && same(c.file, path)) ?? null;
  const all = req.publishedInRange ?? req.rangeVersions ?? [];
  // The range versions the chosen notes do not deliver: no section, or a section the parser read as
  // empty (entries inside a code fence; H4). Only their text is returned raw.
  const missing = all.filter((v) => !r.range.sections.some((s) => s.entries.length > 0 && (req.order(s.version, v) === 0 || s.version.replace(/^v/, "") === v.replace(/^v/, ""))));
  const chosenFile = r.range.sections.length > 0 ? r.changelog.file ?? null : null;
  const isChosen = (path: string) => Boolean(chosenFile) && (chosenFile === path || chosenFile!.endsWith(`/${path}`));
  const out: RawDocument[] = [];
  const add = (source: RawDocument["source"], d: { path: string; text: string }) => {
    if (out.length >= RAW_DOCS || out.some((x) => x.path === d.path)) return;
    // The chosen notes' file: only the range versions it does not deliver. Any other document in hand
    // (jwx `Changes`, which the parser could not split while the releases covered most of the range;
    // H4): its text for the whole range, so it is never left as "none".
    // A document that was split (not chosen) only for what the answer does not deliver either.
    const split = splitOf(d.path);
    const want = isChosen(d.path) || split ? missing : all;
    if (want.length === 0) return;
    const ex = rawExcerpt(d.text, want, RAW_PER_DOC);
    if (ex) out.push({ source, path: d.path, status: split || isChosen(d.path) ? "split by version, no entries read for these versions" : "could not be split by version", ...ex });
  };
  for (const d of archiveDocs) add("package archive", d);
  if (repoFile) add("repository", repoFile);
  if (out.length === 0) return r;
  const sources = r.sources.map((s) => {
    // The same file read from both places (jwx `Changes` in the module zip and the repository) is one raw document for both.
    const repoName = repoFile?.path ?? null;
    const mine = out.filter((d) => (s.source === "archive" && d.source === "package archive") || (s.source === "repository file" && (d.source === "repository" || (repoName !== null && (d.path === repoName || repoName.endsWith(`/${d.path}`))))));
    if (mine.length === 0) return s;
    const named = [...new Set(mine.flatMap((d) => d.versions_mentioned))];
    const list = `${named.slice(0, 4).join(", ")}${named.length > 4 ? ` and ${named.length - 4} more` : ""}`;
    const whole = mine.filter((d) => d.status === "could not be split by version").map((d) => d.path);
    const part = mine.filter((d) => d.status !== "could not be split by version").map((d) => d.path);
    const said = [
      whole.length > 0 ? `${whole.join(", ")}: could not be split by version` : null,
      part.length > 0 ? `${part.join(", ")}: split by version, but no entries were read for some releases` : null,
    ].filter(Boolean).join("; ");
    return { ...s, status: "raw" as const, result: `${said}; the text around ${list} is returned raw in raw_documents (${s.result})` };
  });
  return { ...r, sources, rawDocuments: out };
}