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
import { selectRange, type ChangelogSection, type VersionOrder } from "../live/changelog.js";
import { githubSpendText, raiseLimitText, type GithubSession } from "../live/github-client.js";
import { GITHUB_CHANGELOG_ENV, getGithubChangelog, parseGithubRepo } from "../live/github-releases.js";
import { defaultBranchNote, listRepository, locateRelease, repositoryChangelog, repositoryGuides, repositoryReleaseNotes, type RepoWhere } from "../live/github-repo.js";
import { guideRank, type UpgradeSpan } from "../live/upgrade-guides.js";
import { getArchiveDocs, isPrerelease, type ChangelogResult, type PublishedVersion, type RegistryIndex, type UpgradeNet } from "../live/upgrade-sources.js";
import type { GuideDoc } from "./upgrade-impact-guides.js";
import { findNotesPointer, pointedSection, readPointed, saysRewrite } from "../live/notes-pointer.js";

export interface ResolvedChangelog {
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
  status: "covers" | "part" | "none" | "found" | "unread" | "cut";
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
  /** The upgrade's span when it crosses a major (guides and pre-release notes are looked for); null otherwise. */
  span: UpgradeSpan | null;
}

function rangeOf(result: ChangelogResult & { pagesCapped?: boolean }, req: ChangelogRequest) {
  if (!result.found || !result.sections) return { sections: [], coversRange: false };
  const r = selectRange(result.sections, req.from, req.to, req.firstInRange, req.order);
  // Releases read by tag past the page cap are some of the range, never all of it (openai: 6 of 16).
  return result.pagesCapped ? { ...r, coversRange: false } : r;
}

function statusOf(result: ChangelogResult, range: { sections: ChangelogSection[]; coversRange: boolean }): SourceRecord["status"] {
  return !result.found ? (/not read past page/i.test(result.reason ?? "") ? "cut" : /could not be read|could not be reached|rate limit|ran out/i.test(result.reason ?? "") ? "unread" : "none") : range.coversRange ? "covers" : range.sections.length > 0 ? "part" : "none";
}

function describe(result: ChangelogResult, range: { sections: ChangelogSection[]; coversRange: boolean }): string {
  if (!result.found) return result.reason ?? "no changelog";
  if (range.coversRange) return `${result.file ?? "changelog"}: covers the range (${range.sections.length} release${range.sections.length === 1 ? "" : "s"})`;
  if (range.sections.length === 0) return `${result.file ?? "changelog"}: no section for these releases`;
  return `${result.file ?? "changelog"}: covers ${range.sections.length} of the releases in the range, not all`;
}

/** X.0.0 of every major the upgrade crosses (0.x: every minor), written as the target is (Go keeps its `v`). */
export function crossedMajorStarts(span: UpgradeSpan, to: string): string[] {
  const v = /^v/.test(to) ? "v" : "";
  const [a, b] = span.from;
  const [x, y] = span.to;
  const out: string[] = [];
  if (a === 0 && x === 0) for (let m = b + 1; m <= y && out.length < 20; m++) out.push(`${v}0.${m}.0`);
  else for (let m = Math.max(a + 1, 1); m <= x && out.length < 20; m++) out.push(`${v}${m}.0.0`);
  return out;
}

const baseOf = (version: string) => version.replace(/^(v?\d+(?:\.\d+)*).*$/, "$1");

/** A section belongs to X.0.0 when it is X.0.0 or one of its pre-releases. */
function belongsTo(version: string, start: string, order: VersionOrder): boolean {
  return order(version, start) === 0 || order(baseOf(version), start) === 0;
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
    : { enabled: false, note: `The package names no GitHub repository, so turning GitHub on would not find release notes either; see release_notes_url.` };
}

export async function resolveChangelog(req: ChangelogRequest): Promise<ResolvedChangelog> {
  const sources: SourceRecord[] = [];
  const archiveWhere = `${req.index.name} ${req.to} registry archive`;
  const repo = parseGithubRepo(req.repository);
  /** Where the release sits in its repository, and the listing there (one api.github.com request). */
  const locateAndList = async (s: GithubSession, r: { owner: string; repo: string }, vcs: { sha: string; dir: string } | null): Promise<{ where: RepoWhere; listing: Awaited<ReturnType<typeof listRepository>> }> => {
    const facts = req.facts ? await req.facts().catch(() => null) : null;
    const opts = { sha: req.sha ?? facts?.sha ?? vcs?.sha ?? null, dir: (req.dir ?? facts?.dir ?? vcs?.dir ?? "").replace(/^\/+|\/+$/g, ""), pkg: req.index.name, version: req.to, ecosystem: req.index.ecosystem, tagPrefix: req.tagPrefix ?? null };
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
  const starts = span ? crossedMajorStarts(span, req.to) : [];
  const gaps = () => starts.filter((x) => !hasOwnNotes(range.sections, x, req.order));
  const links = (req.index.changelogLinks ?? []).filter((l) => /^https:\/\/(?:github\.com|raw\.githubusercontent\.com)\//i.test(l));
  const supplemented: string[] = [];

  if (!needFile && !needGuides && gaps().length === 0 && !early) return { changelog: chosen, range, guides, sources, supplemented };
  // GitHub off: said when the changelog is what it would have found (as before 6.7.0); a guide alone is not worth the line.
  if (!req.github) return { changelog: chosen, range, guides, sources, supplemented, ...(needFile ? { github_fallback: offBlock(repo, links) } : {}), ...prerelease(range, starts, req) };
  const s = req.github;
  const used: string[] = [];

  if (repo && (needFile || needGuides)) {
    const repoName = `github.com/${repo.owner}/${repo.repo}`;
    try {
      const { where, listing } = await (early ?? locateAndList(s, repo, archive.vcs));
      const at = where.kind === "default-branch" ? "the default branch" : where.kind === "commit" ? `commit ${where.ref.slice(0, 12)} (${req.to})` : `tag ${where.ref}`;
      if (!listing) sources.push({ source: "repository", where: repoName, status: "unread", result: `GitHub has no listing of ${repoName} at ${at} (not found or private)` });
      else {
        const found = where;
        const [file, repoGuides] = await Promise.all([
          needFile ? repositoryChangelog(s, repo, found, listing, { from: req.from, to: req.to, order: req.order, ecosystem: req.index.ecosystem }).catch((err: Error) => ({ found: false, reason: err.message }) as ChangelogResult) : Promise.resolve(null),
          needGuides && span ? repositoryGuides(s, repo, found, listing, span).catch((err: Error) => {
            sources.push({ source: "repository guides", where: `${repoName} at ${at}`, status: "unread", result: `could not be read: ${err.message}` });
            return [];
          }) : Promise.resolve([]),
        ]);
        const caveat = found.kind === "default-branch" ? `; ${defaultBranchNote(req.to)}` : "";
        if (file) {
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
          sources.push({ source: "repository guides", where: `${repoName} at ${at}`, status: repoGuides.length > 0 ? "found" : "none", result: repoGuides.length > 0 ? `${repoGuides.map((g) => g.path).join(", ")}${caveat}` : "no migration or upgrade guide for these versions" });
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
    });
    const ghRange = rangeOf(gh, req);
    sources.push({ source: "GitHub releases", where: gh.url ?? (repo ? `https://github.com/${repo.owner}/${repo.repo}/releases` : "GitHub"), status: statusOf(gh, ghRange), result: `${describe(gh, ghRange)}${gh.incomplete ? ` (${gh.incomplete})` : ""}` });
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
    sources.push({ source: "repository", where: req.repository ?? "(none)", status: "none", result: "the package names no GitHub repository, so neither its changelog file, its guides nor its release notes could be read" });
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
          sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo} at ${read.ref}`, status: "found", result: `${shown}: the ${pointer.version} release notes point to it for the differences` });
          used.push(`${shown}, linked from the release notes`);
        } else {
          sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo}`, status: "none", result: `the ${pointer.version} release notes point to ${shown} for the differences; ${read ? "that section was not found in it" : "it could not be read at the release's tag"}` });
        }
        pointsElsewhere = `the ${pointer.version} release notes point to ${shown} for the list of differences, so the entries flagged here are not the full list${rewrite ? " (the notes also say the package was rewritten)" : ""}`;
      } catch (err) {
        sources.push({ source: "linked document", where: `github.com/${repo.owner}/${repo.repo}`, status: "unread", result: `could not be read: ${(err as Error).message}` });
      }
    } else if (rewrite) {
      pointsElsewhere = `the notes of ${majorNotes.find((sec) => saysRewrite([sec]))?.version ?? "the new major"} say the package was rewritten, so the entries flagged here are unlikely to be the full list of changes`;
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
    ...(!repo && links.length === 0 ? { note: "The package names no GitHub repository; see release_notes_url." } : {}),
  };
  if (s.unavailable && s.mode === "anonymous" && !/raise the limit/.test(s.unavailable)) block.how_to_raise = raiseLimitText(s.mode);
  return { changelog: chosen, range, guides, sources, supplemented, github_fallback: block, ...prerelease(range, starts, req), ...(pointsElsewhere ? { pointsElsewhere } : {}) };
}

/** The note for crossed majors whose X.0.0 has no notes of its own, saying what stands in for them. */
function prerelease(range: { sections: ChangelogSection[] }, starts: string[], req: ChangelogRequest): { prereleaseNote?: string } {
  // Without any notes for the range there is nothing to stand in for X.0.0; the answer says the changelog is missing.
  if (range.sections.length === 0) return {};
  const notes: string[] = [];
  for (const x of starts) {
    if (hasOwnNotes(range.sections, x, req.order)) continue;
    const pre = range.sections.filter((s) => s.entries.length > 0 && isPrerelease(s.version, req.index.ecosystem) && belongsTo(s.version, x, req.order)).map((s) => s.version);
    notes.push(pre.length > 0 ? `${x} has no release notes of its own; the notes of its pre-releases (${pre.slice(0, 4).join(", ")}${pre.length > 4 ? ", ..." : ""}) are shown, marked prerelease` : `no release notes were found for ${x}, the first release of a major this upgrade crosses`);
  }
  return notes.length > 0 ? { prereleaseNote: notes.join("; ") } : {};
}
