// SPDX-License-Identifier: Apache-2.0
/**
 * Same-repository packages that cross a major with the upgrade (live/upgrade-related.ts finds
 * them), each with its changelog read through the same sources as the package itself
 * (upgrade-impact-changelog.ts), so a break written under the sibling's name is in the answer:
 * react-router-dom 6 -> 7 is a re-export of react-router 7, whose changelog says that
 * `useNavigate()` now returns a promise.
 *
 * Two steps, so the network part runs beside the package's own reads and the project scan:
 * resolveRelated reads, shapeRelated trims with the symbols the scan found.
 *
 * Bounded: at most MAX_RELATED packages, and of each only the entries that are flagged or touch
 * this project's code, at most RELATED_ENTRY_CAP, with what was left out said.
 */

import type { GithubSession } from "../live/github-client.js";
import { parseSpan, type UpgradeSpan } from "../live/upgrade-guides.js";
import { findRelatedPackages, MAX_RELATED, targetRequirements, type InstalledCopy, type RelatedPackage, type RelatedSearch, type TargetFacts } from "../live/upgrade-related.js";
import { isPrerelease, versionOrder, type UpgradeEcosystem, type UpgradeNet } from "../live/upgrade-sources.js";
import { quoteThirdParty } from "../untrusted-text.js";
import { crossedMajorStarts, resolveChangelog, type ResolvedChangelog } from "./upgrade-impact-changelog.js";
import { shapeGuides } from "./upgrade-impact-guides.js";
import { semverish, shapeChangelog, type ReportSection } from "./upgrade-impact-report.js";

/** Entries kept per related package: the flagged ones and those touching your code. */
const RELATED_ENTRY_CAP = 12;
/** Characters of entry text (with details) kept per related package. */
const RELATED_TEXT_CAP = 3_000;

export interface ResolvedRelated {
  ecosystem: UpgradeEcosystem;
  pkg: string;
  to: string;
  search: RelatedSearch;
  items: Array<{ r: RelatedPackage; resolved: ResolvedChangelog; span: UpgradeSpan | null }>;
}

export interface RelatedReport {
  related: Array<Record<string, unknown>>;
  note: string | null;
  /** One clause per related package, for the summary. */
  clauses: string[];
}

/** Find the related packages and read each one's changelog and guides. */
export async function resolveRelated(args: {
  net: UpgradeNet;
  ecosystem: UpgradeEcosystem;
  pkg: string;
  to: string;
  repository: string | null;
  installed: InstalledCopy[];
  github: GithubSession | null;
  npmFacts: () => Promise<TargetFacts | null>;
}): Promise<ResolvedRelated | null> {
  const { net, ecosystem } = args;
  const requirements = await targetRequirements(net, ecosystem, args.pkg, args.to, ecosystem === "npm" ? await args.npmFacts().catch(() => null) : null).catch(() => null);
  if (!requirements || requirements.length === 0) return null;
  const search = await findRelatedPackages({ net, ecosystem, pkg: args.pkg, repository: args.repository, requirements, installed: args.installed });
  if (search.related.length === 0 && search.leftOut.length === 0) return null;
  const order = versionOrder(ecosystem);
  const items = await Promise.all(
    search.related.map(async (r) => {
      const target = r.index.versions.find((v) => v.version === r.to);
      if (!target) return null;
      const inRange = r.index.versions.filter((v) => (order(v.version, r.from) ?? 0) > 0 && (order(v.version, r.to) ?? 1) <= 0);
      const stable = inRange.filter((v) => !isPrerelease(v.version, ecosystem));
      const span = parseSpan(semverish(r.from, ecosystem), semverish(r.to, ecosystem));
      const since = inRange.map((v) => v.published).filter((p): p is string => Boolean(p)).sort()[0] ?? null;
      const resolved = await resolveChangelog({ net, index: r.index, target, from: r.from, to: r.to, firstInRange: stable[0]?.version ?? r.to, order, github: args.github, repository: r.repository, since, rangeVersions: stable.map((v) => v.version), publishedInRange: inRange.map((v) => v.version), span });
      return { r, resolved, span };
    }),
  );
  return { ecosystem, pkg: args.pkg, to: args.to, search, items: items.filter((i): i is NonNullable<typeof i> => i !== null) };
}

/**
 * The related packages as the answer shows them, trimmed with the project's symbols. One whose
 * notes are the package's own (the same GitHub releases, the same file: @vitest/spy and vitest
 * share vitest's releases) or who has no notes and no guide adds nothing, and is only named.
 */
export function shapeRelated(found: ResolvedRelated, symbols: string[], projectNames: ReadonlySet<string>, main: { source?: string; url?: string; file?: string; entryTexts?: ReadonlySet<string> }): RelatedReport {
  const { ecosystem, pkg, to } = found;
  const order = versionOrder(ecosystem);
  const related: Array<Record<string, unknown>> = [];
  const clauses: string[] = [];
  const shared: string[] = [];
  const empty: string[] = [];
  for (const { r, resolved, span } of found.items) {
    const c = resolved.changelog;
    // The same notes, by source or by text: a monorepo's one CHANGELOG read for @mui/system repeated
    // Material UI's entries "under its name" (H3). Most of its in-range entries already in the main answer = the same notes.
    const texts = resolved.range.sections.flatMap((s) => s.entries.map((e) => e.text));
    const overlap = main.entryTexts && texts.length > 0 ? texts.filter((x) => main.entryTexts!.has(x)).length / texts.length : 0;
    const same = (c.found && c.source === main.source && (c.url ?? c.file) === (main.url ?? main.file) && c.source !== "archive") || overlap >= 0.6;
    if (same) {
      shared.push(r.index.name);
      continue;
    }
    if (!c.found && resolved.guides.length === 0) {
      empty.push(`${r.index.name} ${r.from} -> ${r.to}`);
      continue;
    }
    const starts = span ? crossedMajorStarts(span, r.to, r.index.versions.filter((v) => (order(v.version, r.from) ?? 0) > 0 && (order(v.version, r.to) ?? 1) <= 0).map((v) => v.version)) : [];
    const majorStart = (v: string) => starts.some((x) => order(v, x) === 0 || order(v.replace(/^(v?\d+(?:\.\d+)*)[^]*$/, "$1"), x) === 0);
    const shaped = shapeChangelog(resolved.range.sections, symbols, "concise", [], {
      pkg: r.index.name,
      majorStart,
      prerelease: (v) => isPrerelease(v, ecosystem),
      supplemented: new Set(resolved.supplemented),
    });
    const { sections, leftOut } = keepFlagged(shaped.sections, majorStart);
    const guides = span ? shapeGuides(resolved.guides, { span, symbols, projectNames, format: "concise", pkg: r.index.name }).slice(0, 1) : [];
    const counted = resolved.changelog.found && resolved.range.sections.length > 0;
    clauses.push(
      counted
        ? `also ${r.name} ${r.from} -> ${r.to} (same repository, required by ${pkg} ${to}): ${shaped.breaking} entr${shaped.breaking === 1 ? "y" : "ies"} flagged breaking${shaped.touching > 0 ? ` (${shaped.touching} touch your code: ${shaped.touchingSymbols.slice(0, 4).join(", ")})` : ""}, in related_packages`
        : `also ${r.name} ${r.from} -> ${r.to} (same repository, required by ${pkg} ${to}): no changelog found for it where this tool looked, see related_packages`,
    );
    related.push({
      package: r.index.name,
      from_version: r.from,
      to_version: r.to,
      reason: `${pkg} ${to} requires ${r.name} ${quoteThirdParty(r.spec, 40)}, published from the same repository (${r.repository}); this project has ${r.name} ${r.from} installed, so the upgrade moves it across a major too. Shown are the notes found for ${r.name} itself.`,
      changelog: resolved.changelog.found
        ? {
            found: true,
            file: resolved.changelog.file,
            ...(resolved.changelog.source && resolved.changelog.source !== "archive" ? { source: resolved.changelog.source, url: resolved.changelog.url } : {}),
            covers_range: resolved.range.coversRange,
            sections,
            ...(leftOut > 0 ? { entries_left_out: `${leftOut} entr${leftOut === 1 ? "y is" : "ies are"} not listed here: only entries flagged breaking, deprecation or security, or touching your code, are, at most ${RELATED_ENTRY_CAP} and ${RELATED_TEXT_CAP.toLocaleString("en-US")} characters, touching ones and the first release of each crossed major first; call upgrade_impact for ${r.name} itself to read them all` } : {}),
            ...(resolved.prereleaseNote ? { prerelease_note: resolved.prereleaseNote } : {}),
          }
        : { found: false, reason: resolved.changelog.reason },
      breaking_changes_count: counted ? shaped.breaking : null,
      changelog_sources: resolved.sources,
      ...(guides.length > 0 ? { migration_guides: guides } : {}),
    });
  }
  const notes: string[] = [];
  if (shared.length > 0) notes.push(`${shared.join(", ")} ${shared.length === 1 ? "comes" : "come"} from the same repository and ${shared.length === 1 ? "crosses" : "cross"} a major too, with the same release notes as ${pkg} (shown above)`);
  if (empty.length > 0) notes.push(`${empty.join(", ")}: from the same repository and across a major too, and no changelog or guide for ${empty.length === 1 ? "it" : "them"} was found where this tool looked`);
  const { leftOut, unchecked } = found.search;
  if (leftOut.length > 0) notes.push(`${leftOut.length} more same-repository ${leftOut.length === 1 ? "package crosses" : "packages cross"} a major and ${leftOut.length === 1 ? "is" : "are"} not shown (at most ${MAX_RELATED}): ${leftOut.join(", ")}; call upgrade_impact for each`);
  if (unchecked > 0) notes.push(`${unchecked} more dependenc${unchecked === 1 ? "y crosses" : "ies cross"} a major for this project, but whether ${unchecked === 1 ? "it comes" : "they come"} from the same repository was not looked up`);
  return { related, note: notes.length > 0 ? notes.join("; ") : null, clauses };
}

/** Of shaped sections, the entries flagged or touching your code, at most RELATED_ENTRY_CAP: touching ones first, then those of a crossed X.0.0. */
function keepFlagged(sections: ReportSection[], majorStart: (version: string) => boolean): { sections: ReportSection[]; leftOut: number } {
  let leftOut = 0;
  const out: ReportSection[] = [];
  const ordered = sections
    .flatMap((s) => s.entries.map((e) => ({ e, start: majorStart(s.version) })))
    .filter(({ e }) => e.touches_your_code || e.kind !== "change")
    .sort((a, b) => Number(Boolean(b.e.touches_your_code)) - Number(Boolean(a.e.touches_your_code)) || Number(b.start) - Number(a.start));
  const wanted = new Set<ReportSection["entries"][number]>();
  let chars = 0;
  for (const { e } of ordered) {
    if (wanted.size >= RELATED_ENTRY_CAP || chars >= RELATED_TEXT_CAP) break;
    wanted.add(e);
    chars += e.text.length + (e.details ?? []).reduce((n, d) => n + d.length, 0);
  }
  for (const s of sections) {
    const entries = s.entries.filter((e) => wanted.has(e));
    leftOut += s.entries.length - entries.length + (s.omitted_changes ?? 0) + (s.omitted_flagged ?? 0);
    if (entries.length > 0) out.push({ version: s.version, date: s.date, entries, ...(s.prerelease ? { prerelease: true as const } : {}), ...(s.from_source ? { from_source: s.from_source } : {}) });
  }
  return { sections: out, leftOut };
}
