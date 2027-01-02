// SPDX-License-Identifier: Apache-2.0
/**
 * Output shaping for `upgrade_impact`: cross-referencing changelog entries
 * with the project's symbols, concise vs detailed trimming, and the one-line
 * summary an agent reads first.
 *
 * Concise is the default because a multi-major upgrade (vite 6 -> 7 crosses
 * dozens of releases) produces hundreds of "fix typo"-class entries that
 * would bury the five that matter. Concise keeps EVERY breaking, deprecation
 * and security entry; of the plain changes it keeps up to 20 per version that
 * sit under an API or neutral heading ("Changed", "Methods", "Types", or none)
 * and up to 3 under an additive one ("Added", "Fixed", "Docs"), and states how
 * many it left out — omission is always visible, never silent.
 *
 * The neutral allowance is where the classifier's misses live: on the
 * 2026-10-03 panel, 11 of 15 breaking changes it called plain sat under
 * actix-web 4's "Functions" / "Methods" / "Types" headings, and three-per-version
 * hid them from the agent entirely.
 */

import { classifyHeading, type EntryKind } from "../live/changelog-classify.js";
import type { ChangelogSection } from "../live/changelog.js";
import { compareVersionPrecedence, parseSemverPrecedence } from "../live/semver-precedence.js";
import { parsePep440 } from "../live/version-compare.js";
import { matchSymbols } from "./upgrade-impact-callsites.js";
import { matchFeatures } from "./upgrade-impact-features.js";

export type ResponseFormat = "concise" | "detailed";

export interface ReportEntry {
  kind: EntryKind;
  text: string;
  /** The changelog heading or parent bullet the entry sits under ("Removed", "Breaking Changes"). */
  under?: string;
  /** Bullets nested under the entry: part of it, not counted as entries of their own. */
  details?: string[];
  touches_your_code?: boolean;
  matched_symbols?: string[];
  /** Cargo features this project enables that the entry names (a renamed or removed feature). */
  matched_features?: string[];
  /** String literals in your code that use the syntax this entry retires (route patterns and the like). */
  matched_literals?: Array<{ file: string; line: number; literal: string }>;
}

export interface ReportSection {
  version: string;
  date: string | null;
  entries: ReportEntry[];
  /** The release's notes as written, when they could not be split into entries. */
  raw_text?: string;
  /** Every entry of this release repeats one of these releases' (the notes were folded as duplicates). */
  same_entries_as?: string[];
  /** The registry lists no such version of this package (a heading of another package, or a release never published). */
  not_in_registry?: true;
  /** How many plain `change` entries of this release were left out (the concise per-release trim, and the answer's entry cap). */
  omitted_changes?: number;
  /** How many breaking, security or deprecation entries of this release the answer's entry cap left out. */
  omitted_flagged?: number;
  /** A pre-release's notes (4.0.0-beta): shown because they hold the major's changes. */
  prerelease?: true;
  /** Where this release's notes came from when not from the changelog named above (a crossed X.0.0 the changelog lacks). */
  from_source?: "github-releases";
}

/** Optional facts shapeChangelog uses to order and label sections. */
export interface ShapeOptions {
  /** True for X.0.0 of a crossed major and its pre-releases: those sections keep their entries first under the cap. */
  majorStart?: (version: string) => boolean;
  /** True for a pre-release version. */
  prerelease?: (version: string) => boolean;
  /** Versions whose notes came from GitHub releases into another changelog (upgrade-impact-changelog.ts). */
  supplemented?: ReadonlySet<string>;
  /**
   * Member names the project's importing files call (`request.is_ajax()`): an entry that names one in
   * code formatting (Django 4.0 "``HttpRequest.is_ajax()`` is removed") touches the code, as an
   * imported symbol does. Only code-formatted names count, so a prose word never matches.
   */
  calledNames?: ReadonlySet<string>;
  /** The package, whose own name is never a match (relevantSymbols). */
  pkg?: string;
}

/**
 * The imported symbols an entry names as this package's API (round 6, the strict rule): matchSymbols'
 * code-shaped matches, less (a) the package's own name or a segment of its import path (`@turf/turf`
 * matched "turf"), and (b) a name that only occurs inside a longer token joined by `-` or `/`
 * (`WebSocket` inside `Sec-WebSocket-Protocol`; H5).
 */
export function relevantSymbols(text: string, symbols: string[], pkg?: string): string[] {
  const own = new Set((pkg ?? "").toLowerCase().replace(/^@/, "").split(/[/:.-]+/).filter(Boolean));
  if (pkg) own.add(pkg.toLowerCase());
  return matchSymbols(text, symbols).filter((s) => {
    if (own.has(s.toLowerCase())) return false;
    const e = s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(String.raw`(?<![\w$-])${e}(?![\w$-])`).test(text);
  });
}

/** A member name specific enough to identify a call: it has an underscore or an inner capital, or is long. */
export function distinctiveName(n: string): boolean {
  // An exported Go/TS-style name (`Connect`, `Widget`) is not a prose word in code formatting; `props` and `title` are.
  // No length rule: `secondary` and `indicator` are prop names the project also uses, not calls into this package (MUI, H3).
  return /[a-z0-9]_[a-z0-9]/i.test(n) || /[a-z][A-Z]/.test(n) || (/^[A-Z][a-z0-9]/.test(n) && n.length >= 5);
}

/**
 * The member an entry names in code formatting: the last part of a dotted name (``HttpRequest.is_ajax()``
 * gives is_ajax; ``django.db.models.Foo`` gives Foo, never the qualifiers `django` or `models`).
 */
export function codeFormattedNames(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/(?<!`)`+([^`\n]{1,120})`+/g)) {
    const id = /([A-Za-z_]\w{3,40})\s*(?:\(\s*\))?\s*$/.exec(m[1].trim());
    if (id) out.add(id[1]);
  }
  return [...out];
}

export interface ShapedChangelog {
  sections: ReportSection[];
  breaking: number;
  deprecations: number;
  security: number;
  /** Breaking entries naming a symbol this project uses (deprecations are flagged per entry but not counted here). */
  touching: number;
  touchingSymbols: string[];
  truncated?: string;
  /** Entries left out because an earlier (newer) section already listed the same change. */
  duplicates?: number;
}

const CONCISE_NEUTRAL_PER_VERSION = 20;
const CONCISE_ADDITIVE_PER_VERSION = 3;
const DETAILED_ENTRY_CAP = 400;
/**
 * Entries a concise answer carries in all. The per-version trims above bound plain changes only:
 * a changelog whose every line reads as breaking came back whole (19,110 entries, 3 MB of text).
 */
const CONCISE_ENTRY_CAP = 150;
/**
 * Characters of entry text (with its details) a concise answer carries in all. Since 6.7.0 GitHub
 * release notes are read by default, and they run long: vitest 3 -> 4's concise changelog held 47 KB
 * of them and zod 3 -> 4's 37 KB (fix round a1201), where Track E measured 12 KB as the median
 * concise answer. The same rank order decides what stays.
 */
const CONCISE_TEXT_CAP = 7_000;
const entryChars = (e: ReportEntry): number => e.text.length + (e.details ?? []).reduce((n, d) => n + d.length, 0);
const KIND_ORDER: Record<EntryKind, number> = { breaking: 0, security: 1, deprecation: 2, change: 3 };
/** Contributor thanks and first-contribution lines (H5: "Thanks to new contributor" was counted as a deprecation). */
const THANKS = /^\W*(?:thanks?\b|thank you\b|new contributors?\b|.*\bmade their first contribution\b|kudos\b|shout-?out\b)/i;
/**
 * What the entry cap keeps first: an entry that names something this project uses, then breaking,
 * security and deprecation entries, then plain changes. The cap used to fill release by release,
 * newest first, so on a major followed by many releases it was the X.0.0 section, the one holding
 * the breaking list, that came back empty (pgx v4 -> v5.10.0: "28 entries flagged breaking
 * (2 touch your code)" in the summary, 2 of them and neither touching entry in the answer).
 */
// A line that points to a migration document is kept before plain entries (click, echo, python-gitlab
// lost theirs to low-value entries; H5).
const MIGRATION_POINTER = /\b(?:migration|upgrad(?:e|ing))\s+(?:guide|notes?|docs?|document)|\bsee\b.{0,60}\b(?:migrat|upgrad)/i;
const capRank = (e: ReportEntry): number => (e.touches_your_code ? 0 : MIGRATION_POINTER.test(e.text) ? 1 : 2 + KIND_ORDER[e.kind]);

/** Flag, order and trim changelog sections. Counts always cover every entry, trimmed or not. */
export function shapeChangelog(
  sections: ChangelogSection[],
  symbols: string[],
  format: ResponseFormat,
  /** Cargo features the project enables on the crate (upgrade-impact-features.ts). */
  features: string[] = [],
  opts: ShapeOptions = {},
): ShapedChangelog {
  const out: ShapedChangelog = {
    sections: [], breaking: 0, deprecations: 0, security: 0, touching: 0, touchingSymbols: [],
  };
  const touched = new Set<string>();
  const staged: Array<{ shaped: ReportSection; kept: ReportEntry[] }> = [];
  // A release's notes often repeat its prereleases' (axum 0.8.0 repeats the
  // 0.8.0-alpha/rc entries): read once, in the newest section, and counted
  // once. Measured 2026-10-02 in an agent eval: axum 0.7.9 -> 0.8.4 reported
  // "20 breaking changes" for about ten distinct ones.
  const seen = new Set<string>();
  // GitHub release notes list a change twice: the summary line, then the PR
  // line with its conventional-commit prefix and "by @user in <url>" (reqwest
  // 0.13: 12 such pairs). Neither makes it a different change.
  const key = (text: string) =>
    text
      .toLowerCase()
      .replace(/(?<!\s)\s+by @[\w.-]+(?:\[bot\])?\s+in\s+https?:\/\/\S+/g, "")
      .replace(/https?:\/\/\S+/g, "")
      .replace(/^\W*(?:feat|fix|chore|docs|refactor|perf|test|build|ci|style|deps)(?:\([^)]*\))?!?:\s*/, "")
      .replace(/\(\[?#\d+\]?\)|\[#\d+\]|#\d+/g, "")
      .replace(/[^a-z0-9]+/g, " ")
      .trim();

  // Where each entry was first seen, so a release whose entries all repeat another's says so (nom 8.0.0
  // was listed as "no entries" while shown elsewhere with 28; H5).
  const firstIn = new Map<string, string>();
  for (const section of sections) {
    const dupOf = new Set<string>();
    const unique = section.entries.filter((e) => {
      // Thanks and new-contributor lines are not changes: dropped before any real entry, never counted (H5).
      if (THANKS.test(e.text) || (e.under && THANKS.test(e.under))) return false;
      const k = key(e.text);
      if (!k || seen.has(k)) {
        if (k) {
          out.duplicates = (out.duplicates ?? 0) + 1;
          const other = firstIn.get(k);
          if (other && other !== section.version) dupOf.add(other);
        }
        return !k;
      }
      seen.add(k);
      firstIn.set(k, section.version);
      return true;
    });
    const entries: ReportEntry[] = unique.map((e) => {
      const entry: ReportEntry = {
        kind: e.kind,
        text: e.text,
        ...(e.under ? { under: e.under } : {}),
        ...(e.details?.length ? { details: e.details } : {}),
      };
      if (e.kind === "breaking" || e.kind === "deprecation") {
        // The nested points name the affected functions (date-fns 3.0) as often as the entry does.
        const text = [e.text, ...(e.details ?? [])].join(" ");
        // Only a distinctive name: `is_ajax`, `getServerSideProps`, `ugettext_lazy`; a bare common word
        // (toml's `Spanned::start`, against a project calling some other `.start()`) says nothing.
        const called = opts.calledNames ? codeFormattedNames(text).filter((n) => opts.calledNames!.has(n) && distinctiveName(n)) : [];
        const matched = [...new Set([...relevantSymbols(text, symbols, opts.pkg), ...called])];
        const matchedFeatures = matchFeatures(text, features);
        if (matched.length > 0) entry.matched_symbols = matched;
        if (matchedFeatures.length > 0) entry.matched_features = matchedFeatures;
        if (matched.length > 0 || matchedFeatures.length > 0) {
          entry.touches_your_code = true;
          if (e.kind === "breaking") {
            out.touching++;
            matched.forEach((s) => touched.add(s));
            matchedFeatures.forEach((f) => touched.add(`feature "${f}"`));
          }
        }
      }
      if (e.kind === "breaking") out.breaking++;
      else if (e.kind === "deprecation") out.deprecations++;
      else if (e.kind === "security") out.security++;
      return entry;
    });
    // Stable sort: entries touching your code first, then by kind, document order within.
    entries.sort(
      (a, b) =>
        Number(Boolean(b.touches_your_code)) - Number(Boolean(a.touches_your_code)) ||
        KIND_ORDER[a.kind] - KIND_ORDER[b.kind],
    );

    let kept = entries;
    const shaped: ReportSection = {
      version: section.version,
      date: section.date,
      entries: [],
      ...(unique.length === 0 && dupOf.size > 0 ? { same_entries_as: [...dupOf].slice(0, 3) } : {}),
      ...(section.raw_text ? { raw_text: section.raw_text } : {}),
      ...(opts.prerelease?.(section.version) ? { prerelease: true as const } : {}),
      ...(opts.supplemented?.has(section.version) ? { from_source: "github-releases" as const } : {}),
    };
    // The first release of a crossed major is not trimmed per release: its notes are where the major says
    // what it breaks in prose (ajv 7.0.0's "support for JSON-Schema draft-04 is removed"; H6). The cap still applies.
    if (format === "concise" && !opts.majorStart?.(section.version)) {
      const important = entries.filter((e) => e.kind !== "change");
      const others = entries.filter((e) => e.kind === "change");
      const additive = (e: ReportEntry) => {
        const ctx = e.under ? classifyHeading(e.under) : null;
        return ctx === "additive" || ctx === "fixes";
      };
      const neutral = others.filter((e) => !additive(e)).slice(0, CONCISE_NEUTRAL_PER_VERSION);
      const minor = others.filter(additive).slice(0, CONCISE_ADDITIVE_PER_VERSION);
      // Keep document order among the kept plain changes.
      const keptOthers = others.filter((e) => neutral.includes(e) || minor.includes(e));
      kept = [...important, ...keptOthers];
      if (others.length > keptOthers.length) {
        shaped.omitted_changes = others.length - keptOthers.length;
      }
    }
    staged.push({ shaped, kept });
    out.sections.push(shaped);
  }

  // The entry cap, over the whole answer: by capRank, and within a rank the first release of each
  // crossed major (and its pre-releases) first, then from the newest release back. The X.0.0 notes
  // are where a major says what it breaks in prose too: pgx 5.0.0 opens with "pgconn ... now
  // included in the main pgx repository", a plain line the cap dropped behind 32 later releases.
  const cap = format === "concise" ? CONCISE_ENTRY_CAP : DETAILED_ENTRY_CAP;
  const textCap = format === "concise" ? CONCISE_TEXT_CAP : Number.POSITIVE_INFINITY;
  const total = staged.reduce((n, s) => n + s.kept.length, 0);
  const totalChars = staged.reduce((n, s) => n + s.kept.reduce((m, e) => m + entryChars(e), 0), 0);
  let droppedFlagged = 0;
  let droppedPlain = 0;
  // Plain changes the concise per-release trim left out before the cap: the global figure counts both, so
  // it is the sum of every omitted_changes (two figures that never reconciled; H6).
  const trimmed = staged.reduce((n, s) => n + (s.shaped.omitted_changes ?? 0), 0);
  let cutByText = false;
  if (total <= cap && totalChars <= textCap) {
    for (const s of staged) s.shaped.entries = s.kept;
  } else {
    const chosen = new Set<ReportEntry>();
    let chars = 0;
    const isStart = (s: { shaped: ReportSection }) => Boolean(opts.majorStart?.(s.shaped.version));
    const capOrder = [...staged].sort((a, b) => Number(isStart(b)) - Number(isStart(a)));
    for (let rank = 0; rank <= 2 + KIND_ORDER.change && chosen.size < cap && chars < textCap; rank++) {
      for (const s of capOrder) {
        for (const e of s.kept) {
          if (chosen.size >= cap || chars >= textCap) break;
          if (capRank(e) !== rank) continue;
          chosen.add(e);
          chars += entryChars(e);
        }
      }
    }
    cutByText = chars >= textCap;
    for (const s of staged) {
      s.shaped.entries = s.kept.filter((e) => chosen.has(e));
      const left = s.kept.filter((e) => !chosen.has(e));
      const plain = left.filter((e) => e.kind === "change").length;
      if (plain > 0) s.shaped.omitted_changes = (s.shaped.omitted_changes ?? 0) + plain;
      if (left.length > plain) s.shaped.omitted_flagged = left.length - plain;
      droppedPlain += plain;
      droppedFlagged += left.length - plain;
    }
  }

  out.touchingSymbols = [...touched].sort();
  if (droppedFlagged + droppedPlain > 0) {
    const count = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;
    const what =
      droppedFlagged === 0
        ? `every breaking, security and deprecation entry is shown, and ${count(droppedPlain + trimmed, "plain change was", "plain changes were")} left out`
        : `${count(droppedFlagged, "breaking, security or deprecation entry", "breaking, security or deprecation entries")}${droppedPlain + trimmed > 0 ? ` and ${count(droppedPlain + trimmed, "plain change", "plain changes")}` : ""} ${droppedFlagged + droppedPlain + trimmed === 1 ? "was" : "were"} left out`;
    const parts = trimmed > 0 && droppedPlain > 0 ? ` (${trimmed} by the per-release limit on plain changes, ${droppedPlain} by the cap)` : trimmed > 0 ? ` (by the per-release limit on plain changes)` : "";
    const kept = opts.majorStart ? "the first release of each crossed major and the newest releases are kept first" : "the newest releases are kept first";
    out.truncated =
      format === "concise"
        ? `concise output is capped at ${CONCISE_ENTRY_CAP} entries and ${CONCISE_TEXT_CAP.toLocaleString("en-US")} characters of entry text${cutByText ? " (the character cap was reached)" : ""}; ${what}${parts}; ${kept} (counts still include them; each release says how many under omitted_changes and omitted_flagged, and these add up to the figures here; ask for response_format "detailed" or a narrower version range to read them)`
        : `detailed output is capped at ${DETAILED_ENTRY_CAP} entries; ${what}${parts}; ${kept} (counts still include them; each release says how many under omitted_changes and omitted_flagged, and these add up to the figures here; ask for a narrower version range to read them)`;
  }
  return out;
}

/**
 * MAJOR.MINOR.PATCH(-pre) for the semver-based helpers (upgrade type, majors crossed): PEP 440
 * `3.0rc1` -> `3.0.0-pre`, Go `v1.2.3` -> `1.2.3`.
 */
export function semverish(v: string, eco: string): string {
  if (eco !== "PyPI") return v.replace(/^v(?=\d)/, "");
  const p = parsePep440(v);
  if (!p) return v;
  const [a = 0, b = 0, c = 0] = p.release;
  return `${a}.${b}.${c}${p.pre || p.dev !== null ? "-pre" : ""}`;
}

export type UpgradeType = "patch" | "minor" | "major" | "prerelease" | "unknown";

/**
 * Upgrade class by semver. A 0.x minor bump is reported as "major": under
 * caret rules (npm and Cargo alike) 0.32 -> 0.37 is as breaking as 1 -> 2.
 */
export function upgradeType(from: string, to: string): UpgradeType {
  const a = parseSemverPrecedence(from);
  const b = parseSemverPrecedence(to);
  if (!a || !b) return "unknown";
  if (b.prerelease.length > 0) return "prerelease";
  if (a.major !== b.major) return "major";
  if (a.major === 0 && a.minor !== b.minor) return "major";
  // ^0.0.3 admits only 0.0.3: any 0.0.x change is breaking (dependency_health and dependency_check agree).
  if (a.major === 0 && a.minor === 0 && a.patch !== b.patch) return "major";
  if (a.minor !== b.minor) return "minor";
  return "patch";
}

/** Major versions crossed (0.x minors count as majors, matching `upgradeType`). */
export function majorsCrossed(from: string, to: string): number {
  const a = parseSemverPrecedence(from);
  const b = parseSemverPrecedence(to);
  if (!a || !b) return 0;
  if (a.major === 0 && b.major === 0) return Math.max(0, b.minor - a.minor);
  return Math.max(0, b.major - a.major);
}

/**
 * `majorsCrossed` for versions as a task names them: "0.13", "7.x", "v2",
 * "1.4.0". A partial version is read as the start of its line (0.13 ->
 * 0.13.0, 7.x -> 7.0.0). Null when either side is unreadable. A plain
 * major-number compare read reqwest 0.12 -> 0.13 as 0 majors crossed, and
 * the briefing called a breaking upgrade safe to delegate.
 */
export function majorsCrossedLoose(from: string | null, to: string | null): number | null {
  const pad = (v: string | null): string | null => {
    const m = v ? /^v?(\d+)(?:\.(\d+|[x*]))?(?:\.(\d+|[x*]))?/i.exec(v.trim()) : null;
    if (!m) return null;
    const num = (s: string | undefined) => (s === undefined || /[x*]/i.test(s) ? "0" : s);
    return `${m[1]}.${num(m[2])}.${num(m[3])}`;
  };
  const a = pad(from);
  const b = pad(to);
  if (!a || !b) return null;
  return majorsCrossed(a, b);
}

/** Up to `count` published versions nearest to `wanted` by precedence, for "version not found" errors. */
export function nearestVersions(published: string[], requested: string, count = 5): string[] {
  // "7" / "7.x" / "7.1" are not semver: read them as the start of that line,
  // or every comparison is unreadable and the suggestion list comes back empty.
  const parts = requested.replace(/\.[x*]$/i, "").split(".");
  const wanted = /^\d+(\.\d+){0,2}$/.test(parts.join(".")) ? [...parts, "0", "0"].slice(0, 3).join(".") : requested;
  const below = published.filter((v) => (compareVersionPrecedence(v, wanted) ?? 1) < 0);
  const above = published.filter((v) => (compareVersionPrecedence(v, wanted) ?? -1) > 0);
  // Prefer an even split; let either side fill in when the other runs short.
  const fromAbove = Math.min(above.length, count - Math.min(below.length, Math.floor(count / 2)));
  const fromBelow = Math.min(below.length, count - fromAbove);
  return [...below.slice(below.length - fromBelow), ...above.slice(0, fromAbove)];
}

export interface SummaryInput {
  pkg: string;
  /**
   * Major lines that have a published release in (from, to] (0.x: minor lines), from the registry's
   * own version list. uuid 3.4.0 -> 8.3.2 crosses 2 (7 and 8: there is no 4, 5 or 6), not 5.
   */
  majorLines?: number;
  /** Breaking entries shown after the caps (the count is of all of them). */
  breakingShown?: number;
  /** Advisories the target has that the installed version does not. */
  introducedAdvisories?: string[];
  /** Documents returned raw because they could not be split by version ("Changes (package archive)"). */
  rawDocuments?: string[];
  from: string;
  to: string;
  releases: number;
  breaking: number;
  touching: number;
  touchingSymbols: string[];
  /** missing = no changelog file; no_entries = a file with no section for these releases; partial = some of them. */
  changelog: "missing" | "no_entries" | "partial" | "complete";
  advisoriesFixed: number | null;
  /**
   * The package's advisories that still affect the target (advisories_remaining), one per
   * vulnerability; null or 0 when none, or unknown. Said in the sentence that counts the fixed ones:
   * "2 advisories fixed" alone read as a clean target for lodash 4.17.21, which two still affect
   * (audit 2026-12-20, F-UI-2).
   */
  advisoriesRemaining?: number | null;
  /** Versions as the ecosystem writes them (`v1.2.3`, `3.0rc1`); `from`/`to` are their semver reading. */
  fromLabel?: string;
  toLabel?: string;
  /** Where the entries came from when not the archive ("GitHub release notes"). */
  changelogFrom?: string | null;
  /** How to get a changelog that is missing (the opt-in GitHub fallback), when it would help. */
  githubHint?: string | null;
  /** Go: the upgrade moves to another module path. */
  pathChange?: { from: string; to: string; files: number } | null;
  /**
   * npm: what the target exact-pins or narrowly ranges, when that is affected or could not be
   * checked (upgrade-impact-held.ts). Said in the summary: "2 advisories fixed" alone read as a
   * clean target for express 4.21.2 (pre-publish round 10, W6).
   */
  held?: string | null;
  /**
   * Where a changelog was looked for and what each place gave, in a few words ("package archive:
   * none; repository: none at v4.1.12; GitHub releases: covers part"). When present, a missing
   * changelog is said of these places, not of the archive alone.
   */
  searched?: string | null;
  /** Migration guides shown in the answer ("docs/guide/migration.md (repository, 2 sections touch your code)"). */
  guides?: string[];
  /** Same-repository packages reported beside it, one short clause each. */
  related?: string[];
  /** Why GitHub could not be read (rate limit, unreachable), when it could not. */
  githubProblem?: string | null;
}

/** The one sentence a human or agent reads first. */
export function summarize(input: SummaryInput): string {
  const majors = input.majorLines ?? majorsCrossed(input.from, input.to);
  const parts = [
    majors > 0 ? `${majors} major version${majors === 1 ? "" : "s"}` : null,
    `${input.releases} release${input.releases === 1 ? "" : "s"}`,
  ].filter(Boolean);
  let breaking: string;
  const atLeast = input.changelog === "partial" ? "at least " : "";
  const hint = input.githubHint ? `; ${input.githubHint}` : "";
  const guides = input.guides && input.guides.length > 0 ? input.guides : null;
  const readGuides = guides ? `; read the migration guide${guides.length === 1 ? "" : "s"} in migration_guides: ${guides.join("; ")}` : "";
  if (input.changelog === "missing" || input.changelog === "no_entries") {
    // Said of the places actually read, and never as "nothing in the archive" beside a guide found there.
    const why = input.searched
      ? input.rawDocuments && input.rawDocuments.length > 0
        ? `no changelog for these releases could be split by version (${input.searched})`
        : `no changelog for these releases was ${/not read past page/.test(input.searched) ? "read" : "found"} (${input.searched})`
      : guides
        ? "the package archive ships a migration guide but no changelog for these releases"
        : input.changelog === "missing"
          ? "no changelog found in the package archive"
          : "the package's changelog has no entries for these releases";
    // A guide found where no changelog was: the guide is where the breaks are written, and it is named.
    breaking = guides ? `${why}, so no entries are flagged${readGuides}` : input.rawDocuments && input.rawDocuments.length > 0 ? `${why}, so no entries are flagged` : `${why}, so breaking changes are unknown (see release_notes_url${hint})`;
  } else {
    // "flagged", not "N breaking changes": the flags come from headings and
    // wording and are neither exhaustive nor always right (_meta.classification).
    // None flagged on a major is not "nothing breaks": golang-jwt v5's release notes are prose and its
    // breaks are in MIGRATION_GUIDE.md (fix round a1201).
    const flagged =
      input.breaking === 0 && majors > 0
        ? `this tool's reading flagged no entry as breaking${atLeast ? " in the releases read" : ""}`
        : `this tool's reading flagged ${atLeast}${input.breaking} entr${input.breaking === 1 ? "y" : "ies"} as breaking${input.breakingShown !== undefined && input.breakingShown < input.breaking ? `, ${input.breakingShown} shown` : ""} (read the notes: the flags are not the size of the change)`;
    if (input.touching > 0) {
      const names = input.touchingSymbols.slice(0, 5).join(", ");
      const verb = input.breaking === 1 ? "it touches" : `${input.touching} touch`;
      breaking = `${flagged} (${verb} your code: ${names})`;
    } else breaking = flagged;
    if (input.changelogFrom) breaking += ` (from ${input.changelogFrom})`;
    if (input.changelog === "partial" && (input.githubHint || input.searched)) breaking += ` (the changelog covers only part of the range${input.searched ? `: ${input.searched}` : ""}${hint})`;
    breaking += readGuides;
    // On a major, the notes are what is read: a change made only in code is not seen (fix round a1201, H3).
    if (majors > 0) breaking += "; changes the notes do not describe (written as prose this tool does not flag, or made only in code) are not detected";
  }
  if (input.rawDocuments && input.rawDocuments.length > 0) breaking += `; notes not read into entries for some releases, so their text is returned raw in raw_documents: ${input.rawDocuments.join(", ")}`;
  if (input.githubProblem) breaking += `; GitHub could not be read: ${input.githubProblem}`;
  const related = input.related && input.related.length > 0 ? `; ${input.related.join("; ")}` : "";
  const remaining = input.advisoriesRemaining ?? 0;
  const remain = remaining > 0 ? `, ${remaining} still ${remaining === 1 ? "affects" : "affect"} ${input.toLabel ?? input.to} (advisories_remaining)` : "";
  const advisories =
    input.advisoriesFixed === null ? "advisories unknown (OSV unreachable)" : `${input.advisoriesFixed} ${input.advisoriesFixed === 1 ? "advisory" : "advisories"} fixed${remain}`;
  const path = input.pathChange
    ? `, module path changes to ${input.pathChange.to} (${input.pathChange.files} ${input.pathChange.files === 1 ? "file imports" : "files import"} ${input.pathChange.from})`
    : "";
  const held = input.held ? (input.held.startsWith("NOT CHECKED") ? `; ${input.held}` : `; but ${input.held}`) : "";
  // A target that brings an advisory the installed version does not have is said here, not only in a list (ws, kin-openapi; H5).
  const introduced = input.introducedAdvisories && input.introducedAdvisories.length > 0 ? `; the target has ${input.introducedAdvisories.length} ${input.introducedAdvisories.length === 1 ? "advisory" : "advisories"} the installed version does not (${input.introducedAdvisories.slice(0, 4).join(", ")}${input.introducedAdvisories.length > 4 ? ", ..." : ""})` : "";
  return `${input.pkg} ${input.fromLabel ?? input.from} -> ${input.toLabel ?? input.to}: ${parts.join(", ")}${path}, ${breaking}, ${advisories}${introduced}${held}${related}.`;
}
