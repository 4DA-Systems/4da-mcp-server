// SPDX-License-Identifier: Apache-2.0
/**
 * Which sections of a migration guide `upgrade_impact` shows (live/upgrade-guides.ts finds and reads
 * the guides): the parts about the versions the upgrade crosses, ranked by what THIS project imports
 * and calls, trimmed to a size an agent reads. Every heading and excerpt is third-party text and goes
 * through sanitizeThirdParty.
 */

import * as path from "node:path";
import { classifyEntry } from "../live/changelog-classify.js";
import { guideOrder, guideRank, lineRelation, parseGuideSections, textRelation, versionLines, type DocSection, type UpgradeSpan } from "../live/upgrade-guides.js";
import { sanitizeThirdParty } from "../untrusted-text.js";
import { distinctiveName, relevantSymbols } from "./upgrade-impact-report.js";
import { projectReadFile, projectStat } from "../project-fs.js";
import { withoutTail } from "../text-runs.js";

export interface GuideDoc {
  origin: "archive" | "repository";
  /** Path as shown: below the package root (archive) or the repository root (repository). */
  path: string;
  text: string;
  /** github.com page of the file at the ref it was read at (repository guides). */
  url?: string;
  ref?: string;
  /** Present when the ref is the default branch, not the target release. */
  refNote?: string;
  /** The section a release note points to for the list of differences (notes-pointer.ts): a guide to the crossed major. */
  pointed?: true;
}

export interface GuideContext {
  span: UpgradeSpan;
  /** Symbols this project imports from the package (your_code.symbols_used). */
  symbols: string[];
  /** Member and function names used in this project's files that import the package. */
  projectNames: ReadonlySet<string>;
  format: "concise" | "detailed";
  /** The package, so a guide titled with its name and a major ("PyMongo 4 Migration Guide") is read as one about these versions. */
  pkg?: string;
}

export interface GuideSectionOut {
  heading: string;
  text: string;
  touches_your_code?: true;
  matched?: string[];
}

export interface ShapedGuide {
  source: "archive" | "repository";
  path: string;
  url?: string;
  ref?: string;
  ref_note?: string;
  /** The version line its path names, when it names one this upgrade crosses or starts from. */
  names_version?: string;
  /** "versions": about moving between versions of this package; "general": general upgrade advice, not about these versions. */
  kind: "versions" | "general";
  kind_note?: string;
  headings: string[];
  headings_total: number;
  headings_note?: string;
  sections: GuideSectionOut[];
  sections_total: number;
  sections_left_out: number;
  left_out_note?: string;
}

const LIMITS = {
  concise: { guides: 2, sections: 8, chars: 550, totalChars: 4_500, headings: 200, mustWin: 16, minChars: 220 },
  detailed: { guides: 4, sections: 40, chars: 1_600, totalChars: 48_000, headings: 200, mustWin: 40, minChars: 400 },
} as const;
const HEADING_MAX = 100;
/** Words too common to say a section is about this project's code. */
const COMMON_NAMES = new Set(["true", "false", "null", "none", "self", "this", "default", "string", "number", "object", "function", "class", "import", "export", "return", "async", "await", "const", "value", "values", "type", "types", "name", "names", "data", "options", "option", "config", "then", "catch", "length", "push", "keys", "items", "args", "kwargs", "init", "main", "test", "tests", "file", "path"]);
const BREAKING_WORDS = /\b(?:remov|drop|renam|no longer|replac|deprecat|breaking|moved?\b|incompatib|changes? to|now (?:requires?|returns?|throws?|raises?))/i;

/** Names a guide section writes as code: `x.y()`, ``Query.get()``, `name()` in its heading. Last segment, without `()` or a leading `.`. */
export function codeNames(heading: string, prose: string): string[] {
  const names = new Set<string>();
  const add = (raw: string) => {
    const last = withoutTail(raw, /\(/g).split(/[.:#/]+/).filter(Boolean).pop() ?? "";
    if (/^[A-Za-z_]\w{3,40}$/.test(last) && !COMMON_NAMES.has(last.toLowerCase())) names.add(last);
  };
  for (const m of `${heading}\n${prose}`.matchAll(/`([^`\n]{1,80})`/g)) add(m[1].trim());
  for (const m of heading.matchAll(/\b([A-Za-z_][\w.]{2,60})\(\)/g)) add(m[1]);
  return [...names];
}

/**
 * Names written as a member or a call in code formatting: `.errors`, `decode()`, `Response.charset`,
 * `Spanned::start`: such a span is code whatever the word, unlike `props` or `title` alone.
 */
export function memberShapedNames(text: string, imported: ReadonlySet<string> = new Set()): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/(?<!`)`+([^`\n]{1,80})`+/g)) {
    const span = m[1].trim();
    const call = /^(?:[A-Za-z_][\w]*(?:\.|::))*([A-Za-z_]\w{2,40})\(\s*\)$/.exec(span);
    const lead = /^\.([A-Za-z_]\w{2,40})$/.exec(span);
    // `Type.member` counts when the type is one the project imports from this package, or the member is distinctive.
    const qual = /^([A-Za-z_][\w]*)(?:\.|::)([A-Za-z_]\w{2,40})$/.exec(span);
    // A call or a member read counts when the name is distinctive or its qualifier is a type the project
    // imports from this package: `db.session.commit()` is a generic method on another object (H5).
    const callQual = /^(?:([A-Za-z_][\w]*)(?:\.|::))+[A-Za-z_]\w*\(\s*\)$/.exec(span)?.[1];
    const callName = call?.[1] && (distinctiveName(call[1]) || (callQual !== undefined && imported.has(callQual))) ? call[1] : undefined;
    const leadName = lead?.[1] && distinctiveName(lead[1]) ? lead[1] : undefined;
    const name = callName ?? leadName ?? (qual && (imported.has(qual[1]) || distinctiveName(qual[2])) ? qual[2] : undefined);
    if (name && !COMMON_NAMES.has(name.toLowerCase())) out.add(name);
  }
  return [...out];
}

/**
 * Member and function names used in source text: `.name` and `name(`. Read from the files that
 * import the package, so a guide section saying "`.errors` was removed" ranks first in a project
 * that reads `.errors`.
 */
export function namesUsedIn(source: string, into: Set<string>, cap = 20_000): void {
  for (const m of source.matchAll(/(?:\.|\b)([A-Za-z_]\w{3,40})\s*\(|\.([A-Za-z_]\w{3,40})\b/g)) {
    if (into.size >= cap) return;
    into.add(m[1] ?? m[2]);
  }
}

/** Member and function names used in the project's files that import the package (your_code.files, at most 50, 1 MB each). Read locally. */
export async function projectNamesUsed(root: string | null, files: ReadonlyArray<{ path: string }>): Promise<Set<string>> {
  const names = new Set<string>();
  if (!root) return names;
  const base = path.resolve(root);
  await Promise.all(
    files.slice(0, 50).map(async (f) => {
      try {
        const abs = path.resolve(base, f.path);
        if (abs !== base && !abs.startsWith(base + path.sep)) return;
        const stat = await projectStat(abs);
        if (!stat.isFile() || stat.size > 1024 * 1024) return;
        namesUsedIn(await projectReadFile(abs, "utf8"), names);
      } catch {
        // an unreadable file adds no names
      }
    }),
  );
  return names;
}

interface Scored {
  telling?: boolean;
  index: number;
  section: DocSection;
  score: number;
  matched: string[];
  touches: boolean;
}

/**
 * What of a section is shown: the whole of it when it fits; otherwise its opening (most of the
 * allowance, so the sentence that states the change is whole), then the later lines that name what
 * this project uses (`matched`, most telling first): pydantic's "Changes to BaseModel" opens with
 * what changed, and its table rows for `dict()` and `parse_obj()` follow.
 */
function excerpt(prose: string, matched: string[], max: number): string {
  const raw = prose.split("\n").map((l) => l.replace(/\s+/g, " ").trim());
  const lines = raw.filter(Boolean);
  if (lines.length === 0) return "";
  const whole = lines.join(" ");
  if (whole.length <= max) return sanitizeThirdParty(whole, max);
  // The opening paragraph whole when it fits in most of the allowance (it usually states the change), else 60% of it.
  const firstBreak = raw.findIndex((l, n) => l === "" && raw.slice(0, n).some(Boolean));
  const first = (firstBreak < 0 ? raw : raw.slice(0, firstBreak)).filter(Boolean).join(" ");
  const head = first.length <= Math.floor(max * 0.9) ? first.length : Math.floor(max * 0.6);
  let text = "";
  let i = 0;
  for (; i < lines.length && text.length + lines[i].length + 1 <= head + 1; i++) text += `${text ? " " : ""}${lines[i]}`;
  if (text === "") {
    text = lines[0].slice(0, head);
    i = 1;
  }
  const names = matched.map((m) => new RegExp(`(?<![\\w$])${m.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![\\w$])`));
  let gap = false;
  for (; i < lines.length && text.length < max; i++) {
    if (!names.some((re) => re.test(lines[i]))) {
      gap = true;
      continue;
    }
    text += `${gap ? " ..." : ""} ${lines[i]}`;
    gap = false;
  }
  return sanitizeThirdParty(text, max);
}

/** Words that say a document is about upgrading this package, as opposed to a feature named "migration". */
const UPGRADE_WORDS = /upgrad|what'?s[-_ ]?new|whatsnew|breaking[-_ ]?changes?|release[-_ ]?notes|changelog|migrat\w{0,300}[-_ ](?:to|from|guide)|migration[-_ ]guide|migrating\b/i;

/**
 * Whether a document found by its path is a guide to this upgrade. Its path names a crossed (or the
 * installed) version, or its title does: "versions". Its name or title speaks of upgrading without
 * a version (Django's `howto/upgrade-version.txt`): "general" advice, said as such. A document
 * that only has "migration" in its name documents a feature (Django's `topics/migrations.txt`,
 * `ref/migration-operations.txt` are database migrations): null, never offered as an upgrade guide.
 */
export function guideKind(path: string, sections: DocSection[], rank: 1 | 2 | 3, span: UpgradeSpan, pkg?: string): "versions" | "general" | null {
  // A maintainers' checklist or release process is not a guide for users upgrading (rusqlite; H5).
  if (/release[-_ ]?(?:checklist|process)|maintainer|contributing|developer[-_ ]guide/i.test(path) || /release (?:checklist|process)|for maintainers/i.test(sections.find((s) => s.heading)?.heading ?? "")) return null;
  // A path naming only the installed major (`upgrading/v7.md`) is a guide here only when a heading names the major arrived at (click's 7.0 guide for 7 -> 8; H5).
  if (rank === 2) return sections.some((s) => s.heading && textRelation(s.heading, span) === "crossed") ? "versions" : null;
  if (rank < 3) return "versions";
  // The package's own name and a major ("PyMongo 4 Migration Guide", `migrate-to-pymongo4.rst`).
  const word = (pkg ?? "").split("/").filter((s) => !/^v\d+$/.test(s)).pop()?.toLowerCase().replace(/[^a-z0-9]+/g, "[-_ ]?") ?? "";
  if (word.length >= 3) {
    const named = new RegExp(`${word}[-_ ]?v?(\\d{1,3})(?![\\d])`, "i");
    for (const text of [path.split("/").pop() ?? "", ...sections.filter((s) => s.heading).slice(0, 3).map((s) => s.heading)]) {
      const m = named.exec(text);
      if (m && lineRelation({ major: Number(m[1]), minor: null }, span) === "crossed") return "versions";
    }
  }
  const top = sections.reduce((n, s) => (s.heading && s.level < n ? s.level : n), 99);
  const title = sections.find((s) => s.heading && s.level === top)?.heading ?? "";
  // A title or any heading naming a crossed version ("Migrating to Vitest 4.0") makes it a guide to these versions.
  if (sections.some((s) => s.heading && textRelation(s.heading, span) === "crossed")) return "versions";
  // A title naming only the installed major ("Upgrading to 7.0" on 7 -> 8) is not about the move made here.
  if (textRelation(title, span) === "from" || textRelation(title, span) === "other") return null;
  const stem = (path.split("/").pop() ?? path).replace(/\.\w+$/, "");
  const dirs = path.split("/").slice(0, -1);
  // A root (or docs/) MIGRATION.md / UPGRADING.md is the project's upgrade notes; `topics/migrations.txt` is a feature.
  const rootLevel = dirs.length === 0 || (dirs.length === 1 && /^docs?$/i.test(dirs[0]));
  if ((rootLevel && /^(?:migrat(?:e|ion|ing)|upgrad\w*)$/i.test(stem)) || UPGRADE_WORDS.test(stem.replace(/[-_]/g, " ")) || UPGRADE_WORDS.test(title) || dirs.some((d) => /^(?:upgrad\w*|whats-?new|release-?notes)$/i.test(d))) return "general";
  return null;
}

/** Read, scope, rank and trim the guides found for one upgrade. */
export function shapeGuides(docs: GuideDoc[], ctx: GuideContext): ShapedGuide[] {
  const limit = LIMITS[ctx.format];
  const ranked = docs
    .map((doc) => ({ doc, rank: guideRank(doc.path, ctx.span) }))
    .filter((d): d is { doc: GuideDoc; rank: 1 | 2 | 3 } => d.rank !== null)
    .map((d) => ({ ...d, key: guideOrder(d.doc.path, ctx.span) }))
    // A section a release note points to (notes-pointer.ts) is the guide upstream named: it qualifies.
    .map((d) => ({ ...d, kind: d.doc.pointed ? ("versions" as const) : guideKind(d.doc.path, parseGuideSections(d.doc.path, d.doc.text), d.rank, ctx.span, ctx.pkg) }))
    .filter((d) => d.kind !== null)
    // A guide to the crossed majors (its path names one, or its headings do: sentry's MIGRATION.md
    // "Upgrading from 7.x to 8.x") comes first; when there is one, guides about other moves and
    // general advice are not offered.
    .map((d) => ({ ...d, crossed: d.rank === 1 || d.doc.pointed === true || (d.rank === 3 && d.kind === "versions") }))
    .sort((a, b) => Number(b.crossed) - Number(a.crossed) || a.rank - b.rank || a.key[0] - b.key[0] || a.key[1] - b.key[1] || Number(a.doc.origin === "repository") - Number(b.doc.origin === "repository") || a.doc.path.length - b.doc.path.length || a.doc.path.localeCompare(b.doc.path));
  const anyCrossed = ranked.some((d) => d.crossed);
  const out: ShapedGuide[] = [];
  let budget: number = limit.totalChars;
  // The best-fitting guide gets most of the allowance (a migration guide for the target's major is
  // read section by section); the next one what is left, so the answer still names it.
  const share = ranked.length > 1 && limit.guides > 1 ? Math.ceil(limit.totalChars * 0.75) : limit.totalChars;
  for (const { doc, rank, crossed } of ranked) {
    if (out.length >= limit.guides || budget <= 0) break;
    if (anyCrossed && !crossed) continue;
    const shaped = shapeOne(doc, rank, ctx, out.length === 0 ? Math.min(budget, share) : budget);
    if (!shaped) continue;
    budget -= shaped.sections.reduce((n, s) => n + s.text.length + s.heading.length, 0);
    out.push(shaped);
  }
  return out;
}

function shapeOne(doc: GuideDoc, rank: 1 | 2 | 3, ctx: GuideContext, charBudget: number): ShapedGuide | null {
  const limit = LIMITS[ctx.format];
  const all = parseGuideSections(doc.path, doc.text);
  // Keep the parts about the versions crossed: a heading that names only other versions ("Migrating
  // to Vitest 3.0", "Migration Guide (v4.0.0)" on a v4 -> v5 upgrade) drops its part of the document;
  // inside a part about a crossed version every sub-section stays.
  type Scope = "crossed" | "from" | "other" | "none";
  const kept: DocSection[] = [];
  const scopeOf = new Map<DocSection, Scope>();
  const stack: Array<{ level: number; scope: Scope }> = [];
  for (const s of all) {
    while (stack.length > 0 && stack[stack.length - 1].level >= s.level && s.level > 0) stack.pop();
    const inherited = stack.length > 0 ? stack[stack.length - 1].scope : "none";
    const own = s.heading ? textRelation(s.heading, ctx.span) : "none";
    const scope = inherited === "crossed" || inherited === "other" ? inherited : own === "none" ? inherited : own;
    if (s.level > 0) stack.push({ level: s.level, scope });
    scopeOf.set(s, scope);
    if (scope !== "other") kept.push(s);
  }
  if (kept.length === 0) return null;
  const kind = doc.pointed ? ("versions" as const) : guideKind(doc.path, all, rank, ctx.span, ctx.pkg);
  if (!kind) return null;
  const bodies = kept.filter((s) => s.prose.length > 0);
  // A document that covers several versions ("Migrating to Vitest 4.0", "Migrating to Vitest 3.0"):
  // what sits outside a crossed version's part ("Migrating from Jest") is about another move, and
  // comes after it. A document about one migration (pydantic's) keeps its unlabelled parts level.
  const scoped = bodies.some((s) => scopeOf.get(s) === "crossed") && all.some((s) => scopeOf.get(s) === "other");
  // A symbol named in most sections (BaseModel in pydantic's guide) says little about any one of them.
  const spread = new Map<string, number>();
  const matchedOf = bodies.map((s) => {
    const text = `${s.heading}\n${s.prose}`;
    const symbols = relevantSymbols(text, ctx.symbols, ctx.pkg);
    // A called member counts only when written as code and distinctive: MUI's guide matched `props`, `title`, `content` (H3).
    const names = [...new Set([...codeNames(s.heading, s.prose).filter((n) => ctx.projectNames.has(n) && distinctiveName(n)), ...memberShapedNames(`${s.heading}\n${s.prose}`, new Set(ctx.symbols)).filter((n) => ctx.projectNames.has(n))])];
    const m = [...new Set([...symbols, ...names])];
    for (const x of m) spread.set(x, (spread.get(x) ?? 0) + 1);
    return { symbols, names, headingNames: codeNames(s.heading, "").filter((n) => ctx.projectNames.has(n) && distinctiveName(n)) };
  });
  const weight = (x: string) => {
    const share = (spread.get(x) ?? 0) / Math.max(1, bodies.length);
    return share <= 0.25 ? 1 : share <= 0.5 ? 0.5 : 0.2;
  };
  // A guide with parts per version (vitest's "Migrating to Vitest 4.0", "... 3.0", "Migrating from Jest"):
  // only the crossed versions' parts may claim a place ahead of the size limits.
  const anyCrossed = bodies.some((s) => scopeOf.get(s) === "crossed");
  const scored: Scored[] = bodies.map((section, index) => {
    const m = matchedOf[index];
    // Most telling first: rarer in this guide, then a name the code calls before one it imports.
    const matched = [...new Set([...m.names, ...m.symbols])].sort((a, b) => weight(b) - weight(a));
    const touch = Math.min(3, matched.reduce((n, x) => n + weight(x), 0)) + (m.headingNames.length > 0 ? 2 : 0);
    const breaking = BREAKING_WORDS.test(section.heading) || classifyEntry(section.heading, null) !== "change" ? 1 : 0;
    const scope = scopeOf.get(section);
    const place = scope === "crossed" ? 3 : scope === "from" ? 1 : scoped ? -3 : 0;
    // A telling match: a name rare in this guide, or one the heading names; such a section is never left out for size.
    const telling = matched.some((x) => weight(x) >= 0.5) || m.headingNames.length > 0;
    return { index, section, score: touch * 2 + breaking + place, matched, touches: matched.length > 0, telling: telling && (anyCrossed ? scope === "crossed" : scope !== "other") };
  });
  const order = [...scored].sort((a, b) => b.score - a.score || a.index - b.index);
  // When a guide is the only source, the sections naming what the project calls win over the size
  // limits (mongo-driver v2: "The `context.Context` parameter has been removed from `mongo.Connect()`";
  // the Primitive Package section): every telling section first, then the rest while room is left.
  const mustWin = order.filter((s) => s.telling).slice(0, limit.mustWin);
  const chosen: Scored[] = [...mustWin];
  let used = mustWin.reduce((n, s) => n + Math.min(limit.chars, s.section.prose.length) + s.section.heading.length, 0);
  for (const s of order) {
    if (chosen.includes(s)) continue;
    if (chosen.length >= limit.sections || used >= charBudget) break;
    if (s.score <= 0 && ctx.format === "concise" && chosen.length >= 3) break;
    chosen.push(s);
    used += Math.min(limit.chars, s.section.prose.length) + s.section.heading.length;
  }
  chosen.sort((a, b) => a.index - b.index);
  // More sections than the allowance holds at full length: each excerpt is shortened, never below minChars.
  const per = chosen.length > 0 ? Math.max(limit.minChars, Math.min(limit.chars, Math.floor(charBudget / chosen.length))) : limit.chars;
  const sections: GuideSectionOut[] = chosen.map((s) => ({
    heading: sanitizeThirdParty(s.section.heading, HEADING_MAX),
    // The excerpt follows the names rare in this guide; one in most sections (the package's own `pydantic.`) would fill it.
    text: excerpt(s.section.prose, s.matched.some((x) => weight(x) >= 0.5) ? s.matched.filter((x) => weight(x) >= 0.5) : s.matched, per),
    ...(s.touches ? { touches_your_code: true as const, matched: s.matched.slice(0, 8) } : {}),
  }));
  const headings = kept.filter((s) => s.heading).map((s) => sanitizeThirdParty(`${"#".repeat(Math.max(1, s.level))} ${s.heading}`, HEADING_MAX));
  // The file's own counts, not the in-scope part's (click: "headings_total 1" for a file with more; H5).
  const allBodies = all.filter((s) => s.prose.length > 0).length;
  const allHeadings = all.filter((s) => s.heading).length;
  const left = allBodies - chosen.length;
  const named = versionLines(doc.path).find((l) => lineRelation(l, ctx.span) !== "other");
  return {
    source: doc.origin,
    path: doc.path,
    ...(doc.url ? { url: doc.url } : {}),
    ...(doc.ref ? { ref: doc.ref } : {}),
    ...(doc.refNote ? { ref_note: doc.refNote } : {}),
    ...(rank < 3 && named ? { names_version: named.minor === null ? `${named.major}` : `${named.major}.${named.minor}` } : {}),
    kind,
    ...(kind === "general" ? { kind_note: "general upgrade advice from the project, not a guide to the versions this upgrade crosses" } : {}),
    headings: headings.slice(0, limit.headings),
    headings_total: allHeadings,
    ...(headings.length < allHeadings ? { headings_note: `${headings.length} of the ${allHeadings} headings are about the versions this upgrade crosses; only those are listed` } : {}),
    sections,
    sections_total: allBodies,
    sections_left_out: left,
    ...(left > 0
      ? {
          left_out_note:
            ctx.format === "concise"
              ? `${left} of ${allBodies} sections are left out: shown are those that name something this project imports or calls, then those that read as a removal or change. Ask with response_format "detailed" for up to ${LIMITS.detailed.sections}, or read the whole guide${doc.url ? ` at url` : ` (${doc.path} in the package archive)`}.`
              : `${left} of ${allBodies} sections are left out; read the whole guide${doc.url ? ` at url` : ` (${doc.path} in the package archive)`}.`,
        }
      : {}),
  };
}
