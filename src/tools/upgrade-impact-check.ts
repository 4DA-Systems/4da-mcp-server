// SPDX-License-Identifier: Apache-2.0
/**
 * Self-consistency of an upgrade_impact answer (fix round a1201, lane u1, round 6). The fifth blind
 * set's false statements were bookkeeping that contradicted the answer's own data: covers_range true
 * beside "7 of 10", "X: no entries" for a release shown with 28, a pointer to raw_documents with no
 * such block, headings_total 1 for a guide with more, a date that is not the registry's.
 *
 * Every statement derived from other fields of the same answer is an invariant here, checked in one
 * place before the answer is returned: `checkAnswer` lists the violations and repairs the statement
 * (or drops it). Tests make any violation fatal (FOURDA_STRICT_ANSWERS, set under vitest); production
 * repairs and logs what it changed. The check reads only the answer, so it also runs over saved ones.
 */

import { hasSecurityEvidence } from "../live/changelog-classify.js";
import { mentionsRange } from "../live/raw-retrieval.js";

type Json = Record<string, any>;

/** A version as a key: no `v`, no trailing `.0`s ("2.0" and "2.0.0" are one release heading). */
const vkey = (v: unknown) => String(v).replace(/^v/, "").replace(/(?:\.0)+$/, "");

export interface CheckResult {
  answer: Json;
  violations: string[];
}

const VERSION_PREFIX = /^(v?[\w.+-]+?):\s/;

function sectionVersions(changelog: Json | undefined): Map<string, number> {
  const out = new Map<string, number>();
  for (const s of (changelog?.sections ?? []) as Json[]) out.set(vkey(s.version), (s.entries?.length ?? 0) + (s.raw_text ? 1 : 0));
  return out;
}

function notShown(changelog: Json | undefined): string[] {
  return ((changelog?.releases_not_shown ?? []) as string[]).map((l) => VERSION_PREFIX.exec(l)?.[1]?.replace(/^v/, "") ?? "").filter(Boolean).map(vkey);
}

/** One changelog block (the answer's, or a related package's): invariants C1-C3, C7, C9, C10. */
function checkChangelog(where: string, c: Json | undefined, versionsBetween: Json[] | undefined, raw: Json[] | undefined, v: string[]): void {
  if (!c || c.found !== true) return;
  const shown = sectionVersions(c);
  const hidden = new Set(notShown(c));
  const rawText = (raw ?? []).map((d) => String(d.text ?? "")).join("\n");
  // C1: covers_range only when every listed release has a section (shown, listed as not shown) or raw text.
  if (c.covers_range === true && versionsBetween) {
    const listed = versionsBetween.map((x) => vkey(x.version));
    const have = listed.filter((x, i) => shown.has(x) || hidden.has(x) || rawText.includes(String(versionsBetween[i].version).replace(/^v/, "")));
    if (have.length < listed.length) {
      v.push(`${where}: covers_range true, but ${listed.length - have.length} of the ${listed.length} listed releases have no section or raw text`);
      c.covers_range = false;
      delete c.covers_range_means;
      c.covers_range_note = `notes were found for ${have.length} of the ${listed.length} listed releases`;
    }
  }
  // C3: "X: no entries" only for a release with none.
  if (Array.isArray(c.releases_not_shown)) {
    c.releases_not_shown = (c.releases_not_shown as string[]).map((line) => {
      const ver = VERSION_PREFIX.exec(line)?.[1]?.replace(/^v/, "");
      if (ver && /: no entries$/.test(line) && (shown.get(vkey(ver)) ?? 0) > 0) {
        v.push(`${where}: releases_not_shown says "${line}", but ${ver} is shown with entries`);
        return `${ver}: shown above`;
      }
      return line;
    });
  }
  // C7: a section's date is the registry's publish date for that version, or none.
  const published = new Map((versionsBetween ?? []).map((x) => [vkey(x.version), x.published ? String(x.published).slice(0, 10) : null]));
  for (const s of (c.sections ?? []) as Json[]) {
    const key = vkey(s.version);
    if (!published.has(key) || !s.date) continue;
    const want = published.get(key);
    if (want !== s.date) {
      v.push(`${where}: section ${s.version} dated ${s.date}, the registry says ${want ?? "nothing"}`);
      s.date = want ?? null;
    }
  }
  // C9 / C10: "X has no release notes of its own" / "no section for X" while X is shown with entries.
  if (typeof c.prerelease_note === "string") {
    const parts = (c.prerelease_note as string).split(/; (?=v?\d\S* has no release notes of its own|the notes read have no section for)/).filter((p) => {
      const m = /^(v?\S+) has no release notes of its own/.exec(p) ?? /no section for (v?\S+?),/.exec(p);
      const ver = m?.[1] ? vkey(m[1]) : undefined;
      if (ver && (shown.get(ver) ?? 0) > 0) {
        v.push(`${where}: prerelease_note says "${p.slice(0, 80)}", but ${ver} is shown with entries`);
        return false;
      }
      return true;
    });
    if (parts.length > 0) c.prerelease_note = parts.join("; ");
    else delete c.prerelease_note;
  }
}

/** C4: a sentence that points to a block requires the block in the same object. */
const POINTERS: Array<[RegExp, (o: Json) => boolean, string]> = [
  [/raw_documents/, (o) => Array.isArray(o.raw_documents) && o.raw_documents.length > 0, "is returned raw (call upgrade_impact for this package to read it)"],
  [/\bsee deprecations_removed\b/, (o) => Boolean(o.deprecations_removed), ""],
  [/\bsee same_repository_left_behind\b/, (o) => Boolean(o.same_repository_left_behind), ""],
  [/\bsee from_version_note\b/, (o) => Boolean(o.from_version_note), ""],
  [/\bsee installed_copies\b/, (o) => Boolean(o.installed_copies), ""],
  [/\bin migration_guides\b/, (o) => Array.isArray(o.migration_guides) && o.migration_guides.length > 0, ""],
  // The advisories the target keeps, which the summary counts (F-UI-2).
  [/\(advisories_remaining\)/, (o) => Array.isArray(o.advisories_remaining) && o.advisories_remaining.length > 0, ""],
];

/**
 * The text without the clauses that hold `re` (what replacing `[;,]?[^;]*<re>[^;.]*` everywhere gave): from the semicolon before each to the semicolon
 * or full stop after its last one. Read forward once (the expression read a clause again from each of its characters).
 */
export function withoutClauses(text: string, re: RegExp): string {
  const each = new RegExp(re.source, "g");
  let out = "";
  let done = 0;
  for (let m = each.exec(text); m; m = each.exec(text)) {
    const open = m.index === 0 ? -1 : text.lastIndexOf(";", m.index - 1);
    out += text.slice(done, open > done ? open : done);
    const close = text.indexOf(";", m.index + m[0].length);
    let end = m.index + m[0].length;
    for (let last = each.exec(text); last && (close < 0 || last.index + last[0].length <= close); last = each.exec(text)) end = last.index + last[0].length;
    while (end < text.length && text[end] !== ";" && text[end] !== ".") end++;
    each.lastIndex = done = end;
  }
  return out + text.slice(done);
}

function checkPointers(where: string, o: Json, fields: string[], v: string[]): void {
  for (const f of fields) {
    const sources = f === "changelog_sources" ? ((o.changelog_sources ?? []) as Json[]) : null;
    const texts: Array<[Json, string]> = sources ? sources.map((s) => [s, "result"] as [Json, string]) : [[o, f]];
    for (const [holder, key] of texts) {
      if (typeof holder[key] !== "string") continue;
      for (const [re, present, replacement] of POINTERS) {
        if (re.test(holder[key]) && !present(o)) {
          v.push(`${where}: ${f} points to ${re.source.replace(/\\b/g, "")}, which this answer does not have`);
          holder[key] = replacement
            ? (holder[key] as string).replace(/is returned raw in raw_documents/g, replacement).replace(/returned as raw text in raw_documents/g, "returned raw (not shown here)")
            : withoutClauses(holder[key] as string, re);
        }
      }
    }
  }
}

/** C5: a guide's counts are the file's. */
function checkGuides(where: string, guides: Json[] | undefined, v: string[]): void {
  for (const g of guides ?? []) {
    const shown = (g.sections ?? []).length;
    if (typeof g.headings_total === "number" && Array.isArray(g.headings) && g.headings_total < g.headings.length) {
      v.push(`${where}: guide ${g.path} headings_total ${g.headings_total} < the ${g.headings.length} headings listed`);
      g.headings_total = g.headings.length;
    }
    if (typeof g.sections_total === "number" && typeof g.sections_left_out === "number" && g.sections_left_out !== Math.max(0, g.sections_total - shown)) {
      v.push(`${where}: guide ${g.path} sections_left_out ${g.sections_left_out} is not ${g.sections_total} - ${shown}`);
      g.sections_left_out = Math.max(0, g.sections_total - shown);
    }
  }
}

/** C6: counts against the entries the answer holds; C8: a source label names where the text came from. */
function checkCounts(a: Json, v: string[]): void {
  const entries = ((a.changelog?.sections ?? []) as Json[]).flatMap((s) => (s.entries ?? []) as Json[]);
  const shownBreaking = entries.filter((e) => e.kind === "breaking").length;
  const shownSecurity = entries.filter((e) => e.kind === "security").length;
  if (typeof a.breaking_changes_count === "number" && a.breaking_changes_count < shownBreaking) {
    v.push(`breaking_changes_count ${a.breaking_changes_count} < the ${shownBreaking} breaking entries shown`);
    a.breaking_changes_count = shownBreaking;
  }
  if (typeof a.security_fixes_count === "number" && a.security_fixes_count < shownSecurity) {
    v.push(`security_fixes_count ${a.security_fixes_count} < the ${shownSecurity} security entries shown`);
    a.security_fixes_count = shownSecurity;
  }
  const m = /flagged (?:at least )?(\d+) entr(?:y|ies) as breaking(, (\d+) shown)?/.exec(String(a.summary ?? ""));
  if (m && typeof a.breaking_changes_count === "number" && Number(m[1]) !== a.breaking_changes_count) {
    v.push(`summary says ${m[1]} flagged breaking, breaking_changes_count is ${a.breaking_changes_count}`);
  }
  if (m && !m[2] && shownBreaking < Number(m[1]) && a.changelog?.truncated) {
    v.push(`summary says ${m[1]} flagged breaking with no "shown" count, but only ${shownBreaking} are shown`);
    a.summary = String(a.summary).replace(m[0], `${m[0]}, ${shownBreaking} shown`);
  }
  for (const s of (a.changelog_sources ?? []) as Json[]) {
    if (s.source === "GitHub releases" && /^[\w./-]+\.(?:md|rst|txt|markdown)\b/i.test(String(s.result ?? "")) && !/^GitHub releases/.test(String(s.result))) {
      v.push(`changelog_sources: "${String(s.result).slice(0, 60)}" is labelled GitHub releases`);
      s.source = "repository file";
    }
  }
  // C2: the chosen source's "covers the range (N releases)" counts the sections the answer holds for it.
  const file = a.changelog?.file;
  const held = ((a.changelog?.sections ?? []) as Json[]).length + ((a.changelog?.releases_not_shown ?? []) as string[]).length;
  for (const s of (a.changelog_sources ?? []) as Json[]) {
    const r = String(s.result ?? "");
    const mm = /covers the range \((\d+) releases?\)/.exec(r);
    if (!mm || !file || !(r.startsWith(`${file}:`) || r.startsWith(`${s.source}: ${file}`) || r.includes(`${file}: covers`))) continue;
    if (a.changelog?.truncated || Number(mm[1]) === held) continue;
    if (Number(mm[1]) > held) {
      v.push(`changelog_sources says ${mm[1]} releases, the answer holds ${held} sections`);
      s.result = r.replace(mm[0], `covers the range (${held} release${held === 1 ? "" : "s"})`);
    }
  }
}

/** How many releases the answer's range holds: versions_between, or the total its note gives when the list is cut. */
function listedTotal(a: Json): number | null {
  if (!Array.isArray(a.versions_between)) return null;
  const m = /of (\d+)/.exec(String(a.versions_between_note ?? ""));
  return m ? Number(m[1]) : a.versions_between.length;
}

/**
 * C11 (sixth blind set, H6): "K of the N releases" and "covers the range (K releases)" count one set, the
 * listed releases. K never exceeds N, N is the answer's own count, and a covering source names all of them.
 */
function checkRangeCounts(where: string, o: Json, total: number | null, v: string[]): void {
  for (const s of (o.changelog_sources ?? []) as Json[]) {
    let r = String(s.result ?? "");
    const part = /has sections for (\d+) of the (\d+) releases in the range/.exec(r);
    if (part) {
      const k = Number(part[1]);
      const n = Number(part[2]);
      const want = total ?? n;
      if (k > want || n !== want) {
        v.push(`${where}: changelog_sources says "${part[0]}", but the range lists ${want} releases`);
        r = r.replace(part[0], `has sections for ${Math.min(k, want)} of the ${want} releases in the range`);
      }
    }
    const cov = /covers the range \((\d+) releases?\)/.exec(r);
    if (cov && total !== null && Number(cov[1]) !== total) {
      v.push(`${where}: changelog_sources says "${cov[0]}", but the range lists ${total} release${total === 1 ? "" : "s"}`);
      r = r.replace(cov[0], `covers the range (${total} release${total === 1 ? "" : "s"})`);
    }
    s.result = r;
  }
}

/** A version written in a raw text: as a word of its own, `v` optional. */
const escapeVersion = (version: string) => version.replace(/^v/, "").replace(/[.+]/g, (c) => `\\${c}`);
const RAW_CAP = 2000;
const CUT_MARK = "[cut here:";

/**
 * C12-C16 (H6), statements about raw text that the answer's own blocks must bear out: the versions "the
 * text around" names are in raw_documents; a file the answer split is not one that "could not be split";
 * "X: no entries" is not said of a release whose raw text has a heading for it; "same entries as" is not
 * claimed (the answer does not hold the release's own entries to compare); a raw text cut at the cap says so.
 */
function checkRaw(where: string, o: Json, v: string[]): void {
  const docs = (o.raw_documents ?? []) as Json[];
  const rawText = docs.map((d) => String(d.text ?? "")).join("\n");
  const c = o.changelog as Json | undefined;
  const splitFile = c?.found === true && ((c.sections ?? []) as Json[]).length > 0 && typeof c.file === "string" ? String(c.file) : null;
  const sameFile = (a: string) => splitFile !== null && (a === splitFile || splitFile.endsWith(`/${a}`) || a.endsWith(`/${splitFile}`));
  for (const s of (o.changelog_sources ?? []) as Json[]) {
    let r = String(s.result ?? "");
    // C12
    const around = /the text around ([^;()]{1,300}?) is returned raw in raw_documents/.exec(r);
    if (around && docs.length > 0) {
      const named = around[1].replace(/ and \d+ more$/, "").split(/,\s*/).filter(Boolean);
      // Any spelling the retriever accepts ("2.0.0 rc0" for 2.0.0-rc.0).
      const absent = named.filter((x) => !mentionsRange(rawText, [x]));
      if (absent.length > 0) {
        v.push(`${where}: changelog_sources says the text around ${absent.join(", ")} is returned raw, but raw_documents does not hold ${absent.length === 1 ? "it" : "them"}`);
        const kept = named.filter((x) => !absent.includes(x));
        r = r.replace(around[0], kept.length > 0 ? `the text around ${kept.join(", ")} is returned raw in raw_documents` : "the top of the document is returned raw in raw_documents, with no text around these releases");
      }
    }
    // C13
    const unsplit = /^([^;:]+?): could not be split by version/.exec(r);
    if (unsplit) {
      const paths = unsplit[1].split(/,\s*/);
      const wrong = paths.filter(sameFile);
      if (wrong.length > 0) {
        v.push(`${where}: changelog_sources says ${wrong.join(", ")} could not be split by version, but the answer shows its sections`);
        const rest = paths.filter((x) => !wrong.includes(x));
        r = r.replace(unsplit[0], `${wrong.join(", ")}: split by version, but no entries were read for some releases${rest.length > 0 ? `; ${rest.join(", ")}: could not be split by version` : ""}`);
      }
    }
    s.result = r;
  }
  for (const d of docs) {
    if (d.status === "could not be split by version" && sameFile(String(d.path ?? ""))) {
      v.push(`${where}: raw_documents says ${d.path} could not be split by version, but the answer shows its sections`);
      d.status = "split by version, no entries read for these versions";
    }
  }
  if (!c || c.found !== true) return;
  // C14, C15
  if (Array.isArray(c.releases_not_shown)) {
    c.releases_not_shown = (c.releases_not_shown as string[]).map((line) => {
      const ver = VERSION_PREFIX.exec(line)?.[1];
      if (ver && /: no entries$/.test(line) && new RegExp(`^[^\\S\\n\\r\\u2028\\u2029]*(?:#{1,6}|\\[)\\s*v?${escapeVersion(ver)}\\b`, "m").test(rawText)) {
        v.push(`${where}: releases_not_shown says "${line}", but raw_documents holds a section for ${ver}`);
        return `${ver}: no entries read; its text is in raw_documents`;
      }
      const same = /^(\S+): same entries as (.+?)(?: \(shown there\))?$/.exec(line);
      if (same) {
        v.push(`${where}: releases_not_shown says "${line}", a sameness the answer cannot show (the release's own entries are not held)`);
        return `${same[1]}: each entry also appears under ${same[2]}`;
      }
      return line;
    });
  }
  // C16
  for (const sec of (c.sections ?? []) as Json[]) {
    const t = sec.raw_text;
    if (typeof t === "string" && t.length >= RAW_CAP && !t.includes(CUT_MARK)) {
      v.push(`${where}: section ${sec.version} raw_text stops at ${RAW_CAP} characters with no note that it was cut`);
      const end = t.lastIndexOf("\n");
      sec.raw_text = `${(end > RAW_CAP / 2 ? t.slice(0, end) : t).trimEnd()}\n${CUT_MARK} the rest is in the release notes]`;
    }
  }
}

/**
 * C17 (H6): the cap's figures add up. The "N plain changes were left out" and "K breaking, security or
 * deprecation entries" of the truncation note are the sums of the per-release omitted_changes and
 * omitted_flagged (sections shown and releases_not_shown), and "every ... entry is shown" means none was left out.
 */
function checkOmitted(where: string, c: Json | undefined, v: string[]): void {
  if (!c || typeof c.truncated !== "string") return;
  let plain = 0;
  let flagged = 0;
  for (const s of (c.sections ?? []) as Json[]) {
    plain += s.omitted_changes ?? 0;
    flagged += s.omitted_flagged ?? 0;
  }
  for (const line of (c.releases_not_shown ?? []) as string[]) {
    plain += Number(/(?<!\d)(\d+) plain/.exec(line)?.[1] ?? 0);
    flagged += Number(/(?<!\d)(\d+) flagged/.exec(line)?.[1] ?? 0);
  }
  let t = c.truncated as string;
  const p = /(?<!\d)(\d+) plain changes? (?:was |were )?(?:left out)?/.exec(t);
  if (p && Number(p[1]) !== plain) {
    v.push(`${where}: truncated says ${p[1]} plain changes were left out, the releases' omitted_changes add up to ${plain}`);
    t = t.replace(p[0], p[0].replace(p[1], String(plain)));
  }
  if (/every breaking, security and deprecation entry is shown/.test(t) && flagged > 0) {
    v.push(`${where}: truncated says every breaking, security and deprecation entry is shown, but ${flagged} are left out`);
    t = t.replace("every breaking, security and deprecation entry is shown", `${flagged} breaking, security or deprecation entries were left out`);
  }
  const f = /(?<!\d)(\d+) breaking, security or deprecation entr(?:y|ies)/.exec(t);
  if (f && Number(f[1]) !== flagged) {
    v.push(`${where}: truncated says ${f[1]} flagged entries were left out, the releases' omitted_flagged add up to ${flagged}`);
    t = t.replace(f[0], f[0].replace(f[1], String(flagged)));
  }
  c.truncated = t;
}

/** C18 (H6): a section whose stable version the registry does not list says so (not_in_registry): it may be another package's heading. */
function checkForeignSections(where: string, a: Json, v: string[]): void {
  const c = a.changelog as Json | undefined;
  if (!c || c.found !== true || !Array.isArray(a.versions_between) || a.versions_between_note || a.versions_between.length === 0) return;
  const listed = new Set((a.versions_between as Json[]).map((x) => vkey(x.version)));
  const keep = ((c.sections ?? []) as Json[]).filter((s) => {
    if (s.prerelease || s.from_source || s.not_in_registry || !/^v?\d+(?:\.\d+)*$/.test(String(s.version)) || listed.has(vkey(s.version))) return true;
    v.push(`${where}: section ${s.version} is not a release in versions_between and does not say so (a heading of another package, or an unpublished version)`);
    s.not_in_registry = true;
    return true;
  });
  c.sections = keep;
}

/** C19 (H6): an entry is "security" only with the evidence the classifier needs, not the word alone. */
function checkSecurity(where: string, o: Json, v: string[], counted: boolean): void {
  let wrong = 0;
  for (const s of (o.changelog?.sections ?? []) as Json[]) {
    for (const e of (s.entries ?? []) as Json[]) {
      if (e.kind !== "security" || hasSecurityEvidence(String(e.text ?? ""), e.under)) continue;
      v.push(`${where}: ${s.version} entry "${String(e.text).slice(0, 60)}" is marked security with no advisory id, vulnerability fix or security heading over a fix`);
      e.kind = "change";
      wrong++;
    }
  }
  if (counted && wrong > 0 && typeof o.security_fixes_count === "number") o.security_fixes_count = Math.max(0, o.security_fixes_count - wrong);
}

/** All invariants over one answer; repairs in place on a copy. */
export function checkAnswer(answer: Json): CheckResult {
  if (!answer || typeof answer !== "object" || answer.error) return { answer, violations: [] };
  const a = JSON.parse(JSON.stringify(answer)) as Json;
  const v: string[] = [];
  checkForeignSections("changelog", a, v);
  checkSecurity("answer", a, v, true);
  checkChangelog("changelog", a.changelog, a.versions_between, a.raw_documents, v);
  checkRaw("answer", a, v);
  checkOmitted("changelog", a.changelog, v);
  checkRangeCounts("answer", a, listedTotal(a), v);
  checkGuides("migration_guides", a.migration_guides, v);
  checkCounts(a, v);
  checkPointers("answer", a, ["summary", "changelog_sources"], v);
  for (const [i, r] of ((a.related_packages ?? []) as Json[]).entries()) {
    checkSecurity(`related_packages[${i}]`, r, v, false);
    checkChangelog(`related_packages[${i}]`, r.changelog, undefined, r.raw_documents, v);
    checkRaw(`related_packages[${i}]`, r, v);
    checkOmitted(`related_packages[${i}].changelog`, r.changelog, v);
    checkRangeCounts(`related_packages[${i}]`, r, null, v);
    checkGuides(`related_packages[${i}].migration_guides`, r.migration_guides, v);
    checkPointers(`related_packages[${i}]`, r, ["changelog_sources"], v);
  }
  return { answer: a, violations: v };
}

/** The pass every answer goes through: fatal under tests (FOURDA_STRICT_ANSWERS=1), repaired and logged otherwise. */
export function finishAnswer(answer: Json): Json {
  const { answer: repaired, violations } = checkAnswer(answer);
  if (violations.length === 0) return answer;
  if (process.env.FOURDA_STRICT_ANSWERS === "1") throw new Error(`upgrade_impact answer contradicts itself:\n- ${violations.join("\n- ")}`);
  process.stderr.write(`[4DA] upgrade_impact repaired ${violations.length} self-contradiction${violations.length === 1 ? "" : "s"} before answering: ${violations.join("; ").slice(0, 600)}\n`);
  return repaired;
}
