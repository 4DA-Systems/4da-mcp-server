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
];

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
            : (holder[key] as string).replace(new RegExp(`[;,]?[^;]*${re.source}[^;.]*`, "g"), "");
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

/** All invariants over one answer; repairs in place on a copy. */
export function checkAnswer(answer: Json): CheckResult {
  if (!answer || typeof answer !== "object" || answer.error) return { answer, violations: [] };
  const a = JSON.parse(JSON.stringify(answer)) as Json;
  const v: string[] = [];
  checkChangelog("changelog", a.changelog, a.versions_between, a.raw_documents, v);
  checkGuides("migration_guides", a.migration_guides, v);
  checkCounts(a, v);
  checkPointers("answer", a, ["summary", "changelog_sources"], v);
  for (const [i, r] of ((a.related_packages ?? []) as Json[]).entries()) {
    checkChangelog(`related_packages[${i}]`, r.changelog, undefined, r.raw_documents, v);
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
