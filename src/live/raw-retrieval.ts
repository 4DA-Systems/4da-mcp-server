// SPDX-License-Identifier: Apache-2.0
/**
 * Retriever first (fix round a1201, lane u1, round 5). Four blind sets found the same failure: the
 * parser could not split a document the tool had in hand (a heading `## [2.0.0 Rc0]`, `[0.18.0,
 * 2023-10-23]`, `## v9 2023-01-30`, a file named `Changes`, a release body in a code fence), and the
 * answer then said "none". Changelog formats are a long tail; no list of them closes it.
 *
 * So a document in hand is never summarised as "none". When it cannot be split by version, its
 * relevant text is returned raw and bounded: the top of the file, then the lines around every mention
 * of a version in the range, spelled as the registry spells it and in the common variants (with and
 * without `v`, `rc0` / `rc.0` / `-rc0` / ` Rc0`, `20.0a0`, a bare major `v9`). The reader gets the
 * path to open the rest.
 */

/** Spellings of one version as changelogs and tags write it. */
export function versionVariants(version: string): string[] {
  const bare = version.replace(/^v/i, "");
  const out = new Set<string>([bare, `v${bare}`]);
  // Pre-releases: 2.0.0-rc.0, 2.0.0-rc0, 2.0.0rc0, 2.0.0 rc0 (and Rc0, which the matcher's case-insensitivity covers).
  const pre = /^(\d+(?:\.\d+)*)[-.]?(a|b|rc|alpha|beta|pre|dev)\.?(\d+)$/i.exec(bare);
  if (pre) for (const sep of ["-", "", " ", "."]) for (const dot of ["", "."]) out.add(`${pre[1]}${sep}${pre[2]}${dot}${pre[3]}`);
  // A trailing .0 is often left out (glob "11.0" for 11.0.0, "2.0" for 2.0.0).
  const m = /^(\d+\.\d+)\.0$/.exec(bare);
  if (m) out.add(m[1]);
  return [...out];
}

/** The bare major lines crossed, as `## v9` / `## 13` headings write them. */
function majorTokens(versions: string[]): string[] {
  const majors = new Set<string>();
  for (const v of versions) {
    const m = /^v?(\d+)\.0\.0$/.exec(v);
    if (m && Number(m[1]) > 0) majors.add(m[1]);
  }
  return [...majors];
}

function escape(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/ /g, "\\s+");
}

/** One pattern for every spelling of every version: a match must not run into more digits or letters of a longer version. */
export function rangePattern(versions: string[]): RegExp | null {
  const spellings = [...new Set(versions.flatMap(versionVariants))].sort((a, b) => b.length - a.length);
  const majors = majorTokens(versions);
  const parts = spellings.map(escape);
  // A bare major only as a heading of its own line ("## v9 2023-01-30", "## 13").
  if (majors.length > 0) parts.push(`(?<=^#{1,6}\\s*v?)(?:${majors.join("|")})(?=\\s|$)`);
  if (parts.length === 0) return null;
  return new RegExp(`(?<![\\w.])(?:${parts.join("|")})(?![\\w]|\\.\\d)`, "im");
}

/** Whether the text names a version of the range, in any spelling above. */
export function mentionsRange(text: string, versions: string[]): boolean {
  const re = rangePattern(versions);
  return re !== null && text.split("\n").some((l) => re.test(l));
}

export interface RawExcerpt {
  /** The top of the document and the lines around each mention of a range version, joined by "[...]". */
  text: string;
  /** Range versions found in the document, as the registry spells them. */
  versions_mentioned: string[];
  /** Characters of the document left out. */
  omitted_chars: number;
}

/**
 * The bounded raw text of a document that could not be split by version: its first lines, then each
 * line naming a range version with the lines around it (2 before, 12 after), merged, within `budget`.
 */
export function rawExcerpt(text: string, versions: string[], budget = 4000): RawExcerpt | null {
  const re = rangePattern(versions);
  if (!re) return null;
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  const keep = new Array<boolean>(lines.length).fill(false);
  let hits = 0;
  for (let i = 0; i < lines.length; i++) {
    if (!re.test(lines[i])) continue;
    hits++;
    for (let j = Math.max(0, i - 2); j <= Math.min(lines.length - 1, i + 12); j++) keep[j] = true;
  }
  if (hits === 0) return null;
  for (let j = 0; j < Math.min(6, lines.length); j++) keep[j] = true;
  let out = "";
  let gap = false;
  for (let i = 0; i < lines.length; i++) {
    if (!keep[i]) {
      gap = true;
      continue;
    }
    const piece = `${gap && out ? "\n[...]\n" : out ? "\n" : ""}${lines[i]}`;
    if (out.length + piece.length > budget) break;
    out += piece;
    gap = false;
  }
  // Only the versions the returned text names: typeorm's excerpt was said to hold "the text around
  // 0.3.0, 0.3.1, ..." when the budget ended before any of them (H6).
  const outLines = out.split("\n");
  const mentioned = versions.filter((v) => {
    const one = rangePattern([v]);
    return one !== null && outLines.some((l) => one.test(l));
  });
  if (mentioned.length === 0) return null;
  return { text: out, versions_mentioned: mentioned.slice(0, 20), omitted_chars: Math.max(0, text.length - out.length) };
}

/** Text files at the root or in a docs folder that name two or more versions of the package: changelogs by content (`Changes`, `NEWS`). */
export function isChangelogByContent(text: string, versions: string[]): boolean {
  let n = 0;
  for (const v of versions) {
    const one = rangePattern([v]);
    if (one && one.test(text) && ++n >= 2) return true;
  }
  return false;
}
