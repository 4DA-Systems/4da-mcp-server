// SPDX-License-Identifier: Apache-2.0
/**
 * Release notes that point elsewhere for the list of changes. go-toml 2.0.0's release says "The
 * readme contains a [list of differences](https://github.com/pelletier/go-toml/tree/v2#migrating-from-v1)
 * between v1 and v2": the entries themselves name one breaking change, the README names the rest
 * (fix round a1201, H2). The pointed-to document is read at the tag of that release and its section
 * becomes a guide; and a major whose own notes say the package was rewritten, or point elsewhere,
 * is said not to be fully listed by its entries.
 */

import type { ChangelogSection } from "./changelog.js";
import { githubRaw, GithubUnavailable, type GithubSession } from "./github-client.js";
import { parseGuideSections } from "./upgrade-guides.js";

/** Words that make a link or a mention a pointer to the list of changes, not any link. */
const DIFF_WORDS = /\b(?:differences?|migrat\w*|upgrad\w*|breaking|what'?s new|changes between|porting)\b/i;
/**
 * What an entry must say for its link to be read as "the list of differences is there": go-toml 2.0.0
 * "The readme contains a list of differences between v1 and v2". Not any link beside the word
 * "breaking" (prettier 3.0.0-alpha.0 linked one bullet's file, changelog_unreleased/api/13220.md; H3).
 */
const POINTER_WORDS = /\b(?:list of (?:the )?(?:differences|changes|breaking changes)|differences between|migration guide|upgrade guide|upgrading guide|how to (?:migrate|upgrade)|migrating from|upgrading from)\b/i;
/** The linked document must itself be a README or named for migrating, upgrading or the differences. */
const POINTER_TARGET = /(?:^|\/)readme[^/]*$|migrat|upgrad|differen|breaking|whats?[-_]?new/i;
/** Words that say the release is a rewrite, so its entries cannot list every change. */
// Said of the whole package ("rebuilt from the ground up", "a complete rewrite"), not "Rewrite the span exporter".
const REWRITE_WORDS = /\b(?:complete|full|total|ground-up)\s+rewrite\b|\b(?:rewritten|rebuilt|redesigned|re-?written)\s+(?:entirely|completely|from\s+(?:the\s+ground\s+up|scratch))\b|\bfrom the ground up\b|\bfrom scratch\b/i;

export interface NotesPointer {
  /** The release whose notes point. */
  version: string;
  /** Path in the repository (README.md when the link names a tree), and the anchor it names, if any. */
  path: string;
  anchor: string | null;
  /** The entry that points, as upstream wrote it (trimmed): quoted beside anything this tool says about it. */
  quote: string;
}

/** GitHub's heading anchor: lower case, punctuation dropped, spaces as dashes. */
export function headingSlug(heading: string): string {
  return heading.toLowerCase().trim().replace(/[^\p{L}\p{N}\s_-]/gu, "").replace(/\s/g, "-");
}

/**
 * The first pointer in `sections` to a document of the same repository that lists the differences:
 * a link to `github.com/<owner>/<repo>/(tree|blob)/<ref>[/<path>][#anchor]`, or the word README beside
 * a word about differences. Sections are newest first; the oldest pointer (the major's first release) wins.
 */
export function findNotesPointer(sections: ChangelogSection[], owner: string, repo: string): NotesPointer | null {
  const link = new RegExp(`https?://github\\.com/${owner.replace(/[.]/g, "\\.")}/${repo.replace(/[.]/g, "\\.")}/(?:tree|blob)/([^\\s)#\\]]+)(?:#([\\w-]+))?`, "i");
  // The first stable release's pointer (2.0.0 over 2.0.0-beta.5), else the oldest one.
  let found: NotesPointer | null = null;
  let stable: NotesPointer | null = null;
  for (const s of sections) {
    const before: NotesPointer | null = found;
    for (const e of s.entries) {
      const text = [e.text, ...(e.details ?? [])].join(" ");
      if (!POINTER_WORDS.test(text)) continue;
      const quote = text.replace(/\s+/g, " ").trim().slice(0, 240);
      const m = link.exec(text);
      if (m) {
        // `tree/<ref>` names the repository root (its README); `blob/<ref>/<path>` a file.
        const rest = m[1].split("/");
        const path = rest.length > 1 && /\.(?:md|rst|txt|adoc|markdown)$/i.test(rest[rest.length - 1]) ? rest.slice(1).join("/") : "README.md";
        if (!POINTER_TARGET.test(path) && !POINTER_TARGET.test(m[2] ?? "")) continue;
        found = { version: s.version, path, anchor: m[2] ?? null, quote };
      } else if (/\breadme\b/i.test(text)) {
        found = { version: s.version, path: "README.md", anchor: null, quote };
      }
    }
    if (found !== before && found && !/-/.test(found.version)) stable = found;
  }
  return stable ?? found;
}

/** Whether the notes of the crossed major's first releases say the package was rewritten. */
export function saysRewrite(sections: ChangelogSection[]): boolean {
  return sections.some((s) => s.entries.some((e) => REWRITE_WORDS.test(e.text)));
}

/** The part of a document the pointer names: the anchored section, else the sections about differences or migrating. */
export function pointedSection(path: string, text: string, anchor: string | null): string | null {
  const all = parseGuideSections(path, text);
  const pick = (start: number) => {
    const level = all[start].level;
    const out = [all[start]];
    for (let i = start + 1; i < all.length && (all[i].level === 0 || all[i].level > level); i++) out.push(all[i]);
    return out;
  };
  let parts: typeof all = [];
  const at = anchor ? all.findIndex((s) => s.heading && headingSlug(s.heading) === anchor.toLowerCase()) : -1;
  if (at >= 0) parts = pick(at);
  else {
    const i = all.findIndex((s) => s.heading && DIFF_WORDS.test(s.heading));
    if (i >= 0) parts = pick(i);
  }
  if (parts.length === 0) return null;
  return parts.map((s) => `${s.heading ? `${"#".repeat(Math.max(1, s.level))} ${s.heading}\n\n` : ""}${s.prose}`).join("\n\n");
}

/** Reads the pointed document at the release's tag (raw.githubusercontent.com: not counted against the API limit). */
export async function readPointed(
  s: GithubSession,
  owner: string,
  repo: string,
  pointer: NotesPointer,
  tagPrefix: string | null,
): Promise<{ text: string; ref: string } | null> {
  const bare = pointer.version.replace(/^v(?=\d)/, "");
  for (const ref of [`${tagPrefix ?? ""}v${bare}`, `${tagPrefix ?? ""}${bare}`]) {
    try {
      const text = await githubRaw(s, owner, repo, ref, pointer.path, `${pointer.path} at ${ref}, linked from the ${pointer.version} release notes`);
      if (text !== null) return { text, ref };
    } catch (err) {
      if (err instanceof GithubUnavailable) throw err;
      return null;
    }
  }
  return null;
}
