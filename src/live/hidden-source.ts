// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a TOML settings file that is not TOML could name a source of packages that is not public.
 *
 * The rule of unread-file.ts for these files: one that can hide nothing withholds nothing. A slip hides a source from a
 * reader; it does not take it out of the text. So the text is looked through, line by line and whatever is broken in it,
 * for anything that gives an index, a registry or a package a place of its own. Where there is nothing of the kind, the
 * file is read as far as it goes and withholds nothing, as in 6.7.2; where there is, it is not read, and its ecosystem's
 * new names are withheld.
 *
 * Why it is asked (2026-12-30): a project template (cookiecutter, copier, Yeoman, Handlebars) holds a pyproject.toml that is
 * no TOML until it is rendered. The check for TOML refused 100 of 100 real ones from public repositories, in several template
 * languages; of the first 80 repositories made with one, 57 had every new PyPI name withheld, and none by 6.7.2. This test
 * leaves seven of 124, six of which name a folder, an archive or a company's index. A reader of template languages was tried first: it
 * had a fault for each language, and three of those sent a private name.
 *
 * It errs one way: what it does not know to be harmless is a source.
 */
import { isPublicExtraPypiIndex, isPublicNpmRegistry } from "./private-hosts.js";

export type SettingsKind = "python" | "bun" | "cargo";

/** Keys that give a package or an index its place. */
const PLACE: Record<SettingsKind, RegExp> = {
  python: /(?<![\w-])["']?(index|default-index|index-url|extra-index-url|find-links|source|git|hg|svn|path|url|file)["']?\s{0,20}[=:]\s{0,20}([^,}#]{0,200})/gi,
  bun: /(?<![\w-])["']?(registry|url)["']?\s{0,20}[=:]\s{0,20}([^,}#]{0,200})/gi,
  cargo: /(?<![\w-])["']?(registry|registry-index|index|replace-with|directory|local-registry|git|path|paths|include)["']?\s{0,20}[=:]\s{0,20}([^,}#]{0,200})/gi,
};
/** Tables no package comes from: the links of a project, a build, and in a pyproject.toml every tool but those that install packages. */
const QUIET: Record<SettingsKind, RegExp> = {
  python: /^(?:project\.(?:urls|scripts|gui-scripts|entry-points)|build-system|scripts|requires|tool\.poetry\.(?:urls|scripts|plugins)|tool\.hatch\.(?:version|build)|tool\.pdm\.(?:version|build|scripts)|tool\.(?!(?:uv|poetry|pdm|hatch|pip|rye|pixi|pipenv)(?:\.|$))[\w-]+)(?:\.|$)/i,
  bun: /^(?:run|test|serve|debug|define|loader)(?:\.|$)/i,
  cargo: /^(?:alias|build|target|profile|net|http|term|env|doc|cargo-new|future-incompat-report|unstable)(?:\.|$)/i,
};
const PUBLIC: Record<SettingsKind, (url: string) => boolean> = { python: isPublicExtraPypiIndex, bun: isPublicNpmRegistry, cargo: () => false };
/** One setting that is a link of the project and nothing else on its line. */
const LINK = /^["']?(?:home-?page|documentation|docs|repository|repo|changelog|change log|release notes|issues?|bug tracker|bugs|tracker|source(?: code)?|download|funding|website|\$schema)["']?\s{0,20}=\s{0,20}["']https?:[^"'\s]*["']\s{0,20},?$/i;
/** A header of plain names, whole on its line. Any other line that begins with a bracket may be one that is broken. */
const HEADER = /^\[\[?\s{0,20}([\w-]+(?:\s{0,20}\.\s{0,20}[\w-]+)*)\s{0,20}\]\]?$/;
/** A package by its place: a version control address, a file, a folder, an archive, one that begins with a variable. */
const REFERENCE = /(?<!\w)(?:git@[\w.-]|(?:git|hg|svn|bzr)\+|(?:ssh|git|svn|file):\/\/|-e\s{1,20}(?:file:|https?:|\.))|@\s{0,20}(?:file:|\$?\{|\.{0,2}\/)/i;
const ARCHIVE = /\.(?:git|whl|zip|tgz|tar\.\w{1,4})(?:[@#?"'\s,}\]]|$)/i;
/** The most characters of a line that is looked through; a longer one may hold anything. */
const MOST_OF_A_LINE = 8_192;

/** `line` without a comment that is prose. One that holds an equals sign or a quote may be a setting, or the value of one, that a slip commented out: it stays. */
function withoutProse(line: string): string {
  let quote = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = "";
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "#") return /[="']/.test(line.slice(i)) ? line : line.slice(0, i);
  }
  return line;
}

/** The addresses of a line, each with the character it stands behind (blanks passed over). */
function addresses(line: string): Array<{ url: string; behind: string }> {
  const out: Array<{ url: string; behind: string }> = [];
  for (let at = line.indexOf("://"); at >= 0; at = line.indexOf("://", at + 3)) {
    let from = at;
    while (from > 0 && at - from < 24 && /[\w+.-]/.test(line[from - 1])) from--;
    const end = /[\s"'<>,}\]]/.exec(line.slice(at + 3));
    out.push({ url: line.slice(from, end ? at + 3 + end.index : line.length), behind: line.slice(0, from).trimEnd().slice(-1) });
  }
  return out;
}

export function mayNameSource(text: string, kind: SettingsKind): boolean {
  let quiet = false;
  /** The table is an index or a source: one with a name of its own may have its address in the user's settings, or lost here. */
  let named = false;
  for (const full of text.split(/\r\n|\r|\n/)) {
    if (full.length > MOST_OF_A_LINE) return true;
    const line = withoutProse(full).trim();
    if (line === "") continue;
    const header = HEADER.exec(line);
    if (header) {
      const table = header[1].replace(/\s/g, "");
      if (kind === "cargo" && /^(?:registry|registries|source|patch)(?:\.|$)/i.test(table)) return true;
      quiet = QUIET[kind].test(table);
      named = /(?:^|\.)(?:index|source)$/i.test(table);
    } else if (/^\[(?!%)/.test(line) || (/[\w"'-]\s{0,20}\]\]?$/.test(line) && !/[=,({]/.test(line))) quiet = false;
    if (named && /^["']?name["']?\s{0,20}=/.test(line) && !/=\s{0,20}["']?pypi(?:\.org)?["']?,?$/i.test(line)) return true;
    const urls = addresses(line);
    if (REFERENCE.test(line)) return true;
    const link = LINK.test(line.replace(/^#\s{0,20}/, ""));
    if (urls.some(({ url }) => ARCHIVE.test(url) && !link && !PUBLIC[kind](url))) return true;
    if (quiet) continue;
    // An address is a value behind a quote, an equals sign or a comma; behind a word or a round bracket it is prose. (Several may stand in one string.)
    const value = urls.some(({ behind }) => behind === "" || "\"'=@,{[+".includes(behind));
    if (value && !link && urls.some(({ url }) => !PUBLIC[kind](url) && !/^https?:\/\/(?:github|gitlab)\.com\//i.test(url))) return true;
    for (const [, key, raw] of line.matchAll(PLACE[kind])) {
      const said = raw.trim().replace(/^["']{1,3}/, "").replace(/["']{1,3}$/, "").trim();
      // Nothing, the public index by its name, the project's own folder; a list or a table, whose own lines are looked at
      // (not a `{{ variable }}`, and not in Cargo's configuration, where `paths` and `include` are lists).
      if (said === "" || /^(?:pypi|crates-io|\.|\.\/)$/i.test(said) || (kind !== "cargo" && /^(?:\[|\{(?![{%]))/.test(raw.trim()))) continue;
      const lower = key.toLowerCase();
      // An address was judged above; what is taken from a repository comes from no registry, wherever that is.
      if (/^[\w+.-]{1,20}:\/\//.test(said) && !["git", "hg", "svn"].includes(lower)) continue;
      // `license = { file = "LICENSE" }`.
      if (lower === "file" && !ARCHIVE.test(said)) continue;
      return true;
    }
    // A scope or a registry of a bunfig.toml may be a variable.
    if (kind === "bun" && /\$\{?\w/.test(line) && !/(?:token|username|password|email)["']?\s{0,20}[=:]/i.test(line)) return true;
  }
  return false;
}
