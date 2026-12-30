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
 * It means to err one way: what it does not know to be harmless is a source. What it misses all the same is left to the
 * reader, which ends a value left open at the next table header (registry-spellings.ts), so that one slip hides no more than
 * the rest of its table.
 */
import { isPublicExtraPypiIndex, isPublicNpmRegistry } from "./private-hosts.js";

export type SettingsKind = "python" | "bun" | "cargo";

/** Keys that give a package or an index its place, with what stands behind each (looked at, not used up: `index = [{ url = "./x" }]` has two). */
const PLACE: Record<SettingsKind, RegExp> = {
  python: /(?<![\w-])(index|source|git|hg|svn|path|url|file)["']? ?(?:=(?!=)|:(?= ?["']))(?= ?([^,}#]{0,200}))/gi,
  bun: /(?<![\w-])(registry|url)["']? ?(?:=(?!=)|:(?= ?["']))(?= ?([^,}#]{0,200}))/gi,
  cargo: /(?<![\w-])(registry|registry-index|index|replace-with|directory|local-registry|git|path|paths|include)["']? ?(?:=(?!=)|:(?= ?["']))(?= ?([^,}#]{0,200}))/gi,
};
/** Keys that say, whatever their value, that packages do not all come from the public index; harmless with public addresses alone, on one line. */
const ELSEWHERE: Record<SettingsKind, RegExp | null> = {
  python: /(?<![\w-])(?:workspace|no[-_]index|find[-_]links|(?:extra[-_])?index[-_]urls?|default[-_]index)["']? ?=(?!=)/i,
  bun: /(?<![\w-])scopes["']? ?=(?!=)/i,
  cargo: null,
};
/** Tables no package comes from: the links of a project, a build, and in a pyproject.toml every tool but those that install packages. */
const QUIET: Record<SettingsKind, RegExp> = {
  python: /^(?:project\.(?:urls|scripts|gui-scripts|entry-points)|build-system|scripts|requires|tool\.poetry\.(?:urls|scripts|plugins)|tool\.hatch\.(?:version|build|metadata)|tool\.pdm\.(?:version|build|scripts)|tool\.(?!(?:uv|poetry|pdm|hatch|pip|rye|pixi|pipenv)(?:\.|$))[\w-]+)(?:\.|$)/i,
  bun: /^(?:run|test|serve|debug|define|loader)(?:\.|$)/i,
  cargo: /^(?:alias|build|target|profile|net|http|term|env|doc|cargo-new|future-incompat-report|unstable)(?:\.|$)/i,
};
const PUBLIC: Record<SettingsKind, (url: string) => boolean> = { python: isPublicExtraPypiIndex, bun: isPublicNpmRegistry, cargo: () => false };
/** One setting that is a link of the project and nothing else on its line, or a table of such links, or a version read from a file. */
const LINK = /^["']?(?:home-?page|documentation|docs|repository|repo|changelog|change log|release notes|issues?|bug tracker|bugs|tracker|source(?: code)?|download|funding|website|\$schema)["']? ?= ?["']https?:[^"']*["'] ?,?$/i;
const HARMLESS_TABLE = /^(?:urls|version) ?= ?\{[^{}]*\}$/;
/** A header of plain names, whole on its line. Any other line that begins with a bracket may be one that is broken. */
const HEADER = /^\[\[? ?([\w-]+(?: ?\. ?[\w-]+)*) ?\]\]?$/;
/** A package by its place: a version control address, a file, a folder, one that begins with a variable (at the head of a string: `by @{{ user }}` in a sentence is none). */
const REFERENCE = /(?<!\w)(?:git@[\w.-]|(?:git|hg|svn|bzr)\+|(?:ssh|git|svn|file):\/\/|-e (?:file:|https?:|\.))|@ ?file:|["'] ?[\w.-]{1,100} ?(?:\[[^\]]{0,100}\])? ?@ ?(?:\$?\{|\.{0,2}\/)/i;
const ARCHIVE = /\.(?:git|whl|zip|tgz|tar\.\w{1,4})(?:[@#?"'\s,}\]]|$)|\/(?:zip|tar)ball\//i;
/** A page of the one code host that serves no packages of these tools; under a key that gives a place it is one all the same. */
const CODE = /^https?:\/\/github\.com\//i;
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

const unquoted = (value: string): string => value.trim().replace(/^["']{1,3}/, "").replace(/["']{1,3}$/, "").trim();
/** The public index by its name. */
const OURS = /^(?:pypi|crates-io)$/i;

/** One package and nothing else on its line, whose place is the project's own folder, or a file beside the project (`app = { path = ".", editable = true }`). */
const OWN_FOLDER = /^(?:# ?)?["']?([^"']{1,200}?)["']? ?= ?\{(?=[^{}]*(?<![\w-])(?:path["']? ?= ?["']\.\/?["']|file["']? ?= ?["']\.\.\/))[^{}]*\} ?,?$/;
const PACKAGE_NAME = /^[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?$/;

/** The package `line` takes from the project's own folder; "" where a template writes the name; null for any other line. */
function ownFolderPackage(line: string): string | null {
  const name = OWN_FOLDER.exec(line)?.[1].trim();
  if (name === undefined) return null;
  return PACKAGE_NAME.test(name) ? name : /[{<%$]/.test(name) ? "" : null;
}

/**
 * The packages a text takes from the project's own folder, by its lines alone. For a file that is no TOML and that
 * mayNameSource let through: such a line hides no source of other packages, so it withholds its own name and not the
 * ecosystem's, and one quote or bracket too many in the header above it must not send that name (2026-12-30; 6.7.2 withheld it).
 */
export function ownFolderPackages(text: string): string[] {
  const out = new Set<string>();
  for (const line of text.split(/\r\n|\r|\n/)) {
    if (line.length > MOST_OF_A_LINE || !line.includes("{")) continue;
    const name = ownFolderPackage(line.replace(/\s+/g, " ").trim());
    if (name) out.add(name);
  }
  return [...out];
}

/**
 * The indexes a text names, and the pins to them. A pin is harmless where the text gives that name one public address:
 * PyTorch's index, as uv's documents write it. A name with no address, or with two, may be anyone's.
 */
class Names {
  private readonly open = new Set<string>();
  private readonly pins: string[] = [];
  private table: { names: string[]; urls: number } | null = null;

  /** A table begins; `named`: it is an index or a source. False when the one before it has a name that may be anyone's. */
  begin(named: boolean): boolean {
    const last = this.table;
    this.table = named ? { names: [], urls: 0 } : null;
    if (!last || last.names.every((name) => OURS.test(name))) return true;
    if (last.names.length !== 1 || last.urls !== 1) return false;
    this.open.add(last.names[0].toLowerCase());
    return true;
  }
  /** A line of the table that is open: its name, and how many (public) addresses. */
  line(name: string | null, urls: number): void {
    if (!this.table) return;
    if (name !== null) this.table.names.push(name);
    this.table.urls += urls;
  }
  inline(name: string): void {
    this.open.add(name.toLowerCase());
  }
  pin(name: string): void {
    this.pins.push(name.toLowerCase());
  }
  /** Whether each index and each pin is public, at the end of the text. */
  done(): boolean {
    return this.begin(false) && this.pins.every((name) => this.open.has(name));
  }
}

export function mayNameSource(text: string, kind: SettingsKind): boolean {
  const names = new Names();
  let quiet = false;
  let table = "";
  for (const full of text.split(/\r\n|\r|\n/)) {
    if (full.length > MOST_OF_A_LINE) return true;
    const line = withoutProse(full).replace(/\s+/g, " ").trim();
    if (line === "" || HARMLESS_TABLE.test(line)) continue;
    const header = HEADER.exec(line);
    if (header) {
      table = header[1].replaceAll(" ", "");
      if (kind === "cargo" && /^(?:(?:registry|registries)(?!\.crates-io$)|source|patch)(?:\.|$)/i.test(table)) return true;
      quiet = QUIET[kind].test(table);
      if (!names.begin(/(?:^|\.)(?:index|source)$/i.test(table))) return true;
      continue;
    }
    if (/^\[(?!%)/.test(line) || (/[\w"'-] ?\]\]?$/.test(line) && !/[=,({]/.test(line))) {
      quiet = false;
      // Bun's scopes below a header with a bracket lost are scopes.
      table = kind === "bun" && /install ?\. ?scopes/i.test(line) ? "install.scopes" : "";
      if (!names.begin(false)) return true;
    }
    if (REFERENCE.test(line)) return true;
    const urls = addresses(line);
    // (A scope of a bunfig.toml may be called `docs`.)
    const link = kind !== "bun" && LINK.test(line.replace(/^# ?/, ""));
    if (!link && urls.some(({ url }) => ARCHIVE.test(url) && !PUBLIC[kind](url))) return true;
    if (quiet || link) continue;
    // An address is a value behind a quote, an equals sign or a comma, or alone; behind a word or a round bracket it is prose. (Several may stand in one string.)
    const elsewhere = ELSEWHERE[kind]?.test(line) === true || (kind === "bun" && /^install\.scopes(?:\.|$)/i.test(table) && line.includes("="));
    const page = !elsewhere && urls.length > 0 && line.search(PLACE[kind]) < 0;
    if (urls.some(({ behind }) => "\"'=@,{[+".includes(behind)) && urls.some(({ url }) => !PUBLIC[kind](url) && !(page && CODE.test(url)))) return true;
    // A list that goes on below may hold anything there. (A scope's quoted name and its token are no addresses.)
    const values = kind === "bun" ? line.replace(/(?<![\w-])["']?(?:token|username|password|email)["']? ?= ?(?:"[^"]*"|'[^']*'|\$\w+)/gi, "").replace(/(?:"[^"]*"|'[^']*') ?=/g, "x=") : line;
    if (elsewhere && (kind !== "bun" || values.includes("=")) && (urls.length === 0 || line.endsWith(",") || line.lastIndexOf("[") > line.lastIndexOf("]") || (values.match(/["']/g) ?? []).length !== 2 * urls.length)) return true;
    names.line(/^["']?name["']? ?=/.test(line) ? unquoted(line.slice(line.indexOf("=") + 1).replace(/,$/, "")) : null, /^["']?url["']? ?=/.test(line) ? urls.length : 0);
    // An index in one pair of braces.
    if (kind === "python") for (const [braces] of line.matchAll(/\{[^{}]*\}/g)) {
      const name = /(?<![\w-])name["']? ?= ?["']([^"']{1,200})["']/.exec(braces)?.[1];
      if (name === undefined || OURS.test(name)) continue;
      if (addresses(braces).length === 1) names.inline(name);
      else if (!table.startsWith("project") && !/(?<![\w-])email["']? ?=/.test(braces)) return true;
    }
    // The project's own folder: its name is withheld by itself (ownFolderPackages).
    if (kind === "python" && ownFolderPackage(line) !== null) continue;
    for (const [, key, raw] of line.matchAll(PLACE[kind])) {
      const said = unquoted(raw);
      // Nothing, the public index; a list or a table, whose own keys and lines are looked at
      // (not a `{{ variable }}`, and not in Cargo's configuration, where `paths` and `include` are lists).
      if (said === "" || OURS.test(said) || (kind !== "cargo" && /^(?:\[|\{(?![{%]))/.test(raw.trim()))) continue;
      const lower = key.toLowerCase();
      // An address was judged above (under one of these keys no host but the public index's is passed over).
      if (/^[\w+.-]{1,20}:\/\//.test(said)) continue;
      // `license = { file = "LICENSE" }`.
      if (lower === "file" && !ARCHIVE.test(said) && !said.startsWith("../")) continue;
      if (kind !== "python" || (lower !== "index" && lower !== "source")) return true;
      names.pin(unquoted(said));
    }
    // A scope or a registry of a bunfig.toml may be a variable.
    if (kind === "bun" && /\$\{?\w/.test(line) && !/(?:token|username|password|email)["']? ?[=:]/i.test(line)) return true;
  }
  return !names.done();
}
