// SPDX-License-Identifier: Apache-2.0
/**
 * The one reading of a Cargo workspace's `members`, `default-members` and `exclude`, as cargo reads them.
 *
 * Five reviews found eleven faults in the reading of this one key, in seven readers that each had a matcher, bounds and
 * silent cuts of their own: a class (`crates/[ab]*`) read as letters, so members were not judged before cargo opened
 * them and their private crates were sent; a `..` after a wildcard that left the project unseen; 1,024 repeated
 * patterns over 480 members that left the server deaf for more than six minutes (a 7 KB manifest, inside every bound of
 * that day); members past the 500th dropped without a word. So there is one expansion, every reader of members calls
 * it, and a test fails when a second one comes back (a1227-cargo-members-gate).
 *
 * What cargo does (1.97, src/cargo/core/workspace.rs, and the `glob` crate 0.3.3 it calls), and this does:
 *  - each pattern is joined to the root's own folder and the WHOLE path is matched, so a wildcard character in the
 *    root's path is one too;
 *  - a part with no wildcard is looked for as it is written; a part with one is matched against each entry of the folder,
 *    by character and in exact case: `*`, `?`, `[ab]`, `[a-z]`, `[!x]`, and `**` as a whole part, which descends
 *    through every folder (links included) and does not name the folder it starts from;
 *  - a pattern that matches nothing is taken as a path, wildcard characters and all; a pattern that matches keeps the
 *    folders among its matches;
 *  - `exclude` holds paths, not patterns: it takes out a member at or below one, unless an entry of `members`, as it is
 *    written, is that member or a folder above it.
 *
 * What it may cost is counted in steps against the caller's bound, the same for every caller. Nothing is cut: a
 * reading that would pass a bound ends with WorkspaceMembersNotRead and its reason, and the caller says so.
 */

import type { Dirent, Stats } from "node:fs";
import * as path from "node:path";
import { existsBelow, pathTextReach, refusedLinkOnPath, type RefusedLink } from "../path-links.js";
import { PathNotFollowedError, projectLstatSync, projectReaddirSync, projectStatSync } from "../project-fs.js";
import { isInside } from "../repository-top.js";
import { tomlStringValues, tomlTokens } from "./toml-strings.js";

/** Different patterns read for one workspace root (one written twice is read once); and the members one may have. */
export const MAX_MEMBER_PATTERNS = 2_048;
export const MAX_MEMBER_MANIFESTS_READ = 2_048;
/** The longest pattern read, in characters and in parts: Windows and Linux both stop at a path of about this length. */
export const MAX_PATTERN_LENGTH = 4_096;
export const MAX_PATTERN_PARTS = 512;
/** Steps one judging before `cargo tree` may take, and one reading of a root's members by any other reader. */
export const MAX_JUDGE_STEPS = 200_000;
export const MAX_READER_STEPS = 500_000;
/**
 * Steps for one look at the disk (a folder listed, a part looked for, a manifest looked at, a link judged). Comparing
 * names costs a microsecond or two a step and a look 20 to 60: a look for one step would let the bound hold half a
 * million of them. At 16, the longest reading of a manifest written to cost time took 1 s, the longest judging 1.9 s,
 * and the largest workspace read here (zed, 248 members) uses 8,480 steps (measured 2026-12-27).
 */
export const DISK_STEPS = 16;

/** A workspace root's members were not listed: `reason` completes "<Cargo.toml> ...". */
export class WorkspaceMembersNotRead extends Error {
  constructor(readonly reason: string) {
    super(reason);
    this.name = "WorkspaceMembersNotRead";
  }
}

/** Steps for comparing a part of a pattern with a name: by their lengths, which bound what a run of `*` can cost. */
const comparison = (part: string, name: string) => 1 + Math.floor((part.length * name.length) / 256);

const count = (n: number) => n.toLocaleString("en-US");

/** The reason of a manifest that speaks of a workspace and is not TOML (cargo reads no member from it either). */
export const NOT_TOML = "is not TOML this server reads, so its workspace's members are not known";

const tooManyPatterns = () => new WorkspaceMembersNotRead(`lists more than ${count(MAX_MEMBER_PATTERNS)} different \`members\` patterns, more than this server reads for one workspace, so its members were not read`);

// ---------------------------------------------------------------------------------------------
// One part of a pattern (glob 0.3.3, Pattern::new and Pattern::matches_from)
// ---------------------------------------------------------------------------------------------

type Range = [string, string];
type Token = { t: "char"; c: string } | { t: "any" } | { t: "run" } | { t: "class"; not: boolean; ranges: Range[] };
/** A part of a pattern: `**` (recursive), a part with wildcards, or a name taken as it is written (`tokens` null). */
interface Part {
  text: string;
  recursive: boolean;
  tokens: Token[] | null;
}

/** Characters by code point order, as Rust compares `char`. */
const point = (c: string) => c.codePointAt(0)!;

/** A part of a pattern as the glob crate reads it, or null when it is no pattern to it (cargo then stops with an error). */
function readPart(text: string): Part | null {
  if (!/[*?[]/.test(text)) return { text, recursive: false, tokens: null };
  if (text === "**") return { text, recursive: true, tokens: [{ t: "run" }] };
  const chars = Array.from(text);
  const tokens: Token[] = [];
  for (let i = 0; i < chars.length; ) {
    const c = chars[i];
    if (c === "?") {
      tokens.push({ t: "any" });
      i++;
    } else if (c === "*") {
      if (chars[i + 1] === "*") return null; // `a**` and `***`: only a whole part may be `**`.
      tokens.push({ t: "run" });
      i++;
    } else if (c === "[") {
      const not = chars[i + 1] === "!";
      const from = i + (not ? 2 : 1);
      // The first character of a class is in it whatever it is: `[]]` is a `]`.
      const to = chars.indexOf("]", from + 1);
      if (to === -1) return null;
      const ranges: Range[] = [];
      for (let k = from; k < to; ) {
        if (k + 3 <= to && chars[k + 1] === "-") {
          ranges.push([chars[k], chars[k + 2]]);
          k += 3;
        } else {
          ranges.push([chars[k], chars[k]]);
          k++;
        }
      }
      tokens.push({ t: "class", not, ranges });
      i = to + 1;
    } else {
      tokens.push({ t: "char", c });
      i++;
    }
  }
  return { text, recursive: false, tokens };
}

/** Whether a name is what a part names. One saved `*` position: at most part x name steps. */
function partMatches(part: Part, name: string): boolean {
  if (part.tokens === null) return part.text === name;
  const p = part.tokens;
  const t = Array.from(name);
  const one = (token: Token, c: string): boolean => {
    if (token.t === "char") return token.c === c;
    if (token.t === "class") return token.not !== token.ranges.some(([lo, hi]) => point(c) >= point(lo) && point(c) <= point(hi));
    return token.t === "any";
  };
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < t.length) {
    if (i < p.length && p[i].t === "run") {
      star = i++;
      mark = j;
    } else if (i < p.length && one(p[i], t[j])) {
      i++;
      j++;
    } else if (star !== -1) {
      i = star + 1;
      j = ++mark;
    } else return false;
  }
  while (i < p.length && p[i].t === "run") i++;
  return i === p.length;
}

// ---------------------------------------------------------------------------------------------
// The expansion (glob 0.3.3, Paths::next and fill_todo)
// ---------------------------------------------------------------------------------------------

/** What a caller does with what the expansion meets on its way. Both may throw to end the reading. */
export interface MemberHooks {
  /** A link that is not followed, met in a folder that is listed or as a part of the path. It is passed over when this returns. */
  link?: (link: RefusedLink, named: boolean) => void;
  /** A folder a pattern matched by its name, and goes on through or ends at. */
  entry?: (name: string) => void;
  /** A folder that is not listed, for a reason of this server's (a link above the project). It is passed over when this returns. */
  unlisted?: (why: string) => void;
}

interface Entry {
  name: string;
  /** Null for a link until it is needed. */
  dir: boolean | null;
  refused: RefusedLink | null;
}

const SEPARATORS = process.platform === "win32" ? /[\\/]/ : /\//;

/** One reading: its steps, and what it has seen of the disk. Shared by every pattern, and by every root of one judging. */
export class MemberReading {
  steps = 0;
  listings = 0;
  manifests = 0;
  private readonly listed = new Map<string, Entry[]>();
  private readonly looked = new Map<string, "dir" | "other" | null>();
  private readonly parts = new Map<string, Part | null>();
  private readonly patterns = new Map<string, Set<string>>();

  /**
   * `below`: the folder the caller reads, a judged one. `confined` (every reader; not the judge, which must see
   * where cargo would go): nothing outside that folder is looked at, so a pattern that leaves it costs nothing there,
   * and one that comes back into it is still read. On POSIX a link into /proc, /sys or /dev is then not followed either.
   */
  constructor(
    readonly limit: number,
    private readonly below: string,
    private readonly confined = true,
  ) {}

  charge(steps: number): void {
    this.steps += steps;
    if (this.steps > this.limit) throw new WorkspaceMembersNotRead(`has \`members\` patterns that take more than ${count(this.limit)} steps to match against its folders, more than this server takes for one workspace, so its members were not read`);
  }

  /** False when this pattern of the root in `root` was read already. */
  private first(root: string, pattern: string): boolean {
    const seen = this.patterns.get(root) ?? new Set<string>();
    this.patterns.set(root, seen);
    if (seen.has(pattern)) return false;
    seen.add(pattern);
    if (seen.size > MAX_MEMBER_PATTERNS) throw tooManyPatterns();
    return true;
  }

  private link(at: string, below = this.below): RefusedLink | null {
    return refusedLinkOnPath(at, { below, systemFiles: this.confined });
  }

  private part(text: string): Part {
    let part = this.parts.get(text);
    if (part === undefined) {
      part = readPart(text);
      this.parts.set(text, part);
    }
    if (part === null) throw new WorkspaceMembersNotRead(`has a \`members\` pattern cargo itself stops at ("${text.slice(0, 80)}" is no pattern to it), so its members are not known`);
    return part;
  }

  /** For a confined reading, where `at` (its text) is from the folder it may read: inside, on the way down to it, or neither. */
  private place(at: string): "inside" | "above" | "outside" {
    if (!this.confined || isInside(at, this.below, path)) return "inside";
    return isInside(this.below, at, path) ? "above" : "outside";
  }

  /** What is at `at`: a folder, something else (a link that leads nowhere too), or nothing. */
  private look(at: string, hooks: MemberHooks): "dir" | "other" | null {
    const kept = this.looked.get(at);
    if (kept !== undefined) return kept;
    const place = this.place(at);
    if (place !== "inside") return place === "above" ? "dir" : null;
    this.charge(DISK_STEPS);
    const refused = this.link(at);
    if (refused) {
      hooks.link?.(refused, true);
      return null; // Not kept: another caller of this reading may not pass it over.
    }
    let stat: Stats | undefined;
    let found: "dir" | "other" | null = null;
    try {
      stat = projectStatSync(at, { throwIfNoEntry: false });
      if (stat) found = stat.isDirectory() ? "dir" : "other";
      else if (projectLstatSync(at, { throwIfNoEntry: false })) found = "other";
    } catch {
      found = null; // Not readable: cargo finds nothing there either.
    }
    this.looked.set(at, found);
    return found;
  }

  private list(dir: string, hooks: MemberHooks): Entry[] {
    const kept = this.listed.get(dir);
    if (kept) return kept;
    const place = this.place(dir);
    // Above the folder that is read, only the way down to it leads anywhere: nothing is listed. (A folder beside that way
    // is never reached: look and this list give none.)
    if (place === "above") return [{ name: path.relative(path.resolve(dir), this.below).split(path.sep)[0], dir: true, refused: null }];
    this.charge(DISK_STEPS);
    this.listings++;
    let children: Dirent[] = [];
    try {
      children = projectReaddirSync(dir, { withFileTypes: true });
    } catch (error) {
      if (error instanceof PathNotFollowedError) {
        hooks.unlisted?.(error.message);
        return [];
      }
      // Gone, or not readable: cargo stops with an error of its own there, and opens nothing through it.
    }
    const entries = children.map((child): Entry => {
      if (!child.isSymbolicLink()) return { name: child.name, dir: child.isDirectory(), refused: null };
      this.charge(DISK_STEPS);
      return { name: child.name, dir: null, refused: this.link(`${dir}${path.sep}${child.name}`, dir) };
    });
    this.listed.set(dir, entries);
    return entries;
  }

  /**
   * The folders cargo takes for one pattern of the workspace root in `root`, each as the path cargo opens its manifest
   * at (`..` taken out of the text, as cargo does); none for a pattern read before. A folder among them need not be
   * there, or hold a Cargo.toml.
   */
  expand(root: string, pattern: string, hooks: MemberHooks = {}): string[] {
    if (!this.first(root, pattern)) return [];
    if (pattern.length > MAX_PATTERN_LENGTH) throw new WorkspaceMembersNotRead(`has a \`members\` pattern of ${count(pattern.length)} characters, longer than the ${count(MAX_PATTERN_LENGTH)} this server reads, so its members were not read`);
    // Rust's join: an absolute entry is itself (`\x` on the root's own drive), and one taken from a drive's current
    // folder (`C:x`) is wherever cargo runs. One that leaves this machine by its text is not looked for.
    const own = path.parse(pattern).root;
    if (own !== "" && !path.isAbsolute(pattern)) return [];
    const whole = own === "" ? `${root}${path.sep}${pattern}` : path.resolve(root, own) + pattern.slice(own.length);
    if (pathTextReach(whole) !== null) return [];
    let start = root;
    let rest = pattern;
    if (own !== "" || /[*?[]/.test(root)) {
      start = path.parse(whole).root;
      rest = whole.slice(start.length);
    }
    const texts = rest.split(SEPARATORS);
    // A separator at the end asks for a folder, which every match kept here is.
    if (texts.length > 1 && texts[texts.length - 1] === "") texts.pop();
    if (texts.length > MAX_PATTERN_PARTS) throw new WorkspaceMembersNotRead(`has a \`members\` pattern of ${count(texts.length)} parts, more than the ${count(MAX_PATTERN_PARTS)} this server reads, so its members were not read`);
    const parts = texts.map((t) => this.part(t));
    const matched = this.match(start, parts, hooks);
    // Matched nothing: cargo takes the entry as a path, whatever it holds.
    return matched.length > 0 ? [...new Set(matched.filter((m) => m.dir).map((m) => path.resolve(m.at)))] : [path.resolve(whole)];
  }

  /** Every match of `parts` below `start`: glob's own walk, with a list of work in place of its recursion. */
  private match(start: string, parts: Part[], hooks: MemberHooks): Array<{ at: string; dir: boolean }> {
    type Work = { at: string; dir: boolean; part: number; name: string | null };
    const out: Array<{ at: string; dir: boolean }> = [];
    const last = parts.length - 1;
    // `name` null: the parts from `part` on are looked for below the folder `at`; else `at` is an entry named `name`, to be matched.
    const todo: Work[] = [{ at: start, dir: true, part: 0, name: null }];
    const join = (at: string, name: string) => (/[\\/]$/.test(at) ? at + name : at + path.sep + name);
    const arrive = (at: string, dir: boolean, part: number) => {
      this.charge(1);
      if (part === last) out.push({ at, dir });
      else if (dir) todo.push({ at, dir, part: part + 1, name: null });
    };
    while (todo.length > 0) {
      const work = todo.pop()!;
      let { part } = work;
      if (work.name === null) {
        const wanted = parts[part];
        if (wanted.tokens === null) {
          if (wanted.text === "" || wanted.text === "." || wanted.text === "..") {
            arrive(wanted.text === ".." ? join(work.at, "..") : work.at, true, part);
            continue;
          }
          const at = join(work.at, wanted.text);
          const found = this.look(at, hooks);
          if (found !== null) arrive(at, found === "dir", part);
          continue;
        }
        for (const entry of this.list(work.at, hooks)) {
          this.charge(comparison(wanted.text, entry.name));
          const named = wanted.recursive || partMatches(wanted, entry.name);
          if (entry.refused) {
            hooks.link?.(entry.refused, named);
            continue;
          }
          if (!named) continue;
          const at = join(work.at, entry.name);
          entry.dir ??= this.look(at, hooks) === "dir";
          if (entry.dir) hooks.entry?.(entry.name);
          if (wanted.recursive) todo.push({ at, dir: entry.dir, part, name: entry.name });
          else arrive(at, entry.dir, part);
        }
        // `.*` names the folder itself and the one above it, which no listing holds.
        const head = wanted.tokens[0];
        if (head.t === "char" && head.c === ".") for (const special of [".", ".."]) if (partMatches(wanted, special)) arrive(special === "." ? work.at : join(work.at, ".."), true, part);
        continue;
      }
      // An entry met below `**`: every folder is one the pattern may go on from, or end at.
      while (part < last && parts[part + 1].recursive) part++;
      if (work.dir) {
        todo.push({ at: work.at, dir: true, part, name: null });
        if (part === last) {
          this.charge(1);
          out.push({ at: work.at, dir: true });
          continue;
        }
      } else if (part === last) continue;
      const next = parts[part + 1];
      this.charge(comparison(next.text, work.name));
      if (partMatches(next, work.name)) arrive(work.at, work.dir, part + 1);
    }
    return out;
  }

  /** Whether the folder `dir` holds a Cargo.toml this server may open; past MAX_MEMBER_MANIFESTS_READ of them the reading ends. */
  manifest(dir: string): boolean {
    this.charge(DISK_STEPS);
    if (!existsBelow(path.join(dir, "Cargo.toml"), this.below)) return false;
    if (++this.manifests > MAX_MEMBER_MANIFESTS_READ) throw new WorkspaceMembersNotRead(`has more than ${count(MAX_MEMBER_MANIFESTS_READ)} members, more than this server reads for one workspace, so they were not read`);
    return true;
  }
}

// ---------------------------------------------------------------------------------------------
// The members of a root
// ---------------------------------------------------------------------------------------------

export interface MemberLists {
  members: string[];
  exclude: string[];
}

/**
 * The `members` and `exclude` of a manifest's `[workspace]`, in every spelling TOML has for them. A text that is not
 * TOML, and speaks of a workspace, has members that are not known: thrown.
 */
export function memberLists(text: string): MemberLists {
  const lists: MemberLists = { members: [], exclude: [] };
  if (!text.includes("workspace") && !text.includes("\\")) return lists;
  const strings = tomlStringValues(text);
  if (strings === null) {
    const tokens = tomlTokens(text);
    if (tokens !== null && !tokens.some((t) => (t.t === "str" || t.t === "bare") && t.v === "workspace")) return lists;
    throw new WorkspaceMembersNotRead(NOT_TOML);
  }
  for (const { table, key, value } of strings) if (table === "workspace" && (key === "members" || key === "exclude")) lists[key].push(value);
  return lists;
}

/** The parts of a path as Rust's `Path::components` gives them: no empty part, no `.`. */
const components = (p: string) => p.split(SEPARATORS).filter((part) => part !== "" && part !== ".");

/** Whether cargo leaves the member in `dir` out of the workspace in `root` (WorkspaceRootConfig::is_excluded). */
export function memberExcluder(root: string, lists: MemberLists): (dir: string) => boolean {
  const key = (entry: string) => components(path.isAbsolute(entry) ? entry : `${root}${path.sep}${entry}`).join("\0");
  const members = new Set(lists.members.map(key));
  const exclude = new Set(lists.exclude.map(key));
  return (dir) => {
    let excluded = false;
    let at = "";
    for (const part of components(path.join(dir, "Cargo.toml"))) {
      at = at === "" ? part : `${at}\0${part}`;
      if (members.has(at)) return false;
      excluded ||= exclude.has(at);
    }
    return excluded;
  };
}

/**
 * The folders of the members the manifest `text` in `root` lists, less what it excludes: those that hold a Cargo.toml,
 * without the root itself, in the order of the patterns. A member that is not inside `within` (the folder this server
 * reads; the root when none is given) is not one of them: a manifest does not lead this server out of the project.
 * Throws WorkspaceMembersNotRead when they are not known. The members cargo adds by itself, the path dependencies
 * below the root, are not listed here.
 */
export function cargoMemberDirs(root: string, text: string, options: { within?: string; reading?: MemberReading; hooks?: MemberHooks } = {}): string[] {
  const at = path.resolve(root);
  const within = path.resolve(options.within ?? at);
  const lists = memberLists(text);
  if (lists.members.length === 0) return [];
  if (new Set(lists.members).size > MAX_MEMBER_PATTERNS) throw tooManyPatterns(); // Said before any is looked for.
  const reading = options.reading ?? new MemberReading(MAX_READER_STEPS, within);
  const excluded = memberExcluder(at, lists);
  const seen = new Set<string>([at]);
  const out: string[] = [];
  for (const pattern of lists.members) {
    for (const dir of reading.expand(at, pattern, options.hooks)) {
      if (seen.has(dir)) continue;
      seen.add(dir);
      if (isInside(dir, within, path) && !excluded(dir) && reading.manifest(dir)) out.push(dir);
    }
  }
  return out;
}
