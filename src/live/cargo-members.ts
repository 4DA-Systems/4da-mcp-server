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

import type { Dirent } from "node:fs";
import * as path from "node:path";
import { callMemo } from "../call-budget.js";
import { existsBelow, judgedLinkIsFolder, listJudgedFolder, lookInJudgedFolder, notThereCode, pathTextReach, refusedLinkOnPath, type RefusedLink } from "../path-links.js";
import { pathReachPlatform } from "../path-reach.js";
import { PathNotFollowedError, projectLstatSync, projectPathRefusal, projectReaddirSync, projectRealpathNative, projectStatSync } from "../project-fs.js";
import { isInside } from "../repository-top.js";
import { fileSignature, type FileSignature } from "./file-signature.js";
import { tomlLines } from "./private-hosts.js";
import { tomlStringValues, tomlTokens } from "./toml-strings.js";
import { tomlSyntaxProblem } from "./toml-syntax.js";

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
 * Steps one reading of a project may take for all its workspaces and all its Cargo manifests together (a pass,
 * oneMemberPass). The bounds above are one workspace's: 100 roots that each name the same 500 members were inside every
 * one of them, and held the server for 19 s (review C1 of 2026-12-27, F5). A folder is listed and a manifest read once in
 * a pass, whoever names it, and what is left, each root beside each of its members, is counted here. Past it nothing more
 * is read, and the caller withholds the names with the reason. By time about 1.3 s on the machine DISK_STEPS was weighed
 * on. 2,048 members of a few lines each take 2,040,000 steps, and 1,400 of 50 lines fit.
 */
export const MAX_PASS_STEPS = 2_500_000;
/** Steps for one member taken by one root, and for one pattern of a root that an earlier root's reading answers. */
const MEMBER_STEPS = 3;
const KEPT_PATTERN_STEPS = 12;
/** The reason of a manifest past that bound. */
export const PASS_SPENT = `takes this server past the ${MAX_PASS_STEPS.toLocaleString("en-US")} steps it spends on all the Cargo manifests and workspace members of one project together, so it was not read`;
/**
 * Steps for one look at the disk (a part looked for, a manifest looked at). The steps are a time bound, so they are
 * weighed by time: comparing names costs about 0.6 microseconds a step, and one lstat 60 to 190 microseconds on the
 * Windows machine this was measured on, idle and busy, against 2 to 3 on Linux (2026-12-27; node 22, a container there).
 * At 160 a reading of 500,000 steps takes 0.1 to 0.5 s there, whatever the manifest holds, and the largest workspace
 * read here (zed, 248 members) uses 43,306. It was 16, weighed from a look of 20 to 60 microseconds, while each look
 * judged the whole path three times and cost 500 to 800: 2,048 members written out cost 4.5 s at every start.
 */
export const DISK_STEPS = 160;
/** Steps for a path judged whole and followed (a link, or a part past one): four looks. */
export const LINK_STEPS = 4 * DISK_STEPS;
/** Steps for a folder listed: two looks, and one step for each entry. */
export const LIST_STEPS = 2 * DISK_STEPS;
/**
 * The name from which a folder is listed in place of being asked for one name at a time, and the most such a listing is
 * charged for its entries (one step each otherwise): three members beside 200,000 files are read as they always were.
 * The cap holds only for a folder that is where its text says (MemberReading.direct), which is listed once. A folder
 * reached through a link is one more path to a folder that may be listed again under each of them, and pays for every
 * entry each time: 130 links to one folder of 100,000 files, four names asked through each, cost 2,048 steps a listing
 * and held the server for 21 s; with 250,000 files it ran out of memory (review A of 2026-12-27).
 */
const LIST_FROM = 4;
const MOST_ENTRIES_CHARGED = 2_048;

/** A workspace root's members were not listed: `reason` completes "<Cargo.toml> ...". */
export class WorkspaceMembersNotRead extends Error {
  constructor(readonly reason: string) {
    // With no stack, which nobody reads: thrown for each of 15,000 refused `members`, the stacks were 3 s of 5 (2027-01-02).
    const frames = Error.stackTraceLimit;
    Error.stackTraceLimit = 0;
    super(reason);
    Error.stackTraceLimit = frames;
    this.name = "WorkspaceMembersNotRead";
  }
}

/** Steps for comparing a part of a pattern with a name: by their lengths, which bound what a run of `*` can cost. */
const comparison = (part: string, name: string) => 1 + Math.floor((part.length * name.length) / 64);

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
  /** What a name must start with. */
  head: string;
}

/** Characters by code point order, as Rust compares `char`. */
const point = (c: string) => c.codePointAt(0)!;

/** A part of a pattern as the glob crate reads it, or null when it is no pattern to it (cargo then stops with an error). */
function readPart(text: string): Part | null {
  if (!/[*?[]/.test(text)) return { text, recursive: false, tokens: null, head: text };
  if (text === "**") return { text, recursive: true, tokens: [{ t: "run" }], head: "" };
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
  return { text, recursive: false, tokens, head: literalStart(tokens) };
}

/** The characters a part starts with before its first wildcard. */
const literalStart = (tokens: Token[]): string => {
  let head = "";
  for (const token of tokens) {
    if (token.t !== "char") break;
    head += token.c;
  }
  return head;
};

/** Whether a name is what a part names. One saved `*` position: at most part x name steps. */
function partMatches(part: Part, name: string): boolean {
  if (part.tokens === null) return part.text === name;
  if (!name.startsWith(part.head)) return false;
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
  /**
   * What the answer rests on beside the manifests, with its signature: a folder a pattern was matched against (taken
   * before it was listed), a link that was followed, a part of a pattern or a member's Cargo.toml that is not there.
   */
  watch?: (file: string, signature: FileSignature) => void;
}

/** What a reading met, in the order it was met, for the next caller that asks the same. */
type Met = { link: RefusedLink; named: boolean } | { unlisted: string } | { watch: string; signature: FileSignature };
const keepMet = (met: Met[], hooks: MemberHooks = {}): MemberHooks => ({
  ...hooks,
  link: (link, named) => {
    met.push({ link, named });
    hooks.link?.(link, named);
  },
  unlisted: (why) => {
    met.push({ unlisted: why });
    hooks.unlisted?.(why);
  },
  watch: (file, signature) => {
    met.push({ watch: file, signature });
    hooks.watch?.(file, signature);
  },
});
const tellMet = (met: readonly Met[], hooks: MemberHooks): void => {
  for (const one of met) {
    if ("link" in one) hooks.link?.(one.link, one.named);
    else if ("watch" in one) hooks.watch?.(one.watch, one.signature);
    else hooks.unlisted?.(one.unlisted);
  }
};

interface Entry {
  name: string;
  /** Null for a link until it is needed. */
  dir: boolean | null;
  link: boolean;
  refused: RefusedLink | null;
  /** Where a link that is followed leads (whereFolderIs), once it was asked. */
  real?: string | null;
}

/**
 * The texts a file system may know an entry by when it folds names, in lower case: its lower case, its upper case
 * lowered (NTFS compares upper case, so `\u017ftuff` is found as `stuff`), and its compatibility form (wider than any
 * file system here folds, which only makes the disk be asked). A name of plain ASCII has one.
 */
export const entryFolds = (name: string): string[] => (/^[\x20-\x7e]*$/.test(name) ? [name.toLowerCase()] : [name.toLowerCase(), name.toUpperCase().toLowerCase(), name.normalize("NFKC").toLowerCase()]);

/**
 * Whether a pattern is taken from a drive's current folder (`C:m` on Windows): wherever cargo is run, and no folder of
 * the project. `p`: the grammar the path is read by, so that the rule is held on every system's test run.
 */
export const fromDriveFolder = (pattern: string, p: Pick<typeof path, "parse" | "isAbsolute"> = path): boolean => p.parse(pattern).root !== "" && !p.isAbsolute(pattern);

/**
 * The paths by which a link is judged that is met as `at` and lies at `real`, past another link. A relative target is
 * taken from the folder the link is in; Windows, past a JUNCTION, takes it from the folder the path was written through
 * (`r\l\x` with `l` a junction to `m` and `m\x -> ..\y` opens `r\y`; past a symbolic link `y` beside `m`: measured on
 * 2026-12-27). So there both have to lead to a place of this machine before the link is followed.
 */
export const linkReadings = (at: string, real: string, platform: NodeJS.Platform): string[] => (platform === "win32" && real !== at ? [real, at] : [real]);

/** Where the folder `at` really is, every link on its way judged and followed; null when that cannot be told, or is no path of this machine. */
export function whereFolderIs(at: string): string | null {
  try {
    const real = projectRealpathNative(at);
    return pathTextReach(real) === null ? real : null;
  } catch {
    return null;
  }
}

/** A folder's entries, and which names it can be said not to hold. */
class Listing {
  readonly byName: Map<string, Entry>;
  private folded: Set<string> | null = null;
  /** `unread`: the folder is there and could not be listed. Such a listing says nothing of what the folder holds. */
  constructor(
    readonly entries: Entry[],
    readonly unread = false,
  ) {
    this.byName = new Map(entries.map((e) => [e.name, e]));
  }

  /**
   * Whether the file system may find an entry under `name` although no entry is written so. NTFS and APFS fold case, APFS
   * folds Unicode forms, NTFS knows a short name (`CRATES~1`), a stream (`a:b`) and other texts for one entry, and
   * JavaScript's folding is not theirs. So a listing says no only for a plain ASCII name that no entry folds to; for
   * every other one the disk is asked.
   */
  mayHold(name: string): boolean {
    if (!/^[\w@+ .-]*[\w@+-]$/.test(name)) return true;
    this.folded ??= new Set(this.entries.flatMap(({ name: n }) => entryFolds(n)));
    return this.folded.has(name.toLowerCase());
  }
}

/** A part of a path that is a name and nothing else on any system: no device, no stream, no way up. */
const ORDINARY = /^(?!(?:con|prn|aux|nul|com\d|lpt\d)(?:[. ]|$))[\w@+-](?:[\w@+.*?-]*[\w@+*?-])?$/i;

const SEPARATORS = process.platform === "win32" ? /[\\/]/ : /\//;

/** The steps of one pass, whoever takes them (MAX_PASS_STEPS). */
class PassSteps {
  taken = 0;
  charge(steps: number): void {
    this.taken += steps;
    if (this.taken > MAX_PASS_STEPS) throw new WorkspaceMembersNotRead(PASS_SPENT);
  }
}

/** What one pattern gave from the folder it starts at, for the next root that names the same: null when it matched nothing. */
interface Expanded {
  dirs: string[] | null;
  met: Met[];
}

/** One reading: its steps, and what it has seen of the disk. Shared by every pattern, and by every root of one judging or one pass. */
export class MemberReading {
  steps = 0;
  listings = 0;
  manifests = 0;
  /** How many links this reading judged and did not follow. */
  private linksRefused = 0;
  private readonly listed = new Map<string, Listing>();
  private readonly looked = new Map<string, "dir" | "other" | null>();
  /**
   * Folders whose every part was judged in this reading, by their path as written, with where each really is: past a link
   * that leads to a folder of this machine that is the folder it leads to, and what is in it is looked at, listed and kept
   * there. So what is in one takes one look, or none once it is listed, whatever names it: 12 roots that reach one folder of
   * 500 crates through a link each read them 12 times, each judged from the drive's root (review E3 of 2026-12-27). Never a
   * path with `..` in it: past a link, POSIX resolves that where the link leads, so such a path is judged whole.
   */
  private readonly where = new Map<string, string>();
  /** Folders asked for by their path alone (locate) that are not there, or not followed. */
  private readonly nowhere = new Set<string>();
  /** The folders a pattern was matched against, by where they are; and each listed folder's signature, taken before. */
  private readonly matchedIn = new Set<string>();
  private readonly signed = new Map<string, FileSignature>();
  /** The links that were followed, by their path as written, with the signature of what they lead to. */
  private readonly followed = new Map<string, FileSignature>();
  /** Those of them reached through no link below the root: each is where its text says, inside the root. */
  private readonly direct = new Set<string>();
  /** How many names were looked for in each folder, by one lstat each: from LIST_FROM on, the folder is listed in their place. */
  private readonly asked = new Map<string, number>();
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
    /** Given for a reading the roots of one pass share: what they take together. */
    private readonly pass: PassSteps | null = null,
  ) {}

  /** The next root of a pass: its own bounds start again; what was seen of the disk stays. */
  nextRoot(): void {
    this.steps = 0;
    this.manifests = 0;
    this.patterns.clear();
  }

  charge(steps: number): void {
    this.pass?.charge(steps);
    this.steps += steps;
    if (this.steps > this.limit) throw new WorkspaceMembersNotRead(`has \`members\` patterns that take more than ${count(this.limit)} steps to match against its folders, more than this server takes for one workspace, so its members were not read`);
  }

  private readonly placed = new Map<string, boolean>();
  /** Whether `dir` is in the folder `within`: asked once of each folder where that is the one this reading may read. */
  inside(dir: string, within: string): boolean {
    if (within !== this.below) return isInside(dir, within, path);
    let inside = this.placed.get(dir);
    if (inside === undefined) this.placed.set(dir, (inside = isInside(dir, within, path)));
    return inside;
  }

  /** One more member beside one more root: counted for the pass, which many roots over one set of members would fill. */
  memberOfRoot(): void {
    this.pass?.charge(MEMBER_STEPS);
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

  private readonly refusals = new Map<string, string | null>();
  /** Why `folder` is not to be read, every part of its path judged; null when it may be. */
  private refusal(folder: string): string | null {
    let why = this.refusals.get(folder);
    if (why === undefined) this.refusals.set(folder, (why = projectPathRefusal(folder)));
    return why;
  }

  private link(at: string, below = this.below): RefusedLink | null {
    // The platform this reader takes its second reading of a link by (linkReadings) is the one the judge reads by: the
    // host's, unless a test set another (on a Linux host the judge then took the Windows reading from the real folder alone).
    return refusedLinkOnPath(at, { below, systemFiles: this.confined, platform: pathReachPlatform() });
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

  private readonly expanded = new Map<string, Expanded>();
  private readonly plain = new Map<string, boolean>();
  /** Whether `folder`, whose path was judged, is a folder and no link itself: the folder above it is then the one its text says. */
  private isPlain(folder: string): boolean {
    let plain = this.plain.get(folder);
    if (plain === undefined) {
      this.charge(DISK_STEPS);
      this.plain.set(folder, (plain = lookInJudgedFolder(folder) === "dir"));
    }
    return plain;
  }

  /** Whether `folder` is reached through no link from the folder that is read down. */
  private plainFromBelow(folder: string): boolean {
    for (let at = folder; at !== this.below; at = path.dirname(at)) if (!isInside(at, this.below, path) || !this.isPlain(at)) return false;
    return true;
  }

  /** For a confined reading, where `at` (its text) is from the folder it may read: inside, on the way down to it, or neither. */
  private place(at: string): "inside" | "above" | "outside" {
    if (!this.confined || isInside(at, this.below, path)) return "inside";
    return isInside(this.below, at, path) ? "above" : "outside";
  }

  /**
   * What is at `at` (`name` in `folder`): a folder, something else (a link that leads nowhere too), or nothing. In a folder
   * this reading has judged, one lstat says it; from the second name on, the folder's listing does. A name the listing
   * does not hold is looked for all the same where a file system may know the entry by another text (another case, a
   * short name, a character that folds: Listing.mayHold).
   */
  private look(folder: string, name: string, at: string, hooks: MemberHooks): "dir" | "other" | null {
    const kept = this.looked.get(at);
    if (kept !== undefined) {
      const link = this.followed.get(at);
      if (link !== undefined) this.watch(at, hooks, link);
      return kept;
    }
    const inFolder = this.where.get(folder);
    if (inFolder === undefined) {
      const place = this.place(at);
      return place === "inside" ? this.judged(at, hooks) : place === "above" ? "dir" : null;
    }
    if (!ORDINARY.test(name) && pathTextReach(at) !== null) return null;
    let found: "dir" | "link" | "other" | null | undefined;
    const asked = (this.asked.get(folder) ?? 0) + 1;
    this.asked.set(folder, asked);
    if (asked >= LIST_FROM || this.listed.has(inFolder)) {
      const listing = this.list(folder, hooks, this.direct.has(folder) ? MOST_ENTRIES_CHARGED : undefined);
      // A folder that could not be listed answers for no name: each is asked of the disk, below.
      if (!listing.unread) {
        const entry = listing.byName.get(name);
        if (entry) found = entry.dir === null || entry.link ? "link" : entry.dir ? "dir" : "other";
        else if (!listing.mayHold(name)) found = null;
      }
    }
    if (found === undefined) {
      this.charge(DISK_STEPS);
      found = lookInJudgedFolder(inFolder === folder ? at : path.join(inFolder, name));
    }
    if (found === "link") return this.judged(at, hooks, path.join(inFolder, name));
    this.looked.set(at, found);
    if (found === "dir") this.isPlainFolder(at, folder, name);
    return found;
  }

  /** `at`, a folder named `name` and no link, in the judged folder `folder`. */
  private isPlainFolder(at: string, folder: string, name: string): void {
    const inFolder = this.where.get(folder)!;
    this.where.set(at, inFolder === folder ? at : path.join(inFolder, name));
    if (this.direct.has(folder)) this.direct.add(at);
  }

  /** Whether `dir` was reached through no link and no `..`: it is where its text says. */
  isDirect(dir: string): boolean {
    return this.direct.has(dir);
  }

  /**
   * Where the folder `dir` is, by its path alone (one a text with `..` leads to, which no look has met): each part judged
   * once in the reading. Null: not there, not followed, or not inside the folder that is read.
   */
  private locate(dir: string): string | null {
    const kept = this.where.get(dir);
    if (kept !== undefined) return kept;
    if (!this.confined || this.nowhere.has(dir) || dir === this.below || !this.inside(dir, this.below)) return null;
    const up = this.locate(path.dirname(dir));
    let real: string | null = null;
    if (up !== null) {
      this.charge(DISK_STEPS);
      const at = path.join(up, path.basename(dir));
      const found = lookInJudgedFolder(at);
      if (found === "dir") real = at;
      else if (found === "link") {
        this.charge(LINK_STEPS);
        if (this.linkIn(dir, at) === null && judgedLinkIsFolder(dir)) real = whereFolderIs(dir);
      }
    }
    if (real === null) this.nowhere.add(dir);
    else this.where.set(dir, real);
    return real;
  }

  /** The link met as `at`, which is `real`, both in a folder already judged: null when it may be followed. */
  private linkIn(at: string, real: string): RefusedLink | null {
    for (const reading of linkReadings(at, real, pathReachPlatform())) {
      const refused = this.link(reading, path.dirname(reading));
      if (refused) return refused;
    }
    return null;
  }

  /** Whether a link in the listing of `folder` has a second reading, by the path that led there (linkReadings). */
  private readTwice(folder: string): boolean {
    const real = this.where.get(folder);
    return real !== undefined && linkReadings(folder, real, pathReachPlatform()).length > 1;
  }

  /**
   * What a link leads to, or what is past one: every part is judged, and then followed. The answer is kept, a link that
   * is not followed is not: another caller of this reading may not pass it over. `real`: `at` in the folder it really is in.
   */
  private judged(at: string, hooks: MemberHooks, real?: string): "dir" | "other" | null {
    const kept = this.looked.get(at);
    if (kept !== undefined) return kept;
    this.charge(LINK_STEPS);
    const refused = real === undefined ? this.link(at) : this.linkIn(at, real);
    if (refused) {
      this.linksRefused++;
      hooks.link?.(refused, true);
      return null;
    }
    let found: "dir" | "other" | null = null;
    try {
      const stat = projectStatSync(at, { throwIfNoEntry: false });
      if (stat) found = stat.isDirectory() ? "dir" : "other";
      else if (projectLstatSync(at, { throwIfNoEntry: false })) found = "other";
    } catch {
      found = null; // Not readable: cargo finds nothing there either.
    }
    this.looked.set(at, found);
    if (found === "dir" && !at.split(SEPARATORS).includes("..")) {
      const leads = whereFolderIs(at);
      if (leads !== null) this.where.set(at, leads);
      // Another folder put in the link's place is seen by the link's own path alone.
      if (this.pass !== null) {
        const signature = fileSignature(at, true);
        this.followed.set(at, signature);
        this.watch(at, hooks, signature);
      }
    }
    return found;
  }

  /** Tells `hooks` that the answer rests on `file`, signed now or, for a folder, before it was listed. */
  private watch(file: string, hooks: MemberHooks, signature?: FileSignature): void {
    if (this.pass === null || !hooks.watch) return;
    if (signature === undefined) this.charge(DISK_STEPS);
    hooks.watch(file, signature ?? fileSignature(file, true));
  }

  /** Whether a listed entry leads to a folder: a link among them was judged where the folder was listed. */
  private isFolder(entry: Entry, at: string, folder: string): boolean {
    if (entry.dir === null || (entry.link && this.readTwice(folder))) {
      entry.dir = judgedLinkIsFolder(at);
      entry.real = undefined;
    }
    if (!entry.dir || !this.where.has(folder) || this.where.has(at)) return entry.dir;
    if (!entry.link) this.isPlainFolder(at, folder, entry.name);
    else {
      if (entry.real === undefined) entry.real = whereFolderIs(at);
      if (entry.real !== null) this.where.set(at, entry.real);
    }
    return entry.dir;
  }

  private list(dir: string, hooks: MemberHooks, mostCharged = Number.POSITIVE_INFINITY): Listing {
    const real = this.where.get(dir) ?? dir;
    const kept = this.listed.get(real);
    if (kept) return kept;
    const place = this.place(dir);
    // Above the folder that is read, only the way down to it leads anywhere: nothing is listed. (A folder beside that way
    // is never reached: look and this list give none.)
    if (place === "above") return new Listing([{ name: path.relative(path.resolve(dir), this.below).split(path.sep)[0], dir: true, link: false, refused: null }]);
    this.charge(LIST_STEPS);
    this.listings++;
    if (this.pass !== null) this.signed.set(real, fileSignature(real));
    let children: Dirent[] = [];
    let unread = false;
    try {
      const got = this.where.has(dir) ? listJudgedFolder(real) : projectReaddirSync(dir, { withFileTypes: true });
      if (got === "unreadable") unread = true;
      else children = got ?? [];
    } catch (error) {
      if (error instanceof PathNotFollowedError) {
        hooks.unlisted?.(error.message);
        return new Listing([]);
      }
      // Gone: nothing to list. There and not listed: the listing says nothing of what the folder holds (Listing.unread).
      unread = !notThereCode(error);
    }
    this.charge(Math.min(children.length, mostCharged));
    const entries = children.map((child): Entry => {
      if (!child.isSymbolicLink()) {
        return { name: child.name, dir: child.isDirectory(), link: false, refused: null };
      }
      this.charge(LINK_STEPS);
      return { name: child.name, dir: null, link: true, refused: this.link(`${real}${path.sep}${child.name}`, real) };
    });
    const listing = new Listing(entries, unread);
    this.listed.set(real, listing);
    return listing;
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
    if (fromDriveFolder(pattern)) return [];
    const whole = own === "" ? `${root}${path.sep}${pattern}` : path.resolve(root, own) + pattern.slice(own.length);
    let start = root;
    let rest = pattern;
    if (own !== "" || /[*?[]/.test(root)) {
      start = path.parse(whole).root;
      rest = whole.slice(start.length);
    }
    const texts = rest.split(SEPARATORS);
    // A separator at the end asks for a folder, which every match kept here is.
    if (texts.length > 1 && texts[texts.length - 1] === "") texts.pop();
    // Windows drops the dots and blanks a name ends in: `vendor/m.` opens `vendor\m` there, cargo takes it as a member, and
    // a look for the text as written finds nothing (review A of 2026-12-27; in 6.7.2 too). Not guessed at.
    if (pathReachPlatform() === "win32" && texts.some((t) => t !== "." && t !== ".." && /[. ]$/.test(t))) {
      throw new WorkspaceMembersNotRead("has a `members` pattern with a part that ends in a dot or a blank, which Windows reads as the name without it, so its members were not read: write the folder's own name");
    }
    if (texts.length > MAX_PATTERN_PARTS) throw new WorkspaceMembersNotRead(`has a \`members\` pattern of ${count(texts.length)} parts, more than the ${count(MAX_PATTERN_PARTS)} this server reads, so its members were not read`);
    // In a pass, a pattern that goes up starts from the folder it goes up to: `../../m/*` of each of 100 roots is one
    // pattern of one folder. Only out of a folder that is no link (its `..` is the folder above by its text), never above
    // the folder that is read.
    if (this.pass !== null && own === "" && start === root && this.refusal(start) === null) {
      while (texts.length > 1 && (texts[0] === "." || (texts[0] === ".." && this.place(path.dirname(start)) === "inside" && this.isPlain(start)))) {
        if (texts.shift() === "..") start = path.dirname(start);
      }
    }
    // Below the root's own folder only a part's own text can name another place (a device): most names cannot.
    if ((own !== "" || !texts.every((t) => ORDINARY.test(t))) && pathTextReach(whole) !== null) return [];
    // Matched nothing: cargo takes the entry as a path, whatever it holds.
    const asPath = (): string[] => [path.resolve(whole)];
    const shared = this.pass !== null && own === "" ? [start, ...texts].join("\0") : null;
    const kept = shared === null ? undefined : this.expanded.get(shared);
    if (kept) {
      this.pass?.charge(KEPT_PATTERN_STEPS);
      tellMet(kept.met, hooks);
      return kept.dirs ?? asPath();
    }
    if (shared === null) return this.expandFrom(root, start, texts, own, whole, hooks) ?? asPath();
    const met: Met[] = [];
    const dirs = this.expandFrom(root, start, texts, own, whole, keepMet(met, hooks));
    this.expanded.set(shared, { dirs, met });
    return dirs ?? asPath();
  }

  /** The folders `texts` (the parts of the path `whole`) name from the folder `start`; null when nothing matches. */
  private expandFrom(root: string, start: string, texts: string[], own: string, whole: string, hooks: MemberHooks): string[] | null {
    const parts = texts.map((t) => this.part(t));
    // The folder that is read and the one the pattern starts from are judged whole, once, and nothing below one that is
    // refused is looked at: from here down each part is judged as it is reached, and those above it are not again.
    for (const folder of this.place(start) === "inside" ? [this.below, start] : [this.below]) {
      const why = this.refusal(folder);
      if (why === null) continue;
      hooks.unlisted?.(new PathNotFollowedError(folder, why).message);
      return [];
    }
    if (!this.where.has(this.below)) this.where.set(this.below, this.below);
    if (this.place(start) === "inside" && !this.direct.has(start) && (start === this.below || !this.where.has(start))) {
      const direct = this.pass === null ? start === root : this.plainFromBelow(start);
      if (direct) this.direct.add(start);
      this.where.set(start, direct ? start : (whereFolderIs(start) ?? start));
    }
    const linksRefused = this.linksRefused;
    const matched = this.match(start, parts, hooks);
    // Looked for part by part and not there: no manifest is looked for in it either (with a `..` the text is another path).
    // Not where a link on the way was not followed: that is no "not there", and the next caller is told of the link too
    // (kept as nothing, a pattern that ends at such a link was passed over in silence by every later look of the reading).
    if (matched.length === 0 && linksRefused === this.linksRefused && own === "" && (start === root || this.pass !== null) && parts.every((p) => p.tokens === null && p.text !== "..")) this.looked.set(path.resolve(whole), null);
    return matched.length > 0 ? [...new Set(matched.filter((m) => m.dir).map((m) => path.resolve(m.at)))] : null;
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
          const refused = this.linksRefused;
          const found = this.look(work.at, wanted.text, at, hooks);
          if (found !== null) arrive(at, found === "dir", part);
          // (A link that is not followed is not signed either: that would ask what it leads to.)
          else if (refused === this.linksRefused && this.place(at) === "inside") this.watch(at, hooks);
          continue;
        }
        const listing = this.list(work.at, hooks);
        const real = this.where.get(work.at) ?? work.at;
        const signature = this.signed.get(real);
        if (signature !== undefined) {
          this.matchedIn.add(real);
          this.watch(real, hooks, signature);
        }
        // A pattern over a folder that is there and cannot be listed: cargo's glob gives an error and cargo stops.
        if (listing.unread) throw new WorkspaceMembersNotRead("has a `members` pattern over a folder that could not be listed, where cargo stops, so its members were not read");
        for (const entry of listing.entries) {
          this.charge(comparison(wanted.text, entry.name));
          const named = wanted.recursive || partMatches(wanted, entry.name);
          const at = join(work.at, entry.name);
          let { refused } = entry;
          if (entry.link && !refused && this.readTwice(work.at)) {
            this.charge(LINK_STEPS);
            refused = this.linkIn(at, path.join(real, entry.name));
          }
          if (refused) {
            hooks.link?.(refused, named);
            continue;
          }
          if (!named) continue;
          const isDir = this.isFolder(entry, at, work.at);
          if (isDir) hooks.entry?.(entry.name);
          if (wanted.recursive) todo.push({ at, dir: isDir, part, name: entry.name });
          else arrive(at, isDir, part);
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

  /** Where the member in `dir` is, as far as this reading saw it. */
  placeOf(dir: string): string | null {
    return this.where.get(dir) ?? null;
  }

  /** Whether a folder is in `root`, both where they really are (a folder of one path is known by it alone). */
  holder(root: string): (real: string) => boolean {
    const roots = [...new Set([root, whereFolderIs(root) ?? root])];
    // Asked of each folder that holds members once: 100 roots over the same 500 are 50,000 members in one folder.
    const holds = new Map<string, boolean>();
    return (real) => {
      const up = path.dirname(real);
      let held = holds.get(up);
      if (held === undefined) holds.set(up, (held = roots.some((at) => isInside(up, at, path))));
      return held || roots.some((at) => path.relative(at, real) === "");
    };
  }

  /** Whether the folder `dir` holds a Cargo.toml this server may open; past MAX_MEMBER_MANIFESTS_READ of them the reading ends. */
  manifest(dir: string, hooks: MemberHooks = {}): boolean {
    if (this.looked.get(dir) === null) return false; // Looked for as a part of its pattern: nothing is there.
    const real = this.locate(dir);
    if (real === null && this.confined && this.inside(dir, this.below)) return false; // Not there, or behind a link that is not followed.
    const at = real ?? dir;
    let there = this.holds.get(at);
    if (there === undefined) this.holds.set(at, (there = this.holdsManifest(at, real !== null)));
    // One written into it later is a member then. (Written into a folder a pattern was matched in, it changes that folder.)
    if (!there && !this.matchedIn.has(at)) this.watch(path.join(at, "Cargo.toml"), hooks);
    if (there && ++this.manifests > MAX_MEMBER_MANIFESTS_READ) throw new WorkspaceMembersNotRead(`has more than ${count(MAX_MEMBER_MANIFESTS_READ)} members, more than this server reads for one workspace, so they were not read`);
    return there;
  }

  private readonly holds = new Map<string, boolean>();
  private holdsManifest(dir: string, judged: boolean): boolean {
    this.charge(DISK_STEPS);
    const file = path.join(dir, "Cargo.toml");
    const own = judged ? lookInJudgedFolder(file) : "link";
    return !(own === null || (own === "link" && !existsBelow(file, this.below)));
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
  if (lastText === null || lastText.text !== text) lastText = { text, lists: readLists(text) };
  if (lastText.lists === null) throw new WorkspaceMembersNotRead(NOT_TOML);
  return lastText.lists;
}

/**
 * The last text read: every question about a root's lists is asked of the same text a few times in a row. One that is not TOML
 * (null) as well: 18 MB of it was read anew for each, and the server answered nothing for 7 s (2027-01-02).
 */
let lastText: { text: string; lists: MemberLists | null } | null = null;

/**
 * Whether a Cargo.toml is TOML for both who read one: tomlSyntaxProblem passes an escape TOML does not have, and the reader of the
 * lists refuses it. Asked of the first alone, a root with `members = ["crates\m"]` had its members read by nobody, and the private
 * crate one of them takes was sent, where 6.7.2 withholds it (review of 2027-01-02).
 */
export const isCargoToml = (text: string): boolean => tomlSyntaxProblem(text) === null && tomlStringValues(text) !== null;

/** The lists of a text, null when it is not TOML and may have some. */
function readLists(text: string): MemberLists | null {
  const lists: MemberLists = { members: [], exclude: [] };
  if (!text.includes("workspace") && !text.includes("\\")) return lists;
  const tokens = tomlTokens(text);
  const strings = tokens && tomlStringValues(text, tokens);
  if (strings === null) return tokens !== null && !tokens.some((t) => (t.t === "str" || t.t === "bare") && t.v === "workspace") ? lists : null;
  for (const { table, key, value } of strings) if (table === "workspace" && (key === "members" || key === "exclude")) lists[key].push(value);
  return lists;
}

/** Of a longer list the rest is not read. (It was 1,000, and the private crate of the member after was sent: review of 2027-01-01, Z.) */
const MAX_MEMBERS_BY_LINES = 8_000;

/**
 * The members a Cargo.toml that is not TOML lists, as far as its lines show them: every piece of the value,
 * whatever quote or bracket is missing. (What it excludes is asked for by itself: a folder read too often withholds what its own file says.)
 */
export function cargoMembersByLines(content: string, list: "members" | "exclude" = "members"): string[] {
  if (lastByLines === null || lastByLines.content !== content) lastByLines = { content, ...readByLines(content) };
  return [...lastByLines[list]];
}

/** The last text read so, as for memberLists: both lists are asked for, by more than one reader. */
let lastByLines: ({ content: string } & MemberLists) | null = null;

function readByLines(content: string): MemberLists {
  const lists: MemberLists = { members: [], exclude: [] };
  for (const line of tomlLines(content)) {
    const key = /^\W*(?:workspace\W+)?(members|exclude)/.exec(line);
    if (!key) continue;
    const pieces = lists[key[1] as keyof MemberLists];
    // (Without the quote that closes the key itself, `"exclude" = [`.)
    const written = line.slice(key[0].length).replace(/^["']/, "");
    // In double quotes two backslashes are one: taken for two, `"\\crates\\m"` began as the text of a share does.
    const rest = written.includes("\\\\") ? written.replace(/"[^"]*"/g, (text) => text.replaceAll("\\\\", "\\")) : written;
    // And what stands between two quotes, whole: a folder's name may hold a mark the line is cut at (`"vendor/it's"`: 2027-01-02).
    const quoted = [...rest.matchAll(/"([^"]*)"|'([^']*)'/g)].map((m) => m[1] ?? m[2]).filter((text) => /[',=[\]"]/.test(text));
    for (const piece of [...quoted, ...rest.split(/["',=[\]]/)]) if (piece.trim() !== "" && pieces.length < MAX_MEMBERS_BY_LINES) pieces.push(piece.trim());
  }
  return lists;
}

/**
 * The patterns that lead cargo nowhere in the workspace, as they were meant: below the root without the separator they start with, and with
 * one `*` for a run of them that is no whole `**`. For the private sources alone: which crates are members, the patterns say as written.
 * (Not one that starts with two separators: that is the text of a share, and is refused by it.)
 */
export const strayedMembers = (patterns: readonly string[]): string[] =>
  patterns.flatMap((pattern) => {
    if (/^[\\/]{2}/.test(pattern)) return [];
    const written = process.platform === "win32" ? pattern : pattern.replaceAll("\\", "/");
    const meant = written
      .replace(/^[\\/]/, "")
      .split(SEPARATORS)
      .map((part) => (part === "**" ? part : part.replace(/\*{2,}/g, "*")))
      .join("/");
    return meant !== "" && meant !== pattern.replaceAll("\\", process.platform === "win32" ? "/" : "\\") ? [meant] : [];
  });

/** The parts of a path as Rust's `Path::components` gives them: no empty part, no `.`. */
const components = (p: string) => p.split(SEPARATORS).filter((part) => part !== "" && part !== ".");

/** Whether cargo leaves the member in `dir` out of the workspace in `root` (WorkspaceRootConfig::is_excluded). */
export function memberExcluder(root: string, lists: MemberLists): (dir: string) => boolean {
  if (lists.exclude.length === 0) return () => false;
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
 *
 * A root is read once in one pass (oneMemberPass) and in one tool call, whoever asks: the scanner, the private-source
 * rules, the planner. What the reading met on its way (a link that is not followed, a folder that is not listed) is kept
 * with it, and each caller's hooks are told, in the order it was met. `indirect` is given the members whose path does
 * not say where they are (reached through a link, or by a text with `..`) and that were not seen to be in the root:
 * asking the disk again where each of 2,000 of them is took 20 s (review E3 of 2026-12-27; in 6.7.2 too). `places` is
 * given the folder of each one that is reached through a link: its files are read there, once for every path to it.
 */
export function cargoMemberDirs(root: string, text: string, options: { within?: string; hooks?: MemberHooks; reading?: MemberReading; indirect?: Set<string>; places?: Map<string, string> } = {}): string[] {
  const at = path.resolve(root);
  const within = path.resolve(options.within ?? at);
  if (options.reading) return readMembers(at, within, text, options.reading, options.hooks ?? {});
  if (memberLists(text).members.length === 0) return [];
  const key = [at, leavesRoot(at, text) ? within : at, text].join("\0");
  let kept: MembersRead;
  if (pass) {
    kept = pass.get(key) ?? readForAll(at, within, text, stateOf(pass));
    pass.set(key, kept);
  } else kept = callMemo(`cargo-members\0${key}`, () => readForAll(at, within, text));
  tellMet(kept.met, options.hooks ?? {});
  if (options.places) for (const [dir, real] of kept.places) options.places.set(dir, real);
  if (options.indirect) for (const dir of kept.indirect) options.indirect.add(dir);
  if (kept.notRead !== null) throw new WorkspaceMembersNotRead(kept.notRead);
  return [...kept.dirs];
}

/** Whether `within` can matter to what a root's patterns name: only one that goes up, or starts elsewhere, can leave the root. */
function leavesRoot(root: string, text: string): boolean {
  return /[*?[]/.test(root) || memberLists(text).members.some((p) => /(?:^|[\\/])\.[^\\/]/.test(p) || path.parse(p).root !== "" || path.isAbsolute(p));
}

/** One root's members as every caller may ask for them: the folders, or why they are not known, and what was met on the way. */
interface MembersRead {
  dirs: string[];
  /** Those reached through a link, or by a text with `..`, that were not seen to be in the root. */
  indirect: Set<string>;
  /** Of those reached through a link: where each is. */
  places: Map<string, string>;
  notRead: string | null;
  met: Met[];
}

function readForAll(root: string, within: string, text: string, state: PassState | null = null): MembersRead {
  const read: MembersRead = { dirs: [], indirect: new Set(), places: new Map(), notRead: null, met: [] };
  try {
    const reading = state?.readings.get(within) ?? new MemberReading(MAX_READER_STEPS, within, true, state?.steps ?? null);
    state?.readings.set(within, reading);
    reading.nextRoot();
    const found = readMembers(root, within, text, reading, keepMet(read.met));
    const held = found.every((dir) => reading.isDirect(dir)) ? null : reading.holder(root);
    // A crate that several links lead to is given once, by the first of them (and by its own path, where a pattern names that).
    const reached = new Set<string>();
    read.dirs = held === null ? found : found.filter((dir) => {
      if (reading.isDirect(dir)) return true;
      const real = reading.placeOf(dir);
      if (real === null || !held(real)) read.indirect.add(dir);
      if (real === null || real === dir) return true;
      if (reached.has(real)) return false;
      reached.add(real);
      read.places.set(dir, real);
      return true;
    });
  } catch (error) {
    if (!(error instanceof WorkspaceMembersNotRead)) throw error;
    read.notRead = error.reason;
  }
  return read;
}

function readMembers(root: string, within: string, text: string, reading: MemberReading, hooks: MemberHooks): string[] {
  const lists = memberLists(text);
  if (lists.members.length === 0) return [];
  if (new Set(lists.members).size > MAX_MEMBER_PATTERNS) throw tooManyPatterns(); // Said before any is looked for.
  const excluded = memberExcluder(root, lists);
  const seen = new Set<string>([root]);
  const out: string[] = [];
  for (const pattern of lists.members) {
    for (const dir of reading.expand(root, pattern, hooks)) {
      if (seen.has(dir)) continue;
      seen.add(dir);
      reading.memberOfRoot();
      if (reading.inside(dir, within) && !excluded(dir) && reading.manifest(dir, hooks)) out.push(dir);
    }
  }
  return out;
}

/**
 * The readings of one synchronous pass over a project, by root and text. A pass is opened by who starts one (a walk of
 * the tree, the start of the live layer) and never outlives it: nothing here notices a member that appears later.
 */
export type MemberPass = Map<string, MembersRead>;
let pass: MemberPass | null = null;

/** What the readers of one pass share beside the members: the steps it may take, and what each has seen of the disk. */
interface PassState {
  steps: PassSteps;
  /** By the folder each may read (`within`). */
  readings: Map<string, MemberReading>;
  memo: Map<string, unknown>;
}
const states = new WeakMap<MemberPass, PassState>();
function stateOf(of: MemberPass): PassState {
  let state = states.get(of);
  if (!state) states.set(of, (state = { steps: new PassSteps(), readings: new Map(), memo: new Map() }));
  return state;
}

/** Takes `steps` from the open pass; throws WorkspaceMembersNotRead (PASS_SPENT) once it has none left. */
export function chargePass(steps: number): void {
  if (pass) stateOf(pass).steps.charge(steps);
}

/** What the open pass keeps under `key`, made on the first question; made each time when none is open. */
export function passMemo<T>(key: string, make: () => T): T {
  if (!pass) return make();
  const { memo } = stateOf(pass);
  if (!memo.has(key)) memo.set(key, make());
  return memo.get(key) as T;
}

/** Runs `run` in the open pass; else in the one kept for `reading`, which the calls of one reading outside a pass share. */
export function inPassOf<T>(reading: object, run: () => T): T {
  if (pass) return run();
  let kept = passesOf.get(reading);
  if (!kept) passesOf.set(reading, (kept = new Map()));
  return oneMemberPass(run, kept);
}
const passesOf = new WeakMap<object, MemberPass>();

/** Runs `run` (synchronous) with one reading of each workspace root: `shared`, else the pass that is open, else a new one. */
export function oneMemberPass<T>(run: () => T, shared?: MemberPass | null): T {
  const before = pass;
  pass = shared ?? before ?? new Map();
  try {
    return run();
  } finally {
    pass = before;
  }
}

/** The pass a walk of the tree was made in, kept with what the walk gave, for the start of the live layer on it. */
const passes = new WeakMap<object, MemberPass>();
export function keepMemberPass(walk: object): void {
  if (pass) passes.set(walk, pass);
}
/** That pass, once: a second start on the same walk reads again. */
export function takeMemberPass(walk: object | null): MemberPass | null {
  const kept = walk ? passes.get(walk) : undefined;
  if (walk) passes.delete(walk);
  return kept ?? null;
}

/** Tests and measurements only: the steps a pass has taken. */
export function _passStepsForTests(of: MemberPass): number {
  return stateOf(of).steps.taken;
}
