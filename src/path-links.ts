// SPDX-License-Identifier: Apache-2.0
/**
 * Links (symbolic links and junctions) on the way to a path, judged by their target TEXT before
 * any of them is followed.
 *
 * A repository can hold a link whose target is `\\host\share\x`. Following it (a stat, a realpath,
 * a directory listing, a read through it) makes Windows connect to that host over SMB and sign in
 * with the user's credentials: the start-up walk resolved such a link with realpathSync.native and
 * listed its target (audit 2026-12-22, S6). Here each component below a starting folder is
 * lstat'ed (which never follows the component itself), a link's target is read with readlink and
 * judged by pathReach (path-reach.ts), and only a local target is followed, hop by hop. Nothing is
 * opened through a refused link.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { pathReach, type PathReach } from "./path-reach.js";

/** A link on the way that is not followed: its target leaves this machine or names a device (`reach`), or it cannot be judged (`reach` null, `why` says which). */
export interface RefusedLink {
  /** The link's own path. */
  link: string;
  /** Its target as readlink gives it ("" when it could not be read). */
  target: string;
  reach: PathReach | null;
  /** Set when `reach` is null: the link could not be read, it is one link more than MAX_LINK_HOPS, its target may be taken from more folders than MAX_LINK_READINGS, or the way to it is longer than LINK_STEPS. */
  why?: "unreadable" | "too_many_links" | "too_many_readings" | "too_long_a_way" | "too_long_a_target";
}

/** Links followed on one path before the path is refused (Linux stops at 40, Windows at 63). */
export const MAX_LINK_HOPS = 40;

type ReachOptions = { platform?: NodeJS.Platform; env?: NodeJS.ProcessEnv };

/**
 * POSIX trees of the system's own files: a link into one is never a project file. Audit 2026-12-22 (POSIX probe, a
 * Linux container): `package-lock.json -> /proc/self/environ` put the start of the server's environment in two answers
 * (V8's JSON error quotes it), `-> /dev/zero` read until the process was killed at the 1 GB memory cap, and a FIFO in a
 * lockfile's place left every call unanswered.
 */
export const POSIX_SYSTEM_FILE_TREES = ["/proc", "/sys", "/dev"];

/** The system tree `p` (an absolute POSIX path) lies in, or null. */
function systemTree(p: string): string | null {
  return POSIX_SYSTEM_FILE_TREES.find((t) => p === t || p.startsWith(`${t}/`)) ?? null;
}

/**
 * `p` is `base` or below it, by the text of the two resolved paths: no letter case is folded.
 *
 * It was asked of path.relative, which lower-cases both on Windows, and JavaScript's lower case is not the file
 * system's: `v\k` and `v\\u212a` (KELVIN SIGN) are two entries on NTFS and one text folded. A link `v\k\x ->
 * ..\\u212a\sub` was taken for a path below `v\k`, the judge walked `v\k\sub`, and the link `v\\u212a` to a share
 * was followed unjudged (second review of the judge, 2026-12-28, G1: new with the walk that starts at the nearest
 * folder, and older for a caller's `below`; the class of N3, which plainFolders was cured of). A path that is below
 * a folder under another spelling of it is now walked from further up, or from the root: every part of it is looked
 * at by its own text, and nothing is taken for a name it is not.
 */
function textWithin(base: string, p: string): boolean {
  return p === base || p.startsWith(base.endsWith(path.sep) ? base : base + path.sep);
}

/**
 * Folders lately seen to be no link (lstat), by path, with when that stops holding: a path read in the same moment
 * through the same folders does not lstat them again (a scan reads thousands of files in a few hundred folders).
 * Only a folder becoming a link within PLAIN_FOLDER_MS of being seen as none is missed, which takes a process of this
 * machine, not a repository's content.
 *
 * Keyed by the path exactly as it is written. The key was lower-cased on Windows and macOS, and JavaScript's lower case
 * is not the file system's: `vendor/k` and `vendor/\u212a` (KELVIN SIGN) are two names on NTFS and one key here, so a
 * plain folder vouched, for two seconds, for a LINK beside it whose name folds to the same text, and the link to a share
 * was followed by this server itself (review of 2026-12-27, N3; netstat: SYN_SENT to :445 from PID 4, no cargo started;
 * in 6.7.2 too). Two spellings of one folder now cost one lstat each, and nothing vouches for a name it did not see.
 */
const plainFolders = new Map<string, number>();
const PLAIN_FOLDER_MS = 2_000;
const MAX_PLAIN_FOLDERS = 20_000;
const folderKey = (p: string): string => p;

/**
 * Folders the whole way to which, from the root, was lately seen to hold no link, with when that stops holding: the
 * earliest of the times its parts stop holding in plainFolders, so nothing is believed longer here than there. A walk
 * that comes to parts leading through such folders takes them in one step (knownAhead). Counted in a Linux container:
 * 200 links to one folder 300 deep walked those 300 parts each of the four or so times each link is judged, 273,557
 * parts for one reading of the project, and a ping waited 5.3 s (review F1 of 2026-12-27, F4, after the first fix).
 */
const plainWays = new Map<string, number>();
/** Until when a root is known to be reached by no link. */
const ALWAYS = Number.POSITIVE_INFINITY;

/**
 * Links lately read: where each leads, what reading it cost, and until when that holds, which is the earliest moment
 * anything the reading went by stops holding (the link and every link past it were read at that reading; every folder on
 * their ways is believed as long as plainFolders believes it). So nothing is believed longer here than a plain folder
 * is, and what is believed is the same kind of thing: what a name leads to.
 *
 * What is kept of a link is not where it ends but its STOPS: for each way its target was walked, the last place the
 * whole way to which was known to hold no link, and the parts walked on from there. Those parts are walked again at
 * every use. So a link that leads to a folder costs nothing more (it stops at the folder), and one that leads to a file,
 * or to a name that is not there, has that last name looked at every time: a lockfile that became a link, and a file
 * put where a link pointed at nothing, are seen at once. What is believed for the two seconds is the link's own text.
 *
 * Each link was judged about four times in one reading of a project (the walk's own look, the look before the real
 * path is asked for, and two for a virtual environment), with every link past it read again each time: 200 links to
 * one chain of 36 links held a ping on Windows for 5.9 s, and through junctions for 9.7 s (second review of the
 * judge, 2026-12-28, G2; 0.5 s in 6.7.2, which judges none). Kept, the chain is read once in two seconds. Until the
 * third review (H2) only a link that led to folders alone was kept: 200 projects whose lockfile is a link to one chain
 * of 36 links that ends in a file held a ping for 6.2 s, and 600 for 12.7 s (6.7.2: 1.6 and 3.0 s).
 */
interface Stop {
  /** A folder the whole way to which is known to hold no link (`until` says how long). */
  from: Place;
  /** The parts the way went on by from there: none when it ends in that folder. */
  rest: readonly string[];
}
interface KeptLink {
  stops: readonly Stop[];
  /** The target as it was read, for the words of a refusal. */
  target: string;
  /** The spellings the link gives every place it leads to (placesOfLink). */
  written: readonly string[];
  /** One of its targets was taken more than one way. */
  several: boolean;
  /** The links and parts its reading cost, without those walked past its stops, which every use walks again. */
  hops: number;
  steps: number;
  /** The most parts its reading had waiting at one time, beyond those that waited around it (LINK_STEPS.waiting). */
  waited: number;
  until: number;
}
/** A link a way went through, for a way that ends past it: the link's stops, the part after it, and the counts then. */
interface Through {
  stops: readonly Stop[];
  next: number;
  hops: number;
  steps: number;
}
const dirLinks = new Map<string, KeptLink>();
/**
 * The parts the stops of all kept links may hold together: past it every kept link is forgotten (the count is of what
 * was kept since then, so a link kept again counts again). A link to a file holds one part, the file's name, and none
 * holds more than a way may have waiting (LINK_STEPS.waiting) for each reading of its target. Before that bound, 36
 * dead links whose targets were each 2,000 parts long made every link to their chain hold 72,000, and 1,000 such
 * links took the judge to 726 MB (fourth review of the judge, 2026-12-28, I2). A field, so that a test can lower it.
 */
export const KEPT_PARTS = { most: 262_144 };
let keptParts = 0;
const forgetLinks = (): void => {
  dirLinks.clear();
  keptParts = 0;
};
/** Tests only: the parts the stops of all kept links hold. */
export function _keptPartsForTests(): number {
  return keptParts;
}
/** The key of a link by its own path, for a walk that came to it with no other spelling of its folder; null when its judging is not kept. */
function linkKey(next: string, callers: boolean, names: readonly string[], walk: LinkWalk): string | null {
  if (names.length > 0 || walk.options.env !== undefined) return null;
  return `${callers ? "c" : "r"}${walk.options.systemFiles ? "s" : "-"}${walk.keepsNames ? "w" : "p"}${walk.options.platform ?? ""}\0${next}`;
}

/** Tests only: forget every folder seen as no link, and every link that was read. */
export function _forgetPlainFoldersForTests(): void {
  plainFolders.clear();
  plainWays.clear();
  forgetLinks();
}

/**
 * How far the parts from `from` lead through folders lately known to be reached by no link (plainWays): the folder,
 * the index of the part after it and until when that holds, or null when fewer than two parts are known so. `.` and
 * `..` end the run: they are walked (`..` is the folder above the place reached, which the text does not say). The
 * three longest runs are asked: to the last part, which is a file or a link more often than a folder, and to the two
 * folders above it (a walk down a tree has seen the folder above what it asks about, or the one above that).
 *
 * Nothing is put together before the first part is seen to be a known way, and no run is longer than AHEAD_MOST
 * parts: a run of 72,000 names (the parts that 36 long link targets left to be walked), whose first was not there,
 * was joined as text three times at every look, with no step charged (fourth review of the judge, 2026-12-28, I2).
 */
const AHEAD_MOST = 512;
/** Tests only: the parts knownAhead has put together so far (what a look costs is counted, never timed). */
let aheadJoined = 0;
export function _linkAheadForTests(): number {
  return aheadJoined;
}
function knownAhead(at: string, parts: readonly string[], from: number, now: number): { at: string; next: number; until: number } | null {
  if (from >= parts.length || parts[from] === "." || parts[from] === ".." || !((plainWays.get(path.join(at, parts[from]!)) ?? 0) > now)) return null;
  let end = from;
  const most = Math.min(parts.length, from + AHEAD_MOST);
  while (end < most && parts[end] !== "." && parts[end] !== "..") end++;
  for (let cut = end; cut >= from + 2 && cut >= end - 2; cut--) {
    aheadJoined += cut - from;
    const to = path.join(at, ...parts.slice(from, cut));
    const until = plainWays.get(to) ?? 0;
    if (until > now) return { at: to, next: cut, until };
  }
  return null;
}

/**
 * The parts of a path's text. On Windows `\` and `/` both separate them; elsewhere `\` is a character of a name, and
 * `a\b` is one file. They were split at both on every system, so on POSIX a link by such a name was looked for as
 * `a/b`, not found there, and so not judged: `m\n -> /proc/self` was followed and a file read through it, and a target
 * written `x\y` was judged where nothing is (the lead's own reading of the judge, 2026-12-28, out/pl/backslash-name.mjs
 * in a Linux container: 7 of 7 rows not refused; in 6.7.2 too, which judges no link). The platform is a parameter so
 * that the rule has a test on every system; a caller gives none (the parts are those of the system's own paths).
 */
export function pathParts(text: string, platform: NodeJS.Platform = process.platform): string[] {
  return text.split(platform === "win32" ? /[\\/]+/ : /\/+/).filter(Boolean);
}

/** The components of an absolute path after its root: `C:\a\b` is `C:\` and [a, b]. */
function split(abs: string): { root: string; parts: string[] } {
  const root = path.parse(abs).root;
  return { root, parts: pathParts(abs.slice(root.length)) };
}

/**
 * A link's target as it is resolved: on Windows readlink gives a link to `\\?\Volume{GUID}\x` back as
 * `\??\Volume{GUID}\x`, and resolved as written that is a folder named `??` on the current drive (review B, O1).
 * It is put back into the `\\?\` form it names. Elsewhere the text is the target. The platform is a parameter so
 * that the rule has a test on every system: the mutation job runs on Linux, where this line could not be killed
 * (NC04 survived there on 2026-12-27).
 */
export function linkTargetForm(target: string, platform: NodeJS.Platform = process.platform): string {
  return platform === "win32" ? target.replace(/^[\\/]\?\?(?=[\\/])/, "\\\\?") : target;
}

/**
 * The first link on the way to `p` that is not followed, or null when every link on the way has a
 * local target (or there is none). Components at or above `below` are not looked at: they are the
 * folders the caller already stands in (a project's root, the user's own folders above it), unless a
 * link below takes a relative target from them (see Place: then where `below` really is is found, its
 * own links judged like any other). Each component below is lstat'ed; a link's target is read (readlink)
 * and judged by pathReach, and only a local one is followed to judge what lies past it, in every folder
 * the system may take it from. A component that is not there ends the walk (nothing is followed through
 * it). Opens nothing through a link, refused or not: lstat and readlink only.
 */
export function refusedLinkOnPath(p: string, options: LinkOptions = {}): RefusedLink | null {
  const ends = linkPlaces(p, options);
  return isRefusedLink(ends) ? ends : null;
}

type LinkOptions = ReachOptions & { below?: string; systemFiles?: boolean };

/**
 * A folder a walk is in.
 *
 * A link's relative target is taken from a folder, and which folder is not always the one the link lies in:
 * - with `below`, the walk starts in the caller's own text for a folder, and that text may lead through a symbolic
 *   link: `r/s -> q/m`, `q/m/lock -> ../x`. The system takes `../x` from `q/m`, where the link really is (`q/x`); judged
 *   from the text it was `r/x`, and a file link past a linked folder was followed to a place nothing had judged
 *   (projectFileStat asks exactly this; the lead's own check of 2026-12-27, out/pl/symlink-parent.mjs: "may be
 *   followed" for a link that led to a share, and on POSIX the same way reaches /proc);
 * - Windows, past a JUNCTION, takes a relative target from the path as it was written through the junction, not from
 *   where the junction leads: `r\l` a junction to `m`, `m\x -> ..\y` opens `r\y` (fixer C4, 2026-12-27; measured again
 *   by the lead, with `realpathSync.native` saying the same). Past a symbolic link it takes it from where the link leads.
 *   A junction cannot be told from a symbolic link with an absolute target here, so both are taken as either.
 * So a place has every spelling the target may be taken from, and every reading is judged before the link is followed.
 *
 * And how a target is walked differs by system (review F1 of 2026-12-27, the link judge's own review):
 * - POSIX walks it part by part from the folder the link is in, and `..` is the folder above the place REACHED:
 *   `lock -> l/../evil` with `l -> q/m` opens `q/evil`. Taken out of the text (`l/..` is nothing, so `evil` beside the
 *   link) the judge looked at a place the system does not open, and `q/evil -> /proc/self/environ` was read into an
 *   answer (in 6.7.2 too, which judges no link). Windows does take `l\..` out of the text, so there the text is right.
 * - What a link's target costs to judge is the way from the place the link is in, not from the drive's root: 50 links
 *   to one chain of 36 links in a folder 300 deep walked that depth again for every hop, and held a ping for 14 s.
 */
interface Place {
  /** A path the system resolves to the folder, with no link on it, or the caller's own text for it (`callers`). */
  at: string;
  /** Other spellings of the folder: the paths it was written by through links that may be junctions (Windows). */
  names: readonly string[];
  /** `at` is the caller's own text (`below`): where it really is is found, its links judged, when a relative target needs it. */
  callers: boolean;
  /** Until when the whole way from the root to `at` is known to hold no link (plainWays); absent when it is not known. */
  until?: number;
}

/** One call's walk: the links read so far over all its readings, and what does not change. */
interface LinkWalk {
  hops: number;
  /** The parts walked so far, over all readings (LINK_STEPS). */
  steps: number;
  /** The earliest moment anything this walk went by stops holding (a folder believed plain, a link read): what a kept link's judging is good until. */
  least: number;
  /**
   * While a link is read: the stops of the ways its target is walked (null for a way with no known place to stop at,
   * which leaves the link unkept). Null when no link is being read, and while what a kept link leads to is looked at again.
   */
  stops: Array<Stop | null> | null;
  /** The links read and parts walked past those stops: a kept link does not charge them, they are walked again. */
  spared: { hops: number; steps: number };
  /** A link's target was taken more than one way in this judging: one place found is then not the one place possible. */
  several: boolean;
  /** The parts that the ways around the link being read still hold, to be walked once it is read (LINK_STEPS.waiting). */
  owed: number;
  /** The most parts that waited at one time while the link being read was read: its target's, with `owed`. */
  peak: number;
  /** The links being read, the outermost first, each by what its reading goes by (placesOfLink): one met again so while it is read leads back to itself. */
  open: string[];
  /** A ring was met and the link it began in is still being read: no way that ends now is a place to stop at, so no link read inside that one is kept. */
  looped: boolean;
  /** The outermost link of `open` that a ring met so far leads back to: the ring is whole inside it. */
  loopAt: number;
  /** The link a ring began in has just been read: said once, to the place that reads it (placesPast). */
  closed: boolean;
  readonly now: number;
  readonly options: LinkOptions;
  /** Whether a folder keeps the paths it was written by (Windows; the platform is a parameter so that the rule has a test on every system). */
  readonly keepsNames: boolean;
}

/** The readings of one link's target, and the places a path may be in at once, past which it is not followed. */
export const MAX_LINK_READINGS = 8;
/**
 * The folders and links one judging walks over all its readings, past which the path is not followed. A path of a
 * project is some tens of parts and a link or two; 40 links whose targets are each written from the root of a deep
 * tree are tens of thousands, for every one of the many times a path is judged (review F1 of 2026-12-27, F4). A field,
 * so that a test can lower it.
 *
 * `waiting`: the parts that may wait to be walked at one time behind a link: its target's own, and those the ways
 * around it still hold (the rest of each target it was reached through, and of the path that is judged). They are
 * text, of which a link can hold 4,095 bytes and a chain of links 40 times that, and they are split, copied and
 * joined whether or not anything is there to walk: 36 links `j1 -> j2/a/a/...` of 2,000 parts each, the last one
 * leading to nothing, held a ping for 9 to 23 s with 200 links to the chain (fourth review of the judge, 2026-12-28,
 * I2; 0.04 s in 6.7.2, which judges no link). A link past the bound is not followed, kept or not (a kept link keeps
 * what its reading needed: KeptLink.waited). The path of a project file is some tens of parts.
 */
export const LINK_STEPS = { most: 20_000, waiting: 1_024 };
/** Tests only: the parts every judging has walked so far (what a judging costs is counted, never timed). */
let stepsWalked = 0;
export function _linkStepsForTests(): number {
  return stepsWalked;
}
/** Tests only: the links every judging has read so far (readlink). */
let linksRead = 0;
export function _linkReadsForTests(): number {
  return linksRead;
}

const NO_NAMES: readonly string[] = [];
/** `until` as a field of a Place, when it is known. */
const known = (until: number | undefined): { until?: number } => (until ? { until } : {});
const NOWHERE: readonly Place[] = [];
const isRefusedLink = (got: readonly Place[] | RefusedLink): got is RefusedLink => !Array.isArray(got);
const pushNew = (list: string[], item: string): void => {
  if (!list.includes(item)) list.push(item);
};

/** `place` added to `list`: one entry for each folder, with every spelling it was given. */
function addPlace(list: Place[], place: Place): void {
  const at = list.findIndex((p) => p.at === place.at && p.callers === place.callers);
  const names = at < 0 ? [] : [...list[at]!.names];
  for (const name of place.names) if (name !== place.at) pushNew(names, name);
  const until = Math.max(place.until ?? 0, at < 0 ? 0 : (list[at]!.until ?? 0));
  const merged = { at: place.at, names, callers: place.callers, ...(until > 0 ? { until } : {}) };
  if (at < 0) list.push(merged);
  else list[at] = merged;
}

/** Every place `p` may be once each link on every way to it has been judged (none when nothing is there), or the first link that is not followed. */
function linkPlaces(p: string, options: LinkOptions, seen?: { several: boolean }): readonly Place[] | RefusedLink {
  const abs = path.resolve(p);
  const walk: LinkWalk = { hops: 0, steps: 0, least: ALWAYS, now: Date.now(), options, keepsNames: (options.platform ?? process.platform) === "win32", stops: null, spared: { hops: 0, steps: 0 }, several: false, owed: 0, peak: 0, open: [], looped: false, loopAt: Number.POSITIVE_INFINITY, closed: false };
  const places = (() => {
    if (options.below !== undefined && textWithin(path.resolve(options.below), abs)) {
      const below = path.resolve(options.below);
      return placesPast({ at: below, names: NO_NAMES, callers: true }, pathParts(abs.slice(below.length)), 0, walk);
    }
    const whole = split(abs);
    return placesPast({ at: whole.root, names: NO_NAMES, callers: false, until: ALWAYS }, whole.parts, 0, walk);
  })();
  if (seen) seen.several = walk.several;
  return places;
}

/** Tests only: where `p` may be, by this module's reading of its links (to hold against where the system says it is). */
export function _linkPlacesForTests(p: string, options: LinkOptions = {}): string[] | RefusedLink {
  const ends = linkPlaces(p, options);
  return isRefusedLink(ends) ? ends : ends.map((place) => place.at);
}

/** The places `parts[from..]` lead to from `start`, each link on the way judged before it is followed. */
function placesPast(start: Place, parts: readonly string[], from: number, walk: LinkWalk): readonly Place[] | RefusedLink {
  let { at, names, callers } = start;
  // Until when the whole way to `at` is known to hold no link (0: not known, as for a caller's own text).
  let until = callers ? 0 : (start.until ?? 0);
  // Whether the parts ahead are yet to be asked of plainWays: at the start, and again from each new place (past a link, above by `..`).
  let ask = true;
  // The last place on this way the whole way to which is known, the part after it, and what had been read and walked by then.
  let knownAt: Place | null = null;
  let knownNext = from;
  let knownHops = walk.hops;
  let knownSteps = walk.steps;
  // The last link this way went through that led to no place known so (to a file, or to nothing), when that link has
  // stops of its own: those, the part after the link, and what had been read and walked once its kept part was
  // counted. A way that ends past such a link stops where the link stops, so a chain of links to a file is used in one
  // step however long it is: each of 2,802 judgings of a lockfile link walked the 36 kept links of its chain again.
  let via: Through | null = null;
  // Past a link whose target was taken more than one way nothing is a place to stop at. One of its readings may have
  // led to nothing and been dropped, and that is the reading the system takes once the name is there: a stop past the
  // link would never look for it again. (Fourth review of the judge, 2026-12-28, I3: `p\l` a junction to `m`,
  // `m\x -> ..\y`, `p\z -> l\x`. `p\z` was judged and kept with its stop at `y`; a link to a share put at
  // `p\y`, where Windows takes `x` from, was followed for up to two seconds.)
  let blind = false;
  const know = (next: number): void => {
    if (blind || !(until > walk.now)) return;
    knownAt = { at, names, callers, until };
    knownNext = next;
    knownHops = walk.hops;
    knownSteps = walk.steps;
    via = null;
  };
  know(from);
  /** This way ends here: what a link that is being read keeps of it. */
  const stop = (): void => {
    if (walk.stops === null) return;
    // (A judging that met a ring: a link kept from it would lead back into the ring at each use, and never out.)
    if (walk.looped) {
      walk.stops.push(null);
      return;
    }
    if (via !== null) {
      for (const s of via.stops) walk.stops.push({ from: s.from, rest: [...s.rest, ...parts.slice(via.next)] });
      walk.spared.hops += walk.hops - via.hops;
      walk.spared.steps += walk.steps - via.steps;
      return;
    }
    walk.stops.push(knownAt === null ? null : { from: knownAt, rest: parts.slice(knownNext) });
    if (knownAt === null) return;
    walk.spared.hops += walk.hops - knownHops;
    walk.spared.steps += walk.steps - knownSteps;
  };
  for (let i = from; i < parts.length; i++) {
    const part = parts[i]!;
    stepsWalked++;
    if (++walk.steps > LINK_STEPS.most) return { link: path.join(at, part), target: "", reach: null, why: "too_long_a_way" };
    // In a link's target that is walked as it is written (targetWalks): the place itself, and the folder above the place reached.
    if (part === ".") continue;
    if (part === "..") {
      at = path.dirname(at);
      if (names.length > 0) names = names.map((name) => path.dirname(name));
      ask = true;
      know(i + 1);
      continue;
    }
    if (ask) {
      ask = false;
      // Folders lately known to be reached by no link are taken in one step: walked one by one they are found the same.
      const ahead = knownAhead(at, parts, i, walk.now);
      if (ahead) {
        if (names.length > 0) names = names.map((name) => path.join(name, ...parts.slice(i, ahead.next)));
        ({ at, until } = ahead);
        walk.least = Math.min(walk.least, until);
        i = ahead.next - 1;
        know(ahead.next);
        continue;
      }
    }
    const next = path.join(at, part);
    // A folder that was lately seen to be no link (only folders are remembered: a file is always looked at).
    let plainUntil = plainFolders.get(folderKey(next)) ?? 0;
    if (!(plainUntil > walk.now)) {
      plainUntil = 0;
      // A link lately read (dirLinks): its stops, with what its reading cost.
      const key = linkKey(next, callers, names, walk);
      const kept = key === null ? undefined : dirLinks.get(key);
      let ends: readonly Place[] | RefusedLink | undefined;
      // This link's own stops, when a way that ends past it may stop there: not when the link gives the places it leads
      // to a spelling (a junction), which only its own use puts back on them.
      let through: Through | null = null;
      // Whether a target of this link was taken more than one way, by this reading or when it was kept.
      let taken = false;
      // The parts of this way after the link wait while what the link leads to is walked.
      const waiting = parts.length - i - 1;
      if (kept !== undefined && kept.until > walk.now) {
        walk.hops += kept.hops;
        walk.steps += kept.steps;
        walk.least = Math.min(walk.least, kept.until);
        if (walk.hops > MAX_LINK_HOPS) return { link: next, target: "", reach: null, why: "too_many_links" };
        if (walk.steps > LINK_STEPS.most) return { link: next, target: "", reach: null, why: "too_long_a_way" };
        // What its reading had waiting, with what waits around it here: the answer a reading would give now.
        const need = walk.owed + waiting + kept.waited;
        if (need > LINK_STEPS.waiting) return { link: next, target: kept.target, reach: null, why: "too_long_a_target" };
        walk.peak = Math.max(walk.peak, need);
        if (kept.several) walk.several = true;
        taken = kept.several;
        if (kept.written.length === 0) through = { stops: kept.stops, next: i + 1, hops: walk.hops, steps: walk.steps };
        walk.owed += waiting;
        ends = placesOfKept(kept, next, walk);
        walk.owed -= waiting;
      } else {
        let stat: fs.Stats | undefined;
        try {
          stat = fs.lstatSync(next, { throwIfNoEntry: false });
        } catch {
          stop();
          return NOWHERE; // Not readable: nothing is followed through it here, and the caller's own call fails the same way.
        }
        if (!stat) {
          stop();
          return NOWHERE;
        }
        if (stat.isSymbolicLink()) {
          const before = { hops: walk.hops, steps: walk.steps, least: walk.least, stops: walk.stops, spared: walk.spared, several: walk.several, peak: walk.peak };
          walk.stops = [];
          walk.spared = { hops: 0, steps: 0 };
          walk.several = false;
          walk.peak = 0;
          walk.least = walk.now + PLAIN_FOLDER_MS;
          const told: { target: string; written: readonly string[] } = { target: "", written: NO_NAMES };
          walk.owed += waiting;
          ends = placesOfLink({ at, names, callers, ...(until > walk.now ? { until } : {}) }, part, next, walk, told);
          walk.owed -= waiting;
          const [good, stops, spared, several, peak] = [walk.least, walk.stops, walk.spared, walk.several, walk.peak];
          taken = several;
          // Beyond what waited around it: what a use of the kept link adds to what waits there.
          const waited = Math.max(0, peak - walk.owed - waiting);
          walk.least = Math.min(before.least, good);
          walk.stops = before.stops;
          walk.spared = before.spared;
          walk.several = before.several || several;
          walk.peak = Math.max(before.peak, peak);
          // Kept when it was followed and every way of its target stopped at a place that is known (a way with none:
          // a folder behind a caller's own text). What it is good until: the earliest of what its reading went by and
          // of what is known of its stops.
          // A link that leads nowhere through a ring is kept as that, with no stop: the ring is link texts alone, which
          // are believed for the two seconds, and nothing of it is there to look at again. Two kinds: the link a ring
          // began in, once its reading is over (the ring is whole inside it: what it leads to does not depend on the
          // links around it), and a link whose one way ended at such a link (stop() gave it nothing). Not a link whose
          // target was taken more than one way: a reading of it that leads nowhere by a name that is not there is
          // looked for again. Round 6 kept nothing of a judging that met a ring: 200 links to a chain of 36 links
          // that ends in a ring read all 37 for every one of the times each is judged, and a ping waited 27 s on
          // Windows and 7.9 s on Linux with 600 lockfiles (fifth review of the judge, 2026-12-28, J2; 6.7.2: 0.9 and 2.5 s).
          const ringed = walk.closed;
          walk.closed = false;
          const dead = !isRefusedLink(ends) && ends.length === 0 && !several && !walk.looped && (ringed || stops.length === 0);
          const stopped = dead ? [] : stops.filter((s): s is Stop => s !== null);
          const whole = dead || (!isRefusedLink(ends) && stopped.length > 0 && stopped.length === stops.length);
          if (whole && told.written.length === 0) through = { stops: stopped, next: i + 1, hops: walk.hops - spared.hops, steps: walk.steps - spared.steps };
          if (key !== null && whole) {
            const keptUntil = Math.min(good, ...stopped.map((s) => s.from.until ?? 0));
            if (keptUntil > walk.now) {
              const held = stopped.reduce((n, s) => n + s.rest.length, 0);
              if (dirLinks.size >= MAX_PLAIN_FOLDERS || keptParts + held > KEPT_PARTS.most) forgetLinks();
              keptParts += held;
              dirLinks.set(key, { stops: stopped, target: told.target, written: told.written, several, hops: walk.hops - before.hops - spared.hops, steps: walk.steps - before.steps - spared.steps, waited, until: keptUntil });
            }
          }
        } else if (stat.isDirectory()) {
          if (plainFolders.size >= MAX_PLAIN_FOLDERS) plainFolders.clear();
          plainUntil = walk.now + PLAIN_FOLDER_MS;
          plainFolders.set(folderKey(next), plainUntil);
        }
      }
      if (ends !== undefined) {
        if (isRefusedLink(ends)) return ends;
        if (through !== null && !blind) via = through;
        if (taken) blind = true;
        if (ends.length === 0) {
          stop();
          return NOWHERE;
        }
        if (ends.length === 1) {
          ({ at, names } = ends[0]!);
          callers = false;
          until = ends[0]!.until ?? 0;
          ask = true;
          know(i + 1);
          continue;
        }
        // It may lead to more than one place: what is left of the path is judged from each of them. Of this way a
        // link that is being read keeps one stop, before this link, and what is walked from here on is walked again.
        walk.several = true;
        const collecting = walk.stops;
        walk.stops = null;
        const out: Place[] = [];
        try {
          for (const end of ends) {
            const past = placesPast(end, parts, i + 1, walk);
            if (isRefusedLink(past)) return past;
            for (const place of past) addPlace(out, place);
          }
        } finally {
          walk.stops = collecting;
        }
        if (out.length > MAX_LINK_READINGS) return { link: next, target: "", reach: null, why: "too_many_readings" };
        stop();
        return out;
      }
    }
    at = next;
    if (names.length > 0) names = names.map((name) => path.join(name, part));
    if (plainUntil > 0) walk.least = Math.min(walk.least, plainUntil);
    // The way to it holds no link for as long as that is known of every part of it.
    until = Math.min(until, plainUntil);
    if (until > walk.now) {
      if (plainWays.size >= MAX_PLAIN_FOLDERS) plainWays.clear();
      plainWays.set(at, until);
      know(i + 1);
    }
  }
  stop();
  return [{ at, names, callers, ...(until > walk.now ? { until } : {}) }];
}

/**
 * The places a kept link leads to now: from each of its stops the parts its reading walked on by are walked again
 * (a file is looked at, a name that was not there is looked for, a link among them is read and judged), and what
 * placesOfLink asks of every place a link leads to is asked again.
 */
function placesOfKept(kept: KeptLink, next: string, walk: LinkWalk): readonly Place[] | RefusedLink {
  const ends: Place[] = [];
  // What is walked again here is no stop of a link that is being read around this one: that way stops where it does.
  const collecting = walk.stops;
  walk.stops = null;
  try {
    for (const stop of kept.stops) {
      const past = stop.rest.length === 0 ? [stop.from] : placesPast(stop.from, stop.rest, 0, walk);
      if (isRefusedLink(past)) return past;
      for (const end of past) {
        const reached = walk.options.systemFiles && process.platform !== "win32" ? systemTree(end.at) : null;
        if (reached) return { link: next, target: kept.target, reach: { kind: "device", name: reached } };
        addPlace(ends, kept.written.length > 0 ? { at: end.at, names: [...end.names, ...kept.written], callers: false, ...known(end.until) } : end);
      }
    }
  } finally {
    walk.stops = collecting;
  }
  return ends.length > MAX_LINK_READINGS ? { link: next, target: kept.target, reach: null, why: "too_many_readings" } : ends;
}

/**
 * The places the link `next` (the entry `part` of the folder `place`) may lead to: its target judged, then every reading of it.
 *
 * A link met again while it is being read leads back to itself: a ring (`x -> x`, `a -> b -> a`, `x -> x/y`). The
 * system follows such a link until it gives up, and opens nothing: nothing is there. It was read 40 times and then not
 * followed, and the walk of a project stops at a link that is not followed (project-tree.ts), so a project that held a
 * ring in a folder the walk reads was not read at all, every package NOT CHECKED, where 6.7.2 reads it (the lead's own
 * probe, 2026-12-28, out/pl/loop-probe.mjs; new in 6.7.3). A chain that is no ring is still not followed past 40 links.
 *
 * "Again" is by what its reading goes by beside the files: its path, and the spellings of its folder, from each
 * of which a relative target is taken where folders keep the paths they were written by.
 * Round 6 went by the path alone. With `a\b\l` and `a\k` junctions to `m` and `m\x -> ..\..\k\x`, Windows asked for
 * `a\b\l\x` goes to `a\k\x`, the same link by another spelling, and from there to `k\x`: no ring. The judge said
 * "nowhere", and a link to a share at `k\x` was followed unjudged (fifth review of the judge, 2026-12-28, J1; new in
 * round 6, never published). A ring whose spellings grow at each turn is not seen as one, and ends at the 40 links.
 */
function placesOfLink(place: Place, part: string, next: string, walk: LinkWalk, told: { target: string; written: readonly string[] }): readonly Place[] | RefusedLink {
  const id = [next, ...place.names].join("\0");
  const met = walk.open.indexOf(id);
  if (met >= 0) {
    walk.looped = true;
    walk.loopAt = Math.min(walk.loopAt, met);
    return NOWHERE;
  }
  walk.open.push(id);
  try {
    return linkRead(place, part, next, walk, told);
  } finally {
    walk.open.pop();
    // The ring is whole inside the link it began in. Once that link has been read, what is read after it is no part
    // of the ring, and the link itself leads nowhere whatever is around it (placesPast keeps it as that).
    if (walk.looped && walk.loopAt >= walk.open.length) {
      walk.looped = false;
      walk.loopAt = Number.POSITIVE_INFINITY;
      walk.closed = true;
    }
  }
}

/** placesOfLink, for a link that is not being read already. */
function linkRead(place: Place, part: string, next: string, walk: LinkWalk, told: { target: string; written: readonly string[] }): readonly Place[] | RefusedLink {
  if (++walk.hops > MAX_LINK_HOPS) return { link: next, target: "", reach: null, why: "too_many_links" };
  let target: string;
  linksRead++;
  try {
    target = fs.readlinkSync(next);
  } catch {
    return { link: next, target: "", reach: null, why: "unreadable" };
  }
  const reach = pathReach(target, walk.options);
  if (reach.kind !== "local") return { link: next, target, reach };
  // Where the link's folder really is: the place itself, or for a caller's own text what its links lead to (judged).
  let real: readonly Place[] = [place];
  if (place.callers) {
    const whole = split(place.at);
    // (No way of the target: where it ends is no stop of this link.)
    const collecting = walk.stops;
    walk.stops = null;
    const found = placesPast({ at: whole.root, names: NO_NAMES, callers: false, until: ALWAYS }, whole.parts, 0, walk);
    walk.stops = collecting;
    if (isRefusedLink(found)) return found;
    if (found.length > 0) real = found;
  }
  // readlink gives a link to `\\?\Volume{GUID}\x` back as `\??\Volume{GUID}\x` (review B, O1): resolved as the `\\?\`
  // form it names, so what lies past it is judged on that volume, not under a folder named `??`.
  const form = linkTargetForm(target);
  const walks = targetWalks(place, real, form, walk.keepsNames);
  if (walks.length > MAX_LINK_READINGS) return { link: next, target, reach: null, why: "too_many_readings" };
  // The parts this target puts on the way, with those the ways around the link still hold (LINK_STEPS.waiting).
  let need = walk.owed;
  for (const one of walks) need = Math.max(need, walk.owed + one.parts.length);
  if (need > LINK_STEPS.waiting) return { link: next, target, reach: null, why: "too_long_a_target" };
  walk.peak = Math.max(walk.peak, need);
  if (walks.length > 1) walk.several = true;
  // The link's own spellings: past it, a relative target may be taken from any of them (see Place), a caller's folder
  // by the places it really is in too (the name the system holds once it has followed the links of that folder).
  // Only a link with an absolute target: a junction has no other, and a link with a relative one is a symbolic link,
  // past which the system holds the name the link leads to.
  const written: string[] = [];
  if (walk.keepsNames && path.isAbsolute(form)) {
    pushNew(written, next);
    for (const name of place.names) pushNew(written, path.join(name, part));
    if (place.callers) {
      for (const found of real) {
        pushNew(written, path.join(found.at, part));
        for (const name of found.names) pushNew(written, path.join(name, part));
      }
    }
  }
  told.target = target;
  told.written = written;
  const ends: Place[] = [];
  for (const { start, parts, reading } of walks) {
    // `systemFiles` (a reader of a project file): on POSIX a link into /proc, /sys or /dev is not followed either.
    const tree = walk.options.systemFiles && process.platform !== "win32" ? systemTree(reading) : null;
    if (tree) return { link: next, target, reach: { kind: "device", name: tree } };
    const past = placesPast(start, parts, 0, walk);
    if (isRefusedLink(past)) return past;
    for (const end of past) {
      // (Where a target walked as written ends is the place that is opened: the same rule for it.)
      const reached = walk.options.systemFiles && process.platform !== "win32" ? systemTree(end.at) : null;
      if (reached) return { link: next, target, reach: { kind: "device", name: reached } };
      addPlace(ends, written.length > 0 ? { at: end.at, names: [...end.names, ...written], callers: false, ...known(end.until) } : end);
    }
  }
  return ends.length > MAX_LINK_READINGS ? { link: next, target, reach: null, why: "too_many_readings" } : ends;
}

/** One way a link's target is walked: from `start` over `parts`; `reading` is the target as text, from that folder. */
interface TargetWalk {
  start: Place;
  parts: string[];
  reading: string;
}

/**
 * The ways the target `form` of a link in `place` (which really is in `real`) is walked.
 *
 * Where folders keep the paths they were written by (Windows): the target is text, taken from every spelling of the
 * link's folder with `..` taken out of the text, each reading once. Elsewhere (POSIX) it is walked part by part from
 * each place the folder really is in, or from the root when it is absolute.
 *
 * A walk starts as near to its end as is known to hold no link: for a reading taken from a place that is real, the
 * nearest folder at or above that place which the reading lies in; from the root otherwise. What is known of the way
 * to the place it starts from (`until`) goes with it.
 */
function targetWalks(place: Place, real: readonly Place[], form: string, text: boolean): TargetWalk[] {
  const out: TargetWalk[] = [];
  const add = (walk: TargetWalk) => {
    if (!out.some((had) => had.reading === walk.reading && had.start.at === walk.start.at && had.parts.join("/") === walk.parts.join("/"))) out.push(walk);
  };
  const rootOf = (abs: string): Place => ({ at: path.parse(abs).root, names: NO_NAMES, callers: false, until: ALWAYS });
  const fromRoot = (reading: string): TargetWalk => ({ start: rootOf(reading), parts: split(reading).parts, reading });
  if (!text) {
    for (const base of real) {
      const reading = path.resolve(base.at, form);
      // A place found for a caller's text, or one the walk is in: no link is on it, and the walk goes on from there.
      if (path.isAbsolute(form)) add({ start: rootOf(form), parts: pathParts(form.slice(path.parse(form).root.length)), reading });
      else if (base.callers) add(fromRoot(reading));
      else add({ start: { at: base.at, names: NO_NAMES, callers: false, ...known(base.until) }, parts: pathParts(form), reading });
    }
    return out;
  }
  const seen: string[] = [];
  const take = (base: string, isReal: boolean, until = 0) => {
    const reading = path.resolve(base, form);
    if (seen.includes(reading)) return;
    seen.push(reading);
    if (!isReal) return add(fromRoot(reading));
    // The nearest folder at or above the real place that the reading lies in (what is known of the way to the place is known of the way to a folder above it).
    for (let at = base; ; ) {
      if (textWithin(at, reading)) return add({ start: { at, names: NO_NAMES, callers: false, ...known(until) }, parts: pathParts(reading.slice(at.length)), reading });
      const up = path.dirname(at);
      if (up === at) return add(fromRoot(reading));
      at = up;
    }
  };
  for (const base of real) if (!base.callers) take(base.at, true, base.until);
  for (const base of real) for (const name of base.names) take(name, false);
  // The caller's own text for the folder too (a place that is real is in `real` already, with its names).
  take(place.at, !place.callers, place.until);
  return out;
}

/**
 * Where a path a reader is about to open leads, by its own text as written and as resolved (pathReach), before any
 * link on it is looked at: refusedLinkOnPath judges the links ON a path, and lstat's the path's own components, so a
 * path that is itself `\\host\share\x` (from a file's text, joined to a folder) would be opened by that lstat. Null
 * for a local path.
 */
export function pathTextReach(p: string, options: ReachOptions = {}): PathReach | null {
  for (const form of [p, path.resolve(p)]) {
    const reach = pathReach(form, options);
    if (reach.kind !== "local") return reach;
  }
  return null;
}

/**
 * Whether `p` exists, judged first: false, with nothing opened through it, when its text leaves the machine or a
 * link on the way below `root` is not followed (refusedLinkOnPath, POSIX system files included). For readers that
 * list a workspace's members from a manifest's patterns: they can reach folders the walk does not judge, and can run
 * before it reaches them.
 * `reach`: the system the path is read by, so that the rules have a test on every system; a caller gives none.
 */
export function existsBelow(p: string, root: string, reach: ReachOptions = {}): boolean {
  if (pathTextReach(p, reach) !== null) return false;
  const seen = { several: false };
  const folder = linkPlaces(path.dirname(p), { ...reach, below: root, systemFiles: true }, seen);
  if (isRefusedLink(folder)) return false;
  // Nowhere, by the judge: nothing is below it, and the system is not asked. Asked by the path as it is written, it
  // walks a chain of links that ends in a ring to its own limit for every name: 92 ms a name on Windows (J2).
  if (folder.length === 0) {
    askedOfTheSystem = [];
    return false;
  }
  // The folder is judged; the name itself is looked at once, without following it. A name that is not there (the usual
  // answer: the venv scan asks it of every folder beside the project) or that is no link costs this one call, where
  // judging it whole and then asking existsSync cost three (audit 2026-12-22: the rules read took 52 ms, 29 before).
  // It is asked where the folder really is, when the judge found that to be one place: asked by the path as it is
  // written, the system walks every link of the way again for each name, and three names of each of 200 folders that
  // are links to one chain of 36 links cost 3 s on Windows by themselves (second review of the judge, 2026-12-28, G2).
  // Only when no target on the way was taken more than one way: one place FOUND is not the one place possible when a
  // reading that leads nowhere was dropped, and that may be the one the system takes (third review, H3: past a
  // junction a name was said to be there that the system does not find).
  const asked = (seen.several ? null : onePlace(folder, path.basename(p))) ?? p;
  askedOfTheSystem = [asked];
  let own: fs.Stats | undefined;
  try {
    own = fs.lstatSync(asked, { throwIfNoEntry: false });
  } catch {
    return false;
  }
  if (!own) return false;
  if (!own.isSymbolicLink()) return true;
  // The name is itself a link: every link past it judged, and then whether the system finds anything through it. Asked
  // through the link, as a reader will open it: asked where the link leads, a directory link to a FILE was said to be
  // there on Windows, which opens nothing through one (third review of the judge, 2026-12-28).
  if (isRefusedLink(linkPlaces(p, { ...reach, below: root, systemFiles: true }))) return false;
  askedOfTheSystem.push(p);
  return fs.existsSync(p);
}

/** The one place a judged path is in, with `name` in it when one is given; null when it may be in several, or nowhere the judge found, or is the caller's own text. */
function onePlace(places: readonly Place[], name?: string): string | null {
  // (More than one place: a second guard. A path is in several places only past a target taken more than one way,
  // and existsBelow does not ask here then.)
  if (places.length !== 1 || places[0]!.callers) return null;
  return name === undefined ? places[0]!.at : path.join(places[0]!.at, name);
}

/** Tests only: the paths the last existsBelow asked the system about. */
let askedOfTheSystem: string[] = [];
export function _existsBelowAskedForTests(): readonly string[] {
  return askedOfTheSystem;
}

/**
 * What is at `at`, in a folder already judged and no link itself: one lstat, which follows nothing. "link" is for the
 * caller to judge (refusedLinkOnPath) before anything goes through it; null: nothing is there, or it is not readable.
 * For a reader that goes down a tree part by part (cargo-members.ts): every part above `at` was judged on the way, and
 * judging the whole path again for each part was most of what a look cost.
 */
export function lookInJudgedFolder(at: string): "dir" | "link" | "other" | null {
  try {
    const own = fs.lstatSync(at, { throwIfNoEntry: false });
    return !own ? null : own.isSymbolicLink() ? "link" : own.isDirectory() ? "dir" : "other";
  } catch {
    return null;
  }
}

/** The entries of a folder already judged, links not followed (null when it cannot be listed): the one call, with nothing judged again. */
export function listJudgedFolder(dir: string): fs.Dirent[] | null | "unreadable" {
  try {
    return fs.readdirSync(dir, { withFileTypes: true });
  } catch (error) {
    // Nothing there, or no folder: null. There and not listed (a folder that can be entered and not read, mode 311):
    // said as that, because a name asked for in it is still found (review A of 2026-12-27: read as an empty folder,
    // it lost every member written out past the third).
    return notThereCode(error) ? null : "unreadable";
  }
}

/** Whether an error of a file system call says that nothing, or no folder, is at the path. */
export function notThereCode(error: unknown): boolean {
  const code = (error as { code?: unknown } | null)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

/** Whether a link every hop of which was judged (refusedLinkOnPath gave null for it) leads to a folder: the one call that follows it. */
export function judgedLinkIsFolder(at: string): boolean {
  try {
    return fs.statSync(at, { throwIfNoEntry: false })?.isDirectory() ?? false;
  } catch {
    return false;
  }
}

/**
 * The words for a refused link, completing "<what> is not read: ": the link and why its target is
 * not opened.
 */
export function refusedLinkWords(refused: RefusedLink): string {
  if (refused.reach === null) {
    return refused.why === "too_many_links"
      ? `the link ${refused.link} leads through more than ${MAX_LINK_HOPS} links, so it is not followed`
      : refused.why === "too_many_readings"
        ? `the link ${refused.link} lies past so many other links that where it leads can be read in more than ${MAX_LINK_READINGS} ways, so it is not followed`
        : refused.why === "too_long_a_way"
          ? `the way to ${refused.link} leads through links and more than ${LINK_STEPS.most.toLocaleString("en-US")} folders in all, so it is not followed`
        : refused.why === "too_long_a_target"
          ? `the link ${refused.link} and the links around it hold more than ${LINK_STEPS.waiting.toLocaleString("en-US")} names still to be walked, so it is not followed`
        : `the link ${refused.link} could not be read, so it is not followed`;
  }
  const why =
    refused.reach.kind === "network"
      ? "a network path on another machine: following it would sign in to that machine with your Windows credentials"
      : refused.reach.kind === "device" && refused.reach.name.startsWith("/")
        ? `a system file outside the project (in ${refused.reach.name}: a device, a pipe or a process's own data)`
        : "a Windows device-namespace path (it can name a device, a pipe or another machine)";
  return `the link ${refused.link} leads to "${refused.target}", ${why}, so it is not followed`;
}
