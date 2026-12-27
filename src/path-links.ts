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
  /** Set when `reach` is null: the link could not be read, or it is one link more than MAX_LINK_HOPS. */
  why?: "unreadable" | "too_many_links";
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

/** `p` is `base` or below it (lexically, case-insensitively on Windows and macOS). */
function lexicallyWithin(base: string, p: string): boolean {
  const rel = path.relative(base, p);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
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

/** Tests only: forget every folder seen as no link. */
export function _forgetPlainFoldersForTests(): void {
  plainFolders.clear();
}

/** The components of an absolute path after its root: `C:\a\b` is `C:\` and [a, b]. */
function split(abs: string): { root: string; parts: string[] } {
  const root = path.parse(abs).root;
  return { root, parts: abs.slice(root.length).split(/[\\/]+/).filter(Boolean) };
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
 * folders the caller already stands in (a project's root, the user's own folders above it). Each
 * component below is lstat'ed; a link's target is read (readlink) and judged by pathReach, and only
 * a local one is followed to judge what lies past it. A component that is not there ends the walk
 * (nothing is followed through it). Opens nothing through a refused link.
 */
export function refusedLinkOnPath(p: string, options: ReachOptions & { below?: string; systemFiles?: boolean } = {}): RefusedLink | null {
  const abs = path.resolve(p);
  let current: string;
  let rest: string[];
  if (options.below !== undefined && lexicallyWithin(path.resolve(options.below), abs)) {
    current = path.resolve(options.below);
    rest = path.relative(current, abs).split(/[\\/]+/).filter(Boolean);
  } else {
    ({ root: current, parts: rest } = split(abs));
  }
  let hops = 0;
  const now = Date.now();
  while (rest.length > 0) {
    const next = path.join(current, rest.shift()!);
    // A folder that was lately seen to be no link (only folders are remembered: a file link is always looked at).
    if ((plainFolders.get(folderKey(next)) ?? 0) > now) {
      current = next;
      continue;
    }
    let stat: fs.Stats | undefined;
    try {
      stat = fs.lstatSync(next, { throwIfNoEntry: false });
    } catch {
      return null; // Not readable: nothing is followed through it here, and the caller's own call fails the same way.
    }
    if (!stat) return null;
    if (!stat.isSymbolicLink()) {
      if (stat.isDirectory()) {
        if (plainFolders.size >= MAX_PLAIN_FOLDERS) plainFolders.clear();
        plainFolders.set(folderKey(next), now + PLAIN_FOLDER_MS);
      }
      current = next;
      continue;
    }
    if (++hops > MAX_LINK_HOPS) return { link: next, target: "", reach: null, why: "too_many_links" };
    let target: string;
    try {
      target = fs.readlinkSync(next);
    } catch {
      return { link: next, target: "", reach: null, why: "unreadable" };
    }
    const reach = pathReach(target, options);
    if (reach.kind !== "local") return { link: next, target, reach };
    // readlink gives a link to `\\?\Volume{GUID}\x` back as `\??\Volume{GUID}\x` (review B, O1): resolved as the `\\?\`
    // form it names, so what lies past it is judged on that volume, not under a folder named `??`.
    const resolved = path.resolve(path.dirname(next), linkTargetForm(target));
    // `systemFiles` (a reader of a project file): on POSIX a link into /proc, /sys or /dev is not followed either.
    const tree = options.systemFiles && process.platform !== "win32" ? systemTree(resolved) : null;
    if (tree) return { link: next, target, reach: { kind: "device", name: tree } };
    const after = split(resolved);
    current = after.root;
    rest = [...after.parts, ...rest];
  }
  return null;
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
 */
export function existsBelow(p: string, root: string): boolean {
  if (pathTextReach(p) !== null || refusedLinkOnPath(path.dirname(p), { below: root, systemFiles: true }) !== null) return false;
  // The folder is judged; the name itself is looked at once, without following it. A name that is not there (the usual
  // answer: the venv scan asks it of every folder beside the project) or that is no link costs this one call, where
  // judging it whole and then asking existsSync cost three (audit 2026-12-22: the rules read took 52 ms, 29 before).
  let own: fs.Stats | undefined;
  try {
    own = fs.lstatSync(p, { throwIfNoEntry: false });
  } catch {
    return false;
  }
  if (!own) return false;
  if (!own.isSymbolicLink()) return true;
  return refusedLinkOnPath(p, { below: root, systemFiles: true }) === null && fs.existsSync(p);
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
