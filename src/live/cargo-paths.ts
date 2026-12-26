// SPDX-License-Identifier: Apache-2.0
/**
 * The paths cargo opens on its own when `cargo tree` loads a workspace, judged before cargo is started.
 *
 * Audit 2026-12-22, S3: vulnerability_scan runs `cargo tree --manifest-path <project>/Cargo.toml --offline --locked`
 * (cargo-platform.ts), and cargo itself reads every manifest the workspace names. A hostile repository's
 * `evil = { path = "//host/share/x" }` made cargo open `\\host\share\x\Cargo.toml`: Windows connected to that host
 * over SMB and signed in with the user's credentials (netstat: 198.51.100.22:445 SYN_SENT from PID 4), with no tool
 * argument at all. The server's own guards never saw it: the connection was cargo's.
 *
 * Measured 2026-12-22 with cargo 1.97 (fix-net/cargo-probe.mjs, one TEST-NET host per key, netstat): cargo OPENS the
 * `path` of a dependency in every dependency table ([dependencies], [dev-dependencies], [target.'cfg(..)'.dependencies],
 * [workspace.dependencies]), of a [patch.*] entry and of a [replace] entry, every `members` and `default-members` entry
 * of [workspace], and `package.workspace`, in TOML's escaped spelling too (`"\\\\host\\share"`). It did NOT open
 * `exclude`, `build`, the `path` of [lib] / [[bin]] / [[example]], `readme`, `license-file`, nor a `git` file URL
 * (offline).
 *
 * The rule (cargoPathProblem): cargo is not started for a workspace when any manifest it would load (the one at the
 * lockfile, the workspace root it would look for above it, every member, every path dependency, recursively)
 *  - holds ANY string that, as a path or a `file:` URL, leaves this machine or names a device (path-reach.ts),
 *    whatever its key (a key cargo opens in a later version is covered too);
 *  - names, as `path`, `workspace`, `members` or `default-members`, an absolute path, one that resolves outside the
 *    project (the repository: the nearest folder above holding `.git`, else the lockfile's folder, widened to the
 *    highest folder above whose Cargo.toml may declare a workspace: judgedRootOf), or one that leads through a link that
 *    is not followed (path-links.ts);
 *  - cannot be read, or is not TOML this reader reads; or when more than MAX_CARGO_MANIFESTS manifests would be read;
 *  - is a package whose folder holds a link that is not followed where cargo itself looks (packageLinkProblem).
 * The scan then says what it says when cargo is absent (not platform-filtered), with this reason.
 *
 * Review of 2026-12-27 (real cargo 1.97 on Windows, netstat; each in 6.7.2 too) found eight more ways in which cargo
 * opened what this reader had not judged, and each is refused here now:
 *  - N1: a `Cargo.lock` entry whose source is `path+file://host/share/x` (cargo opens the folder; it never writes such
 *    a source itself): every string of the lockfile beside a manifest is read (lockSourceProblem);
 *  - N2: a path with a part that ends in a dot or a blank (`vendor/m.`): Win32 drops them, so cargo opens another
 *    folder than the one named, while Node, which this reader opens files with, looks for the name as written;
 *  - N3: two names that JavaScript's lower case folds together and the file system does not (`vendor/k`,
 *    `vendor/\u212a`): the second counted as already read (keyOf is the path as written now);
 *  - N4: a link in a folder a `members` pattern lists, whose name does NOT match the pattern: cargo's glob looks at
 *    every entry of a folder it lists;
 *  - N5: a workspace in a folder whose own path holds `[`, `*` or `?`: cargo globs the folder's path together with
 *    the member's, so `w[o]rk/m` names `work/m`;
 *  - N6: a target (`[[bin]]`, `[[example]]`, `[[test]]`, `[[bench]]`, `[lib]`) whose NAME is a path: cargo joins it
 *    to `src/bin`, `examples` and so on and looks there;
 *  - N7: a manifest more than 64 folders below the one it was looked for from: the walk up stopped there and cargo's
 *    does not (the walk now has a bound past any real tree, and a tree past it is refused, not read in part);
 *  - N8: a package's manifest above the judged root: cargo reads every manifest above for its targets too, so its
 *    folder is searched for links like any package's.
 * And a bound on the work a manifest can ask for (N9: 20,000 `members` patterns over a folder of 4,000 entries held
 * the server for 34 s).
 *
 * A list of what cargo opens is never known to be whole: seven reviews each added to it. So since 6.7.3 cargo is not
 * started on Windows at all unless the user turns the platform filter on (cargo-platform.ts, FOURDA_CARGO_TREE), and
 * this reader is the second layer for those who do, and the first on the systems where a path never signs in anywhere.
 */

import type { Dirent } from "node:fs";
import * as path from "node:path";
import { refusedLinkOnPath, refusedLinkWords, type RefusedLink } from "../path-links.js";
import { projectLstatSync, projectPathRefusal, projectReaddirSync } from "../project-fs.js";
import { notOpenedWords, pathReach, pathReachPlatform, type PathReach } from "../path-reach.js";
import { hasWildcard } from "./glob-match.js";
import { readManifestText } from "./text-file.js";

/**
 * Manifests read before cargo is started; a workspace that would load more is not given to cargo. Counted as manifests
 * read, not as paths looked for: the paths of the folders above, most of them with no Cargo.toml, were counted, so zed
 * (248 members, 256 manifests) was refused at a usual clone depth (audit 2026-12-22, review E, E4). 1024 leaves room
 * for workspaces four times zed's size; review E measured about 1.7 ms a manifest judged (415 ms for zed).
 */
export const MAX_CARGO_MANIFESTS = 1024;

/**
 * Folders walked up from one folder to the file system's root, looking for the manifests cargo reads above it. cargo's
 * own walk has no bound; a tree deeper than this is refused whole (it was cut at 64 levels, and cargo read the 65th:
 * N7). 512 folders is past what a path of 32,767 characters holds in any real tree.
 */
export const MAX_LEVELS_ABOVE = 512;

/**
 * Folder entries matched against `members` patterns in one judging: enough for a workspace of the largest size read
 * (zed: 4,772 file-system calls in all), and a bound on a manifest written to cost time (N9).
 */
export const MAX_MEMBER_STEPS = 200_000;

/** One string of a TOML text: the key it is the value of (the last part of a dotted key) and the table it is in. */
export interface TomlString {
  table: string;
  key: string;
  value: string;
}

type Token = { t: "str"; v: string } | { t: "bare"; v: string } | { t: "p"; v: string } | { t: "nl" };

const ESCAPES: Record<string, string> = { b: "\b", t: "\t", n: "\n", f: "\f", r: "\r", e: "\u001b", '"': '"', "\\": "\\" };

/** The tokens of a TOML text; null for a string that is not closed or an escape TOML does not have. */
function tokens(text: string): Token[] | null {
  const out: Token[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === "#") {
      while (i < text.length && text[i] !== "\n") i++;
      continue;
    }
    if (c === "\n") {
      out.push({ t: "nl" });
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    if ("=.[]{},".includes(c)) {
      out.push({ t: "p", v: c });
      i++;
      continue;
    }
    if (c === '"' || c === "'") {
      const triple = text.startsWith(c.repeat(3), i);
      let j = i + (triple ? 3 : 1);
      if (triple && text.startsWith("\r\n", j)) j += 2;
      else if (triple && text[j] === "\n") j++;
      let v = "";
      for (;;) {
        if (j >= text.length) return null;
        if (triple ? text.startsWith(c.repeat(3), j) : text[j] === c) {
          if (triple) {
            // Up to two more quotes right before the closing three belong to the string.
            let extra = 0;
            while (extra < 2 && text[j + 3 + extra] === c) extra++;
            v += c.repeat(extra);
            j += 3 + extra;
          } else j++;
          break;
        }
        const ch = text[j];
        if (!triple && ch === "\n") return null;
        if (c === '"' && ch === "\\") {
          const e = text[j + 1] ?? "";
          if (triple && /[ \t\r\n]/.test(e)) {
            // A line-ending backslash: the newline and the blanks after it are dropped.
            let k = j + 1;
            while (k < text.length && /[ \t\r\n]/.test(text[k])) k++;
            j = k;
            continue;
          }
          if (ESCAPES[e] !== undefined) {
            v += ESCAPES[e];
            j += 2;
            continue;
          }
          const n = e === "u" ? 4 : e === "U" ? 8 : e === "x" ? 2 : 0;
          const hex = text.slice(j + 2, j + 2 + n);
          if (n === 0 || hex.length !== n || !/^[0-9A-Fa-f]+$/.test(hex) || parseInt(hex, 16) > 0x10ffff) return null;
          v += String.fromCodePoint(parseInt(hex, 16));
          j += 2 + n;
          continue;
        }
        v += ch;
        j++;
      }
      out.push({ t: "str", v });
      i = j;
      continue;
    }
    let j = i;
    while (j < text.length && !/[\s=.,[\]{}#"']/.test(text[j])) j++;
    if (j === i) return null;
    out.push({ t: "bare", v: text.slice(i, j) });
    i = j;
  }
  return out;
}

/**
 * Every string value of a TOML text, with its key and table (an array's strings carry the array's key; an inline
 * table's carry their own key, under the outer key's table). Null when the text is not TOML this reader reads: a
 * caller treats that as "the paths in it are not known".
 */
export function tomlStringValues(text: string): TomlString[] | null {
  const toks = tokens(text);
  if (!toks) return null;
  const values: TomlString[] = [];
  let k = 0;
  const at = (): Token | undefined => toks[k];
  const isP = (v: string): boolean => at()?.t === "p" && (at() as { v: string }).v === v;
  const skipNl = () => {
    while (at()?.t === "nl") k++;
  };
  const keyParts = (): string[] | null => {
    const parts: string[] = [];
    for (;;) {
      const tok = at();
      if (!tok || (tok.t !== "str" && tok.t !== "bare")) return null;
      parts.push(tok.v);
      k++;
      if (!isP(".")) return parts;
      k++;
    }
  };
  const value = (key: string, table: string, depth: number): boolean => {
    if (depth > 64) return false;
    const tok = at();
    if (!tok || tok.t === "nl") return false;
    if (tok.t === "str") {
      values.push({ table, key, value: tok.v });
      k++;
      return true;
    }
    if (tok.t === "p" && tok.v === "[") {
      k++;
      for (;;) {
        skipNl();
        if (isP("]")) {
          k++;
          return true;
        }
        if (!value(key, table, depth + 1)) return false;
        skipNl();
        if (isP(",")) k++;
        else if (!isP("]")) return false;
      }
    }
    if (tok.t === "p" && tok.v === "{") {
      k++;
      const inner = table ? `${table}.${key}` : key;
      for (;;) {
        skipNl();
        if (isP("}")) {
          k++;
          return true;
        }
        const parts = keyParts();
        if (!parts || !isP("=")) return false;
        k++;
        const sub = [inner, ...parts.slice(0, -1)].filter(Boolean).join(".");
        if (!value(parts[parts.length - 1], sub, depth + 1)) return false;
        skipNl();
        if (isP(",")) k++;
        else if (!isP("}")) return false;
      }
    }
    // A number, a boolean, a date or a time (spellings with "." or a blank in them are several tokens).
    let any = false;
    while (at() && (at()!.t === "bare" || isP("."))) {
      any = true;
      k++;
    }
    return any;
  };
  let table = "";
  for (;;) {
    skipNl();
    if (k >= toks.length) return values;
    if (isP("[")) {
      k++;
      const array = isP("[");
      if (array) k++;
      const parts = keyParts();
      if (!parts || !isP("]")) return null;
      k++;
      if (array) {
        if (!isP("]")) return null;
        k++;
      }
      table = parts.join(".");
    } else {
      const parts = keyParts();
      if (!parts || !isP("=")) return null;
      k++;
      const sub = [table, ...parts.slice(0, -1)].filter(Boolean).join(".");
      if (!value(parts[parts.length - 1], sub, 0)) return null;
    }
    if (k < toks.length && at()!.t !== "nl") return null;
  }
}

/** Where a manifest string leads as a path, or as the path a `file:` URL names (`file://host/x`, `file:////host/x`). */
export function stringReach(value: string): PathReach {
  const direct = pathReach(value);
  if (direct.kind !== "local") return direct;
  const url = /^file:(.*)$/is.exec(value.trim());
  if (!url) return direct;
  let rest: string;
  try {
    rest = decodeURIComponent(url[1]);
  } catch {
    rest = url[1];
  }
  // `file://host/x`: the authority is a host unless it is empty or localhost; `file:////host/x` is a UNC path.
  const authority = /^[\\/]{2}([^\\/]*)(.*)$/s.exec(rest);
  if (authority && authority[1] !== "" && authority[1].toLowerCase() !== "localhost") return pathReach(`//${authority[1]}${authority[2]}`);
  const local = authority ? authority[2] : rest;
  return pathReach(local.replace(/^[\\/](?=[A-Za-z]:)/, ""));
}

/** Keys whose string value cargo opens as a path (the module comment says which it opens). */
const PATH_KEYS = new Set(["path", "workspace", "members", "default-members"]);
/** Tables whose `path` is a source file cargo tree does not open (measured): [lib], [[bin]], [[example]], [[test]], [[bench]]. */
const TARGET_TABLES = /^(?:lib|bin|example|test|bench)$/;
/**
 * Tables cargo never reads: `[package.metadata]` and `[workspace.metadata]` (and the package table's old name) with
 * everything below them. Only these: the test was "a table with a part named metadata", so a path dependency NAMED
 * `metadata` (`[dependencies] metadata = { path = "vendor/m" }`, `[dependencies.metadata]`, a `[patch]` or
 * `[workspace.dependencies]` entry of that name) was no path to this reader. Its manifest was never read, its path was
 * held to no rule (outside the project, through a link), and cargo, started, opened what that manifest named
 * (cloud review 2026-12-22, F1: cargo 1.97 opened `//192.0.2.77/share/evil/Cargo.toml`; in 6.7.2 too).
 */
const METADATA_TABLES = /^(?:package|project|workspace)\.metadata(?:\.|$)/;
/** A string that starts as a UNC, device-namespace or NT object path, or a file: URL. */
const NETWORK_SPELLING = /^\s*(?:[\\/]{2}|[\\/]\?\?[\\/]|file:)/i;

/** A manifest's key in the set of those read: its path as written, never folded (N3; path-links.ts says why). */
const keyOf = (p: string) => path.resolve(p);
const within = (root: string, p: string): boolean => {
  const rel = path.relative(root, p);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};
/** Absolute in either platform's grammar, or drive-relative (`C:x`, taken from a working directory cargo chooses). */
const absoluteAnywhere = (value: string): boolean => path.win32.isAbsolute(value) || path.posix.isAbsolute(value) || /^[A-Za-z]:/.test(value);

/**
 * True when a manifest's text holds the word `workspace` as any key, table or string (escapes decoded), or is not TOML
 * this reader reads: cargo may take it as the workspace's root, or follow it to one. Read loosely, since a manifest
 * counted wrongly only widens what is judged.
 */
function mayDeclareWorkspace(text: string): boolean {
  const toks = tokens(text);
  return toks === null || toks.some((tok) => (tok.t === "str" || tok.t === "bare") && tok.v === "workspace");
}

/**
 * The folder whose manifests and paths are judged as the project's: the repository (projectRootOf), widened to the
 * highest folder above it whose Cargo.toml may declare a workspace. cargo does not stop at `.git`: it takes the
 * nearest manifest above with a `[workspace]` that does not exclude the package as the root, and loads every member.
 * In a folder with no `.git` above it (an archive, a copy) or a submodule (whose `.git` is a file), such a manifest
 * was taken as yours and read for its spellings only, so a member in `vendor/` whose `src` was a link to a share
 * was never searched, and cargo, started on the first vulnerability_scan, followed it (audit 2026-12-22, review E, E3:
 * 192.0.2.71 to .78, SYN_SENT on 445 from PID 4; in 6.7.2 too). A manifest that cannot be read is passed over here and
 * reported by cargoPathProblem, which reads every one above.
 */
function judgedRootOf(start: string): string {
  let root = projectRootOf(start);
  // A tree too deep to walk is refused by the caller before this root is used.
  for (const above of manifestsAbove(start) ?? []) {
    if (within(root, above)) continue;
    let text: string;
    try {
      text = readManifestText(above);
    } catch {
      continue;
    }
    if (mayDeclareWorkspace(text)) root = path.dirname(above);
  }
  return root;
}

/** The repository the workspace is in: the nearest folder at or above `dir` holding `.git`; `dir` when none. */
function projectRootOf(dir: string): string {
  for (let at = dir, level = 0; level < MAX_LEVELS_ABOVE; level++) {
    try {
      if (projectLstatSync(path.join(at, ".git"), { throwIfNoEntry: false })) return at;
    } catch {
      // Not readable: keep looking above.
    }
    const up = path.dirname(at);
    if (up === at) break;
    at = up;
  }
  return dir;
}

/**
 * Where a Cargo.toml would be in every folder above `dir`, up to the file system's root (null when that is more than
 * MAX_LEVELS_ABOVE folders: such a tree is refused, never read in part): cargo's root search reads each one up
 * the tree until one is the workspace's root, whatever spelling its workspace table has (`[workspace]`,
 * `workspace.members = [...]`, `["workspace"]`), and follows a package's `workspace = "<path>"` pointer. Only the
 * `[workspace]` header was looked for, so cargo was started for a workspace whose ancestor manifest named a share in
 * another spelling, and connected to it (audit 2026-12-22, review B, B1: 192.0.2.141:445 SYN_SENT). Every one is
 * judged (one that is not there is passed over, as cargo does).
 */
function manifestsAbove(dir: string): string[] | null {
  const out: string[] = [];
  for (let at = path.dirname(dir), level = 0; ; level++) {
    if (level >= MAX_LEVELS_ABOVE) return null;
    out.push(path.join(at, "Cargo.toml"));
    const up = path.dirname(at);
    if (up === at) return out;
    at = up;
  }
}

/** What is said of a tree too deep to walk up (manifestsAbove). */
const tooDeep = (name: string) => `${name} is more than ${MAX_LEVELS_ABOVE} folders deep, more than this server walks up to find the manifests cargo reads above it`;

/**
 * One part of a `members` pattern against a folder's name, as cargo's glob matches it: `*` is any run of characters
 * and `?` is one CHARACTER. wildcardMatch (glob-match.ts) counts UTF-16 units, so a folder whose name is one character
 * outside the basic plane (two units) did not match `?`: `members = ["vendor/?"]` with such a folder was a workspace
 * with no member to this reader, and cargo loaded the folder's manifest (cloud review 2026-12-22, F3). The same walk
 * as wildcardMatch, over characters: one saved `*` position, at most pattern x name steps.
 */
function memberMatch(pattern: string, name: string): boolean {
  const p = Array.from(pattern);
  const t = Array.from(name);
  let i = 0;
  let j = 0;
  let star = -1;
  let mark = 0;
  while (j < t.length) {
    if (i < p.length && p[i] === "*") {
      star = i++;
      mark = j;
    } else if (i < p.length && (p[i] === "?" || p[i] === t[j])) {
      i++;
      j++;
    } else if (star !== -1) {
      i = star + 1;
      j = ++mark;
    } else {
      return false;
    }
  }
  while (i < p.length && p[i] === "*") i++;
  return i === p.length;
}

/** The folders a `members` pattern names below `base` (a `*` or `?` in a part is matched against that folder's listing). */
function memberDirs(base: string, pattern: string, budget: { left: number }): { dirs: string[] } | { problem: string } {
  if (pattern.includes("**")) return { problem: `uses "**", which this server does not expand, so the manifests cargo would load are not known` };
  // cargo expands `members` with the glob crate, whose patterns also have classes: `[ab]`, `[a-z]`, `[!x]`. This reader
  // took `[` for a letter, so `members = ["vendo[r]/evil"]` named a folder that is not there, nothing was read, and
  // cargo loaded `vendor/evil/Cargo.toml` with every path it names (cloud review 2026-12-22, F3; in 6.7.2 too).
  if (pattern.includes("[")) return { problem: `uses a "[...]" class, which this server does not expand, so the manifests cargo would load are not known` };
  let dirs = [base];
  for (const part of pattern.split(/[\\/]+/).filter((p) => p !== "" && p !== ".")) {
    const next: string[] = [];
    for (const d of dirs) {
      if (!hasWildcard(part)) {
        next.push(path.join(d, part));
        continue;
      }
      // The folder listed is judged first: a link on the way to it (`vendor/evil -> \\host\share` under `vendor/*/*`) was listed, so
      // this server connected to the share, and cargo was then started and followed it too (review B, B3).
      const refused = projectPathRefusal(d);
      if (refused) return { problem: `is not given to cargo: ${refused}` };
      let children: Dirent[];
      try {
        children = projectReaddirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const child of children) {
        // A manifest written to cost time: 20,000 patterns over a folder of 4,000 entries held the server for 34 s (N9).
        if (--budget.left < 0) return { problem: `is one pattern too many: matching this workspace's \`members\` patterns against its folders takes more steps than this server spends before starting cargo` };
        // cargo's glob looks at every entry of a folder it lists, and follows a link among them whether or not its
        // name matches the pattern: `members = ["vendor/a*"]` with a link `vendor/zlink` to a share connected (N4).
        if (child.isSymbolicLink()) {
          const link = refusedLinkOnPath(path.join(d, child.name), { below: d });
          // Said as it always was for a link the pattern names; for one it does not name, with why it matters.
          if (link) return { problem: memberMatch(part, child.name) ? `is not given to cargo: ${refusedLinkWords(link)}` : `is not given to cargo, which looks at every entry of a folder a pattern lists: ${refusedLinkWords(link)}` };
        }
        if (!memberMatch(part, child.name)) continue;
        // A link is a member as cargo's glob sees it; it is judged with every folder found (cargoPathProblem).
        if (!child.isDirectory() && !child.isSymbolicLink()) continue;
        // A folder whose name Win32 reads as another one's (made through `\\?\`): cargo would open the other (N2).
        if (win32Drops(child.name)) return { problem: `matches a folder whose name ends in a dot or a blank ("${child.name.slice(0, 80)}"), which Windows drops, so the folder cargo would open is not the one listed` };
        next.push(path.join(d, child.name));
      }
    }
    dirs = next;
    if (dirs.length > MAX_CARGO_MANIFESTS) return { problem: `matches more than ${MAX_CARGO_MANIFESTS} folders, more than this server judges before starting cargo` };
  }
  return { dirs };
}

/**
 * Whether Win32 opens another name than this one: it drops a part's trailing dots and blanks (`m.` is `m`, `...` is
 * nothing), where Node, which opens every path in its `\\?\` form, keeps them. Judged for the platform the path
 * grammar is judged for (path-reach.ts), so every platform's test run holds the rule.
 */
function win32Drops(part: string): boolean {
  return pathReachPlatform() === "win32" && part !== "." && part !== ".." && /[. ]$/.test(part);
}

/**
 * Why the Cargo.lock at `file` is not given to cargo, or null (also when none is there). cargo opens the folder a
 * `path+file:` source names, in a `source`, a `dependencies` entry or a `replace`, with TOML escapes read (N1:
 * `source = "path+file://198.51.100.9/share/x"` connected, with no link and no manifest naming the entry). cargo
 * writes no source for a path dependency, so a lockfile it wrote has none. A `file:` URL in any other source is
 * judged as a path (a registry or a git repository on a share).
 */
function lockSourceProblem(file: string): string | null {
  let text: string;
  try {
    text = readManifestText(file);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    return code === "ENOENT" || code === "ENOTDIR" ? null : `could not be read (${error instanceof Error ? error.message.slice(0, 300) : "an error"}), so the paths cargo would open from it are not known`;
  }
  const strings = tomlStringValues(text);
  if (!strings) return "is not TOML this server reads for the paths cargo opens, so they are not known";
  for (const { value } of strings) {
    if (/(?:^|[\s(])path\+/i.test(value)) return `names a path source ("${value.slice(0, 200)}"), which cargo would open and never writes itself`;
    // `registry+file://host/x`, `git+file://host/x`, alone or inside a dependency's "(...)".
    for (const url of value.matchAll(/file:[^\s)"']*/gi)) {
      const words = notOpenedWords(stringReach(url[0]));
      if (words) return `names "${value.slice(0, 200)}", which ${words.replace("so it is not opened", "so cargo is not given it")}`;
    }
  }
  return null;
}

/** The folders of a package cargo lists to find its targets: a folder entry of one is a target when it holds `main.rs`. */
const TARGET_FOLDERS = ["src/bin", "examples", "tests", "benches"];

/**
 * The first link that is not followed where cargo itself looks inside a package it loads, or null. cargo does not
 * only open the manifests (cargoPathProblem): for every package it loads it infers the targets, the build script and
 * the readme by fixed names, `src/lib.rs`, `src/main.rs`, the listings of `src/bin`, `examples`, `tests` and
 * `benches` with each folder entry's `main.rs`, `build.rs` and `README.md` / `README.txt` / `README`. A path
 * dependency in a folder the start-up walk does not judge (`vendor/foo`, excluded by name) whose `src` was a link to
 * a share passed every manifest rule, and cargo, started on the first vulnerability_scan, followed the link: Windows
 * connected to that host (audit 2026-12-22, review C, C1: 203.0.113.202:445 SYN_SENT from PID 4; src, examples,
 * README.md and build.rs alike; in 6.7.2 too). Every link in the package's folder, in `src` and in the four target
 * folders is judged, and the `main.rs` of each folder entry of those; only a link to a network path or a device (or
 * one that cannot be read) is refused, so an ordinary package, links to local folders included, is given to cargo.
 */
function packageLinkProblem(pkg: string): RefusedLink | null {
  const listed = (dir: string): Dirent[] => {
    try {
      return projectReaddirSync(dir, { withFileTypes: true });
    } catch {
      return []; // Not there (or refused on the way, which the caller's own judging of the folder reports): cargo lists nothing there either.
    }
  };
  for (const rel of ["", "src", ...TARGET_FOLDERS]) {
    // A link on the way to one of these folders is among the listing before it (the package's own, then src's).
    const dir = path.join(pkg, rel);
    for (const child of listed(dir)) {
      const at = path.join(dir, child.name);
      if (child.isSymbolicLink()) {
        const refused = refusedLinkOnPath(at, { below: dir });
        if (refused) return refused;
      }
      if (TARGET_FOLDERS.includes(rel) && (child.isDirectory() || child.isSymbolicLink())) {
        const main = refusedLinkOnPath(path.join(at, "main.rs"), { below: dir });
        if (main) return main;
      }
    }
  }
  return null;
}

/**
 * Why cargo is not started for the workspace whose Cargo.lock is in `dir`, or null when every path it would open on
 * its own was judged and is local, inside the project and reached through no refused link. The sentence completes
 * "`cargo tree` was not run: ...". Reads manifests (readManifestText: a link to a network path is not followed) and
 * lists the folders a `members` pattern names; opens nothing that was refused.
 */
export function cargoPathProblem(dir: string): string | null {
  const start = path.resolve(dir);
  const root = judgedRootOf(start);
  const shown = (p: string) => (path.relative(start, p) || ".").replace(/\\/g, "/");
  const queue: Array<{ manifest: string; inside: boolean }> = [];
  const seen = new Set<string>();
  const enqueue = (manifest: string, inside: boolean) => {
    const key = keyOf(manifest);
    if (seen.has(key)) return;
    seen.add(key);
    queue.push({ manifest, inside });
  };
  enqueue(path.join(start, "Cargo.toml"), true);
  const aboveStart = manifestsAbove(start);
  if (aboveStart === null) return tooDeep("the workspace's folder");
  for (const above of aboveStart) enqueue(above, within(root, above));
  let read = 0;
  const budget = { left: MAX_MEMBER_STEPS };
  while (queue.length > 0) {
    const { manifest, inside } = queue.shift()!;
    const name = shown(manifest);
    let text: string;
    try {
      text = readManifestText(manifest);
    } catch (error) {
      const code = (error as { code?: unknown }).code;
      // Not there: cargo stops at it with its own error and opens nothing through it.
      if (code === "ENOENT" || code === "ENOTDIR") continue;
      return `${name} could not be read (${error instanceof Error ? error.message.slice(0, 300) : "an error"}), so the paths cargo would open from it are not known`;
    }
    if (++read > MAX_CARGO_MANIFESTS) return `this workspace would load more than ${MAX_CARGO_MANIFESTS} Cargo manifests, more than this server judges before starting cargo`;
    const strings = tomlStringValues(text);
    if (!strings) return `${name} is not TOML this server reads for the paths cargo opens, so they are not known`;
    const base = path.dirname(manifest);
    // A package cargo loads looks for its workspace from its own folder up, to inherit `workspace = true` fields: a path
    // dependency that is no member opens every Cargo.toml between it and the root (review D, D1: `vendor/Cargo.toml` as a
    // link to a share, or naming one in `[workspace.dependencies]`, was opened unjudged). Each one inside is judged.
    if (inside) {
      const aboveBase = manifestsAbove(base);
      if (aboveBase === null) return tooDeep(name);
      for (const above of aboveBase) if (within(root, above)) enqueue(above, true);
    }
    // The lockfile cargo reads is the workspace ROOT's, and any manifest read here can be that root: one above the
    // lockfile's folder, or one a package's `workspace = "vendor/ws"` names. A root that is a package has its folder's
    // links judged below (packageLinkProblem); a virtual root had none judged, so a `Cargo.lock` there that is a link
    // to a share was followed by cargo (cloud review 2026-12-22, F2: cargo 1.97 stats and opens `<root>/Cargo.lock`
    // before anything else; in 6.7.2 too). Judged beside every manifest that is there, whatever it holds.
    const lockLink = refusedLinkOnPath(path.join(base, "Cargo.lock"), { below: base });
    if (lockLink) return `${shown(path.join(base, "Cargo.lock"))} is the lockfile cargo reads when ${name} is the workspace's root, so the workspace is not given to cargo: ${refusedLinkWords(lockLink)}`;
    // And what that lockfile itself names (N1).
    const lockSource = lockSourceProblem(path.join(base, "Cargo.lock"));
    if (lockSource) return `${shown(path.join(base, "Cargo.lock"))}, the lockfile cargo reads when ${name} is the workspace's root, ${lockSource}`;
    for (const { table, key, value } of strings) {
      const said = `"${value.slice(0, 200)}" (\`${key}\` in ${name})`;
      const pathKey = PATH_KEYS.has(key) && !TARGET_TABLES.test(table) && !METADATA_TABLES.test(table);
      // Any string spelled as a network or device path, whatever its key; a DOS device name only where cargo takes a path.
      const words = pathKey || NETWORK_SPELLING.test(value) ? notOpenedWords(stringReach(value)) : null;
      if (words) return `${said} ${words.replace("so it is not opened", "so cargo is not given it")}`;
      // cargo joins a target's name to `src/bin`, `examples`, `tests`, `benches` (in edition 2015 `src` too) and looks
      // there: `[[bin]] name = "../../vendor/l/x"` with `vendor/l` a link to a share connected (N6).
      if (key === "name" && TARGET_TABLES.test(table) && /[\\/]/.test(value)) return `${said} is a target's name that is a path, which cargo would look for: a target's name holds no separator`;
      if (!inside || !pathKey) continue;
      // Win32 drops a part's trailing dots and blanks, so cargo opens another folder than the one this reader judged (N2).
      if (value.split(/[\\/]+/).some(win32Drops)) return `${said} has a part that ends in a dot or a blank, which Windows drops, so the folder cargo would open is not the one named`;
      // cargo globs a member's whole path, the workspace's own folder included: in a folder named `w[o]rk`, `m` is `work/m` (N5).
      if ((key === "members" || key === "default-members") && /[*?[]/.test(base)) return `${said} is matched by cargo as a pattern together with the workspace's own folder, whose path holds a wildcard character (${base}), so the manifests cargo would load are not known`;
      if (absoluteAnywhere(value)) return `${said} is an absolute path, which cargo would open wherever it leads: only paths inside the project are given to cargo`;
      const literal = key === "members" || key === "default-members" ? value.split(/[*?[]/)[0] : value;
      const resolved = path.resolve(base, literal);
      if (!within(root, resolved)) return `${said} leads outside the project (${root}), which cargo would open: only paths inside the project are given to cargo`;
      const link = refusedLinkOnPath(resolved, { below: root });
      if (link) return `${said} is not given to cargo: ${refusedLinkWords(link)}`;
      if (key === "members" || key === "default-members") {
        const found = memberDirs(base, value, budget);
        if ("problem" in found) return `${said} ${found.problem}`;
        for (const d of found.dirs) {
          // A folder a pattern names past its first wildcard is judged as well (a link there is followed by cargo).
          const through = refusedLinkOnPath(d, { below: root });
          if (through) return `${said} is not given to cargo: ${refusedLinkWords(through)}`;
          enqueue(path.join(d, "Cargo.toml"), true);
        }
      } else enqueue(path.join(resolved, "Cargo.toml"), true);
    }
    // After the manifest's own paths, so a refused path it names is reported as that path.
    // `[project]` is the table's old name, which cargo still loads as a package (review D, D1).
    // Also for a manifest above the judged root: cargo reads each one above for its targets too, so a package there
    // whose `src` or `examples/x/main.rs` is a link to a share connected (N8).
    if (strings.some((s) => s.table === "package" || s.table === "project")) {
      const link = packageLinkProblem(base);
      if (link) return `${name} is a package whose folder cargo searches (its sources, examples, tests, benches, build script and readme), so it is not given to cargo: ${refusedLinkWords(link)}`;
    }
  }
  return null;
}
