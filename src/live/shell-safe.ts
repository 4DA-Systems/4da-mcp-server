// SPDX-License-Identifier: Apache-2.0
import * as fs from "node:fs";
import { projectReaddirSync } from "../project-fs.js";

/**
 * Which values may be spliced into a command an agent is told to run.
 *
 * Package names, installed versions, Cargo dependency keys and `[target.'cfg(...)']`
 * headers come from the scanned project's own files: a cloned repository controls
 * them. upgrade_planner put a Cargo.toml target header inside `--target "..."`,
 * where bash and PowerShell still expand `$(...)` and backticks, and a dependency
 * key unquoted after `--rename` (audit 6.2.5 C-1). A command is named only when
 * every spliced value is a plain token no shell (sh, bash, zsh, cmd.exe,
 * PowerShell) reads specially; otherwise the caller falls back to words.
 */

/** npm (scoped or not), crates.io and PyPI names: letters, digits, `.`, `_`, `-`; npm's `@scope/`. */
const PACKAGE_NAME = /^(?:@[A-Za-z0-9][A-Za-z0-9._-]*\/)?[A-Za-z0-9][A-Za-z0-9._-]*$/;
/** Go module paths: host/path segments of letters, digits, `.`, `_`, `~`, `-`. */
const GO_MODULE = /^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9._~-]+)*$/;
/** Versions as every supported ecosystem writes them: `1.2.3`, `v1.2.3`, `1.0.0-rc.1+build`, `2.0.0b1`. */
const VERSION = /^v?[0-9A-Za-z][0-9A-Za-z.+_-]*$/;
/** A Cargo target given as a plain triple (`x86_64-pc-windows-msvc`). */
const TARGET_TRIPLE = /^[A-Za-z0-9_.-]+$/;
/** A Cargo `cfg(...)` target with no string literals: `cfg(windows)`, `cfg(not(unix))`, `cfg(all(unix, target_pointer_width = 64))`. */
const CFG_PLAIN = /^cfg\([A-Za-z0-9_(), =]*\)$/;

export function isShellSafeName(name: string, ecosystem: string): boolean {
  return (ecosystem === "Go" ? GO_MODULE : PACKAGE_NAME).test(name) && name.length <= 214;
}

export function isShellSafeVersion(version: string): boolean {
  return VERSION.test(version) && version.length <= 128;
}

/**
 * A Cargo target header that can go inside double quotes on every shell. A `cfg` with a string
 * literal (`cfg(target_os = "linux")`) cannot: its quotes end the argument early. It is left to
 * the words, which was always the only correct answer for it.
 */
export function isShellSafeCargoTarget(target: string): boolean {
  return (TARGET_TRIPLE.test(target) || CFG_PLAIN.test(target)) && target.length <= 256;
}

// ---------------------------------------------------------------------------
// Directories (audit 2026-11-25 B-B1)
// ---------------------------------------------------------------------------

/**
 * Which directory names may be named as the directory a command runs in (audit 2026-11-25 B-B1,
 * reconsidered after the blind check). Assumed: an agent may paste the name unquoted
 * (`cd packages/web && npm ci`), or inside double quotes after `cd`, in bash, cmd.exe or
 * PowerShell. Refused is every character that executes, expands or opens a quote in either form:
 * `$` and backticks (bash and PowerShell substitution, also inside double quotes), `"` and `'`
 * (and the curly quotes U+2018-U+201F, which PowerShell reads as quotes), `%` (cmd expands it, also
 * quoted), `!` (cmd delayed expansion, bash history expansion), `\` (an escape in bash and
 * PowerShell), `;`, `&`, `|`, `<` and `>` (separators and redirects unquoted), `(` and `)`
 * (PowerShell runs an unquoted `(x86)` as a subexpression), `{` and `}` (a PowerShell script block),
 * `*`, `?`, `[` and `]` (wildcards: PowerShell's Set-Location expands them even inside double
 * quotes and bash unquoted, so `cd "web[1]"` lands in `web1`), `^` (cmd's escape: unquoted
 * `cd c^d` lands in `cd`), `:`
 * past a drive (PowerShell reads `a:b` as a drive), control, format and invisible characters and
 * any space but U+0020. At the start of the path only: `-` and the Unicode dashes (an option), `~`
 * (bash expands `~tmp` to a user's home), `#` (a comment unquoted) and a bare `@name` (PowerShell
 * splats `@name` unquoted; `@scope/pkg` is literal). Allowed: letters, marks, digits, spaces and
 * `. _ - + @ # ~ , =` inside the name. Each was tried beside a twin directory the shell could
 * resolve it to (`a,b` beside `a` and `b`, `a+b` beside `ab`, ...) in pwsh, bash and cmd, quoted
 * and unquoted: every quoted `cd` lands in the named directory; unquoted, a space (bash, pwsh) or
 * `,` (pwsh) makes the `cd` fail and stay where it was, never enter another directory.
 */
const REFUSED_CHAR = /[$`"'\\%!;&|<>(){}*?[\]^\u2018-\u201f\p{Cc}\p{Cf}\p{Zl}\p{Zp}\u00a0\u1680\u2000-\u200a\u202f\u205f\u3000\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\u{e0100}-\u{e01ef}]/u;
/** Refused as the first character of the path (after a drive or root). */
const REFUSED_FIRST = /^[-\u2010-\u2015\u2212~#]/u;
/** `text` without the slashes at its end (without the lookbehind the expression is tried from every slash of a run inside the text). */
const withoutEndSlashes = (text: string): string => text.replace(/(?<!\/)\/+$/, "");
/** A leading drive (`C:/`) or root (`/`): the one place `:` and an empty first segment are allowed. */
const DIR_ROOT = /^(?:[A-Za-z]:\/|\/)/;
const MAX_DIR_LENGTH = 1024;

/**
 * Whether `dir` (a project-relative directory as the plans write it, `/`-separated, or "." for the
 * root) may be named as the directory a command runs in; see REFUSED_CHAR for what is refused and
 * why. A directory that fails it comes from the repository and is named only escaped, in words
 * (unsafeDirLabel).
 */
export function isShellSafeDir(dir: string): boolean {
  if (dir === ".") return true;
  if (dir.length === 0 || dir.length > MAX_DIR_LENGTH) return false;
  const rest = dir.replace(DIR_ROOT, "");
  if (rest === "" || REFUSED_FIRST.test(rest) || REFUSED_CHAR.test(rest) || rest.includes(":")) return false;
  if (/^@[^/]*$/.test(rest)) return false;
  return rest.split("/").every((segment) => segment !== "");
}

/**
 * Whether a problem's "file" is a URL a requirements file includes (`-c https://.../constraints.txt`), named as a URL
 * and no directory: its host and path, the port taken off, are a plain path. Such a file is never a directory a
 * command runs in, and was named "[unsafe directory name, escaped: https\u003A//...]" in coverage.refused_includes
 * (audit 2026-12-22, F4). A URL with anything else in it stays escaped.
 */
export function isPlainUrlFile(file: string): boolean {
  const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]+)(\/[^?#]*)?$/.exec(file);
  if (!m) return false;
  const host = m[1].replace(/:\d{1,5}$/, "");
  return /^[A-Za-z0-9.-]+$/.test(host) && isShellSafeDir(withoutEndSlashes(`${host}${m[2] ?? ""}`));
}

const hex = (cp: number) => (cp > 0xffff ? `\\U${cp.toString(16).toUpperCase().padStart(8, "0")}` : `\\u${cp.toString(16).toUpperCase().padStart(4, "0")}`);

/**
 * How a directory is named in words: as it is when it is a plain path, otherwise escaped, every
 * refused character written as `\uXXXX`, inside a marker
 * (`[unsafe directory name, escaped: a\u0024\u0028PWN1\u0029]`). Pasted into any shell the label
 * expands nothing, runs nothing and is not a valid package name or option.
 */
export function unsafeDirLabel(dir: string): string {
  if (isShellSafeDir(dir)) return dir;
  const shown = dir.length > MAX_DIR_LENGTH ? dir.slice(0, MAX_DIR_LENGTH) : dir;
  let out = "";
  let first = true;
  for (const ch of shown) {
    // `@` is escaped wherever it stands in an unsafe name: after a space it would start a token.
    const refused = REFUSED_CHAR.test(ch) || ch === ":" || ch === "@" || (first && REFUSED_FIRST.test(ch));
    out += refused ? hex(ch.codePointAt(0)!) : ch;
    first = false;
  }
  return `[unsafe directory name, escaped: ${out}${dir.length > MAX_DIR_LENGTH ? "..." : ""}]`;
}

/** A name in the package / dependency-group grammar (PEP 503, PEP 735): letters and digits, with `.`, `_`, `-` inside. */
const PLAIN_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?$/;

export function isPlainName(name: string): boolean {
  return PLAIN_NAME.test(name);
}

/**
 * How a name from a repository's file that is not a plain name is said in words: every character
 * outside letters, digits, `.`, `_` and `-` written as `\uXXXX`, inside a marker
 * (`[dependency group whose name is not plain, escaped: dev\u0024\u0028x\u0029]`).
 */
export function escapedNameLabel(name: string, kind: string): string {
  const shown = name.length > 128 ? name.slice(0, 128) : name;
  let out = "";
  for (const ch of shown) out += /^[A-Za-z0-9._-]$/.test(ch) ? ch : hex(ch.codePointAt(0)!);
  return `[${kind} whose name is not plain, escaped: ${out}${name.length > 128 ? "..." : ""}]`;
}

/** The sentence a step in such a directory carries in place of its command. */
export function unsafeDirWords(dir: string): string {
  return `the directory ${unsafeDirLabel(dir)} has a name that is not safe to put in a command (it holds characters a shell reads as code, or starts with "-" or "@"), so no command or directory is named for it: handle that directory by hand, with its name quoted`;
}

/**
 * Keys whose strings are kept verbatim: commands (only ever named for a safe directory) and the
 * project's own root, which the caller chose and an agent passes back as project_path.
 */
const VERBATIM_KEYS = new Set(["command", "run", "installFix", "projectPath", "projectScope", "project_path", "project_root"]);
const NAME_START = /[\p{L}\p{N}._-]/u;

/**
 * Adds an unsafe directory to `out` with each of its unsafe ancestors (`packages/a$(x)` of `packages/a$(x)/sub` may be
 * named on its own). Ancestors longer than MAX_DIR_LENGTH are not listed: every one is unsafe, for its length, and
 * escapeUnsafeDirs knows them from the directory itself. Listed, those of one path of 80,000 characters are 1.6 GB.
 */
export function addUnsafeDir(out: Set<string>, dir: string): void {
  out.add(dir);
  for (let at = dir.indexOf("/"); at >= 0 && at <= MAX_DIR_LENGTH; at = dir.indexOf("/", at + 1)) {
    const prefix = dir.slice(0, at);
    if (prefix && !isShellSafeDir(prefix)) out.add(prefix);
  }
}

/** Whether `at` stands between the two halves of one character: no name starts or ends there. */
const insideCharacter = (text: string, at: number): boolean =>
  at > 0 && at < text.length && (text.charCodeAt(at) & 0xfc00) === 0xdc00 && (text.charCodeAt(at - 1) & 0xfc00) === 0xd800;

/** For each position of `text`, how many characters from there on are the first ones of `name` (the Z function: each is read once). */
function sharedFrom(name: string, text: string): Int32Array {
  const s = name.slice(0, text.length) + text;
  const from = s.length - text.length;
  const z = new Int32Array(s.length);
  for (let i = 1, l = 0, r = 0; i < s.length; i++) {
    let n = i < r ? Math.min(r - i, z[i - l]) : 0;
    while (i + n < s.length && s.charCodeAt(n) === s.charCodeAt(i + n)) n++;
    z[i] = n;
    if (i + n > r) [l, r] = [i, i + n];
  }
  return z.subarray(from).map((n) => Math.min(n, from));
}

/** An unsafe directory as an answer may spell it (with `/` or with `\`), and the directory. */
interface DirSpelling {
  spelling: string;
  dir: string;
  /** Longer than MAX_DIR_LENGTH: its ancestors longer than this are names too (none when it is no such directory). */
  ancestorsPast: number;
}

/**
 * `text` with every name of `names` that starts a word in it replaced by its label, the longest name first, in one pass.
 *
 * The names are looked up in a sorted list, narrowed to those the text goes on with, so a position costs what it shares
 * with a name and no more. It was one regular expression of every name and every ancestor of it: a requirements file with `-r a/a/a/...`
 * of 8,000 characters held each of four tools for 4 to 8 s, and at 12,000 the expression was refused after 21 s (the
 * sweep of long lines, 2026-12-28; in 6.7.2 too). Past MAX_DIR_LENGTH characters what a name shares with the text is
 * read for the whole text at once (sharedFrom), so a run of one character is not read again from each of its places.
 */
function namesReplaced(names: DirSpelling[]): (text: string) => string {
  const sorted = [...names].sort((a, b) => (a.spelling < b.spelling ? -1 : a.spelling > b.spelling ? 1 : 0));
  const starts = new Set(sorted.map((n) => n.spelling.charCodeAt(0)));
  const labels = new Map<string, string>();
  const labelOf = (dir: string): string => {
    let label = labels.get(dir);
    if (label === undefined) labels.set(dir, (label = unsafeDirLabel(dir)));
    return label;
  };
  // A name unsafe only as a whole path (a bare `@scope`) is plain as the start of a longer one
  // (`@scope/pkg`): matched only where no path segment follows it.
  const wholeOnly = new Map<DirSpelling, boolean>();
  const isWholeOnly = (n: DirSpelling): boolean => {
    let whole = wholeOnly.get(n);
    if (whole === undefined) wholeOnly.set(n, (whole = isShellSafeDir(`${n.spelling.replace(/\\/g, "/")}/x`)));
    return whole;
  };
  /** How many characters all names of [lo, hi) begin with (the first and the last of a sorted list decide it), up to MAX_DIR_LENGTH. */
  const common = new Map<number, number>();
  const commonOf = (lo: number, hi: number, from: number): number => {
    const key = lo * (sorted.length + 1) + hi;
    let n = common.get(key);
    if (n === undefined) {
      const [a, b] = [sorted[lo].spelling, sorted[hi - 1].spelling];
      const most = Math.min(a.length, b.length, MAX_DIR_LENGTH);
      for (n = from; n < most && a.charCodeAt(n) === b.charCodeAt(n); ) n++;
      common.set(key, n);
    }
    return n;
  };
  /** The first name in [lo, hi) whose character at `depth` is `code` or later (a name that ends there comes first). */
  const firstFrom = (lo: number, hi: number, depth: number, code: number): number => {
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if (sorted[mid].spelling.length > depth && sorted[mid].spelling.charCodeAt(depth) >= code) hi = mid;
      else lo = mid + 1;
    }
    return lo;
  };
  return (text) => {
    // For each long name this text has shared MAX_DIR_LENGTH characters with: what it shares from each position, and the ancestor at or before each length.
    const long = new Map<DirSpelling, { shared: Int32Array; ancestor: Int32Array }>();
    const longOf = (n: DirSpelling) => {
      let l = long.get(n);
      if (!l) {
        const ancestor = new Int32Array(Math.min(n.dir.length, text.length) + 1);
        for (let i = 1; i < ancestor.length; i++) ancestor[i] = i === n.dir.length || (i > n.ancestorsPast && n.dir[i] === "/") ? i : ancestor[i - 1];
        long.set(n, (l = { shared: sharedFrom(n.spelling, text), ancestor }));
      }
      return l;
    };
    let out = "";
    let done = 0;
    for (let p = 0; p < text.length; p++) {
      if (!starts.has(text.charCodeAt(p)) || insideCharacter(text, p)) continue;
      if (p > 0 && NAME_START.test(text.slice(insideCharacter(text, p - 1) ? p - 2 : p - 1, p))) continue;
      let [lo, hi, length, dir] = [0, sorted.length, 0, ""];
      for (let depth = 0; lo < hi; ) {
        // The names of [lo, hi) all begin with the text's characters from p to p + depth, and share those up to `shared`.
        const n = sorted[lo];
        const shared = commonOf(lo, hi, depth);
        if (shared > depth && !text.startsWith(n.spelling.slice(depth, shared), p + depth)) break;
        depth = shared;
        if (n.spelling.length === depth) {
          const next = text[p + depth];
          if (!insideCharacter(text, p + depth) && !((next === "/" || next === "\\") && isWholeOnly(n))) [length, dir] = [depth, n.dir];
          lo++;
          continue;
        }
        if (depth === MAX_DIR_LENGTH) {
          for (let k = lo; k < hi; k++) {
            const { shared: sharedAt, ancestor } = longOf(sorted[k]);
            const reaches = ancestor[sharedAt[p]];
            if (reaches > length && !insideCharacter(text, p + reaches)) [length, dir] = [reaches, sorted[k].dir];
          }
          break;
        }
        if (p + depth >= text.length) break;
        const code = text.charCodeAt(p + depth);
        lo = firstFrom(lo, hi, depth, code);
        hi = firstFrom(lo, hi, depth, code + 1);
      }
      if (length === 0) continue;
      out += text.slice(done, p) + labelOf(dir);
      done = p + length;
      p = done - 1;
    }
    return done === 0 ? text : out + text.slice(done);
  };
}

/**
 * `value` (a tool result) with every unsafe directory in `dirs` named by its label wherever it
 * appears in prose: outside command fields and outside `backtick` spans (a span is a command;
 * a directory name holding a backtick is rewritten everywhere but command fields, since no
 * command the server writes holds one). A match must start a word (not follow a letter, digit,
 * `.`, `_` or `-`). Both `/` and `\` spellings are matched; longest first, in one pass. The ancestors of a
 * directory longer than MAX_DIR_LENGTH that are longer than that too count as in `dirs` (addUnsafeDir).
 */
export function escapeUnsafeDirs<T>(value: T, dirs: Iterable<string>, opts: { verbatim?: Iterable<string> } = {}): T {
  const verbatim = new Set([...VERBATIM_KEYS, ...(opts.verbatim ?? [])]);
  const unsafe = [...new Set([...dirs].filter((d) => !isShellSafeDir(d) && d.length > 0))];
  if (unsafe.length === 0) return value;
  const spellings = new Map<string, DirSpelling>();
  const add = (dir: string, ancestorsPast: number) => {
    spellings.set(dir, { spelling: dir, dir, ancestorsPast });
    const windows = dir.replace(/\//g, "\\");
    if (windows !== dir) spellings.set(windows, { spelling: windows, dir, ancestorsPast });
  };
  for (const d of unsafe) {
    const tick = d.length > MAX_DIR_LENGTH ? d.indexOf("`") : -1;
    add(d, Math.max(MAX_DIR_LENGTH, tick));
    // The long ancestors that hold no backtick are kept in a span, as every name without one is.
    const before = tick < 0 ? -1 : d.lastIndexOf("/", tick);
    if (before > MAX_DIR_LENGTH && !spellings.has(d.slice(0, before))) add(d.slice(0, before), MAX_DIR_LENGTH);
  }
  const replacing = (ticked: boolean) => {
    const list = [...spellings.values()].filter((n) => n.spelling.includes("`") === ticked);
    return list.length > 0 ? namesReplaced(list) : null;
  };
  const all = replacing(true);
  const outside = replacing(false);
  const rewrite = (text: string): string => {
    let s = all ? all(text) : text;
    if (outside && s.length > 0) s = s.split(/(`[^`\n]*`)/).map((part, i) => (i % 2 === 1 ? part : outside(part))).join("");
    return s;
  };
  const walk = (v: unknown, key: string | null): unknown => {
    // A `dir` that is a plain path is a command's directory: kept exactly (an unsafe one is rewritten).
    if (typeof v === "string") return key !== null && (verbatim.has(key) || (key === "dir" && isShellSafeDir(v))) ? v : rewrite(v);
    if (Array.isArray(v)) return v.map((x) => walk(x, key));
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) out[k] = walk(x, k);
      return out;
    }
    return v;
  };
  return walk(value, null) as T;
}

/** The parts of the live layer liveUnsafeDirs reads (all optional: a test's stand-in may lack some). */
export interface UnsafeDirSources {
  getProjectRoot?(): string | null;
  getResolvedDeps?(): ReadonlyArray<{ sourceDirs?: string[] }>;
  getAuditDeps?(): ReadonlyArray<{ sourceDirs?: string[] }>;
  getInstallDrift?(): ReadonlyArray<{ dir: string }>;
  getLockfileProblems?(): ReadonlyArray<{ file: string }>;
  getVulnerabilities?(): { vulnerabilities: ReadonlyArray<{ sourceDirs?: string[]; platformInactiveDirs?: string[] }> } | null;
  getDiscovery?(): { skipped?: ReadonlyArray<{ path: string }>; notCovered?: ReadonlyArray<{ path: string }>; unlockedManifests?: ReadonlyArray<{ path: string }> } | null;
}

/**
 * Every project-relative directory of the live layer's dependency set whose name is not a plain
 * path (with its unsafe ancestors), for escapeUnsafeDirs over a tool's whole answer (audit
 * 2026-11-25 review: the briefing's `advisories[].action` and dependency_health named them raw).
 */
export function liveUnsafeDirs(intel: UnsafeDirSources | null | undefined, rootOverride?: string | null): Set<string> {
  const out = new Set<string>();
  if (!intel) return out;
  const call = <R>(f: () => R | undefined): R | undefined => {
    try {
      return f();
    } catch {
      return undefined;
    }
  };
  const norm = (p: string) => withoutEndSlashes(p.replace(/\\/g, "/"));
  const root = norm(rootOverride ?? call(() => intel.getProjectRoot?.()) ?? "");
  // A directory is judged once: 20 lockfiles of 185,000 entries name a few directories millions of
  // times, and judging each again held dependency_health for 5-9 s (audit 2026-11-25, F-M1).
  const seenAbsolute = new Set<string>();
  const seenRelative = new Set<string>();
  const add = (dir: string | undefined, relativeAlready = false) => {
    if (!dir) return;
    const seen = relativeAlready ? seenRelative : seenAbsolute;
    if (seen.has(dir)) return;
    seen.add(dir);
    let rel = norm(dir);
    if (!relativeAlready && root) {
      if (rel.toLowerCase() === root.toLowerCase()) return;
      if (rel.toLowerCase().startsWith(`${root.toLowerCase()}/`)) rel = rel.slice(root.length + 1);
    }
    if (rel === "" || rel === "." || isShellSafeDir(rel)) return;
    addUnsafeDir(out, rel);
  };
  const dirOf = (file: string) => norm(file).replace(/\/[^/]*$/, "");
  for (const deps of [call(() => intel.getResolvedDeps?.()) ?? [], call(() => intel.getAuditDeps?.()) ?? []]) for (const d of deps) for (const s of d.sourceDirs ?? []) add(s);
  for (const v of call(() => intel.getVulnerabilities?.())?.vulnerabilities ?? []) for (const s of [...(v.sourceDirs ?? []), ...(v.platformInactiveDirs ?? [])]) add(s);
  for (const r of call(() => intel.getInstallDrift?.()) ?? []) add(r.dir);
  for (const p of call(() => intel.getLockfileProblems?.()) ?? []) if (!isPlainUrlFile(p.file)) add(dirOf(p.file));
  // Workspace members, go.work and Cargo members are named from manifests the live layer does not
  // list by directory: the project's own directories with unsafe names are read from disk too.
  if (root) for (const d of unsafeDirsOnDisk(root)) add(d, true);
  const discovery = call(() => intel.getDiscovery?.());
  for (const s of [...(discovery?.skipped ?? []), ...(discovery?.notCovered ?? []), ...(discovery?.unlockedManifests ?? [])]) {
    const d = dirOf(s.path);
    if (d !== norm(s.path)) add(d, true);
  }
  return out;
}

/** Directories never descended into when looking for unsafe names: installs, builds, VCS data. */
const SKIP_DIRS = new Set(["node_modules", ".git", ".hg", ".svn", "target", ".venv", "venv", "__pycache__", ".tox", "vendor", ".yarn", ".pnpm-store"]);

/**
 * The project-relative directories under `root` whose names are not plain paths, read from disk:
 * breadth first, at most 8 levels and 20,000 directories, within 500 ms, never through a link and
 * never into an unsafe directory (everything under it is named through it).
 */
function unsafeDirsOnDisk(root: string): string[] {
  const out: string[] = [];
  const deadline = Date.now() + 500;
  let queue: string[] = [""];
  let seen = 0;
  for (let depth = 0; depth < 8 && queue.length > 0; depth++) {
    const next: string[] = [];
    for (const rel of queue) {
      if (Date.now() > deadline || seen > 20_000) return out;
      let entries: fs.Dirent[];
      try {
        entries = projectReaddirSync(rel === "" ? root : `${root}/${rel}`, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const e of entries) {
        if (!e.isDirectory() || SKIP_DIRS.has(e.name)) continue;
        seen++;
        const child = rel === "" ? e.name : `${rel}/${e.name}`;
        if (!isShellSafeDir(child)) out.push(child);
        // Below a name unsafe only on its own (a bare `@scope`), the longer paths are plain: read on.
        if (isShellSafeDir(`${child}/x`)) next.push(child);
      }
    }
    queue = next;
  }
  return out;
}
