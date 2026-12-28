// SPDX-License-Identifier: Apache-2.0
/**
 * The pins of one Python re-lock, checked together (fix round a1201, blind set: aider v0.40.0). The
 * plan put every row's pin into one `pip-compile ... --upgrade-package "x==v"` and pip refused it
 * ("conflicting dependencies"): litellm 1.100.4 requires newer openai and tiktoken than the compiled
 * file holds, and pip-compile keeps every pin it is not told to upgrade. Freed, pip then reported the
 * next conflict: streamlit 1.36.0 (kept) requires pillow<11, below the pillow 13.0.0 pin; freeing
 * streamlit outright let pip pick streamlit 1.8.0, a lowering.
 *
 * What each pinned (and each freed) release requires is read from PyPI (`requires_dist`), and what
 * requires each pin from the lock (`# via`, uv.lock edges), at the locked version. Then:
 * - a kept package a pin requires outside its locked version is freed, never below that version
 *   (`--upgrade-package "openai>=1.35.3"`); its newest release is read in turn;
 * - a kept package that requires a pin outside its target is freed when its newest release admits
 *   the pin, else the pin is held: it is not in the command and its rows are not counted fixed;
 * - two pins that exclude each other hold the one required.
 * A read that fails or a bound that is reached says so (incomplete), never assumes it resolves.
 */

import * as path from "node:path";
import { leavesMachine } from "../path-reach.js";
import { compiledRequiredBy, compiledRequirements, normalizePythonName } from "../live/lockfile-parsers-pygo.js";
import { isPrereleaseVersion } from "../live/osv-ranges.js";
import type { ReleaseMetadataSource } from "../live/release-metadata.js";
import { readTextFile } from "../live/text-file.js";
import { compareVersions } from "../live/version-compare.js";
import { pep440SpecAdmits } from "./dependency-check-versions.js";
import { withoutTail } from "../text-runs.js";

export interface PyRequirement {
  name: string;
  spec: string;
  conditional?: boolean;
}

export interface PyReaders {
  /** What `name@version` requires (PEP 503 names); null when it could not be read. */
  requires(name: string, version: string): Promise<PyRequirement[] | null>;
  /** The newest final release that is not yanked; null when it could not be read. */
  newest(name: string): Promise<string | null>;
}

export interface PyJointInput {
  /** name -> pinned version (PEP 503 names throughout). */
  pins: Map<string, string>;
  /** name -> version the lock holds now. */
  locked: Map<string, string>;
  /** The packages the lock says require `name` (not the project or an input file). */
  parents(name: string): readonly string[];
  /**
   * Packages a file the compile is built under pins exactly (`-r pip.txt` holding `certifi==2023.7.22`):
   * the compile cannot free them, so a pin that needs one moved is held. name -> why, in words.
   */
  fixed?: Map<string, string>;
}

export interface PyJoint {
  /** Kept packages to free, each no lower than its locked version (`at`): name -> why. */
  free: Map<string, { at: string; why: string }>;
  /** Pins left out of the command: name -> why. */
  held: Map<string, string>;
  /** Pins another moved release requires higher: name -> the lowest version it must reach, and why. */
  raised: Map<string, { to: string; why: string }>;
  incomplete: boolean;
  /** What was not read or not judged, when incomplete (the first few). */
  unread: string[];
}

/** go.mod-style bounds: requires_dist and release lists read for one re-lock. */
export const MAX_PY_READS = 120;
const MAX_ROUNDS = 6;

export async function pythonJointPins(input: PyJointInput, readers: PyReaders, budget = { left: MAX_PY_READS }): Promise<PyJoint> {
  const memo = new Map<string, Promise<unknown>>();
  const once = <T>(key: string, f: () => Promise<T | null>): Promise<T | null | undefined> => {
    let hit = memo.get(key) as Promise<T | null> | undefined;
    if (!hit) {
      if (budget.left <= 0) return Promise.resolve(undefined);
      budget.left--;
      hit = f().catch(() => null);
      memo.set(key, hit);
    }
    return hit;
  };
  const requires = (n: string, v: string) => once(`r\0${n}\0${v}`, () => readers.requires(n, v));
  const newest = (n: string) => once(`n\0${n}`, () => readers.newest(n));

  const held = new Map<string, string>();
  let raised = new Map<string, { to: string; why: string }>();
  let incomplete = false;
  const unread: string[] = [];
  const miss = (what: string) => {
    incomplete = true;
    if (unread.length < 3 && !unread.includes(what)) unread.push(what);
  };
  /** The spec excludes `v` only because `v` is below its lower bound: the package rises, nothing holds it. */
  const lowOnly = (spec: string, v: string) => {
    const f = specFloor(spec);
    return f !== null && compareVersions(v, f, "PyPI") < 0;
  };
  let moving = new Map<string, Move>();
  for (let round = 0; round < MAX_ROUNDS; round++) {
    const pins = new Map([...input.pins].filter(([n]) => !held.has(n)));
    moving = new Map([...pins].map(([n, v]) => [n, { use: v, floor: v, root: n, why: "" }]));
    raised = new Map();
    let heldNow = false;
    const hold = (n: string, why: string) => {
      if (!held.has(n) && pins.has(n)) {
        held.set(n, why);
        heldNow = true;
      }
    };
    /** How a pin reaches the package that cannot move: the first step of the chain. */
    const via = (m: Move, x: string) => (m.root === x ? "" : `${m.root} ${pins.get(m.root)} needs ${x} moved (${m.why}), but `);
    const queue = [...pins.keys()];
    while (queue.length > 0 && !heldNow) {
      const x = queue.shift()!;
      const m = moving.get(x)!;
      const reqs = await requires(x, m.use);
      if (!reqs) miss(`what ${x} ${m.use} requires`);
      // What the moved release requires of the rest.
      for (const r of reqs ?? []) {
        if (r.name === x || r.spec === "") continue;
        if (pins.has(r.name)) {
          const ok = pep440SpecAdmits(r.spec, pins.get(r.name)!);
          if (ok === null) miss(`${r.name}${r.spec}`);
          if (ok === false && !r.conditional && lowOnly(r.spec, pins.get(r.name)!)) {
            const to = specFloor(r.spec)!;
            const had = raised.get(r.name);
            if (!had || compareVersions(to, had.to, "PyPI") > 0) raised.set(r.name, { to, why: `${x} ${m.use} requires ${r.name}${r.spec}` });
          } else if (ok === false && !r.conditional) hold(m.root === x ? r.name : m.root, `${x} ${m.use} requires ${r.name}${r.spec}, which excludes ${pins.get(r.name)}`);
          continue;
        }
        const at = input.locked.get(r.name);
        if (at === undefined || moving.has(r.name)) continue;
        const ok = pep440SpecAdmits(r.spec, at);
        if (ok === null) miss(`${r.name}${r.spec}`);
        if (ok !== false) continue;
        const pinnedBy = input.fixed?.get(r.name);
        if (pinnedBy && !r.conditional) {
          hold(m.root, via(m, x) + `${x} ${m.use} requires ${r.name}${r.spec}, and ${pinnedBy}`);
          continue;
        }
        const top = await newest(r.name);
        if (!top) {
          miss(`the releases of ${r.name}`);
          continue;
        }
        const why = `${x} ${m.use}${m.use === input.pins.get(x) ? "" : " (its newest release)"} requires ${r.name}${r.spec}, and the lock holds ${at}`;
        moving.set(r.name, { use: top, floor: specFloor(r.spec) ?? at, root: m.root, why });
        queue.push(r.name);
      }
      // What holds the moved package: a locked package's requirement on it, below the version it must reach.
      for (const k of input.parents(x)) {
        const mk = moving.get(k);
        const kv = mk?.use ?? input.locked.get(k);
        if (kv === undefined) continue;
        const capOf = async (v: string) => {
          const q = await requires(k, v);
          if (!q) return undefined;
          // A requirement that wants it higher than its floor does not hold it: it rises further.
          const caps = q.filter((r) => r.name === x && !r.conditional && r.spec !== "" && !lowOnly(r.spec, m.floor));
          const verdicts = caps.map((r) => pep440SpecAdmits(r.spec, m.floor));
          if (verdicts.includes(null)) miss(`what ${k} ${v} requires of ${x}`);
          const i = verdicts.indexOf(false);
          return i < 0 ? null : caps[i].spec;
        };
        const cap = await capOf(kv);
        if (cap === undefined) miss(`what ${k} ${kv} requires`);
        if (!cap) continue;
        const need = `${k} ${kv} requires ${x}${cap}, which excludes ${x} ${m.floor}`;
        if (mk) {
          hold(m.root, via(m, x) + need);
          continue;
        }
        const kPinned = input.fixed?.get(k);
        if (kPinned) {
          hold(m.root, via(m, x) + `${need}, and ${kPinned}`);
          continue;
        }
        const top = await newest(k);
        const topCap = top ? await capOf(top) : undefined;
        if (!top || topCap === undefined) {
          miss(`the newest release of ${k}`);
          hold(m.root, via(m, x) + `${need}, and whether a later ${k} admits it was not read`);
          continue;
        }
        if (topCap !== null || compareVersions(top, kv, "PyPI") <= 0) {
          hold(m.root, via(m, x) + `${need}, and ${k}'s newest release ${top} does not admit it either`);
          continue;
        }
        moving.set(k, { use: top, floor: top, root: m.root, why: `${need}; ${k} ${top} admits it` });
        queue.push(k);
      }
    }
    if (!heldNow) break;
    if (round === MAX_ROUNDS - 1) miss("the pins after six rounds");
  }
  if (budget.left <= 0) miss(`more than ${MAX_PY_READS} PyPI reads`);
  const free = new Map<string, { at: string; why: string }>();
  for (const [n, m] of moving) if (!input.pins.has(n)) free.set(n, { at: input.locked.get(n)!, why: m.why });
  return { free, held, raised, incomplete, unread };
}

interface Move {
  /** The version whose requirements are read: the pin, or a freed package's newest release. */
  use: string;
  /** The lowest version it must reach. */
  floor: string;
  /** The pin it moves for: held when the move cannot be made. */
  root: string;
  why: string;
}

/** The lowest version a specifier's lower bound names (`>=`, `>`, `==`, `~=`), or null. */
export function specFloor(spec: string): string | null {
  let floor: string | null = null;
  for (const clause of spec.split(",")) {
    const m = /^\s*(>=|>|==|~=)\s*([0-9][0-9A-Za-z.+!-]*)\s*$/.exec(clause);
    if (m && !m[2].endsWith("*") && (floor === null || compareVersions(m[2], floor, "PyPI") > 0)) floor = m[2];
  }
  return floor;
}

/**
 * The newest release that is not withdrawn: a final one, or, for a package that publishes only
 * pre-releases (every opentelemetry-semantic-conventions release is a beta), the newest of those,
 * which is what pip and uv install for it. Null with no release left.
 */
export function newestRelease(releases: ReadonlyArray<{ version: string; withdrawn: unknown }>): string | null {
  const live = releases.filter((x) => x.withdrawn === null).map((x) => x.version);
  const finals = live.filter((v) => !isPrereleaseVersion(v, "PyPI"));
  return (finals.length > 0 ? finals : live).sort((a, b) => compareVersions(b, a, "PyPI"))[0] ?? null;
}

/** One re-lock the plan runs: the directory, its command head, and the pins every row there names. */
export interface PyRelock {
  dir: string;
  head: string;
  pins: Map<string, string>;
}

export interface PyRelockContext {
  pyJoint: (dir: string, head: string) => PyJoint | undefined;
  uvLockBroken: (dir: string) => string | null;
}

type Source = Pick<ReleaseMetadataSource, "getRequirements" | "getReleases">;

/**
 * Reads each re-lock's lockfile (the compiled requirements file the head writes, or uv.lock) and
 * checks its pins together; a uv.lock whose tables contradict their own file names is reported.
 */
export async function pythonRelocks(relocks: PyRelock[], root: string, source: Source | null | undefined, deadline: number): Promise<PyRelockContext> {
  const joint = new Map<string, PyJoint>();
  const broken = new Map<string, string | null>();
  const timed = async <T>(f: () => Promise<T | null>): Promise<T | null> => {
    const left = deadline - Date.now();
    if (left <= 0) return null;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<null>((resolve) => (timer = setTimeout(() => resolve(null), left)));
    const answer = await Promise.race([f().catch(() => null), late]);
    if (timer !== undefined) clearTimeout(timer);
    return answer;
  };
  const readers: PyReaders | null = source?.getRequirements
    ? {
        requires: (n, v) => timed(async () => {
          const r = await source.getRequirements!(n, v);
          return r.status === "ok" ? r.data.requirements.map((q) => ({ name: normalizePythonName(q.name), spec: q.spec, ...(q.conditional ? { conditional: true } : {}) })) : null;
        }),
        newest: (n) => timed(async () => {
          const r = await source.getReleases(n, []);
          if (r.status !== "ok") return null;
          return newestRelease(Object.values(r.data.releases));
        }),
      }
    : null;
  const budget = { left: MAX_PY_READS };
  for (const r of relocks) {
    const uv = r.head === "uv lock";
    const file = uv ? path.resolve(root, r.dir, "uv.lock") : outputFile(root, r.dir, r.head);
    let text: string | null = null;
    try {
      text = file ? readTextFile(file) : null;
    } catch {
      text = null;
    }
    if (uv) broken.set(r.dir, text === null ? null : uvLockContradiction(text));
    const pins = new Map([...r.pins].map(([n, v]) => [normalizePythonName(n), v]));
    // What the compile's input file and the files it includes (-r, -c) say of each pin (a1201 lane r3a).
    const inputs = uv ? null : compileInputs(root, r.dir, r.head);
    const inputHeld = new Map<string, string>();
    for (const [n, v] of pins) {
      const why = inputs?.excludes(n, v);
      if (why) inputHeld.set(n, why);
    }
    const key = `${r.dir}\0${r.head}`;
    if (text === null || !readers || (uv && broken.get(r.dir))) {
      if (inputHeld.size > 0) joint.set(key, { free: new Map(), held: inputHeld, raised: new Map(), incomplete: false, unread: [] });
      continue;
    }
    const lock = uv ? uvLockGraph(text) : compiledGraph(text);
    const rest = new Map([...pins].filter(([n]) => !inputHeld.has(n)));
    const j = await pythonJointPins({ pins: rest, locked: lock.locked, parents: lock.parents, ...(inputs ? { fixed: inputs.fixed } : {}) }, readers, budget);
    for (const [n, why] of inputHeld) j.held.set(n, why);
    joint.set(key, j);
  }
  return { pyJoint: (dir, head) => joint.get(`${dir}\0${head}`), uvLockBroken: (dir) => broken.get(dir) ?? null };
}

/** How many files one compile's input and its includes are read from, and how deep. */
const MAX_INPUT_FILES = 12;
const MAX_INPUT_DEPTH = 3;
const SAFE_LINE = /^[A-Za-z0-9._\-[\],<>=!~* ]{1,120}$/;
const SAFE_PATH = /^[A-Za-z0-9._/-]{1,200}$/;

interface InputLine {
  name: string;
  spec: string;
  file: string;
  line: number;
  text: string;
  /** The `-r` / `-c` line of the compile's own input that brought this file in; null for the input itself. */
  via: { file: string; line: number; text: string } | null;
  /** The file is pip-compile's or uv's own output (its header says so). */
  compiled: boolean;
}

/**
 * What a `pip-compile IN --output-file OUT` (or `uv pip compile IN -o OUT`) is built under: the
 * requirement lines of IN and of every file IN includes with `-r` / `-c` (resolved from the including
 * file's directory, as pip does). readthedocs 10.0.0 (a1201 blind set): testing.in says `yamale<3.0`,
 * so `--upgrade-package "yamale==3.0.8"` failed with ResolutionImpossible; deploy.in says `-r pip.txt`,
 * whose `certifi==2023.7.22` made the deploy re-compile fail the same way. A pin such a line excludes is
 * not a re-compile (`excludes`), and a package an included file pins exactly cannot be freed (`fixed`).
 */
export function compileInputs(root: string, dir: string, head: string): { excludes(name: string, version: string): string | null; fixed: Map<string, string> } | null {
  const m = /^(?:pip-compile|uv pip compile) (\S+) /.exec(head);
  if (!m) return null;
  const top = path.resolve(root);
  const relOf = (abs: string) => path.relative(top, abs).replace(/\\/g, "/");
  const shown = (p: string) => (SAFE_PATH.test(p) ? p : "an input file");
  const lines: InputLine[] = [];
  const seen = new Set<string>();
  const walk = (file: string, via: InputLine["via"], depth: number) => {
    const r = path.relative(top, file);
    if (seen.has(file) || seen.size >= MAX_INPUT_FILES || depth > MAX_INPUT_DEPTH || r.startsWith("..") || path.isAbsolute(r)) return;
    seen.add(file);
    let text: string;
    try {
      text = readTextFile(file);
    } catch {
      return;
    }
    const compiled = /autogenerated by (?:pip-compile|uv)/i.test(text.slice(0, 600));
    text.split(/\r?\n/).forEach((raw, i) => {
      const line = withoutTail(raw, /(?:^|\s)#/g).trim();
      if (!line) return;
      const inc = /^(?:-r|--requirement|-c|--constraint)(?:\s+|=)(\S+)$/.exec(line);
      if (inc) {
        walk(path.resolve(path.dirname(file), inc[1]), via ?? { file: relOf(file), line: i + 1, text: line }, depth + 1);
        return;
      }
      if (line.startsWith("-") || line.includes("://")) return;
      const req = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\s*\[[^\]]*\])?([^;\\]*)(?:(;)|\\?$)/.exec(line);
      // A line with an environment marker is not judged here.
      if (!req || req[3]) return;
      lines.push({ name: normalizePythonName(req[1]), spec: req[2].trim(), file: relOf(file), line: i + 1, text: line.replace(/(?<!\s)\s*\\$/, ""), via, compiled });
    });
  };
  walk(path.resolve(root, dir, m[1]), null, 0);
  const quote = (l: InputLine) => (SAFE_LINE.test(l.text) ? `\`${l.text}\`` : "a requirement");
  const fixed = new Map<string, string>();
  for (const l of lines) {
    const exact = /^===?\s*([0-9][0-9A-Za-z.+!-]*)$/.exec(l.spec);
    if (!exact || fixed.has(l.name)) continue;
    fixed.set(
      l.name,
      l.via
        ? `${shown(l.via.file)} builds this compile under ${shown(l.file)} (line ${l.via.line}), which pins ${quote(l)}, so this compile cannot move it`
        : `${shown(l.file)} line ${l.line} pins ${quote(l)}, so this compile cannot move it`,
    );
  }
  return {
    fixed,
    excludes(name, version) {
      for (const l of lines) {
        if (l.name !== name || l.spec === "" || pep440SpecAdmits(l.spec, version) !== false) continue;
        if (!l.via) {
          return `${shown(l.file)} line ${l.line} says ${quote(l)}, which excludes ${name} ${version}: a re-compile cannot move it past its own input file, so this is a hand edit of that line. It must admit ${version} (for example \`${name}>=${version}\`; check why it was capped first), then re-compile`;
        }
        const first = l.compiled ? `re-compile ${shown(l.file)} (from its own input) with this upgrade first, then this file` : `that line has to admit ${version} first, then re-compile`;
        return `${shown(l.via.file)} line ${l.via.line} (${SAFE_LINE.test(l.via.text) ? `\`${l.via.text}\`` : "an include"}) builds it under ${shown(l.file)}, which says ${quote(l)}, which excludes ${name} ${version}: ${first}`;
      }
      return null;
    },
  };
}

/**
 * The file a compile head writes (`--output-file out` / `-o out`), inside the project; null when it names none, or
 * one this server does not open. The head is text of a file in the project: `-o \\host\share\x` was resolved and
 * read, which made Windows connect to that host over SMB and sign in with the user's credentials (audit 2026-12-22,
 * the inventory of S1's class). A network or device path, and a path outside the project, are judged from the text,
 * before anything is opened.
 */
export function outputFile(root: string, dir: string, head: string): string | null {
  const out = /(?:--output-file|-o) (\S+)$/.exec(head)?.[1];
  // The text as written is judged too: on Windows the resolved path below implies it, elsewhere it is what pip reads.
  if (!out || leavesMachine(out)) return null;
  const file = path.resolve(root, dir, out);
  const rel = path.relative(path.resolve(root), file);
  return rel === "" || rel.startsWith("..") || path.isAbsolute(rel) || leavesMachine(file) ? null : file;
}

interface LockGraph {
  locked: Map<string, string>;
  parents: (name: string) => readonly string[];
}

function compiledGraph(text: string): LockGraph {
  const locked = new Map<string, string>();
  for (const m of text.matchAll(/^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]\n\r\u2028\u2029]*\])?==([^\s;\\]+)/gm)) locked.set(normalizePythonName(m[1]), m[2]);
  const compiled = compiledRequirements(text);
  return { locked, parents: (n) => (compiled ? compiledRequiredBy(compiled, n) : []) };
}

/** The `[[package]]` tables of a uv.lock: registry packages' versions, and which tables depend on which. */
function uvLockTables(text: string): Array<{ name: string; version: string; registry: boolean; deps: string[]; files: string[]; body: string }> {
  return text
    .split(/^\[\[package\]\]\s*$/m)
    .slice(1)
    .map((body) => {
      const name = normalizePythonName(/^name\s*=\s*"([^"]+)"/m.exec(body)?.[1] ?? "");
      const version = /^version\s*=\s*"([^"]+)"/m.exec(body)?.[1] ?? "";
      const registry = /^source\s*=\s*\{\s*registry\s*=/m.test(body);
      const deps = [...body.matchAll(/\{\s*name\s*=\s*"([^"]+)"/g)].map((m) => normalizePythonName(m[1]));
      const files = [...body.matchAll(/url\s*=\s*"([^"]+)"/g)].map((m) => decodeURIComponent(m[1].slice(m[1].lastIndexOf("/") + 1)));
      return { name, version, registry, deps, files, body };
    });
}

function uvLockGraph(text: string): LockGraph {
  const tables = uvLockTables(text).filter((t) => t.name);
  const locked = new Map(tables.filter((t) => t.registry && t.version).map((t) => [t.name, t.version]));
  return { locked, parents: (n) => tables.filter((t) => t.registry && t.name !== n && t.deps.includes(n)).map((t) => t.name) };
}

/**
 * A uv.lock table whose sdist or wheel file names another version than the table's own (mcp-servers
 * 2025.1.14 src/git: `mcp` 1.1.0 with the files of mcp 1.0.0): uv refuses the file ("inconsistent
 * version"). The first such table, in words; null when every file matches.
 */
export function uvLockContradiction(text: string): string | null {
  for (const t of uvLockTables(text)) {
    if (!t.registry || !t.version) continue;
    for (const f of t.files) {
      const m = /^([A-Za-z0-9][A-Za-z0-9._]*?)-(\d[^-]*?)(?:-.+\.whl|\.tar\.gz|\.zip|\.tar\.bz2)$/.exec(f);
      if (!m || normalizePythonName(m[1]) !== t.name) continue;
      if (compareVersions(m[2], t.version, "PyPI") !== 0) return `${t.name} ${t.version} lists the file ${f}, of ${t.name} ${m[2]}`;
    }
  }
  return null;
}
