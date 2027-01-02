// SPDX-License-Identifier: Apache-2.0
/**
 * Python and Go transitive copies: who requires them, with which requirement, and whether a
 * lockfile refresh reaches the fix (audit 2026-11-11, a2 finding 10). Every PyPI and Go transitive
 * fix was "waiting on upstream" with no step: Django 3.2 requires `sqlparse>=0.2.2` and requests
 * 2.25.0 `certifi>=2017.4.17`, so a refresh reaches certifi's fix; Go's `// indirect` modules have
 * no upper bounds at all.
 *
 * PyPI: the parents and their requirements are read from the lockfile where it records them
 * (poetry.lock `[package.dependencies]`; the root's `requires-dist` in uv.lock), else from the
 * parent release's own `requires_dist` on PyPI (uv.lock and compiled requirements files name the
 * parents only). A refresh is claimed only when every parent's requirement admits the fix, the
 * newest release they all admit is clean, and the fix supports the project's lowest Python
 * (sqlparse 0.6.0 requires Python >= 3.10: a `^3.8` lock keeps 0.5.x, whatever the parents say).
 * Pipfile.lock and pdm.lock are not read for this (no parent graph; no verified command): the
 * conservative label stays.
 *
 * Go: minimal version selection takes the highest version any module requires and no `require`
 * sets an upper bound, so `go get module@vX` then `go mod tidy` raises an indirect requirement with
 * no parent moving, unless go.mod replaces or excludes that module (then nothing is claimed).
 */

import * as path from "node:path";
import { pep440SpecAdmits } from "../tools/dependency-check-versions.js";
import { compiledRequiredBy, goWorkFor, normalizePythonName, parseGoMod, withoutGoComment } from "./lockfile-parsers-pygo.js";
import { requirementFilesOf, requirementsRead } from "./requirements-read.js";
import { isShellSafeName, isShellSafeVersion } from "./shell-safe.js";
import { callMemo } from "../call-budget.js";
import { readTextFile } from "./text-file.js";
import { compareVersions } from "./version-compare.js";
import { pushTo } from "./push-to.js";
import { versionTooLong } from "./release-length.js";
import { between, betweenAll } from "../text-runs.js";

export type PythonLockFormat = "poetry" | "uv" | "compiled";

export interface PythonParent {
  parent: string;
  /** Null for the project itself. */
  parentVersion: string | null;
  /** The requirement(s) as the lockfile records them, PEP 440 ("" = any version); null when it records none (read from PyPI). */
  specs: string[] | null;
  /**
   * True when a requirement applies only under an environment marker (`python_version < "3.8"`, a
   * poetry `markers` / `python` entry): the parent then requires different things on different
   * Pythons, and a verdict is taken only when every branch admits the fix.
   */
  gated?: boolean;
}

export interface PythonParents {
  format: PythonLockFormat;
  /** The file the edges came from. */
  file: string;
  edges: PythonParent[];
  /** The Python versions the project supports, PEP 440, when the lockfile says (uv `requires-python`, poetry `python-versions`). */
  projectPython: string | null;
}

/** A lockfile or requirements file, read once per tool call (callMemo): every finding's parents are looked up in it. */
function read(file: string): string | null {
  return callMemo(`pygo-parents-read:${file}`, () => {
    try {
      return readTextFile(file);
    } catch {
      return null;
    }
  });
}

/** `[[package]]` tables, each with every sub-table that follows it. */
function packageBlocks(content: string): string[] {
  return content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1);
}

function headField(block: string, key: string): string | null {
  const body = block.split(/^\[/m)[0];
  return new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m").exec(body)?.[1] ?? null;
}

/**
 * Poetry's own constraint syntax, as poetry.lock and pyproject `python = ...` write it, in PEP 440:
 * `^3.8` -> `>=3.8,<4.0`, `~3.8` -> `>=3.8,<3.9`, `*` -> "" (any), a bare version -> `==`.
 * PEP 440 clauses pass through. Null when a clause cannot be read.
 */
export function poetryToPep440(spec: string): string | null {
  const out: string[] = [];
  // Clauses are comma- or space-separated (">=3.9 <4.0"); "||" alternatives are not read.
  if (spec.includes("|")) return null;
  // A run of blanks is tried from its first one only (the lookbehind): from each of them, a `version` with 40,000
  // blanks in it held upgrade_planner for 6 s (the sweep of long lines, 2026-12-28; in 6.7.2 too).
  for (const raw of spec.split(",").flatMap((part) => part.trim().split(/(?<!\s)\s+(?=[<>=!~^])/))) {
    const c = raw.trim();
    if (c === "" || c === "*") continue;
    const caret = /^\^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(c);
    const tilde = /^~(?!=)\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?$/.exec(c);
    if (caret) {
      const [maj, min, pat] = [Number(caret[1]), caret[2] === undefined ? null : Number(caret[2]), caret[3] === undefined ? null : Number(caret[3])];
      const floor = [maj, min ?? 0, pat ?? 0].join(".");
      const ceil = maj > 0 || min === null ? `${maj + 1}.0` : min > 0 || pat === null ? `0.${min + 1}` : `0.0.${(pat ?? 0) + 1}`;
      out.push(`>=${floor}`, `<${ceil}`);
    } else if (tilde) {
      const [maj, min] = [Number(tilde[1]), tilde[2] === undefined ? null : Number(tilde[2])];
      out.push(`>=${[maj, min ?? 0, tilde[3] ?? 0].join(".")}`, min === null ? `<${maj + 1}.0` : `<${maj}.${min + 1}`);
    } else if (/^\d[\w.!+]*(?:\.\*)?$/.test(c)) {
      // "3.11" and "3.11.*" are that version, or that series.
      out.push(`==${c}`);
    } else if (/^(===|~=|==|!=|>=|<=|>|<)\s*\S+$/.test(c)) {
      out.push(c.replace(/\s+/g, ""));
    } else {
      return null;
    }
  }
  return out.join(",");
}

/** Whether a PEP 440 specifier admits a version ("" admits every one); null when unreadable. */
export function pythonSpecAdmits(spec: string, version: string): boolean | null {
  const s = spec.replace(/^\(|\)$/g, "").trim();
  if (s === "" || s === "*") return true;
  return pep440SpecAdmits(s, version);
}

/**
 * One PEP 508 requirement string (`idna (<3,>=2.5)`, `certifi>=2017.4.17`,
 * `PySocks (!=1.5.7,>=1.5.6) ; extra == 'socks'`): its normalised name, specifier, and whether a
 * marker gates it behind an extra. Null when it is not one.
 */
export function parsePep508(requirement: string): { name: string; spec: string; extra: boolean; marker: boolean } | null {
  const [head, marker = ""] = requirement.split(";");
  const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\s*\[[^\]]*\])?\s*(?!\s)(.*)$/.exec(head);
  if (!m) return null;
  if (m[2].trim().startsWith("@")) return null; // a direct URL reference: no specifier to read
  const spec = m[2].trim().replace(/^\(\s*/, "").replace(/(?<!\s)\s*\)$/, "").replace(/\s+/g, "");
  return { name: normalizePythonName(m[1]), spec, extra: /\bextra\s*==/.test(marker), marker: ENV_MARKER.test(marker) };
}

/** An environment marker other than `extra`: the requirement holds on some interpreters or platforms only. */
const ENV_MARKER = /\b(?:python_version|python_full_version|sys_platform|platform_\w+|os_name|implementation_\w+)\b/;

/** The specifiers a parent's `requires_dist` puts on `name`: the unconditional ones, else the extra-gated ones (the lock shows the edge, so the extra is on). */
export function requirementsOn(requiresDist: string[], name: string): string[] {
  return requirementsOnGated(requiresDist, name).specs;
}

/** requirementsOn, and whether any of those specifiers holds under an environment marker only. */
export function requirementsOnGated(requiresDist: string[], name: string): { specs: string[]; gated: boolean } {
  const want = normalizePythonName(name);
  const all = requiresDist.map(parsePep508).filter((r): r is NonNullable<ReturnType<typeof parsePep508>> => r !== null && r.name === want);
  const plain = all.filter((r) => !r.extra);
  const chosen = plain.length > 0 ? plain : all;
  return { specs: chosen.map((r) => r.spec), gated: chosen.some((r) => r.marker) };
}

/** Appends to the list kept under `key`. */
function addTo<V>(map: Map<string, V[]>, key: string, value: V): void {
  const list = map.get(key);
  if (list) list.push(value);
  else map.set(key, [value]);
}

/**
 * A `[package.dependencies]` table cut before each line that begins with a key's first character and holds a `=`.
 * The next `=` and the next line feed are looked for once each: a lone carriage return starts a line too, so of a line
 * of `a` and carriage returns with no `=` one expression read the rest again from every one of them.
 */
export function poetryEntries(table: string): string[] {
  const out: string[] = [];
  let [from, equals, lineFeed] = [0, -1, -1];
  for (const { index: at } of table.matchAll(/^[A-Za-z0-9"']/gm)) {
    if (equals < at) equals = (table.indexOf("=", at) + 1 || Infinity) - 1;
    if (lineFeed < at) lineFeed = (table.indexOf("\n", at) + 1 || Infinity) - 1;
    if (at === 0 || equals === Infinity || equals > lineFeed) continue;
    out.push(table.slice(from, at));
    from = at;
  }
  return [...out, table.slice(from)];
}

/** poetry.lock, by required package: each package whose `[package.dependencies]` names it, with the requirement it records. */
function poetryEdges(blocks: readonly LockedPackage[]): Map<string, PythonParent[]> {
  const out = new Map<string, PythonParent[]>();
  for (const { text: block, name: parent, version } of blocks) {
    if (!parent || !version) continue;
    const table = /^\[package\.dependencies\][ \t\r]*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1];
    if (!table) continue;
    // One entry per key: `x = ">=1"`, `x = {version = ">=1", markers = "..."}`, or an array of those (possibly over lines).
    for (const entry of poetryEntries(table)) {
      const eq = entry.indexOf("=");
      if (eq < 0) continue;
      const key = entry.slice(0, eq).trim().replace(/^["']|["']$/g, "");
      const value = entry.slice(eq + 1).trim();
      const quoted = /^"([^"]*)"/.exec(value)?.[1];
      const versions = quoted !== undefined ? [quoted] : [...value.matchAll(/\bversion\s*=\s*"([^"]*)"/g)].map((x) => x[1]);
      const specs = versions.map(poetryToPep440);
      // An array of entries, or one carrying `markers` / `python`, applies per environment.
      const gated = quoted === undefined && (versions.length > 1 || /\b(?:markers|python)\s*=/.test(value));
      addTo(out, normalizePythonName(key), { parent: normalizePythonName(parent), parentVersion: versionTooLong(version) ? null : version, specs: specs.some((s) => s === null) || specs.length === 0 ? null : (specs as string[]), ...(gated ? { gated: true } : {}) });
    }
  }
  return out;
}

/** What one uv.lock package says of one it requires: the entries that name no version, the versions the others name, and the root's specifiers. */
interface UvEdge {
  parent: string;
  parentVersion: string | null;
  local: boolean;
  anyVersion: boolean;
  versions: Set<string>;
  specs: string[];
  gated: boolean;
}

/**
 * The `{ name = "x", ... }` entries of a uv.lock table: the name, and what stands between it and the closing brace.
 * With no brace left to close one, none after it is closed either: one expression for the whole entry looked for the
 * brace again from every `{ name = "x"` of a line that closes none.
 */
export function* uvEntries(block: string): Generator<{ name: string; rest: string }> {
  const head = /\{\s*name\s*=\s*"([^"]+)"/g;
  for (let m = head.exec(block); m; m = head.exec(block)) {
    const close = block.indexOf("}", head.lastIndex);
    if (close < 0) return;
    yield { name: m[1], rest: block.slice(head.lastIndex, close) };
    head.lastIndex = close + 1;
  }
}

/** uv.lock, by required package: each package that lists it, and the root's own `requires-dist` specifiers. */
function uvEdges(blocks: readonly LockedPackage[]): Map<string, UvEdge[]> {
  const out = new Map<string, UvEdge[]>();
  for (const { text: block, name: parent, version } of blocks) {
    if (!parent) continue;
    const local = /^source\s*=\s*\{\s*(editable|virtual|directory)\s*=/m.test(block.split(/^\[/m)[0]);
    const parentVersion = local || versionTooLong(version) ? null : version;
    if (!local && !parentVersion) continue;
    const of = new Map<string, UvEdge>();
    for (const t of uvEntries(block)) {
      const child = normalizePythonName(t.name);
      let edge = of.get(child);
      if (!edge) of.set(child, (edge = { parent: normalizePythonName(parent), parentVersion, local, anyVersion: false, versions: new Set(), specs: [], gated: false }));
      const marker = /\bmarker\s*=\s*"([^"]*)"/.exec(t.rest)?.[1] ?? "";
      if (ENV_MARKER.test(marker)) edge.gated = true;
      const pinned = /\bversion\s*=\s*"([^"]*)"/.exec(t.rest)?.[1];
      const specifier = /\bspecifier\s*=\s*"([^"]*)"/.exec(t.rest)?.[1];
      if (specifier !== undefined) edge.specs.push(specifier);
      else if (pinned === undefined) edge.anyVersion = true;
      else edge.versions.add(pinned);
    }
    for (const [child, edge] of of) addTo(out, child, edge);
  }
  return out;
}

/** uv.lock: the packages that require `name` at `version` (uv names one when it locks several). */
function uvParents(edges: Map<string, UvEdge[]>, name: string, version: string): PythonParent[] {
  return (edges.get(normalizePythonName(name)) ?? [])
    .filter((e) => e.anyVersion || e.versions.has(version) || e.specs.length > 0)
    .map((e) => ({ parent: e.parent, parentVersion: e.parentVersion, specs: e.specs.length > 0 ? [...e.specs] : e.local ? [""] : null, ...(e.gated ? { gated: true } : {}) }));
}

/** One `[[package]]` table with its sub-tables, and the name and version its head states. */
interface LockedPackage {
  text: string;
  name: string | null;
  version: string | null;
}

/**
 * A poetry.lock or uv.lock as one tool call reads it: split into its packages once, each question
 * answered from an index. Every vulnerable copy asked for its parents, and each time the whole file
 * was split again: a plan of 30,000 vulnerable poetry.lock packages answered nothing for 390 s
 * (audit 2026-12-27, D1).
 */
class PythonLock {
  private readonly blocks: LockedPackage[];
  private readonly named = new Map<string, LockedPackage[]>();
  private poetry: Map<string, PythonParent[]> | null = null;
  private uv: { edges: Map<string, UvEdge[]>; manifest: Set<string>; python: string | null } | null = null;
  private poetryPython: { value: string | null } | null = null;

  constructor(private readonly content: string) {
    this.blocks = packageBlocks(content).map((text) => ({ text, name: headField(text, "name"), version: headField(text, "version") }));
    for (const b of this.blocks) addTo(this.named, normalizePythonName(b.name ?? ""), b);
  }

  /** The tables of `name`, in the file's order. */
  of(name: string): readonly LockedPackage[] {
    return this.named.get(normalizePythonName(name)) ?? [];
  }

  poetryParents(name: string): PythonParent[] {
    return ((this.poetry ??= poetryEdges(this.blocks)).get(normalizePythonName(name)) ?? []).map((e) => ({ ...e, specs: e.specs && [...e.specs] }));
  }

  /** The Python versions a poetry.lock's metadata states, PEP 440. */
  poetryPythons(): string | null {
    if (!this.poetryPython) {
      // (From the first `[metadata]` only: what follows a later one follows it too.)
      const metadata = this.content.search(/^\[metadata\]/m);
      const python = metadata < 0 ? undefined : /^python-versions\s*=\s*"([^"]*)"/m.exec(this.content.slice(metadata))?.[1];
      this.poetryPython = { value: python ? poetryToPep440(python) : null };
    }
    return this.poetryPython.value;
  }

  uvLock(): { edges: Map<string, UvEdge[]>; manifest: Set<string>; python: string | null } {
    return (this.uv ??= {
      edges: uvEdges(this.blocks),
      manifest: uvManifestNames(this.content),
      python: /^requires-python\s*=\s*"([^"]*)"/m.exec(this.content.split(/^\[\[package\]\]/m, 1)[0])?.[1] ?? null,
    });
  }
}

/** The lockfile, read and split once per tool call; null when it cannot be read. */
function pythonLock(lockfile: string): PythonLock | null {
  return callMemo(`pygo-parents-lock:${lockfile}`, () => {
    const content = read(lockfile);
    return content === null ? null : new PythonLock(content);
  });
}

/** The parents of `name@version` in a poetry.lock or uv.lock; null for another file or an unreadable one. */
export function pythonLockParents(lockfile: string, name: string, version: string): PythonParents | null {
  const base = path.basename(lockfile);
  if (base !== "poetry.lock" && base !== "uv.lock") return null;
  const lock = pythonLock(lockfile);
  if (lock === null) return null;
  if (base === "poetry.lock") return { format: "poetry", file: lockfile, edges: lock.poetryParents(name), projectPython: lock.poetryPythons() };
  // `[manifest]` constraints and overrides narrow or replace every parent's requirement: one that
  // names the package decides what a refresh can reach, so nothing is decided from the parents.
  const uv = lock.uvLock();
  if (uv.manifest.has(normalizePythonName(name))) return null;
  return { format: "uv", file: lockfile, edges: uvParents(uv.edges, name, version), projectPython: uv.python };
}

/** The packages a uv.lock `[manifest]` table's `constraints` or `overrides` arrays name. */
export function uvManifestNames(content: string): Set<string> {
  const out = new Set<string>();
  const at = content.search(/^\[manifest\][ \t]*$/m);
  if (at < 0) return out;
  const rest = content.slice(at).replace(/^\[manifest\][ \t]*\r?\n/, "");
  const end = rest.search(/^\[/m);
  const table = end < 0 ? rest : rest.slice(0, end);
  for (const list of betweenAll(table, /^(?:constraints|overrides)\s*=\s*\[/gm, /\][ \t\r]*$/gm)) {
    for (const n of list.matchAll(/\bname\s*=\s*"([^"]+)"/g)) out.add(normalizePythonName(n[1]));
  }
  return out;
}

/**
 * A compiled requirements file (`uv pip compile`, `pip-compile`) in `projectDir` that pins
 * `name==version` only because other packages require it (`# via requests`): those packages at the
 * versions the same file pins (their requirement is read from PyPI). Null when none does.
 */
export function compiledParents(projectDir: string, name: string, version: string): PythonParents | null {
  const want = normalizePythonName(name);
  for (const file of requirementFilesOf(projectDir)) {
    const reqs = requirementsRead(file);
    if (!reqs?.pinsAt(want, version)) continue;
    const compiled = reqs.compiled();
    if (!compiled) continue;
    const by = compiledRequiredBy(compiled, name);
    if (by.length === 0) return null;
    const edges = by.map((parent) => ({ parent, parentVersion: reqs.firstPin(parent), specs: null }));
    return { format: "compiled", file, edges, projectPython: null };
  }
  return null;
}

/** The lowest Python a PEP 440 `requires-python` admits (`>=3.8,<4` -> "3.8"), when it states a lower bound. */
export function lowestPython(spec: string | null): string | null {
  if (!spec) return null;
  let low: string | null = null;
  for (const clause of spec.split(",")) {
    const m = /^\s*(>=|>|~=|==)\s*(\d+(?:\.\d+)*)(\.\*)?\s*$/.exec(clause);
    if (!m) continue;
    if (low === null || compareVersions(m[2], low, "PyPI") > 0) low = m[2];
  }
  return low;
}

/** The versions a uv.lock or poetry.lock holds of `name` (each `[[package]]` table of that name). */
export function lockedVersions(lockfile: string, name: string): string[] {
  return (pythonLock(lockfile)?.of(name) ?? []).map((b) => b.version).filter((v): v is string => v !== null);
}

/** The dependencies a uv.lock records for `name@version` (its `dependencies = [...]`), normalised names. */
export function lockedDependencies(lockfile: string, name: string, version: string): string[] {
  const block = pythonLock(lockfile)?.of(name).find((b) => b.version === version)?.text;
  const list = block ? between(block.split(/^\[package\./m)[0], /^dependencies\s*=\s*\[/m, /^\]/gm) : undefined;
  return list ? [...list.matchAll(/\{\s*name\s*=\s*"([^"]+)"/g)].map((m) => normalizePythonName(m[1])) : [];
}

/**
 * uv keeps every other locked version it can: a requirement of `release` (its `requires_dist`)
 * that every version the lock holds of that dependency fails, in words, or null when there is none.
 * virtualenv 21.15.12 requires filelock ">=3.24.2" and the lock held 3.16.1: `uv lock
 * --upgrade-package virtualenv` kept filelock and landed on 20.33.1 (uv, 2026-11-23).
 */
export function lockHoldsBack(lockfile: string, release: string, requiresDist: string[]): string | null {
  // Per dependency, every requirement the release states (one per environment marker): only when each excludes what the lock holds.
  const byName = new Map<string, string[]>();
  for (const raw of requiresDist) {
    const r = parsePep508(raw);
    if (!r || r.extra) continue;
    pushTo(byName, r.name, r.spec);
  }
  for (const [name, specs] of byName) {
    const locked = lockedVersions(lockfile, name);
    if (locked.length > 0 && specs.every((s) => s !== "" && locked.every((v) => pythonSpecAdmits(s, v) === false))) {
      return `${release} requires ${name} "${specs.join('" or "')}", which excludes the locked ${name} ${locked.join(", ")}`;
    }
  }
  return null;
}

/** The command that refreshes one transitive copy in a poetry.lock or uv.lock; null when its name is not a plain token. */
export function pythonRefreshCommand(format: "poetry" | "uv", name: string): string | null {
  if (!isShellSafeName(name, "PyPI")) return null;
  return format === "uv" ? `uv lock --upgrade-package ${name}` : `poetry update ${name}`;
}

/**
 * Go: the command that raises a transitive (`// indirect`, or go.sum-only before go 1.17) module
 * to `target`, or null when go.mod replaces or excludes it, it is a direct requirement, or a value
 * is not a plain token.
 */
export function goIndirectRaise(goModPath: string, module: string, installed: string, target: string): string | null {
  const content = read(goModPath);
  if (content === null) return null;
  if (!isShellSafeName(module, "Go") || !isShellSafeVersion(target)) return null;
  const mod = parseGoMod(content);
  if (mod.replacement(module, installed) !== undefined) return null;
  // A workspace that replaces the module builds the replacement whatever go.mod requires.
  if (goWorkFor(path.dirname(goModPath))?.touches(module)) return null;
  if (goExcluded(content).has(module)) return null;
  const direct = mod.rawRequires.find((r) => r.module === module && !r.indirect);
  if (direct) return null;
  const v = target.startsWith("v") ? target : `v${target}`;
  return `go get ${module}@${v}`;
}

/** The modules a go.mod `exclude` directive names (single and block form). */
function goExcluded(content: string): Set<string> {
  const out = new Set<string>();
  let inBlock = false;
  for (const raw of content.split(/\r?\n/)) {
    const line = withoutGoComment(raw).trim();
    if (inBlock) {
      if (line === ")") inBlock = false;
      else if (line) out.add(line.split(/\s+/)[0]);
      continue;
    }
    if (/^exclude\s*\($/.test(line)) inBlock = true;
    else if (line.startsWith("exclude ")) out.add(line.slice("exclude ".length).trim().split(/\s+/)[0]);
  }
  return out;
}
