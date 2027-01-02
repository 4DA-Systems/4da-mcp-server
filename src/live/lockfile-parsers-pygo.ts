// SPDX-License-Identifier: Apache-2.0
/**
 * Python and Go lockfile parsers (split out of lockfile-parsers.ts).
 *
 * Measured 2026-10-02 against osv-scanner and pip-audit, every miss below was
 * a parsing loss before OSV was ever asked:
 * - requirements.txt: `urllib3[secure]==1.25.0` and dotted names were skipped,
 *   and an inline comment rode along as part of the version — OSV was asked
 *   about `"8.0.0  # imaging"` and answered with 63 advisories for the real 45.
 * - poetry.lock: the reader required `name` and `version` on consecutive
 *   lines. Poetry before 1.0 wrote its keys alphabetically (`category`,
 *   `description`, `name`, ..., `version`), so a whole lockfile read as empty.
 * - go.sum: `(v[\d.]+)` cut `v0.0.0-20200622213623-75b288015ac9` to `v0.0.0`
 *   and dropped `+incompatible`; `v0.0.0` then sorted AFTER the real
 *   pseudo-version, so older advisories were missed and later ones invented.
 *   go.sum also lists versions the build never selected.
 */

import * as path from "node:path";
import { emptySource, found, InstanceSet, partialRead, unreadableReason, type HeardNames, type LockfileProblem, type UncheckableDependency, type VersionSource } from "./lockfile-types.js";
import { parsePyprojectDependencies } from "../project-manifests.js";
import { pdmDevRequirements, pyprojectRequirements, uvOverrideRequirements } from "./pyproject-requirements.js";
import { inlineTableKeys, poetryLockedNames, poetryRequirements } from "./poetry-requirements.js";
import { tomlHeader, tomlKeyValue, tomlLines, tomlString } from "./private-hosts.js";
import { danglingDamage, INTERIOR_DAMAGE, manifestAheadProblem, manifestAheadText, notComparedProblem } from "./lockfile-parsers-rbphp.js";
import { type DamagedFile, decodeText, shownPath, isMergeConflictError, lookedAt, metDamage, namedByInclude, readingFolder, readRuleFile, readTextFile, FileTooLargeError, UndecodedFileError } from "./text-file.js";
import { withoutMarkers } from "./conflict-sides.js";
import { mayHoldOptions, tablelessLockSources, unreadFileEntry, unreadLockSources, unreadPart, unreadRemedy } from "./unread-file.js";
import { tomlSyntaxProblem } from "./lockfile-parsers.js";
import { insideDir, isPublicExtraPypiIndex, isPublicPypiIndex, PIPENV_MIRROR, PIPFILE_LOCK_SOURCE, pyprojectManifestPrivate, sourceLabel, type PrivateIndexEntry } from "./private-packages.js";
import { pushAll } from "../array-utils.js";
import { refusedLinkOnPath } from "../path-links.js";
import { declaredMirror, envSetting, findLinksLabel, isPublicFindLinks, locatedLabel, pipLineOptions, privateDirectReference, publicMirrorHosts, pythonTomlSettings } from "./private-configs.js";
import { decide, derived, EnvExpanded, ReadTexts, shownVariables, type Located } from "./env-text.js";
import { pipLogicalLines, pipPhysicalLines, requirementsIndexNet, shlexSplit } from "./requirements-lines.js";
import { projectExists, projectReaddirSync, projectRealpathSync, projectStatSync } from "../project-fs.js";
import { maxLockfileBytes, oversize } from "./bounded-read.js";
import { between, lastLineEndIn, withoutEnd, withoutTail } from "../text-runs.js";
import { isPublicPinsOnlyUrl } from "./private-hosts.js";

// =============================================================================
// Python: every lockfile and requirements file in the directory, merged
// =============================================================================

/** PEP 503 normalised name: lowercase, runs of `-`, `_`, `.` become one `-`. */
export function normalizePythonName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, "-");
}

/** The TOML lockfiles: arrays of [[package]] tables. */
const PYTHON_TOML_LOCKS = ["poetry.lock", "uv.lock", "pdm.lock"];

/** A Sublime Text syntax test file, by the name that convention requires. */
const isSyntaxTestName = (name: string): boolean => /^syntax_test_/i.test(name);

/** `/requirements[\w.-]*\.txt$/i`: the last run of name characters holds "requirements" and ends in ".txt" (read once, from the end). */
export function namesRequirements(name: string): boolean {
  if (!/\.txt$/i.test(name)) return false;
  let from = name.length - 4;
  while (from > 0 && /[\w.-]/.test(name[from - 1])) from--;
  return /requirements/i.test(name.slice(from, -4));
}

/**
 * Python requirement files by name: requirements.txt, requirements-dev.txt, dev_requirements.txt,
 * _test_minimum_requirements.txt. Never a Sublime Text syntax test: every such file is named
 * `syntax_test_*`, and its lines exercise a highlighter and pin nothing (bat keeps
 * `syntax_test_requirements.txt`, whose `gopher://` index line read as a private package).
 */
export function isRequirementsFileName(name: string): boolean {
  return namesRequirements(name) && !isSyntaxTestName(name);
}

/**
 * Requirement files in a project directory: `*requirements*.txt` beside it
 * (requirements-dev.txt, dev_requirements.txt, _test_minimum_requirements.txt)
 * and every `.txt` in a `requirements/` folder (pip-compile-multi: superset
 * keeps its 100 runtime pins in requirements/base.txt, which nothing read).
 */
export function requirementFiles(cwd: string): string[] {
  const out: string[] = [];
  try {
    for (const name of projectReaddirSync(cwd).sort()) {
      if (isRequirementsFileName(name) || includesRequirements(path.join(cwd, name))) out.push(path.join(cwd, name));
    }
  } catch {
    return out;
  }
  try {
    for (const name of projectReaddirSync(path.join(cwd, "requirements")).sort()) {
      if (/\.txt$/i.test(name) && !isSyntaxTestName(name)) out.push(path.join(cwd, "requirements", name));
    }
  } catch {
    // no requirements/ folder
  }
  // A symlinked requirements-dev.txt or a junctioned requirements/ folder can point anywhere; only
  // `-r` includes were confined, so pins from outside the project reached OSV and the output
  // (audit 6.2.5 C-3). Every file read must resolve inside the project.
  const realRoot = rootOnDisk(cwd);
  return out.filter((file) => confinedInclude(cwd, path.relative(cwd, file), cwd, realRoot) !== null);
}

/** Above this a .txt is not read to decide whether it is a requirements file. */
const MAX_SNIFF_BYTES = 256 * 1024;

/**
 * A `.txt` whose name does not say "requirements" but that includes one with
 * `-r` and pins packages itself: CTFd's development.txt (`-r requirements.txt`,
 * then pytest==5.4.2 and 21 more pins, 6 advisories pip-audit reports).
 */
function includesRequirements(file: string): boolean {
  if (!/\.txt$/i.test(file) || namesRequirements(file) || isSyntaxTestName(path.basename(file))) return false;
  try {
    const stat = projectStatSync(file);
    if (!stat.isFile() || stat.size > MAX_SNIFF_BYTES) return false;
    const isOne = (content: string) => /^[ \t]*(?:-r|--requirement)[ \t=]+(?![ \t=])\S+\.txt[ \t\r]*$/m.test(content) && parseRequirements(content).length > 0;
    try {
      return lookedAt(file, isOne);
    } catch (error) {
      // In a merge conflict it is one when either side is (its reader reads the sides: agreedRequirements).
      const part = unreadPart(error);
      return part.kind === "sides" && part.sides.some(isOne);
    }
  } catch {
    return false;
  }
}

/**
 * Whether a requirements file is dev-only by name: requirements-dev.txt,
 * dev-requirements.txt, requirements/testing.txt, _test_minimum_requirements.txt,
 * docs-requirements.txt. The convention is near universal, but it is a name:
 * a package any other file also lists keeps an unknown scope, never "dev".
 * The name of the file alone does not make its pins dev-only: see devOnlyRequirements.
 */
export function devRequirementsFile(file: string): boolean {
  const name = path.basename(file).replace(/\.txt$/i, "");
  return /(?:^|[-_.])(?:dev|devel|develop|development|test|tests|testing|lint|linting|docs?|ci|typing|mypy|bench|benchmarks?)(?:[-_.]|$)/i.test(name);
}

/**
 * Whether what a requirements file lists is installed for development only: the file is a dev
 * file by name, and so is every file that includes it with `-r`, however far up. `includes`
 * holds every include read (absolute paths).
 *
 * Both directions matter. `requirements-dev.txt` that says `-r prod.txt` installs prod.txt's
 * pins, but prod.txt is a production file: its pins are production, whoever includes it. And a
 * dev-named file a production file includes is installed in production with it.
 */
export function devOnlyRequirements(includes: ReadonlyArray<{ from: string; to: string }>): (file: string) => boolean {
  const key = (file: string) => path.resolve(file).toLowerCase();
  const includedBy = new Map<string, Set<string>>();
  for (const { from, to } of includes) includedBy.set(key(to), (includedBy.get(key(to)) ?? new Set<string>()).add(key(from)));
  const known = new Map<string, boolean>();
  return (file) => {
    const start = key(file);
    const cached = known.get(start);
    if (cached !== undefined) return cached;
    // The file and everything above it; `seen` ends an include loop.
    const seen = new Set<string>([start]);
    const queue = [start];
    let devOnly = true;
    while (devOnly && queue.length > 0) {
      const at = queue.pop() as string;
      if (!devRequirementsFile(at)) devOnly = false;
      for (const parent of includedBy.get(at) ?? []) {
        if (!seen.has(parent)) {
          seen.add(parent);
          queue.push(parent);
        }
      }
    }
    known.set(start, devOnly);
    return devOnly;
  };
}

/**
 * Every Python source in a directory, merged: poetry.lock, uv.lock, pdm.lock,
 * Pipfile.lock AND the requirement files. One source per ecosystem dropped
 * whatever sat beside the first: langchain's libs/community has a
 * poetry.lock and _test_minimum_requirements.txt, and only the lock was read.
 * The version a direct dependency resolves to comes from a lockfile first.
 *
 * `scanRoot` is the folder this server reads (the project it was started in, or a scan's
 * `project_path`): an include of a requirements file is read for its index options anywhere inside
 * it, also outside `cwd`; its pins only inside `cwd`, as before.
 *
 * A folder with a damaged file is read once more through the damage, for `heard` alone: a requirements file, a lockfile, a
 * pyproject.toml or a Pipfile, for the index may stand in any of them and the name in any other (each pair was tried, 2026-12-30). `notRead`: why the folder
 * is not checked at all (a file past its size; `error` null: one that changed inside a call): `heard` is given whatever is damaged.
 */
export function resolvePython(cwd: string, scanRoot: string = cwd, notRead?: DamagedFile): VersionSource {
  const { answer: read, damaged } = readingFolder(() => pythonFolder(cwd, scanRoot), false);
  const unread = damaged ?? notRead;
  if (!unread) return read;
  const { answer: { seen, beside }, past, raw } = readingFolder(() => ({ seen: damaged ? pythonFolder(cwd, scanRoot) : read, beside: heardInToml(cwd) }), damaged !== null);
  const heard = heardNames(cwd, unread, seen, beside, past);
  // A whole file that includes a damaged one, whose index was not known for it: known now, and nothing in the folder names a source.
  const settled = damaged !== null && !past && heard.wide.length === 0 && heard.entries.length === 0 && raw.every(namesNoOtherIndex);
  const stillUnknown = new Set((seen.registryWide ?? []).filter((w) => w.indexUnknown !== undefined).map((w) => w.file));
  // (One that is damaged itself keeps its reason: `setting` is then the file, unreadRequirementsIndex.)
  for (const w of read.registryWide ?? []) if (w.setting === path.basename(w.file)) stillUnknown.add(w.file);
  const stands = (w: { file: string; indexUnknown?: string }) => w.indexUnknown === undefined || stillUnknown.has(w.file);
  const known = settled ? { registryWide: (read.registryWide ?? []).filter(stands), privateIndex: (read.privateIndex ?? []).filter(stands) } : {};
  return { ...read, ...known, heard, ...(seen.inputs ? { inputs: [...new Set([...(read.inputs ?? []), ...seen.inputs])] } : {}) };
}

/** What a folder one of whose files is not read says of names and where they come from: `seen` and `beside` as read through its damage. */
function heardNames(cwd: string, unread: DamagedFile, seen: VersionSource, beside: ReturnType<typeof heardInToml>, past: boolean): HeardNames {
  const locks = unreadLockEntries(cwd, unread.error);
  return {
    ...notReadAs(unread),
    entries: [...(seen.privateIndex ?? []).filter((p) => p.indexUnknown === undefined), ...beside.entries, ...locks.entries],
    names: [...new Set([...seen.versions.keys(), ...(seen.unpinned ?? []).flatMap((u) => u.names), ...(seen.uncheckable ?? []).map((u) => u.name), ...beside.names, ...locks.names])],
    // A source that is known. One that is not (an include that is not there) hides no name another file installs, as in a whole file.
    wide: [...(seen.registryWide ?? []).filter((w) => w.indexUnknown === undefined), ...beside.wide],
    ...(past ? { past: true as const } : {}),
  };
}

/** resolvePython's `heard` alone, for a folder that is no group: read through its damage at once, not first as it stands. */
export function heardInFolder(cwd: string, scanRoot: string, notRead?: DamagedFile): Pick<VersionSource, "heard" | "inputs"> {
  const { answer: { seen, beside }, damaged, past } = readingFolder(() => {
    const source = pythonFolder(cwd, scanRoot);
    return { seen: source, beside: notRead || metDamage() ? heardInToml(cwd) : null };
  }, true);
  const unread = damaged ?? notRead;
  return { inputs: seen.inputs, ...(unread && beside ? { heard: heardNames(cwd, unread, seen, beside, past) } : {}) };
}

/** Whether each index a damaged file's text names, its damage left in, is a public one: an address with damage in it is not known. */
function namesNoOtherIndex(text: string): boolean {
  const { index, extra } = contentIndexOptions(text);
  return (index === null || decide(index, isPublicPypiIndex)) && extra.every((at) => decide(at, isPublicExtraPypiIndex));
}

/**
 * How an answer names the file that is not read. An include whose path was read through a `${NAME}` of this server's
 * environment is named by the line that includes it, never by its path, which holds the variable's value.
 */
function notReadAs({ file, error, by }: DamagedFile): Pick<HeardNames, "file" | "reason" | "remedy"> {
  if (by) return { file: by.file, reason: `includes a file that is not read as it stands (${below(path.dirname(by.file), by.shown).replace(/\\/g, "/")})`, remedy: "save that file whole, as UTF-8 and with no conflict in it" };
  if (error === null) return { file, reason: "changed while this call ran", remedy: "wait for this call to end" };
  return { file, reason: (error as Error).message.replace(`${file} `, ""), remedy: unreadRemedy(error, path.basename(file), "") };
}

/** `shown` (shownPath) as seen from `dir`. One that keeps a `..` after a variable is not taken apart: it would name another file. */
const below = (dir: string, shown: string): string => (shown.startsWith(dir + path.sep) ? shown.slice(dir.length + 1) : path.relative(dir, shown));

/**
 * The sources the settings of the folders between `dir` and `root` name: the index of the workspace a folder is a member of.
 * For a folder that is no group; those above a group are read with the rules, and the root's and those above it always are.
 * `read`: the folders read so far. (Read as the rules read a folder, each cost 15 ms: a ping waited 6 s in a project of 300, 2026-12-31.)
 */
export function sourcesAbove(dir: string, root: string, read: Map<string, HeardNames["wide"]>): HeardNames["wide"] {
  const out: HeardNames["wide"] = [];
  const top = path.resolve(root);
  for (let up = path.dirname(path.resolve(dir)); up !== top && insideDir(top, up); up = path.dirname(up)) {
    let wide = read.get(up);
    if (!wide) read.set(up, (wide = readingFolder(() => heardInToml(up), true).answer.wide));
    pushAll(out, wide);
  }
  return out;
}

/** What the folder's pyproject.toml, uv.toml and Pipfile say of names and of where they come from, whichever tool would read them. */
function heardInToml(cwd: string): Pick<HeardNames, "entries" | "names" | "wide"> {
  const out = { entries: [] as PrivateIndexEntry[], names: [] as string[], wide: [] as HeardNames["wide"][number][] };
  for (const base of ["pyproject.toml", "uv.toml", "Pipfile"]) {
    const file = path.join(cwd, base);
    if (!projectExists(file)) continue;
    let text: string;
    try {
      text = readTextFile(file);
    } catch {
      continue; // Not read: the names in its text are the rules' to withhold (readUnreadNames).
    }
    let urls: string[];
    if (base === "Pipfile") {
      for (const names of pipfileCategories(text).values()) pushAll(out.names, names);
      urls = tomlLines(text).flatMap((line) => /^\s*url\s*=\s*["']([^"']*)["']/.exec(line.slice(0, 4_000))?.[1] ?? []).filter((url) => !isPublicPypiIndex(url));
    } else {
      // (One that is not TOML is a file that was not read: the rules hold what its folder installs.)
      urls = pythonTomlSettings(text, base === "uv.toml" ? base : "pyproject").settings.map((s) => s.url);
      if (base === "pyproject.toml") {
        try {
          const { pins, unpinned, direct } = pyprojectPins(text);
          for (const names of [pins.map((p) => p.name), unpinned, direct.map((d) => d.name)]) pushAll(out.names, names);
          // `[tool.uv] dev-dependencies`, which that reader does not take (asked only where the words are: it reads the text again).
          if (text.includes("dev-dependencies")) pushAll(out.names, parsePyprojectDependencies(text).devDeps);
          for (const { name, registry } of pyprojectManifestPrivate(text)) out.entries.push({ name, version: null, registry, file });
        } catch {
          // Not read whole: what was found stands.
        }
      }
    }
    for (const url of urls) out.wide.push({ file, registry: sourceLabel(url), setting: base });
  }
  return out;
}

/**
 * What the folder's lockfiles take from a source that is not public, by their text alone: of one past the bound of its kind, and
 * of a Pipfile.lock that is no JSON (`error` is of a file that is no text). No version is read from such a file.
 */
function unreadLockEntries(cwd: string, error: unknown): Pick<HeardNames, "entries" | "names"> {
  const out = { entries: [] as PrivateIndexEntry[], names: [] as string[] };
  const add = (file: string, name: string, at: string) => {
    if (!isPublicPypiIndex(at)) out.entries.push({ name: normalizePythonName(name), version: null, registry: sourceLabel(at), file });
  };
  for (const base of [...PYTHON_TOML_LOCKS, "Pipfile.lock"]) {
    const file = path.join(cwd, base);
    if (!projectExists(file) || (oversize(file) === null && (base !== "Pipfile.lock" || error instanceof FileTooLargeError))) continue;
    const got = readRuleFile(file, { bytes: maxLockfileBytes(""), words: "", uncounted: true, pastItsKind: true });
    const text = got.state === "read" ? got.text : got.state === "unreadable" && got.bytes ? got.bytes.toString("latin1").replaceAll("\0", "") : "";
    let name = "";
    let inSource = false;
    if (base === "Pipfile.lock") {
      // One entry of the lock is `"name": {`, one source `"url": "..."`: which entry takes which is not looked at.
      const at = [...text.matchAll(/"url": ?"([^"\n]{1,2000})"/g)].map((m) => m[1]).find((url) => !isPublicPypiIndex(url));
      for (const [, entry] of text.matchAll(/"([A-Za-z0-9][A-Za-z0-9._-]{0,213})": ?\{/g)) {
        if (at !== undefined) add(file, entry, at);
        else out.names.push(normalizePythonName(entry));
      }
      continue;
    }
    for (const line of text.split("\n")) {
      if (line.startsWith("[")) {
        if (line.startsWith("[[package]]")) name = "";
        inSource = line.startsWith("[package.source]");
      } else if (line.startsWith("name") && !inSource && name === "") {
        name = /^name[ \t]*=[ \t]*"([^"]+)"/.exec(line.slice(0, 1_000))?.[1] ?? "";
        // (pdm.lock records no index: any the folder names may be this one's.)
        if (name !== "" && base === "pdm.lock") out.names.push(normalizePythonName(name));
      } else if (name !== "" && (inSource || line.startsWith("source"))) {
        const at = /(?:registry|url)[ \t]*=[ \t]*"([^"]*)"/.exec(line.slice(0, 4_000))?.[1];
        if (at !== undefined) add(file, name, at);
      }
    }
  }
  return out;
}

/** resolvePython's one reading. */
const pythonFolder = (cwd: string, scanRoot: string): VersionSource => withFolderLooks(() => pythonSource(cwd, scanRoot));
function pythonSource(cwd: string, scanRoot: string): VersionSource {
  const versions = new Map<string, string>();
  const instances = new InstanceSet();
  const sources: string[] = [];
  const uncheckable: UncheckableDependency[] = [];
  const privateIndex: PrivateIndexEntry[] = [];
  const damaged: LockfileProblem[] = [];
  let lockfile = false;
  /** Whether a file read here installs packages without recording the index each came from (pdm.lock, a requirements file). */
  let indexUnrecorded = false;
  const take = (name: string, version: string, dev: boolean | undefined) => {
    instances.add(name, version, dev);
    if (!versions.has(name)) versions.set(name, version);
  };

  // pyproject.toml is what a uv.lock is checked against (pythonLockDamage). Unreadable is not absent.
  const pyprojectPath = path.join(cwd, "pyproject.toml");
  let pyproject: string | null = null;
  let pyprojectUnread: LockfileProblem | null = null;
  if (projectExists(pyprojectPath)) {
    try {
      pyproject = readTextFile(pyprojectPath);
    } catch (error) {
      pyprojectUnread = { file: pyprojectPath, error: unreadableReason(error) };
    }
  }

  // A lockfile here holds a merge conflict: the project has a lockfile, so pyproject.toml's pins are not read in its place.
  let conflictedLock = false;
  const besides = new Set(PYTHON_TOML_LOCKS.filter((file) => projectExists(path.join(cwd, file))));
  for (const file of PYTHON_TOML_LOCKS) {
    const lockPath = path.join(cwd, file);
    if (!besides.has(file)) continue;
    try {
      const content = readTextFile(lockPath);
      const read = readTomlPackageLock(content);
      for (const other of read.uncheckable) uncheckable.push({ ...other, file: lockPath });
      for (const p of read.privateIndex) privateIndex.push({ ...p, file: lockPath });
      // pdm.lock records no index per package: what its configured sources serve is not visible in it.
      if (file === "pdm.lock") indexUnrecorded = true;
      const groupsNotCompared: string[] = [];
      const damage = pythonLockDamage(file, content, pyproject, besides, groupsNotCompared);
      // A group pyproject.toml declares that the lock does not say it holds: not compared, and said (a note, never damage).
      if (groupsNotCompared.length > 0) {
        const g = groupsNotCompared;
        damaged.push(notComparedProblem(lockPath, "pyproject.toml", `the lock does not record the group${g.length === 1 ? "" : "s"} ${g.slice(0, 3).join(", ")}${g.length > 3 ? ", ..." : ""}, so what ${g.length === 1 ? "it declares" : "they declare"} was not compared`));
      }
      // pyproject.toml is there and could not be read: this lockfile was not compared with it (F1), and that is said.
      if (pyprojectUnread && file !== "uv.lock") damaged.push(notComparedProblem(lockPath, "pyproject.toml", pyprojectUnread.error));
      if (read.instances.size === 0) {
        // Nothing was read and the file says why: named here, never taken for a project with no dependencies.
        if (damage) damaged.push({ file: lockPath, error: `${damage.reason}; no package version could be read from it` });
        if (read.uncheckable.length === 0 && read.privateIndex.length === 0) pushAll(privateIndex, tablelessLockSources(lockPath, content));
        continue;
      }
      for (const i of read.instances.toArray()) take(i.name, i.version, i.dev);
      sources.push(lockPath);
      lockfile = true;
      if (damage) damaged.push(partialRead(lockPath, damage.reason, damage.missing, damage.behindManifest === true ? true : damage.interior === true ? "interior" : false));
    } catch (error) {
      // Unreadable: the next source (resolveVersionSource names this one and why). What it could make private is withheld.
      if (isMergeConflictError(error)) conflictedLock = true;
      pushAll(privateIndex, unreadLockSources(lockPath, error, (text) => {
        if (tomlSyntaxProblem(text) !== null) return null;
        const { instances: held, privateIndex: own } = readTomlPackageLock(text);
        const elsewhere = new Set(own.map((p) => `${p.name}\0${p.version}`));
        return { entries: own.map((p) => ({ ...p, file: lockPath })), fromPublic: held.toArray().filter((i) => !elsewhere.has(`${i.name}\0${i.version}`)).map((i) => i.name) };
      }));
    }
  }

  const pipfileLock = path.join(cwd, "Pipfile.lock");
  /** What pipenv takes in place of pypi.org, for a package not in the lock yet too (below, as a requirements option is). */
  let pipenvMirror: string | null = null;
  /**
   * A source the lock lists that is not public, when NO Pipfile is beside the lock: the Pipfile's own sources are what
   * keeps a package that is not installed yet private (the rules read them), and with the lock alone nothing did. Its
   * name was looked up, where the same lock beside its Pipfile withheld it (the lead's check of 2026-12-27; in 6.7.2
   * too). An entry whose index the lock records is not touched by it (unrecordedOnly).
   */
  let lockListed: string | null = null;
  if (projectExists(pipfileLock)) {
    /** What the lock sets for a package that is not in it: of a conflicted one, what either side does. */
    const noteWide = (read: PipfileLockRead) => {
      pipenvMirror ??= read.mirror;
      if (read.listed !== null && !projectExists(path.join(cwd, "Pipfile"))) lockListed ??= read.listed;
    };
    let lockText = "";
    try {
      lockText = readTextFile(pipfileLock);
      const lockJson = JSON.parse(lockText) as unknown;
      const read = readPipfileLock(lockJson, pipfileLock);
      noteWide(read);
      pushAll(uncheckable, read.uncheckable);
      pushAll(privateIndex, read.privateIndex);
      for (const pin of read.pins) take(pin.name, pin.version, pin.dev);
      if (read.pins.length > 0) {
        sources.push(pipfileLock);
        lockfile = true;
      }
      // The Pipfile beside it, against the entries it holds (F1). Not readable is said, never damage.
      const pipfile = path.join(cwd, "Pipfile");
      let ahead: string[] = [];
      if (projectExists(pipfile) && read.names.size > 0) {
        try {
          // Every section the lock holds, custom categories included; a category the lock has no
          // section for was locked without it or added since: not compared, and said.
          const sections = lockJson && typeof lockJson === "object" ? (lockJson as Record<string, unknown>) : {};
          const held = new Set(read.names);
          for (const [key, value] of Object.entries(sections)) {
            if (key !== "_meta" && value && typeof value === "object" && !Array.isArray(value)) for (const n of Object.keys(value)) held.add(normalizePythonName(n));
          }
          const declared: string[] = [];
          const missingCategories: string[] = [];
          for (const [category, names] of pipfileCategories(readTextFile(pipfile))) {
            if (category === "default" || category === "develop" || Object.hasOwn(sections, category)) pushAll(declared, names);
            else if (names.length > 0) missingCategories.push(category);
          }
          ahead = [...new Set(declared.filter((n) => !held.has(n)))].sort();
          if (missingCategories.length > 0) {
            damaged.push(notComparedProblem(pipfileLock, "Pipfile", `the lock has no section for the categor${missingCategories.length === 1 ? "y" : "ies"} ${missingCategories.slice(0, 3).join(", ")}, so what ${missingCategories.length === 1 ? "it declares" : "they declare"} was not compared`));
          }
        } catch (error) {
          damaged.push(notComparedProblem(pipfileLock, "Pipfile", unreadableReason(error).replace(/^could not be read/, "it could not be read")));
        }
      }
      // Entries skipped inside a file that was otherwise read (`skipped`), or a file that gave nothing.
      if (ahead.length > 0 && read.pins.length > 0) {
        const problem = manifestAheadProblem(pipfileLock, "Pipfile", ahead);
        damaged.push(read.problem ? { ...problem, error: `${read.problem}; also, ${problem.error}`, skipped: (problem.skipped ?? 0) + read.malformed } : problem);
      } else if (read.problem) damaged.push({ file: pipfileLock, error: read.problem, ...(read.pins.length > 0 && read.malformed > 0 ? { skipped: read.malformed } : {}) });
    } catch (error) {
      // Unreadable or not JSON: resolveVersionSource names it and why. What it could make private is withheld (an empty file hides nothing).
      if (isMergeConflictError(error)) conflictedLock = true;
      if (!(error instanceof SyntaxError && lockText.trim() === "")) {
        pushAll(privateIndex, unreadLockSources(pipfileLock, error, (text) => {
          const side = readPipfileLock(JSON.parse(text), pipfileLock);
          if (side.problem !== null) return null;
          noteWide(side);
          const elsewhere = new Set(side.privateIndex.map((p) => p.name));
          return { entries: side.privateIndex, fromPublic: side.pins.map((p) => p.name).filter((name) => !elsewhere.has(name)) };
        }));
      }
    }
  }

  const collected: LockfileProblem[] = [];
  const origins: NonNullable<RequirementExtras["origins"]> = [];
  const includes: NonNullable<RequirementExtras["includes"]> = [];
  /** The requirements files that were not read, each with what its reading threw. */
  const failures = new Map<string, unknown>();
  const extras: RequirementExtras = { unpinned: [], uncheckable: [], directPrivate: [], origins, includes, failures };
  const extraIndexes: Array<{ file: string; index: string }> = [];
  const registryWide: NonNullable<VersionSource["registryWide"]> = pipenvMirror ? [{ file: pipfileLock, registry: pipenvMirror, setting: PIPENV_MIRROR }] : [];
  if (lockListed !== null) registryWide.push({ file: pipfileLock, registry: lockListed, setting: PIPFILE_LOCK_SOURCE, unrecordedOnly: true });
  /** Every pin the requirement files install, in the order read; its scope is decided once every include is known. */
  const requirementPins: Array<{ name: string; version: string }> = [];
  // An include is read for its index options anywhere in the folder this server reads: the server
  // reads every manifest and lockfile there already. `docs/requirements.txt` saying `-r
  // ../requirements.txt` is the usual shape, and its pins were checked up to 6.7.2.
  const optionsRoot = insideDir(scanRoot, cwd) ? scanRoot : cwd;
  /** The files read (or looked for) for their options: a change to any of them changes what is private. */
  const optionInputs = new Set<string>();
  for (const file of requirementFiles(cwd)) {
    const problemsBefore = collected.length;
    const pins = readRequirementsFile(file, new Set(), cwd, collected, extras);
    if (pins === null) {
      // Unreadable: readRequirementsFile named it in `collected`. pip takes any package of the install from an index the
      // file names, the same kind of reason as an include that was not read. Until 2026-12-28 nothing was said of the
      // index: a requirements file this server could not decode (two encodings, UTF-32) named a private index that real
      // pip took, and the project's names were looked up (second review of the readers, G4; in 6.7.2 too). Said only of
      // a file that may name one (indexMayBeHidden): said of every file, a folder named requirements.txt or a binary
      // file beside a good one withheld every package of the project (third review, H2).
      const error = failures.get(path.resolve(file));
      if (indexMayBeHidden(error)) registryWide.push(unreadRequirementsIndex(file, error));
      continue;
    }
    // A merge conflict whose sides pin nothing alike gave nothing: its options count, and it is no source of a version.
    const conflicted = collected.slice(problemsBefore).some((p) => p.mergeConflict && p.file === path.resolve(file));
    if (!conflicted || pins.length > 0) {
      indexUnrecorded = true;
      pushAll(requirementPins, pins);
      sources.push(file);
    }
    // `--index-url` / `-i` replaces pypi.org for every pin of the file: private when it is not a
    // public index (pre-publish audit 2026-11-13, S4). `--extra-index-url` adds one beside pypi.org,
    // and pip takes each package from whichever index has the newest release, so any pin may come
    // from it: private too (blind audit round 4; until then the names were sent and only a notice
    // said so). The answer still names the extra index (LiveIntelligence.getRegistryNotice).
    // The options of every file it includes (`-r base.txt`, `-c constraints.txt`, nested) apply to the
    // whole install: `--index-url` in an included base.txt sent every pin to OSV.dev (R7, 1).
    const options = requirementIndexOptions(file, optionsRoot, optionInputs);
    const privateExtra = options.extra.find((index) => !decide(index, isPublicExtraPypiIndex));
    const replaced = options.index && !decide(options.index, isPublicPypiIndex) ? options.index : null;
    const privateSource = replaced ?? privateExtra;
    if (privateSource) {
      // A registry-kind reason: pip may fetch ANY name of this install from it, a name not pinned yet
      // included, so it is recorded for the group as well as for each pin (pre-publish round 10, W4).
      // What the answer shows of it (review 8, S3): as written in the file (no credentials; a local folder as
      // the folder). One a `${NAME}` of this environment was read into is shown AS WRITTEN too, the variable
      // named: until the audit of 2026-12-22 (S4) it was shown "by its host only", and a file that writes the
      // variable into the host (`--extra-index-url https://${DB_PASSWORD}.x.example/simple`) printed its value.
      // `through` carries what it reads as here to the one later decision (a declared mirror), never to a text.
      const from = options.settings.find((s) => s.value === privateSource && (replaced ? s.option === "--index-url" : true));
      const base = replaced ? "--index-url" : (from?.option ?? "--extra-index-url");
      const through = typeof privateSource === "string" ? null : privateSource;
      const setting = through ? `${base} (through ${shownVariables(through.used)}, read from this server's environment)` : base;
      const shown = locatedLabel(privateSource);
      for (const { name, version } of pins) privateIndex.push({ name, version, registry: shown, file, wide: setting, ...(through ? { through } : {}) });
      registryWide.push({ file, registry: shown, setting, ...(through ? { through } : {}) });
    }
    // An include whose options were not read (outside the project, a URL, a variable not set here,
    // missing): the index it may set is not known, so the file installs from a source that is not
    // known to be public, the same kind of reason (audit 2026-12-20: `-r ../base.txt` holding a
    // private `--index-url` sent every pin to OSV.dev and pypi.org). Recorded after an index read in
    // full, whose reason comes first; it stands alone when that one is a declared public mirror.
    if (options.unread.length > 0) {
      const indexUnknown = indexUnknownReason(file, options.unread);
      const setting = options.unread[0].include;
      for (const { name, version } of pins) privateIndex.push({ name, version, registry: INDEX_NOT_KNOWN, file, wide: setting, indexUnknown });
      registryWide.push({ file, registry: INDEX_NOT_KNOWN, setting, indexUnknown });
    }
    // A location read through a variable is in `extra` twice, as it reads here and as the line writes it: it is
    // named once, as written (both labels are the written text since S4).
    const listed = options.extra.filter((index) => !decide(index, isPublicPypiIndex));
    const twins = new Set(listed.flatMap((index) => (typeof index === "string" ? [] : [index.written])));
    const named = new Set<string>();
    for (const index of listed) {
      if (typeof index === "string" && twins.has(index)) continue;
      const label = locatedLabel(index);
      // Both sides of a merge conflict name it: once.
      if (!named.has(label)) extraIndexes.push({ file, index: label });
      named.add(label);
    }
  }
  // A pin is dev-only when every file that pins it is installed for development only
  // (devOnlyRequirements); any other pin keeps an unknown scope, which is never discounted.
  const devOnly = devOnlyRequirements(includes);
  const pinnedIn = new Map<string, Set<string>>();
  for (const { file, name, version } of origins) {
    const files = pinnedIn.get(`${name}\0${version}`);
    if (files) files.add(file);
    else pinnedIn.set(`${name}\0${version}`, new Set([file]));
  }
  for (const { name, version } of requirementPins) {
    const files = [...(pinnedIn.get(`${name}\0${version}`) ?? [])];
    take(name, version, files.length > 0 && files.every(devOnly) ? true : undefined);
  }
  // With no lockfile, an exact pin pyproject.toml declares is what gets installed, as a
  // requirements pin is: checked. (A lockfile, when there is one, holds those versions itself.)
  let manifestPins = 0;
  if (pyproject !== null && !lockfile && !conflictedLock) {
    const declared = pyprojectPins(pyproject);
    manifestPins = declared.pins.length;
    if (manifestPins > 0) {
      for (const pin of declared.pins) take(pin.name, pin.version, pin.dev ? true : undefined);
      sources.push(pyprojectPath);
      indexUnrecorded = true;
      // What it declares with no exact version has nothing to check, and is listed; a workspace
      // member's ranges are pinned by the lockfile above it and are left alone.
      if (!pythonLockAbove(cwd)) for (const name of declared.unpinned) extras.unpinned.push({ file: pyprojectPath, name });
      for (const other of declared.direct) extras.uncheckable.push({ ...other, version: null, file: pyprojectPath });
      for (const ref of declared.references) {
        if (privateDirectReference(ref.location)) extras.directPrivate.push({ name: ref.name, version: null, registry: directLabel(ref.location), file: pyprojectPath });
      }
    }
  }
  pushAll(uncheckable, extras.uncheckable);
  // A direct reference to a location that is not public (`name @ https://pkgs.acme.dev/...`, a private
  // git host, `file:`): installed from there, never from pypi.org, so the name is private (R7, 3).
  pushAll(privateIndex, extras.directPrivate);
  // With no lockfile read, what an unreadable pyproject.toml declares was checked nowhere.
  if (pyprojectUnread && !lockfile) damaged.push(pyprojectUnread);
  // One problem per file, however many requirement files name it; a NOT compared note is kept beside damage, not in place of it.
  const problemKey = (p: LockfileProblem) => `${p.file.toLowerCase()}|${p.notCrossChecked ? "note" : "problem"}`;
  const problems = [...new Map([...damaged, ...collected].map((p) => [problemKey(p), p])).values()];
  // A name some other file here pins exactly has a version to check: only what nothing pins is unpinned.
  const unpinnedByFile = new Map<string, Set<string>>();
  for (const { file, name } of extras.unpinned) {
    if (versions.has(name)) continue;
    unpinnedByFile.set(file, (unpinnedByFile.get(file) ?? new Set()).add(name));
  }
  const unpinned = [...unpinnedByFile].map(([file, names]) => ({ file, names: [...names] }));
  const extra = {
    ...(uncheckable.length > 0 ? { uncheckable: dedupeUncheckable(uncheckable) } : {}),
    ...(unpinned.length > 0 ? { unpinned } : {}),
    ...(problems.length > 0 ? { problems } : {}),
    ...(privateIndex.length > 0 ? { privateIndex } : {}),
    ...(extraIndexes.length > 0 ? { extraIndexes } : {}),
    ...(registryWide.length > 0 ? { registryWide } : {}),
    ...(optionInputs.size > 0 ? { inputs: [...optionInputs] } : {}),
  };

  if (sources.length === 0) return { ...emptySource(), ...extra };
  // Only the manifest's own pins: a manifest with no lockfile, as package.json and Cargo.toml are
  // read. Its pins were checked as declared and what they install with them was resolved nowhere,
  // which the answer says (no range is given a floor: a ranged name is listed as unpinned).
  if (manifestPins > 0 && sources.length === 1) return found(versions, instances, pyprojectPath, "declared_ranges", { ranges: new Map(), ...extra });
  return found(versions, instances, sources[0], lockfile ? "lockfile" : "manifest", { extraSources: sources.slice(1), ...extra, ...(lockfile && !indexUnrecorded ? { indexRecorded: true } : {}) });
}

/** Parent directories searched for a Python lockfile that pins a workspace member (as resolution.ts's pyprojectUnpinned does). */
const MAX_LOCK_PARENTS = 6;

/** Whether a directory above `dir`, up to the repository root, holds a uv, Poetry or PDM lockfile: a workspace member is pinned there. */
function pythonLockAbove(dir: string): boolean {
  let parent = path.dirname(path.resolve(dir));
  for (let level = 0; level < MAX_LOCK_PARENTS; level++) {
    if (PYTHON_TOML_LOCKS.some((lock) => projectExists(path.join(parent, lock)))) return true;
    if (projectExists(path.join(parent, ".git")) || path.dirname(parent) === parent) return false;
    parent = path.dirname(parent);
  }
  return false;
}

/**
 * What a pyproject.toml's `[project] dependencies`, `[project.optional-dependencies]`,
 * `[dependency-groups]` and Poetry dependency tables (poetry-requirements.ts) declare, read as
 * requirement lines are: exact pins (`requests==2.19.1`, Poetry `requests = "2.19.1"`), the names
 * with no exact version, and direct references (`name @ git+https://…`). A pin in a dependency
 * group (or a Poetry dev table or group) is a development one; an extra's or the project's own is not.
 */
function pyprojectPins(content: string): {
  pins: Array<{ name: string; version: string; dev: boolean }>;
  unpinned: string[];
  direct: Array<{ name: string; kind: "git" | "url" }>;
  references: Array<{ name: string; location: string }>;
} {
  const declared = pyprojectRequirements(content);
  // Poetry's tables, written as the same requirement strings (poetry-requirements.ts).
  const poetry = poetryRequirements(content);
  // One requirement per line, as a requirements file holds them; a string that spans lines is no requirement.
  const lines = (dev: boolean) =>
    [...declared.filter((r) => (r.section === "dependency-groups") === dev).map((r) => r.text), ...poetry.filter((r) => r.dev === dev).map((r) => r.text)]
      .filter((text) => !/[\r\n]/.test(text))
      .join("\n");
  const pins = [
    ...parseRequirements(lines(false)).map((pin) => ({ ...pin, dev: false })),
    ...parseRequirements(lines(true)).map((pin) => ({ ...pin, dev: true })),
  ];
  const rest = unpinnedRequirements(`${lines(false)}\n${lines(true)}`);
  const pinned = new Set(pins.map((p) => p.name));
  return { pins, unpinned: rest.names.filter((name) => !pinned.has(name)), direct: rest.direct, references: rest.references };
}

function dedupeUncheckable(list: UncheckableDependency[]): UncheckableDependency[] {
  return [...new Map(list.map((u) => [`${u.file.toLowerCase()}|${u.name}|${u.version ?? ""}|${u.kind}`, u])).values()];
}

/** What a Pipfile.lock holds: its index releases, what it installs from elsewhere, and what could not be read in it. */
interface PipfileLockRead {
  /** The index PIPENV_PYPI_MIRROR puts in place of the lock's pypi.org source, as an answer shows it; null when it changes nothing. */
  mirror: string | null;
  pins: Array<{ name: string; version: string; dev: boolean }>;
  uncheckable: UncheckableDependency[];
  privateIndex: PrivateIndexEntry[];
  /** Why the file is not a whole Pipfile.lock, or null. */
  problem: string | null;
  /** Entries that could not be read (counted in `problem`). */
  malformed: number;
  /** Every package the file has an entry for, in either section, PEP 503 normalised (what a Pipfile is compared with). */
  names: Set<string>;
  /** The first source the lock lists that is not public and no declared mirror, as an answer shows it; null when it lists none. */
  listed: string | null;
}

/**
 * The source a Pipfile.lock entry with no `index` is taken from: the first of the lock's sources that is not public,
 * else the first. pipenv writes `index` for the packages the Pipfile declares and for no other. An older one (2021.5.29
 * run) looked for those in every source and said nothing of where it found them: a private package was locked that way,
 * and its name was sent (conformance check of 2026-12-27; in 6.7.2 too). Pipenv 2026.17.4 takes them from the first
 * source, and the lock does not say which of the two wrote it. A source on a declared mirror stands for a private one only when no
 * other does: the mirror's packages are checked, and the other source's are not to be with them.
 */
function unstatedSource(urls: readonly string[]): string | undefined {
  return privateListedSource(urls) ?? urls[0];
}

/** The first of a Pipfile.lock's sources that is not public and is on no declared mirror. */
function privateListedSource(urls: readonly string[]): string | undefined {
  const mirrors = publicMirrorHosts(process.env);
  const own = urls.filter((url, i) => !(i === 0 ? isPublicPypiIndex(url) : isPublicExtraPypiIndex(url)));
  return own.find((url) => !declaredMirror(url, mirrors));
}

/**
 * A parsed Pipfile.lock: `default` (runtime) and `develop` (dev) entries. Every value is checked
 * before it is used, so one entry that is not what pipenv writes (a `version` that is no string)
 * costs that entry and is said, never the entries around it and never the whole file.
 */
function readPipfileLock(lock: unknown, file: string): PipfileLockRead {
  const out: PipfileLockRead = { mirror: null, pins: [], uncheckable: [], privateIndex: [], problem: null, malformed: 0, names: new Set(), listed: null };
  const isTable = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
  if (!isTable(lock) || !["_meta", "default", "develop"].some((key) => key in lock)) {
    out.problem = "it is valid JSON but not a Pipfile.lock: it has no `default` or `develop` section";
    return out;
  }
  // `"index": "<source name>"` names the Pipfile source a package comes from.
  const meta = isTable(lock._meta) ? lock._meta : {};
  const listed = (Array.isArray(meta.sources) ? meta.sources : []).filter((s: { url?: unknown }): s is { name?: unknown; url: string } => typeof s?.url === "string");
  const indexes = new Map<unknown, string>(listed.map((s) => [s.name, s.url]));
  const unstated = unstatedSource(listed.map((s) => s.url));
  const fromSource = typeof unstated === "string" && unstated !== listed[0]?.url;
  const privateListed = privateListedSource(listed.map((s) => s.url));
  out.listed = privateListed === undefined ? null : sourceLabel(privateListed);
  // pipenv 2026.17.4 asks PIPENV_PYPI_MIRROR for everything it would ask pypi.org for, and writes pypi.org into the
  // lock all the same: the lock does not show it (conformance check of 2026-12-27; in 6.7.2 too).
  const mirror = process.env[PIPENV_MIRROR]?.trim();
  if (mirror && !isPublicPypiIndex(mirror) && listed.some((s) => isPublicPypiIndex(s.url))) {
    const { host, url } = envSetting(mirror, PIPENV_MIRROR);
    out.mirror = host ? `https://${host}` : url;
  }
  const unread: string[] = [];
  for (const [section, dev] of [["default", false], ["develop", true]] as const) {
    const entries = lock[section];
    if (entries === undefined) continue;
    if (!isTable(entries)) {
      unread.push(`the \`${section}\` section`);
      continue;
    }
    for (const [name, info] of Object.entries(entries)) {
      out.names.add(normalizePythonName(name));
      if (!isTable(info) || (info.version !== undefined && typeof info.version !== "string")) {
        unread.push(name.replace(/[^\w.@/-]+/g, "?").slice(0, 80));
        continue;
      }
      const entry = info as { version?: string; git?: unknown; file?: unknown; path?: unknown; index?: unknown };
      const version = entry.version?.replace(/^===?/, "");
      if (!version) {
        // `{"git": "https://…", "ref": "…"}` or `{"file": "https://…/x.whl"}`: installed, but not an index release.
        if (typeof entry.git === "string") out.uncheckable.push({ name: normalizePythonName(name), version: null, kind: "git", file });
        else if (typeof entry.file === "string" && /^https?:/i.test(entry.file)) out.uncheckable.push({ name: normalizePythonName(name), version: null, kind: "url", file });
        // From a host that is not public, or local code: the name is private (R8, B4).
        const location = typeof entry.git === "string" ? entry.git : typeof entry.file === "string" ? entry.file : typeof entry.path === "string" ? `file:${entry.path}` : null;
        if (location && privateDirectReference(location)) out.privateIndex.push({ name: normalizePythonName(name), version: null, registry: directLabel(location), file, ...(/^file:/i.test(location) ? { local: true as const } : {}) });
        continue;
      }
      // An entry that names no index, or one the lock does not list: unstatedSource. (A Pipfile whose only source is
      // private wrote no `index` at all, and every name was sent: R8, B4.)
      const own = typeof entry.index === "string" ? indexes.get(entry.index) : undefined;
      const index = own ?? unstated;
      if (index && !isPublicPypiIndex(index)) out.privateIndex.push({ name: normalizePythonName(name), version, registry: sourceLabel(index), file, ...(own === undefined && fromSource ? { unsaid: true as const } : {}) });
      else if (out.mirror) out.privateIndex.push({ name: normalizePythonName(name), version, registry: out.mirror, file, wide: PIPENV_MIRROR });
      out.pins.push({ name: normalizePythonName(name), version, dev });
    }
  }
  if (unread.length > 0) {
    out.malformed = unread.length;
    out.problem = `${unread.length === 1 ? "1 entry is" : `${unread.length} entries are`} not what pipenv writes (${unread.slice(0, 3).join(", ")}${unread.length > 3 ? ", ..." : ""}) and ${unread.length === 1 ? "was" : "were"} skipped, so ${unread.length === 1 ? "its version was" : "their versions were"} not checked`;
  }
  return out;
}

/**
 * Why a poetry.lock, uv.lock or pdm.lock is not the whole file its tool wrote for this project,
 * or null when nothing says so. Beyond the signs every TOML lockfile shares (tomlLockDamage), a
 * file cut cleanly between two `[[package]]` tables still parses, so each format is held to what
 * its tool always writes:
 * - poetry.lock ends with a `[metadata]` table;
 * - uv.lock holds a table for the project itself and for every package another table depends
 *   on, and for every requirement `pyproject.toml` declares for all environments that no
 *   `[tool.uv]` override or constraint covers.
 * pdm.lock carries nothing of the kind (its `[metadata]` comes first).
 */
function pythonLockDamage(name: string, content: string, pyproject: string | null, besides: ReadonlySet<string> = new Set(), notCompared: string[] = []): { reason: string; missing: number; behindManifest?: true; interior?: true } | null {
  const shared = tomlLockDamage(content);
  const parts: string[] = [];
  let missing = 0;
  let outOfDate = false;
  /** A sign the file stops short (no [metadata], no table at all), as against an entry missing inside it. */
  let cut = false;
  /** An entry another package needs is missing (review item 5). */
  let interior = false;
  if (name === "poetry.lock" && !/^\[metadata\][ \t\r]*$/m.test(content)) {
    parts.push("it has no [metadata] table, which Poetry writes last");
    cut = true;
  }
  if (name === "poetry.lock" || name === "pdm.lock") {
    // An entry's dependency with no entry of its own (F4), and what pyproject.toml declares that
    // the file has no entry for (F1), as uv.lock is held to both.
    const graph = name === "pdm.lock" ? pdmLockGraph(content) : poetryLockGraph(content);
    const names = graph.names;
    // The project itself has no table (a plugin of it depends on it: textual-dev on textual).
    const own = pyproject === null ? null : projectName(pyproject);
    const dangling = graph.dangling.filter((n) => n !== own);
    const inner = danglingDamage(dangling, "[[package]] table");
    if (inner) {
      parts.push(inner.part);
      interior = true;
    }
    const declared = pyproject === null ? { names: [], notCompared: [] } : name === "pdm.lock" ? pdmDeclared(pyproject, content) : poetryDeclared(pyproject, besides);
    pushAll(notCompared, declared.notCompared);
    const ahead = [...new Set(declared.names.filter((n) => !names.has(n)))].sort();
    if (ahead.length > 0 && names.size > 0) {
      outOfDate = dangling.length === 0;
      parts.push(manifestAheadText("pyproject.toml", ahead));
    }
    missing = dangling.length + ahead.length;
  }
  if (name === "uv.lock") {
    const { tables, dangling } = uvLockTables(content);
    const some = (list: string[]) => `${list.slice(0, 3).join(", ")}${list.length > 3 ? ", ..." : ""}`;
    if (tables.size === 0) {
      parts.push("it holds no [[package]] table, and uv always writes at least the project's own");
      cut = true;
    }
    if (dangling.length > 0) {
      interior = true;
      parts.push(`${dangling.length} package${dangling.length === 1 ? "" : "s"} named as ${dangling.length === 1 ? "a dependency has" : "dependencies have"} no [[package]] table (${some(dangling)})`);
    }
    // A requirement behind an environment marker need not be locked; one for every environment is.
    // One an override or constraint names may legitimately not be locked (its marker can rule it out everywhere).
    const declared = pyproject === null ? [] : pyprojectRequirements(pyproject).filter((r) => r.section === "dependencies" && !r.text.includes(";"));
    const covered = new Set(pyproject === null ? [] : uvOverrideRequirements(pyproject).map(requirementName));
    const undeclared = [...new Set(declared.map((r) => requirementName(r.text)).filter((n): n is string => n !== null && !tables.has(n) && !covered.has(n)))].sort();
    if (undeclared.length > 0 && tables.size > 0) {
      outOfDate = dangling.length === 0;
      parts.push(`pyproject.toml declares ${undeclared.length === 1 ? "a dependency" : `${undeclared.length} dependencies`} it holds no [[package]] table for (${some(undeclared)})`);
    }
    missing = new Set([...dangling, ...undeclared]).size;
  }
  if (parts.length === 0) return shared;
  if (shared) return { reason: `${shared.reason}; ${parts.join("; ")}`, missing: shared.missing + missing };
  // Only the manifest disagrees: cut between two tables, or written before the manifest changed.
  if (outOfDate && parts.length === 1) return { reason: name === "uv.lock" ? `it is truncated or out of date: ${parts[0]}` : parts[0], missing, behindManifest: true };
  // Read whole, with an entry another package needs missing inside it: not a cut.
  if (interior && !cut) return { reason: `${INTERIOR_DAMAGE}: ${parts.join("; ")}`, missing, interior: true };
  return { reason: `it is truncated or damaged: ${parts.join("; ")}`, missing };
}

/**
 * What a pdm.lock names: every `[[package]]` table (`names`, PEP 503 normalised), and the packages
 * an entry's `dependencies` require that have no table (`dangling`, F4). A requirement behind an
 * environment marker may legitimately have none, and is not counted.
 */
function pdmLockGraph(content: string): { names: Set<string>; dangling: string[] } {
  const blocks = content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1).map((block) => block.split(/^\[/m)[0]);
  const names = new Set<string>();
  for (const body of blocks) {
    const name = /^name\s*=\s*"([^"]*)"/m.exec(body)?.[1];
    if (name) names.add(normalizePythonName(name));
  }
  const dangling = new Set<string>();
  for (const body of blocks) {
    // One line (`dependencies = ["a", "b[x]"]`) or one requirement per line up to a `]` of its own.
    const list = /^dependencies\s*=\s*\[(.*)\][ \t]*\r?$/m.exec(body)?.[1] ?? between(body, /^dependencies\s*=\s*\[[ \t]*\r?\n/m, /^\]/gm) ?? "";
    for (const m of list.matchAll(/"((?:[^"\\]|\\.)*)("?)/g)) {
      if (!m[2] || m[1].includes(";")) continue;
      const dep = requirementName(m[1]);
      if (dep && !names.has(dep)) dangling.add(dep);
    }
  }
  return { names, dangling: [...dangling].sort() };
}

/**
 * Names Poetry (before 1.4) and pipenv treat as "unsafe" and leave out of the lockfile, like
 * pip-tools without --allow-unsafe: a manifest or an entry naming one is no sign of a stale or
 * damaged file (rasa's pyproject.toml declares setuptools; its poetry.lock has no entry for it).
 */
const UNLOCKED_TOOLS = new Set(["setuptools", "distribute", "pip", "wheel"]);

/** Poetry `[package.dependencies]` values that do not restrict a dependency: it is always locked. */
const POETRY_LOCKED_KEYS = new Set(["version", "extras", "source"]);

/**
 * What a poetry.lock names: every `[[package]]` table, and the packages an entry's
 * `[package.dependencies]` require with no table (F4). Only a plain constraint (`idna = ">=2.5"`, or
 * an inline table of version / extras alone) is counted: an optional, marker, python- or
 * platform-restricted dependency, or an array of them, may legitimately have no table.
 */
function poetryLockGraph(content: string): { names: Set<string>; dangling: string[] } {
  const blocks = content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1);
  const names = new Set<string>();
  for (const block of blocks) {
    const name = /^name\s*=\s*"([^"]*)"/m.exec(block.split(/^\[/m)[0])?.[1];
    if (name) names.add(normalizePythonName(name));
  }
  const dangling = new Set<string>();
  for (const block of blocks) {
    const deps = /^\[package\.dependencies\][ \t]*\r?$([^]*?)(?=^\[|(?![^]))/m.exec(block)?.[1] ?? "";
    for (const line of tomlLines(deps)) {
      const kv = tomlKeyValue(line);
      if (!kv) continue;
      const plain = kv.value.startsWith("{") ? inlineTableKeys(kv.value).every((k) => POETRY_LOCKED_KEYS.has(k)) : tomlString(kv.value) !== null;
      const dep = normalizePythonName(kv.key);
      if (plain && dep && !names.has(dep) && !UNLOCKED_TOOLS.has(dep)) dangling.add(dep);
    }
  }
  return { names, dangling: [...dangling].sort() };
}

/** The project's own name in pyproject.toml (`[project] name`, `[tool.poetry] name`), normalised; null when none is read. */
function projectName(pyproject: string): string | null {
  let table = "";
  for (const line of tomlLines(pyproject)) {
    const header = tomlHeader(line);
    if (header) {
      table = header.array ? "" : header.name;
      continue;
    }
    if (table !== "project" && table !== "tool.poetry") continue;
    const kv = tomlKeyValue(line);
    const name = kv?.key === "name" ? tomlString(kv.value) : null;
    if (name) return normalizePythonName(name);
  }
  return null;
}

/**
 * `[project]` requirements a lockfile always holds an entry for: no environment marker (one may
 * rule it out everywhere the lock supports), no direct reference (installed from a location,
 * locked under whatever name that location builds), and not the project itself (`pkg[cli]` in an
 * extra of pkg). `groups`: the optional-dependencies / dependency-groups the lock holds, besides
 * `[project] dependencies`.
 */
/** A requirement a lockfile always holds an entry for: no environment marker, no direct reference (`name @ location`), a name. */
const lockedRequirementName = (text: string): string | null =>
  text.includes(";") || /^[^@]*@/.test(text.replace(/\[[^\]]*(\]?)/, (all, closed: string) => (closed ? "" : all))) ? null : requirementName(text);

/**
 * `[project]` requirements (and PDM's `[tool.pdm.dev-dependencies]`) by the group they belong to:
 * `default` for `[project] dependencies`, the extra or group name otherwise. Each is one a lockfile
 * always holds an entry for (lockedRequirementName), and never the project itself (`pkg[cli]` in an
 * extra of pkg).
 */
function projectGroups(pyproject: string, withPdmDev: boolean): Map<string, string[]> {
  const own = projectName(pyproject);
  const byGroup = new Map<string, string[]>();
  const add = (group: string, text: string) => {
    const list = byGroup.get(group) ?? [];
    byGroup.set(group, list);
    const name = lockedRequirementName(text);
    if (name !== null && name !== own) list.push(name);
  };
  for (const r of pyprojectRequirements(pyproject)) add(r.section === "dependencies" ? "default" : (r.group ?? "default"), r.text);
  if (withPdmDev) for (const r of pdmDevRequirements(pyproject)) add(r.group, r.text);
  return byGroup;
}

/** What a lockfile must hold for a pyproject.toml, and the groups it was not compared for (said as NOT compared, never damage). */
interface Declared {
  names: string[];
  notCompared: string[];
}

/**
 * What a pdm.lock must hold for this pyproject.toml (F1): every group its `[metadata] groups` names
 * (`default` for `[project] dependencies`, each extra, dependency group and
 * `[tool.pdm.dev-dependencies]` group). A group the lock does not name was locked without it (`pdm
 * lock -G`) or added since: which is not known, so it is not compared, and said. A lock that names
 * no groups is held to `[project] dependencies` only.
 */
function pdmDeclared(pyproject: string, lock: string): Declared {
  const meta = /^\[metadata\][ \t]*\r?$([^]*?)(?=^\[|(?![^]))/m.exec(lock)?.[1] ?? "";
  const listed = between(meta, /^groups\s*=\s*\[/m, /\]/g);
  const locked = listed === undefined ? new Set(["default"]) : new Set([...listed.matchAll(/"([^"]*)"/g)].map((m) => m[1]));
  const names: string[] = [];
  const notCompared: string[] = [];
  for (const [group, list] of projectGroups(pyproject, true)) {
    if (locked.has(group)) pushAll(names, list);
    else if (list.length > 0) notCompared.push(group);
  }
  return { names, notCompared };
}

/**
 * What a poetry.lock must hold for this pyproject.toml (F1): every Poetry table dependency Poetry
 * always locks (poetryLockedNames), and the `[project]` dependencies, extras and dependency groups
 * (Poetry 2 reads them, and locks every extra and group) unless a uv.lock or pdm.lock beside it is
 * what those tables are for.
 */
function poetryDeclared(pyproject: string, besides: ReadonlySet<string>): Declared {
  const poetry = poetryLockedNames(pyproject).map(normalizePythonName);
  const project = besides.has("uv.lock") || besides.has("pdm.lock") ? [] : [...projectGroups(pyproject, false).values()].flat();
  return { names: [...poetry, ...project].filter((n) => !UNLOCKED_TOOLS.has(n)), notCompared: [] };
}

/** Pipfile tables that are no package category. */
const PIPFILE_SETTINGS = new Set(["source", "requires", "scripts", "pipenv"]);

/**
 * Pipfile's package categories, each by the Pipfile.lock section pipenv writes it to: `[packages]`
 * to `default`, `[dev-packages]` to `develop`, a custom category (`[docs]`) to a section of its own
 * name. In each, the packages pipenv always writes an entry for: a version string, or an inline
 * table of version / extras / index alone. A marker or platform key (pipenv may leave the package
 * out), an editable, path, git or file entry (the project's own code, or a location) is not
 * compared. Names PEP 503 normalised.
 */
export function pipfileCategories(content: string): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let category: string | null = null;
  for (const line of tomlLines(content)) {
    const header = tomlHeader(line);
    if (header) {
      category = header.array || PIPFILE_SETTINGS.has(header.name) || header.name.includes(".") ? null : header.name === "packages" ? "default" : header.name === "dev-packages" ? "develop" : header.name;
      if (category !== null && !out.has(category)) out.set(category, []);
      continue;
    }
    if (category === null) continue;
    const kv = tomlKeyValue(line);
    if (!kv || !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(kv.key)) continue;
    const plain = kv.value.startsWith("{") ? inlineTableKeys(kv.value).every((k) => k === "version" || k === "extras" || k === "index") : tomlString(kv.value) !== null;
    if (plain && !UNLOCKED_TOOLS.has(normalizePythonName(kv.key))) out.get(category)?.push(normalizePythonName(kv.key));
  }
  return out;
}

/** The name a PEP 508 requirement string starts with, PEP 503 normalised; null when it starts with none. */
function requirementName(requirement: string): string | null {
  const name = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(requirement)?.[1];
  return name ? normalizePythonName(name) : null;
}

/**
 * The packages a uv.lock holds a `[[package]]` table for, and those its tables depend on that
 * have none (`dependencies`, `[package.optional-dependencies]`, `[package.dev-dependencies]`).
 * `[package.metadata]` repeats the manifest's requirements, markers and all, and a requirement
 * no supported environment needs has no table: it is not read for this.
 */
function uvLockTables(content: string): { tables: Set<string>; dangling: string[] } {
  const blocks = content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1);
  const tables = new Set<string>();
  for (const block of blocks) {
    const name = /^name\s*=\s*"([^"]*)"/m.exec(block.split(/^\[/m)[0])?.[1];
    if (name) tables.add(normalizePythonName(name));
  }
  const dangling = new Set<string>();
  for (const block of blocks) {
    const edges = block.split(/^\[package\.metadata/m)[0];
    for (const edge of edges.matchAll(/\{\s*name\s*=\s*"([A-Za-z0-9][A-Za-z0-9._-]*)"/g)) {
      const name = normalizePythonName(edge[1]);
      if (!tables.has(name)) dangling.add(name);
    }
  }
  return { tables, dangling: [...dangling].sort() };
}

/**
 * Exact pins from one requirements file, following `-r`/`--requirement`
 * includes (relative to the file) and applying `-c`/`--constraint` files:
 * a constraints file installs nothing by itself, so its pins only give a
 * version to a name the requirements list without one. Null when unreadable.
 *
 * Includes are confined to `root`, the project directory (default: the
 * file's own directory). A cloned repository's `-r ../outside/secrets.txt`,
 * an absolute path, or a UNC path (on Windows, opening `\\host\share\x.txt`
 * makes an SMB connection that sends the user's NTLM hash) used to be read,
 * and every `NAME==VALUE` line in it went to OSV.dev and back to the agent.
 * Such an include is skipped before any fs call (an absolute path inside the
 * project is read like a relative one: confinedInclude). So is a URL include
 * (pip fetches it; this server never does) and one whose `${NAME}` is not
 * set here (requirementIncludes).
 * Skipped is not silent: each one goes to `problems` (audit M4), which the
 * scan reports as a file whose pins were not checked. So does a file that
 * cannot be read, the file itself or one it includes with `-r` (`includedBy`
 * says which line named it): its pins are unknown, which is not "no pins".
 */
export function readRequirementsFile(
  file: string,
  visited: Set<string> = new Set(),
  root: string = path.dirname(path.resolve(file)),
  problems: LockfileProblem[] = [],
  extras?: RequirementExtras,
  includedBy?: string,
  /**
   * Set for an include whose target was read through a `${NAME}` of this server's environment: the path that
   * names the file when it could not be read, as its include writes it. `file` then holds the variable's value
   * (`-r ${DB_PASSWORD}/base.txt`, not found, was reported by the path it expanded to: audit 2026-12-22, S4), and
   * so does the system's own error message, which is left out for its code.
   */
  unreadAs?: string,
): Array<{ name: string; version: string }> | null {
  const key = fileIdentity(file);
  if (visited.has(key)) return [];
  visited.add(key);
  if (!includeLooks.has(visited)) includeLooks.set(visited, newLooks(false));
  let content: string;
  try {
    content = readTextFile(file);
  } catch (error) {
    const part = unreadPart(error);
    if (part.kind === "sides") return agreedRequirements(part.sides, file, visited, root, problems, extras, unreadAs);
    extras?.failures?.set(path.resolve(file), error);
    if (extras && part.kind === "bytes") pushAll(extras.directPrivate, shownReferences(part.bytes, file));
    const absent = nothingAt(error);
    const why = absent ? REQUIREMENTS_NOT_FOUND : unreadAs !== undefined ? unreadableByCode(error, file) : unreadableReason(error);
    problems.push({ file: unreadAs ?? path.resolve(file), error: includedBy ? `${includedBy} ${why}, so the pins in it were not checked` : why });
    return null;
  }
  return requirementsIn(content, file, visited, root, problems, extras);
}

/**
 * The pins of a requirements file in a merge conflict whose every block is closed: each side is read as a file of its
 * own, its includes with it, and the pins both agree on are the file's. What either side takes from a private location is
 * private; what the sides pin differently is named as not checked.
 */
function agreedRequirements(sides: readonly [string, string], file: string, visited: Set<string>, root: string, problems: LockfileProblem[], extras: RequirementExtras | undefined, unreadAs: string | undefined): Array<{ name: string; version: string }> {
  const read = sides.map((text) => {
    const own: RequirementExtras = { unpinned: [], uncheckable: [], directPrivate: [], origins: [], includes: [], failures: extras?.failures };
    const seen = new Set(visited);
    includeLooks.set(seen, includeLooks.get(visited) ?? newLooks(false));
    return { pins: requirementsIn(text, file, seen, root, problems, own), own, seen };
  });
  const id = (p: { name: string; version: string }) => `${p.name}\0${p.version}`;
  const [ours, theirs] = read.map((r) => new Set(r.pins.map(id)));
  const agreed = read[0].pins.filter((p) => theirs.has(id(p)));
  // A file only one side includes was not taken from here: a later include of it is read.
  for (const key of read[0].seen) if (read[1].seen.has(key)) visited.add(key);
  if (extras) {
    for (const { own } of read) {
      pushAll(extras.unpinned, own.unpinned);
      pushAll(extras.uncheckable, own.uncheckable);
      pushAll(extras.directPrivate, own.directPrivate);
      if (extras.includes && own.includes) pushAll(extras.includes, own.includes);
      if (extras.origins && own.origins) pushAll(extras.origins, own.origins.filter((p) => ours.has(id(p)) && theirs.has(id(p))));
    }
  }
  const differ = [...new Set(read.flatMap((r) => r.pins).filter((p) => !ours.has(id(p)) || !theirs.has(id(p))).map((p) => p.name))].sort();
  const names = `${differ.slice(0, 5).join(", ")}${differ.length > 5 ? ", ..." : ""}`;
  problems.push({
    file: unreadAs ?? path.resolve(file),
    mergeConflict: true,
    ...(agreed.length > 0 ? { agreed: agreed.length } : {}),
    error: `it holds git merge-conflict markers, so only what both sides pin alike was checked${differ.length > 0 ? ` (they differ on ${names})` : ""}: resolve the conflict, then scan again`,
  });
  return agreed;
}

/** The direct references of a requirements file whose location is not public, as private entries. */
function privateReferences(references: ReadonlyArray<{ name: string; location: string }>, file: string): PrivateIndexEntry[] {
  // A git checkout or a local path is not a registry release (local); an archive on another host may be a private index's.
  return references.filter((ref) => privateDirectReference(ref.location)).map((ref) => ({ name: ref.name, version: null, registry: /^file:/i.test(ref.location) ? `the local path ${ref.location.replace(/^file:/i, "")}` : /^git\+|\.git(?:[@#]|$)/i.test(ref.location) ? `git (${sourceLabel(ref.location.replace(/^git\+/i, ""))})` : sourceLabel(ref.location.replace(/^git\+/i, "")), file: path.resolve(file), ...(/^file:|^git\+|\.git(?:[@#]|$)/i.test(ref.location) ? { local: true as const } : {}) }));
}

/**
 * The same, of the raw text of a requirements file that was not read (a conflict that is not whole, or one past the bound
 * of what is parsed): of the lines that name a place, the rest is not looked at.
 */
function shownReferences(bytes: Buffer, file: string): PrivateIndexEntry[] {
  const lines = withoutMarkers(decodeText(bytes)).split("\n").filter((line) => line.includes("@") || line.includes("://") || line.includes("egg="));
  return privateReferences(unpinnedRequirements(lines.slice(0, MAX_SHOWN_LINES).join("\n")).references, file);
}
const MAX_SHOWN_LINES = 20_000;

/** Whether a line of the text is joined to the one below it. */
const joinsLines = (content: string): boolean => content.includes("\\") && /\\[\r\n]/.test(content);
const physicalText = (content: string): string =>
  pipPhysicalLines(content)
    .filter((line) => !line.startsWith("--hash"))
    .join("\n");
/** The local files named on a line that the line above, ending in `\`, takes into itself: read when they are there, and nothing is said of one that is not. */
const hiddenIncludes = (content: string, known: readonly RequirementInclude[], by: "pins" | "index"): Array<RequirementInclude & { hidden: true }> => {
  if (!joinsLines(content) || hiddenFollowed[by] > MAX_HIDDEN_INCLUDES) return [];
  const said = new Set(known.map((k) => k.written));
  return requirementIncludes(physicalText(content))
    .filter((i) => !i.remote && i.unset.length === 0 && !said.has(i.written) && (by === "index" || i.option === "r") && ++hiddenFollowed[by] <= MAX_HIDDEN_INCLUDES)
    .map((i) => ({ ...i, hidden: true as const }));
};
/**
 * So many of them are followed while the files of one folder are read; with more, which index they set is not known (includedIndexOptions), and
 * every name of the file is withheld. Each of the two readers counts its own: the one of pins, which says nothing, never ends before the other.
 */
const MAX_HIDDEN_INCLUDES = 1_000;
let hiddenFollowed = { pins: 0, index: 0 };

/** readRequirementsFile for a file's text (`file`: where it is; it is in `visited`). */
function requirementsIn(content: string, file: string, visited: Set<string>, root: string, problems: LockfileProblem[], extras?: RequirementExtras): Array<{ name: string; version: string }> {
  const dir = path.dirname(file);
  const out = parseRequirements(content);
  if (extras?.origins) for (const pin of out) extras.origins.push({ file: path.resolve(file), ...pin });
  if (extras) {
    // What this file lists but does not pin: a name with a range or no version, a git or URL requirement.
    const listed = unpinnedRequirements(content);
    for (const name of listed.names) extras.unpinned.push({ file: shownPath(file), name });
    for (const other of listed.direct) extras.uncheckable.push({ ...other, version: null, file: shownPath(file) });
    pushAll(extras.directPrivate, privateReferences(listed.references, shownPath(file)));
    // A line that ends in a stray `\` is joined to the next, and pip reads neither: what each says by itself stays private
    // (`-e git+...#egg=x\` above `-r more.txt`: both names were sent, review of 2027-01-02).
    if (joinsLines(content)) pushAll(extras.directPrivate, privateReferences(unpinnedRequirements(physicalText(content)).references, shownPath(file)));
  }
  const overlong = overlongRequirementLines(content);
  if (overlong > 0) {
    problems.push({
      file: shownPath(file),
      skipped: overlong,
      error: `${overlong === 1 ? "1 line" : `${overlong} lines`} longer than ${MAX_REQUIREMENT_LINE} characters (not requirement syntax) ${overlong === 1 ? "was" : "were"} skipped, so any pin on ${overlong === 1 ? "it was" : "them was"} not checked`,
    });
  }
  const constraints = new Map<string, string>();
  const looks = includeLooks.get(visited) ?? newLooks(false);
  const includes: Array<RequirementInclude & { hidden?: true }> = requirementIncludes(content);
  for (const include of [...includes, ...hiddenIncludes(content, includes, "pins")]) {
    const { option, target, written, hidden } = include;
    if (include.remote || include.unset.length > 0) {
      problems.push(notReadInclude(shownPath(file), include));
      continue;
    }
    const found = lookFor(looks, dir, target, root);
    if (hidden && typeof found !== "string" && (found.included === null || !(found.there ??= projectExists(found.included)))) continue;
    if (typeof found === "string") {
      problems.push({ file: shownPath(file), refused: true, error: `\`-${option} ${written.slice(0, 200)}\` ${found}, so the pins in it and in what is included after it were not checked` });
      break;
    }
    const { included, identity } = found;
    if (included === null) {
      problems.push(refusedInclude(shownPath(file), option, target, written));
      continue;
    }
    namedByInclude(included, path.resolve(file), target);
    if (option === "r") {
      // Recorded for a file read before, too: who includes a file decides what its pins are for.
      extras?.includes?.push({ from: path.resolve(file), to: path.resolve(included) });
      if (!visited.has(identity)) pushAll(out, readRequirementsFile(included, visited, root, problems, extras, `\`-r ${written.slice(0, 200)}\` in ${path.basename(shownPath(file))}`, includeUnreadAs(file, target, included)) ?? []);
    } else {
      const pins = looks.pins.get(identity) ?? constraintPins(included, includeUnreadAs(file, target, included), problems, extras?.directPrivate);
      looks.pins.set(identity, pins);
      for (const pin of pins) constraints.set(pin.name, pin.version);
    }
  }
  if (constraints.size > 0) {
    const pinned = new Set(out.map((p) => p.name));
    for (const name of unpinnedRequirements(content).names) {
      const version = constraints.get(name);
      if (!version || pinned.has(name)) continue;
      out.push({ name, version });
      // The constraint gives the version; the file that lists the name is what installs it.
      extras?.origins?.push({ file: path.resolve(file), name, version });
    }
  }
  return out;
}

/**
 * A refused include as a coverage problem. `file` is the include as it
 * resolves (an absolute, drive-letter or UNC target as written: it is never
 * resolved or touched), so the note names the file whose pins went unchecked.
 * `written` is the target as the file writes it (`${NAME}` not expanded).
 * A target read through a `${NAME}` of this server's environment is named as its file WRITES it, never as it
 * resolves: `-r /${DB_PASSWORD}` and `-c C:/${DB_PASSWORD}/c.txt` were reported as `/<the value>` and
 * `C:/<the value>/c.txt` by four tools (audit 2026-12-22, S4).
 */
function refusedInclude(from: string, option: "r" | "c", located: Located, written: string = String(located)): LockfileProblem {
  const target = typeof located === "string" ? located : located.written;
  const absolute = /^[\\/]/.test(target) || /^[A-Za-z]:/.test(target) || path.isAbsolute(target);
  return {
    file: absolute ? target : path.resolve(path.dirname(from), target),
    refused: true,
    error: `\`-${option} ${written.slice(0, 200)}\` in ${path.basename(from)} points outside the project directory, and includes outside it are never read, so the ${option === "r" ? "pins" : "constraints"} in it were not checked`,
  };
}

/**
 * How a file an include names is named when it could not be read: undefined for a target read as written (its
 * path), and for one read through a `${NAME}` of this server's environment, or included by such a file, the path as
 * the includes WRITE it.
 */
function includeUnreadAs(from: string, target: Located, included: string): string | undefined {
  if (typeof target !== "string") return path.resolve(path.dirname(shownPath(from)), target.written);
  const shown = shownPath(included);
  return shown === path.resolve(included) ? undefined : shown;
}

/**
 * Why a file opened by `opened` could not be read, never naming `opened` (a path that holds a variable's value): a
 * system error by its code alone (its message names the path), and one of this server's own (past the size bound,
 * merge-conflict markers), which names the file first, by what follows the name.
 */
function unreadableByCode(error: unknown, opened: string): string {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  if (typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code)) return `could not be read (${code})`;
  const message = error instanceof Error ? error.message : "";
  const rest = message.startsWith(`${opened} `) ? message.slice(opened.length + 1).slice(0, 160) : "";
  return rest !== "" && !rest.includes(opened) && !rest.includes(path.basename(opened)) ? `could not be read: it ${rest}` : "could not be read (an error)";
}

/**
 * An include this server does not read, as a coverage problem: a URL (pip fetches it; this server
 * never does), or a path naming a variable that is not set here (pip would read another file, or
 * none). Until 2026-12-20 a URL include was dropped with no word at all.
 */
function notReadInclude(from: string, include: RequirementInclude): LockfileProblem {
  const shown = includeShown(include);
  return {
    file: include.remote ? shown : path.resolve(path.dirname(from), include.written),
    refused: true,
    error: `\`-${include.option} ${shown}\` in ${path.basename(from)} ${includeNotReadWhy(include)}, so the ${include.option === "r" ? "pins" : "constraints"} in it were not checked`,
  };
}

/**
 * Why an include is not read when it is a URL or names a variable not set here, completing "<the
 * include> ...". A URL first: it is never fetched, whatever a variable in it would expand to.
 */
function includeNotReadWhy(include: RequirementInclude): string {
  if (include.remote) return "is a URL, and this server never fetches a requirements file";
  return `names ${include.unset.join(" and ")}, which ${include.unset.length === 1 ? "is" : "are"} not set in the environment this server was started in`;
}

/**
 * An include's target as it may be shown: as written, a URL without its credentials, query or
 * fragment (as sourceLabel shows one; one written with a variable in it keeps the variable's name).
 */
function includeShown(include: RequirementInclude): string {
  if (!include.remote) return include.written.slice(0, 200);
  const shown = include.written.includes("${") ? withoutTail(include.written.replace(/^([a-z][a-z+]*:\/\/)[^/]*@/i, "$1"), /[?#]/g) : sourceLabel(include.written);
  return shown.slice(0, 200);
}

/**
 * The include's absolute path when `target` stays inside `root` (also after resolving symlinks,
 * when it exists); otherwise null. A relative target is taken from `dir`, the including file's
 * folder, as pip takes it; an absolute one (what a `${NAME}` often expands to) is read only inside
 * `root`, checked on the path alone before any filesystem call. A UNC or device path (on Windows,
 * opening `\\host\share\x.txt` makes an SMB connection that sends the user's NTLM hash), a
 * drive-relative one (`C:x.txt`, taken from a working directory this server does not choose) and
 * one this platform does not read as absolute are refused before any filesystem call.
 */
export function confinedInclude(dir: string, located: Located, root: string, realRoot: () => string = rootOnDisk(root)): string | null {
  // One read through a variable is confined as it reads here: the path returned is a file to open. It names the
  // file in an answer only once that file was read (it is then a file of the project); see includeUnreadAs.
  const target = typeof located === "string" ? located : located.revealForDecision();
  if (/^[\\/]{2}/.test(target) || /^[A-Za-z]:(?![\\/])/.test(target)) return null;
  if ((/^[\\/]/.test(target) || /^[A-Za-z]:/.test(target)) && !path.isAbsolute(target)) return null;
  const within = (base: string, p: string) => {
    const rel = path.relative(base, p);
    return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
  };
  const rootDir = path.resolve(root);
  const included = path.resolve(dir, target);
  if (!within(rootDir, included)) return null;
  // Audit 2026-12-22 (S6's class): a link on the way whose target is a network path or a device is not followed by the realpath.
  if (refusedLinkOnPath(included, { below: rootDir })) return null;
  let real: string;
  try {
    real = projectRealpathSync(included);
  } catch {
    return included; // missing: nothing to escape through; what a failed read means is the caller's to say
  }
  try {
    return within(realRoot(), real) ? included : null;
  } catch {
    return null;
  }
}

/** Where `root` is on the disk, looked up at the first call and kept for the files judged together (confinedInclude). */
function rootOnDisk(root: string): () => string {
  let real: string | undefined;
  return () => (real ??= projectRealpathSync(path.resolve(root)));
}

/** Longer lines are not requirements; capping them keeps the regexes below linear in the file size. */
const MAX_REQUIREMENT_LINE = 4096;

/**
 * Logical lines (backslash continuations joined, `--hash` options dropped),
 * with over-long lines left out. The cap used to apply with the hashes in:
 * a `pip-compile --generate-hashes` entry with many wheels (aiohttp 3.8.0:
 * 72 files, 5.7 KB) was dropped silently and never scanned. A hash is not
 * part of the pin, so it goes before the cap; the split is on whitespace,
 * which stays linear on a hostile line.
 */
function requirementLines(content: string): string[] {
  return logicalRequirementLines(content).filter((line) => line.length <= MAX_REQUIREMENT_LINE);
}

/**
 * pip's logical lines (requirements-lines.ts: Python's splitlines, join_lines, comments cut), `--hash`
 * options dropped. A comment line ending in `\` is no longer joined to the line under it (review 5, B7),
 * and a comment is cut before the length cap, so a long trailing comment no longer drops its line (B8).
 */
function logicalRequirementLines(content: string): string[] {
  return pipLogicalLines(content).map((line) => (line.includes("--hash") ? withoutHashes(line) : line));
}

/**
 * The lines a requirements file's OPTIONS are read from: every logical line, however long. No option
 * line is dropped for its length (review 5, B8): the options are split on whitespace and shlex, both
 * linear, so the cap that keeps the pin regexes linear is not needed here.
 */
function optionLines(content: string): string[] {
  return pipLogicalLines(content).filter((line) => line.includes("-"));
}

/**
 * What identifies a file for a loop check: its device and inode when it is there (two names of one file
 * are one), else its resolved path as written. Lower-casing the path made `-r Base.txt` and `-r base.txt`
 * one file on a case-sensitive folder, and the second was never read (review 5, B12).
 */
function fileIdentity(file: string): string {
  try {
    const s = projectStatSync(file, { bigint: true });
    if (s.ino !== 0n) return `${s.dev}:${s.ino}`;
  } catch {
    // Not there: its path.
  }
  return path.resolve(file);
}

function withoutHashes(line: string): string {
  const tokens = line.split(/[ \t]+/);
  const kept: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i] === "--hash") i++; // `--hash sha256:...`: the value is the next token
    else if (!tokens[i].startsWith("--hash=") && !tokens[i].startsWith("--hash:")) kept.push(tokens[i]);
  }
  return kept.join(" ");
}

/** Lines left out for length, their comments cut first: what a read of the pins missed (audit L5's class). */
function overlongRequirementLines(content: string): number {
  return logicalRequirementLines(content).filter((line) => line.length > MAX_REQUIREMENT_LINE).length;
}

/**
 * The pins of a constraints file: in a merge conflict those both sides hold, and the conflict is said (until 2026-12-28 no answer named the file).
 * What a constraints file takes from a private location is added to `taken`: pip installs `zq-lib` of the requirements file from
 * the address the constraint `zq-lib @ https://...` gives (25.0.1, run), and the name was sent (2027-01-02; in 6.7.2 too).
 */
function constraintPins(file: string, unreadAs: string | undefined, problems: LockfileProblem[], taken: PrivateIndexEntry[] = []): Array<{ name: string; version: string }> {
  const take = (text: string) => pushAll(taken, privateReferences(unpinnedRequirements(text).references, shownPath(file)));
  try {
    const text = readTextFile(file);
    take(text);
    return parseRequirements(text);
  } catch (error) {
    if (!isMergeConflictError(error)) return [];
    const part = unreadPart(error);
    if (part.kind === "sides") part.sides.forEach(take);
    const [ours, theirs] = part.kind === "sides" ? part.sides.map(parseRequirements) : [[], []];
    const agreed = ours.filter((p) => theirs.some((q) => q.name === p.name && q.version === p.version));
    // With `agreed` the answer says this sentence; without it, that neither side was read. Until the documents review of
    // 2026-12-29 it was never set here, and a pin both sides hold was used under an answer that said nothing was read.
    problems.push({ file: unreadAs ?? path.resolve(file), mergeConflict: true, ...(agreed.length > 0 ? { agreed: agreed.length } : {}), error: "it holds git merge-conflict markers, so only what both sides constrain alike was used: resolve the conflict, then scan again" });
    return agreed;
  }
}

/**
 * A requirements file's `--index-url` / `-i` (the last one, as pip takes it), every
 * `--extra-index-url`, and every `--find-links` / `-f` location that is not public (read as an extra
 * index: pip may take any package from it). Options are read as pip's optparse reads them
 * (pipLineOptions): `-i<url>` attached, and any unambiguous prefix of a long option (`--index`,
 * `--extra-index`, `--find`). Each of those spellings sent every pin to OSV.dev (R8, B4).
 *
 * pip expands `${NAME}` on every line before it reads the options there (req_file.expand_env_variables),
 * so a line that is `${ZQIDXOPT}` alone, set to `--index-url <private>`, set pip's index (pip 25.0.1) and was
 * read as no option at all (review 8, B8). Each line is read as pip reads it here (expanded from `env`) and as
 * written; a value the expanded reading changed is an EnvExpanded (env-text.ts): judged as it reads here, and
 * shown only as its file writes it (the option's value as written; the whole line when the option itself came
 * out of a variable).
 */
export function indexOptions(content: string, env: NodeJS.ProcessEnv = process.env): IndexOptions {
  let index: Located | null = null;
  const extra: Located[] = [];
  const settings: IndexOptions["settings"] = [];
  // Each option and value is kept once: a value repeated changes nothing pip installs from (review 8, S2).
  const seen = new Map<string, Set<string>>();
  const first = (option: string, value: string): boolean => {
    let values = seen.get(option);
    if (!values) seen.set(option, (values = new Set()));
    if (values.has(value)) return false;
    values.add(value);
    return true;
  };
  for (const written of pipLogicalLines(content)) {
    const expanded = expandPipLine(written, env);
    // The expanded reading first: a private index it names is the reason, before a `${NAME}` no URL can be read from.
    const readings = expanded.line !== written ? [{ line: expanded.line, vars: expanded.used }, { line: written, vars: null }] : [{ line: written, vars: null }];
    for (const { line, vars } of readings) {
      if (!line.includes("-")) continue;
      const options = pipLineOptions(line);
      const asWritten = vars ? writtenOptionValues(written, options) : null;
      for (let i = 0; i < options.length; i++) {
        const { option, value } = options[i];
        if (!value) continue;
        // What the variables changed is for deciding only; a value they left as written is the file's own text.
        const located: Located = vars && asWritten && asWritten[i] !== value ? new EnvExpanded(value, asWritten[i], vars) : value;
        // pip takes the last --index-url; a non-public one anywhere is what is judged (one-sided on purpose).
        if (option === "index-url") {
          if (!index || decide(index, isPublicPypiIndex)) index = located;
        }
        else if (option !== "extra-index-url" && (option !== "find-links" || isPublicFindLinks(value))) continue;
        if (!first(option, value)) continue;
        const kept = option === "find-links" ? derived(located, findLinksLabel) : located;
        if (option !== "index-url") extra.push(kept);
        settings.push({ option: `--${option}`, value: kept });
      }
    }
  }
  return { index, extra, settings, unread: [] };
}

/**
 * For each option pip reads on a line once its variables are expanded, the value as the line WRITES it: the
 * same option of the line as written, when the written line reads as the same options in the same order
 * (`--index-url https://${HOST}/simple`); otherwise the whole written line, since the option itself came out
 * of a variable (`${ZQIDXOPT}`).
 */
function writtenOptionValues(written: string, expanded: ReadonlyArray<{ option: string; value: string | null }>): string[] {
  const own = pipLineOptions(written);
  const aligned = own.length === expanded.length && own.every((o, i) => o.option === expanded[i].option);
  return expanded.map((_, i) => (aligned ? own[i].value || written.trim() : written.trim()));
}

/** One logical requirements line with pip's `${NAME}` expanded from `env` (expandPipVariables), and the variables it used. */
export function expandPipLine(line: string, env: NodeJS.ProcessEnv = process.env): { line: string; used: string[] } {
  if (!line.includes("${")) return { line, used: [] };
  const used = setPipVariables(line, env);
  return used.length === 0 ? { line, used } : { line: expandPipVariables(line, env).value, used };
}

/** The `${NAME}` variables of `text` that are set (and not empty) in `env`, each looked up once. */
function setPipVariables(text: string, env: NodeJS.ProcessEnv): string[] {
  const names = new Set<string>();
  for (const m of text.matchAll(PIP_VARIABLE)) names.add(m[1]);
  return [...names].filter((name) => Boolean(env[name]));
}

/**
 * A requirements file's index options; `settings` names the option each value came from, so the
 * answer says which setting makes the names private (pre-publish round 10, W4).
 */
export interface IndexOptions {
  /** A string is the file's own text; an EnvExpanded was read through `${NAME}` variables of this environment (for deciding only, shown as written). */
  index: Located | null;
  extra: Located[];
  /** Each value with the option it came from. */
  settings: Array<{ option: string; value: Located }>;
  /**
   * Includes whose options were not read: an index one of them sets is not known, and pip applies
   * it to the whole install, so no name of that install is known to come from pypi.org.
   */
  unread: UnreadInclude[];
}

/** An include of a requirements file whose options were not read (IndexOptions.unread). */
export interface UnreadInclude {
  /** Absolute path of the file that names it. */
  from: string;
  /** The include as it may be shown (`-r ../base.txt`). */
  include: string;
  /** Why it was not read, completing "it ...". */
  why: string;
  /** What to do so that it is read, the clause that ends the reason. */
  remedy: string;
  /** No include: what stands in the file itself. `why` completes "<file> ...". */
  own?: true;
}

/**
 * The bounds of one read of a requirements file's index options, its includes followed to any depth (each file once:
 * a loop stops at a file read before): at most this many files, and for at most this long. Past either, an include
 * not read yet is not read, and the file's names are withheld (IndexOptions.unread). Until review 9 (F5) the bound was
 * a depth of 16, and a chain of 17 withheld every PyPI name, where the pins of the same chain were read whole and
 * 6.7.2 checked them.
 */
export const MAX_INCLUDE_FILES = 512;
export const INCLUDE_READ_MS = 2_000;
/**
 * The clock INCLUDE_READ_MS is measured on, read through this object only (as CONFIG_READERS is): a test holds it still,
 * so a count bound is the only one in play, or moves it past the budget after a given number of files. A count test read
 * 513 freshly written files in more than 2 s on a loaded machine and met the time bound instead (review 11).
 */
export const INCLUDE_CLOCK = { now: (): number => performance.now() };

/** The includes one reading has looked for, there or not, and until when it looks: each costs the file system several calls. */
interface IncludeLooks {
  files: number;
  until: number;
  /** What each was found to be, by the including folder and the target, and by its path: one that many files name counts once. */
  found: Map<string, Included>;
  /** Those that were not read, and are said (index options). */
  said: Set<string>;
  /** The pins of each constraints file read. */
  pins: Map<string, Array<{ name: string; version: string }>>;
}
/** confinedInclude's answer, with the file's identity (fileIdentity). */
interface Included {
  included: string | null;
  identity: string;
  /** Whether it is there, once that was asked. */
  there?: boolean;
}
const newLooks = (timed = true): IncludeLooks => ({ found: new Map(), said: new Set(), pins: new Map(), files: 1, until: timed ? Math.min(INCLUDE_CLOCK.now() + INCLUDE_READ_MS, settingsUntil) : Number.POSITIVE_INFINITY });
/** Until when the files pip's settings name are read, all of them together (readingPipFiles). */
let settingsUntil = Number.POSITIVE_INFINITY;
/**
 * `read` reads every file pip's settings name (`constraint =`, PIP_REQUIREMENT): one count of hidden includes and one clock for
 * them all, set back at the next reading. Counted for each file, 60 files of 999 includes held the server for 16 s; counted for
 * the life of the server, every name was withheld in the end (reviews of 2027-01-02).
 */
export function readingPipFiles<T>(read: () => T): T {
  settingsUntil = INCLUDE_CLOCK.now() + INCLUDE_READ_MS;
  try {
    return withFolderLooks(read);
  } finally {
    settingsUntil = Number.POSITIVE_INFINITY;
  }
}
/** Of the reading of pins, by the set of files it has read (counted alone: the clock is the other reading's). */
const includeLooks = new WeakMap<Set<string>, IncludeLooks>();
/** lookFor's answers while the files of one folder are read (pythonFolder), by the folder that is read and where the include is; null outside of that. */
let folderLooks: Map<string, Included> | null = null;
function withFolderLooks<T>(read: () => T): T {
  const before = { looks: folderLooks, hidden: hiddenFollowed };
  folderLooks = new Map();
  hiddenFollowed = { pins: 0, index: 0 };
  try {
    return read();
  } finally {
    folderLooks = before.looks;
    hiddenFollowed = before.hidden;
  }
}
/**
 * What the include `target` of a file in `dir` is, or why it is not looked for (completing "<the include> "). Until
 * 2026-12-30 each line counted: 180 files that each include the same two were past the bound with 183 files.
 */
function lookFor(looks: IncludeLooks, dir: string, target: Located, root: string): Included | string {
  const text = typeof target === "string" ? target : target.revealForDecision();
  const line = `${dir}\0${text}`;
  // (A share, a device or a drive without a folder is confinedInclude's to refuse, by its text.)
  const at = /^[\\/]{2}|^[A-Za-z]:(?![\\/])/.test(text) ? line : path.resolve(dir, text);
  const kept = looks.found.get(line) ?? looks.found.get(at);
  if (kept) return kept;
  const past = pastLooks(looks);
  if (past !== null) return past;
  // The files of one folder are read one after the other, each with all it includes: where an include is, the disk is asked once for them
  // all (a chain of 60 files: 3,500 times, and the server answered nothing for 5.8 s; review of 2027-01-02).
  const where = `${root}\0${at}`;
  let found = folderLooks?.get(where);
  if (!found) {
    const included = confinedInclude(dir, target, root);
    found = { included, identity: included === null ? line : fileIdentity(included) };
    folderLooks?.set(where, found);
  }
  looks.found.set(found.included === null ? line : at, found);
  return found;
}
/** Why no further include is looked for, or null: then this one is counted. */
function pastLooks(looks: IncludeLooks): string | null {
  if (looks.files >= MAX_INCLUDE_FILES) return `is past the ${MAX_INCLUDE_FILES} files this server reads for one requirements file's includes`;
  if (looks.until !== Number.POSITIVE_INFINITY && INCLUDE_CLOCK.now() > looks.until) return `was not reached: reading the includes took longer than ${INCLUDE_READ_MS / 1000} s`;
  looks.files++;
  return null;
}

/**
 * The index options of a requirements file and of every file it includes, `-r` and `-c` (pip reads
 * options from a constraints file too: req_file.py hands every option line to the finder), nested,
 * each relative to the file that names it and confined to `root`, the folder this server reads
 * (resolvePython's scanRoot; a loop stops there). pip applies an option from any of them to the
 * whole install. The last `--index-url` read is pip's, but a non-public one anywhere is what matters.
 *
 * An include that was not read (outside `root`, a URL, a `${NAME}` not set here, missing or
 * unreadable, past MAX_INCLUDE_FILES or INCLUDE_READ_MS) is in `unread`: what it sets is not known. Until 2026-12-20
 * such an include was skipped silently, and a private `--index-url` in `-r ../base.txt` sent every
 * pin of the file to OSV.dev and pypi.org. Every include path inside `root` it read or looked for
 * is added to `inputs`: what is private changes when one of them does (resolveGroupSteps watches them).
 */
export function requirementIndexOptions(file: string, root: string, inputs: Set<string> = new Set()): IndexOptions {
  let texts: readonly string[] = [""];
  try {
    texts = [readTextFile(file)];
  } catch (error) {
    const part = unreadPart(error);
    if (part.kind === "sides") texts = part.sides;
  }
  return sidesIndexOptions(file, texts, root, new Set([fileIdentity(file)]), newLooks(), inputs);
}

/** includedIndexOptions of each of `texts` (the two sides of a merge conflict, or the one text of a file): what any of them names is in force. */
function sidesIndexOptions(file: string, texts: readonly string[], root: string, visited: Set<string>, budget: IncludeLooks, inputs: Set<string>): IndexOptions {
  const out: IndexOptions = { index: null, extra: [], settings: [], unread: [] };
  for (const text of texts) {
    const one = includedIndexOptions(file, text, root, visited, budget, inputs);
    // A replacing index that is not public wins over a public one, whichever side it is on.
    if (one.index && (!out.index || decide(out.index, isPublicPypiIndex))) out.index = one.index;
    pushAll(out.extra, one.extra);
    pushAll(out.settings, one.settings);
    // Both sides name it: once.
    pushAll(out.unread, one.unread.filter((u) => !out.unread.some((o) => o.from === u.from && o.include === u.include)));
  }
  return out;
}

/** Whether a requirements file whose reading threw `error` may name an index pip would take and this server does not see. */
function indexMayBeHidden(error: unknown): boolean {
  const part = unreadPart(error);
  return part.kind === "bytes" ? mayHoldOptions(part.bytes) : part.kind === "unknown";
}

/** The registry-wide reason of a requirements file that was not read and may name an index (VersionSource.registryWide). */
function unreadRequirementsIndex(file: string, error: unknown): NonNullable<VersionSource["registryWide"]>[number] {
  const remedy = unreadRemedy(error, path.basename(file), "make the file readable for this server (or remove it)");
  return { file, registry: INDEX_NOT_KNOWN, setting: path.basename(file), indexUnknown: `${file} ${unreadableReason(error)}. pip reads the index options of a requirements file and applies them to the whole install, so the index this project installs from is not known: ${remedy}, then ask again` };
}

/**
 * What the files of a folder could make private that are past the size cap (resolveGroupSteps reads none of the
 * folder then): a requirements file may name an index, a lockfile a private source. Until 2026-12-28 nothing was said of
 * either, and a requirements.txt over the cap whose first line names a private index had its project's names looked up
 * (third review, H5; in 6.7.2 too).
 */
export function pastSizeCap(files: ReadonlyArray<{ file: string; error: FileTooLargeError; reason: string }>): Required<Pick<VersionSource, "privateIndex" | "registryWide">> {
  // A go.mod too: what it replaces by a folder is this project's own code.
  const isLock = (file: string) => file.endsWith(".lock") || path.basename(file) === "go.mod";
  return {
    privateIndex: files.filter(({ file }) => isLock(file)).map(({ file, reason }) => unreadFileEntry(file, reason)),
    registryWide: files.filter(({ file }) => file.endsWith(".txt")).map(({ file, error }) => unreadRequirementsIndex(file, error)),
  };
}

/**
 * One requirements file's own index options, its includes not followed: what pip's options say
 * (indexOptions), the net's hits (requirements-lines.ts: any letter case or prefix, anywhere on a
 * line, physical or joined) that reading did not take, and a compiled file's header command line and
 * the input files it names (review 5, B10).
 */
export function contentIndexOptions(content: string): IndexOptions & { compiledInputs: string[] } {
  const own = indexOptions(content);
  let index = own.index;
  const extra = [...own.extra];
  const settings = [...own.settings];
  /** `through`: the variables of this environment the text the value was found in was expanded with (null: the file's own text). */
  const noteIndex = (option: string, value: string, written = option, through: readonly string[] | null = null) => {
    if (option === "--find-links" && isPublicFindLinks(value)) return;
    const text = option === "--find-links" ? findLinksLabel(value) : value;
    // Found in the expanded text only: which written words it came from is not followed, so it is shown as that.
    const kept: Located = through ? new EnvExpanded(text, WRITTEN_WITH_A_VARIABLE, through) : text;
    if (option === "--index-url") {
      // A replacing index that is not public wins over a public one, wherever it is.
      if (!index || decide(index, isPublicPypiIndex)) index = kept;
    } else extra.push(kept);
    settings.push({ option: written, value: kept });
  };
  // The net under this reader (requirements-lines.ts): an index option in any letter case or prefix,
  // anywhere on a line, on a physical line or a joined one. What the reader above read is not repeated.
  const known = new Set(settings.map((s) => s.value));
  for (const hit of requirementsIndexNet(content)) {
    const value = hit.option === "--find-links" ? findLinksLabel(hit.value) : hit.value;
    if (!known.has(value)) noteIndex(hit.option, hit.value, hit.written);
  }
  // The net over the text as pip expands it (`${NAME}` set here): what only the expanded text names (review 8, B8).
  const used = content.includes("${") ? setPipVariables(content, process.env) : [];
  if (used.length > 0) {
    const seen = new ReadTexts(settings.map((s) => s.value));
    for (const hit of requirementsIndexNet(expandPipVariables(content).value)) {
      const value = hit.option === "--find-links" ? findLinksLabel(hit.value) : hit.value;
      if (seen.has(value)) continue;
      noteIndex(hit.option, hit.value, hit.written, used);
    }
  }
  // A compiled file (uv pip compile, pip-compile): the index options on the command line its header
  // names, and below, the input files it names (review 5, B10).
  const compiled = compiledCommandIndexOptions(content);
  for (const s of compiled?.settings ?? []) noteIndex(s.option, s.value, `${s.option} on the command line its header names`);
  const compiledInputs = (compiled?.inputs ?? []).filter((input) => /\.(?:in|txt)$/i.test(input));
  return { index, extra, settings, unread: [], compiledInputs };
}

/** What stands for the written form of a location the net found only in a requirements file's expanded text (EnvExpanded.written). */
const WRITTEN_WITH_A_VARIABLE = "a location its text writes with a variable";

/** The codings whose text is this server's reading of it wherever an option can stand: UTF-8, ASCII and Latin-1, by Python's names. */
const PLAIN_CODING = /^(?:utf-?8(?:-sig)?|u8|(?:us-)?ascii|646|latin-?1|l1|iso-?8859-?1|8859|cp819)$/;
/** pip's look for a coding (req_file.py): in a comment on one of the first two lines. */
const PIP_CODING = /coding[:=]\s{0,64}([-\w.]{1,64})/;

/**
 * What stands in a requirements file and may be an index option to pip where this server sees none (fourth review of the
 * readers, 2026-12-28, I5, each run with pip): a file under a declared coding other than those, whose `--index-url` may be
 * written `+AC0--index-url` (UTF-7), and a line that begins with a variable that is not set here, which holds the option
 * where pip runs.
 */
function hiddenOptions(content: string, from: string): UnreadInclude[] {
  const out: UnreadInclude[] = [];
  for (const line of content.split("\n", 2)) {
    const coding = line.startsWith("#") ? PIP_CODING.exec(line.slice(0, 1_000))?.[1] : undefined;
    if (coding === undefined) continue;
    if (!PLAIN_CODING.test(coding.toLowerCase().replaceAll("_", "-"))) out.push({ from, include: coding, own: true, why: `declares the coding ${coding}, in which this server does not read it`, remedy: `save ${path.basename(shownPath(from))} in UTF-8 and take the declaration out` });
    // pip takes the first.
    break;
  }
  if (!content.includes("${")) return out;
  for (const line of pipLogicalLines(content)) {
    const name = /^\s*\$\{([A-Z0-9_]+)\}/.exec(line)?.[1];
    if (name === undefined || process.env[name]) continue;
    out.push({ from, include: `\${${name}}`, own: true, why: `has a line that begins with \${${name}}, which is not set in the environment this server was started in`, remedy: `start this server with ${name} set as it is where pip runs` });
    break;
  }
  return out;
}

function includedIndexOptions(file: string, content: string, root: string, visited: Set<string>, budget: IncludeLooks, inputs: Set<string>): IndexOptions {
  const own = contentIndexOptions(content);
  let index = own.index;
  const extra = [...own.extra];
  const settings = [...own.settings];
  const unread: UnreadInclude[] = hiddenOptions(content, path.resolve(file));
  const compiledInputs = own.compiledInputs;
  const includes = requirementIncludes(content);
  // One on a line the line above takes into itself is read when it is there, as a compiled file's input is (hiddenIncludes).
  const beside = hiddenIncludes(content, includes, "index").map((include) => ({ ...include, compiledInput: true as const }));
  if (hiddenFollowed.index > MAX_HIDDEN_INCLUDES && joinsLines(content))
    unread.push({ from: path.resolve(file), include: "\\", own: true, why: `has lines that end in a backslash, and the files of this folder include more than ${MAX_HIDDEN_INCLUDES.toLocaleString("en-US")} others on the lines below such a one`, remedy: "take those backslashes out" });
  for (const include of [...includes, ...beside, ...compiledInputs.map((input): RequirementInclude & { compiledInput: true } => ({ option: "r", target: input, written: input, unset: [], used: [], remote: false, compiledInput: true }))]) {
    // The input of a compiled file is read when it is there inside the folder; one that is not is passed by,
    // as before (it is not an include pip reads: a stated limit).
    const compiledInput = "compiledInput" in include;
    const notRead = (why: string, remedy: string) => unread.push({ from: path.resolve(file), include: `-${include.option} ${includeShown(include)}`, why, remedy });
    // Apache Airflow's published constraints, given by their URL as Amazon MWAA requires: pins alone, so the
    // index is known without them (isPublicPinsOnlyUrl). Their pins stay unread, which the pins' reader says.
    if (include.remote && include.option === "c" && include.unset.length === 0 && typeof include.target === "string" && isPublicPinsOnlyUrl(include.target)) continue;
    if (include.remote || include.unset.length > 0) {
      notRead(includeNotReadWhy(include), include.remote ? "save that file in the folder this server reads and include it by its path" : `start this server with ${include.unset.join(" and ")} set as ${include.unset.length === 1 ? "it is" : "they are"} where pip runs`);
      continue;
    }
    // Counted before it is looked for: thousands that are not there held a ping for 24 s (2026-12-30).
    const found = lookFor(budget, path.dirname(file), include.target, root);
    if (typeof found === "string") {
      notRead(found, "include fewer files, or write what it sets in a file nearer the top");
      continue;
    }
    const { included, identity: key } = found;
    if (included === null) {
      if (!compiledInput) notRead(`points outside the folder this server reads (${path.resolve(root)}), and files outside it are never read`, `start this server in a folder that holds both files, move that file into it, or write what it sets in ${path.basename(shownPath(file))} itself in place of that line`);
      continue;
    }
    // Watched from here on, there or not: one created, edited or removed later changes the answer.
    inputs.add(path.resolve(included));
    if (visited.has(key) || budget.said.has(key)) continue;
    namedByInclude(included, path.resolve(file), include.target);
    let texts: readonly string[] = [];
    try {
      texts = [readTextFile(included)];
    } catch (error) {
      const part = unreadPart(error);
      if (part.kind === "sides") texts = part.sides;
      const absent = nothingAt(error);
      if (compiledInput && absent) continue;
      if (part.kind !== "sides") budget.said.add(key);
      // One that names no index hides nothing (as a requirements file itself: resolvePython). One that is not there is said.
      if (!absent && part.kind !== "sides" && !indexMayBeHidden(error)) continue;
      // A `file:` URL is opened by pip from the folder it runs in; here it was taken from this file's folder.
      // One read through a variable is named as written, and the system's message (which names the path) by its code (S4).
      const unreadAs = includeUnreadAs(file, include.target, included);
      const where = "fileUrl" in include && include.fileUrl ? `names ${unreadAs ?? included} as a file: URL, which was not found there (pip opens it from the folder it runs in)` : "was not found";
      if (part.kind !== "sides") {
        notRead(absent ? where : unreadAs !== undefined ? unreadableByCode(error, included) : unreadableReason(error), absent ? "restore the file, or remove the line" : unreadRemedy(error, unreadAs !== undefined ? "that file" : path.basename(included), "make the file readable"));
        continue;
      }
    }
    visited.add(key);
    const nested = sidesIndexOptions(included, texts, root, visited, budget, inputs);
    // A replacing index that is not public wins over a public one, wherever it is.
    if (nested.index && (!index || decide(index, isPublicPypiIndex))) index = nested.index;
    pushAll(extra, nested.extra);
    pushAll(settings, nested.settings);
    pushAll(unread, nested.unread);
  }
  return { index, extra, settings, unread };
}

/**
 * The reason a requirements file's names are private when an include of it was not read for its
 * options (IndexOptions.unread): the file, the include (and the file naming it, when that is another
 * one), why it was not read, and what to do so that it is read.
 */
function indexUnknownReason(file: string, unread: readonly UnreadInclude[]): string {
  const first = unread[0];
  const where = first.from.toLowerCase() === path.resolve(file).toLowerCase() ? "" : ` (in ${path.relative(path.dirname(file), shownPath(first.from)).replace(/\\/g, "/")})`;
  if (first.own) return `${file}${where} ${first.why}. pip applies the index options of a requirements file to the whole install, so the index ${path.basename(file)} installs from is not known: ${first.remedy}`;
  const more = unread.length > 1 ? `; ${unread.length - 1} more include${unread.length === 2 ? " was" : "s were"} not read either` : "";
  return `${file} includes \`${first.include}\`${where}, which was not read: it ${first.why}${more}. pip applies the index options of every file it includes to the whole install, so the index ${path.basename(file)} installs from is not known: ${first.remedy}`;
}

/** What readRequirementsFile says of a file that is not there (and resolvePython reads back: nothing is unknown about a file that does not exist). */
const REQUIREMENTS_NOT_FOUND = "was not found";

/**
 * Whether the system says that nothing is at the path a reading threw `error` for: ENOENT, and ENOTDIR, which is its
 * word on POSIX for a path under a file (`base.txt/more.txt`; Windows says ENOENT). One answer on every system: the
 * rule of the third review of the readers (a file that hides nothing withholds nothing) sorted the second with a
 * folder, which names no index, and an include that is not there was said on Windows and passed over elsewhere (CI on
 * Linux, 2026-12-28).
 */
function nothingAt(error: unknown): boolean {
  const code = (error as NodeJS.ErrnoException | null)?.code;
  return code === "ENOENT" || code === "ENOTDIR";
}

/** The registry a requirements file whose include was not read installs from (PrivateIndexEntry.registry): no host, never a declared mirror. */
const INDEX_NOT_KNOWN = "an index that was not read";

/** pip's `${NAME}` in a requirements file: upper-case letters, digits and `_` only (pip's ENV_VAR_RE). */
const PIP_VARIABLE = /\$\{([A-Z0-9_]+)\}/g;

/**
 * A requirements value as pip reads it: each `${NAME}` whose variable is set and not empty is
 * replaced by its value, and any other is left as written (pip's req_file.expand_env_variables,
 * run on every line before its options are parsed; `$NAME` and `%NAME%` are never expanded).
 * `unset` names the variables left as written.
 */
export function expandPipVariables(text: string, env: NodeJS.ProcessEnv = process.env): { value: string; unset: string[] } {
  const unset: string[] = [];
  const value = text.replace(PIP_VARIABLE, (whole: string, name: string) => {
    const set = env[name];
    if (set) return set;
    if (!unset.includes(name)) unset.push(name);
    return whole;
  });
  return { value, unset };
}

/** One `-r` / `-c` include of a requirements file (requirementIncludes). */
export interface RequirementInclude {
  option: "r" | "c";
  /**
   * The target as pip reads it here. A string when no variable of this environment was read into it (it is the
   * file's own text). Otherwise an EnvExpanded: every `${NAME}` set here expanded, to decide which file it names
   * (confinedInclude), and never shown: its `written` is the path as the file writes it (env-text.ts).
   */
  target: Located;
  /** The target as the file writes it. */
  written: string;
  /** Variables it names that are not set here (or are empty): pip leaves them as written. */
  unset: string[];
  /** Variables it names that are set here: what `target` was read through (`[]`: `target` is a string). */
  used: string[];
  /** A URL (after expansion): pip fetches it, this server never does. */
  remote: boolean;
  /** Written as a `file:` URL; `target` is the path it names. */
  fileUrl?: true;
}

/**
 * Every `-r file` / `--requirement=file` / `-c file` / `--constraint file` (and `-rfile`,
 * `--requir`...), URLs included, each with pip's variable expansion from `env` (expandPipVariables).
 */
export function requirementIncludes(content: string, env: NodeJS.ProcessEnv = process.env): RequirementInclude[] {
  const out: RequirementInclude[] = [];
  for (const raw of optionLines(content)) {
    if (!/^\s*-/.test(raw)) continue;
    for (const { option, value } of pipLineOptions(raw)) {
      if (!value || (option !== "requirement" && option !== "constraint")) continue;
      const { value: expanded, unset } = expandPipVariables(value, env);
      const used = expanded === value ? [] : setPipVariables(value, env);
      // A `file:` URL names a local file (pip opens it through its file adapter): read as that path.
      const local = fileUrlPath(expanded);
      const target = local ?? expanded;
      // Read through a variable: for deciding only, and named by the path as written (a `file:` URL's as its path).
      const located: Located = used.length > 0 ? new EnvExpanded(target, fileUrlPath(value) ?? value, used) : target;
      out.push({ option: option === "requirement" ? "r" : "c", target: located, written: value, unset, used, remote: local === null && /^[a-z][a-z+]*:\/\//i.test(target), ...(local !== null ? { fileUrl: true as const } : {}) });
    }
  }
  return out;
}

/**
 * The local path a `file:` URL names (`file:///C:/x.txt`, `file:/abs/x.txt`, `file:./base.txt`,
 * `file:base.txt`), or null for anything else. A relative one is taken from the including file's folder,
 * as every other include; pip takes it from the folder it runs in, which is the project's in the usual
 * layout (a stated limit). `-r file:./base.txt` was read as a path named `file:` and reported as not found
 * (review 5).
 */
function fileUrlPath(target: string): string | null {
  const m = /^file:(.*)$/i.exec(target);
  if (!m) return null;
  const rest = m[1];
  if (rest.startsWith("//")) {
    // `file:///C:/x` or `file:///x`; `file://host/x` is a network path, which is not read.
    const after = rest.slice(2);
    if (!after.startsWith("/")) return null;
    const decoded = decodeURIComponentSafe(after);
    return /^\/[A-Za-z]:[\\/]/.test(decoded) ? decoded.slice(1) : decoded;
  }
  return decodeURIComponentSafe(rest) || null;
}

const decodeURIComponentSafe = (s: string): string => {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
};

/** The includes that name a local path (requirementIncludes without URLs): `target` with every `${NAME}` set here expanded. */
export function requirementOptions(content: string, env: NodeJS.ProcessEnv = process.env): RequirementInclude[] {
  return requirementIncludes(content, env).filter((include) => !include.remote);
}

/**
 * A requirements file a resolver wrote: `uv pip compile` or `pip-compile` output. Its source of
 * truth is the input it was compiled from (requirements.in, pyproject.toml), and a hand edit of a
 * pin is reverted by the next compile. Each pin's `# via` annotation says why it is there: an
 * input (`-r requirements.in`, `name (pyproject.toml)`) or only the packages that require it.
 * The server read `# via requests` pins as declared and said "change `idna==2.7` to `idna==3.15`
 * in requirements.txt", which requests 2.19.1 (`idna<2.8`) then refused (audit 6.2.5 A-4).
 */
export interface CompiledRequirements {
  /** The tool its header names; null when only `# via` annotations show it (a `--no-header` compile). */
  tool: "uv" | "pip-compile" | null;
  /** The single input file the header's command (else the `# via` annotations) names, as written there; null when none or several. */
  input: string | null;
  /** PEP 503 name -> its `# via` entries as written (an entry per required-by package or input). */
  via: Map<string, string[]>;
}

/** Header lines searched for the tool and its command (uv writes 2, pip-compile 5 to 7). */
const COMPILED_HEADER_LINES = 12;

export function compiledRequirements(content: string): CompiledRequirements | null {
  const lines = content.split(/\r?\n/);
  const head = lines.slice(0, COMPILED_HEADER_LINES);
  const tool = head.some((l) => /^#.*autogenerated by uv\b/i.test(l))
    ? "uv"
    : head.some((l) => /^#.*autogenerated by pip-compile\b/i.test(l))
      ? "pip-compile"
      : null;
  const via = viaAnnotations(lines);
  if (tool === null && via.size === 0) return null;
  return { tool, input: headerInput(head) ?? viaInput(via), via };
}

/** Whether a `# via` entry is a package that requires the pin (not an input file or `-c` constraint). */
function viaIsPackage(entry: string): boolean {
  return /^[A-Za-z0-9][A-Za-z0-9._-]*(?:\[[^\]]*\])?$/.test(entry);
}

/** The input a `# via` entry names: `-r requirements.in`, or `project (pyproject.toml)`. */
function viaSource(entry: string): string | null {
  return /^-r\s+(\S+)$/.exec(entry)?.[1] ?? /^\S+\s+\(([^()\s]+)\)$/.exec(entry)?.[1] ?? null;
}

/**
 * Indirect: compiled in only because other packages require it (every `# via` entry is a package).
 * False for a pin an input names, and for one with no annotation (its reason is unknown).
 */
export function compiledIndirect(compiled: CompiledRequirements, name: string): boolean {
  return viaRead(compiled, name).indirect;
}

/** What one pin's `# via` entries say, worked out once per compiled file and name: a pin can carry as many entries as the file has lines. */
const viaReads = new WeakMap<CompiledRequirements, Map<string, { indirect: boolean; requiredBy: readonly string[] }>>();
function viaRead(compiled: CompiledRequirements, name: string): { indirect: boolean; requiredBy: readonly string[] } {
  const key = normalizePythonName(name);
  let reads = viaReads.get(compiled);
  if (!reads) viaReads.set(compiled, (reads = new Map()));
  let read = reads.get(key);
  if (!read) {
    const all = compiled.via.get(key) ?? [];
    const entries = all.filter((e) => !/^-c\s/.test(e));
    read = {
      indirect: entries.length > 0 && entries.every(viaIsPackage),
      requiredBy: all.filter(viaIsPackage).map((e) => normalizePythonName(withoutTail(e, /\[/g))),
    };
    reads.set(key, read);
  }
  return read;
}

/** The packages a compiled pin is `# via` (those that require it), PEP 503 normalised. */
export function compiledRequiredBy(compiled: CompiledRequirements, name: string): readonly string[] {
  return viaRead(compiled, name).requiredBy;
}

/**
 * `# via` annotations per pin, in both styles the tools write: split (pip-tools 6+, uv)
 *   idna==2.7
 *       # via requests          or      # via
 *                                       #   requests
 *                                       #   -r requirements.in
 * and pip-tools 5's inline `idna==2.7  # via requests, urllib3`.
 */
function viaAnnotations(lines: string[]): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let current: string | null = null;
  let listing = false;
  const add = (entry: string) => {
    const e = entry.trim();
    if (!current || !e) return;
    const entries = out.get(current);
    if (entries) entries.push(e);
    else out.set(current, [e]);
  };
  for (const raw of lines) {
    if (raw.length > MAX_REQUIREMENT_LINE) continue;
    const line = raw.trim();
    if (!line.startsWith("#")) {
      listing = false;
      if (line.startsWith("--hash") || line === "" || line.startsWith("-")) continue; // a hash continuation or an option keeps the pin
      const pin = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*===?/.exec(line);
      current = pin ? normalizePythonName(pin[1]) : null;
      const inline = /\s#\s*via\s+(.+)$/.exec(line);
      if (current && inline) for (const e of inline[1].split(",")) add(e);
      continue;
    }
    const via = /^#\s*via\b\s*(?!\s)(.*)$/.exec(line);
    if (via) {
      listing = via[1].trim() === "";
      if (!listing) add(via[1]);
    } else if (listing && /^#\s{2,}\S/.test(line)) {
      add(line.replace(/^#\s+/, ""));
    } else {
      listing = false;
    }
  }
  return out;
}

/** Input-file names a compile command takes: requirements.in / *.txt, pyproject.toml, setup.cfg, setup.py. */
const COMPILE_INPUT = /(?:\.in|\.txt|(?:^|\/)pyproject\.toml|(?:^|\/)setup\.cfg|(?:^|\/)setup\.py)$/i;
/** Options whose value is a file but not the input (output, constraints, overrides). */
const COMPILE_FILE_OPTIONS = new Set(["-o", "--output-file", "-c", "--constraint", "--constraints", "--override", "--overrides", "-b", "--build-constraint", "--build-constraints"]);

/** The one input file the header's command line names (uv: after "via the following command:"; pip-compile: "by the following command:" / "To update, run:"). */
function headerInput(head: string[]): string | null {
  const at = head.findIndex((l) => /following command:|to update, run:/i.test(l));
  if (at < 0) return null;
  const command = head.slice(at + 1).map((l) => l.replace(/^#\s*/, "").trim()).find((l) => l.length > 0);
  if (!command) return null;
  const tokens = command.split(/\s+/);
  const inputs = tokens.filter((t, i) => !t.startsWith("-") && COMPILE_INPUT.test(t) && !COMPILE_FILE_OPTIONS.has(tokens[i - 1] ?? ""));
  return inputs.length === 1 ? inputs[0] : null;
}

/**
 * The index options on the command line a compiled requirements file's header names (`uv pip compile
 * --index-url <url> requirements.in`, `pip-compile --extra-index-url=<url> --pip-args "-i <url>"`), and
 * the input files it names. uv writes no `--index-url` into its output unless --emit-index-url, so the
 * index a uv-compiled file was resolved against is on that command line or in its input, and neither was
 * read: every pin went to OSV.dev (review 5, B10). Null when the file has no such header.
 */
export function compiledCommandIndexOptions(content: string): { settings: Array<{ option: string; value: string }>; inputs: string[] } | null {
  const head = content.split(/\r\n|\r|\n/, COMPILED_HEADER_LINES);
  const at = head.findIndex((l) => /following command:|to update, run:/i.test(l));
  if (at < 0) return null;
  const command = head.slice(at + 1).map((l) => l.replace(/^#\s*/, "").trim()).find((l) => l.length > 0);
  if (!command) return null;
  const settings: Array<{ option: string; value: string }> = [];
  const inputs: string[] = [];
  const read = (words: string[], depth: number) => {
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      const eq = w.indexOf("=");
      const name = w.startsWith("--") ? (eq >= 0 ? w.slice(0, eq) : w) : w.slice(0, 2);
      const attached = w.startsWith("--") ? (eq >= 0 ? w.slice(eq + 1) : null) : w.length > 2 ? w.slice(2).replace(/^=/, "") : null;
      const value = () => attached ?? words[++i] ?? "";
      if (name === "--index-url" || name === "--default-index" || name === "-i") settings.push({ option: "--index-url", value: value() });
      // uv's `--index` (`name=url` or a URL) adds an index, as --extra-index-url does.
      else if (name === "--extra-index-url" || name === "--index") settings.push({ option: "--extra-index-url", value: value().replace(/^[A-Za-z0-9_.-]+=(?=[a-z][a-z0-9+.-]*:)/i, "") });
      else if (name === "--find-links" || name === "-f") settings.push({ option: "--find-links", value: value() });
      else if (name === "--pip-args" && depth === 0) read(shlexSplit(value()) ?? [], 1);
      // The output, constraints and overrides files are not inputs: their value is skipped.
      else if (COMPILE_FILE_OPTIONS.has(name)) i += attached === null ? 1 : 0;
      else if (!w.startsWith("-") && COMPILE_INPUT.test(w)) inputs.push(w);
    }
  };
  read(shlexSplit(command) ?? command.split(/\s+/), 0);
  return { settings: settings.filter((s) => s.value), inputs };
}

/** The one input the `# via` annotations name (`-r requirements.in`, `(pyproject.toml)`), when they name exactly one. */
function viaInput(via: Map<string, string[]>): string | null {
  const sources = new Set<string>();
  for (const entries of via.values()) for (const e of entries) {
    const s = viaSource(e);
    if (s) sources.add(s);
  }
  return sources.size === 1 ? [...sources][0] : null;
}

/** What requirement files list without pinning, gathered while they are read (resolvePython). */
export interface RequirementExtras {
  /** A name with a range or no version at all: nothing installed can be read from the line. */
  unpinned: Array<{ file: string; name: string }>;
  /** A requirement installed from git or a URL: not a release of the index package. */
  uncheckable: UncheckableDependency[];
  /** A direct reference whose location is not public: the name is private. */
  directPrivate: PrivateIndexEntry[];
  /** When set: every pin read, with the file it is written in (absolute). */
  origins?: Array<{ file: string; name: string; version: string }>;
  /** When set: every `-r` include followed, as the including and the included file (absolute). */
  includes?: Array<{ from: string; to: string }>;
  /** When set: every requirements file that was not read (absolute), with what its reading threw. */
  failures?: Map<string, unknown>;
}

/**
 * What a requirements file lists with no exact pin, PEP 503 normalised:
 * `names` ("flask", "flask>=2", "urllib3~=1.26.0") and `direct` references,
 * which install from git or a URL (`pkg @ git+https://…`, `-e git+…#egg=pkg`,
 * a bare archive URL) and are no release of the index package.
 *
 * `pydantic>=2.0.0` used to vanish here: no pin, so nothing was sent to OSV,
 * and the answer read "pydantic unknown (direct): no known advisories" (audit
 * 2026-11-11, T4). The line names a dependency with no installed version to
 * check; that is "not checked", never "no advisories".
 */
export function unpinnedRequirements(content: string): {
  names: string[];
  direct: Array<{ name: string; kind: "git" | "url" }>;
  /** Every direct reference with where it points (`file:` ones too), for the private-name rules. */
  references: Array<{ name: string; location: string }>;
} {
  const names: string[] = [];
  const direct: Array<{ name: string; kind: "git" | "url" }> = [];
  const references: Array<{ name: string; location: string }> = [];
  const kindOf = (location: string): "git" | "url" => (/^git\+|\.git(?:[@#]|$)/i.test(location) ? "git" : "url");
  for (const raw of requirementLines(content)) {
    const line = withoutTail(raw, /(^|\s)#/g).trim();
    if (!line) continue;
    // `-e git+https://host/repo.git#egg=name` / `--editable <url>`: the egg fragment names it. A local path is the project's own code.
    const editable = /^(?:-e|--editable)[\s=]+(\S+)/.exec(raw.trim());
    if (editable) {
      const egg = /[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(editable[1]);
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(editable[1]) && !/^file:/i.test(editable[1])) {
        direct.push({ name: normalizePythonName(egg?.[1] ?? archiveName(editable[1])), kind: kindOf(editable[1]) });
      }
      if (/^[a-z][a-z0-9+.-]*:/i.test(editable[1])) references.push({ name: normalizePythonName(egg?.[1] ?? archiveName(editable[1])), location: editable[1] });
      // `-e ./libs/x`: local code, named (as far as the file says) by its egg or its directory.
      else references.push({ name: normalizePythonName(egg?.[1] ?? archiveName(editable[1].split("#")[0])), location: `file:${editable[1].split("#")[0]}` });
      continue;
    }
    if (line.startsWith("-")) continue;
    const spec = line.split(";")[0].trim();
    // `#egg=` names what stands at an address or in a folder without `-e` too: `git+https://host/lib.git#egg=name` was sent as `name`,
    // and only `lib` withheld (2027-01-02; in 6.7.2 too).
    const egg = /[#&]egg=([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(spec)?.[1];
    // A local path or archive (`./libs/x`, `../x`, `/opt/x`, `dist/x-1.0-py3-none-any.whl`): local code,
    // never a PyPI release; asked about directly it was sent (privacy review 2026-11-24).
    if (/^(?:\.{1,2}[\\/]|[\\/]|~[\\/]|[A-Za-z]:[\\/])/.test(spec) || (/^[^\s:@=<>!~]+[\\/]/.test(spec) && !/^[a-z][a-z0-9+.-]*:/i.test(spec))) {
      const at = spec.split(/[\s#]/)[0];
      const name = archiveName(at);
      for (const one of [name, egg]) if (one) references.push({ name: normalizePythonName(one), location: `file:${at}` });
      continue;
    }
    // A bare URL requirement: with no egg the archive's name is all there is.
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(spec)) {
      if (!/^file:/i.test(spec)) direct.push({ name: normalizePythonName(egg ?? archiveName(spec)), kind: kindOf(spec) });
      for (const one of new Set([egg ?? archiveName(spec), archiveName(spec)])) references.push({ name: normalizePythonName(one), location: spec });
      continue;
    }
    const m = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\s*\[[^\]]*\])?\s*(?!\s)(.*)$/.exec(spec);
    if (!m) continue;
    // PEP 508 direct reference: `name @ https://…` or `name @ git+https://…`.
    const reference = /^@\s*(\S+)/.exec(m[2]);
    if (reference) {
      if (!/^file:/i.test(reference[1])) direct.push({ name: normalizePythonName(m[1]), kind: kindOf(reference[1]) });
      references.push({ name: normalizePythonName(m[1]), location: reference[1] });
      continue;
    }
    // An exact pin is parseRequirements' to return; `vendor/pkg.whl` is a local path, not a name.
    if (exactClause(m[2].replace(REQUIREMENT_OPTION, "")) !== null || /^[\\/]/.test(m[2])) continue;
    names.push(normalizePythonName(m[1]));
  }
  return { names: [...new Set(names)], direct, references };
}

/** The package name an archive or repository URL ends in: `…/requests-2.25.0-py3-none-any.whl` -> requests, `…/repo.git@v1` -> repo. */
function archiveName(url: string): string {
  const last = withoutEnd(url.split(/[?#]/)[0], "/").split("/").pop() ?? url;
  const stem = withoutTail(withoutTail(last, /\.git(?=@|$)/gi), /@/g).replace(/\.(?:whl|zip|tar\.gz|tgz|tar\.bz2|tar)$/i, "");
  return /^([A-Za-z0-9][A-Za-z0-9._]*?)(?:-\d.*)?$/.exec(stem)?.[1] ?? stem;
}

/**
 * Whether a lockfile [[package]] entry is a release from a package index.
 * Only those are what PyPI advisories describe. Not one: the project itself
 * and local code (uv `editable`/`virtual`/`directory`/`path`), a git checkout
 * or a direct-URL archive (uv `git`/`url`; poetry `[package.source] type =
 * "git" | "url" | "file" | "directory"`). A git checkout keeps the version
 * number of a release it is not: pydantic's uv.lock pins
 * pydantic-extra-types 2.10.0 from git `main` (4DA conformance corpus).
 * poetry's `legacy` source is a private index, so its packages are releases.
 */
function packageOrigin(block: string, body: string): "index" | "git" | "url" | "file" | "local" {
  const uv = /^source\s*=\s*\{\s*([a-z-]+)\s*=/m.exec(body)?.[1];
  if (uv && uv !== "registry") return uv === "git" ? "git" : uv === "url" ? "url" : uv === "path" ? "file" : "local";
  // pdm.lock writes the location as a key of the table itself (`git = "https://..."`, `url = ...`,
  // `path = ...`): until 6.5.2 such a package read as an index release (audit 2026-11-25, F6).
  const pdm = /^(git|url|path)\s*=\s*["']/m.exec(body)?.[1];
  if (pdm) return pdm === "path" ? "local" : pdm === "git" ? "git" : "url";
  const poetrySource = /^\[package\.source\][ \t\r]*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1] ?? "";
  const poetryType = /^type\s*=\s*"([^"]*)"/m.exec(poetrySource)?.[1];
  if (poetryType === "git" || poetryType === "url" || poetryType === "file") return poetryType;
  return poetryType === "directory" ? "local" : "index";
}

/**
 * [[package]] tables from poetry.lock (any version) or uv.lock. A pre-1.2
 * poetry.lock records `category = "dev"` for dev-only packages; newer files
 * and uv.lock do not record scope here, so it stays unknown. A package from
 * git, a URL or a local archive is no index release: it is returned in
 * `uncheckable`, never as an instance.
 */
export function readTomlPackageLock(content: string): {
  versions: Map<string, string>;
  instances: InstanceSet;
  uncheckable: Array<{ name: string; version: string | null; kind: "git" | "url" | "file" }>;
  /**
   * Index releases from an index other than pypi.org (uv `registry`, a poetry `legacy` source), git
   * or URL packages from a host that is not public, and local code (a path, a directory, the project
   * itself): private, never sent (R8, B4: a uv.lock git source on a private host reached OSV.dev).
   */
  privateIndex: Array<{ name: string; version: string; registry: string; local?: true }>;
} {
  const versions = new Map<string, string>();
  const instances = new InstanceSet();
  const uncheckable: Array<{ name: string; version: string | null; kind: "git" | "url" | "file" }> = [];
  const privateIndex: Array<{ name: string; version: string; registry: string; local?: true }> = [];
  for (const block of content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1)) {
    // Stop at the next table header (e.g. [package.dependencies], [metadata]).
    const body = block.split(/^\[/m)[0];
    const field = (key: string) => new RegExp(`^${key}\\s*=\\s*"([^"]*)"`, "m").exec(body)?.[1] ?? null;
    const name = field("name");
    const version = field("version");
    if (!name || !version) continue;
    const normalized = normalizePythonName(name);
    const origin = packageOrigin(block, body);
    if (origin !== "index") {
      if (origin !== "local") uncheckable.push({ name: normalized, version, kind: origin });
      const location = originLocation(block, body);
      if (origin === "local" || origin === "file") privateIndex.push({ name: normalized, version, registry: `local code${location ? ` (${location})` : ""}`, local: true });
      // A git checkout is not a registry release (local: withheld, not called private).
      else if (origin === "git" && location) privateIndex.push({ name: normalized, version, registry: `git (${directLabel(location)})`, local: true });
      else if (location && privateDirectReference(location)) privateIndex.push({ name: normalized, version, registry: directLabel(location) });
      continue;
    }
    const index = indexUrl(block, body);
    if (index && !isPublicPypiIndex(index)) privateIndex.push({ name: normalized, version, registry: sourceLabel(index) });
    const category = field("category");
    instances.add(normalized, version, category === null ? undefined : category === "dev");
    if (!versions.has(normalized)) versions.set(normalized, version);
  }
  return { versions, instances, uncheckable, privateIndex };
}

/** Where a git, URL or local package comes from: uv `source = { git = "..." }` (or url, path, ...), a poetry `[package.source]` url. */
function originLocation(block: string, body: string): string | null {
  const uv = /^source\s*=\s*\{\s*[a-z-]+\s*=\s*"([^"]+)"/m.exec(body)?.[1];
  if (uv) return uv;
  const pdm = /^(?:git|url|path)\s*=\s*"([^"]+)"/m.exec(body)?.[1];
  if (pdm) return pdm;
  const poetrySource = /^\[package\.source\][ \t\r]*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1] ?? "";
  return /^url\s*=\s*"([^"]+)"/m.exec(poetrySource)?.[1] ?? null;
}

/** A direct location as it may be shown: no credentials, query or fragment. */
function directLabel(location: string): string {
  return /^file:/i.test(location) ? "a local file" : sourceLabel(location.replace(/^git\+/i, ""));
}

/** The index an index release came from: uv `source = { registry = "..." }`, a poetry `[package.source]` url. */
function indexUrl(block: string, body: string): string | null {
  const uv = /^source\s*=\s*\{\s*registry\s*=\s*"([^"]+)"/m.exec(body)?.[1];
  if (uv) return uv;
  const poetrySource = /^\[package\.source\][ \t\r]*$([\s\S]*?)(?=^\[|(?![\s\S]))/m.exec(block)?.[1] ?? "";
  return /^url\s*=\s*"([^"]+)"/m.exec(poetrySource)?.[1] ?? null;
}

/**
 * Why a poetry.lock, uv.lock or pdm.lock is not the whole file its tool
 * wrote, or null when nothing says so: a `[[package]]` table with no name or
 * version, or a string, array or inline table still open where the file ends.
 * A lockfile cut short reads as fewer packages, with nothing else to show for
 * it (audit 2026-11-11, M12).
 */
export function tomlLockDamage(content: string): { reason: string; missing: number } | null {
  const blocks = content.split(/^\[\[package\]\][ \t\r]*$/m).slice(1);
  let nameless = 0;
  for (const block of blocks) {
    const body = block.split(/^\[/m)[0];
    const named = /^name\s*=\s*"[^"]*"/m.test(body);
    // uv writes no version for a project whose version is dynamic; that table is local code, never an index release.
    const versioned = /^version\s*=\s*"[^"]*"/m.test(body) || packageOrigin(block, body) !== "index";
    if (!named || !versioned) nameless++;
  }
  // Brackets and quotes over the file's last table: an open one means the file stops mid-value.
  const tail = content.slice(Math.max(0, content.lastIndexOf("\n[")));
  let depth = 0;
  let quote: string | null = null;
  let openString = false;
  for (const line of tail.split(/\r?\n/)) {
    if (line.trim() === "" || line.length > MAX_REQUIREMENT_LINE * 4) continue;
    quote = null;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quote) {
        if (ch === "\\" && quote === '"') i++;
        else if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "#") break;
      else if (ch === "[" || ch === "{") depth++;
      else if (ch === "]" || ch === "}") depth--;
    }
    // TOML basic strings do not span lines in a lockfile: a quote still open at the line's end is a cut.
    openString = quote !== null;
  }
  // The table header's own brackets balance, so anything left open is a value.
  const parts: string[] = [];
  if (nameless > 0) parts.push(`${nameless} [[package]] table${nameless === 1 ? " has" : "s have"} no name or version`);
  if (openString) parts.push("its last line ends inside a string");
  else if (depth > 0) parts.push("its last array or table is not closed");
  return parts.length > 0 ? { reason: `it is truncated or damaged: ${parts.join("; ")}`, missing: nameless } : null;
}

/** A per-requirement option after the specifier (`--hash=sha256:...`, `--config-settings x`): not part of it. */
const REQUIREMENT_OPTION = /\s--?[A-Za-z][\w-]*(?:[=\s]\S+)?/g;

/**
 * The version an `==` (or `===`) clause of a version specifier names, whatever clauses stand
 * beside it: `==6.0.4,!=6.0.5` and `>=2.5,==2.8` install that one version or nothing, so each is
 * an exact pin. Null when no clause is exact (`>=2,<3`, `~=1.4`, `!=8.0.0`). A specifier in
 * parentheses (`name (==1.2)`, PEP 508) reads the same. A prefix match (`==2.32.*`) names a
 * series of releases, not one version, so it is no exact clause.
 */
export function exactClause(specifier: string): string | null {
  const clauses = specifier.trim().replace(/^\(/, "").replace(/\)$/, "");
  for (const clause of clauses.split(",")) {
    const exact = /^\s*===?\s*([^\s,;()]+)\s*$/.exec(clause);
    if (exact && !exact[1].includes("*")) return exact[1];
  }
  return null;
}

/**
 * Exact pins from a requirements file: `name==1.2`, `name===1.2`,
 * `name[extra1,extra2]==1.2`, with environment markers and inline comments,
 * and an `==` clause among others (`name==1.2,!=1.3`: exactClause).
 * Ranges (`>=`, `~=`) do not name an installed version and are skipped, as are
 * options (`-r`, `-e`, `--hash`) and URL requirements.
 */
export function parseRequirements(content: string): Array<{ name: string; version: string }> {
  const out: Array<{ name: string; version: string }> = [];
  // Backslash continuations join physical lines into one requirement; a line
  // over 4 KB is no requirement and is dropped before any regex sees it (a
  // 64 KB line took ~5 s in the pin regex, audit 2026-10-12 B-10).
  const logical = requirementLines(content);
  for (const raw of logical) {
    // A `#` starts a comment at line start or after whitespace (PEP 508 URLs may contain `#`).
    const line = withoutTail(raw, /(^|\s)#/g).trim();
    if (!line || line.startsWith("-")) continue;
    // Per-requirement options (pip-compile writes `--hash=sha256:...` on
    // continuation lines) follow the specifier; they are not part of it.
    const spec = line.split(";")[0].replace(REQUIREMENT_OPTION, "").trim();
    const match = /^([A-Za-z0-9][A-Za-z0-9._-]*)(?![A-Za-z0-9._-])(?:\s*\[[^\]]*\])?\s*(?!\s)(.*)$/.exec(spec);
    const version = match ? exactClause(match[2]) : null;
    if (!match || version === null) continue;
    out.push({ name: normalizePythonName(match[1]), version });
  }
  return out;
}

// =============================================================================
// Go: go.mod (the selected module set) completed from go.sum for go < 1.17
// =============================================================================

/** A full Go module version: release, prerelease, pseudo-version, `+incompatible`. */
const GO_VERSION = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
/** One go.sum line: module, version (`/go.mod` for the go.mod hash), and its `h1:` hash. */
const GO_SUM_LINE = /^\S+\s+v\d+\.\d+\.\d+(?!\d)\S*\s+h\d+:[A-Za-z0-9+/=]+$/;

export function resolveGo(cwd: string): VersionSource {
  const goModPath = path.join(cwd, "go.mod");
  if (!projectExists(goModPath)) return emptySource();

  let mod: ReturnType<typeof parseGoMod>;
  try {
    mod = parseGoMod(readTextFile(goModPath));
  } catch (error) {
    // Present and unreadable: resolveVersionSource names it and why. What its text still shows to be local code stays
    // withheld, its versions are not asked (NULs at its end where the disk had not written when the power went: 2026-12-31).
    const shown = damagedText(error);
    const { module, localReplaced } = shown === null ? { module: null, localReplaced: [] } : parseGoMod(shown);
    // And what the go.work above it replaces by a folder, whatever this file says (review of 2027-01-02).
    const names = [...(module === null ? [] : [module]), ...localReplaced, ...(goWorkFor(cwd)?.localReplaced ?? [])];
    return { ...emptySource(), ...(names.length > 0 ? { privateIndex: names.map((name) => ({ name, version: null, registry: "local code (go.mod, which could not be read whole)", file: goModPath, local: true as const })) } : {}) };
  }
  const problems: LockfileProblem[] = [];
  // Every go.mod names its module; one that does not, and requires nothing, is not a go.mod.
  if (mod.module === null && mod.rawRequires.length === 0) {
    return { ...emptySource(), problems: [{ file: goModPath, error: "it has no `module` directive and no requirement could be read from it: it is damaged or not a go.mod" }] };
  }
  // A directive block still open where the file ends: the lines after the cut are gone.
  if (mod.unclosed) problems.push(partialRead(goModPath, `it is truncated: its last \`${mod.unclosed} (\` block is not closed`));
  // The build list: go.mod's requirements and, before go 1.17, the modules
  // go.sum says the build selected; `replace` applies to both.
  const selected = new Map(mod.rawRequires.map((r) => [r.module, r.version] as const));
  // From go 1.17 the go.mod `require` list names every module the build needs
  // (module-graph pruning), so it IS the selected set and go.sum (which keeps
  // hashes for versions the build never selects) would only over-report.
  // Before 1.17 go.mod lists direct requirements only; transitives come from
  // go.sum (selectedFromGoSum: the version MVS picked, when its source is built).
  if (!mod.goVersionAtLeast117) {
    const goSumPath = path.join(cwd, "go.sum");
    if (projectExists(goSumPath)) {
      try {
        const sum = readTextFile(goSumPath);
        for (const [module, version] of selectedFromGoSum(sum)) {
          if (!selected.has(module)) selected.set(module, version);
        }
        // Every go.sum line is `<module> <version>[/go.mod] h1:<hash>`: a line that is not, or a file
        // with none, is damage, and the modules recorded only there were not all read.
        const lines = sum.split(/\r?\n/).filter((l) => l.trim() !== "");
        const damaged = lines.filter((l) => !GO_SUM_LINE.test(l.trim())).length;
        const why = "and before go 1.17 the modules go.mod does not list are recorded there only, so they were not checked";
        if (lines.length > 0 && damaged === lines.length) problems.push({ file: goSumPath, error: `it holds no \`module version h1:hash\` line: it is damaged or not a go.sum, ${why}` });
        else if (damaged > 0) problems.push(partialRead(goSumPath, `it is truncated or damaged: ${damaged} line${damaged === 1 ? " is" : "s are"} not go.sum syntax, ${why} all`));
      } catch (error) {
        // Before go 1.17 the modules go.mod does not list are recorded in go.sum only.
        problems.push({ file: goSumPath, error: `${unreadableReason(error)}, and before go 1.17 the modules go.mod does not list are recorded there only, so they were not checked` });
      }
    }
  }
  const versions = new Map<string, string>();
  // Local code: the module itself, and every module `replace` points at a directory. Never a proxy
  // release, so never sent: `replace github.com/acme/core => ../core` sent the module path from
  // dependency_check, upgrade_impact and the briefing (R8).
  const privateIndex: PrivateIndexEntry[] = [];
  const local = (module: string, why: string, file = goModPath) => privateIndex.push({ name: module, version: null, registry: why, file, local: true });
  if (mod.module) local(mod.module, "local code (this go.mod's own module)");
  for (const module of mod.localReplaced) local(module, "local code (replaced by a directory in go.mod)");
  // A workspace that uses this module builds it with go.work's `replace` directives, which win over go.mod's.
  const work = goWorkFor(cwd, (file, error) => {
    problems.push({ file, error: `${unreadableReason(error)}, so any \`replace\` it holds for this module was not applied` });
  });
  for (const module of work?.localReplaced ?? []) local(module, "local code (replaced by a directory in go.work)", work?.file);
  for (const [module, version] of selected) {
    const inWorkspace = work?.replacement(module, version);
    const target = inWorkspace !== undefined ? inWorkspace : mod.replacement(module, version);
    if (target === null) continue; // replaced by a local directory: local code, not a registry module
    if (target) versions.set(target.module, target.version);
    else if (!versions.has(module)) versions.set(module, version);
  }
  const instances = new InstanceSet();
  for (const [module, version] of versions) instances.add(module, version);
  return found(versions, instances, goModPath, "lockfile", {
    ...(work ? { extraSources: [work.file] } : {}),
    ...(privateIndex.length > 0 ? { privateIndex } : {}),
    ...(problems.length > 0 ? { problems } : {}),
  });
}

/** Directories above a module searched for the go.work that uses it. */
const MAX_WORK_PARENTS = 6;
/** `use` entries read from one go.work; a workspace with more is not a hand-written one. */
const MAX_WORKSPACE_MODULES = 2000;

/**
 * The go.work files that can apply to the module in `moduleDir`: the directory's own and its
 * parents', nearest first, up to the repository root. The go command takes the nearest one.
 */
export function goWorkCandidates(moduleDir: string): string[] {
  const out: string[] = [];
  let dir = path.resolve(moduleDir);
  for (let level = 0; level <= MAX_WORK_PARENTS; level++) {
    out.push(path.join(dir, "go.work"));
    if (projectExists(path.join(dir, ".git")) || path.dirname(dir) === dir) break;
    dir = path.dirname(dir);
  }
  return out;
}

/**
 * A line of a go.mod or go.work without its `//` comment. A line end left inside the line (a lone carriage return) ends no
 * comment, so a `//` before one starts none. By position: `.replace(/\/\/.*$/, "")` read the rest of the line again from
 * every `//` before such a line end (40,000 slashes, a carriage return and `x`: 2 s a reading; 2026-12-28, in 6.7.2 too).
 */
export function withoutGoComment(line: string): string {
  const lastLineEnd = lastLineEndIn(line);
  const comment = line.indexOf("//", lastLineEnd + 1);
  return comment < 0 ? line : line.slice(0, comment);
}

/** The workspace file that applies to a module, with what its `replace` directives say. */
export interface GoWork {
  /** Absolute path of the go.work. */
  file: string;
  /** What `replace` maps a module version to: undefined for nothing, null for a local directory. */
  replacement: (module: string, version: string) => GoReplacement | undefined;
  /** Modules a `replace` points at a local directory. */
  localReplaced: string[];
  /** Whether any `replace` names the module, as what is replaced or as what replaces it. */
  touches: (module: string) => boolean;
}

/**
 * The go.work that the module in `moduleDir` is built with: the nearest one (goWorkCandidates),
 * and only when one of its `use` directives names the module's directory. In a workspace the
 * go.work `replace` directives decide what is built, over go.mod's own; a workspace file that
 * does not use the module says nothing about it. Null when there is none, or it cannot be read
 * (`unreadable` is then told which file and why: its directives are unknown, not absent).
 */
export function goWorkFor(moduleDir: string, unreadable?: (file: string, error: unknown) => void): GoWork | null {
  const file = goWorkCandidates(moduleDir).find((candidate) => projectExists(candidate));
  if (!file) return null;
  let content: string;
  try {
    content = readTextFile(file);
  } catch (error) {
    unreadable?.(file, error);
    return null;
  }
  if (!goWorkUses(file, content, moduleDir)) return null;
  const parsed = parseGoMod(content);
  const touched = new Set<string>();
  for (const [key, target] of parsed.replaces) {
    touched.add(key.split(" ")[0]);
    if (target) touched.add(target.module);
  }
  return { file, replacement: parsed.replacement, localReplaced: parsed.localReplaced, touches: (module) => touched.has(module) };
}

/** The go.work above `moduleDir` that uses it by the text `shown` gives for it, or null (project-tree.ts, findWorkspaceRoot: what a damaged one counts for is said there). */
export function goWorkRootFor(moduleDir: string, shown: (file: string) => string): string | null {
  const file = goWorkCandidates(moduleDir).find((candidate) => projectExists(candidate));
  return file !== undefined && goWorkUses(file, shown(file), moduleDir) ? file : null;
}

/** What a go.mod or go.work in a merge conflict, or with NULs, shows line by line (both sides, no NUL); null for any other `error`. */
function damagedText(error: unknown): string | null {
  const bytes = isMergeConflictError(error) || error instanceof UndecodedFileError ? error.bytes : undefined;
  return bytes ? withoutMarkers(bytes.toString("utf8").replaceAll("\0", "")) : null;
}

/** Whether a `use` directive of the go.work `file`, which holds `content`, names `moduleDir`. */
function goWorkUses(file: string, content: string, moduleDir: string): boolean {
  const used: string[] = [];
  let inUse = false;
  for (const raw of content.split(/\r?\n/)) {
    if (raw.length > MAX_REQUIREMENT_LINE || used.length >= MAX_WORKSPACE_MODULES) continue;
    const line = withoutGoComment(raw).trim();
    if (!line) continue;
    if (inUse && line === ")") inUse = false;
    else if (/^use\s*\($/.test(line)) inUse = true;
    else if (inUse) used.push(line);
    else if (line.startsWith("use ") || line.startsWith("use\t")) used.push(line.slice(4).trim());
  }
  const here = path.resolve(moduleDir);
  return used.some((entry) => path.relative(path.resolve(path.dirname(file), entry.replace(/^["`]|["`]$/g, "")), here) === "");
}

/** A `replace` target: another module version, or null for a local directory. */
type GoReplacement = { module: string; version: string } | null;

/**
 * `require` lines (block and single form) with `replace` applied, the same
 * lines as written, `replace` for any other module version, and whether the
 * go directive is >= 1.17. A `replace` may name the version it replaces
 * (`old v1.2.3 => new v1.3.0`); that one wins over a versionless one.
 */
export function parseGoMod(content: string): {
  requires: Array<{ module: string; version: string; indirect: boolean }>;
  /** Requirements as written, before `replace`. */
  rawRequires: Array<{ module: string; version: string; indirect: boolean }>;
  /** What `replace` maps a module version to: undefined for nothing, null for local code. */
  replacement: (module: string, version: string) => GoReplacement | undefined;
  goVersionAtLeast117: boolean;
  /** The `module` directive's path, or null. */
  module: string | null;
  /** Modules a `replace` points at a local directory. */
  localReplaced: string[];
  /** The directive whose `(` block is still open where the file ends (a truncated file), or null. */
  unclosed: string | null;
  /** Every `replace`, keyed by the module (or `module version`) it replaces. */
  replaces: ReadonlyMap<string, GoReplacement>;
} {
  const requires = new Map<string, { module: string; version: string; indirect: boolean }>();
  const replaces = new Map<string, GoReplacement>();
  let block: "require" | "replace" | null = null;
  /** Any directive's open block (`exclude (`, `retract (`, ...), read or not. */
  let open: string | null = null;

  for (const rawLine of content.split(/\r?\n/)) {
    const indirect = /\/\/\s*indirect\b/.test(rawLine);
    const line = withoutGoComment(rawLine).trim();
    if (!line) continue;
    if (line === ")") {
      block = null;
      open = null;
      continue;
    }
    const anyOpener = /^([a-z]+)\s*\($/.exec(line);
    if (anyOpener) open = anyOpener[1];
    const opener = /^(require|replace)\s*\($/.exec(line);
    if (opener) {
      block = opener[1] as "require" | "replace";
      continue;
    }
    const single = /^(require|replace)\s+(?!\s)(.+)$/.exec(line);
    const kind = single ? (single[1] as "require" | "replace") : block;
    const rest = single ? single[2] : line;
    if (kind === "require") {
      const [module, version] = rest.split(/\s+/);
      if (module && version && GO_VERSION.test(version)) requires.set(module, { module, version, indirect });
    } else if (kind === "replace") {
      // `old [v] => new v` replaces with another module version; `=> ./path` is local code.
      const [left, right] = rest.split("=>").map((s) => s.trim().split(/\s+/));
      if (!left?.[0] || !right?.[0]) continue;
      const key = left[1] ? `${left[0]} ${left[1]}` : left[0];
      replaces.set(key, right[1] && GO_VERSION.test(right[1]) ? { module: right[0], version: right[1] } : null);
    }
  }

  const replacement = (module: string, version: string): GoReplacement | undefined => {
    const exact = `${module} ${version}`;
    if (replaces.has(exact)) return replaces.get(exact);
    return replaces.has(module) ? replaces.get(module) : undefined;
  };
  const rawRequires = [...requires.values()];
  const result: Array<{ module: string; version: string; indirect: boolean }> = [];
  for (const req of rawRequires) {
    const target = replacement(req.module, req.version);
    if (target === undefined) result.push(req);
    else if (target) result.push({ module: target.module, version: target.version, indirect: req.indirect });
  }

  const go = /^go\s+(\d+)\.(\d+)/m.exec(content);
  const goVersionAtLeast117 = go ? Number(go[1]) > 1 || Number(go[2]) >= 17 : false;
  // (One `/...` and no repetition: what follows the first slash holds the others, and repeated it was cut at every slash in
  // every way: a `module` line of 26 segments and a word after it took 2 s, each segment more twice that; in 6.7.2 too.)
  const module = /^module\s+"?([^\s"/]+(?:\/[^\s"]+)?)"?\s*(?:\/\/.*)?$/m.exec(content)?.[1] ?? null;
  const localReplaced = [...new Set([...replaces].filter(([, target]) => target === null).map(([key]) => key.split(" ")[0]))];
  return { requires: result, rawRequires, replacement, goVersionAtLeast117, module, localReplaced, unclosed: open, replaces };
}

/**
 * Per module, the version the build selected according to go.sum (go < 1.17):
 * the HIGHEST version recorded there by either line, since minimal version
 * selection picks the highest version the module graph requires and go.sum
 * records every one, kept only when go.sum also hashes that version's SOURCE
 * (`module v1.2.3 h1:...`, not only `module v1.2.3/go.mod h1:...`).
 *
 * The go command records the go.mod hash of every module version it visits
 * while walking the graph, but downloads and hashes the source only of
 * modules whose packages the build imports. A module with only a `/go.mod`
 * line at its selected version is in `go list -m all` but is never compiled.
 * Counting those (the 6.2 rule) read 728 never-built modules as installed
 * on hugo, node_exporter and traefik: 4DA conformance corpus, 2026-10-12,
 * whose truth is the build list restricted to source-hashed modules, as the
 * desktop app reads it. An older version's leftover source hash does not make
 * that older version built either: node_exporter hashes gogo/protobuf
 * v1.1.1's source while the graph selects v1.2.1 (go.mod hash only), so
 * neither is installed.
 */
export function selectedFromGoSum(content: string): Map<string, string> {
  const highest = new Map<string, string>();
  const sourceHashed = new Set<string>();
  for (const line of content.split(/\r?\n/)) {
    const [module, rawVersion] = line.trim().split(/\s+/);
    if (!module || !rawVersion) continue;
    const version = rawVersion.replace(/\/go\.mod$/, "");
    if (!GO_VERSION.test(version)) continue;
    if (version === rawVersion) sourceHashed.add(`${module} ${version}`);
    const current = highest.get(module);
    if (!current || compareGoVersions(version, current) > 0) highest.set(module, version);
  }
  const selected = new Map<string, string>();
  for (const [module, version] of highest) if (sourceHashed.has(`${module} ${version}`)) selected.set(module, version);
  return selected;
}

/** Semver precedence over Go versions; build metadata (`+incompatible`) is ignored. */
export function compareGoVersions(a: string, b: string): number {
  const parse = (v: string) => {
    const m = /^v(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?/.exec(v);
    return m ? { nums: [Number(m[1]), Number(m[2]), Number(m[3])], pre: m[4] ? m[4].split(".") : [] } : null;
  };
  const pa = parse(a);
  const pb = parse(b);
  if (!pa || !pb) return 0;
  for (let i = 0; i < 3; i++) if (pa.nums[i] !== pb.nums[i]) return pa.nums[i] > pb.nums[i] ? 1 : -1;
  if (pa.pre.length === 0 || pb.pre.length === 0) return Math.sign(pb.pre.length - pa.pre.length);
  for (let i = 0; i < Math.min(pa.pre.length, pb.pre.length); i++) {
    const x = pa.pre[i];
    const y = pb.pre[i];
    if (x === y) continue;
    const xn = /^\d+$/.test(x);
    const yn = /^\d+$/.test(y);
    if (xn && yn) return BigInt(x) > BigInt(y) ? 1 : -1;
    if (xn !== yn) return xn ? -1 : 1;
    return x > y ? 1 : -1;
  }
  return Math.sign(pa.pre.length - pb.pre.length);
}
