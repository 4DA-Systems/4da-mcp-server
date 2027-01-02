// SPDX-License-Identifier: Apache-2.0
/**
 * A project's requirements files as one tool call reads them: each file opened and parsed once, its
 * pins found by name, and the files of a folder listed once.
 *
 * Every vulnerable Python pin asked which file pins it, and each time the folder was listed, every
 * file opened and its whole text parsed again (pypi-advice.ts, pygo-parents.ts, fix-paths.ts): a
 * vulnerability_scan of a requirements.txt with 30,000 vulnerable pins took 345 s, 330 s of it in
 * one turn in which the server answered nothing else (audit 2026-12-27, D1; in 6.7.2 too).
 *
 * Kept per tool call (callMemo): one call describes one version of a file. Outside a call nothing
 * is kept, and each question reads the disk.
 */

import * as path from "node:path";
import { callMemo } from "../call-budget.js";
import { projectExists, projectReadFileSync } from "../project-fs.js";
import { compiledRequirements, confinedInclude, parseRequirements, requirementFiles, requirementOptions, type CompiledRequirements } from "./lockfile-parsers-pygo.js";
import { readTextFile } from "./text-file.js";
import { withoutTail } from "../text-runs.js";

/** Requirements files looked at for one folder's pins: the ones the scan reads, then their `-r` includes. */
const MAX_FILES = 32;

/** One requirements file, parsed when first asked and never again for the same object. */
export class RequirementsRead {
  private pinIndex: Map<string, { first: string; versions: Set<string> }> | null = null;
  private pins = 0;
  private compiledRead: { value: CompiledRequirements | null } | null = null;
  private lineCount: number | null = null;
  private editLines: { lines: string[]; at: Map<string, number[]> } | null = null;

  constructor(readonly body: string) {}

  private index(): Map<string, { first: string; versions: Set<string> }> {
    if (this.pinIndex) return this.pinIndex;
    const index = new Map<string, { first: string; versions: Set<string> }>();
    for (const { name, version } of parseRequirements(this.body)) {
      this.pins++;
      const entry = index.get(name);
      if (entry) entry.versions.add(version);
      else index.set(name, { first: version, versions: new Set([version]) });
    }
    return (this.pinIndex = index);
  }

  /** Whether an exact pin of `name` (PEP 503 normalised) at `version` is written in it. */
  pinsAt(name: string, version: string): boolean {
    return this.index().get(name)?.versions.has(version) ?? false;
  }

  /** The version of the first exact pin of `name` (PEP 503 normalised), or null. */
  firstPin(name: string): string | null {
    return this.index().get(name)?.first ?? null;
  }

  /** Whether every requirement line is an exact pin, and there are two or more. */
  pinsEverything(): boolean {
    this.index();
    return this.pins >= 2 && this.pins === (this.lineCount ??= requirementCount(this.body));
  }

  /** compiledRequirements of the file: null when no resolver wrote it. */
  compiled(): CompiledRequirements | null {
    return (this.compiledRead ??= { value: compiledRequirements(this.body) }).value;
  }

  /**
   * The file's physical lines, and for each name written before an `==` (editName) the lines it is
   * on, in order: what an edit of one pin is worded from (fix-paths.ts pypiDirectInstruction).
   */
  linesWithPins(): { lines: string[]; at: ReadonlyMap<string, readonly number[]> } {
    if (this.editLines) return this.editLines;
    const lines = this.body.split("\n");
    const at = new Map<string, number[]>();
    for (const [i, raw] of lines.entries()) {
      const line = raw.trim();
      const eq = line.indexOf("==");
      if (eq < 0) continue;
      const head = line.slice(0, eq);
      const name = editName((head.split("[")[0] ?? head).trim());
      const on = at.get(name);
      if (on) on.push(i);
      else at.set(name, [i]);
    }
    return (this.editLines = { lines, at });
  }
}

/** How linesWithPins compares a name: lower case, `_` and `.` as `-`. */
export function editName(name: string): string {
  return name.toLowerCase().replace(/[_.]/g, "-");
}

/** Requirement lines in a file (pins and ranges alike), options and comments aside. */
function requirementCount(body: string): number {
  let n = 0;
  for (const raw of body.replace(/\\\r?\n/g, " ").split(/\r?\n/)) {
    const line = withoutTail(raw, /(^|\s)#/g).trim();
    if (line && !line.startsWith("-") && /^[A-Za-z0-9]/.test(line)) n++;
  }
  return n;
}

/**
 * How a file's text is taken: `text` as the scan reads it (any encoding, never one that holds a merge
 * conflict), `utf8` as the declared-manifest reader does (fix-paths.ts directFix).
 */
export type RequirementsText = "text" | "utf8";

/** The requirements file at `file`, read and parsed once per tool call; null when it cannot be read. */
export function requirementsRead(file: string, as: RequirementsText = "text"): RequirementsRead | null {
  return callMemo(`requirements-read:${as}:${file}`, () => {
    try {
      return new RequirementsRead(as === "text" ? readTextFile(file) : projectReadFileSync(file, "utf-8"));
    } catch {
      return null;
    }
  });
}

/** requirementFiles(dir), listed once per tool call. */
export function requirementFilesOf(dir: string): readonly string[] {
  return callMemo(`requirement-files:${dir}`, () => requirementFiles(dir));
}

/**
 * The files a pin of `projectDir` can be written in, relative to it, with their text: the ones the
 * scan reads, then their confined `-r` includes. Walked once per tool call, whatever pin is asked for.
 */
export function pinFilesOf(projectDir: string, as: RequirementsText = "text"): ReadonlyArray<{ file: string; read: RequirementsRead }> {
  return callMemo(`requirement-pin-files:${as}:${projectDir}`, () => {
    const files = ["requirements.txt", "requirements-dev.txt", "requirements/base.txt"];
    for (const f of requirementFilesOf(projectDir)) {
      const rel = path.relative(projectDir, f).replace(/\\/g, "/");
      if (!files.includes(rel)) files.push(rel);
    }
    const out: Array<{ file: string; read: RequirementsRead }> = [];
    for (let i = 0; i < files.length && i < MAX_FILES; i++) {
      const read = requirementsRead(path.join(projectDir, files[i]), as);
      if (read === null) continue;
      out.push({ file: files[i], read });
      const dir = path.dirname(path.join(projectDir, files[i]));
      // One file included on many lines is resolved on disk once.
      const accepted = new Set<string>();
      for (const { option, target } of requirementOptions(read.body)) {
        // Past the bound no file is read, so its name is not needed.
        if (files.length >= MAX_FILES) break;
        if (option !== "r" || (typeof target === "string" && accepted.has(path.resolve(dir, target)))) continue;
        const included = confinedInclude(dir, target, projectDir);
        if (!included) continue;
        accepted.add(included);
        const rel = path.relative(projectDir, included).replace(/\\/g, "/");
        if (rel && !files.includes(rel)) files.push(rel);
      }
    }
    return out;
  });
}

/** Whether `input`, a path a compiled file's header names, is a file inside the project; looked at once per tool call. */
export function compileInputPresent(projectDir: string, input: string): boolean {
  return callMemo(`requirement-compile-input:${projectDir}\0${input}`, () => {
    const at = confinedInclude(projectDir, input, projectDir);
    return at !== null && projectExists(at);
  });
}
