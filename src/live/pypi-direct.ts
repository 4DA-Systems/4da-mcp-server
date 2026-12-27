// SPDX-License-Identifier: Apache-2.0
/**
 * The fix for a PyPI dependency a uv project declares, read from its uv.lock.
 *
 * uv.lock records what the project itself requires: the root package's `[package.metadata]
 * requires-dist` and `[package.metadata.requires-dev]` (the `[tool.uv] dev-dependencies` and
 * `[dependency-groups]` entries), each with its specifier. When every requirement on the package
 * admits the target, `uv lock --upgrade-package <name>==<target>` moves the lock to exactly that
 * release and leaves pyproject.toml as it is (uv's documented form for upgrading one package to
 * a given version; plain `--upgrade-package <name>` resolves to the newest release the other
 * locked versions allow, which stopped short of the fix for virtualenv). When one excludes it,
 * the requirement has to be widened first, which is a manifest edit, said as one.
 *
 * Nothing is named when the lockfile is not beside the manifest (a workspace member), the root
 * package or its requirement on the package cannot be read, or a value is not a plain token.
 */

import * as path from "node:path";
import { callMemo } from "../call-budget.js";
import { normalizePythonName } from "./lockfile-parsers-pygo.js";
import { pythonSpecAdmits } from "./pygo-parents.js";
import { escapedNameLabel, isPlainName, isShellSafeName, isShellSafeVersion } from "./shell-safe.js";
import { readTextFile } from "./text-file.js";
import { projectExists } from "../project-fs.js";

export type PyprojectFix = { command: string; refresh: true } | { instruction: string };

/** One requirement the project puts on a package, as uv.lock records it. */
interface UvRequirement {
  specifier: string;
  /** "[project] dependencies", or the dependency group it is listed under (a group whose name is not plain, escaped). */
  where: string;
  /** False when it is listed under a dependency group whose name is not in the group grammar. */
  plain: boolean;
}

/** The `[[package]]` block of the project itself (`source = { editable = "." }` or `{ virtual = "." }`). */
function rootBlock(content: string): string | null {
  for (const block of content.split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const head = block.split(/^\[/m)[0];
    if (/^source\s*=\s*\{\s*(?:editable|virtual)\s*=\s*"\."\s*\}/m.test(head)) return block;
  }
  return null;
}

/** The text of one sub-table of a package block (`[package.metadata]`), up to the next header. */
function subTable(block: string, header: string): string | null {
  const at = block.search(new RegExp(`^\\[${header.replace(/\./g, "\\.")}\\][ \\t]*$`, "m"));
  if (at < 0) return null;
  const rest = block.slice(at).replace(/^[^\n]*\n/, "");
  const end = rest.search(/^\[/m);
  return end < 0 ? rest : rest.slice(0, end);
}

/** The `{ name = "x", specifier = "..." }` entries of a TOML text by package: each one's specifiers, null for a name with an entry that has none. */
type SpecifiersByName = Map<string, string[] | null>;
function specifiersOf(text: string): SpecifiersByName {
  const out: SpecifiersByName = new Map();
  for (const m of text.matchAll(/\{\s*name\s*=\s*"([^"]+)"([^}]*)\}/g)) {
    const name = normalizePythonName(m[1]);
    const specifier = /\bspecifier\s*=\s*"([^"]*)"/.exec(m[2])?.[1];
    const had = out.get(name);
    if (specifier === undefined) out.set(name, null);
    else if (had) had.push(specifier);
    else if (had === undefined) out.set(name, [specifier]);
  }
  return out;
}

/** What the project itself requires, section by section, as its uv.lock records it. */
type UvSections = Array<{ where: string; plain: boolean; specifiers: SpecifiersByName }>;

function uvSections(root: string): UvSections {
  const out: UvSections = [];
  const dist = subTable(root, "package.metadata");
  if (dist !== null) {
    // An older uv writes the development requirements inline, after `requires-dev =`.
    const [own, inlineDev = ""] = dist.split(/^requires-dev\s*=/m);
    out.push({ where: "[project] dependencies", plain: true, specifiers: specifiersOf(own) });
    out.push({ where: "a development dependency group", plain: true, specifiers: specifiersOf(inlineDev) });
  }
  const dev = subTable(root, "package.metadata.requires-dev");
  if (dev !== null) {
    for (const group of arrays(dev)) {
      // A group name is the project's file: quoted only in the group grammar, otherwise escaped (no command then).
      const plain = isPlainName(group.key);
      out.push({ where: plain ? `the "${group.key}" dependency group` : `the dependency group ${escapedNameLabel(group.key, "dependency group")}`, plain, specifiers: specifiersOf(group.body) });
    }
  }
  return out;
}

/** What the project at `projectDir` requires of `name`, from its uv.lock; null when that cannot be read. */
function uvRequirements(projectDir: string, name: string): UvRequirement[] | null {
  // Read once per tool call: every direct row of a plan asks what the project requires of its package.
  const sections = callMemo(`uv-root-requirements:${projectDir}`, () => {
    try {
      const root = rootBlock(readTextFile(path.join(projectDir, "uv.lock")));
      return root ? uvSections(root) : null;
    } catch {
      return null;
    }
  });
  if (!sections) return null;
  const want = normalizePythonName(name);
  const out: UvRequirement[] = [];
  for (const { where, plain, specifiers } of sections) {
    const found = specifiers.get(want);
    if (found === null) return null;
    for (const specifier of found ?? []) out.push({ specifier, where, plain });
  }
  return out;
}

/** Each `key = [ ... ]` of a TOML table text, on one line or over several (inner brackets matched). */
function arrays(text: string): Array<{ key: string; body: string }> {
  const out: Array<{ key: string; body: string }> = [];
  // A bare key, or a quoted one (a group named with any text is read, never skipped).
  const open = /^([A-Za-z0-9_.-]+|"(?:[^"\\\n]|\\.){0,200}")\s*=\s*\[/gm;
  for (let m = open.exec(text); m !== null; m = open.exec(text)) {
    let depth = 1;
    let i = m.index + m[0].length;
    for (; i < text.length && depth > 0; i++) {
      if (text[i] === "[") depth++;
      else if (text[i] === "]") depth--;
      else if (text[i] === '"') i = Math.max(i, text.indexOf('"', i + 1));
    }
    out.push({ key: m[1].startsWith('"') ? m[1].slice(1, -1) : m[1], body: text.slice(m.index + m[0].length, i) });
    open.lastIndex = i;
  }
  return out;
}

/** How a direct PyPI row with neither a command nor a manifest edit starts its reason. */
export const PYPI_NO_COMMAND = "No command is named for this upgrade: ";

/** Why no fix could be named for a declared PyPI dependency, in the directories that declare it. */
export function pypiNoCommandReason(dirs: string[], name: string, target: string): string {
  const has = (file: string) => dirs.some((d) => projectExists(path.join(d, file)));
  const why = !has("pyproject.toml")
    ? "no requirements file or pyproject.toml this server reads holds an editable pin for it"
    : has("uv.lock")
      ? "the project's own requirement on it could not be read from uv.lock beside pyproject.toml (or the lockfile sits above, in a workspace root)"
      : has("poetry.lock")
        ? "Poetry's `poetry update` resolves to the newest release the constraint admits, which is not the release checked here"
        : "pyproject.toml has no uv.lock beside it, so what the project's tool resolves is not read here";
  return `${PYPI_NO_COMMAND}${why}. Change the project's requirement on ${name} to admit ${target} where it is declared, then re-lock with the project's tool (uv lock, poetry lock or pip-compile) and confirm ${target} is what it resolves to`;
}

/** The fix for a dependency a uv project declares; null when none can be named with certainty. */
export function pyprojectDirectFix(projectDir: string, name: string, installed: string, target: string): PyprojectFix | null {
  if (!projectExists(path.join(projectDir, "pyproject.toml")) || !projectExists(path.join(projectDir, "uv.lock"))) return null;
  if (!isShellSafeName(name, "PyPI") || !isShellSafeVersion(target)) return null;
  const reqs = uvRequirements(projectDir, name);
  if (!reqs || reqs.length === 0) return null;
  // Listed under a dependency group whose name is not plain: words, never a command, the name escaped.
  const odd = reqs.filter((r) => !r.plain);
  if (odd.length > 0) {
    return {
      instruction: `pyproject.toml lists ${name} in ${[...new Set(odd.map((r) => r.where))].join(" and ")}, and this plan names no command for a package listed under a group it cannot quote: check that group's requirement on ${name} admits ${target} by hand, then re-lock with \`uv lock --upgrade-package ${name}==${target}\``,
    };
  }
  // A specifier is quoted only in the specifier grammar.
  if (reqs.some((r) => !/^[A-Za-z0-9.*!=<>~,+ _-]{0,128}$/.test(r.specifier))) return null;
  // The locked copy satisfies what the project declares, or the lockfile is not the one read here.
  if (reqs.some((r) => pythonSpecAdmits(r.specifier, installed) !== true)) return null;
  const command = `uv lock --upgrade-package ${name}==${target}`;
  const excluding = reqs.filter((r) => pythonSpecAdmits(r.specifier, target) !== true);
  if (excluding.length === 0) return { command, refresh: true };
  const said = excluding.map((r) => `"${r.specifier || "any version"}" (${r.where})`).join(" and ");
  return {
    instruction: `pyproject.toml requires ${name} ${said}, which excludes ${target}: widen that requirement to admit ${target}, then run \`${command}\``,
  };
}
