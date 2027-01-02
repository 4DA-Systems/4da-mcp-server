// SPDX-License-Identifier: Apache-2.0
/**
 * Call-site scan for `upgrade_impact`: which files in THIS project use the
 * package, and which of its symbols they name.
 *
 * The symbols are what make a changelog actionable: "6 breaking changes" is
 * noise until one of them says `InitOptions` and the project imports
 * `InitOptions`. The scan is local-only (nothing leaves the machine) and
 * bounded, because it runs inside a tool call: at most 6000 candidate files,
 * none over 1 MB, and the usual generated / vendored directories skipped.
 * Symlinks are not followed, so a link cycle cannot stall the walk.
 *
 * It is a lexical scan, not a type-checker: an import inside a comment
 * counts, and a re-exported symbol used through a local barrel does not.
 * Both errors are tolerable for prioritising a changelog — the entries are
 * all still listed; this only decides which come first.
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { IgnoreRules } from "../gitignore.js";
import type { UpgradeEcosystem } from "../live/upgrade-sources.js";
import { scanGoSource, scanPythonSource } from "./upgrade-impact-imports.js";
import { projectReadFile, projectReaddirSync, projectStat } from "../project-fs.js";
import { between } from "../text-runs.js";

const SKIP_DIRS = new Set([
  "node_modules", "target", ".git", "dist", "build", "out", ".next",
  "coverage", "vendor", ".claude", ".venv", "venv", "__pycache__", "site-packages",
]);
const NPM_EXTS = new Set([".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte"]);
const RUST_EXTS = new Set([".rs"]);
const PY_EXTS = new Set([".py", ".pyi"]);
const GO_EXTS = new Set([".go"]);
const EXTS: Record<UpgradeEcosystem, Set<string>> = { npm: NPM_EXTS, "crates.io": RUST_EXTS, PyPI: PY_EXTS, Go: GO_EXTS };
const MAX_FILES = 6000;
const MAX_FILE_BYTES = 1024 * 1024;
const MAX_REPORTED_FILES = 50;
const MAX_SYMBOLS = 100;
/** Characters of one import / `use` statement read: longer than any real one, short enough that no file is slow. */
const MAX_IMPORT_CLAUSE = 4000;

export interface CallSiteReport {
  /** Every symbol found (non-enumerable: matched against, never printed); symbols_used is capped. */
  allSymbols?: string[];
  total_files: number;
  files: Array<{ path: string; matches: number }>;
  symbols_used: string[];
  /** Present when the walk stopped at the file cap: counts are then lower bounds. */
  truncated?: string;
  /** Present when `files` lists fewer files than `total_files` counts. */
  files_note?: string;
}

function escapeRegex(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

const IDENT = /^[A-Za-z_$][\w$]*$/;

/** Names from an import clause: `Def`, `* as ns`, `{ a, b as c, type D }`. Imported names, not local aliases. */
function parseImportClause(clause: string, into: Set<string>): void {
  const braces = between(clause, /\{/, /\}/g);
  if (braces !== undefined) {
    for (const part of braces.split(",")) {
      const name = part.trim().replace(/^type\s+/, "").split(/(?<!\s)\s+as\s+/)[0].trim();
      if (IDENT.test(name) && name !== "default") into.add(name);
    }
  }
  const outside = clause.replace(/\{[^}]*(\}?)/g, (all, closed: string) => (closed ? "" : all)).replace(/^\s*type\s+/, "");
  const ns = /\*\s+as\s+([A-Za-z_$][\w$]*)/.exec(outside);
  if (ns) into.add(ns[1]);
  const def = /^\s*([A-Za-z_$][\w$]*)\s*(?:,|$)/.exec(outside);
  if (def) into.add(def[1]);
}

/** Count npm usages of `pkg` (or `pkg/sub`) in one source file and collect imported names. */
export function scanNpmSource(source: string, pkg: string, symbols: Set<string>): number {
  const spec = `${escapeRegex(pkg)}(?:/[^'"\`\\s]*)?`;
  let matches = 0;
  // Found from the `from "pkg"` end and read backwards over a bounded window. A pattern that starts
  // at every `import` word and runs forward to a `from` that never comes costs the square of the
  // file's length on a file of unterminated imports.
  const fromRe = new RegExp(String.raw`\bfrom\s*['"]${spec}['"]`, "g");
  for (const m of source.matchAll(fromRe)) {
    const window = source.slice(Math.max(0, m.index - MAX_IMPORT_CLAUSE), m.index);
    const cut = Math.max(window.lastIndexOf(";"), window.lastIndexOf("'"), window.lastIndexOf('"'), window.lastIndexOf("`"));
    const statement = window.slice(cut + 1);
    const keyword = /\b(?:import|export)\s+/.exec(statement);
    if (!keyword) continue;
    matches++;
    const clause = statement.slice(keyword.index + keyword[0].length);
    if (!/^\s*\*\s*$/.test(clause)) parseImportClause(clause, symbols);
  }
  const bareRe = new RegExp(String.raw`\bimport\s*['"]${spec}['"]`, "g");
  matches += [...source.matchAll(bareRe)].length;
  const dynRe = new RegExp(String.raw`\bimport\s*\(\s*['"]${spec}['"]\s*\)`, "g");
  matches += [...source.matchAll(dynRe)].length;
  const reqRe = new RegExp(String.raw`(?:(?:const|let|var)\s+(\{[^}]{0,${MAX_IMPORT_CLAUSE}}\}|[A-Za-z_$][\w$]*)\s*=\s*)?\brequire\s*\(\s*['"]${spec}['"]\s*\)`, "g");
  for (const m of source.matchAll(reqRe)) {
    matches++;
    const binding = m[1];
    if (!binding) continue;
    if (binding.startsWith("{")) {
      for (const part of binding.slice(1, -1).split(",")) {
        const name = part.split(":")[0].trim();
        if (IDENT.test(name)) symbols.add(name);
      }
    } else symbols.add(binding);
  }
  return matches;
}

/** Leaf names of a Rust `use` tree: `{A, b::{C, D as E}, self, *}` -> A, C, D. */
function useTreeLeaves(tree: string, into: Set<string>): void {
  const flat = tree.replace(/[{}]/g, ",");
  for (const part of flat.split(",")) {
    const pathPart = part.trim().split(/(?<!\s)\s+as\s+/)[0].trim();
    if (pathPart.endsWith("::")) continue; // `models::{…}` — the group's members are the leaves
    const leaf = pathPart.split("::").filter(Boolean).pop();
    if (leaf && /^[A-Za-z_]\w*$/.test(leaf) && leaf !== "self" && leaf !== "super" && leaf !== "crate") {
      into.add(leaf);
    }
  }
}

/** Count Rust usages of a crate (`-` read as `_`) in one file and collect the item names it reaches. */
export function scanRustSource(source: string, crateName: string, symbols: Set<string>): number {
  const ident = escapeRegex(crateName.replace(/-/g, "_"));
  let matches = 0;
  // The tree is bounded: with an unbounded `[^;]+`, a file of `use` lines and no semicolon costs its length squared.
  const useRe = new RegExp(String.raw`\buse\s+(?:::)?${ident}::([^;]{1,${MAX_IMPORT_CLAUSE}});`, "g");
  const withoutUses = source.replace(useRe, (_all, tree: string) => {
    matches++;
    useTreeLeaves(tree, symbols);
    return "";
  });
  const externRe = new RegExp(String.raw`\bextern\s+crate\s+${ident}\b`, "g");
  matches += [...withoutUses.matchAll(externRe)].length;
  // Qualified paths outside `use` lines; `crate::x::` / `self::x::` are local modules, hence the lookbehind.
  const pathRe = new RegExp(String.raw`(?<![\w:])${ident}::((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)`, "g");
  for (const m of withoutUses.matchAll(pathRe)) {
    matches++;
    for (const seg of m[1].split("::")) symbols.add(seg);
  }
  return matches;
}

/** Source files under `root`, skipping installed code, build output, hidden and .gitignored directories. */
function listSources(root: string, exts: Set<string>, budget: { left: number }): string[] {
  const files: string[] = [];
  const ignore = new IgnoreRules(root);
  const stack: Array<[string, string]> = [[root, ""]];
  while (stack.length > 0 && budget.left > 0) {
    const [dir, rel] = stack.pop() as [string, string];
    ignore.load(rel);
    let entries: fs.Dirent[];
    try {
      entries = projectReaddirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const childRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name) || entry.name.startsWith(".") || ignore.ignores(childRel, true)) continue;
        stack.push([path.join(dir, entry.name), childRel]);
      } else if (entry.isFile() && exts.has(path.extname(entry.name).toLowerCase())) {
        if (budget.left-- <= 0) break;
        files.push(path.join(dir, entry.name));
      }
    }
  }
  return files;
}

/**
 * Bounded scan of `root` for usages of `pkg`: concurrent reads under a time
 * budget. Measured 2026-10-02 on 4DA's tree (856 TS/JS, 721 Rust files on a
 * nearly full disk): one-at-a-time synchronous reads took 20-26 s cold, so the
 * reads now overlap, a file is regex-scanned only when it contains the name at
 * all, and a scan that runs out of time says its counts are lower bounds.
 */
export async function scanCallSites(
  root: string,
  pkg: string,
  ecosystem: UpgradeEcosystem,
  opts: { timeBudgetMs?: number; concurrency?: number; importNames?: string[] } = {},
): Promise<CallSiteReport> {
  const exts = EXTS[ecosystem];
  const budget = { left: MAX_FILES };
  const symbols = new Set<string>();
  const hits: Array<{ path: string; matches: number }> = [];
  // PyPI: the module names the distribution is imported as (upgrade-impact-imports.ts).
  const importNames = opts.importNames ?? [pkg];
  // crates.io: the names the project's manifests give the crate (`gst = { package = "gstreamer" }`; H4), the crate's own by default.
  const needles = ecosystem === "PyPI" ? importNames : ecosystem === "crates.io" ? importNames.map((n) => n.replace(/-/g, "_")) : [pkg];
  const scan = (source: string): number => {
    switch (ecosystem) {
      case "npm":
        return scanNpmSource(source, pkg, symbols);
      case "crates.io":
        return importNames.reduce((n, name) => n + scanRustSource(source, name, symbols), 0);
      case "PyPI":
        return scanPythonSource(source, importNames, symbols);
      case "Go":
        return scanGoSource(source, pkg, symbols);
    }
  };
  const deadline = Date.now() + (opts.timeBudgetMs ?? CALLSITE_TIME_BUDGET_MS);
  const files = listSources(root, exts, budget);

  let next = 0;
  let timedOut = false;
  const worker = async () => {
    while (next < files.length) {
      if (Date.now() > deadline) {
        timedOut = true;
        return;
      }
      const file = files[next++];
      let source: string;
      try {
        const stat = await projectStat(file);
        if (stat.size > MAX_FILE_BYTES) continue;
        source = await projectReadFile(file, "utf8");
      } catch {
        continue;
      }
      if (!needles.some((n) => source.includes(n))) continue;
      const matches = scan(source);
      if (matches > 0) hits.push({ path: path.relative(root, file).split(path.sep).join("/"), matches });
    }
  };
  await Promise.all(Array.from({ length: Math.min(opts.concurrency ?? 32, files.length) }, worker));

  hits.sort((a, b) => b.matches - a.matches || a.path.localeCompare(b.path));
  const report: CallSiteReport = {
    total_files: hits.length,
    files: hits.slice(0, MAX_REPORTED_FILES),
    symbols_used: [...symbols].sort().slice(0, MAX_SYMBOLS),
  };
  // The list stopped at 50 with nothing said (react-router-dom: 50 files listed of 77 counted; Track E, 2026-12-01).
  if (hits.length > MAX_REPORTED_FILES) {
    report.files_note = `files lists the ${MAX_REPORTED_FILES} files with the most matches of the ${hits.length} that use ${pkg}; the other ${hits.length - MAX_REPORTED_FILES} are counted in total_files but not listed (search the project for the package's import to list them all)`;
  }
  // Every symbol, for matching changelog entries (the listed ones stop at MAX_SYMBOLS, alphabetically: Django's
  // `ugettext_lazy` fell past 100 and its removal never matched; fix round a1201). Not part of the answer.
  Object.defineProperty(report, "allSymbols", { value: [...symbols].sort(), enumerable: false });
  if (budget.left <= 0) report.truncated = `stopped after ${MAX_FILES} source files; counts are lower bounds`;
  else if (timedOut) report.truncated = `stopped after ${Math.round((opts.timeBudgetMs ?? CALLSITE_TIME_BUDGET_MS) / 1000)} s with ${files.length - next} of ${files.length} files unread; counts are lower bounds`;
  return report;
}

const CALLSITE_TIME_BUDGET_MS = 10_000;

/**
 * A name that is also an ordinary word: all lower case (`new`, `params`, `test`), one capitalised word
 * (`Express`, `Json`, `Router`, `Conn`), or a short all-capitals word (`URL`, `JSON`). Prose uses these
 * words for other things: "update your applications from Express v4 to v5" named the `Express` type
 * express exports, and was marked as touching every project that imports it (Track E, 2026-12-01).
 */
const ORDINARY_WORD = /^(?:[a-z]+|[A-Z][a-z]+|[A-Z]{2,5})$/;

/**
 * The entry without its advice on what to use instead: a later sentence that starts "Use ..." / "Instead
 * use ..." / "Prefer ...", and a clause ", use `X` instead". That advice names the replacement, which the
 * project does not yet use for what changed: "Removed the `BoxBody` type alias ... Use
 * `axum::body::Body::new` instead" marked every project that uses axum's `Body` (Track E's axum case,
 * denokv: 14 marks, 6 right by hand). The entry's first sentence is always read: "Use positional-only
 * `self` in `BaseModel` constructor" (pydantic 2.6) is the change itself.
 */
function withoutReplacementAdvice(text: string): string {
  const sentences = text.split(/(?<=[.!?])\s+(?=\S)/);
  return sentences
    .filter((s, i) => i === 0 || !/^\W*(?:use|instead,?(?:\s+use)?|prefer|migrate to|switch to)\b/i.test(s))
    .join(" ")
    .replace(/[,;]\s*(?:use|instead use)\s+[^.;]*?\binstead\b/gi, "")
    // ", instead disable them (`Command::disable_help_flag`, ...)" (clap 4); never "instead of", which names the old thing.
    .replace(/[,;]\s*instead\b(?!\s+of\b)[^.;]*/gi, "");
}

/** The contents of the entry's code spans (`...`). */
function codeSpans(text: string): string[] {
  return [...text.matchAll(/\x60([^\x60]{1,400})\x60/g)].map((m) => m[1]);
}

/**
 * Symbols (≥ 3 chars) that `text` names, case-sensitively. Shorter names (`fs`, `Ok`) would match
 * ordinary prose, so they never flag. A distinctive identifier (`BaseModel`, `thread_rng`,
 * `useNavigate`) counts at a word boundary. A name that is also an ordinary word (ORDINARY_WORD)
 * counts only where the entry marks it as code: inside backticks (`Json`, `*Conn`,
 * `axum::body::Body`, `arg!`), called `name(`, generic `Name<`, or reached through `::` / `.`. Inside
 * backticks a lower-case name followed by `.member` is a namespace the member is read from
 * (`express.query`, `test.poolOptions`): the member is what the entry names. Measured on the first
 * live run: `TextEmbedding::new` put `new` in the symbol set, which would have flagged every "Add
 * new model" entry.
 */
export function matchSymbols(entryText: string, symbols: string[]): string[] {
  const text = withoutReplacementAdvice(entryText);
  const spans = codeSpans(text);
  return symbols.filter((s) => {
    if (s.length < 3) return false;
    const e = escapeRegex(s);
    const word = new RegExp(String.raw`(?<![\w$])${e}(?![\w$])`);
    if (!ORDINARY_WORD.test(s)) return word.test(text);
    const inSpan = /^[a-z]+$/.test(s) ? new RegExp(String.raw`(?<![\w$])${e}(?![\w$]|\.[A-Za-z_$])`) : word;
    if (spans.some((span) => inSpan.test(span))) return true;
    return new RegExp(String.raw`(?<![\w$])${e}(?:\(|::|<[\w$\s,'&*]*>|!\()|(?:::|(?<=[\w$\])])\.)${e}(?![\w$])`).test(text);
  });
}
