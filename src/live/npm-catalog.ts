// SPDX-License-Identifier: Apache-2.0
/**
 * The catalogs a `catalog:` dependency is read from, as the package manager reads them: pnpm's
 * pnpm-workspace.yaml (`catalog:` and `catalogs:`) in the project directory or the nearest
 * directory above it that has one, else Bun's root package.json (`catalog` / `catalogs`, at the
 * top level or under `workspaces`).
 *
 * Review of the 6.5.1 candidate (2026-11-24): every `catalog:` was taken for a registry range
 * without reading the catalog, and a catalog may hold `link:`, `file:`, `workspace:`, git or a
 * URL, so a local package's name went to registry.npmjs.org, api.npmjs.org, api.osv.dev and
 * hn.algolia.com. A catalog that cannot be parsed is reported as unreadable and answers nothing:
 * the caller withholds every name it could not resolve.
 *
 * pnpm-workspace.yaml is YAML, and no YAML parser is a dependency of this server: the catalog
 * blocks are read with a small parser for the forms pnpm writes and documents (a block mapping of
 * `name: spec` lines, one level for `catalog:`, two for `catalogs:`, or a one-line flow mapping);
 * anything else in those blocks makes the file unreadable rather than guessed at.
 */

import * as path from "node:path";
import { readTextFile } from "./text-file.js";
import { projectStatSync } from "../project-fs.js";
import { classifyNpmSpec } from "./npm-spec.js";
import { readPackageManifests } from "./unread-package.js";

/** What a directory's `catalog:` dependencies resolve to. */
export interface NpmCatalogs {
  /** The file the catalogs were read from, or null when none was found. */
  file: string | null;
  /** Why the file's catalogs could not be read (then `lookup` answers nothing). */
  error?: string;
  /** The spec the catalog `catalog` ("default" for `catalog:`) gives `name`, or undefined. */
  lookup(catalog: string, name: string): string | undefined;
}

/** Directories walked up from a project looking for its workspace file. */
const MAX_LEVELS = 32;
/** Entries one catalog holds at most; past this the file is not read as a catalog. */
const MAX_ENTRIES = 20_000;
/**
 * The bytes of `pnpm-workspace.yaml` files one reading reads for their catalogs (a field, so that a test can lower it).
 * A repository has one such file, or a few, of some kilobytes; 511 folders with no lockfile that each held their own,
 * with a catalog of 5,000 entries, held a ping for 6.2 s, and with 20,000 entries for 18.8 s (review F2 of 2026-12-27,
 * F4; 1.2 s and 3.0 s in 6.7.2, which reads no such folder). Past the bound a file is not read and says so, and what a
 * `catalog:` dependency below it resolves to is then not known.
 */
export const CATALOG_READING = { bytes: 4 * 1024 * 1024 };
/** Why a catalog file past the reading's bound answers nothing (it completes "<file>: "). */
export const CATALOGS_PAST_BOUND = "it was not read, because the catalog files read for this project are more than this server reads in one reading";

type Catalog = Map<string, string>;

const none = (file: string | null, error?: string): NpmCatalogs => ({ file, ...(error ? { error } : {}), lookup: () => undefined });

function fromMaps(file: string, byName: Map<string, Catalog>): NpmCatalogs {
  return { file, lookup: (catalog, name) => byName.get(catalog)?.get(name) };
}

/**
 * The catalogs one reading has found already, by the folder they apply to: one `pnpm-workspace.yaml` is every
 * member's, and each member that asked looked for it from its own folder upward and read and parsed it again. With 511
 * members that take a dependency from a catalog of 3,000 entries a ping waited 5.8 s, with 20,000 entries 26 s (review
 * E2 of 2026-12-27, F2; 11.8 s in 6.7.2). A folder's answer is the answer of every folder the search passed on the
 * way to it, so a second member asks its own folder and then has its parent's.
 */
export type CatalogMemo = Map<string, NpmCatalogs>;

/** The bytes of catalog files read so far for one memo (CATALOG_READING). */
const READ_BYTES = new WeakMap<CatalogMemo, number>();
/** Whether a catalog file of `size` bytes is still inside what this reading reads, and if so counted. Without a memo each call reads for itself. */
function insideReading(memo: CatalogMemo | undefined, size: number): boolean {
  if (!memo) return true;
  const spent = (READ_BYTES.get(memo) ?? 0) + size;
  if (spent > CATALOG_READING.bytes) return false;
  READ_BYTES.set(memo, spent);
  return true;
}

/** The catalogs that apply to the npm project in `dir`. Reads files only when called, and each folder once for a `memo`. */
export function npmCatalogsFor(dir: string, memo?: CatalogMemo): NpmCatalogs {
  const passed: string[] = [];
  let found: NpmCatalogs | undefined;
  let top = false;
  let at = path.resolve(dir);
  for (let level = 0; level < MAX_LEVELS && found === undefined; level++) {
    found = memo?.get(at);
    if (found !== undefined) break;
    passed.push(at);
    const yaml = path.join(at, "pnpm-workspace.yaml");
    const size = fileSize(yaml);
    if (size !== null) found = insideReading(memo, size) ? readPnpmCatalogs(yaml) : none(yaml, CATALOGS_PAST_BOUND);
    else found = readBunCatalogs(path.join(at, "package.json")) ?? undefined;
    const up = path.dirname(at);
    if (up === at) {
      top = true;
      break;
    }
    at = up;
  }
  const catalogs = found ?? none(null);
  // An answer that was found, or "none" from a search that reached the top of the disk, is the answer of every folder
  // passed on the way. "None" from a search that stopped at its bound of folders is the asking folder's alone: a
  // folder higher up is within reach of one this search never looked at. Kept for all of them, a member 34 folders
  // below the catalog took it away from a member 5 below, whose private `catalog:` dependency was then looked up
  // (review F2 of 2026-12-27, F1; new in d43ede7, which first kept answers by folder).
  if (memo) for (const folder of found !== undefined || top ? passed : passed.slice(0, 1)) memo.set(folder, catalogs);
  return catalogs;
}

/** The size of the regular file at `file`, or null when there is none. */
function fileSize(file: string): number | null {
  try {
    const stat = projectStatSync(file);
    return stat.isFile() ? stat.size : null;
  } catch {
    return null;
  }
}

function isFile(file: string): boolean {
  return fileSize(file) !== null;
}

/** What each escape of one letter in a YAML double-quoted text stands for (YAML 1.2.2, 5.7). */
const YAML_ESCAPES: Readonly<Record<string, string>> = { "0": "\0", a: "\x07", b: "\b", t: "\t", "\t": "\t", n: "\n", v: "\v", f: "\f", r: "\r", e: "\x1b", " ": " ", '"': '"', "/": "/", "\\": "\\", N: "\x85", _: "\xa0", L: "\u2028", P: "\u2029" };
/** The digits a numbered escape takes. */
const YAML_NUMBERED: Readonly<Record<string, number>> = { x: 2, u: 4, U: 8 };

/** The inside of a YAML double-quoted text with its escapes read, or null when one is no escape YAML has. */
function unescaped(body: string): string | null {
  if (!body.includes("\\")) return body;
  let out = "";
  for (let i = 0; i < body.length; i++) {
    if (body[i] !== "\\") {
      out += body[i];
      continue;
    }
    const c = body[++i] ?? "";
    const digits = Object.hasOwn(YAML_NUMBERED, c) ? body.slice(i + 1, i + 1 + YAML_NUMBERED[c]) : null;
    if (digits !== null) {
      const code = digits.length === YAML_NUMBERED[c] && /^[0-9a-f]+$/i.test(digits) ? Number.parseInt(digits, 16) : Number.POSITIVE_INFINITY;
      if (code > 0x10ffff) return null;
      out += String.fromCodePoint(code);
      i += digits.length;
    } else if (Object.hasOwn(YAML_ESCAPES, c)) out += YAML_ESCAPES[c];
    else return null;
  }
  return out;
}

/** Where the quoted text that begins `t` ends (its closing quote), -1 when nothing closes it. In double quotes a backslash takes the character after it. */
function closingQuote(t: string): number {
  if (t[0] === "'") return t.indexOf("'", 1);
  for (let i = 1; i < t.length; i++) {
    if (t[i] === "\\") i++;
    else if (t[i] === '"') return i;
  }
  return -1;
}

const unquote = (v: string): string => {
  const t = v.trim();
  if (t.length >= 2 && ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"')))) return t.slice(1, -1);
  return t;
};

/** YAML anchors (`&name value`) seen so far, for aliases (`*name`); a scalar anchor only. */
type Anchors = Map<string, string>;

/** Marks an anchor defined more than once: a catalog alias to it is refused, an unused one is harmless. */
const ANCHOR_TWICE = "\u0000defined-twice";

/**
 * A catalog value: a plain or quoted scalar, an anchored scalar (`&react ^18.2.0`, recorded) or an
 * alias of one (`*react`); null for anything else (a nested block, a tag, an unclosed quote, an alias
 * of an anchor not defined above it), which makes the file unreadable rather than guessed at.
 */
function scalar(value: string, anchors: Anchors = new Map()): string | null {
  let t = value.trim();
  const alias = /^\*([^\s,[\]{}]+)$/.exec(t);
  if (alias) {
    const v = anchors.get(alias[1]);
    return v === undefined || v === ANCHOR_TWICE ? null : v;
  }
  // `&name value`: the name, a blank, and what is left on the line (read once: see keyValue).
  const anchor = /^&([^\s,[\]{}]+)\s/.exec(t);
  if (anchor) t = t.slice(anchor[0].length).trim();
  if (t === "" || /^[{[|>&*!]/.test(t)) return null;
  if (/^['"]/.test(t) && (t.length < 2 || t[t.length - 1] !== t[0])) return null;
  const out = t[0] === '"' ? unescaped(t.slice(1, -1)) : unquote(t);
  if (out === null) return null;
  if (anchor && anchors.get(anchor[1]) !== ANCHOR_TWICE) anchors.set(anchor[1], out);
  return out;
}

/** A comment starts at `#` after whitespace (a `#` inside a spec, `org/repo#ref`, is not one). */
const stripComment = (line: string): string => {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      else if (c === "\\" && quote === '"') i++;
    } else if (c === "'" || c === '"') quote = c;
    else if (c === "#" && (i === 0 || /\s/.test(line[i - 1]))) return line.slice(0, i);
  }
  return line;
};

/** A line end inside what is left of a line once it is split at `\n` (a lone carriage return): no value holds one. */
const LINE_END = /[\n\r\u2028\u2029]/;

/**
 * `key: value` with an optionally quoted key; null when the line is not one.
 *
 * Read by position, once. It was one regular expression whose parts could each give way to the next
 * (`[^:]*?\s*:`, `(.*?)\s*$`), so a line with a long run of blanks was tried from every blank in it: one line of
 * `x`, 100 KB of blanks and `y` in a pnpm-workspace.yaml held the server for 17 s, and a `ping` with it (second
 * review of the readers, 2026-12-28, G1; in 6.7.2 too). The same answers as that expression, held against it on
 * made-up lines in the test.
 */
export function _catalogKeyValueForTests(text: string): { key: string; value: string } | null {
  return keyValue(text);
}
function keyValue(text: string): { key: string; value: string } | null {
  const t = text.trim();
  if (t === "") return null;
  let key: string;
  let rest: string;
  if (t[0] === "'" || t[0] === '"') {
    // A quoted key ends at the next quote of its kind, and only blanks stand between it and the colon.
    // (In double quotes with its escapes read: pnpm takes `"zq\x2da"` for zq-a, and the entry was not found here, in 6.7.2 too.)
    const close = closingQuote(t);
    const read = close < 0 ? null : t[0] === '"' ? unescaped(t.slice(1, close)) : t.slice(1, close);
    if (read === null) return null;
    key = read;
    rest = t.slice(close + 1).trimStart();
    if (rest[0] !== ":") return null;
    rest = rest.slice(1);
  } else {
    // A plain key begins with none of these and runs to the first colon.
    const colon = t.indexOf(":");
    if (colon <= 0 || /[{}[\],]/.test(t[0])) return null;
    key = t.slice(0, colon).trimEnd();
    rest = t.slice(colon + 1);
  }
  // After the colon: nothing, or a blank and the value (`a:b` is no key and value).
  if (rest !== "" && !/^\s/.test(rest)) return null;
  const value = rest.trim();
  return LINE_END.test(value) ? null : { key, value };
}

/** `{ a: b, 'c': "d" }` on one line; null when it is not a flat flow mapping. */
function flowMapping(text: string, anchors: Anchors = new Map()): Catalog | null {
  const t = text.trim();
  if (!t.startsWith("{") || !t.endsWith("}")) return null;
  const inner = t.slice(1, -1).trim();
  const out: Catalog = new Map();
  if (inner === "") return out;
  for (const part of inner.split(",")) {
    if (part.trim() === "") continue;
    const kv = keyValue(part);
    const value = kv ? scalar(kv.value, anchors) : null;
    if (!kv || value === null || out.has(kv.key)) return null;
    out.set(kv.key, value);
  }
  return out;
}

/** pnpm-workspace.yaml's `catalog:` and `catalogs:`. */
function readPnpmCatalogs(file: string): NpmCatalogs {
  let content: string;
  try {
    content = readTextFile(file);
  } catch (error) {
    return none(file, `it could not be read (${error instanceof Error ? error.message.slice(0, 120) : String(error)})`);
  }
  const byName = new Map<string, Catalog>();
  const fail = (line: number, why = "could not be parsed") => none(file, `its catalog ${why} (line ${line})`);
  // pnpm refuses a mapping that repeats a key; taking the last would guess (re-check 2026-11-24).
  const duplicate = (line: number) => fail(line, "repeats a key, which pnpm refuses");
  // Anchors are read in file order: an alias refers to an anchor defined above it. An alias before
  // its anchor, and an anchor defined twice, are refused rather than guessed at (check of round 2).
  const anchors: Anchors = new Map();
  let sawCatalog = false;
  let sawCatalogsDefault = false;
  const lines = content.split(/\r?\n/);
  let section: "catalog" | "catalogs" | null = null;
  let sectionIndent = -1;
  let current: Catalog | null = null;
  let currentIndent = -1;
  let count = 0;
  for (let i = 0; i < lines.length; i++) {
    const text = stripComment(lines[i]).trimEnd();
    if (text.trim() === "") continue;
    const indent = text.length - text.trimStart().length;
    // (No blanks apart before the key: `[^:]+` takes them, and each part of the expression is left by one character only.)
    const anchored = /^[^:]+:\s+&([^\s,[\]{}]+)\s/.exec(text);
    if (anchored) {
      // Defined twice: only a catalog entry that aliases it is refused (final check: an unused anchor
      // defined twice made a plain catalog unreadable, though pnpm reads the file).
      if (anchors.has(anchored[1])) anchors.set(anchored[1], ANCHOR_TWICE);
      else {
        const kvAnchor = keyValue(text);
        if (kvAnchor) scalar(kvAnchor.value, anchors);
      }
    }
    if (indent === 0) {
      section = null;
      current = null;
      const kv = keyValue(text);
      if (!kv || (kv.key !== "catalog" && kv.key !== "catalogs")) continue;
      section = kv.key;
      sectionIndent = -1;
      currentIndent = -1;
      if (kv.value !== "") {
        const flow = flowMapping(kv.value, anchors);
        if (flow === null) return fail(i + 1);
        if (section === "catalog") byName.set("default", flow);
        else if (flow.size > 0) return fail(i + 1);
        section = null;
      } else if (section === "catalog") {
        sawCatalog = true;
        current = byName.get("default") ?? new Map();
        byName.set("default", current);
      }
      continue;
    }
    if (section === null) continue;
    if (/\t/.test(text.slice(0, indent))) return fail(i + 1);
    const kv = keyValue(text);
    if (!kv) return fail(i + 1);
    if (section === "catalog") {
      if (sectionIndent < 0) sectionIndent = indent;
      const value = scalar(kv.value, anchors);
      if (indent !== sectionIndent || value === null) return fail(i + 1);
      if (current?.has(kv.key)) return duplicate(i + 1);
      current?.set(kv.key, value);
    } else {
      if (sectionIndent < 0) sectionIndent = indent;
      if (indent === sectionIndent) {
        if (kv.key === "default") sawCatalogsDefault = true;
        if (kv.value === "") {
          if (byName.has(kv.key) && kv.key !== "default") return duplicate(i + 1);
          current = byName.get(kv.key) ?? new Map();
          byName.set(kv.key, current);
          currentIndent = -1;
        } else {
          const flow = flowMapping(kv.value, anchors);
          if (flow === null) return fail(i + 1);
          if (byName.has(kv.key)) return duplicate(i + 1);
          byName.set(kv.key, flow);
          current = null;
        }
      } else if (indent > sectionIndent && current) {
        if (currentIndent < 0) currentIndent = indent;
        const value = scalar(kv.value, anchors);
        if (indent !== currentIndent || value === null) return fail(i + 1);
        if (current.has(kv.key)) return duplicate(i + 1);
        current.set(kv.key, value);
      } else return fail(i + 1);
    }
    if (++count > MAX_ENTRIES) return fail(i + 1);
  }
  // pnpm refuses `catalog` together with `catalogs.default`; merging them would guess.
  if (sawCatalog && sawCatalogsDefault) return none(file, "its catalog is given both as catalog and as catalogs.default, which pnpm refuses");
  return fromMaps(file, byName);
}

/** Bun's catalogs in a root package.json, or null when this package.json declares none (or there is none). */
function readBunCatalogs(file: string): NpmCatalogs | null {
  if (!isFile(file)) return null;
  const { manifests, notJson } = readPackageManifests(file);
  if (!notJson) return manifests.length > 0 ? bunCatalogsIn(file, manifests[0]) : null;
  // In a merge conflict, or read by Bun alone: an entry that is no registry release on any side is in force. Which release
  // the others are is not known, and that is said.
  const sides = manifests.map((record) => bunCatalogsIn(file, record)).filter((c) => c !== null);
  if (sides.length === 0) return null;
  const elsewhere = (catalog: string, name: string) => sides.map((c) => c.lookup(catalog, name)).find((spec) => spec !== undefined && classifyNpmSpec(name, spec).kind !== "registry");
  return { ...none(file, "it is not one JSON text (a merge conflict, or JSON only Bun reads)"), lookup: elsewhere };
}

/** The catalogs a parsed package.json declares, or null when it declares none. */
function bunCatalogsIn(file: string, record: Record<string, unknown>): NpmCatalogs | null {
  const ws = record.workspaces && typeof record.workspaces === "object" && !Array.isArray(record.workspaces) ? (record.workspaces as Record<string, unknown>) : {};
  const single = ws.catalog ?? record.catalog;
  const named = ws.catalogs ?? record.catalogs;
  if (single === undefined && named === undefined) return null;
  const byName = new Map<string, Catalog>();
  const asCatalog = (value: unknown): Catalog | null => {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const out: Catalog = new Map();
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) if (typeof v === "string") out.set(k, v);
    return out;
  };
  if (single !== undefined) {
    const c = asCatalog(single);
    if (!c) return none(file, "its catalog is not an object");
    byName.set("default", c);
  }
  if (named !== undefined) {
    if (!named || typeof named !== "object" || Array.isArray(named)) return none(file, "its catalogs are not an object");
    for (const [name, value] of Object.entries(named as Record<string, unknown>)) {
      const c = asCatalog(value);
      if (c) byName.set(name, c);
    }
  }
  return fromMaps(file, byName);
}

/** A lazy, memoized catalog reader for one directory: no file is touched until a `catalog:` spec asks. */
export function lazyNpmCatalogs(dir: string, memo?: CatalogMemo): NpmCatalogs & { read(): NpmCatalogs | null } {
  let got: NpmCatalogs | null = null;
  const get = () => (got ??= npmCatalogsFor(dir, memo));
  return {
    get file() {
      return get().file;
    },
    get error() {
      return get().error;
    },
    lookup: (catalog, name) => get().lookup(catalog, name),
    read: () => got,
  };
}
