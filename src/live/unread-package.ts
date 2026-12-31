// SPDX-License-Identifier: Apache-2.0
/**
 * A package.json that is not read as JSON: which names it could make private, by the rule of unread-file.ts.
 *
 * Up to 2026-12-28 nothing at the root and, below it, every npm name for bytes this server does not decode: a git
 * dependency of a package.json in a merge conflict was looked up when asked about (6 requests, in 6.7.2 too). A conflict
 * whose blocks are all closed is two manifests, and what either says is in force. Any other form counts when a package
 * manager reads it: of npm, pnpm, Yarn and Bun only Bun reads one that is no JSON in UTF-8 (loose-json.ts), and what it
 * takes from one is looked at as it takes it. UTF-16, UTF-32, two encodings or a cut file stop all four, so such a file
 * hides nothing. One whose bytes are not had may say anything, and so may one with conflict markers that is no two whole
 * manifests: it is on its way to a file a tool reads, and which of its lines will be in it is not known.
 */

import * as path from "node:path";
import { projectExists } from "../project-fs.js";
import { oversize } from "./bounded-read.js";
import { declarationsOf, type ManifestDeclarations } from "./js-manifests.js";
import { looseJson, LooseDepthError } from "./loose-json.js";
import type { PrivateIndexEntry } from "./private-packages.js";
import { readManifestText } from "./text-file.js";
import { holdsConflictMarker, isConflictSide, isOpenConflict, keptForSides, openConflictReason, showsRawText, withoutMarkers } from "./conflict-sides.js";
import { unreadFileEntry, unreadPart } from "./unread-file.js";

/** The manifests a package.json is to a package manager: one, the two sides of a conflict, or none. */
export interface PackageReading {
  manifests: Array<Record<string, unknown>>;
  /** Why the file is not known (completing "<file> ..."), when it may name a source for any package. */
  unknown?: string;
  /** Set when the file is not one JSON text: what `manifests` hold is known only by this reading. */
  notJson?: true;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** `text` as JSON, else as Bun reads it; undefined when it is neither. */
function valueIn(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return looseJson(text);
  }
}

/** Fields of a package.json whose text value is a path or an address and names no dependency. */
const NOT_DEPENDENCIES = new Set(["name", "version", "description", "homepage", "url", "repository", "bugs", "license", "main", "module", "browser", "types", "typings", "type", "bin", "man", "exports", "import", "require", "default", "node", "author", "email", "directory", "$schema", "funding", "packageManager"]);
/** A spec that names a place other than the registry by its own words: a scheme, or a relative path. */
const PLACE = /^(?:git(?:\+[a-z]+)?:|git@|ssh:|github:|gitlab:|bitbucket:|gist:|https?:\/\/|file:|link:|portal:|workspace:|\.{1,2}\/)\S*$|^[\w.-]+\/[\w.-]+(?:#\S*)?$/i;

/**
 * What the raw text of a package.json that is no whole conflict shows: the names it gives a source other than the
 * registry. Without its marker lines it may be a manifest again; if not, every `"name": "spec"` in it is looked at.
 */
function shownIn(raw: string): Record<string, unknown> {
  const text = withoutMarkers(raw);
  try {
    const read = valueIn(text);
    if (isObject(read)) return read;
  } catch {
    // Nested past what is followed: the pairs below.
  }
  const dependencies: Record<string, string> = {};
  for (const m of text.matchAll(/"([^"\\\n]{1,214})"[ \t]{0,8}:[ \t]{0,8}"([^"\\\n]{1,1000})"/g)) if (!NOT_DEPENDENCIES.has(m[1]) && PLACE.test(m[2])) dependencies[m[1]] = m[2];
  return { dependencies };
}

/** The package.json at `file` as the package managers read it. */
export function readPackageManifests(file: string): PackageReading {
  // Not known, for any name; what its text shows is withheld beside a lockfile that reads too.
  const open = (raw: string): PackageReading => ({ manifests: showsRawText(file) ? [shownIn(raw)] : [], notJson: true, unknown: openConflictReason(path.basename(file)) });
  let texts: readonly string[];
  let conflict = false;
  try {
    const text = readManifestText(file);
    if (isOpenConflict(file)) return open(text);
    try {
      const read: unknown = JSON.parse(text);
      return { manifests: isObject(read) ? [read] : [] };
    } catch {
      texts = [text];
      if (isConflictSide(file) && text.trim() !== "" && valueIn(text) === undefined) return open(text);
    }
  } catch (error) {
    const part = unreadPart(error);
    if (part.kind === "unknown") {
      const message = error instanceof Error ? error.message : "";
      const code = (error as { code?: unknown } | null)?.code;
      return { manifests: [], notJson: true, unknown: message.startsWith(`${file} `) ? message.slice(file.length + 1) : `could not be read${typeof code === "string" ? ` (${code})` : ""}` };
    }
    // Bytes that are no text here: Bun passes over what follows the manifest, NUL characters too.
    conflict = part.kind === "sides";
    texts = part.kind === "sides" ? part.sides : part.kind === "bytes" ? [part.bytes.toString("utf8")] : [];
  }
  if (!conflict && texts.some(holdsConflictMarker)) return open(texts[0]);
  try {
    const read = texts.map(valueIn);
    // A side that is no manifest (and not empty): as a block that is not whole.
    if (conflict && read.some((v, i) => v === undefined && texts[i].trim() !== "")) return open(texts.join("\n"));
    return { manifests: read.filter(isObject), notJson: true };
  } catch (error) {
    if (error instanceof LooseDepthError) return { manifests: [], notJson: true, unknown: "is not valid JSON and nests deeper than this server follows" };
    throw error;
  }
}

/** What a package.json declares, every manifest it is taken together (readPackageManifests); null when it is none. */
export interface PackageDeclarations extends ManifestDeclarations {
  /** The names its manifests give the package itself. */
  names: string[];
  manifests: Array<Record<string, unknown>>;
  notJson: boolean;
}

/**
 * The names a package.json that is no manifest gives itself, as far as its text shows them: the name of a workspace member whose
 * file was half written was sent (review of 2026-12-31, Y4). Each `"name"` in it: which one is the package's is not known.
 */
export function namesInBroken(file: string): string[] {
  let text: string;
  try {
    text = readManifestText(file);
  } catch (error) {
    // Not text to its reader (NULs where the disk had not written yet when the power went): its bytes are looked at.
    const part = unreadPart(error);
    if (part.kind !== "bytes") return [];
    text = part.bytes.toString("utf8");
  }
  return [...new Set([...text.matchAll(/"name"[ \t\r\n]{0,64}:[ \t\r\n]{0,64}"([^"\\\s]{1,214})"/g)].map((m) => m[1]))];
}

/** The declarations of the package.json at `file`. */
export function readPackageDeclarations(file: string): PackageDeclarations | null {
  return keptForSides(file, () => packageDeclarations(file));
}

function packageDeclarations(file: string): PackageDeclarations | null {
  const { manifests, notJson } = readPackageManifests(file);
  if (manifests.length === 0) return null;
  const all = manifests.map(declarationsOf);
  return {
    name: all[0].name,
    names: [...new Set(all.flatMap((d) => (d.name === null ? [] : [d.name])))],
    declared: all.flatMap((d) => d.declared),
    workspaces: [...new Set(all.flatMap((d) => d.workspaces))],
    manifests,
    notJson: notJson === true,
  };
}

const NPM_LOCKFILES = ["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"];

/**
 * The entry of the package.json in `dir` when any npm name may be private by it and no lockfile beside it says otherwise;
 * else none. One past the bound of its kind (bounded-read.ts) counts beside a lockfile too. A project whose own
 * package.json is not read is not resolved at all, its lockfile included, so no lockfile says anything; and the bound is
 * new: 6.7.2 read such a file and withheld a dependency it takes from git that the lockfile does not hold yet. With
 * nothing said here, that name was looked up when asked about (the documents review of 2026-12-29, against the
 * changelog's "the names it could hide are withheld"; every kind of npm lockfile). Its size alone is asked first: beside
 * a lockfile no package.json is read here that was not read before.
 */
export function unknownPackageJson(dir: string): PrivateIndexEntry[] {
  const file = path.join(dir, "package.json");
  if (NPM_LOCKFILES.some((name) => projectExists(path.join(dir, name))) && oversize(file) === null) return [];
  const { unknown } = readPackageManifests(file);
  return unknown === undefined ? [] : [unreadFileEntry(file, unknown)];
}
