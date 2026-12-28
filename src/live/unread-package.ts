// SPDX-License-Identifier: Apache-2.0
/**
 * A package.json that is not read as JSON: which names it could make private, by the rule of unread-file.ts.
 *
 * Up to 2026-12-28 nothing at the root and, below it, every npm name for bytes this server does not decode: a git
 * dependency of a package.json in a merge conflict was looked up when asked about (6 requests, in 6.7.2 too). A conflict
 * whose blocks are all closed is two manifests, and what either says is in force. Any other form counts when a package
 * manager reads it: of npm, pnpm, Yarn and Bun only Bun reads one that is no JSON in UTF-8 (loose-json.ts), and what it
 * takes from one is looked at as it takes it. UTF-16, UTF-32, two encodings, an open block or a cut file stop all four,
 * so such a file hides nothing. One whose bytes are not had may say anything.
 */

import * as path from "node:path";
import { projectExists } from "../project-fs.js";
import { declarationsOf, type ManifestDeclarations } from "./js-manifests.js";
import { looseJson, LooseDepthError } from "./loose-json.js";
import type { PrivateIndexEntry } from "./private-packages.js";
import { isMergeConflictError, readManifestText } from "./text-file.js";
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

/** `text` as JSON, else as Bun reads it; nothing when neither gives a table. */
function manifestIn(text: string): Array<Record<string, unknown>> {
  let read: unknown;
  try {
    read = JSON.parse(text);
  } catch {
    read = looseJson(text);
  }
  return isObject(read) ? [read] : [];
}

/** The package.json at `file` as the package managers read it. */
export function readPackageManifests(file: string): PackageReading {
  let texts: readonly string[];
  try {
    const text = readManifestText(file);
    try {
      const read: unknown = JSON.parse(text);
      return { manifests: isObject(read) ? [read] : [] };
    } catch {
      texts = [text];
    }
  } catch (error) {
    const part = unreadPart(error);
    if (part.kind === "unknown") {
      const message = error instanceof Error ? error.message : "";
      const code = (error as { code?: unknown } | null)?.code;
      return { manifests: [], notJson: true, unknown: message.startsWith(`${file} `) ? message.slice(file.length + 1) : `could not be read${typeof code === "string" ? ` (${code})` : ""}` };
    }
    // Bytes that are no text here: Bun passes over what follows the manifest, NUL characters too.
    texts = part.kind === "sides" ? part.sides : part.kind === "bytes" && !isMergeConflictError(error) ? [part.bytes.toString("utf8")] : [];
  }
  try {
    return { manifests: texts.flatMap(manifestIn), notJson: true };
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

/** The declarations of the package.json at `file`. `jsonOnly`: only when it is one JSON text (a lockfile beside it says where each package comes from). */
export function readPackageDeclarations(file: string, jsonOnly = false): PackageDeclarations | null {
  const { manifests, notJson } = readPackageManifests(file);
  if (manifests.length === 0 || (jsonOnly && notJson)) return null;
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

/** The entry of the package.json in `dir` when any npm name may be private by it and no lockfile beside it says otherwise; else none. */
export function unknownPackageJson(dir: string): PrivateIndexEntry[] {
  const file = path.join(dir, "package.json");
  if (NPM_LOCKFILES.some((name) => projectExists(path.join(dir, name)))) return [];
  const { unknown } = readPackageManifests(file);
  return unknown === undefined ? [] : [unreadFileEntry(file, unknown)];
}
