// SPDX-License-Identifier: Apache-2.0
/**
 * An incomplete install of this server, said in one line instead of a Node.js stack trace.
 *
 * A first `npx` start that a client ends while npm is still unpacking leaves a half-made copy under
 * `<npm cache>/_npx/<key>/`, and every later start of the same line then fails at once with
 * ERR_MODULE_NOT_FOUND or ERR_UNSUPPORTED_DIR_IMPORT naming a file of that copy (assessment 2026-12-01,
 * track D, F1; reproduced in fix round a1201 by ending a first start mid-unpack). npm never repairs it:
 * a later start trusts the package folders that are there, half-written ones included.
 *
 * index.ts loads the server (main.ts) with a dynamic import and gives a load error here. It is called an
 * incomplete install only when the module that failed to load was imported from inside this server's own
 * install (the node_modules folder it sits in, or the package folder of a checkout or a .mcpb bundle) and
 * the missing file, if it is named by path, is inside it too. Every other error goes on as it came: a
 * module error from anywhere else, or any error the server throws for another reason. Nothing is deleted
 * or repaired here; the line says what to remove or reinstall.
 *
 * Only node: modules here: this runs before any dependency is known to be loadable.
 */

import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { readPackageVersion } from "./usage.js";

/** The load errors a half-written install produces. */
const LOAD_CODES = new Set(["ERR_MODULE_NOT_FOUND", "ERR_UNSUPPORTED_DIR_IMPORT", "ERR_INVALID_PACKAGE_CONFIG", "MODULE_NOT_FOUND"]);

interface InstallError {
  code?: unknown;
  message?: unknown;
  url?: unknown;
  requireStack?: unknown;
}

/** The folder this server is installed in: the outermost node_modules above its package, else the package folder. */
export function installRoot(packageDir: string): string {
  const parts = path.resolve(packageDir).split(path.sep);
  const at = parts.indexOf("node_modules");
  return at > 0 ? parts.slice(0, at + 1).join(path.sep) : path.resolve(packageDir);
}

function inside(root: string, file: string): boolean {
  const rel = path.relative(root, file);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function asPath(text: string, base: string | null = null): string | null {
  // Windows long-path form (`\\?\C:\...`), as Node writes it in some messages.
  text = text.replace(/^\\\\\?\\/, "");
  if (base && /^\.\.?[\\/]/.test(text)) return path.resolve(path.dirname(base), text);
  if (text.startsWith("file:")) {
    try {
      return fileURLToPath(text);
    } catch {
      return null;
    }
  }
  return path.isAbsolute(text) ? path.resolve(text) : null;
}

/** What failed to load and from where, read from a load error; null when it is not one. */
export function loadFailure(error: unknown): { what: string; target: string | null; importer: string | null } | null {
  const e = error as InstallError | null;
  if (!e || typeof e !== "object" || typeof e.code !== "string" || !LOAD_CODES.has(e.code)) return null;
  const first = String(e.message ?? "").split("\n")[0];
  let m = /^Cannot find (module|package) '([^']+)' imported from (.+)$/.exec(first);
  if (m) return { what: `${m[1]} ${m[2]} is missing`, target: m[2], importer: m[3].trim() };
  m = /^Directory import '([^']+)' is not supported resolving ES modules imported from (.+)$/.exec(first);
  if (m) return { what: `${m[1]} has no package.json`, target: m[1], importer: m[2].trim() };
  m = /^Invalid package config (.+?\.json)\b/.exec(first);
  if (m) return { what: `${m[1]} cannot be read`, target: m[1], importer: m[1] };
  m = /^Cannot find module '([^']+)'/.exec(first);
  const stack = Array.isArray(e.requireStack) ? e.requireStack.filter((s): s is string => typeof s === "string") : [];
  if (m && stack.length > 0) return { what: `${m[1]} is missing`, target: m[1], importer: stack[0] };
  return null;
}

/**
 * The line to stop with when `error` is a load error inside this server's install (`packageDir`, default
 * the package this module ships in); null for any other error, which the caller rethrows.
 */
export function incompleteInstallLine(error: unknown, packageDir: string = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..")): string | null {
  const failure = loadFailure(error);
  if (!failure) return null;
  const root = installRoot(packageDir);
  const importer = failure.importer ? asPath(failure.importer) : null;
  if (!importer || !inside(root, importer)) return null;
  const target = failure.target ? asPath(failure.target, importer) : null;
  // A missing file named by path must be in the install too; a bare name is a dependency of it.
  if (failure.target && target === null && /^[./\\]/.test(failure.target)) return null;
  if (target && !inside(root, target) && target !== root) return null;
  const shown = (p: string) => path.relative(root, p) || p;
  const what = target ? failure.what.replace(failure.target ?? "", shown(target)) : failure.what;
  const npx = /[\\/]_npx[\\/]([0-9a-fA-F]+)[\\/]node_modules$/.exec(root);
  if (npx) {
    const copy = path.dirname(root);
    return (
      `@4da/mcp-server cannot start: its npx copy at ${copy} is incomplete (${what}, needed by ${shown(importer)}). ` +
      `A first start was probably ended while npm was still installing it. Remove that copy, then start the server again: ` +
      `\`npm cache npx rm ${npx[1]}\` (npm 11 or newer), or delete the folder ${copy}.`
    );
  }
  const version = readPackageVersion();
  const spec = version ? `@4da/mcp-server@${version}` : "@4da/mcp-server";
  return (
    `@4da/mcp-server cannot start: its install at ${root} is incomplete (${what}, needed by ${shown(importer)}). ` +
    `Reinstall ${spec} where it was installed (for example \`npm install ${spec}\`), then start it again.`
  );
}
