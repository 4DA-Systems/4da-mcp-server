// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B2): the form both sides of the pnpm-workspace.yaml comparison are put in. Under a
 * section whose values the hook reads as versions (catalog, catalogs, overrides, packageExtensions,
 * configDependencies) every scalar is kept: a string as its text, any other value tagged with its
 * type, so a value YAML reads as a number, boolean, null or date never equals the hook's text.
 * Elsewhere a scalar counts only as a scalar (the hook compares those blocks as raw text, P3), while
 * every key and the nesting are kept everywhere.
 */

import { createHash } from "node:crypto";

export const VERSION_SECTIONS = new Set(["catalog", "catalogs", "overrides", "packageExtensions", "configDependencies"]);

export function yamlForm(node, inVersions = false) {
  if (node === null || node === undefined) return inVersions ? "\u0000null" : "\u0000scalar";
  if (Array.isArray(node)) return `[${node.map((x) => yamlForm(x, inVersions)).join(",")}]`;
  if (node instanceof Date) return inVersions ? `\u0000date:${node.toISOString()}` : "\u0000scalar";
  if (typeof node === "object") {
    const keys = Object.keys(node).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}=${yamlForm(node[k], inVersions)}`).join(",")}}`;
  }
  if (!inVersions) return "\u0000scalar";
  // A number is its shortest text (`18`, `7.6`: the value as written when the hook reads it).
  return typeof node === "string" ? JSON.stringify(node) : typeof node === "number" && Number.isFinite(node) ? JSON.stringify(String(node)) : `\u0000${typeof node}:${String(node)}`;
}

/** The whole document's form: each top-level section with its own rule. */
export function yamlDocForm(doc) {
  if (doc === null || doc === undefined) return "{}";
  if (typeof doc !== "object" || Array.isArray(doc) || doc instanceof Date) return `\u0000top:${yamlForm(doc, true)}`;
  const keys = Object.keys(doc).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}=${yamlForm(doc[k], VERSION_SECTIONS.has(k))}`).join(",")}}`;
}

export function yamlDigest(text) {
  return createHash("sha256").update(text).digest("base64url").slice(0, 12);
}
