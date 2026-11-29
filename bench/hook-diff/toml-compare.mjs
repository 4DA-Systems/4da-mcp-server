// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B1): the one canonical form both sides of the TOML comparison are put in: the hook's view
 * (tomlView: tables, arrays, strings and leaves { type, v }) and tomllib's tagged tree
 * (toml_oracle.py). Table keys sorted, a float as the shortest text of its double, so two readings
 * compare equal exactly when they are the same tree leaf by leaf.
 */

import { createHash } from "node:crypto";

/** The hook's view as the oracle's tags. */
export function hookTagged(v) {
  if (typeof v === "string") return ["S", v];
  if (Array.isArray(v)) return ["A", v.map(hookTagged)];
  if (v && typeof v === "object" && typeof v.type === "string" && typeof v.v === "string" && Object.getPrototypeOf(v) !== null) return ["L", v.type, v.v];
  const t = {};
  for (const k of Object.keys(v)) Object.defineProperty(t, k, { value: hookTagged(v[k]), enumerable: true });
  return ["T", t];
}

const floatText = (x) => (x === "nan" || x === "inf" || x === "-inf" ? x : String(Number(x)));

/** A tagged tree as one canonical text. */
export function canonical(node) {
  const [tag, a, b] = node;
  if (tag === "S") return JSON.stringify(a);
  if (tag === "L") return `${a}:${a === "float" ? floatText(b) : b}`;
  if (tag === "A") return `[${a.map(canonical).join(",")}]`;
  const keys = Object.keys(a).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}=${canonical(a[k])}`).join(",")}}`;
}

/** A short digest of a canonical text (the replay fixture stores these). */
export function digest(text) {
  return createHash("sha256").update(text).digest("base64url").slice(0, 12);
}
