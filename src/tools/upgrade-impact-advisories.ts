// SPDX-License-Identifier: Apache-2.0
/**
 * How many advisories an upgrade fixes, counted one per vulnerability.
 *
 * OSV.dev lists one Go vulnerability under two records that name each other as aliases, a GO- record
 * from the Go vulnerability database and a GHSA- record from GitHub's: pgx v4.18.3 -> v5.10.0 and
 * golang-jwt v4 -> v5 each said "2 advisories fixed" for one (Track E, 2026-12-01). The ids stay listed
 * as OSV.dev gives them (`advisories_fixed`); the count in the summary is by alias group, as
 * vulnerability_scan counts (vulnerability-scan-format.ts collapseAliases).
 *
 * The aliases come from the same OSV.dev query the ids came from (same host, same package name and
 * version), asked only when two or more ids were fixed, and cached like the ids.
 */

import { osvAdvisoryId } from "../untrusted-text.js";
import type { UpgradeEcosystem, UpgradeNet } from "../live/upgrade-sources.js";

const OSV_TIMEOUT_MS = 10_000;
const OSV_TTL = 3600;
const MAX_ALIASES_PER_RECORD = 20;

/** The number of alias groups among `ids`: two ids are one advisory when either names the other, or both name a third. */
export function countAliasGroups(ids: readonly string[], aliases: Readonly<Record<string, readonly string[]>>): number {
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let root = x;
    for (let next = parent.get(root); next !== undefined && next !== root; next = parent.get(root)) root = next;
    parent.set(x, root);
    return root;
  };
  const join = (a: string, b: string) => {
    if (!parent.has(a)) parent.set(a, a);
    if (!parent.has(b)) parent.set(b, b);
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(rb, ra);
  };
  for (const id of ids) {
    join(id, id);
    for (const alias of aliases[id] ?? []) join(id, alias);
  }
  return new Set(ids.map(find)).size;
}

/** The aliases each OSV.dev record affecting one version names; null when OSV.dev could not be read. */
async function osvAliases(net: UpgradeNet, ecosystem: UpgradeEcosystem, name: string, version: string): Promise<Record<string, string[]> | null> {
  const key = `upgrade-impact:osv-aliases:${ecosystem}:${name}:${version}`;
  const hit = net.cache?.get<Record<string, string[]>>(key);
  if (hit && typeof hit === "object") return hit;
  try {
    const res = await net.fetch(
      "https://api.osv.dev/v1/query",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ package: { name, ecosystem }, version }) },
      OSV_TIMEOUT_MS,
    );
    if (!res.ok) return null;
    const body = (await res.json()) as { vulns?: Array<{ id?: unknown; aliases?: unknown } | null> };
    const out: Record<string, string[]> = Object.create(null);
    // A value that is not an OSV id is never an alias: two records with one would read as one advisory.
    const invalid = osvAdvisoryId(null);
    for (const v of body.vulns ?? []) {
      if (!v || typeof v !== "object") continue;
      const id = osvAdvisoryId(v.id);
      if (id === invalid) continue;
      const named = Array.isArray(v.aliases)
        ? v.aliases.filter((a): a is string => typeof a === "string").slice(0, MAX_ALIASES_PER_RECORD).map((a) => osvAdvisoryId(a)).filter((a) => a !== invalid)
        : [];
      if (named.length > 0 && !(id in out)) out[id] = named;
    }
    net.cache?.set(key, out, "upgrade-impact", OSV_TTL);
    return out;
  } catch {
    return null;
  }
}

/**
 * The advisories `ids` (fixed by upgrading from `version`) are, one per vulnerability. When the aliases
 * cannot be read the ids are counted, as before: an over-count, never an under-count.
 */
export async function countFixedAdvisories(net: UpgradeNet, ecosystem: UpgradeEcosystem, name: string, version: string, ids: readonly string[]): Promise<number> {
  if (ids.length < 2) return ids.length;
  const aliases = await osvAliases(net, ecosystem, name, version);
  return aliases ? countAliasGroups(ids, aliases) : ids.length;
}

/**
 * The advisories `ids` that still affect the target `version` (advisories_remaining), one per
 * vulnerability, counted as the fixed ones are, from the target's own OSV.dev record (F-UI-2).
 */
export const countRemainingAdvisories = countFixedAdvisories;
