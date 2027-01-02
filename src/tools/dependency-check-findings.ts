// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, what a pass finds beside the advisories (dependency-check.ts checkPass): a name that
 * is malware itself, a new dependency one slip from a popular package, and a Go path whose lower-case
 * spelling has advisories. (A clean release inside the release-age hold is no longer waived here: the
 * hold's one ruling decides it, dependency-check-hold.ts.)
 */

import type { HostClockSkew } from "../live/host-clock.js";
import { npmWeeklyDownloads } from "../live/npm-downloads.js";
import type { AdvisoryRanges } from "../live/osv-ranges.js";
import type { CheckEcosystem, PackageReleaseIndex, RegistryLookup } from "../live/release-metadata.js";
import { isSecurityHoldingRelease } from "../live/osv-scanner.js";
import type { AdvisoryFacts, CheckItem, Signal } from "./dependency-check-signals.js";
import { maliciousName, type MaliciousName } from "./dependency-check-malicious.js";
import { nameCheckSignal, nearMissOf } from "./dependency-check-nearmiss.js";
import { pypiNameCheckSignal, pypiNearMissOf } from "./dependency-check-nearmiss-pypi.js";
import { normalizePypiName } from "./briefing-names.js";
import { lookupKey, type Resolved } from "./dependency-check-items.js";
import type { AdvisoryListReader, Lookups, PassContext } from "./dependency-check-lookups.js";
import { findCaseVariants } from "./dependency-check-gocase.js";

/** What a pass finds about its items beside their advisories. */
export interface Findings {
  /** Names that are malware themselves. */
  malicious: Map<Resolved, MaliciousName>;
  /**
   * New npm and PyPI dependencies one slip from a popular package: each one's signal, given what
   * the registries' answers say of this host's clock when the answer is written (null: nothing
   * against it). With the clock known to be off, the name's age is not judged.
   */
  nameChecks: Map<Resolved, (clock: HostClockSkew | null) => Signal>;
  /** Go paths with upper-case letters answered clean, whose lower-case path has advisories (dependency-check-gocase.ts, C-5). */
  caseVariants: Map<Resolved, Signal>;
}

/** The malware names, then the near-miss names, then the Go case variants. */
export async function gatherFindings(ctx: PassContext, lookups: Lookups, items: Resolved[], advisoriesFor: (item: CheckItem) => AdvisoryFacts): Promise<Findings> {
  const { now, liveIntel, packageAdvisoryLists } = ctx;
  const { indexes, advisoryLists } = lookups;
  // A name that is malware itself (a typo-squat npm took down): avoid, whatever the release says.
  const malicious = await findMaliciousNames(items, indexes, advisoryLists, packageAdvisoryLists);
  // A new npm dependency one slip away from a popular package: review or avoid unless it is established.
  // A name the project's lockfiles already hold is not a new dependency; a `from` alone does not
  // say that (pre-publish audit 2026-11-12, S2: {reactt, latest, from 1.0.0} said proceed).
  // PyPI: the same for a project one slip from a popular one (PEP 503 names: dependency-check-nearmiss-pypi.ts).
  const installedKey = (ecosystem: string, name: string) => `${ecosystem}\0${ecosystem === "PyPI" ? normalizePypiName(name) : name.toLowerCase()}`;
  const installedNames = new Set(
    liveIntel.isInitialized?.()
      ? [...liveIntel.getResolvedDeps(), ...liveIntel.getAuditDeps()].filter((d) => d.ecosystem === "npm" || d.ecosystem === "PyPI").map((d) => installedKey(d.ecosystem, d.name))
      : [],
  );
  const nameChecks = await findNearMisses(items, indexes, malicious, now, (ecosystem, name) => installedNames.has(installedKey(ecosystem, name)));
  const caseVariants = await findCaseVariants(ctx, items, advisoriesFor);
  return { malicious, nameChecks, caseVariants };
}

/**
 * The items whose package name is malware itself (dependency-check-malicious.ts): asked of a new
 * dependency (no `from`), of a name the registry does not have, and of an npm name held by a
 * security placeholder, with the package's advisory list (read once, shared with the range checks).
 */
async function findMaliciousNames(
  items: Resolved[],
  indexes: Map<string, RegistryLookup<PackageReleaseIndex>>,
  advisoryLists: Map<string, AdvisoryRanges[] | null>,
  packageAdvisoryLists: AdvisoryListReader,
): Promise<Map<Resolved, MaliciousName>> {
  const out = new Map<Resolved, MaliciousName>();
  // npm holds the name: a placeholder, and nothing else it still serves.
  const holdingOnly = (lookup: RegistryLookup<PackageReleaseIndex> | undefined) => {
    if (lookup?.status !== "ok") return false;
    const all = Object.values(lookup.data.releases);
    return all.some((r) => isSecurityHoldingRelease("npm", r.version)) && all.every((r) => isSecurityHoldingRelease("npm", r.version) || r.withdrawn);
  };
  const asked = items.filter((i) => {
    const lookup = indexes.get(lookupKey(i));
    return !i.from || lookup?.status === "not_found" || (i.ecosystem === "npm" && (isSecurityHoldingRelease("npm", i.to) || holdingOnly(lookup)));
  });
  const missing = asked.filter((i) => !advisoryLists.has(lookupKey(i)));
  for (const [k, v] of await packageAdvisoryLists(missing)) advisoryLists.set(k, v);
  for (const item of asked) {
    const lookup = indexes.get(lookupKey(item));
    const found = maliciousName({
      ecosystem: item.ecosystem,
      package: item.package,
      to: item.to,
      index: lookup?.status === "ok" ? lookup.data : null,
      notFound: lookup?.status === "not_found",
      advisories: advisoryLists.get(lookupKey(item)),
    });
    if (found) out.set(item, found);
  }
  return out;
}

/**
 * The name check for each new PyPI dependency (dependency-check-nearmiss-pypi.ts: no request) and
 * each new npm dependency (dependency-check-nearmiss.ts) whose name is a
 * near-miss of a popular package and is on the registry (new: not in this project's lockfiles, whether or not `from` is given): one request to api.npmjs.org for the
 * weekly downloads of those names and of the packages they resemble. Nothing is asked for any
 * other item. A name already found to be malware is not checked again.
 */
async function findNearMisses(
  items: Resolved[],
  indexes: Map<string, RegistryLookup<PackageReleaseIndex>>,
  malicious: Map<Resolved, MaliciousName>,
  now: Date,
  installed: (ecosystem: CheckEcosystem, name: string) => boolean,
): Promise<Map<Resolved, (clock: HostClockSkew | null) => Signal>> {
  const out = new Map<Resolved, (clock: HostClockSkew | null) => Signal>();
  // PyPI: judged from the project document already read; no request.
  for (const item of items) {
    const lookup = indexes.get(lookupKey(item));
    if (item.ecosystem !== "PyPI" || installed("PyPI", item.package) || lookup?.status !== "ok" || malicious.has(item)) continue;
    const nearMiss = pypiNearMissOf(item.package);
    const index = lookup.data;
    if (nearMiss) out.set(item, (clock) => pypiNameCheckSignal({ package: item.package, nearMiss, index, now, clock }));
  }
  const near = items.flatMap((item) => {
    const lookup = indexes.get(lookupKey(item));
    if (item.ecosystem !== "npm" || installed("npm", item.package) || lookup?.status !== "ok" || malicious.has(item)) return [];
    const nearMiss = nearMissOf(item.package);
    return nearMiss ? [{ item, index: lookup.data, nearMiss }] : [];
  });
  if (near.length === 0) return out;
  const failed = (error: unknown) => ({ status: "unreachable" as const, detail: `api.npmjs.org: ${String(error).slice(0, 80)}` });
  const names = near.flatMap((n) => [n.item.package, n.nearMiss.of]);
  const downloads = await npmWeeklyDownloads(names).catch((error) => new Map(names.map((name) => [name, failed(error)])));
  for (const { item, index, nearMiss } of near) {
    out.set(item, (clock) =>
      nameCheckSignal({
        package: item.package,
        nearMiss,
        downloads: downloads.get(item.package) ?? failed("no answer"),
        popularDownloads: downloads.get(nearMiss.of),
        createdAt: index.createdAt,
        installScripts: index.releases[item.to]?.installScripts ?? null,
        now,
        clock,
      }),
    );
  }
  return out;
}
