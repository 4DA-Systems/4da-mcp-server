// SPDX-License-Identifier: Apache-2.0
/**
 * A release named safe from a package's advisory list (POST /v1/query) is confirmed by OSV.dev's
 * batch query (POST /v1/querybatch) before any tool names it.
 *
 * The list alone cannot tell "no advisory" from "the answer was cut short": a proxy answering
 * `{"vulns":[]}` for /v1/query looks exactly like a package with no advisories. Round 4 held the
 * list against the ids the batch query named for the installed copy; with the batch query itself
 * failing (HTTP 500, truncated JSON) there was nothing to hold it against, and `{npm, lodash, "4.x"}`
 * named 4.0.0, which advisories affect, its smallest safe release (blind audit round 5). The rule
 * now: a release is named safe only when the batch answer for that release was read AND the list
 * accounts for every id that answer named: it holds the id, and its own reading of that advisory
 * has the release affected too (a release the answer names an advisory against is never called
 * clean because this server read the advisory's ranges otherwise).
 */

import { missingFromList, unreadableText, type FixPathSources, type FixTargetResult } from "./fix-paths.js";
import type { AdvisoryQuery } from "./held-dependencies.js";
import type { OfferedRelease } from "./offered-release.js";
import { advisoryReading, type AdvisoryRanges } from "./osv-ranges.js";
import type { OsvEcosystem, ResolvedDependency } from "./types.js";

/** What the batch query said about a set of releases: read, with the ids per release, or not read and why. */
export type BatchAnswer = { read: true; idsAt: (ecosystem: string, name: string, version: string) => string[] } | { read: false; reason: string };

const norm = (ecosystem: string, name: string) => (ecosystem === "PyPI" ? name.toLowerCase().replace(/[-_.]+/g, "-") : name);
const keyOf = (ecosystem: string, name: string, version: string) => `${ecosystem}\0${norm(ecosystem, name)}\0${version}`;

function dep(ecosystem: OsvEcosystem, name: string, version: string): ResolvedDependency {
  return { name, version, ecosystem, isDev: false, isDirect: false, devScopeKnown: false, target: null, platformActive: true, sourceDirs: [] };
}

/** A release number OSV can be asked about (release-version.ts); anything else is never asked about and never confirmed. */
export { isConcreteVersion } from "./release-version.js";
import { isConcreteVersion } from "./release-version.js";
import { pushTo } from "./push-to.js";

/** Ask the batch query about these releases, at most until `deadline`. A release that is not a concrete version is left out (unconfirmedWhy says why). */
export async function batchAnswer(query: AdvisoryQuery, releases: Array<{ ecosystem: OsvEcosystem; name: string; version: string }>, deadline: number): Promise<BatchAnswer> {
  const wanted = new Map<string, ResolvedDependency>();
  for (const r of releases) if (isConcreteVersion(r.version)) wanted.set(keyOf(r.ecosystem, r.name, r.version), dep(r.ecosystem, r.name, r.version));
  if (wanted.size === 0) return { read: true, idsAt: () => [] };
  let timer: ReturnType<typeof setTimeout> | undefined;
  const late = new Promise<null>((resolve) => {
    timer = setTimeout(() => resolve(null), Math.max(0, deadline - Date.now()));
    timer.unref?.();
  });
  let answer: Awaited<ReturnType<AdvisoryQuery>> | null;
  try {
    answer = await Promise.race([query([...wanted.values()]).catch(() => null), late]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
  if (!answer) return { read: false, reason: "the batch query failed or did not finish in time" };
  if (answer.offline) return { read: false, reason: answer.uncheckedReason ?? "the batch query failed" };
  if ((answer.staleAnswers ?? 0) > 0) return { read: false, reason: `only an expired cached answer (${answer.staleReason ?? "the fresh query failed"})` };
  const ids = new Map<string, string[]>();
  for (const v of answer.vulnerabilities) {
    const k = keyOf(v.ecosystem, v.package, v.currentVersion);
    pushTo(ids, k, v.vulnId);
  }
  return { read: true, idsAt: (ecosystem, name, version) => ids.get(keyOf(ecosystem, name, version)) ?? [] };
}

/**
 * The ids OSV.dev's batch answer names for one release that the package's advisory list does not
 * account for. `missing`: the list does not hold them (missingFromList). `misread`: the list holds
 * them, and no record of that issue in it has the release affected (a maintenance notice accounts
 * for itself: it never makes a release unclean). OSV.dev's answer for the exact version stands in
 * both cases, so nothing worked out from the list may call that release clean; a `misread` id also
 * shows the list's ranges are not read as OSV.dev reads them.
 *
 * npm `derby` 4.2.3: OSV.dev names GHSA-82jv-9wjw-pqh6 against it, the list holds that id, and its
 * ranges were read as not reaching 4.2.3, so the release was called both affected and the newest
 * safe one in a single answer.
 */
export function unaccountedIds(list: readonly AdvisoryRanges[], named: readonly string[], version: string, ecosystem: string): { missing: string[]; misread: string[] } {
  const missing = missingFromList(list, named);
  const same = (a: AdvisoryRanges, id: string) => [a.id, ...(a.aliases ?? [])].some((x) => x.toUpperCase() === id.toUpperCase());
  const accounted = (a: AdvisoryRanges) => {
    if (a.maintenance) return true;
    const reading = advisoryReading(a, version, ecosystem);
    return reading === "affected" || reading === "presumed";
  };
  const misread = [...new Set(named)].filter((id) => !missing.includes(id) && !list.some((a) => same(a, id) && accounted(a)));
  return { missing, misread };
}

const some = (ids: string[]) => `${ids.slice(0, 3).join(", ")}${ids.length > 3 ? ` and ${ids.length - 3} more` : ""}`;

/** Why a list-based release is not confirmed, or null when the batch answer was read and the list accounts for every id it named (unaccountedIds). */
async function unconfirmedWhy(sources: FixPathSources, answer: BatchAnswer, ecosystem: OsvEcosystem, name: string, version: string): Promise<string | null> {
  if (!isConcreteVersion(version)) return `"${version}" is not a release number OSV.dev can be asked about`;
  if (!answer.read) return `OSV.dev's batch query gave no current answer for it (${answer.reason})`;
  const named = answer.idsAt(ecosystem, name, version);
  if (named.length === 0) return null;
  const list = await sources.packageAdvisories(ecosystem, name).catch(() => null);
  const { missing, misread } = list ? unaccountedIds(list, named, version, ecosystem) : { missing: named, misread: [] };
  if (missing.length > 0) return `OSV.dev's batch query names ${some(missing)} against it, which ${name}'s advisory list (/v1/query) left out`;
  if (misread.length > 0) return `OSV.dev's batch query names ${some(misread)} against it, which the ranges in ${name}'s advisory list (/v1/query) do not show as affecting it`;
  return null;
}

/**
 * The answer that waits on OSV.dev's word for its target (osv-ranges.ts CleanTarget.ifConfirmed):
 * advisories whose ranges cannot be read stand in its way, and only the batch answer for that
 * exact release can settle them. Null when nothing waits.
 */
function waiting(clean: FixTargetResult): FixTargetResult | null {
  return clean.target === null && clean.ifConfirmed?.target ? (clean.ifConfirmed as FixTargetResult) : null;
}

/**
 * Fix targets worked out from a package's advisory list, each confirmed by the batch query. One
 * not confirmed is kept as the highest-fix answer the tools already give when the list could not be
 * read (`advisoriesUnread`, "not checked against the package's other advisories"), with the reason
 * in `unconfirmed`; a newest safe release not confirmed is dropped.
 *
 * A target that waits on this answer (`ifConfirmed`: advisories of the package have ranges that
 * cannot be read) is named only here, when the batch answer for it was read and names none of
 * them, nor anything else its list does not account for. Otherwise it stays a release that was
 * NOT confirmed, with why: never called affected on an unreadable range, and never called clean.
 */
export async function confirmTargets(
  sources: FixPathSources,
  query: AdvisoryQuery,
  items: Array<{ key: string; ecosystem: OsvEcosystem; name: string; clean: FixTargetResult }>,
  deadline: number,
): Promise<Map<string, FixTargetResult>> {
  const out = new Map<string, FixTargetResult>();
  const todo = items
    .map((i) => ({ ...i, unread: waiting(i.clean) ? (i.clean.unreadable ?? []) : null, clean: waiting(i.clean) ?? i.clean }))
    .filter((i) => i.clean.target && !i.clean.advisoriesUnread);
  if (todo.length === 0) return out;
  const answer = await batchAnswer(
    query,
    todo.flatMap((i) =>
      [i.clean.target!, ...(i.clean.newestSafe ? [i.clean.newestSafe] : []), ...(i.clean.lineDowngrade ? [i.clean.lineDowngrade.version] : [])].map((version) => ({ ecosystem: i.ecosystem, name: i.name, version })),
    ),
    deadline,
  );
  // Each target's advisory list is read at once, not one package after another (blind audit round 6).
  await Promise.all(
    todo.map(async (i) => {
      const why = await unconfirmedWhy(sources, answer, i.ecosystem, i.name, i.clean.target!);
      if (why) {
        const { newestSafe: _n, lineDead: _l, lineHasLater: _h, lineDowngrade: _d, ...rest } = i.clean;
        out.set(i.key, { ...rest, advisoriesUnread: true, unconfirmed: i.unread ? `${unreadableText(i.unread).replace(/: no release is named$/, "")}, and ${why}` : why });
        return;
      }
      if (i.unread) out.set(i.key, i.clean);
      let next = i.clean;
      if (next.newestSafe && (await unconfirmedWhy(sources, answer, i.ecosystem, i.name, next.newestSafe))) {
        const { newestSafe: _n, ...rest } = next;
        next = rest;
      }
      // A downgrade on the installed line is named clean only when the batch answer agrees (W6); not
      // confirmed, it stays unnamed, and still stops "no X.x release clears every advisory".
      if (next.lineDowngrade && !(await unconfirmedWhy(sources, answer, i.ecosystem, i.name, next.lineDowngrade.version))) {
        next = { ...next, lineDowngrade: { ...next.lineDowngrade, confirmed: true } };
      }
      if (next !== i.clean) out.set(i.key, next);
    }),
  );
  return out;
}

/**
 * Offered releases (the newest release, or the safe one offered in its place) that were judged
 * clean from a package's advisory list, each confirmed by the batch query. One not confirmed is
 * offered as unchecked (`checked: false`), with why.
 */
export async function confirmOffers(
  sources: FixPathSources,
  query: AdvisoryQuery,
  items: Array<{ key: string; ecosystem: OsvEcosystem; name: string; vet: OfferedRelease }>,
  deadline: number,
): Promise<Map<string, OfferedRelease>> {
  const out = new Map<string, OfferedRelease>();
  const todo = items.filter((i) => i.vet.checked && i.vet.safe);
  if (todo.length === 0) return out;
  const answer = await batchAnswer(query, todo.map((i) => ({ ecosystem: i.ecosystem, name: i.name, version: i.vet.safe! })), deadline);
  for (const i of todo) {
    const why = await unconfirmedWhy(sources, answer, i.ecosystem, i.name, i.vet.safe!);
    if (!why) continue;
    const unconfirmed = `${i.name} ${i.vet.safe} was not confirmed free of known advisories (${why}): run dependency_check on it before writing it`;
    out.set(i.key, { ...i.vet, checked: false, note: i.vet.note && i.vet.safe !== i.vet.offered ? `${i.vet.note}; but ${unconfirmed}` : unconfirmed });
  }
  return out;
}

/**
 * Whether a package's advisory list may be used to call releases of it clean: the batch query
 * answered for `versions` (the releases about to be judged) and the list holds every id it named.
 * Used where many releases are judged from one list (upgrade_planner's parent and lever checks).
 */
export async function listConfirmed(
  query: AdvisoryQuery | null | undefined,
  list: readonly AdvisoryRanges[],
  ecosystem: OsvEcosystem,
  name: string,
  versions: string[],
  deadline: number,
): Promise<boolean> {
  if (!query || !versions.every(isConcreteVersion)) return false;
  const releases = [...new Set(versions)].map((version) => ({ ecosystem, name, version }));
  const answer = await batchAnswer(query, releases, deadline);
  if (!answer.read) return false;
  return releases.every((r) => {
    const { missing, misread } = unaccountedIds(list, answer.idsAt(ecosystem, name, r.version), r.version, ecosystem);
    return missing.length === 0 && misread.length === 0;
  });
}
