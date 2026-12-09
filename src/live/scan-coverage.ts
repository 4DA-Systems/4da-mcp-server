// SPDX-License-Identifier: Apache-2.0
/**
 * Whether a vulnerability scan answered for every dependency it was given.
 *
 * Until 6.2.5 an OSV.dev outage, a 503, a timeout or the server's own rate
 * limit turned a scan into `total_vulnerable_packages: 0`, flagged only by
 * `_meta.offline` at the end of the answer, and dependency_health and
 * upgrade_planner then scored and ranked that as a clean project (10,568
 * dependencies of the 4DA app repository's Rust tree, 0 vulnerable, 2026-10-12). Every scan
 * consumer now asks this module first, and an incomplete scan leads its
 * answer with what was not checked.
 */

import { withheldLine } from "./private-packages.js";
import type { VulnerabilityCoverage, VulnerabilityScanResult } from "./types.js";

/** The reason given when live lookups are switched off. */
export const LOOKUPS_DISABLED = "live lookups are disabled (FOURDA_OFFLINE=true)";

/**
 * Null when every dependency the scan was given has an advisory answer.
 * Otherwise how many have none, and why. `result` null means no scan backs
 * the answer at all: `expectedTotal` dependencies are then all unchecked.
 */
export function vulnerabilityCoverage(
  result: VulnerabilityScanResult | null,
  opts: { enabled: boolean; expectedTotal?: number; notLoaded?: string },
): VulnerabilityCoverage | null {
  const gap = osvCoverage(result, opts);
  const notice = result?.registryNotice;
  const coverage = gap && notice ? { ...gap, registry_notice: notice, note: `${gap.note} ${notice}` } : gap;
  const priv = result?.privateExcluded;
  if (!priv || priv.count <= 0) return coverage;
  // Private names were never sent (private-packages.ts): not checked, never clean. Counted apart
  // from the OSV answer, so an incomplete answer here does not read as an OSV.dev outage.
  const line = withheldLine(priv);
  const base: VulnerabilityCoverage = coverage ?? {
    complete: false,
    total_dependencies: result!.totalScanned,
    checked_dependencies: result!.totalScanned,
    unchecked_dependencies: 0,
    reason:
      (priv.unreadable?.count ?? 0) >= priv.count
        ? "dependencies under a lockfile or manifest that could not be read were not sent"
        : "private dependencies were not sent",
    note: line,
  };
  return {
    ...base,
    private_dependencies: priv.count,
    private_dependency_list: priv.dependencies,
    note: coverage ? `${coverage.note} ${line}` : notice ? `${line} ${notice}` : line,
    ...(notice ? { registry_notice: notice } : {}),
  };
}

function osvCoverage(
  result: VulnerabilityScanResult | null,
  opts: { enabled: boolean; expectedTotal?: number; notLoaded?: string },
): VulnerabilityCoverage | null {
  if (!result) {
    const total = opts.expectedTotal ?? 0;
    const reason = opts.enabled ? (opts.notLoaded ?? "the OSV.dev scan did not finish in time or OSV.dev was unreachable") : LOOKUPS_DISABLED;
    return build(total, total, reason);
  }
  // A stub or an older result that says offline without a count answered for nothing.
  const unchecked = result.unchecked ?? (result.offline ? result.totalScanned : 0);
  const stale = result.staleAnswers ?? 0;
  // Advisories matched whose record never arrived: their severity and fix version are gaps (T7).
  const details = result.detailsUnchecked ?? [];
  if (unchecked <= 0 && stale <= 0 && details.length === 0) return null;
  const detailsGap = details.length > 0 ? { details_unchecked: details.length } : {};
  const notAsked = result.detailsUncheckedReason
    ? { count: result.detailsNotAsked ?? details.length, why: result.detailsUncheckedReason, readingOn: result.detailsInBackground ?? 0 }
    : null;
  const withDetails = (note: string) => (details.length > 0 ? `${note} ${detailsLine(details, notAsked)}` : note);
  if (unchecked > 0) {
    const gap = build(result.totalScanned, unchecked, result.uncheckedReason ?? "OSV.dev could not be queried");
    const note = withDetails(stale > 0 ? `${gap.note} ${staleLine(result, stale)}` : gap.note);
    return { ...gap, ...(stale > 0 ? { stale_dependencies: stale } : {}), ...detailsGap, note };
  }
  if (stale > 0) {
    // Every dependency has an answer, but some only from an expired cache because the fresh query
    // failed. That answer can predate an advisory, so it is not a current all-clear (audit 6.2.5
    // B-2: dependency_check said `proceed` and the scan "0 vulnerable" on a 1 h old answer).
    const reason = result.staleReason ?? "OSV.dev could not be queried";
    return {
      complete: false,
      total_dependencies: result.totalScanned,
      checked_dependencies: result.totalScanned,
      unchecked_dependencies: 0,
      stale_dependencies: stale,
      ...detailsGap,
      reason,
      note: withDetails(`STALE: ${reason}. ${staleLine(result, stale)}`),
    };
  }
  // Every dependency was matched against OSV, but some matched advisories are known by id only.
  return {
    complete: false,
    total_dependencies: result.totalScanned,
    checked_dependencies: result.totalScanned,
    unchecked_dependencies: 0,
    ...detailsGap,
    reason: notAsked
      ? `the record of ${details.length.toLocaleString("en-US")} matched advisor${details.length === 1 ? "y was" : "ies were"} not read (${notAsked.why})`
      : `OSV.dev did not return the record of ${details.length} matched advisor${details.length === 1 ? "y" : "ies"}`,
    note: `NOT CHECKED (advisory details): ${detailsLine(details, notAsked)}`,
  };
}

/** "OSV.dev matched N advisories (ids) but did not return their records ..." */
function detailsLine(ids: string[], notAsked: { count: number; why: string; readingOn?: number } | null = null): string {
  const one = ids.length === 1;
  const listed = `${ids.slice(0, 5).join(", ")}${ids.length > 5 ? ", ..." : ""}`;
  const n = (x: number) => x.toLocaleString("en-US");
  if (notAsked && (notAsked.readingOn ?? 0) > 0) {
    // The call's time ran out first: the records are being read after it, so the next call has them.
    const reading = notAsked.readingOn!;
    const failed = ids.length - notAsked.count;
    const unread = `${n(notAsked.count)} of their records were not read in this call (${notAsked.why})${failed > 0 ? ` and OSV.dev did not return the other ${n(failed)}` : ""}`;
    const next =
      reading >= ids.length
        ? `${one ? "It is" : "They are"} being read in the background now and kept in the cache, so calling again in a few seconds gives the complete answer.`
        : `${n(reading)} of them ${reading === 1 ? "is" : "are"} being read in the background now and kept in the cache: call again, and each call reads on.`;
    return `OSV.dev matched ${n(ids.length)} advisor${one ? "y" : "ies"} (${listed}), but ${unread}, so ${one ? "its" : "their"} severity and fix version are unknown: unknown is not low, and no fix version listed is not "no fix published". ${next}`;
  }
  if (notAsked) {
    // Records the scan did not ask for (its limit, its time): a later call reads on, nothing to force.
    const failed = ids.length - notAsked.count;
    const split = failed > 0 ? `${n(notAsked.count)} of their records were not asked for in this call (${notAsked.why}) and OSV.dev did not return the other ${n(failed)}` : `${one ? "its record was" : "their records were"} not asked for in this call (${notAsked.why})`;
    return `OSV.dev matched ${n(ids.length)} advisor${one ? "y" : "ies"} (${listed}), but ${split}, so ${one ? "its" : "their"} severity and fix version are unknown: unknown is not low, and no fix version listed is not "no fix published". Call again: the records already read are kept, so each call reads on.`;
  }
  return `OSV.dev matched ${ids.length.toLocaleString("en-US")} advisor${one ? "y" : "ies"} (${listed}) but did not return ${one ? "its record" : "their records"}, so ${one ? "its" : "their"} severity and fix version are unknown: unknown is not low, and no fix version listed is not "no fix published". Call again (force_refresh), or read https://osv.dev/vulnerability/<id>.`;
}

/** "N dependencies were answered only from an expired cached answer (the oldest fetched ...)". */
function staleLine(result: VulnerabilityScanResult, stale: number): string {
  const n = stale.toLocaleString("en-US");
  if (result.cacheOnly) {
    // Offline: every answer is a cached one, and its age is the whole of what it is worth (pre-publish round 10, W5).
    const at = result.staleOldestFetchedAt;
    const age = at ? ageText(at) : null;
    const oldest = at ? ` (the oldest checked ${at} UTC${age ? `, ${age} ago` : ""})` : "";
    const expired = result.staleExpired ?? 0;
    const past = expired > 0 ? ` ${expired.toLocaleString("en-US")} of them ${expired === 1 ? "is" : "are"} past the 1 h cache life.` : "";
    return `${n} dependenc${stale === 1 ? "y was" : "ies were"} answered only from the local cache, not asked now${oldest}; an advisory published since would not show, so this is not a current all-clear.${past} Call again with live lookups on (unset FOURDA_OFFLINE).`;
  }
  const oldest = result.staleOldestFetchedAt ? ` (the oldest fetched ${result.staleOldestFetchedAt} UTC)` : "";
  if (result.refreshFailed) {
    // A refresh was asked for and did not arrive: the cached answer was kept, and is not the refresh.
    return `${n} dependenc${stale === 1 ? "y was" : "ies were"} answered only from the cached answer, which could not be refreshed${oldest}; an advisory published since would not show, so this is not a current all-clear. Call again once OSV.dev answers (force_refresh).`;
  }
  return `${n} dependenc${stale === 1 ? "y was" : "ies were"} answered only from an expired cached answer${oldest}; an advisory published since would not show, so this is not a current all-clear. Call again once OSV.dev answers (force_refresh).`;
}

/** "3 h", "2 days": how long ago a SQLite UTC timestamp ("YYYY-MM-DD HH:MM:SS") was; null when unreadable. */
export function ageText(sqliteUtc: string, now = Date.now()): string | null {
  const at = Date.parse(`${sqliteUtc.replace(" ", "T")}Z`);
  if (!Number.isFinite(at)) return null;
  const minutes = Math.max(0, Math.round((now - at) / 60_000));
  if (minutes < 120) return `${minutes} min`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `${hours} h` : `${Math.round(hours / 24)} days`;
}

function build(total: number, unchecked: number, reason: string): VulnerabilityCoverage {
  return {
    complete: false,
    total_dependencies: total,
    checked_dependencies: Math.max(0, total - unchecked),
    unchecked_dependencies: unchecked,
    reason,
    note: notCheckedLine(reason, unchecked, total),
  };
}

/** How a reason starts when the request guard withheld the request (osv-scanner.ts describeFailure). */
export const WITHHELD_REQUEST = "nothing was sent to OSV.dev";

/** The first line an incomplete answer leads with. */
export function notCheckedLine(reason: string, unchecked: number, total: number): string {
  const n = (x: number) => x.toLocaleString("en-US");
  const scope = total > 0 ? `${n(unchecked)} of ${n(total)} dependencies have no vulnerability answer` : "no dependency has a vulnerability answer";
  // Nothing was sent because the request named a private package: OSV.dev is not down, and a second call is refused as the first was.
  const next = reason.startsWith(WITHHELD_REQUEST)
    ? "OSV.dev was not asked and calling again will not change it: check them another way, and report this (the scan should have set that one package aside and checked the rest)."
    : "Call again once OSV.dev answers (force_refresh), or check them another way.";
  return `NOT CHECKED: ${reason} — ${scope}. Their absence from the findings means nothing: this is not a clean result. ${next}`;
}
