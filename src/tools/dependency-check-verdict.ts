// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the answers of a pass (dependency-check.ts checkPass): what blocks each item or
 * what its release newly brings in, the first-publish dates of what it brings in, and each item's
 * verdict, reason and the signals behind them.
 */

import { answeredAboutAnother } from "../live/document-name.js";
import type { AdvisoryRanges } from "../live/osv-ranges.js";
import type { CheckEcosystem, PackageReleaseIndex, RegistryLookup } from "../live/release-metadata.js";
import { andList } from "../live/held-dependencies.js";
import { goPathMajor, goVersionMajor } from "../live/upgrade-go.js";
import { projectReleaseAgeHold } from "../live/release-age.js";
import { hostClockSkew, registriesNowAtLeast } from "../live/host-clock.js";
import { quoteThirdParty } from "../untrusted-text.js";
import { closestPopularPypi } from "./briefing-names.js";
import { closestPopularNpm, maliciousSignal, type MaliciousName } from "./dependency-check-malicious.js";
import { pythonSupportSignal } from "./dependency-check-python.js";
import {
  advisoriesSignal,
  decide,
  installScriptSignal,
  introducedDependencies,
  isFindingAgainst,
  newDependenciesSignal,
  publishTrustSignal,
  releaseAgeSignal,
  selectBaseline,
  trustBaseline,
  upgradeTypeSignal,
  withdrawnSignal,
  type AdvisoryFacts,
  type CheckItem,
  type CreatedAtFact,
  type Signal,
  type Verdict,
} from "./dependency-check-signals.js";
import { compareIn, isPrereleaseIn, rangeAdmits, type RangeCheck } from "./dependency-check-versions.js";
import { head, lookupKey, type ItemResult, type Resolved } from "./dependency-check-items.js";
import { mapLimit, REGISTRY_CONCURRENCY, type Lookups, type PassContext } from "./dependency-check-lookups.js";
import type { Findings } from "./dependency-check-findings.js";
import { NAME_FINDING_NAMES_NONE, batchUnreadText, holdLineText, holdRulingOf, listGapText, outsideRangeText, settledRelease, withAlternatives, writableName } from "./dependency-check-reason.js";

/** First-publish lookups for newly introduced dependencies, per call (each is a registry read). */
const MAX_NEW_DEP_LOOKUPS = 40;

/** Per item: what blocks it (no release metadata, or no single version), or its release index and what `to` newly brings in. */
export type Plan = ReturnType<typeof planItem>;

/** Each item's plan, and the first-publish dates of the dependencies the plans newly bring in. */
export async function readFirstPublished(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<{ plans: Plan[]; created: Map<string, CreatedAtFact> }> {
  const { sources } = ctx;
  const { indexes } = lookups;
  // Phase 2: first-publish dates of newly introduced dependencies.
  const plans = items.map((item) => planItem(item, indexes.get(lookupKey(item))!));
  const wantedCreated = new Map<string, { ecosystem: CheckEcosystem; name: string }>();
  for (const p of plans) {
    for (const name of p.introduced ?? []) {
      if (wantedCreated.size >= MAX_NEW_DEP_LOOKUPS) break;
      wantedCreated.set(`${p.item.ecosystem}\0${name}`, { ecosystem: p.item.ecosystem, name });
    }
  }
  const created = new Map<string, CreatedAtFact>();
  await mapLimit([...wantedCreated.entries()], REGISTRY_CONCURRENCY, async ([key, { ecosystem, name }]) => {
    const lookup = await sources[ecosystem].getCreatedAt(name);
    created.set(key, lookup.status === "ok" ? { status: "ok", createdAt: lookup.data } : lookup);
  });
  return { plans, created };
}

/** What every item's answer is read from, beside its plan. */
export interface AnswerInputs {
  ctx: PassContext;
  lookups: Lookups;
  advisoriesFor: (item: CheckItem) => AdvisoryFacts;
  findings: Findings;
  /** First-publish dates of the dependencies the plans newly bring in (readFirstPublished). */
  created: Map<string, CreatedAtFact>;
}

/** What an item's answer reads first, whichever kind of plan it has. */
interface PlanFacts {
  extra: { range_check?: RangeCheck };
  bad: MaliciousName | undefined;
  nameCheck: Signal | undefined;
}

/** Each item's answer: its verdict, the reason, and the signals behind it. */
export function itemResults(plans: Plan[], a: AnswerInputs): ItemResult[] {
  const { malicious, nameChecks } = a.findings;
  // Read as the answers are written, when every answer of this call has been received: a near-miss
  // name's age is not judged from a clock the registries' answers say is off (dependency-check-nearmiss.ts).
  const nameClock = hostClockSkew();
  return plans.map((p) => {
    // A young `to`'s line (holdLine) is shown by judgedResult, under a wait only.
    const extra = p.item.rangeCheck && !p.item.holdLine ? { range_check: p.item.rangeCheck } : {};
    const bad = malicious.get(p.item);
    const nameCheck = nameChecks.get(p.item)?.(nameClock);
    if (p.blocked) return blockedResult(p, { extra, bad, nameCheck }, a);
    return withProjectReleaseAge(judgedResult(p, { extra, bad, nameCheck }, a), p, a);
  });
}

/**
 * The project's own release-age gate (pnpm minimumReleaseAge, npm min-release-age, ...; live/release-age.ts) is
 * not this tool's hold and is never waived here: when it holds `to` back, the reason says so (fix round a1201, L1).
 */
function withProjectReleaseAge(result: ItemResult, p: Plan, a: AnswerInputs): ItemResult {
  const releases = p.index?.releases;
  const gate = releases ? projectReleaseAgeHold(a.ctx.liveIntel.getProjectRoot(), p.item.ecosystem, p.item.package, p.item.to, releases, a.ctx.now.getTime()) : null;
  return gate ? { ...result, reason: `${result.reason} | project_release_age: ${gate.text}`, ...{ project_release_age: gate } } : result;
}

/**
 * No release metadata, or no single version: only the advisory lookup and the name check can still
 * speak, and the release itself was not judged. Only an avoid finding is worth more than "unknown"
 * here: a review-level one (a low or medium advisory, a near-miss name) is said first in the reason
 * and the verdict stays unknown, because review is a verdict the guard hook lets through, and
 * nothing about the release was verified. Up to 6.7.1 such a finding was the verdict (audit
 * 2026-12-14, M1: express 4.17.1 with the npm registry failing, and express 4.17.99, which was
 * never published, answered review).
 */
function blockedResult(p: Plan & { blocked: string }, { extra, bad, nameCheck }: PlanFacts, a: AnswerInputs): ItemResult {
  const { heldAt } = a.ctx;
  const { indexes, advisoryLists } = a.lookups;
  const { advisoriesFor } = a;
  // A near-miss name that is not established is a finding whatever else could not be read.
  const nameFinding = nameCheck && (nameCheck.effect === "avoid" || nameCheck.effect === "review") ? nameCheck : null;
  if (bad) {
    const sig = maliciousSignal(p.item, bad, null);
    return { ...head(p.item), verdict: "avoid" as const, reason: `${sig.id}: ${sig.evidence}`, signals: [sig], ...extra };
  }
  // Not on the registry, yet OSV.dev lists advisories against every release of the name: they are
  // what is known about it, named, never dropped for a bare "not found" (round 8, B3).
  const gone = indexes.get(lookupKey(p.item))?.status === "not_found" ? everyRelease(advisoryLists.get(lookupKey(p.item))) : [];
  if (gone.length > 0) {
    const evidence = `OSV.dev lists ${andList(gone)} against every release of ${p.item.package}, which ${p.item.ecosystem} no longer serves. Do not add it.`;
    return {
      ...head(p.item),
      verdict: "avoid" as const,
      reason: `advisories: ${evidence} | ${p.blocked}`,
      signals: [{ id: "advisories", value: { affecting_every_release: gone }, effect: "avoid", evidence }],
      ...extra,
    };
  }
  if (p.item.unresolved) {
    const outside = p.item.rangeCheck ? outsideRangeText(p.item.rangeCheck) : "";
    const unnamed = p.item.listGap
      ? ` | ${listGapText(p.item.package, p.item.listGap)}`
      : p.item.batchUnread
        ? ` | ${batchUnreadText(p.item.package, p.item.batchUnread)}`
        : "";
    // No release matches, so none was judged: a name finding of avoid stands, a review-level one is said first.
    const verdict: Verdict = nameFinding?.effect === "avoid" ? "avoid" : "unknown";
    return {
      ...head(p.item),
      verdict,
      reason: `${nameFinding ? `name_check: ${nameFinding.evidence} | ` : ""}${p.blocked}${outside}${unnamed}`,
      signals: nameCheck ? [nameCheck] : [],
      ...extra,
    };
  }
  const advisories = advisoriesSignal(p.item, advisoriesFor(p.item), heldAt(p.item));
  // What the lookups that did answer found against `to`: said first, whatever the verdict.
  const found = [advisories, ...(nameFinding ? [nameFinding] : [])].filter(isFindingAgainst);
  const negative = found.length > 0;
  const verdict: Verdict = found.some((s) => s.effect === "avoid") ? "avoid" : "unknown";
  return {
    ...head(p.item),
    verdict,
    reason: withAlternatives(negative ? `${found.map((s) => `${s.id}: ${s.evidence}`).join(" | ")} | ${p.blocked}` : p.blocked, p.item, verdict, negative),
    signals: [advisories, ...(nameCheck ? [nameCheck] : [])],
    // An unknown is worth asking again for, with or without a review-level finding beside it; an avoid already stands.
    ...(p.retryAfterSeconds && verdict === "unknown" ? { retry_after_seconds: p.retryAfterSeconds } : {}),
    ...extra,
    ...noticesOf(advisories),
  };
}

/** A published release: every signal, and the verdict they decide. */
function judgedResult(p: Plan, { extra, bad, nameCheck }: PlanFacts, a: AnswerInputs): ItemResult {
  const { now, pythons, heldAt } = a.ctx;
  const { advisoriesFor, created } = a;
  const { item, index } = p;
  const to = index!.releases[item.to];
  const base = selectBaseline(index!, item);
  const own = advisoriesSignal(item, advisoriesFor(item), heldAt(item));
  const advisories = bad ? maliciousSignal(item, bad, own) : own;
  const createdForItem = new Map<string, CreatedAtFact>();
  for (const name of p.introduced ?? []) {
    const fact = created.get(`${item.ecosystem}\0${name}`);
    if (fact) createdForItem.set(name, fact);
  }
  // What the registries' answers of this call say of this host's clock: no age is judged from one that is off.
  const clock = hostClockSkew();
  // And the latest moment two of them prove has passed: a release past the hold counted from it is past it on either clock.
  // Not beside a near-miss name whose own age that clock withheld (name_check `host_clock`): that check answers
  // review on an age it did not judge, where a right clock may answer avoid, and what kept the item unknown was
  // the release's age not being judged either. Past the 3-day hold says nothing of the name's 30 days, so there
  // the release's age is not judged from the registries' time, and the item answers as it did.
  const nameAgeWithheld = (nameCheck?.value as { host_clock?: unknown } | null | undefined)?.host_clock !== undefined;
  const registriesNow = nameAgeWithheld ? null : registriesNowAtLeast(now.getTime());
  // The release-age hold's one ruling (dependency-check-hold.ts), read by the signal when `to` is inside the hold.
  const ruling = holdRulingOf(item, now);
  const signals: Signal[] = [
    advisories,
    ...(nameCheck ? [nameCheck] : []),
    ...[a.findings.caseVariants.get(item)].filter((s): s is Signal => s !== undefined),
    // A young `to` is let through the hold only when no release past the hold can take its place.
    releaseAgeSignal(item, to, advisories, now, ruling, clock, registriesNow),
    publishTrustSignal(item, to, trustBaseline(index!, item)),
    installScriptSignal(item, to, item.from ? index!.releases[item.from] ?? null : null),
    newDependenciesSignal(item, to, base, p.introduced, createdForItem, now, clock),
    withdrawnSignal(item, to, index!),
    ...[pythonSupportSignal(item, to, pythons.of(item), pythons.unreadOf(item))].filter((s): s is Signal => s !== null),
    upgradeTypeSignal(item, releasesBack(item, index!)),
  ];
  const decided = decide(signals, item.ecosystem);
  // An unknown whose advisories signal still names advisories on `to` (what it holds or requires was
  // not checked): the alternatives are worded as for a finding against `to`.
  const against = decided.verdict === "unknown" && isFindingAgainst(advisories);
  // A finding against the name itself (a near-miss of a popular package): no release of it is named to write instead.
  const nameFinding = nameCheck?.effect === "review" || nameCheck?.effect === "avoid";
  // a1201 (B4): the line of a young `to` is the settled release to write instead of waiting, so it
  // is part of a `wait` answer only (a release the hold's ruling lets through answers without it).
  if (item.holdLine && item.rangeCheck) {
    const { rangeCheck: line, holdLine: _held, ...asBefore } = item;
    const reason = withAlternatives(decided.reason, asBefore, decided.verdict, against, nameFinding);
    // An incomplete advisory list names no release (withAlternatives said why).
    if (decided.verdict !== "wait" || item.listGap || item.batchUnread) return { ...head(item), verdict: decided.verdict, reason, signals, ...noticesOf(advisories) };
    // A finding against the name beside the wait: the settled release on its line is a release of that
    // name too, so none is named (dependency-check-reason.ts NAME_FINDING_NAMES_NONE).
    if (nameFinding) return { ...head(item), verdict: decided.verdict, reason: `${reason} | ${NAME_FINDING_NAMES_NONE}`, signals, ...noticesOf(advisories) };
    // The line is shown only when the hold's ruling names its settled pick as the release to write
    // instead (`safe.newest`): one it does not name (too far back, withdrawn, not shown) is no answer.
    const settled = settledRelease(item, line);
    const named = settled !== null && ruling.ground === "stand_in" && ruling.standIn.version === settled;
    return { ...head(item), verdict: decided.verdict, reason: `${reason} | ${holdLineText(item, line, ruling)}`, signals, ...(named ? { range_check: line } : {}), ...noticesOf(advisories) };
  }
  const reason = withAlternatives(decided.reason, item, decided.verdict, against, nameFinding);
  return { ...head(item), verdict: decided.verdict, reason: `${reason}${keepsInstalledText(item, advisories, decided.verdict)}`, signals, ...extra, ...noticesOf(advisories) };
}

/**
 * A constraint that also admits `from`, the installed release: writing it installs nothing new
 * while a lockfile holds `from`, whatever the release it would resolve to on a fresh install.
 * `{npm, lodash, from 4.17.20, to "^4.17.20"}` answered proceed, "This change fixes ..." and "Safe
 * in ^4.17.20: smallest 4.18.1", with nothing said of the copy the lockfile keeps (audit 2026-12-08,
 * 14; seen again 2026-12-20). npm and PyPI only: a bare Cargo version is judged with what a lockfile
 * keeps already (dependency-check-resolution.ts), and a Go `v1` is a `go get` query that moves to
 * the newest release it admits (`go get golang.org/x/text@v0` took v0.3.0 to v0.45.0; review 4, F7).
 *
 * "Refresh the lockfile" is offered only under proceed: a refresh resolves the range afresh, to the
 * release the verdict is about, which under avoid is the affected release and under wait the one
 * inside the hold (review 4, F9). Under any other verdict the sentence says only what a lockfile keeps.
 */
function keepsInstalledText(item: Resolved, advisories: Signal, verdict: Verdict): string {
  const rc = item.rangeCheck;
  if (!item.resolvesRange || !item.from || !rc || rc.basis !== "requested" || (item.ecosystem !== "npm" && item.ecosystem !== "PyPI")) return "";
  if (item.from === item.to || rangeAdmits(item.ecosystem, rc.range, item.from) !== true) return "";
  const fixed = (advisories.value as { fixed_by_this_change?: string[] } | null)?.fixed_by_this_change ?? [];
  const ids = fixed.length > 3 ? `${fixed.slice(0, 3).join(", ")} and ${fixed.length - 3} more` : fixed.join(", ");
  const affected = fixed.length > 0 ? `, which ${ids} affect${fixed.length === 1 ? "s" : ""}` : "";
  const keeps = ` | ${rc.range} also admits ${item.from}, the installed release${affected}: a lockfile that holds ${item.from} keeps it, so writing the range alone installs nothing new.`;
  if (verdict !== "proceed") return keeps;
  const pin = rc.smallest_safe_upgrade;
  const pinIt = pin && writableName(rc, pin) ? `pin ${pin} exactly or ` : "";
  return `${keeps} To move off ${item.from}, ${pinIt}refresh the lockfile for ${item.package}.`;
}

/** The unmaintained-package notices an advisories signal carries, as the answer's field. */
const noticesOf = (s: Signal) => {
  const ids = (s.value as { maintenance_notices?: string[] } | null)?.maintenance_notices;
  return ids && ids.length > 0 ? { maintenance_notices: ids } : {};
};

/** Each answer for a crate asked under another spelling names the published one first. */
export function nameCrateSpellings(results: ItemResult[], items: Resolved[]): void {
  // A crate asked under another spelling is named as published (round 10, W2).
  results.forEach((res, i) => {
    const asked = items[i].asked;
    if (asked) {
      res.reason = `${asked} is published as ${res.package}: ${crateSpellingReason(asked, res.package)}, so it was checked as ${res.package}; write the published spelling, ${res.package}, in Cargo.toml. | ${res.reason}`;
    }
  });
}

/**
 * Why crates.io took `asked` as `published`: letter case, "-" against "_", or both. "Smallvec" was
 * told crates.io read "-" and "_" as the same when the difference was case (pre-publish round 10, W10).
 */
export function crateSpellingReason(asked: string, published: string): string {
  const fold = (s: string) => s.replace(/_/g, "-");
  const caseDiffers = fold(asked) !== fold(published);
  const dashDiffers = asked.toLowerCase() !== published.toLowerCase();
  if (caseDiffers && dashDiffers) return `crates.io treats crate names that differ only in letter case or in "-" against "_" as the same crate`;
  if (caseDiffers) return "crates.io treats crate names that differ only in letter case as the same crate";
  return `crates.io and Cargo read "-" and "_" in a crate name as the same crate`;
}

/** For a downgrade: the published, stable releases above `to` up to and including `from` (upgradeTypeSignal). */
function releasesBack(item: Resolved, index: PackageReleaseIndex): number | null {
  if (!item.from || compareIn(item.ecosystem, item.to, item.from) >= 0) return null;
  return Object.values(index.releases).filter(
    (r) => !r.withdrawn && !isPrereleaseIn(item.ecosystem, r.version) && compareIn(item.ecosystem, r.version, item.to) > 0 && compareIn(item.ecosystem, r.version, item.from!) <= 0,
  ).length;
}

/** The ids of the advisories (maintenance notices left out) that are open from the first release with no fix. */
function everyRelease(list: readonly AdvisoryRanges[] | null | undefined): string[] {
  const open = (a: AdvisoryRanges) => a.spans.some((s) => s.fixed === null && s.lastAffected === null && /^0(?:\.0)*(?:-0)?$/.test(s.introduced));
  return [...new Set((list ?? []).filter((a) => !a.maintenance && open(a)).map((a) => a.id))].sort();
}

function planItem(item: Resolved, lookup: RegistryLookup<PackageReleaseIndex>) {
  if (lookup.status === "unreachable") {
    return { item, blocked: unreachableText(item, lookup), index: null, introduced: null, retryAfterSeconds: lookup.ownLimit?.retryAfterSeconds };
  }
  if (lookup.status === "not_found") {
    const guess = item.ecosystem === "npm" ? closestPopularNpm(item.package) : item.ecosystem === "PyPI" ? closestPopularPypi(item.package) : null;
    return {
      item,
      blocked: `${quoteThirdParty(lookup.detail, 160)}. If it is a private package this tool cannot judge it; otherwise check the name for a typo or a hallucinated package before adding it${guess ? ` (did you mean ${guess}?)` : ""}.`,
      index: null,
      introduced: null,
    };
  }
  if (item.unresolved) return { item, blocked: item.unresolved, index: lookup.data, introduced: null };
  const index = lookup.data;
  const to = index.releases[item.to];
  if (!to) {
    return { item, blocked: `${item.package}@${item.to} is not a published version on ${item.ecosystem}.${goMajorHint(item)}`, index, introduced: null };
  }
  // Go: the version whose own go.mod declares another module path (go-releases.ts moduleRenamed).
  // The go command refuses it at this path, and what the document says is about the other module.
  const renamed = item.ecosystem === "Go" ? index.moduleRenamed : undefined;
  if (renamed && renamed.in === item.to) {
    return {
      item,
      blocked:
        `NOT CHECKED: Go module proxy answered with the go.mod of another module (${quoteThirdParty(renamed.to, 80)}) for ${item.package}@${item.to}, so the go command refuses this version at this path ` +
        `("module declares its path as") and nothing about it was verified; this is not a clean result. The module was renamed: check ${quoteThirdParty(renamed.to, 80)} instead, or an earlier version of ${item.package} whose go.mod still declares this path.`,
      index,
      introduced: null,
    };
  }
  return { item, blocked: null, index, introduced: introducedDependencies(to, selectBaseline(index, item).record) };
}

/**
 * Why an item whose registry read failed was not judged. This server's own request limit is named
 * as the cause when it was (the registry was never asked, so it is never blamed), and a release
 * list read without the file that lists its withdrawals says that whether `to` was withdrawn was
 * not checked.
 */
function unreachableText(item: Resolved, lookup: Extract<RegistryLookup<PackageReleaseIndex>, { status: "unreachable" }>): string {
  const limit = lookup.ownLimit;
  const retry = limit ? ` Call dependency_check again for this item in ${limit.retryAfterSeconds} s (retry_after_seconds).` : "";
  if (lookup.withdrawalsUnread) {
    const why = limit
      ? `this server's own request limit for ${limit.registry} was reached before it could be read (${limit.registry} was not asked and is not at fault)`
      : `it could not be read (${quoteThirdParty(lookup.detail, 160)})`;
    return `NOT CHECKED: ${item.package}'s retractions were not read, so whether ${item.to} is retracted was not checked: they are listed in ${lookup.withdrawalsUnread}, and ${why}. Nothing about ${item.to} was verified; this is not a clean result.${retry}`;
  }
  if (limit) {
    const unread = item.ecosystem === "Go" ? `${item.package}'s version list, retractions and release dates were` : `${item.package}'s release data was`;
    return `NOT CHECKED: this server's own request limit for ${limit.registry} was reached, so ${unread} not read and nothing about ${item.to} was verified (${limit.registry} was not asked and is not at fault).${retry}`;
  }
  // The registry was reached and answered about another package: said as that, never as "could not be reached" (R11).
  if (answeredAboutAnother(lookup.detail)) {
    return `NOT CHECKED: the registry was reached, but its answer was not about ${item.package} (${quoteThirdParty(lookup.detail, 160)}), so nothing about ${item.to} was verified; this is not a clean result. If a mirror or proxy stands between this server and the registry, look at what it serves for this name.`;
  }
  return `Registry could not be reached (${quoteThirdParty(lookup.detail, 160)}); nothing about ${item.to} was verified.`;
}

/** Go majors 2+ live at their own module path. */
function goMajorHint(item: CheckItem): string {
  if (item.ecosystem !== "Go") return "";
  const major = goVersionMajor(item.to);
  const pathMajor = goPathMajor(item.package) ?? 1;
  if (major === null || major < 2 || major === pathMajor) return "";
  return ` Go major ${major} is a different module: ${item.package.replace(/\/v\d+$/, "")}/v${major}.`;
}
