// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, resolving a pass's items (dependency-check.ts checkPass): each `to` read as one
 * version (an exact version, "latest", or the release a constraint installs), Go targets read again
 * with their dates, and constraints resolved again once what their releases bring with them is
 * judged.
 */

import type { AdvisoryRanges } from "../live/osv-ranges.js";
import type { CheckEcosystem, PackageReleaseIndex, RegistryLookup } from "../live/release-metadata.js";
import type { ProjectPython } from "../live/project-python.js";
import { noteRegistryFacts } from "./dependency-check-facts.js";
import { pickAges } from "./dependency-check-clock.js";
import { checkRangeFacts, compareIn, holdDatesWanted, isPrereleaseIn, ownSafeInRange, rangeAdmits, rangeNamesPrerelease, standInCandidates } from "./dependency-check-versions.js";
import { judgedRangeCandidates as rangeCandidates, type HeldRangeFilter } from "./dependency-check-held.js";
import { pythonRangeFilter } from "./dependency-check-python.js";
import { npmPick, type NpmWhy } from "./dependency-check-resolution.js";
import { installedNotJudged, lookupKey, provisional, yieldToEventLoop, type Requested, type Resolved } from "./dependency-check-items.js";
import { fetchIndexes, type Lookups, type PassContext } from "./dependency-check-lookups.js";
import { dateGoPicks, dateGoReleases, noteUndatedPicks } from "./dependency-check-godates.js";

/** Releases below a named safe pick judged per round, and the rounds a call spends on them. */
const GAP_BATCH = 10;
const GAP_ROUNDS = 3;

/** Each item's `to` resolved to one version, in the order asked. */
export async function resolveItems(ctx: PassContext, lookups: Lookups): Promise<Resolved[]> {
  const { requested, now, pythons } = ctx;
  const { indexes, advisoryLists } = lookups;
  // One package at a time, yielding between them: a package with hundreds of releases and advisories
  // is CPU work, and the event loop must stay free for the call budget's timer and other calls
  // (pre-publish audit 2026-11-12, S1: ping and lodash waited 22 s behind django).
  let items: Resolved[] = [];
  for (const r of requested) {
    const resolved = resolveTarget(r, indexes.get(lookupKey(r))!, advisoryLists.get(lookupKey(r)), now, undefined, pythons.of(r));
    items.push(resolved);
    const index = indexes.get(lookupKey(r));
    if (!resolved.unresolved && index?.status === "ok") noteRegistryFacts(r, resolved.to, index.data.releases[resolved.to]);
    await yieldToEventLoop();
  }
  return items;
}

/** Go: a target chosen from the proxy's list is read again with its date (the list has none), and its constraint resolved again. */
export async function redateGoTargets(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<Resolved[]> {
  const { requested, sources, now, pythons } = ctx;
  const { indexes, advisoryLists } = lookups;
  // Go dates come from per-version .info: read them for versions chosen from the list
  // (a constraint, "latest", or `v2.0.0` listed as `v2.0.0+incompatible`).
  const goRedo = items.filter((i) => {
    const lookup = indexes.get(lookupKey(i));
    return i.ecosystem === "Go" && !i.unresolved && lookup?.status === "ok" && lookup.data.releases[i.to] && !lookup.data.releases[i.to].publishedAt;
  });
  if (goRedo.length > 0) {
    // Every item of the same module is read again with them: the new index replaces the shared one.
    const keys = new Set(goRedo.map(lookupKey));
    for (const [key, lookup] of await fetchIndexes(items.filter((i) => i.ecosystem === "Go" && !i.unresolved && keys.has(lookupKey(i))), sources, new Set())) indexes.set(key, lookup);
    // With `to`'s date read, the range's safe picks obey the release-age hold (applyHold) as elsewhere.
    items = items.map((item, i) =>
      item.ecosystem === "Go" && item.rangeCheck?.basis === "requested" && keys.has(lookupKey(item))
        ? resolveTarget(requested[i], indexes.get(lookupKey(item))!, advisoryLists.get(lookupKey(item)), now, undefined, pythons.of(item))
        : item,
    );
  }
  // Fix round a1201 (B1): and so do the releases the range names, whose dates the list does not
  // carry either: each is dated, and the range resolved again, until none named is undated.
  return Promise.all(
    items.map(async (item, i) => {
      const lookup = indexes.get(lookupKey(item));
      if (item.ecosystem !== "Go" || item.unresolved || item.rangeCheck?.basis !== "requested" || lookup?.status !== "ok") return item;
      // The releases that may take a young `to`'s place are dated first: an undated release is never
      // settled, so the hold's ruling could never find one (review 4, F6). The range plays no part in them.
      const advisories = advisoryLists.get(lookupKey(item));
      const ages = pickAges(lookup.data, now);
      if (advisories) {
        await dateGoReleases(sources.Go, item.package, lookup.data, () =>
          holdDatesWanted({ ecosystem: "Go", index: lookup.data, advisories, judged: item.to, from: item.from, young: ages.young, ageUnread: ages.unread }),
        );
      }
      const { result, undated } = await dateGoPicks(sources.Go, item.package, lookup.data, () =>
        resolveTarget(requested[i], lookup, advisories, now, undefined, pythons.of(item)),
      );
      if (result.rangeCheck) noteUndatedPicks(result.rangeCheck, undated);
      return result;
    }),
  );
}

/** What each release brings with it, judged; a constraint is then resolved again among the releases that bring nothing affected. */
export async function judgeReleaseContents(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<Resolved[]> {
  const { requested, now, pythons, supportsPython, judgeOf, judgeAll } = ctx;
  const { indexes, advisoryLists } = lookups;
  // What a release installs or requires comes with it (npm, audit 6.2.5 D-4: express 4.20.0
  // exact-pins an affected qs; crates.io and PyPI: a requirement held at an affected release; Go: a
  // required minimum with advisories). Judge `to` and, for a constraint, the smallest and newest
  // safe releases in it, then pick again among the releases that bring nothing affected.
  /** A release the registry lists: a requirement list is read for no other. */
  const isListed = (i: Resolved) => {
    const lookup = indexes.get(lookupKey(i));
    return lookup?.status === "ok" && Boolean(lookup.data.releases[i.to]);
  };
  const isJudged = (i: Resolved) => !i.unresolved && judgeOf(i.ecosystem) !== null && (i.ecosystem === "npm" || isListed(i));
  /** The releases in the item's range clear of its own advisories (on PyPI, those supporting the project's Python). */
  const ownSafeOf = (item: Resolved): string[] => {
    const lookup = indexes.get(lookupKey(item));
    const advisories = advisoryLists.get(lookupKey(item));
    if (!item.rangeCheck || lookup?.status !== "ok" || !advisories) return [];
    const eco = item.ecosystem;
    return ownSafeInRange({ ecosystem: eco, index: lookup.data, range: item.rangeCheck.range, advisories, allowPrerelease: rangeNamesPrerelease(eco, item.rangeCheck.range) }).filter(supportsPython(item, lookup.data));
  };
  const above = (item: Resolved) => (v: string) => !item.from || compareIn(item.ecosystem, v, item.from) > 0;
  /**
   * What a constraint resolves to, when it is inside the hold: the releases that may stand in for it,
   * examined as for an exact `to` (dependency-check-alternatives.ts checkSameLines), so the hold's
   * ruling is the same however `to` was asked (review 4, F4). Go reads no requirement for this.
   */
  const standInsOf = (item: Resolved): string[] => {
    const lookup = indexes.get(lookupKey(item));
    const advisories = advisoryLists.get(lookupKey(item));
    if (item.ecosystem === "Go" || item.rangeCheck?.basis !== "requested" || lookup?.status !== "ok" || !advisories) return [];
    const ages = pickAges(lookup.data, now);
    const python = pythonRangeFilter(pythons.of(item), item.ecosystem, lookup.data);
    return standInCandidates(
      { ecosystem: item.ecosystem, index: lookup.data, advisories, judged: item.to, from: item.from, young: ages.young, ageUnread: ages.unread, ...(python ? { python } : {}) },
      item.ecosystem === "PyPI" ? installedNotJudged(item) : null,
    );
  };
  /** A release past the release-age hold (the newest pick is the newest of these: applyHold). */
  const settledIn = (item: Resolved) => {
    const lookup = indexes.get(lookupKey(item));
    const ages = lookup?.status === "ok" ? pickAges(lookup.data, now) : null;
    return (v: string) => ages !== null && !ages.young(v) && !ages.holdUnread(v);
  };
  const resolveFiltered = () =>
    items.map((item, i) => {
      const filter = isJudged(item) && item.rangeCheck?.basis === "requested" ? judgeOf(item.ecosystem)!.rangeFilter(item.package) : null;
      if (!filter) return item;
      const r = requested[i];
      return resolveTarget(r, indexes.get(lookupKey(r))!, advisoryLists.get(lookupKey(r)), now, filter, pythons.of(r));
    });
  // Only releases that could be picked are worth judging.
  await judgeAll(
    items.filter(isJudged).map((item) => ({
      ecosystem: item.ecosystem,
      pkg: item.package,
      versions: [item.to, ...rangeCandidates(item.ecosystem, ownSafeOf(item), above(item), installedNotJudged(item), settledIn(item)), ...standInsOf(item)],
    })),
  );
  items = resolveFiltered();
  // The smallest safe release named is never above a release in range that was not judged: the
  // candidates judged first are the smallest and newest few, so the ones between them below the
  // pick are judged next, a few at a time, and the range resolved again. npm and crates.io read every
  // release's requirements from one document; PyPI would ask for each, and Go picks by none.
  for (let round = 0; round < GAP_ROUNDS; round++) {
    const gaps = items.flatMap((item) => {
      const eco = item.ecosystem;
      const rc = item.rangeCheck;
      if ((eco !== "npm" && eco !== "crates.io") || !rc || rc.basis !== "requested" || !isJudged(item)) return [];
      const below = (v: string, pick: string | null) => pick === null || compareIn(eco, v, pick) < 0;
      const isAbove = above(item);
      // Below the range's smallest pick, or (with `from`) above `from` and below the smallest upgrade;
      // the releases above `from` first, since the upgrade is what the answer recommends.
      const unjudged = ownSafeOf(item)
        .filter((v) => judgeOf(eco)!.at(item.package, v) === undefined && (below(v, rc.smallest_safe_in_range) || (Boolean(item.from) && isAbove(v) && below(v, rc.smallest_safe_upgrade ?? null))))
        .sort((a, b) => Number(!isAbove(a)) - Number(!isAbove(b)) || compareIn(eco, a, b))
        .slice(0, GAP_BATCH);
      return unjudged.length > 0 ? [{ ecosystem: eco, pkg: item.package, versions: unjudged }] : [];
    });
    if (gaps.length === 0) break;
    await judgeAll(gaps);
    items = resolveFiltered();
  }
  // `to` is what the constraint installs (resolvedRelease, round 8): judge it too (normally a no-op).
  await judgeAll(items.filter(isJudged).map((item) => ({ ecosystem: item.ecosystem, pkg: item.package, versions: [item.to] })));
  return items;
}

/** The identifiers of a version's build metadata. */
const labelOf = (version: string): string[] => version.slice(version.indexOf("+") + 1).split(".");

/**
 * Build metadata in the order of the semver crate, which cargo sorts its candidates by: identifier by identifier, a
 * number by its value and below a word, and the shorter list below the longer one it begins.
 */
function byLabel(a: string, b: string): number {
  const x = labelOf(a);
  const y = labelOf(b);
  for (let i = 0; i < x.length && i < y.length; i++) {
    const p = x[i] ?? "";
    const q = y[i] ?? "";
    const n = /^\d+$/.test(p) ? Number(p) : null;
    const m = /^\d+$/.test(q) ? Number(q) : null;
    const order = n !== null && m !== null ? n - m : n !== null ? -1 : m !== null ? 1 : p < q ? -1 : p > q ? 1 : 0;
    if (order !== 0) return order;
  }
  return x.length - y.length;
}

/**
 * The published crate that is `version` before its build metadata. Where several are (releases that differ in the
 * label alone), the one cargo takes for `=<version>`: one that is not yanked before one that is, then the highest label.
 */
function labelledRelease(index: PackageReleaseIndex, version: string): string | undefined {
  const same = Object.values(index.releases).filter((x) => x.version.startsWith(`${version}+`));
  const live = same.filter((x) => !x.withdrawn);
  return (live.length > 0 ? live : same).map((x) => x.version).sort(byLabel).at(-1);
}

/**
 * One version per item: an exact `to` (Go: `+incompatible` when that is how
 * the proxy lists it), "latest" (newest stable, not withdrawn), or the
 * version a constraint recommends.
 */
export function resolveTarget(
  r: Requested,
  lookup: RegistryLookup<PackageReleaseIndex>,
  advisories: AdvisoryRanges[] | null | undefined,
  now: Date,
  held?: HeldRangeFilter,
  /** PyPI: the Python versions the project declares; a release that does not support them is no safe pick. */
  projectPython: ProjectPython | null = null,
): Resolved {
  const asked = provisional(r);
  if (lookup.status !== "ok") return asked;
  const index = lookup.data;
  const target = r.target;
  // The installed version of a crate likewise (labelledRelease, below): written without the registry's label it was
  // "not listed on the registry", and the new release was compared with nothing: no trust baseline, no list of the
  // dependencies it adds.
  const installed = asked.from !== undefined && r.ecosystem === "crates.io" && !index.releases[asked.from] ? labelledRelease(index, asked.from) : undefined;
  const base = installed === undefined ? asked : { ...asked, from: installed };

  if (target.kind === "exact") {
    let version = target.version;
    if (r.ecosystem === "Go" && !index.releases[version] && index.releases[`${version}+incompatible`]) version = `${version}+incompatible`;
    // PEP 440 spellings differ ("3.1" is 3.1.0, "3.1.06", "1.0-post1"); use the registry's, and
    // say what was asked when it is spelled differently.
    if (r.ecosystem === "PyPI" && !index.releases[version]) {
      version = Object.keys(index.releases).find((v) => compareIn("PyPI", v, version) === 0) ?? version;
    }
    // A crate's published version may carry build metadata (`2.0.16+zstd.1.5.7`). Cargo passes over the label when it
    // matches a requirement, and what was asked comes here without it (validateItem), so the release asked for is the
    // published one that is this version before its label: the registry's own text, never a caller's. Looked up by the
    // text without it, no such release was found: `zstd-sys` `=2.0.16+zstd.1.5.7`, and `=2.0.16`, answered unknown,
    // "not a published version on crates.io", and the bare requirement with them (twelfth pass of the hook's review,
    // D2, 2026-12-28; in 6.7.2 too).
    if (r.ecosystem === "crates.io" && !index.releases[version]) version = labelledRelease(index, version) ?? version;
    return { ...base, to: version, ...(version !== target.version ? { requested: r.raw } : {}) };
  }
  if (target.kind === "latest") {
    // npm: `latest` is a dist-tag, and the release it names is what `npm install <name>`,
    // `<name>@latest` and a package.json "latest" install, with npm, Yarn and pnpm alike: not the
    // highest release. It was read as the highest: with the tag on a release half a day old below a
    // settled higher one, `latest` answered proceed for the higher one while every install took the
    // young one (review 6, R6-4, 2026-12-20; `*` already read the tag, npmPick). Whoever holds a
    // publish token moves the tag at will, to a lower version number too, and can deprecate what
    // it points at, so a deprecated tagged release is still the one judged. A tag on an unpublished
    // release (kept in the index from `time`) names nothing npm can install (npm fails with ETARGET):
    // the highest release is judged, as with no tag (review 7).
    const tagged = r.ecosystem === "npm" && index.latest ? index.releases[index.latest] : undefined;
    if (tagged && tagged.withdrawn !== "unpublished") return { ...base, to: tagged.version, requested: "latest" };
    const newest = newestOf(r.ecosystem, Object.values(index.releases).filter((x) => !x.withdrawn).map((x) => x.version));
    return newest ? { ...base, to: newest, requested: "latest" } : base;
  }

  const range = target.range;
  const admitted = Object.values(index.releases)
    .filter((x) => !x.withdrawn && rangeAdmits(r.ecosystem, range, x.version) === true)
    .map((x) => x.version);
  if (admitted.length === 0) {
    return { ...base, requested: r.raw, unresolved: `No published, non-withdrawn release of ${r.package} matches ${range}.` };
  }
  // A prerelease is a candidate only when the constraint names one (">=2.0.0rc1", "^5.0.0-beta.1").
  const allowPrerelease = rangeNamesPrerelease(r.ecosystem, range);
  const onlyPrereleases = !allowPrerelease && admitted.every((v) => isPrereleaseIn(r.ecosystem, v));
  const noStable = () => {
    const sorted = [...admitted].sort((a, b) => compareIn(r.ecosystem, a, b));
    const which = sorted.length === 1 ? sorted[0] : `${sorted[0]} to ${sorted[sorted.length - 1]}`;
    return `No stable release of ${r.package} matches ${range}: the ${sorted.length} release${sorted.length === 1 ? "" : "s"} it admits (${which}) ${sorted.length === 1 ? "is a prerelease" : "are prereleases"}, and a prerelease is never offered as the safe release. Ask for one by its exact version to have it judged.`;
  };
  // npm installs its own pick (the `latest` tag first), which need not be the highest release the
  // range admits; Yarn and pnpm can install the highest. `to` is npm's, and the highest is judged
  // too when it differs (dependency-check-resolution.ts; pre-publish round 10, W2).
  const highest = (fallback: string) => (r.ecosystem === "npm" && !onlyPrereleases ? npmResolution(index, admitted, fallback) : { to: fallback });
  if (!advisories) {
    if (onlyPrereleases) return { ...base, requested: r.raw, unresolved: noStable() };
    // Without the advisory list no release can be called safe; judge the newest one on its own advisories.
    return { ...base, ...highest(newestOf(r.ecosystem, admitted)!), requested: r.raw };
  }
  const python = pythonRangeFilter(projectPython, r.ecosystem, index);
  const ages = pickAges(index, now);
  // The release the constraint installs: what the verdict is about, and what the hold facts are counted against.
  const resolved = onlyPrereleases ? null : highest(resolvedRelease(r.ecosystem, admitted, allowPrerelease));
  const { rangeCheck, holdFacts } = checkRangeFacts({
    ecosystem: r.ecosystem,
    index,
    range,
    basis: "requested",
    advisories,
    from: r.from,
    ...(resolved ? { judged: resolved.to } : {}),
    allowPrerelease,
    ...(held ? { held } : {}),
    ...(python ? { python } : {}),
    // The picks it names obey the release-age hold, as `to` alone would (blind audit round 4), and
    // one whose age cannot be judged on this host's clock is not judged, as `to` alone would not be.
    // A pick in the range may be one the registries' own time proves past the hold (holdUnread); the
    // release outside the range may not (ageUnread).
    young: ages.young,
    ageUnread: ages.unread,
    holdUnread: ages.holdUnread,
  });
  if (onlyPrereleases) return { ...base, requested: r.raw, rangeCheck, unresolved: noStable() };
  // Pre-publish round 8 (B2): the verdict is about the release the package manager installs for
  // the constraint as written, never the best safe release in it. `{npm, minimist, "<1.2.6"}` said
  // proceed (judged as 0.2.4) while npm installs 1.2.5 (GHSA-xvch-5gv4-984h, critical); cargo
  // resolves smallvec "<1.6.1" to 1.6.0 (RUSTSEC-2021-0003). The safe exact pins stay in
  // range_check, and the reason says to pin one (withAlternatives).
  return { ...base, ...resolved!, requested: r.raw, rangeCheck, holdFacts, resolvesRange: true };
}

/** npm: `to` is npm's pick; `npmAlso` names the highest admitted release when npm picks another. */
function npmResolution(index: PackageReleaseIndex, admitted: string[], highest: string): { to: string; npmAlso?: { highest: string; why: NpmWhy } } {
  const pick = npmPick(index, admitted);
  if (!pick || pick.version === highest) return { to: highest };
  return { to: pick.version, npmAlso: { highest, why: pick.why } };
}

/**
 * The release a package manager installs for a constraint, among the published, non-withdrawn
 * releases it admits: the highest one (npm and pnpm without a lockfile entry, `cargo add` /
 * `cargo update`, pip, `go get`), stable releases only unless the constraint names a prerelease
 * and admits no stable release. npm's `latest` tag wins over a higher release only when that tag
 * is lower; registries here tag the newest stable release, so the highest is what installs.
 */
function resolvedRelease(ecosystem: CheckEcosystem, admitted: string[], allowPrerelease: boolean): string {
  const stable = admitted.filter((v) => !isPrereleaseIn(ecosystem, v));
  const pool = stable.length > 0 || !allowPrerelease ? stable : admitted;
  return pool.reduce((max, v) => (compareIn(ecosystem, v, max) > 0 ? v : max));
}

/** Newest release, stable ones first. */
function newestOf(ecosystem: CheckEcosystem, versions: string[]): string | null {
  const stable = versions.filter((v) => !isPrereleaseIn(ecosystem, v));
  const pool = stable.length > 0 ? stable : versions;
  return pool.reduce<string | null>((max, v) => (max === null || compareIn(ecosystem, v, max) > 0 ? v : max), null);
}
