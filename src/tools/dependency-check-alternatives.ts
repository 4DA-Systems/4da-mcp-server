// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, the safe alternatives of a pass (dependency-check.ts checkPass): for an exact
 * `to` that is affected, the safe releases on its own line; for a Go pick, the affected minimums its
 * go.mod requires; for crates.io and PyPI, a clean release outside the range once what it requires
 * has been examined; for npm, what stands in the way when nothing in range is safe.
 */

import type { AdvisoryFacts, CheckItem } from "./dependency-check-signals.js";
import { checkRangeFacts, compareIn, holdDatesWanted, isPrereleaseIn, lineOf, ownSafeInRange, standInCandidates, type HoldFacts } from "./dependency-check-versions.js";
import { dateGoPicks, dateGoReleases, namedPicks, noteUndatedPicks } from "./dependency-check-godates.js";
import { adviseNoSafeRelease, judgedRangeCandidates as rangeCandidates, minimumsCaveat, offerRequirementCleanOutside } from "./dependency-check-held.js";
import { lacksProjectPython, pythonRangeFilter } from "./dependency-check-python.js";
import { installedNotJudged, lookupKey, yieldToEventLoop, type Resolved } from "./dependency-check-items.js";
import type { Lookups, PassContext } from "./dependency-check-lookups.js";
import { pickAges } from "./dependency-check-clock.js";
import { hasRealAdvisory } from "./dependency-check-batch.js";

/** The exact targets that get the safe releases on their own line, with the advisory lists that takes. */
export async function findAffectedExact(ctx: PassContext, lookups: Lookups, items: Resolved[], advisoriesFor: (item: CheckItem) => AdvisoryFacts): Promise<Resolved[]> {
  const { pythons, heldAffected, packageAdvisoryLists } = ctx;
  const { indexes, advisoryLists } = lookups;
  /** PyPI: an exact `to` that does not support every Python the project declares. */
  const lacksPython = (i: Resolved) => {
    const lookup = indexes.get(lookupKey(i));
    return lookup?.status === "ok" && lacksProjectPython(pythons.of(i), i.ecosystem, lookup.data.releases[i.to]);
  };
  // An exact `to` an advisory affects (its own, or one it holds), or that does not support the
  // project's Python: the safe releases on its own line.
  // Fix round a1201 (B4): an exact `to` held back for its age gets the same: the newest release on
  // its line past the hold with no known advisory is what to write instead (the constraint answer's
  // rule). `holdLine` marks it, so the line is shown only when the verdict is that wait.
  const heldForAge = (i: Resolved) => {
    const lookup = indexes.get(lookupKey(i));
    // Young by a clock nothing doubts: with the clock doubted, `to` answers unknown, not wait (releaseAgeSignal).
    return lookup?.status === "ok" && advisoriesFor(i).available && !hasRealAdvisory(advisoriesFor(i)) && pickAges(lookup.data, ctx.now).young(i.to);
  };
  const affectedExact = items.filter((i) => {
    if (i.unresolved || i.rangeCheck) return false;
    if ((advisoriesFor(i).available && hasRealAdvisory(advisoriesFor(i))) || heldAffected(i) || lacksPython(i)) return true;
    if (!heldForAge(i)) return false;
    i.holdLine = true;
    return true;
  });
  const moreLists = await packageAdvisoryLists(affectedExact.filter((i) => !advisoryLists.has(lookupKey(i))));
  for (const [k, v] of moreLists) advisoryLists.set(k, v);
  return affectedExact;
}

/**
 * crates.io: an exact `to` is read from the pages that hold its version (crates-versions.ts stops
 * paging there), so the release list is not every published release. Inside the hold the ruling
 * reads every one (dependency-check-hold.ts L2), so the whole list is read for it, and the answer is
 * the one a constraint over the same release gets, whatever another item of the call or an earlier
 * call read (review 6, R6-3: "=1.0.150" was let through where "1" waited). A list still read in part
 * (more pages than the reader reads) leaves the ruling not shown.
 */
async function readWholeListsForYoung(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<void> {
  const wanted = new Map<string, Resolved>();
  for (const item of items) {
    const lookup = lookups.indexes.get(lookupKey(item));
    if (item.ecosystem !== "crates.io" || lookup?.status !== "ok" || lookup.data.partial !== true) continue;
    if (pickAges(lookup.data, ctx.now).young(item.to)) wanted.set(lookupKey(item), item);
  }
  for (const [key, item] of wanted) {
    const whole = await ctx.sources["crates.io"].getReleases(item.package, []);
    if (whole.status === "ok" && whole.data.releases[item.to]) lookups.indexes.set(key, whole);
  }
}

/** The range check over each affected exact target's own line, what its candidates bring with them judged first. */
export async function checkSameLines(ctx: PassContext, lookups: Lookups, affectedExact: Resolved[], batchRead: (item: CheckItem) => boolean): Promise<void> {
  const { now, pythons, supportsPython, judgeOf, judgeAll } = ctx;
  const { indexes, advisoryLists } = lookups;
  await readWholeListsForYoung(ctx, lookups, affectedExact);
  const lines = affectedExact.flatMap((item) => {
    if (!batchRead(item)) return [];
    const lookup = indexes.get(lookupKey(item))!;
    const advisories = advisoryLists.get(lookupKey(item));
    const line = lineOf(item.ecosystem, item.to);
    return lookup.status === "ok" && advisories && line ? [{ item, index: lookup.data, advisories, line }] : [];
  });
  await judgeAll(
    lines
      .filter((l) => judgeOf(l.item.ecosystem) !== null)
      .map((l) => {
        const ages = pickAges(l.index, now);
        const python = pythonRangeFilter(pythons.of(l.item), l.item.ecosystem, l.index);
        // A young `to`, with or without `from`: the releases that may stand in for it (on its line, on
        // other lines below it, elsewhere when its line has no settled release) are examined too, so
        // the hold's ruling can tell one that holds an affected dependency `to` does not from one that
        // stands in (dependency-check-hold.ts). Go reads no requirement for this (its filter is null).
        const standIns =
          l.item.ecosystem === "Go"
            ? []
            : standInCandidates(
                { ecosystem: l.item.ecosystem, index: l.index, advisories: l.advisories, judged: l.item.to, from: l.item.from, young: ages.young, ageUnread: ages.unread, ...(python ? { python } : {}) },
                l.item.ecosystem === "PyPI" ? installedNotJudged(l.item) : null,
              );
        const inLine = rangeCandidates(
          l.item.ecosystem,
          ownSafeInRange({ ecosystem: l.item.ecosystem, index: l.index, range: l.line, advisories: l.advisories, allowPrerelease: isPrereleaseIn(l.item.ecosystem, l.item.to) }).filter(supportsPython(l.item, l.index)),
          (v) => !l.item.from || compareIn(l.item.ecosystem, v, l.item.from) > 0,
          installedNotJudged(l.item),
          (v) => !ages.young(v) && !ages.holdUnread(v),
        );
        return { ecosystem: l.item.ecosystem, pkg: l.item.package, versions: [...new Set([...inLine, ...standIns])] };
      }),
  );
  for (const { item, index, advisories, line } of lines) {
    await yieldToEventLoop();
    const filter = judgeOf(item.ecosystem)?.rangeFilter(item.package) ?? undefined;
    const python = pythonRangeFilter(pythons.of(item), item.ecosystem, index);
    // The safe releases on the line of a stable `to` are stable ones; of a prerelease `to`, prereleases too.
    // What the last check found about the release-age hold (the hold's ruling reads it).
    let facts: HoldFacts | null = null;
    const check = () => {
      // Read at each check: Go dates arrive between them (dateGoPicks).
      const ages = pickAges(index, now);
      const checked = checkRangeFacts({
        ecosystem: item.ecosystem,
        index,
        range: line,
        basis: "same_line",
        advisories,
        from: item.from,
        judged: item.to,
        allowPrerelease: isPrereleaseIn(item.ecosystem, item.to),
        ...(filter ? { held: filter } : {}),
        ...(python ? { python } : {}),
        young: ages.young,
        ageUnread: ages.unread,
        holdUnread: ages.holdUnread,
      });
      facts = checked.holdFacts;
      return checked.rangeCheck;
    };
    if (item.ecosystem !== "Go") {
      item.rangeCheck = check();
      item.holdFacts = facts;
      continue;
    }
    // Go: the releases that may take a young `to`'s place are dated first (the proxy's list has no
    // dates, and an undated release is never settled), then (a1201, B1) the releases the line names.
    const ages = pickAges(index, now);
    await dateGoReleases(ctx.sources.Go, item.package, index, () =>
      holdDatesWanted({ ecosystem: "Go", index, advisories, judged: item.to, from: item.from, young: ages.young, ageUnread: ages.unread }),
    );
    const { result, undated } = await dateGoPicks(ctx.sources.Go, item.package, index, () => ({ rangeCheck: check() }));
    noteUndatedPicks(result.rangeCheck, undated);
    item.rangeCheck = result.rangeCheck;
    item.holdFacts = facts;
  }
}

/** Go: the affected minimums a named pick's go.mod requires, said beside the pick. */
export async function caveatGoPicks(ctx: PassContext, items: Resolved[]): Promise<void> {
  const { judgeOf } = ctx;
  // Go: a named pick whose own go.mod requires an affected minimum stays a pick, and says so. `to`
  // itself is judged above, and its finding is in the verdict.
  const goJudge = judgeOf("Go");
  const goPicked = goJudge ? items.filter((i) => i.ecosystem === "Go" && i.rangeCheck) : [];
  const picksOf = (item: Resolved) => namedPicks(item.rangeCheck!).filter((v) => v !== item.to);
  if (goJudge && goPicked.length > 0) {
    await goJudge.judge(goPicked.map((item) => ({ pkg: item.package, versions: picksOf(item) })));
    for (const item of goPicked) {
      const caveats = picksOf(item).flatMap((v) => {
        const text = minimumsCaveat(v, goJudge.at(item.package, v));
        return text ? [[v, text] as const] : [];
      });
      if (caveats.length > 0) item.rangeCheck!.requirement_caveats = Object.fromEntries(caveats);
    }
  }
}

/** crates.io, PyPI: a clean release outside the range, named once what it requires has been examined. */
export async function offerCleanOutsideRanges(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<void> {
  const { now, supportsPython, judgeOf } = ctx;
  const { indexes, advisoryLists } = lookups;
  // crates.io, PyPI: an alternative outside the range is named only once what it requires has been examined.
  for (const item of items) {
    const lookup = indexes.get(lookupKey(item));
    const judge = item.ecosystem === "npm" || item.ecosystem === "Go" ? null : judgeOf(item.ecosystem);
    if (!judge || !item.rangeCheck || lookup?.status !== "ok") continue;
    await offerRequirementCleanOutside({
      judge,
      ecosystem: item.ecosystem,
      pkg: item.package,
      to: item.to,
      rc: item.rangeCheck,
      index: lookup.data,
      advisories: advisoryLists.get(lookupKey(item)),
      now,
      supported: supportsPython(item, lookup.data),
      installed: installedNotJudged(item),
    });
  }
}

/** npm: when nothing in range is safe, what stands in the way and how to clear it. */
export async function adviseNpmNoSafeRelease(ctx: PassContext, lookups: Lookups, items: Resolved[]): Promise<void> {
  const { now, fixSources, held } = ctx;
  const { indexes, advisoryLists } = lookups;
  // Nothing in range is safe: never point at a release years older when a low or moderate advisory on a
  // held dependency is what stands in the way; say which, and how to clear it (Y3, nx -> 13.2.4).
  const isNpm = (i: Resolved) => i.ecosystem === "npm" && !i.unresolved;
  for (const item of items.filter(isNpm)) {
    const lookup = indexes.get(lookupKey(item));
    if (!item.rangeCheck || lookup?.status !== "ok") continue;
    const advisories = advisoryLists.get(lookupKey(item));
    await adviseNoSafeRelease({ judge: held, pkg: item.package, to: item.to, rc: item.rangeCheck, index: lookup.data, advisories, sources: fixSources, now });
  }
}

