// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check, Go: the publish dates of the releases a range check names.
 *
 * The Go proxy's version list carries no dates; a release's date comes from its own `.info`, read
 * for the versions being judged only. A release with no date read counted as past the release-age
 * hold, so a constraint could name a release inside the hold as its pick: `{Go,
 * github.com/aws/aws-sdk-go-v2/service/s3, "v1"}` said "Pin exactly v1.117.0" for a release 41 hours
 * old, while dependency_check on v1.117.0 alone said `wait` (fix round a1201, B1). npm, crates.io
 * and PyPI list every release's date in the document already read; Go is the one registry where a
 * pick can be undated.
 *
 * Here every release a range check names (smallest, smallest above `from`, newest, newest outside
 * the range) is dated, with the newest safe releases below the newest pick, and the check is made
 * again, until no named release is undated or the rounds run out. A release whose date could still
 * not be read is said so in the range check (`too_new_note`), never passed off as settled.
 */

import type { PackageReleaseIndex, ReleaseMetadataSource } from "../live/release-metadata.js";
import { compareIn, type RangeCheck } from "./dependency-check-versions.js";

/** Rounds of `.info` reads per range check: each names the picks the dates read so far leave. */
const GO_DATE_ROUNDS = 3;
/** `.info` reads per round (go-releases.ts MAX_INFO_READS reads at most this many per getReleases). */
const GO_DATES_PER_ROUND = 6;

/** The releases a range check names (smallest, smallest above `from`, newest, newest outside the range). */
export function namedPicks(rc: RangeCheck): string[] {
  return [...new Set([rc.smallest_safe_in_range, rc.smallest_safe_upgrade, rc.newest_safe_in_range, rc.newest_safe_outside_range].filter((v): v is string => typeof v === "string"))];
}

/** The undated releases of `index` among the picks of `rc` and the newest safe ones below its newest pick, picks first. */
function undatedOf(index: PackageReleaseIndex, rc: RangeCheck): string[] {
  const below = [...rc.safe_versions].sort((a, b) => compareIn("Go", b, a));
  return [...new Set([...namedPicks(rc), ...below])].filter((v) => index.releases[v] !== undefined && !index.releases[v].publishedAt);
}

/**
 * Read the dates of the releases `check()` names into `index` (a shared index: a date is a fact
 * about the release), making the check again after each round. Returns the last check, and the
 * named releases whose date could not be read (empty when every one is dated).
 */
export async function dateGoPicks<T extends { rangeCheck?: RangeCheck }>(
  go: ReleaseMetadataSource,
  module: string,
  index: PackageReleaseIndex,
  check: () => T,
): Promise<{ result: T; undated: string[] }> {
  let result = check();
  for (let round = 0; round < GO_DATE_ROUNDS; round++) {
    const rc = result.rangeCheck;
    if (!rc) return { result, undated: [] };
    const undated = undatedOf(index, rc).slice(0, GO_DATES_PER_ROUND);
    if (undated.length === 0) return { result, undated: [] };
    if ((await readDates(go, module, index, undated)) === 0) break;
    result = check();
  }
  const rc = result.rangeCheck;
  return { result, undated: rc ? namedPicks(rc).filter((v) => index.releases[v] !== undefined && !index.releases[v].publishedAt) : [] };
}

/** Read the dates of `versions` into `index`; how many were dated. */
async function readDates(go: ReleaseMetadataSource, module: string, index: PackageReleaseIndex, versions: string[]): Promise<number> {
  const read = await go.getReleases(module, versions);
  if (read.status !== "ok") return 0;
  let dated = 0;
  for (const v of versions) {
    const at = read.data.releases[v]?.publishedAt;
    if (at && index.releases[v]) {
      // The commit time rides with a date that is the proxy's stored time (go-releases.ts).
      const committedAt = read.data.releases[v]?.committedAt;
      index.releases[v] = { ...index.releases[v], publishedAt: at, ...(committedAt ? { committedAt } : {}) };
      dated++;
    }
  }
  return dated;
}

/** Rounds of `.info` reads for the releases the release-age hold's ruling weighs: a date read can change which those are. */
const HOLD_DATE_ROUNDS = 2;

/**
 * Read the dates of the releases `wanted()` names (dependency-check-versions.ts holdDatesWanted: those
 * that may take a young release's place, and the newest few beside it) into `index`, asking again
 * after each round, since a release found past the hold can establish the line and so change which
 * are weighed. A release whose date could not be read stays undated: unknown to the ruling.
 */
export async function dateGoReleases(go: ReleaseMetadataSource, module: string, index: PackageReleaseIndex, wanted: () => string[]): Promise<void> {
  for (let round = 0; round < HOLD_DATE_ROUNDS; round++) {
    const undated = wanted()
      .filter((v) => index.releases[v] !== undefined && !index.releases[v].publishedAt)
      .slice(0, GO_DATES_PER_ROUND);
    if (undated.length === 0 || (await readDates(go, module, index, undated)) === 0) return;
  }
}

/** The range check said to name releases whose publish date was not read (never passed off as settled). */
export function noteUndatedPicks(rc: RangeCheck, undated: string[]): void {
  if (undated.length === 0) return;
  rc.age_unread = [...new Set([...(rc.age_unread ?? []), ...undated])];
  const words = undatedWords(undated);
  rc.too_new_note = rc.too_new_note ? `${rc.too_new_note}; ${words}` : words;
}

/** What is said of named releases whose publish date was not read. */
export function undatedWords(undated: string[]): string {
  const list = undated.join(", ");
  return `the Go proxy gave no publish date for ${list} in this call, so whether ${undated.length === 1 ? "it is" : "they are"} inside the 3-day release hold was not checked: check ${undated.length === 1 ? "it" : "each"} with dependency_check before writing ${undated.length === 1 ? "it" : "them"}`;
}
