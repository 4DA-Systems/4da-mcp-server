// SPDX-License-Identifier: Apache-2.0
/**
 * What the registries' own answers say about this host's clock.
 *
 * A release's age is the host's "now" minus the registry's publish time, so a wrong host clock
 * makes the release-age hold wrong and its sentence false: on a host 10 days ahead, releases 0.6
 * days old were "published 10.6 days ago" and answered proceed; on one 400 days behind they were
 * "published -396.3 days ago" (audit 2026-12-14, m3). The second is visible in the publish time
 * itself (dependency-check-signals.ts releaseAgeSignal). The first is not: nothing in a publish
 * time says the host is ahead. The answers already received do: every HTTP response carries the
 * time its server sent it (`Date`).
 *
 * No request is made for this. `fetchWithTimeout` hands each response's headers here, and only the
 * hosts this server reads release and advisory facts from are listened to (a loopback embedding
 * server's clock is this host's own).
 *
 * How a reading is taken: the true time at the server lies between `Date` and `Date + Age`. A
 * cache that follows RFC 9111 forwards the origin's `Date` and adds `Age` (proxy.golang.org: a
 * `Date` 74 minutes old with `Age: 4422`); others stamp `Date` at delivery and send `Age` as well
 * (registry.npmjs.org, index.crates.io; all three read on 2026-12-14). So each response bounds
 * the host's offset from both sides.
 *
 * The two sides are not equally firm. A `Date` is never later than the moment the answer was
 * sent, so "host minus `Date`" is at most how far the host is ahead, whatever a cache did: the
 * smallest of those over the recent readings is a firm upper bound, and one fresh answer puts it
 * near the truth. "Host minus (`Date + Age`)" is at least how far the host is ahead only for a
 * cache that counts `Age` honestly; the largest of those is the best lower bound.
 *
 * Ahead: the upper bound is over the tolerance (every recent `Date` is that far behind the host),
 * and so is the best lower bound, capped at the upper one. Until the review of 2026-12-15 (R5) it
 * was the smallest lower bound instead, so one answer with a large `Age` (a cached PyPI or Go
 * proxy answer hours or days old, or any header a cache got wrong) hid a host clock 10 days ahead
 * for as long as it stayed among the last readings: the miss that lets a release inside the hold
 * answer proceed. Capping `Age` was not the fix: an honest `Age` of days exists, and beside it a
 * capped one calls a right clock wrong.
 *
 * What that costs: a right clock is called ahead when every one of the last readings carries a
 * `Date` more than the tolerance old and at least one of them has no `Age` to account for it (or
 * understates it). Before, every one of them had to lack it. With only such readings the two
 * cases cannot be told apart from the headers (a cache replaying an old `Date` with no `Age`
 * reads exactly as a host that far ahead; review R4), and the wrong call there is the safe one:
 * an age that is not judged answers unknown, never proceed. One fresh answer among the last
 * readings ends it, as before.
 *
 * Behind: only when every recent reading puts the host behind even at `Date`. A missed "behind"
 * makes releases look younger, which holds them; it cannot clear one.
 *
 * `Date` is read as RFC 9110 writes it, in UTC (`readHttpDate`): the fixed form every server
 * sends, and the old asctime form, which carries no zone and is UTC by definition. `Date.parse`
 * read that one as this host's local time, a clock "wrong" by the host's UTC offset (R6). Anything
 * else (the two-digit-year RFC 850 form, an ISO string, a number) is no reading.
 *
 * A reading stands for as long as the host's clock has not been set since: the wall clock and the
 * monotonic clock have moved together (after a correction, or a suspend the monotonic clock does
 * not count, the old readings are dropped and the next answers are read afresh).
 *
 * What a clock that is off still lets an answer say (2026-12-17). With the host's clock off, no
 * age can be measured, and up to 6.7.2 none was judged: every dated release answered unknown, a
 * release published years ago included, and on a VM or WSL2 clock that fell hours behind after
 * sleep every install was held until the clock was set. The firm side of a reading proves more
 * than that the clock is off: the host is at most "host minus `Date`" ahead, so the host's time
 * minus that is a moment that has certainly passed (`registriesNowAtLeast`), and a release whose
 * age counted from that moment is past the hold is past it whichever clock is right
 * (`provablyPastHold`). One `Date` alone is not taken for this: a server whose own clock runs
 * ahead would prove an age that is not there. Two different hosts must agree within the tolerance
 * at the firm end, and the less favourable of the two is used. Each host's firmest reading is kept
 * for this beside the last 8 of any host: a call ends with many answers of one host (a package's
 * advisory records from OSV.dev, the first-publish dates of new dependencies from the registry),
 * and with only the last 8 the other host's answer was gone when the call's answers were written.
 */

import { performance } from "node:perf_hooks";

/** A host clock within this of the registries' is not called wrong, and a publish time this far after "now" is no clock problem. */
export const CLOCK_TOLERANCE_MS = 3_600_000;

/** The hosts whose `Date` is listened to: the public registries and OSV.dev. A mirror's is not (no reading, no claim). */
const CLOCK_HOSTS = new Set(["registry.npmjs.org", "api.npmjs.org", "pypi.org", "crates.io", "index.crates.io", "proxy.golang.org", "api.osv.dev"]);
const KEPT = 8;
/** The wall and monotonic clocks may drift apart this much between a reading and its use; more is a clock that was set. */
const STEP_MS = 60_000;

interface Reading {
  /** Host minus server, at least (the server's time taken as `Date + Age`). */
  low: number;
  /** Host minus server, at most (the server's time taken as `Date`). */
  high: number;
  wall: number;
  mono: number;
  host: string;
}

const readings: Reading[] = [];
/**
 * Each host's firmest reading (its smallest "host minus `Date`") since the host's clock was last set,
 * kept beside the last KEPT of any host. A call that ends with many answers of one host (the
 * advisory records of a package, the first-publish dates of new dependencies) has only that host
 * among the last KEPT, and the time two hosts prove (registriesNowAtLeast) needs the other's too.
 */
const firmestOf = new Map<string, Reading>();

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const DAY_NAME = "(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)";
/** IMF-fixdate: "Sun, 06 Nov 1994 08:49:37 GMT". */
const IMF_FIXDATE = new RegExp(`^${DAY_NAME}, (\\d{2}) (${MONTHS.join("|")}) (\\d{4}) (\\d{2}):(\\d{2}):(\\d{2}) GMT$`);
/** asctime: "Sun Nov  6 08:49:37 1994" (no zone: UTC). */
const ASCTIME = new RegExp(`^${DAY_NAME} (${MONTHS.join("|")}) ( \\d|\\d{2}) (\\d{2}):(\\d{2}):(\\d{2}) (\\d{4})$`);

/** An HTTP `Date` as epoch milliseconds, read in UTC; null for anything that is not one of the two forms above or names no real moment. */
export function readHttpDate(value: string | null | undefined): number | null {
  const text = (value ?? "").trim();
  const imf = IMF_FIXDATE.exec(text);
  const asc = imf ? null : ASCTIME.exec(text);
  const parts = imf ? [imf[3], imf[2], imf[1], imf[4], imf[5], imf[6]] : asc ? [asc[6], asc[1], asc[2], asc[3], asc[4], asc[5]] : null;
  if (!parts) return null;
  const [year, month, day, hour, minute, second] = [Number(parts[0]), MONTHS.indexOf(parts[1]), Number(parts[2]), Number(parts[3]), Number(parts[4]), Number(parts[5])];
  // A leap second (":60") is the second after it; a day the month does not have is no date.
  if (hour > 23 || minute > 59 || second > 60) return null;
  const at = Date.UTC(year, month, day, hour, minute, second);
  const back = new Date(at - (second === 60 ? 1000 : 0));
  return back.getUTCFullYear() === year && back.getUTCMonth() === month && back.getUTCDate() === day ? at : null;
}

/** Keep what one response says of the time (no-op for other hosts and for an answer without a readable `Date`). */
export function noteServerClock(host: string, headers: { get(name: string): string | null } | null | undefined, wall = Date.now(), mono = performance.now()): void {
  if (!CLOCK_HOSTS.has(host) || typeof headers?.get !== "function") return;
  const date = readHttpDate(headers.get("date"));
  if (date === null) return;
  const age = /^\d{1,9}$/.exec((headers.get("age") ?? "").trim());
  readings.push({ low: wall - (date + (age ? Number(age[0]) * 1000 : 0)), high: wall - date, wall, mono, host });
  const reading = readings[readings.length - 1];
  const kept = firmestOf.get(host);
  // Replaced by a firmer one, and by any one once the clock was set since it was taken.
  if (!kept || reading.high < kept.high || Math.abs(wall - kept.wall - (mono - kept.mono)) > STEP_MS) firmestOf.set(host, reading);
  if (readings.length > KEPT) readings.shift();
}

export interface HostClockSkew {
  /** The host's clock against the registries'. */
  direction: "ahead" | "behind";
  /** By at least this much. */
  ms: number;
  /** The host whose answer was read last. */
  host: string;
}

/** The readings taken since the host's clock was last set. */
function validReadings(wall: number, mono: number): Reading[] {
  return readings.filter((r) => Math.abs(wall - r.wall - (mono - r.mono)) <= STEP_MS);
}

/** How far this host's clock is from the registries', when their recent answers agree that it is more than the tolerance; else null. */
export function hostClockSkew(wall = Date.now(), mono = performance.now()): HostClockSkew | null {
  const valid = validReadings(wall, mono);
  if (valid.length === 0) return null;
  const host = valid[valid.length - 1].host;
  // At most this far ahead (firm), and at least this far by the reading that bounds it best.
  const atMost = valid.reduce((least, r) => Math.min(least, r.high), Number.POSITIVE_INFINITY);
  const ahead = Math.min(atMost, valid.reduce((most, r) => Math.max(most, r.low), Number.NEGATIVE_INFINITY));
  if (ahead > CLOCK_TOLERANCE_MS) return { direction: "ahead", ms: ahead, host };
  const behind = valid.reduce((least, r) => Math.min(least, -r.high), Number.POSITIVE_INFINITY);
  if (behind > CLOCK_TOLERANCE_MS) return { direction: "behind", ms: behind, host };
  return null;
}

/**
 * The latest moment the registries' own answers prove has already passed when this host's clock
 * reads `hostNow` (epoch ms), or null when they prove none.
 *
 * Each host's firmest recent reading is its smallest "host minus `Date`": the host is at most that
 * far ahead (negative: at least that far behind). The two hosts with the smallest must be within
 * the tolerance of each other, and the larger of the two is the one used, so the moment is the
 * earlier of the two they prove. With one host, or two that disagree, nothing is proven.
 */
export function registriesNowAtLeast(hostNow: number, wall = Date.now(), mono = performance.now()): number | null {
  const firmest = new Map<string, number>();
  const stillValid = [...firmestOf.values()].filter((r) => Math.abs(wall - r.wall - (mono - r.mono)) <= STEP_MS);
  for (const r of [...validReadings(wall, mono), ...stillValid]) firmest.set(r.host, Math.min(firmest.get(r.host) ?? Number.POSITIVE_INFINITY, r.high));
  const [least, next] = [...firmest.values()].sort((a, b) => a - b);
  if (next === undefined || next - least > CLOCK_TOLERANCE_MS) return null;
  return hostNow - next;
}

/**
 * Whether a release published at `publishedAt` (epoch ms) is past a hold of `holdDays` whichever
 * clock is right: its age counted from `registriesNow` (registriesNowAtLeast) is the hold and the
 * clock tolerance or more. The tolerance is the margin for what a reading cannot show: a registry
 * clock a little ahead, and the minute the host's clock may move between a reading and its use.
 */
export function provablyPastHold(publishedAt: number, registriesNow: number | null, holdDays: number): boolean {
  return registriesNow !== null && registriesNow - publishedAt >= holdDays * 86_400_000 + CLOCK_TOLERANCE_MS;
}

/** "396.3 days", "1 day", "2.5 hours": how far off a clock is, as an answer says it. */
export function clockSpanWords(ms: number): string {
  const days = Math.round((ms / 86_400_000) * 10) / 10;
  if (days >= 1) return `${days} day${days === 1 ? "" : "s"}`;
  const hours = Math.round((ms / 3_600_000) * 10) / 10;
  return `${hours} hour${hours === 1 ? "" : "s"}`;
}

/** "this host's clock (2026-12-24T00:00:00.000Z) is about 10 days ahead of the time the registries' own answers carried (their Date header; api.osv.dev last)": a skew, as a clause of an answer. `now` is the host's time as the answer writes it. */
export function clockSkewWords(clock: HostClockSkew, now: string): string {
  return `this host's clock (${now}) is about ${clockSpanWords(clock.ms)} ${clock.direction === "ahead" ? "ahead of" : "behind"} the time the registries' own answers carried (their Date header; ${clock.host} last)`;
}

/** Forget every reading (tests). */
export function clearHostClock(): void {
  readings.length = 0;
  firmestOf.clear();
}
