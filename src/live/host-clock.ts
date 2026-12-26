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
 *
 * No reading at all (2026-12-19). "No reading says the clock is off" is not "the clock is right":
 * a server process that answers wholly from the local cache has made no request, so it holds no
 * reading, and up to 6.7.2 it then judged every age from the host's clock. On a host 10 days ahead
 * the first process answered unknown for releases 1 to 2 days old, and a second process started a
 * moment later on the same cache answered proceed for the same releases ("published 11 days ago"),
 * which the guard hook then let install. The server now asks for the time when it holds no reading
 * (live/clock-check.ts: one request with no package name to a registry of the call and to OSV.dev),
 * and when none of them answers, the clock is `unverified`: a state of its own here, judged as a
 * clock that is off is (no age from it, nothing proven), and said as what it is.
 *
 * What a reading stands for (independent review, 2026-12-19). Three things let the proven moment
 * run ahead of the true time, each with a release inside the hold answering proceed:
 * - The host's clock set back while a call ran. The moment was "the call's `now` minus the offset",
 *   with `now` read before the step and the offset after it: 10 days late for a 10-day step. It is
 *   counted from the earlier of that `now` and the clock as it reads when asked
 *   (registriesNowAtLeast), and dependency_check runs a pass again when the clock was set under
 *   it (clockSetSince).
 * - A reading kept without end. A clock set is seen as the wall and monotonic clocks moving apart,
 *   and on Linux a correction that is slewed (chrony, after its first updates) moves both together:
 *   a reading taken 5 hours behind still stood 36 hours later, with the host slewed to 2 hours
 *   behind, and the moment was 3 hours late. Two hosts' stray `Date`s hours apart combined the same
 *   way. A reading now stands for READING_STANDS_MS and no longer; with none left, the time is
 *   asked for again (clock-check.ts).
 * - Two names of one operator read as two clocks: crates.io and index.crates.io answer every crates
 *   check, registry.npmjs.org and api.npmjs.org many npm ones. They count as one (clockSourceOf).
 */

import { performance } from "node:perf_hooks";

/** A host clock within this of the registries' is not called wrong, and a publish time this far after "now" is no clock problem. */
export const CLOCK_TOLERANCE_MS = 3_600_000;

/** The hosts whose `Date` is listened to: the public registries and OSV.dev. A mirror's is not (no reading, no claim). */
const CLOCK_HOSTS = new Set(["registry.npmjs.org", "api.npmjs.org", "pypi.org", "crates.io", "index.crates.io", "proxy.golang.org", "api.osv.dev"]);
const KEPT = 8;
/** The wall and monotonic clocks may drift apart this much between a reading and its use; more is a clock that was set. */
const STEP_MS = 60_000;
/**
 * A reading stands this long by the monotonic clock. A clock that is set shows as the two clocks
 * moving apart (STEP_MS); one that is slewed does not where the monotonic clock is slewed with it
 * (Linux), so a reading is not believed for longer than a slew can move the clock by much: at
 * chrony's fastest (1 second in 12) a quarter of an hour is 75 seconds.
 */
export const READING_STANDS_MS = 15 * 60_000;
/**
 * Host names one operator answers from share a clock, and count as one source of the time: two of
 * them agreeing proves no more than one. (proxy.golang.org and api.osv.dev are two services.)
 */
const SAME_SOURCE: Readonly<Record<string, string>> = { "api.npmjs.org": "registry.npmjs.org", "index.crates.io": "crates.io" };

/** The source of the time `host` stands for: itself, or the first name of its operator. */
export function clockSourceOf(host: string): string {
  return SAME_SOURCE[host] ?? host;
}

/** Whether a reading taken at (`wall`, `mono`) still stands at (`nowWall`, `nowMono`): the clock was not set since, and it is not too old. */
function stands(r: { wall: number; mono: number }, nowWall: number, nowMono: number): boolean {
  return Math.abs(nowWall - r.wall - (nowMono - r.mono)) <= STEP_MS && nowMono - r.mono <= READING_STANDS_MS;
}

/** Whether the host's clock was set since it read `wall` while the monotonic clock read `mono` (a pass judged across such a step counted its ages from a time that is no longer the host's). */
export function clockSetSince(wall: number, mono: number, nowWall = Date.now(), nowMono = performance.now()): boolean {
  return Math.abs(nowWall - wall - (nowMono - mono)) > STEP_MS;
}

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
/**
 * Set when the registries were asked for the time and none answered (live/clock-check.ts), with the
 * hosts asked; forgotten at the next reading. While it stands and no reading does, the clock is
 * `unverified` (hostClockSkew).
 */
let unverified: { hosts: Array<{ host: string; mono: number }> } | null = null;
/** A host asked longer ago than this is not named with the ones asked now (the items of one call ask within seconds of each other). */
const UNVERIFIED_NAMED_MS = 60_000;
/** "a", "a and b", "a, b and c". */
const hostList = (hosts: string[]) => (hosts.length <= 1 ? hosts.join("") : `${hosts.slice(0, -1).join(", ")} and ${hosts[hosts.length - 1]}`);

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
  unverified = null;
  const reading = readings[readings.length - 1];
  const kept = firmestOf.get(host);
  // Replaced by a firmer one, and by any one once the kept one no longer stands (the clock was set since, or it is too old).
  if (!kept || reading.high < kept.high || !stands(kept, wall, mono)) firmestOf.set(host, reading);
  if (readings.length > KEPT) readings.shift();
}

export interface HostClockSkew {
  /**
   * The host's clock against the registries'. `unverified`: no answer of theirs is held to check it
   * against, and none came when they were asked (noteClockUnverified): no age is judged from such a
   * clock either.
   */
  direction: "ahead" | "behind" | "unverified";
  /** By at least this much (0 when unverified: nothing was measured). */
  ms: number;
  /** The host whose answer was read last; when unverified, the hosts that were asked. */
  host: string;
}

/** What an answer's `host_clock` field carries (HostClockSkew.direction). */
export type HostClockState = HostClockSkew["direction"];

/** The readings that stand: taken since the host's clock was last set, and within READING_STANDS_MS. */
function validReadings(wall: number, mono: number): Reading[] {
  return readings.filter((r) => stands(r, wall, mono));
}

/** How far this host's clock is from the registries', when their recent answers agree that it is more than the tolerance; else null. */
export function hostClockSkew(wall = Date.now(), mono = performance.now()): HostClockSkew | null {
  const valid = validReadings(wall, mono);
  // No reading: nothing is said of the clock, unless the registries were asked for the time and none answered.
  if (valid.length === 0) return unverified ? { direction: "unverified", ms: 0, host: hostList(unverified.hosts.map((h) => h.host)) } : null;
  const host = valid[valid.length - 1].host;
  // At most this far ahead (firm), and at least this far by the reading that bounds it best.
  const atMost = valid.reduce((least, r) => Math.min(least, r.high), Number.POSITIVE_INFINITY);
  const ahead = Math.min(atMost, valid.reduce((most, r) => Math.max(most, r.low), Number.NEGATIVE_INFINITY));
  if (ahead > CLOCK_TOLERANCE_MS) return { direction: "ahead", ms: ahead, host };
  const behind = valid.reduce((least, r) => Math.min(least, -r.high), Number.POSITIVE_INFINITY);
  if (behind > CLOCK_TOLERANCE_MS) return { direction: "behind", ms: behind, host };
  return null;
}

/** The hosts whose answers are held as readings that stand. */
export function clockReadingHosts(wall = Date.now(), mono = performance.now()): Set<string> {
  return new Set(validReadings(wall, mono).map((r) => r.host));
}

/** The sources of the time those hosts stand for (clockSourceOf): two of them are what prove a time. */
export function clockReadingSources(wall = Date.now(), mono = performance.now()): Set<string> {
  return new Set(validReadings(wall, mono).map((r) => clockSourceOf(r.host)));
}

/** Whether `host`'s `Date` is listened to (CLOCK_HOSTS). */
export function isClockHost(host: string): boolean {
  return CLOCK_HOSTS.has(host);
}

/**
 * The registries were asked for the time and none of `hosts` answered (live/clock-check.ts). Not
 * kept while a reading is held that will still stand `marginMs` from now: with one, the clock is
 * what the reading says. A reading about to run out does not keep the note away: it was asked
 * again because it will not last the call, and when it lapses with no note the host's clock was
 * believed, on a host the same readings had just called 10 days ahead (independent review,
 * 2026-12-20). The note shows once no reading stands (hostClockSkew).
 */
export function noteClockUnverified(hosts: string[], wall = Date.now(), mono = performance.now(), marginMs = 0): void {
  if (validReadings(wall + marginMs, mono + marginMs).length > 0) return;
  // Calls of one answer run side by side and each asks its own registry: every host asked lately is named, once.
  const lately = (unverified?.hosts ?? []).filter((h) => mono - h.mono <= UNVERIFIED_NAMED_MS && !hosts.includes(h.host));
  unverified = { hosts: [...lately, ...hosts.map((host) => ({ host, mono }))] };
}

/**
 * The latest moment the registries' own answers prove has already passed when this host's clock
 * reads `hostNow` (epoch ms), or null when they prove none.
 *
 * Each source's firmest standing reading is its smallest "host minus `Date`": the host is at most
 * that far ahead (negative: at least that far behind). The two sources with the smallest must be
 * within the tolerance of each other, and the larger of the two is the one used, so the moment is
 * the earlier of the two they prove. With one source (clockSourceOf: two names of one operator are
 * one), or two that disagree, nothing is proven.
 *
 * The offset is the clock's as it reads now (`wall`), so it is taken off the earlier of `hostNow`
 * and `wall`: a `hostNow` read before the clock was set back is a time this clock never showed, and
 * taken off that, the moment lay in the future by the size of the step.
 */
export function registriesNowAtLeast(hostNow: number, wall = Date.now(), mono = performance.now()): number | null {
  const firmest = new Map<string, number>();
  const stillValid = [...firmestOf.values()].filter((r) => stands(r, wall, mono));
  for (const r of [...validReadings(wall, mono), ...stillValid]) {
    const source = clockSourceOf(r.host);
    firmest.set(source, Math.min(firmest.get(source) ?? Number.POSITIVE_INFINITY, r.high));
  }
  const [least, next] = [...firmest.values()].sort((a, b) => a - b);
  if (next === undefined || next - least > CLOCK_TOLERANCE_MS) return null;
  return Math.min(hostNow, wall) - next;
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
  if (clock.direction === "unverified") {
    return `this host's clock (${now}) could not be checked against the registries' time: this server holds no answer of theirs to read it from (what it used came from its local cache, or carried no Date header it reads), and ${clock.host} gave no time when asked for it`;
  }
  return `this host's clock (${now}) is about ${clockSpanWords(clock.ms)} ${clock.direction === "ahead" ? "ahead of" : "behind"} the time the registries' own answers carried (their Date header; ${clock.host} last)`;
}

/** "Set the host's clock and ask again", or for a clock that could not be checked, "Ask again when the registries answer with their time": what to do about `clock`, as an answer says it. */
export function clockRemedyWords(clock: HostClockSkew | null | undefined): string {
  return clock?.direction === "unverified" ? "Ask again when the registries answer with their time" : "Set the host's clock and ask again";
}

/** The same, inside a sentence. */
export function clockRemedyClause(clock: HostClockSkew | null | undefined): string {
  return clock?.direction === "unverified" ? "ask again when the registries answer with their time" : "set the host's clock and ask again";
}

/**
 * A clock offset in days: to one decimal, and to two where that would read 0. A clock is called off
 * from one hour, and 1 h to 1 h 12 min rounds to 0.0 days: `host_clock: "ahead"` beside
 * `host_clock_off_by_days: 0` (audit 2026-12-19). 65 minutes is 0.05.
 */
export function daysOff(ms: number): number {
  const days = ms / 86_400_000;
  return Math.round(days * 10) / 10 || Math.round(days * 100) / 100;
}

/** `host_clock_off_by_days` for `clock`: how far off (daysOff); absent for a clock that could not be checked (nothing was measured). */
export function clockOffByDays(clock: HostClockSkew): { host_clock_off_by_days?: number } {
  return clock.direction === "unverified" ? {} : { host_clock_off_by_days: daysOff(clock.ms) };
}

/** Forget every reading (tests). */
export function clearHostClock(): void {
  readings.length = 0;
  firmestOf.clear();
  unverified = null;
}
