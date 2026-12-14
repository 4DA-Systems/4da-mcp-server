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
 * the host's offset from both sides, and the host is called ahead only when every recent reading
 * puts it ahead even at `Date + Age`, behind only when every one puts it behind even at `Date`:
 * one stale `Date` from a cache that sends no `Age` cannot make a correct clock look wrong.
 *
 * A reading stands for as long as the host's clock has not been set since: the wall clock and the
 * monotonic clock have moved together (after a correction, or a suspend the monotonic clock does
 * not count, the old readings are dropped and the next answers are read afresh).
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

/** Keep what one response says of the time (no-op for other hosts and for an answer without a readable `Date`). */
export function noteServerClock(host: string, headers: { get(name: string): string | null } | null | undefined, wall = Date.now(), mono = performance.now()): void {
  if (!CLOCK_HOSTS.has(host) || typeof headers?.get !== "function") return;
  const date = Date.parse(headers.get("date") ?? "");
  if (!Number.isFinite(date)) return;
  const age = /^\d{1,9}$/.exec((headers.get("age") ?? "").trim());
  readings.push({ low: wall - (date + (age ? Number(age[0]) * 1000 : 0)), high: wall - date, wall, mono, host });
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

/** How far this host's clock is from the registries', when their recent answers agree that it is more than the tolerance; else null. */
export function hostClockSkew(wall = Date.now(), mono = performance.now()): HostClockSkew | null {
  const valid = readings.filter((r) => Math.abs(wall - r.wall - (mono - r.mono)) <= STEP_MS);
  if (valid.length === 0) return null;
  const host = valid[valid.length - 1].host;
  const ahead = valid.reduce((least, r) => Math.min(least, r.low), Number.POSITIVE_INFINITY);
  if (ahead > CLOCK_TOLERANCE_MS) return { direction: "ahead", ms: ahead, host };
  const behind = valid.reduce((least, r) => Math.min(least, -r.high), Number.POSITIVE_INFINITY);
  if (behind > CLOCK_TOLERANCE_MS) return { direction: "behind", ms: behind, host };
  return null;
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
}
