// SPDX-License-Identifier: Apache-2.0
/**
 * A reading of the registries' time, asked for when this server holds none.
 *
 * live/host-clock.ts reads the `Date` of every answer the registries and OSV.dev send, and no age
 * is judged from a host clock those answers put more than an hour off. That is only as good as the
 * answers held. A process that answers wholly from the local cache has made no request and holds
 * none, and it judged every age from the host's clock: on a host 10 days ahead the first server
 * process answered unknown for four releases 1 to 2 days old (their lookups carried the time), and
 * a second process on the same cache, 440 ms and no request later, answered proceed for three of
 * them, "published 11 days ago" (audit 2026-12-19, on 6.7.2 and on the 6.7.3 candidate). Each new
 * session, each reconnect and each sibling terminal is such a process, and the guard hook releases
 * an install on that proceed.
 *
 * So before an age is judged, a server that holds no reading asks for one: a HEAD request with no
 * package name to the registry of the call's ecosystem and to OSV.dev, the two hosts the call's own
 * lookups would have gone to. Any answer carries a `Date` (the status does not matter), and
 * `fetchWithTimeout` hands it to host-clock.ts like any other. When none of them answers, the
 * clock is `unverified` (noteClockUnverified) and no age is judged from it: unknown, as under a
 * clock known to be off, with the reason said. A cached answer is not made current by a clock
 * nobody could check.
 *
 * Also asked: when the clock reads off and only one host's answer is held, the second host, since
 * the time two hosts prove (registriesNowAtLeast) is what still lets a release years old answer.
 *
 * What it costs: two requests when a call is answered from the cache and the last answer read is
 * more than a quarter of an hour old (a reading stands that long: host-clock.ts READING_STANDS_MS),
 * or the host's clock was set or the machine woke since (the old readings are dropped then). A
 * call whose lookups went to the network has its readings from them and asks nothing.
 *
 * It is the server that turns this on (main.ts). A caller that builds the live layer itself (the
 * test suite, with registry stand-ins that carry no `Date`) is left as it was: no reading, no claim.
 */

import { performance } from "node:perf_hooks";

import { isOfflineMode } from "../env-flags.js";
import { CRATES_USER_AGENT } from "./crates-versions.js";
import { clockReadingHosts, clockReadingSources, clockSourceOf, hostClockSkew, noteClockUnverified } from "./host-clock.js";
import { fetchWithTimeout } from "./http-utils.js";

/** The registry host whose time is asked for, by ecosystem. */
const REGISTRY_HOST: Readonly<Record<string, string>> = {
  npm: "registry.npmjs.org",
  PyPI: "pypi.org",
  "crates.io": "crates.io",
  Go: "proxy.golang.org",
};
const OSV_HOST = "api.osv.dev";

/**
 * What is asked of each host: an address that names no package, answered fresh (a `Date` stamped
 * at delivery; all read on 2026-12-19). HEAD: only the headers are wanted.
 */
const TIME_URL: Readonly<Record<string, string>> = {
  "registry.npmjs.org": "https://registry.npmjs.org/-/ping",
  "pypi.org": "https://pypi.org/stats/",
  "crates.io": "https://crates.io/api/v1/site_metadata",
  "proxy.golang.org": "https://proxy.golang.org/",
  "api.osv.dev": "https://api.osv.dev/",
};
/** crates.io asks API clients for a descriptive User-Agent (crates-versions.ts); the same one goes to every host. */
const USER_AGENT = CRATES_USER_AGENT;

/** One request waits this long at most. */
export const CLOCK_CHECK_TIMEOUT_MS = 4_000;
/** A host that did not answer is not asked again for this long. */
const RETRY_AFTER_MS = 30_000;
/** A reading must stand this much longer to count as held: longer than a call runs. */
const READING_MARGIN_MS = 30_000;
/** At most this many hosts are asked in one go. */
const MAX_HOSTS = 3;

let enabled = false;
/** The request to each host that is under way, with the wait it was given. */
const inFlight = new Map<string, { request: Promise<void>; timeoutMs: number }>();
const failedAt = new Map<string, number>();

/** Turn the check on (the server, at start) or off (tests restore the state they found). */
export function enableRegistryClockCheck(on = true): void {
  enabled = on;
}

/** Whether the check is on (tests). */
export function registryClockCheckEnabled(): boolean {
  return enabled;
}

/** Forget what was asked and what failed (tests). */
export function resetRegistryClockCheck(): void {
  inFlight.clear();
  failedAt.clear();
}

/**
 * Ask `host` for the time once; concurrent callers share the request. Never rejects.
 *
 * A caller that can wait longer than the request under way was given does not inherit its cut: a
 * call with 4 seconds that joined one started by a call nearly out of time (250 ms) ended with an
 * unverified clock, every dated release unknown, while the host answered in 1.2 s (independent
 * review, 2026-12-20). When that request ends with no answer of the host, it asks again with what
 * is left of its own wait.
 *
 * And a caller with less time than the request under way does not wait for the whole of it: a call
 * with 250 ms left that joined a 4-second request waited 3,016 ms, past its own budget (review 4,
 * F8). It waits for that request or its own wait, whichever ends first; the request goes on for the
 * caller that started it.
 */
function ask(host: string, timeoutMs: number, mono: number): Promise<void> {
  const running = inFlight.get(host);
  if (running) {
    if (running.timeoutMs >= timeoutMs) return withinOwnWait(running.request, timeoutMs);
    const joined = performance.now();
    return running.request.then(() => {
      const left = timeoutMs - (performance.now() - joined);
      return clockReadingHosts().has(host) || left <= 0 ? undefined : ask(host, left, mono);
    });
  }
  const request = (async () => {
    try {
      const response = await fetchWithTimeout(TIME_URL[host], { method: "HEAD", headers: { "User-Agent": USER_AGENT } }, timeoutMs);
      // Only the headers were wanted, and fetchWithTimeout has read them (host-clock.ts noteServerClock).
      void response.body?.cancel().catch(() => undefined);
      failedAt.delete(host);
    } catch {
      // Remembered only when the host had its whole wait: a request cut short by a call that was
      // nearly out of time says nothing of the host, and remembering it left the clock unverified
      // for every call of the next 30 seconds (independent review, 2026-12-19).
      if (timeoutMs >= CLOCK_CHECK_TIMEOUT_MS) failedAt.set(host, mono);
    } finally {
      inFlight.delete(host);
    }
  })();
  inFlight.set(host, { request, timeoutMs });
  return request;
}

/** `request`, or `waitMs` if that ends first. Never rejects (`request` never does), and leaves no timer behind. */
function withinOwnWait(request: Promise<void>, waitMs: number): Promise<void> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const own = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, waitMs);
    timer.unref?.();
  });
  return Promise.race([request, own]).finally(() => clearTimeout(timer));
}

/**
 * Before an age is judged for packages of `ecosystems`: when this server holds no reading of the
 * registries' time, or holds one host's and it puts the clock off, ask for it (see the head of
 * this file). Returns when the answers are in or the wait is over; it never throws and never
 * rejects. `budgetMs` caps the wait (the call's remaining budget).
 *
 * A no-op unless the server turned it on, and under FOURDA_OFFLINE (no request is made there, and
 * nothing is said of the clock).
 */
export async function ensureRegistryClock(ecosystems: Iterable<string>, budgetMs: number = CLOCK_CHECK_TIMEOUT_MS, mono: number = performance.now()): Promise<void> {
  if (!enabled || isOfflineMode()) return;
  // The sources of the time held: two names of one operator are one (host-clock.ts clockSourceOf).
  // Held for the pass that follows, not only now: a reading about to run out (READING_STANDS_MS) is
  // gone by the time the verdict reads the clock, and the age was then judged from the host's.
  const held = clockReadingSources(Date.now() + READING_MARGIN_MS, performance.now() + READING_MARGIN_MS);
  // One reading that finds the clock right is enough; a clock that reads off needs two sources to prove any time.
  if (held.size >= 2 || (held.size === 1 && hostClockSkew() === null)) return;
  const wanted = [...new Set([...[...ecosystems].map((e) => REGISTRY_HOST[e]).filter((h): h is string => h !== undefined), OSV_HOST])].filter((h) => !held.has(clockSourceOf(h)));
  // The registries of the call first, OSV.dev always among them.
  const hosts = [...wanted.filter((h) => h !== OSV_HOST).slice(0, MAX_HOSTS - 1), ...(wanted.includes(OSV_HOST) ? [OSV_HOST] : [])];
  const timeoutMs = Math.max(250, Math.min(CLOCK_CHECK_TIMEOUT_MS, Number.isFinite(budgetMs) ? budgetMs : CLOCK_CHECK_TIMEOUT_MS));
  const asked = hosts.filter((h) => inFlight.has(h) || mono - (failedAt.get(h) ?? Number.NEGATIVE_INFINITY) >= RETRY_AFTER_MS);
  // Over as soon as one answer finds the clock right; a clock that reads off waits for every host (two prove a time).
  await new Promise<void>((resolve) => {
    let left = asked.length;
    if (left === 0) resolve();
    for (const h of asked) {
      void ask(h, timeoutMs, mono).then(() => {
        left -= 1;
        if (left === 0 || (clockReadingHosts().size > 0 && hostClockSkew() === null)) resolve();
      });
    }
  });
  // None answered, now or a moment ago: the clock was not checked, and nothing is judged from it.
  // Asked of the readings as they will stand when the pass reads the clock (the margin above), not as
  // they stand this instant: a reading about to lapse, asked again in vain, must leave the note behind.
  if (hosts.length > 0 && clockReadingSources(Date.now() + READING_MARGIN_MS, performance.now() + READING_MARGIN_MS).size === 0) {
    noteClockUnverified(hosts, Date.now(), performance.now(), READING_MARGIN_MS);
  }
}
