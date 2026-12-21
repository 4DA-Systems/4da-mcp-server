// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-19 (audit of the 6.7.3 candidate, and of the published 6.7.2): "no reading says the host's
 * clock is off" was read as "the clock is right".
 *
 * live/host-clock.ts reads the registries' time off the answers they send. A server process that
 * answers wholly from its local cache has made no request and holds no reading, and it judged every
 * age from the host's clock. Against the real registries, on a host 10 days ahead: the first process
 * answered `unknown` for wrangler 4.176.0, stripe 17.2.0 and aws-sdk-ec2 1.291.0 (1.0 to 2.1 days
 * old); a second process on the same cache, 440 ms and no request later, answered `proceed` for all
 * three ("published 11 days ago"), and that proceed releases the guard hook. Every new session,
 * reconnect and sibling terminal is such a process.
 *
 * Now a server that holds no reading asks for one before an age is judged (live/clock-check.ts: a
 * HEAD request that names no package, to the registry of the call and to OSV.dev), and when none
 * answers the clock is `unverified`: no age is judged from it, and the answer says why and what to
 * do. It is the server that turns this on (main.ts); a caller that builds the live layer itself is
 * left as it was, which is what the rest of this suite relies on.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { CLOCK_CHECK_TIMEOUT_MS, enableRegistryClockCheck, ensureRegistryClock, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import {
  clearHostClock,
  clockOffByDays,
  clockReadingHosts,
  clockRemedyClause,
  clockRemedyWords,
  clockSkewWords,
  hostClockSkew,
  noteClockUnverified,
  noteServerClock,
  registriesNowAtLeast,
  type HostClockSkew,
} from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { commandHold, projectReleaseAgeHold, withReleaseAgeHolds, type HoldStep, type ReleaseAgeHold, type ReleaseTimes } from "../live/release-age.js";
import type { PackageReleaseIndex, ReleaseRecord } from "../live/release-metadata.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { nameCheckSignal } from "../tools/dependency-check-nearmiss.js";
import { pypiNameCheckSignal } from "../tools/dependency-check-nearmiss-pypi.js";
import { releaseAgeSignal, type Signal } from "../tools/dependency-check-signals.js";
import { releaseAgeSentence, runOrderReleaseAgeHolds } from "../tools/upgrade-plan-review.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const HOUR = 3_600_000;
const UNVERIFIED: HostClockSkew = { direction: "unverified", ms: 0, host: "registry.npmjs.org and api.osv.dev" };

/** The addresses asked for the time: none names a package. */
const TIME_URLS: Record<string, string> = {
  "registry.npmjs.org": "https://registry.npmjs.org/-/ping",
  "pypi.org": "https://pypi.org/stats/",
  "crates.io": "https://crates.io/api/v1/site_metadata",
  "proxy.golang.org": "https://proxy.golang.org/",
  "api.osv.dev": "https://api.osv.dev/",
};
const isTimeUrl = (url: string) => Object.values(TIME_URLS).includes(url);

/**
 * The stubbed registries (a1119-check-net.ts: their answers carry no `Date`, as a cache does), with
 * the time addresses answered apart: `timeOf(host)` is the registries' time that host answers with
 * (epoch ms), null for a host that does not answer, or a promise of either.
 */
function stubNetWithTime(net: Net, timeOf: (host: string) => number | null | Promise<number | null>): void {
  stubNet(net);
  const registries = globalThis.fetch;
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (!isTimeUrl(url)) return registries(input as string, init);
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      const t = await timeOf(new URL(url).host);
      if (t === null) throw new TypeError("fetch failed (simulated outage)");
      return new Response(null, { status: url === TIME_URLS["api.osv.dev"] ? 404 : 200, headers: { date: new Date(t).toUTCString() } });
    }),
  );
}
const timeRequests = (net: Net) => net.requests.filter((r) => isTimeUrl(r.split(" ")[1]));

let restore: () => void;
let checkWasOn: boolean;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  checkWasOn = registryClockCheckEnabled();
  clearHostClock();
  resetRegistryClockCheck();
  clearNpmDownloadsMemo();
});
afterEach(() => {
  vi.unstubAllGlobals();
  enableRegistryClockCheck(checkWasOn);
  clearHostClock();
  resetRegistryClockCheck();
});

describe("a clock no registry answer could check is a state of its own (host-clock.ts)", () => {
  const W = Date.parse("2026-12-19T00:00:00Z");
  const note = (host: string, serverTime: number, wall = W) => noteServerClock(host, new Headers({ date: new Date(serverTime).toUTCString() }), wall, 1000);

  it("no reading, and nobody was asked: nothing is said of the clock, as before", () => {
    expect(hostClockSkew(W, 1000)).toBeNull();
    expect(clockReadingHosts(W, 1000).size).toBe(0);
  });

  it("no reading, and the registries did not answer when asked: unverified, the hosts named, nothing proven", () => {
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "unverified", ms: 0, host: "registry.npmjs.org and api.osv.dev" });
    expect(registriesNowAtLeast(W, W, 1000)).toBeNull();
  });

  it("the next reading ends it: the clock is then what the reading says", () => {
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    note("pypi.org", W);
    expect(hostClockSkew(W, 1000)).toBeNull();
    clearHostClock();
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    note("pypi.org", W - 10 * DAY);
    expect(hostClockSkew(W, 1000)).toMatchObject({ direction: "ahead", ms: 10 * DAY });
    // And it does not come back when that reading is later dropped (the clock was set): nobody was asked since.
    expect(hostClockSkew(W + 5 * HOUR, 2000)).toBeNull();
  });

  it("with a reading held, a host that did not answer changes nothing", () => {
    note("pypi.org", W);
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    expect(hostClockSkew(W, 1000)).toBeNull();
    // Nor once that reading is dropped.
    expect(hostClockSkew(W + 5 * HOUR, 2000)).toBeNull();
  });

  it("a reading taken before the host's clock was set is no reading: asked then, and unanswered, the clock is unverified", () => {
    note("pypi.org", W);
    noteClockUnverified(["pypi.org", "api.osv.dev"], W + 5 * HOUR, 2000);
    expect(hostClockSkew(W + 5 * HOUR, 2000)).toMatchObject({ direction: "unverified", host: "pypi.org and api.osv.dev" });
  });

  it("the items of one call each ask their own registry: every host asked is named, once", () => {
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    noteClockUnverified(["pypi.org", "api.osv.dev"], W, 1000);
    noteClockUnverified(["proxy.golang.org", "api.osv.dev"], W, 1000);
    expect(hostClockSkew(W, 1000)!.host).toBe("registry.npmjs.org, pypi.org, proxy.golang.org and api.osv.dev");
    // A host asked more than a minute before is not named with the ones asked now.
    noteClockUnverified(["crates.io", "api.osv.dev"], W + 61_000, 1000 + 61_000);
    expect(hostClockSkew(W + 61_000, 1000 + 61_000)!.host).toBe("crates.io and api.osv.dev");
    clearHostClock();
    noteClockUnverified(["api.osv.dev"], W, 1000);
    expect(hostClockSkew(W, 1000)!.host).toBe("api.osv.dev");
    clearHostClock();
    expect(hostClockSkew(W, 1000)).toBeNull();
  });

  it("it is said as what it is: not checked, why, and what to do (never \"set the clock\", and no amount)", () => {
    expect(clockSkewWords(UNVERIFIED, "2026-12-19T00:00:00.000Z")).toBe(
      "this host's clock (2026-12-19T00:00:00.000Z) could not be checked against the registries' time: this server holds no answer of theirs to read it from (what it used came from its local cache, or carried no Date header it reads), and registry.npmjs.org and api.osv.dev gave no time when asked for it",
    );
    expect(clockRemedyWords(UNVERIFIED)).toBe("Ask again when the registries answer with their time");
    expect(clockRemedyClause(UNVERIFIED)).toBe("ask again when the registries answer with their time");
    expect(clockOffByDays(UNVERIFIED)).toEqual({});
    // A clock that is off keeps its words.
    const ahead: HostClockSkew = { direction: "ahead", ms: 10 * DAY, host: "pypi.org" };
    expect(clockRemedyWords(ahead)).toBe("Set the host's clock and ask again");
    expect(clockRemedyClause(ahead)).toBe("set the host's clock and ask again");
    expect(clockRemedyWords(null)).toBe("Set the host's clock and ask again");
    expect(clockOffByDays(ahead)).toEqual({ host_clock_off_by_days: 10 });
    expect(clockOffByDays({ direction: "behind", ms: 5 * HOUR, host: "pypi.org" })).toEqual({ host_clock_off_by_days: 0.2 });
  });
});

describe("the registries are asked for the time when no reading is held (clock-check.ts)", () => {
  const now = () => Date.now();

  it("off unless the server turned it on: nothing is asked, nothing is said of the clock", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck(false);
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual([]);
    expect(hostClockSkew()).toBeNull();
  });

  it("no reading: the call's registry and OSV.dev are asked, HEAD, at an address that names no package", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"]);
    expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
    await vi.waitFor(() => expect([...clockReadingHosts()].sort()).toEqual(["api.osv.dev", "registry.npmjs.org"]));
    expect(hostClockSkew()).toBeNull();
  });

  it("each ecosystem's own registry is the one asked", async () => {
    for (const [ecosystem, url] of [["PyPI", "https://pypi.org/stats/"], ["crates.io", "https://crates.io/api/v1/site_metadata"], ["Go", "https://proxy.golang.org/"]] as const) {
      clearHostClock();
      resetRegistryClockCheck();
      const net = emptyNet();
      stubNetWithTime(net, () => Date.now() - 10 * DAY);
      enableRegistryClockCheck();
      await ensureRegistryClock([ecosystem]);
      expect([...net.requests].sort(), ecosystem).toEqual(["HEAD https://api.osv.dev/", `HEAD ${url}`].sort());
      expect(hostClockSkew(), ecosystem).toMatchObject({ direction: "ahead" });
      vi.unstubAllGlobals();
    }
  });

  it("an ecosystem with no registry here, or none at all: OSV.dev alone; many ecosystems: three hosts at most, OSV.dev among them", async () => {
    const net = emptyNet();
    stubNetWithTime(net, () => null);
    enableRegistryClockCheck();
    await ensureRegistryClock(["RubyGems"]);
    expect(net.requests).toEqual(["HEAD https://api.osv.dev/"]);
    clearHostClock();
    resetRegistryClockCheck();
    net.requests.length = 0;
    await ensureRegistryClock(["npm", "PyPI", "crates.io", "Go", "npm"]);
    expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://pypi.org/stats/", "HEAD https://registry.npmjs.org/-/ping"]);
  });

  it("a reading that finds the clock right: nothing is asked", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck();
    noteServerClock("pypi.org", new Headers({ date: new Date().toUTCString() }));
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual([]);
  });

  it("one host's reading that puts the clock off: the others are asked, since two hosts prove a time", async () => {
    const net = emptyNet();
    const registriesNow = () => Date.now() + 5 * HOUR;
    stubNetWithTime(net, registriesNow);
    enableRegistryClockCheck();
    noteServerClock("registry.npmjs.org", new Headers({ date: new Date(registriesNow()).toUTCString() }));
    expect(registriesNowAtLeast(Date.now())).toBeNull();
    await ensureRegistryClock(["npm"]);
    // The host already read is not asked again.
    expect(net.requests).toEqual(["HEAD https://api.osv.dev/"]);
    expect(hostClockSkew()).toMatchObject({ direction: "behind" });
    expect(registriesNowAtLeast(Date.now())).not.toBeNull();
  });

  it("two hosts' readings: nothing is asked, whatever they say of the clock", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck();
    const late = new Headers({ date: new Date(Date.now() - 10 * DAY).toUTCString() });
    noteServerClock("registry.npmjs.org", late);
    noteServerClock("api.osv.dev", late);
    await ensureRegistryClock(["npm"]);
    expect(net.requests).toEqual([]);
  });

  it("no host answers: unverified, the hosts asked named; they are not asked again for 30 s, and then they are", async () => {
    const net = emptyNet();
    let up = false;
    stubNetWithTime(net, () => (up ? Date.now() : null));
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 1_000);
    expect(hostClockSkew()).toEqual({ direction: "unverified", ms: 0, host: "registry.npmjs.org and api.osv.dev" });
    expect(net.requests).toHaveLength(2);
    // The network is back, 29 s on: not asked yet, and the clock is still not checked.
    up = true;
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 30_000);
    expect(net.requests).toHaveLength(2);
    expect(hostClockSkew()).toMatchObject({ direction: "unverified" });
    await ensureRegistryClock(["npm"], CLOCK_CHECK_TIMEOUT_MS, 31_000);
    expect(net.requests).toHaveLength(4);
    expect(hostClockSkew()).toBeNull();
  });

  it("one host answers and the other does not: the clock is read from the one", async () => {
    const net = emptyNet();
    stubNetWithTime(net, (host) => (host === "api.osv.dev" ? null : Date.now() - 10 * DAY));
    enableRegistryClockCheck();
    await ensureRegistryClock(["npm"]);
    expect(hostClockSkew()).toMatchObject({ direction: "ahead", host: "registry.npmjs.org" });
  });

  it("FOURDA_OFFLINE: no request is made, and nothing is said of the clock", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck();
    process.env.FOURDA_OFFLINE = "true";
    try {
      await ensureRegistryClock(["npm"]);
    } finally {
      delete process.env.FOURDA_OFFLINE;
    }
    expect(net.requests).toEqual([]);
    expect(hostClockSkew()).toBeNull();
  });

  it("the items of one call ask side by side: one request per host", async () => {
    const net = emptyNet();
    stubNetWithTime(net, now);
    enableRegistryClockCheck();
    await Promise.all([ensureRegistryClock(["npm"]), ensureRegistryClock(["npm"]), ensureRegistryClock(["PyPI"])]);
    expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://pypi.org/stats/", "HEAD https://registry.npmjs.org/-/ping"]);
  });

  it("it is over as soon as one answer finds the clock right; a clock that reads off waits for the second host", async () => {
    let releaseOsv!: (t: number | null) => void;
    const osv = new Promise<number | null>((resolve) => (releaseOsv = resolve));
    const net = emptyNet();
    stubNetWithTime(net, (host) => (host === "api.osv.dev" ? osv : Date.now()));
    enableRegistryClockCheck();
    let done = false;
    const right = ensureRegistryClock(["npm"]).then(() => (done = true));
    await vi.waitFor(() => expect(done).toBe(true));
    releaseOsv(Date.now());
    await right;
    // The slower answer is read when it comes (and is not left to land in what follows).
    await vi.waitFor(() => expect(clockReadingHosts().size).toBe(2));

    clearHostClock();
    resetRegistryClockCheck();
    vi.unstubAllGlobals();
    let releaseOsv2!: (t: number | null) => void;
    const osv2 = new Promise<number | null>((resolve) => (releaseOsv2 = resolve));
    const net2 = emptyNet();
    stubNetWithTime(net2, (host) => (host === "api.osv.dev" ? osv2 : Date.now() - 10 * DAY));
    let done2 = false;
    const off = ensureRegistryClock(["npm"]).then(() => (done2 = true));
    await vi.waitFor(() => expect(clockReadingHosts().size).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(done2).toBe(false);
    releaseOsv2(Date.now() - 10 * DAY);
    await off;
    expect(done2).toBe(true);
    expect(registriesNowAtLeast(Date.now())).not.toBeNull();
  });

  it("the server turns it on (main.ts), and nothing else in src does", () => {
    const src = path.join(__dirname, "..");
    expect(fs.readFileSync(path.join(src, "main.ts"), "utf8")).toMatch(/async function main\(\) \{[\s\S]*?\n {2}enableRegistryClockCheck\(\);\n/);
    const callers: string[] = [];
    const walk = (dir: string) => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === "__tests__") continue;
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith(".ts") && /\benableRegistryClockCheck\(/.test(fs.readFileSync(full, "utf8"))) callers.push(path.relative(src, full).replace(/\\/g, "/"));
      }
    };
    walk(src);
    expect(callers.sort()).toEqual(["live/clock-check.ts", "main.ts"]);
  });
});

describe("dependency_check answered from the cache: the age is judged only on a clock that was read", () => {
  const item = { ecosystem: "npm" as const, package: "fixture-recent", to: "3.1.0" };
  /** fixture-recent 3.1.0, published `youngDays` before the registries' time; 3.0.0 two years before. */
  const net = (registriesNow: number, youngDays = 0.6): Net => {
    const n = emptyNet();
    n.npm["fixture-recent"] = npmDoc("fixture-recent", { "3.0.0": { at: new Date(registriesNow - 730 * DAY).toISOString() }, "3.1.0": { at: new Date(registriesNow - youngDays * DAY).toISOString() } });
    return n;
  };
  const check = async (liveIntel: LiveIntelligence, items: unknown[] = [item]) => {
    const answer = (await executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, liveIntel)) as unknown as { summary: string; results: Array<{ verdict: string; reason: string; signals: Signal[]; range_check?: Record<string, unknown> }> };
    return answer.results.map((r) => ({ ...r, age: r.signals.find((s) => s.id === "release_age")! }));
  };
  /** What a new server process is: the same cache, no reading, nothing asked yet. */
  const newProcess = (db: InstanceType<typeof Database>) => {
    clearHostClock();
    resetRegistryClockCheck();
    return new LiveIntelligence(db);
  };

  it("10 days ahead, a release 0.6 days old, answered from the cache: unknown (it was proceed, \"published 10.6 days ago\")", async () => {
    const registriesNow = Date.now() - 10 * DAY;
    const n = net(registriesNow);
    stubNetWithTime(n, () => Date.now() - 10 * DAY);
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    const [first] = await check(new LiveIntelligence(db));
    expect(first.verdict).toBe("unknown");
    expect(first.age.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 10 });

    // The second process: every lookup is answered from the cache, and only the time is asked for.
    n.requests.length = 0;
    const [second] = await check(newProcess(db));
    expect(n.requests.filter((r) => !isTimeUrl(r.split(" ")[1]))).toEqual([]);
    expect(timeRequests(n).sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
    expect(second.verdict).toBe("unknown");
    expect(second.age.effect).toBe("unknown");
    expect(second.age.value).toMatchObject({ host_clock: "ahead", host_clock_off_by_days: 10 });
    expect(JSON.stringify(second)).not.toMatch(/10\.6 days/);
  });

  it("the same, in a caller that did not turn the check on: the host's clock is believed, as up to 6.7.2 (why the server turns it on)", async () => {
    const n = net(Date.now() - 10 * DAY);
    stubNetWithTime(n, () => Date.now() - 10 * DAY);
    enableRegistryClockCheck(false);
    const [r] = await check(new LiveIntelligence(new Database(":memory:")));
    expect(timeRequests(n)).toEqual([]);
    expect(r.verdict).toBe("proceed");
    expect(r.age.value).toMatchObject({ days: 10.6 });
  });

  it("a right clock, answered from the cache: the same answer as from the network, and two requests that name no package", async () => {
    const n = net(Date.now());
    stubNetWithTime(n, () => Date.now());
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    const [first] = await check(new LiveIntelligence(db), [item, { ...item, to: "3.0.0" }]);
    const young = first;
    expect(young.verdict).toBe("wait");
    n.requests.length = 0;
    const again = await check(newProcess(db), [item, { ...item, to: "3.0.0" }]);
    expect(again[0].verdict).toBe("wait");
    expect(again[0].age.value).toMatchObject({ days: 0.6 });
    expect(again[1].verdict).toBe("proceed");
    expect(again[1].age.value).toMatchObject({ days: 730 });
    expect(again[1].age.value).not.toHaveProperty("host_clock");
    expect(n.requests.filter((r) => !isTimeUrl(r.split(" ")[1]))).toEqual([]);
    for (const r of timeRequests(n)) expect(r).not.toContain("fixture-recent");
  });

  it("answered from the cache and the registries cannot be reached: unknown, said as a clock that was not checked, for a release of any age", async () => {
    const n = net(Date.now());
    let up = true;
    stubNetWithTime(n, () => (up ? Date.now() : null));
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    await check(new LiveIntelligence(db), [item, { ...item, to: "3.0.0" }]);
    up = false;
    n.down.push("registry.npmjs.org", "api.osv.dev", "api.npmjs.org");
    const [young, old] = await check(newProcess(db), [item, { ...item, to: "3.0.0" }]);
    for (const r of [young, old]) {
      expect(r.verdict).toBe("unknown");
      expect(r.age.effect).toBe("unknown");
      expect(r.age.value).toEqual({ published_at: expect.any(String), host_clock: "unverified" });
      expect(r.age.evidence).toMatch(
        /^This host's clock \(\S+\) could not be checked against the registries' time: this server holds no answer of theirs to read it from \(what it used came from its local cache, or carried no Date header it reads\), and registry\.npmjs\.org and api\.osv\.dev gave no time when asked for it, so the age of 3\.\d\.0 \(published \S+\) was not judged: on a clock that is ahead, a release that looks past the 3-day hold may still be inside it\. Ask again when the registries answer with their time\.$/,
      );
      expect(r.reason).toContain("could not be checked against the registries' time");
      expect(JSON.stringify(r)).not.toMatch(/Set the host's clock|set the host's clock|host_clock_off_by_days/);
    }
  });

  it("a constraint, answered from the cache with the registries out of reach: its pick is listed as not judged, and the note says why and what to do", async () => {
    const n = net(Date.now());
    let up = true;
    stubNetWithTime(n, () => (up ? Date.now() : null));
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    const range = { ...item, to: "^3.0.0" };
    const [first] = await check(new LiveIntelligence(db), [range]);
    // On a right clock the young release is passed over for the settled one.
    expect(first.range_check).toMatchObject({ newest_safe_in_range: "3.0.0", too_new: ["3.1.0"] });
    up = false;
    n.down.push("registry.npmjs.org", "api.osv.dev", "api.npmjs.org");
    const [second] = await check(newProcess(db), [range]);
    expect(second.verdict).toBe("unknown");
    expect(second.range_check).toMatchObject({ host_clock: "unverified" });
    expect(second.range_check!.too_new).toBeUndefined();
    expect((second.range_check!.age_unread as string[]).length).toBeGreaterThan(0);
    expect(second.range_check!.too_new_note).toMatch(/could not be checked against the registries' time.*was not checked \(a release that looks past the hold on this clock may still be inside it\): ask again when the registries answer with their time before writing/);
    expect(JSON.stringify(second.range_check)).not.toMatch(/set the host's clock/i);
  });

  it("5 hours behind, answered from the cache: two hosts are asked, so a release two years old still answers (at least), and a young one is unknown", async () => {
    const registriesNow = () => Date.now() + 5 * HOUR;
    const n = net(registriesNow());
    stubNetWithTime(n, registriesNow);
    enableRegistryClockCheck();
    const db = new Database(":memory:");
    await check(new LiveIntelligence(db), [item, { ...item, to: "3.0.0" }]);
    const [young, old] = await check(newProcess(db), [item, { ...item, to: "3.0.0" }]);
    expect(young.verdict).toBe("unknown");
    expect(young.age.value).toMatchObject({ host_clock: "behind" });
    expect(old.verdict).toBe("proceed");
    expect(old.age.value).toMatchObject({ host_clock: "behind", host_clock_off_by_days: 0.2 });
    // Counted from the registries' time and rounded down, so "at least" stays true.
    const atLeast = (old.age.value as { days_at_least: number }).days_at_least;
    expect(atLeast).toBeGreaterThanOrEqual(729.9);
    expect(atLeast).toBeLessThanOrEqual(730);
    expect(old.age.value).not.toHaveProperty("days");
  });
});

describe("what else reads an age off the host's clock says a clock that was not checked the same way", () => {
  const NOW = new Date("2026-12-19T00:00:00Z");
  const iso = (daysFromNow: number) => new Date(NOW.getTime() + daysFromNow * DAY).toISOString();
  const noAdvisories: Signal = { id: "advisories", value: { affecting_to: [], fixed_by_this_change: [] }, evidence: "No known vulnerability affects 3.1.0.", effect: "proceed" };
  const dirs: string[] = [];
  afterAll(() => {
    for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
  });

  it("release_age: unknown for a release of any age, nothing proven, no amount", () => {
    for (const days of [-0.6, -10.6, -400]) {
      const s = releaseAgeSignal({ ecosystem: "npm", package: "fixture-recent", to: "3.1.0" }, { version: "3.1.0", publishedAt: iso(days) } as unknown as ReleaseRecord, noAdvisories, NOW, undefined, UNVERIFIED, null);
      expect(s.effect, String(days)).toBe("unknown");
      expect(s.value).toEqual({ published_at: iso(days), host_clock: "unverified" });
      expect(s.evidence).toMatch(/Ask again when the registries answer with their time\.$/);
    }
  });

  it("the near-miss name checks: the name's age is not judged, and the remedy is to ask again, not to set the clock", () => {
    const npm = nameCheckSignal({
      package: "expres",
      nearMiss: { of: "express", closeness: "one_edit" },
      downloads: { status: "ok", downloads: 12 },
      popularDownloads: { status: "ok", downloads: 195_000_000 },
      createdAt: iso(-35),
      installScripts: [],
      now: NOW,
      clock: UNVERIFIED,
    });
    expect(npm.value).toMatchObject({ age_days: null, host_clock: "unverified" });
    expect(npm.evidence).toContain("its age was not judged: this host's clock (2026-12-19T00:00:00.000Z) could not be checked against the registries' time");
    expect(npm.evidence).toMatch(/Ask again when the registries answer with their time\.$/);
    expect(npm.evidence).not.toContain("Set the host's clock");
    const pypi = pypiNameCheckSignal({
      package: "numpi",
      nearMiss: { of: "numpy", closeness: "one_edit" },
      index: { ecosystem: "PyPI", name: "numpi", createdAt: iso(-5), releases: { "0.0.1": { version: "0.0.1" } } } as unknown as PackageReleaseIndex,
      now: NOW,
      clock: UNVERIFIED,
    });
    expect(pypi.effect).toBe("review");
    expect(pypi.value).toMatchObject({ age_days: null, host_clock: "unverified" });
    expect(pypi.evidence).toContain("Its age was not judged: this host's clock (2026-12-19T00:00:00.000Z) could not be checked against the registries' time");
    expect(pypi.evidence).toContain("Ask again when the registries answer with their time.");
    expect(pypi.evidence).not.toContain("Set the host's clock");
  });

  describe("the project's own release-age gate", () => {
    let dir: string;
    const RUN = "pnpm add cross-spawn@7.1.2";
    const times = (days: number): ReleaseTimes => ({ "7.0.6": "2024-11-18T13:59:52.000Z", "7.1.2": iso(days) });
    beforeEach(() => {
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1219-clock-gate-"));
      dirs.push(dir);
      fs.writeFileSync(path.join(dir, "pnpm-workspace.yaml"), "minimumReleaseAge: 4320\n");
    });

    it("NOT CHECKED, said as a clock that was not checked, with no amount", () => {
      const h = (commandHold as (...args: unknown[]) => ReleaseAgeHold | null)(dir, ".", RUN, () => [{ from: "7.0.6", to: "7.1.2" }], () => times(-10.6), NOW.getTime(), UNVERIFIED);
      expect(h).toMatchObject({ held: null, clears_at: null, host_clock: "unverified" });
      expect(h).not.toHaveProperty("host_clock_off_by_days");
      expect(h!.text).toContain(
        "but this host's clock (2026-12-19 00:00 UTC) could not be checked against the registries' time: this server holds no answer of theirs to read it from (what it used came from its local cache, or carried no Date header it reads), and registry.npmjs.org and api.osv.dev gave no time when asked for it: " +
          "whether cross-spawn 7.1.2 is younger than the gate is NOT CHECKED (pnpm reads this host's clock too, and what it does under a wrong clock was not measured). Ask again when the registries answer with their time; if the command is refused meanwhile",
      );
      const releases = Object.fromEntries(Object.entries(times(-10.6)).map(([v, publishedAt]) => [v, { publishedAt }]));
      const p = (projectReleaseAgeHold as (...args: unknown[]) => ReleaseAgeHold | null)(dir, "npm", "cross-spawn", "7.1.2", releases, NOW.getTime(), UNVERIFIED);
      expect(p).toMatchObject({ held: null, host_clock: "unverified" });
      expect(p!.text).not.toContain("Set the host's clock");
    });

    it("the planner's and the scan's steps: publish times read from the cache carry no time, so it is asked for before the gate is judged", async () => {
      const step = (): HoldStep => ({ package: "cross-spawn", ecosystem: "npm", currentVersion: "7.0.6", targetVersion: "7.1.2", reasons: [], upgradeCommands: [{ dir: ".", command: RUN }] });
      const read = async () => ({ status: "ok", data: { releases: { "7.0.6": { publishedAt: "2024-11-18T13:59:52.000Z" }, "7.1.2": { publishedAt: new Date(Date.now() - 10.6 * DAY).toISOString() } } } });
      // 10 days ahead: by this clock the release is 10.6 days old and past the 3-day gate; by the registries' it is 0.6.
      const net = emptyNet();
      stubNetWithTime(net, () => Date.now() - 10 * DAY);
      enableRegistryClockCheck();
      const ahead = step();
      await withReleaseAgeHolds([ahead], dir, read, Date.now() + 10_000);
      expect(net.requests.sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
      expect(ahead.upgradeCommands![0].release_age).toMatchObject({ held: null, host_clock: "ahead", host_clock_off_by_days: 10 });
      expect(ahead.reasons.join(" ")).toContain("NOT CHECKED");

      // Not turned on (a caller that builds the live layer itself): the gate is judged on the host's clock, as before.
      clearHostClock();
      resetRegistryClockCheck();
      enableRegistryClockCheck(false);
      const legacy = step();
      await withReleaseAgeHolds([legacy], dir, read, Date.now() + 10_000);
      expect(legacy.upgradeCommands![0].release_age).toBeUndefined();

      // The registries out of reach: not checked, and said so.
      enableRegistryClockCheck();
      vi.unstubAllGlobals();
      stubNetWithTime(emptyNet(), () => null);
      const unverified = step();
      await withReleaseAgeHolds([unverified], dir, read, Date.now() + 10_000);
      expect(unverified.upgradeCommands![0].release_age).toMatchObject({ held: null, host_clock: "unverified" });
      expect(releaseAgeSentence({ steps: new Map([[1, unverified.upgradeCommands![0].release_age!]]) })).toBe(
        "1 run_order step (1) runs under this project's release-age gate, and this host's clock could not be checked against the registries' time (release_age on the step says why), so no release's age was judged: whether the gate holds it back is NOT CHECKED. Call again when the registries answer with their time",
      );
    });

    it("the plan's run_order: a gate that applies only to a merged step is judged after the time was asked for too", async () => {
      const read = async () => ({ status: "ok", data: { releases: { "7.0.6": { publishedAt: "2024-11-18T13:59:52.000Z" }, "7.1.2": { publishedAt: new Date(Date.now() - 10.6 * DAY).toISOString() } } } });
      const rows = [{ ecosystem: "npm", package: "cross-spawn", currentVersion: "7.0.6", targetVersion: "7.1.2" }];
      const runOrder = [{ n: 1, dir: ".", run: RUN, fixes: ["npm:cross-spawn"] }];
      const net = emptyNet();
      stubNetWithTime(net, () => Date.now() - 10 * DAY);
      enableRegistryClockCheck();
      // No publish time is known from the rows: this step alone reads it, and its gate.
      const holds = await (runOrderReleaseAgeHolds as (...args: unknown[]) => Promise<{ steps: Map<number, ReleaseAgeHold> }>)(dir, runOrder, rows, () => undefined, read, 3_000);
      expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
      expect(holds.steps.get(1)).toMatchObject({ held: null, host_clock: "ahead", host_clock_off_by_days: 10 });
      // Without a gate in the project nothing is asked.
      clearHostClock();
      resetRegistryClockCheck();
      net.requests.length = 0;
      fs.rmSync(path.join(dir, "pnpm-workspace.yaml"));
      const none = await (runOrderReleaseAgeHolds as (...args: unknown[]) => Promise<{ steps: Map<number, ReleaseAgeHold> }>)(dir, runOrder, rows, () => undefined, read, 3_000);
      expect(none.steps.size).toBe(0);
      expect(net.requests).toEqual([]);
    });

    it("the plan's run_order: the time is asked for also when every publish time is already known from the rows (third review, 2026-12-20)", async () => {
      const young = new Date(Date.now() - 10.6 * DAY).toISOString();
      const read = async () => ({ status: "ok", data: { releases: { "7.0.6": { publishedAt: "2024-11-18T13:59:52.000Z" }, "7.1.2": { publishedAt: young } } } });
      const rows = [{ ecosystem: "npm", package: "cross-spawn", currentVersion: "7.0.6", targetVersion: "7.1.2" }];
      const runOrder = [{ n: 1, dir: ".", run: RUN, fixes: ["npm:cross-spawn"] }];
      const net = emptyNet();
      stubNetWithTime(net, () => Date.now() - 10 * DAY);
      enableRegistryClockCheck();
      // The rows read the times: nothing is left to read, and the gate is still judged against a clock that must be checked first.
      const known = () => ({ "7.0.6": "2024-11-18T13:59:52.000Z", "7.1.2": young });
      const holds = await (runOrderReleaseAgeHolds as (...args: unknown[]) => Promise<{ steps: Map<number, ReleaseAgeHold> }>)(dir, runOrder, rows, known, read, 3_000);
      expect([...net.requests].sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
      expect(holds.steps.get(1)).toMatchObject({ held: null, host_clock: "ahead", host_clock_off_by_days: 10 });
    });

    it("a project with no gate: nothing is read, and nothing is asked", async () => {
      fs.rmSync(path.join(dir, "pnpm-workspace.yaml"));
      const net = emptyNet();
      stubNetWithTime(net, () => Date.now());
      enableRegistryClockCheck();
      await withReleaseAgeHolds([{ package: "cross-spawn", ecosystem: "npm", currentVersion: "7.0.6", targetVersion: "7.1.2", reasons: [], upgradeCommands: [{ dir: ".", command: RUN }] }], dir, async () => null, Date.now() + 10_000);
      expect(net.requests).toEqual([]);
    });
  });
});
