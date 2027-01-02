// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of f703ff6 (go-releases.ts storedAt), the surviving mutant MV10: the headers-only read
 * (requirements cached, stored time not) whose request THROWS (a network error, a timeout, this
 * server's own fixpath-registry limit: OwnLimitReached) is covered by no test. Mutated to fall
 * through (`catch {}`), the commit time stands and a tag cut yesterday on last month's commit is
 * "published 30 days ago". The 503 answer of the same read is tested (a1219-go-stored-time); the
 * throw is not.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { GoReleasesReader } from "../live/go-releases.js";
import { LiveCache } from "../live/cache.js";
import { clearHostClock } from "../live/host-clock.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const DAY = 86_400_000;
const MOD = "example.com/audit/widget";
const NOW = Date.now();
const iso = (daysAgo: number) => new Date(NOW - daysAgo * DAY).toISOString().replace(/\.\d{3}Z$/, "Z");
const goMod = `module ${MOD}\n\ngo 1.22\n`;

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => clearHostClock());
afterEach(() => {
  vi.unstubAllGlobals();
  clearHostClock();
});

/** v1.1.0: commit 30 days ago; the HEAD of its go.mod throws (the GET is never made: its requirements are cached). */
function proxyHeadThrows(): Net {
  const net: Net = emptyNet();
  net.go[MOD] = { info: { "v1.0.0": iso(400), "v1.1.0": iso(30), "v1.2.0": iso(40) }, mods: { "*": goMod } };
  stubNet(net);
  const routed = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    if (/\/@v\/v1\.1\.0\.mod$/.test(url) && init?.method === "HEAD") {
      net.requests.push(`HEAD ${url}`);
      throw new TypeError("fetch failed (simulated reset)");
    }
    return routed(input as string, init);
  });
  return net;
}

describe("Go: the headers-only read of a go.mod throws", () => {
  it("leaves no publish time in that call (the commit time is kept beside it), as a 503 does", async () => {
    const db = new Database(":memory:");
    new LiveCache(db).set(`go-mod-requires:v1:${MOD}@v1.1.0`, [], "go", 86_400);
    const net = proxyHeadThrows();
    const read = await new GoReleasesReader(new LiveCache(db), new RateLimiter(DEFAULT_RATE_LIMITS)).getReleases(MOD, ["v1.1.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(net.requests.filter((q) => q.startsWith("HEAD "))).toHaveLength(1);
    expect(read.data.releases["v1.1.0"]).toMatchObject({ publishedAt: null, committedAt: iso(30) });
  });
});
