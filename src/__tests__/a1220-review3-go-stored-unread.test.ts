// SPDX-License-Identifier: Apache-2.0
/**
 * Review 3 (go-releases.ts storedAt, as restructured by 8899862): when the go.mod read that carries
 * the proxy's stored time fails (HTTP 503, a timeout, this server's own fixpath-registry limit), the
 * commit time "stands, as before". The commit time is written by the author and is an UPPER bound on
 * a tagged release's age (the proxy stores it at or after the commit), so judging the hold from it
 * is fail-open: a tag cut yesterday on last month's commit answers proceed, "published 30 days ago",
 * whenever that one read fails. That is the very case ca39229 closed, re-opened by a transient error.
 * The hold should stand (or the age be unknown) when the stored time was not read, as everywhere
 * else in this round ("not shown: the hold stands").
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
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

/** v1.0.0 (commit 400 days ago), v1.1.0 (commit 30 days ago, stored by the proxy 1 day ago: its go.mod answers 503), v1.2.0 (the newest, whose go.mod carries the retractions). */
function proxyWithModDown(): Net {
  const net: Net = emptyNet();
  net.go[MOD] = { info: { "v1.0.0": iso(400), "v1.1.0": iso(30), "v1.2.0": iso(40) }, mods: { "*": goMod } };
  stubNet(net);
  const routed = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const m = /\/@v\/(v[^/]+)\.mod$/.exec(url);
    if (m && m[1] === "v1.1.0") {
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      return new Response("unavailable", { status: 503 });
    }
    const answer = await routed(input as string, init);
    if (!m) return answer;
    const headers = new Headers(answer.headers);
    headers.set("last-modified", new Date(NOW - 399 * DAY).toUTCString());
    return new Response(init?.method === "HEAD" ? null : answer.body, { status: answer.status, headers });
  });
  return net;
}

describe("Go: a tagged release whose stored time could not be read", () => {
  it("is not proceed on its commit time (an upper bound on its age)", async () => {
    proxyWithModDown();
    const out = (await executeDependencyCheck(noDb, { items: [{ ecosystem: "Go", package: MOD, from: "v1.0.0", to: "v1.1.0" }], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")))) as unknown as {
      results: Array<{ verdict: string; reason: string; signals: Signal[] }>;
    };
    const [r] = out.results;
    const age = r.signals.find((s) => s.id === "release_age") ?? { effect: "absent", evidence: JSON.stringify(r) };
    // Before the fix: proceed, "v1.1.0 was published 30 days ago" (the commit time), whatever the proxy stored.
    expect(r.verdict, r.reason).not.toBe("proceed");
    expect(age.effect, age.evidence).not.toBe("proceed");
  });
});
