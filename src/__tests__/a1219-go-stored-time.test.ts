// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-19 (audit of the 6.7.3 candidate; as old as the Go release-age hold): a Go release's
 * publish time was the `Time` of its `.info`, which is the time of the commit its tag names. The
 * author writes that time, and a tag is often cut on a commit days or months old: such a release was
 * "that old" the moment it appeared, and the 3-day hold never applied to it.
 *
 * Read from proxy.golang.org on 2026-12-19, 122 versions of 16 well-known modules: 29 became
 * available more than 3 days after their commit time (github.com/stretchr/testify v1.12.0: commit
 * 2026-06-10, stored 2026-08-17; golang.org/x/sys v0.47.0: 7.8 days; golang.org/x/text v0.14.0: 24
 * days). The proxy says when it first stored a version, in the `Last-Modified` of its go.mod; it
 * equalled index.golang.org's first-seen time for the versions compared and was never earlier than
 * the commit time. A tagged version is now dated from the later of the two, and both are said.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveCache } from "../live/cache.js";
import { GoReleasesReader } from "../live/go-releases.js";
import { clearHostClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";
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

/**
 * The proxy with v1.0.0 (commit 400 days ago), v1.1.0 (commit 30 days ago) and v1.2.0 (commit 40
 * days ago). `storedDaysAgo[version]` is when the proxy stored it (the `Last-Modified` of its
 * go.mod); a version left out answers with no such header, and `down` makes go.mod answer 503.
 */
function proxy(storedDaysAgo: Record<string, number>, down: string[] = []): Net {
  const net: Net = emptyNet();
  net.go[MOD] = { info: { "v1.0.0": iso(400), "v1.1.0": iso(30), "v1.2.0": iso(40) }, mods: { "*": goMod } };
  stubNet(net);
  const routed = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const m = /\/@v\/(v[^/]+)\.mod$/.exec(url);
    if (!m) return routed(input as string, init);
    if (down.includes(m[1])) {
      net.requests.push(`${init?.method ?? "GET"} ${url}`);
      return new Response("unavailable", { status: 503 });
    }
    const answer = await routed(input as string, init);
    if (storedDaysAgo[m[1]] === undefined) return answer;
    const headers = new Headers(answer.headers);
    headers.set("last-modified", new Date(NOW - storedDaysAgo[m[1]] * DAY).toUTCString());
    return new Response(init?.method === "HEAD" ? null : answer.body, { status: answer.status, headers });
  });
  return net;
}
const reader = (db = new Database(":memory:")) => new GoReleasesReader(new LiveCache(db), new RateLimiter(DEFAULT_RATE_LIMITS));
const modRequests = (net: Net, version: string) => net.requests.filter((q) => q.endsWith(`/@v/${version}.mod`));
/** An HTTP date has whole seconds. */
const storedIso = (daysAgo: number) => new Date(Math.floor((NOW - daysAgo * DAY) / 1000) * 1000).toISOString();

describe("a tagged Go version is dated from when the proxy first stored it, when that is later than its commit", () => {
  it("commit 30 days ago, stored 1 day ago: published 1 day ago, with the commit time kept beside it", async () => {
    proxy({ "v1.0.0": 399, "v1.1.0": 1, "v1.2.0": 39 });
    const read = await reader().getReleases(MOD, ["v1.1.0", "v1.0.0"]);
    expect(read.status).toBe("ok");
    if (read.status !== "ok") return;
    expect(read.data.releases["v1.1.0"]).toMatchObject({ publishedAt: storedIso(1), committedAt: iso(30) });
    // Stored a day after its commit, 399 days ago.
    expect(read.data.releases["v1.0.0"]).toMatchObject({ publishedAt: storedIso(399), committedAt: iso(400) });
    // A version that was not asked about is not dated.
    expect(read.data.releases["v1.2.0"].publishedAt).toBeNull();
  });

  it("stored at its commit time, or earlier by the header: the commit time, and nothing beside it", async () => {
    proxy({ "v1.1.0": 30, "v1.0.0": 500 });
    const read = await reader().getReleases(MOD, ["v1.1.0", "v1.0.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases["v1.1.0"].publishedAt).toBe(iso(30));
    expect(read.data.releases["v1.1.0"]).not.toHaveProperty("committedAt");
    expect(read.data.releases["v1.0.0"].publishedAt).toBe(iso(400));
    expect(read.data.releases["v1.0.0"]).not.toHaveProperty("committedAt");
  });

  it("a go.mod answer with no Last-Modified: the commit time, as before", async () => {
    proxy({});
    const read = await reader().getReleases(MOD, ["v1.1.0", "v1.0.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases["v1.1.0"].publishedAt).toBe(iso(30));
    expect(read.data.releases["v1.0.0"].publishedAt).toBe(iso(400));
    expect(read.data.releases["v1.1.0"]).not.toHaveProperty("committedAt");
  });

  // 2026-12-20: it was the commit time, as if the proxy had said nothing. A read that failed says
  // nothing of when the version was stored, and the commit time alone is a time its author wrote.
  it("a go.mod that cannot be read: no publish time in that call, the commit time kept beside it, and asked again next time", async () => {
    proxy({ "v1.1.0": 1 }, ["v1.0.0"]);
    const r = reader();
    const read = await r.getReleases(MOD, ["v1.1.0", "v1.0.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases["v1.0.0"]).toMatchObject({ publishedAt: null, committedAt: iso(400) });
    // The other version of the same call is dated as ever.
    expect(read.data.releases["v1.1.0"]).toMatchObject({ publishedAt: storedIso(1), committedAt: iso(30) });
    // Nothing was kept about the failed read: when the proxy answers, the version is dated.
    proxy({ "v1.1.0": 1, "v1.0.0": 399 });
    const again = await r.getReleases(MOD, ["v1.0.0"]);
    if (again.status !== "ok") throw new Error(again.status);
    expect(again.data.releases["v1.0.0"]).toMatchObject({ publishedAt: storedIso(399), committedAt: iso(400) });
  });

  it("the headers-only read of a go.mod whose requirements are cached fails: no publish time either", async () => {
    const db = new Database(":memory:");
    new LiveCache(db).set(`go-mod-requires:v1:${MOD}@v1.1.0`, [], "go", 86_400);
    proxy({ "v1.1.0": 1 }, ["v1.1.0"]);
    const read = await reader(db).getReleases(MOD, ["v1.1.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases["v1.1.0"]).toMatchObject({ publishedAt: null, committedAt: iso(30) });
  });

  it("the go.mod read that says it is the one a judged release's requirements come from: one request serves both", async () => {
    const net = proxy({ "v1.1.0": 1 });
    const r = reader();
    await r.getReleases(MOD, ["v1.1.0"]);
    expect(modRequests(net, "v1.1.0")).toEqual([`GET https://proxy.golang.org/${MOD}/@v/v1.1.0.mod`]);
    expect((await r.getRequirements(MOD, "v1.1.0")).status).toBe("ok");
    await r.getReleases(MOD, ["v1.1.0"]);
    expect(modRequests(net, "v1.1.0")).toHaveLength(1);
  });

  it("a go.mod read by a server that kept no Last-Modified (its requirements are in the cache): the headers alone are asked for", async () => {
    const db = new Database(":memory:");
    // An older server's row: the requirements, and nothing about when the version was stored.
    new LiveCache(db).set(`go-mod-requires:v1:${MOD}@v1.1.0`, [], "go", 86_400);
    const net = proxy({ "v1.1.0": 1 });
    const read = await reader(db).getReleases(MOD, ["v1.1.0"]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(modRequests(net, "v1.1.0")).toEqual([`HEAD https://proxy.golang.org/${MOD}/@v/v1.1.0.mod`]);
    expect(read.data.releases["v1.1.0"]).toMatchObject({ publishedAt: storedIso(1), committedAt: iso(30) });
  });

  // 2026-12-20: it kept its commit time ("it names a commit, and the proxy stores it when first
  // asked"), so an untagged module, whose `latest` is a pseudo-version, was as old as its author
  // dated the commit.
  it("a pseudo-version is dated from when the proxy first stored it too, with its commit time beside it", async () => {
    const pseudo = "v0.0.0-20240102150405-abcdef123456";
    pseudoProxy(pseudo, 1);
    const read = await reader().getReleases(MOD, [pseudo]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases[pseudo]).toMatchObject({ publishedAt: storedIso(1), committedAt: "2024-01-02T15:04:05Z" });
  });

  it("a pseudo-version stored when it was committed is said as before", async () => {
    const pseudo = "v0.0.0-20240102150405-abcdef123456";
    pseudoProxy(pseudo, (NOW - Date.parse("2024-01-02T15:04:05Z")) / DAY);
    const read = await reader().getReleases(MOD, [pseudo]);
    if (read.status !== "ok") throw new Error(read.status);
    expect(read.data.releases[pseudo].publishedAt).toBe("2024-01-02T15:04:05Z");
    expect(read.data.releases[pseudo]).not.toHaveProperty("committedAt");
  });
});

/** An untagged module whose one pseudo-version the proxy stored `storedDaysAgo` days ago. */
function pseudoProxy(pseudo: string, storedDaysAgo: number): Net {
  const net: Net = emptyNet();
  net.go[MOD] = { list: "", info: { [pseudo]: "2024-01-02T15:04:05Z" }, mods: { "*": goMod } };
  stubNet(net);
  const routed = globalThis.fetch;
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    // An untagged module: `@latest` names its newest pseudo-version.
    if (String(input).endsWith(`/${MOD}/@latest`)) {
      return new Response(JSON.stringify({ Version: pseudo, Time: "2024-01-02T15:04:05Z" }), { status: 200, headers: { "content-type": "application/json" } });
    }
    const answer = await routed(input as string, init);
    if (!String(input).endsWith(".mod")) return answer;
    const headers = new Headers(answer.headers);
    headers.set("last-modified", new Date(NOW - storedDaysAgo * DAY).toUTCString());
    return new Response(answer.body, { status: answer.status, headers });
  });
  return net;
}

describe("dependency_check holds a Go release by when it became available", () => {
  type Item = { verdict: string; reason: string; signals: Signal[]; range_check?: Record<string, unknown> };
  const check = async (items: unknown[]) =>
    ((await executeDependencyCheck(noDb, { items, response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")))) as unknown as { results: Item[] }).results;

  it("a tag cut yesterday on a commit of last month: wait, both times said (it was proceed, \"published 30 days ago\")", async () => {
    proxy({ "v1.0.0": 399, "v1.1.0": 1, "v1.2.0": 39 });
    const [r] = await check([{ ecosystem: "Go", package: MOD, from: "v1.0.0", to: "v1.1.0" }]);
    const age = r.signals.find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("wait");
    expect(age.value).toMatchObject({ days: 1, published_at: storedIso(1), committed_at: iso(30) });
    expect(age.evidence).toContain(`v1.1.0 was published 1 day ago (${storedIso(1)}, when the Go proxy first stored it; its commit is dated ${iso(30)})`);
    expect(r.verdict).toBe("wait");
  });

  it("an untagged module whose commit is dated two years back and which the proxy first stored yesterday: `latest` is wait (it was proceed)", async () => {
    const pseudo = "v0.0.0-20240102150405-abcdef123456";
    pseudoProxy(pseudo, 1);
    for (const to of ["latest", pseudo]) {
      const [r] = await check([{ ecosystem: "Go", package: MOD, to }]);
      const age = r.signals.find((s) => s.id === "release_age")!;
      expect({ to, effect: age.effect }).toEqual({ to, effect: "wait" });
      expect(age.value).toMatchObject({ days: 1, published_at: storedIso(1), committed_at: "2024-01-02T15:04:05Z" });
      expect(age.evidence).toContain(`${pseudo} was published 1 day ago (${storedIso(1)}, when the Go proxy first stored it; its commit is dated 2024-01-02T15:04:05Z)`);
      expect(r.verdict).toBe("wait");
    }
  });

  it("when the proxy stored a release could not be read: its age is not judged from the commit time (it was proceed, \"published 30 days ago\")", async () => {
    // v1.1.0: commit 30 days ago, stored yesterday; its go.mod answers 503. v1.2.0 is the newest, so the retractions are read.
    proxy({ "v1.0.0": 399, "v1.2.0": 39 }, ["v1.1.0"]);
    const [r] = await check([{ ecosystem: "Go", package: MOD, from: "v1.0.0", to: "v1.1.0" }]);
    const age = r.signals.find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("unknown");
    expect(age.value).toEqual({ published_at: null, committed_at: iso(30) });
    expect(age.evidence).toBe(`When the Go proxy first stored v1.1.0 could not be read in this call (its commit is dated ${iso(30)}, a time its author wrote), so its age was not judged. Ask again.`);
    expect(age.evidence).not.toMatch(/days? ago/);
    expect(r.verdict).toBe("unknown");
  });

  it("a release whose commit and stored time agree is said as before, with no commit time beside it", async () => {
    proxy({ "v1.0.0": 400, "v1.1.0": 30, "v1.2.0": 40 });
    const [r] = await check([{ ecosystem: "Go", package: MOD, from: "v1.0.0", to: "v1.1.0" }]);
    const age = r.signals.find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("proceed");
    expect(age.value).toEqual({ days: 30, published_at: iso(30) });
    expect(age.evidence).toBe(`v1.1.0 was published 30 days ago (${iso(30)}).`);
  });

  it("a constraint passes over the release that became available yesterday for the settled one", async () => {
    // v1.1.0: commit 30 days ago, stored 20 days ago. v1.2.0: commit 40 days ago, stored yesterday.
    proxy({ "v1.0.0": 399, "v1.1.0": 20, "v1.2.0": 1 });
    const [r] = await check([{ ecosystem: "Go", package: MOD, to: "v1" }]);
    expect(r.range_check).toMatchObject({ newest_safe_in_range: "v1.1.0", too_new: ["v1.2.0"] });
    // What is said of a release it names carries both times too.
    expect(JSON.stringify(r)).toContain(`(${storedIso(1)}, when the Go proxy first stored it; its commit is dated ${iso(40)})`);
  });
});
