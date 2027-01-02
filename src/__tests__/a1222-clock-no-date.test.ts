// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, N2: the registries' answers arrive, without a `Date` header.
 *
 * Measured behind a TLS-intercepting proxy (mitmproxy) that removes the header: every dated release
 * answered `unknown`, as designed (no reading of the registries' time, so no age is judged), and the
 * reason said "this server holds no answer of theirs to read it from (what it used came from its local
 * cache), and pypi.org, registry.npmjs.org, ... did not answer when asked for it ... Ask again when the
 * registries can be reached". The answers had been live, the hosts had answered, and they could be
 * reached. 6.7.2 judged the age from the host's clock there. The words now hold in both cases: an
 * answer that never came, and one that came with no time on it.
 */
import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { enableRegistryClockCheck, registryClockCheckEnabled, resetRegistryClockCheck } from "../live/clock-check.js";
import { clearHostClock, clockReadingHosts, clockRemedyClause, clockRemedyWords, clockSkewWords, hostClockSkew, noteClockUnverified, noteServerClock, type HostClockSkew } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const TIME_URLS = ["https://registry.npmjs.org/-/ping", "https://pypi.org/stats/", "https://crates.io/api/v1/site_metadata", "https://proxy.golang.org/", "https://api.osv.dev/"];
const headers = (h: Record<string, string>) => ({ get: (name: string) => h[name.toLowerCase()] ?? null });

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

describe("an answer with no Date header this server reads is no reading of the time (host-clock.ts)", () => {
  const W = Date.parse("2026-12-22T00:00:00Z");

  it("no header, an empty one, a form HTTP does not send, a date that does not exist: none is a reading", () => {
    const none: Array<Record<string, string>> = [{}, { date: "" }, { date: "2026-12-22T00:00:00Z" }, { date: "Tuesday, 22-Dec-26 00:00:00 GMT" }, { date: "Tue, 31 Feb 2026 00:00:00 GMT" }, { date: "1798243200" }];
    for (const h of none) {
      noteServerClock("registry.npmjs.org", headers(h), W, 1000);
      expect(clockReadingHosts(W, 1000).size, JSON.stringify(h)).toBe(0);
      expect(hostClockSkew(W, 1000), JSON.stringify(h)).toBeNull();
    }
    // The form every server sends is one.
    noteServerClock("registry.npmjs.org", headers({ date: "Tue, 22 Dec 2026 00:00:00 GMT" }), W, 1000);
    expect([...clockReadingHosts(W, 1000)]).toEqual(["registry.npmjs.org"]);
  });

  it("asked for the time and answered without it: the clock is unverified, exactly as when nobody answers", () => {
    noteServerClock("registry.npmjs.org", headers({}), W, 1000);
    noteServerClock("api.osv.dev", headers({}), W, 1000);
    noteClockUnverified(["registry.npmjs.org", "api.osv.dev"], W, 1000);
    expect(hostClockSkew(W, 1000)).toEqual({ direction: "unverified", ms: 0, host: "registry.npmjs.org and api.osv.dev" });
  });

  it("the words are true of an answer that never came and of one that came with no time on it", () => {
    const unverified: HostClockSkew = { direction: "unverified", ms: 0, host: "registry.npmjs.org and api.osv.dev" };
    const words = clockSkewWords(unverified, "2026-12-22T00:00:00.000Z");
    expect(words).toBe(
      "this host's clock (2026-12-22T00:00:00.000Z) could not be checked against the registries' time: this server holds no answer of theirs to read it from (what it used came from its local cache, or carried no Date header it reads), and registry.npmjs.org and api.osv.dev gave no time when asked for it",
    );
    // Not what was said up to the candidate: neither is true of a host that answered.
    expect(words).not.toMatch(/did not answer/);
    expect(words).not.toMatch(/came from its local cache\)/);
    expect(clockRemedyWords(unverified)).toBe("Ask again when the registries answer with their time");
    expect(clockRemedyClause(unverified)).toBe("ask again when the registries answer with their time");
    expect(`${clockRemedyWords(unverified)} ${clockRemedyClause(unverified)}`).not.toMatch(/can be reached/);
  });
});

describe("dependency_check when the registries answer every request with no Date header (a proxy that removes it)", () => {
  const item = { ecosystem: "npm" as const, package: "fixture-recent", to: "3.1.0" };

  it("live answers and the time addresses all arrive, none with a Date: unknown for a release of any age, and the reason says no more than happened", async () => {
    const n: Net = emptyNet();
    n.npm["fixture-recent"] = npmDoc("fixture-recent", { "3.0.0": { at: new Date(Date.now() - 730 * DAY).toISOString() }, "3.1.0": { at: new Date(Date.now() - 0.6 * DAY).toISOString() } });
    // The stubbed registries carry no Date (a1119-check-net.ts); here the time addresses answer the same way.
    stubNet(n);
    const registries = globalThis.fetch;
    const timeAnswers: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const url = String(input);
        if (!TIME_URLS.includes(url)) return registries(input as string, init);
        timeAnswers.push(`${init?.method ?? "GET"} ${url}`);
        return new Response(null, { status: 200 });
      }),
    );
    enableRegistryClockCheck();
    const answer = (await executeDependencyCheck(noDb, { items: [item, { ...item, to: "3.0.0" }], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")))) as unknown as { results: Array<{ verdict: string; reason: string; signals: Signal[] }> };
    // The hosts were asked, and they answered.
    expect(timeAnswers.sort()).toEqual(["HEAD https://api.osv.dev/", "HEAD https://registry.npmjs.org/-/ping"]);
    expect(answer.results).toHaveLength(2);
    for (const r of answer.results) {
      const age = r.signals.find((s) => s.id === "release_age")!;
      expect(r.verdict).toBe("unknown");
      expect(age.effect).toBe("unknown");
      expect(age.value).toEqual({ published_at: expect.any(String), host_clock: "unverified" });
      expect(age.evidence).toMatch(
        /^This host's clock \(\S+\) could not be checked against the registries' time: this server holds no answer of theirs to read it from \(what it used came from its local cache, or carried no Date header it reads\), and registry\.npmjs\.org and api\.osv\.dev gave no time when asked for it, so the age of 3\.\d\.0 \(published \S+\) was not judged: on a clock that is ahead, a release that looks past the 3-day hold may still be inside it\. Ask again when the registries answer with their time\.$/,
      );
      expect(JSON.stringify(r)).not.toMatch(/did not answer|can be reached|Set the host's clock|set the host's clock/);
    }
  });
});
