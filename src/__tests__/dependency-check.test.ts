// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check — end-to-end against recorded fixture shapes, no live network.
 *
 * `fetch` is stubbed with a router over minimal fixture JSON (npm full
 * packuments, the crates.io versions API, the crates sparse index, OSV's
 * querybatch + advisory detail). Each case drives the real registry readers,
 * the real OSV scanner and the real verdict logic through a fresh
 * LiveIntelligence on an in-memory database.
 *
 * Also locks the privacy contract: no registry URL ever carries a version.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { decide, upgradeType, upgradeTypeSignal, type Signal } from "../tools/dependency-check-signals.js";
import type { FourDADatabase } from "../db.js";

const fixtureDir = join(dirname(fileURLToPath(import.meta.url)), "fixtures", "dependency-check");
const fixture = (file: string) => JSON.parse(readFileSync(join(fixtureDir, file), "utf8"));
const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-04-10T00:00:00Z");

/** OSV advisories by `name@version`; `fixed`: the record also carries a range fixed there (else it only enumerates versions). */
type OsvFixture = Record<string, Array<{ id: string; severity: string; summary: string; fixed?: string }>>;

interface Router {
  npm: Record<string, unknown>;
  cratesVersions: Record<string, unknown>;
  sparse: Record<string, string>;
  osv: OsvFixture;
  /** Hosts whose requests throw (simulated outage). */
  down: string[];
  requests: string[];
}

let router: Router;
let priorOffline: string | undefined;

function json(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
}

function route(url: string, init?: RequestInit): Response {
  const u = new URL(url);
  if (router.down.includes(u.hostname)) throw new TypeError("fetch failed (simulated outage)");
  if (u.hostname === "registry.npmjs.org") {
    const name = decodeURIComponent(u.pathname.slice(1));
    const doc = router.npm[name];
    return doc ? json(doc, 200, { etag: `"${name}-v1"` }) : json({ error: "Not found" }, 404);
  }
  if (u.hostname === "crates.io") {
    const m = /^\/api\/v1\/crates\/([^/]+)(\/versions)?$/.exec(u.pathname);
    const doc = m && m[2] ? router.cratesVersions[m[1]] : null;
    return doc ? json(doc) : json({ errors: [{ detail: "Not Found" }] }, 404);
  }
  if (u.hostname === "index.crates.io") {
    const name = u.pathname.split("/").pop()!;
    return router.sparse[name] ? new Response(router.sparse[name]) : new Response("", { status: 404 });
  }
  if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") {
    const { queries } = JSON.parse(String(init?.body)) as {
      queries: Array<{ package: { name: string }; version: string }>;
    };
    return json({
      results: queries.map((q) => ({
        vulns: (router.osv[`${q.package.name}@${q.version}`] ?? []).map((v) => ({ id: v.id, modified: "2026-04-01T00:00:00Z" })),
      })),
    });
  }
  // The package's own advisory list, from the same fixtures: a clean batch answer is read only when
  // this list confirms it (pre-publish audit 2026-11-25, C-1), as api.osv.dev always serves it.
  if (u.hostname === "api.osv.dev" && u.pathname === "/v1/query") {
    const { package: pkg } = JSON.parse(String(init?.body)) as { package: { name: string; ecosystem: string } };
    const byId = new Map<string, { id: string; summary: string; severity: string; versions: string[]; fixed?: string }>();
    for (const [key, list] of Object.entries(router.osv)) {
      const at = key.lastIndexOf("@");
      if (key.slice(0, at) !== pkg.name) continue;
      for (const v of list) {
        const entry = byId.get(v.id) ?? { id: v.id, summary: v.summary, severity: v.severity, versions: [], ...(v.fixed ? { fixed: v.fixed } : {}) };
        entry.versions.push(key.slice(at + 1));
        byId.set(v.id, entry);
      }
    }
    return json({
      vulns: [...byId.values()].map((v) => ({
        id: v.id,
        // Every OSV record carries the time it was published; here the fixtures' clock, after every
        // release they list, so a record names its fix (hold v3.1: one published more than 7 days
        // before the release names nothing).
        published: NOW.toISOString(),
        summary: v.summary,
        database_specific: { severity: v.severity },
        affected: [{ package: { name: pkg.name, ecosystem: pkg.ecosystem }, versions: v.versions, ...(v.fixed ? { ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: v.fixed }] }] } : {}) }],
      })),
    });
  }
  if (u.hostname === "api.osv.dev" && u.pathname.startsWith("/v1/vulns/")) {
    const id = decodeURIComponent(u.pathname.slice("/v1/vulns/".length));
    const hit = Object.values(router.osv).flat().find((v) => v.id === id);
    return hit
      ? json({ id, summary: hit.summary, database_specific: { severity: hit.severity }, affected: [] })
      : json({}, 404);
  }
  throw new Error(`unrouted request in test: ${url}`);
}

beforeAll(() => {
  priorOffline = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
});

afterAll(() => {
  if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
  else process.env.FOURDA_OFFLINE = priorOffline;
});

beforeEach(() => {
  router = {
    npm: {
      axios: fixture("npm-axios.json"),
      "plain-crypto-js": fixture("npm-plain-crypto-js.json"),
      "steady-lib": fixture("npm-steady-lib.json"),
      // steady-lib requires tiny-dep "^2.0.0": a wide range is judged by the release it resolves to,
      // so the registry has to serve it (pre-publish round 10, W13).
      "tiny-dep": { name: "tiny-dep", "dist-tags": { latest: "2.1.0" }, time: { created: "2025-01-01T00:00:00.000Z", "2.1.0": "2025-06-01T00:00:00.000Z" }, versions: { "2.1.0": {} } },
      // axios requires these by range; with one of them unreadable the check is incomplete and the verdict is
      // unknown, never review (audit 2026-12-08, finding 4), so the registry serves all three.
      ...Object.fromEntries(
        ([["form-data", "4.0.5"], ["proxy-from-env", "2.1.0"], ["follow-redirects", "1.15.11"]] as const).map(([name, v]) => [
          name,
          { name, "dist-tags": { latest: v }, time: { created: "2024-01-01T00:00:00.000Z", [v]: "2025-06-01T00:00:00.000Z" }, versions: { [v]: {} } },
        ]),
      ),
    },
    cratesVersions: { "fixture-crate": fixture("crates-fixture-crate-versions.json") },
    sparse: {
      "fixture-crate": [
        { name: "fixture-crate", vers: "1.9.0", deps: [{ name: "serde", kind: "normal" }] },
        { name: "fixture-crate", vers: "2.0.0", deps: [{ name: "serde", kind: "normal" }, { name: "proptest", kind: "dev" }] },
        { name: "fixture-crate", vers: "2.0.1", deps: [{ name: "serde", kind: "normal" }, { name: "proptest", kind: "dev" }] },
      ].map((l) => JSON.stringify(l)).join("\n"),
    },
    osv: {},
    down: [],
    requests: [],
  };
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    router.requests.push(url);
    return route(url, init);
  }));
});

afterEach(() => {
  vi.unstubAllGlobals();
});

async function check(items: unknown[]) {
  const live = new LiveIntelligence(new Database(":memory:"));
  return executeDependencyCheck(noDb, { items }, live, { now: NOW });
}

const signal = (r: { signals: Array<{ id: string }> }, id: string) => r.signals.find((s) => s.id === id) as
  | { id: string; value: unknown; evidence: string; effect: string }
  | undefined;

describe("dependency_check verdicts (fixtures)", () => {
  it("(a) axios 1.14.0 -> 1.14.1: trust drop AND a day-old new dependency -> review with both signals", async () => {
    const out = await check([{ ecosystem: "npm", package: "axios", from: "1.14.0", to: "1.14.1" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("review");
    expect(signal(r, "publish_trust")!.effect).toBe("review");
    expect(signal(r, "publish_trust")!.value).toMatchObject({ to: 0, baseline: 2, baseline_version: "1.14.0" });
    const deps = signal(r, "new_dependencies")!;
    expect(deps.effect).toBe("review");
    expect(deps.value).toEqual([expect.objectContaining({ name: "plain-crypto-js", age_days: expect.any(Number) })]);
    expect((deps.value as Array<{ age_days: number }>)[0].age_days).toBeLessThan(2);
    expect(r.reason).toContain("publish_trust");
    expect(r.reason).toContain("new_dependencies");
  });

  it("(b) a normal patch bump, same trust, no scripts, 10 days old -> proceed", async () => {
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.1" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("proceed");
    expect(signal(r, "release_age")!.value).toMatchObject({ days: 10 });
    expect(signal(r, "upgrade_type")!.value).toBe("patch");
    expect(signal(r, "install_script_added")!.effect).toBe("proceed");
    expect(signal(r, "new_dependencies")!.value).toEqual([]);
  });

  it("(c) a 1-day-old release -> wait", async () => {
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.2" }]);
    expect(out.results[0].verdict).toBe("wait");
    expect(out.results[0].reason).toContain("release_age");
  });

  it("(d) a 1-day-old release the record names as the fix of `from`, beside a settled clean release that was withdrawn -> wait (v3)", async () => {
    // Up to v3 this answered proceed, "a security fix is not held back". 1.0.3, past the hold and clear of the
    // advisory, is deprecated ("Critical bug in 1.0.3, use 1.0.1"): a withdrawn release is withdrawn by whoever
    // holds the publish token, so it stays in the hold's pool and holds 1.0.2 back (review 6, R6-6); it is
    // never named. The let-through itself is in a1220-hold-v3.test.ts and a1220-security-fix-settled.test.ts.
    router.osv["steady-lib@1.0.1"] = [{ id: "GHSA-fix0-0001-aaaa", severity: "HIGH", summary: "Prototype pollution", fixed: "1.0.2" }];
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.1", to: "1.0.2" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("wait");
    expect(r.reason).toContain("names it as the fixed release for 1.0.1, but another release of steady-lib");
    expect(r.reason).toContain("it was withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes 1.0.2 can do");
    expect(r.reason).not.toMatch(/security fix is not held back/);
    expect(signal(r, "advisories")!.value).toMatchObject({ affecting_to: [], fixed_by_this_change: ["GHSA-fix0-0001-aaaa"] });
  });

  it("(d') the same advisory with no fixed release on record (it only lists 1.0.1): 1.0.2 is only outside it -> wait, saying so", async () => {
    // Up to the hold's declared-fix rule (2026-12-20) this answered proceed as a security fix: 1.0.2 is
    // not in the list, which is true of every release published after the record was written.
    router.osv["steady-lib@1.0.1"] = [{ id: "GHSA-fix0-0001-aaaa", severity: "HIGH", summary: "Prototype pollution" }];
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.1", to: "1.0.2" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("wait");
    expect(signal(r, "advisories")!.value).toMatchObject({ affecting_to: [], fixed_by_this_change: ["GHSA-fix0-0001-aaaa"] });
    expect(r.reason).toContain("GHSA-fix0-0001-aaaa affects 1.0.1 and not 1.0.2, but its record names no fixed release for 1.0.1");
    expect(r.reason).not.toMatch(/security fix is not held back/);
  });

  it("(e) a deprecated target -> avoid", async () => {
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.1", to: "1.0.3" }]);
    expect(out.results[0].verdict).toBe("avoid");
    // The registry's message is quoted in its own field; `evidence` and `reason` are this server's words.
    const sig = signal(out.results[0], "yanked_or_deprecated")! as { evidence: string; quoted_from_registry?: string };
    expect(sig.quoted_from_registry).toContain("Critical bug in 1.0.3");
    expect(sig.evidence).not.toContain("Critical bug");
    expect(out.results[0].reason).not.toContain("Critical bug");
    expect(out.results[0].reason).toContain("1.0.3 is deprecated on the registry");
  });

  it("(f) registry unreachable -> unknown, never proceed", async () => {
    router.down.push("registry.npmjs.org");
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.1" }]);
    expect(out.results[0].verdict).toBe("unknown");
    expect(out.results[0].reason).toMatch(/could not be reached/);
  });

  it("(g) crates.io trustpub_data drop -> review", async () => {
    const out = await check([{ ecosystem: "crates.io", package: "fixture-crate", from: "2.0.0", to: "2.0.1" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("review");
    expect(signal(r, "publish_trust")!.value).toMatchObject({ to: 0, baseline: 2 });
    expect(signal(r, "publish_trust")!.evidence).toContain("fixture-org/fixture-crate");
    expect(signal(r, "new_dependencies")!.value).toEqual([]); // dev-only deps are not runtime
    expect(signal(r, "install_script_added")!.value).toBe("not_applicable");
  });

  it("OSV unreachable turns an otherwise clean item into unknown", async () => {
    router.down.push("api.osv.dev");
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.1" }]);
    expect(out.results[0].verdict).toBe("unknown");
    expect(signal(out.results[0], "advisories")!.effect).toBe("unknown");
  });

  it("a high advisory on the target -> avoid", async () => {
    router.osv["steady-lib@1.0.1"] = [{ id: "GHSA-bad0-0002-bbbb", severity: "HIGH", summary: "RCE" }];
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.1" }]);
    expect(out.results[0].verdict).toBe("avoid");
  });

  it("an unpublished target (listed in `time`, gone from `versions`) -> avoid", async () => {
    const axios = fixture("npm-axios.json");
    delete axios.versions["1.14.1"];
    router.npm.axios = axios;
    const out = await check([{ ecosystem: "npm", package: "axios", from: "1.14.0", to: "1.14.1" }]);
    expect(out.results[0].verdict).toBe("avoid");
    expect(signal(out.results[0], "yanked_or_deprecated")!.evidence).toContain("unpublished");
  });

  it("a package missing from the public registry -> unknown with a typo/hallucination warning", async () => {
    const out = await check([{ ecosystem: "npm", package: "no-such-pkg-xyz", to: "1.0.0" }]);
    expect(out.results[0].verdict).toBe("unknown");
    expect(out.results[0].reason).toMatch(/hallucinated/);
  });

  it("a dependency range the registry cannot answer makes the same check unknown, not review (audit 2026-12-08, finding 4)", async () => {
    delete router.npm["form-data"];
    const out = await check([{ ecosystem: "npm", package: "axios", from: "1.14.0", to: "1.14.1" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("unknown");
    expect(signal(r, "advisories")!.effect).toBe("unknown");
    // The review findings are still told.
    expect(r.reason).toContain("publish_trust");
    expect(r.reason).toContain("plain-crypto-js");
  });

  it("one incomplete item beside a clean one: the summary leads with NOT CHECKED for that one item", async () => {
    delete router.npm["form-data"];
    const out = await check([
      { ecosystem: "npm", package: "axios", from: "1.14.0", to: "1.14.1" },
      { ecosystem: "npm", package: "tiny-dep", to: "2.1.0" },
    ]);
    expect(out.results.map((r: { verdict: string }) => r.verdict)).toEqual(["unknown", "proceed"]);
    expect(out.summary).toMatch(/^NOT CHECKED: the advisory check is incomplete for 1 of 2 items \(each reason says why\): its advisories were not checked, so it is not a clean result\. Call dependency_check again for it\. /);
  });

  it("a new dependency is compared against the previous release on its line", async () => {
    const out = await check([{ ecosystem: "npm", package: "axios", to: "1.14.1" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("review");
    expect(signal(r, "publish_trust")!.value).toMatchObject({ baseline_version: "1.14.0", baseline_kind: "previous_on_line" });
    expect(signal(r, "upgrade_type")!.value).toBe("new_dependency");
    expect(signal(r, "install_script_added")!.effect).toBe("info");
  });

  it("privacy: registry requests never carry a version; only OSV sees versions", async () => {
    await check([
      { ecosystem: "npm", package: "axios", from: "1.14.0", to: "1.14.1" },
      { ecosystem: "crates.io", package: "fixture-crate", from: "2.0.0", to: "2.0.1" },
    ]);
    const host = (u: string): string => new URL(u).hostname;
    const registry = router.requests.filter((u) => host(u) !== "api.osv.dev");
    expect(registry.length).toBeGreaterThan(0);
    for (const url of registry) {
      expect(url, url).not.toMatch(/1\.14\.[01]|2\.0\.[01]/);
    }
    // Registry traffic goes only to the documented registry hosts.
    for (const url of registry) {
      expect(["registry.npmjs.org", "crates.io", "index.crates.io"], url).toContain(host(url));
    }
  });

  it("rejects malformed input instead of guessing", async () => {
    await expect(check([{ ecosystem: "npm", package: "axios", to: "the newest one" }])).rejects.toThrow(/exact version, "latest", or a npm version constraint/);
    await expect(check([{ ecosystem: "npm", package: "axios", to: "1.14.1", from: "^1.14.0" }])).rejects.toThrow(/from must be an exact version/);
    await expect(check([])).rejects.toThrow(/1 to 25/);
    await expect(check([{ ecosystem: "maven", package: "x", to: "1.0.0" }])).rejects.toThrow(/ecosystem/);
  });

  it("offline mode answers unknown for every item without any request", async () => {
    process.env.FOURDA_OFFLINE = "true";
    try {
      const out = await check([{ ecosystem: "npm", package: "steady-lib", to: "1.0.1" }]);
      expect(out.results[0].verdict).toBe("unknown");
      expect(router.requests).toHaveLength(0);
    } finally {
      delete process.env.FOURDA_OFFLINE;
    }
  });
});

// 2026-10-03 agent eval: 7 of 24 dependency_check trials passed `to: "latest"`
// when asked about adding a package, and were rejected with a retry.
describe('to: "latest"', () => {
  it("resolves to the newest release and says it was asked for; a deprecated latest is still judged (avoid)", async () => {
    const out = await check([{ ecosystem: "npm", package: "steady-lib", to: "Latest" }]);
    const r = out.results[0] as { to: string; to_requested?: string; verdict: string };
    expect(r.to).toBe("1.0.3");
    expect(r.to_requested).toBe("latest");
    expect(r.verdict).toBe("avoid");
  });

  it("works on crates.io too", async () => {
    const out = await check([{ ecosystem: "crates.io", package: "fixture-crate", to: "latest" }]);
    expect(out.results[0]).toMatchObject({ to: "2.0.1", to_requested: "latest" });
  });

  it("an unknown package stays unknown, and `from` is still an exact version", async () => {
    const out = await check([{ ecosystem: "npm", package: "no-such-pkg-xyz", to: "latest" }]);
    expect(out.results[0]).toMatchObject({ verdict: "unknown", to: "latest" });
    await expect(check([{ ecosystem: "npm", package: "steady-lib", from: "latest", to: "1.0.1" }])).rejects.toThrow(/from must be an exact version/);
  });
});

describe("install scripts and packument caching", () => {
  it("a postinstall added in `to` -> review", async () => {
    const lib = fixture("npm-steady-lib.json");
    lib.versions["1.0.1"].scripts = { postinstall: "node collect.js" };
    router.npm["steady-lib"] = lib;
    const out = await check([{ ecosystem: "npm", package: "steady-lib", from: "1.0.0", to: "1.0.1" }]);
    expect(out.results[0].verdict).toBe("review");
    expect(signal(out.results[0], "install_script_added")!.value).toEqual(["postinstall"]);
  });

  it("revalidates a cached packument with If-None-Match and serves the 304", async () => {
    const { NpmPackumentReader } = await import("../live/npm-packument.js");
    const { LiveCache } = await import("../live/cache.js");
    const { RateLimiter } = await import("../live/rate-limiter.js");
    vi.useFakeTimers({ toFake: ["Date"] });
    try {
      vi.setSystemTime(new Date("2026-04-10T00:00:00Z"));
      // Built after the clock is set: the limiter's refill must not see time run backwards.
      const reader = new NpmPackumentReader(new LiveCache(new Database(":memory:")), new RateLimiter({ npm: { maxPerMinute: 100 } }));
      expect(await reader.getReleases("steady-lib")).toMatchObject({ status: "ok" });
      const seen: Array<string | null> = [];
      vi.stubGlobal("fetch", vi.fn(async (_url: string, init?: RequestInit) => {
        seen.push(new Headers(init?.headers).get("if-none-match"));
        return new Response(null, { status: 304 });
      }));
      // Within the freshness window: no request at all.
      await reader.getReleases("steady-lib");
      expect(seen).toHaveLength(0);
      vi.setSystemTime(new Date("2026-04-10T00:20:00Z"));
      const again = await reader.getReleases("steady-lib");
      expect(seen).toEqual(['"steady-lib-v1"']);
      expect(again.status === "ok" && Object.keys(again.data.releases)).toContain("1.0.2");
    } finally {
      vi.useRealTimers();
    }
  });
});

describe("deps prompt", () => {
  it("lists one prompt and renders the workflow in order", async () => {
    const { listPrompts, getPrompt } = await import("../prompts.js");
    expect(listPrompts().map((p) => p.name)).toEqual(["deps"]);
    const text = getPrompt("deps", { scope: "security only" })!.messages[0].content.text;
    // The final step re-runs vulnerability_scan; step 1 may also mention it.
    const order = ["upgrade_planner", "dependency_check", "`proceed`", "upgrade_impact", "tests", "`review`", "vulnerability_scan"].map((k) =>
      k === "vulnerability_scan" ? text.lastIndexOf(k) : text.indexOf(k),
    );
    expect(order.every((i) => i >= 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(text).toContain("security only");
    expect(getPrompt("nope", undefined)).toBeNull();
  });

  it("routes each app-plan step by its mechanism and treats targets as minimums", async () => {
    const { getPrompt } = await import("../prompts.js");
    const text = getPrompt("deps", undefined)!.messages[0].content.text;
    for (const mechanism of ["manifest_bump", "lockfile_or_parent_update", "mixed", "no_fix"]) {
      expect(text, mechanism).toContain(`\`${mechanism}\``);
    }
    expect(text).toMatch(/target` is a minimum/);
    expect(text).toMatch(/Never add the transitive package as a new direct dependency/);
    expect(text).toMatch(/do not change the policy/);
  });
});

describe("upgrade_type", () => {
  it("classifies bumps, treating a 0.x minor as major", () => {
    expect(upgradeType("1.2.3", "1.2.4")).toBe("patch");
    expect(upgradeType("1.2.3", "1.3.0")).toBe("minor");
    expect(upgradeType("1.2.3", "2.0.0")).toBe("major");
    expect(upgradeType("0.3.1", "0.4.0")).toBe("major");
    expect(upgradeType("0.3.1", "0.3.2")).toBe("patch");
    expect(upgradeType("1.2.3", "1.2.0")).toBe("downgrade");
    expect(upgradeType(undefined, "1.0.0")).toBe("new_dependency");
  });
});

/**
 * 2026-10-07 eval: vitest 3 -> 5, reqwest 0.12 -> 0.13 and stripe 22 -> 23 all
 * came back "proceed", and the summary says to apply only proceed items. The
 * supply-chain signals cannot tell whether a breaking range is safe.
 */
describe("a breaking version range is review, not proceed", () => {
  it.each([
    ["3.2.4", "5.0.3", ""],
    ["0.12.28", "0.13.5", " (below 1.0 a minor bump is a major one)"],
    ["22.3.0", "23.0.0", ""],
  ])("%s -> %s", (from, to, zeroX) => {
    const s = upgradeTypeSignal({ ecosystem: "npm", package: "x", from, to });
    expect(s.effect).toBe("review");
    expect(s.evidence).toBe(`${from} -> ${to}: major${zeroX}: breaking version range, run upgrade_impact to see what changes for this project.`);
    const clean: Signal[] = [
      { id: "advisories", value: null, evidence: "none", effect: "proceed" as const },
      { id: "release_age", value: null, evidence: "old enough", effect: "proceed" as const },
    ];
    const { verdict, reason } = decide([...clean, s]);
    expect(verdict).toBe("review");
    expect(reason).toContain("breaking version range, run upgrade_impact");
  });

  it("leaves patch and minor bumps to the other signals", () => {
    expect(upgradeTypeSignal({ ecosystem: "npm", package: "x", from: "1.2.3", to: "1.3.0" }).effect).toBe("info");
    expect(upgradeTypeSignal({ ecosystem: "npm", package: "x", from: "0.3.1", to: "0.3.2" }).effect).toBe("info");
    expect(upgradeTypeSignal({ ecosystem: "npm", package: "x", to: "1.0.0" }).effect).toBe("info");
  });

  it("returns review end to end for a clean major bump, keeping the supply-chain signals", async () => {
    const out = await check([{ ecosystem: "crates.io", package: "fixture-crate", from: "1.9.0", to: "2.0.0" }]);
    const r = out.results[0];
    expect(r.verdict).toBe("review");
    expect(signal(r, "upgrade_type")).toMatchObject({ value: "major", effect: "review" });
    expect(signal(r, "advisories")).toBeDefined();
    expect(signal(r, "release_age")).toBeDefined();
    expect(r.reason).toContain("run upgrade_impact");
  });
});

// Audit 6.2.5 D-10: crossenv `latest` (the malware 1.0.1) read `review` with "major" as the only
// reason while its advisory lookup had failed; the stronger verdict hid what was not checked.
describe("decide: a stronger verdict never hides an unchecked signal", () => {
  it("a major move with a failed advisory lookup is unknown, and still names the major move", async () => {
    const { decide } = await import("../tools/dependency-check-signals.js");
    const out = decide([
      { id: "major", effect: "review", evidence: "crosses a major (0.0.2 -> 1.0.1)" },
      { id: "advisories", effect: "unknown", evidence: "lookup failed or was rate limited" },
    ] as never);
    // Since 6.7.1 the failed lookup is the verdict itself (audit 2026-12-08, finding 4); the major move stays in the reason.
    expect(out.verdict).toBe("unknown");
    expect(out.reason).toMatch(/advisories: lookup failed/);
    expect(out.reason).toMatch(/crosses a major/);
  });
});

describe("decide: an avoid never hides a review finding (blind audit 2026-11-14)", () => {
  it("time 0.3.8: yanked (avoid) and RUSTSEC-2026-0009 (review) are both in the reason", () => {
    const out = decide([
      { id: "advisories", effect: "review", evidence: "RUSTSEC-2026-0009 (medium) affects 0.3.8" },
      { id: "yanked_or_deprecated", effect: "avoid", evidence: "0.3.8 was yanked from the registry" },
      { id: "release_age", effect: "proceed", evidence: "old enough" },
    ] as never);
    expect(out.verdict).toBe("avoid");
    expect(out.reason).toContain("yanked_or_deprecated: 0.3.8 was yanked");
    expect(out.reason).toContain("advisories: RUSTSEC-2026-0009");
    expect(out.reason).not.toContain("old enough");
  });
});
