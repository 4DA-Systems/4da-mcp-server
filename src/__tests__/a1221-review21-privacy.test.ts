// SPDX-License-Identifier: Apache-2.0
/**
 * Review 21 (of b9536ac): releaseBundles, a module function outside PrivateAwareFixPathSources' census of methods.
 * Made-up `zq` names only; fetch stubbed (every request recorded; none leaves the process).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { LiveCache } from "../live/cache.js";
import { FixPathSources, releaseBundles } from "../live/fix-paths.js";
import { PrivateAwareFixPathSources } from "../live/private-fix-sources.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";
import { walkLookups } from "../tools/upgrade-plan-introduced.js";

const DOC = (name: string) => ({
  name,
  "dist-tags": { latest: "1.0.0" },
  versions: {
    "1.0.0": { version: "1.0.0", dependencies: { "zq-r21-inner": "^1.0.0" }, bundleDependencies: ["zq-r21-inner"], _hasShrinkwrap: true },
    "2.0.0": { version: "2.0.0", dependencies: { "zq-r21-inner": "^1.0.0" }, bundledDependencies: true },
    "3.0.0": { version: "3.0.0", dependencies: {}, bundleDependencies: [] , _hasShrinkwrap: false },
    "4.0.0": { version: "4.0.0", dependencies: { a: "1" }, bundleDependencies: "zq-r21-inner" },
  },
});

function stubFetch(asked: string[]) {
  vi.stubGlobal("fetch", async (u: string | URL) => {
    const url = String(u);
    asked.push(url);
    const name = decodeURIComponent(url.replace(/^https:\/\/registry\.npmjs\.org\//, "").split("/")[0] ?? "");
    return new Response(JSON.stringify(DOC(name)), { status: 200, headers: { "content-type": "application/json" } });
  });
}

afterEach(() => vi.unstubAllGlobals());

describe("review 21: releaseBundles and the privacy-aware sources", () => {
  it("a private name: releaseDependencies refused with no request, releaseBundles null, the walk's bundles null", async () => {
    const asked: string[] = [];
    stubFetch(asked);
    const owner = { privateReason: (_e: string, n: string) => (n.startsWith("zq-r21-priv") ? "a private name (test)" : null), runInContext: <T>(fn: () => T) => fn() };
    const s = new PrivateAwareFixPathSources(new LiveCache(null), new RateLimiter(DEFAULT_RATE_LIMITS), owner);
    expect(await s.releaseDependencies("zq-r21-priv-a", "1.0.0")).toBeNull();
    expect(releaseBundles(s, "zq-r21-priv-a", "1.0.0")).toBeNull();
    const lookups = walkLookups(s);
    expect(await lookups.deps("zq-r21-priv-a", "1.0.0")).toBeNull();
    expect(lookups.bundles("zq-r21-priv-a", "1.0.0")).toBeNull();
    expect(asked.filter((u) => u.includes("zq-r21-priv"))).toEqual([]);
  });

  it("a name read while public and made private afterwards in the same instance: the dependencies are refused with no request; what was kept of its tarball stays in memory (releaseBundles returns it) but the walk never asks for it", async () => {
    const asked: string[] = [];
    stubFetch(asked);
    let privateNow = false;
    const owner = { privateReason: (_e: string, n: string) => (privateNow && n === "zq-r21-flip" ? "made private (test)" : null), runInContext: <T>(fn: () => T) => fn() };
    const s = new PrivateAwareFixPathSources(new LiveCache(null), new RateLimiter(DEFAULT_RATE_LIMITS), owner);
    expect(await s.releaseDependencies("zq-r21-flip", "1.0.0")).toEqual({ "zq-r21-inner": "^1.0.0" });
    const before = asked.length;
    privateNow = true;
    expect(await s.releaseDependencies("zq-r21-flip", "1.0.0")).toBeNull();
    expect(asked.length).toBe(before);
    const kept = releaseBundles(s, "zq-r21-flip", "1.0.0");
    // Recorded, not asserted as a defect: in-memory facts from the public read remain readable through the module function.
    console.log(`review21 privacy: releaseBundles after the flip -> ${JSON.stringify(kept)}`);
    // The walk reads bundles only after deps answered in the same pass: deps is refused, so the walk stops before.
    const lookups = walkLookups(s);
    expect(await lookups.deps("zq-r21-flip", "1.0.0")).toBeNull();
    // A new instance (a new server, another project's live layer) sees nothing, also with the server cache holding the public read.
    const s2 = new PrivateAwareFixPathSources(new LiveCache(null), new RateLimiter(DEFAULT_RATE_LIMITS), owner);
    expect(await s2.releaseDependencies("zq-r21-flip", "1.0.0")).toBeNull();
    expect(releaseBundles(s2, "zq-r21-flip", "1.0.0")).toBeNull();
    expect(asked.length).toBe(before);
  });

  it("the fields as the product reads them: an array, `true` (every dependency), an empty list, a string (ignored), _hasShrinkwrap true/false", async () => {
    const asked: string[] = [];
    stubFetch(asked);
    const s = new FixPathSources(new LiveCache(null), new RateLimiter(DEFAULT_RATE_LIMITS));
    const got: Record<string, unknown> = {};
    for (const v of ["1.0.0", "2.0.0", "3.0.0", "4.0.0"]) {
      await s.releaseDependencies("zq-r21-fields", v);
      got[v] = releaseBundles(s, "zq-r21-fields", v);
    }
    console.log(`review21 fields: ${JSON.stringify(got)}`);
    expect(got["1.0.0"]).toEqual({ bundled: ["zq-r21-inner"], shrinkwrap: true });
    expect(got["2.0.0"]).toEqual({ bundled: ["zq-r21-inner"], shrinkwrap: false });
    expect(got["3.0.0"]).toEqual({ bundled: [], shrinkwrap: false });
    // A string value (invalid per npm's schema): read as no bundle.
    expect(got["4.0.0"]).toEqual({ bundled: [], shrinkwrap: false });
  });
});
