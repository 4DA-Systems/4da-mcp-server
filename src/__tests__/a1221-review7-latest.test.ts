// SPDX-License-Identifier: Apache-2.0
/**
 * Review 7 (2026-12-21): npm `latest`. The 6.7.3 CHANGELOG says "with no tag, or a tag that names no
 * published release, it is the highest release as before". An unpublished release (listed in `time`,
 * gone from `versions`) is kept in the index (npm-packument.ts), so a `latest` tag naming one resolved
 * to it, while npm itself fails with ETARGET (npm-pick-manifest 10.0.0, the tag branch: `versions[ver]`
 * is undefined).
 *
 * Before the fix: `to: "latest"` answered with `to` 1.0.2, the unpublished release
 * (dependency-check-resolve.ts read `index.releases[index.latest]` whatever its `withdrawn`). Now a tag
 * naming an unpublished release reads as no tag: the highest release, 1.0.1.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];

describe("npm `latest` naming an unpublished release", () => {
  it("is not judged as `to`: the CHANGELOG says a tag naming no published release reads as the highest release", async () => {
    const doc = npmDoc("tagpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) } }) as { "dist-tags": Record<string, string>; time: Record<string, string> };
    doc.time["1.0.2"] = daysAgo(1);
    doc["dist-tags"].latest = "1.0.2";
    net.npm.tagpkg = doc;
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "tagpkg", to: "latest" });
    expect(r.to, r.reason).toBe("1.0.1");
  });
});
