// SPDX-License-Identifier: Apache-2.0
/**
 * Review 6 (2026-12-20), R6-4: on npm, `latest` is the release the `latest` dist-tag names. That is
 * what `npm install fixpkg`, `fixpkg@latest` and a package.json "latest" install, with npm, Yarn
 * and pnpm alike. A publish token moves the tag (`npm publish` sets it; `npm dist-tag add`), to a
 * lower version number too.
 *
 * Before the fix: dependency_check read `to: "latest"` as the HIGHEST stable release
 * (dependency-check-resolve.ts resolveTarget, newestOf). With the tag on a release half a day old
 * below a settled higher one it answered proceed for the higher one while every install took the
 * young one; the same package asked as `*` (npm's own pick, the tag) waited. The published 6.7.2
 * does the same.
 *
 * Now `latest` on npm is the tagged release, also when it is deprecated (the same token deprecates);
 * with no tag, or a tag that names no published release, it is the highest as before. Other
 * registries have no such tag.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
afterEach(() => vi.unstubAllGlobals());

type Result = Record<string, any>;
const check = async (item: Record<string, unknown>, format?: "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], ...(format ? { response_format: format } : {}) } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];

/** A packument whose `latest` tag is set by hand (npmDoc tags the last version given). */
const tagged = (versions: Record<string, { at: string }>, tags: Record<string, string> | null, extra: Record<string, Record<string, unknown>> = {}) => {
  const doc = npmDoc("fixpkg", versions) as { "dist-tags"?: Record<string, string>; versions: Record<string, Record<string, unknown>> };
  if (tags === null) delete doc["dist-tags"];
  else doc["dist-tags"] = tags;
  for (const [v, fields] of Object.entries(extra)) Object.assign(doc.versions[v], fields);
  return doc;
};

describe("R6-4: npm `latest` is the dist-tag", () => {
  it("the tag points at a half-day-old 1.0.5 below a settled 1.1.0: `latest` is 1.0.5, and waits", async () => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "1.0.0": { at: daysAgo(400) }, "1.1.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } }, { latest: "1.0.5" });
    stubNet(net);
    const star = await check({ ecosystem: "npm", package: "fixpkg", to: "*" });
    // npm's own pick for `*` is the tag: judged, and held.
    expect(star.verdict, star.reason).toBe("wait");
    const latest = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(latest.to).toBe("1.0.5");
    expect(latest.verdict, latest.reason).toBe("wait");
    expect(latest.reason).toContain("1.0.5 was published 0.5 days ago");
    // And the exact release answers the same.
    expect((await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.5" })).verdict).toBe("wait");
  });

  it("the tag on a settled 4.9.0 while a stable-numbered 5.0.0 sits under `next`: `latest` is 4.9.0, the release every install takes", async () => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "4.8.0": { at: daysAgo(400) }, "4.9.0": { at: daysAgo(100) }, "5.0.0": { at: daysAgo(0.5) } }, { latest: "4.9.0", next: "5.0.0" });
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(r.to).toBe("4.9.0");
    expect(r.verdict, r.reason).toBe("proceed");
    // The release under `next` is judged when it is the one asked for.
    expect((await check({ ecosystem: "npm", package: "fixpkg", to: "5.0.0" })).verdict).toBe("wait");
  });

  it("the tagged release is deprecated: it is still what `latest` installs, so it is the one judged, never the highest live one", async () => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "1.0.0": { at: daysAgo(400) }, "1.1.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } }, { latest: "1.0.5" }, { "1.0.5": { deprecated: "use 1.1.0" } });
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(r.to).toBe("1.0.5");
    expect(r.verdict, r.reason).not.toBe("proceed");
  });

  it("the tag names the highest release, as nearly every package's does: nothing changes", async () => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "1.0.0": { at: daysAgo(400) }, "1.0.5": { at: daysAgo(200) }, "1.1.0": { at: daysAgo(100) } }, { latest: "1.1.0" });
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(r.to).toBe("1.1.0");
    expect(r.verdict, r.reason).toBe("proceed");
  });

  it.each([
    ["no dist-tags at all", null],
    ["a tag that names no published release", { latest: "9.9.9" }],
  ] as const)("%s: `latest` is the highest release, as before", async (_name, tags) => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "1.0.0": { at: daysAgo(400) }, "1.1.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(200) } }, tags as Record<string, string> | null);
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" });
    expect(r.to).toBe("1.1.0");
    expect(r.verdict, r.reason).toBe("proceed");
  });

  it("the detailed answer says what was asked and what it resolved to", async () => {
    const net = emptyNet();
    net.npm.fixpkg = tagged({ "1.0.0": { at: daysAgo(400) }, "1.1.0": { at: daysAgo(100) }, "1.0.5": { at: daysAgo(0.5) } }, { latest: "1.0.5" });
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "latest" }, "detailed");
    expect(r).toMatchObject({ to: "1.0.5", to_requested: "latest", verdict: "wait" });
  });
});
