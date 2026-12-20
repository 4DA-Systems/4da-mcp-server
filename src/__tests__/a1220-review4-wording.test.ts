// SPDX-License-Identifier: Apache-2.0
/**
 * Review 4 of 70c9967: a sentence that was false for the case it was printed in (the reviewer's repro tests,
 * zz-review4-wording.test.ts; each failed before the fix).
 *
 * F7 (MINOR) keepsInstalledText is said for Go: "v1 also admits v1.0.0, the installed release ...: a
 * lockfile that holds v1.0.0 keeps it, so writing the range alone installs nothing new". A Go `v1` is a
 * version query (`go get module@v1`, as the item's own to_read_as says), and go get resolves it to the
 * newest v1 release, v1.2.0 here: it moves off v1.0.0, and go.mod cannot hold a range to "write".
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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

/**
 * F9 (ORDINARY) keepsInstalledText offers "refresh the lockfile" as the way off `from` under any
 * verdict. A refresh resolves the range afresh, to the release the verdict is about: under `avoid`
 * it installs that release (1.0.9, a critical advisory), under `wait` the release inside the hold.
 */
describe("F9: \"refresh the lockfile\" is not offered when what a refresh installs is the release the answer refuses", () => {
  const history = (last: string, d: number) => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, [last]: { at: daysAgo(d) } });
  };

  it("avoid: the range resolves to 1.0.9, which a critical advisory affects", async () => {
    history("1.0.9", 100);
    net.osv = [
      advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.1", { severity: "HIGH" }),
      advisory("GHSA-cccc-2222-0002", "npm", "fixpkg", null, { severity: "CRITICAL", introduced: "1.0.9" }),
    ];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "^1.0.0" });
    expect(r).toMatchObject({ to: "1.0.9", verdict: "avoid" });
    // Before the fix: "To move off 1.0.0, pin 1.0.1 exactly or refresh the lockfile for fixpkg."
    expect(r.reason).not.toContain("refresh the lockfile");
  });

  it("wait: the range resolves to 1.0.2, half a day old", async () => {
    history("1.0.2", 0.5);
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "^1.0.0" });
    expect(r).toMatchObject({ to: "1.0.2", verdict: "wait" });
    expect(r.reason).not.toContain("refresh the lockfile");
  });
});

/**
 * F10 (ORDINARY) "Then proceed, and the reason says so with its age: tell the user" (tool description;
 * decide() before the fix). Only when the verdict was proceed: when another finding makes it review (a
 * major, a low advisory), the reason is that finding alone, and the concise answer never says the
 * release is half a day old or that the hold was not applied. The guard hook lets review through.
 */
describe("F10: a release let through the hold says so with its age under a review too", () => {
  it("the first release of a new major, the only fix of `from`'s advisory: review for the major, and the reason gives the age", async () => {
    // 1.0.0 and 1.5.0 affected by A, fixed only in 2.0.0 (half a day old, the only 2.x release).
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.0": { at: daysAgo(400) }, "1.5.0": { at: daysAgo(100) }, "2.0.0": { at: daysAgo(0.5) } });
    net.osv = [advisory("GHSA-aaaa-1111-0001", "npm", "fixpkg", "2.0.0", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "2.0.0" });
    const age = (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "release_age")!;
    expect(age.effect).toBe("proceed");
    expect(age.evidence).toContain("a security fix is not held back");
    expect(r.verdict).toBe("review");
    // Before the fix: the reason is the upgrade_type finding alone.
    expect(r.reason).toContain("0.5 days");
  });
});

describe("F7: Go `v1` is a go get query, which installs the newest v1 release", () => {
  it("the answer does not say that writing it installs nothing new while v1.0.0 is installed", async () => {
    net.go["example.com/fixmod"] = {
      info: { "v1.0.0": daysAgo(400), "v1.0.1": daysAgo(300), "v1.2.0": daysAgo(100) },
      mods: { "*": "module example.com/fixmod\n\ngo 1.21\n" },
    };
    net.osv = [advisory("GO-2026-0001", "Go", "example.com/fixmod", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "Go", package: "example.com/fixmod", from: "v1.0.0", to: "v1" });
    expect(r.to).toBe("v1.2.0");
    expect(r.to_read_as).toContain('as "go get <module>@v1" reads it');
    // Before the fix: "v1 also admits v1.0.0, the installed release, which GO-2026-0001 affects: a lockfile that holds
    // v1.0.0 keeps it, so writing the range alone installs nothing new. To move off v1.0.0, pin v1.0.1 exactly or
    // refresh the lockfile for example.com/fixmod."
    expect(r.reason).not.toContain("installs nothing new");
  });
});
