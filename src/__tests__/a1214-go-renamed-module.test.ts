// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R1: every older version of a RENAMED Go module answered unknown. The retraction
 * read takes the newest version listed at the path asked for; for a renamed module that version's
 * go.mod declares the new path (github.com/imdario/mergo's v1.0.2 says dario.cat/mergo), and the
 * name check of this round called it "the go.mod of another module" and failed the whole read. 6.7.1
 * judged those versions (proceed / review).
 *
 * Now the older version is judged on its own evidence again and the answer says the module was
 * renamed (review at most). The version whose OWN go.mod declares the other path is still refused,
 * and a retraction the newest go.mod lists still withdraws the versions it names (the go command
 * reads that file's retract lines whatever path it declares).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveCache } from "../live/cache.js";
import { GoReleasesReader } from "../live/go-releases.js";
import { LiveIntelligence } from "../live/index.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-15T00:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const check = async (items: unknown[]) => executeDependencyCheck(noDb, { items } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW });
const reader = () => new GoReleasesReader(new LiveCache(new Database(":memory:")), new RateLimiter(DEFAULT_RATE_LIMITS));

const OLD = "example.com/fixture/oldname";
const NEW = "example.net/fixture/newname";
/** A module renamed at v1.2.0: v1.0.0 and v1.1.0 declare the old path, v1.2.0 the new one. */
const renamed = (newestGoMod = `module ${NEW}\n\ngo 1.21\n`) => ({
  info: { "v1.0.0": daysAgo(900), "v1.1.0": daysAgo(600), "v1.2.0": daysAgo(300) },
  mods: { "v1.0.0": `module ${OLD}\n\ngo 1.21\n`, "v1.1.0": `module ${OLD}\n\ngo 1.21\n`, "v1.2.0": newestGoMod },
});

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

describe("Go: an older version of a renamed module is judged, and the rename is said", () => {
  it("shape 1, the older version: review at most, never unknown, with the new path named", async () => {
    net.go[OLD] = renamed();
    const out = await check([{ ecosystem: "Go", package: OLD, to: "v1.1.0" }]);
    const [r] = out.results;
    expect(r.verdict).toBe("review");
    expect(r.reason).not.toMatch(/NOT CHECKED|were not read|could not be read/);
    expect(out.summary).not.toMatch(/^NOT CHECKED/);
    const signal = r.signals.find((s) => s.id === "yanked_or_deprecated")!;
    expect(signal.effect).toBe("review");
    expect(signal.value).toEqual({ deprecated: false, module_renamed: true, renamed_to: NEW, withdrawn: false });
    expect(signal.evidence).toContain(`${OLD} was renamed to ${NEW}`);
    expect(signal.evidence).toContain("the go.mod of v1.2.0");
    expect(signal.evidence).toContain("v1.1.0 still installs at this path");
    expect(r.reason).toContain(`renamed to ${NEW}`);
  });

  it("shape 1 with an upgrade between two older versions: the same", async () => {
    net.go[OLD] = renamed();
    const [r] = (await check([{ ecosystem: "Go", package: OLD, from: "v1.0.0", to: "v1.1.0" }])).results;
    expect(r.verdict).toBe("review");
    expect(r.reason).toContain(`renamed to ${NEW}`);
  });

  it("shape 2, the version whose own go.mod declares the new path: still refused (unknown, NOT CHECKED)", async () => {
    net.go[OLD] = renamed();
    // Named exactly, the module path check stops it (it reads that version's go.mod); as `latest`, the release reader's answer does.
    const exact = await check([{ ecosystem: "Go", package: OLD, to: "v1.2.0" }]);
    expect(exact.results[0].verdict).toBe("unknown");
    expect(exact.results[0].reason).toMatch(/^NOT CHECKED: `example\.com\/fixture\/oldname` is not a Go module path the go command accepts as written \(the module declares itself as `example\.net\/fixture\/newname`/);
    expect(exact.summary).toMatch(/^NOT CHECKED/);
    const out = await check([{ ecosystem: "Go", package: OLD, to: "latest" }]);
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toMatch(/^NOT CHECKED: Go module proxy answered with the go\.mod of another module \(example\.net\/fixture\/newname\) for example\.com\/fixture\/oldname@v1\.2\.0/);
    expect(r.reason).toContain(`check ${NEW} instead`);
    expect(out.summary).toMatch(/^NOT CHECKED/);
  });

  it("shape 2 at the reader: the renamed version's requirements stay a failed read, never the other module's", async () => {
    net.go[OLD] = renamed(`module ${NEW}\n\ngo 1.21\n\nrequire example.org/fixture/dep v1.0.0\n`);
    const r = reader();
    const index = await r.getReleases(OLD, ["v1.1.0"]);
    expect(index.status).toBe("ok");
    if (index.status !== "ok") return;
    expect(index.data.moduleRenamed).toEqual({ to: NEW, in: "v1.2.0" });
    expect(await r.getRequirements(OLD, "v1.2.0")).toEqual({ status: "unreachable", detail: `Go module proxy answered with the go.mod of another module (${NEW})` });
    expect((await r.getRequirements(OLD, "v1.1.0")).status).toBe("ok");
  });

  it("shape 3, the newest go.mod retracts an older version: that version is retracted (avoid), the others are judged", async () => {
    net.go[OLD] = renamed(`module ${NEW}\n\ngo 1.21\n\nretract v1.0.0 // published by mistake\n`);
    const out = await check([
      { ecosystem: "Go", package: OLD, to: "v1.0.0" },
      { ecosystem: "Go", package: OLD, to: "v1.1.0" },
    ]);
    expect(out.results[0].verdict).toBe("avoid");
    expect(out.results[0].signals.find((s) => s.id === "yanked_or_deprecated")!.value).toEqual({ retracted: true });
    expect(out.results[1].verdict).toBe("review");
  });

  it("a deprecated and renamed module says both", async () => {
    net.go[OLD] = renamed(`// Deprecated: use ${NEW} instead.\nmodule ${NEW}\n\ngo 1.21\n`);
    const [r] = (await check([{ ecosystem: "Go", package: OLD, to: "v1.1.0" }])).results;
    expect(r.verdict).toBe("review");
    const signal = r.signals.find((s) => s.id === "yanked_or_deprecated")!;
    expect(signal.value).toEqual({ deprecated: true, module_deprecated: true, withdrawn: false, module_renamed: true, renamed_to: NEW });
    expect(signal.evidence).toContain("is deprecated by its author");
    expect(signal.evidence).toContain(`was renamed to ${NEW}`);
  });

  it("a module that was not renamed carries no rename", async () => {
    net.go[OLD] = { info: { "v1.0.0": daysAgo(900), "v1.1.0": daysAgo(600) }, mods: { "*": `module ${OLD}\n\ngo 1.21\n` } };
    const index = await reader().getReleases(OLD, ["v1.1.0"]);
    expect(index.status === "ok" && index.data.moduleRenamed).toBe(undefined);
    const [r] = (await check([{ ecosystem: "Go", package: OLD, to: "v1.1.0" }])).results;
    expect(r.verdict).toBe("proceed");
  });
});
