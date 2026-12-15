// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R2: a failed weekly-downloads lookup lowered a verdict. A near-miss name 5 days
 * old with a postinstall script and 3 downloads a week is `avoid`; with api.npmjs.org answering 500
 * or 429 the same name was `review`, which the guard lets a caller write, because the strong evidence
 * was counted only beside a count that was read.
 *
 * Now evidence that could not be read leaves the name unverified: brand new or running install-time
 * scripts, with the count (or the popular package's count it is measured against) unread, is
 * `unknown`. A failed lookup beside no such evidence stays `review` (never "established"), and a
 * count that was read answers as before.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { nameCheckSignal } from "../tools/dependency-check-nearmiss.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const NOW = new Date("2026-12-15T00:00:00Z");
const at = (daysFromNow: number, now = NOW) => new Date(now.getTime() + daysFromNow * DAY).toISOString();

type Input = Parameters<typeof nameCheckSignal>[0];
const FAILED: Input["downloads"] = { status: "unreachable", detail: "api.npmjs.org answered HTTP 500" };
/** expres, one character from express, 400 days old, no install scripts, 12 downloads a week. */
const expres = (over: Partial<Input> = {}) =>
  nameCheckSignal({
    package: "expres",
    nearMiss: { of: "express", closeness: "one_edit" },
    downloads: { status: "ok", downloads: 12 },
    popularDownloads: { status: "ok", downloads: 195_000_000 },
    createdAt: at(-400),
    installScripts: [],
    now: NOW,
    ...over,
  });

describe("the npm name check: a failed downloads lookup never lowers the answer", () => {
  it("5 days old with a postinstall script: avoid with the count read, unknown with it unread (it was review)", () => {
    const read = expres({ createdAt: at(-5), installScripts: ["postinstall"] });
    expect(read.effect).toBe("avoid");
    const unread = expres({ createdAt: at(-5), installScripts: ["postinstall"], downloads: FAILED, popularDownloads: undefined });
    expect(unread.effect).toBe("unknown");
    expect(unread.evidence).toContain("its weekly downloads could not be read (api.npmjs.org answered HTTP 500)");
    expect(unread.evidence).toContain("NOT CHECKED: whether anyone installs expres was not verified, and it is 5 days old and it runs install-time scripts (postinstall)");
    expect(unread.evidence).toContain("do not install it on this answer");
    expect(unread.evidence).toContain("Did you mean express?");
    expect(unread.evidence).not.toContain("only if the user confirms");
    expect(unread.value).toMatchObject({ downloads_lookup: "unreachable", weekly_downloads: null, age_days: 5, install_scripts: ["postinstall"] });
  });

  it("each strong fact alone is enough: brand new, or install-time scripts", () => {
    const fresh = expres({ createdAt: at(-29), downloads: FAILED });
    expect(fresh.effect).toBe("unknown");
    expect(fresh.evidence).toContain("was not verified, and it is 29 days old.");
    const scripted = expres({ installScripts: ["preinstall", "install"], downloads: FAILED });
    expect(scripted.effect).toBe("unknown");
    expect(scripted.evidence).toContain("was not verified, and it runs install-time scripts (preinstall, install).");
  });

  it("a first publish dated after the host's clock, with the count unread: unknown, said by its date", () => {
    const s = expres({ createdAt: at(3), downloads: FAILED });
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain("was not verified, and it is new by its publish date.");
  });

  it("the popular package's count unread, where the answer hangs on it (20,000 a week): unknown beside strong evidence", () => {
    const base = { downloads: { status: "ok", downloads: 20_000 } as const, createdAt: at(-5), installScripts: ["postinstall"] };
    // Read: 20,000 is under one thousandth of 195 million, so the name is not established: avoid.
    expect(expres(base).effect).toBe("avoid");
    const s = expres({ ...base, popularDownloads: { status: "unreachable", detail: "api.npmjs.org answered HTTP 429" } });
    expect(s.effect).toBe("unknown");
    expect(s.evidence).toContain("express's own count could not be read to compare");
  });

  it("a failed lookup beside no strong evidence stays review: never established, never unknown for nothing", () => {
    const old = expres({ downloads: FAILED });
    expect(old.effect).toBe("review");
    expect(old.evidence).toContain("Write expres only if the user confirms it is the package they want.");
    // 30 days is not "under 30 days": young (review), not brand new.
    expect(expres({ createdAt: at(-30), downloads: FAILED }).effect).toBe("review");
  });

  it("a count that was read answers as before", () => {
    expect(expres().effect).toBe("review");
    expect(expres({ createdAt: at(-5) }).effect).toBe("avoid");
    expect(expres({ downloads: { status: "ok", downloads: 300_000 } }).effect).toBe("info");
    // Established by a count that was read: brand new with scripts is still review, as before.
    expect(expres({ downloads: { status: "ok", downloads: 300_000 }, createdAt: at(-5), installScripts: ["postinstall"] }).effect).toBe("review");
    expect(expres({ downloads: { status: "no_data" }, installScripts: ["postinstall"] }).effect).toBe("avoid");
  });
});

describe("dependency_check: api.npmjs.org fails for a brand-new near-miss name with an install script", () => {
  let restore: () => void;
  let net: Net;
  beforeAll(() => {
    restore = onlineForTests();
  });
  afterAll(() => restore());
  beforeEach(() => {
    clearHostClock();
    clearNpmDownloadsMemo();
    net = emptyNet();
    const doc = npmDoc("expres", { "1.0.0": { at: at(-20, new Date()) } }) as { versions: Record<string, Record<string, unknown>> };
    doc.versions["1.0.0"].scripts = { postinstall: "node setup.js" };
    net.npm.expres = doc;
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearHostClock();
  });
  const check = async () => executeDependencyCheck(noDb, { items: [{ ecosystem: "npm", package: "expres", to: "1.0.0" }] } as never, new LiveIntelligence(new Database(":memory:")), { now: new Date() });

  it("the answer is unknown and leads NOT CHECKED, never review (it was)", async () => {
    net.failing.push("api.npmjs.org");
    stubNet(net);
    const out = await check();
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    expect(r.signals.find((s) => s.id === "name_check")).toMatchObject({ effect: "unknown", value: { downloads_lookup: "unreachable", near_miss_of: "express" } });
    expect(r.reason).toContain("Did you mean express?");
    expect(out.summary).toMatch(/^NOT CHECKED/);
  });

  it("with the counts read (none on record) the same name is avoid", async () => {
    stubNet(net);
    const inner = globalThis.fetch;
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const u = new URL(String(input));
      if (u.hostname !== "api.npmjs.org") return inner(input, init);
      const names = decodeURIComponent(u.pathname.split("/").pop()!).split(",");
      const one = (n: string) => (n === "express" ? { downloads: 195_000_000, package: n } : { downloads: 3, package: n });
      return new Response(JSON.stringify(names.length === 1 ? one(names[0]) : Object.fromEntries(names.map((n) => [n, one(n)]))), { status: 200, headers: { "content-type": "application/json" } });
    });
    const [r] = (await check()).results;
    expect(r.verdict).toBe("avoid");
  });
});
