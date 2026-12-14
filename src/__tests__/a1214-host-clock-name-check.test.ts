// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, m3, the last age still read off the host's clock: a near-miss name's own.
 *
 * dependency_check calls a new npm or PyPI dependency one slip from a popular package established,
 * or brand new, partly by how long ago it was first published: this host's "now" minus the
 * registry's date. A first publish dated after the clock was already said by its date
 * (a1214-release-age-host-clock.test.ts). A clock the registries' own answers say is off was not:
 * on a host 400 days behind, a name first published 420 days ago was "avoid ... it is 20 days old",
 * and on one 10 days ahead a name 85 days old with enough downloads was "established in its own
 * right".
 *
 * Now, with the clock known to be off, the name check states no age and judges none: the name is
 * never called established or brand new on the strength of it, the evidence gives the date and
 * says which way the clock is off, and what reads no clock (the downloads, install-time scripts)
 * stands. A clock nothing doubts answers as before.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { clearHostClock, noteServerClock, type HostClockSkew } from "../live/host-clock.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { nameCheckSignal } from "../tools/dependency-check-nearmiss.js";
import { pypiNameCheckSignal } from "../tools/dependency-check-nearmiss-pypi.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const DAY = 86_400_000;
const NOW = new Date("2026-12-14T00:00:00Z");
const at = (daysFromNow: number, now = NOW) => new Date(now.getTime() + daysFromNow * DAY).toISOString();

const AHEAD: HostClockSkew = { direction: "ahead", ms: 10 * DAY, host: "registry.npmjs.org" };
const BEHIND: HostClockSkew = { direction: "behind", ms: 400 * DAY, host: "pypi.org" };
/** An age, however the name check writes one: "35 days ago", "it is 20 days old", `"age_days":35`. */
const AGE = /\d+ days? (?:ago|old)|"age_days":\d/;

type NpmInput = Parameters<typeof nameCheckSignal>[0];
/** expres, 12 downloads a week against express's 195 million, first published 35 days before the host's clock. */
const expres = (over: Partial<NpmInput> = {}) =>
  nameCheckSignal({
    package: "expres",
    nearMiss: { of: "express", closeness: "one_edit" },
    downloads: { status: "ok", downloads: 12 },
    popularDownloads: { status: "ok", downloads: 195_000_000 },
    createdAt: at(-35),
    installScripts: [],
    now: NOW,
    ...over,
  });

/** numpi with one release, first published at `createdAt`. */
const numpi = (createdAt: string, clock?: HostClockSkew | null) =>
  pypiNameCheckSignal({
    package: "numpi",
    nearMiss: { of: "numpy", closeness: "one_edit" },
    index: { ecosystem: "PyPI", name: "numpi", createdAt, releases: { "0.0.1": { version: "0.0.1" } } } as unknown as PackageReleaseIndex,
    now: NOW,
    clock,
  });

describe("the npm name check under a host clock known to be off: no age is stated or judged", () => {
  it("10 days ahead: \"first published 35 days ago\" is not said (it was), the date and the clock are", () => {
    const s = expres({ clock: AHEAD });
    expect(s.effect).toBe("review");
    expect(s.value).toMatchObject({ first_published: at(-35), age_days: null, host_clock: "ahead", weekly_downloads: 12 });
    expect(s.evidence).toContain(
      `its first publish is dated ${at(-35)}, and its age was not judged: this host's clock (2026-12-14T00:00:00.000Z) is about 10 days ahead of the time the registries' own answers carried (their Date header; registry.npmjs.org last)`,
    );
    expect(s.evidence).toContain("it has 12 downloads a week (under 10,000), against 195,000,000 for express");
    expect(s.evidence).toContain("Did you mean express?");
    expect(s.evidence).toMatch(/Set the host's clock and ask again\.$/);
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("400 days behind: a name first published 420 days ago is not \"avoid ... it is 20 days old\" (it was)", () => {
    const s = expres({ createdAt: at(-20), clock: BEHIND });
    expect(s.effect).toBe("review");
    expect(s.value).toMatchObject({ age_days: null, host_clock: "behind" });
    expect(s.evidence).toContain("is about 400 days behind the time the registries' own answers carried (their Date header; pypi.org last)");
    expect(s.evidence).not.toContain("Do not install it");
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("downloads alone do not make the name established while its age is not judged (85 days old, it was \"established in its own right\")", () => {
    const s = expres({ downloads: { status: "ok", downloads: 300_000 }, createdAt: at(-95), clock: AHEAD });
    expect(s.effect).toBe("review");
    expect(s.evidence).not.toContain("established in its own right");
    expect(s.evidence).toContain(`its first publish is dated ${at(-95)}, and its age was not judged`);
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("what reads no clock stands: a low count and install-time scripts are avoid, and still no age", () => {
    const s = expres({ createdAt: at(-20), installScripts: ["postinstall"], clock: AHEAD });
    expect(s.effect).toBe("avoid");
    expect(s.evidence).toContain("where it runs install-time scripts (postinstall), is how a typo-squat looks before it is taken down. Do not install it.");
    expect(s.evidence).toContain("its age was not judged");
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("no first-publish date: there was no age to withhold, and nothing is said of the clock", () => {
    const s = expres({ createdAt: null, clock: AHEAD });
    expect(s.effect).toBe("review");
    expect((s.value as Record<string, unknown>).host_clock).toBeUndefined();
    expect(s.evidence).not.toContain("this host's clock");
  });

  it("a clock nothing doubts: worded and judged as before", () => {
    const young = expres({ createdAt: at(-5), clock: null });
    expect(young.effect).toBe("avoid");
    expect(young.evidence).toContain("it was first published 5 days ago");
    expect(young.evidence).toContain("it is 5 days old");
    expect(young.value).toMatchObject({ age_days: 5 });
    expect((young.value as Record<string, unknown>).host_clock).toBeUndefined();
    const established = expres({ downloads: { status: "ok", downloads: 300_000 }, createdAt: at(-95) });
    expect(established.effect).toBe("info");
    expect(established.evidence).toContain("established in its own right");
    expect(established.value).toMatchObject({ age_days: 95 });
  });
});

describe("the PyPI name check under a host clock known to be off: no age is stated or judged", () => {
  it("400 days behind: a project first published 420 days ago is not \"avoid ... 20 days old\" (it was)", () => {
    const s = numpi(at(-20), BEHIND);
    expect(s.effect).toBe("review");
    expect(s.value).toMatchObject({ first_published: at(-20), age_days: null, host_clock: "behind", releases: 1 });
    expect(s.evidence).toContain(
      "Its age was not judged: this host's clock (2026-12-14T00:00:00.000Z) is about 400 days behind the time the registries' own answers carried (their Date header; pypi.org last). Set the host's clock and ask again.",
    );
    expect(s.evidence).toContain(`numpi: first published ${at(-20).slice(0, 10)}, 1 release`);
    expect(s.evidence).toContain("Did you mean numpy?");
    expect(s.evidence).not.toContain("Do not install it");
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("10 days ahead: no age in the answer (it carried age_days: 35 for a project 25 days old)", () => {
    const s = numpi(at(-35), AHEAD);
    expect(s.effect).toBe("review");
    expect(s.value).toMatchObject({ age_days: null, host_clock: "ahead" });
    expect(s.evidence).toContain("Its age was not judged: this host's clock (2026-12-14T00:00:00.000Z) is about 10 days ahead");
    expect(JSON.stringify(s)).not.toMatch(AGE);
  });

  it("a clock nothing doubts: worded and judged as before", () => {
    for (const s of [numpi(at(-5)), numpi(at(-5), null)]) {
      expect(s.effect).toBe("avoid");
      expect(s.evidence).toContain("A near-miss name 5 days old");
      expect(s.value).toMatchObject({ age_days: 5 });
      expect((s.value as Record<string, unknown>).host_clock).toBeUndefined();
    }
  });
});

describe("dependency_check: the registries' answers say the host's clock is off, and the name check judges no age", () => {
  const live = () => new LiveIntelligence(new Database(":memory:"));
  /** The registries' answers carried a time `days` from this host's (negative: the host is ahead). */
  const registriesSay = (days: number, host: string) => noteServerClock(host, new Headers({ date: new Date(Date.now() + days * DAY).toUTCString() }));
  /** api.npmjs.org answers last week's downloads for these names (the bulk and the single form); every other host as `stubNet` has it. */
  function withDownloads(counts: Record<string, number>): void {
    const inner = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const u = new URL(String(input));
        if (u.hostname !== "api.npmjs.org") return inner(input, init);
        const names = decodeURIComponent(u.pathname.split("/").pop()!).split(",");
        const one = (n: string) => (Object.hasOwn(counts, n) ? { downloads: counts[n], package: n } : null);
        const body = names.length === 1 ? one(names[0]) : Object.fromEntries(names.map((n) => [n, one(n)]));
        return new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
      }),
    );
  }
  type Result = Awaited<ReturnType<typeof executeDependencyCheck>>["results"][number];
  const nameCheck = (r: Result) => r.signals.find((s) => s.id === "name_check") as { value: Record<string, unknown>; effect: string; evidence: string };
  const check = async (item: unknown, now: Date) => executeDependencyCheck(noDb, { items: [item] } as never, live(), { now });

  let restore: () => void;
  beforeAll(() => {
    restore = onlineForTests();
  });
  afterAll(() => restore());
  beforeEach(() => {
    clearHostClock();
    clearNpmDownloadsMemo();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearHostClock();
  });

  it("PyPI, 400 days behind: numpi is not \"avoid ... 20 days old\"; a right clock says avoid, as before", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.pypi.numpi = { releases: { "0.1.0": [{ upload_time_iso_8601: at(-20, hostNow) }] }, requires: { "0.1.0": null } };
    stubNet(net);
    registriesSay(400, "pypi.org");
    const out = await check({ ecosystem: "PyPI", package: "numpi", to: "0.1.0" }, hostNow);
    const r = out.results[0];
    expect(nameCheck(r)).toMatchObject({ effect: "review", value: { near_miss_of: "numpy", age_days: null, host_clock: "behind", releases: 1 } });
    expect(nameCheck(r).evidence).toContain("Its age was not judged: this host's clock (");
    expect(nameCheck(r).evidence).toContain("is about 400 days behind the time the registries' own answers carried (their Date header; pypi.org last)");
    // The release's own age is not judged either, so nothing in the answer lets the name through.
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Did you mean numpy?");
    expect(JSON.stringify(out)).not.toMatch(AGE);

    vi.unstubAllGlobals();
    clearHostClock();
    stubNet(net);
    registriesSay(0, "pypi.org");
    const right = (await check({ ecosystem: "PyPI", package: "numpi", to: "0.1.0" }, hostNow)).results[0];
    expect(right.verdict).toBe("avoid");
    expect(nameCheck(right)).toMatchObject({ effect: "avoid", value: { age_days: 20 } });
    expect(nameCheck(right).evidence).toContain("A near-miss name 20 days old");
  });

  it("npm, 10 days ahead: expres is not \"first published 35 days ago\"; a right clock says so, as before", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.npm.expres = npmDoc("expres", { "1.0.0": { at: at(-35, hostNow) } });
    const stub = () => {
      stubNet(net);
      withDownloads({ expres: 12, express: 195_000_000 });
    };
    stub();
    registriesSay(-10, "registry.npmjs.org");
    const out = await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow);
    const r = out.results[0];
    expect(nameCheck(r)).toMatchObject({ effect: "review", value: { near_miss_of: "express", weekly_downloads: 12, age_days: null, host_clock: "ahead" } });
    expect(nameCheck(r).evidence).toContain(`its first publish is dated ${at(-35, hostNow)}, and its age was not judged: this host's clock (`);
    expect(nameCheck(r).evidence).toContain("is about 10 days ahead of the time the registries' own answers carried (their Date header; registry.npmjs.org last)");
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("Did you mean express?");
    expect(JSON.stringify(out)).not.toMatch(AGE);

    vi.unstubAllGlobals();
    clearHostClock();
    clearNpmDownloadsMemo();
    stub();
    registriesSay(0, "registry.npmjs.org");
    const right = (await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow)).results[0];
    expect(nameCheck(right)).toMatchObject({ effect: "review", value: { age_days: 35 } });
    expect(nameCheck(right).evidence).toContain("it was first published 35 days ago");
    expect(right.verdict).toBe("review");
  });

  it("npm, 400 days behind: expres, first published 420 days ago, is not \"avoid ... it is 20 days old\"", async () => {
    const hostNow = new Date();
    const net: Net = emptyNet();
    net.npm.expres = npmDoc("expres", { "1.0.0": { at: at(-20, hostNow) } });
    stubNet(net);
    withDownloads({ expres: 12, express: 195_000_000 });
    registriesSay(400, "registry.npmjs.org");
    const out = await check({ ecosystem: "npm", package: "expres", to: "1.0.0" }, hostNow);
    const r = out.results[0];
    expect(nameCheck(r)).toMatchObject({ effect: "review", value: { age_days: null, host_clock: "behind" } });
    expect(nameCheck(r).evidence).not.toContain("Do not install it");
    expect(r.verdict).toBe("unknown");
    expect(JSON.stringify(out)).not.toMatch(AGE);
  });
});
