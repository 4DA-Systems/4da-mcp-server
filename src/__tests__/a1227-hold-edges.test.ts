// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, H7: two edges of the release-age hold's own reading.
 *
 * - crates.io's `created_at` was taken as it came: the number 2020 (not text) read as the first day of 2020, and a
 *   release with no date at all answered proceed. A publish time is a timestamp written as text.
 * - At 71 hours an answer said "published 3 days ago ...; releases younger than 3 days are held": the age was rounded
 *   to the nearest tenth, which reaches the hold's own length just under it. An age under the hold is rounded down.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const hoursAgo = (n: number) => new Date(NOW.getTime() - n * 3_600_000).toISOString();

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

const check = async (items: unknown[]) =>
  (await executeDependencyCheck(noDb, { items }, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Array<Record<string, any>> };
const ageOf = (r: Record<string, any>) => (r.signals as Array<{ id: string; value: any; evidence: string; effect: string }>).find((s) => s.id === "release_age")!;

describe("H7: a crates.io publish time that is not a timestamp written as text is no publish time", () => {
  const crate = (created_at: unknown) => {
    net.crates.edgecrate = {
      versions: [{ num: "1.0.0", created_at: created_at as string }],
      sparse: [{ name: "edgecrate", vers: "1.0.0", deps: [], cksum: "0", features: {}, yanked: false }],
    };
  };
  it.each([
    ["the number 2020", 2020],
    ["a number of milliseconds", 1_577_836_800_000],
    ["the text of a year alone", "2020"],
    ["a date with no time of day", "2020-01-01"],
    ["words", "last year"],
    ["true", true],
    ["an object", { at: "2020-01-01T00:00:00Z" }],
  ])("%s: the age is not judged, and the answer is not proceed", async (_name, created_at) => {
    crate(created_at);
    const r = (await check([{ ecosystem: "crates.io", package: "edgecrate", to: "=1.0.0" }])).results[0];
    expect(r.verdict).toBe("unknown");
    expect(ageOf(r).effect).toBe("unknown");
    expect(ageOf(r).evidence).toBe("The registry gives no publish time for 1.0.0.");
  });

  it.each([
    ["as crates.io writes it today", "2020-01-01T00:00:00.000000Z"],
    ["with an offset", "2020-01-01T00:00:00.000000+00:00"],
  ])("a timestamp %s is read as before", async (_name, created_at) => {
    crate(created_at);
    const r = (await check([{ ecosystem: "crates.io", package: "edgecrate", to: "=1.0.0" }])).results[0];
    expect(ageOf(r).effect).toBe("proceed");
    expect(ageOf(r).value.published_at).toBe(created_at);
  });
});

describe("H7: an age under the hold never reads as the hold's own length", () => {
  const ask = async (hours: number) => {
    net.npm.edgepkg = npmDoc("edgepkg", { "1.0.0": { at: hoursAgo(24 * 400) }, "1.0.1": { at: hoursAgo(hours) } });
    return ageOf((await check([{ ecosystem: "npm", package: "edgepkg", to: "1.0.1" }])).results[0]);
  };

  it.each([
    [71, 2.9],
    [71.5, 2.9],
    [71.99, 2.9],
    [70.7, 2.9],
    [69.5, 2.9],
    [48, 2],
    [36, 1.5],
  ])("%d hours old: held, and said as %d days", async (hours, days) => {
    const age = await ask(hours);
    expect(age.effect).toBe("wait");
    expect(age.value.days).toBe(days);
    expect(age.evidence).toContain(`was published ${days} day${days === 1 ? "" : "s"} ago`);
    expect(age.evidence).not.toMatch(/published 3 days ago/);
  });

  it.each([
    [72, 3],
    [72.01, 3],
    [73.3, 3.1],
    [24 * 10, 10],
  ])("%d hours old: past the hold, rounded to the nearest tenth as before (%d)", async (hours, days) => {
    const age = await ask(hours);
    expect(age.effect).toBe("proceed");
    expect(age.value.days).toBe(days);
  });
});
