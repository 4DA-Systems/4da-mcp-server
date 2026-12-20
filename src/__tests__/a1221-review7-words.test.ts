// SPDX-License-Identifier: Apache-2.0
/**
 * Review 7 (hold v3): sentences of the hold that are false in the case they are said in.
 *
 * W7-1. The let-through sentence says "every other release on its line or below it that is past the
 *   hold (N of them) is affected by an advisory ... whose record declares T clear". The pool leaves
 *   out a release the project's Python cannot install (when T supports it): such a release, settled,
 *   below T and clear of every advisory, is not counted and not mentioned, so "every other release
 *   ... is affected" is false. The sentence must say which releases it speaks of.
 * W7-2. "... so no settled release can take its place" is said where a settled release clear of
 *   every advisory sits above T on another line (PyPI lines are X.Y series): with no `from`, that
 *   release can take its place.
 * W7-3. The named fix below T, a PyPI release whose first file is 300 days old and that was given a
 *   file 0.5 days ago, is said to be "300 days old and itself inside the hold".
 *
 * Before the fix: W7-1 said "every other release on its line (==1.0.*) or below it that is past the
 * hold (2 of them) is affected", not counting 0.9.0; W7-2 said "so no settled release can take its
 * place"; W7-3 said "300 days old and itself inside the hold"; W7-4 named 1.0.5 (the PYSEC record's
 * fix) as the GHSA record's when the PYSEC record came second.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

let net: Net;
let restore: () => void;
const dirs: string[] = [];
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
});
afterEach(() => {
  vi.unstubAllGlobals();
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

type Result = Record<string, any>;
function live(python: string | null): LiveIntelligence {
  const l = new LiveIntelligence(new Database(":memory:"));
  if (python) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r7-words-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
}
const check = async (item: Record<string, unknown>, python: string | null = null) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, live(python), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

describe("W7-1: the let-through sentence counts only the releases the project's Python can install, and says every other release is affected", () => {
  it("0.9.0 (settled, clean, below 1.0.4) needs Python 3.12; the project declares >=3.9: the sentence must not say every other release below 1.0.4 is affected (since review 10 PyPI lets nothing through, so no count is said)", async () => {
    net.pypi.fixpy = {
      releases: {
        "0.9.0": [{ upload_time_iso_8601: daysAgo(400), requires_python: ">=3.12" }],
        "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.8" }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.8" }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.8" }],
      },
      requires: { "0.9.0": [], "1.0.0": [], "1.0.1": [], "1.0.4": [] },
    };
    net.osv = [advisory("PYSEC-2026-9711", "PyPI", "fixpy", "1.0.4", { severity: "HIGH", introduced: "1.0.0" })];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, ">=3.9"));
    // v3.1 let it through, "(2 of them, not counting 1 that declares no support for the project's Python)".
    // Review 10, R10-1: PyPI lets nothing inside the hold through, so no let-through count is said there.
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("but on PyPI no release inside the hold is let through");
    expect(age.evidence).not.toMatch(/every other release .* is affected/);
    expect(age.evidence).not.toContain("0.9.0");
  });
});

describe("W7-2: 'no settled release can take its place' beside a settled clean release on a newer line", () => {
  it("PyPI, no `from`: 5.1.3 is settled and clear of every advisory; the young backport fix 4.2.17 was let through 'so no settled release can take its place' (it waits since review 10)", async () => {
    net.pypi.fixpy = {
      releases: {
        "4.2.0": [{ upload_time_iso_8601: daysAgo(500) }],
        "4.2.16": [{ upload_time_iso_8601: daysAgo(300) }],
        "5.1.3": [{ upload_time_iso_8601: daysAgo(100) }],
        "4.2.17": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "4.2.0": [], "4.2.16": [], "5.1.3": [], "4.2.17": [] },
    };
    net.osv = [
      {
        id: "PYSEC-2026-9712",
        aliases: [],
        summary: "fixpy advisory",
        database_specific: { severity: "HIGH" },
        // Published with the fix, so it names 4.2.17 (v3.1 A).
        published: daysAgo(0.6),
        affected: [{ package: { name: "fixpy", ecosystem: "PyPI" }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.2.17" }, { introduced: "5.0" }, { fixed: "5.1.3" }] }] }],
      } as unknown as OsvVulnerability,
    ];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "4.2.17" }));
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence, age.evidence).not.toContain("no settled release can take its place");
    expect(age.evidence).toContain("no settled release on its line or below it can take its place, but on PyPI");
  });
});

/**
 * W7-4. `fixedForFrom` is keyed by each record's id AND its aliases, and a later record overwrites an
 * earlier one's own id (dependency-check-versions.ts fixedForFromOf: `for (const id of [a.id,
 * ...aliases]) out[id] = fixed`). A GHSA record and its PYSEC twin often name different fixes; the
 * note then says the GHSA record names the PYSEC record's fix.
 */
describe("W7-4: the why-note names the fix of the record it names, not its alias's", () => {
  it.each([false, true])("GHSA names 1.0.4, its PYSEC alias names 1.0.5; from 1.0.3 to the young 1.0.6 (records listed PYSEC first: %s): each sentence names its own record's fix", async (pysecFirst) => {
    net.pypi.fixpy = {
      releases: {
        "1.0.3": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(300) }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(200) }],
        "1.0.6": [{ upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.3": [], "1.0.4": [], "1.0.5": [], "1.0.6": [] },
    };
    const ghsa = advisory("GHSA-r7r7-alia-0001", "PyPI", "fixpy", "1.0.4", { severity: "HIGH", aliases: ["PYSEC-2026-9714"] });
    const pysec = advisory("PYSEC-2026-9714", "PyPI", "fixpy", "1.0.5", { severity: "HIGH", aliases: ["GHSA-r7r7-alia-0001"] });
    net.osv = pysecFirst ? [pysec, ghsa] : [ghsa, pysec];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.3", to: "1.0.6" }));
    expect(age.effect).toBe("wait");
    const own: Record<string, string> = { "GHSA-r7r7-alia-0001": "1.0.4", "PYSEC-2026-9714": "1.0.5" };
    const said = [...age.evidence.matchAll(/(\S+) affects 1\.0\.3 and not 1\.0\.6, but the release its record names as fixed for 1\.0\.3 is (\S+), not 1\.0\.6/g)].map((m) => [m[1], m[2]]);
    expect(said.length, age.evidence).toBeGreaterThan(0);
    for (const [id, fix] of said) expect(fix, `${id}: ${age.evidence}`).toBe(own[id]);
  });
});

describe("W7-3: the named fix below `to`, given a file inside the hold, is not '300 days old and itself inside the hold'", () => {
  it("PyPI 1.0.4 (first file 300 days, a file added 0.5 days ago) below a young 1.0.5", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(300) }, { upload_time_iso_8601: daysAgo(0.5) }],
        "1.0.5": [{ upload_time_iso_8601: daysAgo(0.4) }],
      },
      requires: { "1.0.0": [], "1.0.4": [], "1.0.5": [] },
    };
    net.osv = [advisory("PYSEC-2026-9713", "PyPI", "fixpy", "1.0.4", { severity: "HIGH" })];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.5" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence, age.evidence).not.toContain("300 days old and itself inside the hold");
    expect(age.evidence).toMatch(/itself inside the hold \(a file was added to it 0\.5 days ago\)/);
  });
});
