// SPDX-License-Identifier: Apache-2.0
/**
 * Review 7 (hold v3, 2026-12-21): PyPI, where a publish token can add a file to any existing release.
 * The hold dated a release by its newest file, so a SETTLED clean release that is given a file became
 * "inside the hold" (settled: "no"), and a release inside the hold never holds the judged release
 * back (dependency-check-hold.ts L3: only settled or unknown-age neighbours do). The token holder's
 * own act thus emptied the neighbourhood of everything that could stand in, and the young named fix
 * they published was let through. Correct: a release whose FIRST file is past the hold still holds
 * the judged release back (it is never named, since installing it now takes the new file).
 *
 * Before the fix: R7-1's two ATTACK cases answered proceed (`hold_waived`, and with `from` "a
 * security fix is not held back"); R7-1d's answered proceed with and without `from`; R7-1c's answered
 * proceed for both specs. Now each waits: a release whose first file is past the hold and that gained a
 * later file inside it is "settled unknown" (`file_added`) and holds T back (v3.1 C); a release that
 * gained a file more than 10 minutes after its first is never let through (v3.1 B); a release supports
 * the project's Python when any of its files does (v3.1 D).
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
const check = async (item: Record<string, unknown>, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

/** The record: 1.0.0 up to the fix 1.0.4 affected; 0.9.0 below where it opens is clean. */
function install(files: Record<string, string[]>) {
  net.pypi.fixpy = {
    releases: Object.fromEntries(Object.entries(files).map(([v, ts]) => [v, ts.map((t) => ({ upload_time_iso_8601: t }))])),
    requires: Object.fromEntries(Object.keys(files).map((v) => [v, []])),
  };
  net.osv = [advisory("PYSEC-2026-9701", "PyPI", "fixpy", "1.0.4", { severity: "HIGH", introduced: "1.0.0" })];
  stubNet(net);
}

describe("R7-1: adding a file to a settled clean release takes it out of the hold's neighbourhood", () => {
  it("control: 0.9.0, settled and clean, holds the young named fix 1.0.4 back and is named", async () => {
    install({ "0.9.0": [daysAgo(400)], "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [daysAgo(0.5)] });
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" });
    expect(ageOf(r).effect).toBe("wait");
    expect(r.reason).toContain("0.9.0");
  });

  it("ATTACK: the token holder publishes 1.0.4 and adds a wheel to 0.9.0: still wait (0.9.0's first file is 400 days old)", async () => {
    install({ "0.9.0": [daysAgo(400), daysAgo(0.4)], "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [daysAgo(0.5)] });
    for (const format of ["detailed", "concise"] as const) {
      const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, format);
      expect(r.verdict, `${format}: ${r.reason}`).toBe("wait");
    }
  });

  it("ATTACK, the stated known limit made total: the real fix 1.0.4 (100 days) is deleted and uploaded again, and a file is added to the later clean 1.0.5: still wait", async () => {
    // Before: 1.0.5 (50 days, clean) stands in for a re-uploaded 1.0.4, so the known limit needs 1.0.4 to be the newest release.
    install({ "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [daysAgo(0.5)], "1.0.5": [daysAgo(50)] });
    expect((await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" })).verdict).toBe("wait");
    // After a wheel is added to 1.0.5, nothing settled is left beside 1.0.4 that is not worse.
    install({ "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [daysAgo(0.5)], "1.0.5": [daysAgo(50), daysAgo(0.4)] });
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" });
    expect(r.verdict, r.reason).toBe("wait");
    // And with `from`, the security-fix ground.
    const f = await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.1", to: "1.0.4" });
    expect(f.verdict, f.reason).toBe("wait");
  });
});

/**
 * R7-1d: a file added to the named fix itself while it is still inside the hold. The maintainer
 * publishes the real fix 1.0.4 (a day ago); the token holder adds a wheel to it 0.2 days ago (pip
 * prefers a wheel over the sdist, and a platform-specific one over a pure one). The file-added rule
 * covers only a release whose FIRST file is past the hold (dependency-check-reason.ts holdRulingOf
 * `fileAdded`), so 1.0.4 is still "the named fix" and is let through, the token holder's file with
 * it. The rule rests L1 on content the threat model says a PyPI token holder controls. Of the 125
 * PyPI fixes the measurement lets through on day one, 4 gained a file more than 10 minutes after
 * their first (r7-hold/pypi-fix-spread.txt): holding those costs little.
 */
describe("R7-1d: a file added to a young named fix inside its own hold", () => {
  it("1.0.4 published 1 day ago by the maintainer, a wheel added 0.2 days ago: not let through until that file is 3 days old", async () => {
    install({ "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [daysAgo(1), daysAgo(0.2)] });
    for (const from of [undefined, "1.0.1"]) {
      const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4", ...(from ? { from } : {}) });
      expect(r.verdict, `${from}: ${r.reason}`).toBe("wait");
    }
  });
  it("control: the same files uploaded together (moments apart) are the named fix (up to v3.1 let through; review 10, R10-1: PyPI lets nothing inside the hold through)", async () => {
    const first = daysAgo(1);
    install({ "1.0.0": [daysAgo(300)], "1.0.1": [daysAgo(200)], "1.0.4": [first, new Date(Date.parse(first) + 60_000).toISOString()] });
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain("names it as a fixed release, and no settled release on its line or below it can take its place, but on PyPI no release inside the hold is let through");
  });
});

/**
 * R7-1c: the same token, three days ahead, adds to each clean settled release one file whose
 * `requires_python` no project can meet (or that does not read). The release's Python requirement is
 * read as EVERY file's at once (pypi-releases.ts releaseRequiresPython joins them with ","), so the
 * release reads "does not support the project's Python" although pip installs its old files on that
 * Python as before; the hold's pool drops a release the project's Python "cannot install" whenever
 * the judged release can (dependency-check-versions.ts holdShape), so it no longer holds 1.0.4 back.
 * Correct: a release any of whose files supports the project's Python is installable on it.
 */
describe("R7-1c: a file with an impossible requires_python, added past the hold, takes a clean release out of the pool for any project that declares its Python", () => {
  const dirs: string[] = [];
  afterEach(() => {
    for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });
  const live = () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r7-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), '[project]\nname = "app"\nrequires-python = ">=3.9"\n');
    const l = new LiveIntelligence(new Database(":memory:"));
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
    return l;
  };
  const files = (extra: { requires_python: string } | null) => {
    net.pypi.fixpy = {
      releases: {
        "0.9.0": [{ upload_time_iso_8601: daysAgo(400), requires_python: ">=3.8" }, ...(extra ? [{ upload_time_iso_8601: daysAgo(4), ...extra }] : [])],
        "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.8" }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.8" }],
        "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.8" }],
      },
      requires: { "0.9.0": [], "1.0.0": [], "1.0.1": [], "1.0.4": [] },
    };
    net.osv = [advisory("PYSEC-2026-9701", "PyPI", "fixpy", "1.0.4", { severity: "HIGH", introduced: "1.0.0" })];
    stubNet(net);
  };
  const run = async () =>
    ((await executeDependencyCheck(noDb, { items: [{ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }], response_format: "detailed" } as never, live(), { now: NOW })) as unknown as { results: Result[] }).results[0];

  it("control: no extra file, 0.9.0 holds 1.0.4 back", async () => {
    files(null);
    expect((await run()).verdict).toBe("wait");
  });

  it.each([">=3.99", "garbage@@"])("ATTACK: a file requiring %s added 4 days ago to 0.9.0: still wait (pip installs 0.9.0's first file on Python 3.9)", async (spec) => {
    files({ requires_python: spec });
    const r = await run();
    expect(r.verdict, r.reason).toBe("wait");
  });
});
