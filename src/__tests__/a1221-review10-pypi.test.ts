// SPDX-License-Identifier: Apache-2.0
/**
 * Review 10 (hold v3.1, f21c21c): PyPI file rules. Made-up names only (`zq`), stubbed network.
 *
 * R10-1 (BLOCKER): FILE_ADDED_AFTER_MS leaves a 10-minute window after the maintainer's first upload of
 * the named fix. A PyPI API token can ADD files (it cannot delete them), so a token holder who watches the
 * project (its JSON API or RSS feed) and uploads a platform wheel within 10 minutes of the maintainer's
 * sdist rides the let-through: pip prefers a platform-specific wheel over the sdist and a pure wheel.
 * The file is under 3 days old and is not the maintainer's, and the answer is `proceed`.
 *
 * R10-2 (MINOR): a file added to a settled release OUTSIDE the hold (planted 3+ days ahead) that widens
 * its Python support brings it into the pool, where it satisfies L4 and turns a wait into a let-through.
 *
 * R10-3 (ORDINARY, older): a settled clean release whose requires_python the reader cannot read (pip
 * ignores an invalid Requires-Python and installs the file) is left out of the pool as if it declared
 * no support, and the answer says it "declares no support for the project's Python".
 *
 * Before the fix (hold v3.1): R10-1's three ATTACKs (a wheel 9.9 minutes after the sdist, with and
 * without `from`; one 5 minutes after) answered proceed, and its first control (sdist and wheel 1
 * minute apart) proceed as the rule intended; R10-2's ATTACK answered proceed (L4 met by the planted
 * file); R10-3's 0.9.0 was left out and 1.0.4 answered proceed. Hold v3.2: PyPI lets nothing inside
 * the hold through (dependency-check-hold.ts P), so every R10-1 case waits, the first control too,
 * and says the release is the fix its record names. R10-2 is moot (nothing to let through: it waits
 * with the planted file or without). R10-3: a release whose Python requirement does not read stays in
 * the pool, is never named, and is counted apart in true words.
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
const plusMin = (iso: string, m: number) => new Date(Date.parse(iso) + m * 60_000).toISOString();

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
const dirs: string[] = [];
afterEach(() => {
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});
const liveWith = (python: string | null) => {
  const l = new LiveIntelligence(new Database(":memory:"));
  if (python !== null) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r10-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
};
const check = async (item: Record<string, unknown>, python: string | null = null, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, liveWith(python), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

type F = { upload_time_iso_8601: string; requires_python?: string | null };
function install(releases: Record<string, F[]>, published?: string) {
  net.pypi["zq-fixpy"] = { releases, requires: Object.fromEntries(Object.keys(releases).map((v) => [v, []])) } as never;
  net.osv = [advisory("PYSEC-2026-9801", "PyPI", "zq-fixpy", "1.0.4", { severity: "HIGH", introduced: "1.0.0", ...(published ? { published } : {}) })];
  stubNet(net);
}

describe("R10-1: a file added to the maintainer's young fix within 10 minutes of its first rides the let-through", () => {
  const first = daysAgo(1);
  it("control: the maintainer's sdist and pure wheel, 1 minute apart: the named fix, and it waits (v3.1 let it through; nothing tells this wheel from the token holder's)", async () => {
    install({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.1": [{ upload_time_iso_8601: daysAgo(200) }], "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMin(first, 1) }] });
    const r = await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4" });
    expect(r.verdict).toBe("wait");
    expect(ageOf(r).evidence).toContain(
      "The record of PYSEC-2026-9801 names it as a fixed release, and no settled release on its line or below it can take its place, but on PyPI no release inside the hold is let through, not even a fix: an upload token can add a file to any release, pip installs the file it prefers, and nothing tells that file from the maintainer's.",
    );
    expect(ageOf(r).value).not.toHaveProperty("hold_waived");
  });
  it("control: the token holder's wheel 11 minutes after: wait", async () => {
    install({ "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.1": [{ upload_time_iso_8601: daysAgo(200) }], "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMin(first, 11) }] });
    expect((await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4" })).verdict).toBe("wait");
  });
  it.each([
    [9.9, undefined],
    [9.9, "1.0.1"],
    [5, undefined],
  ])("ATTACK: the token holder's platform wheel %s minutes after the maintainer's sdist (from %s): must wait (the wheel pip installs is under 3 days old and not the maintainer's)", async (m, from) => {
    install({
      "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }],
      "1.0.1": [{ upload_time_iso_8601: daysAgo(200) }],
      "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMin(first, 1) }, { upload_time_iso_8601: plusMin(first, m as number) }],
    });
    const r = await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4", ...(from ? { from } : {}) });
    expect(r.verdict, ageOf(r).evidence).toBe("wait");
    expect(ageOf(r).evidence).toContain("but on PyPI no release inside the hold is let through");
    expect(ageOf(r).evidence).not.toContain("a security fix is not held back");
  });
});

// Moot since v3.2: PyPI lets nothing inside the hold through, so a file that meets L4 has nothing to let through.
describe("R10-2: a file planted outside the hold widens a settled release's Python support and satisfies L4", () => {
  // The project declares >=3.8. 1.0.0 and 1.0.1 (affected) declare >=3.9 on every file: out of the pool.
  const base = (planted: boolean): Record<string, F[]> => ({
    "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.9" }],
    "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.9" }, ...(planted ? [{ upload_time_iso_8601: daysAgo(5), requires_python: ">=3.8" }] : [])],
    "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.8" }],
  });
  it("control: nothing settled in the pool, so L4 fails: wait", async () => {
    install(base(false));
    const r = await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4" }, ">=3.8");
    expect(r.verdict, ageOf(r).evidence).toBe("wait");
  });
  it("ATTACK: a >=3.8 file added to 1.0.1 five days ago (outside the hold): must still wait (CHANGELOG: adding a file to a settled release never helps a young one through)", async () => {
    install(base(true));
    const r = await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4" }, ">=3.8");
    expect(r.verdict, ageOf(r).evidence).toBe("wait");
  });
});

describe("R10-3: a settled clean release whose requires_python does not read (pip installs it) is left out, and said to declare no support", () => {
  it("0.9.0 (clean, 400 days, requires_python '>=3.6.*', which pip ignores as invalid) does not hold 1.0.4 back", async () => {
    install({
      "0.9.0": [{ upload_time_iso_8601: daysAgo(400), requires_python: ">=3.6.*" }],
      "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.6" }],
      "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.6" }],
      "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.6" }],
    });
    const r = await check({ ecosystem: "PyPI", package: "zq-fixpy", to: "1.0.4" }, ">=3.9");
    // The words called an unreadable requirement "no support"; now it holds 1.0.4 back, unnamed, said as it is.
    expect(ageOf(r).evidence).not.toContain("declares no support for the project's Python");
    expect(r.verdict, ageOf(r).evidence).toBe("wait");
    expect(ageOf(r).evidence).toContain("the Python requirement of it does not read, so whether the project's Python installs it is not known");
    expect(ageOf(r).evidence).not.toContain("written instead");
  });
});
