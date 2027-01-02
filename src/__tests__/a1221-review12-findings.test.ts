// SPDX-License-Identifier: Apache-2.0
/**
 * Review 12 (hold v3.2, 60c137f): the FAILING tests, one per finding. Made-up names only (`zq`), stubbed
 * network. Each test states what the docs or the brief say and fails on what the product does.
 *
 * R12-1 (MINOR, words, older sentence / new claim): the maintainer's own named fix whose files span more
 *   than 10 minutes (cryptography 3.3.2 spread 14 files over 10.0 minutes) waits on "a file added" and
 *   the answer never says that a record names it as the fix. CHANGELOG 6.7.3: "On PyPI the fix a record
 *   names waits and says so"; the brief: "The answer must still say the release IS the fix a record names
 *   when it is".
 * R12-2 (MINOR, docs, new in v3.2): with `to` itself unsupported on the project's Python, a settled clean
 *   release whose Python requirement does not read is named as the stand-in, and in the same answer the
 *   range note says it "lists a Python requirement that could not be read". README: "it never names ...
 *   nor on PyPI one whose Python requirement does not read"; tool description: "it never names ... on
 *   PyPI one no file of which supports the project's Python or whose Python requirement does not read"
 *   (no exception stated there for an unsupported `to`, while the CHANGELOG states one for the first).
 *
 * Before the fix (hold v3.2): R12-1, with and without `from`, waited on "a file added to a release is
 * installed like a new release..." and named no record; R12-2 named 1.0.1 as the stand-in ("but 1.0.1 on
 * 1.0.4's line (==1.0.*), past the hold, has no advisory...", and "so it can be written instead" with no
 * record naming 1.0.4). Hold v3.3: the file-added wait says "The record of PYSEC-... names it as ...,
 * but a file added to a release is installed like a new release, ..."; a release whose Python
 * requirement does not read is never named, whatever `to` supports.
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
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();
const plusMs = (iso: string, ms: number) => new Date(Date.parse(iso) + ms).toISOString();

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
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-r12-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
};
const check = async (item: Record<string, unknown>, python: string | null = null, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, liveWith(python), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => ((r.signals ?? []) as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

type F = { upload_time_iso_8601: string | null; requires_python?: string | null };
function installPy(pkg: string, releases: Record<string, F[]>, recs: OsvVulnerability[]) {
  net.pypi[pkg] = { releases, requires: Object.fromEntries(Object.keys(releases).map((v) => [v, []])) } as never;
  net.osv = recs;
  stubNet(net);
}

describe("R12-1: the maintainer's own named fix, files spread over more than 10 minutes", () => {
  it.each([undefined, "1.0.3"])("FINDING: with from %s it waits as 'a file added', and never says that a record names it as the fix", async (from) => {
    const first = daysAgo(1);
    installPy(
      "zq-r12py",
      {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(300) }],
        "1.0.3": [{ upload_time_iso_8601: daysAgo(50) }],
        // An sdist, then wheels built on a slow runner: the last 20 minutes after the first (all the maintainer's).
        "1.0.4": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: plusMs(first, 9 * 60_000) }, { upload_time_iso_8601: plusMs(first, 20 * 60_000) }],
      },
      [advisory("PYSEC-2026-1201", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "0", published: daysAgo(1.1) })],
    );
    const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4", ...(from ? { from } : {}) });
    expect(r.verdict).toBe("wait");
    // What it says now: "...: a file added to a release is installed like a new release, so it is held until that
    // file is 3 days old, and never let through as a fix. It clears the hold at ...", with no record named.
    expect(ageOf(r).evidence).toContain("PYSEC-2026-1201");
  });
});

describe("R12-2: a release whose Python requirement does not read is named when `to` itself is unsupported", () => {
  const releases = (): Record<string, F[]> => ({
    "1.0.0": [{ upload_time_iso_8601: daysAgo(300), requires_python: ">=3.13" }],
    // Clean (below where the record opens), settled, and its Python requirement does not read (pip ignores it).
    "1.0.1": [{ upload_time_iso_8601: daysAgo(200), requires_python: ">=3.6.*" }],
    "1.0.2": [{ upload_time_iso_8601: daysAgo(100), requires_python: ">=3.13" }],
    "1.0.4": [{ upload_time_iso_8601: daysAgo(0.5), requires_python: ">=3.13" }],
  });
  it("FINDING: a named fix: release_age names 1.0.1 as the settled release that stands in", async () => {
    installPy("zq-r12py", releases(), [advisory("PYSEC-2026-1203", "PyPI", "zq-r12py", "1.0.4", { severity: "HIGH", introduced: "1.0.2", published: daysAgo(0.6) })]);
    const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4" }, ">=3.9");
    expect(r.verdict).toBe("wait");
    expect(r.reason).toContain("1.0.1 lists a Python requirement that could not be read");
    expect(ageOf(r).evidence).not.toContain("but 1.0.1 on 1.0.4's line (==1.0.*), past the hold, has no advisory");
  });
  it("FINDING: no record names 1.0.4: '1.0.1 ... so it can be written instead'", async () => {
    // 1.0.2 is affected (the record opens at it), so 1.0.1, the newest clean settled release, is the stand-in.
    installPy("zq-r12py", releases(), [advisory("PYSEC-2026-1204", "PyPI", "zq-r12py", "1.0.3", { severity: "HIGH", introduced: "1.0.2", published: daysAgo(400) })]);
    const r = await check({ ecosystem: "PyPI", package: "zq-r12py", to: "1.0.4" }, ">=3.9");
    expect(r.verdict).toBe("wait");
    expect(`${ageOf(r).evidence} ${r.reason}`).not.toMatch(/1\.0\.1[^|]*written instead|write instead: 1\.0\.1/);
  });
});
