// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's v3.1 (review 7, 2026-12-21), end to end on the registries where each part
 * applies. On PyPI a publish token can change what any existing release installs (add a file pip
 * prefers) and delete releases, so there a settled release is not a fact its holder cannot produce.
 *
 * A (every registry) A record names T as the fix only if it was published no more than 7 days before
 *   T's first upload; a record with no readable `published` names nothing.
 * B (PyPI) A release that gained a file more than 10 minutes after its first is never let through: it
 *   waits until that file is 3 days old.
 * C (PyPI) A release whose first file is past the hold and that gained a file inside it still holds T
 *   back: settled "unknown" (`file_added`), never named, never counted as settled for L4.
 * D (PyPI) A release supports the project's Python if any of its files (not yanked) admits it; a file
 *   whose `requires_python` does not read counts for nothing.
 * H (npm) A `latest` tag naming an unpublished release reads as no tag.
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
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const minutesAfter = (iso: string, m: number) => new Date(Date.parse(iso) + m * 60_000).toISOString();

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
/** A LiveIntelligence whose project declares `python` (PyPI), or none. */
function live(python: string | null = null): LiveIntelligence {
  const l = new LiveIntelligence(new Database(":memory:"));
  if (python) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-v31-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
}
const check = async (item: Record<string, unknown>, python: string | null = null, format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, live(python), { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
/** What a let-through of the rule answers: PyPI lets nothing inside the hold through (hold v3.2, review 10, R10-1). */
const LET = (eco: string) => (eco === "PyPI" ? "wait" : "proceed");
const PYPI_NEVER = "but on PyPI no release inside the hold is let through, not even a fix";

type Eco = "npm" | "crates.io" | "PyPI" | "Go";
const CASES: Array<{ eco: Eco; pkg: string; id: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "fixpkg", id: "GHSA-v31v-npm1-aaaa", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "fixcrate", id: "RUSTSEC-2026-9311", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "fixpy", id: "PYSEC-2026-9311", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/fixmod", id: "GO-2026-9311", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];

/** One history on one registry and one record [introduced 0, fixed `fixed`], published `published` (undefined: none). */
function install(eco: Eco, history: Array<[string, number]>, fixed: string, published: string | undefined, extra: OsvVulnerability[] = []): void {
  const c = CASES.find((x) => x.eco === eco)!;
  if (eco === "npm") net.npm[c.pkg] = npmDoc(c.pkg, Object.fromEntries(history.map(([v, d]) => [v, { at: daysAgo(d) }])));
  if (eco === "crates.io") {
    net.crates[c.pkg] = {
      versions: [...history].sort((a, b) => cmpVersions(b[0], a[0])).map(([num, d]) => ({ num, created_at: daysAgo(d) })),
      sparse: history.map(([vers]) => ({ name: c.pkg, vers, deps: [], cksum: "0", features: {}, yanked: false })),
    };
  }
  if (eco === "PyPI") {
    net.pypi[c.pkg] = {
      releases: Object.fromEntries(history.map(([v, d]) => [v, [{ upload_time_iso_8601: daysAgo(d) }]])),
      requires: Object.fromEntries(history.map(([v]) => [v, []])),
    };
  }
  if (eco === "Go") net.go[c.pkg] = { info: Object.fromEntries(history.map(([v, d]) => [`v${v}`, daysAgo(d)])), mods: { "*": `module ${c.pkg}\n\ngo 1.21\n` } };
  const rec = advisory(c.id, eco, c.pkg, fixed, { severity: "HIGH", published: published ?? null });
  if (eco === "Go") (rec.affected![0].ranges![0] as { type: string }).type = "SEMVER";
  net.osv = [rec, ...extra];
  stubNet(net);
}

/** 1.0.0 to 1.0.3 settled and affected; 1.0.4, the fix the record names, 0.9 days old; 1.0.5 half a day old. */
const FIX_HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 200],
  ["1.0.3", 100],
  ["1.0.4", 0.9],
  ["1.0.5", 0.5],
];

describe.each(CASES)("A on $eco: a record names the fix only if it was published at most 7 days before the fix was", ({ eco, pkg, id, v, pin }) => {
  const both = async (to: string) => [await check({ ecosystem: eco, package: pkg, to: pin(to) }), await check({ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin(to) })];

  it("published 6.9 days before 1.0.4's upload: let through, with `from` and without (PyPI: named, and waits)", async () => {
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(0.9 + 6.9));
    for (const r of await both("1.0.4")) {
      expect(ageOf(r).effect, ageOf(r).evidence).toBe(LET(eco));
      if (eco === "PyPI") expect(ageOf(r).evidence).toContain(PYPI_NEVER);
    }
  });

  it("published after the fix (as most records are): let through (PyPI: named, and waits)", async () => {
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(0.1));
    for (const r of await both("1.0.4")) {
      expect(ageOf(r).effect, ageOf(r).evidence).toBe(LET(eco));
      if (eco === "PyPI") expect(ageOf(r).evidence).toContain(PYPI_NEVER);
    }
  });

  it("published 7.1 days before it: waits, and the why-note says the record is older than the release by that much", async () => {
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(0.9 + 7.1));
    for (const r of await both("1.0.4")) {
      expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
      expect(r.verdict).toBe("wait");
      expect(ageOf(r).evidence).toContain(`The record of ${id} names ${v("1.0.4")} as fixed, but it was published 7.1 days before ${v("1.0.4")} was: a release that appears long after its advisory is held like any other.`);
      // Never "names it as a fixed release": the sentences that call it a fix are not said.
      expect(ageOf(r).evidence).not.toMatch(/names it as (a|the) fixed release/);
      // Nor is the record said again among those that name another release as the fix.
      expect(ageOf(r).evidence).not.toContain(`is ${v("1.0.4")}, not ${v("1.0.4")}`);
    }
  });

  it("no readable `published`: the record names nothing, and the why-note says so", async () => {
    install(eco, FIX_HISTORY, "1.0.4", undefined);
    for (const r of await both("1.0.4")) {
      expect(ageOf(r).effect, ageOf(r).evidence).toBe("wait");
      expect(ageOf(r).evidence).toContain(`The record of ${id} names ${v("1.0.4")} as fixed, but no record of its issue gives a publish date`);
    }
    install(eco, FIX_HISTORY, "1.0.4", "not a date");
    expect(ageOf(await check({ ecosystem: eco, package: pkg, to: pin("1.0.4") })).effect).toBe("wait");
  });

  it("the young named fix below `to` is said to check only when its record is fresh for it", async () => {
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(0.9 + 30));
    for (const r of await both("1.0.5")) {
      expect(ageOf(r).effect).toBe("wait");
      expect(ageOf(r).evidence).not.toContain(`check ${v("1.0.4")} with dependency_check`);
    }
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(0.9 + 1));
    for (const r of await both("1.0.5")) expect(ageOf(r).evidence).toContain(`check ${v("1.0.4")} with dependency_check`);
  });
});

describe("A: one fresh record among stale ones is enough; the stale ones are said only when none is fresh", () => {
  it("npm: a stale record and a fresh one name 1.0.4: let through, naming the fresh one", async () => {
    install("npm", FIX_HISTORY, "1.0.4", daysAgo(400), [advisory("GHSA-v31v-npm2-bbbb", "npm", "fixpkg", "1.0.4", { severity: "HIGH", published: daysAgo(1) })]);
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe("proceed");
    expect(ageOf(r).evidence).toContain("the record of GHSA-v31v-npm2-bbbb names it as the fixed release for 1.0.3");
    expect(ageOf(r).evidence).not.toContain("GHSA-v31v-npm1-aaaa names it");
  });

  it("npm: four stale records: three are said and the fourth counted", async () => {
    const more = ["b", "c", "d"].map((k) => advisory(`GHSA-v31v-npm2-${k.repeat(4)}`, "npm", "fixpkg", "1.0.4", { severity: "HIGH", published: daysAgo(50) }));
    install("npm", FIX_HISTORY, "1.0.4", daysAgo(400), more);
    const age = ageOf(await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence.match(/names 1\.0\.4 as fixed, but it was published/g)?.length, age.evidence).toBe(3);
    expect(age.evidence).toContain("1 more record names it so and is older than 1.0.4 by more than 7 days.");
  });
});

/** PyPI histories with files: version -> [upload times], each file with an optional requires_python. */
type PyFiles = Record<string, Array<{ at: string; py?: string; yanked?: boolean }>>;
function installPy(files: PyFiles, records: OsvVulnerability[]): void {
  net.pypi.fixpy = {
    releases: Object.fromEntries(
      Object.entries(files).map(([v, fs]) => [v, fs.map((f) => ({ upload_time_iso_8601: f.at, ...(f.py !== undefined ? { requires_python: f.py } : {}), ...(f.yanked ? { yanked: true } : {}) }))]),
    ),
    requires: Object.fromEntries(Object.keys(files).map((v) => [v, []])),
  };
  net.osv = records;
  stubNet(net);
}
/** The record: 1.0.0 up to the fix 1.0.4 affected (0.9.0 below where it opens is clean), published with the fix. */
const REC = () => advisory("PYSEC-2026-9721", "PyPI", "fixpy", "1.0.4", { severity: "HIGH", introduced: "1.0.0", published: daysAgo(1.2) });

describe("B (PyPI): a release given a file more than 10 minutes after its first is never let through", () => {
  const first = daysAgo(1);
  const history = (late: number | null): PyFiles => ({
    "1.0.0": [{ at: daysAgo(300) }],
    "1.0.1": [{ at: daysAgo(200) }],
    "1.0.4": [{ at: first }, ...(late !== null ? [{ at: minutesAfter(first, late) }] : [])],
  });

  it("a wheel 11 minutes after the sdist: waits, with `from` and without, until that wheel is 3 days old", async () => {
    installPy(history(11), [REC()]);
    for (const from of [undefined, "1.0.1"]) {
      const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4", ...(from ? { from } : {}) });
      const age = ageOf(r);
      expect(age.effect, `${from}: ${age.evidence}`).toBe("wait");
      expect(age.value.newest_file_at).toBe(minutesAfter(first, 11));
      expect(age.value.hold_clears_at).toBe(new Date(Date.parse(minutesAfter(first, 11)) + 3 * 86_400_000).toISOString());
      expect(age.evidence).toContain("a file was added to it 11 minutes after its first");
      expect(age.evidence).toContain("never let through as a fix");
    }
  });

  it("a wheel 9 minutes after the sdist (uploaded together): the named fix, not said to be given a file (and, PyPI, never let through)", async () => {
    installPy(history(9), [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    // Up to v3.1: proceed. Review 10, R10-1: PyPI lets nothing inside the hold through.
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.value.newest_file_at).toBeUndefined();
    expect(age.evidence).not.toContain("a file was added");
    expect(age.evidence).toContain("The record of PYSEC-2026-9721 names it as a fixed release");
    expect(age.evidence).toContain(PYPI_NEVER);
  });

  it("a file 2 days after the first, its first file 4 days old: still the hold's, by that file", async () => {
    installPy({ "1.0.0": [{ at: daysAgo(300) }], "1.0.4": [{ at: daysAgo(4) }, { at: daysAgo(2) }] }, [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.value.hold_clears_at).toBe(new Date(NOW.getTime() + 86_400_000).toISOString());
  });
});

describe("C (PyPI): a settled release given a file inside the hold still holds T back, is never named and never counts as settled", () => {
  it("0.9.0 (clean, first file 400 days, a wheel 0.4 days ago): waits, saying a file was added to it, and 0.9.0 is not offered", async () => {
    installPy({ "0.9.0": [{ at: daysAgo(400) }, { at: daysAgo(0.4) }], "1.0.0": [{ at: daysAgo(300) }], "1.0.1": [{ at: daysAgo(200) }], "1.0.4": [{ at: daysAgo(0.5) }] }, [REC()]);
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" });
    const age = ageOf(r);
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain("another release of fixpy on its line (==1.0.*) or below it that is given a file inside the hold is not shown worse than 1.0.4");
    expect(age.evidence).toContain("a file was added to it inside the hold, its first file being past it, and installing it now takes that file");
    expect(age.evidence).not.toContain("0.9.0 on another line");
  });

  it("with `from`: 1.0.5 (clean, settled, above the re-uploaded fix 1.0.4) given a wheel 0.4 days ago still holds 1.0.4 back", async () => {
    installPy({ "1.0.0": [{ at: daysAgo(300) }], "1.0.1": [{ at: daysAgo(200) }], "1.0.4": [{ at: daysAgo(0.5) }], "1.0.5": [{ at: daysAgo(50) }, { at: daysAgo(0.4) }] }, [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", from: "1.0.1", to: "1.0.4" }));
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain("given a file inside the hold");
  });

  it("the same wheel 4 days ago (past the hold): 0.9.0 is settled and named in 1.0.4's place", async () => {
    installPy({ "0.9.0": [{ at: daysAgo(400) }, { at: daysAgo(4) }], "1.0.0": [{ at: daysAgo(300) }], "1.0.1": [{ at: daysAgo(200) }], "1.0.4": [{ at: daysAgo(0.5) }] }, [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("but 0.9.0 on another line (==0.9.*), below 1.0.4, past the hold, has no advisory");
  });

  it("an affected release given a file inside the hold holds the named fix back for that file, and is never the settled release beside it", async () => {
    // Control: 1.0.0 settled and affected beside the young fix: the named fix (up to v3.1 let through; PyPI never now).
    installPy({ "1.0.0": [{ at: daysAgo(300) }], "1.0.4": [{ at: daysAgo(0.5) }] }, [REC()]);
    const control = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    expect(control.effect).toBe("wait");
    expect(control.evidence).toContain(PYPI_NEVER);
    installPy({ "1.0.0": [{ at: daysAgo(300) }, { at: daysAgo(0.3) }], "1.0.4": [{ at: daysAgo(0.5) }] }, [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }));
    expect(age.effect, age.evidence).toBe("wait");
  });

  it("adding files to settled releases never turns a wait into a let-through", async () => {
    const files = (late: string[]): PyFiles =>
      Object.fromEntries(
        Object.entries({ "0.9.0": 400, "1.0.0": 300, "1.0.1": 200, "1.0.5": 50 }).map(([v, d]) => [v, [{ at: daysAgo(d) }, ...(late.includes(v) ? [{ at: daysAgo(0.2) }] : [])]]),
      );
    const effect = async (late: string[], from: string | undefined) => {
      installPy({ ...files(late), "1.0.4": [{ at: daysAgo(0.5) }] }, [REC()]);
      return ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4", ...(from ? { from } : {}) })).effect;
    };
    for (const from of [undefined, "1.0.1"]) {
      expect(await effect([], from)).toBe("wait");
      for (const late of [["0.9.0"], ["1.0.5"], ["0.9.0", "1.0.0", "1.0.1", "1.0.5"]]) expect(await effect(late, from), `${late} ${from}`).toBe("wait");
    }
  });
});

describe("D (PyPI): a release supports the project's Python if any of its files does", () => {
  /** 0.9.0's first file requires `base` (null: declares nothing), its others `extra`. */
  const files = (extra: Array<{ py?: string; yanked?: boolean }>, base: string | null = ">=3.8"): PyFiles => ({
    "0.9.0": [{ at: daysAgo(400), ...(base !== null ? { py: base } : {}) }, ...extra.map((e) => ({ at: daysAgo(400), ...e }))],
    "1.0.0": [{ at: daysAgo(300), py: ">=3.8" }],
    "1.0.1": [{ at: daysAgo(200), py: ">=3.8" }],
    "1.0.4": [{ at: daysAgo(0.5), py: ">=3.8" }],
  });

  it.each([[">=3.99"], ["garbage@@"], [">=3.10"]])("0.9.0 has a file requiring %s beside one requiring >=3.8: still in the pool, so 1.0.4 waits naming it", async (spec) => {
    installPy(files([{ py: spec }]), [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, ">=3.9"));
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain("0.9.0");
  });

  it("0.9.0's files require >=3.99 or do not read: left out (it is not named), and 1.0.4, the named fix, waits", async () => {
    installPy(files([{ py: "garbage@@" }], ">=3.99"), [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, ">=3.9"));
    // Up to v3.1: proceed, "not counting 1 that declares no support for the project's Python" (review 10, R10-1).
    expect(age.effect, age.evidence).toBe("wait");
    expect(age.evidence).toContain(PYPI_NEVER);
    expect(age.evidence).not.toContain("0.9.0");
  });

  it("a yanked file counts for nothing beside files that are not (pip skips it): 0.9.0's only live file requires >=3.99", async () => {
    installPy(files([{ py: ">=3.99" }], null), [REC()]);
    const pypi = net.pypi.fixpy as { releases: Record<string, Array<Record<string, unknown>>> };
    pypi.releases["0.9.0"][0] = { ...pypi.releases["0.9.0"][0], requires_python: ">=3.8", yanked: true };
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, ">=3.9"));
    // Up to v3.1: proceed (review 10, R10-1). 0.9.0 is left out: not named.
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(PYPI_NEVER);
    expect(age.evidence).not.toContain("0.9.0");
  });

  it("a file with no requires_python supports every Python, whatever the others say", async () => {
    installPy(files([{ py: ">=3.99" }], null), [REC()]);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.4" }, ">=3.9"));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("0.9.0");
  });

  it("the python_support signal reads the release the same way: one supported file, supported", async () => {
    installPy({ "1.0.0": [{ at: daysAgo(300), py: ">=3.99" }, { at: daysAgo(300), py: ">=3.8" }] }, []);
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.0" }, ">=3.9");
    const py = (r.signals as Array<{ id: string; effect: string; evidence: string }>).find((s) => s.id === "python_support")!;
    expect(py.effect, py.evidence).toBe("proceed");
  });
});

describe("W7-1: the let-through sentence says prereleases were left out when they were", () => {
  it("npm 2.0.0-rc.1 (settled, clean) below the young fix 2.0.1 is not counted, and the sentence says so", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", {
      "2.0.0-rc.1": { at: daysAgo(300) },
      "2.0.0": { at: daysAgo(200) },
      // Young: inside the hold, so not one the sentence would have counted.
      "2.0.0-rc.2": { at: daysAgo(1) },
      "2.0.1": { at: daysAgo(0.5) },
    });
    net.osv = [advisory("GHSA-v31v-pre1-aaaa", "npm", "fixpkg", "2.0.1", { severity: "HIGH", introduced: "2.0.0", published: daysAgo(0.6) })];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "npm", package: "fixpkg", to: "2.0.1" }));
    expect(age.effect, age.evidence).toBe("proceed");
    expect(age.evidence).toContain("that is past the hold (1 of them, not counting 1 prerelease)");
  });
});

describe("the why-note names at most three records and counts the rest (review 7: electron named 3 of 52 and counted none)", () => {
  it("five advisories affect 1.0.3 and not 1.0.6, none naming 1.0.6: three are said and two counted", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", { "1.0.3": { at: daysAgo(400) }, "1.0.4": { at: daysAgo(300) }, "1.0.5": { at: daysAgo(200) }, "1.0.6": { at: daysAgo(0.5) } });
    net.osv = ["a", "b", "c", "d", "e"].map((k) => advisory(`GHSA-v31v-cnt1-${k.repeat(4)}`, "npm", "fixpkg", "1.0.4", { severity: "HIGH" }));
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.6" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence.match(/affects 1\.0\.3 and not 1\.0\.6, but the release its record names as fixed for 1\.0\.3 is 1\.0\.4/g)?.length, age.evidence).toBe(3);
    expect(age.evidence).toContain(" 2 more advisories that affect 1.0.3 and not 1.0.6 are listed in fixed_by_this_change; none names 1.0.6 as its fixed release.");
  });
});

describe("a withdrawn young named fix below `to` is not said to check", () => {
  it.each(["npm", "crates.io", "PyPI"] as const)("%s: 1.0.4 (named, young) withdrawn below the young 1.0.5", async (eco) => {
    const c = CASES.find((x) => x.eco === eco)!;
    install(eco, FIX_HISTORY, "1.0.4", daysAgo(1));
    if (eco === "npm") {
      (net.npm.fixpkg as { versions: Record<string, Record<string, unknown>> }).versions["1.0.4"].deprecated = "broken";
    } else if (eco === "crates.io") {
      const crate = net.crates.fixcrate as { versions: Array<Record<string, unknown>>; sparse: Array<Record<string, unknown>> };
      for (const x of [...crate.versions, ...crate.sparse]) if (x.num === "1.0.4" || x.vers === "1.0.4") x.yanked = true;
    } else {
      (net.pypi.fixpy as { releases: Record<string, Array<Record<string, unknown>>> }).releases["1.0.4"][0].yanked = true;
    }
    stubNet(net);
    const age = ageOf(await check({ ecosystem: eco, package: c.pkg, to: c.pin("1.0.5") }));
    expect(age.effect).toBe("wait");
    expect(age.evidence, age.evidence).not.toContain("check 1.0.4 with dependency_check");
  });
});

describe("H (npm): `latest` naming an unpublished release", () => {
  it("reads as no tag (the highest release); a `latest` naming a deprecated release still names it", async () => {
    const doc = npmDoc("tagpkg", { "1.0.0": { at: daysAgo(400) }, "1.0.1": { at: daysAgo(300) }, "1.0.3": { at: daysAgo(200) } }) as {
      "dist-tags": Record<string, string>;
      time: Record<string, string>;
      versions: Record<string, Record<string, unknown>>;
    };
    doc.time["1.0.2"] = daysAgo(1);
    doc["dist-tags"].latest = "1.0.2";
    net.npm.tagpkg = doc;
    stubNet(net);
    expect((await check({ ecosystem: "npm", package: "tagpkg", to: "latest" })).to).toBe("1.0.3");
    doc["dist-tags"].latest = "1.0.1";
    doc.versions["1.0.1"].deprecated = "use 1.0.3";
    stubNet(net);
    expect((await check({ ecosystem: "npm", package: "tagpkg", to: "latest" })).to).toBe("1.0.1");
  });
});

describe("W7-2 with `from`: the sentence's scope", () => {
  // Up to v3.1 this was a PyPI let-through; PyPI lets nothing inside the hold through now (review 10,
  // R10-1), so the scope is shown on npm, whose lines are majors: 5.1.3 is on another line above 4.2.17.
  it("npm, `from` 4.2.16: let through, 'every other release on its line (4.x) or below it, from 4.2.16 up'", async () => {
    net.npm.fixpkg = npmDoc("fixpkg", { "4.2.0": { at: daysAgo(500) }, "4.2.16": { at: daysAgo(300) }, "5.1.3": { at: daysAgo(100) }, "4.2.17": { at: daysAgo(0.5) } });
    net.osv = [
      {
        id: "GHSA-v31v-w72f-aaaa",
        aliases: [],
        summary: "fixpkg advisory",
        published: daysAgo(0.6),
        database_specific: { severity: "HIGH" },
        affected: [{ package: { name: "fixpkg", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }, { fixed: "4.2.17" }, { introduced: "5.0.0" }, { fixed: "5.1.3" }] }] }],
      } as unknown as OsvVulnerability,
    ];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "npm", package: "fixpkg", from: "4.2.16", to: "4.2.17" }));
    expect(age.effect, age.evidence).toBe("proceed");
    expect(age.evidence).toContain("every other release on its line (4.x) or below it, from 4.2.16 up, that is past the hold (1 of them)");
    expect(age.evidence).toContain("a security fix is not held back");
  });
});

