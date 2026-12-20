// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's v3 rule end to end, on the registries where each part matters
 * (dependency-check-hold.ts; review 6, 2026-12-20). A young release T is let through only when:
 * L1 a record names exactly T as the fixed release (with `from`, the fix for `from`), and no twin
 *    of T is published; a PyPI release given a file inside the hold, its first file past it, never;
 * L2 the advisory list and the release list are whole (crates.io read in part is not);
 * L3 every settled neighbour, withdrawn ones included, is affected by an advisory whose record
 *    declares T clear; what a release holds never counts; a neighbour that is not worse is named
 *    only within the alternative's distance limits;
 * L4 with no `from`, a settled neighbour exists.
 * PyPI dates a release by its newest file for the hold.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, RECORD_PUBLISHED, stubNet, type Net } from "./helpers/a1119-check-net.js";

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
const check = async (item: Record<string, unknown>, intel = new LiveIntelligence(new Database(":memory:"))) =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: "detailed" } as never, intel, { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;
/** What a let-through of the rule answers: PyPI lets nothing inside the hold through (hold v3.2, review 10, R10-1). */
const LET = (eco: string) => (eco === "PyPI" ? "wait" : "proceed");
const PYPI_NEVER = "but on PyPI no release inside the hold is let through, not even a fix: an upload token can add a file to any release";

type Eco = "npm" | "crates.io" | "PyPI" | "Go";
type History = Array<[string, number]>;
const CASES: Array<{ eco: Eco; pkg: string; id: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "fixpkg", id: "GHSA-v3v3-npm1-aaaa", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "fixcrate", id: "RUSTSEC-2026-9301", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "fixpy", id: "PYSEC-2026-9301", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/fixmod", id: "GO-2026-9301", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];

/** The same history on one registry, with records of the given events; `withdrawn` releases deprecated, yanked or retracted. */
function install(eco: Eco, history: History, records: Array<{ id: string; events: Array<Array<Record<string, string>>> }>, withdrawn: string[] = []): void {
  const c = CASES.find((x) => x.eco === eco)!;
  if (eco === "npm") {
    const doc = npmDoc(c.pkg, Object.fromEntries(history.map(([v, d]) => [v, { at: daysAgo(d) }]))) as { versions: Record<string, Record<string, unknown>> };
    for (const w of withdrawn) doc.versions[w].deprecated = "use a later release";
    net.npm[c.pkg] = doc;
  }
  if (eco === "crates.io") {
    net.crates[c.pkg] = {
      versions: [...history].sort((a, b) => cmpVersions(b[0], a[0])).map(([num, d]) => ({ num, created_at: daysAgo(d), ...(withdrawn.includes(num) ? { yanked: true } : {}) })),
      sparse: history.map(([vers]) => ({ name: c.pkg, vers, deps: [], cksum: "0", features: {}, yanked: withdrawn.includes(vers) })),
    };
  }
  if (eco === "PyPI") {
    net.pypi[c.pkg] = {
      releases: Object.fromEntries(history.map(([v, d]) => [v, [{ upload_time_iso_8601: daysAgo(d), ...(withdrawn.includes(v) ? { yanked: true } : {}) }]])),
      requires: Object.fromEntries(history.map(([v]) => [v, []])),
    };
  }
  if (eco === "Go") {
    net.go[c.pkg] = {
      info: Object.fromEntries(history.map(([v, d]) => [`v${v}`, daysAgo(d)])),
      mods: { "*": `module ${c.pkg}\n\ngo 1.21\n${withdrawn.map((w) => `\nretract v${w}\n`).join("")}` },
    };
  }
  net.osv = records.map(
    (r) =>
      ({
        id: r.id,
        aliases: [],
        summary: `${c.pkg} advisory`,
        database_specific: { severity: "HIGH" },
        published: RECORD_PUBLISHED,
        affected: [{ package: { name: c.pkg, ecosystem: eco }, ranges: r.events.map((events) => ({ type: eco === "PyPI" || eco === "Go" ? "ECOSYSTEM" : "SEMVER", events })) }],
      }) as unknown as OsvVulnerability,
  );
  stubNet(net);
}

/** 1.0.0 to 1.0.3 settled and affected; 1.0.4, the fix the record names, 0.9 days old; 1.0.5 half a day old. */
const FIX_HISTORY: History = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 200],
  ["1.0.3", 100],
  ["1.0.4", 0.9],
  ["1.0.5", 0.5],
];

describe.each(CASES)("L1 on $eco: only the release a record names as fixed, equal, never one above it", ({ eco, pkg, id, v, pin }) => {
  beforeEach(() => install(eco, FIX_HISTORY, [{ id, events: [[{ introduced: "0" }, { fixed: "1.0.4" }]] }]));

  it("the named fix is let through, with `from` and without (PyPI: waits, saying it is the fix)", async () => {
    const fresh = await check({ ecosystem: eco, package: pkg, to: pin("1.0.4") });
    const upgrade = await check({ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.4") });
    if (eco === "PyPI") {
      // Up to v3.1 both were let through (review 10, R10-1: an upload token adds a wheel within minutes).
      expect(ageOf(fresh).effect).toBe("wait");
      expect(ageOf(fresh).value).not.toHaveProperty("hold_waived");
      expect(ageOf(fresh).evidence).toContain(`The record of ${id} names it as a fixed release, and no settled release on its line or below it can take its place, ${PYPI_NEVER}`);
      expect(ageOf(upgrade).effect).toBe("wait");
      expect(ageOf(upgrade).evidence).toContain(`The record of ${id} names it as the fixed release for ${v("1.0.3")}, and no settled release on its line or below it, from ${v("1.0.3")} up, can take its place, ${PYPI_NEVER}`);
      expect(ageOf(upgrade).evidence).not.toContain("a security fix is not held back");
      return;
    }
    expect(ageOf(fresh)).toMatchObject({ effect: "proceed", value: { hold_waived: "no_settled_safe_release" } });
    expect(ageOf(fresh).evidence).toContain(`but the record of ${id} names it as a fixed release, and every other release`);
    expect(ageOf(upgrade).effect).toBe("proceed");
    expect(ageOf(upgrade).evidence).toContain(`but the record of ${id} names it as the fixed release for ${v("1.0.3")}, and`);
  });

  it("a release above it waits, with `from` and without, and the named fix is said to check", async () => {
    for (const from of [undefined, v("1.0.3")]) {
      const r = await check({ ecosystem: eco, package: pkg, to: pin("1.0.5"), ...(from ? { from } : {}) });
      expect(r.to).toBe(v("1.0.5"));
      expect(ageOf(r).effect, String(from)).toBe("wait");
      expect(r.verdict).toBe("wait");
      expect(ageOf(r).evidence).toContain(`${v("1.0.4")} with dependency_check before writing it`);
    }
  });
});

describe("L1 with `from`: the fixed event must close the range that holds `from`", () => {
  // GHSA-a affects 1.0.1 and is fixed in 1.0.2; GHSA-c affects 1.0.2 and 1.0.3 and is fixed in 1.0.4.
  beforeEach(() =>
    install(
      "npm",
      [
        ["1.0.1", 400],
        ["1.0.2", 300],
        ["1.0.3", 200],
        ["1.0.4", 0.5],
      ],
      [
        { id: "GHSA-aaaa-0000-0001", events: [[{ introduced: "1.0.0" }, { fixed: "1.0.2" }]] },
        { id: "GHSA-cccc-0000-0003", events: [[{ introduced: "1.0.2" }, { fixed: "1.0.4" }]] },
      ],
    ),
  );

  it("with no `from`, 1.0.4 is a named fix and every settled release is worse: let through", async () => {
    expect(ageOf(await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.4" })).effect).toBe("proceed");
  });

  it("from 1.0.1, whose advisory is fixed in 1.0.2, 1.0.4 is no fix of it: wait, saying the release its record names", async () => {
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.1", to: "1.0.4" });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("GHSA-aaaa-0000-0001 affects 1.0.1 and not 1.0.4, but the release its record names as fixed for 1.0.1 is 1.0.2, not 1.0.4");
    // From 1.0.2, whose advisory 1.0.4 is the named fix of: let through.
    expect(ageOf(await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.2", to: "1.0.4" })).effect).toBe("proceed");
  });
});

describe("L1: a twin of the named fix", () => {
  it("PyPI 1.0.4 beside 1.0.4.0: neither is let through", async () => {
    install(
      "PyPI",
      [
        ["1.0.0", 400],
        ["1.0.3", 100],
        ["1.0.4", 0.6],
        ["1.0.4.0", 0.5],
      ],
      [{ id: "PYSEC-2026-9302", events: [[{ introduced: "0" }, { fixed: "1.0.4" }]] }],
    );
    for (const to of ["1.0.4", "1.0.4.0"]) {
      for (const from of [undefined, "1.0.3"]) {
        const r = await check({ ecosystem: "PyPI", package: "fixpy", to, ...(from ? { from } : {}) });
        expect(ageOf(r).effect, `${to} from ${from}`).toBe("wait");
        expect(ageOf(r).evidence).toContain("is the same version as");
      }
    }
  });

  it("npm build metadata: 1.0.4+build.1 beside 1.0.4 holds both", async () => {
    install(
      "npm",
      [
        ["1.0.0", 400],
        ["1.0.3", 100],
        ["1.0.4", 0.6],
        ["1.0.4+build.1", 0.5],
      ],
      [{ id: "GHSA-twin-0000-0001", events: [[{ introduced: "0" }, { fixed: "1.0.4" }]] }],
    );
    const r = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.3", to: "1.0.4" });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("1.0.4+build.1, another release of fixpkg, is the same version as 1.0.4 in npm's order, so neither is let through");
  });
});

describe("L1: a PyPI file added to an old release", () => {
  it("is held, never let through even where it is the named fix and every settled release is worse, and the words say what happened", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(300) }, { upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "1.0.1": [] },
    };
    net.osv = [advisory("PYSEC-2026-9303", "PyPI", "fixpy", "1.0.1", { severity: "HIGH" })];
    stubNet(net);
    for (const from of [undefined, "1.0.0"]) {
      const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.1", ...(from ? { from } : {}) });
      const age = ageOf(r);
      expect(age.effect, String(from)).toBe("wait");
      expect(r.verdict).toBe("wait");
      // Review 12, R12-1: it is the fix a record names, and the words say so before the file (up to v3.2 they did not).
      const names = from ? "names it as the fixed release for 1.0.0" : "names it as a fixed release";
      expect(age.evidence).toContain(`1.0.1 was published 300 days ago (${daysAgo(300)}), and a file was added to it 0.5 days ago (${daysAgo(0.5)}). The record of PYSEC-2026-9303 ${names}, but a file added to a release is installed like a new release`);
      expect(age.value).toMatchObject({ days: 300, published_at: daysAgo(300), newest_file_at: daysAgo(0.5), newest_file_days: 0.5 });
    }
  });

  it("files uploaded moments apart, as nearly every release's are: one upload, one age, and the hold clears by the first file", async () => {
    const first = daysAgo(1.5);
    const wheel = new Date(Date.parse(first) + 40_000).toISOString();
    net.pypi.fixpy = {
      releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }], "1.0.1": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: wheel }] },
      requires: { "1.0.0": [], "1.0.1": [] },
    };
    net.osv = [];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.1" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(`1.0.1 was published 1.5 days ago (${first}); releases younger than 3 days are held`);
    expect(age.evidence).not.toContain("a file was added to it");
    // A file uploaded within 10 minutes of the first is the same upload (v3.1, review 7): nothing is
    // said of it, the value carries no second time, and the hold clears three days after the first.
    // (v3 kept the later file's time, and the hold cleared 40 seconds later.)
    expect(age.value).toMatchObject({ days: 1.5, published_at: first, hold_clears_at: new Date(Date.parse(first) + 3 * 86_400_000).toISOString() });
    expect(age.value).not.toHaveProperty("newest_file_at");
  });

  it("a file added hours later, inside the hold with the release: both ages are said", async () => {
    const first = daysAgo(2.5);
    const later = daysAgo(0.4);
    net.pypi.fixpy = {
      releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }], "1.0.1": [{ upload_time_iso_8601: first }, { upload_time_iso_8601: later }] },
      requires: { "1.0.0": [], "1.0.1": [] },
    };
    net.osv = [];
    stubNet(net);
    const age = ageOf(await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.1" }));
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain(`1.0.1 was published 2.5 days ago (${first}), and a file was added to it 0.4 days ago (${later})`);
  });

  it("a release given a file inside the hold is passed over as a pick and never named as a stand-in, and the note says why", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(500) }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(400) }, { upload_time_iso_8601: daysAgo(0.5) }],
        "1.0.2": [{ upload_time_iso_8601: daysAgo(0.4) }],
      },
      requires: { "1.0.0": [], "1.0.1": [], "1.0.2": [] },
    };
    stubNet(net);
    const range = await check({ ecosystem: "PyPI", package: "fixpy", to: "~=1.0.0" });
    expect(range.range_check).toMatchObject({ newest_safe_in_range: "1.0.0", too_new: ["1.0.1", "1.0.2"] });
    expect(range.range_check.too_new_note).toContain("1.0.1, 1.0.2 are safe but published, or given a new file, under 3 days ago, inside the release hold");
    const exact = await check({ ecosystem: "PyPI", package: "fixpy", to: "1.0.2" });
    expect(ageOf(exact).effect).toBe("wait");
    expect(ageOf(exact).evidence).not.toContain("1.0.1 on");
    expect(ageOf(exact).evidence).toContain("1.0.0 on 1.0.2's line (==1.0.*), past the hold");
  });
});

describe("L2: crates.io's release list read in part", () => {
  /** 0.4.0 clean and old; 1.0.0 to 1.0.N-1 old and affected; 1.0.N, the fix, half a day old. Pages of 100, newest first; `/crates/<name>` answers short when `wholeShort`. */
  function bigCrate(n: number, wholeShort: boolean) {
    const versions: Array<{ num: string; created_at: string }> = [{ num: "0.4.0", created_at: daysAgo(900) }];
    for (let i = 0; i < n; i++) versions.push({ num: `1.0.${i}`, created_at: daysAgo(380 - (i % 300)) });
    versions.push({ num: `1.0.${n}`, created_at: daysAgo(0.5) });
    net.crates.bigcrate = { versions, sparse: versions.map((x) => ({ name: "bigcrate", vers: x.num, deps: [], features: {}, cksum: "x", yanked: false })) };
    net.osv = [advisory("RUSTSEC-2026-9304", "crates.io", "bigcrate", `1.0.${n}`, { severity: "HIGH", introduced: "1.0.0" })];
    stubNet(net);
    const inner = globalThis.fetch;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL, init?: RequestInit) => {
        const url = new URL(String(input));
        net.requests.push(`GET ${url}`);
        const sorted = [...versions].sort((a, b) => cmpVersions(b.num, a.num));
        if (url.hostname === "crates.io" && url.pathname === "/api/v1/crates/bigcrate/versions") {
          const page = Number(url.searchParams.get("page") ?? "1");
          const slice = sorted.slice((page - 1) * 100, page * 100);
          const next = page * 100 < sorted.length ? `?page=${page + 1}&per_page=100&sort=semver` : null;
          return new Response(JSON.stringify({ versions: slice, meta: { next_page: next } }), { status: 200, headers: { "content-type": "application/json" } });
        }
        if (url.hostname === "crates.io" && url.pathname === "/api/v1/crates/bigcrate") {
          const shown = wholeShort ? sorted.slice(0, 50) : sorted;
          return new Response(JSON.stringify({ crate: { name: "bigcrate", created_at: daysAgo(1000), num_versions: versions.length }, versions: shown }), { status: 200, headers: { "content-type": "application/json" } });
        }
        return inner(input, init);
      }),
    );
  }

  it("a young exact `to` read from two pages: the whole list is read, and the answer is the constraint's", async () => {
    bigCrate(150, false);
    const exact = await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.150" });
    expect(net.requests.some((r) => r.endsWith("/api/v1/crates/bigcrate"))).toBe(true);
    const range = await check({ ecosystem: "crates.io", package: "bigcrate", to: "1" });
    expect(ageOf(exact).effect).toBe("wait");
    expect(ageOf(range).effect).toBe("wait");
    // 0.4.0 is clean and settled, but 900 days back: it holds 1.0.150 back and is not named.
    expect(ageOf(exact).evidence).toBe(ageOf(range).evidence);
    expect(ageOf(exact).evidence).toContain("another release of bigcrate on its line (1.x) or below it that is past the hold is not shown worse than 1.0.150");
  });

  it("whatever an earlier call cached: a list cached in part is read whole for a young `to`", async () => {
    bigCrate(150, false);
    const intel = new LiveIntelligence(new Database(":memory:"));
    // A settled release first: two pages are read and cached as a list read in part.
    expect((await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.149" }, intel)).verdict).toBeDefined();
    const after = await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.150" }, intel);
    const fresh = await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.150" });
    expect(ageOf(after).evidence).toBe(ageOf(fresh).evidence);
    expect(ageOf(after).effect).toBe("wait");
  });

  it("more pages than the reader reads: still in part, so not shown, and the hold stands", async () => {
    bigCrate(2_600, true);
    const r = await check({ ecosystem: "crates.io", package: "bigcrate", to: "=1.0.2600" });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("the release list of bigcrate was read in part, so not every published release could be compared");
  }, 60_000);
});

describe.each(CASES)("L3 on $eco: a withdrawn settled release holds the young one back, and is never named", ({ eco, pkg, id, v, pin }) => {
  it("1.0.2 and 1.0.3 clean and withdrawn; 1.0.0 and 1.0.1 affected; 1.0.4 young, not the named fix: wait, none named", async () => {
    install(
      eco,
      [
        ["1.0.0", 400],
        ["1.0.1", 300],
        ["1.0.2", 200],
        ["1.0.3", 100],
        ["1.0.4", 0.5],
      ],
      [{ id, events: [[{ introduced: "0" }, { fixed: "1.0.2" }]] }],
      ["1.0.2", "1.0.3"],
    );
    const r = await check({ ecosystem: eco, package: pkg, to: pin("1.0.4") });
    expect(r.to).toBe(v("1.0.4"));
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("withdrawn (deprecated, yanked, unpublished or retracted), which whoever publishes");
    expect(r.reason).not.toContain("Settled release to write instead");
    expect(r.reason).not.toContain("so it can be written instead");
  });

  it("the named fix too: withdrawn clean releases beside it hold it back", async () => {
    install(
      eco,
      [
        ["1.0.0", 400],
        ["1.0.1", 300],
        ["1.0.2", 200],
        ["1.0.3", 0.5],
      ],
      [{ id, events: [[{ introduced: "1.0.0" }, { fixed: "1.0.3" }]] }],
      ["1.0.2"],
    );
    // 1.0.2 affected and withdrawn: worse, it holds nothing back; the named fix 1.0.3 is let through (PyPI: never).
    expect(ageOf(await check({ ecosystem: eco, package: pkg, to: pin("1.0.3") })).effect).toBe(LET(eco));
    // A clean release, withdrawn, does hold it back.
    install(
      eco,
      [
        ["0.9.0", 400],
        ["1.0.0", 300],
        ["1.0.3", 0.5],
      ],
      [{ id, events: [[{ introduced: "1.0.0" }, { fixed: "1.0.3" }]] }],
      ["0.9.0"],
    );
    const r = await check({ ecosystem: eco, package: pkg, to: pin("1.0.3") });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("withdrawn");
  });
});

describe("L3: a record with several introduced/fixed pairs declares the young fix clear (review 6, W1)", () => {
  it.each(["crates.io", "PyPI", "Go"] as const)("%s: tokio's shape; the long-term fix is let through, a release in the next pair worse", async (eco) => {
    const c = CASES.find((x) => x.eco === eco)!;
    // PyPI lines are X.Y series: 1.38 and 1.39 are other lines there, so the pairs run on one series.
    const h: History =
      eco === "PyPI"
        ? [
            ["1.38.0", 500],
            ["1.38.1", 400],
            ["1.38.3", 300],
            ["1.38.4", 200],
            ["1.38.5", 0.6],
            ["1.38.2", 0.5],
          ]
        : [
            ["1.38.0", 500],
            ["1.38.1", 400],
            ["1.39.0", 300],
            ["1.40.0", 200],
            ["1.42.1", 0.6],
            ["1.38.2", 0.5],
          ];
    const second = eco === "PyPI" ? ["1.38.3", "1.38.5"] : ["1.39.0", "1.42.1"];
    install(eco, h, [{ id: c.id, events: [[{ introduced: "0.2.5" }, { fixed: "1.38.2" }, { introduced: second[0] }, { fixed: second[1] }]] }]);
    const r = await check({ ecosystem: eco, package: c.pkg, from: c.v("1.38.1"), to: c.pin("1.38.2") });
    expect(ageOf(r).effect, ageOf(r).evidence).toBe(LET(eco));
    expect(ageOf(r).evidence).not.toContain("names no fixed release");
  });
});

describe("L3: what a release holds or requires never makes it worse (review 6, R6-1)", () => {
  it("PyPI: the settled releases require an affected heldpy, the young one requires nothing: wait", async () => {
    net.pypi.fixpy = {
      releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(400) }], "1.0.1": [{ upload_time_iso_8601: daysAgo(300) }], "1.0.2": [{ upload_time_iso_8601: daysAgo(0.5) }] },
      requires: { "1.0.0": ["heldpy==1.0.0"], "1.0.1": ["heldpy==1.0.0"], "1.0.2": [] },
    };
    net.pypi.heldpy = { releases: { "1.0.0": [{ upload_time_iso_8601: daysAgo(900) }], "1.0.1": [{ upload_time_iso_8601: daysAgo(800) }] }, requires: { "1.0.0": [], "1.0.1": [] } };
    net.osv = [advisory("PYSEC-2026-9305", "PyPI", "heldpy", "1.0.1", { severity: "MODERATE" })];
    stubNet(net);
    for (const to of ["1.0.2", "latest", "~=1.0.0"]) {
      const r = await check({ ecosystem: "PyPI", package: "fixpy", to });
      expect(r.to, to).toBe("1.0.2");
      expect(ageOf(r).effect, to).toBe("wait");
      expect(ageOf(r).value.hold_waived).toBeUndefined();
    }
  });
});

describe("L3: the stand-in named is within the alternative's distance limits (review 6, W3)", () => {
  it("crates.io: a clean release two majors back holds the young one back and is not named; one major back is", async () => {
    install(
      "crates.io",
      [
        ["1.9.0", 100],
        ["3.0.0", 50],
        ["3.0.1", 0.5],
      ],
      [{ id: "RUSTSEC-2026-9306", events: [[{ introduced: "3.0.0" }, { fixed: "3.0.1" }]] }],
    );
    const far = await check({ ecosystem: "crates.io", package: "fixcrate", to: "=3.0.1" });
    expect(ageOf(far).effect).toBe("wait");
    expect(ageOf(far).evidence).toContain("more than a major below 3.0.1 or more than 18 months old, too far back to name");
    expect(far.reason).not.toContain("Settled release to write instead");
    install(
      "crates.io",
      [
        ["2.9.0", 100],
        ["3.0.0", 50],
        ["3.0.1", 0.5],
      ],
      [{ id: "RUSTSEC-2026-9306", events: [[{ introduced: "3.0.0" }, { fixed: "3.0.1" }]] }],
    );
    expect((await check({ ecosystem: "crates.io", package: "fixcrate", to: "=3.0.1" })).reason).toContain("Settled release to write instead: 2.9.0, on another line (2.x), below 3.0.1");
  });

  it("npm: a release on its own line published more than 18 months ago is not named; the installed release, however old, is kept", async () => {
    install(
      "npm",
      [
        ["1.0.0", 700],
        ["1.0.1", 0.5],
      ],
      [],
    );
    const r = await check({ ecosystem: "npm", package: "fixpkg", to: "1.0.1" });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).evidence).toContain("too far back to name");
    expect(r.range_check).toBeUndefined();
    const kept = await check({ ecosystem: "npm", package: "fixpkg", from: "1.0.0", to: "1.0.1" });
    expect(ageOf(kept).evidence).toContain("1.0.0, the installed release, is past the hold");
    expect(kept.reason).toContain("1.0.0, the installed release, is past the 3-day hold");
  });
});

describe("L4: with no `from`, a settled neighbour must exist", () => {
  it.each(CASES)("$eco: every other release inside the hold: the named fix waits", async ({ eco, pkg, id, pin }) => {
    install(
      eco,
      [
        ["1.0.3", 1.5],
        ["1.0.4", 0.5],
      ],
      [{ id, events: [[{ introduced: "0" }, { fixed: "1.0.4" }]] }],
    );
    const r = await check({ ecosystem: eco, package: pkg, to: pin("1.0.4") });
    expect(ageOf(r).effect).toBe("wait");
    expect(ageOf(r).value.hold_waived).toBeUndefined();
  });
});

describe("PyPI: the alternative outside a range is never one given a file inside the hold", () => {
  it("nothing in range is safe, and the only clean release outside it gained a file half a day ago: it is not offered as settled", async () => {
    net.pypi.fixpy = {
      releases: {
        "1.0.0": [{ upload_time_iso_8601: daysAgo(500) }],
        "1.0.1": [{ upload_time_iso_8601: daysAgo(450) }],
        "1.1.0": [{ upload_time_iso_8601: daysAgo(400) }, { upload_time_iso_8601: daysAgo(0.5) }],
      },
      requires: { "1.0.0": [], "1.0.1": [], "1.1.0": [] },
    };
    net.osv = [advisory("PYSEC-2026-9307", "PyPI", "fixpy", "1.1.0", { severity: "HIGH" })];
    stubNet(net);
    const r = await check({ ecosystem: "PyPI", package: "fixpy", to: "==1.0.*" });
    // What it requires is judged only for a settled release outside the range (dependency-check-held.ts offerJudgedOutside):
    // dated by its newest file, 1.1.0 is not one, so no alternative is offered.
    expect(r.range_check.newest_safe_outside_range ?? null).toBeNull();
    expect(r.reason).not.toContain("Newest safe release outside it");
  });
});
