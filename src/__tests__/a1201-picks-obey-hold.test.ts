// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, B1 and B4: the release an answer tells the user to write is one a direct check
 * would not answer `wait` or `avoid` for, in every ecosystem.
 *
 * B1: the Go proxy lists versions without dates and a release's date was read for `to` only, so an
 * undated release counted as settled: `{Go, github.com/aws/aws-sdk-go-v2/service/s3, "v1"}` said
 * "Pin exactly v1.117.0" (41 hours old) while dependency_check on v1.117.0 said wait.
 * B4: a `wait` on an exact version or `latest` named no settled release to write instead.
 *
 * One table over the four registries: the same release history (an affected first release, settled
 * clean ones, two clean ones inside the hold), asked as a constraint, as `latest`, as a young exact
 * version and as an affected exact version; every release an answer names is then checked directly.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();

/** Oldest first, one release line in every ecosystem (PyPI lines are X.Y series): 1.0.0 affected; 1.0.1 to 1.0.3 settled and clean; 1.0.4 and 1.0.5 clean inside the hold. */
const HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.1", 300],
  ["1.0.2", 100],
  ["1.0.3", 5],
  ["1.0.4", 1.7],
  ["1.0.5", 0.5],
];

type Eco = "npm" | "crates.io" | "PyPI" | "Go";
/** `v`: a release as the registry names it. `pin`: that release written as an exact pin (a bare Cargo "1.0.3" is ^1.0.3). */
const CASES: Array<{ eco: Eco; pkg: string; range: string; v: (s: string) => string; pin: (s: string) => string }> = [
  { eco: "npm", pkg: "holdpkg", range: "1.x", v: (s) => s, pin: (s) => s },
  { eco: "crates.io", pkg: "holdcrate", range: "1", v: (s) => s, pin: (s) => `=${s}` },
  { eco: "PyPI", pkg: "holdpy", range: ">=1.0,<2", v: (s) => s, pin: (s) => s },
  { eco: "Go", pkg: "example.com/holdmod", range: "v1", v: (s) => `v${s}`, pin: (s) => `v${s}` },
];
const pinOf = (eco: Eco) => CASES.find((c) => c.eco === eco)!.pin;

function install(net: Net) {
  net.npm.holdpkg = npmDoc("holdpkg", Object.fromEntries(HISTORY.map(([v, d]) => [v, { at: daysAgo(d) }])));
  net.crates.holdcrate = {
    versions: [...HISTORY].reverse().map(([num, d]) => ({ num, created_at: daysAgo(d) })),
    sparse: HISTORY.map(([vers]) => ({ name: "holdcrate", vers, deps: [], cksum: "0", features: {}, yanked: false })),
  };
  net.pypi.holdpy = {
    releases: Object.fromEntries(HISTORY.map(([v, d]) => [v, [{ upload_time_iso_8601: daysAgo(d) }]])),
    requires: Object.fromEntries(HISTORY.map(([v]) => [v, []])),
  };
  net.go["example.com/holdmod"] = {
    info: Object.fromEntries(HISTORY.map(([v, d]) => [`v${v}`, daysAgo(d)])),
    mods: { "*": "module example.com/holdmod\n\ngo 1.21\n" },
  };
  net.osv = [
    advisory("GHSA-hold-npm1", "npm", "holdpkg", "1.0.1", { severity: "HIGH" }),
    advisory("RUSTSEC-2026-9001", "crates.io", "holdcrate", "1.0.1", { severity: "HIGH" }),
    advisory("PYSEC-2026-9001", "PyPI", "holdpy", "1.0.1", { severity: "HIGH" }),
    advisory("GO-2026-9001", "Go", "example.com/holdmod", "1.0.1", { severity: "HIGH" }),
  ];
}

let net: Net;
let restore: () => void;
beforeAll(() => {
  restore = onlineForTests();
});
afterAll(() => restore());
beforeEach(() => {
  net = emptyNet();
  install(net);
  stubNet(net);
});
afterEach(() => vi.unstubAllGlobals());

const check = async (items: unknown[], live = new LiveIntelligence(new Database(":memory:"))) =>
  executeDependencyCheck(noDb, { items }, live, { now: NOW }) as unknown as Promise<{ results: Array<Record<string, any>> }>;

/** Every release an answer names for writing: the safe picks, and the "Pin exactly" of the reason. */
function named(r: Record<string, any>): string[] {
  const rc = r.range_check ?? {};
  const pin = /Pin exactly (\S+?);/.exec(r.reason)?.[1];
  const instead = /Settled release to write instead: (\S+?),/.exec(r.reason)?.[1];
  return [...new Set([rc.smallest_safe_in_range, rc.newest_safe_in_range, rc.smallest_safe_upgrade, rc.newest_safe_outside_range, pin, instead].filter((v): v is string => typeof v === "string"))];
}

/** Each release named, checked alone (written as an exact pin, with the same `from`) in a fresh session: none may come back wait or avoid. */
async function expectWritable(eco: Eco, pkg: string, versions: string[], from?: string) {
  expect(versions.length).toBeGreaterThan(0);
  for (const v of versions) {
    const [alone] = (await check([{ ecosystem: eco, package: pkg, to: pinOf(eco)(v.replace(/^v/, "")), ...(from ? { from } : {}) }])).results;
    expect({ v, verdict: alone.verdict }).not.toMatchObject({ verdict: expect.stringMatching(/^(wait|avoid)$/) });
  }
}

describe.each(CASES)("$eco: every release an answer names is one a direct check does not hold back", ({ eco, pkg, range, v, pin }) => {
  it(`a constraint (${range}) names the newest settled release, never one inside the hold`, async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, to: range }])).results;
    expect(r.range_check.newest_safe_in_range).toBe(v("1.0.3"));
    expect(r.range_check.smallest_safe_in_range).toBe(v("1.0.1"));
    expect(r.range_check.too_new).toEqual([v("1.0.4"), v("1.0.5")]);
    await expectWritable(eco, pkg, named(r));
  });

  it("with `from` an affected release, the smallest upgrade is a fix and nothing named is held", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.0"), to: range }])).results;
    expect(r.range_check.smallest_safe_upgrade).toBe(v("1.0.1"));
    // Above an affected `from` the picks obey the hold too (audit 2026-12-19, F6: 1.0.5, half a day
    // old, was named newest with no `too_new`, while 1.0.1 to 1.0.3 carry the same fix).
    expect(r.range_check.newest_safe_in_range).toBe(v("1.0.3"));
    expect(r.range_check.too_new).toEqual([v("1.0.4"), v("1.0.5")]);
    await expectWritable(eco, pkg, named(r), v("1.0.0"));
  });

  it("an affected exact version names the safe releases on its line, settled ones only", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, to: pin("1.0.0") }])).results;
    expect(r.verdict).toBe("avoid");
    expect(r.range_check.newest_safe_in_range).toBe(v("1.0.3"));
    await expectWritable(eco, pkg, named(r));
  });

  it.each(["exact", "latest"])("B4: a %s version inside the hold is wait, and names the settled release to write instead", async (kind) => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, to: kind === "latest" ? "latest" : pin("1.0.5") }])).results;
    expect(r.verdict).toBe("wait");
    expect(r.to).toBe(v("1.0.5"));
    expect(r.reason).toContain(`Settled release to write instead: ${v("1.0.3")}`);
    expect(r.range_check.newest_safe_in_range).toBe(v("1.0.3"));
    expect(r.reason).toContain(`It clears the hold at ${new Date(Date.parse(daysAgo(0.5)) + 3 * 86_400_000).toISOString()}`);
    await expectWritable(eco, pkg, named(r));
  });

  it("B4: with `from` already the newest settled release, nothing above it is named and the answer says to keep it or wait", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, from: v("1.0.3"), to: pin("1.0.5") }])).results;
    expect(r.verdict).toBe("wait");
    if (eco === "PyPI") {
      // What the installed release requires is never asked of PyPI (its version is not named to the registry):
      // it holds 1.0.5 back, and is not named (release_age says why).
      expect(r.reason).toContain(`None of the releases that hold ${v("1.0.5")} back can be named to write instead (release_age says why): wait until ${v("1.0.5")} clears the hold.`);
    } else {
      // The installed release stands in (review 4: the hold's ruling counts `from` itself).
      expect(r.reason).toContain(`${v("1.0.3")}, the installed release, is past the 3-day hold with no advisory or affected dependency that ${v("1.0.5")} is known to be free of: keep it, or wait until ${v("1.0.5")} clears the hold.`);
    }
    expect(r.range_check).toBeUndefined();
  });

  it("a settled exact version is unchanged: proceed, with no line attached", async () => {
    const [r] = (await check([{ ecosystem: eco, package: pkg, to: pin("1.0.3") }])).results;
    expect(r.verdict).toBe("proceed");
    expect(r.range_check).toBeUndefined();
  });
});

describe("B4: when every release on the line is inside the hold, none is named", () => {
  it("a brand-new package's only releases: wait, and the answer says none is settled", async () => {
    net.npm.freshpkg = npmDoc("freshpkg", { "1.0.0": { at: daysAgo(2) }, "1.0.1": { at: daysAgo(0.2) } });
    const [r] = (await check([{ ecosystem: "npm", package: "freshpkg", to: "1.0.1" }])).results;
    expect(r.verdict).toBe("wait");
    expect(r.reason).toContain("is past the 3-day hold with no known advisory, so none is named to write instead");
    expect(r.range_check).toBeUndefined();
  });
});

describe("B1: Go dates are read for the releases named, and not for every release", () => {
  it("a constraint reads the .info of the picks and the newest safe releases, not the whole list", async () => {
    const extra = Array.from({ length: 30 }, (_, i) => [`v0.${i + 1}.0`, daysAgo(900 - i)] as const);
    net.go["example.com/holdmod"].info = { ...Object.fromEntries(extra), ...net.go["example.com/holdmod"].info };
    await check([{ ecosystem: "Go", package: "example.com/holdmod", to: "v1" }]);
    const infos = net.requests.filter((r) => r.includes("example.com/holdmod/@v/") && r.endsWith(".info"));
    expect(infos.length).toBeLessThanOrEqual(8);
    expect(infos.some((r) => r.includes("v0."))).toBe(false);
  });

  it("a pick whose date the proxy does not give is said so, never passed off as settled", async () => {
    delete net.go["example.com/holdmod"].info!["v1.0.3"];
    net.go["example.com/holdmod"].list = HISTORY.map(([x]) => `v${x}`).join("\n");
    const [r] = (await check([{ ecosystem: "Go", package: "example.com/holdmod", to: "v1" }])).results;
    expect(r.range_check.newest_safe_in_range).toBe("v1.0.3");
    expect(r.range_check.age_unread).toEqual(["v1.0.3"]);
    expect(r.reason).toContain("the Go proxy gave no publish date for v1.0.3");
  });
});
