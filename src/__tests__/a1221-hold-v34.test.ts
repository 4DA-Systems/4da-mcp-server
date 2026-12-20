// SPDX-License-Identifier: Apache-2.0
/**
 * The release-age hold's v3.4 (review 14, 2026-12-21), made-up names only (`zq`), stubbed network, a
 * fixed clock (NOW).
 *
 * H1 A record that declares an informational class and carries a `fixed` event names `to` like any
 *   record (the ruling stands), and the let-through does not call `to` a security fix.
 * H2 PyPI: a release with a file inside the hold and a file whose upload time does not read waits (a
 *   neighbour of that kind is not settled); `unknown` only when no readable file is inside the hold.
 * Z2-02 a release whose Python requirement does not read holds `to` back, unnamed; Z2-04 a notice dates
 *   no issue; Z2-06 a notice links no records; Z2-01 a PyPI index cached by v3.2 (key v4) is not read.
 */

import { describe, it, expect, beforeAll, afterAll, beforeEach, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { LiveCache } from "../live/cache.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability } from "../live/types.js";
import { advisory, cmpVersions, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-01T12:00:00Z");
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();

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
function live(python: string | null = null, db = new Database(":memory:")): LiveIntelligence {
  const l = new LiveIntelligence(db);
  if (python) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-v34-py-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "pyproject.toml"), `[project]\nname = "app"\nrequires-python = "${python}"\n`);
    vi.spyOn(l, "getProjectRoot").mockReturnValue(dir);
  }
  return l;
}
const check = async (item: Record<string, unknown>, intel = live(), format: "detailed" | "concise" = "detailed") =>
  ((await executeDependencyCheck(noDb, { items: [item], response_format: format } as never, intel, { now: NOW })) as unknown as { results: Result[] }).results[0];
const ageOf = (r: Result) => (r.signals as Array<{ id: string; effect: string; evidence: string; value: Record<string, unknown> }>).find((s) => s.id === "release_age")!;

const INFORMATIONAL = "the record is informational (it declares no vulnerability), and the release an advisory record names as fixed is not held back.";
const HISTORY: Array<[string, number]> = [
  ["1.0.0", 400],
  ["1.0.3", 100],
  ["1.0.4", 0.5],
];
type Eco = "npm" | "crates.io";
const PKG: Record<Eco, string> = { npm: "zq-v34pkg", "crates.io": "zq-v34crate" };
const pin = (eco: Eco, v: string) => (eco === "npm" ? v : `=${v}`);
function install(eco: Eco, records: OsvVulnerability[]): void {
  if (eco === "npm") net.npm[PKG.npm] = npmDoc(PKG.npm, Object.fromEntries(HISTORY.map(([v, d]) => [v, { at: daysAgo(d) }])));
  else {
    net.crates[PKG["crates.io"]] = {
      versions: [...HISTORY].sort((a, b) => cmpVersions(b[0], a[0])).map(([num, d]) => ({ num, created_at: daysAgo(d) })),
      sparse: HISTORY.map(([vers]) => ({ name: PKG["crates.io"], vers, deps: [], cksum: "0", features: {}, yanked: false })),
    };
  }
  net.osv = records;
  stubNet(net);
}
/** A record that declares the package unmaintained; `fixed` null makes it a notice (no fix). */
const informational = (eco: Eco, id: string, fixed: string | null, published: number, aliases: string[] = []) =>
  ({ ...advisory(id, eco, PKG[eco], fixed, { introduced: "0", published: daysAgo(published), aliases }), database_specific: { informational: "unmaintained" } }) as OsvVulnerability;
const vuln = (eco: Eco, id: string, fixed: string | null, published: number, aliases: string[] = []) =>
  advisory(id, eco, PKG[eco], fixed, { severity: "HIGH", introduced: "0", published: daysAgo(published), aliases });

describe.each(["npm", "crates.io"] as const)("H1 on %s: the fix an informational record names is let through, and not called a security fix", (eco) => {
  it("with `from`: let through, ending in the informational words, in the reason as well", async () => {
    install(eco, [informational(eco, "RUSTSEC-2026-3401", "1.0.4", 0.6)]);
    for (const format of ["detailed", "concise"] as const) {
      const r = await check({ ecosystem: eco, package: PKG[eco], from: "1.0.3", to: pin(eco, "1.0.4") }, live(), format);
      expect(r.verdict, r.reason).toBe("proceed");
      expect(r.reason).toContain(`the record of RUSTSEC-2026-3401 names it as the fixed release for 1.0.3, and every other release on its line (1.x) or below it, from 1.0.3 up, that is past the hold (1 of them)`);
      expect(r.reason).toContain(INFORMATIONAL);
      expect(r.reason).not.toContain("a security fix is not held back");
    }
  });
  it("no `from`: let through with `hold_waived`, the informational words in place of 'a vulnerable release is the worse risk'", async () => {
    install(eco, [informational(eco, "RUSTSEC-2026-3402", "1.0.4", 0.6)]);
    const age = ageOf(await check({ ecosystem: eco, package: PKG[eco], to: pin(eco, "1.0.4") }));
    expect(age.effect).toBe("proceed");
    expect(age.value.hold_waived).toBe("no_settled_safe_release");
    expect(age.evidence).toContain(`so no settled release on its line or below it can take its place; ${INFORMATIONAL} Tell the user this version is 0.5 days old.`);
    expect(age.evidence).not.toContain("vulnerable release");
  });
  it("beside a vulnerability's record naming the same fix: 'a security fix is not held back' (true for that record)", async () => {
    install(eco, [informational(eco, "RUSTSEC-2026-3403", "1.0.4", 0.6), vuln(eco, "GHSA-zq34-vuln-0001", "1.0.4", 0.6)]);
    const age = ageOf(await check({ ecosystem: eco, package: PKG[eco], from: "1.0.3", to: pin(eco, "1.0.4") }));
    expect(age.effect).toBe("proceed");
    expect(age.evidence).toContain("a security fix is not held back.");
    expect(age.evidence).not.toContain(INFORMATIONAL);
  });
});

describe.each(["npm", "crates.io"] as const)("maintenance notices (no fixed event) on %s", (eco) => {
  it("Z2-04: a notice that is the only old record of the fresh fix's issue (the fix's record aliases its id) does not date it", async () => {
    install(eco, [informational(eco, "RUSTSEC-2026-3404", null, 401), vuln(eco, "GHSA-zq34-date-0001", "1.0.4", 0.6, ["RUSTSEC-2026-3404"])]);
    const age = ageOf(await check({ ecosystem: eco, package: PKG[eco], from: "1.0.3", to: pin(eco, "1.0.4") }));
    expect(age.effect, age.evidence).toBe("proceed");
    expect(age.evidence).toContain("the record of GHSA-zq34-date-0001 names it as the fixed release for 1.0.3");
  });
  it("Z2-06: a notice that is the only link between an old fix record and a fresh one does not join them", async () => {
    install(eco, [vuln(eco, "GHSA-zq34-link-0001", "1.0.4", 400, ["CVE-2026-34001"]), informational(eco, "RUSTSEC-2026-3405", null, 300, ["CVE-2026-34001", "CVE-2026-34002"]), vuln(eco, "GHSA-zq34-link-0002", "1.0.4", 0.6, ["CVE-2026-34002"])]);
    const age = ageOf(await check({ ecosystem: eco, package: PKG[eco], from: "1.0.3", to: pin(eco, "1.0.4") }));
    expect(age.effect, age.evidence).toBe("proceed");
    expect(age.evidence).toContain("the record of GHSA-zq34-link-0002 names it as the fixed release for 1.0.3");
    expect(age.evidence).not.toContain("its issue was first published");
  });
});

/** PyPI histories: version -> files, each an upload time (null: one that does not read) and an optional requires_python. */
type PyFiles = Record<string, Array<{ at: string | null; py?: string }>>;
function installPy(files: PyFiles, records: OsvVulnerability[] = []): void {
  net.pypi["zq-v34py"] = {
    releases: Object.fromEntries(Object.entries(files).map(([v, fl]) => [v, fl.map((f) => ({ upload_time_iso_8601: (f.at ?? "not-a-time") as string, ...(f.py ? { requires_python: f.py } : {}) }))])),
    requires: Object.fromEntries(Object.keys(files).map((v) => [v, []])),
  };
  net.osv = records;
  stubNet(net);
}

describe("H2 (PyPI): a file inside the hold holds a release whatever its other file's upload time", () => {
  const files = (young: boolean): PyFiles => ({
    "1.0.0": [{ at: daysAgo(300) }],
    "1.0.3": [{ at: daysAgo(100) }],
    "1.0.4": [{ at: daysAgo(young ? 0.5 : 4) }, { at: null }],
  });
  const SAYS = `1.0.4 has a file uploaded 0.5 days ago (${daysAgo(0.5)}), under the 3-day hold, and the upload time PyPI gives for another of its files does not read, so when that file was added is not known: 1.0.4 is held, and when it clears the hold cannot be said.`;
  it.each([
    ["exact", { to: "1.0.4" }],
    ["exact, from", { from: "1.0.3", to: "1.0.4" }],
    ["latest", { to: "latest" }],
    ["latest, from", { from: "1.0.3", to: "latest" }],
    ["a constraint", { to: "~=1.0" }],
    ["a constraint, from", { from: "1.0.3", to: "~=1.0" }],
  ])("%s: wait, saying both facts (up to v3.3: unknown)", async (_label, ask) => {
    installPy(files(true));
    const r = await check({ ecosystem: "PyPI", package: "zq-v34py", ...ask });
    expect(r.to).toBe("1.0.4");
    expect(r.verdict, r.reason).toBe("wait");
    expect(ageOf(r)).toMatchObject({ effect: "wait", evidence: SAYS, value: { newest_read_file_at: daysAgo(0.5), newest_read_file_days: 0.5 } });
  });
  it("no readable file inside the hold (its other file 4 days old): unknown, as before", async () => {
    installPy(files(false));
    const age = ageOf(await check({ ecosystem: "PyPI", package: "zq-v34py", to: "1.0.4" }));
    expect(age).toMatchObject({ effect: "unknown", evidence: "The upload time PyPI gives for one of the files of 1.0.4 does not read, so when that file was added is not known and the age of 1.0.4 was not judged." });
  });
  it("a neighbour with a file inside the hold and an unreadable one is not settled: it holds the young release nothing back; with its readable file old, it is of an age not known", async () => {
    const at = (young: boolean): PyFiles => ({ "1.0.3": [{ at: daysAgo(young ? 1 : 100) }, { at: null }], "1.0.4": [{ at: daysAgo(0.5) }] });
    installPy(at(true));
    const inside = ageOf(await check({ ecosystem: "PyPI", package: "zq-v34py", to: "1.0.4" }));
    expect(inside.effect).toBe("wait");
    expect(inside.evidence).not.toContain("no publish date was read");
    installPy(at(false));
    const old = ageOf(await check({ ecosystem: "PyPI", package: "zq-v34py", to: "1.0.4" }));
    expect(old.effect).toBe("wait");
    expect(old.evidence).toContain("no publish date was read for it");
  });
});

describe("Z2-02 (PyPI): a release whose Python requirement does not read holds `to` back, and is not named", () => {
  it("1.0.1, settled and clean, its only file's requirement unreadable: wait saying so, nothing named", async () => {
    installPy({ "1.0.1": [{ at: daysAgo(200), py: ">=3.6.*" }], "1.0.4": [{ at: daysAgo(0.5), py: ">=3.8" }] });
    const r = await check({ ecosystem: "PyPI", package: "zq-v34py", to: "1.0.4" }, live(">=3.9"));
    const age = ageOf(r);
    expect(age.effect).toBe("wait");
    expect(age.evidence).toContain("the Python requirement of it does not read, so whether the project's Python installs it is not known");
    expect(r.reason).not.toContain("Settled release to write instead");
    expect(age.evidence).not.toContain("written instead");
  });
});

describe("Z2-01 (PyPI): an index cached under v3.2's key (v4), without `fileTimeUnread`, is not read", () => {
  it("the cached index dates 1.0.4 4 days old; the registry's document has a file inside the hold and one that does not read: wait", async () => {
    installPy({ "1.0.0": [{ at: daysAgo(300) }], "1.0.4": [{ at: daysAgo(0.5) }, { at: null }] });
    const db = new Database(":memory:");
    const intel = live(null, db);
    const rel = (version: string, at: string) => ({ version, publishedAt: at, trust: 0, trustEvidence: "", installScripts: null, deprecated: null, withdrawn: null, dependencies: null, requiresPython: null });
    new LiveCache(db as never).set("pypi-releases:v4:zq-v34py", { ecosystem: "PyPI", name: "zq-v34py", createdAt: daysAgo(300), releases: { "1.0.0": rel("1.0.0", daysAgo(300)), "1.0.4": rel("1.0.4", daysAgo(4)) } }, "pypi", 3600);
    const r = await check({ ecosystem: "PyPI", package: "zq-v34py", to: "1.0.4" }, intel);
    expect(r.verdict, r.reason).toBe("wait");
    expect(ageOf(r).evidence).toContain("the upload time PyPI gives for another of its files does not read");
  });
});
