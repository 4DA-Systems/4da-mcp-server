// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, findings 5 and 7: a locked release is said to be held by the lockfile that holds it.
 *
 * Cargo keeps a locked release that a requirement admits, so dependency_check judges those releases, from every
 * Cargo.lock below the folder it reads. It called each of them "your Cargo.lock": with crossbeam-channel 0.5.15 in the
 * root's lock and 0.5.12 (RUSTSEC-2025-0024) in tools/old's, `"^0.5"` answered avoid for the root project too, named
 * no file, and advised a `cargo update` that, run in the root, could not clear it. The verdict stays the worse one;
 * the answer says which lockfile holds what, whose verdict it is, and in which folder the command runs. And the locked
 * releases are indexed once per call: they were walked whole for each of a call's items.
 */
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { runWithCallBudget } from "../call-budget.js";
import { ledgerEntries } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { runDependencyCheck } from "../tools/dependency-check.js";
import { verdictSaid } from "../tools/dependency-check-resolution.js";
import { LockedCrates, lockfilesText } from "../tools/locked-crates.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";

const noDb = null as unknown as FourDADatabase;
const AT = "2020-01-01T00:00:00Z";
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-which-"));
let count = 0;
let outer: Record<string, string | undefined>;
let restore: () => void;
let net: Net;

beforeAll(() => {
  restore = onlineForTests();
  outer = { FOURDA_CARGO_TREE: process.env.FOURDA_CARGO_TREE, FOURDA_MCP_HOME: process.env.FOURDA_MCP_HOME };
  process.env.FOURDA_CARGO_TREE = "off";
  process.env.FOURDA_MCP_HOME = join(root, "data");
});
afterAll(async () => {
  for (const [k, v] of Object.entries(outer)) if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  restore();
  // The server's own folder is in here, and it writes its cache after an answer is given: a file that arrives while the
  // folder is removed makes rmSync fail (ENOTEMPTY, seen on Linux with Node 22 in spite of maxRetries).
  for (let left = 50; ; left--) {
    try {
      return rmSync(root, { recursive: true, force: true });
    } catch (err) {
      if (left === 0) throw err;
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
});
beforeEach(() => {
  net = emptyNet();
  stubNet(net);
  crate("zq-chan", ["0.5.8", "0.5.12", "0.5.13", "0.5.15", "0.5.17"]);
  // 0.5.12 and 0.5.13 are affected; 0.5.8, 0.5.15 and 0.5.17, the newest, are not.
  net.osv = [advisory("GHSA-zqzq-lock-zqzq", "crates.io", "zq-chan", "0.5.14", { severity: "HIGH", introduced: "0.5.12" })];
});
afterEach(() => vi.unstubAllGlobals());

function crate(name: string, versions: string[]): void {
  net.crates[name] = {
    versions: versions.map((num) => ({ num, created_at: AT })),
    sparse: versions.map((vers) => ({ name, vers, deps: [], features: {}, yanked: false, cksum: "0".repeat(64) })),
  };
}
/** A server over a repository: folder below its root to the releases of zq-chan its Cargo.lock holds. */
function repo(locks: Record<string, string[]>, name = "zq-chan"): LiveIntelligence {
  const dir = join(root, `repo-${count++}`);
  const write = (file: string, text: string) => {
    mkdirSync(dirname(join(dir, file)), { recursive: true });
    writeFileSync(join(dir, file), text);
  };
  for (const [at, versions] of Object.entries(locks)) {
    write(join(at, "Cargo.toml"), `[package]\nname = "zq-app"\nversion = "0.1.0"\n\n[dependencies]\n${name} = "0.5"\n`);
    write(join(at, "Cargo.lock"), `version = 3\n\n[[package]]\nname = "zq-app"\nversion = "0.1.0"\n${versions.map((v) => `\n[[package]]\nname = "${name}"\nversion = "${v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`).join("")}`);
  }
  const li = new LiveIntelligence(new Database(":memory:"));
  const { entries, discovery } = scanProjectTree(dir);
  li.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return li;
}
type Item = { package: string; to: string; verdict: string; reason: string; ecosystem: string; to_requested?: string; resolution?: { judged: Array<{ version: string; verdict: string; installed_when: string }> } };
const ask = async (li: LiveIntelligence, to: string, name = "zq-chan") => ((await runDependencyCheck(noDb, { items: [{ ecosystem: "crates.io", package: name, to }], response_format: "detailed" }, li)) as unknown as { results: Item[] }).results[0];

const RANGES = ["^0.5", "~0.5", "0.5.*", ">=0.5.8, <0.6", "*", "0.5"];
const ELSEWHERE = "This avoid is for tools/old only: for the root project the requirement is clear (proceed).";

describe("another project's lockfile holds the affected release", () => {
  it.each(RANGES)("%j: avoid, said of tools/old and not of the root", async (to) => {
    const r = await ask(repo({ "": ["0.5.15"], "tools/old": ["0.5.12"] }), to);
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toContain("0.5.15 in your Cargo.lock: proceed");
    expect(r.reason).toContain("0.5.12 in tools/old/Cargo.lock is affected by GHSA-zqzq-lock-zqzq (avoid)");
    expect(r.reason).toContain(ELSEWHERE);
    expect(r.reason).toContain('Run cargo update -p zq-chan@0.5.12 in tools/old (or write "0.5.17"): a fresh resolve of this requirement installs 0.5.17 (proceed). A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards.');
    expect(r.resolution?.judged.map((j) => [j.version, j.installed_when])).toEqual(expect.arrayContaining([["0.5.15", "your Cargo.lock holds 0.5.15"], ["0.5.12", "tools/old/Cargo.lock holds 0.5.12"]]));
  });

  it("the bare version gets the same words and the same advice", async () => {
    const r = await ask(repo({ "": ["0.5.15"], "tools/old": ["0.5.12"] }), "0.5.8");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toContain("This project's lockfiles hold other releases that ^0.5.8 admits, and Cargo keeps a locked release: 0.5.15 in your Cargo.lock: proceed; 0.5.12 in tools/old/Cargo.lock is affected by GHSA-zqzq-lock-zqzq (avoid).");
    expect(r.reason).toContain(ELSEWHERE);
    expect(r.reason).toContain('| Run cargo update -p zq-chan@0.5.12 in tools/old (or write "0.5.17"): a fresh resolve of this requirement installs 0.5.17 (proceed). A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards.');
  });

  it("a root that is no Cargo project: the verdict is not said of a root project there is not", async () => {
    const r = await ask(repo({ "tools/old": ["0.5.12"], "tools/new": ["0.5.15"] }), "^0.5");
    expect(r.reason).toContain("This avoid is for tools/old only: for a project here whose Cargo.lock holds none of them the requirement is clear (proceed).");
    expect(r.reason).not.toContain("your Cargo.lock");
    expect(r.reason).not.toContain("root project");
  });

  it("a release five lockfiles hold: three are named, the root's first, and the other two counted", async () => {
    const r = await ask(repo({ "": ["0.5.12"], a: ["0.5.12"], b: ["0.5.12"], c: ["0.5.12"], d: ["0.5.12"] }), "^0.5");
    expect(r.reason).toContain("0.5.12 in your Cargo.lock, a/Cargo.lock, b/Cargo.lock and 2 more is affected by");
    expect(r.reason).toContain("Run cargo update -p zq-chan@0.5.12 in the project root, a, b and 2 more (or write");
    // The root's own lock holds it: the verdict is the root's too.
    expect(r.reason).not.toContain("only:");
    expect(lockfilesText(["x", "y"])).toBe("x/Cargo.lock and y/Cargo.lock");
    expect(lockfilesText(["x", "y", "z"])).toBe("x/Cargo.lock, y/Cargo.lock and z/Cargo.lock");
  });

  it("a folder whose name a shell would read is named escaped", async () => {
    const r = await ask(repo({ "": ["0.5.15"], "x$(zq)": ["0.5.12"] }), "^0.5");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).not.toContain("$(zq)");
    expect(r.reason).toContain("escaped: ");
  });

  it("the ledger line the hook reads says what it said: the releases judged and the ones held, no lockfile", async () => {
    const r = await ask(repo({ "": ["0.5.15"], "tools/old": ["0.5.12"] }), "^0.5");
    const [line] = ledgerEntries([r]);
    expect(line).toMatchObject({ requested: "^0.5", version: "0.5.17", verdict: "avoid", also: ["0.5.15", "0.5.12"], held: ["0.5.12"] });
  });
});

describe("one project, one Cargo.lock: the words it always had", () => {
  it("a range", async () => {
    const r = await ask(repo({ "": ["0.5.12"] }), "^0.5");
    expect(r.reason).toMatch(/^Cargo keeps a release your Cargo\.lock already holds when "\^0\.5" admits it, and a fresh resolve \(no Cargo\.lock entry, or cargo update\) installs 0\.5\.17\. 0\.5\.12 in your Cargo\.lock is affected by GHSA-zqzq-lock-zqzq \(avoid\)\. Both were judged; the worse verdict stands\. \| 0\.5\.17 \(fresh resolve\): /);
    expect(r.reason).toMatch(/ \| Run cargo update -p zq-chan@0\.5\.12 \(or write "0\.5\.17"\): a fresh resolve of this requirement installs 0\.5\.17 \(proceed\)\. A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards\.$/);
  });

  it("a bare version, with the advice a range gets", async () => {
    const r = await ask(repo({ "": ["0.5.12"] }), "0.5.8");
    expect(r.reason).toMatch(/ \| Your Cargo\.lock holds another release that \^0\.5\.8 admits, and Cargo keeps a locked release: 0\.5\.12 is affected by GHSA-zqzq-lock-zqzq \(avoid\)\. The worse verdict stands\. \| Run cargo update -p zq-chan@0\.5\.12 \(or write "0\.5\.17"\): a fresh resolve of this requirement installs 0\.5\.17 \(proceed\)\. A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards\.$/);
  });

  // Thirteenth pass of the hook's review (E5, 2026-12-28): a lockfile names a release as the registry does, with its
  // build metadata. Asked for by its version, that release was said to be "another release" the lockfile holds, named
  // beside itself and judged twice (`toml` is published as 0.9.10+spec-1.1.0, so the sentence showed for many projects
  // once such a release could be checked by its version at all).
  it("the locked release that is the one asked for, named with the registry's build metadata, is no other release", async () => {
    crate("zq-lab", ["0.5.8+zq.1", "0.5.12+zq.9", "0.5.17"]);
    const same = await ask(repo({ "": ["0.5.8+zq.1"] }, "zq-lab"), "0.5.8", "zq-lab");
    expect(same.reason).not.toMatch(/another release|other releases/);
    expect((same.resolution?.judged ?? []).filter((j) => j.version.startsWith("0.5.8")).length).toBeLessThanOrEqual(1);
    // One that is another release is still said, with its label as the lockfile writes it.
    const other = await ask(repo({ "": ["0.5.12+zq.9"] }, "zq-lab"), "0.5.8", "zq-lab");
    expect(other.reason).toMatch(/Your Cargo\.lock holds another release that \^0\.5\.8 admits, and Cargo keeps a locked release: 0\.5\.12\+zq\.9: proceed\. /);
  });

  // Fourteenth pass (F2, 2026-12-29): the locked release was left out by the text before its label, so one that differs
  // from the release judged in its label alone was neither judged nor named.
  it("a locked release that differs from the one asked for in its label alone is judged, and named", async () => {
    // Asked for as 1.0.0, the release judged is the one cargo takes: +zr.2, since +zr.1 is yanked.
    crate("zq-twin", ["1.0.0+zr.1", "1.0.0+zr.2", "1.1.0"]);
    const twin = net.crates["zq-twin"]!;
    twin.versions[0]!.yanked = true;
    (twin.sparse as Array<Record<string, unknown>>)[0]!.yanked = true;
    const held = await ask(repo({ "": ["1.0.0+zr.1"] }, "zq-twin"), "1.0.0", "zq-twin");
    expect(held.verdict).toBe("avoid");
    expect(held.reason).toMatch(/Your Cargo\.lock holds another release that \^1\.0\.0 admits, and Cargo keeps a locked release: 1\.0\.0\+zr\.1/);
    expect((held.resolution?.judged ?? []).map((j) => [j.version, j.verdict])).toEqual(expect.arrayContaining([["1.0.0+zr.1", "avoid"], ["1.0.0+zr.2", "proceed"]]));
    expect(ledgerEntries([held])[0]).toMatchObject({ verdict: "avoid", held: ["1.0.0+zr.1"] });
    // With the release that is judged in the lockfile, there is no other one, and it is judged once.
    const same = await ask(repo({ "": ["1.0.0+zr.2"] }, "zq-twin"), "1.0.0", "zq-twin");
    expect(same.verdict).toBe("proceed");
    expect(same.reason).not.toMatch(/another release|other releases/);
    expect((same.resolution?.judged ?? []).map((j) => j.version).sort()).toEqual(["1.0.0+zr.2", "1.1.0"]);
  });

  it("a locked release whose version begins with the one asked for is another release (0.5.12 beside 0.5.1)", async () => {
    crate("zq-chan", ["0.5.1", "0.5.8", "0.5.12", "0.5.13", "0.5.15", "0.5.17"]);
    const r = await ask(repo({ "": ["0.5.12"] }), "0.5.1");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toMatch(/holds another release that \^0\.5\.1 admits, and Cargo keeps a locked release: 0\.5\.12 is affected by GHSA-zqzq-lock-zqzq \(avoid\)/);
  });

  it("a locked release that is clear needs no advice", async () => {
    for (const to of ["^0.5", "0.5.8"]) {
      const r = await ask(repo({ "": ["0.5.15"], "tools/old": ["0.5.17"] }), to);
      expect(r.verdict).toBe("proceed");
      expect(r.reason).not.toContain("cargo update -p");
      expect(r.reason).not.toContain("only:");
    }
  });
});

describe("rules of the locked releases that no test held", () => {
  it("`_` and `-` and letter case are one name: the lockfile's spelling and the asked one", async () => {
    crate("zq_chan", ["0.5.12", "0.5.17"]);
    const li = repo({ "": ["0.5.12"] }, "zq_chan");
    for (const name of ["zq-chan", "zq_chan", "Zq-Chan"]) {
      const r = await ask(li, "^0.5", name);
      expect(`${name}: ${r.verdict} ${/0\.5\.12 in your Cargo\.lock is affected/.test(r.reason)}`).toBe(`${name}: avoid true`);
    }
  });

  it("a locked release that could not be checked, beside a bare version: unknown, in those words, never proceed", async () => {
    const li = repo({ "": ["0.5.15"], "tools/old": ["0.5.13"] });
    net.osv = [];
    const whole = globalThis.fetch;
    // OSV.dev answers for every release but the one tools/old holds.
    vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
      const body = String(init?.body ?? "");
      if (String(input).includes("/v1/querybatch") && body.includes('"0.5.13"')) {
        const { queries } = JSON.parse(body) as { queries: Array<{ version: string }> };
        if (queries.some((q) => q.version === "0.5.13")) return new Response("unavailable", { status: 503 });
      }
      return whole(input, init);
    });
    const { addLockedReleases } = await import("../tools/dependency-check-resolution.js");
    const item = (to: string, verdict: "proceed" | "unknown", extra = {}) => ({ ecosystem: "crates.io", package: "zq-chan", from: null, to, verdict, reason: `about ${to}`, signals: [{ id: "advisories", effect: verdict, evidence: "e", value: null }], ...extra }) as never;
    const said = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.13", "unknown", { not_checked: "time_budget" })], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(said.verdict).toBe("unknown");
    expect(said.reason).toContain("Your Cargo.lock holds another release that ^0.5.8 admits, and Cargo keeps a locked release: 0.5.13 could not be checked: about 0.5.13. The worse verdict stands.");
    expect(said.resolution?.judged).toEqual([expect.objectContaining({ version: "0.5.13", verdict: "unknown" })]);
    const r = await ask(li, "0.5.8");
    expect(r.verdict).not.toBe("proceed");
  });
});

describe("the locked releases are read once per call", () => {
  it("25 items of one call walk the locked list as often as one item does", async () => {
    const li = repo({ "": ["0.5.12", "0.5.15"] });
    const read = async (items: number) => {
      let walks = 0;
      const own = LockedCrates.of.bind(LockedCrates);
      const deps = li.getAuditDeps();
      const iterate = deps[Symbol.iterator].bind(deps);
      const spy = vi.spyOn(LockedCrates, "of").mockImplementation((live) => {
        // Only the index's own walk is counted: other parts of a check read the list too.
        Object.defineProperty(deps, Symbol.iterator, { configurable: true, value: () => (walks++, iterate()) });
        try {
          return own(live);
        } finally {
          delete (deps as unknown as Record<symbol, unknown>)[Symbol.iterator];
        }
      });
      try {
        const answer = (await runWithCallBudget(Date.now(), () => runDependencyCheck(noDb, { items: Array.from({ length: items }, (_, i) => ({ ecosystem: "crates.io", package: "zq-chan", to: `>=0.5.${i % 9}, <0.6` })), response_format: "detailed" }, li))) as unknown as { results: Item[] };
        expect(answer.results.every((r) => r.verdict === "avoid")).toBe(true);
        expect(spy.mock.calls.length).toBeGreaterThanOrEqual(items);
      } finally {
        spy.mockRestore();
      }
      return walks;
    };
    expect(await read(1)).toBe(1);
    expect(await read(25)).toBe(1);
  });

  it("another project's layer, asked in the same call, has its own index", async () => {
    const [one, two] = [repo({ "": ["0.5.12"] }), repo({ "": ["0.5.15"] })];
    await runWithCallBudget(Date.now(), async () => {
      expect(LockedCrates.of(one).versionsIn("zq-chan", "^0.5")).toEqual(["0.5.12"]);
      expect(LockedCrates.of(two).versionsIn("zq-chan", "^0.5")).toEqual(["0.5.15"]);
      expect(LockedCrates.of(one)).toBe(LockedCrates.of(one));
      expect(LockedCrates.of(null).versionsIn("zq-chan", "*")).toEqual([]);
    });
  });
});

describe("the command the advice names moves the release that is to move", () => {
  it("a locked version that is no plain one is never written into a command", async () => {
    const { addLockedReleases } = await import("../tools/dependency-check-resolution.js");
    const item = (to: string, verdict: "proceed" | "avoid", extra = {}) => ({ ecosystem: "crates.io", package: "zq-chan", from: null, to, verdict, reason: `about ${to}`, signals: [{ id: "advisories", effect: verdict, evidence: "e", value: null }], ...extra }) as never;
    const said = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.12;echo zq", "avoid")], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(said.reason).toContain("Run cargo update -p zq-chan (or write");
    expect(said.reason).not.toContain("zq-chan@");
    const plain = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.12-rc.1", "avoid")], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(plain.reason).toContain("Run cargo update -p zq-chan@0.5.12-rc.1 (or write");
    // Build metadata is part of the version cargo is told (review E2 of 2026-12-27, F6): left out, two releases to move
    // fell back to the bare name, which cargo refuses as ambiguous.
    const built = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.12+b.2", "avoid"), item("0.5.13-rc.1+zq.5", "avoid")], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(built.reason).toContain("Run cargo update -p zq-chan@0.5.12+b.2 -p zq-chan@0.5.13-rc.1+zq.5 (or write");
    const odd = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.12+b 2", "avoid")], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(odd.reason).not.toContain("zq-chan@");
    // Build metadata and a pre-release may hold a hyphen (semver's identifiers; review F2 of 2026-12-27: no test noticed).
    const hyphen = addLockedReleases(item("0.5.8", "proceed"), [item("0.5.12+a.b-c", "avoid"), item("0.5.13-rc-1.x+zq-5", "avoid")], "^0.5.8", item("0.5.17", "proceed", { to_requested: "^0.5.8" }));
    expect(hyphen.reason).toContain("Run cargo update -p zq-chan@0.5.12+a.b-c -p zq-chan@0.5.13-rc-1.x+zq-5 (or write");
  });

  it("two releases to move in two lockfiles: each folder's command names the one its lockfile holds", async () => {
    const r = await ask(repo({ "": ["0.5.12"], "tools/old": ["0.5.9"] }), "^0.5");
    expect(r.reason).toContain('| Run cargo update -p zq-chan@0.5.12 in the project root; cargo update -p zq-chan@0.5.9 in tools/old (or write "0.5.17"): ');
  });

  it("two releases to move in one lockfile: one command names both, since the bare name is ambiguous to cargo", async () => {
    const r = await ask(repo({ "": ["0.5.12", "0.5.9"] }), "^0.5");
    expect(r.reason).toContain('| Run cargo update -p zq-chan@0.5.12 -p zq-chan@0.5.9 (or write "0.5.17"): ');
    // Two locked releases and the one a fresh resolve installs: three were judged, not "both".
    expect(r.reason).toContain("All 3 were judged; the worse verdict stands.");
  });

  it("a clean release beside the one to move: only the one to move is named", async () => {
    const r = await ask(repo({ "": ["0.5.12", "0.5.15"] }), "^0.5");
    expect(r.reason).toContain('| Run cargo update -p zq-chan@0.5.12 (or write "0.5.17"): ');
    expect(r.reason).not.toContain("zq-chan@0.5.15");
    expect(r.reason).toContain("All 3 were judged; the worse verdict stands.");
  });

  it("folders that hold the same release share a command; past three commands the rest are told how theirs is formed", async () => {
    const r = await ask(repo({ a: ["0.5.12"], b: ["0.5.12"], c: ["0.5.9"], d: ["0.5.10"], e: ["0.5.11"], f: ["0.5.11"] }), "^0.5");
    expect(r.reason).toContain("| Run cargo update -p zq-chan@0.5.12 in a and b; cargo update -p zq-chan@0.5.9 in c; cargo update -p zq-chan@0.5.10 in d; and the same in 2 more folders, with the release each one's lockfile holds (or write");
  });

  it("says what a fresh resolve installs, and not where the lockfile ends up", async () => {
    const r = await ask(repo({ "": ["0.5.12"] }), "^0.5");
    expect(r.reason).toMatch(/: a fresh resolve of this requirement installs 0\.5\.17 \(proceed\)\. A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards\.$/);
    expect(r.reason).not.toMatch(/moves to/);
  });
});

// The matrix of 2026-12-29, the uv repository: its Cargo.lock held serde 1.0.229, which the registry had withdrawn. The
// answer for "1.0.210" was avoid, and of the locked release it said "1.0.229: avoid" and no more.
describe("a locked release that is not clear, and that no advisory names, says why", () => {
  const yank = (version: string) => {
    for (const s of net.crates["zq-chan"].sparse) if (typeof s !== "string" && s.vers === version) s.yanked = true;
    for (const v of net.crates["zq-chan"].versions) if (v.num === version) v.yanked = true;
  };

  it("a bare version over a locked release that was yanked", async () => {
    yank("0.5.15");
    const r = await ask(repo({ "": ["0.5.15"] }), "0.5.8");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toContain("Your Cargo.lock holds another release that ^0.5.8 admits, and Cargo keeps a locked release: 0.5.15: avoid (yanked_or_deprecated: 0.5.15 was yanked from the registry). The worse verdict stands.");
  });

  it("a range over a locked release that was yanked", async () => {
    yank("0.5.15");
    const r = await ask(repo({ "": ["0.5.15"] }), "^0.5");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).toContain("0.5.15 in your Cargo.lock: avoid (yanked_or_deprecated: 0.5.15 was yanked from the registry)");
  });

  it("a locked release that is clear is said with its verdict alone", async () => {
    const r = await ask(repo({ "": ["0.5.15"] }), "0.5.8");
    expect(r.reason).toContain("Cargo keeps a locked release: 0.5.15: proceed. ");
  });

  it("what is said: the release's own reason on one line, without its last full stop; one past 1,000 characters is cut at a word and said to be cut", () => {
    expect(verdictSaid({ verdict: "proceed", reason: "No advisory or age concern found." })).toBe("proceed");
    expect(verdictSaid({ verdict: "avoid", reason: "yanked_or_deprecated: 0.5.15 was yanked from the registry." })).toBe("avoid (yanked_or_deprecated: 0.5.15 was yanked from the registry)");
    expect(verdictSaid({ verdict: "review", reason: "age: published 2 hours ago. | trust: a new maintainer." })).toBe("review (age: published 2 hours ago.; trust: a new maintainer)");
    expect(verdictSaid({ verdict: "review", reason: "" })).toBe("review");
    // 1,000 characters are said whole; one more and the text is cut at the last word that fits, with the sign that it was.
    const words = (n: number) => Array.from({ length: n }, () => "zqword").join(" ");
    expect(verdictSaid({ verdict: "review", reason: `${words(142)} zqends.` })).toBe(`review (${words(142)} zqends)`);
    expect(`${words(142)} zqends`).toHaveLength(1000);
    const cut = verdictSaid({ verdict: "review", reason: `${words(142)} zqendss. ${words(40)}.` });
    expect(cut).toBe(`review (${words(142)} ...)`);
    // A text with no blank to cut at is cut at the bound.
    expect(verdictSaid({ verdict: "review", reason: "z".repeat(1500) })).toBe(`review (${"z".repeat(1000)} ...)`);
  });

  // The last look at the commit that made a locked release say why (2026-12-29): beside a bare version a release that
  // is inside the hold for new releases says so, to its end (about 700 characters; "It clears the hold at ..." and what
  // follows it were cut off at 240).
  it("a locked release published a day ago: wait, with the whole reason and when the hold clears", async () => {
    for (const v of net.crates["zq-chan"].versions) if (v.num === "0.5.15") v.created_at = new Date(Date.now() - 24 * 3600 * 1000).toISOString();
    const r = await ask(repo({ "": ["0.5.15"] }), "0.5.8");
    expect(r.verdict).toBe("wait");
    expect(r.reason).toMatch(/Cargo keeps a locked release: 0\.5\.15: wait \(release_age: 0\.5\.15 was published /);
    expect(r.reason).toContain("It clears the hold at ");
    expect(r.reason).toMatch(/wait until 0\.5\.15[^|]*\)\. The worse verdict stands\./);
    expect(r.reason).not.toContain(" ...)");
  });

  it("a locked release that is also the newest one is still said to be the one the lockfile holds", async () => {
    const r = await ask(repo({ "": ["0.5.17"] }), "0.5.8");
    expect(r.reason).toContain("Your Cargo.lock holds another release that ^0.5.8 admits, and Cargo keeps a locked release: 0.5.17: proceed.");
    expect(r.resolution?.judged.map((j) => [j.version, j.installed_when])).toEqual(expect.arrayContaining([["0.5.17", "your Cargo.lock holds 0.5.17"]]));
  });

  it("a yanked locked release that is the one asked for is judged once, and is no other release", async () => {
    crate("zq-lab", ["0.5.8+zq.1", "0.5.17"]);
    for (const s of net.crates["zq-lab"].sparse) if (typeof s !== "string" && s.vers === "0.5.8+zq.1") s.yanked = true;
    for (const v of net.crates["zq-lab"].versions) if (v.num === "0.5.8+zq.1") v.yanked = true;
    const r = await ask(repo({ "": ["0.5.8+zq.1"] }, "zq-lab"), "0.5.8", "zq-lab");
    expect(r.verdict).toBe("avoid");
    expect(r.reason).not.toMatch(/another release|other releases/);
    expect((r.resolution?.judged ?? []).filter((j) => j.version.startsWith("0.5.8")).length).toBeLessThanOrEqual(1);
  });
});
