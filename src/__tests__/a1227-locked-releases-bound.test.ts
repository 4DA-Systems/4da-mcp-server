// SPDX-License-Identifier: Apache-2.0
/**
 * One answer judges a bounded number of releases, however many a lockfile holds (2026-12-27, in 6.7.2 too).
 *
 * A partial crates.io requirement (`"1"`, `"1.6"`) is a caret range, and Cargo keeps a locked release that the range
 * admits, so the answer judges the range and every release of the crate inside it that the project's lockfiles
 * hold. How many that is was the lockfiles' to say. Measured with a real dependency_check: a Cargo.lock written to
 * hold 30,000 releases of serde took 13 s, kept the server from answering a ping for 6.4 s, and came back as 4.5 MB
 * of answer; with 3,000, published 6.7.2 answers 440 KB. Past MAX_LOCKED_JUDGED the item is not checked at all, the
 * reason says how to ask, and the call's other items are answered.
 */
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { LEDGER_FILE, recordVerdicts, type LedgerEntry } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { MAX_LOCKED_JUDGED, runDependencyCheck } from "../tools/dependency-check.js";
import { advisory, emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";

const noDb = null as unknown as FourDADatabase;
const daysAgo = (n: number) => new Date(Date.now() - n * 86_400_000).toISOString();
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-locked-"));
const home = join(root, "data");
let outerHome: string | undefined;
let outerCargo: string | undefined;
let restore: () => void;
let net: Net;

beforeAll(() => {
  restore = onlineForTests();
  // The platform filter is not what is tested here, and its cargo child would still hold the data folder when the
  // next test clears it.
  outerCargo = process.env.FOURDA_CARGO_TREE;
  process.env.FOURDA_CARGO_TREE = "off";
});
afterAll(() => {
  restore();
  if (outerCargo === undefined) delete process.env.FOURDA_CARGO_TREE;
  else process.env.FOURDA_CARGO_TREE = outerCargo;
  rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});
beforeEach(() => {
  rmSync(home, { recursive: true, force: true });
  mkdirSync(home, { recursive: true });
  outerHome = process.env.FOURDA_MCP_HOME;
  process.env.FOURDA_MCP_HOME = home;
  net = emptyNet();
  stubNet(net);
});
afterEach(async () => {
  await recordVerdicts([]);
  vi.unstubAllGlobals();
  if (outerHome === undefined) delete process.env.FOURDA_MCP_HOME;
  else process.env.FOURDA_MCP_HOME = outerHome;
});

const releases = (count: number) => Array.from({ length: count }, (_, i) => `1.0.${100 + i}`);
/** The registry knows `known` releases of serde and 1.0.9000, the newest; itoa has one release. */
const registry = (known: string[]) => {
  const versions = [...known, "1.0.9000"];
  net.crates["serde"] = {
    versions: versions.map((num, i) => ({ num, created_at: daysAgo(4000 - Math.min(i, 3900)) })),
    sparse: versions.map((vers) => ({ name: "serde", vers, deps: [], features: {}, yanked: false, cksum: "0".repeat(64) })),
  };
  net.crates["itoa"] = { versions: [{ num: "1.0.11", created_at: daysAgo(500) }], sparse: [{ name: "itoa", vers: "1.0.11", deps: [], features: {}, yanked: false, cksum: "0".repeat(64) }] };
};
/** A server that has scanned a project whose Cargo.lock holds `locked` releases of serde. */
const live = (locked: string[]): LiveIntelligence => {
  const dir = join(root, "rust");
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(dir, { recursive: true });
  const entry = (v: string) => `[[package]]\nname = "serde"\nversion = "${v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`;
  writeFileSync(join(dir, "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n');
  writeFileSync(join(dir, "Cargo.lock"), `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["serde"]\n\n${locked.map(entry).join("\n")}`);
  const server = new LiveIntelligence(new Database(":memory:"));
  const { entries, discovery } = scanProjectTree(dir);
  server.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return server;
};
type Item = { package: string; to: string; verdict: string; reason: string; not_checked?: string; resolution?: { judged: unknown[] } };
const ask = async (locked: string[], ...items: Array<[string, string]>) => {
  const answer = (await runDependencyCheck(noDb, { items: items.map(([name, to]) => ({ ecosystem: "crates.io", package: name, to })), response_format: "detailed" }, live(locked))) as { summary: string; results: Item[] };
  return { ...answer, bytes: JSON.stringify(answer).length };
};
const named = (name: string) => net.requests.filter((r) => r.includes(name));

describe("a partial crates.io requirement and the releases the project's lockfiles hold inside it", () => {
  it(`up to ${MAX_LOCKED_JUDGED} locked releases are each judged beside the fresh one`, async () => {
    const locked = releases(MAX_LOCKED_JUDGED);
    registry(locked);
    const { results } = await ask(locked, ["serde", "1"]);
    expect(results[0]).toMatchObject({ package: "serde", verdict: "proceed" });
    expect(results[0].resolution?.judged).toHaveLength(MAX_LOCKED_JUDGED + 1);
    expect(results[0].not_checked).toBeUndefined();
  });

  it("one more, and the item is not checked: nothing is looked up for it, and the reason says how to ask", async () => {
    const locked = releases(MAX_LOCKED_JUDGED + 1);
    registry(locked);
    const { results, summary } = await ask(locked, ["serde", "1"]);
    expect(results[0]).toMatchObject({ package: "serde", to: "1", verdict: "unknown" });
    expect(results[0].not_checked).toBeUndefined();
    expect(results[0].reason).toContain(`hold ${MAX_LOCKED_JUDGED + 1} releases of serde inside ^1`);
    expect(results[0].reason).toContain(`more than ${MAX_LOCKED_JUDGED} are not judged in one answer`);
    expect(results[0].reason).toContain('Ask for one release exactly ("=<version>")');
    expect(results[0].resolution).toBeUndefined();
    expect(summary).toMatch(/^NOT CHECKED/);
    expect(named("serde")).toEqual([]);
  });

  it("the same requirement written with a minor is bounded the same way", async () => {
    const locked = releases(MAX_LOCKED_JUDGED + 1);
    registry(locked);
    const { results } = await ask(locked, ["serde", "1.0"]);
    expect(results[0]).toMatchObject({ verdict: "unknown" });
    expect(results[0].reason).toContain('inside ^1.0, which Cargo reads "1.0" as');
  });

  it("an exact release is still answered, and so are the call's other items, in their places", async () => {
    const locked = releases(MAX_LOCKED_JUDGED + 1);
    registry(locked);
    const { results } = await ask(locked, ["itoa", "1.0.11"], ["serde", "1"], ["serde", "=1.0.110"]);
    expect(results.map((r) => [r.package, r.to, r.verdict])).toEqual([
      ["itoa", "1.0.11", "proceed"],
      ["serde", "1", "unknown"],
      ["serde", "1.0.110", "proceed"],
    ]);
  });

  it("a lockfile written to hold 30,000 releases costs one small answer", async () => {
    const locked = releases(30_000);
    registry(locked.slice(0, 10));
    const started = Date.now();
    const { results, bytes } = await ask(locked, ["serde", "1"]);
    expect(results[0]).toMatchObject({ verdict: "unknown" });
    expect(results[0].reason).toContain("hold 30,000 releases of serde");
    expect(bytes).toBeLessThan(4000);
    expect(named("serde")).toEqual([]);
    // 13 s before the bound; the scan of the lockfile itself is most of what is left.
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 60_000);
});

// The hook's fourth review (2026-12-27, R4 F2, in 6.7.2 too): only the bare forms had their locked releases judged.
// `"1"` answered avoid for the release the project's Cargo.lock holds, and `"^1"`, the same requirement to Cargo,
// answered proceed without a word about it; the guard hook then let `tokio = "^1"` through, and it got round the bound.
describe("every crates.io requirement that is a range, and the releases the lockfiles hold inside it", () => {
  /** An advisory that affects one release alone. */
  const only = (version: string) => {
    const a = advisory("GHSA-zq-locked", "crates.io", "serde", version, { severity: "HIGH" });
    a.affected = [{ package: { ecosystem: "crates.io", name: "serde" }, versions: [version], ranges: [{ type: "SEMVER", events: [{ introduced: version }, { last_affected: version }] }] }] as typeof a.affected;
    return a;
  };
  const LOCKED = ["1.0.200"];
  const set = () => {
    registry(["1.0.150", "1.0.200", "1.0.210"]);
    net.osv = [only("1.0.200")];
  };

  it.each(["1", "1.0", "^1", "^1.0", "~1.0", ">=1.0, <2", "1.*", ">=1.0.150"])("%j is held by the locked release it admits, and names it", async (to) => {
    set();
    const { results } = await ask(LOCKED, ["serde", to]);
    expect(results[0].verdict).toBe("avoid");
    expect(results[0].reason).toContain("1.0.200 in your Cargo.lock is affected by GHSA-zq-locked");
    // The bare forms are caret ranges to Cargo; a requirement written as a range is read as it is written.
    const bareForm = /^\d+(?:\.\d+)?$/.test(to);
    expect(results[0].reason).toContain(bareForm ? `Cargo reads a bare "${to}" as ^${to}, a caret range` : `Cargo keeps a release your Cargo.lock already holds when "${to}" admits it`);
    expect(results[0].resolution?.judged.map((j) => (j as { version: string }).version).sort()).toEqual(["1.0.200", "1.0.9000"]);
  });

  it("a bare version is held by another release of its caret range that the lock holds", async () => {
    set();
    const { results } = await ask(LOCKED, ["serde", "1.0.150"]);
    expect(results[0].verdict).toBe("avoid");
    expect(results[0].reason).toContain("Your Cargo.lock holds another release that ^1.0.150 admits, and Cargo keeps a locked release: 1.0.200 is affected by GHSA-zq-locked (avoid)");
    expect(results[0].resolution?.judged.map((j) => (j as { version: string }).version)).toEqual(["1.0.150", "1.0.9000", "1.0.200"]);
  });

  it("what the lock does not hold inside the requirement changes nothing", async () => {
    set();
    // =1.0.210 is one release; ^1.0.210 and 1.0.210 do not admit the locked 1.0.200.
    const { results } = await ask(LOCKED, ["serde", "=1.0.210"], ["serde", "^1.0.210"], ["serde", "1.0.210"]);
    expect(results.map((r) => r.verdict)).toEqual(["proceed", "proceed", "proceed"]);
    expect(results[1].reason).not.toContain("Cargo.lock already holds");
  });

  it("with nothing locked inside it, a requirement written as a range is answered as it always was", async () => {
    registry(["1.0.150"]);
    const { results } = await ask([], ["serde", "^1"]);
    expect(results[0].verdict).toBe("proceed");
    expect(results[0].resolution).toBeUndefined();
    expect(results[0].reason).not.toContain("Cargo keeps a release");
  });

  it.each(["^1", "~1.0", ">=1.0, <2", "1.0.100"])("%j is bounded as the bare form is", async (to) => {
    const locked = releases(MAX_LOCKED_JUDGED + 2);
    registry(locked);
    const { results } = await ask(locked, ["serde", to]);
    expect(results[0].verdict).toBe("unknown");
    expect(results[0].reason).toContain("are not judged in one answer");
    expect(named("serde")).toEqual([]);
  });

  it("the answer past the bound is on the check ledger, with its reason (R4 F3: it was not, and the hook's denial named the same call)", async () => {
    const locked = releases(MAX_LOCKED_JUDGED + 1);
    registry(locked);
    await ask(locked, ["serde", "1"]);
    await recordVerdicts([]);
    const lines = readFileSync(join(home, LEDGER_FILE), "utf8").split("\n").filter(Boolean).map((l) => JSON.parse(l) as LedgerEntry);
    // A requirement that was not resolved is recorded as the version itself, with no `requested` (the hook reads it so).
    expect(lines.at(-1)).toMatchObject({ package: "serde", verdict: "unknown", version: "1" });
    expect(lines.at(-1)!.requested).toBeUndefined();
    expect(lines.at(-1)!.reason).toContain("more than 32 are not judged in one answer");
  });
});

describe("the bound itself", () => {
  it("is 32, and the changelog says that number", () => {
    expect(MAX_LOCKED_JUDGED).toBe(32);
    const changelog = readFileSync(join(__dirname, "..", "..", "CHANGELOG.md"), "utf8");
    expect(changelog).toContain("One `dependency_check` answer judges at most 32 locked releases of a crate");
    expect(changelog).toContain("With more than 32 such releases the item is now answered NOT CHECKED");
  });
});
