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

import { recordVerdicts } from "../check-ledger.js";
import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { MAX_LOCKED_JUDGED, runDependencyCheck } from "../tools/dependency-check.js";
import { emptyNet, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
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
    expect(results[0]).toMatchObject({ package: "serde", to: "1", verdict: "unknown", not_checked: "input" });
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
    expect(results[0]).toMatchObject({ verdict: "unknown", not_checked: "input" });
    expect(results[0].reason).toContain("inside ^1.0");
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
    expect(results[0]).toMatchObject({ verdict: "unknown", not_checked: "input" });
    expect(results[0].reason).toContain("hold 30,000 releases of serde");
    expect(bytes).toBeLessThan(4000);
    expect(named("serde")).toEqual([]);
    // 13 s before the bound; the scan of the lockfile itself is most of what is left.
    expect(Date.now() - started).toBeLessThan(10_000);
  }, 60_000);
});

describe("the bound itself", () => {
  it("is 32, and the changelog says that number", () => {
    expect(MAX_LOCKED_JUDGED).toBe(32);
    const changelog = readFileSync(join(__dirname, "..", "..", "CHANGELOG.md"), "utf8");
    expect(changelog).toContain("One `dependency_check` answer judges at most 32 locked releases of a crate");
    expect(changelog).toContain("With more than 32 such releases the item is now answered NOT CHECKED");
  });
});
