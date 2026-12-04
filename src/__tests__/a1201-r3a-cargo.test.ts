// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane r3a: Cargo steps of run_order, executed on a blind set (fix/I2, cand4).
 *
 * - helix 23.05: `cargo update -p syn@2.0.15 --precise 2.0.119` ran three times (a row's pre-update,
 *   then two yanked crates' pre-updates appended after the rows' steps): the second and third, and
 *   `cargo update -p proc-macro2@1.0.56` (after quote's move had taken proc-macro2 to 1.0.107), failed
 *   with "package ID specification ... did not match any packages".
 * - neovide 0.10.4: the yanked crates' steps ran after `cargo add lru@0.18.2` / `cargo add
 *   nvim-rs@0.9.0` and after clap's move, which had removed or moved ahash 0.7.6, futures-util 0.3.28
 *   and hermit-abi 0.3.1; and `cargo update -p time@0.3.9 --precise 0.3.47` failed to select a version:
 *   flexi_logger 0.22.6 requires time "=0.3.9", and only the project's own requirement had been read.
 *
 * Lock shapes are the projects' real Cargo.lock entries, cut to the crates that decide the answer;
 * requirements are index.crates.io's (read 2026-12-05).
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CratesSparse } from "../live/fix-paths.js";
import { cargoHoldWords, cargoPreciseCheck, type CargoIndexReader } from "../live/cargo-precise.js";
import { sequencePlan, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { CargoMoveBook, cargoDependencyReader, cargoRunOrderSettler, hasCargoPrecondition, withCargoStepPreconditions, type CargoStepRow } from "../tools/upgrade-planner-cargo-steps.js";

type Pkg = [name: string, version: string, deps?: string[], local?: boolean];
const lockText = (pkgs: Pkg[]) =>
  "version = 3\n\n" +
  pkgs
    .map(([n, v, deps = [], local = false]) =>
      ["[[package]]", `name = "${n}"`, `version = "${v}"`, ...(local ? [] : ['source = "registry+https://github.com/rust-lang/crates.io-index"']),
        ...(deps.length ? ["dependencies = [", ...deps.map((d) => ` "${d}",`), "]"] : []), ""].join("\n"))
    .join("\n");

type Index = Record<string, Record<string, Record<string, string>>>;
function record(versions: Record<string, Record<string, string>>): CratesSparse {
  const reqs: CratesSparse["reqs"] = {};
  for (const [v, deps] of Object.entries(versions)) {
    reqs[v] = {};
    for (const [d, req] of Object.entries(deps)) (reqs[v][d] ??= []).push({ req: req.replace(/^\?/, ""), optional: req.startsWith("?") });
  }
  return { versions: Object.keys(versions), yanked: [], reqs, rustVersions: {}, links: {}, defaultDeps: {}, renames: {}, weakDeps: {} };
}
const reader = (index: Index): CargoIndexReader => ({ cratesSparse: async (name: string) => (index[name] ? record(index[name]) : null) });

const dirs: string[] = [];
function project(manifest: string, lock: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-r3a-")));
  dirs.push(dir);
  fs.writeFileSync(path.join(dir, "Cargo.toml"), manifest);
  fs.writeFileSync(path.join(dir, "Cargo.lock"), lock);
  return dir;
}
afterAll(() => {
  for (const d of dirs) fs.rmSync(d, { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// neovide 0.10.4: a crate that depends on the moved crate pins it exactly
// ---------------------------------------------------------------------------

const NEOVIDE_LOCK = lockText([
  ["neovide", "0.10.4", ["flexi_logger", "time"], true],
  ["flexi_logger", "0.22.6", ["time"]],
  ["time", "0.3.9"],
]);
const NEOVIDE_INDEX: Index = {
  flexi_logger: { "0.22.6": { time: "=0.3.9" } },
  time: { "0.3.9": {}, "0.3.47": {} },
};

describe("a1201 r3a: every crate that depends on the moved copy must admit the target", () => {
  let dir: string;
  beforeAll(() => {
    dir = project('[package]\nname = "neovide"\nversion = "0.10.4"\n\n[dependencies]\ntime = "0.3.9"\nflexi_logger = "0.22.3"\n', NEOVIDE_LOCK);
  });

  it("neovide: flexi_logger 0.22.6 requires time \"=0.3.9\", so time 0.3.9 --precise 0.3.47 does not resolve, and the row says which crate holds it", async () => {
    const v = await cargoPreciseCheck(reader(NEOVIDE_INDEX), path.join(dir, "Cargo.lock"), NEOVIDE_LOCK, "time", "0.3.9", "0.3.47");
    expect(v.kind).toBe("held");
    if (v.kind !== "held") return;
    expect(v.hold.why.kind).toBe("pinned");
    expect(cargoHoldWords(v.hold)).toMatch(/flexi_logger 0\.22\.6 requires time "=0\.3\.9", which excludes time 0\.3\.47/);

    const row: CargoStepRow = { package: "time", ecosystem: "crates.io", currentVersion: "0.3.9", reasons: [], upgradeCommands: [{ dir: ".", command: "cargo update -p time@0.3.9 --precise 0.3.47" }] };
    await withCargoStepPreconditions([row], dir, reader(NEOVIDE_INDEX) as never, Date.now() + 10_000);
    expect(row.upgradeCommands).toBeUndefined();
    expect(hasCargoPrecondition(row)).toBe(true);
    expect(row.reasons.join(" ")).toMatch(/flexi_logger 0\.22\.6/);
  });

  it("a holder that admits the target (the project's own \"0.3.9\") does not hold it", async () => {
    const index: Index = { ...NEOVIDE_INDEX, flexi_logger: { "0.22.6": { time: "^0.3.7" } } };
    const v = await cargoPreciseCheck(reader(index), path.join(dir, "Cargo.lock"), NEOVIDE_LOCK, "time", "0.3.9", "0.3.47");
    expect(v.kind).toBe("ok");
  });
});

// ---------------------------------------------------------------------------
// helix 23.05: one crate version named by several rows' and yanked crates' steps
// ---------------------------------------------------------------------------

const HELIX_LOCK = lockText([
  ["helix-core", "0.6.0", ["ahash 0.8.3", "futures-util", "quote", "rand", "syn 2.0.15"], true],
  ["helix-view", "0.6.0", ["ahash 0.7.6"], true],
  ["quote", "1.0.26", ["proc-macro2"]],
  ["proc-macro2", "1.0.56", ["unicode-ident"]],
  ["unicode-ident", "1.0.8"],
  ["syn", "1.0.109", ["proc-macro2", "quote", "unicode-ident"]],
  ["syn", "2.0.15", ["proc-macro2", "quote", "unicode-ident"]],
  ["futures-util", "0.3.28", ["futures-macro"]],
  ["futures-macro", "0.3.28", ["proc-macro2", "quote", "syn 2.0.15"]],
  ["ahash", "0.7.6"],
  ["ahash", "0.8.3"],
  ["rand", "0.8.5"],
]);
const HELIX_MANIFEST = '[package]\nname = "helix-core"\nversion = "0.6.0"\n\n[dependencies]\nquote = "1"\nsyn = "2"\nrand = "0.8"\nahash = "0.8"\nfutures-util = "0.3"\n';
const HELIX_INDEX: Index = {
  quote: { "1.0.26": { "proc-macro2": "^1.0.52" }, "1.0.47": { "proc-macro2": "^1.0.80" } },
  "proc-macro2": { "1.0.56": { "unicode-ident": "^1.0" }, "1.0.107": { "unicode-ident": "^1.0" } },
  "unicode-ident": { "1.0.8": {} },
  syn: {
    "1.0.109": { "proc-macro2": "^1.0.46", quote: "?^1.0", "unicode-ident": "^1.0" },
    "2.0.15": { "proc-macro2": "^1.0.55", quote: "?^1.0.25", "unicode-ident": "^1" },
    "2.0.119": { "proc-macro2": "^1.0.91", quote: "?^1.0.35", "unicode-ident": "^1" },
  },
  "futures-macro": { "0.3.28": { "proc-macro2": "^1.0.60", quote: "^1.0", syn: "^2.0.8" } },
};

const row = (pkg: string, from: string, to: string, runs: string[]): SequencedRow => ({
  package: pkg, ecosystem: "crates.io", currentVersion: from, targetVersion: to, action: "lockfile_refresh", reasons: [], commands: runs.map((run) => ({ dir: ".", run })),
});
const specsOf = (run: string) => [...run.matchAll(/-p (\S+@\S+)/g)].map((m) => m[1]);

describe("a1201 r3a: run_order names each crate version once, against the lock as the earlier steps leave it", () => {
  let dir: string;
  let book: CargoMoveBook;
  beforeAll(async () => {
    dir = project(HELIX_MANIFEST, HELIX_LOCK);
    book = new CargoMoveBook();
    const quote = await cargoPreciseCheck(reader(HELIX_INDEX), path.join(dir, "Cargo.lock"), HELIX_LOCK, "quote", "1.0.26", "1.0.47");
    expect(quote.kind).toBe("ok");
    if (quote.kind === "ok") {
      // The check models what quote's move takes along: proc-macro2 1.0.56 -> 1.0.107 (what cargo did on helix).
      expect(quote.moves).toContainEqual({ crate: "proc-macro2", from: "1.0.56", to: "1.0.107" });
      book.record(path.join(dir, "Cargo.lock"), quote, "quote", "1.0.26", "1.0.47");
    }
  });

  it("helix and neovide: yanked crates' steps are merged and ordered with the rows' steps, never appended after them", async () => {
    const rows = [
      row("rand", "0.8.5", "0.8.6", ["cargo update -p quote@1.0.26 --precise 1.0.47", "cargo update -p syn@2.0.15 --precise 2.0.119", "cargo update -p rand@0.8.5 --precise 0.8.6"]),
      { ...row("lru", "0.7.8", "0.18.2", ["cargo add lru@0.18.2"]), action: "upgrade_direct" },
    ];
    const extraSteps = [
      { fix: "crates.io:ahash", commands: ["cargo update -p syn@2.0.15 --precise 2.0.119", "cargo update -p ahash@0.8.3 --precise 0.8.4"].map((run) => ({ dir: ".", run })) },
      { fix: "crates.io:futures-util", commands: ["cargo update -p proc-macro2@1.0.56", "cargo update -p syn@2.0.15 --precise 2.0.119", "cargo update -p futures-util@0.3.28 --precise 0.3.31"].map((run) => ({ dir: ".", run })) },
      { fix: "crates.io:ahash", commands: [{ dir: ".", run: "cargo update -p ahash@0.7.6 --precise 0.7.7" }] },
    ];
    const out = await sequencePlan(rows, {
      totalRows: rows.length, heldUnclean: () => false, budgetMs: 5_000, cargoDependsOn: cargoDependencyReader(dir), extraSteps, settleCargo: cargoRunOrderSettler(dir, book),
    } as Parameters<typeof sequencePlan>[1]);
    const runs = out.run_order.map((s) => s.run);
    // Each `-p name@version` is named once in the whole script.
    const named = runs.flatMap(specsOf);
    expect(new Set(named).size).toBe(named.length);
    const syn = out.run_order.filter((s) => s.run.startsWith("cargo update -p syn@2.0.15 "));
    expect(syn).toHaveLength(1);
    expect(syn[0].fixes).toEqual(expect.arrayContaining(["crates.io:rand", "crates.io:ahash", "crates.io:futures-util"]));
    // The plain pre-update runs before the move that would take proc-macro2 1.0.56 away (quote's).
    const pre = runs.findIndex((r) => r === "cargo update -p proc-macro2@1.0.56");
    const quote = runs.findIndex((r) => r.startsWith("cargo update -p quote@1.0.26 "));
    expect(pre === -1 || pre < quote).toBe(true);
    // Every `cargo update` before the `cargo add`, whose effect on the lock is not modeled.
    const add = runs.indexOf("cargo add lru@0.18.2");
    expect(add).toBe(runs.length - 1);
    expect(runs).toContain("cargo update -p ahash@0.7.6 --precise 0.7.7");
  });

  it("a step whose crate an earlier step moved is re-pointed at the version that will be there, or left out when its target is reached", () => {
    const lock = path.join(dir, "Cargo.lock");
    const settle = cargoRunOrderSettler(dir, book);
    const step = (run: string, fix: string) => ({ dir: ".", run, fixes: new Set([fix]) });
    const { steps, notes } = settle([
      step("cargo update -p quote@1.0.26 --precise 1.0.47", "crates.io:rand"),
      step("cargo update -p proc-macro2@1.0.56 -p unicode-ident@1.0.8", "crates.io:futures-util"),
      step("cargo update -p syn@2.0.15 --precise 2.0.119", "crates.io:rand"),
      step("cargo update -p syn@2.0.15 --precise 2.0.119", "crates.io:ahash"),
      step("cargo update -p proc-macro2@1.0.56 --precise 1.0.90", "crates.io:a"),
      step("cargo update -p proc-macro2@1.0.56 --precise 1.0.200", "crates.io:b"),
      step("cargo add lru@0.18.2", "crates.io:lru"),
      step("cargo update -p ahash@0.7.6 --precise 0.7.7", "crates.io:ahash"),
    ]);
    expect(steps.map((s) => s.run)).toEqual([
      "cargo update -p quote@1.0.26 --precise 1.0.47",
      // proc-macro2 1.0.56 left with quote's move: only unicode-ident is still to update.
      "cargo update -p unicode-ident@1.0.8",
      "cargo update -p syn@2.0.15 --precise 2.0.119",
      // 1.0.107 is past 1.0.90: left out; 1.0.200 is not: named at 1.0.107.
      "cargo update -p proc-macro2@1.0.107 --precise 1.0.200",
      "cargo add lru@0.18.2",
      // After a step whose effect is not modeled, later steps stay as planned.
      "cargo update -p ahash@0.7.6 --precise 0.7.7",
    ]);
    // The rows of a step left out count on the step that moves its crate.
    expect([...steps[2].fixes].sort()).toEqual(["crates.io:ahash", "crates.io:rand"]);
    expect([...steps[0].fixes]).toContain("crates.io:a");
    expect(notes.join(" ")).toMatch(/left out because an earlier step/);
    expect(fs.existsSync(lock)).toBe(true);
  });
});
