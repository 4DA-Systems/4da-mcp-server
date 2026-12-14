// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane cargo (assessment 2026-12-01, Track C finding C1): a Cargo step the plan
 * offers as runnable resolves in the lockfile it will meet, or the plan does not offer it and says
 * what holds the crate.
 *
 * Executed on 6.6.0's Linux plans, four `cargo update ... --precise` steps exited 101:
 * - starship v1.0.0 (and solo2-gui, loqui-iced): `cargo update -p zbus@1.9.1 --precise 1.9.2`, a
 *   parent moved so nix 0.17.0 reaches 0.20.2 (RUSTSEC-2021-0119). nix 0.20.2 needs bitflags
 *   ">=1.1.0, <1.3.0"; the lock holds bitflags 1.3.2, which crates outside zbus's tree need
 *   (starship's own nix 0.23.0: "^1.3.1"), and Cargo keeps one bitflags 1.x. zbus 1.9.3 resolves.
 * - loqui-iced: `cargo update -p nix@0.20.0 --precise 0.20.2`, the same bitflags conflict.
 * - gitui v0.23.0: `cargo update -p cxx@1.0.90 --precise 1.0.195` after a pre-update of cxx-build:
 *   cxx 1.0.195 requires cxx-build "=1.0.195", and `cargo update -p cxx-build@1.0.90` reaches only
 *   1.0.92 (1.0.93 needs syn 2, which needs a newer proc-macro2 than the shared 1.0.51).
 *
 * The lock shapes and requirements below are the real ones (the projects' Cargo.lock files and
 * index.crates.io, read 2026-12-04), cut to the crates that decide the answer.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { CratesSparse } from "../live/fix-paths.js";
import { cargoHoldText, cargoHoldWords, cargoPreciseCheck, cargoSmallestResolving, cargoStepCommand, type CargoIndexReader, type CargoPreciseVerdict } from "../live/cargo-precise.js";
import { LiveIntelligence } from "../live/index.js";
import type { OsvVulnerability, VulnerabilityEntry, VulnerabilityScanResult } from "../live/types.js";
import { hasCargoPrecondition, withCargoStepPreconditions, type CargoStepRow } from "../tools/upgrade-planner-cargo-steps.js";
import { executeUpgradePlanner } from "../tools/upgrade-planner.js";
import type { FourDADatabase } from "../db.js";

type Pkg = [name: string, version: string, deps?: string[], local?: boolean];
const lockText = (pkgs: Pkg[]) =>
  "version = 3\n\n" +
  pkgs
    .map(([n, v, deps = [], local = false]) =>
      ["[[package]]", `name = "${n}"`, `version = "${v}"`, ...(local ? [] : ['source = "registry+https://github.com/rust-lang/crates.io-index"']),
        ...(deps.length ? ["dependencies = [", ...deps.map((d) => ` "${d}",`), "]"] : []), ""].join("\n"))
    .join("\n");

/** name -> version -> dependency -> requirement ("?" prefix: optional). */
type Index = Record<string, Record<string, Record<string, string>>>;
function record(versions: Record<string, Record<string, string>>): CratesSparse {
  const reqs: CratesSparse["reqs"] = {};
  for (const [v, deps] of Object.entries(versions)) {
    reqs[v] = {};
    for (const [d, req] of Object.entries(deps)) (reqs[v][d] ??= []).push({ req: req.replace(/^\?/, ""), optional: req.startsWith("?") });
  }
  return { versions: Object.keys(versions), yanked: [], reqs, rustVersions: {}, links: {}, defaultDeps: {} };
}
const reader = (index: Index): CargoIndexReader => ({ cratesSparse: async (name: string) => (index[name] ? record(index[name]) : null) });
/** A verdict without what it models for run_order (moves, prereqTo; a1201 lane r3a), for the assertions written before them. */
const core = (v: CargoPreciseVerdict): CargoPreciseVerdict => {
  if (v.kind !== "ok") return v;
  const { moves: _m, prereqTo: _p, ...rest } = v;
  return { ...rest, precise: rest.precise.map(({ moves: _x, ...p }) => p) };
};

// ---------------------------------------------------------------------------
// starship v1.0.0: zbus 1.9.1 -> nix 0.17.0; bitflags 1.3.2 shared with starship's nix 0.23.0 and clap
// ---------------------------------------------------------------------------

const STARSHIP_LOCK = lockText([
  ["starship", "1.0.0", ["clap", "nix 0.23.0", "notify-rust"], true],
  ["notify-rust", "4.5.5", ["zbus"]],
  ["zbus", "1.9.1", ["nix 0.17.0"]],
  ["nix", "0.17.0", ["bitflags", "libc"]],
  ["nix", "0.23.0", ["bitflags", "libc"]],
  ["clap", "2.33.3", ["bitflags"]],
  ["bitflags", "1.3.2"],
  ["libc", "0.2.100"],
]);
const STARSHIP_INDEX: Index = {
  "notify-rust": { "4.5.5": { zbus: "^1" } },
  zbus: { "1.9.1": { nix: "^0.17" }, "1.9.2": { nix: "^0.20.2" }, "1.9.3": { nix: "^0.22.0" } },
  nix: {
    "0.17.0": { bitflags: "^1.1", libc: "^0.2.60" },
    "0.20.0": { bitflags: ">= 1.1.0, < 1.3.0", libc: "^0.2.82" },
    "0.20.2": { bitflags: ">= 1.1.0, < 1.3.0", libc: "^0.2.82" },
    "0.22.0": { bitflags: "^1.3.1", libc: "^0.2.99" },
    "0.22.3": { bitflags: "^1.3.1", libc: "^0.2.99", memoffset: "?^0.6.3" },
    "0.23.0": { bitflags: "^1.3.1", libc: "^0.2.99" },
  },
  clap: { "2.33.3": { bitflags: "^1.0.4" } },
  bitflags: { "1.1.0": {}, "1.2.0": {}, "1.2.1": {}, "1.3.1": {}, "1.3.2": {} },
  libc: { "0.2.100": {}, "0.2.101": {} },
  memoffset: { "0.6.5": {} },
};

describe("a1201 C1: the smallest release that resolves in this lock, not the smallest whose requirement admits the fix", () => {
  it("starship: zbus 1.9.2 cannot resolve (bitflags held at 1.3.2 by nix 0.23.0); zbus 1.9.3 can", async () => {
    const sources = reader(STARSHIP_INDEX);
    const at192 = await cargoPreciseCheck(sources, null, STARSHIP_LOCK, "zbus", "1.9.1", "1.9.2");
    expect(at192.kind).toBe("held");
    if (at192.kind !== "held") return;
    expect(at192.hold).toMatchObject({ crate: "bitflags", locked: "1.3.2", need: ">= 1.1.0, < 1.3.0", by: "nix", byVersion: "0.20.2", why: { kind: "holders", holders: [{ name: "nix", version: "0.23.0", req: "^1.3.1" }], more: 0 } });
    expect(cargoHoldText(at192.hold)).toBe(
      'nix 0.20.2 requires bitflags ">= 1.1.0, < 1.3.0", while the locked bitflags 1.3.2 is also required by crates outside what this update moves (nix 0.23.0 requires "^1.3.1"), and Cargo allows one bitflags 1.x in a build, so no bitflags release meets both',
    );
    expect(core(await cargoPreciseCheck(sources, null, STARSHIP_LOCK, "zbus", "1.9.1", "1.9.3"))).toEqual({ kind: "ok", prereqs: [], precise: [] });
    const smallest = await cargoSmallestResolving(sources, null, STARSHIP_LOCK, "zbus", "1.9.1", ["1.9.2", "1.9.3"]);
    expect(smallest).toMatchObject({ kind: "ok", version: "1.9.3", verdict: { prereqs: [], precise: [] }, passed: [{ version: "1.9.2" }] });
  });

  it("loqui-iced: nix 0.20.0 -> 0.20.2 cannot resolve either (the bitflags it shares stays at 1.3.2)", async () => {
    const lock = lockText([
      ["loqui", "0.1.0", ["notify", "x11rb"], true],
      ["x11rb", "0.8.1", ["nix 0.20.0"]],
      ["nix", "0.20.0", ["bitflags", "libc"]],
      ["notify", "5.0.0-pre.13", ["bitflags"]],
      ["bitflags", "1.3.2"],
      ["libc", "0.2.100"],
    ]);
    const index: Index = { ...STARSHIP_INDEX, notify: { "5.0.0-pre.13": { bitflags: "^1.3.2" } }, x11rb: { "0.8.1": { nix: "^0.20" } } };
    const v = await cargoPreciseCheck(reader(index), null, lock, "nix", "0.20.0", "0.20.2");
    expect(v).toMatchObject({ kind: "held", hold: { crate: "bitflags", locked: "1.3.2", why: { kind: "holders", holders: [{ name: "notify", version: "5.0.0-pre.13", req: "^1.3.2" }] } } });
  });

  it("loqui-iced: zbus 1.9.2 needs nix ^0.20.2 while x11rb keeps nix 0.20.0, and a pre-update of nix cannot reach 0.20.2", async () => {
    const lock = lockText([
      ["loqui", "0.1.0", ["notify", "x11rb", "notify-rust"], true],
      ["notify-rust", "4.5.5", ["zbus"]],
      ["zbus", "1.9.1", ["nix 0.17.0"]],
      ["nix", "0.17.0", ["bitflags", "libc"]],
      ["x11rb", "0.8.1", ["nix 0.20.0"]],
      ["nix", "0.20.0", ["bitflags", "libc"]],
      ["notify", "5.0.0-pre.13", ["bitflags"]],
      ["bitflags", "1.3.2"],
      ["libc", "0.2.100"],
    ]);
    const index: Index = { ...STARSHIP_INDEX, notify: { "5.0.0-pre.13": { bitflags: "^1.3.2" } }, x11rb: { "0.8.1": { nix: "^0.20" } } };
    const v = await cargoPreciseCheck(reader(index), null, lock, "zbus", "1.9.1", "1.9.2");
    // The pre-update nix 0.20.0 -> 0.20.2 is itself held by bitflags (the class of the step above).
    expect(v).toMatchObject({ kind: "held", hold: { crate: "bitflags", locked: "1.3.2", via: { crate: "nix", locked: "0.20.0", need: "^0.20.2", by: "zbus", byVersion: "1.9.2" } } });
    if (v.kind === "held") expect(cargoHoldWords(v.hold)).toMatch(/^zbus 1\.9\.2 requires nix "\^0\.20\.2", so nix 0\.20\.0 has to move first, and that move cannot resolve here: nix 0\.20\.2 requires bitflags/);
    expect((await cargoSmallestResolving(reader(index), null, lock, "zbus", "1.9.1", ["1.9.2", "1.9.3"])).kind).toBe("ok");
  });

  it("gitui: cxx 1.0.195 requires cxx-build =1.0.195, which a plain pre-update does not reach (cargo took it to 1.0.92): cxx-build moves by its own --precise first", async () => {
    // cxx-build 1.0.93 needs syn ^2.0.0; syn 2 needs proc-macro2 >= 1.0.52, quote >= 1.0.25. The locked
    // proc-macro2 1.0.51 and quote 1.0.23 are shared with serde_derive, outside cxx-build's tree.
    const lock = lockText([
      ["gitui", "0.23.0", ["chrono", "serde_derive"], true],
      ["chrono", "0.4.26", ["iana-time-zone"]],
      ["iana-time-zone", "0.1.53", ["iana-time-zone-haiku"]],
      ["iana-time-zone-haiku", "0.1.1", ["cxx", "cxx-build"]],
      ["cxx", "1.0.90", ["cxxbridge-flags"]],
      ["cxxbridge-flags", "1.0.90"],
      ["cxx-build", "1.0.90", ["proc-macro2", "quote", "syn"]],
      ["serde_derive", "1.0.156", ["proc-macro2", "quote", "syn"]],
      ["proc-macro2", "1.0.51", ["unicode-ident"]],
      ["quote", "1.0.23", ["proc-macro2"]],
      ["syn", "1.0.107", ["proc-macro2", "quote", "unicode-ident"]],
      ["unicode-ident", "1.0.6"],
    ]);
    const cxxBuild = (syn: string) => ({ "proc-macro2": "^1.0.39", quote: "^1.0", syn });
    const index: Index = {
      cxx: { "1.0.90": { "cxxbridge-flags": "=1.0.90" }, "1.0.195": { "cxx-build": "=1.0.195", "cxxbridge-flags": "=1.0.195" } },
      "cxxbridge-flags": { "1.0.90": {}, "1.0.195": {} },
      "cxx-build": { "1.0.90": cxxBuild("^1.0.95"), "1.0.91": cxxBuild("^1.0.95"), "1.0.92": cxxBuild("^1.0.95"), "1.0.93": cxxBuild("^2.0.0"), "1.0.195": cxxBuild("^2.0.0") },
      syn: { "1.0.107": { "proc-macro2": "^1.0.46", quote: "^1.0", "unicode-ident": "^1.0" }, "2.0.0": { "proc-macro2": "^1.0.52", quote: "^1.0.25", "unicode-ident": "^1" }, "2.0.119": { "proc-macro2": "^1.0.91", quote: "^1.0.35", "unicode-ident": "^1" } },
      "proc-macro2": { "1.0.51": { "unicode-ident": "^1.0" }, "1.0.107": { "unicode-ident": "^1.0" } },
      quote: { "1.0.23": { "proc-macro2": "^1.0.40" }, "1.0.47": { "proc-macro2": "^1.0.80" } },
      "unicode-ident": { "1.0.6": {}, "1.0.24": {} },
      "iana-time-zone-haiku": { "0.1.1": { cxx: "^1.0.34", "cxx-build": "^1.0.34" } },
      "serde_derive": { "1.0.156": { "proc-macro2": "^1.0", quote: "^1.0", syn: "^1.0.107" } },
    };
    const v = await cargoPreciseCheck(reader(index), null, lock, "cxx", "1.0.90", "1.0.195");
    // The exact pin is met by a --precise pre-update, which moves the proc-macro2 and quote cxx-build shares
    // (within what serde_derive admits), as `cargo update -p cxx-build@1.0.90 --precise 1.0.93` did on gitui.
    expect(core(v)).toEqual({ kind: "ok", prereqs: [], precise: [{ crate: "cxx-build", from: "1.0.90", to: "1.0.195" }] });
    if (v.kind === "ok") expect(cargoStepCommand(v, "cargo update -p cxx@1.0.90 --precise 1.0.195")).toBe("cargo update -p cxx-build@1.0.90 --precise 1.0.195 && cargo update -p cxx@1.0.90 --precise 1.0.195");
    // A holder that pins cxx-build where it is: no release meets both, and the words say which crate keeps it.
    const pinned: Index = { ...index, "iana-time-zone-haiku": { "0.1.1": { cxx: "^1.0.34", "cxx-build": "=1.0.90" } } };
    const held = await cargoPreciseCheck(reader(pinned), null, lock, "cxx", "1.0.90", "1.0.195");
    expect(held).toMatchObject({ kind: "held", hold: { crate: "cxx-build", locked: "1.0.90", need: "=1.0.195", why: { kind: "kept", holders: [{ name: "iana-time-zone-haiku", version: "0.1.1", req: "=1.0.90" }] } } });
    if (held.kind === "held") expect(cargoHoldText(held.hold)).toBe('cxx 1.0.195 requires cxx-build "=1.0.195"; the locked cxx-build 1.0.90 is kept by crates outside what this update moves (iana-time-zone-haiku 0.1.1 requires "=1.0.90"), and no cxx-build release they admit meets that requirement');
  });

  it("a pre-update that does reach is named, as before (tempfile 3.4.0 needs fastrand ^1.6.0, 1.5.0 locked by another crate)", async () => {
    const lock = lockText([
      ["app", "0.1.0", ["tempfile", "other"], true],
      ["tempfile", "3.2.0", ["remove_dir_all"]],
      ["remove_dir_all", "0.5.3"],
      ["other", "1.0.0", ["fastrand"]],
      ["fastrand", "1.5.0"],
    ]);
    const index: Index = {
      tempfile: { "3.2.0": { remove_dir_all: "^0.5" }, "3.4.0": { fastrand: "^1.6.0" } },
      fastrand: { "1.5.0": {}, "1.6.0": {}, "1.9.0": { instant: "?^0.1" } },
      other: { "1.0.0": { fastrand: "^1.4" } },
    };
    expect(core(await cargoPreciseCheck(reader(index), null, lock, "tempfile", "3.2.0", "3.4.0"))).toEqual({ kind: "ok", prereqs: ["fastrand@1.5.0"], precise: [], assumed: ["app"] });
  });

  it("a move that only a lower version of a locked crate would satisfy is held: the plan never lowers a version", async () => {
    const lock = lockText([["app", "0.1.0", ["a"], true], ["a", "1.0.0", ["b"]], ["b", "1.5.0"]]);
    const index: Index = { a: { "1.0.0": { b: "^1" }, "1.0.1": { b: "~1.4" } }, b: { "1.4.0": {}, "1.4.9": {}, "1.5.0": {} } };
    const v = await cargoPreciseCheck(reader(index), null, lock, "a", "1.0.0", "1.0.1");
    expect(v).toMatchObject({ kind: "held", hold: { crate: "b", locked: "1.5.0", why: { kind: "lowers", to: "1.4.9" } } });
  });

  it("is unknown, never a pass, when a holder's requirement cannot be read", async () => {
    const index: Index = { ...STARSHIP_INDEX };
    delete index.clap;
    const v = await cargoPreciseCheck(reader(index), null, STARSHIP_LOCK, "zbus", "1.9.1", "1.9.3");
    // 1.9.3 keeps bitflags where it is, so clap's requirement is not needed.
    expect(core(v)).toEqual({ kind: "ok", prereqs: [], precise: [] });
    const at192 = await cargoPreciseCheck(reader(index), null, STARSHIP_LOCK, "zbus", "1.9.1", "1.9.2");
    expect(at192).toEqual({ kind: "unknown", why: "what clap 2.33.3 requires of bitflags could not be read" });
  });

  it("a workspace member's own requirement is read from its Cargo.toml", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-ws-")));
    try {
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[workspace]\nmembers = ["crates/*"]\n\n[workspace.dependencies]\nbitflags = "1.3"\n');
      fs.mkdirSync(path.join(dir, "crates", "app"), { recursive: true });
      fs.writeFileSync(path.join(dir, "crates", "app", "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nbitflags = { workspace = true }\nnotify-rust = "4"\n');
      const lock = lockText([["app", "0.1.0", ["bitflags", "notify-rust"], true], ["notify-rust", "4.5.5", ["zbus"]], ["zbus", "1.9.1", ["nix 0.17.0"]], ["nix", "0.17.0", ["bitflags", "libc"]], ["bitflags", "1.3.2"], ["libc", "0.2.100"]]);
      const file = path.join(dir, "Cargo.lock");
      fs.writeFileSync(file, lock);
      const v = await cargoPreciseCheck(reader(STARSHIP_INDEX), file, lock, "zbus", "1.9.1", "1.9.2");
      expect(v).toMatchObject({ kind: "held", hold: { crate: "bitflags", why: { kind: "holders", holders: [{ name: "app", version: null, req: "1.3" }] } } });
      if (v.kind === "held") expect(cargoHoldText(v.hold)).toContain(`this project's app requires "1.3"`);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a1201 C1: a --precise step that cannot resolve is not offered as a command", () => {
  it("the safety net turns it into words that say what holds the crate", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-net-")));
    try {
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[package]\nname = "starship"\nversion = "1.0.0"\n');
      fs.writeFileSync(path.join(dir, "Cargo.lock"), STARSHIP_LOCK);
      const row: CargoStepRow = { package: "nix", ecosystem: "crates.io", currentVersion: "0.17.0", reasons: [], refreshCommands: [{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.2" }] };
      await withCargoStepPreconditions([row], dir, reader(STARSHIP_INDEX) as never, Date.now() + 10_000);
      expect(row.refreshCommands).toBeUndefined();
      expect(row.upgradeInstructions?.[0].instruction).toMatch(/^no command: `cargo update -p zbus@1\.9\.1 --precise 1\.9\.2`: it cannot resolve in this Cargo\.lock: nix 0\.20\.2 requires bitflags ">= 1\.1\.0, < 1\.3\.0", while the locked bitflags 1\.3\.2/);
      expect(hasCargoPrecondition(row)).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

// ---------------------------------------------------------------------------
// upgrade_planner end to end: the starship shape over a stubbed crates.io and OSV.dev
// ---------------------------------------------------------------------------

const NIX_ADVISORY: OsvVulnerability = {
  id: "RUSTSEC-2021-0119",
  affected: [{ package: { name: "nix", ecosystem: "crates.io" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0.16.0" }, { fixed: "0.20.2" }, { introduced: "0.21.0" }, { fixed: "0.21.2" }, { introduced: "0.22.0" }, { fixed: "0.22.2" }] }] }],
} as OsvVulnerability;

/** A crate's sparse-index file: every line carries the crate's own name (a line that names another crate is not read: live/document-name.ts). */
function sparseLines(crate: string, versions: Record<string, Record<string, string>>): string {
  return Object.entries(versions)
    .map(([vers, deps]) => JSON.stringify({ name: crate, vers, yanked: false, features: {}, deps: Object.entries(deps).map(([name, req]) => ({ name, req: req.replace(/^\?/, ""), kind: "normal", optional: req.startsWith("?") })) }))
    .join("\n");
}
const indexPath = (name: string) => (name.length <= 2 ? `${name.length}/${name}` : name.length === 3 ? `3/${name[0]}/${name}` : `${name.slice(0, 2)}/${name.slice(2, 4)}/${name}`);

let root: string;
let priorOffline: string | undefined;
beforeAll(() => {
  priorOffline = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-plan-")));
  fs.writeFileSync(path.join(root, "Cargo.toml"), '[package]\nname = "starship"\nversion = "1.0.0"\n\n[dependencies]\nclap = "2"\nnix = "0.23"\nnotify-rust = "4"\n');
  fs.writeFileSync(path.join(root, "Cargo.lock"), STARSHIP_LOCK);
});
afterEach(() => vi.unstubAllGlobals());
afterAll(() => {
  if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
  else process.env.FOURDA_OFFLINE = priorOffline;
  fs.rmSync(root, { recursive: true, force: true });
});

function stubNetwork(): void {
  const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200, headers: { "content-type": "application/json" } });
  const affects = (version: string) => {
    const [, minor, patch] = version.split(".").map(Number);
    return (minor >= 16 && minor < 20) || (minor === 20 && patch < 2) || (minor === 21 && patch < 2) || (minor === 22 && patch < 2);
  };
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    if (url === "https://api.osv.dev/v1/query") {
      const q = JSON.parse(String(init?.body)) as { package: { name: string } };
      return json({ vulns: q.package.name === "nix" ? [NIX_ADVISORY] : [] });
    }
    if (url === "https://api.osv.dev/v1/querybatch") {
      const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string }; version: string }> };
      return json({ results: queries.map((q) => ({ vulns: q.package.name === "nix" && affects(q.version) ? [{ id: NIX_ADVISORY.id, modified: "2026-01-01T00:00:00Z" }] : [] })) });
    }
    if (url.startsWith("https://api.osv.dev/v1/vulns/")) return url.endsWith(NIX_ADVISORY.id) ? json(NIX_ADVISORY) : new Response("", { status: 404 });
    for (const name of Object.keys(STARSHIP_INDEX)) if (url === `https://index.crates.io/${indexPath(name)}`) return new Response(sparseLines(name, STARSHIP_INDEX[name]), { status: 200 });
    return new Response("", { status: 404 });
  });
}

function intel(): LiveIntelligence {
  const li = new LiveIntelligence(new Database(":memory:"));
  li.initFromDependencyGroups([{ dir: root, language: "rust", deps: ["clap", "nix", "notify-rust"], devDeps: [] }]);
  const entry: VulnerabilityEntry = {
    package: "nix", currentVersion: "0.17.0", ecosystem: "crates.io", isDev: false, isDirect: false, devScopeKnown: true, vulnId: NIX_ADVISORY.id,
    aliases: [], severity: "high", cvssScore: 7.5, summary: "advisory", fixedVersion: "0.20.2", published: "2026-01-01T00:00:00Z",
    references: [], target: null, platformActive: true, sourceDirs: [root],
  };
  const scan: VulnerabilityScanResult = {
    scannedAt: new Date().toISOString(), projectPath: root, ecosystemsScanned: [], totalScanned: 8, totalVulnerable: 1, platformInactiveVulnerable: 0,
    bySeverity: { critical: 0, high: 1, medium: 0, low: 0, unknown: 0 }, vulnerabilities: [entry], cleanCount: 7, scanDurationMs: 1, cached: false, offline: false,
  };
  (li as unknown as { lastVulnScan: VulnerabilityScanResult }).lastVulnScan = scan;
  (li as unknown as { lastVulnScanIncludesDev: boolean }).lastVulnScanIncludesDev = true;
  return li;
}

describe("a1201 C1: upgrade_planner moves zbus to the smallest release that resolves", () => {
  it("starship shape: nix 0.17.0 is fixed by `cargo update -p zbus@1.9.1 --precise 1.9.3`, and the row says why not 1.9.2", async () => {
    stubNetwork();
    const plan = (await executeUpgradePlanner(null as unknown as FourDADatabase, { include_dev: true }, intel())) as Record<string, any>;
    const step = plan.recommendations.find((s: { package: string }) => s.package === "nix");
    expect(step.action).toBe("lockfile_refresh");
    expect(step.refreshCommands).toEqual([{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.3" }]);
    const why = step.reasons.join(" ");
    expect(why).toMatch(/zbus 1\.9\.2 cannot resolve in this Cargo\.lock: nix 0\.20\.2 requires bitflags ">= 1\.1\.0, < 1\.3\.0"/);
    expect(why).toMatch(/a refresh resolves zbus to 1\.9\.3/);
    for (const s of plan.run_order ?? []) expect(s.run).not.toMatch(/--precise 1\.9\.2/);
  });
});

describe("a1201 C9: a Cargo.lock cargo does not use gets no command", () => {
  it("rust-u2f: linux/Cargo.lock has no manifest; u2f-core/Cargo.lock belongs to a workspace member; the root's is used", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-c9-")));
    try {
      const w = (rel: string, text: string) => {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), text);
      };
      w("Cargo.toml", '[workspace]\nmembers = [\n    "linux/uhid-sys",\n    "u2f-core",\n    "u2fhid-protocol",\n]\nresolver = \'2\'\n');
      w("u2fhid-protocol/Cargo.toml", '[package]\nname = "u2fhid-protocol"\nversion = "0.1.0"\n');
      w("Cargo.lock", lockText([["u2f-core", "0.1.0", ["chrono"], true], ["chrono", "0.4.30"]]));
      w("linux/Cargo.lock", lockText([["user-daemon", "0.1.0", ["chrono"], true], ["chrono", "0.4.10"]]));
      w("linux/uhid-sys/Cargo.toml", '[package]\nname = "uhid-sys"\nversion = "0.1.0"\n');
      w("u2f-core/Cargo.toml", '[package]\nname = "u2f-core"\nversion = "0.1.0"\n\n[dependencies]\nchrono = "0.4"\n');
      w("u2f-core/Cargo.lock", lockText([["u2f-core", "0.1.0", ["chrono"], true], ["chrono", "0.4.10"]]));
      w("tools/fuzz/Cargo.toml", '[package]\nname = "fuzz"\nversion = "0.1.0"\n');
      w("tools/fuzz/Cargo.lock", lockText([["fuzz", "0.1.0"]]));
      const { unusedLockWords } = await import("../tools/upgrade-planner-cargo-steps.js");
      expect(unusedLockWords(dir, ".")).toBeNull();
      expect(unusedLockWords(dir, "u2fhid-protocol")).toBeNull(); // a member without a lockfile of its own: the root's
      // A member below the stray linux/Cargo.lock: the nearest lockfile is the stray one, which cargo does not read.
      expect(unusedLockWords(dir, "linux/uhid-sys")).toMatch(/^linux\/Cargo\.lock has no Cargo\.toml beside it: cargo run in linux\/uhid-sys works on linux\/uhid-sys\/Cargo\.toml and its workspace's Cargo\.lock/);
      expect(unusedLockWords(dir, "tools/fuzz")).toBeNull(); // its own project, not a member: its own lockfile
      expect(unusedLockWords(dir, "linux")).toBe("linux/Cargo.lock has no Cargo.toml beside it: cargo run in linux works on Cargo.toml and its workspace's Cargo.lock, so linux/Cargo.lock is not what a build installs and no command is named for it (remove it if it is left over)");
      expect(unusedLockWords(dir, "u2f-core")).toBe("u2f-core is a member of the workspace at ., which locks it in Cargo.lock: cargo does not read u2f-core/Cargo.lock, so it is not what a build installs and no command is named for it (the workspace's own rows cover what is installed)");
      const rows: CargoStepRow[] = [
        { package: "chrono", ecosystem: "crates.io", currentVersion: "0.4.10", reasons: [], upgradeCommands: [{ dir: "linux", command: "cargo update -p chrono@0.4.10 --precise 0.4.30" }] },
        { package: "chrono", ecosystem: "crates.io", currentVersion: "0.4.10", reasons: [], upgradeCommands: [{ dir: "u2f-core", command: 'cargo add "chrono@^0.4.30"' }] },
      ];
      await withCargoStepPreconditions(rows, dir, reader({}) as never, Date.now() + 5_000);
      for (const r of rows) {
        expect(r.upgradeCommands).toBeUndefined();
        expect(hasCargoPrecondition(r)).toBe(true);
      }
      expect(rows[0].upgradeInstructions?.[0].instruction).toMatch(/^no command: `cargo update -p chrono@0\.4\.10 --precise 0\.4\.30`: linux\/Cargo\.lock has no Cargo\.toml beside it/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a1201: a Cargo row the Cargo pass took off is not said to start with a hand edit", () => {
  it("keeps the Cargo reason as the row's only word on why no command is named", async () => {
    const { explainCommandlessRows } = await import("../tools/upgrade-planner-commandless.js");
    const row = {
      package: "cxx", ecosystem: "crates.io", currentVersion: "1.0.90", targetVersion: "1.0.195", action: "lockfile_refresh", commands: [] as unknown[],
      reasons: ["Cargo: no command is named for `cargo update -p cxx@1.0.90 --precise 1.0.195`: it cannot resolve in this Cargo.lock: ..."],
    };
    explainCommandlessRows([row], () => true);
    expect(row.reasons).toHaveLength(1);
  });
});

describe("a1201: past its deadline the Cargo pass uses a check already made, and starts none", () => {
  it("a held step stays held (not 'could not be compared') when the refresh had already checked it", async () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-late-")));
    try {
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[package]\nname = "starship"\nversion = "1.0.0"\n');
      fs.writeFileSync(path.join(dir, "Cargo.lock"), STARSHIP_LOCK);
      const sources = reader(STARSHIP_INDEX);
      await cargoPreciseCheck(sources, path.join(dir, "Cargo.lock"), STARSHIP_LOCK, "zbus", "1.9.1", "1.9.2");
      const row: CargoStepRow = { package: "nix", ecosystem: "crates.io", currentVersion: "0.17.0", reasons: [], refreshCommands: [{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.2" }] };
      await withCargoStepPreconditions([row], dir, sources as never, Date.now() - 1);
      expect(row.upgradeInstructions?.[0].instruction).toMatch(/it cannot resolve in this Cargo\.lock/);
      // Not checked before: past the deadline nothing is started, and the step is words that say so.
      const other: CargoStepRow = { package: "nix", ecosystem: "crates.io", currentVersion: "0.17.0", reasons: [], refreshCommands: [{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.3" }] };
      await withCargoStepPreconditions([other], dir, sources as never, Date.now() - 1);
      expect(other.upgradeInstructions?.[0].instruction).toMatch(/could not be compared with the locked versions in this call/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a1201: pre-updates run dependency first", () => {
  it("starship's chrono: quote is moved before futures-util, whose --precise would carry it away", async () => {
    // futures-util 0.3.34 pins its macro crate, whose release needs a newer quote; quote is in
    // futures-util's tree and shared with `user`. Run the other way round, cargo said
    // "package ID specification `quote@1.0.9` did not match any packages" (measured on starship).
    // quote's own newest release needs a newer proc-macro2, a copy `user` shares: quote moves by --precise too.
    const lock = lockText([
      ["app", "0.1.0", ["x", "user"], true],
      ["x", "1.0.0"],
      ["user", "1.0.0", ["futures-util", "quote", "proc-macro2"]],
      ["futures-util", "0.3.17", ["futures-macro"]],
      ["futures-macro", "0.3.17", ["quote"]],
      ["quote", "1.0.9", ["proc-macro2"]],
      ["proc-macro2", "1.0.29"],
    ]);
    const index: Index = {
      x: { "1.0.0": {}, "1.1.0": { "futures-util": "^0.3.34", quote: "^1.0.47" } },
      user: { "1.0.0": { "futures-util": "^0.3", quote: "^1.0", "proc-macro2": "^1.0" } },
      "futures-util": { "0.3.17": { "futures-macro": "=0.3.17" }, "0.3.34": { "futures-macro": "=0.3.34" } },
      "futures-macro": { "0.3.17": { quote: "^1.0" }, "0.3.34": { quote: "^1.0.40" } },
      quote: { "1.0.9": { "proc-macro2": "^1.0" }, "1.0.47": { "proc-macro2": "^1.0.80" } },
      "proc-macro2": { "1.0.29": {}, "1.0.107": {} },
    };
    const v = await cargoPreciseCheck(reader(index), null, lock, "x", "1.0.0", "1.1.0");
    expect(core(v)).toEqual({
      kind: "ok",
      prereqs: [],
      precise: [
        { crate: "quote", from: "1.0.9", to: "1.0.47" },
        { crate: "futures-util", from: "0.3.17", to: "0.3.34" },
      ],
      // The project itself holds x; with no manifest beside this lock its requirement is taken as given (a1201 lane r3a).
      assumed: ["app"],
    });
  });
});

describe("a1201: a crate from git is a holder whose requirement the index does not hold", () => {
  const gitSource = 'source = "git+https://github.com/example-org/example-repo?rev=abc#abc"';
  const withGit = (lock: string, crate: string, version: string) =>
    lock.replace(`name = "${crate}"\nversion = "${version}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"`, `name = "${crate}"\nversion = "${version}"\n${gitSource}`);

  it("a hold that would rest on its unread requirement is unknown, never held", async () => {
    const lock = withGit(STARSHIP_LOCK, "nix", "0.23.0");
    expect(lock).toContain(gitSource);
    const index: Index = { ...STARSHIP_INDEX };
    const v = await cargoPreciseCheck(reader(index), null, lock, "zbus", "1.9.1", "1.9.2");
    expect(v).toEqual({ kind: "unknown", why: "whether nix 0.23.0 admits the bitflags release this step needs could not be read: it comes from git or a path, whose requirements the crates.io index does not hold" });
  });

  it("a step it does not block is a command, and says what it took as given", async () => {
    const lock = withGit(
      lockText([
        ["app", "0.1.0", ["tempfile", "other"], true],
        ["tempfile", "3.2.0", ["remove_dir_all"]],
        ["remove_dir_all", "0.5.3"],
        ["other", "1.0.0", ["fastrand"]],
        ["fastrand", "1.5.0"],
      ]),
      "other",
      "1.0.0",
    );
    const index: Index = { tempfile: { "3.2.0": { remove_dir_all: "^0.5" }, "3.4.0": { fastrand: "^1.6.0" } }, fastrand: { "1.5.0": {}, "1.6.0": {}, "1.9.0": {} } };
    const v = await cargoPreciseCheck(reader(index), null, lock, "tempfile", "3.2.0", "3.4.0");
    expect(core(v)).toEqual({ kind: "ok", prereqs: ["fastrand@1.5.0"], precise: [], assumed: ["app", "other 1.0.0"] });
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-git-")));
    try {
      // The project declares what it depends on: its own requirement of tempfile is read (a1201 lane r3a).
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\ntempfile = "3.2"\n');
      fs.writeFileSync(path.join(dir, "Cargo.lock"), lock);
      const row: CargoStepRow = { package: "remove_dir_all", ecosystem: "crates.io", currentVersion: "0.5.3", reasons: [], refreshCommands: [{ dir: ".", command: "cargo update -p tempfile@3.2.0 --precise 3.4.0" }] };
      await withCargoStepPreconditions([row], dir, reader(index) as never, Date.now() + 10_000);
      expect(row.refreshCommands).toEqual([{ dir: ".", command: "cargo update -p fastrand@1.5.0 && cargo update -p tempfile@3.2.0 --precise 3.4.0" }]);
      expect(hasCargoPrecondition(row)).toBe(false);
      expect(row.reasons).toEqual([
        'Cargo: the check of `cargo update -p fastrand@1.5.0 && cargo update -p tempfile@3.2.0 --precise 3.4.0` took other 1.0.0 to accept any release compatible with the copy each has locked: it comes from git or a path, and the crates.io index does not hold its requirements. If cargo stops with "failed to select a version", one of them pins that crate: cargo writes nothing then, and this row stays listed',
      ]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a1201: a renamed optional dependency, and a copy its holder pins (loqui-iced's time 0.3.47)", () => {
  // time 0.3.47 renames its optional `serde` dependency to the serde_core package; serde_core pins
  // serde_derive exactly, and the locked serde_derive 1.0.136 is pinned by serde 1.0.136. Run on
  // loqui-iced, `cargo update -p time@0.3.7 --precise 0.3.47` failed on serde_derive (a1201 gate).
  const lock = lockText([
    ["app", "0.1.0", ["time", "serde"], true],
    ["time", "0.3.7", ["serde"]],
    ["serde", "1.0.136", ["serde_derive"]],
    ["serde_derive", "1.0.136"],
  ]);
  const index: Index = {
    time: { "0.3.7": { serde: "?^1.0.126" }, "0.3.47": { serde_core: "?^1.0.220" } },
    serde: { "1.0.136": { serde_derive: "?=1.0.136" }, "1.0.220": { serde_core: "=1.0.220", serde_derive: "?=1.0.220" } },
    serde_core: { "1.0.220": { serde_derive: "=1.0.220" } },
    serde_derive: { "1.0.136": {}, "1.0.220": {} },
  };
  const renamed = (i: Index): CargoIndexReader => ({
    cratesSparse: async (name: string) => {
      const r = i[name] ? record(i[name]) : null;
      if (r && name === "time") r.renames = { "0.3.47": { serde_core: "serde" } };
      else if (r) r.renames = {};
      return r;
    },
  });

  it("moves serde (and the serde_derive it pins) first, by its own --precise", async () => {
    const v = await cargoPreciseCheck(renamed(index), null, lock, "time", "0.3.7", "0.3.47");
    expect(v).toMatchObject({ kind: "ok", precise: [{ crate: "serde", from: "1.0.136", to: "1.0.220" }] });
    if (v.kind === "ok") expect(cargoStepCommand(v, "cargo update -p time@0.3.7 --precise 0.3.47")).toBe("cargo update -p serde@1.0.136 --precise 1.0.220 && cargo update -p time@0.3.7 --precise 0.3.47");
  });

  it("without the rename read, the optional dependency was taken as off and the step passed: the defect", async () => {
    const v = await cargoPreciseCheck(reader(index), null, lock, "time", "0.3.7", "0.3.47");
    expect(v).toMatchObject({ kind: "ok", precise: [] });
  });

  it("as on loqui-iced: time 0.3.7 used no serde, and 0.3.47's default features name serde_core weakly (`serde_core?/alloc`)", async () => {
    // Cargo's lockfile resolution brings in an optional dependency a default feature names weakly; a
    // build does not. Measured: the step resolved serde_core and failed on serde_derive.
    const plainLock = lockText([
      ["app", "0.1.0", ["time", "serde"], true],
      ["time", "0.3.7", ["itoa"]],
      ["itoa", "1.0.1"],
      ["serde", "1.0.136", ["serde_derive"]],
      ["serde_derive", "1.0.136"],
    ]);
    const weakIndex: Index = { ...index, time: { "0.3.7": { itoa: "?^1.0.1" }, "0.3.47": { serde_core: "?^1.0.220" } }, itoa: { "1.0.1": {} } };
    const weak = (withWeak: boolean): CargoIndexReader => ({
      cratesSparse: async (name: string) => {
        const r = weakIndex[name] ? record(weakIndex[name]) : null;
        if (r) {
          r.renames = {};
          r.weakDeps = withWeak && name === "time" ? { "0.3.47": ["serde_core"] } : {};
        }
        return r;
      },
    });
    expect(await cargoPreciseCheck(weak(true), null, plainLock, "time", "0.3.7", "0.3.47")).toMatchObject({ kind: "ok", precise: [{ crate: "serde", from: "1.0.136", to: "1.0.220" }] });
    expect(await cargoPreciseCheck(weak(false), null, plainLock, "time", "0.3.7", "0.3.47")).toMatchObject({ kind: "ok", precise: [] });
  });

  it("reads the weak names from an index line's features", async () => {
    const { weakDefaultDependencies } = await import("../live/cargo-precise.js");
    const line = { features: {}, features2: { alloc: ["serde_core?/alloc"], default: ["std"], std: ["alloc"], serde: ["dep:serde_core", "time-macros?/serde"], formatting: ["dep:itoa", "std"] } };
    expect([...weakDefaultDependencies(line)]).toEqual(["serde_core"]);
  });
});

describe("a1201: a yanked crate's --precise goes through the same check", () => {
  it("one that cannot resolve is no command, and its note says why", async () => {
    const { withYankedCargoChecks } = await import("../tools/upgrade-planner-cargo-steps.js");
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-yank-")));
    try {
      fs.writeFileSync(path.join(dir, "Cargo.toml"), '[package]\nname = "starship"\nversion = "1.0.0"\n');
      fs.writeFileSync(path.join(dir, "Cargo.lock"), STARSHIP_LOCK);
      const block = { packages: [
        { ecosystem: "crates.io", package: "zbus", current_version: "1.9.1", move_to_note: "1.9.2 is the smallest release above 1.9.1.", commands: [{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.2" }] },
        { ecosystem: "crates.io", package: "zbus", current_version: "1.9.1", move_to_note: "x.", commands: [{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.3" }] },
      ] };
      await withYankedCargoChecks(block, dir, reader(STARSHIP_INDEX) as never, Date.now() + 10_000);
      expect(block.packages[0].commands).toBeUndefined();
      expect(block.packages[0].move_to_note).toMatch(/Cargo: no command is named for `cargo update -p zbus@1\.9\.1 --precise 1\.9\.2`: it cannot resolve in this Cargo\.lock: nix 0\.20\.2 requires bitflags/);
      expect(block.packages[1].commands).toEqual([{ dir: ".", command: "cargo update -p zbus@1.9.1 --precise 1.9.3" }]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
