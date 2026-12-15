// SPDX-License-Identifier: Apache-2.0
/**
 * `cargo add crate@target` across a compatibility line changes the project's own requirement and
 * nothing else. vaultwarden 1.25.0 (audit 2026-12-11, Track C finding 5): the plan's
 * `cargo add diesel@2.3.10` exited 0 and Cargo.lock then held diesel 2.x for the project AND diesel
 * 1.4.8 for migrations_internals 1.4.1, with all 7 advisories still on it; cookie, idna and ring the
 * same. Each row was `in_run_order: true` and counted as "upgradable directly".
 *
 * The lockfile's own edges say which other crates use the copy. With one, the row is not counted as
 * fixed, names the crates, keeps its command out of run_order and gives the hand step; a parent
 * upgrade whose `cargo add` leaves the old parent copy locked leaves the row's copy under it too.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
});
afterEach(() => h.dispose());

const REG = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
const pkg = (name: string, version: string, deps: string[] = [], local = false) =>
  `[[package]]\nname = "${name}"\nversion = "${version}"\n${local ? "" : REG}${deps.length > 0 ? `dependencies = [\n${deps.map((d) => ` "${d}",\n`).join("")}]\n` : ""}`;
const reasonsOf = (row: Record<string, any>) => (row.reasons as string[]).join(" | ");
const runs = (result: Record<string, any>) => (result.run_order as Array<{ run: string }>).map((s) => s.run);

/** vaultwarden's shape: the project and migrations_internals both use diesel 1.4.8. */
function dieselProject(withHolder: boolean): void {
  h.ADVISORIES = { diesel: [adv("RUSTSEC-2024-0365", "diesel", fixedIn("2.2.3"), "crates.io")] };
  h.CRATES = {
    diesel: [{ vers: "1.4.8" }, { vers: "2.2.3" }],
    migrations_internals: [{ vers: "1.4.1", deps: [{ name: "diesel", req: "^1.4.0" }] }],
  };
  h.write("Cargo.toml", `[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ndiesel = "1.4.8"\n${withHolder ? 'migrations_internals = "1.4.1"\n' : ""}`);
  h.write(
    "Cargo.lock",
    `version = 3\n\n${[pkg("app", "0.1.0", withHolder ? ["diesel", "migrations_internals"] : ["diesel"], true), pkg("diesel", "1.4.8"), ...(withHolder ? [pkg("migrations_internals", "1.4.1", ["diesel"])] : [])].join("\n")}`,
  );
}

describe("a direct Cargo upgrade across a line while another locked crate keeps the old copy", () => {
  it("is not counted as fixed, names the crate that keeps the copy, and its command is not in run_order", async () => {
    dieselProject(true);
    const { result, step } = await h.plan();
    const row = step("diesel");
    expect(row).toMatchObject({ action: "upgrade_direct", currentVersion: "1.4.8", targetVersion: "2.2.3" });
    expect(row.in_run_order).toBe(false);
    expect(runs(result).filter((r) => r.includes("diesel"))).toEqual([]);
    expect(reasonsOf(row)).toContain("Other packages that use this copy of diesel keep one on its old line after this upgrade: migrations_internals 1.4.1 requires diesel 1.4.8 in Cargo.lock");
    expect(reasonsOf(row)).toContain("diesel 1.4.8 stays in Cargo.lock until that crate moves to a release that requires diesel 2 (or no diesel)");
    expect(reasonsOf(row)).toContain("not counted as fixed");
    // The command is still on the row for whoever takes it by hand, with the step that finishes it.
    expect(row.commands).toEqual([{ dir: ".", run: "cargo add diesel@2.2.3" }]);
    expect(row.upgradeInstructions).toEqual([
      { dir: ".", instruction: "after upgrading diesel, diesel 1.4.8 remains in Cargo.lock for migrations_internals 1.4.1: upgrade that crate to a release that requires diesel 2 (or remove it), then run vulnerability_scan" },
    ]);
    expect(result.summary).toMatch(/1 direct upgrade that moves only this project's own copy/);
    expect(result.summary).not.toMatch(/1 upgradable directly/);
  });

  it("control: with no other crate on the copy, the row is counted and its step runs", async () => {
    dieselProject(false);
    const { result, step } = await h.plan();
    const row = step("diesel");
    expect(row.in_run_order).toBe(true);
    expect(runs(result)).toContain("cargo add diesel@2.2.3");
    expect(reasonsOf(row)).not.toMatch(/keep one on its old line/);
    expect(row.upgradeInstructions).toBeUndefined();
    expect(result.summary).toMatch(/1 upgradable directly/);
  });

  it("control: an upgrade inside the line (`--precise`) moves the one copy every crate shares", async () => {
    h.ADVISORIES = { diesel: [adv("RUSTSEC-2024-0365", "diesel", fixedIn("1.4.9"), "crates.io")] };
    h.CRATES = {
      diesel: [{ vers: "1.4.8" }, { vers: "1.4.9" }],
      migrations_internals: [{ vers: "1.4.1", deps: [{ name: "diesel", req: "^1.4.0" }] }],
    };
    h.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ndiesel = "1.4.8"\nmigrations_internals = "1.4.1"\n');
    h.write("Cargo.lock", `version = 3\n\n${[pkg("app", "0.1.0", ["diesel", "migrations_internals"], true), pkg("diesel", "1.4.8"), pkg("migrations_internals", "1.4.1", ["diesel"])].join("\n")}`);
    const { result, step } = await h.plan();
    expect(step("diesel").in_run_order).toBe(true);
    expect(runs(result)).toEqual(["cargo update -p diesel@1.4.8 --precise 1.4.9"]);
    expect(reasonsOf(step("diesel"))).not.toMatch(/keep one on its old line/);
  });

  it("control: a `cargo add` that stays on the line (an exact pin moved) leaves one copy, which every crate shares", async () => {
    h.ADVISORIES = { diesel: [adv("RUSTSEC-2024-0365", "diesel", fixedIn("1.4.9"), "crates.io")] };
    h.CRATES = {
      diesel: [{ vers: "1.4.8" }, { vers: "1.4.9" }],
      migrations_internals: [{ vers: "1.4.1", deps: [{ name: "diesel", req: "^1.4.0" }] }],
    };
    h.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ndiesel = "=1.4.8"\nmigrations_internals = "1.4.1"\n');
    h.write("Cargo.lock", `version = 3\n\n${[pkg("app", "0.1.0", ["diesel", "migrations_internals"], true), pkg("diesel", "1.4.8"), pkg("migrations_internals", "1.4.1", ["diesel"])].join("\n")}`);
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual(['cargo add "diesel@=1.4.9"']);
    expect(step("diesel").in_run_order).toBe(true);
    expect(reasonsOf(step("diesel"))).not.toMatch(/keep one on its old line/);
  });
});

describe("a parent upgrade by `cargo add` while another locked crate keeps the old parent copy", () => {
  /** url 1.7.2 arrives through diesel 1.4.8, which the project declares; diesel 2.2.3 takes url 2. */
  function urlProject(withHolder: boolean): void {
    h.ADVISORIES = { url: [adv("RUSTSEC-2024-0421", "url", fixedIn("2.5.4"), "crates.io")] };
    h.CRATES = {
      url: [{ vers: "1.7.2" }, { vers: "2.5.4" }],
      diesel: [
        { vers: "1.4.8", deps: [{ name: "url", req: "^1.4.0" }] },
        { vers: "2.2.3", deps: [{ name: "url", req: "^2.1.0" }] },
      ],
      migrations_internals: [{ vers: "1.4.1", deps: [{ name: "diesel", req: "^1.4.0" }] }],
    };
    h.write("Cargo.toml", `[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ndiesel = "1.4.8"\n${withHolder ? 'migrations_internals = "1.4.1"\n' : ""}`);
    h.write(
      "Cargo.lock",
      `version = 3\n\n${[pkg("app", "0.1.0", withHolder ? ["diesel", "migrations_internals"] : ["diesel"], true), pkg("diesel", "1.4.8", ["url"]), pkg("url", "1.7.2"), ...(withHolder ? [pkg("migrations_internals", "1.4.1", ["diesel"])] : [])].join("\n")}`,
    );
  }

  it("the transitive row is not counted as fixed: the old parent copy stays, and the row's copy under it", async () => {
    urlProject(true);
    const { result, step } = await h.plan();
    const row = step("url");
    expect(row).toMatchObject({ action: "upgrade_parent", currentVersion: "1.7.2" });
    expect(row.in_run_order).toBe(false);
    expect(runs(result)).toEqual([]);
    expect(reasonsOf(row)).toContain("Cargo: the old copy stays: the upgrade of diesel changes only this project's own requirement, and migrations_internals 1.4.1 requires diesel 1.4.8 in Cargo.lock, so Cargo keeps diesel 1.4.8 beside the new copy, and with it the url 1.7.2 it brings in");
    expect(result.summary).not.toMatch(/fixed by upgrading the parent/);
    expect(result.summary).toMatch(/1 transitive whose parent upgrade leaves the old parent copy in Cargo\.lock/);
  });

  it("control: with no other crate on the parent copy, the row is counted and the parent's step runs", async () => {
    urlProject(false);
    const { result, step } = await h.plan();
    const row = step("url");
    expect(row).toMatchObject({ action: "upgrade_parent", in_run_order: true });
    expect(runs(result)).toEqual(["cargo add diesel@2.2.3"]);
    expect(result.summary).toMatch(/1 transitive, fixed by upgrading the parent/);
  });
});
