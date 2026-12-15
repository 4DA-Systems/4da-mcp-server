// SPDX-License-Identifier: Apache-2.0
/**
 * A `rust-toolchain` or `rust-toolchain.toml` file pins the Rust a project builds with, whether or not
 * its Cargo.toml declares `rust-version`. linkerd2-proxy release/v2.165.0 pins 1.56.0 and declares no
 * rust-version (audit 2026-12-11, Track C finding 1): its plan carried no warning, steps 1 to 8 ran,
 * and `cargo check` then stopped with "proc-macro2 v1.0.107 cannot be built because it requires rustc
 * 1.71 or newer"; 35 of the 72 crate versions the run added declare a rust-version above 1.56.
 *
 * The pinned toolchain is read as well as rust-version. A step whose own target declares a newer Rust
 * is flagged (`needsNewerRust`, a reason, the summary); a target that declares none is said as not
 * known; and run_order_note says what was not compared: the other crates a step moves with its target.
 */

import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { pinnedToolchain } from "../tools/upgrade-planner-rust-version.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.ADVISORIES = { time: [adv("RUSTSEC-2026-0009", "time", [{ introduced: "0.3.6" }, { fixed: "0.3.47" }], "crates.io")] };
  h.CRATES = {
    time: [
      { vers: "0.3.14", rust_version: "1.59.0" },
      { vers: "0.3.47", rust_version: "1.88.0" },
    ],
  };
});
afterEach(() => h.dispose());

const REG = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
const reasonsOf = (step: Record<string, any>) => (step.reasons as string[]).join(" | ");

function project(): void {
  h.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ntime = "0.3.14"\n');
  h.write("Cargo.lock", `version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "time",\n]\n\n[[package]]\nname = "time"\nversion = "0.3.14"\n${REG}`);
}

describe("the toolchain a rust-toolchain file pins", () => {
  it("reads the plain form, the TOML form, and the nearest file at or above the directory inside the project", () => {
    h.write("rust-toolchain", "1.56.0\n");
    h.write("crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n');
    expect(pinnedToolchain(path.join(h.dir, "crates", "a"), h.dir)).toEqual({ version: "1.56.0", file: "rust-toolchain" });
    h.write("crates/a/rust-toolchain.toml", '# pinned for CI\n[toolchain]\nchannel = "1.70"\ncomponents = ["clippy"]\n');
    expect(pinnedToolchain(path.join(h.dir, "crates", "a"), h.dir)).toEqual({ version: "1.70", file: "crates/a/rust-toolchain.toml" });
    expect(pinnedToolchain(h.dir, h.dir)).toEqual({ version: "1.56.0", file: "rust-toolchain" });
  });

  it("a channel that is not a release (stable, a dated nightly) pins no version this pass can compare", () => {
    h.write("rust-toolchain.toml", '[toolchain]\nchannel = "nightly-2024-05-01"\n');
    expect(pinnedToolchain(h.dir, h.dir)).toBeNull();
    h.write("rust-toolchain.toml", '[toolchain]\nchannel = "stable"\n');
    expect(pinnedToolchain(h.dir, h.dir)).toBeNull();
  });
});

describe("a Cargo step in a project whose rust-toolchain file pins an older Rust", () => {
  it("is flagged when its target declares a newer Rust: needsNewerRust, a reason, the summary and run_order_note", async () => {
    project();
    h.write("rust-toolchain", "1.56.0\n");
    const { result, step } = await h.plan();
    const row = step("time");
    expect(row).toMatchObject({ action: "upgrade_direct", targetVersion: "0.3.47" });
    expect(row.needsNewerRust).toEqual([{ crate: "time", version: "0.3.47", needs: "1.88.0", declared: "1.56.0", manifest: "rust-toolchain" }]);
    expect(reasonsOf(row)).toContain(
      "Rust version: time 0.3.47 needs Rust 1.88.0 (its rust-version on crates.io), and rust-toolchain pins Rust 1.56.0: after this step the project no longer builds with the toolchain it pins",
    );
    expect(result.summary).toMatch(/1 row plans a crate release that needs a newer Rust than the project declares or pins \(needsNewerRust names the crate, the Rust it needs and the file/);
    expect(result.run_order_note).toMatch(/Step 1 installs a crate release that needs a newer Rust than the project declares or pins/);
    expect(result.run_order_note).toContain(
      "rust-toolchain pins Rust 1.56.0: only the release each Cargo step names was compared with it, by the rust-version it declares on crates.io; the other crates a step moves with that release were not compared, and whether that toolchain's cargo can resolve them was not checked",
    );
  });

  it("says a target that declares no rust-version is not known to build with the pinned Rust", async () => {
    h.CRATES = { time: [{ vers: "0.3.14" }, { vers: "0.3.47" }] };
    project();
    h.write("rust-toolchain.toml", '[toolchain]\nchannel = "1.56.0"\n');
    const { result, step } = await h.plan();
    const row = step("time");
    expect(row.needsNewerRust).toBeUndefined();
    expect(reasonsOf(row)).toContain("Rust version: time 0.3.47 declares no rust-version on crates.io, so whether it builds with Rust 1.56.0 (pinned in rust-toolchain.toml) is not known");
    expect(result.run_order_note).toContain("rust-toolchain.toml pins Rust 1.56.0");
  });

  it("control: a target the pinned Rust meets is not flagged, and a project with no toolchain file says nothing", async () => {
    project();
    h.write("rust-toolchain", "1.90.0\n");
    const pinned = await h.plan();
    expect(pinned.step("time").needsNewerRust).toBeUndefined();
    expect(reasonsOf(pinned.step("time"))).not.toMatch(/Rust version: /);
    // The note still says what was not compared.
    expect(pinned.result.run_order_note).toContain("rust-toolchain pins Rust 1.90.0");
    h.write("rust-toolchain", "stable\n");
    const free = await h.plan();
    expect(reasonsOf(free.step("time"))).not.toMatch(/Rust version: /);
    expect(free.result.run_order_note).not.toMatch(/pins Rust/);
    expect(free.result.summary).not.toMatch(/newer Rust/);
  });
});
