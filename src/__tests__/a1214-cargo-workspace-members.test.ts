// SPDX-License-Identifier: Apache-2.0
/**
 * A Cargo workspace whose root manifest declares no dependencies: its members do, and one Cargo.lock
 * at the root holds the copy they share. linkerd2-proxy (audit 2026-12-11, Track C finding 6): seven
 * direct rows with advisories (tokio 1.13.0, regex 1.5.4, ...) had no command and said "this call did
 * not work out which command moves tokio 1.13.0 to 1.51.6 here", because the declaration was looked
 * for in the root's Cargo.toml only. `cargo update -p tokio:1.13.0 --precise 1.51.6` in the root ran.
 *
 * The command is named when every member requirement that admits the installed copy was read and
 * admits the target; a member that excludes the target is named in words, with no command.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.ADVISORIES = { tokio: [adv("RUSTSEC-2023-0001", "tokio", fixedIn("1.18.4"), "crates.io")] };
  h.CRATES = { tokio: [{ vers: "1.13.0" }, { vers: "1.18.4" }] };
});
afterEach(() => h.dispose());

const REG = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
const pkg = (name: string, version: string, deps: string[] = [], local = false) =>
  `[[package]]\nname = "${name}"\nversion = "${version}"\n${local ? "" : REG}${deps.length > 0 ? `dependencies = [\n${deps.map((d) => ` "${d}",\n`).join("")}]\n` : ""}`;
const member = (name: string, tokio: string) => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ntokio = ${tokio}\n`;
const reasonsOf = (row: Record<string, any>) => (row.reasons as string[]).join(" | ");
const runs = (result: Record<string, any>) => (result.run_order as Array<{ dir: string; run: string }>).map((s) => `${s.dir}: ${s.run}`);

function workspace(addr: string, core: string, root = '[workspace]\nresolver = "2"\nmembers = [\n    "linkerd/addr",\n    "linkerd/app/core",\n]\n'): void {
  h.write("Cargo.toml", root);
  h.write("linkerd/addr/Cargo.toml", member("linkerd-addr", addr));
  h.write("linkerd/app/core/Cargo.toml", member("linkerd-app-core", core));
  h.write("Cargo.lock", `version = 3\n\n${[pkg("linkerd-addr", "0.1.0", ["tokio"], true), pkg("linkerd-app-core", "0.1.0", ["tokio"], true), pkg("tokio", "1.13.0")].join("\n")}`);
}

describe("a crate declared by the members of a Cargo workspace, not by its root", () => {
  it("gets the one `--precise` step in the workspace root when every member's requirement admits the target", async () => {
    workspace('"1"', '{ version = "1", features = ["macros", "sync"] }');
    const { result, step } = await h.plan();
    const row = step("tokio");
    expect(row).toMatchObject({ action: "upgrade_direct", currentVersion: "1.13.0", targetVersion: "1.18.4" });
    expect(runs(result)).toEqual([".: cargo update -p tokio@1.13.0 --precise 1.18.4"]);
    expect(row.in_run_order).toBe(true);
    expect(reasonsOf(row)).not.toMatch(/did not work out which command/);
  });

  it("names the member whose requirement excludes the target, and no command", async () => {
    workspace('"1"', '"~1.13"');
    const { result, step } = await h.plan();
    const row = step("tokio");
    expect(runs(result)).toEqual([]);
    expect(row.in_run_order).toBe(false);
    expect(row.upgradeInstructions).toEqual([
      {
        dir: ".",
        instruction:
          'raise the tokio requirement so it admits 1.18.4 in linkerd/app/core/Cargo.toml (it requires "~1.13"); then `cargo update -p tokio@1.13.0 --precise 1.18.4` in the workspace root moves the one locked copy every member shares (no command is named for the edit: `cargo add` in a member rewrites only that member\'s requirement)',
      },
    ]);
  });

  it("when the members are not known, says that their requirements were not read", async () => {
    // The second member would exclude the target. Which members there are is not known (cargo itself stops at `a**`).
    workspace('"1"', '"~1.13"', '[workspace]\nresolver = "2"\nmembers = ["linkerd/addr", "linkerd/a**"]\n');
    const { step } = await h.plan();
    expect(reasonsOf(step("tokio"))).toMatch(/to accept any release compatible with the copy each has locked/);
    expect(step("tokio").upgradeInstructions).toBeUndefined();
  });

  it("when the root declares the crate for its members and they are not known, the plan is made, and names no member", async () => {
    // Direct by the root's own table, so the members are asked for (fix-paths.ts cargoWorkspaceFix), and there is no list.
    workspace('{ workspace = true }', '{ workspace = true }', '[workspace]\nresolver = "2"\nmembers = ["linkerd/addr", "linkerd/a**"]\n\n[workspace.dependencies]\ntokio = "1"\n');
    const { step } = await h.plan();
    expect(step("tokio")).toMatchObject({ currentVersion: "1.13.0", targetVersion: "1.18.4" });
    expect(reasonsOf(step("tokio"))).not.toMatch(/linkerd\/(?:addr|app)/);
  });

  it("across a compatibility line names the members to edit and no `--precise`, which cannot cross a line", async () => {
    h.ADVISORIES = { tokio: [adv("RUSTSEC-2023-0001", "tokio", fixedIn("2.0.1"), "crates.io")] };
    h.CRATES = { tokio: [{ vers: "1.13.0" }, { vers: "2.0.1" }] };
    workspace('"1"', '"1.13"');
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual([]);
    expect(step("tokio").upgradeInstructions).toEqual([
      {
        dir: ".",
        instruction:
          'raise the tokio requirement so it admits 2.0.1 in linkerd/addr/Cargo.toml (it requires "1"), linkerd/app/core/Cargo.toml (it requires "1.13") (no command is named for the edit: `cargo add` in a member rewrites only that member\'s requirement); Cargo then locks tokio on the new line for those members, and a locked crate that still requires the line of 1.13.0 keeps that copy',
      },
    ]);
  });

  it("reads a requirement a member inherits from [workspace.dependencies]", async () => {
    workspace("{ workspace = true }", '"1.13"', '[workspace]\nmembers = ["linkerd/addr", "linkerd/app/core"]\n\n[workspace.dependencies]\ntokio = "1.2"\n');
    const { result, step } = await h.plan();
    expect(runs(result)).toEqual([".: cargo update -p tokio@1.13.0 --precise 1.18.4"]);
    expect(step("tokio").in_run_order).toBe(true);
  });

  it("control: a member requirement that could not be read names nothing", async () => {
    workspace("{ workspace = true }", '"1"');
    const { result, step } = await h.plan();
    // The root has no [workspace.dependencies]: what the member requires could not be read.
    expect(runs(result)).toEqual([]);
    expect(step("tokio").in_run_order).toBe(false);
  });
});
