// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-08, finding 5. upgrade_planner wrote `cargo update -p name@version --precise target`;
 * cargo older than 1.62 does not read `name@version` ("invalid character `@` in pkgid"), so on a
 * project pinned to such a toolchain every step of run_order exited 101. `name:version` is read by
 * every cargo (measured on 1.61.0, 1.97.0 and 1.99.1), and is what leaves the server now.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { portableCargoSpecs, withPortableCargoSpecs } from "../cargo-pkgid.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import type { FourDADatabase } from "../db.js";
import { cargoLock } from "./helpers/a1123-advice.js";
import { adv, createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

describe("portableCargoSpecs", () => {
  it.each([
    ["cargo update -p mio@0.8.0 --precise 0.8.11", "cargo update -p mio:0.8.0 --precise 0.8.11"],
    ["cargo update -p a@1.0.0 -p b_c@2.0.0-rc.1 -p d", "cargo update -p a:1.0.0 -p b_c:2.0.0-rc.1 -p d"],
    ["cargo update -p d -p a@1.0.0", "cargo update -p d -p a:1.0.0"],
    ["cargo update --package mio@0.8.0 --precise 0.8.11", "cargo update --package mio:0.8.0 --precise 0.8.11"],
    ["cargo update -p a@1.0.0 && cargo update -p b@2.0.0 --precise 2.0.1", "cargo update -p a:1.0.0 && cargo update -p b:2.0.0 --precise 2.0.1"],
    ["Run `cargo update -p syn@2.0.15 --precise 2.0.119` first, then `cargo update -p quote@1.0.26`.", "Run `cargo update -p syn:2.0.15 --precise 2.0.119` first, then `cargo update -p quote:1.0.26`."],
  ])("%s", (from, to) => {
    expect(portableCargoSpecs(from)).toBe(to);
    // Written once: a second pass changes nothing.
    expect(portableCargoSpecs(to)).toBe(to);
  });

  it.each([
    "cargo add lru@0.18.2",
    "cargo install ripgrep@14.1.0",
    "go get golang.org/x/net@v0.33.0",
    "npm install left-pad@1.3.0",
    "cargo update -p mio",
    "cargo update",
    "write to someone@example.com about cargo update",
    "cargo update -p https://github.com/rust-lang/crates.io-index#time@0.3.17",
  ])("left as it is: %s", (text) => {
    expect(portableCargoSpecs(text)).toBe(text);
  });

  it("every string of an answer, and nothing else", () => {
    const answer = { run_order: [{ run: "cargo update -p mio@0.8.0 --precise 0.8.11", n: 1, ok: true, none: null }], "a@1": "cargo add x@1.0.0" };
    expect(withPortableCargoSpecs(answer)).toEqual({ run_order: [{ run: "cargo update -p mio:0.8.0 --precise 0.8.11", n: 1, ok: true, none: null }], "a@1": "cargo add x@1.0.0" });
  });
});

describe("what leaves the server", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
  });
  afterEach(() => {
    clearLiveIntelligence();
    h.dispose();
  });

  it("upgrade_planner writes -p name:version in its commands, its run_order and its sentences", async () => {
    h.ADVISORIES.mio = [adv("GHSA-r8w9-5wcg-vfj7", "mio", [{ introduced: "0.7.2" }, { fixed: "0.8.11" }], "crates.io")];
    h.CRATES.tokio = [{ vers: "1.17.0", deps: [{ name: "mio", req: "^0.8.0" }] }];
    h.CRATES.mio = [{ vers: "0.8.0" }, { vers: "0.8.11" }];
    h.write("Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\ntokio = "1"\n');
    h.write("Cargo.lock", cargoLock([
      { name: "app", version: "0.1.0", deps: ["tokio"], root: true },
      { name: "tokio", version: "1.17.0", deps: ["mio"] },
      { name: "mio", version: "0.8.0" },
    ]));
    setLiveIntelligence(await h.live());
    const result = (await dispatchTool("upgrade_planner", null as unknown as FourDADatabase, { project_path: h.dir, max_recommendations: 50 })) as { content: Array<{ text: string }>; structuredContent?: unknown };
    const text = result.content[0].text;
    expect(text).toContain("cargo update -p mio:0.8.0 --precise 0.8.11");
    expect(text).not.toMatch(/cargo update[^"`]*-p [A-Za-z0-9_-]+@\d/);
    expect(JSON.stringify(result.structuredContent)).toBe(text);
  });
});
