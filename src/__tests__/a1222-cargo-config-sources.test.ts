// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F11 to F14: four ways a Cargo configuration sent every crate to a private
 * index while this server still called crates.io names public. Each was run against cargo 1.97.0
 * (`cargo metadata --offline`, no network): its "location searched" line named the private index.
 *
 * F11  `include = ["extra.toml"]`: the replacement is in the included file, which is not read.
 * F12  `[source.crates-io] registry = "<private>"`: crates.io's own index redefined, no `replace-with`.
 * F13  a source with a public URL that is itself replaced: the walk stopped at the first URL.
 * F14  `.cargo/config` beside `.cargo/config.toml`: cargo reads `config` and ignores the other; the
 *      6.7.3 candidate let `config.toml` win (6.7.2 let `config` win).
 */
import path from "node:path";
import { describe, expect, it } from "vitest";
import { CARGO_INCLUDE_NOT_FOLLOWED, cargoConfigFacts, cargoConfigFiles, cargoConfigPrivate, cargoConfigShadowed } from "../live/private-configs.js";

const PRIVATE = "sparse+https://cargo.zq-private.example/index/";
const REPLACED = `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "${PRIVATE}"\n`;
const PUBLIC_MIRROR = `[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://rsproxy.cn/index/"\n`;
const mirrorOf = (...files: Array<[string, string]>) => cargoConfigPrivate(files.map(([file, content]) => ({ file, content })), {}).mirror;

describe("F11: a Cargo configuration that includes other files", () => {
  it.each([
    ["a list of names", `include = ["extra.toml"]\n`],
    ["a list of tables", `include = [{ path = "extra.toml" }]\n`],
    ["an optional file", `include = [{ path = "extra.toml", optional = true }]\n`],
    ["a file in another folder", `include = ["../../shared/cargo.toml"]\n`],
    ["after other settings", `[net]\noffline = false\n\n[build]\njobs = 2\n`.replace("[net]", `include = ["extra.toml"]\n[net]`)],
  ])("%s: crates.io is not known to be used", (_name, content) => {
    expect(cargoConfigFacts(content).includes).not.toBeUndefined();
    expect(cargoConfigFacts(content).includesNotRead).toBe(CARGO_INCLUDE_NOT_FOLLOWED);
    const mirror = mirrorOf(["/zq/proj/.cargo/config.toml", content]);
    expect(mirror?.unread).toBe(true);
    expect(mirror?.from).toContain("include");
  });

  it("a replacement the file itself names still decides", () => {
    const mirror = mirrorOf(["/zq/proj/.cargo/config.toml", `include = ["extra.toml"]\n${REPLACED}`]);
    expect(mirror?.url).toContain("cargo.zq-private.example");
  });

  it("a file with no include says nothing of one", () => {
    expect(cargoConfigFacts(`[build]\njobs = 2\n`).includes).toBeUndefined();
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", `[build]\njobs = 2\n`])).toBeNull();
  });
});

describe("F12: crates.io's own index set to another place", () => {
  it.each([
    ["the table", `[source.crates-io]\nregistry = "${PRIVATE}"\n`],
    ["dotted at the root", `source.crates-io.registry = "${PRIVATE}"\n`],
    ["with no sparse+ prefix", `[source.crates-io]\nregistry = "https://cargo.zq-private.example/git/index"\n`],
  ])("%s", (_name, content) => {
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", content])?.url).toContain("cargo.zq-private.example");
  });

  it("crates.io named as itself is still crates.io", () => {
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", `[source.crates-io]\nregistry = "https://github.com/rust-lang/crates.io-index"\n`])).toBeNull();
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", `[source.crates-io]\nregistry = "sparse+https://index.crates.io/"\n`])).toBeNull();
  });
});

describe("F13: a replacement chain through a source that has a public URL", () => {
  it("two hops: the public mirror is itself replaced by a private index", () => {
    const content = `[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://rsproxy.cn/index/"\nreplace-with = "zq"\n[source.zq]\nregistry = "${PRIVATE}"\n`;
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", content])?.url).toContain("cargo.zq-private.example");
  });

  it("three hops", () => {
    const content = `[source.crates-io]\nreplace-with = "a"\n[source.a]\nregistry = "sparse+https://rsproxy.cn/index/"\nreplace-with = "b"\n[source.b]\nregistry = "sparse+https://mirrors.ustc.edu.cn/crates.io-index/"\nreplace-with = "zq"\n[source.zq]\nregistry = "${PRIVATE}"\n`;
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", content])?.url).toContain("cargo.zq-private.example");
  });

  it("a public mirror that is replaced by nothing is still the answer (the rules then count it public)", () => {
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", PUBLIC_MIRROR])?.url).toContain("rsproxy.cn");
  });

  it("a source whose own URL is not public still ends the walk, whatever replaces it", () => {
    const content = `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "${PRIVATE}"\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://rsproxy.cn/index/"\n`;
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", content])?.url).toContain("cargo.zq-private.example");
  });

  it("a chain of public sources that never ends is not known, as before", () => {
    const content = `[source.crates-io]\nreplace-with = "a"\n[source.a]\nregistry = "sparse+https://rsproxy.cn/index/"\nreplace-with = "b"\n[source.b]\nregistry = "sparse+https://rsproxy.cn/index/"\nreplace-with = "a"\n`;
    expect(mirrorOf(["/zq/proj/.cargo/config.toml", content])?.unread).toBe(true);
  });
});

describe("F14: `.cargo/config` beside `.cargo/config.toml`", () => {
  const dir = path.resolve("/zq/proj");
  const config = path.join(dir, ".cargo", "config");
  const toml = path.join(dir, ".cargo", "config.toml");

  it("the list names `config` first in each folder", () => {
    const files = cargoConfigFiles([dir], { CARGO_HOME: path.resolve("/zq/home/.cargo") }, (d) => [d]);
    expect(files.indexOf(config)).toBeGreaterThanOrEqual(0);
    expect(files.indexOf(config)).toBeLessThan(files.indexOf(toml));
    const home = path.resolve("/zq/home/.cargo");
    expect(files.indexOf(path.join(home, "config"))).toBeLessThan(files.indexOf(path.join(home, "config.toml")));
  });

  it("`config.toml` is not read once `config` beside it was", () => {
    expect(cargoConfigShadowed(toml, new Set([config]))).toBe(true);
    expect(cargoConfigShadowed(toml, new Set())).toBe(false);
    expect(cargoConfigShadowed(config, new Set([toml]))).toBe(false);
    expect(cargoConfigShadowed(toml, new Set([path.join(path.resolve("/zq/other"), ".cargo", "config")]))).toBe(false);
  });

  it("read in that order, the private index in `config` decides, as cargo has it", () => {
    expect(mirrorOf([config, REPLACED], [toml, PUBLIC_MIRROR])?.url).toContain("cargo.zq-private.example");
  });
});
