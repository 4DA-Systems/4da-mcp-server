// SPDX-License-Identifier: Apache-2.0
/**
 * The lead's check of the cloud review's F11 rule, 2026-12-27: an `include` beside a public mirror.
 *
 * F11 made a Cargo configuration with an `include` say "crates.io is not known to be used", but only where the files
 * read named no replacement at all. Where they replace crates.io with a PUBLIC mirror, that answer stood, and it
 * reads as public. An included file can still add to it: cargo merges the files, the including file's own keys
 * winning, so `[source.mirror] replace-with = "acme"` in an included file sends every crate to acme while the file
 * read here names only the mirror's address. Beside an `include`, only an outcome that is already not public stands.
 */
import { describe, expect, it } from "vitest";
import { cargoConfigPrivate } from "../live/private-configs.js";

const PRIVATE = "sparse+https://cargo.zq-private.example/index/";
const PUBLIC_MIRROR = `[source.crates-io]\nreplace-with = "mirror"\n[source.mirror]\nregistry = "sparse+https://rsproxy.cn/index/"\n`;
const INCLUDE = `include = ["extra.toml"]\n`;
const mirrorOf = (files: Array<[string, string]>, env: NodeJS.ProcessEnv = {}) => cargoConfigPrivate(files.map(([file, content]) => ({ file, content })), env).mirror;

describe("an include beside a replacement by a public mirror", () => {
  it("in one file: the mirror is not known to be where cargo ends", () => {
    const mirror = mirrorOf([["/zq/proj/.cargo/config.toml", `${INCLUDE}${PUBLIC_MIRROR}`]]);
    expect(mirror?.unread).toBe(true);
    expect(mirror?.from).toContain("`include`");
    expect(mirror?.url).not.toContain("rsproxy.cn");
  });

  it("the include in the project's file, the mirror in the user's: the same", () => {
    const mirror = mirrorOf([
      ["/zq/proj/.cargo/config.toml", INCLUDE],
      ["/zq/home/.cargo/config.toml", PUBLIC_MIRROR],
    ]);
    expect(mirror?.unread).toBe(true);
    expect(mirror?.from).toContain("/zq/proj/.cargo/config.toml");
  });

  it("the mirror in the project's file, the include in the user's: the same", () => {
    const mirror = mirrorOf([
      ["/zq/proj/.cargo/config.toml", PUBLIC_MIRROR],
      ["/zq/home/.cargo/config.toml", INCLUDE],
    ]);
    expect(mirror?.unread).toBe(true);
    expect(mirror?.from).toContain("/zq/home/.cargo/config.toml");
  });

  it("a mirror FOURDA_PUBLIC_MIRRORS names is no different", () => {
    const content = `${INCLUDE}[source.crates-io]\nreplace-with = "corp"\n[source.corp]\nregistry = "sparse+https://mirror.zq-campus.example/index/"\n`;
    expect(mirrorOf([["/zq/proj/.cargo/config.toml", content]], { FOURDA_PUBLIC_MIRRORS: "mirror.zq-campus.example" })?.unread).toBe(true);
  });

  it("a replacement that is already not public still decides, with its own reason", () => {
    const mirror = mirrorOf([["/zq/proj/.cargo/config.toml", `${INCLUDE}[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "${PRIVATE}"\n`]]);
    expect(mirror?.url).toContain("cargo.zq-private.example");
    expect(mirror?.unread).toBeUndefined();
  });

  it("with no include, a public mirror is still the answer", () => {
    const mirror = mirrorOf([["/zq/proj/.cargo/config.toml", PUBLIC_MIRROR]]);
    expect(mirror?.url).toContain("rsproxy.cn");
    expect(mirror?.unread).toBeUndefined();
  });
});
