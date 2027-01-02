// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, C2 and M3 (both in 6.7.2 too).
 *
 * C2: whether a Cargo location is crates.io was a search for crates.io's index names anywhere in its text, so a
 * private proxy with one of them in its PATH read as crates.io: cargo asked the proxy for every crate, and this server
 * called the crates public and sent their names to crates.io and OSV.dev. The URL's own host decides now.
 *
 * M3: a setting that names its file in the NT form of a path (`\??\C:\dir\pip.ini`) read as absent, because Node finds
 * nothing under that text, while Python, Go and Rust open the file. It is said unread, so the names stay withheld.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { cargoConfigPrivate, cratesIoUrl } from "../live/private-configs.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { readRuleFile } from "../live/text-file.js";

const mirrorOf = (content: string, env: NodeJS.ProcessEnv = {}) => cargoConfigPrivate([{ file: "/zq/proj/.cargo/config.toml", content }], env).mirror;
const REPLACED_BY = (url: string) => `[source.crates-io]\nreplace-with = "p"\n[source.p]\nregistry = "${url}"\n`;

describe("C2: crates.io is known by its host, not by its name somewhere in a URL", () => {
  const PRIVATE = [
    "https://artifacts.zq-private.example/api/cargo/index.crates.io/index/",
    "sparse+https://artifacts.zq-private.example/api/cargo/index.crates.io/index/",
    "https://git.zq-private.example/mirror/github.com/rust-lang/crates.io-index",
    "https://index.crates.io.zq-private.example/",
    "https://index.crates.io@zq-private.example/",
    "https://zq-private.example/?upstream=index.crates.io",
    "https://github.com/zq-private/rust-lang/crates.io-index",
    "https://github.com/rust-lang/crates.io-index-archive",
    "https://github.com.zq-private.example/rust-lang/crates.io-index",
    "file:///srv/mirrors/index.crates.io/",
    "file://index.crates.io/share/index",
  ];
  it.each(PRIVATE.map((u) => [u]))("%s is not crates.io", (url) => {
    expect(cratesIoUrl(url)).toBe(false);
    const mirror = mirrorOf(REPLACED_BY(url));
    expect(mirror).not.toBeNull();
    // The same for crates.io's own index set to that place, and for a registry the replacement names.
    expect(mirrorOf(`[source.crates-io]\nregistry = "${url}"\n`)).not.toBeNull();
    expect(mirrorOf(`[source.crates-io]\nreplace-with = "p"\n[registries.p]\nindex = "${url}"\n`)).not.toBeNull();
  });

  it.each([
    ["https://index.crates.io/"],
    ["sparse+https://index.crates.io/"],
    ["https://INDEX.crates.io"],
    ["https://index.crates.io./"],
    ["https://github.com/rust-lang/crates.io-index"],
    ["https://github.com/rust-lang/crates.io-index.git"],
    ["registry+https://github.com/rust-lang/crates.io-index"],
    ["ssh://git@github.com/rust-lang/crates.io-index.git"],
  ])("%s is crates.io", (url) => {
    expect(cratesIoUrl(url)).toBe(true);
    expect(mirrorOf(REPLACED_BY(url))).toBeNull();
    expect(mirrorOf(`[source.crates-io]\nregistry = "${url}"\n`)).toBeNull();
  });

  it("a registry setting this reader does not know by name is judged by the same rule", () => {
    // `[registry] index` is no setting of the source tables: it is read by the net under them.
    expect(mirrorOf(`[registry]\nindex = "https://artifacts.zq-private.example/api/cargo/index.crates.io/index/"\n`)).not.toBeNull();
    expect(mirrorOf(`[registry]\nindex = "https://index.crates.io/"\n`)).toBeNull();
  });

  it("text that is no URL is not crates.io", () => {
    for (const text of ["", "index.crates.io", "crates-io", "//index.crates.io/x"]) expect(cratesIoUrl(text), text).toBe(false);
  });
});

describe("M3: a setting named in the NT form of a path", () => {
  beforeAll(() => setPathReachPlatformForTests("win32"));
  afterAll(() => setPathReachPlatformForTests(null));

  it.each([["\\??\\C:\\zq\\pip.ini"], ["/??/C:/zq/pip.ini"], ["  \\??\\C:\\zq\\pip.ini"], ["\\??\\UNC\\192.0.2.95\\share\\pip.ini"]])("%s is there and not read: never absent", (file) => {
    const read = readRuleFile(file);
    expect(read.state).toBe("unreadable");
  });

  it("the reason says what to write in its place", () => {
    const read = readRuleFile("\\??\\C:\\zq\\pip.ini");
    expect(read).toEqual({ state: "unreadable", reason: "is named in the NT form of a path (it starts with \\??\\), which other tools open and this server does not, so it is not read: name it by its ordinary path" });
  });

  // Measured on the published 6.7.2 with every request recorded and refused: PIP_CONFIG_FILE in this form, naming a
  // pip.ini with a private index (pip 25.0.1 loads it), sent the package's name 7 times, to pypi.org and OSV.dev; GOENV
  // in this form, naming a file that sets GOPRIVATE (go reads it), sent the module's 7 times, to proxy.golang.org and OSV.dev.
  describe("through the rules: the variable's value reaches the reader as it was written", () => {
    let home: string;
    let project: string;
    beforeAll(() => {
      home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-nt-rules-")));
      project = path.join(home, "proj");
      fs.mkdirSync(project);
      fs.writeFileSync(path.join(project, "requirements.txt"), "zq-a1227-internal==1.0.0\n");
      fs.writeFileSync(path.join(project, "go.mod"), "module example.com/app\n\ngo 1.22\n\nrequire zq-a1227.invalid/m v1.0.0\n");
      fs.writeFileSync(path.join(home, "empty-npmrc"), "");
    });
    afterAll(() => fs.rmSync(home, { recursive: true, force: true }));
    const env = (extra: Record<string, string>) => ({ HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData"), XDG_CONFIG_HOME: path.join(home, ".config"), UV_NO_CONFIG: "1", NPM_CONFIG_USERCONFIG: path.join(home, "empty-npmrc"), NPM_CONFIG_GLOBALCONFIG: path.join(home, "empty-npmrc"), GOENV: "off", ...extra });

    it("PIP_CONFIG_FILE: no PyPI name of the project is public, and the reason names the file and its form", () => {
      const why = PrivatePackageRules.read([project], env({ PIP_CONFIG_FILE: "\\??\\C:\\zq\\pip.ini" })).ecosystemWide("PyPI", project, false);
      expect(why).toMatch(/is named in the NT form of a path/);
      expect(why).toContain("\\??\\C:\\zq\\pip.ini");
    });
    it("GOENV: no Go module of the project is public", () => {
      expect(PrivatePackageRules.read([project], env({ GOENV: "\\??\\C:\\zq\\goenv" })).ecosystemWide("Go", project, false)).toMatch(/is named in the NT form of a path/);
    });
    it("the control: with neither variable in that form both ecosystems are public", () => {
      const rules = PrivatePackageRules.read([project], env({}));
      expect([rules.ecosystemWide("PyPI", project, false), rules.ecosystemWide("Go", project, false)]).toEqual([null, null]);
    });
  });

  it("off Windows the same text is an ordinary name: a file that is not there is absent, and one that is there is read", () => {
    setPathReachPlatformForTests("linux");
    try {
      expect(readRuleFile("\\??\\zq-a1227-none").state).toBe("absent");
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-nt-"));
      try {
        fs.writeFileSync(path.join(dir, "pip.conf"), "[global]\n");
        expect(readRuleFile(path.join(dir, "pip.conf"))).toEqual({ state: "read", text: "[global]\n" });
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    } finally {
      setPathReachPlatformForTests("win32");
    }
  });
});
