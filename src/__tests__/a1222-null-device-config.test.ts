// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, over-blocking matrix on build D (C27): `PIP_CONFIG_FILE=nul` is how pip's configuration is
 * switched off on Windows (and `NPM_CONFIG_USERCONFIG=nul`, `UV_CONFIG_FILE=nul`, `GOENV=nul`, `YARN_RC_FILENAME=nul`
 * do the same for theirs). Once every rule file's own path was judged before it was read (the class-closing round),
 * the null device read as a device that is not opened, so the file counted as unreadable and every name of its
 * ecosystem was withheld: requests, express and github.com/pkg/errors answered `unknown` (private) where 6.7.2
 * checked them. The null device is now an absent file: it holds no rule. Only as a setting names it (`nul`, a local
 * folder's `nul`, `\\.\nul`); a pipe named nul (`\\localhost\pipe\nul`), a share and every other device stay unread.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { isWindowsNullDevice, readRuleFile } from "../live/text-file.js";
import { installFsSeam } from "./helpers/fs-reach-seam.js";

const saved = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!saved.has(key)) saved.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
afterEach(() => {
  for (const [key, value] of saved) setEnv(key, value);
  saved.clear();
});

describe("the Windows null device as a setting names it", () => {
  beforeAll(() => setPathReachPlatformForTests("win32"));
  afterAll(() => setPathReachPlatformForTests(null));

  it.each(["nul", "NUL", "Nul", "nul:", "NUL :", "C:\\work\\nul", "C:/work/NUL", "D:\\a b\\nul", "\\\\.\\nul", "//./NUL", "  nul  "])("%s is the null device", (text) => {
    expect(isWindowsNullDevice(text)).toBe(true);
  });

  it.each([
    ["a pipe named nul", "\\\\localhost\\pipe\\nul"],
    ["a share's nul", "\\\\192.0.2.1\\share\\nul"],
    ["a nul under a device path", "\\\\.\\pipe\\nul"],
    ["another device", "con"],
    ["another device in a folder", "C:\\work\\aux"],
    ["a name that starts with nul", "C:\\work\\null"],
    ["nul with an extension", "C:\\work\\nul.txt"],
    ["a folder named nul", "C:\\work\\nul\\x"],
    ["an ordinary file", "C:\\work\\pip.ini"],
  ])("%s (%s) is not", (_label, text) => {
    expect(isWindowsNullDevice(text)).toBe(false);
  });

  it("a rule file that is the null device is absent, and nothing is opened", () => {
    const seam = installFsSeam(() => true);
    try {
      expect(readRuleFile("C:\\work\\nul")).toEqual({ state: "absent" });
      expect(readRuleFile("nul")).toEqual({ state: "absent" });
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
  });

  it("a pipe named nul and a share are still not read, and say why", () => {
    expect(readRuleFile("\\\\localhost\\pipe\\nul")).toMatchObject({ state: "unreadable" });
    expect(readRuleFile("\\\\192.0.2.1\\share\\nul")).toMatchObject({ state: "unreadable" });
  });
});

describe("under the POSIX grammar `nul` is an ordinary name", () => {
  beforeAll(() => setPathReachPlatformForTests("linux"));
  afterAll(() => setPathReachPlatformForTests(null));
  it("nul is not taken for the null device", () => {
    expect(isWindowsNullDevice("nul")).toBe(false);
    expect(isWindowsNullDevice("/home/u/nul")).toBe(false);
  });
});

describe.runIf(process.platform === "win32")("C27: a configuration switched off with nul withholds nothing (Windows)", () => {
  it.each([
    ["PIP_CONFIG_FILE", "PyPI"],
    ["NPM_CONFIG_USERCONFIG", "npm"],
    ["npm_config_globalconfig", "npm"],
    ["UV_CONFIG_FILE", "PyPI"],
    ["GOENV", "Go"],
    ["YARN_RC_FILENAME", "npm"],
  ])("%s=nul: %s names are not withheld", (key, ecosystem) => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nul-")));
    try {
      setEnv(key, "nul");
      const rules = PrivatePackageRules.read([dir], process.env);
      expect(rules.ecosystemWide(ecosystem, dir, false)).toBeNull();
      // The leak direction holds: the same setting naming a pipe called nul withholds the ecosystem.
      setEnv(key, "\\\\localhost\\pipe\\nul");
      const piped = PrivatePackageRules.read([dir], process.env);
      expect(piped.ecosystemWide(ecosystem, dir, false)).not.toBeNull();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("pip's own switch is the null device's path as Python spells it, not the words os.devnull", () => {
  // Audit 2026-12-22: PIP_CONFIG_FILE=os.devnull (the words, as pip's documentation writes the switch) was taken for
  // pip's switch and no pip configuration was read; pip compares PIP_CONFIG_FILE with Python's os.devnull ("nul" on
  // Windows, "/dev/null" elsewhere) as a string, so under the words it loads every file (pip 25.0.1: `pip config list`
  // still shows the user's index-url). A private index in the user's pip.conf then let the project's PyPI names reach
  // OSV.dev and pypi.org (in 6.7.2 too).
  const devnull = process.platform === "win32" ? "nul" : "/dev/null";
  const rulesUnder = (pipConfigFile: string) => {
    const home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-pipnull-")));
    try {
      const empty = path.join(home, "empty-npmrc");
      fs.writeFileSync(empty, "");
      for (const dir of [path.join(home, ".config", "pip"), path.join(home, "pip")]) {
        fs.mkdirSync(dir, { recursive: true });
        for (const f of ["pip.conf", "pip.ini"]) fs.writeFileSync(path.join(dir, f), "[global]\nindex-url = https://pypi.zq-a1222.invalid/simple\n");
      }
      const project = path.join(home, "proj");
      fs.mkdirSync(project);
      fs.writeFileSync(path.join(project, "requirements.txt"), "zq-a1222-internal==1.0.0\n");
      const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData"), GOENV: "off", UV_NO_CONFIG: "1", NPM_CONFIG_USERCONFIG: empty, NPM_CONFIG_GLOBALCONFIG: empty, PIP_CONFIG_FILE: pipConfigFile };
      return PrivatePackageRules.read([project], env).ecosystemWide("PyPI", project, false);
    } finally {
      fs.rmSync(home, { recursive: true, force: true });
    }
  };
  it("the words os.devnull: the user's private index is read, and the project's PyPI names stay private", () => {
    expect(rulesUnder("os.devnull")).toMatch(/pypi\.zq-a1222\.invalid|index/);
  });
  it("the null device's path as Python spells it on this platform: pip loads no file, and neither does the server", () => {
    expect(rulesUnder(devnull)).toBeNull();
  });
  it("unset: the private index is read", () => {
    expect(rulesUnder("")).not.toBeNull();
  });
});
