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
import { readRuleFile, windowsNullSpelling } from "../live/text-file.js";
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
/** The folders above `dir`, its root included. */
const ancestors = (dir: string): string[] => {
  const out: string[] = [];
  for (let at = path.dirname(dir); ; at = path.dirname(at)) {
    out.push(at);
    if (at === path.dirname(at)) return out;
  }
};

describe("the Windows null device as a setting names it", () => {
  beforeAll(() => setPathReachPlatformForTests("win32"));
  afterAll(() => setPathReachPlatformForTests(null));

  it.each(["\\\\.\\nul", "//./NUL", "\\\\?\\NUL", "//?/nul"])("%s is the null device itself", (text) => {
    expect(windowsNullSpelling(text)).toBe("device");
  });
  it.each(["nul", "NUL", "Nul", "nul:", "NUL :", "C:\\work\\nul", "C:/work/NUL", "D:\\a b\\nul", "  nul  ", "\\\\?\\C:\\work\\nul", "\\\\.\\C:\\work\\nul", "//?/C:/work/nul"])(
    "%s names nul in a local folder (the device for Python, a file of that name for Node when one is there)",
    (text) => {
      expect(windowsNullSpelling(text)).toBe("name");
    },
  );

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
    expect(windowsNullSpelling(text)).toBeNull();
  });

  it("the null device itself is absent, and nothing is opened", () => {
    const seam = installFsSeam(() => true);
    try {
      expect(readRuleFile("\\\\.\\nul")).toEqual({ state: "absent" });
      expect(readRuleFile("//?/NUL")).toEqual({ state: "absent" });
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
  });

  it("nul named in a folder where nothing is: absent", () => {
    expect(readRuleFile("C:\\a1222-no-such-folder\\nul")).toEqual({ state: "absent" });
    expect(readRuleFile("nul")).toEqual({ state: "absent" });
  });

  it("nul below a folder link to a share is not read, and nothing past the link is looked at", () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nullink-")));
    try {
      try {
        fs.symlinkSync("\\\\192.0.2.61\\share", path.join(dir, "cfg"), "dir");
      } catch {
        return; // No symbolic-link right on this account: the link walk is held in a1222-link-walk.
      }
      const got = readRuleFile(path.join(dir, "cfg", "nul"));
      expect(got).toMatchObject({ state: "unreadable" });
      expect(got.state === "unreadable" ? got.reason : "").toContain("192.0.2.61");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("a file named nul that is there is not read, whatever the spelling (review D, D4: Node opens it as that file)", () => {
    // Made as Windows needs it made (through \\?\), and named as a setting would name it. Off Windows a file named nul
    // is made directly: the grammar is Windows' all the same, so the same spellings reach the same look.
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nulfile-")));
    try {
      const at = path.join(dir, "nul");
      fs.writeFileSync(process.platform === "win32" ? `\\\\?\\${at}` : at, "[global]\nindex-url = https://pypi.zq-private.example/simple\n");
      const spellings = process.platform === "win32" ? [at, `\\\\?\\${at}`, `\\\\.\\${at}`, `//?/${at.replace(/\\/g, "/")}`, `${dir}\\NUL`] : [at];
      for (const s of spellings) {
        const got = readRuleFile(s);
        expect(got, s).toMatchObject({ state: "unreadable" });
        expect(got.state === "unreadable" ? got.reason : "", s).toContain("a file named nul");
      }
    } finally {
      fs.rmSync(process.platform === "win32" ? `\\\\?\\${dir}` : dir, { recursive: true, force: true });
    }
  });

  it("a file named nul and a blank Windows does not drop is not read: pip opens it (review E, E1)", () => {
    // Windows drops only trailing ASCII blanks, and none under \\?\: `nul<U+00A0>`, `nul<U+3000>` and `\\?\...\nul ` are
    // files Python, Go, Rust and Node open. JavaScript's trim() dropped the blank, the name without it was looked for,
    // nothing was there, and the rules pip read were absent to the server, which sent the names. Made through \\?\ on
    // Windows and directly elsewhere (the grammar is Windows' all the same), so the rule is held on every platform.
    const win = process.platform === "win32";
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nulblank-")));
    const raw = (p: string) => (win ? `\\\\?\\${p}` : p);
    try {
      for (const blank of ["\u00a0", "\u3000", "\ufeff", " "]) {
        const at = path.join(dir, `nul${blank}`);
        fs.writeFileSync(raw(at), "[global]\nindex-url = https://pypi.zq-private.example/simple\n");
        const spellings = !win ? [at] : blank === " " ? [raw(at), at] : [at, raw(at), at.replace(/\\/g, "/")];
        for (const s of spellings) expect(readRuleFile(s), JSON.stringify(s)).toMatchObject({ state: "unreadable" });
        fs.rmSync(raw(at));
        // Nothing there: absent again, as every tool reads nothing.
        for (const s of spellings) expect(readRuleFile(s), JSON.stringify(s)).toEqual({ state: "absent" });
      }
    } finally {
      fs.rmSync(raw(dir), { recursive: true, force: true });
    }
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
    expect(windowsNullSpelling("nul")).toBeNull();
    expect(windowsNullSpelling("/home/u/nul")).toBeNull();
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
      // A home of its own: Git Bash's `> nul` leaves a real file named nul behind (this machine's home folder has one),
      // which Yarn, a Node tool, opens as the file `YARN_RC_FILENAME=nul` names; the server does not read it.
      setEnv("HOME", dir);
      setEnv("USERPROFILE", dir);
      setEnv(key, "nul");
      const rules = PrivatePackageRules.read([dir], process.env);
      // Yarn looks for the file YARN_RC_FILENAME names in every folder from the project up: a stray nul above the temp
      // folder (in the home folder, here) is opened by Yarn, so there the ecosystem is withheld (the test below).
      const strayAbove = key === "YARN_RC_FILENAME" && ancestors(dir).some((a) => fs.existsSync(`\\\\?\\${path.join(a, "nul")}`));
      if (strayAbove) expect(rules.ecosystemWide(ecosystem, dir, false)).not.toBeNull();
      else expect(rules.ecosystemWide(ecosystem, dir, false)).toBeNull();
      // The leak direction holds: the same setting naming a pipe called nul withholds the ecosystem.
      setEnv(key, "\\\\localhost\\pipe\\nul");
      const piped = PrivatePackageRules.read([dir], process.env);
      expect(piped.ecosystemWide(ecosystem, dir, false)).not.toBeNull();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
  it("YARN_RC_FILENAME=nul where a stray file named nul is (Git Bash's `> nul` makes one): npm names are withheld", () => {
    // Yarn opens that file as its settings (review D, D4); it is not read here, so what it could make private is.
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nul-stray-")));
    try {
      setEnv("HOME", dir);
      setEnv("USERPROFILE", dir);
      fs.writeFileSync(`\\\\?\\${dir}\\nul`, "npmRegistryServer: https://npm.zq-private.example\n");
      setEnv("YARN_RC_FILENAME", "nul");
      const rules = PrivatePackageRules.read([dir], process.env);
      expect(rules.ecosystemWide("npm", dir, false)).not.toBeNull();
    } finally {
      fs.rmSync(`\\\\?\\${dir}`, { recursive: true, force: true });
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

describe.runIf(process.platform !== "win32")("a configuration file linked to /dev/null is absent, as /dev/null named directly is (Linux and macOS)", () => {
  // Review D, D2: `ln -s /dev/null ~/.npmrc` is how a dotfile is switched off. The link into /dev was refused (a link into a
  // system tree is not followed), so the file counted as unreadable and every name of its ecosystem was withheld; 6.7.2
  // read it as empty. What a link into /dev leads to that is no regular file is absent now; a regular file there, and
  // anything through a link into /proc or /sys (review E, E2), is still not read.
  let home: string;
  beforeAll(() => {
    home = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-devnull-")));
  });
  afterAll(() => fs.rmSync(home, { recursive: true, force: true }));
  it("a file link to /dev/null, and a folder link to it", () => {
    fs.symlinkSync("/dev/null", path.join(home, "linked.npmrc"));
    expect(readRuleFile(path.join(home, "linked.npmrc"))).toEqual({ state: "absent" });
    fs.symlinkSync("/dev/null", path.join(home, "cfgdir"));
    expect(readRuleFile(path.join(home, "cfgdir", "pip.conf"))).toEqual({ state: "absent" });
  });
  it.runIf(fs.existsSync("/proc/self/cwd"))("a link into /proc/self is not read: it is each reader's own view, and npm run in the project reads the project's file (review E, E2)", () => {
    // ~/.npmrc -> /proc/self/cwd/.npmrc.local is the project's .npmrc.local for npm started in the project; for this server
    // started elsewhere nothing is there, which was read as absent.
    fs.symlinkSync("/proc/self/cwd/a1222-e2-not-here.npmrc", path.join(home, "self.npmrc"));
    expect(readRuleFile(path.join(home, "self.npmrc"))).toMatchObject({ state: "unreadable" });
    fs.symlinkSync("/proc/self/cwd/a1222-e2-not-here", path.join(home, "selfdir"));
    expect(readRuleFile(path.join(home, "selfdir", "pip.conf"))).toMatchObject({ state: "unreadable" });
  });
  it.runIf(fs.existsSync("/dev/shm"))("a link to a regular file under /dev is not absent: what it holds could make names private, and it is not read", () => {
    // RD04 survived its own tests on Linux (run 51988433793, 2026-12-27): since review E a link into /proc never
    // reaches the line that tells a regular file from a device, and no test had a regular file under /dev.
    const shm = fs.mkdtempSync("/dev/shm/4da-a1227-");
    try {
      fs.writeFileSync(path.join(shm, "npmrc"), "@zq:registry=https://npm.zq-a1227.invalid/\n");
      fs.symlinkSync(path.join(shm, "npmrc"), path.join(home, "shm.npmrc"));
      expect(readRuleFile(path.join(home, "shm.npmrc"))).toMatchObject({ state: "unreadable" });
      // The device beside it is still absent.
      fs.symlinkSync("/dev/null", path.join(home, "null2.npmrc"));
      expect(readRuleFile(path.join(home, "null2.npmrc"))).toEqual({ state: "absent" });
    } finally {
      fs.rmSync(shm, { recursive: true, force: true });
    }
  });
  it.runIf(fs.existsSync("/proc/self/environ"))("a link to a regular file under /proc stays unreadable", () => {
    fs.symlinkSync("/proc/self/environ", path.join(home, "env.npmrc"));
    expect(readRuleFile(path.join(home, "env.npmrc"))).toMatchObject({ state: "unreadable" });
  });
  it.each([
    [".npmrc", "npm"],
    [".config/pip/pip.conf", "PyPI"],
    [".pip/pip.conf", "PyPI"],
    [".config/uv/uv.toml", "PyPI"],
  ])("~/%s linked to /dev/null: %s names are not withheld", (rel, ecosystem) => {
    const h = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-devnull-home-")));
    try {
      const at = path.join(h, rel);
      fs.mkdirSync(path.dirname(at), { recursive: true });
      fs.symlinkSync("/dev/null", at);
      const project = path.join(h, "proj");
      fs.mkdirSync(project);
      fs.writeFileSync(path.join(project, "requirements.txt"), "requests==2.32.3\n");
      const env = { HOME: h, XDG_CONFIG_HOME: path.join(h, ".config"), GOENV: "off" };
      expect(PrivatePackageRules.read([project], env).ecosystemWide(ecosystem, project, false)).toBeNull();
    } finally {
      fs.rmSync(h, { recursive: true, force: true });
    }
  });
});
