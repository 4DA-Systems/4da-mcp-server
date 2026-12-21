// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20): the smaller items, and the tests that kill its two surviving mutants.
 *
 * - X03 (a leak the suite let through): a private `--index-url` in an include was ignored after a public
 *   one at the top (`nested.index && !index`). Before the fix nothing tested the order.
 * - X12: `.yarnrc.yml` read without Yarn's current expansion (nested defaults, escapes): the setting fell
 *   back to "could not be read" and the answer no longer named the registry.
 * - `-r "base reqs.txt"` (pip splits options with shlex): before the fix read as `-r "base` and reported
 *   as not found; `-r file:./base.txt` was read as a path named `file:`.
 * - `${X?}` with X unset and pnpm's `${X:-default}`: still fail closed, and the reason now names X.
 * - A registry that is public only because a variable of this server's environment says so: the
 *   coverage note says the variable was read from this server's environment.
 * - B12: on a case-sensitive folder, `-r Base.txt` and `-r base.txt` are two files.
 * - B3: `userconfig=` / `globalconfig=` / `prefix=` written in an .npmrc are followed, a network path never.
 *
 * Every request goes to a stubbed fetch: nothing leaves the process. Private names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { requirementIndexOptions, resolvePython } from "../live/lockfile-parsers-pygo.js";

let scratch: string;
let home: string;
let project: string;
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), content);
  }
};
const envOf = (extra: Record<string, string> = {}): NodeJS.ProcessEnv => ({
  HOME: home,
  USERPROFILE: home,
  APPDATA: path.join(home, "AppData", "Roaming"),
  LOCALAPPDATA: path.join(home, "AppData", "Local"),
  PREFIX: path.join(home, "no-prefix"),
  XDG_CONFIG_DIRS: path.join(home, "xdg-none"),
  ProgramData: path.join(home, "ProgramData"),
  GOENV: "off",
  CARGO_HOME: path.join(home, ".cargo"),
  UV_NO_CONFIG: "1",
  ...extra,
});
const IDX = "https://pypi.zqcorp.dev/simple";

beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-small-")));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
});
afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

describe("review 5: the surviving mutants", () => {
  it("X03: a private --index-url in an include wins over a public one at the top", () => {
    write(project, { "requirements.txt": "--index-url https://pypi.org/simple\n-r base.txt\nzqxpy-core==1.0.0\n", "base.txt": `--index-url ${IDX}\nsix==1.16.0\n` });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).index).toBe(IDX);
    const source = resolvePython(project);
    expect(source.registryWide?.[0]?.registry).toBe(IDX);
  });

  it("X03: and a private one at the top is kept over a public one in an include", () => {
    write(project, { "requirements.txt": `--index-url ${IDX}\n-r base.txt\n`, "base.txt": "--index-url https://pypi.org/simple\n" });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).index).toBe(IDX);
  });

  it("X12: .yarnrc.yml is read with Yarn's current expansion (nested defaults), and the answer names the registry", () => {
    write(project, { ".yarnrc.yml": 'npmRegistryServer: "${ZQ_A:-${ZQ_B:-https://npm.zqcorp.dev/}}"\n' });
    const why = PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false);
    expect(why).toMatch(/^npm installs it from https:\/\/npm\.zqcorp\.dev \(/);
  });
});

describe("review 5: requirements includes as pip names them", () => {
  it('-r "base reqs.txt": the quoted path is one file, read for its options and its pins', () => {
    write(project, { "requirements.txt": '-r "base reqs.txt"\nzqxpy-core==1.0.0\n', "base reqs.txt": `--index-url ${IDX}\nzqxpy-dep==2.0.0\n` });
    const options = requirementIndexOptions(path.join(project, "requirements.txt"), project);
    expect(options.index).toBe(IDX);
    expect(options.unread).toEqual([]);
    expect(resolvePython(project).instances.map((i) => i.name).sort()).toEqual(["zqxpy-core", "zqxpy-dep"]);
  });

  it("-r file:./base.txt: read as the path the file: URL names", () => {
    write(project, { "requirements.txt": "-r file:./base.txt\nzqxpy-core==1.0.0\n", "base.txt": `--index-url ${IDX}\n` });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).index).toBe(IDX);
  });

  it("-r file:./missing.txt: not read, and the reason says it is a file: URL pip opens from the folder it runs in", () => {
    write(project, { "requirements.txt": "-r file:./missing.txt\nzqxpy-core==1.0.0\n" });
    const options = requirementIndexOptions(path.join(project, "requirements.txt"), project);
    expect(options.unread).toHaveLength(1);
    expect(options.unread[0].why).toMatch(/as a file: URL, which was not found there \(pip opens it from the folder it runs in\)/);
  });

  it("B12: on a case-sensitive folder, -r Base.txt and -r base.txt are two files, both read", (t) => {
    const dir = path.join(scratch, "cs");
    fs.mkdirSync(dir, { recursive: true });
    if (process.platform === "win32") {
      try {
        execFileSync("fsutil.exe", ["file", "setCaseSensitiveInfo", dir, "enable"], { stdio: "ignore" });
      } catch {
        t.skip();
      }
    }
    fs.writeFileSync(path.join(dir, "Base.txt"), "six==1.16.0\n");
    fs.writeFileSync(path.join(dir, "base.txt"), `--index-url ${IDX}\n`);
    // A case-insensitive folder holds one file: this layout cannot be made there.
    if (fs.readFileSync(path.join(dir, "Base.txt"), "utf8") !== "six==1.16.0\n") t.skip();
    fs.writeFileSync(path.join(dir, "requirements.txt"), "-r Base.txt\n-r base.txt\nzqxpy-core==1.0.0\n");
    expect(requirementIndexOptions(path.join(dir, "requirements.txt"), dir).index).toBe(IDX);
  });
});

describe("review 5: a variable not set here is named; one set to the public registry is said", () => {
  it("${X?} with X unset: npm is private, and the reason names X", () => {
    write(project, { ".npmrc": "registry=${ZQ_UNSET_REG?}\n" });
    const why = PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false);
    expect(why).toMatch(/ZQ_UNSET_REG is not set in the environment this server was started in/);
  });

  it("pnpm's ${X:-default} with X unset: npm is private (npm reads no URL there), and the reason names X", () => {
    write(project, { ".npmrc": "registry=${ZQ_UNSET_REG:-https://registry.npmjs.org/}\n" });
    const why = PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false);
    expect(why).toMatch(/ZQ_UNSET_REG is not set in the environment this server was started in/);
  });

  it("a variable set here to the public registry: public, and the note says it was read from this server's environment", () => {
    write(project, { ".npmrc": "registry=${ZQ_PUB_REG}\n" });
    const rules = PrivatePackageRules.read([project], envOf({ ZQ_PUB_REG: "https://registry.npmjs.org/" }));
    expect(rules.ecosystemWide("npm", project, false)).toBeNull();
    expect(rules.envRegistryNote()).toBe(`The npm registry setting in ${path.join(project, ".npmrc")} was read as the public registry from ZQ_PUB_REG, as set in this server's environment; an install that runs with another value of it may use another registry.`);
    expect(PrivatePackageRules.read([project], envOf({ ZQ_PUB_REG: "https://registry.npmjs.org/" })).fingerprint()).toBe(rules.fingerprint());
  });

  it("a registry written plainly says nothing about the environment", () => {
    write(project, { ".npmrc": "registry=https://registry.npmjs.org/\n" });
    expect(PrivatePackageRules.read([project], envOf()).envRegistryNote()).toBeNull();
  });
});

describe("review 5, B3: files an .npmrc names are read, a network path never", () => {
  it("userconfig= in the project's .npmrc, relative to the project", () => {
    write(scratch, { "corp/npmrc": "registry=https://npm.zqcorp.dev/\n" });
    write(project, { ".npmrc": "userconfig=../corp/npmrc\n" });
    expect(PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false)).toContain(path.join(scratch, "corp", "npmrc"));
  });

  it("a chain: userconfig= in a file userconfig= names", () => {
    write(scratch, { "corp/a": "userconfig=../corp/b\n", "corp/b": "registry=https://npm.zqcorp.dev/\n" });
    write(project, { ".npmrc": "userconfig=../corp/a\n" });
    expect(PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false)).toContain("npm.zqcorp.dev");
  });

  it("prefix= in the user's .npmrc: <prefix>/etc/npmrc", () => {
    write(scratch, { "pfx/etc/npmrc": "registry=https://npm.zqcorp.dev/\n" });
    write(home, { ".npmrc": `prefix=${path.join(scratch, "pfx")}\n` });
    expect(PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false)).toContain(path.join(scratch, "pfx", "etc", "npmrc"));
  });

  it("userconfig= naming a network path: never opened, and npm is private with a reason that says so", () => {
    // ini reads `\\` as one backslash, so this line names the network path \\127.0.0.1\zqshare\npmrc to npm.
    // The host is this machine: were the path ever opened (a mutant of the check), no name would leave it.
    write(project, { ".npmrc": "userconfig=\\\\\\\\127.0.0.1\\\\zqshare\\\\npmrc\n" });
    expect(PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false)).toMatch(/names a network path, which this server never opens/);
    write(project, { ".npmrc": "userconfig=//127.0.0.1/zqshare/npmrc\n" });
    expect(PrivatePackageRules.read([project], envOf()).ecosystemWide("npm", project, false)).toMatch(/names a network path, which this server never opens/);
  });

  it("a file an .npmrc names is watched: created later, the rules are stale", () => {
    write(project, { ".npmrc": "userconfig=../corp/late\n" });
    const rules = PrivatePackageRules.read([project], envOf());
    expect(rules.ecosystemWide("npm", project, false)).toBeNull();
    write(scratch, { "corp/late": "registry=https://npm.zqcorp.dev/\n" });
    expect(rules.stale(envOf())).toBe(true);
    expect(rules.reread(envOf()).ecosystemWide("npm", project, false)).toContain("npm.zqcorp.dev");
  });
});
