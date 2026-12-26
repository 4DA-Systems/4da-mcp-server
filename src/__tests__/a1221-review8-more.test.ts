// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8 (privacy, 2026-12-20): further layouts the real tool reads and the rules do not, and a reason that
 * shows nothing.
 *
 * Before the fix (b0d01ff and 3ed8640; 6.7.2 for the builtin config): every test here failed. npm's builtin
 * npmrc and the prefix it sets were never read, pnpm's own rc in npm_config_globalconfig replaced npm's
 * global file, YARN_RC_FILENAME with a slash fell back to `.yarnrc.yml`, a requirements line `${NAME}` was no
 * option at all, and PIP_FIND_LINKS=<folder> answered "pip may install it from  (". Renamed from the
 * reviewer's zz-review8-more.test.ts (2026-12-21, review 8's fix round); the builtin-config case is now run
 * in the layout of the platform it runs on (CI runs Linux and macOS too).
 *
 * - npm 10.9.2 reads its builtin config (`<npm>/npmrc`): a `registry=` there, and its `prefix=`, which moves the
 *   global config to `<prefix>/etc/npmrc` (Homebrew and distribution packages of Node set that prefix). The
 *   rules read neither: npmGlobalConfigFiles guesses the prefix from APPDATA and process.execPath.
 * - Yarn 4.9.1 reads `YARN_RC_FILENAME=cfg/yarnrc.yml` (a path under each folder); the rules fall back to
 *   `.yarnrc.yml` for any name with a slash.
 * - pip 25.0.1 expands `${NAME}` before it parses a line: a line `${ZQIDXOPT}` with
 *   ZQIDXOPT="--index-url <private>" sets the index ("Looking in indexes: http://127.0.0.1:9/zq/simple").
 * - PIP_FIND_LINKS naming a local folder answers "pip may install it from  (...)": the host of a file: URL is "".
 */
import { afterAll, afterEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { npmGlobalConfigFiles } from "../live/private-configs.js";
import { requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r8-more-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

describe("review 8: npm's builtin config", () => {
  // The layout npm ships in on the platform the test runs on: Windows `<node dir>\node_modules\npm\npmrc`
  // beside node.exe; elsewhere `<prefix>/lib/node_modules/npm/npmrc` for `<prefix>/bin/node`. (The reviewer's
  // case wrote the Windows layout and passed `win32`, which reads a path no POSIX file system resolves.)
  it("the prefix npm's builtin npmrc sets is where the global npmrc is read from", () => {
    const win = process.platform === "win32";
    const nodeDir = win ? path.join(scratch, "node") : path.join(scratch, "node", "bin");
    const npmDir = win ? path.join(nodeDir, "node_modules", "npm") : path.join(scratch, "node", "lib", "node_modules", "npm");
    const prefix = path.join(scratch, "npm-global");
    fs.mkdirSync(npmDir, { recursive: true });
    fs.writeFileSync(path.join(npmDir, "npmrc"), `prefix=${prefix}\n`);
    const files = npmGlobalConfigFiles({ APPDATA: path.join(scratch, "appdata") }, process.platform, path.join(nodeDir, win ? "node.exe" : "node")).map((f) => path.resolve(f));
    expect(files).toContain(path.resolve(prefix, "etc", "npmrc"));
  });
});

describe("review 8: a server started by `pnpm run` (pnpm 10.34.6 exports its OWN rc as npm_config_globalconfig)", () => {
  // pnpm run exported npm_config_globalconfig=<home>\.config\pnpm\rc, npm_config_npm_globalconfig=<node dir>\etc\npmrc and
  // npm_config_registry=https://registry.npmjs.org/ (pnpm does not read npm's global npmrc). npmGlobalConfigFiles takes the
  // variable as npm's global file and drops %APPDATA%\npm\etc\npmrc, where `npm config set -g registry` writes. Masked on
  // b0d01ff by the npm_config__jsr_registry fault (3ed8640 fixes that); with it fixed, npm reads as public here.
  it("npm's own global npmrc is still read, and its private registry makes npm private", () => {
    const base = path.join(scratch, "pnpmrun");
    const dir = path.join(base, "proj");
    const home = path.join(base, "home");
    const appdata = path.join(home, "AppData", "Roaming");
    fs.mkdirSync(dir, { recursive: true });
    // npm's own global npmrc: %APPDATA%\npm\etc\npmrc on Windows; elsewhere <prefix>/etc/npmrc, the prefix
    // given here by PREFIX (node's own prefix is outside the scratch folder).
    const prefix = process.platform === "win32" ? path.join(appdata, "npm") : path.join(home, "npm-prefix");
    fs.mkdirSync(path.join(prefix, "etc"), { recursive: true });
    fs.mkdirSync(path.join(home, ".config", "pnpm"), { recursive: true });
    fs.writeFileSync(path.join(prefix, "etc", "npmrc"), "registry=https://npm.zqcorp.dev/\n");
    const env = {
      ...(process.platform === "win32" ? {} : { PREFIX: prefix }),
      HOME: home,
      USERPROFILE: home,
      APPDATA: appdata,
      LOCALAPPDATA: path.join(home, "AppData", "Local"),
      npm_config_globalconfig: path.join(home, ".config", "pnpm", "rc"),
      npm_config_npm_globalconfig: path.join(scratch, "node", "etc", "npmrc"),
      npm_config_registry: "https://registry.npmjs.org/",
      npm_config_user_agent: "pnpm/10.34.6 npm/? node/v22.16.0 win32 x64",
    };
    expect(PrivatePackageRules.read([dir], env).ecosystemWide("npm", dir, false)).not.toBeNull();
  });
});

describe("review 8: YARN_RC_FILENAME naming a file in a sub-folder", () => {
  it("is read where Yarn reads it (Yarn 4.9.1: cfg/yarnrc.yml under the project)", () => {
    const dir = path.join(scratch, "rcname", "proj");
    const home = path.join(scratch, "rcname", "home");
    fs.mkdirSync(path.join(dir, "cfg"), { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    fs.writeFileSync(path.join(dir, "cfg", "yarnrc.yml"), 'npmRegistryServer: "https://npm.zqcorp.dev/"\n');
    const env = { HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home, YARN_RC_FILENAME: "cfg/yarnrc.yml" };
    expect(PrivatePackageRules.read([dir], env).ecosystemWide("npm", dir, false)).not.toBeNull();
  });
});

describe("review 8: a requirements line pip expands into options", () => {
  afterEach(() => {
    delete process.env.ZQIDXOPT;
  });
  it("`${ZQIDXOPT}` set to `--index-url <private>` in this environment sets the index", () => {
    const dir = path.join(scratch, "envline");
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "requirements.txt"), "${ZQIDXOPT}\nzqxpy-core==1.0.0\n");
    process.env.ZQIDXOPT = "--index-url https://pypi.zqcorp.dev/simple";
    const options = requirementIndexOptions(path.join(dir, "requirements.txt"), dir);
    expect(options.index ?? options.unread[0]?.include ?? null).not.toBeNull();
  });
});

describe("review 8: a local find-links folder from the environment is named as one", () => {
  it("PIP_FIND_LINKS=<local folder> never answers with an empty location", () => {
    const dir = path.join(scratch, "fl", "proj");
    const home = path.join(scratch, "fl", "home");
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    const reason = PrivatePackageRules.read([dir], { HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home, PIP_FIND_LINKS: path.join(home, "wheels") }).ecosystemWide("PyPI", dir, false);
    expect(reason).not.toBeNull();
    expect(reason).not.toMatch(/install it from  \(/);
  });
});
