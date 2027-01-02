// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, S6 (2026-12-21): the pnpm lesson, as a fixture. A launcher puts its own settings into the
 * environment of what it starts: `pnpm test` exported `npm_config__jsr_registry=https://npm.jsr.io/`, the
 * last round's net read it as the default registry, and every npm package of every project was NOT CHECKED
 * (1,452 tests failed on CI); `pnpm run` exports its OWN rc as npm_config_globalconfig, and npm's global
 * npmrc was no longer read (B3). The variables below are what each common launcher gave a child process, as
 * the reviewer dumped them on 2026-12-20 (npm 10.9.2, pnpm 10.34.6, Yarn 1.22.22 and 4.9.1, Bun 1.3.14,
 * corepack, uv 0.6.8, Poetry, Hatch), with this machine's folders replaced by the test's own.
 *
 * For each launcher: a plain public npm + PyPI project stays public; a private default registry in a file
 * (the project's .npmrc, npm's global npmrc, the user's pip.ini) still makes that ecosystem private.
 * No request is made. Made-up hosts carry `zq`.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-launch-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

/** Placeholders: <proj>, <home>, <appdata>, <localappdata>, <node> (node's folder), <pnpm>, <yarn> (a launcher's own folder). */
type Fixture = Record<string, string>;
const NPM_RUN: Fixture = {
  INIT_CWD: "<proj>",
  NPM_CLI_JS: "<node>/node_modules/npm/bin/npm-cli.js",
  npm_command: "run-script",
  npm_config_cache: "<localappdata>/npm-cache",
  npm_config_globalconfig: "<appdata>/npm/etc/npmrc",
  npm_config_global_prefix: "<appdata>/npm",
  npm_config_init_module: "<home>/.npm-init.js",
  npm_config_local_prefix: "<proj>",
  npm_config_node_gyp: "<node>/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js",
  npm_config_noproxy: "",
  npm_config_npm_version: "10.9.2",
  npm_config_prefix: "<appdata>/npm",
  npm_config_userconfig: "<home>/.npmrc",
  npm_config_user_agent: "npm/10.9.2 node/v22.16.0 win32 x64 workspaces/false",
  npm_execpath: "<node>/node_modules/npm/bin/npm-cli.js",
  npm_lifecycle_event: "start",
  npm_node_execpath: "<node>/node",
  npm_package_json: "<proj>/package.json",
  npm_package_name: "proj",
  npm_package_version: "1.0.0",
};
const PNPM_RUN: Fixture = {
  INIT_CWD: "<proj>",
  npm_command: "run-script",
  npm_config_frozen_lockfile: "",
  npm_config_globalconfig: "<home>/.config/pnpm/rc",
  npm_config_node_gyp: "<pnpm>/dist/node_modules/node-gyp/bin/node-gyp.js",
  npm_config_npm_globalconfig: "<node>/etc/npmrc",
  npm_config_registry: "https://registry.npmjs.org/",
  npm_config_user_agent: "pnpm/10.34.6 npm/? node/v22.16.0 win32 x64",
  npm_config_verify_deps_before_run: "false",
  npm_config__jsr_registry: "https://npm.jsr.io/",
  npm_execpath: "<pnpm>/bin/pnpm.cjs",
  pnpm_config_verify_deps_before_run: "false",
  PNPM_SCRIPT_SRC_DIR: "<proj>",
};
const YARN1_RUN: Fixture = {
  npm_config_argv: '{"remain":[],"cooked":["run","start"],"original":["run","start"]}',
  npm_config_bin_links: "true",
  npm_config_enable_telemetry: "0",
  npm_config_ignore_optional: "",
  npm_config_ignore_path: "1",
  npm_config_init_license: "MIT",
  npm_config_init_version: "1.0.0",
  npm_config_registry: "https://registry.yarnpkg.com",
  npm_config_save_prefix: "^",
  npm_config_strict_ssl: "true",
  npm_config_user_agent: "yarn/1.22.22 npm/? node/v22.16.0 win32 x64",
  npm_config_version_git_message: "v%s",
  npm_config_version_tag_prefix: "v",
  npm_execpath: "<yarn>/bin/yarn.js",
  YARN_ENABLE_TELEMETRY: "0",
  YARN_IGNORE_PATH: "1",
  YARN_WRAP_OUTPUT: "false",
};
const LAUNCHERS: Record<string, Fixture> = {
  "npm run": NPM_RUN,
  "npx -y": { ...NPM_RUN, npm_command: "exec", npm_config_yes: "true", npm_lifecycle_event: "npx", NPX_CLI_JS: "<node>/node_modules/npm/bin/npx-cli.js" },
  "pnpm run": PNPM_RUN,
  "pnpm test (CI's launcher)": { ...PNPM_RUN, npm_lifecycle_event: "test" },
  "pnpm exec": { npm_command: "exec", npm_config_user_agent: "pnpm/10.34.6 npm/? node/v22.16.0 win32 x64", npm_config_verify_deps_before_run: "false", pnpm_config_verify_deps_before_run: "false", PNPM_PACKAGE_NAME: "proj" },
  "pnpm dlx": { npm_config_user_agent: "pnpm/10.34.6 npm/? node/v22.16.0 win32 x64" },
  "corepack pnpm run": { ...PNPM_RUN, COREPACK_ROOT: "<node>/node_modules/corepack", COREPACK_ENABLE_STRICT: "0" },
  "yarn 1 run": YARN1_RUN,
  "yarn 1 run, scopes in the project's .npmrc (GitHub Packages)": {
    ...YARN1_RUN,
    npm_config__octo_org_registry: "https://npm.pkg.github.com/",
    npm_config__my_dotted_scope_registry: "https://npm.pkg.github.com/",
    npm_config___registry: "https://registry.yarnpkg.com",
    npm_config_registry_supports_time_field: "true",
    npm_config_replace_registry_host: "never",
    npm_config_node_linker: "hoisted",
    npm_config_electron_mirror: "https://npmmirror.com/mirrors/electron/",
  },
  "yarn 4 run": { BERRY_BIN_FOLDER: "<yarn>", npm_config_user_agent: "yarn/4.9.1 npm/? node/v22.16.0 win32 x64", npm_execpath: "<yarn>/yarn", PROJECT_CWD: "<proj>", YARN_ENABLE_TELEMETRY: "0" },
  "corepack yarn 4": { BERRY_BIN_FOLDER: "<yarn>", COREPACK_ROOT: "<node>/node_modules/corepack", INIT_CWD: "<proj>", npm_config_user_agent: "yarn/4.9.1 npm/? node/v22.16.0 win32 x64", npm_execpath: "<yarn>/yarn", YARN_ENABLE_TELEMETRY: "0" },
  "bun run": { npm_command: "run-script", npm_config_local_prefix: "<proj>", npm_config_user_agent: "bun/1.3.14 npm/? node/v24.3.0 win32 x64", npm_execpath: "<yarn>/bun.exe", npm_lifecycle_event: "start", npm_package_name: "proj" },
  "bun x": { npm_command: "exec", npm_config_local_prefix: "<proj>", npm_config_user_agent: "bun/1.3.14 npm/? node/v24.3.0 win32 x64", npm_execpath: "<yarn>/bun.exe", npm_lifecycle_event: "bunx" },
  "uv run": { UV_RUN_RECURSION_DEPTH: "1" },
  "poetry run": { POETRY_VIRTUALENVS_IN_PROJECT: "true", VIRTUAL_ENV: "<proj>/.venv" },
  "hatch run": { HATCH_ENV_ACTIVE: "default", VIRTUAL_ENV: "<home>/hatch/env/virtual/proj/default" },
};

let n = 0;
/** A project (public npm and PyPI dependencies), a home, node's folder; the launcher's variables on top of the base ones. */
function setup(fixture: Fixture, files: Record<string, string> = {}): { dir: string; env: NodeJS.ProcessEnv; at: (p: string) => string } {
  const base = path.join(scratch, `c${n++}`);
  const dirs = { proj: path.join(base, "proj"), home: path.join(base, "home"), appdata: path.join(base, "home", "AppData", "Roaming"), localappdata: path.join(base, "home", "AppData", "Local"), node: path.join(base, "node"), pnpm: path.join(base, "pnpm"), yarn: path.join(base, "yarn") };
  for (const d of Object.values(dirs)) fs.mkdirSync(d, { recursive: true });
  const at = (p: string) => path.normalize(p.replace(/<(\w+)>/g, (_, k: string) => dirs[k as keyof typeof dirs] ?? `<${k}>`));
  const project = { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3" } }), "requirements.txt": "six==1.16.0\n", ...files };
  for (const [f, t] of Object.entries(project)) {
    fs.mkdirSync(path.dirname(at(`<proj>/${f}`)), { recursive: true });
    fs.writeFileSync(at(`<proj>/${f}`), t);
  }
  const env: NodeJS.ProcessEnv = {
    HOME: dirs.home,
    USERPROFILE: dirs.home,
    APPDATA: dirs.appdata,
    LOCALAPPDATA: dirs.localappdata,
    XDG_CONFIG_DIRS: path.join(base, "none"),
    ProgramData: path.join(base, "pd"),
    CARGO_HOME: path.join(dirs.home, ".cargo"),
    GOENV: "off",
    UV_NO_CONFIG: "1",
  };
  for (const [k, v] of Object.entries(fixture)) env[k] = v.includes("<") && !v.startsWith("{") ? at(v) : v;
  return { dir: dirs.proj, env, at };
}

const write = (file: string, text: string) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
};

describe("review 8, S6: every common launcher's environment", () => {
  for (const [launcher, fixture] of Object.entries(LAUNCHERS)) {
    it(`${launcher}: a plain public npm + PyPI project stays public`, () => {
      const { dir, env } = setup(fixture);
      const rules = PrivatePackageRules.read([dir], env);
      expect(rules.ecosystemWide("npm", dir, false), "npm").toBeNull();
      expect(rules.ecosystemWide("PyPI", dir, false), "PyPI").toBeNull();
      expect(rules.reasonFor("npm", "ms")).toBeNull();
      // A scope the launcher exports (JSR, GitHub Packages) covers its own names only, never the default registry.
      expect(rules.reasonFor("npm", "left-pad")).toBeNull();
    });
    it(`${launcher}: a private registry in the project's .npmrc makes npm private`, () => {
      const { dir, env } = setup(fixture, { ".npmrc": "registry=https://npm.zqcorp.dev/\n" });
      expect(PrivatePackageRules.read([dir], env).ecosystemWide("npm", dir, false)).toMatch(/npm\.zqcorp\.dev/);
    });
    it(`${launcher}: a private registry in npm's own global npmrc makes npm private, whatever the launcher exported as npm_config_globalconfig`, () => {
      const { dir, env, at } = setup(fixture);
      // npm's own global npmrc is <prefix>/etc/npmrc. On Windows the prefix is %APPDATA%\npm; elsewhere it is
      // node's own, outside any scratch folder, unless PREFIX names one (npm takes PREFIX as it is). The Windows
      // path alone was written here, and every Linux and macOS leg of CI read nothing (2026-12-21).
      if (process.platform === "win32") write(at("<appdata>/npm/etc/npmrc"), "registry=https://npm.zqcorp.dev/\n");
      else {
        env.PREFIX = at("<home>/npm-prefix");
        write(at("<home>/npm-prefix/etc/npmrc"), "registry=https://npm.zqcorp.dev/\n");
      }
      expect(PrivatePackageRules.read([dir], env).ecosystemWide("npm", dir, false)).toMatch(/npm\.zqcorp\.dev/);
    });
    it(`${launcher}: a private index in the user's pip.ini makes PyPI private`, () => {
      const { dir, env, at } = setup(fixture);
      write(at("<appdata>/pip/pip.ini"), "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n");
      expect(PrivatePackageRules.read([dir], env).ecosystemWide("PyPI", dir, false)).toMatch(/pypi\.zqcorp\.dev/);
    });
  }
  it("poetry run's virtualenv (VIRTUAL_ENV) with a private pip.ini: PyPI private", () => {
    const { dir, env, at } = setup(LAUNCHERS["poetry run"], { ".venv/pyvenv.cfg": "home = /usr/bin\n" });
    write(at("<proj>/.venv/pip.ini"), "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n");
    expect(PrivatePackageRules.read([dir], env).ecosystemWide("PyPI", dir, false)).toMatch(/pypi\.zqcorp\.dev/);
  });
});
