// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, S4 (2026-12-21): the files and variables each package manager really reads.
 *
 * - pip: `pip.ini` / `pip.conf` of every virtual environment of the project (a child folder holding
 *   `pyvenv.cfg` or `conda-meta`, of a scanned folder or one above it), whatever VIRTUAL_ENV says (B1).
 * - Home folders: HOME and USERPROFILE both wherever a home is read, CARGO_HOME defaulting under each (B6).
 * - npm: npm_config_globalconfig is an ADDITIONAL file (pnpm sets it to its own rc: B3), with
 *   npm_config_npm_globalconfig; npm's builtin config beside the npm that belongs to this node, its
 *   `registry=` and its `prefix=` (B4), and the npm that started the server (npm_execpath).
 * - Yarn: every spelling of its variables Yarn 2+ reads (camel-cased at `-`, `_`, `.`), and YARN_RC_FILENAME
 *   holding a path (B8).
 * - pip.ini keys as pip normalises them (`--index-url`, `INDEX_URL`), and a requirements line expanded for
 *   `${NAME}` before its options are read, as pip does (B8); a value that came from the environment is shown
 *   by its host only.
 *
 * Before the fix every private case here read as public (the rules sent the names). No request is made.
 * Made-up hosts carry `zq`.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules, virtualenvConfigFiles } from "../live/private-packages.js";
import { cargoHomes, homeDirs, npmBuiltinConfigFiles, npmGlobalConfigFiles, yarnSettingName } from "../live/private-configs.js";
import { contentIndexOptions, indexOptions } from "../live/lockfile-parsers-pygo.js";
import { EnvExpanded, type Located } from "../live/env-text.js";

const PRIVATE = "https://npm.zqcorp.dev/";
const INDEX = "https://pypi.zqcorp.dev/simple";
const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-files-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

let n = 0;
interface Layout {
  dir: string;
  home: string;
  profile: string;
  env: NodeJS.ProcessEnv;
}
/** A project folder, a HOME and (`split`) a different USERPROFILE; files under each. */
function layout(files: Record<string, string>, opts: { home?: Record<string, string>; profile?: Record<string, string>; env?: Record<string, string>; split?: boolean } = {}): Layout {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  const profile = opts.split ? path.join(base, "profile") : home;
  for (const [root, set] of [[dir, files], [home, opts.home ?? {}], [profile, opts.profile ?? {}]] as const) {
    fs.mkdirSync(root, { recursive: true });
    for (const [f, t] of Object.entries(set)) {
      fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      fs.writeFileSync(path.join(root, f), t);
    }
  }
  const env: NodeJS.ProcessEnv = { HOME: home, USERPROFILE: profile, APPDATA: path.join(base, "appdata"), LOCALAPPDATA: path.join(base, "localappdata"), XDG_CONFIG_DIRS: path.join(base, "none"), ProgramData: path.join(base, "pd"), GOENV: "off", UV_NO_CONFIG: "1", ...(opts.env ?? {}) };
  return { dir, home, profile, env };
}
const wide = (eco: string, l: Layout) => PrivatePackageRules.read([l.dir], l.env).ecosystemWide(eco, l.dir, false);

describe("pip reads the pip.ini of every virtual environment of the project, activated or not (B1)", () => {
  for (const [name, files] of [
    ["a .venv (python -m venv, uv)", { ".venv/pyvenv.cfg": "home = /usr/bin\n", ".venv/pip.conf": `[global]\nindex-url = ${INDEX}\n` }],
    ["a venv with pip.ini (Windows)", { "venv/pyvenv.cfg": "home = C:\\Python313\n", "venv/pip.ini": `[global]\nindex-url = ${INDEX}\n` }],
    ["a virtualenv under any name", { "py313-tools/pyvenv.cfg": "home = /usr/bin\n", "py313-tools/pip.conf": `[install]\nextra-index-url = ${INDEX}\n` }],
    ["a conda environment (conda-meta)", { "env/conda-meta/history": "", "env/pip.conf": `[global]\nindex-url = ${INDEX}\n` }],
  ] as const) {
    it(`${name}: private, and the reason names the file`, () => {
      const l = layout({ "requirements.txt": "six==1.16.0\n", ...files });
      expect(wide("PyPI", l)).toContain(l.dir);
    });
  }
  it("a virtualenv beside the project (a child of the folder above it)", () => {
    const l = layout({ "requirements.txt": "six==1.16.0\n" });
    const sibling = path.join(path.dirname(l.dir), "shared-venv");
    fs.mkdirSync(sibling, { recursive: true });
    fs.writeFileSync(path.join(sibling, "pyvenv.cfg"), "home = /usr/bin\n");
    fs.writeFileSync(path.join(sibling, "pip.conf"), `[global]\nindex-url = ${INDEX}\n`);
    expect(wide("PyPI", l)).toContain(sibling);
  });
  it("a virtualenv created beside the project after the rules were read is read at the next reading (what a folder above holds is kept only while it is unchanged)", () => {
    const l = layout({ "requirements.txt": "six==1.16.0\n" });
    expect(wide("PyPI", l)).toBeNull();
    const sibling = path.join(path.dirname(l.dir), "later-venv");
    fs.mkdirSync(sibling, { recursive: true });
    fs.writeFileSync(path.join(sibling, "pyvenv.cfg"), "home = /usr/bin\n");
    fs.writeFileSync(path.join(sibling, "pip.conf"), `[global]\nindex-url = ${INDEX}\n`);
    expect(wide("PyPI", l)).toContain(sibling);
  });
  it("a folder that is no virtual environment is not read for a pip.ini (a stray pip.conf in a sub-folder stays public)", () => {
    const l = layout({ "requirements.txt": "six==1.16.0\n", "docs/pip.conf": `[global]\nindex-url = ${INDEX}\n` });
    expect(wide("PyPI", l)).toBeNull();
  });
  it("the conventional names are looked at whatever the folder holds", () => {
    const l = layout({ ".venv/pyvenv.cfg": "x\n" });
    expect(virtualenvConfigFiles([], [l.dir]).map((f) => path.basename(path.dirname(f)))).toContain(".venv");
  });
  it("a public index in a virtualenv's pip.ini is public", () => {
    const l = layout({ "requirements.txt": "six==1.16.0\n", ".venv/pyvenv.cfg": "x\n", ".venv/pip.ini": "[global]\nindex-url = https://pypi.org/simple\n" });
    expect(wide("PyPI", l)).toBeNull();
  });
});

describe("HOME and USERPROFILE both, wherever a home is read (B6: Yarn, pnpm and cargo read USERPROFILE on Windows)", () => {
  // Portable: every home is read on every platform (reading a file a tool would not read only adds a private setting).
  for (const [eco, file, text] of [
    ["npm", ".npmrc", `registry=${PRIVATE}\n`],
    ["npm", ".yarnrc.yml", `npmRegistryServer: "${PRIVATE}"\n`],
    ["npm", ".yarnrc", `registry "${PRIVATE}"\n`],
    ["npm", ".config/pnpm/rc", `registry=${PRIVATE}\n`],
    ["npm", ".bunfig.toml", `[install]\nregistry = "${PRIVATE}"\n`],
    ["PyPI", "pip/pip.ini", `[global]\nindex-url = ${INDEX}\n`],
    ["PyPI", ".config/pip/pip.conf", `[global]\nindex-url = ${INDEX}\n`],
    ["PyPI", ".config/uv/uv.toml", `index-url = "${INDEX}"\n`],
    ["crates.io", ".cargo/config.toml", `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "sparse+${PRIVATE}"\n`],
  ] as const) {
    it(`${file} in USERPROFILE, HOME elsewhere: ${eco} private`, () => {
      const l = layout({}, { split: true, profile: { [file]: text }, env: { UV_NO_CONFIG: "" } });
      expect(wide(eco, l)).toContain(l.profile);
    });
    it(`${file} in HOME, USERPROFILE elsewhere: ${eco} private`, () => {
      const l = layout({}, { split: true, home: { [file]: text }, env: { UV_NO_CONFIG: "" } });
      expect(wide(eco, l)).toContain(l.home);
    });
  }
  it("homeDirs and cargoHomes name both; CARGO_HOME, when set, alone", () => {
    expect(homeDirs({ HOME: "/h", USERPROFILE: "/p" })).toEqual(["/h", "/p"]);
    expect(homeDirs({ HOME: "/h", USERPROFILE: "/h" })).toEqual(["/h"]);
    expect(cargoHomes({ HOME: "/h", USERPROFILE: "/p" }).map((d) => path.basename(d))).toEqual([".cargo", ".cargo"]);
    expect(cargoHomes({ HOME: "/h", USERPROFILE: "/p", CARGO_HOME: "/c" })).toEqual(["/c"]);
  });
});

describe("npm's global and builtin configuration (B3, B4)", () => {
  it("npm_config_globalconfig naming pnpm's rc: npm's own global npmrc is still read (an additional file, never the only one)", () => {
    const l = layout({});
    // npm's own global npmrc: %APPDATA%\npm\etc\npmrc on Windows; elsewhere <prefix>/etc/npmrc, the prefix
    // given here by PREFIX (node's own prefix is outside the scratch folder).
    const prefix = process.platform === "win32" ? path.join(l.env.APPDATA as string, "npm") : path.join(l.home, "npm-prefix");
    const own = path.join(prefix, "etc", "npmrc");
    fs.mkdirSync(path.dirname(own), { recursive: true });
    fs.writeFileSync(own, `registry=${PRIVATE}\n`);
    const env = { ...l.env, ...(process.platform === "win32" ? {} : { PREFIX: prefix }), npm_config_globalconfig: path.join(l.home, ".config", "pnpm", "rc") };
    expect(wide("npm", { ...l, env })).toContain(own);
  });
  it("with npm_config_globalconfig set, npm's default global prefixes are still read (a node with no builtin npmrc to name them)", () => {
    const base = path.join(scratch, `bare-node${n++}`);
    const win = process.platform === "win32";
    const execPath = win ? path.join(base, "node.exe") : path.join(base, "bin", "node");
    const appdata = path.join(base, "appdata");
    const files = npmGlobalConfigFiles({ APPDATA: appdata, npm_config_globalconfig: path.join(base, "pnpm-rc") }, process.platform, execPath);
    expect(files).toContain(path.join(base, "pnpm-rc"));
    expect(files).toContain(win ? path.join(appdata, "npm", "etc", "npmrc") : path.join(base, "etc", "npmrc"));
  });
  it("the file npm_config_globalconfig names is read too, and so is npm_config_npm_globalconfig's", () => {
    for (const key of ["npm_config_globalconfig", "npm_config_npm_globalconfig", "NPM_CONFIG_NPM_GLOBALCONFIG"]) {
      const l = layout({}, { home: { "corp/npmrc": `registry=${PRIVATE}\n` } });
      expect(wide("npm", { ...l, env: { ...l.env, [key]: path.join(l.home, "corp", "npmrc") } }), key).toContain(path.join(l.home, "corp", "npmrc"));
    }
  });
  it("npm's builtin npmrc of this platform's layout: its registry= makes npm private, its prefix= moves the global npmrc", () => {
    const win = process.platform === "win32";
    const base = path.join(scratch, `node${n++}`);
    const execPath = win ? path.join(base, "node.exe") : path.join(base, "bin", "node");
    const npmDir = win ? path.join(base, "node_modules", "npm") : path.join(base, "lib", "node_modules", "npm");
    fs.mkdirSync(npmDir, { recursive: true });
    expect(npmBuiltinConfigFiles({}, process.platform, execPath)).toContain(path.join(npmDir, "npmrc"));
    const prefix = path.join(base, "global-prefix");
    fs.writeFileSync(path.join(npmDir, "npmrc"), `prefix=${prefix}\n`);
    expect(npmGlobalConfigFiles({}, process.platform, execPath)).toContain(path.join(prefix, "etc", "npmrc"));
  });
  it("the layouts npm ships in, as paths (Windows installer, POSIX tarballs and nvm, Homebrew, Debian, npm i -g npm, npm_execpath)", () => {
    expect(npmBuiltinConfigFiles({ APPDATA: "C:\\Users\\u\\AppData\\Roaming" }, "win32", "C:\\Program Files\\nodejs\\node.exe")).toEqual(
      expect.arrayContaining(["C:\\Program Files\\nodejs\\node_modules\\npm\\npmrc", "C:\\Users\\u\\AppData\\Roaming\\npm\\node_modules\\npm\\npmrc"]),
    );
    expect(npmBuiltinConfigFiles({}, "linux", "/home/u/.nvm/versions/node/v22.16.0/bin/node")).toEqual(expect.arrayContaining(["/home/u/.nvm/versions/node/v22.16.0/lib/node_modules/npm/npmrc", "/usr/share/nodejs/npm/npmrc"]));
    expect(npmBuiltinConfigFiles({}, "darwin", "/opt/homebrew/Cellar/node/23.3.0/bin/node")).toEqual(
      expect.arrayContaining(["/opt/homebrew/Cellar/node/23.3.0/libexec/lib/node_modules/npm/npmrc", "/opt/homebrew/lib/node_modules/npm/npmrc"]),
    );
    expect(npmBuiltinConfigFiles({ npm_execpath: "/opt/npm11/bin/npm-cli.js" }, "linux", "/usr/bin/node")).toContain("/opt/npm11/npmrc");
    expect(npmGlobalConfigFiles({}, "darwin", "/opt/homebrew/Cellar/node/23.3.0/bin/node")).toContain("/opt/homebrew/etc/npmrc");
  });
  it("a builtin npmrc whose prefix= names a variable not set here (the Windows installer's `prefix=${APPDATA}\\npm`) withholds nothing: npm's default global files are read anyway", () => {
    const l = layout({});
    const cli = path.join(scratch, `npm${n++}`, "bin", "npm-cli.js");
    fs.mkdirSync(path.dirname(cli), { recursive: true });
    fs.writeFileSync(path.join(path.dirname(path.dirname(cli)), "npmrc"), "prefix=${ZQ_UNSET_APPDATA}\\npm\n");
    expect(wide("npm", { ...l, env: { ...l.env, npm_execpath: cli } })).toBeNull();
  });
  it("a builtin npmrc's registry= (Fedora- or Homebrew-style packaging) makes npm private", () => {
    const l = layout({});
    const cli = path.join(scratch, `npm${n++}`, "bin", "npm-cli.js");
    fs.mkdirSync(path.dirname(cli), { recursive: true });
    fs.writeFileSync(path.join(path.dirname(path.dirname(cli)), "npmrc"), `registry=${PRIVATE}\n`);
    expect(wide("npm", { ...l, env: { ...l.env, npm_execpath: cli } })).toContain(path.join(path.dirname(path.dirname(cli)), "npmrc"));
  });
});

describe("Yarn's variables in every spelling Yarn 4 reads, and YARN_RC_FILENAME with a path (B8)", () => {
  for (const key of ["YARN_NPM_REGISTRY_SERVER", "YARN_NPM-REGISTRY-SERVER", "YARN_NPM__REGISTRY__SERVER", "YARN_NPM.REGISTRY.SERVER", "yarn_npm_registry_server", "Yarn_Npm-Registry.Server", "YARN_REGISTRY"]) {
    it(`${key}=<private>: npm private; =<public>: public`, () => {
      expect(wide("npm", layout({}, { env: { [key]: PRIVATE } }))).toContain(key);
      expect(wide("npm", layout({}, { env: { [key]: "https://registry.yarnpkg.com" } }))).toBeNull();
    });
  }
  it("YARN_REGISTRY and BUN_CONFIG_REGISTRY are read by the precise readers (\"installs\"), not left to the environment net (\"may install\")", () => {
    expect(wide("npm", layout({}, { env: { YARN_REGISTRY: PRIVATE } }))).toMatch(/^npm installs it from npm\.zqcorp\.dev \(YARN_REGISTRY, read from this server's environment\)/);
    expect(wide("npm", layout({}, { env: { bun_config_registry: PRIVATE } }))).toMatch(/^npm installs it from npm\.zqcorp\.dev \(bun_config_registry, read from this server's environment\)/);
  });
  it("yarnSettingName camel-cases as Yarn does", () => {
    expect(yarnSettingName("YARN_NPM-REGISTRY-SERVER")).toBe("npmRegistryServer");
    expect(yarnSettingName("YARN_NPM__SCOPES")).toBe("npmScopes");
    expect(yarnSettingName("YARN_NPM_PUBLISH_REGISTRY")).toBe("npmPublishRegistry");
    expect(yarnSettingName("NOT_YARN")).toBeNull();
  });
  it("YARN_NPM.SCOPES naming a private scope: that scope is private", () => {
    const l = layout({});
    const rules = PrivatePackageRules.read([l.dir], { ...l.env, "YARN_NPM.SCOPES": `{"zqcorp": {"npmRegistryServer": "${PRIVATE}"}}` });
    expect(rules.reasonFor("npm", "@zqcorp/ui")).toContain("YARN_NPM.SCOPES");
  });
  it("a publish registry in any spelling is not where dependencies come from (public)", () => {
    expect(wide("npm", layout({}, { env: { "YARN_NPM-PUBLISH-REGISTRY": PRIVATE } }))).toBeNull();
  });
  it("YARN_RC_FILENAME holding a relative path is read under the project folder; an absolute one as it is", () => {
    const rel = layout({ "cfg/yarnrc.yml": `npmRegistryServer: "${PRIVATE}"\n` }, { env: { YARN_RC_FILENAME: "cfg/yarnrc.yml" } });
    expect(wide("npm", rel)).toContain(path.join(rel.dir, "cfg", "yarnrc.yml"));
    const absFile = path.join(scratch, `abs${n++}`, "corp.yml");
    fs.mkdirSync(path.dirname(absFile), { recursive: true });
    fs.writeFileSync(absFile, `npmRegistryServer: "${PRIVATE}"\n`);
    expect(wide("npm", layout({}, { env: { YARN_RC_FILENAME: absFile } }))).toContain(absFile);
  });
});

describe("pip.ini keys as pip normalises them, and requirements lines expanded as pip expands them (B8)", () => {
  for (const key of ["--index-url", "--index_url", "INDEX_URL", "Index-Url", "--extra-index-url"]) {
    it(`pip.ini \`${key} = <private>\`: private`, () => {
      const l = layout({}, { home: { "pip/pip.ini": `[global]\n${key} = ${INDEX}\n` } });
      expect(wide("PyPI", l)).toContain(path.join(l.home, "pip", "pip.ini"));
    });
  }
  // What a location reads as here (the decision's text), and what it shows (the text as written): audit 2026-12-22, S4.
  const readsAs = (l: Located | null | undefined) => (l instanceof EnvExpanded ? l.revealForDecision() : l);
  it("a line that is wholly `${NAME}` holding `--index-url <private>` sets the index; one holding the public index does not", () => {
    expect(readsAs(indexOptions("${ZQIDXOPT}\nsix==1.16.0\n", { ZQIDXOPT: `--index-url ${INDEX}` }).index)).toBe(INDEX);
    expect(readsAs(indexOptions("${ZQIDXOPT}\nsix==1.16.0\n", { ZQIDXOPT: "--index-url https://pypi.org/simple" }).index)).toBe("https://pypi.org/simple");
    expect(indexOptions("${ZQIDXOPT}\nsix==1.16.0\n", {}).index).toBeNull();
    // Shown, the option that came out of the variable is the line as written: nothing of the value.
    expect(String(indexOptions("${ZQIDXOPT}\nsix==1.16.0\n", { ZQIDXOPT: `--index-url ${INDEX}` }).index)).toBe("${ZQIDXOPT}");
  });
  it("a value expanded from the environment carries the variables it came through (shown as written, never its value: S4)", () => {
    const got = indexOptions("--extra-index-url ${ZQ_IDX}\n", { ZQ_IDX: INDEX });
    const value = got.settings.find((s) => readsAs(s.value) === INDEX)?.value;
    expect(value).toBeInstanceOf(EnvExpanded);
    expect([(value as EnvExpanded).used, String(value), JSON.stringify(got)]).toEqual([["ZQ_IDX"], "${ZQ_IDX}", expect.not.stringContaining("zqcorp")]);
    // Read as written too: `${ZQ_IDX}` is a value no URL can be read from (fails closed when the variable is not set here).
    expect(indexOptions("--index-url ${ZQ_IDX}\n", {}).index).toBe("${ZQ_IDX}");
  });
  it("pip leaves a variable that is not set (or empty) as written", () => {
    expect(indexOptions("${ZQIDXOPT}\n", { ZQIDXOPT: "" }).settings).toEqual([]);
  });
  it("the net reads the text as pip expands it too (a URL on an option line only the net reads)", () => {
    process.env.ZQ_NET_OPT = `--trusted-host ${INDEX}`;
    try {
      const got = contentIndexOptions("${ZQ_NET_OPT}\n");
      expect(got.extra.map(readsAs)).toContain(INDEX);
      // Found in the expanded text only: shown by no text of the value (S4).
      expect(JSON.stringify(got)).not.toContain("zqcorp");
    } finally {
      delete process.env.ZQ_NET_OPT;
    }
  });
});
