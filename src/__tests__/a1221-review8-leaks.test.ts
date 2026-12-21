// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8 (privacy, 2026-12-20): layouts in which the real tool installs from a private registry or index
 * and the rules still read the public one, so every name of the project would be sent to OSV.dev, the
 * registries and Hacker News. Each was confirmed offline against the real tool (Yarn 4.9.1, Bun 1.3.14,
 * pip 25.0.1, uv 0.6.8, cargo 1.97, pnpm 10.34.6).
 *
 * Before the fix (b0d01ff, 3ed8640, and 6.7.2 for B1, B5, B6): every test here failed. A YAML or TOML key
 * with an escape, a YAML explicit key, Yarn's dashed, double-underscored or dotted variable names, a home
 * folder read from HOME when the tool reads USERPROFILE, the project's virtualenv pip.ini, a pip.ini key
 * written `--index-url`, and every TOML spelling of uv's, Poetry's, PDM's, pipenv's and cargo's settings
 * that a line reader did not follow all read as the public registry; and PIP_CONSTRAINT / PIP_REQUIREMENT /
 * pip.ini `constraint=` showed their URL whole, credentials and token included (B2). Renamed from the
 * reviewer's zz-review8-leaks.test.ts (2026-12-21, review 8's fix round).
 *
 * No request is made: the rules are read from scratch folders. Made-up hosts carry `zq` or are 127.0.0.1.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { npmConfigFilePrivate, PrivatePackageRules } from "../live/private-packages.js";

const PRIVATE = "https://npm.zqcorp.dev/";
const INDEX = "https://pypi.zqcorp.dev/simple";
const SECRET = "zqSECRETtok77";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r8-leaks-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

let n = 0;
/** A project folder and a home, with files; the environment points every home variable at the home. */
function layout(files: Record<string, string>, homeFiles: Record<string, string> = {}, extraEnv: Record<string, string> = {}, opts: { userprofileFiles?: Record<string, string> } = {}) {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  const up = opts.userprofileFiles ? path.join(base, "userprofile") : home;
  const put = (root: string, set: Record<string, string>) => {
    for (const [f, t] of Object.entries(set)) {
      fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      fs.writeFileSync(path.join(root, f), t);
    }
  };
  for (const d of [dir, home, up, path.join(up, "AppData", "Roaming"), path.join(up, "AppData", "Local")]) fs.mkdirSync(d, { recursive: true });
  put(dir, files);
  put(home, homeFiles);
  put(up, opts.userprofileFiles ?? {});
  const env: NodeJS.ProcessEnv = {
    HOME: home,
    USERPROFILE: up,
    APPDATA: path.join(up, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(up, "AppData", "Local"),
    XDG_CONFIG_DIRS: path.join(base, "none"),
    ProgramData: path.join(base, "pd"),
    ...(opts.userprofileFiles ? {} : { CARGO_HOME: path.join(home, ".cargo") }),
    ...extraEnv,
  };
  return { dir, env };
}

const wide = (eco: string, l: { dir: string; env: NodeJS.ProcessEnv }) => PrivatePackageRules.read([l.dir], l.env).ecosystemWide(eco, l.dir, false);

describe("review 8: .yarnrc.yml and bunfig.toml keys the tools decode (Yarn 4.9.1, Bun 1.3.14 install from the private registry)", () => {
  it("a double-quoted YAML key with an escape (`\"npm\\u0052egistryServer\"`) is npmRegistryServer to Yarn", () => {
    expect(npmConfigFilePrivate("yarnrc", `"npm\\u0052egistryServer": "${PRIVATE}"\n`, {})).toBe(true);
  });
  it("a YAML explicit key (`? npmRegistryServer` / `: <url>`) is npmRegistryServer to Yarn", () => {
    expect(npmConfigFilePrivate("yarnrc", `? npmRegistryServer\n: "${PRIVATE}"\n`, {})).toBe(true);
    expect(npmConfigFilePrivate("yarnrc", `? npmRegistryServer\n: ${PRIVATE}\n`, {})).toBe(true);
  });
  it("a TOML quoted key with an escape (`\"registr\\u0079\"` under [install]) is install.registry to Bun", () => {
    expect(npmConfigFilePrivate("bunfig", `[install]\n"registr\\u0079" = "${PRIVATE}"\n`, {})).toBe(true);
  });
});

describe("review 8: Yarn's environment spellings (Yarn 4.9.1 camel-cases YARN_* names: `-`, `.` and `__` all read as npmRegistryServer)", () => {
  for (const name of ["YARN_NPM-REGISTRY-SERVER", "YARN_NPM__REGISTRY__SERVER", "YARN_NPM.REGISTRY.SERVER"]) {
    it(`${name}=<private> makes npm private`, () => {
      expect(wide("npm", layout({}, {}, { [name]: PRIVATE }))).not.toBeNull();
    });
  }
});

describe("review 8: on Windows, Yarn, pnpm and cargo read the home folder from USERPROFILE (os.homedir), not HOME", () => {
  // npm 10.9.2 reads HOME; Yarn 4.9.1, Yarn 1.22.22, pnpm 10.34.6 and cargo 1.97 read USERPROFILE. A project outside
  // the user's folder (D:\code\app) does not reach USERPROFILE by the ancestor walk.
  const win = process.platform === "win32";
  it.runIf(win)("USERPROFILE\\.yarnrc.yml with a private npmRegistryServer, HOME elsewhere", () => {
    expect(wide("npm", layout({}, {}, {}, { userprofileFiles: { ".yarnrc.yml": `npmRegistryServer: "${PRIVATE}"\n` } }))).not.toBeNull();
  });
  it.runIf(win)("USERPROFILE\\.yarnrc (Yarn 1) with a private registry, HOME elsewhere", () => {
    expect(wide("npm", layout({}, {}, {}, { userprofileFiles: { ".yarnrc": `registry "${PRIVATE}"\n` } }))).not.toBeNull();
  });
  it.runIf(win)("USERPROFILE\\.npmrc (pnpm's user rc) with a private registry, HOME elsewhere", () => {
    expect(wide("npm", layout({}, {}, {}, { userprofileFiles: { ".npmrc": `registry=${PRIVATE}\n` } }))).not.toBeNull();
  });
  it.runIf(win)("USERPROFILE\\.cargo\\config.toml replacing crates.io, CARGO_HOME unset, HOME elsewhere", () => {
    const cfg = `[source.crates-io]\nreplace-with = "zq"\n[source.zq]\nregistry = "sparse+${PRIVATE}"\n`;
    expect(wide("crates.io", layout({}, {}, {}, { userprofileFiles: { ".cargo/config.toml": cfg } }))).not.toBeNull();
  });
});

describe("review 8: pip's own configuration files", () => {
  it("the project's virtualenv pip.ini (pip reads sys.prefix's, VIRTUAL_ENV need not be set: Azure Artifacts' documented setup)", () => {
    const l = layout({ ".venv/pyvenv.cfg": "home = C:\\Python313\n", ".venv/pip.ini": `[global]\nindex-url = ${INDEX}\n`, ".venv/pip.conf": `[global]\nindex-url = ${INDEX}\n` });
    expect(wide("PyPI", l)).not.toBeNull();
  });
  it("a pip.ini key written with its dashes (`--index-url = <url>`: pip's _normalize_name strips them)", () => {
    const l = layout({}, {}, {}, { userprofileFiles: { "AppData/Roaming/pip/pip.ini": `[global]\n--index-url = ${INDEX}\n` } });
    expect(wide("PyPI", l)).not.toBeNull();
  });
});

describe("review 8: TOML spellings uv, Poetry, PDM, pipenv and cargo read (their readers are still line readers, with no net)", () => {
  const py: Array<[string, Record<string, string>]> = [
    ["pyproject.toml `tool.uv.index-url` at the root (uv 0.6.8 used it)", { "pyproject.toml": `tool.uv.index-url = "${INDEX}"\n[project]\nname = "x"\n` }],
    ["pyproject.toml `[tool]` / `uv.index-url` (uv 0.6.8 used it)", { "pyproject.toml": `[tool]\nuv.index-url = "${INDEX}"\n` }],
    ["pyproject.toml `[tool.uv]` / `pip.index-url` (uv 0.6.8 used it)", { "pyproject.toml": `[tool.uv]\npip.index-url = "${INDEX}"\n` }],
    ["uv.toml `pip.index-url` at the root (uv 0.6.8 used it)", { "uv.toml": `pip.index-url = "${INDEX}"\n` }],
    ["pyproject.toml `[tool.poetry]` / `source = [{ ... }]` (the same array of tables)", { "pyproject.toml": `[tool.poetry]\nsource = [{ name = "zq", url = "${INDEX}", priority = "primary" }]\n` }],
    ["pyproject.toml `[tool.pdm]` / `source = [{ ... }]`", { "pyproject.toml": `[tool.pdm]\nsource = [{ name = "zq", url = "${INDEX}" }]\n` }],
    ["Pipfile `source = [{ ... }]`", { Pipfile: `source = [{ name = "zq", url = "${INDEX}", verify_ssl = true }]\n[packages]\nsix = "*"\n` }],
  ];
  for (const [name, files] of py) it(name, () => expect(wide("PyPI", layout(files))).not.toBeNull());
  const cargo: Array<[string, string]> = [
    ["dotted keys at the root (cargo 1.97: Updating `zq` index)", `source.crates-io.replace-with = "zq"\nsource.zq.registry = "sparse+${PRIVATE}"\n`],
    ["dotted keys under [source] (cargo 1.97: Updating `zq` index)", `[source]\ncrates-io.replace-with = "zq"\nzq.registry = "sparse+${PRIVATE}"\n`],
    ["multi-line basic strings (cargo 1.97: Updating `zq` index)", `[source.crates-io]\nreplace-with = """zq"""\n[source.zq]\nregistry = """sparse+${PRIVATE}"""\n`],
  ];
  for (const [name, cfg] of cargo) it(`.cargo/config.toml source replacement, ${name}`, () => expect(wide("crates.io", layout({ ".cargo/config.toml": cfg }))).not.toBeNull());
});

describe("review 8: a value from the environment is shown by its host only (the secret)", () => {
  it("PIP_CONSTRAINT naming a URL with credentials: the reason never repeats them", () => {
    const reason = wide("PyPI", layout({}, {}, { PIP_CONSTRAINT: `https://zquser:${SECRET}@pypi.zqcorp.dev/c.txt?token=${SECRET}` }));
    expect(reason).not.toBeNull();
    expect(reason).not.toContain(SECRET);
    expect(reason).not.toContain("zquser");
  });
  it("PIP_REQUIREMENT naming a URL with a token in its path: the reason shows no more than the host", () => {
    const reason = wide("PyPI", layout({}, {}, { PIP_REQUIREMENT: `https://pypi.zqcorp.dev/${SECRET}/r.txt` }));
    expect(reason).not.toBeNull();
    expect(reason).not.toContain(SECRET);
  });
  it("pip.ini `constraint = <URL with credentials>`: credentials in a file's URL are not shown either (sourceLabel drops them for every index)", () => {
    const l = layout({}, {}, {}, { userprofileFiles: { "AppData/Roaming/pip/pip.ini": `[global]\nconstraint = https://zquser:${SECRET}@pypi.zqcorp.dev/c.txt\n` } });
    const reason = wide("PyPI", l);
    expect(reason).not.toBeNull();
    expect(reason).not.toContain(SECRET);
  });
});
