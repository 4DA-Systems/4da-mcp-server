// SPDX-License-Identifier: Apache-2.0
/**
 * The two public nightly wheel indexes that share their host with other people's channels (audit of 2026-12-29).
 *
 * The net under the Python readers (new in 6.7.3) takes an index a CI tool's table of pyproject.toml names for one
 * the project's packages may come from. Right for a company's index. But the Scientific Python project's nightly
 * wheels (`pypi.anaconda.org/scientific-python-nightly-wheels`) stand in such a table in many public projects, and
 * every PyPI package of fmriprep, qsim and skrub was NOT CHECKED where 6.7.2 checks them (three of the audit's 21
 * real repositories; found by the matrix of 2026-12-22, left then as a documented cost, taken up again here), and
 * h5py's by 6.7.2 too. The layouts below are those repositories' own lines.
 *
 * The other direction is the one that must never give: the host alone proves nothing. Anyone can open a channel on
 * pypi.anaconda.org or pypi.fury.io, a private one too.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { isPublicExtraPypiIndex, isPublicPypiIndex } from "../live/private-hosts.js";
import { decide } from "../live/env-text.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1229-channels-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

const NIGHTLY = "https://pypi.anaconda.org/scientific-python-nightly-wheels/simple";
const ARROW = "https://pypi.fury.io/arrow-nightlies";
/** Somebody's own channel on the same host (a made-up name: it is judged, and asked of nobody). */
const OTHER = "https://pypi.anaconda.org/zqcorp/simple";

describe("a public channel is known by its host and the first part of its path", () => {
  const PUBLIC = [
    NIGHTLY,
    `${NIGHTLY}/`,
    "https://pypi.anaconda.org/scientific-python-nightly-wheels",
    "https://pypi.anaconda.org/scientific-python-nightly-wheels/",
    "https://PyPI.Anaconda.org/scientific-python-nightly-wheels/simple/",
    "http://pypi.anaconda.org/scientific-python-nightly-wheels/simple",
    `"${NIGHTLY}"`,
    `  ${NIGHTLY}  `,
    `${NIGHTLY}/numpy/`,
    ARROW,
    `${ARROW}/`,
    "https://pypi.fury.io/arrow-nightlies/simple/",
  ];
  for (const url of PUBLIC) it(`public: ${url.trim()}`, () => expect(isPublicExtraPypiIndex(url)).toBe(true));

  const NOT: Array<[string, string]> = [
    ["another channel on the host", OTHER],
    ["the host alone", "https://pypi.anaconda.org/"],
    ["the host with no path", "https://pypi.anaconda.org"],
    ["a channel read with a token", "https://pypi.anaconda.org/t/zqtoken/scientific-python-nightly-wheels/simple"],
    ["the channel's name further down the path", "https://pypi.anaconda.org/zqcorp/scientific-python-nightly-wheels/simple"],
    ["a name that only begins with the channel's", "https://pypi.anaconda.org/scientific-python-nightly-wheels-zq/simple"],
    ["a name the channel's only begins", "https://pypi.anaconda.org/scientific-python/simple"],
    ["the channel's name in another case", "https://pypi.anaconda.org/Scientific-Python-Nightly-Wheels/simple"],
    ["a step back out of the channel", "https://pypi.anaconda.org/scientific-python-nightly-wheels/../zqcorp/simple"],
    ["two steps back", "https://pypi.anaconda.org/scientific-python-nightly-wheels/simple/../../zqcorp/simple"],
    ["an encoded step back", "https://pypi.anaconda.org/scientific-python-nightly-wheels/%2e%2e/zqcorp/simple"],
    ["an encoded slash after the name", "https://pypi.anaconda.org/scientific-python-nightly-wheels%2f..%2fzqcorp/simple"],
    ["an encoded slash further on", "https://pypi.anaconda.org/scientific-python-nightly-wheels/..%2fzqcorp/simple"],
    ["an encoded letter in the name", "https://pypi.anaconda.org/scientific-python-nightly-wheel%73/simple"],
    ["a backslash for a slash", "https://pypi.anaconda.org/scientific-python-nightly-wheels\\..\\zqcorp/simple"],
    ["the host as a user name of another host", "https://pypi.anaconda.org@zq.example/scientific-python-nightly-wheels/simple"],
    ["the host as the start of another host", "https://pypi.anaconda.org.zq.example/scientific-python-nightly-wheels/simple"],
    ["another host of the same site", "https://conda.anaconda.org/scientific-python-nightly-wheels/simple"],
    ["the channel's name on the other host", "https://pypi.fury.io/scientific-python-nightly-wheels/simple"],
    ["the other channel's name on this host", "https://pypi.anaconda.org/arrow-nightlies/simple"],
    ["another account on the second host", "https://pypi.fury.io/zqcorp/"],
    ["the second host alone", "https://pypi.fury.io/"],
    ["the second host, a token before the account", "https://zqtoken@repo.fury.io/arrow-nightlies/"],
    ["no scheme", "pypi.anaconda.org/scientific-python-nightly-wheels/simple"],
    ["a variable", "${ZQ_INDEX}/scientific-python-nightly-wheels/simple"],
    ["a local folder of that name", "./scientific-python-nightly-wheels"],
    ["nothing", ""],
  ];
  for (const [what, url] of NOT) it(`not public: ${what}`, () => expect(isPublicExtraPypiIndex(url)).toBe(false));

  it("neither stands in pypi.org's place: as the index itself it is not the public index", () => {
    expect(isPublicPypiIndex(NIGHTLY)).toBe(false);
    expect(isPublicPypiIndex(ARROW)).toBe(false);
  });
});

interface Layout {
  name: string;
  files?: Record<string, string>;
  homeFiles?: Record<string, string>;
  env?: Record<string, string>;
  /** pip's configuration file, named by PIP_CONFIG_FILE: read on every system (the per-user file's place is the system's own). */
  pipConfig?: string;
}
let n = 0;
/** What the rules say of every PyPI name of a project with these files: null when they are checked. */
function wide(c: Layout): string | null {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  for (const d of [dir, path.join(home, "AppData", "Roaming"), path.join(home, "AppData", "Local")]) fs.mkdirSync(d, { recursive: true });
  for (const [root, files] of [[dir, c.files ?? {}], [home, c.homeFiles ?? {}]] as const) {
    for (const [f, t] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      fs.writeFileSync(path.join(root, f), t);
    }
  }
  if (c.pipConfig !== undefined) fs.writeFileSync(path.join(home, "pip-zq.ini"), c.pipConfig);
  const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), CARGO_HOME: path.join(home, ".cargo"), XDG_CONFIG_DIRS: path.join(home, "none"), ProgramData: path.join(home, "pd"), GOENV: "off", ...(c.pipConfig !== undefined ? { PIP_CONFIG_FILE: path.join(home, "pip-zq.ini") } : {}), ...(c.env ?? {}) };
  const why = PrivatePackageRules.read([dir], env).ecosystemWide("PyPI", dir, false);
  return why === null ? null : JSON.stringify(why);
}

const PROJECT = '[project]\nname = "zq-sci"\nversion = "0.1.0"\ndependencies = ["numpy>=1.26"]\n\n';
/** The tables as the real repositories write them, with `URL` where the index stands. */
const TABLES: Array<[string, (url: string) => string]> = [
  ["qsim: cibuildwheel's environment", (url) => `[tool.cibuildwheel]\nbuild = "cp3*"\n\n[[tool.cibuildwheel.overrides]]\nselect = ["cp314*"]\nenvironment.PIP_EXTRA_INDEX_URL = "${url}/"\nenvironment.PIP_PRERELEASE = "allow"\n`],
  ["fmriprep: tox's set_env", (url) => `[tool.tox.env_run_base.set_env]\nPIP_EXTRA_INDEX_URL = "${url}"\nUV_INDEX = "${url}"\nUV_INDEX_STRATEGY = "unsafe-best-match"\n`],
  ["skrub: a pixi feature's pypi-options", (url) => `[tool.pixi.feature.nightly-dependencies.pypi-options]\nextra-index-urls = [\n  "${url}",\n  "${ARROW}",\n]\nindex-strategy = "unsafe-first-match"\n`],
  ["zarr-python: a Hatch environment", (url) => `[tool.hatch.envs.upstream.env-vars]\nPIP_INDEX_URL = "${url}/"\nPIP_EXTRA_INDEX_URL = "https://pypi.org/simple/"\n`],
  ["h5py: uv's list of indexes", (url) => `[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n\n[[tool.uv.index]]\nname = "sp-nightlies"\nurl = "${url}"\n`],
  ["uv's extra-index-url", (url) => `[tool.uv]\nextra-index-url = ["${url}"]\n`],
  ["a Poetry source beside pypi.org", (url) => `[[tool.poetry.source]]\nname = "nightly"\nurl = "${url}"\npriority = "supplemental"\n`],
];

describe("the real repositories' tables: the nightly index keeps no package from being checked", () => {
  for (const [name, table] of TABLES) {
    it(`${name}: checked`, () => expect(wide({ name, files: { "pyproject.toml": PROJECT + table(NIGHTLY) } })).toBeNull());
    it(`${name}, with somebody's own channel of the same host in its place: withheld, and the channel is named`, () => {
      const why = wide({ name, files: { "pyproject.toml": PROJECT + table(OTHER) } });
      expect(why).not.toBeNull();
      expect(why).toContain("pypi.anaconda.org/zqcorp");
    });
  }

  it("skrub's list with a third index that is not public: withheld for that one", () => {
    const why = wide({ name: "third", files: { "pyproject.toml": `${PROJECT}[tool.pixi.feature.nightly.pypi-options]\nextra-index-urls = ["${NIGHTLY}", "${ARROW}", "https://zq.example/simple"]\n` } });
    expect(why).toContain("zq.example");
  });

  it("pip's own files and variables, as an added index: checked", () => {
    expect(wide({ name: "pip.ini", pipConfig: `[global]\nextra-index-url = ${NIGHTLY}\n` })).toBeNull();
    // The same file with somebody's own channel: withheld, so the file above was read.
    expect(wide({ name: "pip.ini, other", pipConfig: `[global]\nextra-index-url = ${OTHER}\n` })).toContain("pypi.anaconda.org");
    expect(wide({ name: "env", env: { PIP_EXTRA_INDEX_URL: NIGHTLY } })).toBeNull();
    expect(wide({ name: "uv env", env: { UV_INDEX: `sp=${NIGHTLY}`, UV_EXTRA_INDEX_URL: ARROW } })).toBeNull();
  });

  it("a requirements file that adds it: read as public", () => {
    const d = path.join(scratch, `req${n++}`);
    fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(d, "requirements.txt"), `--extra-index-url ${NIGHTLY}\n--pre\nnumpy\n`);
    const o = requirementIndexOptions(path.join(d, "requirements.txt"), d);
    expect((o.index !== null && !decide(o.index, isPublicPypiIndex)) || o.extra.some((e) => !decide(e, isPublicExtraPypiIndex)) || o.unread.length > 0).toBe(false);
  });
});

describe("in pypi.org's place the nightly index still withholds: its builds are not pypi.org's releases", () => {
  const REPLACING: Layout[] = [
    { name: "uv's index-url", files: { "pyproject.toml": `${PROJECT}[tool.uv]\nindex-url = "${NIGHTLY}"\n` } },
    { name: "a uv index marked default", files: { "pyproject.toml": `${PROJECT}[[tool.uv.index]]\nname = "sp"\nurl = "${NIGHTLY}"\ndefault = true\n` } },
    { name: "pip.ini's index-url", pipConfig: `[global]\nindex-url = ${NIGHTLY}\n` },
    { name: "PIP_INDEX_URL", env: { PIP_INDEX_URL: NIGHTLY } },
    { name: "UV_DEFAULT_INDEX", env: { UV_DEFAULT_INDEX: NIGHTLY } },
  ];
  for (const c of REPLACING) it(`${c.name}: withheld, and the host is named`, () => expect(wide(c)).toContain("pypi.anaconda.org"));
});
