// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), the small items.
 *
 * F5. A requirements `-r` chain more than 16 deep withheld every PyPI name (the include reader stopped at 16 and
 * called the rest not read), where the pins of the same chain were read whole and 6.7.2 checked them. Now an options
 * read follows includes to any depth, each file once; its bounds are a count of files (512) and a time (2 s), past
 * which an include is not read and the names are withheld, as before.
 * F6. A setting in a virtual environment beside the project, and npm's own global npmrc read under `pnpm run`, were
 * withheld with the advice to set FOURDA_PUBLIC_MIRRORS, the remedy for a mirror of the public registry. Each now
 * has its own remedy (remove or correct the setting in the file named), and a location with no host gets no mirror
 * hint.
 * The virtualenv scan looked for `conda-meta` under the conventional folder names only: `conda create -p env-dev`
 * was not read. Now any child folder of the project root or of a sub-project's folder that holds `pyvenv.cfg` or
 * `conda-meta` is read.
 *
 * Before the fix: the 17-deep chain withheld its names as "more than 16 includes deep", both remedies were the mirror
 * hint, and env-dev's pip.conf was not read. Nothing here makes a request. Made-up names carry `zq`.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { INCLUDE_CLOCK, INCLUDE_READ_MS, MAX_INCLUDE_FILES, requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { PrivatePackageRules, PUBLIC_MIRRORS_HINT } from "../live/private-packages.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

let scratch: string;
let home: string;
let n = 0;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
};
const PRIVATE_INDEX = "--index-url https://pypi.zqcorp.dev/simple\n";
const PIP_CONF = "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n";

beforeAll(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-small-")));
  home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({
    HOME: home,
    USERPROFILE: home,
    APPDATA: path.join(home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(home, "AppData", "Local"),
    XDG_CONFIG_DIRS: path.join(home, "xdg-none"),
    XDG_CONFIG_HOME: path.join(home, ".config"),
    ProgramData: path.join(home, "ProgramData"),
    CARGO_HOME: path.join(home, ".cargo"),
    GOENV: "off",
    UV_NO_CONFIG: "1",
  })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|goproxy|goprivate|virtual_env|conda)/i.test(k)) setEnv(k, undefined);
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  resetPrivateGuard();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

/** A project read as the server reads it. */
function readProject(files: Record<string, string>): { live: LiveIntelligence; root: string } {
  resetPrivateGuard();
  const root = path.join(scratch, `p${n++}`, "code", "app");
  write(root, files);
  const live = new LiveIntelligence(null);
  expect(
    live.readProject(root, () => {
      const { entries, discovery } = scanProjectTree(root);
      return { groups: treeResolutionGroups(entries), discovery };
    }),
  ).toBe(true);
  return { live, root };
}

/** A chain requirements.txt -> r1.txt -> ... -> r<count>.txt, the last one naming `last`. */
function chain(count: number, last: string): Record<string, string> {
  const files: Record<string, string> = { "requirements.txt": "-r r1.txt\nzqpy-core==1.0.0\n", [`r${count}.txt`]: last };
  for (let i = 1; i < count; i++) files[`r${i}.txt`] = `-r r${i + 1}.txt\n`;
  return files;
}

describe("review 9, F5: a requirements -r chain is followed to any depth, within a count of files and a time", () => {
  // Time held still, far from the real clock: these cases are about depth and the count of files, and 513 freshly
  // written files read in more than 2 s on a loaded machine met the time bound instead (review 11).
  beforeEach(() => {
    vi.spyOn(INCLUDE_CLOCK, "now").mockReturnValue(1e12);
  });
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("17 deep (past the old bound of 16): a public chain is checked, not withheld", () => {
    const { live } = readProject(chain(17, "requests==2.32.3\n"));
    expect(live.lookupPrivateReason("PyPI", "zqpy-core")).toBeNull();
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(expect.arrayContaining(["zqpy-core", "requests"]));
    live.dispose();
  });

  it("100 deep with a company --index-url at the end: the index is read, and names its file (not 'not read')", () => {
    const { live } = readProject(chain(100, PRIVATE_INDEX));
    const why = live.lookupPrivateReason("PyPI", "zqpy-core") ?? "";
    expect(why).toMatch(/pypi\.zqcorp\.dev/);
    expect(why).not.toMatch(/was not read|includes deep|files this server reads/);
    expect(live.lookupPrivateReason("PyPI", "zqpy-new")).toMatch(/pypi\.zqcorp\.dev/);
    live.dispose();
  });

  it(`past ${MAX_INCLUDE_FILES} files: the include is not read and says so (names withheld, as for any include not read)`, () => {
    const root = path.join(scratch, `chain${n++}`);
    write(root, chain(MAX_INCLUDE_FILES + 4, PRIVATE_INDEX));
    const options = requirementIndexOptions(path.join(root, "requirements.txt"), root);
    expect(options.index).toBeNull();
    expect(options.unread).toHaveLength(1);
    expect(options.unread[0].why).toBe(`is past the ${MAX_INCLUDE_FILES} files this server reads for one requirements file's includes`);
    expect(options.unread[0].include).toBe(`-r r${MAX_INCLUDE_FILES}.txt`);
  });

  it(`past ${INCLUDE_READ_MS / 1000} s on the includes' clock after 5 files: the include is not read, the bound named, and the file's packages withheld`, () => {
    // The start, then five includes, on time; the sixth include finds the clock past the budget.
    let reads = 0;
    vi.spyOn(INCLUDE_CLOCK, "now").mockImplementation(() => (reads++ <= 5 ? 1e12 : 1e12 + INCLUDE_READ_MS + 1));
    const root = path.join(scratch, `slow${n++}`);
    write(root, chain(20, PRIVATE_INDEX));
    const options = requirementIndexOptions(path.join(root, "requirements.txt"), root);
    expect(options.index).toBeNull();
    expect(options.unread).toEqual([expect.objectContaining({ include: "-r r6.txt", why: `was not reached: reading the includes took longer than ${INCLUDE_READ_MS / 1000} s` })]);
    // The same through the project: every name of the file is withheld, the bound named.
    reads = 0;
    const { live } = readProject(chain(20, PRIVATE_INDEX));
    const why = live.lookupPrivateReason("PyPI", "zqpy-core") ?? "";
    expect(why).toContain(`was not reached: reading the includes took longer than ${INCLUDE_READ_MS / 1000} s`);
    expect(live.lookupPrivateReason("PyPI", "zqpy-new")).toBe(why);
    expect(live.getAuditDeps().map((d) => d.name)).not.toContain("zqpy-core");
    live.dispose();
  });

  it(`the time bound is ${INCLUDE_READ_MS / 1000} s on the includes' clock: an include read at exactly the bound is read, one a millisecond past it is not (review 13, M12)`, () => {
    expect(INCLUDE_READ_MS).toBe(2_000);
    const root = path.join(scratch, `edge${n++}`);
    write(root, chain(3, PRIVATE_INDEX));
    // The start reads the clock once; every later read is each include's check.
    let reads = 0;
    vi.spyOn(INCLUDE_CLOCK, "now").mockImplementation(() => (reads++ === 0 ? 1e12 : 1e12 + 2_000));
    expect(requirementIndexOptions(path.join(root, "requirements.txt"), root).unread).toEqual([]);
    reads = 0;
    vi.spyOn(INCLUDE_CLOCK, "now").mockImplementation(() => (reads++ === 0 ? 1e12 : 1e12 + 2_001));
    expect(requirementIndexOptions(path.join(root, "requirements.txt"), root).unread).toEqual([expect.objectContaining({ include: "-r r1.txt", why: "was not reached: reading the includes took longer than 2 s" })]);
  });

  it("a loop is read once: no bound is reached, nothing is called not read", () => {
    const root = path.join(scratch, `loop${n++}`);
    write(root, { "requirements.txt": "-r a.txt\n", "a.txt": "-r b.txt\n", "b.txt": "-r a.txt\n-r requirements.txt\n" });
    const options = requirementIndexOptions(path.join(root, "requirements.txt"), root);
    expect(options.unread).toEqual([]);
  });
});

describe("review 9, F6: each withheld setting gets the remedy that fits it", () => {
  it("a virtual environment beside the project (in a folder above it): remove or correct the setting, no mirror hint", () => {
    const base = path.join(scratch, `beside${n++}`);
    const project = path.join(base, "code", "app");
    write(project, { "requirements.txt": "requests==2.32.3\n" });
    write(path.join(base, "code", "other-tool"), { "pyvenv.cfg": "home = x\n", "pip.ini": PIP_CONF, "pip.conf": PIP_CONF });
    const why = PrivatePackageRules.read([project], process.env).ecosystemWide("PyPI", project, false) ?? "";
    expect(why).toMatch(/pip installs it from https:\/\/pypi\.zqcorp\.dev\/simple \(index-url, .*other-tool.pip\.(ini|conf)\)/);
    expect(why).toMatch(/outside the folders this server reads: if this project is not installed with that environment, remove or correct the setting in that file$/);
    expect(why).not.toContain(PUBLIC_MIRRORS_HINT);
  });

  it("the project's own .venv keeps the mirror hint (its pip installs this project)", () => {
    const base = path.join(scratch, `own${n++}`);
    const project = path.join(base, "app");
    write(project, { "requirements.txt": "requests==2.32.3\n", ".venv/pyvenv.cfg": "home = x\n", ".venv/pip.ini": PIP_CONF, ".venv/pip.conf": PIP_CONF });
    const why = PrivatePackageRules.read([project], process.env).ecosystemWide("PyPI", project, false) ?? "";
    expect(why).toMatch(/pypi\.zqcorp\.dev/);
    expect(why).toContain(PUBLIC_MIRRORS_HINT);
  });

  it("npm's own global npmrc read while npm_config_globalconfig names another file (pnpm run): remove or correct it, no mirror hint", () => {
    const base = path.join(scratch, `npmglobal${n++}`);
    const project = path.join(base, "app");
    const h = path.join(base, "home");
    write(project, { "package.json": "{}" });
    const env = {
      HOME: h,
      USERPROFILE: h,
      APPDATA: path.join(h, "AppData", "Roaming"),
      LOCALAPPDATA: path.join(h, "AppData", "Local"),
      XDG_CONFIG_DIRS: path.join(h, "none"),
      XDG_CONFIG_HOME: path.join(h, ".config"),
      GOENV: "off",
      UV_NO_CONFIG: "1",
      // A prefix of our own on every platform: npm's global file is <prefix>/etc/npmrc.
      npm_config_prefix: path.join(h, "npm-prefix"),
      npm_config_globalconfig: path.join(h, "pnpm", "rc"),
    };
    write(path.join(h, "npm-prefix", "etc"), { npmrc: "registry=https://npm.zqcorp.dev/\n" });
    const rules = PrivatePackageRules.read([project], env);
    const why = rules.ecosystemWide("npm", project, false) ?? "";
    expect(why).toMatch(/npm installs it from https:\/\/npm\.zqcorp\.dev .*npm-prefix.etc.npmrc\)/);
    expect(why).toMatch(/npm's own global configuration, read although this server was started with npm_config_globalconfig naming another file/);
    expect(why).not.toContain(PUBLIC_MIRRORS_HINT);
    expect(rules.npmRegistryNotice([project])).not.toContain("FOURDA_PUBLIC_MIRRORS");
    // Not under another manager (npm_config_globalconfig not set): npm reads it for this project, and the hint stands.
    const plain = PrivatePackageRules.read([project], { ...env, npm_config_globalconfig: undefined });
    expect(plain.ecosystemWide("npm", project, false)).toContain(PUBLIC_MIRRORS_HINT);
  });

  it("a location with no host (a find-links folder) gets no mirror hint", () => {
    const base = path.join(scratch, `hostless${n++}`);
    const project = path.join(base, "app");
    write(project, { "requirements.txt": "requests==2.32.3\n", ".venv/pyvenv.cfg": "home = x\n", ".venv/pip.ini": "[global]\nfind-links = ./zqwheels\n", ".venv/pip.conf": "[global]\nfind-links = ./zqwheels\n" });
    const why = PrivatePackageRules.read([project], process.env).ecosystemWide("PyPI", project, false) ?? "";
    expect(why).toMatch(/pip may install it from the local folder \.\/zqwheels/);
    expect(why).not.toContain("FOURDA_PUBLIC_MIRRORS");
  });
});

describe("review 9: the virtual environments read are every child folder of the project root and of each sub-project", () => {
  const CASES: Array<[string, Record<string, string>, boolean]> = [
    ["conda-meta under a name of its own (conda create -p env-dev) at the root", { "requirements.txt": "requests==2.32.3\n", "env-dev/conda-meta/history": "", "env-dev/pip.ini": PIP_CONF, "env-dev/pip.conf": PIP_CONF }, true],
    ["conda-meta under a conventional name (.conda)", { "requirements.txt": "requests==2.32.3\n", ".conda/conda-meta/history": "", ".conda/pip.ini": PIP_CONF, ".conda/pip.conf": PIP_CONF }, true],
    ["a sub-project's .venv (services/api has its own requirements)", { "requirements.txt": "requests==2.32.3\n", "services/api/requirements.txt": "flask==3.0.0\n", "services/api/.venv/pyvenv.cfg": "home = x\n", "services/api/.venv/pip.ini": PIP_CONF, "services/api/.venv/pip.conf": PIP_CONF }, true],
    ["a sub-project's conda environment under a name of its own", { "requirements.txt": "requests==2.32.3\n", "services/api/requirements.txt": "flask==3.0.0\n", "services/api/condaenv/conda-meta/history": "", "services/api/condaenv/pip.ini": PIP_CONF, "services/api/condaenv/pip.conf": PIP_CONF }, true],
    // Stated limits (the README says so): a folder that is no project is not scanned for environments.
    ["NOT READ: a .venv in a folder that is no project (services/api with no manifest)", { "requirements.txt": "requests==2.32.3\n", "services/api/.venv/pyvenv.cfg": "home = x\n", "services/api/.venv/pip.ini": PIP_CONF, "services/api/.venv/pip.conf": PIP_CONF }, false],
  ];
  for (const [name, files, read] of CASES) {
    it(name, () => {
      const { live } = readProject(files);
      const why = live.lookupPrivateReason("PyPI", "zqpy-new");
      if (read) expect(why).toMatch(/pypi\.zqcorp\.dev/);
      else expect(why).toBeNull();
      live.dispose();
    });
  }
});
