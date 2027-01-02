// SPDX-License-Identifier: Apache-2.0
/**
 * Kept from review 11 (it passed there and passes here): the README's virtual-environment clause holds.
 *
 * Review 11 (2026-12-21), item 8: the README's virtual-environment clause, checked against the readers.
 * Each case: a project with a requirements file, and a virtual environment whose pip config names a company index.
 * Read: the environment's PyPI names are withheld (registryPrivate("PyPI") gives a reason). Nothing is sent: no fetch.
 * Made-up hosts carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

const PIP = process.platform === "win32" ? "pip.ini" : "pip.conf";
const CFG = "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n";
let scratch: string;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r11-venv-")));
  const home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({ HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_HOME: path.join(home, ".config"), XDG_CONFIG_DIRS: path.join(home, "xdg-none"), ProgramData: path.join(home, "ProgramData"), FOURDA_MCP_HOME: path.join(home, "4da-mcp"), UV_NO_CONFIG: "1" })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(pip_|uv_index|uv_default|fourda_private|fourda_public|virtual_env|conda_prefix)/i.test(k)) setEnv(k, undefined);
});
afterEach(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  saved.clear();
  resetPrivateGuard();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

function write(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
}
function read(root: string, start = root): LiveIntelligence {
  const live = new LiveIntelligence(null);
  live.readProject(start, () => {
    const { entries, discovery } = scanProjectTree(start);
    return { groups: treeResolutionGroups(entries), discovery };
  });
  return live;
}

const CASES: Array<[string, Record<string, string>, boolean, string?]> = [
  ["venv named zqenv, direct child of the root (claimed read)", { "requirements.txt": "requests==2.32.3\n", "zqenv/pyvenv.cfg": "home = x\n", [`zqenv/${PIP}`]: CFG }, true],
  ["conda env named tools-env (conda-meta), direct child of the root (claimed read)", { "requirements.txt": "requests==2.32.3\n", "tools-env/conda-meta/history": "", [`tools-env/${PIP}`]: CFG }, true],
  ["venv of a sub-project folder svc (holds requirements.txt) (claimed read)", { "requirements.txt": "requests==2.32.3\n", "svc/requirements.txt": "idna==3.10\n", "svc/.venv/pyvenv.cfg": "home = x\n", [`svc/.venv/${PIP}`]: CFG }, true],
  ["venv of services/api with no manifest there (claimed NOT read)", { "requirements.txt": "requests==2.32.3\n", "services/api/.venv/pyvenv.cfg": "home = x\n", [`services/api/.venv/${PIP}`]: CFG }, false],
  ["venv in a folder above the project, conventional name .venv (claimed read)", { "proj/requirements.txt": "requests==2.32.3\n", ".venv/pyvenv.cfg": "home = x\n", [`.venv/${PIP}`]: CFG }, true, "proj"],
  ["venv two levels below the root, svc/env/inner (claimed NOT read)", { "requirements.txt": "requests==2.32.3\n", "svc/requirements.txt": "idna==3.10\n", "svc/env/inner/pyvenv.cfg": "home = x\n", [`svc/env/inner/${PIP}`]: CFG }, false],
];

describe("review 11, item 8: README's virtual-environment clause", () => {
  for (const [name, files, claimedRead, start] of CASES) {
    it(name, () => {
      const root = path.join(scratch, "p");
      write(root, files);
      const live = read(root, start ? path.join(root, start) : root);
      const why = live.registryPrivate("PyPI") ?? live.lookupPrivateReason("PyPI", "zq-newpkg");
      expect(why !== null).toBe(claimedRead);
    });
  }
});
