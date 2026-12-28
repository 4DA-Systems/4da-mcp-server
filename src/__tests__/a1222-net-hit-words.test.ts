// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, F3: a setting only the net caught is said as one, never as the project's default registry.
 *
 * A public nightly index set only for a CI tool in pyproject.toml (`[tool.cibuildwheel] environment`, tox `set_env`,
 * a pixi feature's `pypi-options`) is caught by the net (a key this server does not read the way uv, Poetry, PDM and
 * pipenv do, taken as an index: the README documents it, and every PyPI package of a project with no lockfile that
 * records its index is withheld, as before). dependency_check said "this project's default registry is
 * pypi.anaconda.org": none of the tools that install the project reads that table (quantumlib/qsim, nipreps/fmriprep,
 * skrub-data/skrub). The withholding stays; the words say what the server knows.
 *
 * Since 2026-12-29 that one index is known as a public channel and withholds nothing (a1229-public-channels.test.ts).
 * The rows here stand on somebody's own channel of the same host, which the net still takes for an index.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { screenItems } from "../tools/dependency-check-screen.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nethit-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));
let n = 0;
function rulesOf(files: Record<string, string>): { rules: PrivatePackageRules; dir: string } {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  for (const d of [dir, path.join(home, "AppData", "Roaming"), path.join(home, "AppData", "Local")]) fs.mkdirSync(d, { recursive: true });
  for (const [f, t] of Object.entries(files)) fs.writeFileSync(path.join(dir, f), t);
  const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(home, "none"), ProgramData: path.join(home, "pd"), PATH: "" };
  return { rules: PrivatePackageRules.read([dir], env), dir };
}

const NIGHTLY = "https://pypi.anaconda.org/zqcorp/simple";

describe("the rules say which withholding comes from a setting only the net caught", () => {
  it("an index of somebody's own channel in [tool.cibuildwheel] environment: registry-wide, its host, and marked as a net hit", () => {
    const { rules, dir } = rulesOf({ "pyproject.toml": `[project]\nname = "p"\nversion = "1.0"\n\n[tool.cibuildwheel]\nenvironment = { PIP_EXTRA_INDEX_URL = "${NIGHTLY}" }\n` });
    expect(rules.ecosystemWide("PyPI", dir, false)).not.toBeNull();
    expect(rules.privateRuleKind("PyPI", "numpy", [dir])).toEqual({ rule: "registry-wide", dir, host: "pypi.anaconda.org", maybe: true });
  });

  it("a uv default index the precise reader reads: registry-wide, its host, no mark", () => {
    const { rules, dir } = rulesOf({ "pyproject.toml": `[project]\nname = "p"\nversion = "1.0"\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.corp.example/simple"\ndefault = true\n` });
    expect(rules.privateRuleKind("PyPI", "numpy", [dir])).toEqual({ rule: "registry-wide", dir, host: "pypi.corp.example" });
  });
});

describe("dependency_check's words for each", () => {
  const screen = async (kind: Record<string, unknown>, why: string) => {
    const live = { lookupPrivateReason: () => why, privateRecordScope: () => kind, isEnabled: () => false, withheldUnreadableFile: () => null };
    const screened = await screenItems([{ ecosystem: "PyPI", package: "numpy", raw: "2.2.0", target: { kind: "exact", version: "2.2.0" } }] as never, live as never);
    return screened.inOrder([])[0];
  };

  it("a net hit: a setting the server does not read the way the tools do names the host; never \"default registry\"; both remedies", async () => {
    const r = await screen(
      { rule: "registry-wide", dir: "/x", host: "pypi.anaconda.org", maybe: true },
      `uv, Poetry, PDM or pipenv may install it from ${NIGHTLY} (pyproject.toml: \`tool.cibuildwheel.environment.PIP_EXTRA_INDEX_URL\`, a setting this server does not read the way uv, Poetry, PDM and pipenv do, so it is taken as an index; correct or remove it if nothing should install from it), not pypi.org`,
    );
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toContain("a setting of this project that this server does not read the way the package managers do names pypi.anaconda.org, which 4DA does not know as public, and it is taken as a registry the project may install from");
    expect(r.reason).not.toContain("default registry");
    expect(r.reason).toContain("if nothing installs from that setting, correct or remove it; if that registry proxies the public one, add its host to FOURDA_PUBLIC_MIRRORS");
  });

  it("a setting the precise reader reads: still the project's default registry, with the mirror remedy alone", async () => {
    const r = await screen({ rule: "registry-wide", dir: "/x", host: "pypi.corp.example" }, "uv, Poetry, PDM or pipenv installs it from https://pypi.corp.example/simple (pyproject.toml), not pypi.org");
    expect(r.reason).toContain("this project's default registry is pypi.corp.example, which 4DA does not know as public");
    expect(r.reason).not.toContain("if nothing installs from that setting");
  });

  it("a setting outside the project (dir \"environment\": the user's own configuration or the server's environment) is not called the project's", async () => {
    const plain = await screen({ rule: "registry-wide", dir: "environment", host: "npm.zqcorp.example" }, "npm installs it from https://npm.zqcorp.example/ (~/.npmrc), not the public registry");
    expect(plain.reason).toContain("a setting outside this project (the user's own configuration or this server's environment) makes npm.zqcorp.example its default registry");
    expect(plain.reason).not.toContain("this project's default registry");
    const net = await screen({ rule: "registry-wide", dir: "environment", host: "npm.zqcorp.example", maybe: true }, "npm may install it from https://npm.zqcorp.example/ (~/.npmrc: `REGISTRY`, a registry setting this server does not read the way every package manager does)");
    expect(net.reason).toContain("a setting outside this project (the user's own configuration or this server's environment) that this server does not read the way the package managers do names npm.zqcorp.example");
    expect(net.reason).not.toContain("a setting of this project");
  });
});

// The lead's probe of 2026-12-29: the net reads a key that names an index or a registry in ANY table. The tables of
// links a project shows on its page hold labels a person chose, and a label is no setting.
describe("a label of a link is no index setting", () => {
  const P = '[project]\nname = "zq-app"\nversion = "1.0"\ndependencies = ["requests==2.31.0"]\n\n';
  it.each([
    ["[project.urls]", '[project.urls]\n"Container Registry" = "https://ghcr.io/zq/app"\n"Docs Index" = "https://zq.example/genindex.html"\n'],
    ["[tool.poetry.urls]", '[tool.poetry.urls]\n"Bug Index" = "https://github.com/zq/app/issues"\n"Container Registry" = "https://ghcr.io/zq/app"\n'],
    ["[tool.flit.metadata.urls]", '[tool.flit.metadata.urls]\n"Package Index" = "https://zq.example/simple"\n'],
  ])("%s: every PyPI package of the project is checked", (_name, table) => {
    const { rules, dir } = rulesOf({ "pyproject.toml": P + table });
    expect(rules.ecosystemWide("PyPI", dir, false)).toBeNull();
  });

  // The other direction: a key of that kind in a tool's own table is still taken for an index, whatever the tool
  // (the net's rule, in the changelog under "Behaviour changes": the answer names the setting and how to release it).
  it.each([
    ["Poetry's own source beside its links", '[tool.poetry.urls]\n"Bug Index" = "https://github.com/zq/app/issues"\n\n[[tool.poetry.source]]\nname = "corp"\nurl = "https://pypi.zqcorp.example/simple"\n'],
    ["a table named urls of another tool", '[tool.zqtool.urls]\nindex = "https://pypi.zqcorp.example/simple"\n'],
    ["a registry key of a tool this server does not know", '[tool.zqdeploy]\nregistry = "https://ghcr.io"\n'],
  ])("%s: withheld", (_name, table) => {
    const { rules, dir } = rulesOf({ "pyproject.toml": P + table });
    expect(rules.ecosystemWide("PyPI", dir, false)).not.toBeNull();
  });
});
