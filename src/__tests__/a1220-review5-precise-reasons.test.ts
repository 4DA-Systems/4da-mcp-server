// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20): the precise readers and the net, told apart. Every private spelling of the review
 * is withheld by both layers (a1220-review5-registry-matrix), so a test of "private or not" cannot see a
 * precise reader that broke: the net would still withhold, with a vaguer reason. These tests pin WHICH
 * layer answers and its words:
 * - the precise reader's reason: "npm installs it from <url> (<file>)";
 * - the net's: "npm may install it from <url> (<file>: <setting>, a registry setting this server does not
 *   read the way every package manager does, ...)".
 * And the readers underneath (plain URLs, YAML and TOML shapes, pip.ini sections, a compiled file's
 * command line, an option after a tab) one by one.
 *
 * Nothing here makes a request. Private names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { npmConfigFile, PrivatePackageRules } from "../live/private-packages.js";
import { contentIndexOptions, indexOptions, requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { plainRegistryUrl } from "../live/registry-env.js";
import { rawRegistryUrls } from "../live/registry-spellings.js";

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
const P = "https://npm.zqcorp.dev/";
const PUB = "https://registry.npmjs.org/";
const IDX = "https://pypi.zqcorp.dev/simple";
const npmWhy = (files: Record<string, string>, extra: Record<string, string> = {}) => {
  write(project, files);
  return PrivatePackageRules.read([project], envOf(extra)).ecosystemWide("npm", project, false);
};
const pypiWhy = (extra: Record<string, string> = {}) => PrivatePackageRules.read([project], envOf(extra)).ecosystemWide("PyPI", project, false);
const precise = (file: string) => `npm installs it from https://npm.zqcorp.dev (${path.join(project, file)})`;

beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-precise-")));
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

describe("review 5: each spelling the review found is read by the precise reader, not only by the net", () => {
  const CASES: Array<[string, string, string]> = [
    ["B3 .npmrc: a private registry, then a [section] with the public one", ".npmrc", `registry=${P}\n[zq]\nregistry=${PUB}\n`],
    ["B3 .npmrc: a private registry, then REGISTRY= public", ".npmrc", `registry=${P}\nREGISTRY=${PUB}\n`],
    ["B3 .npmrc: CR-only line ends", ".npmrc", `fund=false\rregistry=${P}\r`],
    ["B11 .npmrc: the ini escape \\; read as ini reads it", ".npmrc", "registry=https://registry.npmjs.org\\;@npm.zqcorp.dev/\n"],
    ["B11 .npmrc: a JSON escape in a quoted value", ".npmrc", 'registry="https://registry.npmjs.org\\u0040npm.zqcorp.dev/"\n'],
    ["B2 .yarnrc.yml: the key twice, the private one last", ".yarnrc.yml", `npmRegistryServer: "${PUB}"\nnpmRegistryServer: "${P}"\n`],
    ["B2 .yarnrc.yml: the value on the next line", ".yarnrc.yml", `npmRegistryServer:\n  "${P}"\n`],
    ["B2 .yarnrc.yml: a quoted key", ".yarnrc.yml", `"npmRegistryServer": "${P}"\n`],
    ["B2 .yarnrc.yml: a flow mapping", ".yarnrc.yml", `{npmRegistryServer: "${P}"}\n`],
    ["B2 .yarnrc.yml: CR-only line ends", ".yarnrc.yml", `enableTelemetry: false\rnpmRegistryServer: "${P}"\r`],
    ["B2 .yarnrc.yml: an anchor", ".yarnrc.yml", `npmRegistryServer: &r "${P}"\n`],
    ["B2 .yarnrc.yml: a folded block scalar", ".yarnrc.yml", `npmRegistryServer: >-\n  ${P}\n# after\n`],
    ["B11 .yarnrc.yml: the YAML escape \\x40 read as js-yaml reads it", ".yarnrc.yml", 'npmRegistryServer: "https://registry.npmjs.org\\x40npm.zqcorp.dev/"\n'],
    ["B4 bunfig.toml: an [install.registry] table", "bunfig.toml", `[install.registry]\nurl = "${P}"\n`],
    ["B4 bunfig.toml: registry.url under [install]", "bunfig.toml", `[install]\nregistry.url = "${P}"\n`],
    ["B4 bunfig.toml: install.registry at the root", "bunfig.toml", `install.registry = "${P}"\n`],
    ["B4 bunfig.toml: an inline table", "bunfig.toml", `[install]\nregistry = { url = "${P}", token = "zqtoken" }\n`],
    ["B4 bunfig.toml: a TOML escape", "bunfig.toml", '[install]\nregistry = "https://registry.npmjs.org\\u0040npm.zqcorp.dev/"\n'],
    ["B1 Yarn 1 .yarnrc", ".yarnrc", `registry "${P}"\n`],
    ["B1 Yarn 1 .yarnrc: --registry", ".yarnrc", `--registry "${P}"\n`],
    ["B1 Yarn 1 .yarnrc: the value on the next line", ".yarnrc", `registry:\n  "${P}"\n`],
  ];
  for (const [name, file, text] of CASES) {
    it(name, () => {
      expect(npmWhy({ [file]: text })).toMatch(new RegExp(`^${precise(file).replace(/[\\^$.*+?()[\]{}|]/g, "\\$&")}`));
    });
  }

  it("B5 pnpm's global rc, and B1 YARN_REGISTRY and B4 BUN_CONFIG_REGISTRY in the environment", () => {
    write(home, { "AppData/Local/pnpm/config/rc": `registry=${P}\n` });
    expect(npmWhy({})).toBe(`npm installs it from https://npm.zqcorp.dev (${path.join(home, "AppData", "Local", "pnpm", "config", "rc")}), not the public registry; set FOURDA_PUBLIC_MIRRORS to its host if it only mirrors the public registry`);
    fs.rmSync(path.join(home, "AppData"), { recursive: true, force: true });
    expect(npmWhy({}, { YARN_REGISTRY: P })).toMatch(/^npm installs it from npm\.zqcorp\.dev \(YARN_REGISTRY, read from this server's environment\)/);
    expect(npmWhy({}, { BUN_CONFIG_REGISTRY: P })).toMatch(/^npm installs it from npm\.zqcorp\.dev \(BUN_CONFIG_REGISTRY, read from this server's environment\)/);
  });
});

describe("review 5: the net answers where no precise reader does, and says it may", () => {
  it("a registry= under an unrelated [section] alone", () => {
    expect(npmWhy({ ".npmrc": `[zq]\nregistry=${P}\n` })).toBe(
      `npm may install it from https://npm.zqcorp.dev (${path.join(project, ".npmrc")}: \`registry\` under [zq], a registry setting this server does not read the way every package manager does, so it is taken as the registry; correct or remove it if nothing should install from it), not the public registry; set FOURDA_PUBLIC_MIRRORS to its host if it only mirrors the public registry`,
    );
    const notice = PrivatePackageRules.read([project], envOf()).npmRegistryNotice([project]);
    expect(notice).toMatch(/^Your npm registry may be npm\.zqcorp\.dev \(/);
  });

  it("a registry key nested under another YAML key", () => {
    expect(npmWhy({ ".yarnrc.yml": `packageExtensions:\n  zq:\n    npmRegistryServer: "${P}"\n` })).toMatch(/^npm may install it from https:\/\/npm\.zqcorp\.dev \(.*`packageExtensions\.zq\.npmRegistryServer`/);
  });

  it("the net judges a value as its tool reads it: a public registry under a section with a comment after it is public", () => {
    expect(npmWhy({ ".npmrc": `[zq]\nregistry=${PUB} ;the public one\n` })).toBeNull();
    expect(npmWhy({ ".npmrc": `[zq]\nregistry=${P} ;ours\n` })).toMatch(/^npm may install it from https:\/\/npm\.zqcorp\.dev \(/);
  });

  it("a variable of the environment the net reads is named once, with where it came from", () => {
    expect(npmWhy({}, { pnpm_config_registry: P })).toBe(
      "npm may install it from npm.zqcorp.dev (pnpm_config_registry, a registry setting this server does not read the way every package manager does, so it is taken as the registry; correct or remove it if nothing should install from it, read from this server's environment), not the public registry; set FOURDA_PUBLIC_MIRRORS to its host if it only mirrors the public registry",
    );
  });

  it("an upper-case REGISTRY= alone", () => {
    expect(npmWhy({ ".npmrc": `REGISTRY=${P}\n` })).toMatch(/^npm may install it from https:\/\/npm\.zqcorp\.dev \(.*`REGISTRY`/);
  });

  it("the raw half: a URL on a line the parser could not place, under a registry key", () => {
    expect(rawRegistryUrls(`npmRegistryServer:\n  - "${P}"\n`, new Set([1]))).toEqual([{ line: 1, url: P }]);
    expect(rawRegistryUrls(`plugins:\n  - "${P}"\n`, new Set([1]))).toEqual([]);
  });
});

describe("review 5: shapes the readers must not take as public", () => {
  it("a value that is not one string (a list, a map): the registry is not known, never public", () => {
    expect(npmWhy({ ".yarnrc.yml": "npmRegistryServer: [zq-a, zq-b]\n" })).toMatch(/its registry setting is not one plain value/);
    write(project, { ".yarnrc.yml": "npmScopes:\n  zq:\n    npmRegistryServer: [zq-a]\n" });
    expect(PrivatePackageRules.read([project], envOf()).reasonFor("npm", "@zq/core")).toContain(".yarnrc.yml");
  });

  it("a reading that is no plain URL is never public: escapes, userinfo, control characters", () => {
    expect(plainRegistryUrl(PUB)).toBe(true);
    expect(plainRegistryUrl("https://registry.npmjs.org:443/a/b?c=d")).toBe(true);
    expect(plainRegistryUrl("https://registry.npmjs.org\\x40npm.zqcorp.dev/")).toBe(false);
    expect(plainRegistryUrl("https://user@registry.npmjs.org/")).toBe(false);
    expect(plainRegistryUrl("https://registry.npmjs.org/\u0001")).toBe(false);
    expect(plainRegistryUrl("https://registry.npmjs.org/\u0085")).toBe(false);
    expect(plainRegistryUrl("https://registry.npmjs.org/ x")).toBe(false);
    // An unquoted YAML scalar is not unescaped: the backslash stays, and the value is not public.
    expect(npmWhy({ ".yarnrc.yml": "npmRegistryServer: https://registry.npmjs.org\\x40npm.zqcorp.dev/\n" })).toMatch(/could not be read as a URL/);
  });

  it("the scopes a file maps are read in every shape (npmConfigFile)", () => {
    expect(npmConfigFile("bunfig", `[install.scopes]\n"@zq".url = "${P}"\n`, {}).scopes).toEqual(["@zq"]);
    expect(npmConfigFile("npmrc", `@zq:registry=${P}\n`, {}).scopes).toEqual(["@zq"]);
    expect(npmConfigFile("yarn1", `"@zq:registry" "${P}"\n`, {}).scopes).toEqual(["@zq"]);
  });
});

describe("review 5: pip's settings, one by one", () => {
  it("pip.ini: every section is read, and a private index-url anywhere wins over a public one", () => {
    write(home, { "AppData/Roaming/pip/pip.ini": `[global]\nindex-url = ${IDX}\n[install]\nindex-url = https://pypi.org/simple\n` });
    expect(pypiWhy()).toMatch(/^pip installs it from https:\/\/pypi\.zqcorp\.dev\/simple \(index-url, /);
  });

  it("pip.ini: no-index (pip consults no index at all)", () => {
    write(home, { "AppData/Roaming/pip/pip.ini": "[install]\nno-index = true\n" });
    expect(pypiWhy()).toBe(`pip installs it only from find-links locations (no-index, ${path.join(home, "AppData", "Roaming", "pip", "pip.ini")}), never from pypi.org`);
  });

  it("PIP_NO_INDEX in the server's environment", () => {
    expect(pypiWhy({ PIP_NO_INDEX: "1" })).toBe("pip installs it only from find-links locations (PIP_NO_INDEX, read from this server's environment), never from pypi.org");
    expect(pypiWhy({ PIP_NO_INDEX: "0" })).toBeNull();
  });

  it("PIP_CONSTRAINT naming a network path: never opened, and the index is not known", () => {
    // The host is this machine: were the path ever opened (a mutant of the check), no name would leave it.
    // Review 8 (S3): the path came from the environment, so the answer names the variable, never the value.
    const why = pypiWhy({ PIP_CONSTRAINT: "\\\\127.0.0.1\\zqshare\\constraints.txt" });
    expect(why).toMatch(/^the index pip installs it from is not known: PIP_CONSTRAINT, read from this server's environment, names a constraints or requirements file, which is a network path, which this server never opens/);
    expect(why).not.toContain("zqshare");
  });

  it("PIP_CONSTRAINT naming a file that is not there: the index is not known, and the reason says which file", () => {
    const missing = path.join(scratch, "corp", "missing.txt");
    // Review 8 (S3): the file is named by the variable that names it; its path came from the environment and is not shown.
    expect(pypiWhy({ PIP_CONSTRAINT: missing })).toBe(`the index pip installs it from is not known: PIP_CONSTRAINT, read from this server's environment, names a constraints or requirements file, which was not found; pip reads the index options of that file, so the index it installs from is not known: make that file readable where this server runs, or remove the setting`);
  });

  it("a compiled file's header command line names the index", () => {
    const text = "# This file was autogenerated by uv via the following command:\n#    uv pip compile --index-url https://pypi.zqcorp.dev/simple requirements.in -o requirements.txt\nzqxpy-core==1.0.0\n";
    expect(contentIndexOptions(text).index).toBe(IDX);
    const pipCompile = "#\n# This file is autogenerated by pip-compile with Python 3.12\n# by the following command:\n#\n#    pip-compile --pip-args='--index-url https://pypi.zqcorp.dev/simple' requirements.in\n#\nzqxpy-core==1.0.0\n";
    expect(contentIndexOptions(pipCompile).index).toBe(IDX);
  });

  it("a private --index-url followed by pypi.org in one file: the private one is judged", () => {
    expect(indexOptions(`--index-url ${IDX}\n--index-url https://pypi.org/simple\n`).index).toBe(IDX);
  });

  it("an index option after a tab (pip's break_args_options splits on spaces only): the net reads it", () => {
    expect(indexOptions(`six==1.16.0\t--index-url ${IDX}\n`).index).toBeNull();
    expect(contentIndexOptions(`six==1.16.0\t--index-url ${IDX}\n`).index).toBe(IDX);
  });

  it("B7: a comment line ending in a backslash is not joined to the line under it, in the options reader itself", () => {
    // pip's join_lines never continues a comment line; the net's physical-line reading would catch it too.
    expect(indexOptions(`# run it from C:\\\n--index-url ${IDX}\nsix==1.16.0\n`).index).toBe(IDX);
    // A line that is no comment and ends in `\` is joined to the next with no space, as pip joins it.
    expect(indexOptions(`--index-url \\\n${IDX}\n`).index).toBe(IDX);
  });

  it("B8: an --index-url line longer than 4,096 characters is read by the options reader itself", () => {
    expect(indexOptions(`--index-url ${IDX} ${"--pre ".repeat(800)}\n`).index).toBe(IDX);
  });

  it("B8: an include on a line longer than 4,096 characters is followed, and its private index read", () => {
    // The include reader and the index reader take their lines apart since the includes were rewritten: with the
    // 4,096 cap put back on the include reader's lines, the case above still passed (the index reader read it), and
    // this include was dropped in silence, its private index never read (found by the full mutation run of
    // 2026-12-21: mutant RQ03 survived every test).
    write(project, { "requirements.txt": `-r base.txt ${"--pre ".repeat(800)}\nsix==1.16.0\n`, "base.txt": `--index-url ${IDX}\n` });
    const options = requirementIndexOptions(path.join(project, "requirements.txt"), project);
    expect(options.index).toBe(IDX);
    expect(options.unread).toEqual([]);
  });

  it("an include read for its options keeps its file's line ends as pip splits them", () => {
    write(project, { "requirements.txt": "-r base.txt\r", "base.txt": `six==1.16.0\r--index-url ${IDX}\r` });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).index).toBe(IDX);
  });
});

describe("review 5: what an answer shows of a value from the environment", () => {
  // Audit 2026-12-22 (S4) replaced this test's rule. It read "the notice names the variable's host" and expected
  // "Your npm registry is npm.zqcorp.dev (" and "... which puts it on npm.zqcorp.dev)": the file chooses where the
  // variable stands, so the host IS the variable's value (`registry=https://${DB_PASSWORD}.x.example/`).
  it("a registry that is wholly a variable: the notice shows it as written and names the variable, never its host or any of its value", () => {
    write(project, { ".npmrc": "registry=${ZQ_CORP_NPM}\n" });
    const rules = PrivatePackageRules.read([project], envOf({ ZQ_CORP_NPM: "https://npm.zqcorp.dev/zqSECRET/" }));
    expect(rules.npmRegistryNotice([project])).toMatch(/^Your npm registry is \$\{ZQ_CORP_NPM\} as written \(.*ZQ_CORP_NPM was read from this server's environment\), not the public registry\./);
    expect(rules.npmRegistryNotice([project])).toMatch(/If it only mirrors registry\.npmjs\.org, set FOURDA_PUBLIC_MIRRORS to its host to check them\.$/);
    expect(rules.npmRegistryNotice([project])).not.toMatch(/zqSECRET|zqcorp/);
    expect(rules.ecosystemWide("npm", project, false)).toMatch(/^npm installs it from \$\{ZQ_CORP_NPM\} \(.*ZQ_CORP_NPM was read from this server's environment\), not the public registry; set FOURDA_PUBLIC_MIRRORS to its host/);
    expect(rules.ecosystemWide("npm", project, false)).not.toMatch(/zqSECRET|zqcorp|puts it on/);
    // The ledger's fields for it: no host.
    expect(rules.privateRuleKind("npm", "left-pad", [project])).toEqual({ rule: "registry-wide", dir: path.resolve(project), host: null });
  });
  it("the variable in the host, the path, the userinfo or the query: as written, credentials off, never the value", () => {
    for (const [written, shown] of [
      ["https://${ZQ_V}.zqcorp.dev/", "https://${ZQ_V}.zqcorp.dev"],
      ["https://npm.zqcorp.dev/${ZQ_V}/acme/", "https://npm.zqcorp.dev/${ZQ_V}/acme"],
      ["https://user:${ZQ_V}@npm.zqcorp.dev/", "https://npm.zqcorp.dev"],
      ["https://npm.zqcorp.dev/r/?token=${ZQ_V}", "https://npm.zqcorp.dev/r"],
    ] as const) {
      write(project, { ".npmrc": `registry=${written}\n` });
      const rules = PrivatePackageRules.read([project], envOf({ ZQ_V: "zqSECRET7" }));
      const texts = [rules.npmRegistryNotice([project]) ?? "", rules.ecosystemWide("npm", project, false) ?? ""];
      expect([written, texts[0].startsWith(`Your npm registry is ${shown} as written (`), texts[1].startsWith(`npm installs it from ${shown} (`)]).toEqual([written, true, true]);
      expect([written, texts.some((t) => /zqSECRET7/i.test(t))]).toEqual([written, false]);
      expect(rules.privateRuleKind("npm", "left-pad", [project]).host).toBeNull();
    }
  });
});
