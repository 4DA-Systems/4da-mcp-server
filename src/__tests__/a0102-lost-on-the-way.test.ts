// SPDX-License-Identifier: Apache-2.0
/**
 * Five places where a reader went past a private source without a word (review of 2027-01-02; 6.7.2 withheld each): a bracket inside quotes
 * in `.yarnrc.yml`, a `members` pattern that leads cargo nowhere, a member's folder whose name holds a mark, a requirements line that ends
 * in a stray `\`, and a module of a go.work whose own go.mod holds NULs.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { cargoMembersByLines, strayedMembers, WorkspaceMembersNotRead } from "../live/cargo-members.js";
import { INCLUDE_CLOCK, INCLUDE_READ_MS, readingPipFiles, readRequirementsFile, requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import type { LockfileProblem } from "../live/lockfile-types.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { tomlDependencyEntries } from "../live/registry-spellings.js";
import { pep508DirectReferences } from "../live/private-configs.js";
import { CONFIG_READERS, manifestPrivateSources, parseYamlLines } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a0102-lost-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
/** Which of `names` may be asked about in a project of these files. */
function open(ecosystem: string, names: string[], files: Record<string, string>): string[] {
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  try {
    const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
    live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
    return names.filter((name) => live.lookupPrivateReason(ecosystem, name) === null);
  } finally {
    live.dispose();
  }
}

describe("a quote that opens no string, above a direct reference in pyproject.toml", () => {
  const REF = "zq-g @ git+https://zq.invalid/g.git";
  const SCREEN = '[tool.ruff]\nline-length = 100 # fits a 27" screen\n';
  const REGEX = "[tool.towncrier]\nregex = '''\n(?x) ^v \\\n  [0-9]+\n'''\n";
  const DEPS = `[project]\nname = "app"\nversion = "1"\ndependencies = [\n  "idna>=3",\n  "${REF}",\n]\n`;
  const names = (text: string) => pep508DirectReferences(text).map((ref) => ref.name);
  it("neither the private name is sent nor the public one withheld", () => {
    expect(open("PyPI", ["zq-g", "idna"], { "pyproject.toml": SCREEN + REGEX + DEPS })).toEqual(["idna"]);
  });
  const texts: Record<string, string> = {
    "a comment and a line that ends in a backslash": SCREEN + REGEX + DEPS,
    "the other way round": REGEX + SCREEN + DEPS,
    "a comment alone": SCREEN + DEPS,
    "an apostrophe in a comment": "# it's ours\n" + DEPS.replaceAll('"', "'"),
    "a comment inside the array": DEPS.replace('"idna>=3",', '"idna>=3", # 27"'),
    "a quote in a text of several lines": `[tool.x]\na = '''\n27" \\\n'''\n${DEPS}`,
    "a comment that ends in a backslash": `# 27" \\\n${DEPS}`,
    "the reference in a text of several lines": `${SCREEN}[project]\ndependencies = ["""\n${REF}""", """zq-\\\n  h @ git+https://zq.invalid/h.git"""]\n`,
  };
  for (const [name, text] of Object.entries(texts)) {
    it(name, () => {
      expect(names(text)[0]).toBe("zq-g");
      fs.writeFileSync(path.join(root, "pyproject.toml"), text);
      expect(manifestPrivateSources(root, "PyPI").map((one) => one.name)).toContain("zq-g");
    });
  }
  it("a name written over two lines, and one whose quote closes a line late", () => {
    expect(names(texts["the reference in a text of several lines"])).toEqual(["zq-g", "zq-h"]);
    expect(names(`x = y z\ndependencies = ["${REF}\n"]\n`)).toEqual(["zq-g"]);
    expect(names(`${SCREEN}x = "\\d"\n${DEPS}`)).toEqual(["zq-g"]);
  });
  for (const [name, text] of Object.entries({
    "Hatch's folder": `[project] # ours\nname = "app"\ndependencies = ["idna", "zq-g @ {root:uri}/../zq-g"]\n`,
    "a git address": `[project] # ours\nname = "app"\ndependencies = ["idna", "${REF}"]\n`,
    "an optional one": `[project.optional-dependencies] # ours\nx = ["idna", "${REF}"]\n`,
    "a group": `[dependency-groups] # ours\nx = ["idna", "${REF}"]\n`,
    "a group of PDM": `[tool.pdm.dev-dependencies]\nx = ["idna", "${REF}"]\n`,
    "uv's own": `[tool.uv] # ours\ndev-dependencies = ["idna", "${REF}"]\n`,
  })) {
    it(`a project by its lists alone, in a spelling the line reader passes: ${name}`, () => {
      expect(tomlDependencyEntries(text, "pyproject")).toBe(2);
      expect(open("PyPI", ["zq-g", "idna"], { "pyproject.toml": text })).toEqual(["idna"]);
    });
  }
  it("empty lists, and other lists, are no dependencies", () => {
    expect(tomlDependencyEntries(`[project] # a\ndependencies = []\nkeywords = ["a"]\n[tool.uv]\nenvironments = ["a"]\n`, "pyproject")).toBe(0);
  });
  it("a command in a text of several lines is no dependency, in a file that is TOML", () => {
    const tox = `[tool.tox]\nlegacy_tox_ini = """\n[testenv]\ncommands = pip install "idna @ git+https://github.com/kjd/idna"\n"""\n`;
    expect(open("PyPI", ["zq-g", "idna"], { "pyproject.toml": tox + DEPS })).toEqual(["idna"]);
    expect(open("PyPI", ["zq-g", "idna"], { "pyproject.toml": `${tox}x = "\\d"\n${DEPS}` })).toEqual([]);
  });
  it("each name once", () => {
    expect(names(DEPS)).toEqual(["zq-g"]);
  });
});

describe("a private address with no `-e`, and one in a constraints file", () => {
  const held: Record<string, string> = {
    "git, a bare address": "git+https://zq.invalid/lib.git@v1#egg=zq-i",
    "an archive": "https://zq.invalid/lib.zip#egg=zq-i",
    "behind another field": "git+https://zq.invalid/lib.git#subdirectory=a&egg=zq-i ; python_version > '3'  # ours",
    "extras": "git+https://zq.invalid/lib.git#egg=zq-i[x]",
    "a folder": "./lib#egg=zq-i",
    "a local address": "file:///srv/lib#egg=zq-i",
  };
  for (const [name, line] of Object.entries(held)) {
    it(`${name}: the name of its egg is withheld, and its last part as before`, () => {
      expect(open("PyPI", ["zq-i", "lib", "idna"], { "requirements.txt": `idna==3.7\n${line}\n` })).toEqual(["idna"]);
    });
  }
  it("an archive of PyPI's own host stays public, and a comment names nothing", () => {
    const url = "https://files.pythonhosted.org/packages/a/b/idna-3.7.zip#egg=idna";
    expect(open("PyPI", ["idna", "six"], { "requirements.txt": `${url}\nhttps://zq.invalid/a.zip # x&egg=six\nsix==1.16.0\n` })).toEqual(["idna", "six"]);
  });
  it("the file `-c` names gives the address", () => {
    const files = { "requirements.txt": "idna==3.7\nzq-i\nsix\n-c more.txt\n", "more.txt": "six==1.16.0\nzq-i @ https://zq.invalid/i-1.0.zip\n" };
    expect(open("PyPI", ["zq-i", "idna", "six"], files)).toEqual(["idna", "six"]);
    const conflict = `<<<<<<< a\nsix==1.16.0\n=======\nzq-i @ https://zq.invalid/i-1.0.zip\n>>>>>>> b\n`;
    expect(open("PyPI", ["zq-i"], { ...files, "more.txt": conflict })).toEqual([]);
  });
  it("once the index is not known, no further file of pip's settings is read", () => {
    const read = vi.spyOn(CONFIG_READERS, "pipOptionFile");
    try {
      const files = { "requirements.txt": "idna==3.7\n", ".venv/pyvenv.cfg": "home = x\n", ".venv/pip.conf": "[global]\nconstraint =\n    a.txt\n    b.txt\n    c.txt\n", "a.txt": "six==1\n", "b.txt": "-r not-there.txt\n", "c.txt": "six==1\n" };
      expect(open("PyPI", ["idna"], files)).toEqual([]);
      expect(read.mock.calls.map(([file]) => file)).toEqual(["a.txt", "b.txt"]);
    } finally {
      read.mockRestore();
    }
  });
});

describe("what was counted or thrown more than once", () => {
  it("the files pip's settings name are read under one bound, set back at the next reading", () => {
    const files: Record<string, string> = { "requirements.txt": "idna==3.7\n", ".venv/pyvenv.cfg": "home = x\n" };
    const names = Array.from({ length: 12 }, (_, n) => `c${n}.txt`);
    const conf = `[global]\nconstraint =\n${names.map((n) => `    ${n}\n`).join("")}`;
    files[".venv/pip.conf"] = conf;
    for (const name of names) files[name] = Array.from({ length: 50 }, (_, n) => `y==1 \\\n-r ${name}-${n}.txt\n`).join("");
    for (let n = 0; n < 3; n++) expect(open("PyPI", ["idna"], files)).toEqual(["idna"]);
    for (const name of names) files[name] = Array.from({ length: 100 }, (_, n) => `y==1 \\\n-r ${name}-${n}.txt\n`).join("");
    expect(open("PyPI", ["idna"], files)).toEqual([]);
  });
  it("and under one clock", () => {
    fs.writeFileSync(path.join(root, "c.txt"), "-r d.txt\n");
    fs.writeFileSync(path.join(root, "d.txt"), "six==1\n");
    const now = vi.spyOn(INCLUDE_CLOCK, "now").mockReturnValue(0);
    try {
      const read = () => requirementIndexOptions(path.join(root, "c.txt"), root).unread.length;
      const seen = readingPipFiles(() => [read(), now.mockReturnValue(INCLUDE_READ_MS + 1) && read()]);
      expect([...seen, read()]).toEqual([0, 1, 0]);
    } finally {
      now.mockRestore();
    }
  });
  it("hidden includes of a file read by itself are counted for that reading", () => {
    fs.writeFileSync(path.join(root, "c.txt"), Array.from({ length: 300 }, (_, n) => `y==1 \\\n-r n${n}.txt\n`).join(""));
    for (let n = 0; n < 5; n++) expect(readingPipFiles(() => requirementIndexOptions(path.join(root, "c.txt"), root)).unread).toEqual([]);
  });
  it("a refused pattern is thrown with no stack, and other errors keep theirs", () => {
    expect(new WorkspaceMembersNotRead("names x").stack).not.toContain("    at ");
    expect(new Error("x").stack).toContain("    at ");
  });
});

describe("a flow value in .yarnrc.yml with a bracket that is text, or that never closes", () => {
  const SERVER = "npmRegistryServer: https://zq.invalid/npm";
  const npm = (yarnrc: string) => open("npm", ["ms"], { "package.json": '{"name":"app","dependencies":{"ms":"^2.1.3"}}', ".yarnrc.yml": yarnrc });
  const values: Record<string, string> = {
    "a bracket in double quotes": '[{text: "request to [", level: discard}]',
    "one in single quotes": "['request to [']",
    "one after an escaped quote": '["a \\" ["]',
    "one after a doubled quote": "['it''s [']",
    "one in quotes on a line of its own": '[\n  "a [",\n  "b"]',
    "a bracket that is lost": "[false",
    "a quote that is lost": '["a]',
  };
  for (const [name, value] of Object.entries(values)) {
    it(`${name}: the private registry below it is read`, () => {
      expect(npm(`logFilters: ${value}\n${SERVER}\n`)).toEqual([]);
    });
  }
  it("a registry inside a document that is one mapping and does not close", () => {
    expect(npm('{enableScripts: [false, npmRegistryServer: "https://zq.invalid/npm"}\n')).toEqual([]);
  });
  const scoped = (yarnrc: string) => open("npm", ["@zq/x", "ms"], { "package.json": '{"name":"app","dependencies":{"ms":"^2.1.3"}}', ".yarnrc.yml": yarnrc });
  const MAP = `npmRegistryServer: "https://zq.invalid/npm"`;
  const below: Record<string, string> = {
    "a scope's map below its key, as Prettier writes a long one": `npmScopes:\n  zq:\n    {\n      ${MAP},\n      npmAlwaysAuth: true,\n    }\n`,
    "all scopes in one map below the key": `npmScopes:\n  {\n    zq: { ${MAP} },\n  }\n`,
    "on one line, the server not first": `npmScopes:\n  zq:\n    { npmAlwaysAuth: true, ${MAP} }\n`,
    "below a comment and a blank line": `npmScopes:\n  zq:\n\n    # ours\n    {\n      ${MAP},\n    }\n`,
    "a tag on the line between": `npmScopes:\n  zq:\n    !!map\n    ${MAP}\n`,
    "a tag before the map": `npmScopes:\n  zq:\n    !!map {\n      ${MAP} }\n`,
    "a scope whose settings are a text": `npmScopes:\n  zq: what\n`,
  };
  for (const [name, text] of Object.entries(below)) {
    it(`${name}: the scope is private, and it alone`, () => {
      expect(scoped(text)).toEqual(["ms"]);
      expect(scoped(`${text}nodeLinker: node-modules\n`)).toEqual(["ms"]);
    });
  }
  it("scopes under explicit keys are not read: every name is withheld", () => {
    expect(scoped(`npmScopes:\n  ? zq\n  : ${MAP}\n`)).toEqual([]);
  });
  it("a list below its key is its value, and a map further out is not", () => {
    expect(parseYamlLines("a:\n  [\n    b,\n  ]\nc: d\n")).toEqual({ map: { a: ["b"], c: "d" }, skipped: [], unread: null });
    expect(parseYamlLines("a:\n[b]\nc: d\n")).toEqual({ map: { a: {}, c: "d" }, skipped: [1], unread: null });
  });
  it("a tag or an anchor on a line of its own belongs to the value below it", () => {
    expect(parseYamlLines("a:\n  !!map\n  b: c\nd: &x\n  e: f\n")).toEqual({ map: { a: { b: "c" }, d: { e: "f" } }, skipped: [], unread: null });
  });
  it("a registry after a value that closed too early", () => {
    expect(npm('a: [b]] npmRegistryServer: "https://zq.invalid/npm"\n')).toEqual([]);
  });
  it("the same values above the public registry withhold nothing", () => {
    for (const value of Object.values(values)) expect(npm(`logFilters: ${value}\nnpmRegistryServer: https://registry.npmjs.org\n`), value).toEqual(["ms"]);
  });
  it("an apostrophe inside a word opens no quote: what follows the value is read, with nothing left over", () => {
    expect(parseYamlLines("a: [don't, {b: c}]\nd: e\n")).toEqual({ map: { a: ["don't", { b: "c" }], d: "e" }, skipped: [], unread: null });
  });
  it("a bracket in quotes, after an escaped quote too, is part of the value: nothing is left over", () => {
    expect(parseYamlLines('a: ["b [", c]\nd: e\n')).toEqual({ map: { a: ["b [", "c"], d: "e" }, skipped: [], unread: null });
    expect(parseYamlLines('a: ["b \\" [", c]\nd: e\n')).toEqual({ map: { a: ['b " [', "c"], d: "e" }, skipped: [], unread: null });
  });
  it("a list closed by the wrong bracket: what it swallowed is looked at", () => {
    expect(npm('a: [b} npmRegistryServer: "https://zq.invalid/npm"\n')).toEqual([]);
  });
  it("many values that never close are passed over once", () => {
    const started = process.cpuUsage();
    parseYamlLines("a: [\n".repeat(20_000));
    expect(process.cpuUsage(started).user / 1000).toBeLessThan(5_000);
  });
});

describe("a Cargo member its root does not show", () => {
  const CRATES_IO = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const LOCK = `version = 4\n\n[[package]]\nname = "m"\nversion = "1.0.0"\n\n[[package]]\nname = "once_cell"\nversion = "1.0.0"\n${CRATES_IO}`;
  const cargo = (folder: string, text: string) =>
    open("crates.io", ["zq-g", "once_cell"], {
      "Cargo.toml": text,
      "Cargo.lock": LOCK,
      [`${folder}/Cargo.toml`]: '[package]\nname = "m"\nversion = "1.0.0"\n[dependencies]\nonce_cell = "1"\nzq-g = { git = "https://zq.invalid/g" }\n',
    });
  for (const folder of ["crates", "vendor"]) {
    for (const pattern of [`/${folder}/*`, `\\${folder}\\m`, `${folder}/***`, `${folder}/**m`]) {
      it(`${pattern}: its git crate is withheld, the installed one is not`, () => {
        expect(cargo(`${folder}/m`, `[workspace]\nmembers = ['${pattern}']\n`)).toEqual(["once_cell"]);
      });
    }
  }
  for (const name of ["it's", "a,b", "a=b", "a[1]"]) {
    it(`a folder named ${name} in a root that is not TOML`, () => {
      expect(cargo(`vendor/${name}`, `[workspace]\nmembers = ["vendor/${name}"]\nx\n`)).toEqual(["once_cell"]);
    });
  }
  it("a pattern with its backslashes doubled, in a root that is not TOML", () => {
    for (const folder of ["crates/m", "vendor/m"]) {
      const pattern = JSON.stringify(`/${folder}`.replaceAll("/", "\\"));
      expect(cargo(folder, `[workspace]\nmembers = [${pattern}]\nx\n`), pattern).toEqual(["once_cell"]);
    }
    expect(cargoMembersByLines(`members = ["\\\\\\\\192.0.2.1\\\\s", '\\\\192.0.2.1\\s']\n`)).toEqual(["\\\\192.0.2.1\\s", "\\\\192.0.2.1\\s"]);
  });
  it("1,500 refused patterns beside 1,500 exclusions are read in one go", () => {
    const list = (name: (n: number) => string) => JSON.stringify(Array.from({ length: 1_500 }, (_, n) => name(n)));
    const started = process.cpuUsage();
    expect(cargo("vendor/m", `[workspace]\nmembers = ${list((n) => `/crates/a${n}.`).replace("[", '["vendor/m", ')}\nexclude = ${list((n) => `x/e${n}`)}\n`)).toEqual(["once_cell"]);
    expect(process.cpuUsage(started).user / 1000).toBeLessThan(5_000);
  });
  it("a member that is excluded is left out, under a stray pattern and a refused one", () => {
    for (const first of ["/vendor/*", "vendor/a."]) {
      const crate = `[workspace]\nmembers = ["${first}", "vendor/*"]\nexclude = ["vendor/m"]\n`;
      expect(cargo("vendor/m", crate), first).toContain("zq-g");
    }
  });
  it("an ordinary pattern is not listed a second time", () => {
    expect(strayedMembers(["crates/*", "crates/**/m", "**", "a/b", "./x", "", "/"])).toEqual([]);
    expect(strayedMembers(["/a/*", "a/***/b"])).toEqual(["a/*", "a/*/b"]);
    // The text of a share is nobody's folder in the project.
    expect(strayedMembers(["//192.0.2.1/s", "\\\\192.0.2.1\\s", "/\\192.0.2.1/s"])).toEqual([]);
  });
});

describe("a requirements line that ends in a stray backslash", () => {
  const python = (text: string, more = "zq-i @ https://zq.invalid/i-1.0.zip\n") => open("PyPI", ["zq-e", "zq-i", "idna"], { "requirements.txt": text, "req/more.txt": more });
  it("an editable git package above a file it includes: both stay private", () => {
    expect(python("-e git+https://zq.invalid/e.git#egg=zq-e\\\n-r req/more.txt\nidna==3.7\n")).toEqual(["idna"]);
  });
  it("a private index in the file it includes: every name is withheld, as with no backslash", () => {
    for (const option of ["-r", "-c"]) {
      for (const end of ["\\\n", "\n"]) expect(python(`-e git+https://zq.invalid/e.git#egg=zq-e${end}${option} req/more.txt\nidna==3.7\n`, "--index-url https://zq.invalid/simple\n"), option + end).toEqual([]);
    }
  });
  it("a direct reference on the line that is taken in", () => {
    expect(python("idna==3.7\\\nzq-i @ https://zq.invalid/i-1.0.zip\n")).not.toContain("zq-i");
  });
  it("a file named on a line that was taken in, and not there or outside the project: nothing is said of it", () => {
    for (const target of ["missing.txt", "../outside.txt", "https://zq.invalid/r.txt"]) {
      const file = path.join(root, "requirements.txt");
      fs.writeFileSync(file, `idna==3.7 \\\n-r ${target}\n`);
      const problems: LockfileProblem[] = [];
      readRequirementsFile(file, new Set(), root, problems);
      expect(problems, target).toEqual([]);
    }
  });
  it("files that include each other on such lines hold the server for seconds no longer, and withhold what they list", () => {
    const files: Record<string, string> = {};
    for (let n = 0; n < 100; n++) files[n === 0 ? "requirements.txt" : `n${n}.txt`] = Array.from({ length: 100 }, (_, k) => `y==1 \\\n-r ${k === 0 ? "requirements" : `n${k}`}.txt\n`).join("");
    files["n99.txt"] += "zq-e @ https://zq.invalid/e-1.0.zip\n";
    const started = process.cpuUsage();
    expect(open("PyPI", ["zq-e"], files)).toEqual([]);
    expect(process.cpuUsage(started).user / 1000).toBeLessThan(5_000);
  });
  it("one file that includes more than are followed: what the last of them holds is withheld", () => {
    const files: Record<string, string> = { "requirements.txt": Array.from({ length: 1_002 }, (_, k) => `y==1 \\\n-r r/${k}.txt\n`).join("") };
    files["r/1001.txt"] = "zq-e @ https://zq.invalid/e-1.0.zip\n";
    expect(open("PyPI", ["zq-e"], files)).toEqual([]);
    // One file under a thousand spellings, then another.
    const spelled = (n: number) => `${n.toString(2).padStart(10, "0").replaceAll("1", ".//").replaceAll("0", "./")}a.txt`;
    const same = Array.from({ length: 1_001 }, (_, n) => `y==1 \\\n-r ${spelled(n)}\n`).join("");
    expect(open("PyPI", ["zq-i"], { "requirements.txt": `${same}y==1 \\\n-r last/b.txt\n`, "a.txt": "idna==3.7\n", "last/b.txt": "zq-i @ https://zq.invalid/i-1.0.zip\n" })).toEqual([]);
  });
  it("a hash on the next line, and a hidden file that is not there, withhold nothing", () => {
    expect(python("idna==3.7 \\\n    --hash=sha256:aa\n")).toContain("idna");
    expect(open("PyPI", ["idna", "flask"], { "requirements.txt": "idna==3.7 \\\n-r missing.txt\n" })).toEqual(["idna", "flask"]);
  });
});

it("a module of a go.work whose own go.mod holds NULs: what the go.work replaces by a folder stays private", () => {
  const files = {
    "go.work": "go 1.22\n\nuse ./a\n\nreplace example.com/zq-w => ../w\n",
    "a/go.mod": "module example.com/zq-a\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\nrequire example.com/zq-w v1.0.0\0\n",
  };
  expect(open("Go", ["example.com/zq-w", "github.com/pkg/errors"], files)).toEqual(["github.com/pkg/errors"]);
});
