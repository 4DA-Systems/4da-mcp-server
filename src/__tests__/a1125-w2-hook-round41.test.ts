// SPDX-License-Identifier: Apache-2.0
/**
 * Round 41: what an independent blind check of round 40's head found (review-hook36).
 * F1: pyproject.toml's [project] dynamic was inert metadata, so `dependencies = [..]` replaced by
 *     `dynamic = ["dependencies"]` went ahead and the backend (setuptools from setup.py or setup.cfg,
 *     Poetry from [tool.poetry.dependencies]) supplied requirements the hook never read; a changed
 *     build-system build-backend went ahead too. Now dynamic is a list of field names
 *     (PY_DYNAMIC_FREE_FIELDS go ahead, any other name added or removed is held, a value that is not
 *     a list of strings is held), and a build backend changed or removed in an existing table, or
 *     added to one, is held; one added with a new [build-system] table goes ahead (requires judged).
 * F2: every key of every promised kind that names member folders is on MEMBER_FOLDER_KEYS, each goes
 *     ahead, and the contract's L1 says so.
 * F3: (a) an Edit of a CRLF configuration file whose old text uses LF is matched as a manifest's is;
 *     (b) an .npmrc credential key whose host carries a port is a credential key.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as hook from "../../hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const mod = hook as unknown as Record<string, unknown>;
const SOURCE = readFileSync(join(HERE, "..", "..", "hooks", "manifest-edit.mjs"), "utf8");
const CONTRACT = SOURCE.slice(SOURCE.indexOf(" * THE CONTRACT\n"), SOURCE.indexOf(" * NOTES ON HOW IT READS\n")).replace(/\n \* ?/g, " ");

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
  // A started ledger (the hook denies nothing before one), with an answer for the backends below.
  s.ledger([
    { ecosystem: "PyPI", package: "hatchling", version: "1.27.0", verdict: "proceed" },
    { ecosystem: "PyPI", package: "setuptools", version: "75.8.0", verdict: "proceed" },
    { ecosystem: "PyPI", package: "pdm-backend", version: "2.4.3", verdict: "avoid", reason: "test avoid" },
    { ecosystem: "npm", package: "lodash", version: "4.17.20", verdict: "avoid", reason: "test avoid" },
  ]);
});
afterEach(() => s.dispose());

/** The names dynamic must hold freely, `version` first (the common one), and the other metadata fields. */
const FREE = ["version", "readme", "description", "classifiers", "license", "authors", "urls", "keywords", "scripts", "gui-scripts", "entry-points", "maintainers", "requires-python", "license-files", "import-names", "import-namespaces"];
const ELSEWHERE ="take this project's requirements from another file or table";
const SETUP_PY = 'from setuptools import setup\nsetup(install_requires=["requests==2.19.0"])\n';

describe("F1: [project] dynamic is read as a list of field names", () => {
  const SETUPTOOLS = '[build-system]\nrequires = ["setuptools==75.8.0"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "dyn"\nversion = "0.1.0"\ndependencies = ["six==1.16.0"]\n';
  const POETRY = '[project]\nname = "p"\nversion = "0.1.0"\ndependencies = ["six==1.16.0"]\n\n[tool.poetry.dependencies]\nrequests = "2.19.0"\n';
  const DYN_VERSION = SETUPTOOLS.replace('version = "0.1.0"\ndependencies = ["six==1.16.0"]\n', 'dynamic = ["version"]\n');
  const WITH_TABLE = `${DYN_VERSION}\n[tool.setuptools.dynamic]\nversion = { attr = "dyn.__version__" }\ndependencies = { file = ["requirements.in"] }\n`;
  const cases: Array<[string, string, string, string]> = [
    ["setuptools: static dependencies replaced by dynamic (the reviewer's proof)", SETUPTOOLS, 'dependencies = ["six==1.16.0"]\n', 'dynamic = ["dependencies"]\n'],
    ["setuptools: dynamic optional-dependencies added", SETUPTOOLS, 'version = "0.1.0"\n', 'version = "0.1.0"\ndynamic = ["optional-dependencies"]\n'],
    ["setuptools: dependencies added to dynamic = [\"version\"]", DYN_VERSION, 'dynamic = ["version"]', 'dynamic = ["version", "dependencies"]'],
    ["setuptools: the same with a [tool.setuptools.dynamic] table already there", WITH_TABLE, 'dynamic = ["version"]', 'dynamic = ["version", "dependencies"]'],
    ["Poetry: [tool.poetry.dependencies] takes over", POETRY, 'dependencies = ["six==1.16.0"]\n', 'dynamic = ["dependencies"]\n'],
    ["dependencies removed from dynamic", DYN_VERSION.replace('dynamic = ["version"]', 'dynamic = ["version", "dependencies"]'), 'dynamic = ["version", "dependencies"]', 'dynamic = ["version"]'],
    ["optional-dependencies removed from dynamic", DYN_VERSION.replace('dynamic = ["version"]', 'dynamic = ["optional-dependencies"]'), 'dynamic = ["optional-dependencies"]\n', ""],
  ];
  it.each(cases)("%s: an Edit is denied, saying where the requirements then come from", (_label, before, oldText, newText) => {
    s.file("setup.py", SETUP_PY);
    const f = s.file("pyproject.toml", before);
    const r = s.edit(f, oldText, newText);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(ELSEWHERE);
    expect(r.text).toContain("The user can make this edit themselves");
  });
  it.each(cases)("%s: a Write is denied", (_label, before, oldText, newText) => {
    const f = s.file("pyproject.toml", before);
    const r = s.write(f, before.replace(oldText, newText));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(ELSEWHERE);
  });
  it("a new file that names dependencies dynamic is denied", () => {
    const r = s.write(join(s.project, "sub", "pyproject.toml"), '[project]\nname = "n"\ndynamic = ["version", "dependencies"]\n');
    expect(r.decision, r.text).toBe("deny");
  });
  it.each([
    ["a string", 'dynamic = "dependencies"'],
    ["a list holding a number", "dynamic = [1]"],
    ["a nested list", 'dynamic = [["dependencies"]]'],
    ["a list holding a table", 'dynamic = [{ name = "dependencies" }]'],
    ["a table", "dynamic = { dependencies = true }"],
    ["a boolean", "dynamic = true"],
  ])("a dynamic value that is not a list of strings (%s) is held", (_label, line) => {
    const base = '[project]\nname = "n"\nversion = "0.1.0"\n';
    const f = s.file("pyproject.toml", base);
    const r = s.write(f, `${base}${line}\n`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("dynamic");
  });
  it("a made-up name in dynamic is held (default deny)", () => {
    const f = s.file("pyproject.toml", DYN_VERSION);
    const r = s.edit(f, 'dynamic = ["version"]', 'dynamic = ["version", "build-requirements"]');
    expect(r.decision, r.text).toBe("deny");
  });
  it("PY_DYNAMIC_FREE_FIELDS: the [project] metadata fields, none that carries requirements", () => {
    const free = mod.PY_DYNAMIC_FREE_FIELDS as string[];
    expect(Object.isFrozen(free)).toBe(true);
    expect(free[0]).toBe("version");
    for (const n of FREE) expect(free, n).toContain(n);
    for (const n of ["dependencies", "optional-dependencies", "name", "dynamic"]) expect(free, n).not.toContain(n);
    for (const n of free) expect(mod.PY_PROJECT_KEYS as string[], n).toContain(n);
  });
  it.each(FREE.map((n) => [n]))("dynamic = [%j] goes ahead (Edit and Write)", (name) => {
    const base = '[build-system]\nrequires = ["setuptools==75.8.0"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "dyn"\ndependencies = ["six==1.16.0"]\n';
    const f = s.file("pyproject.toml", base);
    const edited = s.edit(f, 'name = "dyn"\n', `name = "dyn"\ndynamic = ["${name}"]\n`);
    expect(edited.decision, edited.text).toBe("allow");
    expect(s.write(f, base.replace('name = "dyn"\n', `name = "dyn"\ndynamic = ["${name}"]\n`)).decision).toBe("allow");
    // Removed again from a file that holds it.
    const holding = s.file("pyproject.toml", base.replace('name = "dyn"\n', `name = "dyn"\ndynamic = ["${name}"]\n`));
    expect(s.edit(holding, `dynamic = ["${name}"]\n`, "").decision).toBe("allow");
  });
  it("several free names at once, in any order, as a multi-line list, go ahead", () => {
    const f = s.file("pyproject.toml", '[project]\nname = "n"\ndynamic = ["version"]\n');
    const r = s.edit(f, 'dynamic = ["version"]', 'dynamic = [\n  "readme",\n  "version",\n  "classifiers",\n]');
    expect(r.decision, r.text).toBe("allow");
  });
});

describe("F1, the precision set: [tool.setuptools.dynamic] names requirements files only for the requirement fields", () => {
  const BASE = '[build-system]\nrequires = ["setuptools==75.8.0"]\nbuild-backend = "setuptools.build_meta"\n\n[project]\nname = "d"\ndynamic = ["version", "readme", "dependencies"]\n';
  it.each([
    ["a readme file", '\n[tool.setuptools.dynamic]\nreadme = { file = ["README.md", "CHANGELOG.md"], content-type = "text/markdown" }\n'],
    ["a version file", '\n[tool.setuptools.dynamic]\nversion = { file = "VERSION" }\n'],
    ["a description file, as a dotted key", '\n[tool.setuptools]\ndynamic.description = { file = "DESCRIPTION.txt" }\n'],
  ])("%s that is not there goes ahead (it was read as a requirements file and held)", (_label, table) => {
    const f = s.file("pyproject.toml", BASE);
    const r = s.write(f, `${BASE}${table}`);
    expect(r.decision, r.text).toBe("allow");
  });
  it.each([
    ["dependencies", '\n[tool.setuptools.dynamic]\ndependencies = { file = ["requirements.in"] }\n'],
    ["optional-dependencies", '\n[tool.setuptools.dynamic.optional-dependencies]\ndev = { file = ["requirements.in"] }\n'],
    ["both, in one inline table", '\n[tool.setuptools]\ndynamic = { readme = { file = "README.md" }, dependencies = { file = ["requirements.in"] } }\n'],
  ])("a requirements file of %s is still read: missing, held; naming an avoided release, held", (_label, table) => {
    s.ledger([{ ecosystem: "PyPI", package: "black", version: "24.1.0", verdict: "avoid", reason: "test avoid" }]);
    const f = s.file("pyproject.toml", BASE);
    const missing = s.write(f, `${BASE}${table}`);
    expect(missing.decision, missing.text).toBe("deny");
    s.file("requirements.in", "black==24.1.0\n");
    const avoided = s.write(f, `${BASE}${table}`);
    expect(avoided.decision, avoided.text).toBe("deny");
    expect(avoided.text).toContain("black");
  });
});

describe("F1: the build backend", () => {
  const PROJECT = '[project]\nname = "b"\nversion = "0.1.0"\ndependencies = ["six==1.16.0"]\n';
  const HATCH = `[build-system]\nrequires = ["hatchling==1.27.0"]\nbuild-backend = "hatchling.build"\n\n${PROJECT}`;
  it("added together with a new [build-system] table: goes ahead, its requires judged", () => {
    const f = s.file("pyproject.toml", PROJECT);
    expect(s.write(f, HATCH).decision).toBe("allow");
    expect(s.edit(f, '[project]\n', '[build-system]\nrequires = ["hatchling==1.27.0"]\nbuild-backend = "hatchling.build"\n\n[project]\n').decision).toBe("allow");
    // The requires of the new table are judged: an avoid answer holds it.
    const r = s.write(f, HATCH.replace('"hatchling==1.27.0"', '"pdm-backend==2.4.3"').replace('"hatchling.build"', '"pdm.backend"'));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("pdm-backend");
  });
  it.each([
    ["changed", HATCH, (t: string) => t.replace('build-backend = "hatchling.build"', 'build-backend = "setuptools.build_meta"')],
    ["changed to the legacy backend", HATCH, (t: string) => t.replace('build-backend = "hatchling.build"', 'build-backend = "setuptools.build_meta:__legacy__"')],
    ["removed", HATCH, (t: string) => t.replace('build-backend = "hatchling.build"\n', "")],
    ["removed with its whole table", HATCH, () => PROJECT],
    ["added to a table that had none", HATCH.replace('build-backend = "hatchling.build"\n', ""), (t: string) => t.replace('requires = ["hatchling==1.27.0"]\n', 'requires = ["hatchling==1.27.0"]\nbuild-backend = "hatchling.build"\n')],
  ])("%s in an existing [build-system] table: held", (_label, before, change) => {
    const f = s.file("pyproject.toml", before);
    const r = s.write(f, change(before));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("build backend");
    expect(r.text).toContain("The user can make this edit themselves");
  });
  it("a requires change in an existing table is judged as before (a proceed answer lets it through, an avoid one holds it)", () => {
    const base = HATCH.replace('"hatchling==1.27.0"', '"setuptools==75.8.0", "hatchling==1.27.0"');
    const f = s.file("pyproject.toml", base);
    expect(s.edit(f, '"setuptools==75.8.0", ', "").decision).toBe("allow");
    const r = s.edit(f, '"setuptools==75.8.0", ', '"pdm-backend==2.4.3", ');
    expect(r.decision, r.text).toBe("deny");
  });
  it("an unchanged backend: an edit elsewhere goes ahead", () => {
    const f = s.file("pyproject.toml", HATCH);
    expect(s.edit(f, 'version = "0.1.0"', 'version = "0.1.1"').decision).toBe("allow");
  });
});

describe("F2: every key that names member folders goes ahead, and the contract says so once", () => {
  it("MEMBER_FOLDER_KEYS names a list for each promised kind; INERT_MEMBER_KEYS is the pyproject.toml one", () => {
    const keys = mod.MEMBER_FOLDER_KEYS as Record<string, string[]>;
    expect(Object.keys(keys).sort()).toEqual([...(mod.PROMISED_MANIFESTS as string[])].sort());
    expect(keys["pyproject.toml"]).toBe(mod.INERT_MEMBER_KEYS);
    expect(keys["package.json"]).toEqual(["workspaces", "workspaces.packages"]);
    expect(keys["pnpm-workspace.yaml"]).toEqual(["packages"]);
    expect(keys["Cargo.toml"]).toEqual(["workspace.members", "workspace.default-members", "workspace.exclude"]);
    expect(keys["go.mod"]).toEqual(["use"]);
    for (const v of Object.values(keys)) expect(Object.isFrozen(v)).toBe(true);
  });
  it("the contract names MEMBER_FOLDER_KEYS in P3 and in one L1 sentence that says the members' manifests are read as they stand", () => {
    expect(CONTRACT).toContain("apart from the entries on INERT_MEMBER_KEYS, which name member folders of a workspace (MEMBER_FOLDER_KEYS, L1)");
    expect(CONTRACT.match(/L1: a key that names member folders of a workspace/g)?.length).toBe(1);
    expect(CONTRACT).toMatch(/the members' own manifests are read by the tool as they stand, unjudged by this edit \[test: a1125-w2-hook-round41/);
  });
  it.each([
    ["package.json", '{\n  "name": "root",\n  "private": true\n}\n', '{\n  "name": "root",\n  "private": true,\n  "workspaces": ["packages/*"]\n}\n'],
    ["package.json", '{\n  "name": "root",\n  "private": true\n}\n', '{\n  "name": "root",\n  "private": true,\n  "workspaces": { "packages": ["packages/*"] }\n}\n'],
    ["package.json", '{\n  "name": "root",\n  "workspaces": ["a"]\n}\n', '{\n  "name": "root",\n  "workspaces": ["a", "b"]\n}\n'],
    ["pnpm-workspace.yaml", "catalog:\n  ms: 2.1.3\n", "packages:\n  - 'packages/*'\ncatalog:\n  ms: 2.1.3\n"],
    ["Cargo.toml", '[package]\nname = "root"\nversion = "0.1.0"\nedition = "2021"\n', '[package]\nname = "root"\nversion = "0.1.0"\nedition = "2021"\n\n[workspace]\nmembers = ["crates/*"]\n'],
    ["Cargo.toml", '[workspace]\nmembers = ["a"]\n', '[workspace]\nmembers = ["a", "b"]\ndefault-members = ["a"]\n'],
    ["Cargo.toml", '[workspace]\nmembers = ["a", "b"]\n', '[workspace]\nmembers = ["a", "b"]\nexclude = ["b"]\n'],
    ["go.work", "go 1.22\n", "go 1.22\n\nuse ./a\n"],
    ["go.work", "go 1.22\n\nuse ./a\n", "go 1.22\n\nuse (\n\t./a\n\t./b\n)\n"],
    ["pyproject.toml", '[project]\nname = "root"\nversion = "0.1.0"\n', '[project]\nname = "root"\nversion = "0.1.0"\n\n[tool.uv.workspace]\nmembers = ["packages/*"]\n'],
  ])("%s: a member-folder key added goes ahead (%#)", (name, before, after) => {
    const f = s.file(name, before);
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("allow");
  });
});

describe("F3 a: an Edit of a CRLF configuration file is matched with its line ends read as LF", () => {
  it("an inert key changed by an old text written with LF goes ahead (it was held as not read)", () => {
    const f = s.file(".npmrc", "fund=false\r\naudit=true\r\n");
    const r = s.edit(f, "fund=false\naudit=true", "fund=false\naudit=false");
    expect(r.decision, r.text).toBe("allow");
  });
  it("a registry key changed that way is held for the key, not as a file not read", () => {
    const f = s.file(".npmrc", "fund=false\r\nregistry=https://registry.npmjs.org/\r\n");
    const r = s.edit(f, "fund=false\nregistry=https://registry.npmjs.org/", "fund=false\nregistry=https://registry.example.invalid/");
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).not.toContain("could not read");
  });
  it("other formats: a TOML and an ini file of pip", () => {
    const uv = s.file("uv.toml", "native-tls = true\r\nlink-mode = \"copy\"\r\n");
    expect(s.edit(uv, 'native-tls = true\nlink-mode = "copy"', 'native-tls = false\nlink-mode = "copy"').decision).toBe("allow");
    const pip = s.file("pip.conf", "[global]\r\ntimeout = 60\r\nretries = 2\r\n");
    expect(s.edit(pip, "timeout = 60\nretries = 2", "timeout = 30\nretries = 2").decision).toBe("allow");
    expect(s.edit(pip, "timeout = 60\nretries = 2", "timeout = 60\nretries = 2\nindex-url = https://pypi.example.invalid/simple").decision).toBe("deny");
  });
  it("an old text that is in the file neither way is still not read", () => {
    const f = s.file(".npmrc", "fund=false\r\n");
    const r = s.edit(f, "fund=true\n", "fund=false\n");
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("could not read");
  });
  it("a MultiEdit whose steps each use LF", () => {
    const f = s.file(".npmrc", "fund=false\r\naudit=true\r\nloglevel=warn\r\n");
    const r = s.run({ session_id: "s", cwd: s.project, hook_event_name: "PreToolUse", tool_name: "MultiEdit", tool_input: { file_path: f, edits: [{ old_string: "fund=false\naudit=true", new_string: "fund=true\naudit=true" }, { old_string: "audit=true\nloglevel=warn", new_string: "audit=false\nloglevel=warn" }] } });
    expect(r.decision, r.text).toBe("allow");
  });
});

describe("F3 b: an .npmrc credential key whose registry host carries a port", () => {
  it.each(["//localhost:4873/:_authToken=${NPM_TOKEN}", "//127.0.0.1:9/:_authToken=${NPM_TOKEN}", "//localhost:4873/npm/:_password=${NPM_PASS}", "//registry.example.invalid:8443/path/:always-auth=true"])("%s goes ahead, as the form without a port does", (line) => {
    const f = s.file(".npmrc", "fund=false\n");
    expect(s.write(f, `fund=false\n${line.replace(/:\d+\//, "/")}\n`).decision, "without the port").toBe("allow");
    const r = s.write(f, `fund=false\n${line}\n`);
    expect(r.decision, r.text).toBe("allow");
  });
  it.each(["//localhost:abc/:_authToken=x", "//localhost:4873:_authToken=x", "//localhost:4873/:registry=https://registry.example.invalid/", "registry=http://localhost:4873/", "//localhost:4873/:_authTokenx=y"])("%s: still held (nothing wider)", (line) => {
    const f = s.file(".npmrc", "fund=false\n");
    const r = s.write(f, `fund=false\n${line}\n`);
    expect(r.decision, r.text).toBe("deny");
  });
});
