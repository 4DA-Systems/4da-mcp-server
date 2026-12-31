// SPDX-License-Identifier: Apache-2.0
/**
 * The fifth review of the file readers and the private-name rules (2026-12-29): T1, V1, U1 and X1.
 *
 * - T1: a whole TOML file that holds one `=======` line (the underline of a seven-letter title in a readme written into
 *   a manifest) is no file in a merge conflict, and its ecosystem's public names are checked.
 * - D1 (the last look at these fixes): a file that is not whole with only a `=======` line left is what remains of a
 *   conflict resolved by half, and is read as one: what either side makes private stays private.
 * - The last look at D1's fix and at five more commits (2026-12-29): the divider inside an array or an inline table that
 *   spans lines (F1), a table header with a bracket missing (F2), and a Pipfile alone below the root that is not read (F3).
 * - The lead's sweep (out\sweep of the audit: 53 whole layouts that each make one name private, the private-making file
 *   broken in every simple way, 3,822 forms, this build beside 6.7.2): the three forms this build sent and 6.7.2 withheld.
 * - V1: a dependency just added to pyproject.toml, which uv.lock or poetry.lock does not hold yet, is judged as any new
 *   name is: where an index of the project serves any name, no tool sends it (dependency_health and upgrade_planner did,
 *   with nobody naming it; in 6.7.2 too).
 * - U1: a uv workspace member's own sources are read beside a uv.lock that lists the member (in 6.7.2 too).
 * - X1: a value that lists several indexes in one string is judged URL by URL.
 *
 * Every request is recorded by a stubbed fetch: nothing leaves the process. Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { FourDADatabase } from "../db.js";
import { isWholeToml } from "../live/conflict-sides.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { tomlSyntaxProblem } from "../live/toml-syntax.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups, UNLOCKED_READ } from "../project-tree.js";
import { merged } from "./helpers/a1228-conflict-inputs.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

let scratch: string;
let root: string;
let sent: string[];
beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1229-readers5-")));
  root = path.join(scratch, "project");
  sent = [];
  vi.stubEnv("FOURDA_OFFLINE", undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      sent.push(`${decodeURIComponent(url)} ${body}`);
      if (url.endsWith("/v1/querybatch")) return new Response(JSON.stringify({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) }), { status: 200 });
      return new Response(JSON.stringify({ error: "Not found" }), { status: 404 });
    }),
  );
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  clearLiveIntelligence();
  resetPrivateGuard();
  fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
});

const write = (files: Record<string, string>) => {
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
};
const walk = () => {
  const { entries, discovery } = scanProjectTree(root);
  return { groups: treeResolutionGroups(entries), discovery };
};
/** The live layer of a project of these files, made the server's. */
function project(files: Record<string, string>): LiveIntelligence {
  fs.rmSync(root, { recursive: true, force: true });
  resetPrivateGuard();
  write(files);
  const live = new LiveIntelligence(null);
  const { groups, discovery } = walk();
  live.initFromProjectTree(root, groups, discovery);
  setLiveIntelligence(live);
  return live;
}
async function call(tool: string, args: Record<string, unknown>): Promise<Record<string, unknown>> {
  const db = new FourDADatabase(path.join(scratch, `standalone-${Math.random().toString(36).slice(2)}.db`));
  try {
    const result = (await dispatchTool(tool, db, args)) as { content: Array<{ text: string }> };
    return JSON.parse(result.content[0].text) as Record<string, unknown>;
  } finally {
    db.close();
  }
}
/** The requests that hold a name, after the tools that ask with nobody naming it. */
const unasked = async (name: RegExp) => {
  sent = [];
  for (const tool of ["vulnerability_scan", "dependency_health", "upgrade_planner"]) await call(tool, {});
  await call("what_should_i_know", { task: "fix a bug in the parser" });
  return sent.filter((s) => name.test(s));
};
/** The requests that hold a name when it is asked about. */
const asked = async (ecosystem: string, name: string) => {
  sent = [];
  await call("dependency_check", { items: [{ ecosystem, package: name, to: "1.0.0" }] });
  await call("upgrade_impact", { package: name, ecosystem, from_version: "1.0.0", to_version: "2.0.0" });
  return sent.filter((s) => s.includes(name));
};

const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
const INDEX = "https://pypi.zq-priv.invalid/simple";
const GIT = "https://git.zq-priv.invalid/l.git";

// ---------------------------------------------------------------------------------------------------------------- T1

const TITLE = "License\n=======\nMIT\n";
/** [what, ecosystem, a public name no file holds, the file, its text around `notes`, the other files]. */
type Whole = [string, string, string, string, (notes: string, more?: string) => string, Record<string, string>];
const PY = (notes: string, more = "") => `[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["flask"${more && `, ${more}`}]\n[project.readme]\ncontent-type = "text/x-rst"\ntext = """\n${notes}"""\n`;
const CARGO = (notes: string, more = "") => `[package]\nname = "x"\nversion = "0.1.0"\ndescription = """\n${notes}"""\n[dependencies]\nserde = "1"\n${more}`;
const PNPM = (notes: string, more = "") => `packages:\n  - "p"\n${more}# notes\n${notes.split("\n").map((l) => (l === "" || /^[<=>]{7}/.test(l) ? l : `# ${l}`)).join("\n")}\n`;
const NPM_BESIDE = { "package.json": J({ name: "x", dependencies: { ms: "^2" } }), "p/package.json": J({ name: "zq-p" }) };
const WHOLE: Whole[] = [
  ["pyproject.toml at the root", "PyPI", "requests", "pyproject.toml", PY, {}],
  ["pyproject.toml below the root", "PyPI", "requests", "s/pyproject.toml", PY, { "package.json": J({ name: "r" }), "requirements.txt": "idna==3.0\n" }],
  ["pyproject.toml of a uv workspace member, beside a uv.lock", "PyPI", "requests", "w/x/pyproject.toml", PY, { "pyproject.toml": '[project]\nname = "r"\nversion = "1"\ndependencies = ["idna"]\n[tool.uv.workspace]\nmembers = ["w/*"]\n', "uv.lock": 'version = 1\n\n[[package]]\nname = "x"\nversion = "0.1.0"\nsource = { editable = "w/x" }\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n' }],
  ["Cargo.toml at the root", "crates.io", "rand", "Cargo.toml", CARGO, { "src/lib.rs": "" }],
  ["Cargo.toml of a member", "crates.io", "rand", "m/Cargo.toml", CARGO, { "Cargo.toml": '[workspace]\nmembers = ["m"]\n', "m/src/lib.rs": "" }],
  ["pnpm-workspace.yaml at the root", "npm", "lodash", "pnpm-workspace.yaml", PNPM, NPM_BESIDE],
  ["pnpm-workspace.yaml below the root", "npm", "lodash", "s/pnpm-workspace.yaml", PNPM, { "package.json": J({ name: "r" }), "s/package.json": NPM_BESIDE["package.json"], "s/p/package.json": NPM_BESIDE["p/package.json"] }],
];
/** What makes `zq-lib` private in each kind of file. */
const PRIVATE: Record<string, string> = { "pyproject.toml": `"zq-lib @ git+${GIT}"`, "Cargo.toml": `zq-lib = { git = "${GIT}" }\n`, "pnpm-workspace.yaml": `overrides:\n  zq-lib: git+${GIT}\n` };

describe("T1: a whole file with one `=======` line is read as the whole file it is", () => {
  // TOML only: there such a line can stand in a string. A YAML file with a bare `=======` line is no YAML at all (D1 below).
  it.each(WHOLE.filter(([, , , file]) => file.endsWith(".toml")))("%s: a title of seven letters keeps no public name from being checked", async (_what, eco, pub, file, text, beside) => {
    const more = PRIVATE[path.posix.basename(file)];
    for (const notes of [TITLE, TITLE.replaceAll("\n", "\r\n")]) {
      const live = project({ ...beside, [file]: text(notes) });
      expect(live.lookupPrivateReason(eco, pub)).toBeNull();
      expect((await asked(eco, pub)).length).toBeGreaterThan(0);
      const scan = await call("vulnerability_scan", {});
      expect(JSON.stringify(scan)).not.toMatch(/merge.conflict/i);
    }
    // And it is read: what it takes from git is withheld, and that name alone.
    const live = project({ ...beside, [file]: text(TITLE, more) });
    expect(live.lookupPrivateReason(eco, "zq-lib")).not.toBeNull();
    expect(live.lookupPrivateReason(eco, pub)).toBeNull();
  });

  it.each(WHOLE)("%s: a conflict in it is still read by its sides", (_what, eco, pub, file, text, beside) => {
    const more = PRIVATE[path.posix.basename(file)];
    const plain = text("notes\n");
    for (const [ours, theirs] of [[text("notes\n", more), text("other\n")], [text("other\n"), text("notes\n", more)]]) {
      const live = project({ ...beside, [file]: merged(plain, ours, theirs) });
      expect(live.lookupPrivateReason(eco, "zq-lib")).not.toBeNull();
      expect(live.lookupPrivateReason(eco, pub)).toBeNull();
    }
  });

  it.each(WHOLE)("%s: a conflict beside such a title is not taken apart, and nothing it may hide is sent", (_what, eco, _pub, file, text, beside) => {
    const more = PRIVATE[path.posix.basename(file)];
    const live = project({ ...beside, [file]: merged(text(TITLE), text(TITLE, more), text(`${TITLE}more\n`)) });
    expect(live.lookupPrivateReason(eco, "zq-lib")).not.toBeNull();
  });

  // A known limit (CHANGELOG.md): one start or one end makes the file one git left, in a text too.
  it.each(WHOLE)("%s: a lone `<<<<<<<` or `>>>>>>>` line in a text still makes it one in a conflict, and the public names are NOT CHECKED", async (_what, eco, pub, file, text, beside) => {
    for (const notes of ["He wrote:\n>>>>>>> quoted seven deep\nok\n", "An example:\n<<<<<<< HEAD\nend\n"]) {
      const live = project({ ...beside, [file]: text(notes) });
      expect(live.lookupPrivateReason(eco, pub)).not.toBeNull();
      expect(await asked(eco, pub)).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------------- D1

const CORP = "sparse+https://cargo.zq-priv.invalid/index/";
const NPM_CORP = "https://npm.zq-priv.invalid/";
const D = "=======\n";
const CRATE = { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\nzq-lib = "1"\n', "src/lib.rs": "" };
const PYP = { "pyproject.toml": '[project]\nname = "x"\nversion = "1"\ndependencies = ["idna", "zq-lib"]\n' };
const PKG = { "package.json": '{"name":"x","dependencies":{"ms":"^2","zq-lib":"^1"}}\n' };
/** [what, ecosystem, the files]: the start and the end line of a conflict taken out, the divider and both sides left. */
const HALF: Array<[string, string, Record<string, string>]> = [
  ["Cargo's configuration, a source's registry: public | company", "crates.io", { ...CRATE, ".cargo/config.toml": `[source.crates-io]\nreplace-with = "m"\n[source.m]\nregistry = "sparse+https://index.crates.io/"\n${D}registry = "${CORP}"\n` }],
  ["Cargo's configuration, replace-with: public | company", "crates.io", { ...CRATE, ".cargo/config.toml": `[source.pub]\nregistry = "sparse+https://index.crates.io/"\n[source.corp]\nregistry = "${CORP}"\n[source.crates-io]\nreplace-with = "pub"\n${D}replace-with = "corp"\n` }],
  ["Cargo's configuration, another table | the company's source", "crates.io", { ...CRATE, ".cargo/config.toml": `[net]\nretry = 3\n${D}[source.crates-io]\nreplace-with = "corp"\n[source.corp]\nregistry = "${CORP}"\n` }],
  ["uv.toml, index-url: company | pypi.org", "PyPI", { ...PYP, "uv.toml": `index-url = "${INDEX}"\n${D}index-url = "https://pypi.org/simple"\n` }],
  ["uv.toml, [[index]] url: company | pypi.org", "PyPI", { ...PYP, "uv.toml": `[[index]]\nname = "c"\nurl = "${INDEX}"\n${D}url = "https://pypi.org/simple"\n` }],
  [".yarnrc.yml, npmRegistryServer: company | yarnpkg", "npm", { ...PKG, ".yarnrc.yml": `npmRegistryServer: "${NPM_CORP}"\n${D}npmRegistryServer: "https://registry.yarnpkg.com"\n` }],
  [".yarnrc.yml, another setting | company", "npm", { ...PKG, ".yarnrc.yml": `nodeLinker: pnp\n${D}npmRegistryServer: "${NPM_CORP}"\n` }],
  ["pnpm-workspace.yaml, registries: npmjs | company", "npm", { ...PKG, "pnpm-workspace.yaml": `packages:\n  - "p"\nregistries:\n  default: https://registry.npmjs.org/\n${D}  default: ${NPM_CORP}\n`, "p/package.json": '{"name":"p"}' }],
  ["pnpm-workspace.yaml, catalog: ^1 | git", "npm", { "package.json": '{"name":"x","dependencies":{"zq-lib":"catalog:"}}', "pnpm-workspace.yaml": `packages:\n  - "p"\ncatalog:\n  ms: ^2\n  zq-lib: ^1\n${D}  zq-lib: git+${GIT}\n`, "p/package.json": '{"name":"p"}' }],
  ["pyproject.toml, a uv index's url: company | pypi.org", "PyPI", { "pyproject.toml": `${PYP["pyproject.toml"]}[[tool.uv.index]]\nname = "c"\nurl = "${INDEX}"\n${D}url = "https://pypi.org/simple"\n` }],
  ["pyproject.toml, the company's index | another table", "PyPI", { "pyproject.toml": `${PYP["pyproject.toml"]}[[tool.uv.index]]\nname = "c"\nurl = "${INDEX}"\n${D}[tool.ruff]\nline-length = 100\n` }],
];

describe("D1: only the divider of a conflict left, and both sides still in the file", () => {
  it.each(HALF)("%s: the name the company's side makes private is sent by no tool, asked or not", async (_what, eco, files) => {
    for (const crlf of [false, true]) {
      const live = project(Object.fromEntries(Object.entries(files).map(([file, text]) => [file, crlf ? text.replaceAll("\n", "\r\n") : text])));
      expect(live.lookupPrivateReason(eco, "zq-lib"), crlf ? "CRLF" : "LF").not.toBeNull();
      sent = [];
      await call("vulnerability_scan", {});
      await call("dependency_health", {});
      await call("upgrade_planner", {});
      expect(sent.filter((s) => s.includes("zq-lib")), "unasked").toEqual([]);
      expect(await asked(eco, "zq-lib"), "asked").toEqual([]);
    }
  });

  it("only a file that is TOML by its name is asked whether it is whole, and one with the divider between two settings is not", () => {
    const title = 'description = """\nLicense\n=======\nMIT\n"""\n';
    for (const file of ["pyproject.toml", "Cargo.toml", "uv.toml", "Pipfile", ".cargo/config", ".cargo/config.toml"]) expect(isWholeToml(path.join(root, file), title), file).toBe(true);
    // The same text under another kind of name: a divider alone there is what a conflict left.
    for (const file of [".yarnrc.yml", "pnpm-workspace.yaml", ".npmrc", ".env", "package.json", "requirements.txt", "yarn.lock", "Pipfile.lock"]) expect(isWholeToml(path.join(root, file), title), file).toBe(false);
    expect(isWholeToml(path.join(root, "Cargo.toml"), 'a = "1"\n=======\na = "2"\n')).toBe(false);
  });

  // Asked through lockfile-parsers.ts, the test for whole TOML made a ring of imports (the reader of sides, the lockfile
  // readers, the reader of text files, and round again): the server started, and seven rows of three other files that
  // count the reads of a file counted none (the whole suite on Windows, 2026-12-29).
  it("the reader of sides imports no reader of files, and the test for whole TOML imports nothing", () => {
    const imports = (file: string) => [...fs.readFileSync(new URL(`../live/${file}`, import.meta.url), "utf8").matchAll(/^import [^;]* from "([^"]+)";$/gm)].map((m) => m[1]).sort();
    expect(imports("toml-syntax.ts")).toEqual([]);
    expect(imports("conflict-sides.ts")).toEqual(["./toml-syntax.js", "./yield-point.js", "node:path"]);
  });

  // No whole YAML holds such a line: the file is what a conflict left, and says so (it was read as a whole file for one
  // round, the fifth review's T1, with a fixture no YAML parser takes).
  it.each(WHOLE.filter(([, , , file]) => file.endsWith(".yaml")))("%s: a bare `=======` line makes it a file in a conflict, and the names not installed are NOT CHECKED", async (_what, eco, pub, file, text, beside) => {
    const live = project({ ...beside, [file]: text(TITLE) });
    expect(live.lookupPrivateReason(eco, pub)).not.toBeNull();
    expect(await asked(eco, pub)).toEqual([]);
  });
});

// ------------------------------------------------------------------------------------------------- F1, F2 and F3

const UV_IDX = (url: string) => `  { name = "c", url = "${url}" },\n`;
/** [what, the files]: a conflict resolved by half INSIDE a value that spans lines; the company's side below the divider, where the reader of a whole file dropped it. */
const INSIDE: Array<[string, Record<string, string>]> = [
  ["pyproject.toml, [tool.uv] index = [...]", { "pyproject.toml": `${PYP["pyproject.toml"]}[tool.uv]\nindex = [\n${UV_IDX("https://pypi.org/simple")}${D}${UV_IDX(INDEX)}]\n` }],
  ["uv.toml, index = [...]", { ...PYP, "uv.toml": `index = [\n${UV_IDX("https://pypi.org/simple")}${D}${UV_IDX(INDEX)}]\n` }],
  ["pyproject.toml, a source written as a list, git after the divider", { "pyproject.toml": `${PYP["pyproject.toml"]}[tool.uv.sources]\nzq-lib = [\n${D}  { git = "${GIT}" },\n]\n` }],
  ["pyproject.toml, a source as an inline table over lines, its index after the divider", { "pyproject.toml": `${PYP["pyproject.toml"]}[[tool.uv.index]]\nname = "corp"\nurl = "${INDEX}"\nexplicit = true\n[tool.uv.sources]\nzq-lib = {\n${D}  index = "corp" }\n` }],
];
/** [what, ecosystem, the files]: a table header with a bracket missing, above the company's index. */
const HEADER: Array<[string, Record<string, string>]> = [
  ["pyproject.toml, [[tool.uv.index]", { "pyproject.toml": `${PYP["pyproject.toml"]}[[tool.uv.index]\nname = "c"\nurl = "${INDEX}"\n` }],
  ["uv.toml, [[index]", { ...PYP, "uv.toml": `[[index]\nname = "c"\nurl = "${INDEX}"\n` }],
  ["pyproject.toml, [[tool.poetry.source]", { "pyproject.toml": `[tool.poetry]\nname = "x"\nversion = "1"\n[tool.poetry.dependencies]\nidna = "3.0"\nzq-lib = "*"\n[[tool.poetry.source]\nname = "c"\nurl = "${INDEX}"\n` }],
  ["a Pipfile at the root, [[source]", { Pipfile: `[[source]\nname = "c"\nurl = "${INDEX}"\nverify_ssl = true\n[packages]\nidna = "==3.0"\nzq-lib = "*"\n` }],
  ["that Pipfile beside a requirements file", { Pipfile: `[[source]\nname = "c"\nurl = "${INDEX}"\nverify_ssl = true\n[packages]\nzq-lib = "*"\n`, "requirements.txt": "idna==3.0\nzq-lib\n" }],
  ["pyproject.toml, [tool.uv.sources with an explicit index", { "pyproject.toml": `${PYP["pyproject.toml"]}[[tool.uv.index]]\nname = "corp"\nurl = "${INDEX}"\nexplicit = true\n[tool.uv.sources\nzq-lib = { index = "corp" }\n` }],
];
const SUB_SOURCE = `[[source]]\nname = "c"\nurl = "${INDEX}"\nverify_ssl = true\n`;
/** [what, the Pipfile's text]: a Pipfile alone in a folder below the root, there and not read. */
const SUB_PIPFILE: Array<[string, string]> = [
  ["past the bound of its kind", `# ${"x".repeat(600_000)}\n${SUB_SOURCE}[packages]\nzq-lib = "*"\n`],
  ["a value left open", `${SUB_SOURCE}[packages]\nzq-lib = "*"\nextra = [\n`],
  ["a header with a bracket missing", `[[source]\nname = "c"\nurl = "${INDEX}"\nverify_ssl = true\n[packages]\nzq-lib = "*"\n`],
  ["only the divider of a conflict left", `[[source]]\nname = "c"\nurl = "${INDEX}"\n${D}name = "pypi"\nurl = "https://pypi.org/simple"\n[packages]\nzq-lib = "*"\n`],
];

describe("the last look: a divider inside a value that spans lines, a header with a bracket missing, a Pipfile alone below the root", () => {
  const nobodySends = async (label: string) => {
    sent = [];
    await call("vulnerability_scan", {});
    await call("dependency_health", {});
    await call("upgrade_planner", {});
    expect(sent.filter((s) => s.includes("zq-lib")), `${label}, unasked`).toEqual([]);
    expect(await asked("PyPI", "zq-lib"), `${label}, asked`).toEqual([]);
  };

  it.each(INSIDE)("F1, %s: the file is no whole TOML, and no tool sends the name the company's side makes private", async (_what, files) => {
    for (const crlf of [false, true]) {
      const live = project(Object.fromEntries(Object.entries(files).map(([file, text]) => [file, crlf ? text.replaceAll("\n", "\r\n") : text])));
      expect(live.lookupPrivateReason("PyPI", "zq-lib"), crlf ? "CRLF" : "LF").not.toBeNull();
      await nobodySends(crlf ? "CRLF" : "LF");
    }
  });

  it("F1: a divider outside a string is no TOML at any depth, and one inside a string is text", () => {
    expect(tomlSyntaxProblem('a = [\n  "x",\n=======\n  "y",\n]\n')).toBe("line 3 is the divider of a merge conflict");
    expect(tomlSyntaxProblem('a = { b = 1,\n=======\n c = 2 }\n')).toBe("line 2 is the divider of a merge conflict");
    expect(tomlSyntaxProblem('a = [\r\n=======\r\n]\r\n')).toBe("line 2 is the divider of a merge conflict");
    for (const quote of ['"""', "'''"]) expect(tomlSyntaxProblem(`a = [\n  ${quote}\nLicense\n=======\nMIT\n${quote},\n]\nb = ${quote}\n=======\n${quote}\n`), quote).toBeNull();
    // Eight signs, or a blank before them, are no divider of git's, and no TOML value either.
    for (const line of ["========", " ======="]) expect(tomlSyntaxProblem(`a = [\n${line}\n]\n`), line).toContain("line 2 has a value that is not one TOML value");
  });

  it.each(HEADER)("F2, %s: the file is not read, and no tool sends the name its index serves", async (_what, files) => {
    const live = project(files);
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    await nobodySends("a bracket missing");
  });

  it("F2: a line that begins with a bracket and is no header makes the file one that was not read; every header TOML has, and a value that spans lines, do not", () => {
    expect(tomlPaths('[[a]\nb = 1\n').unread).toBe("has a table header that is not valid (line 1), so it was not read");
    expect(tomlPaths('x = 1\n\n[a.b\nc = 2\n').unread).toBe("has a table header that is not valid (line 3), so it was not read");
    expect(tomlPaths('[a]]\nb = 1\n').unread).toContain("table header that is not valid (line 1)");
    expect(tomlPaths('[]\nb = 1\n').unread).toContain("table header that is not valid (line 1)");
    const headers = ["[a]", "[[a]]", "[ a . b ]", '[a."b.c"]', "[a.'b]c']", "[[a.b]] # a comment", '["a]b"]', "[a-b_c.1]", "[a] #c", '[ "a # b" ]', '[a."b\\"c"]', "[[ tool . uv . index ]]", "\t[a]\t"];
    for (const header of headers) expect(tomlPaths(`${header}\nk = 1\n`).unread, header).toBeNull();
    // What a value that spans lines holds never reaches that line of the reader: a list of lists, a readme.
    expect(tomlPaths('m = [\n[1, 2],\n[3, 4],\n]\nn = [\n  ["a", "b"],\n]\n').unread).toBeNull();
    expect(tomlPaths('d = """\n[link](https://example.invalid)\n[tool.x\n"""\ne = \'\'\'\n[[y]\n\'\'\'\n').unread).toBeNull();
    // A line that is neither, and begins with no bracket, was passed over in silence: `tool.uv.index]]`, both brackets lost.
    expect(tomlPaths("just words\nk = 1\n").unread).toBe("is not TOML (line 1 is neither a table header nor `key = value`), so it was not read");
  });

  it.each(SUB_PIPFILE)("F3, a Pipfile alone below the root, %s: a PyPI name asked about is NOT CHECKED with the file named, and what the root installs is still checked", async (_what, text) => {
    for (const beside of [{ "package.json": J({ name: "r" }) }, { "requirements.txt": "idna==3.0\n" }] as Array<Record<string, string>>) {
      const live = project({ ...beside, "s/Pipfile": text });
      for (const name of ["zq-lib", "zq-other"]) expect(live.lookupPrivateReason("PyPI", name), name).toContain("Pipfile");
      expect(await asked("PyPI", "zq-lib")).toEqual([]);
      // Another ecosystem's names are not that file's to say.
      expect(live.lookupPrivateReason("npm", "zq-any")).toBeNull();
      if ("requirements.txt" in beside) expect((await asked("PyPI", "idna")).length, "the root's own pin").toBeGreaterThan(0);
    }
  });

  it("F3: a Pipfile below the root that reads keeps only its own packages private, as before", async () => {
    const live = project({ "package.json": J({ name: "r" }), "s/Pipfile": `${SUB_SOURCE}[packages]\nzq-lib = "*"\n` });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    expect(live.lookupPrivateReason("PyPI", "zq-other")).toBeNull();
    expect((await asked("PyPI", "requests")).length).toBeGreaterThan(0);
  });
});

// ------------------------------------------------------------------------------------------------------ the sweep

const EXPLICIT = `[[tool.uv.index]]\nname = "corp"\nurl = "${INDEX}"\nexplicit = true\n\n[tool.uv.sources]\n`;

describe("the sweep of broken files: what this build sent and 6.7.2 withheld", () => {
  it.each([
    ["the pin to an explicit index", 'zq-lib =  index = "corp" }\n'],
    ["a git source", `zq-lib =  git = "${GIT}" }\n`],
    ["a pin in a list of sources", 'zq-lib =  { index = "corp" } ]\n'],
  ])("an inline table whose opening bracket is lost, %s: the file is not read, at the root and below it, and no tool sends the name", async (_what, line) => {
    const text = `${PYP["pyproject.toml"]}${EXPLICIT}${line}`;
    const live = project({ "pyproject.toml": text });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).toContain("has a bracket that closes nothing (line 11), so it was not read");
    sent = [];
    await call("vulnerability_scan", {});
    await call("dependency_health", {});
    await call("upgrade_planner", {});
    expect(sent.filter((s) => s.includes("zq-lib")), "unasked").toEqual([]);
    expect(await asked("PyPI", "zq-lib"), "asked").toEqual([]);
    const below = project({ "package.json": J({ name: "r" }), "s/pyproject.toml": text });
    expect(below.lookupPrivateReason("PyPI", "zq-lib"), "below the root").not.toBeNull();
    expect(await asked("PyPI", "zq-lib"), "below the root, asked").toEqual([]);
  });

  it("a bracket that closes nothing makes a TOML settings file one that was not read; a bracket in a string or a comment does not", () => {
    expect(tomlPaths('a =  b = 1 }\n').unread).toBe("has a bracket that closes nothing (line 1), so it was not read");
    expect(tomlPaths('x = 1\ny = 2 ]\n').unread).toBe("has a bracket that closes nothing (line 2), so it was not read");
    expect(tomlPaths('a = [1, 2]]\n').unread).toContain("closes nothing (line 1)");
    for (const whole of ['a = "}"\n', "a = '}]'\n", 'a = """\n}\n]\n"""\n', 'a = [ "]", "}" ]\n', "a = 1 # }\n", 'a = { b = [ { c = "]" } ] }\n', "a = [\n  [1, 2],\n  [3],\n]\n"]) expect(tomlPaths(whole).unread, whole).toBeNull();
  });

  it.each([
    ["git", `zq-lib @ git+${GIT}`],
    ["an archive at an address", "zq-lib @ https://files.zq-priv.invalid/zq_lib-1.0.0-py3-none-any.whl"],
    ["a file", "zq-lib @ file:///opt/zq/zq_lib-1.0.0.tar.gz"],
  ])("a pyproject.toml below the root whose bytes are no text, with a direct reference to %s: a PyPI name asked about is NOT CHECKED", async (_what, reference) => {
    const live = project({ "package.json": J({ name: "r" }), "s/pyproject.toml": `[project]\nname = "x"\nversion = "1"\ndependencies = [\n  "idna",\n  "${reference}",\n]\n\0` });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    expect(await asked("PyPI", "zq-lib")).toEqual([]);
  });

  it("such a file that names no index, no source and no direct reference hides nothing: a public name is checked", async () => {
    project({ "package.json": J({ name: "r" }), "s/pyproject.toml": '[project]\nname = "x"\nversion = "1"\ndependencies = [\n  "idna",\n]\n\0' });
    expect((await asked("PyPI", "requests")).length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------------------------- V1

const py = (deps: string[], more = "", name = "x") => `[project]\nname = "${name}"\nversion = "1"\ndependencies = [${deps.map((d) => `"${d}"`).join(", ")}]\n${more}`;
const locked = (name: string, version: string, index: string) => `\n[[package]]\nname = "${name}"\nversion = "${version}"\nsource = { registry = "${index}" }\n`;
const PYPI = "https://pypi.org/simple";
const uvLock = (...more: string[]) => `version = 1\n\n[[package]]\nname = "x"\nversion = "1"\nsource = { virtual = "." }\n${locked("idna", "3.0", PYPI)}${more.join("")}`;
const poetryLock = (old = true) =>
  `[[package]]\nname = "idna"\nversion = "3.0"\noptional = false\npython-versions = "*"\nfiles = []\n${old ? `\n[[package]]\nname = "zq-old"\nversion = "1.0.0"\noptional = false\npython-versions = "*"\nfiles = []\n\n[package.source]\ntype = "legacy"\nurl = "${INDEX}"\nreference = "c"\n` : ""}\n[metadata]\nlock-version = "2.0"\npython-versions = "*"\ncontent-hash = "a"\n`;
const poetry = (added: string, priority: string, url = INDEX) => `[tool.poetry]\nname = "x"\nversion = "1"\n[tool.poetry.dependencies]\nidna = "3.0"\n${added} = "^1"\n[[tool.poetry.source]]\nname = "c"\nurl = "${url}"\npriority = "${priority}"\n`;
const IDX = `[[tool.uv.index]]\nname = "c"\nurl = "${INDEX}"\n`;
const OLD = locked("zq-old", "1.0.0", INDEX);

describe("V1: a dependency just added, in a project whose index serves any name, is sent by no tool before the lockfile holds it", () => {
  it.each<[string, (added: string) => Record<string, string>]>([
    ["uv, an index beside pypi.org, the lock all public", (n) => ({ "pyproject.toml": py(["idna", n], IDX), "uv.lock": uvLock() })],
    ["uv, an index beside pypi.org, the lock with a package of the company's", (n) => ({ "pyproject.toml": py(["idna", n], IDX), "uv.lock": uvLock(OLD) })],
    ["uv, the default index", (n) => ({ "pyproject.toml": py(["idna", n], `${IDX}default = true\n`), "uv.lock": uvLock(OLD) })],
    ["uv.toml index-url", (n) => ({ "pyproject.toml": py(["idna", n]), "uv.toml": `index-url = "${INDEX}"\n`, "uv.lock": uvLock(OLD) })],
    ["uv extra-index-url", (n) => ({ "pyproject.toml": py(["idna", n], `[tool.uv]\nextra-index-url = ["${INDEX}"]\n`), "uv.lock": uvLock(OLD) })],
    ["Poetry, a supplemental source", (n) => ({ "pyproject.toml": poetry(n, "supplemental"), "poetry.lock": poetryLock() })],
    ["Poetry, a primary source", (n) => ({ "pyproject.toml": poetry(n, "primary"), "poetry.lock": poetryLock() })],
  ])("%s", async (_what, files) => {
    project(files("zq-lib"));
    expect(await unasked(/zq-/)).toEqual([]);
    expect(await asked("PyPI", "zq-lib")).toEqual([]);
    expect(JSON.stringify(await call("dependency_health", {}))).toContain("zq-lib");
    // What the lockfile installs from pypi.org is checked as before.
    project(files("zq-lib"));
    expect((await unasked(/"idna"|\/idna\//)).length).toBeGreaterThan(0);
    // The lockfile made again, with the name in it from pypi.org: checked.
    const now = files("httpx");
    const lock: Record<string, string> = "uv.lock" in now ? { "uv.lock": now["uv.lock"] + locked("httpx", "1.0.0", PYPI) } : { "poetry.lock": `[[package]]\nname = "httpx"\nversion = "1.0.0"\noptional = false\npython-versions = "*"\nfiles = []\n\n${now["poetry.lock"]}` };
    project({ ...now, ...lock });
    expect((await unasked(/"httpx"|\/httpx\//)).length).toBeGreaterThan(0);
  });

  it.each<[string, Record<string, string>]>([
    ["uv, no index named", { "pyproject.toml": py(["idna", "httpx"]), "uv.lock": uvLock() }],
    ["uv, pypi.org named as the index", { "pyproject.toml": py(["idna", "httpx"], `[[tool.uv.index]]\nname = "pypi"\nurl = "${PYPI}"\ndefault = true\n`), "uv.lock": uvLock() }],
    ["uv, a public wheel index beside it", { "pyproject.toml": py(["idna", "httpx"], '[[tool.uv.index]]\nname = "t"\nurl = "https://download.pytorch.org/whl/cu121"\n'), "uv.lock": uvLock() }],
    ["uv, a private index that is explicit, and a name pinned to it", { "pyproject.toml": py(["idna", "httpx", "zq-old"], `${IDX}explicit = true\n[tool.uv.sources]\nzq-old = { index = "c" }\n`), "uv.lock": uvLock(OLD) }],
    ["Poetry, no source", { "pyproject.toml": '[tool.poetry]\nname = "x"\nversion = "1"\n[tool.poetry.dependencies]\nidna = "3.0"\nhttpx = "^1"\n', "poetry.lock": poetryLock(false) }],
    ["Poetry, a private source that is explicit", { "pyproject.toml": poetry("httpx", "explicit"), "poetry.lock": poetryLock() }],
    ["Poetry, a public wheel index", { "pyproject.toml": poetry("httpx", "supplemental", "https://download.pytorch.org/whl/cu121"), "poetry.lock": poetryLock(false) }],
  ])("the other direction, %s: a public dependency just added is checked, and so is what the lockfile holds", async (_what, files) => {
    const live = project(files);
    expect(live.lookupPrivateReason("PyPI", "httpx")).toBeNull();
    const all = await unasked(/./);
    expect(all.filter((s) => /\/httpx\//.test(s)).length).toBeGreaterThan(0);
    expect(all.filter((s) => /"idna"|\/idna\//.test(s)).length).toBeGreaterThan(0);
    expect(all.filter((s) => /zq-/.test(s))).toEqual([]);
    expect((await asked("PyPI", "httpx")).length).toBeGreaterThan(0);
  });

  it("the lockfile's names are compared as the index compares them", async () => {
    project({ "pyproject.toml": py(["idna", "Typing_Extensions"], IDX), "uv.lock": uvLock(locked("typing-extensions", "4.0.0", PYPI)) });
    expect((await unasked(/typing[-_]extensions/i)).length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------------------------------------------- U1

const memberLock = (more = "") => `version = 1\n\n[manifest]\nmembers = ["a", "x"]\n\n[[package]]\nname = "x"\nversion = "1"\nsource = { editable = "." }\n\n[[package]]\nname = "a"\nversion = "1"\nsource = { editable = "w/a" }\n${locked("idna", "3.0", PYPI)}${more}`;
const uvRoot = (deps = ["idna"], more = "") => py(deps, `[tool.uv.workspace]\nmembers = ["w/*"]\n${more}`);
const SOURCES: Record<string, string> = {
  git: `[tool.uv.sources]\nzq-lib = { git = "${GIT}" }\n`,
  path: '[tool.uv.sources]\nzq-lib = { path = "../../zq" }\n',
  "an explicit index": `${IDX}explicit = true\n[tool.uv.sources]\nzq-lib = { index = "c" }\n`,
  "an index of its own for any name": IDX,
  workspace: "[tool.uv.sources]\nzq-lib = { workspace = true }\n",
};

describe("U1: a uv workspace member's own sources are read beside a uv.lock that lists the member", () => {
  const rows: Array<[string, Record<string, string>, boolean]> = [
    ...Object.entries(SOURCES).flatMap(([how, more]): Array<[string, Record<string, string>, boolean]> => [
      [`the root, ${how}`, { "pyproject.toml": uvRoot(["idna", "zq-lib"], more), "uv.lock": memberLock(), "w/a/pyproject.toml": py(["idna"], "", "a") }, more !== IDX],
      [`a member, ${how}`, { "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py(["idna", "zq-lib"], more, "a") }, more !== IDX],
    ]),
    ["a member, a direct reference", { "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py(["idna", `zq-lib @ git+${GIT}`], "", "a") }, true],
    ["a path dependency of the root, git", { "pyproject.toml": py(["idna", "a"], '[tool.uv.sources]\na = { path = "w/a", editable = true }\n'), "uv.lock": memberLock().replace(/\[manifest\]\n.*\n\n/, ""), "w/a/pyproject.toml": py(["idna", "zq-lib"], SOURCES.git, "a") }, true],
    ["a member, git, and the lock holds it", { "pyproject.toml": uvRoot(), "uv.lock": memberLock(`\n[[package]]\nname = "zq-lib"\nversion = "1.0.0"\nsource = { git = "${GIT}#aa" }\n`), "w/a/pyproject.toml": py(["idna", "zq-lib"], SOURCES.git, "a") }, true],
    ["a member, git, with no lock", { "pyproject.toml": uvRoot(), "w/a/pyproject.toml": py(["idna", "zq-lib"], SOURCES.git, "a") }, true],
  ];
  it.each(rows)("%s: the name is sent by no tool, and a public one is", async (_what, files, open) => {
    project(files);
    expect(await unasked(/zq-/)).toEqual([]);
    expect(await asked("PyPI", "zq-lib")).toEqual([]);
    // An index of the project's that serves any name withholds one that is not installed; what the lock holds is checked.
    expect((await asked("PyPI", "requests")).length > 0).toBe(open);
    if ("uv.lock" in files) expect((await asked("PyPI", "idna")).length).toBeGreaterThan(0);
  });

  it("the member is still no manifest without a lockfile: nothing more is counted or listed", () => {
    write({ "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py(["idna"], "", "a") });
    const { discovery } = walk();
    expect(discovery.unlockedManifests ?? []).toEqual([]);
    expect(discovery.unlockedForSources).toEqual([{ path: "w/a/pyproject.toml", ecosystem: "PyPI" }]);
  });

  // The changelog states the order: the manifests that declare a dependency first, then these.
  it("a member the lock lists takes its place among the 512 after a manifest that declares a dependency, though it is walked first", () => {
    const bound = UNLOCKED_READ.bound;
    UNLOCKED_READ.bound = 1;
    try {
      write({ "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py(["idna"], "", "a"), "z/package.json": J({ name: "z", dependencies: { "zq-lib": `git+${GIT}` } }) });
      expect(walk().discovery.unlockedForSources).toEqual([{ path: "z/package.json", ecosystem: "npm" }]);
      UNLOCKED_READ.bound = 2;
      expect(walk().discovery.unlockedForSources).toEqual([{ path: "z/package.json", ecosystem: "npm" }, { path: "w/a/pyproject.toml", ecosystem: "PyPI" }]);
    } finally {
      UNLOCKED_READ.bound = bound;
    }
  });

  it("a folder that takes the name of a package the lock holds from pypi.org keeps that package checked", async () => {
    project({ "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "vendored/pyproject.toml": py(["six"], "", "idna") });
    expect((await asked("PyPI", "idna")).length).toBeGreaterThan(0);
    expect((await asked("PyPI", "requests")).length).toBeGreaterThan(0);
  });

  it.each([
    ["poetry.lock", { "pyproject.toml": '[tool.poetry]\nname = "x"\nversion = "1"\n[tool.poetry.dependencies]\nidna = "3.0"\n', "poetry.lock": poetryLock(false).replace("[metadata]", '[[package]]\nname = "a"\nversion = "1"\noptional = false\npython-versions = "*"\nfiles = []\n\n[metadata]') }],
    ["pdm.lock", { "pyproject.toml": py(["idna"]), "pdm.lock": '[metadata]\nlock_version = "4.5"\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsummary = "a"\n\n[[package]]\nname = "a"\nversion = "1"\nsummary = "a"\n' }],
    ["package-lock.json", { "package.json": J({ name: "r" }), "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" } } }) }],
  ])("a project with a %s and no uv.lock: of a member only what it takes from elsewhere by name", (lock, files) => {
    write({ ...files, "w/a/pyproject.toml": py([], "", "a") });
    expect((walk().discovery.unlockedForSources ?? []).filter((m) => m.path.endsWith("pyproject.toml"))).toEqual(lock === "package-lock.json" ? [] : [{ path: "w/a/pyproject.toml", ecosystem: "PyPI", named: true }]);
  });

  // A known limit (CHANGELOG.md): what the lock does not list and declares nothing is read by nobody.
  it("a new member that declares nothing and that the lock does not list: its own name is looked up when asked about", () => {
    const live = project({ "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py([], "", "a"), "w/zq/pyproject.toml": py([], "", "zq-new") });
    expect(live.lookupPrivateReason("PyPI", "zq-new")).toBeNull();
  });

  it.each([
    ["with no dependencies, then a git source", [] as string[], py(["zq-lib"], SOURCES.git, "a")],
    ["with dependencies, then a git source", ["idna"], py(["idna", "zq-lib"], SOURCES.git, "a")],
    ["with dependencies, then a direct reference", ["idna"], py(["idna", `zq-lib @ git+${GIT}`], "", "a")],
    ["with dependencies, then an index of its own", ["idna"], py(["idna", "zq-lib"], SOURCES["an explicit index"], "a")],
  ])("an edit to the member's file while the server runs is seen by the next call: %s", async (_what, before, after) => {
    write({ "pyproject.toml": uvRoot(), "uv.lock": memberLock(), "w/a/pyproject.toml": py(before, "", "a") });
    const live = new LiveIntelligence(null);
    await live.readProjectYielding(root, walk);
    const next = async () => {
      await live.beginCall(callMark());
      live.refreshIfLockfilesChanged();
      return live.lookupPrivateReason("PyPI", "zq-lib");
    };
    expect(await next()).toBeNull();
    fs.writeFileSync(path.join(root, "w/a/pyproject.toml"), after);
    expect(await next()).not.toBeNull();
    expect(live.lookupPrivateReason("PyPI", "requests")).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------------------------- X1

const NIGHTLY = "https://pypi.anaconda.org/scientific-python-nightly-wheels/simple";
const TORCH = "https://download.pytorch.org/whl/cu121";
const TABLES: Array<[string, (variable: string, value: string) => string]> = [
  ["cibuildwheel", (variable, value) => `[tool.cibuildwheel.environment]\n${variable} = "${value}"\n`],
  ["tox", (variable, value) => `[tool.tox.env_run_base]\nset_env = { ${variable} = "${value}" }\n`],
  ["Hatch", (variable, value) => `[tool.hatch.envs.default.env-vars]\n${variable} = "${value}"\n`],
];

describe("X1: a list of indexes in one string is judged URL by URL", () => {
  for (const [tool, table] of TABLES) {
    for (const variable of ["PIP_EXTRA_INDEX_URL", "UV_INDEX"]) {
      const why = (value: string) => project({ "pyproject.toml": py(["flask", "zq-lib"], table(variable, value)) }).lookupPrivateReason("PyPI", "requests");
      it(`${tool}, ${variable}: a public index first and a private one after it, or before it: withheld, and the private one is named`, () => {
        for (const first of [PYPI, TORCH, NIGHTLY]) {
          for (const between of [" ", "  ", ",", ", ", ";", "\\n", "\\t"]) {
            expect(why(`${first}${between}${INDEX}`), `${first}${between}`).toContain("pypi.zq-priv.invalid");
            expect(why(`${INDEX}${between}${first}`), `${between}${first}`).toContain("pypi.zq-priv.invalid");
          }
          expect(why(`a=${first} corp=${INDEX}`)).toContain("pypi.zq-priv.invalid");
        }
      });
      it(`${tool}, ${variable}: public ones alone are checked`, () => {
        for (const value of [`${PYPI} ${TORCH}`, `${NIGHTLY} ${PYPI}`, `${TORCH},${NIGHTLY}`]) expect(why(value), value).toBeNull();
      });
    }
    it(`${tool}: uv's \`name=<url>\` form, a private index alone and a public one alone`, () => {
      const why = (value: string) => project({ "pyproject.toml": py(["flask", "zq-lib"], table("UV_INDEX", value)) }).lookupPrivateReason("PyPI", "requests");
      expect(why(`corp=${INDEX}`)).toContain("pypi.zq-priv.invalid");
      expect(why(`sp=${NIGHTLY}`)).toBeNull();
      expect(why(`sp=${NIGHTLY} t=${TORCH}`)).toBeNull();
      // A name with a dash or a dot, as uv allows: where the name is taken off, and where a list is divided (the last
      // look at these fixes: no row held either, and without them such a private index was not seen).
      for (const name of ["my-corp", "my.corp", "my_corp", "c-1.2"]) {
        expect(why(`${name}=${INDEX}`), name).toContain("pypi.zq-priv.invalid");
        expect(why(`sp=${NIGHTLY} ${name}=${INDEX}`), `after one, ${name}`).toContain("pypi.zq-priv.invalid");
        expect(why(`${name}=${INDEX},sci-py=${NIGHTLY}`), `before one, ${name}`).toContain("pypi.zq-priv.invalid");
        expect(why(`${name}=${NIGHTLY} py.torch=${TORCH}`), `public, ${name}`).toBeNull();
      }
    });
  }

  it("a URL with a comma, a blank's code or an equals sign in it is one URL", () => {
    const why = (value: string) => project({ "pyproject.toml": py(["flask"], TABLES[0][1]("PIP_EXTRA_INDEX_URL", value)) }).lookupPrivateReason("PyPI", "requests");
    expect(why(`${TORCH}?a=b,c`)).toBeNull();
    expect(why(`${INDEX}?next=${PYPI}`)).toContain("pypi.zq-priv.invalid");
  });

  it("no tool sends the private name", async () => {
    project({ "pyproject.toml": py(["flask", "zq-lib"], TABLES[0][1]("UV_INDEX", `${NIGHTLY} ${INDEX}`)) });
    expect(await unasked(/zq-/)).toEqual([]);
    expect(await asked("PyPI", "zq-lib")).toEqual([]);
  });
});
