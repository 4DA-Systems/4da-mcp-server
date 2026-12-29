// SPDX-License-Identifier: Apache-2.0
/**
 * A TOML settings file that is not TOML is not read (2026-12-30, the last look at the commits of 29 December).
 *
 * The reader of settings split a value at its commas and passed over a line it could not place, in silence. Three
 * reviews in a row had each found one more slip that lost a company's index that way, and each time the company's
 * package was looked up with nobody asking, where 6.7.2 withheld it. The class was then counted instead: 93 private-making
 * files broken at every character, Python's parser as the judge. The reader took 73,306 of 106,304 texts that are no TOML
 * for whole files. It now asks one check (toml-syntax.ts) and takes 3,189, none of which loses what the file says by a
 * bracket, a comma, a quote or a header. Of those, and of a sample of the refused, this build sent no name that 6.7.2
 * withholds.
 *
 * - F1: what a slip hides withholds, at once and unasked.
 * - F2: a multi-line string that ends in four or five quotes is TOML, and its ecosystem is checked.
 * - F3: a name in the text of a Pipfile that was not read is private wherever it is pinned.
 * - F4: Hatch's and PDM's own ways to name a package in a folder beside the project.
 *
 * Every request is recorded by a stubbed fetch: nothing leaves the process. Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { FourDADatabase } from "../db.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { pep508DirectReferences } from "../live/private-configs.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { tomlSyntaxProblem } from "../live/toml-syntax.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { dispatchTool } from "../tool-dispatch.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

let scratch: string;
let root: string;
let sent: string[];
beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-toml-")));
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

type Files = Record<string, string | Buffer>;
const write = (files: Files) => {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
};
function project(files: Files): LiveIntelligence {
  fs.rmSync(root, { recursive: true, force: true });
  resetPrivateGuard();
  write({ ".git/HEAD": "ref: refs/heads/main\n", ...files });
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(root);
  live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}
async function call(tool: string, args: Record<string, unknown>): Promise<void> {
  const db = new FourDADatabase(path.join(scratch, `standalone-${Math.random().toString(36).slice(2)}.db`));
  try {
    await dispatchTool(tool, db, args);
  } finally {
    db.close();
  }
}
/** The requests that hold a name: after the tools that send with nobody naming it, and when it is asked about. */
const requests = async (ecosystem: string, name: string) => {
  sent = [];
  for (const tool of ["vulnerability_scan", "dependency_health", "upgrade_planner"]) await call(tool, {});
  const unasked = sent.filter((s) => s.includes(name));
  sent = [];
  await call("dependency_check", { items: [{ ecosystem, package: name, to: "1.0.0" }] });
  return { unasked, asked: sent.filter((s) => s.includes(name)) };
};
const NONE = { unasked: [], asked: [] };

const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
const INDEX = "https://pypi.zq-priv.invalid/simple";
const PYPI = "https://pypi.org/simple";
const PY = '[project]\nname = "x"\nversion = "1"\ndependencies = ["idna", "zq-lib"]\n';
const PUBLIC = `  { name = "pypi", url = "${PYPI}", default = true },\n`;
const CORP = `  { name = "c", url = "${INDEX}" },\n`;
const EXPLICIT = `\n[[tool.uv.index]]\nname = "corp"\nurl = "${INDEX}"\nexplicit = true\n\n[tool.uv.sources]\n`;

// ---------------------------------------------------------------------------------------------------------------- F1

/** [what the slip is, the files]. Each hid the company's index or the pin to it; no tool installs from any of them. */
const SLIPS: Array<[string, Files]> = [
  ["the comma between two indexes lost", { "pyproject.toml": `${PY}\n[tool.uv]\nindex = [\n${PUBLIC.replace("},", "}")}${CORP}]\n` }],
  ["that in uv.toml", { "pyproject.toml": PY, "uv.toml": `index = [\n${PUBLIC.replace("},", "}")}${CORP}]\n` }],
  ["a marker line of a merge left between them", { "pyproject.toml": `${PY}\n[tool.uv]\nindex = [\n${PUBLIC}||||||| 1a2b3c4\n${CORP}]\n` }],
  ["a header with a bracket lost and an equals sign in its comment", { "pyproject.toml": `${PY}\n[[tool.uv.index] # url = ours\nname = "c"\nurl = "${INDEX}"\n` }],
  ["a header with both its opening brackets lost", { "pyproject.toml": `${PY}\n[tool.x]\ny = 1\ntool.uv.index]]\nname = "c"\nurl = "${INDEX}"\n` }],
  ["a header and its first key on one line", { "pyproject.toml": `${PY}\n[tool.uv] index = [ { name = "c", url = "${INDEX}" } ]\n` }],
  ["the comma of a pin's inline table lost", { "pyproject.toml": `${PY}${EXPLICIT}zq-lib = { marker = "python_version > '3.8'" index = "corp" }\n` }],
  ["the quotes of a pin lost", { "pyproject.toml": `${PY}${EXPLICIT}zq-lib = { index = corp }\n` }],
  ["a pin commented out behind its equals sign", { "pyproject.toml": `${PY}${EXPLICIT}zq-lib = # { index = "corp" }\n` }],
];

describe("F1: a slip that hides the company's index makes the file one that was not read", () => {
  it.each(SLIPS)("%s: no tool sends the name, asked about or not, with either line end", async (_what, files) => {
    for (const crlf of [false, true]) {
      const live = project(Object.fromEntries(Object.entries(files).map(([f, t]) => [f, crlf ? String(t).replaceAll("\n", "\r\n") : t])));
      expect(live.lookupPrivateReason("PyPI", "zq-lib"), crlf ? "CRLF" : "LF").not.toBeNull();
      expect(await requests("PyPI", "zq-lib"), crlf ? "CRLF" : "LF").toEqual(NONE);
    }
  });

  it.each([
    ["a Pipfile's source written as an array", "PyPI", "zq-lib", "Pipfile", `source = [\n  { name = "pypi", url = "${PYPI}", verify_ssl = true }\n  { name = "c", url = "${INDEX}", verify_ssl = true },\n]\n[packages]\nidna = "*"\nzq-lib = { version = "*", index = "c" }\n`, {}],
    ["Cargo's configuration", "crates.io", "zq-crate", ".cargo/config.toml", '[source]\ncrates-io = { registry = "x" replace-with = "m" }\nm = { registry = "sparse+https://cargo.zq-priv.invalid/index/" }\n', { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nzq-crate = "1"\n', "src/lib.rs": "" }],
    ["bunfig.toml", "npm", "zq-lib", "bunfig.toml", '[install]\nregistry = { token = "$ZQ" url = "https://npm.zq-priv.invalid/" }\n', { "package.json": J({ name: "x", dependencies: { "zq-lib": "1.0.0" } }) }],
  ] as Array<[string, string, string, string, string, Files]>)("%s, a comma lost: no tool sends the name", async (_what, eco, name, file, text, beside) => {
    const live = project({ ...beside, [file]: text });
    expect(live.lookupPrivateReason(eco, name)).not.toBeNull();
    expect(await requests(eco, name)).toEqual(NONE);
  });

  it("what the answer says: the file, the line and what is wrong with it, and never the text of the line", () => {
    const live = project({ "pyproject.toml": `${PY}\n[tool.uv]\nindex = [\n${PUBLIC.replace("},", "}")}${CORP}]\n` });
    expect(live.lookupPrivateReason("PyPI", "requests")).toContain("pyproject.toml is not TOML (line 9 has a value that is not one TOML value (a comma, a quote or a bracket is missing there or before it)), so it was not read");
    // A line of a settings file can hold a registry's address with its token.
    for (const line of ["https://zq-user:zq-token@pypi.zq-priv.invalid/simple", "[[tool.uv.index # zq-token"]) {
      const why = tomlPaths(`a = 1\n${line}\n`).unread;
      expect(why, line).toContain("line 2");
      expect(why, line).not.toContain("zq-");
    }
    // The answers about a manifest show it, as before.
    expect(tomlSyntaxProblem("a = 1\njust words\n")).toBe("line 2 is neither a table header nor `key = value` (just words)");
    expect(tomlSyntaxProblem("[a\n")).toBe("line 1 is a table header that is not closed or not valid ([a)");
  });
});

/** A whole pyproject.toml with what a slip can hide in it. */
const WHOLE = `[project]
name = "x"
dependencies = [
  "idna>=3",
  'zq-lib==1.0',
]

[tool.uv]
index = [
  { name = "pypi", url = "${PYPI}", default = true },
  { name = "corp", url = "${INDEX}" },
]

[tool.uv.sources]
zq-lib = { index = "corp", marker = "python_version > '3.8'" }

[[tool.poetry.source]]
name = "corp"
url = '${INDEX}'
`;

describe("the check: a text that is no TOML is refused, one that is TOML is not", () => {
  it("each bracket, brace, comma, equals sign and quote of a whole file taken out: refused, but for the seven without which it is still TOML", () => {
    expect(tomlPaths(WHOLE).unread).toBeNull();
    // By Python 3.13's tomllib: a sign inside a string (`>=`, `==`, two quotes) and the last comma of an array.
    const stillToml = ["4:9", "5:10", "5:11", "5:16", "11:65", "15:55", "15:59"];
    const read: string[] = [];
    let line = 1;
    let column = 1;
    let taken = 0;
    for (let i = 0; i < WHOLE.length; i++) {
      if ("[]{},=\"'".includes(WHOLE[i])) {
        taken++;
        if (tomlPaths(WHOLE.slice(0, i) + WHOLE.slice(i + 1)).unread === null) read.push(`${line}:${column}`);
      }
      if (WHOLE[i] === "\n") [line, column] = [line + 1, 1];
      else column++;
    }
    expect(taken).toBe(68);
    expect(read).toEqual(stillToml);
  });

  it.each([
    ["two values with a blank between them", 'a = ["x" "y"]\n', "line 1 has a value that is not one TOML value"],
    ["two values on two lines", 'a = [\n  "x"\n  "y"\n]\n', "line 3 has a value that is not one TOML value"],
    ["a value after a value", 'a = "x" "y"\n', "line 1 has a value that is not one TOML value"],
    ["two commas", "a = [1,,2]\n", "line 1 has a value that is not one TOML value"],
    ["a comma outside an array", "a = 1, 2\n", "line 1 has a value that is not one TOML value"],
    ["an array closed as a table", 'a = ["x"}\n', "line 1 has a value that is not one TOML value"],
    ["a table closed as an array", "a = { b = 1 ]\n", "line 1 has a value that is not one TOML value"],
    ["a key with no value in an inline table", "a = { b = }\n", "line 1 has a value that is not one TOML value"],
    ["a key alone in an inline table", "a = { b }\n", "line 1 has a value that is not one TOML value"],
    ["a value with no key in an inline table", 'a = { "x", b = 1 }\n', "line 1 has a value that is not one TOML value"],
    ["a word with no quotes", "a = corp\n", "line 1 has a value that is not one TOML value"],
    ["a word that begins as one that is a value", "a = truer\n", "line 1 has a value that is not one TOML value"],
    ["a comment for a value", 'a = # "x"\n', "line 1 has no value after `=`"],
    ["nothing for a value", "a =\nb = 1\n", "line 1 has no value after `=`"],
    ["a header opened twice and closed once", "[[a]\n", "line 1 is a table header that is not closed or not valid"],
    ["a header opened once and closed twice", "[a]]\n", "line 1 is a table header that is not closed or not valid"],
    ["what follows a multi-line string", 'a = """\nx\n""" y\n', "line 3 has a value that is not one TOML value"],
    ["a bracket that was never opened", "a = 1 ]\n", "line 1 closes a bracket that was never opened"],
  ])("refused: %s", (_what, text, why) => {
    expect(tomlSyntaxProblem(text)).toContain(why);
    expect(tomlPaths(text).unread).not.toBeNull();
  });

  it.each([
    ["every kind of value", 'a = [true, false, 0xDEAD_beef, 0o7, 0b1, 1e6, +1.5E-3, -0, inf, +inf, -nan, 1_000]\n'],
    ["dates and times", "a = [1979-05-27, 1979-05-27T00:32:00.999-07:00, 1979-05-27 00:32:00+10:00, 07:32:00.9, 1979-05-27t07:32:00z]\n"],
    ["the last comma of an array, a comma on its own line, comments", "a = [ # ]\n  1, # }\n  # x\n  2\n  , 3,\n]\n"],
    ["empty ones", 'a = []\nb = {}\nc = [ ]\nd = { }\ne = ""\nf = \'\'\ng = """"""\nh = \'\'\'\'\'\'\n'],
    ["keys", '"" = 1\na . "b c" . \'d\' = 2\n1 = 3\n-x_ = { p.q = 1, "r=s" = 2 }\n'],
    ["headers", '[a]\n[[ b . "c]" ]] # ]\n\t[d.\'e#\']\t#x\n'],
    ["TOML 1.1: lines, comments and a last comma in an inline table, a time without seconds, two escapes", 'a = {\n  b = 1, # x\n  c = 2,\n}\nd = 07:32\ne = 1979-05-27 07:32Z\nf = "\\e\\x41"\n'],
    ["line ends of Windows, a byte-order mark, no line end at the end", "\ufeff[a]\r\nb = [\r\n  1,\r\n]\r\nc = 2"],
    ["a CR alone for a line end, as Bun takes it", "[install]\rexact = true\r# x\r[run]\rbun = true\r"],
    ["strings that look like something else", 'a = "[["\nb = \'}\'\nc = "\\"]"\nd = \'c:\\\'\ne = """\n[x\n,,\n\\"""\n"""\n'],
    ["nothing at all", ""],
  ])("not refused: %s", (_what, text) => {
    expect(tomlSyntaxProblem(text)).toBeNull();
    expect(tomlPaths(text).unread).toBeNull();
  });

  it("a key or a header of a million parts is refused, and nothing is thrown", () => {
    // (Node 22's engine ran out of its stack between 1 MB and 4 MB of them.)
    const parts = "a.".repeat(2_000_000);
    for (const text of [`[${parts}`, `${parts}`, `x = { ${parts} }`]) expect(tomlSyntaxProblem(text)).toContain("line 1");
  });
});

describe("a bunfig.toml Bun reads though TOML has no such spelling", () => {
  const NPM = { "package.json": J({ name: "x", dependencies: { ms: "2.1.3", "@zq/ui": "1.0.0" } }) };
  it.each([
    ["a scope with no quotes", '[install.scopes]\n@zq = "https://npm.zq-priv.invalid/"\n'],
    ["one as a header", '[install.scopes.@zq]\nurl = "https://npm.zq-priv.invalid/"\ntoken = $ZQ_TOKEN\n'],
    ["one dotted", 'install.scopes.@zq = "https://npm.zq-priv.invalid/"\n'],
    ["its address a variable with no quotes", "[install.scopes]\n@zq = $ZQ_REGISTRY\n"],
    ["that in a table", "[install.scopes]\nzq = { url = $ZQ_REGISTRY, token = $ZQ_TOKEN }\n"],
  ])("%s: the scope is private, and a public package is checked", async (_what, text) => {
    vi.stubEnv("ZQ_REGISTRY", "https://npm.zq-priv.invalid/");
    const live = project({ ...NPM, "bunfig.toml": text });
    expect(live.lookupPrivateReason("npm", "@zq/ui")).not.toBeNull();
    expect(await requests("npm", "@zq/ui")).toEqual(NONE);
    expect(live.lookupPrivateReason("npm", "lodash")).toBeNull();
  });

  it("a scope with no quotes and one key twice: read, and only in a bunfig.toml", () => {
    for (const text of ['[install.scopes]\n@acme = "https://npm.acme.invalid/"\n', '[install.scopes.@acme]\nexact = true\n', 'install = { scopes = { @acme = { url = "x" } } }\n', "[install]\nexact = true\n[install]\nexact = false\n"]) {
      expect(tomlPaths(text, "bun").unread, text).toBeNull();
      expect(tomlPaths(text).unread, text).not.toBeNull();
    }
    // Two registries are two, for Bun too; one value twice is one, for all.
    expect(tomlPaths('[install]\nregistry = "https://a.invalid/"\nregistry = "https://b.invalid/"\n', "bun").unread).toContain("writes a key twice");
    expect(tomlPaths("a = 1\na = 1\n").unread).toBeNull();
    // In the settings of the others such a sign is a slip: `url:` is no `url`.
    for (const sign of ["$", "@", ":"]) expect(project({ "pyproject.toml": `${PY}\n[[tool.uv.index]]\nname = "c"\nurl${sign} = "${INDEX}"\n` }).lookupPrivateReason("PyPI", "zq-lib"), sign).not.toBeNull();
  });

  it("words with no quotes: read, and only in a bunfig.toml", () => {
    const text = '[install]\nlinker = isolated\nlogLevel = warn\n[install.cache]\ndisable = false\n';
    expect(project({ ...NPM, "bunfig.toml": text }).lookupPrivateReason("npm", "lodash")).toBeNull();
    expect(tomlPaths(text, "bun").unread).toBeNull();
    expect(tomlPaths(text).unread).toContain("line 2 has a value that is not one TOML value");
  });

  it("the default registry as a variable with no quotes: the public one is, the company's is not", () => {
    const why = (url: string) => {
      vi.stubEnv("ZQ_REGISTRY", url);
      return project({ ...NPM, "bunfig.toml": "[install]\nregistry = $ZQ_REGISTRY\n" }).lookupPrivateReason("npm", "lodash");
    };
    expect(why("https://npm.zq-priv.invalid/")).not.toBeNull();
    expect(why("https://registry.npmjs.org/")).toBeNull();
  });
});

describe("a key written twice in one table: both sides of a conflict kept, and no marker line left", () => {
  const CARGO = { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nzq-crate = "1"\n', "src/lib.rs": "" };
  const OPEN = "https://github.com/rust-lang/crates.io-index";
  const CLOSED = "sparse+https://cargo.zq-priv.invalid/index/";
  it.each([
    ["Cargo's configuration, the company's first", "crates.io", "zq-crate", { ...CARGO, ".cargo/config.toml": `[source.crates-io]\nreplace-with = "corp"\n[source.corp]\nregistry = "${CLOSED}"\nregistry = "${OPEN}"\n` }],
    ["the company's last", "crates.io", "zq-crate", { ...CARGO, ".cargo/config.toml": `[source.crates-io]\nreplace-with = "corp"\n[source.corp]\nregistry = "${OPEN}"\nregistry = "${CLOSED}"\n` }],
    ["an inline table of uv", "PyPI", "zq-lib", { "pyproject.toml": `${PY}\n[tool.uv]\nindex = [ { name = "c", url = "${INDEX}", url = "${PYPI}" } ]\n` }],
    ["uv's indexes as an array and as tables", "PyPI", "zq-lib", { "pyproject.toml": `${PY}\n[tool.uv]\nindex = [ { name = "c", url = "${INDEX}" } ]\n[[tool.uv.index]]\nname = "pypi"\nurl = "${PYPI}"\n` }],
    ["as tables and as an array", "PyPI", "zq-lib", { "pyproject.toml": `${PY}\n[[tool.uv.index]]\nname = "c"\nurl = "${INDEX}"\n[tool.uv]\nindex = [ { name = "pypi", url = "${PYPI}" } ]\n` }],
    ["two pins of one package, each an inline table", "PyPI", "zq-lib", { "pyproject.toml": `${PY}${EXPLICIT}zq-lib = { index = "corp" }\nzq-lib = { url = "https://files.pythonhosted.org/x.whl" }\n` }],
    ["a source of PDM", "PyPI", "zq-lib", { "pyproject.toml": `${PY}\n[[tool.pdm.source]]\nname = "pypi"\nurl = "${INDEX}"\nurl = "${PYPI}"\n` }],
  ] as Array<[string, string, string, Files]>)("%s: the file is not read, and no tool sends the name", async (_what, ecosystem, name, files) => {
    const live = project(files);
    expect(live.lookupPrivateReason(ecosystem, name)).not.toBeNull();
    expect(await requests(ecosystem, name)).toEqual(NONE);
  });

  it("the same key in two tables, in two elements of an array of tables, and below each of them, is no key written twice", () => {
    expect(tomlPaths("[a]\nk = 1\nk = 2\n").unread).toBe("writes a key twice (line 3), so it was not read");
    expect(tomlPaths("a = { k = 1, k = 2 }\n").unread).toBe("writes a key twice (line 1), so it was not read");
    expect(tomlPaths("a.k = 1\n[a]\nk = 2\n").unread).toContain("writes a key twice");
    const deep = (last: string) => `[${Array.from({ length: 40 }, (_, i) => `d${i}`).join(".")}.${last}]\nk = 1\n`;
    for (const text of ["[a]\nk = 1\n[b]\nk = 1\n", "[[a]]\nk = 1\n[a.b]\nk = 1\n[[a]]\nk = 2\n[a.b]\nk = 2\n", "[[a.b]]\nk = 1\n[[a.b.c]]\nk = 1\n[[a.b.c]]\nk = 1\n[[a.b]]\nk = 1\n[[a.b.c]]\nk = 1\n", "a = [ { k = 1 }, { k = 2 } ]\n", "[[a]]\n[a.b]\nk = 1\n[[a]]\nb = 1\n", "[a]\nk = 1\n[a.b]\nk = 1\n", "[a.b]\nk = 1\n[a]\nk = 1\n", "a = { b = { k = 1 }, k = 2 }\n", deep("x") + deep("y")]) expect(tomlPaths(text).unread, text.slice(0, 60)).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------------------------- F2

describe("F2: one or two quotes right before the three that close a multi-line string belong to it", () => {
  it.each([
    ["an inline table, four quotes", 'greet = { shell = """echo "hi"""" }\n'],
    ["an inline table, five quotes", 'greet = { shell = """echo ""hi""""" }\n'],
    ["an array of literal strings, four quotes", "greet = [\n  '''it's 'x'''',\n]\n"],
    ["an array of literal strings, five quotes", "greet = [ '''it's ''x''''' ]\n"],
    ["a quoted bracket in the comment after it", 'greet = """say "x"""" # "]"\n'],
  ])("%s: the file is read, what stands below it too, and a public name is checked", async (_what, line) => {
    const text = `${PY.replace(', "zq-lib"', "")}\n[tool.poe.tasks]\n${line}\n[tool.after]\nkey = "seen"\n`;
    expect(tomlPaths(text)).toMatchObject({ unread: null, paths: expect.arrayContaining([{ path: ["tool", "after", "key"], value: '"seen"', line: 9 + line.split("\n").length - 2 }]) as unknown });
    const live = project({ "pyproject.toml": text });
    expect(live.lookupPrivateReason("PyPI", "requests")).toBeNull();
    const { unasked, asked } = await requests("PyPI", "idna");
    expect([unasked.length > 0, asked.length > 0]).toEqual([true, true]);
  });

  it("the index named after such a string in the same array is seen", async () => {
    const live = project({ "pyproject.toml": `${PY}\n[tool.uv]\nindex = [ { name = """c"d"""", url = "${INDEX}" } ]\n` });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).toContain("pypi.zq-priv.invalid");
    expect(await requests("PyPI", "zq-lib")).toEqual(NONE);
  });
});

// ---------------------------------------------------------------------------------------------------------------- F3

const BROKEN = `[[source]\nname = "c"\nurl = "${INDEX}"\nverify_ssl = true\n[packages]\nzq-lib = "*"\n`;
const UTF16 = (text: string) => Buffer.from(text, "utf16le");

describe("F3: a name in the text of a Pipfile that was not read is private wherever it is pinned", () => {
  it.each([
    ["a header with a bracket lost", BROKEN],
    ["a value left open", `${BROKEN.replace("[[source]", "[[source]]")}extra = [\n`],
    ["only the divider of a conflict left", `[[source]]\nname = "c"\nurl = "${INDEX}"\n=======\nname = "pypi"\nurl = "${PYPI}"\n[packages]\nzq-lib = "*"\n`],
    ["its package written as a table", BROKEN.replace('zq-lib = "*"', "").replace("[packages]", '[packages.zq-lib]\nversion = "*"')],
    ["its package in another spelling", BROKEN.replace("zq-lib", "ZQ_Lib")],
    ["in UTF-16 with no mark", UTF16(BROKEN)],
    ["with a NUL in it: no text at all", BROKEN + String.fromCharCode(0)],
  ] as Array<[string, string | Buffer]>)("%s: pinned in another folder and at the root, it is not sent; a name the Pipfile does not hold is checked", async (_what, pipfile) => {
    for (const at of ["t/requirements.txt", "requirements.txt"]) {
      const live = project({ "package.json": J({ name: "r" }), "s/Pipfile": pipfile, [at]: "idna==3.0\nzq-lib==1.0.0\n" });
      expect(live.lookupPrivateReason("PyPI", "zq-lib"), at).toContain("Pipfile");
      // The answer says to repair that file, and no rule is recorded to cover the name.
      expect(live.withheldUnreadableFile(live.lookupPrivateReason("PyPI", "zq-lib")!), at).toContain("Pipfile");
      const listed = (live as unknown as { privateDeps: Array<{ name: string; unreadable_file?: string }> }).privateDeps.find((d) => d.name === "zq-lib");
      expect(listed?.unreadable_file, at).toContain("Pipfile");
      expect(live.privateRegistryRuleCovers("PyPI", "zq-lib"), at).toBe(false);
      expect(await requests("PyPI", "zq-lib"), at).toEqual(NONE);
      const { unasked, asked } = await requests("PyPI", "idna");
      expect([unasked.length > 0, asked.length > 0], at).toEqual([true, true]);
    }
  });

  it("beside a Pipfile.lock that names pypi.org alone, it is not sent", async () => {
    const lock = J({ _meta: { hash: { sha256: "0" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: PYPI, verify_ssl: true }] }, default: { idna: { index: "pypi", version: "==3.0" }, "zq-lib": { version: "==1.0.0" } }, develop: {} });
    project({ Pipfile: BROKEN, "Pipfile.lock": lock });
    expect(await requests("PyPI", "zq-lib")).toEqual(NONE);
    expect((await requests("PyPI", "idna")).unasked.length).toBeGreaterThan(0);
  });

  it("a name written into it while the server runs is known at the next call, though the reason is the same", async () => {
    const live = project({ "package.json": J({ name: "r" }), "s/Pipfile": BROKEN.replace("zq-lib", "zq-one"), "requirements.txt": "idna==3.0\nzq-lib==1.0.0\n" });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).toBeNull();
    write({ "s/Pipfile": BROKEN });
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).toContain("Pipfile");
    // And by the tools that send what the project installs: that set is made again.
    expect((live as unknown as { auditDeps: Array<{ name: string }> }).auditDeps.map((d) => d.name)).toEqual(["idna"]);
  });

  it("the first scan of all leaves it out and checks the rest: no batch is refused for its sake", async () => {
    project({ "package.json": J({ name: "r" }), "s/Pipfile": BROKEN, "requirements.txt": "six==1.16.0\nzq-lib==1.0.0\n" }); // (A name no row above has an answer for.)
    sent = [];
    await call("vulnerability_scan", {});
    const batches = sent.filter((s) => s.includes("querybatch"));
    expect(batches.some((s) => s.includes("six"))).toBe(true);
    expect(batches.filter((s) => s.includes("zq-lib"))).toEqual([]);
  });

  // The names in its text are not known to be private. Remembered as private ones are, a public package stayed withheld
  // for the life of the process, in every project (the look at 28cf791).
  it("once the file is repaired, a public name of its text is checked again", async () => {
    const open = `[[source]]\nname = "pypi"\nurl = "${PYPI}"\nverify_ssl = true\n[packages]\nzq-was-public = "*"\nother = { git = "https://github.com/a/b" }\n`;
    const live = project({ "package.json": J({ name: "r" }), "requirements.txt": "zq-was-public==1.0.0\n", "s/Pipfile": open.replace("[[source]]", "[[source]") });
    expect(await requests("PyPI", "zq-was-public")).toEqual(NONE);
    write({ "s/Pipfile": open });
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("PyPI", "zq-was-public")).toBeNull();
    const { unasked, asked } = await requests("PyPI", "zq-was-public");
    expect([unasked.length > 0, asked.length > 0]).toEqual([true, true]);
    // Nor when nothing pins it any more, or from another project of this process.
    write({ "requirements.txt": "idna==3.0\n" });
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("PyPI", "zq-was-public")).toBeNull();
  });

  it("a name nothing pins: withheld, and the answer says to repair the file", () => {
    const live = project({ "package.json": J({ name: "r" }), "s/Pipfile": BROKEN });
    expect(live.withheldUnreadableFile(live.lookupPrivateReason("PyPI", "zq-lib")!)).toContain("Pipfile");
  });

  it("the broken file goes away and comes back whole: its public name is withheld in between, and checked again", async () => {
    const open = `[[source]]\nname = "pypi"\nurl = "${PYPI}"\nverify_ssl = true\n[packages]\nzq-was-public = "*"\nother = { git = "https://github.com/a/b" }\n`;
    const live = project({ "package.json": J({ name: "r" }), "requirements.txt": "zq-was-public==1.0.0\n", "s/Pipfile": open.replace("[[source]]", "[[source]") });
    const next = async () => {
      await live.beginCall(callMark());
      live.refreshIfLockfilesChanged();
      return live.lookupPrivateReason("PyPI", "zq-was-public");
    };
    fs.rmSync(path.join(root, "s", "Pipfile"));
    const why = await next();
    expect(why).toContain("is no longer there");
    // Nobody can repair a file that is gone: the answer does not say so.
    expect(live.withheldUnreadableFile(why!)).toBeNull();
    write({ "s/Pipfile": open });
    expect(await next()).toBeNull();
    // Not remembered from the time in between either: nothing pins it now, and it is still a public name.
    write({ "requirements.txt": "idna==3.0\n" });
    expect(await next()).toBeNull();
  });

  it("while it does not read, its names are withheld from another project's questions too", () => {
    const live = project({ "package.json": J({ name: "r" }), "requirements.txt": "zq-lib==1.0.0\n", "s/Pipfile": BROKEN });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    const elsewhere = path.join(scratch, "elsewhere");
    fs.mkdirSync(path.join(elsewhere, ".git"), { recursive: true });
    fs.writeFileSync(path.join(elsewhere, ".git", "HEAD"), "ref: refs/heads/main\n");
    fs.writeFileSync(path.join(elsewhere, "requirements.txt"), "idna==3.0\n");
    const other = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(elsewhere);
    other.initFromProjectTree(elsewhere, treeResolutionGroups(entries), discovery);
    expect(other.lookupPrivateReason("PyPI", "zq-lib")).toContain("Pipfile");
    expect(other.lookupPrivateReason("PyPI", "requests")).toBeNull();
  });

  it("an npm package or a crate its own lockfile installs from the public registry is checked, though the Pipfile's text holds the word", async () => {
    const locked = (name: string, version: string) => ({ [`node_modules/${name}`]: { version, resolved: `https://registry.npmjs.org/${name}/-/${name}-${version}.tgz`, integrity: "sha512-x" } });
    // `url` stands in every Pipfile.
    const live = project({
      "package.json": J({ name: "r", dependencies: { url: "0.11.4" } }),
      "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r", dependencies: { url: "0.11.4" } }, ...locked("url", "0.11.4") } }),
      "Cargo.toml": '[package]\nname = "zq-r"\nversion = "0.1.0"\n[dependencies]\nurl = "2"\n',
      "Cargo.lock": 'version = 3\n\n[[package]]\nname = "url"\nversion = "2.5.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "x"\n\n[[package]]\nname = "zq-r"\nversion = "0.1.0"\ndependencies = ["url"]\n',
      "src/lib.rs": "",
      "s/Pipfile": BROKEN,
    });
    for (const ecosystem of ["npm", "crates.io"]) expect(live.lookupPrivateReason(ecosystem, "url"), ecosystem).toBeNull();
    expect(live.lookupPrivateReason("PyPI", "url")).not.toBeNull();
    sent = [];
    await call("vulnerability_scan", {});
    const batches = sent.filter((s) => s.includes("querybatch")).join("\n");
    expect(batches).toContain('"url","ecosystem":"npm"');
    expect(batches).toContain('"url","ecosystem":"crates.io"');
    // The name of the company's package is withheld under every ecosystem that does not install it itself.
    expect(live.lookupPrivateReason("npm", "zq-lib")).not.toBeNull();
  });

  it("a Pipfile that was not read and names no source of its own withholds nothing, while it is broken too", async () => {
    const live = project({ "package.json": J({ name: "r" }), "requirements.txt": "idna==3.0\n", "s/Pipfile": `[[source]\nname = "pypi"\nurl = "${PYPI}"\n[packages]\nidna = "*"\n` });
    for (const name of ["idna", "requests"]) expect(live.lookupPrivateReason("PyPI", name), name).toBeNull();
    expect((await requests("PyPI", "idna")).unasked.length).toBeGreaterThan(0);
  });

  it("a Pipfile that reads is asked for its own packages only, as before", () => {
    const live = project({ "package.json": J({ name: "r" }), "s/Pipfile": BROKEN.replace("[[source]", "[[source]]").replace("[packages]", "# python-dateutil\n[packages]"), "requirements.txt": "python-dateutil==2.9.0\n" });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    expect(live.lookupPrivateReason("PyPI", "python-dateutil")).toBeNull();
  });
});

// ---------------------------------------------------------------------------------------------------------------- F4

describe("F4: a package in a folder beside the project, as Hatch and PDM write it", () => {
  const deps = (reference: string) => `[project]\nname = "x"\nversion = "1"\ndependencies = ["idna", ${JSON.stringify(reference)}]\n`;
  const pdm = (reference: string) => `[project]\nname = "x"\nversion = "1"\ndependencies = ["idna"]\n[tool.pdm.dev-dependencies]\ndev = [${JSON.stringify(reference)}]\n`;
  it.each([
    ["Hatch, a folder beside the root", deps("zq-lib @ {root:uri}/../zq")],
    ["Hatch, the folder above and an extra", deps("zq-lib[cli] @ {root:parent:uri}/zq")],
    ["Hatch, an address from the environment", deps("zq-lib@{env:ZQ_WHEELS:https://files.zq-priv.invalid}/zq_lib.whl")],
    ["uv, a folder that begins with a variable and has no scheme", deps("zq-lib @ ${PROJECT_ROOT}/../zq")],
    ["Hatch, a git address from the environment", deps("zq-lib @ git+{env:ZQ_GIT}/l.git")],
    ["PDM, editable, a folder", pdm("-e file:///${PROJECT_ROOT}/../zq#egg=zq-lib")],
    ["PDM, editable, another part before the name", pdm("-e file:///${PROJECT_ROOT}/../zq#subdirectory=p&egg=zq-lib")],
    ["PDM, editable, a private git", pdm("-e git+https://git.zq-priv.invalid/l.git#egg=zq-lib")],
  ])("%s: no tool sends the name, and a public one is checked", async (_what, text) => {
    const live = project({ "pyproject.toml": text });
    expect(live.lookupPrivateReason("PyPI", "zq-lib")).not.toBeNull();
    expect(await requests("PyPI", "zq-lib")).toEqual(NONE);
    expect(live.lookupPrivateReason("PyPI", "requests")).toBeNull();
    expect((await requests("PyPI", "idna")).asked.length).toBeGreaterThan(0);
  });

  it("a string that only looks like one names nothing, and one of another tool's table neither", () => {
    for (const s of ["mail me @ home", "-e ./zq", "-e file:///zq", "a comment -e x#egg=y", "@{root}"]) expect(pep508DirectReferences(`dependencies = [${JSON.stringify(s)}]\n`), s).toEqual([]);
    for (const s of ['[tool.release]\ntag_format = "requests@{version}"\n', '[tool.bumpversion]\nsearch = "requests @ {current_version}"\n', '[tool.x]\nhelp = "-e file:///x#egg=requests"\n']) expect(pep508DirectReferences(s), s).toEqual([]);
  });
});
