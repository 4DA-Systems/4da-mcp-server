// SPDX-License-Identifier: Apache-2.0
/**
 * A settings file that is not TOML withholds names only where its text could name a source (2026-12-30, hidden-source.ts).
 *
 * A repository that keeps a project template holds a pyproject.toml or a Pipfile that is no TOML until it is rendered. Read
 * as a broken settings file it withheld every new PyPI name of the repository. Counted on 124 real files that are no TOML,
 * from public repositories, in several template languages, each put into a whole public project: a new name was withheld by
 * 6.7.2 in none, by the candidate of 29 December in 60, and is now in 7, six of which name a folder, an archive or a
 * company's index. The other way: of 110,465 broken forms of 97 files that make a package private the test
 * clears 7,973, most of them cut off before the line that does, and in none of those is a name sent that 6.7.2 withholds.
 * (Its first version cleared a workspace member, `find-links` and an index on gitlab.com, and the 49 layouts of that hour
 * did not show it: the other 48 are of every kind of source the readers know, on hosts that serve code and packages.)
 *
 * Nothing is sent: no request is made here. Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { lookThrough, mayNameSource } from "../live/hidden-source.js";
import { LiveIntelligence } from "../live/index.js";
import { pipfileSources } from "../live/pipfile-sources.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { pyprojectManifestPrivate } from "../live/private-packages.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-hidden-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});

const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
/** A whole public repository, its own dependencies locked, with `files` in it. */
function repository(files: Record<string, string>): LiveIntelligence {
  fs.rmSync(root, { recursive: true, force: true });
  resetPrivateGuard();
  const whole = {
    ".git/HEAD": "ref: refs/heads/main\n",
    "pyproject.toml": '[project]\nname = "tool"\nversion = "1"\ndependencies = ["pytest"]\n',
    "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "tool"\nversion = "1"\nsource = { virtual = "." }\ndependencies = [{ name = "pytest" }]\n\n[[package]]\nname = "pytest"\nversion = "8.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
    "package.json": J({ name: "tool", dependencies: { ms: "2.1.3" } }),
    "package-lock.json": J({ name: "tool", lockfileVersion: 3, packages: { "": { name: "tool", dependencies: { ms: "2.1.3" } }, "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: "sha512-x" } } }),
  };
  for (const [file, text] of Object.entries({ ...whole, ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(root);
  live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
  return live;
}

const HEAD = '[project]\nname = "x"\nversion = "1"\n';
const PIPFILE = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nrequests = "*"\n';
/** [the language, the file, its text]: shapes of real files. */
const TEMPLATES: Array<[string, string, string]> = [
  ["Jinja, a condition in an array", "pyproject.toml", `${HEAD}dependencies = [\n  "requests",\n{%- if cookiecutter.cli == "y" %}\n  "click",\n{%- endif %}\n]\n`],
  ["Jinja, alternatives of a value on one line", "pyproject.toml", `${HEAD}classifiers = [\n  {% if license == 'MIT' %}"MIT"{% else %}"none"{% endif %}\n]\ndescription = {{ cookiecutter.about | tojson }}\n`],
  ["Jinja, a Pipfile", "Pipfile", `${PIPFILE}{% if cookiecutter.tests == 'y' -%}pytest = ">=2.9.2"{% endif %}\n`],
  ["copier 5", "pyproject.toml", `[% if 'monorepo' in here %]\n${HEAD}description = [[ about ]]\n[% endif %]\n`],
  ["Handlebars", "pyproject.toml", `${HEAD}dependencies = [\n{{#if (eq caching "redis")}}    "redis>=5.0.0",\n{{/if}}]\n`],
  ["Go", "pyproject.toml", `${HEAD}[tool.x]\nfiles = ["main.py"{{ if .useForm }}, "form.ui"{{ end }}]\n`],
  ["EJS", "pyproject.toml", `<%if (codeCoverage) { -%>\n[tool.coverage.run]\nbranch = true\nsource = [ "<%= moduleName %>" ]\n<% } -%>\n${HEAD}`],
  ["Mako", "pyproject.toml", `${HEAD}% if lint:\n[tool.ruff]\nline-length = 100\n% endif\ndescription = \${about}\n`],
  ["no language: one comma lost, in a project that names no source", "pyproject.toml", `${HEAD}dependencies = [\n  "requests"\n  "click",\n]\n`],
];

describe("a file that is no TOML and names no source keeps no public package from being checked", () => {
  it.each(TEMPLATES)("%s", (_what, file, text) => {
    expect(tomlPaths(text).unread, "it is no TOML").not.toBeNull();
    for (const folder of ["{{cookiecutter.slug}}", "templates/basic"]) {
      const live = repository({ [`${folder}/${file}`]: text });
      for (const name of ["zz-new", "requests", "pytest"]) expect(live.lookupPrivateReason("PyPI", name), `${folder}: ${name}`).toBeNull();
    }
  });

  it("what it does say is read: an index of its own beside the slip withholds, by its address", () => {
    const text = `${HEAD}[project.urls]\nDocs "https://x.invalid"\n[[tool.uv.index]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n`;
    expect(tomlPaths(text, "python")).toMatchObject({ unread: null });
    expect(tomlPaths(text, "python").paths).toContainEqual({ path: ["tool", "uv", "index", "[0]", "url"], value: '"https://pypi.org/simple"', line: 7 });
    expect(repository({ "s/pyproject.toml": text.replace("pypi.org", "pypi.zq-priv.invalid") }).lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
  });
});

const INDEX = "https://pypi.zq-priv.invalid/simple";
const BROKEN = `${HEAD}{% if a %}\n`;

describe("a text that could name a source is one that was not read", () => {
  it.each([
    ["an index table", `[[tool.uv.index]]\nurl = "${INDEX}"\n`],
    ["an index in an array, a comma lost before it", `[tool.uv]\nindex = [\n  { name = "pypi", url = "https://pypi.org/simple" }\n  { name = "c", url = "${INDEX}" },\n]\n`],
    ["the second address of one string", `[tool.x.env]\n[tool.uv.env]\nUV_INDEX = "https://pypi.org/simple ${INDEX}"\n`],
    ["an address with its quotes lost", `[tool.uv]\nindex-url = ${INDEX}\n`],
    ["an address a slip commented out", `[tool.uv]\nindex-url = #"${INDEX}"\n`],
    ["the address of a table commented out", `[[tool.uv.index]]\nurl = #"${INDEX}"\n`],
    ["that with its quotes lost", `[[tool.uv.index]]\nurl = ${INDEX}\n`],
    ["an address on a line of its own", `[tool.uv]\nindex-url = """\n${INDEX}"""\n`],
    ["an index below a header with a bracket lost, under a quiet table", `[tool.black]\nline-length = 100\n[[tool.uv.index]\nurl = "${INDEX}"\n`],
    ["one below a header with both its opening brackets lost", `[tool.black]\nline-length = 100\ntool.uv.index]]\nurl = "${INDEX}"\n`],
    ["one below a header with a stray quote", `[tool.black]\nline-length = 100\n[[tool".uv.index]]\nurl = "${INDEX}"\n`],
    ["an address that is a variable", `[[tool.uv.index]]\nurl = "{{ cookiecutter.index }}"\n`],
    ["a source with a name and no address", `[[tool.pdm.source]]\nname = "corp"\n`],
    ["a pin to an index named elsewhere", `[tool.uv.sources]\nzz-new = { index = "corp" }\n`],
    ["a Poetry pin", `[tool.poetry.dependencies]\nzz-new = { version = "1", source = "corp" }\n`],
    ["a git source on a public host", `[tool.uv.sources]\nzz-new = { git = "https://github.com/a/b" }\n`],
    ["a workspace member", `[tool.uv.sources]\nzz-new = { workspace = true }\n`],
    ["no index at all", `[tool.uv]\nno-index = true\n`],
    ["a folder of wheels", `[tool.uv]\nfind-links = ["./wheels"]\n`],
    ["one on a line of its own", `[tool.uv]\nfind-links = [\n  "wheels",\n]\n`],
    ["an index that is a variable, in a list", `[tool.uv]\nextra-index-url = ["\${CORP}"]\n`],
    ["one with no scheme", `[tool.uv]\nextra-index-url = ["pypi.zq-priv.invalid/simple"]\n`],
    ["a public and a private one in a list", `[tool.uv]\nextra-index-url = ["https://pypi.org/simple", "./x"]\n`],
    ["a package registry on a code host", `[[tool.uv.index]]\nurl = "https://gitlab.com/api/v4/projects/1/packages/pypi/simple"\n`],
    ["one that is called pypi", `[[tool.poetry.source]]\nname = "pypi"\nurl = "https://gitlab.com/api/v4/projects/1/packages/pypi/simple"\n`],
    ["an index in a folder, in braces", `[tool.uv]\nindex = [{ url = "./pkgs", default = true }]\n`],
    ["one with a name alone, in braces", `[tool.pdm]\nsource = [\n  { name = "corp", verify_ssl = true },\n]\n`],
    ["an index with two names, a header lost between them", `[[tool.uv.index]]\nname = "corp"\nname = "torch"\nurl = "https://download.pytorch.org/whl/cpu"\n`],
    ["an archive a code host makes", `[tool.uv.sources]\nzz-new = { url = "https://github.com/a/b/zipball/main" }\n`],
    ["a page of a code host as a package's address", `[tool.uv.sources]\nzz-new = { url = "https://github.com/a/b" }\n`],
    ["many blanks before the sign", `[tool.uv.sources]\nzz-new = { path${" ".repeat(60)}= "../zz" }\n`],
    ["a variable with no quotes", `[tool.uv]\nurl = {{ cookiecutter.index }}\n`],
    ["a page of a code host that lists wheels", `[tool.uv]\nfind-links = ["https://github.com/zq-corp/wheels/releases/expanded_assets/v1"]\n`],
    ["one as an index", `[tool.uv]\nindex-url = "https://github.com/zq-corp/wheels"\n`],
    ["a public page first, a folder on the next line", `[tool.uv]\nfind-links = ["https://download.pytorch.org/whl/torch_stable.html",\n  "./wheels"]\n`],
    ["that, each on a line of its own", `[tool.uv]\nextra-index-url = ["https://pypi.org/simple"\n  , "corp/simple"]\n`],
    ["a folder", `[tool.uv.sources]\nzz-new = { path = "../zz" }\n`],
    ["a direct reference to an archive", `[x]\ndependencies = ["zz-new @ https://github.com/a/b/archive/main.zip"]\n`],
    ["one to git", `[x]\ndependencies = ["zz-new @ git+https://github.com/a/b"]\n`],
    ["one to a filled-in folder", `[x]\ndependencies = ["zz-new @ {root:uri}/../zz"]\n`],
    ["an editable one", `[x]\ndev = ["-e file:///\${PROJECT_ROOT}/../zz#egg=zz-new"]\n`],
    ["a git address over ssh", `[x]\ndependencies = ["zz-new @ ssh://git@git.zq-priv.invalid/l"]\n`],
    ["a wheel in a folder", `[packages]\nzz-new = { file = "./zz-1.0-py3-none-any.whl" }\n`],
    ["a line too long to look through", `[x]\nk = "${"x".repeat(9_000)}"\n`],
  ])("%s", (_what, text) => {
    expect(mayNameSource(BROKEN + text, "python")).toBe(true);
    expect(tomlPaths(BROKEN + text, "python").unread).not.toBeNull();
    expect(mayNameSource((BROKEN + text).replaceAll("\n", "\r\n"), "python"), "CRLF").toBe(true);
    if (!/file = |A_LINE|url = \{\{|github\.com\/a\/b" \}/.test(text)) expect(repository({ "s/pyproject.toml": BROKEN + text }).lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
  });

  it.each([
    ["the links of the project", '[project.urls]\nHomepage = "https://zq.invalid"\n"Bug Tracker" = "https://{{slug}}.invalid/issues"\n'],
    ["a link where a table's name is lost", 'homepage = "https://zq.invalid"\nrepository = "https://zq.invalid/x"\n'],
    ["a link that is commented out", '# "Documentation" = "https://zq.invalid"\n'],
    ["a repository on a code host", 'where = "https://github.com/a/b"\n'],
    ["prose with an address", 'title = "# Changelog\\n[Keep a Changelog](https://zq.invalid/)"\nThe format follows https://zq.invalid/ and more\n"S101", # see https://zq.invalid/rules\n'],
    ["what a coverage tool calls a source", '[tool.coverage.run]\nsource = ["src"]\n[tool.x]\nsource = "src"\npath = "src"\nurl = "x"\n'],
    ["files of the project", 'readme = { file = "README.md" }\nlicense = {file = "LICENSE"}\n[tool.hatch.version]\npath = "src/x.py"\n'],
    ["the public index, in its several names", '[[source]]\nname = "pypi"\nurl = "https://pypi.python.org/simple"\n[packages]\nzz = {version = "*", index = "pypi"}\n[[tool.uv.index]]\nurl = "https://download.pytorch.org/whl/cpu"\n'],
    ["PyTorch's index as uv's documents write it, and a pin to it", '[tool.uv.sources]\ntorch = [\n  { index = "pytorch-cpu", marker = "sys_platform == \'linux\'" },\n]\n[[tool.uv.index]]\nname = "pytorch-cpu"\nurl = "https://download.pytorch.org/whl/cpu"\nexplicit = true\n'],
    ["that in braces, and in a Pipfile", '[tool.uv]\nindex = [{ name = "torch", url = "https://download.pytorch.org/whl/cpu" }]\n[[source]]\nname = "t2"\nurl = "https://download.pytorch.org/whl/cu121"\n[packages]\ntorch = {version = "*", index = "t2"}\nx = {index = "torch"}\n'],
    ["TestPyPI as uv's guide writes it", '[[tool.uv.index]]\nname = "testpypi"\nurl = "https://test.pypi.org/simple/"\npublish-url = "https://test.pypi.org/legacy/"\nexplicit = true\n'],
    ["a link with a variable, and a table of links", 'documentation = "https://{{ cookiecutter.slug }}.readthedocs.io"\nurls = { Homepage = "https://zq.invalid" }\nauthors = [{ name = "A", email = "a@zq.invalid" }]\n'],
    ["a changelog tool's sentence", 'body = """\n{{ commit.message }} by @{{ commit.author }}\n"""\n{% if cookiecutter.source == "x" %}\n'],
    ["a version read from a file", '[tool.pdm]\nversion = { source = "file", path = "src/x.py" }\n'],
    ["the project itself", '[packages]\n"{{ slug }}" = {editable = true, path = "."}\n'],
    ["nothing", ""],
  ])("and one that could not is not: %s", (_what, text) => {
    expect(mayNameSource(BROKEN + text, "python")).toBe(false);
  });

  it("a bunfig.toml: a registry or a scope of its own, or a variable; a token is none", () => {
    const at = (text: string) => mayNameSource(`[install] exact = true\n${text}`, "bun");
    for (const text of ['[install.scopes]\n@zq = "https://npm.zq-priv.invalid/"\n', "[install.scopes]\n@zq = $ZQ_REGISTRY\n", 'registry = "corp"\n', '[install.scopes]\n"@zq" = "localhost:4873"\n', '[install.scopes]\ndocs = "https://npm.zq-priv.invalid/"\n', '[install]\nscopes = { zq = "//npm.zq-priv.invalid/" }\n', '[install.scopes\n"@zq" = "localhost:4873"\n', 'install.scopes]\n"@zq" = "localhost:4873"\n', '"@zq" = "$ZQ_REGISTRY"\n']) expect(at(text), text).toBe(true);
    for (const text of ['registry = "https://registry.npmjs.org/"\ntoken = $NPM_TOKEN\n', '[install.scopes]\nzq = "https://registry.npmjs.org/"\n', '[install.scopes]\n"@zq" = "https://registry.npmjs.org/"\n', '[install.scopes]\n"@zq" = { token = "$T", url = "https://registry.npmjs.org/" }\n', '[install.scopes.zq]\ntoken = "$T"\nurl = "https://registry.npmjs.org/"\n', "[install.cache]\ndir = \"x\"\n", '[run]\nx = "https://zq.invalid"\n']) expect(at(text), text).toBe(false);
    const live = repository({ "bunfig.toml": "; a comment Bun takes\n[install] exact = true\n" });
    for (const name of ["zz-new", "ms"]) expect(live.lookupPrivateReason("npm", name), name).toBeNull();
    expect(repository({ "bunfig.toml": '; a comment Bun takes\n[install]\nregistry = "https://npm.zq-priv.invalid/"\n' }).lookupPrivateReason("npm", "zz-new")).not.toBeNull();
  });

  it("a value left open ends at the next table header: what stands below it is read, whatever the text test knows of it", () => {
    const read = (text: string) => tomlPaths(text, "python");
    const below = (text: string) => read(text).paths.map(({ path: p }) => p.join("."));
    for (const open of ['dependencies = ["idna"', "dependencies = [\n  \"idna\",", 'authors = [{ name = "A"', 'description = """x']) {
      const text = `${HEAD}${open}\n\n[tool.uv]  # settings\nmanaged = true\n\n[[tool.x."y z"]]\nk = 1\n`;
      expect(read(text).unread, open).toBeNull();
      expect(below(text), open).toEqual(expect.arrayContaining(["tool.uv.managed", "tool.x.y z.[0].k"]));
    }
    // An element of a list is no header.
    expect(below(`${HEAD}{% if a %}\nx = [\n  ["a"],\n  [1, 2],\n]\ny = 1\n`)).toEqual(expect.arrayContaining(["project.x", "project.y"]));
    // The text test takes the folder `.` for the project's own; the reader sees whose it is.
    const text = `${HEAD}dependencies = ["idna"\n\n[tool.uv.sources]\nzz-new = { path = "." }\n`;
    expect(mayNameSource(text, "python")).toBe(false);
    expect(repository({ "s/pyproject.toml": text }).lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
  });

  it("a header with one bracket too many or too few is the header it was; a bound that only this reading meets is one", () => {
    for (const header of ["[tool.uv.sources]]", "[ tool.uv.sources ]] # ours", "[[tool.uv.sources]"]) {
      const paths = tomlPaths(`${HEAD}{% if a %}\n${header}\nzz = { path = "." }\n`, "python").paths.map(({ path: p }) => p.join("."));
      expect(paths.some((p) => /^tool\.uv\.sources\.(?:\[0\]\.)?zz\.path$/.test(p)), header).toBe(true);
    }
    const deep = `${HEAD}description = """x\n[tool.x]\nk = ${"[".repeat(400)}\n`;
    expect(mayNameSource(deep, "python")).toBe(false);
    expect(tomlPaths(deep, "python").unread).not.toBeNull();
  });

  // One quote too many in the header sent the name, where 6.7.2 withheld it: 340 of 23,871 slips in four such files; and with
  // a second reader for the name, any comment behind the line did (2026-12-30). So: every place, every character, every form.
  const names = (read: (text: string) => Array<{ name: string }>, text: string): string[] | null => {
    try {
      return read(text).map((one) => one.name);
    } catch {
      return null; // Not read: the whole ecosystem is withheld.
    }
  };
  const OWN: Array<[string, (text: string) => Array<{ name: string }>, string, string]> = [
    ["uv", pyprojectManifestPrivate, "[tool.uv.sources]", 'zz-new = { path = ".", editable = true }'],
    ["uv, a comment behind it", pyprojectManifestPrivate, "[tool.uv.sources]", 'zz-new = { path = "./" } # this package, see it = "x"'],
    ["uv, a file", pyprojectManifestPrivate, "[tool.uv.sources]", 'zz-new = { file = "vendor/zz" }'],
    ["uv, a table of its own", pyprojectManifestPrivate, "[tool.uv.sources.zz-new]", '# ours\neditable = true\npath = "."'],
    ["Poetry", pyprojectManifestPrivate, "[tool.poetry.group.dev.dependencies]", 'zz-new = { version = "*", path = ".", develop = true } # root'],
    ["Poetry, a list", pyprojectManifestPrivate, "[tool.poetry.dependencies]", 'zz-new = [{ file = "../wheels/zz" }]'],
    ["Pipfile", pipfileSources, "[packages]", '"zz-new" = {editable = true,path = "./"}'],
    ["Pipfile, a key with a dot", pipfileSources, "[dev-packages]", 'zz-new.path = "." # the app'],
  ];
  it.each(OWN)("a package in the project's own folder: whatever character too many or too few the text holds, its name is withheld: %s", (_what, read, header, line) => {
    const above = read === pipfileSources ? '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n\n' : `${HEAD}dependencies = ["idna"]\n\n`;
    const block = `${header}\n${line}\n`;
    const name = [...block.matchAll(/zz-new/g)].map((m) => m.index);
    const value = block.search(/(?:path|file) = /);
    let asked = 0;
    for (let at = 0; at <= block.length; at++) {
      for (const c of ["", '"', "'", "[", "]", "{", "}", "=", ",", ".", "#", "x", " ", "\n", "\u00a0", "{% if a %}"]) {
        // In the name itself a letter or a blank makes another name; in the setting's own word or value, another setting.
        if (at >= value - 1 && at <= value + 9) continue;
        if (name.some((from) => at >= from && at < from + 6) && (c === "" || /[x\s#{},[\]]/.test(c))) continue;
        if (c === "x" && name.some((from) => at === from + 6 || at === from)) continue;
        const text = above + block.slice(0, at) + c + block.slice(c === "" ? at + 1 : at);
        // A text that is still TOML says what it says.
        if (tomlPaths(text).unread === null) continue;
        const got = names(read, text);
        asked++;
        if (got !== null) expect(got, JSON.stringify(text.slice(above.length))).toContain("zz-new");
      }
    }
    expect(asked).toBeGreaterThan(250);
  });

  it("such a package withholds no other: neither what stands above it in its table nor what the project requires", () => {
    const broken = `${HEAD}"[tool.uv.sources]\nrequests = { index = "pypi" }\nzz-new = { path = "." }\n`;
    expect(mayNameSource(broken, "python")).toBe(false);
    expect(names(pyprojectManifestPrivate, broken)).toEqual(["zz-new"]);
    const index = repository({ "s/pyproject.toml": broken });
    expect(index.lookupPrivateReason("PyPI", "zz-new")).toMatch(/a local path, as far as a file that is not valid TOML can be read/);
    expect(index.lookupPrivateReason("PyPI", "zz-other")).toBeNull();
    expect(index.lookupPrivateReason("PyPI", "requests")).toBeNull();
    const pipfile = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\n"[packages]\nzz-new = {path = "."}\n';
    expect(names(pipfileSources, pipfile)).toEqual(["zz-new"]);
  });

  it("where the line does not say whose the folder is, every word since the last table is withheld", () => {
    const near = (body: string) => lookThrough(`${HEAD}x x\n${body}\n`, "python").local;
    expect(near('[a.zz-one]\nk = 1\n[b.zz-two]\npath = "."')).toEqual(expect.arrayContaining(["b.zz-two", "zz-two"]));
    expect(near('[a.zz-one]\nk = 1\n[b.zz-two]\npath = "."')).not.toContain("zz-one");
    for (const header of ["x[b.zz-two]", '["b.zz-two]', "b.zz-two]", "#[b.zz-two]"]) expect(near(`[a.zz-one]\n${header}\nextras = [\n  "k"]\npath = "."`), header).toContain("zz-two");
    expect(near('[b.zz-two]\nextras =\n["k"]\npath = "."')).toContain("zz-two");
    expect(near('zz-one = {\n  path = "." }')).toContain("zz-one");
    expect(near('zz-one = { a = { b = 1 }, path = "." }')).toContain("zz-one");
    expect(near('zz-one = {\n  a = { b = 1 }, path = "." }')).toContain("zz-one");
    expect(near('zz.one = { path = "." }')).toEqual(expect.arrayContaining(["zz.one", "zz", "one"]));
    expect(near('zz-one { path = "." }')).toContain("zz-one");
    // The words of the format itself are nobody's name.
    expect(near('[tool.uv.sources.zz-new]\neditable = true\npath = "."').filter((word) => ["uv", "tool", "editable", "true"].includes(word))).toEqual([]);
  });

  it("the project's own folder as an index, an address or a patch is a source", () => {
    for (const line of ['zz = { git = "./" }', 'zz = { index = "." }', 'url = "."', 'zz = { url = "./" }']) expect(mayNameSource(`${HEAD}"[tool.uv.sources]\n${line}\n`, "python"), line).toBe(true);
    expect(mayNameSource('[install]\nregistry = "."\n', "bun")).toBe(true);
    expect(mayNameSource('[patch.x]\na = { path = "." }\n', "cargo")).toBe(true);
  });

  it("a name that a template writes withholds nothing, nor does a file of the project itself", () => {
    const lines = ['{{ cookiecutter.slug }} = {editable = true, path = "."}', '"<%= name %>" = { path = "./" },', '{{ slug|replace("_", "-") }} = { path = "." }', '{{ slug }} = { path = ".", python = "{{ py }}" }', "{{ s | replace('_', '-') }} = { path = \".\", editable = true } # self", '{{ slug }}.path = "."', '{{ slug }} = [{ path = "." }]', '[packages.{{ slug }}]\npath = "."', 'license = { file = "../LICENSE" }', 'readme = { file = "../README.md" }', '[project.readme]\nfile = "../README.md"\ncontent-type = "text/markdown"'];
    for (const line of lines) {
      const text = `${HEAD}{% if a %}\n[packages]\nrequests = "*"\n${line}\n`;
      const { source, local } = lookThrough(text, "python");
      expect(source, line).toBe(false);
      expect(local.filter((name) => ["requests", "cookiecutter", "slug", "replace", "name", "readme", "license", "markdown", "text"].includes(name)), line).toEqual([]);
    }
    expect(lookThrough(`${HEAD}{% if a %}zz-new = { path = "." }{% endif %}\n`, "python").local).toEqual(expect.arrayContaining(["zz-new"]));
  });

  it("a name with a dot in it, in a file that is TOML, is one name", () => {
    expect(names(pyprojectManifestPrivate, `${HEAD}[tool.uv.sources]\nzz.-new = { path = "." }\n`)).toEqual(["zz.-new"]);
    expect(names(pyprojectManifestPrivate, `${HEAD}[tool.poetry.dependencies]\nzz.new = [{ git = "https://git.zz.invalid/a.git" }]\n`)).toEqual(["zz.new"]);
    expect(names(pipfileSources, '[packages]\nzz.new = { path = "." }\n')).toEqual(["zz.new"]);
    const index = repository({ "s/pyproject.toml": `${HEAD}[tool.uv.sources]\nzz.-new = { path = "." }\n` });
    expect(index.lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
  });

  it("a file that is no TOML and past half a megabyte is not looked through", () => {
    const long = `${HEAD}{% if a %}\n${"k = 1\n".repeat(90_000)}`;
    expect(tomlPaths(long, "python").unread).not.toBeNull();
    expect(tomlPaths(long.slice(0, 500_000), "python").unread).toBeNull();
  });

  it("a file that is TOML is read by its tables alone, not by its lines", () => {
    const text = `${HEAD}\n[tool.other]\nzz-new = { path = "." }\n`;
    expect(tomlPaths(text, "python").local).toBeUndefined();
    expect(pyprojectManifestPrivate(text)).toEqual([]);
  });

  it("Cargo's configuration: any source, registry, patch or folder; a build or an alias is none", () => {
    const at = (text: string) => mayNameSource(`[build\n${text}`, "cargo");
    for (const text of ['[registries]\ncorp = { index = "sparse+https://cargo.zq-priv.invalid/" }\n', '[source.crates-io]\nreplace-with = "m"\n', 'paths = ["../zz"]\n', "[patch.crates-io]\nzz = 1\n", 'include = "other.toml"\n']) expect(at(text), text).toBe(true);
    for (const text of ['[alias]\nx = "run --index y"\n', '[registries.crates-io]\nprotocol = "sparse"\n[target.x86_64-pc-windows-msvc]\nlinker = "x"\n[net]\ngit-fetch-with-cli = true\n', "[build]\njobs = 4\n"]) expect(at(text), text).toBe(false);
  });

  it("past a bound the text is not looked at, and the file is not read; a hostile text is looked through in time", () => {
    expect(tomlPaths(`${"# x\n".repeat(1_100_000)}{% if a %}\n`, "python").unread).not.toBeNull();
    const line = (unit: string) => unit.repeat(Math.floor(8_000 / unit.length));
    const slow: string[] = [];
    for (const unit of ["a", "index ", "://", "a://", '"', "'#", "[", "@ ", "git", "=", "file = ", "name", ". ", "https://github.com/ "]) {
      const text = `{% if a %}\n[x]\n${`${line(unit)}\n`.repeat(120)}`;
      const start = performance.now();
      for (const kind of ["python", "bun", "cargo"] as const) mayNameSource(text, kind);
      if (performance.now() - start > 1_500) slow.push(unit);
    }
    expect(slow).toEqual([]);
  });
});
