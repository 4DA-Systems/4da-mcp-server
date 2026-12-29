// SPDX-License-Identifier: Apache-2.0
/**
 * A repository that keeps a project template (2026-12-30, the last look at the check for TOML, F1).
 *
 * `{{cookiecutter.slug}}/pyproject.toml` with `{% if %}` in it is no TOML. Read as a broken settings file it withheld
 * every PyPI name of the repository that is not installed, and a Pipfile the installed ones too. Counted on 80 real
 * template files from public repositories, each put into a whole public project: a new public name was withheld by 6.7.2
 * in none, by the candidate of the afternoon before in 36, by the next one in 57, and is now in 2 (one is no TOML in any
 * reading; one leaves the comma between two conditions to chance). The shapes below are written after those files.
 *
 * Nothing is sent: no request is made here. Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { templateReadings } from "../live/template-text.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-template-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});

/** A whole public repository, its own dependency locked, with `files` in it. */
function repository(files: Record<string, string>): LiveIntelligence {
  const whole = {
    ".git/HEAD": "ref: refs/heads/main\n",
    "pyproject.toml": '[project]\nname = "tool"\nversion = "1"\ndependencies = ["pytest"]\n',
    "uv.lock": 'version = 1\nrequires-python = ">=3.12"\n\n[[package]]\nname = "tool"\nversion = "1"\nsource = { virtual = "." }\ndependencies = [{ name = "pytest" }]\n\n[[package]]\nname = "pytest"\nversion = "8.0.0"\nsource = { registry = "https://pypi.org/simple" }\n',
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

const SLUG = "{{cookiecutter.slug}}";
const HEAD = '[project]\nname = "{{ cookiecutter.slug }}"\nversion = "{{cookiecutter.version}}"\n';
const PIP = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nrequests = "*"\n';
/** [what, the file, its text]. */
const TEMPLATES: Array<[string, string, string]> = [
  ["conditions on lines of their own, in an array", "pyproject.toml", `${HEAD}dependencies = [\n  "requests",\n{%- if cookiecutter.cli == "y" %}\n  "click",\n{%- endif %}\n]\n`],
  ["a condition around a table", "pyproject.toml", `${HEAD}{% if cookiecutter.lint == 'ruff' %}\n[tool.ruff]\nline-length = 100\n{% elif cookiecutter.lint == 'flake8' -%}\n[tool.flake8]\nmax = 100\n{% endif %}\n`],
  ["the alternatives of one element, side by side", "pyproject.toml", `${HEAD}classifiers = [\n  "A",\n  {% if license == 'MIT' %}"MIT"{% elif license == 'BSD' %}"BSD"{% else %}"none"{% endif %}\n]\n`],
  ["the alternatives of a value, over lines", "pyproject.toml", `${HEAD}dependencies = {% if deps %}[\n  {{ deps|join(',\\n  '|safe) }}\n]{% else %}[]{% endif %}\n`],
  ["a value and a key that are filled in, with no quotes", "pyproject.toml", `${HEAD}description = {{ cookiecutter.description | tojson }}\n[project.scripts]\n{{cookiecutter.module_name}} = "{{cookiecutter.module_name}}:main"\n`],
  ["quotes inside a tag that stands in a string", "pyproject.toml", `${HEAD}authors = ["{{ cookiecutter.name.replace("\\"", "\\\\\\"") }} <{{ cookiecutter.email }}>"]\n{% if a %}\n[tool.x]\n{% endif %}\nentry = "{{ "{{ version }} ({{ date.strftime('%Y') }})" }}"\n`],
  ["a tag over lines, and a comment over lines", "pyproject.toml", `${HEAD}{# The licence\n  is chosen = below ] #}\nclassifiers = [\n  {%- for v in range(\n    cookiecutter.min | int,\n    13\n  ) %}\n  "Python :: 3.{{ v }}",\n  {%- endfor %}\n]\n`],
  ["one key under two conditions", "pyproject.toml", `${HEAD}{% if a %}\nlicense = "MIT"\n{% endif %}\n{% if not a %}\nlicense = "BSD"\n{% endif %}\n`],
  ["a Pipfile, a condition around a package on its line", "Pipfile", `${PIP}{% if cookiecutter.tests == 'y' -%}pytest = ">=2.9.2"{% endif %}\n[requires]\npython_version = "{{ cookiecutter.python }}"\n`],
  ["a Pipfile, the alternatives of a value of two kinds", "Pipfile", `${PIP}{%- set minpython = cookiecutter.requires.split('.')[1] | int %}\nmkdocs = {% if minpython < 8 %}{version = "*", markers = "python_version >= '3.8'"}{% else %}"*"{% endif %}\n`],
];

describe("a project template in a repository keeps no public package from being checked", () => {
  it.each(TEMPLATES)("%s", (_what, file, text) => {
    for (const folder of [SLUG, "templates/basic", "."]) {
      if (folder === "." && file !== "Pipfile") continue;
      fs.rmSync(root, { recursive: true, force: true });
      resetPrivateGuard();
      const live = repository({ [path.posix.join(folder, file)]: text });
      for (const name of ["zz-new", "requests", "pytest"]) expect(live.lookupPrivateReason("PyPI", name), `${folder}: ${name}`).toBeNull();
    }
    expect(tomlPaths(text).unread).toBeNull();
    expect(tomlPaths(text.replaceAll("\n", "\r\n")).unread).toBeNull();
  });
});

const INDEX = "https://pypi.zq-priv.invalid/simple";
const OPEN = "https://pypi.org/simple";
const UV = (url: string) => `[[tool.uv.index]]\nname = "c"\nurl = "${url}"\ndefault = true\n`;

describe("what a template makes private stays private", () => {
  it.each([
    ["an index, with no condition", `${HEAD}{% if a %}\n[tool.x]\nk = 1\n{% endif %}\n${UV(INDEX)}`],
    ["an index in the first alternative", `${HEAD}{% if corp %}\n${UV(INDEX)}{% else %}\n${UV(OPEN)}{% endif %}\n`],
    ["in the last", `${HEAD}{% if open %}\n${UV(OPEN)}{% elif none %}\n{% else %}\n${UV(INDEX)}{% endif %}\n`],
    ["in the last alternative of a condition inside the last of another", `${HEAD}{% if a %}\n{% if b %}\n${UV(OPEN)}{% endif %}\n{% else %}\n{% if c %}\n${UV(OPEN)}{% elif d %}\n{% else %}\n${UV(INDEX)}{% endif %}\n{% endif %}\n`],
    ["an address of two alternatives on one line, the company's first", `${HEAD}[tool.uv]\nindex-url = {% if corp %}"${INDEX}"{% else %}"${OPEN}"{% endif %}\n`],
    ["a pin of two alternatives", `${HEAD}[tool.uv.sources]\nzz-new = {% if corp %}{ index = "c" }{% else %}{ index = "pypi" }{% endif %}\n[[tool.uv.index]]\nname = "c"\nurl = "${INDEX}"\nexplicit = true\n`],
    ["an address of two alternatives on one line", `${HEAD}[tool.uv]\nindex-url = {% if open %}"${OPEN}"{% else %}"${INDEX}"{% endif %}\n`],
  ])("%s: a new name is withheld", (_what, text) => {
    expect(repository({ [`${SLUG}/pyproject.toml`]: text }).lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
  });

  it("one that names it whatever is chosen is read, and the answer names the index; two addresses of the project itself are no matter", () => {
    const text = `${HEAD}{% if a %}\n[tool.x]\nk = 1\n{% endif %}\n${UV(INDEX)}`;
    expect(repository({ [`${SLUG}/pyproject.toml`]: text }).lookupPrivateReason("PyPI", "zz-new")).toContain("pypi.zq-priv.invalid");
    expect(tomlPaths(`${HEAD}[tool.coverage.run]\nsource = {% if a %}["src"]{% else %}["x"]{% endif %}\n`).unread).toBeNull();
    expect(tomlPaths(`${HEAD}[project.urls]\nRepository = {% if a %}"https://gitlab.com/a/b"{% else %}"https://github.com/a/b"{% endif %}\n`).unread).toBeNull();
  });

  it("a slip in a template is a slip: the file is not read", () => {
    const two = `[tool.uv]\nindex = [\n  { name = "pypi", url = "${OPEN}", default = true }\n  { name = "c", url = "${INDEX}" },\n]\n`;
    for (const text of [`${HEAD}{% if a %}\n[tool.x]\nk = 1\n{% endif %}\n${two}`, `${HEAD}{% if a %}\n[tool.x]\nk = 1\n{% else %}\n${two}{% endif %}\n`]) {
      expect(tomlPaths(text).unread).not.toBeNull();
      expect(repository({ [`${SLUG}/pyproject.toml`]: text }).lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
      fs.rmSync(root, { recursive: true, force: true });
      resetPrivateGuard();
    }
    // Two settings that hold a template's own signs are no tag around what stands between them.
    expect(tomlPaths(`[tool.x]\nstart = "{{"\n${two}[tool.y]\nend = "}}"\n`).unread).not.toBeNull();
  });
});

describe("the readings of a template", () => {
  it("each alternative stands in one, at every depth, and the lines keep their numbers", () => {
    expect(templateReadings("{% if a %}{% if b %}x = 1{% elif c %}x = 2{% else %}x = 3{% endif %}{% else %}y = 4{% endif %}\nz = {{ v }}\n")).toEqual(["x = 1\nz = 0\n", "x = 2\nz = 0\n", "x = 3\nz = 0\n", "y = 4\nz = 0\n"]);
    expect(templateReadings("a = {% if x %}[\n  1,\n]{% else %}[]{% endif %}\nb = 2\n")).toEqual(["a = [\n  1,\n]\nb = 2\n", "a = []\n\n\nb = 2\n"]);
    expect(templateReadings("{% if a %}x = 1{% else %}{% if b %}x = 2{% else %}x = 3{% endif %}{% endif %}\n")).toEqual(["x = 1\n", "x = 2\n", "x = 3\n"]);
    // The settings of all of them, each once, with the line it stands on in the file.
    expect(tomlPaths("a = {% if x %}[\n  1,\n]{% else %}[]{% endif %}\nb = 2\n")).toMatchObject({ unread: null, paths: [{ path: ["a"], line: 0 }, { path: ["b"], value: "2", line: 3 }, { path: ["a"], value: "[]", line: 0 }] });
    expect(templateReadings("{% if a %}\n{{ line }}\n{% endif %}\nk = 1\n")).toEqual(["\n\n\nk = 1\n"]);
    // A loop is read once, with the alternative it may have.
    expect(templateReadings("{% for x in y %}a{% else %}b{% endfor %}\n")).toEqual(["a\n", "b\n"]);
    expect(templateReadings("{% case x %}{% when 1 %}a{% when 2 %}b{% endcase %}\n")).toEqual(["\n", "a\n", "b\n"]);
  });

  it("a text with no tag, one that does not close or nest, or one of too many readings has none", () => {
    for (const text of ["a = 1\n", 'a = { b = "{" }\n', "{% if a %}x{% endif %} {% oops\n", "{% if a %}x{% endif %} {# oops\n", "{% if a %}x\n", "x{% endif %}\n", "{% else %}\n", "{{ a\n}}\n"]) expect(templateReadings(text), text).toBeNull();
    const either = (n: number) => `{% if a %}x${"{% elif b %}y".repeat(n - 1)}{% endif %}\n`;
    expect(templateReadings(either(16))).toHaveLength(16);
    expect(templateReadings(either(17))).toBeNull();
    expect(templateReadings(`{% if a %}x{% endif %}\n${"#".repeat(256 * 1024)}`)).toBeNull();
  });
});
