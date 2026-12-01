// SPDX-License-Identifier: Apache-2.0
/**
 * Round 37: the faults an independent blind check (review-hook32) found in THE CONTRACT's promises.
 * 1, 2: go.mod `tool` and `exclude` lines were not read (default deny: GO_INERT_DIRECTIVES).
 * 3: an entry whose condition or source changed with its version kept was not judged again (the
 *    whole declaration is the entry's identity now); the reviewer's 14 forms, Cargo's dropped path,
 *    a removed [patch] entry.
 * 4: a ledger line whose verdict is none of the five makes the name's verdict unknown (held).
 * 5: an Edit or MultiEdit whose shape the hook cannot read is denied as not read.
 * 6: the 8.3 short form of the ledger file's name is the ledger guard's.
 * 7: `.npmrc`'s `audit` is inert; pnpm-workspace.yaml's `packages:` may be a flow list of quoted strings.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const mod = hook as unknown as Record<string, unknown>;

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

const pre = (tool_name: string, tool_input: Record<string, unknown>) => ({ session_id: "s", cwd: s.project, hook_event_name: "PreToolUse", tool_name, tool_input });

describe("items 1 and 2: go.mod and go.work directives, default deny", () => {
  const GM = "module example.test/p\n\ngo 1.24\n\nrequire rsc.io/quote v1.5.2\n";
  it("GO_INERT_DIRECTIVES is exported, frozen, and holds only directives that pick no release", () => {
    const list = mod.GO_INERT_DIRECTIVES as readonly string[];
    expect(Object.isFrozen(list)).toBe(true);
    // Round 40 (F3 b): module and use moved to GO_MAPPING_DIRECTIVES (added: goes ahead; removed or
    // changed: held), since the old list let a removed `use` line fetch the module from the proxy.
    expect([...list].sort()).toEqual(["godebug", "retract"]);
    for (const held of ["exclude", "tool", "ignore", "require", "replace", "go", "toolchain"]) expect(list, held).not.toContain(held);
  });
  it.each([
    ["a tool line added by Write", GM, `${GM}\ntool golang.org/x/lint/golint\n`, "tool"],
    ["a tool block added", GM, `${GM}\ntool (\n\tgolang.org/x/lint/golint\n)\n`, "tool"],
    ["a tool line in a new file", "", "module example.test/p\n\ngo 1.24\n\ntool golang.org/x/lint/golint\n", "tool"],
    ["an exclude line added beside the required version", GM, `${GM}\nexclude rsc.io/quote v1.5.2\n`, "exclude"],
    ["an exclude block added", GM, `${GM}\nexclude (\n\trsc.io/quote v1.5.2\n)\n`, "exclude"],
    ["an exclude line removed", `${GM}\nexclude rsc.io/quote v1.5.1\n`, GM, "exclude"],
    ["an exclude line's version changed", `${GM}\nexclude rsc.io/quote v1.5.1\n`, `${GM}\nexclude rsc.io/quote v1.5.0\n`, "exclude"],
    ["an ignore line added", GM, `${GM}\nignore ./vendored\n`, "ignore"],
  ])("%s: denied as not read, the denial names the directive", (_label, before, after, keyword) => {
    s.ledger([{ ecosystem: "Go", package: "rsc.io/quote", version: "v1.5.2", verdict: "proceed" }]);
    const path = before === "" ? `${s.project}/go.mod` : s.file("go.mod", before);
    const r = s.write(path, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`\`${keyword}\` directive`);
    if (keyword === "tool") expect(r.text).toContain("require <module> <version>");
    if (keyword === "exclude") expect(r.text).toContain("name the exact version to move to");
  });
  it("the same tool line added by Edit is denied; an Edit that keeps an exclude line as it was goes ahead on a proceed", () => {
    s.ledger([
      { ecosystem: "Go", package: "rsc.io/quote", version: "v1.5.2", verdict: "proceed" },
      { ecosystem: "Go", package: "rsc.io/quote", version: "v1.5.3", verdict: "proceed" },
    ]);
    const f = s.file("go.mod", GM);
    expect(s.edit(f, "go 1.24\n", "go 1.24\n\ntool golang.org/x/lint/golint\n").decision).toBe("deny");
    const g = s.file("sub/go.mod", `${GM}\nexclude rsc.io/quote v1.5.1 // broken\n`);
    const r = s.edit(g, "rsc.io/quote v1.5.2", "rsc.io/quote v1.5.3");
    expect(r.decision, r.text).toBe("allow");
  });
  it.each([
    ["a retract line", `${GM}\nretract v0.1.0\n`],
    ["a retract block", `${GM}\nretract (\n\tv0.1.0 // published by mistake\n)\n`],
    ["a godebug line", `${GM}\ngodebug default=go1.21\n`],
  ])("%s goes ahead (inert)", (_label, after) => {
    const f = s.file("go.mod", GM);
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("allow");
  });
  // Round 40 (F3 b): a changed module path is no longer inert: a workspace that used this folder for
  // the old path then fetches that path from the module proxy (review-hook35), so it is held.
  it("a changed module path is held (round 40, F3 b)", () => {
    const f = s.file("go.mod", GM);
    expect(s.write(f, GM.replace("example.test/p", "example.test/q")).decision).toBe("deny");
  });
  it("go.work: a use line added goes ahead; an unread directive there is denied", () => {
    const f = s.file("go.work", "go 1.24\n\nuse ./a\n");
    expect(s.write(f, "go 1.24\n\nuse (\n\t./a\n\t./b\n)\n").decision).toBe("allow");
    expect(s.write(f, "go 1.24\n\nuse ./a\n\ntool golang.org/x/lint/golint\n").decision).toBe("deny");
  });
});

describe("item 3: an entry whose declaration changed is judged again (the reviewer's 14 forms, with an avoid on record)", () => {
  const PP = '[project]\nname = "p"\nversion = "0.1.0"\nrequires-python = ">=3.10"\n';
  const PO = '[tool.poetry]\nname = "p"\nversion = "0.1.0"\n[tool.poetry.dependencies]\npython = "^3.10"\n';
  const avoid = () =>
    s.ledger([
      { ecosystem: "PyPI", package: "django", version: "3.0", verdict: "avoid", reason: "test avoid" },
      { ecosystem: "PyPI", package: "requests", version: "2.19.0", verdict: "avoid", reason: "test avoid" },
    ]);
  const forms: Array<[string, string, string]> = [
    ["marker-py-write", `${PP}dependencies = ["django==3.0 ; python_version < '3.8'"]\n`, `${PP}dependencies = ["django==3.0"]\n`],
    ["marker-platform", `${PP}dependencies = ["django==3.0; sys_platform == 'emscripten'"]\n`, `${PP}dependencies = ["django==3.0"]\n`],
    ["marker-extra", `${PP}dependencies = ["django==3.0; extra == 'never'"]\n`, `${PP}dependencies = ["django==3.0"]\n`],
    ["marker-change", `${PP}dependencies = ["django==3.0; python_version < '3.8'"]\n`, `${PP}dependencies = ["django==3.0; python_version >= '3.8'"]\n`],
    ["marker-group", `${PP}[dependency-groups]\ndev = ["django==3.0; python_version < '3.8'"]\n`, `${PP}[dependency-groups]\ndev = ["django==3.0"]\n`],
    ["marker-optional", `${PP}[project.optional-dependencies]\nx = ["django==3.0; python_version < '3.8'"]\n`, `${PP}[project.optional-dependencies]\nx = ["django==3.0"]\n`],
    ["marker-uvdev", `${PP}[tool.uv]\ndev-dependencies = ["django==3.0; python_version < '3.8'"]\n`, `${PP}[tool.uv]\ndev-dependencies = ["django==3.0"]\n`],
    ["marker-bsr", `${PP}[build-system]\nrequires = ["django==3.0; python_version < '3.8'"]\n`, `${PP}[build-system]\nrequires = ["django==3.0"]\n`],
    ["extras-change", `${PP}dependencies = ["requests[socks]==2.19.0; python_version < '3.8'"]\n`, `${PP}dependencies = ["requests==2.19.0"]\n`],
    ["poetry-python", `${PO}django = { version = "3.0", python = "<3.8" }\n`, `${PO}django = "3.0"\n`],
    ["poetry-markers", `${PO}django = { version = "3.0", markers = "python_version < '3.8'" }\n`, `${PO}django = "3.0"\n`],
    ["poetry-platform", `${PO}django = { version = "3.0", platform = "emscripten" }\n`, `${PO}django = "3.0"\n`],
    ["poetry-optional", `${PO}django = { version = "3.0", optional = true }\n`, `${PO}django = "3.0"\n`],
  ];
  it.each(forms)("%s (Write)", (_id, before, after) => {
    avoid();
    const f = s.file("pyproject.toml", before);
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("avoid");
  });
  it("marker-py-edit (Edit), and the real uv proof's edit", () => {
    avoid();
    const f = s.file("pyproject.toml", `${PP}dependencies = ["django==3.0 ; python_version < '3.8'"]\n`);
    const r = s.edit(f, "\"django==3.0 ; python_version < '3.8'\"", '"django==3.0"');
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("avoid");
  });
  it("a uv source added or removed for a name with its version kept is judged again", () => {
    avoid();
    const f = s.file("pyproject.toml", `${PP}dependencies = ["django==3.0"]\n[tool.uv.sources]\ndjango = { index = "internal" }\n`);
    expect(s.write(f, `${PP}dependencies = ["django==3.0"]\n`).decision).toBe("deny");
  });
  it("what is NOT a change goes ahead: blanks in the marker, a PEP 440 spelling of the same release, another key of the file", () => {
    avoid();
    const before = `${PP}description = "a"\ndependencies = ["django==3.0 ; python_version < '3.8'"]\n`;
    const f = s.file("pyproject.toml", before);
    expect(s.write(f, before.replace('"a"', '"b"')).decision).toBe("allow");
    expect(s.write(f, before.replace("\"django==3.0 ; python_version < '3.8'\"", "\"django==3.0;python_version<'3.8'\"")).decision).toBe("allow");
    expect(s.write(f, before.replace("django==3.0 ", "django==3.0.0 ")).decision).toBe("allow");
    const p = s.file("po/pyproject.toml", `${PO}django = { version = "3.0", python = "<3.8" }\n`);
    expect(s.write(p, `${PO}django = { python = "<3.8", version = "3.0" }\n`).decision).toBe("allow");
  });

  const CT = '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n';
  const cargoAvoid = () => s.ledger([{ ecosystem: "crates.io", package: "regex", version: "1.5.4", verdict: "avoid", reason: "test avoid" }]);
  it("Cargo: a path dropped from an entry with its version kept (Write and Edit) is judged again", () => {
    cargoAvoid();
    const f = s.file("Cargo.toml", `${CT}[dependencies]\nregex = { path = "../regex", version = "=1.5.4" }\n`);
    const w = s.write(f, `${CT}[dependencies]\nregex = { version = "=1.5.4" }\n`);
    expect(w.decision, w.text).toBe("deny");
    expect(w.text).toContain("avoid");
    const e = s.edit(f, 'regex = { path = "../regex", version = "=1.5.4" }', 'regex = { version = "=1.5.4" }');
    expect(e.decision, e.text).toBe("deny");
  });
  it("Cargo: a [patch.crates-io] path entry removed judges the crate's entries again", () => {
    cargoAvoid();
    const before = `${CT}[dependencies]\nregex = "=1.5.4"\n\n[patch.crates-io]\nregex = { path = "../regex" }\n`;
    const f = s.file("Cargo.toml", before);
    const r = s.write(f, `${CT}[dependencies]\nregex = "=1.5.4"\n`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("avoid");
    // A [replace] entry likewise.
    const g = s.file("r/Cargo.toml", `${CT}[dependencies]\nregex = "=1.5.4"\n\n[replace]\n"regex:1.5.4" = { path = "../regex" }\n`);
    expect(s.write(g, `${CT}[dependencies]\nregex = "=1.5.4"\n`).decision).toBe("deny");
  });
  it("Cargo: the same entry written as a table, or with its keys in another order, is no change", () => {
    cargoAvoid();
    const f = s.file("Cargo.toml", `${CT}[dependencies]\nregex = "=1.5.4"\n`);
    expect(s.write(f, `${CT}[dependencies]\nregex = { version = "=1.5.4" }\n`).decision).toBe("allow");
    const g = s.file("g/Cargo.toml", `${CT}[dependencies]\nregex = { version = "=1.5.4", features = ["std"] }\n`);
    expect(s.write(g, `${CT}[dependencies]\nregex = { features = ["std"], version = "=1.5.4" }\n`).decision).toBe("allow");
    // A key of the entry changed (features) is a changed declaration.
    expect(s.write(g, `${CT}[dependencies]\nregex = { version = "=1.5.4", features = ["unicode"] }\n`).decision).toBe("deny");
  });
  it("package.json: an alias's text changed with the release kept is judged again; the plain value is unchanged", () => {
    s.ledger([{ ecosystem: "npm", package: "lodash", version: "4.17.20", verdict: "avoid", reason: "test avoid" }]);
    const f = s.file("package.json", '{"name":"p","version":"1.0.0","description":"a","dependencies":{"lodash":"4.17.20"}}\n');
    expect(s.write(f, '{"name":"p","version":"1.0.0","description":"b","dependencies":{"lodash":"4.17.20"}}\n').decision).toBe("allow");
    expect(s.write(f, '{"name":"p","version":"1.0.0","dependencies":{"lodash":"npm:lodash@4.17.20"}}\n').decision).toBe("deny");
  });
});

describe("item 4: a ledger line whose verdict is none of the five makes the name's verdict unknown", () => {
  const PJ = (v: string) => `{"name":"p","version":"1.0.0","dependencies":{"ms":"${v}"}}\n`;
  it("an older proceed and a newer line with verdict \"maybe\": denied", () => {
    s.ledger([
      { package: "ms", version: "2.1.3", verdict: "proceed" },
      { package: "ms", version: "2.1.3", verdict: "maybe" },
    ]);
    const r = s.write(`${s.project}/package.json`, PJ("2.1.3"));
    expect(r.decision, r.text).toBe("deny");
  });
  it("an older proceed and a newer unknown answer: the unknown answer decides nothing", () => {
    s.ledger([
      { package: "ms", version: "2.1.3", verdict: "proceed" },
      { package: "ms", version: "2.1.3", verdict: "unknown" },
    ]);
    const r = s.write(`${s.project}/package.json`, PJ("2.1.3"));
    expect(r.decision, r.text).toBe("allow");
  });
});

describe("item 5: an examined edit whose shape the hook cannot read is denied as not read", () => {
  const PJ = '{"name":"p","version":"1.0.0","dependencies":{"cowsay":"1.5.0"}}\n';
  it.each([
    ["MultiEdit whose edits is an object", "MultiEdit", { edits: { old_string: '"cowsay":"1.5.0"', new_string: '"lodash":"4.17.20"' } }],
    ["MultiEdit step with no new_string", "MultiEdit", { edits: [{ old_string: '"cowsay":"1.5.0"' }] }],
    ["MultiEdit step whose new_string is a number", "MultiEdit", { edits: [{ old_string: '"cowsay":"1.5.0"', new_string: 5 }] }],
    ["MultiEdit step that is not an object", "MultiEdit", { edits: ["x"] }],
    ["Edit with no new_string", "Edit", { old_string: '"cowsay":"1.5.0"' }],
    ["Edit whose old_string is a number", "Edit", { old_string: 1, new_string: "x" }],
  ])("%s", (_label, tool, input) => {
    const f = s.file("package.json", PJ);
    const r = s.run(pre(tool, { file_path: f, ...input }));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("could not be read");
  });
  it("a configuration file edited by a MultiEdit whose edits is no list is denied", () => {
    const f = s.file(".npmrc", "audit=true\n");
    expect(s.run(pre("MultiEdit", { file_path: f, edits: { old_string: "a", new_string: "b" } })).decision).toBe("deny");
  });
  it("a well-formed MultiEdit still goes ahead on a proceed, and an edit of a file that is no manifest is not examined", () => {
    s.ledger([{ package: "lodash", version: "4.17.21", verdict: "proceed" }]);
    const f = s.file("package.json", PJ);
    const ok = s.run(pre("MultiEdit", { file_path: f, edits: [{ old_string: '"cowsay":"1.5.0"', new_string: '"cowsay":"1.5.0","lodash":"4.17.21"' }] }));
    expect(ok.decision, ok.text).toBe("allow");
    const other = s.file("notes.md", "x\n");
    expect(s.run(pre("MultiEdit", { file_path: other, edits: { a: 1 } })).decision).toBe("allow");
  });
});

describe("item 6: the 8.3 short form of the ledger file's name", () => {
  const run = (command: string, tool = "Bash") => s.run(pre(tool, { command }));
  it.each([
    ["rm CHECK-~1.JSO", "Bash"],
    ["rm check-~2.jso", "Bash"],
    ["rm CHECK-~1", "Bash"],
    ["Remove-Item CHECK-~1.JSO", "PowerShell"],
    ["cp x C:/data/CHECK-~1.JSO", "Bash"],
  ])("%s (%s): denied", (command, tool) => {
    const r = run(command, tool);
    expect(r.decision, r.text).toBe("deny");
  });
  it.each(["echo check-~", "rm xcheck-~1.jso", "rm check-~x", "git checkout main"])("%s: goes ahead", (command) => {
    expect(run(command).decision).toBe("allow");
  });
});

describe("item 7: precision", () => {
  it(".npmrc: the audit key added, changed or removed goes ahead; a registry key still holds", () => {
    const f = s.file(".npmrc", "save-exact=true\n");
    expect(s.write(f, "save-exact=true\naudit=false\n").decision).toBe("allow");
    const g = s.file("g/.npmrc", "audit=false\n");
    expect(s.write(g, "audit=true\n").decision).toBe("allow");
    expect(s.write(g, "").decision).toBe("allow");
    expect(s.write(g, "audit=false\nregistry=http://example.test/\n").decision).toBe("deny");
  });
  it("pnpm-workspace.yaml: packages as a flow list of quoted strings is read; the catalog is judged", () => {
    s.ledger([{ package: "lodash", version: "4.17.21", verdict: "proceed" }]);
    for (const packages of ["[]", '["pk/*"]', "['pk/*', \"apps/*\"]", "[ 'a' ]"]) {
      const f = s.file(`w${packages.length}/pnpm-workspace.yaml`, `packages: ${packages}\ncatalog:\n  lodash: 4.17.20\n`);
      const ok = s.write(f, `packages: ${packages}\ncatalog:\n  lodash: 4.17.21\n`);
      expect(ok.decision, `${packages}: ${ok.text}`).toBe("allow");
      const held = s.write(f, `packages: ${packages}\ncatalog:\n  lodash: 4.17.19\n`);
      expect(held.decision, packages).toBe("deny");
    }
  });
  it.each(["[pk/*]", '["a", ]', '["a\\"b"]', "['a''b']", '{"a": 1}', '[["a"]]'])("pnpm-workspace.yaml: packages: %s is still not read (held when the file changes)", (packages) => {
    s.ledger([{ package: "lodash", version: "4.17.21", verdict: "proceed" }]);
    const f = s.file("pnpm-workspace.yaml", "packages:\n  - 'pk/*'\ncatalog:\n  lodash: 4.17.20\n");
    const r = s.write(f, `packages: ${packages}\ncatalog:\n  lodash: 4.17.21\n`);
    expect(r.decision, r.text).toBe("deny");
  });
  it("a flow list is read only on the top-level packages line", () => {
    s.ledger([{ package: "lodash", version: "4.17.21", verdict: "proceed" }]);
    const f = s.file("pnpm-workspace.yaml", "catalog:\n  lodash: 4.17.20\n");
    expect(s.write(f, "onlyBuiltDependencies: ['esbuild']\ncatalog:\n  lodash: 4.17.21\n").decision).toBe("deny");
    expect(hook.pnpmUnplainLine("packages: ['a']\n")).not.toBeNull();
  });
});
