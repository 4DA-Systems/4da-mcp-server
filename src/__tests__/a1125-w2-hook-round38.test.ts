// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38: the faults an independent blind check (review-hook33) found in THE CONTRACT's promises,
 * each proven there with the real tool.
 * F1: dependencies under [tool.hatch.build], its targets and its build hooks are requirement arrays
 *     the build front end installs; "tool.hatch.build" was an inert prefix (now judged, and the
 *     prefixes narrowed to exact keys).
 * F2: a quoted key holding a dot inside an inline table was cut apart (Cargo cfg, dependency groups,
 *     Poetry dotted names, a uv source "six.path"): key paths are arrays of decoded parts now.
 * F3: a single-quoted pnpm-workspace.yaml value holding YAML's `''` escape was read up to the first
 *     quote: a quoted scalar is plain only when its quote does not occur inside it.
 * F4: denials repeat call text through callData (control characters made spaces, bounded).
 * F5: a Go language version line in a new file, or added where the file had none, is a stated limit.
 * F6: tomlValid accepted control characters and [x] then [[x]]: the TOML reading is tomllib's now.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const mod = hook as unknown as Record<string, unknown>;
const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = readFileSync(join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs"), "utf8");

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

const AVOID_URLLIB3 = { ecosystem: "PyPI", package: "urllib3", version: "1.24.1", verdict: "avoid", reason: "test avoid" };
const PY = '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n\n[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = []\n';

describe("F1: hatch build requirement arrays are judged; the inert prefixes are exact", () => {
  it.each([
    ["a wheel target's dependencies (the reviewer's case)", "[tool.hatch.build.targets.wheel]\ndependencies = [\"urllib3==1.24.1\"]\n"],
    ["[tool.hatch.build] dependencies", "[tool.hatch.build]\ndependencies = [\"urllib3==1.24.1\"]\n"],
    ["a build hook's dependencies", "[tool.hatch.build.hooks.custom]\ndependencies = [\"urllib3==1.24.1\"]\n"],
    ["a target's build hook's dependencies", "[tool.hatch.build.targets.wheel.hooks.custom]\ndependencies = [\"urllib3==1.24.1\"]\n"],
    ["a target's dependencies as an inline table", "[tool.hatch.build]\ntargets = { sdist = { dependencies = [\"urllib3==1.24.1\"] } }\n"],
    ["hatch's environment plugins", "[tool.hatch.env]\nrequires = [\"urllib3==1.24.1\"]\n"],
  ])("%s: an avoid on record denies the edit", (_label, add) => {
    s.ledger([AVOID_URLLIB3]);
    const f = s.file("pyproject.toml", PY);
    const r = s.write(f, `${PY}\n${add}`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("urllib3");
    expect(r.text).toContain("avoid");
  });
  it("the same array with a proceed answer goes ahead (judged, not held)", () => {
    s.ledger([{ ...AVOID_URLLIB3, version: "2.2.3", verdict: "proceed" }]);
    const f = s.file("pyproject.toml", PY);
    const r = s.write(f, `${PY}\n[tool.hatch.build.targets.wheel]\ndependencies = ["urllib3==2.2.3"]\n`);
    expect(r.decision, r.text).toBe("allow");
  });
  it.each([
    ["require-runtime-dependencies", "[tool.hatch.build.targets.wheel]\nrequire-runtime-dependencies = true\n"],
    ["require-runtime-features", "[tool.hatch.build.targets.wheel]\nrequire-runtime-features = [\"x\"]\n"],
    ["a custom build hook's path (code the build runs)", "[tool.hatch.build.hooks.custom]\npath = \"hatch_build.py\"\n"],
    ["pdm-backend run-setuptools", "[tool.pdm.build]\nrun-setuptools = true\n"],
    ["an installer setting in the default environment's env-vars", "[tool.hatch.envs.default.env-vars]\nPIP_INDEX_URL = \"https://pypi.example.invalid/simple\"\n"],
    // Round 39 (A3): every variable of an env-vars table is held (no list of variable names is complete); this one went ahead in round 38.
    ["a test setting in the default environment's env-vars", "[tool.hatch.envs.default.env-vars]\nCOVERAGE_FILE = \".coverage\"\n"],
  ])("%s: not positively inert, held when added", (_label, add) => {
    const f = s.file("pyproject.toml", PY);
    const r = s.write(f, `${PY}\n${add}`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("setting that changes where or which releases");
  });
  it.each([
    ["wheel packages", "[tool.hatch.build.targets.wheel]\npackages = [\"src/demo\"]\n"],
    ["sdist include and exclude", "[tool.hatch.build.targets.sdist]\ninclude = [\"/src\"]\nexclude = [\"/.github\"]\n"],
    ["build artifacts and reproducible", "[tool.hatch.build]\nartifacts = [\"*.so\"]\nreproducible = true\n"],
    ["hatch-vcs's version file", "[tool.hatch.build.hooks.vcs]\nversion-file = \"src/demo/_version.py\"\n"],
    ["pdm-backend includes", "[tool.pdm.build]\nincludes = [\"src/demo\"]\n"],
    ["hatch version source", "[tool.hatch.version]\npath = \"src/demo/__about__.py\"\n"],
  ])("%s goes ahead (an exact inert key)", (_label, add) => {
    const f = s.file("pyproject.toml", PY);
    const r = s.write(f, `${PY}\n${add}`);
    expect(r.decision, r.text).toBe("allow");
  });
  it("INERT_MANIFEST_KEYS holds no prefix that covers a requirement array or an index key", () => {
    const list = (mod.INERT_MANIFEST_KEYS as Record<string, readonly string[]>)["pyproject.toml"];
    expect(list).not.toContain("tool.hatch.build");
    expect(list).not.toContain("tool.pdm.build");
    for (const k of list) {
      // (hatchling's `sources` rewrites the project's own source paths; it names no package.)
      expect(k, k).not.toMatch(/(?:^|\.)(?:dependencies|requires|index|index-url|extra-index-url|find-links|require-runtime-[a-z]+)$/);
    }
  });
});

describe("F2: a quoted key part holding a dot is one part, in inline tables and everywhere", () => {
  it("Cargo: a cfg with a dot inside an inline target table is read (the reviewer's case)", () => {
    const before = '[package]\nname = "d"\nversion = "0.1.0"\n';
    const f = s.file("Cargo.toml", before);
    const r = s.write(f, `target = { 'cfg(target_feature = "sse4.1")' = { dependencies = { regex = "=1.5.4" } } }\n\n${before}`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("regex");
  });
  it("Cargo: the same cfg as a header, and as a quoted dotted key part", () => {
    const before = '[package]\nname = "d"\nversion = "0.1.0"\n';
    const f = s.file("Cargo.toml", before);
    for (const after of [`${before}\n[target.'cfg(target_feature = "sse4.1")'.dependencies]\nregex = "=1.5.4"\n`, `${before}\n[target]\n'cfg(target_feature = "sse4.1")'.dependencies.regex = "=1.5.4"\n`]) {
      const r = s.write(f, after);
      expect(r.decision, after).toBe("deny");
      expect(r.text).toContain("regex");
    }
  });
  it("pyproject: a dependency group whose name holds a dot, inline (and optional-dependencies)", () => {
    s.ledger([AVOID_URLLIB3]);
    const f = s.file("pyproject.toml", '[project]\nname = "demo"\n');
    for (const after of ['dependency-groups = { "lint.extra" = ["urllib3==1.24.1"] }\n\n[project]\nname = "demo"\n', '[project]\nname = "demo"\noptional-dependencies = { "a.b" = ["urllib3==1.24.1"] }\n']) {
      const r = s.write(f, after);
      expect(r.decision, after).toBe("deny");
      expect(r.text).toContain("urllib3");
    }
  });
  it("Poetry: a dotted name in an inline dependencies table is that name, judged", () => {
    const f = s.file("pyproject.toml", '[tool.poetry]\nname = "demo"\n');
    const r = s.write(f, '[tool.poetry]\nname = "demo"\ndependencies = { "jaraco.classes" = "3.1.0" }\n');
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain('"jaraco-classes" "3.1.0"');
    s.ledger([{ ecosystem: "PyPI", package: "jaraco-classes", version: "3.1.0", verdict: "proceed" }]);
    expect(s.write(f, '[tool.poetry]\nname = "demo"\ndependencies = { "jaraco.classes" = "3.1.0" }\n').decision).toBe("allow");
  });
  it('uv: sources = { "six.path" = ".." } is no path source for six (the reviewer\'s case); six.path = ".." is', () => {
    const f = s.file("pyproject.toml", '[project]\nname = "demo"\ndependencies = []\n');
    const quoted = s.write(f, '[project]\nname = "demo"\ndependencies = ["six==1.15.0"]\n\n[tool.uv]\nsources = { "six.path" = "../six" }\n');
    expect(quoted.decision, quoted.text).toBe("deny");
    const dotted = s.write(f, '[project]\nname = "demo"\ndependencies = ["six==1.15.0"]\n\n[tool.uv]\nsources = { six.path = "../six" }\n');
    expect(dotted.decision, dotted.text).toBe("allow");
  });
  it("a setting under a quoted part with a dot is not the setting its dotted spelling names", () => {
    // [tool."uv.index"] is a table "uv.index" under tool (no tool reads it), [tool.uv] index-url is uv's.
    const f = s.file("pyproject.toml", '[project]\nname = "demo"\n');
    expect(s.write(f, '[project]\nname = "demo"\n\n[tool.uv]\nindex-url = "https://pypi.example.invalid/simple"\n').decision).toBe("deny");
  });
  it("tomlView gives key paths as arrays of decoded parts", () => {
    const view = (mod.tomlView as (t: string) => Record<string, unknown> | null)('a = { "b.c" = 1, d.e = "x" }\n[t."u.v"]\nw = 2\n');
    expect(JSON.parse(JSON.stringify(view))).toEqual({ a: { "b.c": { type: "int", v: "1" }, d: { e: "x" } }, t: { "u.v": { w: { type: "int", v: "2" } } } });
  });
});

describe("F3: a quoted YAML scalar is plain only with no quote inside it", () => {
  const before = "packages:\n  - 'p/*'\ncatalog:\n  semver: '7.6.3'\n";
  beforeEach(() =>
    s.ledger([
      { package: "semver", version: "7.6.3", verdict: "proceed" },
      { package: "semver", version: "7.5.1", verdict: "avoid", reason: "test avoid" },
      { package: "react", version: "18.3.1", verdict: "proceed" },
    ]),
  );
  it.each([
    ["the '' escape (the reviewer's case)", "  semver: '7.6.3'' || 7.5.1'\n"],
    ["a double-quoted value with a backslash", '  semver: "7.6.\\x33"\n'],
    ["text after the closing quote", "  semver: '7.6.3' x\n"],
    ["a quoted key with the '' escape", "  'sem''ver': '7.6.3'\n"],
    ["a quoted key with no blank after its colon", "  'semver':'7.6.3'\n"],
  ])("%s: the line is not plain, the edit held", (_label, line) => {
    const f = s.file("pnpm-workspace.yaml", before);
    const r = s.write(f, `packages:\n  - 'p/*'\ncatalog:\n${line}`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("not read as plain YAML");
  });
  it("pnpmUnplainLine names the line; yamlScalar holds such a value however it is reached", () => {
    const unplain = mod.pnpmUnplainLine as (t: string) => string | null;
    expect(unplain("catalog:\n  semver: '7.6.3'' || 7.5.1'\n")).toBe("  semver: '7.6.3'' || 7.5.1'");
    expect(unplain("catalog:\n  semver: '7.6.3' # pinned\n  react: \"18.3.1\"\n")).toBeNull();
  });
  it("plain single and double quotes with a comment go ahead on a proceed", () => {
    const f = s.file("pnpm-workspace.yaml", before);
    const r = s.write(f, "packages:\n  - 'p/*'\ncatalog:\n  semver: \"7.6.3\" # pinned\n  react: '18.3.1'\n");
    expect(r.decision, r.text).toBe("allow");
  });
  it(".yarnrc.yml is held to the same rule", () => {
    const f = s.file(".yarnrc.yml", "enableTelemetry: false\n");
    const r = s.write(f, "enableTelemetry: false\nnpmRegistryServer: 'https://registry.npmjs.org'' x'\n");
    expect(r.decision, r.text).toBe("deny");
  });
});

describe("F4: denials repeat call text through callData", () => {
  it("a package.json key and a go.mod module path are quoted, closed and bounded", () => {
    const long = "zq".repeat(80);
    const pj = s.file("package.json", '{"dependencies":{}}\n');
    const a = s.write(pj, `{"dependencies":{"${long}": 5}}\n`);
    expect(a.decision).toBe("deny");
    const max = mod.CALL_PIECE_MAX as number;
    const quoted = /"(zq[^"]*)"/.exec(a.text);
    expect(quoted, a.text).not.toBeNull();
    expect(quoted![1].length).toBeLessThanOrEqual(max);
    const gm = s.file("go.mod", "module example.test/p\n\ngo 1.24\n");
    const b = s.write(gm, `module example.test/p\n\ngo 1.24\n\nrequire example.com/${long} master\n`);
    expect(b.decision).toBe("deny");
    const q2 = /"(example\.com\/zq[^"]*)"/.exec(b.text);
    expect(q2, b.text).not.toBeNull();
    expect(q2![1].length).toBeLessThanOrEqual(max);
  });
  it("a key's control characters are spaces in the denial, never escapes", () => {
    const pj = s.file("package.json", '{"dependencies":{}}\n');
    const r = s.write(pj, '{"dependencies":{"a\\u0007b\\nc": 5}}\n');
    expect(r.decision).toBe("deny");
    expect(r.text).not.toMatch(/\\u0007|\\n/);
  });
  it("no denial builder repeats call text with JSON.stringify(...).slice", () => {
    expect(SOURCE).not.toMatch(/refuse\([^\n]*JSON\.stringify\([^)]*\)\.slice\(/);
    expect(SOURCE).not.toMatch(/refuse\([^\n]*JSON\.stringify\([a-z]+\.slice\(/);
  });
});

describe("F5: a Go language version in a new file, or added where none was, is a stated limit", () => {
  it("it goes ahead, as L1 states; a raised one and a toolchain line stay held", () => {
    const gm = s.file("go.mod", "module example.test/p\n");
    expect(s.write(gm, "module example.test/p\n\ngo 1.26.1\n").decision).toBe("allow");
    const g2 = s.file("sub/go.mod", "module example.test/p\n\ngo 1.21\n");
    expect(s.write(g2, "module example.test/p\n\ngo 1.26.1\n").decision).toBe("deny");
    expect(s.write(g2, "module example.test/p\n\ngo 1.21\n\ntoolchain go1.26.1\n").decision).toBe("deny");
    // Round 39 (A4): the limit names a lowered go line too (compared in the go command's own order).
    expect(SOURCE).toMatch(/L1: a language version directive in a\s+\* new Go module file, added to one that had none, or lowered \(in the Go command's own order\), is not\s+\* held/);
  });
});

describe("Part B finds, fixed: what the differential harnesses found the hook read differently", () => {
  it("pnpm-workspace.yaml: a version value YAML reads as no string, or as another number text, is not plain", () => {
    s.ledger([{ package: "react", version: "18", requested: "18", verdict: "proceed" }]);
    const before = "packages:\n  - 'p/*'\ncatalog:\n  react: ^18.3.1\n";
    const f = s.file("pnpm-workspace.yaml", before);
    for (const v of ["1.0", "010", "1e3", "0x1F", "null", "~", "true", "2024-01-01", "7.60"]) {
      const r = s.write(f, `packages:\n  - 'p/*'\ncatalog:\n  react: ${v}\n`);
      expect(r.decision, v).toBe("deny");
      expect(r.text, v).toContain("not read as plain YAML");
    }
    // A number whose shortest text is the value as written reads the same as a string (judged as written).
    expect(s.write(f, "packages:\n  - 'p/*'\ncatalog:\n  react: 18\n").decision).toBe("allow");
    // Outside the version sections a setting's value is compared as text: a boolean setting goes ahead.
    expect(s.write(f, `${before}shamefullyHoist: true\n`).decision).toBe("allow");
  });
  it("pnpm-workspace.yaml: a key YAML reads as no string, or holding a colon or a hash, is not plain; a blank before a colon keeps the section", () => {
    s.ledger([{ package: "react", version: "18.3.1", verdict: "proceed" }]);
    const f = s.file("pnpm-workspace.yaml", "catalog:\n  react: 18.3.1\n");
    for (const k of ["~", "null", "<<", "1.0", "x:y", "x#y"]) expect(s.write(f, `catalog:\n  react: 18.3.1\n  ${k}: 18.3.1\n`).decision, k).toBe("deny");
    expect(s.write(f, "catalog :\n  react: 1.0\n").decision).toBe("deny");
  });
  it("go.mod: a version shorter than vMAJOR.MINOR.PATCH (go reads v1.2 as v1.2.0) is held; one module replaced twice is held", () => {
    s.ledger([{ ecosystem: "Go", package: "example.com/a", version: "v1.2", verdict: "proceed" }, { ecosystem: "Go", package: "example.com/a", version: "v1.2.0", verdict: "proceed" }]);
    const f = s.file("go.mod", "module example.test/p\n\ngo 1.24\n");
    const short = s.write(f, "module example.test/p\n\ngo 1.24\n\nrequire example.com/a v1.2\n");
    expect(short.decision, short.text).toBe("deny");
    expect(short.text).toContain("not an exact version");
    expect(s.write(f, "module example.test/p\n\ngo 1.24\n\nrequire example.com/a v1.2.0\n").decision).toBe("allow");
    const twice = s.write(f, "module example.test/p\n\ngo 1.24\n\nreplace example.com/b => ../b\nreplace example.com/b => example.com/a v1.2.0\n");
    expect(twice.decision, twice.text).toBe("deny");
    expect(twice.text).toContain("replaces twice");
  });
  it("pyproject: dotted optional-dependencies beside a [project.optional-dependencies] table is a table declared twice (tomllib refuses it)", () => {
    const f = s.file("pyproject.toml", '[project]\nname = "demo"\n\n[project.optional-dependencies]\ndev = ["pytest==8.3.3"]\n');
    const r = s.write(f, '[project]\nname = "demo"\noptional-dependencies.extra = ["httpx==0.27.2"]\n\n[project.optional-dependencies]\ndev = ["pytest==8.3.3"]\n');
    expect(r.decision).toBe("deny");
    expect(r.text).toContain("not valid TOML");
  });
});

describe("F6: TOML refused where tomllib refuses it", () => {
  const before = '[package]\nname = "d"\nversion = "0.1.0"\n';
  it.each([
    ["a control character in a string", `${before}description = "a\u0001b"\n`],
    ["a DEL in a string", `${before}description = "a\u007fb"\n`],
    ["a control character in a comment", `${before}# a\u0001b\n`],
    ["[x] then [[x]]", `${before}[x]\na = 1\n[[x]]\nb = 1\n`],
    ["[[x]] then [x]", `${before}[[x]]\na = 1\n[x]\nb = 1\n`],
    ["a key used as a table and a value", `${before}[dependencies]\nserde = "1"\n[dependencies.serde]\nversion = "1"\n`],
    ["a leading zero", `${before}[x]\nn = 01\n`],
    ["a double underscore", `${before}[x]\nn = 1__2\n`],
    ["a bare word value", `${before}[x]\nn = yes\n`],
  ])("%s: denied as not valid TOML", (_label, after) => {
    const f = s.file("Cargo.toml", before);
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("not valid TOML");
  });
  it("a Cargo.toml with a byte order mark is read (cargo reads one); a pyproject.toml with one is not (tomllib does not)", () => {
    s.ledger([{ ecosystem: "crates.io", package: "itoa", version: "1.0.11", requested: "=1.0.11", verdict: "proceed" }]);
    const f = s.file("Cargo.toml", before);
    expect(s.write(f, `﻿${before}\n[dependencies]\nitoa = "=1.0.11"\n`).decision).toBe("allow");
    const p = s.file("pyproject.toml", '[project]\nname = "demo"\n');
    expect(s.write(p, '﻿[project]\nname = "demo"\n').decision).toBe("deny");
  });
});
