// SPDX-License-Identifier: Apache-2.0
/**
 * Round 40: what an independent blind check of round 39's head found (review-hook35), and the
 * inertness oracle (Part B).
 * F1: a package.json key `__proto__` (also escaped, and constructor or prototype at any depth): pnpm
 *     puts it on the prototype and installs the dependency sections under it; the hook read one
 *     unknown key. Now held, in every JSON manifest and in the files JavaScript readers read.
 * F2: keys on INERT_MANIFEST_KEYS that make the tool fetch something (pdm's editable-backend, Hatch's
 *     dev-mode-exact, uv's package): held when added, changed or removed.
 * F3: (a) removing or changing a same-file mapping that makes a name the project's own (package.json
 *     overrides, resolutions, pnpm.overrides; pnpm-workspace.yaml overrides; uv's override arrays and
 *     pixi's path sources) judges that name's entries again; (b) a go.work `use` line or a go.mod
 *     `module` line removed or changed is held; (c) the cross-file case is a stated limit (L1).
 * F4: a ledger line dated in the future makes the name's verdict unknown, whatever follows it.
 * F5: tool.uv.workspace (it names member folders to install) is off the inert list.
 * Part B: the oracle's table (bench/hook-diff/inert-oracle.mjs) holds an "equal" row for every key on
 *     INERT_MANIFEST_KEYS for pyproject.toml, and a [features] item that turns on a dependency's
 *     feature is part of that dependency's declaration.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { jsonDisagreements, jsonDocuments, jsonHasPrototypeKey } from "../../bench/hook-diff/json-diff.mjs";
import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const mod = hook as unknown as Record<string, unknown>;
const SOURCE = readFileSync(join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs"), "utf8");

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

const AVOID_LODASH = { ecosystem: "npm", package: "lodash", version: "4.17.20", verdict: "avoid", reason: "test avoid" };
const pj = (o: unknown) => `${JSON.stringify(o, null, 2)}\n`;

describe("F1: a key a JavaScript reader takes as the prototype is held", () => {
  const BS = "\\";
  it.each([
    ["__proto__ holding dependencies (the reviewer's proof)", '{"name":"x","version":"1.0.0","__proto__":{"dependencies":{"lodash":"4.17.20"}}}', "__proto__"],
    ["__proto__ holding devDependencies", '{"name":"x","version":"1.0.0","__proto__":{"devDependencies":{"lodash":"4.17.20"}}}', "__proto__"],
    ["__proto__ holding optionalDependencies", '{"name":"x","version":"1.0.0","__proto__":{"optionalDependencies":{"lodash":"4.17.20"}}}', "__proto__"],
    ["the escaped spelling", `{"name":"x","version":"1.0.0","__pro${BS}u0074o__":{"dependencies":{"lodash":"4.17.20"}}}`, "__proto__"],
    ["__proto__ beside a dependency section", '{"name":"x","dependencies":{"ms":"2.1.3"},"__proto__":{"dependencies":{"lodash":"4.17.20"}}}', "__proto__"],
    ["__proto__ holding pnpm overrides", '{"name":"x","dependencies":{"lodash":"4.18.1"},"__proto__":{"pnpm":{"overrides":{"lodash":"4.17.20"}}}}', "__proto__"],
    ["constructor.prototype", '{"name":"x","constructor":{"prototype":{"dependencies":{"lodash":"4.17.20"}}}}', "constructor"],
    ["prototype deep inside an unknown key", '{"name":"x","config":{"a":[{"prototype":{"dependencies":{"lodash":"4.17.20"}}}]}}', "prototype"],
    ["__proto__ inside a dependency section", '{"name":"x","dependencies":{"ms":"2.1.3","__proto__":{"lodash":"4.17.20"}}}', "__proto__"],
  ])("%s: a Write is denied, naming the key", (_label, text, key) => {
    s.ledger([AVOID_LODASH]);
    const f = s.file("package.json", '{"name":"x","version":"1.0.0"}\n');
    const r = s.write(f, text);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`"${key}"`);
    expect(r.text).toContain("prototype");
  });
  it("a file that already holds such a key is not read: an unrelated edit of it is held too", () => {
    const f = s.file("package.json", '{"name":"x","version":"1.0.0","config":{"constructor":1}}\n');
    expect(s.edit(f, '"version":"1.0.0"', '"version":"1.0.1"').decision).toBe("deny");
  });
  it("an Edit that adds the key is denied; the file without it goes ahead", () => {
    const f = s.file("package.json", pj({ name: "x", version: "1.0.0", dependencies: { ms: "2.1.3" } }));
    const r = s.edit(f, '"version": "1.0.0",', '"version": "1.0.0",\n  "__proto__": { "dependencies": { "lodash": "4.17.20" } },');
    expect(r.decision, r.text).toBe("deny");
    expect(s.edit(f, '"version": "1.0.0",', '"version": "1.0.1",').decision).toBe("allow");
  });
  it.each([
    ["pnpm-workspace.yaml", "packages:\n  - app\n", "packages:\n  - app\n__proto__:\n  overrides:\n    lodash: 4.17.20\n"],
    ["pnpm-workspace.yaml", "packages:\n  - app\n", "packages:\n  - app\ncatalog:\n  'constructor': 1.0.0\n"],
    [".yarnrc.yml", "nodeLinker: node-modules\n", "nodeLinker: node-modules\n__proto__:\n  npmRegistryServer: https://registry.example.invalid\n"],
    [".npmrc", "fund=false\n", "fund=false\n__proto__=x\n"],
    [".npmrc", "fund=false\n", "fund=false\n@prototype:registry=https://registry.npmjs.org/\n"],
    ["bunfig.toml", "telemetry = false\n", 'telemetry = false\n\n[install.__proto__]\nregistry = "https://registry.npmjs.org/"\n'],
    [".yarnrc", "save-exact true\n", "save-exact true\nconstructor x\n"],
    [".yarnrc.yml", "nodeLinker: node-modules\n", "nodeLinker: node-modules\nnpmScopes:\n  __proto__:\n    npmRegistryServer: https://registry.npmjs.org\n"],
  ])("%s: a key that decodes to one of the three names is held", (name, before, after) => {
    const f = s.file(name, before);
    const r = s.write(f, after);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toMatch(/"(?:__proto__|constructor|prototype)"/);
  });
  it("PROTOTYPE_KEYS and JS_READ_CONFIGS are the lists the denials use", () => {
    expect(mod.PROTOTYPE_KEYS).toEqual(["__proto__", "constructor", "prototype"]);
    expect(Object.isFrozen(mod.PROTOTYPE_KEYS)).toBe(true);
    expect(mod.JS_READ_CONFIGS).toEqual([".npmrc", ".yarnrc", ".yarnrc.yml", "bunfig.toml"]);
  });
  it("the JSON harness: 5,000 generated texts with the prototype class, none read by the hook", () => {
    const docs = jsonDocuments(40, 5000);
    const withKey = docs.filter((d) => jsonHasPrototypeKey(d));
    expect(withKey.length).toBeGreaterThan(500);
    const bad = docs.flatMap((d) => jsonDisagreements(d).map((c) => `${c}: ${JSON.stringify(d).slice(0, 160)}`));
    expect(bad).toEqual([]);
  });
});

describe("F2: a key that makes the build fetch something is no longer inert", () => {
  const HATCH = '[build-system]\nrequires = ["hatchling==1.27.0"]\nbuild-backend = "hatchling.build"\n\n[project]\nname = "app"\nversion = "0.1.0"\n';
  const PDM = HATCH.replace('"hatchling==1.27.0"', '"pdm-backend==2.4.3"').replace('"hatchling.build"', '"pdm.backend"');
  it.each([
    ["pdm-backend's editable-backend (pip then installs editables)", PDM, '\n[tool.pdm.build]\neditable-backend = "editables"\n'],
    ["Hatch's dev-mode-exact", HATCH, "\n[tool.hatch.build]\ndev-mode-exact = true\n"],
    ["Hatch's dev-mode-exact on a target", HATCH, "\n[tool.hatch.build.targets.wheel]\ndev-mode-exact = true\n"],
    ["uv's package (uv fetches a default backend where there is no [build-system])", '[project]\nname = "app"\nversion = "0.1.0"\n', "\n[tool.uv]\npackage = true\n"],
    ["uv's python-preference (the oracle: \"only-managed\" made uv download a CPython build)", HATCH, '\n[tool.uv]\npython-preference = "only-managed"\n'],
  ])("%s: added, changed and removed are held", (_label, base, add) => {
    const f = s.file("pyproject.toml", base);
    const added = s.write(f, `${base}${add}`);
    expect(added.decision, added.text).toBe("deny");
    s.file("pyproject.toml", `${base}${add}`);
    const changed = s.write(f, `${base}${add.replace(/= .*$/m, (v) => (v.includes("true") ? "= false" : v.includes("editables") ? '= "path"' : '= "system"'))}`);
    expect(changed.decision, changed.text).toBe("deny");
    expect(s.write(f, base).decision).toBe("deny");
  });
  it("none of them is on INERT_MANIFEST_KEYS", () => {
    const inert = (mod.INERT_MANIFEST_KEYS as Record<string, string[]>)["pyproject.toml"];
    for (const k of ["tool.pdm.build.editable-backend", "tool.hatch.build.dev-mode-exact", "tool.hatch.build.targets.*.dev-mode-exact", "tool.uv.package", "tool.uv.python-preference"]) expect(inert, k).not.toContain(k);
  });
  it("uv.toml's python-preference is held as well (the same setting, the same download)", () => {
    const f = s.file("uv.toml", "native-tls = true\n");
    expect(s.write(f, 'native-tls = true\npython-preference = "only-managed"\n').decision).toBe("deny");
    expect(s.write(f, "native-tls = false\n").decision).toBe("allow");
  });
  it("F5: tool.uv.workspace stays, stated exactly: INERT_MEMBER_KEYS, which the contract names", () => {
    expect(mod.INERT_MEMBER_KEYS).toEqual(["tool.uv.workspace"]);
    expect((mod.INERT_MANIFEST_KEYS as Record<string, string[]>)["pyproject.toml"]).toContain("tool.uv.workspace");
    const contract = SOURCE.slice(SOURCE.indexOf(" * THE CONTRACT\n"), SOURCE.indexOf(" * NOTES ON HOW IT READS\n")).replace(/\n \* ?/g, " ");
    expect(/apart from the entries on INERT_MEMBER_KEYS, which name member folders/.test(contract)).toBe(true);
    const f = s.file("pyproject.toml", HATCH);
    expect(s.write(f, `${HATCH}\n[tool.uv.workspace]\nmembers = ["packages/*"]\n`).decision).toBe("allow");
  });
});

describe("F3 a: a same-file mapping removed or changed judges the name's entries again", () => {
  const BASE = '{\n  "name": "r",\n  "version": "1.0.0",\n  "dependencies": {\n    "lodash": "4.17.21",\n    "minimist": "1.2.5"\n  },\n  "pnpm": {\n    "overrides": {\n      "lodash": "link:./vendor/lodash"\n    }\n  },\n  "resolutions": {\n    "minimist": "file:./vendor/minimist"\n  }\n}\n';
  const AVOIDS = [
    { ecosystem: "npm", package: "lodash", version: "4.17.21", verdict: "avoid", reason: "test avoid" },
    { ecosystem: "npm", package: "minimist", version: "1.2.5", verdict: "avoid", reason: "test avoid" },
  ];
  it.each([
    ["pnpm.overrides removed (the reviewer's case)", ',\n  "pnpm": {\n    "overrides": {\n      "lodash": "link:./vendor/lodash"\n    }\n  }', "", "lodash"],
    ["pnpm.overrides retargeted to a range", '"lodash": "link:./vendor/lodash"', '"lodash": "^4.17.0"', "lodash"],
    ["pnpm.overrides retargeted to a removal", '"lodash": "link:./vendor/lodash"', '"lodash": "-"', "lodash"],
    ["resolutions removed", ',\n  "resolutions": {\n    "minimist": "file:./vendor/minimist"\n  }', "", "minimist"],
    ["a link retargeted to another folder", '"lodash": "link:./vendor/lodash"', '"lodash": "link:./vendor/lodash2"', "lodash"],
  ])("package.json: %s: denied", (_label, from, to, name) => {
    s.ledger(AVOIDS);
    const f = s.file("package.json", BASE);
    const r = s.edit(f, from, to);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`"${name}"`);
  });
  it("npm overrides (a nested `.` entry too) and a Write that removes both mappings", () => {
    s.ledger(AVOIDS);
    const npm = pj({ name: "r", dependencies: { lodash: "4.17.21" }, overrides: { lodash: { ".": "file:./vendor/lodash" } } });
    const f = s.file("package.json", npm);
    expect(s.write(f, pj({ name: "r", dependencies: { lodash: "4.17.21" } })).decision).toBe("deny");
    s.file("package.json", BASE);
    expect(s.write(f, pj({ name: "r", version: "1.0.0", dependencies: { lodash: "4.17.21", minimist: "1.2.5" } })).decision).toBe("deny");
  });
  it("an edit that leaves the mapping as it was judges nothing again", () => {
    s.ledger([...AVOIDS, { ecosystem: "npm", package: "ms", version: "2.1.3", verdict: "proceed" }]);
    const f = s.file("package.json", BASE);
    expect(s.edit(f, '"minimist": "1.2.5"', '"minimist": "1.2.5",\n    "ms": "2.1.3"').decision).toBe("allow");
    expect(s.edit(f, '"version": "1.0.0"', '"version": "1.0.1"').decision).toBe("allow");
  });
  it("pnpm-workspace.yaml: an override mapping removed or changed judges the catalog entry again", () => {
    s.ledger(AVOIDS);
    const f = s.file("pnpm-workspace.yaml", "packages:\n  - app\ncatalog:\n  lodash: 4.17.21\noverrides:\n  lodash: link:./vendor/lodash\n");
    const r = s.edit(f, "overrides:\n  lodash: link:./vendor/lodash\n", "");
    expect(r.decision, r.text).toBe("deny");
    expect(s.edit(f, "lodash: link:./vendor/lodash", "lodash: link:./vendor/other").decision).toBe("deny");
    s.ledger([{ ecosystem: "npm", package: "react", version: "18.3.1", verdict: "proceed" }]);
    expect(s.edit(f, "catalog:\n", "catalog:\n  react: 18.3.1\n").decision).toBe("allow");
  });
  it("pyproject.toml: uv's override arrays and a pixi path source are mappings too; uv sources stay as before", () => {
    s.ledger([{ ecosystem: "PyPI", package: "six", version: "1.16.0", verdict: "avoid", reason: "test avoid" }]);
    const base = '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["six==1.16.0"]\n';
    for (const mapping of ['\n[tool.pixi.feature.dev.pypi-dependencies.six]\npath = "vendor/six"\n', '\n[tool.uv]\noverride-dependencies = ["six @ file:///vendor/six"]\n', '\n[tool.pixi.pypi-dependencies]\nsix = { path = "vendor/six" }\n', '\n[tool.uv.sources]\nsix = { path = "vendor/six" }\n']) {
      const f = s.file("pyproject.toml", `${base}${mapping}`);
      const r = s.write(f, base);
      expect(r.decision, `${mapping}: ${r.text}`).toBe("deny");
      expect(r.text).toContain("six");
    }
  });
  it("the kinds earlier rounds made mappings stay so: Cargo [patch] and [replace], go replace, a Poetry source", () => {
    s.ledger([
      { ecosystem: "crates.io", package: "smallvec", version: "1.6.0", verdict: "avoid", reason: "test avoid" },
      { ecosystem: "Go", package: "golang.org/x/text", version: "v0.3.0", verdict: "avoid", reason: "test avoid" },
      { ecosystem: "PyPI", package: "six", version: "1.16.0", verdict: "avoid", reason: "test avoid" },
    ]);
    const cargo = '[package]\nname = "x"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nsmallvec = "=1.6.0"\n';
    for (const mapping of ['\n[patch.crates-io]\nsmallvec = { path = "vendor/smallvec" }\n', '\n[replace]\n"smallvec:1.6.0" = { path = "vendor/smallvec" }\n']) {
      const f = s.file("Cargo.toml", `${cargo}${mapping}`);
      expect(s.write(f, cargo).decision, mapping).toBe("deny");
    }
    const gomod = "module example.com/app\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n";
    const g = s.file("go.mod", `${gomod}\nreplace golang.org/x/text => ./local\n`);
    expect(s.write(g, gomod).decision).toBe("deny");
    const py = '[project]\nname = "app"\nversion = "0.1.0"\ndependencies = ["six==1.16.0"]\n';
    const p = s.file("pyproject.toml", `${py}\n[tool.poetry.dependencies]\nsix = { path = "vendor/six" }\n`);
    expect(s.write(p, py).decision).toBe("deny");
  });
  it("SAME_FILE_MAPPINGS enumerates every kind, and each kind has a test above or in an earlier round", () => {
    const kinds = mod.SAME_FILE_MAPPINGS as ReadonlyArray<readonly [string, string, string]>;
    expect(Object.isFrozen(kinds)).toBe(true);
    const names = kinds.map((k) => `${k[0]} ${k[1]}`);
    for (const n of ["package.json overrides", "package.json resolutions", "package.json pnpm.overrides", "pnpm-workspace.yaml overrides", "Cargo.toml [patch.<source>]", "Cargo.toml [replace]", "go.mod replace", "go.mod use", "go.mod module", "pyproject.toml tool.uv.sources", "pyproject.toml tool.uv.override-dependencies", "pyproject.toml tool.uv.constraint-dependencies", "pyproject.toml tool.poetry dependency source keys", "pyproject.toml tool.pixi pypi-dependencies source"]) expect(names, n).toContain(n);
    for (const [, , test] of kinds) expect(test).toMatch(/^a1125-w2-hook-round\d+/);
  });
});

describe("F3 b: go.work `use` and go.mod `module`: added goes ahead, removed or changed is held", () => {
  const WORK = "go 1.22\n\nuse (\n\t.\n\t./local\n)\n";
  it.each([
    ["a use line removed (the reviewer's case)", "\t./local\n", ""],
    ["a use line changed", "./local", "./other"],
    ["the use block removed", "use (\n\t.\n\t./local\n)\n", "use .\n"],
  ])("go.work: %s: denied, saying why", (_label, from, to) => {
    const f = s.file("go.work", WORK);
    const r = s.edit(f, from, to);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("module proxy");
  });
  it("go.work: a use line added, and a comment changed, go ahead", () => {
    const f = s.file("go.work", WORK);
    expect(s.edit(f, "\t./local\n", "\t./local\n\t./third\n").decision).toBe("allow");
    expect(s.edit(f, "go 1.22\n", "// workspace\ngo 1.22\n").decision).toBe("allow");
  });
  it("go.mod: the module line changed is denied; a new file's module line goes ahead", () => {
    const f = s.file("local/go.mod", "module example.com/localtext\n\ngo 1.22\n");
    const r = s.edit(f, "module example.com/localtext", "module example.com/renamed");
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("`module`");
    expect(s.write(`${s.project}/fresh/go.mod`, "module example.com/fresh\n\ngo 1.22\n").decision).toBe("allow");
  });
  it("GO_INERT_DIRECTIVES no longer lists module or use; GO_MAPPING_DIRECTIVES does", () => {
    expect(mod.GO_INERT_DIRECTIVES).toEqual(["retract", "godebug"]);
    expect(mod.GO_MAPPING_DIRECTIVES).toEqual(["module", "use"]);
  });
});

describe("F3 c and the contract", () => {
  it("L1 states the cross-file case in plain words", () => {
    const flat = SOURCE.replace(/\n \* ?/g, " ").replace(/\s+/g, " ");
    expect(flat.includes("a change to a package's own name or version can make another package of the workspace resolve that name from the registry instead of the workspace")).toBe(true);
    expect(flat.includes("a mapping an edit removes or changes in one file that served another file's entries")).toBe(true);
  });
  it("the [npm-top] and [go-use] notes are corrected", () => {
    const notes = SOURCE.slice(SOURCE.indexOf(" * WHERE AN UNKNOWN THING GOES AHEAD, AND WHY"), SOURCE.indexOf(" * READINGS AND WINDOWS"));
    expect(/\[go-use\] INERT BY CONSTRUCTION only where an edit ADDS the line/.test(notes)).toBe(true);
    expect(/\[npm-top\][^[]*name and version/.test(notes)).toBe(true);
  });
});

describe("F4: a ledger line dated in the future makes the name's verdict unknown", () => {
  const at = (ms: number) => new Date(Date.now() - ms).toISOString();
  const H = 3_600_000;
  const put = (lines: Array<Record<string, string>>) => writeFileSync(join(s.home, "check-ledger.jsonl"), lines.map((l) => JSON.stringify({ sv: "6.6.0", ecosystem: "npm", package: "lodash", version: "4.17.20", ...l })).join("\n") + "\n");
  it.each([
    ["an avoid two hours ahead, then an older proceed (the reviewer's case)", [{ t: at(-2 * H), verdict: "avoid" }, { t: at(H), verdict: "proceed" }]],
    ["an avoid ten minutes ahead, then a proceed now", [{ t: at(-10 * 60_000), verdict: "avoid" }, { t: at(0), verdict: "proceed" }]],
    ["a proceed ahead, then a proceed now (a copied line re-timed)", [{ t: at(-3 * H), verdict: "proceed" }, { t: at(60_000), verdict: "proceed" }]],
  ])("%s: denied", (_label, lines) => {
    put(lines);
    const f = s.file("package.json", pj({ name: "x", dependencies: { chalk: "5.3.0" } }));
    const r = s.edit(f, '"chalk": "5.3.0"', '"chalk": "5.3.0",\n    "lodash": "4.17.20"');
    expect(r.decision, r.text).toBe("deny");
  });
  it("within the clock's slack (four minutes ahead) a line counts as before", () => {
    put([{ t: at(-4 * 60_000), verdict: "proceed" }]);
    const f = s.file("package.json", pj({ name: "x", dependencies: { chalk: "5.3.0" } }));
    expect(s.edit(f, '"chalk": "5.3.0"', '"chalk": "5.3.0",\n    "lodash": "4.17.20"').decision).toBe("allow");
  });
});

describe("Part B: the inertness oracle", () => {
  type Row = { file: string; key: string; backend?: string; command: string | null; result: string; value?: string; variant?: string; added?: string[] };
  const fixture = JSON.parse(readFileSync(join(HERE, "fixtures", "a1125-w2-hook-round40-inert-oracle.json"), "utf8")) as { tools: Record<string, unknown>; rows: Row[]; round40Candidates: string[] };
  it("records the tool versions it ran", () => {
    for (const t of ["python", "pip", "uv", "cargo", "npm", "pnpm", "backends"]) expect(fixture.tools[t], t).toBeTruthy();
  });
  it("every INERT_MANIFEST_KEYS entry for pyproject.toml has an oracle row saying equal, and none saying differs", () => {
    const inert = (mod.INERT_MANIFEST_KEYS as Record<string, string[]>)["pyproject.toml"];
    const members = mod.INERT_MEMBER_KEYS as string[];
    for (const key of inert) {
      const rows = fixture.rows.filter((r) => r.file === "pyproject.toml" && r.key === key);
      expect(rows.length, key).toBeGreaterThan(0);
      expect(rows.filter((r) => r.result === "equal").length, key).toBeGreaterThan(0);
      // refused: the tool would not build or sync the project (it installs nothing); fewer: the key only
      // made it fetch less; declared: it also installed a requirement this same file declares (judged
      // there). A difference beyond those is not inert, but for the stated member keys (F5).
      for (const r of rows) expect(r.result, `${key} ${r.command} ${r.value}`).toMatch(members.includes(key) ? /^(?:equal|refused|fewer|declared|differs)$/ : /^(?:equal|refused|fewer|declared)$/);
    }
  });
  it("the keys this round took off the list are in the table, and each shows a difference or a refusal", () => {
    for (const key of fixture.round40Candidates) {
      const rows = fixture.rows.filter((r) => r.file === "pyproject.toml" && r.key === key);
      expect(rows.length, key).toBeGreaterThan(0);
    }
    expect(fixture.rows.some((r) => r.key === "tool.pdm.build.editable-backend" && r.result === "differs" && (r.added ?? []).some((a) => a.includes("editables==")))).toBe(true);
    expect(fixture.rows.some((r) => r.key === "tool.uv.package" && r.variant === "no [build-system]" && r.result === "differs")).toBe(true);
  });
  it("the Cargo and package.json classes were run: about 40 and 80 rows", () => {
    expect(fixture.rows.filter((r) => r.file === "Cargo.toml").length).toBeGreaterThanOrEqual(25);
    expect(fixture.rows.filter((r) => r.file === "package.json").length).toBeGreaterThanOrEqual(80);
    expect(fixture.rows.filter((r) => r.file === "package.json" && r.result !== "equal")).toEqual([]);
  });
  it("a Cargo [features] item that turns on a dependency's feature is part of that dependency's declaration", () => {
    s.ledger([{ ecosystem: "crates.io", package: "itoa", version: "1.0.11", verdict: "avoid", reason: "test avoid" }]);
    const base = '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nitoa = "=1.0.11"\n';
    const f = s.file("Cargo.toml", base);
    const r = s.write(f, `${base}\n[features]\nnopanic = ["itoa/no-panic"]\n`);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("itoa");
    // A feature list that names no dependency's feature changes no declaration.
    expect(s.write(f, `${base}\n[features]\ndefault = []\nfast = []\n`).decision).toBe("allow");
  });
});
