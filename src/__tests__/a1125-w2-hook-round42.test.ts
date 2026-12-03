// SPDX-License-Identifier: Apache-2.0
/**
 * Round 42: what an independent check of round 41's head found (review-hook37), each proven with the
 * real tool. F1: removing or changing a same-file mapping of a name to a release (an override, a
 * resolution, a replace line, a uv override or constraint) let the tool take the declaration it
 * masked; F2: removing a peer's `optional: true` made npm install it; F3: an `include-group` item
 * added the included group's entries unjudged; F4: [tool.uv] python-downloads (and managed) were
 * inert, and removing them made uv download an interpreter. The source oracle's rows for each
 * (bench/hook-diff/source-oracle.mjs, ids "shadow: r42 ...", what the real tool locked or
 * downloaded before and after) are vendored in fixtures/a1125-w2-hook-round41-source-oracle.json
 * and replayed here; the precision edits that must go ahead are pinned one by one.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import * as hook from "../../plugin/hooks/manifest-edit.mjs";
import { sandbox, type Sandbox } from "./helpers/a1123-hookfix-run.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const mod = hook as unknown as Record<string, unknown>;
const SOURCE = readFileSync(join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs"), "utf8");
const CONTRACT = SOURCE.slice(SOURCE.indexOf(" * THE CONTRACT\n"), SOURCE.indexOf(" * NOTES ON HOW IT READS\n")).replace(/\n \* ?/g, " ").replace(/\s+/g, " ");

interface Row {
  id: string;
  file: string;
  before: string;
  after: string;
  old: string;
  new: string;
  files: Record<string, string>;
  ledger: Array<Record<string, string>>;
  sets: Record<string, { before: { ok: boolean; set?: string[] }; after: { ok: boolean; set?: string[] } }>;
  hook: { edit: string; write: string };
  gained: string[];
  finding: boolean;
}
const ORACLE = JSON.parse(readFileSync(join(HERE, "fixtures", "a1125-w2-hook-round41-source-oracle.json"), "utf8")) as { rows: Row[] };
const ROWS = ORACLE.rows.filter((r) => r.id.startsWith("shadow: r42 "));

let s: Sandbox;
beforeEach(() => {
  s = sandbox();
});
afterEach(() => s.dispose());

describe("the oracle's round 42 rows", () => {
  it("cover F1 to F4, each held where the real tool took an unjudged release, none a finding", () => {
    for (const f of ["F1", "F2", "F3", "F4"]) expect(ROWS.some((r) => r.id.includes(` ${f} `)), f).toBe(true);
    expect(ROWS.length).toBeGreaterThanOrEqual(14);
    for (const r of ROWS) {
      expect(r.finding, r.id).toBe(false);
      if (r.gained.length > 0) expect([r.hook.edit, r.hook.write], r.id).toEqual(["deny", "deny"]);
    }
    // Each fix has a row where the tool took the staying release and a proceed on record lets the edit through.
    for (const id of ["F1 pnpm.overrides minimist 1.2.8 removed, proceed for 1.2.5", "F1 an override of a name the file does not declare removed", "F2 peerDependenciesMeta optional removed, proceed for the peer", "F3 include-group a added to dev, proceed for six"]) {
      const r = ROWS.find((x) => x.id === `shadow: r42 ${id}`);
      expect(r, id).toBeDefined();
      expect([r!.hook.edit, r!.hook.write], id).toEqual(["allow", "allow"]);
    }
  });
  it.each(ROWS.map((r) => [r.id, r] as const))("%s: the hook's answers are the recorded ones", (_id, row) => {
    s.ledger(row.ledger);
    for (const [f, t] of Object.entries(row.files)) s.file(f, t);
    const path = s.file(row.file, row.before);
    expect(s.edit(path, row.old, row.new).decision).toBe(row.hook.edit);
    expect(s.write(path, row.after).decision).toBe(row.hook.write);
  });
});

const npm = (p: string, v: string, verdict = "proceed") => ({ ecosystem: "npm", package: p, version: v, verdict, ...(verdict === "avoid" ? { reason: "test avoid" } : {}) });
const py = (p: string, v: string) => ({ ecosystem: "PyPI", package: p, version: v, verdict: "proceed" });
const pj = (o: unknown) => `${JSON.stringify(o, null, 2)}\n`;
const D = { name: "p", version: "1.0.0", dependencies: { minimist: "1.2.5" } };
const PROJ = '[project]\nname = "p"\nversion = "0.1.0"\nrequires-python = ">=3.9"\ndependencies = ["requests==2.31.0"]\n';
const decide = (file: string, before: string, after: string, ledger: Array<Record<string, string>>) => {
  s.ledger([npm("ms", "2.1.3"), ...ledger]);
  return s.write(s.file(file, before), after);
};

describe("F1: a same-file mapping of a declared name removed or changed", () => {
  it.each([
    ["overrides removed", pj({ ...D, overrides: { minimist: "1.2.8" } }), pj(D)],
    ["overrides changed to $minimist", pj({ ...D, overrides: { minimist: "1.2.8" } }), pj({ ...D, overrides: { minimist: "$minimist" } })],
    ["an override of the package itself (\".\") removed", pj({ ...D, overrides: { minimist: { ".": "1.2.8" } } }), pj(D)],
    ["a selector override removed", pj({ ...D, pnpm: { overrides: { "minimist@<1.2.6": "1.2.8" } } }), pj({ ...D, pnpm: {} })],
    ["resolutions removed", pj({ ...D, resolutions: { minimist: "1.2.8" } }), pj(D)],
    ["pnpm.overrides removed", pj({ ...D, pnpm: { overrides: { minimist: "1.2.8" } } }), pj({ ...D, pnpm: {} })],
  ])("package.json %s: held without an answer for the staying 1.2.5, through with a proceed, held with an avoid", (_label, before, after) => {
    expect(decide("package.json", before, after, []).decision).toBe("deny");
    expect(decide("package.json", before, after, [npm("minimist", "1.2.5")]).decision).toBe("allow");
    expect(decide("package.json", before, after, [npm("minimist", "1.2.5", "avoid")]).decision).toBe("deny");
  });
  it("an override of a name the file does not declare, or one scoped under a parent, removed goes ahead (L1, transitive)", () => {
    expect(decide("package.json", pj({ ...D, overrides: { semver: "7.6.3" } }), pj(D), []).decision).toBe("allow");
    expect(decide("package.json", pj({ ...D, overrides: { foo: { minimist: "1.2.8" } } }), pj(D), []).decision).toBe("allow");
    expect(decide("package.json", pj({ ...D, pnpm: { overrides: { "foo>minimist": "1.2.8" } } }), pj({ ...D, pnpm: {} }), []).decision).toBe("allow");
    expect(decide("package.json", pj({ ...D, resolutions: { "foo/minimist": "1.2.8" } }), pj(D), []).decision).toBe("allow");
  });
  it("pnpm-workspace.yaml overrides removed beside a catalog entry; go.mod replace to a version removed; uv overrides and constraints removed", () => {
    expect(decide("pnpm-workspace.yaml", "catalog:\n  minimist: 1.2.5\noverrides:\n  minimist: 1.2.8\n", "catalog:\n  minimist: 1.2.5\n", []).decision).toBe("deny");
    const go = "module example.com/p\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n";
    expect(decide("go.mod", `${go}\nreplace golang.org/x/text => golang.org/x/text v0.3.8\n`, go, [{ ecosystem: "Go", package: "golang.org/x/text", version: "v0.3.8", verdict: "proceed" }]).decision).toBe("deny");
    expect(decide("pyproject.toml", `${PROJ}\n[tool.uv]\noverride-dependencies = ["requests==2.19.0"]\n`, PROJ, [py("requests", "2.19.0")]).decision).toBe("deny");
    expect(decide("pyproject.toml", `${PROJ}\n[tool.uv]\nconstraint-dependencies = ["requests==2.19.0"]\n`, PROJ, [py("requests", "2.19.0")]).decision).toBe("deny");
    expect(decide("pyproject.toml", `${PROJ}\n[tool.uv]\noverride-dependencies = ["requests==2.19.0"]\n`, PROJ, [py("requests", "2.19.0"), py("requests", "2.31.0")]).decision).toBe("allow");
  });
  it("MAPPING_SECTIONS names the mapping kinds, frozen; the contract names it", () => {
    const m = mod.MAPPING_SECTIONS as Record<string, string[]>;
    expect(Object.keys(m).sort()).toEqual(["go.mod", "package.json", "pnpm-workspace.yaml", "pyproject.toml"]);
    expect(m["package.json"]).toEqual(["overrides", "resolutions", "pnpm.overrides"]);
    for (const v of Object.values(m)) expect(Object.isFrozen(v)).toBe(true);
    expect(CONTRACT).toContain("or removes or changes a mapping of the name of a kind on MAPPING_SECTIONS whatever its target, or makes a peer entry no longer optional");
  });
});

describe("F2: a peer made required", () => {
  const PEER = { name: "p", version: "1.0.0", peerDependencies: { minimist: "1.2.5" } };
  it.each([
    ["the meta entry removed", pj(PEER)],
    ["optional set false", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: false } } })],
    ["the optional key removed", pj({ ...PEER, peerDependenciesMeta: { minimist: {} } })],
  ])("%s: held without an answer for the peer, through with a proceed", (_label, after) => {
    const before = pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: true } } });
    expect(decide("package.json", before, after, []).decision).toBe("deny");
    expect(decide("package.json", before, after, [npm("minimist", "1.2.5")]).decision).toBe("allow");
  });
  it("making a peer optional, and a meta flag on a name with no peer entry, go ahead", () => {
    expect(decide("package.json", pj(PEER), pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: true } } }), []).decision).toBe("allow");
    expect(decide("package.json", pj({ ...D, peerDependenciesMeta: { react: { optional: true } } }), pj(D), [npm("minimist", "1.2.5")]).decision).toBe("allow");
  });
});

describe("F3: include-group", () => {
  const G = (dev: string, extra = "") => `${PROJ}\n[dependency-groups]\na = ["six==1.16.0"]\n${extra}dev = [${dev}]\n`;
  it("an include added: held without an answer for the included entries, through when each has a proceed", () => {
    expect(decide("pyproject.toml", G('"colorama==0.4.6"'), G('"colorama==0.4.6", { include-group = "a" }'), [py("colorama", "0.4.6")]).decision).toBe("deny");
    expect(decide("pyproject.toml", G('"colorama==0.4.6"'), G('"colorama==0.4.6", { include-group = "a" }'), [py("colorama", "0.4.6"), py("six", "1.16.0")]).decision).toBe("allow");
  });
  it("followed through the included group's own includes", () => {
    const before = G('"colorama==0.4.6"', 'b = [{ include-group = "a" }]\n');
    expect(decide("pyproject.toml", before, G('"colorama==0.4.6", { include-group = "b" }', 'b = [{ include-group = "a" }]\n'), [py("colorama", "0.4.6")]).decision).toBe("deny");
  });
  it("an include of a group the file does not declare, and a cycle, are held as not read", () => {
    const unknown = decide("pyproject.toml", G('"colorama==0.4.6"'), G('"colorama==0.4.6", { include-group = "zz" }'), [py("colorama", "0.4.6"), py("six", "1.16.0")]);
    expect(unknown.decision).toBe("deny");
    expect(unknown.text).toContain("does not declare");
    const cycle = decide("pyproject.toml", G('"colorama==0.4.6"'), `${PROJ}\n[dependency-groups]\na = ["six==1.16.0", { include-group = "dev" }]\ndev = ["colorama==0.4.6", { include-group = "a" }]\n`, [py("colorama", "0.4.6"), py("six", "1.16.0")]);
    expect(cycle.decision).toBe("deny");
    expect(cycle.text).toContain("cycle");
  });
  it("an include of an empty group goes ahead", () => {
    expect(decide("pyproject.toml", `${PROJ}\n[dependency-groups]\nb = []\ndev = ["colorama==0.4.6"]\n`, `${PROJ}\n[dependency-groups]\nb = []\ndev = ["colorama==0.4.6", { include-group = "b" }]\n`, [py("colorama", "0.4.6")]).decision).toBe("allow");
  });
});

describe("round 43 (review-hook38)", () => {
  const WS = "packages:\n  - 'pk/*'\ncatalog:\n  minimist: 1.2.5\n";
  it("F1: an overrides section the file before held on one line, removed or changed, is held as not read, whatever is on record", () => {
    const all = [npm("minimist", "1.2.5"), npm("minimist", "1.2.8"), npm("minimist", "1.2.6")];
    for (const [before, after] of [
      [`${WS}overrides: { minimist: 1.2.8 }\n`, WS],
      [`${WS}"overrides": { "minimist": "1.2.8" }\n`, WS],
      [`${WS}overrides: { minimist: 1.2.8 }\n`, `${WS}overrides:\n  minimist: 1.2.6\n`],
    ]) {
      const r = decide("pnpm-workspace.yaml", before, after, all);
      expect(r.decision, before).toBe("deny");
      expect(r.text).toContain("written on one line");
    }
    // A section written as block lines, removed, is judged as before (a proceed for the staying entry lets it through).
    expect(decide("pnpm-workspace.yaml", `${WS}overrides:\n  minimist: 1.2.8\n`, WS, [npm("minimist", "1.2.5")]).decision).toBe("allow");
  });
  it("F2: a truthy optional flag counts as optional before; only true counts as optional after", () => {
    const PEER = { name: "p", version: "1.0.0", peerDependencies: { minimist: "1.2.5" } };
    for (const flag of ["true", 1, "yes"]) {
      const before = pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: flag } } });
      expect(decide("package.json", before, pj(PEER), []).decision, String(flag)).toBe("deny");
      expect(decide("package.json", before, pj(PEER), [npm("minimist", "1.2.5")]).decision, String(flag)).toBe("allow");
    }
    // true changed to "yes": npm still skips the peer, Bun 1.3.14 installs it (the wider set is held).
    expect(decide("package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: true } } }), pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: "yes" } } }), []).decision).toBe("deny");
    expect(decide("package.json", pj({ ...PEER, peerDependenciesMeta: { minimist: { optional: 0 } } }), pj(PEER), []).decision).toBe("allow");
  });
  it("F3: a go replace of a version the file does not require masks nothing; one of the required version, or of every version, does", () => {
    const UUID = "module example.com/p\n\ngo 1.22\n\nrequire github.com/google/uuid v1.5.0\n";
    const go = (v: string) => ({ ecosystem: "Go", package: "github.com/google/uuid", version: v, verdict: "proceed" });
    expect(decide("go.mod", `${UUID}\nreplace github.com/google/uuid v1.4.0 => github.com/google/uuid v1.6.0\n`, UUID, [go("v1.6.0")]).decision).toBe("allow");
    expect(decide("go.mod", `${UUID}\nreplace github.com/google/uuid v1.5.0 => github.com/google/uuid v1.6.0\n`, UUID, [go("v1.6.0")]).decision).toBe("deny");
    expect(decide("go.mod", `${UUID}\nreplace github.com/google/uuid => github.com/google/uuid v1.6.0\n`, UUID, [go("v1.6.0")]).decision).toBe("deny");
    expect(decide("go.mod", `${UUID}\nreplace github.com/google/uuid => ./uuid\n`, UUID, [go("v1.5.0")]).decision).toBe("allow");
  });
});

describe("F4: uv's interpreter download settings are held", () => {
  it("python-downloads and managed are on neither inert list", () => {
    const inert = mod.INERT_MANIFEST_KEYS as Record<string, string[]>;
    const config = mod.CONFIG_INERT_KEYS as Record<string, string[]>;
    for (const k of ["tool.uv.python-downloads", "tool.uv.managed"]) expect(inert["pyproject.toml"], k).not.toContain(k);
    for (const k of ["python-downloads", "managed"]) expect(config["uv.toml"], k).not.toContain(k);
  });
  it.each([
    ["pyproject.toml", `${PROJ}\n[tool.uv]\npython-downloads = "never"\n`, PROJ],
    ["pyproject.toml", `${PROJ}\n[tool.uv]\npython-downloads = "never"\n`, `${PROJ}\n[tool.uv]\npython-downloads = "automatic"\n`],
    ["pyproject.toml", `${PROJ}\n[tool.uv]\nmanaged = false\n`, PROJ],
    ["uv.toml", 'python-downloads = "never"\nnative-tls = true\n', "native-tls = true\n"],
    ["uv.toml", "managed = false\nnative-tls = true\n", "native-tls = true\n"],
  ])("%s: %j -> removed or changed is held", (file, before, after) => {
    expect(decide(file, before, after, [py("requests", "2.31.0")]).decision).toBe("deny");
  });
  it.each([
    ["managed = true added (the default)", PROJ, `${PROJ}\n[tool.uv]\nmanaged = true\n`],
    ["managed = true changed to false (uv does less)", `${PROJ}\n[tool.uv]\nmanaged = true\n`, `${PROJ}\n[tool.uv]\nmanaged = false\n`],
    ['python-downloads = "never" added', PROJ, `${PROJ}\n[tool.uv]\npython-downloads = "never"\n`],
    ['python-downloads = "automatic" added (the default)', PROJ, `${PROJ}\n[tool.uv]\npython-downloads = "automatic"\n`],
  ])("pyproject.toml: %s goes ahead", (_label, before, after) => {
    expect(decide("pyproject.toml", before, after, [py("requests", "2.31.0")]).decision).toBe("allow");
  });
});
