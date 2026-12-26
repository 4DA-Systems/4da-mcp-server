// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, F4: `"overrides": {"b": "$a"}` installs b at the version the project declares for a. The hook read
 * `$name` as the version declared for the overridden package itself, judged where that is declared, and let a release of b
 * that nothing had checked through (in published 6.7.2 too). What npm 10.9.2 and pnpm 10.34.6 install for each form here
 * was read from the lockfiles they wrote against a local registry: npm takes a's spec from devDependencies,
 * optionalDependencies, dependencies, then peerDependencies; pnpm from optionalDependencies, dependencies, then
 * devDependencies.
 */

import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeEach, describe, expect, it } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE } from "../check-ledger.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const NOW = Date.parse("2026-12-27T12:00:00Z");
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-override-refs-"));
const home = join(root, "data");
const project = join(root, "project");
for (const dir of [home, project]) mkdirSync(dir);
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** The ledger: a proceed for each `name@version`. */
const clear = (...specs: string[]) =>
  writeFileSync(
    join(home, LEDGER_FILE),
    specs.map((s) => JSON.stringify({ sv: "6.7.3", t: new Date(NOW - 60_000).toISOString(), ecosystem: "npm", package: s.slice(0, s.lastIndexOf("@")), version: s.slice(s.lastIndexOf("@") + 1), verdict: "proceed" })).join("\n") + "\n",
  );
const ask = (tool_name: string, tool_input: Record<string, unknown>) => respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, NOW, 60_000);
/** The hook's answer to the Write that turns `before` into `after`. */
function write(before: unknown, after: unknown, file = "package.json"): string {
  const text = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v, null, 2));
  const file_path = join(project, file);
  writeFileSync(file_path, text(before));
  return ask("Write", { file_path, content: text(after) });
}
const names = (name: string, spec: string) => `\\"${name}\\" \\"${spec}\\"`;

const BASE = { name: "x", dependencies: { a: "1.2.3" } };
beforeEach(() => clear("a@1.2.3", "a@2.0.0"));

const FORMS: Array<[string, Record<string, unknown>]> = [
  ["npm overrides", { overrides: { b: "$a" } }],
  ["npm overrides under a parent", { overrides: { a: { b: "$a" } } }],
  ["npm overrides two levels down", { overrides: { a: { c: { b: "$a" } } } }],
  ['npm overrides with "."', { overrides: { b: { ".": "$a" } } }],
  ["npm overrides with a selector", { overrides: { "b@^1": "$a" } }],
  ["pnpm.overrides", { pnpm: { overrides: { b: "$a" } } }],
  ["pnpm.overrides under a parent", { pnpm: { overrides: { "a>b": "$a" } } }],
  ["resolutions", { resolutions: { b: "$a" } }],
];
describe.each(FORMS)("%s", (_label, extra) => {
  it("b is judged at the version declared for a", () => {
    expect(write(BASE, { ...BASE, ...extra })).toContain(names("b", "1.2.3"));
    clear("a@1.2.3", "b@1.2.3");
    expect(write(BASE, { ...BASE, ...extra })).toBe("");
  });
  it("and again when the version of a changes, a being cleared at the new one", () => {
    const out = write({ ...BASE, ...extra }, { ...BASE, dependencies: { a: "2.0.0" }, ...extra });
    expect(out).toContain(names("b", "2.0.0"));
    expect(out).not.toContain(names("a", "2.0.0"));
    clear("a@2.0.0", "b@2.0.0");
    expect(write({ ...BASE, ...extra }, { ...BASE, dependencies: { a: "2.0.0" }, ...extra })).toBe("");
  });
  it("held when the file declares no version for the name it refers to, whatever the ledger says; an edit elsewhere is not", () => {
    clear("a@1.2.3", "b@1.2.3", "a@2.0.0");
    const none = { name: "x", ...extra };
    const out = write(BASE, none);
    expect(out).toContain('"deny"');
    expect(out).toContain("an override that takes the version declared for another package");
    expect(out).toContain("write the version itself");
    expect(write(none, { ...none, description: "y" })).toBe("");
  });
});

describe("what the reference takes", () => {
  it("a declared in two sections: b is judged at both, since npm and pnpm look in them in another order", () => {
    const two = { name: "x", dependencies: { a: "1.2.3" }, devDependencies: { a: "2.0.0" } };
    const after = { ...two, overrides: { b: "$a" } };
    clear("a@1.2.3", "a@2.0.0", "b@1.2.3");
    expect(write(two, after)).toContain(names("b", "2.0.0"));
    clear("a@1.2.3", "a@2.0.0", "b@2.0.0");
    expect(write(two, after)).toContain(names("b", "1.2.3"));
    clear("a@1.2.3", "a@2.0.0", "b@1.2.3", "b@2.0.0");
    expect(write(two, after)).toBe("");
  });
  it.each(["devDependencies", "optionalDependencies", "peerDependencies"])("a declared in %s alone", (section) => {
    const base = { name: "x", [section]: { a: "1.2.3" } };
    expect(write(base, { ...base, overrides: { b: "$a" } })).toContain(names("b", "1.2.3"));
  });
  it("a declared as an alias: the package and version the alias names", () => {
    const base = { name: "x", dependencies: { a: "npm:c@3.0.0" } };
    expect(write(base, { ...base, overrides: { b: "$a" } })).toContain(names("c", "3.0.0"));
  });
  it("a declared as a range: b at that range", () => {
    const base = { name: "x", dependencies: { a: "^1.2.0" } };
    clear("a@1.2.3", "b@1.2.3");
    expect(write(base, { ...base, overrides: { b: "$a" } })).toContain(names("b", "^1.2.0"));
  });
  it("a declared as a local folder: the project's own source, not judged", () => {
    const base = { name: "x", dependencies: { a: "file:../a" } };
    expect(write(base, { ...base, overrides: { b: "$a" } })).toBe("");
  });
  it("a scoped name", () => {
    const base = { name: "x", dependencies: { "@s/a": "1.2.3" } };
    expect(write(base, { ...base, overrides: { b: "$@s/a" } })).toContain(names("b", "1.2.3"));
  });
});

describe('"a": "$a" stays as it was: the version declared for a, judged where it is declared', () => {
  it.each([{ overrides: { a: "$a" } }, { overrides: { a: { ".": "$a" } } }, { overrides: { c: { a: "$a" } } }, { pnpm: { overrides: { "c>a": "$a" } } }, { resolutions: { a: "$a" } }])("%j", (extra) => {
    clear("zq-none@1.0.0");
    expect(write(BASE, { ...BASE, ...extra })).toBe("");
  });
  it("in pnpm-workspace.yaml too", () => {
    expect(write("packages:\n  - x\n", "packages:\n  - x\noverrides:\n  a: $a\n", "pnpm-workspace.yaml")).toBe("");
  });
});

describe("a reference whose declaration is in another file, or in a command", () => {
  it("pnpm-workspace.yaml: package.json declares a, so the override is held; one already there holds no other edit", () => {
    clear("a@1.2.3", "b@1.2.3");
    writeFileSync(join(project, "package.json"), JSON.stringify(BASE));
    const without = "packages:\n  - x\n";
    const withRef = "packages:\n  - x\noverrides:\n  b: $a\n";
    const out = write(without, withRef, "pnpm-workspace.yaml");
    expect(out).toContain("an override that takes the version declared for another package");
    expect(write(withRef, `${withRef}  a: 1.2.3\n`, "pnpm-workspace.yaml")).toBe("");
    expect(write(withRef, `${without}overrides:\n  b: 1.2.3\n`, "pnpm-workspace.yaml")).toBe("");
  });
  it("npm pkg set: held for another name, not for its own", () => {
    expect(ask("Bash", { command: "npm pkg set 'overrides.b=$a'" })).toContain('"deny"');
  });
});
