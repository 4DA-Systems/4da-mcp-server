// SPDX-License-Identifier: Apache-2.0
/**
 * PIPENV_PIPFILE in the server's environment (review C2 of 2026-12-27, F4; in 6.7.2 too), and four rules of the pipenv
 * and settings readers that no test held (its M4, M5, M7 and M8).
 *
 * Real pipenv 2026.17.4, in a container with no network: `PIPENV_PIPFILE=alt/Pipfile.alt pipenv lock` in a folder whose
 * own Pipfile and Pipfile.lock name pypi.org took idna from the private source of that file; with a public file there it
 * loaded the `.env` beside that file and not the folder's own; with the variable naming the folder's own Pipfile it did
 * as ever; with one that is not there it stopped ("Given PIPENV_PIPFILE is not found!").
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();
const CORP = "https://pypi.zq-priv.invalid/simple";
const PUBLIC = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nidna = "*"\n';
const PRIVATE = PUBLIC.replace("https://pypi.org/simple", CORP);
const LOCK = JSON.stringify({ _meta: { hash: { sha256: "x" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }] }, default: { idna: { hashes: ["sha256:aa"], index: "pypi", version: "==3.7" } }, develop: {} });
const OWN = { Pipfile: PUBLIC, "Pipfile.lock": LOCK };

const put = (files: Record<string, string>) => {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(folder(), file)), { recursive: true });
    fs.writeFileSync(path.join(folder(), file), text);
  }
};
const HOME = () => ({ HOME: path.join(folder(), "home"), USERPROFILE: path.join(folder(), "home") });
const read = (files: Record<string, string>, env: Record<string, string>, dirs = ["."], members: string[] = []) => {
  put(files);
  const at = (d: string) => path.join(folder(), d);
  return PrivatePackageRules.read(dirs.map(at), { ...HOME(), ...env }, members.map(at));
};
/** Why every PyPI package is private in the project: with a Pipfile.lock that records each index, and with no lock. */
const both = (rules: PrivatePackageRules, dir = ".") => [true, false].map((recorded) => rules.ecosystemWide("PyPI", path.join(folder(), dir), recorded));

describe("PIPENV_PIPFILE names another Pipfile", () => {
  it("one with a private source: nothing is sent, and the answer names the variable, not the path", async () => {
    const got = await ask({ files: { ...OWN, "alt/zq-other": PRIVATE }, env: { PIPENV_PIPFILE: "alt/zq-other" } }, "PyPI", ["idna", "zq-new"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain("PIPENV_PIPFILE");
    expect(got.answers).not.toContain("zq-other");
  });

  it("one with public sources: the packages are looked up", async () => {
    const got = await ask({ files: { ...OWN, "alt/P": PUBLIC }, env: { PIPENV_PIPFILE: "alt/P" } }, "PyPI", ["requests"]);
    for (const name of ["idna", "requests"]) expect(got.naming(name).length, name).toBeGreaterThan(0);
  });

  it.each([
    ["the file, by its absolute path", () => path.join(folder(), "alt", "P"), { "alt/P": PRIVATE }, "pypi.zq-priv.invalid"],
    ["the .env beside it", () => "alt/P", { "alt/P": PUBLIC, "alt/.env": `PIPENV_PYPI_MIRROR=${CORP}\n` }, "PIPENV_PYPI_MIRROR in the .env beside the Pipfile that PIPENV_PIPFILE names"],
    ["one that is not there", () => "none/P", {}, "was not found"],
    ["one on another machine", () => "\\\\192.0.2.1\\share\\P", {}, "is on a network path, which this server never opens"],
    ["one past the size bound", () => "alt/P", { "alt/P": PUBLIC + "#".repeat(4 * 1024 * 1024) }, "is larger than 4 MB"],
    ["one with a line past the bound", () => "alt/P", { "alt/P": `${PUBLIC}#${"x".repeat(300_000)}\n` }, "has a line longer than"],
  ])("%s: private beside the lock and without one", (_name, named, files, why) => {
    const rules = read({ ...OWN, ...(files as Record<string, string>) }, { PIPENV_PIPFILE: named() });
    for (const said of both(rules)) expect(said).toContain(why);
    expect(rules.pythonIndexFor(path.join(folder(), "sub"))?.from).not.toContain(path.join("alt", "P"));
    // A path on another machine is handed to no call, not even to be looked at for a change.
    expect([...(rules as unknown as { inputs: Map<string, string> }).inputs.keys()].filter((p) => p.includes("192.0.2.1"))).toEqual([]);
  });

  it("the project's own Pipfile, however it is written, or a blank value: nothing changes", () => {
    for (const named of ["Pipfile", "./Pipfile", path.join(folder(), "Pipfile"), " "]) expect(both(read(OWN, { PIPENV_PIPFILE: named })), named).toEqual([null, null]);
  });

  it("a folder's own by its path moves pipenv in the other folders, not in that one", () => {
    const files = { "a/Pipfile": PRIVATE, "a/Pipfile.lock": LOCK, "b/Pipfile": PUBLIC, "b/Pipfile.lock": LOCK };
    const named = { PIPENV_PIPFILE: path.join(folder(), "a", "Pipfile") };
    expect(both(read(files, {}, [".", "a", "b"]), "b")).toEqual([null, null]);
    const rules = read(files, named, [".", "a", "b"]);
    expect(both(rules, "b")[0]).toContain("pypi.zq-priv.invalid");
    expect(rules.ecosystemWide("PyPI", path.join(folder(), "a"), true)).toBeNull();
    expect(rules.ecosystemWide("PyPI", folder(), false), "a's own reading holds in a alone").toBeNull();
    // Written as each folder's own name, it is each folder's own.
    expect(both(read(files, { PIPENV_PIPFILE: "Pipfile" }, [".", "a", "b"]), "b")).toEqual([null, null]);
  });

  it("the private Pipfile of a member folder: a package installed from the root through it is private too", () => {
    const rules = read({ "m/Pipfile": PRIVATE }, { PIPENV_PIPFILE: path.join(folder(), "m", "Pipfile") }, ["."], ["m"]);
    expect(rules.ecosystemWide("PyPI", folder(), false)).toContain("PIPENV_PIPFILE");
  });

  it("with no Pipfile in the project, the .env beside the file named counts for a name that is not installed yet", () => {
    expect(read({ "alt/P": PUBLIC, "alt/.env": `PIPENV_PYPI_MIRROR=${CORP}\n` }, { PIPENV_PIPFILE: "alt/P" }).ecosystemWide("PyPI", folder(), false)).toContain("PIPENV_PYPI_MIRROR");
  });

  it("one that is not there, in a project with no Pipfile: what pipenv would install from is not known", () => {
    expect(read({ "requirements.txt": "idna\n" }, { PIPENV_PIPFILE: "none/P" }).ecosystemWide("PyPI", folder(), false)).toContain("was not found");
  });

  it("the project's own Pipfile past a bound withholds, as before", () => {
    expect(read({ Pipfile: `${PUBLIC}#${"x".repeat(300_000)}\n` }, {}).ecosystemWide("PyPI", folder(), false)).toContain("has a line longer than");
    expect(read({ Pipfile: PUBLIC + "#".repeat(4 * 1024 * 1024) }, {}).ecosystemWide("PyPI", folder(), false)).toContain("is larger than 4 MB");
  });

  it("a relative path is taken from a pipenv folder of its own too, one of several that are found", () => {
    const rules = read({ "a/Pipfile": PUBLIC, "a/Pipfile.lock": LOCK, "a/alt/P": PRIVATE, "alt/P": PUBLIC }, { PIPENV_PIPFILE: "alt/P" }, ["."], ["a"]);
    expect(both(rules, "a")[0]).toContain("pypi.zq-priv.invalid");
    expect(rules.ecosystemWide("PyPI", folder(), false)).toBeNull();
  });

  it("beside a uv.lock, which records each index, a package is looked up: uv does not read the variable", () => {
    expect(read({ "uv.lock": "version = 1\n", "alt/P": PRIVATE }, { PIPENV_PIPFILE: "alt/P" }).ecosystemWide("PyPI", folder(), true)).toBeNull();
  });

  it("a declared mirror is released, and what the file declares is private wherever it is named", () => {
    const files = { ...OWN, "alt/P": PRIVATE.replace("idna", "zq-only") };
    expect(both(read(files, { PIPENV_PIPFILE: "alt/P", FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" }))).toEqual([null, null]);
    expect(read(files, { PIPENV_PIPFILE: "alt/P" }).reasonFor("PyPI", "zq-only")).toContain("PIPENV_PIPFILE");
  });

  it("the variable, the file and one that appears are inputs of the rules", () => {
    let rules = read(OWN, { PIPENV_PIPFILE: "alt/P" });
    const env = { ...HOME(), PIPENV_PIPFILE: "alt/P" };
    expect(rules.stale(HOME())).toBe(true);
    expect(rules.stale(env)).toBe(false);
    put({ "alt/P": PUBLIC });
    expect(rules.stale(env), "it appears").toBe(true);
    rules = rules.reread(env);
    expect(both(rules)).toEqual([null, null]);
    put({ "alt/P": PRIVATE });
    expect(rules.stale(env), "it changes").toBe(true);
    rules = rules.reread(env);
    expect(both(rules)[0]).toContain("pypi.zq-priv.invalid");
    // Gone: what it said stays in force, and the answer still does not show the path.
    fs.rmSync(path.join(folder(), "alt"), { recursive: true });
    rules = rules.reread(env);
    expect(rules.reasonFor("PyPI", "idna")).toContain("PIPENV_PIPFILE");
    expect(rules.reasonFor("PyPI", "idna")).not.toContain(path.join(folder(), "alt"));
  });
});

describe("rules of the readers no test held", () => {
  it("a constraints file that cannot be read, beside a Pipfile.lock, leaves the index pipenv installs from unknown (M4)", () => {
    expect(read(OWN, { PIP_CONSTRAINT: "none.txt" }).ecosystemWide("PyPI", folder(), true)).toContain("the index pipenv installs it from is not known");
  });

  it("PIP_PYPI_URL on a declared mirror withholds nothing beside a Pipfile.lock (M5)", () => {
    expect(read(OWN, { PIP_PYPI_URL: CORP }).ecosystemWide("PyPI", folder(), true)).toContain("pypi.zq-priv.invalid");
    expect(read(OWN, { PIP_PYPI_URL: CORP, FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" }).ecosystemWide("PyPI", folder(), true)).toBeNull();
  });

  it("a relative PIPENV_DOTENV_LOCATION is tried from every project folder: pipenv may be run in any of them (M7)", () => {
    const rules = read({ "a/Pipfile": PUBLIC, "a/Pipfile.lock": LOCK, "b/cfg/zq.env": `PIPENV_PYPI_MIRROR=${CORP}\n` }, { PIPENV_DOTENV_LOCATION: "cfg/zq.env" }, ["a", "b"]);
    expect(rules.ecosystemWide("PyPI", path.join(folder(), "a"), true)).toContain("the file PIPENV_DOTENV_LOCATION names");
  });

  it("the settings of the manifests' folders are asked again when the list of manifests is another one (M8)", () => {
    put({ "package.json": '{"name":"r"}', "t/x/package.json": '{"name":"x"}', "t/x/.npmrc": "registry=https://npm.zq-priv.invalid/\n" });
    const tree = scanProjectTree(folder());
    const all = tree.discovery.unlockedForSources ?? [];
    const live = new LiveIntelligence(null);
    live.readProject(folder(), () => ({ groups: treeResolutionGroups(tree.entries), discovery: { ...tree.discovery, unlockedForSources: all.filter((m) => m.path === "package.json") } }));
    expect(live.registryPrivate("npm")).toBeNull();
    const sources = (live as unknown as { unlockedSources: { manifests: typeof all } }).unlockedSources;
    sources.manifests = all;
    expect(live.registryPrivate("npm")).toContain(".npmrc");
    live.dispose();
  });
});
