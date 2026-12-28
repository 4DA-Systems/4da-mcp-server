// SPDX-License-Identifier: Apache-2.0
/**
 * The gate for files in a merge conflict (fourth review of the readers, 2026-12-28, I1 and I2). Four passes each found the
 * files the pass before had not named, so this holds the class and not the files:
 *
 * 1. INPUTS lists every file a privacy decision is read from, with each key or line form that can make a name private and a
 *    whole layout in which a made-up name is withheld because of it.
 * 2. Each is put in a conflict: the private side first and last, the same key changed on both sides (public on one), in
 *    git's styles merge, diff3 and zdiff3, with CRLF, and with a block left open. In every one the name is withheld and the
 *    file is named; a public name of the project is still looked up where the conflict is whole.
 * 3. SITES names every call of a reader of project files in src/ (readRuleFile, readTextFile, readManifestText), each with
 *    the rows that hold it or why no name's privacy hangs on it. A new call fails here until it has a row or a reason.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import ts from "typescript";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { bothSides, CONFLICT_READING, sideOf } from "../live/conflict-sides.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { readRuleFile, readTextFile } from "../live/text-file.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { INPUTS, merged, NPM, PKG } from "./helpers/a1228-conflict-inputs.js";
import { sourceFiles } from "./helpers/regex-sources.js";

let dir: string;
beforeEach(() => {
  resetPrivateGuard();
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1228-conflict-")));
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
  resetPrivateGuard();
});

const write = (files: Record<string, string>) => {
  fs.rmSync(dir, { recursive: true, force: true });
  for (const [f, body] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(dir, f)), { recursive: true });
    fs.writeFileSync(path.join(dir, f), body);
  }
};
const project = () => {
  resetPrivateGuard();
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(dir);
  live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return live;
};
/** The files the answers name as in conflict, or (the walk) as not read. */
const named = (live: LiveIntelligence) => new Set([...live.getLockfileProblems().filter((p) => p.mergeConflict || p.error.includes("merge-conflict")).map((p) => path.resolve(p.file)), ...(live.getDiscovery()?.unlockedManifests ?? []).filter((m) => m.unreadable).map((m) => path.resolve(dir, m.path))]);

describe("the made conflict", () => {
  it("is the one git writes", () => {
    const at = (n: string) => path.join(dir, n);
    for (const row of INPUTS.filter((r) => /npmrc registry|uv\.toml index$|package\.json dependency, at/.test(r.id))) {
      const [base, ours, theirs] = [row.pub[1], row.priv, row.pub[0]].map(row.text);
      for (const [n, body] of [["o", ours], ["b", base], ["t", theirs]]) fs.writeFileSync(at(n), body);
      for (const style of ["merge", "diff3", "zdiff3"] as const) {
        const git = spawnSync("git", ["merge-file", "-p", ...(style === "merge" ? [] : [`--${style}`]), "-L", "HEAD", "-L", "base", "-L", "feature/x", "o", "b", "t"], { cwd: dir, encoding: "utf8" });
        expect(merged(base, ours, theirs, style), `${row.id} ${style}`).toBe(git.stdout);
      }
    }
  });
});

describe.each(INPUTS)("$id", (row) => {
  const name = row.name ?? "zq-lib";
  const place = path.join(...row.file.split("/"));
  const ask = (body: string) => {
    write({ ...row.beside, [row.file]: body });
    const live = project();
    return { live, held: live.lookupPrivateReason(row.eco, name) !== null, open: row.open ? live.lookupPrivateReason(row.eco, row.open) : null };
  };
  const [priv, pubA, pubB] = [row.priv, ...row.pub].map(row.text);

  it("whole: the private value withholds the name, and no other", () => {
    // The row stands for its line: with a public value there the name is looked up.
    for (const pub of [pubA, pubB]) expect(ask(pub).held).toBe(false);
    const got = ask(priv);
    expect(got.held).toBe(true);
    expect(got.open).toBeNull();
    expect(named(got.live).has(path.join(dir, place))).toBe(false);
  });

  it("in a conflict, whichever side is private and however git writes it: withheld, named, and a public name is looked up", () => {
    // `pubA` on the other side: the same key, changed on both.
    for (const style of ["merge", "diff3", "zdiff3", "crlf"] as const) {
      for (const [ours, theirs] of [[priv, pubA], [pubA, priv]]) {
        const got = ask(merged(pubB, ours, theirs, style));
        const which = `${style}, ${ours === priv ? "private first" : "private last"}`;
        expect(got.held, which).toBe(true);
        expect(got.open, which).toBeNull();
        expect([...named(got.live)], which).toContain(path.join(dir, place));
      }
    }
  });

  it("with a block left open: withheld and named", () => {
    for (const body of [`<<<<<<< HEAD\n${priv}`, `${merged(pubB, pubA, priv)}<<<<<<< HEAD\n`]) {
      const got = ask(body);
      expect(got.held, body.slice(0, 40)).toBe(true);
      expect([...named(got.live)]).toContain(path.join(dir, place));
    }
  });
});

describe("the reading by sides", () => {
  it("gives one answer for a project with no conflict, and shares no text between the two sides", () => {
    write({ a: "x\n" });
    const at = (n: string) => path.join(dir, n);
    let runs = 0;
    const read = () => bothSides(() => (runs++, readTextFile(at("a"))));
    expect(read()).toEqual({ answers: ["x\n"], conflicts: new Map(), unlooked: 0 });
    expect(runs).toBe(1);
    fs.writeFileSync(at("a"), "<<<<<<< o\n1\n=======\n2\n>>>>>>> t\n");
    expect(read()).toEqual({ answers: ["1\n", "2\n"], conflicts: new Map([[at("a"), "whole"]]), unlooked: 0 });
    // Outside such a reading a rule file is its whole text, and a reading inside one is part of it.
    expect(readRuleFile(at("a"))).toMatchObject({ state: "read", text: expect.stringContaining("<<<<<<<") });
    expect(bothSides(() => bothSides(() => readRuleFile(at("a"))).answers.length).answers).toEqual([1, 1]);
    expect(sideOf(at("a"), "<<<<<<< o\n")).toBeNull();
  });

  it("past the bytes one reading parses twice a file is not known, and its raw text is still looked at: of one file, and of all together", () => {
    const kept = { ...CONFLICT_READING };
    const one = merged("registry=https://registry.yarnpkg.com/\n", `registry=${NPM}\n`, "registry=https://registry.npmjs.org/\n");
    try {
      write({ "package.json": PKG, ".npmrc": one });
      const said = () => project().getLockfileProblems().map((p) => p.error);
      expect(said()).toEqual([expect.stringContaining("each of its two sides was read")]);
      CONFLICT_READING.file = one.length - 1;
      expect(said()).toEqual([expect.stringContaining("could not be read as two whole files")]);
      Object.assign(CONFLICT_READING, kept, { all: one.length + 10 });
      write({ "package.json": PKG, ".npmrc": one, "bunfig.toml": merged('[install]\nregistry = "https://registry.yarnpkg.com/"\n', '[install]\nregistry = "https://registry.npmjs.org/"\n', "[install]\nexact = true\n") });
      const live = project();
      expect(live.getLockfileProblems().map((p) => p.error).filter((e) => e.includes("could not be read as two whole files"))).toHaveLength(1);
      expect(live.lookupPrivateReason("npm", "lodash")).not.toBeNull();
    } finally {
      Object.assign(CONFLICT_READING, kept);
    }
  });

  it("the rules of both sides answer every question of the rules", () => {
    write({ "package.json": PKG, ".npmrc": merged("fund=false\n", `@zqorg:registry=${NPM}\n`, `registry=${NPM}\n`) });
    const rules = PrivatePackageRules.read([dir], process.env, []);
    expect(rules.conflicts).toEqual(new Map([[path.join(dir, ".npmrc"), "whole"]]));
    expect(rules.reasonFor("npm", "@zqorg/a")).toContain("@zqorg");
    expect(rules.privateScopeFile("@zqorg")).toContain(".npmrc");
    expect(rules.ecosystemWide("npm", dir, false)).toContain("zq-priv");
    expect(rules.registryConfigured("npm", dir)).toBe(true);
    expect(rules.npmRegistryFor(dir)?.host).toBe("npm.zq-priv.invalid");
    expect(rules.registryRuleCovers("npm", "@zqorg/a")).toBe(true);
    expect(rules.privateRuleKind("npm", "ms", [dir])).toMatchObject({ rule: "registry-wide", host: "npm.zq-priv.invalid" });
    expect(rules.stale()).toBe(false);
    const before = rules.fingerprint();
    fs.writeFileSync(path.join(dir, ".npmrc"), merged("fund=false\n", "fund=true\n", `registry=${NPM}\n`));
    expect(rules.stale()).toBe(true);
    expect(rules.reread().fingerprint()).not.toBe(before);
  });
});

/** Every call of a reader of project files, `<file> <function>`, with how many. */
function readerCalls(): string[] {
  const src = path.resolve(__dirname, "..");
  const readers = new Set(["readRuleFile", "readTextFile", "readManifestText"]);
  const out: string[] = [];
  for (const { file, rel } of sourceFiles(src).map((f) => (typeof f === "string" ? { file: path.resolve(src, f), rel: path.relative(src, path.resolve(src, f)).replace(/\\/g, "/") } : (f as { file: string; rel: string })))) {
    const sf = ts.createSourceFile(file, fs.readFileSync(file, "utf8"), ts.ScriptTarget.Latest, true);
    const visit = (node: ts.Node, fn: string): void => {
      let within = fn;
      if ((ts.isFunctionDeclaration(node) || ts.isMethodDeclaration(node)) && node.name) within = node.name.getText(sf);
      else if (ts.isConstructorDeclaration(node)) within = "constructor";
      else if (ts.isVariableDeclaration(node) && node.initializer && ts.isArrowFunction(node.initializer) && ts.isIdentifier(node.name)) within = `${fn}.${node.name.text}`.replace(/^\./, "");
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && readers.has(node.expression.text)) out.push(`${rel} ${fn || "module"}`);
      ts.forEachChild(node, (c) => visit(c, within));
    };
    visit(sf, "");
  }
  return out.sort();
}

describe("completeness", () => {
  it("every call of a reader of project files is in SITES", () => {
    expect(readerCalls()).toEqual(SITES.flatMap(([site, count]) => Array<string>(count).fill(site)).sort());
  });
  it("every site has rows of the table that exist, or a reason", () => {
    const ids = new Set(INPUTS.map((r) => r.id));
    for (const [site, , held] of SITES) {
      if (typeof held === "string") expect(held.length, site).toBeGreaterThan(20);
      else for (const id of held) expect(ids.has(id), `${site}: ${id}`).toBe(true);
    }
  });
});

/** [call site, calls there, the rows that hold it or why no name's privacy hangs on it]. */
const SITES: Array<[string, number, string[] | string]> = [
  ["live/cargo-paths.ts cargoPathProblem", 1, "judges what a planned cargo command would touch: it holds a command back and sends no name"],
  ["live/cargo-paths.ts judgedRootOf", 1, "judges what a planned cargo command would touch: it holds a command back and sends no name"],
  ["live/cargo-paths.ts lockSourceProblem", 1, "judges what a planned cargo command would touch: it holds a command back and sends no name"],
  ["live/cargo-platform.ts module", 1, "the rustup toolchain file, which names a compiler and no package"],
  ["live/index.ts takesFromNowhere", 1, "passes over a manifest that declares nothing; one that does not parse is not passed over"],
  ["live/js-manifests.ts readManifestDeclarations", 1, "what a lockfile is compared with; the private sources are read by readPackageDeclarations"],
  ["live/lockfile-parsers-pygo.ts constraintPins", 1, "the pins of a constraints file; its index options are requirementIndexOptions's"],
  ["live/lockfile-parsers-pygo.ts goWorkFor", 1, ["go.work replace"]],
  ["live/lockfile-parsers-pygo.ts includedIndexOptions", 1, ["requirements include", "requirements constraint"]],
  ["live/lockfile-parsers-pygo.ts includesRequirements", 1, ["requirements index"]],
  ["live/lockfile-parsers-pygo.ts readRequirementsFile", 1, ["requirements reference", "requirements index"]],
  ["live/lockfile-parsers-pygo.ts requirementIndexOptions", 1, ["requirements index"]],
  ["live/lockfile-parsers-pygo.ts resolveGo", 2, ["go.mod replace"]],
  ["live/lockfile-parsers-pygo.ts resolvePython", 4, ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pyproject direct reference, at the root"]],
  ["live/lockfile-parsers-rbphp.ts composerDirect", 1, "Packagist: dependency_check does not take its names, and a lockfile in conflict gives none to a scan"],
  ["live/lockfile-parsers-rbphp.ts readManifest", 1, "RubyGems: dependency_check does not take its names, and a lockfile in conflict gives none to a scan"],
  ["live/lockfile-parsers-rbphp.ts resolvePhp", 1, "Packagist: dependency_check does not take its names, and a lockfile in conflict gives none to a scan"],
  ["live/lockfile-parsers-rbphp.ts resolveRuby", 1, "RubyGems: dependency_check does not take its names, and a lockfile in conflict gives none to a scan"],
  ["live/lockfile-parsers-rbphp.ts sameText", 1, "compares two lockfiles of one folder, and takes no name from either"],
  ["live/lockfile-parsers.ts cargoLockMissingDeclared", 1, "what a lockfile is compared with, for a note"],
  ["live/lockfile-parsers.ts conflictedInputs", 2, "finds the files in a conflict, to name them"],
  ["live/lockfile-parsers.ts describeParseError", 1, "says why a lockfile was not read"],
  ["live/lockfile-parsers.ts manifestRanges", 1, "what a lockfile is compared with, for a note"],
  ["live/lockfile-parsers.ts manifestSyntaxProblem", 1, "says why a manifest was not read"],
  ["live/lockfile-parsers.ts pnpmOmissions", 2, "what a pnpm lockfile leaves out, for a note on its damage"],
  ["live/lockfile-parsers.ts read", 3, ["yarn.lock", "pnpm-lock.yaml", "bun.lock"]],
  ["live/lockfile-parsers.ts readNpmLockFile", 1, ["package-lock.json"]],
  ["live/lockfile-parsers.ts resolveNpmSteps", 1, ["package.json dependency, at the root"]],
  ["live/lockfile-parsers.ts resolveRust", 1, ["Cargo.lock"]],
  ["live/lockfile-parsers.ts resolveRustFromManifest", 1, ["Cargo.toml registry"]],
  ["live/lockfile-parsers.ts yarnSkips", 1, "counts the entries of a yarn.lock past a length, for a note"],
  ["live/npm-catalog.ts readPnpmCatalogs", 1, ["pnpm-workspace catalog, at the root", "pnpm-workspace catalog, below the root", "pnpm-workspace catalogs, at the root", "pnpm-workspace catalogs, below the root"]],
  ["live/overrides.ts readProjectOverride", 2, "the version an override forces on a package already found, for a plan"],
  ["live/private-configs.ts npmGlobalConfigFiles", 1, "npm's own builtin file in its installation, outside the project"],
  ["live/private-packages.ts constructor", 1, ["Cargo.toml registry", "Cargo.toml patch", "Cargo.toml of a member", "Cargo.toml below the root"]],
  ["live/private-packages.ts cratesFromCratesIo", 1, ["Cargo configuration patch"]],
  ["live/private-packages.ts goWorkModules", 2, ["go.work replace"]],
  ["live/private-packages.ts manifestPrivateSources.textOf", 1, ["pyproject direct reference, at the root", "pyproject uv source, at the root", "pyproject Poetry dependency, at the root"]],
  ["live/private-packages.ts npmLockPrivateSourcesSteps.textOf", 1, ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"]],
  ["live/private-packages.ts pipOptionFile", 1, "a file the user's pip configuration or environment names; read for its options by requirementIndexOptions"],
  ["live/private-packages.ts pythonLocalPackages", 1, ["uv.lock", "poetry.lock"]],
  ["live/private-packages.ts readCargoFolders", 1, ["Cargo configuration patch"]],
  ["live/private-packages.ts readRules.read", 1, ["npmrc registry", "npmrc scope", "npmrc userconfig", "yarnrc registry", "yarnrc.yml npmRegistryServer", "yarnrc.yml npmScopes", "yarn environment file", "bunfig registry", "bunfig scope", "pnpm-workspace registries", "pnpm-workspace registry of a scope", "uv.toml index-url", "uv.toml index", "pyproject uv index, at the root", "pyproject Poetry source, at the root", "pyproject PDM source, at the root", "pip.conf of a virtual environment"]],
  ["live/private-packages.ts readRules.readCargoFile", 1, ["Cargo configuration source", "Cargo configuration patch"]],
  ["live/private-packages.ts readRules.readDotenv", 1, ["bun dotenv", "pipenv dotenv"]],
  ["live/private-packages.ts readRules.readPipfile", 1, ["Pipfile source", "Pipfile git"]],
  ["live/project-python.ts read", 1, "the Python version the project declares"],
  ["live/pygo-parents.ts read", 1, "what requires a package that is already in the dependency set"],
  ["live/pypi-direct.ts uvRequirements", 1, "which packages of a set already judged are direct"],
  ["live/requirements-read.ts requirementsRead", 1, "where a pin already in the set is written, for a plan"],
  ["live/resolution.ts inputDigest", 1, "whether a file changed"],
  ["live/resolution.ts nonRegistryDirect", 1, ["pnpm-workspace overrides, at the root", "pnpm-workspace overrides, below the root"]],
  ["live/resolution.ts pyprojectUnpinned", 1, "names with no version, listed and never sent"],
  ["live/resolution.ts unlockedPythonGroups", 1, ["pyproject uv index, below the root"]],
  ["live/resolution.ts unlockedSourcesOnce.notRead", 1, ["Cargo.toml below the root"]],
  ["live/resolution.ts workspaceMemberDirs", 1, ["pnpm-workspace packages, at the root", "pnpm-workspace packages, below the root"]],
  ["live/text-file.ts readManifestText", 1, "the reader itself, by readTextFile"],
  ["live/unread-file.ts tablelessLockSources", 1, ["uv.lock", "poetry.lock", "Cargo.lock"]],
  ["live/unread-package.ts readPackageManifests", 1, ["package.json dependency, at the root", "package.json dependency, below the root", "package.json overrides, at the root", "package.json workspaces, at the root", "package.json catalog, at the root", "package.json of a member, beside a lockfile", "package.json beside a lockfile"]],
  ["live/unread-pyproject.ts unreadPyprojectSources", 1, ["pyproject uv index, below the root", "pyproject Poetry source, below the root", "pyproject PDM source, below the root", "pyproject direct reference, below the root", "pyproject uv source, below the root", "pyproject Poetry dependency, below the root"]],
  ["project-manifests.ts cargoWorkspaceDeps", 1, "the names a scan lists, each judged before it is sent"],
  ["project-manifests.ts declaredRequirements.read", 1, "the names a scan lists, each judged before it is sent"],
  ["project-manifests.ts requirementNamesWithIncludes", 1, "the names a scan lists, each judged before it is sent"],
  ["project-scanner.ts scanCurrentProject", 4, "the names a scan lists, each judged before it is sent"],
  ["project-tree.ts crateNameIn", 1, "which workspace a member belongs to"],
  ["project-tree.ts declaresInstallRequires", 1, "whether a setup.py is a project this server does not read"],
  ["project-tree.ts pythonProjectIn", 1, "which workspace a member belongs to"],
  ["project-tree.ts read", 1, "which members a lockfile above covers"],
  ["project-tree.ts treeResolutionGroups", 1, "the names a scan lists, each judged before it is sent"],
  ["project-tree.ts unlockedManifestsIn.read", 1, "which manifests are listed, each read for its sources by unlockedManifestSources"],
  ["tools/upgrade-plan-py-joint.ts compileInputs.walk", 1, "where a pin already in the set is written, for a plan"],
  ["tools/upgrade-plan-py-joint.ts pythonRelocks", 1, "where a pin already in the set is written, for a plan"],
  ["tools/upgrade-planner-pygo.ts goDirectiveOf", 1, "the go version of a module"],
  ["tools/vulnerability-scan-format.ts isFlatRequirements", 1, "whether a requirements file is a compiled one, for a note"],
];
