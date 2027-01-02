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
import { bothSides, bothSidesSteps, CONFLICT_READING, keptForSides, sideOf } from "../live/conflict-sides.js";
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
    expect(read()).toEqual({ answers: ["x\n"], conflicts: new Map(), unlooked: 0, uncrossed: 0 });
    expect(runs).toBe(1);
    fs.writeFileSync(at("a"), "<<<<<<< o\n1\n=======\n2\n>>>>>>> t\n");
    expect(read()).toEqual({ answers: ["1\n", "2\n"], conflicts: new Map([[at("a"), "whole"]]), unlooked: 0, uncrossed: 0 });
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
    // The first side says nothing of its own: what only the second one says is asked, and seen to change.
    const second = (line: string) => {
      write({ "package.json": PKG, ".npmrc": merged("fund=false\n", "fund=true\n", line) });
      return PrivatePackageRules.read([dir], process.env, []);
    };
    const scope = second(`@zqorg:registry=${NPM}\n`);
    expect(scope.privateScopeFile("@zqorg")).toContain(".npmrc");
    expect(scope.registryRuleCovers("npm", "@zqorg/a")).toBe(true);
    // Rules that only the second side holds are rules: a project of none skips the check of each name.
    // (Read with an environment of its own: pnpm gives every script it runs a scope of its own.)
    const home = path.join(dir, "home");
    const empty = (theirs: string) => {
      write({ ".npmrc": merged("fund=false\n", "fund=true\n", theirs) });
      return PrivatePackageRules.read([dir], { HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home, ProgramData: home, XDG_CONFIG_DIRS: home, GOENV: "off" }, []).empty;
    };
    expect(empty("audit=false\n")).toBe(true);
    expect(empty(`@zqorg:registry=${NPM}\n`)).toBe(false);
    const wideRules = second(`registry=${NPM}\n`);
    expect(wideRules.registryConfigured("npm", dir)).toBe(true);
    // (npm's registry is asked of both sides by itself; the other ecosystems' is not.)
    write({ "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\n', "uv.toml": merged("offline = false\n", "offline = true\n", 'index-url = "https://pypi.zq-priv.invalid/simple"\n') });
    expect(PrivatePackageRules.read([dir], process.env, []).registryConfigured("PyPI", dir)).toBe(true);
    expect(wideRules.fingerprint()).not.toBe(scope.fingerprint());
  });
});

/**
 * What two files of one merge say only together: the private fact stands in one side of each. A merge may keep any side of
 * any of them, so whichever side holds it in each file, the name is withheld. The third file and the fourth are in the same
 * merge and say nothing of it: until 2026-12-28 the first file met was read from the one side and all others from the other,
 * and a third file took the place of the one that mattered (a pnpm workspace whose root package.json, pnpm-workspace.yaml
 * and two members were in one merge had a member's name looked up).
 */
type Together = { id: string; eco: string; name: string; files: Record<string, [string, string]>; beside?: Record<string, string> };
const TOGETHER = ((): Together[] => {
  const J = (x: unknown) => `${JSON.stringify(x)}\n`;
  const GIT = "git+https://git.zq-priv.invalid/l.git";
  const lock = { "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  p/a: {}\n  p/b: {}\n" };
  const idle: Record<string, [string, string]> = { "package.json": [J({ name: "r" }), J({ name: "r2" })], "p/a/package.json": [J({ name: "a" }), J({ name: "b" })] };
  const list = (dir: string, more = ""): string => `packages:\n  - "${dir}/*"\n${more}`;
  const cat = (v: string) => list("p", `catalog:\n  zq-lib: ${v}\n`);
  const uses: [string, string] = [J({ name: "m", dependencies: { "zq-lib": "catalog:" } }), J({ name: "m", dependencies: { "zq-lib": "^1.0.0" } })];
  return [
    { id: "a pnpm list and a member's name", eco: "npm", name: "zq-m", files: { ...idle, "pnpm-workspace.yaml": [list("p"), list("q")], "p/b/package.json": [J({ name: "zq-m" }), J({ name: "m" })] }, beside: lock },
    { id: "a pnpm catalog and a member that takes from it", eco: "npm", name: "zq-lib", files: { ...idle, "pnpm-workspace.yaml": [cat(GIT), cat("^1.0.0")], "p/b/package.json": uses }, beside: lock },
    { id: "a pnpm catalog and the root that takes from it", eco: "npm", name: "zq-lib", files: { ...idle, "pnpm-workspace.yaml": [cat(GIT), cat("^1.0.0")], "package.json": uses }, beside: lock },
    { id: "an npm list and a member's name", eco: "npm", name: "zq-m", files: { "p/a/package.json": idle["p/a/package.json"], "package.json": [J({ name: "r", workspaces: ["p/*"] }), J({ name: "r" })], "p/b/package.json": [J({ name: "zq-m" }), J({ name: "m" })] }, beside: { "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" } } }) } },
    { id: "a go.work and the module it uses", eco: "Go", name: "example.com/zq/lib", files: { "go.work": ["go 1.22\n\nuse (\n\t./a\n\t./lib\n)\n", "go 1.22\n\nuse ./a\n"], "a/go.mod": ["module example.com/a\n\ngo 1.22\n", "module example.com/a\n\ngo 1.21\n"], "lib/go.mod": ["module example.com/zq/lib\n\ngo 1.22\n", "module example.com/l\n\ngo 1.22\n"] } },
    { id: "an .npmrc and the file its userconfig names", eco: "npm", name: "zq-lib", files: { ".npmrc": ["userconfig=./a.npmrc\n", "fund=false\n"], "a.npmrc": [`registry=${NPM}\n`, "fund=false\n"], "bunfig.toml": ["[install]\nexact = true\n", "[install]\nexact = false\n"] }, beside: { "package.json": PKG } },
    { id: "an .npmrc and the one of the next folder, which its userconfig names", eco: "npm", name: "zq-lib", files: { "a/.npmrc": ["userconfig=../b/.npmrc\n", "fund=false\n"], "b/.npmrc": [`registry=${NPM}\n`, "fund=false\n"] }, beside: { "package.json": J({ name: "r" }), "a/package.json": PKG } },
    { id: "a .yarnrc.yml and the variables of .env.yarn", eco: "npm", name: "zq-lib", files: { ".yarnrc.yml": ['npmRegistryServer: "${ZQ_REGISTRY:-https://registry.npmjs.org}"\n', 'npmRegistryServer: "https://registry.npmjs.org"\n'], ".env.yarn": [`ZQ_REGISTRY=${NPM}\n`, "ZQ_REGISTRY=https://registry.npmjs.org\n"], ".npmrc": ["fund=false\n", "fund=true\n"] }, beside: { "package.json": PKG } },
  ];
})();
const block = (ours: string, theirs: string) => `<<<<<<< HEAD\n${ours}=======\n${theirs}>>>>>>> feature/x\n`;

describe.each(TOGETHER)("$id, in one merge with others", ({ eco, name, files, beside }) => {
  const at = Object.keys(files);
  const held = (texts: string[]) => {
    write({ ...beside, ...Object.fromEntries(at.map((f, i) => [f, texts[i]])) });
    return project().lookupPrivateReason(eco, name) !== null;
  };
  it("whichever side of each holds it, the name is withheld", () => {
    expect(held(at.map((f) => files[f][0])), "whole").toBe(true);
    expect(held(at.map((f) => files[f][1])), "whole, the public sides").toBe(false);
    for (let mask = 0; mask < 1 << at.length; mask++) {
      expect(held(at.map((f, i) => ((mask >> i) & 1 ? block(files[f][1], files[f][0]) : block(files[f][0], files[f][1])))), at.filter((_, i) => (mask >> i) & 1).join(", ")).toBe(true);
    }
  });
});

describe("the readings of several files in one merge", () => {
  const at = (n: string) => path.join(dir, ...n.split("/"));
  const inConflict = (...names: string[]) => write(Object.fromEntries(names.map((n) => [n, block("0\n", "1\n")])));
  const steps = (names: string[]) => {
    const run = bothSidesSteps(() => names.map((n) => readTextFile(at(n)).trim()).join(""));
    let pauses = 0;
    for (;;) {
      const step = run.next();
      if (step.done) return { answers: step.value.answers, pauses };
      pauses++;
    }
  };

  it("take every two files of different places all four ways, with a pause between two readings", () => {
    const names = ["b/x.txt", "a.txt", "x.txt", "b/c/x.txt", "b/a.txt"];
    inConflict(...names);
    const { answers, pauses } = steps(names);
    // Five places: three bits, two readings each, beside the two of one side alone.
    expect(answers).toHaveLength(8);
    expect(answers.slice(0, 2)).toEqual(["00000", "11111"]);
    expect(pauses).toBe(7);
    for (let i = 0; i < names.length; i++) for (let j = 0; j < i; j++) expect(new Set(answers.map((a) => a[i] + a[j])), `${names[i]} ${names[j]}`).toEqual(new Set(["00", "01", "10", "11"]));
  });

  it("are two for the same file of neighbours, and four with one above them, however many there are", () => {
    const members = Array.from({ length: 9 }, (_, i) => `p/m${i}/package.json`);
    inConflict("package.json", ...members);
    expect(steps(members).answers).toHaveLength(2);
    expect(steps(["package.json", ...members]).answers).toEqual(["0".repeat(10), "1".repeat(10), `0${"1".repeat(9)}`, `1${"0".repeat(9)}`]);
    // Past eight files too, two in one folder are read beside either side of each other, and of a member below.
    inConflict("pnpm-workspace.yaml", "package.json", ...members);
    const three = steps(["pnpm-workspace.yaml", "package.json", ...members]).answers;
    expect(three).toHaveLength(6);
    for (const [i, j] of [[0, 1], [0, 2], [1, 2]]) expect(new Set(three.map((x) => x[i] + x[j])), `${i} ${j}`).toEqual(new Set(["00", "01", "10", "11"]));
  });

  it("read a file in no conflict once, and each side of one that is", () => {
    write({ "a.txt": block("0\n", "1\n"), "b.txt": block("0\n", "1\n"), "c.txt": "whole\n" });
    const read: string[] = [];
    const get = (n: string) =>
      keptForSides(at(n), () => {
        const text = readTextFile(at(n)).trim();
        read.push(`${n} ${text}`);
        return text;
      });
    expect(bothSides(() => ["a.txt", "b.txt", "c.txt"].map(get).join(" ")).answers).toEqual(["0 0 whole", "1 1 whole", "0 1 whole", "1 0 whole"]);
    expect(read).toEqual(["a.txt 0", "b.txt 0", "c.txt whole", "a.txt 1", "b.txt 1"]);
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
  ["live/hold.ts goneForGood", 1, "asks only whether the file is there; what it says is not read"],
  ["live/index.ts heardCrates", 1, "the crates a Cargo.toml that is not read shows, withheld and never looked up"],
  ["live/index.ts takesFromNowhere", 1, "passes over a manifest that declares nothing; one that does not parse is not passed over"],
  ["live/js-manifests.ts readManifestDeclarations", 1, "what a lockfile is compared with; the private sources are read by readPackageDeclarations"],
  ["live/lockfile-parsers-pygo.ts constraintPins", 1, "the pins of a constraints file; its index options are requirementIndexOptions's"],
  ["live/lockfile-parsers-pygo.ts goWorkFor", 1, ["go.work replace"]],
  ["live/lockfile-parsers-pygo.ts includedIndexOptions", 1, ["requirements include", "requirements constraint"]],
  ["live/lockfile-parsers-pygo.ts heardInToml", 1, "the names beside a file that is not read; its own conflict is read by the rules (readUnreadNames)"],
  ["live/lockfile-parsers-pygo.ts unreadLockEntries", 1, "a lockfile past its size, by its text: a conflict in it takes nothing away"],
  ["live/lockfile-parsers-pygo.ts readRequirementsFile", 1, ["requirements reference", "requirements index"]],
  ["live/lockfile-parsers-pygo.ts requirementIndexOptions", 1, ["requirements index"]],
  ["live/lockfile-parsers-pygo.ts resolveGo", 2, ["go.mod replace"]],
  ["live/lockfile-parsers-pygo.ts pythonSource", 4, ["uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pyproject direct reference, at the root"]],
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
  ["live/private-packages.ts localCratesIn", 1, "which crates the lockfile holds as local code, below a root that was not read: in a conflict each side is read, and a crate either holds is one"],
  ["live/private-packages.ts manifestPrivateSources.textOf", 1, ["pyproject direct reference, at the root", "pyproject uv source, at the root", "pyproject Poetry dependency, at the root"]],
  ["live/private-packages.ts npmLockPrivateSourcesSteps.textOf", 1, ["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"]],
  ["live/private-packages.ts pipOptionFile", 1, "a file the user's pip configuration or environment names; read for its options by requirementIndexOptions"],
  ["live/private-packages.ts pythonLocalPackages", 1, ["uv.lock", "poetry.lock"]],
  ["live/private-packages.ts readCargoFolders", 1, ["Cargo configuration patch"]],
  // (Names looked through in a file that is not read; a whole conflict is, by its sides. One that is not whole: a1230-no-text.test.ts.)
  ["live/private-packages.ts readRules", 1, []],
  ["live/private-packages.ts readUnreadNames", 1, []],
  ["live/private-packages.ts readRules.read", 1, ["npmrc registry", "npmrc scope", "npmrc userconfig", "yarnrc registry", "yarnrc.yml npmRegistryServer", "yarnrc.yml npmScopes", "yarn environment file", "bunfig registry", "bunfig scope", "pnpm-workspace registries", "pnpm-workspace registry of a scope", "uv.toml index-url", "uv.toml index", "pyproject uv index, at the root", "pyproject Poetry source, at the root", "pyproject PDM source, at the root", "pip.conf of a virtual environment"]],
  ["live/private-packages.ts readRules.readCargoFile", 1, ["Cargo configuration source", "Cargo configuration patch"]],
  ["live/private-packages.ts readRules.readDotenv", 1, ["bun dotenv", "pipenv dotenv"]],
  ["live/private-packages.ts readRules.readPipfile", 1, ["Pipfile source", "Pipfile git", "Pipfile path", "Pipfile file"]],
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
  ["live/text-file.ts lookedAt", 1, ["requirements index"]],
  ["live/text-file.ts readManifestText", 1, "the reader itself, by readTextFile"],
  ["live/unread-file.ts tablelessLockSources", 1, ["uv.lock", "poetry.lock", "Cargo.lock"]],
  ["live/unread-package.ts readPackageManifests", 1, ["package.json dependency, at the root", "package.json dependency, below the root", "package.json overrides, at the root", "package.json workspaces, at the root", "package.json catalog, at the root", "package.json of a member, beside a lockfile", "package.json beside a lockfile"]],
  ["live/unread-package.ts textAnyway", 1, "asked only of a package.json that is not read whole, and never of one the reading has by its sides or found open; what it shows is withheld, never taken for public"],
  ["live/unread-pyproject.ts unreadPyprojectSources", 1, ["pyproject uv index, below the root", "pyproject Poetry source, below the root", "pyproject PDM source, below the root", "pyproject direct reference, below the root", "pyproject uv source, below the root", "pyproject Poetry dependency, below the root", "pyproject uv source, of a member beside a uv.lock", "pyproject direct reference, of a member beside a uv.lock", "pyproject uv index, of a member beside a uv.lock"]],
  ["live/uv-workspace.ts uvRootIn", 1, "a uv workspace root above a member: a conflict in it, at a source, at `members` and elsewhere, is tried in a1237-what-the-walk-read.test.ts"],
  ["project-manifests.ts cargoWorkspaceDeps", 1, "the names a scan lists, each judged before it is sent"],
  ["project-manifests.ts declaredRequirements.read", 1, "the names a scan lists, each judged before it is sent"],
  ["project-manifests.ts requirementNamesWithIncludes", 1, "the names a scan lists, each judged before it is sent"],
  ["project-scanner.ts scanProjectFolder", 4, "the names a scan lists, each judged before it is sent"],
  ["project-tree.ts declaresInstallRequires", 1, "whether a setup.py is a project this server does not read"],
  ["project-tree.ts memberText", 1, "which workspace a member belongs to"],
  ["project-tree.ts read", 1, "which members a lockfile above covers"],
  ["project-tree.ts readsItsCrates", 1, "whether a workspace's root says who its members are: in a conflict it does not, and each is read by itself"],
  ["project-tree.ts shownText", 1, "which workspace a member belongs to, by a damaged file: it gives no name"],
  ["project-tree.ts treeResolutionGroups", 1, "the names a scan lists, each judged before it is sent"],
  ["project-tree.ts unlockedManifestsIn.read", 1, "which manifests are listed, each read for its sources by unlockedManifestSources"],
  ["tools/upgrade-plan-py-joint.ts compileInputs.walk", 1, "where a pin already in the set is written, for a plan"],
  ["tools/upgrade-plan-py-joint.ts pythonRelocks", 1, "where a pin already in the set is written, for a plan"],
  ["tools/upgrade-planner-pygo.ts goDirectiveOf", 1, "the go version of a module"],
  ["tools/vulnerability-scan-format.ts isFlatRequirements", 1, "whether a requirements file is a compiled one, for a note"],
];
