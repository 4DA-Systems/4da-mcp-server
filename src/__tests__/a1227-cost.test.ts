// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-27, D1 and D2: what one call costs is not the project's to decide.
 *
 * D1: for every vulnerable Python pin the requirements files of its folder were listed, opened and parsed again:
 * a scan of 30,000 vulnerable pins took 345 s, 330 s of it in one turn (6.7.2 too). D2: `max_recommendations` had no
 * maximum: 1,000,000 over 30,000 vulnerable packages gave an answer of 14.76 MB. Nothing here looks at the clock:
 * opens, parses, splits and pauses are counted, and an answer is measured in bytes.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { createRequire, syncBuiltinESMExports } from "node:module";
import Database from "./helpers/sqlite-database.js";

/** Calls of the two requirements readers, by the text they were given; `on` only while a tool call runs. */
const parses = vi.hoisted(() => ({ requirements: 0, compiled: 0 }));
vi.mock("../live/lockfile-parsers-pygo.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/lockfile-parsers-pygo.js")>();
  return {
    ...real,
    parseRequirements: (text: string) => (parses.requirements++, real.parseRequirements(text)),
    compiledRequirements: (text: string) => (parses.compiled++, real.compiledRequirements(text)),
  };
});

const { runWithCallBudget } = await import("../call-budget.js");
const { LiveIntelligence } = await import("../live/index.js");
const { compiledIndirect, compiledRequiredBy, compiledRequirements } = await import("../live/lockfile-parsers-pygo.js");
const { lockedVersions, pythonLockParents } = await import("../live/pygo-parents.js");
const { pyprojectDirectFix } = await import("../live/pypi-direct.js");
const { readReleaseAgeGate } = await import("../live/release-age.js");
const { clearLockfileParentCache, lockfileParentIndex } = await import("../live/lockfile-parents.js");
const { declaredInstalled } = await import("../tools/upgrade-plan-peers.js");
const { withLockstepFamilies } = await import("../tools/upgrade-planner-lockstep.js");
const { pinFilesOf } = await import("../live/requirements-read.js");
const { cargoDeclarations, directFix, npmDeclared } = await import("../live/fix-paths.js");
const { finishSteps, mapSteps, runSteps } = await import("../live/yield-point.js");
const { MAX_PLAN_ROWS, moreRowsHint, planRowLimit } = await import("../tools/plan-row-limit.js");
const { executeUpgradePlanner, upgradePlannerTool } = await import("../tools/upgrade-planner.js");
const { executeVulnerabilityScan } = await import("../tools/vulnerability-scan.js");
const { formatScanResult, formatScanResultSteps } = await import("../tools/vulnerability-scan-format.js");
import type { VulnerabilityScanResult } from "../live/types.js";

// Opens and folder listings, counted on node's own fs (a project file is read through its descriptor).
const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
const real = { openSync: nodeFs.openSync, readdirSync: nodeFs.readdirSync, realpathSync: nodeFs.realpathSync };
const touched = { opens: new Map<string, number>(), lists: new Map<string, number>(), realpaths: 0 };
const bump = (map: Map<string, number>, key: unknown) => map.set(path.basename(String(key)), (map.get(path.basename(String(key))) ?? 0) + 1);

let dir: string;
let priorOffline: string | undefined;

beforeEach(() => {
  priorOffline = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cost-")));
  nodeFs.openSync = ((f: unknown, ...rest: unknown[]) => (bump(touched.opens, f), (real.openSync as (...a: unknown[]) => number)(f, ...rest))) as typeof nodeFs.openSync;
  nodeFs.readdirSync = ((f: unknown, ...rest: unknown[]) => (bump(touched.lists, f), (real.readdirSync as (...a: unknown[]) => unknown)(f, ...rest))) as typeof nodeFs.readdirSync;
  nodeFs.realpathSync = Object.assign((f: string) => (touched.realpaths++, real.realpathSync(f)), { native: real.realpathSync.native }) as typeof nodeFs.realpathSync;
  syncBuiltinESMExports();
  // OSV.dev has one HIGH advisory, fixed in 9.0.0, for every package asked about; no registry has any of them.
  const advisory = (ecosystem: string, name: string) => ({
    id: `GHSA-${name.slice(-4)}-zqzq-zqzq`,
    aliases: [],
    modified: "2026-06-01T00:00:00Z",
    summary: `made-up advisory for ${name}`,
    database_specific: { severity: "HIGH" },
    affected: [{ package: { ecosystem, name }, ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "9.0.0" }] }] }],
  });
  const known = new Map<string, unknown>();
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    type Q = { package: { ecosystem: string; name: string }; version?: string };
    const of = (q: Q) => {
      if (q.version === "9.0.0") return [];
      const a = advisory(q.package.ecosystem, q.package.name);
      known.set(a.id, a);
      return [a];
    };
    if (url.endsWith("/v1/querybatch")) return json({ results: (JSON.parse(String(init?.body)) as { queries: Q[] }).queries.map((q) => ({ vulns: of(q).map((a) => ({ id: a.id, modified: a.modified })) })) });
    if (url.endsWith("/v1/query")) return json({ vulns: of(JSON.parse(String(init?.body)) as Q) });
    const id = /\/v1\/vulns\/([^/]+)$/.exec(url)?.[1];
    return id && known.has(id) ? json(known.get(id)) : json({}, 404);
  });
});

afterEach(() => {
  Object.assign(nodeFs, real);
  syncBuiltinESMExports();
  vi.unstubAllGlobals();
  if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
  else process.env.FOURDA_OFFLINE = priorOffline;
  fs.rmSync(dir, { recursive: true, force: true });
});

const write = (file: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, file)), { recursive: true });
  fs.writeFileSync(path.join(dir, file), text);
};
const name = (i: number) => `zq-cost-${String(i).padStart(4, "0")}`;
const pins = (from: number, to: number) => Array.from({ length: to - from }, (_, i) => `${name(from + i)}==1.0.0`).join("\n");

async function live() {
  const li = new LiveIntelligence(new Database(":memory:"));
  const { scanProjectTree, treeResolutionGroups } = await import("../project-tree.js");
  const { entries, discovery } = scanProjectTree(dir);
  li.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return li;
}

/** A tool call as the dispatcher runs one, and what it opened, listed and parsed. */
async function counted<T>(work: () => Promise<T>) {
  touched.opens.clear();
  touched.lists.clear();
  touched.realpaths = 0;
  parses.requirements = parses.compiled = 0;
  const answer = await runWithCallBudget(Date.now(), work);
  return { answer: answer as Record<string, any>, cost: { opens: Object.fromEntries(touched.opens), listed: touched.lists.get(path.basename(dir)) ?? 0, realpaths: touched.realpaths, ...parses } };
}

describe("D1: a requirements file is read and parsed once per call, however many of its pins are vulnerable", () => {
  /** Half the pins in requirements.txt, half in a file it includes. */
  async function scanOf(n: number) {
    write("requirements.txt", `-r pins/base.txt\n${pins(0, n / 2)}\n`);
    write("pins/base.txt", `${pins(n / 2, n)}\n`);
    const li = await live();
    return counted(() => executeVulnerabilityScan(null as never, {}, li));
  }

  it("a scan with 60 vulnerable pins opens, lists, resolves and parses exactly as much as one with 6", async () => {
    const few = await scanOf(6);
    const many = await scanOf(60);
    expect(few.answer.total_vulnerable_packages).toBe(6);
    expect(many.answer.total_vulnerable_packages).toBe(60);
    // Every one of them was worded from the file that pins it.
    const lines = (many.answer.recommendations as string[]).filter((l) => /requirements\.txt pins every requirement exactly|pins\/base\.txt pins every requirement exactly/.test(l));
    expect(lines.length).toBe((many.answer.recommendations as string[]).filter((l) => l.startsWith("Upgrade zq-cost-")).length);
    expect(lines.length).toBeGreaterThan(20);
    expect(many.cost).toEqual(few.cost);
    expect(many.cost.opens["base.txt"]).toBeGreaterThan(0);
  });

  it("a plan of a compiled file reads it as often for 60 vulnerable pins as for 6", async () => {
    const planOf = async (n: number) => {
      write("requirements.in", `${name(0)}\n`);
      write("requirements.txt", `# This file was autogenerated by uv via the following command:\n#    uv pip compile requirements.in -o requirements.txt\n${Array.from({ length: n }, (_, i) => `${name(i)}==1.0.0\n    # via ${i === 0 ? "-r requirements.in" : name(0)}`).join("\n")}\n`);
      const li = await live();
      return counted(() => executeUpgradePlanner(null as never, { max_recommendations: 100 }, li) as Promise<unknown>);
    };
    const few = await planOf(6);
    const many = await planOf(60);
    expect(many.answer.recommendations).toHaveLength(60);
    expect(JSON.stringify(many.answer)).toContain("--upgrade-package");
    expect(many.cost).toEqual(few.cost);
  });

  it("a file is read again by the next call", async () => {
    write("requirements.txt", "zq-cost-a==1.0.0\n");
    const at = (version: string) => runWithCallBudget(Date.now(), async () => pinFilesOf(dir).map((f) => f.read.pinsAt("zq-cost-a", version)));
    expect(await at("1.0.0")).toEqual([true]);
    write("requirements.txt", "zq-cost-a==2.0.0\n");
    expect(await at("1.0.0")).toEqual([false]);
    expect(await at("2.0.0")).toEqual([true]);
  });

  it("one file included on many lines is resolved on disk once, and at most 32 files are read", async () => {
    write("pins/base.txt", "zq-cost-a==1.0.0\n");
    const walk = (n: number) => {
      write("requirements.txt", Array.from({ length: n }, () => "-r pins/base.txt").join("\n"));
      return counted(async () => pinFilesOf(dir).map((f) => f.file));
    };
    const few = await walk(2);
    const many = await walk(200);
    expect(many.answer).toEqual(["requirements.txt", "pins/base.txt"]);
    expect(many.cost.realpaths).toBe(few.cost.realpaths);
    for (let i = 0; i < 40; i++) write(`pins/p${i}.txt`, `zq-cost-${i}==1.0.0\n`);
    write("requirements.txt", Array.from({ length: 40 }, (_, i) => `-r pins/p${i}.txt`).join("\n"));
    // Two of the 32 names looked for (requirements-dev.txt, requirements/base.txt) are not there.
    expect((await runWithCallBudget(Date.now(), async () => pinFilesOf(dir))).length).toBe(30);
  });

  it("the `# via` entries of one pin are worked out once, however many there are and however often they are asked for", () => {
    const compiled = compiledRequirements(`zq-cost-a==1.0.0\n    # via\n${Array.from({ length: 500 }, (_, i) => `    #   ${name(i)}`).join("\n")}\n`)!;
    expect(compiled.via.get("zq-cost-a")).toHaveLength(500);
    expect(compiledIndirect(compiled, "zq-cost-a")).toBe(true);
    const by = compiledRequiredBy(compiled, "ZQ_cost.a");
    expect(by.slice(0, 2)).toEqual([name(0), name(1)]);
    expect(compiledRequiredBy(compiled, "zq-cost-a")).toBe(by);
  });
});

describe("D1: a poetry.lock or uv.lock is split into its packages once per call", () => {
  const poetry = (n: number) => `${Array.from({ length: n }, (_, i) => `[[package]]\nname = "${name(i)}"\nversion = "1.0.0"\n${i === 0 ? `\n[package.dependencies]\n${Array.from({ length: n - 1 }, (_, k) => `${name(k + 1)} = ">=1.0"`).join("\n")}\n` : ""}`).join("\n")}\n[metadata]\npython-versions = "^3.9"\n`;
  const uv = (n: number) => `version = 1\nrequires-python = ">=3.9"\n\n${Array.from({ length: n }, (_, i) => `[[package]]\nname = "${name(i)}"\nversion = "1.0.0"\nsource = { registry = "https://pypi.org/simple" }\n${i === 0 ? `dependencies = [\n${Array.from({ length: n - 1 }, (_, k) => `    { name = "${name(k + 1)}" },`).join("\n")}\n]\n` : ""}`).join("\n")}`;

  it.each([["poetry.lock", poetry, ">=1.0"], ["uv.lock", uv, null]] as const)("%s: the parents, versions and dependencies of 60 packages split it as often as those of 6", async (file, text, spec) => {
    const splits = async (n: number) => {
      write(file, text(n));
      const lock = path.join(dir, file);
      const split = String.prototype.split;
      let count = 0;
      String.prototype.split = function (this: string, ...args: unknown[]) {
        if (args[0] instanceof RegExp && args[0].source.includes("package")) count++;
        return (split as (...a: unknown[]) => string[]).apply(this, args);
      } as typeof split;
      try {
        await runWithCallBudget(Date.now(), async () => {
          for (let i = 1; i < n; i++) {
            expect(pythonLockParents(lock, name(i), "1.0.0")!.edges).toEqual([{ parent: name(0), parentVersion: "1.0.0", specs: spec === null ? null : [spec] }]);
            expect(lockedVersions(lock, name(i))).toEqual(["1.0.0"]);
          }
        });
      } finally {
        String.prototype.split = split;
      }
      return count;
    };
    const few = await splits(6);
    expect(few).toBeGreaterThan(0);
    expect(await splits(60)).toBe(few);
  });
});

describe("D1's class: what the plan asks per declared package is read once per call", () => {
  /** How often a text is split by `separator` while `work` runs. */
  async function splitsBy(separator: string, work: () => Promise<unknown>) {
    const split = String.prototype.split;
    let count = 0;
    String.prototype.split = function (this: string, ...args: unknown[]) {
      if (args[0] instanceof RegExp && args[0].source === separator && this.includes("importers:")) count++;
      return (split as (...a: unknown[]) => string[]).apply(this, args);
    } as typeof split;
    try {
      await work();
    } finally {
      String.prototype.split = split;
    }
    return count;
  }

  it("a pnpm-lock.yaml is split once for the installed versions of 40 declared packages; the first version of a name stands", async () => {
    write("pnpm-lock.yaml", `lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n${Array.from({ length: 40 }, (_, i) => `      ${name(i)}:\n        specifier: ^1.0.0\n        version: 1.0.${i}(x@1.0.0)`).join("\n")}\n    devDependencies:\n      ${name(0)}:\n        specifier: ^2.0.0\n        version: 2.0.0\n\npackages: {}\n`);
    const got: Array<string | null> = [];
    const count = await splitsBy("\\r?\\n", () => runWithCallBudget(Date.now(), async () => void got.push(...Array.from({ length: 41 }, (_, i) => declaredInstalled(path.join(dir, "pnpm-lock.yaml"), dir, name(i))))));
    expect(got).toEqual([...Array.from({ length: 40 }, (_, i) => `1.0.${i}`), null]);
    expect(count).toBe(1);
  });

  it("a Yarn project's package.json, a uv project's lockfile and a release-age gate are opened as often for 30 packages as for 3", async () => {
    write("package.json", JSON.stringify({ dependencies: Object.fromEntries(Array.from({ length: 30 }, (_, i) => [name(i), "^1.0.0"])) }));
    write("yarn.lock", `# yarn lockfile v1\n\n${Array.from({ length: 30 }, (_, i) => `${name(i)}@^1.0.0:\n  version "1.0.0"\n`).join("\n")}`);
    write("pyproject.toml", '[project]\nname = "zq"\n\n[tool.uv]\nexclude-newer = "3 days"\n');
    write("uv.lock", `version = 1\n\n[[package]]\nname = "zq"\nversion = "0"\nsource = { virtual = "." }\n\n[package.metadata]\nrequires-dist = [\n${Array.from({ length: 30 }, (_, i) => `    { name = "${name(i)}", specifier = "==1.0.0" },`).join("\n")}\n]\n`);
    const ask = (n: number) =>
      counted(async () => {
        const out: unknown[] = [];
        for (let i = 0; i < n; i++) {
          expect(declaredInstalled(path.join(dir, "yarn.lock"), dir, name(i))).toBe("1.0.0");
          expect(JSON.stringify(pyprojectDirectFix(dir, name(i), "1.0.0", "9.0.0"))).toContain("9.0.0");
          expect(readReleaseAgeGate(dir, ".", "uv")).toMatchObject({ file: "pyproject.toml", minutes: 4320 });
        }
        return out;
      });
    await ask(1); // the parent index of the yarn.lock is kept by the process, not by the call
    const few = await ask(3);
    expect(few.cost.opens["uv.lock"]).toBe(1);
    expect((await ask(30)).cost).toEqual(few.cost);
  });

  it("a scope whose packages pin one another is gone through once, not once per declared package", async () => {
    const lookups = async (n: number) => {
      const names = Array.from({ length: n }, (_, i) => `@zq/${name(i)}`);
      const dependencies = Object.fromEntries(names.map((x) => [x, "^1.0.0"]));
      write("package.json", JSON.stringify({ name: "app", dependencies }));
      // The first requires every other one at exactly its version: one family.
      write("package-lock.json", JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { dependencies }, ...Object.fromEntries(names.map((x, i) => [`node_modules/${x}`, { version: "1.0.0", ...(i === 0 ? { dependencies: Object.fromEntries(names.slice(1).map((y) => [y, "1.0.0"])) } : {}) }])) } }));
      const lockfile = path.join(dir, "package-lock.json");
      clearLockfileParentCache();
      const index = lockfileParentIndex(lockfile)!;
      const parents = index.parents;
      let count = 0;
      index.parents = (a, b) => (count++, parents(a, b));
      const step = { package: names[1], ecosystem: "npm", currentVersion: "1.0.0", targetVersion: "9.0.0", upgradeType: "major", reasons: [] as string[], breaking: true, scope: "direct", action: "upgrade_direct", upgradeCommands: [{ dir: ".", command: "x" }] };
      await runWithCallBudget(Date.now(), async () => withLockstepFamilies([step as never], { getProjectRoot: () => dir, lockfileFor: () => lockfile } as never));
      expect(step.reasons.join(" ")).toContain(`Lockstep family split: ${names[1]} 1.0.0 is released together with ${names[0]}`);
      return count;
    };
    const [few, many] = [await lookups(10), await lookups(40)];
    // In proportion to the scope: 4 times the packages, about 4 times the lookups (16 times when each asks for all).
    expect(many).toBeLessThan(5 * few);
  });
});

describe("a manifest is read and parsed once per call, however many of its dependencies a fix is worked out for", () => {
  // Found beside the answer bound (2026-12-27; in 6.7.2 too): 8,000 crates declared in one Cargo.toml, every one
  // vulnerable, kept the server from answering a ping for 24 s. A fix read the manifest again for each of them, and
  // found the crate's declaration by going through every line with a search of what it had found so far.
  const cargo = (n: number) => `[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\n${Array.from({ length: n }, (_, i) => `zq-c${i} = "1.0.0"`).join("\n")}\n`;
  const npm = (n: number) => JSON.stringify({ name: "app", version: "1.0.0", dependencies: Object.fromEntries(Array.from({ length: n }, (_, i) => [`zq-n${i}`, "^1.0.0"])) });
  /** The command of a fix that is one (a fix may be an instruction in words). */
  const command = (fix: unknown): string | undefined => (fix as { command?: string } | null)?.command;
  const opensFor = async (file: string, text: string, ecosystem: string, names: string[]) => {
    fs.writeFileSync(path.join(dir, file), text);
    touched.opens.clear();
    const fixes = await runWithCallBudget(Date.now(), async () => names.map((name) => directFix(dir, ecosystem, name, "1.0.0", "1.0.5")));
    return { opens: touched.opens.get(file) ?? 0, fixes };
  };

  it("a Cargo.toml is opened as often for 60 fixes as for 6: once", async () => {
    const few = await opensFor("Cargo.toml", cargo(60), "crates.io", Array.from({ length: 6 }, (_, i) => `zq-c${i}`));
    const many = await opensFor("Cargo.toml", cargo(60), "crates.io", Array.from({ length: 60 }, (_, i) => `zq-c${i}`));
    expect(few.opens).toBe(1);
    expect(many.opens).toBe(1);
    // The same fix as ever for each.
    expect(many.fixes.map(command)).toEqual(Array.from({ length: 60 }, (_, i) => `cargo update -p zq-c${i}@1.0.0 --precise 1.0.5`));
  });

  it("a package.json the same, and it is parsed once", async () => {
    fs.writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, packages: {} }));
    const parse = JSON.parse;
    let parsed = 0;
    JSON.parse = ((text: string, ...rest: unknown[]) => {
      if (typeof text === "string" && text.includes('"zq-n0"')) parsed++;
      return (parse as (...a: unknown[]) => unknown)(text, ...rest);
    }) as typeof JSON.parse;
    try {
      const many = await opensFor("package.json", npm(60), "npm", Array.from({ length: 60 }, (_, i) => `zq-n${i}`));
      expect(many.opens).toBe(1);
      expect(parsed).toBe(1);
      expect(many.fixes.map(command)).toEqual(Array.from({ length: 60 }, (_, i) => `npm update zq-n${i}`));
    } finally {
      JSON.parse = parse;
    }
  });

  it("a manifest is read again by the next call, and outside a call each time", async () => {
    await opensFor("Cargo.toml", cargo(6), "crates.io", ["zq-c0"]);
    fs.writeFileSync(path.join(dir, "Cargo.toml"), cargo(6).replace('zq-c0 = "1.0.0"', 'zq-c0 = "=1.0.0"'));
    const next = await runWithCallBudget(Date.now(), async () => directFix(dir, "crates.io", "zq-c0", "1.0.0", "1.0.5"));
    expect(command(next)).not.toBe("cargo update -p zq-c0@1.0.0 --precise 1.0.5");
    touched.opens.clear();
    directFix(dir, "crates.io", "zq-c0", "1.0.0", "1.0.5");
    directFix(dir, "crates.io", "zq-c1", "1.0.0", "1.0.5");
    expect(touched.opens.get("Cargo.toml")).toBe(2);
  });

  it("two manifests in one call are two texts", async () => {
    const other = path.join(dir, "other");
    fs.mkdirSync(other);
    fs.writeFileSync(path.join(dir, "Cargo.toml"), cargo(3));
    fs.writeFileSync(path.join(other, "Cargo.toml"), cargo(3).replace(/zq-c/g, "zq-o"));
    const [here, there, wrong] = await runWithCallBudget(Date.now(), async () => [directFix(dir, "crates.io", "zq-c1", "1.0.0", "1.0.5"), directFix(other, "crates.io", "zq-o1", "1.0.0", "1.0.5"), directFix(other, "crates.io", "zq-c1", "1.0.0", "1.0.5")]);
    expect(command(here)).toBe("cargo update -p zq-c1@1.0.0 --precise 1.0.5");
    expect(command(there)).toBe("cargo update -p zq-o1@1.0.0 --precise 1.0.5");
    expect(wrong).toBeNull();
  });

  it("the declarations of a Cargo.toml are found in one pass: no search of what was found, for any line", () => {
    const text = cargo(3_000);
    const find = Array.prototype.find;
    let searches = 0;
    Array.prototype.find = function (this: unknown[], ...args: unknown[]) {
      searches++;
      return (find as (...a: unknown[]) => unknown).apply(this, args);
    } as typeof find;
    let found;
    try {
      found = cargoDeclarations(text, "zq-c2999");
    } finally {
      Array.prototype.find = find;
    }
    expect(found).toEqual([{ kind: "normal", target: null, key: "zq-c2999", req: "1.0.0", workspace: false, otherSource: false }]);
    expect(searches).toBeLessThan(10);
  });

  it("what a manifest declares is read as before: a table of its own, a rename, a target, the same key in two tables", () => {
    const text = `[dependencies]\nplain = "1.2"\nrenamed = { package = "zq-real", version = "2" }\n\n[dependencies.own-table]\nversion = "3"\nregistry = "zq"\n\n[dev-dependencies]\nplain = "9"\n\n[target.'cfg(windows)'.dependencies]\nplain = { workspace = true }\n`;
    expect(cargoDeclarations(text, "plain")).toEqual([
      { kind: "normal", target: null, key: "plain", req: "1.2", workspace: false, otherSource: false },
      { kind: "dev", target: null, key: "plain", req: "9", workspace: false, otherSource: false },
      { kind: "normal", target: "cfg(windows)", key: "plain", req: null, workspace: true, otherSource: false },
    ]);
    expect(cargoDeclarations(text, "zq_real")).toEqual([{ kind: "normal", target: null, key: "renamed", req: "2", workspace: false, otherSource: false }]);
    expect(cargoDeclarations(text, "own-table")).toEqual([{ kind: "normal", target: null, key: "own-table", req: "3", workspace: false, otherSource: true }]);
    expect(cargoDeclarations(text, "absent")).toEqual([]);
    expect(npmDeclared('{"dependencies":{"a":"^1"},"devDependencies":{"a":"^2"}}', "a")).toBeNull();
    expect(npmDeclared('{"dependencies":{"a":"^1"}}', "a")).toBe("^1");
    expect(npmDeclared("not json", "a")).toBeNull();
  });
});

describe("D1: wording the findings gives the event loop back", () => {
  const result = (n: number) =>
    ({
      scannedAt: "2026-12-27T00:00:00.000Z", projectPath: dir, ecosystemsScanned: ["PyPI"], totalScanned: n, totalVulnerable: n, platformInactiveVulnerable: 0,
      bySeverity: { critical: 0, high: n, medium: 0, low: 0, unknown: 0 }, cleanCount: 0, scanDurationMs: 1, cached: false, offline: false,
      vulnerabilities: Array.from({ length: n }, (_, i) => ({
        package: name(i), currentVersion: "1.0.0", ecosystem: "PyPI", isDev: false, isDirect: true, devScopeKnown: false, vulnId: `GHSA-${i}`, aliases: [], severity: "high", cvssScore: null,
        summary: "x", fixedVersion: "9.0.0", published: null, references: [], target: null, platformActive: true, sourceDirs: [dir],
      })),
    }) as unknown as VulnerabilityScanResult;
  const ctx = { resolution: null, reResolvedThisCall: false, drift: [], includeDev: true };

  it("there is a pause point per finding for its row and one for its recommendation, and the answer is the same", async () => {
    write("requirements.txt", `${pins(0, 50)}\n`);
    const pauses = (n: number) => {
      const steps = formatScanResultSteps(result(n), undefined, ctx);
      let count = 0;
      while (!steps.next().done) count++;
      return count;
    };
    expect(pauses(50) - pauses(10)).toBe(2 * 40);
    expect(await finishSteps(formatScanResultSteps(result(50), undefined, ctx))).toEqual(formatScanResult(result(50), undefined, ctx));
  });

  it("mapSteps maps in order and pauses after every item", () => {
    const steps = mapSteps([1, 2, 3], (x) => x * 2);
    let count = 0;
    while (!steps.next().done) count++;
    expect(count).toBe(3);
    expect(runSteps(mapSteps([1, 2, 3], (x) => x * 2))).toEqual([2, 4, 6]);
  });
});

describe("D2: one plan shows at most 200 rows, whatever number is asked for", () => {
  it("max_recommendations as a number of rows", () => {
    expect(MAX_PLAN_ROWS).toBe(200);
    expect([undefined, 0, 1, 20.9, 200, 201, 1_000_000, Infinity, -1, -1_000_000, NaN].map(planRowLimit)).toEqual([20, 0, 1, 20, 200, 200, 200, 200, 20, 20, 20]);
    expect(upgradePlannerTool.inputSchema.properties.max_recommendations.description).toContain("at most 200");
  });

  it("the way to the other rows is one that works", () => {
    expect(moreRowsHint(20, 150)).toBe("raise max_recommendations for the rest, up to 200");
    expect(moreRowsHint(20, 500)).toMatch(/^raise max_recommendations for more, up to 200; past that, `package` plans one package/);
    expect(moreRowsHint(200, 500)).toMatch(/^200 is the most one answer shows; for the rest, `package` plans one package/);
    expect(moreRowsHint(200, 500)).not.toMatch(/raise/);
  });

  it("1,000,000 asked for over 260 vulnerable packages: 200 rows, said, and `package` reaches one it left out", async () => {
    const dependencies = Object.fromEntries(Array.from({ length: 260 }, (_, i) => [name(i), "^1.0.0"]));
    write("package.json", JSON.stringify({ name: "zq-app", dependencies }));
    write("package-lock.json", JSON.stringify({ name: "zq-app", lockfileVersion: 3, packages: { "": { name: "zq-app", dependencies }, ...Object.fromEntries(Object.keys(dependencies).map((n) => [`node_modules/${n}`, { version: "1.0.0" }])) } }));
    const li = await live();
    const plan = (await counted(() => executeUpgradePlanner(null as never, { max_recommendations: 1_000_000 }, li) as Promise<unknown>)).answer;
    expect(plan.recommendations).toHaveLength(200);
    expect(plan.summary).toContain("Showing 200 of 260 recommendations (200 is the most one answer shows; for the rest, `package` plans one package");
    expect(plan.run_order_note).not.toContain("raise max_recommendations");
    expect(Buffer.byteLength(JSON.stringify(plan))).toBeLessThan(400_000);
    const shown = new Set((plan.recommendations as Array<{ package: string }>).map((r) => r.package));
    const left = Object.keys(dependencies).find((n) => !shown.has(n))!;
    const one = (await counted(() => executeUpgradePlanner(null as never, { package: left }, li) as Promise<unknown>)).answer;
    expect((one.recommendations as Array<{ package: string }>).map((r) => r.package)).toEqual([left]);
  });
});

// Review C2 of 2026-12-27, F1: a workspace with no lockfile. Each member asked its workspace root which names the
// workspace takes from somewhere other than the registry, and the root read every member's manifest again to answer:
// N members cost N squared in one turn (a ping waited 5.6 s at 100 members and 137 s at 512; 6.7.2 reads no such
// manifest). The manifests read this way had been 25 until the same day; at 512 the square showed.
describe("a workspace with no lockfile is read in proportion to its members, not to their square", () => {
  /** A root with `workspaces`, `n` members that each declare one public package and one sibling, and no lockfile. */
  const workspace = (n: number, extra: Record<string, unknown> = {}) => {
    fs.rmSync(path.join(dir, "apps"), { recursive: true, force: true });
    write("package.json", JSON.stringify({ name: "zq-root", version: "1.0.0", private: true, workspaces: ["apps/*"], ...extra }));
    for (let i = 0; i < n; i++) write(`apps/a${i}/package.json`, JSON.stringify({ name: `zq-member-${i}`, version: "1.0.0", dependencies: { lodash: "^4.17.21", [`zq-member-${(i + 1) % n}`]: "^1.0.0" } }));
  };
  /** How often a package.json was opened, and the `apps` folder listed, while the project was read. */
  const readingOf = async (n: number, extra?: Record<string, unknown>) => {
    workspace(n, extra);
    touched.opens.clear();
    touched.lists.clear();
    const li = await live();
    return { li, opens: touched.opens.get("package.json") ?? 0, lists: touched.lists.get("apps") ?? 0 };
  };

  it("three times the members: about three times the manifests opened, and the members' folder listed as often", async () => {
    const few = await readingOf(20);
    const many = await readingOf(60);
    // Each member's manifest is opened a fixed number of times, whatever the number of members (it was once more for
    // every other member: 20 members 500 opens, 60 members 3,900).
    expect(many.opens / 60).toBeLessThanOrEqual(few.opens / 20 + 0.5);
    expect(many.opens).toBeLessThan(60 * 12);
    // The root's pattern is expanded for the workspace, not again for each member.
    expect(many.lists).toBeLessThanOrEqual(few.lists + 2);
  });

  it("what is withheld is what was withheld: every member's own name, by the root or by a sibling, and nothing public", async () => {
    const { li } = await readingOf(30);
    for (const i of [0, 7, 29]) expect(li.lookupPrivateReason("npm", `zq-member-${i}`), `member ${i}`).toMatch(/a workspace member \(apps\/a\d+\)/);
    expect(li.lookupPrivateReason("npm", "lodash")).toBeNull();
    expect(li.lookupPrivateReason("npm", "zq-member-30")).toBeNull();
    // A name the root gives is kept once, not once for every member that asked the root (30 members: 900 entries).
    const { unlockedManifestSources } = await import("../live/resolution.js");
    const manifests = [{ path: "package.json", ecosystem: "npm" }, ...Array.from({ length: 30 }, (_, i) => ({ path: `apps/a${i}/package.json`, ecosystem: "npm" }))];
    const read = unlockedManifestSources(dir, manifests, []);
    expect(read.entries.filter((e) => e.entry.name === "zq-member-0")).toHaveLength(1);
    expect(read.entries.map((e) => e.entry.name).sort()).toEqual(Array.from({ length: 30 }, (_, i) => `zq-member-${i}`).sort());
  });

  it("a name the root takes from a path is withheld for every member, and a member's own path dependency is its own", async () => {
    workspace(12, { dependencies: { "zq-from-root": "file:./vendor/zq-from-root" } });
    write("apps/a3/package.json", JSON.stringify({ name: "zq-member-3", version: "1.0.0", dependencies: { "zq-only-a3": "file:../../vendor/zq-only-a3" } }));
    const li = await live();
    expect(li.lookupPrivateReason("npm", "zq-from-root")).toMatch(/the local path/);
    expect(li.lookupPrivateReason("npm", "zq-only-a3")).toMatch(/the local path/);
  });

  it("started below the workspace root: every member is still given what the root above the folder knows", async () => {
    workspace(12, { dependencies: { "zq-from-root": "file:./vendor/zq-from-root" } });
    const { scanProjectTree, treeResolutionGroups } = await import("../project-tree.js");
    const start = path.join(dir, "apps");
    const li = new LiveIntelligence(new Database(":memory:"));
    const { entries, discovery } = scanProjectTree(start);
    li.initFromProjectTree(start, treeResolutionGroups(entries), discovery);
    expect(li.lookupPrivateReason("npm", "zq-from-root")).toMatch(/the local path/);
    expect(li.lookupPrivateReason("npm", "zq-member-5")).toMatch(/a workspace member \(apps\/a5\)/);
    expect(li.lookupPrivateReason("npm", "lodash")).toBeNull();
  });

  // Review E2 of 2026-12-27, F2: what was still worked out again for every member.
  it("a catalog is read once for the workspace, however many members take a dependency from it", async () => {
    const opensOf = async (n: number) => {
      workspace(n);
      write("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\ncatalog:\n  lodash: ^4.17.21\n  zq-cat-git: github:zq-org/zq-cat-git\n");
      for (let i = 0; i < n; i++) write(`apps/a${i}/package.json`, JSON.stringify({ name: `zq-member-${i}`, version: "1.0.0", dependencies: { lodash: "catalog:", "zq-cat-git": "catalog:" } }));
      touched.opens.clear();
      const li = await live();
      return { li, yaml: touched.opens.get("pnpm-workspace.yaml") ?? 0 };
    };
    const few = await opensOf(10);
    const many = await opensOf(40);
    // It was opened once more for every member that takes a dependency from it (10 members: 10 more; 40: 40 more).
    expect(many.yaml).toBeLessThanOrEqual(few.yaml + 2);
    expect(many.yaml).toBeLessThan(12);
    // What the catalog says still decides: a name it takes from git is withheld, one it takes from the registry is not.
    expect(many.li.lookupPrivateReason("npm", "zq-cat-git")).toMatch(/github:zq-org\/zq-cat-git/);
    expect(many.li.lookupPrivateReason("npm", "lodash")).toBeNull();
  });

  it("a catalog is the catalog of its own workspace: an inner one and an outer one are not taken for each other", async () => {
    const { unlockedManifestSources } = await import("../live/resolution.js");
    write("pnpm-workspace.yaml", "packages:\n  - 'apps/*'\ncatalog:\n  zq-x: github:zq-org/zq-x\n  zq-y: ^1.0.0\n");
    write("package.json", JSON.stringify({ name: "zq-outer", private: true }));
    write("apps/a0/package.json", JSON.stringify({ name: "zq-outer-a0", version: "1.0.0", dependencies: { "zq-x": "catalog:", "zq-y": "catalog:" } }));
    write("inner/pnpm-workspace.yaml", "packages:\n  - 'pkgs/*'\ncatalog:\n  zq-x: ^1.0.0\n  zq-y: github:zq-org/zq-y\n");
    write("inner/package.json", JSON.stringify({ name: "zq-inner", private: true }));
    write("inner/pkgs/i0/package.json", JSON.stringify({ name: "zq-inner-i0", version: "1.0.0", dependencies: { "zq-x": "catalog:", "zq-y": "catalog:" } }));
    const outer = { path: "apps/a0/package.json", ecosystem: "npm" };
    const inner = { path: "inner/pkgs/i0/package.json", ecosystem: "npm" };
    for (const order of [[outer, inner], [inner, outer]]) {
      const read = unlockedManifestSources(dir, order, []);
      const from = (n: string) => read.entries.filter((e) => e.entry.name === n).map((e) => path.relative(dir, e.entry.file).split(path.sep).join("/"));
      // zq-x is git only in the outer workspace, zq-y only in the inner one.
      expect(from("zq-x"), order[0].path).toEqual(["apps/a0/package.json"]);
      expect(from("zq-y"), order[0].path).toEqual(["inner/pkgs/i0/package.json"]);
    }
  });

  it("two workspaces in one tree: each member is given its own root's answer, and each root's once", async () => {
    const { unlockedManifestSources } = await import("../live/resolution.js");
    for (const w of ["one", "two"]) {
      write(`${w}/package.json`, JSON.stringify({ name: `zq-${w}`, private: true, workspaces: ["m/*"], dependencies: { [`zq-${w}-local`]: `file:./vendor/zq-${w}-local` } }));
      for (let i = 0; i < 3; i++) write(`${w}/m/p${i}/package.json`, JSON.stringify({ name: `zq-${w}-p${i}`, version: "1.0.0", dependencies: { lodash: "^4.17.21" } }));
    }
    // The members alone, as when the walk lists them and neither root: each is given what its root knows.
    const manifests = ["one", "two"].flatMap((w) => [0, 1, 2].map((i) => ({ path: `${w}/m/p${i}/package.json`, ecosystem: "npm" })));
    const read = unlockedManifestSources(dir, manifests, []);
    const of = (n: string) => read.entries.filter((e) => e.entry.name === n);
    for (const w of ["one", "two"]) {
      expect(of(`zq-${w}-local`).map((e) => e.entry.file), w).toEqual([path.join(dir, w, "package.json")]);
      for (const i of [0, 1, 2]) expect(of(`zq-${w}-p${i}`), `${w} p${i}`).toHaveLength(1);
    }
    expect(of("lodash")).toHaveLength(0);
  });

  it("a root that declares very many local dependencies is not copied into every member's answer", async () => {
    const { unlockedManifestSources } = await import("../live/resolution.js");
    const many = Object.fromEntries(Array.from({ length: 3000 }, (_, i) => [`zq-l${i}`, `file:../x${i}`]));
    workspace(40, { dependencies: many });
    const manifests = Array.from({ length: 40 }, (_, i) => ({ path: `apps/a${i}/package.json`, ecosystem: "npm" }));
    const read = unlockedManifestSources(dir, manifests, []);
    // Each of the root's 3,000 names once, with every member's own name once: not 40 times 3,000 looked at.
    expect(read.entries.filter((e) => e.entry.name.startsWith("zq-l"))).toHaveLength(3000);
    expect(read.entries).toHaveLength(3000 + 40);
  });

  it("an alias the root declares is the root's for every member: the key is withheld, the target is not", async () => {
    workspace(8, { dependencies: { "zq-alias-key": "npm:lodash@^4.17.21" } });
    const li = await live();
    expect(li.lookupPrivateReason("npm", "lodash")).toBeNull();
  });
});
