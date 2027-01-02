// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, the MAJOR (2026-12-21): bounded work. The rules are read synchronously before any tool answers,
 * and three scans of the last round were superlinear: the net's URL pattern (registry-spellings.ts URL_TOKEN,
 * requirements-lines.ts URL_WORD) quadratic in a line's length (a 50 KB `.npmrc` line: 28 ms in 6.7.2, 5.2 s
 * on b0d01ff; 1 MB about half an hour), the YAML reader's `below()` cubic on an indentation staircase (2,000
 * lines: 28 ms in 6.7.2, 7.3 s), and the flow reader recursive (10,000 brackets threw). An adversarial sweep
 * of every reader found more (a run of blanks in a TOML header or a pip.ini comment, `${a-` runs in a Yarn
 * value, a long name in a pnpm `${NAME-default}`, a `-i -i -i` line that threw an exception per value) and
 * a `.yarnrc.yml` line `a: [}` that never finished at all (6.7.2 too).
 *
 * 1. Generated inputs: about 1 MB of each adversarial shape through every reader, each under the budget
 *    (FOURDA_COST_BUDGET_MS, 1000 ms by default so a loaded CI runner does not flake; the fix round measured
 *    them all under 250 ms on its machine with FOURDA_COST_BUDGET_MS=250).
 * 2. Hard bounds (config-limits.ts): a file over 4 MB, a line over 256 KB, nesting deeper than 32, a chain of
 *    named files longer than 8: the file is not read further, the ecosystem it governs is not public, and the
 *    reason says which bound. Just inside each bound the file is read as before.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { BOUND_WORDS, configTextBound, MAX_CONFIG_BYTES, MAX_CONFIG_CHAIN, MAX_CONFIG_LINE, MAX_CONFIG_NESTING } from "../live/config-limits.js";
import { readRuleFile } from "../live/text-file.js";
import { npmConfigFile, npmConfigFilePrivate, pipConfigIndexes, pnpmWorkspaceRegistries, PrivatePackageRules } from "../live/private-packages.js";
import { cargoConfigFacts, cargoConfigPrivate, pipfilePrivate, pythonTomlSettings } from "../live/private-configs.js";
import { requirementsIndexNet } from "../live/requirements-lines.js";
import { contentIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { hostOf } from "../live/private-hosts.js";
import { judgeRegistry, judgingWithin, NPMRC_READERS } from "../live/registry-env.js";

const BUDGET = Number(process.env.FOURDA_COST_BUDGET_MS ?? 1000);
const MB = 1024 * 1024;
const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-bounds-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

/** The best of two runs (the first may pay for a garbage collection the shape before left). */
const ms = (f: () => unknown): number => {
  let best = Infinity;
  for (let i = 0; i < 2; i++) {
    const t0 = performance.now();
    f();
    best = Math.min(best, performance.now() - t0);
  }
  return best;
};

/** About 1 MB of `unit`, as lines just inside the line bound, each after `prefix`. */
const lines = (unit: string, prefix = ""): string => {
  const line = prefix + unit.repeat(Math.floor((MAX_CONFIG_LINE - 64 - prefix.length) / unit.length));
  return `${Array.from({ length: Math.ceil(MB / line.length) }, () => line).join("\n")}\n`;
};
/** About 1 MB of short lines. */
const many = (line: string): string => line.repeat(Math.ceil(MB / line.length));

const SHAPES: Array<[string, string]> = [
  ["letters", lines("a")],
  ["blanks", lines(" ")],
  ["blanks after a key", lines(" ", "registry=")],
  ["backslashes", lines("\\")],
  ["escaped quotes", lines('\\"', 'a = "')],
  ["unclosed quotes", lines('"')],
  ["scheme runs", lines("ab+.-")],
  ["`://` runs", lines("a://")],
  ["`${a-` runs (Yarn defaults)", lines("${a-", "npmRegistryServer: ")],
  ["`${` runs", lines("${")],
  ["`-i` runs", lines("-i ")],
  ["`--index-url` runs", lines("--index-url ")],
  ["`publish` words", lines("publishx")],
  ["`[` runs", lines("[", "a = ")],
  ["`{a: ` runs", lines("{a: ", "a: ")],
  ["`# ;` comment runs", lines(" ;", "index-url = x")],
  ["a TOML header full of blanks", `[a${" ".repeat(MAX_CONFIG_LINE - 64)}b]\n`.repeat(3)],
  ["an indentation staircase", `${Array.from({ length: 1400 }, (_, i) => `${" ".repeat(i)}k${i}: v`).join("\n")}\n`],
  ["a staircase of maps", `${Array.from({ length: MAX_CONFIG_NESTING }, (_, i) => `${" ".repeat(i)}k${i}:`).join("\n")}\n${many("x: y\n")}`],
  ["many keys", many("k: v\n")],
  ["many ini lines", many("registry=https://registry.npmjs.org/\n")],
  ["a block scalar", `a: |\n${many("  x\n")}`],
  ["an open TOML array", `a = [\n${many('"x",\n')}`],
  ["arrays of tables", many('[[tool.uv.index]]\nurl = "https://download.pytorch.org/whl/cpu"\nexplicit = true\n')],
  ["blank lines", "\n".repeat(MB)],
  ["Python line ends", lines("\u2028")],
];

const READERS: Array<[string, (text: string) => unknown]> = [
  [".npmrc", (t) => npmConfigFile("npmrc", t, {})],
  [".yarnrc.yml", (t) => npmConfigFile("yarnrc", t, {})],
  ["Yarn 1 .yarnrc", (t) => npmConfigFile("yarn1", t, {})],
  ["bunfig.toml", (t) => npmConfigFile("bunfig", t, {})],
  ["pnpm-workspace.yaml", (t) => pnpmWorkspaceRegistries(t)],
  ["pip.ini", (t) => pipConfigIndexes(t)],
  ["pyproject.toml", (t) => pythonTomlSettings(t, "pyproject")],
  ["uv.toml", (t) => pythonTomlSettings(t, "uv.toml")],
  ["Pipfile", (t) => pipfilePrivate(t)],
  [".cargo/config.toml", (t) => cargoConfigFacts(t)],
  ["requirements net", (t) => requirementsIndexNet(t)],
  ["requirements options", (t) => contentIndexOptions(t)],
];

describe(`review 8: about 1 MB of every adversarial shape, through every reader, in under ${BUDGET} ms`, () => {
  for (const [reader, read] of READERS) {
    it(reader, () => {
      const slow: string[] = [];
      for (const [shape, text] of SHAPES) {
        let took = 0;
        expect(() => (took = ms(() => read(text))), `${reader}: ${shape}`).not.toThrow();
        if (took >= BUDGET) slow.push(`${shape}: ${took.toFixed(0)} ms`);
      }
      expect(slow).toEqual([]);
    }, 120_000);
  }

  // Review 9, F4: the readers above were fast on this shape, but the rules read judges every `registry=` value it
  // finds (the default, each repeated one as a net candidate, each scope twice) and parsed each as a URL several
  // times: 1 MB took 1,206 ms (6.7.2: 52 ms). Each read now judges a value once (registry-env.ts judgingWithin).
  it("1 MB of `registry=` and `@scope:registry=` lines through the whole rules read, under the budget; still public", () => {
    const unit = "registry=https://registry.npmjs.org/\n@a:registry=https://registry.npmjs.org/\n";
    const base = path.join(scratch, "f4");
    const dir = path.join(base, "proj");
    const homeDir = path.join(base, "home");
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(homeDir, { recursive: true });
    fs.writeFileSync(path.join(dir, ".npmrc"), unit.repeat(Math.floor((MB - 4096) / unit.length)));
    const env = { HOME: homeDir, USERPROFILE: homeDir, APPDATA: path.join(homeDir, "AppData", "Roaming"), LOCALAPPDATA: path.join(homeDir, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(base, "none"), ProgramData: path.join(base, "pd"), CARGO_HOME: path.join(homeDir, ".cargo"), GOENV: "off", UV_NO_CONFIG: "1" };
    let rules: PrivatePackageRules | undefined;
    const registryMs = ms(() => (rules = PrivatePackageRules.read([dir], env)));
    expect(registryMs).toBeLessThan(BUDGET);
    expect(rules?.ecosystemWide("npm", dir, false)).toBeNull();
    expect(rules?.privateScopeFile("@a")).toBeNull();
    // Whatever the machine: no slower than a few times a megabyte of lines with no registry value in them (before the
    // fix about nine times, 1,206 ms against 126 ms on the review's machine).
    const other = path.join(base, "other");
    fs.mkdirSync(other, { recursive: true });
    const otherUnit = "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nfund=false\nsave-exact=true\n";
    fs.writeFileSync(path.join(other, ".npmrc"), otherUnit.repeat(Math.floor((MB - 4096) / otherUnit.length)));
    // The two in turn, and the best of each: a burst of other work on the machine then falls on both. Measured with the
    // best of two each, one after the other: 1.4 times apart on a quiet Windows machine and 6.7 to 7.3 times with every
    // value judged again; 4.03 times once on GitHub's macOS runner (275.5 ms against 68.3 ms, 2026-12-29), where the
    // bound was four times and the row failed. Whether that was the runner's own ratio or other work is not known,
    // so the bound is five times: above the one, below the other.
    let registryBest = registryMs;
    let otherBest = Infinity;
    for (let turn = 0; turn < 3; turn++) {
      otherBest = Math.min(otherBest, ms(() => PrivatePackageRules.read([other], env)));
      if (turn < 2) registryBest = Math.min(registryBest, ms(() => PrivatePackageRules.read([dir], env)));
    }
    expect(registryBest).toBeLessThan(Math.max(5 * otherBest, 150));
  });
});

describe("review 9, F4: a value judged once per read is judged by that read's environment only", () => {
  it("a private value after a megabyte of public ones is private; the same value repeated stays private", () => {
    const unit = "registry=https://registry.npmjs.org/\n";
    const text = `${unit.repeat(Math.floor((MB - 4096) / unit.length))}@zqco:registry=https://npm.zqcorp.dev/\n@zqco2:registry=https://npm.zqcorp.dev/\nregistry=https://npm.zqcorp.dev/\n`;
    const { rules, dir } = rulesFor({ ".npmrc": text });
    expect(rules.privateScopeFile("@zqco")).not.toBeNull();
    expect(rules.privateScopeFile("@zqco2")).not.toBeNull();
    expect(rules.ecosystemWide("npm", dir, false)).toMatch(/npm\.zqcorp\.dev/);
  });

  it("`registry=${ZQ_REG}` read twice with ZQ_REG changed between the reads: each read judges it by its own environment", () => {
    const { dir } = rulesFor({ ".npmrc": "registry=${ZQ_REG}\n@zqco:registry=${ZQ_REG}\n" });
    const home = path.join(path.dirname(dir), "home");
    const env = (reg: string) => ({ HOME: home, USERPROFILE: home, APPDATA: path.join(home, "a"), LOCALAPPDATA: path.join(home, "l"), XDG_CONFIG_DIRS: path.join(home, "none"), GOENV: "off", UV_NO_CONFIG: "1", ZQ_REG: reg });
    const first = PrivatePackageRules.read([dir], env("https://registry.npmjs.org/"));
    expect(first.ecosystemWide("npm", dir, false)).toBeNull();
    expect(first.privateScopeFile("@zqco")).toBeNull();
    const second = PrivatePackageRules.read([dir], env("https://npm.zqcorp.dev/"));
    // Judged private by the second read's own value; shown as written (audit 2026-12-22, S4: never the host it holds).
    expect(second.ecosystemWide("npm", dir, false)).toMatch(/^npm installs it from \$\{ZQ_REG\} \(.*ZQ_REG was read from this server's environment\)/);
    expect(second.ecosystemWide("npm", dir, false)).not.toMatch(/zqcorp/);
    expect(second.privateScopeFile("@zqco")).not.toBeNull();
  });
});

describe("review 8: bounds on the rest", () => {
  it("pnpm-workspace.yaml: a 1,200-level staircase under `registries` is read in under the budget (each level walks its lines once, to 32)", () => {
    const text = `registries:\n${Array.from({ length: 1200 }, (_, i) => `${" ".repeat(i + 1)}k${i}:`).join("\n")}\n`;
    let got: ReturnType<typeof pnpmWorkspaceRegistries> | undefined;
    expect(ms(() => (got = pnpmWorkspaceRegistries(text)))).toBeLessThan(BUDGET);
    expect(got?.unread).toBeDefined();
  });

  it("pnpm-workspace.yaml: a registry's field nested past the bound makes the file unread; nested inside it, the file is read (the nesting bound, by what it answers)", () => {
    // The time budget above is an absolute time (the mutant that removes the bound survived it on a fast CI runner), and
    // a test that a 2,600-level staircase does not overflow the stack held without the bound wherever the stack is deep
    // enough (on Linux the reader walked all 2,600 levels in 12 s: the mutant survived again, mutation run 50762859615,
    // 2026-12-21; that test is gone). What the bound ANSWERS does not depend on the machine: a URL-keyed registry
    // may carry fields of its own, read as a map; nested deeper than the bound that map is not read, and the reader
    // fails closed; without the bound it is read as any other field, and the file counts as read.
    const stair = (levels: number) => Array.from({ length: levels }, (_, i) => `${" ".repeat(4 + i)}k${i}:`).join("\n");
    const file = (levels: number) => `registries:\n  "@zqs": https://npm.zqcorp.dev/\n  "https://npm.zqdeep.dev/":\n${stair(levels)}\n`;
    const shallow = pnpmWorkspaceRegistries(file(5));
    expect(shallow.unread).toBeUndefined();
    expect(shallow.scopes).toEqual(["@zqs"]);
    const deep = pnpmWorkspaceRegistries(file(40));
    expect(deep.unread).toEqual({ url: "https://npm.zqcorp.dev/" });
  });

  it("a `.yarnrc.yml` line `a: [}` is read, and does not loop for ever (6.7.2 never returned)", () => {
    expect(npmConfigFile("yarnrc", "a: [}\n", {}).unread).toBeNull();
    expect(npmConfigFile("yarnrc", "npmRegistryServer: [}, https://npm.zqcorp.dev/]\n", {}).defaults[0]?.values).toEqual([null]);
  });
});

// ---------------------------------------------------------------------------------------------
// The hard bounds: past each, the file is not read and its ecosystem fails closed, the bound named
// ---------------------------------------------------------------------------------------------

let n = 0;
/** Rules for a project folder holding `files`, and a home folder holding `home`. */
function rulesFor(files: Record<string, string>, home: Record<string, string> = {}): { rules: PrivatePackageRules; dir: string; homeDir: string } {
  const base = path.join(scratch, `c${n++}`);
  const dir = path.join(base, "proj");
  const homeDir = path.join(base, "home");
  for (const [root, set] of [[dir, files], [homeDir, home]] as const) {
    fs.mkdirSync(root, { recursive: true });
    for (const [f, t] of Object.entries(set)) {
      fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      fs.writeFileSync(path.join(root, f), t);
    }
  }
  const env = { HOME: homeDir, USERPROFILE: homeDir, APPDATA: path.join(homeDir, "AppData", "Roaming"), LOCALAPPDATA: path.join(homeDir, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(base, "none"), ProgramData: path.join(base, "pd"), CARGO_HOME: path.join(homeDir, ".cargo"), GOENV: "off", UV_NO_CONFIG: "1" };
  return { rules: PrivatePackageRules.read([dir], env), dir, homeDir };
}

describe("review 8: the size bound (4 MB)", () => {
  const big = (line: string) => line.repeat(Math.ceil((MAX_CONFIG_BYTES + 1) / line.length));
  for (const [eco, file, text] of [
    ["npm", ".npmrc", big("cache-min=10\n")],
    ["npm", ".yarnrc.yml", big("enableTelemetry: false\n")],
    ["PyPI", "pyproject.toml", `[project]\nname = "x"\n${big("# a comment line\n")}`],
    ["PyPI", "Pipfile", big("# a comment line\n")],
    ["crates.io", ".cargo/config.toml", big("# a comment line\n")],
  ] as const) {
    it(`${file} over ${MAX_CONFIG_BYTES / MB} MB: not read, ${eco} not public, the bound named`, () => {
      const { rules, dir } = rulesFor({ [file]: text });
      const why = rules.ecosystemWide(eco, dir, false);
      expect(why).toContain(path.join(dir, file));
      expect(why).toContain(BOUND_WORDS.size);
    });
  }
  it("a pip.ini over 4 MB in the home folder: PyPI not public", () => {
    const { rules, dir, homeDir } = rulesFor({}, { "AppData/Roaming/pip/pip.ini": big("# a comment line\n") });
    expect(rules.ecosystemWide("PyPI", dir, false)).toContain(path.join(homeDir, "AppData", "Roaming", "pip", "pip.ini"));
  });
  it("just under it: read as before (public)", () => {
    const { rules, dir } = rulesFor({ ".npmrc": "cache-min=10\n".repeat(Math.floor((MAX_CONFIG_BYTES - 100) / 13)) });
    expect(rules.ecosystemWide("npm", dir, false)).toBeNull();
  });
  it("the text itself past it, given to a reader (not through a file): not read", () => {
    expect(npmConfigFile("npmrc", big("cache-min=10\n"), {}).unread).toBe(BOUND_WORDS.size);
    expect(configTextBound(big("a\n"))).toBe(BOUND_WORDS.size);
  });
  it("a file over the cap is refused before it is read (readRuleFile's limit)", () => {
    const file = path.join(scratch, `big${n++}.npmrc`);
    fs.writeFileSync(file, "x".repeat(64));
    expect(readRuleFile(file, { bytes: 10, words: BOUND_WORDS.size })).toEqual({ state: "unreadable", reason: BOUND_WORDS.size, size: 64 });
    expect(readRuleFile(file, { bytes: 100, words: BOUND_WORDS.size }).state).toBe("read");
  });
});

describe("review 8: the line bound (256 KB)", () => {
  const long = "x".repeat(MAX_CONFIG_LINE + 1);
  for (const [eco, file, text] of [
    ["npm", ".npmrc", `ca=${long}\n`],
    ["npm", "bunfig.toml", `[install]\nca = "${long}"\n`],
    ["npm", "pnpm-workspace.yaml", `packages:\n  - ${long}\n`],
    ["PyPI", "uv.toml", `# ${long}\n`],
    ["crates.io", ".cargo/config.toml", `# ${long}\n`],
  ] as const) {
    it(`${file} with a line over ${MAX_CONFIG_LINE.toLocaleString("en-US")} characters: not read, ${eco} not public`, () => {
      const { rules, dir } = rulesFor({ [file]: text });
      expect(rules.ecosystemWide(eco, dir, false)).toContain(BOUND_WORDS.line);
    });
  }
  it("a CA bundle of a few certificates on one line is far inside it", () => {
    const { rules, dir } = rulesFor({ ".npmrc": `ca="${"-----BEGIN CERTIFICATE-----\\nMIIB".repeat(400)}"\n` });
    expect(rules.ecosystemWide("npm", dir, false)).toBeNull();
  });
});

describe("review 8: the nesting bound (32 levels)", () => {
  const yamlBlock = (depth: number) => `${Array.from({ length: depth }, (_, i) => `${"  ".repeat(i)}k${i}:`).join("\n")}\n${"  ".repeat(depth)}v: x\n`;
  const tomlInline = (depth: number) => `a = ${"{ b = ".repeat(depth)}1${" }".repeat(depth)}\n`;
  it("YAML block maps deeper than 32: not read, npm not public; 32 deep is read", () => {
    expect(npmConfigFile("yarnrc", yamlBlock(MAX_CONFIG_NESTING + 1), {}).unread).toBe(BOUND_WORDS.nesting);
    expect(npmConfigFile("yarnrc", yamlBlock(MAX_CONFIG_NESTING - 1), {}).unread).toBeNull();
    const { rules, dir } = rulesFor({ ".yarnrc.yml": yamlBlock(MAX_CONFIG_NESTING + 1) });
    expect(rules.ecosystemWide("npm", dir, false)).toContain(BOUND_WORDS.nesting);
  });
  it("YAML flow brackets deeper than 32 (the reviewer's 20,000): not read; 32 deep is read", () => {
    expect(npmConfigFile("yarnrc", `a: ${"[".repeat(20_000)}\n`, {}).unread).toBe(BOUND_WORDS.nesting);
    expect(npmConfigFile("yarnrc", `npmScopes: ${"{a: ".repeat(20_000)}\n`, {}).unread).toBe(BOUND_WORDS.nesting);
    expect(npmConfigFile("yarnrc", `a: ${"[".repeat(MAX_CONFIG_NESTING)}${"]".repeat(MAX_CONFIG_NESTING)}\n`, {}).unread).toBeNull();
    expect(npmConfigFilePrivate("yarnrc", `{a: ${"[".repeat(40)}`, {})).toBe(true);
  });
  it("pnpm-workspace.yaml nested past the bound under `registries`: not followed, fails closed", () => {
    const deep = `registries:\n${Array.from({ length: 40 }, (_, i) => `${"  ".repeat(i + 1)}k${i}:`).join("\n")}\n`;
    expect(pnpmWorkspaceRegistries(deep).unread).toBeDefined();
  });
  for (const [eco, file] of [["npm", "bunfig.toml"], ["PyPI", "pyproject.toml"], ["crates.io", ".cargo/config.toml"]] as const) {
    it(`TOML inline tables deeper than 32 in ${file}: not read, ${eco} not public; 30 deep is read`, () => {
      expect(rulesFor({ [file]: tomlInline(MAX_CONFIG_NESTING + 1) }).rules.ecosystemWide(eco, path.join(scratch, `c${n - 1}`, "proj"), false)).toContain(BOUND_WORDS.nesting);
      const { rules, dir } = rulesFor({ [file]: tomlInline(MAX_CONFIG_NESTING - 2) });
      expect(rules.ecosystemWide(eco, dir, false)).toBeNull();
    });
  }
  it("a TOML value that never closes: not read (the rest of the file was swallowed into it)", () => {
    expect(pythonTomlSettings('a = [\n"x",\n[tool.uv]\nindex-url = "https://pypi.zqcorp.dev/simple"\n', "pyproject").unread).toMatch(/value that is not closed/);
  });
});

describe("review 8: the chain bound (8 files deep)", () => {
  it(".npmrc files that name each other with userconfig= past 8 deep: the last is not read, npm not public; 7 deep is followed", () => {
    const chain = (count: number, last: string) => {
      const files: Record<string, string> = {};
      for (let i = 0; i < count; i++) files[`c/${i}.npmrc`] = `userconfig=${path.join("..", "c", `${i + 1}.npmrc`)}\n`;
      files[`c/${count}.npmrc`] = last;
      files[".npmrc"] = `userconfig=${path.join("c", "0.npmrc")}\n`;
      return files;
    };
    const deep = rulesFor(chain(MAX_CONFIG_CHAIN + 1, "cache-min=10\n"));
    expect(deep.rules.ecosystemWide("npm", deep.dir, false)).toContain(BOUND_WORDS.chain);
    const near = rulesFor(chain(MAX_CONFIG_CHAIN - 2, "registry=https://npm.zqcorp.dev/\n"));
    expect(near.rules.ecosystemWide("npm", near.dir, false)).toMatch(/npm installs it from https:\/\/npm\.zqcorp\.dev/);
    const public7 = rulesFor(chain(MAX_CONFIG_CHAIN - 2, "cache-min=10\n"));
    expect(public7.rules.ecosystemWide("npm", public7.dir, false)).toBeNull();
  });
  it("Cargo source replacements past 8 hops (a loop of vendored copies): not followed, crates.io not known", () => {
    const sources = Array.from({ length: 10 }, (_, i) => `[source.s${i}]\ndirectory = "vendor${i}"\nreplace-with = "s${(i + 1) % 10}"\n`).join("");
    const got = cargoConfigPrivate([{ file: "c", content: `[source.crates-io]\nreplace-with = "s0"\n${sources}` }], {}).mirror;
    expect(got?.unread).toBe(true);
    expect(got?.url).toMatch(/more than 8 source replacements/);
    // A real vendoring chain (crates-io -> vendored-sources, a copy) is crates.io.
    expect(cargoConfigPrivate([{ file: "c", content: '[source.crates-io]\nreplace-with = "vendored-sources"\n[source.vendored-sources]\ndirectory = "vendor"\n' }], {}).mirror).toBeNull();
  });
});

/**
 * Two bounds on cost whose only failing test, without them, was the megabyte budget above: a wall-clock bound. On a
 * fast runner the reader finished inside it without the scheme guard and the mutant lived (mutation run
 * 50786118262, 2026-12-21); the kept judgements have the same kind of test. Neither changes an answer, so each is
 * tested by the work it saves, counted, which is the same on every machine.
 */
describe("bounds on cost, by the work they save (counted, not timed)", () => {
  it("hostOf constructs no URL for a value with no scheme", () => {
    const Real = globalThis.URL;
    let built = 0;
    class Counting extends Real {
      constructor(input: string | URL, base?: string | URL) {
        built++;
        super(input, base);
      }
    }
    globalThis.URL = Counting as typeof URL;
    try {
      for (const value of ["-i", "--index-url", "zq-name", "  spaced value", "", "./relative/path", "zq.dev/simple"]) expect(hostOf(value), value).toBeNull();
      expect(built).toBe(0);
      expect(hostOf("https://npm.zqcorp.dev/simple")).toBe("npm.zqcorp.dev");
      expect(built).toBe(1);
    } finally {
      globalThis.URL = Real;
    }
  });

  it("one rules read judges a registry value once, and an environment not made for one read every time", () => {
    let asked = 0;
    const serves = (url: string): boolean => {
      asked++;
      return /registry\.npmjs\.org/.test(url);
    };
    const forOneRead = judgingWithin({ ZQ_REG: "https://npm.zqcorp.dev/" } as NodeJS.ProcessEnv);
    const first = judgeRegistry("${ZQ_REG}", NPMRC_READERS, forOneRead, serves);
    const once = asked;
    expect(first.kind).toBe("private");
    expect(once).toBeGreaterThan(0);
    expect(judgeRegistry("${ZQ_REG}", NPMRC_READERS, forOneRead, serves)).toBe(first);
    expect(asked).toBe(once);
    const plain = { ZQ_REG: "https://npm.zqcorp.dev/" } as NodeJS.ProcessEnv;
    judgeRegistry("${ZQ_REG}", NPMRC_READERS, plain, serves);
    judgeRegistry("${ZQ_REG}", NPMRC_READERS, plain, serves);
    expect(asked).toBe(once * 3);
  });
});
