// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20): the seeded random half of the class test. Each case writes a private registry
 * or index in a randomly chosen spelling that one of the package managers accepts, with random noise
 * around it (comments, unrelated sections and keys, a public registry before it, blank lines, line ends,
 * quoting, key case, leading space), and asserts the project is private: npm for the npm files, pip for
 * the requirements files. The seed is fixed, so a failure names a case that can be replayed.
 *
 * Before the fix the spellings of B1 to B11 read as public, and each of them is in the generators below.
 *
 * Nothing here makes a request: the readers are pure (npmConfigFilePrivate, the function every npm
 * configuration file is read through) or read files in a scratch folder (requirementIndexOptions).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { npmConfigFilePrivate, PrivatePackageRules, type NpmConfigKind } from "../live/private-packages.js";
import { contentIndexOptions, requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { isPublicExtraPypiIndex, isPublicPypiIndex } from "../live/private-hosts.js";
import { decide, type Located } from "../live/env-text.js";

/** mulberry32: a small seeded generator. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const PRIVATE_URLS = ["https://npm.zqcorp.dev/", "https://npm.zqcorp.dev/api/npm/npm-remote/", "http://127.0.0.1:9/zqreg/", "https://zqcorp.jfrog.io/artifactory/api/npm/npm/"];
const PUBLIC = "https://registry.npmjs.org/";

type Rand = () => number;
const pick = <T>(r: Rand, list: readonly T[]): T => list[Math.floor(r() * list.length)];
const chance = (r: Rand, p: number) => r() < p;

/** Lines around the setting, in random order and number. */
function noise(r: Rand, pool: readonly string[]): string[] {
  const out: string[] = [];
  const n = Math.floor(r() * 4);
  for (let i = 0; i < n; i++) out.push(pick(r, pool));
  return out;
}

/** Joined with one random line-end style (LF, CRLF, CR alone), with or without a final line end. */
function joined(r: Rand, lines: string[]): string {
  const end = pick(r, ["\n", "\r\n", "\r"]);
  return lines.join(end) + (chance(r, 0.8) ? end : "");
}

const caseOf = (r: Rand, key: string) => pick(r, [key, key, key.toUpperCase(), key[0].toUpperCase() + key.slice(1)]);

function iniCase(r: Rand, url: string): string {
  const quoted = pick(r, [url, `"${url}"`, `'${url}'`]);
  const key = pick(r, ["registry", '"registry"', "'registry'", "registry[]", caseOf(r, "registry")]);
  const line = `${" ".repeat(Math.floor(r() * 3))}${key}${pick(r, ["=", " = ", "  =  "])}${quoted}${pick(r, ["", "", " ;comment", " #comment"])}`;
  const section = chance(r, 0.3) ? [pick(r, ["[zq]", "[]", "[any.section]", "[ registry ]"])] : [];
  const pool = ["; a comment", "# a comment", "fund=false", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}", `@other:registry=${PUBLIC}`, "always-auth=true", "", "save-exact=true", "replace-registry-host=npmjs"];
  const before = noise(r, pool);
  if (chance(r, 0.3)) before.push(`registry=${PUBLIC}`);
  return joined(r, [...before, ...section, line, ...noise(r, pool)]);
}

function yarn1Case(r: Rand, url: string): string {
  const forms = [`registry "${url}"`, `registry: "${url}"`, `"registry" "${url}"`, `--registry "${url}"`, `registry:\n  "${url}"`, `registry ${url}`, `${caseOf(r, "registry")} "${url}"`];
  const pool = ["# yarn lockfile v1", "# a comment", "lastUpdateCheck 1700000000000", `"@other:registry" "${PUBLIC}"`, "", "--install.frozen-lockfile true"];
  const before = noise(r, pool);
  if (chance(r, 0.3)) before.push(`registry "${PUBLIC}"`);
  return joined(r, [...before, pick(r, forms), ...noise(r, pool)]);
}

function yamlCase(r: Rand, url: string): string {
  const key = pick(r, ["npmRegistryServer", '"npmRegistryServer"', "'npmRegistryServer'"]);
  const value = pick(r, [url, `"${url}"`, `'${url}'`, `&reg "${url}"`, `!!str ${url}`]);
  const forms = [`${key}: ${value}`, `${key}:\n  "${url}"`, `${key}:\n  ${url}`, `${key}: >-\n  ${url}`, `${key}: |\n  ${url}`, `${key}: "${url}" # ours`];
  const pool = ["# a comment", "enableTelemetry: false", "nodeLinker: node-modules", "plugins:\n  - path: .yarn/plugins/x.cjs", `npmScopes:\n  other:\n    npmRegistryServer: "${PUBLIC}"`, "", "yarnPath: .yarn/releases/yarn-4.9.1.cjs"];
  if (chance(r, 0.15)) return joined(r, [...(chance(r, 0.5) ? ["# flow"] : []), `{${pick(r, ["enableTelemetry: false, ", ""])}npmRegistryServer: "${url}"}`]);
  const before = noise(r, pool);
  if (chance(r, 0.3)) before.push(`npmRegistryServer: "${PUBLIC}"`);
  if (chance(r, 0.2)) before.unshift("---");
  return joined(r, [...before, pick(r, forms), ...noise(r, pool)]);
}

function tomlCase(r: Rand, url: string): string {
  const v = pick(r, [`"${url}"`, `'${url}'`, `"""${url}"""`]);
  const forms = [
    `[install]\nregistry = ${v}`,
    `[install]\nregistry = { url = ${v} }`,
    `[install]\nregistry = { url = ${v}, token = "zqtoken" }`,
    `[install.registry]\nurl = ${v}`,
    `[install]\nregistry.url = ${v}`,
    `install.registry = ${v}`,
    `install.registry.url = ${v}`,
    `[ install ]\n"registry" = ${v}`,
    `[install]\n${caseOf(r, "registry")} = ${v}`,
    `[${caseOf(r, "install")}]\nregistry = ${v}`,
  ];
  const pool = ["# a comment", "[run]\nbun = true", "[install]\nexact = true", "[install.cache]\ndir = \"~/.bun/cache\"", "", "telemetry = false"];
  return joined(r, [...noise(r, pool), pick(r, forms), ...noise(r, pool.filter((p) => !p.startsWith("[")))]);
}

const GENERATORS: Record<NpmConfigKind, (r: Rand, url: string) => string> = { npmrc: iniCase, yarn1: yarn1Case, yarnrc: yamlCase, bunfig: tomlCase };
const KINDS = Object.keys(GENERATORS) as NpmConfigKind[];

describe("review 5 random: a private npm registry in any accepted spelling, with noise, is private", () => {
  it("2,400 seeded cases, every one private, and the same files with the public registry are public", () => {
    const r = rng(0x5eed2051);
    const misses: string[] = [];
    let n = 0;
    for (; n < 2400; n++) {
      const kind = KINDS[n % KINDS.length];
      const seed = Math.floor(r() * 2 ** 31);
      const url = pick(r, PRIVATE_URLS);
      const text = GENERATORS[kind](rng(seed), url);
      if (!npmConfigFilePrivate(kind, text, {})) misses.push(`${kind} seed=${seed}: ${JSON.stringify(text)}`);
      // The same draw with the public registry everywhere: the net never fires on a public registry.
      const pub = GENERATORS[kind](rng(seed), PUBLIC);
      if (npmConfigFilePrivate(kind, pub, {})) misses.push(`PUBLIC ${kind} seed=${seed}: ${JSON.stringify(pub)}`);
    }
    expect(n).toBe(2400);
    expect(misses).toEqual([]);
  });

  describe("a sample through the rules as the server builds them, from files on disk", () => {
    let root: string;
    beforeAll(() => {
      root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-random-")));
    });
    afterAll(() => {
      try {
        fs.rmSync(root, { recursive: true, force: true });
      } catch {
        // Windows: left for the OS temp cleaner.
      }
    });
    const FILE: Record<NpmConfigKind, string> = { npmrc: ".npmrc", yarn1: ".yarnrc", yarnrc: ".yarnrc.yml", bunfig: "bunfig.toml" };
    it("120 seeded cases: npm is private for the project, and the reason names the file", () => {
      const r = rng(0x0dd5eed5);
      for (let n = 0; n < 120; n++) {
        const kind = KINDS[n % KINDS.length];
        const dir = path.join(root, `c${n}`);
        const home = path.join(root, `h${n}`);
        fs.mkdirSync(dir, { recursive: true });
        const file = path.join(dir, FILE[kind]);
        fs.writeFileSync(file, GENERATORS[kind](r, pick(r, PRIVATE_URLS)));
        const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "a"), LOCALAPPDATA: path.join(home, "l"), PREFIX: path.join(home, "p"), GOENV: "off", CARGO_HOME: path.join(home, "c"), XDG_CONFIG_DIRS: path.join(home, "x"), ProgramData: path.join(home, "pd"), UV_NO_CONFIG: "1" };
        const why = PrivatePackageRules.read([dir], env).ecosystemWide("npm", dir, false);
        expect(why, fs.readFileSync(file, "utf8")).toContain(file);
      }
      // Each read scans the folders beside the project for a virtualenv, and each case adds one beside the next: the
      // cost grows with the square of the cases. Every look is judged first since 6.7.3 (a link to a share is not
      // followed), which put this test at 12 s on Windows and past 20 s under a loaded machine's whole suite.
    }, 60_000);
  });
});

/** A private index in a spelling pip 25 accepts (pip/_internal/req/req_file.py, cmdoptions.py). */
function pipOption(r: Rand, url: string): string {
  return pick(r, [
    `--index-url ${url}`,
    `--index-url=${url}`,
    `-i ${url}`,
    `-i${url}`,
    `--index ${url}`,
    `--i ${url}`,
    `--pypi-url ${url}`,
    `--py ${url}`,
    `--extra-index-url ${url}`,
    `--extra-index=${url}`,
    `--ex ${url}`,
    `--find-links ${url}`,
    `-f ${url}`,
    `--find ${url}`,
    `--index-url "${url}"`,
  ]);
}

function requirementsCase(r: Rand, url: string): { files: Record<string, string> } {
  const option = pipOption(r, url);
  const pool = ["six==1.16.0", "# a comment", "", "requests==2.31.0 \\\n    --hash=sha256:aaaa", "--only-binary :all:", "-e .", `# run it from C:\\`, `# ${"x".repeat(5000)}`, "--extra-index-url https://download.pytorch.org/whl/cu121", "--index-url https://pypi.org/simple"];
  // pip's line joining: the option may be split by a backslash continuation with no space inserted.
  const split = chance(r, 0.15) ? `${option.slice(0, 4)}\\\n${option.slice(4)}` : option;
  const trailing = pick(r, ["", "", `  # ${"y".repeat(4200)}`, " # ours"]);
  const lines = [...noise(r, pool), `${" ".repeat(Math.floor(r() * 2))}${split}${trailing}`, ...noise(r, pool), "zqxpy-core==1.0.0"];
  if (chance(r, 0.3)) return { files: { "requirements.txt": joined(r, ["-r base.txt", "zqxpy-core==1.0.0"]), "base.txt": joined(r, lines) } };
  return { files: { "requirements.txt": joined(r, lines) } };
}

describe("review 5 random: a private pip index in any accepted spelling, with noise, is private", () => {
  let root: string;
  beforeAll(() => {
    root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-random-pip-")));
  });
  afterAll(() => {
    try {
      fs.rmSync(root, { recursive: true, force: true });
    } catch {
      // Windows: left for the OS temp cleaner.
    }
  });
  const URLS = ["https://pypi.zqcorp.dev/simple", "http://127.0.0.1:9/zqidx/simple", "https://zqcorp.jfrog.io/artifactory/api/pypi/pypi/simple"];
  // Judged as the product judges a location (env-text.ts decide: one read through a variable, as it reads here).
  const privateOptions = (o: { index: Located | null; extra: Located[]; unread: unknown[] }) => (o.index !== null && !decide(o.index, isPublicPypiIndex)) || o.extra.some((e) => !decide(e, isPublicExtraPypiIndex)) || o.unread.length > 0;
  it("2,000 seeded cases, read in memory as each file is read: the index the file installs from is not public", () => {
    const r = rng(0x9195eed);
    const misses: string[] = [];
    for (let n = 0; n < 2000; n++) {
      const { files } = requirementsCase(r, pick(r, URLS));
      // The file that holds the option, read as every requirements file is (contentIndexOptions).
      const text = files["base.txt"] ?? files["requirements.txt"];
      if (!privateOptions(contentIndexOptions(text))) misses.push(`case ${n}: ${JSON.stringify(files).slice(0, 400)}`);
    }
    expect(misses).toEqual([]);
  });
  it("200 seeded cases from files on disk, includes followed", () => {
    const r = rng(0x1c1c1);
    const misses: string[] = [];
    for (let n = 0; n < 200; n++) {
      const dir = path.join(root, "p");
      fs.mkdirSync(dir, { recursive: true });
      // The same two files each time (an include the case does not name is never read).
      fs.writeFileSync(path.join(dir, "base.txt"), "");
      const { files } = requirementsCase(r, pick(r, URLS));
      for (const [name, text] of Object.entries(files)) fs.writeFileSync(path.join(dir, name), text);
      if (!privateOptions(requirementIndexOptions(path.join(dir, "requirements.txt"), dir))) misses.push(`case ${n}: ${JSON.stringify(files).slice(0, 400)}`);
    }
    expect(misses).toEqual([]);
  });
});
