// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, B7 (2026-12-21): a reader that fails, fails CLOSED. A `.yarnrc.yml` of nested brackets threw
 * RangeError out of PrivatePackageRules; LiveIntelligence kept the rules it starts with (read from no
 * project folder), vulnerability_scan answered an error, and the next dependency_check sent the private
 * name to OSV.dev and the npm registry (5 requests in the reviewer's recorder run; 6.7.2 did the same).
 *
 * Now every reader runs through one table (CONFIG_READERS) and a guard: when one throws, the ecosystems it
 * governs (READER_ECOSYSTEMS) are private, project-wide, the reason names the file or step and the kind of
 * error (never its message), and the read goes on for the rest. Here each reader is made to throw in turn:
 * - on the rules alone: its ecosystems are private with that reason, the others are not touched;
 * - end to end: dependency_check and vulnerability_scan send no name of those ecosystems.
 * Before the fix there was no such guard: any reader that threw took the whole rule set with it.
 *
 * Every request goes to a stubbed fetch: nothing leaves the process. Made-up names carry `zq`.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { CONFIG_READERS, PrivatePackageRules, READER_ECOSYSTEMS } from "../live/private-packages.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const ECOSYSTEMS = ["npm", "PyPI", "crates.io", "Go"];
/** The message of every error thrown here: no answer may ever show it (it could quote a file or a variable). */
const MESSAGE = "zqTHROWNmessage";

interface Ctx {
  scratch: string;
  home: string;
  project: string;
}
let ctx: Ctx;

/** For each reader: what makes it run on a file of its own (or the step it is), and what the reason must name. */
const LAYOUTS: Record<keyof typeof CONFIG_READERS, { files?: Record<string, string>; home?: Record<string, string>; env?: (c: Ctx) => Record<string, string>; where: (c: Ctx) => string }> = {
  npmrc: { files: { ".npmrc": "registry=https://registry.npmjs.org/\n" }, where: (c) => path.join(c.project, ".npmrc") },
  yarnrc: { files: { ".yarnrc.yml": "nodeLinker: node-modules\n" }, where: (c) => path.join(c.project, ".yarnrc.yml") },
  yarn1rc: { files: { ".yarnrc": "network-timeout 600000\n" }, where: (c) => path.join(c.project, ".yarnrc") },
  bunfig: { files: { "bunfig.toml": "[install]\nexact = true\n" }, where: (c) => path.join(c.project, "bunfig.toml") },
  pnpmWorkspace: { files: { "pnpm-workspace.yaml": "packages:\n  - packages/*\n" }, where: (c) => path.join(c.project, "pnpm-workspace.yaml") },
  npmEnv: { where: () => "npm's settings in this server's environment" },
  npmGlobalFiles: { where: () => "npm's global configuration files" },
  npmBuiltinFiles: { where: () => "npm's builtin configuration" },
  yarnEnv: { where: () => "Yarn's settings in this server's environment" },
  pipConfigFiles: { where: () => "pip's configuration files" },
  virtualenvs: { where: () => "the virtual environments of this project" },
  pipConfig: { home: { "AppData/Roaming/pip/pip.ini": "[global]\ntimeout = 60\n" }, where: (c) => path.join(c.home, "AppData", "Roaming", "pip", "pip.ini") },
  pipEnv: { where: () => "pip's settings in this server's environment" },
  pipOptionFile: { files: { "constraints.txt": "six==1.16.0\n" }, env: (c) => ({ PIP_CONSTRAINT: path.join(c.project, "constraints.txt") }), where: () => "the file PIP_CONSTRAINT names" },
  uvToml: { files: { "uv.toml": "[pip]\nno-build = true\n" }, where: (c) => path.join(c.project, "uv.toml") },
  pyproject: { files: { "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n' }, where: (c) => path.join(c.project, "pyproject.toml") },
  pipfile: { files: { Pipfile: '[packages]\nsix = "*"\n' }, where: (c) => path.join(c.project, "Pipfile") },
  uvEnv: { where: () => "uv's, pipenv's and PDM's settings in this server's environment" },
  pipenvDotenv: { files: { Pipfile: '[packages]\nsix = "*"\n', ".env": "DEBUG=1\n" }, where: (c) => path.join(c.project, ".env") },
  bunDotenv: { files: { "package.json": '{ "name": "app" }\n', ".env.local": "DEBUG=1\n" }, where: (c) => path.join(c.project, ".env.local") },
  cargoConfig: { files: { ".cargo/config.toml": "[net]\nretry = 2\n" }, where: (c) => path.join(c.project, ".cargo", "config.toml") },
  cargoMerge: { files: { ".cargo/config.toml": "[net]\nretry = 2\n" }, where: () => "the Cargo configuration files" },
  goEnvFile: { home: { "goenv": "GOFLAGS=-mod=mod\n" }, env: (c) => ({ GOENV: path.join(c.home, "goenv") }), where: (c) => path.join(c.home, "goenv") },
  goProxy: { env: () => ({ GOPROXY: "https://proxy.golang.org,direct" }), where: () => "GOPROXY" },
};

const write = (root: string, files: Record<string, string>) => {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), content);
  }
};

const baseEnv = (c: Ctx): NodeJS.ProcessEnv => ({
  HOME: c.home,
  USERPROFILE: c.home,
  APPDATA: path.join(c.home, "AppData", "Roaming"),
  LOCALAPPDATA: path.join(c.home, "AppData", "Local"),
  XDG_CONFIG_DIRS: path.join(c.home, "xdg-none"),
  ProgramData: path.join(c.home, "ProgramData"),
  CARGO_HOME: path.join(c.home, ".cargo"),
  GOENV: "off",
  UV_NO_CONFIG: "1",
});

beforeEach(() => {
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-failclosed-")));
  ctx = { scratch, home: path.join(scratch, "home"), project: path.join(scratch, "project") };
  fs.mkdirSync(ctx.home, { recursive: true });
  fs.mkdirSync(ctx.project, { recursive: true });
});
afterEach(() => {
  vi.restoreAllMocks();
  try {
    fs.rmSync(ctx.scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

const thrower = () => {
  throw new RangeError(MESSAGE);
};

describe("review 8, B7: each reader that throws leaves its ecosystems private, names its file, and spares the rest", () => {
  it("every reader of the table has a layout here and an ecosystem it governs", () => {
    expect(Object.keys(LAYOUTS).sort()).toEqual(Object.keys(CONFIG_READERS).sort());
    for (const key of Object.keys(CONFIG_READERS) as Array<keyof typeof CONFIG_READERS>) expect(READER_ECOSYSTEMS[key].length, key).toBeGreaterThan(0);
  });

  for (const key of Object.keys(CONFIG_READERS) as Array<keyof typeof CONFIG_READERS>) {
    it(`${key} throws: ${READER_ECOSYSTEMS[key].join(", ")} private, project-wide; the others as they were`, () => {
      const layout = LAYOUTS[key];
      write(ctx.project, layout.files ?? {});
      write(ctx.home, layout.home ?? {});
      const env = { ...baseEnv(ctx), ...(layout.env?.(ctx) ?? {}) };
      // The same layout with no reader thrown is public for every ecosystem (the control).
      const control = PrivatePackageRules.read([ctx.project], env);
      for (const eco of ECOSYSTEMS) expect(control.ecosystemWide(eco, ctx.project, false), `control ${eco}`).toBeNull();
      vi.spyOn(CONFIG_READERS, key).mockImplementation(thrower);
      const rules = PrivatePackageRules.read([ctx.project], env);
      for (const eco of ECOSYSTEMS) {
        const why = rules.ecosystemWide(eco, ctx.project, false);
        if (!READER_ECOSYSTEMS[key].includes(eco)) {
          expect(why, `${eco} is not governed by ${key}`).toBeNull();
          continue;
        }
        expect(why, eco).toContain("this project's registry configuration could not be read");
        // The file named is the one the reader was on when it stopped. For pip's configuration that is the first
        // file pip reads: the site-wide one on Linux and macOS (/etc/pip.conf, /Library/Application Support/pip/pip.conf),
        // the layout's own on Windows.
        if (key === "pipConfig" && process.platform !== "win32") expect(why).toMatch(/could not be read: \S*pip\.(?:conf|ini), its reader stopped/);
        else expect(why).toContain(layout.where(ctx));
        expect(why).toContain("RangeError");
        expect(why).not.toContain(MESSAGE);
        // Project-wide: also for a folder that is no project folder, and for the environment's own reading.
        expect(rules.ecosystemWide(eco, path.join(ctx.scratch, "elsewhere"), false)).toBe(why);
        expect(rules.ecosystemWide(eco, null, false)).toBe(why);
        // Recorded as a registry rule (the check ledger's kind), and named in the npm notice.
        expect(rules.registryConfigured(eco, ctx.project)).toBe(true);
      }
      if (READER_ECOSYSTEMS[key].includes("npm")) expect(rules.npmRegistryNotice([ctx.project])).toMatch(/configuration could not be read/);
    });
  }

  it("a query that throws answers private (a Cargo merge that throws after the rules were read)", () => {
    write(ctx.project, { ".cargo/config.toml": "[net]\nretry = 2\n" });
    const rules = PrivatePackageRules.read([ctx.project], baseEnv(ctx));
    vi.spyOn(CONFIG_READERS, "cargoMerge").mockImplementation(thrower);
    const why = rules.ecosystemWide("crates.io", ctx.project, false);
    expect(why).toMatch(/a Cargo configuration that could not be read/);
    expect(why).not.toContain(MESSAGE);
  });

  it("a query whose own reading throws answers private (ecosystemWide), and a name rule that throws makes the name private (reasonFor)", () => {
    write(ctx.project, { ".npmrc": "registry=https://registry.npmjs.org/\n" });
    const rules = PrivatePackageRules.read([ctx.project], baseEnv(ctx));
    // The reading of this rule set's own settings (round 7: npmRegistryFor also asks the held sets, which never throw into it).
    vi.spyOn(rules as unknown as { npmRegistryForOwn: () => null }, "npmRegistryForOwn").mockImplementation(thrower);
    expect(rules.ecosystemWide("npm", ctx.project, false)).toMatch(/could not be read: this project's registry configuration, its reader stopped with RangeError/);
    vi.spyOn(rules as unknown as { reasonForOf: () => string | null }, "reasonForOf").mockImplementation(thrower);
    expect(rules.reasonFor("npm", "left-pad")).toMatch(/could not be read: the private-name rules, its reader stopped with RangeError/);
    vi.spyOn(rules as unknown as { registryRuleCoversOf: () => boolean }, "registryRuleCoversOf").mockImplementation(thrower);
    expect(rules.registryRuleCovers("npm", "left-pad")).toBe(true);
  });

  it("the constructor's whole read throwing (past every guard) withholds every ecosystem, and reads again at every call", () => {
    vi.spyOn(PrivatePackageRules.prototype as unknown as { readRules: () => void }, "readRules").mockImplementation(thrower);
    const rules = PrivatePackageRules.read([ctx.project], baseEnv(ctx));
    for (const eco of ECOSYSTEMS) expect(rules.ecosystemWide(eco, ctx.project, false)).toMatch(/could not be read: this project's registry configuration, its reader stopped with RangeError/);
    expect(rules.stale()).toBe(true);
  });

  it("the whole read failing (PrivatePackageRules.failed) withholds every ecosystem and is read again at every call", () => {
    // A failed reading, through the one reading after the first (round 8: PrivatePackageRules.failed is private to reread).
    const rules = PrivatePackageRules.read([], baseEnv(ctx)).reread(baseEnv(ctx), { dirs: [ctx.project], failure: new TypeError(MESSAGE) });
    for (const eco of ECOSYSTEMS) expect(rules.ecosystemWide(eco, ctx.project, false)).toMatch(/could not be read: this project's registry configuration, its reader stopped with TypeError/);
    expect(rules.stale()).toBe(true);
    expect(rules.empty).toBe(false);
    // A failed reader is a private rule for every name it could govern.
    expect(rules.reasonFor("npm", "left-pad")).toBeNull();
    expect(rules.registryRuleCovers("npm", "left-pad")).toBe(false);
  });

  it("an error with no plain name is said as an error, never with its message", () => {
    vi.spyOn(CONFIG_READERS, "npmrc").mockImplementation(() => {
      throw Object.assign(new Error(MESSAGE), { name: `Weird ${MESSAGE}` });
    });
    write(ctx.project, { ".npmrc": "x=1\n" });
    const why = PrivatePackageRules.read([ctx.project], baseEnv(ctx)).ecosystemWide("npm", ctx.project, false) ?? "";
    expect(why).toContain("its reader stopped with an error");
    expect(why).not.toContain(MESSAGE);
  });
});

// ---------------------------------------------------------------------------------------------
// End to end: no name of a governed ecosystem leaves the process
// ---------------------------------------------------------------------------------------------

let sent: string[];
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const PROJECT = {
  "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zqnpm-billing": "1.2.0" } }),
  "requirements.txt": "zqpy-core==1.0.0\n",
  "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nzqcrate-core = "1"\n',
  "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["zqcrate-core"]\n\n[[package]]\nname = "zqcrate-core"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
  "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/zqgo/lib v1.0.0\n",
  "go.sum": "github.com/zqgo/lib v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngithub.com/zqgo/lib v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n",
};
/** The made-up names of each ecosystem: none may leave when its reader threw. */
const NAMES: Record<string, RegExp> = { npm: /zqnpm/i, PyPI: /zqpy/i, "crates.io": /zqcrate/i, Go: /zqgo/i };
const PROBE: Record<string, string> = { npm: "zqnpm-newlib", PyPI: "zqpy-new", "crates.io": "zqcrate-new", Go: "github.com/zqgo/newmod" };

describe("review 8, B7 end to end: a reader that throws sends no name of the ecosystems it governs", () => {
  beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
  afterAll(() => {
    for (const [key, value] of savedEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  });
  beforeEach(() => {
    sent = [];
    for (const [k, v] of Object.entries(baseEnv(ctx))) setEnv(k, v);
    setEnv("FOURDA_MCP_HOME", path.join(ctx.home, "4da-mcp"));
    setEnv("XDG_CONFIG_HOME", undefined);
    setEnv("VIRTUAL_ENV", undefined);
    for (const key of ["FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "npm_config_registry", "PIP_INDEX_URL", "PIP_CONFIG_FILE", "PIP_CONSTRAINT", "UV_INDEX_URL", "GOPROXY", "GOPRIVATE", "YARN_NPM_REGISTRY_SERVER", "BUN_CONFIG_REGISTRY"]) setEnv(key, undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        const body = typeof init?.body === "string" ? init.body : "";
        sent.push(`${decodeURIComponent(url)} ${body}`);
        const u = new URL(url);
        if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") return json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) });
        if (u.hostname === "api.osv.dev") return json({ vulns: [] });
        if (u.hostname === "hn.algolia.com") return json({ hits: [] });
        return json({ error: "Not found" }, 404);
      }),
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearLiveIntelligence();
    for (const [key, value] of savedEnv) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    savedEnv.clear();
  });

  const call = async (tool: string, args: Record<string, unknown>) => {
    const db = new FourDADatabase(path.join(ctx.scratch, `db-${Math.random().toString(36).slice(2)}.db`));
    try {
      return JSON.stringify(await dispatchTool(tool, db, args).catch((error: unknown) => String(error)));
    } finally {
      db.close();
    }
  };

  for (const key of Object.keys(CONFIG_READERS) as Array<keyof typeof CONFIG_READERS>) {
    it(`${key} throws: vulnerability_scan and dependency_check send no ${READER_ECOSYSTEMS[key].join("/")} name`, async () => {
      const layout = LAYOUTS[key];
      write(ctx.project, { ...PROJECT, ...(layout.files ?? {}) });
      write(ctx.home, layout.home ?? {});
      for (const [k, v] of Object.entries(layout.env?.(ctx) ?? {})) setEnv(k, v);
      vi.spyOn(CONFIG_READERS, key).mockImplementation(thrower);
      const live = new LiveIntelligence(null);
      const { entries, discovery } = scanProjectTree(ctx.project);
      live.initFromProjectTree(ctx.project, treeResolutionGroups(entries), discovery);
      setLiveIntelligence(live);
      const answers = [await call("vulnerability_scan", { include_dev: true })];
      for (const eco of READER_ECOSYSTEMS[key]) answers.push(await call("dependency_check", { items: [{ ecosystem: eco, package: PROBE[eco], to: "1.0.0" }] }));
      for (const eco of READER_ECOSYSTEMS[key]) expect(sent.filter((s) => NAMES[eco].test(s)), `${eco} names sent`).toEqual([]);
      for (const a of answers) expect(a).not.toContain(MESSAGE);
    });
  }

  it("the reviewer's bracket bomb beside a private .npmrc: nothing of npm is sent, and the scan answers", async () => {
    write(ctx.project, { ...PROJECT, ".npmrc": "registry=https://npm.zqcorp.dev/\n", ".yarnrc.yml": `a: ${"[".repeat(20_000)}\n` });
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(ctx.project);
    live.initFromProjectTree(ctx.project, treeResolutionGroups(entries), discovery);
    setLiveIntelligence(live);
    const scan = await call("vulnerability_scan", {});
    await call("dependency_check", { items: [{ ecosystem: "npm", package: "zqnpm-newlib", to: "1.0.0" }] });
    expect(scan).not.toMatch(/RangeError|Maximum call stack/);
    expect(sent.filter((s) => /zqnpm/i.test(s))).toEqual([]);
    // The .yarnrc.yml past the nesting bound is itself a reason (it is not read), and the .npmrc's registry comes first.
    expect(live.registryPrivate("npm")).toMatch(/npm\.zqcorp\.dev|nests deeper than 32 levels/);
  });

  it("an init that throws after the rules were built leaves rules that withhold every ecosystem (no path ends in no rules)", async () => {
    write(ctx.project, PROJECT);
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(ctx.project);
    vi.spyOn(LiveIntelligence.prototype as unknown as { applyGroups: () => void }, "applyGroups").mockImplementation(thrower);
    expect(() => live.initFromProjectTree(ctx.project, treeResolutionGroups(entries), discovery)).toThrow(RangeError);
    vi.restoreAllMocks();
    setLiveIntelligence(live);
    // Review 9, F1: the layer is FAILED, and says at which step and with which kind of error (init-failure.ts).
    for (const eco of ECOSYSTEMS) expect(live.registryPrivate(eco), eco).toMatch(/this project could not be read: walking the project tree stopped with RangeError/);
    for (const eco of ECOSYSTEMS) await call("dependency_check", { items: [{ ecosystem: eco, package: PROBE[eco], to: "1.0.0" }] });
    expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
  });
});
