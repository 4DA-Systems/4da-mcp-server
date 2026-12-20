// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), F1: reading the project throws at any stage. Before the fix the layer stayed closed for one
 * call; the next call's refreshPrivateRules() read the failed rules again from the start folder alone, succeeded, and
 * from then on a name the lockfile installs from a company host, a sub-project's `--index-url` and a workspace member's
 * `.npmrc` scope were sent, with no recovery until a restart (every later call said the lockfile was corrupted).
 *
 * Here each stage is made to throw in turn, through the modules the init calls (vi.mock: no seam in the product):
 * reading a lockfile, parsing it, resolving versions, building the dependency set, classifying private names. The
 * project is read as main.ts reads it (readProject, and readProjectYielding for the first call's init in steps), then
 * five calls in a row run each of the seven tools after main.ts's top-of-call step (beginCall, which retries the init
 * once per call). Every answer is NOT CHECKED with the reason (the step and the kind of error, never the message),
 * nothing is sent at all, and once the cause is gone the next call reads the whole project again: the names are
 * withheld by their own rules and the scan answers.
 *
 * Every request goes to a stubbed fetch: nothing leaves the process. Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { INIT_FAILED_START } from "../live/init-failure.js";

/** The stage that throws now (null: none), and the message every thrown error carries: no answer may show it. */
const { faults, boom } = vi.hoisted(() => {
  const faults = { stage: null as string | null, message: "zqTHROWNmessage" };
  const boom = (stage: string) => {
    if (faults.stage === stage) throw new TypeError(faults.message);
  };
  return { faults, boom };
});

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
vi.mock("../live/file-signature.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/file-signature.js")>();
  // The resolution's signatures of a group's inputs, taken before the lockfile is read (the rules' own inputs list no lockfile).
  return { ...real, signatureMap: (files: string[]) => (files.some((f) => /package-lock\.json$/.test(f)) && boom("reading a lockfile"), real.signatureMap(files)) };
});
vi.mock("../live/lockfile-parsers.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/lockfile-parsers.js")>();
  return {
    ...real,
    resolveVersionSourceSteps: function* (...args: Parameters<typeof real.resolveVersionSourceSteps>) {
      boom("parsing a lockfile");
      return yield* real.resolveVersionSourceSteps(...args);
    },
  };
});
vi.mock("../live/version-resolver.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/version-resolver.js")>();
  return { ...real, resolveVersionsFrom: (...args: Parameters<typeof real.resolveVersionsFrom>) => (boom("resolving versions"), real.resolveVersionsFrom(...args)) };
});
vi.mock("../live/dependency-set.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/dependency-set.js")>();
  return {
    ...real,
    dedupeDependenciesSteps: function* (...args: Parameters<typeof real.dedupeDependenciesSteps>) {
      boom("building the dependency set");
      return yield* real.dedupeDependenciesSteps(...args);
    },
  };
});
vi.mock("../live/private-packages.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/private-packages.js")>();
  return {
    ...real,
    npmLockPrivateSourcesSteps: function* (...args: Parameters<typeof real.npmLockPrivateSourcesSteps>) {
      boom("classifying private names");
      return yield* real.npmLockPrivateSourcesSteps(...args);
    },
  };
});

const STAGES = ["reading a lockfile", "parsing a lockfile", "resolving versions", "building the dependency set", "classifying private names"];

let scratch: string;
let project: string;
let sent: string[];
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

const lock = (deps: Array<[string, string, string]>) => ({
  name: "proj",
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name: "proj", version: "1.0.0", dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) },
    ...Object.fromEntries(deps.map(([n, v, host]) => [`node_modules/${n}`, { version: v, resolved: `https://${host}/${n}/-/${n}-${v}.tgz`, integrity: `sha512-${"A".repeat(86)}==` }])),
  },
});

/** The review's project: the lockfile installs zq-billing from a company host, a sub-project names a company index, a member's .npmrc maps @zqco. */
function writeProject(): void {
  const deps: Array<[string, string, string]> = [
    ["ms", "2.1.3", "registry.npmjs.org"],
    ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
  ];
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) }),
    "package-lock.json": JSON.stringify(lock(deps)),
    "svc/requirements.txt": "--index-url https://pypi.zqcorp.dev/simple\nzq-pycore==1.0.0\nrequests==2.32.3\n",
    "packages/api/package.json": JSON.stringify({ name: "api", version: "1.0.0", dependencies: { "@zqco/vault": "1.0.0" } }),
    "packages/api/.npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
  };
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(project, rel)), { recursive: true });
    fs.writeFileSync(path.join(project, rel), text);
  }
}

/** The names this project withholds, each in its ecosystem. */
const PRIVATE: Array<[string, string]> = [
  ["npm", "zq-billing"],
  ["PyPI", "zq-pycore"],
  ["PyPI", "zq-pynew"],
  ["npm", "@zqco/vault"],
];

/** The seven tools that read the project, with arguments naming the private names where a tool takes one. */
const TOOLS: Array<[string, Record<string, unknown>]> = [
  ["vulnerability_scan", {}],
  ["dependency_check", { items: [...PRIVATE.map(([ecosystem, name]) => ({ ecosystem, package: name, to: "1.0.0" })), { ecosystem: "npm", package: "ms", to: "2.1.3" }] }],
  ["dependency_health", {}],
  ["upgrade_planner", {}],
  ["upgrade_impact", { package: "zq-billing", ecosystem: "npm", to_version: "2.0.0" }],
  ["what_should_i_know", { task: "bump zq-billing and zq-pycore, and add @zqco/vault" }],
  ["ecosystem_pulse", {}],
];

/** The walk main.ts gives the layer (projectWalk): the tree and its groups, read afresh. */
const walk: ProjectWalk = () => {
  const { entries, discovery } = scanProjectTree(project);
  return { groups: treeResolutionGroups(entries), discovery };
};

/** One tool call as main.ts makes it: the top-of-call step (a retry while FAILED), then the tool. */
async function call(live: LiveIntelligence, tool: string, args: Record<string, unknown>): Promise<string> {
  await live.beginCall(Date.now());
  return JSON.stringify(await dispatchTool(tool, null, args).catch((error: unknown) => ({ thrown: String(error) })));
}

beforeEach(() => {
  resetPrivateGuard();
  faults.stage = null;
  sent = [];
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-stages-")));
  project = path.join(scratch, "project");
  const home = path.join(scratch, "home");
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({
    HOME: home,
    USERPROFILE: home,
    APPDATA: path.join(home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(home, "AppData", "Local"),
    XDG_CONFIG_DIRS: path.join(home, "xdg-none"),
    XDG_CONFIG_HOME: path.join(home, ".config"),
    ProgramData: path.join(home, "ProgramData"),
    CARGO_HOME: path.join(home, ".cargo"),
    FOURDA_MCP_HOME: path.join(home, "4da-mcp"),
    GOENV: "off",
    UV_NO_CONFIG: "1",
  })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|fourda_offline|goproxy|goprivate|virtual_env|https?_proxy)/i.test(k)) setEnv(k, undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = typeof init?.body === "string" ? init.body : "";
      sent.push(`${decodeURIComponent(url)} ${body}`);
      const u = new URL(url);
      if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") return json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) });
      if (u.hostname === "api.osv.dev") return json({ vulns: [] });
      if (u.hostname === "hn.algolia.com") return json({ hits: [] });
      return json({ error: "Not found" }, 404);
    }),
  );
  writeProject();
});

afterEach(() => {
  faults.stage = null;
  vi.unstubAllGlobals();
  clearLiveIntelligence();
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  saved.clear();
  resetPrivateGuard();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

describe("review 9, F1: a throw at any stage of reading the project leaves the layer FAILED, closed, until it can be read", () => {
  for (const stage of STAGES) {
    for (const how of ["readProject", "readProjectYielding"] as const) {
      it(`${stage} (${how}): five calls of the seven tools are NOT CHECKED with why and send nothing; then it recovers`, async () => {
        faults.stage = stage;
        const live = new LiveIntelligence(null);
        setLiveIntelligence(live);
        const read = how === "readProject" ? live.readProject(project, walk) : await live.readProjectYielding(project, walk);
        expect(read).toBe(false);
        const reason = `${INIT_FAILED_START}: ${stage} stopped with TypeError`;
        expect(live.initFailure()).toContain(reason);
        expect(live.isInitialized()).toBe(false);
        // Every question the tools and the guard ask, answered closed, and with the failure's own words.
        expect(live.getProjectRoot()).toBe(project);
        expect(live.registryPrivate("npm")).toContain(reason);
        expect(live.indexNotRead(live.initFailure() ?? "")).toBe(true);
        expect(live.privateRegistryRuleCovers("npm", "zq-billing")).toBe(false);
        expect(live.privateRecordScope("npm", "@zqco/vault")).toEqual({ rule: "registry-wide", dir: null, host: null });
        expect(live.getRegistryNotice()).toBeNull();
        const scanned = await live.scanVulnerabilities(project);
        expect(scanned.offline).toBe(true);
        expect(scanned.uncheckedReason).toContain(reason);
        for (let round = 1; round <= 5; round++) {
          for (const [tool, args] of TOOLS) {
            const text = await call(live, tool, args);
            expect(text, `round ${round}, ${tool}`).toContain("NOT CHECKED");
            expect(text, `round ${round}, ${tool}`).toContain(reason);
            expect(text, `round ${round}, ${tool}: the error's message`).not.toContain(faults.message);
            // Neither a mirror to declare nor a private registry to ask: the project could not be read.
            expect(text, `round ${round}, ${tool}`).not.toMatch(/FOURDA_PUBLIC_MIRRORS|private registry's own tooling/);
          }
          // Still FAILED with the same step, and every name withheld by the guard's own questions too.
          expect(live.initFailure(), `round ${round}`).toContain(reason);
          for (const [eco, name] of [...PRIVATE, ["npm", "ms"], ["crates.io", "serde"], ["Go", "golang.org/x/text"]]) {
            expect(live.lookupPrivateReason(eco, name), `round ${round}: ${eco} ${name}`).toContain(reason);
            expect(live.privateReason(eco, name), `round ${round}: ${eco} ${name}`).toContain(reason);
          }
          expect(live.privateAnywhere("zq-billing")).toContain(reason);
        }
        // Nothing at all was sent while FAILED: not a private name, not a public one.
        expect(sent).toEqual([]);

        // The cause removed: the next call reads the whole project again (the walk, every group, the members' rules).
        faults.stage = null;
        await new Promise((resolve) => setTimeout(resolve, 5));
        const scan = await call(live, "vulnerability_scan", {});
        expect(live.initFailure()).toBeNull();
        expect(live.isInitialized()).toBe(true);
        expect(scan).not.toContain(INIT_FAILED_START);
        // Withheld by their own rules now: the lockfile's host, the sub-project's index, the member's scope.
        for (const [eco, name] of PRIVATE) {
          const why = live.lookupPrivateReason(eco, name);
          expect(why, `${eco} ${name}`).not.toBeNull();
          expect(why, `${eco} ${name}`).not.toContain(INIT_FAILED_START);
        }
        expect(live.getAuditDeps().map((d) => d.name)).toContain("ms");
        expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
        const check = await call(live, "dependency_check", TOOLS[1][1]);
        expect(check).not.toContain(INIT_FAILED_START);
        // The public name is looked up again once the project can be read (an earlier test may have cached its answer).
        const items = (JSON.parse(check) as { structuredContent: { results: Array<{ package: string; not_checked?: string }> } }).structuredContent.results;
        expect(items.find((r) => r.package === "ms")?.not_checked).toBeUndefined();
        for (const [, name] of PRIVATE) expect(items.find((r) => r.package === name)?.not_checked, name).toBe("private");
        expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
      });
    }
  }

  it("the yielding init (main.ts's first call) is FAILED on its own: no later step makes it so (mutant R9FC1)", async () => {
    faults.stage = "resolving versions";
    const live = new LiveIntelligence(null);
    const { groups, discovery } = walk();
    await expect(live.initFromProjectTreeYielding(project, groups, discovery)).rejects.toThrow(TypeError);
    // No refresh, no retry, no other call: straight after the yielding init.
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: resolving versions stopped with TypeError`);
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toContain(INIT_FAILED_START);
    expect(live.lookupPrivateReason("npm", "ms")).toContain(INIT_FAILED_START);
  });

  it("no refresh reads the failed rules again: refreshPrivateRules and refreshIfLockfilesChanged change nothing while FAILED", () => {
    faults.stage = "parsing a lockfile";
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(false);
    const before = live.initFailure();
    faults.stage = null;
    // The cause is gone, but only a retry of the whole init (beginCall) may leave FAILED.
    expect(live.refreshPrivateRules()).toBe(false);
    expect(live.refreshIfLockfilesChanged()).toBe(false);
    expect(live.initFailure()).toBe(before);
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toBe(before);
  });

  it("a re-resolution that throws after a good init is FAILED too, and the next call recovers", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    // A scan stored before: an answer about the set the failure emptied is not handed out after it.
    await live.scanVulnerabilities(project);
    expect(live.getVulnerabilities()).not.toBeNull();
    // The lockfile changes and its re-resolution throws.
    const lockfile = path.join(project, "package-lock.json");
    fs.writeFileSync(lockfile, `${fs.readFileSync(lockfile, "utf8")}\n`);
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "resolving versions";
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: resolving versions stopped with TypeError`);
    expect(live.isInitialized()).toBe(false);
    expect(live.getAuditDeps()).toEqual([]);
    expect(live.getVulnerabilities()).toBeNull();
    for (const [eco, name] of [...PRIVATE, ["npm", "ms"]]) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toContain(INIT_FAILED_START);
    faults.stage = null;
    await new Promise((resolve) => setTimeout(resolve, 5));
    await live.beginCall(Date.now());
    expect(live.initFailure()).toBeNull();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).not.toBeNull();
    expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
  });

  it("rules re-read after a good init whose rebuild throws: FAILED, never a set half rebuilt", () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
    // A rule file changes (a new scope), and classifying the names again throws.
    fs.writeFileSync(path.join(project, ".npmrc"), "@zqnew:registry=https://npm.zqcorp.dev/\n");
    faults.stage = "classifying private names";
    expect(live.refreshPrivateRules()).toBe(true);
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: classifying private names stopped with TypeError`);
    expect(live.lookupPrivateReason("npm", "ms")).toContain(INIT_FAILED_START);
  });

  it("an init from dependency groups (the test seam) that throws is FAILED too", () => {
    faults.stage = "building the dependency set";
    const live = new LiveIntelligence(null);
    expect(() => live.initFromDependencyGroups([{ dir: project, language: "javascript", deps: ["ms"], devDeps: [] }])).toThrow(TypeError);
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: building the dependency set stopped with TypeError`);
    expect(live.lookupPrivateReason("npm", "ms")).toContain(INIT_FAILED_START);
  });

  it("a walk that throws is FAILED at its step, and a later call whose walk works reads the project", async () => {
    let broken = true;
    const live = new LiveIntelligence(null);
    const flaky: ProjectWalk = () => {
      if (broken) throw new SyntaxError(faults.message);
      return walk();
    };
    expect(live.readProject(project, flaky)).toBe(false);
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: walking the project tree stopped with SyntaxError`);
    expect(live.initFailure()).not.toContain(faults.message);
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toContain(INIT_FAILED_START);
    broken = false;
    await new Promise((resolve) => setTimeout(resolve, 5));
    await live.beginCall(Date.now());
    expect(live.initFailure()).toBeNull();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).not.toBeNull();
  });

  it("calls that arrive while a retry runs await that one: never two at once", async () => {
    faults.stage = "resolving versions";
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(false);
    let release: (read: boolean) => void = () => undefined;
    const held = vi.spyOn(live as unknown as { retryOnce: () => Promise<boolean> }, "retryOnce").mockImplementation(() => new Promise<boolean>((resolve) => (release = resolve)));
    const first = live.retryInit();
    const second = live.retryInit();
    expect(held).toHaveBeenCalledTimes(1);
    release(false);
    await Promise.all([first, second]);
    // Settled: the next one starts afresh.
    void live.retryInit();
    expect(held).toHaveBeenCalledTimes(2);
    release(false);
  });

  it("at most one retry per call: a call whose own init just failed does not retry, and concurrent calls share one", async () => {
    faults.stage = "resolving versions";
    const live = new LiveIntelligence(null);
    const calledAt = Date.now();
    expect(live.readProject(project, walk)).toBe(false);
    const spy = vi.spyOn(live, "readProjectYielding");
    await live.beginCall(calledAt);
    expect(spy).not.toHaveBeenCalled();
    await new Promise((resolve) => setTimeout(resolve, 5));
    const now = Date.now();
    await Promise.all([live.beginCall(now), live.beginCall(now), live.beginCall(now)]);
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
