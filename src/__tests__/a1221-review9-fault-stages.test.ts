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
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { errorKind, INIT_FAILED_START } from "../live/init-failure.js";

/** The stage that throws now (null: none), and the message every thrown error carries: no answer may show it. */
const { faults, boom } = vi.hoisted(() => {
  // `hold`: a promise the next dependency-set build waits on (a retry held between its steps, review 11).
  const faults = { stage: null as string | null, message: "zqTHROWNmessage", hold: null as Promise<void> | null };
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
      const hold = faults.hold;
      if (hold) {
        faults.hold = null;
        yield hold;
      }
      return yield* real.dedupeDependenciesSteps(...args);
    },
  };
});
vi.mock("../live/resolution.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/resolution.js")>();
  // Before any group is resolved: the Python manifests the walk found with no lockfile (review 11, X09).
  return { ...real, unlockedPythonGroups: (...args: Parameters<typeof real.unlockedPythonGroups>) => (boom("listing manifests"), real.unlockedPythonGroups(...args)) };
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
  await live.beginCall(callMark());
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
  faults.hold = null;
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
    await live.beginCall(callMark());
    expect(live.initFailure()).toBeNull();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).not.toBeNull();
    expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
  });

  it("a re-resolution whose rebuild of the dependency set throws is FAILED too, never the set half built (review 13, M10)", () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.getAuditDeps().map((d) => d.name)).toContain("ms");
    // The lockfile changes; its groups re-resolve, and the rebuild after them throws.
    const lockfile = path.join(project, "package-lock.json");
    fs.writeFileSync(lockfile, `${fs.readFileSync(lockfile, "utf8")}\n`);
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "building the dependency set";
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.initFailure()).toContain(`${INIT_FAILED_START}: building the dependency set stopped with TypeError`);
    expect(live.isInitialized()).toBe(false);
    expect(live.getAuditDeps()).toEqual([]);
    for (const [eco, name] of [...PRIVATE, ["npm", "ms"]]) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toContain(INIT_FAILED_START);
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
    await live.beginCall(callMark());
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
    const calledAt = callMark();
    expect(live.readProject(project, walk)).toBe(false);
    const spy = vi.spyOn(live, "readProjectYielding");
    await live.beginCall(calledAt);
    expect(spy).not.toHaveBeenCalled();
    await new Promise((resolve) => setTimeout(resolve, 5));
    const now = callMark();
    await Promise.all([live.beginCall(now), live.beginCall(now), live.beginCall(now)]);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  // ---------------------------------------------------------------------------------------------------------------
  // Review 11 (2026-12-21), F5: the decision lines of review 9's fix that no test reached.
  // ---------------------------------------------------------------------------------------------------------------

  for (const how of ["readProject", "readProjectYielding"] as const) {
    it(`a throw before the groups are read (the Python manifests with no lockfile, ${how}) is FAILED, not "not yet read" (X09)`, async () => {
      faults.stage = "listing manifests";
      const live = new LiveIntelligence(null);
      const read = how === "readProject" ? live.readProject(project, walk) : await live.readProjectYielding(project, walk);
      expect(read).toBe(false);
      expect(live.initFailure()).toContain(`${INIT_FAILED_START}: walking the project tree stopped with TypeError`);
      for (const [eco, name] of [...PRIVATE, ["npm", "ms"]]) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).toContain(INIT_FAILED_START);
    });
  }

  it("a walk that throws keeps the folder it was started in as the project root (X10)", () => {
    const live = new LiveIntelligence(null);
    expect(
      live.readProject(project, () => {
        throw new SyntaxError(faults.message);
      }),
    ).toBe(false);
    expect(live.getProjectRoot()).toBe(project);
  });

  it("a retry held between its steps is FAILED until it finishes: every request-path reader answers with the failure (X05)", async () => {
    faults.stage = "resolving versions";
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(false);
    const reason = live.initFailure() ?? "";
    faults.stage = null;
    let release: () => void = () => undefined;
    faults.hold = new Promise<void>((resolve) => (release = resolve));
    const retry = live.retryInit();
    for (let i = 0; i < 200 && faults.hold !== null; i++) await new Promise((resolve) => setTimeout(resolve, 10));
    // Held inside the dependency set's build: the fresh rules and groups are in, the set is not.
    expect(faults.hold).toBeNull();
    expect(live.initFailure()).toBe(reason);
    expect(live.isInitialized()).toBe(false);
    for (const [eco, name] of [...PRIVATE, ["npm", "ms"], ["PyPI", "requests"]]) {
      expect(live.privateReason(eco, name), `privateReason ${eco} ${name}`).toBe(reason);
      expect(live.lookupPrivateReason(eco, name), `lookupPrivateReason ${eco} ${name}`).toBe(reason);
      expect(live.privateRegistryRuleCovers(eco, name), `privateRegistryRuleCovers ${eco} ${name}`).toBe(false);
      expect(withPrivateContext(live, () => guardRefusalReason(eco, name)), `guard, this project ${eco} ${name}`).toBe(reason);
      expect(guardRefusalReason(eco, name), `guard, no project ${eco} ${name}`).toBe(reason);
    }
    expect(live.privateAnywhere("ms")).toBe(reason);
    expect(live.registryPrivate("npm")).toBe(reason);
    expect(live.indexNotRead(reason)).toBe(true);
    expect(live.getRegistryNotice()).toBeNull();
    expect((await live.scanVulnerabilities(project)).uncheckedReason).toBe(reason);
    expect(sent).toEqual([]);
    release();
    expect(await retry).toBe(true);
    expect(live.initFailure()).toBeNull();
    expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
  });

  it("a scan started before the failure is neither stored nor handed out after it, nor after the recovery (X01, X02)", async () => {
    // A version no other test scans: the warm-up must ask OSV.dev, not answer from an earlier test's cached answer.
    for (const file of ["package.json", "package-lock.json"]) fs.writeFileSync(path.join(project, file), fs.readFileSync(path.join(project, file), "utf8").replaceAll("2.1.3", "2.0.0"));
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    // OSV.dev holds its answer to the warm-up's batch until released.
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const real = globalThis.fetch;
    let asked = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        asked = true;
        await held;
        return real(input, init);
      }),
    );
    live.startVulnerabilityWarmup(project);
    // The warm-up's batch is out (held at OSV.dev) before anything changes: a scan in flight across the failure.
    for (let i = 0; i < 500 && !asked; i++) await new Promise((resolve) => setTimeout(resolve, 10));
    expect(asked).toBe(true);
    // The lockfile gains a dependency, and its re-resolution throws.
    const lockfile = path.join(project, "package-lock.json");
    const json = JSON.parse(fs.readFileSync(lockfile, "utf8")) as { packages: Record<string, unknown> };
    json.packages["node_modules/left-pad"] = { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", integrity: `sha512-${"A".repeat(86)}==` };
    fs.writeFileSync(lockfile, JSON.stringify(json));
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "resolving versions";
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.initFailure()).not.toBeNull();
    faults.stage = null;
    await live.beginCall(callMark());
    expect(live.initFailure()).toBeNull();
    // The old batch answers now: about the set before the failure (without left-pad).
    release();
    await new Promise((resolve) => setTimeout(resolve, 50));
    const stored = live.getVulnerabilities();
    if (stored) expect(stored.totalScanned, "a scan of the old set is not stored").not.toBe(1);
    const now = await live.ensureVulnerabilities(project, 10_000);
    expect(now?.totalScanned, "a scan of the set read after the recovery").toBe(2);
  });

  it("one that is answered while the project is not read is not stored either (X02)", async () => {
    // A version no other test scans: the warm-up must ask OSV.dev, not answer from an earlier test's cached answer.
    for (const file of ["package.json", "package-lock.json"]) fs.writeFileSync(path.join(project, file), fs.readFileSync(path.join(project, file), "utf8").replaceAll("2.1.3", "2.1.0"));
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    // OSV.dev holds its answer to the warm-up's batch until released.
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (release = resolve));
    const real = globalThis.fetch;
    let asked = false;
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
        asked = true;
        await held;
        return real(input, init);
      }),
    );
    live.startVulnerabilityWarmup(project);
    // The warm-up's batch is out (held at OSV.dev) before anything changes: a scan in flight across the failure.
    for (let i = 0; i < 500 && !asked; i++) await new Promise((resolve) => setTimeout(resolve, 10));
    expect(asked).toBe(true);
    // The lockfile gains a dependency, and its re-resolution throws.
    const lockfile = path.join(project, "package-lock.json");
    const json = JSON.parse(fs.readFileSync(lockfile, "utf8")) as { packages: Record<string, unknown> };
    json.packages["node_modules/left-pad"] = { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz", integrity: `sha512-${"A".repeat(86)}==` };
    fs.writeFileSync(lockfile, JSON.stringify(json));
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "resolving versions";
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.initFailure()).not.toBeNull();
    // (The recovery starts a count of its own; until then only the failure says that the set is another.)
    release();
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(live.initFailure()).not.toBeNull();
    expect(live.getVulnerabilities(), "a scan of the set before the failure").toBeNull();
    faults.stage = null;
    await live.beginCall(callMark());
    const now = await live.ensureVulnerabilities(project, 10_000);
    expect(now?.totalScanned, "a scan of the set read after the recovery").toBe(2);
  });

  it("a re-resolution that fails leaves no group, row or private entry of the set before it (X03, X04, X22)", () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.lockfileFor(project, "npm")).not.toBeNull();
    expect(live.getResolvedDeps().length).toBeGreaterThan(0);
    expect(live.getPrivateDependencies().length).toBeGreaterThan(0);
    expect(live.getPrivateAuditDeps().length).toBeGreaterThan(0);
    const lockfile = path.join(project, "package-lock.json");
    fs.writeFileSync(lockfile, `${fs.readFileSync(lockfile, "utf8")}\n`);
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "resolving versions";
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.lockfileFor(project, "npm")).toBeNull();
    expect(live.getResolvedDeps()).toEqual([]);
    expect(live.getPrivateDependencies()).toEqual([]);
    expect(live.getPrivateAuditDeps()).toEqual([]);
  });

  it("vulnerability_scan with project_path naming a project that cannot be read answers NOT CHECKED with why (X15)", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    const other = path.join(scratch, "other");
    fs.mkdirSync(other, { recursive: true });
    fs.writeFileSync(path.join(other, "package.json"), JSON.stringify({ name: "other", version: "1.0.0", dependencies: { ms: "2.1.3" } }));
    fs.writeFileSync(path.join(other, "package-lock.json"), JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])));
    faults.stage = "reading a lockfile";
    const answer = JSON.parse(await call(live, "vulnerability_scan", { project_path: other })) as { structuredContent: { summary?: string } };
    expect(answer.structuredContent.summary).toMatch(new RegExp(`^NOT CHECKED: ${INIT_FAILED_START}: reading a lockfile stopped with TypeError`));
  });

  it("the briefing leads with NOT CHECKED and the reason while the project cannot be read (X18)", async () => {
    faults.stage = "resolving versions";
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(false);
    const answer = JSON.parse(await call(live, "what_should_i_know", { task: "bump ms to 2.1.3" })) as { structuredContent: { summary: string } };
    expect(answer.structuredContent.summary.startsWith(`NOT CHECKED: ${live.initFailure()}.`)).toBe(true);
  });

  it("upgrade_planner re-resolves before it plans: a re-resolution that throws is FAILED and said (X19)", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    const lockfile = path.join(project, "package-lock.json");
    fs.writeFileSync(lockfile, `${fs.readFileSync(lockfile, "utf8")}\n`);
    fs.utimesSync(lockfile, new Date(), new Date(Date.now() + 5_000));
    faults.stage = "resolving versions";
    const answer = JSON.parse(JSON.stringify(await dispatchTool("upgrade_planner", null, {}))) as { structuredContent: { summary: string } };
    expect(answer.structuredContent.summary).toMatch(new RegExp(`^NOT CHECKED: ${INIT_FAILED_START}: resolving versions stopped with TypeError`));
  });

  it("a project that is read is not read again by retryInit (X07)", async () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    const reads = vi.spyOn(live, "readProjectYielding");
    expect(await live.retryInit()).toBe(false);
    expect(reads).not.toHaveBeenCalled();
  });

  it("an error's kind is its class name only when that is a plain word: a name carrying text is never quoted (X21)", () => {
    expect(errorKind(new RangeError("zq"))).toBe("RangeError");
    for (const name of ["C:\\zq\\secret.txt", "zq secret", "Type Error", "x".repeat(41), ""]) expect(errorKind(Object.assign(new Error("m"), { name })), name).toBe("an error");
    expect(errorKind("zq a string thrown")).toBe("an error");
  });
});
