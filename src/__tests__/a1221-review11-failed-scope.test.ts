// SPDX-License-Identifier: Apache-2.0
/**
 * Before the fix: 2 of these failed (the FAILED project's private name sent under a sub-project's project_path, 4
 * requests; the retry stopped by a clock set back). The request guard, for a request made for a project, asked only
 * that project's layer and the names remembered for the process: the server's own project, FAILED (or holding a
 * member's private scope, never remembered because it is installed nowhere), was not asked. Now the server's project's
 * name-level reading applies to every request, except for a name the asking project itself installs from the public
 * registry (private-guard.ts serverWhy); the retry gate reads a count that only grows (callMark), no clock.
 *
 * Review 11 (2026-12-21), probes of review 9's FAILED fix that its own tests do not reach.
 *
 * 1. The server's project is FAILED (its root lockfile cannot be read). The agent asks what_should_i_know about the
 *    project's own private package (`zq-billing`, which the lockfile installs from a company host) with project_path
 *    set to a sub-project of the same repository (`svc`, a requirements.txt). The scoped layer reads svc alone; the
 *    FAILED layer is not asked (the guard asks only the request's own project), and nothing was remembered private
 *    because the failed project was never read. Control: the same call with the project read (not FAILED) withholds
 *    the name, because the read remembered it private for the process.
 * 2. The retry gate compares wall-clock times: a host clock set back after the failure stops every retry.
 *
 * Every request goes to a stubbed fetch (nothing leaves the process). Made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, privateNameInText, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

const { faults } = vi.hoisted(() => ({ faults: { on: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
vi.mock("../live/file-signature.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/file-signature.js")>();
  // Only the root project's npm lockfile fails to be read (svc has none).
  return {
    ...real,
    signatureMap: (files: string[]) => {
      if (faults.on && files.some((f) => /package-lock\.json$/.test(f))) throw new TypeError("zqTHROWNmessage");
      return real.signatureMap(files);
    },
  };
});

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

function writeProject(): void {
  const deps: Array<[string, string, string]> = [
    ["ms", "2.1.3", "registry.npmjs.org"],
    ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
  ];
  const files: Record<string, string> = {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) }),
    "package-lock.json": JSON.stringify(lock(deps)),
    "svc/requirements.txt": "requests==2.32.3\n",
  };
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(project, rel)), { recursive: true });
    fs.writeFileSync(path.join(project, rel), text);
  }
}

const walk: ProjectWalk = () => {
  const { entries, discovery } = scanProjectTree(project);
  return { groups: treeResolutionGroups(entries), discovery };
};

beforeEach(() => {
  resetPrivateGuard();
  faults.on = false;
  sent = [];
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r11-scope-")));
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
      return json({ error: "Not found" }, 404);
    }),
  );
  writeProject();
});

afterEach(() => {
  faults.on = false;
  vi.useRealTimers();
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

const TASK = "bump zq-billing to 2.0.0";
const PACKAGES = [{ name: "zq-billing", ecosystem: "npm", public: true, version: "2.0.0" }];

describe("review 11: the FAILED project's own private name, asked with project_path of its sub-project", () => {
  it("control: the project read, the name is withheld under the sub-project too (remembered private)", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.lookupPrivateReason("npm", "zq-billing")).not.toBeNull();
    await live.beginCall(callMark());
    const text = JSON.stringify(await dispatchTool("what_should_i_know", null, { task: TASK, packages: PACKAGES, project_path: path.join(project, "svc") }));
    expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
    expect(text).toContain("zq-billing");
  });

  it("FAILED: the same call sends nothing naming zq-billing", async () => {
    faults.on = true;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(false);
    expect(live.initFailure()).toContain("could not be read");
    expect(live.lookupPrivateReason("npm", "zq-billing")).toContain("could not be read");
    await new Promise((r) => setTimeout(r, 5));
    await live.beginCall(callMark());
    expect(live.initFailure()).not.toBeNull();
    const text = JSON.stringify(await dispatchTool("what_should_i_know", null, { task: TASK, packages: PACKAGES, project_path: path.join(project, "svc") }));
    expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
    // The lookup was refused by the server's project, and the answer says whose rule it was.
    expect(text).toContain("not sent: zq-billing is a private package (the project this server was started for");
  });
});

describe("review 11: the retry gate and the host clock", () => {
  it("a clock set back after the failure: the cause removed, calls keep answering FAILED (no retry) until the clock passes the failure", async () => {
    faults.on = true;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(false);
    faults.on = false;
    // The host clock is corrected back by an hour (NTP, a VM resumed, a user fixing the time zone).
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() - 60 * 60 * 1000);
    for (let i = 0; i < 3; i++) await live.beginCall(callMark());
    const stillFailed = live.initFailure();
    expect(stillFailed).toBeNull();
  });
});

/** A walk of `dir` as the server's would be (project-scope.ts liveIntelFor reads a project_path so). */
const walkOf = (dir: string): ProjectWalk => () => {
  const { entries, discovery } = scanProjectTree(dir);
  return { groups: treeResolutionGroups(entries), discovery };
};
const zqSent = () => sent.filter((s) => /zq/i.test(s));

describe("review 11: the server's own project's name-level reading applies to requests made for another project", () => {
  it("F2, read: a scope a member's .npmrc maps to a private registry, installed nowhere, is not sent under a sibling's project_path", async () => {
    fs.mkdirSync(path.join(project, "packages", "api"), { recursive: true });
    fs.writeFileSync(path.join(project, "packages", "api", "package.json"), JSON.stringify({ name: "api", version: "1.0.0" }));
    fs.writeFileSync(path.join(project, "packages", "api", ".npmrc"), "@zqco:registry=https://npm.zqcorp.dev/\n");
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    await live.beginCall(callMark());
    const text = JSON.stringify(await dispatchTool("what_should_i_know", null, { task: "add @zqco/vault 1.0.0", packages: [{ name: "@zqco/vault", ecosystem: "npm", public: true, version: "1.0.0" }], project_path: path.join(project, "svc") }));
    expect(zqSent()).toEqual([]);
    expect(text).toContain("@zqco/vault");
  });

  it("the reason names the server's project; a name the asking project installs publicly is exempt; never the server's default registry", () => {
    fs.writeFileSync(path.join(project, ".npmrc"), "registry=https://npm.zqcorp.dev/\n");
    faults.on = true;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(false);
    faults.on = false;
    // Another project, outside the server's tree (no .npmrc of the server's applies to it).
    const other = path.join(scratch, "other");
    fs.mkdirSync(other, { recursive: true });
    // It installs a PyPI package of the same name as the server's private npm one.
    fs.writeFileSync(path.join(other, "requirements.txt"), "requests==2.32.3\nzq-billing==1.0.0\n");
    const svc = new LiveIntelligence(null);
    expect(svc.readProject(other, walkOf(other))).toBe(true);
    const asked = (eco: string, name: string) => withPrivateContext(svc, () => guardRefusalReason(eco, name));
    // FAILED: every name the asking project does not install, with whose rule it is.
    expect(asked("npm", "zq-billing")).toBe(`the project this server was started for (${project}) withholds it: ${live.initFailure()}`);
    expect(asked("PyPI", "flask")).toContain(`the project this server was started for (${project})`);
    // svc installs requests from the public index: its own, and checked.
    expect(asked("PyPI", "requests")).toBeNull();
    // Exempt in the ecosystem it installs it in only: its PyPI zq-billing is its own, the npm one is not.
    expect(asked("PyPI", "zq-billing")).toBeNull();
    expect(asked("npm", "zq-billing")).toContain(`the project this server was started for (${project})`);
    // Free text made for svc (an embedding, a search term) is judged so too.
    expect(withPrivateContext(svc, () => privateNameInText("bump zq-billing soon"))?.why).toContain(`the project this server was started for (${project})`);
    // A word svc installs publicly is exempt; any other is withheld while the server's project cannot be read (its cost).
    expect(withPrivateContext(svc, () => privateNameInText("requests"))).toBeNull();
    // Read again: the server's npm default registry is private, but that is the server's business, not svc's.
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.registryPrivate("npm")).toMatch(/npm\.zqcorp\.dev/);
    expect(asked("npm", "left-pad")).toBeNull();
    // A request with no project's context asks every project, the server's included, as before.
    expect(guardRefusalReason("npm", "left-pad")).toMatch(/npm\.zqcorp\.dev/);
    svc.dispose();
  });

  it("a scoped scan still checks what the scanned project installs, while the server's project is FAILED or holds a private scope", async () => {
    // web: an npm project of its own (beside the server's), installing a @zqco package from the public registry.
    const web = path.join(scratch, "web");
    fs.mkdirSync(web, { recursive: true });
    const webDeps: Array<[string, string, string]> = [
      ["@zqco/util", "1.0.0", "registry.npmjs.org"],
      ["left-pad", "1.3.0", "registry.npmjs.org"],
    ];
    fs.writeFileSync(path.join(web, "package.json"), JSON.stringify({ name: "web", version: "1.0.0", dependencies: Object.fromEntries(webDeps.map(([n, v]) => [n, v])) }));
    fs.writeFileSync(path.join(web, "package-lock.json"), JSON.stringify(lock(webDeps)));
    fs.mkdirSync(path.join(project, "packages", "api"), { recursive: true });
    fs.writeFileSync(path.join(project, "packages", "api", "package.json"), JSON.stringify({ name: "api", version: "1.0.0" }));
    fs.writeFileSync(path.join(project, "packages", "api", ".npmrc"), "@zqco:registry=https://npm.zqcorp.dev/\n");
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    const scanned = async () => {
      sent = [];
      const scoped = new LiveIntelligence(null);
      expect(scoped.readProject(web, walkOf(web))).toBe(true);
      // Asked again each time (no answer from the cache): the requests are what is judged.
      const result = await scoped.scanVulnerabilities(web, { forceRefresh: true });
      scoped.dispose();
      return { result, osv: sent.filter((s) => /api\.osv\.dev/.test(s)).join(" ") };
    };
    // The server's project read: it maps @zqco to a private registry; web installs @zqco/util publicly, so it is checked.
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.lookupPrivateReason("npm", "@zqco/vault")).toMatch(/@zqco/);
    const read = await scanned();
    expect(read.result.offline).toBe(false);
    expect(read.result.totalScanned).toBe(2);
    expect(read.osv).toContain("left-pad");
    // The server's project FAILED: web's own dependencies are still checked, nothing refused whole.
    faults.on = true;
    expect(live.readProject(project, walk)).toBe(false);
    faults.on = false;
    const failed = await scanned();
    expect(failed.result.offline).toBe(false);
    expect(failed.result.totalScanned).toBe(2);
    expect(failed.osv).toContain("left-pad");
    expect(failed.result.privateExcluded).toBeUndefined();
  });

  it("one scoped layer scanned twice, the server's project going FAILED in between: the second scan checks what a fresh layer checks", async () => {
    const web = path.join(scratch, "web2");
    fs.mkdirSync(web, { recursive: true });
    const webDeps: Array<[string, string, string]> = [["left-pad", "1.3.0", "registry.npmjs.org"]];
    fs.writeFileSync(path.join(web, "package.json"), JSON.stringify({ name: "web", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }));
    fs.writeFileSync(path.join(web, "package-lock.json"), JSON.stringify(lock(webDeps)));
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walk)).toBe(true);
    const scoped = new LiveIntelligence(null);
    expect(scoped.readProject(web, walkOf(web))).toBe(true);
    expect((await scoped.scanVulnerabilities(web, { forceRefresh: true })).totalScanned).toBe(1);
    faults.on = true;
    expect(live.readProject(project, walk)).toBe(false);
    faults.on = false;
    const again = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    const fresh = new LiveIntelligence(null);
    expect(fresh.readProject(web, walkOf(web))).toBe(true);
    const freshScan = await fresh.scanVulnerabilities(web, { forceRefresh: true });
    expect(again.totalScanned).toBe(freshScan.totalScanned);
    expect(again.privateExcluded?.count ?? 0).toBe(freshScan.privateExcluded?.count ?? 0);
    expect(again.offline).toBe(false);
    scoped.dispose();
    fresh.dispose();
  });
});

describe("review 11, F3: the retry gate reads no clock", () => {
  it("a clock set forward or back at any point changes nothing: one retry per later call, none in the call that failed", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    faults.on = true;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    const retries = vi.spyOn(live, "readProjectYielding");
    // The call whose own init fails: the clock jumps back an hour while it reads.
    const first = callMark();
    vi.setSystemTime(Date.now() - 60 * 60 * 1000);
    expect(live.readProject(project, walk)).toBe(false);
    await live.beginCall(first);
    expect(retries).toHaveBeenCalledTimes(0);
    // Later calls, the clock jumping forward a day, then back two: each retries once (the cause still there).
    for (const jump of [24 * 60 * 60 * 1000, -48 * 60 * 60 * 1000, 0]) {
      vi.setSystemTime(Date.now() + jump);
      await live.beginCall(callMark());
    }
    expect(retries).toHaveBeenCalledTimes(3);
    expect(live.initFailure()).not.toBeNull();
    // The cause removed: the next call reads the project, whatever the clock says.
    faults.on = false;
    vi.setSystemTime(Date.now() - 365 * 24 * 60 * 60 * 1000);
    await live.beginCall(callMark());
    expect(live.initFailure()).toBeNull();
  });
});
