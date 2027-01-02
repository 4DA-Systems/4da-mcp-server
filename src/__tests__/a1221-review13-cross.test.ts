// SPDX-License-Identifier: Apache-2.0
/**
 * Review 13 (2026-12-21) of privacy round 5 (private-guard.ts serverWhy), and the fixes of round 6: the server's guard
 * entry is never dropped while its folder is away (F1); in the read state the exemption for the asking project's own
 * public package mirrors the remembered rule (only in the ecosystem where the server's project holds the name private),
 * while FAILED it stays the ecosystem asked (F2, the lead's decision); the exemption covers the folded spelling of a
 * name whose raw spelling is exempt (F3); a request naming no ecosystem is judged by the server's project (M01). Every
 * request goes to a stubbed fetch (nothing leaves the process); every made-up name carries `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, type PrivateNameSource, privateNameInText, refusePrivateRequest, registerPrivateNames, resetPrivateGuard, SERVER_SOURCE_KEY, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

const { faults } = vi.hoisted(() => ({ faults: { on: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
vi.mock("../live/file-signature.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/file-signature.js")>();
  return {
    ...real,
    signatureMap: (files: string[]) => {
      // Only the server project's root npm lockfile fails to be read.
      if (faults.on && files.some((f) => /[\\/]project[\\/]package-lock\.json$/.test(f))) throw new TypeError("zqTHROWNmessage");
      return real.signatureMap(files);
    },
  };
});

const BASE = path.join(os.tmpdir(), "4da-a1221-review13");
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
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
};
const walkOf = (dir: string): ProjectWalk => () => {
  const { entries, discovery } = scanProjectTree(dir);
  return { groups: treeResolutionGroups(entries), discovery };
};
const zqSent = () => sent.filter((s) => /zq/i.test(s));

beforeEach(() => {
  resetPrivateGuard();
  faults.on = false;
  sent = [];
  fs.mkdirSync(BASE, { recursive: true });
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(BASE, "ut-")));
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
  // The server's project: zq-billing from a company host (private by its lockfile), ms public.
  const deps: Array<[string, string, string]> = [
    ["ms", "2.1.3", "registry.npmjs.org"],
    ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
  ];
  write(project, {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) }),
    "package-lock.json": JSON.stringify(lock(deps)),
  });
});

afterEach(() => {
  faults.on = false;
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
    // left for the sweep
  }
});

/** A project of its own, outside the server's tree, installing the PyPI package zq-billing (and requests) publicly. */
function otherWithPyPiTwin(): string {
  const other = path.join(scratch, "other");
  write(other, { "requirements.txt": "requests==2.32.3\nzq-billing==1.0.0\n" });
  return other;
}

/** The server's layer, read (or FAILED: its root npm lockfile throws while `faults.on`), registered as the singleton. */
function server(failed: boolean): LiveIntelligence {
  faults.on = failed;
  const live = new LiveIntelligence(null);
  setLiveIntelligence(live);
  expect(live.readProject(project, walkOf(project))).toBe(!failed);
  return live;
}

/** A layer of its own for `dir` (a project_path request's), read. */
function layerOf(dir: string): LiveIntelligence {
  const live = new LiveIntelligence(null);
  expect(live.readProject(dir, walkOf(dir))).toBe(true);
  return live;
}

/** The guard's refusal of a request made for `own`'s project, or null when it would be sent. */
function refusal(own: LiveIntelligence | null, url: string, body?: string): string | null {
  try {
    if (own) withPrivateContext(own, () => refusePrivateRequest(url, { body }));
    else refusePrivateRequest(url, { body });
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

/** A project outside the server's tree installing only public packages none of the server's project names. */
function plainOther(): string {
  const other = path.join(scratch, "other");
  write(other, { "requirements.txt": "requests==2.32.3\n" });
  return other;
}

const SCOPE_RULE = "@zqco:registry=https://npm.zqcorp.dev/\n";

describe("review 13, F1: the server's guard entry is kept while its folder is away", () => {
  it("Before the fix: one request made outside any project while the FAILED server's folder was renamed away dropped the server's entry, and a project_path request then sent zq-billing", () => {
    const live = server(true);
    const svc = layerOf(plainOther());
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).not.toBeNull();
    // The folder moves away (a rename, a re-clone, a sync tool) while a request naming a package is judged outside any project.
    fs.renameSync(project, `${project}-away`);
    let outside: string | null = null;
    try {
      outside = guardRefusalReason("npm", "left-pad");
    } finally {
      fs.renameSync(`${project}-away`, project);
    }
    // Outside any project the FAILED server still holds every name.
    expect(outside).not.toBeNull();
    expect(live.initFailure()).not.toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).not.toBeNull();
    expect(refusal(svc, "https://registry.npmjs.org/zq-billing")).not.toBeNull();
    svc.dispose();
  });

  it("the folder gone for good while the server stays FAILED: every later call, for another project and outside any, is still closed", async () => {
    const live = server(true);
    const svc = layerOf(plainOther());
    fs.rmSync(project, { recursive: true, force: true });
    for (let call = 0; call < 3; call++) {
      // Each call first retries the FAILED read (the folder is gone: it stays FAILED).
      await live.beginCall(callMark());
      expect(live.initFailure(), `call ${call}`).not.toBeNull();
      expect(guardRefusalReason("npm", "left-pad"), `call ${call}: outside any project`).not.toBeNull();
      expect(refusal(null, "https://registry.npmjs.org/zq-billing"), `call ${call}: outside any project`).not.toBeNull();
      expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing")), `call ${call}: for another project`).toMatch(/^the project this server was started for/);
      expect(refusal(svc, "https://api.osv.dev/v1/query", JSON.stringify({ package: { name: "zq-billing", ecosystem: "npm" } })), `call ${call}`).not.toBeNull();
      expect(refusal(svc, "https://hn.algolia.com/api/v1/search?query=zq-billing"), `call ${call}: an HN term`).not.toBeNull();
      // The asked project's own public packages stay checkable.
      expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "requests")), `call ${call}`).toBeNull();
    }
    svc.dispose();
  });

  it("gone and back in the read state with a scope rule: a project_path request still withholds the scope's names", () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server(false);
    const svc = layerOf(plainOther());
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "@zqco/vault"))).not.toBeNull();
    fs.renameSync(project, `${project}-away`);
    try {
      // Judged outside any project while the folder is away: the server's rules still answer.
      expect(guardRefusalReason("npm", "@zqco/vault")).not.toBeNull();
      expect(guardRefusalReason("npm", "left-pad")).toBeNull();
    } finally {
      fs.renameSync(`${project}-away`, project);
    }
    // Before the fix: the entry was gone, and nothing else remembers a scope rule no lockfile installs.
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "@zqco/vault"))).toMatch(/^the project this server was started for/);
    expect(refusal(svc, "https://registry.npmjs.org/@zqco%2fvault")).not.toBeNull();
    expect(withPrivateContext(svc, () => privateNameInText("bump @zqco/vault"))).not.toBeNull();
    svc.dispose();
  });
});

describe("the server's folder away during a call (round 6, beside review 13's F1)", () => {
  it("Before the fix: read state, a call made while the folder was away read the rules again from nothing, and that call sent the scope's names", async () => {
    write(project, { ".npmrc": SCOPE_RULE });
    const live = server(false);
    const svc = layerOf(plainOther());
    fs.renameSync(project, `${project}-away`);
    try {
      // The top of a tool call: the rules are read again when a file they came from changed (here: is gone).
      await live.beginCall(callMark());
      live.refreshIfLockfilesChanged();
      expect(live.initFailure()).toBeNull();
      expect(guardRefusalReason("npm", "@zqco/vault")).not.toBeNull();
      expect(withPrivateContext(svc, () => guardRefusalReason("npm", "@zqco/vault"))).toMatch(/^the project this server was started for/);
      expect(refusal(svc, "https://registry.npmjs.org/@zqco%2fvault")).not.toBeNull();
      expect(live.getAuditDeps().map((d) => d.name)).toContain("ms");
    } finally {
      fs.renameSync(`${project}-away`, project);
    }
    // Back: read as before, the rule still there.
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(guardRefusalReason("npm", "@zqco/vault")).not.toBeNull();
    expect(live.getAuditDeps().map((d) => d.name)).toContain("ms");
    // A rule removed from a file that is still there is read as removed: only what a gone file or folder held is kept
    // (round 7: a file deleted for good keeps its rules until a restart; a1221-review14-privacy).
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    await live.beginCall(callMark());
    expect(guardRefusalReason("npm", "@zqco/vault")).toBeNull();
    svc.dispose();
  });
});

describe("review 13, F2: the exemption across ecosystems, read state and FAILED", () => {
  it("read state, the review's twin: the server's npm-private zq-billing is withheld for `other` in free text and as other's own PyPI lookup", () => {
    server(false);
    const svc = layerOf(otherWithPyPiTwin());
    // The names remembered for the process hold it in the asked layer's own reading (it was so before the fix too).
    expect(withPrivateContext(svc, () => privateNameInText("zq-billing"))).not.toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zq-billing"))).not.toBeNull();
    expect(refusal(svc, "https://pypi.org/pypi/zq-billing/json")).not.toBeNull();
    svc.dispose();
  });

  it("Before the fix: read state, a bare scope the server's project maps to a private npm registry was sent as other's own PyPI package (nothing remembers a scope no lockfile installs)", () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server(false);
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "requests==2.32.3\nzqco==1.0.0\n" });
    const svc = layerOf(other);
    expect(svc.installsPublicly("PyPI", "zqco")).toBe(true);
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zqco"))).toMatch(/^the project this server was started for/);
    expect(withPrivateContext(svc, () => privateNameInText("zqco"))?.why).toMatch(/^the project this server was started for/);
    expect(refusal(svc, "https://pypi.org/pypi/zqco/json")).not.toBeNull();
    expect(refusal(svc, "https://hn.algolia.com/api/v1/search?query=zqco")).not.toBeNull();
    svc.dispose();
  });

  it("read state, control: the asked project installs the name publicly in the ecosystem where the server's project holds it private: checked", () => {
    server(false);
    const other = path.join(scratch, "other");
    const deps: Array<[string, string, string]> = [["zq-billing", "1.2.0", "registry.npmjs.org"]];
    write(other, { "package.json": JSON.stringify({ name: "other", version: "1.0.0", dependencies: { "zq-billing": "1.2.0" } }), "package-lock.json": JSON.stringify(lock(deps)) });
    const svc = layerOf(other);
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).toBeNull();
    expect(refusal(svc, "https://registry.npmjs.org/zq-billing")).toBeNull();
    svc.dispose();
  });

  it("read state (round 7, the accepted cost): a name the server's project takes from git in one ecosystem withholds the asked project's public package of that name in another, unless it installs it in that one too", () => {
    write(project, { "requirements.txt": "zq-gitname @ git+https://git.zqcorp.dev/zq-gitname.git\n" });
    server(false);
    const other = path.join(scratch, "other");
    const deps: Array<[string, string, string]> = [["zq-gitname", "1.0.0", "registry.npmjs.org"]];
    write(other, { "package.json": JSON.stringify({ name: "other", version: "1.0.0", dependencies: { "zq-gitname": "1.0.0" } }), "package-lock.json": JSON.stringify(lock(deps)) });
    const svc = layerOf(other);
    // Round 6 exempted it in the ecosystem asked, chosen from the reason's words (review 14, F3, F5); now every reason
    // must be exempt where it holds the name: the git one holds it in PyPI, which `other` does not install it from.
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-gitname"))).toMatch(/^the project this server was started for/);
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zq-gitname"))).not.toBeNull();
    svc.dispose();
    // The same project installing it from PyPI's public index too: every reason exempt, checked.
    const both = path.join(scratch, "both");
    write(both, { "package.json": JSON.stringify({ name: "both", version: "1.0.0", dependencies: { "zq-gitname": "1.0.0" } }), "package-lock.json": JSON.stringify(lock(deps)), "requirements.txt": "zq-gitname==1.0.0\n" });
    const twice = layerOf(both);
    expect(withPrivateContext(twice, () => guardRefusalReason("npm", "zq-gitname"))).toBeNull();
    twice.dispose();
  });

  it("FAILED, the review's twin (the lead's decision): the asked project's own PyPI zq-billing is still checked, since where the server's project holds it private is not known; npm's is withheld", () => {
    server(true);
    const svc = layerOf(otherWithPyPiTwin());
    expect(withPrivateContext(svc, () => privateNameInText("zq-billing"))).toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zq-billing"))).toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).toMatch(/^the project this server was started for/);
    expect(refusal(svc, "https://registry.npmjs.org/zq-billing")).not.toBeNull();
    svc.dispose();
  });

  it("FAILED, end to end: what_should_i_know with project_path=other checks other's PyPI zq-billing and sends no npm request naming it", async () => {
    const live = server(true);
    await live.beginCall(callMark());
    const other = otherWithPyPiTwin();
    const text = JSON.stringify(await dispatchTool("what_should_i_know", null, { task: "zq-billing", packages: [{ name: "zq-billing", ecosystem: "PyPI", public: true, version: "1.0.0" }], project_path: other }));
    expect(zqSent().length).toBeGreaterThan(0);
    for (const s of zqSent()) expect(s).toMatch(/"ecosystem":"PyPI"|^https:\/\/pypi\.org\//);
    expect(zqSent().filter((s) => /registry\.npmjs\.org|"ecosystem":"npm"/.test(s))).toEqual([]);
    expect(text).toContain('"basis":"confirmed public by you"');
  });

  it("read state, end to end, control: the same call sends nothing naming zq-billing", async () => {
    const live = server(false);
    await live.beginCall(callMark());
    const other = otherWithPyPiTwin();
    await dispatchTool("what_should_i_know", null, { task: "zq-billing", packages: [{ name: "zq-billing", ecosystem: "PyPI", public: true, version: "1.0.0" }], project_path: other });
    expect(zqSent()).toEqual([]);
  });
});

describe("review 13, M01: a request naming no ecosystem, made for another project, is judged by the server's project", () => {
  it("FAILED: an HN term and embeddings text naming zq-billing are refused for a project that does not install it", () => {
    server(true);
    const svc = layerOf(plainOther());
    expect(refusal(svc, "https://hn.algolia.com/api/v1/search?query=zq-billing")).toMatch(/the project this server was started for/);
    expect(refusal(svc, "https://api.github.com/repos/zqcorp/zq-billing")).toMatch(/the project this server was started for/);
    expect(withPrivateContext(svc, () => privateNameInText("migrate zq-billing to v2"))?.why).toMatch(/^the project this server was started for/);
    svc.dispose();
  });

  it("read state: an HN term and embeddings text naming the server's private scope are refused for another project", () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server(false);
    const svc = layerOf(plainOther());
    expect(refusal(svc, "https://hn.algolia.com/api/v1/search?query=%40zqco%2Fvault")).toMatch(/the project this server was started for/);
    expect(withPrivateContext(svc, () => privateNameInText("bump @zqco/vault"))?.why).toMatch(/^the project this server was started for/);
    expect(refusal(svc, "https://hn.algolia.com/api/v1/search?query=requests")).toBeNull();
    svc.dispose();
  });
});

describe("project_path spelled differently (review 13)", () => {
  it("case, trailing separator, `..`, a junction: FAILED, nothing naming zq sent either way", async () => {
    const live = server(true);
    await live.beginCall(callMark());
    const spellings = [path.join(project, "sub", ".."), `${project}${path.sep}`];
    if (process.platform === "win32") {
      const junction = path.join(scratch, "j");
      fs.symlinkSync(project, junction, "junction");
      spellings.push(project.toUpperCase(), junction);
    }
    for (const p of spellings) {
      sent = [];
      await dispatchTool("what_should_i_know", null, { task: "bump zq-billing", packages: [{ name: "zq-billing", ecosystem: "npm", public: true, version: "2.0.0" }], project_path: p });
      expect(zqSent(), p).toEqual([]);
    }
  });
});

describe("review 13, F3: the exemption covers the name however it is spelled", () => {
  it("Before the fix: a scoped scan after the server went FAILED refused a dependency whose name folds (U+2010), and a fresh layer's scan lost it", async () => {
    // web installs ms and a name a look-alike dash folds (U+2010): the guard asks the raw and the folded spelling.
    const web = path.join(scratch, "web");
    const webDeps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["left\u2010pad", "1.3.0", "registry.npmjs.org"],
    ];
    write(web, { "package.json": JSON.stringify({ name: "web", version: "1.0.0", dependencies: Object.fromEntries(webDeps.map(([n, v]) => [n, v])) }), "package-lock.json": JSON.stringify(lock(webDeps)) });
    const live = server(false);
    const scoped = layerOf(web);
    const first = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    faults.on = true;
    expect(live.readProject(project, walkOf(project))).toBe(false);
    faults.on = false;
    sent = [];
    const again = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    const fresh = layerOf(web);
    const freshScan = await fresh.scanVulnerabilities(web, { forceRefresh: true });
    expect(withPrivateContext(fresh, () => guardRefusalReason("npm", "left\u2010pad"))).toBeNull();
    // A name it does not install is still withheld while the server's project is FAILED.
    expect(withPrivateContext(fresh, () => guardRefusalReason("npm", "left-pad"))).not.toBeNull();
    scoped.dispose();
    fresh.dispose();
    expect(first.totalScanned).toBe(2);
    expect(again.offline).toBe(false);
    expect(again.totalScanned).toBe(2);
    expect(freshScan.totalScanned).toBe(2);
    expect(freshScan.privateExcluded ?? 0).toBe(0);
  });
});

describe("the server's reading, asked by a source that reads only the names it is given (review 13: the lines of M02, M03, M04)", () => {
  it("the folded spelling is asked, each ecosystem is asked for free text, and one exempt ecosystem does not end the check", () => {
    const rules = new Map([
      ["npm\0left-pad", "npm"],
      ["npm\0zq-two", "npm"],
      ["PyPI\0zq-two", "PyPI"],
      ["PyPI\0zq-py", "PyPI"],
    ]);
    const match = (eco: string, n: string) => (rules.has(`${eco}\0${n}`) ? { ecosystem: eco, why: `zq rule: ${n} in ${eco}` } : null);
    // No privateMatches: each answer stands for the ecosystem it was asked in.
    const fake: PrivateNameSource = { privateReason: (eco, n) => match(eco, n)?.why ?? null, getProjectRoot: () => null };
    registerPrivateNames(fake, SERVER_SOURCE_KEY);
    const own: PrivateNameSource = { privateReason: () => null, installsPublicly: (eco, n) => eco === "npm" && n === "zq-two" };
    const ask = (eco: string | null, name: string) => withPrivateContext(own, () => (eco ? guardRefusalReason(eco, name) : (privateNameInText(name)?.why ?? null)));
    // The folded spelling (U+2010 folds to `-`), which this source does not read itself.
    expect(ask("npm", "left\u2010pad")).toBe("the project this server was started for withholds it: zq rule: left-pad in npm");
    // Free text reaches PyPI, the one ecosystem that holds zq-py.
    expect(ask(null, "zq-py")).toBe("the project this server was started for withholds it: zq rule: zq-py in PyPI");
    // Free text: npm's zq-two is the asking project's own public package; PyPI's is not, and still withholds it.
    expect(ask(null, "zq-two")).toBe("the project this server was started for withholds it: zq rule: zq-two in PyPI");
    // Controls: the asking project's own public npm package, and a name no rule holds.
    expect(ask("npm", "zq-two")).toBeNull();
    expect(ask("PyPI", "zq-two")).not.toBeNull();
    expect(ask(null, "requests")).toBeNull();
    // With every reason listed (privateMatches, round 7): zq-two is private in PyPI too, which the asking project does
    // not install it from, so its npm lookup is withheld as well.
    resetPrivateGuard();
    const every: PrivateNameSource = { ...fake, privateMatches: (_eco, n) => [...rules.values()].filter((e) => rules.has(`${e}\0${n}`)).map((e) => ({ ecosystem: e, why: `zq rule: ${n} in ${e}` })) };
    registerPrivateNames(every, SERVER_SOURCE_KEY);
    expect(ask("npm", "zq-two")).toBe("the project this server was started for withholds it: zq rule: zq-two in PyPI");
    expect(ask("npm", "left-pad")).toBe("the project this server was started for withholds it: zq rule: left-pad in npm");
    expect(ask(null, "requests")).toBeNull();
  });
});
