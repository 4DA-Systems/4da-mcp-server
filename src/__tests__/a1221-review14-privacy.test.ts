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
import { callMark, LiveIntelligence, PROJECT_FOLDER, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, nameForms, privateNameInText, refusePrivateRequest, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { initFailureReason, noProjectReason } from "../live/init-failure.js";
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

const BASE = path.join(os.tmpdir(), "4da-a1221-review14");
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

const SCOPE_RULE = "@zqco:registry=https://npm.zqcorp.dev/\n";
const HELD = /which is no longer there(: kept until it is back|, is back) or, with the project still there, for 3 seconds/;
/**
 * A folder's modification time moved to a fixed point no earlier write can have: a file created in it within the same
 * timestamp tick as the folder's last stat (Linux keeps coarse times) is then seen by the stat-only checks, whatever the
 * machine's speed. Never the clock.
 */
let ticks = 0;
const touch = (dir: string) => {
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(dir, at, at);
};

afterEach(() => {
  vi.restoreAllMocks();
});

function server14(failed: boolean, root = project, walk: ProjectWalk = walkOf(root)): LiveIntelligence {
  faults.on = failed;
  const live = new LiveIntelligence(null);
  setLiveIntelligence(live);
  expect(live.readProject(root, walk)).toBe(!failed);
  return live;
}
function layer14(dir: string): LiveIntelligence {
  const live = new LiveIntelligence(null);
  expect(live.readProject(dir, walkOf(dir))).toBe(true);
  return live;
}
function refusal14(own: LiveIntelligence | null, url: string, body?: string): string | null {
  try {
    if (own) withPrivateContext(own, () => refusePrivateRequest(url, { body }));
    else refusePrivateRequest(url, { body });
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}
const osvBody = (name: string, ecosystem: string) => JSON.stringify({ package: { name, ecosystem } });
/** A project of its own beside the server's, installing only `requests` (and `extra` lines) from PyPI. */
function other14(extra = ""): string {
  const other = path.join(scratch, "other");
  write(other, { "requirements.txt": `requests==2.32.3\n${extra}` });
  return other;
}
/** A tool call's start, then the refresh a tool runs (main.ts, tool-dispatch.ts). */
async function call(live: LiveIntelligence): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}
/** The project folder replaced by an empty one of the same name while `during` runs, then put back. */
async function emptied<T>(during: () => Promise<T>): Promise<T> {
  fs.renameSync(project, `${project}-away`);
  fs.mkdirSync(project);
  try {
    return await during();
  } finally {
    fs.rmSync(project, { recursive: true, force: true });
    fs.renameSync(`${project}-away`, project);
  }
}

describe("rule 1: a layer leaves FAILED only when a retry reads a project (review 14, F1)", () => {
  it("Before the fix: FAILED, the folder briefly replaced by an EMPTY folder during a retry: the retry read nothing, left FAILED, and zq-billing was sent once the folder was back", async () => {
    const live = server14(true);
    const svc = layer14(other14());
    await emptied(async () => {
      faults.on = false;
      await live.beginCall(callMark());
      expect(live.initFailure()).not.toBeNull();
    });
    // The real folder back, the fault still there: FAILED; then the fault gone: read, every rule.
    faults.on = true;
    await call(live);
    expect(live.initFailure()).not.toBeNull();
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    faults.on = false;
    await call(live);
    expect(live.initFailure()).toBeNull();
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).not.toBeNull();
    expect(refusal14(svc, "https://registry.npmjs.org/zq-billing")).not.toBeNull();
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    svc.dispose();
  });

  it("FAILED, the folder replaced by an empty one for three calls: closed throughout, the reason saying no project was found there, a walk each call; restored: the real project read, with every rule", async () => {
    write(project, { ".npmrc": SCOPE_RULE });
    let walks = 0;
    const walk = walkOf(project);
    const live = server14(true, project, () => (walks++, walk()));
    const svc = layer14(other14());
    faults.on = false;
    walks = 0;
    await emptied(async () => {
      for (let i = 0; i < 3; i++) {
        await call(live);
        // Round 8 (review 15, F5): the reason says the retry found no project there, names the folder, and what to do.
        const reason = live.initFailure();
        expect(reason, `call ${i}`).toBe(noProjectReason("reading a lockfile", "TypeError", project));
        for (const name of ["zq-billing", "ms", "@zqco/vault", "left-pad"]) expect(guardRefusalReason("npm", name), `call ${i}: ${name}`).toBe(reason);
        expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing")), `call ${i}`).toMatch(/^the project this server was started for/);
        expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "requests")), `call ${i}: other's own package`).toBeNull();
      }
    });
    expect(walks).toBe(3);
    await call(live);
    expect(live.initFailure()).toBeNull();
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    expect(guardRefusalReason("npm", "@zqco/vault")).toContain("@zqco is mapped to a private registry");
    expect(guardRefusalReason("npm", "ms")).toBeNull();
    svc.dispose();
  });

  it("FAILED, and the project's manifests removed for good: it stays FAILED on every call, its reason saying no project was found there and to restart the server in the project's folder", async () => {
    const live = server14(true);
    expect(live.initFailure()).toBe(initFailureReason("reading a lockfile", "TypeError"));
    faults.on = false;
    fs.rmSync(path.join(project, "package.json"));
    fs.rmSync(path.join(project, "package-lock.json"));
    const reason = noProjectReason("reading a lockfile", "TypeError", project);
    expect(reason).toContain(`no manifest or lockfile was found in ${project}`);
    expect(reason).toContain("If the project was moved or removed, restart the server in the project's folder");
    expect(reason).not.toContain("maintainers");
    for (let i = 0; i < 3; i++) {
      await call(live);
      expect(live.initFailure(), `call ${i}`).toBe(reason);
      expect(guardRefusalReason("npm", "zq-billing"), `call ${i}`).toBe(reason);
    }
    // In the answers of three tools.
    for (const [tool, args] of [
      ["dependency_check", { items: [{ ecosystem: "npm", package: "ms", to: "2.1.3" }] }],
      ["vulnerability_scan", {}],
      ["what_should_i_know", { task: "bump ms", packages: [{ name: "ms", ecosystem: "npm", public: true, version: "2.1.3" }] }],
    ] as const) {
      const text = JSON.stringify(await dispatchTool(tool, null, args));
      expect(text, tool).toContain("no manifest or lockfile was found in");
      expect(text, tool).toContain("restart the server in the project's folder");
    }
    expect(zqSent()).toEqual([]);
  });

  it("FAILED, then a walk that finds only a Python manifest with no lockfile (in a subfolder): that is a project, and the retry reads it", async () => {
    write(project, { "svc/pyproject.toml": '[project]\nname = "svc"\nversion = "0.1.0"\ndependencies = ["requests==2.32.3"]\n' });
    fs.rmSync(path.join(project, "package.json"));
    fs.rmSync(path.join(project, "package-lock.json"));
    let broken = true;
    const walk = walkOf(project);
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(
      live.readProject(project, () => {
        if (broken) throw new SyntaxError("zqTHROWNmessage");
        return walk();
      }),
    ).toBe(false);
    expect(walk().groups).toEqual([]);
    broken = false;
    await call(live);
    expect(live.initFailure()).toBeNull();
    expect(guardRefusalReason("npm", "left-pad")).toBeNull();
  });

  it("Before the fix: a server started while its folder was away read an empty project and never read it again", async () => {
    fs.renameSync(project, `${project}-away`);
    const live = server14(false);
    fs.renameSync(`${project}-away`, project);
    expect(guardRefusalReason("npm", "zq-billing")).toBeNull();
    await call(live);
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
  });

  it("started in an empty folder: one stat call per call and no walk while it does not change; the project written into it is read on the next call", async () => {
    const files = Object.fromEntries(["package.json", "package-lock.json"].map((f) => [f, fs.readFileSync(path.join(project, f), "utf8")]));
    for (const f of Object.keys(files)) fs.rmSync(path.join(project, f));
    let walks = 0;
    const walk = walkOf(project);
    const live = server14(false, project, () => (walks++, walk()));
    expect(walks).toBe(1);
    const stats = vi.spyOn(PROJECT_FOLDER, "signature");
    for (let i = 0; i < 3; i++) await live.beginCall(callMark());
    expect(stats).toHaveBeenCalledTimes(3);
    expect(walks).toBe(1);
    write(project, files);
    touch(project);
    await live.beginCall(callMark());
    expect(walks).toBe(2);
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    // Read with groups (round 9): one stat per watched folder (the folder itself here), and still no walk while it holds.
    stats.mockClear();
    await live.beginCall(callMark());
    await live.beginCall(callMark());
    expect(stats).toHaveBeenCalledTimes(2);
    expect(walks).toBe(2);
  });

  it("a read folder that is no project is never walked again while it stays as it is; a file written into it is one walk", async () => {
    const plain = path.join(scratch, "plain");
    write(plain, { "notes.txt": "zq\n" });
    let walks = 0;
    const walk = walkOf(plain);
    const live = server14(false, plain, () => (walks++, walk()));
    const stats = vi.spyOn(PROJECT_FOLDER, "signature");
    for (let i = 0; i < 5; i++) await live.beginCall(callMark());
    expect(stats).toHaveBeenCalledTimes(5);
    expect(walks).toBe(1);
    write(plain, { "more.txt": "x\n" });
    touch(plain);
    await live.beginCall(callMark());
    await live.beginCall(callMark());
    expect(walks).toBe(2);
  });
});

describe("rule 2: a private rule, once read, is kept while the file it came from is missing (review 14, F2, P3)", () => {
  function monorepo(): void {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } }),
      "packages/api/package.json": JSON.stringify({ name: "api", version: "1.0.0" }),
      "packages/api/.npmrc": SCOPE_RULE,
      "packages/web/package.json": JSON.stringify({ name: "web", version: "1.0.0" }),
      "packages/web/.npmrc": "save-exact=true\n",
    });
  }

  it("Before the fix: a MEMBER folder holding the scope rule away during a call: the scope's names were judged public, for the server's project and for another", async () => {
    monorepo();
    const live = server14(false);
    const svc = layer14(other14());
    const api = path.join(project, "packages", "api");
    // Moved out of the project (moved within it, it is a member the next walk reads where it is).
    const away = path.join(scratch, "api-away");
    fs.renameSync(api, away);
    try {
      await call(live);
      const outside = guardRefusalReason("npm", "@zqco/vault");
      expect(outside).toContain("@zqco is mapped to a private registry");
      expect(outside).toMatch(HELD);
      expect(outside).toContain(path.join(api, ".npmrc"));
      expect(withPrivateContext(svc, () => guardRefusalReason("npm", "@zqco/vault"))).toMatch(HELD);
      expect(refusal14(svc, "https://registry.npmjs.org/@zqco%2fvault")).not.toBeNull();
      expect(guardRefusalReason("npm", "zqco")).not.toBeNull();
    } finally {
      fs.renameSync(away, api);
    }
    // Back: the fresh read speaks for it; nothing is held.
    await call(live);
    const back = guardRefusalReason("npm", "@zqco/vault");
    expect(back).toContain("@zqco is mapped to a private registry");
    expect(back).not.toMatch(HELD);
    svc.dispose();
  });

  it("a member deleted for good while another member gains a private scope: both withheld, the first with why it is kept", async () => {
    monorepo();
    const live = server14(false);
    fs.rmSync(path.join(project, "packages", "api"), { recursive: true, force: true });
    await call(live);
    write(project, { "packages/web/.npmrc": "@zqnew:registry=https://npm.zqcorp.dev/\n" });
    await call(live);
    await call(live);
    expect(guardRefusalReason("npm", "@zqco/vault")).toMatch(HELD);
    expect(guardRefusalReason("npm", "@zqnew/thing")).toContain("@zqnew is mapped to a private registry");
    expect(guardRefusalReason("npm", "@zqnew/thing")).not.toMatch(HELD);
    expect(guardRefusalReason("npm", "left-pad")).toBeNull();
  });

  it("Before the fix: the root replaced by an EMPTY folder in the read state: a call in the window judged the root's scope public", async () => {
    write(project, { ".npmrc": SCOPE_RULE });
    const live = server14(false);
    const svc = layer14(other14());
    const during = await emptied(async () => {
      await call(live);
      return { vault: guardRefusalReason("npm", "@zqco/vault"), vaultOther: withPrivateContext(svc, () => guardRefusalReason("npm", "@zqco/vault")), billing: guardRefusalReason("npm", "zq-billing"), billingOther: withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing")) };
    });
    expect(during.vault).toMatch(HELD);
    expect(during.vaultOther).toMatch(HELD);
    // The lockfile's private-host name went with the folder: remembered for the process when it was read.
    expect(during.billing).toContain("found private by a scan in this session");
    expect(during.billingOther).not.toBeNull();
    await call(live);
    expect(guardRefusalReason("npm", "@zqco/vault")).not.toMatch(HELD);
    expect(guardRefusalReason("npm", "@zqco/vault")).not.toBeNull();
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    svc.dispose();
  });

  it("a sub-project with its own lockfile away during a call: the name its lockfile installs from a private host stays withheld (the names remembered for the process)", async () => {
    write(project, { "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { "zq-svcpriv": "1.0.0" } }), "svc/package-lock.json": JSON.stringify(lock([["zq-svcpriv", "1.0.0", "npm.zqcorp.dev"]])) });
    const live = server14(false);
    const svc = layer14(other14());
    expect(guardRefusalReason("npm", "zq-svcpriv")).not.toBeNull();
    const sub = path.join(project, "svc");
    const subAway = path.join(scratch, "svc-away");
    fs.renameSync(sub, subAway);
    try {
      await call(live);
      expect(guardRefusalReason("npm", "zq-svcpriv")).toContain("found private by a scan in this session");
      expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-svcpriv"))).not.toBeNull();
      expect(refusal14(svc, "https://api.osv.dev/v1/query", osvBody("zq-svcpriv", "npm"))).not.toBeNull();
    } finally {
      fs.renameSync(subAway, sub);
    }
    svc.dispose();
  });

  it("the folder away, then back with a NEW private scope: the next call withholds it, and the old read is not held", async () => {
    const live = server14(false);
    fs.renameSync(project, `${project}-away`);
    await call(live);
    fs.renameSync(`${project}-away`, project);
    write(project, { ".npmrc": "@zqnew:registry=https://npm.zqcorp.dev/\n" });
    await call(live);
    expect(guardRefusalReason("npm", "@zqnew/thing")).toContain("@zqnew is mapped to a private registry");
    expect(guardRefusalReason("npm", "@zqnew/thing")).not.toMatch(HELD);
  });

  it("the lockfile replaced while the folder is there (zq-billing moved to zq-ledger on the private host): read again, not held", async () => {
    const live = server14(false);
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["zq-ledger", "3.0.0", "npm.zqcorp.dev"],
    ];
    write(project, { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "zq-ledger": "3.0.0" } }), "package-lock.json": JSON.stringify(lock(deps)) });
    await call(live);
    expect(guardRefusalReason("npm", "zq-ledger")).not.toBeNull();
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
  });

  it("the root folder away: its private default registry and its scope stay in force for every question (the guard, the notice, the ledger's rule), each saying why", async () => {
    write(project, { ".npmrc": `registry=https://npm.zqcorp.dev/\n${SCOPE_RULE}` });
    const live = server14(false);
    expect(guardRefusalReason("npm", "left-pad")).not.toBeNull();
    fs.renameSync(project, `${project}-away`);
    try {
      await call(live);
      // Registry-wide (ecosystemWide), a name it does not install yet.
      expect(guardRefusalReason("npm", "left-pad")).toMatch(HELD);
      expect(live.lookupPrivateReason("npm", "left-pad")).toMatch(HELD);
      // The notice (npmRegistryFor).
      expect(live.getRegistryNotice()).toContain("npm.zqcorp.dev");
      expect(live.getRegistryNotice()).toMatch(HELD);
      // The check ledger's rule (registryConfigured, registryRuleCovers).
      expect(live.privateRegistryRuleCovers("npm", "left-pad")).toBe(true);
      expect(guardRefusalReason("npm", "@zqco/vault")).toMatch(HELD);
    } finally {
      fs.renameSync(`${project}-away`, project);
    }
    await call(live);
    expect(guardRefusalReason("npm", "left-pad")).not.toMatch(HELD);
    expect(live.getRegistryNotice()).not.toMatch(HELD);
  });

  it("the root away with a Cargo source replacement and no Rust project: the ledger's rule and the guard still name the private registry", async () => {
    write(project, { ".cargo/config.toml": '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n' });
    const live = server14(false);
    expect(live.privateRegistryRuleCovers("crates.io", "serde")).toBe(true);
    fs.renameSync(project, `${project}-away`);
    try {
      await call(live);
      // No crates.io group: only the rules can answer (registryConfigured), here the held ones.
      expect(live.privateRegistryRuleCovers("crates.io", "serde")).toBe(true);
      expect(guardRefusalReason("crates.io", "serde")).toMatch(HELD);
    } finally {
      fs.renameSync(`${project}-away`, project);
    }
  });

  it("a scope rule a member mapped, and a member with no default registry: the ledger's rule for the scope is kept while the member is away", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
      "packages/api/package.json": JSON.stringify({ name: "api", version: "1.0.0" }),
      "packages/api/.npmrc": SCOPE_RULE,
    });
    const live = server14(false);
    expect(live.privateRegistryRuleCovers("npm", "@zqco/vault")).toBe(true);
    const api = path.join(project, "packages", "api");
    // Out of the project (moved within it, the walk reads it where it is).
    const apiAway = path.join(scratch, "api-away");
    fs.renameSync(api, apiAway);
    try {
      await call(live);
      expect(live.privateRegistryRuleCovers("npm", "@zqco/vault")).toBe(true);
      expect(live.privateRegistryRuleCovers("npm", "left-pad")).toBe(false);
    } finally {
      fs.renameSync(apiAway, api);
    }
  });

  it("the root back without the .npmrc it was read from (its .yarnrc.yml back): that file is still missing, so its rules stay held", async () => {
    // Two settings files missing while the root is away; one comes back.
    write(project, { ".npmrc": SCOPE_RULE, ".yarnrc.yml": "nodeLinker: node-modules\n" });
    const live = server14(false);
    fs.renameSync(project, `${project}-away`);
    await call(live);
    fs.rmSync(path.join(`${project}-away`, ".npmrc"));
    fs.renameSync(`${project}-away`, project);
    await call(live);
    expect(guardRefusalReason("npm", "@zqco/vault")).toMatch(HELD);
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    // The file written again (with no rule): the fresh read speaks for it.
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    touch(project);
    await call(live);
    expect(guardRefusalReason("npm", "@zqco/vault")).toBeNull();
  });

  it("a sub-project with its own .npmrc and lockfile away: between a call's start and its tool's refresh, its private-host name never joins the public set", async () => {
    write(project, { "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { "zq-svcpriv": "1.0.0" } }), "svc/package-lock.json": JSON.stringify(lock([["zq-svcpriv", "1.0.0", "npm.zqcorp.dev"]])), "svc/.npmrc": "@zqsvc:registry=https://npm.zqcorp.dev/\n" });
    const live = server14(false);
    const sub = path.join(project, "svc");
    const subAway = path.join(scratch, "svc-away");
    fs.renameSync(sub, subAway);
    try {
      // The rules change (the svc scope held): the set is not built again from the svc group's old resolution.
      await live.beginCall(callMark());
      expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
      expect(guardRefusalReason("npm", "@zqsvc/x")).toMatch(HELD);
      live.refreshIfLockfilesChanged();
      expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
      expect(guardRefusalReason("npm", "zq-svcpriv")).not.toBeNull();
    } finally {
      fs.renameSync(subAway, sub);
    }
  });

  it("a rule removed from a file that is still there is read as removed; one added is read", async () => {
    write(project, { ".npmrc": SCOPE_RULE });
    const live = server14(false);
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    await call(live);
    expect(guardRefusalReason("npm", "@zqco/vault")).toBeNull();
    fs.writeFileSync(path.join(project, ".npmrc"), "@zqnew:registry=https://npm.zqcorp.dev/\n");
    await call(live);
    expect(guardRefusalReason("npm", "@zqnew/thing")).not.toBeNull();
  });

  it("an ordinary .npmrc (no private setting) edited, then deleted, while the server runs: nothing is withheld, and nothing is held", async () => {
    write(project, { ".npmrc": "save-exact=true\nfund=false\n", "packages/web/package.json": JSON.stringify({ name: "web", version: "1.0.0" }), "packages/web/.npmrc": "audit=false\n" });
    const live = server14(false);
    const before = live.lookupPrivateReason("npm", "left-pad");
    expect(before).toBeNull();
    await live.scanVulnerabilities(project);
    expect(live.getVulnerabilities()).not.toBeNull();
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=false\n");
    await call(live);
    fs.rmSync(path.join(project, ".npmrc"));
    fs.rmSync(path.join(project, "packages", "web"), { recursive: true, force: true });
    await call(live);
    for (const name of ["left-pad", "@types/node", "ms", "zqco"]) {
      expect(guardRefusalReason("npm", name), name).toBeNull();
      expect(live.lookupPrivateReason("npm", name), name).toBeNull();
    }
    expect(live.getRegistryNotice()).toBeNull();
    // Nothing held. (The folder that went had the project walked again and its set built again: the scan of the set before is
    // dropped with it, review of 2026-12-31, X1. This looked at that scan too, for "the rules said no change".)
    expect((live as unknown as { privateRules: { held: unknown[] } }).privateRules.held).toEqual([]);
  });
});

describe("rule 3: one exemption, decided from the rules (review 14, F3, F4, F5)", () => {
  it("Before the fix: the server maps @zqco to a private registry AND takes PyPI zqco from git; another project installing PyPI zqco publicly: every request kind naming zqco was let through", () => {
    write(project, { ".npmrc": SCOPE_RULE, "requirements.txt": "zqco @ git+https://github.com/zqcorp/zqco.git@v1.0.0\n" });
    server14(false);
    const svc = layer14(other14("zqco==1.0.0\n"));
    expect(svc.installsPublicly("PyPI", "zqco")).toBe(true);
    const r = {
      npmAsked: withPrivateContext(svc, () => guardRefusalReason("npm", "zqco")),
      pypiAsked: withPrivateContext(svc, () => guardRefusalReason("PyPI", "zqco")),
      npmRegistry: refusal14(svc, "https://registry.npmjs.org/zqco"),
      pypiRegistry: refusal14(svc, "https://pypi.org/pypi/zqco/json"),
      osvNpm: refusal14(svc, "https://api.osv.dev/v1/query", osvBody("zqco", "npm")),
      osvPypi: refusal14(svc, "https://api.osv.dev/v1/query", osvBody("zqco", "PyPI")),
      text: withPrivateContext(svc, () => privateNameInText("upgrade zqco"))?.why ?? null,
      hn: refusal14(svc, "https://hn.algolia.com/api/v1/search?query=zqco"),
    };
    for (const [kind, why] of Object.entries(r)) expect(why, kind).toContain("the bare name of the private scope @zqco");
    svc.dispose();
  });

  it("the same without the git twin: withheld too (the strict exemption, as before)", () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server14(false);
    const svc = layer14(other14("zqco==1.0.0\n"));
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zqco"))).toMatch(/^the project this server was started for/);
    expect(refusal14(svc, "https://hn.algolia.com/api/v1/search?query=zqco")).not.toBeNull();
    svc.dispose();
  });

  it("Before the fix: a private-host reason quoting a folder whose name spells the non-registry mark got the wider exemption", () => {
    const odd = path.join(scratch, "not a registry release", "proj");
    write(odd, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"], ["zq-billing", "1.2.0", "npm.zqcorp.dev"]])),
    });
    server14(false, odd);
    const svc = layer14(other14("zq-billing==1.0.0\n"));
    expect(refusal14(svc, "https://hn.algolia.com/api/v1/search?query=zq-billing")).not.toBeNull();
    expect(withPrivateContext(svc, () => privateNameInText("upgrade zq-billing"))).not.toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zq-billing"))).not.toBeNull();
    svc.dispose();
  });

  it("Before the fix: the server's npm-private zq-billing and its PyPI zq-billing from git; another project installing PyPI zq-billing: still withheld", () => {
    write(project, { "requirements.txt": "zq-billing @ git+https://github.com/zqcorp/zq-billing.git@v1.0.0\n" });
    server14(false);
    const svc = layer14(other14("zq-billing==1.0.0\n"));
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zq-billing"))).not.toBeNull();
    expect(refusal14(svc, "https://pypi.org/pypi/zq-billing/json")).not.toBeNull();
    svc.dispose();
  });

  it("Before the fix (F4): a scoped scan of a project installing the bare scope name: that name NOT CHECKED with why, the others checked, the batch answered", async () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server14(false);
    const web = path.join(scratch, "web");
    write(web, { "requirements.txt": "requests==2.32.3\nzqco==1.0.0\nidna==3.10\n" });
    const scoped = layer14(web);
    sent = [];
    const scan = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    expect(scan.offline).toBe(false);
    expect(scan.totalScanned).toBe(2);
    expect(scan.privateExcluded?.dependencies.map((d) => d.name)).toEqual(["zqco"]);
    expect(JSON.stringify(scan.privateExcluded)).toContain("the bare name of the private scope @zqco");
    const osv = sent.filter((s) => /api\.osv\.dev/.test(s)).join(" ");
    expect(osv).toContain("requests");
    expect(osv).toContain("idna");
    expect(zqSent()).toEqual([]);
    // Asked again in the same state: the same answer, nothing sent naming it.
    const again = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    expect(again.totalScanned).toBe(2);
    expect(zqSent()).toEqual([]);
    scoped.dispose();
  });

  it("a scoped scan's kept 'nothing refused' does not outlive a change of the server's layer: a scope added there takes the name out on the next scan", async () => {
    const live = server14(false);
    const web = path.join(scratch, "web");
    write(web, { "requirements.txt": "requests==2.32.3\nzqco==1.0.0\n" });
    const scoped = layer14(web);
    const first = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    expect(first.totalScanned).toBe(2);
    write(project, { ".npmrc": SCOPE_RULE });
    await call(live);
    sent = [];
    const second = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    expect(second.offline).toBe(false);
    expect(second.totalScanned).toBe(1);
    expect(zqSent()).toEqual([]);
    scoped.dispose();
  });
});

describe("rule 3: every reason, and the cost of asking the server's layer", () => {
  it("the short name of the server's private npm package: withheld for a project that installs a PyPI package of that name", () => {
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["@zqvault/zqsecretlib", "1.0.0", "npm.zqcorp.dev"],
    ];
    write(project, { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "@zqvault/zqsecretlib": "1.0.0" } }), "package-lock.json": JSON.stringify(lock(deps)) });
    server14(false);
    const svc = layer14(other14("zqsecretlib==1.0.0\n"));
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zqsecretlib"))).toContain("the short name of the private package @zqvault/zqsecretlib");
    svc.dispose();
  });

  it("a crate the server's Cargo configuration patches from elsewhere: withheld for a project that installs an npm package of that name (a reason in another ecosystem counts)", () => {
    write(project, { ".cargo/config.toml": '[patch.crates-io]\nzqpatched = { git = "https://git.zqcorp.dev/zqpatched.git" }\n' });
    const live = server14(false);
    expect(live.privateMatch("crates.io", "zqpatched")).not.toBeNull();
    const other = path.join(scratch, "other");
    write(other, { "package.json": JSON.stringify({ name: "other", version: "1.0.0", dependencies: { zqpatched: "1.0.0" } }), "package-lock.json": JSON.stringify(lock([["zqpatched", "1.0.0", "registry.npmjs.org"]])) });
    const svc = layer14(other);
    expect(svc.installsPublicly("npm", "zqpatched")).toBe(true);
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "zqpatched"))).toMatch(/^the project this server was started for/);
    svc.dispose();
  });

  it("the server's own scan with nothing private asks about no dependency; a scoped scan beside it asks once per state, not on every scan", async () => {
    // Offline: no request is made, so the guard at fetch time asks nothing; what is counted is the scan's own take-out.
    setEnv("FOURDA_OFFLINE", "1");
    const pub = path.join(scratch, "pub");
    write(pub, { "package.json": JSON.stringify({ name: "pub", version: "1.0.0", dependencies: { ms: "2.1.3" } }), "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])) });
    const live = server14(false, pub);
    const own = vi.spyOn(live, "privateMatch");
    await live.scanVulnerabilities(pub, { forceRefresh: true });
    expect(own).not.toHaveBeenCalled();
    const web = path.join(scratch, "web");
    write(web, { "requirements.txt": "requests==2.32.3\nidna==3.10\n" });
    const scoped = layer14(web);
    const asked = vi.spyOn(scoped, "privateMatch");
    await scoped.scanVulnerabilities(web, { forceRefresh: true });
    const first = asked.mock.calls.length;
    expect(first).toBeGreaterThan(0);
    await scoped.scanVulnerabilities(web, { forceRefresh: true });
    await scoped.scanVulnerabilities(web, { forceRefresh: true });
    expect(asked.mock.calls.length).toBe(first);
    scoped.dispose();
  });
});

describe("review 14: purl forms", () => {
  it("a 200,000-character purl and a bad escape: forms made, no throw; a public purl keeps its name", () => {
    expect(nameForms(`pkg:npm/${"a%2F".repeat(50_000)}x@1.0.0`).length).toBeGreaterThan(0);
    expect(nameForms(`pkg:${"a".repeat(200_000)}`).length).toBeGreaterThan(0);
    expect(nameForms("pkg:npm/%E0%A4%A/zq@1").length).toBeGreaterThan(0);
    expect(nameForms("pkg:npm/left-pad@1.3.0")).toContain("left-pad");
  });
});

describe("end to end through a tool", () => {
  it("FAILED with the folder emptied for one call: what_should_i_know with project_path sends nothing naming zq-billing, then or after", async () => {
    const live = server14(true);
    faults.on = false;
    const other = other14();
    const ask = () => dispatchTool("what_should_i_know", null, { task: "bump zq-billing", packages: [{ name: "zq-billing", ecosystem: "npm", public: true, version: "2.0.0" }], project_path: other });
    await emptied(async () => {
      await live.beginCall(callMark());
      await ask();
    });
    faults.on = true;
    await live.beginCall(callMark());
    await ask();
    expect(zqSent()).toEqual([]);
  });
});
