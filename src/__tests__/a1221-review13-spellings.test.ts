// SPDX-License-Identifier: Apache-2.0
/**
 * Review 13 (2026-12-21): spellings of a name the server's project withholds, asked for another project (its passing
 * table, kept), a scoped scan of a public project under the server's private default registry, and a purl given as a
 * package name (F6). Stubbed fetch only; made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, nameForms, privateNameInText, refusePrivateRequest, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const BASE = path.join(os.tmpdir(), "4da-a1221-review13s");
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
    ...Object.fromEntries(deps.map(([n, v, host]) => [`node_modules/${n}`, { version: v, resolved: `https://${host}/${n}/-/${n.replace(/^@[^/]+\//, "")}-${v}.tgz`, integrity: `sha512-${"A".repeat(86)}==` }])),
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

beforeEach(() => {
  resetPrivateGuard();
  sent = [];
  fs.mkdirSync(BASE, { recursive: true });
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(BASE, "us-")));
  project = path.join(scratch, "project");
  const home = path.join(scratch, "home");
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
});

afterEach(() => {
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

describe("review 13, item 1: spellings of a name the server's member scope withholds (read state, installed nowhere)", () => {
  it("every spelling asked for a sibling folder is refused", () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
      "packages/api/package.json": JSON.stringify({ name: "api", version: "1.0.0" }),
      "packages/api/.npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
      "svc/requirements.txt": "requests==2.32.3\n",
    });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    const svc = new LiveIntelligence(null);
    expect(svc.readProject(path.join(project, "svc"), walkOf(path.join(project, "svc")))).toBe(true);
    const spellings: Array<[string | null, string]> = [
      ["npm", "@zqco/vault"],
      ["npm", "@ZQCO/vault"],
      ["npm", "@ZqCo/Vault"],
      ["npm", "npm:@zqco/vault@1.0.0"],
      ["npm", "@zqco/vault@^1.0.0"],
      ["npm", "%40zqco%2Fvault"],
      ["npm", "zqco/vault"],
      ["npm", "@zqco\\vault"],
      ["npm", "https://registry.npmjs.org/@zqco/vault"],
      ["npm", "pkg:npm/%40zqco/vault@1.0.0"],
      ["npm", "\uFF20zqco/vault"],
      ["npm", "zqco"],
      ["PyPI", "zqco"],
      [null, "@zqco/vault"],
      [null, "zqco"],
    ];
    const rows: string[] = [];
    const open: string[] = [];
    for (const [eco, name] of spellings) {
      const why = withPrivateContext(svc, () => (eco ? guardRefusalReason(eco, name) : privateNameInText(name)?.why ?? null));
      rows.push(`${eco ?? "(text)"} ${name}: ${why ? "refused" : "SENT"}`);
      if (!why) open.push(`${eco} ${name}`);
    }
    // The request forms the guard reads from a URL or a body.
    const requests: Array<[string, unknown]> = [
      ["https://registry.npmjs.org/@zqco%2fvault", undefined],
      ["https://registry.npmjs.org/@ZQCO/vault/1.0.0", undefined],
      ["https://api.osv.dev/v1/query", JSON.stringify({ package: { purl: "pkg:npm/%40zqco/vault@1.0.0" } })],
      ["https://api.osv.dev/v1/querybatch", JSON.stringify({ queries: [{ package: { name: "requests", ecosystem: "PyPI" } }, { package: { name: "@zqco/vault", ecosystem: "npm" } }] })],
      ["https://hn.algolia.com/api/v1/search?query=%22%40zqco%2Fvault%22", undefined],
    ];
    for (const [url, body] of requests) {
      let refused = false;
      try {
        withPrivateContext(svc, () => refusePrivateRequest(url, { body }));
      } catch {
        refused = true;
      }
      rows.push(`request ${url} ${body ? String(body).slice(0, 80) : ""}: ${refused ? "refused" : "SENT"}`);
      if (!refused) open.push(url);
    }
    svc.dispose();
    expect(open, rows.join("\n")).toEqual([]);
  });
});

describe("review 13, item 2: the exemption trusts the asked folder's lockfile over the server project's own scope rule", () => {
  it("project_path at a member of the server's own project whose lockfile records @zqco/vault from the public registry: as the server's own scan", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
      ".npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
      "web/package.json": JSON.stringify({ name: "web", version: "1.0.0", dependencies: { "@zqco/vault": "1.0.0", "left-pad": "1.3.0" } }),
      "web/package-lock.json": JSON.stringify(lock([["@zqco/vault", "1.0.0", "registry.npmjs.org"], ["left-pad", "1.3.0", "registry.npmjs.org"]])),
    });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await live.scanVulnerabilities(project, { forceRefresh: true });
    const ownSentVault = sent.filter((s) => /zqco/.test(s));
    sent = [];
    const web = path.join(project, "web");
    const scoped = new LiveIntelligence(null);
    expect(scoped.readProject(web, walkOf(web))).toBe(true);
    await scoped.scanVulnerabilities(web, { forceRefresh: true });
    const scopedSentVault = sent.filter((s) => /zqco/.test(s));
    scoped.dispose();
    expect(ownSentVault).toEqual([]);
    expect(scopedSentVault).toEqual([]);
  });
});

describe("review 13, item 1: a purl given as the package name (older than this round: nameForms)", () => {
  it("dependency_check and what_should_i_know with pkg:npm/%40zqco/vault@1.0.0 send nothing naming zqco", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
      ".npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
      "svc/requirements.txt": "requests==2.32.3\n",
    });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    const { dispatchTool } = await import("../tool-dispatch.js");
    const purl = "pkg:npm/%40zqco/vault@1.0.0";
    await dispatchTool("dependency_check", null, { items: [{ ecosystem: "npm", package: purl, to: "1.0.0" }] });
    const afterCheck = sent.filter((s) => /zqco/i.test(s));
    sent = [];
    await dispatchTool("what_should_i_know", null, { task: `add ${purl}`, packages: [{ name: purl, ecosystem: "npm", public: true, version: "1.0.0" }], project_path: path.join(project, "svc") });
    const afterBriefing = sent.filter((s) => /zqco/i.test(s));
    expect(afterCheck).toEqual([]);
    expect(afterBriefing).toEqual([]);
  });

  it("Before the fix: the purl as a name had no `@zqco/vault` form, so the guard's answer for it was null; now it is the scope's", () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
      ".npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
    });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    for (const purl of ["pkg:npm/%40zqco/vault@1.0.0", "pkg:npm/@zqco/vault@1.0.0", "pkg:npm/%40zqco/vault"]) {
      expect(nameForms(purl), purl).toContain("@zqco/vault");
      expect(guardRefusalReason("npm", purl), purl).toContain("@zqco");
    }
    expect(nameForms("pkg:pypi/requests@2.32.3")).toContain("requests");
    expect(guardRefusalReason("PyPI", "pkg:pypi/requests@2.32.3")).toBeNull();
  });
});

describe("review 13, item 3: the server's private default registry is not applied to a scoped scan", () => {
  it("a public project scanned with project_path: every dependency checked, none withheld", async () => {
    write(project, {
      ".npmrc": "registry=https://npm.zqcorp.dev/\n",
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "npm.zqcorp.dev"], ["zq-billing", "1.2.0", "npm.zqcorp.dev"]])),
    });
    const web = path.join(scratch, "web");
    const webDeps: Array<[string, string, string]> = [
      ["left-pad", "1.3.0", "registry.npmjs.org"],
      ["lodash", "4.17.21", "registry.npmjs.org"],
    ];
    write(web, { "package.json": JSON.stringify({ name: "web", version: "1.0.0", dependencies: Object.fromEntries(webDeps.map(([n, v]) => [n, v])) }), "package-lock.json": JSON.stringify(lock(webDeps)) });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    const scoped = new LiveIntelligence(null);
    expect(scoped.readProject(web, walkOf(web))).toBe(true);
    const scan = await scoped.scanVulnerabilities(web, { forceRefresh: true });
    const osv = sent.filter((s) => /osv/.test(s)).join(" ");
    scoped.dispose();
    expect(scan.offline).toBe(false);
    expect(scan.totalScanned).toBe(2);
    expect(scan.privateExcluded).toBeUndefined();
    expect(osv).toContain("left-pad");
    expect(osv).toContain("lodash");
  });
});
