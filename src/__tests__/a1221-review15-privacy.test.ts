// SPDX-License-Identifier: Apache-2.0
/**
 * Review 15 (2026-12-21), adversarial, of adfc16f (rules 1-3 of privacy round 7), and round 8's fix: every reading of a
 * layer's rules after its first goes through PrivatePackageRules.reread, over every directory any earlier reading was
 * given, with what the last rules said held while its source is missing. Every request goes to a stubbed fetch (nothing
 * leaves the process); every made-up name carries `zq`. Folder changes are made deterministic with utimes, never the
 * clock.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, refusePrivateRequest, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { MAX_RULE_DIRS, PrivatePackageRules } from "../live/private-packages.js";

const { faults } = vi.hoisted(() => ({ faults: { on: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
vi.mock("../live/file-signature.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/file-signature.js")>();
  return {
    ...real,
    signatureMap: (files: string[]) => {
      if (faults.on && files.some((f) => /[\\/]project[\\/]package-lock\.json$/.test(f))) throw new TypeError("zqTHROWNmessage");
      return real.signatureMap(files);
    },
  };
});

const BASE = path.join(os.tmpdir(), "4da-r15");
let scratch: string;
let project: string;
let home: string;
let sent: string[];
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const lock = (deps: Array<[string, string, string]>, name = "proj") => ({
  name,
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name, version: "1.0.0", dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) },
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
let ticks = 0;
/** A folder's mtime moved to a fixed future point: its signature differs, whatever the clock's tick. */
const touch = (dir: string) => {
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(dir, at, at);
};
const SCOPE_RULE = "@zqco:registry=https://npm.zqcorp.dev/\n";
const HELD = /which is no longer there(: kept until it is back|, is back) or, with the project still there, for 3 seconds/;

beforeEach(() => {
  resetPrivateGuard();
  faults.on = false;
  sent = [];
  fs.mkdirSync(BASE, { recursive: true });
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(BASE, "ut-")));
  project = path.join(scratch, "project");
  home = path.join(scratch, "home");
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
  vi.restoreAllMocks();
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
    // left
  }
});

function server(failed: boolean, root = project, walk: ProjectWalk = walkOf(root)): LiveIntelligence {
  faults.on = failed;
  const live = new LiveIntelligence(null);
  setLiveIntelligence(live);
  expect(live.readProject(root, walk)).toBe(!failed);
  return live;
}
function layer(dir: string): LiveIntelligence {
  const live = new LiveIntelligence(null);
  expect(live.readProject(dir, walkOf(dir))).toBe(true);
  return live;
}
async function call(live: LiveIntelligence): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}
function refusal(own: LiveIntelligence | null, url: string, body?: string): string | null {
  try {
    if (own) withPrivateContext(own, () => refusePrivateRequest(url, { body }));
    else refusePrivateRequest(url, { body });
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}
const vault = () => guardRefusalReason("npm", "@zqco/vault");
const noRootProject = () => {
  fs.rmSync(path.join(project, "package.json"));
  fs.rmSync(path.join(project, "package-lock.json"));
};

describe("R15-A: a zero-group layer's re-walk (lookForProject) reads the rules afresh, with no held set and new member folders", () => {
  it("Before the fix (R15-A1): a member .npmrc deleted (held), then any root-level change: the walk dropped the held rule; the .npmrc restored was never read again, and the scope was sent on every later call", async () => {
    noRootProject();
    write(project, { "packages/a/.npmrc": SCOPE_RULE, "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }), "notes.txt": "x\n" });
    const live = server(false);
    expect(live.getAuditDeps()).toEqual([]);
    expect(vault()).toContain("@zqco is mapped to a private registry");
    const rc = path.join(project, "packages", "a", ".npmrc");
    fs.rmSync(rc);
    await call(live);
    const held = vault();
    // Any entry added at the root (an editor's temp file, a git checkout, a new README).
    write(project, { "README.md": "zq\n" });
    touch(project);
    await call(live);
    const afterRootChange = vault();
    // The file is restored exactly as it was (no change at the root's own level).
    fs.writeFileSync(rc, SCOPE_RULE);
    touch(path.join(project, "packages", "a"));
    await call(live);
    await call(live);
    await call(live);
    const afterRestore = vault();
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "requests==2.32.3\n" });
    const svc = layer(other);
    const osvOther = refusal(svc, "https://api.osv.dev/v1/query", JSON.stringify({ package: { name: "@zqco/vault", ecosystem: "npm" } }));
    const regOwn = refusal(null, "https://registry.npmjs.org/@zqco%2fvault");
    svc.dispose();
    expect(held, "rule 2: held while the file is missing").toMatch(HELD);
    expect(afterRootChange, "rule 2: kept while the file is missing").toMatch(HELD);
    expect(afterRestore, "the file is back: its rule must be in force").not.toBeNull();
    expect(regOwn).not.toBeNull();
    expect(osvOther, "for another project too").not.toBeNull();
  });

  it("Before the fix (R15-A2): a nested member folder moved out while the root changed, then moved back, was never read again", async () => {
    noRootProject();
    write(project, { "packages/a/.npmrc": SCOPE_RULE, "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }) });
    const live = server(false);
    expect(vault()).not.toBeNull();
    const a = path.join(project, "packages", "a");
    const away = path.join(scratch, "a-away");
    fs.renameSync(a, away);
    write(project, { "x.tmp": "1" });
    touch(project);
    await call(live);
    const during = vault();
    fs.renameSync(away, a);
    await call(live);
    await call(live);
    const after = vault();
    expect(during, "rule 2: a member's folder away keeps its rules").toMatch(HELD);
    expect(after, "the member is back").not.toBeNull();
  });

  it("Before the fix (R15-A3): a zero-group root's own .npmrc deleted for good was dropped on the next call; it is kept until back or a restart", async () => {
    noRootProject();
    write(project, { ".npmrc": SCOPE_RULE, "notes.txt": "x\n" });
    const live = server(false);
    expect(vault()).not.toBeNull();
    fs.rmSync(path.join(project, ".npmrc"));
    touch(project);
    await call(live);
    await call(live);
    const after = vault();
    expect(after).toMatch(HELD);
  });

  it("Before the fix (R15-A4): a zero-group root replaced by an empty folder for one call (re-clone) judged its scope public in that call", async () => {
    noRootProject();
    write(project, { ".npmrc": SCOPE_RULE, "notes.txt": "x\n" });
    const live = server(false);
    fs.renameSync(project, `${project}-away`);
    fs.mkdirSync(project);
    touch(project);
    await call(live);
    const during = vault();
    fs.rmSync(project, { recursive: true, force: true });
    fs.renameSync(`${project}-away`, project);
    touch(project);
    await call(live);
    const after = vault();
    expect(after).not.toBeNull();
    expect(during).toMatch(HELD);
  });
});

describe("R15-B: FAILED, a retry that runs while a member folder is away", () => {
  it("Before the fix (R15-B1): the retry read the project without an away member's .npmrc, and once the member was back its scope was never read", async () => {
    write(project, { "member/.npmrc": SCOPE_RULE, "member/package.json": JSON.stringify({ name: "member", version: "1.0.0" }) });
    const live = server(true);
    expect(vault()).not.toBeNull();
    faults.on = false;
    const m = path.join(project, "member");
    fs.renameSync(m, path.join(scratch, "member-away"));
    await call(live);
    const left = live.initFailure();
    const during = vault();
    fs.renameSync(path.join(scratch, "member-away"), m);
    touch(project);
    await call(live);
    await call(live);
    const after = vault();
    // The retry read the project (it left FAILED) and held the away member's scope; back, it is read again.
    expect(left).toBeNull();
    expect(during).toMatch(HELD);
    expect(after, "member back, settled").not.toBeNull();
    expect(after).not.toMatch(HELD);
  });
});

describe("R15-C: rule 2 per source kind (delete, restore, restore without the rule)", () => {
  interface Kind {
    id: string;
    file: () => string;
    rule: string;
    plain: string;
    probe: () => string | null;
    env?: Record<string, string | undefined>;
  }
  const probeNpm = () => guardRefusalReason("npm", "@zqco/vault");
  const probeNpmWide = () => guardRefusalReason("npm", "zq-newnpm");
  const probePy = () => guardRefusalReason("PyPI", "zq-newpy");
  const probeCargo = () => guardRefusalReason("crates.io", "zq-newcrate");
  const probeGo = () => guardRefusalReason("Go", "zq.corp.dev/mod");
  const kinds: Kind[] = [
    { id: "project-npmrc", file: () => path.join(project, ".npmrc"), rule: SCOPE_RULE, plain: "save-exact=true\n", probe: probeNpm },
    { id: "project-npmrc-registry", file: () => path.join(project, ".npmrc"), rule: "registry=https://npm.zqcorp.dev/\n", plain: "save-exact=true\n", probe: probeNpmWide },
    { id: "parent-npmrc", file: () => path.join(scratch, ".npmrc"), rule: SCOPE_RULE, plain: "save-exact=true\n", probe: probeNpm },
    { id: "member-npmrc", file: () => path.join(project, "packages", "a", ".npmrc"), rule: SCOPE_RULE, plain: "save-exact=true\n", probe: probeNpm },
    { id: "user-npmrc", file: () => path.join(home, ".npmrc"), rule: SCOPE_RULE, plain: "save-exact=true\n", probe: probeNpm },
    { id: "yarnrc-yml", file: () => path.join(project, ".yarnrc.yml"), rule: 'npmScopes:\n  zqco:\n    npmRegistryServer: "https://npm.zqcorp.dev"\n', plain: "nodeLinker: node-modules\n", probe: probeNpm },
    { id: "yarn1-rc", file: () => path.join(project, ".yarnrc"), rule: 'registry "https://npm.zqcorp.dev/"\n', plain: "save-prefix \"~\"\n", probe: probeNpmWide },
    { id: "bunfig", file: () => path.join(project, "bunfig.toml"), rule: '[install.scopes]\nzqco = "https://npm.zqcorp.dev/"\n', plain: "[install]\nexact = true\n", probe: probeNpm },
    { id: "pnpm-rc", file: () => path.join(home, "AppData", "Local", "pnpm", "config", "rc"), rule: "registry=https://npm.zqcorp.dev/\n", plain: "save-exact=true\n", probe: probeNpmWide },
    { id: "pip-ini", file: () => path.join(home, "AppData", "Roaming", "pip", "pip.ini"), rule: "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n", plain: "[global]\ntimeout = 60\n", probe: probePy },
    { id: "venv-pip-ini", file: () => path.join(project, ".venv", "pip.ini"), rule: "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n", plain: "[global]\ntimeout = 60\n", probe: probePy },
    { id: "uv-toml", file: () => path.join(project, "uv.toml"), rule: '[[index]]\nname = "zq"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n', plain: "native-tls = true\n", probe: probePy, env: { UV_NO_CONFIG: undefined } },
    { id: "cargo-config", file: () => path.join(project, ".cargo", "config.toml"), rule: '[source.crates-io]\nreplace-with = "zqm"\n[source.zqm]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n', plain: "[net]\nretry = 3\n", probe: probeCargo },
    { id: "cargo-home-config", file: () => path.join(home, ".cargo", "config.toml"), rule: '[source.crates-io]\nreplace-with = "zqm"\n[source.zqm]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n', plain: "[net]\nretry = 3\n", probe: probeCargo },
    { id: "goenv", file: () => path.join(home, "goenv"), rule: "GOPRIVATE=zq.corp.dev/*\n", plain: "GOFLAGS=-mod=mod\n", probe: probeGo, env: { GOENV: "__GOENV__" } },
    { id: "goenv-proxy", file: () => path.join(home, "goenv"), rule: "GOPROXY=https://goproxy.zqcorp.dev\n", plain: "GOFLAGS=-mod=mod\n", probe: probeGo, env: { GOENV: "__GOENV__" } },
  ];
  for (const k of kinds) {
    it(`R15-C ${k.id}`, async () => {
      for (const [e, v] of Object.entries(k.env ?? {})) setEnv(e, v === "__GOENV__" ? path.join(home, "goenv") : v);
      if (k.id === "venv-pip-ini") write(project, { ".venv/pyvenv.cfg": "home = C:\\Python\n" });
      if (k.id === "member-npmrc") write(project, { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } }), "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }) });
      const f = k.file();
      write(path.dirname(f), { [path.basename(f)]: k.rule });
      const live = server(false);
      const r: Record<string, string | null> = {};
      r.start = k.probe();
      fs.rmSync(f);
      await call(live);
      await call(live);
      r.deleted = k.probe();
      write(path.dirname(f), { [path.basename(f)]: k.rule });
      touch(path.dirname(f));
      await call(live);
      await call(live);
      r.restored = k.probe();
      write(path.dirname(f), { [path.basename(f)]: k.plain });
      touch(path.dirname(f));
      await call(live);
      await call(live);
      r.plain = k.probe();
      fs.appendFileSync(path.join(BASE, "r15-c.jsonl"), JSON.stringify({ id: k.id, ...r }) + "\n");
      expect(r.start, "start").not.toBeNull();
      expect(r.deleted, "deleted: held").toMatch(HELD);
      expect(r.restored, "restored").not.toBeNull();
      expect(r.restored ?? "", "restored: not held").not.toMatch(HELD);
      expect(r.plain, "restored without the rule").toBeNull();
    });
  }
});

describe("R15-D: rule 2 edges", () => {
  it("Before the fix (R15-D1, F6 as the documents state it): a rule removed from a file still there waits while another file is missing; its reason named the missing file as its source", async () => {
    write(project, { ".npmrc": "@zqb:registry=https://npm.zqcorp.dev/\n", "member/.npmrc": SCOPE_RULE });
    const live = server(false);
    const memberRc = path.join(project, "member", ".npmrc");
    fs.rmSync(memberRc);
    await call(live);
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    touch(project);
    await call(live);
    await call(live);
    const removed = guardRefusalReason("npm", "@zqb/thing") ?? "";
    // Where it came from (the root .npmrc, still there), and what it waits for (the member's, missing); never "read from" the member's.
    expect(removed).toContain(`@zqb is mapped to a private registry in ${path.join(project, ".npmrc")}`);
    expect(removed).toContain(`kept until ${memberRc}, which is no longer there, is back or, with the project still there, for 3 seconds`);
    expect(removed).not.toContain(`read from ${memberRc}`);
    // The member's own rule: read from the missing file.
    expect(vault()).toContain(`read from ${memberRc}, which is no longer there`);
    // The member's file back: the removal is read, nothing held.
    fs.writeFileSync(memberRc, SCOPE_RULE);
    touch(path.dirname(memberRc));
    await call(live);
    expect(guardRefusalReason("npm", "@zqb/thing")).toBeNull();
    expect(vault()).not.toMatch(HELD);
  });

  it("R15-D2 two files missing in turn, then both back in turn: held sets of held sets, dropped exactly when back", async () => {
    write(project, { ".npmrc": "@zqb:registry=https://npm.zqcorp.dev/\n", "member/.npmrc": SCOPE_RULE });
    const live = server(false);
    const rootRc = path.join(project, ".npmrc");
    const memberRc = path.join(project, "member", ".npmrc");
    fs.rmSync(memberRc);
    await call(live);
    fs.rmSync(rootRc);
    touch(project);
    await call(live);
    const both = [vault(), guardRefusalReason("npm", "@zqb/thing")];
    fs.writeFileSync(memberRc, SCOPE_RULE);
    touch(path.dirname(memberRc));
    await call(live);
    const oneBack = [vault(), guardRefusalReason("npm", "@zqb/thing")];
    fs.writeFileSync(rootRc, "save-exact=true\n");
    touch(project);
    await call(live);
    const allBack = [vault(), guardRefusalReason("npm", "@zqb/thing")];
    expect(both[0]).toMatch(HELD);
    expect(both[1]).toMatch(HELD);
    // Worded by the held set whose missing file the rule came from (round 8), not the older one that also answers.
    expect(both[1]).toContain(`read from ${rootRc}, which is no longer there`);
    expect(oneBack[0]).not.toMatch(HELD);
    expect(oneBack[1]).toMatch(HELD);
    expect(allBack[0]).not.toBeNull();
    expect(allBack[1]).toBeNull();
  });

  it("R15-D3 a member folder back as a FILE of that name: still held", async () => {
    write(project, { "member/.npmrc": SCOPE_RULE });
    const live = server(false);
    const m = path.join(project, "member");
    fs.rmSync(m, { recursive: true, force: true });
    fs.writeFileSync(m, "not a folder");
    touch(project);
    await call(live);
    expect(vault()).toMatch(HELD);
  });
});

describe("R15-E: rule 3 sweep", () => {
  function serverProject(): void {
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
    ];
    write(project, {
      ".npmrc": SCOPE_RULE,
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "zq-billing": "1.2.0", zqgitdep: "github:zqorg/zqgitdep" } }),
      "package-lock.json": JSON.stringify({
        ...lock(deps),
        packages: {
          ...lock(deps).packages,
          "": { name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-billing": "1.2.0", zqgitdep: "github:zqorg/zqgitdep" } },
          "node_modules/zqgitdep": { version: "1.0.0", resolved: "git+ssh://git@github.com/zqorg/zqgitdep.git#0123456789abcdef0123456789abcdef01234567" },
        },
      }),
      "py/requirements.txt": "requests==2.32.3\nzqpygit @ git+https://github.com/zqorg/zqpygit@v1\n",
    });
    setEnv("FOURDA_PRIVATE_PACKAGES", "PyPI:zqlisted");
  }
  /** An asking project installing `npm` names from registry.npmjs.org and `py` names from PyPI. */
  function asking(npm: string[], py: string[]): LiveIntelligence {
    const dir = path.join(scratch, `ask-${npm.join("_")}-${py.join("_")}`.replace(/[@/]/g, "+"));
    const files: Record<string, string> = { "requirements.txt": ["requests==2.32.3", ...py.map((n) => `${n}==1.0.0`)].join("\n") + "\n" };
    if (npm.length > 0) {
      files["package.json"] = JSON.stringify({ name: "ask", version: "1.0.0", dependencies: Object.fromEntries(npm.map((n) => [n, "1.0.0"])) });
      files["package-lock.json"] = JSON.stringify(lock(npm.map((n) => [n, "1.0.0", "registry.npmjs.org"]), "ask"));
    }
    write(dir, files);
    return layer(dir);
  }
  it("R15-E1 table", () => {
    serverProject();
    const live = server(false);
    const rows: Array<Record<string, unknown>> = [];
    const cases: Array<{ name: string; eco: string; npm: string[]; py: string[] }> = [];
    for (const name of ["zq-billing", "zqco", "zqgitdep", "zqpygit", "zqlisted", "@zqco/vault"]) {
      for (const [npm, py] of [
        [[], []],
        [[name], []],
        [[], [name]],
        [[name], [name]],
      ] as Array<[string[], string[]]>) {
        if (name.startsWith("@") && py.length > 0) continue;
        for (const eco of ["npm", "PyPI"]) cases.push({ name, eco, npm, py });
      }
    }
    for (const c of cases) {
      const svc = asking(c.npm, c.py);
      const why = withPrivateContext(svc, () => guardRefusalReason(c.eco, c.name));
      const matches = live.privateMatches(c.eco, c.name).map((m) => m.ecosystem);
      const reason = live.privateReason(c.eco, c.name);
      // The rule: exempt iff the asking project installs it publicly in every ecosystem of every server reason.
      const exemptByRule = reason !== null && matches.every((e) => (e === "npm" ? c.npm.includes(c.name) : e === "PyPI" ? c.py.includes(c.name) : false));
      rows.push({ ...c, refused: why !== null, serverReason: reason !== null, matches: [...new Set(matches)], exemptByRule, why: why?.slice(0, 140) ?? null });
      svc.dispose();
    }
    const wrongPass = rows.filter((r) => r.serverReason && !r.refused && !r.exemptByRule);
    expect(wrongPass).toEqual([]);
    // 6 s alone, 15 to 25 s on a busy machine (2027-01-02).
  }, 60_000);
});

describe("R15-F: a scoped scan beside the server's layer through its changes (takeOutRefused, the kept 'nothing refused')", () => {
  it("R15-F1 rules change, the scoped set changes, the server FAILED, then read again", async () => {
    const live = server(false);
    const web = path.join(scratch, "web");
    write(web, { "requirements.txt": "requests==2.32.3\nzqco==1.0.0\nidna==3.10\n" });
    const scoped = layer(web);
    const steps: Array<Record<string, unknown>> = [];
    const scan = async (label: string) => {
      sent = [];
      const r = await scoped.scanVulnerabilities(web, { forceRefresh: true });
      steps.push({ label, offline: r.offline, scanned: r.totalScanned, out: r.privateExcluded?.dependencies.map((d) => d.name) ?? [], zq: sent.filter((s) => /zq/i.test(s)).map((s) => s.slice(0, 160)) });
    };
    await scan("plain");
    write(project, { ".npmrc": SCOPE_RULE });
    await call(live);
    await scan("server scope added");
    write(web, { "requirements.txt": "requests==2.32.3\nzqco==1.0.0\nidna==3.10\nzq-billing==1.2.0\n" });
    touch(web);
    scoped.refreshIfLockfilesChanged();
    await scan("scoped set gains PyPI zq-billing");
    // The server's lockfile rewritten while the fault is on: FAILED.
    faults.on = true;
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
      ["zq-ledger", "3.0.0", "npm.zqcorp.dev"],
    ];
    write(project, { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) }), "package-lock.json": JSON.stringify(lock(deps)) });
    touch(project);
    await call(live);
    steps.push({ label: "server failed?", failure: live.initFailure() });
    await scan("server FAILED");
    faults.on = false;
    await call(live);
    steps.push({ label: "server read again?", failure: live.initFailure() });
    await scan("server read again");
    await scan("server read again, second scan");
    scoped.dispose();
    for (const s of steps) if ("zq" in s && s.label !== "plain") expect(s.zq, String(s.label)).toEqual([]);
    for (const s of steps) if ("offline" in s) expect(s.offline, String(s.label)).toBe(false);
  });
});

describe("R15-K: tests that pass on adfc16f and decide surviving mutants", () => {
  it("R15-K1 (M15-01) a zero-group root's .npmrc edited in place to add a scope (the folder's own stat unchanged): withheld on the next call", async () => {
    noRootProject();
    write(project, { ".npmrc": "save-exact=true\n", "notes.txt": "x\n" });
    const live = server(false);
    expect(vault()).toBeNull();
    const before = fs.statSync(project).mtimeMs;
    fs.writeFileSync(path.join(project, ".npmrc"), SCOPE_RULE + "# padded so the size differs\n");
    const at = new Date(4_102_444_800_000 + ++ticks * 1000);
    fs.utimesSync(path.join(project, ".npmrc"), at, at);
    // The folder's stat must be what the walk saw: an in-place edit does not change it.
    fs.utimesSync(project, new Date(before), new Date(before));
    await call(live);
    expect(vault()).toContain("@zqco is mapped to a private registry");
  });

  it("R15-K2 (M15-03) another project asks the folded spelling ZQ_Billing (PyPI) of the server's lockfile-private npm zq-billing, installing nothing of that name: withheld", () => {
    const live = server(false);
    expect(live.privateReason("PyPI", "ZQ_Billing")).not.toBeNull();
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "requests==2.32.3\n" });
    const svc = layer(other);
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "ZQ_Billing"))).not.toBeNull();
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "ZQ-BILLING"))).not.toBeNull();
    svc.dispose();
  });

  it("R15-K3 (M15-09) a rule added after a first held set, then its file deleted too: the second held set answers", async () => {
    write(project, { ".npmrc": "@zqb:registry=https://npm.zqcorp.dev/\n", "member/.npmrc": "save-exact=true\n" });
    const live = server(false);
    fs.rmSync(path.join(project, ".npmrc"));
    touch(project);
    await call(live);
    expect(guardRefusalReason("npm", "@zqb/thing")).toMatch(HELD);
    const memberRc = path.join(project, "member", ".npmrc");
    fs.writeFileSync(memberRc, SCOPE_RULE);
    touch(path.dirname(memberRc));
    await call(live);
    expect(vault()).not.toMatch(HELD);
    fs.rmSync(memberRc);
    touch(path.dirname(memberRc));
    await call(live);
    expect(guardRefusalReason("npm", "@zqb/thing")).toMatch(HELD);
    expect(vault()).toMatch(HELD);
  });

  it("R15-K4 (M15-04) the server installs a PyPI name under a private pip index (pip.ini): another project asking it is refused", () => {
    write(path.join(home, "AppData", "Roaming", "pip"), { "pip.ini": "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n" });
    write(project, { "py/requirements.txt": "zq-pypriv==1.0.0\n" });
    const live = server(false);
    expect(live.privateReason("PyPI", "zq-pypriv")).not.toBeNull();
    const other = path.join(scratch, "other");
    write(other, { "package.json": JSON.stringify({ name: "o", version: "1.0.0", dependencies: { "zq-pypriv": "1.0.0" } }), "package-lock.json": JSON.stringify(lock([["zq-pypriv", "1.0.0", "registry.npmjs.org"]], "o")) });
    const svc = layer(other);
    // The other project installs npm zq-pypriv publicly; the server keeps the PyPI one private: PyPI is not exempt.
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zq-pypriv"))).not.toBeNull();
    svc.dispose();
  });

  it("R15-K5 (M15-22) a zero-group layer: one unrelated change (a walk that finds nothing), then the project written: the second change is walked too", async () => {
    const files = Object.fromEntries(["package.json", "package-lock.json"].map((f) => [f, fs.readFileSync(path.join(project, f), "utf8")]));
    noRootProject();
    const live = server(false);
    write(project, { "notes.txt": "x\n" });
    touch(project);
    await call(live);
    expect(live.getAuditDeps()).toEqual([]);
    write(project, files);
    touch(project);
    await call(live);
    expect(live.getAuditDeps().map((d) => d.name)).toEqual(["ms"]);
    expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
  });
});

describe("R15-O: ordinary edits while the server runs (no private setting anywhere)", () => {
  const PUBLIC = (): Array<[string, string, string]> => [
    ["ms", "2.1.3", "registry.npmjs.org"],
    ["lodash", "4.17.21", "registry.npmjs.org"],
  ];
  function ordinary(): void {
    write(project, { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3", lodash: "4.17.21" } }), "package-lock.json": JSON.stringify(lock(PUBLIC())), "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }) });
  }
  const clean = (live: LiveIntelligence, label: string) => {
    for (const [eco, n] of [["npm", "ms"], ["npm", "lodash"], ["npm", "express"], ["PyPI", "requests"], ["npm", "@types/node"]]) expect(guardRefusalReason(eco, n), `${label}: ${eco} ${n}`).toBeNull();
    expect(live.getPrivateDependencies(), label).toEqual([]);
    expect(live.getAuditDeps().map((d) => d.name).sort(), label).toEqual(["lodash", "ms"]);
  };
  for (const zeroGroup of [false, true]) {
    it(`R15-O1 ${zeroGroup ? "zero-group" : "locked"} project: .npmrc save-exact edited, deleted, re-created; lockfile replaced; node_modules deleted; a member added`, async () => {
      ordinary();
      if (zeroGroup) fs.rmSync(path.join(project, "package-lock.json"));
      const live = server(false);
      const check = (label: string) => {
        if (zeroGroup) {
          for (const [eco, n] of [["npm", "ms"], ["npm", "express"], ["PyPI", "requests"], ["npm", "@types/node"]]) expect(guardRefusalReason(eco, n), `${label}: ${eco} ${n}`).toBeNull();
        } else clean(live, label);
      };
      check("start");
      const rc = path.join(project, ".npmrc");
      fs.writeFileSync(rc, "save-exact=true\n");
      touch(project);
      await call(live);
      check("npmrc created");
      fs.writeFileSync(rc, "save-exact=true\nfund=false\n");
      touch(project);
      await call(live);
      check("npmrc edited");
      fs.rmSync(rc);
      touch(project);
      await call(live);
      check("npmrc deleted");
      fs.writeFileSync(rc, "save-exact=true\n");
      touch(project);
      await call(live);
      check("npmrc re-created");
      write(project, { "packages/a/.npmrc": "save-exact=true\n" });
      touch(path.join(project, "packages", "a"));
      await call(live);
      fs.rmSync(path.join(project, "packages", "a", ".npmrc"));
      touch(path.join(project, "packages", "a"));
      await call(live);
      check("member npmrc added and deleted");
      if (!zeroGroup) {
        // git checkout style: the lockfile removed and written again.
        const text = fs.readFileSync(path.join(project, "package-lock.json"), "utf8");
        fs.rmSync(path.join(project, "package-lock.json"));
        await call(live);
        fs.writeFileSync(path.join(project, "package-lock.json"), text);
        touch(project);
        await call(live);
        check("lockfile replaced");
      }
      write(project, { "node_modules/ms/package.json": JSON.stringify({ name: "ms", version: "2.1.3" }) });
      await call(live);
      fs.rmSync(path.join(project, "node_modules"), { recursive: true, force: true });
      touch(project);
      await call(live);
      check("node_modules deleted");
      write(project, { "packages/b/package.json": JSON.stringify({ name: "b", version: "1.0.0", dependencies: { ms: "2.1.3" } }) });
      touch(path.join(project, "packages"));
      await call(live);
      check("member added");
      for (const eco of ["npm", "PyPI", "crates.io", "Go"]) expect(guardRefusalReason(eco, eco === "Go" ? "github.com/google/uuid" : "express")).toBeNull();
    });
  }
});

describe("R15-J: a junction retargeted under a running server", () => {
  it("R15-J1 started at a junction to an empty folder; retargeted to the project: read; retargeted to another empty folder then to a second private project: read", async () => {
    const empty = path.join(scratch, "empty");
    fs.mkdirSync(empty);
    const link = path.join(scratch, "link");
    fs.symlinkSync(empty, link, "junction");
    const live = server(false, link);
    expect(live.getAuditDeps()).toEqual([]);
    fs.rmSync(link);
    fs.symlinkSync(project, link, "junction");
    await call(live);
    const first = { deps: live.getAuditDeps().map((d) => d.name), billing: guardRefusalReason("npm", "zq-billing") };
    const second = path.join(scratch, "second");
    write(second, { "package.json": JSON.stringify({ name: "s", version: "1.0.0", dependencies: { "zq-ledger": "3.0.0" } }), "package-lock.json": JSON.stringify(lock([["zq-ledger", "3.0.0", "npm.zqcorp.dev"]], "s")), ".npmrc": SCOPE_RULE });
    fs.rmSync(link);
    fs.symlinkSync(second, link, "junction");
    await call(live);
    await call(live);
    const after = { deps: live.getAuditDeps().map((d) => d.name), ledger: guardRefusalReason("npm", "zq-ledger"), vault: vault() };
    expect(first.billing).not.toBeNull();
    expect(after.ledger).not.toBeNull();
    expect(after.vault).not.toBeNull();
  });
});

describe("R15-X: the extra fix (a rules change never rebuilds from a stale group)", () => {
  for (const scoped of [false, true]) {
    it(`R15-X1 ${scoped ? "project_path layer" : "server layer"}: a sub-project's lockfile made unreadable in the same instant a rule is added`, async () => {
      write(project, { "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { "zq-svcpriv": "1.0.0", ms: "2.1.3" } }), "svc/package-lock.json": JSON.stringify(lock([["zq-svcpriv", "1.0.0", "npm.zqcorp.dev"], ["ms", "2.1.3", "registry.npmjs.org"]], "svc")) });
      const host = scoped ? path.join(scratch, "host") : project;
      if (scoped) write(host, { "requirements.txt": "requests==2.32.3\n" });
      const live = server(false, host);
      const target = scoped ? layer(project) : live;
      fs.writeFileSync(path.join(project, "svc", "package-lock.json"), "{ not json");
      write(project, { ".npmrc": "@zqother:registry=https://npm.zqcorp.dev/\n" });
      touch(project);
      touch(path.join(project, "svc"));
      if (scoped) target.refreshIfLockfilesChanged();
      else await call(live);
      const names = target.getAuditDeps().map((d) => d.name);
      const why = scoped ? withPrivateContext(target, () => guardRefusalReason("npm", "zq-svcpriv")) : guardRefusalReason("npm", "zq-svcpriv");
      sent = [];
      const scan = await target.scanVulnerabilities(project, { forceRefresh: true });
      fs.appendFileSync(path.join(BASE, "r15-x1.jsonl"), JSON.stringify({ scoped, names, why: why?.slice(0, 160) ?? null, offline: scan.offline, zq: sent.filter((s) => /zq/i.test(s)).length }) + "\n");
      expect(names).not.toContain("zq-svcpriv");
      expect(why).not.toBeNull();
      expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
      if (scoped) target.dispose();
    });
  }
});

describe("round 8: one reading of a layer's rules after its first (PrivatePackageRules.reread)", () => {
  const srcFiles = (dir: string): string[] =>
    fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
      const p = path.join(dir, e.name);
      if (e.isDirectory()) return e.name === "__tests__" ? [] : srcFiles(p);
      return /\.ts$/.test(e.name) && !/\.test\.ts$/.test(e.name) ? [p] : [];
    });
  const SRC = path.resolve(__dirname, "..");

  it("nothing else builds rules for a layer that has some: the source holds one first reading, in the layer's constructor, and every other assignment rereads", () => {
    const sites: string[] = [];
    for (const file of srcFiles(SRC)) {
      const text = fs.readFileSync(file, "utf8");
      const rel = path.relative(SRC, file).replace(/\\/g, "/");
      for (const m of text.matchAll(/new PrivatePackageRules\(|PrivatePackageRules\.failed\(|PrivatePackageRules\.read\(/g)) sites.push(`${rel}: ${m[0]}`);
    }
    // In the rules' own file: the constructor runs only inside read() and failed(), both static members, and for the other
    // side of a settings file in a merge conflict, which is part of the reading it is made in.
    const own = fs.readFileSync(path.join(SRC, "live", "private-packages.ts"), "utf8");
    expect(own).toContain("  private constructor(");
    expect(own).toContain("  private static failed(");
    expect(sites.filter((s) => s.startsWith("live/private-packages.ts")).sort()).toEqual(["live/private-packages.ts: PrivatePackageRules.failed(", "live/private-packages.ts: PrivatePackageRules.failed(", "live/private-packages.ts: PrivatePackageRules.failed(", "live/private-packages.ts: PrivatePackageRules.read(", "live/private-packages.ts: new PrivatePackageRules(", "live/private-packages.ts: new PrivatePackageRules(", "live/private-packages.ts: new PrivatePackageRules("]);
    // Everywhere else: one first reading, the live layer's constructor.
    expect(sites.filter((s) => !s.startsWith("live/private-packages.ts"))).toEqual(["live/index.ts: PrivatePackageRules.read("]);
    const layer = fs.readFileSync(path.join(SRC, "live", "index.ts"), "utf8");
    const assignments = [...layer.matchAll(/this\.privateRules = ([^;]+);/g)].map((m) => m[1]);
    expect(assignments.filter((a) => a === "PrivatePackageRules.read([])")).toHaveLength(1);
    for (const a of assignments.filter((x) => x !== "PrivatePackageRules.read([])")) expect(a.startsWith("this.privateRules.reread("), a).toBe(true);
    const ctor = layer.slice(layer.indexOf("  constructor(db: SqliteDatabase | null"), layer.indexOf("\n  }\n", layer.indexOf("  constructor(db: SqliteDatabase | null")));
    expect(ctor).toContain("this.privateRules = PrivatePackageRules.read([]);");
    // Round 9 (review 17, F5): every other mention of the class outside its own file, comments set aside, is an import,
    // a type, or its notice helper: `Object.assign(this, { privateRules: PrivatePackageRules["read"](...) })` passed.
    const uses: string[] = [];
    for (const file of srcFiles(SRC)) {
      const rel = path.relative(SRC, file).replace(/\\/g, "/");
      if (rel === "live/private-packages.ts") continue;
      const code = fs.readFileSync(file, "utf8").replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`])\/\/[^\n]*/g, "$1");
      for (const m of code.matchAll(/PrivatePackageRules\b([^\n]{0,24})/g)) uses.push(`${rel}: ${m[1]}`);
    }
    const allowed = (u: string) => /: (\s*,|\s*$|\s*\}|;|\.pipExtraNotice\(|\.read\(\[\]\);)/.test(u);
    expect(uses.filter((u) => !allowed(u)), uses.join("\n")).toEqual([]);
    expect(uses.filter((u) => u.includes(".read([]);"))).toHaveLength(1);
    // The pattern refuses the bypass the review wrote.
    expect(allowed('live/index.ts: ["read"]([]) })')).toBe(false);
    expect(allowed("live/index.ts: )")).toBe(false);
  });

  it("the server's own layer is built once: each place main.ts builds and sets it runs at most once a process", () => {
    const main = fs.readFileSync(path.join(SRC, "main.ts"), "utf8");
    expect([...main.matchAll(/setLiveIntelligence\(/g)]).toHaveLength(2);
    expect(main).toMatch(/if \(!opened\) \{[^}]*new LiveIntelligence\(/);
    expect(main).toMatch(/function initWithoutDatabase\([^)]*\): void \{\s*if \(liveIntel\) return;\s*liveIntel = new LiveIntelligence\(null\);\s*setLiveIntelligence\(liveIntel\);/);
    expect(main).toMatch(/opened = null;[\s\S]{0,200}liveIntel = step\.live;\s*setLiveIntelligence\(liveIntel\);/);
  });

  it("a directory once known is never forgotten: a member folder away across a re-walk of a layer with no group, and across a FAILED retry, is read again on the call after it is back", async () => {
    // No group at all: the walk is the zero-group re-walk.
    fs.rmSync(path.join(project, "package.json"));
    fs.rmSync(path.join(project, "package-lock.json"));
    write(project, { "deep/member/.npmrc": SCOPE_RULE });
    const live = server(false);
    expect(vault()).not.toBeNull();
    const member = path.join(project, "deep", "member");
    fs.renameSync(member, `${member}-away-zq`);
    fs.renameSync(`${member}-away-zq`, path.join(scratch, "member-away"));
    touch(path.dirname(member));
    for (let i = 0; i < 3; i++) {
      write(project, { [`tmp-${i}.txt`]: "x" });
      touch(project);
      await call(live);
      expect(vault(), `away, call ${i}`).toMatch(HELD);
    }
    fs.renameSync(path.join(scratch, "member-away"), member);
    touch(path.dirname(member));
    await call(live);
    expect(vault()).toContain("@zqco is mapped to a private registry");
    expect(vault()).not.toMatch(HELD);
    // The same file now without the rule: read as removed.
    fs.writeFileSync(path.join(member, ".npmrc"), "save-exact=true\n");
    touch(member);
    await call(live);
    expect(vault()).toBeNull();
  });

  it("past the bound on directories the rules fail closed: every name withheld, with why, never public", () => {
    const env = { ...process.env };
    const dirs = Array.from({ length: MAX_RULE_DIRS + 1 }, (_, i) => path.join(scratch, "zqmany", String(i)));
    const rules = PrivatePackageRules.read([project], env).reread(env, { dirs });
    for (const eco of ["npm", "PyPI", "crates.io", "Go"]) expect(rules.ecosystemWide(eco, project, false), eco).toContain(`more than ${MAX_RULE_DIRS.toLocaleString("en-US")} package folders and workspace members`);
    // And it stays closed on every later reading.
    expect(rules.reread(env).ecosystemWide("npm", project, false)).toContain("more than");
  });

  it("below the bound on directories the rules are read as usual", () => {
    // Not at the bound itself: reading 4,095 folders took 17 s on the machine this was written on and ran past the
    // test's 20 s under load (whole-suite run, 2026-12-21). What the bound guards is the test above (fail closed past
    // it); where exactly it lies is not a safety property, so this reads a number of folders that costs nothing.
    const env = { ...process.env };
    const dirs = Array.from({ length: 64 }, (_, i) => path.join(scratch, "zqsome", String(i)));
    const below = PrivatePackageRules.read([project], env).reread(env, { dirs });
    expect(below.ecosystemWide("npm", project, false)).toBeNull();
  });

  it("the set is built again when a held set drops though the rules read are unchanged (a member's file back without its scope): its dependency is checked (M15-11)", async () => {
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["@zqm/x", "1.0.0", "registry.npmjs.org"],
    ];
    write(project, {
      "package.json": JSON.stringify({ name: "project", version: "1.0.0", private: true, workspaces: ["member"], dependencies: { ms: "2.1.3", "@zqm/x": "1.0.0" } }),
      "package-lock.json": JSON.stringify(lock(deps)),
      "member/package.json": JSON.stringify({ name: "member", version: "1.0.0" }),
      "member/.npmrc": "@zqm:registry=https://npm.zqcorp.dev/\n",
    });
    const live = server(false);
    const names = () => live.getAuditDeps().map((d) => d.name).sort();
    expect(names()).toEqual(["ms"]);
    const rc = path.join(project, "member", ".npmrc");
    fs.rmSync(rc);
    touch(path.dirname(rc));
    await call(live);
    expect(names()).toEqual(["ms"]);
    fs.writeFileSync(rc, "save-exact=true\n");
    touch(path.dirname(rc));
    await call(live);
    // The set is built again (the held set dropped): the name the scope no longer covers is in it, to be checked.
    expect(names()).toEqual(["@zqm/x", "ms"]);
  });
});

describe("round 8: what each reading keeps", () => {
  it("Before the fix: a FIRST reading that failed after the walk listed a member's folder but before any rule was read: a member away during the retry was never read once back", async () => {
    write(project, { "member/.npmrc": SCOPE_RULE, "member/package.json": JSON.stringify({ name: "member", version: "1.0.0" }) });
    let broken = true;
    const walk = walkOf(project);
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    // The walk works and lists the member's folder; listing the Python manifests then throws (not a list), before any
    // rule is read. The failed reading keeps the member's folder among its directories.
    expect(
      live.readProject(project, () => {
        const listed = walk();
        if (broken && listed.discovery) return { ...listed, discovery: { ...listed.discovery, unlockedManifests: 5 as unknown as [] } };
        return listed;
      }),
    ).toBe(false);
    expect(live.initFailure()).not.toBeNull();
    broken = false;
    const m = path.join(project, "member");
    fs.renameSync(m, path.join(scratch, "member-away"));
    touch(project);
    await call(live);
    expect(live.initFailure()).toBeNull();
    fs.renameSync(path.join(scratch, "member-away"), m);
    touch(project);
    await call(live);
    expect(vault()).toContain("@zqco is mapped to a private registry");
  });

  it("a Rust sub-project's Cargo [patch] (read only from its own folder): away while a FAILED layer is read again, read once back", async () => {
    write(project, {
      "rs/Cargo.toml": '[package]\nname = "rs"\nversion = "0.1.0"\nedition = "2021"\n',
      "rs/Cargo.lock": 'version = 3\n\n[[package]]\nname = "rs"\nversion = "0.1.0"\n',
      "rs/.cargo/config.toml": '[patch.crates-io]\nzqpatched = { git = "https://git.zqcorp.dev/zqpatched.git" }\n',
    });
    const live = server(true);
    expect(guardRefusalReason("crates.io", "zqpatched")).not.toBeNull();
    faults.on = false;
    const rs = path.join(project, "rs");
    fs.renameSync(rs, path.join(scratch, "rs-away"));
    touch(project);
    await call(live);
    expect(live.initFailure()).toBeNull();
    fs.renameSync(path.join(scratch, "rs-away"), rs);
    touch(project);
    await call(live);
    await call(live);
    expect(guardRefusalReason("crates.io", "zqpatched")).toContain("patches it");
  });

  it("a held rule from a folder whose name starts with a missing folder's name is not said to come from it", async () => {
    write(project, {
      "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { ms: "2.1.3" } }),
      "svc/package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]], "svc")),
      "svc/.npmrc": "@zqs:registry=https://npm.zqcorp.dev/\n",
      "svc2/package.json": JSON.stringify({ name: "svc2", version: "1.0.0", dependencies: { ms: "2.1.3" } }),
      "svc2/package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]], "svc2")),
      "svc2/.npmrc": "@zqb:registry=https://npm.zqcorp.dev/\n",
    });
    const live = server(false);
    const svc = path.join(project, "svc");
    fs.renameSync(svc, path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    // svc2's rule removed while svc is missing (F6: held), worded by what it waits for, never "read from" svc.
    fs.writeFileSync(path.join(project, "svc2", ".npmrc"), "save-exact=true\n");
    touch(path.join(project, "svc2"));
    await call(live);
    const why = guardRefusalReason("npm", "@zqb/x") ?? "";
    expect(why).toContain(`@zqb is mapped to a private registry in ${path.join(project, "svc2", ".npmrc")}`);
    expect(why).not.toContain(`read from ${svc},`);
    expect(why).toMatch(HELD);
    fs.renameSync(path.join(scratch, "svc-away"), svc);
  });
});

describe("round 8: the answers review 15's surviving mutants change", () => {
  it("M15-01: a layer with no group reads its rules again at a call's start, before any tool's own refresh: a member's scope restored is withheld at once", async () => {
    fs.rmSync(path.join(project, "package.json"));
    fs.rmSync(path.join(project, "package-lock.json"));
    write(project, { "member/.npmrc": "save-exact=true\n" });
    const live = server(false);
    expect(vault()).toBeNull();
    fs.writeFileSync(path.join(project, "member", ".npmrc"), SCOPE_RULE);
    touch(path.join(project, "member"));
    // Only the call's start (no refreshIfLockfilesChanged): what any request of that call is judged by.
    await live.beginCall(callMark());
    expect(vault()).toContain("@zqco is mapped to a private registry");
  });

  it("M15-03: every spelling of the name is asked of the server's reasons: a purl given as the name, for another project, is withheld by the server's scope", () => {
    write(project, { ".npmrc": SCOPE_RULE });
    server(false);
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "requests==2.32.3\n" });
    const svc = layer(other);
    expect(withPrivateContext(svc, () => guardRefusalReason("npm", "pkg:npm/%40zqco/vault@1.0.0"))).toMatch(/^the project this server was started for/);
    svc.dispose();
  });

  it("M15-04's line removed: an npm package the server takes from git is among its reasons, read exactly (not from the scan's private set), and withholds another project's PyPI package of that name (rule 3's cost)", () => {
    const deps: Array<[string, string, string]> = [["ms", "2.1.3", "registry.npmjs.org"]];
    const base = lock(deps);
    (base.packages as Record<string, unknown>)["node_modules/zqgitnpm"] = { version: "1.0.0", resolved: "git+ssh://git@github.com/zqcorp/zqgitnpm.git#abc" };
    (base.packages[""] as { dependencies: Record<string, string> }).dependencies.zqgitnpm = "github:zqcorp/zqgitnpm";
    write(project, { "package.json": JSON.stringify({ name: "project", version: "1.0.0", dependencies: { ms: "2.1.3", zqgitnpm: "github:zqcorp/zqgitnpm" } }), "package-lock.json": JSON.stringify(base) });
    const live = server(false);
    expect(live.privateMatches("npm", "zqgitnpm").length).toBeGreaterThan(0);
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "zqgitnpm==1.0.0\n" });
    const svc = layer(other);
    expect(svc.installsPublicly("PyPI", "zqgitnpm")).toBe(true);
    expect(withPrivateContext(svc, () => guardRefusalReason("PyPI", "zqgitnpm"))).toMatch(/^the project this server was started for/);
    svc.dispose();
  });
});
