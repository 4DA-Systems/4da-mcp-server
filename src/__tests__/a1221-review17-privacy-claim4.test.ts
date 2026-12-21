// SPDX-License-Identifier: Apache-2.0
/**
 * Review 17 (adversarial, of 79e5eba..0c4b39f): claim 4 of the round, both ways. "A settings file added to a project or
 * member folder that was already there is read on the next call"; "a workspace member's or sub-project's folder created
 * while the server runs is not read until the server is restarted". Every request goes to a stubbed fetch; every made-up
 * name carries `zq`. Folder changes are made deterministic with utimes, never the clock.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk, WATCH_BOUND } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const BASE = path.join(os.tmpdir(), "4da-r17-c4");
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
const lock = (deps: Array<[string, string, string]>, extra: Record<string, unknown> = {}, name = "proj") => ({
  name,
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name, version: "1.0.0", dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) },
    ...extra,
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
const touch = (p: string) => {
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(p, at, at);
};
/** Write a file the way an editor creating it would: the file, and its folder's entry list (mtime) changes. */
const create = (rel: string, text: string) => {
  const f = path.join(project, rel);
  const created = !fs.existsSync(path.dirname(f));
  fs.mkdirSync(path.dirname(f), { recursive: true });
  fs.writeFileSync(f, text);
  touch(f);
  touch(path.dirname(f));
  if (created) touch(path.dirname(path.dirname(f)));
};

beforeEach(() => {
  resetPrivateGuard();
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
    // left
  }
});

function server(root = project): LiveIntelligence {
  const live = new LiveIntelligence(null);
  setLiveIntelligence(live);
  expect(live.readProject(root, walkOf(root))).toBe(true);
  return live;
}
async function call(live: LiveIntelligence): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}

/** An npm workspace: root lockfile, two members, no settings file anywhere. */
function npmWorkspace(): void {
  write(project, {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
    "package-lock.json": JSON.stringify(
      lock([["ms", "2.1.3", "registry.npmjs.org"]], {
        "packages/a": { name: "a", version: "1.0.0" },
        "node_modules/a": { resolved: "packages/a", link: true },
      }),
    ),
    "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }),
  });
}
/** A Python sub-project (its own pinned requirements) beside an npm root. */
function pySubProject(): void {
  write(project, {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3" } }),
    "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
    "svc/requirements.txt": "requests==2.32.3\n",
  });
}
/** A Cargo sub-project with a lockfile beside an npm root. */
function cargoSubProject(): void {
  write(project, {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3" } }),
    "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
    "crate/Cargo.toml": '[package]\nname = "zqowncrate"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nserde = "1"\n',
    "crate/Cargo.lock": 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n\n[[package]]\nname = "zqowncrate"\nversion = "0.1.0"\ndependencies = ["serde"]\n',
  });
}

const NPMRC = (s: string) => `@${s}:registry=https://npm.zqcorp.dev/\n`;

describe("Before the fix (R17 claim 4, F1): a settings file added to a member folder that had none at the walk was never read; every place is read on the next call", () => {
  const cases: Array<{ name: string; setup: () => void; add: [string, string]; asked: [string, string] }> = [
    { name: "root .npmrc (npm workspace root)", setup: npmWorkspace, add: [".npmrc", NPMRC("zqr")], asked: ["npm", "@zqr/vault"] },
    { name: "workspace member .npmrc (member there at startup, with no settings file then)", setup: npmWorkspace, add: ["packages/a/.npmrc", NPMRC("zqm")], asked: ["npm", "@zqm/vault"] },
    { name: "workspace member .yarnrc.yml", setup: npmWorkspace, add: ["packages/a/.yarnrc.yml", 'npmScopes:\n  zqy:\n    npmRegistryServer: "https://npm.zqcorp.dev"\n'], asked: ["npm", "@zqy/vault"] },
    { name: "workspace member bunfig.toml", setup: npmWorkspace, add: ["packages/a/bunfig.toml", '[install.scopes]\nzqb = "https://npm.zqcorp.dev/"\n'], asked: ["npm", "@zqb/vault"] },
    { name: "workspace member pnpm-workspace.yaml", setup: npmWorkspace, add: ["packages/a/pnpm-workspace.yaml", 'packages:\n  - "."\nregistries:\n  "@zqw": https://npm.zqcorp.dev/\n'], asked: ["npm", "@zqw/vault"] },
    { name: "root .yarnrc.yml", setup: npmWorkspace, add: [".yarnrc.yml", 'npmScopes:\n  zqy:\n    npmRegistryServer: "https://npm.zqcorp.dev"\n'], asked: ["npm", "@zqy/vault"] },
    { name: "root bunfig.toml", setup: npmWorkspace, add: ["bunfig.toml", '[install.scopes]\nzqb = "https://npm.zqcorp.dev/"\n'], asked: ["npm", "@zqb/vault"] },
    { name: "root pnpm-workspace.yaml", setup: npmWorkspace, add: ["pnpm-workspace.yaml", 'packages:\n  - "packages/*"\nregistries:\n  "@zqw": https://npm.zqcorp.dev/\n'], asked: ["npm", "@zqw/vault"] },
    { name: "sub-project svc/uv.toml (index)", setup: pySubProject, add: ["svc/uv.toml", '[[index]]\nname = "corp"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n'], asked: ["PyPI", "zqpyname"] },
    { name: "sub-project svc/pyproject.toml [tool.uv] index-url", setup: pySubProject, add: ["svc/pyproject.toml", '[project]\nname = "svc"\nversion = "0.1.0"\ndependencies = ["requests==2.32.3"]\n\n[tool.uv]\nindex-url = "https://pypi.zqcorp.dev/simple"\n'], asked: ["PyPI", "zqpyname"] },
    { name: "root pyproject.toml [[tool.uv.index]] default", setup: pySubProject, add: ["pyproject.toml", '[project]\nname = "x"\nversion = "0.1.0"\n\n[[tool.uv.index]]\nname = "corp"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n'], asked: ["PyPI", "zqpyname"] },
    { name: "sub-project svc/.venv/pip.ini (a venv created in the sub-project)", setup: pySubProject, add: [`svc/.venv/${process.platform === "win32" ? "pip.ini" : "pip.conf"}`, "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n"], asked: ["PyPI", "zqpyname"] },
    { name: "user pip config (APPDATA / XDG) created", setup: pySubProject, add: ["__USER_PIP__", "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n"], asked: ["PyPI", "zqpyname"] },
    { name: "Cargo sub-project crate/.cargo/config.toml source replacement", setup: cargoSubProject, add: ["crate/.cargo/config.toml", '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n'], asked: ["crates.io", "zqcrate"] },
    { name: "root .cargo/config.toml source replacement (Cargo sub-project below)", setup: cargoSubProject, add: [".cargo/config.toml", '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n'], asked: ["crates.io", "zqcrate"] },
  ];
  for (const c of cases) {
    it(c.name, async () => {
      c.setup();
      const live = server();
      const [eco, name] = c.asked;
      const before = live.ecosystemPrivate(eco, name) ?? guardRefusalReason(eco, name);
      expect(before, "nothing private before the file is added").toBeNull();
      if (c.add[0] === "__USER_PIP__") {
        const f = process.platform === "win32" ? path.join(home, "AppData", "Roaming", "pip", "pip.ini") : path.join(home, ".config", "pip", "pip.conf");
        fs.mkdirSync(path.dirname(f), { recursive: true });
        fs.writeFileSync(f, c.add[1]);
        touch(f);
        touch(path.dirname(f));
      } else {
        // A virtual environment holds a pyvenv.cfg (python -m venv, uv, virtualenv write one); pip reads sys.prefix's file only there.
        if (c.add[0].includes("/.venv/")) create(c.add[0].replace(/[^/]+$/, "pyvenv.cfg"), "home = /usr/bin\n");
        create(c.add[0], c.add[1]);
      }
      await call(live);
      const after1 = guardRefusalReason(eco, name);
      await call(live);
      const after2 = guardRefusalReason(eco, name);
      expect(after1, "read on the next call").not.toBeNull();
      expect(after2, "steady").not.toBeNull();
    });
  }
});

describe("Before the fix (R17 claim 4): a member or sub-project folder created while the server runs was never read; the watch set reads it on the next call", () => {
  it("(a) a new workspace member folder with a private-scope .npmrc, nothing else changing: is the scope read, on which call", async () => {
    npmWorkspace();
    const live = server();
    create("packages/c/package.json", JSON.stringify({ name: "c", version: "1.0.0", dependencies: { "@zqn/vault": "1.0.0" } }));
    create("packages/c/.npmrc", NPMRC("zqn"));
    const seen: Array<string | null> = [];
    for (let i = 0; i < 3; i++) {
      await call(live);
      seen.push(guardRefusalReason("npm", "@zqn/vault"));
    }
    // packages/ is watched (the parent of a member folder): the new member is walked and its .npmrc read on the first call.
    for (const [i, why] of seen.entries()) expect(why, `call ${i + 1}`).toContain("@zqn is mapped to a private registry");
  });

  it("(b) a new member with a private-scope .npmrc and the root lockfile rewritten as `npm install` would (the new member linked, one scoped name from the private host)", async () => {
    npmWorkspace();
    const live = server();
    create("packages/c/package.json", JSON.stringify({ name: "c", version: "1.0.0", dependencies: { "@zqn/vault": "1.0.0" } }));
    create("packages/c/.npmrc", NPMRC("zqn"));
    write(project, {
      "package-lock.json": JSON.stringify(
        lock([["ms", "2.1.3", "registry.npmjs.org"], ["@zqn/vault", "1.0.0", "npm.zqcorp.dev"]], {
          "packages/a": { name: "a", version: "1.0.0" },
          "node_modules/a": { resolved: "packages/a", link: true },
          "packages/c": { name: "c", version: "1.0.0", dependencies: { "@zqn/vault": "1.0.0" } },
          "node_modules/c": { resolved: "packages/c", link: true },
        }),
      ),
    });
    touch(path.join(project, "package-lock.json"));
    const out: string[] = [];
    for (let i = 0; i < 3; i++) {
      await call(live);
      out.push(`call ${i + 1}: lockname=${guardRefusalReason("npm", "@zqn/vault")} | other-name-of-scope=${guardRefusalReason("npm", "@zqn/other")} | bare-scope=${guardRefusalReason("npm", "zqn")}`);
      // Every name of the scope (before: any other name of it was sent until a restart).
      for (const name of ["@zqn/vault", "@zqn/other", "zqn"]) expect(guardRefusalReason("npm", name), `${out[i]}: ${name}`).not.toBeNull();
    }
  });

  it("(c) a new sub-project with its own lockfile and a private-scope .npmrc", async () => {
    pySubProject();
    const live = server();
    create("web/package.json", JSON.stringify({ name: "web", version: "1.0.0", dependencies: { "@zqn/vault": "1.0.0", ms: "2.1.3" } }));
    create("web/.npmrc", NPMRC("zqn"));
    create("web/package-lock.json", JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"], ["@zqn/vault", "1.0.0", "npm.zqcorp.dev"]], {}, "web")));
    const out: string[] = [];
    for (let i = 0; i < 3; i++) {
      await call(live);
      out.push(`call ${i + 1}: lockname=${guardRefusalReason("npm", "@zqn/vault")} | other=${guardRefusalReason("npm", "@zqn/other")} | bare=${guardRefusalReason("npm", "zqn")} | groups=${live.getAuditDeps().map((d) => d.name).join(",")}`);
      // The new sub-project is a group: its scope and its lockfile's private-host name withheld, its public pin in the set.
      for (const name of ["@zqn/vault", "@zqn/other", "zqn"]) expect(guardRefusalReason("npm", name), `${out[i]}: ${name}`).not.toBeNull();
      expect(live.getAuditDeps().map((d) => `${d.name}@${d.version}`), out[i]).toContain("ms@2.1.3");
      expect(live.getAuditDeps().map((d) => d.name), out[i]).not.toContain("@zqn/vault");
    }
  });
});

describe("round 9: the watch set, what it does not cover, and what a walk keeps", () => {
  it("the documented limit: a settings file created in a new folder below a folder that holds no project (and is not the root) is not read on the next call; any later walk reads it", async () => {
    npmWorkspace();
    write(project, { "docs/README.md": "x\n" });
    const live = server();
    create("docs/deep/.npmrc", NPMRC("zqx"));
    await call(live);
    expect(guardRefusalReason("npm", "@zqx/vault"), "docs/ is no project folder, nor a parent of one: not watched").toBeNull();
    // Anything a watched folder sees (an entry at the root) walks the project again, which finds the settings folder.
    create("tmp-editor.swp", "x");
    await call(live);
    expect(guardRefusalReason("npm", "@zqx/vault")).toContain("@zqx is mapped to a private registry");
  });

  it("a walk that finds no project (the only sub-project away) keeps the groups read, and still reads a settings folder it reports", async () => {
    write(project, { "svc/requirements.txt": "requests==2.32.3\n", "lib/package.json": JSON.stringify({ name: "lib", version: "1.0.0" }) });
    const live = server();
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    create("lib/.npmrc", NPMRC("zql"));
    await call(live);
    expect(guardRefusalReason("npm", "@zql/vault")).toContain("@zql is mapped to a private registry");
    fs.renameSync(path.join(scratch, "svc-away"), path.join(project, "svc"));
  });

  it("a name the project's own lockfile installed from a private host stays withheld after the lockfile is deleted, though the manifest still names it", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-lockpriv": "1.0.0" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"], ["zq-lockpriv", "1.0.0", "npm.zqcorp.dev"]])),
    });
    const live = server();
    expect(guardRefusalReason("npm", "zq-lockpriv")).not.toBeNull();
    fs.rmSync(path.join(project, "package-lock.json"));
    touch(project);
    await call(live);
    expect(withPrivateContext(live, () => guardRefusalReason("npm", "zq-lockpriv"))).toContain("found private by a scan in this session");
    // A scan takes it out with why (takeOutRefused) and sends nothing naming it.
    sent = [];
    // (This file's fetch answers 404 to everything: the scan's OSV answers are missing, which is not what is checked.)
    const scan = await live.scanVulnerabilities(project, { forceRefresh: true });
    expect(scan.privateExcluded?.dependencies.map((d) => d.name)).toContain("zq-lockpriv");
    expect(sent.filter((x) => /zq-lockpriv/.test(x))).toEqual([]);
  });

  it("one check of the rules per call (F4): the call's start checks them, its tool refresh does not again; a refresh with no call before checks them", async () => {
    npmWorkspace();
    const live = server();
    const rules = () => (live as unknown as { privateRules: { stale: () => boolean } }).privateRules;
    const stale = vi.spyOn(rules(), "stale");
    await call(live);
    expect(stale).toHaveBeenCalledTimes(1);
    live.refreshIfLockfilesChanged();
    expect(stale).toHaveBeenCalledTimes(2);
  });

  it("past the bound on watched folders the rules fail closed, and stay closed; at the bound, read as usual", async () => {
    npmWorkspace();
    const bound = WATCH_BOUND.folders;
    try {
      // The workspace's watch set: the root, packages/ and packages/a (three folders).
      WATCH_BOUND.folders = 3;
      const atBound = server();
      expect(guardRefusalReason("npm", "left-pad")).toBeNull();
      atBound.dispose();
      clearLiveIntelligence();
      resetPrivateGuard();
      WATCH_BOUND.folders = 2;
      const live = server();
      for (const [eco, name] of [["npm", "left-pad"], ["PyPI", "requests"]]) expect(guardRefusalReason(eco, name), name).toContain("folders than this server watches");
      create(".npmrc", "save-exact=true\n");
      await call(live);
      expect(guardRefusalReason("npm", "left-pad")).toContain("folders than this server watches");
    } finally {
      WATCH_BOUND.folders = bound;
    }
  });
});
