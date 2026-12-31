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
import { callMark, LiveIntelligence, PROJECT_FOLDER, type ProjectWalk, WATCH_BOUND } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { MAX_PROJECT_DIRS, MAX_REGISTRY_CONFIG_DIRS, scanProjectTree, SETTINGS_FOLDERS, treeResolutionGroups } from "../project-tree.js";
import { MAX_RULE_DIRS } from "../live/private-packages.js";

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
// As the server walks for its live layer (main.ts projectTreeFor): each folder signed before it is listed.
const walkOf = (dir: string): ProjectWalk => () => {
  const { entries, discovery } = scanProjectTree(dir, undefined, { signFolders: true });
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
    // Nothing else is a project (a manifest with no lockfile would be one: an unlocked manifest is read).
    write(project, { "svc/requirements.txt": "requests==2.32.3\n", "docs/README.md": "x\n" });
    const live = server();
    const groups = () => (live as unknown as { groupResults: Array<{ group: { dir: string } }> }).groupResults.map((r) => path.relative(project, r.group.dir));
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    // Its lockfile gone, the group's own refresh empties its set (nothing of it is sent); the walk reads no project in
    // its place (rule 1 of round 8): the group stays the layer's.
    expect(groups(), "the group read before stands").toEqual(["svc"]);
    create("lib/.npmrc", NPMRC("zql"));
    await call(live);
    expect(guardRefusalReason("npm", "@zql/vault")).toContain("@zql is mapped to a private registry");
    expect(groups()).toEqual(["svc"]);
    fs.renameSync(path.join(scratch, "svc-away"), path.join(project, "svc"));
  });

  it("ordinary changes (an editor's file at the root, a member with no settings and no lockfile change, node_modules in a member) walk once each and read nothing again; an unchanged call walks nothing", async () => {
    npmWorkspace();
    let walks = 0;
    const walk = walkOf(project);
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(
      live.readProject(project, () => {
        walks++;
        return walk();
      }),
    ).toBe(true);
    const reads = vi.spyOn(live as unknown as { readListed: () => Promise<boolean> }, "readListed");
    await call(live);
    expect([walks, reads.mock.calls.length]).toEqual([1, 0]);
    for (const [step, change] of [
      ["editor file", () => create("notes.md.swp", "x")],
      ["ordinary member", () => create("packages/b/package.json", JSON.stringify({ name: "b", version: "1.0.0" }))],
      ["node_modules in a member", () => create("packages/a/node_modules/.package-lock.json", "{}")],
    ] as const) {
      const w = walks;
      change();
      await call(live);
      expect([step, walks - w, reads.mock.calls.length]).toEqual([step, 1, 0]);
      await call(live);
      expect([step, walks - w]).toEqual([step, 1]);
    }
    expect(guardRefusalReason("npm", "left-pad")).toBeNull();
  });

  it("a settings file created while the walk lists the project is read on the next call (the signatures are taken before the walk)", async () => {
    npmWorkspace();
    const walk = walkOf(project);
    let during: (() => void) | null = null;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(
      live.readProject(project, () => {
        const listed = walk();
        during?.();
        during = null;
        return listed;
      }),
    ).toBe(true);
    during = () => create("packages/a/.npmrc", NPMRC("zqd"));
    create("notes.md.swp", "x");
    await call(live);
    await call(live);
    expect(guardRefusalReason("npm", "@zqd/vault")).toContain("@zqd is mapped to a private registry");
    // A folder that walk finds first: its signature is the one the walk took before it listed it.
    during = () => create("packages/b/.npmrc", NPMRC("zqb"));
    create("packages/b/package.json", JSON.stringify({ name: "b", version: "1.0.0" }));
    await call(live);
    await call(live);
    expect(guardRefusalReason("npm", "@zqb/vault")).toContain("@zqb is mapped to a private registry");
  });

  it("a deleted settings file's rule stands though another file said the same when it went: the user's pip index deleted while a venv set it, then the venv's removed", async () => {
    pySubProject();
    const userPip = process.platform === "win32" ? path.join(home, "AppData", "Roaming", "pip", "pip.ini") : path.join(home, ".config", "pip", "pip.conf");
    const venvPip = `svc/.venv/${process.platform === "win32" ? "pip.ini" : "pip.conf"}`;
    const index = "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n";
    write(path.dirname(userPip), { [path.basename(userPip)]: index });
    const live = server();
    await call(live);
    expect(live.registryPrivate("PyPI")).toContain("pypi.zqcorp.dev");
    fs.rmSync(userPip);
    create("svc/.venv/pyvenv.cfg", "home = /usr/bin\n");
    create(venvPip, index);
    await call(live);
    expect(live.registryPrivate("PyPI")).toContain("pypi.zqcorp.dev");
    create(venvPip, "[global]\ntimeout = 60\n");
    await call(live);
    expect(live.registryPrivate("PyPI"), "the user's file is still missing: its index stands").toContain("pypi.zqcorp.dev");
    expect(guardRefusalReason("PyPI", "zqpyname")).not.toBeNull();
  });

  it("a sub-project away keeps only what its own files gave: the user's pip index, removed while it is away, is not kept by it", async () => {
    pySubProject();
    const userPip = process.platform === "win32" ? path.join(home, "AppData", "Roaming", "pip", "pip.ini") : path.join(home, ".config", "pip", "pip.conf");
    write(path.dirname(userPip), { [path.basename(userPip)]: "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n" });
    const live = server();
    await call(live);
    expect(live.registryPrivate("PyPI")).toContain("pypi.zqcorp.dev");
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    fs.writeFileSync(userPip, "[global]\ntimeout = 60\n");
    touch(userPip);
    await call(live);
    expect(live.registryPrivate("PyPI")).toBeNull();
    expect(guardRefusalReason("PyPI", "zqpyname")).toBeNull();
    fs.renameSync(path.join(scratch, "svc-away"), path.join(project, "svc"));
  });

  it("a sub-project's own registry setting stays in force while its file is there, also once the folder is no project or is away: svc/uv.toml's index", async () => {
    pySubProject();
    write(project, { "svc/uv.toml": '[[index]]\nname = "corp"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n' });
    const live = server();
    await call(live);
    expect(live.registryPrivate("PyPI")).toContain("pypi.zqcorp.dev");
    // svc no longer holds a project: its uv.toml is there, and is read.
    fs.rmSync(path.join(project, "svc", "requirements.txt"));
    touch(path.join(project, "svc"));
    await call(live);
    expect(live.registryPrivate("PyPI"), "no project in svc, its uv.toml there").toContain("pypi.zqcorp.dev");
    // Away with its uv.toml: held.
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    expect(live.registryPrivate("PyPI"), "svc away").toContain("pypi.zqcorp.dev");
    expect(guardRefusalReason("PyPI", "zqpyname")).not.toBeNull();
    // Back without the index: public.
    fs.renameSync(path.join(scratch, "svc-away"), path.join(project, "svc"));
    fs.writeFileSync(path.join(project, "svc", "uv.toml"), "native-tls = true\n");
    touch(path.join(project, "svc", "uv.toml"));
    touch(project);
    await call(live);
    expect(live.registryPrivate("PyPI")).toBeNull();
  });

  it("a name private only because the project's registry serves any name is not remembered for the process: public everywhere once that setting is gone", async () => {
    pySubProject();
    const userPip = process.platform === "win32" ? path.join(home, "AppData", "Roaming", "pip", "pip.ini") : path.join(home, ".config", "pip", "pip.conf");
    write(path.dirname(userPip), { [path.basename(userPip)]: "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n" });
    const live = server();
    await call(live);
    expect(live.getPrivateDependencies().map((d) => d.name)).toContain("requests");
    expect(guardRefusalReason("PyPI", "requests")).not.toBeNull();
    fs.writeFileSync(userPip, "[global]\ntimeout = 60\n");
    touch(userPip);
    await call(live);
    expect(guardRefusalReason("PyPI", "requests")).toBeNull();
    // Nor for another project, nor under another ecosystem's spelling.
    const otherDir = path.join(scratch, "other");
    write(otherDir, { "package.json": JSON.stringify({ name: "o", version: "1.0.0" }) });
    const other = new LiveIntelligence(null);
    expect(other.readProject(otherDir, walkOf(otherDir))).toBe(true);
    expect(withPrivateContext(other, () => guardRefusalReason("npm", "requests"))).toBeNull();
    other.dispose();
  });

  it("a name a sub-project's lockfile installs from a private host is remembered, though another group holds it only under a registry that serves any name: withheld for another project while that sub-project is away", async () => {
    write(project, {
      ".npmrc": "registry=https://npm.zqcorp.dev/\n",
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { "zq-shared": "1.0.0" } }),
      "package-lock.json": JSON.stringify(lock([["zq-shared", "1.0.0", "registry.npmjs.org"]])),
      "web/package.json": JSON.stringify({ name: "web", version: "1.0.0", dependencies: { "zq-shared": "1.0.0" } }),
      "web/package-lock.json": JSON.stringify(lock([["zq-shared", "1.0.0", "npm.zqcorp.dev"]], {}, "web")),
    });
    const live = server();
    await call(live);
    const otherDir = path.join(scratch, "other");
    write(otherDir, { "requirements.txt": "requests==2.32.3\n" });
    const other = new LiveIntelligence(null);
    try {
      expect(other.readProject(otherDir, walkOf(otherDir))).toBe(true);
      expect(withPrivateContext(other, () => guardRefusalReason("npm", "zq-shared"))).not.toBeNull();
      fs.renameSync(path.join(project, "web"), path.join(scratch, "web-away"));
      touch(project);
      await call(live);
      expect(withPrivateContext(other, () => guardRefusalReason("npm", "zq-shared")), "web away: remembered").toContain("found private by a scan in this session");
    } finally {
      other.dispose();
    }
  });

  it("Before the fix (review 19, F2): packages/a gains an .npmrc and its folder's time is set back (an archive's stored time, touch -r): the change time sees it on the next call", async () => {
    npmWorkspace();
    const a = path.join(project, "packages", "a");
    touch(a); // a whole second, which utimes sets back exactly
    const live = server();
    await call(live);
    const was = fs.statSync(a);
    fs.writeFileSync(path.join(a, ".npmrc"), NPMRC("zqa"));
    fs.utimesSync(a, was.atime, was.mtime);
    expect(fs.statSync(a).mtimeMs).toBe(was.mtimeMs);
    await call(live);
    expect(guardRefusalReason("npm", "@zqa/vault")).toContain("@zqa is mapped to a private registry");
  });

  it("a rule file rewritten at the same size with its time set back is read again (its change time); five unchanged calls after a walk walk nothing", async () => {
    npmWorkspace();
    write(project, { ".npmrc": NPMRC("zqo") });
    let walks = 0;
    const walk = walkOf(project);
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(
      live.readProject(project, () => {
        walks++;
        return walk();
      }),
    ).toBe(true);
    await call(live);
    expect(guardRefusalReason("npm", "@zqo/vault")).not.toBeNull();
    const rc = path.join(project, ".npmrc");
    touch(rc);
    await call(live);
    const was = fs.statSync(rc);
    fs.writeFileSync(rc, NPMRC("zqp")); // the same length
    fs.utimesSync(rc, was.atime, was.mtime);
    expect([fs.statSync(rc).size, fs.statSync(rc).mtimeMs, fs.statSync(rc).ino]).toEqual([was.size, was.mtimeMs, was.ino]);
    await call(live);
    expect(guardRefusalReason("npm", "@zqp/vault")).toContain("@zqp is mapped to a private registry");
    expect(guardRefusalReason("npm", "@zqo/vault")).toBeNull();
    // A walk (an entry at the root), then five unchanged calls: no walk, one stat per watched folder each.
    create("notes.md.swp", "x");
    await call(live);
    const after = walks;
    const rules = (live as unknown as { privateRules: object }).privateRules;
    const stats = vi.spyOn(PROJECT_FOLDER, "signature");
    for (let i = 0; i < 5; i++) await call(live);
    expect(walks).toBe(after);
    // Nor are the rules read again: a rule file signed with its change time is taken again the same way.
    expect((live as unknown as { privateRules: object }).privateRules).toBe(rules);
    expect(stats).toHaveBeenCalledTimes(5 * (live as unknown as { watched: Map<string, string> }).watched.size);
    stats.mockRestore();
  });

  it("a settings file another one names (globalconfig=) rewritten at the same size with its time set back is read again", async () => {
    npmWorkspace();
    write(project, { ".npmrc": "globalconfig=extra.npmrc\n", "extra.npmrc": NPMRC("zqg") });
    const extra = path.join(project, "extra.npmrc");
    touch(extra);
    const live = server();
    await call(live);
    expect(guardRefusalReason("npm", "@zqg/vault")).not.toBeNull();
    const was = fs.statSync(extra);
    fs.writeFileSync(extra, NPMRC("zqh"));
    fs.utimesSync(extra, was.atime, was.mtime);
    expect([fs.statSync(extra).size, fs.statSync(extra).mtimeMs]).toEqual([was.size, was.mtimeMs]);
    await call(live);
    expect(guardRefusalReason("npm", "@zqh/vault")).toContain("@zqh is mapped to a private registry");
  });

  it("past the cap the parents of project folders come first: a new member beside members that are not watched is still seen", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]], { "packages/a": { name: "a", version: "1.0.0" }, "packages/b": { name: "b", version: "1.0.0" } })),
      "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }),
      "packages/b/package.json": JSON.stringify({ name: "b", version: "1.0.0" }),
    });
    const bound = WATCH_BOUND.folders;
    try {
      WATCH_BOUND.folders = 2;
      const live = server();
      const watched = [...(live as unknown as { watched: Map<string, string> }).watched.keys()].map((d) => path.relative(project, d) || ".").sort();
      expect(watched).toEqual([".", "packages"]);
      create("packages/c/.npmrc", NPMRC("zqc"));
      await call(live);
      expect(guardRefusalReason("npm", "@zqc/vault")).toContain("@zqc is mapped to a private registry");
    } finally {
      WATCH_BOUND.folders = bound;
    }
  });

  it("the bounds: the walk lists as many settings folders as the rules read (past it the layer closes); the watch cap for other folders is below the walk's listing of project folders", () => {
    expect(MAX_REGISTRY_CONFIG_DIRS).toBe(MAX_RULE_DIRS);
    expect(SETTINGS_FOLDERS.bound).toBe(MAX_RULE_DIRS);
    expect(WATCH_BOUND.folders).toBeLessThanOrEqual(MAX_PROJECT_DIRS);
  });

  it("the server's own walk signs each folder before it lists it (main.ts projectTreeFor); other walks do not pay for it", () => {
    const main = fs.readFileSync(path.join(__dirname, "..", "main.ts"), "utf8");
    const fn = main.slice(main.indexOf("function projectTreeFor("), main.indexOf("function projectTreeFor(") + 800);
    expect(fn).toContain("scanProjectTree(dir, undefined, { signFolders: true })");
    fs.mkdirSync(path.join(project, "packages", "a"), { recursive: true });
    write(project, { "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }) });
    expect(scanProjectTree(project).discovery.dirSignatures).toBeUndefined();
    expect(Object.keys(scanProjectTree(project, undefined, { signFolders: true }).discovery.dirSignatures ?? {})).toContain(path.resolve(project, "packages", "a"));
  });

  it("while one settings file is missing, a rule removed from another file is kept (held), saying what it waits for", async () => {
    npmWorkspace();
    write(project, { ".npmrc": NPMRC("zqr"), "packages/a/.npmrc": "save-exact=true\n" });
    const live = server();
    await call(live);
    fs.rmSync(path.join(project, "packages", "a", ".npmrc"));
    touch(path.join(project, "packages", "a"));
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    touch(path.join(project, ".npmrc"));
    await call(live);
    const why = guardRefusalReason("npm", "@zqr/vault");
    expect(why).toContain("@zqr is mapped to a private registry");
    expect(why).toContain("is back or, with the project still there, for 3 seconds");
    // Back: the fresh reading speaks.
    create("packages/a/.npmrc", "save-exact=true\n");
    await call(live);
    expect(guardRefusalReason("npm", "@zqr/vault")).toBeNull();
  });

  it("a held rule from .yarnrc.yml while yarn 1's .yarnrc is missing is never said to come from .yarnrc (a path named whole)", async () => {
    npmWorkspace();
    write(project, { ".yarnrc": 'registry "https://registry.yarnpkg.com"\n', ".yarnrc.yml": 'npmScopes:\n  zqy:\n    npmRegistryServer: "https://npm.zqcorp.dev"\n' });
    const live = server();
    await call(live);
    expect(guardRefusalReason("npm", "@zqy/vault")).not.toBeNull();
    fs.rmSync(path.join(project, ".yarnrc"));
    fs.writeFileSync(path.join(project, ".yarnrc.yml"), "nodeLinker: node-modules\n");
    touch(path.join(project, ".yarnrc.yml"));
    touch(project);
    await call(live);
    const why = guardRefusalReason("npm", "@zqy/vault") ?? "";
    expect(why).toContain(".yarnrc.yml");
    expect(why).toContain(`kept until ${path.join(project, ".yarnrc")}, which is no longer there`);
    expect(why).not.toContain(`read from ${path.join(project, ".yarnrc")}, which`);
  });

  it("the user's .npmrc back without the scope it held: the held set goes, and the set is built again (its package is checkable)", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "@zqu/x": "1.0.0" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"], ["@zqu/x", "1.0.0", "registry.npmjs.org"]])),
    });
    fs.writeFileSync(path.join(home, ".npmrc"), NPMRC("zqu"));
    const live = server();
    await call(live);
    expect(live.getAuditDeps().map((d) => d.name)).not.toContain("@zqu/x");
    fs.rmSync(path.join(home, ".npmrc"));
    await call(live);
    expect(live.getAuditDeps().map((d) => d.name), "held while the file is missing").not.toContain("@zqu/x");
    fs.writeFileSync(path.join(home, ".npmrc"), "audit=false\n");
    touch(path.join(home, ".npmrc"));
    await call(live);
    expect(live.getAuditDeps().map((d) => d.name), "back without the scope").toContain("@zqu/x");
  });

  it("a walk that stopped early (its time budget) reports fewer settings folders: those read before are still read", async () => {
    npmWorkspace();
    write(project, { "packages/a/.npmrc": NPMRC("zqa") });
    const full = walkOf(project);
    let truncated = false;
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(
      live.readProject(project, () => {
        const listed = full();
        return truncated && listed.discovery ? { ...listed, discovery: { ...listed.discovery, registryConfigDirs: [], walkTruncated: true } } : listed;
      }),
    ).toBe(true);
    await call(live);
    expect(guardRefusalReason("npm", "@zqa/vault")).not.toBeNull();
    truncated = true;
    create("notes.md.swp", "x");
    await call(live);
    expect(guardRefusalReason("npm", "@zqa/vault")).toContain("@zqa is mapped to a private registry");
  });

  it("the project's folder away while a setting changed with it: between a call's start and its tool's refresh, the lockfile's private-host name never joins the public set", async () => {
    write(project, {
      ".npmrc": NPMRC("zqr"),
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-billing": "1.0.0" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"], ["zq-billing", "1.0.0", "npm.zqcorp.dev"]])),
    });
    const live = server();
    await call(live);
    const away = path.join(scratch, "project-away");
    fs.renameSync(project, away);
    try {
      await live.beginCall(callMark());
      expect(live.getAuditDeps().map((d) => d.name)).not.toContain("zq-billing");
      expect(guardRefusalReason("npm", "zq-billing")).not.toBeNull();
    } finally {
      fs.renameSync(away, project);
    }
  });

  it("a name another project's guard refused only through the server's rule is not remembered for the process: public once the server's rule is gone", async () => {
    npmWorkspace();
    write(project, { ".npmrc": NPMRC("zqr") });
    const otherDir = path.join(scratch, "other");
    write(otherDir, { "requirements.txt": "requests==2.32.3\nzqr==1.0.0\n" });
    const live = server();
    const other = new LiveIntelligence(null);
    try {
      expect(other.readProject(otherDir, walkOf(otherDir))).toBe(true);
      // The other project's scan: zqr (PyPI) is the bare name of the server's private npm scope, withheld for it.
      await other.scanVulnerabilities(otherDir, { forceRefresh: true });
      expect(withPrivateContext(other, () => guardRefusalReason("npm", "zqr"))).toContain("@zqr");
      // The server's rule removed: nothing anywhere keeps zqr private.
      create(".npmrc", "save-exact=true\n");
      await call(live);
      // Remembered for the process before (the other layer's scan took it out with the server's reason): withheld here
      // "found private by a scan in this session" until a restart. A third project's layer sees nothing either.
      expect(withPrivateContext(live, () => guardRefusalReason("npm", "zqr"))).toBeNull();
      const thirdDir = path.join(scratch, "third");
      write(thirdDir, { "requirements.txt": "requests==2.32.3\n" });
      const third = new LiveIntelligence(null);
      expect(third.readProject(thirdDir, walkOf(thirdDir))).toBe(true);
      expect(withPrivateContext(third, () => guardRefusalReason("npm", "zqr"))).toBeNull();
      third.dispose();
    } finally {
      other.dispose();
    }
  });

  it("a rule removed from a settings file while a project folder with no settings goes away is not held (the folder is no settings file)", async () => {
    pySubProject();
    write(project, { ".npmrc": NPMRC("zqr") });
    const live = server();
    await call(live);
    expect(guardRefusalReason("npm", "@zqr/vault")).toContain("@zqr is mapped to a private registry");
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
    touch(path.join(project, ".npmrc"));
    touch(project);
    await call(live);
    expect(guardRefusalReason("npm", "@zqr/vault")).toBeNull();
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

  it("past the watch cap nothing is withheld; folders holding settings and their parents are watched whatever their place in the walk's order; a settings file added to a project folder past the cap is read at the next walk", async () => {
    write(project, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
      "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]], { "packages/a": { name: "a", version: "1.0.0" }, "packages/zz": { name: "zz", version: "1.0.0" } })),
      "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }),
      "packages/zz/package.json": JSON.stringify({ name: "zz", version: "1.0.0" }),
      "packages/zz/.npmrc": "save-exact=true\n",
      "tools/x/package.json": JSON.stringify({ name: "x", version: "1.0.0" }),
    });
    const bound = WATCH_BOUND.folders;
    try {
      WATCH_BOUND.folders = 1;
      const live = server();
      const watched = [...(live as unknown as { watched: Map<string, string> }).watched.keys()].map((d) => path.relative(project, d) || ".").sort();
      // The root, the settings folder last in the walk's order (packages/zz) and its parent: nothing else (the cap is 1).
      expect(watched).toEqual([".", "packages", path.join("packages", "zz")].sort());
      for (const [eco, name] of [["npm", "left-pad"], ["npm", "ms"], ["PyPI", "requests"]]) expect(guardRefusalReason(eco, name), name).toBeNull();
      // A scope added in the settings folder: read on the next call.
      create("packages/zz/.npmrc", NPMRC("zqz"));
      await call(live);
      expect(guardRefusalReason("npm", "@zqz/vault")).toContain("@zqz is mapped to a private registry");
      // One added to an unwatched project folder: not read on the next call (the documented limit); read at the next walk.
      create("tools/x/.npmrc", NPMRC("zqt"));
      await call(live);
      expect(guardRefusalReason("npm", "@zqt/vault")).toBeNull();
      create("notes.md.swp", "x");
      await call(live);
      expect(guardRefusalReason("npm", "@zqt/vault")).toContain("@zqt is mapped to a private registry");
      expect(guardRefusalReason("npm", "left-pad")).toBeNull();
    } finally {
      WATCH_BOUND.folders = bound;
    }
  });

  it("past the rules' bound of settings folders every name is withheld, with words that say so, for good; at the bound, read as usual", async () => {
    npmWorkspace();
    write(project, { "packages/a/.npmrc": "save-exact=true\n", "packages/b/package.json": JSON.stringify({ name: "b", version: "1.0.0" }), "packages/b/.npmrc": "fund=false\n" });
    const bound = SETTINGS_FOLDERS.bound;
    try {
      SETTINGS_FOLDERS.bound = 2;
      const atBound = server();
      expect(guardRefusalReason("npm", "left-pad")).toBeNull();
      atBound.dispose();
      clearLiveIntelligence();
      resetPrivateGuard();
      SETTINGS_FOLDERS.bound = 1;
      const live = server();
      for (const [eco, name] of [["npm", "left-pad"], ["npm", "ms"], ["PyPI", "requests"]]) {
        const why = guardRefusalReason(eco, name) ?? "";
        expect(why, name).toContain("more than 1 folders of this project hold registry or index settings");
        expect(why, name).toContain("this server reads 1, so");
      }
      for (const eco of ["npm", "PyPI", "crates.io", "Go"]) expect(live.registryPrivate(eco), eco).toContain("hold registry or index settings");
      SETTINGS_FOLDERS.bound = bound;
      create("notes.md.swp", "x");
      await call(live);
      expect(guardRefusalReason("npm", "left-pad"), "until a restart").toContain("hold registry or index settings");
    } finally {
      SETTINGS_FOLDERS.bound = bound;
    }
  });

  it("while the server's project's settings cannot be read (a file too large to read), another project's request for a scope it mapped before is still withheld, public once read again without it; past the rules' bound of settings folders every name is withheld for every project but its own public packages", async () => {
    npmWorkspace();
    write(project, { ".npmrc": NPMRC("zqr") });
    const otherDir = path.join(scratch, "other");
    write(otherDir, { "requirements.txt": "requests==2.32.3\n" });
    const bound = SETTINGS_FOLDERS.bound;
    const live = server();
    const other = new LiveIntelligence(null);
    try {
      expect(other.readProject(otherDir, walkOf(otherDir))).toBe(true);
      const cross = () => withPrivateContext(other, () => guardRefusalReason("npm", "@zqr/vault"));
      expect(cross()).toContain("@zqr is mapped to a private registry");
      // A settings file over the size bound: npm's rules cannot be read.
      fs.writeFileSync(path.join(project, ".npmrc"), `${"# x\n".repeat(1_100_000)}save-exact=true\n`);
      touch(path.join(project, ".npmrc"));
      await call(live);
      expect(guardRefusalReason("npm", "left-pad")).not.toBeNull();
      expect(cross()).toContain("@zqr is mapped to a private registry");
      expect(cross()).toContain("kept while they cannot be");
      expect(withPrivateContext(other, () => guardRefusalReason("npm", "left-pad"))).toBeNull();
      // Read again while it lasts (another settings file changed): still held.
      create("packages/a/.npmrc", "save-exact=true\n");
      await call(live);
      expect(cross()).toContain("kept while they cannot be");
      // Read again, without the rule: public.
      fs.writeFileSync(path.join(project, ".npmrc"), "save-exact=true\n");
      touch(path.join(project, ".npmrc"));
      await call(live);
      expect(cross()).toBeNull();
      // Past the bound (sticky): the last rules read stand for other projects; here they map nothing, so nothing is added.
      fs.writeFileSync(path.join(project, ".npmrc"), NPMRC("zqr"));
      touch(path.join(project, ".npmrc"));
      await call(live);
      expect(cross()).toContain("@zqr is mapped to a private registry");
      // Past the rules' bound of settings folders: as while the project cannot be read, every name is withheld for every
      // project but a package that project itself installs from the public registry.
      SETTINGS_FOLDERS.bound = 0;
      create("packages/b/package.json", JSON.stringify({ name: "b", version: "1.0.0" }));
      await call(live);
      expect(guardRefusalReason("npm", "left-pad")).toContain("hold registry or index settings");
      expect(cross()).toContain("hold registry or index settings");
      expect(withPrivateContext(other, () => guardRefusalReason("npm", "left-pad"))).toContain("hold registry or index settings");
      expect(withPrivateContext(other, () => guardRefusalReason("PyPI", "requests")), "the other project's own public package").toBeNull();
      create("notes.md.swp", "x");
      await call(live);
      expect(cross()).toContain("hold registry or index settings");
    } finally {
      SETTINGS_FOLDERS.bound = bound;
      other.dispose();
    }
  });
});
