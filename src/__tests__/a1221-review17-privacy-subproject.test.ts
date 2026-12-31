// SPDX-License-Identifier: Apache-2.0
/**
 * Review 17 (adversarial, of 79e5eba..0c4b39f): a sub-project (its own lockfile, its own requirements index) away at
 * the instant a FAILED layer's retry walks the project, then back. The rules' directories are a union now; the GROUPS a
 * walk found are not. Stubbed fetch; made-up names carry `zq`; folder changes made deterministic with utimes.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

const { faults } = vi.hoisted(() => ({ faults: { on: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
vi.mock("../live/resolution.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/resolution.js")>();
  return {
    ...real,
    unlockedPythonGroups: (...args: Parameters<typeof real.unlockedPythonGroups>) => {
      if (faults.on) throw new TypeError("zqTHROWNmessage");
      return real.unlockedPythonGroups(...args);
    },
  };
});

const BASE = path.join(os.tmpdir(), "4da-r17-sub");
let scratch: string;
let project: string;
let home: string;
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
const touch = (p: string) => {
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(p, at, at);
};

beforeEach(() => {
  resetPrivateGuard();
  faults.on = false;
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
  vi.stubGlobal("fetch", vi.fn(async () => json({ error: "Not found" }, 404)));
  write(project, {
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3" } }),
    "package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]])),
    "web/package.json": JSON.stringify({ name: "web", version: "1.0.0", dependencies: { "zq-weblock": "1.0.0" } }),
    "web/package-lock.json": JSON.stringify(lock([["zq-weblock", "1.0.0", "npm.zqcorp.dev"]], "web")),
    "svc/requirements.txt": "--index-url https://pypi.zqcorp.dev/simple\nzq-svcpin==1.0.0\n",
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
    // left
  }
});

async function call(live: LiveIntelligence): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}
const asked = () => ({
  weblock: guardRefusalReason("npm", "zq-weblock"),
  svcpin: guardRefusalReason("PyPI", "zq-svcpin"),
  svcnew: guardRefusalReason("PyPI", "zq-svcnew"),
});
const away = () => {
  for (const d of ["web", "svc"]) fs.renameSync(path.join(project, d), path.join(scratch, `${d}-away`));
  touch(project);
};
const back = () => {
  for (const d of ["web", "svc"]) fs.renameSync(path.join(scratch, `${d}-away`), path.join(project, d));
  touch(project);
};

describe("Before the fix (R17-S, F2): sub-projects away while a FAILED layer's retry walked the project were never groups again once back", () => {
  it("baseline: read once, everything of both sub-projects withheld", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    const a = asked();
    expect(a.weblock).not.toBeNull();
    expect(a.svcpin).not.toBeNull();
    expect(a.svcnew).not.toBeNull();
  });

  for (const startFailed of [true, false]) {
    it(`${startFailed ? "FAILED from the start" : "read, then FAILED"}; the fault clears while web/ and svc/ are away; they come back: are their names withheld on the calls after?`, async () => {
      const live = new LiveIntelligence(null);
      setLiveIntelligence(live);
      faults.on = startFailed;
      live.readProject(project, walkOf(project));
      if (!startFailed) {
        await call(live);
        faults.on = true;
        live.readProject(project, walkOf(project));
      }
      expect(live.initFailure()).not.toBeNull();
      away();
      faults.on = false;
      await call(live);
      const duringAway = { failed: live.initFailure(), ...asked() };
      // The retry found the project (the root): FAILED no more. Read before the fault, the away sub-projects' names stay
      // withheld meanwhile: remembered, and svc's private index held (awayGroups). Never read (FAILED from the start),
      // their ecosystems are withheld until they are back: what they install from where is not known.
      expect(duringAway.failed).toBeNull();
      for (const k of ["weblock", "svcpin", "svcnew"]) expect(duringAway[k as keyof typeof duringAway], k).not.toBeNull();
      back();
      const after: Array<Record<string, string | null>> = [];
      for (let i = 0; i < 3; i++) {
        await call(live);
        after.push({ failed: live.initFailure(), ...asked(), groups: (live as unknown as { groupResults: Array<{ group: { dir: string } }> }).groupResults.map((r) => path.relative(project, r.group.dir) || ".").join(",") });
      }
      for (const a of after) {
        expect(a.weblock, "web's lockfile installs zq-weblock from a private host").not.toBeNull();
        expect(a.svcpin, "svc's requirements pin zq-svcpin under a private index").not.toBeNull();
        expect(a.svcnew, "svc's requirements name a private --index-url: any new PyPI name").not.toBeNull();
      }
    });
  }

  it("a group away keeps the reason its own files gave as they were last read, not a setting read elsewhere: an index removed from its requirements before it went is not held", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    // svc's requirements lose their private index (its lockfile refresh reads them again), then svc goes away.
    fs.writeFileSync(path.join(project, "svc", "requirements.txt"), "requests==2.32.3\n");
    touch(path.join(project, "svc", "requirements.txt"));
    await call(live);
    expect(guardRefusalReason("PyPI", "zq-svcnew")).toBeNull();
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    expect(live.registryPrivate("PyPI")).toBeNull();
    expect(guardRefusalReason("PyPI", "zq-svcnew")).toBeNull();
  });

  it("FAILED from the start; svc stops being a project (its requirements removed, its uv.toml kept) before the fault clears: the folder the failed walk listed is still read, and its index stands", async () => {
    write(project, { "svc/uv.toml": '[[index]]\nname = "corp"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n' });
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    faults.on = true;
    live.readProject(project, walkOf(project));
    expect(live.initFailure()).not.toBeNull();
    fs.rmSync(path.join(project, "svc", "requirements.txt"));
    touch(path.join(project, "svc"));
    faults.on = false;
    await call(live);
    expect(live.initFailure()).toBeNull();
    expect(live.registryPrivate("PyPI")).toContain("pypi.zqcorp.dev");
    expect(guardRefusalReason("PyPI", "zq-svcnew")).not.toBeNull();
  });

  it("Before the fix (review 19, F4): svc's requirements.txt deleted while the folder stays: its index option was forgotten and a new PyPI name was sent; now held until the file is back, then read again", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    const req = path.join(project, "svc", "requirements.txt");
    const text = fs.readFileSync(req, "utf8");
    fs.rmSync(req);
    touch(path.join(project, "svc"));
    await call(live);
    expect(guardRefusalReason("PyPI", "zq-svcnew")).not.toBeNull();
    expect(live.registryPrivate("PyPI")).toContain(`read from ${req}, which is no longer there: kept until it is back or, with the project still there, for 3 seconds`);
    // Back: read again from the file.
    fs.writeFileSync(req, text);
    touch(req);
    touch(path.join(project, "svc"));
    await call(live);
    expect(live.registryPrivate("PyPI")).not.toContain("which is no longer there");
    expect(guardRefusalReason("PyPI", "zq-svcnew")).not.toBeNull();
    // Back without the option: public.
    fs.writeFileSync(req, "requests==2.32.3\n");
    touch(req);
    await call(live);
    expect(guardRefusalReason("PyPI", "zq-svcnew")).toBeNull();
  });

  it("svc now another ecosystem's project (its requirements gone, an npm lockfile there): the old PyPI index option is held, the new npm project read", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    fs.rmSync(path.join(project, "svc", "requirements.txt"));
    write(project, { "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { "is-number": "7.0.0" } }), "svc/package-lock.json": JSON.stringify(lock([["is-number", "7.0.0", "registry.npmjs.org"]], "svc")) });
    touch(path.join(project, "svc"));
    await call(live);
    expect(guardRefusalReason("PyPI", "zq-svcnew")).not.toBeNull();
    expect(live.registryPrivate("PyPI")).toContain("which is no longer there: kept until it is back or, with the project still there, for 3 seconds");
    expect(live.getAuditDeps().map((d) => d.name)).toContain("is-number");
    expect(guardRefusalReason("npm", "is-number")).toBeNull();
  });

  it("a group away is kept across every reading while it is away, not only the first (a new project read meanwhile)", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    fs.renameSync(path.join(project, "svc"), path.join(scratch, "svc-away"));
    touch(project);
    await call(live);
    expect(guardRefusalReason("PyPI", "zq-svcnew"), "the first reading with svc away").not.toBeNull();
    // Another reading while svc is still away: a new sub-project.
    write(project, { "lib/package.json": JSON.stringify({ name: "lib", version: "1.0.0", dependencies: { ms: "2.1.3" } }), "lib/package-lock.json": JSON.stringify(lock([["ms", "2.1.3", "registry.npmjs.org"]], "lib")) });
    touch(project);
    await call(live);
    expect((live as unknown as { groupResults: Array<{ group: { dir: string } }> }).groupResults.map((r) => path.relative(project, r.group.dir))).toContain("lib");
    expect(guardRefusalReason("PyPI", "zq-svcnew"), "the second reading with svc away").not.toBeNull();
    expect(live.registryPrivate("PyPI")).toContain("which is no longer there");
    // Back: read again, and its own reason stands.
    fs.renameSync(path.join(scratch, "svc-away"), path.join(project, "svc"));
    touch(project);
    await call(live);
    expect(live.registryPrivate("PyPI")).not.toContain("which is no longer there");
    expect(guardRefusalReason("PyPI", "zq-svcnew")).not.toBeNull();
  });
});
