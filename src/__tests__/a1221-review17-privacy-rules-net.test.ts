// SPDX-License-Identifier: Apache-2.0
/**
 * Review 17 (adversarial, of 79e5eba..0c4b39f): the rules' OWN failure net. A reading whose readRules throws past its
 * guards (the constructor's catch: every ecosystem private, retry) is made by PrivatePackageRules.read() inside reread(),
 * and gets no `lastRead`, unlike the layer's failure (failClosed -> reread({ failure }) sets it). The next reading then
 * starts from that failed reading: a rule in force before it, whose file went missing meanwhile, is not held. The fault:
 * readRules itself throws (patched on the prototype) while `faults.rules` is on.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { PrivatePackageRules } from "../live/private-packages.js";

// The fault: readRules (the constructor's reading, past its guards) throws while faults.rules is on.
const proto = PrivatePackageRules.prototype as unknown as { readRules: (...a: unknown[]) => void };
const realReadRules = proto.readRules;
proto.readRules = function (this: unknown, ...a: unknown[]) {
  if (faults.rules) throw new TypeError("zqTHROWNinrules");
  return realReadRules.apply(this, a);
};

const { faults } = vi.hoisted(() => ({ faults: { rules: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const BASE = path.join(os.tmpdir(), "4da-r17-net");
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
const lock = {
  name: "proj",
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3" } },
    "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: `sha512-${"A".repeat(86)}==` },
    "packages/a": { name: "a", version: "1.0.0" },
    "node_modules/a": { resolved: "packages/a", link: true },
  },
};

beforeEach(() => {
  resetPrivateGuard();
  faults.rules = false;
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
    "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3" } }),
    "package-lock.json": JSON.stringify(lock),
    "packages/a/package.json": JSON.stringify({ name: "a", version: "1.0.0" }),
    "packages/a/.npmrc": "@zqm:registry=https://npm.zqcorp.dev/\n",
  });
});

afterEach(() => {
  faults.rules = false;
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

describe("Before the fix (R17-N, F3): a rules reading that failed inside its own net left every installed name remembered private until a restart", () => {
  it("the member .npmrc rule is in force; a reading fails (rules net); the .npmrc is deleted; the reading succeeds again: the rule must stay held while the file is missing", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    const rc = path.join(project, "packages", "a", ".npmrc");
    const before = guardRefusalReason("npm", "@zqm/vault");
    // An edit of the file (same rule) makes the rules stale; the reading fails inside its net.
    faults.rules = true;
    fs.writeFileSync(rc, "@zqm:registry=https://npm.zqcorp.dev/\n\n");
    touch(rc);
    await call(live);
    const whileFailed = guardRefusalReason("npm", "@zqm/vault");
    const other = path.join(scratch, "other");
    write(other, { "requirements.txt": "requests==2.32.3\n" });
    const second = new LiveIntelligence(null);
    expect(second.readProject(other, walkOf(other))).toBe(true);
    const crossWhileFailed = withPrivateContext(second, () => guardRefusalReason("npm", "@zqm/vault"));
    // The file is deleted (for good); the fault clears.
    fs.rmSync(rc);
    touch(path.dirname(rc));
    faults.rules = false;
    const after: Array<string | null> = [];
    const crossAfter: Array<string | null> = [];
    for (let i = 0; i < 3; i++) {
      await call(live);
      after.push(guardRefusalReason("npm", "@zqm/vault"));
      crossAfter.push(withPrivateContext(second, () => guardRefusalReason("npm", "@zqm/vault")));
    }
    second.dispose();
    expect(before).not.toBeNull();
    expect(whileFailed).not.toBeNull();
    expect(crossWhileFailed).not.toBeNull();
    for (const c of crossAfter) expect(c, "for another project too").not.toBeNull();
    for (const a of after) expect(a, "rule 2: a setting whose file is deleted stays in force until the file is back or the server is restarted").not.toBeNull();
  });

  it("control: the same sequence with no fault holds the rule", async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    const rc = path.join(project, "packages", "a", ".npmrc");
    fs.writeFileSync(rc, "@zqm:registry=https://npm.zqcorp.dev/\n\n");
    touch(rc);
    await call(live);
    fs.rmSync(rc);
    touch(path.dirname(rc));
    await call(live);
    await call(live);
    expect(guardRefusalReason("npm", "@zqm/vault")).not.toBeNull();
  });
it('R17-N2 (STUCK): once the rules reading that failed inside its net succeeds again, public names are public again', async () => {
    const live = new LiveIntelligence(null);
    setLiveIntelligence(live);
    expect(live.readProject(project, walkOf(project))).toBe(true);
    await call(live);
    expect(guardRefusalReason('npm', 'left-pad')).toBeNull();
    expect(guardRefusalReason('npm', 'ms')).toBeNull();
    const rc = path.join(project, 'packages', 'a', '.npmrc');
    faults.rules = true;
    fs.writeFileSync(rc, '@zqm:registry=https://npm.zqcorp.dev/\n\n');
    touch(rc);
    await call(live);
    faults.rules = false;
    fs.writeFileSync(rc, '@zqm:registry=https://npm.zqcorp.dev/\n');
    touch(rc);
    const seen: string[] = [];
    for (let i = 0; i < 4; i++) {
      await call(live);
      seen.push(`call ${i + 1}: left-pad=${guardRefusalReason('npm', 'left-pad')?.slice(0, 80)} | ms=${guardRefusalReason('npm', 'ms')?.slice(0, 80)}`);
    }
    expect(guardRefusalReason('npm', 'left-pad'), seen.join('\n')).toBeNull();
    expect(guardRefusalReason('npm', 'ms'), seen.join('\n')).toBeNull();
  });
});
