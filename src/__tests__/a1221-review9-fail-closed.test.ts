// SPDX-License-Identifier: Apache-2.0
/**
 * Before the fix: 3 of these 4 failed (the control passed). An init that threw stayed closed for one call; the next
 * call's refreshPrivateRules() read the failed rules again from the start folder alone, and from then on the four
 * names below were public; a direct dependency named `constructor` threw out of the init. Now a throw leaves the
 * layer FAILED (init-failure.ts): every name withheld, no refresh reads the rules again, only a finished init leaves
 * it; and no name of a project indexes a plain object (a1221-review9-proto-names).
 *
 * Review 9 (2026-12-21), FC: "no path ends in no rules" holds for ONE call only.
 *
 * An init that throws in the RESOLUTION (after the rules were built) leaves PrivatePackageRules.failed([started], env, [])
 * (failClosed). Its `retry` makes stale() true, and main.ts calls refreshPrivateRules() at the top of EVERY tool call:
 * the next call re-reads the rules from the project root alone (no group folder, no member folder: failed() was given
 * `[started]` and `[]`), the read succeeds, and since the layer never finished its init (`initialized` is false) the
 * dependency set is never built. From then on a name that is private only through the lockfile (a `resolved` on the
 * company host), a requirements `--index-url` in a sub-project, or a workspace member's `.npmrc` is public, and
 * dependency_check sends it (recorder run: r9-priv/out/repro-failopen-fix-constructor.txt, 18 attempted requests; 6.7.2
 * 13, it withheld the member scope because it kept the full rules it had built).
 *
 * A real trigger: a direct dependency named `constructor` (also `toString`, `valueOf`, `hasOwnProperty`) in any ecosystem:
 * depTargets is a plain object, `targets["constructor"]` is Object, and `target.trim` throws TypeError in the version
 * resolver (6.7.2 too). Every made-up name carries `zq`; nothing here makes a request.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let scratch: string;
let project: string;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};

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

function writeProject(trigger: string): void {
  const deps: Array<[string, string, string]> = [
    [trigger, "1.0.0", "registry.npmjs.org"],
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
  ["npm", "zq-billing"], // the lockfile installs it from npm.zqcorp.dev
  ["PyPI", "zq-pycore"], // svc/requirements.txt --index-url
  ["PyPI", "zq-pynew"], // any PyPI name under that index
  ["npm", "@zqco/vault"], // packages/api/.npmrc maps @zqco
];

beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz9-fc-")));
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
    ProgramData: path.join(home, "ProgramData"),
    CARGO_HOME: path.join(home, ".cargo"),
    GOENV: "off",
    UV_NO_CONFIG: "1",
  })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|goproxy|goprivate|virtual_env)/i.test(k)) setEnv(k, undefined);
});
afterEach(() => {
  vi.restoreAllMocks();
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

describe("review 9, FC: an init that throws stays closed after the next call's refresh", () => {
  it("control: the same project with no throw withholds every one of these names", () => {
    writeProject("left-pad");
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(project);
    live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
    live.refreshPrivateRules();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).not.toBeNull();
  });

  it("a resolution that throws (any cause): after main.ts's top-of-call refreshPrivateRules(), every name is still withheld", () => {
    writeProject("left-pad");
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(project);
    vi.spyOn(LiveIntelligence.prototype as unknown as { rebuildDependencySetSteps: () => Generator }, "rebuildDependencySetSteps").mockImplementation(function* () {
      throw new RangeError("zq resolution failure");
    });
    expect(() => live.initFromProjectTree(project, treeResolutionGroups(entries), discovery)).toThrow(RangeError);
    vi.restoreAllMocks();
    // Straight after the failure: closed (this part passes).
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `before refresh: ${eco} ${name}`).not.toBeNull();
    // What main.ts does at the top of the NEXT tool call, whatever the tool.
    live.refreshPrivateRules();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `after refresh: ${eco} ${name}`).not.toBeNull();
  });

  it("the real trigger: a direct dependency named `constructor` must not stop the init (6.7.2 throws too)", () => {
    writeProject("constructor");
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(project);
    expect(() => live.initFromProjectTree(project, treeResolutionGroups(entries), discovery)).not.toThrow();
    expect(live.isInitialized()).toBe(true);
  });

  it("the real trigger end to end: after the refresh that follows the failed init, nothing private is public", () => {
    writeProject("constructor");
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(project);
    try {
      live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
    } catch {
      // the failure under test
    }
    live.refreshPrivateRules();
    for (const [eco, name] of PRIVATE) expect(live.lookupPrivateReason(eco, name), `${eco} ${name}`).not.toBeNull();
  });
});
