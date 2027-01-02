// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-21: the answers of LiveIntelligence.privateMatch are kept for the state they were made in.
 *
 * A scan asks about every dependency on every call, twice (its own reading, then the guard's, which
 * asks this layer again), and each answer reads every form of the name under every ecosystem. With
 * no private rule at all the scan skips the question. A server started by `pnpm run` always has one
 * (pnpm's built-in `@jsr` scope registry, read as a scope's since 3ed8640), and so does anyone with
 * a private scope in an `.npmrc`.
 *
 * Before the fix: 30,000 dependencies cost 0.6 s on every call (measured on Linux under `pnpm run`:
 * 200 calls took 135 s where they took 8 s; the init-budget test took 3 s on CI before the privacy
 * class fix and 78 to 102 s after it, and timed out at 120 s on one leg).
 *
 * Now an answer is kept until anything it was read from changes: the rules, the dependency set, the
 * names withheld registry-wide, or (private-guard.ts guardEpoch) any name remembered private or
 * taken from a non-registry source by any project in this process. The dangerous direction is the
 * one tested hardest here: a name is never called public on an answer made before such a change.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { guardEpoch, nameForms, registerPrivateNames, rememberPrivateName, resetPrivateGuard, setNonRegistryNames } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

let scratch: string;
let home: string;
let project: string;
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
const write = (root: string, files: Record<string, string>) => {
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
};

/** A package-lock of `n` public dependencies named zqpub-<i> (made up; nothing is requested in these tests). */
function lock(n: number, extra: Record<string, unknown> = {}): Record<string, string> {
  const packages: Record<string, unknown> = { "": { name: "app", version: "1.0.0", dependencies: Object.fromEntries(Array.from({ length: n }, (_, i) => [`zqpub-${i}`, "1.0.0"])) } };
  for (let i = 0; i < n; i++) packages[`node_modules/zqpub-${i}`] = { version: "1.0.0", resolved: `https://registry.npmjs.org/zqpub-${i}/-/zqpub-${i}-1.0.0.tgz` };
  Object.assign(packages, extra);
  return {
    "package.json": JSON.stringify({ name: "app", version: "1.0.0", dependencies: (packages[""] as { dependencies: unknown }).dependencies }),
    "package-lock.json": JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, requires: true, packages }),
  };
}

function liveFor(files: Record<string, string>, at: string = project): LiveIntelligence {
  write(at, files);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(at);
  live.initFromProjectTree(at, treeResolutionGroups(entries), discovery);
  return live;
}

/** How often the uncached reading ran. */
const computed = (live: LiveIntelligence) => vi.spyOn(live as unknown as { privateMatchNow: (e: string, n: string) => unknown }, "privateMatchNow");

beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-kept-")));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  for (const key of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_)/i.test(key)) setEnv(key, undefined);
  setEnv("HOME", home);
  setEnv("USERPROFILE", home);
  setEnv("APPDATA", path.join(home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(home, "AppData", "Local"));
  setEnv("XDG_CONFIG_HOME", path.join(home, "xdg"));
  setEnv("XDG_CONFIG_DIRS", path.join(home, "xdg-none"));
  setEnv("ProgramData", path.join(home, "ProgramData"));
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_OFFLINE", "1");
});
afterEach(() => {
  vi.restoreAllMocks();
  clearLiveIntelligence();
  resetPrivateGuard();
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

describe("the cost: a second and a third call read no name again", () => {
  it("with a private scope in .npmrc, 300 dependencies are read once, whatever each call's refresh does", async () => {
    const live = liveFor({ ...lock(300), ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    setLiveIntelligence(live);
    const spy = computed(live);
    await live.scanVulnerabilities(project);
    const first = spy.mock.calls.length;
    expect(first).toBeGreaterThan(0);
    for (let i = 0; i < 3; i++) {
      // What every tool does at the top of a call.
      live.refreshIfLockfilesChanged();
      await live.scanVulnerabilities(project);
    }
    expect(spy.mock.calls.length).toBe(first);
    // And the answers are the same ones.
    expect(live.privateReason("npm", "zqpub-1")).toBeNull();
    expect(live.privateReason("npm", "@zqcorp/vault")).toMatch(/@zqcorp is mapped to a private registry/);
    expect(spy.mock.calls.length).toBeLessThanOrEqual(first + 1);
  });

  it("pnpm's own exported scope variable alone is a rule: the names are still read once", async () => {
    setEnv("npm_config_registry", "https://registry.npmjs.org/");
    setEnv("npm_config__jsr_registry", "https://npm.jsr.io/");
    const live = liveFor(lock(200));
    setLiveIntelligence(live);
    const spy = computed(live);
    await live.scanVulnerabilities(project);
    const first = spy.mock.calls.length;
    expect(first).toBeGreaterThan(0);
    live.refreshIfLockfilesChanged();
    await live.scanVulnerabilities(project);
    expect(spy.mock.calls.length).toBe(first);
    expect(live.privateReason("npm", "zqpub-7")).toBeNull();
  });
});

describe("the safety: an answer is never kept past a change that makes a name private", () => {
  it("a private scope added to .npmrc after a public answer: the next call says private", () => {
    const live = liveFor(lock(5));
    expect(live.privateReason("npm", "@zqcorp/vault")).toBeNull();
    expect(live.privateReason("npm", "@zqcorp/vault")).toBeNull();
    write(project, { ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    live.refreshIfLockfilesChanged();
    expect(live.privateReason("npm", "@zqcorp/vault")).toMatch(/@zqcorp is mapped to a private registry/);
  });

  it("the rules themselves are part of the state: new rules alone drop the kept answers, however they came to be replaced", () => {
    // refreshIfLockfilesChanged rebuilds the dependency set whenever the rules change, which would drop
    // the answers by itself. The answers must not depend on that: replace the rules alone.
    const live = liveFor(lock(5));
    expect(live.privateReason("npm", "@zqcorp/vault")).toBeNull();
    write(project, { ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    const inner = live as unknown as { privateRules: { reread(): unknown } };
    inner.privateRules = inner.privateRules.reread() as never;
    expect(live.privateReason("npm", "@zqcorp/vault")).toMatch(/@zqcorp is mapped to a private registry/);
  });

  it("a default registry made private after a public answer: every name is withheld on the next call", () => {
    const live = liveFor(lock(5));
    expect(live.ecosystemPrivate("npm", "zqpub-1")).toBeNull();
    expect(live.privateReason("npm", "zqpub-1")).toBeNull();
    write(project, { ".npmrc": "registry=https://npm.zqcorp.dev/\n" });
    live.refreshIfLockfilesChanged();
    expect(live.ecosystemPrivate("npm", "zqpub-1")).toMatch(/npm\.zqcorp\.dev/);
  });

  it("FOURDA_PRIVATE_PACKAGES set after a public answer", () => {
    const live = liveFor(lock(5));
    expect(live.privateReason("npm", "zqpub-2")).toBeNull();
    setEnv("FOURDA_PRIVATE_PACKAGES", "zqpub-2");
    live.refreshIfLockfilesChanged();
    expect(live.privateReason("npm", "zqpub-2")).not.toBeNull();
    expect(live.privateReason("npm", "zqpub-3")).toBeNull();
  });

  it("the lockfile rewritten so that a dependency comes from a private host", () => {
    const live = liveFor(lock(5));
    expect(live.privateReason("npm", "zqpub-4")).toBeNull();
    const files = lock(5);
    const doc = JSON.parse(files["package-lock.json"]) as { packages: Record<string, { resolved?: string }> };
    doc.packages["node_modules/zqpub-4"].resolved = "https://npm.zqcorp.dev/zqpub-4/-/zqpub-4-1.0.0.tgz";
    // A later modification time, whatever the file system's resolution.
    fs.writeFileSync(path.join(project, "package-lock.json"), JSON.stringify(doc));
    const later = new Date(Date.now() + 5000);
    fs.utimesSync(path.join(project, "package-lock.json"), later, later);
    expect(live.refreshIfLockfilesChanged()).toBe(true);
    expect(live.privateReason("npm", "zqpub-4")).toMatch(/npm\.zqcorp\.dev/);
  });

  it("a name another project's scan finds private, after this project answered public", () => {
    const live = liveFor(lock(5));
    registerPrivateNames(live);
    expect(live.privateReason("npm", "zq-elsewhere")).toBeNull();
    const before = guardEpoch();
    rememberPrivateName("npm", "zq-elsewhere", "found private by another project's scan");
    expect(guardEpoch()).toBeGreaterThan(before);
    expect(live.privateReason("npm", "zq-elsewhere")).toContain("found private by another project's scan");
    // Remembering it again changes nothing, and counts as no change.
    const after = guardEpoch();
    rememberPrivateName("npm", "zq-elsewhere", "again");
    expect(guardEpoch()).toBe(after);
  });

  it("a name another project takes from git, after this project answered public; and released when that project drops it", () => {
    const live = liveFor(lock(5));
    expect(live.privateReason("npm", "zq-gitdep")).toBeNull();
    const other = path.join(scratch, "other");
    setNonRegistryNames(other, [{ ecosystem: "npm", name: "zq-gitdep", why: "other/package.json installs it from git: not a registry release, so it was not looked up" }]);
    expect(live.privateReason("npm", "zq-gitdep")).toMatch(/not a registry release/);
    // Set again unchanged: no change is counted.
    const e = guardEpoch();
    setNonRegistryNames(other, [{ ecosystem: "npm", name: "zq-gitdep", why: "other/package.json installs it from git: not a registry release, so it was not looked up" }]);
    expect(guardEpoch()).toBe(e);
    setNonRegistryNames(other, []);
    expect(guardEpoch()).toBeGreaterThan(e);
    expect(live.privateReason("npm", "zq-gitdep")).toBeNull();
  });

  it("registering the same source again counts as no change; a new source does", () => {
    const live = liveFor(lock(2));
    registerPrivateNames(live, "server", project);
    const e = guardEpoch();
    registerPrivateNames(live, "server", project);
    registerPrivateNames(live);
    registerPrivateNames(live);
    expect(guardEpoch()).toBeLessThanOrEqual(e + 1);
    const settled = guardEpoch();
    registerPrivateNames(live);
    registerPrivateNames(live, "server", project);
    expect(guardEpoch()).toBe(settled);
  });
});

describe("the forms of a name are kept, and shared", () => {
  it("the same array is returned for the same name, frozen; a very long name is made afresh each time", () => {
    const a = nameForms("@zqcorp/vault@1.2.3");
    expect(nameForms("@zqcorp/vault@1.2.3")).toBe(a);
    expect(Object.isFrozen(a)).toBe(true);
    expect(a).toContain("@zqcorp/vault");
    const long = `zq${"x".repeat(600)}`;
    const b = nameForms(long);
    expect(nameForms(long)).not.toBe(b);
    expect(nameForms(long)).toEqual(b);
  });
});
