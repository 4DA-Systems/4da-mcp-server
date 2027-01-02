// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), F2 and F3: what the kept answers still cost, and what they may hold.
 *
 * Before the fix (F2): with any private rule at all, takeOutRefused asked this layer and then the
 * request guard about every dependency on every call. The answers of privateMatch were kept (ae3b749),
 * the guard's own part was not (the folded spelling, ecosystemPrivate, the names remembered for the
 * process), and a state array was built for every question. A server started by `pnpm run` always has
 * a rule (pnpm's own `@jsr` scope), so 200 calls on a 30,000-entry lockfile took 15.1 s on Windows
 * and 12.9 s on Linux where 6.7.2 took 4.1 s and 2.4 s. Now a scan in a state in which nothing was
 * refused asks about no dependency again, and the state is the one privateMatch's answers are kept
 * for: every change that can make a name private replaces it. The safety cases below each run a
 * scan first, so that the kept "nothing refused" is in place when the change arrives.
 *
 * Before the fix (F3): the kept forms of a name were bounded by how many names (100,000) and by the
 * name's length (512), not by what the forms hold: a crafted 512-character name has 160 forms of
 * 12,000 characters, and 100,000 such names held 2.6 GB. The kept answers of privateMatch were
 * bounded by count alone (250,000 names of 512 characters: 270 MB). Both are now bounded by weight.
 *
 * Made-up names carry `zq`; nothing here makes a request (FOURDA_OFFLINE: a scan reads the cache only).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { nameForms, nameFormsKept, rememberPrivateName, resetPrivateGuard } from "../live/private-guard.js";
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

/** A package-lock of `n` public dependencies named zqpub-<i>, and one scoped one, @zqcorp/zqlib (made up; nothing is requested). */
function lock(n: number): Record<string, string> {
  const names = [...Array.from({ length: n }, (_, i) => `zqpub-${i}`), "@zqcorp/zqlib"];
  const packages: Record<string, unknown> = { "": { name: "app", version: "1.0.0", dependencies: Object.fromEntries(names.map((name) => [name, "1.0.0"])) } };
  for (const name of names) packages[`node_modules/${name}`] = { version: "1.0.0", resolved: `https://registry.npmjs.org/${name}/-/${name.replace(/^@[^/]+\//, "")}-1.0.0.tgz` };
  return {
    "package.json": JSON.stringify({ name: "app", version: "1.0.0", dependencies: (packages[""] as { dependencies: unknown }).dependencies }),
    "package-lock.json": JSON.stringify({ name: "app", version: "1.0.0", lockfileVersion: 3, requires: true, packages }),
  };
}

function liveFor(files: Record<string, string>): LiveIntelligence {
  write(project, files);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(project);
  live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}

/** What every tool does at the top of a call, then a scan; the names the scan withheld. */
async function call(live: LiveIntelligence): Promise<string[]> {
  live.refreshPrivateRules();
  live.refreshIfLockfilesChanged();
  const scan = await live.scanVulnerabilities(project);
  return (scan.privateExcluded?.dependencies ?? []).map((d) => d.name).sort();
}

/** How often this layer was asked about a name, by the scan or by the guard on its behalf. */
function asked(live: LiveIntelligence): () => number {
  const match = vi.spyOn(live, "privateMatch");
  const wide = vi.spyOn(live, "ecosystemPrivate");
  return () => match.mock.calls.length + wide.mock.calls.length;
}

beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9cost-")));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  for (const key of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_|prefix$)/i.test(key)) setEnv(key, undefined);
  setEnv("HOME", home);
  setEnv("USERPROFILE", home);
  setEnv("APPDATA", path.join(home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(home, "AppData", "Local"));
  setEnv("XDG_CONFIG_HOME", path.join(home, "xdg"));
  setEnv("XDG_CONFIG_DIRS", path.join(home, "xdg-none"));
  setEnv("ProgramData", path.join(home, "ProgramData"));
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  setEnv("UV_NO_CONFIG", "1");
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_OFFLINE", "1");
  // The rule every server started by `pnpm run` has: pnpm's own scope registry, exported to its scripts.
  setEnv("npm_config__jsr_registry", "https://npm.jsr.io/");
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

describe("review 9, F2: a scan in a state in which nothing was refused asks about no dependency again", () => {
  it("under pnpm's own @jsr scope, 300 dependencies are asked about on the first scan and by none of the next three", async () => {
    const live = liveFor(lock(300));
    const count = asked(live);
    expect(await call(live)).toEqual([]);
    const first = count();
    expect(first).toBeGreaterThanOrEqual(301);
    for (let i = 0; i < 3; i++) expect(await call(live)).toEqual([]);
    expect(count()).toBe(first);
  });

  it("with a private scope in .npmrc that takes one dependency out: asked once more in the new state, then never again", async () => {
    const live = liveFor({ ...lock(300), ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    const count = asked(live);
    expect(await call(live)).toEqual(["@zqcorp/zqlib"]);
    // Taking a name out replaced the dependency set: the next scan asks about what is left, once.
    expect(await call(live)).toEqual(["@zqcorp/zqlib"]);
    const settled = count();
    for (let i = 0; i < 3; i++) expect(await call(live)).toEqual(["@zqcorp/zqlib"]);
    expect(count()).toBe(settled);
  });
});

describe("review 9, F2, the safety: nothing refused is never kept past a change that makes a dependency private", () => {
  it("a private scope added to .npmrc after two clean scans takes its dependency out of the next one", async () => {
    const live = liveFor(lock(40));
    expect(await call(live)).toEqual([]);
    expect(await call(live)).toEqual([]);
    write(project, { ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    expect(await call(live)).toEqual(["@zqcorp/zqlib"]);
  });

  it("FOURDA_PRIVATE_PACKAGES set after two clean scans", async () => {
    const live = liveFor(lock(40));
    expect(await call(live)).toEqual([]);
    expect(await call(live)).toEqual([]);
    setEnv("FOURDA_PRIVATE_PACKAGES", "zqpub-7");
    expect(await call(live)).toEqual(["zqpub-7"]);
  });

  it("a name another project's scan finds private on PyPI, which this project installs from npm, after two clean scans", async () => {
    const live = liveFor(lock(40));
    expect(await call(live)).toEqual([]);
    expect(await call(live)).toEqual([]);
    // The guard refuses the name under every ecosystem from now on: left in, it would fail the whole batch.
    rememberPrivateName("PyPI", "zqpub-9", "installed from https://pypi.zqcorp.dev/simple in another project");
    expect(await call(live)).toEqual(["zqpub-9"]);
    // And one more, in the state that followed.
    rememberPrivateName("PyPI", "zqpub-11", "installed from https://pypi.zqcorp.dev/simple in another project");
    expect(await call(live)).toEqual(["zqpub-11", "zqpub-9"]);
  });

  it("the default registry made private after two clean scans withholds every dependency", async () => {
    const live = liveFor(lock(12));
    expect(await call(live)).toEqual([]);
    expect(await call(live)).toEqual([]);
    write(project, { ".npmrc": "registry=https://npm.zqcorp.dev/\n" });
    // Installed from registry.npmjs.org by the lockfile, so they stay public; a name not installed is withheld.
    await call(live);
    expect(live.lookupPrivateReason("npm", "zq-not-installed")).toMatch(/npm\.zqcorp\.dev/);
  });
});

describe("review 9, F3: the kept forms of a name are bounded by what they hold", () => {
  /** A 512-character name with as many forms as one name can have. */
  function crafted(seed: number): string {
    let name = `https://Host.example/@Zq${seed}/zqa%41&lt;x&gt;\\ＡＢ zqa-1.2.3.tar.gz git+ssh://git@GitHub.com:443/Zq/zqa.git#v1 npm:zqa@1.0.0 zqa[extra]==1.0 `;
    while (name.length < 512) name += `W_${name.length}.x `;
    return name.slice(0, 512);
  }

  it("forms far heavier than their name are made afresh each time, and nothing of them is kept", () => {
    const name = crafted(7);
    const forms = nameForms(name);
    const chars = forms.reduce((n, f) => n + f.length, 0);
    expect(chars).toBeGreaterThan(16 * 512);
    const before = nameFormsKept();
    expect(nameForms(name)).not.toBe(forms);
    expect(nameForms(name)).toEqual(forms);
    expect(nameFormsKept()).toEqual(before);
    // An ordinary name is kept: the same frozen array again.
    expect(nameForms("@zqcorp/zqlib")).toBe(nameForms("@zqcorp/zqlib"));
    expect(nameFormsKept().names).toBe(before.names + 1);
  });

  it("the kept forms never weigh more than the bound, whatever names arrive: 12,000 names of 500 characters", () => {
    const { heaviest } = nameFormsKept();
    let most = 0;
    for (let i = 0; i < 12_000; i++) {
      nameForms(`zq${String(i).padStart(6, "0")}${"a".repeat(492)}`);
      const { weight } = nameFormsKept();
      expect(weight).toBeLessThanOrEqual(heaviest);
      most = Math.max(most, weight);
    }
    // The bound was reached and the kept forms dropped: fewer are kept than arrived, and each kept one is counted.
    expect(most).toBeGreaterThan(heaviest * 0.9);
    expect(nameFormsKept().names).toBeLessThan(12_000);
    expect(nameFormsKept().weight).toBeGreaterThan(nameFormsKept().names * 500);
  });

  it("no more names are kept than the bound: one past it drops the kept ones", () => {
    const { most } = nameFormsKept();
    for (let i = 0; i <= most; i++) nameForms(`zq${i}`);
    expect(nameFormsKept().names).toBeLessThanOrEqual(most);
    expect(nameFormsKept().names).toBe(1);
  });

  it("resetting the guard forgets the weight with the names", () => {
    nameForms("zq-one");
    expect(nameFormsKept().weight).toBeGreaterThan(0);
    resetPrivateGuard();
    expect(nameFormsKept()).toMatchObject({ names: 0, weight: 0 });
  });
});

describe("review 9, F3: the kept answers of privateMatch are bounded by count and by the characters of their names", () => {
  it("a name longer than 512 characters is answered and not kept", () => {
    const live = liveFor(lock(3));
    const before = live.privateMatchesKept().answers;
    expect(live.privateReason("npm", `zq${"a".repeat(511)}`)).toBeNull();
    expect(live.privateMatchesKept().answers).toBe(before);
    expect(live.privateReason("npm", `zq${"a".repeat(510)}`)).toBeNull();
    expect(live.privateMatchesKept().answers).toBe(before + 1);
  });

  it("20,000 names of 500 characters: the kept names hold no more than 8,000,000 characters, and the rest are answered afresh", () => {
    const live = liveFor(lock(3));
    for (let i = 0; i < 20_000; i++) live.privateReason("npm", `zq${String(i).padStart(6, "0")}${"a".repeat(492)}`);
    const kept = live.privateMatchesKept();
    expect(kept.chars).toBeLessThanOrEqual(8_000_000);
    expect(kept.chars).toBeGreaterThan(7_900_000);
    expect(kept.answers).toBeLessThan(20_000);
    // Still answered, and still right, past the bound.
    write(project, { ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n" });
    live.refreshPrivateRules();
    expect(live.privateReason("npm", "@zqcorp/zqnew")).toMatch(/@zqcorp is mapped to a private registry/);
  });

  it("no more than 250,000 answers are kept", () => {
    const live = liveFor(lock(3));
    for (let i = 0; i < 250_050; i++) live.privateReason("npm", `zq${i}`);
    expect(live.privateMatchesKept().answers).toBe(250_000);
  }, 120_000);
});
