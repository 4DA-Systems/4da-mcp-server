// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21): a test for a mutant of the kept answers (ae3b749) that no test killed (R9KM1, r9-priv/mutants-r9.mjs).
 * setNonRegistryNames moves the guard's epoch only when a project's list CHANGED; a mutant that compares only the
 * lists' sizes survived a1221-kept-private-matches. With it, another project that swaps the one name it takes from git
 * for another leaves this project's kept PUBLIC answer for the new name in place, and the name is sent. This test
 * passes on the current code and fails with that mutant. Made-up names carry `zq`; nothing here makes a request.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { guardEpoch, resetPrivateGuard, setNonRegistryNames } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let scratch: string;
let project: string;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};

beforeEach(() => {
  resetPrivateGuard();
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz9-kept-")));
  project = path.join(scratch, "project");
  const home = path.join(scratch, "home");
  fs.mkdirSync(project, { recursive: true });
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({ HOME: home, USERPROFILE: home, APPDATA: path.join(home, "a"), LOCALAPPDATA: path.join(home, "l"), XDG_CONFIG_HOME: path.join(home, "x"), GOENV: "off", UV_NO_CONFIG: "1", FOURDA_OFFLINE: "1" })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|fourda_private|fourda_public)/i.test(k)) setEnv(k, undefined);
});
afterEach(() => {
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

describe("review 9: the kept answers follow another project's non-registry list name by name, not by its size", () => {
  it("another project swapping the one name it takes from git for another drops this project's kept public answer for the new name", () => {
    fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "app", version: "1.0.0", dependencies: { ms: "2.1.3" } }));
    fs.writeFileSync(path.join(project, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { dependencies: { ms: "2.1.3" } }, "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz" } } }));
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(project);
    live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
    const other = path.join(scratch, "other");
    const why = (n: string) => `other/package.json installs ${n} from git: not a registry release, so it was not looked up`;
    setNonRegistryNames(other, [{ ecosystem: "npm", name: "zq-gitold", why: why("zq-gitold") }]);
    // This project answers, and keeps, "public" for the name the other project does not take from git yet.
    expect(live.privateReason("npm", "zq-gitnew")).toBeNull();
    const before = guardEpoch();
    // The other project now takes zq-gitnew from git instead of zq-gitold: one name for one, the same count.
    setNonRegistryNames(other, [{ ecosystem: "npm", name: "zq-gitnew", why: why("zq-gitnew") }]);
    expect(guardEpoch()).toBeGreaterThan(before);
    expect(live.privateReason("npm", "zq-gitnew")).toMatch(/not a registry release/);
    expect(live.privateReason("npm", "zq-gitold")).toBeNull();
  });
});
