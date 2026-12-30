// SPDX-License-Identifier: Apache-2.0
/**
 * What happens between the steps of one reading of the project (review of 2026-12-31): a file repaired after the walk
 * and before its folder is read, a call in flight that refreshes in a pause of another call's reading, a failure there.
 * Each was found with a real server over stdio; here the moment is chosen, not waited for.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1231-races-")));
  live = new LiveIntelligence(null);
});
afterEach(() => {
  live.dispose();
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});

const URL_ = "https://pypi.zz.invalid/simple";
const OPEN = "<<<<<<< ours\n";
const toml = (rest = "") => `[project]\nname = "svc"\nversion = "1"\ndependencies = ["zz-new"]\n${rest}`;
const OWN = toml(`[[tool.uv.index]]\nurl = "${URL_}"\ndefault = true\n`);
function write(files: Record<string, string>): void {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
}
const ROOT = { ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "idna==3.7\nzz-new==1.0\n" };
const walk = () => {
  const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
  return { groups: treeResolutionGroups(entries), discovery };
};
const why = (name = "zz-new") => live.lookupPrivateReason("PyPI", name);
/** The names a lookup would be made for: the guard's answer beside the set. */
const sent = () => [...new Set(live.getAuditDeps().map((d) => d.name))].filter((name) => why(name) === null).sort();
/** What a tool call does first. */
async function call(): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}
type Inside = Record<string, (...args: unknown[]) => Generator<unknown, unknown, void>>;
/** Runs `then` once, when the step `method` of a reading is done and before the reading goes on. */
function after(method: string, then: () => void): void {
  const inside = live as unknown as Inside;
  const step = inside[method].bind(live);
  let done = false;
  inside[method] = function* (...args: unknown[]) {
    const answer = yield* step(...args);
    if (!done) {
      done = true;
      then();
    }
    return answer;
  };
}
/** Runs `then` once, before the step `method` of a reading begins. */
function before(method: string, then: () => void): void {
  const inside = live as unknown as Inside;
  const step = inside[method].bind(live);
  let done = false;
  inside[method] = function* (...args: unknown[]) {
    if (!done) {
      done = true;
      then();
    }
    return yield* step(...args);
  };
}
const walks = () => {
  let n = 0;
  const inside = live as unknown as Record<string, (...args: unknown[]) => unknown>;
  const list = inside.listProject.bind(live);
  inside.listProject = (...args: unknown[]) => {
    n++;
    return list(...args);
  };
  return () => n;
};

describe("a pyproject.toml repaired between the walk that could not read it and the reading of its folder", () => {
  it("in the first reading: its names are withheld in that call and in every later one", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    before("readUnlockedSources", () => write({ "svc/pyproject.toml": OWN }));
    await live.readProjectYielding(root, walk);
    expect(why()).not.toBeNull();
    expect(sent()).toEqual(["idna"]);
    const walked = walks();
    await call();
    expect(walked()).toBe(1);
    expect(why()).toContain("pypi.zz.invalid");
    expect(why()).not.toContain("changed while this call ran");
    expect(sent()).toEqual(["idna"]);
    await call();
    expect(walked()).toBe(1);
    expect(why("idna")).toBeNull();
  });

  it("in a reading in one go", () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    before("readUnlockedSources", () => write({ "svc/pyproject.toml": OWN }));
    expect(live.readProject(root, walk)).toBe(true);
    expect(sent()).toEqual(["idna"]);
  });

  it("in the reading of a project with a new folder", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    await live.readProjectYielding(root, walk);
    write({ "n/requirements.txt": "six==1.16.0\n" });
    before("readUnlockedSources", () => write({ "svc/pyproject.toml": OWN }));
    await call();
    expect(sent()).toEqual(["idna", "six"]);
    await call();
    expect(why()).not.toContain("changed while this call ran");
    expect(sent()).toEqual(["idna", "six"]);
  });

  it("in a walk that finds the same project", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    await live.readProjectYielding(root, walk);
    write({ "svc/pyproject.toml": `${OWN}${OPEN}# x\n` });
    before("readUnlockedSources", () => write({ "svc/pyproject.toml": OWN }));
    await call();
    expect(sent()).toEqual(["idna"]);
    await call();
    expect(why()).toContain("pypi.zz.invalid");
    expect(sent()).toEqual(["idna"]);
  });

  it("after its folder was read, while the groups are: withheld in that reading", async () => {
    write({ ...ROOT, "svc/pyproject.toml": toml() + OPEN });
    after("readUnlockedSources", () => write({ "svc/pyproject.toml": OWN }));
    await live.readProjectYielding(root, walk);
    expect(sent()).toEqual(["idna"]);
    await call();
    expect(why()).toContain("pypi.zz.invalid");
  });

  it("one that names no source: checked again after one walk", async () => {
    write({ ...ROOT, "svc/pyproject.toml": toml() + OPEN });
    before("readUnlockedSources", () => write({ "svc/pyproject.toml": toml() }));
    await live.readProjectYielding(root, walk);
    const walked = walks();
    await call();
    await call();
    expect(walked()).toBe(1);
    expect(sent()).toEqual(["idna", "zz-new"]);
  });
});

describe("a call in flight that refreshes while another call reads the project again", () => {
  it.each<[string, Record<string, string>]>([
    ["the root's requirements changed too", { "requirements.txt": "idna==3.10\nzz-new==1.0\n", "n/a.txt": "" }],
    ["a new folder", { "requirements.txt": "idna==3.10\nzz-new==1.0\n", "n/requirements.txt": "six==1.16.0\n" }],
  ])("a repair and %s: the names stay withheld", async (_what, files) => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    await live.readProjectYielding(root, walk);
    write({ ...files, "svc/pyproject.toml": OWN });
    // While the groups are read: the folders that are no group have been read, and nothing is in place yet.
    let between: string[] | null = null;
    let away: unknown = new Map();
    Object.defineProperty(live, "awayGroups", {
      get: () => away,
      set: (value: unknown) => {
        away = value;
        if (between !== null) return;
        live.refreshIfLockfilesChanged();
        between = sent();
      },
    });
    await call();
    expect(between).toEqual(["idna"]);
    expect(sent()).not.toContain("zz-new");
  });

  it("the index moves into the damaged folder: the check of the rules is not taken for done while the project is read", async () => {
    write({ ...ROOT, "b/requirements.txt": `--index-url ${URL_}\nzz-new==1.0\n`, "svc/pyproject.toml": toml() + OPEN });
    await live.readProjectYielding(root, walk);
    write({ "b/requirements.txt": "zz-new==1.0\n", "svc/pyproject.toml": OWN + OPEN });
    const reading = live.beginCall(callMark());
    // Before the first pause of that call's walk ends.
    live.refreshIfLockfilesChanged();
    expect(sent()).toEqual(["idna"]);
    await reading;
    expect(sent()).toEqual(["idna"]);
  });

  it("a failure there ends that reading: the next call reads the project, and nothing public stays withheld", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN + OPEN });
    await live.readProjectYielding(root, walk);
    write({ "svc/pyproject.toml": OWN });
    const inside = live as unknown as Inside & { failClosed(root: string, groups: [], dirs: [], error: Error): void };
    const build = inside.rebuildDependencySetSteps;
    let failed = false;
    inside.rebuildDependencySetSteps = function* (this: Inside, ...args: unknown[]) {
      if (!failed) {
        failed = true;
        yield;
        inside.failClosed(root, [], [], Object.assign(new Error("EIO"), { code: "EIO" }));
      }
      return yield* build.apply(this, args);
    };
    await call();
    expect(live.initFailure()).not.toBeNull();
    expect(sent()).toEqual([]);
    await call();
    expect(live.initFailure()).toBeNull();
    expect(why("idna")).toBeNull();
    expect(sent()).toEqual(["idna"]);
  });
});
