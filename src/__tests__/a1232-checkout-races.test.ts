// SPDX-License-Identifier: Apache-2.0
/**
 * A checkout, a pull or an editor that writes while the server reads the project (review of 2026-12-31, X1, X2 and X4):
 * the scan of the set before, a file that changes between two looks at it, and several calls at once.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { groupIsStale, resolveGroup } from "../live/resolution.js";
import { scanCurrentProject } from "../project-scanner.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1232-checkout-")));
  live = new LiveIntelligence(null);
});
afterEach(() => {
  live.dispose();
  resetPrivateGuard();
  vi.unstubAllGlobals();
  fs.rmSync(root, { recursive: true, force: true });
});

const URL_ = "https://pypi.zz.invalid/simple";
const OPEN = "<<<<<<< ours\n";
const OWN = `[project]\nname = "svc"\nversion = "1"\ndependencies = ["zz-new"]\n[[tool.uv.index]]\nurl = "${URL_}"\ndefault = true\n`;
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
const sent = () => [...new Set(live.getAuditDeps().map((d) => d.name))].filter((name) => why(name) === null).sort();
async function call(): Promise<void> {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
}
type Methods = Record<string, (...args: unknown[]) => unknown>;
/** Runs `then` right before the first call of `method`, a method of the layer that is no generator or is one. */
function once(method: string, then: () => void): void {
  const inside = live as unknown as Methods;
  const own = inside[method].bind(live);
  let done = false;
  inside[method] = (...args: unknown[]) => {
    if (!done) {
      done = true;
      then();
    }
    return own(...args);
  };
}

describe("the scan of the set before is never the answer for a new one", () => {
  const OSV = () =>
    vi.stubGlobal("fetch", async (_url: unknown, init?: { body?: string }) => {
      const queries = (JSON.parse(init?.body ?? "{}") as { queries?: unknown[] }).queries ?? [];
      return new Response(JSON.stringify({ results: queries.map(() => ({})) }), { status: 200, headers: { "content-type": "application/json" } });
    });

  it("a pull that adds a folder and moves a package: the stored scan is dropped, and the generation a plan compares moves", async () => {
    OSV();
    write({ ".git/HEAD": "x\n", "requirements.txt": "idna==3.7\nflask==2.0.0\n" });
    await live.readProjectYielding(root, walk);
    await live.scanVulnerabilities(root);
    expect(live.getVulnerabilities()).not.toBeNull();
    const generation = live.getGeneration();
    write({ "requirements.txt": "idna==3.7\nflask==1.0\n", "n/requirements.txt": "six==1.16.0\n" });
    await call();
    expect(live.getAuditDeps().map((d) => `${d.name} ${d.version}`).sort()).toEqual(["flask 1.0", "idna 3.7", "six 1.16.0"]);
    expect(live.getVulnerabilities()).toBeNull();
    expect(live.getGeneration()).toBeGreaterThan(generation);
  });

  it("a scan that runs when the project is walked again is not kept, nor given to a call that begins after it", async () => {
    OSV();
    write({ ".git/HEAD": "x\n", "requirements.txt": "flask==2.0.0\n" });
    await live.readProjectYielding(root, walk);
    const answer = globalThis.fetch;
    let go: () => void = () => undefined;
    const held = new Promise<void>((resolve) => (go = resolve));
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (url: unknown, init?: { body?: string }) => {
      asked.push(init?.body ?? "");
      if (asked.length === 1) await held;
      return answer(url as string, init as RequestInit);
    });
    const early = live.scanVulnerabilities(root);
    write({ "requirements.txt": "flask==1.0\n", "n/requirements.txt": "six==1.16.0\n" });
    await call();
    const late = live.scanVulnerabilities(root);
    go();
    await Promise.all([early, late]);
    expect(asked.some((body) => body.includes('"1.0"') && body.includes("flask"))).toBe(true);
    expect((await late).totalScanned).toBe(2);
    expect(live.getVulnerabilities()?.totalScanned).toBe(2);
  });
});

describe("a pyproject.toml that was whole when the project was walked and damaged a moment later", () => {
  it("whole again at the next step: withheld in that call, and the next call reads it as a group", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN });
    let first = true;
    const damaged = () => {
      const listed = walk();
      if (first) write({ "svc/pyproject.toml": OWN + OPEN });
      first = false;
      return listed;
    };
    once("noteUnlockedSources", () => write({ "svc/pyproject.toml": `${OWN}# again\n` }));
    await live.readProjectYielding(root, damaged);
    expect(sent()).toEqual(["idna"]);
    for (let i = 0; i < 2; i++) {
      await call();
      expect(sent()).toEqual(["idna"]);
    }
    expect(why()).not.toContain("changed while this call ran");
    expect(live.getPythonProjects().map((p) => path.basename(p.dir))).toContain("svc");
  });

  it("repaired in place some calls later: withheld before and after, and read as a group again", async () => {
    write({ ...ROOT, "svc/pyproject.toml": OWN });
    let first = true;
    const damaged = () => {
      const listed = walk();
      if (first) write({ "svc/pyproject.toml": OWN + OPEN });
      first = false;
      return listed;
    };
    await live.readProjectYielding(root, damaged);
    await call();
    expect(sent()).toEqual(["idna"]);
    write({ "svc/pyproject.toml": `${OWN}# repaired\n` });
    for (let i = 0; i < 3; i++) {
      await call();
      expect(sent()).toEqual(["idna"]);
    }
    expect(live.getPythonProjects().map((p) => path.basename(p.dir))).toContain("svc");
  });
});

describe("a group's names and its sources are of one state of its file", () => {
  const dir = () => path.join(root, "svc");
  const namesOf = () => {
    const { depsByEcosystem, depTargets, namesRead } = scanCurrentProject(dir());
    return { dir: dir(), language: "python", deps: depsByEcosystem.python?.deps ?? [], devDeps: [], targets: depTargets, namesRead };
  };

  it("names read while the file was damaged are read again once it is whole", () => {
    write({ "svc/pyproject.toml": "[project\n" });
    const group = namesOf();
    expect(group.deps).toEqual([]);
    write({ "svc/pyproject.toml": OWN });
    expect(resolveGroup(group).group.deps).toEqual(["zz-new"]);
  });

  it("a file that did not change is read once: the names given stand", () => {
    write({ "svc/pyproject.toml": OWN });
    expect(resolveGroup({ ...namesOf(), deps: ["zz-given"] }).group.deps).toEqual(["zz-given"]);
  });

  it("a file that changes while its group is read is one that was not read, and the group is read again", () => {
    write({ "svc/pyproject.toml": OWN });
    const group = namesOf();
    let n = 0;
    const got = resolveGroup(group, () => {
      if (++n === 2) write({ "svc/pyproject.toml": `${OWN}# while it is read\n` });
    });
    expect(n).toBeGreaterThan(1);
    expect(got.heard?.reason).toBe("changed while this call ran");
    expect(got.heard?.names).toContain("zz-new");
    expect(resolveGroup(namesOf()).heard).toBeUndefined();
  });
});

describe("a file written between the look at its signature and the first reading of it", () => {
  it("is a change: the group is read again, and what was withheld meanwhile is not for good", () => {
    write({ "svc/pyproject.toml": "[project\n" });
    const dir = path.join(root, "svc");
    const scan = scanCurrentProject(dir);
    const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
    const real = nodeFs.statSync;
    let done = false;
    nodeFs.statSync = ((p: unknown, ...rest: unknown[]) => {
      if (!done && String(p).endsWith("pyproject.toml")) {
        done = true;
        fs.writeFileSync(path.join(dir, "pyproject.toml"), OWN);
      }
      return (real as (...a: unknown[]) => unknown)(p, ...rest);
    }) as typeof nodeFs.statSync;
    syncBuiltinESMExports();
    let got: ReturnType<typeof resolveGroup>;
    try {
      got = resolveGroup({ dir, language: "python", deps: [], devDeps: [], targets: {}, namesRead: scan.namesRead });
    } finally {
      nodeFs.statSync = real;
      syncBuiltinESMExports();
    }
    expect(done).toBe(true);
    expect(got.heard?.names).toContain("zz-new");
    expect(groupIsStale(got)).toBe(true);
  });
});

describe("several calls at once under a project that changes", () => {
  /** Which turn of the event loop each reading of the rules, or of the project, was made in, and for how many calls. */
  function turns(): { made: number[]; stop: () => void } {
    const made: number[] = [];
    let turn = 0;
    let on = true;
    const tick = () => {
      turn++;
      if (on) setImmediate(tick);
    };
    setImmediate(tick);
    const inside = live as unknown as Methods;
    const look = inside.lookForChanges.bind(live);
    inside.lookForChanges = (...args: unknown[]) => {
      made.push(turn);
      return look(...args);
    };
    return { made, stop: () => (on = false) };
  }

  it("each looks in a turn of its own", async () => {
    write(ROOT);
    await live.readProjectYielding(root, walk);
    const { made, stop } = turns();
    await Promise.all([call(), call(), call(), call()]);
    stop();
    expect(made).toHaveLength(4);
    expect(new Set(made).size).toBe(4);
  });

  /** The next walk of the running server does not end before `release`: calls begin while it runs, each in its own turn. */
  function heldReading(): () => void {
    const inside = live as unknown as Record<string, (...args: unknown[]) => Promise<boolean>>;
    const own = inside.walkAgain.bind(live);
    let release: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => (release = resolve));
    let first = true;
    inside.walkAgain = async (...args: unknown[]) => {
      const hold = first;
      first = false;
      const read = await own(...args);
      if (hold) await gate;
      return read;
    };
    return () => release();
  }
  const aTurn = async () => {
    for (let i = 0; i < 12; i++) await new Promise((resolve) => setImmediate(resolve));
  };

  it("so do the calls that waited for one reading, and what changed since its walk is read by them", async () => {
    write(ROOT);
    await live.readProjectYielding(root, walk);
    const release = heldReading();
    write({ "n/requirements.txt": "six==1.16.0\n" });
    const calls = [call()];
    await aTurn();
    write({ "m/requirements.txt": "attrs==23.1.0\n" });
    const { made, stop } = turns();
    const seen: string[][] = [];
    for (let i = 0; i < 3; i++) {
      calls.push(call().then(() => void seen.push(live.getAuditDeps().map((d) => d.name))));
      await aTurn();
    }
    // Each began, in a turn of its own, and waits for the reading that is held.
    expect(made).toHaveLength(3);
    made.length = 0;
    release();
    await Promise.all(calls);
    stop();
    expect(made.length).toBeGreaterThanOrEqual(3);
    expect(new Set(made).size).toBe(made.length);
    expect(seen).toHaveLength(3);
    for (const names of seen) expect(names).toContain("attrs");
  });

  it("a call whose rules were checked in this turn does not check them again, though others began since", async () => {
    write(ROOT);
    await live.readProjectYielding(root, walk);
    let checks = 0;
    const inside = live as unknown as Methods;
    const refresh = inside.refreshPrivateRules.bind(live);
    inside.refreshPrivateRules = (...args: unknown[]) => {
      checks++;
      return refresh(...args);
    };
    const mine = live.beginCall(callMark());
    callMark();
    live.refreshIfLockfilesChanged();
    expect(checks).toBe(1);
    await mine;
    await new Promise((resolve) => setImmediate(resolve));
    live.refreshIfLockfilesChanged();
    expect(checks).toBe(2);
  });
});
