// SPDX-License-Identifier: Apache-2.0
/**
 * What is read of one file at two moments of a reading belongs together (review of 2026-12-31, S1 and S2): the names a manifest
 * declares, read by the walk, and its versions and sources, read later. A file that changed in between, or was away for one of
 * the two and back as it was, ends as one read in peace does.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { ABSENT, fileSignature, MOVED, recordSignature } from "../live/file-signature.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { withReadsNoted } from "../live/reads-seen.js";
import { groupIsStale, resolveGroup } from "../live/resolution.js";
import { readTextFile } from "../live/text-file.js";
import { scanCurrentProject } from "../project-scanner.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

type Steps = Generator<unknown, unknown, void>;
type Inside = { applyGroupsSteps(...args: unknown[]): Steps; auditDeps: unknown[]; resolvedDeps: unknown[] };

let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1235-state-")));
  live = new LiveIntelligence(null);
});
afterEach(() => {
  live.dispose();
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
/**
 * A moment longer than a tick of the clock the disk stamps with (4 to 16 ms): two changes in one tick, with a look between them,
 * read as one, in 6.7.2 too, and here one follows the other at once.
 */
const tick = () => void Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20);
function write(files: Record<string, string>): void {
  tick();
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
}
const walk = () => {
  const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
  return { groups: treeResolutionGroups(entries), discovery };
};
const call = async () => {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
};
/** Runs `act` at every pause point of the readings from now on, as a call in flight would where the event loop has a turn. */
function atEveryPause(act: (pause: number) => void): { pauses: number } {
  const inside = live as unknown as Inside;
  const steps = inside.applyGroupsSteps;
  const seen = { pauses: 0 };
  inside.applyGroupsSteps = function* (this: Inside, ...args: unknown[]) {
    const reading = steps.apply(this, args);
    for (;;) {
      const r = reading.next();
      if (r.done) return r.value;
      act(++seen.pauses);
      yield r.value;
    }
  };
  return seen;
}
const HEAD = { ".git/HEAD": "ref: refs/heads/main\n" };
const ADDED = { "added/package.json": '{"name":"added"}' };
const under = (dir: string, files: Record<string, string>) => Object.fromEntries(Object.entries(files).map(([file, text]) => [`${dir}/${file}`, text]));
const why = (ecosystem: string, name: string) => live.runInContext(() => live.lookupPrivateReason(ecosystem, name));
/** Every row of the set, and whether `name` may be asked about. */
const state = ([ecosystem, name]: [string, string]) => {
  const { auditDeps, resolvedDeps } = live as unknown as { auditDeps: Array<Record<string, unknown>>; resolvedDeps: Array<Record<string, unknown>> };
  const rows = [auditDeps, resolvedDeps].map((list) => list.map((d) => `${String(d.ecosystem)} ${String(d.name)} ${String(d.version)}`).sort());
  return JSON.stringify([why(ecosystem, name) === null ? "open" : "withheld", ...rows]);
};
const start = async (files: Record<string, string>) => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
  fs.mkdirSync(root, { recursive: true });
  write({ ...HEAD, ...files });
  live = new LiveIntelligence(null);
  await live.readProjectYielding(root, walk);
  await call();
};

const GIT = "git+ssh://git@git.zz.invalid/x.git";
const go = (body: string) => `module example.com/a\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n${body}`;
const ERRORS = "github.com/pkg/errors";
const NEEDS = `require ${ERRORS} v0.9.1\n`;
const LOCAL = `${NEEDS}replace ${ERRORS} => ../errors\n`;
const crate = (name: string, dependencies: string) => `[package]\nname = "${name}"\nversion = "1.0.0"\n[dependencies]\n${dependencies}\n`;
const SERDE = 'version = 3\n[[package]]\nname = "serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
const lock = (host: string) => `# yarn lockfile v1\n\n\n"@zq/lib@1.0.0":\n  version "1.0.0"\n  resolved "https://${host}/@zq/lib/-/lib-1.0.0.tgz#aa"\n`;
const LIB = JSON.stringify({ name: "a", dependencies: { "@zq/lib": "1.0.0" } });

const CHANGES: Array<[string, Record<string, string>, Record<string, string>, [string, string]]> = [
  ["a go.mod drops a module the root replaces by a folder", { "go.mod": go(LOCAL), "svc/go.mod": go(NEEDS) }, { "svc/go.mod": go("") }, ["Go", ERRORS]],
  ["a go.mod takes its module from the proxy now, where it replaced it", { "go.mod": go(NEEDS), "svc/go.mod": go(LOCAL) }, { "svc/go.mod": go(NEEDS) }, ["Go", ERRORS]],
  ["a requirements file drops a package the root takes from git", { "requirements.txt": `zq-m @ ${GIT}\n`, "svc/requirements.txt": "zq-m==1.0\nsix==1.0\n" }, { "svc/requirements.txt": "six==1.0\n" }, ["PyPI", "zq-m"]],
  ["so does a file that one includes", { "requirements.txt": `zq-m @ ${GIT}\n`, "svc/requirements.txt": "-r more/list.in\nsix==1.0\n", "svc/more/list.in": "zq-m>=1.0\n" }, { "svc/more/list.in": "idna>=1.0\n" }, ["PyPI", "zq-m"]],
  ["a requirements file is added", { "requirements.txt": "six==1.0\n", "svc/requirements.txt": "six==1.0\n" }, { "svc/requirements-dev.txt": "idna>=3\n" }, ["PyPI", "idna"]],
  ["a Cargo member drops a crate the root takes from a folder", { "Cargo.toml": crate("a", 'zq-m = { path = "zq-m" }'), "zq-m/Cargo.toml": crate("zq-m", ""), "Cargo.lock": 'version = 3\n[[package]]\nname = "zq-m"\nversion = "1.0.0"\n', "ws/Cargo.toml": '[workspace]\nmembers = ["one"]\n', "ws/one/Cargo.toml": crate("one", 'zq-m = "1"\nserde = "1"'), "ws/Cargo.lock": SERDE }, { "ws/one/Cargo.toml": crate("one", 'serde = "1"') }, ["crates.io", "zq-m"]],
];

describe("a file that changes between two readings of it", () => {
  it.each(CHANGES)("%s: right after it, at whatever pause it did", async (_what, before, change, name) => {
    await start(before);
    write({ ...ADDED, ...change });
    await call();
    const inPeace = state(name);
    live.dispose();
    let at = 1;
    for (let met = true; met; at++) {
      await start(before);
      met = false;
      atEveryPause((pause) => {
        met ||= pause === at;
        if (pause === at) write(change);
      });
      write(ADDED);
      await call();
      await call();
      if (met) expect([at, state(name)]).toEqual([at, inPeace]);
      live.dispose();
    }
    expect(at).toBeGreaterThan(8);
  }, 120_000);
});

describe("a file or folder that is away for one reading of it, and back as it was", () => {
  it.each([
    ["a yarn.lock with a private host", { "package.json": LIB, "yarn.lock": lock("npm.zz.invalid") }, "yarn.lock", ["npm", "@zq/lib"]],
    ["its folder", { "package.json": LIB, "yarn.lock": lock("npm.zz.invalid") }, "", ["npm", "@zq/lib"]],
    ["a package.json with a git dependency", { "package.json": JSON.stringify({ name: "a", dependencies: { "zq-git": GIT } }) , "package-lock.json": '{"name":"a","lockfileVersion":3,"packages":{}}' }, "package.json", ["npm", "zq-git"]],
    ["a pyproject.toml with an index of its own", { "pyproject.toml": '[project]\nname = "a"\nversion = "1"\ndependencies = ["zq-py==1.0"]\n[[tool.uv.index]]\nurl = "https://pypi.zz.invalid/simple"\ndefault = true\n' }, "pyproject.toml", ["PyPI", "zq-py"]],
    ["a Cargo.toml with a crate of another registry", { "Cargo.toml": crate("a", 'zq-c = { version = "1", registry = "zq" }'), "Cargo.lock": SERDE }, "Cargo.toml", ["crates.io", "zq-c"]],
  ] as Array<[string, Record<string, string>, string, [string, string]]>)("%s: its private name is withheld at rest", async (_what, files, away, name) => {
    const before = { "package.json": '{"name":"root"}', ...under("svc", files) };
    const from = path.join(root, "svc", away);
    const aside = `${root}-aside`;
    let at = 1;
    for (let met = true; met; at++) {
      await start(before);
      expect(why(...name)).not.toBeNull();
      met = false;
      atEveryPause((pause) => {
        met ||= pause === at;
        if (pause === at || (pause === at + 1 && fs.existsSync(aside))) tick();
        if (pause === at) fs.renameSync(from, aside);
        if (pause === at + 1 && fs.existsSync(aside)) fs.renameSync(aside, from);
      });
      write(ADDED);
      await live.beginCall(callMark());
      expect([at, why(...name) === null]).toEqual([at, false]);
      if (fs.existsSync(aside)) fs.renameSync(aside, from);
      await call();
      await call();
      expect([at, why(...name) === null, live.getAuditDeps().filter((d) => d.name === name[1])]).toEqual([at, false, []]);
      live.dispose();
    }
    expect(at).toBeGreaterThan(8);
  }, 120_000);

  it("the project's folder, in the first reading: nothing is answered from the half that was read", async () => {
    const files = { "package.json": LIB, "yarn.lock": lock("npm.zz.invalid") };
    const aside = `${root}-aside`;
    let at = 1;
    for (let met = true; met; at++) {
      resetPrivateGuard();
      write({ ...HEAD, ...files });
      live = new LiveIntelligence(null);
      met = false;
      atEveryPause((pause) => {
        met ||= pause === at;
        if (pause !== at) return;
        tick();
        fs.renameSync(root, aside);
      });
      await live.readProjectYielding(root, walk).catch(() => false);
      const open = live.getAuditDeps().map((d) => d.name);
      if (fs.existsSync(aside)) fs.renameSync(aside, root);
      expect([at, open]).toEqual([at, []]);
      await call();
      await call();
      expect([at, why("npm", "@zq/lib") === null, live.getAuditDeps()]).toEqual([at, false, []]);
      live.dispose();
      fs.rmSync(root, { recursive: true, force: true });
    }
    fs.mkdirSync(root, { recursive: true });
    expect(at).toBeGreaterThan(8);
  }, 120_000);

  it("while the rules were read again by a call in flight: neither set from files that are away, nor kept as the old rules gave it", async () => {
    const before = { "package.json": '{"name":"root"}', ".npmrc": "fund=false\n", ...under("svc", { "package.json": LIB, "yarn.lock": lock("registry.npmjs.org") }), ...under("own", { "package.json": JSON.stringify({ name: "own", dependencies: { "zq-own": "1.0.0" } }), "yarn.lock": lock("npm.zz.invalid").replaceAll("@zq/lib", "zq-own") }) };
    const aside = `${root}-aside`;
    let at = 1;
    at = 2;
    for (let met = true; met; at++) {
      await start(before);
      expect([why("npm", "@zq/lib"), why("npm", "zq-own") === null]).toEqual([null, false]);
      met = false;
      atEveryPause((pause) => {
        met ||= pause === at;
        if (pause === at - 1) {
          write({ ".npmrc": "@zq:registry=https://npm.zz.invalid/\n" });
          live.refreshIfLockfilesChanged();
        }
        if (pause === at) fs.renameSync(root, aside);
      });
      write(under("added", { "package.json": LIB.replace("@zq/lib", "zz-added"), "yarn.lock": lock("registry.npmjs.org").replaceAll("@zq/lib", "zz-added") }));
      await live.beginCall(callMark());
      expect([at, why("npm", "zq-own") === null]).toEqual([at, false]);
      if (fs.existsSync(aside)) fs.renameSync(aside, root);
      await call();
      await call();
      if (met) expect([at, live.getAuditDeps().map((d) => d.name)]).toEqual([at, ["zz-added"]]);
      live.dispose();
    }
    expect(at).toBeGreaterThan(8);
  }, 120_000);
});

describe("the parts of that rule", () => {
  it("names the walk read before a change are read again with the group", () => {
    write({ "requirements.txt": "-r more.in\n", "more.in": "zq-old>=1\n" });
    const scan = scanCurrentProject(root);
    write({ "more.in": "idna>=1\n" });
    const group = { dir: root, language: "python", deps: scan.depsByEcosystem.python?.deps ?? [], devDeps: [], targets: {}, namesRead: scan.namesRead };
    expect(group.deps).toEqual(["zq-old"]);
    const result = resolveGroup(group);
    expect(result.group.deps).toEqual(["idna"]);
    expect(groupIsStale(result)).toBe(false);
  });

  it("a file that changes after its names were read, and before its versions are, is read again by the next call", () => {
    write({ "requirements.txt": "-r more.in\n", "more.in": "zq-old>=1\n" });
    const scan = scanCurrentProject(root);
    const group = { dir: root, language: "python", deps: scan.depsByEcosystem.python?.deps ?? [], devDeps: [], targets: {}, namesRead: scan.namesRead };
    const result = resolveGroup(group, (step) => {
      if (step === "parsing a lockfile") write({ "more.in": "idna>=1\n" });
    });
    expect(result.group.deps).toEqual(["zq-old"]);
    expect(groupIsStale(result)).toBe(true);
  });

  it("a package.json read in two states is read again though it says what it said", () => {
    write({ "package.json": LIB });
    const file = path.join(root, "package.json");
    const result = resolveGroup({ dir: root, language: "npm", deps: ["@zq/lib"], devDeps: [], targets: {} });
    // Edited in a place no dependency is in: the same reading stands, and its new signature is taken.
    tick();
    write({ "package.json": LIB.replace('"name":"a"', '"name":"a","description":"b"') });
    expect(groupIsStale(result)).toBe(false);
    expect(result.signatures.get(file)).toBe(fileSignature(file));
    result.signatures.set(file, MOVED);
    expect(groupIsStale(result)).toBe(true);
  });

  it("a second reading marks what is not as it was, and notes what is new where it is to", () => {
    write({ "a.txt": "1", "b.txt": "1", "new.txt": "1" });
    const [a, b, added] = ["a.txt", "b.txt", "new.txt"].map((file) => path.join(root, file));
    for (const mode of ["again", "only"] as const) {
      const seen = new Map([[a, fileSignature(a)], [b, "1:1:1"]]);
      withReadsNoted(root, seen, () => [a, b, added].map((file) => readTextFile(file)), mode);
      expect([...seen]).toEqual([[a, fileSignature(a)], [b, MOVED], ...(mode === "again" ? [[added, fileSignature(added)]] : [])]);
    }
  });

  it("a signature never takes the place of another one", () => {
    const file = path.join(root, "a.txt");
    write({ "a.txt": "1" });
    const [short, long] = [fileSignature(file), fileSignature(file, true)];
    const of = (...signatures: string[]) => {
      const snapshot = new Map<string, string>();
      for (const signature of signatures) recordSignature(snapshot, file, signature);
      return snapshot.get(file);
    };
    expect(of(short)).toBe(short);
    expect(of(short, long)).toBe(long);
    expect(of(long, short)).toBe(long);
    write({ "a.txt": "22" });
    expect(of(short, fileSignature(file))).toBe(MOVED);
    expect(of(long, fileSignature(file, true), long)).toBe(MOVED);
    expect(of(ABSENT, short)).toBe(MOVED);
  });
});
