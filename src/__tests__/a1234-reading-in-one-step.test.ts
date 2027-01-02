// SPDX-License-Identifier: Apache-2.0
/**
 * A reading of the project is put in place whole, in one step (review of 2026-12-31, W1 to W5): a call in flight that asks,
 * or reads a file again, at any of its pauses neither sees half of it nor changes what it ends in.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

type Steps = Generator<unknown, unknown, void>;
type Inside = { applyGroupsSteps(...args: unknown[]): Steps; groupResults: unknown[]; auditDeps: unknown[]; projectRoot: string | null };

let root: string;
let live: LiveIntelligence;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1234-step-")));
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
const why = (ecosystem: string, name: string) => live.runInContext(() => live.lookupPrivateReason(ecosystem, name));
const listed = (name: string) => live.getAuditDeps().filter((d) => d.name === name).map((d) => d.version);

const HEAD = { ".git/HEAD": "ref: refs/heads/main\n" };
const PUBLIC = "https://registry.npmjs.org";
const PRIVATE = "https://npm.zz.invalid";
const npm = (name: string, host: string, version = "1.0.0") => ({
  "package.json": JSON.stringify({ name: "a", dependencies: { [name]: version } }),
  "package-lock.json": JSON.stringify({ name: "a", lockfileVersion: 3, packages: { "": { dependencies: { [name]: version } }, [`node_modules/${name}`]: { version, resolved: `${host}/${name}/-/${name}-${version}.tgz` } } }),
});
/** What makes a running server read the whole project again. */
const ADDED = Object.fromEntries(Object.entries(npm("zz-added", PUBLIC)).map(([file, text]) => [`added/${file}`, text]));
const crate = (version: string, source: string) => `version = 3\n[[package]]\nname = "serde"\nversion = "${version}"\n${source && `source = "${source}"\n`}`;
const cargo = (dependency: string) => `[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\nserde = ${dependency}\n`;

const LAYOUTS: Array<[string, Record<string, string>, Array<[string, string]>]> = [
  ["a yarn.lock with a private host", { "package.json": JSON.stringify({ name: "a", dependencies: { "zq-lib": "1.0.0" } }), "yarn.lock": `# yarn lockfile v1\n\n\nzq-lib@1.0.0:\n  version "1.0.0"\n  resolved "${PRIVATE}/zq-lib/-/zq-lib-1.0.0.tgz#aa"\n` }, [["npm", "zq-lib"]]],
  ["a package-lock.json with a private host", npm("zq-lib", PRIVATE), [["npm", "zq-lib"]]],
  ["a git and a file dependency", { "package.json": JSON.stringify({ name: "a", dependencies: { "zq-git": "git+ssh://git@git.zz.invalid/x/zq-git.git", "zq-file": "file:./zq-file" } }), "zq-file/package.json": '{"name":"zq-file","version":"1.0.0"}' }, [["npm", "zq-git"], ["npm", "zq-file"]]],
  ["a private npm registry and a private pip index", { ...Object.fromEntries(Object.entries(npm("zq-lib", PUBLIC)).map(([k, v]) => ["web/" + k, v])), "web/.npmrc": `registry=${PRIVATE}/\n`, "py/requirements.txt": "--index-url https://pypi.zz.invalid/simple\nsix==1.16.0\n" }, [["PyPI", "zq-new"], ["npm", "zq-new"], ["PyPI", "six"]]],
  ["a crate of another registry and a path crate", { "Cargo.toml": '[package]\nname = "a"\nversion = "1.0.0"\n[dependencies]\nzq-reg = { version = "1", registry = "zq" }\nzq-path = { path = "zq-path" }\n', "zq-path/Cargo.toml": '[package]\nname = "zq-path"\nversion = "1.0.0"\n', "Cargo.lock": 'version = 3\n[[package]]\nname = "zq-reg"\nversion = "1.0.0"\nsource = "registry+https://crates.zz.invalid/index"\n' }, [["crates.io", "zq-reg"], ["crates.io", "zq-path"]]],
  ["go.work modules", { "go.work": "go 1.21\n\nuse (\n\t./m\n\t./n\n)\n", "m/go.mod": "module zz.invalid/m\n\ngo 1.21\n\nrequire golang.org/x/text v0.3.0\n", "n/go.mod": "module zz.invalid/n\n\ngo 1.21\n" }, [["Go", "zz.invalid/m"], ["Go", "zz.invalid/n"]]],
];

describe("a call in flight that asks at the pauses of a reading", () => {
  it.each(LAYOUTS)("%s: the private names stay withheld at every pause and after it", async (_layout, files, names) => {
    write({ ...HEAD, ...files });
    await live.readProjectYielding(root, walk);
    for (const [ecosystem, name] of names) expect(why(ecosystem, name)).not.toBeNull();
    const open: string[] = [];
    const seen = atEveryPause((pause) => {
      for (const [ecosystem, name] of names) if (why(ecosystem, name) === null) open.push(`${name} at ${pause}`);
      // Any other name fills the same indexes.
      for (const ecosystem of ["npm", "PyPI", "crates.io", "Go"]) why(ecosystem, `zz-other-${pause}`);
    });
    write(ADDED);
    await call();
    expect(seen.pauses).toBeGreaterThan(3);
    expect(open).toEqual([]);
    for (const [ecosystem, name] of names) expect(why(ecosystem, name)).not.toBeNull();
    expect(names.flatMap(([, name]) => listed(name))).toEqual([]);
    expect(listed("zz-added")).toEqual(["1.0.0"]);
  });

  it("the answers of the reading before stand whole until this one is done", async () => {
    write({ ...HEAD, ...npm("ms", PUBLIC) });
    await live.readProjectYielding(root, walk);
    const inside = live as unknown as Inside;
    const before = { groups: inside.groupResults, deps: inside.auditDeps, generation: live.getGeneration() };
    const parts = new Set<string>();
    atEveryPause(() => {
      parts.add(`${inside.groupResults === before.groups} ${inside.auditDeps === before.deps} ${live.getGeneration() - before.generation} ${live.installsPublicly("npm", "ms")} ${live.installsPublicly("npm", "zz-added")}`);
    });
    write(ADDED);
    await call();
    expect([...parts]).toEqual(["true true 0 true false"]);
    expect(live.getGeneration()).toBe(before.generation + 1);
    expect(live.installsPublicly("npm", "ms")).toBe(true);
    expect(live.installsPublicly("npm", "zz-added")).toBe(true);
  });

  it("a crate that became a path crate in one folder is still checked for the folder that installs it", async () => {
    const REGISTRY = "registry+https://github.com/rust-lang/crates.io-index";
    write({ ...HEAD, "Cargo.toml": cargo('"1"'), "Cargo.lock": crate("1.0.1", REGISTRY), "svc/Cargo.toml": cargo('"1"'), "svc/Cargo.lock": crate("1.0.1", REGISTRY) });
    await live.readProjectYielding(root, walk);
    expect(why("crates.io", "serde")).toBeNull();
    atEveryPause((pause) => void why("crates.io", `zz-other-${pause}`));
    write({ ...ADDED, "Cargo.toml": cargo('{ path = "serde" }'), "Cargo.lock": crate("2.0.0", ""), "serde/Cargo.toml": '[package]\nname = "serde"\nversion = "2.0.0"\n' });
    await call();
    expect(why("crates.io", "serde")).toBeNull();
    expect(listed("serde")).toEqual(["1.0.1"]);
  });
});

describe("what else moves while a reading is paused", () => {
  it("the rules, read again during the first reading once names were judged by the old ones: judged again", async () => {
    // Enough packages for a pause among them, with the one the new rule takes before it.
    const dependencies = { "@zq/lib": "1.0.0" };
    const others = Object.fromEntries(Array.from({ length: 5000 }, (_, n) => [`node_modules/zz-${n}`, { version: "1.0.0", resolved: `${PUBLIC}/zz-${n}/-/zz-${n}-1.0.0.tgz` }]));
    write({
      ...HEAD,
      "package.json": JSON.stringify({ name: "a", dependencies }),
      "package-lock.json": JSON.stringify({ name: "a", lockfileVersion: 3, packages: { "": { dependencies }, "node_modules/@zq/lib": { version: "1.0.0", resolved: `${PUBLIC}/@zq/lib/-/lib-1.0.0.tgz` }, ...others } }),
    });
    const inside = live as unknown as { privateRules: { reasonFor(ecosystem: string, name: string): string | null } };
    let asked = false;
    const watch = () => {
      const rules = inside.privateRules;
      const own = rules.reasonFor.bind(rules);
      rules.reasonFor = (ecosystem, name) => ((asked ||= name === "@zq/lib"), own(ecosystem, name));
    };
    let again = 0;
    atEveryPause((pause) => {
      if (pause === 1) watch();
      if (!asked || again > 0) return;
      again = pause;
      write({ ".npmrc": `@zq:registry=${PRIVATE}/\n` });
      expect(live.refreshPrivateRules()).toBe(true);
    });
    expect(await live.readProjectYielding(root, walk)).toBe(true);
    expect(again).toBeGreaterThan(1);
    expect(listed("@zq/lib")).toEqual([]);
    expect(listed("zz-1")).toEqual(["1.0.0"]);
  });

  it("a walk that is due since stays due", async () => {
    write({ ...HEAD, ...npm("ms", PUBLIC) });
    await live.readProjectYielding(root, walk);
    const inside = live as unknown as { walkDue: boolean };
    atEveryPause((pause) => {
      if (pause === 3) inside.walkDue = true;
    });
    write(ADDED);
    await live.beginCall(callMark());
    expect(inside.walkDue).toBe(true);
  });

  it("a failure while the set is built names that step", async () => {
    write({ ...HEAD, ...npm("ms", PUBLIC) });
    const inside = live as unknown as { groupRegistryReason(...args: unknown[]): unknown };
    inside.groupRegistryReason = () => {
      throw Object.assign(new Error("EIO"), { code: "EIO" });
    };
    expect(await live.readProjectYielding(root, walk)).toBe(false);
    expect(live.initFailure()).toContain("classifying private names");
  });
});

describe("a call in flight that reads a changed file again at a pause of a reading", () => {
  const pausesOf = async (files: Record<string, string>) => {
    write({ ...HEAD, ...files });
    await live.readProjectYielding(root, walk);
    const seen = atEveryPause(() => undefined);
    write(ADDED);
    await call();
    live.dispose();
    resetPrivateGuard();
    fs.rmSync(root, { recursive: true, force: true });
    return seen.pauses;
  };
  const LIB = "@zq/lib";
  it.each([
    ["a lockfile that takes the package from a private host now", npm(LIB, PRIVATE), []],
    ["a lockfile that holds another release now", npm(LIB, PUBLIC, "2.0.0"), ["2.0.0"]],
    ["a settings file that takes the package from a private host now", { ".npmrc": `@zq:registry=${PRIVATE}/\n` }, []],
  ])("%s, at any pause: that reading's end has it, and so has every call after", async (_what, change, versions) => {
    const before = npm(LIB, PUBLIC);
    const pauses = await pausesOf(before);
    expect(pauses).toBeGreaterThan(3);
    for (let at = 1; at <= pauses; at++) {
      fs.mkdirSync(root, { recursive: true });
      live = new LiveIntelligence(null);
      write({ ...HEAD, ...before });
      await live.readProjectYielding(root, walk);
      expect(listed(LIB)).toEqual(["1.0.0"]);
      atEveryPause((pause) => {
        if (pause !== at) return;
        write(change);
        live.refreshIfLockfilesChanged();
      });
      write(ADDED);
      await live.beginCall(callMark());
      // The end of the reading itself, with no refresh of the call that waited for it. (Not at the first point: it is met in
      // the turn that starts the reading, where no other call runs.)
      if (at > 1) {
        expect([at, listed(LIB)]).toEqual([at, versions]);
        expect([at, why("npm", LIB) === null]).toEqual([at, versions.length > 0]);
      }
      await call();
      expect([at, listed(LIB)]).toEqual([at, versions]);
      live.dispose();
      resetPrivateGuard();
      fs.rmSync(root, { recursive: true, force: true });
    }
    fs.mkdirSync(root, { recursive: true });
    live = new LiveIntelligence(null);
  });
});
