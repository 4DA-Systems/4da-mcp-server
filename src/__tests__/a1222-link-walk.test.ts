// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, S6: a link (a junction or symbolic link) in a repository whose target, as its text says, is a
 * network path on another machine or a device is never followed: not by the walk (no realpath, no listing), not by
 * the readers of the project's files (a file link: readTextFile, readManifestText, readRuleFile, fileSignature,
 * the .gitignore reader, the project markers). The walk stops at it and the live layer is FAILED: every tool answers
 * NOT CHECKED, saying why.
 *
 * Links are made to `\\192.0.2.1\share\...` (TEST-NET-1). Making a link does not open its target. On Linux and macOS
 * the Windows rule is exercised through setPathReachPlatformForTests (there the link is a relative one that leads
 * nowhere, and the seam still counts every call that would follow it). The counting seam records each call that
 * would follow the link (anything but lstat and readlink on it) and does not perform it: zero is asserted, no clock.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { MAX_LINK_HOPS, _forgetPlainFoldersForTests, _linkReadsForTests } from "../path-links.js";
import { setPathReachPlatformForTests } from "../path-reach.js";
import { LinkNotFollowedError, lockfilesIn, scanProjectTree } from "../project-tree.js";
import { fileSignature } from "../live/file-signature.js";
import { projectFileStat, readManifestText, readRuleFile, readTextFile } from "../live/text-file.js";
import { initFailureReason } from "../live/init-failure.js";
import { LiveIntelligence } from "../live/index.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import { outputFile } from "../tools/upgrade-plan-py-joint.js";
import { confinedInclude } from "../live/lockfile-parsers-pygo.js";
import { IgnoreRules } from "../gitignore.js";
import { expandWorkspaces } from "../live/js-manifests.js";
import { cargoWorkspaceDeps } from "../project-manifests.js";
import { projectCargoFeatures } from "../tools/upgrade-impact-features.js";
import { uvWorkspaces, withUvWorkspaceLocks } from "../tools/upgrade-plan-runnable.js";
import { memberManifests } from "../live/cargo-precise.js";
import { MAX_READER_STEPS, MemberReading } from "../live/cargo-members.js";
import { cargoWorkspaceManifests } from "../live/private-configs.js";
import { isProjectDir } from "../tools/project-scope.js";
import { following, installFsSeam, through } from "./helpers/fs-reach-seam.js";

const B = "\\";
const SHARE = `${B}${B}192.0.2.1${B}share${B}x`;
const LOCK = JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app", dependencies: { "left-pad": "1.3.0" } }, "node_modules/left-pad": { version: "1.3.0" } } });
const PKG = JSON.stringify({ name: "app", dependencies: { "left-pad": "1.3.0" } });

let dir: string;
let canLink = true;
const links: string[] = [];
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
/** A link at `rel` to `target`; false when this account may not make one (then the test asserts what it can). */
const link = (rel: string, target: string, type: "dir" | "file"): boolean => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  try {
    fs.symlinkSync(target, path.join(dir, rel), type);
    links.push(path.join(dir, rel));
    return true;
  } catch {
    canLink = false;
    return false;
  }
};
/** A call that would follow one of the links made (or that names the host). */
const follows = (p: string, fn: string) => p.includes("192.0.2.1") || links.some((l) => through(p, l) && (following(fn) || !through(l, p)));

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  // The real path: on macOS the temp folder is under /var, a link to /private/var; a reader that resolves a path would
  // name it by the other spelling, and the seam would not see that call as one through a link made here.
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-walk-")));
  links.length = 0;
  write("package.json", PKG);
  write("package-lock.json", LOCK);
});
afterEach(() => {
  for (const l of links) fs.rmSync(l, { force: true, recursive: false });
  fs.rmSync(dir, { recursive: true, force: true });
});

function walkThrows(): { error: unknown; calls: number } {
  const seam = installFsSeam(follows);
  let error: unknown = null;
  try {
    scanProjectTree(dir);
  } catch (e) {
    error = e;
  } finally {
    seam.restore();
  }
  return { error, calls: seam.calls.length };
}

describe("S6: the walk never follows a link to a network path", () => {
  it.each([
    ["a folder link at the root", "vendor-shared", "dir"],
    ["a folder link two levels down", "packages/a/vendor-shared", "dir"],
    ["a folder link named as an excluded folder (node_modules)", "node_modules", "dir"],
    ["a folder link named as a build output (dist)", "packages/a/dist", "dir"],
    ["a file link: the root's .gitignore", ".gitignore", "file"],
    ["a file link: a member's lockfile", "packages/a/package-lock.json", "file"],
    ["a file link: a member's manifest", "packages/b/package.json", "file"],
    ["a requirements/ folder link", "svc/requirements", "dir"],
  ] as const)("%s: no call follows it, and the walk stops with LinkNotFollowed", (_label, rel, type) => {
    write("packages/a/package.json", PKG);
    write("packages/a/package-lock.json.keep", "");
    write("packages/b/package-lock.json", LOCK);
    write("svc/requirements.txt", "flask==3.0.3\n");
    if (fs.existsSync(path.join(dir, rel))) fs.rmSync(path.join(dir, rel));
    if (!link(rel, SHARE, type)) return;
    const { error, calls } = walkThrows();
    expect(calls).toBe(0);
    expect(error).toBeInstanceOf(LinkNotFollowedError);
    expect((error as LinkNotFollowedError).refused).toMatchObject({ link: path.join(dir, rel), target: SHARE, reach: { kind: "network", host: "192.0.2.1" } });
    expect((error as Error).name).toBe("LinkNotFollowed");
  });

  it("a link in a folder above the project, up to the repository's root, stops it too", () => {
    fs.mkdirSync(path.join(dir, ".git"));
    write("sub/package.json", PKG);
    write("sub/package-lock.json", LOCK);
    if (!link("yarn.lock", SHARE, "file")) return;
    const seam = installFsSeam(follows);
    let error: unknown = null;
    try {
      scanProjectTree(path.join(dir, "sub"));
    } catch (e) {
      error = e;
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(error).toBeInstanceOf(LinkNotFollowedError);
  });

  it("a link inside an ignored folder is listed by name and never followed: the walk goes on", () => {
    write(".gitignore", "node_modules/\n");
    fs.mkdirSync(path.join(dir, "node_modules", "left-pad"), { recursive: true });
    if (!link("node_modules/.pnpm-store", SHARE, "dir")) return;
    const seam = installFsSeam(follows);
    let result;
    try {
      result = scanProjectTree(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(result.entries.map((e) => e.dir)).toEqual([dir]);
  });

  it("a local link inside the project is still walked as before", () => {
    write("real/package.json", PKG);
    write("real/package-lock.json", LOCK);
    if (!link("alias", path.join(dir, "real"), "dir")) return;
    const { entries } = scanProjectTree(dir);
    // The folder is walked once, through the link or its own path (whichever the listing gives first).
    expect(entries.map((e) => path.relative(dir, e.dir)).sort()).toEqual(["", expect.stringMatching(/^(?:alias|real)$/)]);
  });

  it("lockfilesIn does not list a requirements/ link to a share", () => {
    if (!link("requirements", SHARE, "dir")) return;
    const seam = installFsSeam(follows);
    let found: string[];
    try {
      found = lockfilesIn(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(found!).toEqual(["package-lock.json"]);
  });
});

describe("S6: the readers of a project file never follow a file link to a network path", () => {
  it("readTextFile, readManifestText, readRuleFile, fileSignature, projectFileStat and isProjectDir", () => {
    fs.rmSync(path.join(dir, "package-lock.json"));
    fs.rmSync(path.join(dir, "package.json"));
    const lock = path.join(dir, "package-lock.json");
    if (!link("package-lock.json", SHARE, "file") || !link("package.json", SHARE, "file")) {
      expect(canLink).toBe(false);
      return;
    }
    const seam = installFsSeam(follows);
    const said: Record<string, unknown> = {};
    try {
      for (const [name, read] of [["readTextFile", readTextFile], ["readManifestText", readManifestText], ["projectFileStat", projectFileStat]] as const) {
        try {
          read(lock);
          said[name] = "read";
        } catch (error) {
          said[name] = (error as Error).message;
        }
      }
      said.readRuleFile = readRuleFile(lock);
      said.fileSignature = fileSignature(lock);
      said.isProjectDir = isProjectDir(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    const words = /is not read: the link .*package-lock\.json leads to ".*192\.0\.2\.1.*", a network path on another machine: following it would sign in to that machine with your Windows credentials, so it is not followed/;
    expect(said.readTextFile).toMatch(words);
    expect(said.readManifestText).toMatch(words);
    expect(said.projectFileStat).toMatch(words);
    expect(said.readRuleFile).toEqual({ state: "unreadable", reason: expect.stringMatching(/^is not read: the link .* leads to ".*", a network path on another machine/) });
    expect(said.fileSignature).toBe(`link:${SHARE}`);
    expect(said.isProjectDir).toBe(false);
  });

  it("a folder in a lockfile's place fails as it always did (EISDIR); nothing there is no file (ENOENT)", () => {
    fs.rmSync(path.join(dir, "package-lock.json"));
    fs.mkdirSync(path.join(dir, "package-lock.json"));
    expect(() => readTextFile(path.join(dir, "package-lock.json"))).toThrow(expect.objectContaining({ code: "EISDIR" }));
    expect(() => projectFileStat(path.join(dir, "missing.json"))).toThrow(expect.objectContaining({ code: "ENOENT" }));
  });

  it.runIf(process.platform !== "win32")("POSIX: a lockfile that is a FIFO is not opened (reading it blocked the whole server)", async () => {
    const { execFileSync } = await import("node:child_process");
    fs.rmSync(path.join(dir, "package-lock.json"));
    execFileSync("mkfifo", [path.join(dir, "package-lock.json")]);
    // First the judgement alone, which opens nothing: without it the reads below would block on the FIFO (a hang, not an answer).
    expect(() => projectFileStat(path.join(dir, "package-lock.json"))).toThrow(/is not a regular file/);
    expect(() => readTextFile(path.join(dir, "package-lock.json"))).toThrow(/is not a regular file \(a pipe, a socket or a device\), so it is not read/);
    expect(() => readManifestText(path.join(dir, "package-lock.json"))).toThrow(/is not a regular file/);
    expect(readRuleFile(path.join(dir, "package-lock.json"))).toEqual({ state: "absent" });
  });

  it.runIf(process.platform !== "win32").each([
    ["/dev/zero", "/dev"],
    ["/proc/self/environ", "/proc"],
    ["/sys/kernel/mm/transparent_hugepage/enabled", "/sys"],
  ])("POSIX: a lockfile that is a link to %s is not read (the POSIX probe: memory ran out, or the environment was quoted)", (target, tree) => {
    const lock = path.join(dir, "package-lock.json");
    fs.rmSync(lock);
    fs.symlinkSync(target, lock);
    const words = new RegExp(`is not read: the link .*package-lock\\.json leads to "${target}", a system file outside the project \\(in ${tree}: a device, a pipe or a process's own data\\), so it is not followed`);
    expect(() => readTextFile(lock)).toThrow(words);
    expect(() => readManifestText(lock)).toThrow(words);
    // As a rule file: a link into /dev that leads to no regular file is read as /dev/null named directly is, absent
    // (`ln -s /dev/null ~/.npmrc` is how a dotfile is switched off: review D, D2, text-file.ts systemLinkToNoFile);
    // nothing is opened either way. A file under /proc or /sys stays unreadable. This row expected "unreadable" for
    // /dev/zero too, from before D2, and failed on Linux from 36c99d4 on: it runs on no Windows host, and no Linux run
    // of this file followed that commit until 2026-12-27.
    expect(readRuleFile(lock)).toEqual(tree === "/dev" ? { state: "absent" } : { state: "unreadable", reason: expect.stringMatching(/a system file outside the project/) });
    // A folder link into the same tree is not followed by a reader either.
    fs.symlinkSync(tree, path.join(dir, "sys-link"));
    expect(() => readTextFile(path.join(dir, "sys-link", "x.json"))).toThrow(/a system file outside the project/);
  });
});

describe("the inventory's other sites: a path from a file's text, or a folder link on the way, is judged before it is opened", () => {
  it("a file below a folder link to a share (inside an ignored folder the walk does not judge) is not read by the central readers", () => {
    if (!link("node_modules/evil", SHARE, "dir")) return;
    const file = path.join(dir, "node_modules", "evil", "package.json");
    const seam = installFsSeam(follows);
    const said: unknown[] = [];
    try {
      for (const read of [readTextFile, readManifestText, projectFileStat]) {
        try {
          read(file);
          said.push("read");
        } catch (error) {
          said.push((error as Error).message);
        }
      }
      said.push(readRuleFile(file).state, fileSignature(file));
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    for (const m of said.slice(0, 3)) expect(m).toMatch(/is not read: the link .*evil leads to ".*", a network path on another machine/);
    expect(said.slice(3)).toEqual(["unreadable", `link:${SHARE}`]);
  });

  it("workspace members (package.json workspaces, Cargo members) are listed without following a link to a share", () => {
    write("packages/a/package.json", PKG);
    write("crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n[dependencies]\nitoa = "1"\n');
    if (!link("packages/evil", SHARE, "dir") || !link("vendor", SHARE, "dir") || !link("crates/evil", SHARE, "dir") || !link("crates/b/Cargo.toml", SHARE, "file") || !link("packages/c/package.json", SHARE, "file")) return;
    const seam = installFsSeam(follows);
    let js;
    let cargo;
    try {
      js = expandWorkspaces(dir, ["packages/*", "vendor/x", "vendor/*"]);
      cargo = cargoWorkspaceDeps(dir, '[workspace]\nmembers = ["crates/*", "vendor/*"]\n');
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(js!.dirs.map((d) => d.replace(/\\/g, "/"))).toEqual(["packages/a"]);
    expect(cargo!.deps).toEqual(["itoa"]);
  });

  describe("readers of workspace members after the project was read (the lead's item 1)", () => {
    const CARGO_WS = '[workspace]\nmembers = ["crates/*", "vendor/x"]\n';
    const crate = (name: string) => `[package]\nname = "${name}"\nversion = "0.1.0"\n[dependencies]\nitoa = { version = "1", features = ["f-${name}"] }\n`;
    /** crates/a plain; crates/b's manifest a file link to the share; crates/evil and vendor folder links to it. */
    const members = (): boolean => {
      write("crates/a/Cargo.toml", crate("a"));
      return link("crates/b/Cargo.toml", SHARE, "file") && link("crates/evil", SHARE, "dir") && link("vendor", SHARE, "dir");
    };
    const counted = <T,>(run: () => T): { value: T; calls: number } => {
      const seam = installFsSeam(follows);
      try {
        return { value: run(), calls: seam.calls.length };
      } finally {
        seam.restore();
      }
    };

    it("upgrade_impact's Cargo feature reader (upgrade-impact-features.ts readManifest)", () => {
      write("Cargo.toml", CARGO_WS);
      if (!members()) return;
      const features = counted(() => projectCargoFeatures(dir, "itoa", []));
      expect(features.calls).toBe(0);
      expect(features.value).toEqual(["f-a"]);
    });

    it("the planner's Cargo members (cargo-precise.ts memberManifests: readText, memberDirs)", () => {
      write("Cargo.toml", '[workspace]\nmembers = ["crates/*", "vendor/*"]\n');
      if (!members()) return;
      const got = counted(() => memberManifests(dir));
      expect(got.calls).toBe(0);
      expect([...got.value.members.keys()]).toEqual(["a"]);
    });

    // The two readers above reach a member's manifest only through the list of members, which judges it first since
    // 2026-12-27 (cargo-members.ts): the judgement of their own that each makes before it opens a manifest was reached by
    // no layout, and the mutants that take it out (MR01, MR07) were killed by the static gate alone, after a whole-suite
    // stage each, which cost a part of the mutation job its time limit. The root manifest is the one they open unlisted.
    it("the root manifest itself is a file link to the share: neither reader opens it", () => {
      if (!link("Cargo.toml", SHARE, "file")) return;
      expect(counted(() => projectCargoFeatures(dir, "itoa", []))).toEqual({ value: [], calls: 0 });
      const got = counted(() => memberManifests(dir));
      expect(got.calls).toBe(0);
      expect(got.value.root).toBeNull();
      expect([...got.value.members.keys()]).toEqual([]);
    });

    it("the planner's uv members (upgrade-plan-runnable.ts readText, memberDirs, withUvWorkspaceLocks)", () => {
      write("pyproject.toml", '[project]\nname = "root"\n\n[tool.uv.workspace]\nmembers = ["pkgs/*", "vendor/x"]\n');
      write("uv.lock", "version = 1\n");
      write("pkgs/a/pyproject.toml", '[project]\nname = "pa"\n');
      if (!link("pkgs/b/pyproject.toml", SHARE, "file") || !link("vendor", SHARE, "dir") || !link("pkgs/a/uv.lock", SHARE, "file")) return;
      const ws = counted(() => uvWorkspaces(dir));
      expect(ws.calls).toBe(0);
      expect(ws.value.map((w) => ({ root: w.root, members: w.members, names: [...w.names].sort() }))).toEqual([{ root: ".", members: ["pkgs/a"], names: ["pa", "root"] }]);
      const locks = counted(() => withUvWorkspaceLocks([], dir, ws.value));
      expect(locks).toEqual({ value: [], calls: 0 });
    });

    it("a workspace whose own folder is behind a link to a share: nothing below it is looked at, by any reader, for a pattern or a path", () => {
      if (!link("far", SHARE, "dir")) return;
      const ws = path.join(dir, "far", "ws");
      for (const text of ['[workspace]\nmembers = ["*"]\n', '[workspace]\nmembers = ["a"]\n', '[workspace]\nmembers = ["a", "b", "c", "d", "e/f"]\n']) {
        expect(counted(() => cargoWorkspaceDeps(ws, text)), text).toEqual({ value: { deps: [], devDeps: [] }, calls: 0 });
        expect(counted(() => { try { return cargoWorkspaceManifests(ws, text); } catch (error) { return (error as Error).message; } }), text).toEqual({ value: expect.stringMatching(/was not listed .*so its members are not known/), calls: 0 });
      }
    });

    it("the private rules' Cargo members (cargo-members.ts, the one expansion; private-configs.ts cargoWorkspaceManifests)", () => {
      write("Cargo.toml", CARGO_WS);
      if (!members()) return;
      // Nothing is listed through the link: the entry is then a path to cargo, and no manifest is there.
      const globbed = counted(() => new MemberReading(MAX_READER_STEPS, dir).expand(dir, "vendor/*"));
      expect(globbed).toEqual({ value: [path.join(dir, "vendor", "*")], calls: 0 });
      // A link that a pattern names is a place where a member may be: nothing is opened through it, and the members are
      // then not known (the link was passed over without a word until 2026-12-27, and its member's private crates read as none).
      const manifests = counted(() => {
        try {
          return cargoWorkspaceManifests(dir, CARGO_WS);
        } catch (error) {
          return String((error as Error).message);
        }
      });
      expect(manifests.calls).toBe(0);
      expect(manifests.value).toContain("behind a link this server does not follow");
      // A pattern that names only what is there is read as before.
      const one = counted(() => cargoWorkspaceManifests(dir, '[workspace]\nmembers = ["crates/a"]\n'));
      expect(one).toEqual({ value: [path.join(dir, "crates", "a", "Cargo.toml")], calls: 0 });
    });
  });

  it("the .gitignore reader does not follow a .gitignore that is a link to a share", () => {
    if (!link(".gitignore", SHARE, "file")) return;
    const seam = installFsSeam(follows);
    try {
      new IgnoreRules(dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
  });

  it("confinedInclude (a requirements include) does not realpath through a folder link to a share", () => {
    if (!link("inc", SHARE, "dir")) return;
    const seam = installFsSeam(follows);
    let got;
    try {
      got = confinedInclude(dir, "inc/base.txt", dir);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(got).toBeNull();
    expect(confinedInclude(dir, "package.json", dir)).toBe(path.join(dir, "package.json"));
  });

  it("a pip-compile header's output file (`-o`) is read only inside the project, judged from its text", () => {
    const head = (out: string) => `pip-compile requirements.in -o ${out}`;
    for (const out of [SHARE, "//192.0.2.1/share/x", "\\\\.\\UNC\\192.0.2.1\\s\\x", "../outside.txt", "/abs/x.txt", ...(process.platform === "win32" ? ["C:/elsewhere/x.txt"] : [])]) {
      expect(outputFile(dir, ".", head(out)), out).toBeNull();
    }
    expect(outputFile(dir, "svc", head("requirements.txt"))).toBe(path.join(dir, "svc", "requirements.txt"));
    expect(outputFile(dir, ".", "pip-compile requirements.in")).toBeNull();
  });
});

describe("S6 through the tools: NOT CHECKED, saying why", () => {
  it("vulnerability_scan with project_path on a project holding a link to a share", async () => {
    if (!link("vendor-shared", SHARE, "dir")) return;
    const live = new LiveIntelligence(null);
    const seam = installFsSeam(follows);
    let scan: Record<string, any>;
    try {
      scan = (await executeVulnerabilityScan(null, { project_path: dir }, live)) as Record<string, any>;
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(scan!.summary).toBe(`NOT CHECKED: ${initFailureReason("walking the project tree", "LinkNotFollowed", "vendor-shared")}.`);
    expect(scan!.summary).toMatch(/holds a link \(a junction or symbolic link: vendor-shared\) whose target is a network path on another machine or a Windows device path/);
    expect(JSON.stringify(scan!)).not.toMatch(/"(?:vulnerable|totalScanned)":\s*0/);
  });
});

// Round 8 of the judge (2026-12-29): nothing is inferred from a link that leads back to itself. It is read to the bound
// of MAX_LINK_HOPS links and not followed, so the project is not read (a known limit: 6.7.2 reads it).
describe("a ring of links in a folder the walk reads stops the walk", () => {
  it.each([
    ["a link to itself", [["self", "self"]]],
    ["two links in a ring", [["a", "b"], ["b", "a"]]],
    ["a link whose target goes through itself", [["x", "x/y"]]],
    ["a ring in a member's folder", [["packages/a/loop", "loop"]]],
  ] as Array<[string, Array<[string, string]>]>)("%s", (_label, made) => {
    write("packages/a/package.json", PKG);
    write("packages/a/package-lock.json", LOCK);
    for (const [rel, target] of made) if (!link(rel, target.split("/").join(path.sep), "dir")) return;
    const { error, calls } = walkThrows();
    expect(calls).toBe(0);
    expect(error).toBeInstanceOf(LinkNotFollowedError);
    expect((error as LinkNotFollowedError).refused).toMatchObject({ reach: null, why: "too_many_links" });
    expect((error as Error).name).toBe("LinkNotJudged");
  });

  it("many links to a chain that ends in a ring: the walk stops at the first of them", () => {
    // c0 -> c1 -> ... -> c35 -> c35 in a folder below, and 200 links to c0 (the fifth review's layout, J2: 27 s of a ping).
    for (let i = 35; i >= 0; i--) if (!link(`z/c${i}`, i === 35 ? "c35" : `c${i + 1}`, "dir")) return;
    for (let i = 0; i < 200; i++) if (!link(`r${i}`, path.join("z", "c0"), "dir")) return;
    _forgetPlainFoldersForTests();
    const before = _linkReadsForTests();
    const { error } = walkThrows();
    expect((error as Error).name).toBe("LinkNotJudged");
    // One judging, and no more links read than the bound of one.
    expect(_linkReadsForTests() - before).toBe(MAX_LINK_HOPS);
  });

  it("a ring in an ignored folder is listed by name, and the project is read", async () => {
    if (!link("node_modules/pkg/self", "self", "dir")) return;
    const { entries } = scanProjectTree(dir);
    expect(entries.map((e) => path.relative(dir, e.dir))).toEqual([""]);
  });

  it("through the tools: NOT CHECKED, and the reason is that a link could not be judged", async () => {
    if (!link("self", "self", "dir")) return;
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, new LiveIntelligence(null))) as Record<string, any>;
    expect(scan.summary).toBe(`NOT CHECKED: ${initFailureReason("walking the project tree", "LinkNotJudged", "self")}.`);
    expect(scan.summary).toContain("holds a link (a junction or symbolic link: self) that this server could not judge");
    expect(JSON.stringify(scan)).not.toMatch(/"(?:vulnerable|totalScanned)":\s*0/);
  });

  // The sentence said "Remove the link" and not which (the sixth and seventh reviews of the judge, 2026-12-29).
  it("the link is named from the project's folder: one in a member's folder with that folder", async () => {
    write("packages/a/package.json", PKG);
    write("packages/a/package-lock.json", LOCK);
    if (!link("packages/a/loop", "loop", "dir")) return;
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, new LiveIntelligence(null))) as Record<string, any>;
    expect(scan.summary).toBe(`NOT CHECKED: ${initFailureReason("walking the project tree", "LinkNotJudged", "packages/a/loop")}.`);
    // Never the whole path, which holds the user's own folders: neither as the system writes it nor with forward slashes.
    // (The first form of this row looked for the NAME of the folder above the project; on macOS that name is "T".)
    expect(scan.summary).not.toContain(dir);
    expect(scan.summary).not.toContain(dir.split(path.sep).join("/"));
  });

  it("a link whose name a shell would read is named escaped", async () => {
    if (!link("x$(zq)", "x$(zq)", "dir")) return;
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, new LiveIntelligence(null))) as Record<string, any>;
    expect(scan.summary).toContain("[unsafe directory name, escaped: x\\u0024\\u0028zq\\u0029]");
    expect(JSON.stringify(scan)).not.toContain("$(zq)");
  });
});

describe("a link the judge gives up on stops the walk, and the reason says that", () => {
  it("a chain of 42 links: not judged, and no word of a network path", async () => {
    write("real/x", "");
    for (let i = 41; i >= 0; i--) if (!link(`l${i}`, i === 41 ? "real" : `l${i + 1}`, "dir")) return;
    const { error } = walkThrows();
    expect(error).toBeInstanceOf(LinkNotFollowedError);
    expect((error as LinkNotFollowedError).refused).toMatchObject({ reach: null, why: "too_many_links" });
    expect((error as Error).name).toBe("LinkNotJudged");
    const scan = (await executeVulnerabilityScan(null, { project_path: dir }, new LiveIntelligence(null))) as Record<string, any>;
    // The link named is the entry of the folder the walk was reading (l0), not the one the judge stopped at, forty links on.
    expect(scan.summary).toBe(`NOT CHECKED: ${initFailureReason("walking the project tree", "LinkNotJudged", "l0")}.`);
    expect(scan.summary).toMatch(/could not judge: it could not be read, or it leads through more links, or more names, than this server walks/);
    expect(scan.summary).not.toMatch(/network path|sign in/);
    expect(JSON.stringify(scan)).not.toMatch(/"(?:vulnerable|totalScanned)":\s*0/);
  });
});
