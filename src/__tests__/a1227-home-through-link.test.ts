// SPDX-License-Identifier: Apache-2.0
/**
 * A folder is the same folder under every name that leads to it (2026-12-27).
 *
 * CI's macOS leg failed on 43c1139: setup, run a second time in the same home folder, refused to write its
 * launcher. On macOS a temp folder is under /var, a link to /private/var. HOME named the home through the link and
 * process.cwd() named where it really is, so by their text the home was not the folder setup ran in: setup took the
 * home for a project, and once the data folder existed (its real path could then be read) found it "inside the
 * project". The first run passed and the second refused. The rules that ask "is this the home folder", "is this
 * inside the project" compare where the folders really are as well as how they are written: in setup
 * (repository-top.ts, setup.ts, setup-node.ts), in the cargo starter (findCargo) and in the launcher's own text.
 */
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { launcherSource } from "../launcher.js";
import { CARGO_HOME_IN_PROJECT, CARGO_HOME_IS_PROJECT, CARGO_PROJECT_IN_HOME, findCargo } from "../live/cargo-platform.js";
import { homeAtOrBelow, projectPlace, realThroughExisting, repositoryTop, setupProject, type RealPath } from "../repository-top.js";
import { judgeNode, type NodeContext, type NodeFiles } from "../setup-node.js";
import { installLauncher, runSetup, type SetupContext } from "../setup.js";

const P = path.posix;
const W = path.win32;

/** A POSIX disk on which /var is a link to /private/var, holding `folders` (named as they really are). */
function varDisk(folders: string[]): { real: RealPath; exists: (file: string) => boolean } {
  const there = new Set(folders);
  const resolved = (file: string) => (file === "/var" || file.startsWith("/var/") ? `/private${file}` : file);
  return { real: (file) => (there.has(resolved(file)) ? resolved(file) : null), exists: (file) => there.has(resolved(file)) };
}

describe("the home folder, by its text or by where it really is", () => {
  const disk = varDisk(["/private", "/private/var", "/private/var/x", "/private/var/x/home", "/private/var/x/home/work", "/private/var/x/home/work/app", "/private/var/x/home/.git", "/elsewhere"]);
  const HOME = "/var/x/home";
  const REAL = "/private/var/x/home";

  it("written the same way, nothing is asked of the disk", () => {
    const never: RealPath = () => {
      throw new Error("asked");
    };
    expect(homeAtOrBelow(HOME, HOME, P, never)).toBe(true);
    expect(homeAtOrBelow("/var/x", HOME, P, never)).toBe(true);
  });

  it("HOME through a link and the folder as process.cwd() names it are one folder", () => {
    expect(homeAtOrBelow(REAL, HOME, P)).toBe(false); // by text alone they are two
    expect(homeAtOrBelow(REAL, HOME, P, disk.real)).toBe(true);
    expect(homeAtOrBelow("/private/var/x", HOME, P, disk.real)).toBe(true); // a folder above the home
    expect(homeAtOrBelow(HOME, REAL, P, disk.real)).toBe(true); // the other way round
  });

  it("a folder below the home, and one elsewhere, are not the home", () => {
    expect(homeAtOrBelow(`${REAL}/work`, HOME, P, disk.real)).toBe(false);
    expect(homeAtOrBelow("/elsewhere", HOME, P, disk.real)).toBe(false);
    // What cannot be resolved is compared as it is written.
    expect(homeAtOrBelow("/gone/home/sub", "/gone/home", P, disk.real)).toBe(false);
    expect(homeAtOrBelow("/gone", "/gone/home", P, disk.real)).toBe(true);
  });

  it("setup run in such a home is run in no project", () => {
    expect(setupProject(REAL, P, HOME, disk.exists, disk.real)).toBeNull();
    expect(setupProject(REAL, P, HOME, disk.exists)).toBe(REAL); // by text alone the home was a project
    expect(setupProject(undefined, P, HOME, disk.exists, disk.real)).toBeNull();
  });

  it("a home kept in git is not the repository of a project below it", () => {
    expect(repositoryTop(`${REAL}/work/app`, P, HOME, disk.exists, disk.real)).toBe(`${REAL}/work/app`);
    expect(setupProject(`${REAL}/work/app`, P, HOME, disk.exists, disk.real)).toBe(`${REAL}/work/app`);
    expect(repositoryTop(`${REAL}/work/app`, P, HOME, disk.exists)).toBe(REAL); // by text alone the walk went through the home
  });
});

describe("where a folder really is, when not all of it is there yet", () => {
  const disk = varDisk(["/private", "/private/var", "/private/var/x", "/private/var/x/proj"]);

  it("is resolved through the deepest folder that exists", () => {
    expect(realThroughExisting("/var/x/proj", P, disk.real)).toBe("/private/var/x/proj");
    expect(realThroughExisting("/var/x/proj/data/4da-mcp", P, disk.real)).toBe("/private/var/x/proj/data/4da-mcp");
    expect(realThroughExisting("/var/x/proj/a/b/c", P, disk.real)).toBe("/private/var/x/proj/a/b/c");
  });

  it("is null when nothing of it resolves", () => {
    expect(realThroughExisting("/nowhere/at/all", P, () => null)).toBeNull();
    expect(realThroughExisting("C:\\gone\\x", W, () => null)).toBeNull();
  });
});

describe("a place inside the project setup is run in, under any name", () => {
  const disk = varDisk(["/private", "/private/var", "/private/var/x", "/private/var/x/proj", "/tools"]);

  it("a data folder written through a link, before it is made", () => {
    const said = "it is inside /private/var/x/proj, the project setup is run in";
    expect(projectPlace("/var/x/proj/data", "/private/var/x/proj", P, disk.real)).toBe(said);
    expect(projectPlace("/var/x/proj/data", "/private/var/x/proj", P)).toBeNull(); // by text alone it was outside
    expect(projectPlace("/var/x/proj-tools/data", "/private/var/x/proj", P, disk.real)).toBeNull();
    expect(projectPlace("/tools/data", "/private/var/x/proj", P, disk.real)).toBeNull();
    expect(projectPlace("/var/x/proj/data", null, P, disk.real)).toBeNull();
  });

  it("on Windows: the project opened through a junction, and a folder that leads into node_modules", () => {
    const links: Record<string, string> = { "D:\\link\\proj": "C:\\work\\proj", "C:\\tools\\n": "C:\\work\\proj\\node_modules\\n" };
    const real: RealPath = (file) => links[file] ?? (/^C:\\(work(\\proj(\\data)?)?|tools)?$/.test(file) ? file : null);
    expect(projectPlace("C:\\work\\proj\\data", "D:\\link\\proj", W, real)).toBe("it is inside D:\\link\\proj, the project setup is run in");
    expect(projectPlace("C:\\work\\proj\\data", "D:\\link\\proj", W)).toBeNull();
    expect(projectPlace("C:\\tools\\n", null, W, real)).toBe("it is in a node_modules folder, which a project brings along");
    expect(projectPlace("C:\\tools\\n", null, W)).toBeNull();
    expect(projectPlace("C:\\tools", "D:\\link\\proj", W, real)).toBeNull();
  });
});

describe("the node.exe setup names on Windows", () => {
  const NODE_IN_PROJECT = "C:\\work\\proj\\node.exe";
  const files = (list: string[], links: Record<string, string>): NodeFiles => ({
    exists: (f) => list.includes(f),
    isFile: (f) => list.includes(f),
    realPath: (f) => links[f] ?? (list.includes(f) || list.some((x) => x.startsWith(`${f}\\`)) ? f : null),
  });
  const why = (file: string, ctx: NodeContext) => {
    const v = judgeNode(file, ctx);
    return v.state === "ok" ? "ok" : `${v.state}: ${v.why}`;
  };

  it("one in the project is refused when setup was started through a junction to the project", () => {
    const ctx: NodeContext = { platform: "win32", home: "C:\\Users\\u", cwd: "D:\\link\\proj", execPath: NODE_IN_PROJECT, files: files([NODE_IN_PROJECT], { "D:\\link\\proj": "C:\\work\\proj" }) };
    expect(why(NODE_IN_PROJECT, ctx)).toBe("refused: it is inside D:\\link\\proj, the project setup is run in");
  });

  it("one in the home folder is the user's own when the home is reached through a junction, also a home kept in git", () => {
    const node = "C:\\real\\home\\node.exe";
    const ctx: NodeContext = { platform: "win32", home: "H:\\home", cwd: "C:\\real\\home\\sub", execPath: node, files: files([node, "C:\\real\\home\\.git", "C:\\real\\home\\sub\\x"], { "H:\\home": "C:\\real\\home" }) };
    expect(why(node, ctx)).toBe("ok");
    // Without the junction the same layout: still the home's own.
    expect(why(node, { ...ctx, home: "C:\\real\\home" })).toBe("ok");
    // And a folder that is not the home, around the one setup runs in, is still refused.
    const around = "C:\\real\\other\\node.exe";
    expect(why(around, { ...ctx, cwd: "C:\\real\\other\\sub", execPath: around, files: files([around, "C:\\real\\other\\sub\\x"], { "H:\\home": "C:\\real\\home" }) })).toContain("a folder around the one setup is run in");
  });
});

// With real links. A junction stands in for the link on Windows, where process.cwd() keeps the name it was given:
// the rules are the same, and the names are passed in by hand.
describe("on this disk", () => {
  let base: string;
  let home: string; // where the home really is
  let link: string; // the name HOME gives it
  beforeEach(() => {
    base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-linkhome-")));
    home = path.join(base, "real home");
    link = path.join(base, "home");
    fs.mkdirSync(path.join(home, ".cursor"), { recursive: true });
    fs.symlinkSync(home, link, "junction");
  });
  afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

  it("setup run twice in a home reached through a link writes its launcher both times", () => {
    const ctx: SetupContext = { platform: process.platform, env: { APPDATA: path.join(link, "Roaming"), XDG_CONFIG_HOME: path.join(link, ".config"), FOURDA_MCP_HOME: path.join(link, "4da-mcp") }, home: link, cwd: home };
    const first = runSetup({ version: "9.8.7" }, ctx, () => {});
    expect(first.launcher).toMatchObject({ ok: true, change: "created" });
    const second = runSetup({ version: "9.8.7" }, ctx, () => {});
    expect(second.launcher).toMatchObject({ ok: true, change: "current" });
    expect([first.exitCode, second.exitCode]).toEqual([0, 0]);
  });

  it("a data folder written through a link into the project setup is run in is refused before it is made", () => {
    const project = path.join(base, "real project");
    fs.mkdirSync(path.join(project, ".git"), { recursive: true });
    const through = path.join(base, "project");
    fs.symlinkSync(project, through, "junction");
    const ctx: SetupContext = { platform: process.platform, env: { FOURDA_MCP_HOME: path.join(through, "data") }, home: link, cwd: project };
    expect(installLauncher(ctx, "9.8.7", false)).toMatchObject({ ok: false, reason: expect.stringContaining("the project setup is run in") });
    expect(fs.existsSync(path.join(project, "data"))).toBe(false);
  });

  it("cargo below a home kept in git is taken for a repository in it, whichever name the home has, and none for a folder with none of its own", () => {
    const NAME = process.platform === "win32" ? "cargo.exe" : "cargo";
    const bin = path.join(home, ".cargo", "bin");
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, NAME), "#!/bin/sh\n", { mode: 0o755 });
    fs.mkdirSync(path.join(home, ".git"));
    const project = path.join(home, "work", "app");
    fs.mkdirSync(project, { recursive: true });
    const env = { HOME: link, USERPROFILE: link, PATH: bin };
    const both = () => [findCargo(project, env), findCargo(path.join(link, "work", "app"), { ...env, HOME: home, USERPROFILE: home })];
    // The home may be the repository there (the lead's decision on review E1 of 2026-12-27; until then cargo was taken).
    expect(both()).toEqual([{ why: CARGO_PROJECT_IN_HOME }, { why: CARGO_PROJECT_IN_HOME }]);
    fs.mkdirSync(path.join(project, ".git"));
    for (const got of both()) expect(got).toHaveProperty("file", path.join(bin, NAME));
  });

  it("no cargo for a server started in the home folder itself, or above it, whichever name the two have: the home may be the repository (review E1)", () => {
    const NAME = process.platform === "win32" ? "cargo.exe" : "cargo";
    const bin = path.join(home, ".cargo", "bin");
    fs.mkdirSync(bin, { recursive: true });
    fs.writeFileSync(path.join(bin, NAME), "#!/bin/sh\n", { mode: 0o755 });
    for (const [started, named] of [[home, home], [link, link], [home, link], [link, home], [base, home]]) {
      const env = { HOME: named, USERPROFILE: named, PATH: bin };
      expect(findCargo(started, env), `${started} with the home as ${named}`).toEqual({ why: started === base ? CARGO_HOME_IN_PROJECT : CARGO_HOME_IS_PROJECT });
    }
    // For a project below the home it is, and a PATH folder inside it is passed over.
    const project = path.join(home, "work", "app");
    const planted = path.join(project, "tools");
    fs.mkdirSync(planted, { recursive: true });
    fs.mkdirSync(path.join(project, ".git"));
    fs.writeFileSync(path.join(planted, NAME), "#!/bin/sh\n", { mode: 0o755 });
    expect(findCargo(project, { HOME: home, USERPROFILE: home, PATH: planted })).toHaveProperty("why");
    expect(findCargo(project, { HOME: home, USERPROFILE: home, PATH: [planted, bin].join(path.delimiter) })).toHaveProperty("file", path.join(bin, NAME));
  });

  it("the launcher: npx below a home kept in git is found from a project in it", () => {
    const WINDOWS = process.platform === "win32";
    const bin = path.join(home, ".versions", "bin");
    const marker = path.join(base, "npx-ran");
    fs.mkdirSync(bin, { recursive: true });
    if (WINDOWS) fs.writeFileSync(path.join(bin, "npx.cmd"), `@echo ran> "${marker}"\r\n`);
    else fs.writeFileSync(path.join(bin, "npx"), `#!/bin/sh\necho ran > "${marker}"\n`, { mode: 0o755 });
    fs.mkdirSync(path.join(home, ".git"));
    const project = path.join(home, "work", "app");
    fs.mkdirSync(project, { recursive: true });
    const file = path.join(base, "data", "launch.mjs");
    fs.mkdirSync(path.dirname(file));
    fs.writeFileSync(file, launcherSource("9.8.7"));
    const system = WINDOWS ? [path.join(process.env.SystemRoot ?? "C:\\Windows", "System32")] : ["/usr/bin", "/bin"];
    const env: NodeJS.ProcessEnv = { HOME: link, USERPROFILE: link, PATH: [bin, path.dirname(process.execPath), ...system].join(path.delimiter) };
    if (WINDOWS) Object.assign(env, { SystemRoot: process.env.SystemRoot, ComSpec: process.env.ComSpec, PATHEXT: process.env.PATHEXT });
    // The client starts the launcher in the project; process.cwd() there is the folder as it really is.
    const r = spawnSync(process.execPath, [file], { cwd: project, env, encoding: "utf8", timeout: 60_000 });
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(fs.existsSync(marker)).toBe(true);
  });
});
