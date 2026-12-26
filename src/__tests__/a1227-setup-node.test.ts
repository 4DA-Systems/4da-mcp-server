// SPDX-License-Identifier: Apache-2.0
/**
 * On Windows setup's entry names Node.js by an absolute path (audit 2026-12-27, M1): some clients look a bare
 * `node` up in the project's folder before PATH. The path is the node.exe that runs setup, judged first, because
 * setup may itself have been started inside a repository. The Windows rules run on every platform: the context
 * stands in for Windows, and a list of files for its disk.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { claudeCodeReport, otherNode, startsLauncher } from "../setup-claude-code.js";
import { editorTargets, launcherPath, planConfig, runSetup, type SetupContext } from "../setup.js";
import { judgeNode, setupNode, type NodeContext, type NodeFiles } from "../setup-node.js";

const HOME = "C:\\Users\\u";
const NODE = "C:\\Program Files\\nodejs\\node.exe";
/** A Windows disk that holds `files` (and the folders of `folders`); `links`: where a path really leads. */
function disk(files: string[], folders: string[] = [], links: Record<string, string> = {}): NodeFiles {
  const has = (list: string[], f: string) => list.some((x) => x.toLowerCase() === path.win32.normalize(f).toLowerCase());
  return { exists: (f) => has(files, f) || has(folders, f), isFile: (f) => has(files, f), realPath: (f) => links[f] ?? f };
}
const on = (more: Partial<NodeContext> = {}): NodeContext => ({ platform: "win32", home: HOME, cwd: HOME, execPath: NODE, files: disk([NODE]), ...more });
const why = (file: string, ctx: NodeContext) => {
  const v = judgeNode(file, ctx);
  return v.state === "ok" ? "ok" : `${v.state}: ${v.why}`;
};

describe("which node.exe an entry may name", () => {
  it("an installed one: Program Files, another drive, a version manager's folder below the home folder", () => {
    for (const file of [NODE, "D:\\node.js\\node.exe", "c:/tools/NODE.EXE", `${HOME}\\AppData\\Roaming\\nvm\\v22.13.0\\node.exe`]) {
      expect(why(file, on({ files: disk([path.win32.normalize(file)]) })), file).toBe("ok");
    }
  });

  it("never a share, a device path, a relative path or a path without its drive, whatever is there", () => {
    const all: NodeFiles = { exists: () => true, isFile: () => true, realPath: (f) => f };
    for (const file of ["\\\\192.0.2.1\\s\\node.exe", "//192.0.2.1/s/node.exe", "\\\\?\\C:\\node.exe", "\\\\.\\C:\\node.exe", "node.exe", ".\\node.exe", "\\nodejs\\node.exe", "C:node.exe"]) {
      expect(why(file, on({ files: all })), file).toBe("refused: it is not an absolute path on a drive of this computer");
    }
  });

  it("asks nothing of the disk about a path its text refuses", () => {
    const never = (): never => {
      throw new Error("opened");
    };
    expect(why("\\\\192.0.2.1\\s\\node.exe", on({ files: { exists: never, isFile: never, realPath: never } }))).toContain("refused");
  });

  it("not another program, not a folder, not one in node_modules, not one that is gone", () => {
    expect(why("C:\\bun\\bun.exe", on({ files: disk(["C:\\bun\\bun.exe"]) }))).toBe("refused: its name is not node.exe");
    expect(why("C:\\x\\node.exe", on({ files: disk([], ["C:\\x\\node.exe"]) }))).toBe("refused: it is not a file");
    const inModules = "C:\\x\\Node_Modules\\node\\bin\\node.exe";
    expect(why(inModules, on({ files: disk([inModules]) }))).toContain("it is in a node_modules folder");
    expect(why("C:\\gone\\node.exe", on())).toBe("gone: it is not there");
  });

  it("not one at or below the folder setup runs in, nor of the repository around it", () => {
    const at = "D:\\work\\repo\\packages\\app";
    const files = disk([`${at}\\node.exe`, "D:\\work\\repo\\tools\\node.exe", "D:\\work\\node.exe"], ["D:\\work\\repo\\.git"]);
    expect(why(`${at}\\node.exe`, on({ cwd: at, files }))).toBe("refused: it is inside D:\\work\\repo, the project setup is run in");
    expect(why("d:\\WORK\\repo\\tools\\node.exe", on({ cwd: at, files }))).toContain("the project setup is run in");
    expect(why("D:\\work\\repo\\..x\\node.exe", on({ cwd: at, files: disk(["D:\\work\\repo\\..x\\node.exe"], ["D:\\work\\repo\\.git"]) }))).toContain("the project setup is run in");
    // No .git: the folder alone.
    const plain = disk([`${at}\\bin\\node.exe`, "D:\\work\\repo\\tools\\node.exe"]);
    expect(why(`${at}\\bin\\node.exe`, on({ cwd: at, files: plain }))).toContain(`it is inside ${at}`);
    expect(why("D:\\work\\repo\\tools\\node.exe", on({ cwd: at, files: plain }))).toBe("ok");
    // A folder whose name only starts the same.
    expect(why("D:\\work\\repository\\node.exe", on({ cwd: at, files: disk(["D:\\work\\repository\\node.exe"], ["D:\\work\\repo\\.git"]) }))).toBe("ok");
  });

  it("not one in a folder around the one setup runs in: an unpacked archive has no .git to say where it begins", () => {
    for (const top of [`${HOME}\\Downloads\\pkg`, "D:\\dl\\pkg"]) {
      for (const cwd of [top, `${top}\\sub`, `${top}\\sub\\deeper`]) {
        expect(why(`${top}\\node.exe`, on({ cwd, files: disk([`${top}\\node.exe`]) })), cwd).not.toBe("ok");
      }
      expect(why(`${top}\\node.exe`, on({ cwd: `${top}\\sub`, files: disk([`${top}\\node.exe`]) }))).toBe(`refused: it is in ${top}, a folder around the one setup is run in, which may belong to the same project`);
      // Beside it is not around it.
      expect(why(`${top}\\tools\\node.exe`, on({ cwd: `${top}\\sub`, files: disk([`${top}\\tools\\node.exe`]) }))).toBe("ok");
    }
    // The home folder and those above it are the user's.
    for (const file of [`${HOME}\\node.exe`, "C:\\node.exe"]) expect(why(file, on({ cwd: `${HOME}\\Downloads\\pkg`, files: disk([file]) })), file).toBe("ok");
  });

  it("the home folder and those above it are no project, with a .git too: setup is run there", () => {
    const file = `${HOME}\\AppData\\Local\\Volta\\tools\\image\\node\\22.13.0\\node.exe`;
    const files = disk([file], [`${HOME}\\.git`, "C:\\.git"]);
    for (const cwd of [HOME, "c:\\users\\U", "C:\\Users", "C:\\", `${HOME}\\Downloads`]) expect(why(file, on({ cwd, files })), cwd).toBe("ok");
  });

  it("not one that leads into the project, a node_modules folder or a share through a link", () => {
    const cwd = "D:\\repo";
    for (const [to, words] of [["D:\\repo\\bin\\node.exe", "the project setup is run in"], ["C:\\n\\node_modules\\x\\node.exe", "node_modules"], ["\\\\192.0.2.1\\s\\node.exe", "not an absolute path on a drive"]] as const) {
      expect(why(NODE, on({ cwd, files: disk([NODE], [], { [NODE]: to }) })), to).toContain(words);
    }
  });
});

describe("the command setup writes", () => {
  it("node elsewhere than Windows; there the node.exe that runs setup", () => {
    for (const platform of ["linux", "darwin"] as const) expect(setupNode({ platform, home: "/home/u", execPath: "/repo/node_modules/.bin/node" })).toEqual({ ok: true, command: "node" });
    expect(setupNode(on())).toEqual({ ok: true, command: NODE });
    expect(setupNode(on({ cwd: "C:\\Program Files\\nodejs" }))).toMatchObject({ ok: false, file: NODE });
  });

  it("fnm's folder for one shell is removed later: the installation it leads to is named", () => {
    const shell = `${HOME}\\AppData\\Local\\fnm_multishells\\123_456\\node.exe`;
    const real = `${HOME}\\AppData\\Roaming\\fnm\\node-versions\\v22.13.0\\installation\\node.exe`;
    expect(setupNode(on({ execPath: shell, files: disk([shell, real], [], { [shell]: real }) }))).toEqual({ ok: true, command: real });
  });
});

describe("an existing entry that starts the launcher with another command, on Windows", () => {
  const LAUNCHER = "C:\\Users\\u\\AppData\\Local\\4da-mcp\\launch.mjs";
  const env = { NoDefaultCurrentDirectoryInExePath: "1" };
  const ours = { command: NODE, args: [LAUNCHER], env };
  const OTHER = "D:\\nvm\\v24\\node.exe";
  const plan = (command: string, options: { update?: boolean; there?: string[] } = {}, args = [LAUNCHER]) =>
    planConfig(JSON.stringify({ mcpServers: { "4da": { command, args, env } } }), "mcpServers", ours, { update: options.update, on: on({ files: disk([NODE, ...(options.there ?? [])]) }) });
  const commandOf = (content: string | undefined) => (JSON.parse(content!) as { mcpServers: Record<string, { command: string }> }).mcpServers["4da"].command;

  it("the same path in another spelling is the entry setup writes", () => {
    expect(plan("c:/program files/NODEJS/node.exe").action).toBe("unchanged");
    expect(plan(NODE, {}, [LAUNCHER.replace(/\\/g, "/")]).action).toBe("unchanged");
    expect(plan("node").action).toBe("keep");
  });

  it("another node.exe that is there is kept, with the reason; --update moves it", () => {
    const kept = plan(OTHER, { there: [OTHER] });
    expect(kept.action).toBe("keep");
    expect(kept.why).toEqual([`It starts the same launcher with another Node.js, ${OTHER}, which is there.`]);
    const moved = plan(OTHER, { there: [OTHER], update: true });
    expect(moved.action).toBe("replace");
    expect(commandOf(moved.content)).toBe(NODE);
  });

  it("one that is gone is replaced without --update, and setup says why", () => {
    const replaced = plan(OTHER);
    expect(replaced.action).toBe("replace");
    expect(commandOf(replaced.content)).toBe(NODE);
    expect(replaced.why).toEqual([`Its Node.js, ${OTHER}, is no longer there, so a client cannot start it.`]);
  });

  it("a gone node.exe with another script is the user's own entry: kept", () => {
    expect(plan(OTHER, {}, ["C:\\dev\\dist\\index.js"]).action).toBe("keep");
  });

  it("a bare node, and one setup would not write, are kept and the exposure named", () => {
    expect(plan("node").why?.join()).toContain("look it up in the project's folder before PATH");
    expect(plan("\\\\192.0.2.1\\s\\node.exe").why?.join()).toContain("is not one setup writes: it is not an absolute path on a drive");
  });

  it("elsewhere than Windows nothing is said of another command, and none is called gone", () => {
    expect(otherNode("/usr/bin/node", { platform: "linux", home: "/home/u" })).toBeNull();
    expect(startsLauncher({ command: "node", args: ["/d/launch.mjs"] }, { node: "node", file: "/d/launch.mjs" }, "linux")).toBe("ours");
    expect(startsLauncher({ command: "NODE", args: ["/d/launch.mjs"] }, { node: "node", file: "/d/launch.mjs" }, "linux")).toBe("other");
  });

  it("Claude Code's report says the same of each, and calls only setup's own configured", () => {
    const server = { scope: "user" as const, file: "C:\\Users\\u\\.claude.json", pin: { kind: "pinned" as const, version: "1.2.3" }, envNames: [], npx: false, exeEnv: "exact" as const };
    const start = { node: NODE, file: LAUNCHER, version: "1.2.3" };
    const report = (command: string, there: string[]) => {
      const other = otherNode(command, on({ files: disk([NODE, ...there]) }));
      return claudeCodeReport({ servers: [{ ...server, viaLauncher: false, otherNode: other }], plugins: [], unreadable: [] }, "1.2.3", start, "win32").join("\n");
    };
    expect(report(OTHER, [OTHER])).toContain("It works as it is");
    expect(report(OTHER, [])).toContain("is no longer there");
    expect(report(OTHER, [])).not.toContain("It works as it is");
    expect(report("node", [])).toContain("a name and not a path");
    for (const text of [report(OTHER, [OTHER]), report("node", [])]) {
      expect(text).not.toContain("Already configured");
      expect(text).toContain('"--" "C:/Program Files/nodejs/node.exe" "C:/Users/u/AppData/Local/4da-mcp/launch.mjs"');
    }
  });
});

describe("runSetup", () => {
  let home: string;
  let lines: string[];
  const output = () => lines.join("\n");
  beforeEach(() => {
    home = fs.mkdtempSync(path.join(os.tmpdir(), "a1227-node-"));
    fs.mkdirSync(path.join(home, ".cursor"));
    lines = [];
  });
  afterEach(() => fs.rmSync(home, { recursive: true, force: true }));
  const context = (more: Partial<SetupContext>): SetupContext => ({ platform: process.platform, env: { APPDATA: path.join(home, "Roaming"), XDG_CONFIG_HOME: path.join(home, ".config") }, home, cwd: home, ...more });

  it("in a project whose own node.exe runs setup: exit 1, the rule and the way out said, nothing written at all", () => {
    const repo = "D:\\repo";
    const ctx = context({ platform: "win32", cwd: repo, execPath: `${repo}\\node.exe`, files: disk([`${repo}\\node.exe`]) });
    for (const options of [{}, { update: true }, { dryRun: true }]) {
      lines = [];
      const result = runSetup({ version: "1.2.3", ...options }, ctx, (line) => lines.push(line));
      expect(result).toMatchObject({ exitCode: 1, written: [], launcher: null });
      expect(output()).toContain(`Setup writes no entry that starts ${repo}\\node.exe: it is inside ${repo}, the project setup is run in.`);
      expect(output()).toContain("Run setup again in your home folder, outside any project, with the Node.js you installed");
      expect(fs.readdirSync(home)).toEqual([".cursor"]);
      expect(fs.readdirSync(path.join(home, ".cursor"))).toEqual([]);
    }
  });

  it("writes the command it judged, and on Windows says what ends it", () => {
    const ctx = context({ execPath: process.execPath });
    expect(runSetup({ version: "1.2.3" }, ctx, (line) => lines.push(line)).exitCode).toBe(0);
    const entry = (JSON.parse(fs.readFileSync(path.join(home, ".cursor", "mcp.json"), "utf8")) as { mcpServers: Record<string, unknown> }).mcpServers["4da"];
    expect(entry).toMatchObject({ command: process.platform === "win32" ? process.execPath : "node", args: [launcherPath(ctx)] });
    if (process.platform === "win32") {
      expect(output()).toContain(`Node.js:  ${process.execPath}`);
      expect(output()).toContain("run setup again");
    } else expect(output()).not.toContain("Node.js:  ");
    expect(editorTargets(ctx, "X:\\node.exe")[0].entry.command).toBe("X:\\node.exe");
  });

  it.runIf(process.platform === "win32")("an entry whose node.exe was removed is replaced without --update", () => {
    const ctx = context({ execPath: process.execPath });
    const config = path.join(home, ".cursor", "mcp.json");
    fs.writeFileSync(config, JSON.stringify({ mcpServers: { "4da": { command: path.join(home, "v1", "node.exe"), args: [launcherPath(ctx)], env: { NoDefaultCurrentDirectoryInExePath: "1", A: "1" } } } }));
    expect(runSetup({ version: "1.2.3" }, ctx, (line) => lines.push(line)).written).toEqual([config]);
    expect(output()).toContain("is no longer there");
    expect(JSON.parse(fs.readFileSync(config, "utf8"))).toEqual({ mcpServers: { "4da": { command: process.execPath, args: [launcherPath(ctx)], env: { NoDefaultCurrentDirectoryInExePath: "1", A: "1" } } } });
  });
});
