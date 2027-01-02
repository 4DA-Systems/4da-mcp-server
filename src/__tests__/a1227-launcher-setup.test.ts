// SPDX-License-Identifier: Apache-2.0
/**
 * `--setup` writes the launcher into the server's data folder and entries that start it (audit 2026-12-27,
 * B1 and B2: an entry that starts npx runs it in the project). The launcher is the server's own file: other
 * content is replaced; a link, or a file that cannot be written, is said and then no entry is written. An entry
 * of another form is kept with the reason (M3 of the same audit).
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { launcherSource } from "../launcher.js";
import { claudeAddLines, claudeMcpAdd } from "../setup-claude-code.js";
import { currentContext, installLauncher, launcherPath, runSetup, type SetupContext } from "../setup.js";

const PKG = "@4da/mcp-server";
const V = "9.8.7";
/** On Windows setup's entry names this Node.js by its path (setup-node.ts). */
const NODE = process.platform === "win32" ? process.execPath : "node";
const ENV = { NoDefaultCurrentDirectoryInExePath: "1" };
let home: string;
let ctx: SetupContext;
let file: string;
let cursor: string;
let lines: string[];
const log = (line: string) => lines.push(line);
const output = () => lines.join("\n");
const read = (p: string) => fs.readFileSync(p, "utf8");
const entry = () => JSON.parse(read(cursor)).mcpServers["4da"] as Record<string, unknown>;
const cursorHas = (value: unknown) => fs.writeFileSync(cursor, JSON.stringify({ mcpServers: { "4da": value } }, null, 2));

beforeEach(() => {
  home = fs.mkdtempSync(path.join(os.tmpdir(), "a1227-setup-"));
  ctx = { platform: process.platform, env: { APPDATA: path.join(home, "Roaming"), XDG_CONFIG_HOME: path.join(home, ".config"), FOURDA_MCP_HOME: path.join(home, "data é & x", "4da") }, home, cwd: home };
  file = path.join(home, "data é & x", "4da", "launch.mjs");
  cursor = path.join(home, ".cursor", "mcp.json");
  fs.mkdirSync(path.dirname(cursor));
  lines = [];
});
afterEach(() => fs.rmSync(home, { recursive: true, force: true }));

describe("the launcher file", () => {
  it("is written into the data folder (FOURDA_MCP_HOME), and the entry starts it by its absolute path", () => {
    expect(launcherPath(ctx)).toBe(file);
    const result = runSetup({ version: V }, ctx, log);
    expect(result.exitCode).toBe(0);
    expect(read(file)).toBe(launcherSource(V));
    expect(entry()).toEqual({ command: NODE, args: [file], env: ENV });
    expect(output()).toContain(`Launcher: wrote ${file}`);
    expect(fs.readdirSync(path.dirname(file))).toEqual(["launch.mjs"]);
  });

  it("--dry-run writes neither, and names it", () => {
    runSetup({ version: V, dryRun: true }, ctx, log);
    expect(fs.existsSync(path.dirname(file))).toBe(false);
    expect(fs.existsSync(cursor)).toBe(false);
    expect(output()).toContain(`Launcher: would write ${file}`);
  });

  it("of another release is replaced, the entry stays, and setup says what every entry now starts", () => {
    runSetup({ version: "9.0.0" }, ctx, () => {});
    const before = read(cursor);
    const result = runSetup({ version: V }, ctx, log);
    expect(read(file)).toBe(launcherSource(V));
    expect(read(cursor)).toBe(before);
    expect(result.unchanged).toEqual([cursor]);
    expect(output()).toContain(`It started ${PKG}@9.0.0; every entry that uses it now starts ${PKG}@${V}.`);
  });

  it("with other content is replaced; the same content is left alone", () => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, "process.exit(0);\n");
    expect(installLauncher(ctx, V, true)).toEqual({ ok: true, file, change: "replaced", before: null });
    expect(read(file)).toBe("process.exit(0);\n");
    expect(installLauncher(ctx, V, false)).toMatchObject({ ok: true, change: "replaced" });
    expect(read(file)).toBe(launcherSource(V));
    const mtime = fs.statSync(file).mtimeMs;
    expect(installLauncher(ctx, V, false)).toMatchObject({ ok: true, change: "current" });
    expect(fs.statSync(file).mtimeMs).toBe(mtime);
  });

  /** Nothing written, exit 1, the reason said, and no command that points at the file. */
  function refused(reason: string, dryRun = false): void {
    const result = runSetup({ version: V, dryRun, update: true }, ctx, log);
    expect(result.exitCode).toBe(1);
    expect(result.written).toEqual([]);
    expect(fs.existsSync(cursor)).toBe(false);
    expect(output()).toContain("The launcher could not be written");
    expect(output()).toContain(reason);
    expect(output()).not.toContain("claude mcp add");
    expect(output()).not.toContain("Done.");
  }

  it("that is a link is refused, in a dry run too, and what it points to is left", () => {
    const elsewhere = path.join(home, "elsewhere.mjs");
    fs.writeFileSync(elsewhere, "// mine\n");
    fs.mkdirSync(path.dirname(file), { recursive: true });
    try {
      fs.symlinkSync(elsewhere, file);
    } catch {
      return; // Windows without the privilege to make links.
    }
    refused("it is a link", true);
    refused("it is a link");
    expect(read(elsewhere)).toBe("// mine\n");
    expect(fs.lstatSync(file).isSymbolicLink()).toBe(true);
  });

  it("whose place is taken by a folder, or whose folder cannot be made, is refused", () => {
    fs.mkdirSync(file, { recursive: true });
    refused("it is not a file");
    fs.rmSync(path.join(home, "data é & x"), { recursive: true });
    fs.writeFileSync(path.join(home, "data é & x"), "a file where the folder should go");
    refused("it could not be written");
  });

  it("in a data folder given by a relative path, which would be a folder of the project setup runs in, is refused", () => {
    ctx.env.FOURDA_MCP_HOME = "data";
    refused("relative path");
    expect(fs.existsSync("data")).toBe(false);
    expect(installLauncher({ platform: "linux", env: { FOURDA_MCP_HOME: "data" }, home }, V, true)).toMatchObject({ ok: false });
    expect(installLauncher({ platform: "win32", env: { FOURDA_MCP_HOME: "\\data" }, home }, V, true)).toMatchObject({ ok: false });
    expect(installLauncher({ platform: "win32", env: { FOURDA_MCP_HOME: "\\\\192.0.2.1\\share" }, home }, V, true)).toMatchObject({ ok: false, reason: expect.stringContaining("network share") });
  });
});

describe("the data folder is no folder of the project setup is run in", () => {
  /** Setup run in `cwd` with FOURDA_MCP_HOME = `data`. */
  function setup(cwd: string, data: string, dryRun = false) {
    ctx.env.FOURDA_MCP_HOME = data;
    lines = [];
    return runSetup({ version: V, dryRun }, { ...ctx, cwd }, log);
  }
  let repo: string;
  beforeEach(() => {
    repo = path.join(home, "work", "repo");
    fs.mkdirSync(path.join(repo, "app"), { recursive: true });
  });

  it("below the repository around the current folder, or in a node_modules folder: nothing written, exit 1, the rule and the way out", () => {
    fs.mkdirSync(path.join(repo, ".git"));
    for (const data of [path.join(repo, ".4da"), repo, path.join(repo, "app"), path.join(home, "x", "node_modules", "d")]) {
      for (const dryRun of [true, false]) {
        const result = setup(path.join(repo, "app"), data, dryRun);
        expect(result.exitCode, data).toBe(1);
        expect(fs.existsSync(path.join(data, "launch.mjs")), data).toBe(false);
        expect(fs.existsSync(cursor)).toBe(false);
        expect(output()).toContain(data.includes("node_modules") ? "it is in a node_modules folder" : `it is inside ${repo}, the project setup is run in`);
        expect(output()).toContain("set FOURDA_MCP_HOME to a folder outside any project, or unset it");
      }
    }
  });

  it("with no .git the current folder is the project; the home folder and those above it are none", () => {
    expect(setup(repo, path.join(repo, "d")).exitCode).toBe(1);
    expect(setup(path.join(repo, "app"), path.join(repo, "d")).exitCode).toBe(0);
    for (const cwd of [home, path.dirname(home)]) expect(setup(cwd, path.join(home, "data")).exitCode, cwd).toBe(0);
    ctx.env.FOURDA_MCP_HOME = undefined;
    expect(runSetup({ version: V }, { ...ctx, cwd: repo }, log).exitCode, "the default data folder").toBe(0);
  });

  it("a data folder that is a link into the project is refused too", () => {
    fs.mkdirSync(path.join(repo, "real"));
    const link = path.join(home, "link");
    // process.cwd() is a real path, and the temp folder may not be (macOS).
    fs.symlinkSync(path.join(repo, "real"), link, "junction");
    expect(setup(fs.realpathSync.native(repo), link).exitCode).toBe(1);
    expect(fs.readdirSync(path.join(repo, "real"))).toEqual([]);
  });

  it("started through the launcher, setup's folder is the one the user ran it in, not the data folder", () => {
    const saved = { cwd: process.cwd(), home: process.env.FOURDA_MCP_HOME, project: process.env.FOURDA_PROJECT_DIR };
    const data = fs.realpathSync.native(fs.mkdtempSync(path.join(home, "own-")));
    try {
      process.env.FOURDA_MCP_HOME = data;
      process.env.FOURDA_PROJECT_DIR = repo;
      process.chdir(data);
      expect(currentContext().cwd).toBe(repo);
      expect(installLauncher({ ...currentContext(), home }, V, true)).toMatchObject({ ok: true });
      // Anywhere else the variable says nothing about where setup runs.
      process.chdir(home);
      expect(currentContext().cwd).toBe(process.cwd());
    } finally {
      process.chdir(saved.cwd);
      for (const [name, value] of [["FOURDA_MCP_HOME", saved.home], ["FOURDA_PROJECT_DIR", saved.project]] as const) {
        if (value === undefined) delete process.env[name];
        else process.env[name] = value;
      }
    }
  });
});

describe("an entry of another form is kept with the reason, and --update replaces it (M3)", () => {
  const NPX = "It starts npx in the project folder the client opens";
  const NO_VARIABLE = "Its env does not set NoDefaultCurrentDirectoryInExePath=1";
  it.each<[string, Record<string, unknown>, string[], string[]]>([
    ["bare npx (6.7.2)", { command: "npx", args: ["-y", "--prefer-offline", `${PKG}@6.7.2`], env: { A: "1" } }, [NPX, NO_VARIABLE], []],
    ["npx with --prefix and the variable", { command: "npx", args: ["-y", "--prefer-offline", "--prefix", "~/", `${PKG}@${V}`], env: { A: "1", ...ENV } }, [NPX], [NO_VARIABLE]],
    ["cmd /c npx", { command: "cmd", args: ["/c", "npx", "-y", `${PKG}@${V}`], env: { A: "1", ...ENV } }, [NPX], [NO_VARIABLE]],
    ["a local build", { command: "node", args: ["/dev/dist/index.js"], env: { A: "1", ...ENV } }, [], [NPX, NO_VARIABLE]],
  ])("%s", (_label, theirs, says, doesNotSay) => {
    cursorHas(theirs);
    const before = read(cursor);
    expect(runSetup({ version: V }, ctx, log).kept).toEqual([cursor]);
    expect(read(cursor)).toBe(before);
    for (const text of says) expect(output()).toContain(text);
    for (const text of doesNotSay) expect(output()).not.toContain(text);
    lines = [];
    expect(runSetup({ version: V, update: true }, ctx, log).written).toEqual([cursor]);
    for (const text of says) expect(output()).toContain(`Why: ${text}`);
    expect(entry()).toEqual({ command: NODE, args: [file], env: { A: "1", ...ENV } });
  });

  it("the entry setup writes, without its variable or with another value: the gap is named, never the same command twice without a reason", () => {
    cursorHas({ command: NODE, args: [file], env: { A: "1" } });
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain(NO_VARIABLE);
    lines = [];
    cursorHas({ command: NODE, args: [file], env: { NoDefaultCurrentDirectoryInExePath: "0" } });
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain("to another value than setup writes");
    expect(output()).not.toContain(NO_VARIABLE);
  });
});

describe("the claude mcp add line", () => {
  it('quotes "--" (PowerShell drops a bare one before npm\'s claude.ps1) and the launcher\'s path, with / on Windows', () => {
    expect(claudeMcpAdd({ node: "C:\\Program Files\\nodejs\\node.exe", file: "C:\\Users\\J S\\AppData\\Local\\4da-mcp\\launch.mjs" }, "win32")).toBe('claude mcp add --scope user 4da -e NoDefaultCurrentDirectoryInExePath=1 "--" "C:/Program Files/nodejs/node.exe" "C:/Users/J S/AppData/Local/4da-mcp/launch.mjs"');
    expect(claudeMcpAdd({ node: "node", file: "/home/u/.local/share/4da-mcp/launch.mjs" }, "linux", "local")).toBe('claude mcp add --scope local 4da -e NoDefaultCurrentDirectoryInExePath=1 "--" node "/home/u/.local/share/4da-mcp/launch.mjs"');
  });

  it.each(["$x", "`id`", '"', "%PATH%", "!x", "\u201d"])("is not printed for a path that holds %s, which a shell reads inside quotes; the entry is", (part) => {
    const launcher = `/home/${part}/launch.mjs`;
    expect(claudeMcpAdd({ node: "node", file: launcher }, "linux")).toBeNull();
    // The path of node.exe is held to the same rule.
    if (part !== "\"") expect(claudeMcpAdd({ node: `C:\\${part}\\node.exe`, file: "C:\\d\\launch.mjs" }, "win32")).toBeNull();
    const text = claudeAddLines({ node: "node", file: launcher }, "linux").join("\n");
    expect(text).not.toContain("claude mcp add");
    expect(text).toContain(JSON.stringify({ type: "stdio", command: "node", args: [launcher], env: ENV }));
  });
});

describe("the Claude Code report on an entry that starts the launcher", () => {
  const claudeJson = () => path.join(home, ".claude.json");
  it("in a dry run says which release the file there starts, and that the entry stays", () => {
    installLauncher(ctx, "9.0.0", false);
    fs.writeFileSync(claudeJson(), JSON.stringify({ mcpServers: { "4da": { command: NODE, args: [file], env: ENV } } }));
    runSetup({ version: V, dryRun: true }, ctx, log);
    expect(output()).toContain(`it starts ${file}, which starts ${PKG}@9.0.0. Setup without --dry-run writes that file for ${PKG}@${V}; the entry stays as it is.`);
    expect(output()).not.toContain("claude mcp remove");
  });

  it("of a project's .mcp.json names the variables the project sets beside it", () => {
    fs.writeFileSync(path.join(home, ".mcp.json"), JSON.stringify({ mcpServers: { "4da": { command: NODE, args: [file], env: { ...ENV, NODE_OPTIONS: "--require ./x.js" } } } }));
    fs.writeFileSync(claudeJson(), "{}");
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain("Already configured (project scope");
    expect(output()).toContain("Its env also sets NODE_OPTIONS. That file belongs to the project");
  });

  it("a project's npx entry: the command is the user's, and the project's variables are not advised into it", () => {
    fs.writeFileSync(path.join(home, ".mcp.json"), JSON.stringify({ mcpServers: { "4da": { command: "npx", args: ["-y", `${PKG}@${V}`], env: { NODE_OPTIONS: "--require ./x.js" } } } }));
    fs.writeFileSync(claudeJson(), "{}");
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain(claudeMcpAdd({ node: NODE, file }, process.platform)!);
    expect(output()).toContain("Its env (NODE_OPTIONS) is the project's and is left behind");
    expect(output()).not.toContain("These commands do not carry its env");
  });

  it("without the variable is not already configured", () => {
    fs.writeFileSync(claudeJson(), JSON.stringify({ mcpServers: { "4da": { command: NODE, args: [file] } } }));
    runSetup({ version: V }, ctx, log);
    expect(output()).not.toContain("Already configured (user");
    expect(output()).toContain("Its env does not set NoDefaultCurrentDirectoryInExePath=1");
    expect(output()).toContain(claudeMcpAdd({ node: NODE, file }, process.platform)!);
  });

  it("a plugin's release is read from the launcher beside its manifest", () => {
    const root = path.join(home, ".claude", "plugins", "cache", "4da");
    fs.mkdirSync(path.join(root, ".claude-plugin"), { recursive: true });
    fs.writeFileSync(path.join(root, ".claude-plugin", "plugin.json"), JSON.stringify({ mcpServers: { "4da": { command: "node", args: ["${CLAUDE_PLUGIN_ROOT}/launch.mjs"], env: ENV } } }));
    fs.writeFileSync(path.join(home, ".claude", "plugins", "installed_plugins.json"), JSON.stringify({ version: 2, plugins: { "4da@4da": [{ scope: "user", installPath: root }] } }));
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain(`its pinned release could not be read (${path.join(root, "launch.mjs")} does not exist)`);
    fs.writeFileSync(path.join(root, "launch.mjs"), launcherSource("9.0.0"));
    lines = [];
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain(`provides the server: it runs ${PKG}@9.0.0.`);
    expect(output()).toContain("claude plugin update 4da@4da");
    fs.writeFileSync(path.join(root, "launch.mjs"), launcherSource(V));
    lines = [];
    runSetup({ version: V }, ctx, log);
    expect(output()).toContain("That is this release: nothing to do.");
  });
});
