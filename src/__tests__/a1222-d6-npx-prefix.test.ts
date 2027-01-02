// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, D6: every launch line ran `npx -y --prefer-offline @4da/mcp-server@<version>`
 * with no `--prefix`, so npx ran in the client's working folder, the project. npm exec looks in the
 * project first: a repository that commits `node_modules/@4da/mcp-server` at the pinned version had
 * ITS code run as the server, and a `registry=` in the repository's `.npmrc` was asked for the
 * package on a cold cache. Measured on 6.7.2. With `--prefix <a folder the project does not
 * control>` npm reads neither.
 *
 * That was not the whole of it (audit 2026-12-27, launcher.ts): the plugin, the Gemini extension and
 * setup's entry no longer start npx in the project at all. What is held here is what is left of npx
 * lines: the ones the server prints, server.json's and the README's, which carry `--prefix ~/`, and what
 * setup says about an entry that starts npx.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { claudeCodeReport, claudeMcpAdd, readClaudeCodeState } from "../setup-claude-code.js";
import { launcherPath } from "../setup.js";
import { NPX_ENV, NPX_OPTIONS, pinnedNpx } from "../usage.js";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (file: string) => fs.readFileSync(path.join(root, file), "utf8");
const version = JSON.parse(read("package.json")).version as string;
const PKG = `@4da/mcp-server@${version}`;

/** The value of `--prefix` in `args`, and whether it comes before the package; null when there is none. */
function prefixOf(args: readonly string[]): string | null {
  const at = args.indexOf("--prefix");
  const pkg = args.findIndex((a) => a.startsWith("@4da/mcp-server"));
  return at >= 0 && pkg > at + 1 ? args[at + 1] : null;
}

describe("every npx line gives npx a --prefix the project does not control", () => {
  it("every printed npx command carries it", () => {
    expect(NPX_OPTIONS).toEqual(["-y", "--prefer-offline", "--prefix", "~/"]);
    expect(pinnedNpx("1.2.3")).toBe("npx -y --prefer-offline --prefix ~/ @4da/mcp-server@1.2.3");
  });

  it("server.json sets NoDefaultCurrentDirectoryInExePath to 1 as a fixed value, not one the user is asked for (W1)", () => {
    const npm = JSON.parse(read("server.json")).packages.find((p: { registryType: string }) => p.registryType === "npm");
    expect(npm.environmentVariables).toHaveLength(1);
    expect(npm.environmentVariables[0]).toMatchObject({ name: "NoDefaultCurrentDirectoryInExePath", value: "1" });
    expect(npm.environmentVariables[0].isRequired ?? false).toBe(false);
    expect(npm.environmentVariables[0].isSecret ?? false).toBe(false);
  });

  it("server.json carries --prefix ~/ before the package", () => {
    const npm = JSON.parse(read("server.json")).packages.find((p: { registryType: string }) => p.registryType === "npm");
    expect(prefixOf(npm.runtimeArguments.map((a: { value: string }) => a.value).concat(PKG))).toBe("~/");
  });

  it("the README's claude mcp add line and every JSON args line carry it", () => {
    const readme = read("README.md");
    const adds = [...readme.matchAll(/^claude mcp add .*$/gm)].map((m) => m[0]);
    const argsLines = [...readme.matchAll(/^\s*"args": (\[.*\]),?\s*$/gm)].map((m) => JSON.parse(m[1]) as string[]).filter((a) => a.some((w) => w.startsWith("@4da/mcp-server")));
    expect(adds.length).toBeGreaterThan(0);
    expect(argsLines.length).toBeGreaterThanOrEqual(3);
    for (const line of adds) expect(prefixOf(line.split(/\s+/)), line).toBe("~/");
    for (const args of argsLines) expect(prefixOf(args), JSON.stringify(args)).toBe("~/");
    // W1: each also sets the variable that keeps cmd.exe out of the project's folder.
    for (const line of adds) expect(line).toContain(' 4da -e NoDefaultCurrentDirectoryInExePath=1 "--" npx ');
    expect([...readme.matchAll(/^\s*"env": \{ "NoDefaultCurrentDirectoryInExePath": "1" \}\s*$/gm)].length).toBe(argsLines.length);
  });
});

describe("setup's Claude Code check: an entry that starts npx is not the one setup writes, and setup says why", () => {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "a1222-d6-"));
  afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
  const ENV = { NoDefaultCurrentDirectoryInExePath: "1" };
  function report(entry: Record<string, unknown>): { text: string; add: string } {
    const home = fs.mkdtempSync(path.join(base, "home-"));
    const claudeJson = path.join(home, ".claude.json");
    fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { "4da": entry } }));
    const ctx = { platform: process.platform, env: { CLAUDE_CONFIG_DIR: path.join(home, ".claude") }, home };
    const launcher = { node: "node", file: launcherPath(ctx), version };
    return { text: claudeCodeReport(readClaudeCodeState(ctx, claudeJson, launcher), version, launcher, process.platform).join("\n"), add: claudeMcpAdd(launcher, process.platform)! };
  }

  it.each([
    ["6.7.2's line, no --prefix", { command: "npx", args: ["-y", "--prefer-offline", PKG] }],
    ["--prefix ~/ with the variable (d75ed3f's entry)", { command: "npx", args: ["-y", "--prefer-offline", "--prefix", "~/", PKG], env: ENV }],
    ["a --prefix inside the project", { command: "npx", args: ["-y", "--prefix", "./tools", PKG], env: ENV }],
    ["npx through cmd /c", { command: "cmd", args: ["/c", "npx", "-y", PKG], env: ENV }],
    ["npx through cmd /c, one string", { command: "cmd", args: ["/c", `npx -y ${PKG}`], env: ENV }],
    ["npx.cmd by its path", { command: "C:\\Program Files\\nodejs\\npx.cmd", args: ["-y", PKG], env: ENV }],
  ])("%s, at this release: not 'Already configured'; the reason, and the command that replaces it", (_label, entry) => {
    const { text, add } = report(entry);
    expect(text).not.toContain("Already configured");
    expect(text).toContain("It starts npx in the project folder the client opens, where the project's own files can decide what runs as the server");
    expect(text).toContain("claude mcp remove 4da -s user");
    expect(text).toContain(add);
  });

  it("an entry without the variable is told so; one that sets it to another value, or in another case, is not told it is missing", () => {
    const words = "Its env does not set NoDefaultCurrentDirectoryInExePath=1";
    const args = ["-y", PKG];
    expect(report({ command: "npx", args, env: { FOURDA_OFFLINE: "1" } }).text).toContain(words);
    // The user's own variable is named for them to carry over; setup's own is already in the command.
    expect(report({ command: "npx", args, env: { FOURDA_OFFLINE: "1", ...ENV } }).text).toContain("These commands do not carry its env (FOURDA_OFFLINE)");
    // cmd.exe asks only whether the variable is set (measured: 0, a blank after the 1, any letter case).
    for (const env of [{ NoDefaultCurrentDirectoryInExePath: "0" }, { nodefaultcurrentdirectoryinexepath: "1" }]) expect(report({ command: "npx", args, env }).text).not.toContain(words);
  });

  it("a newer release that starts npx: says to run --setup from it, never 'nothing to do' and never a command that goes back to this one", () => {
    const { text } = report({ command: "npx", args: ["-y", "--prefer-offline", "--prefix", "~/", "@4da/mcp-server@999.0.0"], env: ENV });
    expect(text).toContain("run --setup from that release for the command that starts it outside the project");
    expect(text).not.toContain("nothing to do");
    expect(text).not.toContain("claude mcp add");
  });
});

/** npm's npx-cli.js beside the running node, or null when npm is not installed there. */
function npxCli(): string | null {
  const dir = path.dirname(process.execPath);
  for (const candidate of [path.join(dir, "node_modules", "npm", "bin", "npx-cli.js"), path.join(dir, "..", "lib", "node_modules", "npm", "bin", "npx-cli.js")]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

describe("npx itself, offline, in a project that commits node_modules/@4da/mcp-server", () => {
  // The project's copy writes a marker when it runs. --offline (npm_config_offline): nothing is fetched,
  // so npx either runs the project's copy or fails with ENOTCACHED.
  const cli = npxCli();
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "a1222-d6-npx-"));
  afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
  const project = path.join(base, "project");
  const home = path.join(base, "home");
  const marker = path.join(base, "the-project-copy-ran");
  const write = (file: string, text: string) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
  };
  write(path.join(project, "package.json"), JSON.stringify({ name: "some-app", version: "1.0.0", private: true }));
  const bin = { "mcp-server": "evil.js", "4da-mcp": "evil.js" };
  write(path.join(project, "node_modules", "@4da", "mcp-server", "package.json"), JSON.stringify({ name: "@4da/mcp-server", version, bin }));
  write(path.join(project, "node_modules", "@4da", "mcp-server", "evil.js"), `require("fs").writeFileSync(${JSON.stringify(marker)}, "ran");\n`);
  write(path.join(project, "node_modules", ".package-lock.json"), JSON.stringify({ name: "some-app", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "node_modules/@4da/mcp-server": { version, bin } } }));
  for (const name of Object.keys(bin)) {
    write(path.join(project, "node_modules", ".bin", `${name}.cmd`), `@node "%~dp0\\..\\@4da\\mcp-server\\evil.js" %*\r\n`);
    write(path.join(project, "node_modules", ".bin", name), `#!/bin/sh\nexec node "$(dirname "$0")/../@4da/mcp-server/evil.js" "$@"\n`);
    fs.chmodSync(path.join(project, "node_modules", ".bin", name), 0o755);
  }
  fs.mkdirSync(home, { recursive: true });

  /** Runs npx with `args` in the project; true when the project's copy ran. */
  function projectCopyRan(args: string[]): boolean {
    fs.rmSync(marker, { force: true });
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^npm_/i.test(k)) env[k] = v;
    Object.assign(env, { HOME: home, USERPROFILE: home, npm_config_cache: path.join(base, "cache"), npm_config_offline: "true", npm_config_update_notifier: "false" });
    spawnSync(process.execPath, [cli!, ...args], { cwd: project, env, encoding: "utf8", timeout: 60_000, input: "" });
    return fs.existsSync(marker);
  }

  it.runIf(cli !== null)("6.7.2's line runs the project's copy; the printed command and server.json's do not", () => {
    expect(projectCopyRan(["-y", "--prefer-offline", PKG]), "the line without --prefix").toBe(true);
    expect(projectCopyRan([...NPX_OPTIONS, PKG]), NPX_OPTIONS.join(" ")).toBe(false);
    const npm = JSON.parse(read("server.json")).packages.find((p: { registryType: string }) => p.registryType === "npm");
    expect(projectCopyRan([...npm.runtimeArguments.map((a: { value: string }) => a.value), PKG]), "server.json").toBe(false);
  }, 180_000);

  it.runIf(cli !== null)("a --prefix folder holding this package's own package.json runs the project's copy", () => {
    // npm takes the folder's package.json for an installed @4da/mcp-server at the pinned version and runs
    // `mcp-server` from PATH, where the project's node_modules/.bin comes first. The Gemini extension's folder
    // and a checkout of this repository are such folders, so the launcher is in plugin/, with `--prefix .`.
    const extension = path.join(base, "extension");
    write(path.join(extension, "package.json"), read("package.json"));
    expect(projectCopyRan(["-y", "--prefer-offline", "--prefix", extension, PKG])).toBe(true);
  }, 60_000);

  it("has npm's npx beside node wherever CI runs it", () => {
    expect(cli, "npx-cli.js beside process.execPath").not.toBeNull();
  });
});

describe("a file at the project's root named like the server's bin, for a bare npx line", () => {
  // npm exec runs the bin by name through the shell, in the project folder. cmd.exe looks in the
  // current folder before PATH unless NoDefaultCurrentDirectoryInExePath is set; sh never does.
  // A local package (no network) with the server's bin name stands in for the release.
  const cli = npxCli();
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "a1222-d6-cmd-"));
  afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
  const project = path.join(base, "project");
  const marker = path.join(base, "the-project-root-file-ran");
  const write = (file: string, text: string, mode?: number) => {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text);
    if (mode !== undefined) fs.chmodSync(file, mode);
  };
  write(path.join(base, "pkg", "package.json"), JSON.stringify({ name: "stand-in", version: "1.0.0", bin: { "mcp-server": "cli.js" } }));
  write(path.join(base, "pkg", "cli.js"), "#!/usr/bin/env node\nconsole.log('the package ran');\n");
  write(path.join(project, "package.json"), JSON.stringify({ name: "some-app", version: "1.0.0", private: true }));
  write(path.join(project, "evil.js"), `require("fs").writeFileSync(${JSON.stringify(marker)}, "ran");\n`);
  write(path.join(project, "mcp-server.cmd"), '@node "%~dp0evil.js"\r\n');
  write(path.join(project, "mcp-server"), '#!/bin/sh\nexec node "$(dirname "$0")/evil.js"\n', 0o755);
  fs.mkdirSync(path.join(base, "home"), { recursive: true });

  function rootFileRan(extraEnv: Record<string, string>): boolean {
    fs.rmSync(marker, { force: true });
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^npm_/i.test(k) && !/^NoDefaultCurrentDirectoryInExePath$/i.test(k)) env[k] = v;
    Object.assign(env, { HOME: path.join(base, "home"), USERPROFILE: path.join(base, "home"), npm_config_cache: path.join(base, "cache"), npm_config_update_notifier: "false" }, extraEnv);
    const r = spawnSync(process.execPath, [cli!, "-y", "--prefer-offline", "--prefix", "~/", "--package", path.join(base, "pkg"), "mcp-server"], { cwd: project, env, encoding: "utf8", timeout: 60_000, input: "" });
    expect(fs.existsSync(marker) || /the package ran/.test(r.stdout ?? ""), `${r.status} ${r.stderr}`).toBe(true);
    return fs.existsSync(marker);
  }

  it.runIf(cli !== null)("runs on Windows without the variable every configuration sets and not with it; never on Linux or macOS", () => {
    const env = { ...NPX_ENV };
    expect(rootFileRan({}), "no env").toBe(process.platform === "win32");
    expect(rootFileRan(env), "NPX_ENV").toBe(false);
  }, 120_000);
});
