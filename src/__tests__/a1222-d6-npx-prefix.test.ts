// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, D6: every launch line ran `npx -y --prefer-offline @4da/mcp-server@<version>`
 * with no `--prefix`, so npx ran in the client's working folder, the project. npm exec looks in the
 * project first: a repository that commits `node_modules/@4da/mcp-server` at the pinned version had
 * ITS code run as the server, and a `registry=` in the repository's `.npmrc` was asked for the
 * package on a cold cache. Measured on 6.7.2 and 6.7.3. With `--prefix <a folder the project does not
 * control>` npm reads neither, and the started server's working folder stays the project (measured on
 * npm 10, 11 and 12, Windows and Linux).
 *
 * The plugin's prefix is `${CLAUDE_PLUGIN_ROOT}`, the Gemini extension's `${extensionPath}` (both
 * substituted by the host in args); setup, the printed commands, server.json and the README use `~/`,
 * which npm resolves to the home folder itself when no shell does.
 */

import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { claudeCodeReport, isHomePrefix, readClaudeCodeState } from "../setup-claude-code.js";
import { CLAUDE_CODE_COMMAND, editorTargets } from "../setup.js";
import { NPX_OPTIONS, pinnedNpx } from "../usage.js";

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

describe("every launch line gives npx a --prefix the project does not control", () => {
  it("the plugin names its own folder, the Gemini extension the home folder; both switch off cmd.exe's look in the project", () => {
    const plugin = JSON.parse(read("plugin/.claude-plugin/plugin.json")).mcpServers["4da"];
    const gemini = JSON.parse(read("gemini-extension.json")).mcpServers["4da"];
    expect(prefixOf(plugin.args)).toBe("${CLAUDE_PLUGIN_ROOT}");
    // Not ${extensionPath}: the extension's folder is this repository, whose package.json is this
    // package at the pinned version; npm takes it as installed and runs `mcp-server` from PATH,
    // where the project's node_modules/.bin comes first (measured).
    expect(prefixOf(gemini.args)).toBe("~/");
    // npm runs the bin by name through cmd.exe in the project folder; cmd looks in the current folder
    // before PATH unless this is set, so a project's mcp-server.cmd ran whatever the prefix (measured).
    for (const entry of [plugin, gemini]) expect(entry.env).toEqual({ NoDefaultCurrentDirectoryInExePath: "1" });
  });

  it("setup writes --prefix ~/ into every editor's entry, on every platform", () => {
    for (const ctx of [
      { platform: "linux" as NodeJS.Platform, env: {}, home: "/home/u" },
      { platform: "darwin" as NodeJS.Platform, env: {}, home: "/Users/u" },
      { platform: "win32" as NodeJS.Platform, env: { APPDATA: "C:\\Users\\u\\AppData\\Roaming" }, home: "C:\\Users\\u" },
    ]) {
      const targets = editorTargets(ctx, version);
      expect(targets.length, ctx.platform).toBeGreaterThan(0);
      for (const t of targets) expect(prefixOf(t.entry.args as string[]), `${ctx.platform} ${t.name}`).toBe("~/");
    }
  });

  it("the printed Claude Code command and every printed npx command carry it", () => {
    expect(NPX_OPTIONS).toEqual(["-y", "--prefer-offline", "--prefix", "~/"]);
    expect(CLAUDE_CODE_COMMAND).toBe(`claude mcp add --scope user 4da -e NoDefaultCurrentDirectoryInExePath=1 -- npx -y --prefer-offline --prefix ~/ ${PKG}`);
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
    for (const line of adds) expect(line).toContain(" 4da -e NoDefaultCurrentDirectoryInExePath=1 -- npx ");
    expect([...readme.matchAll(/^\s*"env": \{ "NoDefaultCurrentDirectoryInExePath": "1" \}\s*$/gm)].length).toBe(argsLines.length);
  });
});

describe("setup's Claude Code check: the new line is current, the old one needs replacing", () => {
  it("isHomePrefix: ~/ as written, or the home folder as a shell expanded it; nothing else", () => {
    expect(isHomePrefix("~/", "/home/u", "linux")).toBe(true);
    expect(isHomePrefix("/home/u/", "/home/u", "linux")).toBe(true);
    expect(isHomePrefix("/home/u", "/home/u", "linux")).toBe(true);
    expect(isHomePrefix("C:\\Users\\u/", "C:\\Users\\u", "win32")).toBe(true);
    expect(isHomePrefix("c:/users/U", "C:\\Users\\u", "win32")).toBe(true);
    expect(isHomePrefix("~\\", "C:\\Users\\u", "win32")).toBe(true);
    for (const [value, home, platform] of [
      ["~\\", "/home/u", "linux"],
      ["/home/other", "/home/u", "linux"],
      ["/home/u/project", "/home/u", "linux"],
      ["~", "/home/u", "linux"],
      ["./~/", "/home/u", "linux"],
      ["home/u", "/home/u", "linux"],
      ["C:\\Users\\u\\repo", "C:\\Users\\u", "win32"],
      ["/home/u", "", "linux"],
    ] as const) {
      expect(isHomePrefix(value, home, platform), `${value} vs ${home}`).toBe(false);
    }
    expect(isHomePrefix(undefined, "/home/u", "linux")).toBe(false);
  });

  const base = fs.mkdtempSync(path.join(os.tmpdir(), "a1222-d6-"));
  afterAll(() => fs.rmSync(base, { recursive: true, force: true }));
  function report(args: string[]): string {
    const home = fs.mkdtempSync(path.join(base, "home-"));
    const claudeJson = path.join(home, ".claude.json");
    fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { "4da": { type: "stdio", command: "npx", args, env: {} } } }));
    const ctx = { platform: process.platform, env: { CLAUDE_CONFIG_DIR: path.join(home, ".claude") }, home };
    return claudeCodeReport(readClaudeCodeState(ctx, claudeJson, version), version).join("\n");
  }

  it("this release without --prefix (6.7.2's line): not 'Already configured'; says why, and prints the line with it", () => {
    const text = report(["-y", "--prefer-offline", PKG]);
    expect(text).not.toContain("Already configured");
    expect(text).toContain("It starts npx with no --prefix, so npx runs in the project Claude Code opens");
    expect(text).toContain(`claude mcp add --scope user 4da -e NoDefaultCurrentDirectoryInExePath=1 -- npx -y --prefer-offline --prefix ~/ ${PKG}`);
  });

  it("this release with --prefix ~/, or with the home folder bash expanded it to: 'Already configured'", () => {
    for (const prefix of ["~/", "HOME/"]) {
      const home = fs.mkdtempSync(path.join(base, "home-"));
      const claudeJson = path.join(home, ".claude.json");
      const value = prefix === "HOME/" ? `${home}/` : prefix;
      fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { "4da": { command: "npx", args: ["-y", "--prefer-offline", "--prefix", value, PKG], env: { NoDefaultCurrentDirectoryInExePath: "1" } } } }));
      const ctx = { platform: process.platform, env: { CLAUDE_CONFIG_DIR: path.join(home, ".claude") }, home };
      const text = claudeCodeReport(readClaudeCodeState(ctx, claudeJson, version), version).join("\n");
      expect(text, value).toContain(`Already configured (user scope, ${claudeJson}): it runs ${PKG}, this release.`);
      expect(text, value).not.toContain("no --prefix");
    }
  });

  it("this release with --prefix ~/ but without NoDefaultCurrentDirectoryInExePath=1 in its env: not 'Already configured', says why (W1)", () => {
    const home = fs.mkdtempSync(path.join(base, "home-"));
    const claudeJson = path.join(home, ".claude.json");
    // "0" is not the setting: cmd.exe skips the current folder only when it is set; the check reads the value setup writes.
    fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { "4da": { command: "npx", args: ["-y", "--prefer-offline", "--prefix", "~/", PKG], env: { FOURDA_OFFLINE: "1", NoDefaultCurrentDirectoryInExePath: "0" } } } }));
    const ctx = { platform: process.platform, env: { CLAUDE_CONFIG_DIR: path.join(home, ".claude") }, home };
    const text = claudeCodeReport(readClaudeCodeState(ctx, claudeJson, version), version).join("\n");
    expect(text).not.toContain("Already configured");
    expect(text).toContain("Its env does not set NoDefaultCurrentDirectoryInExePath=1");
    expect(text).toContain("an mcp-server.cmd committed to the project runs instead of the server");
    expect(text).toContain(`claude mcp add --scope user 4da -e NoDefaultCurrentDirectoryInExePath=1 -- npx -y --prefer-offline --prefix ~/ ${PKG}`);
    // The user's own variable is named for them to carry over; setup's own is already in the command.
    expect(text).toContain("These commands do not carry its env (FOURDA_OFFLINE)");
  });

  it("a --prefix inside the project is not the line setup writes", () => {
    const text = report(["-y", "--prefer-offline", "--prefix", "./tools", PKG]);
    expect(text).not.toContain("Already configured");
    expect(text).not.toContain("no --prefix");
  });

  it("a newer release without --prefix: says to run --setup from it, never the command that would go back to this one", () => {
    const text = report(["-y", "--prefer-offline", "@4da/mcp-server@999.0.0"]);
    expect(text).toContain("run --setup from that release for the command that adds --prefix");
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
  const pluginRoot = path.join(base, "plugin-root");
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
  fs.mkdirSync(pluginRoot, { recursive: true });

  /** Runs npx with `args` in the project; true when the project's copy ran. */
  function projectCopyRan(args: string[]): boolean {
    fs.rmSync(marker, { force: true });
    const env: NodeJS.ProcessEnv = {};
    for (const [k, v] of Object.entries(process.env)) if (!/^npm_/i.test(k)) env[k] = v;
    Object.assign(env, { HOME: home, USERPROFILE: home, npm_config_cache: path.join(base, "cache"), npm_config_offline: "true", npm_config_update_notifier: "false" });
    spawnSync(process.execPath, [cli!, ...args], { cwd: project, env, encoding: "utf8", timeout: 60_000, input: "" });
    return fs.existsSync(marker);
  }

  it.runIf(cli !== null)("6.7.2's line runs the project's copy; setup's line and the plugin's line do not", () => {
    expect(projectCopyRan(["-y", "--prefer-offline", PKG]), "the line without --prefix").toBe(true);
    const setupArgs = editorTargets({ platform: process.platform, env: process.env, home }, version)[0].entry.args as string[];
    expect(projectCopyRan(setupArgs), setupArgs.join(" ")).toBe(false);
    const pluginArgs = (JSON.parse(read("plugin/.claude-plugin/plugin.json")).mcpServers["4da"].args as string[]).map((a) => a.replace("${CLAUDE_PLUGIN_ROOT}", pluginRoot));
    expect(projectCopyRan(pluginArgs), pluginArgs.join(" ")).toBe(false);
    const geminiArgs = JSON.parse(read("gemini-extension.json")).mcpServers["4da"].args as string[];
    expect(projectCopyRan(geminiArgs), geminiArgs.join(" ")).toBe(false);
  }, 180_000);

  it.runIf(cli !== null)("a --prefix folder holding this package's own package.json (a Gemini extension's folder) runs the project's copy", () => {
    // Why the extension does not use ${extensionPath}: npm takes the folder's package.json for an
    // installed @4da/mcp-server at the pinned version and runs `mcp-server` from PATH, where the
    // project's node_modules/.bin comes first.
    const extension = path.join(base, "extension");
    write(path.join(extension, "package.json"), read("package.json"));
    expect(projectCopyRan(["-y", "--prefer-offline", "--prefix", extension, PKG])).toBe(true);
  }, 60_000);

  it("has npm's npx beside node wherever CI runs it", () => {
    expect(cli, "npx-cli.js beside process.execPath").not.toBeNull();
  });
});

describe("a file at the project's root named like the server's bin", () => {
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

  it.runIf(cli !== null)("runs on Windows without the plugin's env and not with it; never on Linux or macOS", () => {
    const env = JSON.parse(read("plugin/.claude-plugin/plugin.json")).mcpServers["4da"].env as Record<string, string>;
    expect(rootFileRan({}), "no env").toBe(process.platform === "win32");
    expect(rootFileRan(env), "the plugin's env").toBe(false);
  }, 120_000);
});
