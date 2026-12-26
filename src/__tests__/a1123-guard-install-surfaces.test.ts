// SPDX-License-Identifier: Apache-2.0
/**
 * The npx line of the launcher (what the plugin, the Gemini extension and setup's entry start), and every
 * npx line the server prints or ships, pins the
 * exact version and passes `--prefer-offline` to npx, before the package: a cached pinned version
 * then starts without waiting on the registry. Offline, without it, npx retried the registry for
 * about 72 s before starting a version it already had (past the 30-60 s editors allow); with it,
 * 1.7 s. Placed after the package, the flag goes to the server instead, which refuses it
 * ("unknown argument"), so the order is held too. Measured on 6.4.0 on Windows (npm 10.9.2) and
 * Linux (node:22-alpine, npm 10.9.9) behind a dead proxy.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { parseCliArgs } from "../cli-args.js";
import { launcherSource } from "../launcher.js";
import { editorTargets, launcherPath } from "../setup.js";
import { NPX_OPTIONS } from "../usage.js";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const read = (file: string) => JSON.parse(readFileSync(join(root, file), "utf8"));
const version = read("package.json").version as string;
const ENV = { NoDefaultCurrentDirectoryInExePath: "1" };

describe("npx starts a cached pinned version without the registry", () => {
  it("the Claude Code plugin and the Gemini CLI extension start the launcher in their own folder, and never npx", () => {
    // Audit 2026-12-27: npx started in the project takes the programs it runs from the project (launcher.ts).
    expect(read("plugin/.claude-plugin/plugin.json").mcpServers["4da"]).toEqual({ command: "node", args: ["${CLAUDE_PLUGIN_ROOT}/launch.mjs"], env: ENV });
    // `${/}` is the Gemini CLI's own path separator variable (its extension reference).
    // `cwd` and FOURDA_PROJECT_DIR: Gemini CLI on Windows looks `node` up in the server's working folder before PATH,
    // and that was the project, where a node.exe ran (measured on 0.74.1). It is the plugin folder now, which holds no
    // node.exe and no manifest, and the project comes by the variable (`${workspacePath}`, which Gemini CLI fills with the
    // workspace from 0.11 on; 0.6 to 0.10 gave the home folder there).
    expect(read("gemini-extension.json").mcpServers["4da"]).toEqual({
      command: "node",
      args: ["${extensionPath}${/}plugin${/}launch.mjs"],
      cwd: "${extensionPath}${/}plugin",
      env: { ...ENV, FOURDA_PROJECT_DIR: "${workspacePath}" },
    });
  });

  it("setup starts the launcher in every editor's config", () => {
    const ctx = { platform: "linux" as NodeJS.Platform, env: {}, home: "/home/u" };
    for (const target of editorTargets(ctx)) expect(target.entry, target.name).toMatchObject({ command: "node", args: [launcherPath(ctx)], env: ENV });
  });

  it("the flag is npm's: after the package it would reach the server, which refuses it", () => {
    expect(parseCliArgs(["--prefer-offline"]).ok).toBe(false);
    const command = /^const COMMAND = "(.*)";$/m.exec(launcherSource(version))![1].split(" ");
    expect(command).toEqual(["npx", "-y", "--prefer-offline", "--prefix", ".", "--package", `@4da/mcp-server@${version}`, "mcp-server"]);
    expect(NPX_OPTIONS).toContain("--prefer-offline");
  });
});
