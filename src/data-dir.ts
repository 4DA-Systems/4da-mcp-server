// SPDX-License-Identifier: Apache-2.0
/**
 * The folder every file this server writes goes into: a per-user data directory
 * (`%LOCALAPPDATA%\4da-mcp`, `~/Library/Application Support/4da-mcp`, `$XDG_DATA_HOME/4da-mcp`).
 * FOURDA_MCP_HOME overrides it. One rule for the running process (db.ts `serverDataDir`) and for
 * setup, which writes the launcher there and stands in any platform in its tests. It opens nothing.
 */

import path from "node:path";

export interface DataDirContext {
  platform: NodeJS.Platform;
  env: NodeJS.ProcessEnv;
  home: string;
}

export function dataDirFor(ctx: DataDirContext): string {
  const override = ctx.env.FOURDA_MCP_HOME?.trim();
  if (override) return override;
  const p = ctx.platform === "win32" ? path.win32 : path.posix;
  const base =
    ctx.platform === "win32"
      ? ctx.env.LOCALAPPDATA || p.join(ctx.home, "AppData", "Local")
      : ctx.platform === "darwin"
        ? p.join(ctx.home, "Library", "Application Support")
        : ctx.env.XDG_DATA_HOME || p.join(ctx.home, ".local", "share");
  return p.join(base, "4da-mcp");
}
