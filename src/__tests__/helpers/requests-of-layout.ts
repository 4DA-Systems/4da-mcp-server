// SPDX-License-Identifier: Apache-2.0
/**
 * The requests this server would make for a project given as text, tool by tool: for the layouts whose lockfiles the
 * real package managers wrote (conformance check of 2026-12-27). `fetch` is replaced, records each request and refuses
 * it, so nothing leaves the process; the home folder and the environment are the layout's own.
 */
import { afterEach, beforeEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { FourDADatabase } from "../../db.js";
import { LiveIntelligence } from "../../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../../live-singleton.js";
import { closeServerCacheDb } from "../../live/cache.js";
import { resetPrivateGuard } from "../../live/private-guard.js";
import { resetRegistryClockCheck } from "../../live/clock-check.js";
import { clearNpmDownloadsMemo } from "../../live/npm-downloads.js";
import { dispatchTool } from "../../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../../project-tree.js";

/** Every variable a package manager's settings are read from: none of this machine's own is seen. */
const TOOL_VARIABLES = /^(?:npm_config_|pnpm_config_|yarn_|bun_config_|pip_|pipenv_|pdm_|uv_|cargo_|goproxy$|goprivate$|gonosumdb$|gonoproxy$|prefix$|virtual_env$|xdg_config|fourda_public_mirrors$|fourda_private_packages$|fourda_offline$)/i;

export interface Layout {
  /** A file's text, or its bytes where the encoding is the point. */
  files: Record<string, string | Buffer>;
  home?: Record<string, string>;
  env?: Record<string, string>;
  /** The folder the server is started in, from the project's own; the project's own when not given. */
  start?: string;
}

export interface Asked {
  /** Every request made, its URL decoded, with its body. */
  sent: string[];
  /** The requests that name `name`, whole. */
  naming(name: string): string[];
  /** What the tools answered, as text. */
  answers: string;
}

let scratch: string;
let sent: string[];
let saved: NodeJS.ProcessEnv;

/** Registers the set-up and clean-up of the test file that calls it. */
export function requestsOfLayouts(): { ask(layout: Layout, ecosystem: "npm" | "PyPI" | "crates.io" | null, names: string[]): Promise<Asked>; folder(): string } {
  beforeEach(() => {
    scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-layout-")));
    sent = [];
    // What one layout made private, or was answered, is remembered for the process: each starts as a new server.
    closeServerCacheDb();
    resetPrivateGuard();
    resetRegistryClockCheck();
    clearNpmDownloadsMemo();
    saved = { ...process.env };
    for (const key of Object.keys(process.env)) if (TOOL_VARIABLES.test(key)) delete process.env[key];
    const home = path.join(scratch, "home");
    fs.mkdirSync(home);
    Object.assign(process.env, { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_HOME: path.join(home, ".config"), XDG_CONFIG_DIRS: path.join(home, "none"), ProgramData: path.join(home, "ProgramData"), PREFIX: path.join(home, "no-prefix"), GOENV: "off", FOURDA_MCP_HOME: path.join(scratch, "4da-mcp"), CARGO_HOME: path.join(home, ".cargo") });
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const body = typeof init?.body === "string" ? init.body : "";
        sent.push(`${decodeURIComponent(String(input))} ${body}`);
        const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "content-type": "application/json" } });
        const url = new URL(String(input));
        if (url.hostname === "api.osv.dev") return json(url.pathname === "/v1/querybatch" ? { results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) } : { vulns: [] });
        return json({ error: "Not found" }, 404);
      }),
    );
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearLiveIntelligence();
    closeServerCacheDb();
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
    try {
      fs.rmSync(scratch, { recursive: true, force: true });
    } catch {
      // Windows: a cache database may still be open; left for the OS temp cleaner.
    }
  });
  const write = (root: string, files: Record<string, string | Buffer>) => {
    for (const [file, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
      fs.writeFileSync(path.join(root, file), text);
    }
  };
  const folder = () => path.join(scratch, "project");
  return {
    folder,
    async ask(layout, ecosystem, names) {
      // One layout a test: what a first one made private or cached would answer for the second.
      if (fs.existsSync(folder())) throw new Error("ask() was already called in this test");
      fs.mkdirSync(folder());
      write(folder(), layout.files);
      write(path.join(scratch, "home"), layout.home ?? {});
      Object.assign(process.env, layout.env ?? {});
      const live = new LiveIntelligence(null);
      const at = path.join(folder(), layout.start ?? ".");
      const { entries, discovery } = scanProjectTree(at);
      live.initFromProjectTree(at, treeResolutionGroups(entries), discovery);
      setLiveIntelligence(live);
      const db = new FourDADatabase(path.join(scratch, "standalone.db"));
      const answers: unknown[] = [];
      try {
        answers.push(await dispatchTool("vulnerability_scan", db, { include_dev: true }));
        if (ecosystem) answers.push(await dispatchTool("dependency_check", db, { items: names.map((name) => ({ ecosystem, package: name, to: "1.0.0" })) }));
      } finally {
        db.close();
      }
      const all = [...sent];
      return {
        sent: all,
        naming: (name) => all.filter((s) => new RegExp(`(?:^|[/"=])${name.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&")}(?:$|[/"&?\\s])`, "i").test(s)),
        answers: JSON.stringify(answers),
      };
    },
  };
}
