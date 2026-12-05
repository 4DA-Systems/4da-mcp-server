// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane D (assessment 2026-12-01, track D, F3 and F5): the optional better-sqlite3
 * cost every install a 12 MB fetch, an install script and npm's "deprecated prebuild-install" warning
 * (17 of 17 cold installs), and an 80 s compile when its prebuilt download failed, for a module Node
 * 22.13 and later never loaded; on Node 20 the refusal came only after that compile (84 s). The
 * Windows CI legs failed on 2026-12-02 when the download failed. 6.7.0 requires Node 22.13 and runs
 * on node:sqlite alone.
 *
 * Here: nothing in the repository depends on better-sqlite3 any more (a test written against it, as
 * every fixture was until 6.7.0, fails here with the helper to use instead); and the built server
 * over stdio on node:sqlite, with SQLite turned off, and on a Node.js built without node:sqlite.
 * The built-server tests run dist/ (CI builds before testing) and skip when there is no build.
 */
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const entry = path.join(root, "dist", "index.js");
const read = (file: string) => fs.readFileSync(path.join(root, file), "utf8");

describe("nothing depends on better-sqlite3", () => {
  it("package.json, the lockfile and the pnpm settings name no native SQLite module", () => {
    const pkg = JSON.parse(read("package.json")) as Record<string, Record<string, string> | undefined>;
    for (const field of ["dependencies", "optionalDependencies", "devDependencies", "peerDependencies"]) {
      expect(Object.keys(pkg[field] ?? {}).filter((n) => /sqlite/i.test(n)), field).toEqual([]);
    }
    expect(read("pnpm-lock.yaml")).not.toMatch(/better-sqlite3|prebuild-install|node-gyp-build|\bbindings@/);
    const workspace = read("pnpm-workspace.yaml");
    const built = workspace.slice(workspace.indexOf("onlyBuiltDependencies:")).split("\n").slice(1).filter((l) => /^\s+- /.test(l)).map((l) => l.trim().slice(2));
    expect(built).toEqual(["esbuild"]);
  });

  it("no source, test or script file loads it (tests build fixtures with helpers/sqlite-database.ts)", () => {
    const loads = /(?:from\s+|import\s*\(\s*|require\s*\(\s*)["']better-sqlite3["']/;
    const offenders: string[] = [];
    const walk = (dir: string) => {
      for (const e of fs.readdirSync(path.join(root, dir), { withFileTypes: true })) {
        const rel = `${dir}/${e.name}`;
        if (e.isDirectory()) {
          if (!["node_modules", "fixtures", "corpus"].includes(e.name)) walk(rel);
        } else if (/\.(?:[cm]?[jt]s)$/.test(e.name) && loads.test(read(rel))) {
          offenders.push(rel);
        }
      }
    };
    for (const dir of ["src", "scripts", "plugin", "tools/mcpb"]) if (fs.existsSync(path.join(root, dir))) walk(dir);
    expect(offenders, "import Database from the test helper src/__tests__/helpers/sqlite-database.ts instead").toEqual([]);
  });
});

// node:sqlite has no fts5 module before Node.js 22.16 (22.13.1 and 22.15.0 measured), and the desktop app's
// schema has an fts5 table: every app-mode fixture failed to build on Node 22.13 ("no such module: fts5",
// 14 test files in a container run). The loader stubs it there; the server never reads or writes it.
describe("the app-schema loader on a node:sqlite without fts5 (Node.js 22.13-22.15)", () => {
  const schema = read("contract/app-schema.sql");
  it("stubs each fts5 table with its columns, drops the triggers that write it, and loads the rest", async () => {
    // @ts-expect-error -- plain ESM helper
    const { loadAppSchema, hasFts5 } = await import("../../scripts/app-schema-loader.mjs");
    const { default: Database } = await import("./helpers/sqlite-database.js");
    const raw = new Database(":memory:");
    try {
      // Where this node:sqlite has fts5 the wrapper makes the probe fail as on 22.13-22.15; on those versions it fails by itself.
      const real = hasFts5(raw) as boolean;
      const without = { exec: (sql: string) => (sql.includes("fourda_fts5_probe") ? (() => { throw new Error("no such module: fts5"); })() : raw.exec(sql)) };
      const loaded = loadAppSchema(without, schema) as { ftsStubs: string[]; vecTables: string[] };
      expect(loaded.ftsStubs).toEqual(["source_items_fts"]);
      const master = raw.prepare("SELECT type, name, sql FROM sqlite_master").all() as { type: string; name: string; sql: string | null }[];
      expect(master.filter((m) => /USING fts5/i.test(m.sql ?? ""))).toEqual([]);
      expect(master.find((m) => m.name === "source_items_fts")?.sql).toBe("CREATE TABLE source_items_fts (title, content)");
      expect(master.filter((m) => m.type === "trigger" && /source_items_fts/.test(m.sql ?? "")).map((m) => m.name)).toEqual([]);
      // Every other trigger and table is there: as many as the full load makes, less the fts5 table's own.
      const full = new Database(":memory:");
      loadAppSchema(full, schema);
      const count = (db: InstanceType<typeof Database>, type: string) => (db.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = ? AND name NOT LIKE 'source_items_fts%'").get(type) as { n: number }).n;
      for (const type of ["table", "index", "view"]) expect(count(raw, type), type).toBe(count(full, type));
      // On a Node.js without fts5 the full load is stubbed too, so both sides lack the fts5 table's three triggers.
      expect(count(raw, "trigger")).toBe(count(full, "trigger") - (real ? 3 : 0));
      full.close();
      raw.prepare("INSERT INTO source_items (id, source_type, source_id, url, title, content, content_hash, embedding) VALUES (1, 'hackernews', 's1', 'https://example.com/1', 't', 'c', 'h1', X'00')").run();
      expect(raw.prepare("SELECT title FROM source_items WHERE id = 1").get()).toEqual({ title: "t" });
    } finally {
      raw.close();
    }
  });
});

interface ToolResult {
  isError?: boolean;
  content?: { text?: string }[];
}

let scratch: string;
let project: string;
/** A preload that makes `node:sqlite` unknown, as on a Node.js built with `--without-sqlite`. */
let withoutSqlite: string;

/** A hermetic environment: no real app database, no network, temp data dirs. */
function env(extra: Record<string, string> = {}): NodeJS.ProcessEnv {
  const e: NodeJS.ProcessEnv = { ...process.env };
  for (const k of ["FOURDA_DB_PATH", "FOURDA_SQLITE_DRIVER", "FOURDA_SQL_CORPUS", "NODE_OPTIONS"]) delete e[k];
  const home = fs.mkdtempSync(path.join(scratch, "home-"));
  return {
    ...e,
    APPDATA: home,
    LOCALAPPDATA: home,
    XDG_DATA_HOME: home,
    HOME: home,
    USERPROFILE: home,
    FOURDA_MCP_HOME: path.join(home, "4da-mcp"),
    FOURDA_DATA_DIR: path.join(home, "no-app"),
    FOURDA_OFFLINE: "true",
    ...extra,
  };
}

/** Start the built server, make the calls, return the results and stderr. */
async function session(
  calls: [string, Record<string, unknown>][],
  opts: { env?: Record<string, string>; preload?: string } = {},
): Promise<{ tools: string[]; results: ToolResult[]; stderr: string }> {
  const child = spawn(process.execPath, [...(opts.preload ? ["--require", opts.preload] : []), entry], {
    cwd: project,
    env: env(opts.env),
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stderr = "";
  let buffer = "";
  const pending = new Map<number, (m: { result?: unknown; error?: unknown }) => void>();
  child.stderr.on("data", (d) => (stderr += d));
  child.stdout.on("data", (d) => {
    buffer += d;
    let i: number;
    while ((i = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, i).trim();
      buffer = buffer.slice(i + 1);
      if (!line) continue;
      const message = JSON.parse(line) as { id?: number; result?: unknown; error?: unknown };
      if (message.id !== undefined) pending.get(message.id)?.(message);
    }
  });
  const exited = new Promise<never>((_, reject) =>
    child.on("exit", (code) => reject(new Error(`server exited (${code}): ${stderr.slice(-2000)}`))),
  );
  let id = 0;
  const rpc = (method: string, params: unknown) =>
    Promise.race([
      new Promise<{ result?: unknown; error?: unknown }>((resolve) => {
        pending.set(++id, resolve);
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      }),
      exited,
    ]);
  try {
    await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
    const list = (await rpc("tools/list", {})).result as { tools: { name: string }[] };
    const results: ToolResult[] = [];
    for (const [name, args] of calls) {
      const r = await rpc("tools/call", { name, arguments: args });
      results.push((r.result ?? { isError: true, content: [{ text: JSON.stringify(r.error) }] }) as ToolResult);
    }
    return { tools: list.tools.map((t) => t.name), results, stderr };
  } finally {
    exited.catch(() => undefined);
    // Wait for the exit: on Windows a live child keeps the project directory locked.
    const gone = child.exitCode !== null ? Promise.resolve() : new Promise((resolve) => child.once("exit", resolve));
    child.kill();
    await gone;
  }
}

const text = (r: ToolResult) => (r.content ?? []).map((c) => c.text ?? "").join("\n");
const leftPad = (): [string, Record<string, unknown>] => ["dependency_check", { items: [{ ecosystem: "npm", package: "left-pad", to: "1.3.0" }] }];

describe.skipIf(!fs.existsSync(entry))("the built server's SQLite", () => {
  beforeAll(() => {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1201-sqlite-"));
    withoutSqlite = path.join(scratch, "without-sqlite.cjs");
    fs.writeFileSync(
      withoutSqlite,
      `const Module = require("module");
const load = Module._load;
Module._load = function (request, ...rest) {
  if (request === "node:sqlite") throw Object.assign(new Error("No such built-in module: node:sqlite"), { code: "ERR_UNKNOWN_BUILTIN_MODULE" });
  return load.call(this, request, ...rest);
};
`,
    );
    project = path.join(scratch, "project");
    fs.mkdirSync(project);
    fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } }));
    fs.writeFileSync(
      path.join(project, "package-lock.json"),
      JSON.stringify({
        name: "fixture",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "fixture", version: "1.0.0", dependencies: { "left-pad": "1.3.0" } },
          "node_modules/left-pad": { version: "1.3.0" },
        },
      }),
    );
  });

  afterAll(() => {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  });

  it("serves every database tool on node:sqlite, with no ExperimentalWarning on stderr", async () => {
    const { tools, results, stderr } = await session([
      ["get_context", {}],
      ["agent_memory", { action: "store", subject: "driver", content: "stored through node:sqlite" }],
      ["agent_memory", { action: "recall", query: "driver" }],
      ["decision_memory", { action: "record", decision_type: "tech_choice", subject: "sqlite", decision: "node:sqlite", rationale: "no install script" }],
      leftPad(),
      ["vulnerability_scan", {}],
    ]);
    expect(tools).toContain("vulnerability_scan");
    for (const r of results) expect(r.isError, text(r)).toBeFalsy();
    expect(text(results[2])).toContain("stored through node:sqlite");
    expect(stderr).not.toMatch(/ExperimentalWarning|better-sqlite3|bindings file/);
  }, 60_000);

  it("with SQLite turned off: starts, keeps the dependency tools, and says why the rest cannot run", async () => {
    const { tools, results, stderr } = await session([leftPad(), ["vulnerability_scan", {}], ["get_context", {}]], { env: { FOURDA_SQLITE_DRIVER: "none" } });
    expect(tools.length).toBeGreaterThan(0);
    expect(results[0].isError, text(results[0])).toBeFalsy();
    expect(results[1].isError, text(results[1])).toBeFalsy();
    expect(results[2].isError).toBe(true);
    expect(text(results[2])).toContain("FOURDA_SQLITE_DRIVER=none");
    expect(stderr).toContain("still run, without a database");
  }, 60_000);

  it("on a Node.js built without node:sqlite: starts, keeps the dependency tools, and says which Node.js to install", async () => {
    const { results, stderr } = await session([leftPad(), ["get_context", {}]], { preload: withoutSqlite });
    expect(results[0].isError, text(results[0])).toBeFalsy();
    expect(results[1].isError).toBe(true);
    expect(text(results[1])).toContain("No such built-in module: node:sqlite");
    expect(text(results[1])).toContain("Install Node.js from https://nodejs.org");
    expect(`${text(results[1])}\n${stderr}`).not.toMatch(/better-sqlite3|reinstall|\n\s+at /);
  }, 60_000);

  it("--doctor names node:sqlite, and says a FOURDA_SQLITE_DRIVER value it does not read", () => {
    const run = (extra: Record<string, string> = {}) => spawnSync(process.execPath, [entry, "--doctor"], { cwd: project, env: env(extra), encoding: "utf8", timeout: 60_000 });
    const plain = run();
    expect(plain.stdout).toMatch(/SQLite driver: node:sqlite \(built into Node\.js [\d.]+\) opened an in-memory database\n/);
    expect(plain.stdout).toMatch(/Node\.js version: v[\d.]+ \(22\.13\.0 or newer required\)/);
    expect(plain.stderr).not.toMatch(/ExperimentalWarning/);
    const better = run({ FOURDA_SQLITE_DRIVER: "better" });
    expect(better.stdout).toMatch(/! SQLite driver: node:sqlite .*FOURDA_SQLITE_DRIVER=better is not read/);
  }, 120_000);
});
