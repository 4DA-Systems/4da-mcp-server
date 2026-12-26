// SPDX-License-Identifier: Apache-2.0
/**
 * Vitest setup: make config resolution HERMETIC.
 *
 * getEmbeddingConfig()/getLLMConfig() otherwise walk up to the operator's real
 * data/settings.json, so enabling a provider there would silently flip test
 * behaviour (e.g. agent_memory.recall going async). Point FOURDA_SETTINGS_PATH at
 * an empty settings file so tests depend only on the env they set themselves.
 * Tests that exercise the semantic path set FOURDA_EMBED_PROVIDER explicitly,
 * which takes precedence over the settings file.
 */
import { existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Fixed name, not per-pid: the content is always "{}", so concurrent runs overwrite each other
// harmlessly — and %TEMP% holds one file forever instead of one per test process (554 had accumulated).
const emptySettings = join(tmpdir(), "4da-test-empty-settings.json");
writeFileSync(emptySettings, "{}");
process.env.FOURDA_SETTINGS_PATH = emptySettings;
// upgrade_impact's self-consistency check (tools/upgrade-impact-check.ts) is fatal under test: an
// answer that contradicts its own data fails the test that produced it, instead of being repaired.
process.env.FOURDA_STRICT_ANSWERS = "1";

// Private-package rules (live/private-packages.ts) read the user's ~/.npmrc, the Go env file and
// GOPRIVATE: a scope or module pattern on the operator's machine must not change what tests send.
// Tests that exercise them pass their own environment.
// Written once, never rewritten: every worker's setup rewriting this shared file changed it under
// the other workers' live layers mid-test (CI run 43253624606).
const emptyNpmrc = join(tmpdir(), "4da-test-empty-npmrc");
if (!existsSync(emptyNpmrc)) writeFileSync(emptyNpmrc, "");
process.env.NPM_CONFIG_USERCONFIG = emptyNpmrc;
process.env.GOENV = "off";
for (const key of ["GOPRIVATE", "GONOPROXY", "GONOSUMDB", "FOURDA_PRIVATE_PACKAGES", "npm_config_userconfig", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL"]) delete process.env[key];
// pip's switch that loads no configuration file: the null device as Python names it (pipConfigFiles).
process.env.PIP_CONFIG_FILE = process.platform === "win32" ? "nul" : "/dev/null";
// The same for the rest of what the rules read (R7): npm's global npmrc, uv's user and system
// uv.toml (UV_NO_CONFIG, uv's own switch), GOPROXY, the uv, npm and yarn variables and
// FOURDA_PUBLIC_MIRRORS. Tests that exercise them pass their own environment. CARGO_HOME is left
// alone: the cargo-platform suites run `cargo tree --offline` against the crates CI fetched into it.
// The Cargo platform filter is off on Windows unless turned on (cargo-platform.ts cargoTreeOff): on for the suite, on
// every platform, so its cargo stand-ins and the real `cargo tree` runs answer the same everywhere. The tests of the
// switch itself set and unset it.
process.env.FOURDA_CARGO_TREE = "on";
process.env.NPM_CONFIG_GLOBALCONFIG = emptyNpmrc;
process.env.UV_NO_CONFIG = "1";
for (const key of Object.keys(process.env)) {
  if (/^(?:GOPROXY|FOURDA_PUBLIC_MIRRORS|PIP_(?:INDEX|EXTRA_INDEX|FIND_LINKS|FIND)|UV_CONFIG_FILE|UV_DEFAULT_INDEX|UV_INDEX_URL|UV_INDEX|UV_EXTRA_INDEX_URL|PREFIX|npm_config_(?:registry|prefix|globalconfig|@.*)|yarn_rc_filename|yarn_npm_.*)$/i.test(key) && key !== "NPM_CONFIG_GLOBALCONFIG") delete process.env[key];
}
// A proxy on the operator's machine must not route the suite's stubbed lookups (http-utils.ts).
for (const key of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY"]) delete process.env[key];

// The HTTP guard's registry of private names (live/private-guard.ts) is process state: one test's
// project must never make another test's lookups private (CI run 43253624606). Forgotten after
// every test; a test that needs a source registers it in its own beforeEach.
{
  const { afterEach } = await import("vitest");
  const { resetPrivateGuard } = await import("./live/private-guard.js");
  afterEach(() => resetPrivateGuard());
}

// Every file the server writes (cache.db, and standalone.db as the memory
// store beside the desktop app's read-only database) goes under FOURDA_MCP_HOME:
// a per-worker temp directory, never the operator's real data directory. Always: a FOURDA_MCP_HOME
// set in the shell shared one cache across workers and runs, and a lookup a test expects to fail
// was answered from an earlier run's cache (final-audit-625 7a, blind audit round 3).
{
  const { mkdtempSync, rmSync } = await import("node:fs");
  const { afterAll } = await import("vitest");
  const outer = process.env.FOURDA_MCP_HOME;
  const home = mkdtempSync(join(tmpdir(), "4da-mcp-home-"));
  process.env.FOURDA_MCP_HOME = home;
  afterAll(async () => {
    const { closeServerCacheDb } = await import("./live/cache.js");
    closeServerCacheDb();
    try {
      rmSync(home, { recursive: true, force: true });
    } catch {
      // A handle a test left open (Windows): the OS temp cleaner gets it.
    }
    if (outer === undefined) delete process.env.FOURDA_MCP_HOME;
    else process.env.FOURDA_MCP_HOME = outer;
  });
}

// ---------------------------------------------------------------------------
// App-schema contract recording (scripts/app-schema-contract.mjs).
//
// With FOURDA_SQL_CORPUS set to a directory, every SQL statement that SERVER
// code (src/, not src/__tests__/) prepares during the run is appended there,
// with the function that issued it, and so is every hasColumn() probe. The
// contract script then re-prepares those statements against the desktop app's
// real schema. Off by default: plain `pnpm test` records nothing.
// ---------------------------------------------------------------------------
if (process.env.FOURDA_SQL_CORPUS) {
  const { appendFileSync, mkdirSync } = await import("node:fs");
  const { threadId } = await import("node:worker_threads");
  const corpusDir = process.env.FOURDA_SQL_CORPUS;
  mkdirSync(corpusDir, { recursive: true });
  const out = join(corpusDir, `corpus-${process.pid}-${threadId}.jsonl`);
  const seen = new Set<string>();
  const g = globalThis as { __fourdaCorpusPatched?: boolean };

  /**
   * The innermost stack frame in server code, or null when no server code is
   * on the stack (a test building its fixture tables). Test frames are passed
   * over rather than decisive, because a test may wrap `prepare` itself (the
   * app-schema contract test does) and its wrapper then sits between the
   * server call and this one.
   */
  const serverCallsite = (): { fn: string; file: string; line: string } | null => {
    const limit = Error.stackTraceLimit;
    Error.stackTraceLimit = 60;
    const stack = new Error().stack?.split("\n").slice(2) ?? [];
    Error.stackTraceLimit = limit;
    for (const line of stack) {
      const norm = line.replaceAll("\\", "/");
      if (!norm.includes("/src/") || norm.includes("/node_modules/") || norm.includes("/src/test-setup")) continue;
      // The driver adapter (pragma() prepares PRAGMA ...): the caller is the server code.
      if (norm.includes("/src/sqlite-driver")) continue;
      if (norm.includes("/src/__tests__/")) continue;
      const m =
        norm.match(/at (?:async )?([^\s(]+) \(.*?(\/src\/[^:)]+):(\d+)/) ?? norm.match(/at ()(?:.*?)(\/src\/[^:)]+):(\d+)/);
      if (m) return { fn: m[1] || "<anonymous>", file: m[2].replace(/^\//, ""), line: m[3] };
    }
    return null;
  };
  // Each entry names the test file that recorded it, so the whole suite's corpus
  // shows whether the files the contract runs (contract/sql-tests.json) record
  // everything the suite does (scripts/contract-selection.mjs).
  const { relative: relPath } = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const repoRoot = join(fileURLToPath(new URL(".", import.meta.url)), "..");
  const testFile = (): string => {
    const path = (globalThis as { expect?: { getState(): { testPath?: string } } }).expect?.getState().testPath;
    return path ? relPath(repoRoot, path).replaceAll("\\", "/") : "?";
  };
  const record = (entry: Record<string, string>) => {
    const key = JSON.stringify({ ...entry, test: testFile() });
    if (seen.has(key)) return;
    seen.add(key);
    appendFileSync(out, key + "\n");
  };

  if (!g.__fourdaCorpusPatched) {
    g.__fourdaCorpusPatched = true;
    // The node:sqlite adapter (sqlite-driver.ts), the server's one driver. The tests' fixture class
    // (helpers/sqlite-database.ts) extends it; its calls carry no server frame, so they are not recorded.
    const { NodeSqliteDatabase } = await import("./sqlite-driver.js");
    for (const Ctor of [NodeSqliteDatabase]) {
      const proto = Ctor.prototype as unknown as {
        prepare: (sql: string) => unknown;
        exec: (sql: string) => unknown;
      };
      const prepare = proto.prepare;
      proto.prepare = function (this: unknown, sql: string) {
        const site = serverCallsite();
        if (site) record({ kind: "prepare", sql, ...site });
        return prepare.call(this, sql);
      };
      const exec = proto.exec;
      proto.exec = function (this: unknown, sql: string) {
        const site = serverCallsite();
        if (site) record({ kind: "exec", sql, ...site });
        return exec.call(this, sql);
      };
    }
  }
  // hasColumn() probes: the columns server code expects on a current database.
  const { FourDADatabase } = await import("./db.js");
  const dbProto = FourDADatabase.prototype as unknown as {
    hasColumn: (table: string, column: string) => boolean;
    __fourdaCorpusPatched?: boolean;
  };
  if (!dbProto.__fourdaCorpusPatched) {
    dbProto.__fourdaCorpusPatched = true;
    const hasColumn = dbProto.hasColumn;
    dbProto.hasColumn = function (this: unknown, table: string, column: string) {
      const site = serverCallsite();
      if (site) record({ kind: "hasColumn", table, column, ...site });
      return hasColumn.call(this, table, column);
    };
  }
}

// The suite is offline: a test that needs the network stubs `fetch` itself
// (vi.stubGlobal). Anything else reaching a real host would make results
// depend on live OSV and registry data, so it fails loudly instead.
if (process.env.FOURDA_TEST_NETWORK !== "1") {
  globalThis.fetch = (async (input: unknown) => {
    throw new Error(`network disabled in tests (fetch ${String(input)}); stub fetch or set FOURDA_TEST_NETWORK=1`);
  }) as typeof fetch;
}
