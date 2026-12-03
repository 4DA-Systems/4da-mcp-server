// SPDX-License-Identifier: Apache-2.0
/**
 * App-schema contract runner: every SQL statement this server issues, checked
 * against the desktop app's real schema.
 *
 * The desktop app (github.com/4DA-Systems/4DA) owns the database this server
 * reads. It publishes the schema its migrations produce as
 * `src-tauri/contract/app-schema.sql`; `contract/app-schema.sql` here is a copy.
 *
 * What it does:
 *   1. Runs the test files that reach server SQL with statement recording on
 *      (FOURDA_SQL_CORPUS, see src/test-setup.ts): those listed in
 *      contract/sql-tests.json and every one that reads FOURDA_APP_SCHEMA
 *      (scripts/contract-selection.mjs). They include
 *      app-schema-contract.test.ts, which calls every tool against the app
 *      schema; the others reach code paths that need specific data. CI
 *      checks on every run that these files record exactly what the whole
 *      suite records; `--full` records the whole suite instead (and runs that
 *      check too).
 *   2. Loads the app schema into an empty database, applies the DDL this
 *      server runs on its OWN files (live_cache in cache.db, the embedding
 *      columns of its standalone store; it never creates or alters anything in
 *      the app's database, only adds rows to the app-owned decision, memory and
 *      feedback tables), then re-prepares every statement server code issued. Preparing is enough:
 *      SQLite resolves every table and column at prepare time.
 *   3. Checks every hasColumn() probe against the schema: a probe that comes
 *      back false is a tool quietly running in a degraded mode.
 *   4. Reports how many of the server's `.prepare(` call sites the run
 *      reached, and fails below a floor so coverage cannot quietly erode.
 *
 * Usage:
 *   node scripts/app-schema-contract.mjs [--schema <app-schema.sql>] [--full] [--corpus <dir>] [--keep-corpus <dir>] [--min-coverage 0.8]
 *     --schema       the schema to check against (default contract/app-schema.sql;
 *                    the app's CI passes its own, freshly generated file)
 *     --full         record the whole suite, not only the selected files, and
 *                    also check that the selection records the same entries
 *     --corpus       reuse a recorded corpus instead of running the tests
 *     --keep-corpus  record into this directory and leave it there
 */
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { loadAppSchema, SCHEMA_ERROR } from "./app-schema-loader.mjs";

// node:sqlite, the server's own driver (src/sqlite-driver.ts), loaded without its one-time
// "SQLite is an experimental feature" warning.
const { DatabaseSync } = (() => {
  const emit = process.emitWarning;
  process.emitWarning = (warning, ...rest) => {
    if (/^SQLite is an experimental feature/.test(String(warning?.message ?? warning))) return;
    return emit.call(process, warning, ...rest);
  };
  try {
    return createRequire(import.meta.url)("node:sqlite");
  } finally {
    process.emitWarning = emit;
  }
})();
import { missingTests, readCorpus, selectedTests, selectionFindings, SELECTION_FILE } from "./contract-selection.mjs";

const root = dirname(dirname(fileURLToPath(import.meta.url)));

/**
 * Functions that only ever run against this server's OWN standalone database
 * (whose schema ensureOwnSchema creates or completes). Their SQL
 * is checked by the normal test suite against that schema, not against the
 * app's.
 */
const STANDALONE_ONLY = new Set([
  "ensureOwnSchema",
  "FourDADatabase.populateFromScan",
  "detectStandalone",
]);

function arg(name, fallback) {
  const i = process.argv.indexOf(`--${name}`);
  return i > -1 && process.argv[i + 1] ? process.argv[i + 1] : fallback;
}

const schemaPath = resolve(arg("schema", join(root, "contract", "app-schema.sql")));
const minCoverage = Number(arg("min-coverage", "0.8"));
const allowlistPath = join(root, "contract", "allowlist.json");

if (!existsSync(schemaPath)) {
  console.error(`app-schema contract: no schema at ${schemaPath}`);
  process.exit(2);
}

// --- 1. Record --------------------------------------------------------------
const full = process.argv.includes("--full");
let corpusDir = arg("corpus", null);
let ownCorpus = false;
if (!corpusDir) {
  const keep = arg("keep-corpus", null);
  corpusDir = keep ? resolve(keep) : mkdtempSync(join(tmpdir(), "4da-sql-corpus-"));
  ownCorpus = !keep;
  const vitest = join(root, "node_modules", "vitest", "vitest.mjs");
  const files = [];
  if (!full) {
    const selected = selectedTests();
    const missing = missingTests(selected);
    if (missing.length) {
      console.error(`app-schema contract: ${SELECTION_FILE} names test files that do not exist: ${missing.join(", ")}`);
      console.error("Regenerate it with `pnpm run contract:select`.");
      process.exit(1);
    }
    files.push(...selected);
  }
  const what = full ? "the suite's SQL (vitest run)" : `the SQL of ${files.length} test files (vitest run, ${SELECTION_FILE})`;
  console.log(`Recording ${what} against ${relative(root, schemaPath) || schemaPath} ...`);
  // No coverage and no watch: this run only records statements.
  const run = spawnSync(process.execPath, [vitest, "run", "--reporter=dot", "--coverage.enabled=false", ...files], {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, FOURDA_SQL_CORPUS: corpusDir, FOURDA_APP_SCHEMA: schemaPath },
  });
  if (run.status !== 0) {
    console.error("\napp-schema contract: the test suite failed (see above); nothing to check.");
    process.exit(run.status ?? 1);
  }
}

const recorded = readCorpus(corpusDir);
const entries = recorded.filter((e) => !STANDALONE_ONLY.has(e.fn));
if (ownCorpus) rmSync(corpusDir, { recursive: true, force: true });
if (entries.length === 0) {
  console.error("app-schema contract: the run recorded no statements. Is src/test-setup.ts recording?");
  process.exit(1);
}

// --- 2. Check statements ----------------------------------------------------
const allowlist = existsSync(allowlistPath)
  ? JSON.parse(readFileSync(allowlistPath, "utf8"))
  : { statements: [], columns: {} };
const usedAllow = new Set();
const allowedStatement = (sql) => {
  const hit = (allowlist.statements ?? []).find((a) => sql.includes(a.match));
  if (hit) usedAllow.add(`statement:${hit.match}`);
  return Boolean(hit);
};

const db = new DatabaseSync(":memory:");
const { schemaVersion } = loadAppSchema(db, readFileSync(schemaPath, "utf8"));

const failures = [];
// A whole-suite corpus also shows whether the selection records the same entries.
if (full) {
  for (const f of selectionFindings(recorded, selectedTests())) failures.push({ kind: "selection", where: SELECTION_FILE, error: f });
}
const where = (e) => `${e.file}:${e.line} (${e.fn})`;

// The DDL the server runs on its own files is applied first, because the
// corpus does not record which connection a statement ran on: its own tables
// (CREATE ... IF NOT EXISTS, which never replaces one of the app's) and the
// columns ensureColumn() adds to its standalone database
// (agent_memory/developer_decisions `embedding`, `embedding_model`).
const ddl = entries.filter(
  (e) => e.kind === "exec" && (/^\s*(--[^\n]*\n\s*)*CREATE\s/i.test(e.sql) || /^\s*ALTER TABLE \w+ ADD COLUMN /i.test(e.sql)),
);
for (const e of new Map(ddl.map((e) => [e.sql, e])).values()) {
  try {
    db.exec(e.sql);
  } catch (error) {
    // ensureColumn() only adds a missing column; on a schema that already has it this is a no-op at runtime.
    if (/duplicate column name/i.test(error.message)) continue;
    if (!allowedStatement(e.sql)) failures.push({ kind: "ddl", where: where(e), error: error.message, sql: e.sql });
  }
}

const statements = new Map();
for (const e of entries.filter((e) => e.kind === "prepare")) {
  if (!statements.has(e.sql)) statements.set(e.sql, e);
}
for (const [sql, e] of statements) {
  try {
    db.prepare(sql);
  } catch (error) {
    if (allowedStatement(sql)) continue;
    failures.push({
      kind: SCHEMA_ERROR.test(error.message) ? "schema" : "prepare",
      where: where(e),
      error: error.message,
      sql: sql.replace(/\s+/g, " ").trim(),
    });
  }
}

// --- 3. Check hasColumn() probes ---------------------------------------------
const columns = (table) => {
  try {
    return new Set(db.prepare(`PRAGMA table_info("${table}")`).all().map((c) => c.name));
  } catch {
    return new Set();
  }
};
const probes = new Map();
// ensureColumn()'s own probe asks "is it missing yet?"; a false there is the
// normal first run, not a degraded tool.
for (const e of entries.filter((e) => e.kind === "hasColumn" && e.fn !== "FourDADatabase.ensureColumn")) {
  probes.set(`${e.table}.${e.column}`, e);
}
for (const [key, e] of probes) {
  if (columns(e.table).has(e.column)) continue;
  if (key in (allowlist.columns ?? {})) {
    usedAllow.add(`column:${key}`);
    continue;
  }
  failures.push({ kind: "probe", where: where(e), error: `hasColumn("${e.table}", "${e.column}") is false on the app schema` });
}

// Allowlist entries that matched nothing are stale and must go.
for (const a of allowlist.statements ?? []) {
  if (!usedAllow.has(`statement:${a.match}`)) failures.push({ kind: "allowlist", where: "contract/allowlist.json", error: `stale statement entry: ${a.match}` });
}
for (const key of Object.keys(allowlist.columns ?? {})) {
  if (!usedAllow.has(`column:${key}`)) failures.push({ kind: "allowlist", where: "contract/allowlist.json", error: `stale column entry: ${key}` });
}

// --- 4. Coverage -------------------------------------------------------------
function walk(dir) {
  return readdirSync(dir).flatMap((name) => {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) return name === "__tests__" ? [] : walk(p);
    // sqlite-driver.ts is the driver adapter: its prepare() calls are not queries.
    return p.endsWith(".ts") && !name.startsWith("test-setup") && name !== "sqlite-driver.ts" ? [p] : [];
  });
}
const callsites = walk(join(root, "src")).flatMap((file) =>
  readFileSync(file, "utf8")
    .split("\n")
    .flatMap((line, i) => (line.includes(".prepare(") ? [`${relative(root, file).replaceAll("\\", "/")}:${i + 1}`] : [])),
);
// Every call site counts, standalone-only ones included: the floor is about
// the suite reaching the code, and those are reported as "not reached" here.
const reached = new Set(recorded.filter((e) => e.kind === "prepare").map((e) => `${e.file}:${e.line}`));
const inScope = callsites;
const covered = inScope.filter((site) => reached.has(site));
const coverage = inScope.length ? covered.length / inScope.length : 1;

// --- Report -------------------------------------------------------------------
console.log(`\napp-schema contract — schema_version ${schemaVersion ?? "?"} (${relative(root, schemaPath) || schemaPath})`);
console.log(`  statements re-prepared: ${statements.size}`);
console.log(`  hasColumn probes checked: ${probes.size}`);
console.log(`  server-owned tables applied: ${new Set(ddl.map((e) => e.sql)).size} DDL batches`);
console.log(`  .prepare( call sites reached: ${covered.length}/${inScope.length} (${(coverage * 100).toFixed(0)}%, floor ${(minCoverage * 100).toFixed(0)}%)`);
const unreached = inScope.filter((site) => !reached.has(site));
if (unreached.length) console.log(`  not reached: ${unreached.join(" ")}`);

if (coverage < minCoverage) {
  failures.push({ kind: "coverage", where: "suite", error: `only ${covered.length}/${inScope.length} call sites reached, below the ${minCoverage} floor` });
}

if (failures.length) {
  console.error(`\n${failures.length} contract failure(s):`);
  for (const f of failures) {
    console.error(`  [${f.kind}] ${f.where}\n    ${f.error}${f.sql ? `\n    ${f.sql.slice(0, 400)}` : ""}`);
  }
  if (failures.some((f) => f.kind === "selection")) {
    console.error(
      `\n[selection]: the default run, which records only the files in ${SELECTION_FILE}, would miss those entries. Add a test file that records them, or run \`pnpm run contract:select\`.`,
    );
  }
  console.error(
    "\nThe server and the desktop app disagree about the database. Either the server must follow the app's schema change, or the app change must keep what the server reads. See contract/README.md.",
  );
  process.exit(1);
}
console.log("\nOK: every statement and probe matches the app schema.");
