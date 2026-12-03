// SPDX-License-Identifier: Apache-2.0
/**
 * The SQLite driver: Node's built-in `node:sqlite`, the only one.
 *
 * `node:sqlite` ships inside Node: no install script, no native download. It is
 * available without a flag from Node 22.13.0 (and 23.4.0), the floor this
 * package requires (package.json `engines`; node-gate.ts stops an older Node
 * with one line before anything else loads).
 *
 * Until 6.7.0 better-sqlite3 was an optional dependency, the driver on Node
 * 22.0-22.12. Every install paid for it, on every Node: a 12 MB fetch, an install
 * script, npm's "deprecated prebuild-install" warning, and an 80 s compile when
 * the prebuilt download failed (assessment 2026-12-01, track D: 17 of 17 cold
 * installs, for a module Node 22.13 and later never loaded); the Windows CI legs
 * failed on 2026-12-02 when that download failed. It is gone, with its fallback.
 *
 * The interface is the subset of better-sqlite3's API this server was written
 * against: open options `readonly` / `fileMustExist`, prepare().get/all/run
 * (positional parameters, arrays flattened, or one object of named parameters),
 * exec, pragma (incl. `{ simple: true }`), transaction (nested calls become
 * savepoints), close, and the `open` / `readonly` / `name` properties.
 * node:sqlite is adapted (NodeSqliteDatabase) so that rows, BLOBs, error codes
 * and the 5 s busy timeout match what the server's code expects.
 *
 * A Node.js built without SQLite (`./configure --without-sqlite`) has no
 * node:sqlite at any version: the server then runs its dependency tools without
 * a database and says why. `FOURDA_SQLITE_DRIVER=none` simulates that host
 * (tests, diagnostics).
 */

import * as fs from "node:fs";
import { createRequire } from "node:module";

export interface SqliteRunResult {
  changes: number;
  lastInsertRowid: number | bigint;
}

export interface SqliteStatement {
  run(...params: unknown[]): SqliteRunResult;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

export interface SqliteOpenOptions {
  readonly?: boolean;
  fileMustExist?: boolean;
}

/** The database interface the server uses (the subset of better-sqlite3's API its code was written against). */
export interface SqliteDatabase {
  prepare(source: string): SqliteStatement;
  exec(source: string): unknown;
  pragma(source: string, options?: { simple?: boolean }): unknown;
  transaction<A extends unknown[], R>(fn: (...args: A) => R): (...args: A) => R;
  close(): unknown;
  readonly open: boolean;
  readonly readonly: boolean;
  readonly name: string;
}

export type SqliteDriverName = "node:sqlite";

export interface SqliteDriver {
  name: SqliteDriverName;
  open(file: string, options?: SqliteOpenOptions): SqliteDatabase;
}

/** Thrown by sqliteDriver() when node:sqlite cannot open a database here. */
export class SqliteUnavailableError extends Error {
  readonly code = "FOURDA_NO_SQLITE";
}

/** The first Node release with `node:sqlite` unflagged on the 22 line. */
export const NODE_SQLITE_MIN = "22.13.0";

// ---------------------------------------------------------------------------
// node:sqlite adapter
// ---------------------------------------------------------------------------

/** Primary and extended SQLite result codes, by number, as better-sqlite3 names them. */
const SQLITE_CODES: Record<number, string> = {
  1: "SQLITE_ERROR", 2: "SQLITE_INTERNAL", 3: "SQLITE_PERM", 4: "SQLITE_ABORT", 5: "SQLITE_BUSY",
  6: "SQLITE_LOCKED", 7: "SQLITE_NOMEM", 8: "SQLITE_READONLY", 9: "SQLITE_INTERRUPT", 10: "SQLITE_IOERR",
  11: "SQLITE_CORRUPT", 12: "SQLITE_NOTFOUND", 13: "SQLITE_FULL", 14: "SQLITE_CANTOPEN", 15: "SQLITE_PROTOCOL",
  16: "SQLITE_EMPTY", 17: "SQLITE_SCHEMA", 18: "SQLITE_TOOBIG", 19: "SQLITE_CONSTRAINT", 20: "SQLITE_MISMATCH",
  21: "SQLITE_MISUSE", 22: "SQLITE_NOLFS", 23: "SQLITE_AUTH", 24: "SQLITE_FORMAT", 25: "SQLITE_RANGE",
  26: "SQLITE_NOTADB",
  261: "SQLITE_BUSY_RECOVERY", 517: "SQLITE_BUSY_SNAPSHOT", 773: "SQLITE_BUSY_TIMEOUT",
  262: "SQLITE_LOCKED_SHAREDCACHE", 264: "SQLITE_READONLY_RECOVERY", 520: "SQLITE_READONLY_CANTLOCK",
  776: "SQLITE_READONLY_ROLLBACK", 1032: "SQLITE_READONLY_DBMOVED", 267: "SQLITE_CORRUPT_VTAB",
  275: "SQLITE_CONSTRAINT_CHECK", 787: "SQLITE_CONSTRAINT_FOREIGNKEY", 1299: "SQLITE_CONSTRAINT_NOTNULL",
  1555: "SQLITE_CONSTRAINT_PRIMARYKEY", 2067: "SQLITE_CONSTRAINT_UNIQUE", 2579: "SQLITE_CONSTRAINT_ROWID",
};

/** better-sqlite3's error code for a SQLite result code (extended when known, else primary). */
export function sqliteCodeName(errcode: number): string {
  return SQLITE_CODES[errcode] ?? SQLITE_CODES[errcode & 0xff] ?? `SQLITE_UNKNOWN_${errcode}`;
}

/**
 * node:sqlite errors carry `code: "ERR_SQLITE_ERROR"` and the SQLite result
 * code in `errcode`; the server's checks (unreadable database, BUSY/LOCKED
 * retry) read better-sqlite3's `code: "SQLITE_BUSY"` form. Rewrite it in place.
 */
function normaliseError(error: unknown): unknown {
  const e = error as { code?: unknown; errcode?: unknown } | null;
  if (e && typeof e === "object" && typeof e.errcode === "number") {
    try {
      Object.defineProperty(e, "code", { value: sqliteCodeName(e.errcode), writable: true, enumerable: true, configurable: true });
    } catch {
      // A frozen error keeps its own code.
    }
  }
  return error;
}

function guarded<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    throw normaliseError(error);
  }
}

// node:sqlite's types are taken from the runtime module, not imported
// statically: on Node < 22.13 a static `import "node:sqlite"` would fail the
// whole module graph.
interface NativeStatement {
  run(...params: unknown[]): { changes: number | bigint; lastInsertRowid: number | bigint };
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
  setReadBigInts(enabled: boolean): void;
}
interface NativeDatabase {
  prepare(sql: string): NativeStatement;
  exec(sql: string): void;
  close(): void;
}
type NativeDatabaseCtor = new (path: string, options?: Record<string, unknown>) => NativeDatabase;

function isPlainParamObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value) && !ArrayBuffer.isView(value) && !(value instanceof ArrayBuffer);
}

/** better-sqlite3's argument forms -> node:sqlite's (named object first, then positionals). */
function bindArgs(params: unknown[]): unknown[] {
  let named: Record<string, unknown> | null = null;
  const positional: unknown[] = [];
  const add = (value: unknown) => {
    if (Array.isArray(value)) value.forEach(add);
    else if (isPlainParamObject(value)) named = { ...(named ?? {}), ...value };
    else positional.push(value);
  };
  params.forEach(add);
  return named ? [named, ...positional] : positional;
}

function toNumber(value: unknown): unknown {
  // better-sqlite3 returns integers past 2^53 as (inexact) numbers; so do we.
  return typeof value === "bigint" ? Number(value) : value;
}

/** A row as better-sqlite3 returns it: a plain object, BLOBs as Buffers. */
function plainRow(row: unknown, bigints: boolean): unknown {
  if (row === undefined || row === null || typeof row !== "object") return row;
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(row as Record<string, unknown>)) {
    out[key] =
      value instanceof Uint8Array && !Buffer.isBuffer(value)
        ? Buffer.from(value.buffer, value.byteOffset, value.byteLength)
        : bigints
          ? toNumber(value)
          : value;
  }
  return out;
}

function isOutOfRange(error: unknown): boolean {
  return (error as { code?: unknown } | null)?.code === "ERR_OUT_OF_RANGE";
}

class NodeSqliteStatement implements SqliteStatement {
  constructor(private readonly stmt: NativeStatement) {}

  /** Read once as numbers; an integer past 2^53 makes node:sqlite throw, so re-read as BigInts and convert. */
  private read<T>(fn: (args: unknown[]) => T, args: unknown[]): { value: T; bigints: boolean } {
    const bound = bindArgs(args);
    try {
      return { value: fn(bound), bigints: false };
    } catch (error) {
      if (!isOutOfRange(error)) throw normaliseError(error);
      this.stmt.setReadBigInts(true);
      try {
        return { value: guarded(() => fn(bound)), bigints: true };
      } finally {
        this.stmt.setReadBigInts(false);
      }
    }
  }

  run(...params: unknown[]): SqliteRunResult {
    const result = guarded(() => this.stmt.run(...bindArgs(params)));
    return { changes: Number(result.changes), lastInsertRowid: result.lastInsertRowid };
  }

  get(...params: unknown[]): unknown {
    const { value, bigints } = this.read((a) => this.stmt.get(...a), params);
    return plainRow(value, bigints);
  }

  all(...params: unknown[]): unknown[] {
    const { value, bigints } = this.read((a) => this.stmt.all(...a), params);
    return value.map((row) => plainRow(row, bigints));
  }
}

/** better-sqlite3's default busy timeout, which the server's retry logic assumes. */
const BUSY_TIMEOUT_MS = 5000;

export class NodeSqliteDatabase implements SqliteDatabase {
  readonly name: string;
  readonly readonly: boolean;
  private db: NativeDatabase;
  private isOpen = true;
  private depth = 0;
  private savepoints = 0;

  constructor(Ctor: NativeDatabaseCtor, file: string, options: SqliteOpenOptions = {}) {
    this.name = file;
    this.readonly = options.readonly === true;
    const inMemory = file === ":memory:" || file === "";
    if (!inMemory && (options.fileMustExist || this.readonly) && !fs.existsSync(file)) {
      // better-sqlite3's error for the same case.
      throw Object.assign(new Error("unable to open database file"), { code: "SQLITE_CANTOPEN", errcode: 14 });
    }
    this.db = guarded(() => new Ctor(file, { readOnly: this.readonly }));
    try {
      this.db.exec(`PRAGMA busy_timeout = ${BUSY_TIMEOUT_MS}`);
      // Belt and braces for the read-only contract on the desktop app's
      // database: refused writes even if a runtime ignored `readOnly`.
      if (this.readonly) this.db.exec("PRAGMA query_only = ON");
    } catch (error) {
      this.db.close();
      throw normaliseError(error);
    }
  }

  get open(): boolean {
    return this.isOpen;
  }

  private assertOpen(): void {
    if (!this.isOpen) throw new TypeError("The database connection is not open");
  }

  prepare(source: string): SqliteStatement {
    this.assertOpen();
    return new NodeSqliteStatement(guarded(() => this.db.prepare(source)));
  }

  exec(source: string): this {
    this.assertOpen();
    guarded(() => this.db.exec(source));
    return this;
  }

  pragma(source: string, options?: { simple?: boolean }): unknown {
    const rows = this.prepare(`PRAGMA ${source}`).all() as Record<string, unknown>[];
    if (options?.simple) {
      const first = rows[0];
      return first ? Object.values(first)[0] : undefined;
    }
    return rows;
  }

  transaction<F extends (...args: any[]) => unknown>(fn: F): (...args: Parameters<F>) => ReturnType<F> {
    return (...args: Parameters<F>): ReturnType<F> => {
      this.assertOpen();
      const nested = this.depth > 0;
      const savepoint = nested ? `fourda_sp_${++this.savepoints}` : null;
      this.exec(savepoint ? `SAVEPOINT ${savepoint}` : "BEGIN");
      this.depth++;
      try {
        const result = fn(...args) as ReturnType<F>;
        this.exec(savepoint ? `RELEASE ${savepoint}` : "COMMIT");
        return result;
      } catch (error) {
        try {
          this.exec(savepoint ? `ROLLBACK TO ${savepoint}; RELEASE ${savepoint}` : "ROLLBACK");
        } catch {
          // SQLite already rolled back (e.g. after SQLITE_FULL); the original error matters.
        }
        throw error;
      } finally {
        this.depth--;
      }
    };
  }

  close(): this {
    if (this.isOpen) {
      this.isOpen = false;
      this.db.close();
    }
    return this;
  }
}

// ---------------------------------------------------------------------------
// Selection
// ---------------------------------------------------------------------------

const require = createRequire(import.meta.url);

/** Load node:sqlite without its one-time "SQLite is an experimental feature" warning; every other warning passes. */
export function loadNodeSqlite(): NativeDatabaseCtor {
  const original = process.emitWarning;
  process.emitWarning = function (this: unknown, warning: string | Error, ...rest: unknown[]) {
    const message = typeof warning === "string" ? warning : warning?.message;
    const opt = rest[0];
    const type = typeof opt === "string" ? opt : (opt as { type?: string } | undefined)?.type ?? (warning as Error)?.name;
    if (type === "ExperimentalWarning" && /^SQLite is an experimental feature/.test(String(message))) return;
    return (original as (...a: unknown[]) => void).call(process, warning, ...rest);
  } as typeof process.emitWarning;
  try {
    const mod = require("node:sqlite") as { DatabaseSync?: NativeDatabaseCtor };
    if (typeof mod.DatabaseSync !== "function") throw new Error("node:sqlite has no DatabaseSync");
    return mod.DatabaseSync;
  } finally {
    process.emitWarning = original;
  }
}

export interface DriverLoaders {
  node: () => NativeDatabaseCtor;
}

export interface DriverResolution {
  driver: SqliteDriver | null;
  /** Why node:sqlite was not used (empty when it was). */
  rejected: { name: SqliteDriverName; reason: string }[];
  /** The actionable message when there is no driver. */
  problem: string | null;
  /** A FOURDA_SQLITE_DRIVER value this server does not read, said by --doctor; null when there is none. */
  ignored: string | null;
}

function firstLine(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).split("\n")[0].trim();
}

/** What FOURDA_SQLITE_DRIVER asks for: "none" (SQLite off), nothing, or a value that is not read. */
function driverSetting(env: NodeJS.ProcessEnv): { none: boolean; ignored: string | null } {
  const raw = env.FOURDA_SQLITE_DRIVER?.trim() ?? "";
  const value = raw.toLowerCase();
  if (value === "none") return { none: true, ignored: null };
  if (value === "" || value === "node" || value === "node:sqlite") return { none: false, ignored: null };
  return {
    none: false,
    ignored: `FOURDA_SQLITE_DRIVER=${raw} is not read: node:sqlite is the only SQLite driver since 6.7.0 (better-sqlite3 was removed); unset it`,
  };
}

/** What to do when node:sqlite is not usable on the Node.js that runs the server (`nodeVersion`, default the running one). */
export function noSqliteRemedy(nodeVersion: string = process.versions.node): string {
  return (
    `The official Node.js builds have node:sqlite from 22.13 (and 23.4 on the 23 line); this Node.js (${nodeVersion}) ` +
    "is a build without it. Install Node.js from https://nodejs.org (or your platform's official package), then start the server again."
  );
}

/**
 * The driver: node:sqlite, if it opens an in-memory database. Pure apart from
 * the loader, so tests can make it fail.
 */
export function resolveSqliteDriver(
  loaders: DriverLoaders = { node: loadNodeSqlite },
  env: NodeJS.ProcessEnv = process.env,
): DriverResolution {
  const setting = driverSetting(env);
  if (setting.none) {
    // Simulates a host without node:sqlite (tests, diagnostics).
    return {
      driver: null,
      rejected: [],
      problem: "FOURDA_SQLITE_DRIVER=none turns SQLite off: the database tools are unavailable. Unset it to use node:sqlite.",
      ignored: null,
    };
  }
  const name: SqliteDriverName = "node:sqlite";
  try {
    const Ctor = loaders.node();
    new NodeSqliteDatabase(Ctor, ":memory:").close();
    return { driver: { name, open: (file, options) => new NodeSqliteDatabase(Ctor, file, options) }, rejected: [], problem: null, ignored: setting.ignored };
  } catch (error) {
    const reason = `not available in Node.js ${process.versions.node} (${firstLine(error)})`;
    return { driver: null, rejected: [{ name, reason }], problem: `No SQLite driver: node:sqlite is ${reason}. ${noSqliteRemedy()}`, ignored: setting.ignored };
  }
}

let resolved: DriverResolution | null = null;

/** The resolution for this process (computed once). */
export function sqliteDriverStatus(): DriverResolution {
  resolved ??= resolveSqliteDriver();
  return resolved;
}

/** The driver in use; throws SqliteUnavailableError with the fix when there is none. */
export function sqliteDriver(): SqliteDriver {
  const status = sqliteDriverStatus();
  if (!status.driver) throw new SqliteUnavailableError(status.problem ?? "No SQLite driver: node:sqlite is not available.");
  return status.driver;
}

/** Open a database with the driver in use. */
export function openDatabase(file: string, options?: SqliteOpenOptions): SqliteDatabase {
  return sqliteDriver().open(file, options);
}

/** Forget the cached resolution (tests that change FOURDA_SQLITE_DRIVER). */
export function resetSqliteDriver(): void {
  resolved = null;
}
