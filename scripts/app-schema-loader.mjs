// SPDX-License-Identifier: Apache-2.0
/**
 * Load the desktop app's schema (contract/app-schema.sql) into a SQLite handle.
 *
 * Shared by the contract test (src/__tests__/app-schema-contract.test.ts) and
 * the contract runner (scripts/app-schema-contract.mjs) so both read the file
 * the same way.
 *
 * sqlite-vec's `vec0` module is not available to node:sqlite, and the
 * server never queries vector tables, so each vec0 table becomes a plain stub
 * with the same name.
 *
 * FTS5 loads as is where node:sqlite has it: Node.js 22.16 and later (measured
 * 2026-12-04: 22.13.1 and 22.15.0 have no fts5, fts4 or fts3 module; 22.16.0,
 * 22.23.5, 24.23.0 and 26.14.0 have them). On 22.13-22.15, the oldest Node.js
 * this package supports, each fts5 table becomes a plain table with its
 * columns, and the triggers that keep it in step with its content table are
 * left out: the server never reads or writes an fts5 table (no statement in
 * src/ names one), and it never writes the tables those triggers sit on.
 */

/** Matches one `CREATE VIRTUAL TABLE ... USING vec0(...);` statement. */
const VEC0 = /CREATE VIRTUAL TABLE (?:IF NOT EXISTS )?("?)(\w+)\1 USING vec0\([\s\S]*?\);/g;

/** Matches one `CREATE VIRTUAL TABLE ... USING fts5(...);` statement; group 3 is the argument list. */
const FTS5 = /CREATE VIRTUAL TABLE (?:IF NOT EXISTS )?("?)(\w+)\1 USING fts5\(([\s\S]*?)\);/g;

/** Matches one `CREATE TRIGGER ... END;` statement. */
const TRIGGER = /CREATE TRIGGER (?:IF NOT EXISTS )?("?)(\w+)\1[\s\S]*?\bEND;/g;

/** True when this SQLite build has the fts5 module. */
export function hasFts5(db) {
  try {
    db.exec("CREATE VIRTUAL TABLE temp.fourda_fts5_probe USING fts5(x); DROP TABLE temp.fourda_fts5_probe;");
    return true;
  } catch {
    return false;
  }
}

/**
 * @param {{ exec(sql: string): unknown }} db an empty database (node:sqlite, or the server's adapter)
 * @param {string} sql the contents of app-schema.sql
 * @returns {{ vecTables: string[], ftsStubs: string[], schemaVersion: number | null }}
 */
export function loadAppSchema(db, sql) {
  const vecTables = [];
  let rewritten = sql.replace(VEC0, (_match, _quote, name) => {
    vecTables.push(name);
    return `CREATE TABLE ${name} (rowid INTEGER PRIMARY KEY, embedding BLOB);`;
  });
  const ftsStubs = [];
  if (!hasFts5(db)) {
    rewritten = rewritten.replace(FTS5, (_match, _quote, name, args) => {
      ftsStubs.push(name);
      // The indexed columns: the arguments that are not options (`content='...'`, `tokenize=...`).
      const columns = args
        .split(",")
        .map((a) => a.trim())
        .filter((a) => a && !a.includes("="))
        .map((a) => a.split(/\s+/)[0].replace(/^["'`]|["'`]$/g, ""));
      return `CREATE TABLE ${name} (${columns.join(", ")});`;
    });
    const writesStub = (text) => ftsStubs.some((name) => new RegExp(`INSERT INTO ${name}\\s*\\(`).test(text));
    rewritten = rewritten.replace(TRIGGER, (match) => (writesStub(match) ? "" : match));
  }
  db.exec(rewritten);
  const header = sql.match(/^-- schema_version: (\d+)/m);
  return { vecTables, ftsStubs, schemaVersion: header ? Number(header[1]) : null };
}

/** SQLite errors that mean the server and the app disagree about the schema. */
export const SCHEMA_ERROR = /no such (table|column)|has no column named|no such function/i;
