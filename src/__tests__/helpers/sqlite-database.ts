// SPDX-License-Identifier: Apache-2.0
/**
 * The database class tests build their fixtures with: node:sqlite through the server's own adapter
 * (sqlite-driver.ts), with better-sqlite3's constructor shape, `new Database(file?, options?)`.
 *
 * Until 6.7.0 the tests imported better-sqlite3 for this. It is no longer a dependency (6.7.0 requires
 * Node.js 22.13 and runs on node:sqlite alone), so a test never needs a native module either.
 * `Database` is also the type of an open database (`db: Database`).
 */
import { loadNodeSqlite, NodeSqliteDatabase, type SqliteOpenOptions } from "../../sqlite-driver.js";

const DatabaseSync = loadNodeSqlite();

export default class Database extends NodeSqliteDatabase {
  constructor(file: string = ":memory:", options: SqliteOpenOptions = {}) {
    super(DatabaseSync, file, options);
  }
}
