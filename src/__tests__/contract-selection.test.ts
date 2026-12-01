// SPDX-License-Identifier: Apache-2.0
/**
 * The app-schema contract runs only the test files in contract/sql-tests.json
 * (scripts/contract-selection.mjs). These pin the guard that keeps that list
 * complete: it must fail whenever a file outside the list records an entry no
 * listed file records.
 */
import { describe, it, expect } from "vitest";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
  chooseSelection,
  entryKey,
  listedTests,
  missingTests,
  schemaDependentTests,
  selectionFindings,
  type CorpusEntry,
} from "../../scripts/contract-selection.mjs";

const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

const stmt = (sql: string, test: string, line = "10"): CorpusEntry => ({ kind: "prepare", sql, fn: "f", file: "src/db.ts", line, test });
const A = "src/__tests__/a.test.ts";
const B = "src/__tests__/b.test.ts";
const C = "src/__tests__/c.test.ts";

describe("selectionFindings", () => {
  it("is empty when the selected files record every entry", () => {
    const entries = [stmt("SELECT 1", A), stmt("SELECT 1", B), stmt("SELECT 2", B)];
    expect(selectionFindings(entries, [B])).toEqual([]);
  });

  it("names an entry only an unselected file records, and the files that record it", () => {
    const entries = [stmt("SELECT 1", A), stmt("SELECT 2", B), stmt("SELECT 2", C)];
    const findings = selectionFindings(entries, [A]);
    expect(findings).toHaveLength(1);
    expect(findings[0]).toContain("SELECT 2");
    expect(findings[0]).toContain(`${B}, ${C}`);
  });

  it("treats the same statement from another call site, or a probe, as a separate entry", () => {
    expect(selectionFindings([stmt("SELECT 1", A, "10"), stmt("SELECT 1", B, "11")], [A])).toHaveLength(1);
    const probe: CorpusEntry = { kind: "hasColumn", table: "t", column: "c", fn: "f", file: "src/db.ts", line: "5", test: B };
    expect(selectionFindings([stmt("SELECT 1", A), probe], [A])[0]).toContain('hasColumn("t", "c")');
  });

  it("flags a selected file that recorded nothing, and an entry with no test file", () => {
    expect(selectionFindings([stmt("SELECT 1", A)], [A, B])).toEqual([`${B} is selected but recorded no SQL in this run: remove it from contract/sql-tests.json`]);
    expect(selectionFindings([stmt("SELECT 1", A), stmt("SELECT 1", "?")], [A])[0]).toContain("outside any test file");
  });
});

describe("chooseSelection", () => {
  it("covers every entry, keeps the required files, and prefers the faster file for the same entries", () => {
    const entries = [stmt("SELECT 1", A), stmt("SELECT 2", B), stmt("SELECT 2", C), stmt("SELECT 3", C)];
    const seconds = new Map([
      [A, 1],
      [B, 0.5],
      [C, 30],
    ]);
    const chosen = chooseSelection(entries, seconds, [A]);
    expect(chosen).toContain(A);
    expect(chosen).toContain(C); // the only file recording SELECT 3
    expect(chosen).not.toContain(B); // C already records SELECT 2
    expect(selectionFindings(entries, chosen)).toEqual([]);
    expect(entryKey(stmt("SELECT 1", A))).toBe(entryKey(stmt("SELECT 1", B)));
  });
});

describe("contract/sql-tests.json as it is", () => {
  it("names existing test files, sorted, once each, none of them schema-dependent (those always run)", () => {
    const listed = listedTests(repo);
    expect(listed.length).toBeGreaterThan(0);
    expect(missingTests(listed, repo)).toEqual([]);
    expect([...new Set(listed)].sort()).toEqual(listed);
    const always = schemaDependentTests(repo);
    expect(always).toContain("src/__tests__/app-schema-contract.test.ts");
    expect(listed.filter((t) => always.includes(t))).toEqual([]);
    for (const t of listed) expect(fs.statSync(path.join(repo, t)).isFile()).toBe(true);
  });
});
