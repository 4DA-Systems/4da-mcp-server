// SPDX-License-Identifier: Apache-2.0
// Types for contract-selection.mjs, so the tests that import it are type-checked.

export interface CorpusEntry {
  kind: string;
  test?: string;
  [field: string]: string | undefined;
}
export const SELECTION_FILE: string;
export function readCorpus(dir: string): CorpusEntry[];
export function normalizeSql(sql: string): string;
export function entryKey(entry: CorpusEntry): string;
export function schemaDependentTests(repoRoot?: string): string[];
export function listedTests(repoRoot?: string): string[];
export function selectedTests(repoRoot?: string): string[];
export function missingTests(tests: readonly string[], repoRoot?: string): string[];
export function selectionFindings(entries: readonly CorpusEntry[], selected: readonly string[]): string[];
export function chooseSelection(entries: readonly CorpusEntry[], seconds: ReadonlyMap<string, number>, must: readonly string[]): string[];
