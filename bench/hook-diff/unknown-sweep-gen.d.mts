// SPDX-License-Identifier: Apache-2.0
// Types for unknown-sweep-gen.mjs.

export interface SweepCase {
  file: string;
  place: string;
  record: string | null;
  before: string;
  after: string;
}
export const SWEEP_LEDGER: ReadonlyArray<Record<string, string>>;
export const SWEEP_RECORD_KINDS: Readonly<Record<string, "inert" | "limit">>;
export const SWEEP_KINDS: readonly string[];
export function sweepCases(kind: string, seed: number, count: number): SweepCase[];
export function sweepBases(): Array<{ file: string; text: string }>;
export function sweepRecords(): string[];
