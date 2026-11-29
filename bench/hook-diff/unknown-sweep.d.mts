// SPDX-License-Identifier: Apache-2.0
// Types for unknown-sweep.mjs.

import type { SweepCase } from "./unknown-sweep-gen.mjs";

export function runSweep(cases: SweepCase[]): {
  counts: { denied: number; inert: number; limit: number; faults: number };
  faults: Array<{ place: string; after: string }>;
  byRecord: Record<string, number>;
};
