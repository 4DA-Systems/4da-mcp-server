// SPDX-License-Identifier: Apache-2.0
/**
 * Round 39 (Part B): the unknown-key sweep. For each kind the hook reads (the five promised manifest
 * kinds and the configuration file formats), seeded made-up keys, tables, directives and value forms
 * are put at each place the reader visits, with a requirement-looking value (["idna==2.5"],
 * { version = "1.0.0" }, "x@1.0.0", a URL), and each Write that makes the file is judged by the hook:
 * it is denied, or the place is one the audit table in the hook's notes (WHERE AN UNKNOWN THING GOES
 * AHEAD, AND WHY) records as inert by construction or as a stated limit, and the case names that
 * record. A case that goes ahead with no record is a fault. bench/hook-diff/unknown-sweep.mjs runs
 * the same generator at 5,000 cases a kind.
 */

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { SWEEP_KINDS, SWEEP_LEDGER, SWEEP_RECORD_KINDS, sweepBases, sweepCases, sweepRecords } from "../../bench/hook-diff/unknown-sweep-gen.mjs";
import { runSweep } from "../../bench/hook-diff/unknown-sweep.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SOURCE = readFileSync(join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs"), "utf8");
/** The audit table: the notes section the contract names. */
const AUDIT = (() => {
  const start = SOURCE.indexOf(" * WHERE AN UNKNOWN THING GOES AHEAD, AND WHY (round 39)");
  expect(start).toBeGreaterThan(0);
  return SOURCE.slice(start, SOURCE.indexOf(" */", start));
})();
const PER_KIND = 320;

describe("the sweep's records are the audit table's", () => {
  it("each record a place names stands in the hook's audit table, with its kind", () => {
    const records = sweepRecords();
    expect(records.length).toBeGreaterThanOrEqual(15);
    for (const id of records) {
      expect(SWEEP_RECORD_KINDS[id], id).toMatch(/^(?:inert|limit)$/);
      expect(AUDIT, id).toMatch(new RegExp(`\\[${id}\\] (?:INERT BY CONSTRUCTION|STATED LIMIT)`));
      expect(AUDIT.includes(`[${id}] ${SWEEP_RECORD_KINDS[id] === "inert" ? "INERT BY CONSTRUCTION" : "STATED LIMIT"}`), id).toBe(true);
    }
  });
  // (A base holds unread things on purpose, a made-up tool table, a toolchain line, code: so it is held written new.)
  it("each kind's base file goes ahead re-saved unchanged against the ledger the sweep uses (the control)", () => {
    expect(SWEEP_LEDGER.length).toBeGreaterThan(0);
    for (const b of sweepBases()) {
      // (runSweep counts a case with no record that goes ahead as a fault: here that is the call going ahead.)
      for (const before of [b.text]) {
        const r = runSweep([{ file: b.file, place: "base", record: null, before, after: b.text }]);
        expect(r.counts.denied, `${b.file} re-saved`).toBe(0);
        expect(r.counts.faults).toBe(1);
      }
    }
  });
});

describe(`the sweep, ${PER_KIND} seeded cases a kind: each is denied, or goes ahead at a recorded place`, () => {
  it.each([...SWEEP_KINDS])("%s", (kind) => {
    const cases = sweepCases(kind, 39, PER_KIND);
    expect(cases.length).toBeGreaterThanOrEqual(300);
    const r = runSweep(cases);
    expect(r.faults, JSON.stringify(r.faults.slice(0, 3), null, 2)).toEqual([]);
    expect(r.counts.denied + r.counts.inert + r.counts.limit).toBe(cases.length);
    // Something is held at every kind; the sweep is no sweep if all of it went ahead.
    expect(r.counts.denied).toBeGreaterThan(0);
  });
});
