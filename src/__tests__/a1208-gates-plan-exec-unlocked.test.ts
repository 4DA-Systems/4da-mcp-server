// SPDX-License-Identifier: Apache-2.0
/**
 * The plan-exec harness and a manifest below the root with no lockfile.
 *
 * Since 6.7.1 vulnerability_scan leads NOT CHECKED when such a manifest declares dependencies
 * (audit 2026-12-08, finding 13). The harness read every leading NOT CHECKED as "the counts are
 * not evidence", so formik, vue-core and crewAI failed the gate on run 48217454385 with every
 * lookup answered. Like a private dependency or an unreadable file, the gap is named on every
 * attempt, before the run and after it, and the counts are evidence for the lockfiles read.
 */

import { describe, expect, it } from "vitest";
import { scanComplete } from "../../bench/plan-exec/lib.mjs";

const LEAD = "NOT CHECKED: 12 manifests below the root have no lockfile (app/package.json, examples/basic/package.json, ...), so the 56 dependencies they declare were never resolved to installed versions or checked. The counts in this answer cover the lockfiles that were read, not the whole project.";
const coverage = { complete: false, unchecked_dependencies: 0, lockfiles_not_scanned: 0, manifests_without_lockfile_count: 12 };

describe("scanComplete beside manifests with no lockfile", () => {
  it("the counts are evidence when that is the only gap", () => {
    expect(scanComplete({ summary: LEAD, coverage })).toBe(true);
    expect(scanComplete({ summary: LEAD.replace("12 manifests below the root have", "1 manifest below the root has"), coverage: { ...coverage, manifests_without_lockfile_count: 1 } })).toBe(true);
  });

  it("with an unreadable file named first as well", () => {
    const summary = `NOT CHECKED: UNREADABLE: 2 files could not be read, so their dependencies were not checked: a/pyproject.toml. ${LEAD}`;
    expect(scanComplete({ summary, coverage: { ...coverage, unreadable_lockfiles: ["a/pyproject.toml"] } })).toBe(true);
  });

  it("not when lookups are missing too, the data is stale, or the lead is another gap", () => {
    expect(scanComplete({ summary: LEAD, coverage: { ...coverage, unchecked_dependencies: 3 } })).toBe(false);
    expect(scanComplete({ summary: `${LEAD} STALE: 4 answers are older than a day.`, coverage })).toBe(false);
    expect(scanComplete({ summary: `NOT CHECKED: OSV.dev did not answer for 12 of 300 dependencies. ${LEAD}`, coverage })).toBe(false);
    expect(scanComplete({ summary: LEAD, coverage: { ...coverage, lockfiles_not_scanned: 1 } })).toBe(false);
    // The words without the coverage field that backs them are not taken on trust.
    expect(scanComplete({ summary: LEAD, coverage: { ...coverage, manifests_without_lockfile_count: 0 } })).toBe(false);
  });
});
