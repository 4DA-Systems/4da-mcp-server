// SPDX-License-Identifier: Apache-2.0
/**
 * An incomplete scan is one of two things, and until 6.7.2 only the words of its note said which.
 *
 * - The advisory answers are incomplete: OSV.dev gave no answer for some dependencies, answered
 *   some only from an expired cached answer, or the record of a matched advisory was not read.
 *   The counts are not evidence, and calling again can change them.
 * - A part of the project was never read or sent: a requirement with no pinned version, a git
 *   dependency, a manifest with no lockfile, an ecosystem with no reader, a private dependency.
 *   The counts are evidence for the part that was read, and a second call answers the same.
 *
 * Both answer `coverage.complete: false` under a summary that starts NOT CHECKED. The
 * plan-execution harness (bench/plan-exec) read every such lead as the first kind unless its
 * words were on a list, and on 2026-12-14 failed its gate on uptime-kuma and formik with all 670
 * steps working and every lookup answered: this round's scan had begun to lead with dependencies
 * it only named under `coverage` before. The scan now says which kind it is in a field,
 * `coverage.osv_answers_complete`, and the harness gates on that field and reports the other kind.
 */

import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { conciseScanResult } from "../tools/vulnerability-scan-concise.js";
import { formatScanResult, mergeCoverage, osvAnswersComplete, type ScanContext } from "../tools/vulnerability-scan-format.js";
import { vulnerabilityCoverage } from "../live/scan-coverage.js";
import type { VulnerabilityScanResult } from "../live/types.js";
import { coverageGapsText, gateFindings, scanComplete, scanGaps, scanIncompleteWhy, totals, type ProjectResult } from "../../bench/plan-exec/lib.mjs";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } }, lodash: { latest: "4.17.21", versions: { "4.17.21": {} } } };
  h.PYPI = { six: { "1.17.0": {} }, thrift: { "0.22.0": {} }, requests: { "2.32.3": {} } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
});
afterEach(() => h.dispose());

/** An npm lockfile that installs ms from the registry and lodash from git (uptime-kuma's shape). */
function gitDependency(): void {
  const root = { name: "x", version: "1.0.0", dependencies: { ms: "2.1.3", lodash: "github:lodash/lodash#4.17.21" } };
  h.write("package.json", JSON.stringify(root));
  h.write(
    "package-lock.json",
    JSON.stringify({
      name: "x",
      lockfileVersion: 3,
      packages: {
        "": root,
        "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz" },
        "node_modules/lodash": { version: "4.17.21", resolved: "git+ssh://git@github.com/lodash/lodash.git#c6e281b878b315c7a10d90f9c2af4cdb112d9625" },
      },
    }),
  );
}

/** Projects whose own dependencies were not all read or sent, with every lookup answered. */
const COVERAGE_GAPS: Array<{ name: string; make: () => void; gaps: Record<string, number> }> = [
  { name: "a dependency installed from git", make: gitDependency, gaps: { not_checkable: 1 } },
  { name: "a requirement with no pinned version", make: () => h.write("requirements.txt", "six==1.17.0\nthrift>=0.8.0\n"), gaps: { unpinned_requirements: 1 } },
  {
    name: "a manifest of an ecosystem the server does not read",
    make: () => {
      h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
      h.write("pom.xml", "<project><modelVersion>4.0.0</modelVersion><groupId>x</groupId><artifactId>y</artifactId><version>1</version></project>\n");
    },
    gaps: { not_covered: 1 },
  },
  {
    name: "a manifest with no lockfile beside pinned requirements",
    make: () => {
      h.write("requirements.txt", "six==1.17.0\n");
      h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { ms: "^2.1.0", lodash: "^4.17.0" } }));
    },
    gaps: { unresolved_manifests: 1 },
  },
];

describe("vulnerability_scan says which kind of gap an incomplete answer has", () => {
  it.each(COVERAGE_GAPS)("$name: NOT CHECKED and complete: false, with osv_answers_complete: true", async ({ make }) => {
    make();
    for (const response_format of ["concise", "detailed"]) {
      const r = await h.scan({ response_format });
      expect(r.summary, response_format).toMatch(/^NOT CHECKED: /);
      expect(r.coverage.complete, response_format).toBe(false);
      expect(r.coverage.osv_answers_complete, response_format).toBe(true);
      expect(r.coverage.unchecked_dependencies, response_format).toBeUndefined();
    }
  });

  it("OSV.dev unreachable: osv_answers_complete is false, in both formats", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    h.down.add("api.osv.dev");
    for (const response_format of ["concise", "detailed"]) {
      const r = await h.scan({ response_format });
      expect(r.summary, response_format).toMatch(/^NOT CHECKED: .*1 of 1 dependencies have no vulnerability answer/);
      expect(r.coverage, response_format).toMatchObject({ complete: false, osv_answers_complete: false, unchecked_dependencies: 1 });
    }
  });

  it("both at once: the git dependency is named and osv_answers_complete is false", async () => {
    gitDependency();
    h.down.add("api.osv.dev");
    const r = await h.scan({ response_format: "detailed" });
    expect(r.coverage).toMatchObject({ complete: false, osv_answers_complete: false, unchecked_dependencies: 1, not_checkable_count: 1 });
  });

  it("a scan that left nothing out says it too", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    for (const response_format of ["concise", "detailed"]) {
      const r = await h.scan({ response_format });
      expect(r.coverage, response_format).toMatchObject({ complete: true, osv_answers_complete: true });
    }
  });
});

/** A scan result of 40 dependencies, every one answered. */
const result = (extra: Partial<VulnerabilityScanResult> = {}): VulnerabilityScanResult => ({
  scannedAt: "2026-12-15T00:00:00.000Z", projectPath: "/proj", ecosystemsScanned: ["npm"], totalScanned: 40, totalVulnerable: 0, platformInactiveVulnerable: 0,
  bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 }, vulnerabilities: [], cleanCount: 40, scanDurationMs: 1, cached: false, offline: false,
  unchecked: 0, uncheckedReason: null, staleAnswers: 0, ...extra,
});
const ctx: ScanContext = { resolution: null, reResolvedThisCall: false, drift: [], includeDev: true };
const PRIVATE = { privateExcluded: { count: 3, dependencies: [{ name: "colorama", version: "0.4.6", ecosystem: "PyPI", reason: "the lockfile takes it from a private index" }] } } as unknown as Partial<VulnerabilityScanResult>;
const answers = (extra: Partial<VulnerabilityScanResult>) => {
  const full = formatScanResult(result(extra), undefined, ctx);
  return { full: full as unknown as Record<string, any>, concise: conciseScanResult(full) as unknown as Record<string, any> };
};

describe("osv_answers_complete over the gaps of the OSV.dev read itself", () => {
  it("answers from an expired cache only: false, with the count (stale_dependencies was not in the scan's coverage)", () => {
    const { full, concise } = answers({ staleAnswers: 4, staleReason: "OSV.dev unreachable (fetch failed)" });
    for (const r of [full, concise]) {
      expect(r.summary).toMatch(/^STALE: /);
      expect(r.coverage).toMatchObject({ complete: false, osv_answers_complete: false, unchecked_dependencies: 0, stale_dependencies: 4 });
    }
  });

  it("a matched advisory whose record was not read: false", () => {
    const { full, concise } = answers({ detailsUnchecked: ["GHSA-aaaa-bbbb-cccc"] });
    for (const r of [full, concise]) expect(r.coverage).toMatchObject({ complete: false, osv_answers_complete: false, details_unchecked: 1 });
  });

  it("private dependencies never sent, every other answered: true", () => {
    const { full, concise } = answers(PRIVATE);
    for (const r of [full, concise]) {
      expect(r.summary).toMatch(/^NOT CHECKED \(private\)/);
      expect(r.coverage).toMatchObject({ complete: false, osv_answers_complete: true, unchecked_dependencies: 0, private_dependencies: 3 });
    }
  });

  it("private dependencies beside expired answers: false (the two read the same by every other field)", () => {
    const { full } = answers({ ...PRIVATE, staleAnswers: 4, staleReason: "OSV.dev unreachable (fetch failed)" });
    expect(full.coverage).toMatchObject({ osv_answers_complete: false, private_dependencies: 3, stale_dependencies: 4, unchecked_dependencies: 0 });
  });

  it("osvAnswersComplete and mergeCoverage, on the coverage of each result", () => {
    const of = (extra: Partial<VulnerabilityScanResult>) => vulnerabilityCoverage(result(extra), { enabled: true });
    expect(osvAnswersComplete(null)).toBe(true);
    expect(osvAnswersComplete(of(PRIVATE))).toBe(true);
    expect(osvAnswersComplete(of({ unchecked: 2, uncheckedReason: "OSV.dev unreachable" }))).toBe(false);
    expect(osvAnswersComplete(of({ staleAnswers: 1 }))).toBe(false);
    expect(osvAnswersComplete(of({ detailsUnchecked: ["GHSA-aaaa-bbbb-cccc"] }))).toBe(false);
    expect(mergeCoverage(null, of({ staleAnswers: 4 }))).toMatchObject({ stale_dependencies: 4, unchecked_dependencies: 0 });
    expect(mergeCoverage(null, of(PRIVATE))?.stale_dependencies).toBeUndefined();
  });
});

describe("bench/plan-exec gates on the advisory answers and reports what was not read", () => {
  it.each(COVERAGE_GAPS)("$name: the counts are evidence, and the gap is reported", async ({ make, gaps }) => {
    make();
    const r = await h.scan({ response_format: "detailed" });
    expect(scanComplete(r)).toBe(true);
    expect(scanIncompleteWhy(r)).toBeNull();
    expect(scanGaps(r)).toEqual({ advisory: {}, coverage: gaps });
  });

  it("OSV.dev unreachable: not evidence, alone or beside a git dependency", async () => {
    gitDependency();
    h.down.add("api.osv.dev");
    const r = await h.scan({ response_format: "detailed" });
    expect(scanComplete(r)).toBe(false);
    expect(scanGaps(r)).toEqual({ advisory: { unchecked_dependencies: 1 }, coverage: { not_checkable: 1 } });
    expect(scanIncompleteWhy(r)).toBe("unchecked_dependencies 1");
  });

  it("expired answers and unread advisory records: not evidence; private dependencies only: evidence", () => {
    const stale = answers({ staleAnswers: 4, staleReason: "OSV.dev unreachable (fetch failed)" }).full;
    expect(scanComplete(stale)).toBe(false);
    expect(scanIncompleteWhy(stale)).toBe("stale_dependencies 4");
    const details = answers({ detailsUnchecked: ["GHSA-aaaa-bbbb-cccc"] }).full;
    expect(scanComplete(details)).toBe(false);
    expect(scanIncompleteWhy(details)).toBe("details_unchecked 1");
    const priv = answers(PRIVATE).full;
    expect(scanComplete(priv)).toBe(true);
    expect(scanGaps(priv)).toEqual({ advisory: {}, coverage: { private_dependencies: 3 } });
    const both = answers({ ...PRIVATE, staleAnswers: 4 }).full;
    expect(scanComplete(both)).toBe(false);
  });

  it("a complete scan is evidence and has no gap", async () => {
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
    const r = await h.scan({ response_format: "detailed" });
    expect(scanComplete(r)).toBe(true);
    expect(scanGaps(r)).toEqual({ advisory: {}, coverage: {} });
  });

  it("the field is not taken on trust against the rest of coverage", () => {
    const lead = "NOT CHECKED: 1 dependency is installed from git, a URL or a local archive (lodash), which the registry package's advisories do not describe.";
    const gap = { complete: false, osv_answers_complete: true, lockfiles_not_scanned: 0, not_checkable_count: 1 };
    expect(scanComplete({ summary: lead, coverage: gap })).toBe(true);
    // A count that contradicts it.
    for (const count of ["unchecked_dependencies", "stale_dependencies", "details_unchecked"]) expect(scanComplete({ summary: lead, coverage: { ...gap, [count]: 2 } }), count).toBe(false);
    // The field itself.
    expect(scanComplete({ summary: lead, coverage: { ...gap, osv_answers_complete: false } })).toBe(false);
    expect(scanIncompleteWhy({ summary: lead, coverage: { ...gap, osv_answers_complete: false } })).toBe("osv_answers_complete: false");
    // A walk that stopped early: the scan before the run and the one after may not have reached the same files.
    expect(scanComplete({ summary: lead, coverage: { ...gap, walk_truncated: true } })).toBe(false);
    expect(scanIncompleteWhy({ summary: lead, coverage: { ...gap, walk_truncated: true } })).toBe("walk_truncated");
    // A lead that no field of coverage accounts for.
    const bare = { summary: "NOT CHECKED: something this harness has no field for.", coverage: { complete: false, osv_answers_complete: true, lockfiles_not_scanned: 0 } };
    expect(scanComplete(bare)).toBe(false);
    expect(scanIncompleteWhy(bare)).toBe("a NOT CHECKED or STALE lead that no coverage field accounts for");
    expect(scanComplete({ summary: "STALE: 4 answers have expired.", coverage: { complete: false, osv_answers_complete: true, lockfiles_not_scanned: 0 } })).toBe(false);
  });

  it("an answer without the field (6.7.1 and older) is still read by its words: a git dependency there is not on the list", () => {
    const lead = "NOT CHECKED: 1 dependency is installed from git, a URL or a local archive (lodash), which the registry package's advisories do not describe.";
    const old = { summary: lead, coverage: { complete: false, lockfiles_not_scanned: 0, not_checkable_count: 1 } };
    expect(scanComplete(old)).toBe(false);
    expect(scanIncompleteWhy(old)).toBe("by the words of its summary: this server sends no osv_answers_complete");
  });

  const project = (extra: Partial<ProjectResult>): ProjectResult => ({
    id: "formik",
    order_source: "run_order",
    attribution: "in_run_order",
    counts: { steps: 39, steps_run: 39, steps_failed: 0, steps_refused: 0, steps_without_effect: 2, steps_lowering: 0, steps_lowering_earlier: 0 },
    advisories: { before: 431, after: 307 },
    prediction: { vulnerable_copies_before: 0, predicted_remaining: 0, remaining: 0, vulnerable_copies_after: 0, planned_but_remained: [], new_vulnerable_copies: 0 },
    ...extra,
  });
  const gate = (p: ProjectResult) => gateFindings(totals([p]), { max_failed_steps: 0 }, [p]);

  it("the gate passes a project whose scans only left a part unread, and fails one whose advisory answers stayed incomplete", () => {
    expect(gate(project({ scan_incomplete: false, coverage_gaps: { before: { not_checkable: 2, manifests_without_lockfile: 3 }, after: { not_checkable: 2, manifests_without_lockfile: 3 } } }))).toEqual([]);
    expect(gate(project({ scan_incomplete: true, scan_incomplete_why: "after the run: unchecked_dependencies 12" }))).toEqual([
      "formik: a scan stayed NOT CHECKED (after the run: unchecked_dependencies 12), so its advisory counts are not evidence",
    ]);
    expect(gate(project({ scan_incomplete: true }))).toEqual(["formik: a scan stayed NOT CHECKED, so its advisory counts are not evidence"]);
  });

  it("coverageGapsText says a project's gaps in words, singular and plural", () => {
    expect(coverageGapsText({ not_checkable: 2, manifests_without_lockfile: 1, private_dependencies: 1200 })).toBe(
      "2 dependencies installed from git, a URL or a local archive, 1 manifest below the root with no lockfile, 1,200 private dependencies never sent",
    );
    expect(coverageGapsText({})).toBe("");
    expect(coverageGapsText(undefined)).toBe("");
  });
});
