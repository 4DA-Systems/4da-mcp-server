// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, A1: a scan row's structured fields contradicted its own sentence. traefik's row
 * gave `github.com/gorilla/websocket v1.5.0 -> v1.5.3` with `fix_checked: "all_advisories"` and no
 * other field, while its recommendation said, correctly, "1.5.3 remains affected by GO-2026-6278 (no
 * fix published): it affects every newer release too" (GO-2026-6278's second range starts at 1.5.3 and
 * is fixed only at a pseudo-version). The advisories a fix target still has are now in the row
 * (`remains_affected_by`) and in fix_targets, so the fields say what the sentence says.
 *
 * The fixture is that shape: one advisory fixed in 1.5.3, and one affecting the installed 1.5.0 and,
 * by a second range, 1.5.3 and every later release.
 */

import { describe, it, expect, beforeAll, afterAll, afterEach, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { LiveIntelligence } from "../live/index.js";
import { advisoryRanges, type AdvisoryRanges } from "../live/osv-ranges.js";
import { restampDepContext } from "../live/osv-scanner.js";
import type { FixPathSources } from "../live/fix-paths.js";
import { executeVulnerabilityScan } from "../tools/vulnerability-scan.js";
import type { FourDADatabase } from "../db.js";
import type { OsvVulnerability, ResolvedDependency, VulnerabilityEntry, VulnerabilityScanResult } from "../live/types.js";

const noDb = null as unknown as FourDADatabase;
const PKG = "wslike";
const rec = (id: string, ranges: Array<Array<Record<string, string>>>): OsvVulnerability => ({
  id,
  affected: [{ package: { name: PKG, ecosystem: "crates.io" }, ranges: ranges.map((events) => ({ type: "SEMVER", events })) }],
});
const FIXED = rec("GHSA-fixd-in15-3aaa", [[{ introduced: "0" }, { fixed: "1.5.3" }]]);
const STILL = rec("GHSA-stil-l153-bbbb", [[{ introduced: "0" }, { fixed: "1.5.1" }], [{ introduced: "1.5.3" }]]);
const LIST: AdvisoryRanges[] = [FIXED, STILL].map((v) => advisoryRanges(v, PKG, "crates.io")!);
const VERSIONS = ["1.5.0", "1.5.1", "1.5.2", "1.5.3"];

const sources = (list: AdvisoryRanges[]) =>
  ({
    packageAdvisories: async () => list,
    publishedVersions: async () => VERSIONS,
    releaseFacts: async () => ({ versions: VERSIONS, withdrawn: [], latest: "1.5.3", deprecatedLatest: null }),
  }) as unknown as FixPathSources;

function entry(dep: ResolvedDependency, id: string, fixed: string): VulnerabilityEntry {
  return restampDepContext(
    {
      package: "", currentVersion: "", ecosystem: "crates.io", isDev: false, isDirect: false, devScopeKnown: true,
      vulnId: id, aliases: [], severity: "high", cvssScore: 7.5, summary: `${id} summary`, fixedVersion: fixed,
      published: "2026-01-01T00:00:00Z", references: [], target: null, platformActive: true, sourceDirs: [],
    } as VulnerabilityEntry,
    dep,
  );
}

let root: string;
beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1201-remains-"));
  fs.writeFileSync(path.join(root, "Cargo.lock"), ["[[package]]", `name = "${PKG}"`, 'version = "1.5.0"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', ""].join("\n"));
});
afterAll(() => fs.rmSync(root, { recursive: true, force: true }));
afterEach(() => vi.restoreAllMocks());

async function scan(params: Record<string, unknown>, list: AdvisoryRanges[], affecting: Array<[OsvVulnerability, string]>): Promise<Record<string, any>> {
  const prior = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
  const li = new LiveIntelligence(new Database(":memory:"));
  if (prior !== undefined) process.env.FOURDA_OFFLINE = prior;
  const scanOf = async (deps: ResolvedDependency[], projectPath: string): Promise<VulnerabilityScanResult> => {
    const vulnerabilities = deps.flatMap((d) => (d.name === PKG && d.version === "1.5.0" ? affecting.map(([v, fix]) => entry(d, v.id, fix)) : []));
    return {
      scannedAt: new Date().toISOString(), projectPath, ecosystemsScanned: ["crates.io"], totalScanned: deps.length, totalVulnerable: 1,
      platformInactiveVulnerable: 0, bySeverity: { critical: 0, high: vulnerabilities.length, medium: 0, low: 0, unknown: 0 }, vulnerabilities,
      cleanCount: deps.length - 1, scanDurationMs: 1, cached: false, offline: false,
    };
  };
  (li as unknown as { osvScanner: { scan: typeof scanOf } }).osvScanner = { scan: scanOf } as never;
  li.initFromDependencyGroups([{ dir: root, language: "rust", deps: [], devDeps: [] }]);
  vi.spyOn(li, "getFixPathSources").mockReturnValue(sources(list));
  vi.spyOn(process, "cwd").mockReturnValue(root);
  return (await executeVulnerabilityScan(noDb, params, li)) as Record<string, any>;
}

describe("A1: a row whose fix still has an advisory says so in its fields, as its sentence does", () => {
  it("concise row and fix_targets name the advisory the target keeps; the recommendation says the same", async () => {
    const concise = await scan({}, LIST, [[FIXED, "1.5.3"], [STILL, "1.5.1"]]);
    const row = concise.vulnerable_packages[0];
    expect(row).toMatchObject({ package: PKG, fixed_version: "1.5.3", fix_checked: "all_advisories", remains_affected_by: ["GHSA-stil-l153-bbbb"] });
    expect(concise.recommendations.join(" ")).toContain("1.5.3 remains affected by GHSA-stil-l153-bbbb (no fix published)");
    const detailed = await scan({ response_format: "detailed" }, LIST, [[FIXED, "1.5.3"], [STILL, "1.5.1"]]);
    expect(detailed.fix_targets[`${PKG}@1.5.0`]).toMatchObject({ target: "1.5.3", checked: "all_advisories", remains_affected_by: ["GHSA-stil-l153-bbbb"] });
  });

  it("every row the field is set on agrees with the sentence: a target that clears everything has no such field", async () => {
    const clean = [advisoryRanges(FIXED, PKG, "crates.io")!];
    const concise = await scan({}, clean, [[FIXED, "1.5.3"]]);
    expect(concise.vulnerable_packages[0]).toMatchObject({ fixed_version: "1.5.3", fix_checked: "all_advisories" });
    expect(concise.vulnerable_packages[0]).not.toHaveProperty("remains_affected_by");
    expect(concise.recommendations.join(" ")).not.toContain("remains affected");
  });
});
