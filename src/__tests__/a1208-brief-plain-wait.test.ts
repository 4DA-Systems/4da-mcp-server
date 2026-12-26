// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-08, finding 1: the briefing said safe_to_delegate for a package declared at "latest"
 * whose newest release is inside the release-age hold, while dependency_check on the same input
 * answered wait and the same release declared by its number answered review_needed.
 * Seen on @aws-sdk/client-s3, wrangler and boto3 (packages that publish daily are always in this state).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { ResolvedDependency, VulnerabilityScanResult } from "../live/types.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { executeWhatShouldIKnow, type BriefingLiveIntel } from "../tools/what-should-i-know.js";
import { DECISIONS_TABLE_SQL } from "./helpers/briefing-stub.js";

const NOW = new Date();
const DAY = 86_400_000;
const daysAgo = (n: number) => new Date(NOW.getTime() - n * DAY).toISOString();

/** npm and PyPI: name -> version -> publish time. No advisory exists for any of them. */
let NPM: Record<string, Record<string, string>>;
let PYPI: Record<string, Record<string, string>>;

function stub() {
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    if (url.endsWith("/v1/querybatch")) {
      const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
      return json({ results: queries.map(() => ({ vulns: [] })) });
    }
    if (url === "https://api.osv.dev/v1/query") return json({ vulns: [] });
    if (url.includes("/v1/vulns/")) return json({}, 404);
    const pypiRelease = /^https:\/\/pypi\.org\/pypi\/([^/]+)\/([^/]+)\/json$/.exec(url);
    if (pypiRelease) {
      const name = Object.keys(PYPI).find((n) => n.toLowerCase() === decodeURIComponent(pypiRelease[1]).toLowerCase());
      const version = decodeURIComponent(pypiRelease[2]);
      return name && version in PYPI[name] ? json({ info: { name, version, requires_dist: null } }) : json({ message: "Not Found" }, 404);
    }
    const pypi = /^https:\/\/pypi\.org\/pypi\/([^/]+)\/json$/.exec(url);
    if (pypi) {
      const name = Object.keys(PYPI).find((n) => n.toLowerCase() === decodeURIComponent(pypi[1]).toLowerCase());
      if (!name) return json({ message: "Not Found" }, 404);
      return json({ info: { name }, releases: Object.fromEntries(Object.entries(PYPI[name]).map(([v, at]) => [v, [{ upload_time_iso_8601: at, yanked: false }]])) });
    }
    if (url.startsWith("https://api.npmjs.org/downloads/")) return json({ error: "not found" }, 404);
    const npm = /^https:\/\/registry\.npmjs\.org\/(.+)$/.exec(url);
    if (npm) {
      const name = decodeURIComponent(npm[1]);
      const doc = NPM[name];
      if (!doc) return json({ error: "Not found" }, 404);
      const versions = Object.keys(doc);
      return json({
        name,
        "dist-tags": { latest: versions[versions.length - 1] },
        versions: Object.fromEntries(versions.map((v) => [v, { name, version: v, dependencies: {} }])),
        time: { created: "2015-01-01T00:00:00.000Z", ...doc },
      });
    }
    return json({}, 404);
  });
}

let priorOffline: string | undefined;
beforeEach(() => {
  priorOffline = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
  clearNpmDownloadsMemo();
  NPM = {
    // The newest release is 0.9 days old; 4.171.0 is the settled one.
    wrangler: { "4.170.0": daysAgo(40), "4.171.0": daysAgo(10), "4.171.1": daysAgo(0.9) },
    // Every release is past the hold.
    express: { "5.1.0": daysAgo(400), "5.2.0": daysAgo(90), "5.3.0": daysAgo(30) },
    // A package first published this week: no settled release exists.
    "brand-new-thing": { "0.1.0": daysAgo(1.5), "0.1.1": daysAgo(0.5) },
  };
  PYPI = { boto3: { "1.44.18": daysAgo(9), "1.44.19": daysAgo(4), "1.44.20": daysAgo(0.4) } };
  stub();
});
afterEach(() => {
  vi.unstubAllGlobals();
  if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
  else process.env.FOURDA_OFFLINE = priorOffline;
});

function dep(name: string, version: string, ecosystem: ResolvedDependency["ecosystem"] = "npm"): ResolvedDependency {
  return { name, version, ecosystem, isDev: false, isDirect: true, devScopeKnown: true, target: null, platformActive: true, sourceDirs: ["d:/proj"] };
}

function briefingDb(): FourDADatabase {
  const instance = Object.create(FourDADatabase.prototype) as FourDADatabase;
  const raw = new Database(":memory:");
  // A database whose decisions can be read, with none recorded (helpers/briefing-stub.ts).
  raw.exec(DECISIONS_TABLE_SQL);
  (instance as unknown as { db: unknown }).db = raw;
  return instance;
}

function briefingIntel(deps: ResolvedDependency[]): BriefingLiveIntel {
  const live = new LiveIntelligence(new Database(":memory:"));
  const scan: VulnerabilityScanResult = {
    scannedAt: NOW.toISOString(),
    projectPath: "d:/proj",
    ecosystemsScanned: [deps[0].ecosystem],
    totalScanned: deps.length,
    totalVulnerable: 0,
    platformInactiveVulnerable: 0,
    bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
    vulnerabilities: [],
    cleanCount: deps.length,
    scanDurationMs: 1,
    cached: false,
    offline: false,
  };
  return {
    isEnabled: () => true,
    getProjectRoot: () => "d:/proj",
    ensureVulnerabilities: async () => scan,
    getVulnerabilities: () => scan,
    getResolvedDeps: () => deps,
    getAuditDeps: () => [],
    getReleaseSources: () => live.getReleaseSources(),
    getFixPathSources: () => live.getFixPathSources(),
    queryAdvisories: (d) => live.queryAdvisories(d),
  };
}

type Answer = Record<string, any>;
const check = async (ecosystem: string, pkg: string, to: string) =>
  ((await executeDependencyCheck(null, { items: [{ ecosystem, package: pkg, to }] } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW })) as unknown as { results: Answer[] }).results[0];
const brief = async (ecosystem: string, name: string, version: string, installed: ResolvedDependency[] = [dep("left-pad", "1.3.0")]) =>
  (await executeWhatShouldIKnow(
    briefingDb(),
    { task: `Add ${name} to the project`, packages: [{ ecosystem, name, version, public: true }] } as never,
    briefingIntel(installed),
  )) as Answer;

describe("finding 1: a package declared at latest whose newest release is inside the hold", () => {
  it.each([
    ["npm", "wrangler", "4.171.1", "4.171.0"],
    ["PyPI", "boto3", "1.44.20", "1.44.19"],
  ])("%s %s: dependency_check answers wait, and the briefing is not safe_to_delegate", async (ecosystem, name, young, settled) => {
    const dc = await check(ecosystem, name, "latest");
    expect(dc).toMatchObject({ to: young, verdict: "wait" });

    const b = await brief(ecosystem, name, "latest", [dep(ecosystem === "PyPI" ? "requests" : "left-pad", "1.3.0", ecosystem as "npm")]);
    expect(b.new_packages?.map((p: Answer) => [p.name, p.verdict, p.latest])).toEqual([[name, "wait", young]]);
    expect(b.delegation_assessment.level).toBe("review_needed");
    expect(b.delegation_assessment.reason).toContain(`the task adds ${name} (wait): the release it installs is inside the release-age hold`);
    expect(b.delegation_assessment.reason).toContain("write the settled release its new_packages entry names");
    // The entry itself names the release to write.
    expect(b.new_packages[0].reason).toContain(`Settled release to write instead: ${settled}`);
    expect(b.summary).toContain("Delegation: review_needed.");
    expect(JSON.stringify(b)).not.toContain("safe_to_delegate");
  });

  it("the two spellings of one release agree: latest and the young release by its number are both review_needed", async () => {
    const byTag = await brief("npm", "wrangler", "latest");
    const byNumber = await brief("npm", "wrangler", "4.171.1");
    expect(byTag.delegation_assessment.level).toBe("review_needed");
    expect(byNumber.delegation_assessment.level).toBe("review_needed");
  });

  it("with no settled release at all the level is still review_needed", async () => {
    const dc = await check("npm", "brand-new-thing", "latest");
    expect(dc.verdict).not.toBe("proceed");
    const b = await brief("npm", "brand-new-thing", "latest");
    expect(b.delegation_assessment.level).not.toBe("safe_to_delegate");
  });

  it("control: every release past the hold is proceed and stays safe_to_delegate", async () => {
    const dc = await check("npm", "express", "latest");
    expect(dc).toMatchObject({ to: "5.3.0", verdict: "proceed" });
    const b = await brief("npm", "express", "latest");
    expect(b.new_packages?.map((p: Answer) => [p.name, p.verdict])).toEqual([["express", "proceed"]]);
    expect(b.delegation_assessment.level).toBe("safe_to_delegate");
  });

  it("control: the settled release by its number is safe_to_delegate", async () => {
    const b = await brief("npm", "wrangler", "4.171.0");
    expect(b.delegation_assessment.level).toBe("safe_to_delegate");
  });
});
