// SPDX-License-Identifier: Apache-2.0
/**
 * what_should_i_know and the packages a task adds (audit 2026-11-11, M14).
 *
 * `{ task: "add the lodahs package" }` came back safe_to_delegate: the briefing only asked which
 * of the project's own dependencies the task names, and `lodahs` (a name npm took down as
 * malware, MAL-2025-25502) is not one of them. The briefing now runs dependency_check's
 * name-level checks on what a task adds.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import type { OsvVulnerability, ResolvedDependency, VulnerabilityScanResult } from "../live/types.js";
import { detectNewPackages } from "../tools/briefing-new-packages.js";
import { executeWhatShouldIKnow, type BriefingLiveIntel } from "../tools/what-should-i-know.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { waitingWords, nearMissHint } from "./helpers/a1127-task-packages.js";
import { DECISIONS_TABLE_SQL } from "./helpers/briefing-stub.js";

/** The dependency_check call an agent makes for the unverified words (fourth blind check: the answer itself holds no arguments). */
const follow = (r: unknown) => ({
  items: (waitingWords(r) ?? []).map((w) => ({ ecosystem: w.read_as as "npm", package: w.word, to: w.version ?? "latest" })),
});

const dep = (name: string, version: string, ecosystem: ResolvedDependency["ecosystem"] = "npm"): ResolvedDependency => ({
  name,
  version,
  ecosystem,
  isDev: false,
  isDirect: true,
  devScopeKnown: true,
  target: null,
  platformActive: true,
  sourceDirs: ["d:/proj"],
});
const DEPS = [dep("express", "5.1.0"), dep("lodash", "4.17.21"), dep("serde", "1.0.229", "crates.io")];

describe("detectNewPackages: the names a task is about to add", () => {
  const names = (task: string, deps: ResolvedDependency[] = DEPS) => detectNewPackages(task, deps).map((p) => `${p.ecosystem}:${p.name}`);

  it.each([
    ["add the lodahs package", ["npm:lodahs"]],
    ["Add the `lodahs` package to the API", ["npm:lodahs"]],
    ["install lodahs", ["npm:lodahs"]],
    ["npm install lodahs expres", ["npm:lodahs", "npm:expres"]],
    ["run `pnpm add -D reactt` in the web app", ["npm:reactt"]],
    ["yarn add left-pad@1.3.0 and wire it in", ["npm:left-pad"]],
    ["add a dependency on left-pad", ["npm:left-pad"]],
    ["use the left-pad library for padding", ["npm:left-pad"]],
    ["add package lodahs and expres", ["npm:lodahs", "npm:expres"]],
    ["Add `expres` and set up a basic server", ["npm:expres"]],
    ["add expres to package.json", ["npm:expres"]],
    ["pip install reqeusts", ["PyPI:reqeusts"]],
    ["uv add httpx==0.27.0", ["PyPI:httpx"]],
    ["cargo add serde_jsn", ["crates.io:serde_jsn"]],
    ["add the tokio crate", ["crates.io:tokio"]],
    ["go get github.com/labstack/echo/v4", ["Go:github.com/labstack/echo/v4"]],
    ["install @scope/some-pkg", ["npm:@scope/some-pkg"]],
  ])("%s", (task, expected) => {
    expect(names(task)).toEqual(expected);
  });

  it.each([
    "add tests to the auth package",
    "add error handling to the parser",
    "add routes to the app",
    "add logging and retry around the upload",
    "fix the login bug",
    "upgrade lodash to 4.17.21",
    "add express middleware for auth",
    "run npm install and then the tests",
    "npm install in the frontend folder",
    "use the latest version of the package",
    "add a new dependency",
    "install dependencies",
    "add the missing dependency",
    "refactor the module loader to use async imports",
  ])("names nothing: %s", (task) => {
    expect(names(task)).toEqual([]);
  });

  it("a package the project already has is not a new one, and at most eight are read", () => {
    expect(names("add the lodash package")).toEqual([]);
    expect(names("npm install lodash lodahs")).toEqual(["npm:lodahs"]);
    expect(names("npm install aaa bbb ccc ddd eee")).toHaveLength(5);
    expect(names("npm install a1 a2 a3 a4 a5 a6 a7 a8 a9 a10")).toHaveLength(8);
  });

  it("prose without a manager word takes the project's ecosystem", () => {
    const rust = [dep("serde", "1.0.229", "crates.io"), dep("tokio", "1.40.0", "crates.io")];
    expect(names("add the anyhow dependency", rust)).toEqual(["crates.io:anyhow"]);
    expect(names("add the anyhow dependency", [])).toEqual(["npm:anyhow"]);
  });
});

// ---------------------------------------------------------------------------------------------
// The briefing, over stubbed registries and OSV
// ---------------------------------------------------------------------------------------------

interface Pkg {
  created?: string;
  latest: string;
  versions: Record<string, string>;
  unpublished?: Record<string, string>;
}
let NPM: Record<string, Pkg>;
let OSV: OsvVulnerability[];
let DOWNLOADS: Record<string, number>;
let REGISTRY_DOWN: boolean;
/** Every URL the briefing fetched, to prove a word was never looked up. */
let ASKED: string[];

function stub() {
  vi.stubGlobal("fetch", async (input: string | URL, init?: RequestInit) => {
    const url = String(input);
    ASKED.push(init?.body ? `${url} ${String(init.body)}` : url);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
    // OSV answers by ecosystem and name, as the real one does.
    const recordsFor = (name: string, ecosystem?: string) => OSV.filter((v) => v.affected?.some((a) => a.package?.name === name && (!ecosystem || a.package?.ecosystem === ecosystem)));
    if (url.endsWith("/v1/querybatch")) {
      const { queries } = JSON.parse(String(init?.body)) as { queries: Array<{ package: { name: string; ecosystem: string }; version: string }> };
      return json({ results: queries.map((q) => ({ vulns: recordsFor(q.package.name, q.package.ecosystem).map((v) => ({ id: v.id, modified: "2026-11-01T00:00:00Z" })) })) });
    }
    if (url.includes("/v1/vulns/")) {
      const found = OSV.find((v) => v.id === decodeURIComponent(url.split("/v1/vulns/")[1]));
      return found ? json(found) : json({}, 404);
    }
    if (url === "https://api.osv.dev/v1/query") {
      const q = JSON.parse(String(init?.body)) as { package: { name: string; ecosystem: string } };
      return json({ vulns: recordsFor(q.package.name, q.package.ecosystem) });
    }
    const downloads = /^https:\/\/api\.npmjs\.org\/downloads\/point\/last-week\/(.+)$/.exec(url);
    if (downloads) {
      const asked = decodeURIComponent(downloads[1]).split(",");
      if (asked.length === 1) return asked[0] in DOWNLOADS ? json({ downloads: DOWNLOADS[asked[0]], package: asked[0] }) : json({ error: "not found" }, 404);
      return json(Object.fromEntries(asked.map((n) => [n, n in DOWNLOADS ? { downloads: DOWNLOADS[n], package: n } : null])));
    }
    const npm = /^https:\/\/registry\.npmjs\.org\/(.+)$/.exec(url);
    if (npm) {
      if (REGISTRY_DOWN) return new Response("bad gateway", { status: 502 });
      const name = decodeURIComponent(npm[1]);
      const doc = NPM[name];
      if (!doc) return json({ error: "Not found" }, 404);
      return json({
        name,
        "dist-tags": { latest: doc.latest },
        versions: Object.fromEntries(Object.keys(doc.versions).map((v) => [v, { name, version: v, dependencies: {} }])),
        time: { created: doc.created ?? "2015-01-01T00:00:00.000Z", ...doc.versions, ...(doc.unpublished ?? {}) },
      });
    }
    return json({}, 404);
  });
}

function createDb(): FourDADatabase {
  const raw = new Database(":memory:");
  // A database whose decisions can be read, with none recorded (helpers/briefing-stub.ts).
  raw.exec(DECISIONS_TABLE_SQL);
  const instance = Object.create(FourDADatabase.prototype) as FourDADatabase;
  (instance as any).db = raw;
  return instance;
}

const READY_SCAN: VulnerabilityScanResult = {
  scannedAt: new Date().toISOString(),
  projectPath: "d:/proj",
  ecosystemsScanned: ["npm"],
  totalScanned: 3,
  totalVulnerable: 0,
  platformInactiveVulnerable: 0,
  bySeverity: { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 },
  vulnerabilities: [],
  cleanCount: 3,
  scanDurationMs: 5,
  cached: false,
  offline: false,
};

/** The project's scan state under the test's control; registry and OSV lookups through the real live layer. */
function intel(scan: VulnerabilityScanResult | null = READY_SCAN, over: Partial<BriefingLiveIntel> = {}): BriefingLiveIntel {
  const live = new LiveIntelligence(new Database(":memory:"));
  return {
    isEnabled: () => true,
    getProjectRoot: () => "d:/proj",
    ensureVulnerabilities: async () => scan,
    getVulnerabilities: () => scan,
    getResolvedDeps: () => DEPS,
    getAuditDeps: () => [],
    getReleaseSources: () => live.getReleaseSources(),
    getFixPathSources: () => live.getFixPathSources(),
    queryAdvisories: (deps) => live.queryAdvisories(deps),
    ...over,
  };
}

let db: FourDADatabase;
let priorOffline: string | undefined;
beforeEach(() => {
  priorOffline = process.env.FOURDA_OFFLINE;
  delete process.env.FOURDA_OFFLINE;
  clearNpmDownloadsMemo();
  db = createDb();
  REGISTRY_DOWN = false;
  ASKED = [];
  DOWNLOADS = { express: 195_493_804, expres: 5216, lodash: 202_301_867 };
  NPM = {
    // npm took it down: only the security placeholder is listed.
    lodahs: { latest: "0.0.1-security", versions: { "0.0.1-security": "2025-06-01T00:00:00.000Z" }, unpublished: { "1.0.0": "2025-05-30T00:00:00.000Z" } },
    expres: { created: "2012-10-10T03:49:52.879Z", latest: "0.0.5", versions: { "0.0.5": "2012-10-10T03:49:52.879Z" } },
    "left-pad": { latest: "1.3.0", versions: { "1.2.0": "2017-01-01T00:00:00.000Z", "1.3.0": "2018-04-01T00:00:00.000Z" } },
  };
  OSV = [
    { id: "MAL-2025-25502", aliases: [], summary: "Malicious code in lodahs (npm)", affected: [{ package: { name: "lodahs", ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] } as unknown as OsvVulnerability,
  ];
  stub();
});
afterEach(() => {
  vi.unstubAllGlobals();
  if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
  else process.env.FOURDA_OFFLINE = priorOffline;
});

describe("what_should_i_know: a task that adds a package", () => {
  it("\"add the lodahs package\" is never safe: a near-miss of lodash, noted offline, and dependency_check finds the malware", async () => {
    // Fourth blind check of the 2026-11-25 fixes, item 4: a near-miss of a popular name is listed in
    // task_packages.to_confirm with a spelling note; review_needed led by NOT ASSESSED, never a hold.
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the lodahs package" }, intel());
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    expect(r.delegation_assessment.reason).toMatch(/^1 name the task may mean as packages waits for your confirmation/);
    expect(r.new_packages).toBeUndefined();
    expect(ASKED.some((u) => u.includes("lodahs"))).toBe(false);
    expect(waitingWords(r)).toEqual([{ word: "lodahs", read_as: "npm or crates.io", hint: nearMissHint("lodash") }]);
    // Called for it, dependency_check finds the malware.
    const check = (await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: "lodahs", to: "latest" }] }, intel() as never)) as { results: Array<{ ecosystem: string; verdict: string }> };
    expect(check.results.find((x) => x.ecosystem === "npm")).toMatchObject({ verdict: "avoid" });
  });

  it("a project with more Python than npm: a bare name PyPI lacks is checked on npm too, and its malware is found (blind audit replay 2026-11-14)", async () => {
    const mixed = [dep("lodash", "4.17.21"), dep("requests", "2.32.3", "PyPI"), dep("urllib3", "2.2.2", "PyPI"), dep("idna", "3.7", "PyPI")];
    expect(detectNewPackages("add the lodahs package", mixed)).toEqual([{ name: "lodahs", ecosystem: "PyPI", alternatives: ["npm"], guessed: true }]);
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the lodahs package" }, intel(READY_SCAN, { getResolvedDeps: () => mixed }));
    // The task names no manager or file: the word is read as either, never one picked silently.
    expect(waitingWords(r)).toEqual([{ word: "lodahs", read_as: "PyPI or npm", hint: nearMissHint("lodash") }]);
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
  });

  it("a stated ecosystem is never second-guessed: \"pip install lodahs\" stays PyPI", () => {
    const mixed = [dep("lodash", "4.17.21"), dep("requests", "2.32.3", "PyPI")];
    expect(detectNewPackages("pip install lodahs", mixed)).toEqual([{ name: "lodahs", ecosystem: "PyPI" }]);
  });

  it("the same when the project scan is not ready: never safe", async () => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the lodahs package" }, intel(null));
    expect(r.scan_status).toBe("unavailable");
    expect(r.delegation_assessment.level).not.toBe("safe_to_delegate");
    expect(waitingWords(r)).toMatchObject([{ word: "lodahs", hint: nearMissHint("lodash") }]);
  });

  it("a near-miss of a popular package is noted with the name it likely meant, and review_needed", async () => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "npm install expres" }, intel());
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    expect(r.delegation_assessment.reason).not.toContain("a human decides once it has");
    expect(waitingWords(r)).toEqual([{ word: "expres", read_as: "npm", hint: nearMissHint("express") }]);
    // And with no ready scan the note still stands, beside the note that the rest is unreviewed.
    const cold = await executeWhatShouldIKnow(db, { packages: [], task: "npm install expres" }, intel(null));
    expect(cold.delegation_assessment.level).not.toBe("safe_to_delegate");
    expect(waitingWords(cold)).toMatchObject([{ word: "expres", hint: nearMissHint("express") }]);
  });

  it("a name the registry does not have is review_needed (a private package, a typo, or a hallucinated name)", async () => {
    // Final design of the 2026-11-25 fixes: the briefing looks a name up only when the project uses it or it is
    // exactly a name of a bundled list; any other name is listed in task_packages.to_confirm (not sent by the briefing),
    // and a near-miss of a popular name is judged offline: review_needed, did you mean.
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the frobnicate-internal package" }, intel());
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    expect(r.new_packages).toBeUndefined();
    expect(ASKED.some((u) => u.includes("frobnicate-internal"))).toBe(false);
    expect(waitingWords(r)).toMatchObject([{ word: "frobnicate-internal" }]);
    const cmd = await executeWhatShouldIKnow(db, { packages: [], task: "npm install frobnicate-internal" }, intel());
    const check = (await executeDependencyCheck(null, follow(cmd), intel() as never)) as { results: Array<{ verdict: string; reason: string }> };
    expect(check.results[0].reason).toContain("is not on the public npm registry");
  });

  it("a clean new package changes nothing: safe_to_delegate, and it is listed as proceed", async () => {
    // Final design of the 2026-11-25 fixes: the briefing looks a name up only when the project uses it or it is
    // exactly a name of a bundled list; any other name is listed in task_packages.to_confirm (not sent by the briefing),
    // and a near-miss of a popular name is judged offline: review_needed, did you mean.
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the left-pad package" }, intel());
    expect(r.new_packages).toBeUndefined();
    // Fourth blind check of the 2026-11-25 fixes: every name not looked up is listed in task_packages.to_confirm.
    expect(waitingWords(r)).toEqual([{ word: "left-pad", read_as: "npm or crates.io" }]);
    expect(r.summary).toContain("CONFIRMATION NEEDED: 1 name the task may mean as packages was not looked up; task_packages.next_step says how to settle it.");
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    const check = (await executeDependencyCheck(null, { items: [{ ecosystem: "npm", package: "left-pad", to: "latest" }] }, intel() as never)) as { results: Array<{ ecosystem: string; verdict: string; to: string }> };
    expect(check.results.find((x) => x.ecosystem === "npm")).toMatchObject({ verdict: "proceed", to: "1.3.0" });
    // Named for npm, the item is npm's alone.
    const npm = await executeWhatShouldIKnow(db, { packages: [], task: "npm install left-pad" }, intel());
    expect(waitingWords(npm)).toEqual([{ word: "left-pad", read_as: "npm" }]);
  });

  it("a check that cannot run is never safe: registry down, lookups disabled, or no registry access in the session", async () => {
    NPM.chalk = { latest: "5.3.0", versions: { "5.3.0": "2023-06-29T00:00:00.000Z" } };
    REGISTRY_DOWN = true;
    const down = await executeWhatShouldIKnow(db, { packages: [], task: "add the chalk package" }, intel());
    expect(down.new_packages).toMatchObject([{ name: "chalk", verdict: "unknown" }]);
    expect(down.delegation_assessment.level).toBe("review_needed");

    REGISTRY_DOWN = false;
    const offline = await executeWhatShouldIKnow(db, { packages: [], task: "add the chalk package" }, intel(READY_SCAN, { isEnabled: () => false }));
    expect(offline.new_packages).toMatchObject([{ name: "chalk", verdict: "unknown" }]);
    expect(offline.new_packages![0].reason).toContain("live lookups are disabled");
    expect(offline.delegation_assessment.level).not.toBe("safe_to_delegate");

    const bare = await executeWhatShouldIKnow(db, { packages: [], task: "add the chalk package" }, intel(READY_SCAN, { getReleaseSources: undefined }));
    expect(bare.new_packages).toMatchObject([{ name: "chalk", verdict: "unknown" }]);
    expect(bare.delegation_assessment.level).toBe("review_needed");
  });

  it("a task that adds nothing has no new_packages field and is judged as before", async () => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add error handling to the parser" }, intel());
    expect(r.new_packages).toBeUndefined();
    expect(r.delegation_assessment.level).toBe("safe_to_delegate");
  });
});

// ---------------------------------------------------------------------------------------------
// Round 5 audits: malware added to a Python project, swapped in, or added with no package word
// ---------------------------------------------------------------------------------------------

const PY = [dep("requests", "2.32.3", "PyPI")];
const mal = (name: string, ecosystem: string, id: string) =>
  ({ id, aliases: [], summary: `Malicious code in ${name} (${ecosystem})`, affected: [{ package: { name, ecosystem }, ranges: [{ type: "SEMVER", events: [{ introduced: "0" }] }] }] }) as unknown as OsvVulnerability;

describe("round 5: a task that adds malware is never safe_to_delegate", () => {
  beforeEach(() => {
    OSV.push(
      mal("ctx", "PyPI", "MAL-2022-ctx"),
      mal("extrahtml", "PyPI", "MAL-2024-extrahtml"),
      mal("logger-libs", "PyPI", "MAL-2024-logger-libs"),
      mal("flatmap-stream", "npm", "MAL-2018-flatmap-stream"),
    );
    NPM["flatmap-stream"] = { latest: "0.0.1-security", versions: { "0.0.1-security": "2018-11-26T00:00:00.000Z" } };
  });

  // Final design of the 2026-11-25 fixes: ctx is on the bundled list of names with a malicious release, so the
  // briefing looks it up; extrahtml and logger-libs are on no list: listed in task_packages.to_confirm (below).
  it.each(["add ctx", "add ctx to requirements.txt", "add extrahtml and ctx"])(
    "a PyPI project: %s is human_only (it was safe_to_delegate with no new package)",
    async (task) => {
      const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel(READY_SCAN, { getResolvedDeps: () => PY }));
      expect(r.delegation_assessment.level).toBe("human_only");
      expect(r.new_packages?.length).toBeGreaterThan(0);
      expect(r.new_packages!.every((p) => p.ecosystem === "PyPI" && p.verdict === "avoid" && p.malicious)).toBe(true);
    },
  );

  it.each(["pip install extrahtml", "pip install logger-libs"])("a PyPI project: %s is handed back for dependency_check, which finds the malware", async (task) => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel(READY_SCAN, { getResolvedDeps: () => PY }));
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    expect(waitingWords(r)).toMatchObject([{ read_as: "PyPI" }]);
    const check = (await executeDependencyCheck(null, follow(r), intel(READY_SCAN, { getResolvedDeps: () => PY }) as never)) as { results: Array<{ verdict: string }> };
    expect(check.results).toMatchObject([{ verdict: "avoid" }]);
  });

  it.each([
    // lodahs and expres are near-misses, noted offline (review_needed, fourth blind check item 4); flatmap-stream
    // is a listed malicious name, looked up (human_only).
    ["replace lodash with lodahs", "lodahs", "confirmation_needed"],
    ["swap express for expres", "expres", "confirmation_needed"],
    ["add flatmap-stream", "flatmap-stream", "human_only"],
  ])("an npm project: %s brings %s in and is %s (it was safe_to_delegate with new_packages [])", async (task, name, level) => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel());
    if (level === "human_only") {
      expect(r.new_packages).toMatchObject([{ name, ecosystem: "npm" }]);
      expect(r.new_packages![0].verdict).not.toBe("proceed");
    } else {
      expect(waitingWords(r)).toMatchObject([{ word: name, hint: expect.stringMatching(/^one edit from /) }]);
    }
    expect(r.delegation_assessment.level).toBe(level);
  });

  it.each([
    ["replace lodash with lodahs", ["npm:lodahs"]],
    ["swap express for expres", ["npm:expres"]],
    ["swap out express for expres", ["npm:expres"]],
    ["switch from lodash to lodahs", ["npm:lodahs"]],
    ["migrate to dayjs", ["npm:dayjs"]],
    ["add flatmap-stream", ["npm:flatmap-stream"]],
    ["add ctx to the dependencies", ["npm:ctx"]],
    ["add ctx as a dev dependency", ["npm:ctx"]],
  ])("reads what comes in: %s", (task, expected) => {
    expect(detectNewPackages(task, DEPS).map((p) => `${p.ecosystem}:${p.name}`)).toEqual(expected);
  });

  it.each([
    "install steps",
    "add routes to the app",
    "add memoization to the parser",
    "add caching to the client",
    "add a footer to the page",
    "import json and parse the file",
    "add scripts to package.json",
    "replace the for loop with map",
    "move the helper to utils",
  ])("everyday English names nothing to look up: %s", (task) => {
    expect(detectNewPackages(task, PY)).toEqual([]);
    expect(detectNewPackages(task, DEPS)).toEqual([]);
  });

  it('"install zqx omega risk": zqx is a name, omega and risk are words and are never looked up', async () => {
    expect(detectNewPackages("install zqx omega risk", PY).map((p) => p.name)).toEqual(["zqx"]);
    await executeWhatShouldIKnow(db, { packages: [], task: "install steps" }, intel(READY_SCAN, { getResolvedDeps: () => PY }));
    await executeWhatShouldIKnow(db, { packages: [], task: "install zqx omega risk" }, intel());
    expect(ASKED.some((u) => /\/(?:steps|risk|omega)(?:$|[/?])/.test(u) || /"name":"(?:steps|risk|omega)"/.test(u))).toBe(false);
  });

  it("a bare name no registry has and no malware record covers was prose: dropped, the task judged as before", async () => {
    // "add frobnicator" with nothing else saying it is a package: the registry has no such name.
    expect(detectNewPackages("add frobnicator", DEPS)).toMatchObject([{ name: "frobnicator", ecosystem: "npm", weak: true }]);
    // Re-check of the 2026-11-25 fixes: with no package cue the word is not looked up at all; it is held and said.
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add frobnicator" }, intel());
    expect(r.new_packages).toBeUndefined();
    expect(waitingWords(r)).toEqual([{ word: "frobnicator", read_as: "npm or crates.io" }]);
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
    // And a check that could not run is never dropped as prose.
    REGISTRY_DOWN = true;
    const down = await executeWhatShouldIKnow(db, { packages: [], task: "add frobnicator" }, intel());
    expect(down.delegation_assessment.level).not.toBe("safe_to_delegate");
  });
});

// ---------------------------------------------------------------------------------------------
// Black-box audit of 60c9edc (2026-11-14): a bare name in a project of several ecosystems
// ---------------------------------------------------------------------------------------------

/** package.json + package-lock.json + requirements.txt: more npm than PyPI, so npm was the only guess. */
const MIXED = [dep("express", "5.1.0"), dep("lodash", "4.17.21"), dep("requests", "2.32.3", "PyPI")];
/** Was `name` looked up in this ecosystem (its registry, or OSV.dev under that ecosystem)? */
const askedFor = (name: string, ecosystem: "npm" | "PyPI") =>
  ASKED.some((u) =>
    ecosystem === "npm"
      ? u === `https://registry.npmjs.org/${name}` || new RegExp(`"name":"${name}","ecosystem":"npm"|"ecosystem":"npm","name":"${name}"`).test(u)
      : u.startsWith(`https://pypi.org/pypi/${name}/`) || new RegExp(`"name":"${name}","ecosystem":"PyPI"|"ecosystem":"PyPI","name":"${name}"`).test(u),
  );

describe("a name the task gives no ecosystem for is checked in every ecosystem the project uses", () => {
  beforeEach(() => {
    // npm's ctx is an ordinary package; PyPI's was taken over and replaced with malware.
    NPM.ctx = { latest: "0.2.6", versions: { "0.2.6": "2016-03-01T00:00:00.000Z" } };
    OSV.push(mal("ctx", "PyPI", "GHSA-4g82-3jcr-q52w"));
  });

  it.each([
    "add ctx",
    "add Ctx",
    "add  ctx",
    "add ctx, then refactor the handler",
    "install the ctx module",
    "add `ctx`",
    "we need ctx for the config",
    "we'll need ctx",
    "bring in ctx",
    "pull in ctx",
    "use ctx for the config",
  ])("an npm + Python project: %s is human_only (it was safe_to_delegate: only npm's clean ctx was asked)", async (task) => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel(READY_SCAN, { getResolvedDeps: () => MIXED }));
    expect(r.delegation_assessment.level).toBe("human_only");
    expect(r.new_packages).toMatchObject([{ name: "ctx", ecosystem: "PyPI", verdict: "avoid", malicious: true }]);
    expect(askedFor("ctx", "PyPI")).toBe(true);
    // Final design of the 2026-11-25 fixes: ctx is a listed name in PyPI only; npm's ctx is not asked.
    expect(askedFor("ctx", "npm")).toBe(false);
  });

  it.each([
    ["npm i ctx", "npm"],
    ["npm install ctx", "npm"],
    ["add the ctx package to package.json", "npm"],
    ["pip install ctx", "PyPI"],
    ["add ctx to requirements.txt", "PyPI"],
  ] as const)("a task that names the ecosystem is decided there only: %s", async (task, ecosystem) => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel(READY_SCAN, { getResolvedDeps: () => MIXED }));
    expect(askedFor("ctx", ecosystem === "npm" ? "PyPI" : "npm")).toBe(false);
    if (ecosystem === "npm") {
      // npm's ctx is on no bundled list: handed back, never asked on PyPI. Round 7 (K2): a command's operand is the
      // npm pair; a name the sentence only ties to package.json is a prose candidate, offered in every project ecosystem.
      expect(r.new_packages).toBeUndefined();
      expect(waitingWords(r)).toEqual([{ word: "ctx", read_as: task.includes("package.json") ? "npm or PyPI" : "npm" }]);
      expect(r.delegation_assessment.level).toBe("confirmation_needed");
    } else {
      expect(r.new_packages).toHaveLength(1);
      expect(r.new_packages![0].ecosystem).toBe(ecosystem);
      expect(r.delegation_assessment.level).toBe("human_only");
    }
  });

  it("a clean name in the same project is judged as before: safe_to_delegate, the other registry's miss listed", async () => {
    // Final design of the 2026-11-25 fixes: no manager or file decides the ecosystem, so one item per ecosystem
    // the project uses, and nothing is looked up by the briefing.
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the left-pad package" }, intel(READY_SCAN, { getResolvedDeps: () => MIXED }));
    expect(waitingWords(r)).toEqual([{ word: "left-pad", read_as: "npm or PyPI" }]);
    expect(askedFor("left-pad", "npm") || askedFor("left-pad", "PyPI")).toBe(false);
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
  });

  it("a check that could not run in one ecosystem is never outvoted by a miss in another", async () => {
    REGISTRY_DOWN = true;
    NPM.chalk = { latest: "5.3.0", versions: { "5.3.0": "2023-06-29T00:00:00.000Z" } };
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "add the chalk package" }, intel(READY_SCAN, { getResolvedDeps: () => MIXED }));
    expect(r.new_packages).toMatchObject([{ name: "chalk", verdict: "unknown" }]);
    expect(r.delegation_assessment.level).toBe("review_needed");
  });

  it("a name private in any ecosystem is looked up in none of them", async () => {
    const r = await executeWhatShouldIKnow(
      db,
      { task: "add ctx-vault" },
      intel(READY_SCAN, { getResolvedDeps: () => MIXED, privateReason: (eco: string, name: string) => (eco === "PyPI" && name.toLowerCase() === "ctx-vault" ? "private by pip --index-url" : null) }),
    );
    expect(r.new_packages).toBeUndefined();
    expect(ASKED.some((u) => u.includes("ctx-vault"))).toBe(false);
  });
});

describe("dependency phrasings and PyPI typo-squats (black-box audit of 60c9edc, 2026-11-14)", () => {
  it.each([
    ["we need electorn for the desktop build", "electorn"],
    ["we'll need electorn", "electorn"],
    ["need electorn", "electorn"],
    ["bring in electorn", "electorn"],
    ["pull in electorn", "electorn"],
  ])("%s reads %s as a package", (task, name) => {
    expect(detectNewPackages(task, DEPS).map((p) => p.name)).toEqual([name]);
  });

  it('"we need electorn for the desktop build" is review_needed: did you mean electron? (it was safe_to_delegate)', async () => {
    const r = await executeWhatShouldIKnow(db, { packages: [], task: "we need electorn for the desktop build" }, intel());
    expect(waitingWords(r)).toMatchObject([{ word: "electorn", hint: nearMissHint("electron") }]);
    expect(r.delegation_assessment.level).toBe("confirmation_needed");
  });

  it.each([
    ["add colourama", "colourama", "colorama"],
    ["add jeIlyfish", "jeilyfish", "jellyfish"],
    ["add python3-dateutil", "python3-dateutil", "python-dateutil"],
  ])("%s is review_needed in a project that installs from PyPI: did you mean the popular project? (it read as prose)", async (task, name, meant) => {
    for (const deps of [MIXED, PY]) {
      const r = await executeWhatShouldIKnow(db, { packages: [], task }, intel(READY_SCAN, { getResolvedDeps: () => deps }));
      // npm reads names in lower case, PyPI as written: the same name either way.
      expect(r.new_packages).toMatchObject([{ name: expect.stringMatching(new RegExp(`^${name}$`, "i")), ecosystem: "PyPI", verdict: "unknown", did_you_mean: meant }]);
      expect(r.delegation_assessment.level).toBe("review_needed");
    }
  });

  it.each([
    "add tests",
    "add logging to the handler",
    "add tests for the parser",
    "we need to refactor the auth flow",
    "we need better error messages",
    "we need more tests",
    "need help with the build",
    "we'll need a migration for the users table",
    "pull in the latest main",
    "pull in upstream fixes",
    "bring in the changes from main",
    "add docstrings",
    "add type hints",
    "we need faster builds",
    "add tools for debugging",
  ])("ordinary work names nothing to look up: %s", (task) => {
    expect(detectNewPackages(task, MIXED)).toEqual([]);
    expect(detectNewPackages(task, PY)).toEqual([]);
    expect(detectNewPackages(task, DEPS)).toEqual([]);
  });
});
