// SPDX-License-Identifier: Apache-2.0
/**
 * Regression tests for the 2026-09-07 cold-start briefing defect.
 *
 * Verified live: the first `what_should_i_know` after the MCP process started,
 * for "Upgrade jsonwebtoken in the relay service and review auth token
 * verification", returned `advisories: []` and `safe_to_delegate`. The
 * identical call seven minutes later returned 11 advisories and `human_only`.
 *
 * Root cause: full-database mode initialised the live layer without ever
 * starting a vulnerability scan, so `lastVulnScan` stayed null until some tool
 * called vulnerability_scan; the briefing read that empty cache inside a
 * try/catch and silently got nothing. Secondary: the feed pass only reached
 * 72 hours back, and the advisory row was 72.8 hours old.
 *
 * Contract pinned here: the briefing awaits the scan (bounded), records
 * `scan_status`, and never answers "safe" without a ready scan.
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { executeWhatShouldIKnow, type BriefingLiveIntel } from "../tools/what-should-i-know.js";
import { clusterVulnerabilities, executeGetActionableSignals } from "../tools/get-actionable-signals.js";
import { normalizeStoredPriority } from "../tools/signal-classifier.js";
import type { ResolvedDependency, VulnerabilityEntry, VulnerabilityScanResult } from "../live/types.js";

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

const SCHEMA = `
  CREATE TABLE source_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_type TEXT NOT NULL,
    source_id TEXT NOT NULL,
    url TEXT,
    title TEXT NOT NULL,
    content TEXT NOT NULL DEFAULT '',
    content_hash TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen TEXT NOT NULL DEFAULT (datetime('now')),
    relevance_score REAL,
    content_type TEXT,
    signal_type TEXT,
    signal_priority TEXT,
    UNIQUE(source_type, source_id)
  );
  CREATE TABLE user_identity (id INTEGER PRIMARY KEY CHECK (id = 1), role TEXT);
  CREATE TABLE tech_stack (id INTEGER PRIMARY KEY AUTOINCREMENT, technology TEXT NOT NULL UNIQUE);
  CREATE TABLE domains (id INTEGER PRIMARY KEY AUTOINCREMENT, domain TEXT NOT NULL UNIQUE);
  CREATE TABLE explicit_interests (id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL UNIQUE, weight REAL DEFAULT 1.0, source TEXT DEFAULT 'explicit');
  CREATE TABLE exclusions (id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL UNIQUE);
  CREATE TABLE detected_tech (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, category TEXT NOT NULL, confidence REAL DEFAULT 0.5, source TEXT NOT NULL);
  CREATE TABLE active_topics (id INTEGER PRIMARY KEY AUTOINCREMENT, topic TEXT NOT NULL UNIQUE, weight REAL DEFAULT 0.5, confidence REAL DEFAULT 0.5, source TEXT NOT NULL, last_seen TEXT DEFAULT (datetime('now')));
  CREATE TABLE interactions (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER, action_type TEXT, item_source TEXT, signal_strength REAL DEFAULT 0.5, timestamp TEXT DEFAULT (datetime('now')));
  CREATE TABLE developer_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT, decision_type TEXT NOT NULL, subject TEXT NOT NULL, decision TEXT NOT NULL,
    rationale TEXT, alternatives_rejected TEXT DEFAULT '[]', context_tags TEXT DEFAULT '[]', confidence REAL NOT NULL DEFAULT 0.8,
    status TEXT NOT NULL DEFAULT 'active', superseded_by INTEGER,
    created_at TEXT NOT NULL DEFAULT (datetime('now')), updated_at TEXT NOT NULL DEFAULT (datetime('now'))
  );
  CREATE TABLE agent_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT, session_id TEXT NOT NULL, agent_type TEXT NOT NULL, memory_type TEXT NOT NULL,
    subject TEXT NOT NULL, content TEXT NOT NULL, context_tags TEXT DEFAULT '[]',
    created_at TEXT NOT NULL DEFAULT (datetime('now')), expires_at TEXT, promoted_to_decision_id INTEGER
  );
`;

function createTestDatabase(): FourDADatabase {
  const rawDb = new Database(":memory:");
  rawDb.exec(SCHEMA);
  rawDb.prepare("INSERT INTO user_identity (id, role) VALUES (1, 'Senior Developer')").run();
  rawDb.prepare("INSERT INTO tech_stack (technology) VALUES ('rust')").run();
  const instance = Object.create(FourDADatabase.prototype) as FourDADatabase;
  (instance as any).db = rawDb;
  return instance;
}

function sqlDate(msAgo: number): string {
  return new Date(Date.now() - msAgo).toISOString().replace("T", " ").slice(0, 19);
}
const HOURS = 60 * 60 * 1000;

let seq = 0;
function insertItem(
  db: FourDADatabase,
  over: {
    title: string;
    hoursAgo: number;
    relevance?: number;
    signal_type?: string | null;
    signal_priority?: string | null;
    source_type?: string;
    /** The row's text; the title when not given. */
    content?: string;
  },
): number {
  seq += 1;
  const result = db
    .getRawDb()
    .prepare(
      `INSERT INTO source_items (source_type, source_id, url, title, content, content_hash, created_at, last_seen, relevance_score, signal_type, signal_priority)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .run(
      over.source_type ?? "osv",
      `item-${seq}`,
      "https://example.com/" + seq,
      over.title,
      over.content ?? over.title,
      `hash-${seq}`,
      sqlDate(over.hoursAgo * HOURS),
      sqlDate(0),
      over.relevance ?? 0.9,
      over.signal_type ?? null,
      over.signal_priority ?? null,
    );
  return result.lastInsertRowid as number;
}

function entry(over: Partial<VulnerabilityEntry> = {}): VulnerabilityEntry {
  return {
    package: "jsonwebtoken",
    currentVersion: "9.3.1",
    ecosystem: "crates.io",
    isDev: false,
    isDirect: true,
    devScopeKnown: true,
    vulnId: "GHSA-h395-gr6q-cpjc",
    aliases: ["RUSTSEC-2026-0088"],
    severity: "medium",
    cvssScore: 5.3,
    summary: "jsonwebtoken has Type Confusion that leads to potential authorization bypass",
    fixedVersion: "10.3.0",
    published: "2026-02-03T18:47:40Z",
    references: ["https://github.com/advisories/GHSA-h395-gr6q-cpjc"],
    target: null,
    platformActive: true,
    sourceDirs: ["d:/proj/relay"],
    ...over,
  };
}

function scanOf(entries: VulnerabilityEntry[], over: Partial<VulnerabilityScanResult> = {}): VulnerabilityScanResult {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, unknown: 0 };
  for (const e of entries) bySeverity[e.severity]++;
  return {
    scannedAt: new Date().toISOString(),
    projectPath: "d:/proj",
    ecosystemsScanned: ["crates.io"],
    totalScanned: 12,
    totalVulnerable: new Set(entries.map((e) => e.package)).size,
    platformInactiveVulnerable: new Set(entries.filter((e) => !e.platformActive).map((e) => e.package)).size,
    bySeverity,
    vulnerabilities: entries,
    cleanCount: 12 - entries.length,
    scanDurationMs: 5,
    cached: false,
    offline: false,
    ...over,
  };
}

function dep(name: string, version: string, ecosystem: ResolvedDependency["ecosystem"], isDirect = true): ResolvedDependency {
  return { name, version, ecosystem, isDev: false, isDirect, devScopeKnown: true, target: null, platformActive: true, sourceDirs: ["d:/proj"] };
}

/** The project's dependency set: the briefing finds a task's packages in it. */
const DEPS: ResolvedDependency[] = [
  dep("jsonwebtoken", "9.3.1", "crates.io"),
  dep("hono", "4.13.5", "npm"),
  dep("nix", "0.29.0", "crates.io"),
  dep("paste", "1.0.15", "crates.io", false),
  dep("sandbox", "3.1.2", "npm", false),
  dep("fastembed", "5.17.4", "crates.io"),
];

/** A live layer whose scan state is under the test's control. */
function stubIntel(
  scan: VulnerabilityScanResult | null,
  over: Partial<BriefingLiveIntel> = {},
): BriefingLiveIntel {
  return {
    isEnabled: () => true,
    getProjectRoot: () => "d:/proj",
    getVulnerabilities: () => scan,
    ensureVulnerabilities: async () => scan,
    getResolvedDeps: () => DEPS,
    ...over,
  };
}

const TASK = "Upgrade jsonwebtoken in the relay service and review auth token verification";

// ---------------------------------------------------------------------------
// what_should_i_know
// ---------------------------------------------------------------------------

describe("what_should_i_know — the briefing never answers safe without a scan", () => {
  let db: FourDADatabase;

  beforeEach(() => {
    db = createTestDatabase();
  });

  afterEach(() => {
    db.close();
  });

  it("cold start: an unavailable scan yields delegation unknown, never safe", async () => {
    // The live defect: the scan had not run, the cache read nothing, and the
    // verdict was safe_to_delegate.
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(null));

    expect(result.scan_status).toBe("unavailable");
    expect(result.delegation_assessment.level).toBe("unknown");
    expect(result.delegation_assessment.reason).toContain("Vulnerability scan unavailable");
    expect(result.delegation_assessment.reason).toContain("not as safe");
    expect(result.summary).toContain("unavailable");
  });

  it("a ready scan holding a medium jsonwebtoken advisory surfaces it", async () => {
    const scan = scanOf([entry()]);
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(scan));

    expect(result.scan_status).toBe("ready");
    const named = result.advisories.filter((a) => /jsonwebtoken/i.test(`${a.title} ${a.action}`));
    expect(named.length).toBeGreaterThan(0);
    // The task row's instruction is the scan's line for the copy; with no fix-path check here its
    // target is NOT CHECKED, never "Upgrade to" a release OSV.dev did not confirm (pre-publish audit 2026-11-14).
    expect(result.advisories.some((a) => /10\.3\.0 was NOT CHECKED against every advisory of jsonwebtoken/.test(a.action))).toBe(true);
    expect(result.advisories.some((a) => a.action.includes("Upgrade jsonwebtoken to 10.3.0"))).toBe(false);
    // A medium advisory in the very package being upgraded is not "safe".
    expect(result.delegation_assessment.level).toBe("review_needed");
  });

  it("safe_to_delegate is only emitted over a ready, clean scan", async () => {
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(scanOf([])));

    expect(result.scan_status).toBe("ready");
    expect(result.delegation_assessment.level).toBe("safe_to_delegate");
  });

  // Audit 6.2.5 D-5: "upgrade jackson-databind" in WebGoat (pom.xml) came back
  // safe_to_delegate. A clean scan of the part this server reads says nothing
  // about a Maven, Gradle or .NET manifest it cannot read.
  // Review 2026-12-15, R3: the summary leads with the NOT CHECKED sentence the other three tools lead with (it said NOT COVERED, in its own words).
  it("a clean scan of a project with unread manifests is never safe_to_delegate, and leads NOT CHECKED", async () => {
    const discovery = { notCoveredCount: 1, notCovered: [{ path: "pom.xml", ecosystem: "Maven" }] } as unknown as ReturnType<NonNullable<BriefingLiveIntel["getDiscovery"]>>;
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(scanOf([]), { getDiscovery: () => discovery }));

    expect(result.scan_status).toBe("ready");
    expect(result.delegation_assessment.level).toBe("review_needed");
    expect(result.delegation_assessment.reason).toMatch(/does not read/);
    expect(result.summary).toMatch(/^NOT CHECKED: 1 manifest or lockfile of an ecosystem or format this server does not read \(Maven: pom\.xml\)\. None of that was checked against advisories/);
    expect(result.summary).not.toMatch(/NOT COVERED/);
  });

  it("disabled live intelligence reports scan_status disabled and delegation unknown", async () => {
    const offline = await executeWhatShouldIKnow(
      db,
      { packages: [], task: TASK },
      stubIntel(null, { isEnabled: () => false }),
    );
    expect(offline.scan_status).toBe("disabled");
    expect(offline.delegation_assessment.level).toBe("unknown");

    const absent = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, null);
    expect(absent.scan_status).toBe("disabled");
    expect(absent.delegation_assessment.level).toBe("unknown");
  });

  it("a scan that resolved no dependency versions is unavailable, not ready", async () => {
    const empty = scanOf([], { totalScanned: 0, cleanCount: 0 });
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(empty));

    expect(result.scan_status).toBe("unavailable");
    expect(result.delegation_assessment.level).toBe("unknown");
  });

  it("security evidence already in hand still yields human_only when the scan is unavailable", async () => {
    insertItem(db, {
      title: "[GHSA-jwt0-auth-0001] jsonwebtoken: authorization bypass in relay auth",
      content: "jsonwebtoken (crates.io)\nauthorization bypass in relay auth",
      hoursAgo: 2,
      signal_type: "security_alert",
      signal_priority: "critical",
    });

    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(null));

    expect(result.scan_status).toBe("unavailable");
    expect(result.delegation_assessment.level).toBe("human_only");
  });

  it("platform-inactive and maintenance rows never drive the verdict", async () => {
    const scan = scanOf([
      entry({ package: "nix", vulnId: "GHSA-inactive", aliases: [], severity: "critical", platformActive: false, target: "cfg(unix)" }),
      entry({ package: "paste", vulnId: "RUSTSEC-2024-0436", aliases: [], severity: "unknown", summary: "paste - no longer maintained", fixedVersion: null }),
    ]);
    const result = await executeWhatShouldIKnow(db, { packages: [], task: "Upgrade nix and paste" }, stubIntel(scan));

    expect(result.scan_status).toBe("ready");
    expect(result.advisories.some((a) => /\bnix\b|\bpaste\b/i.test(`${a.title} ${a.action}`))).toBe(false);
    expect(result.advisories.some((a) => a.title.includes("known vulnerabilities"))).toBe(false);
    expect(result.delegation_assessment.level).toBe("safe_to_delegate");
  });

  it("an advisory-feed row naming a task package reaches the briefing at any age inside 90 days, marked unconfirmed", async () => {
    insertItem(db, { title: "Rust 1.99 released", hoursAgo: 3, source_type: "hackernews", relevance: 0.5 });
    insertItem(db, {
      title: "[GHSA-hono-mwbp-0001] hono: middleware bypass, patched in 4.12.34",
      content: "hono (npm)\nmiddleware bypass",
      hoursAgo: 10 * 24,
      signal_type: "security_alert",
      signal_priority: "medium",
    });

    // No scan: the feed row is the only evidence, and it says so.
    const unscanned = await executeWhatShouldIKnow(db, { packages: [], task: "Upgrade hono in the API gateway" }, stubIntel(null));
    const row = unscanned.advisories.find((a) => a.title.includes("hono: middleware bypass"));
    expect(row?.version_confirmed).toBe(false);
    expect(row?.scope).toBe("task");

    // A ready scan that finds the installed hono clean is authoritative: the
    // unconfirmed row is not repeated as if it were a finding.
    const scanned = await executeWhatShouldIKnow(db, { packages: [], task: "Upgrade hono in the API gateway" }, stubIntel(scanOf([])));
    expect(scanned.advisories.some((a) => a.title.includes("hono: middleware bypass"))).toBe(false);
    expect(scanned.delegation_assessment.level).toBe("safe_to_delegate");
  });

  it("a security headline that is not from an advisory source never reaches the briefing", async () => {
    // The 2026-10-01 defect: company news matched to a package name.
    insertItem(db, {
      title: "OpenAI agents tried to bruteforce a UN website's API fields",
      hoursAgo: 2,
      source_type: "mastodon",
      signal_type: "security_alert",
      signal_priority: "alert",
    });
    insertItem(db, {
      title: "A Function-level Dataset of Vulnerable and Fixed Source Code in JavaScript and TypeScript",
      hoursAgo: 2,
      source_type: "arxiv",
      signal_type: "security_alert",
      signal_priority: "alert",
    });
    const result = await executeWhatShouldIKnow(
      db,
      { packages: [], task: "Upgrade the fastembed crate from 5.x to 7.x" },
      stubIntel(scanOf([]), { getResolvedDeps: () => [...DEPS, dep("openai", "6.7.0", "npm")] }),
    );
    expect(result.advisories).toEqual([]);
    expect(result.task_dependencies.map((d) => d.package)).toEqual(["fastembed"]);
    const fastembed = result.task_dependencies[0];
    expect(fastembed.installed).toEqual(["5.17.4"]);
    expect(fastembed.requested).toEqual({ from: "5.x", to: "7.x" });
    expect(fastembed.majors_crossed).toBe(2);
    expect(fastembed.next_step).toContain("upgrade_impact");
    // A two-major jump is a review, not human_only and not safe.
    expect(result.delegation_assessment.level).toBe("review_needed");
    expect(result.delegation_assessment.reason).toContain("2 major versions of fastembed");
  });

  it("a 0.x minor bump is a major one: reqwest 0.12 -> 0.13 is not safe to delegate", async () => {
    // 2026-10-09 assessment: a plain major-number compare read 0.12 -> 0.13
    // as 0 majors crossed and answered safe_to_delegate.
    const intel = stubIntel(scanOf([]), { getResolvedDeps: () => [...DEPS, dep("reqwest", "0.12.24", "crates.io")] });
    const named = await executeWhatShouldIKnow(db, { packages: [], task: "Upgrade reqwest from 0.12 to 0.13" }, intel);
    const reqwest = named.task_dependencies.find((d) => d.package === "reqwest");
    expect(reqwest?.majors_crossed).toBe(1);
    expect(named.delegation_assessment.level).toBe("review_needed");

    // Only the target named: the installed 0.12.24 is the "from".
    const toOnly = await executeWhatShouldIKnow(db, { packages: [], task: "Bump reqwest to 0.13.1" }, intel);
    expect(toOnly.task_dependencies.find((d) => d.package === "reqwest")?.majors_crossed).toBe(1);
    expect(toOnly.delegation_assessment.level).toBe("review_needed");

    // A patch on the same 0.x line crosses nothing.
    const patch = await executeWhatShouldIKnow(db, { packages: [], task: "Bump reqwest to 0.12.28" }, intel);
    expect(patch.task_dependencies.find((d) => d.package === "reqwest")?.majors_crossed).toBe(0);
    // No major crossed, but the version the task names (0.12.28) could not be judged in this stub
    // (no registry reads): a named version that is not `proceed` is never safe (requested_versions).
    expect(patch.task_dependencies.find((d) => d.package === "reqwest")).toBeDefined();
    expect(patch.requested_versions?.[0]).toMatchObject({ name: "reqwest", to: "0.12.28", verdict: "unknown" });
    expect(patch.delegation_assessment.level).toBe("review_needed");
  });

  it("advisories that appear in both passes are reported once", async () => {
    insertItem(db, {
      title: "[GHSA-jwt0-auth-0001] jsonwebtoken: authorization bypass in relay auth",
      content: "jsonwebtoken (crates.io)\nauthorization bypass in relay auth",
      hoursAgo: 2,
      signal_type: "security_alert",
      signal_priority: "critical",
    });
    const result = await executeWhatShouldIKnow(db, { packages: [], task: TASK }, stubIntel(scanOf([entry()])));

    const dbRow = result.advisories.filter((a) => a.title.includes("jsonwebtoken: authorization bypass"));
    expect(dbRow).toHaveLength(1);
    const liveRow = result.advisories.filter((a) => a.action.includes("10.3.0 was NOT CHECKED"));
    expect(liveRow).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// LiveIntelligence warmup / ensure
// ---------------------------------------------------------------------------

describe("LiveIntelligence.ensureVulnerabilities", () => {
  const dep: ResolvedDependency = {
    name: "jsonwebtoken", version: "9.3.1", ecosystem: "crates.io", isDev: false, isDirect: true,
    devScopeKnown: true, target: null, platformActive: true, sourceDirs: ["d:/proj/relay"],
  };
  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  function enabledIntel(scanImpl: () => Promise<VulnerabilityScanResult>): LiveIntelligence {
    const prior = process.env.FOURDA_OFFLINE;
    delete process.env.FOURDA_OFFLINE;
    const li = new LiveIntelligence(new Database(":memory:"));
    if (prior !== undefined) process.env.FOURDA_OFFLINE = prior;
    const priv = li as unknown as { auditDeps: ResolvedDependency[]; osvScanner: { scan: () => Promise<VulnerabilityScanResult> } };
    priv.auditDeps = [dep];
    priv.osvScanner = { scan: scanImpl };
    return li;
  }

  it("returns null immediately when live intelligence is disabled", async () => {
    process.env.FOURDA_OFFLINE = "true";
    try {
      const li = new LiveIntelligence(new Database(":memory:"));
      expect(await li.ensureVulnerabilities("d:/proj", 1000)).toBeNull();
    } finally {
      delete process.env.FOURDA_OFFLINE;
    }
  });

  it("waits for the warmup and returns the stored scan; a timed-out wait keeps the warmup alive", async () => {
    const scan = scanOf([entry()]);
    const li = enabledIntel(async () => {
      await sleep(60);
      return scan;
    });
    li.startVulnerabilityWarmup("d:/proj");

    // Before the fix there was no way to wait: the cache read null and that
    // was the answer.
    expect(li.getVulnerabilities()).toBeNull();
    expect(await li.ensureVulnerabilities("d:/proj", 5)).toBeNull();

    const ready = await li.ensureVulnerabilities("d:/proj", 2000);
    expect(ready).not.toBeNull();
    expect(ready!.vulnerabilities[0].package).toBe("jsonwebtoken");
    expect(li.getVulnerabilities()).toBe(ready);
  });

  it("starts a warmup itself when none is running", async () => {
    const li = enabledIntel(async () => scanOf([entry()]));
    const result = await li.ensureVulnerabilities("d:/proj", 2000);
    expect(result?.totalVulnerable).toBe(1);
  });

  it("a scan that throws resolves to null and never throws itself", async () => {
    const li = enabledIntel(async () => {
      throw new Error("OSV API error: 503");
    });
    li.startVulnerabilityWarmup("d:/proj");
    await expect(li.ensureVulnerabilities("d:/proj", 2000)).resolves.toBeNull();
    expect(li.getVulnerabilities()).toBeNull();
  });

  it("an offline scan result is not a usable scan", async () => {
    const li = enabledIntel(async () => scanOf([], { offline: true, cleanCount: 0 }));
    expect(await li.ensureVulnerabilities("d:/proj", 2000)).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Server wiring — index.ts cannot be imported (it starts the server), so the
// contract is pinned on its source: server init sends nothing (audit 2026-11-11
// A1 #7); the first tool that needs the scan starts it (ensureVulnerabilities).
// no-lookup-at-connect.test.ts proves it on the built server.
// ---------------------------------------------------------------------------

describe("server init makes no lookup", () => {
  const indexSource = readFileSync(
    join(dirname(fileURLToPath(import.meta.url)), "..", "main.ts"),
    "utf8",
  );

  it("starts no warmup and no scan in any branch", () => {
    expect(indexSource).not.toMatch(/startVulnerabilityWarmup\(/);
    expect(indexSource).not.toMatch(/\.scanVulnerabilities\(/);
  });

  it("a briefing with no scan yet starts one and awaits it", async () => {
    const li = new LiveIntelligence(null);
    let started = 0;
    (li as unknown as { scanVulnerabilities: () => Promise<unknown> }).scanVulnerabilities = async () => {
      started++;
      return { ...scanOf([entry()]), offline: false };
    };
    li.initFromProject("d:/proj", ["lodash"], [], "javascript");
    expect(await li.ensureVulnerabilities("d:/proj", 2000)).not.toBeNull();
    expect(started).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// get_actionable_signals — live injection
// ---------------------------------------------------------------------------

describe("get_actionable_signals — one signal per vulnerability", () => {
  let db: FourDADatabase;

  beforeEach(() => {
    db = createTestDatabase();
  });

  afterEach(() => {
    db.close();
  });

  const ghsa = entry({ vulnId: "GHSA-h395-gr6q-cpjc", aliases: ["CVE-2026-25800", "RUSTSEC-2026-0088"] });
  const rustsec = entry({ vulnId: "RUSTSEC-2026-0088", aliases: ["GHSA-h395-gr6q-cpjc"] });

  it("clusters alias-connected records, preferring the GHSA id", () => {
    const clusters = clusterVulnerabilities([rustsec, ghsa]);
    expect(clusters).toHaveLength(1);
    expect(clusters[0].representative.vulnId).toBe("GHSA-h395-gr6q-cpjc");
    expect(clusters[0].ids).toEqual(
      expect.arrayContaining(["GHSA-h395-gr6q-cpjc", "CVE-2026-25800", "RUSTSEC-2026-0088"]),
    );
  });

  it("connects transitively (A knows B, B knows C) and keeps distinct scopes apart", () => {
    const a = entry({ vulnId: "A-1", aliases: ["B-1"] });
    const b = entry({ vulnId: "B-1", aliases: ["C-1"] });
    const c = entry({ vulnId: "C-1", aliases: [] });
    expect(clusterVulnerabilities([a, b, c])).toHaveLength(1);

    const otherPackage = entry({ vulnId: "A-1", aliases: ["B-1"], package: "other" });
    const otherVersion = entry({ vulnId: "A-1", aliases: ["B-1"], currentVersion: "8.0.0" });
    expect(clusterVulnerabilities([a, otherPackage, otherVersion])).toHaveLength(3);

    const unrelated = [entry({ vulnId: "X-1", aliases: [] }), entry({ vulnId: "Y-1", aliases: [] })];
    expect(clusterVulnerabilities(unrelated)).toHaveLength(2);
  });

  it("emits ONE security signal for a GHSA/RUSTSEC pair, listing every id in triggers", async () => {
    const live = { getVulnerabilities: () => scanOf([ghsa, rustsec]) };
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, live);

    const liveRows = signals.filter((s) => s.source_type === "osv_live");
    expect(liveRows).toHaveLength(1);
    expect(liveRows[0].triggers).toEqual(
      expect.arrayContaining(["GHSA-h395-gr6q-cpjc", "CVE-2026-25800", "RUSTSEC-2026-0088"]),
    );
    expect(liveRows[0].signal_priority).toBe("medium");
    // The scan's line for the copy (scan-advice.ts); with no fix-path check here its target is NOT CHECKED.
    expect(liveRows[0].action).toBe(
      "Upgrade jsonwebtoken 9.3.1 in relay [1 medium]: its advisories name 10.3.0 (a major version change: check upgrade_impact) as the fix, but 10.3.0 was NOT CHECKED against every advisory of jsonwebtoken (the check did not finish); confirm it with dependency_check before pinning it",
    );
  });

  it("platform-inactive advisories drop to low with a host note", async () => {
    const live = {
      getVulnerabilities: () => scanOf([
        entry({ package: "nix", vulnId: "GHSA-inactive", aliases: [], severity: "critical", platformActive: false, target: "cfg(unix)", fixedVersion: "0.30.0" }),
      ]),
    };
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, live);
    const row = signals.find((s) => s.source_type === "osv_live");
    expect(row).toBeDefined();
    expect(row!.signal_priority).toBe("low");
    // No step for a copy this host never builds, and no version the scan did not give.
    expect(row!.action).toBe(
      "Not built on this host (only for cfg(unix)): nothing to fix for this host. For a build that compiles it, vulnerability_scan's platform_inactive_vulnerabilities row gives the checked fix.",
    );
    // The title agrees with the priority instead of shouting the advisory's own grade.
    expect(row!.title.startsWith("NOT BUILT HERE (critical):")).toBe(true);
  });

  // Audit 2026-12-08, finding 9: the answer counted 33 security_alert signals where the scan counted 23
  // advisories; the other 10 were rows the scan lists apart (6 not built on the host, 4 maintenance notices).
  it("counts what the scan counts: rows the scan lists apart are marked and are in no summary total", async () => {
    const live = {
      getVulnerabilities: () => scanOf([
        entry({ package: "jsonwebtoken", vulnId: "GHSA-counted-1", aliases: [], severity: "high" }),
        entry({ package: "nix", vulnId: "GHSA-inactive", aliases: [], severity: "critical", platformActive: false, target: "cfg(unix)", fixedVersion: "0.30.0" }),
        entry({ package: "glib", vulnId: "GHSA-inactive-2", aliases: [], severity: "medium", platformActive: false, target: "cfg(unix)", fixedVersion: "0.20.0" }),
        entry({ package: "paste", vulnId: "RUSTSEC-2024-0436", aliases: [], severity: "unknown", summary: "paste - no longer maintained", fixedVersion: null }),
      ]),
    };
    const out = await executeGetActionableSignals(db, { limit: 50 }, live);
    const liveRows = out.signals.filter((s) => s.source_type === "osv_live");
    expect(liveRows).toHaveLength(4);
    expect(out.summary).toEqual({ security_alert: 1 });
    expect(liveRows.map((s) => [s.title.match(/\(([^()@]+)@/)![1], s.listed_apart ?? null]).sort()).toEqual([
      ["glib", "not_built_here"],
      ["jsonwebtoken", null],
      ["nix", "not_built_here"],
      ["paste", "maintenance_notice"],
    ]);
    expect((out as { listed_apart?: unknown }).listed_apart).toEqual({
      maintenance_notice: 1,
      not_built_here: 2,
      note: "3 of the signals are listed apart and counted in no summary total, as vulnerability_scan lists them apart: 2 on a package this host does not build, 1 maintenance notice (not a vulnerability).",
    });
    // Every row is still listed.
    expect(out.total).toBe(4);
  });

  it("with nothing listed apart the answer has no listed_apart block, and the count is the rows", async () => {
    const live = { getVulnerabilities: () => scanOf([ghsa, entry({ package: "other", vulnId: "GHSA-counted-2", aliases: [] })]) };
    const out = await executeGetActionableSignals(db, { limit: 50 }, live);
    expect(out.summary).toEqual({ security_alert: 2 });
    expect("listed_apart" in out).toBe(false);
    expect(out.signals.every((s) => !("listed_apart" in s))).toBe(true);
  });

  it("an advisory with no grade is listed at medium and its title says so", async () => {
    const live = { getVulnerabilities: () => scanOf([entry({ package: "nograde", vulnId: "GHSA-nograde", aliases: [], severity: "unknown", summary: "something is wrong" })]) };
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, live);
    const row = signals.find((s) => s.source_type === "osv_live")!;
    expect(row.signal_priority).toBe("medium");
    expect(row.title.startsWith("NOT GRADED (listed at medium): ")).toBe(true);
  });

  it("maintenance notices drop to low with no fix to apply", async () => {
    const live = {
      getVulnerabilities: () => scanOf([
        entry({ package: "paste", vulnId: "RUSTSEC-2024-0436", aliases: [], severity: "unknown", summary: "paste - no longer maintained", fixedVersion: null }),
      ]),
    };
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, live);
    const row = signals.find((s) => s.source_type === "osv_live");
    expect(row).toBeDefined();
    expect(row!.signal_priority).toBe("low");
    // Worded as the scan treats it: a notice, not a vulnerability whose fix is missing.
    expect(row!.action).toMatch(/^Maintenance notice, not a vulnerability: paste \S+\. .*maintenance_notices/);
    expect(row!.title).toContain("MAINTENANCE:");
  });

  it("maps the pipeline's stored priority vocabulary onto the tool's tiers", async () => {
    // The desktop pipeline writes critical / alert / advisory / watch; the
    // reader cast the string through unchanged, so 92 of 93 stamped rows in
    // the live corpus carried a priority no filter or sort recognised.
    expect(normalizeStoredPriority("critical")).toBe("critical");
    expect(normalizeStoredPriority("alert")).toBe("high");
    expect(normalizeStoredPriority("advisory")).toBe("medium");
    expect(normalizeStoredPriority("watch")).toBe("low");
    expect(normalizeStoredPriority("high")).toBe("high");
    expect(normalizeStoredPriority("something-new")).toBe("medium");

    const alert = insertItem(db, { title: "hono middleware bypass fixed in 4.12.34", hoursAgo: 2, signal_type: "security_alert", signal_priority: "alert" });
    const advisory = insertItem(db, { title: "tokio 1.51 scheduler regression notes", hoursAgo: 2, signal_type: "breaking_change", signal_priority: "advisory" });
    const watch = insertItem(db, { title: "serde 1.0.220 minor release", hoursAgo: 2, signal_type: "tech_trend", signal_priority: "watch" });

    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, null);
    const byId = new Map(signals.map((s) => [s.id, s.signal_priority]));
    expect(byId.get(alert)).toBe("high");
    expect(byId.get(advisory)).toBe("medium");
    expect(byId.get(watch)).toBe("low");

    const highOnly = await executeGetActionableSignals(db, { priority_filter: "high", limit: 50 }, null);
    expect(highOnly.signals.map((s) => s.id)).toEqual([alert]);
  });

  it("a signal_type filter reaches stored matches the top-200 general read would drop", async () => {
    // Live 2026-09-07: the two in-window stored security alerts ranked 299th
    // and 582nd across all types, so a security-only pass returned nothing.
    const words = [
      ["amber", "basalt", "cobalt", "dune", "ember", "fjord", "garnet"],
      ["harbor", "isotope", "juniper", "kestrel", "lantern", "meadow", "nebula", "orchid", "pylon", "quartz", "raven"],
      ["saffron", "tundra", "umbra", "velvet", "willow", "xenon", "yarrow", "zephyr", "anvil", "bramble", "cinder", "drift", "estuary"],
    ];
    for (let i = 0; i < 250; i++) {
      insertItem(db, {
        title: `${words[0][i % 7]} ${words[1][i % 11]} ${words[2][i % 13]} story ${i}`,
        hoursAgo: 5,
        source_type: "hackernews",
        relevance: 0.9,
      });
    }
    const buried = insertItem(db, {
      title: "hono 4.12.34 patches middleware bypass",
      hoursAgo: 5,
      relevance: 0.5,
      signal_type: "security_alert",
      signal_priority: "medium",
    });

    const { signals } = await executeGetActionableSignals(db, { signal_type: "security_alert", since_hours: 720, limit: 50 }, null);
    expect(signals.map((s) => s.id)).toContain(buried);
  });

  it("honours a 30-day since_hours window instead of clamping it to seven days", async () => {
    insertItem(db, { title: "Rust 1.99 released", hoursAgo: 3, source_type: "hackernews", relevance: 0.5 });
    const old = insertItem(db, {
      title: "hono 4.12.34 patches middleware bypass",
      hoursAgo: 10 * 24,
      signal_type: "security_alert",
      signal_priority: "medium",
    });

    const { signals } = await executeGetActionableSignals(db, { since_hours: 720, limit: 50 }, null);
    expect(signals.map((s) => s.id)).toContain(old);
  });
});

// ---------------------------------------------------------------------------
// 5.1.0 — one severity rule with the app, and install drift in the briefing
// ---------------------------------------------------------------------------

describe("the briefing and live signals grade by the shared rule and name install drift", () => {
  let db: FourDADatabase;

  beforeEach(() => {
    db = createTestDatabase();
  });

  afterEach(() => {
    db.close();
  });

  // Measured 2026-09-10: this read "CRITICAL: Sandbox Breakout" in the
  // briefing while the app graded the same advisory High.
  const sandbox = entry({
    package: "sandbox",
    currentVersion: "3.1.2",
    ecosystem: "npm",
    isDirect: false,
    devScopeKnown: false,
    vulnId: "GHSA-sbx-0001",
    aliases: [],
    severity: "critical",
    cvssScore: 9.8,
    summary: "Sandbox Breakout",
    fixedVersion: "3.1.3",
    sourceDirs: ["d:/proj/paddle-webhook"],
  });

  it("get_actionable_signals presents a transitive critical of unknown scope as HIGH, and says why", async () => {
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, { getVulnerabilities: () => scanOf([sandbox]) });
    const row = signals.find((s) => s.source_type === "osv_live");
    expect(row).toBeDefined();
    expect(row!.signal_priority).toBe("high");
    expect(row!.title.startsWith("HIGH: Sandbox Breakout")).toBe(true);
    expect(row!.action).toContain("the advisory rates it critical; graded high as a transitive-only dependency");
  });

  it("what_should_i_know no longer calls it critical", async () => {
    const result = await executeWhatShouldIKnow(db, { packages: [], task: "Tidy the README" }, stubIntel(scanOf([sandbox])));
    const summaryRow = result.advisories.find((a) => a.title.includes("known vulnerabilities"));
    expect(summaryRow?.priority).toBe("high");
    expect(result.advisories.some((a) => /CRITICAL/.test(a.title))).toBe(false);
  });

  // The installed copy in node_modules, not what the lockfile pins (hono
  // 4.13.1 installed under a 4.13.5 lockfile for 25 days).
  const drifted = entry({
    package: "hono",
    currentVersion: "4.13.1",
    ecosystem: "npm",
    vulnId: "GHSA-hono-0003",
    aliases: ["CVE-2026-84365"],
    severity: "medium",
    cvssScore: 5.3,
    summary: "hono: cookie parsing",
    fixedVersion: "4.13.4",
    sourceDirs: ["d:/proj/mcp-4da-server"],
    installDriftOf: "4.13.5",
    installFix: "pnpm install",
  });

  it("a vulnerable installed copy yields at least review_needed and names the reinstall, whatever the task", async () => {
    const result = await executeWhatShouldIKnow(db, { packages: [], task: "Tidy the README" }, stubIntel(scanOf([drifted])));

    expect(result.scan_status).toBe("ready");
    const drift = result.advisories.find((a) => a.title.startsWith("hono: the installed 4.13.1"));
    expect(drift).toBeDefined();
    expect(drift!.signal_type).toBe("security_alert");
    expect(drift!.action).toContain("Run `pnpm install` in d:/proj/mcp-4da-server");
    expect(drift!.action).toContain("the lockfile version is not affected");
    // Graded like the app's install-drift row: the reinstall clears an
    // advisory the running copy has, so high, though the advisory is medium.
    expect(drift!.priority).toBe("high");
    expect(["review_needed", "human_only"]).toContain(result.delegation_assessment.level);
    expect(result.summary).not.toContain("No active advisories");
  });

  it("drift whose lockfile version is exposed too is medium, and says to upgrade before reinstalling", async () => {
    const lockfileRow = entry({
      ...drifted,
      currentVersion: "4.13.5",
      installDriftOf: undefined,
      installFix: undefined,
    });
    const result = await executeWhatShouldIKnow(
      db,
      { packages: [], task: "Tidy the README" },
      stubIntel(scanOf([drifted, lockfileRow])),
    );

    const drift = result.advisories.find((a) => a.title.startsWith("hono: the installed 4.13.1"));
    expect(drift).toBeDefined();
    expect(drift!.priority).toBe("medium");
    expect(drift!.action).toContain("the lockfile version is also affected; upgrade it, then reinstall");
    expect(result.delegation_assessment.level).toBe("review_needed");
  });

  it("get_actionable_signals advises the reinstall, not an upgrade, for the installed copy", async () => {
    const { signals } = await executeGetActionableSignals(db, { limit: 50 }, { getVulnerabilities: () => scanOf([drifted]) });
    const row = signals.find((s) => s.source_type === "osv_live");
    expect(row!.action).toBe(
      "Run `pnpm install` in d:/proj/mcp-4da-server — node_modules has hono@4.13.1; the lockfile pins 4.13.5 (the lockfile version is not affected; the reinstall is the whole fix)",
    );
  });

  it("the briefing's scan block says when the versions it covers were resolved", async () => {
    const result = await executeWhatShouldIKnow(
      db,
      { packages: [], task: TASK },
      stubIntel(scanOf([entry()]), {
        refreshIfLockfilesChanged: () => true,
        getResolutionProvenance: () => ({ resolvedAt: "2026-09-10T21:43:00.000Z", sources: [] }),
      }),
    );
    expect(result.scan).toEqual({
      status: "ready",
      scanned_at: expect.any(String),
      resolved_at: "2026-09-10T21:43:00.000Z",
      re_resolved_this_call: true,
    });
    expect(result.scan_status).toBe("ready");
  });
});
