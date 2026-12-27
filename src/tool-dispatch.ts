// SPDX-License-Identifier: Apache-2.0
/**
 * Tool Dispatch Registry
 *
 * Map-based dispatch for the 15 active tools.
 * Adding a new tool = add to this map + schema-registry + barrel export.
 */

import { boundAnswer } from "./answer-bound.js";
import { maskedNote, screenArguments } from "./argument-screen.js";
import type { CallToolResult } from "@modelcontextprotocol/server";

import type { FourDADatabase } from "./db.js";
import { appCompatibilityError, withAppCompatibility } from "./app-compat.js";
import { assertToolPermission } from "./auth-context.js";
import { checkBuildStaleness } from "./build-staleness.js";
import { cleanStrings } from "./tool-args.js";
import { callQuotes, raceCallBudget, runWithCallBudget, settleWithin } from "./call-budget.js";
import { recordVerdicts } from "./check-ledger.js";
import { lateAnswer, lateLedgerItems } from "./late-answer.js";
import { withRegistryQuotes, withUntrustedTextNote } from "./untrusted-text.js";
import { TOOL_REGISTRY } from "./schema-registry.js";

import {
  getRelevantContentAnswer,
  executeGetContext,
  executeRecordFeedback,
  executeGetActionableSignals,
  executeKnowledgeGaps,
  executeDecisionMemory,
  executeCheckDecisionAlignment,
  executeAgentMemory,
  executeDeveloperDna,
  executeWhatShouldIKnow,
  executeVulnerabilityScan,
  executeEcosystemPulse,
  executeDependencyHealth,
  executeUpgradePlanner,
  runDependencyCheck,
  executeUpgradeImpact,
} from "./tools/index.js";

import { WRITES_CARGO_COMMANDS, withPortableCargoSpecs } from "./cargo-pkgid.js";
import { getLiveIntelligence } from "./live-singleton.js";
import { noteFinishedCall, withUpdateNotice } from "./update-notice.js";

/**
 * Executor signature — all tool execute functions follow this shape.
 * Awaiting a sync return resolves immediately, so we can await uniformly.
 */
export type ToolExecutor = (db: FourDADatabase, params: any) => unknown | Promise<unknown>;

/**
 * Dispatch map — tool name → execute function
 */
const DISPATCH_MAP: Record<string, ToolExecutor> = {
  // Dependency Security
  vulnerability_scan: (db, params) => executeVulnerabilityScan(db, params, getLiveIntelligence()),
  dependency_health: (db, params) => executeDependencyHealth(db, params, getLiveIntelligence()),
  upgrade_planner: (db, params) => executeUpgradePlanner(db, params, getLiveIntelligence()),
  dependency_check: (db, params) => runDependencyCheck(db, params, getLiveIntelligence()),
  upgrade_impact: (db, params) => executeUpgradeImpact(db, params, getLiveIntelligence()),

  // Intelligence
  what_should_i_know: executeWhatShouldIKnow,
  ecosystem_pulse: (db, params) => executeEcosystemPulse(db, params, getLiveIntelligence()),
  get_context: async (db, params) => withUpdateNotice(executeGetContext(db, params), getLiveIntelligence()),
  get_relevant_content: getRelevantContentAnswer,
  get_actionable_signals: executeGetActionableSignals,
  knowledge_gaps: (db, params) => executeKnowledgeGaps(db, params, getLiveIntelligence()),
  record_feedback: executeRecordFeedback,

  // Decisions
  decision_memory: executeDecisionMemory,
  check_decision_alignment: executeCheckDecisionAlignment,

  // Agent
  agent_memory: executeAgentMemory,

  // Identity
  developer_dna: executeDeveloperDna,
};

/**
 * Tools that answer from the project's files and the registries, so they still
 * run when no database can be used: no SQLite driver (sqlite-driver.ts: a
 * Node.js built without node:sqlite), or a selected database that is missing,
 * has no tables or cannot be opened. Their executors accept a null database:
 * upgrade_planner then has no app plan to compare, what_should_i_know says its
 * stored parts are absent (stored_data_note), ecosystem_pulse searches the
 * project's own terms. Every other tool needs one.
 */
export const DATABASE_FREE_TOOLS: ReadonlySet<string> = new Set([
  "vulnerability_scan",
  "dependency_health",
  "dependency_check",
  "upgrade_impact",
  "upgrade_planner",
  "what_should_i_know",
  "ecosystem_pulse",
]);

/**
 * Tools that read the server's dependency set (getResolvedDeps / getAuditDeps / its private
 * rules) and do not re-resolve it themselves: re-resolved here first when a file it was read from
 * changed (refreshIfLockfilesChanged: stat calls only when nothing changed). Without it they
 * answered from whatever set the last refreshing tool (vulnerability_scan, dependency_health,
 * upgrade_planner, upgrade_impact, what_should_i_know) left, or the startup set if none had run:
 * get_context would list a dependency removed from package.json and dependency_check look up the
 * versions read at startup. Those five refresh inside their executors, where they report it.
 */
export const READS_DEPENDENCY_SET: ReadonlySet<string> = new Set(["dependency_check", "ecosystem_pulse", "get_context", "knowledge_gaps"]);

function refreshDependencySet(): void {
  const live = getLiveIntelligence();
  try {
    if (live?.isInitialized()) live.refreshIfLockfilesChanged();
  } catch {
    // An unreadable file is reported by the tools that read it; the call goes on with the set it has.
  }
}

/**
 * DB-backed tools whose payload reflects the curated feed and can therefore go stale. The MCP
 * server reads `4da.db` but cannot fetch or score, so these get a `data_freshness` annotation that
 * tells the caller whether the data is fresh. Live tools (vulnerability_scan, dependency_health,
 * ecosystem_pulse) fetch on demand and are excluded; static tools (get_context, decisions, memory)
 * are not time-sensitive feed data and are excluded too.
 */
const FRESHNESS_TOOLS = new Set([
  "get_relevant_content",
  "get_actionable_signals",
  "what_should_i_know",
]);

/**
 * Tools that answer from what the user stored, with a `limit` or a fixed number of rows and no paging: not cut at the
 * bound of an answer. `check_decision_alignment` reads the same store as `decision_memory` and no file of a project: 50
 * related decisions of 4 KB were cut to 27, where 6.7.2 gave all 379 KB, and the note on the cut advised parameters
 * the tool does not take (review E2 of 2026-12-27, F8).
 */
const OWN_STORE_TOOLS = new Set(["decision_memory", "agent_memory", "check_decision_alignment"]);

/**
 * Dispatch a tool call by name. Awaits uniformly (no-op for sync executors).
 * Returns MCP-formatted response with JSON-serialized result.
 *
 * Authenticated HTTP callers are role-checked here — the single choke point
 * every tool call passes through. Stdio callers are unaffected (no auth
 * context; the host already owns the process).
 */
/** How long a late answer waits for its ledger line to be written. */
export const LATE_LINE_WAIT_MS = 500;
/** `written`, waited for no longer than `ms`: an answer that is already late is not held for a disk as well. */
export const lateLineWritten = (written: Promise<void>, ms = LATE_LINE_WAIT_MS): Promise<void> => settleWithin(written, ms, () => undefined);

export async function dispatchTool(
  name: string,
  db: FourDADatabase | null,
  args: Record<string, unknown> | undefined,
  /** `startedAt`: when the request arrived (epoch ms); the call's time budget counts from there. */
  options: { startedAt?: number } = {},
): Promise<CallToolResult> {
  const executor = Object.hasOwn(DISPATCH_MAP, name) ? DISPATCH_MAP[name] : undefined;
  if (!executor) {
    throw new Error(`Unknown tool: ${name}`);
  }
  if (!db && !DATABASE_FREE_TOOLS.has(name)) {
    throw new Error(`${name} needs a database, and none is open.`);
  }

  assertToolPermission(name);
  if (READS_DEPENDENCY_SET.has(name)) refreshDependencySet();

  // BUSY/LOCKED retry at the single choke point every tool passes through.
  // The desktop engine writes to the same database every 30 minutes; a read
  // that collides with its transaction deserves one backoff retry rather than
  // an immediate error JSON. (db.queryWithRetry existed for this but had no
  // production caller — it is sync and the executors are async, so the retry
  // lives here.)
  // Round 14b: a credential-shaped argument is refused (a name, version, ecosystem or path) or masked (free text a
  // tool stores or sends on purpose) before anything runs: never sent to a host and never stored.
  const screenedArgs = screenArguments(name, (args || {}) as Record<string, unknown>);
  if ("refused" in screenedArgs) {
    const refusal = { error: screenedArgs.refused };
    return { content: [{ type: "text", text: JSON.stringify(refusal) }], structuredContent: refusal, isError: true };
  }
  const toolArgs = screenedArgs.args;
  const maskedArgs = screenedArgs.masked;
  const run = async (): Promise<unknown> => {
    try {
      return await executor(db as FourDADatabase, toolArgs);
    } catch (error: unknown) {
      const code = (error as { code?: string }).code;
      if (code === "SQLITE_BUSY" || code === "SQLITE_LOCKED") {
        await new Promise((resolve) => setTimeout(resolve, 150));
        return executor(db as FourDADatabase, toolArgs);
      }
      throw error;
    }
  };
  // One time budget per call (call-budget.ts): a call still running when it ends is answered
  // NOT CHECKED in the tool's place, never left to hang and never answered as clean.
  // The registry's own words a result's sentences point to are read before the call's context ends (r7).
  let quotes: Record<string, string> | null = null;
  let result: unknown;
  try {
    result = await runWithCallBudget(options.startedAt ?? Date.now(), async () => {
      const late: { line: Promise<void> | null } = { line: null };
      const answer = await raceCallBudget(run(), (budgetMs) => {
        // What the late answer says avoid goes to the check ledger (late-answer.ts lateHolds)...
        late.line = recordVerdicts(lateLedgerItems(name, toolArgs));
        return lateAnswer(name, toolArgs, budgetMs);
      });
      // ...and is written before the answer is given: it was started first and landed 2 to 48 ms after the answer
      // (seventh pass of the hook's review, 2026-12-27, L3). Not waited for past LATE_LINE_WAIT_MS: an answer that is
      // already late is not held for a disk as well.
      if (late.line !== null) await lateLineWritten(late.line);
      quotes = callQuotes();
      noteFinishedCall();
      return answer;
    });
  } catch (error: unknown) {
    // An app outside the supported range whose tables this tool cannot read: the error says which side to update.
    const incompatible = appCompatibilityError(name, db, error);
    if (!incompatible) throw error;
    return { content: [{ type: "text", text: JSON.stringify(incompatible) }], structuredContent: incompatible, isError: true };
  }
  // Feed freshness describes the desktop app's feed; a standalone install has
  // none, and telling it to "run fourda-engine" is noise.
  const withFreshness = db !== null && FRESHNESS_TOOLS.has(name) && !db.isStandalone;
  // A desktop-only tool called without the desktop app's database (tools/list
  // hides these in standalone mode, but a host can call one by name) used to
  // answer `[]`, which reads as "nothing relevant" rather than "no app".
  const desktopOnly = db !== null && db.isStandalone && Object.hasOwn(TOOL_REGISTRY, name) && TOOL_REGISTRY[name].standalone === false;
  // A versioned crate in a `cargo update` command is written as every cargo reads it (cargo-pkgid.ts).
  const worded = WRITES_CARGO_COMMANDS.has(name) ? withPortableCargoSpecs(result) : result;
  const annotated = withFreshness ? attachFreshness(db!, worded) : desktopOnly ? attachDesktopAppNote(name, worded) : worded;
  // Every tool that returns third-party text says which fields hold it (`_meta.untrusted_text`),
  // here when the tool does not say it itself.
  // An attached app outside the supported range is said on every answer that reads its data (app-compat.ts).
  const whole = withAppCompatibility(
    name,
    db,
    cleanStrings(withRegistryQuotes(withUntrustedTextNote(name, db !== null && !db.isStandalone && SOURCE_FILTERED_TOOLS.has(name) ? attachSourcesNote(db, annotated) : annotated), quotes)),
  );
  if (maskedArgs > 0 && whole !== null && typeof whole === "object" && !Array.isArray(whole)) {
    const p = whole as Record<string, unknown>;
    p._meta = { ...((p._meta as Record<string, unknown> | undefined) ?? {}), credential_masked: maskedNote(maskedArgs) };
  }
  // No answer is over 256 KB of text, whatever the repository holds (answer-bound.ts). What the user stored is not the
  // repository's: `decision_memory` and `agent_memory` give as many rows as `limit` asks for, and neither has a way to
  // ask for the rows after a cut. Bounded like the rest, a `list` of 12,868 decisions gave 898 and the others could be
  // reached by no call (the environment harness of 2026-12-27, the first run after the bound; 6.7.2 gives them all).
  const { payload, text } = OWN_STORE_TOOLS.has(name) ? { payload: whole, text: JSON.stringify(whole) } : await boundAnswer(name, whole);
  // An executor that returns `{ error: "<message>" }` failed: say so in the
  // protocol, not only in the body, so the host and model treat it as an error.
  const failed =
    payload !== null && typeof payload === "object" && typeof (payload as { error?: unknown }).error === "string";
  // The same payload as text AND as structuredContent: hosts disagree on which
  // one reaches the model (Claude Code and VS Code read the structured form;
  // Cursor, Zed and Gemini CLI read only the text), so neither may be partial.
  // Compact JSON: indentation was ~20% of every response's tokens.
  const structured =
    payload !== null && typeof payload === "object" && !Array.isArray(payload)
      ? { structuredContent: payload as Record<string, unknown> }
      : {};
  return {
    content: [{ type: "text", text }],
    ...structured,
    ...(failed ? { isError: true } : {}),
  };
}

/**
 * Attach a `data_freshness` block so consumers can distinguish fresh feed data from stale. An array
 * result (get_relevant_content) is wrapped as `{ data_freshness, item_count, items }`; an object
 * result gains a `data_freshness` field. Best-effort: if the freshness read fails, the raw result
 * is returned unchanged rather than failing the tool call.
 */
function attachFreshness(db: FourDADatabase, result: unknown): unknown {
  let data_freshness;
  try {
    data_freshness = db.getFreshness();
  } catch {
    return result;
  }
  // Repo checkouts only (null in the published package): when the running
  // dist/ predates src/, every DB-backed answer reflects code the repo has
  // already replaced. Saying so on the payload is what would have caught the
  // 2026-08-30 two-day-stale server before its bugs were re-diagnosed.
  let server_build: { stale: true; note: string } | undefined;
  try {
    const staleness = checkBuildStaleness();
    if (staleness?.stale && staleness.note) {
      server_build = { stale: true, note: staleness.note };
    }
  } catch {
    // Never let the self-check break a tool response.
  }
  const extras = server_build ? { server_build } : {};
  if (Array.isArray(result)) {
    return { data_freshness, ...extras, item_count: result.length, items: result };
  }
  if (result && typeof result === "object") {
    return { data_freshness, ...extras, ...(result as Record<string, unknown>) };
  }
  return { data_freshness, ...extras, result };
}

/**
 * Tools that read the app's feed items and therefore skip items from sources
 * the user turned off in the app (`FourDADatabase.enabledSourceClause`).
 * developer_dna is not here: like the app's own developer_dna.rs it reports
 * reading history, unfiltered, and returns no items.
 */
const SOURCE_FILTERED_TOOLS = new Set([
  "get_relevant_content",
  "get_actionable_signals",
  "knowledge_gaps",
  "what_should_i_know",
]);

/** The desktop app's always-on source types (`source_class::STACK_SOURCES`); every other type is an opt-in interest. */
const STACK_SOURCES = new Set(["crates_io", "npm_registry", "pypi", "go_modules", "osv", "cve"]);

/** The sentence `sources_note` carries, or null when no source is turned off. */
export function sourcesNote(disabled: string[]): string | null {
  if (disabled.length === 0) return null;
  const kind = disabled.every((s) => !STACK_SOURCES.has(s)) ? "interest " : "";
  const subject = disabled.length === 1 ? `1 ${kind}source is` : `${disabled.length} ${kind}sources are`;
  return `${subject} turned off in the 4DA app; their items are not included. Turn them on in Settings → Sources.`;
}

/** Say, on the payload, that items from turned-off sources were left out. Best-effort, like attachFreshness. */
function attachSourcesNote(db: FourDADatabase, result: unknown): unknown {
  let sources_note: string | null;
  try {
    sources_note = sourcesNote(db.disabledSources());
  } catch {
    return result;
  }
  if (!sources_note) return result;
  if (Array.isArray(result)) return { sources_note, item_count: result.length, items: result };
  if (result && typeof result === "object") return { sources_note, ...(result as Record<string, unknown>) };
  return { sources_note, result };
}

/** What a desktop-only tool says when no desktop app database was found. */
export function desktopAppNote(name: string): string {
  return (
    `${name} reads the 4DA desktop app's database, and none was found (standalone mode), so this result is empty or partial. ` +
    "Install the app (https://github.com/4DA-Systems/4DA/releases/latest) or set FOURDA_DB_PATH to its database. " +
    "The dependency, vulnerability, upgrade and decision tools work without it."
  );
}

/** Same wrapping as attachFreshness: an array becomes { desktop_app_note, item_count, items }. */
function attachDesktopAppNote(name: string, result: unknown): unknown {
  const desktop_app_note = desktopAppNote(name);
  if (Array.isArray(result)) return { desktop_app_note, item_count: result.length, items: result };
  if (result && typeof result === "object") return { desktop_app_note, ...(result as Record<string, unknown>) };
  return { desktop_app_note, result };
}

/** Check if a tool exists in the dispatch map */
export function hasDispatchTool(name: string): boolean {
  return Object.hasOwn(DISPATCH_MAP, name);
}

/** Get count of registered tool executors */
export function getDispatchToolCount(): number {
  return Object.keys(DISPATCH_MAP).length;
}
