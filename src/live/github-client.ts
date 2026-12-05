// SPDX-License-Identifier: Apache-2.0
/**
 * GitHub for `upgrade_impact`: the one place its requests to api.github.com and
 * raw.githubusercontent.com are made, counted and bounded.
 *
 * Read by default since 6.7.0 (Decision 34 item 4, 2026-12-04; it supersedes Decision 1
 * option A): on 11 real major upgrades the registry archive alone named the break that forced
 * the code change in 1. FOURDA_GITHUB_CHANGELOG decides how (env-flags.ts githubMode):
 * unset reads anonymously and never sends GITHUB_TOKEN; true sends GITHUB_TOKEN, to
 * api.github.com only; false never contacts GitHub. The caller names the repository: the one the
 * package's registry (or the Go proxy) names, for a package that registry was already asked about.
 *
 * The anonymous API allows 60 requests an hour per IP address, so GitHub is made cheap to fail:
 * - each request has a short timeout, and the call has one GitHub allowance (`deadline`) after
 *   which nothing new starts and the answer names what was not read;
 * - a rate limit is remembered in this process until GitHub says it resets, and an unreachable
 *   GitHub for UNREACHABLE_MEMORY_MS, so later calls do not wait on it again;
 * - every message says when the limit resets and how to raise it.
 * raw.githubusercontent.com is not counted against the API limit.
 */

import { MAX_FILE_BYTES } from "./package-archive.js";
import type { UpgradeNet } from "./upgrade-sources.js";
import type { GithubMode } from "../env-flags.js";

export const GITHUB_API = "https://api.github.com";
export const GITHUB_RAW = "https://raw.githubusercontent.com";
const USER_AGENT = "4da-mcp-server (https://4da.ai; upgrade_impact)";
/** One api.github.com request. */
const API_TIMEOUT_MS = 8_000;
/** One raw file (changelogs run to a few hundred KB). */
const RAW_TIMEOUT_MS = 8_000;
/** How long an unreachable GitHub (network error, 5xx) is not asked again in this process. */
export const UNREACHABLE_MEMORY_MS = 5 * 60_000;
/** The GitHub allowance of one upgrade_impact call when no tool-call budget bounds it (tests, direct use). */
export const GITHUB_ALLOWANCE_MS = 12_000;

/** One call's use of GitHub: the mode, what it spent, and what could not be read. */
export interface GithubSession {
  mode: Exclude<GithubMode, "off">;
  net: UpgradeNet;
  /** api.github.com requests sent in this call (404s included: GitHub counts them too). */
  apiRequests: number;
  /** raw.githubusercontent.com requests sent in this call. */
  rawRequests: number;
  /** Epoch ms after which no GitHub request starts. */
  deadline: number;
  /** The last rate-limit state api.github.com reported. */
  rate: { remaining: number; limit: number; reset: number } | null;
  /** Why GitHub could not be read (rate limit, unreachable), in this server's words; first one wins. */
  unavailable: string | null;
  /** Steps not taken because the call's GitHub allowance ran out. */
  skipped: string[];
}

export function createGithubSession(net: UpgradeNet, mode: Exclude<GithubMode, "off">, allowanceMs: number = GITHUB_ALLOWANCE_MS): GithubSession {
  return { mode, net, apiRequests: 0, rawRequests: 0, deadline: Date.now() + Math.max(0, allowanceMs), rate: null, unavailable: null, skipped: [] };
}

/** Raised when a request is not made or not answered: rate limit, unreachable, or the allowance ran out. */
export class GithubUnavailable extends Error {
  constructor(message: string, readonly kind: "rate-limit" | "unreachable" | "deadline") {
    super(message);
  }
}

// ---------------------------------------------------------------------------------------------
// In-process memory of a GitHub that cannot answer
// ---------------------------------------------------------------------------------------------

/** Per mode: the anonymous limit is the machine's address's, a token's is the token's. */
const limitedUntil = new Map<string, { until: number; message: string }>();
let unreachable: { until: number; message: string } | null = null;

/** Tests: forget remembered failures. */
export function resetGithubMemory(): void {
  limitedUntil.clear();
  unreachable = null;
}

function remembered(s: GithubSession): string | null {
  const now = Date.now();
  const limited = limitedUntil.get(s.mode);
  if (limited && limited.until > now) return limited.message;
  if (unreachable && unreachable.until > now) return unreachable.message;
  return null;
}

function tokenOf(s: GithubSession): string | null {
  if (s.mode !== "token") return null;
  const token = process.env.GITHUB_TOKEN?.trim();
  return token ? token : null;
}

/** How to raise the limit, in the words that fit the mode. */
export function raiseLimitText(mode: GithubSession["mode"], env: NodeJS.ProcessEnv = process.env): string {
  const tokenSet = Boolean(env.GITHUB_TOKEN?.trim());
  if (mode === "token") return tokenSet ? "GITHUB_TOKEN is set and its hourly limit (5,000) is spent" : "set GITHUB_TOKEN in this MCP server's environment to raise the limit from 60 to 5,000 requests an hour";
  return tokenSet
    ? "GITHUB_TOKEN is set but not sent, because FOURDA_GITHUB_CHANGELOG is unset; set FOURDA_GITHUB_CHANGELOG=true to send it and raise the limit to 5,000 requests an hour"
    : "set FOURDA_GITHUB_CHANGELOG=true and GITHUB_TOKEN in this MCP server's environment to raise the limit from 60 to 5,000 requests an hour";
}

function rateLimitText(s: GithubSession, res: Response): string | null {
  if (res.status !== 403 && res.status !== 429) return null;
  const remaining = res.headers.get("x-ratelimit-remaining");
  const retryAfter = res.headers.get("retry-after");
  if (remaining !== "0" && !retryAfter && res.status !== 429) return null;
  const reset = Number(res.headers.get("x-ratelimit-reset"));
  const when = Number.isFinite(reset) && reset > 0 ? `it resets at ${new Date(reset * 1000).toISOString()}` : retryAfter ? `retry after ${Number(retryAfter) || retryAfter} s` : "try again later";
  const which = s.mode === "token" && tokenOf(s) ? "GitHub's API rate limit for GITHUB_TOKEN is spent" : "GitHub's anonymous API rate limit for this machine's address (60 requests an hour) is spent";
  return `${which}; ${when}; ${raiseLimitText(s.mode)}`;
}

/** Until when a rate limit is remembered: GitHub's reset time, and at least a minute (a reset already past means the clocks differ). */
function resetAt(res: Response): number {
  const reset = Number(res.headers.get("x-ratelimit-reset"));
  const retry = Number(res.headers.get("retry-after"));
  const at = Number.isFinite(reset) && reset > 0 ? reset * 1000 : Date.now() + (Number.isFinite(retry) && retry > 0 ? retry * 1000 : 60_000);
  return Math.max(at, Date.now() + 60_000);
}

function noteRate(s: GithubSession, res: Response): void {
  const remaining = Number(res.headers.get("x-ratelimit-remaining"));
  const limit = Number(res.headers.get("x-ratelimit-limit"));
  const reset = Number(res.headers.get("x-ratelimit-reset"));
  if (Number.isFinite(remaining) && Number.isFinite(limit) && limit > 0) s.rate = { remaining, limit, reset: Number.isFinite(reset) ? reset : 0 };
}

/** Before a request: refuse it when GitHub is remembered as unavailable or the allowance is spent. */
function admit(s: GithubSession, step: string): number {
  const known = remembered(s);
  if (known) {
    s.unavailable ??= known;
    throw new GithubUnavailable(known, known.includes("rate limit") ? "rate-limit" : "unreachable");
  }
  const left = s.deadline - Date.now();
  if (left <= 0) {
    if (!s.skipped.includes(step)) s.skipped.push(step);
    throw new GithubUnavailable(`not read: the time this call allows for GitHub ran out (${step})`, "deadline");
  }
  return left;
}

function failed(s: GithubSession, err: unknown, host: string): never {
  if (err instanceof GithubUnavailable) throw err;
  const reason = err instanceof Error && err.name === "AbortError" ? "it did not answer in time" : (err as Error)?.message || "the request failed";
  const message = `${host} could not be reached (${reason}); it is not asked again for ${UNREACHABLE_MEMORY_MS / 60_000} minutes in this process`;
  unreachable = { until: Date.now() + UNREACHABLE_MEMORY_MS, message };
  s.unavailable ??= message;
  throw new GithubUnavailable(message, "unreachable");
}

/**
 * GET an api.github.com path (`/repos/o/r/releases?...`). Returns the status and parsed JSON (null
 * for a 404 or a body that is not JSON). Throws GithubUnavailable for a rate limit, an unreachable
 * GitHub or a spent allowance, and Error for any other non-OK status.
 */
export async function githubApi(s: GithubSession, path: string, step: string): Promise<{ status: number; json: unknown }> {
  const left = admit(s, step);
  const headers: Record<string, string> = { Accept: "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28", "User-Agent": USER_AGENT };
  const token = tokenOf(s);
  if (token) headers.Authorization = `Bearer ${token}`;
  s.apiRequests++;
  let res: Response;
  try {
    res = await s.net.fetch(`${GITHUB_API}${path}`, { headers }, Math.min(API_TIMEOUT_MS, left));
  } catch (err) {
    failed(s, err, "api.github.com");
  }
  noteRate(s, res);
  const limited = rateLimitText(s, res);
  if (limited) {
    limitedUntil.set(s.mode, { until: resetAt(res), message: limited });
    s.unavailable ??= limited;
    throw new GithubUnavailable(limited, "rate-limit");
  }
  if (res.status >= 500) failed(s, new Error(`HTTP ${res.status}`), "api.github.com");
  if (res.status === 404) return { status: 404, json: null };
  if (!res.ok) throw new Error(`GitHub API HTTP ${res.status}`);
  try {
    return { status: res.status, json: await res.json() };
  } catch {
    return { status: res.status, json: null };
  }
}

/**
 * GET one file from raw.githubusercontent.com (`o/r/<ref>/<path>`); never with credentials.
 * Returns null for a 404, the text otherwise; a file over MAX_FILE_BYTES is refused.
 */
export async function githubRaw(s: GithubSession, owner: string, repo: string, ref: string, filePath: string, step: string): Promise<string | null> {
  const left = admit(s, step);
  const url = `${GITHUB_RAW}/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/${ref.split("/").map(encodeURIComponent).join("/")}/${filePath.split("/").map(encodeURIComponent).join("/")}`;
  s.rawRequests++;
  let res: Response;
  try {
    res = await s.net.fetch(url, { headers: { "User-Agent": USER_AGENT } }, Math.min(RAW_TIMEOUT_MS, left));
  } catch (err) {
    failed(s, err, "raw.githubusercontent.com");
  }
  if (res.status === 429) {
    const message = `raw.githubusercontent.com refused more requests for now (HTTP 429); ${raiseLimitText(s.mode)}`;
    s.unavailable ??= message;
    throw new GithubUnavailable(message, "rate-limit");
  }
  if (res.status >= 500) failed(s, new Error(`HTTP ${res.status}`), "raw.githubusercontent.com");
  if (res.status === 404 || res.status === 400) {
    void res.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!res.ok) throw new Error(`raw.githubusercontent.com HTTP ${res.status}`);
  const declared = Number(res.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_FILE_BYTES) {
    void res.body?.cancel().catch(() => undefined);
    throw new Error(`${filePath} is over ${MAX_FILE_BYTES} bytes`);
  }
  const text = await res.text();
  if (text.length > MAX_FILE_BYTES) throw new Error(`${filePath} is over ${MAX_FILE_BYTES} bytes`);
  return text;
}

/** In-flight and recent results shared by the calls of this process, keyed by repository facts. */
const shared = new Map<string, { at: number; value: Promise<unknown> }>();
const SHARED_MAX = 64;

/**
 * `load()` once per `key` for `ttlMs` in this process, concurrent callers sharing one request: a
 * sibling package from the same repository (react-router-dom and react-router) reuses the
 * listing and the releases its parent read. A load that throws is not kept.
 */
export function sharedFetch<T>(key: string, ttlMs: number, load: () => Promise<T>): Promise<T> {
  const now = Date.now();
  const hit = shared.get(key);
  if (hit && now - hit.at < ttlMs) return hit.value as Promise<T>;
  const value = load();
  shared.set(key, { at: now, value });
  value.catch(() => shared.delete(key));
  if (shared.size > SHARED_MAX) {
    const oldest = [...shared.entries()].sort((a, b) => a[1].at - b[1].at)[0];
    if (oldest) shared.delete(oldest[0]);
  }
  return value;
}

/** Tests: forget shared results. */
export function resetGithubShared(): void {
  shared.clear();
}

/** What a call spent on GitHub and what its limit looked like, for the answer. */
export function githubSpendText(s: GithubSession): string {
  const parts = [`${s.apiRequests} api.github.com request${s.apiRequests === 1 ? "" : "s"}`, `${s.rawRequests} raw file request${s.rawRequests === 1 ? "" : "s"} (not counted against the API limit)`];
  if (s.rate) parts.push(`${s.rate.remaining} of ${s.rate.limit} API requests left this hour${s.rate.reset ? `, resetting at ${new Date(s.rate.reset * 1000).toISOString()}` : ""}`);
  return parts.join("; ");
}
