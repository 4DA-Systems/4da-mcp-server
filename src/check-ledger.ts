// SPDX-License-Identifier: Apache-2.0
/**
 * The check ledger: every final `dependency_check` verdict, appended to a small file in this
 * server's data folder (`check-ledger.jsonl`, db.ts serverDataDir). The Claude Code plugin hook
 * (hooks/manifest-edit.mjs) reads it before an edit or an install command runs, and stops a
 * dependency version that has no recent verdict or whose verdict is `avoid`.
 *
 * What it holds to:
 * - It is local only: nothing in it is sent anywhere, and the server never reads it for its own
 *   answers. A private package's name is stored as the caller gave it, on this machine only.
 * - Writing it never changes or delays a tool's answer: the write starts after the answer is
 *   built, is not awaited by the tool, and any failure is dropped.
 * - It is append-only and bounded: past LEDGER_MAX_BYTES the file is moved to
 *   `check-ledger.1.jsonl` (replacing the one before) and a new one is started, so the two hold
 *   at most about twice that. The hook reads both.
 * - Several servers may write at once: each call's entries go out in one append, and a reader
 *   skips any line that does not parse. A lost or torn line costs a repeated check, never a
 *   wrong allow.
 * - It exists from the server's start (startLedger), empty until the first verdict: the hook
 *   denies only where it finds one, so it never holds an edit beside a server that cannot record.
 * - A name the server withheld is recorded by why: "private" for a private-registry rule (the
 *   rules 6.5.0 had; the hook lets the name through, as 6.5.0 did), "local_source" for a name a
 *   project takes from git, a path, its workspace, an alias, a catalog or another registry, and
 *   "unreadable_lockfile" for one withheld because a lockfile or manifest could not be read (the
 *   hook holds both).
 */

import { appendFile, mkdir, rename, stat, writeFile } from "node:fs/promises";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { cutFindingOf } from "./call-budget.js";
import { serverDataDir } from "./db.js";
import { screenText } from "./output-screen.js";

export const LEDGER_FILE = "check-ledger.jsonl";
export const LEDGER_PREVIOUS_FILE = "check-ledger.1.jsonl";
/** Size at which the ledger is moved aside and a new one started. */
export const LEDGER_MAX_BYTES = 512 * 1024;
/** The longest reason kept per entry. */
const MAX_REASON = 400;
/** The longest name, version or constraint kept (dependency_check bounds its own inputs below this). */
const MAX_FIELD = 300;
/**
 * The most releases kept beside the one an entry records (`also`): what one write can install is two, and the releases
 * the project's lockfiles hold, of which one answer judges at most 32, so no answer's list is cut. It was 20: a pass
 * for `^1.7` that judged 24 locked releases was written with `more`, which any later avoid for the crate holds, the
 * `=1.5.4` answered `avoid` in the same call included, each time the call was made again (eighth pass of the hook's
 * review, 2026-12-27, N2; 6.7.2 lets the edit through).
 */
export const MAX_ALSO = 40;
/**
 * The most releases an entry lists as held (`held`). More than one answer judges: at most 32 that the project's lockfiles
 * hold (dependency-check.ts MAX_LOCKED_JUDGED) and those asked for, so the releases an answer held are always listed
 * whole. The bound was MAX_ALSO: an `avoid` for `^1` in a project that locks 30 affected releases was written with
 * `more` and no `held`, which holds every release of the package, the `=1.55.0` that the same call had passed included,
 * until that one is asked again by itself (seventh pass of the hook's review, 2026-12-27, L2). A hold given when the
 * time ran out can still name more (call-budget.ts MAX_FINDING_RELEASES), and is then not listed.
 */
export const MAX_HELD = 40;

/**
 * Round 23 (V3): the server version written on every ledger line (`sv`). The hook counts a proceed
 * or review answer only from a line whose `sv` is at least its MIN_VERDICT_SERVER, the first
 * version whose verdict rules it relies on. A build before its release still carries the last
 * published number in package.json, so the line says at least VERDICT_RULES_VERSION, the release
 * this code is (release.mjs bumps package.json past it from then on).
 */
export const VERDICT_RULES_VERSION = "6.7.3";
const PACKAGE_VERSION: string = (() => {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    return (JSON.parse(readFileSync(path.join(here, "..", "package.json"), "utf8")) as { version?: string }).version ?? "0.0.0";
  } catch {
    return "0.0.0";
  }
})();
/** Numeric comparison of dotted versions (missing parts are 0; anything after a "-" ignored). */
export function compareVersions(a: string, b: string): number {
  const pa = a.split("-")[0].split(".").map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split("-")[0].split(".").map((x) => Number.parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}
export const LEDGER_SERVER_VERSION = compareVersions(PACKAGE_VERSION, VERDICT_RULES_VERSION) >= 0 ? PACKAGE_VERSION : VERDICT_RULES_VERSION;
/** The longest file path kept; a longer one is left out. */
const MAX_PATH = 1024;

/** One line of the ledger. */
export interface LedgerEntry {
  /** When the verdict was given (ISO 8601). */
  t: string;
  /** The server version that wrote the line (V3). */
  sv: string;
  ecosystem: string;
  package: string;
  /** The exact version the verdict is for (a constraint's pick, when one was asked). */
  version: string;
  verdict: string;
  /** "latest" or the constraint the caller asked, when `version` is what it resolved to. */
  requested?: string;
  /**
   * The other releases the answer judged, when what was asked can install more than `version`: a bare crates.io
   * version (the release itself, and the one a fresh resolve installs), an npm range (npm's pick, and the highest).
   * At most MAX_ALSO, absent when there is none (`more` says when the list is cut). The hook holds a range on a newer
   * hold for any of them.
   */
  also?: string[];
  /**
   * True when the answer judged more releases than `version` and `also` name (a crates.io `1` in a project whose
   * lockfiles hold over MAX_ALSO releases of the crate); absent otherwise, never false. The hook then reads the line as
   * speaking for every release of the package: a pass is held by any later avoid or wait, and an avoid or wait without
   * `held` holds whatever release a range was passed for.
   */
  more?: true;
  /**
   * On an `avoid` or `wait` for an answer that judged more than one release, and on an `unknown` one (a `wait` beside a
   * release that could not be checked: the hook then holds those listed, though the line itself decides nothing): those whose own verdict is `avoid` or
   * `wait`, `version` included when it is one. Always whole: with more than MAX_HELD it is left out. The hook holds a range for these alone: an avoid for a
   * bare crates.io 1.0.0 with advisories says nothing against the release a fresh resolve installs. Absent when none
   * has such a verdict of its own (a finding against the package): every release the line names is then held, and with
   * `more` every release of the package (an `unknown` line without it holds nothing). On an `avoid` given when the call's
   * time ran out, whose `version` is what was asked: the releases the finding already read names (cutHold).
   */
  held?: string[];
  /** The server's one-line reason, single-line and capped. */
  reason?: string;
  /**
   * Why the item was not looked up or did not finish: "private", "local_source",
   * "unreadable_lockfile" (withheld only because `unreadable_file` could not be read),
   * "time_budget", "module_path", "input".
   */
  not_checked?: string;
  /** For "unreadable_lockfile": the lockfile or manifest that could not be read. */
  unreadable_file?: string;
  /**
   * For "private" (round 22 of the hook lane, S1): why the name was withheld. "listed": the user's own
   * FOURDA_PRIVATE_PACKAGES covers it (the hook honours it in every folder). "named": a rule names the
   * package or its scope (an npm scope mapped to a registry, a GOPRIVATE pattern); the hook honours it
   * in `config_dir` only, or everywhere when that is "environment". "registry-wide": the ecosystem's
   * default registry, index or proxy is a host this server does not know as public; the hook never
   * honours it (a public name there was simply not checked).
   */
  private_rule?: "listed" | "named" | "registry-wide";
  /**
   * For "named" and "registry-wide": the folder whose file holds the rule, or "environment" for an
   * environment or user-level rule.
   */
  config_dir?: string;
  /** For "named" (round 23, W3): the manager whose configuration holds the rule (an .npmrc: "npm"). */
  config_of?: string;
  /** For "registry-wide": the host of the registry, index or proxy (a host name only, never credentials). */
  registry_host?: string;
  /**
   * Round 22 (F3): Go: the module that contains the package path recorded in `package`. The hook counts an avoid or wait
   * for that module and each path inside it.
   */
  go_module?: string;
}

/** Where a private record applies (LiveIntelligence.privateRecordScope). */
export type PrivateScope = (ecosystem: string, name: string) => { rule: "listed" | "named" | "registry-wide"; dir: string | null; host: string | null; config?: string };

/** The fields of a dependency_check result item the ledger keeps. */
export interface CheckedItem {
  ecosystem: string;
  package: string;
  to: string;
  to_requested?: string;
  /** Each release what was asked can install, judged, when that is more than one (dependency-check-resolution.ts). */
  resolution?: { judged: ReadonlyArray<{ version: string; verdict?: string }> };
  verdict: string;
  reason?: string;
  not_checked?: string;
  /** Set when a name was withheld only because this file could not be read (dependency-check-screen.ts privateResult). */
  unreadable_file?: string | null;
  /** Go: the module that contains the package path asked (F3). */
  go_module?: string;
  /**
   * An answer given when the call's time ran out, with an avoid finding already read: the releases that finding names
   * (call-budget.ts CallFinding), and whether there were more than it kept. Not part of the answer: see cutHold. An
   * answer of the check itself carries none here: its finding is kept beside it (call-budget.ts cutFindingOf).
   */
  finding?: { releases: readonly string[]; more?: boolean };
}

/**
 * A path kept as it is, or null when it is empty, too long, holds a control character or holds a
 * credential-shaped substring (the screen every answer passes: a path is compared by the hook, so one the
 * screen would change is not kept in part; the record then names no file or folder, which the hook never
 * releases).
 */
function pathField(value: unknown): string | null {
  // eslint-disable-next-line no-control-regex -- a path with a control character is not kept at all
  return typeof value === "string" && value !== "" && value.length <= MAX_PATH && !/[\u0000-\u001f\u007f-\u009f]/.test(value) && screenText(value) === value ? value : null;
}

/** Whether a private-registry rule covers a name (LiveIntelligence.privateRegistryRuleCovers), asked at the ledger line. */
export type PrivateRule = (ecosystem: string, name: string) => boolean;

/**
 * The ledger's word for a name the server withheld: "private" only when the code that knows the
 * rules says a private-registry rule covers it (`privateRule`: the rules 6.5.0 had); "local_source"
 * for everything else, and whenever that cannot be asked. Never decided from the answer's reason,
 * which quotes repository text: a dependency spec `"file:./FOURDA_PRIVATE_PACKAGES lists x"`, a
 * workspace folder or a project folder named after a rule made the round-2 text match record
 * "private", which a 6.5.0 hook lets through at any version in every project (round 3 of the hook
 * review, item 2). The hook holds "local_source".
 */
export function withheldKind(item: { ecosystem: string; package: string }, privateRule: PrivateRule | null): "private" | "local_source" {
  try {
    return privateRule !== null && privateRule(item.ecosystem, item.package) === true ? "private" : "local_source";
  } catch {
    return "local_source";
  }
}

/**
 * One line of server text: control characters and runs of blanks become one space, every credential-shaped
 * substring is rendered by shape as an answer renders it (output-screen.ts screenText), then it is capped.
 *
 * The screen: an answer passes screenJsonRpc where the transport writes it, and the ledger, which is written
 * beside it, passed nothing. A reason that quoted a registry setting was stored whole where the answer showed
 * `sk_l... (24 characters)` (audit 2026-12-22, S4). Screened before the cap, so a cut never leaves the head of a
 * credential that no longer has its shape.
 */
function oneLine(text: string, max: number): string {
  // eslint-disable-next-line no-control-regex -- replaces control characters on purpose: an entry is one line
  const flat = screenText(text.replace(/[\u0000-\u001f\u007f-\u009f\s]+/g, " ").trim());
  return flat.length > max ? `${flat.slice(0, max - 3)}...` : flat;
}

/** Releases as a ledger line lists them: one line of text each, each once. Not capped: the caller says what a cut means. */
const releaseList = (judged: ReadonlyArray<{ version: string }>, except: string | null = null): string[] =>
  [...new Set(judged.map((j) => oneLine(String(j.version), MAX_FIELD)))].filter((v) => v !== "" && v !== except);

/**
 * The releases an answer held, of those it judged (LedgerEntry.held): of an avoid or a wait that judged more than one, and
 * of an unknown one. None when they are too many to list whole.
 */
function heldReleases(item: CheckedItem): string[] {
  const judged = item.resolution?.judged ?? [];
  const holds = (verdict: string | undefined) => verdict === "avoid" || verdict === "wait";
  const speaks = holds(item.verdict) ? judged.length > 1 : item.verdict === "unknown";
  const held = speaks ? releaseList(judged.filter((j) => holds(j.verdict))) : [];
  return held.length > MAX_HELD ? [] : held;
}

/**
 * What the line of a hold given when the call's time ran out adds (sixth pass of the hook's review, 2026-12-27, K1). Such
 * an answer judged no release to the end: its line records what was asked as `version`, and the releases its finding is
 * about stood in its reason alone, so a pass for one of them, asked as an exact version, went on counting. They are
 * listed as `held`. When they cannot be listed whole (more than MAX_HELD, more than the finding kept, none named) the
 * line says `more`, and the hook holds every release of the package until it is checked again. Nothing is added when the
 * finding names the line's own version alone (an exact version that ran out of time), nor for any other item. The
 * finding is the item's own (a late answer's) or the one kept beside the answer that was cut, whoever records it.
 */
function cutHold(item: CheckedItem, version: string): { held?: string[]; more?: true } {
  // Given with the item (a late answer's own), or kept beside the answer that was cut (call-budget.ts noteCutFinding).
  if (item.verdict !== "avoid") return {};
  const finding = item.finding ?? cutFindingOf(item);
  // An avoid cut by time always rests on a finding. One that reached this line without it (its answer copied on the way)
  // names no release it could be held to: every release is held until the package is checked again.
  if (!finding) return item.not_checked === "time_budget" ? { more: true } : {};
  const named = releaseList(finding.releases.map((release) => ({ version: release })));
  if (finding.more || named.length === 0 || named.length > MAX_HELD) return { more: true };
  return named.length === 1 && named[0] === version ? {} : { held: named };
}

/** The ledger lines for one answer's items. Items without a name, version or verdict are left out. */
export function ledgerEntries(items: readonly CheckedItem[], at: Date = new Date(), privateRule: PrivateRule | null = null, privateScope: PrivateScope | null = null): LedgerEntry[] {
  const t = at.toISOString();
  const out: LedgerEntry[] = [];
  for (const item of items) {
    if (typeof item?.package !== "string" || typeof item.to !== "string" || typeof item.verdict !== "string" || typeof item.ecosystem !== "string") continue;
    const pkg = oneLine(item.package, MAX_FIELD);
    const version = oneLine(item.to, MAX_FIELD);
    if (!pkg || !version) continue;
    const unread = item.not_checked === "private" ? pathField(item.unreadable_file) : null;
    const withheld = item.not_checked === "private" && !unread ? withheldKind(item, privateRule) : null;
    const others = releaseList(item.resolution?.judged ?? [], version);
    const also = others.slice(0, MAX_ALSO);
    const held = heldReleases(item);
    const cut = cutHold(item, version);
    out.push({
      t,
      sv: LEDGER_SERVER_VERSION,
      ecosystem: oneLine(item.ecosystem, 40),
      package: pkg,
      version,
      verdict: oneLine(item.verdict, 20),
      ...(typeof item.to_requested === "string" && item.to_requested ? { requested: oneLine(item.to_requested, MAX_FIELD) } : {}),
      ...(also.length > 0 ? { also } : {}),
      // (An answer cut by time judged no release to the end, so the two lines below add nothing to what this one adds.)
      ...cut,
      ...(others.length > also.length ? { more: true as const } : {}),
      ...(held.length > 0 ? { held } : {}),
      ...(typeof item.reason === "string" && item.reason ? { reason: oneLine(item.reason, MAX_REASON) } : {}),
      ...(typeof item.go_module === "string" && item.go_module && item.go_module !== pkg ? { go_module: oneLine(item.go_module, MAX_FIELD) } : {}),
      ...(unread
        ? { not_checked: "unreadable_lockfile", unreadable_file: unread }
        : withheld
          ? { not_checked: withheld, ...(withheld === "private" ? scopeFields(item, privateScope) : {}) }
          : typeof item.not_checked === "string"
            ? { not_checked: oneLine(item.not_checked, 40) }
            : {}),
    });
  }
  return out;
}

/**
 * Q3 + round 22 (S1): why a private record is private. With nothing known (no project, or the call
 * failed), the record is "registry-wide" with no folder, which the hook never releases.
 */
/** W3: the managers whose configuration a named rule may sit in. */
const CONFIG_OF = new Set(["npm", "pnpm", "yarn", "bun", "cargo", "go", "pip", "uv", "poetry"]);

function scopeFields(item: { ecosystem: string; package: string; reason?: unknown }, scope: PrivateScope | null): Pick<LedgerEntry, "private_rule" | "config_dir" | "config_of" | "registry_host"> {
  try {
    const s = scope ? scope(item.ecosystem, item.package) : null;
    if (s?.rule === "listed") return { private_rule: "listed" };
    const dir = s && s.dir === "environment" ? "environment" : s ? pathField(s.dir) : null;
    // A registry the rules did not name (a requirements file's --index-url, a lockfile source): its host from the answer's own reason.
    // A whole host only (what follows it ends it: `/`, `:`, a blank, `)`, `,`, `;`, `?`, `#`, the end): `https://sk_live_...`
    // gave "sk", the head of a credential (audit 2026-12-22, S4).
    const fromReason = typeof item.reason === "string" ? /\bhttps?:\/\/(?:[^\s/@]*@)?([a-z0-9.-]{1,253})(?=[/:\s),;?#]|$)/i.exec(item.reason)?.[1] : undefined;
    const raw = s && typeof s.host === "string" ? s.host : fromReason;
    // A host the screen would change (a credential's shape) is not kept, whole or in part.
    const host = typeof raw === "string" && /^[a-z0-9.-]{1,253}$/i.test(raw) && screenText(raw) === raw ? raw.toLowerCase() : null;
    const rule = s?.rule === "named" ? "named" : "registry-wide";
    // Round 23 (W3): which manager's configuration holds a named rule.
    const config = rule === "named" && s && typeof s.config === "string" && CONFIG_OF.has(s.config) ? s.config : null;
    return { private_rule: rule, ...(dir ? { config_dir: dir } : {}), ...(config ? { config_of: config } : {}), ...(host && rule === "registry-wide" ? { registry_host: host } : {}) };
  } catch {
    return { private_rule: "registry-wide" };
  }
}

/** Append `text` to the ledger in `dir`, moving a full ledger aside first. */
async function append(dir: string, text: string): Promise<void> {
  await mkdir(dir, { recursive: true });
  const file = path.join(dir, LEDGER_FILE);
  let size = 0;
  try {
    size = (await stat(file)).size;
  } catch {
    // No ledger yet: this append starts it.
  }
  if (size > 0 && size + text.length > LEDGER_MAX_BYTES) {
    try {
      await rename(file, path.join(dir, LEDGER_PREVIOUS_FILE));
    } catch {
      // Another writer moved it first, or the move is refused: past twice the bound the file
      // starts over with these entries, so it never grows without limit.
      if (size > 2 * LEDGER_MAX_BYTES) {
        await writeFile(file, text, { encoding: "utf8", mode: 0o600 });
        return;
      }
    }
  }
  await appendFile(file, text, { encoding: "utf8", mode: 0o600 });
}

/** Writes from this process, one after another, so its own entries never interleave. */
let queue: Promise<void> = Promise.resolve();

/**
 * Record each item's final verdict in the ledger of `dir` (the data folder by default). The
 * returned promise never rejects: a ledger that cannot be written is skipped.
 */
export function recordVerdicts(items: readonly CheckedItem[], options: { now?: Date; dir?: string; privateRule?: PrivateRule | null; privateScope?: PrivateScope | null } = {}): Promise<void> {
  let entries: LedgerEntry[];
  let dir: string;
  try {
    entries = ledgerEntries(items, options.now, options.privateRule ?? null, options.privateScope ?? null);
    dir = options.dir ?? serverDataDir();
  } catch {
    return queue;
  }
  if (entries.length === 0) return queue;
  // Each append starts on a line of its own, so a line left torn by a crash never swallows it.
  const text = "\n" + entries.map((e) => JSON.stringify(e)).join("\n") + "\n";
  queue = queue.then(() => append(dir, text)).catch(() => undefined);
  return queue;
}

/**
 * Start the ledger in `dir` (the data folder by default) when it has none: an empty file. The
 * hook denies only where a ledger exists, because beside a server that records no verdict (any
 * before 6.5.0) a denied edit could never pass; this file is how it knows one that does has run
 * here. An existing ledger is left as it is. Called once when the server starts serving; like
 * every write here it is not awaited and never rejects.
 */
export function startLedger(options: { dir?: string } = {}): Promise<void> {
  let dir: string;
  try {
    dir = options.dir ?? serverDataDir();
  } catch {
    return queue;
  }
  queue = queue
    .then(async () => {
      await mkdir(dir, { recursive: true });
      // Appending nothing creates the file when it is missing and changes nothing when it is there.
      await appendFile(path.join(dir, LEDGER_FILE), "", { encoding: "utf8", mode: 0o600 });
    })
    .catch(() => undefined);
  return queue;
}

/**
 * Settles once every ledger write started so far has finished (or failed). The server's
 * shutdown waits on it, so an answer the client has already read is never left unrecorded
 * because the host closed stdin right after it. Never rejects.
 */
export function ledgerWritesSettled(): Promise<void> {
  return queue;
}
