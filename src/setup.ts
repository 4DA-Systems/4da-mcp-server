#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * 4DA MCP Setup — Zero-friction editor configuration
 *
 * Detects installed editors and writes MCP server configuration so
 * the user can start using 4DA tools immediately after install.
 *
 * Usage:
 *   npx @4da/mcp-server@<version> --setup [--dry-run] [--update]
 *   4da-mcp-setup [--dry-run] [--update]
 *   pnpm run setup
 *
 * What it holds to:
 *   - An entry starts the launcher (launcher.ts), a file setup writes into the
 *     server's data folder, never npx in the project the editor opens. The
 *     launcher pins the version of the package setup runs from, so what an
 *     editor starts changes only when the user runs setup.
 *   - A `4da` entry that is already there and differs is the user's: it is kept
 *     unless `--update` is given.
 *   - A config it cannot read exactly (unparseable, not UTF-8, the same key
 *     twice) is never written.
 *   - The exit code is non-zero when a detected editor's config was not written.
 *
 * Audited 2026-10-05: three of the four editors were configured in files the
 * editor never reads (`~/.vscode/mcp.json`, `~/.windsurf/mcp.json`, and
 * `mcpServers` in a project's `.claude/settings.json`), and any config file
 * that failed `JSON.parse` (VS Code's `mcp.json` is JSONC: comments and
 * trailing commas are legal) was replaced by `{}` plus our entry, deleting
 * every other server the user had. Each path below cites the doc it was
 * checked against, and a file that cannot be parsed is never written.
 */

// First, before any other module runs: below Node.js 22.13 the `4da-mcp-setup` bin stops here with
// one line, as the server does (node-gate.ts); it would write a config for a server that cannot start.
import "./node-gate.js";
import {
  accessSync,
  chmodSync,
  constants,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import { homedir } from "node:os";
import { fileURLToPath } from "node:url";
import jsonc from "jsonc-parser";
import type { JSONPath, Node, ParseError } from "jsonc-parser";

import { parseSetupArgs } from "./cli-args.js";
import { dataDirFor } from "./data-dir.js";
import { LAUNCHER_FILE, launcherSource, launcherVersion } from "./launcher.js";
import { claudeAddLines, claudeCodeReport, claudeConfigDir, exeEnvOf, NO_EXE_ENV, otherNode, readClaudeCodeState, sameFile, startsLauncher, startsNpx, STARTS_NPX, type LauncherState } from "./setup-claude-code.js";
import { projectPlace, setupProject } from "./repository-top.js";
import { DISK, setupNode, type NodeContext } from "./setup-node.js";
import { NPX_ENV, PACKAGE, pinnedNpx, readPackageVersion } from "./usage.js";
import { withoutTail } from "./text-runs.js";

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * The version of the package this module ships in (usage.ts, the one reader). Null when it cannot
 * be read: setup then writes nothing, because the only command it could write would be an unpinned one.
 */
export { readPackageVersion };

export const PACKAGE_VERSION = readPackageVersion();

/** What every editor runs: the launcher at `file` with `node` (setup-node.ts), and NPX_ENV in its environment (usage.ts). */
function serverCommand(node: string, file: string): { command: string; args: string[]; env: Record<string, string> } {
  return { command: node, args: [file], env: { ...NPX_ENV } };
}

/** Where the paths are resolved: injected so tests can stand in any platform. */
export interface SetupContext extends NodeContext {
  env: NodeJS.ProcessEnv;
  /** The directory setup runs in: Claude Code's local- and project-scope servers for it are read. */
  cwd?: string;
}

export function currentContext(): SetupContext {
  const ctx: SetupContext = { platform: process.platform, env: process.env, home: homedir(), cwd: process.cwd(), execPath: process.execPath };
  // Started by the launcher (`node <data folder>/launch.mjs --setup`), setup runs in the data folder, and the folder the
  // user ran it in comes by FOURDA_PROJECT_DIR.
  const given = process.env.FOURDA_PROJECT_DIR?.trim();
  if (given && !given.includes("${") && sameFile(process.cwd(), path.resolve(dataDirFor(ctx)), process.platform)) ctx.cwd = path.resolve(given);
  return ctx;
}

/** An editor whose MCP config file this setup writes. */
export interface EditorTarget {
  name: string;
  /** Config file the server entry goes into. */
  configPath: string;
  /** Directory whose existence means the editor is installed. */
  detectDir: string;
  /** Top-level key holding the servers: VS Code uses `servers`, the rest `mcpServers`. */
  key: "mcpServers" | "servers";
  /**
   * The value written under `<key>["4da"]`. Its `env` holds only the variables setup owns (NPX_ENV): planConfig sets
   * them one by one inside an existing entry's `env`, so the user's other variables stay.
   */
  entry: Record<string, unknown>;
  /** Where the path and key were verified. */
  docs: string;
}

function pathFor(ctx: SetupContext) {
  return ctx.platform === "win32" ? path.win32 : path.posix;
}

/** Where setup writes the launcher: the server's data folder (data-dir.ts). Nothing is read from disk here. */
export function launcherPath(ctx: SetupContext = currentContext()): string {
  return pathFor(ctx).join(dataDirFor(ctx), LAUNCHER_FILE);
}

/** `%APPDATA%` on Windows, the Electron-style config base elsewhere. */
function roamingDir(ctx: SetupContext): string {
  const p = pathFor(ctx);
  return ctx.env.APPDATA?.trim() || p.join(ctx.home, "AppData", "Roaming");
}

function xdgConfigDir(ctx: SetupContext): string {
  return ctx.env.XDG_CONFIG_HOME?.trim() || pathFor(ctx).join(ctx.home, ".config");
}

/**
 * The per-platform user-data dir of a desktop app (Electron `appData`):
 * `%APPDATA%\<name>`, `~/Library/Application Support/<name>`,
 * `$XDG_CONFIG_HOME/<name>` (default `~/.config/<name>`).
 */
function appDataDir(ctx: SetupContext, name: string): string {
  const p = pathFor(ctx);
  if (ctx.platform === "win32") return p.join(roamingDir(ctx), name);
  if (ctx.platform === "darwin") return p.join(ctx.home, "Library", "Application Support", name);
  return p.join(xdgConfigDir(ctx), name);
}

/**
 * Every editor this setup can write, with its config path on `ctx.platform`
 * and the entry that starts the launcher with `node` (setup's own command, already
 * judged, when setup asks). Pure: nothing is read from disk here.
 */
export function editorTargets(ctx: SetupContext = currentContext(), node: string = ctx.platform === "win32" ? (ctx.execPath ?? process.execPath) : "node"): EditorTarget[] {
  const p = pathFor(ctx);
  const SERVER_COMMAND = serverCommand(node, launcherPath(ctx));
  const vscodeEntry = { type: "stdio", ...SERVER_COMMAND };
  const vscode = (name: string, product: string): EditorTarget => {
    const userDir = p.join(appDataDir(ctx, product), "User");
    return {
      name,
      // The default profile's user-level file; it sits beside settings.json.
      // A non-default profile keeps its own under User/profiles/<id>/, which
      // VS Code does not name anywhere setup could find it.
      configPath: p.join(userDir, "mcp.json"),
      detectDir: userDir,
      key: "servers",
      entry: vscodeEntry,
      docs: "https://code.visualstudio.com/docs/copilot/reference/mcp-configuration",
    };
  };
  const devinDir =
    ctx.platform === "win32" ? p.join(roamingDir(ctx), "devin") : p.join(xdgConfigDir(ctx), "devin");
  const windsurfDir = p.join(ctx.home, ".codeium", "windsurf");

  return [
    {
      name: "Cursor",
      configPath: p.join(ctx.home, ".cursor", "mcp.json"),
      detectDir: p.join(ctx.home, ".cursor"),
      key: "mcpServers",
      entry: SERVER_COMMAND,
      docs: "https://cursor.com/docs/mcp",
    },
    vscode("VS Code (Copilot)", "Code"),
    vscode("VS Code Insiders (Copilot)", "Code - Insiders"),
    {
      name: "Windsurf",
      configPath: p.join(windsurfDir, "mcp_config.json"),
      detectDir: windsurfDir,
      key: "mcpServers",
      entry: SERVER_COMMAND,
      docs: "https://docs.devin.ai/cli/reference/configuration/read-config-from",
    },
    {
      // Windsurf's successor. Its Cascade agent and the Devin CLI read the
      // same user-level file.
      name: "Devin Desktop / Devin CLI",
      configPath: p.join(devinDir, "mcp_config.json"),
      detectDir: devinDir,
      key: "mcpServers",
      entry: SERVER_COMMAND,
      docs: "https://docs.devin.ai/desktop/cascade/mcp",
    },
    {
      name: "Claude Desktop",
      configPath: p.join(appDataDir(ctx, "Claude"), "claude_desktop_config.json"),
      detectDir: appDataDir(ctx, "Claude"),
      key: "mcpServers",
      entry: SERVER_COMMAND,
      docs: "https://modelcontextprotocol.io/docs/develop/connect-local-servers",
    },
  ];
}

/**
 * Claude Code keeps user- and local-scope servers in `~/.claude.json`
 * (`$CLAUDE_CONFIG_DIR/.claude.json` when set), a file it rewrites itself and
 * that also holds the sign-in session and per-project state. Setup never
 * edits it: it prints the `claude mcp add` command, which does.
 * https://code.claude.com/docs/en/mcp
 */
export function claudeCodeConfigPath(ctx: SetupContext = currentContext()): string {
  const p = pathFor(ctx);
  const configDir = ctx.env.CLAUDE_CONFIG_DIR?.trim();
  return configDir ? p.join(configDir, ".claude.json") : p.join(ctx.home, ".claude.json");
}

// =============================================================================
// Planning: what would change, decided before anything is written
// =============================================================================

/**
 * `create` / `update`: the file gets a `4da` entry it did not have.
 * `unchanged`: its entry already is the one setup writes.
 * `keep`: its entry differs and is left as the user has it.
 * `replace`: its entry differs and `update` was asked.
 * `refuse`: the file is not written, for `reason`.
 */
export type PlanAction = "create" | "update" | "unchanged" | "keep" | "replace" | "refuse";

export interface ConfigPlan {
  action: PlanAction;
  /** The full new file content for create/update/replace. */
  content?: string;
  /** Why a file is refused, for the user. */
  reason?: string;
  /** keep/replace: the fields setup owns, as the existing entry has them. */
  previous?: Record<string, unknown>;
  /** keep/replace: why the existing entry is not the one setup writes, in sentences for the user. */
  why?: string[];
}

function lineOf(text: string, offset: number): number {
  return text.slice(0, offset).split("\n").length;
}

function sameJson(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/** The property nodes of an object node whose key passes `match`. JSON allows a key twice; a parsed value hides it. */
function propertiesOf(objectNode: Node | undefined, match: (key: string) => boolean): Node[] {
  if (objectNode?.type !== "object") return [];
  return (objectNode.children ?? []).filter((property) => typeof property.children?.[0]?.value === "string" && match(property.children[0].value));
}

/**
 * The first key that an object in the tree holds twice, as a printable path (`"mcpServers"."4da"."args"`),
 * or null. Walked with an explicit stack: a deeply nested file cannot exhaust the call stack here.
 */
function firstDuplicateKey(root: Node | undefined): string | null {
  interface Step { node: Node; key: string | null; up: Step | null }
  const named = (step: Step | null, last: string): string => {
    const keys = [last];
    for (let s = step; s !== null; s = s.up) if (s.key !== null) keys.unshift(s.key);
    return keys.map((k) => JSON.stringify(k.length > 80 ? `${k.slice(0, 80)}...` : k)).join(".");
  };
  const stack: Step[] = root ? [{ node: root, key: null, up: null }] : [];
  while (stack.length > 0) {
    const step = stack.pop()!;
    if (step.node.type === "object") {
      const seen = new Set<string>();
      for (const property of step.node.children ?? []) {
        const name = property.children?.[0]?.value;
        if (typeof name !== "string") continue;
        if (seen.has(name)) return named(step, name);
        seen.add(name);
        const value = property.children?.[1];
        if (value) stack.push({ node: value, key: name, up: step });
      }
    } else if (step.node.type === "array") {
      (step.node.children ?? []).forEach((child, i) => stack.push({ node: child, key: `[${i}]`, up: step }));
    }
  }
  return null;
}

/**
 * Decide what writing `entry` under `<key>["4da"]` does to a config file whose
 * current text is `existing` (null when it does not exist).
 *
 * The file is parsed as JSONC (comments and trailing commas allowed) and
 * edited in place with `jsonc-parser`'s `modify`, so other servers, other keys,
 * comments and formatting all survive, and a leading UTF-8 BOM is put back. A
 * file that does not parse is refused, never replaced; so is one that holds the
 * servers key or the `4da` entry twice, or `4da` in another casing, because the
 * entry written might not be the one the editor reads.
 *
 * An existing `4da` entry that differs from `entry` is the user's choice (another
 * pin, a local build, a wrapper): it is kept unless `options.update`, and then
 * only the fields setup owns are set, so `env`, `disabled` and comments stay.
 * One that starts the launcher with a node.exe that is no longer there cannot
 * start at all: it is replaced without `update` (`options.on`: where setup runs).
 */
export function planConfig(
  existing: string | null,
  key: string,
  entry: Record<string, unknown>,
  options: { update?: boolean; on?: NodeContext } = {},
): ConfigPlan {
  // `entry.env` holds the variables setup owns (NPX_ENV): a new entry is written whole; in an existing one each is set
  // inside its `env`, and the user's other variables stay.
  const { env: owned, ...fields } = entry;
  const env = isPlainObject(owned) ? Object.entries(owned) : [];
  const whole = entry;
  // A BOM is not JSON: it is set aside for parsing and put back on what is written.
  const bom = existing?.startsWith("\uFEFF") ? "\uFEFF" : "";
  const text = existing === null ? null : existing.slice(bom.length);
  if (text === null || text.trim() === "") {
    return {
      action: text === null ? "create" : "update",
      content: bom + JSON.stringify({ [key]: { "4da": whole } }, null, 2) + "\n",
    };
  }

  const errors: ParseError[] = [];
  const tree = jsonc.parseTree(text, errors, { allowTrailingComma: true, disallowComments: false });
  if (errors.length > 0) {
    const first = errors[0];
    return {
      action: "refuse",
      reason: `it does not parse (${jsonc.printParseErrorCode(first.error)} at line ${lineOf(text, first.offset)})`,
    };
  }
  const root: unknown = tree ? jsonc.getNodeValue(tree) : undefined;
  if (!isPlainObject(root)) {
    return { action: "refuse", reason: "its top level is not a JSON object" };
  }
  const serverKeys = propertiesOf(tree, (name) => name === key);
  if (serverKeys.length > 1) {
    return { action: "refuse", reason: `its "${key}" key appears ${serverKeys.length} times, and an editor reads only one of them` };
  }
  const servers = root[key];
  if (servers !== undefined && !isPlainObject(servers)) {
    return { action: "refuse", reason: `its "${key}" is not an object` };
  }
  const serversNode = serverKeys[0]?.children?.[1];
  const exact = propertiesOf(serversNode, (name) => name === "4da");
  if (exact.length > 1) {
    return { action: "refuse", reason: `its "${key}" holds ${exact.length} "4da" entries, and an editor reads only one of them` };
  }
  const otherCasing = propertiesOf(serversNode, (name) => name !== "4da" && name.toLowerCase() === "4da");
  if (exact.length === 0 && otherCasing.length > 0) {
    const name = String(otherCasing[0].children?.[0]?.value);
    return {
      action: "refuse",
      reason: `its "${key}" already has an entry named "${name}", and a "4da" entry beside it would be a second server; rename that entry to "4da" or remove it`,
    };
  }
  // A key written twice anywhere (an `args` inside the entry, another server's name): an editor
  // reads one of them and `modify` would edit the other, so setup said "Written" while the editor
  // kept the old command (audit 2026-11-25, H-3). Such a file is not written.
  const duplicate = firstDuplicateKey(tree);
  if (duplicate !== null) {
    return { action: "refuse", reason: `it holds the key ${duplicate} twice, and an editor reads only one of them; remove one` };
  }
  const current = servers?.["4da"];
  if (current !== undefined && !isPlainObject(current)) {
    return { action: "refuse", reason: `its "${key}"."4da" is not an object` };
  }
  let previous: Record<string, unknown> | undefined;
  let why: string[] = [];
  if (current) {
    const currentEnv = current.env;
    const envSame = env.every(([name, value]) => isPlainObject(currentEnv) && currentEnv[name] === value);
    if (envSame && Object.entries(fields).every(([field, value]) => sameField(current[field], value, options.on?.platform ?? process.platform))) {
      return { action: "unchanged" };
    }
    previous = Object.fromEntries(Object.keys(fields).flatMap((field) => (field in current ? [[field, current[field]]] : [])));
    const other = whyNotOurs(current, entry, envSame, options.on);
    why = other.why;
    if (!options.update && !other.gone) return { action: "keep", previous, why };
    // Setup sets its variables one by one inside `env`; an `env` that is no object is the user's to fix, not replaced.
    if (env.length > 0 && currentEnv !== undefined && !isPlainObject(currentEnv)) {
      return { action: "refuse", reason: `its "${key}"."4da".env is not an object` };
    }
  }

  const eol = text.includes("\r\n") ? "\r\n" : "\n";
  const indent = /^([ \t]+)\S/m.exec(text)?.[1] ?? "  ";
  const formattingOptions = {
    insertSpaces: !indent.startsWith("\t"),
    tabSize: indent.startsWith("\t") ? 1 : indent.length,
    eol,
  };
  let content = text;
  // Field by field when the entry exists, so its other fields and any
  // comments inside it stay; whole when it does not.
  // Setup's own variables inside `env` one by one, so the user's other variables stay.
  const edits: Array<[JSONPath, unknown]> = current
    ? [...Object.entries(fields).map(([field, value]): [JSONPath, unknown] => [[key, "4da", field], value]), ...env.map(([name, value]): [JSONPath, unknown] => [[key, "4da", "env", name], value])]
    : [[[key, "4da"], whole]];
  for (const [jsonPath, value] of edits) {
    content = jsonc.applyEdits(content, jsonc.modify(content, jsonPath, value, { formattingOptions }));
  }
  return current ? { action: "replace", content: bom + content, previous, why } : { action: "update", content: bom + content };
}

/**
 * Why a `4da` entry that differs from `ours` is not the one setup writes. An entry whose only gap was the
 * variable printed the same command twice, "it runs" and "setup writes", and no reason (audit 2026-12-27, M3).
 */
function whyNotOurs(entry: Record<string, unknown>, ours: Record<string, unknown>, envSame: boolean, on: NodeContext | undefined): { why: string[]; gone: boolean } {
  const why: string[] = [];
  if (startsNpx(entry)) why.push(STARTS_NPX);
  const launcher: unknown = Array.isArray(ours.args) ? ours.args[0] : undefined;
  const starts = typeof launcher === "string" && typeof ours.command === "string" ? startsLauncher(entry, { file: launcher, node: ours.command }, on?.platform ?? process.platform) : null;
  const other = starts === "other" && on ? otherNode(String(entry.command), on) : null;
  if (other) why.push(other.words);
  if (!envSame) {
    why.push(exeEnvOf(entry) === "none" ? NO_EXE_ENV : `Its env sets ${Object.keys(NPX_ENV).join(", ")} in another spelling or to another value than setup writes (cmd.exe asks only whether it is set).`);
  }
  return { why, gone: other?.gone ?? false };
}

/** True when a field of an entry is the one setup writes; on Windows a path in another spelling is the same path. */
function sameField(theirs: unknown, ours: unknown, platform: NodeJS.Platform): boolean {
  if (sameJson(theirs, ours)) return true;
  const [a, b] = [theirs, ours].map((value) => (Array.isArray(value) && value.length === 1 ? (value[0] as unknown) : value));
  return Array.isArray(theirs) === Array.isArray(ours) && typeof a === "string" && typeof b === "string" && /[\\/]/.test(b) && sameFile(a, b, platform);
}

type ConfigRead = { ok: true; text: string | null } | { ok: false; reason: string };

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * A config file's bytes as text, exactly: a byte sequence that is not UTF-8 is
 * refused, never decoded to U+FFFD, because the rewrite would then save the
 * damage. A leading BOM stays in the text (`planConfig` keeps it).
 */
export function decodeConfig(bytes: Uint8Array): ConfigRead {
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))) {
    return { ok: false, reason: "it is encoded as UTF-16, not UTF-8" };
  }
  try {
    return { ok: true, text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes) };
  } catch {
    return {
      ok: false,
      reason: "it is not valid UTF-8 (a legacy encoding such as Windows-1252, perhaps), and rewriting it would damage its non-ASCII characters",
    };
  }
}

/** Read a config file's text; null when it does not exist. */
function readConfig(filePath: string): ConfigRead {
  if (!existsSync(filePath)) return { ok: true, text: null };
  try {
    return decodeConfig(readFileSync(filePath));
  } catch (error) {
    return { ok: false, reason: `it could not be read (${errorMessage(error)})` };
  }
}

/** `<file>.bak`, or a timestamped name when that is taken: an earlier backup is never overwritten. */
function backupPath(filePath: string): string {
  const plain = `${filePath}.bak`;
  if (!existsSync(plain)) return plain;
  const stamp = withoutTail(new Date().toISOString().replace(/[-:]/g, ""), /\./g);
  for (let n = 0; ; n++) {
    const candidate = `${filePath}.${stamp}${n === 0 ? "" : `-${n}`}.bak`;
    if (!existsSync(candidate)) return candidate;
  }
}

/** How many symbolic links a config path may pass through before it is refused (a loop). */
const MAX_LINK_HOPS = 40;

/**
 * Where a config path's content lives: the path itself, or, through each symbolic link in turn,
 * the file the last one names, whether it exists yet or not. Each link is read (`readlink`), not
 * resolved whole: `realpath` would turn macOS's /var/... into /private/var/... in every path
 * reported back, and fails for a link to a file that does not exist yet.
 */
export function configTarget(filePath: string): { target: string; viaLink: boolean } {
  let at = filePath;
  for (let hop = 0; hop <= MAX_LINK_HOPS; hop++) {
    let isLink: boolean;
    try {
      isLink = lstatSync(at).isSymbolicLink();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { target: at, viaLink: hop > 0 };
      throw error;
    }
    if (!isLink) return { target: at, viaLink: hop > 0 };
    at = path.resolve(path.dirname(at), readlinkSync(at));
  }
  throw new Error(`${filePath} passes through more than ${MAX_LINK_HOPS} symbolic links (a loop?)`);
}

/** What a config write did, for the report. */
export interface WriteOutcome {
  /** The backup made first, when the file existed. */
  backup: string | null;
  /** The file written: the config path, or where its symbolic link points. */
  target: string;
  /** True when the config path is a symbolic link (written through to `target`). */
  viaLink: boolean;
  /** True when `target` did not exist and was created. */
  created: boolean;
  /** The file's hard-link count when it was written in place to keep its links; null when it was replaced. */
  inPlaceLinks: number | null;
  /** Temp files of earlier interrupted runs that were removed (their process is gone). */
  removedLeftovers: string[];
}

/** `<file>.4da-<pid>.tmp` files beside `file` left by a run that is no longer running; removed. */
function removeStaleTemps(file: string): string[] {
  const dir = path.dirname(file);
  const prefix = `${path.basename(file)}.4da-`;
  const removed: string[] = [];
  let names: string[];
  try {
    names = readdirSync(dir);
  } catch {
    return removed;
  }
  for (const name of names) {
    if (!name.startsWith(prefix) || !name.endsWith(".tmp")) continue;
    const pid = name.slice(prefix.length, -".tmp".length);
    if (!/^\d{1,10}$/.test(pid) || Number(pid) === process.pid || processRunning(Number(pid))) continue;
    const full = path.join(dir, name);
    try {
      if (!lstatSync(full).isFile()) continue;
      rmSync(full);
      removed.push(full);
    } catch {
      // Another run removed it, or it is not ours to remove: nothing to report.
    }
  }
  return removed;
}

/** Whether a process with this id exists (EPERM: it exists, owned by another user). */
function processRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

/**
 * Write `content` to `filePath`: back up an existing file first, then write a
 * temp file beside it and rename it over the original, so an interrupted run
 * leaves either the old file or the new one, never half of one.
 *
 * A symlinked config (a dotfiles repo) is written through to where the link
 * points, and that file is created when it does not exist yet, if its folder
 * does; the link stays a link (audit 2026-11-25, H-6: a link to a file not yet
 * made was replaced by a plain file). A file with more than one hard link is
 * written in place, after the same backup, so every link still names it: a
 * rename would have given the config path a new file and left the other names
 * on the old content. That write is not atomic; the backup is kept if it fails.
 *
 * The new file keeps the original's permission bits (a 0600 config holding
 * tokens stays 0600), a file the user cannot write is not replaced, and a
 * replacing write that fails leaves nothing behind: not the temp file, not the
 * backup it made.
 */
export function writeConfig(filePath: string, content: string): WriteOutcome {
  const { target, viaLink } = configTarget(filePath);
  if (viaLink) {
    // Where a link points is the user's (a dotfiles checkout, perhaps on a drive not mounted now):
    // its folder is never created here.
    if (!existsSync(path.dirname(target))) throw new Error(`it is a symbolic link to ${target}, whose folder does not exist`);
  } else {
    mkdirSync(path.dirname(target), { recursive: true });
  }
  const removedLeftovers = removeStaleTemps(target);
  let backup: string | null = null;
  let mode: number | null = null;
  let links = 1;
  const existed = existsSync(target);
  if (existed) {
    // rename() needs only the directory's permission, so it would replace a read-only file.
    accessSync(target, constants.W_OK);
    const stat = statSync(target);
    mode = stat.mode & 0o7777;
    links = stat.nlink;
    backup = backupPath(target);
    copyFileSync(target, backup, constants.COPYFILE_EXCL);
  }
  if (links > 1) {
    // In place: the same file, so every hard link to it sees the new content.
    try {
      writeFileSync(target, content, { flag: "r+" });
      truncateSync(target, Buffer.byteLength(content, "utf8"));
    } catch (error) {
      // The backup is the original content now: kept, and named in the error.
      throw new Error(`${errorMessage(error)}; the file was being written in place, and ${backup} holds it as it was`);
    }
    return { backup, target, viaLink, created: false, inPlaceLinks: links, removedLeftovers };
  }
  const temp = `${target}.4da-${process.pid}.tmp`;
  try {
    writeFileSync(temp, content, mode === null ? {} : { mode });
    // The mode given at creation passes through the umask; chmod sets the original's bits exactly.
    if (mode !== null) chmodSync(temp, mode);
    renameSync(temp, target);
  } catch (error) {
    for (const leftover of [temp, backup]) {
      if (leftover === null) continue;
      try {
        rmSync(leftover, { force: true });
      } catch {
        // Not ours to remove (a directory by that name): the write error below is the one to report.
      }
    }
    throw error;
  }
  return { backup, target, viaLink, created: !existed, inPlaceLinks: null, removedLeftovers };
}

/**
 * `writeConfig`, for callers that need only the backup.
 * @returns The backup path, when one was made.
 */
export function writeConfigAtomic(filePath: string, content: string): string | null {
  return writeConfig(filePath, content).backup;
}

// =============================================================================
// The launcher
// =============================================================================

/** What setup did, or in a dry run would do, with the launcher. */
export type LauncherOutcome =
  /** `before`: the release the file started; null when there was no file, or it was not a launcher. */
  | { ok: true; file: string; change: "created" | "replaced" | "current"; before: string | null }
  | { ok: false; file: string; reason: string };

/**
 * Write the launcher for `version` into the data folder, which is made when it is not there. The file is this
 * server's own, so one with other content is replaced. Refused, with nothing written: a data folder given by a
 * relative path (it would be a folder of whatever project setup runs in), on a network share (cmd.exe cannot start
 * there) or inside the project setup is run in, a launcher that is a link or a folder, and one that cannot be read or written.
 */
export function installLauncher(ctx: SetupContext, version: string, dryRun: boolean): LauncherOutcome {
  const file = launcherPath(ctx);
  const p = pathFor(ctx);
  const refuse = (reason: string): LauncherOutcome => ({ ok: false, file, reason });
  if (ctx.platform === "win32" && /^[\\/]{2}/.test(file)) return refuse("the data folder is on a network share, where cmd.exe cannot start npx; set FOURDA_MCP_HOME to a local folder");
  // On Windows `\\folder` is absolute to Node.js and still depends on the current drive.
  if (ctx.platform === "win32" ? !/^[A-Za-z]:[\\/]/.test(file) : !p.isAbsolute(file)) return refuse("the data folder is given by a relative path; set FOURDA_MCP_HOME to an absolute one");
  // Inside a project, npx would start among the project's own files again (its node_modules/.bin, its .npmrc).
  const files = ctx.files ?? DISK;
  const folder = p.dirname(file);
  const project = setupProject(ctx.cwd, p, ctx.home, files.exists, files.realPath);
  const place = projectPlace(folder, project, p, files.realPath);
  if (place !== null) return refuse(`the data folder is no place for it: ${place}; set FOURDA_MCP_HOME to a folder outside any project, or unset it`);
  const text = launcherSource(version);
  let temp: string | null = null;
  try {
    const stat = lstatSync(file, { throwIfNoEntry: false });
    if (stat?.isSymbolicLink()) return refuse("it is a link, and setup does not write through it; remove it and run setup again");
    if (stat && !stat.isFile()) return refuse("it is not a file; remove it and run setup again");
    const existing = stat ? readFileSync(file, "utf8") : null;
    if (existing === text) return { ok: true, file, change: "current", before: version };
    if (!dryRun) {
      mkdirSync(p.dirname(file), { recursive: true });
      removeStaleTemps(file);
      temp = `${file}.4da-${process.pid}.tmp`;
      // `wx`: a file or link already at the temp name is not written through.
      writeFileSync(temp, text, { flag: "wx" });
      renameSync(temp, file);
    }
    return { ok: true, file, change: existing === null ? "created" : "replaced", before: existing === null ? null : launcherVersion(existing) };
  } catch (error) {
    if (temp !== null) rmSync(temp, { force: true });
    return refuse(`it could not be ${dryRun ? "read" : "written"} (${errorMessage(error)})`);
  }
}

// =============================================================================
// Run
// =============================================================================

type Log = (line: string) => void;

/** The snippet an editor gets, as printed in a dry run and for manual setup. */
function snippet(target: EditorTarget): string {
  return JSON.stringify({ [target.key]: { "4da": target.entry } }, null, 2)
    .split("\n")
    .map((line) => `    ${line}`)
    .join("\n");
}

/**
 * An entry's command on one line, for the kept / replacing report. The text is
 * the user's own config: control characters are dropped and the line is capped.
 */
function describeEntry(entry: Record<string, unknown> | undefined): string {
  const { command, args, type } = entry ?? {};
  let words: string;
  if (typeof command === "string" && Array.isArray(args) && args.every((arg) => typeof arg === "string")) words = [command, ...args].join(" ");
  else if (command === undefined && args === undefined) words = "(no command)";
  else words = JSON.stringify({ command, args });
  // eslint-disable-next-line no-control-regex -- replaces control characters on purpose: the line must stay one printable line
  const line = `${words}${type === undefined ? "" : ` (type ${JSON.stringify(type)})`}`.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");
  return line.length > 240 ? `${line.slice(0, 240)}...` : line;
}

/** True when an entry runs this package through npx with no version: npx then picks the release. */
function isUnpinned(entry: Record<string, unknown> | undefined): boolean {
  return Array.isArray(entry?.args) && entry.args.includes(PACKAGE);
}

export interface SetupOptions {
  /** Report what would be written; write nothing. */
  dryRun?: boolean;
  /** Replace an existing `4da` entry that differs from the one setup writes (default: keep it). */
  update?: boolean;
  /** The version to pin. Default: the running package's; null means it could not be read. */
  version?: string | null;
}

export interface SetupResult {
  /** 0, or 1 when a detected editor's config was not written (refused, or the write failed). */
  exitCode: 0 | 1;
  /** Config files written (in a dry run: none). */
  written: string[];
  /** Config files whose differing `4da` entry was left as the user has it. */
  kept: string[];
  /** Config files that already held the entry setup writes. */
  unchanged: string[];
  /** Config files setup refused, or failed, to write. */
  notWritten: string[];
  /** The launcher every entry starts; null when it was not written, and then no config was either. */
  launcher: LauncherOutcome | null;
}

/**
 * Run the setup wizard: detect editors and write MCP configurations.
 * @param options `true` / `false` is `{ dryRun }`.
 */
export function runSetup(options: boolean | SetupOptions = {}, ctx: SetupContext = currentContext(), log: Log = console.log): SetupResult {
  const { dryRun = false, update = false, version = PACKAGE_VERSION } = typeof options === "boolean" ? { dryRun: options } : options;
  const result: SetupResult = { exitCode: 0, written: [], kept: [], unchanged: [], notWritten: [], launcher: null };

  log("\n  4DA MCP Server — Setup\n");
  if (version === null) {
    log("  This package's version could not be read from its package.json, so setup");
    log("  cannot pin the command it writes, and it does not write an unpinned one.");
    log("  Nothing was written. Reinstall the package and run setup again.\n");
    result.exitCode = 1;
    return result;
  }
  if (dryRun) log("  [DRY RUN] No files will be modified.\n");

  // Before anything is written: on Windows the entry names this Node.js by its path, and not one a project brought along.
  const node = setupNode(ctx);
  if (!node.ok) {
    log(`  Setup writes no entry that starts ${node.file}: ${node.why}.`);
    log("  Run setup again in your home folder, outside any project, with the Node.js you installed (https://nodejs.org).");
    log("  Nothing was written.\n");
    result.exitCode = 1;
    return result;
  }
  // The launcher first: an entry is never written that points at a file that is not there.
  const launcher = installLauncher(ctx, version, dryRun);
  result.launcher = launcher;
  if (!launcher.ok) {
    log(`  The launcher could not be written: ${launcher.file}`);
    log(`  Reason: ${launcher.reason}.`);
    log("  Every entry setup writes starts that file, so no editor's config was changed and");
    log("  no command is printed.\n");
    result.exitCode = 1;
    return result;
  }
  const starts = `${PACKAGE}@${version}`;
  if (launcher.change === "current") log(`  Launcher: ${launcher.file} already starts ${starts}.\n`);
  else {
    log(`  Launcher: ${dryRun ? "would write" : "wrote"} ${launcher.file}`);
    if (launcher.change === "created") log(`  It starts ${starts} from its own folder, never from the project an editor opens.\n`);
    else log(`  It ${dryRun ? "starts" : "started"} ${launcher.before === null ? "something this version of setup did not write" : `${PACKAGE}@${launcher.before}`}; every entry that uses it ${dryRun ? "would then start" : "now starts"} ${starts}.\n`);
  }
  if (node.command !== "node") {
    log(`  Node.js:  ${node.command}`);
    log("  Each entry names it by this path, so a node.exe in a project is never run in its place. If that file is");
    log("  removed (a version manager uninstalling this version), the client reports that the server did not start:");
    log("  run setup again. The installer from nodejs.org keeps its path when it upgrades.\n");
  }
  const launcherState: LauncherState = { node: node.command, file: launcher.file, version: dryRun ? launcher.before : version };
  log("  Detecting editors...\n");

  let found = 0;

  // Claude Code: read what it has (setup-claude-code.ts) and print the commands; never edit its files.
  const claudeJson = claudeCodeConfigPath(ctx);
  const claudeDir = pathFor(ctx).join(ctx.home, ".claude");
  if (existsSync(claudeJson) || existsSync(claudeDir) || existsSync(claudeConfigDir(ctx))) {
    found++;
    log("  Found: Claude Code");
    for (const line of claudeCodeReport(readClaudeCodeState(ctx, claudeJson, launcherState), version, launcherState, ctx.platform)) log(line);
    log("");
  }

  for (const target of editorTargets(ctx, node.command)) {
    if (!existsSync(target.detectDir)) continue;
    found++;
    log(`  Found: ${target.name}`);
    const read = readConfig(target.configPath);
    let plan: ConfigPlan;
    if (!read.ok) {
      plan = { action: "refuse", reason: read.reason };
    } else {
      try {
        plan = planConfig(read.text, target.key, target.entry, { update, on: ctx });
      } catch (error) {
        plan = { action: "refuse", reason: `it could not be edited (${errorMessage(error)})` };
      }
    }

    if (plan.action === "unchanged") {
      result.unchanged.push(target.configPath);
      log(`  Already configured: ${target.configPath}`);
    } else if (plan.action === "keep") {
      result.kept.push(target.configPath);
      log(`  Kept your existing entry: ${target.configPath}`);
      log(`    it runs:      ${describeEntry(plan.previous)}`);
      if (isUnpinned(plan.previous)) log("                  (no version is pinned: npx runs whatever it has cached, or the newest release)");
      log(`    setup writes: ${describeEntry(target.entry)}`);
      for (const reason of plan.why ?? []) log(`    ${reason}`);
      log("    To replace it, run setup again with --update (env and its other fields are kept).");
    } else if (plan.action === "refuse") {
      result.notWritten.push(target.configPath);
      log(`  Not modified: ${target.configPath}`);
      log(`  Setup left it untouched because ${plan.reason}. Add this by hand:`);
      log(snippet(target));
    } else {
      if (plan.action === "replace") {
        log(`  ${dryRun ? "Would replace" : "Replacing"} the 4da entry: ${target.configPath}`);
        log(`    was: ${describeEntry(plan.previous)}`);
        log(`    now: ${describeEntry(target.entry)}`);
        for (const reason of plan.why ?? []) log(`    Why: ${reason}`);
      }
      if (dryRun) {
        if (plan.action !== "replace") {
          log(`  Would ${plan.action === "create" ? "create" : "update"}: ${target.configPath}`);
          log(`  Adding under "${target.key}":`);
          log(snippet(target));
        }
      } else {
        try {
          const outcome = writeConfig(target.configPath, plan.content ?? "");
          result.written.push(target.configPath);
          log(`  Written: ${target.configPath}`);
          if (outcome.viaLink) {
            log(`  It is a symbolic link: ${outcome.created ? "created" : "written"} ${outcome.target}, where it points; the link is kept.`);
          }
          if (outcome.inPlaceLinks !== null) {
            log(`  It has ${outcome.inPlaceLinks} hard links: written in place so each of them keeps naming it.`);
          }
          if (outcome.backup) log(`  Backup:  ${outcome.backup}`);
          for (const leftover of outcome.removedLeftovers) log(`  Removed ${leftover}, left by an earlier run that was stopped mid-write.`);
        } catch (error) {
          result.notWritten.push(target.configPath);
          log(`  Could not write ${target.configPath}: ${errorMessage(error)}`);
          log("  Add this by hand:");
          log(snippet(target));
        }
      }
    }
    log("");
  }

  if (found === 0) {
    log("  No supported editors detected.\n");
    log("  Manual setup — add to your editor's MCP config:\n");
    log(`  ${JSON.stringify({ mcpServers: { "4da": serverCommand(node.command, launcher.file) } }, null, 2)}\n`);
    log("  Claude Code:");
    for (const line of claudeAddLines(launcherState, ctx.platform)) log(line);
    log("");
  }

  // The closing line says what happened, not what was hoped for.
  const failed = result.notWritten.length;
  const wrote = result.written.length;
  if (failed > 0) {
    result.exitCode = 1;
    log(`  ${failed} config file${failed === 1 ? " was" : "s were"} not written: add the entry by hand (above).`);
  }
  if (dryRun) log("  Dry run: nothing was written.");
  else if (wrote > 0 && failed === 0) log("  Done. Restart your editor to activate 4DA.");
  else if (wrote > 0) log(`  ${wrote} config file${wrote === 1 ? " was" : "s were"} written. Restart your editor to activate 4DA.`);
  else if (failed === 0 && result.kept.length + result.unchanged.length > 0) log("  No editor config was written: each one found already has a 4da entry.");
  else log("  No editor config was written.");
  log("");
  log("  The server works on its own; with the 4DA desktop app installed it");
  log("  also reads the app's scored feed:");
  log("    https://github.com/4DA-Systems/4DA/releases/latest");
  log("");
  log(`  Run: ${pinnedNpx(version)} --doctor  to verify everything works.\n`);
  return result;
}

/** `4da-mcp-setup --help`, and the text an unknown argument exits with. */
export const SETUP_USAGE = `
  4da-mcp-setup — write the 4DA MCP server entry into your editors' configs

  Usage:
    4da-mcp-setup [--dry-run] [--update]

  Options:
    --dry-run       Print each file and entry, write nothing
    --update        Replace an existing 4da entry that differs from the one setup
                    writes (default: keep it and say so)
    --version, -v   Print the version
    --help, -h      Print this text

  The entry starts a launcher file that setup writes into the server's data
  folder, and that file pins this package's version. On Windows the entry names
  Node.js by the path of the node.exe that runs setup; one inside a project is
  refused. Exit code 1 means that, or that the launcher, or a config that was found, could not be written. An argument not
  listed here exits with this text and code 2, and writes nothing.
`;

/**
 * The `4da-mcp-setup` bin: only the arguments above do anything.
 * @returns The process exit code.
 */
export function runSetupCli(
  argv: readonly string[],
  ctx: SetupContext = currentContext(),
  log: Log = console.log,
  logError: Log = console.error,
): number {
  const parsed = parseSetupArgs(argv);
  if (!parsed.ok) {
    logError(`[4DA] ${parsed.error}`);
    logError(SETUP_USAGE);
    return 2;
  }
  if (parsed.command.kind === "help") {
    log(SETUP_USAGE);
    return 0;
  }
  if (parsed.command.kind === "version") {
    log(`${PACKAGE} ${PACKAGE_VERSION ?? "(version unreadable)"}`);
    return PACKAGE_VERSION === null ? 1 : 0;
  }
  return runSetup({ dryRun: parsed.command.dryRun, update: parsed.command.update }, ctx, log).exitCode;
}

/**
 * True when `argv1` (the script node was started with) is this module. On
 * macOS and Linux npm installs the `4da-mcp-setup` bin as a symlink named
 * just that, so matching the name against "setup.js" was false and the command
 * exited 0 having done nothing (audit 6.2.5 E-2). Resolving both sides covers the
 * symlink, `node dist/setup.js`, `pnpm run setup` and the Windows .cmd shim.
 */
export function isEntryPoint(argv1: string | undefined, moduleUrl: string): boolean {
  if (!argv1) return false;
  try {
    const a = realpathSync(argv1);
    const b = realpathSync(fileURLToPath(moduleUrl));
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch {
    return false;
  }
}

// Run directly if invoked as a script (bin entry or pnpm run setup)
if (isEntryPoint(process.argv[1], import.meta.url)) {
  process.exitCode = runSetupCli(process.argv.slice(2));
}
