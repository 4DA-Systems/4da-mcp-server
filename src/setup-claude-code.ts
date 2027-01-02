// SPDX-License-Identifier: Apache-2.0
/**
 * What `--setup` says about Claude Code. Setup never edits Claude Code's files: it reads them and
 * prints the commands that do.
 *
 * Audit 2026-11-25 (H-1): the update notice tells every user to run `--setup --update`, and for
 * Claude Code that printed "Already configured" whenever a `4da` key existed, whatever release it
 * pinned, so the old pin stayed with a message that read as done. A plugin user, whose server comes
 * from the plugin and not from `~/.claude.json`, was told to `claude mcp add` a second server.
 *
 * Where Claude Code keeps a server (https://code.claude.com/docs/en/mcp):
 * - user scope: `mcpServers` at the top of `~/.claude.json` (`$CLAUDE_CONFIG_DIR/.claude.json`);
 * - local scope: `projects["<project path>"].mcpServers` in the same file, keyed by the absolute
 *   project path (forward slashes on Windows);
 * - project scope: `mcpServers` in `.mcp.json` at the project root.
 * An installed plugin is recorded in `<config dir>/plugins/installed_plugins.json` (`plugins`, keyed
 * `<name>@<marketplace>`, each a list of installs with `scope` and `installPath`); the server it
 * starts is the `mcpServers` of `<installPath>/.claude-plugin/plugin.json`.
 */

import { pushAll } from "./array-utils.js";
import { projectExists, projectPathRefusal, projectReadFileSync, projectStatSync } from "./project-fs.js";
import path from "node:path";

import { LAUNCHER_FILE, launcherVersion } from "./launcher.js";
import { judgeNode, type NodeContext } from "./setup-node.js";
import { NPX_ENV, PACKAGE } from "./usage.js";

export type ClaudeScope = "user" | "local" | "project";

/** Where Claude Code's files are, for the platform setup runs on (or a test stands in). */
export interface ClaudeCodeContext extends NodeContext {
  env: NodeJS.ProcessEnv;
  /** The directory setup runs in: its local- and project-scope servers are read. Left out, neither is. */
  cwd?: string;
}

/** What every entry setup writes starts: the launcher in this server's data folder (launcher.ts), and with what. */
export interface LauncherState {
  /** The entry's command (setup-node.ts): the absolute path of a node.exe on Windows, `node` elsewhere. */
  node: string;
  /** Its absolute path. */
  file: string;
  /** The release its text starts; null when it is not there or is not a launcher. */
  version: string | null;
}

/** What an entry runs, as far as setup can tell from its command and arguments. */
export type EntryPin =
  | { kind: "pinned"; version: string }
  | { kind: "unpinned"; spec: string }
  | { kind: "other"; runs: string };

/** A `4da` server Claude Code has, and where. */
export interface ClaudeCodeServer {
  scope: ClaudeScope;
  file: string;
  pin: EntryPin;
  /** The names of its `env` variables (never their values). */
  envNames: string[];
  /** True when its command and arguments are the ones setup writes: Node.js and the launcher. */
  viaLauncher: boolean;
  /** It starts the launcher with another command on Windows: what that is, in a sentence, and whether the entry can start. */
  otherNode: { words: string; works: boolean } | null;
  /** True when it starts npx itself: npx then runs in the project's folder (STARTS_NPX). */
  npx: boolean;
  /** NPX_ENV in its `env`: as setup writes it, spelled or valued otherwise (cmd.exe asks only whether it is set), or not there. */
  exeEnv: "exact" | "other" | "none";
}

/** An installed copy of the `4da` Claude Code plugin. */
export interface ClaudePluginInstall {
  id: string;
  marketplace: string;
  scope: string;
  pin: EntryPin | null;
  /** Why the pin could not be read, when it could not. */
  unreadable: string | null;
  /** True when the user settings set `enabledPlugins[id]` to false. */
  disabled: boolean;
}

export interface ClaudeCodeState {
  servers: ClaudeCodeServer[];
  plugins: ClaudePluginInstall[];
  /** Files setup could not read, with the reason: what they hold is not known. */
  unreadable: { file: string; reason: string }[];
}

const MAX_CONFIG_BYTES = 64 * 1024 * 1024;
const RELEASE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

function pathFor(platform: NodeJS.Platform) {
  return platform === "win32" ? path.win32 : path.posix;
}

/** Claude Code's configuration directory: `$CLAUDE_CONFIG_DIR`, else `~/.claude`. */
export function claudeConfigDir(ctx: ClaudeCodeContext): string {
  return ctx.env.CLAUDE_CONFIG_DIR?.trim() || pathFor(ctx.platform).join(ctx.home, ".claude");
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function errorText(error: unknown): string {
  return (error instanceof Error ? error.message : String(error)).split("\n")[0].slice(0, 200);
}

/** One printable line of text from a user's file: control characters dropped, capped. */
export function printable(text: string, max = 240): string {
  // eslint-disable-next-line no-control-regex -- replaces control characters on purpose: the line must stay one printable line
  const line = text.replace(/[\u0000-\u001f\u007f-\u009f]+/g, " ");
  return line.length > max ? `${line.slice(0, max)}...` : line;
}

type TextRead = { ok: true; text: string | undefined } | { ok: false; reason: string };

/** A file's text; `undefined` when it does not exist. A file of the project, or of a plugin, is never followed to a share. */
function readText(file: string): TextRead {
  // `.mcp.json` is the project's (audit 2026-12-22): a link of it to a share is named, never followed.
  const refused = projectPathRefusal(file);
  if (refused) return { ok: false, reason: `it is not read: ${refused}` };
  if (!projectExists(file)) return { ok: true, text: undefined };
  try {
    if (projectStatSync(file).size > MAX_CONFIG_BYTES) return { ok: false, reason: `it is over ${MAX_CONFIG_BYTES / (1024 * 1024)} MB` };
    return { ok: true, text: projectReadFileSync(file, "utf-8").replace(/^\uFEFF/, "") };
  } catch (error) {
    return { ok: false, reason: errorText(error) };
  }
}

function readJson(file: string): { ok: true; value: unknown } | { ok: false; reason: string } {
  const read = readText(file);
  if (!read.ok) return read;
  if (read.text === undefined) return { ok: true, value: undefined };
  try {
    return { ok: true, value: JSON.parse(read.text) };
  } catch (error) {
    return { ok: false, reason: errorText(error) };
  }
}

/**
 * What an MCP server entry runs: `@4da/mcp-server@<release>` (pinned), the package with no release
 * or with a tag or range (unpinned), or something else (a local build, a wrapper).
 */
export function entryPin(entry: unknown): EntryPin {
  const command = isPlainObject(entry) && typeof entry.command === "string" ? entry.command : null;
  const args = isPlainObject(entry) && Array.isArray(entry.args) ? entry.args.filter((a): a is string => typeof a === "string") : [];
  for (const word of [command, ...args]) {
    if (word === null) continue;
    if (word === PACKAGE) return { kind: "unpinned", spec: PACKAGE };
    if (word.startsWith(`${PACKAGE}@`)) {
      const version = word.slice(PACKAGE.length + 1);
      return RELEASE.test(version) ? { kind: "pinned", version } : { kind: "unpinned", spec: word };
    }
  }
  const runs = command === null ? JSON.stringify(entry ?? null) : [command, ...args].join(" ");
  return { kind: "other", runs: printable(runs) };
}

/** True when two absolute paths are written for the same file: on Windows `/` and `\` are one and case does not count. */
export function sameFile(a: string, b: string, platform: NodeJS.Platform): boolean {
  const norm = (s: string) => (platform === "win32" ? s.replace(/\//g, "\\").toLowerCase() : s);
  return norm(a) === norm(b);
}

/**
 * How an entry starts the launcher: `ours`, with the command setup writes; `other`, with another one; null, not at all.
 */
export function startsLauncher(entry: unknown, start: Pick<LauncherState, "file" | "node">, platform: NodeJS.Platform): "ours" | "other" | null {
  if (!isPlainObject(entry) || typeof entry.command !== "string" || !Array.isArray(entry.args) || entry.args.length !== 1) return null;
  const file: unknown = entry.args[0];
  if (typeof file !== "string" || !sameFile(file, start.file, platform)) return null;
  return sameFile(entry.command, start.node, platform) ? "ours" : "other";
}

/** On Windows, what another command that starts the launcher is. `gone`: a client cannot start it. */
export function otherNode(command: string, ctx: NodeContext): { words: string; works: boolean; gone: boolean } | null {
  if (ctx.platform !== "win32") return null;
  const shown = printable(command);
  if (!/[\\/]/.test(command)) {
    return { words: `Its command is ${shown}, a name and not a path: some clients on Windows look it up in the project's folder before PATH, and run a node.exe or node.cmd committed there.`, works: false, gone: false };
  }
  const verdict = judgeNode(command, ctx);
  if (verdict.state === "ok") return { words: `It starts the same launcher with another Node.js, ${shown}, which is there.`, works: true, gone: false };
  if (verdict.state === "gone") return { words: `Its Node.js, ${shown}, is no longer there, so a client cannot start it.`, works: false, gone: true };
  return { words: `Its command, ${shown}, is not one setup writes: ${verdict.why}.`, works: false, gone: false };
}

/** True when the entry starts npx: as its command, or as a word of its arguments (`cmd /c npx ...`). */
export function startsNpx(entry: unknown): boolean {
  if (!isPlainObject(entry)) return false;
  const words = [entry.command, ...(Array.isArray(entry.args) ? entry.args : [])];
  return words.some((word) => typeof word === "string" && /(?:^|[\\/\s"'])npx(?:\.cmd|\.exe|\.ps1)?(?=$|[\s"'])/i.test(word));
}

/** Why an entry that starts npx is not the one setup writes (audit 2026-12-27, B1 and B2; measured on npm 10, 11 and 12). */
export const STARTS_NPX =
  "It starts npx in the project folder the client opens, where the project's own files can decide what runs as the server: a node_modules/.bin/node committed there, or on Windows its .npmrc. The entry setup writes starts npx outside the project.";

/** NPX_ENV in an entry's `env` (ClaudeCodeServer.exeEnv). */
export function exeEnvOf(entry: unknown): "exact" | "other" | "none" {
  const env = isPlainObject(entry) && isPlainObject(entry.env) ? entry.env : {};
  if (Object.entries(NPX_ENV).every(([name, value]) => env[name] === value)) return "exact";
  const names = new Set(Object.keys(env).map((name) => name.toLowerCase()));
  return Object.keys(NPX_ENV).every((name) => names.has(name.toLowerCase())) ? "other" : "none";
}

/** Why an entry without NPX_ENV is not the one setup writes. */
export const NO_EXE_ENV = `Its env does not set ${Object.entries(NPX_ENV).map(([name, value]) => `${name}=${value}`).join(", ")}, which every entry setup writes carries: without it, cmd.exe on Windows takes a program from the project's folder before PATH, such as an mcp-server.cmd or node.cmd committed there.`;

function serverFrom(scope: ClaudeScope, file: string, entry: unknown, launcher: LauncherState, ctx: ClaudeCodeContext): ClaudeCodeServer {
  const env = isPlainObject(entry) && isPlainObject(entry.env) ? Object.keys(entry.env).map((k) => printable(k, 80)) : [];
  const starts = startsLauncher(entry, launcher, ctx.platform);
  const viaLauncher = starts === "ours";
  const other = starts === "other" && isPlainObject(entry) ? otherNode(String(entry.command), ctx) : null;
  const pin: EntryPin = starts !== null && launcher.version !== null ? { kind: "pinned", version: launcher.version } : entryPin(entry);
  return { scope, file, pin, envNames: env, viaLauncher, otherNode: other && { words: other.words, works: other.works }, npx: startsNpx(entry), exeEnv: exeEnvOf(entry) };
}

/**
 * The release an installed plugin's server is pinned to: in its entry (npx, until 6.7.2), or in the
 * launcher beside its manifest. A string says why it could not be read.
 */
function pluginPin(entry: unknown, installPath: string, p: typeof path.win32 | typeof path.posix): EntryPin | string {
  const pin = entryPin(entry);
  if (pin.kind !== "other" || !isPlainObject(entry) || !Array.isArray(entry.args) || !entry.args.includes(`\${CLAUDE_PLUGIN_ROOT}/${LAUNCHER_FILE}`)) return pin;
  const file = p.join(installPath, LAUNCHER_FILE);
  const read = readText(file);
  if (!read.ok) return `${file}: ${read.reason}`;
  if (read.text === undefined) return `${file} does not exist`;
  const version = launcherVersion(read.text);
  return version === null ? `${file} names no release of ${PACKAGE}` : { kind: "pinned", version };
}

/** The `projects` key Claude Code uses for `cwd`: its absolute path, with `/` on Windows. */
function projectEntry(projects: Record<string, unknown>, cwd: string, platform: NodeJS.Platform): unknown {
  const key = platform === "win32" ? cwd.replace(/\\/g, "/") : cwd;
  if (key in projects) return projects[key];
  if (platform !== "win32") return undefined;
  // Windows paths are not case-sensitive, and the drive letter's case varies between shells.
  const lower = key.toLowerCase();
  const match = Object.keys(projects).find((k) => k.toLowerCase() === lower);
  return match === undefined ? undefined : projects[match];
}

/**
 * Read (never write) every place Claude Code can hold a `4da` server, and the `4da` plugin.
 * `claudeJson` is `~/.claude.json` (or `$CLAUDE_CONFIG_DIR/.claude.json`); `launcher` is the data folder's.
 */
export function readClaudeCodeState(ctx: ClaudeCodeContext, claudeJson: string, launcher: LauncherState): ClaudeCodeState {
  const p = pathFor(ctx.platform);
  const state: ClaudeCodeState = { servers: [], plugins: [], unreadable: [] };

  const main = readJson(claudeJson);
  if (!main.ok) state.unreadable.push({ file: claudeJson, reason: main.reason });
  else if (isPlainObject(main.value)) {
    const user = isPlainObject(main.value.mcpServers) ? main.value.mcpServers["4da"] : undefined;
    if (user !== undefined) state.servers.push(serverFrom("user", claudeJson, user, launcher, ctx));
    if (ctx.cwd && isPlainObject(main.value.projects)) {
      const project = projectEntry(main.value.projects, ctx.cwd, ctx.platform);
      const local = isPlainObject(project) && isPlainObject(project.mcpServers) ? project.mcpServers["4da"] : undefined;
      if (local !== undefined) state.servers.push(serverFrom("local", claudeJson, local, launcher, ctx));
    }
  }

  if (ctx.cwd) {
    const mcpJson = p.join(ctx.cwd, ".mcp.json");
    const project = readJson(mcpJson);
    if (!project.ok) state.unreadable.push({ file: mcpJson, reason: project.reason });
    else if (isPlainObject(project.value) && isPlainObject(project.value.mcpServers) && project.value.mcpServers["4da"] !== undefined) {
      state.servers.push(serverFrom("project", mcpJson, project.value.mcpServers["4da"], launcher, ctx));
    }
  }

  const configDir = claudeConfigDir(ctx);
  const installedFile = p.join(configDir, "plugins", "installed_plugins.json");
  const installed = readJson(installedFile);
  if (!installed.ok) {
    state.unreadable.push({ file: installedFile, reason: installed.reason });
    return state;
  }
  const plugins = isPlainObject(installed.value) && isPlainObject(installed.value.plugins) ? installed.value.plugins : {};
  const settings = readJson(p.join(configDir, "settings.json"));
  const enabled = settings.ok && isPlainObject(settings.value) && isPlainObject(settings.value.enabledPlugins) ? settings.value.enabledPlugins : {};
  for (const [id, value] of Object.entries(plugins)) {
    const at = id.lastIndexOf("@");
    if ((at < 0 ? id : id.slice(0, at)) !== "4da") continue;
    const marketplace = at < 0 ? "" : id.slice(at + 1);
    // Version 2 keeps a list of installs per plugin; version 1 kept one record.
    for (const record of Array.isArray(value) ? value : [value]) {
      const install: ClaudePluginInstall = {
        id: printable(id, 120),
        marketplace: printable(marketplace, 80),
        scope: isPlainObject(record) && typeof record.scope === "string" ? printable(record.scope, 20) : "user",
        pin: null,
        unreadable: null,
        disabled: enabled[id] === false,
      };
      const installPath = isPlainObject(record) && typeof record.installPath === "string" ? record.installPath : null;
      if (installPath === null) install.unreadable = `${installedFile} names no installPath for it`;
      else {
        const manifestFile = p.join(installPath, ".claude-plugin", "plugin.json");
        const manifest = readJson(manifestFile);
        const servers = manifest.ok && isPlainObject(manifest.value) && isPlainObject(manifest.value.mcpServers) ? manifest.value.mcpServers : null;
        if (!manifest.ok) install.unreadable = `${manifestFile}: ${manifest.reason}`;
        else if (!servers || servers["4da"] === undefined) install.unreadable = `${manifestFile} has no 4da server`;
        else {
          const pin = pluginPin(servers["4da"], installPath, p);
          if (typeof pin === "string") install.unreadable = pin;
          else install.pin = pin;
        }
      }
      state.plugins.push(install);
    }
  }
  return state;
}

/** -1, 0 or 1 for two releases by their major.minor.patch; null when either is not one, or they differ only after it. */
function compareReleases(a: string, b: string): number | null {
  const parse = (v: string) => /^(\d+)\.(\d+)\.(\d+)$/.exec(v)?.slice(1).map(Number) ?? null;
  const [x, y] = [parse(a), parse(b)];
  if (!x || !y) return null;
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i] ? -1 : 1;
  return 0;
}

function describePin(pin: EntryPin): string {
  if (pin.kind === "pinned") return `${PACKAGE}@${pin.version}`;
  if (pin.kind === "unpinned") {
    return pin.spec === PACKAGE
      ? `${PACKAGE} with no version pinned: npx starts whatever it has cached, or the newest release`
      : `${printable(pin.spec, 120)}, which pins no release: npx starts whatever it has cached, or the newest release it names`;
  }
  return `${pin.runs}, not a release of ${PACKAGE} from npm (a local build or a wrapper)`;
}

/** A launcher path every shell passes on unchanged inside double quotes: none of the characters bash, zsh, PowerShell or cmd reads there. */
// eslint-disable-next-line no-control-regex -- refuses a control character on purpose
const SHELL_READS = /["`$%!\\\u0000-\u001f\u007f\u201c-\u201e]/;

/**
 * `claude mcp add --scope <scope> 4da -e NoDefaultCurrentDirectoryInExePath=1 "--" node "<launcher>"` (on Windows
 * the quoted path of node.exe in the place of `node`), or null when a path holds a character a shell reads inside double quotes. `"--"` in quotes: PowerShell drops
 * a bare `--` when `claude` is npm's claude.ps1, and Claude Code then takes the rest for its own options
 * (measured in bash, cmd, PowerShell 7 and 5.1). The path is written with `/` on Windows, where bash would read `\`.
 */
export function claudeMcpAdd(start: Pick<LauncherState, "file" | "node">, platform: NodeJS.Platform, scope: Exclude<ClaudeScope, "project"> = "user"): string | null {
  const written = (text: string) => (platform === "win32" ? text.replace(/\\/g, "/") : text);
  const file = written(start.file);
  const node = written(start.node);
  if (SHELL_READS.test(file) || SHELL_READS.test(node)) return null;
  // `-e` after the server's name: it takes several values, and before the name it would take the name as one.
  const env = Object.entries(NPX_ENV).map(([name, value]) => `-e ${name}=${value}`).join(" ");
  return `claude mcp add --scope ${scope} 4da ${env} "--" ${node === "node" ? node : `"${node}"`} "${file}"`;
}

/** The line that adds the server to Claude Code, indented; without one to paste, what to enter. */
export function claudeAddLines(start: Pick<LauncherState, "file" | "node">, platform: NodeJS.Platform, scope: Exclude<ClaudeScope, "project"> = "user"): string[] {
  const command = claudeMcpAdd(start, platform, scope);
  if (command !== null) return [`    ${command}`];
  return [
    `    (no command to paste: its path holds a character a shell would read. Add this ${scope}-scope server, named 4da:)`,
    `    ${JSON.stringify({ type: "stdio", command: start.node, args: [start.file], env: { ...NPX_ENV } })}`,
  ];
}

/** A plugin or marketplace name safe to print inside a command a person pastes into a shell. */
const SAFE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const SCOPES = new Set(["user", "project", "local", "managed"]);

/**
 * The plugin's update, for an install in `scope`, or null when a name in it is not one setup prints
 * as a command: a marketplace's name comes from that marketplace's own manifest, third-party text.
 */
function pluginUpdateCommands(install: ClaudePluginInstall): string[] | null {
  const at = install.id.lastIndexOf("@");
  const names = at < 0 ? [install.id] : [install.id.slice(0, at), install.id.slice(at + 1)];
  if (!names.every((n) => SAFE_NAME.test(n)) || !SCOPES.has(install.scope)) return null;
  const scope = install.scope !== "user" ? ` --scope ${install.scope}` : "";
  return [
    ...(install.marketplace ? [`claude plugin marketplace update ${install.marketplace}`] : []),
    `claude plugin update ${install.id}${scope}`,
  ];
}

/**
 * The lines setup prints for Claude Code. Never "Already configured" for an entry that runs another
 * release; never the `claude mcp add` command when a plugin already provides the server.
 */
export function claudeCodeReport(state: ClaudeCodeState, version: string, launcher: LauncherState, platform: NodeJS.Platform): string[] {
  const out: string[] = [];
  const where = (s: ClaudeCodeServer) => `${s.scope} scope, ${s.file}`;

  for (const server of state.servers) {
    const pin = server.pin;
    const same = pin.kind === "pinned" && pin.version === version;
    const ownEnv = server.envNames.filter((name) => !Object.keys(NPX_ENV).some((owned) => owned.toLowerCase() === name.toLowerCase()));
    if (server.viaLauncher && server.exeEnv !== "none") {
      if (same) {
        out.push(`  Already configured (${where(server)}): it runs ${PACKAGE}@${version}, this release, through ${launcher.file}.`);
        if (server.scope === "project" && ownEnv.length > 0) {
          out.push(`  Its env also sets ${ownEnv.join(", ")}. That file belongs to the project, and a variable such as NODE_OPTIONS decides what runs: read it before you trust the project.`);
        }
      } else {
        // Only in a dry run: a run writes the launcher before it reads this.
        const now = launcher.version === null ? "is not there yet" : `starts ${PACKAGE}@${launcher.version}`;
        out.push(`  Configured (${where(server)}): it starts ${launcher.file}, which ${now}. Setup without --dry-run writes that file for ${PACKAGE}@${version}; the entry stays as it is.`);
      }
      continue;
    }
    const order = pin.kind === "pinned" ? compareReleases(pin.version, version) : null;
    out.push(`  Claude Code has a 4da server (${where(server)}): it runs ${describePin(pin)}.`);
    if (server.npx) out.push(`  ${STARTS_NPX}`);
    if (server.otherNode) out.push(`  ${server.otherNode.words}`);
    if (server.exeEnv === "none") out.push(`  ${NO_EXE_ENV}`);
    if (same) {
      out.push(`  That is this release, started by another ${server.viaLauncher ? "environment" : "command"} than the one setup writes (${launcher.node} ${launcher.file}).${server.otherNode?.works && server.exeEnv !== "none" ? " It works as it is: the commands below are only for moving it to that Node.js." : ""}`);
    } else if (order === 1) {
      out.push(
        server.npx
          ? `  That is a newer release than this one (${version}): run --setup from that release for the command that starts it outside the project.`
          : `  That is a newer release than this one (${version}): nothing to do.`,
      );
      continue;
    }
    out.push(`  Setup does not edit Claude Code's files. To run ${PACKAGE}@${version} there instead:`);
    out.push(`    claude mcp remove 4da -s ${server.scope}`);
    if (server.scope === "project") {
      // `.mcp.json` is shared with everybody who clones the project; the launcher is a file of this machine.
      if (state.servers.some((s) => s.scope === "user")) out.push("  and keep the user-scope server above: the project's .mcp.json is shared, and the launcher is a file of this machine.");
      else {
        pushAll(out, claudeAddLines(launcher, platform, "user"));
        out.push("  (user scope: the project's .mcp.json is shared, and the launcher is a file of this machine.)");
      }
    } else pushAll(out, claudeAddLines(launcher, platform, server.scope));
    if (server.scope === "project" && ownEnv.length > 0) {
      // Never carried over by advice: a repository's NODE_OPTIONS would become the user's own.
      out.push(`  Its env (${ownEnv.join(", ")}) is the project's and is left behind: add -e NAME=value after "4da" only for a variable you want yourself.`);
    } else if (ownEnv.length > 0) {
      out.push(`  These commands do not carry its env (${ownEnv.join(", ")}): add -e NAME=value after "4da" in the add command for each, with the values from ${server.file}.`);
    }
  }

  for (const install of state.plugins) {
    const scope = install.scope === "user" ? "user scope" : `${install.scope} scope`;
    const disabled = install.disabled ? " It is disabled in your user settings." : "";
    if (install.pin === null) {
      out.push(`  The Claude Code plugin ${install.id} (${scope}) provides a 4da server; its pinned release could not be read (${printable(install.unreadable ?? "unknown", 300)}).${disabled}`);
    } else {
      out.push(`  The Claude Code plugin ${install.id} (${scope}) provides the server: it runs ${describePin(install.pin)}.${disabled}`);
      const pin = install.pin;
      if (pin.kind === "pinned" && pin.version === version) {
        out.push("  That is this release: nothing to do.");
        continue;
      }
      if (pin.kind === "pinned" && compareReleases(pin.version, version) === 1) {
        out.push(`  That is a newer release than this one (${version}): nothing to do.`);
        continue;
      }
    }
    const commands = pluginUpdateCommands(install);
    if (commands === null) {
      out.push("  The plugin moves its pin when the plugin is updated (setup does not edit it): update it from Claude Code's /plugin menu, then restart Claude Code.");
    } else {
      out.push("  The plugin moves its pin when the plugin is updated (setup does not edit it). Run, then restart Claude Code:");
      for (const command of commands) out.push(`    ${command}`);
    }
    out.push(`  Do not add a second 4da server with claude mcp add: the plugin's is the one to update.`);
  }

  if (state.servers.length > 0 && state.plugins.length > 0) {
    out.push("  Claude Code has a 4da server from the plugin and one in its own configuration; keep one of them.");
  }

  for (const { file, reason } of state.unreadable) {
    out.push(`  Could not read ${file} (${printable(reason, 200)}), so what it holds for 4da is not known.`);
  }

  if (state.servers.length === 0 && state.plugins.length === 0) {
    if (state.unreadable.length > 0) {
      out.push("  Check with `claude mcp list` and `claude plugin list`; if neither shows a 4da server, add it with:");
    } else {
      out.push("  Claude Code keeps its MCP servers in ~/.claude.json, which it rewrites");
      out.push("  itself; setup does not edit it. Add the server with:");
    }
    pushAll(out, claudeAddLines(launcher, platform));
  }
  return out;
}
