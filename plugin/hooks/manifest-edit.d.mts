// SPDX-License-Identifier: Apache-2.0
// Types for manifest-edit.mjs, so the tests that import it are type-checked.

export interface Install {
  ecosystem: "npm" | "crates.io" | "PyPI" | "Go";
  name: string;
  spec: string;
}

/** `readBudgetMs`: how long reading a call may take before it is held as not read in time (tests make it 0). */
export function respond(input: unknown, env?: Record<string, string | undefined>, now?: number, readBudgetMs?: number): string;
/** `depth`: the wrappers (a shell's `-c`, a runner) the command was found inside; 0 for a command line as typed. */
export function installsIn(command: string, dialect: "bash" | "powershell", depth?: number): Install[];
/** `redirects`, when given, collects the redirection targets (`write`: `>` or `>>`). */
export function simpleCommands(
  line: string,
  dialect: "bash" | "powershell",
  redirects?: Array<{ target: string; write: boolean }> | null,
  dropped?: Array<{ text: string; readings: string[][] }> | null,
  cap?: number,
): string[][] | null;
/** Whether a text holds, on one line, a package-manager word followed later by one of its verbs (round 8, R8-1). */
export function detectsInstall(text: string): boolean;
export function dataDir(env?: Record<string, string | undefined>, platform?: string, home?: string): string;
export function poetryToPep440(spec: string): string;
/** Whether the text after a requirement's specifier is `--hash` options and nothing else, read word by word (hook round of 2026-12-28). */
export function hashOptionsOnly(tail: string): boolean;
/** Round 14 (R1): the options each manager may carry beside a named package, each with its reason. */
export const NAMED_OPTIONS: Record<string, Array<[string, string]>>;
/** Round 14 (R7): the first pnpm-workspace.yaml line that is not plain YAML, or null. */
export function pnpmUnplainLine(text: string, flowPackages?: boolean): string | null;
/** Round 38 (B1): the hook's key and value view of a whole TOML text (null: held); `bom`: Cargo's reading of a byte order mark. */
export function tomlView(text: string, bom?: boolean): Record<string, unknown> | null;
/** Round 38 (B1): tomllib's reading of a TOML text as the hook ports it, or null when tomllib refuses it. */
export function tomlParsed(text: string, bom?: boolean): Record<string, unknown> | null;
/** Round 38 (B2): what the hook's line readers take a pnpm-workspace.yaml text to say (null: held; "unmodeled": a line it cannot place). */
export function pnpmPlainView(text: string, flowPackages?: boolean): Record<string, unknown> | "unmodeled" | null;
/** Round 38 (B2): a configuration file's keys as the hook reads them, or null when it does not read the text. */
export function configView(name: string, text: string): Record<string, string> | null;
/** Round 38 (B3): the dependency entries the hook reads in a whole package.json text, or null when it holds it. */
export function npmView(text: string): Array<{ section: string; name: string; raw: string }> | null;
/** Round 38 (B4): what the hook reads in a whole go.mod or go.work text, or null when it holds it. */
export function goView(text: string): { requires: Array<{ name: string; spec: string; kind: string }>; local: Array<{ name: string; version: string | null }>; runtime: string[]; unread: string[] } | null;
/** Round 39 (A4): go/version.Compare's sign for two go versions (no go prefix), or null when either does not parse. */
export function goVersionCompare(a: string, b: string): -1 | 0 | 1 | null;
/** Round 39 (A1): the [tool] namespaces the hook reads (their keys judged, inert or held). */
export const PY_RESOLVER_TOOLS: readonly string[];
/** Round 39 (A1): the [tool] namespaces of tools that never install, fetch or run anything an installer or build front end acts on. */
export const PY_INERT_TOOLS: readonly string[];
/** Round 39 (A1): the keys under a PY_INERT_TOOLS namespace whose value is a command or code its tool runs (held). */
export const PY_INERT_TOOL_RUN_KEYS: readonly string[];
/** Round 39 (Part B): the [project] keys read or inert; any other is held. */
export const PY_PROJECT_KEYS: readonly string[];
/** Round 39 (Part B): the [build-system] keys read or inert; any other is held. */
export const PY_BUILD_SYSTEM_KEYS: readonly string[];
/** Round 39 (Part B): the top-level keys of Cargo's manifest schema; any other is held. */
export const CARGO_TOP_KEYS: readonly string[];
/** Round 39 (Part B): the package.json scripts a manager runs at an install of the project (held). */
export const NPM_INSTALL_SCRIPTS: readonly string[];
/** Round 39 (Part B): the keys pnpm and Yarn read in a packageExtensions entry. */
export const PACKAGE_EXTENSION_KEYS: readonly string[];
/** Round 39 (Part B): the keys of an object workspaces field the managers read. */
export const NPM_WORKSPACES_KEYS: readonly string[];
/** Round 40 (F1): the key names a JavaScript reader may take as an object's prototype; one at any depth is held. */
export const PROTOTYPE_KEYS: readonly string[];
/** Round 40 (F1): the CONFIG_FILES names whose readers are JavaScript (and Bun's), checked for PROTOTYPE_KEYS. */
export const JS_READ_CONFIGS: readonly string[];
/** Round 40 (F3 a): each same-file mapping kind that makes a name the project's own: [manifest kind, mapping, test]. */
export const SAME_FILE_MAPPINGS: ReadonlyArray<readonly [string, string, string]>;
/** Round 40 (F5): the INERT_MANIFEST_KEYS entries that name member folders of a workspace (stated in the contract). */
export const INERT_MEMBER_KEYS: readonly string[];
/** Round 41 (F2): per promised manifest kind, the keys that name member folders of a workspace; they go ahead, the members' own manifests read by the tool as they stand (L1). */
export const MEMBER_FOLDER_KEYS: Readonly<Record<string, readonly string[]>>;
/** Round 41 (F1): the names [project] dynamic may hold freely; any other name added or removed, and a value that is not a list of strings, is held. */
export const PY_DYNAMIC_FREE_FIELDS: readonly string[];
/** Round 41c: per manifest kind, the sections where one declaration of a name can shadow another of the same file; a staying one is judged when an edit removes or changes the other. */
export const SHADOW_SECTIONS: Readonly<Record<string, readonly string[]>>;
/** Round 42 (F1): per manifest kind, the sections that map a name to a release (overrides, resolutions, replace, uv overrides and constraints); removing or changing one judges the name's staying declarations. */
export const MAPPING_SECTIONS: Readonly<Record<string, readonly string[]>>;
/** Round 40 (F3 b): the go.work and go.mod directives an edit may add but not remove or change (use, module). */
export const GO_MAPPING_DIRECTIVES: readonly string[];
/** THE CONTRACT's constants (a1125-w2-hook-contract.test.ts). */
export const MANAGERS: readonly string[];
export const VERBS: Readonly<Record<string, readonly string[]>>;
export const MANIFESTS: ReadonlySet<string>;
export const MANIFEST_NAME_RULES: ReadonlyArray<{ kind: string; name: RegExp; folder: RegExp | null }>;
export const UNREAD_MANIFESTS: readonly string[];
/** Round 36: the manifest kinds whose reading in an edit is promised (THE CONTRACT, WHAT IT IS). */
export const PROMISED_MANIFESTS: readonly string[];
/** Round 37: the go.mod and go.work directives that pick no release; any other unread directive an edit adds, changes or removes is held (round 40: module and use moved to GO_MAPPING_DIRECTIVES). */
export const GO_INERT_DIRECTIVES: readonly string[];
export const DATA_SPECS: Record<string, unknown>;
export const SINK_SPECS: Record<string, unknown>;
export const ADVICE_VERBS: ReadonlyMap<string, ReadonlySet<string>>;
export const LEDGER_WINDOW_MS: number;
export const LATEST_WINDOW_MS: number;
export const READ_BUDGET_MS: number;
export const WALL_LIMIT_MS: number;
export const WORKER_ABOVE_CHARS: number;
/** Round 44 (F2): the most digits of a whole number converted, and the deepest package.json read. */
export const MAX_NUMBER_DIGITS: number;
export const MAX_JSON_NESTING: number;
export const SELF_LIMIT_MS: number;
export const MAX_INPUT_CHARS: number;
export const MAX_PARSE_CHARS: number;
export const MAX_ACCOUNT_CHARS: number;
export const MAX_MANIFEST_BYTES: number;
export const MAX_LEDGER_BYTES: number;
export const PROJECT_DEPTH: number;
/** The manifest kind of a path, or null (THE CONTRACT, P1). */
export function manifestKind(filePath: string): string | null;
export const INERT_SETTING: RegExp;
/** Round 23 (V3): the first server version whose proceed and review answers the hook counts. */
export const MIN_VERDICT_SERVER: string;
/** Round 23 (W5): the longest piece of a call a denial repeats. */
export const CALL_PIECE_MAX: number;
/** Round 23 (V1): the characters cmd.exe treats specially in a .cmd or .bat program's arguments. */
export const CMD_SPECIAL: RegExp;
/** Round 23 (W3): the managers that read each kind of configuration a named rule sits in. */
export const CONFIG_READERS: Readonly<Record<string, readonly string[]>>;
/** What builds a command from other words (P1). */
export const BUILDS_COMMAND: RegExp;
/** Round 23 (W5): a piece of the call as a denial repeats it. */
export function callData(text: unknown): string;
/** Round 23 (V2): a path as Claude Code opens it, or null. */
export function windowsPath(path: string, base?: string | null): string | null;
/** Round 43 (S7): what Windows would reach if it opened `path`, from its text alone (null off Windows, and for a path on a local drive). */
export function pathNotOpened(path: string, platform?: string): "network" | "device" | null;
/** Off Windows, what an absolute path's text names that the hook does not open: /proc, /sys and /dev; on macOS /net and /Network in any letter case. */
export function posixNotOpened(path: string, platform?: string): "system" | "automount" | null;
/** Round 43 (S7): the most links the hook follows in one path (THE CONTRACT, P7). */
export const MAX_LINK_HOPS: number;
/** Round 23 (W4): whether a command's text names the data folder or ledger as a path segment. */
export function namesDataSegment(text: string, env: NodeJS.ProcessEnv): boolean;
/** Round 24 (Y1): the dependency value forms that name no registry release, with the managers that define each. */
export const OWN_SOURCE_FORMS: ReadonlyArray<readonly [string, string]>;
/** Round 24b: the prefixes after which the next word is started from PATH too (L2). */
export const PATH_LAUNCHERS: ReadonlySet<string>;
/** Round 25 (S6): the verbs that write a manager's own configuration. */
export const CONFIG_WRITE_VERBS: Readonly<Record<string, readonly string[]>>;
/** Round 25 (S6): the configuration keys whose write changes no release a manager resolves. */
export const INERT_CONFIG_KEYS: readonly string[];
/** Round 25 (S7): the verbs that fetch a named release to disk. */
export const FETCH_VERBS: Readonly<Record<string, readonly string[]>>;
/** Round 25 (S3): per manifest kind, the resolver settings that change no release resolved. */
export const INERT_MANIFEST_KEYS: Readonly<Record<string, readonly string[]>>;
/** Round 25 (S1): the requirements option lines that change no release resolved. */
export const REQUIREMENTS_INERT_OPTIONS: readonly string[];
/** Round 25 (S4): the keys a Cargo dependency entry may carry. */
export const CARGO_ENTRY_KEYS: ReadonlySet<string>;
/** Round 25 (S1): the bounds on following include and constraint lines. */
export const REQUIREMENTS_DEPTH: number;
export const REQUIREMENTS_FILES: number;
/** Round 25b: the package managers' configuration files the hook examines. */
export const CONFIG_FILES: ReadonlyArray<{ readonly name: string; readonly folder?: string; readonly format: string; readonly managers: string }>;
/** Round 25b: per configuration file, the keys whose change changes no release resolved. */
export const CONFIG_INERT_KEYS: Readonly<Record<string, readonly string[]>>;
/** Round 26 (R2): the forms in which a runner fetches a package it names, with the ecosystem. */
export const RUNNER_FETCH_FORMS: ReadonlyArray<readonly [string, string]>;
/** Round 27 (E1): each runner's options before the package it fetches, with their arity. */
export const RUNNER_OPTIONS: Readonly<Record<string, { readonly flags: readonly string[]; readonly values: readonly string[]; readonly fetch: readonly string[]; readonly source: readonly string[]; readonly held: readonly string[] }>>;
/** Round 27 (E4): each manager's global options before its sub-command, with their arity (npm reads NPM_OPTIONS). */
export const MANAGER_GLOBAL_OPTIONS: Readonly<Record<string, { readonly flags: readonly string[]; readonly values: readonly string[] }>>;
/** Round 27 (E5): the options that name a configuration source on a manager's command. */
export const CONFIG_SOURCE_OPTIONS: Readonly<Record<string, readonly string[]>>;
/** Round 27 (F7): the keys each tool reads in one of its index tables. */
export const INDEX_TABLE_KEYS: Readonly<Record<string, readonly string[]>>;
/** Round 27 (E4): npm option names (abbreviations read against them). */
export const NPM_OPTIONS: readonly string[];
/** Round 28 (F11): the JavaScript package managers an npm-family runner may run (their own command is read). */
export const JS_MANAGERS: ReadonlySet<string>;
/** Round 29 (H3): the pnpm-workspace.yaml settings that put no registry release in the lockfile. */
export const PNPM_INERT_KEYS: ReadonlySet<string>;
/** Round 31: the .npmrc credential keys, inert (they choose no registry). */
export const CREDENTIAL_KEYS: readonly string[];
/** The option tables the account reads each manager with (Round 32: none holds a CONFIG_SOURCE_OPTIONS entry). */
export const ACCOUNT_TABLES: Readonly<Record<string, ReadonlyMap<string, number>>>;
/** Round 32: the sub-command paths each manager reader reads ("*": every word after it). */
export const SUBCOMMAND_PATHS: Readonly<Record<string, Readonly<Record<string, readonly string[] | "*">>>>;
/** Round 32: the sub-commands that take no package changing what is installed, with their help line. */
export const NO_PACKAGE_SUBCOMMANDS: Readonly<Record<string, Readonly<Record<string, string>>>>;
/** Round 33: the sub-words under a SUBCOMMAND_PATHS entry that name no release ("manager path word"). */
export const PATH_NO_PACKAGE: ReadonlySet<string>;
