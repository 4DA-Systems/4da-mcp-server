// SPDX-License-Identifier: Apache-2.0
/**
 * Registry and index configuration the private-name rules read beyond the lockfiles
 * (private-packages.ts): what makes EVERY package of an ecosystem private for a project (a default
 * registry, index or proxy that is not public), and which single packages come from a private place
 * (a direct URL, a git or path source, a Cargo patch). Pre-publish audit of 5d709ff (R7): each layout
 * below sent a private name to OSV.dev, a public registry or HN.
 *
 * The policy is one for every ecosystem: a registry, index, proxy or mirror that is not public, and
 * that the package manager consults for any name, makes the project's packages of that ecosystem
 * private: never sent, reported as not checked. A server that only mirrors the public registry is
 * declared with FOURDA_PUBLIC_MIRRORS (hosts), and its packages are checked again.
 */

import * as os from "node:os";
import * as path from "node:path";

import { pipfileByLines } from "./line-readers.js";
import { pushAll } from "../array-utils.js";
import { configTextBound, MAX_CONFIG_CHAIN } from "./config-limits.js";
import { writtenLabel, type Located } from "./env-text.js";
import { iniEntries, tomlPaths, tomlStringValue, tomlValueStrings, type TomlPath } from "./registry-spellings.js";
import { tomlStringValues } from "./toml-strings.js";
import { readRuleFile } from "./text-file.js";
import { cargoMemberDirs, fromDriveFolder, WorkspaceMembersNotRead, type MemberHooks } from "./cargo-members.js";
import { pipOptionWords, stripPipComment } from "./requirements-lines.js";
import { npm10Reading, NPMRC_READERS, scopeRegistryPublic, YARNRC_READERS } from "./registry-env.js";
import {
  hostOf,
  isPublicCratesSource,
  isPublicExtraPypiIndex,
  isPublicGoProxy,
  isPublicPypiIndex,
  sourceLabel,
  tomlStrings,
} from "./private-hosts.js";
import { withoutEnd, withoutTail } from "../text-runs.js";

/** A registry, index or proxy that is not public, and the file or variable that names it. */
export interface PrivateSetting {
  url: string;
  from: string;
  /**
   * The setting is there and could not be read as a URL (a variable not set where this server
   * runs, a malformed value): `url` is then a label, never a host, and the setting fails closed
   * (audit 2026-12-20, L1).
   */
  unread?: true;
  /**
   * The host the setting names, when `url` is a label that shows less (a variable of this server's
   * environment that IS the setting shows its host only: review 5). Null for a setting a file wrote with
   * a `${NAME}` in it (`written`): the host such a variable forms is never shown or stored (env-text.ts).
   */
  host?: string | null;
  /**
   * `url` is the setting as its file writes it, a `${NAME}` in it not expanded, and `from` names the
   * variables: what the variables put there (the host among it) is known to the decision only. The reason
   * still names FOURDA_PUBLIC_MIRRORS: the user knows the host their variable holds (audit 2026-12-22, S4).
   */
  written?: true;
  /**
   * Found by the net under the precise readers (registry-spellings.ts): a registry-like setting in a
   * spelling that not every package manager reads as the registry, taken as one. Answers say the tool
   * MAY install from it.
   */
  maybe?: true;
  /**
   * What to do about it, when declaring a mirror (FOURDA_PUBLIC_MIRRORS) is not the fitting remedy: a setting in
   * a virtual environment outside the project, npm's own global file read under another manager (review 9, F6).
   */
  remedy?: string;
}

// ---------------------------------------------------------------------------------------------
// What an answer shows of a location: ONE place (review 8, B2)
// ---------------------------------------------------------------------------------------------

/** A local path or a `file:` URL: what an answer says in place of a location from the environment that has no host. */
const LOCAL_FROM_ENV = "a local folder or file";

/**
 * A value from a variable of this server's environment, as an answer may show it: its host only, the
 * variable named (review 5, the MAJOR). A value with no host is never shown: a local folder or file is
 * said as that (PIP_FIND_LINKS=<folder> answered "pip may install it from  (...)" with an empty place:
 * review 8), anything else as "a value that is no URL". Every value read from the environment goes
 * through this (PIP_CONSTRAINT and PIP_REQUIREMENT too: review 8, B2 showed them whole, userinfo included).
 */
export function envSetting(url: string, variable: string, setting?: string): PrivateSetting {
  const raw = url.trim();
  const host = /^file:/i.test(raw) ? null : hostOf(raw.replace(/^[a-z]+\+/i, ""));
  const shown = host ? host : /^file:/i.test(raw) || /^(?:\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(raw) ? LOCAL_FROM_ENV : "a value that is no URL";
  return { url: shown, from: `${setting ? `${setting}, ` : ""}${variable}, read from this server's environment`, host: host || null };
}

// envHostLabel ("a location a variable of this server's environment put into a file, shown by its scheme and host")
// was removed by the audit of 2026-12-22 (S4): the file chooses where the variable stands, so that host can be the
// variable's value. Such a location is an EnvExpanded (env-text.ts), shown as written (writtenLocationLabel).

/**
 * A location written in a file, as an answer may show it: a URL as sourceLabel shows it (no credentials,
 * query or fragment), a local path or `file:` URL as the local folder it names, as written (`--find-links
 * ./wheelhouse` was shown as file:///wheelhouse: review 8).
 */
export function fileLocationLabel(location: string): string {
  const raw = location.trim();
  const fileUrl = /^file:(.*)$/i.exec(raw);
  if (fileUrl) return `the local folder ${fileUrl[1].replace(/^\/\/(?=\/)/, "") || "."}`;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) || /^[a-z]+\+[a-z][a-z0-9+.-]*:\/\//i.test(raw)) return sourceLabel(raw);
  if (/^(?:\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(raw)) return `the local folder ${raw}`;
  return sourceLabel(raw);
}

/**
 * A location a file wrote with a `${NAME}` in it, as an answer may show it: AS WRITTEN (writtenLabel: no
 * credentials, query or fragment, bounded), a `file:` URL as the local folder it writes. Nothing of what the
 * variable holds, its host included: the file chooses where the variable stands (audit 2026-12-22, S4).
 */
export function writtenLocationLabel(written: string): string {
  const fileUrl = /^file:([\s\S]*)$/i.exec(written.trim());
  if (fileUrl) return `the local folder ${writtenLabel(fileUrl[1].replace(/^\/\/(?=\/)/, "")) || "."}`;
  return writtenLabel(written);
}

/** A location as an answer may show it: its own text as fileLocationLabel does, one read through a variable as written. */
export function locatedLabel(location: Located): string {
  return typeof location === "string" ? fileLocationLabel(location) : writtenLocationLabel(location.written);
}

/**
 * Well-known public mirrors of PyPI, crates.io and the Go module proxy, which serve only the public
 * registries: with one of them configured as the default index, names are checked as public. Each
 * was verified on 2026-11-27 to serve the public registry (PyPI: /simple/requests/ lists
 * requests-2.19.0; crates.io: the index's config.json; Go: golang.org/x/text/@v/list lists v0.3.0).
 * npm's registry.npmmirror.com is a public host already (private-hosts.ts).
 */
export const BUILTIN_PUBLIC_MIRRORS: readonly string[] = [
  "pypi.tuna.tsinghua.edu.cn",
  "mirrors.aliyun.com",
  "mirrors.cloud.tencent.com",
  "repo.huaweicloud.com",
  "pypi.mirrors.ustc.edu.cn",
  "mirrors.ustc.edu.cn",
  "rsproxy.cn",
  "mirrors.tuna.tsinghua.edu.cn",
  "goproxy.cn",
  "goproxy.io",
];

/** FOURDA_PUBLIC_MIRRORS: hosts (or URLs) the user declares mirror only the public registries, with the built-in ones. */
export function publicMirrorHosts(env: NodeJS.ProcessEnv): Set<string> {
  const out = new Set<string>(BUILTIN_PUBLIC_MIRRORS);
  for (const raw of (env.FOURDA_PUBLIC_MIRRORS ?? "").split(/[,\s]+/)) {
    const entry = raw.trim();
    if (!entry) continue;
    const host = /:\/\//.test(entry) ? hostOf(entry) : withoutTail(entry.toLowerCase(), /[:/]/g);
    if (host) out.add(host);
  }
  return out;
}

/** Whether `url` is on a host FOURDA_PUBLIC_MIRRORS declares a public mirror. */
export const declaredMirror = (url: string, mirrors: ReadonlySet<string>): boolean => {
  const host = hostOf(url);
  return host !== null && mirrors.has(host);
};

/** Environment variables whose names match, any case (npm and yarn read theirs case-insensitively). */
function envMatching(env: NodeJS.ProcessEnv, re: RegExp): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  // Only the matching variables are read: the rules record each variable they read (PrivatePackageRules.consulted).
  for (const key of Object.keys(env)) {
    if (!re.test(key)) continue;
    const value = env[key];
    if (value !== undefined) out.push([key, value]);
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// npm and yarn
// ---------------------------------------------------------------------------------------------

/**
 * A path-type npm setting as npm reads it (@npmcli/config parse-field.js): `${NAME}` expanded from the
 * environment, then a leading `~/` (Windows: `~\` too) under the home folder. Null when a variable in
 * it is not set here: which file npm reads is then not known (audit 2026-12-20, L1).
 */
export function npmPathSetting(value: string, env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): { path: string | null; unset: string[] } {
  const got = npmPathSettings(value, env, platform);
  return { path: got.paths?.[0] ?? null, unset: got.unset };
}

/**
 * Every home folder a package manager may read: HOME and USERPROFILE, both when they differ (on Windows
 * Yarn 1 and 4, pnpm and cargo read USERPROFILE, npm reads HOME: review 8, B6), else os.homedir().
 */
export function homeDirs(env: NodeJS.ProcessEnv): string[] {
  const set = [env.HOME, env.USERPROFILE].map((h) => h?.trim() ?? "").filter((h) => h !== "");
  return set.length > 0 ? [...new Set(set)] : [os.homedir()].filter(Boolean);
}

/** npmPathSetting, with `~/` taken under every home folder (homeDirs): each is a file npm may read. */
export function npmPathSettings(value: string, env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): { paths: string[] | null; unset: string[]; used: string[] } {
  const expanded = npm10Reading(value.trim(), env);
  if (expanded.value === null) return { paths: null, unset: expanded.unset, used: [] };
  const p = platform === "win32" ? path.win32 : path.posix;
  const homePattern = platform === "win32" ? /^~[/\\]/ : /^~\//;
  const rest = expanded.value.slice(2);
  // `used`: the variables the paths were read through. A caller that read `value` from a FILE names the file each
  // path leads to by the setting as written, never by the path (env-text.ts; audit 2026-12-22, S4).
  return { paths: homePattern.test(expanded.value) ? homeDirs(env).map((home) => p.resolve(home, rest)) : [expanded.value], unset: [], used: expanded.used ?? [] };
}

/**
 * npm's settings from the environment, as npm reads them: `npm_config_<key>` in any case, `_` in a
 * key read as `-`. `npm_config_@acme:registry=https://npm.acme.dev/` maps the scope (R7, 5).
 * `registry` is the value as written, judged by the caller (judgeRegistry), as every other default
 * registry is; a scope's value is judged here, every reading npm, pnpm and Bun make of it (L1). A path
 * setting (`userconfig`, `globalconfig`, `prefix`) is expanded as npm does (npmPathSetting); one with a
 * variable that is not set here is in `unreadPaths`, and the caller fails closed.
 */
export function npmEnvConfig(env: NodeJS.ProcessEnv): {
  userconfig: string | null;
  globalconfig: string | null;
  prefix: string | null;
  /** Every file each path setting may name (`~/` under every home), and npm_config_npm_globalconfig. */
  userconfigs: string[];
  globalconfigs: string[];
  prefixes: string[];
  registry: PrivateSetting | null;
  scopes: Array<{ scope: string; from: string }>;
  unreadPaths: Array<{ from: string; unset: string[] }>;
  /** The variables read here as a setting (the net over the environment leaves exactly these to this reader). */
  keys: string[];
} {
  const userconfigs: string[] = [];
  const globalconfigs: string[] = [];
  const prefixes: string[] = [];
  let registry: PrivateSetting | null = null;
  const scopes: Array<{ scope: string; from: string }> = [];
  const unreadPaths: Array<{ from: string; unset: string[] }> = [];
  const keys: string[] = [];
  const pathsOf = (key: string, value: string): string[] => {
    const got = npmPathSettings(value, env);
    if (got.paths === null) unreadPaths.push({ from: key, unset: got.unset });
    return got.paths ?? [];
  };
  for (const [key, value] of envMatching(env, /^npm_config_/i)) {
    const raw = key.slice("npm_config_".length);
    const name = raw.toLowerCase();
    const dashed = name.replace(/(?!^)_/g, "-");
    if (!value.trim()) continue;
    if (dashed === "userconfig") pushAll(userconfigs, pathsOf(key, value));
    // pnpm exports its OWN rc as npm_config_globalconfig and npm's global file as npm_config_npm_globalconfig:
    // both are read, and neither stands for npm's default global file (review 8, B3).
    else if (dashed === "globalconfig" || dashed === "npm-globalconfig") pushAll(globalconfigs, pathsOf(key, value));
    else if (dashed === "prefix") pushAll(prefixes, pathsOf(key, value));
    else if (dashed === "registry") {
      registry = { url: value.trim(), from: key };
      keys.push(key);
    } else {
      const m = /^(@[^:]+):registry$/.exec(name);
      if (m) keys.push(key);
      if (m && !scopeRegistryPublic(value, NPMRC_READERS, env)) {
        for (const scope of new Set([m[1], m[1].replace(/_/g, "-")])) scopes.push({ scope, from: key });
      }
      // What npm and pnpm hand to every script they run (lifecycle-scripts' and pnpm's own export of
      // their settings): each character of a key that is no letter or digit written `_`, so
      // `@jsr:registry` arrives as `npm_config__jsr_registry`. pnpm 10 has that setting by default
      // (JSR's npm registry), so every server started by a pnpm package script (`pnpm run`, `pnpm test`)
      // carries it (pnpm 10.34.6's `exec` and `dlx` do not export it: review 8). It is a SCOPE's registry, never the default one: the first version of the
      // net read it as the default and every npm package of every project was NOT CHECKED (1,452
      // tests failed under `pnpm test`, 2026-12-21). The scope's own `-`, `.` and `_` all arrive as `_`.
      const exported = npmExportedScope(name);
      if (exported) keys.push(key);
      if (exported && !scopeRegistryPublic(value, NPMRC_READERS, env)) {
        for (const scope of exported) scopes.push({ scope, from: key });
      }
    }
  }
  // npm takes PREFIX as it is (@npmcli/config loadGlobalPrefix): no variable, no `~`.
  if (env.PREFIX?.trim()) prefixes.push(env.PREFIX.trim());
  return { userconfig: userconfigs[0] ?? null, globalconfig: globalconfigs[0] ?? null, prefix: prefixes[0] ?? null, userconfigs, globalconfigs, prefixes, registry, scopes, unreadPaths, keys };
}

/**
 * The scopes a variable name that npm or pnpm EXPORTED for a scope's registry can stand for, or null
 * for any other name: `_jsr_registry` (after `npm_config_`) is `@jsr`; `_my_org_registry` is
 * `@my_org`, `@my-org` or `@my.org`, since each of those characters is exported as `_`. Past four
 * such characters only the three uniform spellings are named.
 */
export function npmExportedScope(name: string): string[] | null {
  const m = /^_([a-z0-9](?:[a-z0-9_]*[a-z0-9])?)_registry$/.exec(name.toLowerCase());
  if (!m) return null;
  const parts = m[1].split("_");
  if (parts.some((part) => part === "")) return [`@${m[1]}`];
  if (parts.length === 1) return [`@${parts[0]}`];
  const seps = ["_", "-", "."];
  if (parts.length > 5) return seps.map((sep) => `@${parts.join(sep)}`);
  let spellings = [parts[0]];
  for (const part of parts.slice(1)) spellings = spellings.flatMap((head) => seps.map((sep) => `${head}${sep}${part}`));
  return spellings.map((scope) => `@${scope}`);
}

/**
 * The global prefixes npm may use on this platform when none is set: Windows, the `%APPDATA%\npm` an
 * installed npm sets and node's own folder; elsewhere node's parent folder, and for a Homebrew node
 * (`<brew>/Cellar/node/<version>/bin/node`) the Homebrew prefix.
 */
function npmDefaultPrefixes(env: NodeJS.ProcessEnv, platform: NodeJS.Platform, execPath: string): string[] {
  const p = platform === "win32" ? path.win32 : path.posix;
  if (platform === "win32") return [...(env.APPDATA ? [p.join(env.APPDATA, "npm")] : []), p.dirname(execPath)];
  const brew = /^(.*)[/\\]Cellar[/\\]node(?:@[^/\\]+)?[/\\][^/\\]+[/\\]bin[/\\][^/\\]+$/.exec(execPath)?.[1];
  return [p.dirname(p.dirname(execPath)), ...(brew ? [brew] : [])];
}

/**
 * npm's builtin configuration files (`<npm>/npmrc`, beside npm's package.json), for every npm that may run
 * the install: the one shipped with this node (Windows `<node dir>\node_modules\npm`; POSIX
 * `<prefix>/lib/node_modules/npm`, nvm, fnm, Volta and distribution packages alike; Homebrew
 * `<cellar>/libexec/lib/node_modules/npm` and `<brew>/lib/node_modules/npm`; Debian's
 * `/usr/share/nodejs/npm`), one installed into a global prefix (`npm i -g npm`), and the npm that started
 * this server (`npm_execpath`, `NPM_CLI_JS`). The Node.js installer for Windows writes
 * `prefix=${APPDATA}\npm` there; Homebrew and distribution packages write their prefix, which moves the global
 * npmrc. npm 10.9.2 reads its registry= and its prefix=; neither was read (review 8, B4).
 */
export function npmBuiltinConfigFiles(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform, execPath = process.execPath): string[] {
  const p = platform === "win32" ? path.win32 : path.posix;
  const npmDirs: string[] = [];
  const nodeDir = p.dirname(execPath);
  if (platform === "win32") npmDirs.push(p.join(nodeDir, "node_modules", "npm"));
  else npmDirs.push(p.join(p.dirname(nodeDir), "lib", "node_modules", "npm"), p.join(p.dirname(nodeDir), "libexec", "lib", "node_modules", "npm"));
  if (platform === "linux") npmDirs.push("/usr/share/nodejs/npm");
  for (const prefix of npmDefaultPrefixes(env, platform, execPath)) npmDirs.push(platform === "win32" ? p.join(prefix, "node_modules", "npm") : p.join(prefix, "lib", "node_modules", "npm"));
  // The npm that runs this server's package script or npx: `<npm>/bin/npm-cli.js`.
  for (const cli of [env.npm_execpath, env.NPM_CLI_JS]) {
    if (cli && /[/\\]bin[/\\]np[mx]-cli\.js$/i.test(cli)) npmDirs.push(p.dirname(p.dirname(cli)));
  }
  return [...new Set(npmDirs.map((d) => p.join(d, "npmrc")))];
}

/**
 * npm's global configuration files, every one npm may read: `npm_config_globalconfig` and
 * `npm_config_npm_globalconfig` (pnpm sets the first to its OWN rc, so it is never the only one: review 8,
 * B3), `<prefix>/etc/npmrc` for `npm_config_prefix` / PREFIX, for the `prefix=` or `globalconfig=` of npm's
 * builtin config (npmBuiltinConfigFiles, read here; review 8, B4), and for every default prefix npm uses
 * on this platform. Reading a file npm would not read can only add a private setting.
 */
export function npmGlobalConfigFiles(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform, execPath = process.execPath): string[] {
  const conf = npmEnvConfig(env);
  const p = platform === "win32" ? path.win32 : path.posix;
  const files = [...conf.globalconfigs];
  const prefixes = [...conf.prefixes];
  for (const builtin of npmBuiltinConfigFiles(env, platform, execPath)) {
    const got = readRuleFile(builtin);
    if (got.state !== "read" || configTextBound(got.text)) continue;
    for (const e of iniEntries(got.text).entries) {
      if (e.section !== null || e.value === null || (e.key !== "prefix" && e.key !== "globalconfig")) continue;
      const named = npmPathSettings(e.value, env, platform).paths ?? [];
      if (e.key === "prefix") pushAll(prefixes, named);
      else pushAll(files, named);
    }
  }
  pushAll(prefixes, npmDefaultPrefixes(env, platform, execPath));
  pushAll(files, prefixes.map((prefix) => p.join(prefix, "etc", "npmrc")));
  return [...new Set(files)];
}

/**
 * The rc file names yarn reads in each folder: `YARN_RC_FILENAME` (any case), default `.yarnrc.yml`. Yarn
 * 4.9.1 joins the value to each folder, so `cfg/yarnrc.yml` is read under the project (review 8, B8): a
 * value with a slash is a path under each folder, and an absolute one is also read as it is (yarnRcAbsolute).
 */
export function yarnRcFilename(env: NodeJS.ProcessEnv): string {
  const set = envMatching(env, /^yarn_rc_filename$/i)[0]?.[1]?.trim();
  return set ? set.replace(/^[/\\]+/, "") || ".yarnrc.yml" : ".yarnrc.yml";
}

/** An absolute `YARN_RC_FILENAME`, read as it is (as well as under each folder), or null. */
export function yarnRcAbsolute(env: NodeJS.ProcessEnv): string | null {
  const set = envMatching(env, /^yarn_rc_filename$/i)[0]?.[1]?.trim();
  return set && path.isAbsolute(set) ? set : null;
}

/** A `.yarnrc.yml`'s top-level `npmRegistryServer` (yarn's default registry), or null. */
export function yarnrcRegistry(content: string): string | null {
  // By position: the key, a colon, then the value up to a `#` comment.
  for (const raw of content.split(/\r?\n/)) {
    if (!raw.startsWith("npmRegistryServer")) continue;
    const rest = raw.slice("npmRegistryServer".length).trimStart();
    if (!rest.startsWith(":")) continue;
    const comment = rest.indexOf("#");
    const value = (comment >= 0 ? rest.slice(1, comment) : rest.slice(1)).trim();
    if (value) return value.replace(/^["']|["']$/g, "");
  }
  return null;
}

/**
 * A `YARN_*` variable's setting as Yarn 2+ names it (Configuration: the name lower-cased, `yarn_` taken
 * off, then camel-cased at every run of `-`, `_`, `.` and spaces), or null for no YARN_ variable:
 * YARN_NPM_REGISTRY_SERVER, YARN_NPM-REGISTRY-SERVER, YARN_NPM__REGISTRY__SERVER and YARN_NPM.REGISTRY.SERVER
 * are all `npmRegistryServer` (Yarn 4.9.1 installed from each: review 8, B8).
 */
export function yarnSettingName(key: string): string | null {
  const lower = key.toLowerCase();
  if (!lower.startsWith("yarn_")) return null;
  const words = lower.slice(5).split(/[-_. ]+/).filter(Boolean);
  if (words.length === 0) return null;
  return words[0] + words.slice(1).map((w) => w[0].toUpperCase() + w.slice(1)).join("");
}

/**
 * yarn's settings from the environment: `npmRegistryServer` (Yarn 2+) and `registry` (Yarn 1, which reads
 * any `YARN_*` variable, any case, as its setting: review 5, B1) in every spelling Yarn reads
 * (yarnSettingName), each the value as written, judged by the caller; and `npmScopes` as YAML flow or JSON,
 * each scope's server judged as Yarn reads it. `keys`: the variables read here, which the net over the
 * environment leaves to this reader (and no others: a spelling the net skipped as read here, and this reader
 * did not read, was read by nobody).
 */
export function yarnEnvConfig(env: NodeJS.ProcessEnv, parseFlowMap: (text: string) => unknown): { registry: PrivateSetting | null; registries: PrivateSetting[]; scopes: Array<{ scope: string; from: string }>; keys: string[] } {
  let registry: PrivateSetting | null = null;
  const registries: PrivateSetting[] = [];
  const scopes: Array<{ scope: string; from: string }> = [];
  const keys: string[] = [];
  const named = (want: string) => envMatching(env, /^yarn_/i).filter(([key]) => yarnSettingName(key) === want);
  for (const [key, value] of [...named("npmRegistryServer"), ...named("registry")]) {
    keys.push(key);
    if (!value.trim()) continue;
    registries.push({ url: value.trim(), from: key });
    registry ??= { url: value.trim(), from: key };
  }
  for (const [key, value] of named("npmScopes")) {
    keys.push(key);
    const parsed = parseFlowMap(value.trim()) as Record<string, unknown> | null;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) continue;
    for (const [scope, conf] of Object.entries(parsed)) {
      const server = conf && typeof conf === "object" ? (conf as Record<string, unknown>).npmRegistryServer : undefined;
      if (typeof server === "string" && server && !scopeRegistryPublic(server, YARNRC_READERS, env)) scopes.push({ scope: `@${scope.replace(/^@/, "").toLowerCase()}`, from: key });
    }
  }
  return { registry, registries, scopes, keys };
}

// ---------------------------------------------------------------------------------------------
// pip's options
// ---------------------------------------------------------------------------------------------

/**
 * The long options pip reads in a requirements file (pip/_internal/req/req_file.py: SUPPORTED_OPTIONS
 * and SUPPORTED_OPTIONS_REQ). optparse accepts any unambiguous prefix of one: `--index` is
 * `--index-url`, `--extra-index` is `--extra-index-url`, `--find` is `--find-links`. Only the full
 * spellings were read, and `--index https://pypi.acme.dev/simple` sent every pin to OSV.dev (R8, B4).
 */
const PIP_LONG_OPTIONS = [
  "index-url", "pypi-url", "extra-index-url", "no-index", "constraint", "requirement", "editable", "find-links",
  "no-binary", "only-binary", "prefer-binary", "require-hashes", "pre", "trusted-host", "use-feature",
  "global-option", "config-settings", "hash",
];
/** Long options whose value is the next token when not given with `=`. */
const PIP_VALUE_OPTIONS = new Set(["index-url", "extra-index-url", "constraint", "requirement", "editable", "find-links", "no-binary", "only-binary", "trusted-host", "use-feature", "global-option", "config-settings", "hash"]);
/** Short options and the long option each is. */
const PIP_SHORT_OPTIONS: Record<string, string> = { i: "index-url", f: "find-links", r: "requirement", c: "constraint", e: "editable" };
/**
 * Aliases: `--pypi-url` is a second long name of `--index-url` (pip/_internal/cli/cmdoptions.py: "-i",
 * "--index-url", "--pypi-url"), so its prefixes (`--py`...), PIP_PYPI_URL and a pip.ini `pypi-url` set the
 * index too. It was not read, and `--pypi-url <private>` sent every pin to OSV.dev (review 5, B6).
 */
const PIP_ALIASES: Record<string, string> = { "pypi-url": "index-url" };

/** The pip long option `name` names (exactly, or as optparse's unambiguous prefix), or null. */
export function resolvePipOption(name: string): string | null {
  const key = name.toLowerCase().replaceAll("_", "-");
  if (!key) return null;
  if (PIP_LONG_OPTIONS.includes(key)) return PIP_ALIASES[key] ?? key;
  const hits = PIP_LONG_OPTIONS.filter((o) => o.startsWith(key));
  return hits.length === 1 ? (PIP_ALIASES[hits[0]] ?? hits[0]) : null;
}

/**
 * The options on one logical requirements line, as pip reads them: options start at the first word
 * that starts with `-` and are split as shlex splits them (break_args_options, so `-r "base reqs.txt"`
 * names one file: review 5), then as optparse reads them: `--name value`, `--name=value`, an unambiguous
 * prefix of a long option, `-x value` and the attached `-xvalue` (`-ihttps://...`, `-f./wheels`,
 * `-rbase.txt`).
 */
export function pipLineOptions(line: string): Array<{ option: string; value: string | null }> {
  const tokens = pipOptionWords(stripPipComment(line));
  const out: Array<{ option: string; value: string | null }> = [];
  const clean = (v: string | undefined) => (v === undefined ? null : v.replace(/^["']|["']$/g, "") || null);
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t.startsWith("--")) {
      const eq = t.indexOf("=");
      const option = resolvePipOption(eq >= 0 ? t.slice(2, eq) : t.slice(2));
      if (!option) continue;
      if (!PIP_VALUE_OPTIONS.has(option)) out.push({ option, value: null });
      else out.push({ option, value: clean(eq >= 0 ? t.slice(eq + 1) : tokens[++i]) });
    } else if (/^-[A-Za-z]/.test(t)) {
      const option = PIP_SHORT_OPTIONS[t[1]];
      if (!option) continue;
      const attached = t.slice(2).replace(/^=/, "");
      out.push({ option, value: clean(attached || tokens[++i]) });
    }
  }
  return out;
}

/**
 * Whether a `--find-links` location is public: pypi.org's files or a well-known public wheel index.
 * A local directory or any other host serves packages pip may take instead of pypi.org's, so it is
 * judged like a private extra index (R8, B4).
 */
export const isPublicFindLinks = (location: string): boolean => /^https?:\/\//i.test(location.trim()) && isPublicExtraPypiIndex(location.trim());

/** A pip boolean switch that is on: anything but pip's false words (strtobool) and nothing. */
export const pipSwitchOn = (value: string | undefined): boolean => !/^(?:|0|n|no|f|false|off)$/i.test(value?.trim() ?? "");

/** The label of pip's `no-index`: pip consults no index, so every name comes from a find-links location (as uv's). */
export const PIP_NO_INDEX_LABEL = "find-links locations only (no-index)";

/**
 * pip's index settings from the environment: `PIP_<OPTION>` for index-url (and its alias pypi-url),
 * extra-index-url and find-links, any case, the option named as pip spells it or by an unambiguous
 * prefix (PIP_INDEX_URL, PIP_PYPI_URL, PIP_INDEX, PIP_EXTRA_INDEX, PIP_FIND_LINKS); PIP_NO_INDEX; and the
 * files PIP_CONSTRAINT and PIP_REQUIREMENT name, whose index options pip reads (review 5, B9). Values are
 * whitespace-separated lists.
 */
export function pipEnvIndexes(env: NodeJS.ProcessEnv): { index: PrivateSetting[]; extra: PrivateSetting[]; files: Array<{ file: string; from: string; env?: true }> } {
  const index: PrivateSetting[] = [];
  const extra: PrivateSetting[] = [];
  const files: Array<{ file: string; from: string; env?: true }> = [];
  for (const [key, value] of envMatching(env, /^pip_/i)) {
    const option = resolvePipOption(key.slice(4));
    const values = value.split(/\s+/).filter(Boolean);
    if (option === "index-url" && values[0]) index.push({ url: values[0], from: key });
    else if (option === "extra-index-url") pushAll(extra, values.map((url) => ({ url, from: key })));
    else if (option === "find-links") pushAll(extra, values.filter((v) => !isPublicFindLinks(v)).map((v) => ({ url: findLinksLabel(v), from: key })));
    else if (option === "no-index" && pipSwitchOn(value)) index.push({ url: PIP_NO_INDEX_LABEL, from: key });
    // The file's value is never shown (envSetting): `from` names the variable only (review 8, B2).
    else if (option === "constraint" || option === "requirement") pushAll(files, values.map((file) => ({ file, from: key, env: true as const })));
  }
  return { index, extra, files };
}

/**
 * A find-links location as an index URL: a URL as it is, a local directory as `file:` and the path as
 * written (never public; fileLocationLabel shows it as the folder it names).
 */
export const findLinksLabel = (location: string): string => (/^[a-z][a-z0-9+.-]*:\/\//i.test(location.trim()) ? location.trim() : `file:${location.trim()}`);

// ---------------------------------------------------------------------------------------------
// Pipfile (pipenv)
// ---------------------------------------------------------------------------------------------

// ---------------------------------------------------------------------------------------------
// TOML configuration (pyproject.toml, uv.toml, Pipfile, .cargo/config.toml): read through the one TOML
// path reader (registry-spellings.ts tomlPaths), with a net under each reader (review 8, B5)
// ---------------------------------------------------------------------------------------------

/** A key segment as matched here: lower case, `_` as `-` (reading a spelling the tool does not read can only add a private setting). */
const keyNorm = (segment: string): string => segment.toLowerCase().replaceAll("_", "-");
/** An array element's segment (`[0]`). */
const isElement = (segment: string): boolean => /^\[\d+\]$/.test(segment);
/** A value that is a URL (a scheme and `://`). */
const isUrlText = (value: string): boolean => /^[a-z][a-z0-9+.-]*:\/\//i.test(value.trim());
/** A value that is a local path or a `file:` URL (`./wheels`, `/srv/w`, `~/w`, `C:\w`, `\\host\w`). */
const isLocalText = (value: string): boolean => /^(?:file:|\.{1,2}[\\/]|[\\/~]|[A-Za-z]:[\\/])/.test(value.trim());

/**
 * Whether a TOML key path names a location an install may come from, for the net: its last segment names an
 * index or a registry (`index-url`, `extra-index-url`, `default-index`, `registry`, `PIP_INDEX_URL`) or
 * find-links, or it is a `url` under an index, a registry or a source. A publish or upload target is not one.
 */
function locationPath(path: readonly string[]): { location: boolean; links: boolean } {
  const segs = path.filter((s) => !isElement(s)).map(keyNorm);
  const leaf = segs[segs.length - 1] ?? "";
  if (segs.some((s) => s.includes("publish") || s.includes("upload"))) return { location: false, links: false };
  const links = leaf.includes("find-links");
  const named = /index|registr/.test(leaf);
  const underOne = leaf === "url" && segs.slice(0, -1).some((s) => /index|registr|source/.test(s));
  return { location: links || named || underOne, links };
}

/** One TOML net hit: a location a setting the precise reader did not take names. */
export interface TomlNetHit {
  /** The location as written (a URL), or a local folder's find-links label (findLinksLabel). */
  url: string;
  /** The key path as written. */
  setting: string;
}

/**
 * The net under a TOML reader: every path it did not take (`handled`) whose key names a location
 * (locationPath), outside `skip`, with a value that names a URL that `servesPublic` does not accept, or (a
 * find-links key) a local folder. A bare name (`index = "pytorch"`, a reference to a named index) is no location.
 */
function tomlNet(paths: readonly TomlPath[], handled: ReadonlySet<TomlPath>, servesPublic: (url: string) => boolean, skip: (segs: string[]) => boolean): TomlNetHit[] {
  const out: TomlNetHit[] = [];
  for (const p of paths) {
    if (handled.has(p) || skip(p.path.map(keyNorm))) continue;
    const { location, links } = locationPath(p.path);
    if (!location) continue;
    // An environment variable lists its indexes in one string (`PIP_EXTRA_INDEX_URL = "<url> <url>"`), and uv names one
    // `name=<url>`: each URL is judged by itself (fifth review of the readers, X1).
    for (const value of tomlValueStrings(p.value).flatMap((x) => x.trim().split(/[\s,;]+(?=(?:[\w.-]+=)?[a-z][a-z0-9+.-]*:\/\/)/i))) {
      const v = value.trim().replace(/^[\w.-]+=(?=[a-z][a-z0-9+.-]*:\/\/)/i, "");
      if (isUrlText(v) && !/^file:/i.test(v)) {
        if (!servesPublic(v)) out.push({ url: v, setting: p.path.join(".") });
      } else if (links && isLocalText(v)) out.push({ url: findLinksLabel(v), setting: p.path.join(".") });
    }
  }
  return out;
}

/**
 * A Pipfile's `[[source]]` indexes that are not public, and the packages it declares. pipenv resolves
 * every package against its sources (the first is the default), so a source that is not public makes
 * each package the Pipfile declares private, except one pinned to a public source by `index = "..."`.
 * A Pipfile with a private source and no Pipfile.lock sent its packages to OSV.dev and pypi.org (R8, B4).
 * Read through the TOML path reader (an inline `source = [{ ... }]` and dotted keys included: review 8, B5);
 * `net`: any other location setting that is not public; `unread`: the file was not read whole.
 */
export function pipfilePrivate(content: string): { indexes: string[]; names: string[]; declared: string[]; net: TomlNetHit[]; unread: string | null } {
  const { paths, unread } = tomlPaths(content, "python");
  if (unread) return { indexes: [], names: [], declared: [], net: [], unread };
  const sources = new Map<string, { name: string | null; url: string | null }>();
  const declared = new Map<string, string | null>();
  const handled = new Set<TomlPath>();
  const notPackages = new Set(["source", "requires", "pipenv", "scripts"]);
  for (const p of paths) {
    const s = p.path.map(keyNorm);
    if (s[0] === "source" && (s.length === 1 || (s.length === 3 && isElement(s[1])))) {
      handled.add(p);
      if (s.length === 1) continue;
      const block = sources.get(s[1]) ?? { name: null, url: null };
      sources.set(s[1], block);
      if (s[2] === "name") block.name = tomlStringValue(p.value, true);
      if (s[2] === "url") block.url = tomlStringValue(p.value, true);
      continue;
    }
    // [packages], [dev-packages] and pipenv's other package categories: a name, and `index = "<source name>"`.
    if (s.length >= 2 && !notPackages.has(s[0])) {
      handled.add(p);
      const name = p.path[1];
      if (!declared.has(name)) declared.set(name, null);
      if (s.length === 3 && s[2] === "index") declared.set(name, tomlStringValue(p.value, true));
    }
  }
  const list = [...sources.values()];
  const own = list.filter((s, i) => s.url && !(i === 0 ? isPublicPypiIndex(s.url) : isPublicExtraPypiIndex(s.url))).map((s) => s.url as string);
  // What 6.7.2 withheld by its lines stays withheld (line-readers.ts): `zq.billing = "*"` and `[pack.ages]` are TOML, and name another package by their paths.
  const kept = pipfileByLines(content);
  const indexes = own.length > 0 ? own : kept.indexes;
  const net = tomlNet(paths, handled, isPublicExtraPypiIndex, () => false);
  if (indexes.length === 0 && net.length === 0) return { indexes, names: [], declared: [...declared.keys()], net, unread: null };
  const publicSource = new Set(list.filter((s) => s.name && s.url && isPublicPypiIndex(s.url)).map((s) => s.name as string));
  return { indexes, names: [...new Set([...[...declared].filter(([, index]) => !(index && publicSource.has(index))).map(([name]) => name), ...kept.names])], declared: [...declared.keys()], net, unread: null };
}

// ---------------------------------------------------------------------------------------------
// Python: uv, Poetry, PDM
// ---------------------------------------------------------------------------------------------

/**
 * uv's user- and system-level configuration files, every one any uv on any platform reads, plus
 * UV_CONFIG_FILE. UV_NO_CONFIG (uv's own switch) skips the discovered ones.
 */
export function uvConfigFiles(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): string[] {
  const files: string[] = [];
  if (env.UV_CONFIG_FILE?.trim()) files.push(env.UV_CONFIG_FILE.trim());
  if (env.UV_NO_CONFIG && env.UV_NO_CONFIG !== "0" && env.UV_NO_CONFIG.toLowerCase() !== "false") return files;
  const win = platform === "win32";
  const p = win ? path.win32 : path.posix;
  if (env.XDG_CONFIG_HOME) files.push(p.join(env.XDG_CONFIG_HOME, "uv", "uv.toml"));
  // Every home folder (HOME and USERPROFILE, when they differ: review 8, B6).
  for (const home of homeDirs(env)) files.push(p.join(home, ".config", "uv", "uv.toml"));
  if (win && env.APPDATA) files.push(p.join(env.APPDATA, "uv", "uv.toml"));
  for (const dir of (env.XDG_CONFIG_DIRS || (win ? "" : "/etc/xdg")).split(win ? ";" : ":").filter(Boolean)) files.push(p.join(dir, "uv", "uv.toml"));
  if (!win) files.push("/etc/uv/uv.toml");
  if (win) files.push(p.join(env.ProgramData || env.PROGRAMDATA || env.ALLUSERSPROFILE || "C:\\ProgramData", "uv", "uv.toml"));
  return [...new Set(files)];
}

/** Every index a uv setting lists: `UV_INDEX="acme=https://x https://y"`. */
const uvIndexList = (value: string): string[] =>
  value
    .split(/\s+/)
    .filter(Boolean)
    .map((entry) => entry.replace(/^[A-Za-z0-9_.-]+=(?=[a-z][a-z0-9+.-]*:)/i, ""));

/**
 * The label of a uv `no-index` setting: uv consults no index at all, so every name comes from a
 * find-links location or a local source, never pypi.org (pre-publish round 10, W12).
 */
export const UV_NO_INDEX_LABEL = "find-links locations and local sources only";

/** A uv boolean switch that is on (`1`, `true`, `yes`, `on`), as uv reads its environment. */
const uvSwitchOn = (value: string | undefined): boolean => /^(?:1|true|yes|on|y|t)$/i.test(value?.trim() ?? "");

/**
 * The label of a PDM source the project names and gives no url: PDM takes the url from its own configuration (`pdm
 * config`, pdm.toml), which is not read here. PDM 2.30.0 refuses a variable in a project's source url and says to write
 * the source this way (conformance check of 2026-12-27: its packages were sent, in 6.7.2 too).
 */
export const PDM_NO_URL_LABEL = "a PDM source whose url is set outside the project";

/** One index setting of a pyproject.toml or uv.toml that is not public. */
export interface PythonTomlSetting {
  /** The index or find-links location as written (a local folder as findLinksLabel gives it), or UV_NO_INDEX_LABEL. */
  url: string;
  /** `find-links` / `no-index` (named in the reason), null for an index; for a net hit, the key path. */
  setting: string | null;
  /** Found by the net: a setting this reader does not read the way uv, Poetry and PDM do. */
  maybe?: true;
}

/**
 * Per-package sources (uv `[tool.uv.sources]`, Poetry and PEP 621 dependency tables): manifestPrivateSources reads those; the net leaves them.
 * And the tables of links a project shows on its page, whose keys are labels a person chose (`[project.urls]` with the
 * whole `[project]` table; Poetry's and flit's own): a label "Bug Index" or "Container Registry" names no index, and
 * under `[tool.poetry.urls]` it withheld every PyPI package of the project (the lead's probe, 2026-12-29; the net is
 * new in 6.7.3).
 */
const PER_PACKAGE = (s: string[]): boolean =>
  (s[0] === "tool" && s[1] === "poetry" && s[2] === "urls") ||
  (s[0] === "tool" && s[1] === "flit" && s[2] === "metadata" && s[3] === "urls") ||
  (s[0] === "tool" && s[1] === "uv" && s[2] === "sources") ||
  (s[0] === "tool" && s[1] === "poetry" && (s[2] === "dependencies" || s[2] === "dev-dependencies" || (s[2] === "group" && s[4] === "dependencies"))) ||
  (s[0] === "tool" && s[1] === "pdm" && s[2] === "dev-dependencies") ||
  s[0] === "project" ||
  s[0] === "dependency-groups" ||
  s[0] === "build-system";

/** No setting read below is deeper than five parts; a header split whole for each key under it took 25 s of a hostile file. */
const SETTING_DEPTH = 8;

/**
 * Every index uv, Poetry or PDM would consult for ANY name that is not public, in a pyproject.toml or a
 * uv.toml: a default or replacing index that is not pypi.org (`index-url`, a `[[tool.uv.index]]` with
 * `default = true`, a Poetry or PDM source), an added one that is neither pypi.org nor a public wheel index
 * (`extra-index-url`, any other `index` entry), a find-links location that is not public, and `no-index`.
 * A PDM source is added beside pypi.org unless its name is `pypi`, and one with a name and no url is not public
 * (PDM_NO_URL_LABEL). An index or source marked `explicit` serves only the packages pinned to it (pyprojectManifestPrivate).
 *
 * Read through the TOML path reader, so every TOML spelling uv 0.6.8 read is read: `tool.uv.index-url` at the
 * root, `[tool]` / `uv.index-url`, `[tool.uv]` / `pip.index-url`, uv.toml `pip.index-url`, `source = [{ ... }]`,
 * quoted keys with escapes (review 8, B5: each sent every name of the project to OSV.dev and pypi.org). Under
 * it the net: any other key path that names an index, a registry, find-links, or a `url` under one, whose value
 * is a URL that is not a public index (or a local folder, for find-links) is a hit (`maybe`): pixi's and
 * pip-tools' `index-url`, rye's sources, a `PIP_INDEX_URL` in an environment table. `unread`: the file was not
 * read whole (a bound, a value never closed), and the caller fails closed.
 */
export function pythonTomlSettings(content: string, kind: "pyproject" | "uv.toml"): { settings: PythonTomlSetting[]; unread: string | null } {
  const { paths, unread } = tomlPaths(content, "python");
  if (unread) return { settings: [], unread };
  const out: PythonTomlSetting[] = [];
  const handled = new Set<TomlPath>();
  const judge = (url: string, replaces: boolean) => {
    if (replaces ? !isPublicPypiIndex(url) : !isPublicExtraPypiIndex(url)) out.push({ url, setting: null });
  };
  type Block = { kind: "uv" | "poetry" | "pdm"; url: string | null; explicit: boolean; isDefault: boolean };
  const blocks = new Map<string, Block>();
  const block = (key: string, kind: Block["kind"]): Block => {
    const got = blocks.get(key) ?? { kind, url: null, explicit: false, isDefault: kind === "poetry" };
    blocks.set(key, got);
    return got;
  };
  const isTrue = (value: string) => value.trim().startsWith("true");
  for (const p of paths) {
    // A quoted `["tool.uv"]` or `[tool."uv.pip"]` is no table of uv's, but one slip away from it, and 6.7.2 took it for one.
    const s = p.path.slice(0, SETTING_DEPTH).flatMap((segment) => (isElement(segment) ? [segment] : segment.split(".", SETTING_DEPTH))).slice(0, SETTING_DEPTH).map(keyNorm);
    // uv: [tool.uv] in pyproject.toml, the root of uv.toml; `[pip]` / `[tool.uv.pip]` under either.
    const uvAt = kind === "uv.toml" ? 0 : s[0] === "tool" && s[1] === "uv" ? 2 : -1;
    if (uvAt >= 0) {
      const rest = s.slice(uvAt);
      const key = rest[0] === "pip" && rest.length >= 2 ? rest.slice(1) : rest;
      if (key.length === 1 && (key[0] === "index-url" || key[0] === "extra-index-url")) {
        handled.add(p);
        for (const url of tomlValueStrings(p.value)) judge(url, key[0] === "index-url");
        continue;
      }
      if (key.length === 1 && key[0] === "find-links") {
        handled.add(p);
        pushAll(out, tomlValueStrings(p.value).filter((v) => v.trim() && !isPublicFindLinks(v)).map((v) => ({ url: findLinksLabel(v), setting: "find-links" })));
        continue;
      }
      if (key.length === 1 && key[0] === "no-index") {
        handled.add(p);
        if (isTrue(p.value)) out.push({ url: UV_NO_INDEX_LABEL, setting: "no-index" });
        continue;
      }
      // `[[tool.uv.index]]` and `index = [{ ... }]`: each entry's url, explicit and default.
      if (rest[0] === "index" && (rest.length === 1 || isElement(rest[1]))) {
        handled.add(p);
        if (rest.length !== 3) continue;
        const b = block(`uv|${rest[1]}`, "uv");
        if (rest[2] === "url") b.url = tomlStringValue(p.value, true);
        if (rest[2] === "explicit") b.explicit = isTrue(p.value);
        if (rest[2] === "default") b.isDefault = isTrue(p.value);
        continue;
      }
    }
    // Poetry's and PDM's sources: `[[tool.poetry.source]]`, `source = [{ ... }]`.
    if (kind === "pyproject" && s[0] === "tool" && (s[1] === "poetry" || s[1] === "pdm") && s[2] === "source" && (s.length === 3 || isElement(s[3]))) {
      handled.add(p);
      if (s.length !== 5) continue;
      const b = block(`${s[1]}|${s[3]}`, s[1] as "poetry" | "pdm");
      if (s[4] === "url") b.url = tomlStringValue(p.value, true);
      // PDM 2.30.0 asks pypi.org beside every source but one named `pypi` (`PyPI` is another name): read as in its place,
      // PyTorch's index as a second source withheld every PyPI name of a public project (in 6.7.2 too).
      if (b.kind === "pdm" && s[4] === "name") b.isDefault = tomlStringValue(p.value, true) === "pypi";
      if (b.kind !== "poetry") continue;
      // Poetry: `priority = "explicit"` serves pinned packages only; primary, default, supplemental,
      // secondary (and the legacy `default = true` / `secondary = true`) are consulted for any name.
      const priority = s[4] === "priority" ? (tomlStringValue(p.value, true) ?? "") : null;
      if (priority !== null) b.explicit = priority === "explicit";
      // A supplemental or secondary source is added beside pypi.org: the public wheel indexes are allowed there.
      if (priority !== null ? /^(?:supplemental|secondary)$/.test(priority) : s[4] === "secondary" && isTrue(p.value)) b.isDefault = false;
    }
  }
  for (const b of blocks.values()) {
    if (b.url && !b.explicit) judge(b.url, b.isDefault);
    // `name = "pypi"` with no url is pypi.org itself, given to leave packages out of it (`exclude_packages`).
    else if (b.kind === "pdm" && !b.url && !b.isDefault) out.push({ url: PDM_NO_URL_LABEL, setting: "tool.pdm.source" });
  }
  // The net: any other location setting (the per-package sources are manifestPrivateSources').
  for (const hit of tomlNet(paths, handled, isPublicExtraPypiIndex, PER_PACKAGE)) out.push({ url: hit.url, setting: hit.setting, maybe: true });
  return { settings: out, unread: null };
}

/**
 * uv's index variables that are not public: UV_DEFAULT_INDEX and UV_INDEX_URL replace pypi.org, UV_INDEX and UV_EXTRA_INDEX_URL add indexes.
 * UV_FIND_LINKS (comma- or space-separated) and UV_NO_INDEX were not read, so a private find-links
 * location set only in the environment let every name reach OSV.dev and pypi.org (pre-publish round 10, W12).
 */
export function uvEnvIndexes(env: NodeJS.ProcessEnv): PrivateSetting[] {
  const out: PrivateSetting[] = [];
  for (const location of (env.UV_FIND_LINKS ?? "").split(/[\s,]+/).filter(Boolean)) {
    if (!isPublicFindLinks(location)) out.push({ url: findLinksLabel(location), from: "find-links, UV_FIND_LINKS" });
  }
  if (uvSwitchOn(env.UV_NO_INDEX)) out.push({ url: UV_NO_INDEX_LABEL, from: "no-index, UV_NO_INDEX" });
  // PIPENV_PYPI_MIRROR (pipenv puts it in place of pypi.org) and PDM_PYPI_URL (PDM's `pypi.url`) replace pypi.org too.
  for (const key of ["UV_DEFAULT_INDEX", "UV_INDEX_URL", "PIPENV_PYPI_MIRROR", "PDM_PYPI_URL"]) {
    const url = env[key]?.trim();
    if (url && !isPublicPypiIndex(url)) out.push({ url, from: key });
  }
  for (const key of ["UV_INDEX", "UV_EXTRA_INDEX_URL"]) {
    for (const url of uvIndexList(env[key] ?? "")) if (!isPublicExtraPypiIndex(url)) out.push({ url, from: key });
  }
  return out;
}

/** A direct reference's location is a PyPI release: an archive on pypi.org or a public wheel index (not git, not a code host). */
function publicLocation(location: string): boolean {
  const url = location.replace(/^git\+/i, "");
  if (/^file:/i.test(url)) return false;
  const host = hostOf(url) ?? /^(?:[\w.-]+@)?([^/:\s]+):/.exec(url)?.[1]?.toLowerCase() ?? null;
  if (!host) return false;
  // A git checkout or archive on a public code host (github.com...) is not the PyPI release of its
  // name either: only PyPI's own file hosts are (claims review 2026-11-24: `requests @ git+https://
  // github.com/psf/requests` made a registry row and sent requests to pypi.org and HN).
  if (/^git\+/i.test(location.trim()) || /\.git(?:[@#]|$)/i.test(url)) return false;
  return isPublicExtraPypiIndex(`https://${host}/`);
}

/**
 * A PEP 508 direct reference or a URL requirement whose location is not public (R7, 3):
 * `name @ https://pkgs.acme.dev/x.whl`, `name @ git+https://git.acme.dev/x`, `name @ file:///...`.
 * The name is installed from there, never from pypi.org: sending it reveals the private package.
 */
export function privateDirectReference(location: string): boolean {
  return !publicLocation(location.trim());
}

/**
 * `name @ location` in any string of a pyproject.toml (PEP 621 dependencies, optional ones, groups). A location may
 * begin with a field Hatch fills in (`zq-lib @ {root:uri}/../zq`, its documented way to name a package in a folder
 * beside the project): it has no scheme of its own, was not seen, and the local package's name was looked up with
 * nobody asking (the last look at ten commits, F4, 2026-12-29; in 6.7.2 too). Such a location is never a public one.
 * uv takes one that begins with a variable (`zq-lib @ ${PROJECT_ROOT}/../zq`), and PDM writes an editable one as pip does,
 * the name after it: `-e file:///${PROJECT_ROOT}/../zq#egg=zq-lib`. These three are read under the keys that hold
 * dependencies only: a release tool's `tag_format = "requests@{version}"` names no package.
 */
export function pep508DirectReferences(content: string): Array<{ name: string; location: string }> {
  const out: Array<{ name: string; location: string }> = [];
  const { paths } = tomlPaths(content);
  // Two readings, each name by any of them. The first pairs the quotes of the whole text and knows no comment: after
  // `# fits a 27" screen` it took the text between two strings for a string, and every reference below was lost (2027-01-02).
  // The second is exact, and where the text is not TOML each line is read for itself. (Of a text that is TOML too, a tox
  // configuration in it that runs `pip install "click @ git+https://..."` withheld click in the whole project.)
  const strings = new Set([...tomlStrings(content), ...(tomlStringValues(content)?.map(({ value }) => value) ?? content.split("\n").flatMap(tomlStrings))]);
  for (const s of strings) {
    const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*@\s*((?:git\+)?[a-z][a-z0-9+.-]*:\S+)/i.exec(s);
    if (m) out.push({ name: m[1], location: m[2] });
  }
  const dependencies = paths.filter(({ path }) => path.some((part) => /dependenc|requires/i.test(part)));
  for (const s of dependencies.flatMap(({ value }) => tomlValueStrings(value))) {
    const filled = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*@\s*((?:[a-z]+\+)?\$?\{\S+)/i.exec(s);
    if (filled) out.push({ name: filled[1], location: filled[2] });
    const editable = /^\s*(?:-e|--editable)[\s=]\s*([^\s#]+)#(?:[^\s#]*&)?egg=([A-Za-z0-9][A-Za-z0-9._-]*)/.exec(s);
    if (editable) out.push({ name: editable[2], location: editable[1] });
  }
  return out;
}

// ---------------------------------------------------------------------------------------------
// Go
// ---------------------------------------------------------------------------------------------

/** GOPROXY's first proxy that is not public (`https://athens.acme.dev,direct`), or null. */
export function goProxyPrivate(value: string | undefined, mirrors: ReadonlySet<string>): string | null {
  for (const entry of (value ?? "").split(/[,|]/)) {
    const url = entry.trim();
    if (!url || url === "direct" || url === "off") continue;
    if (!isPublicGoProxy(url) && !declaredMirror(url, mirrors)) return url;
  }
  return null;
}

// ---------------------------------------------------------------------------------------------
// Cargo
// ---------------------------------------------------------------------------------------------

/**
 * The member manifests a workspace root Cargo.toml lists (`[workspace] members` less `exclude`), as cargo reads them
 * (cargo-members.ts: the expansion and its bounds). `within` is the folder this server reads: a member above the root
 * (`../shared`) and inside that folder is read, one outside it is not. Throws WorkspaceMembersNotRead with the reason
 * when the members are not known: the caller treats the workspace's names as it treats any manifest it could not read.
 * `met` is given the manifest each member that is reached through a link really has, and what else the list rests on.
 */
export function cargoWorkspaceManifests(dir: string, rootContent: string, within: string = dir, met: { places?: Map<string, string>; watch?: MemberHooks["watch"] } = {}): string[] {
  // A place where a member may be and this server does not look (behind a link it does not follow, in a folder it
  // does not list) is a member that was not read. Passed over without a word, its private sources read as none.
  const notKnown = (why: string): never => {
    throw new WorkspaceMembersNotRead(why);
  };
  const manifestIn = (d: string) => (d.endsWith(path.sep) ? `${d}Cargo.toml` : `${d}${path.sep}Cargo.toml`);
  const places = new Map<string, string>();
  const hooks: MemberHooks = {
    watch: met.watch,
    // Only where a pattern names it: a link the pattern does not match is no member (the judge before cargo looks at
    // every entry, because cargo's glob does; that is about what cargo opens, not about which crates are members).
    link: (link, named) => {
      if (named) notKnown(`has a member, or a folder its \`members\` list, behind a link this server does not follow (${link.link}), so its members are not known`);
    },
    unlisted: (why) => notKnown(`names a folder in \`members\` that was not listed (${why}), so its members are not known`),
  };
  const manifests = cargoMemberDirs(dir, rootContent, { within, hooks, places }).map(manifestIn);
  for (const [d, real] of places) met.places?.set(manifestIn(d), manifestIn(real));
  return manifests;
}

/** Cargo's configuration files for a directory: `.cargo/config` and `.cargo/config.toml` there and above, then CARGO_HOME's. */

/** Whether `file` is the `config.toml` that cargo ignores because `config` beside it was read (`read`: the files read so far). */
export function cargoConfigShadowed(file: string, read: ReadonlySet<string>): boolean {
  return path.basename(file) === "config.toml" && read.has(path.join(path.dirname(file), "config"));
}

export function cargoConfigFiles(dirs: string[], env: NodeJS.ProcessEnv, ancestorsOf: (dir: string) => string[]): string[] {
  const files: string[] = [];
  // `config` before `config.toml`: where a folder holds both, cargo reads `config` and ignores the other
  // ("both ... exist. Using `.cargo/config`", cargo 1.97), and so does the reader of this list (cloud review 2026-12-22, F14).
  for (const dir of new Set(dirs.flatMap((d) => ancestorsOf(path.resolve(d))))) files.push(path.join(dir, ".cargo", "config"), path.join(dir, ".cargo", "config.toml"));
  for (const cargoHome of cargoHomes(env)) files.push(path.join(cargoHome, "config"), path.join(cargoHome, "config.toml"));
  return [...new Set(files.map((f) => path.resolve(f)))];
}

/**
 * CARGO_HOME, else `.cargo` under every home folder: cargo 1.97 on Windows takes it from USERPROFILE, and
 * the old reading took HOME first, so a replacement in `%USERPROFILE%\.cargo\config.toml` was not read when
 * HOME was set elsewhere (review 8, B6).
 */
export function cargoHomes(env: NodeJS.ProcessEnv): string[] {
  const set = env.CARGO_HOME?.trim();
  return set ? [set] : homeDirs(env).map((home) => path.join(home, ".cargo"));
}

/**
 * A registry's index set in the environment, as Cargo reads it: `CARGO_REGISTRIES_<NAME>_INDEX`, the
 * name in capitals with `-` and `.` as `_` (doc.rust-lang.org/cargo/reference/config.html). Cargo takes
 * it over the files' `[registries.<name>] index`; `[source]` tables have no variables.
 */
function cargoEnvIndex(env: NodeJS.ProcessEnv, name: string): string | null {
  const value = env[`CARGO_REGISTRIES_${name.toUpperCase().replace(/[-.]/g, "_")}_INDEX`]?.trim();
  return value ? value : null;
}

/** A Cargo `[source.<name>]` as the files say it. */
interface CargoSource {
  registry: string | null;
  replaceWith: string | null;
  git: string | null;
  copy: boolean;
  file: string;
}

/** What one Cargo configuration file says (cargoConfigFacts); cargoConfigPrivate merges them, nearest first. */
export interface CargoConfigFacts {
  sources: Map<string, Omit<CargoSource, "file">>;
  registries: Map<string, string>;
  /** The crates a `[patch.*]` table takes from a folder, git or another registry. */
  patched: Array<{ name: string; registry: string }>;
  /**
   * The halves of a `[patch.<source>] <key>` table: where the crate comes from, and a `package` with no such place
   * beside it, each by the entry's own key. cargo merges the tables of all its configuration files,
   * a nearer file's value first (1.97, run offline), so the two may stand in two files (patchesOverFiles).
   */
  patchPlaces: Map<string, string>;
  patchPackages: Map<string, string>;
  /** The folders it has cargo take a crate from, as written: a patch's `path`. */
  folders: string[];
  /** The `paths` list of overrides, as written: folders below which cargo looks for crates. */
  overrides: string[];
  /** The net: any other key path naming a registry, an index or `replace-with` whose value is not crates.io. */
  net: TomlNetHit[];
  /**
   * The files the `include` key names, in the order written; null when the key is in a form this reader does not
   * follow (a plain string, which cargo 1.97.0 refuses; a multi-line string; another spelling of the key). Absent
   * when the file has no such key.
   */
  includes?: CargoInclude[] | null;
  /**
   * Why what the included files set is not known, completing "`include` (<why>, so ...)". cargoConfigFacts sets it
   * whenever the key is there, and only a caller that has read every file the key names takes it off
   * (PrivatePackageRules): the merge fails closed on it (cargoConfigPrivate).
   */
  includesNotRead?: string;
  /** Set when the file was not read whole (a bound, a value never closed): completes "<file> ...". */
  unread: string | null;
}

/** A file a Cargo configuration's `include` names: its path as written (relative to the folder of the file that names it), and whether cargo passes over it when it is not there. */
export interface CargoInclude {
  path: string;
  optional: boolean;
}

/** includesNotRead when nobody followed the key: the reader of one file alone. */
export const CARGO_INCLUDE_NOT_FOLLOWED = "cargo merges the files it names and this server does not read them";

/**
 * Why a file an `include` names is not looked for, by the text of its path; null when it may be. `platform`: whose path
 * grammar the text is read by, so that each rule is held on every system's test run.
 */
export function cargoIncludeProblem(written: string, platform: NodeJS.Platform): string | null {
  if (/^[\\/]{2}/.test(written)) return "it names a file on another machine, which this server never opens";
  // Windows: `C:priv.toml` is taken from the folder that drive is in where cargo runs. Looked for beside this file it was
  // not there, passed over as `optional`, and the registry it named was never known (review C1 of 2026-12-27, F4; in 6.7.2 too).
  if (platform === "win32" && fromDriveFolder(written, path.win32)) return "it names a file by a drive's letter without a folder, which is another file wherever cargo is run: write its path from this file's folder";
  if (!/\.toml$/.test(written)) return "it names a file whose name does not end in `.toml`, where cargo stops";
  return null;
}

/** The items of a TOML list as written, split at its top-level commas (nothing between two is an empty item); null when the text is no list this reader follows (a multi-line string in it, a quote or bracket that does not close). */
function tomlListItems(value: string): string[] | null {
  const text = value.trim();
  if (!text.startsWith("[") || !text.endsWith("]") || text.length < 2) return null;
  const items: string[] = [];
  let depth = 0;
  let start = 1;
  for (let i = 1; i < text.length - 1; i++) {
    const c = text[i];
    if (c === '"' || c === "'") {
      if (text.startsWith(c.repeat(3), i)) return null;
      let j = i + 1;
      while (j < text.length - 1 && text[j] !== c) j += c === '"' && text[j] === "\\" ? 2 : 1;
      if (j >= text.length - 1) return null;
      i = j;
    } else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") {
      if (--depth < 0) return null;
    } else if (c === "," && depth === 0) {
      items.push(text.slice(start, i).trim());
      start = i + 1;
    }
  }
  if (depth !== 0) return null;
  const last = text.slice(start, text.length - 1).trim();
  if (last) items.push(last);
  return items;
}

/**
 * The files an `include` key names, from its TOML paths: a list of strings, a list of tables (`[[include]]`, or
 * inline, each with `path` and maybe `optional`), or the two mixed, which are the forms cargo 1.97.0 takes (run
 * offline: a plain string is refused with "expected a list of strings or a list of tables", a key a table holds
 * beside those two is passed over). Null for anything else.
 */
function cargoIncludes(parts: readonly TomlPath[]): CargoInclude[] | null {
  const tables = new Map<number, { path: string | null; optional: boolean }>();
  let whole: string | null = null;
  for (const p of parts) {
    // `Include`, `INCLUDE`: taken as the key (keyNorm), which cargo does not do, and never followed.
    if (p.path[0] !== "include") return null;
    if (p.path.length === 1) {
      if (whole !== null) return null;
      whole = p.value;
      continue;
    }
    const n = /^\[(\d{1,6})\]$/.exec(p.path[1] ?? "");
    if (!n) return null;
    const entry = tables.get(Number(n[1])) ?? { path: null, optional: false };
    tables.set(Number(n[1]), entry);
    if (p.path.length !== 3) continue;
    if (p.path[2] === "path") entry.path = tomlStringValue(p.value, true);
    else if (p.path[2] === "optional") {
      const said = p.value.trim();
      if (said !== "true" && said !== "false") return null;
      entry.optional = said === "true";
    }
  }
  const out: CargoInclude[] = [];
  const table = (i: number): boolean => {
    const t = tables.get(i);
    if (!t?.path) return false;
    out.push({ path: t.path, optional: t.optional });
    return true;
  };
  if (whole === null) {
    for (let i = 0; i < tables.size; i++) if (!table(i)) return null;
    return out;
  }
  const items = tomlListItems(whole);
  if (!items) return null;
  for (const [i, item] of items.entries()) {
    if (item.startsWith("{")) {
      if (!table(i)) return null;
      continue;
    }
    // One string and nothing else; an empty item (`["a.toml", , "b.toml"]`) is where cargo stops too.
    const one = /^(?:"(?:[^"\\]|\\.)*"|'[^']*')$/.test(item) ? tomlStringValue(item, true) : null;
    if (!one) return null;
    out.push({ path: one, optional: false });
  }
  return out;
}

/**
 * Whether a URL is crates.io's own index: the sparse index (the host index.crates.io) or the git index
 * (github.com/rust-lang/crates.io-index), by the URL's own host and path, with or without a `registry+` / `sparse+`
 * prefix. It was a search for those words anywhere in the text, so a private proxy with crates.io's name in its PATH
 * read as crates.io: `https://artifacts.acme.dev/api/cargo/index.crates.io/index/` and
 * `https://git.acme.dev/mirror/github.com/rust-lang/crates.io-index` each sent every crate name to crates.io and
 * OSV.dev while cargo asked the proxy (review of 2026-12-27, C2; in 6.7.2 too).
 */
export function cratesIoUrl(url: string): boolean {
  const text = url.trim().replace(/^[a-z]+\+/i, "");
  // Asked first: a name that is no URL (`registry = "acme"`) threw, at 0.1 ms each, 3 s for a manifest of 27,000 of them.
  if (!URL.canParse(text)) return false;
  const parsed = new URL(text);
  if (!["https:", "http:", "ssh:", "git:"].includes(parsed.protocol)) return false;
  const host = withoutEnd(parsed.hostname.toLowerCase(), ".");
  if (host === "index.crates.io") return true;
  return host === "github.com" && /^\/rust-lang\/crates\.io-index(?:\.git)?\/?$/i.test(parsed.pathname);
}

/** Whether a Cargo location is crates.io (its git index or its sparse index, with or without a `registry+` / `sparse+` prefix). */
const cratesIoLocation = (url: string): boolean => isPublicCratesSource(url) || isPublicCratesSource(`registry+${url}`) || cratesIoUrl(url);

/**
 * One `.cargo/config.toml` (or `config`), read through the TOML path reader, so every spelling cargo 1.97
 * read is read: `source.crates-io.replace-with` at the root, `[source]` / `crates-io.replace-with`, inline
 * tables, multi-line strings, quoted keys (review 8, B5: each sent every crate of the project to crates.io
 * and OSV.dev). `[source.<name>]` (registry, replace-with, git, directory, local-registry),
 * `[registries.<name>] index`, `[patch.<registry>] <crate>` (path, git, registry, registry-index, package). Under
 * it the net: any other key path naming a registry or an index whose value is a URL that is not crates.io,
 * or a `replace-with` anywhere else.
 */
export function cargoConfigFacts(content: string): CargoConfigFacts {
  const { paths, unread } = tomlPaths(content, "cargo");
  const facts: CargoConfigFacts = { sources: new Map(), registries: new Map(), patched: [], patchPlaces: new Map(), patchPackages: new Map(), folders: [], overrides: [], net: [], unread };
  if (unread) return facts;
  const handled = new Set<TomlPath>();
  const patches = new Map<string, { name: string; pkg: string | null; git: string | null; registry: string | null; local: string | null }>();
  const includeParts: TomlPath[] = [];
  for (const p of paths) {
    const s = p.path;
    const field = keyNorm(s[s.length - 1] ?? "");
    const value = () => tomlStringValue(p.value, true);
    // `include = [...]`: other configuration files, merged by cargo (it searched a private index named only in an
    // included file). This reader reads one file: it says which files the key names, and the merge fails closed
    // (F11) until a caller has read them all (includesNotRead).
    if (keyNorm(s[0] ?? "") === "include") {
      handled.add(p);
      includeParts.push(p);
    } else if (s[0] === "source" && s.length === 3) {
      handled.add(p);
      const entry = facts.sources.get(s[1]) ?? { registry: null, replaceWith: null, git: null, copy: false };
      facts.sources.set(s[1], entry);
      if (field === "registry") entry.registry ??= value();
      if (field === "replace-with") entry.replaceWith ??= value();
      if (field === "git") entry.git ??= value();
      if (field === "directory" || field === "local-registry") entry.copy = true;
    } else if (s[0] === "registries" && s.length === 3) {
      handled.add(p);
      const url = field === "index" ? value() : null;
      if (url && !facts.registries.has(s[1])) facts.registries.set(s[1], url);
    } else if (s[0] === "patch" && s.length === 4) {
      handled.add(p);
      const key = `${s[1]}\0${s[2]}`;
      const patch = patches.get(key) ?? { name: s[2], pkg: null, git: null, registry: null, local: null };
      patches.set(key, patch);
      if (field === "git") patch.git ??= value();
      if (field === "path") patch.local ??= value();
      if (field === "registry" || field === "registry-index") patch.registry ??= value();
      if (field === "package") patch.pkg ??= value();
    } else if (s[0] === "paths" && s.length === 1) {
      handled.add(p);
      pushAll(facts.overrides, tomlValueStrings(p.value));
    }
  }
  if (includeParts.length > 0) {
    facts.includes = cargoIncludes(includeParts);
    facts.includesNotRead = CARGO_INCLUDE_NOT_FOLLOWED;
  }
  for (const [key, patch] of patches) {
    // A folder wins over a `registry` beside it, and one with `git` too is where cargo stops (1.97, run offline). Left out,
    // the crate was sent to crates.io and OSV.dev while cargo built it from the folder (review C1 of 2026-12-27, F3; in 6.7.2 too).
    const registry = patch.local ? `the local path ${patch.local.slice(0, 200)}` : patch.git ? sourceLabel(patch.git) : patch.registry && patch.registry !== "crates-io" ? `the "${patch.registry}" registry` : null;
    if (registry !== null) facts.patched.push({ name: patch.pkg ?? patch.name, registry });
    // A place with its own `package` too: a nearer file that gives only a `package` takes that one's place (cargo 1.97), and
    // the crate it names was sent (review F2 of 2026-12-28; in 6.7.2 too).
    if (registry !== null) facts.patchPlaces.set(key, registry);
    if (patch.local) facts.folders.push(patch.local);
    if (registry === null && patch.pkg !== null) facts.patchPackages.set(key, patch.pkg);
  }
  pushAll(facts.net, tomlNet(paths, handled, cratesIoLocation, () => false));
  // `replace-with` anywhere but `[source.<name>]`: cargo does not read it there; taken as a replacement (one-sided).
  for (const p of paths) {
    if (handled.has(p) || keyNorm(p.path[p.path.length - 1] ?? "") !== "replace-with") continue;
    for (const name of tomlValueStrings(p.value)) facts.net.push({ url: `the source "${name.slice(0, 80)}"`, setting: p.path.join(".") });
  }
  return facts;
}

/**
 * The crates a `[patch]` entry split over two files takes from elsewhere: the `package` one file writes for the place
 * another gives under the same key. Read each alone, `path` in `a/.cargo/config.toml` and `package = "x"` in the
 * `.cargo/config.toml` above it left `x` public, while cargo built it from the folder (review E6 of 2026-12-27; in 6.7.2
 * too). Which files cargo merges depends on the folder it runs in, and a `package` with no place in any of them is where
 * it stops: so the halves are put together over every file, which can only add a private name. Of two places the first is
 * said: `files` are nearest first, and the nearer file's is the one cargo takes.
 */
export function patchesOverFiles(files: ReadonlyArray<{ file: string; facts: CargoConfigFacts }>): Array<{ name: string; registry: string; file: string }> {
  const places = new Map<string, { file: string; registry: string }>();
  for (const { file, facts } of files) for (const [key, registry] of facts.patchPlaces) if (!places.has(key)) places.set(key, { file, registry });
  if (places.size === 0) return [];
  return files.flatMap(({ facts }) =>
    [...facts.patchPackages].flatMap(([key, name]) => {
      const place = places.get(key);
      return place ? [{ name, ...place }] : [];
    }),
  );
}

/**
 * What Cargo configuration files say, together, nearest first (a nearer file's value wins, as cargo merges
 * them): the registry crates.io is replaced by (`[source.crates-io] replace-with = "acme"`,
 * `[source.acme] registry = "https://..."` or a `[registries.acme] index`, or CARGO_REGISTRIES_ACME_INDEX)
 * when it is not crates.io (the crates a `[patch.*]` table takes from elsewhere: CargoConfigFacts.patched). A vendored directory or local registry is a copy of crates.io. A replacement no file and no variable
 * defines is not known, so it is never read as crates.io: a registry defined only in the environment let
 * every crate name reach crates.io and OSV.dev (audit 2026-12-20, L1). A chain of replacements longer than
 * MAX_CONFIG_CHAIN is not known either (it was dropped, and read as crates.io). When no precise setting
 * replaces crates.io, a file that could not be read whole, then a net hit, is the reason.
 */
export function cargoConfigPrivate(files: Array<{ file: string; content: string; facts?: CargoConfigFacts }>, env: NodeJS.ProcessEnv = process.env): { mirror: PrivateSetting | null } {
  const read = files.map(({ file, content, facts }) => ({ file, facts: facts ?? cargoConfigFacts(content) }));
  // Asked by name, never merged whole: this is run for each folder with a configuration of its own, and one file may
  // hold 100,000 tables (review C1 of 2026-12-27, the class of F6).
  const source = (name: string): CargoSource | undefined => {
    let entry: CargoSource | undefined;
    for (const { file, facts } of read) {
      const s = facts.sources.get(name);
      if (!s) continue;
      entry ??= { registry: null, replaceWith: null, git: null, copy: false, file };
      entry.registry ??= s.registry;
      entry.replaceWith ??= s.replaceWith;
      entry.git ??= s.git;
      entry.copy ||= s.copy;
    }
    return entry;
  };
  const registry = (name: string): string | null => read.find(({ facts }) => facts.registries.has(name))?.facts.registries.get(name) ?? null;
  let fallback: PrivateSetting | null = null;
  /** The first file with an `include`: what the files it names set is not known. */
  let included: PrivateSetting | null = null;
  for (const { file, facts } of read) {
    if (facts.unread) fallback ??= { url: "a Cargo configuration that could not be read", from: `${file} ${facts.unread}`, unread: true };
    if (facts.includesNotRead) included ??= { url: "the Cargo configuration files an `include` names, which this server does not read", from: `${file}: \`include\` (${facts.includesNotRead}, so what they set is not known and crates.io is not known to be used; write what they set into this file in place of the \`include\` to have crates checked)`, unread: true };
    if (facts.includesNotRead) fallback ??= included;
    const hit = facts.net[0];
    const what = hit && /^the source "/.test(hit.url) ? hit.url : hit ? sourceLabel(hit.url) : "";
    if (hit) fallback ??= { url: what, from: `${file}: \`${hit.setting}\`, a Cargo setting this server does not read the way cargo does, so it is taken as crates.io's replacement; correct or remove it if nothing should install from it`, maybe: true };
  }
  let mirror: PrivateSetting | null = null;
  const publicMirrors = publicMirrorHosts(env);
  const replaced = source("crates-io");
  let target = replaced?.replaceWith ?? null;
  const from = replaced?.file ?? "Cargo configuration";
  let hop = 0;
  for (; target && hop < MAX_CONFIG_CHAIN && !mirror; hop++) {
    const src = source(target);
    const fromEnv = src?.registry ? null : cargoEnvIndex(env, target);
    const url = src?.registry ?? fromEnv ?? registry(target);
    if (url) {
      const full = /^[a-z]+\+/i.test(url) ? url : `registry+${url}`;
      // A value from CARGO_REGISTRIES_<NAME>_INDEX is shown by its host only: its path may hold a token (review 5, the MAJOR).
      const variable = `CARGO_REGISTRIES_${target.toUpperCase().replace(/[-.]/g, "_")}_INDEX`;
      if (!isPublicCratesSource(full) && !isPublicCratesSource(url) && !cratesIoUrl(url)) mirror = fromEnv ? { ...envSetting(url, variable), from: `${from}; ${variable}, read from this server's environment` } : { url: sourceLabel(url), from };
      // A source whose own URL is crates.io or a public mirror, and that is itself replaced: cargo goes on to its
      // replacement, which may not be public (`[source.mirror] registry = <a public mirror>` with
      // `replace-with = "acme"`: cargo 1.97 searched acme, and the walk ended at the mirror). A source whose own
      // URL is not public still ends the walk, as before. F13.
      if (src?.replaceWith && (!mirror || declaredMirror(url, publicMirrors))) {
        mirror = null;
        target = src.replaceWith;
        continue;
      }
      break;
    }
    // A git repository in crates.io's place: every crate comes from it.
    if (src?.git) mirror = { url: sourceLabel(src.git), from };
    // A replacement no file and no variable defines, or a source of no kind read here: not known, never crates.io.
    else if (!src || (!src.copy && !src.replaceWith)) mirror = { url: `the source "${target}", which no Cargo configuration file or CARGO_REGISTRIES_ variable this server reads defines`, from, unread: true };
    // A vendored directory or local registry: crates.io's own crates, copied.
    else target = src.replaceWith;
  }
  // `[source.crates-io] registry = "<url>"`: crates.io's own index set to another place, with or without a
  // `replace-with` (cargo 1.97 searched that index for every crate). F12.
  const own = replaced?.registry ?? null;
  if (!mirror && own && !isPublicCratesSource(/^[a-z]+\+/i.test(own) ? own : `registry+${own}`) && !isPublicCratesSource(own) && !cratesIoUrl(own)) mirror = { url: sourceLabel(own), from };
  // Still replaced after MAX_CONFIG_CHAIN hops (a loop of copies, or a long chain): where it ends is not known.
  if (!mirror && target && hop >= MAX_CONFIG_CHAIN) mirror = { url: `the source "${target}", at the end of more than ${MAX_CONFIG_CHAIN} source replacements, which this server does not follow`, from, unread: true };
  // An `include` can add to what the files read here say: a `replace-with` on a source that has none here, an index for
  // crates.io itself, a `[patch]`. Beside one, only an outcome that is already not public stands. "crates.io" was
  // covered (the fallback below); a public mirror was not: `[source.crates-io] replace-with = "mirror"` with the
  // mirror's address in this file and its own `replace-with = "acme"` in an included one read as the public mirror,
  // and every crate name was sent (the lead's check of F11, 2026-12-27).
  // (Only a location a file or variable gave can be a declared mirror: a `mirror` that stands for something not read has words for its url.)
  if (included && mirror && declaredMirror(mirror.url, publicMirrors)) return { mirror: included };
  return { mirror: mirror ?? fallback };
}
