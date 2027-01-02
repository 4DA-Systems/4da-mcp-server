// SPDX-License-Identifier: Apache-2.0
/**
 * Package names that are private, and so never leave the machine.
 *
 * Until 6.3.0 every dependency name went to OSV.dev and the public registries, private ones
 * included, and the only way to stop it was FOURDA_OFFLINE, which stops everything (audit
 * 2026-11-11 W1 M2-2). A name is private here when the machine already says so, with no
 * configuration:
 *
 * - npm: a scope mapped to a registry other than the public one, in `.npmrc` (the project's and
 *   the user's) or `.yarnrc.yml` (`npmScopes`): `@acme:registry=https://npm.acme.dev/`.
 * - Go: a module path matching GOPRIVATE, GONOPROXY or GONOSUMDB, from the environment or the
 *   file `go env -w` writes (GOENV, else the user config directory's `go/env`).
 * - Cargo: a crate whose Cargo.lock `source` is a registry other than crates.io, or git (path
 *   dependencies are local code and were never sent).
 * - PyPI: a package the lockfile installs from an index other than pypi.org (uv.lock
 *   `source = { registry = ... }`, a poetry.lock `legacy` source, a Pipfile.lock `index`).
 *
 * - Every ecosystem (R7): a default registry, index or proxy that is not public and is consulted for
 *   any name makes the project's packages of that ecosystem private (PrivatePackageRules
 *   .ecosystemWide), unless FOURDA_PUBLIC_MIRRORS declares the host a mirror; a direct reference or
 *   git source to a host that is not public makes that name private (private-configs.ts).
 *
 * plus an explicit list, FOURDA_PRIVATE_PACKAGES: comma- or space-separated globs, `*` matching
 * anything (`/` included), each optionally prefixed with its ecosystem (`npm:@acme/*`,
 * `crates.io:acme-*`, `PyPI:acme-*`, `Go:github.com/acme/*`; unprefixed applies to all).
 *
 * A private name is never sent and is reported as "not checked (private)", never as clean.
 */

import { mayNameSource } from "./hidden-source.js";
import { cargoByLines, isPoetryPypi, pyprojectByLines, sourceByLines } from "./line-readers.js";
import { createHash } from "node:crypto";
import * as os from "node:os";
import type { Dirent } from "node:fs";
import * as path from "node:path";

import { stripTrailingCommas } from "./bun-lockfile.js";
import { uvRootsRead, uvWorkspaceSources, type UvRootsRead } from "./uv-workspace.js";
import { ABSENT, addSignatures, anySignatureChanged, fileSignature, recordSignature, signatureMap, type FileSignature } from "./file-signature.js";
import { pushAll } from "../array-utils.js";
import { exactVersion, MAX_LOCKFILE_LINE, parsePnpmKey, textLines } from "./js-lockfile-readers.js";
import { bothSides, notAllRead } from "./conflict-sides.js";
import { pipfileSources } from "./pipfile-sources.js";
import { goneForGood, holdMark, holdWords } from "./hold.js";
import { noteMissing, noteRead, tooManyReads, WATCHED_READS, withReadsNoted } from "./reads-seen.js";
import { withFoldersListed } from "./folder-listing.js";
import { asOneRuleReading, readRuleFile, TWO_ENCODINGS_FILE, UNDECODED_TEXT, type RuleFileRead } from "./text-file.js";
import { tomlTable } from "../project-manifests.js";
import { runSteps, STEP_MASK, type Steps } from "./yield-point.js";
import {
  CODE_HOSTS,
  hostOf,
  isPublicCratesSource,
  isPublicExtraPypiIndex,
  isPublicNpmHost,
  isPublicNpmRegistry,
  isPublicPypiIndex,
  sourceLabel,
  stripComment,
  UNREADABLE_URL,
} from "./private-hosts.js";
import { BOUND_WORDS, childFolders, configTextBound, folderListing, MAX_CONFIG_BYTES, MAX_CONFIG_CHAIN, MAX_CONFIG_NESTING } from "./config-limits.js";
import { existsBelow, notThereCode } from "../path-links.js";
import { decide, shownVariables, writtenLabel, type EnvExpanded, type Located } from "./env-text.js";
import {
  cargoConfigFacts,
  cargoConfigFiles,
  cargoConfigShadowed,
  cargoConfigPrivate,
  cargoHomes,
  cargoIncludeProblem,
  cargoWorkspaceManifests,
  patchesOverFiles,
  cratesIoUrl,
  fileLocationLabel,
  homeDirs,
  npmBuiltinConfigFiles,
  npmPathSettings,
  pythonTomlSettings,
  yarnRcAbsolute,
  yarnSettingName,
  type CargoConfigFacts,
  type PythonTomlSetting,
  type TomlNetHit,
  pep508DirectReferences,
  privateDirectReference,
  declaredMirror,
  envSetting,
  findLinksLabel,
  goProxyPrivate,
  isPublicFindLinks,
  npmEnvConfig,
  npmGlobalConfigFiles,
  pipEnvIndexes,
  PDM_NO_URL_LABEL,
  PIP_NO_INDEX_LABEL,
  pipSwitchOn,
  pipfilePrivate,
  publicMirrorHosts,
  resolvePipOption,
  uvConfigFiles,
  UV_NO_INDEX_LABEL,
  uvEnvIndexes,
  yarnEnvConfig,
  yarnRcFilename,
  type PrivateSetting,
} from "./private-configs.js";
import {
  BUNFIG_READERS,
  judgeRegistry,
  judgingWithin,
  literalReading,
  npm11Reading,
  NPMRC_READERS,
  type RegistryReader,
  scopeRegistryPublic,
  shownRegistry,
  unreadRegistryWords,
  writtenRegistryLabel,
  YARNRC_READERS,
  yarnLegacyReading,
  yarnReading,
} from "./registry-env.js";
import { iniEntries, type LineSet, physicalLines, rawRegistryUrls, registryLikeKey, registryNetHits, tomlPaths, tomlStringValue, tomlValueStrings, yamlUnescape, yarn1RcEntries, type IniEntry, type NetCandidate, type TomlPath, type TomlRead, type Yarn1Entry } from "./registry-spellings.js";
import { BUN_DOTENV, BUN_DOTENV_FILES, dotenvRegistry, dotenvUnknown, PIPENV_DOTENV } from "./dotenv-registry.js";
import { envFileVariables } from "./yarn-env-files.js";
import { readingPipFiles, requirementIndexOptions } from "./lockfile-parsers-pygo.js";
import { projectExists, projectReaddirSync, projectRealpathNative, projectRealpathSync } from "../project-fs.js";
import { fileNameKey } from "./file-names.js";
import { pathReachPlatform } from "../path-reach.js";
import { isInside, repositoryTop } from "../repository-top.js";
import { cargoMembersByLines, chargePass, inPassOf, isCargoToml, LINK_STEPS, LIST_STEPS, MAX_PASS_STEPS, memberExcluder, memberLists, type MemberLists, NOT_TOML, PASS_SPENT, passMemo, strayedMembers, whereFolderIs, WorkspaceMembersNotRead } from "./cargo-members.js";
import { tomlStringValues } from "./toml-strings.js";
import { withoutTail } from "../text-runs.js";

export { isPublicCratesSource, isPublicExtraPypiIndex, isPublicNpmRegistry, isPublicPypiIndex, sourceLabel } from "./private-hosts.js";

/** A dependency left out of every lookup because its name is private, and why. */
export interface PrivateDependency {
  ecosystem: string;
  name: string;
  version: string | null;
  /** In this server's words: which file or setting says it is private. */
  why: string;
  /**
   * `registry`: private because the package manager fetches ANY name of this ecosystem from a source
   * that is not public here (a default registry, index or proxy, a requirements `--index-url`, an
   * extra index or find-links location, a Cargo source replacement, GOPROXY, a lockfile that installs
   * every package from one private host), so a name not installed yet is private too. `name`: a rule
   * that covers this name only (a scope, GOPRIVATE, a per-package index, FOURDA_PRIVATE_PACKAGES).
   * Carried as data so no caller reads it back out of `why` (pre-publish round 10, W4).
   */
  kind: PrivateKind;
  /**
   * Set when the only reason is a lockfile or manifest of its folder that is there and could not be
   * read (not valid JSON, truncated, too large): where the name is installed from is not known, so
   * it is withheld as possibly private. The file's path.
   */
  unreadable_file?: string;
}

/** What makes a name private: a source that serves any name (`registry`), or a rule for the name (`name`). */
export type PrivateKind = "registry" | "name";

/** Said with every registry-kind reason: how to have a host that only mirrors the public registry checked. */
/**
 * The words that mark a reason as "not a registry release" (a path, git, a URL, a workspace member,
 * an alias key): such a name is not a private package, and the answer says what it is instead.
 */
export const NOT_REGISTRY_MARK = "not a registry release";
/** In the reason of a crate name withheld because a crate folder of the repository has it (privateEntryReason): the answer ends by saying what has it checked. */
export const OWN_CRATE_MARK = "this repository holds a crate of that name";

/** Where a crate comes from that stands only in a `[[patch.unused]]` table of a Cargo.lock. */
export const UNUSED_PATCH = "a `[patch]` that nothing took";

/** The words that mark a name declared through a catalog that could not be read: not private, not known. */
export const UNREAD_CATALOG_MARK = "declared through a catalog that could not be read";

/** How the words for an `npm:<x>` that npm and Yarn read differently start (resolution.ts specWords). */
export const AMBIGUOUS_SPEC_START = "the spec npm:";
/** The words that mark such a reason. */
export const AMBIGUOUS_SPEC_MARK = "so neither was looked up";

export const PUBLIC_MIRRORS_HINT = "set FOURDA_PUBLIC_MIRRORS to its host if it only mirrors the public registry";

/**
 * What releases a Pipfile.lock entry with no `index` where the source beside pypi.org is truly private, so that
 * declaring it a mirror is no way out (and, done anyway, sends the private names): the package named in the Pipfile
 * with the public source as its index. pipenv 2026.17.4 then writes `"index"` into the entry, and it is looked up
 * (second conformance check of 2026-12-27: the answer named the mirror variable alone).
 */
export const PIPFILE_INDEX_REMEDY =
  'if that source is private, name the package in the Pipfile with the public source as its index (<package> = {version = "*", index = "<the name of the pypi.org source>"}) and lock again: pipenv then writes the index into this entry, and the package is checked';

/**
 * In a reason: the setting is one a package MAY be installed from (a source a manifest lists beside pypi.org, an extra
 * index), which is no default registry. dependency_check called such a source "this project's default registry"
 * (second conformance check of 2026-12-27, a Pipfile's second source; in 6.7.2 too).
 */
export const MAY_INSTALL_FROM = "may install it from";

/**
 * The clause that ends a reason for a registry, index or proxy setting: its own remedy when declaring a mirror does
 * not fit it, the mirror hint when it names a host or one that could not be read (written plainly, it may be a
 * mirror), and nothing when the location has none (a local folder, find-links only: there is no host to declare).
 * Review 9, F6.
 */
function settingHint(setting: PrivateSetting): string {
  if (setting.remedy) return `; ${setting.remedy}`;
  return setting.unread || setting.host || setting.written || hostOf(setting.url) ? `; ${PUBLIC_MIRRORS_HINT}` : "";
}

/** The remedy for a pip setting in a virtual environment outside the folders this server reads (PrivateSetting.remedy). */
export const VENV_ELSEWHERE_REMEDY =
  "pip reads that file only in the virtual environment it belongs to, which is outside the folders this server reads: if this project is not installed with that environment, remove or correct the setting in that file";

/** The remedy for npm's own global file, read though this server was started with npm_config_globalconfig naming another (PrivateSetting.remedy). */
export const NPM_GLOBAL_ELSEWHERE_REMEDY =
  "that file is npm's own global configuration, read although this server was started with npm_config_globalconfig naming another file (as `pnpm run` sets it): if nothing should install from that registry, remove or correct the setting in that file";

/** A lockfile entry installed from a registry that is not the public one (or from git). */
export interface PrivateIndexEntry {
  name: string;
  version: string | null;
  /** The registry, index or git URL the lockfile names. */
  registry: string;
  /** Absolute path of the lockfile. */
  file: string;
  /** How an answer names the file, when not by its path: one above the folder this server reads (ABOVE_PROJECT). */
  shown?: string;
  /**
   * Local code (a path dependency, a workspace member, a Go `replace` to a directory): never a
   * registry release, so its name is never sent, but it does not make a registry copy of the same
   * name private (R8).
   */
  local?: true;
  /**
   * The directory a local entry's code is in, when the file says (a Cargo `path =`, the crate's own
   * manifest, a uv `editable` / `directory` / `path` source, a `go.work` `use`): code inside the
   * project is the project's own package, not a dependency (LiveIntelligence.getOwnPackageCount).
   */
  at?: string;
  /** The name of the crate whose own Cargo.toml `file` is: this repository holds it, which does not say that anything installs it from there. */
  ownCrate?: true;
  /** That crate again, where the manifest's own `publish` names registries and crates.io is none of them: the file says that the name is private. */
  published?: true;
  /** An npm alias key (or a key an override replaces with an alias): private only inside its own project. */
  aliasKey?: true;
  /** Declared through a catalog that could not be read: where it comes from is not known. */
  unknownSource?: true;
  /** A `go.work` workspace module: the workspace's copy is built whatever version a go.mod requires. */
  workspace?: true;
  /**
   * The requirements option that makes every name of the file private (`--index-url`,
   * `--extra-index-url`, `--find-links`): a registry-kind reason, which the answer names with the
   * FOURDA_PUBLIC_MIRRORS escape (pre-publish round 10, W4).
   */
  wide?: string;
  /**
   * Set with `wide` when the index the requirements file installs from is not known because an
   * include of it was not read for its options (`wide` is then that include): the whole reason, as
   * requirementsWideReason gives it.
   */
  indexUnknown?: string;
  /**
   * Set on an entry that stands for a whole file (`file`) that is there and could not be read, with
   * why: the entry names no package (`name` is empty). What the folder installs from is then not
   * known, so every name of the group is private (lockfileRegistryWide), never only the names a
   * readable file happened to list.
   */
  unread?: string;
  /**
   * The lockfile names no source for the package, and one of the sources it lists is `registry`, which is not public:
   * the package may have come from there (a Pipfile.lock entry with no `index`).
   */
  unsaid?: true;
  /** On an `unread` entry: the file was not parsed, but its text names a source that is not public. */
  privateSeen?: true;
  /**
   * Set when the file wrote the location with a `${NAME}` that was read from this server's environment:
   * `registry` is then the location AS WRITTEN, and this holds what it reads as here, for the one decision
   * taken after the file is read (is it on a declared mirror: onDeclaredMirror). Never shown (env-text.ts).
   */
  through?: EnvExpanded;
}

/**
 * Whether a lockfile or requirements location is on a host FOURDA_PUBLIC_MIRRORS declares a mirror of the
 * public registry. A location written with a variable is asked as it reads here (`through`), not by the text
 * as written that `registry` shows: `--index-url ${CORP_INDEX}` on a declared mirror is checked as before.
 */
export function onDeclaredMirror(entry: { registry: string; through?: EnvExpanded }, mirrors: ReadonlySet<string>): boolean {
  const asked = (url: string) => declaredMirror(url.replace(/^[a-z]+\+/i, ""), mirrors);
  return entry.through ? decide(entry.through, asked) : asked(entry.registry);
}

/** An entry's file as an answer names it. */
export const entryFile = (entry: PrivateIndexEntry): string => entry.shown ?? entry.file;

/** The entry that stands for a lockfile or manifest that could not be read (PrivateIndexEntry.unread). */
const unreadEntry = (file: string, reason: string): PrivateIndexEntry => ({ name: "", version: null, registry: "a file that could not be read", file, unread: reason });

/** Scopes one `.npmrc` maps to a non-public registry (`@acme:registry=...`). */
export function npmrcPrivateScopes(content: string, env: NodeJS.ProcessEnv = process.env): string[] {
  return npmrcRead(content, env).scopes;
}

/**
 * One `.npmrc`: the scopes it maps to a registry that is not public under every reading npm, pnpm
 * and Bun make of it (registry-env.ts: `@acme:registry=${CORP_NPM}` is private unless CORP_NPM is set
 * here to the public registry), and its own default `registry=` as written (the caller judges it).
 * A key is expanded as npm expands one (`${SCOPE}:registry`).
 */
function npmrcRead(content: string, env: NodeJS.ProcessEnv): NpmrcRead {
  const scopes: string[] = [];
  const handled = new Set<number>();
  let chosen: IniEntry | null = null;
  const follow: NpmrcRead["follow"] = [];
  const { entries, ignored } = iniEntries(content);
  const keyOf = (e: IniEntry) => (e.section === null ? (npm11Reading(e.key, env).value ?? e.key) : null);
  for (const e of entries) {
    const key = keyOf(e);
    if (key === null || e.value === null) continue;
    // ini keys may be quoted: `"@acme:registry"=https://...` maps the scope as surely as the bare key (R7, 5).
    const m = /^(@[^:\s=\\]+):registry$/i.exec(key);
    if (m) {
      handled.add(e.line);
      if (scopeValuesPrivate([e.value, e.written], NPMRC_READERS, env)) scopes.push(m[1].toLowerCase());
    }
    // npm, pnpm and Bun read keys case-sensitively, and the last `registry` wins (review 5, B3).
    if (key === "registry") chosen = e;
    if (key === "userconfig" || key === "globalconfig" || key === "prefix") follow.push({ key, value: e.value });
  }
  if (chosen) handled.add(chosen.line);
  const shownKey = (e: IniEntry) => (e.section === null ? `\`${e.key}\`` : `\`${e.key}\` under [${e.section}]`);
  // The net: every other registry-like entry, in a section, another case, repeated, or a key that is a variable.
  const net: NetCandidate[] = entries
    .filter((e) => e !== chosen && !handled.has(e.line) && registryLikeKey(e.section === null ? e.key : `${e.section}.${e.key}`))
    .map((e) => ({ setting: shownKey(e), values: e.value === null ? [null] : [e.value, e.written], readers: NPMRC_READERS }));
  return { scopes, defaultRegistry: chosen?.value ?? null, defaultValues: chosen ? [chosen.value, chosen.written] : [], follow, net, unplaced: unplacedLines(content, handled, /^\s*[;#]/), ignored };
}

/**
 * Whether a scope's registry, read more than one way, is not public: its tool's own reading (the first) is
 * judged whole, a further one (the text as written) only when it names another host. No value: not public.
 */
function scopeValuesPrivate(values: ReadonlyArray<string | null>, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv): boolean {
  const [first, ...more] = values;
  if (first === null || first === undefined) return true;
  if (!scopeRegistryPublic(first, readers, env)) return true;
  return more.some((v) => v !== null && judgeRegistry(v, readers, env).kind === "private");
}

/** What one ini file (an `.npmrc`, pnpm's rc) says, as npm's `ini` decode reads it (registry-spellings.ts). */
interface NpmrcRead {
  /** Scopes it maps to a registry that is not public. */
  scopes: string[];
  /** The default registry: the last top-level `registry` (keys are case-sensitive to npm, pnpm and Bun), as ini reads it. */
  defaultRegistry: string | null;
  /** Its readings: as ini reads it, and as written. */
  defaultValues: Array<string | null>;
  /** `userconfig=`, `globalconfig=`, `prefix=` at the top level: npm reads the file each names (review 5, B3). */
  follow: Array<{ key: "userconfig" | "globalconfig" | "prefix"; value: string }>;
  /** The net's candidates: every other registry-like entry. */
  net: NetCandidate[];
  /** Lines neither the precise reader nor a comment holds, which the net reads for registry URLs. */
  unplaced: LineSet;
  ignored: number[];
}

/**
 * Every line of `content` but `handled`, comment lines (`comment`) and blank ones (which rawRegistryUrls
 * passes over anyway): what the raw half of the net reads. One split of the text.
 */
function unplacedLines(content: string, handled: ReadonlySet<number>, comment: RegExp): LineSet {
  const lines = physicalLines(content);
  const marks = new Uint8Array(lines.length);
  for (let n = 0; n < lines.length; n++) if (!handled.has(n) && lines[n].trim() && !comment.test(lines[n])) marks[n] = 1;
  // A mark per line, no set of a quarter of a million numbers (review 8, S2).
  return { has: (n: number) => marks[n] === 1 };
}

/** What one Yarn 1 `.yarnrc` says (Yarn 1's rc grammar: `registry "<url>"`, `"@acme:registry" "<url>"`, `--registry "<url>"`). */
function yarn1RcRead(content: string, env: NodeJS.ProcessEnv): { scopes: string[]; defaults: Array<{ setting: string; values: Array<string | null> }>; net: NetCandidate[]; unplaced: LineSet } {
  const scopes: string[] = [];
  const defaults: Array<{ setting: string; values: Array<string | null> }> = [];
  const handled = new Set<number>();
  const read = yarn1RcEntries(content).entries;
  // `registry:` with its value on the line below, indented (Yarn 1.22.22 read it so): that line is the value.
  // Each entry with the line its value is on (no copy of an entry that keeps its own: a file of a quarter of a
  // million lines made the copies the slowest part of the read, review 8 S2).
  const entries: Array<Yarn1Entry & { valueLine: number }> = [];
  for (let i = 0; i < read.length; i++) {
    const e = read[i];
    const next = read[i + 1];
    entries.push(e.value === null && next && next.indent > e.indent && next.value === null ? { ...e, value: next.key, written: next.key, valueLine: next.line } : Object.assign(e, { valueLine: e.line }));
  }
  const valuesOf = (e: { value: string | null; written: string | null }) => [...new Set([e.value, e.written === null ? null : e.written.replace(/^"|"$/g, "")])];
  for (const e of entries) {
    if (e.indent > 0 || e.value === null) continue;
    // A `--` key is a command-line argument Yarn 1 applies to every command (Yarn 1.22.22 read `--registry`).
    const key = e.key.replace(/^--/, "");
    if (key === "registry") {
      defaults.push({ setting: `\`${e.key}\``, values: valuesOf(e) });
      handled.add(e.line).add(e.valueLine);
    }
    const m = /^(@[^:\s]+):registry$/i.exec(key);
    if (m) {
      handled.add(e.line).add(e.valueLine);
      if (scopeValuesPrivate(valuesOf(e), NPMRC_READERS, env)) scopes.push(m[1].toLowerCase());
    }
  }
  const net: NetCandidate[] = entries.filter((e) => !handled.has(e.line) && registryLikeKey(e.key)).map((e) => ({ setting: `\`${e.key}\``, values: e.value === null ? [null] : valuesOf(e), readers: NPMRC_READERS }));
  return { scopes, defaults, net, unplaced: unplacedLines(content, handled, /^\s*#/) };
}

/** Every key path of a parsed YAML map, with its value (the reader nests no deeper than MAX_CONFIG_NESTING, so every one). */
function yamlLeaves(map: YamlMap, prefix: string[] = [], out: Array<{ path: string[]; value: YamlValue }> = [], depth = 0): Array<{ path: string[]; value: YamlValue }> {
  for (const [key, value] of Object.entries(map)) {
    out.push({ path: [...prefix, key], value });
    if (value && typeof value === "object" && !Array.isArray(value) && depth <= MAX_CONFIG_NESTING) yamlLeaves(value, [...prefix, key], out, depth + 1);
  }
  return out;
}

/**
 * What one `.yarnrc.yml` says, read with the YAML reader npmScopes is read with (review 5, B2): the root
 * `npmRegistryServer` (the last one, in any shape: one that is not a string could not be read), the
 * scopes, and the net's candidates (every other registry-like key, at any depth) and unplaced lines.
 */
function yarnrcRead(content: string, env: NodeJS.ProcessEnv): { scopes: string[]; server: { values: Array<string | null> } | null; net: NetCandidate[]; unplaced: LineSet; unread: string | null } {
  const { map, skipped, unread } = parseYamlLines(content);
  const alias = unread === null ? scopesAnchor(map.npmScopes) : null;
  if (alias) return { scopes: [], server: null, net: [], unplaced: new Set(), unread: alias };
  const server = "npmRegistryServer" in map ? { values: [typeof map.npmRegistryServer === "string" ? map.npmRegistryServer : null] } : null;
  const scopesRead = map.npmScopes !== undefined && typeof map.npmScopes === "object" && !Array.isArray(map.npmScopes);
  const handledPath = (p: string[]) => (p.length === 1 && p[0] === "npmRegistryServer") || (scopesRead && p.length === 3 && p[0] === "npmScopes" && p[2] === "npmRegistryServer");
  const net: NetCandidate[] = yamlLeaves(map)
    .filter((l) => registryLikeKey(l.path[l.path.length - 1]) && !handledPath(l.path))
    .map((l) => ({ setting: `\`${l.path.join(".")}\``, values: [typeof l.value === "string" ? l.value : null], readers: YARNRC_READERS }));
  return { scopes: yarnrcScopesOf(map, env), server, net, unplaced: new Set(skipped), unread };
}

/**
 * Why `npmScopes` was not read whole for an anchor or an alias this reader does not follow, or null: an alias in place
 * of the whole map, or an anchor on a scope of a flow map (`{zqone: &corp {...}, zqcorp: *corp}`: the reader stops at
 * the anchored value's own brace, and every scope after it was lost without a word). An alias as one scope's value is
 * known to be that scope's (yarnrcScopesOf). Yarn 3, 4.5 and 4.19 follow all three (conformance check of 2026-12-27).
 */
function scopesAnchor(scopes: YamlValue | undefined): string | null {
  // A text where the scopes should stand (`? zq` below the key, folded into one): which there are is not known.
  if (typeof scopes === "string" && scopes !== "" && !/^[&*]/.test(scopes)) return "has an `npmScopes` in a form this server does not follow, so which scopes it maps to a private registry is not known; write each scope as `name:` with its settings on the lines below";
  const values = typeof scopes === "string" ? [scopes] : scopes && !Array.isArray(scopes) ? Object.values(scopes).filter((v) => typeof v === "string" && v.startsWith("&")) : [];
  return values.some((v) => typeof v === "string" && /^[&*]/.test(v)) ? "has a YAML anchor or alias under `npmScopes` that this server does not follow, so which scopes it maps to a private registry is not known; write each scope's `npmRegistryServer` out" : null;
}

/** Whether a registry setting of a `.yarnrc.yml` is written with a variable (a token beside it is not one). */
const yarnrcExpandsRegistry = (content: string): boolean =>
  content.includes("${") && yamlLeaves(parseYamlSubset(content)).some((l) => typeof l.value === "string" && l.value.includes("${") && registryLikeKey(l.path[l.path.length - 1]));

/**
 * The files a `.yarnrc.yml`'s `injectEnvironmentFiles` names, as written; undefined when it has no such setting, null
 * when the value is in a form not followed. (The YAML reader above keeps no block sequence, so the key is read with the
 * reader pnpm-workspace.yaml is read with.) A plain value is split at its commas, as Yarn splits one.
 */
export function yarnInjectedFiles(content: string): string[] | null | undefined {
  const lines = content.split(/\r?\n/).map((l) => stripComment(l).trimEnd());
  let found: string[] | null | undefined;
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].includes("injectEnvironmentFiles") || /^\s/.test(lines[i])) continue;
    const top = yamlKeyValue(lines[i]);
    if (top?.key !== "injectEnvironmentFiles") continue;
    const value = yamlNodeValue(lines, i, nodeEnd(lines, i, lines.length, 0, top.value), top.value);
    if (typeof value === "string") found = yarnFileList(value);
    else found = Array.isArray(value) && value.every((v) => typeof v === "string") ? value : null;
  }
  return found;
}

/** A list of files written as one value (`.env.a,.env.b`: YARN_INJECT_ENVIRONMENT_FILES, or the setting as a plain value). */
const yarnFileList = (value: string): string[] => value.split(",").map((f) => f.trim()).filter(Boolean);

/** The net's candidates of a bunfig.toml: every registry-like key path the precise reader did not read. */
function bunfigNet(read: BunfigRegistries): NetCandidate[] {
  const out: NetCandidate[] = [];
  for (const p of read.paths) {
    if (read.handledPaths.has(p)) continue;
    const segs = p.path.map((s) => s.toLowerCase());
    const leaf = segs[segs.length - 1];
    const parent = segs[segs.length - 2] ?? "";
    const grand = segs[segs.length - 3] ?? "";
    const registryLike = registryLikeKey(p.path[p.path.length - 1]) || (leaf === "url" && (registryLikeKey(parent) || grand === "scopes")) || parent === "scopes";
    if (!registryLike) continue;
    const decoded = tomlStringValue(p.value, true);
    out.push({ setting: `\`${p.path.join(".")}\``, values: decoded === null ? [null] : [...new Set([decoded, tomlStringValue(p.value, false)])], readers: BUNFIG_READERS });
  }
  return out;
}

/**
 * A default registry read more than one way: its tool's own reading (the first) judged whole, a further
 * one (the text as written) only when it names another host. Null when it is public; "no-value" when the
 * setting is there with no string value (a map, a list).
 */
export function defaultVerdict(values: ReadonlyArray<string | null>, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean = isPublicNpmRegistry): { judged: Exclude<RegistryJudgementOf, { kind: "public" }>; raw: string } | "no-value" | null {
  const [first, ...more] = values;
  if (first === undefined) return null;
  if (first === null) return "no-value";
  const judged = judgeRegistry(first, readers, env, servesPublic);
  if (judged.kind !== "public") return { judged, raw: first };
  for (const value of more) {
    const other = value === null ? null : judgeRegistry(value, readers, env, servesPublic);
    if (value !== null && other?.kind === "private") return { judged: other, raw: value };
  }
  return null;
}

type RegistryJudgementOf = ReturnType<typeof judgeRegistry>;

/** The npm package managers' configuration files the rules read, by format. */
export type NpmConfigKind = "npmrc" | "yarnrc" | "yarn1" | "bunfig";

/** What one npm configuration file says, as the rules read it: its scopes, its default registries, the net's candidates, the files it names. */
export interface NpmConfigRead {
  scopes: string[];
  defaults: Array<{ values: Array<string | null>; readers: readonly RegistryReader[] }>;
  net: NetCandidate[];
  follow: NpmrcRead["follow"];
  /**
   * Set when the file was not read whole (past a size, line or nesting bound, config-limits.ts; a TOML value
   * that never closes): completes "<file> ...". What it sets is not known, so npm under its folder is not
   * public (review 8: such a file threw, or took minutes).
   */
  unread: string | null;
}

/** The read of a file that was not read whole: nothing in it is known. */
const unreadConfig = (unread: string): NpmConfigRead => ({ scopes: [], defaults: [], net: [], follow: [], unread });

/**
 * One npm configuration file read precisely (its tool's parser) and by the net (registry-spellings.ts):
 * `.npmrc` and pnpm's rc (npmrc), `.yarnrc.yml` (yarnrc), Yarn 1's `.yarnrc` (yarn1), bunfig.toml (bunfig).
 * PrivatePackageRules reads every such file through this. Never throws on any text, and stays linear in it.
 */
export function npmConfigFile(kind: NpmConfigKind, text: string, env: NodeJS.ProcessEnv): NpmConfigRead {
  const bound = configTextBound(text);
  if (bound) return unreadConfig(bound);
  if (kind === "npmrc") {
    const rc = npmrcRead(text, env);
    return { scopes: rc.scopes, defaults: rc.defaultValues.length > 0 ? [{ values: rc.defaultValues, readers: NPMRC_READERS }] : [], net: [...rc.net, ...rawCandidates(text, rc.unplaced)], follow: rc.follow, unread: null };
  }
  if (kind === "yarnrc") {
    const rc = yarnrcRead(text, env);
    if (rc.unread) return unreadConfig(rc.unread);
    return { scopes: rc.scopes, defaults: rc.server ? [{ values: rc.server.values, readers: YARNRC_READERS }] : [], net: [...rc.net, ...rawCandidates(text, rc.unplaced)], follow: [], unread: null };
  }
  if (kind === "yarn1") {
    const rc = yarn1RcRead(text, env);
    return { scopes: rc.scopes, defaults: rc.defaults.map((d) => ({ values: d.values, readers: NPMRC_READERS })), net: [...rc.net, ...rawCandidates(text, rc.unplaced)], follow: [], unread: null };
  }
  const bunfig = bunfigRegistries(text, env);
  if (bunfig.unread) return unreadConfig(bunfig.unread);
  return { scopes: bunfig.scopes, defaults: bunfig.defaults.map((d) => ({ values: d.values, readers: BUNFIG_READERS })), net: [...bunfigNet(bunfig), ...rawCandidates(text, unplacedLines(text, bunfig.handled, /^\s*#/))], follow: [], unread: null };
}

/** Whether one npm configuration file, read as the rules read it, makes npm private where it applies: a default registry or a net hit that is not public, or a file that could not be read whole. */
export function npmConfigFilePrivate(kind: NpmConfigKind, text: string, env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean = isPublicNpmRegistry): boolean {
  const read = npmConfigFile(kind, text, env);
  return read.unread !== null || read.defaults.some((d) => defaultVerdict(d.values, d.readers, env, servesPublic) !== null) || registryNetHits(read.net, env, servesPublic).length > 0;
}

/** The raw half of the net for one file: URLs on its unplaced lines beside a registry-like key, as candidates. */
function rawCandidates(content: string, unplaced: LineSet): NetCandidate[] {
  return rawRegistryUrls(content, unplaced).map((u) => ({ setting: `a registry URL on line ${u.line + 1}`, values: [u.url], readers: [literalReading] }));
}

// ---------------------------------------------------------------------------------------------
// .yarnrc.yml: a small YAML reader (block mappings at any indentation, flow mappings, quoted and
// plain scalars, comments). No YAML library is a dependency; this is the subset yarnrc files use.
// ---------------------------------------------------------------------------------------------

type YamlValue = string | YamlMap | YamlValue[];
interface YamlMap {
  [key: string]: YamlValue;
}

/**
 * A YAML map with no prototype: a key is stored as a key whatever it is. On a plain object a `__proto__` key holding
 * a map replaced the map's prototype instead, and every reader that lists the keys missed it: an `npmScopes` entry
 * `__proto__` mapped to a private registry was not read as private (review 9, F1).
 */
function newYamlMap(): YamlMap {
  return Object.create(null) as YamlMap;
}

const unquote = (s: string) => {
  const t = s.trim();
  return (t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")) ? t.slice(1, -1) : t;
};

/**
 * A YAML scalar's value as js-yaml (Yarn 2+'s parser) reads it: double quotes with their escapes read
 * (`\x40` is `@`: review 5, B11), single quotes with `''` read as `'`, a plain scalar as it is.
 */
const scalarValue = (s: string): string => {
  const t = s.trim();
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) return yamlUnescape(t.slice(1, -1));
  if (t.length >= 2 && t.startsWith("'") && t.endsWith("'")) return t.slice(1, -1).replace(/''/g, "'");
  return t;
};

/** A value without its YAML properties (an anchor `&name`, a tag `!!str`), which do not change a scalar's text. */
const withoutProperties = (rest: string): string => rest.replace(/^(?:[&!]\S*(?:\s+|$))+/, "");

/** A block scalar's header (`|`, `>-`, `|+2`). */
const BLOCK_SCALAR = /^[|>][-+0-9]*$/;

/** A YAML document marker or directive line (`---`, `...`, `%YAML 1.2`), which holds no mapping entry. */
const isDocumentMarker = (line: string): boolean => /^(?:---|\.\.\.)(?:\s|$)/.test(line) || line.startsWith("%");

/**
 * A flow collection (`{ a: { b: "c" } }`, `[x, y]`) or a scalar, from `text` at `pos`. Nested no deeper
 * than MAX_CONFIG_NESTING: past it the reading stops and `deep` is set (the caller fails closed). It recursed
 * once per bracket, and 10,000 `[` overflowed the stack out of PrivatePackageRules (review 8, B7).
 */
function parseFlow(text: string, start = 0): { value: YamlValue; end: number; deep?: true; open?: true } {
  let i = start;
  let level = 0;
  let deep = false;
  // Set when the text ended inside a collection: what it swallowed on the way is not read (parseYamlLines).
  let open = false;
  const ws = () => {
    while (i < text.length && /\s/.test(text[i])) i++;
  };
  const scalar = (stops: string): string => {
    ws();
    if (text[i] === '"' || text[i] === "'") {
      const q = text[i++];
      const from = i;
      // A double-quoted scalar escapes with a backslash; its escapes are read (yamlUnescape).
      while (i < text.length && text[i] !== q) i += q === '"' && text[i] === "\\" ? 2 : 1;
      const out = text.slice(from, i);
      i++;
      return q === '"' ? yamlUnescape(out) : out.replace(/''/g, "'");
    }
    const from = i;
    while (i < text.length && !stops.includes(text[i])) i++;
    return text.slice(from, i).trim();
  };
  const value = (): YamlValue => {
    ws();
    if ((text[i] === "{" || text[i] === "[") && ++level > MAX_CONFIG_NESTING) {
      deep = true;
      i = text.length;
      return "";
    }
    if (text[i] === "{") {
      i++;
      const map = newYamlMap();
      for (;;) {
        ws();
        if (text[i] === "}") {
          i++;
          level--;
          return map;
        }
        if (i >= text.length) {
          open = true;
          return map;
        }
        const key = scalar(":,}");
        ws();
        if (text[i] === ":") {
          i++;
          map[key] = value();
        } else map[key] = "";
        ws();
        if (text[i] === ",") i++;
      }
    }
    if (text[i] === "[") {
      i++;
      const list: YamlValue[] = [];
      for (;;) {
        ws();
        if (text[i] === "]" || i >= text.length) {
          open ||= i >= text.length;
          i++;
          level--;
          return list;
        }
        const at = i;
        list.push(value());
        ws();
        if (text[i] === ",") i++;
        // A `}` where an item should be (`[}`) is no item: passed over. It was read as an empty item without
        // moving on, again and again, and a `.yarnrc.yml` line `a: [}` hung the server (6.7.2 too).
        else if (i === at) i++;
      }
    }
    return scalar(",}]");
  };
  const v = value();
  return { value: v, end: i, ...(deep ? { deep: true as const } : {}), ...(open ? { open: true as const } : {}) };
}

/** Where the quoted scalar that opens `text` ends (the index after its closing quote), or -1. A double-quoted one may escape with a backslash. */
function quotedEnd(text: string): number {
  const quote = text[0];
  if (quote !== '"' && quote !== "'") return -1;
  for (let i = 1; i < text.length; i++) {
    if (quote === '"' && text[i] === "\\") i++;
    else if (text[i] === quote) return i + 1;
  }
  return -1;
}

const isSpaceChar = (c: string | undefined): boolean => c !== undefined && /\s/.test(c);

/**
 * `key: value` or `key:` on one YAML line: the key quoted, or plain up to its first `:`, which the
 * line's end or whitespace must follow. Null for any other line. Read by position, so a long run of
 * blanks in a line is walked once.
 */
function yamlMapEntry(line: string): { key: string; rest: string } | null {
  const text = line.trim();
  const after = (colon: number): string | null => {
    const rest = text.slice(colon + 1);
    return rest === "" || isSpaceChar(rest[0]) ? rest.trim() : null;
  };
  const closed = quotedEnd(text);
  if (closed > 0) {
    let i = closed;
    while (isSpaceChar(text[i])) i++;
    const rest = text[i] === ":" ? after(i) : null;
    if (rest !== null) return { key: text.slice(0, closed), rest };
  }
  const colon = text.indexOf(":");
  if (colon <= 0) return null;
  const rest = after(colon);
  return rest === null ? null : { key: text.slice(0, colon), rest };
}

/** The mappings of a YAML document (the subset above). */
export function parseYamlSubset(content: string): YamlMap {
  return parseYamlLines(content).map;
}

/**
 * How many brackets of a flow collection are open after each line it is given: those inside a quoted scalar are text. Counted
 * too, the `[` of `logFilters: [{text: "request to [", level: discard}]` never closed, the rest of the file was taken into that
 * value, and the private registry set below it was lost without a word (review of 2027-01-02). A quote opens a scalar only
 * where one can start, as parseFlow reads it: the apostrophe of `don't` is a letter.
 */
function flowCounter(): (line: string) => number {
  let depth = 0;
  let quote = "";
  let starts = true;
  return (line) => {
    for (let i = 0; i < line.length; i++) {
      const c = line[i];
      if (quote !== "") {
        if (c === "\\" && quote === '"') i++;
        else if (c === quote && quote === "'" && line[i + 1] === "'") i++;
        else if (c === quote) quote = "";
        continue;
      }
      if (isSpaceChar(c)) continue;
      if (starts && (c === '"' || c === "'")) quote = c;
      else if (c === "{" || c === "[") depth++;
      else if (c === "}" || c === "]") depth--;
      starts = "{[,:".includes(c);
    }
    return depth;
  };
}

/**
 * The mappings of a YAML document, and the lines it could not place (`skipped`: a sequence item, a line
 * that is no `key: value`), which the net reads for registry URLs (registry-spellings.ts). Lines end at
 * CR, LF or both, as js-yaml ends them (a `.yarnrc.yml` saved with CR alone read as one line: review 5,
 * B2). A document that is one flow mapping, a value on the lines under its key (plain or quoted), a block
 * scalar (`|`, `>`), an anchor or tag before a value, a quoted key with escapes (`"npm\u0052egistryServer"`)
 * and a one-line explicit key (`? npmRegistryServer` then `: <url>`: review 8, B8) are read as js-yaml
 * reads them.
 *
 * One pass: each line's indentation and the end of the block under it are worked out once (the block was
 * walked again for every key above it, cubic on an indentation staircase: review 8, the MAJOR). A file past
 * a size, line or nesting bound is `unread` (config-limits.ts), and the caller fails closed.
 */
export function parseYamlLines(content: string): { map: YamlMap; skipped: number[]; unread: string | null } {
  const root = newYamlMap();
  const skipped: number[] = [];
  const bound = configTextBound(content);
  if (bound) return { map: root, skipped, unread: bound };
  const stack: Array<{ indent: number; map: YamlMap }> = [{ indent: -1, map: root }];
  const lines = content.split(/\r\n|\r|\n/);
  const indents = lines.map((l) => l.length - l.trimStart().length);
  const codes: Array<string | undefined> = [];
  const code = (n: number): string => (codes[n] ??= stripComment(lines[n]));
  // The end (exclusive) of the block under each line: the next line, not blank, indented no further. One pass with a stack.
  const blockEnd = new Array<number>(lines.length).fill(lines.length);
  const open: number[] = [];
  for (let j = 0; j < lines.length; j++) {
    if (!lines[j].trim()) continue;
    while (open.length > 0 && indents[open[open.length - 1]] >= indents[j]) blockEnd[open.pop() as number] = j;
    open.push(j);
  }
  // A document that is one flow mapping: `{npmRegistryServer: "..."}`, on one line or many.
  let first = -1;
  for (let n = 0; n < lines.length && first < 0; n++) {
    const t = code(n).trim();
    if (t !== "" && !isDocumentMarker(t)) first = n;
  }
  if (first >= 0 && code(first).trim().startsWith("{")) {
    const text = lines.slice(first).map((_, k) => code(first + k).trim()).join(" ");
    const { value, end, deep, open: cut } = parseFlow(text);
    if (deep) return { map: root, skipped, unread: BOUND_WORDS.nesting };
    if (typeof value === "object" && !Array.isArray(value)) {
      if (cut || text.slice(end).trim()) for (let n = first; n < lines.length; n++) skipped.push(n);
      return { map: value, skipped, unread: null };
    }
  }
  // Set once a flow value did not close: no later one is looked for past its own line (one pass).
  let unclosed = false;
  const notEntry = (n: number) => !yamlMapEntry(code(n)) && !code(n).trim().startsWith("-");
  for (let n = 0; n < lines.length; n++) {
    const line = code(n);
    const trimmed = line.trim();
    if (!trimmed || isDocumentMarker(trimmed)) continue;
    if (trimmed.startsWith("-")) {
      skipped.push(n);
      continue;
    }
    const indent = indents[n];
    let entry = yamlMapEntry(line);
    if (!entry && /^\?(?:\s|$)/.test(trimmed)) {
      // An explicit key on one line, its value on the next line that starts `:` at the same indentation.
      let m = n + 1;
      while (m < lines.length && !code(m).trim()) m++;
      const valueLine = m < lines.length ? code(m).trim() : "";
      if (indents[m] === indent && /^:(?:\s|$)/.test(valueLine)) {
        entry = { key: trimmed.slice(1).trim(), rest: valueLine.slice(1).trim() };
        n = m;
      }
    }
    if (!entry) {
      skipped.push(n);
      continue;
    }
    while (stack.length > 1 && stack[stack.length - 1].indent >= indent) stack.pop();
    const parent = stack[stack.length - 1].map;
    // A quoted key is read as its value is: a double-quoted one with its escapes read (review 8, B8).
    const key = scalarValue(entry.key);
    let rest = withoutProperties(entry.rest);
    // The lines under this key that are indented further: its value, when they are not entries of their own.
    // A blank line goes on; a comment line indented no further than the key ends the value, as in YAML.
    const end = blockEnd[n];
    if (!rest) {
      let next = n + 1;
      // (Past a line that holds a tag or an anchor alone: they belong to the value below it.)
      for (; next < lines.length; next++) {
        if (!code(next).trim()) continue;
        if (indents[next] <= indent || withoutProperties(code(next).trim())) break;
        n = next;
      }
      // A flow collection that starts on the line below its key, as Prettier writes a long one: it is this key's value. Its lines folded
      // into one plain text, the scope it gives was no map, and its private registry was lost without a word (review of 2027-01-02).
      const below = next < lines.length && indents[next] > indent ? withoutProperties(code(next).trim()) : "";
      if (/^[[{]/.test(below)) {
        rest = below;
        n = next;
      }
    }
    if (!rest) {
      let next = n + 1;
      while (next < lines.length && !code(next).trim()) next++;
      if (next < lines.length && indents[next] > indent && notEntry(next)) {
        // `npmRegistryServer:` with the value on the line(s) below (review 5, B2): plain lines fold into one.
        const parts = lines.slice(next, end).map((_, k) => code(next + k).trim()).filter(Boolean);
        parent[key] = scalarValue(parts.join(" "));
        n = end - 1;
        continue;
      }
      const child = newYamlMap();
      parent[key] = child;
      stack.push({ indent, map: child });
      if (stack.length > MAX_CONFIG_NESTING + 1) return { map: root, skipped, unread: BOUND_WORDS.nesting };
      continue;
    }
    if (BLOCK_SCALAR.test(rest)) {
      // `|` keeps the line ends, `>` folds them into spaces; the text is the lines indented under the key.
      const body = lines.slice(n + 1, end).map((l) => l.trim());
      parent[key] = (rest.startsWith("|") ? body.join("\n") : body.filter(Boolean).join(" ")).trim();
      n = end - 1;
      continue;
    }
    if (rest.startsWith("{") || rest.startsWith("[")) {
      // A flow collection may span lines: read until its brackets balance.
      const count = flowCounter();
      let depth = count(rest);
      const parts = [rest];
      let last = n;
      while (depth > 0 && !unclosed && last + 1 < lines.length) {
        const next = code(++last);
        depth = count(next);
        parts.push(next.trim());
      }
      const text = parts.join(" ");
      const flow = parseFlow(text);
      if (flow.deep) return { map: root, skipped, unread: BOUND_WORDS.nesting };
      if (depth > 0 || flow.open) {
        // It never closes: the lines under it are read as their own, and this one is the net's.
        unclosed = true;
        skipped.push(n);
        continue;
      }
      if (text.slice(flow.end).trim()) for (let k = n; k <= last; k++) skipped.push(k);
      n = last;
      parent[key] = flow.value;
      continue;
    }
    // A plain or quoted value that runs on to lines indented under its key folds them in, as js-yaml does.
    // Each line is looked at once: the walk stops at the first entry under the key.
    let folds = end > n + 1;
    for (let j = n + 1; folds && j < end; j++) if (!notEntry(j)) folds = false;
    if (folds) {
      rest = [rest, ...lines.slice(n + 1, end).map((_, k) => code(n + 1 + k).trim())].filter(Boolean).join(" ");
      n = end - 1;
    }
    parent[key] = scalarValue(rest);
  }
  return { map: root, skipped, unread: null };
}

/** A scope as `@acme`, from `acme`, `@acme` or `"@acme"`. */
const scopeName = (raw: string): string => `@${raw.trim().replace(/^@/, "").toLowerCase()}`;

/**
 * Scopes a `.yarnrc.yml` maps to a registry server other than the public one
 * (`npmScopes.<scope>.npmRegistryServer`), the server read as Yarn expands its variables. A server in
 * any other shape than a string (a map, a list: the value Yarn would read is not known) is not public.
 */
export function yarnrcPrivateScopes(content: string, env: NodeJS.ProcessEnv = process.env): string[] {
  return yarnrcScopesOf(parseYamlSubset(content), env);
}

function yarnrcScopesOf(map: YamlMap, env: NodeJS.ProcessEnv): string[] {
  const scopes = map.npmScopes;
  if (!scopes || typeof scopes !== "object" || Array.isArray(scopes)) return [];
  const out: string[] = [];
  for (const [scope, conf] of Object.entries(scopes)) {
    // `acme: *corp`: the alias is not followed, so the scope's registry is not known, and it is not taken for the public one.
    // Any other text in place of its settings (one this reader did not take for a map) says as little of it.
    if (typeof conf === "string" && conf !== "") out.push(scopeName(scope));
    if (!conf || typeof conf !== "object" || Array.isArray(conf) || !("npmRegistryServer" in conf)) continue;
    const server = conf.npmRegistryServer;
    if (typeof server !== "string" || (server && !scopeRegistryPublic(server, YARNRC_READERS, env))) out.push(scopeName(scope));
  }
  return out;
}

/** A path of TOML segments, compared whole (`install.registry.url`). */
const tomlPathIs = (path: readonly string[], ...want: string[]): boolean => path.length === want.length && want.every((w, i) => path[i] === w);

/** What bunfigRegistries read. */
export interface BunfigRegistries {
  /** Scopes mapped to a registry that is not public. */
  scopes: string[];
  /** The default registry, the last one written (`[install] registry` in any shape Bun reads), as written. */
  registry: string | null;
  /** Every default registry setting, each with its readings (a basic string's escapes read, and as written), and the line it is on. */
  defaults: Array<{ setting: string; values: Array<string | null>; line: number }>;
  /** Lines the precise reader read (a scope's or the default registry's), which the net leaves to it. */
  handled: Set<number>;
  /** The key paths it read. */
  handledPaths: Set<TomlPath>;
  /** Every key path (the net reads them all). */
  paths: TomlPath[];
  /** Lines that are no header and no `key = value`. */
  ignored: number[];
  /** Set when the file was not read whole (registry-spellings.ts TomlRead.unread). */
  unread: string | null;
}

/**
 * bunfig.toml: the scopes `install.scopes` maps to a registry other than the public one (a URL string,
 * `{ url = ... }`, an `[install.scopes.<scope>]` table, or dotted keys: `install.scopes.acme = ...`,
 * `"@acme".url = ...`), and the default registry, `install.registry` as a string or with a `url` key, in
 * every TOML spelling (`[install.registry]` table, `registry.url` under `[install]`, `install.registry` at
 * the root, a multi-line string). Bun installed `@acme/ui` from a private registry and the server sent it
 * to OSV.dev and npm (blind audit round 4); Bun 1.3.14 read the three dotted and table spellings of the
 * default registry that the old line reader did not (review 5, B4). A scope's URL is read as Bun expands
 * one (`$NAME`, registry-env.ts); the default registry is returned as written.
 */
export function bunfigRegistries(content: string, env: NodeJS.ProcessEnv = process.env): BunfigRegistries {
  const scopes: string[] = [];
  const defaults: BunfigRegistries["defaults"] = [];
  const handled = new Set<number>();
  const handledPaths = new Set<TomlPath>();
  const { paths, ignored, unread } = tomlPaths(content, "bun");
  const readings = (value: string): Array<string | null> => {
    const decoded = tomlStringValue(value, true);
    const written = tomlStringValue(value, false);
    return decoded === null ? [null] : [...new Set([decoded, written])];
  };
  for (const p of paths) {
    if (tomlPathIs(p.path, "install", "registry") || tomlPathIs(p.path, "install", "registry", "url")) {
      defaults.push({ setting: p.path.join("."), values: readings(p.value), line: p.line });
      handled.add(p.line);
      handledPaths.add(p);
      continue;
    }
    const scoped = p.path.length >= 3 && p.path[0] === "install" && p.path[1] === "scopes" && (p.path.length === 3 || (p.path.length === 4 && p.path[3] === "url"));
    if (!scoped) continue;
    const url = tomlStringValue(p.value, true);
    if (url === null) continue;
    handled.add(p.line);
    handledPaths.add(p);
    if (scopeValuesPrivate(readings(p.value), BUNFIG_READERS, env)) scopes.push(scopeName(p.path[2]));
  }
  const last = defaults[defaults.length - 1];
  return { scopes: [...new Set(scopes)], registry: last?.values[0] ?? null, defaults, handled, handledPaths, paths, ignored, unread };
}

/** The registry label of a pnpm-workspace.yaml setting this reader cannot follow and that names no URL (PrivateSetting.unread). */
const UNREAD_REGISTRY = "a registry pnpm-workspace.yaml sets";

/** What pnpmWorkspaceRegistries read from one pnpm-workspace.yaml. */
export interface PnpmWorkspaceRegistries {
  /** Scopes mapped to a registry that is not public. */
  scopes: string[];
  /** The default registry (null when none is set). */
  registry: string | null;
  /**
   * Set when a `registry`, `registries` or `namedRegistries` value is in a form this reader does not
   * fully understand (an anchor or alias, a block scalar, a tag, a key it does not know): pnpm may
   * fetch every name from a registry this server cannot name, so the caller treats npm as having a
   * non-public default registry (fail closed). `url` is the first non-public URL in that value, if any.
   */
  unread?: { url: string | null };
  /** Set when the file is past a size or line bound (config-limits.ts) and was not read: completes "<file> ...". */
  bound?: string;
}

/** `key: value`, the key quoted or plain; a plain key ends at the first `:` followed by a space or the line's end, so a URL key (`https://npm.acme.dev/:`) is read whole. */
function yamlKeyValue(l: string): { key: string; value: string } | null {
  const text = l.trim();
  const ends = (colon: number) => colon + 1 === text.length || isSpaceChar(text[colon + 1]);
  const closed = quotedEnd(text);
  // A quoted key is read as YAML reads it, escapes included (review 8, B8).
  if (closed > 0 && text[closed] === ":" && ends(closed)) return { key: scalarValue(text.slice(0, closed)), value: text.slice(closed + 1).trim() };
  for (let colon = text.indexOf(":", 1); colon > 0; colon = text.indexOf(":", colon + 1)) {
    if (ends(colon)) return { key: scalarValue(text.slice(0, colon)), value: text.slice(colon + 1).trim() };
  }
  return null;
}

/** Whether a flow collection's brackets (outside quotes) balance. */
function flowDepth(text: string): number {
  let depth = 0;
  let quote: string | null = null;
  for (const c of text) {
    if (quote) {
      if (c === quote) quote = null;
    } else if (c === '"' || c === "'") quote = c;
    else if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") depth--;
  }
  return depth;
}

/** A YAML feature this reader does not follow: an anchor, alias, tag, block scalar, complex key or directive. */
const UNFOLLOWED = /^[&*!|>?%`]/;
const followedKey = (k: string) => k !== "<<" && !UNFOLLOWED.test(k);

/** A whole flow collection, else undefined (unbalanced, trailing text, or an anchor, alias or tag inside). */
function strictFlow(text: string): YamlValue | undefined {
  if (flowDepth(text) !== 0) return undefined;
  const { value, end, deep } = parseFlow(text);
  if (deep || text.slice(end).trim()) return undefined;
  const plain = (v: YamlValue): boolean => (typeof v === "string" ? !UNFOLLOWED.test(v) : Array.isArray(v) ? v.every(plain) : Object.entries(v).every(([k, x]) => followedKey(k) && plain(x)));
  return plain(value) ? value : undefined;
}

const indentOf = (l: string) => l.length - l.trimStart().length;
const isItem = (l: string) => /^-(?:\s|$)/.test(l.trimStart());
const hasContent = (lines: readonly string[], from: number, to: number) => lines.slice(from, to).some((l) => l.trim());

/** The end (exclusive) of the node on line `at` with inline `text`: the lines below it indented past `indent`, and (no inline text) a same-indent block sequence. */
function nodeEnd(lines: readonly string[], at: number, to: number, indent: number, text: string, items = !text): number {
  let j = at + 1;
  // A flow collection runs to the line its brackets balance on, whatever that line's indentation
  // (`registries: {` ... `}` at column 0), then any lines indented below it (trailing text, unread).
  if (text.startsWith("{") || text.startsWith("[")) {
    let depth = flowDepth(text);
    while (depth > 0 && j < to) depth += flowDepth(lines[j++]);
    while (j < to && (!lines[j].trim() || indentOf(lines[j]) > indent)) j++;
    return j;
  }
  while (j < to && (!lines[j].trim() || indentOf(lines[j]) > indent)) j++;
  if (!items || hasContent(lines, at + 1, j)) return j;
  while (j < to && (!lines[j].trim() || indentOf(lines[j]) > indent || (indentOf(lines[j]) === indent && isItem(lines[j])))) j++;
  return j;
}

/** The value of the node on line `at` whose inline text is `text` and whose lines end at `end`. */
function yamlNodeValue(lines: readonly string[], at: number, end: number, text: string, depth = 0): YamlValue | undefined {
  if (text.startsWith("{") || text.startsWith("[")) return strictFlow([text, ...lines.slice(at + 1, end).map((l) => l.trim())].join(" "));
  // A plain scalar continued on the next lines, or an anchor, alias, tag or block scalar: not followed.
  if (text) return hasContent(lines, at + 1, end) || UNFOLLOWED.test(text) ? undefined : unquote(text);
  return yamlBlock(lines, at + 1, end, depth + 1);
}

/**
 * The value of a block YAML node: the lines `from`..`to` (comment-stripped), every one indented more
 * than its parent. Block maps, block sequences of scalars or flow collections, flow collections that
 * span lines, plain and quoted scalars. Undefined for anything else, so the caller can fail closed;
 * also past MAX_CONFIG_NESTING levels (each level walks its lines once, so the whole read is linear in
 * the file for a bounded depth, and the recursion cannot overflow the stack: review 8).
 */
function yamlBlock(lines: readonly string[], from: number, to: number, depth = 0): YamlValue | undefined {
  if (depth > MAX_CONFIG_NESTING) return undefined;
  let i = from;
  while (i < to && !lines[i].trim()) i++;
  if (i >= to) return "";
  const indent = indentOf(lines[i]);
  const sequence = isItem(lines[i]);
  const map = newYamlMap();
  const list: YamlValue[] = [];
  while (i < to) {
    const line = lines[i];
    if (!line.trim()) {
      i++;
      continue;
    }
    if (indentOf(line) !== indent) return undefined;
    let text: string;
    let key: string | null = null;
    if (sequence) {
      if (!isItem(line)) return undefined;
      text = line.trimStart().slice(1).trim();
    } else {
      const kv = yamlKeyValue(line);
      if (!kv || !followedKey(kv.key)) return undefined;
      key = kv.key;
      text = kv.value;
    }
    // The node's own lines: those below it indented further, and (a map entry with no inline value)
    // a block sequence at its own indentation, which YAML allows (`scopes:` then `- "@acme"`).
    const j = nodeEnd(lines, i, to, indent, text, !sequence && !text);
    const value = yamlNodeValue(lines, i, j, text, depth);
    if (value === undefined) return undefined;
    if (sequence) list.push(value);
    else map[key as string] = value;
    i = j;
  }
  return sequence ? list : map;
}

const isUrl = (v: YamlValue | undefined): boolean => typeof v === "string" && /^https?:\/\/[^\s/]+/i.test(v);

/**
 * pnpm-workspace.yaml: pnpm v10+ reads registry settings from it (pnpm.io/settings: "Env variables
 * are not expanded in settings of pnpm-workspace.yaml that define registry URLs: registry and the URL
 * values of registries and namedRegistries"), in either shape of `registries` (pnpm.io/registries):
 * scope to URL (`default: <url>`, `"@acme": <url>`) or URL-keyed (`<url>: { scopes: ["@acme"] }`,
 * where a bare `"@"` routes the default registry). Only `.npmrc` was read, so a scope or default
 * registry set here let private names reach OSV.dev and npm (pre-publish round 10, W4). A flow map
 * or sequence that spans lines was not read either, and `zqx-newlib` went to OSV.dev and npm; any
 * value of these keys this reader cannot follow is now `unread` and the caller fails closed
 * (pre-publish round 10, W10).
 */
export function pnpmWorkspaceRegistries(content: string): PnpmWorkspaceRegistries {
  const scopes: string[] = [];
  let registry: string | null = null;
  let unread = false;
  const raw: string[] = [];
  // Past a size or line bound the file is not read (config-limits.ts), and fails closed.
  const bound = configTextBound(content);
  if (bound) return { scopes, registry, unread: { url: null }, bound };
  const lines = content.split(/\r?\n/).map((l) => stripComment(l).trimEnd());
  const note = (scope: string, url: string) => {
    const s = scope.trim();
    if (s === "default" || s === "@") registry = url;
    else if (s.startsWith("@")) {
      if (!isPublicNpmRegistry(url)) scopes.push(s.toLowerCase());
    } else unread = true;
  };
  const registries = (value: YamlValue) => {
    if (value === "") return;
    if (typeof value === "string" || Array.isArray(value)) return void (unread = true);
    for (const [k, v] of Object.entries(value)) {
      if (typeof v === "string" && isUrl(v)) note(k, v);
      else if (isUrl(k) && (v === "" || (typeof v === "object" && !Array.isArray(v)))) {
        // URL-keyed: the registry's own fields; `scopes` a list of strings, or absent.
        const listed = typeof v === "object" ? v.scopes : undefined;
        if (listed === undefined) continue;
        if (!Array.isArray(listed) || !listed.every((s) => typeof s === "string")) unread = true;
        else for (const s of listed as string[]) note(s, k);
      } else unread = true;
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim() || /^\s/.test(line)) continue;
    const top = yamlKeyValue(line);
    if (!top || !["registry", "registries", "namedRegistries"].includes(top.key)) continue;
    const end = nodeEnd(lines, i, lines.length, 0, top.value);
    pushAll(raw, lines.slice(i, end));
    const value = yamlNodeValue(lines, i, end, top.value);
    i = end - 1;
    if (value === undefined) unread = true;
    else if (top.key === "registry") {
      if (typeof value === "string" && isUrl(value)) registry = value;
      else if (value !== "") unread = true;
    } else if (top.key === "registries") registries(value);
    // namedRegistries: aliases (`work:pkg@1`) mapped to URLs, which no default or scope follows.
    else if (value !== "" && (typeof value !== "object" || Array.isArray(value) || !Object.values(value).every(isUrl))) unread = true;
  }
  if (!unread) return { scopes: [...new Set(scopes)], registry };
  const url = (raw.join("\n").match(/https?:\/\/[^\s"',}\]]+/gi) ?? []).find((u) => !isPublicNpmRegistry(u)) ?? null;
  return { scopes: [...new Set(scopes)], registry, unread: { url } };
}

/** The `go env -w` file: GOENV, else the user config directory's `go/env`; null when off. */
function goEnvPath(env: NodeJS.ProcessEnv): string | null {
  if (env.GOENV === "off") return null;
  return env.GOENV || defaultGoEnvFile(env);
}

/** KEY=VALUE pairs of a `go env -w` file's text. */
function goEnvPairs(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split(/\r?\n/)) {
    const m = /^\s*([A-Z0-9_]+)\s*=\s*(?!\s)(.*)$/.exec(line);
    if (m) out[m[1]] = m[2].trim();
  }
  return out;
}

function defaultGoEnvFile(env: NodeJS.ProcessEnv): string | null {
  const home = env.HOME || env.USERPROFILE || os.homedir();
  if (process.platform === "win32") return env.APPDATA ? path.join(env.APPDATA, "go", "env") : null;
  if (process.platform === "darwin") return home ? path.join(home, "Library", "Application Support", "go", "env") : null;
  const config = env.XDG_CONFIG_HOME || (home ? path.join(home, ".config") : null);
  return config ? path.join(config, "go", "env") : null;
}

/**
 * A pattern from the environment or a configuration file longer than this is cut there and ends in
 * `*`: whatever the whole pattern could match, the cut one matches too, so a name is only ever
 * more private for it.
 */
const MAX_PATTERN = 1024;

type GlobToken = { kind: "star" } | { kind: "any" } | { kind: "literal"; char: string } | { kind: "class"; negated: boolean; ranges: Array<[string, string]> };

/**
 * One path element of a Go path.Match pattern as tokens: `*` (any run), `?` (any one character),
 * `[a-z]` and `[^a-z]` classes, a backslash before a character (that character). Null for a
 * malformed pattern (a class left open or empty), which path.Match rejects; `open` (a pattern cut
 * at MAX_PATTERN) reads what is left of an unfinished class or escape as `*`.
 */
function elementTokens(pattern: string, open: boolean): GlobToken[] | null {
  const chars = Array.from(pattern);
  const tokens: GlobToken[] = [];
  const star = () => {
    if (tokens[tokens.length - 1]?.kind !== "star") tokens.push({ kind: "star" });
  };
  for (let i = 0; i < chars.length; i++) {
    const c = chars[i];
    if (c === "*") star();
    else if (c === "?") tokens.push({ kind: "any" });
    else if (c === "\\") {
      if (i + 1 >= chars.length) {
        if (!open) return null;
        star();
      } else tokens.push({ kind: "literal", char: chars[++i] });
    } else if (c === "[") {
      let j = i + 1;
      const negated = chars[j] === "^";
      if (negated) j++;
      const ranges: Array<[string, string]> = [];
      let closed = false;
      while (j < chars.length) {
        if (chars[j] === "]" && ranges.length > 0) {
          closed = true;
          break;
        }
        let lo = chars[j++];
        if (lo === "\\" && j < chars.length) lo = chars[j++];
        let hi = lo;
        if (chars[j] === "-" && j + 1 < chars.length && chars[j + 1] !== "]") {
          hi = chars[j + 1];
          j += 2;
          if (hi === "\\" && j < chars.length) hi = chars[j++];
        }
        ranges.push([lo, hi]);
      }
      if (!closed) {
        if (!open) return null;
        star();
        break;
      }
      tokens.push({ kind: "class", negated, ranges });
      i = j;
    } else tokens.push({ kind: "literal", char: c });
  }
  if (open) star();
  return tokens;
}

const tokenTakes = (token: GlobToken, char: string): boolean =>
  token.kind === "any" || (token.kind === "literal" ? token.char === char : token.kind === "class" && token.ranges.some(([lo, hi]) => lo <= char && char <= hi) !== token.negated);

/**
 * Whether the tokens match the whole of `chars`: one position in each, and the last `*` to return
 * to. At most pattern x text steps, whatever the pattern (a regular expression built from the same
 * pattern took time exponential in its number of `*` against a name that does not match).
 */
function tokensMatch(tokens: readonly GlobToken[], chars: readonly string[]): boolean {
  let p = 0;
  let t = 0;
  let starAt = -1;
  let starText = 0;
  while (t < chars.length) {
    const token = tokens[p];
    if (token?.kind === "star") {
      starAt = p++;
      starText = t;
    } else if (token && tokenTakes(token, chars[t])) {
      p++;
      t++;
    } else if (starAt >= 0) {
      p = starAt + 1;
      t = ++starText;
    } else return false;
  }
  while (tokens[p]?.kind === "star") p++;
  return p === tokens.length;
}

/** Go's path.Match for one path element: `*` and `?` never cross `/` (an element holds none), `[...]` classes. */
function elementMatch(pattern: string, value: string, open = false): boolean {
  const tokens = elementTokens(pattern, open);
  return tokens !== null && tokensMatch(tokens, Array.from(value));
}

/**
 * Go's module.MatchPrefixPatterns: a glob list matched against the leading elements of a module
 * path, case-insensitively. Module paths differ only in case name the same repository on the code
 * hosts GOPRIVATE is written for, and the request guard (nameForms) already read them lowercased:
 * `github.com/Zqxcorp/Other` under GOPRIVATE=github.com/zqxcorp was scanned as public, the guard
 * refused the whole OSV batch, and every public dependency came back NOT CHECKED (blind audit round 5, 2).
 */
export function goPrivateMatch(patterns: string, modulePath: string): string | null {
  const parts = modulePath.toLowerCase().split("/");
  // The path as written too (cloud review 2026-12-22, F4; in 6.7.2 too). Lowercasing both sides is not
  // only wider than Go: a class can stop matching. `[A-z]` takes `_` and becomes `[a-z]`, which does not;
  // `[^a-z]` takes the `P` of `Payments`, and not the `p` it was compared with. Go called those modules
  // private and their names went to OSV and the public proxy. A module is private when either reading
  // matches: Go's own, or the lowercased one this function always made.
  const written = modulePath.split("/");
  for (const raw of patterns.split(",")) {
    const pattern = trimSlashes(raw.trim());
    if (!pattern) continue;
    const cut = pattern.length > MAX_PATTERN;
    const kept = cut ? pattern.slice(0, MAX_PATTERN) : pattern;
    const elements = kept.toLowerCase().split("/");
    if (elements.length > parts.length) continue;
    const last = elements.length - 1;
    const matches = (against: readonly string[], from: readonly string[]) => from.every((e, i) => elementMatch(e, against[i], cut && i === last));
    if (matches(parts, elements) || matches(written, kept.split("/"))) return cut ? `${pattern.slice(0, 80)}... (cut at ${MAX_PATTERN.toLocaleString("en-US")} characters)` : pattern;
  }
  return null;
}

/** `text` without the `/` characters it ends with. */
function trimSlashes(text: string): string {
  let end = text.length;
  while (end > 0 && text[end - 1] === "/") end--;
  return end === text.length ? text : text.slice(0, end);
}

/** PEP 503: lowercase, runs of `-`, `_` and `.` are one `-`. */
export const pep503 = (name: string) => name.toLowerCase().replace(/[-_.]+/g, "-");

/** The most bytes looked through for names (readUnreadNames) in one reading. A test lowers it. */
export const UNREAD_NAMES = { bytes: 8 * 1024 * 1024 };

/** The reasons of a file whose bytes no tool's text is known of. */
const NO_TEXT: ReadonlySet<string> = new Set([UNDECODED_TEXT, TWO_ENCODINGS_FILE]);

/**
 * Every name a text could hold, as pypi.org writes one: each run of a package name's characters, and each piece of one
 * between dots (`[packages.zq-lib]`). For a file that could not be read as what it is (pipfileUnreadNames).
 */
function namesInText(text: string): ReadonlySet<string> {
  const names = new Set<string>();
  for (const run of text.match(/[A-Za-z0-9._-]+/g) ?? []) for (const name of [run, ...run.split(".")]) names.add(pep503(name));
  return names;
}

/**
 * The names a pyproject.toml or a Pipfile that is not read withholds. `open`: for a merge conflict that is not whole, so
 * its text is known; where that could name no source of others, the packages it takes from the project's own folder alone.
 */
function unreadTomlNames(text: string, open: boolean): Iterable<string> {
  if (!open || mayNameSource(text, "python") || sourceByLines(text, "python")) return namesInText(text);
  return pyprojectByLines(text).map((p) => pep503(p.name));
}

/**
 * A package name as its registry compares it, so every spelling of a private name is caught
 * (review of #64, X1: `acme_core` and `Acme-Core` reached crates.io and OSV for the private
 * `acme-core`). PyPI: PEP 503. crates.io: case-insensitive, `_` and `-` the same crate. npm,
 * RubyGems, Packagist: lowercase. Go module paths are case-sensitive (the proxy escapes capitals).
 */
export function normName(ecosystem: string, name: string): string {
  if (ecosystem === "PyPI") return pep503(name);
  if (ecosystem === "crates.io") return name.toLowerCase().replaceAll("_", "-");
  if (ecosystem === "Go") return name;
  return name.toLowerCase();
}

/**
 * A FOURDA_PRIVATE_PACKAGES entry: `*` matches anything, `/` included; a bare npm scope (`@acme`)
 * is the whole scope (`@acme/*`). PyPI names are compared PEP 503-normalised on both sides.
 */
function listGlob(pattern: string, normalise: (s: string) => string = (s) => s): NameMatcher {
  const scope = pattern.length > 1 && pattern.startsWith("@") && !pattern.includes("/") && !pattern.includes("*");
  const body = normalise(pattern.length > MAX_PATTERN ? `${pattern.slice(0, MAX_PATTERN)}*` : pattern).toLowerCase();
  const parts = body.split("*");
  return {
    test: (name: string): boolean => {
      const n = name.toLowerCase();
      return wildcardMatch(parts, n) || (scope && n.startsWith(`${body}/`));
    },
  };
}

/** Something a name is tested against (a FOURDA_PRIVATE_PACKAGES entry). */
interface NameMatcher {
  test(name: string): boolean;
}

/**
 * Whether `text` is the literal `parts` in order with anything (nothing included) between them:
 * the first part at its start, the last at its end, each one between at the earliest place after
 * the one before. A pattern whose only wildcard is `*` never needs an earlier choice retried.
 */
function wildcardMatch(parts: readonly string[], text: string): boolean {
  if (parts.length === 1) return text === parts[0];
  const first = parts[0];
  const last = parts[parts.length - 1];
  if (text.length < first.length + last.length || !text.startsWith(first) || !text.endsWith(last)) return false;
  const end = text.length - last.length;
  let at = first.length;
  for (let i = 1; i < parts.length - 1; i++) {
    const found = text.indexOf(parts[i], at);
    if (found < 0 || found + parts[i].length > end) return false;
    at = found + parts[i].length;
  }
  return true;
}

const ECOSYSTEM_PREFIXES: Record<string, string> = { npm: "npm", "crates.io": "crates.io", cargo: "crates.io", pypi: "PyPI", go: "Go" };
/**
 * pip's own configuration files, every one pip reads (pip/_internal/configuration.py), in its
 * order: site-wide (Windows `%ProgramData%\pip\pip.ini`, found by pip through the Windows API, so
 * `C:\ProgramData` when the variable is absent; POSIX `$XDG_CONFIG_DIRS/pip/pip.conf` and
 * `/etc/pip.conf`; macOS `/Library/Application Support/pip/pip.conf`), then the user's (legacy
 * `~/pip/pip.ini` on Windows and `~/.pip/pip.conf` on POSIX, then `%APPDATA%\pip\pip.ini`,
 * `~/Library/Application Support/pip/pip.conf`, `$XDG_CONFIG_HOME/pip/pip.conf`), then the
 * virtualenv's (`$VIRTUAL_ENV/pip.ini` on Windows, `pip.conf` elsewhere), then PIP_CONFIG_FILE.
 * Only the APPDATA file and PIP_CONFIG_FILE were read, and a private index set in any of the others
 * (which the real pip loads) let the private names reach OSV.dev and the registries (blind audit
 * round 4). Paths come from `env` (and `platform`), so tests name their own.
 *
 * More than pip's own list, on purpose: a file is read whenever ANY pip on any platform could read it.
 * On Windows a private index in `%USERPROFILE%\.config\pip\pip.conf` (the XDG location, which pip
 * reads through platformdirs when it is there) was not read and the private PyPI name reached
 * OSV.dev and pypi.org in 13 requests (second black-box audit, 2026-11-14). Both file names (`pip.ini`,
 * `pip.conf`) are read in every directory, and the XDG directories on every platform: reading a file
 * pip would not can only make more names private.
 */
export function pipConfigFiles(env: NodeJS.ProcessEnv, platform: NodeJS.Platform = process.platform): string[] {
  // pip's own switch: PIP_CONFIG_FILE set to os.devnull, the null device as Python names it ("nul" on Windows,
  // "/dev/null" elsewhere), loads no configuration file at all. Exactly that text: pip compares the two as strings.
  // Up to 6.7.3 the words "os.devnull" themselves were taken for it, under which pip loads every file (pip 25.0.1):
  // a private index in the user's pip.conf let the project's PyPI names reach OSV.dev and pypi.org (audit 2026-12-22).
  if (env.PIP_CONFIG_FILE === (platform === "win32" ? "nul" : "/dev/null")) return [];
  const win = platform === "win32";
  const p = win ? path.win32 : path.posix;
  const both = (dir: string) => (win ? [p.join(dir, "pip.ini"), p.join(dir, "pip.conf")] : [p.join(dir, "pip.conf"), p.join(dir, "pip.ini")]);
  // Every home folder: HOME and USERPROFILE both, when they differ (review 8, B6).
  const homes = homeDirs(env);
  const files: string[] = [];
  // Site-wide.
  if (win) pushAll(files, both(p.join(env.ProgramData || env.PROGRAMDATA || env.ALLUSERSPROFILE || "C:\\ProgramData", "pip")));
  const configDirs = (env.XDG_CONFIG_DIRS || (win ? "" : "/etc/xdg")).split(win ? ";" : ":").filter(Boolean);
  for (const dir of configDirs) pushAll(files, both(p.join(dir, "pip")));
  if (platform === "darwin") files.push("/Library/Application Support/pip/pip.conf");
  if (!win) files.push("/etc/pip.conf");
  // The user's: legacy, then APPDATA, macOS, XDG (both the variable's and the default ~/.config).
  for (const home of homes) pushAll(files, [...both(p.join(home, "pip")), ...both(p.join(home, ".pip"))]);
  if (env.APPDATA) pushAll(files, both(p.join(env.APPDATA, "pip")));
  if (platform === "darwin") for (const home of homes) files.push(p.join(home, "Library", "Application Support", "pip", "pip.conf"));
  if (env.XDG_CONFIG_HOME) pushAll(files, both(p.join(env.XDG_CONFIG_HOME, "pip")));
  for (const home of homes) pushAll(files, both(p.join(home, ".config", "pip")));
  if (env.VIRTUAL_ENV) pushAll(files, both(env.VIRTUAL_ENV));
  if (env.PIP_CONFIG_FILE) files.push(env.PIP_CONFIG_FILE);
  return [...new Set(files)];
}

/**
 * Child folders looked at for a virtual environment: of a scanned folder, the first MAX_VENV_CHILDREN; of a
 * folder above one, the conventional names and the first MAX_VENV_CHILDREN_ABOVE others (a stated limit: a
 * folder above the project can hold tens of thousands of folders, and each costs a file-system call).
 */
const MAX_VENV_CHILDREN = 2000;
const MAX_VENV_CHILDREN_ABOVE = 64;
/** The names virtual environments are given by convention (python -m venv, uv, virtualenv, poetry in-project, pdm, conda -p). */
const VENV_NAMES = [".venv", "venv", "env", ".env", "virtualenv", ".virtualenv", "venv3", ".conda", "conda-env"];

/**
 * The pip configuration of every virtual environment of the project, whatever VIRTUAL_ENV says: `pip.ini`
 * and `pip.conf` in each child folder of a scanned folder (`own`: the project root and the folder of each
 * project the walk found in it) or a folder above one (`above`) that holds a `pyvenv.cfg` (a virtualenv,
 * `python -m venv`, uv's `.venv`) or `conda-meta` (a conda environment), whatever the child folder is named.
 * Not read: an environment deeper than a direct child of those folders, the child folders of a scanned
 * folder past the first MAX_VENV_CHILDREN, and of a folder above one past the conventional names and the
 * first MAX_VENV_CHILDREN_ABOVE others. pip reads `sys.prefix`'s file with no activation at all (the setup
 * Azure Artifacts documents), and only VIRTUAL_ENV's was read, so `.venv/pip.ini` naming a private index
 * sent every pin (review 8, B1). `conda-meta` was looked for under the conventional names only, so a conda
 * environment created with `conda create -p env-dev` was not read (review 9).
 */
export function virtualenvConfigFiles(own: readonly string[], above: readonly string[] = []): string[] {
  const out = new Set<string>();
  // `pyvenv.cfg` (every virtualenv has one), then `conda-meta`, each judged first: a child folder that is a link whose
  // target is a network path or a device is never looked into (audit 2026-12-22: a folder beside the project linked to
  // `\\host\share` made the existence check sign in to that host and wait 24 s; the walk judges links only in the
  // folders it reads, and this scan lists the folders above the project too).
  // Each look is noted: a folder becomes an environment when the file is written into it, which changes no other watched path.
  const there = (at: string, folder: string) => {
    noteRead(at);
    if (existsBelow(at, folder)) return true;
    noteMissing(at, () => existsBelow(at, folder));
    return false;
  };
  const isVenv = (folder: string, dir: string) => there(path.join(dir, "pyvenv.cfg"), folder) || there(path.join(dir, "conda-meta"), folder);
  const ownSet = new Set(own.map((d) => path.resolve(d)));
  const temp = tempFolderKeys();
  for (const folder of new Set([...ownSet, ...above.map((d) => path.resolve(d))])) {
    const scanned = ownSet.has(folder);
    // A file system's root holds the system's folders, and the system's temporary folder other processes'
    // folders, not a project's environments.
    if (!scanned && (path.dirname(folder) === folder || temp.has(fileKey(folder)))) continue;
    // A folder above the project changes rarely: what it held is kept while its own signature (entries
    // added, removed or renamed in it change it) holds.
    const signature = scanned ? null : fileSignature(folder);
    const kept = signature ? venvsAbove.get(folder) : undefined;
    if (kept && kept.signature === signature) {
      for (const f of kept.files) out.add(f);
      continue;
    }
    const found: string[] = [];
    // Listed entry by entry up to the limit: a folder above the project (the temporary folder) can hold tens
    // of thousands of entries, and listing them all cost 100 ms on every read of the rules.
    const names = childFolders(folder, scanned ? MAX_VENV_CHILDREN : MAX_VENV_CHILDREN_ABOVE).filter((n) => !VENV_NAMES.includes(n));
    // A conventional name is asked of every folder, and in nearly every folder it is not there: one look at the name
    // itself says so, where the two files asked for inside it cost four (36 calls a folder, and a start that read 250
    // projects spent a third of its settings step on them). A listed name is there, and is asked as before.
    for (const name of VENV_NAMES) {
      const dir = path.join(folder, name);
      if (there(dir, folder) && isVenv(folder, dir)) found.push(path.join(dir, "pip.ini"), path.join(dir, "pip.conf"));
    }
    for (const name of names) {
      const dir = path.join(folder, name);
      if (isVenv(folder, dir)) found.push(path.join(dir, "pip.ini"), path.join(dir, "pip.conf"));
    }
    for (const f of found) out.add(f);
    if (signature) {
      if (venvsAbove.size >= 256) venvsAbove.clear();
      venvsAbove.set(folder, { signature, files: found });
    }
  }
  return [...out];
}

/** virtualenvConfigFiles' findings in each folder above a project, with the folder's signature then. */
const venvsAbove = new Map<string, { signature: string; files: string[] }>();

/**
 * The system's temporary folder as written and as the file system names it (a link, a short name).
 * Node's own resolving follows a link and keeps a Windows short name as written, and Windows itself writes TEMP that
 * way for a user name past eight characters (`C:\Users\RUNNER~1\AppData\Local\Temp`); only the system's resolving
 * gives the long name, which is the one a project's folder is known by. With the first alone, the temporary folder of
 * such a user was read as a folder above the project: its first folders were looked at again on every change in it
 * (audit 2026-12-29).
 */
function tempFolderKeys(): Set<string> {
  const tmp = os.tmpdir();
  const keys = new Set([fileKey(tmp)]);
  for (const resolved of [projectRealpathSync, projectRealpathNative]) {
    try {
      keys.add(fileKey(resolved(tmp)));
    } catch {
      // Not there, or not to be resolved: its name as written.
    }
  }
  return keys;
}

/**
 * `index-url`, `extra-index-url` and `find-links` from a pip config file's [global] and [install]
 * sections. A value may continue on lines indented deeper than its key, for every key (INI continuation, as
 * Python's configparser reads it): `index-url =` with the URL on the next line set a private index that was
 * never read, and the requirements' names reached OSV.dev and pypi.org (R8, B4). A `find-links`
 * location that is not public counts as an extra index. Keys are read as pip's options are, an
 * unambiguous prefix included (resolvePipOption).
 */
export function pipConfigIndexes(content: string): { index: string | null; indexes: string[]; extra: string[]; files: string[]; noIndex: boolean } {
  let index: string | null = null;
  const indexes: string[] = [];
  const extra: string[] = [];
  const files: string[] = [];
  let noIndex = false;
  let current: { option: string | null; values: string[] } | null = null;
  const flush = () => {
    if (!current) return;
    if (current.option === "index-url" && current.values[0]) {
      index = current.values[0];
      indexes.push(current.values[0]);
    }
    if (current.option === "extra-index-url") pushAll(extra, current.values);
    if (current.option === "find-links") pushAll(extra, current.values.filter((v) => !isPublicFindLinks(v)).map(findLinksLabel));
    // `no-index`: pip consults no index (review 5); `constraint` / `requirement`: files pip reads options from (B9).
    if (current.option === "no-index" && pipSwitchOn(current.values.join(" "))) noIndex = true;
    if (current.option === "constraint" || current.option === "requirement") pushAll(files, current.values);
    current = null;
  };
  // Lines end at CR, LF or both. Every section is read, not only [global] and [install]: pip applies a
  // command's section to that command (download, wheel, lock install from an index too), and reading a
  // section pip would not use for an install can only make more names private.
  // The indentation of the key or section header read last (configparser's indent_level). Only a line
  // indented DEEPER than it continues the key above. A line indented no deeper is a key of its own, and
  // so is the first line under a section header however far it is indented: a file whose keys are all
  // indented, as a .gitconfig's are, is one pip reads, and its private index was never seen here, so the
  // requirements' names reached OSV.dev and pypi.org (cloud review 2026-12-22, F5; in 6.7.2 too).
  let level = 0;
  for (const line of content.split(/\r\n|\r|\n/)) {
    // Comment lines, and a `#` or `;` comment after whitespace.
    if (/^\s*[#;]/.test(line)) continue;
    const raw = withoutIniComment(line);
    // A blank line ends nothing: configparser keeps it inside the value being read (empty_lines_in_values),
    // so the indented lines after it are still that key's (F5: a second index under a blank line).
    if (!raw.trim()) continue;
    const indent = raw.length - raw.trimStart().length;
    const header = /^\s*\[([^\]]+)\]\s*$/.exec(raw);
    if (header) {
      flush();
      level = indent;
      continue;
    }
    if (current && indent > level) {
      // A continuation line: more of the value of the key above it.
      pushAll(current.values, raw.trim().split(/\s+/));
      continue;
    }
    level = indent;
    flush();
    const kv = /^([\w.-]+)\s*[=:]\s*(?!\s)(.*)$/.exec(raw.trim());
    if (!kv) continue;
    // pip's own key normalisation (Configuration._normalized_keys): lower case, `_` as `-`, the leading `--`
    // taken off, so `--index-url = <url>` is index-url (review 8, B8; pip 25.0.1 installed from it).
    current = { option: resolvePipOption(kv[1].replace(/^-+/, "")), values: kv[2].split(/\s+/).filter(Boolean) };
  }
  flush();
  return { index, indexes, extra, files, noIndex };
}

/** An ini line without its comment: from the first `#` or `;` that follows whitespace, that whitespace included (`/\s+[#;].*$/`, by position). */
function withoutIniComment(line: string): string {
  for (let i = 1; i < line.length; i++) {
    if ((line[i] === "#" || line[i] === ";") && /\s/.test(line[i - 1])) {
      let start = i - 1;
      while (start > 0 && /\s/.test(line[start - 1])) start--;
      return line.slice(0, start);
    }
  }
  return line;
}

/**
 * A constraints or requirements file that pip.ini (`constraint =`, `requirement =`) or PIP_CONSTRAINT /
 * PIP_REQUIREMENT names, read for its index options (and those of its includes, inside its own folder) as
 * an include of a requirements file is: pip 25.0.1 read `--index-url <private>` from such a file and
 * installed from it, and the server did not read it (review 5, B9). A relative path is taken from each
 * project folder (pip runs there). A file that is not found, could not be read, is a network path (never
 * opened) or a URL (never fetched): the index pip installs from is not known, and `unknown` says why.
 */
function pipOptionFile(written: string, from: string, dirs: readonly string[], watch: (file: string) => void, fromEnv = false): { file: string; indexes: Located[]; extra: Located[]; unknown: PrivateSetting | null } {
  const value = written.trim().replace(/^["']|["']$/g, "");
  // What an answer shows of the file (review 8, B2): a value from the environment never (PIP_CONSTRAINT held a
  // URL with credentials, shown whole in six tools' reasons and the check ledger); one written in pip.ini as a
  // path as written, as a URL without its credentials, query or fragment.
  const isUrl = (file: string) => /^[a-z][a-z0-9+.-]*:\/\//i.test(file);
  const label = (file: string) => (fromEnv ? (isUrl(file) ? `a file on ${hostOf(file) || "a host that could not be read"}` : "a constraints or requirements file") : isUrl(file) ? sourceLabel(file) : file.slice(0, 200));
  const unknown = (file: string, why: string): PrivateSetting => ({
    url: "an index that was not read",
    from: `${from}${fromEnv ? ", read from this server's environment," : ""} names ${label(file)}, which ${why}; pip reads the index options of that file, so the index it installs from is not known: make that file readable where this server runs, or remove the setting`,
    unread: true,
  });
  const network = /^[\\/]{2}/.test(value);
  if (network || /^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return { file: label(value), indexes: [], extra: [], unknown: unknown(value, network ? "is a network path, which this server never opens" : "is a URL, which this server never fetches") };
  const candidates = path.isAbsolute(value) ? [path.resolve(value)] : [...new Set(dirs.map((d) => path.resolve(d, value)))];
  const indexes: Located[] = [];
  const extra: Located[] = [];
  let read = 0;
  for (const file of candidates) {
    watch(file);
    // Through readRuleFile, as every file the rules read: one that is there and could not be read is not "no index".
    const got = readRuleFile(file);
    if (got.state === "absent") continue;
    if (got.state === "unreadable") return { file: label(file), indexes, extra, unknown: unknown(file, got.reason) };
    read++;
    const inputs = new Set<string>();
    const options = requirementIndexOptions(file, path.dirname(file), inputs);
    for (const f of inputs) watch(f);
    pushAll(indexes, options.settings.filter((s) => s.option === "--index-url").map((s) => s.value));
    pushAll(extra, options.extra);
    const first = options.unread[0];
    if (first?.own) return { file: label(file), indexes, extra, unknown: unknown(file, first.why) };
    if (first) return { file: label(file), indexes, extra, unknown: unknown(file, `includes \`${first.include}\`, which was not read (it ${first.why})`) };
  }
  return { file: label(candidates[0] ?? value), indexes, extra, unknown: read === 0 ? unknown(candidates[0] ?? value, "was not found") : null };
}

/** A dotenv file that is there and was not read: `shown` as an answer names it. */
const unreadDotenvWords = (shown: string, reason: string, tool: string): string => `${shown}, which ${tool} loads and may take a registry from, ${reason}`;

/** The environment that decides the rules: a change to any of them re-reads them. */
const RULE_ENV = ["PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CONFIG_FILE", "FOURDA_PRIVATE_PACKAGES", "FOURDA_PUBLIC_MIRRORS", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GOPROXY", "GOENV", "HOME", "USERPROFILE", "APPDATA", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "VIRTUAL_ENV", "ProgramData", "PROGRAMDATA", "ALLUSERSPROFILE", "PREFIX", "CARGO_HOME", "UV_CONFIG_FILE", "UV_NO_CONFIG", "UV_DEFAULT_INDEX", "UV_INDEX_URL", "UV_INDEX", "UV_EXTRA_INDEX_URL", "UV_FIND_LINKS", "UV_NO_INDEX", "LOCALAPPDATA", "PIPENV_PYPI_MIRROR", "PIPENV_DOTENV_LOCATION", "PIPENV_PIPFILE", "PDM_PYPI_URL", "npm_execpath", "NPM_CLI_JS"];
/** Variables read by prefix, any case: npm's `npm_config_*`, pnpm's `pnpm_config_*`, Bun's `BUN_CONFIG_*`, yarn's `YARN_*`, pip's `PIP_*` and Cargo's `CARGO_REGISTRIES_*`. */
const RULE_ENV_PREFIX = /^(?:npm_config_|pnpm_config_|bun_config_|yarn_|pip_|cargo_registries_)/i;

/**
 * A setting read from a file inside a directory applies to that directory and below (`scope`); one
 * from the user's or the system's configuration, or the environment, applies everywhere (null).
 */
interface ScopedSetting extends PrivateSetting {
  scope: string | null;
  /** Set in a dotenv file pipenv loads: it counts beside a Pipfile.lock too, which does not show it. */
  unlocked?: true;
}

/** Whether `dir` is `scope` or below it (any directory when `scope` is null). */
function within(dir: string, scope: string | null): boolean {
  if (scope === null) return true;
  // Two resolved paths that differ where `scope` ends are not one inside the other: hundreds of manifests asked of
  // thousands of folders' settings are a million of these, and path.relative takes a microsecond or two for each.
  if (dir.length < scope.length) return false;
  const [a, b] = [dir.charCodeAt(scope.length - 1), scope.charCodeAt(scope.length - 1)];
  if (a < 128 && b < 128 && (a | 32) !== (b | 32)) return false;
  const rel = path.relative(scope, dir);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

/** What reading one Pipfile gave: nothing there, a reason it could not be read, or its source that is not public (null: none). */
type PipfileRead = { absent: true; unread?: undefined; source?: undefined } | { unread: string; absent?: undefined; source?: undefined } | { source: ScopedSetting | null; absent?: undefined; unread?: undefined };

/** `env` with `vars` laid over it: a variable of `vars` is read there first; the variables it LISTS are `env`'s own (Yarn takes no YARN_ setting from an environment file). */
const overlaid = (env: NodeJS.ProcessEnv, vars: ReadonlyMap<string, string>): NodeJS.ProcessEnv => new Proxy(env, { get: (target, key) => (typeof key === "string" && vars.has(key) ? vars.get(key) : Reflect.get(target, key)) });

/** A file path compared as the file system does (Windows: case-insensitive). */
const fileKey = (f: string): string => (process.platform === "win32" ? path.resolve(f).toLowerCase() : path.resolve(f));

/** The first setting that applies to `dir` (null: only the user's, the system's, the environment's). */
function settingFor(list: readonly ScopedSetting[], dir: string | null): PrivateSetting | null {
  const hit = list.find((s) => (dir === null ? s.scope === null : within(path.resolve(dir), s.scope)));
  return hit ? { url: hit.url, from: hit.from, ...(hit.unread ? { unread: true as const } : {}), ...(hit.host !== undefined ? { host: hit.host } : {}), ...(hit.written ? { written: true as const } : {}), ...(hit.maybe ? { maybe: true as const } : {}), ...(hit.remedy ? { remedy: hit.remedy } : {}) } : null;
}

/** Round 22 (S1): the first setting that applies to `dir`, with the folder of the file that holds it (null: user-level or environment). */
function scopedSettingFor(list: readonly ScopedSetting[], dir: string): ScopedSetting | null {
  return list.find((s) => within(path.resolve(dir), s.scope)) ?? null;
}

/** The environment the rules depend on, as one string: `named`, the variables a registry setting names (L1), included. */
const envKeyOf = (env: NodeJS.ProcessEnv, named: readonly string[] = []): string =>
  [
    ...RULE_ENV.map((k) => `${k}=${env[k] ?? ""}`),
    ...Object.keys(env)
      .filter((k) => RULE_ENV_PREFIX.test(k))
      .sort()
      .map((k) => `${k}=${env[k] ?? ""}`),
    ...[...named].sort().map((k) => `${k}=${env[k] ?? ""}`),
  ].join("\n");

/** The ecosystems the rules decide for. */
const RULE_ECOSYSTEMS: readonly string[] = ["npm", "PyPI", "crates.io", "Go"];

/**
 * What a reader that threw is said as: the kind of error only (`RangeError`), never its message, which may
 * quote the file's text or a value from the environment (review 8, S3).
 */
export function readerFailureWords(error: unknown): string {
  const name = error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : "an error";
  return `its reader stopped with ${name}`;
}

/** The reason every name of `ecosystem` is private because a reader that governs it threw (review 8, B7). */
export function readerFailureReason(where: string, what: string, ecosystem: string): string {
  return `this project's registry configuration could not be read: ${where}, ${what}; no ${ecosystem} package is treated as public until it can be read (correct the file, or report the error to the 4DA MCP server's maintainers)`;
}

/** At most this many npm configuration files are read in all (the project's, the user's, and the files they name). */
const MAX_FOLLOWED = 512;

/**
 * Every reader the rules run, one per configuration file kind and environment step, called through this
 * table only: a test replaces each in turn with one that throws, and every one of them must leave the
 * ecosystems it governs private (READER_ECOSYSTEMS) and name its file (review 8, B7).
 */
export const CONFIG_READERS = {
  npmrc: (text: string, env: NodeJS.ProcessEnv) => npmConfigFile("npmrc", text, env),
  yarnrc: (text: string, env: NodeJS.ProcessEnv) => npmConfigFile("yarnrc", text, env),
  yarn1rc: (text: string, env: NodeJS.ProcessEnv) => npmConfigFile("yarn1", text, env),
  bunfig: (text: string, env: NodeJS.ProcessEnv) => npmConfigFile("bunfig", text, env),
  pnpmWorkspace: (text: string) => pnpmWorkspaceRegistries(text),
  npmEnv: (env: NodeJS.ProcessEnv) => npmEnvConfig(env),
  npmGlobalFiles: (env: NodeJS.ProcessEnv) => npmGlobalConfigFiles(env),
  npmBuiltinFiles: (env: NodeJS.ProcessEnv) => npmBuiltinConfigFiles(env),
  yarnEnv: (env: NodeJS.ProcessEnv) => yarnEnvConfig(env, (text) => parseFlow(text).value),
  pipConfigFiles: (env: NodeJS.ProcessEnv) => pipConfigFiles(env),
  virtualenvs: (own: readonly string[], above: readonly string[]) => virtualenvConfigFiles(own, above),
  pipConfig: (text: string) => pipConfigIndexes(text),
  pipEnv: (env: NodeJS.ProcessEnv) => pipEnvIndexes(env),
  pipOptionFile: (written: string, from: string, dirs: readonly string[], watch: (file: string) => void, fromEnv: boolean) => pipOptionFile(written, from, dirs, watch, fromEnv),
  uvToml: (text: string) => pythonTomlSettings(text, "uv.toml"),
  pyproject: (text: string) => pythonTomlSettings(text, "pyproject"),
  pipfile: (text: string) => pipfilePrivate(text),
  uvEnv: (env: NodeJS.ProcessEnv) => uvEnvIndexes(env),
  pipenvDotenv: (text: string, isMirror: (url: string) => boolean) => dotenvRegistry(text, PIPENV_DOTENV, isMirror),
  bunDotenv: (text: string, isMirror: (url: string) => boolean) => dotenvRegistry(text, BUN_DOTENV, isMirror),
  cargoConfig: (text: string) => cargoConfigFacts(text),
  cargoMerge: (files: Array<{ file: string; content: string; facts?: CargoConfigFacts }>, env: NodeJS.ProcessEnv) => cargoConfigPrivate(files, env),
  goEnvFile: (text: string) => goEnvPairs(text),
  goProxy: (value: string | undefined, mirrors: ReadonlySet<string>) => goProxyPrivate(value, mirrors),
};

/** The ecosystems each reader governs: when it throws, these are private. */
export const READER_ECOSYSTEMS: Record<keyof typeof CONFIG_READERS, readonly string[]> = {
  npmrc: ["npm"],
  yarnrc: ["npm"],
  yarn1rc: ["npm"],
  bunfig: ["npm"],
  pnpmWorkspace: ["npm"],
  npmEnv: ["npm"],
  npmGlobalFiles: ["npm"],
  npmBuiltinFiles: ["npm"],
  yarnEnv: ["npm"],
  pipConfigFiles: ["PyPI"],
  virtualenvs: ["PyPI"],
  pipConfig: ["PyPI"],
  pipEnv: ["PyPI"],
  pipOptionFile: ["PyPI"],
  uvToml: ["PyPI"],
  pyproject: ["PyPI"],
  pipfile: ["PyPI"],
  uvEnv: ["PyPI"],
  pipenvDotenv: ["PyPI"],
  bunDotenv: ["npm"],
  cargoConfig: ["crates.io"],
  cargoMerge: ["crates.io"],
  goEnvFile: ["Go"],
  goProxy: ["Go"],
};

/** The names of a folder's entries (file-names.ts), or null when it cannot be listed: what it holds is then not known, and every file is asked for. */
function folderEntries(dir: string): Set<string> | null {
  try {
    return new Set(projectReaddirSync(dir).map((name) => fileNameKey(name)));
  } catch {
    return null;
  }
}

/** `dir` and each directory above it, nearest first (at most 128 levels: past that the walk has reached a root on any real file system). */
export function ancestorsOf(dir: string): string[] {
  const out: string[] = [];
  for (let d = dir, i = 0; i < 128; i++) {
    out.push(d);
    const up = path.dirname(d);
    if (up === d) break;
    d = up;
  }
  return out;
}

/** Steps (cargo-members.ts MAX_PASS_STEPS) for the crates Cargo's configuration files take from folders: some hundreds of them. */
const CARGO_FOLDERS_STEPS = 1_000_000;

/** The crates the Cargo.lock files in `dirs` take from crates.io, as cargo writes them, read up to MAX_CARGO_CONFIGS_BYTES together. */
function cratesFromCratesIo(dirs: readonly string[]): Set<string> {
  const names = new Set<string>();
  let left = MAX_CARGO_CONFIGS_BYTES;
  for (const dir of dirs) {
    // A lockfile, under this function's own cap: it is no settings file and takes nothing from their bound.
    const got = readRuleFile(path.join(dir, "Cargo.lock"), { bytes: left, words: "", uncounted: true });
    if (got.state !== "read") continue;
    left -= got.text.length;
    for (const m of got.text.matchAll(/^name = "([^"\r\n]+)"\r?\nversion = "[^"\r\n]*"\r?\nsource = "([^"\r\n]+)"/gm)) if (isPublicCratesSource(m[2])) names.add(normName("crates.io", m[1]));
  }
  return names;
}

/** The crates the Cargo.lock in `dir` holds as local code: with no source. */
function localCratesIn(dir: string): Set<string> {
  const got = readRuleFile(path.join(dir, "Cargo.lock"), { bytes: MAX_CARGO_CONFIGS_BYTES, words: "", uncounted: true });
  return new Set(got.state !== "read" ? [] : [...got.text.matchAll(/^name = "([^"\r\n]+)"\r?\nversion = "[^"\r\n]*"(?!\r?\nsource)/gm)].map((m) => normName("crates.io", m[1])));
}

/** One of Cargo's configuration files as the rules hold it; `scope`: the folder it applies under (null: everywhere). */
interface CargoConfigFile {
  file: string;
  content: string;
  /** Of the content: what a fingerprint compares, whatever the file's size and however many levels include it. */
  digest: string;
  scope: string | null;
  facts: CargoConfigFacts;
}

/** One of Cargo's configuration files as it was read; `failed`: its reader threw, and the failure is recorded. */
type CargoFileRead = { state: "absent" } | { state: "unreadable"; reason: string } | { state: "failed" } | { state: "read"; content: string; digest: string; facts: CargoConfigFacts };

/** The most read of all of Cargo's configuration files together, in one reading of the rules (characters, about bytes). */
export const MAX_CARGO_CONFIGS_BYTES = 6 * 1024 * 1024;
const CARGO_CONFIGS_WORDS = `takes Cargo's configuration files past ${MAX_CARGO_CONFIGS_BYTES / (1024 * 1024)} MB together, the most this server reads of them for one project, so it was not read`;

/**
 * The folders a file named by an `include` of the user's own Cargo configuration (in `cargoHome`) may be in: that
 * folder, and the user's home, where dotfiles are kept (`include = ["../dotfiles/cargo.toml"]` withheld every crate of
 * every project, where 6.7.2 checked them; the lead's decision on review C1's M1, 2026-12-27). Not where CARGO_HOME is
 * a folder of the project's repository: that file may be the repository's, and a repository's file does not lead this
 * server to another place of the home. (A project that is the home folder itself holds the user's own `.cargo`.)
 */
function cargoIncludeFolders(cargoHome: string, projects: readonly string[], homes: readonly string[]): string[] {
  const kept = homes.map((home) => path.resolve(home)).filter((home) => {
    const holds = (project: string) => within(cargoHome, project) && !within(home, project);
    return !projects.some((project) => holds(path.resolve(project)) || holds(repositoryTop(project, path, home)));
  });
  return [cargoHome, ...kept];
}

/** The rules for one project: what its files, the user's files and the environment say is private. */
export class PrivatePackageRules {
  private readonly npmScopes = new Map<string, string>();
  /** Round 22 (S1): the folder whose file maps each scope, or null for the environment or a user-level file. */
  private readonly npmScopeDirs = new Map<string, string | null>();
  /** Round 23 (W3): which manager's configuration holds each npm scope rule (npm: an .npmrc or npm_config_*; yarn; bun; pnpm). */
  private readonly npmScopeOf = new Map<string, "npm" | "yarn" | "bun" | "pnpm">();
  /** The packages a Pipfile takes from git, a folder or an address, with where: no private registry rule, and never looked up. */
  private readonly pipfileElsewhere = new Map<string, string>();
  private readonly goPatterns: Array<{ key: string; value: string; from: string }> = [];
  private readonly listed: Array<{ ecosystem: string | null; pattern: string; re: NameMatcher; rePypi: NameMatcher; reCrates: NameMatcher }> = [];
  /** FOURDA_PUBLIC_MIRRORS: hosts the user declares mirror only the public registries; their packages are checked. */
  readonly publicMirrors: ReadonlySet<string>;
  /**
   * pip's index from PIP_INDEX_URL or a pip config file, when it is not pypi.org: every package a
   * requirements file installs comes from it, so they are private, as for a lockfile's index.
   */
  pipIndex: PrivateSetting | null = null;
  /**
   * pip's extra indexes (PIP_EXTRA_INDEX_URL, config) that are not public. pip takes a package from
   * whichever index has the newest release, so any name it installs may come from one: every
   * package a requirements file installs is private, as for `--index-url` (blind audit round 4).
   */
  pipExtra: string[] = [];
  /** The first such extra index and where it is set, for the reason line. */
  pipExtraFrom: PrivateSetting | null = null;
  /**
   * Indexes uv, Poetry, PDM or pipenv consult for any name that are not public: a `[[tool.uv.index]]`
   * that is the default or not `explicit`, `[tool.uv] index-url` / `extra-index-url`, `uv.toml` (the
   * project's, the user's, the system's), UV_DEFAULT_INDEX / UV_INDEX_URL / UV_INDEX /
   * UV_EXTRA_INDEX_URL, uv's `find-links` / `no-index` (uv.toml, `[tool.uv]`, `[tool.uv.pip]`,
   * UV_FIND_LINKS, UV_NO_INDEX; pre-publish round 10, W12), a Poetry source that is not `explicit`, a PDM source (R7, 2), a Pipfile
   * `[[source]]` (R8). Each applies under the directory its file is in (pythonIndexFor).
   */
  private readonly pythonIndexes: ScopedSetting[] = [];
  /**
   * Default npm registries that are not public: `registry=` in any `.npmrc` npm reads (the
   * project's and those above it, the user's, the global one), `npm_config_registry`, yarn's
   * `npmRegistryServer` (or YARN_NPM_REGISTRY_SERVER), bun's `[install] registry`. Each applies
   * under the directory its file is in (npmRegistryFor).
   */
  private readonly npmDefaults: ScopedSetting[] = [];
  /**
   * Registry settings in a file that read as public only because a variable this server was started with
   * says so (`registry=${CORP_NPM}`): the answer says the variable was read from here (envRegistryNote).
   */
  private readonly envPublic: Array<{ from: string; vars: string[] }> = [];
  /** GOPROXY naming a proxy that is not public (the environment, else the `go env -w` file). */
  goProxy: PrivateSetting | null = null;
  /** Cargo configuration files (`.cargo/config.toml` at every level, CARGO_HOME's), each with the directory it applies under, read once. */
  private readonly cargoConfigs: CargoConfigFile[] = [];
  private readonly cargoMirrors = new Map<string, PrivateSetting | null>();
  /** Crates a Cargo configuration `[patch.*]` takes from git or another registry, by normalised name. */
  private readonly cargoPatched = new Map<string, string>();
  /** Packages a Pipfile with a source that is not public declares, PEP 503-normalised, with why. */
  private readonly pipfileNames = new Map<string, string>();
  /**
   * The names the text of a Pipfile holds that is there and could not be read as one, each with the reason. While it
   * reads, what it declares under a source of its own is private wherever it is named (pipfileNames). When it does not,
   * whether such a name comes from that source is not known, and one of its packages pinned by a requirements file in
   * another folder, or listed by a Pipfile.lock that names pypi.org alone, was looked up with nobody asking, where 6.7.2
   * read what it could of the file and withheld it (the last look at ten commits, F3, 2026-12-29). A name it does not
   * hold is judged where it is installed; so is every name for a Pipfile past the bound of its kind, whose text is not read.
   * No rule covers such a name (registryRuleCovers): the file is to be repaired, as for every file that was not read.
   * A pyproject.toml or a Pipfile that is not read for its bytes or its size is looked through for its names the same way.
   */
  private readonly pipfileUnreadNames = new Map<string, string>();
  /** The file of each reason pipfileUnreadNames gives (unreadPipfileIn). */
  private readonly pipfileUnreadFiles = new Map<string, string>();
  /**
   * What pip is told, outside the project, that pipenv was run with (2026.17.4, no network) and took a package from
   * beside the index a Pipfile.lock records: an extra index or a find-links location, wherever pip reads one (`pipenv
   * sync`), and PIP_PYPI_URL (`pipenv lock`). A plain index-url moved nothing: pipenv names its own. Beside a lock
   * that records an index for every entry pip's settings are otherwise passed over, which is right for uv and Poetry
   * and sent a pipenv project's names (the second fix of the readers reported it, 2026-12-27; in 6.7.2 too).
   */
  private pipenvPip: PrivateSetting | null = null;
  /** The folders that hold a Pipfile or a Pipfile.lock. */
  private readonly pipenvDirs = new Set<string>();
  /**
   * Rule files that are there and could not be read (readRuleFile), each with the ecosystem whose
   * rules it holds and the directory it applies under. Such a file may map any name of that
   * ecosystem to a private registry, so none under it is shown public (ecosystemWide).
   */
  private readonly unreadable: Array<{ ecosystem: string; file: string; reason: string; scope: string | null }> = [];
  /**
   * Readers that threw (review 8, B7), each with the ecosystems the file or step it read governs: every
   * name of those ecosystems is private, project-wide, until a later read succeeds (ecosystemWide). A
   * `.yarnrc.yml` of nested brackets threw out of the constructor, LiveIntelligence kept the empty rules it
   * starts with, and dependency_check sent the private name: no reader may fail open again.
   */
  private readonly failures: Array<{ ecosystems: readonly string[]; where: string; what: string }> = [];
  /** Set when the read failed as a whole: which files the rules depend on is not known, so every call reads them again (stale). */
  private retry = false;
  /** Every file the rules were read from (present or not), with its signature then. */
  private inputs: Map<string, FileSignature> = new Map();
  /**
   * The rules of earlier reads, kept in force beside this one because a file or folder they were read from is gone
   * (reread). Every answer that can withhold a name asks them too; one is dropped when every source it was read from is
   * back. A member's folder renamed away and back took its `.npmrc` scope with it for every call in between (review 14, F2).
   */
  private held: readonly HeldRules[] = [];
  /** How a file reached through a `${NAME}` is named (S4), by the path it was read from: held words name it so too (review A, 2026-12-22). */
  private readonly shownAs = new Map<string, string>();
  /**
   * What the settings files say when those in a merge conflict are read by other sides (bothSides), each reading holding
   * the next: asked after this reading's own rules, by every question (an answer of any is in force). Null for a project
   * with no such file.
   */
  private theirs: PrivatePackageRules | null = null;
  /** The settings files in a merge conflict: read by their sides (`whole`), or not known (`open`). */
  conflicts: ReadonlyMap<string, "whole" | "open"> = new Map();
  /** A failed reading's: the last rules that were read, which the next reading starts from (reread). */
  private lastRead: PrivatePackageRules | null = null;
  /** Of `dirs`, the folders read for as long as the walk gives them and not known for good (reread's `passing`). */
  private passing: readonly string[] = [];
  /** Set once more folders of the project hold settings than the rules read: every later reading closes with these words. */
  private closedFor: string | null = null;
  /** The inputs that are no settings file (folders, and what was looked for beside the settings files): one gone takes no rule with it. */
  private folderInputs: ReadonlySet<string> = new Set();
  private envKey = "";
  /** Every variable read while the rules were read (a registry setting's `${NAME}` among them): stale() compares them too. */
  private consulted: string[] = [];

  /**
   * `memberDirs`: directories below the project the tree walk found a registry configuration in
   * (`.npmrc`, `.yarnrc.yml`, `bunfig.toml`). Their private scopes apply to the whole project: a
   * server started at a monorepo root sent `@acme/ui`, which `services/api/.npmrc` maps to a
   * private registry and no lockfile records (blind audit round 4). A member's file can only add
   * private names.
   */
  private constructor(
    private readonly dirs: string[],
    private readonly env: NodeJS.ProcessEnv = process.env,
    private readonly memberDirs: string[] = [],
    options: { failure?: unknown; where?: string; side?: true } = {},
  ) {
    let mirrors = new Set<string>();
    try {
      mirrors = publicMirrorHosts(env);
    } catch {
      // No mirror is declared public: the closed reading.
    }
    this.publicMirrors = mirrors;
    if ("failure" in options) {
      this.failures.push({ ecosystems: RULE_ECOSYSTEMS, where: options.where ?? "this project's registry configuration", what: readerFailureWords(options.failure) });
      this.retry = true;
      return;
    }
    // Every reader runs through `guard`: one that throws makes the ecosystems it governs private,
    // project-wide, with the file or step named (review 8, B7), and the read goes on. Past the guards, the
    // whole read is caught too: nothing that happens here may leave the server with fewer rules.
    try {
      // One reading: the settings files it reads are bounded together (text-file.ts RULES_READING).
      // A settings file in a merge conflict is read by its sides, each reading a whole one of its own (conflict-sides.ts): what
      // either says is in force (theirs).
      const own = () => asOneRuleReading(() => this.readRules(dirs, env, memberDirs, mirrors));
      if (options.side) own();
      else withFoldersListed([...dirs, ...memberDirs], folderListing, () => {
        let last: PrivatePackageRules | null = null;
        const seen = new Map<string, FileSignature>();
        const read = withReadsNoted(dirs[0] ?? "", seen, () => bothSides(() => {
          if (last === null) own();
          else last.theirs = new PrivatePackageRules(dirs, env, memberDirs, { side: true });
          last = last?.theirs ?? this;
        }));
        this.conflicts = read.conflicts;
        // (One that was not looked at withholds its ecosystem by itself: noteUnreadable.)
        const partly = notAllRead({ unlooked: 0, uncrossed: read.uncrossed });
        if (partly) this.failures.push({ ecosystems: RULE_ECOSYSTEMS, where: "this project's registry configuration", what: partly });
        for (const other of this.otherSides()) for (const [file, signature] of other.inputs) if (!this.inputs.has(file)) this.inputs.set(file, signature);
        // What was looked for beside the settings files themselves (the folders that may be virtual environments, the
        // manifests a rule depends on): watched by the record of the reading (reads-seen.ts).
        this.folderInputs = new Set([...this.folderInputs, ...[...seen.keys()].filter((p) => !this.inputs.has(p))]);
        const looks = addSignatures(this.inputs, seen);
        if (looks > WATCHED_READS.most) this.failures.push({ ecosystems: RULE_ECOSYSTEMS, where: "this project's registry configuration", what: tooManyReads(looks) });
      });
    } catch (error) {
      this.failures.push({ ecosystems: RULE_ECOSYSTEMS, where: "this project's registry configuration", what: readerFailureWords(error) });
      this.retry = true;
    }
  }

  /** A rule set for a read that failed as a whole: every ecosystem private until a later read succeeds (reread, read). */
  private static failed(dirs: string[], env: NodeJS.ProcessEnv, memberDirs: string[], failure: unknown, where?: string): PrivatePackageRules {
    return new PrivatePackageRules(dirs, env, memberDirs, { failure, ...(where ? { where } : {}) });
  }

  /**
   * The rules read from nothing: a layer's first reading (LiveIntelligence's constructor), or a one-off reading. Never
   * throws (failed when even the constructor's own net did not hold). Every later reading of a layer's rules is
   * reread(), which starts from these.
   */
  static read(dirs: string[], env: NodeJS.ProcessEnv = process.env, memberDirs: string[] = []): PrivatePackageRules {
    try {
      return new PrivatePackageRules(dirs, env, memberDirs);
    } catch (error) {
      return PrivatePackageRules.failed(dirs, env, memberDirs, error);
    }
  }

  /** The names in each of `files` that is not read for its bytes, its size or an open conflict (pipfileUnreadNames), or every name past UNREAD_NAMES. */
  private readUnreadNames(files: ReadonlyArray<[string, RuleFileRead]>): void {
    let left = UNREAD_NAMES.bytes;
    for (const [file, got] of files) {
      if (got.state !== "unreadable" || (got.size === undefined && got.bytes === undefined)) continue;
      const name = path.basename(file);
      this.inputs.set(file, this.inputs.get(file) ?? fileSignature(file, true));
      // Bytes that are text all the same: a merge conflict that is not whole.
      const open = got.bytes !== undefined && !NO_TEXT.has(got.reason);
      const why = `${unreadRuleReason(file, got.reason, "PyPI")}; ${open ? `resolve the conflict in ${name}` : got.size === undefined ? `save ${name} as UTF-8` : `bring ${name} within that size`}, then ask again`;
      // One past the bound of its kind is judged and opened as every rule file is, up to what is left. Null: any name may be in it.
      const whole = got.bytes ? got : readRuleFile(file, { bytes: left, words: got.reason, uncounted: true, pastItsKind: true });
      const text = whole.state === "read" ? whole.text : whole.state === "unreadable" && whole.bytes ? whole.bytes.toString("latin1").replaceAll("\0", "") : null;
      left -= got.size ?? got.bytes?.length ?? 0;
      this.pipfileUnreadFiles.set(why, file);
      if (text === null) this.failures.push({ ecosystems: ["PyPI"], where: file, what: `it ${got.reason}` });
      else for (const word of unreadTomlNames(text, open)) if (!this.pipfileUnreadNames.has(word)) this.pipfileUnreadNames.set(word, why);
    }
  }

  /** Record a rule file that is there and could not be read (or is past a bound): its ecosystem fails closed under `scope`. */
  private noteUnreadable(ecosystem: string, file: string, reason: string, scope: string | null): void {
    if (!this.unreadable.some((u) => u.file === file && u.ecosystem === ecosystem)) this.unreadable.push({ ecosystem, file, reason, scope });
  }

  /**
   * The crates a Cargo configuration takes from a folder (`[patch]`, `paths`) inside a folder this server reads: what
   * their manifests take from a private source, as a crate a manifest takes by its `path` is read (cargoPrivateSources).
   * Until then the folder was not read, and the private crate its manifest names was sent (review F3 of 2026-12-28; in
   * 6.7.2 too). Read here and not with the manifests: a configuration changed while the server runs is read at once.
   *
   * Of such a crate what cargo takes with it counts (ManifestSourceOptions.taken), and of the rest of its workspace only what
   * the manifests themselves say is private. A `paths` override names a folder
   * below which cargo looks for crates (cratesBelow); named above the crate, the crate was not read (review G3 of 2026-12-28).
   *
   * These names are withheld wherever they are asked about, so one that a Cargo.lock of the project takes from crates.io
   * is left out: a patched crate's own `path` dependencies are often published crates the project also uses.
   */
  private readCargoFolders(folders: ReadonlyArray<{ file: string; scope: string | null; base: string; folder: string; below: boolean }>, dirs: readonly string[]): void {
    const manifests: CargoManifestsRead = new Map();
    const roots = [...new Set(dirs.map((d) => path.resolve(d)))];
    // The project's own workspaces are read with their manifests (index.ts), not once more for a folder below them.
    const own: CargoRootsRead = new Map(roots.flatMap(ancestorsOf).map((d) => [d, { entries: [] }]));
    const options = { manifests, roots: own, given: new Set<readonly PrivateIndexEntry[]>(), inputs: this.inputs };
    const seen = new Set<string>();
    const names = new Map<string, string>();
    inPassOf(manifests, () => {
      let spent = { file: "", scope: null as string | null };
      try {
        chargePass(MAX_PASS_STEPS - CARGO_FOLDERS_STEPS);
        for (const { file, scope, base, folder, below } of folders) {
          if (seen.has(`${base}\0${folder}\0${below}`)) continue;
          seen.add(`${base}\0${folder}\0${below}`);
          spent = { file, scope };
          chargePass(LINK_STEPS);
          const top = path.resolve(base, folder);
          const within = roots.find((root) => isInside(top, root, path));
          if (within === undefined) continue;
          for (const at of below ? this.cratesBelow(top, scope) : [top]) for (const entry of this.takenFrom(at, { ...options, within, taken: below ? "nested" : "crate" })) {
            if (entry.unread === PASS_SPENT) throw new WorkspaceMembersNotRead(PASS_SPENT);
            if (entry.unread !== undefined) {
              const raw = entry.unread === NOT_PARSED || entry.unread === NOT_TOML ? readRuleFile(entry.file) : null;
              if (raw?.state !== "read" || cargoTextNamesPrivate(raw.text)) this.noteUnreadable("crates.io", entryFile(entry), entry.unread, scope);
            } else if (entry.name && !entry.ownCrate && !names.has(normName("crates.io", entry.name))) names.set(normName("crates.io", entry.name), lockEntryReason(entry));
          }
        }
      } catch (error) {
        if (!(error instanceof WorkspaceMembersNotRead)) throw error;
        this.noteUnreadable("crates.io", spent.file, "takes crates from more folders than this server reads for Cargo's configuration files, so what they take from a private registry is not known", spent.scope);
      }
    });
    if (names.size === 0) return;
    for (const root of roots) this.inputs.set(path.join(root, "Cargo.lock"), fileSignature(path.join(root, "Cargo.lock"), true));
    const locked = cratesFromCratesIo(roots);
    for (const [name, why] of names) if (!locked.has(name) && !this.cargoPatched.has(name)) this.cargoPatched.set(name, why);
  }

  /** What the crate in `at` takes from a private source, its manifest watched. */
  private takenFrom(at: string, options: ManifestSourceOptions): PrivateIndexEntry[] {
    const manifest = path.join(at, "Cargo.toml");
    if (!this.inputs.has(manifest)) this.inputs.set(manifest, fileSignature(manifest, true));
    return manifestPrivateSources(at, "crates.io", options);
  }

  /**
   * The folders at and below `top` that hold a Cargo.toml, as cargo looks for the crates of a `paths` override (1.97, run
   * offline): in every folder, but for one whose name starts with a dot, one that holds a `.git`, `target` beside a
   * Cargo.toml, and a link. The first two rules are not for `top` itself. Each is watched, up to MAX_MEMBER_PLACES_WATCHED.
   */
  private cratesBelow(top: string, scope: string | null): string[] {
    const crates: string[] = [];
    const todo = [top];
    for (let watched = 0; todo.length > 0; ) {
      const dir = todo.pop()!;
      chargePass(LIST_STEPS);
      if (watched++ < MAX_MEMBER_PLACES_WATCHED && !this.inputs.has(dir)) this.inputs.set(dir, fileSignature(dir));
      let children: Dirent[];
      try {
        children = projectReaddirSync(dir, { withFileTypes: true });
      } catch (error) {
        // Nothing there: cargo stops. There and not listed: what is below it is not known.
        if (!notThereCode(error)) this.noteUnreadable("crates.io", dir, "is named by a Cargo configuration's `paths` and could not be listed", scope);
        continue;
      }
      chargePass(children.length);
      const holds = new Set(children.map((child) => child.name.toLowerCase()));
      if (dir !== top && holds.has(".git")) continue;
      const crate = holds.has("cargo.toml");
      if (crate) crates.push(dir);
      for (const child of children) if (child.isDirectory() && !child.name.startsWith(".") && !(crate && child.name === "target")) todo.push(path.join(dir, child.name));
    }
    return crates;
  }

  /** The constructor's reading, every reader guarded (CONFIG_READERS). */
  private readRules(dirs: string[], env: NodeJS.ProcessEnv, memberDirs: string[], mirrors: ReadonlySet<string>): void {
    const isMirror = (url: string) => declaredMirror(url, mirrors);
    const guard = <T>(ecosystems: readonly string[], where: string, fallback: T, fn: () => T): T => {
      try {
        return fn();
      } catch (error) {
        this.failures.push({ ecosystems, where, what: readerFailureWords(error) });
        return fallback;
      }
    };
    const NPM = ["npm"];
    const PYPI = ["PyPI"];
    const CARGO = ["crates.io"];
    const GO = ["Go"];
    // Every home folder: HOME and USERPROFILE, both when they differ (review 8, B6).
    const homes = homeDirs(env);
    // Each directory and every one above it: npm applies a workspace root's `.npmrc` to every member,
    // and a server started in `packages/app` sent `@acme/vault-core` that `../../.npmrc` made private
    // (blind audit round 3, B2). Reading more files can only add private names. A file in a directory
    // applies to that directory and below (ScopedSetting): a `.cargo/config.toml` or PDM source in one
    // project of a tree made every crate and PyPI package of its siblings private (R8, nit).
    const withParents = [...new Set(dirs.flatMap((d) => ancestorsOf(path.resolve(d))))];
    const own = new Set(withParents);
    const members = [...new Set(memberDirs.map((d) => path.resolve(d)))].filter((d) => !own.has(d));
    const scopeDirs = [...withParents, ...members];
    // A member's folder is listed once, and only the settings files it holds are opened and watched, each by its own
    // signature, with the folder's for one that appears. It was asked for every settings file there is: 3,000 members
    // that each hold a `.env` left a ping unanswered for 12 s at the start, and took 1 s of every later call (review C2
    // of 2026-12-27, F5). The folder's signature first: a file that lands while it is listed still reads as a change.
    const memberSignatures = new Map(members.map((d) => [d, fileSignature(d)] as const));
    const entries = new Map(members.map((d) => [d, folderEntries(d)] as const));
    /** Whether `dir` may hold `name`: not when it was listed and does not; a name with a folder in it is asked of the disk. */
    const mayHold = (dir: string, name: string) => entries.get(dir)?.has(fileNameKey(name)) !== false || /[\\/]/.test(name);
    // The variables a registry setting names (`registry=${CORP_NPM}`), read through this, are part of
    // the environment the rules depend on: a change to one reads them again (stale).
    const consulted = new Set<string>();
    // Made for this read only: judgeRegistry keeps its answers for it (one value repeated on a thousand lines is
    // judged once: review 9, F4), and they go with it.
    const tracked: NodeJS.ProcessEnv = judgingWithin(
      new Proxy(env, {
        get: (target, key) => {
          if (typeof key === "string") consulted.add(key);
          return Reflect.get(target, key);
        },
      }),
    );
    const npmEnv = guard(NPM, "npm's settings in this server's environment (npm_config_*)", null, () => CONFIG_READERS.npmEnv(tracked));
    type Scoped = { file: string; scope: string | null };
    const inDirs = (name: string): Scoped[] => scopeDirs.filter((d) => mayHold(d, name)).map((d) => ({ file: path.resolve(d, name), scope: d }));
    const global = (files: Array<string | null>): Scoped[] => files.filter((f): f is string => Boolean(f)).map((f) => ({ file: path.resolve(f), scope: null }));
    // The user's `.npmrc` (`npm_config_userconfig` in any case, and `~/.npmrc` under every home) and the
    // global ones: npm_config_globalconfig never the only one, npm's builtin config and the prefix it sets
    // (review 8, B3 and B4).
    const globalNpmrcs = guard(NPM, "npm's global configuration files", [] as string[], () => CONFIG_READERS.npmGlobalFiles(env));
    const builtinNpmrcs = guard(NPM, "npm's builtin configuration", [] as string[], () => CONFIG_READERS.npmBuiltinFiles(env));
    const userNpmrcs = [...(npmEnv?.userconfigs ?? []), ...homes.map((h) => path.join(h, ".npmrc"))];
    // pnpm's own global rc, every place a pnpm on any platform looks (pnpm 10.34.6 read the first two
    // on Windows; it was never read, and a registry set only there sent every name: review 5, B5).
    const localAppData = env.LOCALAPPDATA || null;
    const xdg = env.XDG_CONFIG_HOME || null;
    const pnpmRcFiles = [xdg ? path.join(xdg, "pnpm", "rc") : null, localAppData ? path.join(localAppData, "pnpm", "config", "rc") : null, ...homes.flatMap((home) => [path.join(home, ".config", "pnpm", "rc"), path.join(home, "Library", "Preferences", "pnpm", "rc")])];
    const npmrcs = [...inDirs(".npmrc"), ...global([...userNpmrcs, ...globalNpmrcs, ...builtinNpmrcs, ...pnpmRcFiles])];
    // yarn reads its rc file (YARN_RC_FILENAME, a path under each folder too) in the project and above, and in the home directory.
    const yarnName = yarnRcFilename(env);
    const yarnrcs = [...inDirs(yarnName), ...global([...homes.map((home) => path.join(home, yarnName)), yarnRcAbsolute(env)])];
    // Yarn 1 reads `.yarnrc` in the project and every folder above, the home folder (and `.config/yarn`,
    // `.yarn/config`), /etc, and <prefix>/etc/yarnrc (`yarn config set registry` writes ~/.yarnrc; review 5, B1).
    const yarn1Global = globalNpmrcs.map((f) => path.join(path.dirname(f), "yarnrc"));
    const yarn1Home = homes.flatMap((home) => [path.join(home, ".yarnrc"), path.join(home, ".config", "yarn", "config"), path.join(home, ".yarn", "config")]);
    const yarn1rcs = [...inDirs(".yarnrc"), ...global([...yarn1Home, ...yarn1Global, ...(process.platform === "win32" ? [] : ["/etc/yarnrc", "/etc/yarn/config"])])];
    // bun reads the project's bunfig.toml and the user's ($XDG_CONFIG_HOME/.bunfig.toml, ~/.bunfig.toml).
    const bunfigs = [...inDirs("bunfig.toml"), ...global([xdg ? path.join(xdg, ".bunfig.toml") : null, ...homes.map((home) => path.join(home, ".bunfig.toml"))])];
    // pnpm v10+ reads `registry` and `registries` from pnpm-workspace.yaml (pnpmWorkspaceRegistries).
    const pnpmWorkspaces = inDirs("pnpm-workspace.yaml");
    // Round 23 (W2): a manager's own user-level file is user-level by what it is, even where the
    // ancestor walk reaches it as a project folder's file (a project under the home folder).
    const userLevel = new Set(
      [
        ...global([...userNpmrcs, ...globalNpmrcs, ...builtinNpmrcs, ...pnpmRcFiles]),
        ...global([...homes.map((home) => path.join(home, yarnName)), ...yarn1Home, ...yarn1Global]),
        ...global([xdg ? path.join(xdg, ".bunfig.toml") : null, ...homes.map((home) => path.join(home, ".bunfig.toml"))]),
      ].map((f) => fileKey(f.file)),
    );
    const ruleDir = (file: string, scope: string | null): string | null => (userLevel.has(fileKey(file)) ? null : scope);
    const goFile = guard(GO, "the `go env -w` file's location", null, () => goEnvPath(env));
    // pip's own files, and the pip.ini / pip.conf of every virtual environment of the project (review 8, B1).
    const venvFiles = guard(PYPI, "the virtual environments of this project", [] as string[], () => CONFIG_READERS.virtualenvs(dirs, withParents));
    const pipFiles = [...new Set([...guard(PYPI, "pip's configuration files", [] as string[], () => CONFIG_READERS.pipConfigFiles(env)), ...venvFiles])];
    // A virtual environment found beside the project (in a folder above it), not in one of its own folders: its
    // setting is withheld all the same, with the remedy that fits it (review 9, F6).
    const ownFolders = dirs.map((d) => path.resolve(d));
    const venvElsewhere = new Set(venvFiles.filter((f) => !ownFolders.some((d) => within(path.resolve(f), d))).map((f) => fileKey(f)));
    // uv finds `uv.toml` and `pyproject.toml` in the project and the directories above it; pipenv the Pipfile.
    const uvFiles = [...withParents.map((d) => ({ file: path.join(d, "uv.toml"), scope: d })), ...global(guard(PYPI, "uv's configuration files", [] as string[], () => uvConfigFiles(env)))];
    const pyprojects = withParents.map((d) => ({ file: path.join(d, "pyproject.toml"), scope: d }));
    // Beside a Pipfile.lock alone too: the `.env` there is pipenv's (below).
    const pipfiles = scopeDirs.filter((d) => mayHold(d, "Pipfile") || mayHold(d, "Pipfile.lock")).map((d) => ({ file: path.resolve(d, "Pipfile"), scope: d }));
    const cargoGlobal = new Set(cargoHomes(env).flatMap((cargoHome) => [path.resolve(cargoHome, "config.toml"), path.resolve(cargoHome, "config")]));
    const cargoFiles = guard(CARGO, "Cargo's configuration files", [] as string[], () => cargoConfigFiles([...dirs, ...members.filter((d) => mayHold(d, ".cargo"))], env, ancestorsOf)).map((file) => ({ file, scope: cargoGlobal.has(file) ? null : path.dirname(path.dirname(file)) }));
    // Signatures first: a write that lands while a file is read still reads as a change. The scanned
    // folders themselves too: a virtual environment created in one later is read then.
    this.inputs = signatureMap([...[...npmrcs, ...yarnrcs, ...yarn1rcs, ...bunfigs, ...pnpmWorkspaces, ...uvFiles, ...pyprojects, ...pipfiles, ...cargoFiles].map((f) => f.file), ...(goFile ? [goFile] : []), ...pipFiles, ...dirs.map((d) => path.resolve(d))], true);
    // Every member's folder is an input, a folder recorded for its dotenv file alone too: all of them are looked at on
    // every call (stale). A candidate of this release looked at those in turn, 128 a call, to save the look (0.3 ms a
    // folder on Windows): a registry written into the .env of one of 3,000 packages while the server runs was then
    // noticed up to 24 calls later, and the names it makes private were looked up meanwhile.
    for (const [d, signature] of memberSignatures) this.inputs.set(d, signature);
    this.folderInputs = new Set([...dirs.map((d) => path.resolve(d)), ...members]);
    // A file's text, null when nothing is there. One that is there and could not be read, or is past a
    // size or line bound (config-limits.ts), is recorded: its ecosystem fails closed under `scope`.
    // `shown`: how an answer names the file, when it is not by its path (a file reached through a `${NAME}`: S4).
    /** The pyproject.toml and Pipfile files that were there and not read (readUnreadNames). */
    const lookedAt: Array<[string, RuleFileRead]> = [];
    const read = (file: string, ecosystem: string, scope: string | null, shown: string = file): string | null => {
      const got = readRuleFile(file, { bytes: MAX_CONFIG_BYTES, words: BOUND_WORDS.size, ecosystem });
      if (path.basename(file) === "pyproject.toml") lookedAt.push([file, got]);
      if (got.state === "unreadable") this.noteUnreadable(ecosystem, shown, reasonAs(got.reason, file, shown), scope);
      if (got.state !== "read") return null;
      const bound = configTextBound(got.text);
      if (bound) this.noteUnreadable(ecosystem, shown, bound, scope);
      return bound ? null : got.text;
    };

    // pip. Later files win in pip, but which one wins can depend on a file this server cannot see
    // the same way pip does: any index-url that is not public makes the requirements private.
    // `env`: the value IS a variable of this server's environment (PIP_INDEX_URL...), the user's own setting, shown
    // by its host only (review 5, the MAJOR). A location a FILE wrote with a `${NAME}` is an EnvExpanded: judged as it
    // reads here, shown as written (audit 2026-12-22, S4).
    type PipSetting = { url: Located; from: string; env?: true; remedy?: string };
    let pipIndex: PipSetting | null = null;
    const extra: PipSetting[] = [];
    const noteIndex = (url: Located, from: string, fromEnv = false, remedy?: string) => {
      if (!pipIndex || !decide(url, isPublicPypiIndex)) pipIndex = { url, from, ...(fromEnv ? { env: true as const } : {}), ...(remedy ? { remedy } : {}) };
    };
    /** Constraints and requirements files pip.ini or the environment names: pip reads their index options (review 5, B9). */
    const optionFiles: Array<{ file: string; from: string; env?: true }> = [];
    for (const file of pipFiles) {
      const text = read(file, "PyPI", null);
      if (text === null) continue;
      const conf = guard(PYPI, file, null, () => CONFIG_READERS.pipConfig(text));
      if (!conf) continue;
      const remedy = venvElsewhere.has(fileKey(file)) ? VENV_ELSEWHERE_REMEDY : undefined;
      for (const index of conf.indexes) noteIndex(index, file, false, remedy);
      if (conf.noIndex) noteIndex(PIP_NO_INDEX_LABEL, `no-index, ${file}`, false, remedy);
      pushAll(extra, conf.extra.map((url) => ({ url, from: file, ...(remedy ? { remedy } : {}) })));
      pushAll(optionFiles, conf.files.map((f) => ({ file: f, from: `constraint or requirement, ${file}` })));
    }
    // PIP_INDEX_URL, PIP_PYPI_URL, PIP_EXTRA_INDEX_URL, PIP_FIND_LINKS, PIP_NO_INDEX, and the prefixes pip's options accept (R8, B4).
    const pipEnv = guard(PYPI, "pip's settings in this server's environment (PIP_*)", { index: [], extra: [], files: [] }, () => CONFIG_READERS.pipEnv(env));
    for (const setting of pipEnv.index) noteIndex(setting.url.trim(), setting.from, true);
    pushAll(extra, pipEnv.extra.map((e) => ({ ...e, env: true as const })));
    pushAll(optionFiles, pipEnv.files);
    // The files those settings name, read for their index options as an include is. One that could not be read: the index is not known.
    let pipUnknown: PrivateSetting | null = null;
    readingPipFiles(() => {
      for (const { file, from, env: named } of optionFiles) {
        // The index is not known by then, whatever the next file says: 600 files of 999 includes held the server for 5 s (2027-01-02).
        if (pipUnknown) break;
        const options = guard(PYPI, named ? `the file ${from} names` : `${file}, which ${from} names`, null, () => CONFIG_READERS.pipOptionFile(file, from, dirs, (f) => this.inputs.set(f, fileSignature(f)), named === true));
        if (!options) continue;
        pipUnknown = options.unknown;
        // An index written in that file is shown as written, one with a `${NAME}` in it too, the variable named (S4).
        const through = (l: Located) => (typeof l === "string" ? "" : ` through ${shownVariables(l.used)}, read from this server's environment`);
        for (const index of options.indexes) noteIndex(index, `--index-url in ${options.file}${through(index)}, which ${from} names`);
        pushAll(extra, options.extra.map((e) => ({ url: e, from: `${options.file}${through(e)}, which ${from} names` })));
      }
    });
    const chosen = pipIndex as PipSetting | null;
    const pipLabel = (s: PipSetting): PrivateSetting => ({
      ...(typeof s.url !== "string"
        ? { url: writtenLabel(s.url.written), from: s.from, host: null, written: true as const }
        : s.url === PIP_NO_INDEX_LABEL
          ? { url: s.url, from: s.env ? `${s.from}, read from this server's environment` : s.from }
          : s.env
            ? envSetting(s.url, s.from)
            : { url: fileLocationLabel(s.url), from: s.from }),
      ...(s.remedy ? { remedy: s.remedy } : {}),
    });
    this.pipIndex = chosen && !decide(chosen.url, isPublicPypiIndex) && !decide(chosen.url, isMirror) ? pipLabel(chosen) : pipUnknown;
    const extraPrivate = extra.filter((e) => !decide(e.url, isPublicExtraPypiIndex) && !decide(e.url, isMirror));
    this.pipExtra = [...new Set(extraPrivate.map((e) => pipLabel(e).url))];
    this.pipExtraFrom = extraPrivate.length > 0 ? pipLabel(extraPrivate[0]) : null;
    // PIP_PYPI_URL and the prefixes pip takes for it (PIP_INDEX_URL and its own start with PIP_I).
    const pypiUrl = pipEnv.index.find((s) => /^PIP_P/i.test(s.from) && s.url !== PIP_NO_INDEX_LABEL && !decide(s.url.trim(), isPublicPypiIndex) && !decide(s.url.trim(), isMirror));
    this.pipenvPip = this.pipExtraFrom ?? (pypiUrl ? envSetting(pypiUrl.url.trim(), pypiUrl.from) : pipUnknown);

    // uv, Poetry, PDM, pipenv: every TOML file through the one TOML path reader, with a net (review 8, B5).
    // A variable's value is shown by its host only (review 5, the MAJOR); a local find-links folder by what it is.
    const python: Array<ScopedSetting & { env?: true }> = guard(PYPI, "uv's, pipenv's and PDM's settings in this server's environment", [] as PrivateSetting[], () => CONFIG_READERS.uvEnv(env)).map((s) => ({ ...s, scope: null, env: true as const }));
    const netFrom = (file: string, setting: string) => `${file}: \`${setting}\`, a setting this server does not read the way uv, Poetry, PDM and pipenv do, so it is taken as an index; correct or remove it if nothing should install from it`;
    const tomlFrom = (s: PythonTomlSetting, file: string) => (s.maybe ? netFrom(file, s.setting ?? "") : s.setting ? `${s.setting}, ${file}` : file);
    for (const [files, reader] of [[uvFiles, CONFIG_READERS.uvToml], [pyprojects, CONFIG_READERS.pyproject]] as const) {
      for (const { file, scope } of files) {
        const text = read(file, "PyPI", scope);
        if (text === null) continue;
        const got = guard(PYPI, file, null, () => reader(text));
        if (!got) continue;
        if (got.unread) this.noteUnreadable("PyPI", file, got.unread, scope);
        // find-links and no-index, under pip's find-links policy, the setting named in the reason (pre-publish round 10, W12).
        for (const s of got.settings) python.push({ url: s.url, from: tomlFrom(s, file), scope, ...(s.maybe ? { maybe: true as const } : {}) });
      }
    }
    // A pyproject.toml or a Pipfile of a folder of the project that is not read, because its bytes are no
    // text (a NUL in them), for its size, or for a merge conflict that is not whole: no reader saw a word of it, and a package it takes from a folder or an index of
    // its own was sent when the root installs one of that name, where 6.7.2 read it and withheld it (2026-12-30). Each name
    // in it is withheld. (A requirements file: resolvePython's `heard`.)
    // Here the files no line above reads; those that one reads are in `lookedAt` already, or come to it below (a Pipfile).
    for (const file of members.filter((dir) => mayHold(dir, "pyproject.toml")).map((dir) => path.join(dir, "pyproject.toml"))) {
      lookedAt.push([file, readRuleFile(file, { bytes: MAX_CONFIG_BYTES, words: BOUND_WORDS.size, uncounted: true })]);
    }
    /** What each Pipfile declares: private wherever it is named when the `.env` beside it moves pipenv (below). */
    const pipfileDeclares = new Map<string | null, string[]>();
    /** One Pipfile: its source that is not public, or null. `unread`: why it could not be read. `shown`: how an answer names it, when not by its path. */
    const readPipfile = (file: string, scope: string | null, shown: string = file): PipfileRead => {
      const got = readRuleFile(file, { bytes: MAX_CONFIG_BYTES, words: BOUND_WORDS.size, ecosystem: "PyPI" });
      if (got.state === "absent") return { absent: true };
      if (shown === file) lookedAt.push([file, got]);
      // The line and nesting bounds are the TOML reader's own (`pipfile.unread`).
      const pipfile = got.state === "unreadable" ? null : guard(PYPI, shown, null, () => CONFIG_READERS.pipfile(got.text));
      const unread = got.state === "unreadable" ? reasonAs(got.reason, file, shown) : (pipfile?.unread ?? null);
      if (unread !== null && shown === file) this.noteUnreadable("PyPI", file, unread, scope);
      if (unread !== null && shown === file) {
        // (Bytes that are no text, or in two encodings: read letter by letter, for the names alone.)
        const text = got.state === "read" ? got.text : (got.bytes?.toString("latin1").replaceAll("\0", "") ?? "");
        const why = unreadRuleReason(file, unread, "PyPI");
        this.pipfileUnreadFiles.set(why, file);
        const open = got.state === "unreadable" && got.bytes !== undefined && !NO_TEXT.has(got.reason);
        for (const name of unreadTomlNames(text, open)) if (!this.pipfileUnreadNames.has(name)) this.pipfileUnreadNames.set(name, why);
      }
      if (pipfile === null || unread !== null) return { unread: unread ?? "could not be read" };
      pipfileDeclares.set(scope, pipfile.declared);
      // What it takes from git, a folder or an address, with a Pipfile.lock beside it or none (pipfile-sources.ts).
      for (const p of guard(PYPI, shown, [], () => pipfileSources((got as { text: string }).text))) if (!this.pipfileElsewhere.has(pep503(p.name))) this.pipfileElsewhere.set(pep503(p.name), `${shown} takes it from ${p.registry}: ${NOT_REGISTRY_MARK}, so it was not looked up`);
      const index = pipfile.indexes.find((url) => !isMirror(url));
      const hit = pipfile.net.find((h) => !isMirror(h.url));
      if (!index && !hit) return { source: null };
      const label = fileLocationLabel(index ?? (hit as TomlNetHit).url);
      // Its packages are private wherever they are named: no lockfile or tree group may list them.
      for (const name of pipfile.names) if (!this.pipfileNames.has(pep503(name))) this.pipfileNames.set(pep503(name), `${shown} installs it from ${label} (a Pipfile [[source]]), not pypi.org; ${PUBLIC_MIRRORS_HINT}`);
      return { source: index ? { url: index, from: shown, scope } : { url: (hit as TomlNetHit).url, from: netFrom(shown, (hit as TomlNetHit).setting), scope, maybe: true } };
    };
    for (const { file, scope } of pipfiles) {
      const { source } = readPipfile(file, scope);
      if (source) python.push(source);
    }
    this.readUnreadNames(lookedAt);
    /** One dotenv file a package manager loads, by the names it takes a registry from (dotenv-registry.ts). `shown`: how an answer names it. */
    const readDotenv = (kind: "pipenvDotenv" | "bunDotenv", file: string, scope: string, shown: string = file): ScopedSetting | null => {
      const [ecosystem, tool, setting] = kind === "bunDotenv" ? (["npm", "bun install", "a registry that may not be public"] as const) : (["PyPI", "pipenv", "an index that may not be public"] as const);
      this.inputs.set(file, fileSignature(file, true));
      const got = readRuleFile(file, { bytes: MAX_CONFIG_BYTES, words: BOUND_WORDS.size, ecosystem });
      // One that cannot be parsed counts only when it may write one of the names (dotenv-registry.ts): any project may have one.
      const unknown = dotenvUnknown(got, kind === "bunDotenv" ? BUN_DOTENV : PIPENV_DOTENV);
      const name = unknown !== null || got.state !== "read" ? null : guard([ecosystem], shown, null, () => CONFIG_READERS[kind](got.text, isMirror));
      const found = { url: setting, scope, host: null, maybe: true as const };
      if (name !== null) return { ...found, from: `${shownVariables([name])} in ${shown}, which ${tool} loads; its value is not a public one written plainly, and is not shown`, remedy: `write a public URL there, or remove the line; ${PUBLIC_MIRRORS_HINT}` };
      return unknown !== null ? { ...found, from: unreadDotenvWords(shown, reasonAs(unknown, file, shown), tool), unread: true } : null;
    };
    // pipenv loads the `.env` beside the Pipfile over its environment, or the file PIPENV_DOTENV_LOCATION names (a
    // relative one from the folder pipenv is run in). Both are read: the install may run without the variable. That
    // PIPENV_DONT_LOAD_ENV is set here releases nothing for the same reason.
    const pipenvFolders = pipfiles.filter(({ file, scope }) => projectExists(file) || (scope !== null && projectExists(path.join(scope, "Pipfile.lock"))));
    for (const { scope } of pipenvFolders) if (scope !== null) this.pipenvDirs.add(path.resolve(scope));
    this.readNamedPipfile(env.PIPENV_PIPFILE, dirs, pipenvFolders.flatMap(({ scope }) => (scope === null ? [] : [scope])), readPipfile, (file, scope, shown) => readDotenv("pipenvDotenv", file, scope, shown));
    const dotenvAt = env.PIPENV_DOTENV_LOCATION?.trim();
    for (const { scope } of pipenvFolders) {
      if (scope === null) continue;
      const found = [readDotenv("pipenvDotenv", path.join(scope, ".env"), scope)];
      const shown = "the file PIPENV_DOTENV_LOCATION names";
      if (dotenvAt && /^[\\/]{2}/.test(dotenvAt)) found.push({ url: "an index that may not be public", host: null, maybe: true, unread: true, scope, from: unreadDotenvWords(shown, "is on a network path, which this server never opens", "pipenv") });
      else if (dotenvAt) for (const base of new Set([scope, ...dirs].map((d) => path.resolve(d)))) found.push(readDotenv("pipenvDotenv", path.resolve(base, dotenvAt), scope, shown));
      for (const f of found) {
        if (!f) continue;
        this.pythonIndexes.push({ ...f, unlocked: true });
        for (const name of pipfileDeclares.get(scope) ?? []) if (!this.pipfileNames.has(pep503(name))) this.pipfileNames.set(pep503(name), `pipenv may install it from ${f.url} (${f.from}), not pypi.org${settingHint(f)}`);
      }
    }
    // The no-index label is not a URL: kept as it is, and no mirror can declare it public.
    const pythonLabel = (p: ScopedSetting & { env?: true }): ScopedSetting => {
      const maybe = p.maybe ? { maybe: true as const } : {};
      if (p.url === UV_NO_INDEX_LABEL) return { url: p.url, from: p.from, scope: p.scope };
      if (p.url === PDM_NO_URL_LABEL) return { url: p.url, from: p.from, scope: p.scope, remedy: "write the source's `url` in pyproject.toml to have it judged; what `pdm config` and pdm.toml set is not read" };
      if (!p.env) return { url: fileLocationLabel(p.url), from: p.from, scope: p.scope, ...maybe };
      return /^file:/i.test(p.url) ? { url: "a local find-links folder", from: `${p.from}, read from this server's environment`, scope: p.scope } : { ...envSetting(p.url, p.from), scope: p.scope };
    };
    pushAll(this.pythonIndexes, python.filter((p) => !isMirror(p.url)).map(pythonLabel));

    // npm, pnpm, Yarn, Bun. Every default registry is judged as each tool that reads its file would expand
    // it (registry-env.ts): public, a private host, or a setting that could not be read, which fails
    // closed. One whose host could not be read was dropped, and `registry=${CORP_NPM}` sent every npm
    // name (audit 2026-12-20, L1). Each file is read precisely, as its own tool reads it, and then by the
    // net under that reader (registry-spellings.ts, review 5): any other registry-like setting, and any
    // registry URL beside a registry-like key on a line the reader did not place, whose value is not a
    // plain public registry under every reading, makes npm private under that file's folder.
    const npmDefaults: ScopedSetting[] = [];
    const netDefaults: ScopedSetting[] = [];
    const servesPublic = (url: string) => isPublicNpmRegistry(url) || isMirror(url);
    const noteDefault = (raw: string, readers: readonly RegistryReader[], from: string, scope: string | null, label: string, origin: "file" | "environment" = "file", remedy?: string): boolean => {
      const judged = judgeRegistry(raw, readers, tracked, servesPublic);
      if (judged.kind === "private") npmDefaults.push({ ...shownRegistry(raw, judged, from, origin), scope, ...(remedy ? { remedy } : {}) });
      else if (judged.kind === "unread") npmDefaults.push({ url: `a registry ${label} sets`, from: `${from}: ${unreadRegistryWords(judged.unset)}`, scope, unread: true });
      // Public because a variable of this server's environment says so: the answer says it (envRegistryNote).
      else if (origin === "file" && judged.vars && judged.vars.length > 0) this.envPublic.push({ from, vars: judged.vars });
      return judged.kind !== "public";
    };
    /**
     * A default registry with more than one reading: the first is its tool's own (quotes and escapes read)
     * and is judged whole; a further one (the text as written) counts only when it names another host. A
     * value that is no string (a map, a list) could not be read.
     */
    const noteDefaultValues = (values: ReadonlyArray<string | null>, readers: readonly RegistryReader[], from: string, scope: string | null, label: string, remedy?: string) => {
      const verdict = defaultVerdict(values, readers, tracked, servesPublic);
      if (verdict === "no-value") npmDefaults.push({ url: `a registry ${label} sets`, from: `${from}: its registry setting is not one plain value (a map or a list); write the URL plainly`, scope, unread: true });
      else if (verdict === null) {
        // Public: noteDefault records a variable that made it so (envRegistryNote).
        if (typeof values[0] === "string") noteDefault(values[0], readers, from, scope, label, "file", remedy);
      } else if (verdict.judged.kind === "private") npmDefaults.push({ ...shownRegistry(verdict.raw, verdict.judged, from, "file"), scope, ...(remedy ? { remedy } : {}) });
      else npmDefaults.push({ url: `a registry ${label} sets`, from: `${from}: ${unreadRegistryWords(verdict.judged.unset)}`, scope, unread: true });
    };
    /** The net's hits for one file or variable: npm MAY install from what each names (PrivateSetting.maybe). */
    const noteNet = (candidates: NetCandidate[], where: string, scope: string | null, origin: "file" | "environment", remedy?: string) => {
      for (const hit of registryNetHits(candidates, tracked, servesPublic)) {
        const named = hit.setting === where ? where : `${where}: ${hit.setting}`;
        const from = `${named}, a registry setting this server does not read the way every package manager does, so it is taken as the registry; correct or remove it if nothing should install from it`;
        if (hit.judged.kind === "private") netDefaults.push({ ...shownRegistry(hit.raw, hit.judged, from, origin), scope, maybe: true, ...(remedy ? { remedy } : {}) });
        else netDefaults.push({ url: "a registry that could not be read", from: `${from}; ${unreadRegistryWords(hit.judged.unset)}`, scope, unread: true, maybe: true });
      }
    };
    const addScope = (s: string, from: string, dir: string | null, of: "npm" | "yarn" | "bun" | "pnpm") => {
      if (this.npmScopes.has(s)) return;
      this.npmScopes.set(s, from);
      this.npmScopeDirs.set(s, dir);
      this.npmScopeOf.set(s, of);
    };
    for (const { scope, from } of npmEnv?.scopes ?? []) addScope(scope, from, null, "npm");
    if (npmEnv?.registry) noteDefault(npmEnv.registry.url, NPMRC_READERS, npmEnv.registry.from, null, npmEnv.registry.from, "environment");
    // npm_config_userconfig / globalconfig naming a variable not set here: which file npm reads is not known.
    for (const { from, unset } of npmEnv?.unreadPaths ?? []) npmDefaults.push({ url: `a registry the file ${from} names may set`, from: `${from}: the file it names could not be read as a path${unset.length > 0 ? `, and ${shownVariables(unset)} ${unset.length === 1 ? "is" : "are"} not set in the environment this server was started in` : ""}`, scope: null, unread: true });
    const seen = new Set<string>();
    const firstRead = (file: string) => {
      const key = fileKey(file);
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    };
    /** One npm configuration file through its reader (CONFIG_READERS), guarded; one past a bound fails closed under its folder. */
    const readNpm = (kind: "npmrc" | "yarnrc" | "yarn1rc" | "bunfig", file: string, scope: string | null, shown: string = file): NpmConfigRead | null => {
      const text = read(file, "npm", scope, shown);
      if (text === null) return null;
      const rc = guard(NPM, shown, null, () => CONFIG_READERS[kind](text, tracked));
      if (rc?.unread) this.noteUnreadable("npm", shown, rc.unread, scope);
      return rc?.unread ? null : rc;
    };
    // `.npmrc` files, npm's builtin config and pnpm's rc, and every file one of them names with userconfig=,
    // globalconfig= or prefix= (npm 10.9.2 reads the registry of the file named: review 5, B3), up to
    // MAX_CONFIG_CHAIN files deep. A file past that, or past MAX_FOLLOWED files in all, is not read: npm under
    // it fails closed (it was dropped without a word).
    // `shown`: set for a file whose path came through a `${NAME}` of this server's environment (`userconfig=${X}/npmrc`),
    // and for every file such a file names: the path holds the variable's value, so an answer names the file by the
    // setting that names it, as written, and never by its path (audit 2026-12-22, S4).
    const npmrcQueue: Array<{ file: string; scope: string | null; depth: number; shown?: string }> = npmrcs.map((f) => ({ ...f, depth: 0 }));
    // npm's builtin config: its `prefix=` and `globalconfig=` are where npm looks for the global npmrc, which
    // npmGlobalConfigFiles already read (with every default prefix); followed again here, an unset variable in
    // the Windows installer's `prefix=${APPDATA}\npm` would read as a file nobody can name.
    const builtinKeys = new Set(builtinNpmrcs.map((f) => fileKey(f)));
    // npm's own global and builtin files, read although npm_config_globalconfig names another (pnpm sets it to its
    // own rc under `pnpm run`): withheld all the same, with the remedy that fits them (review 9, F6).
    const globalNamed = new Set((npmEnv?.globalconfigs ?? []).map((f) => fileKey(path.resolve(f))));
    const npmGlobalElsewhere = new Set(globalNamed.size === 0 ? [] : [...globalNpmrcs, ...builtinNpmrcs].map((f) => fileKey(path.resolve(f))).filter((k) => !globalNamed.has(k)));
    for (let q = 0; q < npmrcQueue.length; q++) {
      const { file, scope, depth, shown } = npmrcQueue[q];
      /** The file as an answer names it. */
      const fileShown = shown ?? file;
      if (q >= MAX_FOLLOWED) {
        npmDefaults.push({ url: "a registry a configuration file names may set", from: `${fileShown}: ${BOUND_WORDS.chain}`, scope, unread: true });
        break;
      }
      // One a file names is read for the folder of the file that names it, also when it is another folder's own: npm 10.9
      // took the private registry of `userconfig=../b/.npmrc` in a, and the names of a were looked up (in 6.7.2 too).
      const readFor = (dir: string | null) => `${fileKey(file)}\0${dir ?? ""}`;
      if (depth > 0 ? seen.has(readFor(scope)) || seen.has(readFor(null)) : !firstRead(file)) continue;
      seen.add(readFor(scope));
      const rc = readNpm("npmrc", file, scope, fileShown);
      if (!rc) continue;
      for (const s of rc.scopes) addScope(s, fileShown, ruleDir(file, scope), "npm");
      const remedy = npmGlobalElsewhere.has(fileKey(file)) ? NPM_GLOBAL_ELSEWHERE_REMEDY : undefined;
      for (const d of rc.defaults) noteDefaultValues(d.values, d.readers, fileShown, scope, ".npmrc", remedy);
      noteNet(rc.net, fileShown, scope, "file", remedy);
      for (const { key, value } of rc.follow) {
        if (builtinKeys.has(fileKey(file)) && key !== "userconfig") continue;
        if (depth + 1 > MAX_CONFIG_CHAIN) {
          npmDefaults.push({ url: `a registry the file ${key}= names may set`, from: `${fileShown}: ${key}= ${BOUND_WORDS.chain}`, scope: ruleDir(file, scope), unread: true });
          continue;
        }
        const named = npmPathSettings(value, tracked);
        const where = `${fileShown}: ${key}=`;
        // Through a variable, or named by a file that was: this file's path is never shown either.
        const followedAs = named.used.length > 0 || shown !== undefined ? `the file that ${where}${writtenLabel(value)} names${named.used.length > 0 ? ` (${shownVariables(named.used)} read from this server's environment)` : ""}` : undefined;
        if (named.paths === null) {
          npmDefaults.push({ url: `a registry the file ${key}= names may set`, from: `${where} could not be read as a path${named.unset.length > 0 ? `, and ${shownVariables(named.unset)} ${named.unset.length === 1 ? "is" : "are"} not set in the environment this server was started in` : ""}`, scope: ruleDir(file, scope), unread: true });
          continue;
        }
        for (const namedPath of named.paths) {
          // A network path is never opened (on Windows that connection sends the user's NTLM hash).
          if (/^[\\/]{2}/.test(namedPath)) {
            npmDefaults.push({ url: `a registry the file ${key}= names may set`, from: `${where} names a network path, which this server never opens; npm reads the registry from that file`, scope: ruleDir(file, scope), unread: true });
            continue;
          }
          const target = key === "prefix" ? path.join(namedPath, "etc", "npmrc") : namedPath;
          // npm takes a relative path from the folder it runs in: each project folder, and the file's own.
          const candidates = path.isAbsolute(target) ? [path.resolve(target)] : [...new Set([path.dirname(file), ...dirs].map((d) => path.resolve(d, target)))];
          for (const c of candidates) {
            this.inputs.set(c, fileSignature(c, true));
            if (followedAs) this.shownAs.set(c, followedAs);
            npmrcQueue.push({ file: c, scope: ruleDir(file, scope), depth: depth + 1, ...(followedAs ? { shown: followedAs } : {}) });
          }
        }
      }
    }
    /** Every `.yarnrc.yml` that was read, with its text: read again below with the variables Yarn 4's environment files set. */
    const yarnTexts: Array<{ file: string; scope: string | null; text: string }> = [];
    for (const { file, scope } of yarnrcs) {
      if (!firstRead(file)) continue;
      const rc = readNpm("yarnrc", file, scope);
      if (!rc) continue;
      const text = read(file, "npm", scope);
      if (text !== null) yarnTexts.push({ file, scope, text });
      for (const s of rc.scopes) addScope(s, file, ruleDir(file, scope), "yarn");
      for (const d of rc.defaults) noteDefaultValues(d.values, d.readers, file, scope, path.basename(file));
      noteNet(rc.net, file, scope, "file");
    }
    for (const { file, scope } of yarn1rcs) {
      if (!firstRead(file)) continue;
      const rc = readNpm("yarn1rc", file, scope);
      if (!rc) continue;
      for (const s of rc.scopes) addScope(s, file, ruleDir(file, scope), "yarn");
      for (const d of rc.defaults) noteDefaultValues(d.values, d.readers, file, scope, ".yarnrc");
      noteNet(rc.net, file, scope, "file");
    }
    const yarnEnv = guard(NPM, "Yarn's settings in this server's environment (YARN_*)", null, () => CONFIG_READERS.yarnEnv(tracked));
    for (const { scope, from } of yarnEnv?.scopes ?? []) addScope(scope, from, null, "yarn");
    // YARN_NPM_REGISTRY_SERVER (Yarn 2+, every spelling Yarn reads) and YARN_REGISTRY (Yarn 1, review 5, B1): read as both read them.
    for (const r of yarnEnv?.registries ?? []) noteDefault(r.url, [...YARNRC_READERS, ...NPMRC_READERS], r.from, null, r.from, "environment");
    // Yarn 4's environment files (yarn-env-files.ts): `.env.yarn` in the folder Yarn is run in, or the files
    // `injectEnvironmentFiles` names in place of it, laid over the environment before a `${NAME}` is expanded. A
    // setting is read again with each file's variables and with all of them, and either reading private is private.
    const yarnEnvExpands = (yarnEnv?.keys ?? []).some((key) => tracked[key]?.includes("${"));
    for (const dir of new Set([...dirs, ...memberDirs].map((d) => path.resolve(d)))) {
      const chain = yarnTexts.filter((rc) => within(dir, rc.scope));
      const expanding = chain.filter((rc) => yarnrcExpandsRegistry(rc.text));
      if (expanding.length === 0 && !yarnEnvExpands) continue;
      // What Yarn installs from a workspace's folder, it installs for the project whose yarn.lock is there or above.
      const scope = ancestorsOf(dir).find((d) => projectExists(path.join(d, "yarn.lock"))) ?? dir;
      const unknown = (why: string) => npmDefaults.push({ url: "a registry a Yarn environment file may set", from: why, scope, unread: true });
      const wanted: Array<{ file: string; optional: boolean }> = [];
      const want = (names: readonly string[], base: string, from: string) => {
        for (const name of names) {
          const at = name.replace(/\?$/, "");
          // Yarn stops on a variable there (4.5.3, 4.19.0); a network path is never opened (npm's userconfig= above).
          if (at.includes("${") || /^[\\/]{2}/.test(at)) unknown(`${from}: \`injectEnvironmentFiles\` names a file this server does not open, so the variables it sets are not known`);
          else wanted.push({ file: path.resolve(base, at), optional: at !== name });
        }
      };
      let named = false;
      for (const rc of chain) {
        const files = yarnInjectedFiles(rc.text);
        if (files === undefined) continue;
        named = true;
        if (files === null) unknown(`${rc.file}: \`injectEnvironmentFiles\` is in a form this server does not read; write it as a plain list of files`);
        else want(files, path.dirname(rc.file), rc.file);
      }
      for (const key of Object.keys(env)) {
        if (yarnSettingName(key) !== "injectEnvironmentFiles" || !env[key]?.trim()) continue;
        named = true;
        want(yarnFileList(env[key]), dir, key);
      }
      if (!named) want([".env.yarn?"], dir, ".env.yarn");
      if (wanted.length > MAX_CONFIG_CHAIN) unknown(`${chain[0]?.file ?? "Yarn's settings"}: \`injectEnvironmentFiles\` names more than ${MAX_CONFIG_CHAIN} files, which this server does not read`);
      const all = new Map<string, string>();
      const overlays: Array<{ vars: ReadonlyMap<string, string>; from: string }> = [];
      for (const { file, optional } of wanted.slice(0, MAX_CONFIG_CHAIN)) {
        this.inputs.set(file, fileSignature(file, true));
        const text = read(file, "npm", scope);
        if (text === null) {
          if (!optional) unknown(`${file}: \`injectEnvironmentFiles\` names it and it could not be read, so the variables it sets are not known`);
          continue;
        }
        const set = envFileVariables(text);
        const own = new Map<string, string>();
        for (const [name, value] of set ?? []) {
          // Yarn expands a value from the environment and what the files set before it.
          const over = overlaid(tracked, all);
          const read = yarnReading(value, over).value ?? yarnLegacyReading(value, over).value;
          if (read === null) unknown(`${file}: the value of ${shownVariables([name])} names a variable that is not set in the environment this server was started in`);
          else for (const vars of [own, all]) vars.set(name, read);
        }
        if (set === null) unknown(`${file}: a line of it could not be read, so the variables it sets are not known`);
        overlays.push({ vars: own, from: file });
      }
      if (overlays.length > 1) overlays.push({ vars: all, from: overlays.map((o) => o.from).join(" and ") });
      for (const { vars, from: envFile } of overlays) {
        const over = judgingWithin(overlaid(tracked, vars));
        const settings: Array<{ file: string; scope: string | null; read: Pick<NpmConfigRead, "scopes" | "defaults" | "net"> | null }> = expanding.map((rc) => ({ ...rc, read: guard(NPM, rc.file, null, () => CONFIG_READERS.yarnrc(rc.text, over)) }));
        if (yarnEnvExpands) {
          const again = guard(NPM, "Yarn's settings in this server's environment (YARN_*)", null, () => CONFIG_READERS.yarnEnv(over));
          for (const r of again?.registries ?? []) settings.push({ file: r.from, scope: null, read: { scopes: [], defaults: [{ values: [r.url], readers: YARNRC_READERS }], net: [] } });
        }
        for (const { file, scope: of, read: rc } of settings) {
          for (const s of rc?.scopes ?? []) addScope(s, file, ruleDir(file, of), "yarn");
          const hits = [...(rc?.defaults ?? []).map((d) => defaultVerdict(d.values, d.readers, over, servesPublic)), ...registryNetHits(rc?.net ?? [], over, servesPublic)];
          // As written: nothing of what the file put there is shown (env-text.ts, S4).
          for (const hit of hits) {
            if (hit === null || hit === "no-value") continue;
            if (hit.judged.kind === "private") npmDefaults.push({ url: writtenRegistryLabel(hit.raw), from: `${file}, read with the variables ${envFile} sets`, scope, host: null, written: true });
            else unknown(`${file}, read with the variables ${envFile} sets: ${unreadRegistryWords(hit.judged.unset)}`);
          }
        }
      }
    }
    // BUN_CONFIG_REGISTRY: Bun's default registry (Bun 1.3.14 installed from it; review 5, B4).
    const bunKeys = Object.keys(env).filter((key) => /^bun_config_registry$/i.test(key));
    for (const key of bunKeys) {
      const value = tracked[key];
      if (value?.trim()) noteDefault(value.trim(), BUNFIG_READERS, key, null, key, "environment");
    }
    // The dotenv files Bun loads in the folder of a package.json (in a workspace the root's, a folder above a member).
    for (const dir of scopeDirs) {
      if (!mayHold(dir, "package.json")) continue;
      // (One that is not there is watched by the record of this look: reads-seen.ts.)
      if (!projectExists(path.join(dir, "package.json"))) continue;
      for (const name of BUN_DOTENV_FILES) {
        if (!mayHold(dir, name)) continue;
        const found = readDotenv("bunDotenv", path.join(dir, name), dir);
        if (found) npmDefaults.push(found);
      }
    }
    for (const { file, scope } of bunfigs) {
      if (!firstRead(file)) continue;
      const bunfig = readNpm("bunfig", file, scope);
      if (!bunfig) continue;
      for (const s of bunfig.scopes) addScope(s, file, ruleDir(file, scope), "bun");
      for (const d of bunfig.defaults) noteDefaultValues(d.values, d.readers, file, scope, path.basename(file));
      noteNet(bunfig.net, file, scope, "file");
    }
    for (const { file, scope } of pnpmWorkspaces) {
      if (!firstRead(file)) continue;
      const text = read(file, "npm", scope);
      if (text === null) continue;
      const workspace = guard(NPM, file, null, () => CONFIG_READERS.pnpmWorkspace(text));
      if (!workspace) continue;
      if (workspace.bound) {
        this.noteUnreadable("npm", file, workspace.bound, scope);
        continue;
      }
      for (const s of workspace.scopes) addScope(s, file, ruleDir(file, scope), "pnpm");
      // pnpm expands no variable in pnpm-workspace.yaml (pnpm.io/settings).
      if (workspace.registry) noteDefault(workspace.registry, [literalReading], file, scope, "pnpm-workspace.yaml");
      // A registry setting this reader cannot follow fails closed: pnpm may fetch any name from a
      // registry it names, so npm under this folder is registry-private (pre-publish round 10, W10).
      const unreadFrom = `${file}, a registry setting this server cannot read; write it as plain registry/registries URLs`;
      if (workspace.unread?.url) noteDefault(workspace.unread.url, [literalReading], unreadFrom, scope, "pnpm-workspace.yaml");
      else if (workspace.unread) npmDefaults.push({ url: UNREAD_REGISTRY, from: unreadFrom, scope, unread: true });
    }
    // The net over the environment: every npm, pnpm, Yarn or Bun variable whose name is a registry
    // setting (any case, any spelling) that no precise reader above read. The readers say which variables
    // they read; the net leaves exactly those (a spelling the net left as "read" and the reader did not
    // read was read by nobody: YARN_NPM-REGISTRY-SERVER, review 8, B8).
    const consumed = new Set([...(npmEnv?.keys ?? []), ...(yarnEnv?.keys ?? []), ...bunKeys]);
    guard(NPM, "the npm, pnpm, Yarn and Bun settings in this server's environment", undefined, () => {
      for (const key of Object.keys(env)) {
        const m = /^(npm_config_|pnpm_config_|yarn_|bun_config_)(.+)$/i.exec(key);
        if (!m || consumed.has(key)) continue;
        const setting = /^yarn_$/i.test(m[1]) ? (yarnSettingName(key) ?? "") : m[2].toLowerCase().replace(/__/g, ".").replace(/(?!^)_/g, "-");
        const value = tracked[key];
        if (!registryLikeKey(setting) || value === undefined || !value.trim()) continue;
        noteNet([{ setting: key, values: [value.trim()], readers: NPMRC_READERS }], key, null, "environment");
      }
    });
    pushAll(this.npmDefaults, npmDefaults);
    // The net's settings come after every precise one: a reason the precise readers give is the one shown.
    pushAll(this.npmDefaults, netDefaults);

    // Go.
    const goText = goFile ? read(goFile, "Go", null) : null;
    const fromFile = goFile && goText !== null ? guard(GO, goFile, {} as Record<string, string>, () => CONFIG_READERS.goEnvFile(goText)) : {};
    for (const key of ["GOPRIVATE", "GONOPROXY", "GONOSUMDB"]) {
      // As go does: an empty variable is unset, and the `go env -w` value applies.
      const fromEnv = env[key]?.trim() ? env[key] : undefined;
      const value = fromEnv ?? fromFile[key];
      if (value && value.trim()) this.goPatterns.push({ key, value, from: fromEnv !== undefined ? "the environment" : "go env" });
    }
    const proxyFromEnv = env.GOPROXY?.trim() ? env.GOPROXY : undefined;
    const proxy = guard(GO, proxyFromEnv !== undefined ? "GOPROXY in this server's environment" : goFile ? `GOPROXY in ${goFile}` : "GOPROXY", null, () => CONFIG_READERS.goProxy(proxyFromEnv ?? fromFile.GOPROXY, mirrors));
    // GOPROXY from the environment is shown by its host only (review 5, the MAJOR).
    this.goProxy = proxy ? (proxyFromEnv !== undefined ? envSetting(proxy, "GOPROXY") : { url: sourceLabel(proxy), from: `GOPROXY in ${goFile}` }) : null;

    // Each of Cargo's configuration files is read and parsed once in one reading of the rules, whoever names it, and all of
    // them together are read up to MAX_CARGO_CONFIGS_BYTES: five nested folders that each include the same 28 MB held the
    // server for 13 s, read once for each folder (review C1 of 2026-12-27, F6; ten configurations of 3.5 MB: 1.4 s in
    // 6.7.2). `facts` is shared by its readers: one that follows its `include` takes a copy (includesNotRead).
    const cargoFilesRead = new Map<string, CargoFileRead>();
    let cargoBytesLeft = MAX_CARGO_CONFIGS_BYTES;
    const cargoFile = (file: string): CargoFileRead => {
      let kept = cargoFilesRead.get(file);
      if (kept === undefined) cargoFilesRead.set(file, (kept = readCargoFile(file)));
      return kept;
    };
    const readCargoFile = (file: string): CargoFileRead => {
      // The signature first, as of every other rule file: a write that lands while it is read still reads as a change.
      if (!this.inputs.has(file)) this.inputs.set(file, fileSignature(file, true));
      const got = readRuleFile(file, cargoBytesLeft < MAX_CONFIG_BYTES ? { bytes: cargoBytesLeft, words: CARGO_CONFIGS_WORDS, ecosystem: "crates.io" } : { bytes: MAX_CONFIG_BYTES, words: BOUND_WORDS.size, ecosystem: "crates.io" });
      if (got.state !== "read") return got;
      cargoBytesLeft -= got.text.length;
      // Past a line or nesting bound the TOML reader says so itself (facts.unread), as it does of a value that never closes.
      const facts = guard(CARGO, file, null, () => CONFIG_READERS.cargoConfig(got.text));
      if (!facts) return { state: "failed" };
      if (facts.unread) return { state: "unreadable", reason: facts.unread };
      return { state: "read", content: got.text, digest: createHash("sha256").update(got.text).digest("hex"), facts };
    };

    /**
     * The files a Cargo configuration's `include` names, read, in cargo's order of precedence after the file itself: a
     * later one before an earlier one, and each before the files it names in turn (cargo 1.97.0, run offline with a
     * replacement of crates.io in each file: the file's own value wins, then the last file it lists).
     *
     * Not following them withheld every crate of a project whose `.cargo/config.toml` has the key at all: pnpm's own
     * repository ends that file with `[[include]] path = "../.pnpm/crates/config.toml"`, `optional = true`, a file a
     * clone does not hold, and all of its crates were reported as not checked where 6.7.2 checked them (the matrix of
     * real repositories, 2026-12-27). A file is followed when it is inside the folder the configuration is for (for
     * one of the user's own: cargoIncludeFolders), is named `.toml`, as cargo requires, and is on this machine; one that
     * is not there is passed over when it is `optional`, and is where cargo stops when it is not. Anything else
     * leaves `includesNotRead` on the file that names it, with why, and the merge fails closed as before.
     */
    const cargoIncluded = (file: string, scope: string | null, facts: CargoConfigFacts, chain: ReadonlySet<string>, budget: { left: number }, folders: readonly string[]): CargoConfigFile[] => {
      if (facts.includes === undefined) return [];
      const out: CargoConfigFile[] = [];
      const stop = (why: string) => {
        facts.includesNotRead = why;
        return out;
      };
      if (facts.includes === null) return stop("it is in a form this server does not follow: write it as a list of file names");
      for (const include of [...facts.includes].reverse()) {
        const problem = cargoIncludeProblem(include.path, pathReachPlatform());
        if (problem !== null) return stop(problem);
        const at = path.resolve(path.dirname(file), include.path);
        if (!folders.some((folder) => within(at, folder))) return stop(`it names a file outside ${scope !== null ? "the folder this configuration is for" : folders.length > 1 ? "your home folder" : "the folder of this file"}, which this server does not read`);
        if (chain.has(at)) return stop("the files it names name each other, where cargo stops");
        if (budget.left-- <= 0) return stop(`it and the files it names name more than ${MAX_CONFIG_CHAIN} files, which this server does not read`);
        const got = cargoFile(at);
        if (got.state === "absent") {
          if (include.optional) continue;
          return stop("it names a file that is not there and is not `optional`, where cargo stops");
        }
        if (got.state === "unreadable") return stop(`it names a file that ${got.reason}`);
        if (got.state === "failed") return stop("it names a file that could not be read");
        const included = { ...got.facts };
        out.push({ file: at, scope, content: got.content, digest: got.digest, facts: included });
        pushAll(out, cargoIncluded(at, scope, included, new Set([...chain, at]), budget, folders));
      }
      delete facts.includesNotRead;
      return out;
    };

    // Cargo: each file read once through the TOML path reader (cargoConfigFacts); the source replacement is
    // per directory (cargoMirrorFor), `[patch]` names one crate, private wherever it is named.
    const cargoRead = new Set<string>();
    for (const { file, scope } of cargoFiles) {
      // `config.toml` beside a `config` that was read: cargo ignores it, and a value in it must not win (F14).
      if (cargoConfigShadowed(file, cargoRead)) continue;
      const got = cargoFile(file);
      if (got.state === "absent") continue;
      if (got.state === "unreadable") {
        this.noteUnreadable("crates.io", file, got.reason, scope);
        continue;
      }
      cargoRead.add(file);
      if (got.state !== "read") continue;
      const facts = { ...got.facts };
      this.cargoConfigs.push({ file, scope, content: got.content, digest: got.digest, facts });
      const budget = { left: MAX_CONFIG_CHAIN };
      const folders = scope !== null ? [scope] : facts.includes ? cargoIncludeFolders(path.dirname(file), dirs, homes) : [];
      pushAll(this.cargoConfigs, cargoIncluded(file, scope, facts, new Set([path.resolve(file)]), budget, folders));
    }
    guard(CARGO, "the Cargo configuration files", null, () => CONFIG_READERS.cargoMerge(this.cargoConfigs, env));
    // One file included at several levels says the same each time.
    const patchFiles = [...new Map(this.cargoConfigs.map((c) => [c.facts.patched, c] as const)).values()];
    const patched = (name: string, file: string, registry: string) => {
      const key = normName("crates.io", name);
      if (!this.cargoPatched.has(key)) this.cargoPatched.set(key, `${file} patches it from ${registry}, not crates.io`);
    };
    for (const { file, facts } of patchFiles) for (const p of facts.patched) patched(p.name, file, p.registry);
    for (const p of patchesOverFiles(patchFiles)) patched(p.name, p.file, p.registry);
    // A relative folder is taken from the one that holds the configuration's own (`.cargo`), for an included file too (cargo 1.97).
    const folders = patchFiles.flatMap(({ file, scope, facts }) => [...facts.folders.map((folder) => ({ folder, below: false })), ...facts.overrides.map((folder) => ({ folder, below: true }))].map((given) => ({ file, scope, base: path.dirname(path.dirname(file)), ...given })));
    if (folders.length > 0) guard(CARGO, "the crates Cargo's configuration takes from folders", undefined, () => this.readCargoFolders(folders, dirs));

    guard(RULE_ECOSYSTEMS, "FOURDA_PRIVATE_PACKAGES", undefined, () => {
      for (const raw of (env.FOURDA_PRIVATE_PACKAGES ?? "").split(/[,\s]+/)) {
        const entry = raw.trim();
        if (!entry) continue;
        const m = /^(npm|crates\.io|cargo|pypi|go):(.+)$/i.exec(entry);
        const ecosystem = m ? ECOSYSTEM_PREFIXES[m[1].toLowerCase()] : null;
        const pattern = m ? m[2] : entry;
        this.listed.push({ ecosystem, pattern, re: listGlob(pattern), rePypi: listGlob(pattern, pep503), reCrates: listGlob(pattern, (s) => normName("crates.io", s)) });
      }
    });
    this.envKey = envKeyOf(env, [...consulted]);
    this.consulted = [...consulted];
  }

  /**
   * The Pipfile PIPENV_PIPFILE names, which pipenv uses in place of the one in the folder it is run in, with the `.env`
   * beside it in place of that folder's (pipenv 2026.17.4, no network: `pipenv lock` in a folder whose own Pipfile and
   * Pipfile.lock name pypi.org took every package from the private source of `PIPENV_PIPFILE=alt/Pipfile.alt`). Nothing
   * read the variable, and the names were sent (review C2 of 2026-12-27, F4; in 6.7.2 too).
   *
   * A relative path is taken from the folder pipenv is run in, which is not known: from each project folder, and for a
   * pipenv folder from its own. Naming a folder's own Pipfile changes nothing for that folder. A file that is not
   * found, or could not be read, leaves the index unknown. What is found holds for every pipenv folder, beside a
   * Pipfile.lock too, which does not show it, and, with no lock, for the project. The path is the variable's value: no
   * answer shows it.
   */
  private readNamedPipfile(
    named: string | undefined,
    dirs: readonly string[],
    folders: readonly string[],
    readPipfile: (file: string, scope: string | null, shown: string) => PipfileRead,
    readDotenv: (file: string, scope: string, shown: string) => ScopedSetting | null,
  ): void {
    if (!named?.trim()) return;
    const shown = "the Pipfile that PIPENV_PIPFILE, read from this server's environment, names";
    const unknown = (why: string): ScopedSetting => ({ url: "an index that is not known", host: null, maybe: true, unread: true, scope: null, from: `${shown}, ${why}`, remedy: "correct or remove that variable where this server is started" });
    const network = /^[\\/]{2}/.test(named);
    const judged = new Map<string, ScopedSetting[] | null>();
    /** What the file at `file` and the `.env` beside it say, null when no file is there; each read once. */
    const judge = (file: string): ScopedSetting[] | null => {
      let answer = judged.get(file);
      if (answer === undefined) judged.set(file, (answer = read(file)));
      return answer;
    };
    const read = (file: string): ScopedSetting[] | null => {
      if (!this.inputs.has(file)) {
        this.inputs.set(file, fileSignature(file, true));
        this.shownAs.set(file, shown);
      }
      const got = readPipfile(file, null, shown);
      if (got.absent) return null;
      const source = got.unread !== undefined ? unknown(got.unread) : got.source ? { ...got.source, url: fileLocationLabel(got.source.url) } : null;
      const dotenv = readDotenv(path.join(path.dirname(file), ".env"), path.dirname(file), "the .env beside the Pipfile that PIPENV_PIPFILE names");
      return [source, dotenv].filter((s): s is ScopedSetting => s !== null);
    };
    const isOwn = (folder: string) => fileKey(path.resolve(folder, named)) === fileKey(path.join(folder, "Pipfile"));
    const settle = (answers: ReadonlyArray<ScopedSetting[] | null>): ScopedSetting[] => {
      if (network) return [unknown("is on a network path, which this server never opens")];
      const there = answers.filter((s): s is ScopedSetting[] => s !== null);
      return there.length === 0 ? [unknown("was not found")] : there.flat();
    };
    // From the project folders whose own Pipfile it is not: pipenv may be run in any of them.
    const relative = !path.isAbsolute(named);
    const files = network ? [] : [...new Set((relative ? dirs.filter((d) => !isOwn(d)) : dirs.some(isOwn) ? [] : ["."]).map((d) => path.resolve(d, named)))];
    const shared = files.map(judge);
    for (const folder of folders) {
      if (isOwn(folder)) continue;
      const here = path.resolve(folder, named);
      for (const s of settle(network || files.includes(here) ? shared : [judge(here), ...shared])) this.pythonIndexes.push({ ...s, scope: folder, unlocked: true });
    }
    // A package with no lock, and a name that is not installed yet, wherever in the project. Not found, and some folder's own: nothing changes.
    const own = [...dirs, ...folders].some((d) => isOwn(d) && projectExists(path.join(d, "Pipfile")));
    if (!own || shared.some((s) => s !== null)) for (const s of settle(shared)) this.pythonIndexes.push({ ...s, scope: null });
  }

  /** True when a file the rules came from, or the environment behind them, has changed since. */
  stale(env: NodeJS.ProcessEnv = this.env): boolean {
    return this.retry || this.otherSides().some((other) => other.retry) || envKeyOf(env, this.consulted) !== this.envKey || anySignatureChanged(this.inputs) || this.held.some((h) => h.unread !== true && !this.stillMissing(h));
  }

  /**
   * What the rules say, as one string: two readings that say the same thing are the same rules,
   * whatever happened to the files' times. (A rewrite of an unchanged `.npmrc` must not throw
   * away a scan: refreshPrivateRules compares this.)
   */
  fingerprint(): string {
    const own = JSON.stringify(this.fingerprintParts());
    return this.held.length === 0 ? own : JSON.stringify([own, this.held.map((h) => [h.missing, h.rules.fingerprintParts()])]);
  }

  /** Whether a file the held rules came from is missing still, and not gone for good (hold.ts). */
  private stillMissing(h: HeldRules): boolean {
    return h.missing.some((file) => fileSignature(file) === ABSENT && !goneForGood(file, h.since, this.dirs));
  }

  /** The readings by other sides that this one holds (theirs). */
  private otherSides(): PrivatePackageRules[] {
    const out: PrivatePackageRules[] = [];
    for (let at = this.theirs; at !== null; at = at.theirs) out.push(at);
    return out;
  }

  /** What this read says, part by part (fingerprint; saysMoreThan): its own rules, never the held ones. */
  private fingerprintParts(): string[][] {
    const own = this.ownFingerprintParts();
    const others = this.otherSides().map((other) => other.ownFingerprintParts());
    // The conflicts too: they are said, whatever the two sides agree on.
    return [...(others.length > 0 ? own.map((part, i) => [...new Set([...part, ...others.flatMap((other) => other[i])])]) : own), [...this.conflicts].map(([file, kind]) => `${file}|${kind}`).sort()];
  }

  private ownFingerprintParts(): string[][] {
    return [
      [...this.npmScopes.keys()].sort(),
      this.goPatterns.map((g) => `${g.key}=${g.value}`).sort(),
      this.listed.map((l) => `${l.ecosystem ?? "*"}:${l.pattern}`).sort(),
      [...this.publicMirrors].sort(),
      this.pipIndex ? [this.pipIndex.url] : [],
      [...this.pipExtra].sort(),
      this.pythonIndexes.map((s) => `${s.scope ?? "*"}|${s.url}`),
      this.npmDefaults.map((s) => `${s.scope ?? "*"}|${s.url}|${s.host ?? ""}|${s.maybe ? "maybe" : ""}`),
      this.envPublic.map((e) => `${e.from}|${e.vars.join(",")}`),
      this.goProxy ? [this.goProxy.url] : [],
      // With why its `include` was not read: an optional file that appears and is not TOML changes nothing else here, and
      // the running server went on sending the names a new one withheld (review C1 of 2026-12-27, F7).
      this.cargoConfigs.filter((c) => c.content).map((c) => `${c.scope ?? "*"}|${c.facts.includesNotRead ?? ""}|${c.digest}`),
      [...this.cargoPatched.keys()].sort(),
      [...this.pipfileNames.keys()].sort(),
      [...this.pipfileElsewhere.keys()].sort(),
      [...this.pipfileUnreadNames.keys()].sort(),
      this.unreadable.map((u) => `${u.ecosystem}|${u.scope ?? "*"}|${u.file}|${u.reason}`),
      this.failures.map((f) => `${f.ecosystems.join(",")}|${f.where}|${f.what}`),
    ];
  }

  /**
   * THE reading of a layer's rules after its first, whatever asks for it: a changed file (refreshPrivateRules), any walk
   * of the project (a read, a retry, a re-walk of a layer with no group: `more` gives the walk's directories), a failure
   * (`more.failure`). It starts from the rules the layer has. Its directories are every directory and member directory
   * any earlier reading of this layer was given (a failed reading's too) and the walk's: one once known is read again
   * when it is back, never forgotten (a member folder away while the project was walked again was never read again;
   * review 15, F1, F2). What the last rules read said that the fresh reading does not stays in force, as a held set, while
   * a file or folder it was read from is missing (review 14, F2). Past MAX_RULE_DIRS directories the reading fails
   * closed: every name withheld, never public. Nothing else builds rules for a layer that has some (a test reads the
   * source for it).
   */
  reread(env: NodeJS.ProcessEnv = process.env, more: { dirs?: readonly string[]; passing?: readonly string[]; memberDirs?: readonly string[]; failure?: unknown; closeFor?: string } = {}): PrivatePackageRules {
    // A failed reading has no rules of its own: the next one starts from the last that was read.
    const base = this.lastRead ?? this;
    // `passing`: the folder of a project that is one only while its file is damaged or renamed (ResolutionGroup.member). Known for good, its
    // own index counted for every project after the repair, until a restart.
    const key = (d: string) => path.resolve(d);
    const before = new Set(this.passing.map(key));
    const lasting = knownDirs(this.dirs.filter((d) => !before.has(key(d))), more.dirs);
    const known = new Set(lasting.map(key));
    const passing = (more.passing ?? this.passing).filter((d) => !known.has(key(d)));
    const dirs = [...lasting, ...passing];
    const memberDirs = knownDirs(this.memberDirs, more.memberDirs);
    // Past the bound of folders the layer watches (review 17): closed now and for every later reading.
    const closedFor = more.closeFor ?? this.closedFor;
    // Distinct folders: a package folder that is also a workspace member is one folder (audit 2026-12-22, S5: 4,000
    // package folders, each in both lists, read as 8,000, and a project 6.7.2 checked was closed).
    const past = new Set([...dirs, ...memberDirs].map((d) => path.resolve(d))).size > RULE_FOLDERS.bound;
    if ("failure" in more || past) {
      const failed = "failure" in more ? PrivatePackageRules.failed(dirs, env, memberDirs, more.failure) : PrivatePackageRules.failed(dirs, env, memberDirs, new RangeError("bound"), "the private-package rules");
      // Every such reading is the layer's FAILED one (a failure) or past the rules' bound, which the watch bound (the same
      // number over a superset of these folders) passes first: every name is withheld for every project meanwhile.
      failed.lastRead = base;
      failed.passing = passing;
      // Past the bound the reason is the bound's own (S5: it said a reader "stopped with RangeError", to correct a file
      // and to restart the server; no file was wrong, nothing threw, and a fresh process was closed on its first call).
      failed.closedFor = closedFor ?? (past ? ruleBoundReason() : null);
      return failed;
    }
    const fresh = PrivatePackageRules.read(dirs, env, memberDirs);
    fresh.passing = passing;
    const gone = (p: string) => fileSignature(p) === ABSENT;
    // Everything that exists is read again (additions and edits count); what the last reading had from a file or folder
    // that is gone now stays in force beside it, unless the fresh read says all of it anyway (a deleted file that held no rule).
    // Settings files only: a project folder gone whose settings files were absent gave no rule (its files would be here).
    const missing = [...base.inputs].filter(([p, signature]) => signature !== ABSENT && !base.folderInputs.has(p) && gone(p)).map(([p]) => p);
    // A settings file there that could not be read (or a reader that failed) is as one missing: what the last reading
    // said stays in force while it lasts.
    const unread = fresh.failures.length > 0 || fresh.unreadable.length > 0;
    const held = base.held.filter((h) => base.stillMissing(h) || (h.unread === true && unread));
    // Held also when the fresh reading says the same from another file: a rule of the missing file stands until it is
    // back, not only while that other file says it too (round 9, the oracle: the user's pip index deleted while a venv
    // said the same, then the venv's removed: public).
    if (missing.length > 0 && (base.saysMoreThan(fresh) || missing.some((m) => base.cites(m)))) held.push({ rules: base, missing, since: holdMark() });
    else if (unread && base.saysMoreThan(fresh)) held.push({ rules: base, missing: [], since: holdMark(), unread: true });
    fresh.held = held;
    // Past the bound of settings folders (more hold a setting than the rules read): every name of every ecosystem is
    // withheld, for every project's request but its own public packages, until a restart (LiveIntelligence closedReason).
    if (closedFor !== null) fresh.closedFor = closedFor;
    return fresh;
  }

  /** Whether a rule or setting of this reading was read from `file` (a held set is not asked: it holds its own). */
  private cites(file: string): boolean {
    // A path named whole (not the start of a longer name), as heldWords reads one.
    const named = new RegExp(`${file.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=$|[\\\\/),:; ])`);
    const settings = [this.pipIndex, this.pipExtraFrom, this.goProxy, ...this.pythonIndexes, ...this.npmDefaults, ...this.cargoMirrors.values()];
    const sources = [
      ...this.npmScopes.values(),
      ...this.goPatterns.map((g) => g.from),
      ...settings.flatMap((s) => (s ? [s.from] : [])),
      ...this.cargoConfigs.filter((c) => c.content).map((c) => c.file),
      ...this.cargoPatched.values(),
      ...this.pipfileNames.values(),
      ...this.pipfileElsewhere.values(),
    ];
    return sources.some((s) => named.test(s)) || this.theirs?.cites(file) === true;
  }

  /** Whether this read has a rule, setting or failure `other` does not. */
  private saysMoreThan(other: PrivatePackageRules): boolean {
    // (Sets: a file that is not read may name tens of thousands, and compared one by one an edit held the server for 24 s.)
    const theirs = other.fingerprintParts().map((part) => new Set<unknown>(part));
    return this.fingerprintParts().some((part, i) => part.some((x) => !theirs[i].has(x)));
  }

  /** The first answer a held set gives (`ask` reads its own rules only), worded with where it was read and why it stands. */
  private fromHeld<T>(ask: (rules: PrivatePackageRules) => T | null, word: (answer: T, kept: (said: string) => string) => T): T | null {
    // The held set whose missing file the answer came from words it best; else the oldest that answers.
    let first: T | null = null;
    for (const h of this.held) {
      const answer = ask(h.rules);
      if (answer === null) continue;
      let fromMissing = false;
      const worded = word(answer, (said) => {
        const kept = heldWords(h.missing.map((m) => h.rules.shownAs.get(m) ?? m), said);
        fromMissing = kept.fromMissing;
        return kept.text;
      });
      if (fromMissing) return worded;
      first ??= worded;
    }
    return first;
  }

  /**
   * Whether a private-registry rule names this package: a FOURDA_PRIVATE_PACKAGES pattern, an npm
   * scope mapped to a private registry, a Go GOPRIVATE / GONOPROXY / GONOSUMDB pattern, or a
   * Pipfile [[source]] index (the rules 6.5.0 had). A Cargo `[patch]` (local code or another
   * source) is not one. Decided from the rules themselves, never from reason text: a reason quotes
   * repository text (a spec, a folder name) that can spell any rule's wording (round 3 of the hook
   * review, item 2).
   */
  /**
   * Round 22 (S1): why a name is private, for the check ledger (the privacy decision itself is not
   * changed by this). "listed": FOURDA_PRIVATE_PACKAGES names it. "named": a rule that names this
   * package or its scope (an npm scope mapped to a registry, a GOPRIVATE pattern), with the folder
   * whose file holds it, or "environment" for an environment or user-level rule. "registry-wide":
   * anything else, above all an ecosystem's default registry, index or proxy on a host this server
   * does not know as public (every name is then private, public ones too), with that folder and host
   * when one is known.
   */
  privateRuleKind(ecosystem: string, name: string, dirs: string[]): { rule: "listed" | "named" | "registry-wide"; dir: string | null; host: string | null; config?: string; maybe?: true } {
    if (this.listedCovers(ecosystem, name)) return { rule: "listed", dir: null, host: null };
    if (ecosystem === "npm" && name.startsWith("@")) {
      const scope = name.slice(0, name.indexOf("/") > 0 ? name.indexOf("/") : undefined).toLowerCase();
      if (this.npmScopes.has(scope)) {
        const d = this.npmScopeDirs.get(scope) ?? null;
        return { rule: "named", dir: d === null ? "environment" : path.resolve(d), host: null, config: this.npmScopeOf.get(scope) ?? "npm" };
      }
    }
    if (ecosystem === "Go" && this.goPatterns.some((g) => goPrivateMatch(g.value, name))) return { rule: "named", dir: "environment", host: null, config: "go" };
    for (const d of dirs) {
      const setting =
        ecosystem === "npm"
          ? scopedSettingFor(this.npmDefaults, d)
          : ecosystem === "PyPI"
            ? (scopedSettingFor(this.pythonIndexes, d) ?? this.pipIndex ?? this.pipExtraFrom)
            : ecosystem === "crates.io"
              ? this.cargoMirrorFor(d)
              : ecosystem === "Go"
                ? this.goProxy
                : null;
      if (!setting) continue;
      const scoped = (setting as { scope?: string | null }).scope;
      // `maybe`: a setting only the net caught (audit 2026-12-22, F3): it names a host, and is no default registry.
      return { rule: "registry-wide", dir: typeof scoped === "string" ? path.resolve(scoped) : "environment", host: setting.written ? null : (setting.host ?? hostOf(setting.url)), ...(setting.maybe ? { maybe: true as const } : {}) };
    }
    return this.theirs?.privateRuleKind(ecosystem, name, dirs) ?? { rule: "registry-wide", dir: null, host: null };
  }

  /** Q3: whether the user's own list (FOURDA_PRIVATE_PACKAGES) covers this name: private in every project. */
  listedCovers(ecosystem: string, name: string): boolean {
    return this.listed.some((l) => (l.ecosystem === null || l.ecosystem === ecosystem) && (ecosystem === "PyPI" ? l.rePypi.test(pep503(name)) : ecosystem === "crates.io" ? l.reCrates.test(normName("crates.io", name)) : l.re.test(name)));
  }

  registryRuleCovers(ecosystem: string, name: string): boolean {
    return this.registryRuleCoversOwn(ecosystem, name) || this.held.some((h) => h.rules.registryRuleCoversOwn(ecosystem, name));
  }

  private registryRuleCoversOwn(ecosystem: string, name: string): boolean {
    try {
      return this.registryRuleCoversOf(ecosystem, name) || this.theirs?.registryRuleCoversOwn(ecosystem, name) === true;
    } catch {
      // A rule that cannot be applied covers the name: the closed answer (review 8, B7).
      return true;
    }
  }

  private registryRuleCoversOf(ecosystem: string, name: string): boolean {
    for (const l of this.listed) {
      if (l.ecosystem !== null && l.ecosystem !== ecosystem) continue;
      const hit = ecosystem === "PyPI" ? l.rePypi.test(pep503(name)) : ecosystem === "crates.io" ? l.reCrates.test(normName("crates.io", name)) : l.re.test(name);
      if (hit) return true;
    }
    if (ecosystem === "npm" && name.startsWith("@")) {
      const scope = name.slice(0, name.indexOf("/") > 0 ? name.indexOf("/") : undefined).toLowerCase();
      if (this.npmScopes.has(scope)) return true;
    }
    if (ecosystem === "Go" && this.goPatterns.some((g) => goPrivateMatch(g.value, name))) return true;
    return ecosystem === "PyPI" && this.pipfileNames.has(pep503(name));
  }

  /** Why this name is private, or null when nothing says it is. Never throws: a rule that cannot be applied makes the name private. */
  reasonFor(ecosystem: string, name: string): string | null {
    return this.reasonForOwn(ecosystem, name) ?? this.fromHeld((r) => r.reasonForOwn(ecosystem, name), (why, kept) => `${why} (${kept(why)})`);
  }

  private reasonForOwn(ecosystem: string, name: string): string | null {
    try {
      return this.reasonForOf(ecosystem, name) ?? this.theirs?.reasonForOwn(ecosystem, name) ?? null;
    } catch (error) {
      return readerFailureReason("the private-name rules", readerFailureWords(error), ecosystem);
    }
  }

  private reasonForOf(ecosystem: string, name: string): string | null {
    for (const l of this.listed) {
      if (l.ecosystem !== null && l.ecosystem !== ecosystem) continue;
      const hit =
        ecosystem === "PyPI" ? l.rePypi.test(pep503(name)) : ecosystem === "crates.io" ? l.reCrates.test(normName("crates.io", name)) : l.re.test(name);
      if (hit) return `FOURDA_PRIVATE_PACKAGES lists ${l.ecosystem ? `${l.ecosystem}:` : ""}${l.pattern}`;
    }
    if (ecosystem === "npm" && name.startsWith("@")) {
      const scope = name.slice(0, name.indexOf("/") > 0 ? name.indexOf("/") : undefined).toLowerCase();
      const file = this.npmScopes.get(scope);
      if (file) return `${scope} is mapped to a private registry in ${file}`;
    }
    if (ecosystem === "Go") {
      for (const g of this.goPatterns) {
        const hit = goPrivateMatch(g.value, name);
        if (hit) return `${g.key} (${g.from}) matches ${hit}`;
      }
    }
    if (ecosystem === "crates.io" && this.cargoPatched.size > 0) return this.cargoPatched.get(normName("crates.io", name)) ?? null;
    if (ecosystem === "PyPI") return this.pipfileNames.get(pep503(name)) ?? this.pipfileElsewhere.get(pep503(name)) ?? this.pipfileUnreadNames.get(pep503(name)) ?? null;
    return null;
  }

  /** The default npm registry that is not public and applies to `dir` (null: the user's, global or environment setting only). */
  npmRegistryFor(dir: string | null): PrivateSetting | null {
    return this.npmRegistryForOwn(dir) ?? this.fromHeld((r) => r.npmRegistryForOwn(dir), heldSetting);
  }

  private npmRegistryForOwn(dir: string | null): PrivateSetting | null {
    return settingFor(this.npmDefaults, dir) ?? this.theirs?.npmRegistryForOwn(dir) ?? null;
  }

  /** The index uv, Poetry, PDM or pipenv consults for any name that is not public and applies to `dir`. */
  pythonIndexFor(dir: string | null): PrivateSetting | null {
    return settingFor(this.pythonIndexes, dir);
  }

  /**
   * The registry the Cargo configuration that applies to `dir` replaces crates.io with, when it is
   * not crates.io: the `.cargo/config.toml` files in `dir` and above (nearest first), then CARGO_HOME's.
   */
  cargoMirrorFor(dir: string | null): PrivateSetting | null {
    const key = dir === null ? "*" : path.resolve(dir);
    if (this.cargoMirrors.has(key)) return this.cargoMirrors.get(key) ?? null;
    const files = this.cargoConfigs
      .filter((c) => (dir === null ? c.scope === null : within(key, c.scope)))
      .sort((a, b) => (b.scope?.length ?? -1) - (a.scope?.length ?? -1));
    let mirror: PrivateSetting | null;
    try {
      mirror = CONFIG_READERS.cargoMerge(files, this.env).mirror;
    } catch (error) {
      // The Cargo configuration that applies here could not be read: crates.io is not known to be used (review 8, B7).
      mirror = { url: "a Cargo configuration that could not be read", from: `${files.map((f) => f.file).join(", ") || "Cargo configuration"}: ${readerFailureWords(error)}`, unread: true };
    }
    const result = mirror && (mirror.unread || !declaredMirror(mirror.url, this.publicMirrors)) ? mirror : null;
    this.cargoMirrors.set(key, result);
    return result;
  }

  /**
   * Why every package of `ecosystem` this project installs is private, or null: a default registry,
   * index or proxy (or one added beside the public one) that is not public and that the package
   * manager consults for any name (R7: one policy for npm, PyPI, Go and Cargo). `dir` is the directory
   * whose configuration applies (a group's own directory and above, the user's and the environment's;
   * null: only the latter). For PyPI the settings are not judged when `indexRecorded`: uv.lock,
   * poetry.lock and Pipfile.lock record each package's index. pdm.lock records none, and a
   * `[[tool.pdm.source]]` with a pdm.lock sent every private name (R8, B4).
   */
  /**
   * Whether a configured registry, index or proxy that is not public serves every name of
   * `ecosystem` for `dir` (ecosystemWide's settings, not its "rule file could not be read" case):
   * an npm registry, GOPROXY, a Cargo source replacement, a pip index or extra index, uv's, Poetry's,
   * PDM's or pipenv's index. A private-registry rule as 6.5.0 had it (round 3 of the hook review, item 2).
   */
  registryConfigured(ecosystem: string, dir: string | null): boolean {
    return this.registryConfiguredOwn(ecosystem, dir) || this.held.some((h) => h.rules.registryConfiguredOwn(ecosystem, dir));
  }

  private registryConfiguredOwn(ecosystem: string, dir: string | null): boolean {
    if (this.failureFor(ecosystem)) return true;
    try {
      return this.registryConfiguredOf(ecosystem, dir) || this.theirs?.registryConfiguredOwn(ecosystem, dir) === true;
    } catch {
      return true;
    }
  }

  private registryConfiguredOf(ecosystem: string, dir: string | null): boolean {
    if (ecosystem === "npm") return this.npmRegistryForOwn(dir) !== null;
    if (ecosystem === "Go") return Boolean(this.goProxy);
    if (ecosystem === "crates.io") return this.cargoMirrorFor(dir) !== null;
    if (ecosystem === "PyPI") return Boolean(this.pipIndex || this.pipExtraFrom || this.pythonIndexFor(dir));
    return false;
  }

  ecosystemWide(ecosystem: string, dir: string | null, indexRecorded: boolean): string | null {
    return this.ecosystemWideOwn(ecosystem, dir, indexRecorded) ?? this.fromHeld((r) => r.ecosystemWideOwn(ecosystem, dir, indexRecorded), (why, kept) => `${why} (${kept(why)})`);
  }

  private ecosystemWideOwn(ecosystem: string, dir: string | null, indexRecorded: boolean): string | null {
    // A reader that threw: every name of the ecosystems it governs is private, project-wide, whatever
    // else is configured (review 8, B7). Nothing here may throw either: a throw is a private answer.
    const failed = this.failureFor(ecosystem);
    if (failed) return failed;
    try {
      return this.ecosystemWideOf(ecosystem, dir, indexRecorded) ?? this.theirs?.ecosystemWideOwn(ecosystem, dir, indexRecorded) ?? null;
    } catch (error) {
      return readerFailureReason("this project's registry configuration", readerFailureWords(error), ecosystem);
    }
  }

  /** Every directory a reading of this layer has been given (its root and its groups', once known): every reread keeps them. */
  knownDirs(): readonly string[] {
    return this.dirs;
  }

  /**
   * Why any PyPI name may be private by a Pipfile that is there and was not read, wherever its folder lies; null when
   * every Pipfile was read. A Pipfile with no Pipfile.lock beside it, in a folder below the root, is no group and no
   * manifest of the walk's lists, so its folder is asked by nobody (LiveIntelligence.knownDirsWide asks this instead).
   * While it reads, the packages it declares are private wherever they are named (pipfileNames); when it does not,
   * which they are is not known. Such a file past the bound of its kind, or with a value left open, had its package
   * looked up when asked about, where 6.7.2 read it and withheld (the last look at the six commits, F3, 2026-12-29).
   * For a name that is not installed: what a lockfile or a requirements file elsewhere installs is judged there, unless
   * the text of that Pipfile holds its name (pipfileUnreadNames).
   */
  unreadPipfile(ecosystem: string): string | null {
    if (ecosystem !== "PyPI") return null;
    const unread = this.unreadable.find((u) => u.ecosystem === "PyPI" && u.scope !== null && path.basename(u.file) === "Pipfile");
    return unread ? unreadRuleReason(unread.file, unread.reason, "PyPI") : null;
  }

  /**
   * The Pipfile that could not be read when `why` is that alone, else null. `gone`: a held set's words stand after it, the
   * file is no longer there and nobody can repair it. Such a name is not known to be private: it is withheld while the file does not read and is never remembered
   * past it. Remembered, a public package in the text of a broken Pipfile stayed withheld after the file was repaired,
   * until the server was started again (the look at 28cf791, 2026-12-30).
   */
  unreadPipfileIn(why: string): { file: string; gone: boolean } | null {
    for (const rules of [this, ...this.otherSides(), ...this.held.map((h) => h.rules)]) for (const [said, file] of rules.pipfileUnreadFiles) if (why.startsWith(said)) return { file, gone: why !== said };
    return null;
  }

  /** Why every name is withheld past the bound of folders the layer watches (reread's closeFor), or null. */
  closedReason(): string | null {
    return this.closedFor;
  }

  /** Why a reader that threw makes every name of `ecosystem` private, or null. */
  private failureFor(ecosystem: string): string | null {
    // Closed past the rules' bound of settings folders: its own words, for every ecosystem.
    if (this.closedFor !== null) return this.closedFor;
    const f = this.failures.find((x) => x.ecosystems.includes(ecosystem));
    return f ? readerFailureReason(f.where, f.what, ecosystem) : null;
  }

  private ecosystemWideOf(ecosystem: string, dir: string | null, indexRecorded: boolean): string | null {
    const hint = settingHint;
    const npm = ecosystem === "npm" ? this.npmRegistryForOwn(dir) : null;
    // A setting the net found: npm MAY install from it (it is in a spelling not every tool reads as the registry).
    if (npm) return `npm ${npm.maybe ? "may install" : "installs"} it from ${npm.url} (${npm.from}), not the public registry${hint(npm)}`;
    if (ecosystem === "Go" && this.goProxy) return `go downloads it through ${this.goProxy.url} (${this.goProxy.from}), not the public proxy${hint(this.goProxy)}`;
    const cargo = ecosystem === "crates.io" ? this.cargoMirrorFor(dir) : null;
    if (cargo) return `cargo replaces crates.io with ${cargo.url} (${cargo.from})${hint(cargo)}`;
    if (ecosystem === "PyPI" && !indexRecorded) {
      // The setting and the escape are named: under a private pip index a public `requests` is not
      // looked up either, and the answer said neither why nor how to have it checked (pre-publish round 10, W4).
      // A constraints or requirements file pip.ini or the environment names that could not be read: the index is not known (review 5, B9).
      if (this.pipIndex?.unread) return `the index pip installs it from is not known: ${this.pipIndex.from}`;
      // no-index: pip consults no index, only find-links locations; there is no host to declare a mirror of.
      if (this.pipIndex?.url === PIP_NO_INDEX_LABEL) return `pip installs it only from find-links locations (${this.pipIndex.from}), never from pypi.org`;
      if (this.pipIndex) return `pip installs it from ${this.pipIndex.url} (index-url, ${this.pipIndex.from}), not pypi.org${hint(this.pipIndex)}`;
      if (this.pipExtraFrom) return `pip ${MAY_INSTALL_FROM} ${this.pipExtraFrom.url} (an extra index or find-links location, ${this.pipExtraFrom.from}), not pypi.org${hint(this.pipExtraFrom)}`;
      const python = this.pythonIndexFor(dir);
      if (python) return `uv, Poetry, PDM or pipenv ${MAY_INSTALL_FROM} ${python.url} (${python.from}), not pypi.org${hint(python)}`;
    }
    // pipenv installs with pip, which asks these beside the index a Pipfile.lock records for an entry (pipenvPip).
    if (ecosystem === "PyPI" && indexRecorded && this.pipenvPip && dir !== null && this.pipenvDirs.has(path.resolve(dir))) {
      if (this.pipenvPip.unread) return `the index pipenv installs it from is not known: ${this.pipenvPip.from}`;
      return `pipenv ${MAY_INSTALL_FROM} ${this.pipenvPip.url} (${this.pipenvPip.from}; pipenv installs with pip, which asks it beside the index the lock records), not pypi.org${hint(this.pipenvPip)}`;
    }
    // A Pipfile.lock says pypi.org whatever index the `.env` beside it gave pipenv.
    const dotenv = ecosystem === "PyPI" ? settingFor(this.pythonIndexes.filter((s) => s.unlocked), dir) : null;
    if (dotenv) return `pipenv may install it from ${dotenv.url} (${dotenv.from}), not pypi.org${hint(dotenv)}`;
    // A rule file that is there and could not be read may make any name of its ecosystem private.
    // Not for PyPI when every package's index is recorded: the lockfile itself shows where each comes from.
    if (ecosystem !== "PyPI" || !indexRecorded) {
      const key = dir === null ? null : path.resolve(dir);
      const unread = this.unreadable.find((u) => u.ecosystem === ecosystem && (key === null ? u.scope === null : within(key, u.scope)));
      if (unread) return unreadRuleReason(unread.file, unread.reason, ecosystem);
    }
    return null;
  }

  /** The notice for pip extra indexes that are not public (configuration or requirements files), or null. */
  static pipExtraNotice(indexes: string[]): string | null {
    const unique = [...new Set(indexes)];
    if (unique.length === 0) return null;
    return `pip also installs from ${unique.join(", ")} (an extra index). pip may take any package from it, so the packages pip installs here were treated as private: never sent, and not checked. A lockfile that records each package's index (uv.lock, poetry.lock, Pipfile.lock) lets the public ones be checked.`;
  }

  /**
   * When the default npm registry is not a public one (Artifactory, Verdaccio, GitHub Packages): any
   * package may be published only there, so every npm package of the project is private, as for a
   * pip `--index-url` (R7: one policy for every ecosystem). Until 6.3.0 the host was read as a
   * mirror and unscoped names were sent (review of #64, S5). Said in every coverage note and
   * dependency_check answer that concerns npm.
   */
  npmRegistryNotice(dirs: ReadonlyArray<string | null>): string | null {
    const failed = this.failures.find((f) => f.ecosystems.includes("npm"));
    if (failed) return `Your npm registry configuration could not be read (${failed.where}: ${failed.what}), so it may not be the public registry. The npm packages of this project were treated as private: never sent, and not checked, until it can be read.`;
    const registry = dirs.map((d) => this.npmRegistryFor(d)).find(Boolean);
    if (!registry) return null;
    // A setting written with a `${NAME}`: as its file writes it, never the host the variable forms (S4).
    const host = registry.written ? `${registry.url} as written` : (registry.host ?? hostOf(registry.url) ?? registry.url);
    if (registry.unread) return `Your npm registry could not be read (${registry.from}), so it may not be the public registry. The npm packages of this project were treated as private: never sent, and not checked. If it only mirrors registry.npmjs.org, write its URL plainly and set FOURDA_PUBLIC_MIRRORS to its host to check them.`;
    const remedy = registry.remedy
      ? ` To have them checked: ${registry.remedy}.`
      : registry.written
        ? " If it only mirrors registry.npmjs.org, set FOURDA_PUBLIC_MIRRORS to its host to check them."
        : ` If ${host} only mirrors registry.npmjs.org, set FOURDA_PUBLIC_MIRRORS=${host} to check them.`;
    return `Your npm registry ${registry.maybe ? "may be" : "is"} ${host} (${registry.from}), not the public registry. Any package may be published only there, so the npm packages of this project were treated as private: never sent, and not checked.${remedy}`;
  }

  /**
   * One sentence for the coverage note when a registry setting in a file read as public only because a
   * variable of this server's environment names the public registry (`registry=${CORP_NPM}`): the install
   * may run with another value, which this server cannot see (review 5). Null when there is none.
   */
  envRegistryNote(): string | null {
    const first = this.envPublic[0];
    if (!first) return null;
    const vars = shownVariables(this.envPublic.flatMap((e) => e.vars));
    return `The npm registry setting in ${first.from} was read as the public registry from ${vars}, as set in this server's environment; an install that runs with another value of ${this.envPublic.length === 1 && first.vars.length === 1 ? "it" : "them"} may use another registry.`;
  }

  /** Which file maps `scope` (`@acme`) to a private registry, or null. */
  privateScopeFile(scope: string): string | null {
    const key = scope.toLowerCase();
    const ofRules = (r: PrivatePackageRules): string | null => [r, ...r.otherSides()].map((side) => side.npmScopes.get(key)).find((file) => file !== undefined) ?? null;
    return ofRules(this) ?? this.fromHeld(ofRules, (file, kept) => `${file} (${kept(file)})`);
  }

  /**
   * Whether this read has any rule (a project with none skips the per-name checks). Held rules are not asked: the
   * dependency set is built with them (reasonFor, ecosystemWide), so the take-out this gates refuses nothing they add.
   */
  get empty(): boolean {
    return (this.theirs?.empty ?? true) && this.npmScopes.size === 0 && this.goPatterns.length === 0 && this.listed.length === 0 && this.cargoPatched.size === 0 && this.pipfileNames.size === 0 && this.pipfileElsewhere.size === 0 && this.failures.length === 0;
  }
}

/** How many distinct directories and member directories one layer's rules may have been given in all (reread's union). */
export const MAX_RULE_DIRS = 4_096;
/** The bound in force (MAX_RULE_DIRS; a test lowers it to reach past it with a few folders, as SETTINGS_FOLDERS). */
export const RULE_FOLDERS = { bound: MAX_RULE_DIRS };

/** Why every name is withheld past MAX_RULE_DIRS: the bound, said as one (no file is wrong, and nothing threw). */
export function ruleBoundReason(): string {
  const bound = RULE_FOLDERS.bound.toLocaleString("en-US");
  return `this project has more than ${bound} package folders and workspace members (counted since this server started), more than this server reads for private-package rules; a rule in one it did not read could make any package private, so no package is treated as public (start the server in a part of the project with fewer, such as a workspace member or a sub-project)`;
}

/** `known` and then every directory of `added` not in it yet, each once, resolved. */
function knownDirs(known: readonly string[], added: readonly string[] | undefined): string[] {
  const out = [...known];
  const seen = new Set(out.map((d) => path.resolve(d)));
  for (const d of added ?? []) {
    const key = path.resolve(d);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(d);
    }
  }
  return out;
}

/** Rules an earlier read had from a file or folder that is gone (PrivatePackageRules.reread). */
interface HeldRules {
  readonly rules: PrivatePackageRules;
  /** What the held rules were read from that was gone at the re-read: they stand until every one is back, or gone for good. */
  readonly missing: readonly string[];
  /** When they were found missing (holdMark). */
  readonly since: number;
  /** Held because the rules could not be read (a file unreadable, a reader that failed, a bound): while that lasts. */
  readonly unread?: true;
}

/**
 * Why a held rule still stands, in its reason: a user who removed the setting for good knows what to do. `said` is the
 * rule's own words, which name the file it came from: when that file is one that went missing, it is named so; a rule
 * from a file that is still there (the whole last reading is held, review 15, F6) is never said to come from the missing
 * one: its own words say where it came from, and these say what it waits for.
 */
/**
 * A reader's reason about `file`, for a file named `shown` (reached through a `${NAME}`: S4): the file's path and every
 * folder on it, which the variable gave, are said as that file and a folder on its path (review A, 2026-12-22: "the link
 * <the expanded folder> leads to ..." showed what the variable held). For any other file, the reason as it is.
 */
function reasonAs(reason: string, file: string, shown: string): string {
  if (shown === file) return reason;
  let out = reason.split(file).join("that file");
  const folders: string[] = [];
  for (let d = path.dirname(file); d !== path.dirname(d); d = path.dirname(d)) folders.push(d);
  for (const d of folders.sort((a, b) => b.length - a.length)) out = out.split(d).join("a folder on its path");
  return out;
}

function heldWords(missing: readonly string[], said: string): { text: string; fromMissing: boolean } {
  if (missing.length === 0) return { text: "read before this project's settings could not be read: kept while they cannot be", fromMissing: false };
  // A path named whole (not the start of a longer name: `proj` in `proj2\\.npmrc`).
  const names = (m: string) => new RegExp(`${m.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=$|[\\\\/),:; ])`).test(said);
  const own = missing.filter(names).sort((a, b) => b.length - a.length)[0];
  if (own) return { text: `read from ${own}, which is no longer there: kept until it is back ${holdWords()}`, fromMissing: true };
  const others = missing.length > 1 ? ` (and ${missing.length - 1} more)` : "";
  return { text: `kept until ${missing[0]}${others}, which is no longer there, is back ${holdWords()}: it was read while that was there`, fromMissing: false };
}

/** A held registry setting, its `from` saying why it still stands. */
function heldSetting(setting: PrivateSetting, kept: (said: string) => string): PrivateSetting {
  return { ...setting, from: `${setting.from}; ${kept(setting.from)}` };
}

/**
 * npm lockfiles: packages installed from a host other than the public registry, a public mirror
 * of it, or the default `registry=` an `.npmrc` names (read as a mirror, as for the scopes). The
 * lockfile's own `resolved` / `tarball` location, as Cargo.lock `source` and uv `registry` are
 * used: `package-lock.json` / `npm-shrinkwrap.json` `resolved`, yarn v1 `resolved`, pnpm `tarball`.
 * Git, codeload and file locations are left to the readers, which report them as not checkable.
 */
export function npmLockPrivateSources(dir: string, mirrorHosts: ReadonlySet<string>): PrivateIndexEntry[] {
  return runSteps(npmLockPrivateSourcesSteps(dir, mirrorHosts));
}

/** npmLockPrivateSources, pausing every STEP_MASK + 1 yarn.lock or pnpm-lock.yaml lines (runStepsYielding; pre-publish round 10, W11). */
export function* npmLockPrivateSourcesSteps(dir: string, mirrorHosts: ReadonlySet<string>): Steps<PrivateIndexEntry[]> {
  const out: PrivateIndexEntry[] = [];
  const privateLocation = (location: string): boolean => {
    if (!/^https?:\/\//i.test(location)) return false;
    const host = hostOf(location);
    return !!host && !isPublicNpmHost(host) && !mirrorHosts.has(host) && !CODE_HOSTS.test(host);
  };
  const take = (file: string, name: string, version: string | null, location: string) => {
    if (privateLocation(location)) out.push({ name, version, registry: sourceLabel(location), file });
  };
  // A lockfile that is not valid JSON makes every name of the ecosystem here unknown (unreadEntry),
  // with one exception: a merge conflict whose every block is closed holds both sides whole, so the
  // locations in its text are all of them. Then only a location that is not public (or a value that
  // cannot be read) makes the names unknown; none means the file names no private source.
  const notJson = (file: string, text: string, values: RegExp | ((text: string) => Iterable<string>), keys: RegExp | null) => {
    if (wholeMergeConflict(text)) {
      const found = (typeof values === "function" ? [...values(text)] : [...text.matchAll(values)].map((m) => m[1])).map((body) => jsonString(body));
      const complete = keys === null || [...text.matchAll(keys)].length === found.length;
      if (complete && !found.some((value) => value === null || privateLocation(value))) return;
      // Its text names a source that is not public: the reason is that source, not the file being unread.
      if (complete && found.some((value) => value !== null && privateLocation(value))) {
        out.push({ ...unreadEntry(file, NOT_JSON), privateSeen: true });
        return;
      }
    }
    out.push(unreadEntry(file, NOT_JSON));
  };
  // A lockfile's text, null when nothing is there. One that is there and could not be read is said
  // (unreadEntry): what it installs from is not known, and that is never "nothing private".
  const textOf = (file: string): string | null => {
    const got = readRuleFile(file);
    if (got.state === "unreadable") out.push(unreadEntry(file, got.reason));
    return got.state === "read" && got.text.trim() !== "" ? got.text : null;
  };
  for (const lock of ["package-lock.json", "npm-shrinkwrap.json"]) {
    const file = path.join(dir, lock);
    // The lockfile reader's own parse of this file as it is now (rememberNpmLockLocations): the
    // locations it kept, so the file is not read and parsed a second time (audit 2026-11-25, F-M1).
    const kept = recallNpmLockLocations(file);
    if (kept) {
      for (let i = 0; i < kept.length; i++) {
        const [name, version, location] = kept[i];
        take(file, name, version, location);
        if ((i & STEP_MASK) === STEP_MASK) yield;
      }
      continue;
    }
    const text = textOf(file);
    if (text === null) continue;
    let doc: NpmLockDoc;
    try {
      doc = JSON.parse(text) as NpmLockDoc;
    } catch {
      notJson(file, text, RESOLVED_VALUE, RESOLVED_KEY);
      continue;
    }
    yield;
    try {
      yield* npmLockLocationsSteps(doc, (name, version, location) => take(file, name, version, location));
    } catch {
      notJson(file, text, RESOLVED_VALUE, RESOLVED_KEY);
    }
  }
  const yarn = path.join(dir, "yarn.lock");
  const yarnText = textOf(yarn);
  if (yarnText !== null && !(yield* yarnLockSources(yarnText, (name, version, location) => take(yarn, name, version, location)))) out.push(unreadEntry(yarn, LINE_TOO_LONG));
  // bun.lock (JSONC): `packages` values are `["name@version", "<registry or tarball URL>", {...}, "sha"]`;
  // the URL is "" for the default registry (blind audit round 4: `@acme/ui` from a private one was sent).
  const bunFile = path.join(dir, "bun.lock");
  const bunText = textOf(bunFile);
  if (bunText !== null) {
    try {
      const doc = JSON.parse(stripTrailingCommas(bunText)) as { packages?: Record<string, unknown> };
      for (const value of Object.values(doc.packages ?? {})) {
        if (!Array.isArray(value) || typeof value[0] !== "string" || typeof value[1] !== "string") continue;
        const spec = value[0];
        const at = spec.lastIndexOf("@");
        if (at <= 0) continue;
        take(bunFile, spec.slice(0, at), spec.slice(at + 1) || null, value[1]);
      }
    } catch {
      notJson(bunFile, bunText, quotedStrings, null);
    }
  }
  const pnpm = path.join(dir, "pnpm-lock.yaml");
  const pnpmText = textOf(pnpm);
  if (pnpmText !== null && !(yield* pnpmLockSources(pnpmText, (name, version, location) => take(pnpm, name, version, location)))) out.push(unreadEntry(pnpm, LINE_TOO_LONG));
  return out;
}

type NpmLockDoc = {
  packages?: Record<string, { name?: string; version?: string; resolved?: string }>;
  dependencies?: Record<string, { version?: string; resolved?: string; dependencies?: unknown }>;
};

/**
 * Every location a parsed package-lock.json / npm-shrinkwrap.json names an install from, with the
 * package and version: `resolved` of each `packages` entry (v2, v3), else of each v1 `dependencies`
 * entry, nested ones included (v1 writes a tarball dependency's URL as its version: that URL is
 * where it is installed from, any version of the name). Pauses every STEP_MASK + 1 entries. Throws
 * on a document of the wrong shape, as the private-source pass always has (it is then not JSON to it).
 */
export function* npmLockLocationsSteps(doc: unknown, visit: (name: string, version: string | null, location: string) => void): Steps<void> {
  const lock = doc as NpmLockDoc;
  let n = 0;
  for (const [key, entry] of Object.entries(lock.packages ?? {})) {
    const at = key.lastIndexOf("node_modules/");
    const name = entry.name ?? (at >= 0 ? key.slice(at + "node_modules/".length) : "");
    if (name && typeof entry.resolved === "string") visit(name, entry.version ?? null, entry.resolved);
    if ((++n & STEP_MASK) === 0) yield;
  }
  if (lock.packages) return;
  function* walk(deps: NpmLockDoc["dependencies"]): Steps<void> {
    for (const [name, entry] of Object.entries(deps ?? {})) {
      if (typeof entry?.resolved === "string") visit(name, entry.version ?? null, entry.resolved);
      else if (typeof entry?.version === "string" && /^https?:\/\//i.test(entry.version)) visit(name, null, entry.version);
      if ((++n & STEP_MASK) === 0) yield;
      yield* walk(entry?.dependencies as NpmLockDoc["dependencies"]);
    }
  }
  yield* walk(lock.dependencies);
}

/** A location that is private for some set of public mirrors: http(s), on a host that is neither the public registry nor a code host. */
function npmLocationMaybePrivate(location: string): boolean {
  if (!/^https?:\/\//i.test(location)) return false;
  const host = hostOf(location);
  return !!host && !isPublicNpmHost(host) && !CODE_HOSTS.test(host);
}

/**
 * The locations the lockfile reader kept from its own parse of a package-lock.json, by file, with
 * the stat signature the file had when it was read (taken before the read: a file changed during it
 * does not match afterwards, and is read again). Only locations that can be private under some
 * mirror set are kept (none, for a project installed from the public registry), so this costs no
 * memory the answer itself does not hold.
 */
const npmLockLocationMemo = new Map<string, { signature: FileSignature; locations: Array<[string, string | null, string]> }>();
const NPM_LOCATION_MEMO_FILES = 512;
/**
 * The most locations kept for one file. A lockfile that installs more from hosts that may be
 * private (a company registry for everything) is not kept, and the pass reads it again, pausing as
 * it goes: kept for 20 such files of 185,000 entries, the locations would outweigh the parse they save.
 */
const MAX_KEPT_LOCATIONS = 20_000;

/** Steps for the npm lockfile reader: keep what the private-source pass needs from `doc`, read from `file` at `signature`. */
export function* rememberNpmLockLocationsSteps(file: string, signature: FileSignature, doc: unknown): Steps<void> {
  const key = path.resolve(file);
  npmLockLocationMemo.delete(key);
  const locations: Array<[string, string | null, string]> = [];
  let tooMany = false;
  try {
    yield* npmLockLocationsSteps(doc, (name, version, location) => {
      if (tooMany || !npmLocationMaybePrivate(location)) return;
      if (locations.length >= MAX_KEPT_LOCATIONS) {
        tooMany = true;
        locations.length = 0;
      } else locations.push([name, version, location]);
    });
  } catch {
    // A shape the pass reads as not JSON: nothing is kept, so it reads the file itself and says so.
    return;
  }
  if (tooMany) return;
  npmLockLocationMemo.set(key, { signature, locations });
  if (npmLockLocationMemo.size > NPM_LOCATION_MEMO_FILES) npmLockLocationMemo.delete(npmLockLocationMemo.keys().next().value as string);
}

/** The locations kept for `file` as it is now, taken: the next pass over it (a rule change) reads the file. */
function recallNpmLockLocations(file: string): Array<[string, string | null, string]> | null {
  const key = path.resolve(file);
  const kept = npmLockLocationMemo.get(key);
  if (!kept) return null;
  npmLockLocationMemo.delete(key);
  return kept.signature === fileSignature(file) ? kept.locations : null;
}

/** Tests only: forget the kept locations. */
export function _resetNpmLockLocations(): void {
  npmLockLocationMemo.clear();
}

const NOT_JSON = "is not valid JSON";
/** A `"resolved": "<location>"` value in package-lock.json text (the only field the JSON read takes a location from). */
const RESOLVED_VALUE = /"resolved"\s*:\s*"((?:[^"\\\r\n]|\\.)*)"/g;
/** Every `"resolved"` key: one whose value RESOLVED_VALUE cannot read leaves the locations incomplete. */
const RESOLVED_KEY = /"resolved"/g;
/** Tests only: the characters and escapes quotedStrings has read so far (what a text costs is counted, never timed). */
let quotedRead = 0;
export function _quotedReadForTests(): number {
  return quotedRead;
}

/**
 * Every quoted string on one line, in bun.lock text (its `packages` values carry the registry or tarball URL): what
 * stands between a `"` and the next `"` that no backslash escapes, with no line end between.
 *
 * Read by position, once. It was `/"((?:[^"\\\r\n]|\\.)*)"/g`, which began again at every quote of a line whose first
 * quote nothing closes: a line of `\"` pairs was read in the square (the gate of long texts, 2026-12-28; in 6.7.2 too).
 * The same strings: when a quote is not closed on its line, every quote after it on that line is the second half of an
 * escape, and a reading begun there reads the same characters to the same end, so the line's rest holds no string.
 */
export function* quotedStrings(text: string): Generator<string> {
  for (let at = text.indexOf('"'); at >= 0; at = text.indexOf('"', at)) {
    let end = at + 1;
    for (; ; quotedRead++) {
      const c = text[end];
      if (c === undefined || c === '"' || c === "\r" || c === "\n") break;
      if (c !== "\\") end++;
      // An escape is the backslash and one character that is no line end (`.` reads none of the four).
      else if (end + 1 < text.length && !/[\n\r\u2028\u2029]/.test(text[end + 1])) end += 2;
      else break;
    }
    if (text[end] !== '"') {
      at = end;
      continue;
    }
    yield text.slice(at + 1, end);
    at = end + 1;
  }
}

/** A JSON string's body (`https:\/\/x`) as the string it stands for, or null when it is not one. */
function jsonString(body: string): string | null {
  try {
    return JSON.parse(`"${body}"`) as string;
  } catch {
    return null;
  }
}

/** Whether `text` is a merge conflict whose every block is closed: each side is there, whole. */
function wholeMergeConflict(text: string): boolean {
  const count = (marker: RegExp) => [...text.matchAll(marker)].length;
  const open = count(/^<{7}(?=[ \t\r\n]|$)/gm);
  return open > 0 && count(/^={7}\r?$/gm) === open && count(/^>{7}(?=[ \t\r\n]|$)/gm) === open;
}
const LINE_TOO_LONG = `has a line longer than ${MAX_LOCKFILE_LINE.toLocaleString("en-US")} characters inside an entry, which was not read`;

const isBlank = (code: number) => code === 32 || code === 9;

/** How many spaces and tabs `line` starts with. */
function leadingBlanks(line: string): number {
  let i = 0;
  while (i < line.length && isBlank(line.charCodeAt(i))) i++;
  return i;
}

/** A bare npm package name, scoped or not (at most 214 characters, as the registry allows). */
const isPackageName = (name: string): boolean => name.length > 0 && name.length <= 214 && /^(?:@[^\s/@]+\/)?[^\s/@]+$/.test(name);

/** The package a yarn.lock block header names: `"@scope/name@^1.0.0", ...:` is `@scope/name`. Null for a comment or anything else. */
function yarnHeaderName(line: string): string | null {
  const start = line.charCodeAt(0) === 34 ? 1 : 0;
  const stop = (c: string) => c === "@" || c === '"' || c === "," || c === " " || c === "\t";
  let i = start;
  if (line[i] === "@") {
    i++;
    while (i < line.length && line[i] !== "/" && !stop(line[i])) i++;
    if (line[i] !== "/" || i === start + 1) return null;
    i++;
  }
  const from = i;
  while (i < line.length && !stop(line[i])) i++;
  return i > from && line[i] === "@" ? line.slice(start, i) : null;
}

/** The package an npm alias header installs (`"alias@npm:real@^1.0.0":` is `real`), or null. */
function yarnAliasTarget(line: string, name: string): string | null {
  const from = (line.charCodeAt(0) === 34 ? 1 : 0) + name.length;
  if (!line.startsWith("@npm:", from)) return null;
  const rest = line.slice(from + "@npm:".length, from + "@npm:".length + 216);
  const at = rest.indexOf("@", rest.startsWith("@") ? 1 : 0);
  return at > 0 && isPackageName(rest.slice(0, at)) ? rest.slice(0, at) : null;
}

/** The value of `key value` or `key: value` on a trimmed yarn.lock line, unquoted; null when the line is another key. */
function yarnField(text: string, key: string): string | null {
  if (!text.startsWith(key)) return null;
  let i = key.length;
  if (text[i] === ":") i++;
  if (i >= text.length || !isBlank(text.charCodeAt(i))) return null;
  const value = text.slice(i).trim();
  return value.length >= 2 && value[0] === '"' && value.indexOf('"', 1) > 0 ? value.slice(1, value.indexOf('"', 1)) : value;
}

/**
 * yarn.lock (v1 and berry), line by line: each block's package with every location it installs from
 * (v1 `resolved "<url>"`; berry `resolution: "name@<url>"`, or a registry entry whose tarball came
 * from elsewhere, `name@npm:1.0.0::__archiveUrl=https%3A%2F%2Fhost%2F...`). Nothing here matches
 * across a line break, and a line over MAX_LOCKFILE_LINE is not examined, so blank lines and long
 * lines cost their length once. False when a line inside a block that was being read is too long,
 * or a block's header is: that block's location is then not known.
 */
function* yarnLockSources(text: string, onSource: (name: string, version: string | null, location: string) => void): Steps<boolean> {
  let complete = true;
  let step = 0;
  // The block's package, and the package behind an npm alias (v1: in the header's own spec; berry:
  // in `resolution:`), which is the name the lockfile reader installs it under.
  let name: string | null = null;
  let names = new Set<string>();
  let version: string | null = null;
  let locations: string[] = [];
  const flush = () => {
    for (const n of names) for (const location of locations) onSource(n, version, location);
    name = null;
    names = new Set();
    version = null;
    locations = [];
  };
  for (const line of textLines(text)) {
    if ((++step & STEP_MASK) === 0) yield;
    const indent = leadingBlanks(line);
    if (indent === line.length) continue;
    if (line.length > MAX_LOCKFILE_LINE) {
      // A header too long to read opens a block whose package is not known: its locations are
      // not read, so the file is not fully read.
      if (indent === 0) {
        flush();
        complete = false;
      } else if (name) complete = false;
      continue;
    }
    if (indent === 0) {
      flush();
      name = yarnHeaderName(line);
      if (name) {
        names.add(name);
        const alias = yarnAliasTarget(line, name);
        if (alias) names.add(alias);
      }
      continue;
    }
    if (!name) continue;
    const field = line.slice(indent);
    if (version === null) {
      const v = yarnField(field, "version");
      if (v !== null) {
        version = v.split(/\s/)[0] || null;
        continue;
      }
    }
    const resolved = yarnField(field, "resolved");
    if (resolved !== null) {
      locations.push(resolved);
      continue;
    }
    const resolution = yarnField(field, "resolution");
    if (resolution === null) continue;
    const at = resolution.indexOf("@", resolution.startsWith("@") ? 1 : 0);
    const target = at > 0 ? resolution.slice(at + 1) : "";
    if (at > 0 && isPackageName(resolution.slice(0, at))) names.add(resolution.slice(0, at));
    if (/^https?:\/\//i.test(target)) locations.push(target);
    const archiveAt = target.indexOf("__archiveUrl=");
    if (archiveAt >= 0) {
      const raw = target.slice(archiveAt + "__archiveUrl=".length).split(/[&#\s]/)[0];
      try {
        locations.push(decodeURIComponent(raw));
      } catch {
        // a malformed escape names no host
      }
    }
  }
  flush();
  return complete;
}

/** The package (and version, when the key pins one) a pnpm `packages:` key names, or null. */
function pnpmKeyPackage(rawKey: string): { name: string; version: string | null } | null {
  let key = rawKey.trim();
  // The opening quote of a key whose end was not read (a long key is read for its start only).
  if ((key[0] === "'" || key[0] === '"') && (key.length < 2 || key[key.length - 1] !== key[0])) key = key.slice(1);
  const parsed = parsePnpmKey(key);
  if (parsed) return { name: parsed[0], version: parsed[1] };
  // A key that pins no registry version (`ms@https://host/x.tgz`, `name@file:...`): the name before
  // the `@`. A key with no such name (a bare URL or path) names its package in its own fields.
  if (key[0] === "'" || key[0] === '"') key = key.slice(1);
  if (key.startsWith("/")) key = key.slice(1);
  const at = key.indexOf("@", key.startsWith("@") ? 1 : 0);
  const name = at > 0 ? key.slice(0, at) : "";
  return isPackageName(name) ? { name, version: null } : null;
}

/** The scalar after `key:` on a trimmed YAML line, unquoted; null when the line is another key or has no value. */
function pnpmScalar(text: string, key: string): string | null {
  if (!text.startsWith(key) || text[key.length] !== ":") return null;
  const value = text.slice(key.length + 1).trim();
  const bare = value.length >= 2 && (value[0] === "'" || value[0] === '"') && value[value.length - 1] === value[0] ? value.slice(1, -1) : value;
  return bare === "" ? null : bare;
}

/** Every `tarball: <url>` on a line (a flow mapping may hold it anywhere), unquoted. */
function pnpmTarballs(line: string): string[] {
  const out: string[] = [];
  for (let at = line.indexOf("tarball:"); at >= 0; at = line.indexOf("tarball:", at + 1)) {
    let i = at + "tarball:".length;
    while (i < line.length && isBlank(line.charCodeAt(i))) i++;
    if (line[i] === "'" || line[i] === '"') i++;
    let j = i;
    while (j < line.length && !"'\",} \t".includes(line[j])) j++;
    if (j > i) out.push(line.slice(i, j));
  }
  return out;
}

/**
 * pnpm-lock.yaml (v5 to v9), line by line: each entry's package with the `tarball:` locations
 * written INSIDE that entry. An entry starts at every key two columns deep, whether or not the key
 * names a package: a key that is a URL (`ms@https://pkg.pr.new/...:`) takes its name from the part
 * before the `@` or from its own `name:` field (as the lockfile reader does), and its tarball never
 * belongs to the entry above it. A key line is read for its name only (the first MAX_LOCKFILE_LINE
 * characters), so its length costs nothing more; a longer line inside an entry is not examined and
 * the answer is false: that entry's location is then not known.
 */
function* pnpmLockSources(text: string, onSource: (name: string, version: string | null, location: string) => void): Steps<boolean> {
  let complete = true;
  let step = 0;
  let entry: { key: { name: string; version: string | null } | null; name: string | null; version: string | null; tarballs: string[] } | null = null;
  const flush = () => {
    if (entry && entry.tarballs.length > 0) {
      const name = entry.name && isPackageName(entry.name) ? entry.name : (entry.key?.name ?? null);
      if (name) for (const tarball of entry.tarballs) onSource(name, entry.version ?? entry.key?.version ?? null, tarball);
    }
    entry = null;
  };
  for (const line of textLines(text)) {
    if ((++step & STEP_MASK) === 0) yield;
    const indent = leadingBlanks(line);
    if (indent === line.length) continue;
    if (indent === 0) {
      flush();
      continue;
    }
    if (indent <= 2) {
      flush();
      const long = line.length > MAX_LOCKFILE_LINE;
      const head = long ? line.slice(indent, MAX_LOCKFILE_LINE) : line.slice(indent).trimEnd();
      // A long key is read for its name; anything after the key on that line was not examined.
      if (long && !line.trimEnd().endsWith(":")) complete = false;
      // `key:` alone, or `key: {...}` on one line; a URL in the key has `://`, never `: `.
      const inline = long ? -1 : head.indexOf(": ");
      const key = inline >= 0 ? head.slice(0, inline) : head.endsWith(":") ? head.slice(0, -1) : head;
      entry = { key: pnpmKeyPackage(key), name: null, version: null, tarballs: inline >= 0 ? pnpmTarballs(head.slice(inline)) : [] };
      continue;
    }
    if (!entry) continue;
    if (line.length > MAX_LOCKFILE_LINE) {
      complete = false;
      continue;
    }
    const field = line.slice(indent);
    if (indent === 4) {
      const name = pnpmScalar(field, "name");
      if (name !== null) entry.name = name;
      const version = pnpmScalar(field, "version");
      if (version !== null) entry.version = exactVersion(version);
    }
    if (field.includes("tarball:")) pushAll(entry.tarballs, pnpmTarballs(field));
  }
  flush();
  return complete;
}

/** A TOML key path's structural segment as its tool compares it: lower case, `_` as `-` (cargo still reads `dev_dependencies`). */
export const tomlSegment = (segment: string | undefined): string => (segment ?? "").toLowerCase().replaceAll("_", "-");

/** An element of an array of tables in a tomlPaths path (`[0]`). */
const tomlElement = (segment: string | undefined): boolean => /^\[\d+\]$/.test(segment ?? "");

/** A dependency table of a Cargo.toml: `dependencies`, `dev-dependencies`, `build-dependencies`. */
const isCargoDeps = (segment: string | undefined): boolean => /^(?:dev-|build-)?dependencies$/.test(tomlSegment(segment));

/** Where in a key path the key of a dependency the package itself declares is (`[target.<cfg>.dependencies]` included), or -1. */
const cargoDependencyAt = (s: readonly string[]): number => (isCargoDeps(s[0]) ? 1 : tomlSegment(s[0]) === "target" && isCargoDeps(s[2]) ? 3 : -1);

/** Whether that table is one of dev-dependencies. `at`: cargoDependencyAt. */
const isDevTable = (s: readonly string[], at: number): boolean => tomlSegment(s[at - 1]).startsWith("dev-");

/** The crate a key of `[replace]` names: what is after the source's `#`, without its version. */
const replacedCrate = (id: string): string => withoutTail(id.replace(/^.*#/, ""), /[:@]/g);

/**
 * Cargo.toml: dependencies a manifest takes from somewhere other than crates.io: another registry
 * (`registry = "acme"`, `registry-index = "..."`) or git (`git = "https://..."`, as Cargo.lock
 * records every git source as private), in any dependency table (`[dependencies]`, dev, build,
 * `[target.<cfg>.dependencies]`, `[workspace.dependencies]`, the `[dependencies.<name>]` form) and
 * in `[patch.<source>]`. With no Cargo.lock the exact pin `omega-ledger = { version = "=1.2.0",
 * registry = "acme" }` was sent to OSV.dev and crates.io (blind audit round 4); a `git =` one too (R7, 4).
 * A `path =` dependency is local code, never a crates.io release: its name is private too (R8).
 * `[replace]`, the old form of a patch, names its crate by a package id (`"a:1.0.0"`, `"<source>#a@1.0.0"`): the folder
 * it gives was not read, and the private crates that folder's manifest names were sent (review F3 of 2026-12-28; in
 * 6.7.2 too).
 *
 * Read through the TOML path reader (tomlPaths), as every registry setting is (cloud review 2026-12-22,
 * F9; in 6.7.2 too). The line reader this replaces knew the inline table, the `[dependencies.<name>]`
 * table and a dotted key under a dependency header, and nothing else: `{ "registry" = "acme" }` with a
 * quoted key, `registry = """acme"""`, `dependencies.<name>.registry` at the root, `[workspace]` with
 * `dependencies = { ... }`, `["dependencies"]`, `[dev_dependencies]`, and `[target]` with an inline
 * `"cfg(unix)" = { dependencies = { ... } }` each named a private registry cargo 1.97 used and this
 * reader did not see. A manifest the path reader does not read whole throws, and the caller says the
 * file was not read (manifestPrivateSources), never "no private source".
 */
export function cargoManifestPrivate(content: string, toml: TomlRead = tomlPaths(content)): Array<{ name: string; registry: string; path?: string }> {
  return cargoManifestSources(toml).map(({ table: _table, key: _key, elsewhere: _elsewhere, ...source }) => source);
}

/**
 * The registry a manifest names, or null where that is crates.io. One named by its index URL (`registry-index`) that is
 * crates.io's own index is crates.io: the bare URL is no entry of the list of sources as a lockfile writes them, and such
 * a crate was called private.
 */
const otherRegistry = (registry: string | null): string | null => (registry && registry !== "crates-io" && !isPublicCratesSource(registry) && !cratesIoUrl(registry) ? registry : null);

/**
 * cargoManifestPrivate, each with the `key` it is written under and the table it is in: `dep` (a dependency, a build
 * dependency), `dev`, `shared` (`[workspace.dependencies]`) or `patch` (`[patch]`, `[replace]`). `elsewhere`: the registry
 * other than crates.io that the entry names, also beside a `path` or a `git`, where cargo builds from those.
 */
function cargoManifestSources(toml: TomlRead): Array<{ name: string; registry: string; path?: string; key: string; table: "dep" | "dev" | "shared" | "patch"; elsewhere: string | null }> {
  const { paths, unread } = toml;
  if (unread) throw new Error(unread);
  const out: ReturnType<typeof cargoManifestSources> = [];
  /** The `path =` of a dependency that is local code (git wins, as fromElsewhere has it). */
  const localPath = (git: string | null, local: string | null) => (!git && local ? { path: local } : {});
  const fromElsewhere = (registry: string | null, git: string | null, local: string | null = null): string | null => {
    if (git) return git;
    if (local) return `the local path ${local}`;
    return otherRegistry(registry);
  };
  // One entry per dependency key of each table, in the order the file first names it.
  const entries = new Map<string, { key: string; table: "dep" | "dev" | "shared" | "patch"; pkg: string | null; registry: string | null; git: string | null; local: string | null }>();
  for (const p of paths) {
    const s = p.path;
    // Where the dependency's own key is: [dependencies], [workspace.dependencies], [target.<cfg>.dependencies]
    // (each with dev- and build-), and [patch.<source>].
    const own = cargoDependencyAt(s);
    const at = own > 0 ? own : tomlSegment(s[0]) === "workspace" && isCargoDeps(s[1]) ? 2 : tomlSegment(s[0]) === "patch" && s.length >= 3 ? 2 : s[0] === "replace" ? 1 : -1;
    // `name = "1.2"` (a path that ends at the key) names no source; a field is one segment below the key.
    if (at < 0 || s.length !== at + 2) continue;
    const id = s.slice(0, at + 1).join("\0");
    const entry = entries.get(id) ?? { key: s[0] === "replace" ? replacedCrate(s[at]) : s[at], table: own > 0 ? (isDevTable(s, own) ? "dev" : "dep") : tomlSegment(s[0]) === "workspace" ? "shared" : "patch", pkg: null, registry: null, git: null, local: null };
    entries.set(id, entry);
    const field = tomlSegment(s[at + 1]);
    const value = tomlStringValue(p.value, true);
    if (field === "registry" || field === "registry-index") entry.registry ??= value;
    if (field === "git") entry.git ??= value;
    if (field === "path") entry.local ??= value;
    if (field === "package") entry.pkg ??= value;
  }
  for (const entry of entries.values()) {
    const where = fromElsewhere(entry.registry, entry.git, entry.local);
    // A `package =` rename installs under its key: both names are the project's (privacy review 2026-11-24).
    if (where) for (const name of new Set([entry.key, entry.pkg ?? entry.key])) out.push({ name, registry: where, ...localPath(entry.git, entry.local), key: entry.key, table: entry.table, elsewhere: otherRegistry(entry.registry) });
  }
  return out;
}

/**
 * pyproject.toml: packages a manifest takes from somewhere other than pypi.org.
 * - uv: `[tool.uv.sources] name = { index = "acme" }` (or a list of such), where `acme` is a
 *   `[[tool.uv.index]]` whose URL is not pypi.org, or is not declared at all;
 * - Poetry: `name = { version = ..., source = "acme" }` in a dependency table, where `acme` is a
 *   `[[tool.poetry.source]]` whose URL is not pypi.org (or is not declared);
 * - a direct source: uv `{ git = ... }` / `{ url = ... }` / `{ path = ... }`, the same in Poetry,
 *   and a PEP 508 `name @ <location>` in any dependency list, whose location is not public (R7, 3).
 * With no lockfile, `omega-quant==2.0.0` and `omega-risk = "1.4.0"` were sent to OSV.dev and PyPI
 * (blind audit round 4). Returns each such name with the index or location it names.
 *
 * Read through the TOML path reader (tomlPaths), as every registry setting is (cloud review 2026-12-22,
 * F7 and F8; in 6.7.2 too). The line reader this replaces read a Poetry dependency's source only from a
 * one-line inline table. Poetry's own documented forms, the `[tool.poetry.dependencies.<name>]` table
 * and the list of constraints (`name = [{ version = ..., source = "acme" }, ...]`), were not read, nor
 * a dotted key, a quoted `"source"` key, or `dependencies = { ... }` under `[tool.poetry]`; with an
 * explicit source and no poetry.lock, Poetry 2.4 installed such a package from the private source and
 * its name went to pypi.org and OSV.dev. The same for uv: `name.index = "acme"`, and `sources = { ... }`
 * under `[tool.uv]`. A file the path reader does not read whole throws, and the caller says the file was
 * not read (manifestPrivateSources).
 */
export function pyprojectManifestPrivate(content: string): Array<{ name: string; registry: string; local?: true }> {
  const { paths, unread } = tomlPaths(content, "python");
  if (unread) throw new Error(unread);
  const blocks = new Map<string, { kind: "uv" | "poetry"; name: string | null; url: string | null }>();
  /** One per-package source table: a dependency's own table, or one element of its list. */
  type Source = { kind: "uv" | "poetry"; name: string; index: string | null; git: string | null; url: string | null; path: string | null; file: string | null; workspace: boolean };
  const sources = new Map<string, Source>();
  for (const p of paths) {
    const s = p.path;
    if (tomlSegment(s[0]) !== "tool") continue;
    const tool = tomlSegment(s[1]);
    if (tool !== "uv" && tool !== "poetry") continue;
    const third = tomlSegment(s[2]);
    // `[[tool.uv.index]]` / `[[tool.poetry.source]]`, and the same as an inline array: each entry's name and url.
    if (third === (tool === "uv" ? "index" : "source")) {
      if (s.length !== 5 || !tomlElement(s[3])) continue;
      const block = blocks.get(`${tool}\0${s[3]}`) ?? { kind: tool, name: null, url: null };
      blocks.set(`${tool}\0${s[3]}`, block);
      if (tomlSegment(s[4]) === "name") block.name = tomlStringValue(p.value, true);
      if (tomlSegment(s[4]) === "url") block.url = tomlStringValue(p.value, true);
      continue;
    }
    // Where a dependency's own key is: `tool.uv.sources`, Poetry's `dependencies`, `dev-dependencies` and `group.<name>.dependencies`.
    const at = tool === "uv" ? (third === "sources" ? 3 : -1) : third === "dependencies" || third === "dev-dependencies" ? 3 : third === "group" && tomlSegment(s[4]) === "dependencies" ? 5 : -1;
    if (at < 0 || s.length <= at + 1) continue;
    // A field is one segment below the key, or below one element of the key's list (`name = [{ ... }, { ... }]`).
    const element = tomlElement(s[at + 1]) ? s[at + 1] : "";
    if (s.length !== at + (element ? 3 : 2)) continue;
    const id = [tool, ...s.slice(2, at + 1), element].join("\0");
    const source = sources.get(id) ?? { kind: tool, name: s[at], index: null, git: null, url: null, path: null, file: null, workspace: false };
    sources.set(id, source);
    const field = tomlSegment(s[s.length - 1]);
    if (field === (tool === "uv" ? "index" : "source")) source.index ??= tomlStringValue(p.value, true);
    if (field === "git") source.git ??= tomlStringValue(p.value, true);
    if (field === "url") source.url ??= tomlStringValue(p.value, true);
    if (field === "path") source.path ??= tomlStringValue(p.value, true);
    if (field === "file") source.file ??= tomlStringValue(p.value, true);
    // `{ workspace = true }`: a uv workspace member, local code (re-check 2026-11-24: sent to pypi.org).
    if (field === "workspace" && p.value.trim().startsWith("true")) source.workspace = true;
  }
  const indexes = new Map<string, string>();
  for (const block of blocks.values()) if (block.name) indexes.set(`${block.kind}\0${block.name}`, block.url ?? "");
  const out: Array<{ name: string; registry: string }> = [];
  const direct: Array<{ name: string; registry: string; local?: true }> = [];
  for (const source of sources.values()) {
    if (source.index) {
      const url = indexes.get(`${source.kind}\0${source.index}`);
      // An index or source the file does not declare is still not pypi.org as far as anything here knows.
      if (!(url && isPublicPypiIndex(url)) && !isPoetryPypi(source.kind, source.index, indexes)) out.push({ name: source.name, registry: url ? sourceLabel(url) : `the "${source.index}" ${source.kind === "uv" ? "index" : "source"}` });
    }
    // A `{ git = ..., url = ..., path = ... }` source: private unless its location is public.
    if (source.workspace) {
      direct.push({ name: source.name, registry: "a uv workspace member (local code)", local: true });
      continue;
    }
    const location = source.git ?? source.url ?? source.path ?? source.file;
    if (!location) continue;
    const local = source.path !== null || source.file !== null;
    // A path or a git checkout is not a registry release (local): withheld, and not called private.
    if (local || source.git !== null) direct.push({ name: source.name, registry: local ? `the local path ${location}` : `git (${sourceLabel(location.replace(/^git\+/i, ""))})`, local: true });
    else if (privateDirectReference(location)) direct.push({ name: source.name, registry: sourceLabel(location.replace(/^git\+/i, "")) });
  }
  for (const ref of pep508DirectReferences(content)) {
    if (privateDirectReference(ref.location)) out.push({ name: ref.name, registry: /^file:/i.test(ref.location) ? "a local file" : sourceLabel(ref.location.replace(/^git\+/i, "")) });
  }
  // What 6.7.2 withheld by its lines stays withheld, however the file is broken (line-readers.ts).
  const said = new Set([...out, ...direct].map((one) => one.name));
  for (const one of pyprojectByLines(content)) if (!said.has(one.name)) direct.push(one);
  return [...out, ...direct];
}

/** The reason of a manifest whose text its reader could not parse; every other reason says the text was not read. */
export const NOT_PARSED = "could not be parsed";

/**
 * Whether the raw text of a Cargo.toml no reader could parse names a source that is not public: a `registry` or
 * `registry-index` other than crates.io, or a `git` location that is not on a public host. One pass, in any spelling
 * that keeps the key and its value on one line. In the text of a workspace root also a `publish` list that names registries
 * and not crates.io: its members may take it, and which these are is not known (review 4 of 2026-12-28, I4). A crate's own
 * list is read with the crate (cargoOwnEntries).
 */
export function cargoTextNamesPrivate(text: string): boolean {
  for (const m of text.matchAll(/(?<![\w-])(registry|registry-index|git)["']?[ \t]*=[ \t]*["']{1,3}([^"'\n]{1,2000})/gi)) {
    const value = m[2].trim();
    if (m[1].toLowerCase() === "git" ? !CODE_HOSTS.test(hostOf(value) ?? "") : value !== "crates-io" && !isPublicCratesSource(value) && !cratesIoUrl(value)) return true;
  }
  if (/\[[ \t]*workspace(?![\w-])/.test(text)) for (const m of text.matchAll(/(?<![\w-])publish["']?[ \t]*=[ \t]*\[([^[\]]{0,500})/g)) if (publishedElsewhere(tomlValueStrings(m[1])) !== null) return true;
  return false;
}

/** What a Cargo.toml says of its workspace (cargoWorkspaceFacts). */
interface CargoWorkspaceFacts {
  /** It has a `workspace` table, in any form TOML has for one: it is a workspace root. */
  root: boolean;
  /** The folder `package.workspace` names. */
  pointer: string | null;
  /** The dependencies it takes from its root (`workspace = true`). */
  inherits: string[];
  /** Those of them that are no dev-dependency. */
  takes: string[];
  /** The keys of its `[workspace.dependencies]`. */
  defines: ReadonlySet<string>;
}

function cargoWorkspaceFacts(text: string, toml: () => TomlRead): CargoWorkspaceFacts {
  const inherits = new Set<string>();
  const takes = new Set<string>();
  const defines = new Set<string>();
  let pointer: string | null = null;
  // Every one of these is written with the word, or with an escape in it.
  if (!text.includes("workspace") && !text.includes("\\")) return { root: false, pointer, inherits: [], takes: [], defines };
  const { paths, tables } = toml();
  for (const s of [...tables, ...paths.map((p) => p.path)]) if (s[0] === "workspace" && s[1] === "dependencies" && s.length > 2) defines.add(s[2]);
  for (const { path: s, value } of paths) {
    const at = cargoDependencyAt(s);
    if (at > 0 && s.length === at + 2 && tomlSegment(s[at + 1]) === "workspace" && value.startsWith("true")) {
      inherits.add(s[at]);
      if (!isDevTable(s, at)) takes.add(s[at]);
    }
    // Cargo 1.97 still reads `[project]`, the old name of the table.
    if (s.length === 2 && (s[0] === "package" || s[0] === "project") && s[1] === "workspace") pointer ??= tomlStringValue(value, true);
  }
  // A table that holds nothing (`[workspace]` alone) is no path.
  const root = tables.some((s) => s[0] === "workspace") || paths.some((p) => p.path[0] === "workspace");
  return { root, pointer, inherits: [...inherits], takes: [...takes], defines };
}

/** The Cargo.toml files the calls of one reading were given: manifests, members, and the roots looked for above them. */
export type CargoManifestsRead = Map<string, CargoManifestRead>;

/**
 * Steps (cargo-members.ts MAX_PASS_STEPS; about half a microsecond each here) for a manifest signed and read, for a key
 * path of its text, and for a name it withholds; its text costs one for each eight characters.
 */
const MANIFEST_STEPS = 800;
const PATH_STEPS = 4;
const ENTRY_STEPS = 8;

interface CargoOwnEntries {
  entries: PrivateIndexEntry[];
  unread: string | null;
  /**
   * Of the entries those cargo takes with the crate when it is no member of the project's workspace: no dev-dependency,
   * none that only its workspace's table or a patch names.
   */
  taken: PrivateIndexEntry[];
  /** Those of `named` that cargo does not take with it. */
  aside: PrivateIndexEntry[];
  /**
   * Those the file itself says are private, whether or not cargo needs them here: taken from another registry than crates.io
   * (also with a `path` beside it, as a workspace that publishes to its own registry writes them) or from git on a host
   * that is no public code host, and its own crate where its `publish` names registries and not crates.io.
   */
  named: PrivateIndexEntry[];
  /** It takes its `publish` from its workspace (`publish.workspace = true`). */
  publishInherited: boolean;
  /** The registry that `[workspace.package]` publishes to, where crates.io is none of them. */
  publishShared: string | null;
  /** Its dev-dependencies. */
  dev: PrivateIndexEntry[];
  /** Those of `[workspace.dependencies]`, by key. */
  shared: ReadonlyMap<string, PrivateIndexEntry[]>;
  /** Those of `[patch]` and `[replace]`. */
  /** Below a header cargo has no table for: counted in the project's own manifests alone. */
  slipped: PrivateIndexEntry[];
  patches: ReadonlySet<PrivateIndexEntry>;
}

/**
 * One Cargo.toml, read and parsed once in a reading of the project (passMemo), whichever roots name it. 100 workspace
 * roots over the same 500 members read and parsed each member 100 times: 15 s (review C1 of 2026-12-27, F5).
 */
class CargoManifestRead {
  readonly got: RuleFileRead;
  readonly text: string;
  /** What it says of its workspace. */
  readonly workspace: CargoWorkspaceFacts;
  /** What it takes from a private source, and its own crate's name; `unread`: why that is not known, completing "<file> ...". */
  readonly own: CargoOwnEntries;
  /** What the TOML reader says is wrong with it. */
  private readonly toml: string | null;
  private why: { unknown: string | null } | null = null;

  /** `file`: as an answer names it, by the path that led to it first; `at`: where it is read. */
  constructor(file: string, at: string) {
    this.got = readRuleFile(at);
    // Of one that is no text, as the disk leaves a file when the power goes (NULs), what its text shows without them.
    this.text = this.got.state === "read" ? this.got.text : this.got.state === "unreadable" ? (this.got.bytes?.toString("utf8").replaceAll("\0", "") ?? "") : "";
    chargePass(MANIFEST_STEPS + Math.floor(this.text.length / 8));
    const toml = tomlPaths(this.text);
    chargePass(PATH_STEPS * toml.paths.length);
    this.workspace = cargoWorkspaceFacts(this.text, () => toml);
    this.own = cargoOwnEntries(file, this.text, toml);
    if (this.got.state === "unreadable") this.own = { ...this.own, unread: this.got.reason };
    chargePass(ENTRY_STEPS * this.own.entries.length);
    this.toml = toml.unread;
  }

  /** Why what it says of a workspace is not known, completing "<file> ...", with what to do. Asked of a root, or of a folder on the way to one. */
  get unknown(): string | null {
    return (this.why ??= { unknown: this.whyUnknown() }).unknown;
  }
  /** It is a workspace root. Of a text no TOML reader reads whole only its lines are left to say so (its names are then withheld as those of a manifest that was not read). */
  get root(): boolean {
    return this.unknown === null ? this.workspace.root : this.got.state === "read" && /^[^\S\n\r\u2028\u2029]*\[workspace\]/m.test(this.text);
  }

  private whyUnknown(): string | null {
    // The words for a link name where it is and where it goes, which may be outside the project.
    if (this.got.state === "unreadable") return `${this.got.reason.startsWith("is not read:") ? "is behind a link this server does not follow" : this.got.reason}: make that file readable where this server runs`;
    if (this.got.state === "absent") return null;
    const problem = this.toml ?? (tomlStringValues(this.text) === null ? "is not TOML this server reads" : null);
    return problem === null ? null : `${problem}: repair that file`;
  }
}

const NO_ENTRIES: CargoOwnEntries = { entries: [], unread: null, taken: [], aside: [], named: [], publishInherited: false, publishShared: null, dev: [], shared: new Map(), patches: new Set(), slipped: [] };

/** The first registry that the `publish` below `table` names, where crates.io is none of them; null for `false`, `true` and an empty list, which name none. */
function cargoPublishesTo(paths: readonly TomlPath[], table: readonly string[]): string | null {
  const list = paths.find(({ path: s }) => s.length === table.length + 1 && s[table.length] === "publish" && table.every((key, i) => s[i] === key))?.value ?? "";
  return publishedElsewhere(list.startsWith("[") ? tomlValueStrings(list) : []);
}

/** The first of the registries a `publish` list names, where none of them is crates.io, each judged as a dependency's is. */
const publishedElsewhere = (names: readonly string[]): string | null => (names.every((name) => otherRegistry(name) !== null) ? (names[0] ?? null) : null);

/** The crate `name` as private by where the manifest in `file` publishes it. */
const publishedEntry = (name: string, registry: string, file: string): PrivateIndexEntry => ({ name, version: null, registry: `the "${registry}" registry`, file, published: true });

/** The crate `name` as the Cargo.toml in `file` takes it from `registry`: another registry, git, or the folder `at`. */
const sourceEntry = (name: string, registry: string, file: string, at?: string): PrivateIndexEntry =>
  at !== undefined
    ? { name, version: null, registry, file, local: true, at: path.resolve(path.dirname(file), at) }
    : { name, version: null, registry: /^[a-z+]*https?:\/\//i.test(registry) || /^(?:ssh|git):/i.test(registry) ? sourceLabel(registry) : `the "${registry}" registry`, file };

/** What the Cargo.toml `text` in `file` takes from a private source, and its own crate, which is local code too (R8). */
function cargoOwnEntries(file: string, text: string, toml: TomlRead): CargoOwnEntries {
  if (!text) return NO_ENTRIES;
  const name = cargoPackageName(toml.paths);
  const own: PrivateIndexEntry[] = name ? [{ name, version: null, registry: "a local workspace crate (not a crates.io release)", file, local: true, ownCrate: true, at: path.dirname(file) }] : [];
  const home = cargoPublishesTo(toml.paths, ["package"]) ?? cargoPublishesTo(toml.paths, ["project"]);
  const published = name && home ? [publishedEntry(name, home, file)] : [];
  const publish = {
    publishInherited: toml.paths.some(({ path: s, value }) => s.length === 3 && (s[0] === "package" || s[0] === "project") && s[1] === "publish" && s[2] === "workspace" && value.startsWith("true")),
    publishShared: cargoPublishesTo(toml.paths, ["workspace", "package"]),
  };
  try {
    const entries: PrivateIndexEntry[] = [];
    const taken: PrivateIndexEntry[] = [];
    const aside: PrivateIndexEntry[] = [];
    const named: PrivateIndexEntry[] = [];
    const dev: PrivateIndexEntry[] = [];
    const shared = new Map<string, PrivateIndexEntry[]>();
    const patches = new Set<PrivateIndexEntry>();
    const slipped: PrivateIndexEntry[] = [];
    for (const p of cargoManifestSources(toml)) {
      const from = (registry: string): PrivateIndexEntry => sourceEntry(p.name, registry, file);
      const entry = sourceEntry(p.name, p.registry, file, p.path);
      entries.push(entry);
      // The registry that stands beside a `path` counts by itself (`zq-x = { path = "../zq-x", registry = "acme" }`): left out, a
      // sibling of a patched crate had the name sent (review H1 of 2026-12-28). The folder is no more followed for it.
      const said = p.path === undefined && !CODE_HOSTS.test(hostOf(p.registry.replace(/^[a-z]+\+/i, "")) ?? "") ? entry : p.elsewhere !== null ? from(p.elsewhere) : null;
      if (said) named.push(said);
      if (p.table === "dep") taken.push(entry);
      else if (said) aside.push(said);
      if (p.table === "dep") continue;
      if (p.table === "dev") dev.push(entry);
      else if (p.table === "patch") patches.add(entry);
      else {
        const known = shared.get(p.key);
        if (known) known.push(entry);
        else shared.set(p.key, [entry]);
      }
    }
    // A header that is spelt wrong (`[worksace.dependencies]`), or a tool's (`metadata`), is TOML all the same: what 6.7.2 withheld by
    // its lines stays withheld. (A generator's find of 2027-01-01: the private crate below it was sent when asked about.) Of the
    // project's own manifests, as there: a patched crate's tool table held back the scan of an installed crate (the review after, M).
    // (Of those lines the ones that are keys there: an example in a `description` is none.)
    const below = new Set<string>();
    for (const { path: s, value } of toml.paths) {
      const at = s.findIndex((key, i) => i > 0 && i + 1 < s.length && i !== (s[0] === "target" ? 2 : s[0] === "workspace" ? 1 : 0) && /^(?:dev-|build-)?dependencies$/.test(key));
      if (at < 0) continue;
      below.add(s[at + 1]);
      if (s[at + 2] === "package") below.add(tomlStringValue(value, true) ?? "");
    }
    if (below.size > 0) {
      const read = new Set(entries.map((entry) => entry.name));
      const shown = cargoByLines(text).filter((p) => below.has(p.name) && !read.has(p.name)).map((p): PrivateIndexEntry => sourceEntry(p.name, p.registry, file, p.path));
      pushAll(slipped, shown);
    }
    pushAll(entries, own);
    pushAll(taken, own);
    pushAll(aside, published);
    pushAll(named, published);
    return { entries, unread: null, taken, aside, named, ...publish, dev, shared, patches, slipped };
  } catch (error) {
    // What 6.7.2 withheld by its lines stays withheld, however the file is broken (line-readers.ts).
    const shown = cargoByLines(text).map((p): PrivateIndexEntry => sourceEntry(p.name, p.registry, file, p.path));
    const said = shown.filter((entry) => !entry.local && !CODE_HOSTS.test(hostOf(entry.registry) ?? ""));
    return { ...NO_ENTRIES, ...publish, entries: [...shown, ...own], taken: [...shown, ...own], aside: published, named: [...said, ...published], unread: parseProblem(error) };
  }
}

/** Why a manifest's text gave nothing. A bound of this server's is said as that bound, never as a file that is wrong. */
function parseProblem(error: unknown): string {
  return (error instanceof Error ? Object.values<string>(BOUND_WORDS).find((words) => words === error.message) : undefined) ?? NOT_PARSED;
}

/** How an answer names a manifest above the folder this server reads: by the file's name, never the folders it is in. */
const ABOVE_PROJECT = "Cargo.toml (above the folder this server reads)";

/**
 * The workspace root cargo takes for the package in `dir` (measured with cargo 1.97, 2026-12-27): the Cargo.toml of the
 * folder `package.workspace` names; else, going up, the first manifest that has a workspace table and does not exclude
 * the package, or the root that a package on the way names with its own `package.workspace`. No `members` pattern has
 * to name it: a path dependency of the root is a member too, and in a folder that is no member cargo stops.
 * `unknown`: the first manifest on the way that says why the root is not known (cargo stops there, or this server cannot
 * read it); the search goes on past it, for the names a workspace farther up makes private. `shown`: the root as the
 * manifest writes it, or as steps up from it, never by a folder outside the project. `unread`: every manifest on the way
 * that says no root because it was not read whole; `refused`: the root is named on a network path.
 */
function cargoRootOf(dir: string, pointer: string | null, read: (file: string) => CargoManifestRead): { root: { dir: string; shown: string; defines: ReadonlySet<string> } | null; unknown: string | null; unread: string[]; refused: boolean } {
  let unknown: string | null = null;
  const unread: string[] = [];
  let refused = false;
  const named = (folder: string, written: string, by: string) => {
    const shown = `the Cargo.toml in \`${writtenLabel(written)}\`, which \`package.workspace\`${by} names,`;
    // A network path is never opened, nor asked about (on Windows that connection sends the user's NTLM hash).
    // Windows' own form of one (`\??\UNC\host\share`) begins with one separator.
    if (/^[\\/](?:[\\/]|\?\?[\\/])/.test(written)) {
      unknown ??= `${shown} is on a network path, which this server never opens: name the root by a path on this machine`;
      refused = true;
      return null;
    }
    const at = path.resolve(folder, written);
    const manifest = read(path.join(at, "Cargo.toml"));
    if (manifest.unknown !== null) unread.push(path.join(at, "Cargo.toml"));
    if (manifest.unknown !== null) unknown ??= `${shown} ${manifest.unknown}`;
    else if (!manifest.root) unknown ??= `${shown} is not there or has no workspace table: correct \`package.workspace\``;
    return manifest.root ? { dir: at, shown, defines: manifest.workspace.defines } : null;
  };
  const own = pointer === null ? null : named(dir, pointer, "");
  if (own) return { root: own, unknown, unread, refused };
  for (const folder of ancestorsOf(path.resolve(dir)).slice(1)) {
    const manifest = read(path.join(folder, "Cargo.toml"));
    const shown = `${path.relative(dir, folder).replaceAll("\\", "/")}/Cargo.toml`;
    if (manifest.unknown !== null) unread.push(path.join(folder, "Cargo.toml"));
    if (manifest.unknown !== null) unknown ??= `${shown} ${manifest.unknown}`;
    if (!manifest.root) {
      const root = manifest.workspace.pointer === null ? null : named(folder, manifest.workspace.pointer, ` in ${shown}`);
      if (root) return { root, unknown, unread, refused };
      continue;
    }
    // memberLists reads by tomlStringValues, which has read this text (CargoManifestRead.unknown): it does not throw here.
    if (manifest.unknown === null && manifest.got.state === "read" && memberExcluder(folder, memberLists(manifest.text))(path.resolve(dir))) continue;
    return { root: { dir: folder, shown, defines: manifest.workspace.defines }, unknown, unread, refused };
  }
  return { root: null, unknown: unknown ?? "no folder above it holds a Cargo.toml with a workspace table that does not exclude it: add one, or write the dependency out in this file", unread, refused };
}

/** What the workspace roots one reading met and their members take from a private source, by the root's folder; `shown`: as an answer names them. */
export type CargoRootsRead = Map<string, { entries: PrivateIndexEntry[]; shown?: PrivateIndexEntry[] }>;

export interface ManifestSourceOptions {
  /** The folder this server reads, inside which a member is read wherever it lies. */
  within?: string;
  /**
   * What the workspace roots above gave, shared by the manifests of one reading. Each member read alone read its root and
   * every other member again: asked about one crate of a 600-member workspace with no lockfile, the server answered no
   * ping for 19 s (measured 2026-12-27).
   */
  roots?: CargoRootsRead;
  /** The uv workspace roots the calls of one reading met, shared by them (uv-workspace.ts). */
  uvRoots?: UvRootsRead;
  /** The files the calls of one reading were given, shared by them: each is in the `inputs` of the first call that read it. */
  manifests?: CargoManifestsRead;
  /** Given every other file that was read (a member, the root a manifest inherits from) with its signature, there or not: a change to one is seen. */
  inputs?: Map<string, FileSignature>;
  /**
   * For a reader that keeps all entries in one list: what an earlier call already gave is left out. 100 roots that name the
   * same 500 members are 500 names, not 50,000.
   */
  given?: Set<readonly PrivateIndexEntry[]>;
  /**
   * The folder is no project but a crate cargo takes from there (a patch's, or one below a `paths` override): what cargo
   * takes with it, and of its workspace otherwise only what the files say is private. `nested`: below an override, where cargo looks for crates in every folder a `path`
   * names, a dev-dependency's included.
   */
  taken?: "crate" | "nested";
}

/**
 * What a group's manifest (no lockfile needed) takes from a private source: Cargo.toml (and every
 * workspace member's: `crates/billing/Cargo.toml` with `registry = "acme"` was never read, R7 4),
 * pyproject.toml.
 */
export function manifestPrivateSources(dir: string, ecosystem: string, options: ManifestSourceOptions = {}): PrivateIndexEntry[] {
  if (ecosystem === "crates.io") {
    const manifests: CargoManifestsRead = options.manifests ?? new Map();
    return inPassOf(manifests, () => cargoPrivateSources(dir, { ...options, manifests }));
  }
  // A manifest that is there and could not be read is said (unreadEntry), never "no private source".
  const unread: PrivateIndexEntry[] = [];
  const noteUnread = (file: string, reason: string) => {
    if (!unread.some((u) => u.file === file)) unread.push(unreadEntry(file, reason));
  };
  const textOf = (file: string): string => {
    const got = readRuleFile(file);
    if (got.state === "unreadable") noteUnread(file, got.reason);
    return got.state === "read" ? got.text : "";
  };
  // `path`: where local code is, relative to the manifest (`at`).
  const read = (file: string, text: string, parse: (content: string) => Array<{ name: string; registry: string; local?: true; path?: string }>): PrivateIndexEntry[] => {
    if (!text) return [];
    try {
      return parse(text).map((p) => ({
        name: p.name,
        version: null,
        registry: p.registry,
        file,
        ...(p.local ? { local: true as const } : {}),
        ...(p.local && p.path !== undefined ? { at: path.resolve(path.dirname(file), p.path) } : {}),
      }));
    } catch (error) {
      noteUnread(file, parseProblem(error));
      return [];
    }
  };
  if (ecosystem === "PyPI") {
    const file = path.join(dir, "pyproject.toml");
    // The project's own name (`[project].name`, `[tool.poetry].name`) is local code, as a Cargo
    // workspace's crates are (re-check 2026-11-24: asked about directly, it was sent to pypi.org).
    const ownProject = (text: string) => {
      const name = /^name\s*=\s*["']([^"']+)["']/m.exec(tomlTable(text, "project") ?? tomlTable(text, "tool.poetry") ?? "")?.[1];
      return name ? [{ name, registry: "this project's own package (pyproject.toml)", local: true as const, path: "." }] : [];
    };
    const text = textOf(file);
    const own = [...read(file, text, pyprojectManifestPrivate), ...read(file, text, ownProject)];
    const shared = options.within === undefined ? null : uvWorkspaceSources(dir, text, options.within, options.uvRoots ?? uvRootsRead());
    return [...own, ...(shared ? read(shared.file, "root", () => shared.sources) : []), ...unread];
  }
  return [];
}

/**
 * The most places beside the manifests one reading of a project watches for its workspaces' members (MemberHooks.watch):
 * the folders their patterns were matched in, the links on the way, the members that are not there yet. Each is one look
 * at the disk in every later call.
 */
export const MAX_MEMBER_PLACES_WATCHED = 1_024;
/** Those of each reading, by the manifests its calls share: a place is an input of the first call that met it. */
const watchedIn = new WeakMap<CargoManifestsRead, Set<string>>();

/**
 * manifestPrivateSources for a Cargo.toml, in the pass that is open. `alone`: not what is above it, for a damaged one on the way up,
 * whose reader goes to each of those itself: two that name each other as their root ended in a RangeError, and 18 nested ones gave
 * their entries 2^18 times (review of 2026-12-31, C5).
 */
function cargoPrivateSources(dir: string, options: ManifestSourceOptions & { manifests: CargoManifestsRead }, alone = false): PrivateIndexEntry[] {
  const found: PrivateIndexEntry[] = [];
  const unread = new Map<string, PrivateIndexEntry>();
  const noteUnread = (file: string, reason: string) => {
    if (!unread.has(file)) unread.set(file, unreadEntry(file, reason));
  };
  const given = (entries: readonly PrivateIndexEntry[]) => {
    if (entries.length === 0) return;
    if (options.given) {
      if (options.given.has(entries)) return;
      options.given.add(entries);
    }
    chargePass(ENTRY_STEPS * entries.length);
    pushAll(found, entries);
  };
  const root = path.join(dir, "Cargo.toml");
  // A member reached through a link is read, watched and kept where it really is: once, whatever roots lead to it (E3).
  const places = new Map<string, string>();
  const manifestOf = (file: string): CargoManifestRead => {
    const at = places.get(file) ?? file;
    let manifest = options.manifests.get(at);
    if (!manifest) {
      // Its signature first: a write that lands while it is read, and one that brings it back inside a bound, are changes.
      // (The manifest asked about is its caller's input already.) A member's too: edited while the server ran, it was not
      // read again, and the private crate it now named was sent (review C1 of 2026-12-27, F2; in 6.7.2 too).
      if (at !== root && options.inputs) recordSignature(options.inputs, at, passMemo(`cargo-signature\0${at}`, () => fileSignature(at, true)));
      manifest = passMemo(`cargo-manifest\0${at}`, () => new CargoManifestRead(file, at));
      options.manifests.set(at, manifest);
    }
    return manifest;
  };
  /** Dependencies `file` inherits (`x = { workspace = true }`) from a root that does not say where they come from. */
  const notKnown = (file: string, names: readonly string[], from: string) => given(names.map((name) => ({ name, version: null, registry: from, file, unknownSource: true as const })));
  /**
   * A workspace root that was not read whole, a Cargo.lock beside it. Cargo's rules for its members rest on what it says, so of
   * each member only the manifest's own words count, and what the lockfile takes from crates.io is crates.io's: 6.7.2's rule. Every
   * guess at the rest withheld public crates (an excluded crate's, an inherited one, every new one: four reviews of 2027-01-01).
   * (With no lockfile there nothing else says which crates are crates.io's: such a root is said, and its ecosystem withheld.)
   */
  const byLines = (holder: string): boolean =>
    passMemo(`cargo-by-lines\0${holder}`, () => {
      const { got, unknown } = manifestOf(path.join(holder, "Cargo.toml"));
      return unknown !== null && (got.state === "read" || (got.state === "unreadable" && got.bytes !== undefined)) && projectExists(path.join(holder, "Cargo.lock"));
    });
  /** Of the names a member inherits from such a root, those to withhold: that stand nowhere in what is left of its text, part of it being no text. */
  const lostIn = (holder: string, names: readonly string[]): readonly string[] => {
    const { got, text } = manifestOf(path.join(holder, "Cargo.toml"));
    if (got.state === "read" || names.length === 0) return [];
    const words = passMemo(`cargo-words\0${holder}`, () => new Set(text.split(/[^\w-]/)));
    return names.filter((name) => !words.has(name));
  };
  const notDefined = (file: string, { inherits }: CargoWorkspaceFacts, defines: ReadonlySet<string>, holder: string, shown: () => string) => {
    if (inherits.length === 0) return;
    chargePass(inherits.length);
    const missing = inherits.filter((name) => !defines.has(name));
    const names = byLines(holder) ? lostIn(holder, missing) : missing;
    if (names.length > 0) notKnown(file, names, `inherited (\`workspace = true\`) from ${shown()} whose \`[workspace.dependencies]\` does not define it (cargo stops there too: define it in the root, or write its version in this manifest, and ask again)`);
  };
  /** What the crate in `file` inherits from its own workspace's root, dev-dependencies left out: the root's entries of those names. `above`: that root, null when it is its own. */
  const inheritedBy = (file: string, { workspace, own }: CargoManifestRead, above: ReturnType<typeof cargoRootOf> | null): readonly PrivateIndexEntry[] => {
    const { takes } = workspace;
    if (takes.length === 0) return [];
    if (above !== null && above.unknown !== null) {
      notKnown(file, takes, `inherited from a workspace root (\`workspace = true\`) that was not read (${above.unknown})`);
      return [];
    }
    const holder = above?.root ?? null;
    const { shared } = holder === null ? own : manifestOf(path.join(holder.dir, "Cargo.toml")).own;
    notDefined(file, { ...workspace, inherits: takes }, holder === null ? workspace.defines : holder.defines, holder?.dir ?? path.dirname(file), () => (holder === null ? "this file," : `${holder.shown.replace(/,$/, "")},`));
    return passMemo(`cargo-inherited\0${places.get(file) ?? file}\0${options.within ?? ""}`, () => takes.flatMap((key) => shared.get(key) ?? []).map((p) => (options.within === undefined || isInside(p.file, options.within, path) ? p : { ...p, shown: ABOVE_PROJECT })));
  };
  // A crate folder added below a `vendor/*` pattern while the server ran was not noticed (the walk does not enter `vendor/`),
  // and the private crate it names was sent (review E2 of 2026-12-27; in 6.7.2 too).
  const watch = (file: string, signature: FileSignature) => {
    if (!options.inputs) return;
    let watched = watchedIn.get(options.manifests);
    if (!watched) watchedIn.set(options.manifests, (watched = new Set()));
    if (watched.size >= MAX_MEMBER_PLACES_WATCHED || watched.has(file)) return;
    watched.add(file);
    recordSignature(options.inputs, file, signature);
  };
  const from = (at: string) => (options.within !== undefined && isInside(at, options.within, path) ? options.within : at);
  try {
    const own = manifestOf(root);
    let members: string[] = [];
    let lists: MemberLists = { members: [], exclude: [] };
    const listed = (some: readonly string[]): string[] => {
      if (some.length === 0) return [];
      try {
        // (What is excluded is taken out below, once: with the whole list read again for each half, 1,500 pieces held the server 10 s.)
        return cargoWorkspaceManifests(dir, `[workspace]\nmembers = ${JSON.stringify(some)}\n`, from(dir), { places, watch });
      } catch (failed) {
        if (!(failed instanceof WorkspaceMembersNotRead) || failed.reason === PASS_SPENT) throw failed;
        const half = some.length >> 1;
        return half === 0 ? [] : [...listed(some.slice(0, half)), ...listed(some.slice(half))];
      }
    };
    if (options.taken === undefined) try {
      members = cargoWorkspaceManifests(dir, own.text, from(dir), { places, watch });
      lists = memberLists(own.text);
    } catch (error) {
      // Members that were not listed are manifests that were not read: said, never taken for "no member names a
      // private source" (it was: a reader that failed here left the members out, and their names public).
      noteUnread(root, error instanceof WorkspaceMembersNotRead ? error.reason : "names workspace members that could not be listed");
      // Those that can be listed are read all the same: the lockfile covers a member, and the walk does not come to one in
      // `vendor/`. With one piece of the list refused (`crates/a.`) the private crate of every other member was sent (reviews of
      // 2027-01-01, J1 and P1). Halved until the refused piece is alone; of a root that is not TOML, the pieces its lines show.
      given(own.own.entries);
      lists = isCargoToml(own.text) ? memberLists(own.text) : { members: cargoMembersByLines(own.text), exclude: [] };
      const out = memberExcluder(dir, lists);
      members = listed(lists.members).filter((file) => !out(path.dirname(file)));
    }
    // A pattern cargo takes nowhere in the workspace (`/crates/*`, `crates/***`) still says where its author keeps the crates, and the
    // lockfile holds them from before the slip: read by nobody, a private crate of one was sent (review of 2027-01-02).
    const strayed = listed(strayedMembers(lists.members));
    const left = strayed.length > 0 ? memberExcluder(dir, lists) : () => false;
    members = [...new Set([...members, ...strayed.filter((file) => !left(path.dirname(file)))])];
    const { workspace } = own;
    // And the crates they take from a folder, wherever it lies: one in a folder the walk does not enter (`vendor/m`) was
    // read by nobody, and the private crate it names was sent (a known limit until review E1's M2 of 2026-12-27; in 6.7.2
    // too). Inside the folder members are read in. Cargo makes a `path` dependency below the workspace's root that is not
    // excluded a member, and resolves a member's dev-dependencies; of any other crate it takes from a folder (a patch's too)
    // it takes no dev-dependency, and of that crate's own workspace only what the crate inherits (1.97, run offline). All taken
    // for the project's, a patched tokio's dev-dependencies tokio-util and tokio-stream were NOT CHECKED (review G4 of 2026-12-28).
    const files = options.taken === undefined ? [root, ...members] : [];
    const crates = options.taken === undefined ? [] : [root];
    /** Manifests cargo does not need for the project: of these only what the file itself says is private counts. */
    const beside: string[] = [];
    // (Of a member read alone, the reading of its root, below, gives what its root makes members.)
    let excluded: ((at: string) => boolean) | null = null;
    const isMember = (at: string): boolean => {
      if (!workspace.root || !isInside(at, dir, path)) return false;
      try {
        excluded ??= memberExcluder(dir, memberLists(own.text));
      } catch {
        excluded = () => false; // Not known: read as a member, whose every dependency counts.
      }
      return !excluded(at);
    };
    /** The manifest of the folder an entry gives, by where it really is; null when that is outside the folder that is read. */
    const manifestAt = (at: string): { file: string; real: string } | null => {
      if (!isInside(at, from(dir), path)) return null;
      const file = path.join(at, "Cargo.toml");
      const real = passMemo(`cargo-place\0${at}`, () => {
        chargePass(2 * LINK_STEPS);
        return whereFolderIs(at);
      });
      if (real !== null && real !== at) places.set(file, path.join(real, "Cargo.toml"));
      return { file, real: places.get(file) ?? file };
    };
    // Made for the first of them: most of 512 roots over the same 2,000 members take none.
    let read: Set<string> | null = null;
    const follow = (entry: PrivateIndexEntry, as: "member" | "crate" | "beside") => {
      if (!entry.local || entry.ownCrate || entry.at === undefined) return;
      const found = manifestAt(entry.at);
      if (found === null) return;
      if (as === "beside") {
        beside.push(found.file);
        return;
      }
      if (!broken && (as === "crate" || !isMember(entry.at))) {
        crates.push(found.file);
        return;
      }
      read ??= new Set(files.map((known) => places.get(known) ?? known));
      if (!read.has(found.real)) files.push(found.file);
      read.add(found.real);
    };
    const project = options.within ?? dir;
    let locked: ReadonlySet<string> | null = null;
    let lockAt: string | null = null;
    /**
     * What the project's own Cargo.lock takes from crates.io: the lock beside the workspace root, or beside the project where
     * there is none. Nothing where a manifest on the way to that root was not read: which lock cargo takes is not known.
     */
    const lockedNames = (): ReadonlySet<string> => {
      if (locked !== null) return locked;
      const holder = byLines(dir) || workspace.root ? null : cargoRootOf(dir, workspace.pointer, manifestOf);
      const unread = holder?.unread ?? [];
      if (holder !== null && (holder.refused || !unread.every((file) => byLines(path.dirname(file))))) return (locked = new Set());
      const at = unread.length > 0 ? path.dirname(unread[0]) : (holder?.root?.dir ?? dir);
      lockAt = at;
      const lock = path.join(at, "Cargo.lock");
      if (options.inputs && !options.inputs.has(lock)) options.inputs.set(lock, fileSignature(lock, true));
      return (locked = passMemo(`cargo-locked\0${at}`, () => cratesFromCratesIo([at])));
    };
    /**
     * Names that only a manifest cargo does not take says are private, or a crate's own `publish`: not one that the project's
     * Cargo.lock takes from crates.io, which is what cargo builds the project with. A locked public crate was left out of the
     * advisory lookup because a sibling of a patched crate is published elsewhere under its name (review I1 of 2026-12-28).
     * (For a configuration's crates readCargoFolders asks the lock, of every name.)
     */
    const givenUnlessLocked = (entries: readonly PrivateIndexEntry[]): void => {
      if (entries.length === 0 || options.taken !== undefined) return given(entries);
      const kept = entries.filter((entry) => !lockedNames().has(normName("crates.io", entry.name)));
      given(kept.length === entries.length ? entries : kept);
    };
    /** Whether the project's Cargo.lock holds the crate of a manifest as local code. */
    const lockHolds = ({ own: said }: CargoManifestRead): boolean => {
      const name = said.entries.find((entry) => entry.ownCrate)?.name;
      lockedNames();
      return name !== undefined && lockAt !== null && passMemo(`cargo-locals\0${lockAt}`, () => localCratesIn(lockAt!)).has(normName("crates.io", name));
    };
    /** The root that was not read whole: this one, or the one above a member that is read alone. */
    const above = options.taken === undefined && !workspace.root && !alone ? cargoRootOf(dir, workspace.pointer, manifestOf) : null;
    const broken = options.taken === undefined && (byLines(dir) || (above !== null && !above.refused && above.unread.length > 0 && above.unread.every((file) => byLines(path.dirname(file)))));
    /** Whether the lines of such a root exclude the folder of `file`. */
    const linesExclude = (file: string): boolean =>
      (byLines(dir) ? [root] : above!.unread).some((at) =>
        passMemo(`cargo-excluder\0${at}`, () => {
          const { text } = manifestOf(at);
          return memberExcluder(path.dirname(at), { members: cargoMembersByLines(text), exclude: cargoMembersByLines(text, "exclude") });
        })(path.dirname(file)),
      );
    const listedFiles = new Set(files);
    for (const file of files) {
      const manifest = manifestOf(file);
      // The workspace's own crates (the root package and every member) are local code too (R8). Before its folders are followed: a
      // manifest with more of them than one pass follows lost what it says itself (review of 2027-01-01, J2).
      // What a crate takes that such a root excludes, and the lockfile does not hold either, is not the project's: crates.io's stay so.
      // (One the lockfile does not hold yet, new or renamed, is: the private crate it takes was sent, review of 2027-01-01, R.)
      if (broken && !lockHolds(manifest) && linesExclude(file)) givenUnlessLocked(manifest.own.entries);
      else given(manifest.own.entries);
      if (listedFiles.has(file)) given(manifest.own.slipped);
      for (const entry of manifest.own.entries) follow(entry, manifest.own.patches.has(entry) ? "crate" : "member");
      if (manifest.own.unread !== null) noteUnread(file, manifest.own.unread);
      if (workspace.root) notDefined(file, manifest.workspace, workspace.defines, dir, () => (file === root ? "this file," : `${path.relative(path.dirname(file), root).replaceAll("\\", "/")},`));
    }
    /** Whether a configuration's crate lies in one of the project's own workspaces, which are read with their manifests. (Read here, a workspace's own manifests are met again and skipped.) */
    const isProjects = (holder: string) => options.taken !== undefined && options.roots?.has(holder) === true;
    /** The manifests of the workspace in `holder`, its root's first. */
    const listedOf = new Map<string, string[]>();
    const membersOf = (holder: string): string[] => {
      let listed = listedOf.get(holder);
      if (listed) return [];
      const file = path.join(holder, "Cargo.toml");
      listedOf.set(holder, (listed = [file]));
      try {
        pushAll(listed, cargoWorkspaceManifests(holder, manifestOf(file).text, from(holder), { places, watch }));
      } catch (error) {
        noteUnread(file, error instanceof WorkspaceMembersNotRead ? error.reason : "names workspace members that could not be listed");
      }
      return listed;
    };
    /** The own name of the crate in `file` where its workspace says that it is published elsewhere (`publish.workspace = true`). */
    const publishedBy = (file: string, manifest: CargoManifestRead, above: ReturnType<typeof cargoRootOf> | null): void => {
      const name = manifest.own.publishInherited ? manifest.own.entries.find((entry) => entry.ownCrate)?.name : undefined;
      if (name === undefined) return;
      const root = manifest.workspace.root ? manifest : above?.root ? manifestOf(path.join(above.root.dir, "Cargo.toml")) : null;
      const home = root?.own.publishShared ?? null;
      if (home !== null) givenUnlessLocked([{ ...publishedEntry(name, home, file), ...(isInside(file, project, path) ? {} : { shown: ABOVE_PROJECT }) }]);
      else if (above !== null && above.unknown !== null) notKnown(file, options.taken === undefined && lockedNames().has(normName("crates.io", name)) ? [] : [name], `published where its workspace's root says (\`publish.workspace = true\`), which was not read (${above.unknown})`);
    };
    // The crates that are no members, each once, and none that was read as a member.
    const done = crates.length > 0 ? new Set(files.map((known) => places.get(known) ?? known)) : null;
    for (const file of crates) {
      const at = places.get(file) ?? file;
      if (done!.has(at)) continue;
      done!.add(at);
      const manifest = manifestOf(file);
      given(manifest.own.taken);
      givenUnlessLocked(manifest.own.aside);
      if (manifest.own.unread !== null) noteUnread(file, manifest.own.unread);
      for (const entry of manifest.own.taken) follow(entry, "crate");
      if (options.taken === "nested") for (const entry of manifest.own.dev) follow(entry, "crate");
      const above = manifest.workspace.root ? null : cargoRootOf(path.dirname(file), manifest.workspace.pointer, manifestOf);
      const inherited = inheritedBy(file, manifest, above);
      given(inherited);
      for (const entry of inherited) follow(entry, "crate");
      for (const entry of manifest.own.entries) follow(entry, "beside");
      publishedBy(file, manifest, above);
      // The root was not read: neither are the names it makes private, nor its members (review 3 of 2026-12-28, Y6).
      for (const other of above?.unread ?? []) if (isInside(other, from(dir), path) && !isProjects(path.dirname(other))) beside.push(other);
      if (above?.refused) noteUnread(file, `is in a workspace whose root was not read (${above.unknown})`);
      const holder = manifest.workspace.root ? path.dirname(file) : (above?.root?.dir ?? null);
      if (holder !== null && !isProjects(holder)) for (const other of membersOf(holder)) beside.push(other);
    }
    // A name is private by a file's own words, and cargo not needing the crate does not make it public: the other members
    // of a taken crate's workspace, its dev-dependencies' folders, and what these name by a path. Their other names (a
    // `path` dependency, the crate's own, git on a public code host) are looked up (the lead's rule of 2026-12-28).
    for (const file of beside) {
      const at = places.get(file) ?? file;
      if (done!.has(at)) continue;
      done!.add(at);
      const manifest = manifestOf(file);
      const { own: said, text } = manifest;
      const outside = !isInside(file, project, path);
      givenUnlessLocked(outside ? said.named.map((p) => ({ ...p, shown: ABOVE_PROJECT })) : said.named);
      if (said.publishInherited) publishedBy(file, manifest, manifest.workspace.root ? null : cargoRootOf(path.dirname(file), manifest.workspace.pointer, manifestOf));
      if (said.unread !== null && !unread.has(file) && (said.unread !== NOT_PARSED || cargoTextNamesPrivate(text))) unread.set(file, outside ? { ...unreadEntry(file, reasonAs(said.unread, file, ABOVE_PROJECT)), shown: ABOVE_PROJECT } : unreadEntry(file, said.unread));
      for (const entry of said.entries) follow(entry, "beside");
    }
    if (above !== null && own.text) {
      // A member of a workspace whose root is elsewhere, with or without a Cargo.lock: the root's path, git and
      // private-registry crates (`{ workspace = true }` inherits them), the crates it patches and every member crate are
      // this project's own (review 2026-11-24: started in a member, an inherited path crate went to index.crates.io). The
      // root is the one cargo takes, however its table is written and whether or not a pattern of it names this member
      // (review RA of 2026-12-27, finding 3; in 6.7.2 too).
      const givenBy = (holder: string, damaged: boolean) => {
        const roots: CargoRootsRead = options.roots ?? new Map();
        let kept = roots.get(holder);
        if (!kept) {
          const entries = cargoPrivateSources(holder, options, damaged);
          // (A Cargo.lock beside it, as for a member that is listed: `byLines`.)
          kept = { entries: damaged || byLines(holder) ? entries.filter((p) => p.unread === undefined || p.file !== path.join(holder, "Cargo.toml")) : entries };
          roots.set(holder, kept);
        }
        const project = options.within ?? dir;
        const shown = kept.shown ?? kept.entries.map((p) => (isInside(p.file, project, path) ? p : { ...p, shown: ABOVE_PROJECT, ...(p.unread !== undefined ? { unread: reasonAs(p.unread, p.file, ABOVE_PROJECT) } : {}) }));
        // The same for every manifest of a reading, which all have one folder to be inside of.
        if (options.within !== undefined) kept.shown = shown;
        given(shown);
      };
      if (above.root) givenBy(above.root.dir, false);
      // One above that is not text (NULs): the names it still shows to be private are, and those of the members it lists
      // (2026-12-31; read for its own entries alone, a member crate's name was sent: the review after, B9). No other crate.
      for (const file of above.unread) {
        const { got } = manifestOf(file);
        if (got.state === "unreadable" && got.bytes !== undefined) givenBy(path.dirname(file), true);
      }
      if (above.unknown !== null) notKnown(root, broken ? above.unread.reduce<readonly string[]>((names, file) => lostIn(path.dirname(file), names), workspace.inherits) : workspace.inherits, `inherited from a workspace root (\`workspace = true\`) that was not read (${above.unknown})`);
      else if (above.root) {
        const { defines, shown } = above.root;
        notDefined(root, workspace, defines, above.root.dir, () => (shown.endsWith(",") ? shown : `${shown},`));
      }
    }
  } catch (error) {
    // Past what one reading may take (MAX_PASS_STEPS): what is left was not read, and that is said.
    if (!(error instanceof WorkspaceMembersNotRead)) throw error;
    noteUnread(root, error.reason);
  }
  return [...found, ...unread.values()];
}

/**
 * The name of a Cargo.toml's own crate, or null: `package.name`, else that of `[project]`, the old name of the table,
 * which cargo 1.97 reads where there is no `[package]`, in every spelling TOML has for them. Read line by line,
 * `package.name = "x"`, `package = { name = "x" }`, `[project]`, a `"""` string and an escape in the name gave no name,
 * and the crate's was sent when asked about (review E7 of 2026-12-27; in 6.7.2 too).
 */
export function cargoPackageName(paths: readonly TomlPath[]): string | null {
  for (const table of ["package", "project"]) {
    const value = paths.find(({ path: s }) => s.length === 2 && s[0] === table && s[1] === "name")?.value;
    // A `"""` string's lines are joined with a blank by the reader: a line that ends in `\` goes on without one.
    if (value !== undefined) return tomlStringValue(value.startsWith('"""') ? value.replace(/\\\s+/g, "") : value, true)?.trim() || null;
  }
  return null;
}

/**
 * Local packages a uv.lock or poetry.lock in `dir` names with their directory: uv `source = {
 * editable | directory | virtual | path = "<dir>" }`, Poetry `[package.source] type = "directory"`.
 * Each with `at`, so one inside the project is recognised as the project's own package (a uv
 * workspace member, the project itself). The readers already hold every local package as private;
 * a lockfile that cannot be read here only leaves them so.
 */
export function pythonLocalPackages(dir: string): PrivateIndexEntry[] {
  const out: PrivateIndexEntry[] = [];
  for (const lock of ["uv.lock", "poetry.lock"]) {
    const file = path.join(dir, lock);
    const got = readRuleFile(file);
    if (got.state !== "read") continue;
    let pkg: { name: string | null; version: string | null; dir: string | null; directory: boolean; url: string | null } | null = null;
    let table = "";
    const flush = () => {
      const at = pkg?.dir ?? (pkg?.directory ? pkg.url : null);
      if (pkg?.name && at !== null && at !== undefined) out.push({ name: pkg.name, version: pkg.version, registry: `local code (${at})`, file, local: true, at: path.resolve(dir, at) });
      pkg = null;
    };
    for (const raw of textLines(got.text)) {
      const line = raw.trim();
      if (line.startsWith("[")) {
        if (line === "[[package]]") {
          flush();
          pkg = { name: null, version: null, dir: null, directory: false, url: null };
        }
        table = line;
        continue;
      }
      if (!pkg) continue;
      const kv = /^([A-Za-z-]+)\s*=\s*(?!\s)(.*)$/.exec(line);
      if (!kv) continue;
      const str = /^"([^"]*)"/.exec(kv[2])?.[1] ?? null;
      if (table === "[[package]]") {
        if (kv[1] === "name") pkg.name = str;
        else if (kv[1] === "version") pkg.version = str;
        else if (kv[1] === "source") pkg.dir = /^\{\s*(?:editable|directory|virtual|path)\s*=\s*"([^"]*)"/.exec(kv[2])?.[1] ?? pkg.dir;
      } else if (table === "[package.source]") {
        if (kv[1] === "type") pkg.directory = str === "directory";
        else if (kv[1] === "url") pkg.url = str;
      }
    }
    flush();
  }
  return out;
}

/** Whether `dir` is `root` or below it. */
export function insideDir(root: string, dir: string): boolean {
  const rel = path.relative(path.resolve(root), path.resolve(dir));
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

const GO_MODULE = /^module\s+"?([^\s"]+)"?/m;

/** A go.work's `use` directories, and the modules its `replace` points at a directory (with that directory). */
function goWorkDirectives(content: string): { uses: string[]; replaced: Array<{ module: string; dir: string }> } {
  const uses: string[] = [];
  const replaced: Array<{ module: string; dir: string }> = [];
  const unquote = (s: string) => s.replace(/^["`]|["`]$/g, "");
  let block: "use" | "replace" | null = null;
  for (const raw of textLines(content)) {
    const line = withoutTail(raw, /\/\//g).trim();
    if (!line) continue;
    if (block && line === ")") {
      block = null;
      continue;
    }
    const opener = /^(use|replace)\s*\($/.exec(line);
    if (opener) {
      block = opener[1] as "use" | "replace";
      continue;
    }
    const single = /^(use|replace)\s+(?!\s)(.+)$/.exec(line);
    const kind = single ? single[1] : block;
    const rest = single ? single[2] : line;
    if (kind === "use") uses.push(unquote(rest.trim()));
    else if (kind === "replace") {
      const [left, right] = rest.split("=>").map((s) => s.trim().split(/\s+/).map(unquote));
      // `=> ./dir` (one word that is a path) is local code; `=> other/module v1.2.3` is not.
      if (left?.[0] && right?.length === 1 && /^(?:\.{1,2}(?:[\\/]|$)|[\\/]|[A-Za-z]:[\\/])/.test(right[0])) replaced.push({ module: left[0], dir: right[0] });
    }
  }
  return { uses, replaced };
}

/**
 * The modules of the go.work that governs `dir`: the first one from `dir` up to `root`, as the go
 * command looks for one (none with GOWORK=off). Each `use` directory inside `root` with the module
 * its go.mod names, and each module its `replace` points at a directory inside `root`. The go
 * command builds every one from the workspace whatever version a go.mod requires: local code, never
 * sent, and the project's own package. Nothing outside `root` is read. A go.work that is there and
 * cannot be read is said (unreadEntry).
 */
export function goWorkModules(dir: string, root: string, env: NodeJS.ProcessEnv = process.env): PrivateIndexEntry[] {
  if ((env.GOWORK ?? "").trim() === "off" || !insideDir(root, dir)) return [];
  let file: string | null = null;
  let got: ReturnType<typeof readRuleFile> = { state: "absent" };
  for (let d = path.resolve(dir); insideDir(root, d); d = path.dirname(d)) {
    got = readRuleFile(path.join(d, "go.work"));
    if (got.state !== "absent") {
      file = path.join(d, "go.work");
      break;
    }
    if (path.dirname(d) === d) break;
  }
  if (file === null) return [];
  if (got.state === "unreadable") return [unreadEntry(file, got.reason)];
  if (got.state !== "read") return [];
  const base = path.dirname(file);
  const out: PrivateIndexEntry[] = [];
  const add = (name: string, at: string) => out.push({ name, version: null, registry: "local code (a go.work workspace module)", file, local: true, at, workspace: true });
  const { uses, replaced } = goWorkDirectives(got.text);
  for (const use of uses) {
    const at = path.resolve(base, use);
    if (!insideDir(root, at)) continue;
    const mod = readRuleFile(path.join(at, "go.mod"));
    const module = mod.state === "read" ? GO_MODULE.exec(mod.text)?.[1] : undefined;
    if (module) add(module, at);
  }
  for (const { module, dir: target } of replaced) {
    const at = path.resolve(base, target);
    if (insideDir(root, at)) add(module, at);
  }
  return out;
}

/**
 * Why a group's lockfile shows a private DEFAULT registry, or null: every package it installs comes
 * from one host that is not public, and no rule that names packages (a scope mapped to that host, a
 * per-package index or registry in the manifest) explains it. Then the package manager fetched names
 * from there with no visible configuration (an Artifactory set in a CI environment, a deleted
 * `.npmrc`), and a name not installed yet would come from there too (pre-publish round 10, W4).
 * `entries`: the group's lockfile entries from a private source (mirrors already removed), and the
 * entry of any file of the group that could not be read (PrivateIndexEntry.unread), which alone is a reason;
 * `installed`: the names the lockfile installs; `explained(name)`: a name rule covers it.
 */
export function lockfileRegistryWide(
  ecosystem: string,
  entries: readonly PrivateIndexEntry[],
  installed: readonly string[],
  explained: (name: string) => boolean,
): string | null {
  // A lockfile or manifest of the group that is there and could not be read: what the group
  // installs from is not known, whatever the files that were read list.
  const unread = entries.find((p) => p.unread !== undefined);
  if (unread) return unreadRuleReason(entryFile(unread), unread.unread ?? "could not be read", ecosystem);
  // A registry location: git, a local path or file names one package, never a default registry.
  const registries = entries.filter((p) => !p.local && !p.wide && !/^(?:git\+|git:|ssh:)|\.git(?:[#?/]|$)/i.test(p.registry));
  const hostOfEntry = (p: PrivateIndexEntry) => hostOf(p.registry.replace(/^[a-z]+\+/i, ""));
  const hosts = new Set(registries.map(hostOfEntry));
  if (registries.length === 0 || hosts.size !== 1 || hosts.has(null)) return null;
  const local = new Set(entries.filter((p) => p.local).map((p) => normName(ecosystem, p.name)));
  const fromHost = new Set(registries.map((p) => normName(ecosystem, p.name)));
  const names = installed.filter((n) => !local.has(normName(ecosystem, n)));
  if (names.length === 0 || !names.every((n) => fromHost.has(normName(ecosystem, n)))) return null;
  if (names.every(explained)) return null;
  const host = [...hosts][0] as string;
  // Entries that name no source: the lock lists the host, and does not say that anything came from it.
  if (registries.some((p) => p.unsaid)) return `${entryFile(registries[0])} lists ${host} as a source, not the public registry, and does not say which of its sources a package came from, so a package not installed yet may come from there too; ${PUBLIC_MIRRORS_HINT}`;
  return `${entryFile(registries[0])} installs every ${ecosystem} package from ${host}, not the public registry, so a package not installed yet would come from there too; ${PUBLIC_MIRRORS_HINT}`;
}

/**
 * Why a lockfile or manifest entry from a private source is private. A registry or index location
 * (not git, not local code) names the FOURDA_PUBLIC_MIRRORS escape: a mirror of the public registry
 * declared there is checked again, and the answer never said so (pre-publish round 10, W4).
 */
export function lockEntryReason(entry: PrivateIndexEntry): string {
  if (entry.unknownSource) return `${entryFile(entry)}: ${entry.name} is ${entry.registry}, so where it comes from is not known and it was not looked up`;
  // An `npm:<x>` npm and Yarn read differently: neither reading was looked up (it may be a registry release).
  if (entry.registry.startsWith(AMBIGUOUS_SPEC_START)) return `${entryFile(entry)} declares it with ${entry.registry}`;
  // A crate folder of the repository says that the name is its own, and nothing of what cargo installs: it takes a crate
  // from a folder only where a manifest says `path` (review E5 of 2026-12-27: cargo 1.97 took the registry's in four layouts of four).
  if (entry.ownCrate) return `${entryFile(entry)}: ${OWN_CRATE_MARK}, which is ${NOT_REGISTRY_MARK}, so the name was not sent; cargo may still take one from crates.io where a manifest requires it without a \`path\`, and a Cargo.lock that holds the crate says which it is`;
  if (entry.registry === UNUSED_PATCH) return `${entryFile(entry)} records ${entry.registry} for it (\`[[patch.unused]]\`), the project's own copy of the crate and ${NOT_REGISTRY_MARK}, so it was not looked up`;
  if (entry.published) return `${entryFile(entry)} publishes it to ${entry.registry}, not the public registry`;
  // Local code, a workspace member, git or an alias key: not a private package, and not looked up.
  if (entry.local || /^(?:git\b|git\+|git:|ssh:)|\.git(?:[#?/@]|$)/i.test(entry.registry)) return `${entryFile(entry)} installs it from ${entry.registry}: ${NOT_REGISTRY_MARK}, so it was not looked up`;
  const base = entry.unsaid
    ? `${entryFile(entry)} does not say which index it came from, and one of the sources it lists is ${entry.registry}, not the public registry, so it may have come from there`
    : `${entryFile(entry)} installs it from ${entry.registry}, not the public registry`;
  const registry = !entry.local && hostOf(entry.registry.replace(/^[a-z]+\+/i, "")) !== null && !/^(?:git\+|git:|ssh:)|\.git(?:[#?/]|$)/i.test(entry.registry);
  if (!registry) return base;
  return entry.unsaid ? `${base}; ${PUBLIC_MIRRORS_HINT}; ${PIPFILE_INDEX_REMEDY}` : `${base}; ${PUBLIC_MIRRORS_HINT}`;
}

/** The variable pipenv takes an index from in place of pypi.org, as the `wide` setting of a Pipfile.lock's entries. */
export const PIPENV_MIRROR = "PIPENV_PYPI_MIRROR";

/** The `setting` of the option that stands for a source a Pipfile.lock lists, where no Pipfile is beside the lock. */
export const PIPFILE_LOCK_SOURCE = "a source the lock lists";

/**
 * The reason for a requirements file's `--index-url`, extra index or find-links location that is not
 * public. The FOURDA_PUBLIC_MIRRORS escape is named only for a location with a host to name. Two
 * reasons are for an index nobody read, and say what has it read instead: `indexUnknown` (an include
 * of the file that was not read; that reason is whole), and a value that is no URL (`--index-url
 * ${ZQ_INDEX}`, which this server does not expand). Until 2026-12-20 both ended "set
 * FOURDA_PUBLIC_MIRRORS to its host", which no host could follow.
 */
export function requirementsWideReason(file: string, setting: string, registry: string, indexUnknown?: string): string {
  if (indexUnknown) return indexUnknown;
  if (setting === PIPFILE_LOCK_SOURCE) return `${file} lists ${registry} as a source, and no Pipfile is beside it to say which packages come from there: pipenv ${MAY_INSTALL_FROM} there, not pypi.org${hostOf(registry) ? `; ${PUBLIC_MIRRORS_HINT}` : ""}`;
  if (setting === PIPENV_MIRROR) return `${file}: pipenv installs from ${registry} in place of pypi.org (${PIPENV_MIRROR}, read from this server's environment)${hostOf(registry) ? `; ${PUBLIC_MIRRORS_HINT}` : ""}`;
  if (indexNotReadLabel(registry)) return `${file} sets ${setting} to a value that is not a URL this server can read, so the index pip installs any package of it from is not known: write that index's URL there in its place`;
  const base = `${file} sets ${setting} ${registry}: pip may install any package of it from there, not pypi.org`;
  // A location with no host (a local `--find-links` folder, `file:///...`) has none to declare a mirror.
  return hostOf(registry.replace(/^[a-z]+\+/i, "")) ? `${base}; ${PUBLIC_MIRRORS_HINT}` : base;
}

/** Whether a requirements location, as sourceLabel shows it, is a value that is no URL: an index nobody can read. */
export function indexNotReadLabel(registry: string): boolean {
  return registry.endsWith(UNREADABLE_URL);
}

/**
 * Why no name of `ecosystem` under a rule file that is there and could not be read is treated as
 * public: the file may map any of them to a private registry, index or source, and what it says is
 * not known. `reason` completes "<file> <reason>" (readRuleFile).
 */
export function unreadRuleReason(file: string, reason: string, ecosystem: string): string {
  return `${file} ${reason}${UNREAD_RULE_TAIL}${ecosystem} package here, so none is treated as public`;
}
const UNREAD_RULE_TAIL = ": it may name a private registry or source for any ";

/**
 * What an unreadRuleReason sentence about `file` says was wrong with it ("has a `members` pattern cargo itself stops
 * at ..."), for an answer that says a file could not be read and must not call the package private; null when `why`
 * is no such sentence.
 */
export function unreadRuleDetail(why: string, file: string): string | null {
  const end = why.indexOf(UNREAD_RULE_TAIL);
  return why.startsWith(`${file} `) && end > file.length ? why.slice(file.length + 1, end) : null;
}

/**
 * What a scan says about the dependencies it did not send: those withheld only because a lockfile
 * or manifest could not be read are said as that (the file is unreadable, where they come from is
 * not known), never called private; the rest as privateLine says them.
 */
export function withheldLine(excluded: { count: number; dependencies: ReadonlyArray<{ name: string; unreadable_file?: string }>; unreadable?: { count: number; names: string[]; files: string[] } }): string {
  const unread = excluded.unreadable;
  if (!unread || unread.count <= 0) return privateLine(excluded.count, excluded.dependencies.map((d) => d.name));
  const n = unread.count;
  const one = n === 1;
  const files = `${unread.files.slice(0, 3).join(", ")}${unread.files.length > 3 ? ", ..." : ""}`;
  const kind = unread.files.every((f) => LOCKFILE_NAME.test(f)) ? "lockfile" : "file";
  const plural = unread.files.length > 1;
  const listed = `${unread.names.join(", ")}${n > unread.names.length ? ", ..." : ""}`;
  const line =
    `NOT CHECKED (unreadable ${kind}): ${files} could not be read, so where ${one ? "1 dependency" : `${n.toLocaleString("en-US")} dependencies`} (${listed}) ${one ? "is" : "are"} installed from is not known. ` +
    `${one ? "It was" : "They were"} withheld as possibly private, never sent to OSV.dev or a registry, so nothing is known about ${one ? "its" : "their"} advisories: this is not a clean result. ` +
    `Repair or regenerate the ${kind}${plural ? "s" : ""} (reinstall), then scan again. See coverage.unreadable_lockfiles.`;
  const rest = excluded.count - n;
  if (rest <= 0) return line;
  return `${line} ${privateLine(rest, excluded.dependencies.filter((d) => !d.unreadable_file).map((d) => d.name))}`;
}

/** "lockfile" for a lockfile's path, else "file" (a manifest or a rule file). */
export function unreadFileKind(file: string): "lockfile" | "file" {
  return LOCKFILE_NAME.test(file) ? "lockfile" : "file";
}

/** A lockfile's name at the end of a path (not a manifest's, such as package.json or Cargo.toml). */
const LOCKFILE_NAME = /(?:^|[\\/])(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|deno\.lock|Cargo\.lock|poetry\.lock|uv\.lock|pdm\.lock|Pipfile\.lock|go\.sum|Gemfile\.lock|gems\.locked|composer\.lock)$/;

/** The sentence a private item or coverage line says. */
export function privateLine(count: number, names: string[]): string {
  const listed = `${names.slice(0, 5).join(", ")}${names.length > 5 ? ", ..." : ""}`;
  return `NOT CHECKED (private): ${count.toLocaleString("en-US")} dependenc${count === 1 ? "y is" : "ies are"} private (${listed}) and ${count === 1 ? "was" : "were"} never sent to OSV.dev or a registry, so nothing is known about ${count === 1 ? "its" : "their"} advisories: this is not a clean result for ${count === 1 ? "it" : "them"}. See coverage.private_dependency_list for why each is private.`;
}
