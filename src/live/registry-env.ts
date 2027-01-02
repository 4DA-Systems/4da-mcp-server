// SPDX-License-Identifier: Apache-2.0
/**
 * Environment variables in an npm registry setting, read as each package manager that reads the
 * file expands them (audit 2026-12-20, L1).
 *
 * `registry=${NPM_REGISTRY}` in an `.npmrc` (the project's or the user's), `npmRegistryServer:
 * "${NPM_REGISTRY}"` in a `.yarnrc.yml` and `registry = "$NPM_REGISTRY"` in a bunfig.toml were
 * dropped, because no host could be read from the text, and the project was read as installing from
 * the public registry: every npm name it installs or was asked about went to api.osv.dev,
 * registry.npmjs.org, api.npmjs.org and (ecosystem_pulse) hn.algolia.com, 8 requests in the
 * reproduction against 0 with the same URL written out.
 *
 * Now a value is expanded from the environment this server was started in, once for each tool that
 * reads the file, and judged (judgeRegistry): public only when every reading is a public registry
 * URL; a reading on another host makes the setting that host; otherwise (a variable that is not set
 * here, a value that is no http(s) URL with a host) it could not be read, and the caller fails
 * closed. The environment the install runs in need not be this server's, so a variable that is not
 * set here never reads as "no registry".
 *
 * The rules, as each tool's source has them:
 * - npm (@npmcli/config lib/env-replace.js): `${NAME}`; npm 11 also `${NAME?}`, empty when unset (npm
 *   10.9.2 reads `NAME?` as the name); an unset variable is left as written; a backslash escapes.
 * - pnpm (@pnpm/config.env-replace): `${NAME}`, `${NAME-default}`, `${NAME:-default}`; an unset
 *   variable with no default is an error. pnpm-workspace.yaml is not expanded (pnpm.io/settings).
 * - Yarn 1 reads `.npmrc` with `${NAME}` only, an unset one an error: npm's reading covers it.
 * - Bun's `.npmrc` reader (src/ini): `${NAME}` and `${NAME?}` as npm 11; the registry URL then as below.
 * - Bun, any registry URL (src/install/npm.rs, Scope::build): a URL that starts with `$` is the variable
 *   the rest names (slashes around it trimmed) when that is set to more than one character, else it
 *   stays as written. Nothing else in a bunfig.toml value is expanded.
 * - Yarn 2+ (@yarnpkg/core miscUtils.replaceEnvVariables): `${NAME}`, `${NAME:-default}`,
 *   `${NAME-default}`, a name `[a-zA-Z]\w*`; an unset variable with no default, or any other `${`, is
 *   an error. Releases from 2026-02 nest defaults and read `\$`, `\}` and `\\` as escapes; earlier
 *   ones (4.5.3) use one pattern with no escapes. Both are read.
 */

import { EnvExpanded, shownVariables, writtenLabel, type Located } from "./env-text.js";
import { hasScheme, isPublicNpmRegistry, sourceLabel } from "./private-hosts.js";

/** One tool's reading of a value: what it would use, or null when it could not (with the variables that were not set). */
export interface Reading {
  value: string | null;
  unset: string[];
  /**
   * The variables whose value it took from the environment: the reading then holds text from there, and
   * nothing of it is ever shown (env-text.ts; audit 2026-12-22, S4: the host is where a file put the variable).
   */
  used?: string[];
}

/** How one tool expands the variables in a setting's value. */
export type RegistryReader = (raw: string, env: NodeJS.ProcessEnv) => Reading;

/** A variable name worth naming in an answer (a value such as `{X}` is no variable to set). */
const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const read = (value: string, unset: string[], used: string[] = []): Reading => ({ value: unset.length > 0 ? null : value, unset, ...(used.length > 0 ? { used } : {}) });

/** npm: `${NAME}`, and with `optional` (npm 11, Bun's .npmrc reader) `${NAME?}`. */
function npmFamily(raw: string, env: NodeJS.ProcessEnv, optional: boolean): Reading {
  // No `${`: nothing to expand (and no escape of one); read as it is, with no pattern run over it.
  if (!raw.includes("${")) return { value: raw, unset: [] };
  const unset: string[] = [];
  const used: string[] = [];
  const expr = optional ? /(?<!\\)(\\*)\$\{([^${}?]+)(\?)?\}/g : /(?<!\\)(\\*)\$\{([^${}]+)\}/g;
  const value = raw.replace(expr, (...m: string[]) => {
    const [orig, esc, name] = m;
    // The group count differs between the two patterns: only the optional one has a modifier.
    const modifier = optional ? m[3] : undefined;
    if (esc.length % 2) return orig.slice((esc.length + 1) / 2);
    const got = envValue(env, name);
    if (got === undefined && modifier !== "?") unset.push(name);
    if (got !== undefined) used.push(name);
    return `${esc.slice(esc.length / 2)}${got ?? ""}`;
  });
  return read(value, unset, used);
}

/** npm 10 (the `?` modifier is part of the name). */
export const npm10Reading: RegistryReader = (raw, env) => npmFamily(raw, env, false);
/** npm 11. */
export const npm11Reading: RegistryReader = (raw, env) => npmFamily(raw, env, true);

/**
 * pnpm's `/([^:-]+)(:?)-(.+)/.exec(name)` (`NAME-default`, `NAME:-default`), by position: the regular
 * expression restarted at every character of a long name with no `-` in it, quadratic in its length.
 */
function pnpmFallback(name: string): [string, string, string, string] | null {
  let start = 0;
  for (let i = 0; i < name.length; i++) {
    const c = name[i];
    if (c !== ":" && c !== "-") continue;
    if (i > start) {
      if (c === "-" && i + 1 < name.length) return [name.slice(start), name.slice(start, i), "", name.slice(i + 1)];
      if (c === ":" && name[i + 1] === "-" && i + 2 < name.length) return [name.slice(start), name.slice(start, i), ":", name.slice(i + 2)];
    }
    start = i + 1;
  }
  return null;
}

/** pnpm: `${NAME}`, `${NAME-default}`, `${NAME:-default}`. */
export const pnpmReading: RegistryReader = (raw, env) => {
  const unset: string[] = [];
  const used: string[] = [];
  const value = raw.replace(/(?<!\\)(\\*)\$\{([^${}]+)\}/g, (orig: string, esc: string, name: string) => {
    if (esc.length % 2) return orig.slice((esc.length + 1) / 2);
    const fallback = pnpmFallback(name);
    let got: string | undefined;
    if (!fallback) {
      got = envValue(env, name);
      if (got !== undefined) used.push(name);
    } else {
      const set = envValue(env, fallback[1]);
      const takesDefault = set === undefined || (!set && fallback[2]);
      got = takesDefault ? fallback[3] : set;
      if (!takesDefault) used.push(fallback[1]);
    }
    if (got === undefined) unset.push(name);
    return `${esc.slice(esc.length / 2)}${got ?? ""}`;
  });
  return read(value, unset, used);
};

/** Bun, any registry URL: `$NAME` as the whole value. */
export const bunUrlReading: RegistryReader = (raw, env) => {
  if (!raw.startsWith("$")) return { value: raw, unset: [] };
  // The slashes around the name taken off by position (`/\/+$/` was quadratic in a run of them that does not end the value).
  let from = 1;
  let to = raw.length;
  while (from < to && raw[from] === "/") from++;
  while (to > from && raw[to - 1] === "/") to--;
  const name = raw.slice(from, to);
  const got = envValue(env, name);
  if (got !== undefined && got.length > 1) return { value: got, unset: [], used: [name] };
  return { value: null, unset: VARIABLE_NAME.test(name) ? [name] : [] };
};

/** Bun reading an `.npmrc` line: its ini reader's `${NAME}` / `${NAME?}`, then the URL rule. */
export const bunNpmrcReading: RegistryReader = (raw, env) => {
  const ini = npmFamily(raw, env, true);
  if (ini.value === null) return ini;
  const url = bunUrlReading(ini.value, env);
  return { ...url, used: [...(ini.used ?? []), ...(url.used ?? [])] };
};

/** Yarn 2+ from 2026-02: nested defaults and escapes (a port of replaceEnvVariables). */
export const yarnReading: RegistryReader = (input, env) => {
  let output = "";
  let current = 0;
  let depth = 0;
  const used: string[] = [];
  const iterator = input.matchAll(/\\(?<escaped>[\\$}])|\$\{(?<variable>[a-zA-Z]\w*)(?<operator>:-|-|(?=\}))|(?<unknown>\$\{)|\}/g);
  // Past the default of a variable that was set: to the brace that closes it.
  const skip = (): number => {
    const limit = depth;
    for (const { 0: match, index, groups: { variable } = {} } of iterator) {
      if (variable) depth++;
      else if (match === "}" && --depth < limit) return index + match.length;
    }
    return input.length;
  };
  for (const { 0: match, index, groups: { escaped, variable, operator, unknown } = {} } of iterator) {
    output += input.slice(current, index);
    current = index + match.length;
    if (escaped) output += escaped;
    else if (variable) {
      const value = envValue(env, variable);
      depth++;
      if ((operator === "" && value !== undefined) || (operator === ":-" && value !== undefined && value !== "") || (operator === "-" && value !== undefined)) {
        output += value;
        used.push(variable);
        current = skip();
      } else if (operator === "") return { value: null, unset: [variable] };
    } else if (match === "}") {
      if (depth === 0) output += match;
      else depth--;
    } else if (unknown) return { value: null, unset: [] };
  }
  if (depth > 0) return { value: null, unset: [] };
  return { value: output + input.slice(current), unset: [], ...(used.length > 0 ? { used } : {}) };
};

/** Yarn 2+ before 2025-11 (4.5.3): one pattern, no nesting, no escapes. */
export const yarnLegacyReading: RegistryReader = (raw, env) => {
  const unset: string[] = [];
  const used: string[] = [];
  // `/\$\{([\w]+)(:)?(?:-([^}]*))?\}/g`, by position: the expression walked to the next `}` from every
  // `${NAME-` that had none, quadratic in a value with many of them (review 8, the MAJOR).
  const isWord = (c: string | undefined) => c !== undefined && /\w/.test(c);
  let out = "";
  let i = 0;
  for (let d = raw.indexOf("${", i); d >= 0; d = raw.indexOf("${", i)) {
    let j = d + 2;
    while (isWord(raw[j])) j++;
    const name = raw.slice(d + 2, j);
    let colon = false;
    let fallback: string | undefined;
    let close = -1;
    if (name) {
      if (raw[j] === ":" && (raw[j + 1] === "}" || raw[j + 1] === "-")) {
        colon = true;
        j++;
      }
      if (raw[j] === "}") close = j;
      else if (raw[j] === "-") {
        close = raw.indexOf("}", j + 1);
        // No `}` after this point: no later `${...}` can close either.
        if (close < 0) break;
        fallback = raw.slice(j + 1, close);
      }
    }
    if (close < 0) {
      out += raw.slice(i, d + 1);
      i = d + 1;
      continue;
    }
    out += raw.slice(i, d);
    const set = envValue(env, name);
    if (set || (set !== undefined && !colon)) {
      used.push(name);
      out += set ?? "";
    } else if (fallback !== undefined) out += fallback;
    else unset.push(name);
    i = close + 1;
  }
  return read(out + raw.slice(i), unset, used);
};

/** A value no tool expands (pnpm-workspace.yaml, a lockfile). */
export const literalReading: RegistryReader = (raw) => ({ value: raw, unset: [] });

/** Who reads an `.npmrc` and the npm_config_* variables: npm 10 and 11, pnpm, Bun (Yarn 1 as npm 10). */
export const NPMRC_READERS: readonly RegistryReader[] = [npm10Reading, npm11Reading, pnpmReading, bunNpmrcReading];
/** Who reads a `.yarnrc.yml` and the YARN_* variables. */
export const YARNRC_READERS: readonly RegistryReader[] = [yarnReading, yarnLegacyReading];
/** Who reads a bunfig.toml. */
export const BUNFIG_READERS: readonly RegistryReader[] = [bunUrlReading];

/**
 * A variable of `env` that a setting names, when it is set: a string, never a member every object has (`${constructor}`
 * read Object's constructor as a value set here: review 9). Read through `env[name]`, so the rules' environment
 * records the name as consulted (PrivatePackageRules: a change to it reads the rules again).
 */
function envValue(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const value: unknown = env[name];
  return typeof value === "string" ? value : undefined;
}

/** An http(s) URL with a host, quotes around it dropped, or null. */
export function registryUrl(text: string): URL | null {
  // No scheme: the URL constructor would throw, which is slow (private-hosts.ts hasScheme).
  if (!hasScheme(text)) return null;
  try {
    const url = new URL(text.trim().replace(/^["']|["']$/g, ""));
    return (url.protocol === "http:" || url.protocol === "https:") && url.hostname !== "" ? url : null;
  } catch {
    return null;
  }
}

/**
 * Whether a reading is a plain registry URL: http(s), a host of letters, digits, dots and dashes, an
 * optional port, then nothing a reader could take another way (no userinfo, backslash, `@`, whitespace
 * or control character). A reading that is not plain is never public (review 5, B11): Yarn 4.9.1 reads
 * the YAML escape `\x40` and npm 10.9.2 the ini escape `\;` so that registry.npmjs.org becomes the
 * userinfo of a private host, while a WHATWG parse of the text as written sees the public host.
 */
export function plainRegistryUrl(text: string): boolean {
  const m = /^https?:\/\/([A-Za-z0-9.-]+)(?::\d{1,5})?(?:[/?#][^\s\\@]*)?$/.exec(text);
  // A control character anywhere (C0, DEL, C1) is never plain.
  if (!m || [...text].some((c) => c.charCodeAt(0) < 0x20 || (c.charCodeAt(0) >= 0x7f && c.charCodeAt(0) <= 0x9f))) return false;
  const url = registryUrl(text);
  return url !== null && url.username === "" && url.password === "" && url.hostname === m[1].toLowerCase();
}

/** What a registry setting says, every reading of it taken together. */
export type RegistryJudgement =
  /** Every reading is a plain URL of a registry `servesPublic` accepts; `vars`: the variables read from this environment to get there. */
  | { kind: "public"; vars?: string[] }
  /**
   * A reading names a registry on another host: `location` is that reading. A string when nothing of it came
   * from this server's environment (it is the setting's own text); otherwise an EnvExpanded, which is for
   * deciding only and is shown as the setting was written (shownRegistry).
   */
  | { kind: "private"; location: Located }
  /** No reading names another host, and at least one names none or is no plain URL: the variables it found unset. */
  | { kind: "unread"; unset: string[] };

/** A variable as it may be named: `X` of `X?` (npm 11's optional form) or `X:-default` (pnpm's default), else nothing. */
const variableNamed = (name: string): string | null => /^[A-Za-z_][A-Za-z0-9_]*/.exec(name)?.[0] ?? null;

/**
 * How a registry setting reads under `readers`. `servesPublic`: whether a readable URL serves only
 * the public registry (a public host; for a default registry, a declared mirror too). A reading that is
 * no plain URL (plainRegistryUrl) is never public: on a host that is not public it is private, else unread.
 */
export function judgeRegistry(raw: string, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean = isPublicNpmRegistry): RegistryJudgement {
  const kept = judgedFor.get(env);
  if (!kept) return judgeRegistryNow(raw, readers, env, servesPublic);
  const how = `${readersKey(readers)}\0${idOf(servesPublic)}`;
  let byRaw = kept.get(how);
  if (!byRaw) kept.set(how, (byRaw = new Map()));
  const hit = byRaw.get(raw);
  if (hit) return hit;
  const judged = judgeRegistryNow(raw, readers, env, servesPublic);
  byRaw.set(raw, judged);
  return judged;
}

/**
 * judgeRegistry's answers, kept for one environment object only while it lives: the one environment of one rules read
 * (judgingWithin). A file of a megabyte of `registry=` lines judged every line again, each reading parsed as a URL
 * several times: 1,206 ms where 6.7.2 took 52 (review 9, F4). The answer depends on the value, the readers, what
 * serves the public registry and the environment's values, which do not change during one read; process.env, whose
 * values can, is never given one.
 */
const judgedFor = new WeakMap<object, Map<string, Map<string, RegistryJudgement>>>();

/** `env`, with judgeRegistry's answers kept for it from now on: for an environment object made for one read only. */
export function judgingWithin<T extends NodeJS.ProcessEnv>(env: T): T {
  if (env !== process.env) judgedFor.set(env, new Map());
  return env;
}

/** A number for each reader or predicate function, so a key does not depend on the array that holds it. */
const functionIds = new WeakMap<object, number>();
let nextFunctionId = 0;
function idOf(fn: object): number {
  let id = functionIds.get(fn);
  if (id === undefined) functionIds.set(fn, (id = ++nextFunctionId));
  return id;
}

/** The key of a list of readers, made once per list. */
const readerKeys = new WeakMap<readonly RegistryReader[], string>();
function readersKey(readers: readonly RegistryReader[]): string {
  let key = readerKeys.get(readers);
  if (key === undefined) readerKeys.set(readers, (key = readers.map(idOf).join(",")));
  return key;
}

function judgeRegistryNow(raw: string, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean): RegistryJudgement {
  const unset = new Set<string>();
  const vars = new Set<string>();
  let unread = false;
  const value = raw.trim().replace(/^["']|["']$/g, "");
  for (const reader of readers) {
    const reading = reader(value, env);
    for (const name of reading.unset) unset.add(name);
    const text = reading.value === null ? null : reading.value.trim().replace(/^["']|["']$/g, "");
    const url = text === null ? null : registryUrl(text);
    if (text === null || url === null) {
      unread = true;
      continue;
    }
    const used = [...new Set((reading.used ?? []).map(variableNamed).filter((n): n is string => n !== null))];
    if (!servesPublic(text)) return { kind: "private", location: used.length > 0 ? new EnvExpanded(text, value, used) : text };
    if (!plainRegistryUrl(text)) unread = true;
    for (const name of used) vars.add(name);
  }
  if (!unread) return vars.size > 0 ? { kind: "public", vars: [...vars] } : { kind: "public" };
  // `X?` (npm 10 reads the modifier as part of the name) and `X:-default` (npm reads it all as a name) name X.
  return { kind: "unread", unset: [...new Set([...unset].map(variableNamed).filter((n): n is string => n !== null))] };
}

/** A registry value as written, nothing in it expanded: credentials, query and fragment taken off (writtenLabel). */
export const writtenRegistryLabel = (raw: string): string => writtenLabel(raw);

/**
 * A private registry as an answer may show it. `origin`: where `raw` itself came from, a file or a variable.
 * - A variable's value (npm_config_registry, YARN_NPM_REGISTRY_SERVER...): the user's own setting, shown by
 *   its host, and `from` says the variable was read from this server's environment (review 5, the MAJOR).
 * - A file's value with no variable in it: as before (sourceLabel: no credentials, query or fragment).
 * - A file's value with variables in it (`https://npm.fury.io/${FURY_TOKEN}/acme/`, `${CORP_NPM}`,
 *   `https://${DB_PASSWORD}.x.example/`): the value as written and the variables' names, `written` set, and
 *   NO host. Until the audit of 2026-12-22 (S4) `from` ended "which puts it on <host>" and `host` held it: the
 *   file chooses where the variable stands, so with it in the host that printed the variable's value, in five
 *   tools' answers and in the check ledger (reason and registry_host).
 */
export function shownRegistry(raw: string, judged: { location: Located }, from: string, origin: "file" | "environment"): { url: string; from: string; host: string | null; written?: true } {
  const location = judged.location;
  if (origin === "environment") {
    // The setting IS a variable of the user's environment (rule 4 of S4): its host, as before.
    const host = registryUrl(typeof location === "string" ? location : location.revealForDecision())?.hostname.toLowerCase() ?? null;
    return { url: host ?? "a registry that could not be read", from: `${from}, read from this server's environment`, host };
  }
  if (typeof location === "string") return { url: sourceLabel(location), from, host: registryUrl(location)?.hostname.toLowerCase() ?? null };
  return { url: writtenRegistryLabel(raw), from: `${from}; ${shownVariables(location.used)} ${location.used.length === 1 ? "was" : "were"} read from this server's environment`, host: null, written: true };
}

/** Whether a scope's registry setting is public under every reading (an unreadable one is not). */
export const scopeRegistryPublic = (raw: string, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv): boolean => judgeRegistry(raw, readers, env).kind === "public";

/**
 * The words for a registry setting that could not be read: completes "<file or variable>: ...".
 * Never the value itself (an unreadable value may hold a credential), only the variables found unset.
 */
export function unreadRegistryWords(unset: readonly string[]): string {
  const vars = unset.length === 0 ? "" : `, and ${shownVariables(unset)} ${unset.length === 1 ? "is" : "are"} not set in the environment this server was started in`;
  return `its registry setting could not be read as a URL${vars}; write the URL plainly, or start this server with the same environment the install runs in`;
}
