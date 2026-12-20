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

import { isPublicNpmRegistry } from "./private-hosts.js";

/** One tool's reading of a value: what it would use, or null when it could not (with the variables that were not set). */
export interface Reading {
  value: string | null;
  unset: string[];
}

/** How one tool expands the variables in a setting's value. */
export type RegistryReader = (raw: string, env: NodeJS.ProcessEnv) => Reading;

/** A variable name worth naming in an answer (a value such as `{X}` is no variable to set). */
const VARIABLE_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;

const read = (value: string, unset: string[]): Reading => ({ value: unset.length > 0 ? null : value, unset });

/** npm: `${NAME}`, and with `optional` (npm 11, Bun's .npmrc reader) `${NAME?}`. */
function npmFamily(raw: string, env: NodeJS.ProcessEnv, optional: boolean): Reading {
  const unset: string[] = [];
  const expr = optional ? /(?<!\\)(\\*)\$\{([^${}?]+)(\?)?\}/g : /(?<!\\)(\\*)\$\{([^${}]+)\}/g;
  const value = raw.replace(expr, (...m: string[]) => {
    const [orig, esc, name] = m;
    // The group count differs between the two patterns: only the optional one has a modifier.
    const modifier = optional ? m[3] : undefined;
    if (esc.length % 2) return orig.slice((esc.length + 1) / 2);
    const got = env[name];
    if (got === undefined && modifier !== "?") unset.push(name);
    return `${esc.slice(esc.length / 2)}${got ?? ""}`;
  });
  return read(value, unset);
}

/** npm 10 (the `?` modifier is part of the name). */
export const npm10Reading: RegistryReader = (raw, env) => npmFamily(raw, env, false);
/** npm 11. */
export const npm11Reading: RegistryReader = (raw, env) => npmFamily(raw, env, true);

/** pnpm: `${NAME}`, `${NAME-default}`, `${NAME:-default}`. */
export const pnpmReading: RegistryReader = (raw, env) => {
  const unset: string[] = [];
  const value = raw.replace(/(?<!\\)(\\*)\$\{([^${}]+)\}/g, (orig: string, esc: string, name: string) => {
    if (esc.length % 2) return orig.slice((esc.length + 1) / 2);
    const fallback = /([^:-]+)(:?)-(.+)/.exec(name);
    let got: string | undefined;
    if (!fallback) got = env[name];
    else {
      const set = env[fallback[1]];
      got = set === undefined || (!set && fallback[2]) ? fallback[3] : set;
    }
    if (got === undefined) unset.push(name);
    return `${esc.slice(esc.length / 2)}${got ?? ""}`;
  });
  return read(value, unset);
};

/** Bun, any registry URL: `$NAME` as the whole value. */
export const bunUrlReading: RegistryReader = (raw, env) => {
  if (!raw.startsWith("$")) return { value: raw, unset: [] };
  const name = raw.slice(1).replace(/^\/+|\/+$/g, "");
  const got = env[name];
  if (got !== undefined && got.length > 1) return { value: got, unset: [] };
  return { value: null, unset: VARIABLE_NAME.test(name) ? [name] : [] };
};

/** Bun reading an `.npmrc` line: its ini reader's `${NAME}` / `${NAME?}`, then the URL rule. */
export const bunNpmrcReading: RegistryReader = (raw, env) => {
  const ini = npmFamily(raw, env, true);
  return ini.value === null ? ini : bunUrlReading(ini.value, env);
};

/** Yarn 2+ from 2026-02: nested defaults and escapes (a port of replaceEnvVariables). */
export const yarnReading: RegistryReader = (input, env) => {
  let output = "";
  let current = 0;
  let depth = 0;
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
      const value = env[variable];
      depth++;
      if ((operator === "" && value !== undefined) || (operator === ":-" && value !== undefined && value !== "") || (operator === "-" && value !== undefined)) {
        output += value;
        current = skip();
      } else if (operator === "") return { value: null, unset: [variable] };
    } else if (match === "}") {
      if (depth === 0) output += match;
      else depth--;
    } else if (unknown) return { value: null, unset: [] };
  }
  if (depth > 0) return { value: null, unset: [] };
  return { value: output + input.slice(current), unset: [] };
};

/** Yarn 2+ before 2025-11 (4.5.3): one pattern, no nesting, no escapes. */
export const yarnLegacyReading: RegistryReader = (raw, env) => {
  const unset: string[] = [];
  const value = raw.replace(/\$\{([\w]+)(:)?(?:-([^}]*))?\}/g, (_orig: string, name: string, colon: string | undefined, fallback: string | undefined) => {
    const set = env[name];
    if (set) return set;
    if (set !== undefined && !colon) return set;
    if (fallback !== undefined) return fallback;
    unset.push(name);
    return "";
  });
  return read(value, unset);
};

/** A value no tool expands (pnpm-workspace.yaml, a lockfile). */
export const literalReading: RegistryReader = (raw) => ({ value: raw, unset: [] });

/** Who reads an `.npmrc` and the npm_config_* variables: npm 10 and 11, pnpm, Bun (Yarn 1 as npm 10). */
export const NPMRC_READERS: readonly RegistryReader[] = [npm10Reading, npm11Reading, pnpmReading, bunNpmrcReading];
/** Who reads a `.yarnrc.yml` and the YARN_* variables. */
export const YARNRC_READERS: readonly RegistryReader[] = [yarnReading, yarnLegacyReading];
/** Who reads a bunfig.toml. */
export const BUNFIG_READERS: readonly RegistryReader[] = [bunUrlReading];

/** An http(s) URL with a host, quotes around it dropped, or null. */
export function registryUrl(text: string): URL | null {
  try {
    const url = new URL(text.trim().replace(/^["']|["']$/g, ""));
    return (url.protocol === "http:" || url.protocol === "https:") && url.hostname !== "" ? url : null;
  } catch {
    return null;
  }
}

/** What a registry setting says, every reading of it taken together. */
export type RegistryJudgement =
  /** Every reading is a registry `servesPublic` accepts. */
  | { kind: "public" }
  /** A reading names a registry on another host: `url` as that reading has it. */
  | { kind: "private"; url: string }
  /** No reading names another host, and at least one names none: the variables it found unset. */
  | { kind: "unread"; unset: string[] };

/**
 * How a registry setting reads under `readers`. `servesPublic`: whether a readable URL serves only
 * the public registry (a public host; for a default registry, a declared mirror too).
 */
export function judgeRegistry(raw: string, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv, servesPublic: (url: string) => boolean = isPublicNpmRegistry): RegistryJudgement {
  const unset = new Set<string>();
  let unread = false;
  const value = raw.trim().replace(/^["']|["']$/g, "");
  for (const reader of readers) {
    const reading = reader(value, env);
    for (const name of reading.unset) unset.add(name);
    const text = reading.value === null ? null : reading.value.trim().replace(/^["']|["']$/g, "");
    if (text === null || registryUrl(text) === null) {
      unread = true;
      continue;
    }
    if (!servesPublic(text)) return { kind: "private", url: text };
  }
  return unread ? { kind: "unread", unset: [...unset].filter((n) => VARIABLE_NAME.test(n)) } : { kind: "public" };
}

/** Whether a scope's registry setting is public under every reading (an unreadable one is not). */
export const scopeRegistryPublic = (raw: string, readers: readonly RegistryReader[], env: NodeJS.ProcessEnv): boolean => judgeRegistry(raw, readers, env).kind === "public";

/**
 * The words for a registry setting that could not be read: completes "<file or variable>: ...".
 * Never the value itself (an unreadable value may hold a credential), only the variables found unset.
 */
export function unreadRegistryWords(unset: readonly string[]): string {
  const names = unset.slice(0, 3).join(", ");
  const vars = unset.length === 0 ? "" : `, and ${names}${unset.length > 3 ? ", ..." : ""} ${unset.length === 1 ? "is" : "are"} not set in the environment this server was started in`;
  return `its registry setting could not be read as a URL${vars}; write the URL plainly, or start this server with the same environment the install runs in`;
}
