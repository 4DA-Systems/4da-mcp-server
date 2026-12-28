// SPDX-License-Identifier: Apache-2.0
/**
 * The project's own release-age gate: a package-manager setting that refuses releases younger than
 * a minimum age (fix round a1201, lead finding L1).
 *
 * The plan and the scan named `pnpm update -r cross-spawn --depth Infinity` for a cross-spawn fix in
 * projects whose pnpm-workspace.yaml sets `minimumReleaseAge: 4320`: with the gate on, the command
 * exits 0 and leaves 7.0.6; with the gate at 0 it moves; an item `- "cross-spawn@7.1.2"` under
 * `minimumReleaseAgeExclude` lets that release through. Exactly when an advisory is new, its fix is
 * too young for the gate, and nothing said so.
 *
 * Measured with the real tools (fix round a1201, lane P2, `gates\` evidence, 2026-12-03), every tool
 * alike: an in-range refresh (`pnpm update`, `npm update`, `yarn up -R`, `uv lock --upgrade-package x`)
 * exits 0, changes nothing and prints nothing about the gate; a command that names the version
 * (`pnpm up`, `pnpm add`, `npm install x@v`, `yarn up x@v`, `yarn add`, `uv lock --upgrade-package
 * x==v`, `uv pip compile --upgrade-package "x==v"`) exits 1 and writes nothing; the install after an
 * override or resolution exits 1 and the entry `npm pkg set` wrote stays in package.json.
 *
 * This module reads the gate a command runs under (GATE_SPECS: only settings whose effect was
 * measured, each naming the tool versions it was measured with), works out whether every release
 * that would serve the command is younger than the gate, and says so in one sentence: what the
 * command does until the first of them clears, when that is, and the exact line that lets the
 * release through now. upgrade_planner (run_order steps and rows), vulnerability_scan (the
 * commands of its fix targets) and dependency_check (the version it judges) take it from here.
 *
 * Not read (the README says so): a gate set in the user's or global configuration, an environment
 * variable or a command-line flag; a tool's built-in default (pnpm 11 and later: 1440 minutes;
 * Yarn 4.15 and later: one day) when the project sets nothing; pnpm's `.npmrc` setting.
 */

import * as path from "node:path";
import { callMemo } from "../call-budget.js";
import { ensureRegistryClock } from "./clock-check.js";
import { CLOCK_TOLERANCE_MS, clockOffByDays, clockRemedyWords, clockSkewWords, clockSpanWords, daysOff, hostClockSkew, type HostClockSkew } from "./host-clock.js";
import { nameMatchesAny, pnpmYamlList } from "./js-manifests.js";
import { compareVersions } from "./version-compare.js";
import { isPreRelease } from "./semver-utils.js";
import { projectReadFileSync, projectStatSync } from "../project-fs.js";
import { pushTo } from "./push-to.js";
import { withoutTail } from "../text-runs.js";

/** The package managers whose gate this module reads. */
export type GateTool = "pnpm" | "npm" | "yarn" | "uv" | "bun";

/** One gate, as the project's own file sets it. */
export interface ReleaseAgeGate {
  tool: GateTool;
  /** The file that sets it, relative to the project root (forward slashes). */
  file: string;
  /** The setting as it reads in that file: `minimumReleaseAge: 4320`. */
  setting: string;
  /** A rolling minimum age in minutes, or null for an absolute cutoff. */
  minutes: number | null;
  /** An absolute cutoff (epoch ms): releases published after it are refused until the setting moves. */
  cutoff: number | null;
  /** The exceptions already written, as the tool reads them. */
  excludes: string[];
}

/**
 * What a gate does to one command that is meant to install a release younger than it. `held` is
 * null when the gate is set but the release's publish time could not be read: whether the command
 * installs it now is then NOT CHECKED, and `text` says so.
 */
export interface ReleaseAgeHold {
  held: true | null;
  package: string;
  version: string;
  /** When the registry says that release was published (ISO); null when not read. */
  published_at: string | null;
  /** When the first release that serves the command clears the gate (ISO); null for an absolute cutoff (it never does on its own) or when not read. */
  clears_at: string | null;
  /** The setting and the file it is in. */
  gate: string;
  /** The line that lets this release through now, and where it goes. */
  exception: string;
  /** All of the above as one sentence. */
  text: string;
  /**
   * Set when `held` is null because of this host's clock, not an unread publish time: the
   * registries' own answers say the clock is off (host-clock.ts), or a release that serves the
   * command is dated after it. A rolling gate is an age, and no age is judged from such a clock.
   */
  host_clock?: "ahead" | "behind" | "unverified";
  /** By at least this many days (one decimal). */
  host_clock_off_by_days?: number;
}

/** A release a command is meant to install, with the copy it moves from when it is a refresh. */
interface Wanted {
  name: string;
  version: string;
  /** Only that release serves the command (an exact spec); otherwise a later one on its line does too. */
  exact: boolean;
  /** The installed copy a refresh moves (null otherwise). */
  from: string | null;
}

type Form = "refresh" | "set" | "override" | "write";

/** What a command installs, read from the forms this server writes. */
interface CommandInstalls {
  tool: GateTool;
  form: Exclude<Form, "write">;
  releases: Wanted[];
}

interface GateSpec {
  ecosystem: "npm" | "PyPI";
  /** The settings files, in the order the tool prefers them within one directory. */
  files: string[];
  read(file: string, text: string): Omit<ReleaseAgeGate, "tool" | "file"> | null;
  excluded(excludes: string[], name: string, version: string): boolean;
  exception(file: string, excludes: string[], name: string, version: string): string;
  /** What each form does when every release that would serve it is younger than the gate (measured). */
  outcome: Record<Exclude<Form, "write">, string>;
  /** The tool versions the outcomes were measured with, and what older versions do. */
  measured: string;
}

/** A YAML scalar line `key: value` at the top level (no indentation), with an optional comment. */
function yamlScalar(text: string, key: string): string | null {
  const head = `${key}:`;
  for (const line of text.split(/\r?\n/)) {
    if (!line.startsWith(head)) continue;
    return withoutTail(line.slice(head.length), /\s#/g).trim().replace(/^'([^']*)'$|^"([^"]*)"$/, "$1$2");
  }
  return null;
}

/** `key=value` lines of an .npmrc (the last one wins), and `key[]=value` lists. */
function npmrc(text: string): { values: Map<string, string>; lists: Map<string, string[]> } {
  const values = new Map<string, string>();
  const lists = new Map<string, string[]>();
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#") || line.startsWith(";")) continue;
    const m = /^([A-Za-z0-9._-]+)(\[\])?\s*=\s*(?!\s)(.*)$/.exec(line);
    if (!m) continue;
    const value = m[3].trim().replace(/^"([^"]*)"$|^'([^']*)'$/, "$1$2");
    if (m[2]) pushTo(lists, m[1], value);
    else values.set(m[1], value);
  }
  return { values, lists };
}

/** The `key = value` lines of one TOML table (`""` for the top level, before any header). */
function tomlTable(text: string, table: string): Map<string, string> {
  const out = new Map<string, string>();
  let at = "";
  for (const raw of text.split(/\r?\n/)) {
    const line = withoutTail(raw, /\s#/g).trim();
    const head = /^\[([^\]]+)\]$/.exec(line);
    if (head) {
      at = head[1].trim();
      continue;
    }
    if (at !== table) continue;
    const m = /^([A-Za-z0-9_."-]+)\s*=\s*(?!\s)(.+)$/.exec(line);
    if (m) out.set(m[1].replace(/^"|"$/g, ""), m[2].trim());
  }
  return out;
}

const tomlString = (v: string | undefined) => (v === undefined ? null : (/^"([^"]*)"$|^'([^']*)'$/.exec(v)?.slice(1).find((x) => x !== undefined) ?? null));

/** A duration as Yarn and uv write one, in minutes; null when it is not one. */
function durationMinutes(raw: string, bareUnit: "minutes" | "seconds"): number | null {
  const s = raw.trim();
  if (/^\d+(?:\.\d+)?$/.test(s)) return bareUnit === "minutes" ? Number(s) : Number(s) / 60;
  const short = /^(\d+(?:\.\d+)?|\.\d+)\s*(ms|s|m|h|d|w)$/.exec(s);
  if (short) return Number(short[1]) * { ms: 1 / 60_000, s: 1 / 60, m: 1, h: 60, d: 1440, w: 10_080 }[short[2] as "ms"];
  const friendly = /^(\d+(?:\.\d+)?)\s*(seconds?|secs?|minutes?|mins?|hours?|hrs?|days?|weeks?)$/i.exec(s);
  if (friendly) {
    const unit = friendly[2].toLowerCase();
    const per = unit.startsWith("s") ? 1 / 60 : unit.startsWith("m") ? 1 : unit.startsWith("h") ? 60 : unit.startsWith("d") ? 1440 : 10_080;
    return Number(friendly[1]) * per;
  }
  const iso = /^P(?:(\d+)W)?(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?)?$/i.exec(s);
  if (iso && s.length > 1 && !/T$/i.test(s)) {
    const [, w, d, h, m, sec] = iso.map((x) => Number(x ?? 0));
    return w * 10_080 + d * 1440 + h * 60 + m + sec / 60;
  }
  return null;
}

/** An absolute date or timestamp (RFC 3339, or a bare date); null when it is not one. */
function absolute(raw: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}(?:[T ][0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)?$/.test(raw.trim())) return null;
  const t = Date.parse(raw.trim());
  return Number.isFinite(t) ? t : null;
}

/** An exclude entry `name`, a name pattern, or `name@1.2.3` / `name@1.2.3 || 1.2.4` (exact releases only). */
function excludedBy(excludes: string[], name: string, version: string, versionForm: boolean): boolean {
  for (const entry of excludes) {
    const at = entry.lastIndexOf("@");
    if (at > 0) {
      if (versionForm && entry.slice(0, at) === name && entry.slice(at + 1).split("||").map((v) => v.trim()).includes(version)) return true;
      continue;
    }
    if (nameMatchesAny([entry], name)) return true;
  }
  return false;
}

const REFUSED = "exits 1 and writes nothing";

const GATE_SPECS: Record<GateTool, GateSpec> = {
  pnpm: {
    ecosystem: "npm",
    files: ["pnpm-workspace.yaml"],
    read(_file, text) {
      const raw = yamlScalar(text, "minimumReleaseAge");
      if (raw === null || !/^\d{1,9}$/.test(raw) || Number(raw) <= 0) return null;
      return { setting: `minimumReleaseAge: ${raw}`, minutes: Number(raw), cutoff: null, excludes: pnpmYamlList(text, "minimumReleaseAgeExclude") };
    },
    excluded: (excludes, name, version) => excludedBy(excludes, name, version, true),
    exception(file, excludes, name, version) {
      const item = `- "${name}@${version}"`;
      const where = excludes.length > 0 ? `add the item \`${item}\` to the minimumReleaseAgeExclude list in ${file}` : `add \`minimumReleaseAgeExclude:\` with the item \`${item}\` under it to ${file}`;
      return `${where}, and keep it until the release clears: pnpm 11 and later check the lockfile against the gate on every install`;
    },
    outcome: { refresh: "exits 0 and changes nothing", set: `${REFUSED} (ERR_PNPM_NO_MATURE_MATCHING_VERSION)`, override: REFUSED },
    measured: "pnpm 10.34.6, 10.34.9, 11.29.0 and 12.26.0",
  },
  npm: {
    ecosystem: "npm",
    files: [".npmrc"],
    read(_file, text) {
      const { values, lists } = npmrc(text);
      const excludes = lists.get("min-release-age-exclude") ?? [];
      // npm: "If before and min-release-age are both set in the same source, before wins."
      const before = values.get("before");
      const cutoff = before ? absolute(before) : null;
      if (cutoff !== null) return { setting: `before=${before}`, minutes: null, cutoff, excludes };
      const days = values.get("min-release-age");
      if (!days || !/^\d+(?:\.\d+)?$/.test(days) || Number(days) <= 0) return null;
      return { setting: `min-release-age=${days}`, minutes: Number(days) * 1440, cutoff: null, excludes };
    },
    // npm's exclude matches the package name (or a glob); a name@version entry exempts nothing (measured).
    excluded: (excludes, name, version) => excludedBy(excludes, name, version, false),
    exception: (file, _excludes, name) => `add the line \`min-release-age-exclude[]=${name}\` to ${file} (npm 11.17 and later read it; it exempts every release of ${name}, npm has no exception for one release: remove the line once the release clears)`,
    outcome: { refresh: "exits 0 and changes nothing", set: `${REFUSED} (ETARGET)`, override: REFUSED },
    measured: "npm 11.10.0, 11.21.3 and 12.2.3; npm 10 ignores min-release-age",
  },
  yarn: {
    ecosystem: "npm",
    files: [".yarnrc.yml"],
    read(_file, text) {
      const raw = yamlScalar(text, "npmMinimalAgeGate");
      const minutes = raw === null ? null : durationMinutes(raw, "minutes");
      if (minutes === null || minutes <= 0) return null;
      return { setting: `npmMinimalAgeGate: ${raw}`, minutes, cutoff: null, excludes: pnpmYamlList(text, "npmPreapprovedPackages") };
    },
    excluded: (excludes, name, version) => excludedBy(excludes, name, version, true),
    exception(file, excludes, name, version) {
      const item = `- "${name}@${version}"`;
      return excludes.length > 0 ? `add the item \`${item}\` to the npmPreapprovedPackages list in ${file}` : `add \`npmPreapprovedPackages:\` with the item \`${item}\` under it to ${file}`;
    },
    outcome: { refresh: "exits 0 and changes nothing", set: `${REFUSED} (YN0016: quarantined)`, override: REFUSED },
    measured: "Yarn 4.19.0",
  },
  uv: {
    ecosystem: "PyPI",
    // uv.toml takes precedence over pyproject.toml in one directory.
    files: ["uv.toml", "pyproject.toml"],
    read(file, text) {
      const table = file.endsWith("uv.toml") ? "" : "tool.uv";
      const settings = tomlTable(text, table);
      const raw = tomlString(settings.get("exclude-newer"));
      if (!raw) return null;
      const packages = tomlTable(text, table === "" ? "exclude-newer-package" : "tool.uv.exclude-newer-package");
      const inline = settings.get("exclude-newer-package");
      if (inline?.startsWith("{")) for (const m of inline.matchAll(/(?<![A-Za-z0-9._-])([A-Za-z0-9._-]+)\s*=\s*(false|"[^"]*")/g)) packages.set(m[1], m[2]);
      // Exempted outright (`false`); a package given its own date is read as exempt too (its date is its own gate).
      const excludes = [...packages.keys()];
      const cutoff = absolute(raw);
      if (cutoff !== null) return { setting: `exclude-newer = "${raw}"`, minutes: null, cutoff, excludes };
      const minutes = durationMinutes(raw, "minutes");
      return minutes !== null && minutes > 0 ? { setting: `exclude-newer = "${raw}"`, minutes, cutoff: null, excludes } : null;
    },
    excluded: (excludes, name) => excludes.some((e) => e.toLowerCase().replace(/[-_.]+/g, "-") === name.toLowerCase().replace(/[-_.]+/g, "-")),
    exception(file, _excludes, name) {
      const where = file.endsWith("uv.toml") ? `in ${file}` : `under [tool.uv] in ${file}`;
      return `add \`${name} = false\` to exclude-newer-package ${where} (as \`exclude-newer-package = { ${name} = false }\` if there is none; uv has no exception for one release: it exempts every release of ${name}, so remove it once the release clears)`;
    },
    outcome: { refresh: "exits 0 and changes nothing", set: `${REFUSED} (no solution: filtered by exclude-newer)`, override: REFUSED },
    measured: "uv 0.13.12; uv before 0.9.17 ignores a duration (it warns and drops every [tool.uv] setting)",
  },
  bun: {
    ecosystem: "npm",
    files: ["bunfig.toml"],
    read(_file, text) {
      const install = tomlTable(text, "install");
      const raw = install.get("minimumReleaseAge");
      if (!raw) return null;
      const value = tomlString(raw) ?? raw;
      const minutes = durationMinutes(value, "seconds");
      if (minutes === null || minutes <= 0) return null;
      const list = install.get("minimumReleaseAgeExcludes") ?? "";
      const excludes = [...list.matchAll(/"([^"]+)"/g)].map((m) => m[1]);
      return { setting: `minimumReleaseAge = ${raw}`, minutes, cutoff: null, excludes };
    },
    excluded: (excludes, name, version) => excludedBy(excludes, name, version, true),
    exception: (file, _excludes, name, version) =>
      `add "${name}@${version}" to minimumReleaseAgeExcludes under [install] in ${file} (as \`minimumReleaseAgeExcludes = ["${name}@${version}"]\` if there is none; Bun before 1.4.4 needs the bare name "${name}", which exempts every release of it)`,
    outcome: { refresh: "exits 0 and changes nothing", set: REFUSED, override: REFUSED },
    measured: "Bun 1.4.5",
  },
};

/** The directory chain from `dir` up to `root`, nearest first (both absolute). */
function upTo(root: string, dir: string): string[] {
  const out: string[] = [];
  const top = path.resolve(root);
  let at = path.resolve(dir);
  for (let i = 0; i < 32; i++) {
    const r = path.relative(top, at);
    if (r.startsWith("..") || path.isAbsolute(r)) break;
    out.push(at);
    if (at === top) break;
    const up = path.dirname(at);
    if (up === at) break;
    at = up;
  }
  return out;
}

function readSmall(file: string): string | null {
  try {
    const stat = projectStatSync(file);
    if (!stat.isFile() || stat.size > 1_000_000) return null;
    return projectReadFileSync(file, "utf8");
  } catch {
    return null;
  }
}

/**
 * The gate `tool` runs under in `dir` (relative to `root`, or absolute): the nearest settings file
 * at or above it inside the project that sets one; null when none does.
 */
export function readReleaseAgeGate(root: string, dir: string, tool: GateTool): ReleaseAgeGate | null {
  // Read once per tool call: every command of every step asks for the gate of the folder it runs in (audit 2026-12-27, D1's class).
  return callMemo(`release-age-gate:${tool}:${root}\0${dir}`, () => gateOnDisk(root, dir, tool));
}

function gateOnDisk(root: string, dir: string, tool: GateTool): ReleaseAgeGate | null {
  const spec = GATE_SPECS[tool];
  for (const d of upTo(root, path.resolve(root, dir))) {
    for (const name of spec.files) {
      const file = path.join(d, name);
      const text = readSmall(file);
      if (text === null) continue;
      const read = spec.read(name, text);
      if (read) return { tool, file: path.relative(path.resolve(root), file).replace(/\\/g, "/") || name, ...read };
    }
  }
  return null;
}

const SPEC = String.raw`"?((?:@[^/\s"@]+\/)?[^@\s"-][^@\s"]*)@([=^~]?)([^"\s]+)"?`;

/** A copy a refresh is meant to move, and the release it is meant to reach (a row's installed and target versions). */
export type RefreshTarget = { from: string; to: string };

/** Specs written into a version-setting command. */
function specsOf(text: string, name: (n: string) => string = (n) => n): Wanted[] {
  return [...text.matchAll(new RegExp(SPEC, "g"))].map((m) => ({ name: name(m[1]), version: m[3], exact: m[2] === "" || m[2] === "=", from: null }));
}

/**
 * The releases a command this server writes is meant to install, for a tool whose gate is read
 * here; null for any other command. `targetsOf(name)`: the copies a refresh of `name` is meant to
 * move and the release each is meant to reach (empty when not known).
 */
export function commandInstalls(run: string, targetsOf: (name: string) => RefreshTarget[]): CommandInstalls | null {
  const refreshOf = (tool: GateTool, names: string): CommandInstalls | null => {
    const releases = names.split(" ").flatMap((name) => targetsOf(name).map((t) => ({ name, version: t.to, exact: false, from: t.from })));
    return releases.length > 0 ? { tool, form: "refresh", releases } : null;
  };
  // Several names: a workspace member's own dependency named beside the copy (lane P1, fix-paths.ts pnpmMemberOwners).
  let m = /^pnpm update (?:-r )?((?:(?!--)\S+)(?: (?!--)\S+)*)(?: --depth Infinity)?(?: --no-save)?$/.exec(run);
  if (m) return refreshOf("pnpm", m[1]);
  m = /^npm update (\S+)$/.exec(run);
  if (m) return refreshOf("npm", m[1]);
  m = /^yarn up -R (\S+)$/.exec(run);
  if (m) return refreshOf("yarn", m[1]);
  m = /^(pnpm (?:up|add(?: -D| -O)?)|npm install|yarn (?:up|add|workspace \S+ add)) (.+)$/.exec(run);
  if (m) {
    const tool: GateTool = m[1].startsWith("pnpm") ? "pnpm" : m[1].startsWith("npm") ? "npm" : "yarn";
    const exactFlag = / --save-exact\b/.test(m[2]);
    const releases = specsOf(m[2].replace(/ --save-exact| --dev| --optional/g, "")).map((w) => (exactFlag ? { ...w, exact: true } : w));
    return releases.length > 0 ? { tool, form: "set", releases } : null;
  }
  // An override or resolution: the install after it is refused.
  m = /^npm pkg set "(overrides|pnpm\.overrides|resolutions)\.(?:[^"=]+\.)?((?:@[^/".=]+\/)?[^".=]+)=([=]?)([0-9][^"]*)"$/.exec(run);
  if (m) {
    const tool: GateTool = m[1] === "pnpm.overrides" ? "pnpm" : m[1] === "resolutions" ? "yarn" : "npm";
    return { tool, form: "override", releases: [{ name: m[2], version: m[4], exact: true, from: null }] };
  }
  if (run.startsWith("uv lock ")) {
    const pinned = [...run.matchAll(/--upgrade-package ([A-Za-z0-9._-]+)==(\S+)/g)].map((x) => ({ name: x[1], version: x[2], exact: true, from: null }));
    if (pinned.length > 0) return { tool: "uv", form: "set", releases: pinned };
    const plain = [...run.matchAll(/--upgrade-package ([A-Za-z0-9._-]+)(?=\s|$)/g)].map((x) => x[1]);
    const releases = plain.flatMap((name) => targetsOf(name).map((t) => ({ name, version: t.to, exact: false, from: t.from })));
    return releases.length > 0 ? { tool: "uv", form: "refresh", releases } : null;
  }
  if (run.startsWith("uv pip compile ")) {
    const releases = [...run.matchAll(/--upgrade-package "([^"=]+)==([^"]+)"/g)].map((x) => ({ name: x[1], version: x[2], exact: true, from: null }));
    return releases.length > 0 ? { tool: "uv", form: "set", releases } : null;
  }
  return null;
}

/** Publish times per release (ISO, or null when the registry gives none). */
export type ReleaseTimes = Record<string, string | null>;

/** "4320 minutes, 3 days". */
function ageWords(minutes: number): string {
  const whole = Math.round(minutes);
  const unit = whole % 1440 === 0 ? `${whole / 1440} day${whole === 1440 ? "" : "s"}` : whole % 60 === 0 ? `${whole / 60} hour${whole === 60 ? "" : "s"}` : null;
  return unit ?? `${whole} minute${whole === 1 ? "" : "s"}`;
}

/** "2026-12-02 03:57 UTC". */
export function utcWords(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

/** MAJOR.MINOR.PATCH at the start, missing parts as 0 (PyPI writes `2.0`). */
function loose(v: string): [number, number, number] | null {
  const m = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(v);
  return m ? [Number(m[1]), Number(m[2] ?? 0), Number(m[3] ?? 0)] : null;
}

/** Whether two releases are on one line by caret rules (2.x; 0.4.x; 0.0.3 alone). */
function sameLine(a: string, b: string): boolean {
  const pa = loose(a);
  const pb = loose(b);
  if (!pa || !pb || pa[0] !== pb[0]) return false;
  if (pa[0] !== 0) return true;
  if (pa[1] !== pb[1]) return false;
  return pa[1] !== 0 || pa[2] === pb[2];
}

const released = (times: ReleaseTimes, v: string): number | null => {
  const at = times[v];
  const t = at ? Date.parse(at) : Number.NaN;
  return Number.isFinite(t) ? t : null;
};

/** The time a release published at `t` clears the gate; Infinity for a cutoff it is past (it never clears on its own). */
function clearsAt(gate: ReleaseAgeGate, t: number): number {
  if (gate.cutoff !== null) return t <= gate.cutoff ? Number.NEGATIVE_INFINITY : Number.POSITIVE_INFINITY;
  return t + (gate.minutes ?? 0) * 60_000;
}

/** What a held command does, per form (measured), and for a refresh where its copy stays. */
function doesWords(spec: GateSpec, form: Form, wanted: Wanted, top: string | undefined): string {
  if (form === "refresh" && wanted.from) {
    return top
      ? `this command ${spec.outcome.refresh.replace(" and changes nothing", "")} and moves ${wanted.name} ${wanted.from} at most to ${top}, which is not the fix`
      : `this command ${spec.outcome.refresh}: ${wanted.name} stays at ${wanted.from}`;
  }
  if (form === "override") return `the install after this step ${spec.outcome.override}, and the entry this step wrote stays in package.json (remove it as if_it_fails says)`;
  return `this command ${spec.outcome[form === "write" ? "set" : form]}`;
}

/**
 * The hold the gate puts on `wanted`: every published release that would serve the command (that
 * one, or for a range or refresh any later stable one on its line) is younger than the gate. Null
 * when it is not held, or when the release is already excepted. With `times` undefined (not read)
 * the hold is NOT CHECKED (`held: null`).
 *
 * A rolling gate (a minimum age) is judged against `now`, the host's clock. When that clock is
 * known to be off (`clock`: what the registries' answers say, host-clock.ts) or a release that
 * serves the command is dated after it, the hold is NOT CHECKED as well, with `host_clock` set:
 * on a host 10 days ahead a release 0.6 days old read as past a 3-day gate and nothing was said,
 * and on one behind, a release a year old was "held until" a time long past. An absolute cutoff
 * compares two dates and reads no clock: it is judged as before.
 */
export function releaseAgeHold(gate: ReleaseAgeGate, wanted: Wanted, form: Form, times: ReleaseTimes | undefined, now: number, clock: HostClockSkew | null = null): ReleaseAgeHold | null {
  const spec = GATE_SPECS[gate.tool];
  if (spec.excluded(gate.excludes, wanted.name, wanted.version)) return null;
  const where = `${gate.setting} in ${gate.file}`;
  const exception = spec.exception(gate.file, gate.excludes, wanted.name, wanted.version);
  const sets =
    gate.minutes !== null
      ? `${gate.file} sets ${gate.setting} (${ageWords(gate.minutes)}: ${gate.tool} installs no release younger than that)`
      : `${gate.file} sets ${gate.setting} (${gate.tool} installs no release published after ${utcWords(new Date(gate.cutoff!).toISOString())})`;
  const own = times ? released(times, wanted.version) : null;
  if (!times || own === null) {
    const what = form === "write" ? `an install of it fails` : form === "refresh" ? `the command leaves ${wanted.name} where it was` : `the command is refused`;
    const text = `${sets}, and when ${wanted.name} ${wanted.version} was published could not be read in this call, so whether ${gate.tool} installs it now is NOT CHECKED: if ${what}, the gate held it back, and to take it now, ${exception}.`;
    return { held: null, package: wanted.name, version: wanted.version, published_at: null, clears_at: null, gate: where, exception, text };
  }
  const versions = Object.keys(times);
  const eco = spec.ecosystem;
  const serving = wanted.exact ? [wanted.version] : versions.filter((v) => sameLine(v, wanted.version) && compareVersions(v, wanted.version, eco) >= 0 && (isPreRelease(wanted.version) || !isPreRelease(v)));
  if (gate.minutes !== null && serving.length > 0) {
    // The serving release dated furthest after this host's clock, when one is (beyond the tolerance).
    const ahead = serving.map((v) => ({ v, t: released(times, v) })).filter((x): x is { v: string; t: number } => x.t !== null && x.t - now > CLOCK_TOLERANCE_MS).sort((a, b) => b.t - a.t)[0];
    if (clock || ahead) {
      const nowWords = utcWords(new Date(now).toISOString());
      const dated = ahead ?? { v: wanted.version, t: own };
      const why = clock
        ? `but ${clockSkewWords(clock, nowWords)}`
        : `about ${clockSpanWords(dated.t - now)} after this host's clock (${nowWords}), so the host clock is behind by at least that, or the registry's date is wrong`;
      const what = form === "write" ? `an install of it fails` : form === "refresh" ? `the command leaves ${wanted.name} where it was` : `the command is refused`;
      const text =
        `${sets}, and ${wanted.name} ${dated.v} was published ${utcWords(new Date(dated.t).toISOString())}, ${why}: whether ${wanted.name} ${wanted.version} is younger than the gate is NOT CHECKED ` +
        `(${gate.tool} reads this host's clock too, and what it does under a wrong clock was not measured). ${clockRemedyWords(clock)}; if ${what} meanwhile, the gate held it back, and to take it now, ${exception}.`;
      const offBy = clock ? clock.ms : dated.t - now;
      return {
        held: null,
        package: wanted.name,
        version: wanted.version,
        published_at: new Date(own).toISOString(),
        clears_at: null,
        gate: where,
        exception,
        text,
        host_clock: clock ? clock.direction : "behind",
        ...(clock ? clockOffByDays(clock) : { host_clock_off_by_days: daysOff(offBy) }),
      };
    }
  }
  let first = Number.POSITIVE_INFINITY;
  for (const v of serving) {
    const t = released(times, v);
    if (t === null) return null;
    const c = clearsAt(gate, t);
    if (c <= now) return null;
    first = Math.min(first, c);
  }
  if (serving.length === 0) return null;
  const published = new Date(own).toISOString();
  const later = wanted.exact ? "" : " or any later release on its line";
  // A refresh moves a copy within its range: with the fix held back, only to an older release past the gate, if any.
  const older = wanted.from
    ? versions.filter((v) => sameLine(v, wanted.from!) && compareVersions(v, wanted.from!, eco) > 0 && compareVersions(v, wanted.version, eco) < 0 && !isPreRelease(v) && clearsAt(gate, released(times, v) ?? now) <= now)
    : [];
  const top = older.sort((a, b) => compareVersions(a, b, eco)).pop();
  const clears = Number.isFinite(first) ? new Date(first).toISOString() : null;
  const until = clears ? `until ${utcWords(clears)}` : `until ${gate.setting} is moved past ${utcWords(published)}`;
  const body =
    form === "write"
      ? `${gate.tool} will not install ${wanted.version} ${until.replace(/^until /, "before ")}, whatever the manifest says: an install that needs it exits 1`
      : `${until} ${doesWords(spec, form, wanted, top)}, since ${gate.tool} will not install ${wanted.version}${later} before then`;
  const text = `${sets}, and ${wanted.name} ${wanted.version} was published ${utcWords(published)}: ${body}. To take it now, ${exception}. Measured with ${spec.measured}.`;
  return { held: true, package: wanted.name, version: wanted.version, published_at: published, clears_at: clears, gate: where, exception, text };
}

/**
 * The hold one command runs into, if any: its tool's gate in its directory, and the first release
 * it is meant to install that the gate holds back (or whose publish time was not read).
 */
export function commandHold(
  root: string,
  dir: string,
  run: string,
  targetsOf: (name: string) => RefreshTarget[],
  timesOf: (name: string) => ReleaseTimes | undefined,
  now: number,
  /** What the registries' answers say of this host's clock, read after the publish times were (host-clock.ts). */
  clock: HostClockSkew | null = hostClockSkew(),
): ReleaseAgeHold | null {
  const installs = commandInstalls(run, targetsOf);
  if (!installs) return null;
  const gate = readReleaseAgeGate(root, dir, installs.tool);
  if (!gate) return null;
  let unknown: ReleaseAgeHold | null = null;
  for (const r of installs.releases) {
    const hold = releaseAgeHold(gate, r, installs.form, timesOf(r.name), now, clock);
    if (hold?.held) return hold;
    unknown ??= hold;
  }
  return unknown;
}

/** The packages whose publish times these commands need (a gate is set where they run), by ecosystem, to read before commandHold. */
export function packagesToTime(root: string, commands: Array<{ dir: string; run: string }>, targetsOf: (name: string) => RefreshTarget[]): Array<{ ecosystem: "npm" | "PyPI"; name: string }> {
  const out = new Map<string, { ecosystem: "npm" | "PyPI"; name: string }>();
  for (const c of commands) {
    const installs = commandInstalls(c.run, targetsOf);
    if (!installs || !readReleaseAgeGate(root, c.dir, installs.tool)) continue;
    const ecosystem = GATE_SPECS[installs.tool].ecosystem;
    for (const r of installs.releases) out.set(`${ecosystem}\0${r.name}`, { ecosystem, name: r.name });
  }
  return [...out.values()].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

/** A command field of a fix step (refreshCommands, upgradeCommands, a lever's commands), with the hold on it once read. */
export interface HoldCommand {
  dir: string;
  command: string;
  release_age?: ReleaseAgeHold;
}

/** The fix-step fields read here: a structural subset of the planner's row and the scan's verdict step. */
export interface HoldStep {
  package: string;
  ecosystem: string;
  currentVersion: string | null;
  targetVersion: string | null;
  reasons: string[];
  refreshCommands?: HoldCommand[];
  upgradeCommands?: HoldCommand[];
  parentUpgrades?: Array<{ levers: Array<{ commands?: HoldCommand[] }>; refreshCommands?: HoldCommand[] }>;
}

/** The commands of a fix step, every field; a compound command (`a && b`) is read part by part. */
function stepCommands(s: HoldStep): HoldCommand[] {
  return [...(s.upgradeCommands ?? []), ...(s.refreshCommands ?? []), ...(s.parentUpgrades ?? []).flatMap((u) => [...u.levers.flatMap((l) => l.commands ?? []), ...(u.refreshCommands ?? [])])];
}

const parts = (command: string) => command.split(" && ").map((c) => c.trim()).filter((c) => c.length > 0);

/** A refresh of the step's own package is meant to move its installed copy to its target. */
export function ownTargets(s: Pick<HoldStep, "package" | "ecosystem" | "currentVersion" | "targetVersion">) {
  return (name: string): RefreshTarget[] =>
    (s.ecosystem === "npm" || s.ecosystem === "PyPI") && name.toLowerCase() === s.package.toLowerCase() && s.currentVersion && s.targetVersion ? [{ from: s.currentVersion, to: s.targetVersion }] : [];
}

/** The publish times of each package, per ecosystem, read through `read`. */
export type TimesOf = (ecosystem: "npm" | "PyPI", name: string) => ReleaseTimes | undefined;

/**
 * The shared place (upgrade_planner's rows, vulnerability_scan's verdict steps): every command of
 * every step that the project's own gate holds back carries `release_age`, and the step's reasons
 * carry the sentence, so the step is never presented as fixed by that command without it. Publish
 * times are read only for packages a gate applies to, before `deadline`; the reader is returned for
 * the caller's other commands (run_order).
 */
export async function withReleaseAgeHolds(steps: HoldStep[], root: string | null, read: ReleasesReader | null, deadline: number, now = Date.now()): Promise<TimesOf> {
  if (!root) return () => undefined;
  const wanted = new Map<string, { ecosystem: "npm" | "PyPI"; name: string }>();
  for (const s of steps) for (const p of packagesToTime(root, stepCommands(s).flatMap((c) => parts(c.command).map((run) => ({ dir: c.dir, run }))), ownTargets(s))) wanted.set(`${p.ecosystem}\0${p.name}`, p);
  if (wanted.size === 0) return () => undefined;
  const times = read ? await readReleaseTimes([...wanted.values()], read, deadline) : new Map<string, ReleaseTimes>();
  // The gates are judged against this host's clock: a server that holds no reading of the registries'
  // time (every publish time came from its cache) asks for one first (clock-check.ts).
  if (read) await ensureRegistryClock([...wanted.values()].map((p) => p.ecosystem), deadline - Date.now());
  const timesOf: TimesOf = (ecosystem, name) => times.get(`${ecosystem}\0${name}`);
  for (const s of steps) {
    for (const c of stepCommands(s)) {
      for (const run of parts(c.command)) {
        const installs = commandInstalls(run, ownTargets(s));
        const eco = installs ? GATE_SPECS[installs.tool].ecosystem : "npm";
        const hold = commandHold(root, c.dir, run, ownTargets(s), (name) => timesOf(eco, name), now);
        if (!hold) continue;
        c.release_age = hold;
        const text = `\`${run}\` in ${c.dir === "." ? "the project root" : c.dir}: ${hold.text}`;
        if (!s.reasons.includes(text)) s.reasons.push(text);
        break;
      }
    }
  }
  return timesOf;
}

/** The ecosystem a command's gate is for. */
export function gateEcosystemOf(run: string): "npm" | "PyPI" | null {
  const installs = commandInstalls(run, () => []);
  if (installs) return GATE_SPECS[installs.tool].ecosystem;
  return /^(?:pnpm|npm|yarn) /.test(run) ? "npm" : run.startsWith("uv ") ? "PyPI" : null;
}

/**
 * dependency_check: the gate of the project the server runs in on writing `name` at exactly
 * `version` (its package manager will not install it before the gate clears). Every tool of the
 * item's ecosystem whose settings file at the project root sets a gate is asked; null when none
 * does, or the release is past it.
 */
export function projectReleaseAgeHold(
  root: string | null,
  ecosystem: string,
  name: string,
  version: string,
  releases: Record<string, { publishedAt: string | null }>,
  now: number,
  clock: HostClockSkew | null = hostClockSkew(),
): ReleaseAgeHold | null {
  if (!root || (ecosystem !== "npm" && ecosystem !== "PyPI")) return null;
  const times: ReleaseTimes = Object.fromEntries(Object.entries(releases).map(([v, r]) => [v, r.publishedAt]));
  for (const tool of Object.keys(GATE_SPECS) as GateTool[]) {
    if (GATE_SPECS[tool].ecosystem !== ecosystem) continue;
    const gate = readReleaseAgeGate(root, ".", tool);
    if (!gate) continue;
    const hold = releaseAgeHold(gate, { name, version, exact: true, from: null }, "write", times, now, clock);
    if (hold) return hold;
  }
  return null;
}

/** What a registry read gives this module: every release's publish time. */
export type ReleasesReader = (ecosystem: "npm" | "PyPI", name: string) => Promise<{ status: string; data?: { releases: Record<string, { publishedAt: string | null }> } } | null>;

/** Publish times for each package, read within the deadline; a package not read by then is absent. Keyed `ecosystem\0name`. */
export async function readReleaseTimes(packages: Array<{ ecosystem: "npm" | "PyPI"; name: string }>, read: ReleasesReader, deadline: number): Promise<Map<string, ReleaseTimes>> {
  const out = new Map<string, ReleaseTimes>();
  await Promise.all(
    packages.map(async ({ ecosystem, name }) => {
      const left = deadline - Date.now();
      if (left <= 0) return;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const late = new Promise<null>((resolve) => {
        timer = setTimeout(() => resolve(null), left);
        timer.unref?.();
      });
      const answer = await Promise.race([read(ecosystem, name).catch(() => null), late]);
      if (timer !== undefined) clearTimeout(timer);
      if (!answer || answer.status !== "ok" || !answer.data) return;
      out.set(`${ecosystem}\0${name}`, Object.fromEntries(Object.entries(answer.data.releases).map(([v, r]) => [v, r.publishedAt])));
    }),
  );
  return out;
}
