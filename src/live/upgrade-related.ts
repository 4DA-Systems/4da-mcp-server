// SPDX-License-Identifier: Apache-2.0
/**
 * Same-repository dependencies that cross a major with the upgrade, for `upgrade_impact`.
 *
 * A break is often written under another package's name: react-router-dom 7 is a thin re-export
 * of react-router 7 (`react-router-dom@7.18.4` depends on `react-router` 7.18.4, same repository),
 * and axum 0.8's `#[async_trait]` and `Option<T>` extractor changes are in axum-core's changelog
 * (Track E, 2026-12-01). A dependency of the target version is reported beside it when it is
 * published from the same repository AND moves across a major: the version this project has
 * installed is on another major line than the one the target requires.
 *
 * Facts come from the registries the upgrade already reads: the npm version document, the
 * crates.io dependency list, the Go proxy's `.mod`, PyPI's release JSON. The same repository is
 * the one each package's own registry entry names (a Go module path names it itself).
 */

import { pushAll } from "../array-utils.js";
import { parsePep440 } from "./version-compare.js";
import { parseGithubRepo } from "./github-releases.js";
import { escapeGoPath, goBasePath } from "./upgrade-go.js";
import { ANOTHER_PACKAGE, namesAnotherPackage } from "./document-name.js";
import { goModOfAnotherModule } from "./go-releases.js";
import { CRATES_USER_AGENT, getRegistryIndex, isPrerelease, isValidPackageName, sameUpgradeName, versionOrder, type RegistryIndex, type UpgradeEcosystem, type UpgradeNet } from "./upgrade-sources.js";
import { normalizePypiName } from "./upgrade-pypi.js";
import { betweenAll } from "../text-runs.js";

const CACHE_SOURCE = "upgrade-impact";
/** A published release's dependency list never changes. */
const FACTS_TTL = 7 * 86_400;
const FACTS_TIMEOUT_MS = 10_000;
/** Dependencies whose registry entry is read to learn their repository, per upgrade. */
export const MAX_CANDIDATES = 8;
/** Related packages reported, per upgrade. */
export const MAX_RELATED = 3;

export interface Requirement {
  name: string;
  /** The range or version the target requires, as its registry states it. */
  spec: string;
}

/** What the target release says about itself: the commit it was built from, its directory, its dependencies. */
export interface TargetFacts {
  /** npm `gitHead`: the commit the release was published from. */
  gitHead: string | null;
  /** npm `repository.directory`: the package's directory in its repository. */
  directory: string | null;
  deps: Requirement[] | null;
}

/** A registry answer that names no such release: kept an hour, so a repeated call does not ask again. */
const MISSING_TTL = 3600;

async function cachedFacts<T>(net: UpgradeNet, key: string, load: () => Promise<T | null>): Promise<T | null> {
  const hit = net.cache?.get<T | { missing: true }>(key);
  if (hit !== null && hit !== undefined) return typeof hit === "object" && hit !== null && "missing" in hit ? null : (hit as T);
  let failed = false;
  const value = await load().catch(() => {
    failed = true;
    return null;
  });
  if (value !== null) net.cache?.set(key, value, CACHE_SOURCE, FACTS_TTL);
  // A network failure is not remembered; a registry that answered "not found" is, briefly.
  else if (!failed) net.cache?.set(key, { missing: true }, CACHE_SOURCE, MISSING_TTL);
  return value;
}

const plainDir = (d: unknown): string | null =>
  typeof d === "string" && d.length <= 200 && /^[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(d) && !d.split("/").some((s) => s === "." || s === "..") ? d : null;

/** npm: the version document (`registry.npmjs.org/<name>/<version>`), small, unlike the packument. */
export async function npmTargetFacts(net: UpgradeNet, name: string, version: string): Promise<TargetFacts | null> {
  return cachedFacts(net, `upgrade-impact:npm-version:v1:${name}:${version}`, async () => {
    const res = await net.fetch(`https://registry.npmjs.org/${name.replaceAll("/", "%2F")}/${encodeURIComponent(version)}`, { headers: { Accept: "application/json" } }, FACTS_TIMEOUT_MS);
    if (!res.ok) return null;
    const doc = (await res.json()) as { name?: unknown; gitHead?: unknown; repository?: unknown; dependencies?: Record<string, unknown> };
    // Another package's version document says nothing of this release (document-name.ts): a failed read, not remembered.
    if (namesAnotherPackage("npm", name, doc?.name)) throw new Error(`npm registry ${ANOTHER_PACKAGE}`);
    const repo = doc.repository && typeof doc.repository === "object" ? (doc.repository as { directory?: unknown }) : null;
    const deps = Object.entries(doc.dependencies ?? {})
      .filter(([n, s]) => typeof s === "string" && isValidPackageName(n, "npm"))
      .map(([n, s]) => ({ name: n, spec: String(s).slice(0, 80) }));
    return { gitHead: typeof doc.gitHead === "string" && /^[0-9a-f]{40}$/.test(doc.gitHead) ? doc.gitHead : null, directory: plainDir(repo?.directory), deps };
  });
}

/** crates.io: the release's normal, non-optional dependencies. */
async function crateRequirements(net: UpgradeNet, name: string, version: string): Promise<Requirement[] | null> {
  return cachedFacts(net, `upgrade-impact:crate-deps:v1:${name}:${version}`, async () => {
    const res = await net.fetch(`https://crates.io/api/v1/crates/${encodeURIComponent(name)}/${encodeURIComponent(version)}/dependencies`, { headers: { Accept: "application/json", "User-Agent": CRATES_USER_AGENT } }, FACTS_TIMEOUT_MS);
    if (!res.ok) return null;
    const doc = (await res.json()) as { dependencies?: Array<{ crate_id?: unknown; req?: unknown; kind?: unknown; optional?: unknown }> };
    return (doc.dependencies ?? [])
      .filter((d) => d.kind === "normal" && d.optional !== true && typeof d.crate_id === "string" && typeof d.req === "string" && isValidPackageName(d.crate_id, "crates.io"))
      .map((d) => ({ name: d.crate_id as string, spec: (d.req as string).slice(0, 80) }));
  });
}

/** Go: the `require` lines of the release's go.mod, from the proxy. */
async function goRequirements(net: UpgradeNet, module: string, version: string): Promise<Requirement[] | null> {
  return cachedFacts(net, `upgrade-impact:go-mod:v1:${module}:${version}`, async () => {
    const res = await net.fetch(`https://proxy.golang.org/${escapeGoPath(module)}/@v/${escapeGoPath(version)}.mod`, {}, FACTS_TIMEOUT_MS);
    if (!res.ok) return null;
    const text = (await res.text()).slice(0, 256 * 1024);
    if (goModOfAnotherModule(module, text)) throw new Error("Go module proxy answered with the go.mod of another module");
    const out: Requirement[] = [];
    const lines: string[] = [];
    for (const block of betweenAll(text, /^require\s*\(/gm, /^\)/gm)) pushAll(lines, block.split("\n"));
    for (const m of text.matchAll(/^require\s+([^\s(]+\s+\S+)/gm)) lines.push(m[1]);
    for (const line of lines) {
      const m = /^\s*([^\s/][^\s/.]*\.[^\s]+)\s+(v\d[^\s]*)/.exec(line);
      if (m && isValidPackageName(m[1], "Go") && !/\/\/\s*indirect/.test(line)) out.push({ name: m[1], spec: m[2] });
    }
    return out;
  });
}

/** PyPI: the release's unconditional `requires_dist` (no environment marker). */
async function pypiRequirements(net: UpgradeNet, name: string, version: string): Promise<Requirement[] | null> {
  return cachedFacts(net, `upgrade-impact:pypi-requires:v1:${normalizePypiName(name)}:${version}`, async () => {
    const res = await net.fetch(`https://pypi.org/pypi/${encodeURIComponent(normalizePypiName(name))}/${encodeURIComponent(version)}/json`, { headers: { Accept: "application/json" } }, FACTS_TIMEOUT_MS);
    if (!res.ok) return null;
    const doc = (await res.json()) as { info?: { name?: unknown; requires_dist?: unknown } };
    if (namesAnotherPackage("PyPI", name, doc?.info?.name)) throw new Error(`PyPI ${ANOTHER_PACKAGE}`);
    const list = Array.isArray(doc.info?.requires_dist) ? (doc.info!.requires_dist as unknown[]) : [];
    return list
      .filter((r): r is string => typeof r === "string" && !r.includes(";"))
      .map((r) => /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*\(?([^)]*)\)?/.exec(r))
      .filter((m): m is RegExpExecArray => m !== null && isValidPackageName(m[1], "PyPI"))
      .map((m) => ({ name: m[1], spec: m[2].trim().slice(0, 80) }));
  });
}

/** The target release's dependencies, as its registry lists them; null when they could not be read. */
export async function targetRequirements(net: UpgradeNet, ecosystem: UpgradeEcosystem, name: string, version: string, npmFacts: TargetFacts | null): Promise<Requirement[] | null> {
  switch (ecosystem) {
    case "npm":
      return npmFacts?.deps ?? null;
    case "crates.io":
      return crateRequirements(net, name, version);
    case "Go":
      return goRequirements(net, name, version);
    case "PyPI":
      return pypiRequirements(net, name, version);
  }
}

/** The lowest version a requirement admits, as `x.y.z` (or Go's `vX.Y.Z`); null when it names none. */
export function requirementFloor(spec: string, ecosystem: UpgradeEcosystem): string | null {
  if (ecosystem === "Go") return /^v\d+\.\d+\.\d+/.exec(spec)?.[0] ?? null;
  // The first comparator that admits from below: `^1.2`, `~1.2.3`, `>=1.2`, `=1.2.3`, `1.2.3`, `==2.3`, `~=2.3`.
  const m = /(?:^|[\s,|])(?:\^|~=?|>=|==|=)?\s*v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(spec);
  return m ? `${m[1]}.${m[2] ?? 0}.${m[3] ?? 0}` : null;
}

/** A requirement that admits one version only: npm `1.2.3` / `=1.2.3`, crates.io `=1.2.3`, PyPI `==1.2.3`. */
export function isExactRequirement(spec: string, ecosystem: UpgradeEcosystem): boolean {
  const s = spec.trim();
  if (ecosystem === "npm") return /^=?\s*v?\d+\.\d+\.\d+(?:-[\w.]+)?(?:\+[\w.]+)?$/.test(s);
  if (ecosystem === "crates.io") return /^=\s*\d+\.\d+\.\d+(?:-[\w.]+)?$/.test(s);
  if (ecosystem === "PyPI") return /^===?\s*\d+(?:\.\d+)*$/.test(s);
  return true;
}

/** The major line of a version: its major, or for 0.x its minor (caret rules), PyPI its first number. */
function lineOf(version: string, ecosystem: UpgradeEcosystem): string | null {
  if (ecosystem === "PyPI") {
    const p = parsePep440(version);
    return p ? `${p.release[0] ?? 0}` : null;
  }
  const m = /^v?(\d+)\.(\d+)/.exec(version);
  if (!m) return null;
  return m[1] === "0" ? `0.${m[2]}` : m[1];
}

export interface InstalledCopy {
  name: string;
  version: string | null;
  ecosystem: string;
}

export interface RelatedPackage {
  name: string;
  from: string;
  to: string;
  /** The requirement the target states, as written. */
  spec: string;
  index: RegistryIndex;
  repository: string;
}

export interface RelatedSearch {
  related: RelatedPackage[];
  /** Same-repository dependencies crossing a major that were found but not reported (MAX_RELATED). */
  leftOut: string[];
  /** Dependencies crossing a major whose repository was not looked up (MAX_CANDIDATES). */
  unchecked: number;
}

/**
 * The target's same-repository dependencies that cross a major for this project. `installed`
 * is the project's resolved dependency set; a dependency the project does not have installed is
 * new, not crossing, and is not reported.
 */
export async function findRelatedPackages(args: {
  net: UpgradeNet;
  ecosystem: UpgradeEcosystem;
  pkg: string;
  repository: string | null;
  requirements: Requirement[];
  installed: InstalledCopy[];
}): Promise<RelatedSearch> {
  const { net, ecosystem, pkg } = args;
  const home = parseGithubRepo(args.repository);
  const empty: RelatedSearch = { related: [], leftOut: [], unchecked: 0 };
  if (!home && ecosystem !== "Go") return empty;
  const order = versionOrder(ecosystem);
  const crossing: Array<{ req: Requirement; from: string; floor: string }> = [];
  for (const req of args.requirements) {
    if (sameUpgradeName(req.name, pkg, ecosystem)) continue;
    const floor = requirementFloor(req.spec, ecosystem);
    const want = floor ? lineOf(floor, ecosystem) : null;
    if (!floor || !want) continue;
    const copies = args.installed.filter((d) => d.ecosystem === ecosystem && d.version && sameUpgradeName(d.name, req.name, ecosystem)).map((d) => d.version as string);
    if (copies.length === 0 || copies.some((v) => lineOf(v, ecosystem) === want)) continue;
    // The copy the old release used: the newest installed below what the target requires.
    const below = copies.filter((v) => (order(v, floor) ?? 0) < 0).sort((a, b) => order(a, b) ?? 0);
    if (below.length === 0) continue;
    crossing.push({ req, from: below[below.length - 1], floor });
  }
  if (crossing.length === 0) return empty;
  // Names that share the package's first word are looked up first (axum-core, react-router); the rest after, in the release's order.
  const stem = (n: string) => n.toLowerCase().replace(/^@[^/]+\//, "").split(/[-_./]/)[0];
  const mine = stem(pkg.split("/").pop() ?? pkg);
  crossing.sort((a, b) => Number(stem(b.req.name) === mine) - Number(stem(a.req.name) === mine));
  const checked = crossing.slice(0, MAX_CANDIDATES);
  const found: RelatedPackage[] = [];
  await Promise.all(
    checked.map(async ({ req, from, floor }) => {
      let index: RegistryIndex | null = null;
      try {
        index = await getRegistryIndex(net, ecosystem, req.name);
      } catch {
        return;
      }
      if (!index) return;
      const repo = ecosystem === "Go" ? (/^github\.com\/[\w.-]+\/[\w.-]+/.exec(goBasePath(req.name))?.[0] ?? null) : index.repository;
      const same = ecosystem === "Go"
        ? repo !== null && /^github\.com\/[\w.-]+\/[\w.-]+/.exec(goBasePath(pkg))?.[0]?.toLowerCase() === repo.toLowerCase()
        : (() => {
            const r = parseGithubRepo(repo);
            return r !== null && home !== null && r.owner.toLowerCase() === home.owner.toLowerCase() && r.repo.toLowerCase() === home.repo.toLowerCase();
          })();
      if (!same || !repo) return;
      // The release an install takes: the pinned one for an exact requirement (react-router-dom 7.18.4
      // pins react-router 7.18.4; Go's minimum version selection takes the one go.mod names), else
      // the newest stable one on the required line, at or above the floor.
      const want = lineOf(floor, ecosystem);
      const exact = ecosystem === "Go" || isExactRequirement(req.spec, ecosystem);
      const pick = exact
        ? index.versions.find((v) => order(v.version, floor) === 0)
        : [...index.versions].reverse().find((v) => !v.yanked && !isPrerelease(v.version, ecosystem) && lineOf(v.version, ecosystem) === want && (order(v.version, floor) ?? -1) >= 0);
      if (!pick) return;
      found.push({ name: index.name, from, to: pick.version, spec: req.spec, index, repository: ecosystem === "Go" ? `https://${repo}` : repo });
    }),
  );
  // Release order, so the answer is the same from one call to the next.
  const rank = (n: string) => checked.findIndex((c) => sameUpgradeName(c.req.name, n, ecosystem));
  found.sort((a, b) => rank(a.name) - rank(b.name));
  return { related: found.slice(0, MAX_RELATED), leftOut: found.slice(MAX_RELATED).map((r) => r.name), unchecked: crossing.length - checked.length };
}

/** A dependency of the project from the target's repository that has no release on the target's line. */
export interface LeftBehind {
  name: string;
  installed: string;
  newest: string;
  repository: string;
}

/** Registry lookups for the left-behind check: same-scope / same-stem direct dependencies only. */
const MAX_LEFT_BEHIND_LOOKUPS = 8;

/**
 * The project's own direct dependencies published from the same repository as `pkg` that have no
 * release on the line `to` is on (@sentry/integrations for @sentry/node 7 -> 8: its newest release is
 * 7.x, because 8 folded it into the SDK). The strongest sign a sibling package goes away with the major.
 * Only names that share the package's npm scope or its first word are looked up.
 */
export async function findLeftBehind(args: {
  net: UpgradeNet;
  ecosystem: UpgradeEcosystem;
  pkg: string;
  repository: string | null;
  to: string;
  installed: Array<InstalledCopy & { isDirect?: boolean }>;
}): Promise<LeftBehind[]> {
  const { net, ecosystem, pkg, to } = args;
  if (ecosystem === "Go") return [];
  const home = parseGithubRepo(args.repository);
  if (!home) return [];
  const line = lineOf(to, ecosystem);
  if (!line) return [];
  const scope = /^@[^/]+\//.exec(pkg)?.[0] ?? null;
  const stem = (n: string) => n.toLowerCase().replace(/^@[^/]+\//, "").split(/[-_./]/)[0];
  const mine = stem(pkg);
  const order = versionOrder(ecosystem);
  const seen = new Set<string>();
  const candidates = args.installed.filter((d) => {
    if (d.ecosystem !== ecosystem || !d.version || d.isDirect === false || sameUpgradeName(d.name, pkg, ecosystem) || seen.has(d.name)) return false;
    seen.add(d.name);
    return scope ? d.name.startsWith(scope) : stem(d.name) === mine && mine.length >= 3;
  }).slice(0, MAX_LEFT_BEHIND_LOOKUPS);
  const out: LeftBehind[] = [];
  await Promise.all(
    candidates.map(async (d) => {
      let index: RegistryIndex | null = null;
      try {
        index = await getRegistryIndex(net, ecosystem, d.name);
      } catch {
        return;
      }
      const r = parseGithubRepo(index?.repository ?? null);
      if (!index || !r || r.owner.toLowerCase() !== home.owner.toLowerCase() || r.repo.toLowerCase() !== home.repo.toLowerCase()) return;
      const stable = index.versions.filter((v) => !v.yanked && !isPrerelease(v.version, ecosystem));
      // Any published version on the line counts, pre-releases included (@mui/lab has 9.0.0 alphas and betas; H3).
      if (stable.length === 0 || index.versions.some((v) => lineOf(v.version, ecosystem) === line)) return;
      const newest = stable.reduce((a, b) => ((order(b.version, a.version) ?? 0) > 0 ? b : a)).version;
      // Only a package left on an older line: one already past the target's line is not left behind.
      if ((order(newest, to) ?? 1) >= 0) return;
      out.push({ name: index.name, installed: d.version as string, newest, repository: index.repository as string });
    }),
  );
  return out.sort((a, b) => a.name.localeCompare(b.name));
}