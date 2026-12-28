// SPDX-License-Identifier: Apache-2.0
/**
 * upgrade_impact tool
 *
 * "What breaks if I bump X from A to B — and does any of it touch MY code?"
 * `upgrade_planner` says WHICH dependency to bump; this answers what the bump
 * costs. It lists the releases crossed, reads the changelog the TARGET
 * version ships inside its own registry archive, classifies entries
 * (breaking / deprecation / security), and cross-references the breaking
 * ones against the symbols this project actually imports from the package.
 *
 * Where the changelog comes from (upgrade-impact-changelog.ts): the target's
 * registry archive first, which the package manager already trusts; when it
 * does not cover the range, the package's changelog file in its repository,
 * then its GitHub releases. On a major upgrade it also looks for migration
 * guides (archive, then repository) and reports same-repository packages
 * that cross a major with it (upgrade-impact-related.ts). GitHub is read by
 * default, anonymously; FOURDA_GITHUB_CHANGELOG=true sends GITHUB_TOKEN and
 * =false never contacts it (Decision 34 item 4, 2026-12-04, superseding
 * Decision 1 option A). It never fetches a docs page, and when nothing is
 * found it says so, with `release_notes_url`, instead of guessing.
 *
 * Ecosystems: npm, crates.io, PyPI (PEP 440 versions, sdist changelogs,
 * distribution -> import-name mapping) and Go (module proxy, module-zip
 * changelogs, major versions as separate module paths).
 *
 * Changelog text is third-party input: entries are sanitised (control and
 * bidi characters stripped, 400-char cap) and `_meta.untrusted_text` tells
 * the agent to treat them as data. The code scan is local and bounded.
 */

import { checkGoModulePath, goPathNotCheckedText } from "../live/go-path.js";
import * as path from "node:path";
import type { FourDADatabase } from "../db.js";
import type { LiveIntelligence } from "../live/index.js";
import { LiveCache } from "../live/cache.js";
import { createGithubSession, GITHUB_ALLOWANCE_MS } from "../live/github-client.js";
import { parseSpan } from "../live/upgrade-guides.js";
import { findLeftBehind, npmTargetFacts, targetRequirements, type TargetFacts } from "../live/upgrade-related.js";
import {
  createUpgradeNet,
  getOsvAdvisories,
  getRegistryIndex,
  isPrerelease,
  isReadableVersion,
  isValidPackageName,
  releaseNotesUrl,
  sameUpgradeName,
  UPGRADE_ECOSYSTEMS,
  versionOrder,
  type PublishedVersion,
  type RegistryIndex,
  type UpgradeEcosystem,
  type UpgradeNet,
} from "../live/upgrade-sources.js";
import { getOsvRecordFacts } from "../live/upgrade-sources.js";
import { notPublishedText, targetFactsText } from "./upgrade-impact-refusals.js";
import { unquotePackageName } from "./package-name.js";
import { MAX_PROJECTS_NAMED, moreProjects } from "./project-list.js";
import { parseGoMod } from "../live/lockfile-parsers-pygo.js";
import { MAX_PAGES as RELEASE_PAGES } from "../live/github-releases.js";
import { enrichGoVersions, goBasePath, goMajorPath, goPathMajor, goTagPrefix, goVersionMajor, type GoInfo } from "../live/upgrade-go.js";
import { scanCallSites, type CallSiteReport } from "./upgrade-impact-callsites.js";
import { finishAnswer } from "./upgrade-impact-check.js";
import { cargoImportNames, cargoRowsAsBuilt, declaredInManifests, earlierNameCandidates } from "./upgrade-impact-project.js";
import { countMajorLines, crossedMajorStarts, resolveChangelog, type SourceRecord } from "./upgrade-impact-changelog.js";
import { codeNames, memberShapedNames, projectNamesUsed, shapeGuides } from "./upgrade-impact-guides.js";
import type { ChangelogSection } from "../live/changelog.js";
import { resolveRelated, shapeRelated } from "./upgrade-impact-related.js";
import { pythonImportNames, type PythonImportNames } from "./upgrade-impact-imports.js";
import { cargoFeaturesPartNote, featuresMissing, readCargoFeatures, targetCargoFeatures } from "./upgrade-impact-features.js";
import { flagOldSyntax } from "./upgrade-impact-literals.js";
import { countFixedAdvisories, countRemainingAdvisories } from "./upgrade-impact-advisories.js";
import { distinctiveName, majorsCrossed, relevantSymbols, semverish, shapeChangelog, summarize, upgradeType, type ReportSection, type ResponseFormat } from "./upgrade-impact-report.js";
import { quoteThirdParty, thirdPartyUrl, UNTRUSTED_TEXT_FIELDS } from "../untrusted-text.js";
import { githubMode, isOfflineMode, type GithubMode } from "../env-flags.js";
import { recordedCallHosts, withinCallBudget } from "../call-budget.js";
import { heldAffectedRows, heldImpactText, judgeTargetHeld, type HeldContext, type HeldImpact } from "./upgrade-impact-held.js";
import { escapeUnsafeDirs, liveUnsafeDirs } from "../live/shell-safe.js";
import { projectReadFileSync } from "../project-fs.js";
import { withoutTail } from "../text-runs.js";

export interface UpgradeImpactParams {
  package: string;
  to_version?: string;
  from_version?: string;
  ecosystem?: UpgradeEcosystem;
  response_format?: ResponseFormat;
}

/** The slice of a resolved dependency this tool reads. */
export interface InstalledDep {
  name: string;
  version: string | null;
  ecosystem: string;
  isDirect: boolean;
  /** Manifest directories pinning this copy, when known. */
  sourceDirs?: string[];
  /**
   * Set when no lockfile pins this row: the requirement a manifest declares (live/types.ts
   * ResolvedDependency.declaredRange), and `version` is only that requirement's floor.
   */
  declaredRange?: string;
}

/**
 * The rows that are installed copies: a lockfile (or an install) pins them. A row read from a
 * manifest no lockfile covers carries the requirement's floor as its `version` (`reqwest =
 * "0.11.20"` in a Cargo workspace member that is also an npm project, its own resolution group,
 * while the workspace Cargo.lock holds 0.11.24): it is a requirement, never an installed copy, and
 * 6.6.0 reported it as one, from_version included (fix round a1201, found by an independent check).
 */
export function lockedRows(installed: InstalledDep[]): InstalledDep[] {
  return installed.filter((d) => !d.declaredRange);
}

/** What the project's manifests require of the package where no lockfile pins it, for the answer to say beside the installed copies. */
function declaredRequirements(installed: InstalledDep[], name: string, eco: UpgradeEcosystem, root: string | null): Array<{ requirement: string; declared_in: string[] }> {
  const byRange = new Map<string, Set<string>>();
  for (const d of installed) {
    if (!d.declaredRange || d.ecosystem !== eco || !sameUpgradeName(d.name, name, eco)) continue;
    const dirs = byRange.get(d.declaredRange) ?? new Set<string>();
    for (const dir of d.sourceDirs ?? []) dirs.add(root ? path.relative(root, dir).replace(/\\/g, "/") || "." : dir);
    byRange.set(d.declaredRange, dirs);
  }
  return [...byRange].map(([requirement, dirs]) => ({ requirement: quoteThirdParty(requirement, 60), declared_in: placesNamed(dirs) }));
}

/**
 * Every installed copy of the package, when there is more than one version:
 * vite was pinned at 8.3.1 at the root and 7.3.5 in mcp-4da-server, and an
 * agent eval could not tell which copy the answer described (2026-10-02).
 * Only locked rows are copies (lockedRows).
 */
function installedCopies(all: InstalledDep[], name: string, eco: UpgradeEcosystem, root: string | null) {
  const installed = lockedRows(all);
  const byVersion = new Map<string, { version: string; direct: boolean; dirs: Set<string> }>();
  for (const d of installed) {
    if (d.ecosystem !== eco || !d.version || !sameUpgradeName(d.name, name, eco)) continue;
    const entry = byVersion.get(d.version) ?? { version: d.version, direct: false, dirs: new Set<string>() };
    entry.direct ||= d.isDirect;
    for (const dir of d.sourceDirs ?? []) entry.dirs.add(root ? path.relative(root, dir).replace(/\\/g, "/") || "." : dir);
    byVersion.set(d.version, entry);
  }
  if (byVersion.size < 2) return null;
  return [...byVersion.values()].map((c) => ({ version: c.version, direct: c.direct, pinned_in: placesNamed(c.dirs) }));
}

/** The folders of one copy or requirement, sorted: ten at most, then one entry that counts the rest (project-list.ts). */
function placesNamed(dirs: ReadonlySet<string>): string[] {
  const all = [...dirs].sort();
  const more = all.length - MAX_PROJECTS_NAMED;
  return more > 0 ? [...all.slice(0, MAX_PROJECTS_NAMED), moreProjects(more)] : all;
}

/** Everything the analysis needs from outside; tests build one with a fake fetch. */
export interface UpgradeImpactContext {
  net: UpgradeNet;
  /** Directory to scan for call sites; null skips the scan. */
  projectRoot: string | null;
  installed: InstalledDep[];
  offline: boolean;
  /**
   * How GitHub may be read (env-flags.ts githubMode). The tool reads FOURDA_GITHUB_CHANGELOG, whose
   * default is "anonymous"; a direct caller that leaves this out gets "off", so nothing it did not
   * ask for is contacted.
   */
  github?: GithubMode;
  /**
   * npm: the planner's sources and the shared advisory lookup, to judge what the target exact-pins
   * or narrowly ranges (upgrade-impact-held.ts). Absent or null: a target that holds something is
   * NOT CHECKED, never clean (pre-publish round 10, W6).
   */
  held?: HeldContext | null;
}

const MAX_LISTED_VERSIONS = 200;
const UNTRUSTED = UNTRUSTED_TEXT_FIELDS.upgrade_impact;
const PRIVACY_NOTHING_SENT = "Nothing was sent in this call: every answer was read from the local cache; a private package's name is never sent; nothing about your code left the machine";

/**
 * `_meta.sources` and `privacy`: inside a tool call, the hosts this call's requests went to,
 * redirect hops included (call-budget.ts recordedCallHosts); outside one, the first hop of each
 * request made through `net`. No host: nothing was sent, and the privacy line says so.
 */
export function impactSources(contacted: Set<string>): { sources: string[]; privacy: string } {
  const sources = recordedCallHosts() ?? [...contacted].sort();
  if (sources.length === 0) return { sources, privacy: PRIVACY_NOTHING_SENT };
  return { sources, privacy: sources.some((h) => /github/i.test(h)) ? PRIVACY_GITHUB : PRIVACY };
}

const PRIVACY = "Only the package's own registry and OSV.dev were contacted; a private package's name is never sent (it is refused); nothing about your code left the machine";
const PRIVACY_GITHUB =
  "The package's own registry and OSV.dev were contacted, and GitHub (api.github.com, raw.githubusercontent.com) for the changelog, migration guides and release notes of the repository the registry names (repository name and the files and releases read only; GITHUB_TOKEN is sent only with FOURDA_GITHUB_CHANGELOG=true, and FOURDA_GITHUB_CHANGELOG=false stops these requests); a private package's name is never sent; nothing about your code left the machine";
/**
 * What a flag means, stated in every answer so an agent never reads the flags as exhaustive or exact.
 * It states no precision figure (fix round a1201). Measured: gate G3 (g3-breaking-precision.test.ts,
 * re-run on every test run: 40 upgrades, gold = majority of
 * three blind raters, each a model instance, 2026-10-11), 94.8% precision and 71.7% recall on the 20 held-out pairs; then a sample of 76 flags from 8
 * real majors (Track E, 2026-12-01, one rater) found 59 breaking, 78%: additions under an "API
 * changes" heading, revert notes and bug fixes were flagged. The rules added from that sample
 * (changelog-classify.ts, a1201-flag-precision.test.ts) leave G3's flagged set unchanged, but a figure
 * measured on the sample they were made from would overstate, so the next fresh sample is the honest
 * number, and none is stated until one is measured.
 */
const CLASSIFICATION =
  "Entries are flagged from the changelog's headings and wording, not by reading code. An entry is flagged breaking when its heading or a label marks it (\"Breaking Changes\", \"BREAKING\", \"⚠\", \"Migration\", a list of removals) or its wording reads as a removal, rename or move, a changed signature, type or default, or a raised minimum runtime version. A flag is a pre-sort, not a verdict: some flagged entries are additions or fixes worded like changes, and some breaking changes are not flagged (behaviour changes filed under fixes, release notes written as prose, changes described only in a migration guide). Read every entry of a major upgrade, using `under` for each entry's heading."

export const upgradeImpactTool = {
  name: "upgrade_impact",
  description:
    "What changes if you upgrade ONE dependency from its installed version to a target — call before bumping a package, especially across a major. " +
    "Lists the releases in between (publish dates, npm deprecations, crates yanks), reads the changelog shipped inside the target version's registry archive, " +
    "returns its entries with the heading each sits under (`under`), flags likely breaking / deprecation / security entries from the changelog's headings and wording, " +
    "and marks the ones that name, as code, symbols or route syntax THIS project uses (touches_your_code). The flags are a pre-sort, not a verdict: " +
    "read every entry of a major upgrade yourself (_meta.classification says what a flag means). " +
    "Also reports OSV advisories the upgrade fixes and any that remain. npm, crates.io, PyPI and Go " +
    "(PyPI: changelog from the sdist, import sites matched on the module name the distribution installs, and the answer says how that name was established; " +
    "Go: module proxy versions and module-zip changelogs, and a major version 2+ is reported as a module path change). " +
    "When the archive's changelog does not cover the range, it reads the package's changelog file in its repository and then its GitHub releases; on a major upgrade it also returns migration guides (migration_guides: the sections about the versions crossed, those naming what this project uses first) and same-repository packages that cross a major with it (related_packages). changelog_sources says what was read and what could not be. " +
    "Privacy: contacts the package's own registry, OSV.dev, and GitHub (api.github.com, raw.githubusercontent.com) for the repository the registry names, with package names, versions and that repository only; GitHub is read without credentials unless FOURDA_GITHUB_CHANGELOG=true (then GITHUB_TOKEN is sent), and never with FOURDA_GITHUB_CHANGELOG=false. Your code is scanned locally and never sent.",
  inputSchema: {
    type: "object" as const,
    properties: {
      package: {
        type: "string",
        description:
          "Package name exactly as published (npm: `zod`, `@scope/pkg`; crates.io: `fastembed`; PyPI: the distribution, `PyYAML`; Go: the module path, `github.com/jackc/pgx/v5`).",
      },
      to_version: { type: "string", description: "Target version. Default: the highest stable version on the registry." },
      from_version: { type: "string", description: "Current version. Default: the version this project's lockfile resolves." },
      ecosystem: {
        type: "string",
        enum: ["npm", "crates.io", "PyPI", "Go"],
        description: "Registry. Default: inferred from the project's dependencies (required when the name exists in more than one).",
      },
      response_format: {
        type: "string",
        enum: ["concise", "detailed"],
        description:
          "concise (default): every breaking/deprecation/security entry plus up to 20 others per release (3 under fixes or additions), 150 in all. detailed: all entries, at most 400.",
      },
    },
    required: ["package"],
  },
};

const ECOSYSTEM_ALIASES: Record<string, UpgradeEcosystem> = {
  npm: "npm",
  "crates.io": "crates.io",
  crates: "crates.io",
  cargo: "crates.io",
  pypi: "PyPI",
  python: "PyPI",
  pip: "PyPI",
  go: "Go",
  golang: "Go",
};

function installedVersion(installed: InstalledDep[], name: string, eco: UpgradeEcosystem, root: string | null = null): string | null {
  // A requirement's floor is not an installed version (lockedRows).
  const rows = lockedRows(installed).filter((d) => d.ecosystem === eco && d.version && sameUpgradeName(d.name, name, eco));
  // A direct dependency is the one an upgrade edits; among several (or none),
  // the oldest copy, whose upgrade crosses the most releases. Was "the first
  // row", which read zod 4.3.6 for one tree and could read 4.6.5 for another.
  const direct = rows.some((d) => d.isDirect) ? rows.filter((d) => d.isDirect) : rows;
  // The application's own manifest first: the copy locked at the shallowest directory (the project root's
  // poetry.lock over docs/requirements.txt; python-gitlab, H5), then the oldest.
  const depth = (d: InstalledDep) => (d.sourceDirs?.length ? d.sourceDirs : [""]).reduce((m, s) => Math.min(m, root && s ? path.relative(root, s).split(/[\\/]/).filter(Boolean).length : 0), Infinity);
  const shallowest = direct.reduce((m, d) => Math.min(m, depth(d)), Infinity);
  const pool = direct.filter((d) => depth(d) === shallowest);
  const order = versionOrder(eco);
  const oldest = pool.reduce<InstalledDep | null>(
    (min, d) => (min === null || (order(d.version!, min.version!) ?? 0) < 0 ? d : min),
    null,
  );
  return oldest?.version ?? null;
}

function chooseEcosystem(params: UpgradeImpactParams, installed: InstalledDep[], root: string | null = null): UpgradeEcosystem | { error: string } {
  if (params.ecosystem) {
    const eco = ECOSYSTEM_ALIASES[String(params.ecosystem).trim().toLowerCase()];
    if (!eco) return { error: `Unsupported ecosystem "${params.ecosystem}". Use "npm", "crates.io", "PyPI" or "Go".` };
    return eco;
  }
  const found = UPGRADE_ECOSYSTEMS.filter((eco) =>
    installed.some((d) => d.ecosystem === eco && (sameUpgradeName(d.name, params.package, eco) || (eco === "Go" && goBasePath(d.name) === goBasePath(params.package)))),
  );
  if (found.length > 1) {
    const on = found.length === 2 ? `both ${found.join(" and ")}` : `${found.slice(0, -1).join(", ")} and ${found[found.length - 1]}`;
    return { error: `"${params.package}" is a dependency on ${on} in this project. Pass ecosystem: ${found.map((e) => `"${e}"`).join(" or ")}.` };
  }
  if (found.length === 0) {
    // A package the project depends on under an earlier name or module path (react-query for
    // @tanstack/react-query, go-redis/redis/v7 for redis/go-redis/v9; H4) is named, never assumed.
    const earlier = UPGRADE_ECOSYSTEMS.flatMap((e) => earlierNameCandidates(installed, params.package, e).map((d) => ({ ...d, e })));
    // A manifest that declares it while no lockfile resolves it is said, as the no-lockfile refusal says it (click; H5).
    const declaredBy = declaredInManifests(root, params.package);
    return {
      error: `"${params.package}" is not among this project's resolved dependencies, so its registry cannot be inferred. Pass ecosystem: "npm", "crates.io", "PyPI" or "Go" (and from_version).${declaredBy.length > 0 ? ` A manifest declares it (${declaredBy.map((d) => `${d.file}: ${d.line}`).join("; ")}), but no lockfile in the project resolves it, so there is no installed version to start from.` : ""}${earlier.length > 0 ? ` The project depends on ${earlier.map((d) => `"${d.name}" ${d.version} (${d.e})`).join(", ")}, which shares a name with ${params.package} and may be its earlier name or module path: ask about ${earlier.length === 1 ? "it" : "them"} by name, or pass ecosystem and from_version to compare from ${earlier.length === 1 ? "its" : "a"} version.` : ""}`,
      ...(earlier.length > 0 ? { similar_dependencies: earlier.map((d) => ({ name: d.name, version: d.version, ecosystem: d.e })) } : {}),
    } as { error: string };
  }
  return found[0];
}

/** A version as the ecosystem writes it: Go keeps its `v`, the others drop one. */
function normalizeVersion(v: string, eco: UpgradeEcosystem): string {
  const t = v.trim();
  if (eco === "Go") return /^\d/.test(t) ? `v${t}` : t;
  return t.replace(/^v(?=\d)/, "");
}

/** The newest stable, non-yanked release, or on a line ("7", "7.x", "7.1") the newest of that line. */
function pickTarget(index: RegistryIndex, eco: UpgradeEcosystem, wanted: string | null): PublishedVersion | undefined {
  const order = versionOrder(eco);
  const stable = (v: PublishedVersion) => !v.yanked && !isPrerelease(v.version, eco);
  if (wanted === null) return [...index.versions].reverse().find(stable);
  // PEP 440 releases are often two-part (pydantic `2.0`): a version published exactly as typed is that release.
  if (eco === "PyPI") {
    const exact = index.versions.find((v) => v.version === wanted);
    if (exact) return exact;
  }
  // "7", "7.x", "7.1" name a line, not a release: the newest stable release
  // on it. An agent eval asked for to_version "7" and got an error. Checked
  // before the exact match, which pads "0.8" to 0.8.0 and so would answer
  // with the line's first release instead of its newest.
  const bare = wanted.replace(/^v(?=\d)/, "");
  const line = /^\d+(?:\.\d+)?(?:\.[x*])?$/i.test(bare) ? bare.replace(/\.[x*]$/i, "") : null;
  let target: PublishedVersion | undefined;
  if (line) {
    target = [...index.versions].reverse().find((v) => stable(v) && v.version.replace(/^v(?=\d)/, "").startsWith(`${line}.`));
  }
  return target ?? index.versions.find((v) => order(v.version, wanted) === 0);
}

interface GoModules {
  /** The module the project imports (and the upgrade starts from). */
  fromModule: string;
  /** The module the target version lives in: a different path across a major. */
  targetModule: string;
  /** Copies of the same module base in other go.mod files, never the from-version. */
  otherModules?: Array<{ module: string; version: string; go_mod: string; requirement: string }>;
  /** Said when the module the code imports is not the path the caller named. */
  choiceNote?: string;
}

/**
 * Go: major versions 2+ are separate module paths. The module the project has
 * is the one named, or an installed module with the same base path; the target
 * lives at the path for the requested major.
 */
export function goModules(pkg: string, installed: InstalledDep[], toVersion: string | undefined, root: string | null = null): GoModules {
  const sameBase = lockedRows(installed).filter((d) => d.ecosystem === "Go" && d.version && goBasePath(d.name) === goBasePath(pkg));
  // The copy that answers the question is the one the importing code's own module requires: a direct
  // (not `// indirect`) requirement, the project's root module first. A nested module's copy (prow's
  // `hack/tools/go.mod` requiring golang-lru/v2 indirectly, while the root module imports v1) is
  // another copy in another module, said by file, never the from-version (fix round a1201, H2).
  const placed = sameBase.flatMap((d) => (d.sourceDirs?.length ? d.sourceDirs : [null]).map((dir) => ({ d, dir, how: goRequirementKind(dir, d.name) })));
  const rank = (x: (typeof placed)[number]) =>
    (x.how === "direct" ? 4 : x.how === "indirect" ? 0 : 2) + (root && x.dir && path.resolve(x.dir) === path.resolve(root) ? 1 : 0);
  const best = [...placed].sort((a, b) => rank(b) - rank(a) || Number(b.d.name === pkg) - Number(a.d.name === pkg) || (goPathMajor(a.d.name) ?? 1) - (goPathMajor(b.d.name) ?? 1))[0];
  const fromModule = best ? best.d.name : pkg;
  const rel = (dir: string | null) => (dir && root ? path.relative(root, dir).replace(/\\/g, "/") || "." : dir ?? "?");
  const others = placed
    .filter((x) => x.d.name !== fromModule)
    .map((x) => ({ module: x.d.name, version: x.d.version as string, go_mod: `${rel(x.dir) === "." ? "" : `${rel(x.dir)}/`}go.mod`, requirement: x.how ?? "unknown" }));
  const fromFile = best ? `${rel(best.dir) === "." ? "" : `${rel(best.dir)}/`}go.mod` : null;
  // Said only when the named path is itself a copy elsewhere (prow: golang-lru/v2 in hack/tools/go.mod).
  const named = others.filter((o) => o.module === pkg);
  const note =
    fromModule !== pkg && best && named.length > 0
      ? `This project's code imports ${fromModule} (${best.d.version}, required${best.how === "direct" ? " directly" : ""} by ${fromFile}); ${pkg} is only ${named.map((o) => `${o.requirement === "indirect" ? "an indirect requirement" : "a requirement"} of ${o.go_mod} (${o.version})`).join(", ")}. This answers the upgrade from ${fromModule} ${best.d.version} to ${pkg}.`
      : null;
  const extra = { ...(others.length > 0 ? { otherModules: others } : {}), ...(note ? { choiceNote: note } : {}) };
  const wanted = toVersion?.trim();
  const major = wanted ? goVersionMajor(wanted.replace(/^v?/, "v")) : (goPathMajor(pkg) ?? null);
  if (major === null || /\+incompatible$/.test(wanted ?? "")) return { fromModule, targetModule: fromModule, ...extra };
  const pathMajor = goPathMajor(fromModule) ?? 1;
  const targetModule = major === pathMajor || (major <= 1 && pathMajor <= 1) ? fromModule : goMajorPath(fromModule, major);
  return { fromModule, targetModule, ...extra };
}

/** How the go.mod in `dir` requires `module`: "direct", "indirect" (`// indirect`), or null when unread. */
function goRequirementKind(dir: string | null, module: string): "direct" | "indirect" | null {
  if (!dir) return null;
  try {
    const mod = parseGoMod(projectReadFileSync(path.join(dir, "go.mod"), "utf8"));
    const req = mod.rawRequires.find((r) => r.module === module);
    return req ? (req.indirect ? "indirect" : "direct") : null;
  } catch {
    return null;
  }
}

function importNameNote(py: PythonImportNames, dist: string): string {
  if (py.source === "installed-metadata") return `Import names read from ${py.evidence}.`;
  if (py.source === "known-mapping") {
    return `${dist} is imported as ${py.names.map((n) => `\`${n}\``).join(" / ")} (a known distribution whose import name differs); no virtualenv metadata (.venv, venv, env) was found to confirm it.`;
  }
  return `No virtualenv metadata for ${dist} was found (.venv, venv, env), and it is not a known distribution with a different import name, so files were matched on \`${py.names[0]}\`: the distribution name with - and . read as _. This is an assumption: if ${dist} installs a different top-level module, these counts are wrong. Create the project's virtualenv so its metadata can be read.`;
}

/** The analysis behind the tool, independent of the MCP server's singletons. */
export async function analyzeUpgradeImpact(
  params: UpgradeImpactParams,
  ctx: UpgradeImpactContext,
): Promise<Record<string, unknown>> {
  // The same reading of a name dependency_check uses (package-name.ts): `"lodash"` is lodash (r7).
  const pkg = typeof params.package === "string" ? unquotePackageName(params.package) : "";
  if (!pkg) return { error: "`package` is required." };
  const eco = chooseEcosystem({ ...params, package: pkg }, ctx.installed, ctx.projectRoot);
  // crates.io: a workspace member's own Cargo.lock is ignored by cargo when the workspace root locks
  // it (gstreamer 0.11.0 came from one; H4), and a dependency the manifests name (`workspace = true`,
  // `gst = { package = "gstreamer" }`) is direct whatever the lockfile rows say.
  const installedRows = typeof eco === "string" && eco === "crates.io" ? cargoRowsAsBuilt(ctx.installed, pkg) : ctx.installed;
  if (typeof eco !== "string") return eco;
  if (!isValidPackageName(pkg, eco)) {
    return { error: `"${pkg}" is not a valid ${eco} ${eco === "Go" ? "module path" : "package name"}.` };
  }
  if (ctx.offline) {
    return { error: "Offline mode (FOURDA_OFFLINE=true): upgrade_impact needs the registry and OSV.dev. Unset FOURDA_OFFLINE to use it." };
  }
  if (eco === "Go") {
    // A spelling the go command would not accept (`..`, `//`, a trailing `/`, a case the module does
    // not declare) is another module to OSV.dev: its advisories would read as none (audit B1).
    const g = await checkGoModulePath(pkg);
    if (!g.ok) return { error: goPathNotCheckedText(pkg, g), not_checked: "module_path", ...(g.canonical ? { canonical_module_path: g.canonical } : {}) };
  }
  const order = versionOrder(eco);
  const go = eco === "Go" ? goModules(pkg, installedRows, params.to_version, ctx.projectRoot) : null;
  const fromName = go?.fromModule ?? pkg;
  const targetName = go?.targetModule ?? pkg;

  let index: RegistryIndex | null;
  let fromIndex: RegistryIndex | null = null;
  try {
    index = await getRegistryIndex(ctx.net, eco, targetName);
    if (go && fromName !== targetName) fromIndex = await getRegistryIndex(ctx.net, eco, fromName);
  } catch (err) {
    return { error: `Could not reach the ${eco} registry: ${(err as Error).message}. Retry later.` };
  }
  if (!index || index.versions.length === 0) {
    if (go && fromName !== targetName) {
      return { error: `${targetName} (the module path major ${goVersionMajor(normalizeVersion(params.to_version ?? "", eco))} of ${fromName} would live at) was not found on the Go module proxy. Check to_version.` };
    }
    return { error: `"${targetName}" was not found on ${eco}. Check the spelling.` };
  }
  const published = index.versions.map((v) => v.version);

  let from = params.from_version ? normalizeVersion(params.from_version, eco) : installedVersion(installedRows, fromName, eco, ctx.projectRoot);
  let fromChoice: string | null = null;
  if (!from) {
    // Only a manifest names it: that requirement is not an installed version, so it is not used as one.
    const declared = declaredRequirements(installedRows, fromName, eco, ctx.projectRoot);
    if (declared.length > 0) {
      const said = declared.map((d) => `${d.requirement} in ${d.declared_in.join(", ") || "a manifest"}`).join("; ");
      return { error: `No lockfile in this project pins "${fromName}": its manifests only require it (${said}), which is not an installed version. Pass from_version, or create the lockfile and ask again.`, declared_requirements: declared };
    }
    const earlier = earlierNameCandidates(installedRows, fromName, eco);
    return {
      error: `No installed version of "${fromName}" found in this project's lockfiles. Pass from_version.${earlier.length > 0 ? ` The project depends on ${earlier.map((d) => `"${d.name}" ${d.version}`).join(", ")}, which shares a name with ${fromName} and may be its earlier name or module path: ask about ${earlier.length === 1 ? "it" : "them"} by name, or pass from_version to compare from ${earlier.length === 1 ? "its" : "a"} version.` : ""}`,
      ...(earlier.length > 0 ? { similar_dependencies: earlier.map((d) => ({ name: d.name, version: d.version })) } : {}),
    };
  }
  if (!isReadableVersion(from, eco)) {
    return { error: `from_version "${from}" is not a readable ${eco === "PyPI" ? "PEP 440" : "semantic"} version.` };
  }

  // "latest" is the newest stable release, as for no to_version at all (r7: it said "not published ... Nearest published versions: .").
  const askedLatest = typeof params.to_version === "string" && /^latest$/i.test(params.to_version.trim());
  const wanted = params.to_version && !askedLatest ? normalizeVersion(params.to_version, eco) : null;
  const target = pickTarget(index, eco, wanted);
  if (!target) {
    if (wanted) {
      return { error: await notPublishedText(ctx, eco, index, targetName, wanted, published) };
    }
    return { error: `"${targetName}" has no stable, non-yanked release on ${eco}. Pass to_version.` };
  }
  const to = target.version;
  const pathChange = go !== null && fromName !== targetName;
  // Several copies, one already at the target: the question is about the others (syn 1.0.109 in three
  // workspace members, 3.0.3 in a fourth, was answered "nothing to upgrade"; H3). The oldest copy older
  // than the target, a direct one first, is the from-version, and the answer says so.
  if (!pathChange && !params.from_version && (order(from, to) ?? 0) >= 0) {
    const older = lockedRows(installedRows).filter((d) => d.ecosystem === eco && d.version && sameUpgradeName(d.name, fromName, eco) && (order(d.version, to) ?? 0) < 0);
    if (older.length > 0) {
      const pool = older.some((d) => d.isDirect) ? older.filter((d) => d.isDirect) : older;
      const pick = pool.reduce((a, b) => ((order(b.version!, a.version!) ?? 0) < 0 ? b : a));
      const rel = (dirs?: string[]) => [...new Set((dirs ?? []).map((d) => (ctx.projectRoot ? path.relative(ctx.projectRoot, d).replace(/\\/g, "/") || "." : d)))].join(", ");
      fromChoice = `This project has ${fromName} ${from}, already at or past ${to}, and older copies (${[...new Set(older.map((d) => d.version))].join(", ")}); this answers the upgrade of the oldest ${pick.isDirect ? "direct " : ""}one, ${pick.version}${pick.sourceDirs?.length ? ` (locked in ${rel(pick.sourceDirs)})` : ""}. Pass from_version for another copy.`;
      from = pick.version!;
    }
  }
  if (!pathChange && (order(from, to) ?? 0) >= 0) {
    // Already on the newest stable release is an answer, not a failed call. It is about newer releases
    // only, and says so: request 2.88.2 (deprecated, with advisories no release fixes) and ip 2.0.1
    // were answered "nothing to upgrade" and nothing else, which reads as "nothing wrong" (audit
    // 2026-12-20, F-UI-1). Nothing more is looked up for it: the tools that answer that are named.
    if (!wanted) {
      return {
        package: index.name,
        ecosystem: eco,
        from_version: from,
        to_version: from,
        up_to_date: true,
        newest_stable: to,
        ...(go ? await newerGoMajor(ctx.net, fromName) : {}),
        summary: `${index.name} ${from} is already at or past the newest stable release (${to}); nothing to upgrade. This is about newer releases only: it says nothing about advisories on ${from}, or a deprecation of it, which were not looked up here; vulnerability_scan, or dependency_check on ${index.name} ${from}, answers that.`,
      };
    }
    // A downgrade is refused, and what is known against the target is said with it (r7: it was
    // refused with no word that the release asked for is vulnerable).
    const facts = to !== from ? await getOsvRecordFacts(ctx.net, eco, index.name, to) : null;
    return { error: `from_version ${from} is not older than to_version ${to}: nothing to upgrade. Pass a newer to_version.${facts ? ` ${targetFactsText(index.name, to, facts)}` : ""}` };
  }

  const allowPre = isPrerelease(to, eco);
  const keep = (v: PublishedVersion) => allowPre || !isPrerelease(v.version, eco);
  // Across a Go major the releases crossed are the rest of the old module's line, then the new module's up to the target.
  const oldLine = pathChange ? (fromIndex?.versions ?? []).filter((v) => (order(v.version, from) ?? 0) > 0 && keep(v)) : [];
  const newLine = index.versions.filter(
    (v) => (pathChange || (order(v.version, from) ?? 0) > 0) && (order(v.version, to) ?? 1) <= 0 && keep(v),
  );
  const between = [...oldLine, ...newLine];

  let origin: GoInfo["Origin"] | null = null;
  if (go) {
    origin = (await enrichGoVersions(ctx.net, targetName, newLine, target).catch(() => ({ origin: null }))).origin;
    if (oldLine.length > 0) await enrichGoVersions(ctx.net, fromName, oldLine, null, 10).catch(() => undefined);
  }
  const goOrigin = go ? thirdPartyUrl(origin?.URL) : null;
  const repository = goOrigin && /github\.com/i.test(goOrigin) ? goOrigin : index.repository;

  const py = eco === "PyPI" ? pythonImportNames(ctx.projectRoot, index.name) : null;
  // npm: what the target exact-pins or narrowly ranges is installed with it, so its advisories come
  // too (pre-publish round 10, W6: express 4.21.2 pins qs 6.13.0, body-parser 1.20.3 and
  // path-to-regexp 0.1.12, and the answer said no advisory remained). A release the index says
  // holds nothing needs no lookup; an index without the facts is judged, never assumed clean.
  const holds = eco === "npm" && (index.heldSpecs === undefined || Boolean(index.heldSpecs[to]));
  const upType = upgradeType(semverish(from, eco), semverish(to, eco));
  // A major upgrade looks for migration guides, crossed X.0.0 notes and same-repository packages.
  // A pre-release target on a later major (diesel 1.4.8 -> 2.0.0-rc.0; H4) crosses that major too.
  const crossesMajor = upType === "major" || (upType === "prerelease" && majorsCrossed(withoutTail(semverish(from, eco), /-/g), withoutTail(semverish(to, eco), /-/g)) > 0);
  const span = crossesMajor ? parseSpan(semverish(from, eco), semverish(to, eco)) : null;
  // Where reading GitHub releases may stop: the earliest registry publish time in (from, to], pre-releases included.
  const publishedInRange = [
    ...(pathChange ? (fromIndex?.versions ?? []).filter((v) => (order(v.version, from) ?? 0) > 0) : []),
    ...index.versions.filter((v) => (pathChange || (order(v.version, from) ?? 0) > 0) && (order(v.version, to) ?? 1) <= 0),
  ];
  const since = publishedInRange.map((v) => v.published).filter((p): p is string => Boolean(p)).sort()[0] ?? null;
  const mode = ctx.github ?? "off";
  // One GitHub allowance for the call, inside its budget, shared by the package and its related packages.
  const github = mode === "off" ? null : createGithubSession(ctx.net, mode, withinCallBudget(GITHUB_ALLOWANCE_MS, 4_000));
  // npm's version document (gitHead, repository.directory, dependencies), asked for only when needed.
  let npmFactsOnce: Promise<TargetFacts | null> | null = null;
  const npmFacts = () => (npmFactsOnce ??= eco === "npm" ? npmTargetFacts(ctx.net, index.name, to) : Promise.resolve(null));
  const goSha = origin?.Hash && /^[0-9a-f]{40}$/.test(origin.Hash) ? origin.Hash : null;
  const goDir = origin?.Subdir && /^[\w.@+-]+(?:\/[\w.@+-]+)*$/.test(origin.Subdir) ? origin.Subdir : null;
  // The local code scan runs alongside the network reads, not after them.
  const [resolved, advFrom, advTo, firstScan, heldImpact, relatedFound] = await Promise.all([
    resolveChangelog({
      net: ctx.net,
      index,
      target,
      from,
      to,
      firstInRange: between[0]?.version ?? to,
      order,
      github,
      repository,
      tagPrefix: go ? goTagPrefix(targetName, to, origin) : null,
      ...(go ? { sha: goSha, dir: goDir } : { facts: () => npmFacts().then((f) => (f ? { sha: f.gitHead, dir: f.directory } : null)) }),
      since,
      rangeVersions: between.map((v) => v.version),
      publishedInRange: publishedInRange.map((v) => v.version),
      ...(fromIndex && fromIndex !== index ? { knownVersions: fromIndex.versions.map((v) => v.version) } : {}),
      span,
    }),
    getOsvAdvisories(ctx.net, eco, fromIndex?.name ?? index.name, from),
    getOsvAdvisories(ctx.net, eco, index.name, to),
    ctx.projectRoot
      ? scanCallSites(ctx.projectRoot, eco === "Go" ? fromName : index.name, eco, { importNames: py?.names ?? (eco === "crates.io" ? cargoImportNames(installedRows, index.name, ctx.projectRoot) : undefined) })
      : Promise.resolve<CallSiteReport>({ total_files: 0, files: [], symbols_used: [] }),
    holds ? judgeTargetHeld(ctx.held, index.name, from, to) : Promise.resolve<HeldImpact | null>(null),
    span
      ? resolveRelated({ net: ctx.net, ecosystem: eco, pkg: index.name, to, repository, installed: lockedRows(installedRows), github, npmFacts }).catch(() => null)
      : Promise.resolve(null),
  ]);
  // A same-repository package the project itself depends on that has no release on the target's line.
  const behindAll = span ? await findLeftBehind({ net: ctx.net, ecosystem: eco, pkg: index.name, repository, to, installed: lockedRows(installedRows) }).catch(() => []) : [];
  // Not left behind when the target itself still requires it (tracing ^0.1 under tracing-subscriber 0.3; H5).
  const targetReqs = behindAll.length > 0 ? await targetRequirements(ctx.net, eco, index.name, to, eco === "npm" ? await npmFacts().catch(() => null) : null).catch(() => null) : null;
  const leftBehind = behindAll.filter((l) => targetReqs !== null && !targetReqs.some((r) => sameUpgradeName(r.name, l.name, eco)));
  // PyPI: when the import name was a guess (no virtualenv metadata), the archive's own top-level
  // names decide it (ruamel.yaml is imported as `ruamel`, python-telegram-bot as `telegram`; H4).
  let yourCode = firstScan;
  let importFrom: { names: string[]; note: string } | null = null;
  const top = resolved.pyTopLevel;
  if (py && py.source !== "installed-metadata" && top && top.length > 0 && ctx.projectRoot && top.join(",") !== py.names.join(",")) {
    yourCode = await scanCallSites(ctx.projectRoot, index.name, eco, { importNames: top });
    importFrom = { names: top, note: `Import names read from the ${to} archive (${top.length === 1 ? "its top-level package" : "its top-level packages"}: ${top.join(", ")}); no virtualenv metadata was found to confirm them.` };
  }
  const { changelog, range } = resolved;
  // The release named clean in its place is asked of OSV.dev by itself too: the planner's search
  // judged it from the package's advisory list, and a name this tool gives is one an agent writes.
  const firstCleanOwn = heldImpact?.status === "affected" && heldImpact.firstClean ? await getOsvAdvisories(ctx.net, eco, index.name, heldImpact.firstClean) : undefined;
  const heldNote = heldImpact ? heldImpactText(to, heldImpact, firstCleanOwn) : null;
  const heldFields: Record<string, unknown> = !heldImpact
    ? {}
    : heldImpact.status === "unchecked"
      ? { held_dependencies_unchecked: heldImpact.reason, held_note: heldNote }
      : {
          held_dependencies_affected: heldAffectedRows(heldImpact.affected),
          first_clean_release: heldImpact.firstClean && Array.isArray(firstCleanOwn) && firstCleanOwn.length === 0 ? heldImpact.firstClean : null,
          held_note: heldNote,
        };

  // Cargo features this project enables on the crate: a renamed or removed one is a breaking change symbols cannot see.
  const featuresRead = eco === "crates.io" ? readCargoFeatures(ctx.projectRoot, index.name, installedRows) : null;
  const features = featuresRead?.features ?? [];
  // Not every manifest was read: the list, an empty one too, is of a part of the project, and says so.
  const featuresPart = featuresRead ? cargoFeaturesPartNote(featuresRead) : null;
  // An enabled feature the target no longer offers makes cargo refuse the upgrade: named, or null when the target's features were not read.
  const removedFeatures = features.length > 0 ? await targetCargoFeatures(ctx.net, index.name, to).then((offered) => (offered ? featuresMissing(features, offered) : null)) : undefined;
  const featureNote =
    removedFeatures && removedFeatures.length > 0
      ? `This project enables ${removedFeatures.length === 1 ? "feature" : "features"} ${removedFeatures.map((f) => `"${f}"`).join(", ")} on ${index.name}, which ${index.name} ${to} does not offer: cargo refuses the upgrade ("unrecognized feature") until the manifest's features are changed.`
      : null;
  const format: ResponseFormat = params.response_format === "detailed" ? "detailed" : "concise";
  const starts = span ? crossedMajorStarts(span, to, publishedInRange.map((v) => v.version)) : [];
  // Matched against every symbol the code uses, not the capped list it prints.
  const symbolsAll = yourCode.allSymbols ?? yourCode.symbols_used;
  // Guides, related packages and (on a major) changelog entries are matched against what this project uses:
  // its imports, and the member names its importing files call.
  const removedAt = range.sections.filter((s) => s.entries.some((e) => removesUnnamedDeprecations(e.text))).map((s) => s.version);
  const wantsNames = span !== null || removedAt.length > 0;
  const projectNames = wantsNames ? await projectNamesUsed(ctx.projectRoot, yourCode.files) : new Set<string>();
  const shaped = shapeChangelog(range.sections, symbolsAll, format, features, {
    pkg: index.name,
    ...(span !== null ? { calledNames: projectNames } : {}),
    majorStart: (v) => starts.some((x) => order(v, x) === 0 || order(v.replace(/^(v?\d+(?:\.\d+)*)[^]*$/, "$1"), x) === 0),
    prerelease: (v) => isPrerelease(v, eco),
    supplemented: new Set(resolved.supplemented),
  });
  // A section's date is the registry's publish date for that version, or none: a heading's or a
  // release's own date contradicted the registry (cheerio rc.3; H5).
  const publishedOn = new Map<string, string>();
  for (const v of [...(fromIndex?.versions ?? []), ...index.versions]) if (v.published) publishedOn.set(v.version.replace(/^v/, ""), v.published.slice(0, 10));
  for (const s of shaped.sections) s.date = publishedOn.get(s.version.replace(/^v/, "")) ?? null;
  // A release section whose version the registry never published is said to be so (notify's shared
  // changelog read "## debouncer-full 0.3.1" as a release of notify-debouncer-mini; H6).
  const known = [...(fromIndex?.versions ?? []), ...index.versions].map((v) => v.version);
  for (const s of shaped.sections) {
    if (s.prerelease || s.from_source || known.some((k) => order(k, s.version) === 0 || k.replace(/^v/, "") === s.version.replace(/^v/, ""))) continue;
    s.not_in_registry = true;
  }
  // Route and pattern syntax the upgrade retires, found in this project's string literals.
  const literal = await flagOldSyntax(shaped.sections, yourCode.files, ctx.projectRoot);
  // The project's own string literals (routes, paths, URLs) are not identifiers of this package: they
  // stay on the entries (matched_literals) but no longer count as touching the code (pdfjs, three; H4).
  void literal;
  for (const s of shaped.sections) for (const e of s.entries) if (e.matched_literals && !e.matched_symbols?.length && !e.matched_features?.length) delete e.touches_your_code;
  const counted = changelog.found && range.sections.length > 0;
  const advisoriesFixed = advFrom && advTo ? advFrom.filter((id) => !advTo.includes(id)) : null;
  // One vulnerability listed under a GO- and a GHSA- id is one advisory fixed (upgrade-impact-advisories.ts).
  const advisoriesFixedCount = advisoriesFixed ? await countFixedAdvisories(ctx.net, eco, fromIndex?.name ?? index.name, from, advisoriesFixed) : null;
  // Those the target keeps, counted alike, for the summary's sentence (F-UI-2).
  const advisoriesRemainingCount = advTo && advTo.length > 0 ? await countRemainingAdvisories(ctx.net, eco, index.name, to, advTo) : 0;

  const guides = span ? shapeGuides(resolved.guides, { span, symbols: symbolsAll, projectNames, format, pkg: index.name }) : [];
  const earlier = removedAt.length > 0 && changelog.sections ? deprecationsBefore(changelog.sections, from, order, symbolsAll, projectNames, range.sections.flatMap((s) => s.entries.filter((e) => removesUnnamedDeprecations(e.text)).map((e) => ({ version: s.version, text: quoteThirdParty(e.text) || e.text }))).slice(0, 3), index.name) : null;
  const related = relatedFound ? shapeRelated(relatedFound, symbolsAll, projectNames, { source: changelog.source, url: changelog.url, file: changelog.file, entryTexts: new Set(range.sections.flatMap((s) => s.entries.map((e) => e.text))) }) : null;

  const copies = params.from_version ? null : installedCopies(installedRows, fromName, eco, ctx.projectRoot);
  const declared = params.from_version ? [] : declaredRequirements(installedRows, fromName, eco, ctx.projectRoot);
  const changelogFrom =
    changelog.source === "github-releases"
      ? "GitHub release notes"
      : changelog.source === "github-file"
        ? "the changelog the project links on GitHub"
        : changelog.source === "repository-file"
          ? `${changelog.file} in the repository`
          : null;
  const githubProblem = typeof resolved.github_fallback?.unavailable === "string" ? resolved.github_fallback.unavailable : null;
  return finishAnswer({
    package: index.name,
    ecosystem: eco,
    from_version: from,
    to_version: to,
    ...(fromChoice ? { from_version_note: fromChoice } : {}),
    ...(pathChange
      ? {
          module_path_change: {
            from: fromName,
            to: targetName,
            note: `Go major versions 2 and up are separate modules: every import of ${fromName} must change to ${targetName} (go get ${targetName}@${to}). Both majors can be built side by side while migrating.`,
            ...(go?.choiceNote ? { which_module: go.choiceNote } : {}),
          },
        }
      : {}),
    ...(go?.otherModules ? { other_module_copies: go.otherModules, other_module_copies_note: "Copies of the same module in other go.mod files of this repository (another module each): not the from-version." } : {}),
    ...(copies
      ? {
          installed_copies: copies,
          installed_copies_note: `This project has ${copies.length} versions of ${index.name}; from_version is the ${copies.some((c) => c.direct) ? "direct dependency" : "copy (none is marked direct)"} locked nearest the project root, the oldest there (${from}). Pass from_version for another copy.`,
        }
      : {}),
    ...(declared.length > 0
      ? {
          declared_requirements: declared,
          declared_requirements_note: `Where no lockfile covers a manifest, it only requires ${index.name} (${declared.map((d) => `${d.requirement} in ${d.declared_in.join(", ") || "a manifest"}`).join("; ")}): a requirement, not an installed copy, so it is not counted as one and from_version comes from the lockfile.`,
        }
      : {}),
    versions_between: between.slice(-MAX_LISTED_VERSIONS).map((v) => ({
      version: v.version,
      published: v.published,
      ...(v.deprecated ? { deprecated: quoteThirdParty(v.deprecated) || "deprecated" } : {}),
      ...(v.yanked ? { yanked: true } : {}),
    })),
    ...(between.length > MAX_LISTED_VERSIONS ? { versions_between_note: `showing the newest ${MAX_LISTED_VERSIONS} of ${between.length}` } : {}),
    version_count: between.length,
    upgrade_type: upType,
    ...(upType === "prerelease" && crossesMajor ? { crosses_major: true, crosses_major_note: `${to} is a pre-release of a later major than ${from}: the upgrade crosses that major` } : {}),
    changelog: changelog.found
      ? {
          found: true,
          file: changelog.file,
          ...(changelog.source && changelog.source !== "archive" ? { source: changelog.source, url: changelog.url } : {}),
          covers_range: range.coversRange,
          ...(range.coversRange ? { covers_range_means: "a notes section was found for every published release in the range; it does not mean every breaking change is listed" } : {}),
          ...(changelog.note ? { note: changelog.note } : {}),
          ...(changelog.incomplete ? { incomplete: changelog.incomplete } : {}),
          ...(resolved.prereleaseNote ? { prerelease_note: resolved.prereleaseNote } : {}),
          ...(resolved.supplemented.length > 0 ? { supplemented_note: `The notes of ${resolved.supplemented.join(", ")} are not in ${changelog.file}; they were read from GitHub releases (from_source on each).` } : {}),
          ...compactSections(shaped.sections, format, (resolved.rawDocuments ?? []).map((d) => ({ text: d.text, versions: d.versions_mentioned }))),
          ...(shaped.truncated ? { truncated: shaped.truncated } : {}),
          ...(shaped.duplicates ? { duplicates_omitted: shaped.duplicates } : {}),
        }
      : { found: false, ...(changelog.file ? { file: changelog.file } : {}), reason: changelog.reason, ...(resolved.prereleaseNote ? { prerelease_note: resolved.prereleaseNote } : {}) },
    changelog_sources: resolved.sources,
    ...(resolved.github_fallback ? { github_fallback: resolved.github_fallback } : {}),
    ...(resolved.rawDocuments && resolved.rawDocuments.length > 0
      ? {
          raw_documents: resolved.rawDocuments,
          raw_documents_note: "These documents name versions in this range whose notes this tool did not read into entries (status says whether the document could not be split by version at all, or was split but has no entries read for these versions): shown is their top and the text around each mention of a range version, as upstream wrote it. Open the path for the rest.",
        }
      : {}),
    ...(guides.length > 0 ? { migration_guides: guides } : {}),
    ...(resolved.pointsElsewhere ? { notes_point_elsewhere: resolved.pointsElsewhere } : {}),
    ...(leftBehind.length > 0
      ? {
          same_repository_left_behind: leftBehind.map((l) => ({ package: l.name, installed: l.installed, newest_release: l.newest })),
          same_repository_left_behind_note: `Read from the registry: ${leftBehind.map((l) => `${l.name} (a direct dependency of this project, published from the same repository as ${index.name}) has no version on the ${lineLabel(to)} line, pre-releases included; its newest is ${l.newest}`).join("; ")}. What that means for the upgrade is not stated by upstream here: check the changelog and guides for the name.`,
        }
      : {}),
    ...(related && related.related.length > 0 ? { related_packages: related.related } : {}),
    ...(related?.note ? { related_packages_note: related.note } : {}),
    ...(earlier ? { deprecations_removed: earlier } : {}),
    // Without changelog entries for these releases the counts are unknown, not
    // zero: an agent eval read "0 breaking changes" on vite 7 -> 8 as "nothing
    // breaks" (2026-10-02), and semver 7.0.0 ships a changelog that stops at 6.3.0.
    breaking_changes_count: counted ? shaped.breaking : null,
    deprecations_count: counted ? shaped.deprecations : null,
    // Only entries that cite an advisory id: an entry classified "security" from its wording alone
    // counted documentation changes (MUI 4, fiber 6; fix round a1201, H3).
    // The entries of that kind, all of them (pre-cap): a count other than the list's is a contradiction (echo 9 vs 18; H5).
    security_fixes_count: counted ? shaped.security : null,
    ...(counted && !range.coversRange
      ? { counts_note: "The changelog does not cover every release in this range; the counts are lower bounds." }
      : {}),
    your_code: py
      ? importFrom
        ? { ...yourCode, import_names: importFrom.names, import_name_source: "archive", import_name_note: importFrom.note }
        : { ...yourCode, import_names: py.names, import_name_source: py.source, import_name_note: importNameNote(py, index.name) }
      : features.length > 0 || featuresPart !== null
        ? {
            ...yourCode,
            cargo_features: features,
            ...(features.length > 0 ? { cargo_features_removed: removedFeatures ?? null } : {}),
            ...(removedFeatures === null || featuresPart !== null
              ? { cargo_features_note: [removedFeatures === null ? `whether ${index.name} ${to} still offers these features was NOT CHECKED (the crates.io index could not be read)` : null, featuresPart].filter((n) => n !== null).join("; ") }
              : {}),
          }
        : yourCode,
    advisories_fixed: advisoriesFixed,
    ...(advisoriesFixed && advisoriesFixedCount !== null && advisoriesFixedCount < advisoriesFixed.length
      ? { advisories_fixed_note: `${advisoriesFixed.length} ids, ${advisoriesFixedCount} ${advisoriesFixedCount === 1 ? "advisory" : "advisories"}: OSV.dev lists one advisory under more than one id (aliases such as a GO- and a GHSA- record), and the summary counts each advisory once` }
      : {}),
    // The package's own advisories; what the target holds is in held_dependencies_affected (W6).
    advisories_remaining: advTo,
    ...(advFrom === null || advTo === null ? { advisories_note: "OSV.dev could not be reached; advisory fields are null, not empty." } : {}),
    ...heldFields,
    release_notes_url: thirdPartyUrl(releaseNotesUrl(repository)) ?? thirdPartyUrl(index.changelogLinks?.[0]) ?? null,
    _meta: {
      ...impactSources(ctx.net.contacted),
      untrusted_text: UNTRUSTED,
      ...(counted ? { classification: CLASSIFICATION } : {}),
    },
    summary: `${summarize({
      pkg: index.name,
      from: semverish(from, eco),
      to: semverish(to, eco),
      fromLabel: from,
      toLabel: to,
      releases: between.length,
      majorLines: countMajorLines(publishedInRange.map((v) => v.version), semverish(from, eco)),
      rawDocuments: (resolved.rawDocuments ?? []).map((d) => `${d.path} (${d.source})`),
      breaking: shaped.breaking,
      breakingShown: shaped.sections.reduce((n, s) => n + s.entries.filter((e) => e.kind === "breaking").length, 0),
      introducedAdvisories: advFrom && advTo ? advTo.filter((id) => !advFrom.includes(id)) : [],
      touching: shaped.touching,
      touchingSymbols: shaped.touchingSymbols,
      changelog: !changelog.found ? "missing" : !counted ? "no_entries" : range.coversRange ? "complete" : "partial",
      changelogFrom,
      githubHint: resolved.github_fallback?.how_to_enable
        ? "GitHub was not read because FOURDA_GITHUB_CHANGELOG is off; unset it or set it to true to read the repository's changelog, guides and release notes (see github_fallback)"
        : null,
      searched: searchedText(resolved.sources),
      guides: guides.map((g) => {
        const touching = g.sections.filter((x) => x.touches_your_code).length;
        return `${g.path} (${g.source === "archive" ? "package archive" : "repository"}${g.kind === "general" ? ", general upgrade advice, not about these versions" : ""}${touching > 0 ? `, ${touching} section${touching === 1 ? "" : "s"} name${touching === 1 ? "s" : ""} what your code uses` : ""})`;
      }),
      related: [...(copies && copies.length > 1 && !fromChoice ? [`${copies.length} versions are installed; from_version ${from} is the copy locked nearest the project root (see installed_copies)`] : []), ...(fromChoice ? [`from_version ${from} is the oldest copy older than ${to} (another copy is already at or past it): see from_version_note`] : []), ...(go?.choiceNote ? [`the from-version is the copy the code imports (${fromName}); ${pkg} ${go.otherModules?.filter((o) => o.module === pkg).map((o) => `${o.version} is only ${o.requirement === "indirect" ? "an indirect requirement" : "a requirement"} of ${o.go_mod}`).join(", ")}: see module_path_change.which_module`] : []), ...(resolved.pointsElsewhere ? [resolved.pointsElsewhere] : []), ...(leftBehind.length > 0 ? [`${leftBehind.map((l) => l.name).join(", ")} (same repository, a direct dependency) ${leftBehind.length === 1 ? "has" : "have"} no version on the ${lineLabel(to)} line in the registry: see same_repository_left_behind`] : []), ...(earlier ? [`${earlier.entries.length} deprecation${earlier.entries.length === 1 ? "" : "s"} announced before ${from} name${earlier.entries.length === 1 ? "s" : ""} code your code imports from ${index.name}, and a later entry says deprecated code was removed: see deprecations_removed`] : []), ...(related?.clauses ?? [])],
      githubProblem,
      advisoriesFixed: advisoriesFixedCount,
      advisoriesRemaining: advisoriesRemainingCount,
      pathChange: pathChange ? { from: fromName, to: targetName, files: yourCode.total_files } : null,
      held: heldNote,
    })}${featureNote ? ` ${featureNote}` : ""}`,
  });
}

/** A version's release line as people write it: 8.2.1 -> "8.x", 0.7.6 -> "0.7.x". */
function lineLabel(v: string): string {
  const m = /^v?(\d+)\.(\d+)/.exec(v);
  return m ? (m[1] === "0" ? `0.${m[2]}.x` : `${m[1]}.x`) : v;
}

/**
 * An in-range entry that says code deprecated earlier is now gone without naming it: Werkzeug 3.0.0
 * "Remove previously deprecated code", Pillow 10.0.0 "Remove deprecations for Pillow 10.0.0", Bun
 * "Remove all deprecations from Bun SDK", "The following old deprecated code was removed". Not a
 * removal that names what goes ("Remove deprecated `jest.genMockFromModule()`"), nor a future one
 * ("is deprecated and will be removed"). Wordings collected from the Track E, H and H2 upstream texts.
 */
export function removesUnnamedDeprecations(text: string): boolean {
  if (/\b(?:will|to)\s+be\s+removed\b|\bin a (?:future|later|next)\b|\bare now errors\b/i.test(text)) return false;
  // Not code: warnings dropped ("Drop deprecation warnings"), or documentation tidied ("Remove deprecated arguments from docs"; PyJWT 2.0.0, H3).
  if (/\bdeprecation warnings?\b(?![^.]*\bthat\b)/i.test(text) && !/\bcode that issued\b/i.test(text)) return false;
  if (/\bfrom (?:the )?(?:docs|documentation|readme|examples?)\b/i.test(text)) return false;
  const says =
    /\b(?:remov\w*|drop\w*|delet\w*)\s+(?:all\s+|the\s+|of\s+|support\s+for\s+)*(?:previously\s+|long[-\s]?|old\s+)?deprecat\w*/i.test(text) ||
    /\bdeprecat\w*\s+(?:\w+\s+){0,3}(?:(?:has|have|were|was|are|is)\s+)?(?:been\s+)?removed\b/i.test(text) ||
    /\bremov\w*\s+(?:of\s+)?(?:things|code|features?|apis?|functionality)\s+that\s+(?:were|was|had been|issued)\s+(?:\w+\s+)?deprecat/i.test(text) ||
    /\bdeprecated and removed\b/i.test(text);
  if (!says) return false;
  // A removal that names what goes in code formatting needs no earlier notes (issue and PR roles are not names).
  return !/`[^`\s][^`]*`/.test(text.replace(/:(?:pr|issue|user|ref|doc):`[^`]*`/g, ""));
}

/**
 * The deprecations a release at or before `from` announced that this project's code still uses, for an
 * upgrade whose in-range notes only say "Remove previously deprecated code": the names that break
 * are in the older section (Werkzeug 2.3.0 deprecated `werkzeug.urls.url_quote` and
 * `Response.charset`; 3.0.0 removed them). Null when none touches the project.
 */
function deprecationsBefore(
  sections: ChangelogSection[],
  from: string,
  order: (a: string, b: string) => number | null,
  symbols: string[],
  names: ReadonlySet<string>,
  removal: Array<{ version: string; text: string }>,
  pkgName?: string,
): { note: string; entries: Array<{ version: string; text: string; under?: string; matched: string[] }> } | null {
  const fromMajor = Number(/^v?(\d+)/.exec(from)?.[1] ?? NaN);
  const out: Array<{ version: string; text: string; under?: string; matched: string[] }> = [];
  for (const s of sections) {
    if ((order(s.version, from) ?? 1) > 0) continue;
    const major = Number(/^v?(\d+)/.exec(s.version)?.[1] ?? NaN);
    // The installed major's line: what a major removes is what its predecessor line deprecated.
    if (Number.isFinite(fromMajor) && Number.isFinite(major) && major !== fromMajor) continue;
    for (const e of s.entries) {
      const text = [e.text, ...(e.details ?? [])].join(" ");
      // The entry itself announces a deprecation (not a refactor that mentions one in passing, not an earlier removal).
      if (!/deprecat/i.test(e.text) || removesUnnamedDeprecations(e.text) || (/\bremov/i.test(e.text) && !/\b(?:will|to)\s+be\s+removed\b/i.test(e.text))) continue;
      const matched = [...new Set([...relevantSymbols(text, symbols, pkgName), ...codeNames("", text).filter((n) => names.has(n) && distinctiveName(n)), ...memberShapedNames(text, new Set(symbols)).filter((n) => names.has(n))])];
      if (matched.length === 0) continue;
      out.push({ version: s.version, text: e.text, ...(e.under ? { under: e.under } : {}), matched: matched.slice(0, 6) });
      if (out.length >= 12) break;
    }
    if (out.length >= 12) break;
  }
  if (out.length === 0) return null;
  return {
    note: `This tool's reading, not upstream's statement: ${removal.map((r) => `${r.version} says "${r.text}"`).join("; ")}. Listed are the deprecations announced at or before ${from} (the installed version) whose text names, as code, something your code imports from or calls on this package (matched on each). Whether each is among what was removed is not stated here: read them against the removal.`,
    entries: out,
  };
}

/**
 * Concise: the releases whose entries are all left out (or that have none) are listed in one line
 * each, not as empty sections. clap 3 -> 4 crosses 164 releases; its concise answer carried 164
 * sections for 61 entries shown, 13 KB of the 38 (fix round a1201). Detailed keeps every section.
 */
function compactSections(sections: ReportSection[], format: ResponseFormat, raw: Array<{ text: string; versions: string[] }> = []): Record<string, unknown> {
  if (format !== "concise") return { sections };
  // A release whose notes are kept raw (not split into entries) is shown: its text is the delivery.
  const shown = sections.filter((s) => s.entries.length > 0 || s.raw_text);
  const hidden = sections.filter((s) => s.entries.length === 0 && !s.raw_text);
  if (hidden.length === 0) return { sections };
  const left = (s: ReportSection) => {
    const flagged = s.omitted_flagged ?? 0;
    const plain = s.omitted_changes ?? 0;
    if (flagged + plain === 0) {
      // Each entry repeats one first read under a newer release: said so, not "the same entries" (the bodies may differ; H6).
      const shownThere = (s.same_entries_as ?? []).filter((v) => shown.some((x) => x.version === v && x.entries.length > 0));
      if (s.same_entries_as?.length) return `${s.version}: each entry also appears under ${s.same_entries_as.join(", ")}${shownThere.length === s.same_entries_as.length ? " (shown there)" : ""}`;
      if (s.raw_text) return `${s.version}: notes kept raw`;
      // A release this parse read as empty whose text raw_documents holds is not "no entries" (ginkgo 2.23.1; H6).
      if (raw.some((d) => d.versions.some((v) => v.replace(/^v/, "") === s.version.replace(/^v/, "")))) return `${s.version}: no entries read; its text is in raw_documents`;
      return `${s.version}: no entries`;
    }
    return `${s.version}: ${[flagged > 0 ? `${flagged} flagged` : null, plain > 0 ? `${plain} plain` : null].filter(Boolean).join(", ")} left out`;
  };
  return {
    sections: shown,
    releases_not_shown: hidden.map(left),
    releases_not_shown_note: `${hidden.length} release${hidden.length === 1 ? " has" : "s have"} no entry in this concise answer (each line says how many were left out, or that it has none); response_format "detailed" lists them.`,
  };
}

/**
 * The changelog sources read, in a few words for the summary: "package archive: none; repository
 * file: none; GitHub releases: covers part". Null when only the archive was read.
 */
function searchedText(sources: SourceRecord[]): string | null {
  const changelogSources = sources.filter((s) => s.source === "archive" || s.source === "repository file" || s.source === "repository" || s.source === "GitHub releases");
  if (changelogSources.length <= 1) return null;
  const word: Record<SourceRecord["status"], string> = { covers: "covers the range", part: "covers part", none: "none", found: "found", unread: "could not be read", cut: `not read past page ${RELEASE_PAGES}, before this range`, raw: "some releases' text returned raw" };
  const label: Record<string, string> = { archive: "package archive", "repository file": "repository changelog file", repository: "repository", "GitHub releases": "GitHub releases" };
  return changelogSources.map((s) => `${label[s.source] ?? s.source}: ${word[s.status]}`).join("; ");
}

/** A newer major of a Go module lives at another path: say so when the module is already at its newest release. */
async function newerGoMajor(net: UpgradeNet, module: string): Promise<Record<string, unknown>> {
  const next = goMajorPath(module, (goPathMajor(module) ?? 1) + 1);
  try {
    const idx = await getRegistryIndex(net, "Go", next);
    const stable = idx ? [...idx.versions].reverse().find((v) => !isPrerelease(v.version, "Go")) : undefined;
    return stable
      ? { newer_major_module: { module: next, newest_stable: stable.version, note: `A newer major is published as a separate module: ${next}. Pass to_version "${stable.version}" to see what moving to it changes.` } }
      : {};
  } catch {
    return {};
  }
}

const caches = new WeakMap<object, LiveCache>();

function cacheFor(db: FourDADatabase | null): LiveCache | null {
  try {
    const raw = db?.getRawDb();
    if (!raw) return null;
    let cache = caches.get(raw);
    if (!cache) {
      cache = new LiveCache(raw);
      caches.set(raw, cache);
    }
    return cache;
  } catch {
    return null; // a closed database: run uncached rather than fail (a read-only one uses the server cache file)
  }
}

export async function executeUpgradeImpact(
  db: FourDADatabase | null,
  params: UpgradeImpactParams,
  liveIntel: LiveIntelligence | null,
): Promise<Record<string, unknown>> {
  // Re-resolved first: which names are private follows the files too (an index added to a requirements
  // file or to a file it includes). The private check ran on the set read before, so the first
  // upgrade_impact after such an edit judged the name by the old files (audit 2026-12-20).
  const ready = liveIntel?.isInitialized() ?? false;
  if (ready) liveIntel?.refreshIfLockfilesChanged();
  // A private package's name is never sent to a registry (live/private-packages.ts).
  if (liveIntel && typeof params?.package === "string") {
    const ecosystems: string[] = params.ecosystem ? [params.ecosystem] : ["npm", "crates.io", "PyPI", "Go"];
    // A named ecosystem is a lookup there: its private registry or proxy makes any name private (R8). A guessed one is not.
    const why = ecosystems.map((e) => ((params.ecosystem && liveIntel.lookupPrivateReason) || liveIntel.privateReason).call(liveIntel, e, params.package.trim())).find(Boolean);
    if (why) {
      // An index nobody read (a requirements include not read): no private registry to read it from (audit 2026-12-20).
      const error = liveIntel.indexNotRead?.(why)
        ? `NOT CHECKED (private): the index this project installs ${params.package} from is not known (${why}), so its name is not sent to a public registry and its changelog was not read. Once that index can be read (the reason says how), ask again.`
        : `NOT CHECKED (private): ${params.package} is a private package (${why}), so its name is not sent to a public registry and its changelog was not read. Read its release notes from your private registry.`;
      return { error, not_checked: "private" };
    }
  }
  const installed: InstalledDep[] = ready && liveIntel ? [...liveIntel.getResolvedDeps(), ...liveIntel.getAuditDeps()] : [];
  const root = (ready ? liveIntel?.getProjectRoot() : null) ?? process.cwd();
  // What the target holds is judged with the planner's sources and the shared, private-aware
  // advisory lookup (W6); without them it is NOT CHECKED.
  // Optional calls: a caller's stand-in for the live layer (tests) may not have them.
  const heldSources = liveIntel?.getFixPathSources?.() ?? null;
  const held: HeldContext | null = liveIntel && heldSources && typeof liveIntel.queryAdvisories === "function" ? { sources: heldSources, query: (deps) => liveIntel.queryAdvisories(deps) } : null;
  // Made for this project (private-guard.ts).
  const analyze = () => analyzeUpgradeImpact(params, {
    net: createUpgradeNet(cacheFor(db)),
    projectRoot: path.resolve(root),
    installed,
    offline: isOfflineMode() || (liveIntel !== null && !liveIntel.isEnabled()),
    github: githubMode(),
    held,
  });
  const answer = await (typeof liveIntel?.runInContext === "function" ? liveIntel.runInContext(analyze) : analyze());
  // Sentences never carry a repository directory whose name is not a plain path (audit 2026-11-25
  // review); `your_code.files[].path` is data and stays as it is.
  return escapeUnsafeDirs(answer, ready ? liveUnsafeDirs(liveIntel) : [], { verbatim: ["path"] });
}
