// SPDX-License-Identifier: Apache-2.0
/**
 * Dependency resolution that knows when it has gone stale.
 *
 * Measured 2026-09-10: three `node ./mcp-4da-server/dist/index.js` processes
 * were live and two had started before the pull that brought hono 4.13.5.
 * `vulnerability_scan` from one of them reported hono 4.13.3 (the lockfile
 * value when it started) with `_meta.cached: false`. The live layer resolved
 * versions once at init and never again, and `cached` described only the OSV
 * lookup, so nothing in the answer could reveal that it was stale.
 *
 * A group records every file its resolution depended on as a stat signature:
 * each lockfile candidate (present or absent, so one appearing or vanishing
 * counts), the manifest when the resolver fell back to it, and for npm the
 * node_modules install state. Signatures are taken BEFORE reading, so a write
 * that lands mid-read still registers as a change. `resolveGroup` depends
 * only on its inputs and the filesystem, so the SAME resolution can be re-run
 * when a signature moves. Stat calls only: no timers, no watchers.
 */

import { createHash } from "node:crypto";
import * as os from "node:os";
import * as path from "node:path";
import { oversize, tooLargeText } from "./bounded-read.js";
import { ABSENT, addSignatures, anySignatureChanged, asRecorded, fileSignature, MOVED, recordSignature, signatureSize, signatureMap, signatureMtime, type FileSignature } from "./file-signature.js";
import { heardInFolder, normalizePythonName, pastSizeCap, requirementFiles, resolvePython, sourcesAbove } from "./lockfile-parsers-pygo.js";
import { checkInstallState } from "./install-state.js";
import { expandWorkspaces, pnpmYamlList, readManifestDeclarations } from "./js-manifests.js";
import { CATALOGS_PAST_BOUND, lazyNpmCatalogs, type CatalogMemo } from "./npm-catalog.js";
import { classifyNpmSpec } from "./npm-spec.js";
import { AMBIGUOUS_SPEC_MARK, AMBIGUOUS_SPEC_START, NOT_PARSED, UNREAD_CATALOG_MARK, cargoTextNamesPrivate, manifestPrivateSources, type CargoManifestsRead, type CargoRootsRead } from "./private-packages.js";
import { allOverrideSpecs } from "./overrides.js";
import { lockfileCandidates, manifestCandidate, manifestProblemText, manifestSyntaxProblem, resolveVersionSourceSteps } from "./lockfile-parsers.js";
import { lockScopeOf, mapEcosystem, resolveAuditVersionsFrom, resolveVersionsFrom } from "./version-resolver.js";
import { cargoPlatformRecheckDue, cargoPlatformStatus } from "./cargo-platform.js";
import { parsePyprojectDependencies } from "../project-manifests.js";
import { scanCurrentProject } from "../project-scanner.js";
import { workspaceSearchDirs } from "../project-tree.js";
import { NOT_TOML, oneMemberPass, type MemberPass } from "./cargo-members.js";
import { cutText, MAX_VERSION_LENGTH, nameTooLong, withoutUnreadableReleases } from "./release-length.js";
import { FileTooLargeError, TWO_ENCODINGS_FILE, UNDECODED_TEXT, projectBytesRead, readManifestText, readRuleFile, readTextFile } from "./text-file.js";
import { readMemberDeclarations, readPackageManifests, readRootDeclarations } from "./unread-package.js";
import { unreadPyprojectSources } from "./unread-pyproject.js";
import { unreadFileEntry } from "./unread-file.js";
import { bothSidesSteps, keptForSides, notAllRead, openConflictReason } from "./conflict-sides.js";
import { notingReads, tooManyReads, WATCHED_READS, withReadsNoted } from "./reads-seen.js";
import { runSteps, type Steps } from "./yield-point.js";
import type { InstallDriftRecord, ResolutionSourceRecord, ResolvedDependency } from "./types.js";
import type { HeardNames, LockfileProblem, UncheckableDependency, UnpinnedRequirements, VersionSource } from "./lockfile-types.js";
import type { PrivateIndexEntry } from "./private-packages.js";
import type { InitStep } from "./init-failure.js";
import { projectExists, projectReaddirSync, projectStatSync } from "../project-fs.js";

/** The inputs of one resolution, kept so the same resolution can be re-run. */
export interface ResolutionGroup {
  dir: string;
  language: string;
  deps: string[];
  devDeps: string[];
  targets: Record<string, string>;
  /**
   * The folder this server reads, when the group came from one (LiveIntelligence's project root):
   * a requirements include is read for its index options anywhere inside it (resolvePython).
   */
  scanRoot?: string;
  /**
   * The manifests `deps` and `devDeps` were read from, by name, each with its signature from before it was read: names of
   * another state of the file than the one the group's sources are read in are read again (resolveGroupSteps).
   */
  namesRead?: ReadonlyMap<string, FileSignature>;
  /**
   * A project whose folder or name a Python lockfile above holds (TreeDiscovery.lockedMembers): its file is damaged, or its name is not the
   * lockfile's. It is read as any group; only a name that lockfile takes from elsewhere than the registry is not its to call public (withLockAbove).
   */
  member?: true;
}

export interface GroupResolution {
  group: ResolutionGroup;
  /** This group with every name its files give (withLockAbove). */
  whole?: GroupResolution;
  /** Direct dependencies (dependency health, upgrade planning). */
  resolved: ResolvedDependency[];
  /** The full lockfile set plus drift entries (vulnerability scanning). */
  audit: ResolvedDependency[];
  drift: InstallDriftRecord[];
  /** The (first) file the versions were read from, or null when the group resolved from nothing. */
  source: ResolutionSourceRecord | null;
  /** Every file read, `source` first (Python merges its lockfiles and requirement files). */
  sources: ResolutionSourceRecord[];
  /**
   * Set when no lockfile pins this group's versions: the manifest, how many
   * of its dependencies are declared ranges (not sent to OSV), and how many
   * are exact pins (checked as declared; what they depend on is resolved
   * nowhere, so the transitive tree was not checked).
   */
  unresolved: { manifest: string; ranges: number; pinned: number } | null;
  /** Dependencies installed from git, a URL or a local archive: listed, never matched as registry releases. */
  uncheckable: UncheckableDependency[];
  /** Packages the lockfile installs from a private registry or index (or git, Cargo): never sent anywhere. */
  privateIndex: PrivateIndexEntry[];
  /** PyPI: `--extra-index-url` indexes beside pypi.org, by file. */
  extraIndexes: Array<{ file: string; index: string }>;
  /** PyPI: requirements options that make every name of the install private (VersionSource.registryWide). */
  registryWide: NonNullable<VersionSource["registryWide"]>;
  /** PyPI: every file read records each package's index (VersionSource.indexRecorded). */
  indexRecorded?: true;
  /** PyPI: what the files of the folder say of names when one of them is not read as its tool reads it (VersionSource.heard). */
  heard?: HeardNames;
  /** PyPI: requirements with no pinned version anywhere in this directory, by the file that lists them. */
  unpinned: UnpinnedRequirements[];
  /** Lockfiles present in this directory that could not be read, with the reason. */
  problems: LockfileProblem[];
  /**
   * npm: the dependencies of this directory that are not registry releases (nonRegistryDirect),
   * with what says so. None of their names is looked up anywhere: no row, and every tool withholds them.
   */
  notRegistry?: NotRegistryDependency[];
  signatures: Map<string, FileSignature>;
  /**
   * Inputs whose signature may move without what the resolution read from them changing (a script
   * edited in package.json, an editor's temporary file beside a requirements file): what was read,
   * as a digest. When only these moved and the digest holds, the group is not re-resolved.
   */
  digests?: Array<{ file: string; digest: string }>;
  /** Files in a merge conflict that say where packages come from: read by their sides (`whole`), or not known (`open`). */
  conflicts?: ReadonlyMap<string, "whole" | "open">;
  /** Why no name that is not installed is treated as public: more was read for this group than is watched (WATCHED_READS). */
  unwatched?: string;
  /** Cargo: resolved while cargo had not said which crates this host builds (it failed, or had not answered yet). */
  platformUnfiltered?: true;
  resolvedAt: string;
}

/** An npm dependency that is not a registry release, and what says so. */
export interface NotRegistryDependency {
  name: string;
  /** The file that says so: the package.json that declares it, or the lockfile. */
  file: string;
  /** Where it comes from, in words: `the path ../libs/x`, `git (org/repo)`, `a link (a workspace member)`. */
  from: string;
  /** Local code: the directory it is in, when the spec or the workspace says. */
  at?: string;
  /** An alias key, or a key an override replaces with an alias: private only inside this project. */
  aliasKey?: true;
  /** Declared through a catalog that could not be read: where it comes from is not known. */
  unknownSource?: true;
}

/** Workspace member directories under `dir` (package.json `workspaces`, pnpm-workspace.yaml `packages`), relative. */
function workspaceMemberDirs(dir: string, workspaces: string[]): string[] {
  let patterns = workspaces;
  try {
    const yaml = path.join(dir, "pnpm-workspace.yaml");
    if (projectExists(yaml)) patterns = [...patterns, ...pnpmYamlList(readTextFile(yaml), "packages")];
  } catch {
    // unreadable: the patterns package.json gives
  }
  if (patterns.length === 0) return [];
  try {
    return keptForSides([dir, ...patterns].join("\0"), () => expandWorkspaces(dir, patterns)).dirs;
  } catch {
    return [];
  }
}

/** A spec in words, for the reason a name is withheld. Paths and git spellings are the user's own. */
function specWords(kind: "git" | "url" | "file" | "local" | "catalog" | "ambiguous", spec: string, catalogSpec?: string): string {
  const shown = spec.length > 120 ? `${spec.slice(0, 117)}...` : spec;
  if (kind === "ambiguous") {
    const x = shown.replace(/^npm:/i, "");
    return `${AMBIGUOUS_SPEC_START}${x}, which npm reads as the package ${x} and Yarn as the tag or range ${x} of this name, ${AMBIGUOUS_SPEC_MARK}`;
  }
  if (kind === "catalog") return catalogSpec === undefined ? `a catalog entry that could not be found or read (${shown})` : `a catalog entry that is itself a catalog: spec (${shown})`;
  if (catalogSpec !== undefined) return `${specWords(kind, catalogSpec)}, from the catalog (${shown})`;
  if (kind === "git") return `git (${shown})`;
  if (kind === "url") return /^https?:\/\//i.test(spec) ? `the URL ${shown}` : `a source other than the npm registry (${shown})`;
  if (kind === "file") return `the local archive ${shown}`;
  return `the local path ${shown}`;
}

/**
 * The npm dependencies of this directory that are not registry releases, as npm reads them: a spec
 * package.json (or a workspace member's) gives as a path, an archive, git, a URL on a host other than
 * the public registry, `link:` or `workspace:` (classifyNpmSpec, npm-package-arg's rules); a workspace
 * member's own name; and a name the lockfile installs only as a link, from git, a URL or a local
 * archive (`read.elsewhere`, `read.uncheckable`), whatever spec package.json gives it. A name the
 * lockfile ALSO installs from a registry is not among the lockfile's: that copy is a registry release.
 *
 * The 6.5.1 candidate knew only `file:`, `github:` and URL prefixes, so `"../libs/x"`, `"org/repo"`,
 * `"vendor/x-1.0.0.tgz"` and a workspace member declared `^1.0.0` reached registry.npmjs.org,
 * api.npmjs.org and hn.algolia.com by name (review 2026-11-24).
 */
/** An alias key, or a catalog entry that could not be read: an entry that does not say where its name comes from. */
const saysNoSource = (d: NotRegistryDependency): boolean => d.aliasKey === true || d.unknownSource === true;

/**
 * The most bytes of its members' package.json files one reading of a workspace reads (a field, so that a test can lower
 * it): they are read in one go. Past it no name that is not installed is treated as public (the group's `unwatched`).
 */
export const MEMBER_READING = { most: 16 * 1024 * 1024 };

/** What one group's reading of a workspace keeps beside its answer. */
interface MembersRead {
  /** Set to how many members there are when they were not all read (MEMBER_READING). */
  tooMany: number;
  /** The signatures taken before the files were read: they hold their sizes. */
  signatures: ReadonlyMap<string, FileSignature>;
  /** The digest of each member's manifest that is one JSON text (manifestDigest): it is not read a second time for it. */
  digests: Map<string, string>;
}

function nonRegistryDirect(dir: string, read: VersionSource, watched: Set<string>, aliases: Map<string, string>, catalogProblems: Array<{ file: string; why: string; names: string[] }> = [], pass?: WorkspacePass, kept?: MembersRead): NotRegistryDependency[] {
  const out = new Map<string, NotRegistryDependency>();
  // With a pass, what its catalogs could not answer is kept for the pass: a root's too, which no member's caller sees.
  if (pass) catalogProblems = pass.problems;
  const catalogsByDir = new Map<string, ReturnType<typeof lazyNpmCatalogs>>();
  // One catalog file is read once: for all the members of this call, and with a pass for all the calls of the pass.
  const catalogFiles: CatalogMemo = pass?.catalogs ?? new Map();
  const catalogsFor = (base: string) => {
    let c = catalogsByDir.get(base);
    if (!c) catalogsByDir.set(base, (c = lazyNpmCatalogs(base, catalogFiles)));
    return c;
  };
  // The first entry for a name stands, except that one which does not say where the name comes from gives way to one
  // that does. An alias key stays inside its project and is left out of the reading of the manifests with no lockfile,
  // as is a catalog entry that could not be read: kept as the first, it hid the path or git source another member, or
  // another table of the same manifest, gives for the name, and the name was looked up (the lead's own reading of the
  // round-4 fixes, 2026-12-27: `{ "x": "npm:other@1" }` in one member and `{ "x": "file:../x" }` in the next).
  const add = (d: NotRegistryDependency) => {
    const had = out.get(d.name);
    if (!had || (saysNoSource(had) && !saysNoSource(d))) out.set(d.name, d);
  };
  const manifestFile = path.join(dir, "package.json");
  // One in a merge conflict, or one only Bun reads, is what a package manager takes it for (unread-package.ts), beside a
  // lockfile too: a git dependency one side added is not in the lockfile yet.
  const root = readRootDeclarations(manifestFile);
  const manifests: Array<{ file: string; base: string; declared: NonNullable<typeof root>["declared"] }> = root ? [{ file: manifestFile, base: dir, declared: root.declared }] : [];
  const members = root ? workspaceMemberDirs(dir, root.workspaces) : [];
  // Each member is read once here: what it declares, and the name it gives itself.
  const memberNames: Array<{ rel: string; names: string[] }> = [];
  let bytes = 0;
  for (const rel of members) {
    const base = path.join(dir, rel);
    const file = path.join(base, "package.json");
    if (kept && (bytes += signatureSize(kept.signatures.get(file))) > MEMBER_READING.most) {
      kept.tooMany = members.length;
      break;
    }
    const { whole, names, declared } = readMemberDeclarations(file);
    if (kept && whole && !whole.notJson) kept.digests.set(file, manifestDigest(whole.manifests[0]));
    manifests.push({ file, base, declared });
    memberNames.push({ rel, names });
  }
  for (const m of manifests) {
    for (const d of m.declared) {
      let spec = classifyNpmSpec(d.name, d.spec, catalogsFor(m.base));
      // A lockfile that records which package an ambiguous `npm:<x>` installed settles it.
      const locked = spec.kind === "ambiguous" ? read.aliases?.get(d.name) : undefined;
      if (locked) spec = { kind: "registry", name: locked, range: "*" };
      if (spec.kind === "registry") {
        // An `npm:` alias: the key is a folder name the project chose, never a registry package. It
        // installs the target, which is what is checked; the key itself is withheld, with the target named.
        if (spec.name.toLowerCase() !== d.name.toLowerCase()) {
          if (!aliases.has(d.name)) aliases.set(d.name, spec.name);
          add({ name: d.name, file: m.file, from: `an npm: alias of ${spec.name} (${d.spec.trim().slice(0, 120)}): it installs ${spec.name}, so ask about ${spec.name}`, aliasKey: true });
        }
        continue;
      }
      if (spec.kind === "catalog") {
        // Not known where it comes from: withheld, named with the catalog file and why, and the group's
        // scan is incomplete (re-check 2026-11-24: an anchored catalog read as unreadable left the
        // project "complete" with no word of the file).
        const cat = catalogsFor(m.base);
        const catFile = cat.file ?? m.file;
        const why = spec.catalogSpec !== undefined ? `its entry for ${d.name} is itself a catalog: spec` : cat.error ? cat.error : cat.file ? `it has no entry for ${d.name} in ${d.spec.trim() === "catalog:" ? "the default catalog" : d.spec.trim()}` : "no pnpm-workspace.yaml or Bun catalog was found above it";
        add({ name: d.name, file: catFile, from: `${UNREAD_CATALOG_MARK} (${catFile}: ${why})`, unknownSource: true });
        const known = catalogProblems.find((p) => p.file === catFile);
        if (known) known.names.push(d.name);
        else catalogProblems.push({ file: catFile, why, names: [d.name] });
        continue;
      }
      const where = (spec.catalogSpec ?? d.spec).trim().replace(/^(?:file|link|portal):/i, "");
      // Where local source code is (never for `workspace:`, which names a member, or `exec:`).
      const at = spec.kind === "local" && !/^(?:workspace|exec):/i.test((spec.catalogSpec ?? d.spec).trim()) && where !== "" ? path.resolve(m.base, where.replace(/^~(?=[\\/])/, os.homedir())) : undefined;
      add({ name: d.name, file: m.file, from: specWords(spec.kind, d.spec.trim(), spec.catalogSpec), ...(at ? { at } : {}) });
      const target = refusedAliasTarget(d.spec);
      if (target) add({ name: target, file: m.file, from: `named in an npm: alias npm refuses to install (${d.spec.trim().slice(0, 120)})` });
    }
  }
  {
    for (const { rel, names } of memberNames) {
      for (const name of names) if (name) add({ name, file: manifestFile, from: `a workspace member (${rel.split(path.sep).join("/")})`, at: path.join(dir, rel) });
    }
  }
  // An override, resolution or pnpm override that forces a dependency to local code, git or a URL
  // (privacy review 2026-11-24: with no lockfile all three names went to the registry and HN).
  if (root) {
    const yamlFile = path.join(dir, "pnpm-workspace.yaml");
    let yaml: string | null = null;
    try {
      if (projectExists(yamlFile)) {
        watched.add(yamlFile);
        yaml = readTextFile(yamlFile);
      }
    } catch {
      yaml = null;
    }
    for (const o of root.manifests.flatMap((manifest) => allOverrideSpecs(manifest, yaml))) {
      const spec = classifyNpmSpec(o.name, o.spec, catalogsFor(dir));
      const file = o.where.includes("pnpm-workspace.yaml") ? yamlFile : manifestFile;
      if (spec.kind === "registry") {
        // `"x": "npm:ms@2.1.3"` in an override: x is replaced by ms, so the name x installs nothing of
        // its own here, and asked about directly it is withheld, as an alias key is (re-check 2026-11-24).
        if (spec.name.toLowerCase() !== o.name.toLowerCase()) add({ name: o.name, file, from: `replaced by ${spec.name} through ${o.where} (${o.spec.trim().slice(0, 120)}), so ask about ${spec.name}`, aliasKey: true });
        continue;
      }
      const target = refusedAliasTarget(o.spec);
      if (target) add({ name: target, file, from: `named in an npm: alias npm refuses to install, in ${o.where}` });
      const raw = (spec.catalogSpec ?? o.spec).trim();
      const where = raw.replace(/^(?:file|link|portal):/i, "");
      const at = spec.kind === "local" && !/^(?:workspace|exec):/i.test(raw) && where !== "" ? path.resolve(dir, where.replace(/^~(?=[\\/])/, os.homedir())) : undefined;
      add({ name: o.name, file: o.where.includes("pnpm-workspace.yaml") ? yamlFile : manifestFile, from: `${specWords(spec.kind, o.spec.trim(), spec.catalogSpec)}, forced by ${o.where}`, ...(at ? { at } : {}) });
    }
  }
  // A member of a workspace whose root is above it: the root's own packages are this project's own
  // too, with or without a lockfile (review 2026-11-24: started in packages/a with no lockfile, the
  // sibling members' names went to the registry). Read within the bounds findWorkspaceRoot uses.
  if (!root || root.workspaces.length === 0) {
    const enclosing = enclosingNpmWorkspace(dir, watched, pass);
    if (enclosing && !pass) for (const d of nonRegistryDirect(enclosing, NO_LOCKFILE, watched, aliases)) add(d);
    else if (enclosing && pass) {
      // The root's answer does not depend on which member asks: it is worked out once for the pass, and the caller of
      // the pass adds it once, after the first member that names the root (unlockedManifestSources). Copied into every
      // member's answer, a root with 20,000 `file:` dependencies above 511 members held the server for 9 s (review E2
      // of 2026-12-27, F2; 0.7 s in 6.7.2).
      if (!pass.roots.has(enclosing)) pass.roots.set(enclosing, nonRegistryDirect(enclosing, NO_LOCKFILE, new Set(), new Map(), [], pass));
      pass.rootOf.set(dir, enclosing);
    }
  }
  if (read.source) {
    const lockNames = [...(read.elsewhere ?? []), ...(read.uncheckable ?? []).map((u) => u.name)];
    for (const name of lockNames) {
      if (!read.versions.has(name)) add({ name, file: read.source, from: "a link, git, a URL or a local archive (the lockfile's own entry)" });
    }
  }
  // A catalog that was read is watched: an edit to it re-resolves the group.
  for (const c of catalogsByDir.values()) {
    const got = c.read();
    if (got?.file) watched.add(got.file);
  }
  return [...out.values()];
}

/** A name as a non-npm lockfile reader keys it (PyPI: PEP 503). */
function lockName(ecosystem: string, name: string): string {
  return ecosystem === "PyPI" ? normalizePythonName(name) : name;
}

/** Those names as the group's non-registry entries (NotRegistryDependency), with where each comes from, in the lock's words. */
function lockNotRegistryEntries(read: VersionSource, ecosystem: string): NotRegistryDependency[] {
  const out: NotRegistryDependency[] = [];
  for (const name of lockOnlyNotRegistry(read, ecosystem)) {
    const entry = (read.privateIndex ?? []).find((p) => lockName(ecosystem, p.name) === name);
    const u = (read.uncheckable ?? []).find((x) => lockName(ecosystem, x.name) === name);
    out.push({ name, file: entry?.file ?? u?.file ?? read.source ?? "", from: entry?.registry ?? "a source other than the registry" });
  }
  return out;
}

/**
 * Non-npm: the names the lockfile installs only from git, a URL or an archive (no registry copy of the
 * name) that its reader also withholds (`privateIndex`: local code, git, a private host). A direct
 * reference to the registry's own files (files.pythonhosted.org) is neither, and keeps its row.
 */
function lockOnlyNotRegistry(read: VersionSource, ecosystem: string): Set<string> {
  if (ecosystem === "npm" || !read.source || !read.uncheckable?.length) return new Set();
  const registry = new Set([...read.versions.keys()].map((n) => lockName(ecosystem, n)));
  const withheld = new Set((read.privateIndex ?? []).map((p) => lockName(ecosystem, p.name)));
  return new Set(read.uncheckable.map((u) => lockName(ecosystem, u.name)).filter((n) => !registry.has(n) && withheld.has(n)));
}

/**
 * The target named by an `npm:` alias that npm refuses (an alias of an alias, a target with a URL or
 * path behind it): nothing installs it, and it was written by the project, so it is withheld too.
 */
function refusedAliasTarget(rawSpec: string): string | null {
  const spec = rawSpec.trim();
  if (!/^npm:/i.test(spec)) return null;
  const rest = spec.slice(4);
  const at = rest.indexOf("@", rest.startsWith("@") ? 1 : 0);
  const target = at > 0 ? rest.slice(0, at) : null;
  return target && /^(?:@[a-z0-9~][a-z0-9._~-]*\/)?[a-z0-9~][a-z0-9._~-]*$/i.test(target) ? target : null;
}

/**
 * What one reading of the manifests with no lockfile reads for each ecosystem, in bytes of files (a field, so that a test can lower it).
 * They are 512 at most, each some kilobytes, with the workspace files above them: a megabyte or two for a large
 * repository. Each reader of them reads what it needs for itself, and the files a repository puts beside them may be
 * megabytes each: 511 folders that each held a pnpm-workspace.yaml of 5,000 lines held a ping for 6.2 s, of 20,000 lines
 * for 18.8 s (review F2 of 2026-12-27, F4; 1.2 s and 3.0 s in 6.7.2, which reads no such manifest). Counted in bytes
 * read, never by a clock. On 23 real repositories this reading read 125 KB at most (pnpm, 386 manifests).
 */
export const UNLOCKED_READING = { bytes: 8 * 1024 * 1024 };
/** Why a manifest past that bound was not read (it completes "<file> "). */
export const PAST_UNLOCKED_READING = "was not read, because the manifests with no lockfile and the files beside them are more than this server reads in one reading";

/** A version source with nothing read: the enclosing workspace root's manifests are read, not its lockfile. */
const NO_LOCKFILE = { kind: "none", source: null, versions: new Map<string, string>() } as unknown as VersionSource;

/**
 * What one reading of the manifests with no lockfile has already worked out about the npm workspace roots above them.
 * Every member asks its root which names the workspace takes from somewhere other than the registry, and the root's
 * answer is the same for each of them: it is worked out once. Without this, each member read every other member's
 * manifest again, and a workspace of N members with no lockfile cost N squared in one turn (review C2 of 2026-12-27,
 * F1: a ping waited 5.6 s at 100 members and 137 s at 512, where 6.7.2, which read no such manifest, took 0.04 s).
 *
 * Only for a caller that keeps neither `watched` nor `aliases` (unlockedManifestSources): with a pass, the files a
 * root read and the aliases it found are given to no member's collections, the first to ask included.
 */
interface WorkspacePass {
  /** A folder above a member: whether it is a workspace root at all, and the members it lists (worked out when first asked). */
  ancestors: Map<string, { hasYaml: boolean; declared: ReturnType<typeof readManifestDeclarations>; members: ReadonlySet<string> | null }>;
  /** A root's own answer, the same for every member that asks. */
  roots: Map<string, NotRegistryDependency[]>;
  /** The root each member that asked is a member of, by the folder nonRegistryDirect was given. */
  rootOf: Map<string, string>;
  /** The catalog files read in this pass (npm-catalog.ts). */
  catalogs: CatalogMemo;
  /** The catalogs that answered nothing in this pass, with why, for every manifest and root read in it. */
  problems: Array<{ file: string; why: string; names: string[] }>;
}
const newWorkspacePass = (): WorkspacePass => ({ ancestors: new Map(), roots: new Map(), rootOf: new Map(), catalogs: new Map(), problems: [] });

/**
 * The npm workspace root above `dir` that lists it as a member (package.json `workspaces` or
 * pnpm-workspace.yaml `packages`), nearest first, within workspaceSearchDirs's bounds; null when
 * none does. The files it reads are added to `watched`.
 */
function enclosingNpmWorkspace(dir: string, watched: Set<string>, pass?: WorkspacePass): string | null {
  for (const ancestor of workspaceSearchDirs(path.resolve(dir))) {
    const manifest = path.join(ancestor, "package.json");
    const yaml = path.join(ancestor, "pnpm-workspace.yaml");
    let known = pass?.ancestors.get(ancestor);
    if (!known) {
      known = { hasYaml: projectExists(yaml), declared: readRootDeclarations(manifest), members: null };
      pass?.ancestors.set(ancestor, known);
    }
    const { hasYaml, declared } = known;
    if (!hasYaml && (!declared || declared.workspaces.length === 0)) continue;
    watched.add(manifest);
    if (hasYaml) watched.add(yaml);
    const rel = path.relative(ancestor, path.resolve(dir)).split(path.sep).join("/");
    known.members ??= new Set(workspaceMemberDirs(ancestor, declared?.workspaces ?? []).map((m) => m.split(path.sep).join("/")));
    if (known.members.has(rel)) return ancestor;
  }
  return null;
}

export function resolveGroup(group: ResolutionGroup, onStep: (step: InitStep) => void = () => undefined): GroupResolution {
  return runSteps(resolveGroupSteps(group, onStep));
}

/**
 * resolveGroup as steps: the same resolution, pausing inside the lockfile read and between its
 * stages when run by runStepsYielding (the first call's init; pre-publish round 10, W11). `onStep`
 * hears each stage as it starts, so a throw is named by its stage (init-failure.ts).
 */
export function* resolveGroupSteps(group: ResolutionGroup, onStep: (step: InitStep) => void = () => undefined): Steps<GroupResolution> {
  onStep("reading a lockfile");
  const resolvedAt = new Date().toISOString();
  const ecosystem = mapEcosystem(group.language);
  const manifest = manifestCandidate(group.dir, ecosystem);
  // Python: the directory (and requirements/) too, so a requirements file created later is seen.
  const listings = ecosystem === "PyPI" ? [group.dir, path.join(group.dir, "requirements")] : [];
  const signatures = signatureMap([
    ...lockfileCandidates(group.dir, ecosystem),
    ...(manifest ? [manifest] : []),
    ...listings,
  ]);
  // From here on every look at one of them has to agree with its signature, whoever looks and for whatever (reads-seen.ts). Compared by the
  // readers alone, a lockfile or manifest past the size cap that was away for the look at its size was one within it, and what it could
  // hide was sent for good (review of 2026-12-31, U1).
  return yield* notingReads(group.dir, signatures, resolveSignedSteps(group, { resolvedAt, ecosystem, manifest, listings, signatures }, onStep), "known");
}

/** What resolveGroupSteps knows before it looks into a file. */
interface SignedGroup {
  resolvedAt: string;
  ecosystem: ReturnType<typeof mapEcosystem>;
  manifest: string | null;
  listings: string[];
  signatures: Map<string, FileSignature>;
}

function* resolveSignedSteps(given: ResolutionGroup, { resolvedAt, ecosystem, manifest, listings, signatures }: SignedGroup, onStep: (step: InitStep) => void): Steps<GroupResolution> {
  let group = given;
  // Taken after the signatures, so an edit that lands in between reads as a change.
  // One of a file that changed since its signature is no answer for that signature: the change is then a change (groupIsStale).
  const digests = [...(manifest ? [manifest] : []), ...listings].map((file) => ({ file, digest: inputDigest(file, group.dir) })).filter(({ file }) => fileSignature(file) === signatures.get(file));
  // The names were read before, by the walk or for a refresh. Read while the manifest was damaged, and its sources once it was
  // whole, the group had no name and nothing said so: a name it takes from its own index was sent (2026-12-31).
  // (Whichever file gives names: a go.mod, a requirements file or one it includes, a Cargo member's manifest. Asked of the one
  // manifest alone, the names of the others stayed those of the walk for good, beside sources that no longer held them: a public
  // module was NOT CHECKED, and a private name one folder had dropped was sent. Review of 2026-12-31, S1.)
  if (namesOf(group, ecosystem).some(([file, recorded]) => !asRecorded(file, recorded))) group = withDeclaredNames(group);

  // A lockfile or manifest over the size cap is not read (bounded-read.ts): the group resolves to
  // nothing and says why, so its dependencies are reported as not checked. Its signature is kept,
  // so the group is resolved again once the file changes.
  const past = [...signatures.keys()].flatMap((file) => {
    const size = oversize(file);
    return size === null ? [] : [{ file, reason: tooLargeText(size, file), error: new FileTooLargeError(file, size) }];
  });
  const tooLarge: LockfileProblem[] = past.map(({ file, reason }) => ({ file, error: reason, ecosystem }));
  if (tooLarge.length > 0) {
    // What the names of the folder come from is not known where such a file could say so (npm's lockfiles are read for it by themselves).
    const hidden = ecosystem === "PyPI" || ecosystem === "crates.io" || ecosystem === "Go" ? pastSizeCap(past) : { privateIndex: [], registryWide: [] };
    // The files beside it, for where names come from: not looked at, a private index in the one and the name in the other was sent.
    const beside = new Map<string, FileSignature>();
    const { heard, inputs = [] }: Partial<VersionSource> = ecosystem === "PyPI" ? withReadsNoted(group.dir, beside, () => resolvePython(group.dir, group.scanRoot, past[0])) : {};
    const asked = new Set(inputs.map((file) => path.resolve(file)));
    addSignatures(signatures, new Map([...beside].filter(([file]) => signatures.has(file) || asked.has(file))));
    return {
      ...(heard ? { heard } : {}),
      group,
      resolved: [],
      audit: [],
      drift: [],
      source: null,
      sources: [],
      unresolved: null,
      problems: tooLarge,
      // Nothing was read, so nothing is known to be uncheckable or unpinned: the problem says it was not checked.
      uncheckable: [],
      privateIndex: hidden.privateIndex,
      extraIndexes: [],
      registryWide: hidden.registryWide,
      unpinned: [],
      signatures,
      resolvedAt,
    };
  }

  onStep("parsing a lockfile");
  /** Every path the readers below open or look for, watched with the rest (reads-seen.ts). */
  const reads = new Map<string, FileSignature>();
  // An entry whose version or name is too long to be any registry's release is not read, whichever reader gave it (release-length.ts).
  const { read, names: skippedNames } = withoutUnreadableReleases(yield* notingReads(group.dir, reads, resolveVersionSourceSteps(group.dir, ecosystem, group.scanRoot)), ecosystem);
  // The include files read for their index options (PyPI), there or not: an edit that adds an index
  // to one, or a missing one created, changes which names are private, so it re-resolves the group.
  // Unwatched, a project read as public stayed public until a restart (audit 2026-12-20).
  // (With the signature from before it was read, where it was noted: an edit between the two is a change.)
  for (const file of read.inputs ?? []) if (!signatures.has(file)) signatures.set(file, reads.get(path.resolve(file)) ?? fileSignature(file));
  // A manifest that cannot be parsed, whatever the lockfile beside it: named as unreadable, never
  // "nothing declared" (review 2026-11-24: beside a readable lockfile it read as complete and clean).
  const manifestNamed = manifest !== null && (read.problems ?? []).some((p) => path.resolve(p.file) === path.resolve(manifest));
  const manifestBroken = manifest !== null && !manifestNamed ? manifestSyntaxProblem(manifest) : null;
  const manifestProblems: LockfileProblem[] = manifest !== null && manifestBroken ? [{ file: manifest, error: manifestProblemText(manifestBroken), ecosystem }] : [];
  yield;
  onStep("resolving versions");
  const readFiles = read.source ? [read.source, ...(read.extraSources ?? [])] : [];
  // The manifest is watched whether or not a lockfile was read: a dependency added to or removed
  // from it is a direct row, or is gone, on the next call, and decides whether the lockfile is
  // older than it (review 2026-11-24: beside a read lockfile the manifest was dropped from the
  // signatures, so such an edit went unseen until a restart). Editing a script changes nothing the
  // resolution read (inputDigest), so it re-resolves nothing (groupIsStale).

  // Ruby and PHP: the lockfile (and composer.json) name the direct dependencies; the project scanner does not.
  const fromLock = group.deps.length === 0 && group.devDeps.length === 0 && read.direct;
  // An npm alias is declared under the folder name it installs into; the dependency is the package behind it.

  // npm: a dependency package.json takes from a path (a `file:` directory or archive), git or a URL
  // is not the registry package of its name, and the name may be private: it gets no direct row, so
  // no registry lookup is made by its name. 6.5.0 sent `"acme-lib": "file:libs/acme-lib"` to
  // registry.npmjs.org and api.npmjs.org from dependency_health and upgrade_planner. What such a
  // dependency installs is listed under coverage.not_checkable as before.
  const watched = new Set<string>();
  // npm: every alias key, from the lockfile reader (package-lock) and from the manifests themselves
  // (the pnpm, Yarn and Bun readers record none: review 2026-11-24, the key went to the registry).
  const manifestAliases = new Map<string, string>();
  const catalogProblems: Array<{ file: string; why: string; names: string[] }> = [];
  // a1201 (A3): every other ecosystem's names its lockfile installs only from git, a URL or an archive
  // (lockOnlyNotRegistry) join the same list, so they stay withheld here and in other projects.
  // Each file in a merge conflict (package.json, pnpm-workspace.yaml) by its sides: what either gives is in force.
  yield;
  const over: MembersRead = { tooMany: 0, signatures: reads, digests: new Map() };
  const direct = ecosystem === "npm" ? yield* notingReads(group.dir, reads, bothSidesSteps(() => nonRegistryDirect(group.dir, read, watched, manifestAliases, catalogProblems, undefined, over))) : null;
  const notRegistry = direct ? (direct.answers.length > 1 ? distinct(direct.answers.flat()) : direct.answers[0]) : lockNotRegistryEntries(read, ecosystem);
  const aliasOf = (name: string) => read.aliases?.get(name) ?? manifestAliases.get(name) ?? name;
  const real = (names: string[]) => (read.aliases || manifestAliases.size > 0 ? [...new Set(names.map(aliasOf))] : names);
  for (const file of watched) if (!signatures.has(file)) signatures.set(file, reads.get(path.resolve(file)) ?? fileSignature(file));
  // A project with no pin at all: the lockfiles looked for above it are watched with the rest.
  const declaredOnly = ecosystem === "PyPI" && !read.source ? withReadsNoted(group.dir, reads, () => pyprojectUnpinned(group.dir, read.uncheckable ?? [])) : [];
  const unwatched =
    reads.size > WATCHED_READS.most
      ? tooManyReads(reads.size)
      : over.tooMany > 0
        ? `belongs to a workspace of ${over.tooMany.toLocaleString("en-US")} members whose package.json files are more than the ${MEMBER_READING.most / 1048576} MB this server reads of them together, so what they take from where is not known`
        : direct
          ? notAllRead(direct)
          : null;
  // A package.json and a folder can change with nothing read from them changing (inputDigest).
  const added = new Map([...reads].filter(([file]) => !signatures.has(file)).slice(0, WATCHED_READS.most));
  // (With those the group holds: a lockfile that was there for its signature and away when it was read was no lockfile for good.)
  addSignatures(signatures, new Map([...[...reads].filter(([file]) => signatures.has(file)), ...added]));
  for (const [file, signature] of added) {
    if (isFolderSignature(signature) || path.basename(file) === "package.json") digests.push({ file, digest: over.digests.get(file) ?? inputDigest(file, group.dir) });
  }
  const elsewhere = new Set(notRegistry.map((d) => d.name));
  // a1201 (A3): the same for the other ecosystems' lockfiles: a declared name the lockfile installs
  // only from git, a URL or an archive (never a registry release of it) is not the registry package of
  // its name. It got a direct row with no version, which made it a private dependency and the whole
  // scan NOT CHECKED (pydantic's uv.lock, pydantic-extra-types from git). It is set aside as npm's
  // are: listed under coverage.not_checkable, its name withheld (never sent), the rest checked.
  const lockNotRegistry = lockOnlyNotRegistry(read, ecosystem);
  // A name whose only locked version was not read, or that is itself too long, gets no row either: nothing is looked up by it.
  const spelled = (name: string) => (ecosystem === "crates.io" ? name.replace(/_/g, "-") : lockName(ecosystem, name));
  const notRead = new Set([...skippedNames].map(spelled));
  const readable = (names: string[]) => (notRead.size > 0 || names.some(nameTooLong) ? names.filter((name) => !nameTooLong(name) && !notRead.has(spelled(name))) : names);
  const registryOnly = (all: string[]) => {
    const names = readable(all);
    return elsewhere.size > 0 || lockNotRegistry.size > 0 ? names.filter((name) => !elsewhere.has(name) && !lockNotRegistry.has(lockName(ecosystem, name))) : names;
  };
  const deps = registryOnly(real(fromLock ? fromLock.deps : group.deps));
  const devDeps = registryOnly(real(fromLock ? fromLock.devDeps : group.devDeps));
  const lockScope = lockScopeOf(read);
  let resolved = resolveVersionsFrom(group.dir, deps, devDeps, ecosystem, read.versions, group.targets, lockScope);
  // No lockfile: a ranged dependency's version is the range's floor, a label.
  const ranges = read.kind === "declared_ranges" ? read.ranges ?? new Map<string, string>() : null;
  if (ranges && ranges.size > 0) {
    resolved = resolved.map((dep) => {
      const declaredRange = ranges.get(dep.name);
      return declaredRange ? { ...dep, declaredRange: cutText(declaredRange, MAX_VERSION_LENGTH) } : dep;
    });
  }
  yield;
  let drift: InstallDriftRecord[] = [];
  let driftAudit: ResolvedDependency[] = [];
  // Only a lockfile pins exact versions; comparing node_modules against a
  // manifest's specifier floor would report drift that is not there.
  if (ecosystem === "npm" && read.kind === "lockfile" && read.source) {
    const install = checkInstallState(group.dir, resolved, read.source, read.versions);
    resolved = install.resolved;
    drift = install.drift;
    driftAudit = install.driftAuditDeps;
    for (const [file, signature] of install.signatures) signatures.set(file, signature);
  }

  yield;
  // Cargo: whether cargo had answered which crates this host builds, read where the audit reads it (a1201 L2).
  const platformAtAudit = ecosystem === "crates.io" ? cargoPlatformStatus(group.dir) : null;
  const audit = [
    ...resolveAuditVersionsFrom(
      group.dir,
      deps,
      devDeps,
      ecosystem,
      read.versions,
      group.targets,
      resolved,
      read.instances,
      lockScope,
    ),
    ...driftAudit,
  ].filter((dep) => !dep.declaredRange);

  yield;
  const sources: ResolutionSourceRecord[] = read.kind
    ? readFiles.map((file) => ({ path: file, kind: read.kind!, mtimeMs: signatureMtime(signatures.get(file)) }))
    : [];
  // A manifest read with no lockfile: its ranges are not installs, and even its exact pins are
  // only themselves. What they pull in is resolved nowhere, so it was never checked.
  const pinned = ranges ? read.instances.length : 0;
  const unresolved = ranges && read.source && ranges.size + pinned > 0 ? { manifest: read.source, ranges: ranges.size, pinned } : null;
  const unpinned = [...(read.unpinned ?? []), ...declaredOnly];
  // Resolved without the host-platform filter: resolved again once cargo is asked again (cargo-platform.ts), so
  // a failed `cargo tree` (crates not fetched yet after a pull) is not this lockfile's answer for the session.
  // Python: a pyproject.toml that changed while its group was read gave its names and its sources in two states, or may have: it
  // is one that was not read, as in a folder that is no group, and the next call reads the group again (2026-12-31).
  const moved = ecosystem === "PyPI" && manifest !== null && !read.heard && (fileSignature(manifest) !== signatures.get(manifest) || (group.namesRead?.get(path.resolve(manifest)) ?? signatures.get(manifest)) !== signatures.get(manifest));
  const heard = read.heard ?? (moved ? heardInFolder(group.dir, group.scanRoot ?? group.dir, { file: manifest, error: null }).heard : undefined);
  // The names and what else was read from one file belong together: one that changed between the two is read again by the next
  // call, and one only the names were read from is watched as it was then.
  const gave = namesOf(group, ecosystem);
  for (const [file, recorded] of gave) if (signatures.has(file)) recordSignature(signatures, file, recorded);
  addSignatures(signatures, new Map(gave.filter(([, recorded]) => recorded !== ABSENT && !isFolderSignature(recorded))));
  const platformUnfiltered = platformAtAudit !== null && !platformAtAudit.filtered && platformAtAudit.retryAt !== undefined;

  return {
    group,
    resolved,
    audit,
    drift,
    source: sources[0] ?? null,
    sources,
    unresolved,
    uncheckable: read.uncheckable ?? [],
    privateIndex: read.privateIndex ?? [],
    extraIndexes: read.extraIndexes ?? [],
    registryWide: read.registryWide ?? [],
    ...(heard ? { heard } : {}),
    ...(read.indexRecorded ? { indexRecorded: true as const } : {}),
    unpinned,
    problems: [
      ...(read.problems ?? []),
      ...manifestProblems,
      ...catalogProblems.map((c) => ({ file: c.file, ecosystem, error: `${c.why}, so ${c.names.slice(0, 5).join(", ")}${c.names.length > 5 ? ", ..." : ""}, declared through it, ${c.names.length === 1 ? "was" : "were"} not resolved and NOT checked: fix the catalog, then scan again` })),
    ],
    ...(notRegistry.length > 0 ? { notRegistry } : {}),
    signatures,
    digests,
    ...(platformUnfiltered ? { platformUnfiltered: true as const } : {}),
    ...(direct && direct.conflicts.size > 0 ? { conflicts: direct.conflicts } : {}),
    ...(unwatched ? { unwatched } : {}),
    resolvedAt,
  };
}

/** Each entry once: both sides of a merge conflict give what they agree on. */
const distinct = (entries: NotRegistryDependency[]): NotRegistryDependency[] => [...new Map(entries.map((e) => [JSON.stringify(e), e])).values()];

/** What of the scan that named a group's dependencies can say a name of its ecosystem: another one's manifest in the folder does not. */
function namesOf(group: ResolutionGroup, ecosystem: ReturnType<typeof mapEcosystem>): Array<[string, FileSignature]> {
  const own = manifestCandidate(group.dir, ecosystem) ?? (ecosystem === "Go" ? path.join(group.dir, "go.mod") : null);
  if (own === null) return [];
  const base = path.basename(own);
  const python = ecosystem === "PyPI";
  return [...(group.namesRead ?? [])].filter(([file]) => path.basename(file) === base || (python && !OTHER_MANIFESTS.has(path.basename(file))));
}
/** What the scan of a Python folder reads or looks for beside Python's own files. */
const OTHER_MANIFESTS: ReadonlySet<string> = new Set(["package.json", "Cargo.toml", "go.mod", "pnpm-workspace.yaml", "tsconfig.json", "Dockerfile", "docker-compose.yml", "docker-compose.yaml"]);

/** Whether a signature is a folder's: only those have the change time here (fileSignature). */
const isFolderSignature = (signature: FileSignature): boolean => signature.split(":").length === 4;

/** The names of the folders in `dir`: what a workspace pattern is matched against. */
function foldersIn(dir: string): string[] {
  try {
    return projectReaddirSync(dir, { withFileTypes: true }).filter((d) => !d.isFile()).map((d) => d.name).sort();
  } catch {
    return [];
  }
}

/** The package.json fields a resolution reads; any other field (scripts, metadata) can change freely. */
const MANIFEST_FIELDS = ["name", "dependencies", "devDependencies", "optionalDependencies", "peerDependencies", "bundleDependencies", "bundledDependencies", "workspaces", "overrides", "resolutions", "pnpm", "catalog", "catalogs", "packageManager"];

/** What a resolution reads of a package.json, in a word. */
const manifestDigest = (record: Record<string, unknown>): string => `json:${createHash("sha1").update(JSON.stringify(MANIFEST_FIELDS.map((k) => record[k] ?? null))).digest("base64")}`;

/**
 * What a resolution read from `file`, as a string that changes when that does: the dependency fields
 * of a package.json, the whole text of any other manifest, and for a directory the requirements files
 * it holds. "unreadable" or "absent" when it cannot be read.
 */
function inputDigest(file: string, groupDir: string): string {
  try {
    const st = projectStatSync(file);
    if (st.isDirectory()) return `dir:${requirementFiles(groupDir).join("|")}\0${foldersIn(file).join("/")}`;
  } catch {
    return "absent";
  }
  let text: string;
  try {
    text = readManifestText(file);
  } catch {
    // By its signature: what a side of a merge conflict declares is in force, and an edit to one is a change.
    return `unreadable:${fileSignature(file)}`;
  }
  if (path.basename(file) !== "package.json") return `text:${text}`;
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return `text:${text}`;
    const record = parsed as Record<string, unknown>;
    return manifestDigest(record);
  } catch {
    return `text:${text}`;
  }
}

/** Parent directories searched for a Python lockfile that covers a workspace member. */
const MAX_LOCK_PARENTS = 6;

/**
 * The dependencies a pyproject.toml declares when NO file in its directory
 * pins anything (no lockfile, no requirements file): none of them has a
 * version to check. Such a project scanned as "0 dependencies" with only a
 * hint to run `poetry install`, whatever tool it used (audit 2026-11-11,
 * M10). A uv or Poetry workspace member is pinned by a lockfile above it and
 * is left alone.
 */
function pyprojectUnpinned(dir: string, uncheckable: UncheckableDependency[]): UnpinnedRequirements[] {
  const file = path.join(dir, "pyproject.toml");
  let declared: string[];
  try {
    const parsed = parsePyprojectDependencies(readTextFile(file));
    declared = [...parsed.deps, ...parsed.devDeps];
  } catch {
    return [];
  }
  let parent = path.dirname(path.resolve(dir));
  for (let level = 0; level < MAX_LOCK_PARENTS; level++) {
    if (["uv.lock", "poetry.lock", "pdm.lock"].some((lock) => projectExists(path.join(parent, lock)))) return [];
    if (projectExists(path.join(parent, ".git")) || path.dirname(parent) === parent) break;
    parent = path.dirname(parent);
  }
  const elsewhere = new Set(uncheckable.map((u) => u.name));
  const names = declared.filter((name) => !elsewhere.has(name));
  return names.length > 0 ? [{ file, names }] : [];
}

/**
 * The groups with each member's (ResolutionGroup.member) plain mention of a name left out that the lockfile above takes only from elsewhere
 * than the registry. Counted, it outvoted the lockfile's word that the name is from git, and the scan sent it (2027-01-01; in 6.7.2 too, by
 * another slip). `whole` keeps what was read: the lockfile may take the name from the registry by the next call.
 */
export function withLockAbove(results: GroupResolution[]): GroupResolution[] {
  if (!results.some((r) => r.group.member)) return results;
  // Once for each lockfile: thousands of damaged members may lie below one.
  const locks: Array<{ above: string; elsewhere: Set<string> }> = [];
  for (const o of results) {
    if (o.group.member || mapEcosystem(o.group.language) !== "PyPI" || !o.privateIndex?.length) continue;
    // A package from git has no row; one from a private index has, at the version its private entry gives.
    const copy = (d: { name: string; version: string | null }) => `${lockName("PyPI", d.name)}\0${d.version ?? ""}`;
    const copies = new Set(o.privateIndex.map(copy));
    const named = new Set(o.privateIndex.filter((p) => p.version === null).map((p) => lockName("PyPI", p.name)));
    const open = new Set(o.audit.filter((d) => !copies.has(copy(d)) && !named.has(lockName("PyPI", d.name))).map((d) => lockName("PyPI", d.name)));
    const elsewhere = new Set(o.privateIndex.map((p) => lockName("PyPI", p.name)).filter((name) => name !== "" && !open.has(name)));
    if (elsewhere.size > 0) locks.push({ above: path.resolve(o.group.dir) + path.sep, elsewhere });
  }
  return results.map((r) => {
    if (!r.group.member) return r;
    const whole = r.whole ?? r;
    const dir = path.resolve(r.group.dir);
    const over = locks.filter((l) => dir.startsWith(l.above));
    if (over.length === 0) return whole;
    const ours = (name: string) => !over.some((l) => l.elsewhere.has(lockName("PyPI", name)));
    const kept = <T extends { name: string }>(list: T[]): T[] => list.filter((d) => ours(d.name));
    return { ...whole, whole, group: { ...whole.group, deps: whole.group.deps.filter(ours), devDeps: whole.group.devDeps.filter(ours) }, resolved: kept(whole.resolved), audit: kept(whole.audit) };
  });
}

/**
 * A resolution group for each pyproject.toml below the root that has no lockfile beside it and no
 * workspace lockfile above it (`discovery.unlockedManifests`). Such a manifest was only counted:
 * its `[tool.uv] index-url`, `[[tool.uv.index]]`, `[[tool.poetry.source]]` or `[[tool.pdm.source]]`
 * was never read for that folder, its dependencies were never named, and dependency_check and the
 * briefing sent them, and a new name, to OSV.dev and pypi.org (pre-publish round 10, W4). As a
 * group, its index rules apply under it (PrivatePackageRules reads a group's directory) and its
 * dependencies are listed as unpinned, never checked (pyprojectUnpinned).
 *
 * `members`: those a Python lockfile above holds all the same (ResolutionGroup.member).
 */
export function unlockedPythonGroups(root: string, manifests: ReadonlyArray<{ path: string; ecosystem: string }>, known: ReadonlyArray<ResolutionGroup>, members: ReadonlySet<string> = new Set()): ResolutionGroup[] {
  const taken = new Set(known.filter((g) => g.language === "python").map((g) => path.resolve(g.dir).toLowerCase()));
  const out: ResolutionGroup[] = [];
  for (const m of manifests) {
    if (m.ecosystem !== "PyPI" || path.basename(m.path) !== "pyproject.toml") continue;
    const dir = path.resolve(root, path.dirname(m.path));
    if (taken.has(dir.toLowerCase())) continue;
    taken.add(dir.toLowerCase());
    try {
      const namesRead = new Map([[path.join(dir, "pyproject.toml"), fileSignature(path.join(dir, "pyproject.toml"))]]);
      const parsed = parsePyprojectDependencies(readTextFile(path.join(dir, "pyproject.toml")));
      out.push({ dir, language: "python", deps: parsed.deps, devDeps: parsed.devDeps, targets: {}, namesRead, ...(members.has(m.path) ? { member: true as const } : {}) });
    } catch {
      // unreadable: the discovery note already says it was not checked
    }
  }
  return out;
}

/** unlockedManifestSources: the names, with where each comes from, and the manifests they were read from. */
export interface UnlockedManifestSources {
  entries: Array<{ ecosystem: string; entry: PrivateIndexEntry }>;
  /** The manifests that were not read (each entry's `file` and `unread`): what their folders install from is not known. */
  unread: Array<{ ecosystem: string; entry: PrivateIndexEntry }>;
  files: string[];
  /** Files in a merge conflict met on the way: read by their sides, or not known. */
  conflicts?: ReadonlyMap<string, "whole" | "open">;
  /** What a folder says of names whose pyproject.toml is damaged (it is no group then). */
  heard?: Array<{ dir: string; heard: HeardNames }>;
}

/**
 * Where the dependencies of each Cargo.toml and package.json the walk listed with no lockfile (and that is no group)
 * come from, when that is not the public registry: a Cargo `registry =`, `git =` or `path =` crate and the crate's own
 * name (manifestPrivateSources), an npm dependency taken from a path, git, a URL or a workspace (nonRegistryDirect).
 *
 * Such a manifest is only counted (`manifests_without_lockfile`): nothing is resolved or looked up for it, and that
 * stays so. But nothing read where its dependencies come from either, so `acme-core = { version = "1", registry =
 * "acme" }`, a `git =` crate and an npm dependency taken from a git URL were each sent to the public registry and
 * OSV.dev when dependency_check was asked about them by name, which is what the guard hook tells an agent to do
 * before it edits that manifest (cloud review 2026-12-22, F15; a pyproject.toml there is a group since W4). These
 * names are withheld when asked about (LiveIntelligence.privateReasonExactOne); no group is made, no row, no request.
 * An alias key and a catalog entry that could not be read are left out: they are a group's to judge.
 *
 * A manifest that was not read (its workspace's members past a bound, a size or nesting bound, a file this server may
 * not open) is given with its reason, and every name of its ecosystem is withheld when asked about, as for a root
 * manifest (review RC of 2026-12-27, B3: the entry was dropped here, and the names of a workspace of 1,025 patterns in a
 * subfolder were sent). One whose text cannot be parsed is given only when that text names a source that is not
 * public: a broken manifest in some folder of a repository, which cargo cannot read either, does not withhold a whole
 * ecosystem by itself (CHANGELOG.md, known limits).
 *
 * A pyproject.toml is here when it was not read, or when a uv.lock above holds its project: any other that reads is a
 * group of its own (unreadPyprojectSources).
 *
 * `inputs` is given the other files read on the way (the workspace root a Cargo.toml inherits from) with their signatures.
 */
export const unlockedManifestSources = (root: string, manifests: ReadonlyArray<{ path: string; ecosystem: string; named?: true }>, known: ReadonlyArray<ResolutionGroup>, inputs?: Map<string, FileSignature>): UnlockedManifestSources => runSteps(unlockedManifestSourcesSteps(root, manifests, known, inputs));

/** The same as steps, pausing between the readings of files in a merge conflict. `pass`: the Cargo members the walk has read. */
export function* unlockedManifestSourcesSteps(root: string, manifests: ReadonlyArray<{ path: string; ecosystem: string; named?: true }>, known: ReadonlyArray<ResolutionGroup>, inputs?: Map<string, FileSignature>, pass?: MemberPass): Steps<UnlockedManifestSources> {
  const reads = new Map<string, FileSignature>();
  let ours = true;
  // Each file in a merge conflict by its sides. The second reading has a pass of its own: what the first parsed is the other side's.
  const read = yield* notingReads(
    root,
    reads,
    bothSidesSteps(() => {
      const own = ours ? pass : new Map();
      ours = false;
      return oneMemberPass(() => unlockedSourcesOnce(root, manifests, known, inputs), own);
    }),
  );
  const { answers, conflicts } = read;
  const out: UnlockedManifestSources = { entries: answers.flatMap((a) => a.entries), unread: answers.flatMap((a) => a.unread), files: answers[0].files, ...(conflicts.size > 0 ? { conflicts } : {}), ...(answers[0].heard ? { heard: answers[0].heard } : {}) };
  if (inputs) addSignatures(inputs, new Map([...reads].slice(0, WATCHED_READS.most)));
  if (reads.size > WATCHED_READS.most) for (const ecosystem of new Set(manifests.map((m) => m.ecosystem))) out.unread.push({ ecosystem, entry: unreadFileEntry(path.resolve(root, manifests[0].path), tooManyReads(reads.size)) });
  const partly = notAllRead(read);
  if (partly) for (const ecosystem of new Set(manifests.map((m) => m.ecosystem))) out.unread.push({ ecosystem, entry: unreadFileEntry(path.resolve(root, manifests[0].path), partly) });
  return out;
}

/** Whether a file or folder of this name, beside a pyproject.toml, may name a package or an index: any lockfile, list or settings file. */
const namesPythonPackages = (name: string): boolean => name !== "pyproject.toml" && /\.(?:txt|in|lock|toml|cfg|ini|py|ya?ml)$|^pipfile|require|constraint/i.test(name);

function unlockedSourcesOnce(root: string, manifests: ReadonlyArray<{ path: string; ecosystem: string; changed?: true; named?: true }>, known: ReadonlyArray<ResolutionGroup>, inputs?: Map<string, FileSignature>): UnlockedManifestSources {
  const out: UnlockedManifestSources = { entries: [], unread: [], files: [] };
  // What the manifests of each ecosystem have had read for them so far (UNLOCKED_READING).
  const readFor = new Map<string, number>();
  const seenUnread = new Set<string>();
  const notRead = (ecosystem: string, entry: PrivateIndexEntry) => {
    if (seenUnread.has(entry.file)) return;
    seenUnread.add(entry.file);
    // One with a Cargo.lock beside it is the project's or a workspace's own: its group withholds what its lines show, and its members are
    // read by themselves. Met on the way up from one of them, it withheld every new crate of the project (review of 2027-01-01, A1, A2).
    // (One with more members than are read is not such a one: their manifests are read by nobody.)
    const shows = [NOT_PARSED, NOT_TOML, UNDECODED_TEXT, TWO_ENCODINGS_FILE, openConflictReason("Cargo.toml")].includes(entry.unread ?? "");
    if (shows && path.basename(entry.file) === "Cargo.toml" && projectExists(path.join(path.dirname(entry.file), "Cargo.lock"))) return;
    if (entry.unread === NOT_PARSED || entry.unread === NOT_TOML) {
      const raw = readRuleFile(entry.file);
      if (raw.state === "read" && !cargoTextNamesPrivate(raw.text)) return;
    }
    out.unread.push({ ecosystem, entry });
  };
  // The folder as it is written, not lowercased: on a file system that tells `Svc` from `svc`, the two are two
  // folders, and a key folded to one left the second's manifest unread, its private sources with it (the class of
  // review 2026-12-27, N3). Where the file system folds case, one folder met under two spellings is read twice,
  // and its entries are the same ones.
  const key = (ecosystem: string, dir: string) => `${ecosystem}\0${path.resolve(dir)}`;
  const taken = new Set(known.map((g) => key(mapEcosystem(g.language), g.dir)));
  const roots: CargoRootsRead = new Map();
  const cargoManifests: CargoManifestsRead = new Map();
  const workspaces = newWorkspacePass();
  const above: Parameters<typeof sourcesAbove>[2] = new Map();
  // A name a workspace root gives (a member's own name, a dependency it takes from a path) is given by every member
  // that asks the root: it is kept once.
  const npmGiven = new Set<string>();
  const rootsGiven = new Set<string>();
  const given = new Set<readonly PrivateIndexEntry[]>();
  for (const m of manifests) {
    const base = path.basename(m.path);
    const ecosystem = m.ecosystem === "crates.io" && base === "Cargo.toml" ? "crates.io" : m.ecosystem === "npm" && base === "package.json" ? "npm" : m.ecosystem === "PyPI" && base === "pyproject.toml" ? "PyPI" : null;
    if (!ecosystem) continue;
    const dir = path.resolve(root, path.dirname(m.path));
    if (taken.has(key(ecosystem, dir))) continue;
    taken.add(key(ecosystem, dir));
    out.files.push(path.join(dir, base));
    // One reading reads so much for an ecosystem and no more, whichever of its readers reads it (UNLOCKED_READING): a
    // manifest it did not get to is given as not read, and every name of its ecosystem is withheld when asked about.
    // Each ecosystem by itself: very large Cargo manifests leave the package.json files read.
    if ((readFor.get(ecosystem) ?? 0) > UNLOCKED_READING.bytes) {
      notRead(ecosystem, { name: "", version: null, registry: "a manifest that was not read", file: path.join(dir, base), unread: PAST_UNLOCKED_READING });
      continue;
    }
    const readBefore = projectBytesRead();
    try {
      if (ecosystem === "crates.io") {
        for (const entry of manifestPrivateSources(dir, ecosystem, { within: root, roots, manifests: cargoManifests, inputs, given })) {
          if (entry.unread !== undefined) notRead(ecosystem, entry);
          else if (entry.name) out.entries.push({ ecosystem, entry });
        }
      } else if (ecosystem === "PyPI") {
        // One that reads is a group (unlockedPythonGroups); this one did not when the project was walked, or a lockfile above holds its project.
        const { entries, unread, whole, says } = unreadPyprojectSources(path.join(dir, base));
        for (const entry of entries) out.entries.push({ ecosystem, entry });
        // (The index of a Poetry or PDM member is not the one of the project whose lockfile lists it: 6.7.2 checked that project's packages.)
        if (unread && !(m.named && whole)) notRead(ecosystem, unread);
        // A member that reads whole, in a folder with no other file that names a package, has said all it is asked for here. (Its
        // folder read as a project's cost 9 ms: an edit in a Poetry project of 300 members took 2.7 s, and takes 1 s without it, 2027-01-01, G3.)
        if (m.named && !m.changed && says && !projectReaddirSync(dir).some(namesPythonPackages)) continue;
        const { heard, inputs: included = [] } = heardInFolder(dir, root, m.changed ? { file: path.join(dir, base), error: null } : undefined);
        if (heard) (out.heard ??= []).push({ dir, heard: { ...heard, wide: [...heard.wide, ...sourcesAbove(dir, root, above)] } });
        for (const file of included) if (inputs && !inputs.has(file)) inputs.set(file, fileSignature(file));
      } else {
        const { unknown } = readPackageManifests(path.join(dir, base));
        if (unknown !== undefined) notRead(ecosystem, unreadFileEntry(path.join(dir, base), unknown));
        const none: VersionSource = { versions: new Map(), instances: [], source: null, kind: null };
        const direct = nonRegistryDirect(dir, none, new Set(), new Map(), [], workspaces);
        // Its workspace root's answer follows the first member that names the root, once (as each member's answer held
        // it), and after that the answer of the root that root is itself a member of: a workspace inside a workspace,
        // whose own manifest need not be among those read here (it was not followed at first, and a name the outer
        // root takes from a path was looked up: the lead's own reading of the round-4 fixes, 2026-12-27).
        const answers: Array<readonly NotRegistryDependency[]> = [direct];
        for (let above = workspaces.rootOf.get(dir); above !== undefined && !rootsGiven.has(above); above = workspaces.rootOf.get(above)) {
          rootsGiven.add(above);
          answers.push(workspaces.roots.get(above) ?? []);
        }
        for (const answer of answers) {
          for (const d of answer) {
            if (saysNoSource(d)) continue;
            const once = `${d.name}\0${d.file}\0${d.from}`;
            if (npmGiven.has(once)) continue;
            npmGiven.add(once);
            out.entries.push({ ecosystem, entry: { name: d.name, version: null, registry: d.from, file: d.file, local: true, ...(d.at ? { at: d.at } : {}) } });
          }
        }
      }
    } catch {
      // A reader that failed says nothing of where the names come from: not known, never "nothing private".
      notRead(ecosystem, { name: "", version: null, registry: "a file that could not be read", file: path.join(dir, base), unread: "could not be read" });
    }
    readFor.set(ecosystem, (readFor.get(ecosystem) ?? 0) + projectBytesRead() - readBefore);
  }
  // A catalog this reading did not read for its size (npm-catalog.ts CATALOG_READING) says nothing of where the names
  // taken from it come from. A catalog entry that cannot be resolved is otherwise left out here, as a group's to judge;
  // these manifests are in no group, so the file is given as one that was not read, and every npm name is withheld
  // when asked about, as for a manifest that was not read (review F2 of 2026-12-27, F4).
  for (const problem of workspaces.problems) {
    if (problem.why === CATALOGS_PAST_BOUND) notRead("npm", { name: "", version: null, registry: "a catalog that was not read", file: problem.file, unread: "was not read, because the catalog files read for this project are more than this server reads in one reading" });
  }
  return out;
}

/** Whether a file of the group was not the same at two readings of it (recordSignature, noteRead). */
export const readInTwoStates = (result: GroupResolution): boolean => [...result.signatures.values()].includes(MOVED);

/** True when any file the resolution depended on changed, appeared, or vanished. */
export function groupIsStale(result: GroupResolution): boolean {
  // Resolved without the host-platform filter: again once cargo has answered or can be asked again (a1201 L2).
  if (result.platformUnfiltered && cargoPlatformRecheckDue(result.group.dir)) return true;
  if (!anySignatureChanged(result.signatures)) return false;
  // Read in two states: as it is now it may be as it was, or say the same, and what was read of it is wrong all the same.
  if (readInTwoStates(result)) return true;
  const digests = new Map((result.digests ?? []).map((d) => [d.file, d.digest]));
  const moved: string[] = [];
  for (const [file, recorded] of result.signatures) if (fileSignature(file, recorded.split(":").length === 4) !== recorded) moved.push(file);
  // Only inputs with a digest moved, and what was read from them is the same: take the new
  // signatures and keep the resolution (a script edited in package.json, a temporary file).
  if (moved.length === 0 || moved.some((file) => !digests.has(file) || inputDigest(file, result.group.dir) !== digests.get(file))) return moved.length > 0;
  for (const file of moved) result.signatures.set(file, fileSignature(file));
  return false;
}

/**
 * The group with the dependency names its directory declares now, read by the same scanner that
 * named them at startup (scanCurrentProject, as the project-tree walk does). A group is re-resolved
 * because one of its files changed, and the change may be a dependency added or removed: re-run
 * with the startup names, the versions and the advisory set followed the files while the direct
 * rows did not. package.json `{ ms }` with no lockfile, `lodash` added: vulnerability_scan scanned
 * 2 pins and dependency_health listed `ms` alone until the server restarted (6.5.0 and the 6.5.1
 * candidate). Only called for a group that is stale, so an unchanged project reads nothing.
 */
export function withDeclaredNames(group: ResolutionGroup): ResolutionGroup {
  let scan: ReturnType<typeof scanCurrentProject>;
  try {
    scan = scanCurrentProject(group.dir);
  } catch {
    return group;
  }
  const ecosystem = mapEcosystem(group.language);
  // The scanner's keys ("npm", "rust", ...) and a group's language ("javascript" from the test seam) name the same ecosystem.
  const declared = Object.entries(scan.depsByEcosystem).find(([language]) => mapEcosystem(language) === ecosystem)?.[1];
  // Nothing declared now (every dependency removed; Ruby and PHP, which the lockfile names): no names, as at startup.
  return { ...group, deps: declared?.deps ?? [], devDeps: declared?.devDeps ?? [], targets: scan.depTargets, ...(scan.namesRead ? { namesRead: scan.namesRead } : {}) };
}
