// SPDX-License-Identifier: Apache-2.0
/**
 * Go module release index for dependency_check, from the module proxy
 * (proxy.golang.org, the host `go get` downloads from):
 *
 * - `/@v/list`: the tagged versions, `+incompatible` ones included (a module
 *   that predates modules and tags v2+ without a `/v2` path).
 * - `/@v/<version>.info`: one release's time. The list carries no dates, so
 *   this is read for the versions being judged only (cached; a published
 *   version never changes). A pseudo-version (`v0.0.0-20240102150405-abcdef123456`)
 *   is not in the list; its `.info` both confirms it exists and dates it.
 * - When a tagged version became available. The `Time` of `.info` is the time of the commit the
 *   tag names, which its author writes: a tag cut today on a commit of last month is "a month
 *   old" by it, and a commit can be dated at will. Up to 6.7.2 that was the release's publish
 *   time, so the 3-day hold did not apply to such a release at all. Of 122 versions of 16
 *   well-known modules read on 2026-12-19, 29 became available more than 3 days after their
 *   commit time (github.com/stretchr/testify v1.12.0: 67.7 days; golang.org/x/sys v0.47.0: 7.8).
 *   The proxy says when it first stored a version: the `Last-Modified` of its `.mod` (and `.zip`),
 *   which equalled index.golang.org's first-seen time for every version compared and was never
 *   earlier than the commit time in the 122. A version's publish time is the later of the two
 *   (storedAt); the commit time is kept beside it (`committedAt`) and said. A pseudo-version is
 *   dated the same way (2026-12-20): up to then it kept its commit time, so an untagged module,
 *   whose `latest` is a pseudo-version, was as old as its author dated the commit. Read that day,
 *   14 pseudo-versions of well-known modules: the newest of each was stored within 10 minutes of
 *   its commit. A commit nobody fetched through the proxy is stored when first asked for, by this
 *   server included, and is 0 days old from then, as a tag nobody fetched is.
 *   A go.mod that could not be read says nothing of when the version was stored: the version then
 *   has no publish time in that call (`publishedAt` null, `committedAt` set), and its age is not
 *   judged. An answer that carries no `Last-Modified` (none was seen in 235 reads) leaves the
 *   commit time in place.
 * - The latest version's `go.mod`: its `retract` directives withdraw versions
 *   (`go get` skips them), reported like a yank.
 * - An untagged module: `@latest` gives its newest pseudo-version.
 *
 * Major versions 2+ are different module paths (`.../v5`); the proxy lists
 * each path's own versions only.
 *
 * - A judged release's own `go.mod`: its `require` lines, the minimum versions a
 *   project that takes the release gets (getRequirements).
 *
 * Not applicable to Go and reported so by the signals: publisher identity
 * (integrity is checked against sum.golang.org instead), install hooks (Go
 * runs no package code at download), which dependencies a release adds.
 */

import { withinCallBudget } from "../call-budget.js";
import { sanitizeThirdParty } from "../untrusted-text.js";
import type { LiveCache } from "./cache.js";
import type { RateLimiter } from "./rate-limiter.js";
import { readHttpDate } from "./host-clock.js";
import { fetchWithTimeout } from "./http-utils.js";
import { namesAnotherPackage } from "./document-name.js";
import { compareVersions } from "./version-compare.js";
import { escapeGoPath } from "./upgrade-go.js";
import type { PackageReleaseIndex, RegistryLookup, ReleaseMetadataSource, ReleaseRecord, ReleaseRequirement, ReleaseRequirements } from "./release-metadata.js";
import { withoutTail } from "../text-runs.js";

const GO_PROXY = "https://proxy.golang.org";
const TIMEOUT_MS = 15_000;
const LIST_TTL = 3600;
const INFO_TTL = 30 * 86_400;
/** `.info` reads per getReleases call. */
const MAX_INFO_READS = 6;

export const GO_NOT_APPLICABLE =
  "not applicable to Go modules: the proxy carries no publisher identity (downloads are checked against sum.golang.org)";

/** A Go version: release, prerelease, pseudo-version, optional `+incompatible`. */
export const GO_VERSION = /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+incompatible)?$/;
const PSEUDO = /(?:^v\d+\.\d+\.\d+-|[.-])(?:0\.)?(\d{14})-[0-9a-f]{12}(?:\+incompatible)?$/;

/** `v`-prefixed spelling of a Go version ("1.2.3" -> "v1.2.3"). */
export function goVersion(raw: string): string {
  const v = raw.trim();
  return /^\d/.test(v) ? `v${v}` : v;
}

/** The commit time a pseudo-version embeds, as ISO, or null when `version` is not one. */
export function pseudoVersionTime(version: string): string | null {
  const m = PSEUDO.exec(version);
  if (!m) return null;
  const t = m[1];
  return `${t.slice(0, 4)}-${t.slice(4, 6)}-${t.slice(6, 8)}T${t.slice(8, 10)}:${t.slice(10, 12)}:${t.slice(12, 14)}Z`;
}

export interface Retraction {
  low: string;
  high: string;
  rationale: string | null;
}

/** The lines of a go.mod, whatever its line endings (LF, CRLF or bare CR): no line keeps a carriage return. */
export function goModLines(goMod: string): string[] {
  return goMod.split(/\r\n|\r|\n/);
}

/** `retract` directives of a go.mod: single versions, `[low, high]` intervals, and blocks of either. */
export function parseRetractions(goMod: string): Retraction[] {
  const out: Retraction[] = [];
  const entry = (text: string) => {
    const [body, ...comment] = text.split("//");
    const rationale = sanitizeThirdParty(comment.join("//")) || null;
    const interval = /^\s*\[\s*(v[^\s,]+)\s*,\s*(v[^\s\]]+)\s*\]\s*$/.exec(body);
    if (interval) out.push({ low: interval[1], high: interval[2], rationale });
    else {
      const single = /^\s*(v\S+)\s*$/.exec(body);
      if (single) out.push({ low: single[1], high: single[1], rationale });
    }
  };
  const lines = goModLines(goMod);
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*retract\s+(?!\s)(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (m[1].trim().startsWith("(")) {
      for (i++; i < lines.length && !/^\s*\)/.test(lines[i]); i++) entry(lines[i]);
    } else {
      entry(m[1]);
    }
  }
  return out;
}

/**
 * The deprecation a go.mod declares for its module, as the go command reads it (x/mod modfile
 * parseDeprecation; `go list -m -u` reports it): a paragraph starting "Deprecated:" in the comment
 * lines directly above the `module` directive or after it on the same line, running to the end of
 * that paragraph (an empty `//` line ends it). Null when there is none, or its message is empty.
 * Third-party text: sanitised here, quoted wherever it is shown (fix round a1201, B2: a module whose
 * go.mod said "Deprecated: Use the google.golang.org/protobuf module instead." was answered as current).
 */
export function parseModuleDeprecation(goMod: string): string | null {
  const lines = goModLines(goMod);
  const at = lines.findIndex((l) => /^\s*module\s/.test(l));
  if (at < 0) return null;
  const comments: string[] = [];
  for (let i = at - 1; i >= 0 && /^\s*\/\//.test(lines[i]); i--) comments.unshift(lines[i].trim().slice(2).trim());
  const code = withoutTail(lines[at], /\/\//g).length;
  if (code < lines[at].length) comments.push(lines[at].slice(code + 2).trim());
  const m = /(?:^|\n\n)Deprecated: *([\s\S]*?)(?:$|\n\n)/.exec(comments.join("\n"));
  const message = m ? sanitizeThirdParty(m[1].replace(/\s+/g, " ").trim()) : "";
  return message ? message : null;
}

/** A module path as go.mod writes one: path elements of letters, digits and `. _ ~ -`, the first with a dot (a host). */
const GO_MODULE_PATH = /^(?=[^./]+\.[^/])[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9._~-]+)*$/;
const GO_MODULE_PATH_MAX = 255;

/**
 * The module path a go.mod declares (`module example.com/x`, quoted, or in a one-line block), or
 * null when it has no `module` directive or its path does not read as a module path. Read to tell a
 * go.mod the proxy served for another module from the one asked for (goModOfAnotherModule).
 */
export function goModModulePath(goMod: string): string | null {
  const lines = goModLines(goMod);
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*module(?=[\s("`])\s*(?!\s)(.*)$/.exec(lines[i]);
    if (!m) continue;
    let rest = m[1].split("//")[0].trim();
    if (rest.startsWith("(")) {
      rest = rest.slice(1).trim();
      // A block: the path is on the first line inside it that is not a comment.
      for (let j = i + 1; rest === "" && j < lines.length && !/^\s*\)/.test(lines[j]); j++) rest = lines[j].split("//")[0].trim();
      rest = rest.replace(/\)\s*$/, "").trim();
    }
    const path = rest.replace(/^"(.*)"$/, "$1").replace(/^`(.*)`$/, "$1");
    return path.length <= GO_MODULE_PATH_MAX && GO_MODULE_PATH.test(path) ? path : null;
  }
  return null;
}

/**
 * The other module `goMod`, served by the proxy for `module`, belongs to: its `module` directive,
 * when that reads as a module path and is not this one; else null. Letter case is not a difference
 * (document-name.ts: the proxy serves `github.com/Sirupsen/logrus` releases whose go.mod says
 * `github.com/sirupsen/logrus`, a spelling go-path.ts judges), and a go.mod whose directive cannot
 * be read is not compared. The go command refuses such a release ("module declares its path as"),
 * and its go.mod says nothing of this module's retractions or requirements.
 */
export function goModOfAnotherModule(module: string, goMod: string): string | null {
  const declared = goModModulePath(goMod);
  return namesAnotherPackage("Go", module, declared) ? declared : null;
}

/** How a go.mod served for another module is said (`other` is a module path: goModModulePath). */
const anotherModule = (other: string) => `Go module proxy answered with the go.mod of another module (${other.slice(0, 80)})`;

/**
 * The `require` lines of a go.mod, single and in blocks: each module at the minimum version the
 * release needs (minimal version selection gives a project that takes the release at least these).
 * `replace` and `exclude` are left out: the go command applies them from the main module only. A
 * line whose path or version is not one is counted `unreadable`, never passed on.
 */
export function parseGoRequires(goMod: string): ReleaseRequirements {
  const out = new Map<string, ReleaseRequirement>();
  let unreadable = 0;
  const entry = (text: string) => {
    const [body, ...comment] = text.split("//");
    const parts = body.trim().split(/\s+/).filter(Boolean);
    if (parts.length === 0) return;
    const path = (parts[0] ?? "").replace(/^"(.*)"$/, "$1");
    const version = parts[1] ?? "";
    if (parts.length !== 2 || path.length > GO_MODULE_PATH_MAX || !GO_MODULE_PATH.test(path) || !GO_VERSION.test(version)) {
      unreadable++;
      return;
    }
    const indirect = /^\s*indirect\b/.test(comment.join("//"));
    const seen = out.get(path);
    // One module listed twice: the higher minimum is what selection uses.
    if (!seen || compareVersions(version, seen.spec, "Go") > 0) out.set(path, { name: path, spec: version, ...(indirect ? { indirect: true as const } : {}) });
  };
  const lines = goModLines(goMod);
  for (let i = 0; i < lines.length; i++) {
    const m = /^\s*require\b\s*(?!\s)(.*)$/.exec(lines[i]);
    if (!m) continue;
    if (m[1].trim().startsWith("(")) {
      for (i++; i < lines.length && !/^\s*\)/.test(lines[i]); i++) entry(lines[i]);
    } else {
      entry(m[1]);
    }
  }
  return { requirements: [...out.values()], unreadable };
}

/** A module's version list with its retractions, as cached: only a list whose retractions were read. */
interface CachedList {
  versions: string[];
  retractions: Retraction[];
  /**
   * The module's deprecation message from the same go.mod (parseModuleDeprecation), null when it
   * declares none. A row cached before it was read (no field) is read again.
   */
  deprecated?: string | null;
  /** The release whose go.mod that was. */
  deprecatedIn?: string | null;
  /** Set on a row that says its retractions were not read: such a row is never an answer. */
  retractionsNote?: string | null;
  /** The module path the newest listed version's go.mod declares, when it is not this one (a renamed module). */
  renamedTo?: string | null;
  /** The listed version whose go.mod that was. */
  renamedIn?: string | null;
}

/** How this server's own request limit is named in an answer. */
export const GO_PROXY_NAME = "the Go proxy";
/** The most Go proxy reads one dependency_check item makes (version list, newest go.mod, `.info` of `to` and `from`). */
export const GO_READS_PER_ITEM = 4;
/** The longest one Go proxy read waits in line for this server's own request limit. */
export const GO_QUEUE_MAX_WAIT_MS = 10_000;
/** Kept back from a call's budget when a read waits in line: the item's later reads, its OSV.dev query and the answer. */
const GO_QUEUE_RESERVE_MS = 5_000;

/** A read this server's own request limit did not let through in time: never sent, never the proxy's answer. */
class OwnLimitReached extends Error {
  constructor(readonly retryAfterSeconds: number) {
    super(`this server's own request limit for ${GO_PROXY_NAME} was reached, so the read was not sent (it can be made in ${retryAfterSeconds} s)`);
  }
}

/** A read that failed, as the lookup it makes. */
type Unreachable = Extract<RegistryLookup<never>, { status: "unreachable" }>;

/** One `.info` read: the proxy's answer, a version it does not serve, or a read that failed (with why). */
type InfoRead = { info: { Version?: string; Time?: string } } | { missing: true } | { failed: Unreachable };

export class GoReleasesReader implements ReleaseMetadataSource {
  /** Version-list reads in flight, by module: concurrent items of one module share one read. */
  private listing = new Map<string, Promise<RegistryLookup<CachedList>>>();

  constructor(
    private cache: LiveCache,
    private rateLimiter: RateLimiter,
  ) {}

  /**
   * The release index, retractions applied, with the dates of the versions being judged. Unreachable
   * when the list, the retractions or a judged version's date could not be read: no release is
   * judged on a partial index, and the reason names what was missing (and this server's own request
   * limit, when that is why).
   */
  async getReleases(module: string, wanted: string[]): Promise<RegistryLookup<PackageReleaseIndex>> {
    // Dates (and existence, for a pseudo-version) of the versions being judged.
    const want = [...new Set(wanted.map(goVersion))].filter((v) => GO_VERSION.test(v)).slice(0, MAX_INFO_READS);
    // Every read this call needs is taken from the limit at once: it is let through with all of them
    // in time, or refused now with when to ask again, never cut off after spending some.
    const credit: Credit = { left: this.readsNeeded(module, want) };
    if (credit.left > 0 && !(await this.rateLimiter.acquire("go", this.queueDeadline(), credit.left))) {
      return failure(new OwnLimitReached(this.rateLimiter.retryAfterSeconds("go", credit.left)));
    }
    try {
      const list = await this.list(module, credit);
      if (list.status !== "ok") return list;
      const { versions, retractions, deprecated, deprecatedIn, renamedTo, renamedIn } = list.data;
      const releases: Record<string, ReleaseRecord> = {};
      for (const version of versions) releases[version] = record(version, null, retractions);

      // Each version's .info, and beside it when the proxy first stored it (the head of this file):
      // asked together, so dating a release takes one round trip as before. A pseudo-version too.
      const reads = await Promise.all(
        want.map(async (version) => {
          const [read, stored] = await Promise.all([this.info(module, version, credit), this.storedAt(module, version)]);
          return { version, read, stored };
        }),
      );
      const failed = reads.find((r) => "failed" in r.read);
      if (failed && "failed" in failed.read) return failed.read.failed;
      const storedOf = new Map(reads.filter(({ read }) => "info" in read && read.info.Time).map((r) => [r.version, r.stored] as const));
      for (const { version, read } of reads) {
        if (!("info" in read)) continue;
        const { info } = read;
        // The proxy answers `v20.10.0` with the `v20.10.0+incompatible` release: file it under its own name.
        if (info.Version && info.Version !== version) continue;
        const time = info.Time ?? pseudoVersionTime(version);
        const stored = storedOf.get(version) ?? null;
        const { committedAt: _before, ...known } = releases[version] ?? record(version, null, retractions);
        // When it was stored could not be read: the commit time alone is no publish time (its author wrote it).
        if (stored === STORED_UNREAD) {
          releases[version] = { ...known, publishedAt: null, ...(time ? { committedAt: time } : {}) };
          continue;
        }
        const later = time && stored && Date.parse(stored) > Date.parse(time);
        releases[version] = { ...known, publishedAt: later ? stored : (time ?? null), ...(later ? { committedAt: time } : {}) };
      }
      return {
        status: "ok",
        data: {
          ecosystem: "Go",
          name: module,
          createdAt: null,
          releases,
          ...(deprecated ? { moduleDeprecated: { message: deprecated, in: deprecatedIn ?? null } } : {}),
          ...(renamedTo && renamedIn ? { moduleRenamed: { to: renamedTo, in: renamedIn } } : {}),
        },
      };
    } finally {
      this.rateLimiter.refund("go", credit.left);
    }
  }

  /** The proxy reads getReleases would make now: the list and newest go.mod unless cached or in flight, and each uncached `.info`. */
  private readsNeeded(module: string, want: string[]): number {
    const listed = this.listing.has(module) || this.cachedList(module) !== null ? 0 : 2;
    return listed + want.filter((v) => this.cache.get(infoKey(module, v)) === null).length;
  }

  async getCreatedAt(): Promise<RegistryLookup<string | null>> {
    return { status: "ok", data: null };
  }

  /**
   * What one release's own go.mod requires (`/@v/<version>.mod`, the file `go get` reads). A
   * published version's go.mod never changes, so it is kept as long as its `.info`.
   */
  async getRequirements(module: string, version: string): Promise<RegistryLookup<ReleaseRequirements>> {
    const v = goVersion(version);
    if (!GO_VERSION.test(v)) return { status: "not_found", detail: `"${version.slice(0, 40)}" is not a Go version` };
    const key = requiresKey(module, v);
    const hit = this.cache.get<ReleaseRequirements>(key);
    if (hit) return { status: "ok", data: hit };
    try {
      // The registry-CDN bucket (as fix-path lookups): a requirement read never starves the version lists.
      const res = await this.get(`${GO_PROXY}/${escapeGoPath(module)}/@v/${escapeGoPath(v)}.mod`, undefined, "fixpath-registry");
      if (res.status === 404 || res.status === 410) return { status: "not_found", detail: `the Go proxy has no go.mod for ${v}` };
      if (!res.ok) return { status: "unreachable", detail: `Go module proxy answered HTTP ${res.status}` };
      this.noteStored(module, v, res);
      const goMod = await res.text();
      // Another module's go.mod says nothing about what this release requires: never kept.
      const other = goModOfAnotherModule(module, goMod);
      if (other) return { status: "unreachable", detail: anotherModule(other) };
      const data = parseGoRequires(goMod);
      this.cache.set(key, data, "go", INFO_TTL);
      return { status: "ok", data };
    } catch (err) {
      return failure(err);
    }
  }

  private cachedList(module: string): CachedList | null {
    const hit = this.cache.get<CachedList>(listKey(module));
    return hit && !hit.retractionsNote && hit.deprecated !== undefined ? hit : null;
  }

  private async list(module: string, credit?: Credit): Promise<RegistryLookup<CachedList>> {
    const hit = this.cachedList(module);
    if (hit) return { status: "ok", data: hit };
    const running = this.listing.get(module);
    if (running) return running;
    const read = this.readList(module, credit).finally(() => this.listing.delete(module));
    this.listing.set(module, read);
    return read;
  }

  /**
   * The version list and the retractions in the newest version's go.mod, cached only when both were
   * read (an empty retraction list is a read one). Anything less is unreachable and cached nowhere:
   * a list without its retractions would judge a retracted release as published and clean.
   */
  private async readList(module: string, credit?: Credit): Promise<RegistryLookup<CachedList>> {
    const base = `${GO_PROXY}/${escapeGoPath(module)}`;
    let versions: string[];
    try {
      const res = await this.get(`${base}/@v/list`, credit);
      // The proxy answers 404 / 410 for a path it cannot resolve.
      if (res.status === 404 || res.status === 410) {
        return { status: "not_found", detail: `"${module}" is not a module the Go proxy can resolve` };
      }
      if (!res.ok) return { status: "unreachable", detail: `Go module proxy answered HTTP ${res.status}` };
      versions = (await res.text()).split("\n").map((v) => v.trim()).filter((v) => GO_VERSION.test(v));
      if (versions.length === 0) {
        // Untagged: the newest pseudo-version.
        const latest = await this.get(`${base}/@latest`, credit);
        if (latest.ok) {
          const info = (await latest.json()) as { Version?: string; Time?: string };
          if (info.Version && GO_VERSION.test(info.Version)) {
            versions = [info.Version];
            if (info.Time) this.cache.set(infoKey(module, info.Version), info, "go", INFO_TTL);
          }
        } else if (latest.status !== 404 && latest.status !== 410) {
          return { status: "unreachable", detail: `Go module proxy answered HTTP ${latest.status} for the newest pseudo-version` };
        }
      }
    } catch (err) {
      return failure(err);
    }

    // Retractions live in the newest version's go.mod.
    let retractions: Retraction[] = [];
    let deprecated: string | null = null;
    let renamedTo: string | null = null;
    const newest = versions.reduce<string | null>((max, v) => (max === null || compareVersions(v, max, "Go") > 0 ? v : max), null);
    if (newest) {
      const where = `the go.mod of ${newest}`;
      try {
        const res = await this.get(`${base}/@v/${escapeGoPath(newest)}.mod`, credit);
        if (!res.ok) return { status: "unreachable", detail: `Go module proxy answered HTTP ${res.status} for ${where}`, withdrawalsUnread: where };
        this.noteStored(module, newest, res);
        const goMod = await res.text();
        // A go.mod that declares another path is how a renamed module looks from its old path: the
        // repository's later tags are still listed here, and their go.mod names the new path
        // (github.com/imdario/mergo's v1.0.2 says dario.cat/mergo). The go command reads the
        // retract and Deprecated lines of this file whatever path it declares (`go list -m
        // -retracted` at the old path loads it with no path check) and refuses only the versions
        // whose own go.mod names the other path. So the older versions are judged as before, with
        // the retractions this file lists, and the rename is passed on (fix round a1214b, R1: the
        // name check answered every version of a renamed module as unread).
        renamedTo = goModOfAnotherModule(module, goMod);
        retractions = parseRetractions(goMod);
        // The module's deprecation lives in the same file (the go command reads it from there too).
        deprecated = parseModuleDeprecation(goMod);
        // The same file is what the newest release requires (getRequirements): kept only when it is
        // this module's, so a read of the renamed version's own requirements still meets the name check.
        if (!renamedTo) this.cache.set(requiresKey(module, newest), parseGoRequires(goMod), "go", INFO_TTL);
      } catch (err) {
        return { ...failure(err, where), withdrawalsUnread: where };
      }
    }
    const data: CachedList = { versions, retractions, deprecated, deprecatedIn: deprecated ? newest : null, renamedTo, renamedIn: renamedTo ? newest : null };
    // A list read through a go.mod that declares another path is answered, never kept: the next call reads it again.
    if (!renamedTo) this.cache.set(listKey(module), data, "go", LIST_TTL);
    return { status: "ok", data };
  }

  private async info(module: string, version: string, credit?: Credit): Promise<InfoRead> {
    const key = infoKey(module, version);
    const hit = this.cache.get<{ Version?: string; Time?: string }>(key);
    if (hit) return { info: hit };
    try {
      const res = await this.get(`${GO_PROXY}/${escapeGoPath(module)}/@v/${escapeGoPath(version)}.info`, credit);
      // Not served: the version does not exist (a pseudo-version) or carries no date.
      if (res.status === 404 || res.status === 410) return { missing: true };
      if (!res.ok) return { failed: { status: "unreachable", detail: `Go module proxy answered HTTP ${res.status} for the .info of ${version}` } };
      const info = (await res.json()) as { Version?: string; Time?: string };
      this.cache.set(key, info, "go", INFO_TTL);
      return { info };
    } catch (err) {
      return { failed: failure(err, `the .info of ${version}`) };
    }
  }

  /** How long a read may wait in line now: what the running call can afford, never past GO_QUEUE_MAX_WAIT_MS. */
  private queueDeadline(): number {
    return this.rateLimiter.now() + withinCallBudget(GO_QUEUE_MAX_WAIT_MS, GO_QUEUE_RESERVE_MS);
  }

  /**
   * One proxy request, paid from `credit` when the caller took its tokens already, else waiting in
   * line for this server's own request limit (queueDeadline). Refused with OwnLimitReached when no
   * token would come in time: the request is then never sent.
   */
  private async get(url: string, credit?: Credit, bucket: "go" | "fixpath-registry" = "go", method?: "HEAD"): Promise<Response> {
    if (credit && credit.left > 0) credit.left--;
    else if (!(await this.rateLimiter.acquire(bucket, this.queueDeadline()))) throw new OwnLimitReached(this.rateLimiter.retryAfterSeconds(bucket));
    return fetchWithTimeout(url, method ? { method } : {}, TIMEOUT_MS);
  }

  /** Keep when the proxy stored `version`: the `Last-Modified` of an answer for its go.mod. One that carries none is asked again within the hour. */
  private noteStored(module: string, version: string, res: Response): void {
    const at = typeof res.headers?.get === "function" ? readHttpDate(res.headers.get("last-modified")) : null;
    this.cache.set(storedKey(module, version), { storedAt: at === null ? null : new Date(at).toISOString() }, "go", at === null ? LIST_TTL : INFO_TTL);
  }

  /**
   * When the proxy first stored `version` (ISO); null when its answer did not say (the commit time
   * then stands) or the proxy has no go.mod for it; STORED_UNREAD when the go.mod could not be read,
   * which is not "it did not say". The go.mod read that says it is the one getRequirements makes,
   * so a release that is judged costs no request more; where that go.mod was read by a server that
   * kept no `Last-Modified`, its headers alone are asked for.
   */
  private async storedAt(module: string, version: string): Promise<string | null | typeof STORED_UNREAD> {
    const key = storedKey(module, version);
    const hit = this.cache.get<{ storedAt: string | null }>(key);
    if (hit) return hit.storedAt;
    if (this.cache.get(requiresKey(module, version))) {
      try {
        const res = await this.get(`${GO_PROXY}/${escapeGoPath(module)}/@v/${escapeGoPath(version)}.mod`, undefined, "fixpath-registry", "HEAD");
        void res.body?.cancel().catch(() => undefined);
        if (res.ok) this.noteStored(module, version, res);
        else if (res.status !== 404 && res.status !== 410) return STORED_UNREAD;
      } catch {
        return STORED_UNREAD;
      }
    } else {
      const read = await this.getRequirements(module, version);
      // Kept by noteStored whenever the proxy answered, also where the go.mod was of another module.
      if (read.status === "unreachable" && !this.cache.get(key)) return STORED_UNREAD;
    }
    return this.cache.get<{ storedAt: string | null }>(key)?.storedAt ?? null;
  }
}

/** storedAt: the go.mod that says when the version was stored could not be read. */
const STORED_UNREAD = "unread" as const;

/** Tokens a getReleases call took from the limit for its own reads: one spent per read, the rest refunded. */
interface Credit {
  left: number;
}

const listKey = (module: string) => `go-releases:${module}`;
const infoKey = (module: string, version: string) => `go-info:${module}@${version}`;
const requiresKey = (module: string, version: string) => `go-mod-requires:v1:${module}@${version}`;
const storedKey = (module: string, version: string) => `go-mod-stored:v1:${module}@${version}`;

/** A failed proxy read as a lookup: this server's own limit named as such, anything else as the proxy's failure. */
function failure(err: unknown, what?: string): Unreachable {
  if (err instanceof OwnLimitReached) {
    return {
      status: "unreachable",
      detail: what ? `${what} was not read: ${err.message}` : err.message,
      ownLimit: { registry: GO_PROXY_NAME, retryAfterSeconds: err.retryAfterSeconds },
    };
  }
  const message = err instanceof Error ? err.message : String(err);
  return { status: "unreachable", detail: what ? `Go module proxy: ${what}: ${message}` : `Go module proxy: ${message}` };
}

function record(version: string, publishedAt: string | null, retractions: Retraction[]): ReleaseRecord {
  const hit = retractions.find((r) => compareVersions(version, r.low, "Go") >= 0 && compareVersions(version, r.high, "Go") <= 0);
  return {
    version,
    publishedAt,
    trust: 0,
    trustEvidence: GO_NOT_APPLICABLE,
    installScripts: null,
    deprecated: hit?.rationale ? `retracted: ${hit.rationale}` : null,
    withdrawn: hit ? "retracted" : null,
    dependencies: null,
  };
}
