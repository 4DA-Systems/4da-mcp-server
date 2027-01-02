// SPDX-License-Identifier: Apache-2.0
/**
 * NOTES: how it reads; not part of the contract (what-should-i-know.ts THE CONTRACT).
 *
 * what_should_i_know and private packages (pre-publish audit 2026-11-13, S3). A task that upgrades
 * a private package (`@acme/vault-core`, private by the project's `.npmrc`) came back "No
 * dependency of this project is named in the task" and safe_to_delegate: private copies are kept
 * out of the dependency set every lookup reads, so the briefing never saw them. Nothing about a
 * private package is looked up, so the briefing says so first, and a task that touches one is
 * never safe to delegate on the scan's word.
 */

import { AMBIGUOUS_SPEC_MARK, NOT_REGISTRY_MARK, UNREAD_CATALOG_MARK } from "../live/private-packages.js";
import type { ResolvedDependency } from "../live/types.js";
import { detectTaskPackages } from "./briefing-task-scope.js";
import { boundWords, MAX_TASK_WORD } from "./briefing-task-screen.js";
import { withoutEnd } from "../text-runs.js";

export interface PrivateTaskPackage {
  package: string;
  ecosystem: string;
  /** The installed versions, when the project installs it. */
  installed: string[];
  /** Which file or setting makes it private. */
  why: string;
  /** Set when it is withheld only because this lockfile or manifest could not be read (PrivateDependency.unreadable_file). */
  unreadable_file?: string;
  /**
   * Set when it is withheld because the index this project installs it from was not read (a requirements
   * include that was not read, an index value that is no URL): nobody knows it to be private, and there is
   * no private registry to ask (audit 2026-12-20). The reason (`why`) says what has the index read.
   */
  index_not_read?: true;
}

/** Marks the entries whose reason is an index nobody read (LiveIntelligence.indexNotRead), once every entry is in. */
export function markIndexNotRead(found: PrivateTaskPackage[], indexNotRead: ((why: string) => boolean) | undefined): void {
  if (!indexNotRead) return;
  for (const p of found) if (!p.unreadable_file && indexNotRead(p.why)) p.index_not_read = true;
}

/** The briefing's action when every private entry left to act on is one whose index was not read. */
export const INDEX_NOT_READ_ACTION = "Have that index read (the reason says how), then ask again: until it is read, where these packages come from is not known and this server sends none of their names.";
/** Added to the private action when the task also touches a package whose index was not read. */
export const INDEX_NOT_READ_ALSO = " For the ones whose index is not known, have that index read (the reason says how), then ask again.";

export interface PrivateLookup {
  getPrivateAuditDeps?(): ResolvedDependency[];
  getAuditDeps?(): ResolvedDependency[];
  getPrivateDependencies?(): Array<{ ecosystem: string; name: string; version: string | null; why: string; unreadable_file?: string }>;
  privateReason?(ecosystem: string, name: string): string | null;
  /** privateReason with the ecosystem whose rule makes the name private. */
  privateMatch?(ecosystem: string, name: string): { ecosystem: string; why: string } | null;
}

/** Tokens that can be a package name the project does not install yet: a scoped npm name, a module path, a plain name. */
const NAME_TOKEN = /(@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*(?:\/[\w.-]+)+|[a-z0-9][\w.-]{2,})/gi;
const ECOSYSTEMS = ["npm", "crates.io", "PyPI", "Go", "RubyGems", "Packagist"];
/** How many distinct words of a task are asked of the private rules. */
const MAX_PRIVATE_WORDS = 1_000;

/** The private packages a task names: installed private dependencies it touches, and any name the private rules cover. */
export function privateTaskPackages(task: string, files: string[], live: PrivateLookup | null): PrivateTaskPackage[] {
  if (!live) return [];
  // No package name is longer than MAX_TASK_WORD, and no reader reads a longer word (briefing-task-screen.ts):
  // the forms of a 199,000-character word took 89 s (pre-publish audit 2026-11-25, F-M3).
  task = boundWords(task);
  const out = new Map<string, PrivateTaskPackage>();
  const why = new Map((live.getPrivateDependencies?.() ?? []).map((p) => [`${p.ecosystem}\0${p.name}`, p.why]));
  const unread = new Map((live.getPrivateDependencies?.() ?? []).filter((p) => p.unreadable_file).map((p) => [`${p.ecosystem}\0${p.name}`, p.unreadable_file!]));
  const unreadOf = (ecosystem: string, name: string) => {
    const file = unread.get(`${ecosystem}\0${name}`);
    return file ? { unreadable_file: file } : {};
  };
  const installed = live.getPrivateAuditDeps?.() ?? [];
  for (const pkg of detectTaskPackages(task, files, installed, 20)) {
    const copies = installed.filter((d) => d.ecosystem === pkg.ecosystem && d.name === pkg.name);
    out.set(`${pkg.ecosystem}\0${pkg.name}`, {
      package: pkg.name,
      ecosystem: pkg.ecosystem,
      installed: [...new Set(copies.map((d) => d.version).filter((v): v is string => Boolean(v)))],
      why: why.get(`${pkg.ecosystem}\0${pkg.name}`) ?? "private",
      ...unreadOf(pkg.ecosystem, pkg.name),
    });
  }
  // A private dependency named by its short name: "upgrade telemetry-x to 3.1" for @sigma/telemetry-x,
  // "update secret-go" for github.com/acmecorp/secret-go (blind audit round 3).
  const words = new Set((task.match(NAME_TOKEN) ?? []).map((t) => withoutEnd(t, ".,;:").toLowerCase()));
  // A short name the project also installs publicly (`react` beside a private `@acme/react`) is that public package.
  const publicNames = new Set((live.getAuditDeps?.() ?? []).map((d) => d.name.toLowerCase()));
  for (const p of live.getPrivateDependencies?.() ?? []) {
    const short = p.name.split("/").pop()!.toLowerCase();
    const byShort = words.has(short) && !publicNames.has(short);
    if (!words.has(p.name.toLowerCase()) && !byShort) continue;
    if ([...out.values()].some((o) => o.ecosystem === p.ecosystem && o.package === p.name)) continue;
    const copies = installed.filter((d) => d.ecosystem === p.ecosystem && d.name === p.name);
    out.set(`${p.ecosystem}\0${p.name}`, {
      package: p.name,
      ecosystem: p.ecosystem,
      installed: [...new Set(copies.map((d) => d.version).filter((v): v is string => Boolean(v)))],
      why: p.why,
      ...unreadOf(p.ecosystem, p.name),
    });
  }
  if (live.privateReason) {
    // Each distinct word once: "x@y.x@y.x@y..." is 20,000 words of one spelling, each asked of every
    // ecosystem's rules (1.4 s at 80,000 characters).
    // At most MAX_PRIVATE_WORDS of them (199,000 characters of distinct words took 1.5 s here): past it no
    // word is labelled private, but none is sent either, since a reader reads at most MAX_READ_PACKAGES
    // names and every one is asked of the private rules again before any lookup (re-check, item 3).
    let asked = 0;
    for (const token of new Set(task.match(NAME_TOKEN) ?? [])) {
      if (token.length > MAX_TASK_WORD) continue;
      if (++asked > MAX_PRIVATE_WORDS) break;
      const name = withoutEnd(token, ".,;:");
      for (const asked of ECOSYSTEMS) {
        // The ecosystem that makes it private, not the first one asked (blind audit round 5, 5).
        const reason = live.privateReason(asked, name);
        if (!reason) continue;
        const ecosystem = live.privateMatch?.(asked, name)?.ecosystem ?? asked;
        const key = `${ecosystem}\0${name}`;
        // Once per name: a private PyPI dependency is not listed again as private under npm, nor a
        // private package already listed again by its short name (`telemetry-x` for `@sigma/telemetry-x`).
        const lower = name.toLowerCase();
        if (![...out.values()].some((p) => p.package.toLowerCase() === lower || p.package.split("/").pop()!.toLowerCase() === lower)) {
          out.set(key, { package: name, ecosystem, installed: [], why: reason });
        }
        break;
      }
    }
  }
  return [...out.values()];
}

/**
 * Why `name` is private in ANY ecosystem this project's rules cover, or null. The briefing guesses
 * the ecosystem of a name a task mentions but the project does not visibly install, and private
 * copies are never visible to it: "bump omega-internal-risk to 3.2.0" (private by a pip
 * `--index-url`) was guessed npm and sent to OSV.dev and registry.npmjs.org, which the guard let
 * through because the name is private in PyPI, not npm (black-box re-run 2026-11-14). A guessed
 * ecosystem is only a guess, so a name private anywhere in the project is never looked up.
 */
export function privateAnywhere(live: PrivateLookup | null, name: string): string | null {
  if (!live?.privateReason) return null;
  for (const ecosystem of ECOSYSTEMS) {
    const why = live.privateReason(ecosystem, name);
    if (why) return why;
  }
  return null;
}

/** The advisory row the briefing leads with. */
export function privateAdvisoryText(found: PrivateTaskPackage[]): string {
  const label = (p: PrivateTaskPackage) => `${p.package}${p.installed.length ? ` ${p.installed.join("/")}` : ""}`;
  const unread = found.filter((p) => p.unreadable_file);
  const notRegistry = (p: PrivateTaskPackage) => p.why.includes(NOT_REGISTRY_MARK) || p.why.includes(UNREAD_CATALOG_MARK) || p.why.includes(AMBIGUOUS_SPEC_MARK);
  // An index nobody read: not "a private package" (it may be a public one), and no private registry to ask.
  const unknownIndex = found.filter((p) => !p.unreadable_file && p.index_not_read);
  const local = found.filter((p) => !p.unreadable_file && !p.index_not_read && notRegistry(p));
  // Round 7, C9a: a dependency the project has that the caller marked private was still read by the project's own
  // scan: never "nothing about it was looked up" for it.
  const scanned = (p: PrivateTaskPackage) => /^marked private by the caller: not looked up for the task/.test(p.why);
  const yours = found.filter((p) => !p.unreadable_file && !p.index_not_read && scanned(p));
  const priv = found.filter((p) => !p.unreadable_file && !p.index_not_read && !notRegistry(p) && !scanned(p));
  const parts: string[] = [];
  if (yours.length > 0) {
    const one = yours.length === 1;
    parts.push(
      `the task touches ${yours.map(label).join(", ")}, which you marked private: this briefing did not look ${one ? "it" : "them"} up for the task, and this project's own scan still read ${one ? "it" : "them"} with the installed dependencies (task_packages.checked)`,
    );
  }
  if (unread.length > 0) {
    const one = unread.length === 1;
    const files = [...new Set(unread.map((p) => p.unreadable_file!))].join(", ");
    parts.push(
      `NOT CHECKED (unreadable lockfile): the task touches ${unread.map(label).join(", ")}, and ${files} could not be read, so where ${one ? "it is" : "they are"} installed from is not known: nothing about ${one ? "it" : "them"} was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about ${one ? "it" : "them"}`,
    );
  }
  if (unknownIndex.length > 0) {
    const one = unknownIndex.length === 1;
    const whys = [...new Set(unknownIndex.map((p) => p.why))].join("; ");
    parts.push(
      `NOT CHECKED (the index is not known): the task touches ${unknownIndex.map(label).join(", ")}, and the index this project installs ${one ? "it" : "them"} from is not known (${whys}): nothing about ${one ? "it" : "them"} was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about ${one ? "it" : "them"}`,
    );
  }
  if (priv.length > 0) {
    const one = priv.length === 1;
    parts.push(
      `NOT CHECKED (private): the task touches ${priv.map(label).join(", ")}, ${one ? "a private package" : "private packages"}: nothing about ${one ? "it" : "them"} was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about ${one ? "it" : "them"}`,
    );
  }
  if (local.length > 0) {
    const one = local.length === 1;
    parts.push(
      `NOT CHECKED: the task touches ${local.map(label).join(", ")}, which this server does not look up by name here (${local.map((p) => p.why).join("; ")}): nothing about ${one ? "it" : "them"} was looked up, so this briefing says nothing about ${one ? "it" : "them"}`,
    );
  }
  return parts.join(". ");
}
