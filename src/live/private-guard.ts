// SPDX-License-Identifier: Apache-2.0
/**
 * The last line of defence for private package names (private-packages.ts): every OSV.dev,
 * registry and search request goes through fetchWithTimeout (http-utils.ts), which asks this
 * module first and refuses a request whose URL or JSON body names a private package. A refused
 * request fails like an unreachable one, so whatever asked reports "not checked", never clean.
 *
 * Defence in depth (review of #64): the live layer leaves private names out of its dependency
 * set, but upgrade_planner's fix-path lookups read parent and lever names straight from the
 * lockfile (`@acme/api` reached registry.npmjs.org). The sources now refuse them too
 * (LiveIntelligence.getFixPathSources), and this guard catches anything that still slips through.
 * `private-guard.test.ts` fails on any network call in src/ that bypasses it.
 *
 * Which rules apply. A request made FOR a project (a live layer's scan, advisory query, registry
 * read or fix-path lookup runs inside that layer's context, `withPrivateContext`) is judged by that
 * project's rules alone: another project's private name is no reason to refuse it. A request with
 * no project context is judged by the union of every registered project, which can only refuse
 * more. (Union-only, a name private in one test's fixture refused another test's public lookup in
 * the same worker: CI run 43253624606.)
 *
 * Registration. A live layer resolved for a project is held strongly under its project root,
 * replacing the previous one for that root, so the registry never depends on the collector (on
 * Node 24 a weakly held source vanished before the request it should have refused, CI run
 * 43241199693). An entry goes when its layer is disposed or its root no longer exists. A layer
 * with no project yet (user-level rules only) is held weakly.
 */

import * as path from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";

import { normName, pep503 } from "./private-packages.js";
import { projectExists } from "../project-fs.js";
import { withoutEnd, withoutTail } from "../text-runs.js";

/** What one live layer says is private: why a name is, or null. */
export interface PrivateNameSource {
  privateReason(ecosystem: string, name: string): string | null;
  /** The project the rules are for; an entry whose project directory is gone is dropped. */
  getProjectRoot?(): string | null;
  /**
   * Whether this project installs `name` (normalised for `ecosystem`) from the public registry:
   * a name it visibly installs from there is public for it, whatever another project said.
   */
  installsPublicly?(ecosystem: string, name: string): boolean;
  /**
   * Why any name looked up in `ecosystem` is private for this project (its registry, index or proxy
   * for it is not public), or null. Asked only for a request that names its ecosystem.
   */
  ecosystemPrivate?(ecosystem: string, name: string): string | null;
  /**
   * privateReason for a name with no ecosystem said, in one pass over every ecosystem. A source
   * without it is asked once per ecosystem (privateNameInText reads every word of a text).
   */
  privateAnywhere?(name: string): string | null;
  /**
   * Every reason this project's own reading has for the name, in every ecosystem (its rules, its lockfiles, its private
   * scopes and short names; never the names remembered for the process), each with the ecosystem it holds the name
   * private in: the server's layer, for the exemption (serverWhy). Read state only.
   */
  privateMatches?(ecosystem: string, name: string): Array<{ ecosystem: string; why: string }>;
  /** An object whose identity changes whenever this source's answers may (LiveIntelligence: its kept answers' holder). */
  answersToken?(): object;
  /** Why every name is withheld because the project could not be read, or null (LiveIntelligence.initFailure). */
  initFailure?(): string | null;
  /** Why every name is withheld because the project has more folders than the layer watches, or null (closedReason). */
  closedReason?(): string | null;
}

/** True when the source's project directory no longer exists. */
function rootGone(source: PrivateNameSource, root: string | null): boolean {
  const dir = root ?? source.getProjectRoot?.() ?? null;
  return dir !== null && !projectExists(dir);
}

const sources = new Set<WeakRef<PrivateNameSource>>();
const byKey = new Map<string, { source: PrivateNameSource; root: string | null }>();
const context = new AsyncLocalStorage<PrivateNameSource>();

/**
 * Counts every change to what this module holds for the whole process (the registered sources, the
 * names remembered private, each project's non-registry names). A source that keeps its own answers
 * for a name (LiveIntelligence.privateMatch) drops them when this moves: an answer kept past such a
 * change could call a name public that has just been found private.
 */
let epoch = 0;
export function guardEpoch(): number {
  return epoch;
}

/**
 * Register a source: strongly under `key` (it replaces that key's previous source; `root`, when
 * given, is a directory whose disappearance drops the entry), else weakly.
 */
export function registerPrivateNames(source: PrivateNameSource, key?: string, root?: string): void {
  // Counted only when it changes what is registered: a live layer registers itself again on every call.
  if (key === undefined) {
    for (const ref of sources) if (ref.deref() === source) return;
    sources.add(new WeakRef(source));
    epoch++;
    return;
  }
  const had = byKey.get(key);
  if (had && had.source === source && had.root === (root ?? null)) return;
  byKey.set(key, { source, root: root ?? null });
  epoch++;
}

/** Forget a source everywhere it is registered (a disposed live layer). */
export function unregisterPrivateNames(source: PrivateNameSource): void {
  epoch++;
  for (const [key, entry] of byKey) if (entry.source === source) byKey.delete(key);
  for (const ref of sources) if (ref.deref() === source) sources.delete(ref);
}

/** Run `fn`, and every request it makes (awaits included), as made for `source`'s project. */
export function withPrivateContext<T>(source: PrivateNameSource, fn: () => T): T {
  return context.run(source, fn);
}

/**
 * Runs a function later as made for the project of the request running now: work queued for after
 * a call keeps that project's rules. Outside any project it runs outside one too, where every
 * registered project's rules apply.
 */
export function bindPrivateContext(): <T>(fn: () => T) => T {
  const own = context.getStore();
  return own ? <T>(fn: () => T): T => context.run(own, fn) : <T>(fn: () => T): T => context.exit(fn);
}

/** How many sources are registered (tests assert nothing leaks between them). */
export function privateGuardSize(): number {
  return byKey.size + sources.size;
}

/**
 * Every name any scan in this process has found private, by `${ecosystem}\0${normalised name}`,
 * and the bare scopes of the scoped ones (`zqxacme` for `@zqxacme/vault-core`). Once found private,
 * a name stays private for the rest of the process, for every tool and every project: the server
 * reported `zqx-omega-internal` private for one project_path, then a later upgrade_impact for the
 * startup project sent it to npm and OSV.dev (blind audit round 5, 4). A project that itself
 * installs the name from the public registry still asks about it (PrivateNameSource.installsPublicly).
 */
const remembered = new Map<string, string>();
const rememberedScopes = new Map<string, string>();
/**
 * The projects (by root) whose own reading found each remembered name private. Such a project is never exempt from it
 * (rememberedPrivate): its lockfile gone and the manifest still declaring the name, the name counted as installed
 * publicly and was sent (privacy round 9, found by the oracle). Once the project installs the name from the public
 * registry again, it is exempt again (foundPublicAgain).
 */
const foundBy = new Map<string, Set<string>>();

/** Remember that `name` is private (in `ecosystem`), and why, for the rest of the process; `root`: the project that found it. */
export function rememberPrivateName(ecosystem: string, name: string, why: string, root?: string | null): void {
  const key = `${ecosystem}\0${normName(ecosystem, foldName(name))}`;
  if (!remembered.has(key)) {
    remembered.set(key, why);
    epoch++;
  }
  if (root) {
    const roots = foundBy.get(key) ?? new Set<string>();
    if (!roots.has(path.resolve(root))) {
      roots.add(path.resolve(root));
      foundBy.set(key, roots);
      epoch++;
    }
  }
  const scope = /^@([^/]+)\//.exec(foldName(name).trim());
  if (scope && !rememberedScopes.has(scope[1].toLowerCase())) epoch++;
  if (scope && !rememberedScopes.has(scope[1].toLowerCase())) rememberedScopes.set(scope[1].toLowerCase(), `@${scope[1].toLowerCase()}/* holds a private package (${why})`);
}

/**
 * The project in `root` was read again: a name it had found private in a lockfile is its own finding no longer once
 * `isPublic` says that the project as it is now installs it from the public registry. Remembered past that, a lockfile
 * written again from the public registry after a company mirror left its packages NOT CHECKED until a restart, also where
 * the folder that showed the mirror had dropped the package, lost its lockfile or gone (reviews of 2026-12-31, Y1 and Z1;
 * 6.7.2 checks them). For every other project it stays private.
 */
export function foundPublicAgain(root: string, isPublic: (ecosystem: string, name: string) => boolean): void {
  const at = path.resolve(root);
  for (const [key, roots] of foundBy) {
    if (!roots.has(at)) continue;
    const [ecosystem, name] = key.split("\0");
    if (!isPublic(ecosystem!, name!)) continue;
    roots.delete(at);
    if (roots.size === 0) foundBy.delete(key);
    epoch++;
  }
}

/**
 * The words that mark a reason as "not a registry release" (a path, git, a URL, a workspace member,
 * an alias key): such a name is not a private package, and the answer says what it is instead.
 */
export { NOT_REGISTRY_MARK } from "./private-packages.js";

/**
 * Names each scanned project takes from a source other than a registry (a path, git, a URL, its
 * workspace), by project root, replaced whole every time that project's dependency set is built.
 * A name in another project's list is withheld while that project still declares it so, unless the
 * project being asked about itself declares the name as a registry dependency (re-check 2026-11-24:
 * remembered forever and for every project, a removed alias key, a catalog entry changed to a
 * range, and public names such as requests or lodash stayed "private" for the whole session).
 * Alias keys are never listed here: an alias key is private only inside the project that aliases it.
 */
const nonRegistryByProject = new Map<string, Map<string, { ecosystem: string; why: string }>>();

/** The unreadable file a withheld reason names, by reason, so another project's answer says to repair it. */
const unreadFileByWhy = new Map<string, string>();

/** The unreadable file behind a reason registered by another project, or null. */
export function unreadFileElsewhere(why: string): string | null {
  return unreadFileByWhy.get(why) ?? null;
}

/** Replace the list of names `root` takes from a non-registry source. */
export function setNonRegistryNames(root: string, entries: Array<{ ecosystem: string; name: string; why: string; unreadFile?: string }>): void {
  const map = new Map<string, { ecosystem: string; why: string }>();
  for (const e of entries) {
    if (e.unreadFile) unreadFileByWhy.set(e.why, e.unreadFile);
    const key = `${e.ecosystem}\0${normName(e.ecosystem, foldName(e.name))}`;
    if (!map.has(key)) map.set(key, { ecosystem: e.ecosystem, why: e.why });
  }
  // Counted only when the project's list changed: it is set again, unchanged, each time the project is resolved.
  const had = nonRegistryByProject.get(root);
  const same = (had?.size ?? 0) === map.size && [...map].every(([k, v]) => had?.get(k)?.ecosystem === v.ecosystem && had?.get(k)?.why === v.why);
  if (map.size === 0) nonRegistryByProject.delete(root);
  else nonRegistryByProject.set(root, map);
  if (!same) epoch++;
}

/**
 * `source` read its project from a folder that holds `root` now, the one it was read from before (a lockfile appeared at the
 * workspace's root), and what is below `root` is in its new list. Left as it was, the list of `root` counted as another project's
 * that nobody reads again: a public name it took from git for a while stayed withheld until a restart (review of 2026-12-31, C1).
 */
export function leaveNonRegistryRoot(root: string, source: PrivateNameSource): void {
  if (!nonRegistryByProject.has(root)) return;
  for (const other of liveSources()) if (other !== source && other.getProjectRoot?.() === root) return;
  setNonRegistryNames(root, []);
}

/**
 * Why `name` is withheld because another scanned project (not `ownRoot`) takes it from a
 * non-registry source, or null. `declaresFromRegistry(eco, n, why)` exempts a name the project being asked
 * about declares as a registry dependency, with or without a lockfile (`why` is the other project's reason).
 */
export function nonRegistryElsewhere(
  name: string,
  ownRoot: string | null,
  declaresFromRegistry?: (ecosystem: string, name: string, why: string) => boolean,
): { ecosystem: string; why: string } | null {
  if (nonRegistryByProject.size === 0) return null;
  const forms = nameForms(name);
  for (const [root, map] of nonRegistryByProject) {
    if (root === ownRoot) continue;
    for (const eco of ALL_ECOSYSTEMS) {
      for (const form of forms) {
        const n = normName(eco, form);
        const hit = map.get(`${eco}\0${n}`);
        if (hit && !declaresFromRegistry?.(eco, n, hit.why)) return { ecosystem: eco, why: hit.why };
      }
    }
  }
  return null;
}

/** How many names are remembered private in this process. */
export function rememberedPrivateCount(): number {
  return remembered.size;
}

/**
 * Why `name` (any spelling) was found private by a scan in this process, and in which ecosystem, or
 * null. Also the bare scope of a remembered scoped name: `zqxacme` names the private `@zqxacme`
 * scope. `installsPublicly(eco, n)` exempts a name the asking project installs from the public registry.
 */
export function rememberedPrivate(
  name: string,
  installsPublicly?: (ecosystem: string, name: string) => boolean,
  askingRoot?: string | null,
): { ecosystem: string; why: string } | null {
  if (remembered.size === 0) return null;
  const forms = nameForms(name);
  const asking = askingRoot ? path.resolve(askingRoot) : null;
  for (const eco of ALL_ECOSYSTEMS) {
    for (const form of forms) {
      const n = normName(eco, form);
      const key = `${eco}\0${n}`;
      const why = remembered.get(key);
      // Exempt where the asking project installs it publicly, unless that project found it private itself.
      if (why && (!installsPublicly?.(eco, n) || (asking !== null && foundBy.get(key)?.has(asking) === true))) return { ecosystem: eco, why: `found private by a scan in this session: ${why}` };
    }
  }
  // A Go package path under a remembered private module (R8, B5); the longest module path wins.
  for (const form of forms) {
    const segments = form.split("/");
    for (let k = segments.length - 1; k >= 1; k--) {
      const prefix = segments.slice(0, k).join("/");
      if (installsPublicly?.("Go", prefix)) break;
      const why = remembered.get(`Go\0${prefix}`);
      if (why) return { ecosystem: "Go", why: `a package of ${prefix}, found private by a scan in this session: ${why}` };
    }
  }
  for (const form of forms) {
    if (form.includes("/")) continue;
    const bare = form.replace(/^@/, "").toLowerCase();
    const why = rememberedScopes.get(bare);
    if (why && !installsPublicly?.("npm", bare)) return { ecosystem: "npm", why: `the bare name of a private scope: ${why}` };
  }
  return null;
}

/** Forget every source and every remembered name (the test suite, between tests). */
export function resetPrivateGuard(): void {
  epoch++;
  NAME_FORMS.clear();
  nameFormsWeight = 0;
  byKey.clear();
  sources.clear();
  remembered.clear();
  foundBy.clear();
  rememberedScopes.clear();
  nonRegistryByProject.clear();
  unreadFileByWhy.clear();
}

function* liveSources(): Generator<PrivateNameSource> {
  for (const [key, entry] of byKey) {
    // The server's own layer is the server's whether or not its folder exists at this instant (a rename and back, a
    // network drive): never dropped, it still holds its rules. Dropping it lost serverWhy's source for the rest of the
    // process (review 13, F1).
    if (key !== SERVER_SOURCE_KEY && rootGone(entry.source, entry.root)) {
      byKey.delete(key);
      epoch++;
      continue;
    }
    yield entry.source;
  }
  for (const ref of sources) {
    const source = ref.deref();
    if (source && !rootGone(source, null)) yield source;
    else {
      sources.delete(ref);
      epoch++;
    }
  }
}

/**
 * Zero-width and other invisible characters a name can carry without looking different (round 16, C5): the Unicode
 * property Default_Ignorable_Code_Point itself, not a hand list (U+1BCA0-1BCA3, U+1D173-1D17A and U+E01F0-E0FFF were
 * missing from the list it replaces).
 */
export const DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/gu;
const INVISIBLE = DEFAULT_IGNORABLE;

/**
 * Free text (a briefing task) as a reader sees it: percent-escapes decoded and invisible characters
 * removed, before any package name is read from it. "install %40acme%2Fvault-core version 2.0.0"
 * was split at the `%` and `2fvault-core` sent to OSV.dev and npm, naming the private
 * `@acme/vault-core` (black-box round 3, 2026-11-14). A malformed escape is left as written.
 */
export function readableText(text: string): string {
  const decodeOnce = (t: string) =>
    t.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        // Not UTF-8 as a whole: each escape that is a single ASCII byte on its own.
        return run.replace(/%([0-7][0-9a-f])/gi, (_, hex: string) => String.fromCharCode(parseInt(hex, 16)));
      }
    });
  // Until nothing changes (at most 8 rounds): "install %2540acme%252Fvault-core" decoded once is
  // still escaped, and was split into fragments that reached OSV.dev and npm (R8).
  let decoded = text;
  for (let i = 0; i < 8; i++) {
    const next = decodeOnce(decoded);
    if (next === decoded) break;
    decoded = next;
  }
  // Look-alikes folded (foldName): "install ＠zqxacme／vault-core" was tokenised as ASCII and
  // `zqxacme` reached OSV.dev and npm; "bump ｚｑｘ-omega-internal" sent `omega-internal`, a fragment
  // of the private `zqx-omega-internal` (blind audit round 5, 1). Every task reader now sees the
  // ASCII-equivalent text. Task text only: quoted third-party text is never passed through this.
  return foldName(decoded.replace(INVISIBLE, ""));
}

/**
 * Round 17, C4: the dash look-alikes folded to "-": every Dash_Punctuation character (\p{Pd}: U+2010-2015, U+2E3A,
 * U+2E3B, U+058A, U+05BE, U+1806, U+2E17, U+301C, U+30A0, U+1400, the small and fullwidth hyphen-minus among them) and
 * DASH_EXTRAS, the dash-shaped characters of other categories.
 */
export const DASH_EXTRAS: readonly string[] = ["\u2212", "\u2043", "\u02D7", "\u2796"];
const DASHES = new RegExp(`[\\p{Pd}${DASH_EXTRAS.join("")}]`, "gu");
/** Round 17, C4: the slash look-alikes NFKC leaves alone, folded to "/". */
export const SLASH_LOOKALIKES: readonly string[] = ["\u2044", "\u2215", "\u29F8", "\u2571", "\u1735", "\u3033", "\u27CB", "\u29F6", "\u2AFB", "\u2AFD"];
const SLASHES = new RegExp(`[${SLASH_LOOKALIKES.join("")}]`, "gu");

/**
 * A name as a registry would read it once look-alike characters are folded: NFKC (fullwidth
 * `＠acme／ui` is `@acme/ui`, `ｏmega` is `omega`), every Unicode dash or hyphen as `-`, and the
 * remaining slash look-alikes as `/`. `omega‐risk` (U+2010) and `＠acme/ui` reached OSV.dev and the
 * registries for the private `omega-risk` and `@acme/ui` (blind audit round 4).
 */
export function foldName(name: string): string {
  return name.normalize("NFKC").replace(DASHES, "-").replace(SLASHES, "/");
}

/** HTML character references an agent may pass through: `&lt;acme&gt;`, `&#96;acme&#x60;`. */
const ENTITIES: Record<string, string> = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'", nbsp: " ", grave: "`", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”" };
function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (whole, ref: string) => {
    if (ref[0] === "#") {
      const code = ref[1] === "x" || ref[1] === "X" ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      return Number.isFinite(code) && code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : whole;
    }
    return ENTITIES[ref.toLowerCase()] ?? whole;
  });
}

/** Quotes, backticks and brackets: no package name in any ecosystem contains one. */
const WRAPPERS = /[`'"<>(){}[\]‘’‚‛“”„‟«»‹›「」『』]/g;
/** What separates the names in a list, or a name from its version: no package name contains one. */
const SEPARATORS = /[\s,;|]+/;
/** A distribution archive's suffix: `acme.tar.gz`, `acme-1.0.0.tgz`, `acme-1.0-py3-none-any.whl`. */
const ARCHIVE = /\.(?:tar\.(?:gz|bz2|xz|zst)|tgz|tbz2?|zip|whl|egg|gem|crate|jar|nupkg)$/i;

/*
 * Linear forms of three patterns that were quadratic on a long word (pre-publish audit 2026-11-25,
 * F-M3): a trailing run anchored with `$` was rescanned from every position inside it.
 */
const LETTER_OR_DIGIT = /[\p{L}\p{N}]/u;
const LEADING_STRAY = /^[^\p{L}\p{N}@]+/u;

/** `name` without the punctuation either side of it (a scope's leading `@` kept). */
function trimPunctuation(name: string): string {
  let end = name.length;
  while (end > 0) {
    // A surrogate pair is one character: read the code point that ends here.
    const low = name.charCodeAt(end - 1);
    const high = end >= 2 ? name.charCodeAt(end - 2) : 0;
    const pair = low >= 0xdc00 && low <= 0xdfff && high >= 0xd800 && high <= 0xdbff;
    const ch = pair ? name.slice(end - 2, end) : name[end - 1];
    if (LETTER_OR_DIGIT.test(ch)) break;
    end -= ch.length;
  }
  return name.slice(0, end).replace(LEADING_STRAY, "");
}

/** A version at the end of a file name (`acme-3.1.0` of `acme-3.1.0.tar.gz`) removed. */
function withoutFileVersion(name: string): string {
  // Only the trailing run of characters a version can hold can contain the match: read only that.
  let start = name.length;
  while (start > 0 && /[\w.+!-]/.test(name[start - 1])) start--;
  const tail = name.slice(start);
  const m = /[-_]v?\d+\.\d+[\w.+!-]*$/.exec(tail);
  return m ? name.slice(0, start + m.index) : name;
}

/** PyPI extras and version specifiers removed: name[extra], name==1.0, name>=1,<2, name ~= 1.0, name; marker. */
function withoutSpecifier(name: string): string {
  let cut = name.search(/===?|~=|>=|<=|!=|>|<|;/);
  // `[...]` at the very end with no `]` inside: the `[` after the last `]` before the final one.
  if (name.endsWith("]")) {
    const open = name.indexOf("[", name.lastIndexOf("]", name.length - 2) + 1);
    if (open >= 0 && open < name.length - 1 && (cut < 0 || open < cut)) cut = open;
  }
  if (cut < 0) return name;
  // Blanks before it go too.
  while (cut > 0 && /\s/.test(name[cut - 1])) cut--;
  return name.slice(0, cut);
}

/**
 * Every form of `name` a registry or OSV.dev could read as a package: the name as written, then
 * the same name without what an agent may wrap it in. A private name written `npm:acme-x`,
 * `acme-x@1.0.0`, `%40acme%2Fui`, `omega[extra]`, `omega==3.2.0`, with a trailing zero-width
 * space, as a registry URL, or as a Go path with a capitalised host reached the network: only
 * the exact spelling was recognised (blind audit 2026-11-14, F2). Only more refusals can follow.
 *
 * Also every name inside the item (black-box audit of 60c9edc, round 6): quoted, backticked or
 * bracketed (`` `acme` ``, `'acme'`, `<acme>`, `&lt;acme&gt;`), followed by a version or a note
 * (`acme 3.1.0`, `acme (3.1.0)`, `acme\t2.0.0`, `acme (npm)`), in a list (`lodash acme`,
 * `acme,lodash`), with stray punctuation (`-acme`, `acme.`), as an archive (`acme.tar.gz`), with
 * `\` or `:` for the scope's `/` (`@acme\ui`, `@acme:ui`), or a Go host with a port
 * (`github.com:443/acme/x`). Each reached the registries and OSV.dev while the briefing refused it.
 * A plain name has no other forms, so this costs a public lookup nothing.
 */
/**
 * The forms of a name, kept: the function is pure, and a scan asks it of every dependency on every
 * call (30,000 names took 0.6 s a call once any private rule existed, which a server started by
 * `pnpm run` always has: pnpm's own `@jsr` registry; 2026-12-21). The array is frozen, since every
 * caller shares it.
 *
 * Bounded by what is kept, not only by how many (review 9, F3: a crafted 512-character name has 160
 * forms of 12,000 characters, and 100,000 of them, which a lockfile or an agent's arguments can
 * supply, held 2.6 GB). A name longer than NAME_FORMS_LONGEST, or whose forms weigh more than
 * NAME_FORMS_HEAVIEST, is never kept; past NAME_FORMS_KEPT names, or NAME_FORMS_WEIGHT in all, the
 * kept ones are dropped. A weight is in characters: the name, its forms, and 16 more for each string.
 */
const NAME_FORMS = new Map<string, string[]>();
const NAME_FORMS_KEPT = 100_000;
const NAME_FORMS_LONGEST = 512;
const NAME_FORMS_HEAVIEST = 8_192;
const NAME_FORMS_WEIGHT = 8_000_000;
let nameFormsWeight = 0;

export function nameForms(name: string): string[] {
  const kept = NAME_FORMS.get(name);
  if (kept) return kept;
  const forms = Object.freeze(computeNameForms(name)) as string[];
  if (name.length > NAME_FORMS_LONGEST) return forms;
  let weight = name.length + 16;
  for (const form of forms) weight += form.length + 16;
  if (weight > NAME_FORMS_HEAVIEST) return forms;
  if (NAME_FORMS.size >= NAME_FORMS_KEPT || nameFormsWeight + weight > NAME_FORMS_WEIGHT) {
    NAME_FORMS.clear();
    nameFormsWeight = 0;
  }
  NAME_FORMS.set(name, forms);
  nameFormsWeight += weight;
  return forms;
}

/** How many names' forms are kept, what they weigh, and the two bounds (tests assert them). */
export function nameFormsKept(): { names: number; weight: number; most: number; heaviest: number } {
  return { names: NAME_FORMS.size, weight: nameFormsWeight, most: NAME_FORMS_KEPT, heaviest: NAME_FORMS_WEIGHT };
}

function computeNameForms(name: string): string[] {
  const out = new Set<string>();
  const add = (s: string) => {
    const t = s.trim();
    if (t) out.add(t);
  };
  const queue = [name];
  for (let i = 0; i < queue.length && i < 160; i++) {
    const n = queue[i];
    if (out.has(n.trim()) && i > 0) continue;
    add(n);
    const next = (s: string) => {
      const t = s.trim();
      if (t && t !== n.trim() && !queue.includes(t)) queue.push(t);
    };
    next(n.replace(INVISIBLE, ""));
    next(foldName(n));
    next(decodeEntities(n));
    // Every name inside the item: wrappers dropped, split at list and version separators.
    const tokens = n.replace(WRAPPERS, " ").split(SEPARATORS).filter(Boolean);
    if (tokens.length !== 1 || tokens[0] !== n) for (const t of tokens) next(t);
    // Stray punctuation either side (a scope's leading `@` kept).
    next(trimPunctuation(n));
    // A distribution archive, and the version in its file name (`acme-3.1.0.tar.gz`).
    next(n.replace(ARCHIVE, ""));
    if (!n.includes("/")) next(withoutFileVersion(n.replace(ARCHIVE, "")));
    // `\` or `:` where a scope's `/` belongs.
    next(n.replace(/\\+/g, "/"));
    next(n.replace(/^@([^/:\\\s]+):+/, "@$1/"));
    // A host with a port, or scp-style (`git@host:org/x`): the module path is the host and the path.
    // The host is one run, checked for an inner dot afterwards: `[^/:@\s]+\.[^/:@\s]+` was quadratic
    // on a long dotted word with no colon (199,000 characters of "1.1" took 89 s; audit 2026-11-25, F-M3).
    next(n.replace(/^(?:[\w.-]+@)?([^/:@\s]+):(?:\d+\/?|(?=[^/\d]))/, (whole, host: string) => (/.\../.test(host) ? `${host}/` : whole)));
    try {
      next(decodeURIComponent(n));
    } catch {
      // not percent-encoded
    }
    // An ecosystem prefix, or a code-host shorthand npm reads as `user/repo` (`github:acme/ui`).
    next(n.replace(/^(?:npm|pypi|cargo|crate|go|gem|composer|github|gitlab|bitbucket):/i, ""));
    // A purl given as the name (`pkg:npm/%40acme/vault@1.0.0`): the package it names (review 13, F6).
    const purl = purlName(n);
    if (purl) next(purl[1]);
    // `acme/ui` (the `@` dropped) is a form of `@acme/ui`: npm reads a bare `user/repo` as a GitHub
    // shorthand, and an agent that drops the `@` still means the scoped package. Only two segments
    // and no dot in the first, so a Go path (`github.com/acme/ui`) is never read as one.
    if (/^[^@/.:\s]+\/[^/\s@]+$/.test(n.trim())) next(`@${n.trim()}`);
    // name@version, @scope/name@version (the scope's own @ is not a version).
    next(n.replace(/(?<=.)@[^@/]*$/, ""));
    // PyPI extras and version specifiers: name[extra], name==1.0, name>=1,<2, name ~= 1.0, name; marker
    next(withoutSpecifier(n));
    // A URL to a registry: the package is the path after the host (and a scoped npm name is two segments).
    const url = /^[a-z][a-z0-9+.-]*:\/\/[^/]+\/(.+?)\/?$/i.exec(n);
    if (url) {
      const segs = url[1].split("/").filter(Boolean);
      next(url[1]);
      if (segs.length >= 2 && segs[segs.length - 2].startsWith("@")) next(segs.slice(-2).join("/"));
      if (segs.length >= 1) next(segs[segs.length - 1]);
    }
    // A repository spelled as git writes it (pre-publish audit of 5d709ff, R7 6): with GOPRIVATE set,
    // `https://github.com/org/mod.git`, `git+ssh://git@github.com/org/mod`, `...#v1.2.3`,
    // `.../tree/main` and `mod.git` reached the registries and OSV.dev. The module path is the host
    // and the repository path, without scheme, credentials, port, `.git`, fragment or a browse path.
    next(n.replace(/^git\+/i, ""));
    next(n.replace(/[#?][^]*$/, ""));
    next(n.replace(/\.git\/*$/i, ""));
    next(n.replace(/(?<!\/)\/+(?:-\/+)?(?:tree|blob|commits?|releases\/tag|src)\/[^]*$/i, ""));
    const repo = /^[a-z][a-z0-9+.-]*:\/\/(?:[^@/]*@)?([^/:@]+)(?::\d*)?\/+(?!\/)(.+)$/i.exec(n);
    if (repo) next(`${repo[1].toLowerCase()}/${repo[2]}`);
    // The module proxy's case-encoding (`github.com/!acme!org/core` is `github.com/AcmeOrg/core`):
    // sent to OSV.dev for a GOPRIVATE module (R8).
    if (/![a-z]/.test(n)) next(goUnescape(n));
    // A Go module's host is case-insensitive; GOPRIVATE patterns are written in lower case.
    const slash = n.indexOf("/");
    if (slash > 0 && /\./.test(n.slice(0, slash))) next(n.slice(0, slash).toLowerCase() + n.slice(slash));
    next(n.toLowerCase());
    // PEP 503: `ZQX_OMEGA_INTERNAL` and `zqx.omega.internal` are the PyPI name `zqx-omega-internal`,
    // and reached OSV.dev while pypi.org refused them (blind audit round 5, 3). Any ecosystem: the
    // name is the secret, whichever registry it would be sent to.
    if (!n.includes("/") && /[A-Z_.]|-{2,}/.test(n)) next(pep503(n));
  }
  return [...out];
}

/**
 * The short name of a package or module: its last path segment (a Go major-version suffix `/v2`
 * skipped), without a scope's `@`, PEP 503-folded and lower case. `@zqvault/zqsecretlib`,
 * `github.com/zqorg/zqgopriv/v2` and `Zq_Py.Internal` read as `zqsecretlib`, `zqgopriv` and
 * `zq-py-internal`.
 */
export function shortKey(name: string): string {
  const segs = name.trim().split("/").filter(Boolean);
  while (segs.length > 1 && /^v\d+$/i.test(segs[segs.length - 1])) segs.pop();
  return pep503((segs[segs.length - 1] ?? "").replace(/^@/, ""));
}

/**
 * The short names of a project's private packages, each with the private package it names and why;
 * a short name that is also the name, or the short name, of a package the project installs from a
 * public registry is left out (`react` beside a private `@acme/react` is that public package).
 *
 * The short name names the private package as surely as the full one: `{npm, zqsecretlib}` for the
 * private `@zqvault/zqsecretlib`, `{Go, zqgopriv}` for `github.com/zqorg/zqgopriv`, and the same
 * names under another ecosystem, reached the registries and OSV.dev while the briefing refused them
 * (black-box audit of 60c9edc, round 6). Whatever ecosystem the asker names, the name is the secret.
 */
export function privateShortIndex(
  privateDeps: ReadonlyArray<{ ecosystem: string; name: string; why: string }>,
  publicDeps: ReadonlyArray<{ name: string }>,
): Map<string, { ecosystem: string; name: string; why: string }> {
  const taken = new Set<string>();
  for (const d of publicDeps) {
    taken.add(shortKey(d.name));
    taken.add(pep503(d.name));
  }
  const out = new Map<string, { ecosystem: string; name: string; why: string }>();
  for (const p of privateDeps) {
    const key = shortKey(p.name);
    if (key && !taken.has(key) && !out.has(key)) out.set(key, p);
  }
  return out;
}

/** The key live-singleton.ts registers the server's own live layer under: the project the server was started for. */
export const SERVER_SOURCE_KEY = "server";

/**
 * Why the project the server was started for withholds `name`, asked for a request made for ANOTHER project (`own`),
 * or null. That project's name-level reading (a scope it maps to a private registry, a name its lockfile installs from
 * a private host, every name while it could not be read) applies to every request of the process, except for a name
 * the asking project itself installs from the public registry: read, in every ecosystem where that project holds it
 * private (review 13, F2; review 14, F3); FAILED, where that is not known, in the ecosystem asked. Never its registry-wide reading (ecosystemPrivate):
 * another project's default registry is its own business. Review 11: with the server's project FAILED, or holding a
 * member's private scope, what_should_i_know with project_path to a sub-project sent the name (F1, F2). Only the
 * server's layer, never every source: scoped layers are held weakly, and one broken project_path must not change
 * later calls.
 */
function serverWhy(own: PrivateNameSource, ecosystem: string | null, names: readonly string[]): string | null {
  // For the server's own requests this asks it again, and it has just answered null in privateWhy's loop.
  const server = byKey.get(SERVER_SOURCE_KEY)?.source;
  if (!server) return null;
  // The exemption is judged on the name as the request spells it: its folded spelling is the same name, and a project
  // installing `left‐pad` had it refused through `left-pad` (review 13, F3).
  const raw = names[0];
  const ecosystems = ecosystem ? [ecosystem] : ALL_ECOSYSTEMS;
  if (server.initFailure?.() || server.closedReason?.()) {
    // FAILED, or past the watch bound: where the server's project holds a name private is not known. The asking project's own public package is
    // exempt in the ecosystem the request names (none named: in any), so its own dependencies stay checkable.
    if (ecosystem ? own.installsPublicly?.(ecosystem, raw) : ALL_ECOSYSTEMS.some((eco) => own.installsPublicly?.(eco, raw))) return null;
    for (const n of names) {
      for (const eco of ecosystems) {
        const why = server.privateReason(eco, n);
        if (why) return serverWords(server, why);
      }
    }
    return null;
  }
  // Read: one exemption, decided from the rules. Each reason the server's project has for the name holds it private in
  // one ecosystem, and is exempt only where the asking project installs the name from that ecosystem's public registry;
  // a name passes when every one is. A name it takes from git, a path or a URL counts as one (review 14, F3, F5: an
  // exemption chosen from the first reason's words let a private npm scope through behind a PyPI git package).
  // privateReason gates it, so the costlier list is read only for a name the server's layer holds; reasons it has only
  // from the names remembered for the process are left to the guard's own reading of those (rememberedPrivate).
  for (const n of names) {
    for (const eco of ecosystems) {
      const why = server.privateReason(eco, n);
      if (!why) continue;
      const reasons = server.privateMatches?.(eco, n) ?? [{ ecosystem: eco, why }];
      const held = reasons.find((r) => !own.installsPublicly?.(r.ecosystem, raw));
      if (held) return serverWords(server, held.why);
    }
  }
  return null;
}

/**
 * For a layer that is not the server's: an object whose identity changes whenever the server's layer's answers may
 * (a kept "nothing refused" stands only while it is the same), or null when no server's layer judges this layer's
 * requests (none is registered, or it is this one). A source with no token gives a new object every time: never kept.
 */
export function serverAnswersToken(own: PrivateNameSource): object | null {
  const server = byKey.get(SERVER_SOURCE_KEY)?.source;
  if (!server || server === own) return null;
  return server.answersToken?.() ?? {};
}

/** A reason of the server's project, given for a request made for another project: it says whose it is. */
function serverWords(server: PrivateNameSource, why: string): string {
  const root = server.getProjectRoot?.() ?? null;
  return `the project this server was started for${root ? ` (${root})` : ""} withholds it: ${why}`;
}

/** Why `name` (in `ecosystem`, or any ecosystem when null) is private, or null: the request's project, else any. */
function privateWhy(ecosystem: string | null, name: string): string | null {
  // Sources read every form of the name themselves (LiveIntelligence.privateReason, nameForms).
  // The folded spelling too, for a source that reads only the name it is given.
  const folded = foldName(name);
  const names = folded === name ? [name] : [name, folded];
  const own = context.getStore();
  for (const source of own ? [own] : liveSources()) {
    for (const eco of ecosystem ? [ecosystem] : ALL_ECOSYSTEMS) {
      for (const n of names) {
        const why = source.privateReason(eco, n);
        if (why) return why;
      }
    }
    // A request that names its ecosystem, under a registry, index or proxy for it that is not
    // public: any name, installed or not (R8). Never for a guessed ecosystem (an HN term).
    if (ecosystem) {
      const why = source.ecosystemPrivate?.(ecosystem, name);
      if (why) return why;
    }
  }
  // Made for another project: the server's own project's reading too (serverWhy).
  const server = own ? serverWhy(own, ecosystem, names) : null;
  if (server) return server;
  // Found private anywhere in this process (a source may be gone, or not read the memory itself).
  return rememberedPrivate(name, own?.installsPublicly?.bind(own), own?.getProjectRoot?.())?.why ?? null;
}

/**
 * Why the request guard would refuse a request that names `name` in `ecosystem`, made now (for the
 * project of the running request), or null. A scan asks this of every dependency before it builds a
 * batch, so the filter and the guard cannot disagree: one refused name failed the whole batch.
 */
export function guardRefusalReason(ecosystem: string, name: string): string | null {
  if (sources.size === 0 && byKey.size === 0 && remembered.size === 0 && !context.getStore()) return null;
  return privateWhy(ecosystem, name);
}

/** How many projects have a list of non-registry names. */
export function nonRegistryProjectCount(): number {
  return nonRegistryByProject.size;
}

/** What can be a package name in free text: a scoped npm name, a module or repository path, a scope or plain name of three characters or more. */
const TEXT_NAME = /@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*|[a-z0-9][\w.-]*(?:\/[\w.-]+)+|@?[a-z0-9][\w.-]{2,}/gi;

/**
 * The first private package free text names, with why, or null. For text that would leave the
 * machine with no ecosystem said (what an embedding provider is sent): every word that can be a
 * package name is judged as a request's name is, by the asking project's rules, else every
 * registered project's, and by every name a scan in this process found private, in any ecosystem.
 * The text is read as readableText reads a task: escapes decoded, look-alike characters folded.
 */
export function privateNameInText(text: string): { name: string; why: string } | null {
  if (sources.size === 0 && byKey.size === 0 && remembered.size === 0 && !context.getStore()) return null;
  const seen = new Set<string>();
  for (const match of readableText(text).matchAll(TEXT_NAME)) {
    // Without the full stop or dash a sentence leaves after it.
    let end = match[0].length;
    while (end > 0 && (match[0][end - 1] === "." || match[0][end - 1] === "-")) end--;
    const name = match[0].slice(0, end);
    const key = name.toLowerCase();
    if (name.length < 3 || seen.has(key)) continue;
    seen.add(key);
    const why = privateAnywhereWhy(name);
    if (why) return { name, why };
  }
  return null;
}

/** Why `name` is private in any ecosystem, or null: privateWhy with no ecosystem, each source asked once where it can answer for all. */
function privateAnywhereWhy(name: string): string | null {
  const own = context.getStore();
  for (const source of own ? [own] : liveSources()) {
    if (source.privateAnywhere) {
      const why = source.privateAnywhere(name);
      if (why) return why;
      continue;
    }
    for (const eco of ALL_ECOSYSTEMS) {
      const why = source.privateReason(eco, name);
      if (why) return why;
    }
  }
  // Made for another project: the server's own project's reading too, in every ecosystem (serverWhy).
  const server = own ? serverWhy(own, null, [name]) : null;
  if (server) return server;
  return rememberedPrivate(name, own?.installsPublicly?.bind(own), own?.getProjectRoot?.())?.why ?? null;
}

/** The refusal thrown for a request that names a private package. */
export class PrivateRequestRefused extends Error {
  readonly code = "FOURDA_PRIVATE_REFUSED";
}

/** Go module proxy paths escape capitals as `!x` (golang.org/x/mod/module EscapePath). */
const goUnescape = (s: string) => s.replace(/!([a-z])/g, (_, c: string) => c.toUpperCase());

const ALL_ECOSYSTEMS = ["npm", "crates.io", "PyPI", "Go", "RubyGems", "Packagist"];
const OSV_ECOSYSTEMS: Record<string, string> = { npm: "npm", "crates.io": "crates.io", pypi: "PyPI", go: "Go", rubygems: "RubyGems", packagist: "Packagist" };
/** purl types (`pkg:<type>/...`) as OSV ecosystems. */
const PURL_TYPES: Record<string, string> = { npm: "npm", cargo: "crates.io", pypi: "PyPI", golang: "Go", gem: "RubyGems", composer: "Packagist" };

/** The (ecosystem, name) a package URL names: `pkg:npm/%40acme/api@1.0.0`, `pkg:golang/github.com/acme/x@v1`. */
export function purlName(purl: string): [string | null, string] | null {
  const m = /^pkg:([a-z0-9.+-]+)\/([^?#]+)/i.exec(purl.trim());
  if (!m) return null;
  // The version follows the last segment's `@` (`pkg:npm/@acme/api@1.0.0`: the scope's `@` is not one).
  const parts = m[2].split("/");
  parts[parts.length - 1] = withoutTail(parts[parts.length - 1], /(?<=.)@/g);
  let name: string;
  try {
    name = parts.map((s) => decodeURIComponent(s)).join("/");
  } catch {
    name = parts.join("/");
  }
  return [PURL_TYPES[m[1].toLowerCase()] ?? null, name];
}

/** A request body as text, whatever form fetch was handed it in. */
function bodyText(body: unknown): string | null {
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  if (body instanceof ArrayBuffer) return new TextDecoder().decode(new Uint8Array(body));
  if (ArrayBuffer.isView(body)) return new TextDecoder().decode(new Uint8Array(body.buffer, body.byteOffset, body.byteLength));
  if (body instanceof URLSearchParams) return body.toString();
  return null;
}

/** The (ecosystem, name) pairs a request names, read per host. Ecosystem null: any. */
export function namesInRequest(url: string, body: unknown): Array<[string | null, string]> {
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    return [];
  }
  const segments = u.pathname.split("/").filter(Boolean).map((s) => {
    try {
      return decodeURIComponent(s);
    } catch {
      return s;
    }
  });
  const out: Array<[string | null, string]> = [];
  // `registry.npmjs.org.` is the same host.
  const host = withoutEnd(u.hostname.toLowerCase(), ".");
  if (host === "registry.npmjs.org" || host === "registry.npmjs.com" || host === "registry.yarnpkg.com") {
    // `/@scope%2fname`, `/@scope/name/1.0.0`, `/name/-/name-1.0.0.tgz`
    // Folded first: `/＠acme/ui` is the scope `@acme` and its package, not a package named `＠acme`.
    const first = foldName(segments[0] ?? "");
    if (first.startsWith("@")) out.push(["npm", first.includes("/") ? first : `${first}/${segments[1] ?? ""}`]);
    else if (first) out.push(["npm", first]);
  } else if (host === "api.npmjs.org") {
    // /downloads/point/<period>/<a,b,@s/c> (a scoped name spans two segments)
    const rest = segments.slice(3).join("/");
    for (const n of rest.split(",")) if (n) out.push(["npm", n]);
  } else if (host === "crates.io" || host === "static.crates.io") {
    const at = segments.indexOf("crates");
    if (at >= 0 && segments[at + 1]) out.push(["crates.io", segments[at + 1]]);
  } else if (host === "index.crates.io") {
    const last = segments[segments.length - 1];
    if (last && last !== "config.json") out.push(["crates.io", last]);
  } else if (host === "pypi.org" || host === "pypi.python.org") {
    const at = segments.indexOf("pypi");
    if (at >= 0 && segments[at + 1]) out.push(["PyPI", segments[at + 1]]);
    const simple = segments.indexOf("simple");
    if (simple >= 0 && segments[simple + 1]) out.push(["PyPI", segments[simple + 1]]);
  } else if (host === "files.pythonhosted.org") {
    // .../<name>-<version>.tar.gz: the distribution name before the version.
    const file = segments[segments.length - 1] ?? "";
    const m = /^(.+?)-\d/.exec(file);
    if (m) out.push(["PyPI", m[1]]);
  } else if (host === "proxy.golang.org" || host === "sum.golang.org") {
    const path = goUnescape(segments.join("/"));
    const module = withoutEnd(withoutTail(path, /\/@(?:v|latest)(?=\/|$)/g).replace(/^lookup\//, ""), "/");
    if (module) out.push(["Go", withoutTail(module, /@/g)]);
  } else if (host === "rubygems.org" || host === "index.rubygems.org") {
    // /api/v1/gems/<name>.json, /api/v1/versions/<name>.json, /gems/<name>-<v>.gem, /info/<name>
    const at = segments.findIndex((s) => s === "gems" || s === "versions" || s === "info");
    const raw = at >= 0 ? segments[at + 1] : undefined;
    if (raw) out.push(["RubyGems", raw.endsWith(".gem") ? raw.slice(0, -4).replace(/-\d[^]*$/, "") + (/-\d/.test(raw.slice(0, -4)) ? "" : ".gem") : raw.replace(/\.json$/, "")]);
  } else if (host === "repo.packagist.org" || host === "packagist.org") {
    // /p2/<vendor>/<name>.json, /packages/<vendor>/<name>.json
    const at = segments.findIndex((s) => s === "p2" || s === "p" || s === "packages");
    if (at >= 0 && segments[at + 2]) out.push(["Packagist", `${segments[at + 1]}/${segments[at + 2].replace(/(~dev)?\.json$/, "")}`]);
  } else if (host === "api.github.com" || host === "github.com" || host === "raw.githubusercontent.com") {
    // Round 15, A1: a repository the request is about, as a Go path names it (`github.com/owner/repo`).
    const at = host === "api.github.com" ? segments.indexOf("repos") + 1 : 0;
    if (segments[at] && segments[at + 1]) out.push([null, `github.com/${segments[at]}/${segments[at + 1].replace(/\.git$/, "")}`]);
  } else if (host === "hn.algolia.com") {
    for (const term of (u.searchParams.get("query") ?? "").split(/[\s"]+/)) if (term) out.push([null, term]);
  }
  // OSV.dev (and any JSON body): package names in `package.name` / `queries[].package.name`, or a
  // `purl`; a body in bytes or with leading whitespace is read the same (review of #64).
  const text = bodyText(body)?.trim() ?? null;
  if (text && (text.startsWith("{") || text.startsWith("["))) {
    try {
      type Pkg = { name?: unknown; ecosystem?: unknown; purl?: unknown };
      const parsed = JSON.parse(text) as { package?: Pkg; queries?: Array<{ package?: Pkg }> } | Array<{ package?: Pkg }>;
      const list = Array.isArray(parsed) ? parsed.map((q) => q?.package) : [parsed.package, ...(parsed.queries ?? []).map((q) => q?.package)];
      for (const p of list) {
        if (!p) continue;
        if (typeof p.name === "string") {
          const eco = typeof p.ecosystem === "string" ? (OSV_ECOSYSTEMS[p.ecosystem.toLowerCase()] ?? null) : null;
          out.push([eco, p.name]);
        }
        if (typeof p.purl === "string") {
          const named = purlName(p.purl);
          if (named) out.push(named);
        }
      }
    } catch {
      // not JSON: nothing named
    }
  }
  return out;
}

/**
 * Round 15, A1: a call's own never-send set (what_should_i_know: its not_packages words and `public: false`
 * entries), held for the call's requests. `forbids(ecosystem, name)` says whether a name, or for a path any prefix of
 * it at a `/` boundary, is in the set (the caller folds names as the set is folded).
 */
export interface RequestVeto {
  forbids(ecosystem: string | null, name: string): boolean;
}
const vetoes = new AsyncLocalStorage<RequestVeto>();
/** Run `fn`, and every request it makes, under the call's never-send set. */
export function withRequestVeto<T>(veto: RequestVeto, fn: () => T): T {
  return vetoes.run(veto, fn);
}
/** The text a request refused by the call's never-send set is answered with (the lookup is not checked). */
export const VETOED = "not checked: it would have named something you marked private";

/**
 * Throws PrivateRequestRefused when the request names a private package, or a name of the call's never-send set (or a
 * path under one); returns otherwise. THE choke point: every registry, proxy, OSV.dev and search request passes it
 * (http-utils.ts fetchWithTimeout, each redirect hop too).
 */
export function refusePrivateRequest(url: string, init?: { body?: unknown }): void {
  const veto = vetoes.getStore();
  if (veto) for (const [eco, name] of namesInRequest(url, init?.body)) if (veto.forbids(eco, name)) throw new PrivateRequestRefused(VETOED);
  if (sources.size === 0 && byKey.size === 0 && remembered.size === 0 && !context.getStore()) return;
  for (const [eco, name] of namesInRequest(url, init?.body)) {
    const why = privateWhy(eco, name);
    if (why) {
      throw new PrivateRequestRefused(`not sent: ${name} is a private package (${why})`);
    }
  }
}
