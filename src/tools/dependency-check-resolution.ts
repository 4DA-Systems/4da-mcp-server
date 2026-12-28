// SPDX-License-Identifier: Apache-2.0
/**
 * dependency_check: the release a package manager installs for what the agent writes, when that is
 * more than one release (pre-publish round 10, W2). Each is judged in full and the WORSE verdict
 * stands, so a clean answer never covers a release the agent's write can still install.
 *
 * - Cargo: a bare "1.6.0" in Cargo.toml is the requirement ^1.6.0. A Cargo.lock that already holds
 *   1.6.0 keeps it (it satisfies ^1.6.0); a fresh resolve (no lock entry, `cargo update`) installs
 *   the newest release ^1.6.0 admits (smallvec: 1.16.5). It was judged as an exact pin only:
 *   smallvec "1.6.0" said avoid without saying that, and a bare version whose newest compatible
 *   release is bad said proceed. "=1.6.0" is exactly 1.6.0, and stays one release.
 * - npm: `npm install` takes the `latest` dist-tag when the range admits it and it is not
 *   deprecated, else the highest admitted release that is not deprecated, else the highest
 *   (npm-pick-manifest 10.0.0, lib/index.js: the defaultTag branch, then the sort "not deprecated
 *   and engine ok, engine ok, not deprecated, semver"). Yarn and pnpm can install the highest
 *   admitted release. Both are judged when they differ. `engines` is not read (the packument
 *   projection keeps no engines), so a release npm skips for an engines mismatch is not modelled;
 *   the highest is judged either way.
 */

import { pushTo } from "../live/push-to.js";
import type { PackageReleaseIndex } from "../live/release-metadata.js";
import { pushAll } from "../array-utils.js";
import type { DetailedItem } from "./dependency-check-concise.js";
import { PRECEDENCE, type Signal, type Verdict } from "./dependency-check-signals.js";
import { compareIn, rangeAdmits } from "./dependency-check-versions.js";
import { foldersText, lockfilesText, onlyRoot, type LockedIn } from "./locked-crates.js";

/**
 * The worse of two verdicts, as decide orders them: avoid > unknown > wait > review > proceed. A
 * release that could not be checked is never covered by the other one's review (6.7.0 answered
 * review, which the guard hook lets through; audit 2026-12-08, finding 4).
 */
export function worseVerdict(a: Verdict, b: Verdict): Verdict {
  return PRECEDENCE.indexOf(a) <= PRECEDENCE.indexOf(b) ? a : b;
}

/**
 * A bare crates.io version ("1.6.0", "v1.6.0"), which Cargo.toml reads as ^1.6.0: the version with
 * any build metadata dropped (Cargo ignores it in a requirement, and warns), or null for anything
 * else ("=1.6.0", a range, "latest").
 */
export function cargoBareVersion(raw: string): string | null {
  const m = /^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?:\+[0-9A-Za-z.-]+)?$/.exec(raw.trim());
  return m ? m[1] : null;
}

/** Why npm installs the release it picks for a range. */
export type NpmWhy = "latest" | "not_deprecated" | "highest";

const NPM_WHY: Record<NpmWhy, string> = {
  latest: 'its "latest" dist-tag, which the range admits',
  not_deprecated: "the highest release it admits that is not deprecated",
  highest: "the highest release it admits (all of them are deprecated)",
};

/**
 * The release `npm install` picks among `admitted` (the published, non-withdrawn releases the range
 * admits, prereleases only as npm's own range check admits them): the `latest` dist-tag when it is
 * among them and not deprecated, else the highest non-deprecated one, else the highest.
 */
export function npmPick(index: Pick<PackageReleaseIndex, "latest"> & { releases: Readonly<Record<string, { deprecated: string | null }>> }, admitted: readonly string[]): { version: string; why: NpmWhy } | null {
  if (admitted.length === 0) return null;
  const latest = index.latest ?? null;
  if (latest && admitted.includes(latest) && !index.releases[latest]?.deprecated) return { version: latest, why: "latest" };
  const highest = (pool: readonly string[]) => pool.reduce((max, v) => (compareIn("npm", v, max) > 0 ? v : max));
  const live = admitted.filter((v) => !index.releases[v]?.deprecated);
  return live.length > 0 ? { version: highest(live), why: "not_deprecated" } : { version: highest(admitted), why: "highest" };
}

export function npmWhyText(why: NpmWhy): string {
  return NPM_WHY[why];
}

/** The result of one dependency_check item, as the merge reads and writes it. */
export interface MergeItem extends DetailedItem {
  package_requested?: string;
  resolution?: Resolution;
}

/** The releases what the agent writes can install, each judged (MergeItem.resolution). */
export interface Resolution {
  /** How the package manager reads what was asked ("^1.6.0", or the npm range as written). */
  reads_as: string;
  judged: Array<{ version: string; installed_when: string; verdict: Verdict; advisories: string[]; signals?: Signal[] }>;
}

const advisoriesOf = (item: DetailedItem): string[] => {
  const ids: string[] = [];
  for (const s of item.signals) {
    if (s.id !== "advisories") continue;
    const to = (s.value as { affecting_to?: string[] } | null)?.affecting_to;
    if (Array.isArray(to)) pushAll(ids, to);
  }
  return [...new Set(ids)];
};

/** A sub-result judged no release at all (blocked before signals). */
const judgedNothing = (item: DetailedItem) => item.signals.length === 0;

/** Both reasons, the second left out when it says nothing the first does not. */
function parts(a: { label: string; reason: string }, b: { label: string; reason: string } | null): string {
  if (!b || b.reason === a.reason) return `${a.label}: ${a.reason}`;
  return `${a.label}: ${a.reason} | ${b.label}: ${b.reason}`;
}

/**
 * One answer for a bare crates.io version from its two checks: `exact` (the release itself, what a
 * Cargo.lock holding it keeps) and `caret` (^X, which resolves to the newest release it admits).
 */
export function mergeCargoBare(exact: MergeItem, caret: MergeItem, raw: string, version: string): MergeItem {
  const req = `^${version}`;
  // Not looked up (private) or not judged at all: both checks say the same; one answer, read as Cargo reads it. One that
  // was cut short beside a caret check that finished does not hide what that one found (R4 F4).
  if (exact.not_checked && judgedNothing(caret)) return { ...exact, to_requested: raw, to_read_as: cargoReading(raw, req, version, null, "Neither was judged") };
  // The caret check names the release a fresh resolve installs only when it resolved the range
  // (`to_requested` set); a release list that could not be read leaves `to` as the bare version,
  // which is no reading of the range (pre-publish audit 2026-11-25, C-6: "0.3.20 is the newest
  // release it admits" with nothing read).
  const fresh = judgedNothing(caret) || caret.to_requested === undefined ? null : caret.to;
  const verdict = worseVerdict(exact.verdict, caret.verdict);
  const same = fresh === exact.to;
  // Which of the two checks was cut short: never said to have been judged (R4 H3).
  const exactCut = judgedNothing(exact) || exact.not_checked !== undefined;
  const standing =
    exactCut && fresh === null
      ? "Neither was judged"
      : exactCut
        ? `${exact.to} itself could not be checked, so only ${fresh} was judged`
        : fresh === null
          ? `What a fresh resolve installs could not be determined, so only ${exact.to} was judged`
          : "Both were judged";
  const head =
    fresh === null
      ? `Cargo reads a bare "${raw}" as ${req}: a Cargo.lock that already holds ${exact.to} keeps it, and a fresh resolve installs the newest release ${req} admits, which could not be determined.`
      : same
        ? `Cargo reads a bare "${raw}" as ${req}; ${exact.to} is the newest release it admits, so a fresh resolve installs ${exact.to} as well.`
        : `Cargo reads a bare "${raw}" as ${req}: a Cargo.lock that already holds ${exact.to} keeps it, and a fresh resolve (no Cargo.lock entry, or cargo update) installs ${fresh}, the newest release ${req} admits. ${standing}; the worse verdict stands.`;
  const held = exact.from && exact.from !== exact.to && rangeAdmits("crates.io", req, exact.from) === true ? ` A Cargo.lock holding ${exact.from} keeps ${exact.from} (it satisfies ${req}).` : "";
  const body = same || fresh === null
    ? parts({ label: exact.to, reason: exact.reason }, caret.verdict !== exact.verdict ? { label: `${req}`, reason: caret.reason } : null)
    : parts({ label: `${exact.to} (exact)`, reason: exact.reason }, { label: `${fresh} (fresh resolve)`, reason: caret.reason });
  const advice = verdict === "proceed" ? "" : cargoAdvice(exact, caret, raw, req, fresh);
  // Both checks are about one release where the bare version is the newest: what the caret check found is said for it when
  // the exact one was cut short, so a wait is not lost under the unknown (R4 H4).
  const own = same && exactCut ? caret : exact;
  const judged: Resolution["judged"] = [
    { version: exact.to, installed_when: `a Cargo.lock already holds ${exact.to}`, verdict: own.verdict, advisories: advisoriesOf(own) },
  ];
  if (fresh !== null && !same) {
    judged.push({
      version: fresh,
      installed_when: "a fresh resolve (no Cargo.lock entry, or cargo update)",
      verdict: caret.verdict,
      advisories: advisoriesOf(caret),
      signals: caret.signals,
    });
  }
  const notices = [...new Set([...(exact.maintenance_notices ?? []), ...(caret.maintenance_notices ?? [])])];
  const rc = caret.range_check ?? exact.range_check;
  return {
    ...exact,
    to_requested: raw,
    to_read_as: cargoReading(raw, req, exact.to, fresh, same && exactCut ? `The check of ${exact.to} itself was cut short; it was judged as the newest release ${req} admits` : standing),
    verdict,
    reason: `${head}${held} | ${body}${advice ? ` | ${advice}` : ""}`,
    ...(rc ? { range_check: rc } : {}),
    ...(notices.length > 0 ? { maintenance_notices: notices } : {}),
    ...(caret.not_checked && !exact.not_checked ? { not_checked: caret.not_checked } : {}),
    resolution: { reads_as: req, judged },
  };
}

/** Which lockfile holds each locked release of the crate (locked-crates.ts), and whether the project root is a Cargo project. */
export interface LockedPlaces {
  heldIn(version: string): LockedIn;
  rootIsCargo: boolean;
}

/** One project, one Cargo.lock: the folder the server reads from. */
const ROOT_ONLY: LockedPlaces = { heldIn: () => ["."], rootIsCargo: true };

const heldWhen = (version: string, places: LockedPlaces) => `${lockfilesText(places.heldIn(version))} ${places.heldIn(version).length > 1 ? "hold" : "holds"} ${version}`;

/** The verdict one locked release stands for: one that was not judged is unknown. */
const lockedVerdict = (l: MergeItem): Verdict => (l.not_checked || judgedNothing(l) ? "unknown" : l.verdict);

/**
 * Whose verdict it is, where a lockfile that is not the root's makes it worse than the root's own (review of
 * 2026-12-27, finding 5): the requirement is clear for the root project and not for tools/old, and an agent that
 * edits the root's manifest can tell. Empty where the root's own releases carry the verdict. `base`: the verdict
 * without any locked release.
 */
function forWhom(base: Verdict, verdict: Verdict, locked: MergeItem[], places: LockedPlaces): string {
  const atRoot = locked.filter((l) => places.heldIn(l.to).includes(".")).reduce((v, l) => worseVerdict(v, lockedVerdict(l)), base);
  if (atRoot === verdict) return "";
  const others = [...new Set(locked.filter((l) => lockedVerdict(l) === verdict).flatMap((l) => places.heldIn(l.to)))];
  const whose = places.rootIsCargo ? "for the root project" : "for a project here whose Cargo.lock holds none of them";
  return ` This ${verdict} is for ${foldersText(others)} only: ${whose} the requirement is ${atRoot === "proceed" ? "clear (proceed)" : atRoot}.`;
}

/**
 * A version that is written into a command: a plain one only, with its pre-release and its build metadata when it has
 * them. A crate is published with build metadata in its version (`2.0.9+zstd.1.5.5`), and left out of the command
 * such a release fell back to the bare name, which cargo refuses as ambiguous beside another release of the crate
 * (review E2 of 2026-12-27, F6: exit 101).
 */
const PLAIN_VERSION = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;
/** Commands the advice writes out; folders past them are told how theirs is formed. */
const MAX_ADVISED_COMMANDS = 3;

/**
 * How the locked releases that are not a proceed are moved, in which folder; "" when the release a fresh resolve
 * installs is no proceed either.
 *
 * Each folder's command names the releases ITS lockfile holds that are to move (`-p name@1.0.0`), one `-p` for each:
 * a lockfile that holds two releases of the crate makes `cargo update -p <name>` stop as ambiguous, whether both are
 * to move or one of them is clean, and two lockfiles seldom hold the same ones (review C2 of 2026-12-27, F7: real
 * cargo 1.97 exited 101 in both layouts). A version is written into a command only when it is a plain one.
 *
 * The sentence does not say where the lockfile ends up: `cargo update` moves a copy to the newest release that every
 * requirement on it admits, so a copy that another crate requires at an older line stays (the same review: with the
 * crate required as "1" by another crate the lockfile held 1.5.0 after the command, not the release named).
 */
function updateAdvice(locked: MergeItem[], fresh: MergeItem, places: LockedPlaces): string {
  if (fresh.verdict !== "proceed") return "";
  const toMove = new Map<string, string[]>();
  for (const l of locked) {
    if (lockedVerdict(l) === "proceed") continue;
    for (const dir of places.heldIn(l.to)) pushTo(toMove, dir, l.to);
  }
  const dirs = [...toMove.keys()].sort((a, b) => Number(b === ".") - Number(a === ".") || (a < b ? -1 : a > b ? 1 : 0));
  if (dirs.length === 0) return "";
  const commandFor = (dir: string): string => {
    const releases = toMove.get(dir)!;
    return releases.every((v) => PLAIN_VERSION.test(v)) ? `cargo update ${releases.map((v) => `-p ${fresh.package}@${v}`).join(" ")}` : `cargo update -p ${fresh.package}`;
  };
  // Folders that run the same command are named together, in the order of the folders.
  const byCommand = new Map<string, string[]>();
  for (const dir of dirs) pushTo(byCommand, commandFor(dir), dir);
  const groups = [...byCommand];
  const shown = groups.slice(0, MAX_ADVISED_COMMANDS).map(([command, where]) => (onlyRoot(dirs) ? command : `${command} in ${foldersText(where)}`));
  const rest = groups.slice(MAX_ADVISED_COMMANDS).reduce((n, [, where]) => n + where.length, 0);
  const more = rest > 0 ? `; and the same in ${rest} more folder${rest === 1 ? "" : "s"}, with the release ${rest === 1 ? "its" : "each one's"} lockfile holds` : "";
  return ` | Run ${shown.join("; ")}${more} (or write "${fresh.to}"): a fresh resolve of this requirement installs ${fresh.to} (proceed). A copy that a requirement of this project or of another crate in the lockfile holds at an older release stays, so scan again afterwards.`;
}

/**
 * A locked release's verdict as it is said where no advisory names it. One that is not `proceed` says why, in its own
 * answer's words: a release that was yanked, or one too new to trust. It said "1.0.229: avoid" and no more, of a release
 * the registry had withdrawn (the uv repository's own Cargo.lock, the matrix of 2026-12-29).
 */
export function verdictSaid(l: Pick<MergeItem, "verdict" | "reason">): string {
  if (l.verdict === "proceed") return l.verdict;
  const whole = l.reason.replaceAll(" | ", "; ").replace(/\.$/, "");
  // A longer reason is cut at a word and said to be cut. Cut at 240 characters wherever that fell, the reason of a release
  // inside the 3-day hold ended in the middle of a word, with nothing to show it, and lost its end, "It clears the hold
  // at ..." (the last look at this commit, 2026-12-29, G1). Such a reason is about 700 characters and is said whole.
  const at = whole.lastIndexOf(" ", LOCKED_WHY_MOST);
  const why = whole.length <= LOCKED_WHY_MOST ? whole : `${whole.slice(0, at > 0 ? at : LOCKED_WHY_MOST)} ...`;
  return why === "" ? l.verdict : `${l.verdict} (${why})`;
}
/** The most characters of a locked release's own reason that are said beside its verdict (the whole evidence is in the detailed answer's `resolution.judged[].signals`). */
const LOCKED_WHY_MOST = 1000;

/**
 * A bare crates.io version's answer (mergeCargoBare) with the OTHER releases of its caret range that the project's
 * lockfiles hold, each judged exactly: where the lock holds one of those, that is the release Cargo keeps, not the
 * one written and not the newest (R4 F2, the same gap for `tokio = "1.40.0"` over a locked 1.45.0).
 */
export function addLockedReleases(item: MergeItem, locked: MergeItem[], req: string, fresh: MergeItem | null = null, places: LockedPlaces = ROOT_ONLY): MergeItem {
  if (locked.length === 0) return item;
  const dirs = [...new Set(locked.flatMap((l) => places.heldIn(l.to)))];
  let verdict = item.verdict;
  const said: string[] = [];
  const judged: Resolution["judged"] = [...(item.resolution?.judged ?? [])];
  for (const l of locked) {
    const unjudged = l.not_checked || judgedNothing(l);
    const v: Verdict = unjudged ? "unknown" : l.verdict;
    verdict = worseVerdict(verdict, v);
    const ids = advisoriesOf(l);
    const at = onlyRoot(dirs) ? l.to : `${l.to} in ${lockfilesText(places.heldIn(l.to))}`;
    said.push(unjudged ? `${at} could not be checked: ${l.reason}` : ids.length > 0 ? `${at} is affected by ${ids.join(", ")} (${l.verdict})` : `${at}: ${verdictSaid(l)}`);
    judged.push({ version: l.to, installed_when: heldWhen(l.to, places), verdict: v, advisories: ids, signals: l.signals });
  }
  const holder = onlyRoot(dirs) ? "Your Cargo.lock holds" : "This project's lockfiles hold";
  const advice = fresh !== null && !judgedNothing(fresh) && fresh.to_requested !== undefined ? updateAdvice(locked, fresh, places) : "";
  return {
    ...item,
    verdict,
    reason: `${item.reason} | ${holder} ${locked.length === 1 ? "another release" : "other releases"} that ${req} admits, and Cargo keeps a locked release: ${said.join("; ")}. The worse verdict stands.${forWhom(item.verdict, verdict, locked, places)}${advice}`,
    resolution: { reads_as: item.resolution?.reads_as ?? req, judged },
  };
}

/** `judged`: which of the two releases was judged, as a sentence's start. */
function cargoReading(raw: string, req: string, version: string, fresh: string | null, judged: string): string {
  const installs = fresh && fresh !== version ? `; a fresh resolve installs ${fresh}` : "";
  return `Cargo requirement ${req}: Cargo.toml reads a bare "${raw}" as ${req}. A Cargo.lock that already holds ${version} keeps it${installs}. ${judged} and the worse verdict stands; "=${version}" requires exactly ${version}`;
}

/** What to write instead, in Cargo.toml syntax. */
function cargoAdvice(exact: MergeItem, caret: MergeItem, raw: string, req: string, fresh: string | null): string {
  if (exact.verdict === "proceed" && fresh && fresh !== exact.to) {
    return `Write "=${exact.to}" to require exactly ${exact.to} (proceed); as a bare "${raw}", a fresh resolve installs ${fresh} (${caret.verdict}).`;
  }
  if (caret.verdict === "proceed" && fresh && fresh !== exact.to) {
    return `Write "${fresh}" (Cargo reads it as ^${fresh}: a fresh resolve installs ${fresh}, proceed, and an older Cargo.lock entry moves to it), or "=${fresh}".`;
  }
  const rc = caret.range_check;
  const pin = rc ? (exact.from ? (rc.smallest_safe_upgrade ?? null) : rc.newest_safe_in_range) : null;
  if (pin && pin !== exact.to) return `Write "=${pin}" to require exactly ${pin}, the ${exact.from ? `smallest release above ${exact.from}` : "newest release"} in ${req} with no known advisory; check it with dependency_check.`;
  return "";
}

const HIGHEST_WHEN = "Yarn or pnpm (the highest release the range admits)";
/**
 * One answer for an npm range whose npm pick (`picked`, `to` of the range check) differs from the
 * highest release it admits (`highest`, judged as an exact version).
 */
export function mergeNpmPicks(picked: MergeItem, highest: MergeItem, why: NpmWhy): MergeItem {
  if (highest.not_checked || judgedNothing(highest)) {
    // The highest could not be judged: never read as covered (fail closed).
    const verdict = worseVerdict(picked.verdict, "unknown");
    return {
      ...picked,
      verdict,
      reason: `npm installs ${picked.to} for "${picked.to_requested ?? picked.to}" (${NPM_WHY[why]}); Yarn and pnpm can install ${highest.to}, the highest release it admits, which could NOT be checked: ${highest.reason} | ${picked.to} (npm): ${picked.reason}`,
      // What was judged is said for the release it was judged for, as in the other merges: a wait for npm's pick is not
      // lost under the unknown (R4 F4).
      resolution: {
        reads_as: picked.to_requested ?? picked.to,
        judged: [
          { version: picked.to, installed_when: `npm install (${NPM_WHY[why]})`, verdict: picked.verdict, advisories: advisoriesOf(picked) },
          { version: highest.to, installed_when: HIGHEST_WHEN, verdict: "unknown", advisories: advisoriesOf(highest) },
        ],
      },
    };
  }
  const verdict = worseVerdict(picked.verdict, highest.verdict);
  const asked = picked.to_requested ?? picked.to;
  const head = `npm installs ${picked.to} for "${asked}" (${NPM_WHY[why]}); Yarn and pnpm can install ${highest.to}, the highest release it admits. Both were judged; the worse verdict stands.`;
  const advice = verdict !== "proceed" && picked.verdict === "proceed" ? ` | Pin exactly ${picked.to} (proceed): the range as written lets Yarn or pnpm install ${highest.to} (${highest.verdict}).` : "";
  return {
    ...picked,
    verdict,
    reason: `${head} | ${picked.to} (npm): ${picked.reason} | ${highest.to} (highest): ${highest.reason}${advice}`,
    resolution: {
      reads_as: asked,
      judged: [
        { version: picked.to, installed_when: `npm install (${NPM_WHY[why]})`, verdict: picked.verdict, advisories: advisoriesOf(picked) },
        {
          version: highest.to,
          installed_when: HIGHEST_WHEN,
          verdict: highest.verdict,
          advisories: advisoriesOf(highest),
          signals: highest.signals,
        },
      ],
    },
  };
}

/**
 * A bare crates.io requirement short of X.Y.Z ("1.6", "1", "v1.6"): Cargo reads it as the caret
 * range ^1.6 / ^1, so a Cargo.lock that already holds a release in it (1.6.0) keeps that release.
 * Only X.Y.Z was read as a caret, and "1.6" said proceed (for the newest 1.x) without saying that a
 * locked 1.6.0 stays (pre-publish round 10, W10). The requirement, or null for anything else.
 */
export function cargoPartialBare(raw: string): string | null {
  const m = /^v?(\d+(?:\.\d+)?)$/.exec(raw.trim());
  return m ? `^${m[1]}` : null;
}

/**
 * One answer for a partial bare crates.io requirement from its range check and, for each release in
 * it the project's own Cargo.lock holds, that release judged exactly. A locked release the range
 * keeps is installed as surely as the newest one, so the worse verdict stands; with no locked
 * release the verdict is the range's, and a note says what a Cargo.lock entry would keep.
 */
export function mergeCargoPartial(range: MergeItem, locked: MergeItem[], raw: string, req: string, places: LockedPlaces = ROOT_ONLY): MergeItem {
  if (range.not_checked && locked.length === 0) return range;
  // A requirement written as a range (`^1`, `~1.2`, `>=1, <2`) is read as it is written, and keeps a locked release
  // exactly as the bare form does (review of 2026-12-27, R4 F2: `"1"` answered avoid for the release the project's
  // Cargo.lock holds, and `"^1"`, the same requirement to Cargo, answered proceed without a word about it).
  const written = cargoPartialBare(raw) === null;
  // With nothing locked inside it, a requirement written as a range is answered as it always was.
  if (written && locked.length === 0) return range;
  const head = written
    ? `Cargo keeps a release ${onlyRoot(locked.flatMap((l) => places.heldIn(l.to))) ? "your" : "a"} Cargo.lock already holds when "${raw}" admits it, and a fresh resolve (no Cargo.lock entry, or cargo update) installs ${range.to}.`
    : `Cargo reads a bare "${raw}" as ${req}, a caret range: a Cargo.lock that already holds a release in it keeps that release, and a fresh resolve (no Cargo.lock entry, or cargo update) installs ${range.to}.`;
  if (locked.length === 0) {
    const rc = range.range_check;
    const note =
      rc && rc.vulnerable_in_range > 0
        ? ` ${rc.vulnerable_in_range} of the releases ${req} admits have a known advisory${rc.smallest_safe_in_range ? ` (the smallest without one is ${rc.smallest_safe_in_range})` : ""}; a Cargo.lock holding one keeps it, so check the locked release with dependency_check.`
        : "";
    return { ...range, reason: `${head}${note} | ${range.reason}` };
  }
  let verdict = range.verdict;
  const said: string[] = [];
  const judged: Resolution["judged"] = [];
  let cut = Boolean(range.not_checked) || judgedNothing(range);
  for (const l of locked) {
    const unjudged = l.not_checked || judgedNothing(l);
    if (unjudged) cut = true;
    const v: Verdict = unjudged ? "unknown" : l.verdict;
    verdict = worseVerdict(verdict, v);
    const ids = advisoriesOf(l);
    const at = `${l.to} in ${lockfilesText(places.heldIn(l.to))}`;
    said.push(unjudged ? `${at} could not be checked: ${l.reason}` : ids.length > 0 ? `${at} is affected by ${ids.join(", ")} (${l.verdict})` : `${at}: ${verdictSaid(l)}`);
    judged.push({ version: l.to, installed_when: heldWhen(l.to, places), verdict: v, advisories: ids, signals: l.signals });
  }
  if (!range.not_checked && !judgedNothing(range)) {
    judged.push({ version: range.to, installed_when: "a fresh resolve (no Cargo.lock entry, or cargo update)", verdict: range.verdict, advisories: advisoriesOf(range), signals: range.signals });
  }
  const advice = verdict === "proceed" ? "" : updateAdvice(locked, range, places);
  return {
    ...range,
    verdict,
    reason: `${head} ${said.join("; ")}. ${cut ? "One of them could not be checked" : judged.length === 2 ? "Both were judged" : `All ${judged.length} were judged`}; the worse verdict stands.${forWhom(range.not_checked || judgedNothing(range) ? "unknown" : range.verdict, verdict, locked, places)} | ${range.to} (fresh resolve): ${range.reason}${advice}`,
    resolution: { reads_as: req, judged },
  };
}
