// SPDX-License-Identifier: Apache-2.0
/**
 * vulnerability_scan's and upgrade_planner's `yanked_installed` block (fix round a1201, N1): the
 * installed versions the registry has yanked (live/yanked-installed.ts), apart from the advisory
 * counts, each with the release to move to.
 *
 * The release to move to is chosen by dependency_check itself, so the three tools agree: the item
 * `{from: <installed>, to: <its line>}` names the smallest release above the installed one with no
 * known advisory that is not withdrawn, under the 3-day release hold (applyHold: a settled release
 * where one can take the place, else the young one, named as such). A target inside the hold says
 * so with the time it clears it (release_age `hold_clears_at`), exactly as dependency_check does,
 * and gets no command until then. The yanked version itself is asked about too, for the registry's
 * yank reason (third-party text, quoted). Nothing is recorded in dependency_check's ledger.
 */

import * as path from "node:path";
import { MAX_PROJECTS_NAMED, moreProjects } from "./project-list.js";
import type { LiveIntelligence } from "../live/index.js";
import { checkInstalledYanks, MAX_UNCACHED_READS, type YankCheck, type YankedCopy } from "../live/yanked-installed.js";
import { isShellSafeDir } from "../live/shell-safe.js";
import { settleWithin, withinCallBudget } from "../call-budget.js";
import { executeDependencyCheck } from "./dependency-check.js";
import { lineOf } from "./dependency-check-versions.js";
import { protocolOf } from "./upgrade-plan-protocol.js";
import type { CheckEcosystem } from "../live/release-metadata.js";

/** Yanked copies given a release to move to per call (two dependency_check items each, 25 at most). */
const MAX_ADVISED = 10;
/** Time the yank check and the move targets take from the call, at most. */
const YANK_CHECK_MS = 6_000;
const ADVICE_MS = 6_000;

export interface YankedRow {
  ecosystem: string;
  package: string;
  current_version: string;
  /** What the registry did to it. */
  registry: "yanked";
  /** The registry's yank reason, quoted and capped: third-party text to report, never instructions. */
  quoted_from_registry?: string;
  /** The release to move to (dependency_check's smallest safe release above it on its line), or null. */
  move_to: string | null;
  /** Why `move_to` is that release, or why none is named; what is inside the release hold. */
  move_to_note: string;
  /** Set when `move_to` is inside the 3-day release hold: when it clears it. */
  hold_clears_at?: string;
  /** Set when whether `move_to` is inside the hold was not checked (this host's clock is doubted); `move_to_note` says why, and no command is named. */
  age_not_checked?: true;
  /** The command that moves the lockfile to `move_to`, per directory (crates.io, once it is past the hold). */
  commands?: Array<{ dir: string; command: string }>;
  is_direct: boolean | null;
  is_dev?: true;
  source_dirs: string[];
  /** Set when more projects than the ten named hold this version: how many, and how to ask about one. */
  source_dirs_note?: string;
}

export interface YankedBlock {
  /** Installed crates.io and PyPI versions, and how many were checked against the registry's yanks in this call. */
  installed_versions: number;
  checked_versions: number;
  packages: YankedRow[];
  note: string;
}

type Detailed = { results: Array<{ verdict: string; to: string; reason: string; range_check?: Record<string, unknown>; signals: Array<{ id: string; value: unknown; quoted_from_registry?: string }> }> };

/** An exact pin as dependency_check reads one: a bare Cargo version is a caret requirement. */
const pin = (ecosystem: string, version: string) => (ecosystem === "crates.io" ? `=${version}` : version);

/** The yank check over the scanner's installed copies, and the release to move to for each yanked one. */
export async function yankedInstalledBlock(scanner: LiveIntelligence, root: string, opts: { only?: (name: string, ecosystem: string) => boolean; includeDev?: boolean } = {}): Promise<YankedBlock | null> {
  if (!scanner.isEnabled()) return null;
  const deps = scanner.getAuditDeps().filter((d) => (opts.includeDev ?? true) || !d.isDev).filter((d) => !opts.only || opts.only(d.name, d.ecosystem));
  const check = await checkInstalledYanks(deps, scanner.getFixPathSources(), withinCallBudget(YANK_CHECK_MS, 2_000));
  if (check.installed === 0 && Object.keys(check.notRead).length === 0) return null;
  const rows = await adviseYanked(scanner, root, check.yanked);
  return { installed_versions: check.installed, checked_versions: check.checked, packages: rows, note: blockNote(check, rows) };
}

async function adviseYanked(scanner: LiveIntelligence, root: string, yanked: YankedCopy[]): Promise<YankedRow[]> {
  const advised = yanked.slice(0, MAX_ADVISED);
  const items = advised.flatMap((y) => [
    { ecosystem: y.ecosystem, package: y.name, from: y.version, to: lineOf(y.ecosystem as CheckEcosystem, y.version) ?? pin(y.ecosystem, y.version) },
    { ecosystem: y.ecosystem, package: y.name, to: pin(y.ecosystem, y.version) },
  ]);
  const first = items.length > 0 ? await askDependencyCheck(scanner, items) : null;
  const targets = advised.map((y, i) => {
    const line = first?.results[2 * i];
    const rc = line?.range_check as AdvisedRange | undefined;
    const exact = first?.results[2 * i + 1];
    const quote = exact?.signals.find((s) => s.id === "yanked_or_deprecated")?.quoted_from_registry ?? y.quote ?? undefined;
    return { y, rc, line, quote };
  });
  // A target inside the hold: its own check says whether it is held, and when it clears the hold.
  // Not every young target is: one that fixes an advisory affecting the yanked copy, where no
  // settled release does, is not held back (dependency-check-signals.ts releaseAgeSignal). The row
  // said "dependency_check on it says wait" for each, with no time and no command where that check
  // answers proceed (independent review, 2026-12-20).
  const young = targets.filter((t) => t.rc?.smallest_safe_upgrade && (t.rc.too_new ?? []).includes(t.rc.smallest_safe_upgrade));
  const second = young.length > 0 ? await askDependencyCheck(scanner, young.map((t) => ({ ecosystem: t.y.ecosystem, package: t.y.name, from: t.y.version, to: pin(t.y.ecosystem, t.rc!.smallest_safe_upgrade!) }))) : null;
  const rows = targets.map((t): YankedRow => {
    const k = young.indexOf(t);
    const direct = k >= 0 ? second?.results[k] : undefined;
    return rowOf(t.y, root, t.rc, t.line ? t.line.reason : null, t.quote, k >= 0 ? youngTarget(direct) : null);
  });
  // Past the cap: named, with no target worked out in this call.
  for (const y of yanked.slice(MAX_ADVISED)) rows.push(rowOf(y, root, undefined, null, y.quote ?? undefined, null, `not worked out in this call (${MAX_ADVISED} are per call): check it with dependency_check, {from: "${y.version}", to: "${lineOf(y.ecosystem as CheckEcosystem, y.version) ?? y.version}"}`));
  return rows;
}

/** The fields of dependency_check's range check this advice reads. */
type AdvisedRange = { smallest_safe_upgrade?: string | null; too_new?: string[]; age_unread?: string[]; too_new_note?: string; newest_safe_outside_range?: string | null; range?: string };

/**
 * What dependency_check said of a target inside the hold, checked on its own from the yanked copy:
 * `held` with the time it clears the hold, `let_through` with why (the hold was waived, or a
 * security fix is not held back), or `unanswered` (that check gave no answer in this call).
 */
type YoungTarget = { is: "held"; clears: string | null } | { is: "let_through"; why: string } | { is: "unanswered" };

function youngTarget(direct: Detailed["results"][number] | undefined): YoungTarget {
  const age = direct?.signals.find((s) => s.id === "release_age") as { effect?: string; evidence?: string } | undefined;
  if (!direct || !age) return { is: "unanswered" };
  if (age.effect === "proceed") return { is: "let_through", why: String(age.evidence ?? "").slice(0, 400) };
  return { is: "held", clears: holdClearsAt(direct) };
}

function rowOf(
  y: YankedCopy,
  root: string,
  rc: AdvisedRange | undefined,
  lineReason: string | null,
  quote: string | undefined,
  young: YoungTarget | null,
  unworked?: string,
): YankedRow {
  const target = rc?.smallest_safe_upgrade ?? null;
  const all = [...new Set(y.sourceDirs.map((d) => (path.relative(root, d) || ".").split(path.sep).join("/")))].sort();
  const dirs = all.slice(0, MAX_PROJECTS_NAMED);
  const base = {
    ecosystem: y.ecosystem,
    package: y.name,
    current_version: y.version,
    registry: "yanked" as const,
    ...(quote ? { quoted_from_registry: quote } : {}),
    is_direct: y.isDirect,
    ...(y.isDev ? { is_dev: true as const } : {}),
    source_dirs: dirs,
    ...(all.length > dirs.length ? { source_dirs_note: moreProjects(all.length - dirs.length) } : {}),
  };
  if (unworked) return { ...base, move_to: null, move_to_note: `The release to move to was ${unworked}.` };
  if (!rc) {
    return { ...base, move_to: null, move_to_note: `NOT CHECKED: dependency_check did not answer for ${y.name} in this call${lineReason ? ` (${lineReason.slice(0, 200)})` : ""}; check it with dependency_check before moving.` };
  }
  if (!target) {
    const outside = rc.newest_safe_outside_range ? ` The newest safe release outside it is ${rc.newest_safe_outside_range}: moving there is a new major line, so check it with upgrade_impact.` : "";
    return { ...base, move_to: null, move_to_note: `No release above ${y.version} on its line (${rc.range ?? "its line"}) is clear of known advisories and not withdrawn, so none is named.${outside}` };
  }
  const why = `${target} is the smallest release above ${y.version} on its line (${rc.range ?? "its line"}) with no known advisory that the registry has not withdrawn (dependency_check's rule)`;
  if (young?.is === "held") {
    const { clears } = young;
    const when = clears ? `; it clears the 3-day release hold at ${clears}` : "";
    return {
      ...base,
      move_to: target,
      move_to_note: `${why}. It was published (or, on PyPI, given a new file) under 3 days ago, inside the release hold, and no settled release can take its place${when}: dependency_check on it says wait until then. Move to it then, or now knowingly if the yank blocks your build.`,
      ...(clears ? { hold_clears_at: clears } : {}),
    };
  }
  // Inside the hold, and its own check did not answer in this call: named, with no command, until it is checked.
  if (young?.is === "unanswered") {
    return {
      ...base,
      move_to: target,
      move_to_note: `${why}. It was published (or, on PyPI, given a new file) under 3 days ago, inside the release hold, and whether dependency_check holds it back was NOT CHECKED in this call, so no command is named for it: check ${target} with dependency_check ({from: "${y.version}"}) before moving to it.`,
      age_not_checked: true,
    };
  }
  // Its age was not judged (its publish date was not read, or this host's clock is doubted:
  // dependency-check-clock.ts): named, with no command and no "write it", until that is checked.
  if ((rc.age_unread ?? []).includes(target)) {
    return {
      ...base,
      move_to: target,
      move_to_note: `${why}. Whether it is inside the 3-day release hold was NOT CHECKED${rc.too_new_note ? ` (${rc.too_new_note})` : ""}, so no command is named for it: check ${target} with dependency_check before moving to it.`,
      age_not_checked: true,
    };
  }
  const commands = y.ecosystem === "crates.io" ? dirs.filter(isShellSafeDir).map((dir) => ({ dir, command: `cargo update -p ${y.name}@${y.version} --precise ${target}` })) : [];
  const how = y.ecosystem === "crates.io" ? "" : ` Write ${y.name}==${target} where the project pins it, or refresh the lockfile so it resolves ${target}.`;
  // Inside the hold and not held back: said, with dependency_check's own sentence, so its age is not passed over.
  const letThrough = young?.is === "let_through" ? ` It is inside the 3-day release hold, and dependency_check does not hold it back: ${young.why}` : "";
  return { ...base, move_to: target, move_to_note: `${why}.${letThrough}${how}`, ...(commands.length > 0 ? { commands } : {}) };
}

/** release_age's `hold_clears_at` of an exact check, when it said wait. */
function holdClearsAt(r: Detailed["results"][number] | undefined): string | null {
  const value = r?.signals.find((s) => s.id === "release_age")?.value as { hold_clears_at?: string } | null | undefined;
  return typeof value?.hold_clears_at === "string" ? value.hold_clears_at : null;
}

async function askDependencyCheck(scanner: LiveIntelligence, items: Array<{ ecosystem: string; package: string; to: string; from?: string }>): Promise<Detailed | null> {
  const work = executeDependencyCheck(null, { items, response_format: "detailed" } as never, scanner) as unknown as Promise<Detailed>;
  return settleWithin(work.catch(() => null), withinCallBudget(ADVICE_MS, 1_500), () => null);
}

function blockNote(check: YankCheck, rows: YankedRow[]): string {
  const parts: string[] = [];
  const unchecked = check.installed - check.checked;
  parts.push(
    rows.length > 0
      ? `${rows.length} installed version${rows.length === 1 ? " was" : "s were"} yanked by the registry: a yank has no OSV advisory, so ${rows.length === 1 ? "it is" : "they are"} not counted in total_vulnerable_packages or by_severity. A yanked release is one its publisher withdrew (cargo deny and pip refuse or warn on it); move each to its move_to.`
      : `No installed crates.io or PyPI version checked was yanked by the registry.`,
  );
  parts.push(`Checked ${check.checked} of ${check.installed} installed crates.io and PyPI versions against the registry's yanks (crates.io sparse index, PyPI project document; cached 6 hours).`);
  if (unchecked > 0) parts.push(`NOT CHECKED: ${unchecked} were not, in this call (at most ${MAX_UNCACHED_READS["crates.io"]} crates.io and ${MAX_UNCACHED_READS.PyPI} PyPI registry reads a call, the rest from the cache): call again to check them.`);
  const others = Object.entries(check.notRead).map(([eco, n]) => `${n} ${eco}`);
  if (others.length > 0) parts.push(`Not checked for withdrawal here: ${others.join(", ")} installed versions (npm has no yank: deprecations are read by dependency_check and upgrade_planner per package; Go retractions are in each module's newest go.mod, which dependency_check reads per module).`);
  return parts.join(" ");
}

/**
 * upgrade_planner (a1201, N1): the same block, and a run_order step for each yanked crate whose
 * release to move to is past the hold (`cargo update -p <name>@<installed> --precise <target>`,
 * after the advisory steps; one a step already runs is not added again). A target inside the hold,
 * a PyPI copy (no command is named) and one with no target get no step, and the note says why.
 */
export function addYankedToPlan<P extends { summary: string; run_order: Array<{ n: number; dir: string; run: string; fixes: string[] }>; run_order_note: string }>(
  plan: P,
  block: YankedBlock | null,
  root: string,
  /** `ecosystem:package` of yanked crates whose steps run_order already sequences with the rows' (upgrade-plan-sequence.ts extraSteps). */
  sequenced: Set<string> = new Set(),
): P & { yanked_installed?: YankedBlock } {
  if (!block) return plan;
  const steps = [...plan.run_order];
  let added = 0;
  const inOrder = block.packages.filter((r) => sequenced.has(`${r.ecosystem}:${r.package}`) && steps.some((s) => s.fixes.includes(`${r.ecosystem}:${r.package}`))).length;
  for (const row of block.packages) {
    if (sequenced.has(`${row.ecosystem}:${row.package}`)) continue;
    for (const c of row.commands ?? []) {
      if (steps.some((s) => s.dir === c.dir && s.run.startsWith(`cargo update -p ${row.package}@${row.current_version} `))) continue;
      steps.push({ n: steps.length + 1, dir: c.dir, run: c.command, ...protocolOf(root, c.dir, c.command), fixes: [`${row.ecosystem}:${row.package}`] });
      added++;
    }
  }
  const n = block.packages.length;
  if (n === 0) return { ...plan, yanked_installed: block };
  const held = block.packages.filter((r) => r.hold_clears_at).length;
  const none = block.packages.filter((r) => r.move_to === null).length;
  const unaged = block.packages.filter((r) => r.age_not_checked).length;
  const named = block.packages.slice(0, 3).map((r) => `${r.package}@${r.current_version}${r.move_to ? ` -> ${r.move_to}` : ""}`).join(", ");
  const summary = `${n} installed version${n === 1 ? " is" : "s are"} yanked by the registry (${named}${n > 3 ? ", ..." : ""}): not advisories, planned apart in yanked_installed`;
  const why = [
    inOrder > 0 ? `${inOrder} yanked crate${inOrder === 1 ? " moves" : "s move"} by steps ordered with the rows' (their fixes name ${inOrder === 1 ? "it" : "them"}) to the release yanked_installed names` : null,
    added > 0 ? `the last ${added} step${added === 1 ? " moves a yanked crate" : "s move yanked crates"} to the release yanked_installed names` : null,
    held > 0 ? `${held} yanked version${held === 1 ? "'s" : "s'"} release to move to ${held === 1 ? "is" : "are"} inside the 3-day hold, so ${held === 1 ? "it has" : "they have"} no step until ${held === 1 ? "it clears it" : "they clear it"} (hold_clears_at)` : null,
    unaged > 0 ? `whether ${unaged} yanked version${unaged === 1 ? "'s" : "s'"} release to move to is inside the 3-day hold was NOT CHECKED (move_to_note says why), so ${unaged === 1 ? "it has" : "they have"} no step` : null,
    none > 0 ? `${none} yanked version${none === 1 ? " has" : "s have"} no release to move to named (move_to_note says why)` : null,
  ].filter(Boolean);
  return {
    ...plan,
    summary: `${plan.summary.replace(/\.$/, "")}. ${summary}.`,
    run_order: steps,
    run_order_note: [plan.run_order_note, why.length > 0 ? `Yanked: ${why.join("; ")}.` : null].filter(Boolean).join(" "),
    yanked_installed: block,
  };
}
