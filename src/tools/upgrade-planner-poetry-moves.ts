// SPDX-License-Identifier: Apache-2.0
/**
 * What a Poetry refresh moves besides the package it names. `poetry update x` re-resolves x and
 * whatever the release of x it lands on requires: a locked dependency that no longer meets the new
 * requirement moves too, to the newest release the project's Python range can install.
 *
 * jrnl v4.0.1, Python ">=3.10.0, <3.13" (audit 2026-12-11, Track C finding 4): the plan's
 * `poetry update virtualenv` landed on a virtualenv that requires filelock ">=3.24.2,<5"; the lock
 * held filelock 3.11.0, the newest filelock Python 3.10 installs is 4.1.0 (4.2 and later need Python
 * 3.11), and the step moved filelock there, adding 16 advisory ids the project did not have.
 *
 * Read here: the direct requirements of the release the refresh resolves to, one level. A locked
 * copy that meets its requirement stays (Poetry keeps it) and is not read. Three outcomes, never
 * two: nothing it moves adds an advisory (null), it does (held), or it could not be read (unknown).
 */

import type { FixPathSources } from "../live/fix-paths.js";
import { advisoryAffects, isPrereleaseVersion } from "../live/osv-ranges.js";
import { lockedVersions, parsePep508, pythonSpecAdmits } from "../live/pygo-parents.js";
import { compareVersions } from "../live/version-compare.js";
import { pythonMarkerHolds } from "./upgrade-plan-runnable.js";
import { pushTo } from "../live/push-to.js";

export interface PoetryMove {
  /** "held": the refresh adds advisories; "unknown": what it moves could not be read. */
  kind: "held" | "unknown";
  /** The reason for the row; it carries the words that take the step out of run_order. */
  text: string;
}

type Sources = Pick<FixPathSources, "pypiRequiresDist" | "releaseFacts" | "packageAdvisories">;

const NOT_CLEAN = "is NOT a clean fix: confirm a release with dependency_check before pinning it";

/** What `command` (a Poetry refresh that lands `pkg` on `release`) moves onto a release with advisories the lock does not have now. */
export async function poetryRefreshMoves(
  sources: Sources,
  lockfile: string,
  command: string,
  pkg: string,
  release: string,
  python: { spec: string | null; lowest: string | null },
): Promise<PoetryMove | null> {
  const unknown = (why: string): PoetryMove => ({
    kind: "unknown",
    text: `${pkg} ${release} ${NOT_CLEAN}. \`${command}\` resolves ${pkg} to ${release}, and whether what ${release} requires moves another locked package onto a release an advisory affects could not be checked in this call (${why}); call upgrade_planner again`,
  });
  const dist = await sources.pypiRequiresDist(pkg, release).catch(() => null);
  if (!dist) return unknown(`PyPI did not answer for what ${pkg} ${release} requires`);
  // Per dependency, every requirement the release states that can hold on the project's lowest Python.
  const byName = new Map<string, string[]>();
  for (const raw of dist) {
    const r = parsePep508(raw);
    if (!r || r.extra || r.spec === "") continue;
    const marker = raw.includes(";") ? raw.slice(raw.indexOf(";") + 1) : "";
    if (python.lowest && pythonMarkerHolds(marker, python.lowest) === false) continue;
    pushTo(byName, r.name, r.spec);
  }
  for (const [dep, specs] of byName) {
    const locked = lockedVersions(lockfile, dep);
    // A locked copy that meets the requirement stays where it is; one not in the lock at all is not judged here.
    if (locked.length === 0 || !locked.every((v) => specs.every((s) => pythonSpecAdmits(s, v) === false))) continue;
    const [facts, listed] = await Promise.all([sources.releaseFacts("PyPI", dep).catch(() => null), sources.packageAdvisories("PyPI", dep).catch(() => null)]);
    if (!facts) return unknown(`PyPI did not answer for ${dep}'s releases`);
    if (!listed) return unknown(`OSV.dev did not answer for ${dep}'s advisories`);
    const installs = (v: string) => {
      const needs = facts.requiresPython?.[v];
      return !needs || !python.lowest || pythonSpecAdmits(needs, python.lowest) !== false;
    };
    const admitted = facts.versions
      .filter((v) => !isPrereleaseVersion(v, "PyPI") && specs.every((s) => pythonSpecAdmits(s, v) === true))
      .sort((a, b) => compareVersions(b, a, "PyPI"));
    const landing = admitted.find(installs);
    if (!landing) continue;
    const idsOn = (v: string) => [...new Set(listed.filter((a) => !a.maintenance && advisoryAffects(a, v, "PyPI")).map((a) => a.id))].sort();
    const ids = idsOn(landing);
    const now = new Set(locked.flatMap(idsOn));
    const added = ids.filter((id) => !now.has(id));
    // A landing with nothing the locked copy does not already have leaves the project no worse: the step stays.
    if (added.length === 0) continue;
    const clean = [...admitted].reverse().find((v) => compareVersions(v, landing, "PyPI") > 0 && idsOn(v).length === 0) ?? null;
    const cleanNeeds = clean ? (facts.requiresPython?.[clean] ?? null) : null;
    const where = python.lowest ? `on this project's lowest supported Python (${python.lowest}, from poetry.lock) the newest ${dep} it can install is` : `the newest ${dep} it admits is`;
    const out = clean
      ? `The first clean ${dep} it admits is ${clean}${cleanNeeds ? `, which needs Python "${cleanNeeds}"` : ""}. Two ways out: raise the project's lowest supported Python to one ${dep} ${clean} supports (it supports "${python.spec ?? "any"}" now) and call upgrade_planner again; or take the refresh knowingly (the command is \`${command}\`; it is not in run_order).`
      : `No ${dep} release it admits was found clean, on any Python. Take the refresh knowingly (the command is \`${command}\`; it is not in run_order), or wait for a fixed ${dep}.`;
    return {
      kind: "held",
      text:
        `${pkg} ${release} ${NOT_CLEAN}. \`${command}\` resolves ${pkg} to ${release}, which requires ${dep} "${specs.join('" and "')}"; the locked ${dep} ${locked.join(", ")} does not meet it, so Poetry moves ${dep} too, and ${where} ${landing}, ` +
        `which ${ids.length} ${ids.length === 1 ? "advisory affects" : "advisories affect"} (${added.length} of them not on ${dep} ${locked.join(", ")} now: ${added.slice(0, 3).join(", ")}${added.length > 3 ? ` and ${added.length - 3} more` : ""}). ${out} ` +
        `Only what ${pkg} ${release} itself requires was read: what ${dep} ${landing} requires in turn, and what else in the lock constrains ${dep}, were not.`,
    };
  }
  return null;
}
