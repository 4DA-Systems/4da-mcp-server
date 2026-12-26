// SPDX-License-Identifier: Apache-2.0
/**
 * Installed versions the registry has yanked (fix round a1201, N1).
 *
 * A yank has no OSV record, so an advisory-only scan cannot see it: the 4DA app's Cargo.lock held
 * pin-project-lite 0.2.17, which crates.io yanked on 2026-12-02 (0.2.7 to 0.2.18, a soundness fix
 * in 0.2.19), its CI failed on `cargo deny` ("detected yanked crate"), and vulnerability_scan and
 * upgrade_planner said nothing about it while dependency_check on 0.2.17 answered avoid.
 *
 * What is read, and what is not:
 * - crates.io: the sparse index entry (index.crates.io) carries every release's `yanked` flag. It is
 *   the record the fix paths read already (fix-paths.ts cratesSparse), one request per crate NAME,
 *   cached six hours.
 * - PyPI: the project document (pypi.org/pypi/<name>/json, the name only), a release yanked when
 *   every file is (PEP 592), with the yank reason. The same record the fix paths read.
 * - npm and Go are not checked here. npm has no yank: an unpublished release cannot be installed,
 *   and its equivalent, a deprecation, is often a notice about a whole line (dependency_check and
 *   upgrade_planner read it per package). Go retractions live in a module's newest go.mod, which the
 *   scan does not read for every installed module (dependency_check does, per module).
 *
 * The cost is bounded: every name is answered from the cache first; at most MAX_UNCACHED_READS names
 * per call are asked of the registry, within a time budget, the reads that do not finish keep running
 * and fill the cache, and the answer says how many installed versions were checked and how many not.
 */

import type { FixPathSources } from "./fix-paths.js";
import type { OsvEcosystem, ResolvedDependency } from "./types.js";
import { compareVersions } from "./version-compare.js";
import { yieldIfDue } from "./yield-point.js";

/** The ecosystems whose yanks are read. */
export const YANK_ECOSYSTEMS: readonly OsvEcosystem[] = ["crates.io", "PyPI"];
/**
 * Names asked of the registry per call when their record is not cached, per ecosystem; the rest wait
 * for a later call. crates.io: a sparse-index entry, the read `cargo update` makes for every crate of a
 * lockfile, small and served by a CDN, so a whole Cargo.lock fits. PyPI: the project document, which
 * for a large project runs to megabytes, so fewer.
 */
export const MAX_UNCACHED_READS: Readonly<Record<string, number>> = { "crates.io": 1000, PyPI: 120 };
/** Registry reads in flight at once, per ecosystem. */
const CONCURRENCY: Readonly<Record<string, number>> = { "crates.io": 24, PyPI: 6 };

export interface YankedCopy {
  ecosystem: OsvEcosystem;
  name: string;
  version: string;
  /** The registry's yank reason, quoted and capped (third-party text), when it gave one. */
  quote: string | null;
  sourceDirs: string[];
  isDirect: boolean | null;
  isDev: boolean;
}

export interface YankCheck {
  /** Installed versions of crates.io and PyPI packages, and how many of them were checked. */
  installed: number;
  checked: number;
  yanked: YankedCopy[];
  /** Installed versions of other ecosystems, never checked for withdrawal here (see the module notes). */
  notRead: Partial<Record<OsvEcosystem, number>>;
}

/** Whether `version` is one of `withdrawn` in this ecosystem's terms (PEP 440 spellings differ: 2.0 is 2.0.0). */
function among(ecosystem: OsvEcosystem, version: string, withdrawn: string[]): string | null {
  if (withdrawn.includes(version)) return version;
  if (ecosystem !== "PyPI") return null;
  return withdrawn.find((w) => compareVersions(w, version, "PyPI") === 0) ?? null;
}

/**
 * The installed copies the registry yanked, checked within `budgetMs`. `deps` are the copies the
 * scan holds (private ones are never among them, so no private name is asked about).
 */
export async function checkInstalledYanks(deps: ResolvedDependency[], sources: FixPathSources | null, budgetMs: number): Promise<YankCheck> {
  const notRead: Partial<Record<OsvEcosystem, number>> = {};
  const copies = new Map<string, ResolvedDependency & { version: string }>();
  for (const d of deps) {
    if (!d.version) continue;
    if (!YANK_ECOSYSTEMS.includes(d.ecosystem)) {
      notRead[d.ecosystem] = (notRead[d.ecosystem] ?? 0) + 1;
      continue;
    }
    const key = `${d.ecosystem}\0${d.name}\0${d.version}`;
    if (!copies.has(key)) copies.set(key, d as ResolvedDependency & { version: string });
  }
  const installed = copies.size;
  if (!sources || installed === 0) return { installed, checked: 0, yanked: [], notRead };
  const names = new Map<string, { ecosystem: OsvEcosystem; name: string }>();
  for (const d of copies.values()) names.set(`${d.ecosystem}\0${d.name}`, { ecosystem: d.ecosystem, name: d.name });
  const facts = new Map<string, { withdrawn: string[]; withdrawnQuote: Record<string, string> }>();
  const uncached: Array<{ key: string; ecosystem: OsvEcosystem; name: string }> = [];
  for (const [key, n] of names) {
    const turn = yieldIfDue();
    if (turn) await turn;
    const hit = typeof sources.cachedWithdrawals === "function" ? sources.cachedWithdrawals(n.ecosystem, n.name) : undefined;
    if (hit) facts.set(key, hit);
    else uncached.push({ key, ...n });
  }
  // Direct dependencies first: a yank there is the one the project's own manifest names.
  const direct = new Set([...copies.values()].filter((d) => d.isDirect === true).map((d) => `${d.ecosystem}\0${d.name}`));
  uncached.sort((a, b) => Number(direct.has(b.key)) - Number(direct.has(a.key)) || a.key.localeCompare(b.key));
  const deadline = Date.now() + Math.max(0, budgetMs);
  /** One read: crates.io keeps only the yanked list (FixPathSources.crateYanks), PyPI the project's facts. */
  const readOne = async (n: { ecosystem: OsvEcosystem; name: string }) => {
    if (n.ecosystem === "crates.io" && typeof sources.crateYanks === "function") {
      const yanks = await sources.crateYanks(n.name);
      return yanks ? { withdrawn: yanks, withdrawnQuote: {} } : null;
    }
    const got = await sources.releaseFacts(n.ecosystem, n.name);
    return got && Array.isArray(got.withdrawn) ? { withdrawn: got.withdrawn, withdrawnQuote: got.withdrawnQuote ?? {} } : null;
  };
  await Promise.all(
    YANK_ECOSYSTEMS.map(async (ecosystem) => {
      const asked = uncached.filter((n) => n.ecosystem === ecosystem).slice(0, MAX_UNCACHED_READS[ecosystem] ?? 0);
      let next = 0;
      const worker = async () => {
        while (next < asked.length && Date.now() < deadline) {
          const n = asked[next++];
          // A read still running at the deadline keeps running and fills the cache for the next call.
          const read = Promise.resolve()
            .then(() => readOne(n))
            .catch(() => null);
          let timer: ReturnType<typeof setTimeout> | undefined;
          const late = new Promise<null>((r) => {
            timer = setTimeout(() => r(null), Math.max(0, deadline - Date.now()));
            timer.unref?.();
          });
          const got = await Promise.race([read, late]);
          clearTimeout(timer);
          if (got) facts.set(n.key, got);
        }
      };
      await Promise.all(Array.from({ length: Math.min(CONCURRENCY[ecosystem] ?? 4, asked.length) }, worker));
    }),
  );
  let checked = 0;
  const yanked: YankedCopy[] = [];
  for (const d of copies.values()) {
    const f = facts.get(`${d.ecosystem}\0${d.name}`);
    if (!f) continue;
    checked++;
    const hit = among(d.ecosystem, d.version, f.withdrawn);
    if (!hit) continue;
    yanked.push({ ecosystem: d.ecosystem, name: d.name, version: d.version, quote: f.withdrawnQuote[hit] ?? null, sourceDirs: [...(d.sourceDirs ?? [])], isDirect: d.isDirect ?? null, isDev: Boolean(d.isDev) });
  }
  yanked.sort((a, b) => Number(b.isDirect === true) - Number(a.isDirect === true) || a.ecosystem.localeCompare(b.ecosystem) || a.name.localeCompare(b.name));
  return { installed, checked, yanked, notRead };
}
