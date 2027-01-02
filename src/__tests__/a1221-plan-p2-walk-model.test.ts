// SPDX-License-Identifier: Apache-2.0
/**
 * Kept from review 16 (2026-12-21), attack C, as the reviewer wrote it but for the size bound: an independent
 * model of the walk, by another hand than a1221-plan-unwalked.test.ts's. Review 16, attack C: the concurrent walk (introducedAdvisories over walkLookups) against MY OWN model of the
 * one-at-a-time walk, written from the description only: breadth first from the step's release; a requirement an
 * installed copy satisfies is kept and not read; any other resolves to the newest non-prerelease release it admits;
 * a resolved release an advisory affects is "found" once (first requirer in breadth-first order is `by`); at most
 * MAX releases read ("too_large" when more distinct releases than that are needed); any lookup that fails = unknown.
 * My generator adds shapes: diamonds, cycles, one package at two ranges from two parents, held copies satisfying one
 * range and not another, exact-boundary trees (MAX and MAX+1 distinct releases), names differing only in case,
 * failures that arrive after later successes, a lookup failing once then succeeding (memoised: the first answer counts).
 * No clock: answers are delayed by turns of the event loop, the deadline is an hour away.
 */
import { describe, expect, it } from "vitest";
import { advisoryRanges, type AdvisoryRanges } from "../live/osv-ranges.js";
import { introducedAdvisories, walkLookups } from "../tools/upgrade-plan-introduced.js";
import type { OsvVulnerability } from "../live/types.js";

function rng(seed: number) {
  // xorshift32, not the authors' generator
  let x = seed >>> 0 || 1;
  const next = () => {
    x ^= x << 13;
    x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5;
    x >>>= 0;
    return x / 4294967296;
  };
  const int = (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1));
  return { next, int, pick: <T>(xs: readonly T[]) => xs[int(0, xs.length - 1)], chance: (p: number) => next() < p };
}
const adv = (id: string, name: string, introduced: string, fixed: string): AdvisoryRanges =>
  advisoryRanges({ id, aliases: [], affected: [{ package: { name, ecosystem: "npm" }, ranges: [{ type: "SEMVER", events: [{ introduced }, { fixed }] }] }] } as unknown as OsvVulnerability, name, "npm")!;

interface W {
  deps: Map<string, Record<string, string>>;
  versions: Map<string, string[]>;
  advisories: Map<string, AdvisoryRanges[]>;
  fail: Set<string>;
  flaky: Set<string>; // fails on its first request only
}

// ---- my model: semver by hand (x.y.z only, plus a prerelease tag), my own range reader for the ranges the generator writes ----
type V = [number, number, number, string | null];
const parse = (v: string): V => {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/.exec(v)!;
  return [+m[1], +m[2], +m[3], m[4] ?? null];
};
const cmp = (a: string, b: string) => {
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return (x[i] as number) - (y[i] as number);
  if (x[3] === y[3]) return 0;
  if (x[3] === null) return 1;
  if (y[3] === null) return -1;
  return x[3] < y[3] ? -1 : 1;
};
/** The generator's ranges: "^M.m.p", "~M.m.p", "M.m.p" (exact), "*", ">=M.m.p", "^0.m.p" (0.x caret), "1.x". */
function admits(range: string, v: string): boolean {
  const pv = parse(v);
  if (pv[3] !== null) return false; // prereleases never picked by a range without a prerelease
  if (range === "*") return true;
  let m: RegExpExecArray | null;
  if ((m = /^(\d+)\.x$/.exec(range))) return pv[0] === +m[1];
  if ((m = /^>=(\d+\.\d+\.\d+)$/.exec(range))) return cmp(v, m[1]) >= 0;
  if ((m = /^~(\d+)\.(\d+)\.(\d+)$/.exec(range))) return pv[0] === +m[1] && pv[1] === +m[2] && pv[2] >= +m[3];
  if ((m = /^\^(\d+)\.(\d+)\.(\d+)$/.exec(range))) {
    const [M, mi, p] = [+m[1], +m[2], +m[3]];
    if (cmp(v, `${M}.${mi}.${p}`) < 0) return false;
    if (M > 0) return pv[0] === M;
    if (mi > 0) return pv[0] === 0 && pv[1] === mi;
    return pv[0] === 0 && pv[1] === 0 && pv[2] === p;
  }
  if ((m = /^(\d+\.\d+\.\d+)$/.exec(range))) return cmp(v, m[1]) === 0;
  throw new Error(`range ${range}`);
}
function affects(a: { introduced: string; fixed: string }, v: string) {
  return cmp(v, a.introduced) >= 0 && cmp(v, a.fixed) < 0;
}
type Found = { name: string; version: string; ids: string[]; by: string };
function model(w: W, raw: Map<string, Array<{ id: string; introduced: string; fixed: string }>>, held: Map<string, string[]>, pkg: string, version: string, max: number): Found[] | "unknown" | "too_large" {
  const asked = new Set<string>();
  const ask = (key: string) => {
    const first = !asked.has(key);
    asked.add(key);
    return !(w.fail.has(key) || (first && w.flaky.has(key)));
  };
  const read = new Set<string>();
  const found: Found[] = [];
  const queue: Array<[string, string]> = [[pkg, version]];
  for (let i = 0; i < queue.length; i++) {
    const key = `${queue[i][0]}@${queue[i][1]}`;
    if (read.has(key)) continue;
    if (read.size === max) return "too_large"; // one more distinct release needed than may be read
    read.add(key);
    if (!ask(`deps:${key}`) || !w.deps.has(key)) return "unknown";
    for (const [d, range] of Object.entries(w.deps.get(key)!)) {
      if ((held.get(d) ?? []).some((x) => admits(range, x))) continue;
      if (!ask(`facts:${d}`) || !w.versions.has(d)) return "unknown";
      if (!ask(`advisories:${d}`)) return "unknown";
      const pick = w.versions.get(d)!.filter((x) => admits(range, x)).sort(cmp).pop();
      if (!pick) continue;
      const ids = [...new Set((raw.get(d) ?? []).filter((a) => affects(a, pick)).map((a) => a.id))].sort();
      if (ids.length && !found.some((f) => f.name === d && f.version === pick)) found.push({ name: d, version: pick, ids, by: key });
      queue.push([d, pick]);
    }
  }
  return found;
}

function world(r: ReturnType<typeof rng>, shape: number) {
  const w: W = { deps: new Map(), versions: new Map(), advisories: new Map(), fail: new Set(), flaky: new Set() };
  const raw = new Map<string, Array<{ id: string; introduced: string; fixed: string }>>();
  const n = shape === 3 ? r.int(60, 110) : r.int(2, 30);
  const names = Array.from({ length: n }, (_, i) => (r.chance(0.1) ? `zq-N${i}` : `zq-n${i}`));
  // names differing only in case
  if (n > 3 && r.chance(0.3)) names[n - 1] = names[1].toUpperCase().replace("ZQ-", "zq-");
  const ver = () => (r.chance(0.2) ? `0.${r.int(0, 3)}.${r.int(0, 3)}` : `${r.int(1, 3)}.${r.int(0, 3)}.${r.int(0, 3)}`) + (r.chance(0.05) ? "-rc.1" : "");
  const ranges = (v: string) => {
    const [M, mi, p] = parse(v.replace(/-.*/, ""));
    return r.pick([`^${M}.${mi}.${p}`, `~${M}.${mi}.${p}`, `${M}.${mi}.${p}`, "*", `>=${M}.${mi}.${p}`, `${M}.x`, `^${M}.${mi}.0`, "^1.0.0", "^2.0.0", "^0.1.0", "^9.0.0"]);
  };
  for (const nm of names) w.versions.set(nm, [...new Set(Array.from({ length: r.int(1, 5) }, ver))]);
  for (const nm of names) {
    for (const v of w.versions.get(nm)!) {
      const deps: Record<string, string> = {};
      if (shape === 3) {
        // a wide fan near the bound: every release requires the next few by exact version (a chain of fans)
        const i = names.indexOf(nm);
        for (let k = 1; k <= r.int(1, 3); k++) if (i + k < n) deps[names[i + k]] = w.versions.get(names[i + k])!.find((x) => !x.includes("-")) ?? "*";
      } else {
        for (let k = 0, nd = r.int(0, shape === 1 ? 6 : 3); k < nd; k++) {
          const d = r.pick(names); // cycles and self-requirements happen
          deps[d] = ranges(r.pick(w.versions.get(d)!));
        }
      }
      w.deps.set(`${nm}@${v}`, deps);
      if (r.chance(shape === 2 ? 0.06 : 0.01)) w.fail.add(`deps:${nm}@${v}`);
      if (r.chance(0.03)) w.flaky.add(`deps:${nm}@${v}`);
    }
    if (r.chance(0.35)) {
      const list = Array.from({ length: r.int(1, 3) }, (_, k) => {
        const a = ver().replace(/-.*/, "");
        const b = ver().replace(/-.*/, "");
        const [lo, hi] = cmp(a, b) <= 0 ? [a, b] : [b, a];
        return { id: `GHSA-zq${names.indexOf(nm)}${k}-aaaa-bbbb`, introduced: lo === hi ? "0.0.0" : lo, fixed: hi === lo ? "9.0.0" : hi };
      });
      raw.set(nm, list);
      w.advisories.set(nm, list.map((a) => adv(a.id, nm, a.introduced === "0.0.0" ? "0" : a.introduced, a.fixed)));
    }
    if (r.chance(shape === 2 ? 0.05 : 0.01)) w.fail.add(`facts:${nm}`);
    if (r.chance(shape === 2 ? 0.05 : 0.01)) w.fail.add(`advisories:${nm}`);
    if (r.chance(0.02)) w.flaky.add(`facts:${nm}`);
  }
  // held copies: satisfy some ranges and not others
  const held = new Map<string, string[]>();
  for (const nm of names) if (r.chance(0.35)) held.set(nm, [...new Set([r.pick(w.versions.get(nm)!), ...(r.chance(0.3) ? [r.pick(w.versions.get(nm)!)] : [])])]);
  return { w, raw, held, names };
}

function lookupsOf(w: W, r: ReturnType<typeof rng>, limit: number, log: string[]) {
  const times = new Map<string, number>();
  const delay = async (_key: string) => {
    // later requests often answer first: failures may arrive after successes of later releases
    const d = r.int(0, 8);
    for (let t = 0; t < d; t++) await new Promise((res) => setImmediate(res));
  };
  const answer = async <T,>(key: string, value: T | undefined): Promise<T | null> => {
    log.push(key);
    const k = (times.get(key) ?? 0) + 1;
    times.set(key, k);
    await delay(key);
    if (w.fail.has(key) || (k === 1 && w.flaky.has(key))) {
      if (r.chance(0.5)) throw new Error(`down ${key}`);
      return null;
    }
    return value ?? null;
  };
  return walkLookups(
    {
      releaseDependencies: (n: string, v: string) => answer(`deps:${n}@${v}`, w.deps.get(`${n}@${v}`)),
      releaseFacts: async (_e: string, n: string) => {
        const vs = await answer(`facts:${n}`, w.versions.get(n));
        return vs ? ({ versions: vs } as never) : null;
      },
      packageAdvisories: (_e: string, n: string) => answer(`advisories:${n}`, w.advisories.get(n) ?? []),
    } as never,
    limit,
  );
}

describe("R16-C: the concurrent walk against my one-at-a-time model", () => {
  it("6,000 seeded trees (4 shapes), plus exact-boundary trees", async () => {
    const counts: Record<string, number> = {};
    const diverge: string[] = [];
    const boundary: string[] = [];
    let requests = 0;
    for (let seed = 1; seed <= 6_000; seed++) {
      const r = rng(seed * 2654435761);
      const shape = seed % 4;
      const { w, raw, held, names } = world(r, shape);
      const root = r.pick(names);
      const rootV = r.pick(w.versions.get(root)!);
      const max = shape === 3 ? r.pick([80, 80, 79, 81]) : r.pick([80, 80, 3, 5, 8]);
      const heldMap = new Map([...held].map(([k, v]) => [k, new Set(v)]));
      const want = model(w, raw, held, root, rootV, max);
      const log: string[] = [];
      const got = await introducedAdvisories(lookupsOf(w, r, r.int(1, 12), log), heldMap, root, rootV, Date.now() + 3_600_000, max);
      requests += log.length;
      const view = Array.isArray(got) ? got : got === "too_large" ? "too_large" : "unknown";
      const kind = Array.isArray(want) ? (want.length ? "found" : "clean") : want;
      counts[kind] = (counts[kind] ?? 0) + 1;
      if (JSON.stringify(view) !== JSON.stringify(want)) {
        const line = `seed ${seed} shape ${shape} max ${max} root ${root}@${rootV}: model ${JSON.stringify(want).slice(0, 200)} / walk ${JSON.stringify(view).slice(0, 200)}`;
        // the size limit with every needed release already read (a duplicate left in the queue) is told apart
        if (view === "too_large" && Array.isArray(want)) boundary.push(line);
        else diverge.push(line);
      }
    }
    // Hiding divergences: the walk says clean (or finds less) where the model finds an affected release.
    const hiding = diverge.filter((l) => /model \[\{/.test(l) && /walk \[\]/.test(l));
    expect(hiding, hiding.slice(0, 5).join("\n")).toEqual([]);
    expect(diverge, diverge.slice(0, 5).join("\n")).toEqual([]);
    for (const k of ["found", "clean", "unknown", "too_large"]) expect(counts[k] ?? 0, k).toBeGreaterThan(50);
    // P2 (R6): a release required twice is dropped before the size is counted, so the walk and the model agree at the bound too.
    expect(boundary, boundary.slice(0, 5).join("\n")).toEqual([]);
    expect(requests).toBeGreaterThan(0);
  }, 600_000);
});
