// SPDX-License-Identifier: Apache-2.0
/**
 * The `go get` targets of one module directory, computed together (fix round a1201, blind set: frp
 * v0.48.0). The plan put every module's smallest safe version into one `go get`, and Go refused it:
 * "golang.org/x/crypto@v0.59.0 indirectly requires golang.org/x/mod@v0.42.0, not golang.org/x/mod@v0.40.0".
 * Go resolves the named versions together by minimal version selection: the build list takes, for
 * each module, the highest version any module in the graph requires, and a version named on the
 * command line must be at least that. Picking each target on its own ignores what the others' module
 * graphs require of it.
 *
 * Here each target's module graph is read from the proxy (`/@v/<version>.mod`, through the Go release
 * reader's cache and limits): every module it requires, then what those require, keeping the highest
 * version of each, bounded. A named module that another target's graph requires higher is raised to
 * that version, and the raised one's graph is read in turn, until nothing moves. Reading past Go's own
 * graph pruning can only raise a named module higher than needed (still a fix: it is at or above its
 * target), never lower one. When the bound or the time is reached, the directory is said to be
 * unchecked, never assumed to resolve.
 */

import { compareVersions } from "../live/version-compare.js";

export type GoModReader = (module: string, version: string) => Promise<Map<string, string> | null>;

/** A named module raised to what another target's module graph requires, and which target. */
export interface GoRaise {
  version: string;
  by: string;
}

export interface GoJoint {
  /** module -> its raised version (only modules raised). */
  raised: Map<string, GoRaise>;
  /** Some go.mod was not read in time or the bound was reached: what the graph requires is not fully known. */
  incomplete: boolean;
}

/** At most this many go.mod files are read for one plan's `go get` targets, all directories together. */
export const MAX_GO_GRAPH_READS = 160;
/** How many times raised targets are read again before the answer is given as it stands. */
const MAX_ROUNDS = 4;

const higher = (a: string, b: string) => compareVersions(a, b, "Go") > 0;

/**
 * For each directory's targets (module -> version), the named modules other targets' graphs require
 * higher. `budget` counts go.mod reads across every call that shares it.
 */
export async function goJointTargets(perDir: Map<string, Map<string, string>>, read: GoModReader, budget = { left: MAX_GO_GRAPH_READS }): Promise<Map<string, GoJoint>> {
  const mods = new Map<string, Promise<Map<string, string> | null>>();
  const readOnce = (module: string, version: string) => {
    const key = `${module}@${version}`;
    let hit = mods.get(key);
    if (!hit) {
      if (budget.left <= 0) return Promise.resolve(undefined);
      budget.left--;
      hit = read(module, version).catch(() => null);
      mods.set(key, hit);
    }
    return hit;
  };
  /** The highest version of each module the graph of `module@version` requires; `complete` false when part was not read. */
  const closures = new Map<string, Promise<{ graph: Map<string, string>; complete: boolean }>>();
  const closure = (module: string, version: string) => {
    const key = `${module}@${version}`;
    let hit = closures.get(key);
    if (!hit) {
      hit = (async () => {
        const graph = new Map<string, string>();
        let complete = true;
        let level: Array<[string, string]> = [[module, version]];
        const expanded = new Set<string>();
        while (level.length > 0) {
          const next: Array<[string, string]> = [];
          const answers = await Promise.all(level.map(([m, v]) => readOnce(m, v)));
          level.forEach((_, i) => {
            const req = answers[i];
            if (req === undefined || req === null) {
              complete = false;
              return;
            }
            for (const [d, dv] of req) {
              if (d === module) continue;
              const cur = graph.get(d);
              if (cur === undefined || higher(dv, cur)) {
                graph.set(d, dv);
                const k = `${d}@${dv}`;
                if (!expanded.has(k)) {
                  expanded.add(k);
                  next.push([d, dv]);
                }
              }
            }
          });
          level = next;
        }
        return { graph, complete };
      })();
      closures.set(key, hit);
    }
    return hit;
  };

  const out = new Map<string, GoJoint>();
  for (const [dir, initial] of perDir) {
    const targets = new Map(initial);
    const raised = new Map<string, GoRaise>();
    let incomplete = false;
    for (let round = 0; round < MAX_ROUNDS; round++) {
      const graphs = await Promise.all([...targets].map(async ([m, v]) => ({ m, v, ...(await closure(m, v)) })));
      let moved = false;
      for (const [m, v] of targets) {
        let need: GoRaise | null = null;
        for (const g of graphs) {
          if (g.m === m) continue;
          if (!g.complete) incomplete = true;
          const req = g.graph.get(m);
          if (req && higher(req, need?.version ?? v)) need = { version: req, by: `${g.m}@${g.v}` };
        }
        if (need) {
          targets.set(m, need.version);
          raised.set(m, need);
          moved = true;
        }
      }
      if (!moved) break;
      if (round === MAX_ROUNDS - 1) incomplete = true;
    }
    out.set(dir, { raised, incomplete });
  }
  return out;
}
