// SPDX-License-Identifier: Apache-2.0
/**
 * ecosystem_pulse tool
 *
 * Surfaces live ecosystem news relevant to the user's tech stack, searched on
 * Hacker News (Algolia API) when the tool is called, never at start-up.
 */

import type { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { scanCurrentProject } from "../project-scanner.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { COMMON_WORDS } from "./briefing-task-scope.js";
import { isWithin, normalizeProjectPath, systemDirectoryProblem } from "./project-scope.js";
import { HEADLINE_MAX, quoteThirdParty } from "../untrusted-text.js";
import { isOfflineMode } from "../env-flags.js";
import { projectExists } from "../project-fs.js";

export interface EcosystemPulseParams {
  min_points?: number;
  limit?: number;
}

interface EcosystemPulseResult {
  headlines: Array<{
    title: string;
    url: string | null;
    points: number;
    comments: number;
    published: string;
    relevance_score: number;
    relevance_reason: string;
    hn_discussion: string;
  }>;
  total: number;
  source: string;
  note: string;
}

export const ecosystemPulseTool = {
  name: "ecosystem_pulse",
  description:
    "Live ecosystem news relevant to your tech stack. Surfaces trending Hacker News discussions filtered by your detected technologies. Updated on server startup.",
  inputSchema: {
    type: "object" as const,
    properties: {
      min_points: {
        type: "number",
        description: "Minimum HN points to include. Default: 0",
      },
      limit: {
        type: "number",
        description: "Maximum headlines to return. Default: 15",
      },
    },
  },
};

/** Languages: matching a headline on one is matching the whole language's news. */
const LANGUAGES = new Set(["rust", "javascript", "typescript", "python", "go", "golang", "java", "kotlin", "ruby", "php", "c", "c++", "c#", "swift", "dart", "npm"]);
const MAX_TERMS = 8;

/**
 * The terms HN headlines are searched and matched on: the frameworks the
 * project uses and its direct dependencies, read from the project on disk (the
 * live layer's inventory, as every dependency tool reads it), names specific
 * enough that a headline naming one is about something this project runs.
 * Language names are the fallback only: matched on "rust", the pulse was "What
 * Zig felt like, coming from Rust" and an Emacs fork (live 2026-10-01). Package
 * names that are everyday words are left out (they match unrelated titles).
 *
 * Only the CURRENT project's (`live.getProjectRoot()`). A term is never sent when the current
 * rules call it private in any ecosystem, or when another project the database knows installs it
 * from a private source (the database's rows are read for that check only, never as the
 * inventory). No project known: no terms. No database: the same terms, without that check of
 * other projects, which the server then knows nothing of.
 */
export function deriveTechStackForHeadlines(db: FourDADatabase | null, live: PulseScope | null = null): string[] {
  const root = live?.getProjectRoot?.() ?? null;
  if (!root) return [];
  const terms: string[] = [];
  const add = (term: string | null | undefined) => {
    const t = (term ?? "").toLowerCase().trim();
    if (t.length >= 3 && !LANGUAGES.has(t) && !COMMON_WORDS.has(t) && !terms.includes(t) && !t.includes("/")) terms.push(t);
  };
  // The project's direct dependencies, runtime ones before dev-only ones, each in name order.
  const direct = (live?.getResolvedDeps?.() ?? []).filter((d) => d.isDirect);
  const ownNames = [...new Set([...direct].sort((a, b) => Number(Boolean(a.isDev)) - Number(Boolean(b.isDev)) || a.name.localeCompare(b.name)).map((d) => d.name.toLowerCase()))];
  // Frameworks: the ones this project's own manifests name, ranked by the database's confidence when it has one.
  const scan = safeScan(root);
  const ownFrameworks = new Set((scan?.frameworks ?? []).map((f) => f.toLowerCase()));
  const ownNameSet = new Set(ownNames);
  try {
    for (const row of (db?.getRawDb()
      .prepare("SELECT name FROM detected_tech WHERE category IN ('framework', 'library') ORDER BY confidence DESC LIMIT 50")
      .all() ?? []) as Array<{ name: string }>) {
      const name = (row.name ?? "").toLowerCase();
      if (ownFrameworks.has(name) || ownNameSet.has(name)) add(name);
    }
  } catch {
    // detected_tech may not exist on exotic DBs.
  }
  for (const f of ownFrameworks) add(f);
  for (const name of ownNames) add(name);
  // Then the project's languages, as language-level news (labelled so by the
  // fetcher): HN titles rarely name a library in a two-week window, and an
  // asked-for ecosystem pulse should still say what moved in the language.
  const languages: string[] = [];
  for (const term of (scan?.languages ?? []).map((l) => l.toLowerCase())) {
    if (term && PULSE_LANGUAGES.has(term) && !languages.includes(term)) languages.push(term);
  }
  const elsewhere = new PrivateElsewhere(db ? dependencyRows(db) : [], root);
  const specific: string[] = [];
  for (const t of terms) {
    if (specific.length >= MAX_TERMS - 2) break;
    if (!privateNow(live, t) && !elsewhere.reason(t)) specific.push(t);
  }
  return [...specific, ...languages.slice(0, MAX_TERMS - specific.length)];
}

/** What the pulse needs from the live layer: the project it is for, and its private-name rules. */
export type PulseScope = Partial<Pick<LiveIntelligence, "getProjectRoot" | "getResolvedDeps" | "privateReason">>;

type DependencyRow = { package_name: string; project_path: string | null };

/** Every stored dependency row's name and project (any project), for the private-elsewhere check; none when the table is missing. */
function dependencyRows(db: FourDADatabase): DependencyRow[] {
  try {
    return db.getRawDb().prepare("SELECT package_name, project_path FROM project_dependencies").all() as DependencyRow[];
  } catch {
    return [];
  }
}

/** The project scan of `root` (its own manifests), or null when it cannot be read. */
function safeScan(root: string): ReturnType<typeof scanCurrentProject> | null {
  try {
    return scanCurrentProject(root);
  } catch {
    return null;
  }
}

const RULE_ECOSYSTEMS = ["npm", "crates.io", "PyPI", "Go", "RubyGems", "Packagist"];

/** Whether the current project's rules call `term` private, in any ecosystem and any spelling. */
function privateNow(live: PulseScope | null, term: string): boolean {
  const reason = live?.privateReason?.bind(live);
  return reason ? RULE_ECOSYSTEMS.some((eco) => Boolean(reason(eco, term))) : false;
}

/** How many other projects' directories one pulse reads for their private names. */
const MAX_OTHER_PROJECTS = 20;

/**
 * Whether another project the database knows installs a name from a private source. The database
 * stores names, not where they came from, so that project's own files say: its lockfiles' sources
 * and its private-registry rules, read locally (nothing is sent), and only for the projects that
 * store a name this pulse would send.
 */
class PrivateElsewhere {
  private readonly layers = new Map<string, LiveIntelligence | null>();

  constructor(
    private readonly rows: DependencyRow[],
    private readonly root: string,
  ) {}

  reason(term: string): string | null {
    const dirs = new Set<string>();
    for (const r of this.rows) {
      if (r.project_path && (r.package_name ?? "").toLowerCase() === term && !isWithin(r.project_path, this.root)) dirs.add(r.project_path);
    }
    for (const dir of dirs) {
      const live = this.layerFor(dir);
      const why = live ? RULE_ECOSYSTEMS.map((eco) => live.privateReason(eco, term)).find(Boolean) : null;
      if (why) return why;
    }
    return null;
  }

  private layerFor(dir: string): LiveIntelligence | null {
    const key = normalizeProjectPath(dir);
    if (this.layers.has(key)) return this.layers.get(key) ?? null;
    let live: LiveIntelligence | null = null;
    if (this.layers.size < MAX_OTHER_PROJECTS && projectExists(dir) && !systemDirectoryProblem(dir)) {
      try {
        live = new LiveIntelligence(null);
        // Never throws: a project that cannot be read is FAILED and calls every term private (review 9, F1).
        live.readProject(dir, () => {
          const { entries, discovery } = scanProjectTree(dir);
          return { groups: treeResolutionGroups(entries), discovery };
        });
      } catch {
        live = null;
      } finally {
        // Read for its rules only, never a source the request guard consults for other requests.
        live?.dispose();
      }
    }
    this.layers.set(key, live);
    return live;
  }
}

/**
 * Languages with distinctive enough names to search HN for: not
 * "javascript"/"typescript" (they flood), not "go" (an everyday word in titles).
 */
const PULSE_LANGUAGES = new Set(["rust", "python", "zig", "kotlin", "swift", "ruby", "elixir"]);

export async function executeEcosystemPulse(
  db: FourDADatabase | null,
  params: EcosystemPulseParams,
  liveIntel: LiveIntelligence | null,
): Promise<EcosystemPulseResult> {
  if (!liveIntel) {
    return {
      headlines: [],
      total: 0,
      source: "hacker_news",
      note: "Live intelligence not available. Set FOURDA_OFFLINE=false and restart.",
    };
  }

  // The project could not be read (the layer is FAILED): which terms are private is not known, so none is searched (review 9, F1).
  const failed = liveIntel.initFailure?.() ?? null;
  if (failed) return { headlines: [], total: 0, source: "hacker_news", note: `NOT CHECKED: ${failed}. Hacker News was not searched; this says nothing about news for your stack.` };

  // Fetched when asked for, never at startup: the search terms are names from
  // the user's projects, and HN should see them only when the user asks for
  // the pulse. The cache serves warm repeat calls.
  let headlines = liveIntel.getHeadlines();
  let noStack = false;
  if (headlines.length === 0 && liveIntel.isEnabled()) {
    const techStack = deriveTechStackForHeadlines(db, liveIntel);
    if (techStack.length > 0) {
      headlines = await liveIntel.fetchHeadlines(techStack);
    } else {
      noStack = true;
    }
  }
  const minPoints = params.min_points ?? 0;
  const limit = params.limit ?? 15;

  const filtered = headlines
    .filter((h) => h.points >= minPoints)
    .slice(0, limit)
    .map((h) => ({
      title: quoteThirdParty(h.title, HEADLINE_MAX),
      url: h.url,
      points: h.points,
      comments: h.comments,
      published: h.published,
      relevance_score: h.relevanceScore,
      relevance_reason: h.relevanceReason,
      hn_discussion: `https://news.ycombinator.com/item?id=${h.id}`,
    }));

  return {
    headlines: filtered,
    total: filtered.length,
    source: "hacker_news",
    // Nothing to search for is not "no relevant headlines": nothing was searched (blind audit round 4).
    // Offline, nothing is searched either.
    note: filtered.length === 0 && headlines.length === 0 && isOfflineMode()
      ? "NOT CHECKED: live lookups are off (FOURDA_OFFLINE), so Hacker News was not searched. This says nothing about news for your stack: unset FOURDA_OFFLINE to search."
      : filtered.length === 0 && liveIntel.getHeadlineError?.()
      ? `NOT CHECKED: ${liveIntel.getHeadlineError?.()}, so no headlines were read. This says nothing about your stack: call again later.`
      : filtered.length === 0 && noStack
      ? `NOT CHECKED: no stack was detected for ${liveIntel.getProjectRoot?.() ?? "this project"} (no dependency or framework this server can search for, or every one is private), so Hacker News was not searched. This says nothing about news for your stack.`
      : filtered.length === 0
      ? "No relevant headlines found for your tech stack. Headlines are filtered by detected technologies."
      : `${filtered.length} headline${filtered.length !== 1 ? "s" : ""} relevant to your tech stack.`,
  };
}
