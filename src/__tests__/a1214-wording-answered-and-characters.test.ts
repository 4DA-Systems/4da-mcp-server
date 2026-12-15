// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R11 and R12: two sentences that said something else than what happened.
 *
 * R11. A registry that answered with another package's document was said to be unreachable:
 *   "Registry could not be reached (npm registry answered with a document for another package)".
 *   It was reached. The reason now says so, and points at what serves the name (a mirror or proxy),
 *   not at the network. A registry that did not answer is still "could not be reached".
 *
 * R12. Limits said in "characters" counted UTF-16 units: a rationale of 3,000 emoji was refused as
 *   "6,000 characters long" under a limit of 4,000. A character is a Unicode code point now, in the
 *   check, in the count an answer states and where a stored row is cut.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import Database from "./helpers/sqlite-database.js";
import { FourDADatabase } from "../db.js";
import { answeredAboutAnother } from "../live/document-name.js";
import { LiveIntelligence } from "../live/index.js";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { characterCount, lengthProblem, longerThan } from "../tool-args.js";
import { executeAgentMemory } from "../tools/agent-memory.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { executeDependencyCheck } from "../tools/dependency-check.js";
import { RowCuts } from "../tools/memory-input-bounds.js";
import { emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";

const noDb = null as unknown as FourDADatabase;
const NOW = new Date("2026-12-14T00:00:00Z");
const daysAgo = (n: number) => new Date(NOW.getTime() - n * 86_400_000).toISOString();
const check = async (items: unknown[]) => executeDependencyCheck(noDb, { items } as never, new LiveIntelligence(new Database(":memory:")), { now: NOW });

describe("R11: a registry that answered about another package was reached", () => {
  let net: Net;
  let restore: () => void;
  beforeAll(() => {
    restore = onlineForTests();
  });
  afterAll(() => restore());
  beforeEach(() => {
    clearNpmDownloadsMemo();
    net = emptyNet();
    stubNet(net);
  });
  afterEach(() => vi.unstubAllGlobals());

  /** A request whose URL holds `from` is answered as the same request for `to`. */
  function answerAs(swaps: Array<[string, string]>): void {
    const routed = globalThis.fetch;
    vi.stubGlobal("fetch", (input: string | URL, init?: RequestInit) => {
      let url = String(input);
      for (const [from, to] of swaps) url = url.replace(from, to);
      return routed(url, init);
    });
  }

  // crates.io puts how Cargo reads a bare version first.
  const SAYS_REACHED = /NOT CHECKED: the registry was reached, but its answer was not about fixture[-_]wanted \(/;

  it("npm: the reason says it was reached and what it answered, never 'could not be reached'", async () => {
    net.npm["fixture-wanted"] = npmDoc("fixture-other", { "0.1.0": { at: daysAgo(900) }, "3.0.1": { at: daysAgo(800) } });
    const out = await check([{ ecosystem: "npm", package: "fixture-wanted", to: "1.2.0" }]);
    const [r] = out.results;
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toBe(
      "NOT CHECKED: the registry was reached, but its answer was not about fixture-wanted (npm registry answered with a document for another package), so nothing about 1.2.0 was verified; this is not a clean result. If a mirror or proxy stands between this server and the registry, look at what it serves for this name.",
    );
    expect(r.reason).not.toMatch(/could not be reached/);
    expect(out.summary).toMatch(/^NOT CHECKED/);
  });

  it("PyPI and crates.io: the same sentence", async () => {
    const files = (days: number) => [{ upload_time_iso_8601: daysAgo(days) }];
    net.pypi["fixture-wanted"] = { releases: { "2.1.0": files(400) }, requires: { "2.1.0": [] } };
    net.pypi["fixture-other"] = { releases: { "0.1.0": files(900) }, requires: { "0.1.0": [] } };
    const crate = (name: string, versions: string[]) => ({
      versions: versions.map((num, i) => ({ crate: name, num, created_at: daysAgo(900 - i * 100) })),
      sparse: versions.map((vers) => ({ name, vers, deps: [], cksum: "0".repeat(64), features: {}, yanked: false })),
    });
    net.crates["fixture_wanted"] = crate("fixture_wanted", ["1.0.0", "1.1.0"]);
    net.crates["fixture_other"] = crate("fixture_other", ["0.3.0"]);
    answerAs([["/pypi/fixture-wanted/", "/pypi/fixture-other/"], ["/crates/fixture_wanted", "/crates/fixture_other"], ["/fi/xt/fixture_wanted", "/fi/xt/fixture_other"]]);
    const out = await check([
      { ecosystem: "PyPI", package: "fixture-wanted", to: "2.1.0" },
      { ecosystem: "crates.io", package: "fixture_wanted", to: "1.1.0" },
    ]);
    for (const r of out.results) {
      expect(r.verdict).toBe("unknown");
      expect(r.reason).toMatch(SAYS_REACHED);
      expect(r.reason).toMatch(/answered with a document for another package/);
      expect(r.reason).not.toMatch(/could not be reached/);
    }
  });

  it("a registry that did not answer is still 'could not be reached'", async () => {
    const routed = globalThis.fetch;
    vi.stubGlobal("fetch", (input: string | URL, init?: RequestInit) => (String(input).includes("fixture-down") ? Promise.reject(new TypeError("fetch failed")) : routed(input, init)));
    const [r] = (await check([{ ecosystem: "npm", package: "fixture-down", to: "1.2.0" }])).results;
    expect(r.verdict).toBe("unknown");
    expect(r.reason).toMatch(/^Registry could not be reached \(/);
    expect(r.reason).not.toMatch(/was reached/);
  });

  it("answeredAboutAnother reads the three details that mean it, and no other", () => {
    for (const detail of ["npm registry answered with a document for another package", "answered with a document for another package", "Go module proxy answered with the go.mod of another module (example.com/other)", "api.npmjs.org answered with the downloads of another package"]) expect(answeredAboutAnother(detail), detail).toBe(true);
    for (const detail of ["fetch failed", "HTTP 503", "timed out after 10000 ms", "npm registry answered 404", ""]) expect(answeredAboutAnother(detail), detail).toBe(false);
  });
});

describe("R12: a limit in characters counts characters", () => {
  let db: FourDADatabase;
  let scratch: string;
  beforeEach(() => {
    scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-characters-"));
    db = new FourDADatabase(path.join(scratch, "standalone.db"));
  });
  afterEach(() => {
    db.close();
    try {
      fs.rmSync(scratch, { recursive: true, force: true });
    } catch {
      // Windows: left for the OS temp cleaner.
    }
  });
  // Tool answers are read as plain JSON.
  const dm = async (params: Record<string, unknown>) => (await executeDecisionMemory(db, params as never)) as any;
  const am = async (params: Record<string, unknown>) => (await executeAgentMemory(db, params as never)) as any;
  const EMOJI = "\u{1F600}";
  const base = { action: "record", decision_type: "tech_choice", subject: "Cache", decision: "Use Redis" };

  it("characterCount: code points, a lone surrogate is one", () => {
    expect(characterCount("")).toBe(0);
    expect(characterCount("abc")).toBe(3);
    expect(characterCount(EMOJI.repeat(3))).toBe(3);
    expect(characterCount(`a${EMOJI}b`)).toBe(3);
    expect(characterCount("\u{20BB7}\u00e9")).toBe(2);
    expect(characterCount("\ud83d")).toBe(1);
    expect(characterCount("\ude00\ud83d")).toBe(2);
    expect(characterCount(`${EMOJI}\ud83d`)).toBe(2);
    // Two lone high surrogates are two characters: only a high one followed by a low one is a pair.
    expect(characterCount("\ud83d\ud83d")).toBe(2);
    expect(characterCount("\ud83d\ud83dab")).toBe(4);
    expect(characterCount("\ud83d\ud83d")).toBe([..."\ud83d\ud83d"].length);
    expect(longerThan(EMOJI.repeat(4000), 4000)).toBe(false);
    expect(longerThan(EMOJI.repeat(4001), 4000)).toBe(true);
    expect(longerThan("z".repeat(4001), 4000)).toBe(true);
    expect(longerThan("z".repeat(4000), 4000)).toBe(false);
  });

  it("a rationale of 3,000 emoji is stored (it was refused as '6,000 characters long')", async () => {
    const r = await dm({ ...base, rationale: EMOJI.repeat(3000) });
    expect(r.error).toBeUndefined();
    const listed = await dm({ action: "list" });
    expect(listed.decisions).toHaveLength(1);
    expect(listed.decisions[0].rationale).toBe(EMOJI.repeat(3000));
    expect(listed.decisions[0].cut_fields).toBeUndefined();
  });

  it("exactly at each limit in emoji is stored; one more is refused with the count a reader would give", async () => {
    expect((await dm({ ...base, subject: EMOJI.repeat(300), decision: EMOJI.repeat(4000), rationale: EMOJI.repeat(4000), alternatives_rejected: [EMOJI.repeat(300)], context_tags: [EMOJI.repeat(100)] })).error).toBeUndefined();
    expect((await dm({ ...base, rationale: EMOJI.repeat(4001) })).error).toBe('"rationale" is 4,001 characters long; the limit is 4,000. Nothing was stored.');
    expect((await dm({ ...base, subject: EMOJI.repeat(301) })).error).toBe('"subject" is 301 characters long; the limit is 300. Nothing was stored.');
    expect((await dm({ ...base, alternatives_rejected: ["ok", EMOJI.repeat(301)] })).error).toBe('"alternatives_rejected" entry 1 is 301 characters long; the limit is 300. Nothing was stored.');
    expect((await dm({ ...base, context_tags: [EMOJI.repeat(101)] })).error).toBe('"context_tags" entry 0 is 101 characters long; the limit is 100. Nothing was stored.');
    expect((await dm({ ...base, decision: EMOJI.repeat(100_000) })).error).toBe('"decision" is 100,000 characters long; the limit is 4,000. Nothing was stored.');
    expect((await am({ action: "store", subject: EMOJI.repeat(301), content: "c" })).error).toBe('"subject" is 301 characters long; the limit is 300. Nothing was stored.');
    expect((await dm({ action: "list" })).decisions).toHaveLength(1);
  });

  it("plain text is counted as before", async () => {
    expect((await dm({ ...base, rationale: "w".repeat(4001) })).error).toBe('"rationale" is 4,001 characters long; the limit is 4,000. Nothing was stored.');
    expect((await dm({ ...base, rationale: "w".repeat(4000) })).error).toBeUndefined();
  });

  it("a stored row is cut at characters, and the count said is of characters", () => {
    const cuts = new RowCuts();
    const shown = cuts.text("decision", EMOJI.repeat(5000), 4000) as string;
    expect(shown).toBe(`${EMOJI.repeat(4000)} [cut]`);
    expect(cuts.text("rationale", EMOJI.repeat(4000), 4000)).toBe(EMOJI.repeat(4000));
    expect(cuts.text("subject", `ab${EMOJI}cd`, 3)).toBe(`ab${EMOJI} [cut]`);
    expect(cuts.list("tags", [EMOJI.repeat(100), EMOJI.repeat(150)], 100)).toEqual([EMOJI.repeat(100), `${EMOJI.repeat(100)} [cut]`]);
    expect(cuts.fields).toEqual(["decision: 5,000 characters stored, the first 4,000 shown", "subject: 5 characters stored, the first 3 shown", "tags: an entry of 150 characters, the first 100 shown"]);
  });

  it("an argument's limit: 256 emoji are a version of 256 characters, 257 are refused as 257", () => {
    expect(lengthProblem("dependency_check: items[0].to", "to", EMOJI.repeat(256))).toBeNull();
    expect(lengthProblem("dependency_check: items[0].to", "to", EMOJI.repeat(257))).toBe("dependency_check: items[0].to is 257 characters long; the limit is 256. Nothing of it was read or sent; shorten it and call again.");
    expect(lengthProblem("dependency_check: items[0].to", "to", "9".repeat(257))).toBe("dependency_check: items[0].to is 257 characters long; the limit is 256. Nothing of it was read or sent; shorten it and call again.");
  });
});
