// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, Track E finding 5 (confirmed by the lead, 2026-12-01): in a project whose lockfile holds
 * the npm package `from` (0.1.7, a dev dependency's dependency), "upgrade react-router-dom from 6 to 7" was
 * briefed as "the upgrade crosses 1 major version of from", with the next step `upgrade_impact {package:
 * from}`, and react-router-dom lost its own 6 -> 7. The dependency reader (briefing-task-scope.ts
 * detectTaskPackages) matched every installed name at every position.
 *
 * The class: an English function word that is also a package name ("from", "to", "with", "in", "on", "as",
 * "is", "not" ...) is not read as a package from its place in a sentence. It is one when the task says so:
 * in backticks or quotes, "the from package", a version written on it (`from@0.1.7`), a package manager
 * command, a manifest entry.
 *
 * TABLE: written before the fix. `misread` lists the words that must not be read as a package; `named`
 * the ones that must be.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearNpmDownloadsMemo } from "../live/npm-downloads.js";
import { detectTaskPackages } from "../tools/briefing-task-scope.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import type { FourDADatabase } from "../db.js";
import { dep, installFetchStub, memoryDb, stubIntel, type Stub } from "./helpers/briefing-stub.js";

/** A project with ordinary dependencies and, deep in its tree, packages named like function words. */
const DEPS = [
  dep("react-router-dom", "6.30.6"),
  dep("express", "4.21.2"),
  dep("lodash", "4.17.20"),
  dep("zod", "3.25.76"),
  dep("vitest", "3.2.7"),
  dep("react", "18.2.0"),
  dep("react-dom", "18.2.0"),
  dep("moment", "2.30.1"),
  dep("axios", "1.6.0"),
  dep("from", "0.1.7", "npm", false),
  dep("not", "0.1.0", "npm", false),
  dep("with", "7.0.2", "npm", false),
  dep("is", "3.3.0", "npm", false),
  dep("to", "0.2.0", "npm", false),
  dep("in", "0.0.1", "npm", false),
  dep("on", "1.0.0", "npm", false),
  dep("as", "0.4.1", "npm", false),
  dep("for", "0.0.3", "npm", false),
  dep("by", "0.0.1", "npm", false),
];

export const TABLE: ReadonlyArray<{ task: string; misread?: string[]; named?: string[] }> = [
  // Upgrade phrasings: the function word is English.
  { task: "upgrade react-router-dom from 6 to 7", misread: ["from", "to"], named: ["react-router-dom"] },
  { task: "upgrade express from 4 to 5", misread: ["from", "to"], named: ["express"] },
  { task: "bump lodash from 4.17.20 to 4.17.21", misread: ["from", "to"], named: ["lodash"] },
  { task: "migrate from express 4 to express 5", misread: ["from", "to"], named: ["express"] },
  { task: "move from moment to dayjs", misread: ["from", "to"], named: ["moment"] },
  { task: "upgrade zod to v4", misread: ["to"], named: ["zod"] },
  { task: "update react-router-dom to 7.1.0 in the client", misread: ["to", "in"], named: ["react-router-dom"] },
  { task: "pin express to 4.21.2 with a lockfile refresh", misread: ["to", "with"], named: ["express"] },
  { task: "upgrade express and check that the router is not broken", misread: ["is", "not"], named: ["express"] },
  { task: "upgrade vitest from 3 to 4 as part of the test refresh", misread: ["from", "to", "as"], named: ["vitest"] },
  { task: "replace moment with dayjs", misread: ["with"], named: ["moment"] },
  { task: "bump axios on the server from 1.6 to 1.7", misread: ["on", "from", "to"], named: ["axios"] },
  { task: "is it safe to upgrade express to 5?", misread: ["is", "to"], named: ["express"] },
  { task: "upgrade express, not koa", misread: ["not"], named: ["express"] },
  { task: "upgrade lodash for the security fix", misread: ["for"], named: ["lodash"] },
  { task: "from now on use the lockfile to install packages", misread: ["from", "on", "to"] },
  { task: "switch from jest to vitest", misread: ["from", "to"], named: ["vitest"] },
  { task: "update react from 18 to 19 and react-dom with it", misread: ["from", "to", "with"], named: ["react", "react-dom"] },
  { task: "upgrade express to the newest release, which is 5.2.1", misread: ["to", "is"], named: ["express"] },
  { task: "Upgrade Express from v4 to v5.", misread: ["from", "to"], named: ["express"] },
  { task: "upgrade react-router-dom from 6.30 to 7.18 by following the migration guide", misread: ["from", "to", "by"], named: ["react-router-dom"] },
  { task: "upgrade zod from 3 to 4, in that order: types first", misread: ["from", "to", "in"], named: ["zod"] },
  // True mentions: the task names the package.
  { task: "add the `from` package", named: ["from"] },
  { task: "upgrade `from` to 0.1.8", named: ["from"], misread: ["to"] },
  { task: "npm install from@0.1.7", named: ["from"] },
  { task: "bump from@0.1.7 to 0.1.8", named: ["from"], misread: ["to"] },
  { task: "upgrade the from package to 0.1.8", named: ["from"], misread: ["to"] },
  { task: "pnpm add not", named: ["not"] },
  { task: "remove the `not` dependency", named: ["not"] },
  { task: "update `with` to 7.0.3", named: ["with"], misread: ["to"] },
  { task: "npm i with@7.0.2", named: ["with"] },
  { task: "upgrade the is package from 3.2.0 to 3.3.0", named: ["is"], misread: ["from", "to"] },
  { task: "upgrade 'from' to the latest release", named: ["from"], misread: ["to"] },
  { task: "upgrade express and the \"to\" package", named: ["express", "to"] },
];

/** Every package name the briefing read from the task, wherever it lists one. */
function namesRead(result: Record<string, unknown>): Set<string> {
  const out = new Set<string>();
  const take = (rows: unknown) => {
    for (const r of Array.isArray(rows) ? rows : []) {
      if (r && typeof r === "object") {
        const row = r as Record<string, unknown>;
        for (const k of ["package", "name"]) if (typeof row[k] === "string") out.add((row[k] as string).toLowerCase());
      }
    }
  };
  take(result.task_dependencies);
  take(result.task_packages);
  take(result.requested_versions);
  // A reason or next step naming a package ("the upgrade crosses 1 major version of from").
  const delegation = JSON.stringify(result.delegation_assessment ?? "");
  for (const m of delegation.matchAll(/major versions? of ([\w@/.-]+)/g)) out.add(m[1].toLowerCase());
  for (const m of delegation.matchAll(/\\"package\\":\\"([^"\\]+)\\"/g)) out.add(m[1].toLowerCase());
  return out;
}

describe("a1201: the dependency reader does not read a function word as a package by position", () => {
  it.each(TABLE.map((row) => [row.task, row] as const))("%s", (_task, row) => {
    const read = new Set(detectTaskPackages(row.task, [], DEPS, 50).map((p) => p.name.toLowerCase()));
    for (const w of row.misread ?? []) expect(read.has(w), `${w} read as a package`).toBe(false);
  });

  it("keeps the versions of the package the clause names (react-router-dom 6 -> 7)", () => {
    const [rr] = detectTaskPackages("upgrade react-router-dom from 6 to 7", [], DEPS, 50);
    expect(rr).toMatchObject({ name: "react-router-dom", requested_from: "6", requested_to: "7" });
  });
});

describe("a1201: the whole briefing, over a project that has these packages", () => {
  let stub: Stub;
  let db: FourDADatabase;
  let priorOffline: string | undefined;
  beforeEach(() => {
    priorOffline = process.env.FOURDA_OFFLINE;
    delete process.env.FOURDA_OFFLINE;
    clearNpmDownloadsMemo();
    db = memoryDb();
    stub = {
      asked: [],
      npm: Object.fromEntries(DEPS.map((d) => [d.name, { latest: d.version!, versions: [d.version!] }])),
      osv: [],
    };
    installFetchStub(stub);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    db.close();
    if (priorOffline === undefined) delete process.env.FOURDA_OFFLINE;
    else process.env.FOURDA_OFFLINE = priorOffline;
  });

  it.each(TABLE.map((row) => [row.task, row] as const))("%s", async (_task, row) => {
    const result = (await executeWhatShouldIKnow(db, { task: row.task }, stubIntel(DEPS))) as unknown as Record<string, unknown>;
    const read = namesRead(result);
    for (const w of row.misread ?? []) expect(read.has(w), `${w} read as a package: ${[...read].join(", ")}`).toBe(false);
    for (const w of row.named ?? []) expect(read.has(w), `${w} not read: ${[...read].join(", ")}`).toBe(true);
  });

  it("the react-router-dom upgrade crosses a major of react-router-dom, never of from", async () => {
    const result = (await executeWhatShouldIKnow(db, { task: "upgrade react-router-dom from 6 to 7" }, stubIntel(DEPS))) as unknown as Record<string, unknown>;
    const rows = result.task_dependencies as Array<{ package: string; requested: { from: string | null; to: string | null }; majors_crossed: number | null }>;
    expect(rows.map((r) => r.package)).toEqual(["react-router-dom"]);
    expect(rows[0]).toMatchObject({ requested: { from: "6", to: "7" }, majors_crossed: 1 });
    expect(JSON.stringify(result)).not.toMatch(/major versions? of from\b/);
  });
});
