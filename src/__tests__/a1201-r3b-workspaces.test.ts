// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane R3B: npm workspaces, the run_order note, the NOT CHECKED lead and crosses_major.
 *
 * - lit 3.0.0 (blind set): packages/labs/cli-localize holds its own package-lock.json inside a member of
 *   the root workspace (`packages/labs/*`). The plan ran `npm update braces` there with
 *   `changes: ["packages/labs/cli-localize/package-lock.json"]`; npm found the workspace root and acted on
 *   the root lockfile ("up to date"), and every row of that lockfile stayed. Measured (fix/r3b/measure, npm
 *   10.9.9 and 11.21.3; fixture rows "wsm" and "lit"): with `--workspaces=false` the command moves the
 *   member's own lockfile.
 * - lit: `npm update table` moved ajv 7 -> 8 and `npm update tachometer` jsonwebtoken 8 -> 9, and neither
 *   step said it crosses a major: only the package the command names was compared.
 * - lit: `partial: false`, but the summary opened with a bare "NOT CHECKED: this plan's vulnerability
 *   data is not complete" over 30 test-fixture manifests without a lockfile, which no second call reads;
 *   and the note called the order "safe to run from the first step to the last".
 */

import * as fs from "node:fs";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { LiveCache } from "../live/cache.js";
import { PrivateAwareFixPathSources } from "../live/private-fix-sources.js";
import { DEFAULT_RATE_LIMITS, RateLimiter } from "../live/rate-limiter.js";
import { buildRunOrder, stepCrossings, type SequencedRow } from "../tools/upgrade-plan-sequence.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";

let h: Harness;
beforeEach(() => {
  h = createHarness();
});
afterEach(() => h.dispose());

const lock = (name: string, packages: Record<string, unknown>) => JSON.stringify({ name, lockfileVersion: 3, requires: true, packages });

/** A root workspace (`packages/*`) whose member m keeps its own package-lock.json, as lit's cli-localize does. */
function nestedMemberLockfile(): void {
  h.ADVISORIES = { braces: [adv("GHSA-grv7-fg5c-xmjg", "braces", fixedIn("3.0.3"))] };
  h.NPM = { braces: { latest: "3.0.3", versions: { "3.0.2": {}, "3.0.3": {} } } };
  const rootPkg = { name: "fx-root", version: "1.0.0", private: true, workspaces: ["packages/*"] };
  const m = { name: "fx-m", version: "1.0.0", dependencies: { braces: "^3.0.2" } };
  h.write("package.json", JSON.stringify(rootPkg));
  h.write("packages/m/package.json", JSON.stringify(m));
  // The root lockfile already holds the clean copy for the member; the member's own lockfile does not.
  h.write(
    "package-lock.json",
    lock("fx-root", {
      "": rootPkg,
      "node_modules/fx-m": { resolved: "packages/m", link: true },
      "packages/m": { name: "fx-m", version: "1.0.0", dependencies: { braces: "^3.0.2" } },
      "node_modules/braces": { version: "3.0.3", resolved: "https://registry.npmjs.org/braces/-/braces-3.0.3.tgz", integrity: "sha512-A" },
    }),
  );
  h.write(
    "packages/m/package-lock.json",
    lock("fx-m", {
      "": m,
      "node_modules/braces": { version: "3.0.2", resolved: "https://registry.npmjs.org/braces/-/braces-3.0.2.tgz", integrity: "sha512-B" },
    }),
  );
}

describe("a lockfile inside a workspace member (lit's cli-localize)", () => {
  it("runs its npm commands with --workspaces=false, which acts on that lockfile, and names it in changes", async () => {
    nestedMemberLockfile();
    const { result, step } = await h.plan();
    const row = step("braces", "3.0.2");
    expect(row).toBeDefined();
    const steps = (result.run_order as Array<{ dir: string; run: string; changes?: string[]; fixes: string[] }>).filter((s) => s.fixes.includes("npm:braces"));
    expect(steps.length).toBeGreaterThan(0);
    for (const s of steps) {
      expect(s.dir).toBe("packages/m");
      expect(s.run).toMatch(/ --workspaces=false$/);
      expect(s.changes).toEqual(["packages/m/package-lock.json"]);
    }
    expect(row.reasons.join(" | ")).toMatch(/packages\/m\/package-lock\.json sits inside a member of the npm workspace at \.: npm run in packages\/m acts on the workspace's lockfile/);
  });
});

describe("crosses_major covers every copy a step moves, not only the package it names (lit: npm update table)", () => {
  it("a refresh of the parent that moves another package across a major is marked", () => {
    const run = { dir: "packages/benchmarks/generator", run: "npm update table" };
    const rows = [
      { package: "ajv", ecosystem: "npm", currentVersion: "7.2.3", targetVersion: "8.18.0", action: "lockfile_refresh", commands: [run], reasons: [] },
      { package: "jsonwebtoken", ecosystem: "npm", currentVersion: "8.5.1", targetVersion: "9.0.0", action: "upgrade_parent", commands: [{ dir: "packages/benchmarks/generator", run: "npm update tachometer" }], reasons: [] },
    ] as unknown as SequencedRow[];
    expect(stepCrossings({ ...run, fixes: ["npm:ajv"] }, rows)).toEqual([{ package: "ajv", from: "7.2.3", to: "8.18.0" }]);
    expect(stepCrossings({ dir: "packages/benchmarks/generator", run: "npm update tachometer", fixes: ["npm:jsonwebtoken"] }, rows)).toEqual([{ package: "jsonwebtoken", from: "8.5.1", to: "9.0.0" }]);
    // A step that does not serve the row does not inherit its crossing.
    expect(stepCrossings({ dir: ".", run: "npm update table", fixes: ["npm:ajv"] }, rows)).toEqual([]);
  });
});

describe("the top of the answer (lit: 30 test-fixture manifests without a lockfile)", () => {
  it("says why it is NOT CHECKED and that calling again will not change it; the note does not call the order safe", async () => {
    h.ADVISORIES = { tar: [adv("GHSA-r6q2-hw4h-h46w", "tar", fixedIn("7.5.21"))] };
    h.NPM = { tar: { latest: "7.5.21", versions: { "7.5.20": {}, "7.5.21": {} } } };
    h.npmProject({ tar: "^7.5.0" }, {}, { tar: { version: "7.5.20" } });
    h.write("test-files/basic/package.json", JSON.stringify({ name: "fixture", version: "1.0.0", dependencies: { lit: "^3.0.0" } }));
    const { result } = await h.plan();
    expect(result.vulnerabilityDataAvailable).toBe(false);
    expect(result.summary).toMatch(/^NOT CHECKED: this plan's vulnerability data is not complete: 1 manifest has no lockfile, so what it declares was never resolved to installed versions or checked \(the notes below name them\); calling upgrade_planner again will not change that\. The rows and run_order cover the lockfiles that were read\./);
    expect(result.run_order.length).toBeGreaterThan(0);
    expect(result.run_order_note).not.toMatch(/safe to run/);
    expect(result.run_order_note).toMatch(/this tool did not execute it/);
    expect(result.run_order_note).toMatch(/run vulnerability_scan again after the last step/);
  });
});

describe("npm overrides run after the refreshes on their lockfile (lit: 42 refreshes after step 60's overrides changed nothing)", () => {
  it("a member directory's npm update, on the root lockfile, runs before the root's npm pkg set overrides", () => {
    const row = (pkg: string, cur: string, target: string, commands: Array<{ dir: string; run: string }>) =>
      ({ package: pkg, ecosystem: "npm", currentVersion: cur, targetVersion: target, action: "lockfile_refresh", reasons: [], commands }) as unknown as SequencedRow;
    const rows = [
      row("tmp", "0.2.1", "0.2.7", [{ dir: ".", run: 'npm pkg set "overrides.karma.tmp=0.2.7"' }, { dir: ".", run: "npm install" }]),
      row("ua-parser-js", "0.7.28", "0.7.33", [{ dir: ".", run: 'npm pkg set "overrides.ua-parser-js=0.7.33"' }, { dir: ".", run: "npm install" }]),
      row("@xmldom/xmldom", "0.8.6", "0.8.15", [{ dir: "packages/localize-tools", run: "npm update @xmldom/xmldom" }]),
      row("jsonwebtoken", "8.5.1", "9.0.0", [{ dir: "packages/benchmarks", run: "npm update tachometer" }]),
    ];
    const order = buildRunOrder({ rows, totalRows: rows.length, heldUnclean: () => false, jsLockfileOf: () => "/p/package-lock.json" }).run_order.map((s) => s.run);
    const lastRefresh = Math.max(order.indexOf("npm update @xmldom/xmldom"), order.indexOf("npm update tachometer"));
    const firstOverride = Math.min(...order.map((r, i) => (r.startsWith("npm pkg set") ? i : Infinity)));
    expect(lastRefresh).toBeGreaterThanOrEqual(0);
    expect(lastRefresh).toBeLessThan(firstOverride);
    expect(order[order.length - 1]).toBe("npm install");
  });
});

describe("an npm lockfile of version 1 whose locked releases miss no peer (webpack-dev-server 3.11.2)", () => {
  it("plans as before: its steps run, and the row says why they stand", async () => {
    h.ADVISORIES = { "ansi-regex": [adv("GHSA-93q8-gq69-wqmw", "ansi-regex", fixedIn("4.1.1"))] };
    h.NPM = {
      "ansi-regex": { latest: "4.1.1", versions: { "4.1.0": {}, "4.1.1": {} } },
      // A peer the lockfile does hold: nothing for npm 7 to add.
      "webpack-dev-middleware": { latest: "3.7.3", versions: { "3.7.3": { peerDependencies: { webpack: "^4.0.0" } } } },
      webpack: { latest: "4.46.0", versions: { "4.46.0": {} } },
    };
    h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { "ansi-regex": "^4.1.0", "webpack-dev-middleware": "^3.7.3", webpack: "^4.46.0" } }));
    const entry = (n: string, v: string) => ({ version: v, resolved: `https://registry.npmjs.org/${n}/-/${n}-${v}.tgz`, integrity: "sha512-AAAA" });
    h.write("package-lock.json", JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: 1, requires: true, dependencies: { "ansi-regex": entry("ansi-regex", "4.1.0"), "webpack-dev-middleware": entry("webpack-dev-middleware", "3.7.3"), webpack: entry("webpack", "4.46.0") } }));
    const { result, step } = await h.plan();
    expect(result.summary).not.toMatch(/NOT RUN AS PLANNED/);
    expect((result.run_order as Array<{ fixes: string[] }>).some((s) => s.fixes.includes("npm:ansi-regex"))).toBe(true);
    expect(step("ansi-regex").reasons.join(" | ")).toMatch(/package-lock\.json is an npm lockfile of version 1, .*none of its 3 locked releases declares a peer it has no entry for/);
  });

  it("refuses while the peers could not all be read (the registry unreachable), and says to call again", async () => {
    h.ADVISORIES = { "ansi-regex": [adv("GHSA-93q8-gq69-wqmw", "ansi-regex", fixedIn("4.1.1"))] };
    h.NPM = { "ansi-regex": { latest: "4.1.1", versions: { "4.1.0": {}, "4.1.1": {} } } };
    h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { "ansi-regex": "^4.1.0", "not-served": "^1.0.0" } }));
    h.write("package-lock.json", JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: 1, requires: true, dependencies: { "ansi-regex": { version: "4.1.0" }, "not-served": { version: "1.0.0" } } }));
    const { result } = await h.plan();
    expect(result.summary).toMatch(/^NOT RUN AS PLANNED: .*the peers of 1 of its 2 locked releases could not be read from the registry in this call \(call upgrade_planner again/);
  });
});

describe("the measured rows these rules rest on (fixture a1201-js-command-effects.json, wsm and lit)", () => {
  const table = JSON.parse(fs.readFileSync(path.join(__dirname, "fixtures", "a1201-js-command-effects.json"), "utf-8")) as { tools: Record<string, string>; rows: Array<Record<string, unknown>> };
  const rows = (f: Record<string, unknown>) => table.rows.filter((r) => Object.entries(f).every(([k, v]) => r[k] === v));
  it("were measured on npm 10 and npm 11", () => {
    expect(table.tools.npm10).toMatch(/^10\./);
    expect(table.tools.npm11).toMatch(/^11\./);
  });
  it("a lockfile inside a member moves only with --workspaces=false; the plain forms move the root's copy instead", () => {
    for (const fixture of ["wsm", "lit"]) {
      const own = (form: string) => rows({ fixture, case: "own lockfile inside a member", form });
      for (const tool of ["npm10", "npm11"]) {
        expect(own("npm update X --workspaces=false (in member dir)").filter((r) => r.tool === tool).map((r) => r.observed), `${fixture} ${tool}`).toContain("all");
        expect(own("npm install X@T --workspaces=false (in member dir)").filter((r) => r.tool === tool).map((r) => r.observed)).toEqual(["all"]);
        for (const r of own("npm update X (in member dir)").filter((r) => r.tool === tool)) expect(r.observed, `${fixture} ${tool}`).toBe("none");
      }
    }
  });
  it("a copy a member declares, hoisted to the root lockfile, moves by npm update in the member's directory", () => {
    for (const fixture of ["wsm", "lit"]) for (const r of rows({ fixture, case: "hoisted, member-declared", form: "npm update X (in member dir)" })) expect(r.observed, `${fixture} ${r.tool}`).toBe("all");
  });
  it("npm 10 leaves that hoisted copy once any root overrides entry exists; npm 11 moves it", () => {
    for (const fixture of ["wsm", "lit"]) {
      for (const r of rows({ fixture, form: "pending root override (left-pad), then npm update X (in member dir)" })) expect(r.observed, `${fixture} ${r.tool}`).toBe(r.tool === "npm10" ? "none" : "all");
    }
  });
});

describe("privacy: the version 1 peer reads never name a private package", () => {
  const v1WithPrivate = () => {
    h.ADVISORIES = { "ansi-regex": [adv("GHSA-93q8-gq69-wqmw", "ansi-regex", fixedIn("4.1.1"))] };
    h.NPM = { "ansi-regex": { latest: "4.1.1", versions: { "4.1.0": {}, "4.1.1": {} } } };
    h.write("package.json", JSON.stringify({ name: "x", version: "1.0.0", dependencies: { "ansi-regex": "^4.1.0", "@acme/client": "^1.0.0", "zqx-acme-widget": "^2.0.0" } }));
    h.write("package-lock.json", JSON.stringify({ name: "x", version: "1.0.0", lockfileVersion: 1, requires: true, dependencies: { "ansi-regex": { version: "4.1.0" }, "@acme/client": { version: "1.0.0" }, "zqx-acme-widget": { version: "2.0.0" } } }));
  };
  for (const [how, setup] of [
    ["a scope mapped to another registry (.npmrc)", () => h.write(".npmrc", "@acme:registry=https://npm.acme.example/\n")],
    ["FOURDA_PRIVATE_PACKAGES", () => { process.env.FOURDA_PRIVATE_PACKAGES = "npm:@acme/*"; }],
  ] as const) {
    it(`a private locked release (${how}) is never requested from the public registry and counts as not read`, async () => {
      const prior = process.env.FOURDA_PRIVATE_PACKAGES;
      process.env.FOURDA_PRIVATE_PACKAGES = "npm:zqx-acme-widget";
      try {
        v1WithPrivate();
        setup();
        if (how === "FOURDA_PRIVATE_PACKAGES") process.env.FOURDA_PRIVATE_PACKAGES = "npm:@acme/*,npm:zqx-acme-widget";
        const { result } = await h.plan();
        expect(h.requests.filter((u) => /acme/.test(u))).toEqual([]);
        expect(h.requests.some((u) => /registry\.npmjs\.org\/ansi-regex\/4\.1\.0$/.test(u))).toBe(true);
        expect(result.summary).toMatch(/^NOT RUN AS PLANNED: .*the peers of 2 of its 3 locked releases could not be read/);
      } finally {
        if (prior === undefined) delete process.env.FOURDA_PRIVATE_PACKAGES;
        else process.env.FOURDA_PRIVATE_PACKAGES = prior;
      }
    });
  }
});

describe("privacy: PrivateAwareFixPathSources guards lockedReleasePeers itself", () => {
  it("a private name answers null with no request and is recorded as refused; a public one is asked", async () => {
    const asked: string[] = [];
    vi.stubGlobal("fetch", async (u: string | URL) => {
      asked.push(String(u));
      return new Response(JSON.stringify({ peerDependencies: {} }), { status: 200, headers: { "content-type": "application/json" } });
    });
    try {
      const owner = { privateReason: (_e: string, n: string) => (n.startsWith("@acme/") ? "a scope mapped to another registry" : null), runInContext: <T>(fn: () => T) => fn() };
      const sources = new PrivateAwareFixPathSources(new LiveCache(null), new RateLimiter(DEFAULT_RATE_LIMITS), owner);
      expect(await sources.lockedReleasePeers("@acme/client", "1.0.0")).toBeNull();
      expect(sources.refusals.get("@acme/client")).toBe("a scope mapped to another registry");
      expect(asked).toEqual([]);
      expect(await sources.lockedReleasePeers("ansi-regex", "4.1.0")).toEqual({ peers: {}, optional: [] });
      expect(asked).toEqual(["https://registry.npmjs.org/ansi-regex/4.1.0"]);
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
