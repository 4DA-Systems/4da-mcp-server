// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane D: the Node.js floor is 22.13 (node:sqlite unflagged; better-sqlite3 removed),
 * and every place that states it says the same: package.json `engines`, the start-up gate, the
 * README, CLAUDE.md, CONTRIBUTING.md, the .mcpb manifest, and CI's oldest test leg. Until 6.7.0 the
 * engines said 22.0.0 while the README said 22, the docs page 22.13 and CI's oldest leg ran 22.12.
 */
import { readFileSync } from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";

import { MIN_NODE, nodeTooOldLine } from "../node-gate.js";

const root = path.resolve(".");
const read = (file: string) => readFileSync(path.join(root, file), "utf8");
const [major, minor] = MIN_NODE.split(".");
const short = `${major}.${minor}`;

describe("the Node.js floor, wherever it is stated", () => {
  it("package.json engines is the gate's floor, and the gate passes exactly from it", () => {
    expect(JSON.parse(read("package.json")).engines).toEqual({ node: `>=${MIN_NODE}` });
    expect(nodeTooOldLine(MIN_NODE)).toBeNull();
    expect(nodeTooOldLine(`${major}.${Number(minor) - 1}.99`)).not.toBeNull();
  });

  it("the README, CLAUDE.md and CONTRIBUTING.md state it", () => {
    expect(read("README.md")).toContain(`Requires Node.js ${short} or later; below it the server stops at once with one line that says so, and \`--version\` and \`--doctor\` say the same.`);
    expect(read("README.md")).toContain(`![Node](https://img.shields.io/badge/Node-%3E%3D${short}-brightgreen)`);
    expect(read("CLAUDE.md")).toContain(`Node >= ${short})`);
    expect(read("CONTRIBUTING.md")).toContain(`Node.js ${short} or later`);
    for (const file of ["README.md", "CLAUDE.md", "CONTRIBUTING.md"]) {
      expect(read(file), file).not.toMatch(/Node(?:\.js)? 22 or later|Node >= 22\)|falls back to `?better-sqlite3/);
    }
  });

  it("the .mcpb manifest and the bundle's package.json take it from package.json", () => {
    const build = read("scripts/build-mcpb.mjs");
    expect(build).toContain("runtimes: { node: pkg.engines.node }");
    expect(build).toContain("engines: pkg.engines");
    expect(build).not.toMatch(/runtimes: \{ node: "/);
  });

  it("CI's test matrix runs the floor itself, Node 22 latest, 24 and 26, and nothing below the floor", () => {
    const ci = read(".github/workflows/ci.yml");
    const test = ci.slice(ci.indexOf("\n  test:"), ci.indexOf("\n  checks:"));
    const legs = [...test.matchAll(/- \{ os: ([\w-]+), node: "([\d.]+)" \}/g)].map((m) => `${m[1]} ${m[2]}`);
    expect(legs).toEqual(expect.arrayContaining([`ubuntu-latest ${short}`, "ubuntu-latest 22", "ubuntu-latest 24", "ubuntu-latest 26"]));
    for (const leg of legs) {
      const v = leg.split(" ")[1];
      if (v.includes(".")) expect(nodeTooOldLine(`${v}.0`), leg).toBeNull();
    }
    expect(ci).not.toContain("FOURDA_SQLITE_DRIVER");
  });
});
