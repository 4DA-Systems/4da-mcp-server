// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, D1: dependency_health on a project that was not read answers NOT CHECKED, as every tool does.
 *
 * A project holding a link to a network path is not read (S6): the live layer is FAILED and each tool says so. This
 * tool walked the project a second time to describe what it found, the walk threw at the link, and the agent got
 * `{"error":"a link whose target is a network path or a device was not followed"}`: no NOT CHECKED, no link named,
 * no remedy. Nothing was read or sent either way.
 *
 * The link is made to `\\192.0.2.1\share\x` (TEST-NET-1); making a link does not open its target, and the Windows
 * rule is exercised on every platform through setPathReachPlatformForTests.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { LiveIntelligence } from "../live/index.js";
import { executeDependencyHealth } from "../tools/dependency-health.js";

const B = "\\";
const SHARE = `${B}${B}192.0.2.1${B}share${B}x`;
let dir: string;

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-health-")));
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ name: "app", dependencies: { "left-pad": "1.3.0" } }));
  fs.writeFileSync(path.join(dir, "package-lock.json"), JSON.stringify({ name: "app", lockfileVersion: 3, packages: { "": { name: "app", dependencies: { "left-pad": "1.3.0" } }, "node_modules/left-pad": { version: "1.3.0" } } }));
});
afterEach(() => {
  fs.rmSync(path.join(dir, "vendor-shared"), { force: true });
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("D1: dependency_health on a project that was not read", () => {
  it("a link to a share: NOT CHECKED with the reason, not a thrown error", async () => {
    try {
      fs.symlinkSync(SHARE, path.join(dir, "vendor-shared"), "dir");
    } catch {
      return; // this account may not make a link
    }
    const live = new LiveIntelligence(null);
    const read = live.readProject(dir, () => {
      const tree = scanProjectTree(dir, undefined, { signFolders: true });
      return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
    });
    expect(read).toBe(false);
    // The link is named, from the project's folder (2026-12-29).
    expect(live.initFailure()).toMatch(/holds a link \(a junction or symbolic link: vendor-shared\) whose target is a network path/);
    const answer = (await executeDependencyHealth(null, {}, live)) as unknown as Record<string, unknown>;
    const text = JSON.stringify(answer);
    expect(text).toMatch(/NOT CHECKED: this project could not be read/);
    expect(text).toMatch(/Remove the link/);
    expect(text).not.toMatch(/"overallScore":\s*100/);
  });
});
