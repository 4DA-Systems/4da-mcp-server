// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8 (privacy, 2026-12-20): what the new readers cost on hostile or huge configuration files, and what
 * a reader that throws does to the privacy decision.
 *
 * Before the fix (b0d01ff and 3ed8640): every test here failed. The 50,000-character lines took 5.2 s and
 * 2.6 s, the 2,000-line staircase 5.4 s, and the nested brackets threw RangeError out of
 * PrivatePackageRules, which left the empty start-up rules in place (6.7.2 threw the same). Renamed from the
 * reviewer's zz-review8-cost.test.ts (2026-12-21, review 8's fix round).
 *
 * - The net's URL pattern (`[A-Za-z][A-Za-z0-9+.-]*:\/\/` in registry-spellings.ts URL_TOKEN, run on EVERY
 *   line of every npm configuration file by mentionsRegistry, and URL_WORD in requirements-lines.ts) is
 *   quadratic in a line's length: 6.7.2 read a 50,000-letter `.npmrc` line in 20 ms, b0d01ff in 5.2 s; a
 *   100,000-letter line takes 20 s, a 1 MB one about half an hour (the cap is 64 MB). The rules are built
 *   synchronously, so every tool waits.
 * - parseYamlLines' `below()` (new in 70b8731) rescans the lines under each key: lines indented one more
 *   each time make it cubic (2,000 lines, 2 MB: 25 ms in 6.7.2, 5.4 s now; 4,000 lines, 8 MB: 59 s).
 * - parseFlow recurses once per bracket: `a: [[[[...` (20 KB) throws RangeError out of PrivatePackageRules.
 *   LiveIntelligence then keeps the rules it had (at start: `PrivatePackageRules.read([])`, which reads no
 *   project file), and dependency_check sent `zq-newlib` to api.osv.dev and registry.npmjs.org although the
 *   project's `.npmrc` sets a private registry (offline recorder run, r8-priv/out/repro-crash.txt: 5
 *   attempted requests). Also in 6.7.2.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { npmConfigFile, PrivatePackageRules } from "../live/private-packages.js";
import { requirementsIndexNet } from "../live/requirements-lines.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r8-cost-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

const ms = (f: () => unknown): number => {
  const t0 = performance.now();
  f();
  return performance.now() - t0;
};

describe("review 8: the readers stay linear on long lines and deep indentation", () => {
  const word = "a".repeat(50_000);
  it("an .npmrc with one 50,000-character line is read in well under a second (5.2 s on b0d01ff)", () => {
    expect(ms(() => npmConfigFile("npmrc", `${word}\n`, {}))).toBeLessThan(1000);
  });
  it("a bunfig.toml with one 50,000-character line is read in well under a second", () => {
    expect(ms(() => npmConfigFile("bunfig", `${word}\n`, {}))).toBeLessThan(1000);
  });
  it("a requirements option line with a 50,000-character word is read in well under a second (2.6 s on b0d01ff)", () => {
    expect(ms(() => requirementsIndexNet(`--pre ${word}\n`))).toBeLessThan(1000);
  });
  it("a .yarnrc.yml of 2,000 lines, each indented one more, is read in well under a second (5.4 s on b0d01ff, 25 ms in 6.7.2)", () => {
    const text = Array.from({ length: 2000 }, (_, i) => `${" ".repeat(i)}k${i}: v`).join("\n") + "\n";
    expect(ms(() => npmConfigFile("yarnrc", text, {}))).toBeLessThan(1000);
  });
});

describe("review 8: a configuration file a reader cannot follow never turns the decision public", () => {
  it("a .yarnrc.yml of nested flow brackets does not throw", () => {
    expect(() => npmConfigFile("yarnrc", `a: ${"[".repeat(20_000)}\n`, {})).not.toThrow();
    expect(() => npmConfigFile("yarnrc", `npmScopes: ${"{a: ".repeat(20_000)}\n`, {})).not.toThrow();
  });
  it("beside it, the project's .npmrc private registry still makes npm private (the rules are built, not thrown away)", () => {
    const dir = path.join(scratch, "bomb", "proj");
    const home = path.join(scratch, "bomb", "home");
    fs.mkdirSync(dir, { recursive: true });
    fs.mkdirSync(home, { recursive: true });
    fs.writeFileSync(path.join(dir, ".npmrc"), "registry=https://npm.zqcorp.dev/\n");
    fs.writeFileSync(path.join(dir, ".yarnrc.yml"), `a: ${"[".repeat(20_000)}\n`);
    let wide: string | null = null;
    expect(() => {
      wide = PrivatePackageRules.read([dir], { HOME: home, USERPROFILE: home, APPDATA: home, LOCALAPPDATA: home }).ecosystemWide("npm", dir, false);
    }).not.toThrow();
    expect(wide).not.toBeNull();
  });
});
