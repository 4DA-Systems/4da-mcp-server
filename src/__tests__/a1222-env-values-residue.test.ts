// SPDX-License-Identifier: Apache-2.0
/**
 * Review A of the 2026-12-22 fix round (S4 residue): a file reached through `userconfig=${ZQ_DIR}/corp.npmrc` was named
 * by its label everywhere but two places, which showed the path ZQ_DIR gave:
 * - held: corp.npmrc read (a private scope), then deleted: "kept until <expanded path>\corp.npmrc, which is no longer
 *   there", in the answers of four tools;
 * - link: corp.npmrc a link the readers do not follow: "is not read: the link <expanded path>\corp.npmrc leads to ...",
 *   in answers and the check ledger.
 * Both now name the file as the setting writes it, and nothing of the folder the variable gave.
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-residue-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));
const CANARY = "zqcanary5b9e";

function layout(name: string): { dir: string; varDir: string; env: NodeJS.ProcessEnv } {
  const base = path.join(scratch, name);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  const varDir = path.join(base, `${CANARY}-dir`);
  for (const d of [dir, varDir, path.join(home, "AppData", "Roaming"), path.join(home, "AppData", "Local")]) fs.mkdirSync(d, { recursive: true });
  fs.writeFileSync(path.join(dir, ".npmrc"), "userconfig=${ZQ_DIR}/corp.npmrc\n");
  const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(home, "none"), ProgramData: path.join(home, "pd"), PATH: "", ZQ_DIR: varDir };
  return { dir, varDir, env };
}
/** Every reason the rules give for npm, as one text. */
const reasons = (rules: PrivatePackageRules, dir: string) => [rules.reasonFor("npm", "@zq/x"), rules.ecosystemWide("npm", dir, false)].filter(Boolean).join(" | ");

describe("a file reached through ${ZQ_DIR}: no reason names the folder the variable gave", () => {
  it("held: read, then deleted: the held words name the file as the setting writes it", () => {
    const { dir, varDir, env } = layout("held");
    fs.writeFileSync(path.join(varDir, "corp.npmrc"), "@zq:registry=https://npm.zq.example/\n");
    const rules = PrivatePackageRules.read([dir], env);
    expect(rules.reasonFor("npm", "@zq/x")).not.toBeNull();
    fs.rmSync(path.join(varDir, "corp.npmrc"));
    const after = rules.reread(env);
    const said = after.reasonFor("npm", "@zq/x");
    // Still withheld (held while its file is missing), and said with the label, never the path.
    expect(said).not.toBeNull();
    expect(said).toMatch(/no longer there/);
    expect(said).toContain("userconfig=${ZQ_DIR}/corp.npmrc");
    expect(reasons(after, dir)).not.toContain(CANARY);
  });

  it("link: a link the readers do not follow is named as that file, with no folder of the path", () => {
    const { dir, varDir, env } = layout("link");
    // Windows: a link to a share (needs the right to make links). Linux: a link to a file under /proc, which is not
    // read. Where there is no /proc (macOS) the only system tree is /dev, and a link into /dev that leads to no
    // regular file reads as /dev/null named directly does, absent (review D, D2), so nothing is said of it. This test
    // linked to /dev/zero on every POSIX host and expected a reason, from before D2: it failed on Linux from 36c99d4
    // on, which no Linux run of this file followed until 2026-12-27.
    const target = process.platform === "win32" ? "\\\\198.51.100.7\\share\\corp.npmrc" : fs.existsSync("/proc/self/environ") ? "/proc/self/environ" : "/dev/zero";
    try {
      fs.symlinkSync(target, path.join(varDir, "corp.npmrc"), "file");
    } catch {
      return; // This account may not make a link: nothing to judge here (the POSIX legs of CI make one).
    }
    const rules = PrivatePackageRules.read([dir], env);
    const said = reasons(rules, dir);
    expect(said).not.toContain(CANARY);
    if (target === "/dev/zero") {
      expect(said).toBe("");
      return;
    }
    expect(said).toMatch(/not read|not followed/);
    expect(said).toContain("userconfig=${ZQ_DIR}/corp.npmrc");
  });

  it("link: the folder the variable names is itself a link the readers do not follow: said as a folder on its path", () => {
    const { dir, varDir, env } = layout("dirlink");
    fs.rmSync(varDir, { recursive: true, force: true });
    const target = process.platform === "win32" ? "\\\\198.51.100.7\\share" : "/proc";
    try {
      fs.symlinkSync(target, varDir, "dir");
    } catch {
      return; // This account may not make a link (the POSIX legs of CI make one).
    }
    const rules = PrivatePackageRules.read([dir], env);
    const said = reasons(rules, dir);
    expect(said).toMatch(/not read|not followed/);
    expect(said).toContain("a folder on its path");
    expect(said).not.toContain(CANARY);
  });
});
