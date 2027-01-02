// SPDX-License-Identifier: Apache-2.0
/**
 * The system's temporary folder is not a folder above a project whose folders may be virtual environments: other
 * processes keep their folders in it, and it changes all the time (audit 2026-12-29).
 *
 * It was known by its name as written and by the name Node's own resolving gives, which follows a link and keeps a
 * Windows short name as written. Windows writes TEMP with a short name for a user name past eight characters
 * (`C:\Users\RUNNER~1\AppData\Local\Temp`), and a project's folder is known by the long one. For such a user the
 * temporary folder was read as a folder above every project kept in it: its first 64 folders were looked at for a
 * virtual environment, and looked at again after every change in it. Seen as two rows of a1228-watch-class that failed
 * on GitHub's Windows runner and nowhere else, and there only when another test file made or removed a folder in the
 * temporary folder between two readings of one project.
 *
 * The third row needs a machine whose temporary folder has such a second name (a short name, a drive letter that stands
 * for a folder): it is skipped elsewhere, and on GitHub's Windows runner it runs.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import { virtualenvConfigFiles } from "../live/private-packages.js";

const TMP0 = os.tmpdir();
const key = (p: string) => (process.platform === "win32" ? path.resolve(p).toLowerCase() : path.resolve(p));
/** The temporary folder has a name that only the system's resolving leads from to the real one. */
const TWO_NAMES = (() => {
  try {
    return key(fs.realpathSync(TMP0)) !== key(fs.realpathSync.native(TMP0));
  } catch {
    return false;
  }
})();
const scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(TMP0, "4da-a1229-temp-")));
const elsewhere = path.join(scratch, "elsewhere");
fs.mkdirSync(elsewhere);

const VARS = ["TEMP", "TMP", "TMPDIR"] as const;
const kept = VARS.map((v) => [v, process.env[v]] as const);
/** os.tmpdir() reads the environment at every call. */
const tempIs = (dir: string) => {
  for (const v of VARS) process.env[v] = dir;
};
afterEach(() => {
  for (const [v, was] of kept) {
    if (was === undefined) delete process.env[v];
    else process.env[v] = was;
  }
});
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

/** Makes `dir` hold one folder that is a virtual environment. */
const environmentIn = (dir: string): string => {
  fs.mkdirSync(path.join(dir, "zq-env"), { recursive: true });
  fs.writeFileSync(path.join(dir, "zq-env", "pyvenv.cfg"), "home = /usr/bin\n");
  return dir;
};
/** The pip settings files of the environments found in `above`, read as a folder above a project. */
const found = (above: string): string[] => virtualenvConfigFiles([], [above]).map((f) => `${path.basename(path.dirname(f))}/${path.basename(f)}`).sort();
const BOTH = ["zq-env/pip.conf", "zq-env/pip.ini"];

describe("the system's temporary folder is not read as a folder above a project", () => {
  it("by its name as written", () => {
    const dir = environmentIn(path.join(scratch, "written"));
    tempIs(elsewhere);
    expect(found(dir)).toEqual(BOTH);
    tempIs(dir);
    expect(key(os.tmpdir())).toBe(key(dir));
    expect(found(dir)).toEqual([]);
  });

  it("by a link to it: under the link's own name and under the name it leads to", (ctx) => {
    const dir = environmentIn(path.join(scratch, "linked"));
    const link = path.join(scratch, "link");
    try {
      fs.symlinkSync(dir, link, "junction");
    } catch {
      ctx.skip(); // This account may not make a link.
    }
    tempIs(elsewhere);
    expect([found(dir), found(link)]).toEqual([BOTH, BOTH]);
    tempIs(link);
    expect([found(dir), found(link)]).toEqual([[], []]);
  });

  it.skipIf(!TWO_NAMES)("by a name only the system resolves (a Windows short name, a drive letter that stands for a folder)", () => {
    const written = fs.mkdtempSync(path.join(TMP0, "4da-a1229-short-"));
    const real = fs.realpathSync.native(written);
    try {
      expect(key(real)).not.toBe(key(written));
      environmentIn(real);
      tempIs(elsewhere);
      expect(found(real)).toEqual(BOTH);
      tempIs(written);
      expect(found(real)).toEqual([]);
    } finally {
      fs.rmSync(real, { recursive: true, force: true });
    }
  });
});
