// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22 (found by the lead while testing review A's S4 residue): the virtualenv scan of the private-package
 * rules looked into every child folder of the project and of the folders above it (`pyvenv.cfg`, `conda-meta`), and a
 * child folder that is a link to `\\host\share` made that existence check sign in to the host and wait 24 s, before
 * anything else: the walk judges links only in the folders it reads. Each check is now judged first (existsBelow): a
 * link whose target is a network path or a device is never looked into.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { virtualenvConfigFiles } from "../live/private-packages.js";
import { setPathReachPlatformForTests } from "../path-reach.js";
import { following, installFsSeam } from "./helpers/fs-reach-seam.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-venvlinks-")));
beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => {
  setPathReachPlatformForTests(null);
  fs.rmSync(scratch, { recursive: true, force: true });
});
let restore: (() => void) | null = null;
afterEach(() => {
  restore?.();
  restore = null;
});

describe("the virtualenv scan never looks into a child folder that links to a network path", () => {
  for (const where of ["beside the project (a folder above it is scanned)", "inside the project"] as const) {
    it(where, () => {
      const base = path.join(scratch, where.startsWith("beside") ? "above" : "inside");
      const proj = path.join(base, "proj");
      fs.mkdirSync(proj, { recursive: true });
      const parent = where.startsWith("beside") ? base : proj;
      const link = path.join(parent, "team-share");
      try {
        fs.symlinkSync("\\\\192.0.2.1\\share", link, "dir");
      } catch {
        return; // This account may not make a link (the POSIX legs of CI make one).
      }
      // A real environment beside it is still found.
      fs.mkdirSync(path.join(parent, "venv2"), { recursive: true });
      fs.writeFileSync(path.join(parent, "venv2", "pyvenv.cfg"), "home = /usr/bin\n");
      const seam = installFsSeam((p, fn) => p.startsWith(link) && (following(fn) || p.length > link.length));
      restore = () => seam.restore();
      const files = virtualenvConfigFiles([proj], [base]);
      seam.restore();
      restore = null;
      expect(seam.calls).toEqual([]);
      expect(files).toContain(path.join(parent, "venv2", "pip.ini"));
      expect(files.some((f) => f.startsWith(link))).toBe(false);
    });
  }
});
