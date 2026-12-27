// SPDX-License-Identifier: Apache-2.0
/**
 * A folder's settings apply to that folder however its letters are cased, where the file system folds case (2026-12-27).
 *
 * The rules ask of every setting whether a folder lies in the setting's own (`within`, private-packages.ts). Hundreds
 * of manifests asked of thousands of folders' settings are a million of these, so the question has a quick "no": two
 * paths that differ where the setting's folder ends are not one inside the other. That comparison ignores the case of
 * a letter. A reviewer made it tell `P` from `p`, and no test noticed (review E2 of the round-3 fixes, E11): on
 * Windows a project written `C:\Proj\aPP` by one program and `C:\Proj\App` by another would then not be given the
 * private registry of its own `.npmrc`, and its names would be sent.
 *
 * Windows only: elsewhere the two spellings are two folders, with or without the quick "no". No mutant holds this
 * line, because the mutation job runs on Linux, where it changes nothing; the Windows leg of CI runs this test.
 *
 * Nothing leaves the process: the rules are read from a scratch folder and no tool is called.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { PrivatePackageRules } from "../live/private-packages.js";

let scratch: string | null = null;
afterEach(() => {
  if (scratch) fs.rmSync(scratch, { recursive: true, force: true });
  scratch = null;
});

describe("a setting's folder, written in another letter case", () => {
  it.runIf(process.platform === "win32")("is the same folder on Windows: its private registry still counts, for it and below it", () => {
    scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "zq-case-")));
    const app = path.join(scratch, "App");
    fs.mkdirSync(path.join(app, "sub"), { recursive: true });
    fs.writeFileSync(path.join(app, ".npmrc"), "registry=https://npm.zq-priv.invalid/\n");
    fs.writeFileSync(path.join(app, "package.json"), "{}");
    const rules = PrivatePackageRules.read([app], { HOME: scratch, USERPROFILE: scratch });
    expect(rules.ecosystemWide("npm", app, true)).toMatch(/\.npmrc/);
    // The last character of the setting's folder is where the quick "no" looks: `p` here, `P` there.
    const other = path.join(scratch, "aPP");
    expect(rules.ecosystemWide("npm", other, true)).toMatch(/\.npmrc/);
    expect(rules.ecosystemWide("npm", path.join(other, "SUB"), true)).toMatch(/\.npmrc/);
    // A folder whose name differs by more than the case of a letter is another folder.
    expect(rules.ecosystemWide("npm", path.join(scratch, "Apq"), true)).toBeNull();
    expect(rules.ecosystemWide("npm", scratch, true)).toBeNull();
  });

  it.runIf(process.platform !== "win32")("is another folder where the file system tells the two apart", () => {
    scratch = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "zq-case-")));
    const app = path.join(scratch, "App");
    fs.mkdirSync(app);
    fs.writeFileSync(path.join(app, ".npmrc"), "registry=https://npm.zq-priv.invalid/\n");
    fs.writeFileSync(path.join(app, "package.json"), "{}");
    const rules = PrivatePackageRules.read([app], { HOME: scratch });
    expect(rules.ecosystemWide("npm", app, true)).toMatch(/\.npmrc/);
    expect(rules.ecosystemWide("npm", path.join(scratch, "aPP"), true)).toBeNull();
  });
});
