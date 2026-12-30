// SPDX-License-Identifier: Apache-2.0
/**
 * Two readings that withhold a name each by itself, asked directly (2026-12-30): a folder with a damaged file is read a second
 * time since, and what that reading withholds hides whether these still do.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import fsModule from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { readRequirementsFile, type RequirementExtras } from "../live/lockfile-parsers-pygo.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { declaredRequirements } from "../project-manifests.js";
import { mayNameIndex } from "../live/unread-file.js";

let root: string;
beforeEach(() => {
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-first-")));
});
afterEach(() => {
  fs.rmSync(root, { recursive: true, force: true });
});

it("a requirements file with a block left open shows the packages it takes from git", () => {
  const file = path.join(root, "requirements.txt");
  fs.writeFileSync(file, "six==1.16.0\nzz-new @ git+https://git.zz.invalid/a\n<<<<<<< ours\n");
  const extras: RequirementExtras = { unpinned: [], uncheckable: [], directPrivate: [] };
  expect(readRequirementsFile(file, new Set(), root, [], extras)).toBeNull();
  expect(extras.directPrivate.map((p) => p.name)).toEqual(["zz-new"]);
});

it.each([
  ["a git address", 'dependencies = ["zz-new @ git+ssh://git.zz.invalid/a"]', true],
  ["an archive", 'dependencies = ["zz-new @ https://zz.invalid/a.whl"]', true],
  ["a file", 'dependencies = ["zz-new @ file:///a.whl"]', true],
  ["names alone", 'dependencies = ["zz-new"]', false],
])("a pyproject.toml whose bytes are no text may take a package from elsewhere: %s", (_what, line, may) => {
  expect(mayNameIndex(Buffer.from(`[project]\n${line}\n\0\0`))).toBe(may);
});

describe("the rules by themselves withhold each name of a pyproject.toml they could not read", () => {
  // The second reading of a folder (heardInToml) withholds the same names where the whole server is asked, and hid
  // whether this one still does.
  const names = (dirs: string[], members: string[] = []) => {
    const rules = PrivatePackageRules.read(dirs, {}, members) as unknown as { pipfileUnreadNames: Map<string, string> };
    return [...rules.pipfileUnreadNames.keys()];
  };
  const LISTS = '[project]\nname = "app"\ndependencies = ["zz-own>=1"]\n[tool.uv.sources]\nzz-own = { path = "own" }\n';
  it.each([
    ["NULs", "a project folder", "\0\0\0\0\n"],
    ["a conflict that is not whole", "a project folder", "<<<<<<< ours\n# a\n"],
    ["NULs", "a member", "\0\0\0\0\n"],
    ["a conflict that is not whole", "a member", "<<<<<<< ours\n# a\n"],
  ])("%s, in %s", (_what, where, damage) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-rules-"));
    try {
      const svc = path.join(dir, "svc");
      fs.mkdirSync(svc);
      fs.writeFileSync(path.join(svc, "pyproject.toml"), LISTS + damage);
      expect(where === "a member" ? names([dir], [svc]) : names([svc])).toContain("zz-own");
      fs.writeFileSync(path.join(svc, "pyproject.toml"), LISTS);
      expect(where === "a member" ? names([dir], [svc]) : names([svc])).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the includes of a requirements file are looked for up to the bound, counted (a clock on a fast machine sees nothing)", () => {
  /** How often `run` asks the disk for a path whose name starts with `zz-inc`. */
  const looks = (run: () => void): number => {
    let count = 0;
    const names = ["lstatSync", "statSync", "realpathSync", "openSync", "readFileSync", "readlinkSync"] as const;
    const real = names.map((n) => fsModule[n]);
    names.forEach((n, i) => {
      const counted = (...a: unknown[]) => {
        if (typeof a[0] === "string" && path.basename(a[0]).startsWith("zz-inc")) count++;
        return (real[i] as (...b: unknown[]) => unknown)(...a);
      };
      (fsModule as unknown as Record<string, unknown>)[n] = Object.assign(counted, real[i]);
    });
    syncBuiltinESMExports();
    try {
      run();
    } finally {
      names.forEach((n, i) => ((fsModule as unknown as Record<string, unknown>)[n] = real[i]));
      syncBuiltinESMExports();
    }
    return count;
  };
  it.each([
    ["one file on every line", () => "-r zz-inc.txt\n", 10],
    ["another on each line", (i: number) => `-r zz-inc${i}.txt\n`, 5_200],
  ])("%s", (_what, line, most) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-looks-"));
    try {
      const file = path.join(dir, "requirements.txt");
      fs.writeFileSync(file, Array.from({ length: 3_000 }, (_, i) => line(i)).join(""));
      const names = looks(() => declaredRequirements(dir));
      const pins = looks(() => readRequirementsFile(file, new Set(), dir, [], { unpinned: [], uncheckable: [], directPrivate: [] }));
      expect(names).toBeGreaterThan(0);
      expect(pins).toBeGreaterThan(0);
      expect(names).toBeLessThan(most);
      expect(pins).toBeLessThan(most);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
