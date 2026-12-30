// SPDX-License-Identifier: Apache-2.0
/**
 * Two readings that withhold a name each by itself, asked directly (2026-12-30): a folder with a damaged file is read a second
 * time since, and what that reading withholds hides whether these still do.
 */
import { afterEach, beforeEach, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { readRequirementsFile, type RequirementExtras } from "../live/lockfile-parsers-pygo.js";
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
