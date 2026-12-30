// SPDX-License-Identifier: Apache-2.0
/**
 * A pyproject.toml, a Pipfile or a requirements file below the root that is not read, because its bytes are no text (a NUL in
 * them: a disk or an editor that failed), for its size or for a merge conflict that is not whole, withholds the names in it, whoever else installs them (the fifth look at the second lock, F3, 2026-12-30).
 *
 * No reader sees a word of such a file. A package it takes from a folder or an index of its own was looked up with nobody
 * asking when the root's requirements.txt pins one of that name, where 6.7.2 read past the NUL and withheld it. And a TOML
 * key or header past a bound: a file of them held the server for seconds (F1 and F2 there).
 *
 * Nothing is sent: no request is made here. Made-up names carry `zz`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { pythonTomlSettings } from "../live/private-configs.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { UNREAD_NAMES } from "../live/private-packages.js";
import { tomlPaths } from "../live/registry-spellings.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-nul-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});

const NUL = "\0\0\0\0";
const HEAD = '[project]\nname = "app"\nversion = "1"\ndependencies = ["zz-new"]\n';
const OWN = `${HEAD}[tool.uv.sources]\nzz-new = { path = "../l" }\n`;
function project(files: Record<string, string>): LiveIntelligence {
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "idna==3.7\nzz-new==1.0\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(root);
  live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
  return live;
}

describe("a file below the root whose bytes are no text", () => {
  it.each([
    ["a folder, NULs behind the text", "svc/pyproject.toml", OWN + NUL],
    ["a folder, one NUL in its path", "svc/pyproject.toml", OWN.replace("../l", "../l\0")],
    ["a folder, one NUL inside each name", "svc/pyproject.toml", OWN.replaceAll("zz-new", "zz-\0new")],
    ["an index", "svc/pyproject.toml", `${HEAD}[[tool.uv.index]]\nurl = "https://pypi.zz.invalid/simple"\n${NUL}`],
    ["a git address", "svc/pyproject.toml", `[project]\nname = "app"\ndependencies = ["zz-new @ git+https://git.zz.invalid/a"]\n${NUL}`],
    ["a deeper folder", "a/b/c/pyproject.toml", OWN + NUL],
    ["a requirements file with an index", "svc/requirements.txt", `--index-url https://pypi.zz.invalid/simple\nzz-new==1.0\n${NUL}`],
    ["one in a folder of them", "svc/requirements/base.txt", `--index-url https://pypi.zz.invalid/simple\nzz-new==1.0\n${NUL}`],
  ])("withholds a name in it that the root installs too, and no name that is not in it: %s", (_what, file, text) => {
    const live = project({ [file]: text });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toContain(path.join(root, ...file.split("/")));
    expect(live.lookupPrivateReason("PyPI", "idna")).toBeNull();
  });

  const PAD = "# pad pad pad pad pad pad pad pad pad pad\n".repeat(60_000);
  it.each([
    ["a folder", "svc/pyproject.toml", OWN + PAD],
    ["an index", "svc/pyproject.toml", `${HEAD}[[tool.uv.index]]\nurl = "https://pypi.zz.invalid/simple"\n${PAD}`],
    ["a Pipfile's index", "svc/Pipfile", `[[source]]\nurl = "https://pypi.zz.invalid/simple"\nname = "zz"\n\n[packages]\nzz-new = "*"\n${PAD}`],
    ["a requirements file with an index", "svc/requirements.txt", `--index-url https://pypi.zz.invalid/simple\nzz-new==1.0\n${PAD}`],
    ["a requirements file with an address", "svc/requirements.txt", `zz-new @ git+https://git.zz.invalid/a\n${PAD}`],
  ])("the same for one past the size of its kind: %s", (_what, file, text) => {
    const live = project({ [file]: text });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toContain(path.join(root, ...file.split("/")));
    expect(live.lookupPrivateReason("PyPI", "idna")).toBeNull();
  });

  const INDEX = `${HEAD}[[tool.uv.index]]\nurl = "https://pypi.zz.invalid/simple"\n`;
  const PINS = "--index-url https://pypi.zz.invalid/simple\nzz-new==1.0\n";
  const MARKS: Array<[string, string]> = [["never closed", "<<<<<<< ours\n# a\n=======\n# b\n"], ["its end alone", ">>>>>>> theirs\n"], ["its start alone", "<<<<<<< ours\n"]];
  it.each(MARKS.flatMap(([mark, text]) => [["pyproject.toml", mark, OWN + text], ["pyproject.toml", mark, INDEX + text], ["pyproject.toml", mark, `[tool.poetry.dependencies.zz-new]\ngit = "https://git.zz.invalid/a"\n${text}`], ["requirements.txt", mark, PINS + text], ["Pipfile", mark, `[[source]]\nurl = "https://pypi.zz.invalid/simple"\nname = "zz"\n\n[packages]\nzz-new = "*"\n${text}`]]))("the same for a merge conflict that is not whole: %s, %s", (file, _mark, text) => {
    const live = project({ [`svc/${file}`]: text });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toContain(path.join(root, "svc", file));
    expect(live.lookupPrivateReason("PyPI", "idna")).toBeNull();
  });

  it.each(MARKS)("such a conflict in a file that takes one package from the project's own folder: that one, and no other name in it: %s", (_mark, text) => {
    const live = project({ "svc/pyproject.toml": `[project]\nname = "app"\ndependencies = ["idna"]\n[tool.uv.sources]\nzz-new = { path = "." }\n${text}` });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toContain(path.join(root, "svc", "pyproject.toml"));
    expect(live.lookupPrivateReason("PyPI", "idna")).toBeNull();
  });

  it.each(MARKS)("such a conflict in files that name no source of their own withholds nothing: %s", (_mark, text) => {
    const live = project({ "svc/pyproject.toml": HEAD + text, "lib/requirements.txt": `zz-new==1.0\n${text}`, "app/Pipfile": `[[source]]\nurl = "https://pypi.org/simple"\nverify_ssl = true\nname = "pypi"\n\n[packages]\nzz-new = "*"\n${text}` });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toBeNull();
  });

  it("a long file of pins and hashes takes nothing from elsewhere: its packages are looked up", () => {
    const hashes = Array.from({ length: 30_000 }, (_, i) => `    --hash=sha256:${String(i).padStart(64, "0")}`).join(" \\\n");
    expect(project({ "svc/requirements.txt": `zz-new==1.0 \\\n${hashes}\n` }).lookupPrivateReason("PyPI", "zz-new")).toBeNull();
  });

  it("past the bytes looked through, every PyPI name is withheld, and no npm name", () => {
    const most = UNREAD_NAMES.bytes;
    UNREAD_NAMES.bytes = 1_000_000;
    try {
      const live = project({ "svc/pyproject.toml": OWN + PAD });
      expect(live.lookupPrivateReason("PyPI", "idna")).toContain(path.join(root, "svc", "pyproject.toml"));
      expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
      // Each file is counted: two of 600 KB are past it together.
      fs.writeFileSync(path.join(root, "svc/pyproject.toml"), OWN + PAD.slice(0, 600_000));
      expect(project({}).lookupPrivateReason("PyPI", "idna")).toBeNull();
      expect(project({ "lib/pyproject.toml": HEAD + PAD.slice(0, 600_000) }).lookupPrivateReason("PyPI", "idna")).not.toBeNull();
    } finally {
      UNREAD_NAMES.bytes = most;
    }
  });

  it("the same where a requirements file stands beside it", () => {
    const live = project({ "svc/requirements.txt": "six==1.16.0\n", "svc/pyproject.toml": OWN + NUL });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toContain(path.join(root, "svc", "pyproject.toml"));
  });

  it("a requirements file with no option in it can hide no index: nothing is withheld", () => {
    expect(project({ "svc/requirements.txt": `zz-new==1.0\n${NUL}` }).lookupPrivateReason("PyPI", "zz-new")).toBeNull();
  });

  it("once it is repaired and names no source, the name is looked up again", () => {
    const live = project({ "svc/requirements.txt": `--index-url https://pypi.zz.invalid/simple\nzz-new==1.0\n${NUL}` });
    expect(live.lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
    fs.writeFileSync(path.join(root, "svc/requirements.txt"), "zz-new==1.0\n");
    live.refreshPrivateRules();
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason("PyPI", "zz-new")).toBeNull();
  });
});

describe("a TOML key or header past the bound", () => {
  it.each([
    ["a header", `["${"tool.uv.".repeat(200)}"]\na = 1\n`],
    ["a header without dots", `[${"a".repeat(1_100)}]\na = 1\n`],
    ["a key", `${"a".repeat(1_100)} = 1\n`],
    ["a key in braces", `a = { ${"b".repeat(1_100)} = { c = 1 } }\n`],
  ])("is not read, and says why: %s", (_what, text) => {
    const read = tomlPaths(text);
    expect(read.unread).toMatch(/a key or a table header longer than 1,024 characters/);
    expect(read.bounded).toBe(true);
  });

  it("one within it is read, and a long value is no key", () => {
    expect(tomlPaths(`[${"a".repeat(900)}]\nb = "${"x".repeat(5_000)}"\n`).unread).toBeNull();
    expect(pythonTomlSettings(`[tool.uv]\nindex-url = "https://pypi.org/simple/${"x".repeat(2_000)}"\n`, "pyproject").unread).toBeNull();
  });
});
