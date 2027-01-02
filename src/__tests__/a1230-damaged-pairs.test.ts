// SPDX-License-Identifier: Apache-2.0
/**
 * A folder with a damaged Python file: the index may stand in any of its files and the name in any other, and a name the
 * folder takes from there is withheld whoever else installs it, as in 6.7.2 (2026-12-30).
 *
 * Seven looks at this release each found one more pair of files that sent a name. Every pair was then tried, with each kind
 * of damage in each file, beside 6.7.2 (5,198 layouts: 709 sent a name 6.7.2 withholds). This is that table, one kind of
 * damage and one file to a pair in turn. Nothing is sent: no request is made here. Made-up names carry `zz`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-pairs-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});

const URL_ = "https://pypi.zz.invalid/simple";
/** A file's text; of a pyproject.toml what stands in [project], and the tables after it. */
type Files = Record<string, string | [string, string]>;
const SOURCES: Record<string, Files> = {
  "--index-url": { "requirements.txt": `--index-url ${URL_}\n` },
  "--extra-index-url": { "requirements.txt": `--extra-index-url ${URL_}\n` },
  "--find-links": { "requirements.txt": "--find-links https://zz.invalid/links\n" },
  "an included file": { "requirements.txt": "-r common.in\n", "common.in": `--index-url ${URL_}\n` },
  "a constraints file": { "requirements.txt": "-c cons.txt\n", "cons.txt": `--index-url ${URL_}\n` },
  "requirements/": { "requirements/base.txt": `--index-url ${URL_}\n` },
  "requirements-dev.txt": { "requirements-dev.txt": `--index-url ${URL_}\n` },
  "tool.uv.index": { "pyproject.toml": ["", `[[tool.uv.index]]\nurl = "${URL_}"\ndefault = true\n`] },
  "uv.toml": { "uv.toml": `index-url = "${URL_}"\n` },
  "tool.poetry.source": { "pyproject.toml": ["", `[[tool.poetry.source]]\nname = "zz"\nurl = "${URL_}"\n`] },
  "tool.pdm.source": { "pyproject.toml": ["", `[[tool.pdm.source]]\nname = "pypi"\nurl = "${URL_}"\n`] },
  Pipfile: { Pipfile: ["", `[[source]]\nurl = "${URL_}"\nname = "zz"\n`] },
  "tool.uv.sources": { "pyproject.toml": ["", '[tool.uv.sources]\nzz-new = { git = "https://git.zz.invalid/a" }\n'] },
};
const table = (source: string) => `[[package]]\nname = "zz-new"\nversion = "1.0"\n${source}\n`;
const NAMES: Record<string, Files> = {
  "a pin": { "requirements.txt": "zz-new==1.0\n" },
  "a pin with hashes": { "requirements.txt": "zz-new==1.0 \\\n    --hash=sha256:aa \\\n    --hash=sha256:bb\n" },
  "an included file": { "requirements.txt": "-r more.in\n", "more.in": "zz-new\n" },
  "requirements-dev.txt": { "requirements-dev.txt": "zz-new==1.0\n" },
  "requirements/": { "requirements/base.txt": "zz-new\n" },
  "project.dependencies": { "pyproject.toml": ['dependencies = ["zz-new>=1"]\n', ""] },
  "an extra": { "pyproject.toml": ["", '[project.optional-dependencies]\nx = ["zz-new"]\n'] },
  "a group": { "pyproject.toml": ["", '[dependency-groups]\ndev = ["zz-new"]\n'] },
  "Poetry's": { "pyproject.toml": ["", '[tool.poetry.dependencies]\nzz-new = "^1.0"\n'] },
  "uv.lock": { "uv.lock": table(`source = { registry = "${URL_}" }`) },
  "poetry.lock": { "poetry.lock": table(`[package.source]\ntype = "legacy"\nurl = "${URL_}"\nreference = "zz"`) },
  "pdm.lock": { "pdm.lock": table("") },
  "Pipfile.lock": { "Pipfile.lock": JSON.stringify({ _meta: { sources: [{ name: "zz", url: URL_ }] }, default: { "zz-new": { version: "==1.0", index: "zz" } }, develop: {} }, null, 1) + "\n" },
};
const NUL = "\0\0\0\0";
const DAMAGE: ReadonlyArray<(text: string) => string | Buffer> = [
  (text) => text + NUL,
  (text) => `${text}<<<<<<< ours\n`,
  (text) => Buffer.concat([Buffer.from(text), Buffer.from("x==1\r\n", "utf16le")]),
  (text) => `>>>>>>> theirs\n${text}`,
];

function merged(...all: Files[]): Record<string, string> {
  const parts = new Map<string, [string, string]>();
  for (const files of all) {
    for (const [file, text] of Object.entries(files)) {
      const [head, rest] = parts.get(file) ?? ["", ""];
      parts.set(file, typeof text === "string" ? [head, rest + text] : [head + text[0], rest + text[1]]);
    }
  }
  return Object.fromEntries([...parts].map(([file, [head, rest]]) => [file, `${file === "pyproject.toml" ? '[project]\nname = "app"\nversion = "1"\n' : ""}${head}${rest}`]));
}

function reasons(files: Record<string, string | Buffer>): { own: string | null; other: string | null } {
  fs.rmSync(root, { recursive: true, force: true });
  resetPrivateGuard();
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "idna==3.7\nzz-new==1.0\n", ...Object.fromEntries(Object.entries(files).map(([file, text]) => [`svc/${file}`, text])) })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(root);
  live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
  const out = { own: live.lookupPrivateReason("PyPI", "zz-new"), other: live.lookupPrivateReason("PyPI", "idna") };
  live.dispose();
  return out;
}

describe("the source in one file of a folder, the name in another, and one of them damaged", () => {
  let turn = 0;
  const lockOfOneItsOwn = new Set(["uv.lock", "poetry.lock", "Pipfile.lock"]);
  for (const [source, from] of Object.entries(SOURCES)) {
    it(`${source}: the name is withheld wherever it stands, and no other`, () => {
      for (const [where, name] of Object.entries(NAMES)) {
        const files = merged(from, name);
        const at = Object.keys(files);
        // One kind of damage in one file to a pair, both moving on from pair to pair.
        for (const [i, damage] of DAMAGE.entries()) {
          if ((i + turn) % DAMAGE.length !== 0) continue;
          const file = at[(turn + (turn >> 2)) % at.length];
          const { own, other } = reasons({ ...files, [file]: damage(files[file]) });
          const layout = `${source} + ${where}, ${file} damaged (${i})`;
          expect(own, layout).not.toBeNull();
          expect(other, layout).toBeNull();
        }
        turn++;
      }
    });
  }

  it("with no source of its own a damaged folder withholds nothing the root installs", () => {
    for (const [where, name] of Object.entries(NAMES)) {
      if (lockOfOneItsOwn.has(where)) continue;
      const files = merged(name);
      for (const file of Object.keys(files)) if (/\.(?:txt|in)$|pdm\.lock$/.test(file)) expect(reasons({ ...files, [file]: files[file] + NUL }).own, `${where}, ${file} damaged`).toBeNull();
    }
  });
});
