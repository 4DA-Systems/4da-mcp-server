// SPDX-License-Identifier: Apache-2.0
/**
 * Five places where a reader went past a private source without a word (review of 2027-01-02; 6.7.2 withheld each): a bracket inside quotes
 * in `.yarnrc.yml`, a `members` pattern that leads cargo nowhere, a member's folder whose name holds a mark, a requirements line that ends
 * in a stray `\`, and a module of a go.work whose own go.mod holds NULs.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { strayedMembers } from "../live/cargo-members.js";
import { readRequirementsFile } from "../live/lockfile-parsers-pygo.js";
import type { LockfileProblem } from "../live/lockfile-types.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { parseYamlLines } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a0102-lost-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
/** Which of `names` may be asked about in a project of these files. */
function open(ecosystem: string, names: string[], files: Record<string, string>): string[] {
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  try {
    const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
    live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
    return names.filter((name) => live.lookupPrivateReason(ecosystem, name) === null);
  } finally {
    live.dispose();
  }
}

describe("a flow value in .yarnrc.yml with a bracket that is text, or that never closes", () => {
  const SERVER = "npmRegistryServer: https://zq.invalid/npm";
  const npm = (yarnrc: string) => open("npm", ["ms"], { "package.json": '{"name":"app","dependencies":{"ms":"^2.1.3"}}', ".yarnrc.yml": yarnrc });
  const values: Record<string, string> = {
    "a bracket in double quotes": '[{text: "request to [", level: discard}]',
    "one in single quotes": "['request to [']",
    "one after an escaped quote": '["a \\" ["]',
    "one after a doubled quote": "['it''s [']",
    "one in quotes on a line of its own": '[\n  "a [",\n  "b"]',
    "a bracket that is lost": "[false",
    "a quote that is lost": '["a]',
  };
  for (const [name, value] of Object.entries(values)) {
    it(`${name}: the private registry below it is read`, () => {
      expect(npm(`logFilters: ${value}\n${SERVER}\n`)).toEqual([]);
    });
  }
  it("a registry inside a document that is one mapping and does not close", () => {
    expect(npm('{enableScripts: [false, npmRegistryServer: "https://zq.invalid/npm"}\n')).toEqual([]);
  });
  it("a registry after a value that closed too early", () => {
    expect(npm('a: [b]] npmRegistryServer: "https://zq.invalid/npm"\n')).toEqual([]);
  });
  it("the same values above the public registry withhold nothing", () => {
    for (const value of Object.values(values)) expect(npm(`logFilters: ${value}\nnpmRegistryServer: https://registry.npmjs.org\n`), value).toEqual(["ms"]);
  });
  it("an apostrophe inside a word opens no quote: what follows the value is read, with nothing left over", () => {
    expect(parseYamlLines("a: [don't, {b: c}]\nd: e\n")).toEqual({ map: { a: ["don't", { b: "c" }], d: "e" }, skipped: [], unread: null });
  });
  it("a bracket in quotes, after an escaped quote too, is part of the value: nothing is left over", () => {
    expect(parseYamlLines('a: ["b [", c]\nd: e\n')).toEqual({ map: { a: ["b [", "c"], d: "e" }, skipped: [], unread: null });
    expect(parseYamlLines('a: ["b \\" [", c]\nd: e\n')).toEqual({ map: { a: ['b " [', "c"], d: "e" }, skipped: [], unread: null });
  });
  it("a list closed by the wrong bracket: what it swallowed is looked at", () => {
    expect(npm('a: [b} npmRegistryServer: "https://zq.invalid/npm"\n')).toEqual([]);
  });
  it("many values that never close are passed over once", () => {
    const started = process.cpuUsage();
    parseYamlLines("a: [\n".repeat(20_000));
    expect(process.cpuUsage(started).user / 1000).toBeLessThan(5_000);
  });
});

describe("a Cargo member its root does not show", () => {
  const CRATES_IO = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const LOCK = `version = 4\n\n[[package]]\nname = "m"\nversion = "1.0.0"\n\n[[package]]\nname = "once_cell"\nversion = "1.0.0"\n${CRATES_IO}`;
  const cargo = (folder: string, text: string) =>
    open("crates.io", ["zq-g", "once_cell"], {
      "Cargo.toml": text,
      "Cargo.lock": LOCK,
      [`${folder}/Cargo.toml`]: '[package]\nname = "m"\nversion = "1.0.0"\n[dependencies]\nonce_cell = "1"\nzq-g = { git = "https://zq.invalid/g" }\n',
    });
  for (const folder of ["crates", "vendor"]) {
    for (const pattern of [`/${folder}/*`, `\\${folder}\\m`, `${folder}/***`, `${folder}/**m`]) {
      it(`${pattern}: its git crate is withheld, the installed one is not`, () => {
        expect(cargo(`${folder}/m`, `[workspace]\nmembers = ['${pattern}']\n`)).toEqual(["once_cell"]);
      });
    }
  }
  for (const name of ["it's", "a,b", "a=b", "a[1]"]) {
    it(`a folder named ${name} in a root that is not TOML`, () => {
      expect(cargo(`vendor/${name}`, `[workspace]\nmembers = ["vendor/${name}"]\nx\n`)).toEqual(["once_cell"]);
    });
  }
  it("an ordinary pattern is not listed a second time", () => {
    expect(strayedMembers(["crates/*", "crates/**/m", "**", "a/b", "./x", "", "/"])).toEqual([]);
    expect(strayedMembers(["/a/*", "//a", "a/***/b"])).toEqual(["a/*", "a", "a/*/b"]);
  });
});

describe("a requirements line that ends in a stray backslash", () => {
  const python = (text: string, more = "zq-i @ https://zq.invalid/i-1.0.zip\n") => open("PyPI", ["zq-e", "zq-i", "idna"], { "requirements.txt": text, "req/more.txt": more });
  it("an editable git package above a file it includes: both stay private", () => {
    expect(python("-e git+https://zq.invalid/e.git#egg=zq-e\\\n-r req/more.txt\nidna==3.7\n")).toEqual(["idna"]);
  });
  it("a private index in the file it includes: every name is withheld, as with no backslash", () => {
    for (const option of ["-r", "-c"]) {
      for (const end of ["\\\n", "\n"]) expect(python(`-e git+https://zq.invalid/e.git#egg=zq-e${end}${option} req/more.txt\nidna==3.7\n`, "--index-url https://zq.invalid/simple\n"), option + end).toEqual([]);
    }
  });
  it("a direct reference on the line that is taken in", () => {
    expect(python("idna==3.7\\\nzq-i @ https://zq.invalid/i-1.0.zip\n")).not.toContain("zq-i");
  });
  it("a file named on a line that was taken in, and not there or outside the project: nothing is said of it", () => {
    for (const target of ["missing.txt", "../outside.txt", "https://zq.invalid/r.txt"]) {
      const file = path.join(root, "requirements.txt");
      fs.writeFileSync(file, `idna==3.7 \\\n-r ${target}\n`);
      const problems: LockfileProblem[] = [];
      readRequirementsFile(file, new Set(), root, problems);
      expect(problems, target).toEqual([]);
    }
  });
  it("a hash on the next line, and a hidden file that is not there, withhold nothing", () => {
    expect(python("idna==3.7 \\\n    --hash=sha256:aa\n")).toContain("idna");
    expect(open("PyPI", ["idna", "flask"], { "requirements.txt": "idna==3.7 \\\n-r missing.txt\n" })).toEqual(["idna", "flask"]);
  });
});

it("a module of a go.work whose own go.mod holds NULs: what the go.work replaces by a folder stays private", () => {
  const files = {
    "go.work": "go 1.22\n\nuse ./a\n\nreplace example.com/zq-w => ../w\n",
    "a/go.mod": "module example.com/zq-a\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\nrequire example.com/zq-w v1.0.0\0\n",
  };
  expect(open("Go", ["example.com/zq-w", "github.com/pkg/errors"], files)).toEqual(["github.com/pkg/errors"]);
});
