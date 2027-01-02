// SPDX-License-Identifier: Apache-2.0
/**
 * A workspace root whose one fault is an escape TOML does not have (a Windows path in double quotes): one reader of a Cargo.toml
 * passes it and the other refuses it, so its members were read by nobody and the private crate one of them takes was sent, where
 * 6.7.2 withholds it (review of 2027-01-02: 648 of 2,880 layouts). Such a root is one that is not TOML for both.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { isCargoToml } from "../live/cargo-members.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a0102-escape-")));
});
afterEach(() => {
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
});
/** Which of the private crate and the installed public one may be asked about. */
function open(files: Record<string, string>): string[] {
  for (const [file, text] of Object.entries({ ".git/HEAD": "ref: refs/heads/main\n", ...files })) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
  const live = new LiveIntelligence(null);
  try {
    const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
    live.initFromProjectTree(root, treeResolutionGroups(entries), discovery);
    return ["zq-g", "once_cell"].filter((name) => live.lookupPrivateReason("crates.io", name) === null);
  } finally {
    live.dispose();
  }
}
const workspace = (members: string, more = "") => `[workspace]\nmembers = [${members}]\n${more}`;
const described = (text: string) => `[workspace.package]\ndescription = "${text}"\n`;
const member = (dependency: string) => `[package]\nname = "m"\nversion = "1.0.0"\n[dependencies]\nonce_cell = "1"\n${dependency}\n`;
const block = (name: string, source = "") => `[[package]]\nname = "${name}"\nversion = "1.0.0"\n${source}\n`;
const CRATES_IO = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n';
const lock = (more = "") => `version = 4\n\n${block("m")}${block("once_cell", CRATES_IO)}${more}`;
const GIT = 'zq-g = { git = "https://zq.invalid/g" }';

describe("a workspace root with an escape TOML does not have", () => {
  const ROOTS: Array<[string, (pattern: string) => string]> = [
    ["a Windows path among its members", (pattern) => workspace(`"${pattern}", "old\\m"`)],
    ["one in a description", (pattern) => workspace(`"${pattern}"`, described("see C:\\core"))],
    ["a pattern in a tool's table", (pattern) => workspace(`"${pattern}"`, '[workspace.metadata]\nre = "\\d+"\n')],
  ];
  const LOCKS: Array<[string, string]> = [
    ["a lockfile without the crate", lock()],
    ["a lockfile older than the manifest, which has it from crates.io", lock(block("zq-g", CRATES_IO))],
  ];
  const rows = ROOTS.flatMap(([what, text]) => LOCKS.flatMap(([which, held]) => ["crates", "vendor"].map((dir) => [what, which, dir, text, held] as const)));
  it.each(rows)("%s, %s, the member in %s: its git crate is withheld, the public one is checked", (_what, _which, dir, text, held) => {
    expect(open({ "Cargo.toml": text(`${dir}/*`), "Cargo.lock": held, [`${dir}/m/Cargo.toml`]: member(GIT) })).toEqual(["once_cell"]);
  });

  it("the member by its Windows path alone", () => {
    expect(open({ "Cargo.toml": '[workspace]\nmembers = ["crates\\m"]\n', "Cargo.lock": lock(), "crates/m/Cargo.toml": member(GIT) })).toEqual(["once_cell"]);
  });

  it("a member its lines do not show, for an escape in the name: read by itself, though the lockfile holds the member", () => {
    expect(open({ "Cargo.toml": '[workspace]\nmembers = ["\\u0063rates/m", "old\\m"]\n', "Cargo.lock": lock(), "crates/m/Cargo.toml": member(GIT) })).toEqual(["once_cell"]);
  });

  it("the same root whole: both as the manifests say", () => {
    expect(open({ "Cargo.toml": workspace('"crates/*"', described("see C:\\\\core")), "Cargo.lock": lock(), "crates/m/Cargo.toml": member(GIT) })).toEqual(["once_cell"]);
  });

  it("is TOML for both readers, or for none", () => {
    expect([workspace('"a"'), workspace('"a"', described("C:\\\\x")), workspace('"a\\m"'), workspace('"a"', "x\n")].map(isCargoToml)).toEqual([true, true, false, false]);
  });
});
