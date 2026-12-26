// SPDX-License-Identifier: Apache-2.0
/**
 * Review RC of 2026-12-27, B3: a manifest with no lockfile, below the project's root, that was not read. The reader said
 * so (an entry with `unread` and its reason) and the caller dropped the entry, so a workspace in a subfolder with more
 * member patterns than this server reads was as one whose members name no private source: asked about by name, a
 * member's private crate went to OSV.dev and crates.io. A root manifest in that state withholds its names; so does this.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MAX_MEMBER_PATTERNS } from "../live/cargo-members.js";
import { LiveIntelligence } from "../live/index.js";
import { cargoTextNamesPrivate } from "../live/private-packages.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let dir: string;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
/** What this project says of a name it does not install, and the file it names as unread. */
const asked = (ecosystem: string, name: string): { why: string | null; file: string | null } => {
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(dir);
  live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  const why = live.lookupPrivateReason(ecosystem, name);
  return { why, file: why === null ? null : live.withheldUnreadableFile(why) };
};
const ROOT = (n: number) => `[workspace]\nmembers = [${Array.from({ length: n }, (_, i) => `"crates/m${i}"`).join(", ")}]\n`;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-unlocked-unread-")));
  fs.mkdirSync(path.join(dir, ".git"));
  write("package.json", '{"name":"app","version":"1.0.0"}');
  write("svc/crates/m3/Cargo.toml", '[package]\nname = "m3"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\n');
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("a Cargo.toml in a subfolder, with no lockfile", () => {
  it("whose members were not listed withholds every crate name, with the file and the reason", () => {
    write("svc/Cargo.toml", ROOT(MAX_MEMBER_PATTERNS + 1));
    const got = asked("crates.io", "zq-any");
    expect(got.why).toBe(`${path.join(dir, "svc", "Cargo.toml")} lists more than 2,048 different \`members\` patterns, more than this server reads for one workspace, so its members were not read: it may name a private registry or source for any crates.io package here, so none is treated as public`);
    expect(got.file).toBe(path.join(dir, "svc", "Cargo.toml"));
    // Its own ecosystem only.
    expect(asked("npm", "zq-any").why).toBeNull();
  });

  it("inside the bound withholds the names its members take from elsewhere, and no other", () => {
    write("svc/Cargo.toml", ROOT(MAX_MEMBER_PATTERNS));
    write("svc/crates/m3/Cargo.toml", '[package]\nname = "m3"\nversion = "0.1.0"\n[dependencies]\nzq-mine = { version = "1", registry = "zq" }\n');
    expect(asked("crates.io", "zq-mine").why).toContain('installs it from the "zq" registry');
    expect(asked("crates.io", "serde").why).toBeNull();
  });

  it("that nests past the bound says the bound, and withholds", () => {
    write("svc/Cargo.toml", `[package]\nname = "s"\n[dependencies]\nserde = "1"\n[package.metadata]\nx = ${"[".repeat(40)}${"]".repeat(40)}\n`);
    expect(asked("crates.io", "zq-any").why).toContain("svc" + path.sep + "Cargo.toml nests deeper than 32 levels");
  });

  it("that cannot be parsed withholds when its text names a source that is not public, and does not when it names none", () => {
    write("svc/Cargo.toml", '[package]\nname = = 3\n[workspace]\n[dependencies]\nserde = "1"\n');
    expect(asked("crates.io", "zq-any").why).toBeNull();
    write("svc/Cargo.toml", '[package]\nname = = 3\n[workspace]\n[dependencies]\nzq-a = { version = "1", registry = "zq" }\n');
    const got = asked("crates.io", "zq-any");
    expect(got.why).toContain("is not TOML this server reads, so its workspace's members are not known: it may name a private registry");
    expect(got.file).toBe(path.join(dir, "svc", "Cargo.toml"));
  });
});

it("the raw text of a manifest: which sources count as not public", () => {
  for (const line of ['a = { registry = "zq" }', 'registry-index = "sparse+https://cargo.zq.example/index/"', "\"registry\" = 'zq'", 'x.git = "https://git.zq.example/a/b"']) expect(cargoTextNamesPrivate(line), line).toBe(true);
  for (const line of ['registry = "crates-io"', 'registry-index = "https://index.crates.io/"', 'git = "https://github.com/serde-rs/serde"', 'my-registry = "zq"', 'serde = "1"']) expect(cargoTextNamesPrivate(line), line).toBe(false);
});

it("a manifest past the size this server reads is listed as unread, and withholds its ecosystem's names", () => {
  const before = process.env.FOURDA_MAX_LOCKFILE_BYTES;
  process.env.FOURDA_MAX_LOCKFILE_BYTES = "1000000";
  try {
    write("svc/Cargo.toml", `[package]\nname = "s"\n[dependencies]\nzq-a = { version = "1", registry = "zq" }\n#${"a".repeat(1024 * 1024)}\n`);
    expect(asked("crates.io", "zq-any").file).toBe(path.join(dir, "svc", "Cargo.toml"));
    write("tools/package.json", `{"name":"t","dependencies":{"zq-b":"git+https://git.zq.example/b"},"x":"${"a".repeat(1024 * 1024)}"}`);
    expect(asked("npm", "zq-any").file).toBe(path.join(dir, "tools", "package.json"));
  } finally {
    if (before === undefined) delete process.env.FOURDA_MAX_LOCKFILE_BYTES;
    else process.env.FOURDA_MAX_LOCKFILE_BYTES = before;
  }
});
