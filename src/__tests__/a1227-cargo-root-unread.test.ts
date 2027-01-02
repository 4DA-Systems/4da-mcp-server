// SPDX-License-Identifier: Apache-2.0
/**
 * A Cargo workspace root that declares nothing itself (the lead's check of 2026-12-27, L12).
 *
 * The private-source rules read a root's members: a crate a member takes from a private registry is never sent. They
 * read the roots they are given: the project's own, when it is a group, and the manifests with no lockfile that the
 * walk lists. A root that declares no dependency itself (a virtual one, the usual kind) was neither when
 *
 * - its members could not be listed (more than 2,048 patterns, a pattern cargo itself stops at, on Windows a part
 *   that ends in a dot): the scanner found no dependency, so the root was no group, the rules never read it, and
 *   never learned that its members were unread. 6.7.2, which read what it could of such a list, withheld the crate;
 * - it is in a subfolder: listed only for the dependency lines of its own text, it had none, and a member in a
 *   folder the walk does not enter (`vendor/`, `target/`) was reached by nothing (in 6.7.2 too).
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { setPathReachPlatformForTests } from "../path-reach.js";
import { cargoWorkspaceDeps } from "../project-manifests.js";
import { scanCurrentProject } from "../project-scanner.js";
import { scanProjectTree } from "../project-tree.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask } = requestsOfLayouts();
const MEMBER = `[package]\nname = "zqp-m"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nzq-inner = { version = "1", registry = "zq" }\n`;
const PUBLIC_MEMBER = `[package]\nname = "zqp-m"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nserde = "1"\n`;
const root = (members: string[]) => `[workspace]\nmembers = ${JSON.stringify(members)}\nresolver = "2"\n`;
const MANY = ["vendor/m", ...Array.from({ length: 2_049 }, (_, i) => `p${i}`)];
const reasons = (answers: string, name: string): string => {
  const found: string[] = [];
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) value.forEach(walk);
    else if (value && typeof value === "object") {
      const o = value as Record<string, unknown>;
      if (o.package === name && typeof o.reason === "string") found.push(o.reason);
      Object.values(o).forEach(walk);
    }
  };
  walk(JSON.parse(answers));
  return found.join("\n");
};

afterEach(() => setPathReachPlatformForTests(null));

describe("a virtual workspace root whose members could not be listed", () => {
  it.each<[string, string[], RegExp, NodeJS.Platform | null]>([
    ["more patterns than are read", MANY, /more than 2,048 different `members` patterns/, null],
    ["a pattern cargo itself stops at", ["vendor/m", "a**"], /cargo itself stops at/, null],
    ["on Windows, a part that ends in a dot", ["vendor/m."], /ends in a dot or a blank/, "win32"],
  ])("%s: a private crate of a member is never sent, and the check says why the root was not read", async (_name, members, why, platform) => {
    if (platform) setPathReachPlatformForTests(platform);
    const got = await ask({ files: { "Cargo.toml": root(members), "vendor/m/Cargo.toml": MEMBER } }, "crates.io", ["zq-inner", "zq-new"]);
    expect(got.sent).toEqual([]);
    // A crate that no file names: the root may. The one a member names: by that member, where the rest of the list is read.
    const said = reasons(got.answers, "zq-new");
    expect(said).toContain("NOT CHECKED (unreadable file)");
    expect(said).toMatch(why);
    if (members.includes("vendor/m")) expect(reasons(got.answers, "zq-inner")).toContain('installs it from the "zq" registry');
    else expect(reasons(got.answers, "zq-inner")).toMatch(why);
  });

  it("the scanner keeps such a root as a Rust project, and no other root that declares nothing", () => {
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-root-unread-")));
    try {
      const put = (rel: string, text: string) => {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), text);
      };
      put("stops/Cargo.toml", root(["m", "a**"]));
      put("stops/m/Cargo.toml", MEMBER);
      put("empty/Cargo.toml", root([]));
      put("read/Cargo.toml", root(["m"]));
      put("read/m/Cargo.toml", `[package]\nname = "zqp-m"\nversion = "0.1.0"\n`);
      expect(cargoWorkspaceDeps(path.join(dir, "stops"), root(["m", "a**"]))).toEqual({ deps: [], devDeps: [], membersNotRead: true });
      expect(cargoWorkspaceDeps(path.join(dir, "read"), root(["m"]))).toEqual({ deps: [], devDeps: [] });
      expect(scanCurrentProject(path.join(dir, "stops")).depsByEcosystem.rust).toEqual({ deps: [], devDeps: [] });
      expect(scanCurrentProject(path.join(dir, "empty")).depsByEcosystem.rust).toBeUndefined();
      expect(scanCurrentProject(path.join(dir, "read")).depsByEcosystem.rust).toBeUndefined();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("a virtual workspace root in a subfolder, with no lockfile", () => {
  const ROOT_PKG = `{ "name": "root", "version": "1.0.0", "private": true }`;

  it.each<[string, string]>([
    ["the table", root(["vendor/m"])],
    ["a dotted key", `workspace.members = ["vendor/m"]\n`],
    ["a quoted table name", `["workspace"]\nmembers = ["vendor/m"]\n`],
  ])("written as %s: a member in a folder the walk does not enter is read through it, and its private crate is never sent", async (_name, text) => {
    const got = await ask({ files: { "package.json": ROOT_PKG, "tools/ws/Cargo.toml": text, "tools/ws/vendor/m/Cargo.toml": MEMBER } }, "crates.io", ["zq-inner"]);
    expect(got.sent).toEqual([]);
    expect(reasons(got.answers, "zq-inner")).toContain('installs it from the "zq" registry');
  });

  it("whose members could not be listed: the same, with why", async () => {
    const got = await ask({ files: { "package.json": ROOT_PKG, "tools/ws/Cargo.toml": root(["vendor/m", "a**"]), "tools/ws/vendor/m/Cargo.toml": MEMBER } }, "crates.io", ["zq-inner", "zq-new"]);
    expect(got.sent).toEqual([]);
    expect(reasons(got.answers, "zq-inner")).toContain('installs it from the "zq" registry');
    expect(reasons(got.answers, "zq-new")).toMatch(/cargo itself stops at/);
  });

  it.each<[string, Record<string, string>]>([
    ["its members declare public crates only", { "tools/ws/Cargo.toml": root(["vendor/m"]), "tools/ws/vendor/m/Cargo.toml": PUBLIC_MEMBER }],
    ["it has no members", { "tools/ws/Cargo.toml": root([]) }],
    ["there is no workspace at all", { "tools/ws/Cargo.toml": `[package]\nname = "zqp-solo"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n` }],
  ])("%s: a crate is looked up, as before", async (_name, files) => {
    const got = await ask({ files: { "package.json": ROOT_PKG, ...files } }, "crates.io", ["serde"]);
    expect(got.naming("serde").length).toBeGreaterThan(0);
  });

  it("the walk lists such a root for the rules, and none that has no workspace table", () => {
    const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-root-listed-")));
    try {
      const put = (rel: string, text: string) => {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), text);
      };
      put("package.json", ROOT_PKG);
      put("a/Cargo.toml", root(["vendor/m"]));
      put("b/Cargo.toml", `workspace.members = ["x"]\n`);
      put("c/Cargo.toml", `[package]\nname = "zqp-c"\nversion = "0.1.0"\n`);
      put("d/Cargo.toml", `[workspace]\n`);
      // The word is there and a table is, and neither is a workspace table: a comment, and a package's `workspace` key.
      put("e/Cargo.toml", `# not a workspace\n[package]\nname = "zqp-e"\nversion = "0.1.0"\n`);
      put("f/Cargo.toml", `[package]\nname = "zqp-f"\nversion = "0.1.0"\nworkspace = "../a"\n`);
      const listed = (scanProjectTree(dir).discovery?.unlockedManifests ?? []).map((m) => `${m.path}:${m.dependencies}`).sort();
      expect(listed).toEqual(["a/Cargo.toml:0", "b/Cargo.toml:0"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
