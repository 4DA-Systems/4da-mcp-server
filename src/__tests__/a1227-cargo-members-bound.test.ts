// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, N9 (in 6.7.2 too): what reading a Cargo workspace's members may cost.
 *
 * A manifest may hold any number of `members` patterns, and two readers listed a folder again for each one: a 229 KB
 * Cargo.toml with 20,000 patterns over a folder of 4,000 entries listed that folder 20,000 times, and the server
 * answered nothing for 30 s (the reader of the private-source rules) on top of 6 s of the start-up walk (the scanner's
 * reader of direct dependencies). A folder is now listed once for all the patterns of one reading, and a root past
 * the bounds is not read for its members: the rules then treat its manifest as one that could not be read, never as
 * "no member names a private source".
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MAX_MEMBER_PATTERNS, MEMBER_MATCH_STEPS, WorkspaceMembersNotRead, cargoWorkspaceManifests, expandMemberGlob, type MemberWork } from "../live/private-configs.js";
import { manifestPrivateSources } from "../live/private-packages.js";
import { MAX_WORKSPACE_MEMBER_PATTERNS, cargoWorkspaceDeps } from "../project-manifests.js";

let dir: string;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const PKG = (name: string, deps = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${deps}`;
const ROOT = (patterns: string[]) => `[workspace]\nmembers = [${patterns.map((p) => JSON.stringify(p)).join(", ")}]\nresolver = "2"\n`;

beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-members-")));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("the bounds, as the documents state them", () => {
  it("1,024 patterns and 500,000 comparisons for the rules' reader; 1,024 patterns for the scanner's", () => {
    expect([MAX_MEMBER_PATTERNS, MEMBER_MATCH_STEPS, MAX_WORKSPACE_MEMBER_PATTERNS]).toEqual([1024, 500_000, 1024]);
  });
});

describe("the rules' reader (cargoWorkspaceManifests)", () => {
  it("one pattern more than the bound: the members are not read, and the reason says how many there were", () => {
    const patterns = Array.from({ length: MAX_MEMBER_PATTERNS + 1 }, (_, i) => `crates/m${i}`);
    let thrown: unknown;
    try {
      cargoWorkspaceManifests(dir, ROOT(patterns));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBeInstanceOf(WorkspaceMembersNotRead);
    expect((thrown as WorkspaceMembersNotRead).reason).toBe("lists 1,025 `members` patterns, more than the 1,024 this server reads for one workspace, so its members were not read");
  });

  it("at the bound every member is read", () => {
    write("crates/m0/Cargo.toml", PKG("m0"));
    write(`crates/m${MAX_MEMBER_PATTERNS - 1}/Cargo.toml`, PKG("last"));
    const patterns = Array.from({ length: MAX_MEMBER_PATTERNS }, (_, i) => `crates/m${i}`);
    expect(cargoWorkspaceManifests(dir, ROOT(patterns)).map((f) => path.relative(dir, f).replace(/\\/g, "/"))).toEqual(["crates/m0/Cargo.toml", `crates/m${MAX_MEMBER_PATTERNS - 1}/Cargo.toml`]);
  });

  it("patterns that take more comparisons than the bound: not read, with the reason", () => {
    const folders = 600;
    for (let i = 0; i < folders; i++) fs.mkdirSync(path.join(dir, "v", `d${i}`), { recursive: true });
    const patterns = Array.from({ length: Math.ceil(MEMBER_MATCH_STEPS / folders) + 1 }, (_, i) => `v/q${i}*`);
    expect(patterns.length).toBeLessThanOrEqual(MAX_MEMBER_PATTERNS);
    expect(() => cargoWorkspaceManifests(dir, ROOT(patterns))).toThrow(/has `members` patterns that take more than 500,000 comparisons against its folders/);
    // Under the bound the same folder is matched to the end.
    write("v/d7/Cargo.toml", PKG("d7"));
    expect(cargoWorkspaceManifests(dir, ROOT(["v/d7*", "v/x*", "v/d*7"])).map((f) => path.relative(dir, f).replace(/\\/g, "/"))).toEqual(["v/d7/Cargo.toml"]);
  });

  it("a folder is listed once for all the patterns of one reading, and each pattern still gets its own answer", () => {
    for (const name of ["alpha", "beta", "gamma"]) write(`crates/${name}/Cargo.toml`, PKG(name));
    const work: MemberWork = { listed: new Map(), steps: 0 };
    const shared = ["crates/a*", "crates/*a", "crates/b*", "crates/*", "crates/z*"].map((p) => expandMemberGlob(dir, p, work).map((d) => path.basename(d)).sort());
    expect(shared).toEqual([["alpha"], ["alpha", "beta", "gamma"], ["beta"], ["alpha", "beta", "gamma"], []]);
    expect([...work.listed.keys()]).toEqual([path.join(dir, "crates")]);
    // Five patterns over one folder of three: fifteen comparisons, one listing.
    expect(work.steps).toBe(15);
    // And alone, each pattern answers the same.
    expect(expandMemberGlob(dir, "crates/b*").map((d) => path.basename(d))).toEqual(["beta"]);
  });
});

describe("the private-source rules when the members were not read (manifestPrivateSources)", () => {
  const TOO_MANY = Array.from({ length: MAX_MEMBER_PATTERNS + 1 }, (_, i) => `crates/m${i}`);

  it("the root's manifest is said unread, with the reason: its members' sources are not known", () => {
    write("Cargo.toml", ROOT(TOO_MANY));
    write("crates/m3/Cargo.toml", PKG("m3", `[dependencies]\nzq-private-crate = { version = "1.0.0", registry = "zq" }\n`));
    const unread = manifestPrivateSources(dir, "crates.io").filter((p) => p.unread !== undefined);
    expect(unread.map((p) => [path.basename(p.file), p.unread])).toEqual([["Cargo.toml", "lists 1,025 `members` patterns, more than the 1,024 this server reads for one workspace, so its members were not read"]]);
  });

  it("a member below a workspace root that lists too many: that root is said unread", () => {
    write("Cargo.toml", ROOT(TOO_MANY));
    write("crates/m3/Cargo.toml", PKG("m3"));
    const unread = manifestPrivateSources(path.join(dir, "crates", "m3"), "crates.io").filter((p) => p.unread !== undefined);
    expect(unread.map((p) => path.relative(dir, p.file).replace(/\\/g, "/"))).toEqual(["Cargo.toml"]);
  });

  it("under the bound a member's private registry is read, as before", () => {
    write("Cargo.toml", ROOT(["crates/*"]));
    write("crates/m3/Cargo.toml", PKG("m3", `[dependencies]\nzq-private-crate = { version = "1.0.0", registry = "zq" }\n`));
    const found = manifestPrivateSources(dir, "crates.io");
    expect(found.filter((p) => p.unread !== undefined)).toEqual([]);
    expect(found.map((p) => p.name)).toContain("zq-private-crate");
  });
});

describe("the scanner's reader of direct dependencies (cargoWorkspaceDeps)", () => {
  it("reads the members of the first 1,024 patterns, and does not throw for more", () => {
    write("crates/early/Cargo.toml", PKG("early", `[dependencies]\nserde = "1"\n`));
    write("crates/late/Cargo.toml", PKG("late", `[dependencies]\ntokio = "1"\n`));
    const patterns = Array.from({ length: 3_000 }, (_, i) => (i === 10 ? "crates/early" : i === 1_500 ? "crates/late" : `none/n${i}*`));
    const got = cargoWorkspaceDeps(dir, ROOT(patterns));
    expect(got.deps).toContain("serde");
    expect(got.deps).not.toContain("tokio");
  });

  it("one folder under many patterns gives each pattern the folder's members", () => {
    for (const name of ["a", "b"]) write(`crates/${name}/Cargo.toml`, PKG(name, `[dependencies]\ndep-${name} = "1"\n`));
    const got = cargoWorkspaceDeps(dir, ROOT(["crates/*", "crates/*", "crates/*"]));
    expect(got.deps.sort()).toEqual(["dep-a", "dep-b"]);
  });
});
