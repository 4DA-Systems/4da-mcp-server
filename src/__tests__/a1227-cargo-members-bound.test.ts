// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, N9 (in 6.7.2 too): what reading a Cargo workspace's members may cost.
 *
 * A manifest may hold any number of `members` patterns, and two readers listed a folder again for each one: a 229 KB
 * Cargo.toml with 20,000 patterns over a folder of 4,000 entries listed that folder 20,000 times, and the server
 * answered nothing for 30 s (the reader of the private-source rules) on top of 6 s of the start-up walk (the scanner's
 * reader of direct dependencies). Both read the one expansion now (cargo-members.ts, whose own bounds and costs are
 * held by a1227-cargo-members), and a root past a bound is not read for its members: the rules then treat its manifest
 * as one that could not be read, never as "no member names a private source".
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MAX_MEMBER_PATTERNS } from "../live/cargo-members.js";
import { cargoWorkspaceManifests } from "../live/private-configs.js";
import { memberManifests } from "../live/cargo-precise.js";
import { manifestPrivateSources, type CargoRootsRead } from "../live/private-packages.js";
import { cargoWorkspaceDeps } from "../project-manifests.js";
import { projectCargoFeatures } from "../tools/upgrade-impact-features.js";
import { workspaceOwnNames } from "../tools/upgrade-plan-runnable.js";
import { unusedLockWords } from "../tools/upgrade-planner-cargo-steps.js";

let dir: string;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const PKG = (name: string, deps = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${deps}`;
const ROOT = (patterns: string[]) => `[workspace]\nmembers = [${patterns.map((p) => JSON.stringify(p)).join(", ")}]\nresolver = "2"\n`;

beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-members-")));
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("many patterns that each match many members (review RC of 2026-12-27, B2)", () => {
  // 100 times "v/*" over 480 members, a manifest of 723 bytes, held the server for 65 s, and 1,024 times for more than
  // 400 s, inside every bound of that day: each pattern looked at, and read, every member again. The test's own time
  // limit is what fails when that comes back.
  it("each member is looked at once by the rules' reader and read once by the scanner's", () => {
    for (let i = 0; i < 480; i++) write(`v/m${i}/Cargo.toml`, PKG(`m${i}`, `[dependencies]\ndep-${i} = "1"\n`));
    const same = ROOT(Array(1_024).fill("v/*"));
    expect(cargoWorkspaceManifests(dir, same).length).toBe(480);
    expect(cargoWorkspaceDeps(dir, same).deps.length).toBe(480);
    // And written so that no two are the same text.
    const each = ROOT(Array.from({ length: 200 }, (_, i) => `v/${"./".repeat(i)}*`));
    expect(cargoWorkspaceManifests(dir, each).length).toBe(480);
    expect(cargoWorkspaceDeps(dir, each).deps.length).toBe(480);
  }, 20_000);

  it("every member is read, past the 500th too (B4)", () => {
    for (let i = 0; i < 600; i++) write(`v/m${i}/Cargo.toml`, PKG(`m${i}`, `[dependencies]\nzq-${i} = { version = "1", registry = "zq" }\n`));
    write("Cargo.toml", ROOT(["v/*"]));
    expect(cargoWorkspaceManifests(dir, ROOT(["v/*"])).length).toBe(600);
    expect(manifestPrivateSources(dir, "crates.io").filter((p) => /^zq-/.test(p.name)).length).toBe(600);
  }, 20_000);

  it("a class names the members cargo names: their private crates are read (L4)", () => {
    for (const name of ["alpha", "beta"]) write(`crates/${name}/Cargo.toml`, PKG(name, `[dependencies]\n${name}-zq = { version = "1", registry = "zq" }\n`));
    const found = (pattern: string) => {
      write("Cargo.toml", ROOT([pattern]));
      return manifestPrivateSources(dir, "crates.io").map((p) => p.name).filter((n) => n.endsWith("-zq")).sort();
    };
    expect(found("crates/[ab]*")).toEqual(["alpha-zq", "beta-zq"]);
    expect(found("crates/[a]lpha")).toEqual(["alpha-zq"]);
    expect(found("crates/[!z]*")).toEqual(["alpha-zq", "beta-zq"]);
  });
});

describe("the private-source rules when the members were not read (manifestPrivateSources)", () => {
  const TOO_MANY = Array.from({ length: MAX_MEMBER_PATTERNS + 1 }, (_, i) => `crates/m${i}`);

  it("the root's manifest is said unread, with the reason: its members' sources are not known", () => {
    write("Cargo.toml", ROOT(TOO_MANY));
    write("crates/m3/Cargo.toml", PKG("m3", `[dependencies]\nzq-private-crate = { version = "1.0.0", registry = "zq" }\n`));
    const unread = manifestPrivateSources(dir, "crates.io").filter((p) => p.unread !== undefined);
    expect(unread.map((p) => [path.basename(p.file), p.unread])).toEqual([["Cargo.toml", "lists more than 2,048 different `members` patterns, more than this server reads for one workspace, so its members were not read"]]);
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
  it("past a bound no member's dependency is called direct, the root's own are, and it does not throw", () => {
    write("crates/early/Cargo.toml", PKG("early", `[dependencies]\nserde = "1"\n`));
    const root = (n: number) => `${ROOT(["crates/early", ...Array.from({ length: n - 1 }, (_, i) => `none/n${i}`)])}\n[workspace.dependencies]\nitoa = "1"\n`;
    expect(cargoWorkspaceDeps(dir, root(MAX_MEMBER_PATTERNS)).deps.sort()).toEqual(["itoa", "serde"]);
    expect(cargoWorkspaceDeps(dir, root(MAX_MEMBER_PATTERNS + 1)).deps).toEqual(["itoa"]);
  });

  it("one folder under many patterns gives each pattern the folder's members", () => {
    for (const name of ["a", "b"]) write(`crates/${name}/Cargo.toml`, PKG(name, `[dependencies]\ndep-${name} = "1"\n`));
    const got = cargoWorkspaceDeps(dir, ROOT(["crates/*", "crates/*", "crates/*"]));
    expect(got.deps.sort()).toEqual(["dep-a", "dep-b"]);
  });
});

describe("every other reader takes its members from the same reading", () => {
  const PRIVATE = (name: string) => PKG(name, `[dependencies]\n${name}-zq = { version = "1", registry = "zq" }\n`);
  const names = (list: Array<{ name: string }>) => list.map((p) => p.name).filter((n) => n.endsWith("-zq")).sort();

  it("the rules read a member above the workspace root when it is inside the folder this server reads, and not when it is outside", () => {
    write("ws/Cargo.toml", ROOT(["a", "../shared"]));
    write("ws/a/Cargo.toml", PRIVATE("a"));
    write("shared/Cargo.toml", PRIVATE("shared"));
    expect(names(manifestPrivateSources(path.join(dir, "ws"), "crates.io", { within: dir }))).toEqual(["a-zq", "shared-zq"]);
    expect(names(manifestPrivateSources(path.join(dir, "ws"), "crates.io"))).toEqual(["a-zq"]);
  });

  it("a workspace root above several manifests is read once for all of them", () => {
    write("Cargo.toml", ROOT(["crates/*"]));
    for (const m of ["a", "b"]) write(`crates/${m}/Cargo.toml`, PRIVATE(m));
    const roots: CargoRootsRead = new Map();
    const read = (m: string) => names(manifestPrivateSources(path.join(dir, "crates", m), "crates.io", { roots }));
    expect(read("a")).toEqual(["a-zq", "a-zq", "b-zq"]);
    const first = roots.get(dir)?.entries;
    expect(first?.length).toBeGreaterThan(0);
    expect(read("b")).toEqual(["a-zq", "b-zq", "b-zq"]);
    expect(roots.get(dir)?.entries).toBe(first);
  });

  // Left open by the members rewrite and closed by the lead: the readers passed such a member over without a word.
  // A link to another machine on Windows; elsewhere a link into /dev, which a reader of project files does not follow.
  const FAR = process.platform === "win32" ? "\\\\192.0.2.92\\share\\far" : "/dev/fd";
  const farLink = (rel: string): boolean => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    try {
      fs.symlinkSync(FAR, path.join(dir, rel), "dir");
      return true;
    } catch {
      return false; // No right to make a symbolic link on this account.
    }
  };

  it("a member behind a link that is not followed: the members are not known, and the workspace's crates are withheld", () => {
    write("Cargo.toml", ROOT(["crates/*"]));
    write("crates/a/Cargo.toml", PRIVATE("a"));
    if (!farLink("crates/far")) return;
    expect(() => cargoWorkspaceManifests(dir, ROOT(["crates/*"]))).toThrow(/behind a link this server does not follow \(.*far\), so its members are not known/);
    const read = manifestPrivateSources(dir, "crates.io");
    expect(read.filter((e) => e.unread !== undefined).map((e) => e.unread)).toEqual([expect.stringContaining("behind a link this server does not follow")]);
    // Written out as a path, the same.
    expect(() => cargoWorkspaceManifests(dir, ROOT(["crates/far"]))).toThrow(/behind a link this server does not follow/);
  });

  it("a link in a listed folder that no pattern names is no member: the others are read", () => {
    write("Cargo.toml", ROOT(["crates/a*"]));
    write("crates/a/Cargo.toml", PRIVATE("a"));
    if (!farLink("crates/far")) return;
    expect(cargoWorkspaceManifests(dir, ROOT(["crates/a*"])).map((f) => path.basename(path.dirname(f)))).toEqual(["a"]);
    expect(names(manifestPrivateSources(dir, "crates.io"))).toEqual(["a-zq"]);
  });

  it.runIf(process.platform === "win32")("a workspace whose own folder is not listed says so (no mutant holds this line: only Windows reaches it)", () => {
    if (!farLink("far")) return;
    expect(() => cargoWorkspaceManifests(path.join(dir, "far", "ws"), ROOT(["*"]))).toThrow(/that was not listed .*so its members are not known/);
  });

  it("the scanner reads no member that is a link out of the project", () => {
    write("ws/a/Cargo.toml", PKG("a", '[dependencies]\nserde = "1"\n'));
    write("outside/Cargo.toml", PKG("o", '[dependencies]\nzq-outside = "1"\n'));
    fs.symlinkSync(path.join(dir, "outside"), path.join(dir, "ws", "l"), process.platform === "win32" ? "junction" : "dir");
    expect(cargoWorkspaceDeps(path.join(dir, "ws"), ROOT(["*"])).deps).toEqual(["serde"]);
    // Nor one in a folder behind such a link, by a pattern or written out (its own folder is no link).
    write("outside/in/Cargo.toml", PKG("i", '[dependencies]\nzq-inner = "1"\n'));
    for (const pattern of ["l/*", "l/in", "*/in", "[l]/*"]) expect(cargoWorkspaceDeps(path.join(dir, "ws"), ROOT(["a", pattern])).deps, pattern).toEqual(["serde"]);
  });

  it("the planner and upgrade_impact see the members a class names", () => {
    write("Cargo.toml", ROOT(["crates/[ab]*"]));
    write("crates/alpha/Cargo.toml", PKG("alpha", '[dependencies]\nreqwest = { version = "0.12", features = ["rustls-tls"] }\n'));
    write("crates/other/Cargo.toml", PKG("other"));
    expect([...memberManifests(dir).members.keys()]).toEqual(["alpha"]);
    expect([...(workspaceOwnNames(dir, []).get("crates.io") ?? [])]).toEqual(["alpha"]);
    expect(projectCargoFeatures(dir, "reqwest", [])).toEqual(["rustls-tls"]);
  });

  it("a member's own Cargo.lock is not the one cargo uses; where the members are not known, nothing is said against it", () => {
    write("Cargo.lock", "version = 4\n");
    write("crates/alpha/Cargo.toml", PKG("alpha"));
    write("crates/alpha/Cargo.lock", "version = 4\n");
    write("Cargo.toml", ROOT(["crates/[a]*"]));
    expect(unusedLockWords(dir, "crates/alpha")).toMatch(/^crates\/alpha is a member of the workspace at \., which locks it in Cargo\.lock/);
    write("Cargo.toml", ROOT(["tools/*"]));
    expect(unusedLockWords(dir, "crates/alpha")).toBeNull();
    // No lockfile of its own and a workspace whose members are not known: not "no manifest reads this one".
    fs.rmSync(path.join(dir, "crates", "alpha", "Cargo.lock"));
    write("Cargo.toml", ROOT(["crates/a**"]));
    expect(unusedLockWords(dir, "crates/alpha")).toBeNull();
  });
});
