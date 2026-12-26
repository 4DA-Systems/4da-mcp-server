// SPDX-License-Identifier: Apache-2.0
/**
 * The one reading of a Cargo workspace's `members` and `exclude` (src/live/cargo-members.ts), against what cargo itself
 * answers. Every list below is `cargo metadata --no-deps --offline`'s for the same folders (cargo 1.97 on Windows and
 * 1.98 on Linux, 2026-12-27; about 1,300 generated layouts agreed on each). Where cargo stops with an error (a matched
 * folder with no Cargo.toml), the test says so and the list is the members that are there.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { DISK_STEPS, MAX_MEMBER_MANIFESTS_READ, MAX_MEMBER_PATTERNS, MAX_PATTERN_LENGTH, MAX_PATTERN_PARTS, MAX_READER_STEPS, MemberReading, WorkspaceMembersNotRead, memberLists, cargoMemberDirs } from "../live/cargo-members.js";

let base: string;
let dir: string;
const put = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const packages = (...rels: string[]) => {
  for (const rel of rels) put(`${rel}/Cargo.toml`, `[package]\nname = "x"\nversion = "0.1.0"\n`);
};
const text = (members: string[], exclude: string[] = []) => `[workspace]\nmembers = ${JSON.stringify(members)}\nexclude = ${JSON.stringify(exclude)}\n`;
const rel = (dirs: string[]) => dirs.map((d) => path.relative(dir, d).split(path.sep).join("/")).sort();
const members = (list: string[], exclude: string[] = [], within?: string) => rel(cargoMemberDirs(dir, text(list, exclude), { within }));
const reason = (run: () => unknown): string => {
  try {
    run();
  } catch (error) {
    if (error instanceof WorkspaceMembersNotRead) return error.reason;
    throw error;
  }
  return "(read)";
};
/** A link to a folder of this machine (a junction on Windows, which needs no right). */
const link = (at: string, to: string) => fs.symlinkSync(path.join(dir, to), path.join(dir, at), process.platform === "win32" ? "junction" : "dir");

beforeEach(() => {
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo-members-")));
  dir = path.join(base, "ws");
  fs.mkdirSync(dir);
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

describe("patterns, as cargo's glob matches them", () => {
  beforeEach(() => packages("crates/alpha", "crates/beta", "crates/gamma", "crates/b", "tools/x", "tools/y"));
  const ALL = ["crates/alpha", "crates/b", "crates/beta", "crates/gamma"];
  it.each<[string, string[]]>([
    ["crates/*", ALL],
    ["crates/[ab]*", ["crates/alpha", "crates/b", "crates/beta"]],
    ["crates/[a]lpha", ["crates/alpha"]],
    ["crates/[!z]*", ALL],
    ["crates/[!ab]*", ["crates/gamma"]],
    ["crates/[b-g]*", ["crates/b", "crates/beta", "crates/gamma"]],
    ["crates/[]a]lpha", ["crates/alpha"]],
    ["crates/*[!a]", ["crates/b"]],
    ["crates/?", ["crates/b"]],
    ["crates/*et*", ["crates/beta"]],
    ["crates/alpha/", ["crates/alpha"]],
    ["crates/*/", ALL],
    ["./crates/*", ALL],
    ["crates//*", ALL],
    ["*/[xy]", ["tools/x", "tools/y"]],
    ["tools/../crates/*", ALL],
    ["*/../crates/alpha", ["crates/alpha"]],
    ["crates/alpha/../beta", ["crates/beta"]],
    ["tools/x/.", ["tools/x"]],
    // A name matches in exact case; on a file system that folds case the path written out is found all the same.
    ["crates/A*", []],
    [".", []],
    ["", []],
  ])("%s", (pattern, want) => {
    expect(members([pattern])).toEqual(want);
  });

  it.each([["crates/a**"], ["crates/***"], ["crates/[ab"], ["crates/[!]"], ["crates/[]"], ["**a/x"]])("%s is no pattern to cargo, which stops: the members are not known", (pattern) => {
    expect(reason(() => members(["tools/x", pattern]))).toMatch(/^has a `members` pattern cargo itself stops at \("/);
  });
});

describe("the rest of cargo's reading", () => {
  it("`?` and a class are one character, also outside the basic plane", () => {
    packages("v/\u{1F980}", "v/ab");
    expect(members(["v/?"])).toEqual(["v/\u{1F980}"]);
    expect(members(["v/[\u{1F900}-\u{1F9FF}]"])).toEqual(["v/\u{1F980}"]);
  });

  it("`**` goes down as far as the folders go, and does not name the folder it starts from", () => {
    packages("d/m", "d/1/2/3/4/5/6/m", "m");
    expect(members(["d/**/m"])).toEqual(["d/1/2/3/4/5/6/m", "d/m"]);
    expect(members(["d/**/**/m"])).toEqual(["d/1/2/3/4/5/6/m", "d/m"]);
    expect(members(["**/m"])).toEqual(["d/1/2/3/4/5/6/m", "d/m", "m"]);
    expect(members(["d/1/**"])).toEqual(["d/1/2/3/4/5/6/m"]); // cargo stops at d/1/2, which holds no Cargo.toml
    packages("d");
    expect(members(["d/**"])).not.toContain("d");
  });

  it("a pattern that matches nothing is a path, wildcard characters and all; one that matches is not", () => {
    packages("v/[x]");
    expect(members(["v/[x]"])).toEqual(["v/[x]"]);
    packages("v/x");
    expect(members(["v/[x]"])).toEqual(["v/x"]);
  });

  it("`.*` also names the folder itself and the one above it", () => {
    packages("c/.x", "c/a", "c");
    expect(members(["c/.*"])).toEqual(["c", "c/.x"]);
  });

  it("no folder is passed over for its name: target, node_modules and hidden ones are members when they match", () => {
    packages("c/a", "c/target", "c/node_modules", "c/.x");
    expect(members(["c/*"])).toEqual(["c/.x", "c/a", "c/node_modules", "c/target"]);
  });

  it("a folder with no Cargo.toml (cargo stops there) and a file are no members", () => {
    packages("c/a");
    fs.mkdirSync(path.join(dir, "c", "none"));
    put("c/README.md", "x");
    expect(members(["c/*"])).toEqual(["c/a"]);
  });

  it("a link to a local folder is followed, by `*` and by `**`", () => {
    packages("real/m", "c/a");
    link("c/l", "real");
    expect(members(["c/*/m"])).toEqual(["c/l/m"]);
    expect(members(["c/**/m"])).toEqual(["c/l/m"]);
  });

  it("the root's own folder is part of the pattern", () => {
    dir = path.join(base, "w[o]rk");
    packages("m");
    expect(members(["m"])).toEqual(["m"]);
    // `work/m` is what cargo matches then. It is outside the folder read here, where the entry then matches nothing and
    // is a path: one manifest more than cargo loads is read, never one less.
    fs.mkdirSync(path.join(base, "work", "m"), { recursive: true });
    fs.writeFileSync(path.join(base, "work", "m", "Cargo.toml"), "[package]\nname = \"x\"\n");
    expect(members(["m"])).toEqual(["m"]);
    expect(members(["m"], [], base)).toEqual(["../work/m"]);
  });

  it.runIf(process.platform !== "win32")("off Windows a backslash is a character of a name", () => {
    packages("v/m", "v\\m");
    expect(cargoMemberDirs(dir, "[workspace]\nmembers = ['v\\m']\n")).toEqual([path.join(dir, "v\\m")]);
  });
  it.runIf(process.platform === "win32")("on Windows a backslash is a separator, and `C:m` names no folder of the project", () => {
    packages("v/m", "m");
    expect(members(["v\\m"])).toEqual(["v/m"]);
    expect(members([`${dir.slice(0, 2)}m`])).toEqual([]);
    // Nor the folder beside the root that the two texts make when they are put together.
    fs.mkdirSync(path.join(base, "wsm"));
    fs.writeFileSync(path.join(base, "wsm", "Cargo.toml"), "[package]\nname = \"x\"\n");
    expect(members([`${dir.slice(0, 2)}m`], [], base)).toEqual([]);
  });

  it("an absolute entry is itself", () => {
    packages("v/m");
    expect(members([path.join(dir, "v").split(path.sep).join("/") + "/*"])).toEqual(["v/m"]);
  });
});

describe("exclude, as cargo reads it", () => {
  beforeEach(() => packages("crates/alpha", "crates/beta", "tools/x", "a", "a/b"));
  it.each<[string, string[], string[], string[]]>([
    ["a path", ["crates/*"], ["crates/beta"], ["crates/alpha"]],
    ["with a separator at its end", ["crates/*"], ["crates/beta/"], ["crates/alpha"]],
    ["with ./", ["crates/*"], ["./crates/beta"], ["crates/alpha"]],
    ["a folder above", ["crates/*"], ["crates"], []],
    ["the manifest itself", ["crates/*"], ["crates/beta/Cargo.toml"], ["crates/alpha"]],
    ["a wildcard is no pattern there", ["crates/*"], ["crates/b*"], ["crates/alpha", "crates/beta"]],
    ["the start of a name is no folder", ["crates/*"], ["crates/bet"], ["crates/alpha", "crates/beta"]],
    ["`..` in it matches nothing", ["crates/*"], ["tools/../crates/beta"], ["crates/alpha", "crates/beta"]],
    ["a member written out stays", ["crates/alpha", "tools/*"], ["crates", "tools"], ["crates/alpha"]],
    ["a member below one written out stays", ["a", "a/*"], ["a/b"], ["a", "a/b"]],
  ])("%s", (_name, list, exclude, want) => {
    expect(members(list, exclude)).toEqual(want);
  });
});

describe("what a manifest writes", () => {
  it("every TOML spelling of the lists is read; a text that is not TOML and speaks of a workspace is not known", () => {
    const m = { members: ["a[b]", "c"], exclude: ["d"] };
    expect(memberLists(`[workspace]\nmembers = [\n  "a[b]", # one ]\n  'c',\n]\nexclude = ["d"]\n`)).toEqual(m);
    expect(memberLists(`workspace.members = ["a[b]", "c"]\nworkspace.exclude = ["d"]\n`)).toEqual(m);
    expect(memberLists(`workspace = { members = ["a[b]", "c"], exclude = ["d"] }\n`)).toEqual(m);
    expect(memberLists(`["\\u0077orkspace"]\nmembers = ["a[\\u0062]", "c"]\nexclude = ["d"]\n`)).toEqual(m);
    expect(memberLists(`[workspace.metadata.x]\nmembers = ["no"]\n[package]\nexclude = ["no"]\n`)).toEqual({ members: [], exclude: [] });
    expect(reason(() => memberLists(`[workspace]\nmembers = ["a"\nexclude = 3 = 4\n`))).toBe("is not TOML this server reads, so its workspace's members are not known");
    expect(memberLists(`[package]\nname = = "x\\\\y"\n`)).toEqual({ members: [], exclude: [] });
  });
});

describe("where a reading may go", () => {
  it("a member outside the folder that is read is no member here; one above the root and inside that folder is", () => {
    packages("m");
    fs.mkdirSync(path.join(base, "up"));
    fs.writeFileSync(path.join(base, "up", "Cargo.toml"), "[package]\nname = \"up\"\n");
    expect(members(["m", "../up"])).toEqual(["m"]);
    expect(members(["m", "../*"])).toEqual(["m"]);
    expect(members(["m", "../up"], [], base)).toEqual(["../up", "m"]);
    expect(members(["m/../../ws/m"])).toEqual(["m"]);
  });

  it("nothing outside that folder is listed or looked at, however wide the pattern", () => {
    packages("m");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(reading.expand(dir, "../../*/*")).toEqual([dir]);
    expect(reading.expand(dir, "../../**/x")).toEqual([path.resolve(dir, "../../**/x")]);
    // The way down to the folder is not listed; the folder itself is, once, for `**`.
    expect(reading.listings).toBeLessThanOrEqual(2);
  });
});

describe("what a reading costs", () => {
  it("the bounds are the ones the documents state", () => {
    expect([MAX_MEMBER_PATTERNS, MAX_MEMBER_MANIFESTS_READ, MAX_PATTERN_LENGTH, MAX_PATTERN_PARTS, MAX_READER_STEPS, DISK_STEPS]).toEqual([2048, 2048, 4096, 512, 500_000, 16]);
  });

  it("a folder is listed once, a pattern written twice is read once, and each step is counted", () => {
    packages("c/a", "c/b", "c/d");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(cargoMemberDirs(dir, text(["c/*", "c/*", "c/a*", "c/*"]), { reading }).length).toBe(3);
    expect(reading.listings).toBe(1);
    expect(reading.manifests).toBe(3);
    // `c` looked for once (16) and gone through by two patterns (2), one listing (16), two patterns against three names
    // (6), four matches (4), three manifests looked at (48).
    expect(reading.steps).toBe(16 + 2 + 16 + 6 + 4 + 48);
  });

  it("a comparison costs by its length", () => {
    packages(`c/${"a".repeat(200)}`);
    const steps = (pattern: string) => {
      const reading = new MemberReading(MAX_READER_STEPS, dir);
      reading.expand(dir, pattern);
      return reading.steps;
    };
    expect(steps(`c/*${"b".repeat(4_000)}`) - steps("c/b")).toBe(Math.floor((4_001 * 200) / 256) + 1);
  });

  it("past the steps the members are not read, and the reason says so", () => {
    for (let i = 0; i < 40; i++) packages(`c/m${i}`);
    const run = (limit: number) => reason(() => cargoMemberDirs(dir, text(["c/*"]), { reading: new MemberReading(limit, dir) }));
    // 17 for `c`, 16 for its listing, 40 comparisons, 40 matches, 40 manifests looked at.
    const exact = 17 + 16 + 40 + 40 + 40 * DISK_STEPS;
    expect(run(exact)).toBe("(read)");
    expect(run(exact - 1)).toBe(`has \`members\` patterns that take more than ${exact - 1} steps to match against its folders, more than this server takes for one workspace, so its members were not read`);
  });

  it("2,048 patterns and 2,048 members are read; one more of either is not, and nothing is cut", () => {
    const written = (n: number) => text(Array.from({ length: n }, (_, i) => `c/m${i}`));
    expect(cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS))).toEqual([]);
    expect(reason(() => cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS + 1)))).toBe("lists more than 2,048 different `members` patterns, more than this server reads for one workspace, so its members were not read");
    // Said before any is looked for.
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(reason(() => cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS + 1), { reading }))).toMatch(/^lists more than 2,048/);
    expect(reading.steps).toBe(0);
    for (let i = 0; i < MAX_MEMBER_MANIFESTS_READ; i++) packages(`c/m${i}`);
    expect(members(["c/*"]).length).toBe(MAX_MEMBER_MANIFESTS_READ);
    packages("c/one-more");
    expect(reason(() => members(["c/*"]))).toBe("has more than 2,048 members, more than this server reads for one workspace, so they were not read");
  }, 60_000);

  it("a pattern of 4,096 characters and one of 512 parts are read; a longer one of either is not", () => {
    expect(reason(() => members([`c/${"a".repeat(4_094)}`]))).toBe("(read)");
    expect(reason(() => members([`c/${"a".repeat(4_095)}`]))).toBe("has a `members` pattern of 4,097 characters, longer than the 4,096 this server reads, so its members were not read");
    expect(reason(() => members([Array(512).fill("a").join("/")]))).toBe("(read)");
    expect(reason(() => members([Array(513).fill("a").join("/")]))).toBe("has a `members` pattern of 513 parts, more than the 512 this server reads, so its members were not read");
  });
});
