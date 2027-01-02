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

import { entryFolds, fromDriveFolder } from "../live/cargo-members.js";
import { DISK_STEPS, LINK_STEPS, LIST_STEPS, MAX_MEMBER_MANIFESTS_READ, MAX_MEMBER_PATTERNS, MAX_PATTERN_LENGTH, MAX_PATTERN_PARTS, MAX_READER_STEPS, MemberReading, WorkspaceMembersNotRead, memberLists, cargoMemberDirs, oneMemberPass, takeMemberPass } from "../live/cargo-members.js";

import { setPathReachPlatformForTests } from "../path-reach.js";
import { scanProjectTree } from "../project-tree.js";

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
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo-members-")));
  dir = path.join(base, "ws");
  fs.mkdirSync(dir);
});
// Some of these tests make thousands of files: on a loaded disk they are not removed in the 10 s a hook has.
afterEach(() => fs.rmSync(base, { recursive: true, force: true }), 60_000);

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

describe("a folder that is listed in place of being asked for each name answers the same (the time of 2026-12-27, second part)", () => {
  it("whatever a name is: another case, a short name, a character that folds, a link, a file, one that is not there", () => {
    packages("c/alpha", "c/Beta", "c/\u00e9t\u00e9", "c/dot.", "real/m");
    put("c/file", "x");
    link("c/linked", "real/m");
    const names = ["alpha", "ALPHA", "beta", "Beta", "\u00e9t\u00e9", "\u00c9T\u00c9", "e\u0301te\u0301", ...(process.platform === "win32" ? [] : ["dot."]), "dot", "ALPHA~1", "file", "linked", "LINKED", "none", "con", "a b", "x:y", "alpha/.", "linked/../alpha"].map((n) => `c/${n}`);
    const alone = names.flatMap((n) => members([n]));
    expect(alone).toContain("c/alpha");
    expect(alone).toContain("c/linked");
    // `LINKED` and `linked` are one link where the file system folds case: its crate is given once.
    const all = alone.includes("c/LINKED") ? alone.filter((n) => n !== "c/LINKED") : alone;
    expect(members([...names.map((_, i) => `c/zz${i}`), ...names])).toEqual([...new Set(all)].sort());
  });

  it("a listed folder is said not to hold a plain name, and the disk is asked for one a file system may know by another text", () => {
    packages("c/a", "c/b");
    const cost = (name: string) => {
      const reading = new MemberReading(MAX_READER_STEPS, dir);
      reading.expand(dir, "c/*");
      const listed = reading.steps;
      reading.expand(dir, `c/${name}`);
      return reading.steps - listed - 1; // One for `c`, gone through again.
    };
    for (const name of ["none", "no-ne", "n.o", "x_1"]) expect(cost(name), name).toBe(0);
    // An entry's name in another case: the disk is asked on every system, and only one that folds case finds it there.
    for (const name of ["A", "B"]) expect(cost(name), name).toBeGreaterThanOrEqual(DISK_STEPS);
    // (`none.` on Windows is a manifest whose members are not read: its own test is below.)
    for (const name of ["NONE~1", "n\u00f3", "n:o", ...(process.platform === "win32" ? [] : ["none."])]) expect(cost(name), name).toBe(DISK_STEPS);
  });

  it("2,048 members written out are one listing, and a manifest looked at for the one that is there", () => {
    packages("c/m3");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(cargoMemberDirs(dir, text(Array.from({ length: 2_048 }, (_, i) => `c/m${i}`)), { reading }).length).toBe(1);
    expect(reading.listings).toBe(1);
    expect(reading.steps).toBeLessThan(4_000);
  });

  it("a few names beside very many entries do not pay for each entry", () => {
    packages("c/a");
    for (let i = 0; i < 2_100; i++) fs.writeFileSync(path.join(dir, "c", `f${i}`), "");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(cargoMemberDirs(dir, text(["c/a", "c/b", "c/d", "c/e", "c/g"]), { reading }).length).toBe(1);
    // `c`, three names asked for, the listing at the fourth (its entries charged up to 2,048), one manifest.
    expect(reading.steps).toBe(DISK_STEPS + 5 + 3 * DISK_STEPS + LIST_STEPS + 2_048 + 1 + DISK_STEPS);
  });

  it("a link costs four looks", () => {
    packages("real/m");
    fs.mkdirSync(path.join(dir, "c"));
    link("c/l", "real/m");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    reading.expand(dir, "c/*");
    expect(reading.steps).toBe(DISK_STEPS + 1 + LIST_STEPS + 1 + LINK_STEPS + 1 + 1);
  });
});

describe("what the second review of the reader found (review A, 2026-12-27)", () => {
  /** `files` empty files in `folder`, beside what is there. */
  const fill = (folder: string, files: number) => {
    fs.mkdirSync(path.join(dir, folder), { recursive: true });
    for (let i = 0; i < files; i++) fs.writeFileSync(path.join(dir, folder, `f${i}`), "");
  };
  const stepsFor = (patterns: string[]) => {
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    cargoMemberDirs(dir, text(patterns), { reading });
    return reading.steps;
  };

  it("a listing through a link pays for every entry, one in a folder that is where its text says for 2,048 at most", () => {
    packages("small/a", "large/a");
    fill("small", 2_100);
    fill("large", 4_100);
    fs.mkdirSync(path.join(dir, "ls"));
    fs.mkdirSync(path.join(dir, "ll"));
    link("ls/k", "small");
    link("ll/k", "large");
    const five = (at: string) => ["a", "b", "d", "e", "g"].map((n) => `${at}/${n}`);
    // Where its text says: 2,000 more entries cost nothing more.
    expect(stepsFor(five("large"))).toBe(stepsFor(five("small")));
    // Through a link a pattern listed (`ls/*`): each of them is a step.
    expect(stepsFor(five("ll/*")) - stepsFor(five("ls/*"))).toBe(2_000);
  }, 60_000);

  it("many links to one big folder list it once, and each costs the look at the link and at its members", () => {
    fill("big", 4_100);
    fs.mkdirSync(path.join(dir, "l"));
    for (let i = 0; i < 130; i++) link(`l/k${i}`, "big");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(cargoMemberDirs(dir, text(["l/*/a", "l/*/b", "l/*/c", "l/*/d"]), { reading })).toEqual([]);
    // `l`, and the folder all of them lead to (until review E3 of 2026-12-27 each link listed it again, up to the bound).
    expect(reading.listings).toBe(2);
    expect(reading.steps).toBeLessThan(130 * (LINK_STEPS + 4 * DISK_STEPS));
  });

  it.skipIf(process.platform === "win32" || process.getuid?.() === 0)("a folder that can be entered and not listed still holds the members written out in it (as cargo finds them)", () => {
    const names = ["a", "b", "c", "d", "e"];
    packages(...names.map((n) => `v/${n}`));
    fs.chmodSync(path.join(dir, "v"), 0o311);
    try {
      expect(members(names.map((n) => `v/${n}`))).toEqual(names.map((n) => `v/${n}`));
      expect(reason(() => members(["v/*"]))).toMatch(/over a folder that could not be listed, where cargo stops/);
    } finally {
      fs.chmodSync(path.join(dir, "v"), 0o755);
    }
  });

  it("`..` in a pattern whose first folder is not there: the member the text leads to is read", () => {
    packages("m");
    expect(members(["nox/../m"])).toEqual(["m"]);
    expect(members(["nox/../m", "m"])).toEqual(["m"]);
  });

  it("a link that is not followed is not kept as nothing: the next caller of the reading is told of it too", () => {
    try {
      fs.mkdirSync(path.join(dir, "c"));
      fs.symlinkSync(process.platform === "win32" ? "\\\\192.0.2.92\\share" : "/dev/fd", path.join(dir, "c", "far"), "dir");
    } catch {
      return; // No right to make a symbolic link on this account.
    }
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    const told: string[] = [];
    const hooks = { link: (l: { link: string }) => void told.push(path.basename(l.link)) };
    // A pattern that ends at the link, read by a caller that asks for no word of it; then two that pass through it.
    reading.expand(dir, "c/far");
    reading.expand(dir, "c/far/x", hooks);
    reading.expand(dir, "c/far/y", hooks);
    expect(told).toEqual(["far", "far"]);
  });

  it("a pattern taken from a drive's current folder, by the grammar it is read in", () => {
    for (const taken of ["C:m", "c:crates/app", "Z:.."]) expect(fromDriveFolder(taken, path.win32), taken).toBe(true);
    for (const own of ["C:\\m", "C:/m", "m", "crates\\app", "\\m", "//server/share/m", "./C:m"]) expect(fromDriveFolder(own, path.win32), own).toBe(false);
    // Elsewhere a colon is a character of a name.
    for (const name of ["C:m", "/m", "m", "c:crates/app"]) expect(fromDriveFolder(name, path.posix), name).toBe(false);
  });

  it("the texts a file system may fold an entry's name to", () => {
    expect(entryFolds("Crates")).toEqual(["crates"]);
    // NTFS compares upper case: the dotless i is I there, and a folder so named is found as `file` (no other fold gives that).
    expect(entryFolds("f\u0131le")).toContain("file");
    expect(entryFolds("f\u0131le")).toContain("f\u0131le");
    expect(entryFolds("\u017ftuff")).toContain("stuff");
    // A compatibility form: wider than a file system folds, and only makes the disk be asked.
    expect(entryFolds("\uff4d")).toContain("m");
    expect(entryFolds("\u00c9t\u00e9")).toContain("\u00e9t\u00e9");
  });

  describe("on Windows a part that ends in a dot or a blank is another name to the system", () => {
    afterEach(() => setPathReachPlatformForTests(null));

    it.each(["vendor/m.", "crates./app", "vendor/m ", "vendor/m. .", "a/b./c/*"])("%j: the members are not read, and the reason says what to write", (pattern) => {
      setPathReachPlatformForTests("win32");
      packages("vendor/m", "crates/app");
      expect(reason(() => members([pattern]))).toMatch(/ends in a dot or a blank, which Windows reads as the name without it, so its members were not read: write the folder's own name/);
    });

    it("the parts `.` and `..` are no such names, and nowhere else is a dot at the end one", () => {
      packages("vendor/m");
      setPathReachPlatformForTests("win32");
      expect(reason(() => members(["./vendor/m", "vendor/../vendor/m", "vendor/./m"]))).toBe("(read)");
      setPathReachPlatformForTests("linux");
      expect(reason(() => members(["vendor/m.", "crates./app"]))).toBe("(read)");
    });
  });
});

describe("one reading for one pass", () => {
  it("inside a pass a root is read once, whoever asks; the next pass, and a call outside one, read again", () => {
    packages("c/a");
    const list = () => rel(cargoMemberDirs(dir, text(["c/*"])));
    const [first, second] = oneMemberPass(() => {
      const before = list();
      packages("c/b");
      return [before, list()];
    });
    expect([first, second]).toEqual([["c/a"], ["c/a"]]);
    expect(list()).toEqual(["c/a", "c/b"]);
    expect(oneMemberPass(list)).toEqual(["c/a", "c/b"]);
  });

  it("another text, and another folder read where the patterns can leave the root, is another reading", () => {
    packages("m");
    fs.mkdirSync(path.join(base, "up"));
    fs.writeFileSync(path.join(base, "up", "Cargo.toml"), "[package]\n");
    oneMemberPass(() => {
      expect(members(["m", "../up"])).toEqual(["m"]);
      expect(members(["m", "../up"], [], base)).toEqual(["../up", "m"]);
      expect(members(["m"])).toEqual(["m"]);
      expect(members(["m", ".*/../up"], [], base)).toEqual(members(["m", ".*/../up"], [], base));
    });
  });

  it("the reason a root is not read, and what was met on the way, are told to every caller", () => {
    oneMemberPass(() => {
      for (let i = 0; i < 2; i++) expect(reason(() => members(["a**"]))).toMatch(/^has a `members` pattern cargo itself stops at/);
    });
    try {
      fs.mkdirSync(path.join(dir, "c"));
      fs.symlinkSync(process.platform === "win32" ? "\\\\192.0.2.92\\share" : "/dev/fd", path.join(dir, "c", "far"), "dir");
    } catch {
      return; // No right to make a symbolic link on this account.
    }
    oneMemberPass(() => {
      const told: Array<[string, boolean]> = [];
      const hooks = { link: (l: { link: string }, named: boolean) => void told.push([path.basename(l.link), named]) };
      expect(cargoMemberDirs(dir, text(["c/*"]))).toEqual([]); // The first caller asks for no word of it.
      for (let i = 0; i < 2; i++) cargoMemberDirs(dir, text(["c/*"]), { hooks });
      expect(told).toEqual([["far", true], ["far", true]]);
    });
  });

  it("a walk of the tree keeps its pass for one start of the live layer on it", () => {
    put("Cargo.toml", text(["c/*"]));
    packages("c/a");
    const { discovery } = scanProjectTree(dir);
    expect(takeMemberPass(discovery)?.size).toBe(1);
    expect(takeMemberPass(discovery)).toBeNull();
    expect(takeMemberPass(null)).toBeNull();
  });
});

describe("what a reading costs", () => {
  it("the bounds are the ones the documents state", () => {
    expect([MAX_MEMBER_PATTERNS, MAX_MEMBER_MANIFESTS_READ, MAX_PATTERN_LENGTH, MAX_PATTERN_PARTS, MAX_READER_STEPS, DISK_STEPS]).toEqual([2048, 2048, 4096, 512, 500_000, 160]);
  });

  it("a folder is listed once, a pattern written twice is read once, and each step is counted", () => {
    packages("c/a", "c/b", "c/d");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(cargoMemberDirs(dir, text(["c/*", "c/*", "c/a*", "c/*"]), { reading }).length).toBe(3);
    expect(reading.listings).toBe(1);
    expect(reading.manifests).toBe(3);
    // `c` looked for once and gone through by two patterns (2), one listing (two looks and its three entries), two
    // patterns against three names (6), four matches (4), three manifests looked at.
    expect(reading.steps).toBe(DISK_STEPS + 2 + (2 * DISK_STEPS + 3) + 6 + 4 + 3 * DISK_STEPS);
  });

  it("a comparison costs by its length", () => {
    packages(`c/${"a".repeat(200)}`);
    const steps = (pattern: string) => {
      const reading = new MemberReading(MAX_READER_STEPS, dir);
      reading.expand(dir, pattern);
      return reading.steps;
    };
    expect(steps(`c/*${"b".repeat(4_000)}`) - steps("c/b")).toBe(Math.floor((4_001 * 200) / 64) + 1 + (2 * DISK_STEPS + 1) - DISK_STEPS);
  });

  it("past the steps the members are not read, and the reason says so", () => {
    for (let i = 0; i < 40; i++) packages(`c/m${i}`);
    const run = (limit: number) => reason(() => cargoMemberDirs(dir, text(["c/*"]), { reading: new MemberReading(limit, dir) }));
    // `c`, its listing with 40 entries, 40 comparisons, 40 matches, 40 manifests looked at.
    const exact = DISK_STEPS + 1 + (2 * DISK_STEPS + 40) + 40 + 40 + 40 * DISK_STEPS;
    expect(run(exact)).toBe("(read)");
    expect(run(exact - 1)).toBe(`has \`members\` patterns that take more than ${(exact - 1).toLocaleString("en-US")} steps to match against its folders, more than this server takes for one workspace, so its members were not read`);
  });

  it("2,048 patterns are read, and one more is not: said before any is looked for", () => {
    const written = (n: number) => text(Array.from({ length: n }, (_, i) => `c/m${i}`));
    expect(cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS))).toEqual([]);
    expect(reason(() => cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS + 1)))).toBe("lists more than 2,048 different `members` patterns, more than this server reads for one workspace, so its members were not read");
    const reading = new MemberReading(MAX_READER_STEPS, dir);
    expect(reason(() => cargoMemberDirs(dir, written(MAX_MEMBER_PATTERNS + 1), { reading }))).toMatch(/^lists more than 2,048/);
    expect(reading.steps).toBe(0);
  });

  it("2,048 members are read, and one more is not: nothing is cut", () => {
    packages("c/a", "c/b");
    // A reading that has met all but two of the members a root may have (as files, 2,049 of them take seconds to make).
    const read = (met: number) => {
      const reading = new MemberReading(MAX_READER_STEPS, dir);
      reading.manifests = met;
      return reason(() => cargoMemberDirs(dir, text(["c/*"]), { reading }));
    };
    expect(read(MAX_MEMBER_MANIFESTS_READ - 2)).toBe("(read)");
    expect(read(MAX_MEMBER_MANIFESTS_READ - 1)).toBe("has more than 2,048 members, more than this server reads for one workspace, so they were not read");
  });

  it("a pattern of 4,096 characters and one of 512 parts are read; a longer one of either is not", () => {
    expect(reason(() => members([`c/${"a".repeat(4_094)}`]))).toBe("(read)");
    expect(reason(() => members([`c/${"a".repeat(4_095)}`]))).toBe("has a `members` pattern of 4,097 characters, longer than the 4,096 this server reads, so its members were not read");
    expect(reason(() => members([Array(512).fill("a").join("/")]))).toBe("(read)");
    expect(reason(() => members([Array(513).fill("a").join("/")]))).toBe("has a `members` pattern of 513 parts, more than the 512 this server reads, so its members were not read");
  });
});
