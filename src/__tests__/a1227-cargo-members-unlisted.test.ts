// SPDX-License-Identifier: Apache-2.0
/**
 * A folder that is there and cannot be listed (review A of 2026-12-27, finding 2), on any system.
 *
 * From the fourth name asked for in one folder the members reader lists the folder in place of asking for each name.
 * A listing that failed was read as an empty folder, so in a folder that can be entered and not read (mode 311) every
 * member written out past the third was dropped without a word, where cargo, which asks for each by name, finds all
 * of them: a private crate of such a member was no longer withheld (6.7.2 withholds it).
 *
 * The file system call is replaced here, so the rule is held on Windows too, where no such folder is easily made; the
 * same layout with a real mode is in a1227-cargo-members (skipped on Windows).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const unlistable = new Set<string>();
/** Folders that are gone by the time they are listed. */
const vanished = new Set<string>();
vi.mock("../path-links.js", async (original) => {
  const actual = await original<typeof import("../path-links.js")>();
  return { ...actual, listJudgedFolder: (dir: string) => (unlistable.has(path.resolve(dir)) ? "unreadable" : actual.listJudgedFolder(dir)) };
});
// The other way a folder is listed (one the reading has not judged part by part): the error a system gives for such a folder.
vi.mock("../project-fs.js", async (original) => {
  const actual = await original<typeof import("../project-fs.js")>();
  const projectReaddirSync = ((dir: string, options: never) => {
    if (unlistable.has(path.resolve(dir))) throw Object.assign(new Error("EACCES: permission denied, scandir"), { code: "EACCES" });
    if (vanished.has(path.resolve(dir))) throw Object.assign(new Error("ENOENT: no such file or directory, scandir"), { code: "ENOENT" });
    return actual.projectReaddirSync(dir, options);
  }) as typeof actual.projectReaddirSync;
  return { ...actual, projectReaddirSync };
});

// The setup of the suite has loaded the reader already: it is loaded again, over the two calls replaced above.
vi.resetModules();
const { cargoMemberDirs, DISK_STEPS, MAX_READER_STEPS, MemberReading, WorkspaceMembersNotRead } = await import("../live/cargo-members.js");
const { listJudgedFolder, notThereCode } = await vi.importActual<typeof import("../path-links.js")>("../path-links.js");

let base: string;
let dir: string;
beforeEach(() => {
  base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-unlisted-")));
  dir = path.join(base, "ws");
  fs.mkdirSync(dir);
  unlistable.clear();
  vanished.clear();
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

const packages = (...rels: string[]) => {
  for (const rel of rels) {
    fs.mkdirSync(path.join(dir, rel), { recursive: true });
    fs.writeFileSync(path.join(dir, rel, "Cargo.toml"), `[package]\nname = "x"\nversion = "0.1.0"\n`);
  }
};
const text = (members: string[]) => `[workspace]\nmembers = ${JSON.stringify(members)}\n`;
const rel = (dirs: string[]) => dirs.map((d) => path.relative(dir, d).split(path.sep).join("/")).sort();

describe("a folder that is there and cannot be listed", () => {
  const names = ["a", "b", "c", "d", "e", "f"];

  it("holds every member written out in it: each name is asked of the disk", () => {
    packages(...names.map((n) => `v/${n}`));
    unlistable.add(path.join(dir, "v"));
    expect(rel(cargoMemberDirs(dir, text(names.map((n) => `v/${n}`))))).toEqual(names.map((n) => `v/${n}`));
  });

  it("answers for no name, there or not: one that is not there is still not a member", () => {
    packages("v/a", "v/b", "v/c", "v/d");
    unlistable.add(path.join(dir, "v"));
    expect(rel(cargoMemberDirs(dir, text(["v/a", "v/b", "v/c", "v/none", "v/d", "v/nope"])))).toEqual(["v/a", "v/b", "v/c", "v/d"]);
  });

  it("each name past the third costs a look, where a folder that was listed answers for nothing more", () => {
    packages(...names.map((n) => `v/${n}`), ...names.map((n) => `w/${n}`));
    const steps = (folder: string) => {
      const reading = new MemberReading(MAX_READER_STEPS, dir);
      for (const n of names) reading.expand(dir, `${folder}/${n}`);
      return reading.steps;
    };
    const listed = steps("w");
    unlistable.add(path.join(dir, "v"));
    // The fourth, fifth and sixth name: a look each. (The listing that failed is charged for no entry: six fewer.)
    expect(steps("v") - listed).toBe(3 * DISK_STEPS - names.length);
  });

  it("under a pattern with a wildcard it is where cargo stops: the members are not read, with why", () => {
    packages("v/a", "u/b");
    unlistable.add(path.join(dir, "v"));
    let said = "(read)";
    try {
      cargoMemberDirs(dir, text(["v/*"]));
    } catch (error) {
      if (!(error instanceof WorkspaceMembersNotRead)) throw error;
      said = error.reason;
    }
    expect(said).toMatch(/has a `members` pattern over a folder that could not be listed, where cargo stops, so its members were not read/);
    // A folder that can be listed beside it is read as ever.
    expect(rel(cargoMemberDirs(dir, text(["u/*"])))).toEqual(["u/b"]);
  });

  it("a folder listed by a path with `..` in it, which is listed the other way: the same two answers", () => {
    packages("m", "n");
    // `m/../*` lists the root by a path that is judged whole.
    expect(rel(cargoMemberDirs(dir, text(["m/../*"])))).toEqual(["m", "n"]);
    unlistable.add(dir);
    expect(() => cargoMemberDirs(dir, text(["m/../*"]))).toThrow(WorkspaceMembersNotRead);
    unlistable.clear();
    // Gone between the look and the listing: nothing is in it, and that is no folder that could not be listed.
    vanished.add(dir);
    expect(rel(cargoMemberDirs(dir, text(["m/../*"])))).toEqual([]);
  });

  it("a folder that is not there is no such folder: nothing is in it, and nothing is said", () => {
    packages("u/b");
    expect(rel(cargoMemberDirs(dir, text(["gone/*", "u/*"])))).toEqual(["u/b"]);
    expect(rel(cargoMemberDirs(dir, text(["gone/a", "gone/b", "gone/c", "gone/d", "gone/e", "u/b"])))).toEqual(["u/b"]);
  });
});

describe("the one call that lists a judged folder", () => {
  it("says a folder that is not there apart from one that could not be listed", () => {
    expect(listJudgedFolder(path.join(dir, "nothing-here"))).toBeNull();
    fs.writeFileSync(path.join(dir, "file"), "x");
    expect(listJudgedFolder(path.join(dir, "file"))).toBeNull();
    expect(Array.isArray(listJudgedFolder(dir))).toBe(true);
    expect(notThereCode(Object.assign(new Error("x"), { code: "ENOENT" }))).toBe(true);
    expect(notThereCode(Object.assign(new Error("x"), { code: "ENOTDIR" }))).toBe(true);
    for (const code of ["EACCES", "EPERM", "EIO", "EMFILE", undefined]) expect(notThereCode(Object.assign(new Error("x"), { code })), String(code)).toBe(false);
    expect(notThereCode(null)).toBe(false);
  });
});
