// SPDX-License-Identifier: Apache-2.0
/**
 * Where a link's relative target is taken from (path-links.ts, Place). Two readings were judged from the wrong folder,
 * and a link was then followed to a place nothing had judged:
 *
 * 1. With `below`, from the caller's own text for the folder. A file link `q/m/lock.json -> ../evil.json` read through
 *    a linked folder `r/s -> q/m` was judged as `r/evil.json`; the system opens `q/evil.json`. projectFileStat asks
 *    exactly this before it stats the file (the lead's own check, 2026-12-27; every system; in every candidate since
 *    the judge was written on 2026-12-22, and 6.7.2 judges no link at all).
 * 2. On Windows, past a junction, from where the junction leads: `r\l` a junction to `m`, `m\x -> ..\evil` opens
 *    `r\evil`, and `<project>\evil` was judged (fixer C4, 2026-12-27).
 *
 * No test here follows a link that leads off the machine: the judge only reads the links (lstat, readlink). A link "to
 * a share" is a link whose target TEXT is a share, judged with `platform: "win32"`, so the rows run on every system
 * (the mutation job is on Linux, where a symbolic link with an absolute target stands in for a junction).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_LINK_READINGS, _forgetPlainFoldersForTests, _linkPlacesForTests, refusedLinkOnPath, refusedLinkWords } from "../path-links.js";
import { projectFileStat } from "../live/text-file.js";

const SHARE = "\\\\192.0.2.95\\share";
const WIN = { platform: "win32" as const };
let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-link-readings-")));
  _forgetPlainFoldersForTests();
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const at = (...parts: string[]) => path.join(dir, ...parts);
const folder = (...parts: string[]) => fs.mkdirSync(at(...parts), { recursive: true });
/** A link, or false where this account may not make one. */
const link = (target: string, where: string, type: "dir" | "file" | "junction"): boolean => {
  try {
    fs.symlinkSync(target, where, type);
    return true;
  } catch {
    return false;
  }
};
/** A link to a folder by its absolute path: a junction on Windows, a symbolic link elsewhere. */
const junction = (to: string, where: string) => link(to, where, process.platform === "win32" ? "junction" : "dir");

describe("a file link read through a folder that is itself a link is judged from where the folder really is", () => {
  /** `q/m/lock.json -> ../evil.json`, `r/s -> q/m`, and `q/evil.json` leading to `target`. */
  const layout = (target: string): boolean => {
    folder("q", "m");
    folder("r");
    return link(path.join("..", "evil.json"), at("q", "m", "lock.json"), "file") && link(at("q", "m"), at("r", "s"), "dir") && link(target, at("q", "evil.json"), "file");
  };

  it("below the written folder, as projectFileStat asks it: the link to a share is found", (ctx) => {
    if (!layout(`${SHARE}\\f.json`)) ctx.skip();
    const file = at("r", "s", "lock.json");
    // The folder itself may be followed: it leads to a folder of this machine.
    expect(refusedLinkOnPath(path.dirname(file), WIN)).toBeNull();
    expect(refusedLinkOnPath(file, { below: path.dirname(file), ...WIN })).toMatchObject({ link: at("q", "evil.json"), reach: { kind: "network" } });
    // And from the project's folder, and from the root.
    expect(refusedLinkOnPath(file, { below: dir, ...WIN })).toMatchObject({ link: at("q", "evil.json") });
    expect(refusedLinkOnPath(file, WIN)).toMatchObject({ link: at("q", "evil.json") });
  });

  it("the text the folder was written by is still judged too: a link there to a share is found", (ctx) => {
    folder("q", "m");
    folder("r");
    if (!link(path.join("..", "evil.json"), at("q", "m", "lock.json"), "file") || !link(at("q", "m"), at("r", "s"), "dir") || !link(`${SHARE}\\f.json`, at("r", "evil.json"), "file")) ctx.skip();
    fs.writeFileSync(at("q", "evil.json"), "{}");
    const file = at("r", "s", "lock.json");
    expect(refusedLinkOnPath(file, { below: path.dirname(file), ...WIN })).toMatchObject({ link: at("r", "evil.json") });
  });

  it.skipIf(process.platform === "win32")("on POSIX the same way into /proc is found, and the file is not opened", (ctx) => {
    if (!layout("/proc/self/environ")) ctx.skip();
    const file = at("r", "s", "lock.json");
    expect(refusedLinkOnPath(file, { below: path.dirname(file), systemFiles: true })).toMatchObject({ link: at("q", "evil.json"), reach: { kind: "device", name: "/proc" } });
    expect(() => projectFileStat(file)).toThrow(/is not read: the link .*evil\.json leads to "\/proc\/self\/environ"/);
  });

  it("a caller's folder that leads nowhere it should not, and a plain file past it, is followed as before", (ctx) => {
    folder("q", "m");
    folder("r");
    fs.writeFileSync(at("q", "evil.json"), "{}");
    if (!link(path.join("..", "evil.json"), at("q", "m", "lock.json"), "file") || !link(at("q", "m"), at("r", "s"), "dir")) ctx.skip();
    const file = at("r", "s", "lock.json");
    expect(refusedLinkOnPath(file, { below: path.dirname(file), systemFiles: true })).toBeNull();
    expect(projectFileStat(file).isFile()).toBe(true);
  });
});

describe("past a link that may be a junction, a relative target is judged from the path it was written through too", () => {
  /** `m/x -> ../evil` (a plain folder), `r/l` a junction to `m`, and `r/evil` leading to a share. */
  const layout = (): boolean => {
    for (const name of ["m", "r", "evil"]) folder(name);
    return link(path.join("..", "evil"), at("m", "x"), "dir") && junction(at("m"), at("r", "l")) && link(SHARE, at("r", "evil"), "dir");
  };

  it("from the root, from the project's folder and from the junction itself", (ctx) => {
    if (!layout()) ctx.skip();
    const file = at("r", "l", "x", "Cargo.toml");
    // (Not from below the link `x` itself: a caller that stands in a folder says it judged the way there.)
    for (const options of [{}, { below: dir }, { below: at("r", "l") }]) {
      expect(refusedLinkOnPath(file, { ...options, ...WIN }), JSON.stringify(options)).toMatchObject({ link: at("r", "evil"), target: expect.stringContaining("192.0.2.95"), reach: { kind: "network" } });
    }
  });

  it("the link by its own path leads to the plain folder and is followed", (ctx) => {
    if (!layout()) ctx.skip();
    expect(refusedLinkOnPath(at("m", "x", "Cargo.toml"), WIN)).toBeNull();
    expect(_linkPlacesForTests(at("m", "x"), WIN)).toEqual([at("evil")]);
  });

  it("both places are judged to the end: a link further down the second one is found", (ctx) => {
    for (const name of ["m", "r", "two", path.join("r", "two")]) folder(name);
    if (!link(path.join("..", "two"), at("m", "x"), "dir") || !junction(at("m"), at("r", "l")) || !link(SHARE, at("r", "two", "deep"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("r", "l", "x"), WIN)).toEqual([at("two"), at("r", "two")]);
    expect(refusedLinkOnPath(at("r", "l", "x", "deep", "f.txt"), WIN)).toMatchObject({ link: at("r", "two", "deep") });
    // Past the first place alone there is nothing: the path is not refused for what is not on its way.
    expect(refusedLinkOnPath(at("m", "x", "deep", "f.txt"), WIN)).toBeNull();
  });

  it.skipIf(process.platform === "win32")("where the system has no junction, the written path is not a reading: nothing is refused for it", (ctx) => {
    for (const name of ["m", "r", "evil"]) folder(name);
    if (!link(path.join("..", "evil"), at("m", "x"), "dir") || !link(at("m"), at("r", "l"), "dir") || !link("/proc/self", at("r", "evil"), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("r", "l", "x", "environ"), { systemFiles: true })).toBeNull();
    expect(_linkPlacesForTests(at("r", "l", "x"), { systemFiles: true })).toEqual([at("evil")]);
  });
});

describe("a link that can be read in more ways than the bound is not followed", () => {
  it("as many links that may be junctions as the bound, then a relative target: refused, and the words say why", (ctx) => {
    // Each link on the way is one more path the folder was written by; with where it really is, one reading more than the bound.
    const hops = MAX_LINK_READINGS;
    for (let i = 0; i <= hops; i++) folder(`t${i}`);
    folder("y");
    let made = true;
    for (let i = 0; i < hops; i++) made = made && junction(at(`t${i + 1}`), at(`t${i}`, "n"));
    if (!made || !link(path.join("..", "y"), at(`t${hops}`, "x"), "dir")) ctx.skip();
    const through = at("t0", ...Array.from({ length: hops }, () => "n"), "x", "f.txt");
    const refused = refusedLinkOnPath(through, WIN);
    expect(refused).toMatchObject({ link: at(`t${hops}`, "x"), reach: null, why: "too_many_readings" });
    expect(refusedLinkWords(refused!)).toContain(`can be read in more than ${MAX_LINK_READINGS} ways, so it is not followed`);
    // One link fewer on the way is inside the bound.
    expect(refusedLinkOnPath(at("t1", ...Array.from({ length: hops - 1 }, () => "n"), "x", "f.txt"), WIN)).toBeNull();
  });
});
