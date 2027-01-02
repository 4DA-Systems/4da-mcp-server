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
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { KEPT_PARTS, LINK_STEPS, MAX_LINK_HOPS, MAX_LINK_READINGS, _existsBelowAskedForTests, _forgetPlainFoldersForTests, _keptPartsForTests, _linkAheadForTests, _linkPlacesForTests, _linkReadsForTests, _linkStepsForTests, existsBelow, pathParts, refusedLinkOnPath, refusedLinkWords } from "../path-links.js";
import { projectFileStat } from "../live/text-file.js";
import { refusedLinkAmong } from "../project-tree.js";

const SHARE = "\\\\192.0.2.95\\share";
const WIN = { platform: "win32" as const };
const POSIX = { platform: "linux" as const };
const stepsBound = LINK_STEPS.most;
const waitingBound = LINK_STEPS.waiting;
const keptBound = KEPT_PARTS.most;
/** A target as it is written, part by part (path.join would take `l/..` out of it). */
const written = (...parts: string[]) => parts.join(path.sep);
let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-link-readings-")));
  _forgetPlainFoldersForTests();
});
afterEach(() => {
  LINK_STEPS.most = stepsBound;
  fs.rmSync(dir, { recursive: true, force: true });
});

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

// Review F1 of 2026-12-27, of the judge itself. How a target is walked differs by system, and each row gives the
// system as a parameter, so that both readings are held on every host.
describe("a link's target is walked as the system walks it", () => {
  it("POSIX: `..` after a link inside the target is the folder above where that link leads; Windows takes it out of the text", (ctx) => {
    for (const parts of [["q", "m"], ["q", "plain"], ["plain"]]) folder(...parts);
    if (!link(at("q", "m"), at("l"), "dir") || !link(written("l", "..", "plain"), at("t"), "dir") || !link(written(".", "l", ".", "..", "plain") + path.sep, at("t2"), "dir")) ctx.skip();
    // The folder the text would name with the dots taken out is known to be reached by no link: it is not taken for the place.
    expect(_linkPlacesForTests(at("plain"))).toEqual([at("plain")]);
    expect(_linkPlacesForTests(at("t"), POSIX)).toEqual([at("q", "plain")]);
    expect(_linkPlacesForTests(at("t"), WIN)).toEqual([at("plain")]);
    // A dot part and a separator at the end change nothing, in either.
    expect(_linkPlacesForTests(at("t2"), POSIX)).toEqual([at("q", "plain")]);
    expect(_linkPlacesForTests(at("t2"), WIN)).toEqual([at("plain")]);
    // The same with a known folder before the link: the run of names that is put together begins there, and ends at the dots.
    folder("a", "plain");
    if (!link(at("q", "m"), at("a", "l"), "dir") || !link(written("a", "l", "..", "plain"), at("t4"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("a", "plain"))).toEqual([at("a", "plain")]);
    expect(_linkPlacesForTests(at("t4"), POSIX)).toEqual([at("q", "plain")]);
    expect(_linkPlacesForTests(at("t4"), WIN)).toEqual([at("a", "plain")]);
    // An absolute target is walked from the root, with its own `..` the same way. (Not on a Windows host: Windows
    // takes the dots out of an absolute target when the link is made, so there is none to walk.)
    if (process.platform !== "win32") {
      if (!link(`${at("l")}${path.sep}..${path.sep}plain`, at("t3"), "dir")) ctx.skip();
      expect(_linkPlacesForTests(at("t3"), POSIX)).toEqual([at("q", "plain")]);
      expect(_linkPlacesForTests(at("t3"), WIN)).toEqual([at("plain")]);
    }
    // Below a caller's folder that is itself a link: from where that folder really is.
    if (!link(written("..", "..", "l", "..", "plain"), at("q", "m", "u"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("l", "u"), { below: at("l"), ...POSIX })).toEqual([at("q", "plain")]);
  });

  it.skipIf(process.platform === "win32")("POSIX: a lockfile that leads into /proc by that way is not read, though no part of its text says so", (ctx) => {
    folder("q", "m");
    if (!link(at("q", "m"), at("l"), "dir") || !link(written("l", "..", "evil"), at("package-lock.json"), "file") || !link("/proc/self/environ", at("q", "evil"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("package-lock.json"), { systemFiles: true })).toMatchObject({ link: at("q", "evil"), reach: { kind: "device", name: "/proc" } });
    expect(refusedLinkOnPath(at("package-lock.json"), { below: dir, systemFiles: true })).toMatchObject({ link: at("q", "evil") });
    expect(() => projectFileStat(at("package-lock.json"))).toThrow(/is not read: the link .*evil leads to "\/proc\/self\/environ"/);
    // The place a walked target ends in counts, also where no link's own text names it: `up -> /usr`, then `up/../proc`
    // (a file of /proc that no link leads to; where there is no /proc there is nothing to end in).
    if (!fs.existsSync("/usr") || !fs.existsSync("/proc/cpuinfo") || !link("/usr", at("up"), "dir") || !link(written("up", "..", "proc", "cpuinfo"), at("yarn.lock"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("yarn.lock"), { systemFiles: true })).toMatchObject({ link: at("yarn.lock"), reach: { kind: "device", name: "/proc" } });
    expect(refusedLinkOnPath(at("yarn.lock"))).toBeNull();
    // By way of a link of /proc itself (`self`): refused all the same, and the link that is named is that one.
    if (!link(written("up", "..", "proc", "self", "environ"), at("pnpm-lock.yaml"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("pnpm-lock.yaml"), { systemFiles: true })).toMatchObject({ link: "/proc/self", reach: { kind: "device", name: "/proc" } });
  });

  it("Windows: below a caller's folder that is a link, a junction further down is known by where that folder really is too", (ctx) => {
    for (const parts of [["repo", "sub"], ["repo", "k", "deep", "m"], ["u"], ["repo", "k", "evil"]]) folder(...parts);
    if (!link(at("repo", "sub"), at("u", "p"), "dir") || !junction(at("repo", "k", "deep", "m"), at("repo", "sub", "j")) || !link(written("..", "..", "evil"), at("repo", "k", "deep", "m", "x"), "dir") || !link(SHARE, at("repo", "evil"), "dir")) ctx.skip();
    // The system holds the name `repo\sub\j\x` once it has followed `u\p`, and takes `..\..\evil` from it.
    const file = at("u", "p", "j", "x", "f.txt");
    expect(refusedLinkOnPath(file, { below: at("u", "p"), ...WIN })).toMatchObject({ link: at("repo", "evil"), reach: { kind: "network" } });
    expect(refusedLinkOnPath(file, WIN)).toMatchObject({ link: at("repo", "evil") });
  });

  it("Windows: the paths a folder was written by go down with it, and those gained inside a link's target are kept", (ctx) => {
    for (const parts of [["m", "sub"], ["r"], ["a"], ["evil"]]) folder(...parts);
    if (!junction(at("m"), at("r", "l")) || !link(written("..", "..", "evil"), at("m", "sub", "x"), "dir") || !link(SHARE, at("r", "evil"), "dir")) ctx.skip();
    // Two folders below the junction: `r\l\sub\x` takes `..\..\evil` from `r\l\sub`, which is `r\evil`.
    expect(refusedLinkOnPath(at("r", "l", "sub", "x", "f.txt"), WIN)).toMatchObject({ link: at("r", "evil") });
    // A link whose own target is written through the junction: the folder it leads to is known by that path too.
    if (!link(at("r", "l", "sub"), at("a", "s"), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("a", "s", "x", "f.txt"), WIN)).toMatchObject({ link: at("r", "evil") });
    // By its own path the link leads to the plain folder.
    expect(refusedLinkOnPath(at("m", "sub", "x", "f.txt"), WIN)).toBeNull();
  });

  it.skipIf(process.platform === "win32")("a link in the caller's own folder that is not followed is said, when a link below needs to know where that folder is", (ctx) => {
    folder("q", "m");
    folder("r");
    fs.writeFileSync(at("q", "x.json"), "{}");
    // `//…` is this machine's own folder for the system and a share by its text for the rules of Windows.
    if (!link(`/${at("q", "m")}`, at("r", "s"), "dir") || !link(written("..", "x.json"), at("q", "m", "lock.json"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("r", "s", "lock.json"), { below: at("r", "s"), ...WIN })).toMatchObject({ link: at("r", "s"), reach: { kind: "network" } });
  });
});

describe("what a judging walks is the way from the place a link is in, and it is bounded", () => {
  /** A folder `depth` deep that holds `j0 -> j1 -> ... -> j<hops> `, the last a folder. */
  const chain = (depth: number, hops: number): string | null => {
    const deep = Array.from({ length: depth }, () => "d");
    folder(...deep, `j${hops}`);
    for (let i = 0; i < hops; i++) if (!link(`j${i + 1}`, at(...deep, `j${i}`), "dir")) return null;
    return at(...deep, "j0", "f.txt");
  };

  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: a chain of links in a deep folder costs its hops, not its hops times the depth", (_name, system) => {
    const file = chain(30, 20);
    if (file === null) return;
    const before = _linkStepsForTests();
    expect(refusedLinkOnPath(file, system)).toBeNull();
    const steps = _linkStepsForTests() - before;
    // The way down once, then one step for each hop: walked again from the root for every hop it was over 600, and
    // taken from the root in one step for every hop it is one more each.
    expect(steps).toBeGreaterThan(30);
    expect(steps).toBeLessThanOrEqual(pathParts(file).length + 20 + 2);
  });

  it("past the bound of one judging the path is not followed, and the words say why", () => {
    const file = chain(12, 30);
    if (file === null) return;
    LINK_STEPS.most = 40;
    const refused = refusedLinkOnPath(file, WIN);
    expect(refused).toMatchObject({ reach: null, why: "too_long_a_way" });
    expect(refusedLinkWords(refused!)).toContain("leads through links and more than 40 folders in all, so it is not followed");
    LINK_STEPS.most = stepsBound;
    expect(refusedLinkOnPath(file, WIN)).toBeNull();
  });
});

describe("folders lately known to be reached by no link are taken in one step", () => {
  const steps = (file: string, options: Parameters<typeof refusedLinkOnPath>[1] = { systemFiles: true }) => {
    const before = _linkStepsForTests();
    expect(refusedLinkOnPath(file, options)).toBeNull();
    return _linkStepsForTests() - before;
  };

  it("the same deep folder is walked once, and a path in it costs a step or two afterwards", () => {
    const deep = Array.from({ length: 40 }, () => "d");
    folder(...deep);
    for (const name of ["a.txt", "b.txt", "c.txt"]) fs.writeFileSync(at(...deep, name), "x");
    expect(steps(at(...deep, "a.txt"))).toBeGreaterThan(40);
    expect(steps(at(...deep, "b.txt"))).toBeLessThanOrEqual(2);
    // A folder below it, then a file in that one: from the folder two above, then from the one above.
    folder(...deep, "sub");
    fs.writeFileSync(at(...deep, "sub", "f.txt"), "x");
    expect(steps(at(...deep, "sub", "f.txt"))).toBeLessThanOrEqual(3);
    expect(steps(at(...deep, "sub", "f.txt"))).toBeLessThanOrEqual(2);
    // The folder itself, asked again: the whole of it in one step.
    expect(steps(at(...deep, "sub"))).toBe(1);
    // Forgotten, it is walked from the root again.
    _forgetPlainFoldersForTests();
    expect(steps(at(...deep, "c.txt"))).toBeGreaterThan(40);
  });

  // RF1's layout, small: counted in a Linux container at 200 links, 300 folders and 36 hops, one reading of the project
  // walked 273,557 parts, and 6.7.2 none.
  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: many links to one chain in a deep folder cost their hops each, and the depth once", (_name, system) => {
    const deep = Array.from({ length: 30 }, () => "d");
    const hops = 4;
    folder(...deep, "end");
    folder("in");
    for (let i = 0; i < hops; i++) if (!link(i === hops - 1 ? "end" : `j${i + 1}`, at(...deep, `j${i}`), "dir")) return;
    // From the top folder by a path that goes down, and from a folder beside the deep one by a path that goes up first
    // (and up again after a plain part, where the parts ahead are asked about anew).
    for (let i = 0; i < 3; i++) if (!link(written(...deep, "j0"), at(`r${i}`), "dir") || !link(written("..", "in", "..", ...deep, "j0"), at("in", `s${i}`), "dir")) return;
    for (const options of [system, { ...system, below: dir }]) {
      _forgetPlainFoldersForTests();
      expect(steps(at("r0"), options)).toBeGreaterThan(30);
      for (const name of [at("r1"), at("r2"), at("in", "s0"), at("in", "s1")]) {
        // The FIRST judging of each is the one counted: asked again, a link to folders is not read at all (below).
        expect(steps(name, options), name).toBeLessThanOrEqual(hops + 12);
        expect(_linkPlacesForTests(name, options), name).toEqual([at(...deep, "end")]);
      }
    }
  });

  it("a folder behind a link is not known by the link's path: the link is asked about each time, and one put on the way is found once the folders are forgotten", (ctx) => {
    folder("real", "in");
    fs.writeFileSync(at("real", "in", "f.txt"), "x");
    if (!link(at("real"), at("l"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("l", "in", "f.txt"))).toEqual([at("real", "in", "f.txt")]);
    // Asked again by the link's path: the path is not taken in one step past the link (the answer is the kept one, see below).
    const before = _linkStepsForTests();
    expect(_linkPlacesForTests(at("l", "in", "f.txt"))).toEqual([at("real", "in", "f.txt")]);
    expect(_linkStepsForTests() - before).toBeGreaterThanOrEqual(3);
    // Asked from inside the link, as a caller that stands in it: what lies below the caller's own text is not known to
    // be reached by no link (the text is not judged), so the same path from the root still asks about the link.
    _forgetPlainFoldersForTests();
    // (The way to this folder from the root is known again: only from a known way is anything taken in one step.)
    expect(refusedLinkOnPath(dir)).toBeNull();
    expect(_linkPlacesForTests(at("l", "in", "f.txt"), { below: at("l") })).toEqual([at("l", "in", "f.txt")]);
    expect(_linkPlacesForTests(at("l", "in", "f.txt"))).toEqual([at("real", "in", "f.txt")]);
    // The folder itself replaced by a link to a share: what was seen of it is believed for two seconds, as before; forgotten, it is refused.
    fs.rmSync(at("real", "in"), { recursive: true });
    if (!link(SHARE, at("real", "in"), "dir")) ctx.skip();
    _forgetPlainFoldersForTests();
    expect(refusedLinkOnPath(at("real", "in", "f.txt"), WIN)).toMatchObject({ link: at("real", "in"), reach: { kind: "network" } });
    expect(refusedLinkOnPath(at("l", "in", "f.txt"), WIN)).toMatchObject({ link: at("real", "in") });
  });

  it("Windows: past a link with a relative target, which is no junction, a target is taken from where that link leads alone", (ctx) => {
    for (const parts of [["w", "a", "b"], ["w", "y"], ["y"]]) folder(...parts);
    // `w/S -> a/b`, and in `a/b` the link `L -> ../../y`: the system opens `w/y`. Taken from the path S was written by it would be `y`.
    if (!link(written("a", "b"), at("w", "S"), "dir") || !link(written("..", "..", "y"), at("w", "a", "b", "L"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("w", "S", "L"), WIN)).toEqual([at("w", "y")]);
    expect(_linkPlacesForTests(at("w", "S", "L"), { ...WIN, below: at("w") })).toEqual([at("w", "y")]);
    // The system itself says so (on Windows as elsewhere: the link is a symbolic link).
    expect(fs.realpathSync.native(at("w", "S", "L"))).toBe(at("w", "y"));
    // A link with an absolute target may be a junction, and is still taken both ways.
    if (!junction(at("w", "a", "b"), at("w", "J"))) ctx.skip();
    expect(_linkPlacesForTests(at("w", "J", "L"), WIN)).toEqual(expect.arrayContaining([at("w", "y"), at("y")]));
  });
});

describe("the parts of a path are the system's own", () => {
  it("a backslash separates parts on Windows and is a character of a name elsewhere", () => {
    expect(pathParts("a\\b/c//d", "win32")).toEqual(["a", "b", "c", "d"]);
    expect(pathParts("a\\b/c//d", "linux")).toEqual(["a\\b", "c", "d"]);
    expect(pathParts("a\\b/c//d", "darwin")).toEqual(["a\\b", "c", "d"]);
    expect(pathParts("", "linux")).toEqual([]);
    expect(pathParts(path.join("a", "b"))).toEqual(["a", "b"]);
  });

  it.skipIf(process.platform === "win32")("POSIX: a link whose name holds a backslash is judged, by its own path and as another link's target", (ctx) => {
    if (!link(SHARE, at("a\\b"), "file") || !link("a\\b", at("t"), "file")) ctx.skip();
    for (const options of [WIN, { ...WIN, below: dir }]) {
      expect(refusedLinkOnPath(at("a\\b"), options)).toMatchObject({ link: at("a\\b"), reach: { kind: "network" } });
      expect(refusedLinkOnPath(at("t"), options)).toMatchObject({ link: at("a\\b"), reach: { kind: "network" } });
    }
    // A plain file where the two-part reading looked does not stand in for the link.
    folder("a");
    fs.writeFileSync(at("a", "b"), "x");
    expect(refusedLinkOnPath(at("t"), WIN)).toMatchObject({ link: at("a\\b") });
    // A folder link by such a name, and a file read past it.
    if (!link(SHARE, at("m\\n"), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("m\\n", "package.json"), { ...WIN, below: dir })).toMatchObject({ link: at("m\\n"), reach: { kind: "network" } });
    // Into /proc, where there is one: the file past the link is not there for a reader.
    if (!fs.existsSync("/proc/self/environ") || !link("/proc/self", at("p\\q"), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("p\\q", "environ"), { below: dir, systemFiles: true })).toMatchObject({ link: at("p\\q"), reach: { kind: "device", name: "/proc" } });
    expect(existsBelow(at("p\\q", "environ"), dir)).toBe(false);
  });
});

// Second review of the judge (2026-12-28), G1: `v\k` and `v\<KELVIN SIGN>` are two names where the file system keeps
// them apart, and one text when JavaScript folds the letter case.
describe("a path is below a folder by the text of the two, with no letter case folded", () => {
  const KELVIN = "\u212a";

  it("a relative target that names a link whose name folds to its own folder's: the link is found", (ctx) => {
    folder("v", "k");
    // (Where the file system takes the two names for one, the second cannot be made beside the first: nothing to tell apart.)
    if (!link(SHARE, at("v", KELVIN), "dir") || !link(written("..", KELVIN, "sub"), at("v", "k", "x"), "dir")) ctx.skip();
    for (const options of [WIN, { ...WIN, below: at("v", "k") }, { ...WIN, below: dir }]) {
      expect(refusedLinkOnPath(at("v", "k", "x"), options)).toMatchObject({ link: at("v", KELVIN), reach: { kind: "network" } });
    }
    expect(refusedLinkOnPath(at("v", "k", "x", "lock.json"), { ...WIN, below: at("v", "k") })).toMatchObject({ link: at("v", KELVIN) });
  });

  it("a path given under a name that folds to the caller's folder is walked from the root, not taken for one below it", (ctx) => {
    folder("v", "k", "sub");
    if (!link(SHARE, at("v", KELVIN), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("v", KELVIN, "sub", "f.txt"), { ...WIN, below: at("v", "k") })).toMatchObject({ link: at("v", KELVIN), reach: { kind: "network" } });
    // A path that IS below the caller's folder, by its text, is walked from there as before.
    expect(_linkPlacesForTests(at("v", "k", "sub"), { ...WIN, below: at("v", "k") })).toEqual([at("v", "k", "sub")]);
  });
});

// Second review of the judge (2026-12-28), G2 and its rule W1: what is believed, and for how long.
describe("where a link leads is believed as long as a plain folder is, and what it leads to that is no folder is looked at every time", () => {
  const reads = (file: string, options: Parameters<typeof refusedLinkOnPath>[1] = {}) => {
    const before = _linkReadsForTests();
    const places = _linkPlacesForTests(file, options);
    return { places, read: _linkReadsForTests() - before };
  };
  /** `j0 -> j1 -> ... -> end` in the folder `in`, each a link to the next by its name. */
  const chain = (name: string, hops: number, end: string, ...inFolder: string[]): boolean => {
    for (let i = 0; i < hops; i++) if (!link(i === hops - 1 ? end : `${name}${i + 1}`, at(...inFolder, `${name}${i}`), "dir")) return false;
    return true;
  };

  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: a chain of links is read once, whichever link to it is asked about, and from below a caller's folder too", (_name, system) => {
    folder("deep", "end");
    if (!chain("j", 6, "end", "deep")) return;
    for (const name of ["r0", "r1", "r2"]) if (!link(written("deep", "j0"), at(name), "dir")) return;
    expect(reads(at("r0"), system)).toEqual({ places: [at("deep", "end")], read: 7 });
    // The same link again reads nothing; another link to the chain reads itself alone.
    expect(reads(at("r0"), system)).toEqual({ places: [at("deep", "end")], read: 0 });
    expect(reads(at("r1"), system)).toEqual({ places: [at("deep", "end")], read: 1 });
    expect(reads(at("r2"), { ...system, below: dir })).toEqual({ places: [at("deep", "end")], read: 1 });
    expect(reads(at("r2", "x.txt"), { ...system, below: dir }).read).toBe(0);
    _forgetPlainFoldersForTests();
    expect(reads(at("r1"), system).read).toBe(7);
  });

  it("a link to a file, or to nothing, is read once, and what it leads to is looked at every time", (ctx) => {
    fs.writeFileSync(at("one.json"), "{}");
    fs.writeFileSync(at("two.json"), "{}");
    if (!link("one.json", at("lock.json"), "file") || !link("gone", at("dangling"), "dir")) ctx.skip();
    expect(reads(at("lock.json"), WIN)).toEqual({ places: [at("one.json")], read: 1 });
    expect(reads(at("lock.json"), WIN)).toEqual({ places: [at("one.json")], read: 0 });
    // The file it leads to becomes a link to a share, with no wait (the text alone is judged): refused at once.
    fs.rmSync(at("one.json"));
    if (!link(`${SHARE}\\x.json`, at("one.json"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("lock.json"), WIN)).toMatchObject({ link: at("one.json"), reach: { kind: "network" } });
    // Gone: nothing is there. Back: it is.
    fs.rmSync(at("one.json"));
    expect(reads(at("lock.json"), WIN)).toEqual({ places: [], read: 0 });
    fs.writeFileSync(at("one.json"), "{}");
    expect(reads(at("lock.json"), WIN)).toEqual({ places: [at("one.json")], read: 0 });
    // A link to another file in its place: read and judged at once.
    fs.rmSync(at("one.json"));
    if (!link("two.json", at("one.json"), "file")) ctx.skip();
    expect(reads(at("lock.json"), WIN)).toEqual({ places: [at("two.json")], read: 1 });
    // A name that was not there is looked for every time, and found when it is put there.
    expect(reads(at("dangling"))).toEqual({ places: [], read: 1 });
    expect(reads(at("dangling"))).toEqual({ places: [], read: 0 });
    folder("gone");
    expect(reads(at("dangling"))).toEqual({ places: [at("gone")], read: 0 });
  });

  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: a chain of links that ends in a file is read once, whichever link to it is asked about", (_name, system) => {
    // Third review of the judge (H2): 200 projects whose lockfile is a link to one chain of 36 held a ping for 6.2 s.
    folder("deep");
    fs.writeFileSync(at("deep", "end.json"), "{}");
    if (!chain("k", 6, "end.json", "deep")) return;
    for (const name of ["a.json", "b.json", "c.json"]) if (!link(written("deep", "k0"), at(name), "file")) return;
    expect(reads(at("a.json"), system)).toEqual({ places: [at("deep", "end.json")], read: 7 });
    expect(reads(at("a.json"), system)).toEqual({ places: [at("deep", "end.json")], read: 0 });
    expect(reads(at("b.json"), system)).toEqual({ places: [at("deep", "end.json")], read: 1 });
    // What a use walks is the link's own name and the last name of the chain, not the chain.
    const before = _linkStepsForTests();
    expect(reads(at("c.json"), { ...system, below: dir })).toEqual({ places: [at("deep", "end.json")], read: 1 });
    expect(reads(at("c.json"), { ...system, below: dir }).read).toBe(0);
    expect(_linkStepsForTests() - before).toBeLessThanOrEqual(2 * pathParts(dir).length + 12);
  });

  it("the links a kept link's last name stands for are counted once at each use, not twice", () => {
    // `x -> c/y0`, and y0 the first of 30 links that end in a file, each by an absolute target (which may be a junction,
    // so its use is its own): 31 links, inside the bound of 40.
    folder("c");
    fs.writeFileSync(at("c", "f.json"), "{}");
    for (let i = 0; i < 30; i++) if (!link(at("c", i === 29 ? "f.json" : `y${i + 1}`), at("c", `y${i}`), "file")) return;
    if (!link(written("c", "y0"), at("x"), "file")) return;
    expect(_linkPlacesForTests(at("c", "y0"), WIN)).toEqual([at("c", "f.json")]);
    // Read while the chain is kept, x stops before the chain's first link, and that link's 30 are not x's own.
    expect(_linkPlacesForTests(at("x"), WIN)).toEqual([at("c", "f.json")]);
    expect(_linkPlacesForTests(at("x"), WIN)).toEqual([at("c", "f.json")]);
    expect(refusedLinkOnPath(at("x"), WIN)).toBeNull();
  });

  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: a kept link to a chain that ends in a file is used in one step, however long the chain", (_name, system) => {
    folder("c");
    fs.writeFileSync(at("c", "f.json"), "{}");
    if (!chain("z", 30, "f.json", "c") || !link(written("c", "z0"), at("x"), "file")) return;
    expect(_linkPlacesForTests(at("x"), system)).toEqual([at("c", "f.json")]);
    const before = _linkStepsForTests();
    expect(reads(at("x"), system)).toEqual({ places: [at("c", "f.json")], read: 0 });
    expect(reads(at("c", "z0"), system)).toEqual({ places: [at("c", "f.json")], read: 0 });
    expect(reads(at("c", "z17"), system)).toEqual({ places: [at("c", "f.json")], read: 0 });
    // Three uses: each walks down to the link (the folders above it in one step or two) and the chain's last name.
    expect(_linkStepsForTests() - before).toBeLessThanOrEqual(15);
    // The 31 links are still counted: with a bound of 30 the path is one link too many, kept or not.
    expect(MAX_LINK_HOPS).toBe(40);
    for (let i = 0; i < 10; i++) if (!link(i === 9 ? "x" : `w${i + 1}`, at(`w${i}`), "file")) return;
    expect(refusedLinkOnPath(at("w0"), system)).toMatchObject({ reach: null, why: "too_many_links" });
    expect(refusedLinkOnPath(at("w1"), system)).toBeNull();
  });

  it.each([["kept before the link to it is read", true], ["read with the link to it", false]])("a link that gives the places it leads to a spelling is not passed through (%s): put there later, its folder has the spelling", (_name, first) => {
    // `x -> J`, and J may be a junction to `t/later`, which is not there yet. Then it is, with `L -> ../y` in it: `t/y` from
    // where the junction leads, `y` by the path it was written through.
    for (const parts of [["t", "y"], ["y"]]) folder(...parts);
    if (!junction(at("t", "later"), at("J")) || !link("J", at("x"), "dir")) return;
    if (first) expect(_linkPlacesForTests(at("J"), WIN)).toEqual([]);
    expect(_linkPlacesForTests(at("x"), WIN)).toEqual([]);
    expect(_linkPlacesForTests(at("x"), WIN)).toEqual([]);
    folder("t", "later");
    if (!link(written("..", "y"), at("t", "later", "L"), "dir")) return;
    expect((_linkPlacesForTests(at("x", "L"), WIN) as string[]).sort()).toEqual([at("t", "y"), at("y")].sort());
  });

  it.each([["POSIX", POSIX], ["Windows", WIN]])("%s: a link that the last name of a kept chain became is counted once at each use", (_name, system) => {
    // 37 links that end in a file, kept; then that file becomes a link to another file. `w -> x -> c/v0`: 40 links, the bound.
    folder("c");
    fs.writeFileSync(at("c", "f.json"), "{}");
    fs.writeFileSync(at("c", "g.json"), "{}");
    if (!chain("v", 37, "f.json", "c")) return;
    expect(_linkPlacesForTests(at("c", "v0"), system)).toEqual([at("c", "f.json")]);
    fs.rmSync(at("c", "f.json"));
    if (!link("g.json", at("c", "f.json"), "file") || !link(written("c", "v0"), at("x"), "file") || !link("x", at("w"), "file")) return;
    for (let use = 0; use < 3; use++) expect(_linkPlacesForTests(at("w"), system), `use ${use}`).toEqual([at("c", "g.json")]);
  });

  it.skipIf(process.platform === "win32")("a link kept for a reader that does not ask about system files is judged anew for one that does", (ctx) => {
    // Its text names /proc, and where it ends does not (`/proc/self/root` is the root folder).
    if (!link("/proc/self/root/tmp", at("p"), "dir")) ctx.skip();
    expect(refusedLinkOnPath(at("p"))).toBeNull();
    expect(refusedLinkOnPath(at("p"))).toBeNull();
    expect(refusedLinkOnPath(at("p"), { systemFiles: true })).toMatchObject({ link: at("p"), reach: { kind: "device" } });
  });

  it("what a kept link cost to read counts again each time it is used: the bounds on links and on folders hold", () => {
    // Two chains of 25 links; a link in the folder the first ends in leads on to the second: 51 links on one path.
    folder("a", "d1");
    folder("b", "d2");
    if (!chain("p", 25, "d1", "a") || !chain("q", 25, "d2", "b") || !link(written("..", "..", "b", "q0"), at("a", "d1", "on"), "dir")) return;
    expect(MAX_LINK_HOPS).toBe(40);
    expect(_linkPlacesForTests(at("a", "p0"))).toEqual([at("a", "d1")]);
    expect(_linkPlacesForTests(at("b", "q0"))).toEqual([at("b", "d2")]);
    // Both chains are kept now; the path through both is still one link too many.
    expect(refusedLinkOnPath(at("a", "p0", "on", "x"))).toMatchObject({ reach: null, why: "too_many_links" });
    // And the folders walked: each chain cost about 25 parts; 40 are not enough for the two, kept or not.
    LINK_STEPS.most = 40;
    expect(refusedLinkOnPath(at("a", "p0", "on", "x"))).toMatchObject({ reach: null });
    LINK_STEPS.most = stepsBound;
    // The folders by themselves, with the links inside their bound: two chains of 18 and the link between them are 37.
    folder("c", "d3");
    folder("e", "d4");
    if (!chain("s", 18, "d3", "c") || !chain("t", 18, "d4", "e") || !link(written("..", "..", "e", "t0"), at("c", "d3", "on"), "dir")) return;
    const through = at("c", "s0", "on", "x");
    expect(refusedLinkOnPath(through)).toBeNull();
    // Every link is kept now. What the path really walks from here on is a few parts; what the kept links cost to
    // read, some 38 parts, is charged on top each time: with room for the parts walked and ten more, it is past the bound.
    const before = _linkStepsForTests();
    expect(refusedLinkOnPath(through)).toBeNull();
    LINK_STEPS.most = _linkStepsForTests() - before + 10;
    expect(refusedLinkOnPath(through)).toMatchObject({ reach: null, why: "too_long_a_way" });
    LINK_STEPS.most = stepsBound;
    // A kept link that is the path's LAST part: the folders it stands for are charged at once, with no part after it to notice.
    const last = at("c", "s0");
    expect(refusedLinkOnPath(last)).toBeNull();
    const at2 = _linkStepsForTests();
    expect(refusedLinkOnPath(last)).toBeNull();
    LINK_STEPS.most = _linkStepsForTests() - at2 + 5;
    expect(refusedLinkOnPath(last)).toMatchObject({ link: last, reach: null, why: "too_long_a_way" });
    LINK_STEPS.most = stepsBound;
  });

  describe("with the clock in the test's hands", () => {
    let clock = 0;
    beforeEach(() => {
      clock = Date.now();
      vi.spyOn(Date, "now").mockImplementation(() => clock);
    });
    afterEach(() => vi.restoreAllMocks());
    /** `rel` (a folder or a link) taken away and made a link to the local folder `to`. */
    const turn = (to: string, ...rel: string[]) => {
      fs.rmSync(at(...rel), { recursive: true, force: true });
      return link(to, at(...rel), "dir");
    };

    it("a known way and a kept link stop holding after two seconds, and not before", (ctx) => {
      for (const parts of [["a", "b", "c"], ["other", "c"], ["real"], ["real2"]]) folder(...parts);
      for (const parts of [["a", "b", "c"], ["other", "c"]]) fs.writeFileSync(at(...parts, "f.txt"), "x");
      if (!link(at("real"), at("l"), "dir")) ctx.skip();
      expect(_linkPlacesForTests(at("a", "b", "c", "f.txt"))).toEqual([at("a", "b", "c", "f.txt")]);
      expect(_linkPlacesForTests(at("l"))).toEqual([at("real")]);
      // A folder on the way becomes a link (to a local folder), and the link is turned to another folder.
      if (!turn(at("other"), "a", "b") || !turn(at("real2"), "l")) ctx.skip();
      clock += 1_900;
      expect(_linkPlacesForTests(at("a", "b", "c", "f.txt"))).toEqual([at("a", "b", "c", "f.txt")]);
      expect(_linkPlacesForTests(at("l"))).toEqual([at("real")]);
      // Asked steadily, what is believed is not believed for longer: the two seconds run from when it was SEEN.
      clock += 200;
      // (A folder beside them is seen anew, so the way down to this folder is known again and a run may be taken from it.)
      expect(_linkPlacesForTests(at("real2"))).toEqual([at("real2")]);
      expect(_linkPlacesForTests(at("a", "b", "c", "f.txt"))).toEqual([at("other", "c", "f.txt")]);
      expect(_linkPlacesForTests(at("l"))).toEqual([at("real2")]);
    });

    it("where a link to a file leads is believed for two seconds: the link turned to another file is seen after them, not before", (ctx) => {
      fs.writeFileSync(at("one.json"), "{}");
      fs.writeFileSync(at("two.json"), "{}");
      if (!link("one.json", at("lock.json"), "file")) ctx.skip();
      expect(_linkPlacesForTests(at("lock.json"))).toEqual([at("one.json")]);
      fs.rmSync(at("lock.json"));
      if (!link("two.json", at("lock.json"), "file")) ctx.skip();
      clock += 1_900;
      expect(_linkPlacesForTests(at("lock.json"))).toEqual([at("one.json")]);
      clock += 200;
      expect(_linkPlacesForTests(at("lock.json"))).toEqual([at("two.json")]);
    });

    it.each([
      ["a folder walked part by part", ["f2"], false, "a", false],
      ["folders taken in one step", ["f2", "x", "y"], true, "a", false],
      ["a folder that a link inside its reading went by", ["f2"], false, "top", false],
      // The seventh pass of the first review (V9): the link inside is not read then, it is kept already.
      ["a kept link that its reading used", ["f2"], false, "top", true],
    ] as const)("a kept link is good no longer than the oldest thing its reading went by: %s", (_name, mid, again, asked, inner) => {
      // `top -> a`, `a -> <mid>/b`, and in <mid> the link `b -> <up>/f3/e`. The folders of <mid> are not on the way to
      // where the links end, and are the oldest thing their reading goes by:
      const up = mid.map(() => "..");
      for (const parts of [[...mid], ["f3", "e"], ["f3", "e2"], ["alt"]]) folder(...parts);
      if (!link(written(...up, "f3", "e"), at(...mid, "b"), "dir") || !link(written(...mid, "b"), at("a"), "dir") || !link("a", at("top"), "dir")) return;
      // at 0 s the way down to the test's folder is seen;
      expect(_linkPlacesForTests(at("none"))).toEqual([]);
      // at 1.5 s the folders of <mid>, which holds until 3.5 s;
      clock += 1_500;
      expect(_linkPlacesForTests(at(...mid, "none"))).toEqual([]);
      // at 2.1 s the way down again, and the folders the links end in: until 4.1 s;
      clock += 600;
      expect(_linkPlacesForTests(at("f3", "e", "none"))).toEqual([]);
      // (at 2.5 s <mid> is asked about once more, so that the whole way to it is known and a walk takes it in one step;)
      clock += 400;
      if (again) expect(_linkPlacesForTests(at(...mid, "none"))).toEqual([]);
      // at 3.0 s the link is read. Everything on the way to where it ends holds until 4.1 s, and <mid> until 3.5 s.
      clock += 500;
      if (inner) expect(_linkPlacesForTests(at("a"))).toEqual([at("f3", "e")]);
      expect(_linkPlacesForTests(at(asked))).toEqual([at("f3", "e")]);
      // The first folder of <mid> becomes a link to a folder in which `b` leads elsewhere.
      folder("alt", ...mid.slice(1));
      if (!link(written(...up, "f3", "e2"), at("alt", ...mid.slice(1), "b"), "dir") || !turn(at("alt"), mid[0]!)) return;
      // At 3.8 s what was seen of <mid> holds no longer, and nothing else has stopped holding: the link is read anew.
      clock += 800;
      expect(_linkPlacesForTests(at(asked))).toEqual([at("f3", "e2")]);
    });
  });

  it("Windows: the spellings of a folder take the step ahead with it, and a link met through another spelling is read for itself", (ctx) => {
    // `J` may be a junction to `t/real`; three folders down, `L -> ../../../../y` is `y` by the path it was written through and `t/y` from where it is.
    for (const parts of [["t", "real", "d1", "d2", "d3"], ["t", "y"], ["y"]]) folder(...parts);
    if (!junction(at("t", "real"), at("J")) || !link(written("..", "..", "..", "..", "y"), at("t", "real", "d1", "d2", "d3", "L"), "dir")) ctx.skip();
    // The folders below the junction are known first, so the walk past it takes them in one step.
    expect(_linkPlacesForTests(at("t", "real", "d1", "d2", "d3", "none"), WIN)).toEqual([]);
    // By its own path the link leads to one place (kept); through the junction to two: the kept answer is not the junction's.
    expect(_linkPlacesForTests(at("t", "real", "d1", "d2", "d3", "L"), WIN)).toEqual([at("t", "y")]);
    expect((_linkPlacesForTests(at("J", "d1", "d2", "d3", "L"), WIN) as string[]).sort()).toEqual([at("t", "y"), at("y")].sort());
    // Asked again, the junction is a kept link: the folder it leads to still has the junction's spelling, so both readings are there.
    expect((_linkPlacesForTests(at("J", "d1", "d2", "d3", "L"), WIN) as string[]).sort()).toEqual([at("t", "y"), at("y")].sort());
  });
});

// Second review of the judge (2026-12-28), G2: three names asked of each of 200 folders that are links to one chain
// of 36 links cost 3 s on Windows, in the system's own walk of the chain for every name.
describe("a name is asked of the system where its folder really is", () => {
  it("behind a link to a folder: the name is asked in the folder the link leads to, and the answer is the system's", (ctx) => {
    folder("real", "venv");
    fs.writeFileSync(at("real", "venv", "pyvenv.cfg"), "home = x\n");
    if (!link("real", at("l1"), "dir") || !link("l1", at("l0"), "dir")) ctx.skip();
    for (const [name, there] of [["pyvenv.cfg", true], ["conda-meta", false]] as const) {
      expect(existsBelow(at("l0", "venv", name), dir), name).toBe(there);
      expect(_existsBelowAskedForTests()).toEqual([at("real", "venv", name)]);
      expect(fs.existsSync(at("l0", "venv", name))).toBe(there);
    }
    // The name that is itself the link: every link past it is judged, and the system is asked through it.
    expect(existsBelow(at("l0"), dir)).toBe(true);
    expect(_existsBelowAskedForTests()).toEqual([at("l0"), at("l0")]);
    // A link of the kind for folders that leads to a file: whatever this system finds through it (Windows nothing).
    if (!link(written("real", "venv", "pyvenv.cfg"), at("odd"), "dir")) ctx.skip();
    expect(existsBelow(at("odd"), dir)).toBe(fs.existsSync(at("odd")));
    // Below one that leads nowhere nothing is asked of the system: the judge found no place, so nothing is there.
    if (!link("gone", at("dangling"), "dir")) ctx.skip();
    expect(existsBelow(at("dangling"), dir)).toBe(false);
    expect(existsBelow(at("dangling", "pyvenv.cfg"), dir)).toBe(false);
    expect(_existsBelowAskedForTests()).toEqual([]);
  });

  it("a folder that may be in more than one place: the name is asked by the path as it is written, which is the system's own way to it", (ctx) => {
    // `J` may be a junction to `t/real`; below it `L -> ../../y` is `y` by the path it was written through and `t/y` from where it is.
    for (const parts of [["t", "real", "d1"], ["t", "y"], ["y"]]) folder(...parts);
    fs.writeFileSync(at("t", "y", "in-one"), "x");
    fs.writeFileSync(at("y", "in-other"), "x");
    if (!junction(at("t", "real"), at("J")) || !link(written("..", "..", "y"), at("t", "real", "d1", "L"), "dir")) ctx.skip();
    expect((_linkPlacesForTests(at("J", "d1", "L"), WIN) as string[]).sort()).toEqual([at("t", "y"), at("y")].sort());
    for (const name of ["in-one", "in-other"]) {
      // Whichever of the two this system opens, the answer is its own.
      expect(existsBelow(at("J", "d1", "L", name), dir, WIN), name).toBe(fs.existsSync(at("J", "d1", "L", name)));
      expect(_existsBelowAskedForTests()).toEqual([at("J", "d1", "L", name)]);
    }
  });

  it("one place found where two were possible: the name is asked by the path as it is written", (ctx) => {
    // Third review of the judge (H3): `r/l` may be a junction to `m`, and `m/x -> ../y`. `y` is there beside `m` and not in `r`,
    // which is where Windows takes it from past a junction: the one place found is not the one the system opens.
    for (const parts of [["m"], ["r"], ["y"]]) folder(...parts);
    fs.writeFileSync(at("y", "name.txt"), "x");
    if (!junction(at("m"), at("r", "l")) || !link(written("..", "y"), at("m", "x"), "dir")) ctx.skip();
    expect(_linkPlacesForTests(at("r", "l", "x"), WIN)).toEqual([at("y")]);
    const asked = at("r", "l", "x", "name.txt");
    expect(existsBelow(asked, dir, WIN)).toBe(fs.existsSync(asked));
    expect(_existsBelowAskedForTests()).toEqual([asked]);
    // Asked again, with the links kept: the same.
    expect(existsBelow(asked, dir, WIN)).toBe(fs.existsSync(asked));
    expect(_existsBelowAskedForTests()).toEqual([asked]);
  });

  it("a kept link past which a target was taken two ways says so at each use", (ctx) => {
    // The layout above, reached through `o -> r/l/x`: read once, `o` stops at `y`, the one place found, and is kept. Used
    // again, nothing past the junction is walked: that two places were possible is what the kept link itself says.
    for (const parts of [["m"], ["r"], ["y"]]) folder(...parts);
    fs.writeFileSync(at("y", "name.txt"), "x");
    if (!junction(at("m"), at("r", "l")) || !link(written("..", "y"), at("m", "x"), "dir") || !link(written("r", "l", "x"), at("o"), "dir")) ctx.skip();
    const asked = at("o", "name.txt");
    expect(existsBelow(asked, dir, WIN)).toBe(fs.existsSync(asked));
    expect(_existsBelowAskedForTests()).toEqual([asked]);
    const before = _linkReadsForTests();
    expect(existsBelow(asked, dir, WIN)).toBe(fs.existsSync(asked));
    expect(_existsBelowAskedForTests()).toEqual([asked]);
    // (Kept it was: the second use read no link.)
    expect(_linkReadsForTests() - before).toBe(0);
  });

  it("in a plain folder the name is asked as it is written", () => {
    folder("plain");
    fs.writeFileSync(at("plain", "package.json"), "{}");
    expect(existsBelow(at("plain", "package.json"), dir)).toBe(true);
    expect(_existsBelowAskedForTests()).toEqual([at("plain", "package.json")]);
    expect(existsBelow(at("plain", "none.json"), dir)).toBe(false);
    expect(existsBelow(at("nowhere", "package.json"), dir)).toBe(false);
  });
});

// Fourth review of the judge (2026-12-28). I3: past a link whose target was taken more than one way, a way stopped at
// the one place found, and the reading that had led to nothing was not looked at again while the link around it was
// kept. I2: 36 dead links whose targets were each 2,000 parts long were read, and their parts put together, at every
// judging. And three rules of round 5 that no row held (the reviewer's V5, V11 and V6).
describe("what the fourth review of the judge found", () => {
  afterEach(() => {
    LINK_STEPS.waiting = waitingBound;
    KEPT_PARTS.most = keptBound;
  });
  const reads = (file: string, options: Parameters<typeof refusedLinkOnPath>[1] = {}) => {
    const before = _linkReadsForTests();
    const places = _linkPlacesForTests(file, options);
    return { places, read: _linkReadsForTests() - before };
  };
  const many = (n: number, name = "a") => Array<string>(n).fill(name);

  describe("a reading that led to nothing is looked at again, also past a link more", () => {
    /** `p/l` may be a junction to `m`, `m/x -> ../y`, `y` beside `m`; `p/y` is not there: where Windows takes `x` from past the junction. */
    const layout = (): boolean => {
      for (const name of ["m", "p", "y"]) folder(name);
      folder("y", "d");
      return junction(at("m"), at("p", "l")) && link(written("..", "y"), at("m", "x"), "dir");
    };
    it.each([
      ["a link to the link past the junction", ["l", "x"], ["z", "f"]],
      ["the same, and the path goes on through a folder", ["l", "x"], ["z", "d", "f"]],
      ["a link whose target goes on through a folder", ["l", "x", "d"], ["z", "f"]],
    ])("%s: a link to a share put where the other reading leads is found at once", (_name, target, asked) => {
      if (!layout() || !link(written(...target), at("p", "z"), "dir")) return;
      const file = at("p", ...asked);
      for (const options of [WIN, { below: dir, ...WIN }, { below: at("p"), ...WIN }]) {
        _forgetPlainFoldersForTests();
        fs.rmSync(at("p", "y"), { recursive: true, force: true });
        // Three judgings: the links are kept by the last of them.
        for (let i = 0; i < 3; i++) expect(refusedLinkOnPath(file, options), JSON.stringify(options)).toBeNull();
        if (!link(SHARE, at("p", "y"), "dir")) return;
        expect(refusedLinkOnPath(file, options), JSON.stringify(options)).toMatchObject({ link: at("p", "y"), reach: { kind: "network" } });
      }
    });

    it("a link around a KEPT link whose target was taken two ways has no place to stop at either", (ctx) => {
      // The seventh pass of the first review (V4): `p/w -> z -> l/x`, and `p/z` is kept before `p/w` is read. What
      // `p/w` is kept with has to say that two places were possible, or a link put at `p/y`, where the other reading
      // leads, is not seen. The target put there is a device name of Windows' that is not there: nothing is opened.
      if (!layout() || !link(written("l", "x"), at("p", "z"), "dir") || !link("z", at("p", "w"), "dir")) ctx.skip();
      for (const kept of [true, false]) {
        _forgetPlainFoldersForTests();
        fs.rmSync(at("p", "y"), { recursive: true, force: true });
        if (kept) expect(refusedLinkOnPath(at("p", "z"), WIN)).toBeNull();
        expect(refusedLinkOnPath(at("p", "w"), WIN)).toBeNull();
        if (!link("\\\\.\\zq-none", at("p", "y"), "dir")) ctx.skip();
        expect(refusedLinkOnPath(at("p", "w"), WIN), String(kept)).toMatchObject({ link: at("p", "y"), reach: { kind: "device" } });
      }
    });

    it("a link past the one whose target was taken two ways does not become the place the way stops at", (ctx) => {
      // `p/z -> l/x/k`, and `y/k -> f` is a link to a file: its stops lie past `x`, and a way that stopped there would
      // not come to `p/y` again.
      if (!layout()) ctx.skip();
      fs.writeFileSync(at("y", "f"), "x");
      if (!link("f", at("y", "k"), "file") || !link(written("l", "x", "k"), at("p", "z"), "file")) ctx.skip();
      for (let i = 0; i < 3; i++) expect(refusedLinkOnPath(at("p", "z"), WIN)).toBeNull();
      if (!link(SHARE, at("p", "y"), "dir")) ctx.skip();
      expect(refusedLinkOnPath(at("p", "z"), WIN)).toMatchObject({ link: at("p", "y"), reach: { kind: "network" } });
    });
  });

  describe("what a way holds to be walked is bounded", () => {
    it("a link is not followed when more parts would wait behind it than the bound, and the answer is the same kept or not", (ctx) => {
      // `j1 -> j2/a*40`, `j2 -> j3/a*40`, `j3 -> zq-none`: no target is long by itself.
      if (!link("zq-none", at("j3"), "file") || !link(written("j3", ...many(40)), at("j2"), "file") || !link(written("j2", ...many(40)), at("j1"), "file")) ctx.skip();
      for (const name of ["j1", "j2", "j3"]) expect(refusedLinkOnPath(at(name)), name).toBeNull();
      _forgetPlainFoldersForTests();
      LINK_STEPS.waiting = 60;
      // One target of 41 parts waits: inside the bound. (The link is kept by this.)
      expect(refusedLinkOnPath(at("j2"))).toBeNull();
      for (const forgotten of [false, true]) {
        if (forgotten) _forgetPlainFoldersForTests();
        // Two targets wait together when the second link is met in the first one's target: 40 and 41.
        const refused = refusedLinkOnPath(at("j1"));
        expect(refused, String(forgotten)).toMatchObject({ link: at("j2"), reach: null, why: "too_long_a_target" });
        expect(refusedLinkWords(refused!)).toContain("more than 60 names still to be walked");
        // The parts of the path that is judged wait as a target's do: 30 and 41.
        expect(refusedLinkOnPath(at("j2", ...many(30, "b"))), String(forgotten)).toMatchObject({ link: at("j2"), why: "too_long_a_target" });
      }
    });

    it("a kept link keeps the most that waited while it was read, the links inside it counted", (ctx) => {
      if (!link("zq-none", at("j3"), "file") || !link(written("j3", ...many(40)), at("j2"), "file") || !link(written("j2", ...many(40)), at("j1"), "file")) ctx.skip();
      LINK_STEPS.waiting = 100;
      // Read whole: 41 wait at `j1`, 81 at `j2` and at `j3`. Inside the bound, and kept.
      expect(refusedLinkOnPath(at("j1"))).toBeNull();
      expect(reads(at("j1")).read).toBe(0);
      // With 30 parts more behind it, 111 would wait at `j2`: not followed, kept or read.
      expect(refusedLinkOnPath(at("j1", ...many(30, "b")))).toMatchObject({ why: "too_long_a_target" });
      _forgetPlainFoldersForTests();
      expect(refusedLinkOnPath(at("j1", ...many(30, "b")))).toMatchObject({ link: at("j2"), why: "too_long_a_target" });
      // And with 19 more, 100 wait: followed both ways.
      expect(refusedLinkOnPath(at("j1", ...many(19, "b")))).toBeNull();
      expect(refusedLinkOnPath(at("j1", ...many(19, "b")))).toBeNull();
    });

    it("the bound is one that no path of a project comes near, and a link that is not followed is not kept", (ctx) => {
      expect(LINK_STEPS.waiting).toBe(1_024);
      // The review's layout with shorter targets: 36 links, each `j<i> -> j<i+1>/a*1500`, the last leading to nothing.
      if (!link("zq-none", at("j36"), "file")) ctx.skip();
      for (let i = 35; i >= 1; i--) if (!link(written(`j${i + 1}`, ...many(1500)), at(`j${i}`), "file")) ctx.skip();
      const before = _linkReadsForTests();
      expect(refusedLinkOnPath(at("j1"))).toMatchObject({ link: at("j1"), why: "too_long_a_target" });
      // The first link is read and not followed; the same the next time.
      expect(_linkReadsForTests() - before).toBe(1);
      expect(refusedLinkOnPath(at("j1"))).toMatchObject({ why: "too_long_a_target" });
      expect(_linkReadsForTests() - before).toBe(2);
      expect(_keptPartsForTests()).toBe(0);
      // A target of 1,000 names is followed: it leads to nothing here.
      if (!link(written("zq-none", ...many(999)), at("long"), "file")) ctx.skip();
      expect(refusedLinkOnPath(at("long"))).toBeNull();
    });

    it("all kept links together hold a bounded number of parts: past it every one is forgotten", (ctx) => {
      for (const name of ["k1", "k2", "k3"]) if (!link(written("zq-none", ...many(11)), at(name), "file")) ctx.skip();
      KEPT_PARTS.most = 30;
      expect(reads(at("k1")).read).toBe(1);
      expect(_keptPartsForTests()).toBe(12);
      expect(reads(at("k2")).read).toBe(1);
      expect(_keptPartsForTests()).toBe(24);
      expect(reads(at("k1")).read).toBe(0);
      // The third does not fit beside the two: they are forgotten, and it is kept.
      expect(reads(at("k3")).read).toBe(1);
      expect(_keptPartsForTests()).toBe(12);
      expect(reads(at("k3")).read).toBe(0);
      expect(reads(at("k1")).read).toBe(1);
    });

    it("a run of names is put together only when its first name is a known way, and then no more than its first 512", () => {
      folder("a");
      const far = (first: string) => at(first, ...many(3000, "zq"));
      // The folder `a` is seen: a known way.
      expect(refusedLinkOnPath(at("a", "x"))).toBeNull();
      let before = _linkAheadForTests();
      // 3,001 names below the caller's folder, of which the first is not there: nothing is put together.
      expect(refusedLinkOnPath(far("zq-none"), { below: dir })).toBeNull();
      expect(_linkAheadForTests() - before).toBe(0);
      before = _linkAheadForTests();
      // The first is there: three runs are asked, none longer than the bound.
      expect(refusedLinkOnPath(far("a"), { below: dir })).toBeNull();
      const joined = _linkAheadForTests() - before;
      expect(joined).toBeGreaterThan(0);
      expect(joined).toBeLessThanOrEqual(3 * 512);
    });
  });

  describe("rules of the kept stops that no row held", () => {
    it.each([
      ["read with the link around it", false],
      ["kept before the link around it is read", true],
    ])("the parts after a link that leads to nothing are walked when the name appears (%s)", (_name, first) => {
      // `k -> n` leads to nothing, and `o -> k/more`. Then `n/more` is made: `o` leads there, and nowhere else.
      if (!link("n", at("k"), "dir") || !link(written("k", "more"), at("o"), "dir")) return;
      if (first) expect(_linkPlacesForTests(at("k"))).toEqual([]);
      expect(_linkPlacesForTests(at("o"))).toEqual([]);
      expect(_linkPlacesForTests(at("o"))).toEqual([]);
      folder("n", "more");
      expect(_linkPlacesForTests(at("o"))).toEqual([at("n", "more")]);
    });

    it.skipIf(process.platform === "win32")("a kept link's end is asked again whether it lies in a system tree", (ctx) => {
      // `j -> /tmp`, `k -> j/../dev/shm/<name>`: by its text the target is in this folder, and nothing is at its end yet.
      const shm = "/dev/shm";
      const name = `zq-4da-link-${process.pid}-${Date.now()}`;
      try {
        fs.accessSync(shm, fs.constants.W_OK);
        if (fs.lstatSync(shm).isSymbolicLink() || fs.lstatSync("/tmp").isSymbolicLink()) ctx.skip();
      } catch {
        ctx.skip();
      }
      if (!link("/tmp", at("j"), "dir") || !link(written("j", "..", "dev", "shm", name), at("k"), "file")) ctx.skip();
      try {
        expect(refusedLinkOnPath(at("k"), { systemFiles: true })).toBeNull();
        expect(reads(at("k"), { systemFiles: true }).read).toBe(0);
        fs.writeFileSync(path.join(shm, name), "x");
        expect(refusedLinkOnPath(at("k"), { systemFiles: true })).toMatchObject({ link: at("k"), reach: { kind: "device", name: "/dev" } });
      } finally {
        fs.rmSync(path.join(shm, name), { force: true });
      }
    });
  });
});

// Round 8 of the judge (2026-12-29). Rounds 6 and 7 said of a link met again while it is being read that it "leads
// nowhere, as for the system, so it may be followed", and in two reviews that was wrong on Windows with a link to a share
// behind it (J1, K1 below). Nothing is inferred from a ring now: it is read to the bound of MAX_LINK_HOPS links and not followed.
describe("a link that leads back to itself is read to the bound, and is not followed", () => {
  const reads = (ask: () => unknown) => {
    const before = _linkReadsForTests();
    const got = ask();
    return { got, read: _linkReadsForTests() - before };
  };
  it.each([
    ["a link to itself", [["self", "self"]], "self"],
    ["two links in a ring", [["a", "b"], ["b", "a"]], "a"],
    ["a link whose target goes through itself", [["x", "x/y"]], "x"],
    ["a ring reached through a link outside it", [["a", "b"], ["b", "a"], ["in", "a"]], "in"],
    ["a chain of six links that ends in a ring", [["c1", "c2"], ["c2", "c3"], ["c3", "c4"], ["c4", "c5"], ["c5", "c6"], ["c6", "c6"]], "c1"],
  ] as Array<[string, Array<[string, string]>, string]>)("%s: refused, whole and below a folder, and one judging reads no more links than the bound", (_name, made, asked) => {
    for (const [name, target] of made) if (!link(written(...target.split("/")), at(name), "dir")) return;
    for (const system of [POSIX, WIN]) {
      _forgetPlainFoldersForTests();
      // Twice: read, and with what the first judging may have kept (nothing of a ring is).
      for (let i = 0; i < 2; i++) {
        for (const [file, options] of [[at(asked), {}], [at(asked, "f"), {}], [at(asked), { below: dir }], [at(asked, "f"), { below: dir }]] as const) {
          const { got, read } = reads(() => refusedLinkOnPath(file, { ...options, ...system }));
          expect(got).toMatchObject({ reach: null, why: "too_many_links" });
          expect(read).toBe(MAX_LINK_HOPS);
        }
      }
      // Every link of the ring by itself too, and a name behind it is not said to be there.
      for (const [name] of made) expect(refusedLinkOnPath(at(name), system), name).toMatchObject({ why: "too_many_links" });
      expect(existsBelow(at(asked, "pyvenv.cfg"), dir, system)).toBe(false);
    }
    expect(_keptPartsForTests()).toBe(0);
    expect(refusedLinkWords(refusedLinkOnPath(at(asked))!)).toContain(`leads through more than ${MAX_LINK_HOPS} links`);
  });

  it("K5: a ring whose path grows at every turn costs no more, and is refused", () => {
    // `a/j` leads to `a` by an absolute target (a junction), and `a/x -> j/x`.
    folder("a");
    if (!junction(at("a"), at("a", "j")) || !link(written("j", "x"), at("a", "x"), "dir")) return;
    for (const options of [WIN, { below: dir, ...WIN }, { below: at("a"), ...WIN }, POSIX]) {
      _forgetPlainFoldersForTests();
      const { got, read } = reads(() => refusedLinkOnPath(at("a", "x"), options));
      expect(got, JSON.stringify(options)).toMatchObject({ reach: null, why: "too_many_links" });
      expect(read).toBeLessThanOrEqual(MAX_LINK_HOPS);
    }
    expect(refusedLinkAmong(at("a"), fs.readdirSync(at("a"), { withFileTypes: true }))).toMatchObject({ link: at("a", "x"), why: "too_many_links" });
  });

  it("a chain of links that is no ring is still not followed past the bound", () => {
    for (let i = MAX_LINK_HOPS + 1; i >= 0; i--) if (!link(i === MAX_LINK_HOPS + 1 ? "zq-none" : `c${i + 1}`, at(`c${i}`), "dir")) return;
    expect(refusedLinkOnPath(at("c0"))).toMatchObject({ reach: null, why: "too_many_links" });
    expect(refusedLinkOnPath(at("c2"))).toBeNull();
  });
});

// Fifth and sixth review of the judge (2026-12-28 and 2026-12-29). Rounds 6 and 7 took a link met again while it was
// being read for a ring that leads nowhere. Windows goes on where the same link is met by another spelling of its
// folder (J1), and one SET of spellings can stand for two paths (K1): a link to a share past it was followed unjudged.
// And rules of round 6 that no row held (T1, T4, T5, T10).
describe("what the fifth and the sixth review of the judge found", () => {
  afterEach(() => {
    LINK_STEPS.waiting = waitingBound;
  });
  it("J1: a link met again by another spelling of its folder is read again, and what lies past it is judged", () => {
    // `w/a/b/l` and `w/a/k` lead to `w/m` by absolute targets (junctions), and `w/m/x -> ../../k/x`. Where folders keep
    // the paths they were written by, `w/a/b/l/x` is taken from `w/a/b/l`: that is `w/a/k/x`, the same link by another
    // spelling, and from there it is `w/k/x`, which leads to a share.
    for (const parts of [["w", "m"], ["w", "a", "b"], ["w", "k"]]) folder(...parts);
    if (!junction(at("w", "m"), at("w", "a", "b", "l")) || !junction(at("w", "m"), at("w", "a", "k"))) return;
    if (!link(written("..", "..", "k", "x"), at("w", "m", "x"), "file") || !link(`${SHARE}\\f`, at("w", "k", "x"), "file")) return;
    for (const options of [{}, { below: dir }]) {
      _forgetPlainFoldersForTests();
      // Read, and then with what the first judging kept.
      for (let i = 0; i < 2; i++) {
        expect(refusedLinkOnPath(at("w", "a", "b", "l", "x"), { ...options, ...WIN }), JSON.stringify(options)).toMatchObject({ link: at("w", "k", "x"), reach: { kind: "network" } });
      }
    }
  });

  it("T1: a way that goes through one link twice reads it twice", () => {
    // Where a target is walked part by part: `z -> l/../l/x` with `l -> q`. (With `env` nothing is kept, so the second
    // time through `l` it is read again.)
    folder("q");
    fs.writeFileSync(at("q", "x"), "x");
    if (!link("q", at("l"), "dir") || !link(written("l", "..", "l", "x"), at("z"), "file")) return;
    const before = _linkReadsForTests();
    expect(_linkPlacesForTests(at("z"), { ...POSIX, env: {} })).toEqual([at("q", "x")]);
    expect(_linkReadsForTests() - before).toBe(3);
  });

  /** The layouts of K1: a link met again with the same set of spellings, written another way each time. `end` is where Windows arrives. */
  const K1 = [
    {
      name: "one turn",
      folders: ["c1", "m", "z/G", "r/x/y"],
      junctions: [["c1/ja", "m"], ["g", "z/G"]],
      links: [["m/x", "../r/x/y"], ["c1/r", "../g/h"], ["z/G/h", "../i"], ["i", "m"], ["z/i", "../c1/ja"]],
      end: "r/x/y/y",
    },
    {
      name: "one turn more, which the walk's own call met",
      folders: ["c1", "c2", "m", "z/G", "r/x/y/y"],
      junctions: [["c1/ja", "m"], ["c2/jb", "m"], ["g", "z/G"]],
      links: [["m/x", "../r/x/y"], ["c1/r", "../c2/jb"], ["c2/r", "../g/h"], ["z/G/h", "../i"], ["i", "m"], ["z/i", "../c2/jb"]],
      end: "r/x/y/y/y",
    },
  ];
  const of = (rel: string) => at(...rel.split("/"));
  const lay = (one: (typeof K1)[number]): boolean => {
    for (const f of one.folders) folder(...f.split("/"));
    return one.junctions.every(([where, to]) => junction(of(to!), of(where!))) && one.links.every(([where, to]) => link(written(...to!.split("/")), of(where!), "dir"));
  };
  it.each(K1.map((one) => [one.name, one] as const))("K1 (%s): it is refused, whole and with `below`", (_name, one) => {
    if (!lay(one) || !link(SHARE, of(one.end), "dir")) return;
    const asked = of("c1/ja/x");
    for (const options of [{}, { below: dir }, { below: path.dirname(asked) }]) {
      for (const file of [asked, path.join(asked, "f")]) {
        _forgetPlainFoldersForTests();
        // Read, and then with what the first judging kept.
        for (let i = 0; i < 2; i++) {
          const before = _linkReadsForTests();
          expect(refusedLinkOnPath(file, { ...options, ...WIN }), JSON.stringify(options)).not.toBeNull();
          expect(_linkReadsForTests() - before).toBeLessThanOrEqual(MAX_LINK_HOPS);
        }
      }
    }
    expect(existsBelow(path.join(asked, "f"), dir, WIN)).toBe(false);
  });

  it.runIf(process.platform === "win32").each(K1.map((one) => [one.name, one] as const))("K1 (%s), Windows: the call the walk makes refuses it, and the system does go there", (_name, one) => {
    if (!lay(one)) return;
    // Where the system goes: asked with a plain folder of this machine at the end.
    folder(...one.end.split("/"));
    expect(fs.realpathSync.native(of("c1/ja/x"))).toBe(of(one.end));
    fs.rmdirSync(of(one.end));
    if (!link(SHARE, of(one.end), "dir")) return;
    _forgetPlainFoldersForTests();
    expect(refusedLinkAmong(of("c1/ja"), fs.readdirSync(of("m"), { withFileTypes: true }))).not.toBeNull();
  });

  it("a link one of whose ways ends in a ring and the other at a name that is not there is refused", () => {
    // `X -> p/J/y`, `p/J` leads to `m` by an absolute target, and `m/y -> ../t`. Taken from `m` that is `t`, which is
    // not there; taken from `p/J` it is `p/t -> ../X`, a ring.
    folder("m");
    folder("p");
    if (!junction(at("m"), at("p", "J")) || !link(written("..", "t"), at("m", "y"), "file") || !link(written("..", "X"), at("p", "t"), "file") || !link(written("p", "J", "y"), at("X"), "file")) return;
    for (let i = 0; i < 2; i++) expect(refusedLinkOnPath(at("X"), WIN)).toMatchObject({ reach: null, why: "too_many_links" });
  });

  it("below a folder the judge found nowhere, the system is asked nothing", () => {
    // A link to a name that is not there, and a folder that is not there.
    if (!link("zq-none", at("gone"), "dir")) return;
    folder("there");
    for (const reach of [POSIX, WIN]) {
      for (const nowhere of ["gone", "none"]) {
        _forgetPlainFoldersForTests();
        // A folder that is there is asked, as before.
        expect(existsBelow(at("there", "pyvenv.cfg"), dir, reach)).toBe(false);
        expect(_existsBelowAskedForTests()).toEqual([at("there", "pyvenv.cfg")]);
        expect(existsBelow(at(nowhere, "pyvenv.cfg"), dir, reach)).toBe(false);
        expect(_existsBelowAskedForTests()).toEqual([]);
      }
    }
  });

  it("T5: a link kept through a kept link needs what that one needed: a use of it is refused where a reading is", () => {
    // `inner -> a/b/c` (three parts wait behind it), `outer -> inner/x`, and four parts asked for behind `outer`.
    folder("a", "b", "c", "x");
    if (!link(written("a", "b", "c"), at("inner"), "dir") || !link(written("inner", "x"), at("outer"), "dir")) return;
    const long = at("outer", "p1", "p2", "p3", "p4");
    for (const system of [POSIX, WIN]) {
      LINK_STEPS.waiting = 7;
      // Read whole: four parts wait behind `outer`, one more behind `inner`, and the target of `inner` is three.
      _forgetPlainFoldersForTests();
      expect(refusedLinkOnPath(long, system)).toMatchObject({ link: at("inner"), reach: null, why: "too_long_a_target" });
      // `inner` kept first, then `outer` kept through it: the same answer.
      _forgetPlainFoldersForTests();
      expect(refusedLinkOnPath(at("inner"), system)).toBeNull();
      expect(refusedLinkOnPath(at("outer"), system)).toBeNull();
      expect(refusedLinkOnPath(long, system)).toMatchObject({ reach: null, why: "too_long_a_target" });
      LINK_STEPS.waiting = waitingBound;
    }
  });

  it("T4: what waits behind a kept link is counted while what it leads to is walked again", () => {
    // `K -> d/f`, kept while `f` is a file (its stop is `d`, and `f` is looked at each time). Then `f` becomes a link
    // with a target of five parts, and three parts are asked for behind `K`.
    folder("d", "a1", "b1", "c1", "e1", "g1");
    if (!link(written("d", "f"), at("K"), "file")) return;
    const long = at("K", "p1", "p2", "p3");
    const refused = { link: at("d", "f"), reach: null, why: "too_long_a_target" };
    for (const system of [POSIX, WIN]) {
      LINK_STEPS.waiting = 7;
      fs.rmSync(at("d", "f"), { force: true });
      fs.writeFileSync(at("d", "f"), "x");
      _forgetPlainFoldersForTests();
      expect(refusedLinkOnPath(at("K"), system)).toBeNull();
      expect(refusedLinkOnPath(long, system)).toBeNull();
      fs.rmSync(at("d", "f"));
      if (!link(written("a1", "b1", "c1", "e1", "g1"), at("d", "f"), "dir")) return;
      // With `K` kept: three wait behind it, and the new link's five make eight.
      expect(refusedLinkOnPath(long, system)).toMatchObject(refused);
      // And read whole, by a judge that remembers nothing.
      _forgetPlainFoldersForTests();
      expect(refusedLinkOnPath(long, system)).toMatchObject(refused);
      LINK_STEPS.waiting = waitingBound;
    }
  });

  it("T10: every way a target is taken counts for what waits, not the first alone", () => {
    // `J` leads to `m` by an absolute target, and `m/x -> y`. Taken from `m` the target is one part; taken from `J`,
    // the path it was written by, it is every part from the root.
    folder("m", "y");
    if (!junction(at("m"), at("J")) || !link("y", at("m", "x"), "dir")) return;
    const fromRoot = pathParts(at("J", "y").slice(path.parse(dir).root.length)).length;
    LINK_STEPS.waiting = fromRoot - 1;
    _forgetPlainFoldersForTests();
    expect(refusedLinkOnPath(at("J", "x"), WIN)).toMatchObject({ link: at("m", "x"), reach: null, why: "too_long_a_target" });
    // One more, and it is followed: the bound was what stopped it.
    LINK_STEPS.waiting = fromRoot;
    _forgetPlainFoldersForTests();
    expect(refusedLinkOnPath(at("J", "x"), WIN)).toBeNull();
  });
});
