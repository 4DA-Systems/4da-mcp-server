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
import { LINK_STEPS, MAX_LINK_READINGS, _forgetPlainFoldersForTests, _linkPlacesForTests, _linkStepsForTests, refusedLinkOnPath, refusedLinkWords } from "../path-links.js";
import { projectFileStat } from "../live/text-file.js";

const SHARE = "\\\\192.0.2.95\\share";
const WIN = { platform: "win32" as const };
const POSIX = { platform: "linux" as const };
const stepsBound = LINK_STEPS.most;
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
    expect(_linkPlacesForTests(at("t"), POSIX)).toEqual([at("q", "plain")]);
    expect(_linkPlacesForTests(at("t"), WIN)).toEqual([at("plain")]);
    // A dot part and a separator at the end change nothing, in either.
    expect(_linkPlacesForTests(at("t2"), POSIX)).toEqual([at("q", "plain")]);
    expect(_linkPlacesForTests(at("t2"), WIN)).toEqual([at("plain")]);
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
    // The place a walked target ends in counts, also where no link's own text names it: `up -> /usr`, then `up/../proc`.
    if (!fs.existsSync("/usr") || !link("/usr", at("up"), "dir") || !link(written("up", "..", "proc", "self", "environ"), at("yarn.lock"), "file")) ctx.skip();
    expect(refusedLinkOnPath(at("yarn.lock"), { systemFiles: true })).toMatchObject({ link: at("yarn.lock"), reach: { kind: "device", name: "/proc" } });
    expect(refusedLinkOnPath(at("yarn.lock"))).toBeNull();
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
    // The way down once, then a step or two for each hop: walked again from the root for every hop it was over 600.
    expect(steps).toBeGreaterThan(30);
    expect(steps).toBeLessThan(160);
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
