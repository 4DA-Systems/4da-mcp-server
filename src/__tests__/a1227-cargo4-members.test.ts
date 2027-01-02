// SPDX-License-Identifier: Apache-2.0
/**
 * Where a workspace's members are, and what the list of them rests on (reviews E2 and E3 of 2026-12-27).
 *
 * E2 (in 6.7.2 too): with `members = ["m", "vendor/*"]` a crate folder added under `vendor/` while the server ran was not
 * noticed, because the walk does not enter `vendor/` and only the members' manifests were watched; the private crate it
 * names was sent until a restart. E3: roots that reach one folder of crates through a link each read all of them again,
 * by a path judged from the drive's root each time: 12 roots over 500 crates held the server for 3.6 s. Nothing here
 * looks at a clock: reads are counted, and steps.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const reads = vi.hoisted(() => new Map<string, number>());
const looks = vi.hoisted(() => [] as string[]);
vi.mock("../live/text-file.js", async (original) => {
  const actual = await original<typeof import("../live/text-file.js")>();
  return { ...actual, readRuleFile: (file: string, limit?: { bytes: number; words: string }) => (reads.set(file, (reads.get(file) ?? 0) + 1), actual.readRuleFile(file, limit)) };
});
vi.mock("../path-links.js", async (original) => {
  const actual = await original<typeof import("../path-links.js")>();
  return { ...actual, lookInJudgedFolder: (at: string) => (looks.push(at), actual.lookInJudgedFolder(at)) };
});
vi.resetModules();
const { setPathReachPlatformForTests } = await import("../path-reach.js");
const { cargoMemberDirs, DISK_STEPS, linkReadings, oneMemberPass, _passStepsForTests } = await import("../live/cargo-members.js");
const { callMark, LiveIntelligence } = await import("../live/index.js");
const { manifestPrivateSources, MAX_MEMBER_PLACES_WATCHED } = await import("../live/private-packages.js");
const { unlockedManifestSources } = await import("../live/resolution.js");
const { resetPrivateGuard } = await import("../live/private-guard.js");
const { scanProjectTree, treeResolutionGroups } = await import("../project-tree.js");
import type { MemberPass } from "../live/cargo-members.js";
import type { ProjectWalk } from "../live/index.js";

let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo4-")));
  reads.clear();
  looks.length = 0;
  resetPrivateGuard();
});
afterEach(() => {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});
const at = (rel: string) => path.join(dir, rel);
const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
  fs.writeFileSync(at(rel), text);
};
const pkg = (name: string, rest = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\n${rest}`;
const ROOT = (...patterns: string[]) => `[workspace]\nmembers = [${patterns.map((p) => `"${p}"`).join(", ")}]\n`;
const ACME = (name: string) => `[dependencies]\n${name} = { version = "1", registry = "acme" }\n`;
const shown = (dirs: Iterable<string>) => [...dirs].map((d) => path.relative(dir, d).replaceAll("\\", "/"));
/** A folder link (a junction on Windows, which needs no right). */
const link = (rel: string, to: string, type: "junction" | "dir" = "junction") => {
  fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
  fs.symlinkSync(to, at(rel), type);
};

const walk: ProjectWalk = () => {
  const tree = scanProjectTree(dir);
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};
const LOCK = 'version = 4\n\n[[package]]\nname = "zq-m"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
const nextCall = async (live: InstanceType<typeof LiveIntelligence>) => {
  await live.beginCall(callMark());
  live.refreshIfLockfilesChanged();
  return live.lookupPrivateReason("crates.io", "zq-late");
};

describe("what the list of a workspace's members rests on is watched (E2)", () => {
  const M = { "m/Cargo.toml": pkg("zq-m", '[dependencies]\nserde = "1"\n') };
  const LATE = pkg("zq-n", ACME("zq-late"));
  const cases: Array<[string, Record<string, string>, () => void]> = [
    ["a crate folder added below a pattern", { "Cargo.toml": ROOT("m", "vendor/*"), "vendor/k/readme": "x" }, () => write("vendor/n/Cargo.toml", LATE)],
    ["a Cargo.toml written into a folder that was there", { "Cargo.toml": ROOT("m", "vendor/*"), "vendor/n/readme": "x" }, () => write("vendor/n/Cargo.toml", LATE)],
    ["the folder the pattern is in, which was not there", { "Cargo.toml": ROOT("m", "vendor/*") }, () => write("vendor/n/Cargo.toml", LATE)],
    ["a member written out that was not there", { "Cargo.toml": ROOT("m", "vendor/n"), "vendor/k/readme": "x" }, () => write("vendor/n/Cargo.toml", LATE)],
    ["a member written out whose folder held no Cargo.toml", { "Cargo.toml": ROOT("m", "vendor/n"), "vendor/n/readme": "x" }, () => write("vendor/n/Cargo.toml", LATE)],
    ["one two folders down, below `**`", { "Cargo.toml": ROOT("m", "vendor/**"), "vendor/a/b/readme": "x" }, () => write("vendor/a/b/Cargo.toml", LATE)],
  ];
  for (const locked of [true, false]) {
    it.each(cases)(`${locked ? "with a Cargo.lock" : "with no lockfile"}: %s`, async (_name, files, change) => {
      write(".git/HEAD", "x\n");
      for (const [rel, text] of Object.entries({ ...M, ...files, ...(locked ? { "Cargo.lock": LOCK } : {}) })) write(rel, text);
      const live = new LiveIntelligence(null);
      expect(live.readProject(dir, walk)).toBe(true);
      expect(live.lookupPrivateReason("crates.io", "zq-late")).toBeNull();
      change();
      expect(await nextCall(live)).toMatch(/Cargo\.toml/);
      // Read once for the change, and not at every call after it.
      const before = reads.get(at("m/Cargo.toml"));
      expect(await nextCall(live)).toMatch(/Cargo\.toml/);
      expect(reads.get(at("m/Cargo.toml"))).toBe(before);
    });
  }

  it("another folder put in the place of a link that was followed", async () => {
    for (const [rel, text] of Object.entries({ ".git/HEAD": "x\n", "Cargo.toml": ROOT("l/n"), "one/n/Cargo.toml": pkg("zq-n"), "two/n/Cargo.toml": LATE })) write(rel, text);
    // `two` is no member and declares its dependency in a folder the walk does not enter.
    fs.renameSync(at("two"), at("target"));
    link("l", at("one"));
    const live = new LiveIntelligence(null);
    expect(live.readProject(dir, walk)).toBe(true);
    expect(live.lookupPrivateReason("crates.io", "zq-late")).toBeNull();
    fs.rmSync(at("l"));
    link("l", at("target"));
    expect(await nextCall(live)).toMatch(/Cargo\.toml/);
  });

  it("at most 1,024 places in a reading, each the input of the first call that met it", () => {
    expect(MAX_MEMBER_PLACES_WATCHED).toBe(1_024);
    write("a/Cargo.toml", ROOT("../v/*", "../w/*"));
    write("b/Cargo.toml", ROOT("../v/*"));
    for (let i = 0; i < 1_030; i++) fs.mkdirSync(at(`v/n${i}`), { recursive: true });
    fs.mkdirSync(at("w/late"), { recursive: true });
    const manifests = new Map();
    const inputsOf = (r: string) => {
      const inputs = new Map<string, string>();
      manifestPrivateSources(at(r), "crates.io", { within: dir, manifests, inputs });
      return inputs;
    };
    const first = inputsOf("a");
    expect(first.size).toBe(1_024);
    // The folders the patterns are matched in come before the folders in them that hold no manifest.
    expect(shown(first.keys()).slice(0, 2)).toEqual(["v", "v/n0/Cargo.toml"].map((p) => expect.stringMatching(new RegExp(`^${p.replace("n0", "n\\d+")}$`))));
    expect(inputsOf("b").size).toBe(0);
  });
});

describe("one folder of crates that many roots reach through a link (E3)", () => {
  /** `roots` workspaces that each reach the crates of `m` through a link of their own. */
  const linked = (roots: number, crates: number) => {
    for (let i = 0; i < crates; i++) write(`m/c${i}/Cargo.toml`, pkg(`zq-c${i}`, i === 0 ? ACME("zq-dep") : ""));
    for (let i = 0; i < roots; i++) {
      write(`r/r${i}/Cargo.toml`, ROOT("l/*"));
      link(`r/r${i}/l`, at("m"));
    }
    return Array.from({ length: roots }, (_, i) => ({ path: `r/r${i}/Cargo.toml`, ecosystem: "crates.io" }));
  };

  it("each manifest is read once, watched where it is, and named by the path that led to it", () => {
    const inputs = new Map<string, string>();
    const read = unlockedManifestSources(dir, linked(12, 9), [], inputs);
    const crates = Array.from({ length: 9 }, (_, i) => `m/c${i}/Cargo.toml`);
    const read9 = [...reads].filter(([file]) => /c\d[\\/]Cargo\.toml$/.test(file));
    expect(shown(read9.map(([file]) => file)).sort()).toEqual(crates);
    expect(read9.every(([, n]) => n === 1)).toBe(true);
    expect(read.unread).toEqual([]);
    expect(read.entries.map((e) => e.entry.name).sort()).toEqual(["zq-dep", ...Array.from({ length: 9 }, (_, i) => `zq-c${i}`)].sort());
    expect(shown([read.entries.find((e) => e.entry.name === "zq-dep")!.entry.file])).toEqual(["r/r0/l/c0/Cargo.toml"]);
    expect(shown(inputs.keys())).toEqual(expect.arrayContaining([...crates, "m", "r/r0/l", "r/r11/l"]));
  });

  it("another root costs the look at its link, and a few steps for each crate", () => {
    linked(3, 40);
    const pass: MemberPass = new Map();
    const taken = [0, 1, 2].map((r) => {
      const before = _passStepsForTests(pass);
      const dirs = oneMemberPass(() => cargoMemberDirs(at(`r/r${r}`), ROOT("l/*"), { within: dir }), pass);
      expect(shown(dirs).sort()).toEqual(Array.from({ length: 40 }, (_, i) => `r/r${r}/l/c${i}`).sort());
      return _passStepsForTests(pass) - before;
    });
    expect(taken[0]).toBeGreaterThan(40 * DISK_STEPS);
    for (const steps of taken.slice(1)) expect(steps).toBeLessThan(12 * DISK_STEPS);
  });

  const membersOf = (rel: string, ...patterns: string[]) => {
    const [indirect, places] = [new Set<string>(), new Map<string, string>()];
    const dirs = oneMemberPass(() => cargoMemberDirs(at(rel), ROOT(...patterns), { within: dir, indirect, places }));
    return { dirs: shown(dirs), indirect: shown(indirect), places: Object.fromEntries([...places].map(([d, real]) => [shown([d])[0], shown([real])[0]])) };
  };

  it("a crate several links of one root lead to is given once, and by its own path where a pattern names that", () => {
    write("ws/m/c/Cargo.toml", pkg("zq-c"));
    for (const l of ["j", "k"]) link(`ws/${l}`, at("ws/m"));
    expect(membersOf("ws", "j/*", "k/*")).toEqual({ dirs: ["ws/j/c"], indirect: [], places: { "ws/j/c": "ws/m/c" } });
    expect(membersOf("ws", "j/*", "k/c", "m/*").dirs).toEqual(["ws/j/c", "ws/m/c"]);
  });

  it("one a link leads out of the root to is said to be so (C-4), one it leads inside is not asked for again", () => {
    write("ws/m/c/Cargo.toml", pkg("zq-c"));
    write("out/o/Cargo.toml", pkg("zq-o"));
    link("ws/in", at("ws/m"));
    link("ws/away", at("out"));
    const got = membersOf("ws", "in/c", "away/*");
    expect(got).toEqual({ dirs: ["ws/in/c", "ws/away/o"], indirect: ["ws/away/o"], places: { "ws/in/c": "ws/m/c", "ws/away/o": "out/o" } });
  });

  it("a root that is itself reached through a link: its members are where that leads (R3)", () => {
    write("real/ws/m/Cargo.toml", pkg("zq-m"));
    link("way", at("real"));
    expect(membersOf("way/ws", "m").places).toEqual({ "way/ws/m": "real/ws/m" });
    expect(membersOf("real/ws", "m").places).toEqual({});
  });

  it("a pattern that goes up past a folder, and then through a link", () => {
    write("m/c/Cargo.toml", pkg("zq-c"));
    write("ws/x/readme", "x");
    link("ws/l", at("m"));
    expect(membersOf("ws", "x/../l/*")).toEqual({ dirs: ["ws/l/c"], indirect: ["ws/l/c"], places: { "ws/l/c": "m/c" } });
  });

  it("a link below a link is judged from the folder it is in (Windows: from the path that led there as well)", (ctx) => {
    // `m/x -> ../evil` is `evil` beside `m`; read from `r/l/x` its text named `r/evil`, which is not there, and it was followed.
    // Past a junction Windows does open `r/evil`, so that one is judged there too.
    expect(linkReadings("r/l/x", "m/x", "win32")).toEqual(["m/x", "r/l/x"]);
    expect(linkReadings("r/l/x", "m/x", "linux")).toEqual(["m/x"]);
    expect(linkReadings("m/x", "m/x", "win32")).toEqual(["m/x"]);
    write("m/c/Cargo.toml", pkg("zq-c"));
    write("r/readme", "x");
    try {
      fs.symlinkSync(path.join("..", "evil"), at("m/x"), "dir");
      fs.symlinkSync(process.platform === "win32" ? "\\\\192.0.2.95\\share" : "/dev/fd", at("evil"), "dir");
    } catch {
      ctx.skip(); // No right to make a symbolic link on this account.
    }
    link("r/l", at("m"));
    const met = (pattern: string) => {
      const links: string[] = [];
      oneMemberPass(() => cargoMemberDirs(at("r"), ROOT(pattern), { within: dir, hooks: { link: (l) => void links.push(path.relative(dir, l.link).replaceAll("\\", "/")) } }));
      return links;
    };
    for (const pattern of ["l/*", "l/x", "l/x/y"]) expect(met(pattern), pattern).toEqual(["evil"]);
    fs.renameSync(at("evil"), at("r/evil"));
    write("evil/Cargo.toml", pkg("zq-e"));
    // The reader told that it is on Windows, on every system: `r/evil` is judged too. (What a link leads to is judged by its
    // text, on both: a share, or /dev/fd where the host has one.)
    setPathReachPlatformForTests("win32");
    try {
      for (const pattern of ["l/*", "l/x", "l/x/y"]) expect(met(pattern), pattern).toEqual(["r/evil"]);
    } finally {
      setPathReachPlatformForTests(null);
    }
    // Elsewhere the system follows `x` to `evil` beside `m`, which is a plain folder now.
    if (process.platform !== "win32") expect(met("l/x")).toEqual([]);
  });
});

describe("a crate taken by its path, which no pattern names (M2)", () => {
  const namesOf = (rel: string, inputs = new Map<string, string>()) => manifestPrivateSources(at(rel), "crates.io", { within: at("p"), inputs }).map((e) => e.name);

  it("is read for its own sources, and what it takes by a path in turn; one outside the folder that is read is not", () => {
    write("p/Cargo.toml", pkg("app", '[workspace]\n[dependencies]\na = { path = "vendor/a" }\no = { path = "../o" }\n'));
    write("p/vendor/a/Cargo.toml", pkg("a", '[dependencies]\nb = { path = "../b" }\napp = { path = "../.." }\n'));
    write("p/vendor/b/Cargo.toml", pkg("b", ACME("zq-deep")));
    write("o/Cargo.toml", pkg("o", ACME("zq-out")));
    const inputs = new Map<string, string>();
    const names = namesOf("p", inputs);
    expect(names).toContain("zq-deep");
    expect(names).not.toContain("zq-out");
    expect(shown(inputs.keys())).toEqual(["p/vendor/a/Cargo.toml", "p/vendor/b/Cargo.toml"]);
  });

  it("one that is not there yet is watched, and one that many reach through links is read once", () => {
    write("p/Cargo.toml", pkg("app", '[workspace]\n[dependencies]\na = { path = "vendor/a" }\nx = { path = "j/c" }\ny = { path = "k/c" }\n'));
    write("p/m/c/Cargo.toml", pkg("c", ACME("zq-c")));
    for (const l of ["j", "k"]) link(`p/${l}`, at("p/m"));
    const inputs = new Map<string, string>();
    expect(namesOf("p", inputs).filter((n) => n === "zq-c")).toEqual(["zq-c"]);
    expect(shown(inputs.keys())).toEqual(["p/vendor/a/Cargo.toml", "p/m/c/Cargo.toml"]);
    expect(reads.get(at("p/m/c/Cargo.toml"))).toBe(1);
  });
});

describe("a pattern that goes up (R2)", () => {
  it("nothing above the folder that is read is looked at, however far up it goes", () => {
    write("p/ws/readme", "x");
    write("p/m/c/Cargo.toml", pkg("zq-c"));
    write("m/c/Cargo.toml", pkg("zq-out"));
    const dirs = oneMemberPass(() => cargoMemberDirs(at("p/ws"), ROOT("../m/*", "../../m/*", "../../../m/*", "../../p/m/*"), { within: at("p") }));
    expect(shown(dirs)).toEqual(["p/m/c"]);
    expect(shown(looks).filter((p) => p !== "p" && !p.startsWith("p/"))).toEqual([]);
  });
});
