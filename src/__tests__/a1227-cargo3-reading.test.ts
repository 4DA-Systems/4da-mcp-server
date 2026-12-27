// SPDX-License-Identifier: Apache-2.0
/**
 * How the Cargo manifests of a project are read: what is noticed when one changes, and what the reading may cost
 * (review C1 of 2026-12-27).
 *
 * F2 (in 6.7.2 too): a workspace member's Cargo.toml edited while the server ran was not read again, and the private
 * crate it now named was sent. F5: 100 workspace roots that each name the same 500 members held the server for 19 s,
 * because each root found, read and parsed every member again; and nothing bounded the whole. Nothing here looks at a
 * clock: reads are counted, and steps.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const reads = vi.hoisted(() => new Map<string, number>());
vi.mock("../live/text-file.js", async (original) => {
  const actual = await original<typeof import("../live/text-file.js")>();
  return { ...actual, readRuleFile: (file: string, limit?: { bytes: number; words: string }) => (reads.set(file, (reads.get(file) ?? 0) + 1), actual.readRuleFile(file, limit)) };
});
vi.resetModules();
const members = await import("../live/cargo-members.js");
const { callMark, LiveIntelligence } = await import("../live/index.js");
const { manifestPrivateSources } = await import("../live/private-packages.js");
const { PAST_UNLOCKED_READING, UNLOCKED_READING, unlockedManifestSources } = await import("../live/resolution.js");
const { resetPrivateGuard } = await import("../live/private-guard.js");
const { scanProjectTree, treeResolutionGroups } = await import("../project-tree.js");
const { cargoMemberDirs, DISK_STEPS, MAX_PASS_STEPS, MemberReading, oneMemberPass, PASS_SPENT, WorkspaceMembersNotRead, _passStepsForTests } = members;
import type { MemberPass } from "../live/cargo-members.js";
import type { ProjectWalk } from "../live/index.js";
import type { PrivateIndexEntry } from "../live/private-packages.js";

let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo3-")));
  reads.clear();
  resetPrivateGuard();
});
afterEach(() => {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});
const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), text);
};
const pkg = (name: string, rest = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\n${rest}`;
const ROOT = (...patterns: string[]) => `[workspace]\nmembers = [${patterns.map((p) => `"${p}"`).join(", ")}]\n`;
const at = (rel: string) => path.join(dir, rel);
const ACME = (name: string) => `[dependencies]\n${name} = { version = "1", registry = "acme" }\n`;
const count = (rel: string) => reads.get(at(rel)) ?? 0;

const walk: ProjectWalk = () => {
  const tree = scanProjectTree(dir);
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};

describe("a member's manifest edited while the server runs (F2)", () => {
  const LOCK = 'version = 4\n\n[[package]]\nname = "zq-m"\nversion = "0.1.0"\ndependencies = [\n "serde",\n]\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';
  const edited = async (files: Record<string, string>, manifest: string, text: string) => {
    write(".git/HEAD", "x\n");
    for (const [rel, body] of Object.entries(files)) write(rel, body);
    const live = new LiveIntelligence(null);
    expect(live.readProject(dir, walk)).toBe(true);
    expect(live.lookupPrivateReason("crates.io", "zq-late")).toBeNull();
    write(manifest, text);
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    return live;
  };

  it("in a workspace with a Cargo.lock: the next call withholds the private crate it now names", async () => {
    const live = await edited({ "Cargo.toml": ROOT("m"), "Cargo.lock": LOCK, "m/Cargo.toml": pkg("zq-m", '[dependencies]\nserde = "1"\n') }, "m/Cargo.toml", pkg("zq-m", `${ACME("zq-late")}serde = "1"\n`));
    expect(live.lookupPrivateReason("crates.io", "zq-late")).toMatch(/m[\\/]Cargo\.toml/);
    expect(live.lookupPrivateReason("crates.io", "serde")).toBeNull();
  });

  it("in a workspace below the project, a member the walk does not list", async () => {
    const live = await edited({ "package.json": '{"name":"app","version":"1.0.0"}', "sub/Cargo.toml": ROOT("vendor/m"), "sub/vendor/m/Cargo.toml": pkg("zq-m") }, "sub/vendor/m/Cargo.toml", pkg("zq-m", ACME("zq-late")));
    expect(live.lookupPrivateReason("crates.io", "zq-late")).toMatch(/vendor[\\/]m[\\/]Cargo\.toml/);
  });

  it("each member is an input of the first group that read it, and of that one alone", () => {
    for (const r of ["a", "b"]) write(`${r}/Cargo.toml`, ROOT("../m/*"));
    for (const m of ["x", "y"]) write(`m/${m}/Cargo.toml`, pkg(`zq-${m}`));
    const manifests = new Map();
    const inputs = ["a", "b"].map((r) => {
      const given = new Map<string, string>();
      manifestPrivateSources(at(r), "crates.io", { within: dir, manifests, inputs: given });
      return [...given.keys()].sort();
    });
    // And the folder their pattern is matched in, where a new one would appear (review E2).
    expect(inputs).toEqual([[at("m"), at("m/x/Cargo.toml"), at("m/y/Cargo.toml")], []]);
  });
});

describe("many roots over the same members (F5)", () => {
  /** `roots` workspaces in folders of their own that each name every crate of `m`. */
  const shared = (roots: number, crates: number, pattern = "../../m/*") => {
    for (let i = 0; i < roots; i++) write(`r/r${i}/Cargo.toml`, ROOT(pattern));
    for (let i = 0; i < crates; i++) write(`m/c${i}/Cargo.toml`, pkg(`zq-c${i}`, i === 0 ? ACME("zq-dep") : ""));
    return Array.from({ length: roots }, (_, i) => ({ path: `r/r${i}/Cargo.toml`, ecosystem: "crates.io" }));
  };

  it("each manifest is read once, and each name is given once", () => {
    const manifests = shared(12, 9);
    const read = unlockedManifestSources(dir, manifests, []);
    expect(Array.from({ length: 9 }, (_, i) => count(`m/c${i}/Cargo.toml`))).toEqual(Array(9).fill(1));
    expect(read.unread).toEqual([]);
    expect(read.entries.map((e) => e.entry.name).sort()).toEqual(["zq-dep", ...Array.from({ length: 9 }, (_, i) => `zq-c${i}`)].sort());
  });

  it("a caller that keeps them by group is given each root's own members, whole", () => {
    shared(3, 2);
    const manifests = new Map();
    const names = (r: number) => manifestPrivateSources(at(`r/r${r}`), "crates.io", { within: dir, manifests }).map((p) => p.name);
    for (const r of [0, 1, 2]) expect(names(r)).toEqual(["zq-dep", "zq-c0", "zq-c1"]);
    expect(count("m/c0/Cargo.toml")).toBe(1);
  });

  it("the reading of the walk's manifests and that of the groups, in one pass, read each manifest once", () => {
    const manifests = shared(2, 3);
    const pass: MemberPass = new Map();
    oneMemberPass(() => {
      unlockedManifestSources(dir, manifests, []);
      expect(manifestPrivateSources(at("r/r0"), "crates.io", { within: dir, manifests: new Map() }).length).toBe(4);
    }, pass);
    expect(count("m/c0/Cargo.toml")).toBe(1);
  });

  it("two members of a root above them, no folder of the project given: each is shown the other's file as above it, not its own", () => {
    write("Cargo.toml", ROOT("a", "b"));
    for (const m of ["a", "b"]) write(`${m}/Cargo.toml`, pkg(`zq-${m}`));
    const [roots, manifests] = [new Map(), new Map()];
    const shown = (m: string) => new Map(manifestPrivateSources(at(m), "crates.io", { roots, manifests }).slice(1).map((p) => [p.name, p.shown !== undefined]));
    expect([shown("a"), shown("b")]).toEqual([new Map([["zq-a", false], ["zq-b", true]]), new Map([["zq-a", true], ["zq-b", false]])]);
  });

  it("the folder they name is listed once, however each root writes the way to it", () => {
    shared(4, 9);
    write("r/r1/Cargo.toml", ROOT(".././../m/*"));
    write("r/r2/Cargo.toml", ROOT("../../m/c*"));
    const pass: MemberPass = new Map();
    const before = () => _passStepsForTests(pass);
    const taken = [0, 3, 1, 2].map((r) => {
      const from = before();
      const dirs = oneMemberPass(() => cargoMemberDirs(at(`r/r${r}`), fs.readFileSync(at(`r/r${r}/Cargo.toml`), "utf8"), { within: dir }), pass);
      expect(dirs.map((d) => path.relative(dir, d).replaceAll("\\", "/")).sort()).toEqual(Array.from({ length: 9 }, (_, i) => `m/c${i}`));
      return before() - from;
    });
    // The first looks at the folders and at nine manifests; another root of the same pattern only at its own folder.
    expect(taken[0]).toBeGreaterThan(9 * DISK_STEPS);
    expect(taken[1]).toBe(DISK_STEPS + 12 + 9 * 3);
    // A pattern of its own is matched, against what is listed already, and no manifest is looked for again.
    for (const steps of taken.slice(2)) expect(steps).toBeLessThan(3 * DISK_STEPS);
  });

  it("a root reached through a link: what is above it is where the link leads, and its members are those", (ctx) => {
    write("real/deep/root/Cargo.toml", ROOT("../m"));
    write("real/deep/m/Cargo.toml", pkg("zq-right"));
    write("way/m/Cargo.toml", pkg("zq-wrong"));
    try {
      fs.symlinkSync(at("real/deep/root"), at("way/root"), "junction");
    } catch {
      ctx.skip();
    }
    const read = (rel: string, pass?: MemberPass) => {
      const text = ROOT("../m*");
      const met = () => cargoMemberDirs(at(rel), text, { within: dir }).map((d) => path.relative(dir, d).replaceAll("\\", "/"));
      return pass ? oneMemberPass(met, pass) : met();
    };
    const pass: MemberPass = new Map();
    // As the one-root reading has it, whatever was read before in the pass.
    for (const rel of ["real/deep/root", "way/root"]) expect(read(rel, pass), rel).toEqual(read(rel));
  });

  it("a link met on the way is told to every root that names it", (ctx) => {
    shared(2, 1);
    try {
      fs.symlinkSync(process.platform === "win32" ? "\\\\192.0.2.92\\share\\far" : "/dev/fd", at("m/far"), "dir");
    } catch {
      ctx.skip();
    }
    const pass: MemberPass = new Map();
    for (const r of [0, 1]) {
      const met: string[] = [];
      oneMemberPass(() => cargoMemberDirs(at(`r/r${r}`), ROOT("../../m/*"), { within: dir, hooks: { link: (link) => void met.push(link.link) } }), pass);
      expect(met).toEqual([at("m/far")]);
    }
  });
});

describe("one bound on the whole reading", () => {
  /** A pass that has `left` steps to take. */
  const passWith = (left: number): MemberPass => {
    const pass: MemberPass = new Map();
    oneMemberPass(() => members.chargePass(MAX_PASS_STEPS - left), pass);
    return pass;
  };
  const read = (left: number, given?: Set<readonly PrivateIndexEntry[]>, inputs?: Map<string, string>) => oneMemberPass(() => manifestPrivateSources(at("ws"), "crates.io", { within: dir, given, inputs }), passWith(left));
  const unreadOf = (entries: PrivateIndexEntry[]) => entries.filter((p) => p.unread !== undefined).map((p) => [path.relative(dir, p.file).replaceAll("\\", "/"), p.unread]);
  /** The steps the reading of `ws` takes. */
  const needs = () => {
    const pass: MemberPass = new Map();
    oneMemberPass(() => manifestPrivateSources(at("ws"), "crates.io", { within: dir }), pass);
    return _passStepsForTests(pass);
  };

  it("at the bound everything is read; one step past it the manifest is unread, with the reason", () => {
    write("ws/Cargo.toml", ROOT("m/*"));
    for (let i = 0; i < 3; i++) write(`ws/m/c${i}/Cargo.toml`, pkg(`zq-c${i}`, ACME(`zq-d${i}`)));
    const all = needs();
    expect(unreadOf(read(all))).toEqual([]);
    expect(read(all).length).toBe(6);
    expect(unreadOf(read(all - 1))).toEqual([["ws/Cargo.toml", PASS_SPENT]]);
    expect(PASS_SPENT).toBe("takes this server past the 2,500,000 steps it spends on all the Cargo manifests and workspace members of one project together, so it was not read");
  });

  it("a manifest, its text, its key paths, its entries and each root beside each member are all counted", () => {
    const cost = (member: string, roots = "") => {
      write("ws/Cargo.toml", ROOT("m") + roots);
      write("ws/m/Cargo.toml", member);
      return needs();
    };
    const plain = cost(pkg("zq-m"));
    expect(plain).toBeGreaterThan(2 * 800);
    expect(cost(`${pkg("zq-m")}#${"x".repeat(799)}`) - plain).toBe(100);
    // Two key paths, 48 characters, and one entry, made and given.
    expect(cost(pkg("zq-m", '[dependencies]\nzq-1={registry="acme",version="1"}\n')) - plain).toBeGreaterThanOrEqual(2 * 4 + 2 * 8);
    // An inherited dependency the root does not define: asked, and an entry of its own.
    const defined = cost(pkg("zq-m", "[dependencies]\nzq-1.workspace=true\n"), '[workspace.dependencies]\nzq-1="1"\n');
    const undefinedThere = cost(pkg("zq-m", "[dependencies]\nzq-1.workspace=true\n"), '[workspace.dependencies]\nzq-2="1"\n');
    expect(undefinedThere - defined).toBe(8);
    // The same text with another key inherits nothing.
    expect(defined - cost(pkg("zq-m", "[dependencies]\nzq-1.workspacx=true\n"), '[workspace.dependencies]\nzq-1="1"\n')).toBe(1);
  });

  it("the file that takes the reading past the bound is an input: made smaller, it is read again", () => {
    write("ws/Cargo.toml", ROOT("m"));
    write("ws/m/Cargo.toml", pkg("zq-m", `# ${"x".repeat(80_000)}\n`));
    const inputs = new Map<string, string>();
    expect(unreadOf(read(needs() - 5_000, undefined, inputs)).length).toBe(1);
    expect([...inputs.keys()]).toContain(at("ws/m/Cargo.toml"));
  });

  it("is one bound for every manifest of the walk's list: the first are read, the rest withhold the ecosystem", () => {
    for (const r of ["a", "b", "c"]) write(`${r}/Cargo.toml`, pkg(`zq-${r}`));
    const list = ["a", "b", "c"].map((r) => ({ path: `${r}/Cargo.toml`, ecosystem: "crates.io" }));
    const whole: MemberPass = new Map();
    oneMemberPass(() => unlockedManifestSources(dir, list, []), whole);
    const got = oneMemberPass(() => unlockedManifestSources(dir, list, []), passWith(_passStepsForTests(whole) - 1));
    expect(got.unread.map((u) => [path.basename(path.dirname(u.entry.file)), u.entry.unread])).toEqual([["c", PASS_SPENT]]);
    expect(got.entries.map((e) => e.entry.name)).toEqual(["zq-a", "zq-b"]);
  });

  it("outside a pass the manifests of one reading share the bound, and another reading has its own", () => {
    write("ws/Cargo.toml", ROOT("m"));
    write("ws/m/Cargo.toml", pkg("zq-m"));
    const manifests = new Map();
    const first = manifestPrivateSources(at("ws"), "crates.io", { within: dir, manifests });
    const again = manifestPrivateSources(at("ws"), "crates.io", { within: dir, manifests });
    expect(again).toEqual(first);
    write("ws/n/Cargo.toml", pkg("zq-late"));
    write("ws/k/Cargo.toml", ROOT("../n*"));
    const late = () => manifestPrivateSources(at("ws/k"), "crates.io", { within: dir, manifests }).map((p) => p.name);
    expect(late()).toEqual(["zq-late"]);
    write("ws/n2/Cargo.toml", pkg("zq-later"));
    // One reading says one thing: the folder is not listed again.
    expect(late()).toEqual(["zq-late"]);
    expect(count("ws/m/Cargo.toml")).toBe(1);
    write("ws/m/Cargo.toml", pkg("zq-n"));
    expect(manifestPrivateSources(at("ws"), "crates.io", { within: dir, manifests: new Map() }).map((p) => p.name)).toEqual(["zq-n"]);
  });

  it("a server past it withholds every crate, with the reason, where it answered no ping for 19 s", () => {
    write("package.json", '{"name":"app","version":"1.0.0"}');
    // One text of 5,000,000 characters is more than a manifest's own bound; six of 3,700,000 pass the one of them all.
    for (let i = 0; i < 6; i++) write(`w/m${i}/Cargo.toml`, `${pkg(`zq-m${i}`, '[dependencies]\nserde = "1"\n')}${`# ${"x".repeat(98)}\n`.repeat(37_000)}`);
    // The bytes one reading reads are bounded as well (resolution.ts UNLOCKED_READING), and these six files are more than
    // that: set aside first, so that the bound of the steps is the one that is met.
    const bytes = UNLOCKED_READING.bytes;
    UNLOCKED_READING.bytes = Number.POSITIVE_INFINITY;
    try {
      const live = new LiveIntelligence(null);
      expect(live.readProject(dir, walk)).toBe(true);
      expect(live.lookupPrivateReason("crates.io", "zq-any")).toContain(PASS_SPENT);
      expect(live.lookupPrivateReason("npm", "zq-any")).toBeNull();
    } finally {
      UNLOCKED_READING.bytes = bytes;
    }
    // With both in force every crate is withheld all the same, by the bound that is met first.
    const both = new LiveIntelligence(null);
    expect(both.readProject(dir, walk)).toBe(true);
    expect(both.lookupPrivateReason("crates.io", "zq-any")).toContain(PAST_UNLOCKED_READING);
    expect(both.lookupPrivateReason("npm", "zq-any")).toBeNull();
  }, 30_000);
});

describe("the bounds of one workspace, in a reading many share", () => {
  it("each root's steps, patterns and members are counted from nothing", () => {
    for (const m of ["a", "b", "c"]) write(`m/${m}/Cargo.toml`, pkg(m));
    const reading = new MemberReading(100_000, dir);
    const read = () => {
      reading.nextRoot();
      return cargoMemberDirs(dir, ROOT("m/*"), { reading }).length;
    };
    expect(read()).toBe(3);
    expect([reading.manifests, read(), reading.manifests]).toEqual([3, 3, 3]);
    expect(reading.steps).toBeLessThan(3 * DISK_STEPS);
  });

  it("a root asked about again in a pass costs nothing", () => {
    write("m/c/Cargo.toml", pkg("zq-c"));
    const pass: MemberPass = new Map();
    const read = () => oneMemberPass(() => cargoMemberDirs(dir, ROOT("m/*"), { within: dir }).length, pass);
    expect(read()).toBe(1);
    const taken = _passStepsForTests(pass);
    expect([read(), _passStepsForTests(pass)]).toEqual([1, taken]);
  });

  it("a root whose own bound ends does not end the next one's", () => {
    for (const r of ["a", "b"]) write(`${r}/x`, "");
    write("m/c/Cargo.toml", pkg("zq-c"));
    const pass: MemberPass = new Map();
    const read = (r: string, text: string) => oneMemberPass(() => cargoMemberDirs(at(r), text, { within: dir }).length, pass);
    expect(() => read("a", ROOT(...Array.from({ length: 2_049 }, (_, i) => `n${i}`)))).toThrow(WorkspaceMembersNotRead);
    expect(read("b", ROOT("../m/*"))).toBe(1);
  });
});

describe("a workspace root above that is larger than is read", () => {
  it("is a root all the same: its own manifest is said unread, not passed over for one farther up", () => {
    write("Cargo.toml", `[workspace]\nmembers = ["m"]\n[patch.crates-io]\nzq-p = { path = "p" }\n${`# ${"x".repeat(98)}\n`.repeat(43_000)}`);
    write("m/Cargo.toml", pkg("zq-m", '[dependencies]\nzq-p = "1"\n'));
    const found = manifestPrivateSources(at("m"), "crates.io", { within: dir });
    expect(found.filter((p) => p.unread !== undefined).map((p) => p.file)).toEqual([at("Cargo.toml")]);
  });
});

describe("a workspace key written with an escape only (H3)", () => {
  it("is read: the names its table defines, and the members it takes from elsewhere", () => {
    write("Cargo.toml", '["work\\u0073pace"]\nmembers = ["m"]\n["work\\u0073pace".dependencies]\nzq-x = { version = "1", registry = "acme" }\n');
    write("m/Cargo.toml", pkg("zq-m", '[dependencies]\nzq-x = { "work\\u0073pace" = true }\n'));
    const found = manifestPrivateSources(at("m"), "crates.io", { within: dir });
    expect(found.filter((p) => p.name === "zq-x").map((p) => [p.registry, p.unknownSource])).toEqual([['the "acme" registry', undefined]]);
    // A member that inherits what no root defines is said to: the escape is not taken for "inherits nothing".
    write("n/Cargo.toml", pkg("zq-n", '[dependencies]\nzq-y = { "work\\u0073pace" = true }\n'));
    expect(manifestPrivateSources(at("n"), "crates.io", { within: dir }).find((p) => p.name === "zq-y")?.unknownSource).toBe(true);
  });
});
