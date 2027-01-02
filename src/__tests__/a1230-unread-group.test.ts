// SPDX-License-Identifier: Apache-2.0
/**
 * A folder whose pyproject.toml is damaged is no group: what a group has (it is watched, the settings above it are read) it
 * has all the same; and what damage in a file does not hide is not withheld (the eighth look at 6.7.3, 2026-12-30).
 * Nothing is sent: no request is made here. Made-up names carry `zz`.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence } from "../live/index.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { INCLUDE_CLOCK } from "../live/lockfile-parsers-pygo.js";
import { wholeTurn } from "../live/yield-point.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let root: string;
let live: LiveIntelligence | null = null;
beforeEach(() => {
  resetPrivateGuard();
  root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1230-group-")));
});
afterEach(() => {
  live?.dispose();
  live = null;
  resetPrivateGuard();
  fs.rmSync(root, { recursive: true, force: true });
  delete process.env.FOURDA_MAX_LOCKFILE_BYTES;
  delete process.env.ZZ_A1230_DIR;
});

const NUL = "\0\0\0\0";
const OPEN = "<<<<<<< ours\n";
const URL_ = "https://pypi.zz.invalid/simple";
const INDEX = `--index-url ${URL_}\n`;
const toml = (name: string, rest = "") => `[project]\nname = "${name}"\nversion = "1"\n${rest}`;
const NEEDS = 'dependencies = ["zz-new"]\n';

function write(files: Record<string, string>): void {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), text);
  }
}
const walk = () => {
  const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
  return { groups: treeResolutionGroups(entries), discovery };
};
async function start(files: Record<string, string>): Promise<void> {
  write({ ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "idna==3.7\nzz-new==1.0\n", ...files });
  live = new LiveIntelligence(null);
  const { groups, discovery } = walk();
  await live.initFromProjectTreeYielding(root, groups, discovery, walk);
}
/** What a tool call does first, then the reason a name is withheld for. */
async function held(name = "zz-new"): Promise<string | null> {
  await live!.beginCall(callMark());
  live!.refreshIfLockfilesChanged();
  return live!.lookupPrivateReason("PyPI", name);
}

describe("a pyproject.toml that was not read when the server started, repaired in place", () => {
  it.each([
    ["an open conflict", OPEN],
    ["NULs", NUL],
    ["past its size", "# pad pad pad\n".repeat(8_000)],
  ])("%s: the names it takes from its own index stay withheld", async (_what, damage) => {
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "50000";
    const whole = toml("svc", `${NEEDS}[[tool.uv.index]]\nurl = "${URL_}"\n`);
    await start({ "svc/pyproject.toml": whole + damage });
    expect(await held()).not.toBeNull();
    write({ "svc/pyproject.toml": whole });
    expect(await held()).not.toBeNull();
    // Read as any other now: no file is unreadable, and another package is checked.
    expect(await held()).not.toContain("could not be read");
    expect(await held("idna")).toBeNull();
  });

  it("the index stands in the uv.toml beside it", async () => {
    await start({ "svc/uv.toml": `index-url = "${URL_}"\n`, "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    write({ "svc/pyproject.toml": toml("svc", NEEDS) });
    expect(await held()).not.toBeNull();
    expect(await held("idna")).toBeNull();
  });

  it("a refresh inside a call that meets the repair first takes nothing away", async () => {
    await start({ "svc/uv.toml": `index-url = "${URL_}"\n`, "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    write({ "svc/pyproject.toml": toml("svc", NEEDS) });
    live!.refreshPrivateRules();
    expect(live!.lookupPrivateReason("PyPI", "zz-new")).not.toBeNull();
    expect(await held()).not.toBeNull();
    expect(await held()).not.toContain("could not be read");
    // The same with nothing private left: checked from the next call on.
    write({ "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    await held();
    write({ "svc/uv.toml": "", "svc/pyproject.toml": toml("svc", NEEDS) });
    live!.refreshPrivateRules();
    expect(await held()).toBeNull();
  });

  it("a repair and an index beside it, met inside a call: withheld at once, and by the walk after", async () => {
    await start({ "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    expect(await held()).toBeNull();
    write({ "svc/pyproject.toml": toml("svc", NEEDS), "svc/uv.toml": `index-url = "${URL_}"\n` });
    live!.refreshPrivateRules();
    expect(live!.lookupPrivateReason("PyPI", "zz-new")).toContain("changed while this call ran");
    expect(await held()).not.toContain("changed while this call ran");
    expect(await held()).not.toBeNull();
  });

  it("an edit that leaves it damaged is walked for once, whichever reading meets it first", async () => {
    await start({ "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    await held();
    // (The first walk after a start is read whole.)
    write({ "svc/pyproject.toml": `# first\n${toml("svc", NEEDS)}${OPEN}` });
    await held();
    let walks = 0;
    const internals = live as unknown as { rereadWith: { walk: () => unknown } };
    const before = internals.rereadWith.walk;
    internals.rereadWith.walk = () => (walks++, before());
    write({ "svc/pyproject.toml": `# edited\n${toml("svc", NEEDS)}${OPEN}` });
    for (let i = 0; i < 3; i++) await held();
    expect(walks).toBe(1);
    write({ "svc/pyproject.toml": `# edited again\n${toml("svc", NEEDS)}${OPEN}`, "svc/uv.toml": `index-url = "${URL_}"\n` });
    live!.refreshPrivateRules();
    for (let i = 0; i < 3; i++) await held();
    expect(walks).toBe(2);
    expect(await held()).not.toContain("changed while this call ran");
  });

  it("one past its size before and after: what was said inside the call that met the edit does not stay", async () => {
    process.env.FOURDA_MAX_LOCKFILE_BYTES = "50000";
    const broken = (n: number) => `# ${n}\n${toml("svc", NEEDS)}${"# pad pad pad\n".repeat(8_000)}`;
    await start({ "svc/uv.toml": `index-url = "${URL_}"\n`, "svc/pyproject.toml": broken(0) });
    write({ "svc/pyproject.toml": broken(1) });
    await held();
    write({ "svc/pyproject.toml": broken(2) });
    live!.refreshPrivateRules();
    const heard = () => JSON.stringify((live as unknown as { unlockedSources: { heard?: unknown } }).unlockedSources.heard ?? []);
    expect(heard()).toContain("changed while this call ran");
    await held();
    expect(heard()).not.toContain("changed while this call ran");
  });

  it("one that names no source is checked once it is repaired, and is walked once for it", async () => {
    await start({ "svc/uv.toml": `index-url = "${URL_}"\n`, "svc/pyproject.toml": toml("svc", NEEDS) + OPEN });
    expect(await held()).not.toBeNull();
    fs.rmSync(path.join(root, "svc/uv.toml"));
    write({ "svc/pyproject.toml": toml("svc", 'dependencies = ["six"]\n') });
    await held();
    let walks = 0;
    const internals = live as unknown as { rereadWith: { walk: () => unknown } };
    const before = internals.rereadWith.walk;
    internals.rereadWith.walk = () => (walks++, before());
    await held();
    await held();
    expect(walks).toBe(0);
  });
});

describe("the settings above a folder whose pyproject.toml is damaged", () => {
  const svc = toml("svc", NEEDS) + OPEN;
  it.each<[string, Record<string, string>]>([
    ["the index of the workspace it is a member of", { "backend/pyproject.toml": toml("ws", `[tool.uv.workspace]\nmembers = ["svc"]\n[[tool.uv.index]]\nurl = "${URL_}"\n`), "backend/svc/pyproject.toml": svc }],
    ["a uv.toml", { "backend/uv.toml": `index-url = "${URL_}"\n`, "backend/svc/pyproject.toml": svc }],
    ["two folders up, the one between damaged and naming none", { "a/uv.toml": `index-url = "${URL_}"\n`, "a/b/pyproject.toml": toml("b") + OPEN, "a/b/svc/pyproject.toml": svc }],
    ["in a workspace root that is damaged too", { "backend/pyproject.toml": toml("ws", `[[tool.uv.index]]\nurl = "${URL_}"\n`) + OPEN, "backend/svc/pyproject.toml": svc }],
  ])("%s: the name is withheld, another is not", async (_what, files) => {
    await start(files);
    expect(await held()).not.toBeNull();
    expect(await held("idna")).toBeNull();
  });

  it("without a second reading of every settings file of the project", async () => {
    await start({ "backend/uv.toml": `index-url = "${URL_}"\n`, "backend/svc/pyproject.toml": svc });
    // Each folder given to the rules is asked for some thirty files: 200 more held a ping for 6 s.
    const { dirs } = (live as unknown as { privateRules: { dirs: readonly string[] } }).privateRules;
    expect(dirs.map((d) => path.relative(root, d))).toEqual([""]);
  });

  it("the index in a virtual environment above it is not the folder's", async () => {
    await start({ "backend/env/pyvenv.cfg": "home = x\n", "backend/env/pip.ini": `[global]\nindex-url = ${URL_}\n`, "backend/env/pip.conf": `[global]\nindex-url = ${URL_}\n`, "backend/svc/pyproject.toml": svc });
    expect(await held("idna")).toBeNull();
  });

  it("an index that arrives above it while the server runs", async () => {
    await start({ "backend/uv.toml": "", "backend/svc/pyproject.toml": svc });
    expect(await held()).toBeNull();
    write({ "backend/uv.toml": `index-url = "${URL_}"\n` });
    expect(await held()).not.toBeNull();
  });

  it("an index that arrives in a workspace root that stays damaged", async () => {
    await start({ "backend/pyproject.toml": toml("ws") + OPEN, "backend/svc/pyproject.toml": svc });
    expect(await held()).toBeNull();
    write({ "backend/pyproject.toml": toml("ws", `[[tool.uv.index]]\nurl = "${URL_}"\n`) + OPEN });
    expect(await held()).not.toBeNull();
  });

  it.each<[string, Record<string, string>]>([
    ["alone", { "svc/pyproject.toml": svc }],
    ["in a folder that is damaged too", { "backend/pyproject.toml": toml("ws") + OPEN, "backend/svc/pyproject.toml": svc }],
  ])("no file names a source: nothing is withheld, %s", async (_what, files) => {
    await start(files);
    expect(await held()).toBeNull();
  });
});

it("a name that stands in uv's dev-dependencies alone", async () => {
  const dev = '[tool.uv]\ndev-dependencies = ["zz-new>=1"]\n';
  await start({ "svc/pyproject.toml": toml("svc", dev) + OPEN, "svc/uv.toml": `index-url = "${URL_}"\n` });
  expect(await held()).not.toBeNull();
});

describe("a whole requirements file that includes a damaged one, which includes another", () => {
  const files = (more: string) => ({ "svc/requirements.txt": "-r x.in\nzz-new==1.0\n", "svc/x.in": `-r more.in\n${OPEN}`, "svc/more.in": more });
  it("no file names a source: its packages are checked", async () => {
    await start(files("six\n"));
    expect(await held()).toBeNull();
  });
  it("one names an index: its packages are withheld", async () => {
    await start(files(INDEX));
    expect(await held()).not.toBeNull();
    // The folder's own reason stands beside it, for a package no file lists yet.
    const wide = (live as unknown as { groupResults: Array<{ registryWide?: unknown[] }> }).groupResults.flatMap((r) => r.registryWide ?? []);
    expect(wide).toHaveLength(1);
  });
  it.each([
    ["NULs in the address", "--index-url https://pypi.\0\0org/simple\n"],
    ["NULs between the option and it", "--index-url \\\n\0\0\n  https://pypi.org/simple\n"],
    ["a marker between the two", "--index-url \\\n<<<<<<< ours\n  https://pypi.org/simple\n"],
  ])("damage in the address of an index: it is not known, %s", async (_what, line) => {
    await start({ "svc/requirements.txt": "-r x.in\nzz-new==1.0\n", "svc/x.in": line });
    expect(await held()).not.toBeNull();
  });
  it("pypi.org's own address, whole: its packages are checked", async () => {
    await start({ ...files("six\n"), "svc/x.in": `--index-url https://pypi.org/simple\n-r more.in\n${NUL}` });
    expect(await held()).toBeNull();
  });
  it("one is not there: the index is not known", async () => {
    await start({ ...files(""), "svc/x.in": `-r gone.in\n${OPEN}` });
    expect(await held()).not.toBeNull();
  });
  it("the file itself is damaged too: the index is not known", async () => {
    await start({ "svc/requirements.txt": `-r x.in\nzz-new==1.0\n${OPEN}`, "svc/x.in": "six\n" });
    const wide = (live as unknown as { groupResults: Array<{ registryWide?: unknown[] }> }).groupResults.flatMap((r) => r.registryWide ?? []);
    expect(wide).toHaveLength(1);
  });
});

describe("a damaged file that another includes is a requirements file whatever it is called", () => {
  const index = `${INDEX}zz-new==1.0\n`;
  it.each(["base", "base.pip", "common.req", "base.in"].flatMap((name) => [[name, "NULs", NUL], [name, "an open conflict", OPEN]] as const))("%s, %s", async (name, _what, damage) => {
    await start({ "svc/requirements.txt": `-r ${name}\nsix==1.16.0\n`, [`svc/${name}`]: index + damage });
    expect(await held()).not.toBeNull();
    expect(await held("idna")).toBeNull();
  });
  it("the index stands in the file that includes it, the name in it alone", async () => {
    await start({ "svc/requirements.txt": `${INDEX}-r base\n`, "svc/base": `zz-new==1.0\n${NUL}` });
    expect(await held()).not.toBeNull();
  });
});

describe("a file included by one that is included through a variable", () => {
  it("its path climbs back past the variable: no other file is named", async () => {
    process.env.ZZ_A1230_DIR = "deep/zzvalue";
    await start({ "svc/requirements.txt": "-r ${ZZ_A1230_DIR}/b.in\n", "svc/deep/zzvalue/b.in": "-r ../c.in\n", "svc/deep/c.in": `${INDEX}zz-new==1.0\n${NUL}`, "svc/c.in": "six\n" });
    const said = `${await held()} ${JSON.stringify(live!.getLockfileProblems())}`.replaceAll("\\\\", "/").replaceAll("\\", "/");
    expect(said).toContain("${ZZ_A1230_DIR}/../c.in");
    expect(said).not.toContain("svc/c.in");
    expect(said).not.toContain("zzvalue");
  });
  it.each<[string, Record<string, string>]>([
    ["damaged", { "b.in": "-r c.in\n", "c.in": INDEX + NUL }],
    ["not there", { "b.in": "-r gone.in\n" }],
    ["outside the project", { "b.in": "-r ../../../out.in\n" }],
    ["in a coding this server does not read", { "b.in": "# coding: utf-7\nsix\n" }],
    ["through a variable that is not set", { "b.in": "-r ${ZZ_A1230_UNSET}/c.in\n" }],
    ["a package with no version, one from git", { "b.in": `${INDEX}six\nzz-other @ git+https://git.zz.invalid/a\n` }],
    ["constraints in a conflict", { "b.in": `${INDEX}-c c.in\n`, "c.in": "<<<<<<< a\nsix==1\n=======\nsix==2\n>>>>>>> b\n" }],
  ])("%s: no answer holds the variable's value", async (_what, files) => {
    process.env.ZZ_A1230_DIR = "zzvalue";
    await start({ "svc/requirements.txt": "-r ${ZZ_A1230_DIR}/b.in\nzz-new==1.0\n", ...Object.fromEntries(Object.entries(files).map(([file, text]) => [`svc/zzvalue/${file}`, text])) });
    const why = await held();
    expect(why).not.toBeNull();
    expect(why).not.toContain("zzvalue");
    expect(JSON.stringify([live!.getLockfileProblems(), live!.getUnpinnedRequirements(), live!.getUncheckableDependencies(), live!.getPrivateDependencies()])).not.toContain("zzvalue");
  });
});

it("a file whose whole name a variable gives includes one outside the project: no answer holds the value", async () => {
  process.env.ZZ_A1230_DIR = "zzvalue.in";
  await start({ "svc/requirements.txt": "-r ${ZZ_A1230_DIR}\nzz-new==1.0\n", "svc/zzvalue.in": "-r ../../out.in\n" });
  expect(await held()).not.toContain("zzvalue");
  expect(live!.getLockfileProblems().filter((p) => p.refused)).toHaveLength(1);
  expect(JSON.stringify(live!.getLockfileProblems())).not.toContain("zzvalue");
});

describe("the bound on includes counts files, not lines", () => {
  // The other bound, the time (INCLUDE_READ_MS), stands still in these: on a busy machine 300 files can take longer.
  let real: () => number;
  beforeEach(() => {
    real = INCLUDE_CLOCK.now;
    INCLUDE_CLOCK.now = () => 0;
  });
  afterEach(() => {
    INCLUDE_CLOCK.now = real;
  });

  it("the time is a bound of its own: past it the names are withheld, and why is said", async () => {
    let reads = 0;
    INCLUDE_CLOCK.now = () => 1e9 * ++reads;
    await start({ "svc/requirements.txt": "-r x.in\nzz-new==1.0\n", "svc/x.in": "six==1.16.0\n" });
    expect(await held()).toContain("was not reached: reading the includes took longer than");
  });

  it("700 spellings of one path are one file", async () => {
    await start({ "svc/requirements.txt": Array.from({ length: 700 }, (_, i) => `-r ${"./".repeat(i + 1)}x.in\n`).join("") + "zz-new==1.0\n", "svc/x.in": "six==1.16.0\n" });
    expect(await held()).toBeNull();
    expect(live!.getLockfileProblems()).toEqual([]);
  });

  it("300 files that each include the same two are read whole", async () => {
    const many = Array.from({ length: 300 }, (_, i) => i);
    const files = Object.fromEntries(many.map((i) => [`requirements/p${i}.in`, "-r base.in\n-c cons.in\n"]));
    await start({ "requirements.txt": many.map((i) => `-r requirements/p${i}.in\n`).join("") + "zz-new==1.0\n", ...files, "requirements/base.in": "six==1.16.0\n", "requirements/cons.in": "six==1.16.0\n" });
    expect(await held()).toBeNull();
    expect(live!.getLockfileProblems()).toEqual([]);
    expect(live!.getAuditDeps().map((d) => d.name).sort()).toEqual(["six", "zz-new"]);
  });

  it.each<[string, (i: number) => string]>([
    ["the same line", () => "-r ./x.in\n"],
    ["another spelling of one path on each", (i) => `-r ${"./".repeat((i % 30) + 1)}x.in\n`],
    ["a constraints file", () => "-c ./x.in\n"],
  ])("20,000 lines that name one file do not hold the server: %s", async (_what, line) => {
    const before = process.cpuUsage();
    await start({ "svc/requirements.txt": Array.from({ length: 20_000 }, (_, i) => line(i)).join("") + "zz-new==1.0\n", "svc/x.in": "six==1.16.0\n".repeat(50) });
    const { user, system } = process.cpuUsage(before);
    expect(await held()).toBeNull();
    expect((user + system) / 1e6).toBeLessThan(9);
  });
});

it("a pause between two long steps is a whole turn of the event loop: what waits on the input is read in it", async () => {
  // The input is looked at between one setImmediate and the next, not before the first when a request began the step.
  let turns = 0;
  setImmediate(() => {
    turns++;
    setImmediate(() => turns++);
  });
  await wholeTurn();
  expect(turns).toBe(2);
});
