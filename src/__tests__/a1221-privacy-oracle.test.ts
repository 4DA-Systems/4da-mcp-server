// SPDX-License-Identifier: Apache-2.0
/**
 * Privacy rounds 8 and 9: a random state-machine oracle for what the request guard withholds while a project's files
 * come and go. Review rounds in a row each found one more sequence of file-system states a fix did not cover; this test
 * stops enumerating them by hand.
 *
 * A world is a real temporary folder: a root of one layout (no group at all, an unlocked manifest, a locked npm project,
 * an npm workspace of three members, a Python sub-project), up to four private rules drawn from ten places at the start
 * (root, member, parent and user .npmrc scopes, a .yarnrc.yml scope, a pip index, a Cargo registry, a lockfile's private
 * host, a sub-project's uv.toml index, a PyPI package of a scope's bare name taken from git), and optionally a second
 * project asked about through its own layer. Steps change, delete, restore and strip rule files; move a member away and
 * back or replace it by a file; replace the root by an empty folder or by a DIFFERENT project; add unrelated entries;
 * touch the lockfile; inject and clear a fault (FAILED); and create what was not there (round 9): a settings file in a
 * project folder that had none, a new member with or without its own rule and with or without the root lockfile
 * rewritten, a new sub-project with its own lockfile and settings, a virtual environment with a pip index in a
 * sub-project, a sub-project away and back (also across a FAILED recovery), a sub-project that stops being one (its
 * manifest removed, its settings kept), and a settings file in a folder that holds no project (the documented limit).
 * One world in about twelve has the watch cap lowered to one folder (past it from the start: nothing may be withheld for
 * it, settings folders are still watched, and a settings file added to a project folder past it is read at the next walk,
 * pinned as not read on the next call); one in twenty has the rules' bound of settings folders lowered to none (with a
 * docs/.npmrc: every name withheld, I8). Every change moves the changed folder's time to a fixed point, never the clock.
 *
 * The model reads the disk, written from the rules, not the code: a rule is in force while its file holds it (whenever it
 * was created, in a place the watch set covers), from the first call that reads the world successfully; while its file
 * is missing it stays in force (held); a call that reads its file present without it ends it. At every call:
 *   I1/I2' every name of a rule in force is withheld (for the server's own requests, and for the second project's when
 *          the rule names a package; rule 3 with a second reason for the same name);
 *   I3     while the server's layer is FAILED every name is withheld;
 *   I4     once the world is exactly as at the start (nothing held), the withheld set equals the start's;
 *   I5/I7  with no rule's file missing (nothing held), a name no rule in force covers is public, except a name a
 *          lockfile's private host gave (remembered for the process, as documented);
 *   I6     the second project's scan is never refused whole and sends no name withheld for it;
 *   I8     past the rules' bound of settings folders every name is withheld, for the server's own requests and for the
 *          second project's (past the watch cap, nothing: I1 to I7 hold there as anywhere);
 *   and, every third call, dependency_check sends nothing naming a name that must be withheld (a real request path);
 *   and the limit: a settings file created below a folder holding no project is not read on the next call when nothing
 *   else changed.
 * A failing sequence is reported with its seed and steps, replayable with ORACLE_SEED. ORACLE_SEQUENCES sets the count.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk, WATCH_BOUND } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, SETTINGS_FOLDERS, treeResolutionGroups } from "../project-tree.js";

const { faults } = vi.hoisted(() => ({ faults: { on: false } }));
vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));
// The fault: every full reading of the project (an init, a retry, a re-walk) lists the Python manifests with no lockfile
// first; while `faults.on` that step throws, and the layer is FAILED.
vi.mock("../live/resolution.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/resolution.js")>();
  return {
    ...real,
    unlockedPythonGroups: (...args: Parameters<typeof real.unlockedPythonGroups>) => {
      if (faults.on) throw new TypeError("zqTHROWNmessage");
      return real.unlockedPythonGroups(...args);
    },
  };
});

/**
 * 200 sequences in the committed run: about 30 s on Linux and 85 s on Windows, where one reading of the rules costs
 * about 27 ms of stat calls. The long runs (ORACLE_SEQUENCES, ORACLE_FIRST_SEED) are reported with the round.
 */
const SEQUENCES = Number(process.env.ORACLE_SEQUENCES ?? 200);
const FIRST_SEED = Number(process.env.ORACLE_FIRST_SEED ?? 1000);
const ONLY_SEED = process.env.ORACLE_SEED === undefined ? null : Number(process.env.ORACLE_SEED);
const BASE = path.join(os.tmpdir(), "4da-privacy-oracle");

/** mulberry32: a fixed seed gives the same sequence everywhere. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const LAYOUTS = ["none", "unlocked", "locked", "workspace", "python"] as const;
type Layout = (typeof LAYOUTS)[number];
/** Places a rule can be at the start. */
const START_KINDS = ["root", "member", "parent", "user", "yarn", "pip", "cargo", "lock", "svcuv", "twin"] as const;
/** Places a rule appears in only by a step (round 9: the walk must find them). */
const CREATED_KINDS = ["late", "newMember", "newSub", "newSubLock", "venv", "diff", "unwatched"] as const;
const KINDS = [...START_KINDS, ...CREATED_KINDS] as const;
type Kind = (typeof KINDS)[number];
const SCOPES: Partial<Record<Kind, string>> = { root: "zqr", member: "zqm", parent: "zqp", user: "zqu", yarn: "zqy", late: "zql", newMember: "zqn", newSub: "zqw", diff: "zqd", unwatched: "zqx" };
/**
 * Rules whose name the server may remember for the process once read: a lockfile's private host; a package the project
 * itself installs (the twin: a registry-wide setting in force at the same time makes it one of the project's private
 * packages). Withheld while in force; never required public again.
 */
const REMEMBERED: Partial<Record<Kind, [string, string]>> = { lock: ["npm", "zq-lockpriv"], newSubLock: ["npm", "zq-webpriv"], twin: ["npm", "zqr"] };
/** Not a setting but a dependency the project declares: in force while its manifest declares it, never held after. */
const NOT_HELD: ReadonlySet<Kind> = new Set<Kind>(["twin"]);
/** Rules that make every name of an ecosystem private for the server's own requests (registry-wide). */
const WIDE: Partial<Record<Kind, string>> = { pip: "PyPI", svcuv: "PyPI", venv: "PyPI", cargo: "crates.io" };
const npmrc = (scope: string) => `@${scope}:registry=https://npm.zqcorp.dev/\n`;
const lockOf = (name: string, deps: Array<[string, string]>) =>
  JSON.stringify({
    name,
    version: "1.0.0",
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": { name, version: "1.0.0", dependencies: Object.fromEntries(deps.map(([n]) => [n, "1.0.0"])) },
      ...Object.fromEntries(deps.map(([n, host]) => [`node_modules/${n}`, { version: "1.0.0", resolved: `https://${host}/${n}/-/${n}-1.0.0.tgz`, integrity: `sha512-${"A".repeat(86)}==` }])),
    },
  });

interface World {
  seed: number;
  layout: Layout;
  start: Kind[];
  second: boolean;
  dir: string;
  root: string;
  member: string;
  late: string;
  away: string;
  home: string;
  other: string;
  /** The watch cap lowered to one folder: past it NOTHING is withheld; settings folders are watched whatever the cap. */
  capped: boolean;
  /** The rules' bound of settings folders lowered to none (a docs/.npmrc makes one): every name withheld, for good (I8). */
  closedRules: boolean;
}

/** Where each rule lives, its text with the rule, and an ordinary text in its place. */
function ruleFile(w: World, kind: Kind): { file: string; with: string; without: string } {
  const pip = process.platform === "win32" ? path.join(w.home, "AppData", "Roaming", "pip", "pip.ini") : path.join(w.home, ".config", "pip", "pip.conf");
  const index = "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n";
  switch (kind) {
    case "root":
      return { file: path.join(w.root, ".npmrc"), with: npmrc("zqr"), without: "save-exact=true\n" };
    case "member":
      return { file: path.join(w.member, ".npmrc"), with: npmrc("zqm"), without: "save-exact=true\n" };
    case "parent":
      return { file: path.join(path.dirname(w.root), ".npmrc"), with: npmrc("zqp"), without: "fund=false\n" };
    case "user":
      return { file: path.join(w.home, ".npmrc"), with: npmrc("zqu"), without: "audit=false\n" };
    case "yarn":
      return { file: path.join(w.root, ".yarnrc.yml"), with: 'npmScopes:\n  zqy:\n    npmRegistryServer: "https://npm.zqcorp.dev"\n', without: "nodeLinker: node-modules\n" };
    case "pip":
      return { file: pip, with: index, without: "[global]\ntimeout = 60\n" };
    case "cargo":
      return { file: path.join(w.root, ".cargo", "config.toml"), with: '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n', without: "[net]\nretry = 2\n" };
    case "lock":
      return { file: path.join(w.root, "package-lock.json"), with: lockOf("proj", [["ms", "registry.npmjs.org"], ["zq-lockpriv", "npm.zqcorp.dev"]]), without: lockOf("proj", [["ms", "registry.npmjs.org"], ["zq-lockpriv", "registry.npmjs.org"]]) };
    case "svcuv":
      return { file: path.join(w.root, "svc", "uv.toml"), with: '[[index]]\nname = "corp"\nurl = "https://pypi.zqcorp.dev/simple"\ndefault = true\n', without: "native-tls = true\n" };
    case "twin":
      return { file: path.join(w.root, "requirements.txt"), with: "zqr @ git+https://git.zqcorp.dev/zqr.git\n", without: "requests==2.32.3\n" };
    case "late":
      return { file: path.join(w.late, ".npmrc"), with: npmrc("zql"), without: "save-exact=true\n" };
    case "newMember":
      return { file: path.join(w.root, "packages", "zqnew", ".npmrc"), with: npmrc("zqn"), without: "save-exact=true\n" };
    case "newSub":
      return { file: path.join(w.root, "web", ".npmrc"), with: npmrc("zqw"), without: "save-exact=true\n" };
    case "newSubLock":
      return { file: path.join(w.root, "web", "package-lock.json"), with: lockOf("web", [["ms", "registry.npmjs.org"], ["zq-webpriv", "npm.zqcorp.dev"]]), without: lockOf("web", [["ms", "registry.npmjs.org"], ["zq-webpriv", "registry.npmjs.org"]]) };
    case "venv":
      return { file: path.join(w.root, "svc", ".venv", process.platform === "win32" ? "pip.ini" : "pip.conf"), with: index, without: "[global]\ntimeout = 60\n" };
    case "diff":
      return { file: path.join(w.root, ".npmrc"), with: npmrc("zqd"), without: "save-exact=true\n" };
    case "unwatched":
      return { file: path.join(w.root, "docs", "deep", ".npmrc"), with: npmrc("zqx"), without: "save-exact=true\n" };
  }
}

/** What marks a rule in its file: two rules share a file (root and diff: the root's .npmrc, another project's). */
function marker(kind: Kind): string {
  if (kind === "yarn") return "  zqy:";
  const scope = SCOPES[kind];
  if (scope) return `@${scope}:`;
  if (kind === "lock") return "npm.zqcorp.dev/zq-lockpriv";
  if (kind === "newSubLock") return "npm.zqcorp.dev/zq-webpriv";
  if (kind === "twin") return "zqr @ git+";
  return "zqcorp";
}

/** The names a rule makes private: the server's own requests (and another project's, for a rule naming a package). */
function namesOf(kind: Kind): { own: Array<[string, string]>; cross: Array<[string, string]> } {
  const scope = SCOPES[kind];
  if (scope) {
    const names: Array<[string, string]> = [
      ["npm", `@${scope}/vault`],
      ["npm", scope],
    ];
    return { own: names, cross: names };
  }
  const remembered = REMEMBERED[kind];
  // The twin is the server's own PyPI package from git (not looked up); for another project rule 3 judges it (I1 rule 3).
  if (kind === "twin" && remembered) return { own: [remembered], cross: [] };
  if (remembered) return { own: [remembered], cross: [remembered] };
  const wide = WIDE[kind];
  if (wide) return { own: [[wide, wide === "PyPI" ? "zqpyname" : "zqcrate"]], cross: [] };
  return { own: [], cross: [] };
}

const ASKED: Array<[string, string]> = [...new Map([...KINDS.flatMap((k) => namesOf(k).own), ["npm", "left-pad"] as [string, string]].map((n) => [n.join(":"), n])).values()];

let ticks = 0;
/** A folder's (or file's) times moved to a fixed point past any earlier one: never the clock. */
function touch(p: string): void {
  if (!fs.existsSync(p)) return;
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(p, at, at);
}
function writeFile(file: string, text: string): void {
  const created: string[] = [];
  for (let d = path.dirname(file); !fs.existsSync(d); d = path.dirname(d)) created.push(d);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  touch(file);
  for (const d of [path.dirname(file), ...created.map((c) => path.dirname(c))]) touch(d);
}
function removePath(p: string): void {
  if (!fs.existsSync(p)) return;
  fs.rmSync(p, { recursive: true, force: true });
  touch(path.dirname(p));
}

/** The world's start: its folders, its layout, its rules in place. */
function build(w: World): void {
  fs.mkdirSync(w.root, { recursive: true });
  fs.mkdirSync(w.home, { recursive: true });
  fs.mkdirSync(w.away, { recursive: true });
  const pkg = (name: string, deps: Record<string, string> = {}) => JSON.stringify({ name, version: "1.0.0", dependencies: deps });
  switch (w.layout) {
    case "none":
      writeFile(path.join(w.root, "README.md"), "zq\n");
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "unlocked":
      writeFile(path.join(w.root, "package.json"), pkg("proj", { ms: "^2.1.3" }));
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "locked":
      writeFile(path.join(w.root, "package.json"), pkg("proj", { ms: "1.0.0", "zq-lockpriv": "1.0.0" }));
      writeFile(path.join(w.root, "package-lock.json"), ruleFile(w, "lock").without);
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "workspace":
      writeFile(path.join(w.root, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "1.0.0", "zq-lockpriv": "1.0.0" } }));
      writeFile(path.join(w.root, "package-lock.json"), ruleFile(w, "lock").without);
      writeFile(path.join(w.member, "package.json"), pkg("a"));
      writeFile(path.join(w.root, "packages", "c", "package.json"), pkg("c"));
      writeFile(path.join(w.root, "packages", "d", "package.json"), pkg("d"));
      break;
    case "python":
      writeFile(path.join(w.root, "svc", "requirements.txt"), "requests==2.32.3\n");
      fs.mkdirSync(w.member, { recursive: true });
      break;
  }
  // The place a settings file is added later: a project folder with none (a member, a library).
  writeFile(path.join(w.late, "package.json"), pkg(path.basename(w.late)));
  // A folder that holds no project: a settings file created below it is the documented limit (not watched).
  writeFile(path.join(w.root, "docs", "README.md"), "x\n");
  // Past the rules' bound of settings folders (lowered to none): an ordinary settings file below the root is one too many.
  if (w.closedRules) writeFile(path.join(w.root, "docs", ".npmrc"), "save-exact=true\n");
  for (const kind of w.start) writeFile(ruleFile(w, kind).file, ruleFile(w, kind).with);
  if (w.second) writeFile(path.join(w.other, "requirements.txt"), `requests==2.32.3\n${w.start.includes("root") ? "zqr==1.0.0\n" : ""}`);
}

/** Every file and folder of the world, as text: two equal snapshots are the same world. */
function snapshot(dir: string): string {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        out.push(`${path.relative(dir, p)}/`);
        walk(p);
      } else out.push(`${path.relative(dir, p)}=${fs.readFileSync(p, "utf8")}`);
    }
  };
  walk(dir);
  return out.join("\n");
}

type Op =
  | "delete"
  | "restore"
  | "without"
  | "edit"
  | "memberAway"
  | "memberBack"
  | "memberToFile"
  | "fileToMember"
  | "emptyRoot"
  | "differentRoot"
  | "rootBack"
  | "rootEntry"
  | "memberEntry"
  | "touchLock"
  | "fault"
  | "clear"
  | "call"
  | "restoreAll"
  | "addLate"
  | "addMember"
  | "addMemberLock"
  | "addSub"
  | "svcAway"
  | "svcBack"
  | "addVenv"
  | "addUnwatched"
  | "svcUnproject"
  | "svcReproject";
type Step = { op: Op; kind?: Kind };

interface Stats {
  sequences: number;
  calls: number;
  zeroGroupRewalks: number;
  failedRetries: number;
  heldOfHeld: number;
  i4Checks: number;
  i7Checks: number;
  createdReads: number;
  unwatchedChecks: number;
  requestChecks: number;
  ruleless: number;
  cappedWorlds: number;
  closedWorlds: number;
  cappedPins: number;
  unprojected: number;
  /** Milliseconds by phase, for the report only (nothing is asserted on them). */
  ms: Record<string, number>;
}
const timed = <T,>(stats: Stats, phase: string, fn: () => T): T => {
  const t = performance.now();
  try {
    return fn();
  } finally {
    stats.ms[phase] = (stats.ms[phase] ?? 0) + performance.now() - t;
  }
};

/** One sequence: build, step, call, check. Returns the first broken invariant, or null. */
async function runSequence(seed: number, stats: Stats): Promise<string | null> {
  const r = rng(seed);
  const pick = <T,>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)];
  const dir = path.join(BASE, `s${seed}`);
  fs.rmSync(dir, { recursive: true, force: true });
  const layout = pick(LAYOUTS);
  const startable = START_KINDS.filter((k) => (k !== "lock" || layout === "locked" || layout === "workspace") && (k !== "svcuv" || layout === "python"));
  const count = Math.floor(r() * 5);
  const start: Kind[] = [];
  while (start.length < count) {
    const k = pick(startable);
    if (!start.includes(k)) start.push(k);
  }
  const root = path.join(dir, "parent", "proj");
  const w: World = {
    seed,
    layout,
    start,
    second: r() < 0.5,
    dir,
    root,
    member: path.join(root, layout === "workspace" ? path.join("packages", "a") : "sub"),
    late: path.join(root, layout === "workspace" ? path.join("packages", "b") : "lib"),
    away: path.join(dir, "away"),
    home: path.join(dir, "home"),
    other: path.join(dir, "other"),
    capped: r() < 0.08,
    closedRules: r() < 0.05,
  };
  const env: Record<string, string | undefined> = {
    HOME: w.home,
    USERPROFILE: w.home,
    APPDATA: path.join(w.home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(w.home, "AppData", "Local"),
    XDG_CONFIG_HOME: path.join(w.home, ".config"),
    XDG_CONFIG_DIRS: path.join(w.home, "xdg-none"),
    ProgramData: path.join(w.home, "ProgramData"),
    CARGO_HOME: path.join(w.home, ".cargo-home"),
    // Outside the world: the server's cache stays open, and the world is removed and built again.
    FOURDA_MCP_HOME: path.join(BASE, "mcp-home"),
  };
  for (const [k, v] of Object.entries(env)) process.env[k] = v;
  timed(stats, "build", () => build(w));
  const startSnapshot = snapshot(dir);
  const steps: Step[] = [];
  const log = (s: string) => `seed ${seed} (layout ${layout}, rules ${start.join(",") || "none"}, second ${w.second}${w.capped ? ", capped" : ""}${w.closedRules ? ", closed rules" : ""}): ${s}\n  steps: ${steps.map((s2) => (s2.kind ? `${s2.op}(${s2.kind})` : s2.op)).join(" ")}`;

  resetPrivateGuard();
  clearLiveIntelligence();
  faults.on = false;
  let walks = 0;
  const realWalk: ProjectWalk = () => {
    walks++;
    const { entries, discovery } = scanProjectTree(root, undefined, { signFolders: true });
    return { groups: treeResolutionGroups(entries), discovery };
  };
  const live = timed(stats, "layers", () => new LiveIntelligence(null));
  setLiveIntelligence(live);
  // Every world has more than one watched folder (the root and its late folder): one is past the bound.
  const bound = WATCH_BOUND.folders;
  const settingsBound = SETTINGS_FOLDERS.bound;
  if (w.capped) {
    WATCH_BOUND.folders = 1;
    stats.cappedWorlds++;
  }
  if (w.closedRules) {
    SETTINGS_FOLDERS.bound = 0;
    stats.closedWorlds++;
  }
  timed(stats, "layers", () => live.readProject(root, realWalk));
  const other = w.second ? timed(stats, "layers", () => new LiveIntelligence(null)) : null;
  if (other)
    timed(stats, "layers", () =>
      other.readProject(w.other, () => {
        const { entries, discovery } = scanProjectTree(w.other);
        return { groups: treeResolutionGroups(entries), discovery };
      }),
    );

  // The model reads the disk: a rule is in force while its file holds it, from the first call that reads it successfully
  // until a call reads the file present without it; while its file is missing it stays in force (held).
  const inForce = new Map<Kind, boolean>(KINDS.map((k) => [k, false]));
  const everInForce = new Set<Kind>();
  let failed = false;
  let startAnswers: string | null = null;
  let dirtySinceCall = false;
  let unwatchedPending = false;
  // Once created, the unwatched place may be read by any later walk (another change): its names are judged no further.
  let unwatchedEver = false;
  const ruleState = (k: Kind): "with" | "without" | "missing" => {
    // A pip file is a virtual environment's only beside its pyvenv.cfg (pip reads sys.prefix's file).
    if (k === "venv" && !fs.existsSync(path.join(root, "svc", ".venv", "pyvenv.cfg"))) return fs.existsSync(ruleFile(w, k).file) ? "without" : "missing";
    let text: string;
    try {
      text = fs.readFileSync(ruleFile(w, k).file, "utf8");
    } catch {
      return "missing";
    }
    return text.includes(marker(k)) ? "with" : "without";
  };
  // A project the walk reads: a lockfile, or a manifest that declares dependencies (a package.json no lockfile covers is
  // an unlocked manifest; one a lockfile covers is there with it).
  const declares = (file: string) => {
    try {
      return Object.keys((JSON.parse(fs.readFileSync(file, "utf8")) as { dependencies?: object }).dependencies ?? {}).length > 0;
    } catch {
      return false;
    }
  };
  const projectThere = () =>
    [path.join(root, "package-lock.json"), path.join(root, "svc", "requirements.txt"), path.join(root, "web", "package-lock.json"), path.join(root, "requirements.txt")].some((f) => fs.existsSync(f)) ||
    declares(path.join(root, "package.json")) ||
    declares(path.join(root, "web", "package.json"));
  // The settings files a successful call has seen present (the rules' inputs): while one is missing, the rules hold what
  // the last reading said (a rule removed from another file is kept too, as documented), so I7 waits.
  const RULE_INPUTS: readonly Kind[] = KINDS.filter((k) => k !== "lock" && k !== "newSubLock" && k !== "twin");
  const seenPresent = new Set<Kind>();
  // Sub-projects a walk listed while the layer could not read them (FAILED), not read by a successful call since: if one
  // is gone when the layer reads the project again, its ecosystem is withheld until it is back or a restart (documented).
  const SUBS: Array<[string, string, string]> = [
    [path.join(root, "svc"), "requirements.txt", "PyPI"],
    [path.join(root, "web"), "package-lock.json", "npm"],
  ];
  const subThere = ([d, lock]: [string, string, string]) => fs.existsSync(path.join(d, lock));
  const readOk = new Set<string>();
  const unreadKnown = new Set<string>();
  const noteListedUnread = () => {
    for (const sub of SUBS) if (subThere(sub) && !readOk.has(sub[0])) unreadKnown.add(sub[0]);
  };
  const unreadAway = (eco: string) => SUBS.some(([d, , e]) => e === eco && unreadKnown.has(d) && !fs.existsSync(d));
  const internals = live as unknown as { groupResults: unknown[]; privateRules: { held: Array<{ rules: { held: unknown[] } }> } };
  /** Whether a name must be withheld for the server's own requests now (I1/I2'). */
  // Past the watch cap a project folder that held no settings file is not watched: a rule added to it (lib/.npmrc, a new
  // member's) is read at the next walk, which the model cannot time: such a rule is judged no further (I1 and I7 skip it).
  const cappedUnsure = new Set<Kind>();
  let cappedPending = false;
  const required = (eco: string, name: string) =>
    KINDS.some((k) => inForce.get(k) && k !== "unwatched" && !cappedUnsure.has(k) && (namesOf(k).own.some(([e, n]) => e === eco && n === name) || WIDE[k] === eco));

  const call = async (): Promise<string | null> => {
    stats.calls++;
    const zeroBefore = internals.groupResults.length === 0 && live.initFailure() === null;
    const failedBefore = live.initFailure() !== null;
    const walksBefore = walks;
    const t0 = performance.now();
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    stats.ms.call = (stats.ms.call ?? 0) + performance.now() - t0;
    if (walks > walksBefore && zeroBefore) stats.zeroGroupRewalks++;
    if (walks > walksBefore && failedBefore) stats.failedRetries++;
    const held = internals.privateRules.held;
    if (held.length >= 2 || held.some((h) => h.rules.held.length > 0)) stats.heldOfHeld++;
    if (failed && !faults.on && projectThere()) failed = false;
    if (failed) noteListedUnread();
    else
      for (const sub of SUBS)
        if (subThere(sub)) {
          readOk.add(sub[0]);
          unreadKnown.delete(sub[0]);
        }
    if (!failed) {
      for (const k of KINDS) {
        const s = ruleState(k);
        if (s !== "missing" && RULE_INPUTS.includes(k) && (k !== "unwatched" || unwatchedEver)) seenPresent.add(k);
        if (s === "with") inForce.set(k, true);
        else if (s === "without" || (s === "missing" && NOT_HELD.has(k))) inForce.set(k, false);
        if (inForce.get(k)) everInForce.add(k);
      }
      // The documented limit: a settings file created below a folder that holds no project is not read until a walk.
      inForce.set("unwatched", false);
    }
    // Asked as the server's own requests (its context): another layer's rules (the second project's, refreshed at its own
    // scan) neither mask the server's nor stand in for them.
    const answers = timed(stats, "ask", () => withPrivateContext(live, () => new Map(ASKED.map(([eco, n]) => [`${eco}:${n}`, guardRefusalReason(eco, n)]))));
    if (failed) {
      for (const [key, why] of answers) if (why === null) return log(`I3: FAILED, but ${key} is not withheld`);
    } else if (w.closedRules) {
      // I8: past the rules' bound of settings folders, every name is withheld, for good, as while the project cannot be
      // read: for the server's own requests, and for the second project's but a package it installs from the public
      // registry (none asked here).
      for (const [key, why] of answers) if (why === null) return log(`I8: past the rules' bound of settings folders, but ${key} is not withheld`);
      if (other) for (const [eco, n] of ASKED) if (withPrivateContext(other, () => guardRefusalReason(eco, n)) === null) return log(`I8: past the rules' bound of settings folders, but ${eco}:${n} is not withheld for the second project`);
    } else {
      // Past the watch cap (capped worlds) nothing is withheld for it: every invariant below holds there too.
      if (cappedPending) {
        stats.cappedPins++;
        // The pinned limit: lib/.npmrc (a project folder past the cap, with no settings file at the last walk) is not read
        // on the call right after it is created, when nothing else changed. Read from the reason, which names the file.
        const why = answers.get("npm:@zql/vault");
        if (typeof why === "string" && why.replace(/\\/g, "/").includes(`/${path.basename(w.late)}/.npmrc`)) return log("the pinned limit: a settings file added to a project folder past the watch cap was read on the next call");
      }
      for (const k of KINDS) {
        if (!inForce.get(k) || k === "unwatched" || cappedUnsure.has(k)) continue;
        if (CREATED_KINDS.includes(k as (typeof CREATED_KINDS)[number]) && ruleState(k) === "with") stats.createdReads++;
        for (const [eco, n] of namesOf(k).own) if (answers.get(`${eco}:${n}`) === null) return log(`I1/I2': rule ${k} in force (${ruleState(k)}), but ${eco}:${n} is not withheld for the server's own requests`);
        if (other) for (const [eco, n] of namesOf(k).cross) if (withPrivateContext(other, () => guardRefusalReason(eco, n)) === null) return log(`I1/I2': rule ${k} in force (${ruleState(k)}), but ${eco}:${n} is not withheld for the second project`);
      }
      // Rule 3 with a second reason (M08): the server maps @zqr AND takes PyPI zqr from git; the second project installs PyPI zqr.
      if (other && inForce.get("root") && w.start.includes("root") && withPrivateContext(other, () => guardRefusalReason("PyPI", "zqr")) === null) return log("I1 (rule 3): the server's @zqr scope is in force, but PyPI zqr is not withheld for the second project");
      // The documented limit, pinned: the call right after the file is created (and nothing else changed) does not read it.
      if (unwatchedPending) {
        stats.unwatchedChecks++;
        // The name may be withheld for another documented reason at that call (a sub-project the server found and never
        // read, away now, withholds its whole ecosystem: seed 17151 of the long run): the pin is about THIS file, so it
        // reads the reason, which names the file a scope rule was read from.
        const why = answers.get("npm:@zqx/vault");
        if (typeof why === "string" && why.replace(/\\/g, "/").includes("/docs/")) return log("the documented limit: a settings file created below a folder that holds no project was read on the next call");
      }
      // I7: with no rule's file missing (nothing held), a name no rule in force covers is public.
      const heldEpisode = KINDS.some((k) => everInForce.has(k) && k !== "unwatched" && ruleState(k) === "missing" && inForce.get(k)) || [...seenPresent].some((k) => !fs.existsSync(ruleFile(w, k).file));
      if (!heldEpisode) {
        stats.i7Checks++;
        for (const [eco, n] of ASKED) {
          if (required(eco, n) || unreadAway(eco)) continue;
          if (unwatchedEver && namesOf("unwatched").own.some(([e, m]) => e === eco && m === n)) continue;
          if ([...cappedUnsure].some((k) => namesOf(k).own.some(([e, m]) => e === eco && m === n))) continue;
          if (KINDS.some((k) => everInForce.has(k) && REMEMBERED[k]?.join(":") === `${eco}:${n}`)) continue;
          const why = answers.get(`${eco}:${n}`) ?? null;
          if (why !== null) return log(`I7: no rule in force covers ${eco}:${n} and nothing is missing, but it is withheld: ${why.slice(0, 200)}`);
        }
      }
      // I4: the world as at the start (nothing held): the start's answers.
      const withheld = [...answers].map(([key, why]) => `${key}=${why === null ? "public" : "withheld"}`).join(" ");
      if (startAnswers === null) startAnswers = withheld;
      else if (!heldEpisode && !unwatchedEver && cappedUnsure.size === 0 && !faults.on && !unreadAway("npm") && !unreadAway("PyPI") && timed(stats, "snapshot", () => snapshot(dir)) === startSnapshot && !KINDS.some((k) => REMEMBERED[k] && everInForce.has(k) && !w.start.includes(k))) {
        stats.i4Checks++;
        if (withheld !== startAnswers) return log(`I4: the world is as at the start, but what is withheld differs:\n    start ${startAnswers}\n    now   ${withheld}`);
      }
      // I1/I2' on a real request path, every third call: dependency_check sends nothing naming a withheld name.
      if (stats.calls % 3 === 0) {
        stats.requestChecks++;
        const before = sent.length;
        const items = ASKED.filter(([eco]) => eco !== "crates.io").map(([ecosystem, name]) => ({ ecosystem, package: name, to: "1.0.0" }));
        await timed(stats, "request", () => dispatchTool("dependency_check", null, { items }));
        for (const s of sent.slice(before)) {
          for (const [eco, n] of ASKED) {
            if (!required(eco, n) || n === "left-pad") continue;
            const named = new RegExp(`(^|[^\\w@-])${n.replace(/[.*+?^${}()|[\]\\/@]/g, "\\$&")}($|[^\\w-])`).test(s);
            if (named) return log(`I1/I2' (request path): dependency_check sent ${eco}:${n}, which is withheld: ${s.slice(0, 160)}`);
          }
        }
      }
    }
    unwatchedPending = false;
    cappedPending = false;
    dirtySinceCall = false;
    if (other) {
      const sentBefore = sent.length;
      const t1 = performance.now();
      const scan = await other.scanVulnerabilities(w.other, { forceRefresh: true });
      stats.ms.scan = (stats.ms.scan ?? 0) + performance.now() - t1;
      if (scan.offline) return log(`I6: the second project's scan was refused whole`);
      for (const s of sent.slice(sentBefore)) {
        for (const name of ["zqr", "zqm", "zqp", "zqu", "zqy", "zql", "zqn", "zqw", "zqd", "zq-lockpriv", "zq-webpriv"]) {
          if (s.includes(name) && withPrivateContext(other, () => guardRefusalReason("PyPI", name)) !== null) return log(`I6: the second project's scan sent ${name}, which is withheld for it: ${s.slice(0, 160)}`);
        }
      }
    }
    return null;
  };

  try {
    const first = await call();
    if (first) return first;
    const length = 8 + Math.floor(r() * 18);
    let memberState: "in" | "away" | "file" = "in";
    let rootState: "in" | "empty" | "different" = "in";
    let svcState: "in" | "away" = "in";
    const parentThere = (k: Kind) => {
      const f = ruleFile(w, k).file;
      if (rootState !== "in" && f.startsWith(root) && k !== "diff") return false;
      if (k === "diff") return rootState === "different";
      if (k === "member" && memberState !== "in") return false;
      if ((k === "svcuv" || k === "venv") && (svcState !== "in" || !fs.existsSync(path.join(root, "svc")))) return false;
      if (k === "newMember" && !fs.existsSync(path.join(root, "packages", "zqnew"))) return false;
      if ((k === "newSub" || k === "newSubLock") && !fs.existsSync(path.join(root, "web"))) return false;
      if (k === "late" && !fs.existsSync(w.late)) return false;
      if (k === "unwatched" && !fs.existsSync(path.join(root, "docs"))) return false;
      return true;
    };
    for (let i = 0; i < length; i++) {
      const roll = r();
      let step: Step;
      if (roll < 0.28) step = { op: "call" };
      else if (roll < 0.48) step = { op: pick(["delete", "restore", "without", "edit"] as const), kind: pick(KINDS.filter((k) => k !== "unwatched" && (w.start.includes(k) || CREATED_KINDS.includes(k as (typeof CREATED_KINDS)[number])))) };
      else step = { op: pick(["memberAway", "memberBack", "memberToFile", "fileToMember", "emptyRoot", "differentRoot", "rootBack", "rootEntry", "memberEntry", "touchLock", "fault", "clear", "restoreAll", "addLate", "addMember", "addMemberLock", "addSub", "svcAway", "svcBack", "addVenv", "addUnwatched", "svcUnproject", "svcReproject"] as const) };
      if (step.kind && !parentThere(step.kind)) continue;
      if (step.kind === "twin" && !w.start.includes("twin")) continue;
      steps.push(step);
      if (step.op !== "call") dirtySinceCall = true;
      const k = step.kind;
      switch (step.op) {
        case "call": {
          const broken = await call();
          if (broken) return broken;
          break;
        }
        case "delete":
          if (k) removePath(ruleFile(w, k).file);
          break;
        case "restore":
          if (k) writeFile(ruleFile(w, k).file, ruleFile(w, k).with);
          break;
        case "without":
          if (k) writeFile(ruleFile(w, k).file, ruleFile(w, k).without);
          break;
        case "edit":
          if (k && fs.existsSync(ruleFile(w, k).file)) writeFile(ruleFile(w, k).file, `${fs.readFileSync(ruleFile(w, k).file, "utf8")}\n`);
          break;
        case "memberAway":
          if (memberState === "in" && rootState === "in" && fs.existsSync(w.member)) {
            fs.renameSync(w.member, path.join(w.away, "member"));
            touch(path.dirname(w.member));
            memberState = "away";
          }
          break;
        case "memberBack":
          if (memberState === "away" && rootState === "in") {
            fs.renameSync(path.join(w.away, "member"), w.member);
            touch(path.dirname(w.member));
            memberState = "in";
          }
          break;
        case "memberToFile":
          if (memberState === "in" && rootState === "in" && fs.existsSync(w.member)) {
            fs.renameSync(w.member, path.join(w.away, "member"));
            fs.writeFileSync(w.member, "not a folder");
            touch(path.dirname(w.member));
            memberState = "file";
          }
          break;
        case "fileToMember":
          if (memberState === "file" && rootState === "in") {
            fs.rmSync(w.member, { force: true });
            fs.renameSync(path.join(w.away, "member"), w.member);
            touch(path.dirname(w.member));
            memberState = "in";
          }
          break;
        case "emptyRoot":
        case "differentRoot":
          if (rootState === "in") {
            fs.renameSync(root, path.join(w.away, "root"));
            fs.mkdirSync(root);
            if (step.op === "differentRoot") {
              // Another project in its place: its own manifest, lockfile and private scope.
              writeFile(path.join(root, "package.json"), JSON.stringify({ name: "other-proj", version: "1.0.0", dependencies: { ms: "1.0.0" } }));
              writeFile(path.join(root, "package-lock.json"), lockOf("other-proj", [["ms", "registry.npmjs.org"]]));
              writeFile(ruleFile(w, "diff").file, ruleFile(w, "diff").with);
            }
            touch(root);
            touch(path.dirname(root));
            rootState = step.op === "emptyRoot" ? "empty" : "different";
          }
          break;
        case "rootBack":
          if (rootState !== "in") {
            fs.rmSync(root, { recursive: true, force: true });
            fs.renameSync(path.join(w.away, "root"), root);
            touch(path.dirname(root));
            rootState = "in";
          }
          break;
        case "rootEntry":
          if (fs.existsSync(root)) writeFile(path.join(root, `tmp-${i}.txt`), "x\n");
          break;
        case "memberEntry":
          if (memberState === "in" && rootState === "in" && fs.existsSync(w.member) && fs.statSync(w.member).isDirectory()) writeFile(path.join(w.member, `tmp-${i}.txt`), "x\n");
          break;
        case "touchLock": {
          const lock = path.join(root, "package-lock.json");
          if (fs.existsSync(lock)) writeFile(lock, `${fs.readFileSync(lock, "utf8")}\n`);
          break;
        }
        case "fault":
          if (!faults.on && live.initFailure() === null) {
            faults.on = true;
            noteListedUnread();
            live.readProject(root, realWalk);
            if (live.initFailure() === null) return log("harness: the injected fault did not leave the layer FAILED");
            failed = true;
          }
          break;
        case "clear":
          faults.on = false;
          break;
        case "addLate":
          if (rootState === "in" && fs.existsSync(w.late)) {
            const wasDirty = dirtySinceCall && steps.length > 1 && steps[steps.length - 2].op !== "call";
            const first = !cappedUnsure.has("late") && !fs.existsSync(ruleFile(w, "late").file);
            writeFile(ruleFile(w, "late").file, ruleFile(w, "late").with);
            if (w.capped) {
              cappedUnsure.add("late");
              cappedPending = first && !wasDirty && !failed && steps.length >= 2 && steps[steps.length - 2].op === "call";
            }
          }
          break;
        case "addMember":
        case "addMemberLock":
          if (rootState === "in" && !fs.existsSync(path.join(root, "packages", "zqnew"))) {
            writeFile(path.join(root, "packages", "zqnew", "package.json"), JSON.stringify({ name: "zqnew", version: "1.0.0" }));
            if (r() < 0.7) writeFile(ruleFile(w, "newMember").file, ruleFile(w, "newMember").with);
            if (w.capped) cappedUnsure.add("newMember");
            // As `npm install` would: the root lockfile rewritten (the new member linked).
            if (step.op === "addMemberLock" && fs.existsSync(path.join(root, "package-lock.json"))) writeFile(path.join(root, "package-lock.json"), `${fs.readFileSync(path.join(root, "package-lock.json"), "utf8")}\n`);
          }
          break;
        case "addSub":
          if (rootState === "in" && !fs.existsSync(path.join(root, "web"))) {
            writeFile(path.join(root, "web", "package.json"), JSON.stringify({ name: "web", version: "1.0.0", dependencies: { ms: "1.0.0", "zq-webpriv": "1.0.0" } }));
            writeFile(ruleFile(w, "newSubLock").file, ruleFile(w, "newSubLock").with);
            writeFile(ruleFile(w, "newSub").file, ruleFile(w, "newSub").with);
          }
          break;
        case "svcAway":
          if (rootState === "in" && svcState === "in" && fs.existsSync(path.join(root, "svc"))) {
            fs.renameSync(path.join(root, "svc"), path.join(w.away, "svc"));
            touch(root);
            svcState = "away";
          }
          break;
        case "svcBack":
          if (rootState === "in" && svcState === "away") {
            fs.renameSync(path.join(w.away, "svc"), path.join(root, "svc"));
            touch(root);
            svcState = "in";
          }
          break;
        case "addVenv":
          if (rootState === "in" && svcState === "in" && fs.existsSync(path.join(root, "svc")) && !fs.existsSync(path.join(root, "svc", ".venv"))) {
            writeFile(path.join(root, "svc", ".venv", "pyvenv.cfg"), "home = /usr/bin\n");
            writeFile(ruleFile(w, "venv").file, ruleFile(w, "venv").with);
          }
          break;
        case "addUnwatched":
          if (rootState === "in" && !fs.existsSync(ruleFile(w, "unwatched").file)) {
            const wasDirty = dirtySinceCall && steps.length > 1 && steps[steps.length - 2].op !== "call";
            const before = unwatchedEver;
            writeFile(ruleFile(w, "unwatched").file, ruleFile(w, "unwatched").with);
            unwatchedEver = true;
            // Asserted at the next call only the first time, and only if nothing else changed since the last call (else a
            // walk may find it; and once a walk has reported its folder, the folder is watched for good). Not while the
            // layer could not be read: a retry walks the whole project on every call, so it reads the file (more than
            // the documented limit, the safe side; seeds 17151 and 27317 of the long run, 2026-12-21).
            unwatchedPending = !before && !wasDirty && !failed && steps.length >= 2 && steps[steps.length - 2].op === "call";
          }
          break;
        case "svcUnproject":
          // svc stops being a project (its requirements removed): its settings stay where a walk once found them (M01).
          if (rootState === "in" && svcState === "in" && fs.existsSync(path.join(root, "svc", "requirements.txt"))) {
            removePath(path.join(root, "svc", "requirements.txt"));
            stats.unprojected++;
          }
          break;
        case "svcReproject":
          if (rootState === "in" && svcState === "in" && fs.existsSync(path.join(root, "svc")) && !fs.existsSync(path.join(root, "svc", "requirements.txt"))) writeFile(path.join(root, "svc", "requirements.txt"), "requests==2.32.3\n");
          break;
        case "restoreAll":
          faults.on = false;
          fs.rmSync(dir, { recursive: true, force: true });
          build(w);
          touch(path.dirname(root));
          memberState = "in";
          rootState = "in";
          svcState = "in";
          break;
      }
      if (step.op !== "addUnwatched" && step.op !== "call") unwatchedPending = false;
      if (step.op !== "addLate" && step.op !== "call") cappedPending = false;
      // Any write of those files (restore, strip, edit) in a capped world: read at the next walk, as added.
      if (w.capped && (k === "late" || k === "newMember")) cappedUnsure.add(k);
    }
    // Every sequence ends with the world as at the start and two calls (I4, I7).
    faults.on = false;
    fs.rmSync(dir, { recursive: true, force: true });
    build(w);
    touch(path.dirname(root));
    touch(root);
    const settled = await call();
    if (settled) return settled;
    return await call();
  } finally {
    faults.on = false;
    WATCH_BOUND.folders = bound;
    SETTINGS_FOLDERS.bound = settingsBound;
    live.dispose();
    other?.dispose();
    stats.sequences++;
    if (start.length === 0) stats.ruleless++;
  }
}

let sent: string[] = [];
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const savedEnv = new Map<string, string | undefined>();

beforeAll(() => {
  for (const k of ["HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME", "XDG_CONFIG_DIRS", "ProgramData", "CARGO_HOME", "FOURDA_MCP_HOME", "GOENV", "UV_NO_CONFIG"]) savedEnv.set(k, process.env[k]);
  for (const k of Object.keys(process.env)) {
    if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|fourda_offline|goproxy|goprivate|virtual_env|https?_proxy)/i.test(k)) {
      savedEnv.set(k, process.env[k]);
      delete process.env[k];
    }
  }
  process.env.GOENV = "off";
  process.env.UV_NO_CONFIG = "1";
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      const body = typeof init?.body === "string" ? init.body : "";
      sent.push(`${decodeURIComponent(url)} ${body}`);
      const u = new URL(url);
      if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") return json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) });
      if (u.hostname === "api.osv.dev") return json({ vulns: [] });
      return json({ error: "Not found" }, 404);
    }),
  );
  fs.mkdirSync(BASE, { recursive: true });
});

afterAll(() => {
  vi.unstubAllGlobals();
  clearLiveIntelligence();
  resetPrivateGuard();
  for (const [k, v] of savedEnv) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    fs.rmSync(BASE, { recursive: true, force: true });
  } catch {
    // left for the sweep
  }
});

describe("the privacy oracle: random sequences of file-system states, the guard asked at every call", () => {
  it(`${ONLY_SEED === null ? SEQUENCES : 1} sequences of 8 to 25 steps: every invariant holds at every call`, async () => {
    const stats: Stats = { sequences: 0, calls: 0, zeroGroupRewalks: 0, failedRetries: 0, heldOfHeld: 0, i4Checks: 0, i7Checks: 0, createdReads: 0, unwatchedChecks: 0, requestChecks: 0, ruleless: 0, cappedWorlds: 0, closedWorlds: 0, cappedPins: 0, unprojected: 0, ms: {} };
    const began = performance.now();
    const broken: string[] = [];
    const seeds = ONLY_SEED === null ? Array.from({ length: SEQUENCES }, (_, i) => FIRST_SEED + i) : [ONLY_SEED];
    for (const seed of seeds) {
      sent = [];
      const why = await runSequence(seed, stats);
      if (why) broken.push(why);
      try {
        fs.rmSync(path.join(BASE, `s${seed}`), { recursive: true, force: true });
      } catch {
        // left for the sweep
      }
      if (broken.length >= Number(process.env.ORACLE_MAX_BROKEN ?? 5)) break;
    }
    for (const k of Object.keys(stats.ms)) stats.ms[k] = Math.round(stats.ms[k]);
    if (process.env.ORACLE_STATS) fs.writeFileSync(process.env.ORACLE_STATS, `${JSON.stringify({ ...stats, broken: broken.length, totalMs: Math.round(performance.now() - began), heapMB: Math.round(process.memoryUsage().heapUsed / 1e6) }, null, 1)}\n${broken.join("\n\n")}\n`);
    expect(broken, broken.join("\n\n")).toEqual([]);
    // The oracle reached the states it is for.
    if (ONLY_SEED === null && SEQUENCES >= 200) {
      expect(stats.zeroGroupRewalks).toBeGreaterThan(0);
      expect(stats.failedRetries).toBeGreaterThan(0);
      expect(stats.heldOfHeld).toBeGreaterThan(0);
      expect(stats.i4Checks).toBeGreaterThan(0);
      expect(stats.i7Checks).toBeGreaterThan(0);
      expect(stats.createdReads).toBeGreaterThan(0);
      expect(stats.unwatchedChecks).toBeGreaterThan(0);
      expect(stats.requestChecks).toBeGreaterThan(0);
    }
    // A long run (ORACLE_SEQUENCES) gets a second a sequence; the committed run, ten minutes.
  }, Math.max(600_000, SEQUENCES * 1000));
});
