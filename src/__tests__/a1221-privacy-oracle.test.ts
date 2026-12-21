// SPDX-License-Identifier: Apache-2.0
/**
 * Review 15 / privacy round 8: a random state-machine oracle for what the request guard withholds while a project's
 * files come and go. Three review rounds in a row each found one more sequence of file-system states a fix did not
 * cover; this test stops enumerating them by hand.
 *
 * A world is a real temporary folder: a root of one layout (no group at all, an unlocked manifest, a locked npm
 * project, an npm workspace of two members, a Python sub-project), up to four private rules drawn from eight places,
 * and optionally a second project asked about through its own layer (project_path). Steps change files and folders
 * (delete, restore, restore without the rule, edit, a member folder away and back or replaced by a file, the root
 * replaced by an empty folder, unrelated entries, a touched lockfile), inject and clear a fault (the server's layer
 * FAILED), and make calls. Every change moves the changed folder's time to a fixed point, never the clock, so the
 * stat-only checks see it on any machine.
 *
 * The model is written from the rules, not the code: a rule is in force from the first call that reads it in its file
 * until a call reads its file present without it; while its file is missing it stays in force. At every call:
 *   I1/I2 every name of a rule in force is withheld (for the server's own requests, and for the second project's when
 *         the rule names a package);
 *   I3    while the server's layer is FAILED every name is withheld;
 *   I4    once the world is exactly as at the start (and not FAILED), the withheld set equals the start's;
 *   I5    in a world with no private rule at all, no name is withheld unless FAILED;
 *   I6    the second project's scan is never refused whole and sends no name withheld for it.
 * A failing sequence is reported with its seed and steps, replayable with ORACLE_SEED. ORACLE_SEQUENCES sets the count.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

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
const RULE_KINDS = ["root", "member", "parent", "user", "yarn", "pip", "cargo", "lock"] as const;
type RuleKind = (typeof RULE_KINDS)[number];
const SCOPES: Partial<Record<RuleKind, string>> = { root: "zqr", member: "zqm", parent: "zqp", user: "zqu", yarn: "zqy" };
const npmrc = (scope: string) => `@${scope}:registry=https://npm.zqcorp.dev/\n`;
const lockOf = (privateHost: boolean) =>
  JSON.stringify({
    name: "proj",
    version: "1.0.0",
    lockfileVersion: 3,
    requires: true,
    packages: {
      "": { name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-lockpriv": "1.0.0" } },
      "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: `sha512-${"A".repeat(86)}==` },
      "node_modules/zq-lockpriv": { version: "1.0.0", resolved: `https://${privateHost ? "npm.zqcorp.dev" : "registry.npmjs.org"}/zq-lockpriv/-/zq-lockpriv-1.0.0.tgz`, integrity: `sha512-${"B".repeat(86)}==` },
    },
  });

interface World {
  seed: number;
  layout: Layout;
  rules: RuleKind[];
  second: boolean;
  dir: string;
  root: string;
  member: string;
  away: string;
  home: string;
  other: string;
}

/** Where each rule lives, its text with the rule, and an ordinary text in its place. */
function ruleFile(w: World, kind: RuleKind): { file: string; with: string; without: string } {
  const pip = process.platform === "win32" ? path.join(w.home, "AppData", "Roaming", "pip", "pip.ini") : path.join(w.home, ".config", "pip", "pip.conf");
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
      return { file: pip, with: "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n", without: "[global]\ntimeout = 60\n" };
    case "cargo":
      return { file: path.join(w.root, ".cargo", "config.toml"), with: '[source.crates-io]\nreplace-with = "corp"\n\n[source.corp]\nregistry = "sparse+https://cargo.zqcorp.dev/index/"\n', without: "[net]\nretry = 2\n" };
    case "lock":
      return { file: path.join(w.root, "package-lock.json"), with: lockOf(true), without: lockOf(false) };
  }
}

/** The names a rule makes private, by context: the server's own requests, and another project's. */
function namesOf(kind: RuleKind): { own: Array<[string, string]>; cross: Array<[string, string]> } {
  const scope = SCOPES[kind];
  if (scope) {
    const names: Array<[string, string]> = [
      ["npm", `@${scope}/vault`],
      ["npm", scope],
    ];
    return { own: names, cross: names };
  }
  if (kind === "lock") return { own: [["npm", "zq-lockpriv"]], cross: [["npm", "zq-lockpriv"]] };
  // A registry-wide setting is the server's project's own business (never applied to another project).
  if (kind === "pip") return { own: [["PyPI", "zqpyname"]], cross: [] };
  return { own: [["crates.io", "zqcrate"]], cross: [] };
}

const ASKED: Array<[string, string]> = [
  ...RULE_KINDS.flatMap((k) => namesOf(k).own),
  ["npm", "left-pad"],
  ["PyPI", "zqplainpy"],
  ["crates.io", "serde"],
];

let ticks = 0;
/** A folder's (or file's) times moved to a fixed point past any earlier one: never the clock. */
function touch(p: string): void {
  if (!fs.existsSync(p)) return;
  const at = new Date(4_102_444_800_000 + ++ticks * 1000);
  fs.utimesSync(p, at, at);
}
function writeFile(file: string, text: string): void {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  touch(file);
  touch(path.dirname(file));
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
  const memberPkg = JSON.stringify({ name: "a", version: "1.0.0" });
  switch (w.layout) {
    case "none":
      writeFile(path.join(w.root, "README.md"), "zq\n");
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "unlocked":
      writeFile(path.join(w.root, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "^2.1.3" } }));
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "locked":
      writeFile(path.join(w.root, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-lockpriv": "1.0.0" } }));
      writeFile(path.join(w.root, "package-lock.json"), lockOf(false));
      fs.mkdirSync(w.member, { recursive: true });
      break;
    case "workspace":
      writeFile(path.join(w.root, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: { ms: "2.1.3", "zq-lockpriv": "1.0.0" } }));
      writeFile(path.join(w.root, "package-lock.json"), lockOf(false));
      writeFile(path.join(w.member, "package.json"), memberPkg);
      writeFile(path.join(w.root, "packages", "b", "package.json"), JSON.stringify({ name: "b", version: "1.0.0" }));
      break;
    case "python":
      writeFile(path.join(w.root, "svc", "requirements.txt"), "requests==2.32.3\n");
      fs.mkdirSync(w.member, { recursive: true });
      break;
  }
  for (const kind of w.rules) {
    const r = ruleFile(w, kind);
    writeFile(r.file, r.with);
  }
  if (w.second) writeFile(path.join(w.other, "requirements.txt"), `requests==2.32.3\n${w.rules.includes("root") ? "zqr==1.0.0\n" : ""}`);
}

/** Every file and folder of the world, as text: two equal snapshots are the same world. */
function snapshot(dir: string): string {
  const out: string[] = [];
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) {
        if (e.name === "4da-mcp") continue;
        out.push(`${path.relative(dir, p)}/`);
        walk(p);
      } else out.push(`${path.relative(dir, p)}=${fs.readFileSync(p, "utf8")}`);
    }
  };
  walk(dir);
  return out.join("\n");
}

type Step =
  | { op: "delete" | "restore" | "without" | "edit"; kind: RuleKind }
  | { op: "memberAway" | "memberBack" | "memberToFile" | "fileToMember" | "emptyRoot" | "rootBack" | "rootEntry" | "memberEntry" | "touchLock" | "fault" | "clear" | "call" | "restoreAll" };

interface Stats {
  sequences: number;
  calls: number;
  zeroGroupRewalks: number;
  failedRetries: number;
  heldOfHeld: number;
  i4Checks: number;
  ruleless: number;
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
  const kinds = RULE_KINDS.filter((k) => k !== "lock" || layout === "locked" || layout === "workspace");
  const count = Math.floor(r() * 5);
  const rules: RuleKind[] = [];
  while (rules.length < count) {
    const k = pick(kinds);
    if (!rules.includes(k)) rules.push(k);
  }
  const root = path.join(dir, "parent", "proj");
  const w: World = { seed, layout, rules, second: r() < 0.5, dir, root, member: path.join(root, layout === "workspace" ? path.join("packages", "a") : "sub"), away: path.join(dir, "away"), home: path.join(dir, "home"), other: path.join(dir, "other") };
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
  const start = snapshot(dir);
  const steps: Step[] = [];
  const log = (s: string) => `seed ${seed} (layout ${layout}, rules ${rules.join(",") || "none"}, second ${w.second}): ${s}\n  steps: ${steps.map((s2) => ("kind" in s2 ? `${s2.op}(${s2.kind})` : s2.op)).join(" ")}`;

  resetPrivateGuard();
  clearLiveIntelligence();
  faults.on = false;
  let walks = 0;
  const realWalk: ProjectWalk = () => {
    walks++;
    const { entries, discovery } = scanProjectTree(root);
    return { groups: treeResolutionGroups(entries), discovery };
  };
  const live = timed(stats, "layers", () => new LiveIntelligence(null));
  setLiveIntelligence(live);
  timed(stats, "layers", () => live.readProject(root, realWalk));
  const other = w.second ? timed(stats, "layers", () => new LiveIntelligence(null)) : null;
  if (other)
    timed(stats, "layers", () =>
      other.readProject(w.other, () => {
        const { entries, discovery } = scanProjectTree(w.other);
        return { groups: treeResolutionGroups(entries), discovery };
      }),
    );

  // The model.
  const inForce = new Map<RuleKind, boolean>(rules.map((k) => [k, true]));
  let failed = false;
  let startWithheld: string | null = null;
  const ruleState = (k: RuleKind): "with" | "without" | "missing" => {
    const f = ruleFile(w, k);
    let text: string;
    try {
      text = fs.readFileSync(f.file, "utf8");
    } catch {
      return "missing";
    }
    return text.includes("zqcorp") ? "with" : "without";
  };
  const projectThere = () => layout !== "none" && fs.existsSync(path.join(root, layout === "python" ? "svc" : "package.json"));
  const internals = live as unknown as { groupResults: unknown[]; privateRules: { held: Array<{ rules: { held: unknown[] } }> } };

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
    // The model reads the world as a full call does, when the layer reads it: a FAILED layer read nothing (a rule written
    // while it was FAILED and deleted before it recovered was never read; seed 2651 on Linux before this was so).
    if (!failed) {
      for (const k of rules) {
        const s = ruleState(k);
        if (s === "with") inForce.set(k, true);
        else if (s === "without") inForce.set(k, false);
      }
    }
    const answers = timed(stats, "ask", () => new Map(ASKED.map(([eco, n]) => [`${eco}:${n}`, guardRefusalReason(eco, n)])));
    if (failed) {
      for (const [key, why] of answers) if (why === null) return log(`I3: FAILED, but ${key} is not withheld`);
    }
    for (const k of rules) {
      if (!inForce.get(k)) continue;
      for (const [eco, n] of namesOf(k).own) if (answers.get(`${eco}:${n}`) === null) return log(`I1/I2: rule ${k} in force (${ruleState(k)}), but ${eco}:${n} is not withheld for the server's own requests`);
      if (other) for (const [eco, n] of namesOf(k).cross) if (withPrivateContext(other, () => guardRefusalReason(eco, n)) === null) return log(`I1/I2: rule ${k} in force (${ruleState(k)}), but ${eco}:${n} is not withheld for the second project`);
    }
    if (rules.length === 0 && !failed) {
      for (const [key, why] of answers) if (why !== null) return log(`I5: no rule in the world, but ${key} is withheld: ${why}`);
    }
    const withheld = [...answers].map(([key, why]) => `${key}=${why === null ? "public" : "withheld"}`).join(" ");
    if (startWithheld === null) startWithheld = withheld;
    else if (!failed && !faults.on && timed(stats, "snapshot", () => snapshot(dir)) === start) {
      stats.i4Checks++;
      if (withheld !== startWithheld) return log(`I4: the world is as at the start, but what is withheld differs:\n    start ${startWithheld}\n    now   ${withheld}`);
    }
    if (other) {
      const sentBefore = sent.length;
      const t1 = performance.now();
      const scan = await other.scanVulnerabilities(w.other, { forceRefresh: true });
      stats.ms.scan = (stats.ms.scan ?? 0) + performance.now() - t1;
      if (scan.offline) return log(`I6: the second project's scan was refused whole`);
      for (const s of sent.slice(sentBefore)) {
        for (const name of ["zqr", "zqm", "zqp", "zqu", "zqy", "zq-lockpriv"]) {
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
    let rootState: "in" | "empty" = "in";
    for (let i = 0; i < length; i++) {
      const roll = r();
      let step: Step;
      if (roll < 0.3) step = { op: "call" };
      else if (roll < 0.5 && rules.length > 0) step = { op: pick(["delete", "restore", "without", "edit"] as const), kind: pick(rules) };
      else step = { op: pick(["memberAway", "memberBack", "memberToFile", "fileToMember", "emptyRoot", "rootBack", "rootEntry", "memberEntry", "touchLock", "fault", "clear", "restoreAll"] as const) };
      // A rule's file is changed only where its folder is in place (a member away or a file, the root an empty folder).
      if ("kind" in step && ((step.kind === "member" && (memberState !== "in" || rootState !== "in")) || (["root", "yarn", "cargo", "lock"].includes(step.kind) && rootState !== "in"))) continue;
      steps.push(step);
      switch (step.op) {
        case "call": {
          const broken = await call();
          if (broken) return broken;
          break;
        }
        case "delete":
          removePath(ruleFile(w, step.kind).file);
          break;
        case "restore":
          writeFile(ruleFile(w, step.kind).file, ruleFile(w, step.kind).with);
          break;
        case "without":
          writeFile(ruleFile(w, step.kind).file, ruleFile(w, step.kind).without);
          break;
        case "edit": {
          const f = ruleFile(w, step.kind);
          if (fs.existsSync(f.file)) writeFile(f.file, step.kind === "lock" ? `${fs.readFileSync(f.file, "utf8")}\n` : `${fs.readFileSync(f.file, "utf8")}\n`);
          break;
        }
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
          if (rootState === "in") {
            fs.renameSync(root, path.join(w.away, "root"));
            fs.mkdirSync(root);
            touch(root);
            touch(path.dirname(root));
            rootState = "empty";
          }
          break;
        case "rootBack":
          if (rootState === "empty") {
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
            live.readProject(root, realWalk);
            if (live.initFailure() === null) return log("harness: the injected fault did not leave the layer FAILED");
            failed = true;
          }
          break;
        case "clear":
          faults.on = false;
          break;
        case "restoreAll": {
          faults.on = false;
          if (rootState === "empty") {
            fs.rmSync(root, { recursive: true, force: true });
            fs.renameSync(path.join(w.away, "root"), root);
            touch(path.dirname(root));
            rootState = "in";
          }
          if (memberState === "file") fs.rmSync(w.member, { force: true });
          if (memberState !== "in") {
            fs.renameSync(path.join(w.away, "member"), w.member);
            touch(path.dirname(w.member));
            memberState = "in";
          }
          // Back exactly as at the start: the rules' files, the lockfile, no unrelated entries.
          fs.rmSync(dir, { recursive: true, force: true });
          build(w);
          touch(path.dirname(root));
          break;
        }
      }
    }
    // Every sequence ends with the world as at the start and a call (I4).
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
    live.dispose();
    other?.dispose();
    stats.sequences++;
    if (rules.length === 0) stats.ruleless++;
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
    const stats: Stats = { sequences: 0, calls: 0, zeroGroupRewalks: 0, failedRetries: 0, heldOfHeld: 0, i4Checks: 0, ruleless: 0, ms: {} };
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
    if (process.env.ORACLE_STATS) fs.writeFileSync(process.env.ORACLE_STATS, `${JSON.stringify({ ...stats, broken: broken.length, totalMs: Math.round(performance.now() - began) }, null, 1)}\n${broken.join("\n\n")}\n`);
    expect(broken, broken.join("\n\n")).toEqual([]);
    // The oracle reached the states it is for.
    if (ONLY_SEED === null && SEQUENCES >= 200) {
      expect(stats.zeroGroupRewalks).toBeGreaterThan(0);
      expect(stats.failedRetries).toBeGreaterThan(0);
      expect(stats.heldOfHeld).toBeGreaterThan(0);
      expect(stats.i4Checks).toBeGreaterThan(0);
    }
    // A long run (ORACLE_SEQUENCES) gets a second a sequence; the committed run, ten minutes.
  }, Math.max(600_000, SEQUENCES * 1000));
});
