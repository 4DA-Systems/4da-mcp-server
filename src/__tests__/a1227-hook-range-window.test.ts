// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, F3, F5 and F7: which ledger line releases which reading, and for how long.
 *
 * F3: the hour a range's answer counts for (round 2026-12-22, H1) dropped the holds with the passes, so an `avoid` or
 * `wait` for a range held for an hour and then an older line of another kind (a proceed for the release the range's
 * ceiling names, a private record) let the call through. Published 6.7.2 held it for 24 hours.
 * F5: a proceed for V cleared `<=V`, while npm and pnpm install the release the latest tag names when it fits the range.
 * F7: a proceed for an exact PyPI release counted for 24 hours, while a file can be added to that release at any time.
 *
 * The table gives every ordered pair of answers, and every triple with one pass and one hold standing for both, at 30, 90 and 600 minutes, to the hook and to a rule written
 * here from the README's words, not from the hook's code.
 */

import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE } from "../check-ledger.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const NOW = Date.parse("2026-12-27T12:00:00Z");
// Made at once: the tables below name paths under them. The project is not in the data folder, whose files the hook guards.
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-range-window-"));
const home = join(root, "data");
const project = join(root, "project");
for (const dir of [home, project]) mkdirSync(dir);
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** One ledger line: `on` the range asked for ("range"), the one release its ceiling or bare form names ("release"), or a listed private record. */
interface Line {
  on: "range" | "release" | "private";
  verdict: string;
  age: number;
}
interface Shape {
  label: string;
  ecosystem: string;
  name: string;
  /** The range as the ledger records it, and the release beside it. */
  requested: string;
  release: string;
  releaseRequested?: string;
  command: string;
  manifest: [string, string];
  /** Whether an avoid or wait for `release` holds the range ("ceiling": when no pass for the range counts; "bare": the newest decides). */
  releaseHolds: "ceiling" | "bare" | "no";
}
const SHAPES: Shape[] = [
  { label: "npm <=1.3.0", ecosystem: "npm", name: "left-pad", requested: "<=1.3.0", release: "1.3.0", command: 'npm install "left-pad@<=1.3.0"', manifest: ["package.json", '{"dependencies":{"left-pad":"<=1.3.0"}}'], releaseHolds: "ceiling" },
  { label: "npm ^1", ecosystem: "npm", name: "left-pad", requested: "^1", release: "1.3.0", command: "npm install left-pad@^1", manifest: ["package.json", '{"dependencies":{"left-pad":"^1"}}'], releaseHolds: "no" },
  { label: "npm latest", ecosystem: "npm", name: "left-pad", requested: "latest", release: "1.2.0", command: "npm install left-pad", manifest: ["package.json", '{"dependencies":{"left-pad":"latest"}}'], releaseHolds: "no" },
  { label: "PyPI <=2.32.0", ecosystem: "PyPI", name: "requests", requested: "<=2.32.0", release: "2.32.0", command: 'pip install "requests<=2.32.0"', manifest: ["requirements.txt", "requests<=2.32.0\n"], releaseHolds: "ceiling" },
  { label: "crates.io bare 1.3.0", ecosystem: "crates.io", name: "serde", requested: "1.3.0", release: "1.3.0", releaseRequested: "=1.3.0", command: "cargo add serde@1.3.0", manifest: ["Cargo.toml", '[dependencies]\nserde = "1.3.0"\n'], releaseHolds: "bare" },
];
const AGES = [30, 90, 600];

const ledgerLine = (s: Shape, l: Line): string => {
  const base = { sv: "6.7.3", t: new Date(NOW - l.age * 60_000).toISOString(), tool: "dependency_check", ecosystem: s.ecosystem, package: s.name };
  if (l.on === "private") return JSON.stringify({ ...base, version: "9.9.9", verdict: "unknown", not_checked: "private", private_rule: "listed" });
  // An unknown answer for a range records the range itself as its version, with no pick (src/check-ledger.ts).
  if (l.on === "range") return JSON.stringify(l.verdict === "unknown" ? { ...base, version: s.requested, verdict: l.verdict } : { ...base, version: "1.1.0", requested: s.requested, verdict: l.verdict });
  return JSON.stringify({ ...base, version: s.release, ...(s.releaseRequested ? { requested: s.releaseRequested } : {}), verdict: l.verdict });
};
const judged = (payload: Record<string, unknown>, lines: string[]): { decision: "allow" | "deny"; text: string } => {
  writeFileSync(join(home, LEDGER_FILE), lines.join("\n") + "\n");
  const out = respond({ hook_event_name: "PreToolUse", cwd: project, ...payload }, { FOURDA_MCP_HOME: home }, NOW, 60_000);
  return { decision: out === "" ? "allow" : "deny", text: out };
};
const command = (c: string) => ({ tool_name: "Bash", tool_input: { command: c } });
const write = ([file, content]: [string, string]) => ({ tool_name: "Write", tool_input: { file_path: join(project, file), content } });

const HOLD = new Set(["avoid", "wait"]);
const PASS = new Set(["proceed", "review"]);
/** The README's rule: what the lines (newest first) say of the range. */
function expected(s: Shape, lines: Line[]): "allow" | "deny" {
  const newest = (f: (l: Line) => boolean) => lines.filter(f).sort((a, b) => a.age - b.age)[0];
  const decides = newest((l) => (HOLD.has(l.verdict) || PASS.has(l.verdict)) && (l.on === "range" || (s.releaseHolds === "bare" && l.on === "release" && HOLD.has(l.verdict))));
  if (decides && HOLD.has(decides.verdict)) return "deny";
  if (decides && decides.age <= 60) return "allow";
  // No pass that counts: a hold on the ceiling's release that is no older than the expired pass.
  const ceiling = s.releaseHolds === "ceiling" ? newest((l) => l.on === "release" && l.verdict !== "unknown" && (!decides || l.age < decides.age)) : undefined;
  if (ceiling && HOLD.has(ceiling.verdict)) return "deny";
  // A private record releases only when it is newer than the range's last answer, expired or not.
  const mine = newest((l) => l.on === "private");
  const answered = newest((l) => l.on === "range");
  return mine && (!answered || mine.age < answered.age) ? "allow" : "deny";
}

const KINDS: Array<Omit<Line, "age">> = [
  ...["proceed", "review", "avoid", "wait", "unknown"].flatMap((verdict) => [
    { on: "range" as const, verdict },
    { on: "release" as const, verdict },
  ]),
  { on: "private", verdict: "" },
];
/** The kinds of the triples: one pass and one hold stand for both (the singles and pairs give all of them). */
const THREE = KINDS.filter((k) => k.verdict !== "review" && k.verdict !== "wait");
/** Every pair and triple of kinds at distinct ages, and each kind alone at each age. */
const TABLE: Line[][] = [
  ...KINDS.flatMap((k) => AGES.map((age) => [{ ...k, age }])),
  ...KINDS.flatMap((a) => KINDS.flatMap((b) => [[30, 90], [30, 600], [90, 600]].map(([x, y]) => [{ ...a, age: x }, { ...b, age: y }]))),
  ...THREE.flatMap((a) => THREE.flatMap((b) => THREE.map((c) => [{ ...a, age: 30 }, { ...b, age: 90 }, { ...c, age: 600 }]))),
];
const words = (lines: Line[]) => lines.map((l) => `${l.on} ${l.verdict} @${l.age}`).join(", ");

describe.each(SHAPES)("F3, F5: $label, every pair and triple of answers at 30, 90 and 600 minutes", (s) => {
  // A command costs a search of PATH for its manager's program: the singles and the pairs next to the hour there.
  it("is decided as the README says, in a command: singles, and pairs at 30 and 90 minutes", { timeout: 120_000 }, () => {
    const wrong: string[] = [];
    for (const lines of TABLE.filter((x) => x.length === 1 || (x.length === 2 && x[1].age === 90))) {
      // The file's order is the order of the answers: oldest first.
      const got = judged(command(s.command), [...lines].reverse().map((l) => ledgerLine(s, l))).decision;
      if (got !== expected(s, lines)) wrong.push(`${words(lines)}: ${got}`);
    }
    expect(wrong).toEqual([]);
  });
  it("and in a manifest: singles, pairs and triples", { timeout: 120_000 }, () => {
    const wrong: string[] = [];
    for (const lines of TABLE) {
      const got = judged(write(s.manifest), [...lines].reverse().map((l) => ledgerLine(s, l))).decision;
      if (got !== expected(s, lines)) wrong.push(`${words(lines)}: ${got}`);
    }
    expect(wrong).toEqual([]);
  });
  it("no older line, and no wait, turns a held range into an allowed one", { timeout: 60_000 }, () => {
    const wrong: string[] = [];
    for (const k of KINDS.filter((x) => HOLD.has(x.verdict) && x.on === "range")) {
      for (const older of KINDS) {
        for (const age of [30, 61, 90, 600, 1439]) {
          const lines = [{ ...k, age }, { ...older, age: 1439.5 }];
          if (judged(write(s.manifest), [...lines].reverse().map((l) => ledgerLine(s, l))).decision !== "deny") wrong.push(words(lines));
        }
      }
    }
    expect(wrong).toEqual([]);
  });
});

describe("the denials", () => {
  const npm = SHAPES[0];
  it("an expired pass: check it again, and no claim that nothing was recorded", () => {
    const r = judged(command(npm.command), [ledgerLine(npm, { on: "release", verdict: "proceed", age: 200 }), ledgerLine(npm, { on: "range", verdict: "proceed", age: 90 })]);
    expect(r.decision).toBe("deny");
    expect(r.text).toContain("the verdict for this range is older than 1 hour");
    expect(r.text).toContain("check it again");
    expect(r.text).not.toContain("no dependency_check verdict in the last 24 hours");
  });
  it("an expired pass beside an avoid for the ceiling's release: the newer of the two says what to do", () => {
    const old = judged(command(npm.command), [ledgerLine(npm, { on: "release", verdict: "avoid", age: 200 }), ledgerLine(npm, { on: "range", verdict: "proceed", age: 90 })]);
    expect(old.text).toContain("check it again");
    expect(old.text).not.toContain("dependency_check answered avoid");
    const newer = judged(command(npm.command), [ledgerLine(npm, { on: "range", verdict: "proceed", age: 200 }), ledgerLine(npm, { on: "release", verdict: "avoid", age: 90 })]);
    expect(newer.text).toContain("dependency_check answered avoid");
  });
  it("an avoid 10 hours old for the range: its own reason", () => {
    const r = judged(command(npm.command), [ledgerLine(npm, { on: "range", verdict: "avoid", age: 600 })]);
    expect(r.text).toContain("dependency_check answered avoid");
  });
});

describe("F7: an exact release", () => {
  const exact = (ecosystem: string, name: string, version: string, verdict: string, age: number, requested?: string) =>
    JSON.stringify({ sv: "6.7.3", t: new Date(NOW - age * 60_000).toISOString(), ecosystem, package: name, version, verdict, ...(requested ? { requested } : {}) });
  const PY: Array<[string, Record<string, unknown>]> = [
    ["a command", command("pip install requests==2.32.0")],
    ["requirements.txt", write(["requirements.txt", "requests==2.32.0\n"])],
    ["pyproject.toml", write(["pyproject.toml", '[project]\nname = "a"\nversion = "1"\ndependencies = ["requests==2.32.0"]\n'])],
  ];
  it.each(PY)("PyPI, %s: a pass counts for an hour, an avoid or wait for 24", (_label, call) => {
    for (const pass of ["proceed", "review"]) {
      expect(judged(call, [exact("PyPI", "requests", "2.32.0", pass, 59)]).decision).toBe("allow");
      const r = judged(call, [exact("PyPI", "requests", "2.32.0", pass, 61)]);
      expect(r.decision).toBe("deny");
      expect(r.text).toContain("the verdict for this release is older than 1 hour");
      expect(r.text).toContain("a file added to a PyPI release since is not what it judged");
    }
    for (const hold of ["avoid", "wait"]) {
      const r = judged(call, [exact("PyPI", "requests", "2.32.0", "proceed", 1400), exact("PyPI", "requests", "2.32.0", hold, 1380)]);
      expect(r.decision).toBe("deny");
      expect(r.text).toContain(`dependency_check answered ${hold}`);
    }
    // An answer for latest that recorded this release is an answer for it, for the same hour.
    expect(judged(call, [exact("PyPI", "requests", "2.32.0", "proceed", 59, "latest")]).decision).toBe("allow");
    expect(judged(call, [exact("PyPI", "requests", "2.32.0", "proceed", 61, "latest")]).decision).toBe("deny");
  });
  it.each([
    ["npm", "left-pad", "1.3.0", "npm install left-pad@1.3.0", undefined],
    ["crates.io", "serde", "1.0.200", "cargo add serde@=1.0.200", "=1.0.200"],
    ["Go", "golang.org/x/text", "v0.21.0", "go get golang.org/x/text@v0.21.0", undefined],
  ])("%s: a pass counts for 24 hours", (ecosystem, name, version, line, requested) => {
    expect(judged(command(line), [exact(ecosystem, name, version, "proceed", 1380, requested)]).decision).toBe("allow");
    expect(judged(command(line), [exact(ecosystem, name, version, "proceed", 1450, requested)]).decision).toBe("deny");
  });
});
