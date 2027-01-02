// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round of 2026-12-27, the follow-up to F5: a proceed or review for a range or for `latest` is one for the release its
 * ledger line records, the one the server resolved it to and judged. An avoid or wait recorded after it for exactly that
 * release holds the call, with that answer's reason. An older hold does not (the range was judged again after it), nor
 * does a hold for another release or an unknown answer. Second review (N3): a hold whose line names that release holds
 * whatever reading it was asked in: Cargo's bare 1.0.230 is recorded as a range, and an avoid for ~1.2 names 1.2.9.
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
// The project is not in the data folder, whose files the hook guards.
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-recorded-release-"));
const home = join(root, "data");
const project = join(root, "project");
for (const dir of [home, project]) mkdirSync(dir);
afterAll(() => rmSync(root, { recursive: true, force: true }));

interface Case {
  label: string;
  ecosystem: string;
  name: string;
  /** The reading as the server records it, the release it resolved to, and another release of the package. */
  requested: string;
  release: string;
  other: string;
  command: string;
  manifest?: [string, string];
}
const npm = { ecosystem: "npm", name: "left-pad", release: "1.2.9", other: "1.2.8" };
const pypi = { ecosystem: "PyPI", name: "requests", release: "2.32.0", other: "2.31.0" };
const crates = { ecosystem: "crates.io", name: "serde", release: "1.0.200", other: "1.0.199" };
const go = { ecosystem: "Go", name: "golang.org/x/text", release: "v0.21.0", other: "v0.20.0" };
const pyproject = (r: string) => `[project]\nname = "a"\nversion = "1"\ndependencies = ["${r}"]\n`;
const CASES: Case[] = [
  { ...npm, label: "npm ^1.2", requested: "^1.2", command: "npm install left-pad@^1.2", manifest: ["package.json", '{"dependencies":{"left-pad":"^1.2"}}'] },
  { ...npm, label: "npm <=2.0.0", requested: "<=2.0.0", command: 'npm install "left-pad@<=2.0.0"', manifest: ["package.json", '{"dependencies":{"left-pad":"<=2.0.0"}}'] },
  { ...npm, label: "npm latest", requested: "latest", command: "npm install left-pad", manifest: ["package.json", '{"dependencies":{"left-pad":"latest"}}'] },
  { ...pypi, label: "PyPI ~=2.31", requested: "~=2.31", command: 'pip install "requests~=2.31"', manifest: ["pyproject.toml", pyproject("requests~=2.31")] },
  { ...pypi, label: "PyPI >=2,<=3.0", requested: ">=2,<=3.0", command: 'pip install "requests>=2,<=3.0"', manifest: ["requirements.txt", "requests>=2,<=3.0\n"] },
  { ...pypi, label: "PyPI latest", requested: "latest", command: "pip install requests", manifest: ["requirements.txt", "requests\n"] },
  { ...crates, label: "crates.io ~1.0", requested: "~1.0", command: "cargo add serde@~1.0", manifest: ["Cargo.toml", '[dependencies]\nserde = "~1.0"\n'] },
  { ...crates, label: "crates.io >=1.0, <=2.0.0", requested: ">=1.0, <=2.0.0", command: 'cargo add "serde@>=1.0, <=2.0.0"', manifest: ["Cargo.toml", '[dependencies]\nserde = ">=1.0, <=2.0.0"\n'] },
  { ...crates, label: "crates.io latest", requested: "latest", command: "cargo add serde", manifest: ["Cargo.toml", '[dependencies]\nserde = "*"\n'] },
  // Go has no ranges but a version prefix in a command; go.mod names exact versions.
  { ...go, label: "Go v0", requested: "v0", command: "go get golang.org/x/text@v0" },
  { ...go, label: "Go latest", requested: "latest", command: "go get golang.org/x/text@latest" },
];

/** A ledger line: `requested` absent for the release itself. */
const line = (c: Case, verdict: string, age: number, version: string, requested?: string, extra: Record<string, string> = {}) =>
  JSON.stringify({ sv: "6.7.3", t: new Date(NOW - age * 60_000).toISOString(), ecosystem: c.ecosystem, package: c.name, version, verdict, reason: `zq-${verdict}`, ...(requested ? { requested } : {}), ...extra });
const pass = (c: Case, verdict: string, age: number) => line(c, verdict, age, c.release, c.requested);
/** An answer for one release, as crates.io's exact form is asked (`=1.0.200`). */
const exact = (c: Case, verdict: string, age: number, version = c.release) => line(c, verdict, age, version, c.ecosystem === "crates.io" ? `=${version}` : undefined);

function ask(lines: string[], tool_name: string, tool_input: Record<string, unknown>): string {
  writeFileSync(join(home, LEDGER_FILE), lines.join("\n") + "\n");
  return respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, NOW, 60_000);
}
/** The hook's answers for a ledger: to the command, and to the edit where the reading exists in a manifest. */
const answers = (c: Case, lines: string[]) => [
  ask(lines, "Bash", { command: c.command }),
  ...(c.manifest ? [ask(lines, "Write", { file_path: join(project, c.manifest[0]), content: c.manifest[1] })] : []),
];
const allowed = (c: Case, lines: string[]) => {
  for (const out of answers(c, lines)) expect(out).toBe("");
};
const held = (c: Case, lines: string[], words: string) => {
  for (const out of answers(c, lines)) {
    expect(out).toContain('"deny"');
    expect(out).toContain(words);
  }
};

describe.each(CASES)("$label", (c) => {
  it("a pass, then a newer avoid or wait for the release it records: held, with the hold's reason", () => {
    for (const p of ["proceed", "review"]) {
      allowed(c, [pass(c, p, 30)]);
      for (const h of ["avoid", "wait"]) held(c, [pass(c, p, 30), exact(c, h, 20)], `dependency_check answered ${h}`);
    }
    held(c, [pass(c, "proceed", 30), exact(c, "avoid", 20)], "zq-avoid");
  });
  it("two answers of one moment: their order in the ledger decides", () => {
    held(c, [pass(c, "proceed", 20), exact(c, "avoid", 20)], "dependency_check answered avoid");
    allowed(c, [exact(c, "avoid", 20), pass(c, "proceed", 20)]);
  });
  it("a hold, then a newer pass: allowed", () => {
    for (const h of ["avoid", "wait"]) allowed(c, [exact(c, h, 30), pass(c, "proceed", 20)]);
  });
  it("a newer hold for another release holds nothing here, asked exactly or as a range", () => {
    allowed(c, [pass(c, "proceed", 30), exact(c, "avoid", 20, c.other)]);
    allowed(c, [pass(c, "proceed", 30), line(c, "avoid", 20, c.other, c.ecosystem === "Go" ? "v0.20" : "<=9.9.9")]);
  });
  it("a newer hold that names the release holds in whatever reading it was asked", () => {
    const readings = c.ecosystem === "Go" ? ["v0.21", "latest"] : [c.release, "latest", ">=0.0.1", `<=${c.release}`];
    for (const requested of readings.filter((x) => x !== c.requested)) {
      held(c, [pass(c, "proceed", 30), line(c, "avoid", 20, c.release, requested)], "dependency_check answered avoid");
      held(c, [pass(c, "proceed", 30), line(c, "wait", 20, c.release, requested)], "dependency_check answered wait");
      allowed(c, [line(c, "avoid", 30, c.release, requested), pass(c, "proceed", 20)]);
    }
  });
  it("a newer unknown for the release changes nothing: not a pass, and not a hold before it", () => {
    allowed(c, [pass(c, "proceed", 30), exact(c, "unknown", 20)]);
    held(c, [pass(c, "proceed", 30), exact(c, "avoid", 20), exact(c, "unknown", 10)], "dependency_check answered avoid");
  });
  it("a hold for the release that a later pass for it, or for the range, took back: allowed", () => {
    allowed(c, [pass(c, "proceed", 30), exact(c, "avoid", 20), exact(c, "proceed", 10)]);
    allowed(c, [pass(c, "proceed", 30), exact(c, "avoid", 20), pass(c, "proceed", 10)]);
  });
  it("no private record releases it", () => {
    held(c, [pass(c, "proceed", 30), exact(c, "avoid", 20), line(c, "unknown", 10, "9.9.9", undefined, { not_checked: "private", private_rule: "listed" })], "dependency_check answered avoid");
  });
  it("the pass 61 minutes old: held as stale whatever stands beside it", () => {
    const others = [[], [exact(c, "avoid", 20)], [exact(c, "avoid", 20, c.other)], [exact(c, "unknown", 20)]];
    for (const beside of others) held(c, [pass(c, "proceed", 61), ...beside], "is older than 1 hour");
    held(c, [exact(c, "avoid", 90), pass(c, "proceed", 61)], "is older than 1 hour");
  });
});

// Fourth review (F1): until then an exact version was decided by its own answers, and stayed cleared beside such a hold.
describe("an exact version is held by a newer hold that names it, as a range is", () => {
  it.each(CASES.filter((c) => c.requested === "latest" && c.ecosystem !== "Go"))("$label: a newer avoid recorded for a range that names it holds the exact version, an older one does not", (c) => {
    const spec = { npm: `npm install left-pad@${c.release}`, PyPI: `pip install requests==${c.release}`, "crates.io": `cargo add serde@=${c.release}` }[c.ecosystem]!;
    const run = (...lines: string[]) => ask(lines, "Bash", { command: spec });
    expect(run(exact(c, "proceed", 30), line(c, "avoid", 20, c.release, ">=0.0.1"))).toContain("dependency_check answered avoid");
    expect(run(line(c, "avoid", 40, c.release, ">=0.0.1"), exact(c, "proceed", 30))).toBe("");
    expect(run(exact(c, "proceed", 30), line(c, "avoid", 20, c.other, ">=0.0.1"))).toBe("");
    expect(run(exact(c, "proceed", 30), exact(c, "avoid", 20))).toContain("dependency_check answered avoid");
  });
});
