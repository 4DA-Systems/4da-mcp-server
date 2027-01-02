// SPDX-License-Identifier: Apache-2.0
/**
 * One reading of a Cargo workspace's `members` (review RC of 2026-12-27): src/live/cargo-members.ts is the only place
 * that reads the key and matches its patterns. Seven readers each had a matcher, bounds and silent cuts of their own, a
 * fault found in one stayed in the others (a class was fixed in the judge and not in the reader of private sources),
 * and five reviews found eleven of them. This gate names every place in src/ that reads a key called `members`, or uses
 * the matcher of another tool's patterns, each with the reason it is no reading of Cargo's: a new one fails here until
 * it calls cargoMemberDirs, or is listed with why it is another tool's.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");
const files = (dir: string): string[] =>
  fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.name === "__tests__" ? [] : e.isDirectory() ? files(path.join(dir, e.name)) : e.name.endsWith(".ts") ? [path.join(dir, e.name)] : []));

/** A key named `members` read from a text: as a string, or in a regular expression that looks for `members =`. */
const READS_MEMBERS = /["'`](?:default-)?members["'`]|\bmembers(?:\\s|\[ \\t\]|\(\?:|\\b)[^\n]{0,12}=/;
const USES_MATCHER = /\bwildcardMatch\b|glob-match\.js/;

const READERS: Record<string, string> = {
  "live/cargo-members.ts": "the one reading",
  "live/uv-workspace.ts": "uv's [tool.uv.workspace] members, another tool's patterns: whom the root's sources count for",
  "live/cargo-paths.ts": "the judge: which keys cargo opens as a path, each `members` entry handed to cargo-members.ts",
  "tools/upgrade-plan-runnable.ts": "uv's [tool.uv.workspace] members, another tool's patterns",
};
const MATCHERS: Record<string, string> = {
  "live/glob-match.ts": "the matcher itself",
  "live/private-packages.ts": "npm's scope and GOPRIVATE patterns, a matcher of its own with the same name",
  "tools/upgrade-plan-runnable.ts": "uv's workspace members",
};

/** Code only: a comment may speak of members. */
const code = (text: string) => text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|[^:"'`\\])\/\/[^\n]*/g, "$1");
const found = (rule: RegExp) =>
  files(SRC)
    .filter((f) => rule.test(code(fs.readFileSync(f, "utf8"))))
    .map((f) => path.relative(SRC, f).split(path.sep).join("/"))
    .sort();

describe("one reading of a Cargo workspace's members", () => {
  it("no other file reads a key called `members`", () => {
    expect(found(READS_MEMBERS)).toEqual(Object.keys(READERS).sort());
  });

  it("no other file uses the matcher of another tool's patterns", () => {
    expect(found(USES_MATCHER)).toEqual(Object.keys(MATCHERS).sort());
  });

  it("the rules see what they are for: the readers as they were", () => {
    for (const was of [`if (kv.key === "members") pushAll(members, tomlStrings(kv.value));`, String.raw`const list = /members\s*=\s*\[([\s\S]*?)\]/.exec(body);`, `const PATH_KEYS = new Set(["path", "default-members"]);`]) expect(READS_MEMBERS.test(code(was)), was).toBe(true);
    expect(READS_MEMBERS.test(code("// the `members` of a workspace"))).toBe(false);
  });

  it("the calls that take a folder as judged are cargo-members.ts's alone", () => {
    expect(found(/\b(?:lookInJudgedFolder|listJudgedFolder|judgedLinkIsFolder)\b/)).toEqual(["live/cargo-members.ts", "path-links.ts"]);
  });

  it("every caller of the module that lists members does so through cargoMemberDirs or the judge's expansion", () => {
    const callers = found(/from "(?:\.\.?\/)+(?:live\/)?cargo-members\.js"/);
    const uses = found(/\bcargoMemberDirs\(|\bnew MemberReading\(/);
    expect(uses).toEqual(["live/cargo-members.ts", "live/cargo-paths.ts", "live/cargo-precise.ts", "live/private-configs.ts", "project-manifests.ts", "tools/upgrade-impact-features.ts", "tools/upgrade-plan-runnable.ts", "tools/upgrade-planner-cargo-steps.ts"]);
    // private-packages.ts and resolution.ts take the reasons only: their members come from private-configs.ts.
    // project-tree.ts and index.ts open the pass their readers share.
    expect(callers).toEqual([...uses.filter((f) => f !== "live/cargo-members.ts"), "live/private-packages.ts", "live/resolution.ts", "live/index.ts", "project-tree.ts"].sort());
  });
});
