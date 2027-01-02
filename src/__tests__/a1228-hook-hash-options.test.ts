// SPDX-License-Identifier: Apache-2.0
/**
 * The guard hook's reading of the `--hash` options after a requirement (the lead's hook round of 2026-12-28).
 *
 * The expression they were read by, /^(?:--hash(?:=|\s+)\S+\s*)+$/, took time that doubled with every two options
 * written with no blank between them, when something that is no option followed: 24 of them took 1 s, 27 the hook's
 * whole 5 s, after which the call is denied as not read. A line of some 220 characters in a requirements file of the
 * repository did that to every edit of the file and every command that reads it. The options are read word by word
 * now. The rows hold the new reading to the old expression on short texts, where the old one still answers.
 */

import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { hashOptionsOnly, respond } from "../../plugin/hooks/manifest-edit.mjs";
import "./helpers/a1125-manager-stubs.js";

/** The expression the hook read the options by, kept here as the reference (never run on a long text). */
const WAS = /^(?:--hash(?:=|\s+)\S+\s*)+$/;
const PIECES = ["--hash", "--hash", "=", "=", " ", " ", "\t", "a", "sha256:0f", "--hash=", "-", ";", "x--hash", "\u00a0", "--has", "h"];
const VALUES = ["a", "sha256:0f", "--hash=b", "x--hash", "-", "=", "--hash", "=a"];
const GAPS = ["", " ", "  ", "\t", "\u00a0 "];

let home: string;
let project: string;
beforeAll(() => {
  home = mkdtempSync(join(tmpdir(), "a1228-hash-home-"));
  project = mkdtempSync(join(tmpdir(), "a1228-hash-proj-"));
  writeFileSync(join(home, "check-ledger.jsonl"), JSON.stringify({ t: new Date(Date.now() - 60_000).toISOString(), sv: "6.7.3", ecosystem: "PyPI", package: "six", version: "1.16.0", verdict: "proceed" }) + "\n");
});
afterAll(() => {
  rmSync(home, { recursive: true, force: true });
  rmSync(project, { recursive: true, force: true });
});
/** The denial's own text for a Write of `requirements.txt`, or "" when it goes ahead. */
const write = (content: string): string => {
  const out = respond({ hook_event_name: "PreToolUse", cwd: project, tool_name: "Write", tool_input: { file_path: join(project, "requirements.txt"), content } }, { FOURDA_MCP_HOME: home }, Date.now(), 60_000);
  return out ? ((JSON.parse(out) as { hookSpecificOutput?: { permissionDecisionReason?: string } }).hookSpecificOutput?.permissionDecisionReason ?? "") : "";
};

describe("the --hash options after a requirement are read word by word", () => {
  it("as the expression they were read by answered, on 60,000 short texts put together from its own pieces", () => {
    // (Math.imul: a plain product passes 2^53 and loses the low bits the choices are made by.)
    let seed = 20261228;
    const next = (): number => {
      seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
      return seed >>> 8;
    };
    const any = <T>(list: readonly T[]): T => list[next() % list.length]!;
    // An option as it is written, with values that look like options themselves; then, for one text in three, a piece
    // put in somewhere; and one text in four has no shape at all.
    const option = (): string => `--hash${next() % 2 ? "=" : any(GAPS.slice(1))}${any(VALUES)}${any(GAPS)}`;
    let options = 0;
    for (let n = 0; n < 60_000; n++) {
      let text = next() % 4 === 0 ? Array.from({ length: 1 + (next() % 9) }, () => any(PIECES)).join("") : Array.from({ length: 1 + (next() % 4) }, option).join("");
      if (next() % 3 === 0) {
        const at = next() % (text.length + 1);
        text = text.slice(0, at) + any(PIECES) + text.slice(at);
      }
      const was = WAS.test(text);
      if (was) options++;
      expect(hashOptionsOnly(text), JSON.stringify(text)).toBe(was);
    }
    // Both answers are frequent among the texts: neither reading is held to the other on one side only.
    expect(options).toBeGreaterThan(15_000);
    expect(options).toBeLessThan(45_000);
  });

  it.each([
    ["--hash=sha256:aa", true],
    ["--hash sha256:aa", true],
    ["--hash=sha256:aa --hash=sha256:bb", true],
    ["--hash=sha256:aa\t--hash   sha256:bb  ", true],
    // No blank between two: one option, whose value holds the rest, as pip reads it.
    ["--hash=sha256:aa--hash=sha256:bb", true],
    ["--hash --hash=x", true],
    // A word that ends in --hash is a value whole, or a value and then an option whose value is the next word.
    ["--hash x--hash b", true],
    ["--hash=sha256:aa--hash sha256:bb", true],
    ["--hash x--hash", true],
    ["--hash=a--hash", true],
    ["--hash=--hash", true],
    ["--hash=--hash b", false],
    ["--hash x--hash=", true],
    ["", false],
    ["   ", false],
    ["--hash", false],
    ["--hash=", false],
    ["--hash= sha256:aa", false],
    [" --hash=sha256:aa", false],
    ["--hashes=sha256:aa", false],
    ["--hash=sha256:aa idna==2.5", false],
    ["--hash sha256:aa --hash", false],
    ["--hash --hash x", false],
  ])("%j: %s", (tail, read) => {
    expect(hashOptionsOnly(tail)).toBe(read);
    expect(WAS.test(tail)).toBe(read);
  });

  it("through the hook: a pinned line with its hashes is read, and one with anything else after them is not", () => {
    expect(write("six==1.16.0 --hash=sha256:aa --hash sha256:bb\n")).toBe("");
    expect(write("six==1.16.0 --hash=sha256:aa idna==2.5\n")).toContain("could not be read");
  });

  it("sixty options written with no blank between them are read at once, whatever follows them", () => {
    const run = "--hash=a".repeat(60);
    expect(hashOptionsOnly(run)).toBe(true);
    expect(hashOptionsOnly(`${run} x`)).toBe(false);
    expect(write(`six==1.16.0 ${run}\n`)).toBe("");
    expect(write(`six==1.16.0 ${run} x\n`)).toContain("could not be read");
  });
});
