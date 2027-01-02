// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, F1 and F8: the hook judges the file an Edit makes, so it must make that file as Claude Code's
 * edit tool does. It counted occurrences of the old text with overlap: `1.1` occurs once in `1.1.1` for the tool, twice
 * for the hook, which took the edit for one the tool refuses, judged its two snippets (`1.1`, `4.17`: no dependency) and
 * let 4.17.1 be written unchecked. An edit of a UTF-16 manifest fell back the same way. (In published 6.7.2 too.)
 *
 * `toolEdit` below is the tool's replacement written out apart from the hook; it was compared with the real tool (Claude
 * Code 2.1.358) on 300 generated texts and edits before it was put here. Random manifests and edits then go to the hook
 * as the Edit, and as the Write of the text toolEdit gives: the two answers must be the same.
 */

import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE } from "../check-ledger.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const NOW = Date.parse("2026-12-27T12:00:00Z");
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-edit-model-"));
const home = join(root, "data");
const project = join(root, "project");
for (const dir of [home, project]) mkdirSync(dir);
afterAll(() => rmSync(root, { recursive: true, force: true }));

/** The edit tool: the text it writes (LF line ends), or null when it refuses the edit. */
function toolEdit(text: string, oldString: string, newString: string, replaceAll: boolean): string | null {
  if (oldString === "") return text.trim() === "" ? newString : null;
  const fold = (t: string) => t.replace(/[\u2018\u2019]/g, "'").replace(/[\u201c\u201d]/g, '"');
  let actual = oldString;
  if (!text.includes(oldString)) {
    const at = fold(text).indexOf(fold(oldString));
    if (at < 0) return null;
    actual = text.substring(at, at + oldString.length);
  }
  // String.split counts as the tool does: each occurrence after the end of the one before.
  if (!replaceAll && text.split(actual).length !== 2) return null;
  let added = newString;
  const curl = (t: string, straight: string, open: string, close: string) =>
    [...t]
      .map((c, i, all) => {
        if (c !== straight) return c;
        if (straight === "'" && i > 0 && i < all.length - 1 && /\p{L}/u.test(all[i - 1]) && /\p{L}/u.test(all[i + 1])) return close;
        return i === 0 || [" ", "\t", "\n", "\r", "(", "[", "{", "\u2014", "\u2013"].includes(all[i - 1]) ? open : close;
      })
      .join("");
  if (/[\u201c\u201d]/.test(actual)) added = curl(added, '"', "\u201c", "\u201d");
  if (/[\u2018\u2019]/.test(actual)) added = curl(added, "'", "\u2018", "\u2019");
  if (added === "" && !actual.endsWith("\n") && text.includes(`${actual}\n`)) actual += "\n";
  return replaceAll ? text.split(actual).join(added) : text.replace(actual, () => added);
}

interface Step {
  old_string: string;
  new_string: string;
  replace_all?: boolean;
}
const ledger = (lines: Array<Record<string, string>>) =>
  writeFileSync(join(home, LEDGER_FILE), lines.map((l) => JSON.stringify({ sv: "6.7.3", t: new Date(NOW - 60_000).toISOString(), ...l })).join("\n") + "\n");
const ask = (tool_name: string, tool_input: Record<string, unknown>) =>
  respond({ hook_event_name: "PreToolUse", cwd: project, tool_name, tool_input }, { FOURDA_MCP_HOME: home }, NOW, 60_000);
const put = (rel: string, content: string | Buffer) => {
  const file = join(project, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
  return file;
};
const NOT_FOLLOWED = "the guard could not follow";

describe("F1: an old text that overlaps itself", () => {
  const CASES: Array<[string, string, string, string, string]> = [
    ["package.json", '{\n  "dependencies": {\n    "lodash": "1.1.1"\n  }\n}\n', "1.1", "4.17", '\\"lodash\\" \\"4.17.1\\"'],
    ["Cargo.toml", '[dependencies]\nserde = "=2.2.2"\n', "2.2", "1.0", '\\"serde\\" \\"=1.0.2\\"'],
    ["pyproject.toml", '[project]\nname = "a"\nversion = "1"\ndependencies = ["django==10.10.10"]\n', "10.10", "4.2", '\\"django\\" \\"==4.2.10\\"'],
    ["go.mod", "module x.y/z\n\ngo 1.21\n\nrequire github.com/a/b v1.1.1\n", "1.1", "1.2", '\\"github.com/a/b\\" \\"v1.2.1\\"'],
    ["requirements.txt", "django==4.4.4\n", "4.4", "4.2", '\\"django\\" \\"==4.2.4\\"'],
    ["pnpm-workspace.yaml", "catalog:\n  lodash: 1.1.1\n", "1.1", "4.17", '\\"lodash\\" \\"4.17.1\\"'],
  ];
  it.each(CASES)("%s: held for the version the tool writes", (file, before, old_string, new_string, named) => {
    ledger([{ ecosystem: "npm", package: "zq-none", version: "1.0.0", verdict: "proceed" }]);
    const file_path = put(file, before);
    const out = ask("Edit", { file_path, old_string, new_string });
    expect(out).toContain('"deny"');
    expect(out).toContain(named);
  });
  it("and it goes ahead once that version is cleared", () => {
    ledger([{ ecosystem: "npm", package: "lodash", version: "4.17.1", verdict: "proceed" }]);
    expect(ask("Edit", { file_path: put("package.json", CASES[0][1]), old_string: "1.1", new_string: "4.17" })).toBe("");
  });
});

describe("F1 (b), F8: an edit the hook cannot apply is held, never judged by its snippets", () => {
  const PKG = '{\n  "dependencies": {\n    "a": "1.2.3",\n    "b": "1.2.3"\n  }\n}\n';
  const utf16 = (s: string) => Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(s, "utf16le")]);
  const held = (out: string) => {
    expect(out).toContain('"deny"');
    expect(out).toContain(NOT_FOLLOWED);
    expect(out).toContain("Read the file again and make the edit so that its old text is found exactly once");
    expect(out).toContain("or write the whole file with the Write tool");
  };
  it("the old text is not there", () => held(ask("Edit", { file_path: put("package.json", PKG), old_string: '"description": "x"', new_string: '"description": "y"' })));
  it("the old text is there twice, without replace_all (absent, false, or a value that is not true)", () => {
    for (const extra of [{}, { replace_all: false }, { replace_all: "true" }, { replace_all: 1 }]) held(ask("Edit", { file_path: put("package.json", PKG), old_string: "1.2.3", new_string: "9.9.9", ...extra }));
  });
  it("one step of a MultiEdit does not apply", () => {
    const edits = [
      { old_string: '"a": "1.2.3"', new_string: '"a": "1.2.3" ' },
      { old_string: "gone", new_string: "x" },
    ];
    held(ask("MultiEdit", { file_path: put("package.json", PKG), edits }));
  });
  it.each(["package.json", "Cargo.toml", "pyproject.toml", "go.mod", "requirements.txt", "pnpm-workspace.yaml"])("a UTF-16 %s", (file) => {
    held(ask("Edit", { file_path: put(file, utf16('x = "1.2.4"\n')), old_string: "1.2.4", new_string: "9.9.9" }));
  });
  it("a configuration file", () => {
    held(ask("Edit", { file_path: put(".npmrc", utf16("audit=false\n")), old_string: "audit=false", new_string: "audit=true" }));
    held(ask("Edit", { file_path: put(".npmrc", "audit=false\n"), old_string: "fund=false", new_string: "fund=true" }));
  });
  it("a file that is no manifest is not examined", () => {
    expect(ask("Edit", { file_path: put("src/a.ts", "a\n"), old_string: "gone", new_string: "x" })).toBe("");
  });
});

describe("the tool's other rules, each measured on the real tool", () => {
  it("line ends: a replace_all meets the CRLF and the LF lines of a mixed file", () => {
    ledger([{ ecosystem: "PyPI", package: "six", version: "1.17.0", verdict: "proceed" }]);
    // As written, only the line of six ends in LF: judged so, the edit of requests went ahead unread.
    const file_path = put("requirements.txt", "six==1.16.0\nrequests==1.16.0\r\n");
    const out = ask("Edit", { file_path, old_string: "==1.16.0\n", new_string: "==1.17.0\n", replace_all: true });
    expect(out).toContain('\\"requests\\" \\"==1.17.0\\"');
  });
  it("a deletion takes the line end after the old text with it, and with replace_all only where one follows", () => {
    ledger([{ ecosystem: "PyPI", package: "six", version: "1.1", verdict: "proceed" }]);
    // "1.1#" + newline + "7": without the "#" the two lines are one, 1.17.
    expect(ask("Edit", { file_path: put("requirements.txt", "six==1.1X\n7\n"), old_string: "X", new_string: "" })).toContain('\\"six\\" \\"==1.17\\"');
    const file_path = put("Cargo.toml", '[dependencies]\n#serde = "1.0.0"\n#\n');
    expect(ask("Edit", { file_path, old_string: "#", new_string: "", replace_all: true })).toBe("");
  });
  it("curly quotes: the place is found with straight ones, and the rest of the file keeps its own", () => {
    ledger([{ ecosystem: "npm", package: "zq-none", version: "1.0.0", verdict: "proceed" }]);
    const file_path = put("package.json", '{\n  "description": "it\u2019s \u201cx\u201d",\n  "author": "o\u2019x",\n  "dependencies": {\n    "a": "1.2.3"\n  }\n}\n');
    const out = ask("Edit", { file_path, old_string: "\"author\": \"o'x\",\n  \"dependencies\": {\n    \"a\": \"1.2.3\"", new_string: "\"author\": \"o'x\",\n  \"dependencies\": {\n    \"a\": \"9.9.9\"" });
    expect(out).toContain('\\"a\\" \\"9.9.9\\"');
    // The new text's quotes become curly where the old ones were: the file stays JSON.
    expect(ask("Edit", { file_path, old_string: '"x"', new_string: '"y"' })).toBe("");
  });
});

describe("random manifests and edits: the hook's answer is the one for the text the tool writes", () => {
  let seed = 0;
  const rnd = (n: number) => {
    seed = (Math.imul(seed, 1103515245) + 12345) & 0x7fffffff;
    return Math.floor((seed / 0x80000000) * n);
  };
  const pick = <T>(a: readonly T[]): T => a[rnd(a.length)];
  const VERSIONS = ["1.1.1", "2.2.2", "1.2.3", "0.0.0", "4.17.21", "10.10.10", "3.3.13", "1.1.11"];
  const NAMES = ["aa", "aaa", "lodash", "left-pad", "b"];
  const some = () => NAMES.slice(0, 1 + rnd(5));
  const MAKE: Record<string, () => string> = {
    "package.json": () => `{\n  "name": "x",\n  "description": "it\u2019s ok",\n  "dependencies": {\n${some().map((n) => `    "${n}": "${pick(["", "", "^", "~"])}${pick(VERSIONS)}"`).join(",\n")}\n  },\n  "devDependencies": {\n    "vite": "${pick(VERSIONS)}"\n  }\n}\n`,
    "Cargo.toml": () => `[package]\nname = "x"\nversion = "${pick(VERSIONS)}" # it\u2019s\n\n[dependencies]\n${some().map((n) => pick([`${n} = "${pick(VERSIONS)}"`, `${n} = { version = "=${pick(VERSIONS)}" }`, `#${n} = "${pick(VERSIONS)}"`])).join("\n")}\n`,
    "pyproject.toml": () => `[project]\nname = "x"\nversion = "${pick(VERSIONS)}"\ndependencies = [\n${some().map((n) => `  "${n}${pick(["==", "==", ">=", "~="])}${pick(VERSIONS)}",`).join("\n")}\n]\n`,
    "requirements.txt": () => some().map((n) => `${pick(["", "", "#"])}${n}==${pick(VERSIONS)}${pick(["", "", " # it\u2019s"])}\n`).join(""),
    "go.mod": () => `module x.y/z\n\ngo 1.21\n\nrequire (\n${some().map((n) => `\tgithub.com/a/${n} v${pick(VERSIONS)}`).join("\n")}\n)\n`,
    "pnpm-workspace.yaml": () => `packages:\n  - a\ncatalog:\n${some().map((n) => `  ${n}: ${pick(VERSIONS)}`).join("\n")}\n`,
  };
  const ECO: Record<string, string> = { "package.json": "npm", "pnpm-workspace.yaml": "npm", "Cargo.toml": "crates.io", "pyproject.toml": "PyPI", "requirements.txt": "PyPI", "go.mod": "Go" };
  const step = (text: string): Step => {
    const versions = [...text.matchAll(/\d+\.\d+\.\d+/g)].map((m) => m.index);
    const at = rnd(4) ? Math.max(0, pick(versions) + rnd(5) - 1) : rnd(text.length - 1);
    let old_string = text.slice(at, at + 1 + rnd(rnd(3) ? 7 : 40));
    const v = pick(VERSIONS);
    const new_string = pick([() => "", () => old_string.replace(/\d/, "9"), () => old_string.replace(/\d+(?!.*\d)/, "7"), () => v, () => `${old_string}1`, () => old_string.slice(1), () => old_string.replace(/[#^~]/, "")])();
    if (rnd(4) === 0) old_string = old_string.replace(/\u2019/g, "'");
    return { old_string, new_string, ...(rnd(3) === 0 ? { replace_all: true } : {}) };
  };
  it.each([1, 2, 3, 4])("seed %i, 600 edits", { timeout: 120_000 }, (n) => {
    seed = n * 7919;
    const seen = { allowed: 0, denied: 0, refused: 0 };
    const wrong: string[] = [];
    for (let i = 0; i < 600; i++) {
      const file = pick(Object.keys(MAKE));
      const text = MAKE[file]();
      // Some of the versions around are cleared, so an answer is not always a denial.
      const cleared = VERSIONS.filter(() => rnd(3) > 0);
      const prefix = file === "go.mod" ? "github.com/a/" : "";
      ledger([...NAMES, "vite"].flatMap((name) => cleared.map((v) => ({ ecosystem: ECO[file], package: prefix + name, version: prefix ? `v${v}` : v, verdict: "proceed" }))));
      const steps = rnd(5) === 0 ? [step(text), step(text)] : [step(text)];
      const disk = rnd(4) === 0 ? text.replace(/\n/g, () => pick(["\r\n", "\r\n", "\n"])) : text;
      const file_path = put(file, disk);
      const got = steps.length === 1 ? ask("Edit", { file_path, ...steps[0] }) : ask("MultiEdit", { file_path, edits: steps });
      let after: string | null = text;
      for (const e of steps) after = after === null ? null : toolEdit(after, e.old_string, e.new_string, e.replace_all === true);
      if (after === null) {
        seen.refused++;
        if (!got.includes(NOT_FOLLOWED)) wrong.push(`the tool refuses it, the hook said ${got === "" ? "nothing" : got.slice(0, 200)}: ${JSON.stringify({ disk, steps })}`);
        continue;
      }
      const want = ask("Write", { file_path, content: after });
      if (want === "") seen.allowed++;
      else seen.denied++;
      if (got !== want) wrong.push(`${JSON.stringify({ disk, steps })}\n  edit:  ${got.slice(0, 300)}\n  write: ${want.slice(0, 300)}`);
    }
    expect(wrong.slice(0, 3)).toEqual([]);
    // The cases are of all three kinds, or the comparison says little.
    for (const [kind, count] of Object.entries(seen)) expect(count, kind).toBeGreaterThan(40);
  });
});
