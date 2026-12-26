// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, F2: no input keeps the hook past its own limit. Claude Code stops a hook after 10 s and then runs
 * the call unguarded; the hook's wall clock covered only payloads over 8 KB, and a small Edit of a Cargo.toml that held an
 * integer of 7.9 MB was judged inline, where one BigInt conversion took 20 to 60 s (in published 6.7.2 too).
 *
 * The clock is tested with a reader that never ends (FOURDA_HOOK_FAULT=worker-spin), so nothing here depends on how fast
 * the machine is: a call judged in the worker is answered by the clock, a call judged inline is answered by its verdict.
 */

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { MAX_JSON_NESTING, MAX_NUMBER_DIGITS, respond } from "../../plugin/hooks/manifest-edit.mjs";
import { LEDGER_FILE } from "../check-ledger.js";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const HOOK = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "plugin", "hooks", "manifest-edit.mjs");
const root = mkdtempSync(join(realpathSync(tmpdir()), "a1227-wall-clock-"));
const home = join(root, "data");
const project = join(root, "project");
for (const dir of [home, project]) mkdirSync(dir);
afterAll(() => rmSync(root, { recursive: true, force: true }));
writeFileSync(
  join(home, LEDGER_FILE),
  [
    { ecosystem: "npm", package: "lodash", version: "4.17.21" },
    { ecosystem: "crates.io", package: "serde", version: "1.0.200", requested: "=1.0.200" },
    { ecosystem: "PyPI", package: "six", version: "1.17.0" },
  ]
    .map((e) => JSON.stringify({ sv: "6.7.3", t: new Date().toISOString(), verdict: "proceed", ...e }))
    .join("\n") + "\n",
);
const put = (rel: string, content: string) => {
  const file = join(project, rel);
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, content);
  return file;
};
const pre = (tool_name: string, tool_input: Record<string, unknown>) => ({ session_id: "s", cwd: project, hook_event_name: "PreToolUse", tool_name, tool_input });

/** The hook as Claude Code runs it, its reader spinning for ever when `spin`; `open`: stdin is never closed. */
function run(payload: unknown, spin: boolean, open = false): Promise<{ status: number | null; out: string }> {
  return new Promise((done) => {
    const env: Record<string, string | undefined> = { ...process.env, FOURDA_MCP_HOME: home, ...(spin ? { FOURDA_HOOK_FAULT: "worker-spin" } : {}) };
    delete env.FOURDA_GUARD;
    const child = spawn(process.execPath, [HOOK], { env, stdio: ["pipe", "pipe", "ignore"] });
    let out = "";
    child.stdout.on("data", (d: Buffer) => (out += d.toString()));
    child.on("close", (status) => done({ status, out }));
    if (open) child.stdin.write(JSON.stringify(payload));
    else child.stdin.end(JSON.stringify(payload));
  });
}

describe("F2 (b): every edit of a manifest or a configuration file, and every install command, is judged under the clock", () => {
  const PKG = '{\n  "dependencies": {\n    "lodash": "4.17.20"\n  }\n}\n';
  const step = { old_string: "4.17.20", new_string: "4.17.21" };
  // Each is a payload of a few hundred characters that goes ahead when its reader finishes.
  const JUDGED: Array<[string, unknown, string]> = [
    ["an Edit of package.json", pre("Edit", { file_path: put("a/package.json", PKG), ...step }), "could not finish reading this edit"],
    ["a MultiEdit of package.json", pre("MultiEdit", { file_path: put("b/package.json", PKG), edits: [step] }), "could not finish reading this edit"],
    ["a Write of Cargo.toml", pre("Write", { file_path: join(project, "Cargo.toml"), content: '[dependencies]\nserde = "=1.0.200"\n' }), "could not finish reading this edit"],
    ["an Edit of .npmrc", pre("Edit", { file_path: put(".npmrc", "fund=false\n"), old_string: "false", new_string: "true" }), "could not finish reading this edit"],
    ["npm install in Bash", pre("Bash", { command: "npm install lodash@4.17.21" }), "could not finish reading this command"],
  ];
  const INLINE: Array<[string, unknown]> = [
    ["an Edit of a source file", pre("Edit", { file_path: put("src/a.ts", "a\n"), old_string: "a", new_string: "b" })],
    ["a command that installs nothing", pre("Bash", { command: "ls -la" })],
  ];
  it("a reader that never ends: held by the clock, and the process ends", { timeout: 60_000 }, async () => {
    const runs = await Promise.all(JUDGED.map(([, payload]) => run(payload, true)));
    JUDGED.forEach(([label, , words], i) => {
      expect(runs[i].status, label).toBe(0);
      expect(runs[i].out, label).toContain('"deny"');
      expect(runs[i].out, label).toContain(words);
    });
  });
  it("the same calls go ahead when it does end: it is the clock that held them", { timeout: 60_000 }, async () => {
    for (const [label, payload] of JUDGED) expect(await run(payload, false), label).toEqual({ status: 0, out: "" });
  });
  it("a call that opens no project file is judged inline, and starts no worker", { timeout: 60_000 }, async () => {
    for (const [label, payload] of INLINE) expect(await run(payload, true), label).toEqual({ status: 0, out: "" });
  });
  it("an Edit whose stdin is never closed is held by the clock too", { timeout: 60_000 }, async () => {
    const r = await run(JUDGED[0][1], true, true);
    expect(r.status).toBe(0);
    expect(r.out).toContain("could not finish reading this edit");
  });
});

const ask = (payload: unknown) => respond(payload, { FOURDA_MCP_HOME: home }, Date.now(), 600_000);

describe("F2 (a): no number is converted at a cost that grows faster than its text", () => {
  const files: Array<[string, (n: string) => string, Record<string, string>]> = [
    ["Cargo.toml", (n) => `[package.metadata]\na = ${n}\n\n[dependencies]\nserde = "=1.0.100"\n`, { old_string: "=1.0.100", new_string: "=1.0.200" }],
    ["pyproject.toml", (n) => `[tool.ruff]\na = ${n}\n\n[project]\nname = "a"\nversion = "1"\ndependencies = ["six==1.16.0"]\n`, { old_string: "six==1.16.0", new_string: "six==1.17.0" }],
  ];
  const digits = (n: number) => "7".repeat(n);
  it("the bound is Python's own", () => expect(MAX_NUMBER_DIGITS).toBe(4300));
  it.each(files)("%s: a whole number past the bound holds the edit, with the reason; one at the bound does not", (file, text, step) => {
    for (const number of [digits(4301), `-${digits(4301)}`, `7${"_7".repeat(4300)}`, `0x${"f".repeat(4301)}`]) {
      const out = ask(pre("Edit", { file_path: put(file, text(number)), ...step }));
      expect(out).toContain('"deny"');
      expect(out).toContain("a whole number of more than 4,300 digits");
    }
    for (const number of [digits(4300), `-${digits(4300)}`, `1.${digits(5000)}`]) expect(ask(pre("Edit", { file_path: put(file, text(number)), ...step }))).toBe("");
  });
  it.each(files)("%s: no BigInt of a longer text is ever made", (file, text, step) => {
    const real = globalThis.BigInt;
    let longest = 0;
    globalThis.BigInt = new Proxy(real, {
      apply: (target, self, args: [string]) => {
        longest = Math.max(longest, String(args[0]).length);
        return Reflect.apply(target, self, args) as bigint;
      },
    });
    try {
      ask(pre("Edit", { file_path: put(file, text(digits(4000))), ...step }));
      expect(longest).toBe(4000);
      ask(pre("Edit", { file_path: put(file, text(digits(20_000))), ...step }));
      expect(longest).toBe(4000);
    } finally {
      globalThis.BigInt = real;
    }
  });
  it("the edit that takes such a number out goes ahead once every version in the file is cleared", () => {
    const [file, text] = files[0];
    const file_path = put(file, text(digits(5000)).replace("=1.0.100", "=1.0.200"));
    expect(ask(pre("Edit", { file_path, old_string: digits(5000), new_string: "7" }))).toBe("");
  });
});

describe("F2 (a): a package.json nested past the bound is not parsed", () => {
  const nested = (n: number, version: string) => `{"a":${"[".repeat(n - 1)}${"]".repeat(n - 1)},"dependencies":{"lodash":"${version}"}}`;
  const parsed = (f: () => string) => {
    const real = JSON.parse;
    let deep = false;
    JSON.parse = ((text: string, reviver?: (key: string, value: unknown) => unknown) => {
      if (typeof text === "string" && text.startsWith('{"a":[[[[')) deep = true;
      return real(text, reviver) as unknown;
    }) as typeof JSON.parse;
    try {
      return { out: f(), deep };
    } finally {
      JSON.parse = real;
    }
  };
  const edit = { old_string: "4.17.20", new_string: "4.17.21" };
  it("an edit of one: held, with the reason; at the bound it is read", () => {
    const over = parsed(() => ask(pre("Edit", { file_path: put("n/package.json", nested(MAX_JSON_NESTING + 1, "4.17.20")), ...edit })));
    expect(over.out).toContain("nested more than 1,000 levels deep");
    expect(over.deep).toBe(false);
    const at = parsed(() => ask(pre("Edit", { file_path: put("n/package.json", nested(MAX_JSON_NESTING, "4.17.20")), ...edit })));
    expect(at).toEqual({ out: "", deep: true });
  });
  it("brackets inside a string are no nesting", () => {
    const text = JSON.stringify({ description: `${"[".repeat(5000)}\\"{`, dependencies: { lodash: "4.17.20" } });
    expect(ask(pre("Edit", { file_path: put("n/package.json", text), ...edit }))).toBe("");
  });
  it("a file that is nested so deep before the edit declared nothing: what replaces it is judged", () => {
    const file_path = put("n/package.json", nested(5000, "4.17.20"));
    expect(ask(pre("Write", { file_path, content: '{"dependencies":{"lodash":"4.17.20"}}' }))).toContain('"deny"');
    expect(ask(pre("Write", { file_path, content: '{"dependencies":{"lodash":"4.17.21"}}' }))).toBe("");
  });
  it("one beside a command that names a package alone is searched as text, not parsed", () => {
    put("package.json", nested(5000, "4.17.20"));
    const r = parsed(() => ask(pre("Bash", { command: "npm install lodash" })));
    expect(r.out).toContain('"deny"');
    expect(r.deep).toBe(false);
  });
});
