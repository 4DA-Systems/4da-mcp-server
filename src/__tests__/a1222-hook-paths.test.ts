// SPDX-License-Identifier: Apache-2.0
/**
 * Round 43 of the guard hook (S7 and S8 of the 2026-12-22 audit of 6.7.3): what the hook opens.
 *
 * S7: the hook stat'ed and read paths from the call and from project files' text with no network check,
 * before the user approves the call: on Windows, opening \\host\share\x connects to that host and signs in
 * with the user's credentials, and a host that does not answer held the hook 24 s (Claude Code kills it at
 * 10 s and runs the call unguarded). S8: a device or a FIFO (`-r /dev/zero`, `-r //./pipe/wkssvc`, a FIFO in
 * the repository) reports size 0 and was read with a blocking read: the hook hung or ran out of memory, and
 * on the worker path it wrote its answer and never exited.
 *
 * Held here: the text gate's grammar (pathNotOpened, every production, on every platform with Windows
 * strings); each place of the hook that opens a path from the call, from a project file or from a link
 * makes no file-system call on a path the gate refuses (counted by a preload that logs every call:
 * helpers/a1222-fs-spy.mjs) and holds the call with a sentence that names the path and why; a FIFO, a
 * device, a folder is never opened for reading (counted the same way), a read is bounded by its bytes
 * whatever size the file reports, and the process ends once its answer is out, a worker's included.
 * What needs Windows (a UNC path is a network path only there) or POSIX (a FIFO, /dev/zero) is guarded by
 * the platform, and the other platforms still assert what the same call does there.
 */

import { execFileSync, spawnSync } from "node:child_process";
import { constants as fsConstants, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { pathNotOpened, posixNotOpened } from "../../plugin/hooks/manifest-edit.mjs";
// The hook's PATH lookups see a stub for each manager and runner word, whatever the machine (Windows).
import "./helpers/a1125-manager-stubs.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOOK = join(HERE, "..", "..", "plugin", "hooks", "manifest-edit.mjs");
const SPY = pathToFileURL(join(HERE, "helpers", "a1222-fs-spy.mjs")).href;
const WIN = process.platform === "win32";
const B = "\\";

/** Every production of the grammar (pathNotOpened's comment), with what Windows would reach. */
const TABLE: Array<[string, "network" | "device" | null]> = [
  // UNC: two separators, then a server name.
  [String.raw`\\host\share\x.txt`, "network"],
  ["//host/share/x.txt", "network"],
  [String.raw`\/host/share`, "network"],
  [String.raw`/\host\share`, "network"],
  [String.raw`\\\host\share`, "network"],
  ["////host/share", "network"],
  [String.raw`\\127.0.0.1\c$\x`, "network"],
  [String.raw`\\localhost\C$\Users\x`, "network"],
  [String.raw`\\wsl.localhost\Ubuntu\home\x`, "network"],
  [String.raw`\\wsl$\Ubuntu\x`, "network"],
  [String.raw`\\?x\share`, "network"],
  [String.raw`\\.x\share`, "network"],
  [String.raw`\\..\share`, "network"],
  [String.raw`\\host`, "network"],
  // WebDAV forms of UNC.
  [String.raw`\\host@8443\dav\c.txt`, "network"],
  ["//host@8443/dav/c.txt", "network"],
  [String.raw`\\host@SSL\x`, "network"],
  [String.raw`\\host@SSL@443\DavWWWRoot\x`, "network"],
  // DOS device paths naming UNC.
  [String.raw`\\?\UNC\host\share\x`, "network"],
  [String.raw`\\.\UNC\host\share\x`, "network"],
  ["//?/UNC/host/share", "network"],
  [String.raw`\\?\unc\host`, "network"],
  [String.raw`\\?\UNC`, "device"],
  [String.raw`\\./UNC/host/share`, "network"],
  // The NT object namespace.
  [String.raw`\??\UNC\host\share`, "device"],
  ["/??/unc/host/share", "device"],
  [String.raw`\??\pipe\x`, "device"],
  [String.raw`\??\C:\x`, "device"],
  // DOS device paths that are no drive path.
  [String.raw`\\.\pipe\wkssvc`, "device"],
  ["//./pipe/wkssvc", "device"],
  [String.raw`\\.\pipe\\`, "device"],
  [String.raw`\\?\GLOBALROOT\Device\Mup\host\share\x`, "device"],
  [String.raw`\\.\GLOBALROOT\Device\Mup\host`, "device"],
  [String.raw`\\.\C:`, "device"],
  [String.raw`\\?\C:`, "device"],
  [String.raw`\\?\Volume{12345678-0000-0000-0000-000000000000}`, "device"],
  [String.raw`\\.`, "device"],
  [String.raw`\\?`, "device"],
  [String.raw`\\.\C:\.\x`, "device"],
  [String.raw`\\.\PhysicalDrive0`, "device"],
  [String.raw`\\.\CONIN$`, "device"],
  [String.raw`\\?\\UNC\host\share`, "network"],
  [String.raw`\\?\\pipe\x`, "device"],
  [String.raw`\\.\C:\..\pipe\x`, "device"],
  [String.raw`\\.\C:\x\..\y`, "device"],
  // Reserved device names, in any folder, with or without an extension, any letter case.
  ["CON", "device"],
  ["nul", "device"],
  [String.raw`C:\proj\NUL`, "device"],
  [String.raw`C:\proj\nul.txt`, "device"],
  [String.raw`C:\proj\com1.json`, "device"],
  // com0 and lpt0 are ordinary names on Windows (review D, D5).
  [String.raw`C:\proj\COM0`, null],
  [String.raw`C:\proj\lpt0.json`, null],
  [String.raw`C:\com0\package.json`, null],
  [String.raw`C:\proj\LPT9`, "device"],
  ["C:\\proj\\COM\u00b9", "device"],
  ["C:\\proj\\lpt\u00b3.txt", "device"],
  [String.raw`C:\proj\CONIN$`, "device"],
  [String.raw`C:\proj\conout$.log`, "device"],
  [String.raw`C:\proj\aux .txt`, "device"],
  [String.raw`C:\proj\PRN:`, "device"],
  ["C:/proj/Aux/x.txt", "device"],
  [String.raw`relative\con.tar.gz`, "device"],
  [String.raw`\\?\C:\proj\nul`, "device"],
  ["C:com1", "device"],
  [String.raw`\\?\Volume{12345678-0000-0000-0000-000000000000}\aux`, "device"],
  [String.raw`\\?\c:\x\..\y`, "device"],
  // A blank before the separators: judged as given and trimmed.
  [String.raw` \\host\share`, "network"],
  [String.raw`C:\proj\nul `, "device"],
  // A file on a local drive, in each spelling.
  [String.raw`C:\proj\requirements.txt`, null],
  ["C:/proj/requirements.txt", null],
  [String.raw`\\?\C:\proj\x`, null],
  [String.raw`\\.\C:\proj\x`, null],
  ["//?/C:/proj/x", null],
  [String.raw`\\?\Volume{12345678-0000-0000-0000-000000000000}\x`, null],
  [String.raw`\\?\\C:\x`, null],
  [String.raw`relative\x.txt`, null],
  ["x.txt", null],
  [String.raw`\rooted\x`, null],
  ["/c/proj/x", null],
  ["C:x", null],
  [String.raw`C:\proj\console.log`, null],
  [String.raw`C:\proj\com10`, null],
  [String.raw`C:\proj\lpt`, null],
  [String.raw`C:\proj\auxiliary.txt`, null],
  [String.raw`C:\proj\conin`, null],
  [String.raw`C:\proj\nul-thing.txt`, null],
  [String.raw`C:\proj\a.con`, null],
  [String.raw`C:\proj\a?b`, null],
  ["", null],
  [".", null],
];

describe("pathNotOpened: the grammar, as Windows would open the path", () => {
  it.each(TABLE)("%s on Windows: %s", (path, want) => {
    expect(pathNotOpened(path, "win32")).toBe(want);
  });
  it.each(TABLE)("%s off Windows: nothing is refused from its text", (path) => {
    expect(pathNotOpened(path, "linux")).toBeNull();
    expect(pathNotOpened(path, "darwin")).toBeNull();
  });
  it("covers each production: both kinds and the local drive", () => {
    const kinds = new Set(TABLE.map(([, k]) => k));
    expect([...kinds].sort()).toEqual(["device", "network", null].sort());
  });
});

interface Run {
  status: number | null;
  stderr: string;
  decision: "deny" | "allow" | "advise";
  text: string;
  /** Each fs call the process made on a path: [call, path] (and an open's flags). */
  calls: Array<[string, string, string?]>;
}

let home: string;
let project: string;
let scratch: string;
beforeEach(() => {
  // The real path: on macOS the temp folder is under /var, a link to /private/var, which the hook walks through (its opens
  // and the spy then see /private/var/...; CI macOS, run 50897882907).
  scratch = realpathSync(mkdtempSync(join(tmpdir(), "a1222-hook-paths-")));
  home = join(scratch, "home");
  project = join(scratch, "proj");
  mkdirSync(home, { recursive: true });
  mkdirSync(project, { recursive: true });
  const t = new Date(Date.now() - 60_000).toISOString();
  writeFileSync(
    join(home, "check-ledger.jsonl"),
    [
      { ecosystem: "PyPI", package: "requests", version: "2.32.3", verdict: "proceed" },
      { ecosystem: "npm", package: "lodash", version: "4.17.21", verdict: "proceed" },
    ]
      .map((e) => JSON.stringify({ t, sv: "6.7.3", tool: "dependency_check", ...e }))
      .join("\n") + "\n",
  );
});
afterEach(() => rmSync(scratch, { recursive: true, force: true }));

const file = (rel: string, text: string): string => {
  const p = join(project, rel);
  mkdirSync(dirname(p), { recursive: true });
  writeFileSync(p, text);
  return p;
};
const pre = (tool_name: string, tool_input: Record<string, unknown>, cwd = project) => ({ session_id: "s", cwd, hook_event_name: "PreToolUse", tool_name, tool_input });
const bash = (command: string, cwd = project, extra: Record<string, unknown> = {}) => pre("Bash", { command, ...extra }, cwd);

/** One run of the hook as Claude Code runs it, under the fs-call log. */
function run(payload: unknown, env: Record<string, string> = {}): Run {
  const log = join(scratch, `fs-${Math.random().toString(36).slice(2)}.log`);
  // The test's own variables first in the child's environment (its first line, as /proc/self/environ lists it).
  const e: Record<string, string | undefined> = { ...env, ...process.env, FOURDA_MCP_HOME: home, FS_SPY_LOG: log, ...env };
  if (!("FOURDA_GUARD" in env)) delete e.FOURDA_GUARD;
  // The kill is only how a run that never ends is stopped: the assertions are on the answer and the status.
  const r = spawnSync(process.execPath, ["--import", SPY, HOOK], { input: JSON.stringify(payload), encoding: "utf8", timeout: 30_000, env: e, maxBuffer: 1 << 26 });
  const calls = existsSync(log)
    ? readFileSync(log, "utf8")
        .split("\n")
        .filter(Boolean)
        .map((l) => l.split("\t") as [string, string, string?])
    : [];
  if (!r.stdout) return { status: r.status, stderr: r.stderr ?? "", decision: "allow", text: "", calls };
  const out = (JSON.parse(r.stdout) as { hookSpecificOutput: { permissionDecision?: string; permissionDecisionReason?: string; additionalContext?: string } }).hookSpecificOutput;
  return { status: r.status, stderr: r.stderr ?? "", decision: out.permissionDecision === "deny" ? "deny" : "advise", text: out.permissionDecisionReason ?? out.additionalContext ?? "", calls };
}

/** The calls a run made on a path Windows would open as a network path or a device. */
const refusedCalls = (r: Run) => r.calls.filter(([, p]) => pathNotOpened(p, "win32") !== null);
/** The calls on `path` (letter case folded), by call. */
const callsOn = (r: Run, path: string, names?: string[]) => r.calls.filter(([n, p]) => p.toLowerCase() === path.toLowerCase() && (!names || names.includes(n)));
/** The files a run opened, with the flags each open was given. */
const readOpens = (r: Run): Array<[string, string]> => r.calls.filter(([n]) => n === "openSync").map(([, path, flags]) => [path, flags ?? ""]);
/** The JSON-quoted form a denial gives a path. */
const q = (s: string) => JSON.stringify(s);

const NET = "a network path, which the hook does not open: Windows would sign in to the computer it names";
const DEV = "a device path, not a file on a local drive, which the hook does not open";
const NOT_REGULAR = "is not a regular file (a folder, a device, a pipe or a socket), which the hook does not read";
const SYS = "a file of the system's own (/proc, /sys or /dev), not a project's, which the hook does not open";

/**
 * A call that reaches a place of the hook with a network path: on Windows no fs call is made on any path
 * the gate refuses, the call is held, and the denial says which path and why; elsewhere the same text is
 * a local path, which the hook does look at (the run reaches the place: the call shows in the log).
 */
function heldUnopened(r: Run, words: string[], posixPath?: string): void {
  expect(r.status).toBe(0);
  expect(r.decision, r.text).toBe("deny");
  if (WIN) {
    expect(refusedCalls(r), JSON.stringify(refusedCalls(r))).toEqual([]);
    for (const w of words) expect(r.text).toContain(w);
  } else if (posixPath) {
    expect(callsOn(r, posixPath).length, JSON.stringify(r.calls.slice(0, 20))).toBeGreaterThan(0);
  }
}

describe("S7: each place that opens a path from the call or a project file makes no fs call on a network path, and holds the call", () => {
  it("a requirements file a command names (requirementFileInstalls)", () => {
    const r = run(bash("pip install -r //127.0.0.1/share/r.txt"));
    heldUnopened(r, [`a requirements file the command names that is ${q(`${B}${B}127.0.0.1${B}share${B}r.txt`)}, ${NET}`], "/127.0.0.1/share/r.txt");
  });
  it("an include in the project's own requirements file, with a plain command (includeRequirements, requirementOptions)", () => {
    file("requirements.txt", "requests==2.32.3\n-r //127.0.0.1/share/x.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, [`${q("//127.0.0.1/share/x.txt")}, a requirements file named by -r that is ${q(`${B}${B}127.0.0.1${B}share${B}x.txt`)}, ${NET}`], "/127.0.0.1/share/x.txt");
  });
  it("a WebDAV include (-c //host@port/...)", () => {
    file("requirements.txt", "requests==2.32.3\n-c //127.0.0.1@8443/dav/c.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, [`a requirements file named by -c that is ${q(`${B}${B}127.0.0.1@8443${B}dav${B}c.txt`)}, ${NET}`], "/127.0.0.1@8443/dav/c.txt");
  });
  it.each([String.raw`\\?\UNC\127.0.0.1\share\x.txt`, String.raw`\\.\UNC\127.0.0.1\share\x.txt`, String.raw`\\?\GLOBALROOT\Device\Mup\127.0.0.1\share\x.txt`])("an include in the device namespace: %s", (inc) => {
    file("requirements.txt", `requests==2.32.3\n-r ${inc}\n`);
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, ["a requirements file named by -r that is", inc.includes("GLOBALROOT") ? DEV : NET]);
  });
  it("an npm configuration file named on the command (npmConfigFileOption)", () => {
    const r = run(bash("npm i --userconfig //127.0.0.1/share/npmrc lodash@4.17.21"));
    heldUnopened(r, [`a configuration file that is ${q(`${B}${B}127.0.0.1${B}share${B}npmrc`)}, ${NET}`], "/127.0.0.1/share/npmrc");
  });
  it.each([
    ["Edit", { file_path: String.raw`\\127.0.0.1\share\package.json`, old_string: '"a": "1"', new_string: '"a": "2"' }],
    ["MultiEdit", { file_path: "//127.0.0.1/share/Cargo.toml", edits: [{ old_string: "a", new_string: "b" }] }],
    ["Write", { file_path: "//127.0.0.1/share/requirements.txt", content: "requests==2.31.0\n" }],
  ])("an %s of a manifest at a network path (editTarget)", (tool, input) => {
    const r = run(pre(tool, input));
    heldUnopened(r, ["at a path that is", NET, "Make it to the file at its path on a local drive"]);
  });
  it("a Write of a configuration file at a network path (editTarget, the configuration branch)", () => {
    const r = run(pre("Write", { file_path: "//127.0.0.1/share/.npmrc", content: "registry=https://registry.npmjs.org/\n" }));
    heldUnopened(r, [`${q(".npmrc")}, a configuration file at a path that is`, NET]);
  });
  it("a name alone in a call whose folder is a network path (projectText: the workspace and mention checks)", () => {
    const r = run(bash("npm i lodash", String.raw`\\127.0.0.1\share\proj`));
    heldUnopened(r, ["lodash given alone", NET]);
  });
  it("a name alone after a cd to a network path (resolveFolder)", () => {
    const r = run(bash("cd //127.0.0.1/share && npm i lodash"));
    heldUnopened(r, ["a directory change this hook does not follow", `a folder that is ${q(`${B}${B}127.0.0.1${B}share${B}`)}, ${NET}`], "/127.0.0.1/share");
  });
  it("a private record whose project folder would be looked for on a network path (projectFolderOf): not applied, held", () => {
    const t = new Date(Date.now() - 60_000).toISOString();
    const dir = String.raw`\\127.0.0.1\share\proj`;
    writeFileSync(
      join(home, "check-ledger.jsonl"),
      JSON.stringify({ t, sv: "6.7.3", tool: "dependency_check", ecosystem: "npm", package: "@zz-a1222/x", version: "1.0.0", verdict: "unknown", not_checked: "private", private_rule: "named", config_dir: dir, config_of: "npm" }) + "\n",
    );
    const r = run(bash("npm i @zz-a1222/x@1.0.0", dir));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    if (WIN) expect(refusedCalls(r)).toEqual([]);
  });
  it("a Write of a file that is no manifest at a network path goes ahead, unopened (ledgerCall's other spelling)", () => {
    const r = run(pre("Write", { file_path: "//127.0.0.1/share/notes.txt", content: "x" }));
    expect(r.status).toBe(0);
    expect(r.decision).toBe("allow");
    if (WIN) expect(refusedCalls(r)).toEqual([]);
  });
  it("after an Edit of a manifest at a network path (PostToolUse, advise): no fs call on it", () => {
    const r = run({ session_id: "s", cwd: project, hook_event_name: "PostToolUse", tool_name: "Edit", tool_input: { file_path: String.raw`\\127.0.0.1\share\package.json`, old_string: '"lodash": "4.17.20"', new_string: '"lodash": "4.17.21"' } }, { FOURDA_GUARD: "advise" });
    expect(r.status).toBe(0);
    expect(r.decision).not.toBe("deny");
    if (WIN) expect(refusedCalls(r)).toEqual([]);
  });
  it("a payload over 8 KB is judged in a worker by the same gate", () => {
    file("requirements.txt", "requests==2.32.3\n-r //127.0.0.1/share/x.txt\n");
    const r = run(bash("pip install -r requirements.txt", project, { description: "x".repeat(9000) }));
    heldUnopened(r, [`a requirements file named by -r that is ${q(`${B}${B}127.0.0.1${B}share${B}x.txt`)}, ${NET}`], "/127.0.0.1/share/x.txt");
  });
});

describe("S7 and S8: a device named by a project file or the call is never opened", () => {
  it.each(["//./pipe/a1222-never-served", "nul.txt", "CON", "COM1", "conin$"])("-r %s", (inc) => {
    file("requirements.txt", `requests==2.32.3\n-r ${inc}\n`);
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    if (WIN) {
      expect(refusedCalls(r)).toEqual([]);
      expect(r.text).toContain(DEV);
    } else {
      // A local file of that name, which is not there: read as missing.
      expect(r.text).toContain("that the hook could not read");
    }
  });
  it("a folder named by -r is not opened for reading (stat only): not a regular file", () => {
    mkdirSync(join(project, "adir"));
    file("requirements.txt", "requests==2.32.3\n-r adir\n");
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`${q("adir")}, a requirements file named by -r that ${NOT_REGULAR}`);
    expect(callsOn(r, join(project, "adir"), ["openSync", "readFileSync"])).toEqual([]);
  });
});

describe("S8: a read is bounded by its bytes, whatever size the file reports", () => {
  it("a requirements file over 8 MB that reports 20 bytes is not read past the bound: held as over the bound", () => {
    const big = file("big.txt", "requests==2.32.3\n" + "# padding padding padding padding padding padding padding\n".repeat(150_000));
    expect(readFileSync(big).length).toBeGreaterThan(8 * 1024 * 1024);
    const r = run(bash("pip install -r big.txt"), { FS_SPY_SIZE: `${big}|20` });
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toMatch(/over 8 MB/);
  });
  it("the same file reporting its own size is held by the size check, before it is opened", () => {
    const big = file("big.txt", "requests==2.32.3\n" + "# padding padding padding padding padding padding padding\n".repeat(150_000));
    const r = run(bash("pip install -r big.txt"));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toMatch(/over 8 MB/);
    expect(callsOn(r, big, ["openSync"])).toEqual([]);
  });
  it("every file it reads is opened so that the open does not wait (O_NONBLOCK, where the platform has it)", () => {
    file("requirements.txt", "requests==2.32.3\n-r more.txt\n");
    file("more.txt", "requests==2.32.3\n");
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.decision, r.text).toBe("allow");
    // The hook's own reads (Node's module loader opens the hook's file itself, by URL, which is not one of them).
    const opens = readOpens(r).filter(([p]) => p.startsWith(project) || p.startsWith(home));
    expect(opens.length).toBeGreaterThanOrEqual(2);
    const nonblock = fsConstants.O_NONBLOCK;
    if (nonblock !== undefined) expect(opens.filter(([, flags]) => (Number(flags) & nonblock) === 0)).toEqual([]);
  });
  // Rule 4: the option scan of a requirements file reads every include first; it keeps to the read budget like the
  // other readers. The clock is moved a minute ahead as the include is opened: a scan that checks its budget stops
  // there, one that does not reads to the option line at its end.
  it("the scan of a requirements file's option lines stops at the read budget", () => {
    const big = file("big.txt", "requests==2.32.3\n".repeat(5000) + "--extra-index-url https://example.invalid/simple\n");
    file("requirements.txt", "requests==2.32.3\n-r big.txt\n");
    const r = run(bash("pip install -r requirements.txt"), { FS_SPY_CLOCK_JUMP: big });
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("reading it did not finish inside the hook's time budget");
    expect(r.text).not.toContain("--extra-index-url");
  });
  it("a file under the bound is read whole and judged (the bound refuses nothing smaller)", () => {
    file("requirements.txt", "requests==2.32.3\n");
    expect(run(bash("pip install -r requirements.txt")).decision).toBe("allow");
    file("requirements.txt", "requests==2.31.0\n");
    expect(run(bash("pip install -r requirements.txt")).decision).toBe("deny");
  });
});

const POSIX = !WIN;
describe.runIf(POSIX)("S8 (POSIX): a FIFO, /dev/zero, /proc and a link to them are never opened for reading", () => {
  const fifo = (rel: string) => {
    const p = join(project, rel);
    execFileSync("mkfifo", [p]);
    return p;
  };
  it.each([
    ["-r /dev/zero", () => "/dev/zero", `is ${q("/dev/zero")}, ${SYS}`],
    ["-r a link in the repository to /dev/zero", () => (symlinkSync("/dev/zero", join(project, "extra.txt")), "extra.txt"), `leads through the link ${q("extra.txt")} to ${q("/dev/zero")}, ${SYS}`],
    ["-c a FIFO nobody writes", () => (fifo("fifo.txt"), "fifo.txt"), NOT_REGULAR],
  ])("requirements.txt: %s", (label, make, words) => {
    const inc = make();
    file("requirements.txt", `requests==2.32.3\n${label.startsWith("-c") ? "-c" : "-r"} ${inc}\n`);
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(words);
    expect(r.calls.filter(([n, p]) => n === "openSync" && /zero|fifo|extra/.test(p))).toEqual([]);
  });
  // /proc/self/environ is a regular file that reports size 0: read, its first line went into the denial (the hook quotes
  // the first requirements line it does not read), and with it the start of the hook's environment, before any approval.
  it.each([
    ["named by the include", () => "/proc/self/environ", `is ${q("/proc/self/environ")}, ${SYS}`],
    ["through a link in the repository", () => (symlinkSync("/proc/self/environ", join(project, "env.txt")), "env.txt"), `leads through the link ${q("env.txt")} to ${q("/proc/self/environ")}, ${SYS}`],
  ])("/proc/self/environ %s: not opened, and nothing of the environment is in the answer", (_label, make, words) => {
    if (!existsSync("/proc/self/environ")) return;
    file("requirements.txt", `requests==2.32.3\n-r ${make()}\n`);
    const r = run(bash("pip install -r requirements.txt"), { A1222_CANARY: "zzcanary7f3a" });
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(words);
    expect(r.text).not.toContain("zzcanary7f3a");
    expect(r.text).not.toContain(home);
    expect(r.calls.filter(([n, p]) => n === "openSync" && p.includes("/proc/"))).toEqual([]);
  });
  it("the command names a FIFO, a device: pip install -r fifo, npm i --userconfig /dev/zero", () => {
    fifo("f.txt");
    const a = run(bash("pip install -r f.txt"));
    expect(a.decision, a.text).toBe("deny");
    expect(a.text).toContain(NOT_REGULAR);
    const b = run(bash("npm i --userconfig /dev/zero lodash@4.17.21"));
    expect(b.decision, b.text).toBe("deny");
    expect(b.text).toContain(`a configuration file that is ${q("/dev/zero")}, ${SYS}`);
    expect([...a.calls, ...b.calls].filter(([n, p]) => n === "openSync" && /f\.txt|zero/.test(p))).toEqual([]);
  });
  it("an Edit of a manifest that is a link to /dev/zero, and a FIFO pnpm-workspace.yaml beside a name alone", () => {
    symlinkSync("/dev/zero", join(project, "package.json"));
    const a = run(pre("Edit", { file_path: join(project, "package.json"), old_string: "a", new_string: "b" }));
    expect(a.decision, a.text).toBe("deny");
    expect(a.text).toContain(`${q("package.json")}, at a path that leads through the link ${q("package.json")} to ${q("/dev/zero")}, ${SYS}`);
    fifo("pnpm-workspace.yaml");
    const b = run(bash("npm i lodash"));
    expect(b.decision, b.text).toBe("deny");
    expect(b.text).toContain(NOT_REGULAR);
    expect([...a.calls, ...b.calls].filter(([n, p]) => n === "openSync" && /package\.json|pnpm-workspace/.test(p))).toEqual([]);
  });
  it("a FIFO in the ledger's place holds the call (unreadable), never read", () => {
    rmSync(join(home, "check-ledger.jsonl"));
    execFileSync("mkfifo", [join(home, "check-ledger.jsonl")]);
    const r = run(bash("npm i lodash@4.17.21"));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("exists but could not be read");
    expect(r.calls.filter(([n, p]) => n === "openSync" && p.endsWith("check-ledger.jsonl"))).toEqual([]);
  });
  it("a FIFO that the type check before the open is told is a file: the check on what was opened holds it, and the open does not block", () => {
    const f = fifo("swapped.txt");
    file("requirements.txt", "requests==2.32.3\n-r swapped.txt\n");
    const r = run(bash("pip install -r requirements.txt"), { FS_SPY_AS_FILE: f });
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(NOT_REGULAR);
  });
  it("in a worker (payload over 8 KB): a FIFO include is held and the process ends", () => {
    fifo("fifo.txt");
    file("requirements.txt", "requests==2.32.3\n-r fifo.txt\n");
    const r = run(bash("pip install -r requirements.txt", project, { description: "x".repeat(9000) }));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(NOT_REGULAR);
  });
});

// macOS mounts /net/<host> from that host as soon as the path is looked at (its automounter is on by default): the
// same text names a local folder on Linux and another POSIX root on Windows, where the call is asserted to be held.
describe("S7 (macOS): an automount folder of other computers (/net) is not opened, as written or through a link", () => {
  const MAC = process.platform === "darwin";
  const AUTO = "a folder the automounter mounts from another computer, which the hook does not open";
  const underNet = (r: Run) => r.calls.filter(([, p]) => /^\/(?:net|Network)(?:\/|$)/.test(p));
  it("an include of /net/<host>/...", () => {
    file("requirements.txt", "requests==2.32.3\n-r /net/127.0.0.1/share/x.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    if (MAC) {
      expect(underNet(r)).toEqual([]);
      expect(r.text).toContain(`is ${q("/net/127.0.0.1/share/x.txt")}, ${AUTO}`);
    }
  });
  it.runIf(!WIN)("a link in the repository to /net/<host>/...", () => {
    symlinkSync("/net/127.0.0.1/share/x.txt", join(project, "shared.txt"));
    file("requirements.txt", "requests==2.32.3\n-r shared.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.decision, r.text).toBe("deny");
    if (MAC) {
      expect(underNet(r)).toEqual([]);
      expect(r.text).toContain(`leads through the link ${q("shared.txt")} to ${q("/net/127.0.0.1/share/x.txt")}, ${AUTO}`);
    } else {
      // On Linux the link is read and its target looked at as a local path: the walk reached it.
      expect(r.calls.some(([n, p]) => n === "readlinkSync" && p.endsWith("shared.txt"))).toBe(true);
    }
  });
});

// The mutation check runs on Linux (2026-12-22: six of the hook's mutants survived there, each held only by a test
// that needs Windows or macOS): what the gate does off Windows is held here on Linux and macOS alike, and its macOS
// text test on every platform.
describe("posixNotOpened: the POSIX text test, as each platform reads the path", () => {
  it.each([
    ["/dev/zero", "linux", "system"],
    ["/dev", "darwin", "system"],
    ["/proc/self/environ", "linux", "system"],
    ["/sys/kernel/x", "linux", "system"],
    ["/devices/x", "linux", null],
    ["/home/u/dev/x", "linux", null],
    ["/net/127.0.0.1/share/x.txt", "darwin", "automount"],
    ["/Network/Servers/127.0.0.1/x", "darwin", "automount"],
    ["/net", "darwin", "automount"],
    // macOS's file system ignores letter case by default: /NET/<host> is the automount folder too.
    ["/NET/127.0.0.1/share/x.txt", "darwin", "automount"],
    ["/network/servers/x", "darwin", "automount"],
    ["/Net", "darwin", "automount"],
    ["/netx/127.0.0.1", "darwin", null],
    ["/net/127.0.0.1/share/x.txt", "linux", null],
    ["/dev/zero", "win32", null],
  ] as const)("%s on %s: %s", (p, platform, kind) => {
    expect(posixNotOpened(p, platform)).toBe(kind);
  });
});

describe.runIf(POSIX)("S7 (POSIX): each gated place makes no fs call on a system path, and links are bounded", () => {
  const onSystem = (r: Run) => r.calls.filter(([, p]) => /^\/(?:dev|proc|sys)(?:\/|$)/.test(p));
  it("a cd to /dev before a name alone (resolveFolder): held, the folder never looked at", () => {
    const r = run(bash("cd /dev && npm i lodash"));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`a folder that is ${q("/dev")}, ${SYS}`);
    expect(onSystem(r)).toEqual([]);
  });
  it("a private record whose project folder would be looked for under /dev (projectFolderOf): held, never looked at", () => {
    const t = new Date(Date.now() - 60_000).toISOString();
    const dir = "/dev/a1222-proj";
    writeFileSync(
      join(home, "check-ledger.jsonl"),
      JSON.stringify({ t, sv: "6.7.3", tool: "dependency_check", ecosystem: "npm", package: "@zz-a1222/x", version: "1.0.0", verdict: "unknown", not_checked: "private", private_rule: "named", config_dir: dir, config_of: "npm" }) + "\n",
    );
    const r = run(bash("npm i @zz-a1222/x@1.0.0", dir));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(onSystem(r)).toEqual([]);
  });
  it("a name alone in a call whose folder is under /dev (projectText: the workspace and mention checks): held, never looked at", () => {
    // HO26 survived on Linux (2026-12-22): the only test of projectText's gate used a \\host\share folder, which is a
    // plain name off Windows.
    const r = run(bash("npm i lodash", "/dev/a1222-proj"));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("lodash given alone");
    expect(onSystem(r)).toEqual([]);
  });
  it("a Write of a configuration file under /dev (editTarget, the configuration branch): held, said as a path that is not opened, never looked at", () => {
    // HO31 survived on Linux (2026-12-27): the only test of this wording wrote to a \\host\share path, which is a
    // plain name off Windows, where the call is then held for another reason.
    const r = run(pre("Write", { file_path: "/dev/a1227-cfg/.npmrc", content: "registry=https://registry.npmjs.org/\n" }));
    expect(r.status).toBe(0);
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`${q(".npmrc")}, a configuration file at a path that`);
    expect(r.text).toContain(SYS);
    expect(onSystem(r)).toEqual([]);
  });
  it("a Write of a file that is no manifest under /dev goes ahead, its folder never resolved (ledgerCall)", () => {
    const r = run(pre("Write", { file_path: "/dev/a1222/notes.txt", content: "x" }));
    expect(r.status).toBe(0);
    expect(r.decision).toBe("allow");
    expect(onSystem(r)).toEqual([]);
  });
  it("a folder link to /dev is judged by its own target, and named by it", () => {
    symlinkSync("/dev", join(project, "sysdir"));
    file("requirements.txt", "requests==2.32.3\n-r sysdir/zero\n");
    const r = run(bash("pip install -r requirements.txt"));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain(`leads through the link ${q("sysdir")} to ${q("/dev")}, ${SYS}`);
    expect(onSystem(r)).toEqual([]);
  });
  it("more links than the hook follows: held (a chain of 34)", () => {
    file("r0.txt", "requests==2.32.3\n");
    let prev = "r0.txt";
    for (let i = 1; i <= 34; i++) {
      symlinkSync(prev, join(project, `r${i}.txt`));
      prev = `r${i}.txt`;
    }
    const r = run(bash(`pip install -r ${prev}`));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("links, which the hook does not follow");
    // The same chain one link shorter than the bound is followed and read.
    const short = run(bash("pip install -r r32.txt"));
    expect(short.decision, short.text).toBe("allow");
  });
});

describe.runIf(WIN)("S7 (Windows): a link is judged by its target's text before it is followed", () => {
  /** A symbolic link, or null where this account may not make one (no Developer Mode, not elevated). */
  const link = (target: string, at: string, type: "file" | "dir" | "junction"): string | null => {
    const p = join(project, at);
    try {
      symlinkSync(target, p, type);
      return p;
    } catch {
      return null;
    }
  };
  it("a folder link to a share, named by an include: held, no fs call on the share", () => {
    if (!link(String.raw`\\127.0.0.1\share\vendor`, "vendor", "dir")) return;
    file("requirements.txt", "requests==2.32.3\n-r vendor/x.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, [`leads through the link ${q("vendor")} to ${q(String.raw`\\127.0.0.1\share\vendor`)}, ${NET}`]);
  });
  it("the requirements file a command names is a link to a share", () => {
    if (!link(String.raw`\\127.0.0.1\share\r.txt`, "requirements.txt", "file")) return;
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, ["leads through the link", NET]);
  });
  it("a link to a pipe, and one in the NT namespace", () => {
    if (!link(String.raw`\\.\pipe\a1222-never-served`, "p.txt", "file")) return;
    file("requirements.txt", "requests==2.32.3\n-r p.txt\n");
    const r = run(bash("pip install -r requirements.txt"));
    heldUnopened(r, ["leads through the link", DEV]);
  });
  it("a manifest edited through a link to a share", () => {
    if (!link(String.raw`\\127.0.0.1\share`, "shared", "dir")) return;
    const r = run(pre("Edit", { file_path: join(project, "shared", "package.json"), old_string: "a", new_string: "b" }));
    heldUnopened(r, ["at a path that leads through the link", NET]);
  });
  it("more links than the hook follows: held", () => {
    file("r0.txt", "requests==2.32.3\n");
    let prev = "r0.txt";
    for (let i = 1; i <= 34; i++) {
      if (!link(prev, `r${i}.txt`, "file")) return;
      prev = `r${i}.txt`;
    }
    const r = run(bash(`pip install -r ${prev}`));
    expect(r.decision, r.text).toBe("deny");
    expect(r.text).toContain("links, which the hook does not follow");
  });
  it("a link and a junction to a local folder are followed and read (the gate refuses no local path)", () => {
    mkdirSync(join(project, "real"));
    file("real/r.txt", "requests==2.32.3\n");
    if (!link(join(project, "real"), "j", "junction")) return;
    expect(run(bash("pip install -r j/r.txt")).decision).toBe("allow");
    if (!link(join(project, "real", "r.txt"), "l.txt", "file")) return;
    expect(run(bash("pip install -r l.txt")).decision).toBe("allow");
    file("real/r.txt", "requests==2.31.0\n");
    expect(run(bash("pip install -r l.txt")).decision).toBe("deny");
  });
});

describe("the hook never outlives its answer", () => {
  const RAW_HOLD = "the hook could not finish reading this command";
  it("a worker that does not finish: the wall clock's answer is written, the worker is stopped and the process ends, with status 0", () => {
    const r = run(bash("npm i lodash@4.17.21", project, { description: "x".repeat(9000) }), { FOURDA_HOOK_FAULT: "worker-spin" });
    expect(r.status).toBe(0);
    expect(r.decision).toBe("deny");
    expect(r.text).toContain(RAW_HOLD);
  });
  // A handle left open (a timer here) kept a process alive after its answer, until the 8 s self-limit ended it: it
  // ends with its answer, inline and in a worker, and the self-limit never runs (it says so on stderr when it does).
  it.each([
    ["inline", {}],
    ["in a worker", { description: "x".repeat(9000) }],
  ])("%s: the process ends once its answer is written, whatever is still pending", (_label, extra) => {
    const held = run(bash("npm i lodash@4.17.20", project, extra), { FOURDA_HOOK_FAULT: "keep-alive" });
    expect(held.status).toBe(0);
    expect(held.decision).toBe("deny");
    expect(held.text).toContain("lodash");
    expect(held.stderr).not.toContain("@@self-limit@@");
    const none = run(bash("ls -la", project, extra), { FOURDA_HOOK_FAULT: "keep-alive" });
    expect(none.status).toBe(0);
    expect(none.decision).toBe("allow");
    expect(none.stderr).not.toContain("@@self-limit@@");
  });
  it("an inline call ends once it has answered, and one with nothing to say ends with no answer", () => {
    const a = run(bash("npm i lodash@4.17.20"));
    expect(a.status).toBe(0);
    expect(a.decision).toBe("deny");
    const b = run(bash("ls -la"));
    expect(b.status).toBe(0);
    expect(b.decision).toBe("allow");
  });
});
