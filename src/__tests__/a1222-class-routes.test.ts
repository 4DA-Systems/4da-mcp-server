// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, review B of the network-path round: the routes it proved, one by one, beside the class tests
 * (a1222-raw-calls-gate: every raw call judged or listed; a1222-link-class: every tool on a hostile project).
 *
 * - B1: cargo's root search loads an ancestor Cargo.toml in any spelling of its workspace table and follows a
 *   package's `workspace = "<path>"`; the judge read only a `[workspace]` header, so cargo was started and connected.
 * - B3: the judge listed a link child of a members glob (`vendor/*\/*`, `vendor/evil -> \\host\share`) before judging it.
 * - B5: `\\localhost\pipe\x` (also 127.0.0.1, this computer's name, `\\?\UNC\localhost\pipe\x`) is the named pipe
 *   `\\.\pipe\x`; it was read as a local path, and a read of it blocked the server for good. Read as a device now, and
 *   every project file is read through its descriptor after the descriptor's fstat says it is a regular file.
 * - O1: a link to `\\?\Volume{GUID}\x` reads back as `\??\Volume{GUID}\x` and refused a whole project: `\??\X:\`,
 *   `\??\Volume{GUID}\` and `\??\UNC\` are judged as their `\\?\` forms.
 * - project-fs.ts: a path whose own text is a share is never touched, whatever the reader.
 *
 * Hosts are TEST-NET; the counting seam does not perform a refused call. Windows rules run on every platform.
 */
import { spawn, execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests, windowsPathReach, type PathReach } from "../path-reach.js";
import { _forgetPlainFoldersForTests, refusedLinkOnPath } from "../path-links.js";
import { cargoPathProblem } from "../live/cargo-paths.js";
import { NotRegularFileError, readRegularFile, readRuleFile, readTextFile } from "../live/text-file.js";
import { PathNotFollowedError, projectExists, projectReadFileSync, projectStatSync } from "../project-fs.js";
import { following, installFsSeam } from "./helpers/fs-reach-seam.js";

const B = "\\";
const kind = (text: string, own?: string): PathReach["kind"] => windowsPathReach(text, own).kind;

let dir: string;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};
const links: string[] = [];
const link = (rel: string, target: string, type: "dir" | "file"): boolean => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  try {
    fs.symlinkSync(target, path.join(dir, rel), type);
    links.push(path.join(dir, rel));
    return true;
  } catch {
    return false;
  }
};
/** `p` is `link` or below it, compared as this platform's filesystem does (Linux: case matters; `venv/Lib` is not `venv/lib`). */
const under = (p: string, link: string): boolean => {
  const fold = (x: string) => {
    const t = x.replace(/\\/g, "/").replace(/\/+$/, "");
    return process.platform === "win32" || process.platform === "darwin" ? t.toLowerCase() : t;
  };
  const a = fold(p);
  const b = fold(link);
  return a === b || a.startsWith(`${b}/`);
};
const follows = (p: string, fn: string) => p.includes("192.0.2.1") || /[\\/]pipe[\\/]zq/i.test(p) || links.some((l) => under(p, l) && (following(fn) || !under(l, p)));
const counted = <T,>(run: () => T): { value: T; calls: string[] } => {
  const seam = installFsSeam(follows);
  try {
    return { value: run(), calls: seam.calls.map((c) => `${c.fn} ${c.path}`) };
  } finally {
    seam.restore();
  }
};

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-routes-")));
  links.length = 0;
  _forgetPlainFoldersForTests();
});
afterEach(() => {
  for (const l of links) fs.rmSync(l, { force: true, recursive: false });
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("B5: a pipe, mailslot or IPC$ share of this machine is a device, never a local path", () => {
  it.each([
    "\\\\localhost\\pipe\\wkssvc",
    "\\\\127.0.0.1\\pipe\\wkssvc",
    "\\\\::1\\pipe\\x",
    "//localhost/PIPE/wkssvc",
    "\\\\?\\UNC\\localhost\\pipe\\wkssvc",
    "\\\\.\\UNC\\127.0.0.1\\pipe\\x",
    "\\\\localhost\\mailslot\\x",
    "\\\\localhost\\IPC$",
    "\\\\LOCALHOST\\ipc$\\x",
    "\\\\localhost\\pipe",
    "\\\\localhost\\pipe.\\x",
    "\\\\localhost\\pipe \\x",
  ])("%s is a device", (text) => {
    expect(kind(text)).toBe("device");
  });

  it("this computer's own name too; other shares of this machine stay local", () => {
    expect(kind("\\\\DEVBOX\\pipe\\wkssvc", "DEVBOX")).toBe("device");
    expect(kind("\\\\devbox\\Mailslot\\m", "DEVBOX")).toBe("device");
    expect(windowsPathReach("\\\\localhost\\pipe\\x")).toEqual({ kind: "device", name: "pipe" });
    for (const text of ["\\\\localhost\\c$\\src", "\\\\127.0.0.1\\pipes\\x", "\\\\localhost\\pipeline\\x", "\\\\localhost\\share\\pipe\\x", "\\\\DEVBOX\\share\\pipe"]) expect([text, kind(text, "DEVBOX")]).toEqual([text, "local"]);
    // Another machine's share named pipe is that machine's: network, as every other share of it.
    expect(kind("\\\\192.0.2.1\\pipe\\x")).toBe("network");
  });

  it("a lockfile linked to this machine's pipe is not read by any reader, and nothing is opened through it", () => {
    if (!link("package-lock.json", "\\\\localhost\\pipe\\zq-a1222-routes", "file")) return;
    const file = path.join(dir, "package-lock.json");
    const got = counted(() => {
      const said: unknown[] = [];
      for (const read of [readTextFile, (f: string) => projectReadFileSync(f, "utf8")]) {
        try {
          said.push(read(file));
        } catch (error) {
          said.push((error as Error).message);
        }
      }
      said.push(readRuleFile(file), projectExists(file));
      return said;
    });
    expect(got.calls).toEqual([]);
    expect(got.value.slice(0, 2)).toEqual([expect.stringMatching(/leads to "\\\\localhost\\pipe\\zq-a1222-routes", a Windows device-namespace path/), expect.stringMatching(/leads to "\\\\localhost\\pipe\\zq-a1222-routes", a Windows device-namespace path/)]);
    expect(got.value[2]).toEqual({ state: "unreadable", reason: expect.stringMatching(/^is not read: the link .* a Windows device-namespace path/), unopened: true });
    expect(got.value[3]).toBe(false);
  });
});

describe("B5, the second guard: a file is read through its descriptor, after the descriptor's fstat says regular file", () => {
  it("a regular file is read whole, or its first bytes; a folder fails as readFileSync did (EISDIR)", () => {
    write("a.txt", "x".repeat(5000));
    expect(readRegularFile(path.join(dir, "a.txt")).length).toBe(5000);
    expect(readRegularFile(path.join(dir, "a.txt"), Number.POSITIVE_INFINITY, 10).toString()).toBe("xxxxxxxxxx");
    expect(() => readRegularFile(path.join(dir, "a.txt"), 100)).toThrow(/over the/);
    fs.mkdirSync(path.join(dir, "d"));
    expect(() => readRegularFile(path.join(dir, "d"))).toThrow(expect.objectContaining({ code: "EISDIR" }));
  });

  it.runIf(process.platform === "win32")("Windows: a named pipe whose server writes is refused by the descriptor's fstat, not read", async () => {
    // The pipe's server is another process, so the read (if it happened) would return its bytes instead of blocking.
    const name = `\\\\.\\pipe\\zq-a1222-fd-${process.pid}-${Date.now()}`;
    const server = spawn(process.execPath, ["-e", `require("net").createServer((s) => s.end("SECRET-FROM-PIPE")).listen(${JSON.stringify(name)}, () => process.stdout.write("up"))`], { stdio: ["ignore", "pipe", "ignore"] });
    try {
      await new Promise<void>((resolve, reject) => {
        server.stdout!.once("data", () => resolve());
        server.once("exit", () => reject(new Error("the pipe server ended")));
      });
      let said: unknown;
      try {
        said = readRegularFile(name).toString();
      } catch (error) {
        said = error;
      }
      expect(said).toBeInstanceOf(NotRegularFileError);
    } finally {
      server.kill();
    }
  });

  it.runIf(process.platform !== "win32")("POSIX: a FIFO is refused by the descriptor's fstat (opened without blocking), not read", () => {
    execFileSync("mkfifo", [path.join(dir, "fifo")]);
    expect(() => readRegularFile(path.join(dir, "fifo"))).toThrow(NotRegularFileError);
  });
});

describe("O1: an NT path to a drive, a volume or a share is judged as its \\\\?\\ form", () => {
  it.each([
    ["\\??\\C:\\x", "local"],
    ["/??/C:/x", "local"],
    ["\\??\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\x", "local"],
    ["\\??\\UNC\\h\\s", "network"],
    ["\\??\\UNC\\localhost\\c$\\x", "local"],
    ["\\??\\UNC\\localhost\\pipe\\x", "device"],
    ["\\??\\GLOBALROOT\\Device\\Mup\\h\\s", "device"],
    ["\\??\\pipe\\x", "device"],
    ["\\??\\C:", "device"],
    ["\\??\\Volume{01234567-89ab-cdef-0123-456789abcdef}", "device"],
    ["\\??\\C:\\..\\UNC\\h\\s", "device"],
    ["\\??\\", "device"],
    ["\\??", "device"],
    ["\\??\\C:\\x\\con.txt", "device"],
  ] as const)("%s is %s", (text, expected) => {
    expect(kind(text)).toBe(expected);
  });

  it.runIf(process.platform === "win32")("Windows: a link to a folder by its volume name is followed and judged past it (a link there to a share is refused)", () => {
    const vol = /\\\\\?\\Volume\{[0-9a-f-]+\}\\/i.exec(execFileSync("mountvol", [`${dir.slice(0, 2)}\\`, "/L"], { encoding: "utf8" }))?.[0];
    if (!vol) return;
    write("real/package.json", "{}");
    const target = `${vol}${dir.slice(3)}\\real`;
    if (!link("byvolume", target, "dir")) return;
    // readlink gives `\??\Volume{...}\...` back (O1): judged local, and followed.
    expect(fs.readlinkSync(path.join(dir, "byvolume"))).toMatch(/^\\\?\?\\Volume\{/i);
    expect(refusedLinkOnPath(path.join(dir, "byvolume", "package.json"))).toBeNull();
    expect(projectExists(path.join(dir, "byvolume", "package.json"))).toBe(true);
    // Past it, on that volume: a link to a share is refused (the next hop is judged where the volume path leads).
    if (!link("real/evil", `${B}${B}192.0.2.1${B}share${B}x`, "dir")) return;
    expect(refusedLinkOnPath(path.join(dir, "byvolume", "evil", "x.json"))).toMatchObject({ reach: { kind: "network", host: "192.0.2.1" } });
  });
});

describe("project-fs.ts: a path whose own text is a share or a device is never touched", () => {
  it.each([`${B}${B}192.0.2.1${B}share${B}x`, "//192.0.2.1/share/x", `${B}${B}?${B}UNC${B}192.0.2.1${B}s${B}x`, `${B}${B}localhost${B}pipe${B}zq-x`])("%s", (p) => {
    const got = counted(() => {
      const out: unknown[] = [projectExists(p), projectStatSync(p, { throwIfNoEntry: false })];
      for (const call of [() => projectStatSync(p), () => projectReadFileSync(p, "utf8")]) {
        try {
          out.push(call());
        } catch (error) {
          out.push(error instanceof PathNotFollowedError ? (error as PathNotFollowedError).code : String(error));
        }
      }
      // The readers of live/text-file.ts judge the text too (their lstat would open it).
      try {
        out.push(readTextFile(p));
      } catch (error) {
        out.push((error as Error).message);
      }
      out.push(readRuleFile(p));
      return out;
    });
    expect(got.calls).toEqual([]);
    expect(got.value.slice(0, 4)).toEqual([false, undefined, "ENOTFOLLOWED", "ENOTFOLLOWED"]);
    expect(got.value[4]).toMatch(/ is a (?:network path on another machine|Windows device-namespace path)/);
    expect(got.value[5]).toEqual({ state: "unreadable", reason: expect.stringMatching(/^is a (?:network path on another machine|Windows device-namespace path)/) });
  });
});

describe("B1: every Cargo.toml above the lockfile is judged, in every spelling of its workspace table", () => {
  const H = "//192.0.2.1/share/x";
  const pkg = (name: string) => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n`;
  it.each([
    ["a package's workspace pointer", `${pkg("top")}workspace = "${H}"\n`, "workspace"],
    ["workspace.members, a dotted key", `workspace.members = ["sub", "${H}"]\n`, "members"],
    ['["workspace"], a quoted header', `["workspace"]\nmembers = ["sub", "${H}"]\n`, "members"],
    ["[workspace.dependencies] only", `[workspace.dependencies]\nevil = { path = "${H}" }\n`, "path"],
    ["control: [workspace]", `[workspace]\nmembers = ["sub", "${H}"]\n`, "members"],
  ])("%s: cargo is not started", (_label, parent, key) => {
    fs.mkdirSync(path.join(dir, ".git"));
    write("Cargo.toml", parent);
    write("sub/Cargo.toml", `${pkg("sub")}\n[dependencies]\nitoa = "1.0.0"\n`);
    write("sub/Cargo.lock", "version = 3\n");
    expect(cargoPathProblem(path.join(dir, "sub"))).toBe(`"${H}" (\`${key}\` in ../Cargo.toml) is a network path on another machine, so cargo is not given it: reading it would sign in to that machine with your Windows credentials`);
  });

  it("an ancestor outside the repository is judged for network spellings only; an ordinary one does not stop cargo", () => {
    fs.mkdirSync(path.join(dir, "repo", ".git"), { recursive: true });
    write("Cargo.toml", `[package]\nname = "outer"\nversion = "0.1.0"\n[dependencies]\nlocal = { path = "../elsewhere" }\n`);
    write("repo/Cargo.toml", `[package]\nname = "app"\nversion = "0.1.0"\n`);
    write("repo/Cargo.lock", "version = 3\n");
    expect(cargoPathProblem(path.join(dir, "repo"))).toBeNull();
    write("Cargo.toml", `[package]\nname = "outer"\nversion = "0.1.0"\nworkspace = "${H}"\n`);
    expect(cargoPathProblem(path.join(dir, "repo"))).toMatch(/^"\/\/192\.0\.2\.1\/share\/x" \(`workspace` in \.\.\/Cargo\.toml\) is a network path/);
  });
});

describe("B3: a members glob is listed only after the folder it lists is judged", () => {
  it("vendor/*/* with vendor/evil a link to a share: nothing is listed through it, and cargo is not started", () => {
    fs.mkdirSync(path.join(dir, ".git"));
    write("Cargo.toml", '[workspace]\nmembers = ["crates/*", "vendor/*/*"]\n');
    write("Cargo.lock", "version = 3\n");
    write("crates/a/Cargo.toml", '[package]\nname = "a"\nversion = "0.1.0"\n');
    write("vendor/ok/b/Cargo.toml", '[package]\nname = "b"\nversion = "0.1.0"\n');
    if (!link("vendor/evil", `${B}${B}192.0.2.1${B}share${B}x`, "dir")) return;
    const got = counted(() => cargoPathProblem(dir));
    expect(got.calls).toEqual([]);
    expect(got.value).toMatch(/^"vendor\/\*\/\*" \(`members` in Cargo\.toml\) is not given to cargo: the link .*evil leads to "\\\\192\.0\.2\.1\\share\\x", a network path on another machine/);
  });
});
