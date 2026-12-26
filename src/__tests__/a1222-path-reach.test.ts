// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, S1 and S2: a path that, as Windows opens it, leaves this machine or names a
 * device is refused from its TEXT, before any filesystem call.
 *
 * - windowsPathReach (path-reach.ts) over every production of the Win32 path grammar, on every
 *   platform (pure text).
 * - project_path (vulnerability_scan, upgrade_planner, what_should_i_know): the five device-namespace
 *   spellings that passed networkPathProblem, every other spelling, and a local path that leads
 *   through a link to a share: refused with the sentence, ZERO filesystem calls on the path.
 * - what_should_i_know: `pip install -r <network path>` in the task, and an include a project file
 *   names: ZERO filesystem calls on it, and the answer says why the file was not read.
 *
 * The counting seam (helpers/fs-reach-seam.ts) records a refused call and does not perform it, so
 * a broken guard fails by count, never by the clock. Hosts are TEST-NET addresses (192.0.2.x).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";

import { leavesMachine, notOpenedWords, pathReach, setPathReachPlatformForTests, windowsPathReach, type PathReach } from "../path-reach.js";
import { refusedLinkOnPath } from "../path-links.js";
import { linkedPathProblem, networkPathProblem, resolveProjectScope, systemDirectoryProblem } from "../tools/project-scope.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { readProjectRequirements } from "../tools/briefing-command-check.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { following, installFsSeam, through } from "./helpers/fs-reach-seam.js";

const B = "\\";
const kind = (text: string, own?: string): PathReach["kind"] => windowsPathReach(text, own).kind;

/** [text, expected] over the grammar of path-reach.ts. */
const GRAMMAR: Array<[string, PathReach["kind"]]> = [
  // P1 drive absolute, P2 drive relative, P3 rooted, P4 relative
  ["C:\\x", "local"], ["c:/x/y", "local"], ["C:\\", "local"], ["C:x", "local"], ["c:x\\y", "local"],
  ["\\x", "local"], ["/x/y", "local"], ["x\\y", "local"], ["x/y", "local"], [".\\x", "local"], ["..\\x", "local"], ["", "local"],
  ["C:\\x. ", "local"], ["C:\\x\\..\\..\\y", "local"],
  // P5 UNC in every separator spelling, doubled separators, hosts of every form
  ["\\\\h\\s", "network"], ["//h/s", "network"], ["\\/h\\s", "network"], ["/\\h/s", "network"], ["\\\\\\h\\s", "network"], ["////h//s", "network"],
  ["\\\\h", "network"], ["\\\\", "network"], ["\\\\192.0.2.1\\share\\x", "network"], ["\\\\files.example.com\\s", "network"],
  ["\\\\fe80--1.ipv6-literal.net\\s", "network"], ["\\\\h@8443\\dav", "network"], ["\\\\h@SSL\\x", "network"], ["\\\\h@SSL@8443\\DavWWWRoot\\x", "network"],
  ["\\\\.x\\s", "network"], ["\\\\?x\\s", "network"], ["\\\\..\\s", "network"],
  ["  \\\\h\\s", "network"], ["\\\\h\\s  ", "network"], ["\t//h/s", "network"],
  // P5: this machine
  ["\\\\localhost\\c$\\x", "local"], ["//LOCALHOST/share", "local"], ["\\\\127.0.0.1\\C$\\src", "local"], ["\\\\::1\\s", "local"], ["\\\\wsl$\\Ubuntu\\home", "local"], ["\\\\wsl.localhost\\Debian\\x", "local"],
  ["\\\\localhost@8443\\dav", "network"], ["\\\\localhost.\\s", "network"], ["\\\\localhost\\..\\h\\s", "network"], ["\\\\localhost\\s\\...\\x", "network"], ["\\\\127.0.0.2\\s", "network"],
  // P6 device namespace: drive and volume paths are local
  ["\\\\?\\C:\\x", "local"], ["\\\\.\\C:\\x", "local"], ["//?/c:/x", "local"], ["\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\x", "local"], ["\\\\?\\C:\\", "local"],
  // P6c UNC through the device namespace, in every spelling the reviewer found and more
  ["\\\\?\\UNC\\h\\s", "network"], ["\\\\.\\UNC\\h\\s\\x", "network"], ["//./UNC/h/s/x", "network"], ["\\\\?\\\\UNC\\h\\s", "network"], ["\\\\?\\UNC\\\\h\\s", "network"],
  ["\\\\?\\unc\\h\\s", "network"], ["\\\\?/UNC/h/s", "network"], ["\\\\?\\UNC\\", "network"], ["\\\\.\\UNC\\localhost\\c$\\x", "local"], ["\\\\?\\UNC\\127.0.0.1\\c$", "local"],
  // P6d other device names, P7 device roots
  ["\\\\?\\GLOBALROOT\\Device\\Mup\\h\\s\\x", "device"], ["\\\\.\\GLOBALROOT\\Device\\Mup\\h", "device"], ["\\\\.\\pipe\\x", "device"], ["//./pipe/wkssvc", "device"], ["\\\\.\\mailslot\\x", "device"],
  ["\\\\.\\PhysicalDrive0", "device"], ["\\\\?\\HarddiskVolume1\\x", "device"], ["\\\\.\\CON", "device"], ["\\\\?\\C:", "device"], ["\\\\.\\C:", "device"], ["\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}", "device"],
  ["\\\\?\\UNC", "device"], ["\\\\?\\UNC.\\h\\s", "device"], ["\\\\?\\x", "device"], ["\\\\.", "device"], ["\\\\?", "device"], ["\\\\.\\", "device"],
  ["\\\\.\\C:\\..\\UNC\\h\\s", "device"], ["\\\\?\\C:\\x\\.\\y", "device"], ["\\\\?\\..\\h", "device"],
  // P8 NT object paths, judged as their \\?\ forms (review B, O1): a drive or a volume is local, UNC is its host's
  ["\\??\\UNC\\h\\s", "network"], ["/??/C:/x", "local"], ["\\??\\C:\\x", "local"], ["\\??\\GLOBALROOT\\x", "device"], ["\\??\\pipe\\x", "device"],
  // P9 DOS device names
  ["C:\\x\\con.txt", "device"], ["nul", "device"], ["NUL", "device"], ["C:com1", "device"], ["x\\LPT1.log", "device"], ["aux .txt", "device"], ["conin$", "device"], ["COM\u00b9", "device"],
  ["\\\\?\\C:\\x\\prn", "device"], ["C:\\console\\x", "local"], ["C:\\nullable", "local"], ["C:\\com10", "local"],
  // com0 and lpt0 are ordinary names on Windows (review D, D5): a project in a folder named com0 is read.
  ["C:\\com0\\package.json", "local"], ["C:\\x\\LPT0", "local"], ["com0.json", "local"], ["C:\\x\\com9", "device"],
  // POSIX paths as Windows reads them
  ["/home/me/app", "local"], ["/proc/self/environ", "local"],
];

describe("windowsPathReach: the Win32 path grammar, judged from text on every platform", () => {
  it.each(GRAMMAR)("%j is %s", (text, expected) => {
    expect(kind(text)).toBe(expected);
  });

  it("is case-insensitive and reads both separators in every production", () => {
    for (const [text, expected] of GRAMMAR) {
      for (const form of [text.toUpperCase(), text.toLowerCase(), text.replace(/\\/g, "/"), text.replace(/\//g, B)]) {
        // `\\?\` with forward slashes is normalised by Windows: still the device namespace; Volume{GUID} upper-cased stays one.
        expect(kind(form), form).toBe(expected);
      }
    }
  });

  it("this computer's own name is this machine; another name is not", () => {
    expect(kind("\\\\DEVBOX\\share\\repo", "DEVBOX")).toBe("local");
    expect(kind("\\\\devbox\\share\\repo", "DEVBOX")).toBe("local");
    expect(kind("\\\\?\\UNC\\devbox\\s", "DEVBOX")).toBe("local");
    expect(kind("\\\\DEVBOX2\\share", "DEVBOX")).toBe("network");
    expect(kind("\\\\DEVBOX\\share", "")).toBe("network");
    expect(kind("\\\\DEVBOX\\share")).toBe("network");
    expect(windowsPathReach("\\\\h@8443\\dav")).toEqual({ kind: "network", host: "h@8443" });
  });

  it("is a Windows rule: on POSIX every text is local (two leading slashes name a local path)", () => {
    for (const [text] of GRAMMAR) expect(pathReach(text, { platform: "linux" }).kind).toBe("local");
    expect(pathReach("\\\\.\\UNC\\h\\s", { platform: "win32", env: {} }).kind).toBe("network");
    expect(leavesMachine("//./pipe/x", { platform: "win32", env: {} })).toBe(true);
    expect(leavesMachine("//./pipe/x", { platform: "darwin", env: {} })).toBe(false);
  });

  it("says why nothing is opened", () => {
    expect(notOpenedWords({ kind: "network", host: "h" })).toBe("is a network path on another machine, so it is not opened: reading it would sign in to that machine with your Windows credentials");
    expect(notOpenedWords({ kind: "device", name: "pipe" })).toBe("is a Windows device-namespace path (it can name a device, a pipe or another machine), so it is not opened");
    expect(notOpenedWords({ kind: "local" })).toBeNull();
  });
});

const HOST = "192.0.2.1";
/** The spellings of one share on a TEST-NET host that project_path and a task may carry. */
const NETWORK_FORMS = [
  `${B}${B}${HOST}${B}share${B}proj`,
  `//${HOST}/share/proj`,
  `${B}${B}.${B}UNC${B}${HOST}${B}share${B}proj`,
  `//./UNC/${HOST}/share/proj`,
  `${B}${B}?${B}GLOBALROOT${B}Device${B}Mup${B}${HOST}${B}share${B}proj`,
  `${B}${B}?${B}${B}UNC${B}${HOST}${B}share${B}proj`,
  `${B}${B}?${B}UNC${B}${B}${HOST}${B}share${B}proj`,
  `${B}${B}${HOST}@8443${B}dav${B}proj`,
  `${B}/${HOST}${B}share${B}proj`,
];
/** A call on the share: its path names the host (a local path below the test's own project that merely contains the address is not one). */
const onHost = (p: string) => p.includes(HOST);
const onHostOutside = (dir: string) => (p: string) => onHost(p) && !through(p, dir);

describe("S2: project_path in every network or device spelling is refused before anything is opened", () => {
  beforeAll(() => setPathReachPlatformForTests("win32"));
  afterAll(() => setPathReachPlatformForTests(null));

  it.each(NETWORK_FORMS)("networkPathProblem refuses %j", (p) => {
    const why = networkPathProblem(p, { platform: "win32", env: {} });
    expect(why).toMatch(/^".*" is a (network path on another machine|Windows device-namespace path \(it can name a device, a pipe or another machine\)), not a local project, so it is not opened/);
    expect(systemDirectoryProblem(p, { platform: "win32", env: {} })).toBe(why);
  });

  it.each(NETWORK_FORMS)("resolveProjectScope (upgrade_planner, what_should_i_know) makes no filesystem call on %j", (p) => {
    const seam = installFsSeam(onHost);
    try {
      const scope = resolveProjectScope(p);
      expect(scope.kind).toBe("error");
      expect(scope.kind === "error" && scope.error).toMatch(/^project_path ".*" is a (network path on another machine|Windows device-namespace path).*so it is not opened/);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
  });
});

describe("S1 and S2 through the tools", () => {
  let h: Harness;
  let live: Awaited<ReturnType<Harness["live"]>> | null = null;
  beforeAll(() => setPathReachPlatformForTests("win32"));
  afterAll(() => setPathReachPlatformForTests(null));
  beforeEach(() => {
    h = createHarness();
    h.PYPI.flask = { "3.0.3": {} };
  });
  afterEach(() => {
    live = null;
    h.dispose();
  });
  const brief = async (args: Record<string, unknown>) => {
    live ??= await h.live();
    return (await executeWhatShouldIKnow(null, { project_path: h.dir, ...args } as never, live)) as Record<string, any>;
  };

  it.each(NETWORK_FORMS)("vulnerability_scan and what_should_i_know refuse project_path %j with no filesystem call on it", async (p) => {
    h.npmProject({}, {}, {});
    const l = await h.live();
    const seam = installFsSeam(onHostOutside(h.dir));
    let scan: Record<string, any>;
    let threw = "";
    try {
      scan = (await (await import("../tools/vulnerability-scan.js")).executeVulnerabilityScan(null, { project_path: p }, l)) as Record<string, any>;
      try {
        await executeWhatShouldIKnow(null, { task: "add a logger", project_path: p } as never, l);
      } catch (error) {
        threw = (error as Error).message;
      }
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(scan!.error).toMatch(/^project_path ".*" is a (network path on another machine|Windows device-namespace path).*so it is not opened/);
    expect(threw).toMatch(/^project_path ".*" is a (network path on another machine|Windows device-namespace path).*so it is not opened/);
  });

  it.each(NETWORK_FORMS)("what_should_i_know: `pip install -r %s` makes no filesystem call on the file, and says why it was not read", async (p) => {
    h.write("requirements.txt", "flask==3.0.3\n");
    live = await h.live();
    const seam = installFsSeam(onHostOutside(h.dir));
    let r: Record<string, any>;
    try {
      r = await brief({ task: `pip install -r ${p}`, packages: [] });
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(r!.delegation_assessment.reason).toMatch(/the requirements file ".*" is a (network path on another machine, so it is not opened: reading it would sign in to that machine with your Windows credentials|Windows device-namespace path)/);
    expect(r!.delegation_assessment.level).not.toBe("safe_to_delegate");
  });

  it("an include a project file names (`-r \\\\host\\share\\x.txt` inside requirements.txt) is not opened either", async () => {
    h.write("requirements.txt", `flask==3.0.3\n-r ${B}${B}${HOST}${B}share${B}x.txt\n-c //./UNC/${HOST}/share/c.txt\n`);
    live = await h.live();
    const seam = installFsSeam(onHostOutside(h.dir));
    let r: Record<string, any>;
    try {
      r = await brief({ task: "pip install -r requirements.txt", packages: [] });
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    // The path is shown escaped by the answer's own screen (shell-safe.ts); the reason is the network sentence.
    expect(r!.delegation_assessment.reason).toMatch(/the requirements file "[^"]*192\.0\.2\.1[^"]*x\.txt" is a network path on another machine, so it is not opened: reading it would sign in to that machine with your Windows credentials/);
    expect(r!.delegation_assessment.level).not.toBe("safe_to_delegate");
  });

  it("readProjectRequirements: a path outside the project is refused before any filesystem call; one inside is read", () => {
    h.write("req.txt", "flask==3.0.3\n");
    const outside = path.resolve(h.dir, "..", "elsewhere.txt");
    const seam = installFsSeam((p) => !p.toLowerCase().startsWith(h.dir.toLowerCase()) && /elsewhere/.test(p));
    try {
      expect(readProjectRequirements(h.dir, outside)).toEqual({ why: "outside" });
      expect(readProjectRequirements(h.dir, "../elsewhere.txt")).toEqual({ why: "outside" });
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(readProjectRequirements(h.dir, "req.txt")).toBe("flask==3.0.3\n");
    // Judged as written too: an NT object path resolves to a rooted local path, and is still said for what it is (a share).
    expect(readProjectRequirements(h.dir, "\\??\\UNC\\192.0.2.1\\s\\x")).toEqual({ why: "network", words: expect.stringMatching(/is a network path on another machine, so it is not opened/) });
    expect(readProjectRequirements(h.dir, "missing.txt")).toEqual({ why: "unreadable" });
  });
});

describe("S2/S1: a local path that leads through a link to a share is refused from the link's text", () => {
  let dir: string;
  let link: string;
  let linked = false;
  const target = `${B}${B}${HOST}${B}share${B}proj`;
  beforeAll(() => {
    setPathReachPlatformForTests("win32");
    // The real path: on macOS the temp folder is under /var, itself a link to /private/var (one more hop per link).
    dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-link-")));
    fs.writeFileSync(path.join(dir, "package.json"), "{}");
    link = path.join(dir, "vendor-shared");
    try {
      // Creating a link does not open its target. Windows needs the symbolic-link privilege (CI's runners have it).
      fs.symlinkSync(target, link, "dir");
      linked = true;
    } catch {
      linked = false;
    }
  });
  afterAll(() => {
    setPathReachPlatformForTests(null);
    fs.rmSync(dir, { recursive: true, force: true });
  });
  /** A call that would follow the link (anything but lstat and readlink on it), or a call on the host itself. */
  const followsLink = (p: string, fn: string) => onHost(p) || (through(p, link) && (following(fn) || !through(link, p)));

  it("refusedLinkOnPath names the link and its target, opening nothing through it", () => {
    if (!linked) {
      // No symbolic-link right on this account: the text the link would carry is still refused.
      expect(pathReach(target).kind).toBe("network");
      return;
    }
    const seam = installFsSeam(followsLink);
    try {
      expect(refusedLinkOnPath(path.join(link, "sub", "x"), { below: dir })).toEqual({ link, target, reach: { kind: "network", host: HOST } });
      expect(refusedLinkOnPath(path.join(dir, "package.json"), { below: dir })).toBeNull();
      expect(linkedPathProblem(path.join(link, "sub"))).toMatch(/is not opened: the link .*vendor-shared leads to ".*", a network path on another machine: following it would sign in to that machine with your Windows credentials, so it is not followed/);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
  });

  it("project_path through the link: refused, no call follows it", async () => {
    if (!linked) {
      expect(pathReach(target).kind).toBe("network");
      return;
    }
    const seam = installFsSeam(followsLink);
    let scope;
    try {
      scope = resolveProjectScope(link);
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(scope.kind === "error" && scope.error).toMatch(/^project_path ".*vendor-shared" is not opened: the link .* leads to ".*192\.0\.2\.1.*", a network path on another machine/);
  });

  it("vulnerability_scan with project_path through the link: refused, no call follows it", async () => {
    if (!linked) {
      expect(pathReach(target).kind).toBe("network");
      return;
    }
    const { executeVulnerabilityScan } = await import("../tools/vulnerability-scan.js");
    const { LiveIntelligence } = await import("../live/index.js");
    const live = new LiveIntelligence(null);
    const seam = installFsSeam(followsLink);
    let scan: Record<string, any>;
    try {
      scan = (await executeVulnerabilityScan(null, { project_path: path.join(link, "sub") }, live)) as Record<string, any>;
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(scan!.error).toMatch(/^project_path ".*sub" is not opened: the link .*vendor-shared leads to ".*", a network path on another machine/);
  });

  it("a chain of more links than MAX_LINK_HOPS is not followed (and is said)", () => {
    // The real path: on macOS os.tmpdir() is under /var, a link to /private/var, and every absolute target here would
    // pass it once more (CI run 50897882907, macOS: the 30-link chain counted 60 hops and was refused).
    const chain = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-chain-")));
    try {
      fs.mkdirSync(path.join(chain, "end"));
      let made = true;
      try {
        // l45 -> l44 -> ... -> l1 -> end: 45 links, local all the way.
        fs.symlinkSync(path.join(chain, "end"), path.join(chain, "l1"), "dir");
        for (let i = 2; i <= 45; i++) fs.symlinkSync(path.join(chain, `l${i - 1}`), path.join(chain, `l${i}`), "dir");
      } catch {
        made = false;
      }
      if (!made) return;
      expect(refusedLinkOnPath(path.join(chain, "l45", "x"), { below: chain })).toMatchObject({ link: expect.stringMatching(/l\d+$/), reach: null, why: "too_many_links" });
      expect(refusedLinkOnPath(path.join(chain, "l30", "x"), { below: chain })).toBeNull();
    } finally {
      fs.rmSync(chain, { recursive: true, force: true });
    }
  });

  it("a task's `pip install -r vendor-shared/req.txt`: not read, no call follows the link", () => {
    if (!linked) {
      expect(pathReach(target).kind).toBe("network");
      return;
    }
    const seam = installFsSeam(followsLink);
    let got;
    try {
      got = readProjectRequirements(dir, "vendor-shared/req.txt");
    } finally {
      seam.restore();
    }
    expect(seam.calls).toEqual([]);
    expect(got).toEqual({ why: "network", words: expect.stringMatching(/^the requirements file "vendor-shared\/req\.txt" is not read: the link .* leads to ".*", a network path on another machine/) });
  });
});
