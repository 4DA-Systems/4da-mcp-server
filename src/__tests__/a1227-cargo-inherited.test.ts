// SPDX-License-Identifier: Apache-2.0
/**
 * A dependency a Cargo member inherits from its workspace root (`x = { workspace = true }`) with no Cargo.lock, the
 * server started in the member: private when the root's `[workspace.dependencies]` says so, whatever way the root is
 * written and whether or not a `members` pattern names the member (review RA of 2026-12-27, finding 3; in 6.7.2 too).
 * Each layout, and which manifest is the root, was run with cargo 1.97 (`cargo metadata --offline --no-deps`).
 * Every request is recorded and refused: nothing leaves the process.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it, vi } from "vitest";
import { FourDADatabase } from "../db.js";
import type { FileSignature } from "../live/file-signature.js";
import { manifestPrivateSources } from "../live/private-packages.js";
import { dispatchTool } from "../tool-dispatch.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();

const pkg = (name: string, rest = "", head = "") => `[package]\nname = "zqp-${name}"\nversion = "0.1.0"\nedition = "2021"\n${head}\n${rest}`;
const PRIVATE = '{ version = "1", registry-index = "sparse+https://zq.invalid/index/" }';
const INHERITS = '[dependencies]\nzq-x = { workspace = true }\nzq-own = "1"\n';
const MEMBER = pkg("m", INHERITS);
/** The root's own table: `zq-x` private, `zq-pub` from crates.io. */
const ROOT = `[workspace.dependencies]\nzq-x = ${PRIVATE}\nzq-pub = "1"\n`;
/** A table that takes `zq-x` from crates.io: that of a root the server must not take for this member's. */
const WRONG = '[workspace.dependencies]\nzq-x = "1"\n';

/** The private name is in no request, and the one the member writes itself is looked up as before. */
async function withheld(files: Record<string, string>, start = "m"): Promise<string> {
  const asked = await ask({ files, start }, "crates.io", ["zq-x", "zq-own"]);
  expect(asked.naming("zq-x")).toEqual([]);
  expect(asked.naming("zq-own").length).toBeGreaterThan(0);
  return asked.answers;
}

/** The layout written, and what the reader says of the manifest in `start`, with the files it looked at. */
function readIn(start: string, files: Record<string, string>) {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(folder(), file)), { recursive: true });
    fs.writeFileSync(path.join(folder(), file), text);
  }
  const inputs = new Map<string, FileSignature>();
  const found = manifestPrivateSources(path.join(folder(), start), "crates.io", { inputs });
  return { found, looked: [...inputs.keys()].map((f) => path.relative(folder(), f).replaceAll("\\", "/")) };
}

describe("the inherited private crate is never sent", () => {
  const forms: Array<[string, Record<string, string>, string?]> = [
    ["the member is a path dependency of the root package, no pattern", { "Cargo.toml": pkg("r", '[dependencies]\nzqp-m = { path = "m" }\n[workspace]\n') + ROOT, "m/Cargo.toml": MEMBER }],
    ["[workspace] with a pattern (the control)", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${ROOT}`, "m/Cargo.toml": MEMBER }],
    ["[ workspace ]", { "Cargo.toml": `[ workspace ]\nmembers = ["m"]\n${ROOT}`, "m/Cargo.toml": MEMBER }],
    ['["workspace"]', { "Cargo.toml": `["workspace"]\nmembers = ["m"]\n${ROOT}`, "m/Cargo.toml": MEMBER }],
    ["workspace.members = [...]", { "Cargo.toml": `workspace.members = ["m"]\nworkspace.dependencies.zq-x = ${PRIVATE}\n`, "m/Cargo.toml": MEMBER }],
    ["every key dotted, no table", { "Cargo.toml": 'workspace.members = ["m"]\nworkspace.dependencies.zq-x.version = "1"\nworkspace.dependencies.zq-x.registry-index = "sparse+https://zq.invalid/index/"\n', "m/Cargo.toml": MEMBER }],
    ["workspace = { ... }", { "Cargo.toml": `workspace = { members = ["m"], dependencies = { zq-x = ${PRIVATE} } }\n`, "m/Cargo.toml": MEMBER }],
    ["only [workspace.package] and [workspace.dependencies]", { "Cargo.toml": `[workspace.package]\nedition = "2021"\n${ROOT}${pkg("r", '[dependencies]\nzqp-m = { path = "m" }\n')}`, "m/Cargo.toml": MEMBER }],
    ["package.workspace, a sibling folder", { "ws/Cargo.toml": `[workspace]\nmembers = ["../m"]\n${ROOT}`, "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../ws"') }],
    ["package.workspace before a nearer ancestor", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${WRONG}`, "x/ws/Cargo.toml": `[workspace]\nmembers = ["../../m"]\n${ROOT}`, "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../x/y/../ws"') }],
    ["a root two folders up, a package between", { "Cargo.toml": `[workspace]\nmembers = ["a/m"]\n${ROOT}`, "a/Cargo.toml": pkg("a"), "a/m/Cargo.toml": MEMBER }, "a/m"],
    ["a root eight folders up", { "Cargo.toml": `[workspace]\nmembers = ["a/b/c/d/e/f/g/m"]\n${ROOT}`, "a/b/c/d/e/f/g/m/Cargo.toml": MEMBER }, "a/b/c/d/e/f/g/m"],
    ["the member is a repository of its own", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${ROOT}`, "m/Cargo.toml": MEMBER, "m/.git/HEAD": "ref: refs/heads/main\n" }],
    ["a nearer workspace excludes the member: cargo goes on up", { "Cargo.toml": `[workspace]\nmembers = ["near/m"]\n${ROOT}`, "near/Cargo.toml": `[workspace]\nexclude = ["m"]\n${WRONG}`, "near/m/Cargo.toml": MEMBER }, "near/m"],
    ["excluded and named by a pattern: a member", { "Cargo.toml": `[workspace]\nmembers = ["m"]\nexclude = ["m"]\n${ROOT}`, "m/Cargo.toml": MEMBER }],
    ["dotted, in a target's dev table", { "Cargo.toml": `[ workspace ]\n${ROOT}`, "m/Cargo.toml": pkg("m", '[target."cfg(unix)".dev-dependencies]\nzq-x.workspace = true\n[dependencies]\nzq-own = "1"\n') }],
    ["the member is its own root", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${WRONG}`, "m/Cargo.toml": `${MEMBER}[workspace]\n${ROOT}` }],
    ["package.workspace under [project], which cargo still reads", { "ws/Cargo.toml": `[workspace]\nmembers = ["../m"]\n${ROOT}`, "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../ws"').replace("[package]", "[project]") }],
    ["a git source", { "Cargo.toml": '[ workspace ]\n[workspace.dependencies]\nzq-x = { git = "https://git.zq.invalid/x.git" }\n', "m/Cargo.toml": MEMBER }],
    ["a path source", { "Cargo.toml": '[ workspace ]\n[workspace.dependencies]\nzq-x = { path = "x" }\n', "x/Cargo.toml": pkg("y"), "m/Cargo.toml": MEMBER }],
  ];
  it.each(forms)("%s", async (_label, files, start) => {
    const answers = await withheld(files, start);
    expect(answers).toMatch(/NOT CHECKED \(private\)/);
    // By what its root says, not because no root was found.
    expect(answers).not.toMatch(/that was not read/);
  });

  it("a rename in the root: the package's real name, and the key", async () => {
    const root = '[ workspace ]\n[workspace.dependencies]\nzq-x = { version = "1", package = "zq-real", registry-index = "sparse+https://zq.invalid/index/" }\n';
    const asked = await ask({ files: { "Cargo.toml": root, "m/Cargo.toml": MEMBER }, start: "m" }, "crates.io", ["zq-x", "zq-real"]);
    expect([...asked.naming("zq-x"), ...asked.naming("zq-real")]).toEqual([]);
  });

  it("started at the repository root, a member that points at its root with package.workspace", async () => {
    await withheld({ "ws/Cargo.toml": `[ workspace ]\nmembers = ["../z/m"]\n${ROOT}`, "z/m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../../ws"') }, ".");
  });
});

describe("a Cargo.lock in the root's folder, the server started in the member", () => {
  const lock = (member: string) => `version = 4\n\n[[package]]\nname = "${member}"\nversion = "0.1.0"\ndependencies = ["zq-x"]\n\n[[package]]\nname = "zq-x"\nversion = "1.0.0"\nsource = "sparse+https://zq.invalid/index/"\n`;
  it("one that holds the member", async () => {
    const asked = await ask({ files: { "Cargo.toml": `[ workspace ]\nmembers = ["m"]\n${ROOT}`, "Cargo.lock": lock("zqp-m"), "m/Cargo.toml": MEMBER }, start: "m" }, "crates.io", ["zq-x"]);
    expect(asked.naming("zq-x")).toEqual([]);
  });
  it("one that does not hold the member yet", async () => {
    await withheld({ "Cargo.toml": `[ workspace ]\nmembers = ["m"]\n${ROOT}`, "Cargo.lock": lock("zqp-other"), "m/Cargo.toml": MEMBER });
  });
  it("one beside the root that package.workspace names", async () => {
    await withheld({ "ws/Cargo.toml": `[workspace]\nmembers = ["../m"]\n${ROOT}`, "ws/Cargo.lock": lock("zqp-m"), "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../ws"') });
  });
  it("one in the member's own folder still says where the crate comes from when the root was not read", async () => {
    const own = 'version = 4\n\n[[package]]\nname = "zqp-m"\nversion = "0.1.0"\ndependencies = ["zq-x"]\n\n[[package]]\nname = "zq-x"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "00"\n';
    const asked = await ask({ files: { "m/Cargo.toml": MEMBER, "m/Cargo.lock": own }, start: "m" }, "crates.io", ["zq-x"]);
    expect(asked.naming("zq-x").length).toBeGreaterThan(0);
  });
});

describe("a root that cannot be found or read: the inherited names only, with what to do", () => {
  const unread: Array<[string, Record<string, string>, RegExp]> = [
    ["no workspace above", { "Cargo.toml": pkg("r"), "m/Cargo.toml": MEMBER }, /no folder above it holds a Cargo\.toml with a workspace table that does not exclude it: add one/],
    ["the only workspace above excludes it", { "Cargo.toml": `[workspace]\nexclude = ["m"]\n${WRONG}`, "m/Cargo.toml": MEMBER }, /no folder above it holds/],
    ["not TOML", { "Cargo.toml": `${WRONG}[workspace\n`, "m/Cargo.toml": MEMBER }, /\.\.\/Cargo\.toml is not TOML this server reads: repair that file/],
    ["a value that never closes", { "Cargo.toml": `${WRONG}[ workspace ]\nmembers = [\n`, "m/Cargo.toml": MEMBER }, /\.\.\/Cargo\.toml has a value that is not closed/],
    ["past the size bound", { "Cargo.toml": `[workspace]\n${WRONG}#${"x".repeat(5_000_000)}\n`, "m/Cargo.toml": MEMBER }, /\.\.\/Cargo\.toml [^:]+: repair that file/],
    ["bytes that are no text", { "Cargo.toml": `[workspace]\n${WRONG}\0\0\0\0`, "m/Cargo.toml": MEMBER }, /\.\.\/Cargo\.toml [^:]+: make that file readable/],
    ["package.workspace names a folder with no manifest", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${WRONG}`, "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../none"') }, /the Cargo\.toml in `\.\.\/none`, which `package\.workspace` names, is not there or has no workspace table/],
    ["package.workspace names a manifest that is no root", { "Cargo.toml": `[workspace]\nmembers = ["m"]\n${WRONG}`, "o/Cargo.toml": pkg("o"), "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../o"') }, /is not there or has no workspace table/],
    ["a network path", { "Cargo.toml": `[workspace]\n${WRONG}`, "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "//198.51.100.7/zq"') }, /is on a network path, which this server never opens/],
    ["a network path, backslashes", { "Cargo.toml": `[workspace]\n${WRONG}`, "m/Cargo.toml": pkg("m", INHERITS, "workspace = '\\\\198.51.100.7\\zq'") }, /is on a network path, which this server never opens/],
  ];
  it.each(unread)("%s", async (_label, files, reason) => {
    expect(await withheld(files)).toMatch(reason);
    // The member's manifest is named; the folders above it only as steps up from it.
    const reasons = manifestPrivateSources(path.join(folder(), "m"), "crates.io").filter((p) => p.name === "zq-x");
    expect(reasons.map((p) => [p.unknownSource, p.file])).toEqual([[true, path.join(folder(), "m", "Cargo.toml")]]);
    expect(reasons[0].registry).not.toContain(path.basename(path.dirname(folder())));
  });

  it.each(["[ workspace ]\n", "workspace = {}\n"])("the nearest workspace is the root even when it is empty and a farther one has the dependency: %j", (near) => {
    // cargo 1.97 stops ("`workspace.dependencies` was not defined"): the farther table is not this member's.
    const { found, looked } = readIn("near/m", { "Cargo.toml": `[ workspace ]\n${ROOT}`, "near/Cargo.toml": near, "near/m/Cargo.toml": MEMBER });
    expect(found.map((p) => p.name)).toEqual(["zqp-m"]);
    expect(looked).toEqual(["near/Cargo.toml"]);
  });

  it("a root behind a link that is not followed: said, without where the link goes", (ctx) => {
    const target = process.platform === "win32" ? "\\\\.\\pipe\\zq-a1227" : "/proc/zq-a1227";
    fs.mkdirSync(path.join(folder(), "ws"), { recursive: true });
    try {
      fs.symlinkSync(target, path.join(folder(), "ws", "Cargo.toml"), "file");
    } catch {
      ctx.skip(); // This account may not make a link.
    }
    const { found } = readIn("m", { "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../ws"') });
    const reason = found.find((p) => p.name === "zq-x")?.registry;
    expect(reason).toMatch(/is behind a link this server does not follow: make that file readable/);
    expect(reason).not.toMatch(/zq-a1227/);
  });

  it("a network path is not even looked at", () => {
    const { found, looked } = readIn("m", { "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "//198.51.100.7/zq"') });
    expect(found.find((p) => p.name === "zq-x")?.unknownSource).toBe(true);
    expect(looked).toEqual([]);
  });
});

describe("what is public stays looked up", () => {
  it("a public dependency inherited from a root that holds a private one this member does not inherit", async () => {
    const files = { "Cargo.toml": `[ workspace ]\n${ROOT}`, "m/Cargo.toml": pkg("m", "[dependencies]\nzq-pub = { workspace = true }\n") };
    const asked = await ask({ files, start: "m" }, "crates.io", ["zq-pub", "zq-x"]);
    expect(asked.naming("zq-pub").length).toBeGreaterThan(0);
    // Not this member's: nothing it reads says where it comes from.
    expect(asked.naming("zq-x").length).toBeGreaterThan(0);
  });

  it("a manifest that inherits no dependency looks at no other file and gives no reason, with no root to find", () => {
    const text = pkg("m", '[dependencies]\nzq-own = "1"\n[package.metadata.x]\nworkspace = true\n', 'license.workspace = true\nworkspace = "../none"');
    const { found, looked } = readIn("m", { "m/Cargo.toml": text });
    expect(found.map((p) => p.name)).toEqual(["zqp-m"]);
    expect(looked).toEqual([]);
  });
});

describe("a change to the root is seen on the next call", () => {
  const again = async (name: string) => {
    const before = vi.mocked(fetch).mock.calls.length;
    const db = new FourDADatabase(path.join(folder(), "..", "again.db"));
    try {
      const answer = JSON.stringify(await dispatchTool("dependency_check", db, { items: [{ ecosystem: "crates.io", package: name, to: "1.0.0" }] }));
      const sent = vi.mocked(fetch).mock.calls.slice(before).map(([url, init]) => `${String(url)} ${String((init as RequestInit | undefined)?.body ?? "")}`);
      return { answer, sent: sent.filter((s) => s.includes(name)) };
    } finally {
      db.close();
    }
  };
  // The member as the start folder (a group), and as a manifest with no lockfile below it.
  for (const start of ["m", "."]) {
    const files = { "m/Cargo.toml": pkg("m", INHERITS, 'workspace = "../ws"') };
    it(`edited: a public crate becomes private (started in ${start})`, async () => {
      await ask({ files: { ...files, "ws/Cargo.toml": `[ workspace ]\n${WRONG}` }, start }, null, []);
      fs.writeFileSync(path.join(folder(), "ws", "Cargo.toml"), `[ workspace ]\n${ROOT}`);
      const { answer, sent } = await again("zq-x");
      expect(sent).toEqual([]);
      expect(answer).toMatch(/NOT CHECKED \(private\)/);
    });
    it(`appearing: a root that was not there is read (started in ${start})`, async () => {
      await ask({ files, start }, "crates.io", ["zq-own"]);
      fs.mkdirSync(path.join(folder(), "ws"));
      fs.writeFileSync(path.join(folder(), "ws", "Cargo.toml"), `[ workspace ]\n${ROOT}`);
      const { answer, sent } = await again("zq-x");
      expect(sent).toEqual([]);
      expect(answer).not.toMatch(/was not read/);
      expect(answer).toMatch(/zq\.invalid/);
    });
  }
});
