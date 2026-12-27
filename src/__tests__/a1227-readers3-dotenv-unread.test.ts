// SPDX-License-Identifier: Apache-2.0
/**
 * A dotenv file this server cannot parse or open (review C2 of 2026-12-27, F2).
 *
 * Any project may have one, whatever package manager it uses: a `.env` encrypted by git-crypt in a clone that is not
 * unlocked, one that only root may open, one with a key on a line of 300 KB, a link into /dev. Each withheld every
 * package of the project that is not installed yet, where 6.7.2, which read no dotenv file, looked them up. The rule is
 * "no name, no cost": such a file counts only when its bytes write one of the names the reader looks for.
 *
 * What the tools did (real Bun 1.3.14 and pipenv 2026.17.4, in a container with no network): both installed from the
 * public registry with a git-crypt file (pipenv stopped on some); Bun did so with a file its user may not open, pipenv
 * stopped; both took the private registry of a line that came after NUL bytes.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import { createRequire, syncBuiltinESMExports } from "node:module";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MAX_CONFIG_BYTES } from "../live/config-limits.js";
import { BUN_DOTENV, dotenvUnknown, PIPENV_DOTENV } from "../live/dotenv-registry.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { NotRegularFileError, readRuleFile } from "../live/text-file.js";
import { setPathReachPlatformForTests } from "../path-reach.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

/** Paths the user may not open here, with the code of the error (a real mode is not possible on Windows, nor for root). */
const refused = new Map<string, string>();
const nodeFs = createRequire(import.meta.url)("node:fs") as typeof import("node:fs");
const realOpenSync = nodeFs.openSync;
const realLstatSync = nodeFs.lstatSync;
beforeEach(() => {
  nodeFs.openSync = ((p: unknown, ...rest: unknown[]) => {
    const code = refused.get(String(p));
    if (code === "ENOTREGULAR") throw new NotRegularFileError(String(p));
    if (code) throw Object.assign(new Error(`${code}: not opened, open '${String(p)}'`), { code });
    return (realOpenSync as (...a: unknown[]) => number)(p, ...rest);
  }) as typeof nodeFs.openSync;
  syncBuiltinESMExports();
});
afterEach(() => {
  refused.clear();
  nodeFs.openSync = realOpenSync;
  nodeFs.lstatSync = realLstatSync;
  syncBuiltinESMExports();
});

const { ask, folder } = requestsOfLayouts();

const CRYPT = `\0GITCRYPT\0${Array.from({ length: 200 }, (_, i) => String.fromCharCode((i * 37) % 256)).join("")}`;
const LONG = `KEY=${"a".repeat(300_000)}\n`;
const NPM = { "package.json": JSON.stringify({ name: "app", version: "1.0.0", dependencies: { debug: "1.0.0" } }) };
const PIPFILE = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nidna = "*"\n';
const PIPENV = {
  Pipfile: PIPFILE,
  "Pipfile.lock": JSON.stringify({ _meta: { hash: { sha256: "x" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }] }, default: { idna: { hashes: ["sha256:aa"], index: "pypi", version: "==3.7" } }, develop: {} }),
};
const PRIVATE_NPM = "BUN_CONFIG_REGISTRY=https://npm.zq-priv.invalid/\n";
const PRIVATE_PY = "PIPENV_PYPI_MIRROR=https://pypi.zq-priv.invalid/simple\n";

describe("a dotenv file that cannot be parsed and writes none of the names costs nothing", () => {
  it.each([
    ["encrypted by git-crypt", ".env", CRYPT],
    ["encrypted by git-crypt", ".env.production", CRYPT],
    ["with a line past the bound", ".env.local", LONG],
  ])("npm: one %s (%s)", async (_name, file, text) => {
    const got = await ask({ files: { ...NPM, [file]: text } }, "npm", ["semver"]);
    expect(got.naming("semver").length).toBeGreaterThan(0);
    expect(got.answers).not.toContain("NOT CHECKED (private)");
  });

  it("npm: one in a member of a monorepo", async () => {
    const got = await ask({ files: { ...NPM, "apps/a/package.json": NPM["package.json"], "apps/a/.env": CRYPT } }, "npm", ["semver"]);
    expect(got.naming("semver").length).toBeGreaterThan(0);
  });

  it.each([
    ["encrypted by git-crypt", CRYPT],
    ["with a line past the bound", LONG],
  ])("pipenv: one %s, beside a Pipfile.lock", async (_name, text) => {
    const got = await ask({ files: { ...PIPENV, ".env": text } }, "PyPI", ["requests"]);
    for (const name of ["idna", "requests"]) expect(got.naming(name).length, name).toBeGreaterThan(0);
    expect(got.answers).not.toContain("NOT CHECKED (private)");
  });
});

describe("one that writes a name keeps the project private: what the tool takes from it is not known", () => {
  it.each([
    ["after NUL bytes", `\0GITCRYPT\0\n${PRIVATE_NPM}`, "it holds NUL characters"],
    ["after a line past the bound", LONG + PRIVATE_NPM, "has a line longer than"],
  ])("Bun: %s", async (_name, text, why) => {
    const got = await ask({ files: { ...NPM, ".env": text } }, "npm", ["zq-new"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain(why);
    expect(got.answers).not.toContain("zq-priv");
  });

  it.each([
    ["after NUL bytes", `\0GITCRYPT\0\n${PRIVATE_PY}`, "it holds NUL characters"],
    ["after a line past the bound", LONG + PRIVATE_PY, "has a line longer than"],
  ])("pipenv: %s, beside a Pipfile.lock", async (_name, text, why) => {
    const got = await ask({ files: { ...PIPENV, ".env": text } }, "PyPI", ["idna", "zq-new"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain(why);
  });
});

describe("a dotenv file the user may not open says nothing, and any other settings file still does", () => {
  const wide = (ecosystem: "npm" | "PyPI") => PrivatePackageRules.read([folder()], { HOME: path.join(folder(), "home") }).ecosystemWide(ecosystem, folder(), true);
  const put = (files: Record<string, string>) => {
    fs.mkdirSync(folder(), { recursive: true });
    for (const [file, text] of Object.entries(files)) fs.writeFileSync(path.join(folder(), file), text);
  };

  it.each(["EACCES", "EPERM"])("%s: the npm and the pipenv reader", (code) => {
    put({ ...NPM, ...PIPENV, ".env": PRIVATE_NPM + PRIVATE_PY });
    expect(wide("npm")).toContain("BUN_CONFIG_REGISTRY");
    expect(wide("PyPI")).toContain("PIPENV_PYPI_MIRROR");
    refused.set(path.join(folder(), ".env"), code);
    expect(wide("npm")).toBeNull();
    expect(wide("PyPI")).toBeNull();
  });

  it("one that its folder does not let the user look at, and one that turned out to be a pipe when it was opened", () => {
    put({ ...NPM, ".env": PRIVATE_NPM });
    const file = path.join(folder(), ".env");
    refused.set(file, "ENOTREGULAR");
    expect(readRuleFile(file)).toMatchObject({ state: "unreadable", unopened: true });
    expect(wide("npm")).toBeNull();
    refused.clear();
    nodeFs.lstatSync = ((p: unknown, ...rest: unknown[]) => {
      if (String(p) === file) throw Object.assign(new Error("EACCES: permission denied, lstat"), { code: "EACCES" });
      return (realLstatSync as (...a: unknown[]) => unknown)(p, ...rest);
    }) as typeof nodeFs.lstatSync;
    syncBuiltinESMExports();
    expect(readRuleFile(file)).toMatchObject({ state: "unreadable", unopened: true });
    expect(wide("npm")).toBeNull();
  });

  // A link this server does not follow is another matter than a file the user may not open: the tool follows it.
  // Bun 1.3.14 and pipenv 2026.17.4 both took a private registry through `.env -> /dev/shm/env` (fix-p3\s\bun-kinds.sh,
  // pipenv-kinds.sh), so what such a file holds is not known and the names stay private, as behind any such link.
  it("one behind a folder link that is not followed is not known, and keeps the names private", () => {
    put(NPM);
    const at = path.join(folder(), "linked");
    setPathReachPlatformForTests("win32");
    try {
      fs.symlinkSync("\\\\192.0.2.1\\share\\x", at, "dir");
      const read = readRuleFile(path.join(at, ".env"));
      expect(read).toEqual({ state: "unreadable", reason: expect.stringMatching(/^is not read: the link /) });
      expect(dotenvUnknown(read, BUN_DOTENV)).toMatch(/^is not read: the link /);
    } finally {
      setPathReachPlatformForTests(null);
      fs.rmSync(at, { force: true });
    }
  });

  it("a .env that is itself a link to a path on another machine: every npm package not installed yet stays private", () => {
    put(NPM);
    const at = path.join(folder(), ".env");
    setPathReachPlatformForTests("win32");
    let linked = true;
    try {
      try {
        fs.symlinkSync("\\\\192.0.2.1\\share\\env", at, "file");
      } catch {
        linked = false; // No right to make a link here.
      }
      if (linked) {
        expect(readRuleFile(at)).toEqual({ state: "unreadable", reason: expect.stringMatching(/^is not read: the link /) });
        expect(wide("npm")).toMatch(/\.env.*is not read: the link /);
      }
    } finally {
      setPathReachPlatformForTests(null);
      fs.rmSync(at, { force: true });
    }
  });

  it("an error that says nothing about the user's rights (EIO, EMFILE) leaves the registry unknown", () => {
    put({ ...NPM, ".env": "A=1\n" });
    for (const code of ["EIO", "EMFILE"]) {
      refused.set(path.join(folder(), ".env"), code);
      expect(wide("npm"), code).toContain(`could not be read (${code})`);
    }
  });

  it("an .npmrc the user may not open withholds, as before", () => {
    put({ ...NPM, ".npmrc": "fund=false\n" });
    refused.set(path.join(folder(), ".npmrc"), "EACCES");
    expect(wide("npm")).toContain("could not be read (EACCES)");
  });

  it.skipIf(process.platform === "win32")("a link into /dev: the file it leads to is not opened, and the names stay private", () => {
    put(NPM);
    // /dev/shm is Linux's; on macOS the link leads nowhere, which is an absent file.
    const at = `/dev/shm/zq-readers3-${process.pid}`;
    const there = fs.existsSync("/dev/shm");
    if (there) fs.writeFileSync(at, "A=1\n");
    try {
      fs.symlinkSync(at, path.join(folder(), ".env"));
      if (there) expect(readRuleFile(path.join(folder(), ".env"))).toEqual({ state: "unreadable", reason: expect.stringMatching(/a system file outside the project/) });
      // Where /dev/shm is not there (macOS) the link leads to no file, which is an absent one.
      if (there) expect(wide("npm")).toMatch(/\.env.*is not read/);
      else expect(wide("npm")).toBeNull();
    } finally {
      if (there) fs.rmSync(at);
    }
  });
});

describe("dotenvUnknown, by what reading the file gave", () => {
  const bytes = (text: string, encoding: BufferEncoding = "latin1") => ({ state: "unreadable" as const, reason: "holds NUL", bytes: Buffer.from(text, encoding) });

  it("a file that is absent, not opened, or plain text leaves nothing unknown", () => {
    expect(dotenvUnknown({ state: "absent" }, BUN_DOTENV)).toBeNull();
    expect(dotenvUnknown({ state: "unreadable", reason: "could not be read (EACCES)", unopened: true }, BUN_DOTENV)).toBeNull();
    expect(dotenvUnknown({ state: "read", text: PRIVATE_NPM }, BUN_DOTENV)).toBeNull();
  });

  it("one that was not read for another reason (past the size bound, a link that is not followed) is not known", () => {
    expect(dotenvUnknown({ state: "unreadable", reason: "is larger" }, BUN_DOTENV)).toBe("is larger");
    expect(dotenvUnknown({ state: "unreadable", reason: "is not read: the link x leads to y" }, BUN_DOTENV)).toBe("is not read: the link x leads to y");
  });

  it("bytes count by the tool's own names, in any letter case, with NUL characters between the letters", () => {
    expect(dotenvUnknown(bytes(`\0\n${PRIVATE_NPM}`), BUN_DOTENV)).toBe("holds NUL");
    expect(dotenvUnknown(bytes("\0\nnpm_config_registry=x"), BUN_DOTENV)).toBe("holds NUL");
    expect(dotenvUnknown(bytes(PRIVATE_NPM, "utf16le"), BUN_DOTENV)).toBe("holds NUL");
    expect(dotenvUnknown(bytes(`\0\n${PRIVATE_NPM}`), PIPENV_DOTENV)).toBeNull();
    expect(dotenvUnknown(bytes(`\0\n${PRIVATE_PY}`), PIPENV_DOTENV)).toBe("holds NUL");
    expect(dotenvUnknown(bytes(CRYPT), BUN_DOTENV)).toBeNull();
  });

  it("a file past 4 MB is not looked through: what it holds is not known", () => {
    fs.mkdirSync(folder(), { recursive: true });
    const file = path.join(folder(), ".env");
    fs.writeFileSync(file, "A=1\n".repeat(MAX_CONFIG_BYTES / 4 + 1));
    const why = PrivatePackageRules.read([folder()], { HOME: folder() });
    expect(why.ecosystemWide("npm", folder(), true)).toBeNull();
    fs.writeFileSync(path.join(folder(), "package.json"), "{}");
    expect(PrivatePackageRules.read([folder()], { HOME: folder() }).ecosystemWide("npm", folder(), true)).toContain("is larger than 4 MB");
  });
});
