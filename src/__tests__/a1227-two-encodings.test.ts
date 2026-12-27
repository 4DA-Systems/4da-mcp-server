// SPDX-License-Identifier: Apache-2.0
/**
 * Review F2 of 2026-12-27 (the readers after round 4).
 *
 * F3. A settings file in two encodings. `"fund=false" > .npmrc` in Windows PowerShell 5 writes UTF-16; a tool that then
 * appends `registry=https://npm.corp.example/` writes plain text. npm reads the bytes as UTF-8 and takes the appended
 * line (real npm 10.9.9 asked only the private host). Decoded whole as UTF-16, as this server decodes a file that
 * begins so, that line is a few characters of no meaning: the rules read "no private registry" and the name was looked
 * up (in 6.7.2 too). Only the dotenv reader looked at the bytes (review E2's F9). Now the one reader of every settings
 * file does: a file that begins as UTF-16 and holds a part written as plain text is not read, and says why.
 *
 * F2. The dotenv reader's own look was asked on one branch only: a plain part of more than 256 K characters decodes to
 * one line over the line bound, and there the names were looked for in the decoded text alone.
 *
 * F4. What one reading reads of dotenv files is bounded (the catalogs' bound is in a1227-catalog-bounds).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { BUN_DOTENV, dotenvUnknown, PIPENV_DOTENV, TWO_ENCODINGS } from "../live/dotenv-registry.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { asOneRuleReading, decodeText, holdsPlainTextBesideUtf16, PAST_RULES_READING, PLAIN_RUN_BYTES, readRuleFile, RULES_READING, TWO_ENCODINGS_FILE } from "../live/text-file.js";

let dir: string;
const rulesBound = RULES_READING.bytes;
const HOME = () => ({ HOME: path.join(dir, "home"), USERPROFILE: path.join(dir, "home") });
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-two-encodings-")));
  fs.mkdirSync(path.join(dir, "home"));
});
afterEach(() => {
  RULES_READING.bytes = rulesBound;
  fs.rmSync(dir, { recursive: true, force: true });
});
const put = (rel: string, body: string | Buffer) => {
  fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
  fs.writeFileSync(path.join(dir, rel), body);
};

const le = (text: string) => Buffer.from(`\ufeff${text}`, "utf16le");
const be = (text: string) => Buffer.from(`\ufeff${text}`, "utf16le").swap16();
const bare = (text: string) => Buffer.from(text, "utf16le");
const plain = (text: string) => Buffer.from(text, "latin1");
const PRIVATE = "registry=https://npm.zq-priv.invalid/\n";

describe("bytes that begin as UTF-16 and go on as plain text", () => {
  it("a part written as plain text is seen in either byte order, with a mark or without, wherever it begins", () => {
    for (const head of [le("fund=false\r\n"), be("fund=false\r\n"), bare("fund=false\r\naudit=false\r\nsave-exact=true\r\n")]) {
      expect(holdsPlainTextBesideUtf16(Buffer.concat([head, plain(PRIVATE)]))).toBe(true);
      // Beginning in the middle of a pair, and with text in UTF-16 after it again.
      expect(holdsPlainTextBesideUtf16(Buffer.concat([head, plain(`#${PRIVATE}`)]))).toBe(true);
      expect(holdsPlainTextBesideUtf16(Buffer.concat([head, plain(PRIVATE), bare("loglevel=warn\r\n")]))).toBe(true);
    }
    // The shortest line that names a proxy is longer than the run that counts.
    expect("GOPROXY=h".length).toBeGreaterThanOrEqual(PLAIN_RUN_BYTES);
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("GOPROXY=h")]))).toBe(true);
  });

  it("text that is UTF-16 throughout has no such part, in any script, and neither has text in UTF-8", () => {
    for (const text of [`fund=false\r\n${PRIVATE}`, "# настройки реестра\nregistry=https://registry.npmjs.org/\n", "# レジストリの設定\nfund=false\n", "# 설정 파일입니다\nfund=false\n", "# ρύθμιση\nfund=false\n"]) {
      for (const bytes of [le(text), be(text), bare(text)]) expect(holdsPlainTextBesideUtf16(bytes), text).toBe(false);
    }
    // Hiragana: each character is two printable bytes, and none of them is a `=`, a `:` or a blank.
    expect(holdsPlainTextBesideUtf16(le("あいうえおかきくけこさしすせそ\n"))).toBe(false);
    for (const bytes of [plain(PRIVATE), Buffer.from(`\ufeff${PRIVATE}`, "utf8"), Buffer.from(`# 設定\n${PRIVATE}`, "utf8"), Buffer.alloc(0), plain("a")]) expect(holdsPlainTextBesideUtf16(bytes)).toBe(false);
  });

  it("a run shorter than the bound, or with no `=`, `:` or blank in it, is not taken for one", () => {
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("a=b\nc=d")]))).toBe(false);
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("abcdefghijklmnopqrstuvwxyz")]))).toBe(false);
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("abcdefgh ")]))).toBe(true);
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("abcdefg\tx")]))).toBe(true);
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("abcdefg:x")]))).toBe(true);
    // The mark has to be in the run that is long enough, not in an earlier one.
    expect(holdsPlainTextBesideUtf16(Buffer.concat([le("A=1\n"), plain("a=b"), Buffer.from([0]), plain("abcdefghijkl")]))).toBe(false);
  });

  it("errs towards not reading: Han characters whose bytes happen to be printable and hold one of the three", () => {
    // U+4E3D: the bytes 3D 4E, `=` and `N`.
    expect(holdsPlainTextBesideUtf16(le("\u4e3d\u4e3d\u4e3d\u4e3d\n"))).toBe(true);
    expect(holdsPlainTextBesideUtf16(le("\u4e3d\u4e3d\u4e3d\n"))).toBe(false);
  });
});

describe("a settings file in two encodings is not read, and its names stay private", () => {
  it("readRuleFile says so, with the bytes, and reads a file in one encoding as before", () => {
    put("two", Buffer.concat([le("fund=false\r\n"), plain(PRIVATE)]));
    put("one", le(`fund=false\r\n${PRIVATE}`));
    const two = readRuleFile(path.join(dir, "two"));
    expect(two).toMatchObject({ state: "unreadable", reason: TWO_ENCODINGS_FILE });
    expect(two.state === "unreadable" && two.bytes?.length).toBeGreaterThan(40);
    expect(readRuleFile(path.join(dir, "one"))).toEqual({ state: "read", text: `fund=false\r\n${PRIVATE}` });
  });

  it(".npmrc: the registry npm takes from the plain part is not sent the project's names", () => {
    put("app/package.json", "{}");
    put("app/.npmrc", Buffer.concat([le("fund=false\r\n"), plain(PRIVATE)]));
    const app = path.join(dir, "app");
    const wide = () => PrivatePackageRules.read([app], HOME(), []).ecosystemWide("npm", app, true);
    expect(wide()).toContain("is written in two encodings");
    expect(wide()).toContain(".npmrc");
    // In one encoding the file is read: a public registry withholds nothing, a private one by what it says.
    put("app/.npmrc", le("fund=false\r\nregistry=https://registry.npmjs.org/\r\n"));
    expect(wide()).toBeNull();
    put("app/.npmrc", le(`fund=false\r\n${PRIVATE}`));
    expect(wide()).not.toBeNull();
    expect(wide()).not.toContain("two encodings");
  });

  it("pip's configuration file, by the same reader", () => {
    put("app/requirements.txt", "idna==3.7\n");
    put("pip.conf", Buffer.concat([le("[global]\r\ntimeout = 60\r\n"), plain("extra-index-url = https://pypi.zq-priv.invalid/simple\n")]));
    const app = path.join(dir, "app");
    const rules = PrivatePackageRules.read([app], { ...HOME(), PIP_CONFIG_FILE: path.join(dir, "pip.conf") }, []);
    // (false: no lockfile records each package's index, so pip's configuration decides.)
    expect(rules.ecosystemWide("PyPI", app, false)).toContain("is written in two encodings");
    expect(rules.ecosystemWide("npm", app, true)).toBeNull();
  });
});

describe("a dotenv file in two encodings whose plain part is long", () => {
  // The plain part decodes, as UTF-16, to one line past the line bound: the look through the bytes is asked first.
  const bulk = `${"# filler filler filler filler filler filler filler filler\n".repeat(11_000)}`;
  const NPM_LINE = "BUN_CONFIG_REGISTRY=https://npm.zq-priv.invalid/\n";
  const FORMS: Array<[string, Buffer]> = [
    ["the setting before the bulk", Buffer.concat([le("A=1\n"), plain(`\n${NPM_LINE}${bulk}`)])],
    ["the setting after the bulk", Buffer.concat([le("A=1\n"), plain(`\n${bulk}${NPM_LINE}`)])],
    ["the other byte order", Buffer.concat([be("A=1\n"), plain(`\n${bulk}${NPM_LINE}`)])],
    ["no mark", Buffer.concat([bare("A=1\n".repeat(4_000)), plain(`\n${bulk}${NPM_LINE}`)])],
  ];

  it.each(FORMS)("%s: by the text as it was decoded", (_name, bytes) => {
    expect(bytes.length).toBeGreaterThan(600_000);
    expect(dotenvUnknown({ state: "read", text: decodeText(bytes) }, BUN_DOTENV)).toBe(TWO_ENCODINGS);
    // Another tool's names are not in it.
    expect(dotenvUnknown({ state: "read", text: decodeText(bytes) }, PIPENV_DOTENV)).not.toBe(TWO_ENCODINGS);
  });

  it.each(FORMS)("%s: through the rules, the names of the project stay private", (_name, bytes) => {
    put("app/package.json", "{}");
    put("app/.env", bytes);
    const app = path.join(dir, "app");
    expect(PrivatePackageRules.read([app], HOME(), []).ecosystemWide("npm", app, true)).toContain("two encodings");
  });
});

describe("the settings files of one reading of the rules are read up to a bound", () => {
  it("past it a settings file that is there is not read and keeps its folder's names private; one that is absent stays absent", () => {
    for (const name of ["a", "b", "c", "d"]) {
      put(`apps/${name}/package.json`, "{}");
      put(`apps/${name}/.env`, `GREETING=${"x".repeat(900)}\n`);
    }
    const folders = ["a", "b", "c", "d"].map((name) => path.join(dir, "apps", name));
    // Inside the bound: plain dotenv files that name no registry withhold nothing.
    const all = PrivatePackageRules.read(folders, HOME(), []);
    for (const folder of folders) expect(all.ecosystemWide("npm", folder, true), folder).toBeNull();
    // Room for one of them: the others are there and are not read.
    RULES_READING.bytes = 1_500;
    const some = PrivatePackageRules.read(folders, HOME(), []);
    expect(some.ecosystemWide("npm", folders[0], true)).toBeNull();
    for (const folder of folders.slice(1)) {
      const why = some.ecosystemWide("npm", folder, true);
      expect(why, folder).toContain(PAST_RULES_READING);
      expect(why).toContain(path.join(folder, ".env"));
    }
  });

  it("only settings files count: a lockfile read by the same reader neither counts nor is refused, and outside a reading nothing is bounded", () => {
    put("big.lock", "x".repeat(5_000));
    put("small.conf", "registry=https://registry.npmjs.org/\n");
    const limit = { bytes: 1_000_000, words: "is too large" };
    RULES_READING.bytes = 100;
    const got = asOneRuleReading(() => [readRuleFile(path.join(dir, "big.lock")), readRuleFile(path.join(dir, "small.conf"), limit), readRuleFile(path.join(dir, "big.lock"), limit)]);
    expect(got.map((g) => g.state)).toEqual(["read", "read", "unreadable"]);
    expect(got[2]).toEqual({ state: "unreadable", reason: PAST_RULES_READING });
    // Each reading has its own count, and a file read outside one is read.
    expect(asOneRuleReading(() => readRuleFile(path.join(dir, "small.conf"), limit)).state).toBe("read");
    expect(readRuleFile(path.join(dir, "big.lock"), limit).state).toBe("read");
  });
});
