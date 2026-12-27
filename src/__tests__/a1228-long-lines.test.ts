// SPDX-License-Identifier: Apache-2.0
/**
 * One long line in a file the server reads (second review of the readers, 2026-12-28, G1, and the lead's sweep after
 * it). Two readers took time in the square of a run of blanks, because a regular expression in each could give the
 * blanks to its next part one at a time: a line of `x`, 100 KB of blanks and `y` in a pnpm-workspace.yaml held the
 * server for 17 s, and `k=` with 80,000 blanks in a Cargo.toml with no lockfile for 3.6 s (both in 6.7.2 too). Each
 * is now read by position. Two things are held here: the new readers give the answers the old expressions gave (on
 * made-up lines, short ones, where the old expressions are still quick), and a long line is read in a time that no
 * reader in the square comes near (300 KB of blanks took the old ones minutes; the row's own time bound is the test).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cargoDeclaredEntry } from "../live/lockfile-parsers.js";
import { _catalogKeyValueForTests, npmCatalogsFor } from "../live/npm-catalog.js";

/** The catalog reader's expression up to 6.7.3's last candidate, and the function around it. */
const OLD_KEY_VALUE = /^\s*('(?:[^']*)'|"(?:[^"]*)"|[^\s'"{}[\],:][^:]*?)\s*:(?:\s+(.*?))?\s*$/;
const unquote = (v: string): string => {
  const t = v.trim();
  return t.length >= 2 && ((t.startsWith("'") && t.endsWith("'")) || (t.startsWith('"') && t.endsWith('"'))) ? t.slice(1, -1) : t;
};
const oldKeyValue = (text: string) => {
  const m = OLD_KEY_VALUE.exec(text);
  return m ? { key: unquote(m[1]), value: m[2] ?? "" } : null;
};
/** The Cargo manifest reader's expression up to the same candidate. */
const OLD_CARGO = /^\s*([a-zA-Z_][\w-]*)\s*=\s*(?:"([^"]+)"|.*?\bversion\s*=\s*"([^"]+)")/;
const oldCargo = (line: string) => {
  const m = OLD_CARGO.exec(line);
  const spec = m?.[2] ?? m?.[3];
  return m && spec ? { name: m[1], spec } : null;
};

let seed = 20261228;
const rnd = () => {
  seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
  return seed / 4294967296;
};
const made = (parts: readonly string[], most: number) => Array.from({ length: Math.floor(rnd() * most) }, () => parts[Math.floor(rnd() * parts.length)]).join("");

describe("a line is read once, and as the expression it replaces read it", () => {
  it("the catalog reader's key and value: the same answer on 60,000 made-up lines", () => {
    const parts = ["a", "b", "key", " ", "  ", "\t", ":", ": ", "'", '"', "{", "}", "[", "]", ",", "#", "&", "*", "\r", "\n", "\u2028", "\u00a0", "\ufeff", "-", "1", ".", "^1.0.0"];
    for (let i = 0; i < 60_000; i++) {
      const line = made(parts, 14);
      expect(_catalogKeyValueForTests(line), JSON.stringify(line)).toEqual(oldKeyValue(line));
    }
    // Lines built as a key, a colon and a value, with one character put in, taken out or doubled somewhere.
    const pick = <T,>(of: readonly T[]) => of[Math.floor(rnd() * of.length)];
    const [WS, KEYS, VALUES] = [["", "", " ", "  ", "\t"], ["a", "react", "'@s/n'", '"k"', "'un", "k k", "-", "[a]", "{a}", "a,b", "a'b"], ["", "1", "^1.0.0", "'1'", '"x y"', "&a 1", "*a", "{ a: 1, b: 2 }", "b: c", "x\ry", "#c"]];
    for (let i = 0; i < 60_000; i++) {
      let line = `${pick(WS)}${pick(KEYS)}${pick(WS)}${pick([":", ":", ":", "", "::"])}${pick(WS)}${pick(VALUES)}${pick(WS)}`;
      const at = Math.floor(rnd() * (line.length + 1));
      const change = rnd();
      if (change < 0.2) line = line.slice(0, at) + pick([":", " ", "'", '"', "\n", ","]) + line.slice(at);
      else if (change < 0.35) line = line.slice(0, at) + line.slice(at + 1);
      expect(_catalogKeyValueForTests(line), JSON.stringify(line)).toEqual(oldKeyValue(line));
    }
    // And by hand: what a catalog holds, and what is no key and value.
    expect(_catalogKeyValueForTests("  react: ^18.2.0  ")).toEqual({ key: "react", value: "^18.2.0" });
    expect(_catalogKeyValueForTests("'@scope/name' : \"1.0.0\"")).toEqual({ key: "@scope/name", value: '"1.0.0"' });
    expect(_catalogKeyValueForTests("catalog:")).toEqual({ key: "catalog", value: "" });
    for (const not of ["a:b", ": x", "'a' b: c", '"a: b', "[a]: b", "", "   ", "no colon here"]) expect(_catalogKeyValueForTests(not), not).toBeNull();
  });

  it("the Cargo manifest reader's entry: the same answer on 60,000 made-up lines", () => {
    const parts = ["a", "k", "name", "version", " version", "version ", " ", "  ", "\t", "=", " = ", '"', '"1.0"', "{", "}", ",", "-", "_", "1", ".", "#", "'"];
    for (let i = 0; i < 60_000; i++) {
      const line = made(parts, 12);
      expect(cargoDeclaredEntry(line), JSON.stringify(line)).toEqual(oldCargo(line));
    }
    const pick = <T,>(of: readonly T[]) => of[Math.floor(rnd() * of.length)];
    const [WS, NAMES, VALUES] = [["", "", " ", "  ", "\t"], ["serde", "k", "_a-b", "version", "1x", "a b", ""], ['"1.0"', '"=1.2.3"', '{ version = "1" }', '{ features = ["x"], version="2" }', '"" , version = "3"', '"unclosed', '"1" # version = "9"', "1", '{ myversion = "4" }', '{ version = "" }', 'version = "5"', ""]];
    for (let i = 0; i < 60_000; i++) {
      let line = `${pick(WS)}${pick(NAMES)}${pick(WS)}${pick(["=", "=", "=", "", "=="])}${pick(WS)}${pick(VALUES)}`;
      const at = Math.floor(rnd() * (line.length + 1));
      const change = rnd();
      if (change < 0.2) line = line.slice(0, at) + pick(["=", " ", '"', "version", "\t"]) + line.slice(at);
      else if (change < 0.35) line = line.slice(0, at) + line.slice(at + 1);
      expect(cargoDeclaredEntry(line), JSON.stringify(line)).toEqual(oldCargo(line));
    }
    // A requirement written plainly counts before a `version` further along the line.
    expect(cargoDeclaredEntry('k = "1" # version = "2"')).toEqual({ name: "k", spec: "1" });
    expect(cargoDeclaredEntry('serde = "1.0"')).toEqual({ name: "serde", spec: "1.0" });
    expect(cargoDeclaredEntry('  tokio = { features = ["full"], version = "=1.40.0" }')).toEqual({ name: "tokio", spec: "=1.40.0" });
    expect(cargoDeclaredEntry('k = "" , version = "2"')).toEqual({ name: "k", spec: "2" });
    for (const not of ['myversion = { subversion = "1" }', "k = 1", '= "1"', 'k "1"', ""]) expect(cargoDeclaredEntry(not), not).toBeNull();
  });
});

describe("a long line is read in a time no reader in the square comes near", () => {
  let dir: string;
  beforeEach(() => {
    dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1228-long-lines-")));
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));
  const N = 300_000;
  const blanks = " ".repeat(N);
  const SHAPES: Array<[string, string]> = [
    ["x, blanks, y", `x${blanks}y`],
    ["blanks, then x", `${blanks}x`],
    ["a key, a value, blanks, more", `k: v${blanks}w`],
    ["a key, blanks, a value", `k:${blanks}v`],
    ["an anchor, blanks, a value", `k: &a${blanks}x`],
    ["an anchor, blanks, a value with a carriage return in it", `k: &a${blanks}x\ry`],
    ["tabs, then x", `${"\t".repeat(N)}x`],
    ["a flow mapping of blanks", `k: {${blanks}}`],
  ];

  it.each(SHAPES)("pnpm-workspace.yaml: %s", (_name, line) => {
    for (const [where, text] of [["at the top", `${line}\ncatalog:\n  a: ^1.0.0\n`], ["in the catalog", `catalog:\n  a: ^1.0.0\n  ${line}\n`], ["in a named catalog", `catalogs:\n  one:\n    a: ^1.0.0\n    ${line}\n`]] as const) {
      fs.writeFileSync(path.join(dir, "pnpm-workspace.yaml"), text);
      fs.writeFileSync(path.join(dir, "package.json"), "{}");
      const started = performance.now();
      const catalogs = npmCatalogsFor(dir);
      catalogs.lookup("default", "a");
      expect(performance.now() - started, where).toBeLessThan(5_000);
    }
  }, 20_000);

  it("a Cargo manifest's dependency line", () => {
    const started = performance.now();
    for (const line of [`k=${blanks}`, `k=${blanks}x`, `k = ${"version ".repeat(N / 8)}`, `k = ${blanks}version${blanks}= "1"`, `k = version = "${"a".repeat(N)}`, `${blanks}k${blanks}=${blanks}"1"`]) cargoDeclaredEntry(line);
    expect(cargoDeclaredEntry(`k=${blanks}"1"`)).toEqual({ name: "k", spec: "1" });
    expect(performance.now() - started).toBeLessThan(5_000);
  }, 20_000);
});
