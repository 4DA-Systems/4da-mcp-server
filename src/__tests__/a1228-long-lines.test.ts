// SPDX-License-Identifier: Apache-2.0
/**
 * One long line in a file the server reads (second review of the readers, 2026-12-28, G1, and the lead's sweep after
 * it). Two readers took time in the square of a run of blanks, because a regular expression in each could give the
 * blanks to its next part one at a time: a line of `x`, 100 KB of blanks and `y` in a pnpm-workspace.yaml held the
 * server for 17 s, and `k=` with 80,000 blanks in a Cargo.toml with no lockfile for 3.6 s (both in 6.7.2 too). Each
 * is now read by position. Two things are held here: the new readers give the answers the old expressions gave (on
 * made-up lines, short ones, where the old expressions are still quick), and a long line is read in a time that no
 * reader in the square comes near (300 KB of blanks took the old ones minutes; the row's own time bound is the test).
 *
 * The sweep of 185 kinds of file and 88 shapes after it (ll/REPORT.md) found five places more: the prose that names an
 * unsafe directory (shell-safe.ts), the judge of a path's text (path-reach.ts), a .yarnrc.yml's yarnPath, the
 * `overrides:` of a pnpm-workspace.yaml and a poetry.lock's constraints. They are held the same way below.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { cargoDeclaredEntry } from "../live/lockfile-parsers.js";
import { parseGoMod, withoutGoComment } from "../live/lockfile-parsers-pygo.js";
import { _catalogKeyValueForTests, npmCatalogsFor } from "../live/npm-catalog.js";
import { allOverrideSpecs, withoutComment, workspaceYamlOverride } from "../live/overrides.js";
import { goIndirectRaise, parsePep508, poetryEntries, poetryToPep440, pythonLockParents, uvEntries } from "../live/pygo-parents.js";
import { addUnsafeDir, escapeUnsafeDirs, isPlainUrlFile, isShellSafeDir, liveUnsafeDirs, unsafeDirLabel } from "../live/shell-safe.js";
import { type PathReach, windowsPathReach } from "../path-reach.js";
import { projectYarn, yarnPathOf } from "../tools/upgrade-plan-yarn-version.js";
import { relativeDir } from "../tools/vulnerability-scan-format.js";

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

const pick = <T,>(of: readonly T[]): T => of[Math.floor(rnd() * of.length)];
/** `text` with one character put in, taken out or doubled, about every second time. */
const changed = (text: string, put: readonly string[]): string => {
  const at = Math.floor(rnd() * (text.length + 1));
  const change = rnd();
  if (change < 0.25) return text.slice(0, at) + pick(put) + text.slice(at);
  if (change < 0.4) return text.slice(0, at) + text.slice(at + 1);
  return change < 0.55 ? text.slice(0, at) + text.slice(Math.max(0, at - 1)) : text;
};

/** The judge of a path's text (path-reach.ts) as it was before the round of 2026-12-28, whole: only its three expressions changed. */
const oldReach = (() => {
  const LOCAL: PathReach = { kind: "local" };
  const THIS_MACHINE = new Set(["localhost", "127.0.0.1", "::1", "[::1]", "wsl$", "wsl.localhost"]);
  const DOS_DEVICE = /^(?:con|prn|aux|nul|com[1-9\u00b9\u00b2\u00b3]|lpt[1-9\u00b9\u00b2\u00b3]|conin\$|conout\$)$/i;
  const VOLUME_GUID = /^volume\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}$/i;
  const isSep = (c: string | undefined) => c === "\\" || c === "/";
  const dotsOnly = (component: string) => /^[. ]*\.[. ]*$/.test(component);
  const dosDevice = (text: string): PathReach | null => {
    for (const component of text.replace(/^[A-Za-z]:/, "").split(/[\\/]+/)) if (DOS_DEVICE.test(component.split(/[.:]/)[0].replace(/[ ]+$/, ""))) return { kind: "device", name: component };
    return null;
  };
  const unc = (rest: string, own: string | undefined): PathReach => {
    const components = rest.split(/[\\/]+/);
    const host = components[0];
    if (host === "") return { kind: "network", host: "" };
    const lower = host.toLowerCase();
    const mine = THIS_MACHINE.has(lower) || (own !== undefined && own.trim() !== "" && lower === own.trim().toLowerCase());
    if (!mine || components.slice(1).some(dotsOnly)) return { kind: "network", host };
    return ["pipe", "mailslot", "ipc$"].includes((components[1] ?? "").replace(/[. ]+$/, "").toLowerCase()) ? { kind: "device", name: components[1] } : LOCAL;
  };
  const device = (rest: string, own: string | undefined): PathReach => {
    const text = rest.replace(/^[\\/]+/, "");
    const components = text.split(/[\\/]+/);
    const first = components[0];
    const more = text.length > first.length;
    if (components.some(dotsOnly)) return { kind: "device", name: first };
    if (more && (/^[A-Za-z]:$/.test(first) || VOLUME_GUID.test(first))) return dosDevice(text.slice(first.length)) ?? LOCAL;
    if (more && first.toUpperCase() === "UNC") return unc(text.slice(first.length).replace(/^[\\/]+/, ""), own);
    return { kind: "device", name: first };
  };
  const reachOf = (text: string, own: string | undefined): PathReach => {
    if (/^[\\/]\?\?(?:[\\/]|$)/.test(text)) return text.length <= 4 ? { kind: "device", name: "\\??\\" } : device(text.slice(4), own);
    if (isSep(text[0]) && isSep(text[1])) {
      if (text[2] === "." || text[2] === "?") {
        if (text.length === 3) return { kind: "device", name: text };
        if (isSep(text[3])) return device(text.slice(4), own);
      }
      return unc(text.replace(/^[\\/]+/, ""), own);
    }
    return dosDevice(text) ?? LOCAL;
  };
  return (text: string, own?: string): PathReach => {
    const first = reachOf(text, own);
    return first.kind !== "local" ? first : reachOf(text.trim(), own);
  };
})();

/** The prose's rewriting (shell-safe.ts) as it was: every name an alternative of one expression, the longest first. */
const oldEscape = (text: string, dirs: Iterable<string>): string => {
  const quoted = (t: string) => t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const label = new Map<string, string>();
  for (const d of new Set([...dirs].filter((x) => !isShellSafeDir(x) && x.length > 0))) {
    label.set(d, unsafeDirLabel(d));
    if (d.includes("/")) label.set(d.replace(/\//g, "\\"), unsafeDirLabel(d));
  }
  const spellings = [...label.keys()].sort((a, b) => b.length - a.length);
  const one = (t: string) => `${quoted(t)}${isShellSafeDir(`${t.replace(/\\/g, "/")}/x`) ? "(?![/\\\\])" : ""}`;
  const pattern = (list: string[]) => (list.length > 0 ? new RegExp(`(?<![\\p{L}\\p{N}._-])(?:${list.map(one).join("|")})`, "gu") : null);
  const [all, outside] = [pattern(spellings.filter((t) => t.includes("`"))), pattern(spellings.filter((t) => !t.includes("`")))];
  const once = all ? text.replace(all, (m) => label.get(m) ?? m) : text;
  return outside ? once.split(/(`[^`\n]*`)/).map((part, i) => (i % 2 === 1 ? part : part.replace(outside, (m) => label.get(m) ?? m))).join("") : once;
};
const oldAncestors = (dir: string): string[] => {
  const parts = dir.split("/");
  return [dir, ...parts.slice(1).map((_, i) => parts.slice(0, i + 1).join("/")).filter((p) => p && !isShellSafeDir(p))];
};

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

  it("the judge of a path's text: the same answer on 200,000 made-up paths", () => {
    const starts = ["", "", "C:", "C:\\", "\\", "/", "\\\\", "//", "\\/", "\\\\.\\", "\\\\?\\", "//./", "\\??\\", "\\\\?\\UNC\\", "\\\\.\\C:\\", "\\\\?\\Volume{01234567-89ab-cdef-0123-456789abcdef}\\", "\\\\localhost\\", "//127.0.0.1/", "\\\\ZQBOX\\", "\\\\wsl$\\"];
    const components = ["a", "zq-a", "con", "NUL", "com1", "com0", "lpt\u00b9", "conin$", "pipe", "mailslot", "ipc$", "IPC$", "localhost", "zqhost", "h@8443", ".", "..", "...", ". .", " .", " ", "  ", "c$", "UNC", "x.txt", "console", ""];
    const tails = ["", "", "", " ", "  ", ".", "..", ". ", " .", " . ", ".txt", ":x", " x", "  .txt", ". x", "\t", "\u00a0"];
    const put = [" ", "  ", ".", "\\", "/", ":", "?", "\t", "x", "@"];
    const kinds = { local: 0, network: 0, device: 0 };
    for (let i = 0; i < 200_000; i++) {
      const parts = Array.from({ length: 1 + Math.floor(rnd() * 4) }, () => pick(components) + pick(tails));
      const text = changed(pick(starts) + parts.join(pick(["\\", "/", "\\\\", "\\"])), put);
      const now = windowsPathReach(text, "ZQBOX");
      kinds[now.kind]++;
      expect(now, JSON.stringify(text)).toEqual(oldReach(text, "ZQBOX"));
    }
    // Every answer was met often enough to have been compared.
    for (const [kind, n] of Object.entries(kinds)) expect(n, kind).toBeGreaterThan(20_000);
  }, 60_000);

  it("the prose that names an unsafe directory: the same text on 20,000 made-up answers", () => {
    const names = ["a", "b", "$", "$x", "a$(x)", "@s", "@", "a b", "-r", "w`t", "`", "\u{1F600}", "\u00e9", "C:", "", ".", "#", "x;y", "\ud83d"];
    const words = [" ", "in ", "see ", ", ", "`", "`npm ci` ", "x", "/", "\\", ".", "-", "\n", "\u{1F600}", "/x"];
    let met = 0;
    for (let i = 0; i < 20_000; i++) {
      const dirs = Array.from({ length: 1 + Math.floor(rnd() * 4) }, () => Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => pick(names)).join("/"));
      const all = new Set<string>();
      for (const d of dirs) if (d && !isShellSafeDir(d)) addUnsafeDir(all, d);
      expect([...all].sort()).toEqual([...new Set(dirs.filter((d) => d && !isShellSafeDir(d)).flatMap(oldAncestors))].sort());
      const text = Array.from({ length: 2 + Math.floor(rnd() * 5) }, () => pick(words) + (rnd() < 0.7 ? changed(pick([(d: string) => d, (d: string) => d.replace(/\//g, "\\")])(pick(dirs)), words) : "")).join("");
      const now = escapeUnsafeDirs({ t: text }, all).t;
      if (now !== text) met++;
      expect(now, JSON.stringify([text, [...all]])).toBe(oldEscape(text, all));
    }
    expect(met).toBeGreaterThan(5_000);
  }, 60_000);

  it("a directory longer than any command may name: the same text, with its ancestors not listed", () => {
    const segments = ["zq-a", "b", "$x", "c d", "w`t", "@s"];
    let met = 0;
    for (let i = 0; i < 60; i++) {
      const long = () => {
        const kind = i % 3;
        let d = pick(["", "$/", "zq/"]) + (kind === 0 ? "ab/".repeat(338) : kind === 1 ? "$".repeat(1000 + Math.floor(rnd() * 40)) : "a".repeat(1016 + Math.floor(rnd() * 12)));
        while (d.length < 1060) d += `/${pick(segments)}`;
        return d;
      };
      const one = long();
      const dirs = [one, rnd() < 0.5 ? `${one}/${pick(segments)}` : long(), "$"];
      const listed = new Set<string>();
      for (const d of dirs) addUnsafeDir(listed, d);
      expect([...listed].every((d) => d.length <= 1024 || dirs.includes(d))).toBe(true);
      const cut = () => {
        const d = pick(dirs);
        const at = d.slice(0, 1000 + Math.floor(rnd() * (d.length - 995)));
        return rnd() < 0.3 ? at.replace(/\//g, "\\") : at;
      };
      const text = `in ${cut()} and ${cut()}, \`cd ${cut()}\` x${cut()}/y ${cut()}`;
      const now = escapeUnsafeDirs({ t: text }, listed).t;
      if (now.includes('..."]') || now.includes("...]")) met++;
      expect(now, JSON.stringify([text, dirs])).toBe(oldEscape(text, new Set(dirs.flatMap(oldAncestors))));
    }
    expect(met).toBeGreaterThan(20);
  }, 60_000);

  it("a .yarnrc.yml's yarnPath: the same answer on 120,000 made-up texts, but for an empty value", () => {
    // The old expression's answer, the next one where it was a path of blanks only: `yarnPath: # none` has no value, and
    // the old expression gave " " (a fault: neither the .yarnrc.yml above nor packageManager was read then).
    let empty = 0;
    const oldYarnPath = (rc: string): string | null => {
      for (const m of rc.matchAll(/^yarnPath:\s*["']?([^"'#\r\n]+?)["']?\s*(?:#.*)?$/gm)) {
        if (m[1].trim() !== "") return m[1];
        empty++;
      }
      return null;
    };
    const [HEAD, WS, QUOTE, VALUE, TAIL] = [["yarnPath:", "yarnPath:", "yarnPath:", " yarnPath:", "nodeLinker: x\nyarnPath:", "yarnPath"], ["", " ", " ", "  ", "\t", "\n", "\n  ", "\r\n", "\u2028", "\u00a0"], ["", "", '"', "'"], [".yarn/releases/yarn-3.2.4.cjs", "a", "a b", "a  b", "", "a\u2028b", ">-"], ["", "", "# c", " # c", "#", "\n", "\r\n", "\nyarnPath: b", "\nyarnPath: 'c'\n", " x", "\ry"]];
    let found = 0;
    for (let i = 0; i < 120_000; i++) {
      const quote = pick(QUOTE);
      const rc = i % 3 === 0 ? `yarnPath:${made(["a", " ", "  ", "\t", "'", '"', "#", "\n", "\r", "\u2028", "yarnPath:", "\nyarnPath: "], 10)}` : changed(`${pick(HEAD)}${pick(WS)}${quote}${pick(VALUE)}${rnd() < 0.8 ? quote : pick(QUOTE)}${pick(WS)}${pick(TAIL)}`, [" ", '"', "'", "#", "\n", "\r", ":", "\u2028"]);
      const now = yarnPathOf(rc);
      if (now !== null) found++;
      expect(now, JSON.stringify(rc)).toBe(oldYarnPath(rc));
    }
    expect(found).toBeGreaterThan(30_000);
    expect(empty).toBeGreaterThan(100);
    expect(yarnPathOf('nodeLinker: x\nyarnPath: ".yarn/releases/yarn-3.2.4.cjs"  # pinned\n')).toBe(".yarn/releases/yarn-3.2.4.cjs");
    expect(yarnPathOf("yarnPath: # none\n")).toBeNull();
    expect(yarnPathOf('yarnPath: "a" b')).toBeNull();
  }, 60_000);

  it("a pnpm-workspace.yaml's override without its comment: the same answer on 120,000 made-up values", () => {
    for (let i = 0; i < 120_000; i++) {
      const text = i % 2 === 0 ? made(["a", " ", "  ", "\t", "#", " #", "# ", "\r", "\u2028", "'", "\u00a0"], 12) : changed(`${pick(["", " "])}${pick(["^1.0.0", "'1.0'", '"a#b"', "npm:zq-a@1", ""])}${pick(["", " ", "  ", "\t"])}${pick(["", "# c", "#c # d", "# c\rd", "#\u2028 # e"])}`, [" ", "#", "\r", "'"]);
      expect(withoutComment(text), JSON.stringify(text)).toBe(text.replace(/\s+#.*$/, ""));
    }
    const yaml = "overrides:\n  zq-a: ^1.2.0   # why\n  zq-b: '2.0.0#x'\n";
    expect(workspaceYamlOverride(yaml, "zq-a")).toBe("^1.2.0");
    expect(allOverrideSpecs(null, yaml).map((o) => `${o.name}@${o.spec}`)).toEqual(["zq-a@^1.2.0", "zq-b@2.0.0#x"]);
  });

  it("poetry's constraints, a PEP 508 requirement and the tables of poetry.lock and uv.lock: the same answers", () => {
    const [OP, V, WS] = [[">=", "<", "^", "~", "==", "!=", "~=", "===", "", "*"], ["1", "1.2", "3.8.1", "4.0", "2.*", "x", ""], ["", " ", "  ", ",", ", ", "\t", "\u00a0", "||"]];
    const oldClauses = (spec: string) => spec.split(",").flatMap((part) => part.trim().split(/\s+(?=[<>=!~^])/));
    const old508 = (requirement: string) => {
      const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\s*\[[^\]]*\])?\s*(.*)$/.exec(requirement.split(";")[0]);
      return !m || m[2].trim().startsWith("@") ? null : m[2].trim().replace(/^\(\s*/, "").replace(/\s*\)$/, "").replace(/\s+/g, "");
    };
    let read = 0;
    for (let i = 0; i < 60_000; i++) {
      const spec = changed(Array.from({ length: 1 + Math.floor(rnd() * 3) }, () => `${pick(WS)}${pick(OP)}${pick(["", "", " "])}${pick(V)}`).join(pick(WS)), [" ", ",", "=", "<", "1"]);
      // Each clause read by itself and joined is the whole read at once, when the clauses are the old expression's.
      const each = oldClauses(spec).map((c) => poetryToPep440(c));
      const now = poetryToPep440(spec);
      if (now) read++;
      expect(now, JSON.stringify(spec)).toBe(spec.includes("|") || each.includes(null) ? null : each.filter((c) => c !== "").join(","));
      const requirement = changed(`zq-a${pick(["", " ", "[x]", " [x] "])}${pick(["", "("])}${pick(WS)}${spec}${pick(WS)}${pick(["", ")", " )", ") "])}`, [" ", "(", ")", "@"]);
      expect(parsePep508(requirement)?.spec ?? null, JSON.stringify(requirement)).toBe(old508(requirement));
      const table = made(["a", "zq-b", " = ", "=", '"', '">=1"', "\n", "\n", "\r", "\u2028", " ", "{version = ", "}", "]", ","], 16);
      expect(poetryEntries(table), JSON.stringify(table)).toEqual(table.split(/^(?=[A-Za-z0-9"'][^=\n]*=)/m));
      const block = made(['{ name = "a"', '{name="b"', ' version = "1"', " }", "}", "{", '"', ", ", "\n", 'name = "c"', "{ "], 12);
      expect([...uvEntries(block)], JSON.stringify(block)).toEqual([...block.matchAll(/\{\s*name\s*=\s*"([^"]+)"([^}]*)\}/g)].map((m) => ({ name: m[1], rest: m[2] })));
    }
    expect(read).toBeGreaterThan(10_000);
    expect(poetryToPep440(">=3.9 <4.0")).toBe(">=3.9,<4.0");
  }, 60_000);

  it("a go.mod's comment, module and requirements: the same answers on 60,000 made-up lines", () => {
    const parts = ["a", "//", "/", " // c", "\r", "\u2028", " ", "\t", '"', "v1.0.0", "indirect", "(", "require ", "module "];
    let modules = 0;
    for (let i = 0; i < 60_000; i++) {
      const line = made(parts, 10);
      expect(withoutGoComment(line), JSON.stringify(line)).toBe(line.replace(/\/\/.*$/, ""));
      // (Few slashes: the old expression doubled its work with each.)
      const text = changed(`${pick(["", "// c\n", "go 1.21\n"])}module${pick([" ", "  ", "\t"])}${pick(["", '"'])}${pick(["a", "zq.example/m", "zq.example/a/b//c", "/a", "a/"])}${pick(["", '"'])}${pick(["", " ", " // c", "//c", " x", "\r", "\nrequire zq.example/b v1.0.0"])}`, [" ", "/", '"', "\n", "x", "\r"]);
      const now = parseGoMod(text).module;
      if (now !== null) modules++;
      expect(now, JSON.stringify(text)).toBe(/^module\s+"?([^\s"/]+(?:\/[^\s"]+)*)"?\s*(?:\/\/.*)?$/m.exec(text)?.[1] ?? null);
      const single = changed(`${pick(["require", "replace"])}${pick([" ", "  ", "\t ", "\r"])}${pick(["zq.example/b v1.0.0", "zq.example/b => ../b", "zq.example/b", "b\rc"])}`, [" ", "\r", "\t", "x"]).trim();
      const old = /^(require|replace)\s+(.+)$/.exec(single.replace(/\/\/.*$/, "").trim());
      const read = parseGoMod(single);
      const words = old?.[1] === "require" ? old[2].split(/\s+/) : [];
      expect(read.rawRequires.map((r) => `${r.module} ${r.version}`), JSON.stringify(single)).toEqual(words.length > 1 && /^v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/.test(words[1]) ? [`${words[0]} ${words[1]}`] : []);
    }
    expect(modules).toBeGreaterThan(20_000);
  }, 60_000);

  it("slashes at the end of a directory or a URL are taken off, and no others", () => {
    for (let i = 0; i < 30_000; i++) {
      const dir = made(["a", "/", "//", "\\", "b c", "."], 8);
      const n = (p: string) => p.replace(/\\/g, "/").replace(/\/+$/, "");
      expect(relativeDir(dir, ""), JSON.stringify(dir)).toBe(n(dir));
      const at = n(n(dir).replace(/\/[^/]*$/, ""));
      const expected = at === "" || at === "." || isShellSafeDir(at) ? [] : oldAncestors(at);
      expect([...liveUnsafeDirs({ getLockfileProblems: () => [{ file: dir }] })].sort(), JSON.stringify(dir)).toEqual([...new Set(expected)].sort());
      const url = `https://zq.example${made(["/", "//", "a", ":80", "$"], 6)}`;
      const m = /^[A-Za-z][A-Za-z0-9+.-]*:\/\/([^/?#]+)(\/[^?#]*)?$/.exec(url)!;
      const host = m[1].replace(/:\d{1,5}$/, "");
      expect(isPlainUrlFile(url), url).toBe(/^[A-Za-z0-9.-]+$/.test(host) && isShellSafeDir(`${host}${m[2] ?? ""}`.replace(/\/+$/, "")));
    }
  });
});

describe("the prose that names an unsafe directory builds no expression from the names", () => {
  // Counted, not timed: the old expression of 8,000 characters of names cost 4 to 22 s on one machine and under 2.5 s in a container.
  it("the longest expression built for a path of 6,000 characters is a short one", () => {
    const real = globalThis.RegExp;
    let longest = 0;
    let built = 0;
    const measured = (args: unknown[]) => {
      const source = args[0] instanceof real ? args[0].source : String(args[0]);
      built++;
      longest = Math.max(longest, source.length);
      return args as ConstructorParameters<typeof RegExp>;
    };
    globalThis.RegExp = new Proxy(real, { construct: (_t, args) => new real(...measured(args)), apply: (_t, _self, args) => real(...measured(args)) });
    try {
      new RegExp("counted");
      const dir = `a$(x)/${"b/".repeat(3_000)}`;
      const dirs = liveUnsafeDirs({ getLockfileProblems: () => [{ file: `${dir}req.txt` }] });
      const out = escapeUnsafeDirs({ reasons: [`${dir}req.txt was not found`, "in a$(x) too"] }, dirs);
      expect(out.reasons[1]).toBe(`in ${unsafeDirLabel("a$(x)")} too`);
    } finally {
      globalThis.RegExp = real;
    }
    expect(built).toBeGreaterThan(0);
    expect(longest).toBeLessThan(1_000);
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

  /** A reader was too slow for the shorter line: the longer one, minutes for a reader in the square, is not tried. */
  let tooSlow = false;
  describe.each([[100_000, 2_500], [300_000, 5_000]])("a line of %i characters, under %i ms", (N, bound) => {
    const blanks = " ".repeat(N);
    beforeEach(() => {
      if (tooSlow) throw new Error("a shorter line was read too slowly already");
    });
    /** Runs `read`, and holds it to the bound. */
    const quick = (read: () => void, what?: string) => {
      const started = performance.now();
      read();
      const took = performance.now() - started;
      if (took >= bound) tooSlow = true;
      expect(took, what).toBeLessThan(bound);
    };

    it.each([
      ["blanks inside a name", `a${blanks}b`],
      ["blanks before a dot", `a${blanks}.b${blanks}c`],
      ["blanks in a share of this machine", `\\\\localhost\\pipe${blanks}x`],
      ["dots and blanks in a share of this machine", `\\\\localhost\\pipe${". ".repeat(N / 2)}x`],
      ["a component of dots", `\\\\localhost\\c$\\${".".repeat(N)}x`],
      ["a component of dots after a device prefix", `\\\\?\\C:\\${".".repeat(N)}x`],
      ["blanks after a device prefix", `\\\\?\\C:\\a${blanks}b`],
      ["separators", `a${"\\/".repeat(N / 2)}b`],
      ["one-letter components", "a/".repeat(N / 2)],
      ["blanks around", `${blanks}a${blanks}`],
    ])("the judge of a path's text: %s", (_name, text) => {
      quick(() => windowsPathReach(text));
      expect(windowsPathReach(text)).toEqual({ kind: "local" });
    }, 20_000);

    it.each([
      // (Here the old expression took 4 to 22 s; at 12,000 characters it was refused, and at 14,000 it ended the process.)
      ["a/ in 8,000 characters", "a/".repeat(4_000)],
      ["a/ again and again", "a/".repeat(N / 2)],
      ["**/ again and again", "**/".repeat(N / 3)],
      ["a run of $, one character shorter than another", `${"$".repeat(N / 3)}/a`],
      ["slashes, then x", `$${"/".repeat(N)}x`],
    ])("a problem's file that names no real directory, in prose: %s", (_name, dir) => {
      quick(() => {
        const problems = [{ file: `${dir}req.txt` }, { file: `https://zq.example/${dir}` }];
        const dirs = liveUnsafeDirs({ getLockfileProblems: () => problems });
        expect(dirs.size).toBeLessThan(2_100);
        expect(relativeDir(dir, "/zq")).toBe(dir.replace(/(?<!\/)\/$/, ""));
        const out = escapeUnsafeDirs({ reasons: [`${dir}req.txt was not found`, `see ${dir.slice(1)}`, "nothing here"] }, dirs);
        expect(out.reasons[0]).toMatch(/^\[unsafe directory name, escaped: [^\]]*\]\/*(?:x|a\/?)?req\.txt was not found$/);
        expect(out.reasons[2]).toBe("nothing here");
      });
    }, 20_000);

    it("a .yarnrc.yml's yarnPath, read as the planner reads it", () => {
      fs.writeFileSync(path.join(dir, "yarn.lock"), "__metadata:\n  version: 6\n");
      fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ packageManager: "yarn@3.6.0" }));
      for (const line of [`yarnPath: a${blanks}b "x`, `yarnPath: a${blanks}" b`, `yarnPath:${blanks}"`, `yarnPath: "a"${blanks}b`, `yarnPath: ${"a ".repeat(N / 2)}'x`]) {
        fs.writeFileSync(path.join(dir, ".yarnrc.yml"), `${line}\n`);
        quick(() => expect(projectYarn(dir, dir)?.version, line.slice(0, 20)).toBe("3.6.0"));
      }
      fs.writeFileSync(path.join(dir, ".yarnrc.yml"), `yarnPath: .yarn/releases/yarn-3.2.4.cjs${blanks}# pinned\n`);
      quick(() => expect(projectYarn(dir, dir)?.version).toBe("3.2.4"));
    }, 20_000);

    it("a yarn.lock whose __metadata table names no version is read one way", () => {
      // Fifteen such lines took the old expression 30 s and each one more four times that: 2 KB of them never ended.
      fs.writeFileSync(path.join(dir, "yarn.lock"), `__metadata:\n${"    a\n".repeat(15)}`);
      const started = performance.now();
      expect(projectYarn(dir, dir)).toEqual({ version: null, lockfileFormat: null });
      expect(performance.now() - started).toBeLessThan(500);
      fs.writeFileSync(path.join(dir, "yarn.lock"), `__metadata:\n${"    a\n".repeat(15)}  version: 6\n`);
      expect(projectYarn(dir, dir)?.lockfileFormat).toBe(6);
    }, 20_000);

    it("an overrides entry of a pnpm-workspace.yaml", () => {
      for (const value of [`1.0.0${blanks}x`, `${"\t".repeat(N)}x`, `${" #".repeat(N / 2)}\rx`, "#".repeat(N), `1.0.0${blanks}# c`]) {
        const yaml = `overrides:\n  zq-a: ${value}\n  zq-b: 2.0.0\n`;
        quick(() => {
          workspaceYamlOverride(yaml, "zq-a");
          expect(allOverrideSpecs(null, yaml).at(-1)).toMatchObject({ name: "zq-b", spec: "2.0.0" });
        }, value.slice(0, 8));
      }
    }, 20_000);

    it("a poetry.lock and a uv.lock", () => {
      const poetry = (dependencies: string, python = ">=3.8") => `[[package]]\nname = "zq-a"\nversion = "1.0.0"\n\n[package.dependencies]\n${dependencies}\n\n[[package]]\nname = "zq-b"\nversion = "1.0.0"\n\n[metadata]\npython-versions = "${python}"\n`;
      const files: Array<[string, string]> = [
        ["poetry.lock", poetry(`zq-b = "1${blanks}x"`)],
        ["poetry.lock", poetry(`zq-b = {version = ">=1${blanks}x", markers = "${blanks}x"}`)],
        ["poetry.lock", poetry('zq-b = ">=1"', `3${blanks}x`)],
        ["poetry.lock", poetry(`zq-b = ">=1"\n${"a\r".repeat(N / 2)}`)],
        ["poetry.lock", poetry('zq-b = ">=1"').replace("[metadata]\n", "[metadata]\r".repeat(N / 3)).replace("python-versions", "python")],
        ["uv.lock", `version = 1\n\n[[package]]\nname = "zq-a"\nversion = "1.0.0"\ndependencies = [${'{ name = "zq-b" }, '.repeat(2)}${'{name="c"'.repeat(N / 3)}\n`],
      ];
      files.forEach(([name, text], i) => {
        const at = path.join(dir, String(i));
        fs.mkdirSync(at);
        fs.writeFileSync(path.join(at, name), text);
        quick(() => expect(pythonLockParents(path.join(at, name), "zq-b", "1.0.0")?.edges.map((e) => e.parent)).toEqual(["zq-a"]), String(i));
      });
      quick(() => parsePep508(`zq-a (>=1${blanks}x`));
    }, 20_000);

    it("a go.mod's module and require lines", () => {
      // Thirty-one segments and a word after them took the old expression 80 s, and each segment more twice that.
      quick(() => expect(parseGoMod(`module a${"/a".repeat(31)} x\n`).module).toBeNull());
      quick(() => expect(parseGoMod(`module a${"/a".repeat(N / 2)} x\nmodule zq.example/m\n`).module).toBe("zq.example/m"));
      for (const line of [`require${blanks}x\ry`, `replace${blanks}x\ry`, `${"/".repeat(N)}\rx`, `${"// indirect ".repeat(N / 12)}\rx`, `module${blanks}"`]) quick(() => expect(parseGoMod(`${line}\nrequire zq.example/b v1.0.0\n`).requires).toHaveLength(1), line.slice(0, 12));
    }, 20_000);

    it("a go.mod's exclude block", () => {
      fs.writeFileSync(path.join(dir, "go.mod"), `module zq.example/m\n\ngo 1.21\n\nrequire zq.example/b v1.0.0 // indirect\n\nexclude (\n\tzq.example/c v1.0.0 ${"//".repeat(N / 2)}\rx\n\tzq.example/d v1.0.0 // why\n)\n`);
      quick(() => {
        expect(goIndirectRaise(path.join(dir, "go.mod"), "zq.example/b", "v1.0.0", "1.1.0")).toBe("go get zq.example/b@v1.1.0");
        expect(goIndirectRaise(path.join(dir, "go.mod"), "zq.example/d", "v1.0.0", "1.1.0")).toBeNull();
      });
    }, 20_000);
  });
});
