// SPDX-License-Identifier: Apache-2.0
/**
 * A list under a map's key grows in place (2026-12-27, in 6.7.2 too).
 *
 * `map.set(key, [...(map.get(key) ?? []), value])` copies the whole list for each value, so n values under one key
 * cost n squared, and what stands under one key is a file's to say: the versions of one crate in a Cargo.lock. One
 * written to hold 120,000 kept the server from answering anything for 59 s at its first call (60,000: 14 s; 30,000:
 * 3.4 s; C:\4da-wt\audit-1227\scripts\many-locked-net.mjs). Thirty-one places built lists that way. They call
 * pushTo / pushAllTo now, and the second test fails when the copying form comes back anywhere in the sources.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";

import { parseCargoLockPackages } from "../live/lockfile-parsers.js";
import { pushAllTo, pushTo } from "../live/push-to.js";

describe("pushTo and pushAllTo", () => {
  it("add in the order given, and make the list when there is none", () => {
    const map = new Map<string, number[]>();
    pushTo(map, "a", 1);
    const list = map.get("a");
    pushTo(map, "a", 2);
    pushTo(map, "b", 3);
    expect([...map]).toEqual([["a", [1, 2]], ["b", [3]]]);
    // In place: the list a caller holds is the list that grew.
    expect(map.get("a")).toBe(list);
  });

  it("pushAllTo takes any number of values, none included, and never keeps the caller's array", () => {
    const map = new Map<string, string[]>();
    const given = ["x", "y"];
    pushAllTo(map, "k", given);
    pushAllTo(map, "k", []);
    pushAllTo(map, "k", new Set(["z"]));
    pushAllTo(map, "empty", []);
    given.push("changed after");
    expect([...map]).toEqual([["k", ["x", "y", "z"]], ["empty", []]]);
  });
});

describe("the sources", () => {
  const src = path.join(__dirname, "..");
  const files: string[] = [];
  const walk = (dir: string) => {
    for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
      if (e.isDirectory()) {
        if (e.name !== "__tests__") walk(path.join(dir, e.name));
      } else if (e.name.endsWith(".ts") && !e.name.endsWith(".d.ts")) files.push(path.join(dir, e.name));
    }
  };
  walk(src);

  // `X.set(K, [...(X.get(K) ?? []), ...` : the list copied to add to it.
  const COPYING = /\.set\([^,;]*,\s*\[\s*\.\.\.\(\s*[^;]*?\.get\([^;]*?\)\s*\?\?\s*\[\]\s*\)/;
  // One line may: it takes one version out of a crate's list and puts another in, once per step of a plan, and a
  // plan has at most 200 rows (plan-row-limit.ts).
  const ALLOWED = [["tools/upgrade-planner-cargo-steps.ts", "st.locked.set(m.crate, [...(st.locked.get(m.crate) ?? []).filter((x) => x !== m.from && x !== m.to), m.to]);"]];

  it("build no list by copying it for each value", () => {
    expect(files.length).toBeGreaterThan(250);
    const found: string[] = [];
    const allowed = new Set<string>();
    for (const file of files) {
      const rel = path.relative(src, file).replace(/\\/g, "/");
      if (rel === "live/push-to.ts") continue; // its comment quotes the form
      for (const [i, line] of fs.readFileSync(file, "utf8").split("\n").entries()) {
        if (!COPYING.test(line)) continue;
        const known = ALLOWED.find(([f, text]) => f === rel && line.trim() === text);
        if (known) allowed.add(known.join("\0"));
        else found.push(`${rel}:${i + 1} ${line.trim().slice(0, 140)}`);
      }
    }
    expect(found).toEqual([]);
    // An allowed line that is gone leaves the list.
    expect(allowed.size).toBe(ALLOWED.length);
  });

  it("the gate reads the form it is there for", () => {
    for (const line of ["m.set(k, [...(m.get(k) ?? []), v]);", "byName.set(r.name, [ ...( byName.get(r.name) ?? [] ), r.spec]);", "index.byKey.set(key, [...(index.byKey.get(key) ?? []), ...list]);"]) expect(COPYING.test(line), line).toBe(true);
    for (const line of ["pushTo(m, k, v);", "const near = [...(index.byKey.get(key) ?? []), ...index.unkeyed];", "m.set(k, [v]);"]) expect(COPYING.test(line), line).toBe(false);
  });
});

describe("a Cargo.lock that holds very many versions of one crate", () => {
  it("is parsed to every one of them (what the first of the copying lists was built from)", () => {
    const count = 20_000;
    let lock = 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = [\n "zq-one",\n]\n';
    for (let i = 0; i < count; i++) lock += `\n[[package]]\nname = "zq-one"\nversion = "1.0.${i}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`;
    const packages = parseCargoLockPackages(lock);
    expect(packages.length).toBe(count + 1);
    const versions = new Map<string, string[]>();
    for (const p of packages) pushTo(versions, p.name, p.version);
    expect(versions.get("zq-one")?.length).toBe(count);
    expect(versions.get("zq-one")?.at(-1)).toBe(`1.0.${count - 1}`);
  });
});
