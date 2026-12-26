// SPDX-License-Identifier: Apache-2.0
/**
 * Which manifests with no lockfile are read for the private sources they name (conformance check of 2026-12-27).
 *
 * The first 25 the walk listed were read, whatever they were: with 25 pyproject.toml before it, a Cargo.toml was not,
 * and a crate it takes from a private registry was sent when dependency_check was asked about it. A Cargo.toml and a
 * package.json, the two kinds that are read this way, now have 25 places of their own.
 */
import { describe, expect, it } from "vitest";
import { scanProjectTree } from "../project-tree.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();
const ROOT = { "package.json": '{"name":"app","version":"1.0.0"}', "package-lock.json": '{"name":"app","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"app","version":"1.0.0"}}}' };
const two = (i: number) => String(i).padStart(2, "0");
const python = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`a${two(i)}/pyproject.toml`, '[project]\nname = "x"\nversion = "1"\ndependencies = ["requests"]\n']));
const crates = (n: number) => Object.fromEntries(Array.from({ length: n }, (_, i) => [`c${two(i)}/Cargo.toml`, `[package]\nname = "app${two(i)}"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nzq-c${two(i)} = { version = "1.0.0", registry = "zq" }\n`]));
const NPM = { "d/package.json": '{"name":"d","version":"1.0.0","dependencies":{"zq-n":"git+https://git.zq-private.example/x.git"}}' };

describe("a Cargo.toml and a package.json with no lockfile, after 25 manifests of another kind", () => {
  it("each is read for its private source: neither name is sent", async () => {
    const files = { ...ROOT, ...python(26), ...crates(1), ...NPM };
    const crate = await ask({ files }, "crates.io", ["zq-c00"]);
    expect(crate.naming("zq-c00")).toEqual([]);
    const listed = scanProjectTree(folder()).discovery?.unlockedManifests?.map((m) => m.path) ?? [];
    expect(listed).toContain("c00/Cargo.toml");
    expect(listed).toContain("d/package.json");
    // The other kind keeps its own 25, and the count covers them all.
    expect(listed.filter((p) => p.endsWith("pyproject.toml"))).toHaveLength(25);
    expect(scanProjectTree(folder()).discovery?.unlockedManifestsCount).toBe(28);
  });

  it("the npm package the same", async () => {
    expect((await ask({ files: { ...ROOT, ...python(25), ...NPM } }, "npm", ["zq-n"])).naming("zq-n")).toEqual([]);
  });

  it("the two kinds share 25 places: the 26th is not read, as the CHANGELOG says", async () => {
    const got = await ask({ files: { ...ROOT, ...crates(25), ...NPM } }, "npm", ["zq-n"]);
    expect(scanProjectTree(folder()).discovery?.unlockedManifests).toHaveLength(25);
    expect(got.naming("zq-n").length).toBeGreaterThan(0);
  });
});
