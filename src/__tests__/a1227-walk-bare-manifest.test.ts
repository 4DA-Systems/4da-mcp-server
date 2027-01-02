// SPDX-License-Identifier: Apache-2.0
/**
 * A Cargo.toml that declares nothing is not parsed for what it cannot hold (2026-12-27).
 *
 * The walk reads every manifest with no lockfile beside it. For one that declares no dependency it then parsed the
 * whole file twice more: once for dependencies in a spelling its line reader does not count, once for a `workspace`
 * table. 40 such files of 3.9 MB took the walk 10.4 s, its whole time budget, where 6.7.2 took 4 to 7 s (review E1 of
 * the round-3 fixes, E4). A file that holds neither the word nor a backslash, with which a quoted key can spell it,
 * cannot write either, and is not parsed for it. What the walk reports is as before.
 *
 * Nothing leaves the process: the walk reads a scratch folder.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The two readers the walk calls for a manifest that declares nothing, counted (the real ones do the work).
vi.mock("../live/registry-spellings.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../live/registry-spellings.js")>();
  return { ...real, tomlPaths: vi.fn(real.tomlPaths), tomlDependencyEntries: vi.fn(real.tomlDependencyEntries) };
});

// The setup of the tests has loaded the walk by now, with the real readers: loaded again, it takes the counted ones.
vi.resetModules();
const { tomlDependencyEntries, tomlPaths } = await import("../live/registry-spellings.js");
const { scanProjectTree } = await import("../project-tree.js");

let dir: string;
beforeEach(() => {
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "zq-bare-")));
  fs.mkdirSync(path.join(dir, ".git"));
  vi.mocked(tomlPaths).mockClear();
  vi.mocked(tomlDependencyEntries).mockClear();
});
afterEach(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

const crate = (rel: string, text: string) => {
  fs.mkdirSync(path.join(dir, rel), { recursive: true });
  fs.writeFileSync(path.join(dir, rel, "Cargo.toml"), text);
};
const PACKAGE = (name: string) => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n`;
/** What the walk says of the manifests: the ones it lists with their counts, and the ones it gives to be read for sources. */
const walked = () => {
  const { discovery } = scanProjectTree(dir);
  const listed = Object.fromEntries((discovery.unlockedManifests ?? []).map((m) => [m.path, m.dependencies]));
  return { listed, sources: (discovery.unlockedForSources ?? []).map((m) => m.path).sort() };
};

describe("a manifest that declares nothing", () => {
  it("(the readers this file counts are the ones the walk calls)", () => {
    crate("ws", '[workspace]\nmembers = ["m"]\n');
    walked();
    expect(tomlPaths).toHaveBeenCalled();
  });

  it("is not parsed for dependencies or for a workspace table when it holds neither word, and is still given to be read", () => {
    crate("bare", `${PACKAGE("zq-bare")}\n[package.metadata.docs]\nall-features = true\n`);
    const got = walked();
    expect(got.listed).toEqual({});
    expect(got.sources).toEqual(["bare/Cargo.toml"]);
    expect(tomlPaths).not.toHaveBeenCalled();
    expect(tomlDependencyEntries).not.toHaveBeenCalled();
  });

  it("is still read for what it may write: a table of its own, a table in another letter case, a workspace, a key spelled with an escape", () => {
    crate("own-table", `${PACKAGE("zq-own")}\n[dependencies.zq-x]\nversion = "1"\n`);
    crate("upper", `${PACKAGE("zq-upper")}\n[Dev_Dependencies]\nzq-y = "1"\n`);
    crate("ws", '[workspace]\nmembers = ["m"]\n');
    crate("escaped", '["work\\u0073pace"]\nmembers = ["m"]\n');
    crate("bare", PACKAGE("zq-bare"));
    const got = walked();
    // Listed with what they declare; a workspace root that declares nothing itself is listed with none.
    expect(got.listed).toEqual({ "own-table/Cargo.toml": 1, "upper/Cargo.toml": 1, "ws/Cargo.toml": 0, "escaped/Cargo.toml": 0 });
    expect(got.sources).toEqual(["bare/Cargo.toml", "escaped/Cargo.toml", "own-table/Cargo.toml", "upper/Cargo.toml", "ws/Cargo.toml"]);
  });
});
