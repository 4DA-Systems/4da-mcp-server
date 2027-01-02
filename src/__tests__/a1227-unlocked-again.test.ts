// SPDX-License-Identifier: Apache-2.0
/**
 * A manifest with no lockfile that appears AFTER the project was read, past the 25 an answer lists (2026-12-27).
 *
 * The manifests read for their private sources are 512 where an answer lists 25 (a1227-unlocked-listing). A project
 * already read is read again only when a walk reports another shape (walkShape), and the shape named the listed 25
 * alone: a 31st library crate added to a repository of libraries, with a crate from a private registry, changed
 * nothing the walk reported, so its sources were not read until the server was started again.
 *
 * Nothing leaves the process: no tool is called, the layer is asked what it would withhold.
 *
 * A folder is read in the order its system lists it (by name on NTFS and APFS, by a hash on ext4), so WHICH 25 manifests
 * an answer lists differs between systems. The listing is given in name order here, so the manifest that appears is
 * past the 25th on every system and the rule is held on each (the mutation job runs on Linux).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ProjectWalk } from "../live/index.js";

vi.mock("../project-fs.js", async (original) => {
  const actual = await original<typeof import("../project-fs.js")>();
  const name = (e: unknown) => (typeof e === "string" ? e : (e as fs.Dirent).name);
  const projectReaddirSync = ((dir: string, options: never) => [...(actual.projectReaddirSync(dir, options) as unknown[])].sort((a, b) => (name(a) < name(b) ? -1 : name(a) > name(b) ? 1 : 0))) as typeof actual.projectReaddirSync;
  return { ...actual, projectReaddirSync };
});
// The setup of the suite has loaded the walk already: it is loaded again, over the listing replaced above.
vi.resetModules();
const { callMark, LiveIntelligence } = await import("../live/index.js");
const { scanProjectTree, treeResolutionGroups } = await import("../project-tree.js");

let scratch: string;
let project: string;

const write = (rel: string, text: string) => {
  fs.mkdirSync(path.dirname(path.join(project, rel)), { recursive: true });
  fs.writeFileSync(path.join(project, rel), text);
};
/** Names that sort as their numbers do: the 25 an answer lists are l00 to l24, in the order the walk reads a folder. */
const lib = (i: number, dependency: string) => write(`libs/l${String(i).padStart(2, "0")}/Cargo.toml`, `[package]\nname = "zq-l${i}"\nversion = "0.1.0"\n\n[dependencies]\n${dependency}\n`);
const walk: ProjectWalk = () => {
  const tree = scanProjectTree(project);
  return { groups: treeResolutionGroups(tree.entries), discovery: tree.discovery };
};

beforeEach(() => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-again-"));
  project = path.join(scratch, "project");
  fs.mkdirSync(project);
  // A project of its own at the root, so the walk finds one; then 30 library crates with no lockfile.
  write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies: {} }));
  write("package-lock.json", JSON.stringify({ name: "zq-app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-app", version: "1.0.0" } } }));
  for (let i = 0; i < 30; i++) lib(i, 'serde = "1"');
});

afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

describe("a manifest with no lockfile that appears after the project was read", () => {
  it("the 31st library crate, with a crate from a private registry: the next call withholds that crate", async () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    expect(live.lookupPrivateReason("crates.io", "zq-priv-new")).toBeNull();
    lib(30, 'zq-priv-new = { version = "1", registry = "zq" }');
    await live.beginCall(callMark());
    expect(live.lookupPrivateReason("crates.io", "zq-priv-new")).toMatch(/libs[\\/]l30[\\/]Cargo\.toml/);
    // A public crate declared beside it is as public as before.
    expect(live.lookupPrivateReason("crates.io", "serde")).toBeNull();
  });

  it("a crate from a private registry written into a manifest that was already read, past the 25: the same", async () => {
    const live = new LiveIntelligence(null);
    expect(live.readProject(project, walk)).toBe(true);
    lib(29, 'zq-priv-late = { version = "1", registry = "zq" }');
    await live.beginCall(callMark());
    expect(live.lookupPrivateReason("crates.io", "zq-priv-late")).toMatch(/libs[\\/]l29[\\/]Cargo\.toml/);
  });
});
