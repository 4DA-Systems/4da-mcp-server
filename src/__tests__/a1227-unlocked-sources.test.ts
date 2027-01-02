// SPDX-License-Identifier: Apache-2.0
/**
 * The manifests with no lockfile (cloud review 2026-12-22, F15), read by folder as the folder is written.
 *
 * unlockedManifestSources keeps one key per ecosystem and folder, so that a folder a group already reads is not read
 * again. The key was the lowercased path: on a file system that tells `Svc` from `svc`, two folders, the second one's
 * manifest was never read, and a crate it takes from a private registry was asked of crates.io by name. The same
 * folding, in two other keys, let cargo and the server itself open a share (review 2026-12-27, N3).
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { unlockedManifestSources, type ResolutionGroup } from "../live/resolution.js";

let root: string;
const manifest = (crate: string) => `[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n${crate} = { version = "1.0.0", registry = "zq" }\n`;
const write = (rel: string, body: string) => {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), body);
};
const group = (dir: string) => ({ language: "rust", dir }) as unknown as ResolutionGroup;
/** The crates a manifest takes from the private registry (the package's own name, local code, is an entry too). */
const names = (found: ReturnType<typeof unlockedManifestSources>) => found.entries.map((e) => e.entry.name).filter((n) => n.startsWith("zq-")).sort();

beforeEach(() => {
  root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-unlocked-")));
});
afterEach(() => fs.rmSync(root, { recursive: true, force: true }));

/** Whether this file system tells two names apart that differ only in case (Linux: yes; Windows and macOS as installed: no). */
function caseSensitiveHere(): boolean {
  const probe = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-CaseProbe-"));
  try {
    return !fs.existsSync(probe.replace("CaseProbe", "caseprobe"));
  } finally {
    fs.rmSync(probe, { recursive: true, force: true });
  }
}

describe("a manifest with no lockfile is read once per folder", () => {
  it("a folder a group already reads is not read again", () => {
    write("svc/Cargo.toml", manifest("zq-in-group"));
    const found = unlockedManifestSources(root, [{ path: "svc/Cargo.toml", ecosystem: "crates.io" }], [group(path.join(root, "svc"))]);
    expect(found).toEqual({ entries: [], unread: [], files: [] });
  });

  it("two folders are two folders: each one's private source is read", () => {
    write("svc/Cargo.toml", manifest("zq-one"));
    write("other/Cargo.toml", manifest("zq-two"));
    const found = unlockedManifestSources(root, [{ path: "svc/Cargo.toml", ecosystem: "crates.io" }, { path: "other/Cargo.toml", ecosystem: "crates.io" }], []);
    expect(names(found)).toEqual(["zq-one", "zq-two"]);
  });

  describe.runIf(caseSensitiveHere())("where the file system tells `Svc` from `svc`", () => {
    it("both manifests are read, each for its own crate", () => {
      write("svc/Cargo.toml", manifest("zq-lower"));
      write("Svc/Cargo.toml", manifest("zq-upper"));
      const found = unlockedManifestSources(root, [{ path: "svc/Cargo.toml", ecosystem: "crates.io" }, { path: "Svc/Cargo.toml", ecosystem: "crates.io" }], []);
      expect(names(found)).toEqual(["zq-lower", "zq-upper"]);
      expect(found.files).toHaveLength(2);
    });

    it("a group in `svc` does not stand for the manifest in `Svc`", () => {
      write("svc/Cargo.toml", manifest("zq-lower"));
      write("Svc/Cargo.toml", manifest("zq-upper"));
      const found = unlockedManifestSources(root, [{ path: "Svc/Cargo.toml", ecosystem: "crates.io" }], [group(path.join(root, "svc"))]);
      expect(names(found)).toEqual(["zq-upper"]);
    });
  });
});
