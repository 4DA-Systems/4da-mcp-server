// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane u1 (found by the lead's independent check on 6.6.0): upgrade_impact stated a
 * false from-version in a Cargo workspace. A member that is also an npm project (package.json and
 * its lockfile beside Cargo.toml) is its own resolution group, and with no Cargo.lock in it its
 * Cargo.toml is read as declared requirements: `reqwest = "0.11.20"` became a row whose `version`
 * is the requirement's floor. 6.6.0 then said "This project has 2 versions of reqwest; from_version
 * is the oldest direct dependency", listed 0.11.20 as an installed copy and read the range from it,
 * while the workspace Cargo.lock holds 0.11.24. A requirement is not an installed copy: the
 * from-version and the copies come from lockfiles, in every ecosystem. Offline.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterAll, describe, expect, it } from "vitest";
import { LiveIntelligence } from "../live/index.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { analyzeUpgradeImpact, type InstalledDep } from "../tools/upgrade-impact.js";
import { createUpgradeNet } from "../live/upgrade-sources.js";
import { npmPackage, tgz, world } from "./helpers/a1201-world.js";

const made: string[] = [];
afterAll(() => {
  for (const d of made) fs.rmSync(d, { recursive: true, force: true });
});

function workspace(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-ws-"));
  made.push(dir);
  const write = (rel: string, text: string) => {
    fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
    fs.writeFileSync(path.join(dir, rel), text);
  };
  write("Cargo.toml", '[workspace]\nmembers = ["app", "lib"]\nresolver = "2"\n');
  write("app/Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nzqhttp = "0.11.20"\nlib = { path = "../lib" }\n');
  write("app/src/main.rs", "use zqhttp::Client;\nfn main() { let _ = Client::new(); }\n");
  // The member is also an npm project (a crate with a web front end): its own resolution group.
  write("app/package.json", JSON.stringify({ name: "app-ui", version: "0.1.0", dependencies: { "left-pad": "1.3.0" } }));
  write("app/package-lock.json", JSON.stringify({ name: "app-ui", lockfileVersion: 3, packages: { "": { name: "app-ui", dependencies: { "left-pad": "1.3.0" } }, "node_modules/left-pad": { version: "1.3.0" } } }));
  write("lib/Cargo.toml", '[package]\nname = "lib"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nzqhttp = "0.11"\n');
  write("lib/src/lib.rs", "pub fn f() { let _ = zqhttp::Client::new(); }\n");
  write("Cargo.lock", ["version = 3", "", "[[package]]", 'name = "app"', 'version = "0.1.0"', "", "[[package]]", 'name = "lib"', 'version = "0.1.0"', "", "[[package]]", 'name = "zqhttp"', 'version = "0.11.24"', 'source = "registry+https://github.com/rust-lang/crates.io-index"', ""].join("\n"));
  return dir;
}

function cratesWorld() {
  const w = world();
  w.routes["https://crates.io/api/v1/crates/zqhttp"] = () =>
    Response.json({ crate: { name: "zqhttp", repository: null }, versions: ["0.11.20", "0.11.22", "0.11.24", "0.11.27", "0.12.0"].map((num, i) => ({ num, created_at: `2025-0${i + 1}-01T00:00:00Z` })) });
  w.routes["https://static.crates.io/crates/zqhttp/zqhttp-0.12.0.crate"] = () => new Response(new Uint8Array(tgz({ "zqhttp-0.12.0/CHANGELOG.md": "## 0.12.0\n- x\n\n## 0.11.27\n- y\n" })));
  return w;
}

describe("a manifest's requirement is never an installed copy", () => {
  it("Cargo workspace: from_version and the copies come from the workspace Cargo.lock, and the member's requirement is named as one", async () => {
    const dir = workspace();
    const live = new LiveIntelligence(new Database(":memory:"));
    const { entries, discovery } = scanProjectTree(dir);
    live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
    const installed = [...live.getResolvedDeps(), ...live.getAuditDeps()] as InstalledDep[];
    // The resolver does hand over the member's requirement as a row (that is how 6.6.0 went wrong).
    expect(installed.filter((d) => d.name === "zqhttp").map((d) => d.version).sort()).toEqual(["0.11.20", "0.11.24", "0.11.24"]);
    const r = (await analyzeUpgradeImpact({ package: "zqhttp", ecosystem: "crates.io", to_version: "0.12.0" }, { net: createUpgradeNet(null, cratesWorld().fetch), projectRoot: dir, installed, offline: false, github: "off" })) as Record<string, any>;
    expect(r.from_version).toBe("0.11.24");
    expect(r.installed_copies).toBeUndefined();
    expect(r.versions_between.map((v: { version: string }) => v.version)).toEqual(["0.11.27", "0.12.0"]);
    expect(r.declared_requirements).toEqual([{ requirement: "0.11.20", declared_in: ["app"] }]);
    expect(r.declared_requirements_note).toMatch(/a requirement, not an installed copy, so it is not counted as one and from_version comes from the lockfile/);
    expect(r.summary).toMatch(/^zqhttp 0\.11\.24 -> 0\.12\.0/);
  });

  // The same confusion is possible wherever a manifest is read without a lockfile: npm package.json
  // ranges, PyPI requirement ranges, Cargo.toml requirements.
  it.each([
    ["npm", "zqnpm"],
    ["crates.io", "zqhttp"],
  ] as const)("%s: only requirement rows: the answer asks for from_version and names the requirement, never uses its floor", async (eco, name) => {
    const w = eco === "crates.io" ? cratesWorld() : world();
    if (eco === "npm") npmPackage(w, name, { versions: { "1.2.0": { date: "2025-01-01T00:00:00Z" }, "2.0.0": { date: "2025-02-01T00:00:00Z" } } });
    const installed: InstalledDep[] = [{ name, version: eco === "npm" ? "1.2.0" : "0.11.20", ecosystem: eco, isDirect: true, declaredRange: eco === "npm" ? "^1.2.0" : "0.11.20", sourceDirs: [] }];
    const r = (await analyzeUpgradeImpact({ package: name, ecosystem: eco }, { net: createUpgradeNet(null, w.fetch), projectRoot: null, installed, offline: false, github: "off" })) as Record<string, any>;
    expect(r.error).toMatch(new RegExp(`No lockfile in this project pins "${name}": its manifests only require it \\(.*\\), which is not an installed version\\. Pass from_version`));
    expect(r.from_version).toBeUndefined();
  });

  it("an installed copy next to a requirement row: the copy is from_version, and no second 'copy' is invented", async () => {
    const w = world();
    npmPackage(w, "zqnpm", { versions: { "1.2.0": { date: "2025-01-01T00:00:00Z" }, "1.4.1": { date: "2025-01-15T00:00:00Z" }, "2.0.0": { date: "2025-02-01T00:00:00Z" } } });
    const installed: InstalledDep[] = [
      { name: "zqnpm", version: "1.4.1", ecosystem: "npm", isDirect: true, sourceDirs: ["/p"] },
      { name: "zqnpm", version: "1.2.0", ecosystem: "npm", isDirect: true, declaredRange: "^1.2.0", sourceDirs: ["/p/tools"] },
    ];
    const r = (await analyzeUpgradeImpact({ package: "zqnpm", ecosystem: "npm", to_version: "2.0.0" }, { net: createUpgradeNet(null, w.fetch), projectRoot: "/p", installed, offline: false, github: "off" })) as Record<string, any>;
    expect(r.from_version).toBe("1.4.1");
    expect(r.installed_copies).toBeUndefined();
    expect(r.declared_requirements).toEqual([{ requirement: "^1.2.0", declared_in: ["tools"] }]);
  });
});
