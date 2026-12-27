// SPDX-License-Identifier: Apache-2.0
/**
 * The settings of a folder that holds a manifest and no lockfile (reported by the second fix of the private-source
 * readers, 2026-12-27; reproduced over stdio; in 6.7.2 too).
 *
 * A sub-project with a lockfile is a group, and what its folder's settings make of the registry holds for a package
 * that is not installed yet. One with a package.json alone was no group: a private `registry=` in the `.npmrc` beside
 * it was read and asked by nobody, and a name declared only there was looked up (6 requests). A registry Bun takes
 * from a dotenv file beside such a package.json was not read at all: the walk recorded no folder for it.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { BUN_DOTENV_FILES } from "../live/dotenv-registry.js";
import { BUN_DOTENV_NAMES, scanProjectTree } from "../project-tree.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask } = requestsOfLayouts();
const ROOT = `{ "name": "root", "version": "1.0.0", "private": true }`;
const SUB = `{ "name": "sub", "version": "1.0.0", "private": true, "dependencies": { "zq-lib": "1.0.0" } }`;
const PRIVATE = "https://npm.zq-priv.invalid/";

describe("a package.json with no lockfile, in a folder whose settings name a private registry", () => {
  it.each([
    ["an .npmrc", { "t/x/.npmrc": `registry=${PRIVATE}\n` }, ".npmrc"],
    ["a dotenv file Bun loads", { "t/x/.env": `BUN_CONFIG_REGISTRY=${PRIVATE}\n` }, "BUN_CONFIG_REGISTRY"],
    ["another of them", { "t/x/.env.production.local": `NPM_CONFIG_REGISTRY=${PRIVATE}\n` }, "NPM_CONFIG_REGISTRY"],
  ])("%s: the name it declares and one not installed yet are never sent, and the reason names the setting", async (_name, files, said) => {
    const got = await ask({ files: { "package.json": ROOT, "t/x/package.json": SUB, ...files } }, "npm", ["zq-lib", "zq-new"]);
    expect(got.sent).toEqual([]);
    expect(got.answers).toContain(said);
    expect(got.answers).toContain("NOT CHECKED (private)");
  });

  it.each([
    ["the public registry in the .npmrc", { "t/x/.npmrc": "registry=https://registry.npmjs.org/\n" }],
    ["a dotenv file that writes none of the names", { "t/x/.env": "DATABASE_URL=postgres://zq.invalid/app\nNODE_ENV=production\n" }],
    ["a dotenv file that writes the public registry", { "t/x/.env": "BUN_CONFIG_REGISTRY=https://registry.npmjs.org/\n" }],
    ["no settings at all", {}],
    ["a dotenv file with the name in a folder that holds no package.json", { "t/y/.env": `BUN_CONFIG_REGISTRY=${PRIVATE}\n` }],
    ["a private .npmrc in a folder whose only manifest is another ecosystem's", { "t/c/.npmrc": `registry=${PRIVATE}\n`, "t/c/Cargo.toml": `[package]\nname = "c"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n` }],
  ])("%s: the names are looked up", async (_name, files) => {
    const got = await ask({ files: { "package.json": ROOT, "t/x/package.json": SUB, ...files } }, "npm", ["zq-new"]);
    expect(got.naming("zq-new").length).toBeGreaterThan(0);
  });
});

describe("the folders the walk records for the rules", () => {
  it("a package.json beside a dotenv file Bun loads is one; the file alone is none, and no other dotenv file makes one", () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-mfs-")));
    try {
      const put = (rel: string, text: string) => {
        fs.mkdirSync(path.dirname(path.join(dir, rel)), { recursive: true });
        fs.writeFileSync(path.join(dir, rel), text);
      };
      put("package.json", ROOT);
      for (const [i, name] of BUN_DOTENV_FILES.entries()) {
        put(`with${i}/package.json`, SUB);
        put(`with${i}/${name}`, "A=1\n");
      }
      put("alone/.env", "A=1\n");
      put("other/package.json", SUB);
      put("other/.env.development", "A=1\n");
      put("other/.env.test", "A=1\n");
      const recorded = (scanProjectTree(dir).discovery?.registryConfigDirs ?? []).map((d) => path.relative(dir, d)).sort();
      expect(recorded).toEqual(BUN_DOTENV_FILES.map((_, i) => `with${i}`));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("the walk's list of those files is the readers' list", () => {
    expect([...BUN_DOTENV_NAMES].sort()).toEqual([...BUN_DOTENV_FILES].sort());
  });
});
