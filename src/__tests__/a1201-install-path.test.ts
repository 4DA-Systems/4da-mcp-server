// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane D (assessment 2026-12-01, track D):
 * - CI's install smoke and bundle jobs fail when an installed package has an install script or a
 *   native binary (scripts/smoke-installed.mjs). better-sqlite3 had both, and every `npx` start paid
 *   for them (F3); this keeps the next dependency from bringing them back unnoticed.
 * - In a folder with no project the server said "tools will return empty results" on stderr while the
 *   tools answer that nothing was checked; the line now says what the tools do.
 */
import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const root = path.resolve(".");
const smoke = path.join(root, "scripts", "smoke-installed.mjs");
const entry = path.join(root, "dist", "index.js");

let dir: string;
beforeAll(() => {
  // The real path: on macOS the temp folder sits behind a link (/var -> /private/var), and a process started
  // there reports the folder it really runs in.
  dir = realpathSync(mkdtempSync(path.join(tmpdir(), "4da-a1201-install-")));
});
afterAll(() => rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }));

/** A scratch project whose node_modules holds the package and `extra` packages ({ "name": manifest, ... } plus files). */
function project(name: string, extra: Record<string, { manifest: Record<string, unknown>; files?: Record<string, string> }>): string {
  const proj = path.join(dir, name);
  const put = (rel: string, text: string) => {
    mkdirSync(path.dirname(path.join(proj, rel)), { recursive: true });
    writeFileSync(path.join(proj, rel), text);
  };
  put("node_modules/@4da/mcp-server/package.json", JSON.stringify({ name: "@4da/mcp-server", version: "0.0.0-test" }));
  for (const [pkg, { manifest, files }] of Object.entries(extra)) {
    put(`node_modules/${pkg}/package.json`, JSON.stringify({ name: pkg.split("/node_modules/").pop(), version: "1.0.0", ...manifest }));
    for (const [rel, text] of Object.entries(files ?? {})) put(`node_modules/${pkg}/${rel}`, text);
  }
  return proj;
}

const runSmoke = (proj: string) => spawnSync(process.execPath, [smoke, proj], { encoding: "utf8", timeout: 60_000 });

describe("the install smoke refuses an install script or a native binary anywhere in the installed tree", () => {
  it.each([
    ["an install script", { "native-thing": { manifest: { scripts: { install: "prebuild-install || node-gyp rebuild" } } } }, "install script: native-thing@1.0.0 (install)"],
    ["a postinstall in a nested copy", { "a/node_modules/@scope/b": { manifest: { scripts: { postinstall: "node x.js" } } } }, "install script: @scope/b@1.0.0 (postinstall)"],
    ["a binding.gyp (npm runs node-gyp for it)", { gyp: { manifest: {}, files: { "binding.gyp": "{}" } } }, "install script: gyp@1.0.0 (node-gyp build)"],
    ["a prebuilt .node file", { prebuilt: { manifest: {}, files: { "build/Release/addon.node": "x" } } }, "native binary: prebuilt/build/Release/addon.node"],
  ])("%s", (_case, extra, named) => {
    const r = runSmoke(project(_case.replace(/\W+/g, "-"), extra));
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("the installed tree must run no install script and carry no native binary");
    expect(r.stderr).toContain(named);
  });

  it("a tree without either passes that check (and goes on to the bins)", () => {
    const r = runSmoke(project("clean", { "plain-js": { manifest: { scripts: { test: "node t.js", prepare: "tsc" } } } }));
    expect(r.stdout).toContain("installed tree: 2 package folders, no install script, no native binary");
  });
});

describe.skipIf(!existsSync(entry))("start-up in a folder with no project", () => {
  it("says the dependency tools have nothing to check there, not that they return empty results", async () => {
    const cwd = path.join(dir, "empty-project");
    mkdirSync(cwd, { recursive: true });
    const env: NodeJS.ProcessEnv = { ...process.env, FOURDA_MCP_HOME: path.join(dir, "home"), FOURDA_OFFLINE: "1", FOURDA_DATA_DIR: path.join(dir, "no-app") };
    for (const k of ["FOURDA_DB_PATH", "FOURDA_SQL_CORPUS", "NODE_OPTIONS", "FOURDA_PROJECT_DIR"]) delete env[k];
    const child = spawn(process.execPath, [entry], { cwd, env, stdio: ["pipe", "pipe", "pipe"] });
    let stderr = "";
    child.stderr.on("data", (d) => (stderr += d));
    const send = (id: number, method: string) => child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params: id === 1 ? { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } : {} }) + "\n");
    send(1, "initialize");
    send(2, "tools/list");
    const deadline = Date.now() + 30_000;
    while (!stderr.includes("No project manifests found") && Date.now() < deadline) await new Promise((r) => setTimeout(r, 100));
    const gone = new Promise((r) => child.once("exit", r));
    child.kill();
    await gone;
    expect(stderr).toContain(`No project manifests found in ${cwd}: the dependency tools have nothing to check here and say so; pass project_path to point them at a project.`);
    expect(stderr).not.toContain("empty results");
  }, 60_000);
});
