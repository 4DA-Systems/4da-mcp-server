// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane D (assessment 2026-12-01, track D, F1): a first npx start ended while npm was unpacking
 * leaves a half-made copy, and every later start died with a Node.js stack trace (ERR_MODULE_NOT_FOUND,
 * ERR_UNSUPPORTED_DIR_IMPORT) the user could not act on. index.ts now loads the server through install-check.ts:
 * a load error from inside the server's own install is one line naming the folder and the recovery; any other
 * error goes on unchanged.
 *
 * The built-server cases lay out a real install the way npx does (`<cache>/_npx/<key>/node_modules/...`), copied
 * from dist/ and this checkout's production dependencies, then break it.
 */
import { spawn } from "node:child_process";
import { appendFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { incompleteInstallLine, installRoot } from "../install-check.js";

const root = path.resolve(".");
const dist = path.join(root, "dist", "index.js");

// The real path: on macOS the temp folder sits behind a link (/var -> /private/var), and the server names the
// folder it really runs from.
const scratch = realpathSync(mkdtempSync(path.join(tmpdir(), "4da-a1201-install-")));
afterAll(() => rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }), 120_000);

const err = (code: string, message: string, extra: Record<string, unknown> = {}) => Object.assign(new Error(message), { code, ...extra });

describe("which load errors are an incomplete install", () => {
  const npxModules = path.join(scratch, "cache", "_npx", "3f9a0c1b2d4e5f60", "node_modules");
  const pkg = path.join(npxModules, "@4da", "mcp-server");
  const inPkg = (...p: string[]) => path.join(pkg, ...p);
  const inMods = (...p: string[]) => path.join(npxModules, ...p);
  const user = path.join(scratch, "user-project", "src", "x.js");

  it("the install root is the outermost node_modules above the package, else the package folder", () => {
    expect(installRoot(pkg)).toBe(npxModules);
    expect(installRoot(path.join(scratch, "checkout"))).toBe(path.join(scratch, "checkout"));
  });

  it.each([
    ["a missing file of a dependency", err("ERR_MODULE_NOT_FOUND", `Cannot find module '${inMods("@modelcontextprotocol", "core", "dist", "internal.mjs")}' imported from ${inMods("@modelcontextprotocol", "server", "dist", "index.mjs")}`), "@modelcontextprotocol"],
    ["a missing dependency", err("ERR_MODULE_NOT_FOUND", `Cannot find package 'zod' imported from ${inMods("@modelcontextprotocol", "core", "dist", "a.mjs")}`), "package zod is missing"],
    ["a directory without its package.json", err("ERR_UNSUPPORTED_DIR_IMPORT", `Directory import '${inMods("@modelcontextprotocol", "server", "dist")}' is not supported resolving ES modules imported from ${inPkg("dist", "main.js")}`), "has no package.json"],
    ["a half-written package.json", err("ERR_INVALID_PACKAGE_CONFIG", `Invalid package config ${inMods("hono", "package.json")} while importing "hono" from ${inPkg("dist", "main.js")}. Unexpected end of JSON input`), "cannot be read"],
    ["a CommonJS require of a missing file", err("MODULE_NOT_FOUND", `Cannot find module './lib/api'\nRequire stack:\n- ${inMods("undici", "index.js")}`, { requireStack: [inMods("undici", "index.js")] }), path.join("undici", "lib", "api") + " is missing"],
  ])("%s, inside the npx copy: one line with the folder and both recoveries", (_case, error, what) => {
    const line = incompleteInstallLine(error, pkg)!;
    expect(line).not.toBeNull();
    expect(line).toContain(what);
    expect(line).toContain(`its npx copy at ${path.dirname(npxModules)} is incomplete`);
    expect(line).toContain("`npm cache npx rm 3f9a0c1b2d4e5f60` (npm 11 or newer), or delete the folder");
    expect(line).not.toContain("\n");
  });

  it("an install that is not an npx copy: reinstall", () => {
    const checkout = path.join(scratch, "checkout");
    const line = incompleteInstallLine(err("ERR_MODULE_NOT_FOUND", `Cannot find package 'hono' imported from ${path.join(checkout, "dist", "http-transport.js")}`), checkout)!;
    expect(line).toContain(`its install at ${checkout} is incomplete (package hono is missing, needed by ${path.join("dist", "http-transport.js")})`);
    expect(line).toMatch(/Reinstall @4da\/mcp-server(@[\d.]+[^ ]*)? where it was installed/);
    expect(line).not.toContain("npx");
  });

  it.each([
    ["imported from outside the install (a user's project)", err("ERR_MODULE_NOT_FOUND", `Cannot find module '${inMods("hono", "x.js")}' imported from ${user}`)],
    ["a missing file outside the install", err("ERR_MODULE_NOT_FOUND", `Cannot find module '${user}' imported from ${inPkg("dist", "main.js")}`)],
    ["a relative name with no path", err("ERR_MODULE_NOT_FOUND", `Cannot find module './x.js' imported from somewhere`)],
    ["a TypeError the server throws", new TypeError("Cannot read properties of undefined (reading 'x')")],
    ["a SyntaxError", new SyntaxError("Unexpected token")],
    ["an Error with a load code but another message", err("ERR_MODULE_NOT_FOUND", "something else entirely")],
    ["not an error", "a string"],
  ])("%s: not an incomplete install (the error goes on as it came)", (_case, error) => {
    expect(incompleteInstallLine(error, pkg)).toBeNull();
  });
});

interface Started {
  code: number | null;
  answered: boolean;
  stderr: string;
}

/** Start `entry` (a server laid out in `cwd`'s install), ask `initialize`, and stop it. */
function start(entry: string, env: Record<string, string>): Promise<Started> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [entry], { cwd: scratch, env: { ...process.env, ...env, FOURDA_OFFLINE: "1" }, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    let answered = false;
    child.stdout.on("data", (d) => {
      stdout += d;
      if (!answered && stdout.includes('"id":1')) {
        answered = true;
        child.stdin.end();
      }
    });
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => child.kill(), 30_000);
    child.on("exit", (code) => {
      clearTimeout(timer);
      resolve({ code, answered, stderr });
    });
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } }) + "\n");
  });
}

describe.skipIf(!existsSync(dist))("the built server in an npx-shaped install", () => {
  let modules: string;
  let entry: string;
  let home: string;
  /** A fresh copy of the install laid out by beforeAll, for one case to break. */
  const copy = (name: string): { modules: string; entry: string } => {
    const to = path.join(scratch, name, "_npx", "0a1b2c3d4e5f6789", "node_modules");
    cpSync(modules, to, { recursive: true });
    return { modules: to, entry: path.join(to, "@4da", "mcp-server", "dist", "index.js") };
  };

  beforeAll(() => {
    modules = path.join(scratch, "base", "node_modules");
    const own = path.join(modules, "@4da", "mcp-server");
    cpSync(path.join(root, "dist"), path.join(own, "dist"), { recursive: true, filter: (p) => !p.includes(`${path.sep}__tests__`) });
    cpSync(path.join(root, "package.json"), path.join(own, "package.json"));
    // The production dependencies, flat as npm lays them out, taken from this checkout's install.
    const find = (name: string) => [path.join(root, "node_modules", name), path.join(root, "node_modules", ".pnpm", "node_modules", name)].find((p) => existsSync(p));
    const queue = Object.keys((JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")) as { dependencies: Record<string, string> }).dependencies);
    const done = new Set<string>();
    while (queue.length > 0) {
      const name = queue.shift()!;
      if (done.has(name)) continue;
      done.add(name);
      const from = find(name);
      if (!from) throw new Error(`dependency ${name} is not installed in this checkout`);
      const to = path.join(modules, name);
      mkdirSync(path.dirname(to), { recursive: true });
      cpSync(realpathSync(from), to, { recursive: true, dereference: true });
      const deps = (JSON.parse(readFileSync(path.join(to, "package.json"), "utf8")) as { dependencies?: Record<string, string> }).dependencies ?? {};
      queue.push(...Object.keys(deps));
    }
    home = path.join(scratch, "home");
    entry = path.join(own, "dist", "index.js");
  }, 120_000);

  it("a whole install starts and answers, with nothing about the install on stderr", async () => {
    const r = await start(entry, { FOURDA_MCP_HOME: home });
    expect(r.answered, r.stderr).toBe(true);
    expect(r.stderr).not.toMatch(/cannot start|incomplete/);
  }, 60_000);

  it.each([
    // Whole package folders are not removed here: Node would look for them in every parent folder's node_modules, and a
    // machine can have one (this one has ~/node_modules), which would mask the break. npm leaves files out, not folders.
    ["a dependency whose files were half written", (m: string) => rmSync(path.join(m, "@modelcontextprotocol", "core", "dist"), { recursive: true }), "is missing"],
    ["a dependency's file that was never written", (m: string) => {
      const server = path.join(m, "@modelcontextprotocol", "server");
      const exports = (JSON.parse(readFileSync(path.join(server, "package.json"), "utf8")) as { exports: Record<string, unknown> }).exports;
      const first = JSON.stringify(exports["."]).match(/"(\.\/[^"]+\.m?js)"/)![1];
      rmSync(path.join(server, first));
    }, "is missing"],
    ["a dependency's package.json that was cut short", (m: string) => writeFileSync(path.join(m, "undici", "package.json"), '{"name": "undici", "vers'), "cannot be read"],
  ])("%s: one line, the folder, the recovery, exit 1, no stack trace", async (name, breakIt, what) => {
    const c = copy(name.replace(/\W+/g, "-"));
    breakIt(c.modules);
    const r = await start(c.entry, { FOURDA_MCP_HOME: home });
    expect(r.answered).toBe(false);
    expect(r.code).toBe(1);
    const lines = r.stderr.trim().split("\n");
    expect(lines, r.stderr).toHaveLength(1);
    expect(lines[0]).toContain(`@4da/mcp-server cannot start: its npx copy at ${path.dirname(c.modules)} is incomplete (`);
    expect(lines[0]).toContain(what);
    expect(lines[0]).toContain("`npm cache npx rm 0a1b2c3d4e5f6789` (npm 11 or newer), or delete the folder");
    expect(r.stderr).not.toMatch(/\n\s+at /);
  }, 60_000);

  it("an error the server throws while loading, for another reason, goes on as it came", async () => {
    const c = copy("planted-throw");
    appendFileSync(path.join(c.modules, "@4da", "mcp-server", "dist", "output-screen.js"), '\nthrow new Error("planted load failure");\n');
    const r = await start(c.entry, { FOURDA_MCP_HOME: home });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("Error: planted load failure");
    expect(r.stderr).toMatch(/\n\s+at /);
    expect(r.stderr).not.toMatch(/cannot start|incomplete/);
  }, 60_000);

  it("a module missing outside the install is not called an incomplete install", async () => {
    const c = copy("outside-import");
    const main = path.join(c.modules, "@4da", "mcp-server", "dist", "main.js");
    const outside = pathToFileURL(path.join(scratch, "elsewhere", "not-there.js")).href;
    writeFileSync(main, `import ${JSON.stringify(outside)};\n${readFileSync(main, "utf8")}`);
    const r = await start(c.entry, { FOURDA_MCP_HOME: home });
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("ERR_MODULE_NOT_FOUND");
    expect(r.stderr).not.toMatch(/cannot start|incomplete/);
  }, 60_000);
});
