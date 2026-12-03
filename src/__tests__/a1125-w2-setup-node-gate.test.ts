// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-11-25, H-7: below Node.js 22 the server started and served with no word of its own (npm's
 * EBADENGINE warning is hidden by MCP clients; a cold start on Node 20.20.2 took 30 s and then ran an
 * untested server). The entry's first import now stops it with one stderr line and exit code 1.
 *
 * Fix round a1201 (6.7.0): the floor is 22.13, the first 22.x with node:sqlite unflagged, the server's
 * one SQLite driver since better-sqlite3 was removed. `--version` prints the version and the same line
 * and exits 1 (the README has users run `--version` once before adding the server to a client);
 * `--help` prints the usage with the line. Checked on a real Node 22.12.0 in a container
 * (fix/d/REPORT.md); here a preload makes the built server read another version.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { asksOnlyForVersionOrHelp, MIN_NODE, nodeTooOldLine } from "../node-gate.js";

const root = path.resolve(".");
const entry = path.join(root, "dist", "index.js");
const setupEntry = path.join(root, "dist", "setup.js");
const VERSION = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).version as string;

describe("the gate's rule", () => {
  it("22.13 and later pass (23.4 and later on the 23 line); below, one line naming both versions", () => {
    expect(MIN_NODE).toBe("22.13.0");
    for (const v of ["22.13.0", "22.13.1", "22.23.5", "23.4.0", "24.15.0", "26.14.0", "30.1.2"]) expect(nodeTooOldLine(v), v).toBeNull();
    for (const v of ["22.12.0", "22.0.0", "20.20.2", "18.20.8", "21.7.3", "16.0.0"]) {
      const line = nodeTooOldLine(v)!;
      expect(line).toBe(`@4da/mcp-server needs Node.js 22.13 or newer; this is Node.js ${v}. Install a newer Node.js (https://nodejs.org), then start the server again.`);
      expect(line).not.toContain("\n");
    }
    for (const v of ["23.0.0", "23.3.0"]) {
      expect(nodeTooOldLine(v)).toBe(`@4da/mcp-server needs Node.js 22.13 or newer (23.4 or newer on the 23 line); this is Node.js ${v}. Install a newer Node.js (https://nodejs.org), then start the server again.`);
    }
    expect(nodeTooOldLine("garbage")).not.toBeNull();
  });

  it("only a request for the version or the usage is answered on an old Node", () => {
    expect(asksOnlyForVersionOrHelp(["--version"])).toBe(true);
    expect(asksOnlyForVersionOrHelp(["-h"])).toBe(true);
    expect(asksOnlyForVersionOrHelp(["--version", "--help"])).toBe(true);
    expect(asksOnlyForVersionOrHelp([])).toBe(false);
    expect(asksOnlyForVersionOrHelp(["--version", "--http"])).toBe(false);
    expect(asksOnlyForVersionOrHelp(["--setup"])).toBe(false);
  });

  it("it is the first import of both entries (the server, and the 4da-mcp-setup bin), so it runs before any other module", () => {
    for (const file of ["index.ts", "setup.ts"]) {
      const source = readFileSync(path.join(root, "src", file), "utf8");
      const imports = source.split("\n").filter((l) => /^import\s/.test(l));
      expect(imports[0], file).toBe('import "./node-gate.js";');
    }
  });
});

describe.skipIf(!existsSync(entry))("the built server under an old Node.js version", () => {
  let dir: string;
  const preloads: Record<string, string> = {};
  beforeAll(() => {
    dir = mkdtempSync(path.join(tmpdir(), "4da-w2-gate-"));
    for (const v of ["22.12.0", "20.20.2", "23.3.0"]) {
      preloads[v] = path.join(dir, `node-${v}.cjs`);
      // process.versions reports another Node: what the gate reads, the rest of this Node unchanged.
      writeFileSync(preloads[v], `Object.defineProperty(process, 'versions', { value: { ...process.versions, node: '${v}' } });\n`);
    }
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  const run = (v: string, args: string[], file = entry) =>
    spawnSync(process.execPath, ["--require", preloads[v], file, ...args], {
      input: "",
      encoding: "utf8",
      timeout: 30_000,
      env: { ...process.env, FOURDA_MCP_HOME: path.join(dir, "home"), FOURDA_OFFLINE: "1", HOME: dir, USERPROFILE: dir, APPDATA: path.join(dir, "Roaming") },
    });

  it.each(["22.12.0", "20.20.2", "23.3.0"])("Node %s: serving, --doctor, --setup and --http stop with one stderr line and exit 1, nothing on stdout", (v) => {
    for (const args of [[], ["--doctor"], ["--setup", "--dry-run"], ["--http"]]) {
      const r = run(v, args);
      expect(r.status, args.join(" ")).toBe(1);
      expect(r.stdout).toBe("");
      expect(r.stderr.trim().split("\n")).toEqual([nodeTooOldLine(v)]);
    }
    // The setup bin (4da-mcp-setup) too: it would write a config for a server that cannot start here.
    const setup = run(v, ["--dry-run"], setupEntry);
    expect([setup.status, setup.stdout, setup.stderr.trim()]).toEqual([1, "", nodeTooOldLine(v)]);
  });

  it("--version prints the version and the same line, and exits 1; --help prints the usage and the line", () => {
    const v = run("22.12.0", ["--version"]);
    expect(v.status).toBe(1);
    expect(v.stdout.trim()).toBe(`@4da/mcp-server ${VERSION}`);
    expect(v.stderr.trim()).toBe(nodeTooOldLine("22.12.0"));
    const h = run("22.12.0", ["--help"]);
    expect(h.status).toBe(0);
    expect(h.stdout).toContain("Usage:");
    expect(h.stderr.trim()).toBe(nodeTooOldLine("22.12.0"));
  });
});
