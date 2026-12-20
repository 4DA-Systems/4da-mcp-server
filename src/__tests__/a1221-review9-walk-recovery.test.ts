// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-21, found while fixing review 9, F1: a server whose FIRST walk of the project threw had no tree, so the
 * standalone store was never given the project's stack; when a later call read the project (the layer left
 * FAILED), get_context still answered from an empty stack until a restart.
 *
 * Before the fix: after the recovery, get_context's `tech_stack` (what the store holds of this project's scan) was
 * empty. Its `resolved_dependencies` come from the live layer and were right either way, so the stack is what is
 * asserted here.
 *
 * The fault is injected into the built server by a Node loader hook written here (the product has no seam for it):
 * `scanProjectTree` throws while a marker file exists. The control keeps the marker: the server stays FAILED and
 * the stack stays empty, which shows that the stack in the first session came from the retry and nothing else.
 * The server runs with a scratch home and every fetch is refused and recorded (stdio-session.ts).
 */
import { afterEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { resultText, serverEntry, stdioSession } from "./helpers/stdio-session.js";

const MESSAGE = "zqWALKmessage";
const REASON = "this project could not be read: walking the project tree stopped with RangeError";

let scratch: string;
afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

/** A loader hook that makes the built scanProjectTree throw while ZQ_FAULT_FILE exists. */
function faultHook(dir: string): string {
  fs.writeFileSync(
    path.join(dir, "hooks.mjs"),
    [
      "export async function load(url, context, nextLoad) {",
      "  const result = await nextLoad(url, context);",
      "  if (!/\\/dist\\/project-tree\\.js$/.test(url)) return result;",
      "  const source = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source);",
      `  const patched = source.replace(/export function scanProjectTree\\([^)]*\\)\\s*\\{/, (m) => m + ' if (globalThis.__zqFault && globalThis.__zqFault()) throw new RangeError(${JSON.stringify(MESSAGE)});');`,
      "  if (patched === source) throw new Error('fault hook: scanProjectTree not found in ' + url);",
      "  return { ...result, source: patched };",
      "}",
    ].join("\n"),
  );
  const preload = path.join(dir, "preload.mjs");
  fs.writeFileSync(
    preload,
    ["import { register } from 'node:module';", "import * as fs from 'node:fs';", "register('./hooks.mjs', import.meta.url);", "globalThis.__zqFault = () => fs.existsSync(process.env.ZQ_FAULT_FILE);"].join("\n"),
  );
  return pathToFileURL(preload).href;
}

function projectIn(root: string): string {
  const project = path.join(root, "project");
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { express: "4.21.2" }, devDependencies: { typescript: "5.6.3" } }));
  fs.writeFileSync(
    path.join(project, "package-lock.json"),
    JSON.stringify({
      name: "proj",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "proj", version: "1.0.0", dependencies: { express: "4.21.2" }, devDependencies: { typescript: "5.6.3" } },
        "node_modules/express": { version: "4.21.2", resolved: "https://registry.npmjs.org/express/-/express-4.21.2.tgz", integrity: `sha512-${"A".repeat(86)}==` },
        "node_modules/typescript": { version: "5.6.3", resolved: "https://registry.npmjs.org/typescript/-/typescript-5.6.3.tgz", integrity: `sha512-${"A".repeat(86)}==`, dev: true },
      },
    }),
  );
  fs.writeFileSync(path.join(project, "tsconfig.json"), "{}\n");
  return project;
}

/** A session of three calls: a scan while the walk throws, a scan after `removeMarker` decides, then get_context. */
async function session(removeMarker: boolean): Promise<{ stderr: string; first: string; second: string; context: string }> {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-walk-")));
  const project = projectIn(scratch);
  const hooks = path.join(scratch, "hooks");
  fs.mkdirSync(hooks);
  const preload = faultHook(hooks);
  const marker = path.join(scratch, "fault-on");
  fs.writeFileSync(marker, "");
  const s = await stdioSession(
    project,
    [
      ["vulnerability_scan", {}],
      ["vulnerability_scan", {}],
      ["get_context", {}],
    ],
    { NODE_OPTIONS: `--import=${preload}`, ZQ_FAULT_FILE: marker, FOURDA_OFFLINE: "1" },
    {
      requestTimeoutMs: 120_000,
      beforeCall: (index) => {
        if (index === 1 && removeMarker) fs.rmSync(marker);
      },
    },
  );
  return { stderr: s.stderr, first: resultText(s.results[0]), second: resultText(s.results[1]), context: resultText(s.results[2]) };
}

/** get_context's `tech_stack`, lower-cased: what the standalone store holds of this project's own scan. */
function stackOf(context: string): string[] {
  const parsed = JSON.parse(context) as { tech_stack?: unknown };
  return Array.isArray(parsed.tech_stack) ? parsed.tech_stack.map((t) => String(t).toLowerCase()) : [];
}

describe("a server whose first walk threw gives get_context the project's stack once a later call reads the project", () => {
  it.skipIf(!fs.existsSync(serverEntry))("FAILED at the walk, then read by the next call's retry: the stack is the project's", async () => {
    const s = await session(true);
    expect(s.stderr).toContain(`NOT CHECKED: ${REASON}`);
    expect(s.stderr).not.toContain(MESSAGE);
    expect(s.first).toContain(REASON);
    expect(s.second).not.toContain("could not be read");
    expect(stackOf(s.context)).toEqual(expect.arrayContaining(["typescript", "express"]));
  }, 180_000);

  it.skipIf(!fs.existsSync(serverEntry))("the control: still FAILED, the stack was never read, and get_context names none of it", async () => {
    const s = await session(false);
    expect(s.first).toContain(REASON);
    expect(s.second).toContain(REASON);
    expect(stackOf(s.context)).toEqual([]);
  }, 180_000);
});
