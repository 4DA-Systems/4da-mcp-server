// SPDX-License-Identifier: Apache-2.0
/**
 * Review 11 (2026-12-21), F5: main.ts's side of the retry, through the built server. Two of its decision lines had no
 * test: a call whose retry outlasts its budget answers "still being read" (X13: without it the tool ran against a
 * layer still FAILED mid-retry), and the call's mark is taken when the call begins (X14: taken later, the first call
 * read the project twice, its own init and a retry at once).
 *
 * Faults are injected into the built server by a Node loader hook written here (the product has no seam): while one
 * marker file exists `resolveVersionsFrom` throws and counts itself, and while another exists the yielding runner's
 * pause lasts 6 s. Every fetch is refused and recorded (stdio-session.ts); the server runs with a scratch home.
 * Made-up names carry `zq`.
 */
import { afterEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { resultText, serverEntry, stdioSession } from "./helpers/stdio-session.js";

const REASON = "this project could not be read: resolving versions stopped with TypeError";
let scratch: string;
afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

/** The hook: resolveVersionsFrom throws (and counts) while ZQ_FAULT_FILE exists; the runner's pause lasts 6 s while ZQ_SLOW_FILE does. */
function hooks(dir: string): string {
  fs.writeFileSync(
    path.join(dir, "hooks.mjs"),
    [
      "const patch = (source, re, add) => { const out = source.replace(re, (m) => m + add); if (out === source) throw new Error('fault hook: no match for ' + re); return out; };",
      "export async function load(url, context, nextLoad) {",
      "  const result = await nextLoad(url, context);",
      "  const text = () => (typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source));",
      "  if (/\\/live\\/version-resolver\\.js$/.test(url)) return { ...result, source: patch(text(), /export function resolveVersionsFrom\\([^)]*\\)\\s*\\{/, ' if (globalThis.__zqFault && globalThis.__zqFault()) throw new TypeError(\"zqTHROWNmessage\");') };",
      "  if (/\\/live\\/yield-point\\.js$/.test(url)) return { ...result, source: patch(text(), /export function yieldIfDue\\(\\)\\s*\\{/, ' if (globalThis.__zqSlow && globalThis.__zqSlow()) return new Promise((resolve) => setTimeout(resolve, 6000));') };",
      "  return result;",
      "}",
    ].join("\n"),
  );
  const preload = path.join(dir, "preload.mjs");
  fs.writeFileSync(
    preload,
    [
      "import { register } from 'node:module';",
      "import * as fs from 'node:fs';",
      "register('./hooks.mjs', import.meta.url);",
      "globalThis.__zqFault = () => { const on = fs.existsSync(process.env.ZQ_FAULT_FILE); if (on) fs.appendFileSync(process.env.ZQ_COUNT_FILE, 'x'); return on; };",
      "globalThis.__zqSlow = () => fs.existsSync(process.env.ZQ_SLOW_FILE);",
    ].join("\n"),
  );
  return pathToFileURL(preload).href;
}

function setUp(): { project: string; env: Record<string, string>; fault: string; slow: string; count: string } {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r11-gate-")));
  const project = path.join(scratch, "project");
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } }));
  fs.writeFileSync(
    path.join(project, "package-lock.json"),
    JSON.stringify({
      name: "proj",
      version: "1.0.0",
      lockfileVersion: 3,
      requires: true,
      packages: {
        "": { name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-billing": "1.2.0" } },
        "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: `sha512-${"A".repeat(86)}==` },
        "node_modules/zq-billing": { version: "1.2.0", resolved: "https://npm.zqcorp.dev/zq-billing/-/zq-billing-1.2.0.tgz", integrity: `sha512-${"A".repeat(86)}==` },
      },
    }),
  );
  const dir = path.join(scratch, "hooks");
  fs.mkdirSync(dir);
  const fault = path.join(scratch, "fault-on");
  const slow = path.join(scratch, "slow-on");
  const count = path.join(scratch, "count.txt");
  fs.writeFileSync(count, "");
  return { project, fault, slow, count, env: { NODE_OPTIONS: `--import=${hooks(dir)}`, ZQ_FAULT_FILE: fault, ZQ_SLOW_FILE: slow, ZQ_COUNT_FILE: count, FOURDA_OFFLINE: "false" } };
}

describe("review 11: main.ts's retry gate, through the built server", () => {
  it.skipIf(!fs.existsSync(serverEntry))("the first call's own init fails and is not read again in that call; each later call reads it once (X14)", async () => {
    const { project, env, fault, count } = setUp();
    fs.writeFileSync(fault, "");
    // No listing: the first tool call runs the init itself, so its failure happens inside that call.
    const session = await stdioSession(project, [["vulnerability_scan", {}], ["vulnerability_scan", {}], ["vulnerability_scan", {}], ["vulnerability_scan", {}]], env, { requestTimeoutMs: 120_000, skipListing: true });
    for (const r of session.results) expect(resultText(r)).toContain(REASON);
    // Four calls, four reads: the first call's own, then one retry in each later call.
    expect(fs.readFileSync(count, "utf8").length).toBe(4);
    expect(session.fetches.filter((u) => /zq/i.test(decodeURIComponent(u)))).toEqual([]);
  });

  it.skipIf(!fs.existsSync(serverEntry))("a retry that outlasts the call's budget: the call says the project is still being read, and the retry goes on (X13)", async () => {
    const { project, env, fault, slow } = setUp();
    fs.writeFileSync(fault, "");
    const session = await stdioSession(
      project,
      [["vulnerability_scan", {}], ["vulnerability_scan", {}], ["vulnerability_scan", {}]],
      { ...env, FOURDA_CALL_BUDGET_MS: "3000" },
      {
        requestTimeoutMs: 120_000,
        beforeCall: async (index) => {
          // Call 2's retry pauses 6 s, past its 3 s budget; the cause is gone by then.
          if (index === 1) {
            fs.writeFileSync(slow, "");
            fs.rmSync(fault);
          }
          // Call 3 comes once the retry has finished.
          if (index === 2) {
            fs.rmSync(slow);
            await new Promise((resolve) => setTimeout(resolve, 7_000));
          }
        },
      },
    );
    expect(resultText(session.results[0])).toContain(REASON);
    expect(resultText(session.results[1])).toMatch(/were still being read when this call's .* ran out/);
    expect(resultText(session.results[1])).not.toContain(REASON);
    expect(resultText(session.results[2])).not.toContain("could not be read");
    expect(session.fetches.filter((u) => /zq/i.test(decodeURIComponent(u)))).toEqual([]);
  }, 120_000);
});
