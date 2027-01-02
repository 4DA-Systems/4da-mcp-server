// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), F1, through the built server: main.ts's first-call init, the top of every later call, and
 * the recovery. Before the fix the first call answered the bare error ("target.trim is not a function"); from the
 * second call on, main.ts's refreshPrivateRules() had read the failed rules again from the start folder alone and
 * dependency_check sent the lockfile's company-host name, the sub-project's `--index-url` names and the member's
 * `.npmrc` scope (18 attempts in the reviewer's recorder run), and every call after said the lockfile was corrupted
 * until a restart.
 *
 * The fault is injected into the built server by a Node loader hook written here (the product has no seam for it):
 * `resolveVersionsFrom` throws a TypeError while a marker file exists. Seven calls with the marker: each tool answers
 * NOT CHECKED with the step and the kind of error, never the message. The marker removed: the next call reads the
 * whole project again and the names are withheld by their own rules. The server runs with a scratch home and every
 * fetch is refused and recorded (stdio-session.ts): nothing leaves the process. Made-up names carry `zq`.
 */
import { afterEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { pathToFileURL } from "node:url";
import { resultText, serverEntry, stdioSession } from "./helpers/stdio-session.js";

const MESSAGE = "zqTHROWNmessage";
const REASON = "this project could not be read: resolving versions stopped with TypeError";

let scratch: string;
afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

const lock = (deps: Array<[string, string, string]>) => ({
  name: "proj",
  version: "1.0.0",
  lockfileVersion: 3,
  requires: true,
  packages: {
    "": { name: "proj", version: "1.0.0", dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) },
    ...Object.fromEntries(deps.map(([n, v, host]) => [`node_modules/${n}`, { version: v, resolved: `https://${host}/${n}/-/${n}-${v}.tgz`, integrity: `sha512-${"A".repeat(86)}==` }])),
  },
});

/** A loader hook that makes the built resolveVersionsFrom throw while ZQ_FAULT_FILE exists. */
function faultHook(dir: string): string {
  fs.writeFileSync(
    path.join(dir, "hooks.mjs"),
    [
      "export async function load(url, context, nextLoad) {",
      "  const result = await nextLoad(url, context);",
      "  if (!/\\/live\\/version-resolver\\.js$/.test(url)) return result;",
      "  const source = typeof result.source === 'string' ? result.source : new TextDecoder().decode(result.source);",
      `  const patched = source.replace(/export function resolveVersionsFrom\\([^)]*\\)\\s*\\{/, (m) => m + ' if (globalThis.__zqFault && globalThis.__zqFault()) throw new TypeError(${JSON.stringify(MESSAGE)});');`,
      "  if (patched === source) throw new Error('fault hook: resolveVersionsFrom not found in ' + url);",
      "  return { ...result, source: patched };",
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
      "globalThis.__zqFault = () => fs.existsSync(process.env.ZQ_FAULT_FILE);",
    ].join("\n"),
  );
  return pathToFileURL(preload).href;
}

describe("review 9, F1 end to end: the built server, FAILED from the first call, closed on every call, recovered without a restart", () => {
  it.skipIf(!fs.existsSync(serverEntry))("seven calls NOT CHECKED with why and nothing sent; the cause removed, the next call reads the project with every rule", async () => {
    scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-server-")));
    const project = path.join(scratch, "project");
    const deps: Array<[string, string, string]> = [
      ["ms", "2.1.3", "registry.npmjs.org"],
      ["zq-billing", "1.2.0", "npm.zqcorp.dev"],
    ];
    const files: Record<string, string> = {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: Object.fromEntries(deps.map(([n, v]) => [n, v])) }),
      "package-lock.json": JSON.stringify(lock(deps)),
      "svc/requirements.txt": "--index-url https://pypi.zqcorp.dev/simple\nzq-pycore==1.0.0\nrequests==2.32.3\n",
      "packages/api/package.json": JSON.stringify({ name: "api", version: "1.0.0", dependencies: { "@zqco/vault": "1.0.0" } }),
      "packages/api/.npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
    };
    for (const [rel, text] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(project, rel)), { recursive: true });
      fs.writeFileSync(path.join(project, rel), text);
    }
    const hooks = path.join(scratch, "hooks");
    fs.mkdirSync(hooks);
    const preload = faultHook(hooks);
    const marker = path.join(scratch, "fault-on");
    fs.writeFileSync(marker, "");
    const items = [
      { ecosystem: "npm", package: "zq-billing", to: "1.2.0" },
      { ecosystem: "PyPI", package: "zq-pycore", to: "1.0.0" },
      { ecosystem: "PyPI", package: "zq-pynew", to: "1.0.0" },
      { ecosystem: "npm", package: "@zqco/vault", to: "1.0.0" },
    ];
    const failing: Array<[string, Record<string, unknown>]> = [
      ["vulnerability_scan", {}],
      ["dependency_check", { items }],
      ["dependency_health", {}],
      ["upgrade_planner", {}],
      ["upgrade_impact", { package: "zq-billing", ecosystem: "npm", to_version: "2.0.0" }],
      ["what_should_i_know", { task: "bump zq-billing and zq-pycore, and add @zqco/vault" }],
      ["ecosystem_pulse", {}],
    ];
    const session = await stdioSession(
      project,
      [...failing, ["vulnerability_scan", {}], ["dependency_check", { items }]],
      { NODE_OPTIONS: `--import=${preload}`, ZQ_FAULT_FILE: marker, FOURDA_OFFLINE: "false" },
      {
        requestTimeoutMs: 120_000,
        beforeCall: (index) => {
          if (index === failing.length) fs.rmSync(marker);
        },
      },
    );
    // The hook took: the init threw where it was made to, and the startup line says so (step and kind only).
    expect(session.stderr).toContain(`NOT CHECKED: ${REASON}`);
    expect(session.stderr).not.toContain(MESSAGE);
    for (const [i, [tool]] of failing.entries()) {
      const text = resultText(session.results[i]);
      expect(text, `call ${i + 1}, ${tool}`).toContain("NOT CHECKED");
      expect(text, `call ${i + 1}, ${tool}`).toContain(REASON);
      expect(text, `call ${i + 1}, ${tool}`).not.toContain(MESSAGE);
    }
    // Recovered on the first call after the cause is gone: no restart.
    const scan = resultText(session.results[failing.length]);
    expect(scan).not.toContain("could not be read");
    const check = JSON.parse(resultText(session.results[failing.length + 1])) as { results: Array<{ package: string; not_checked?: string; reason: string }> };
    for (const item of items) {
      const row = check.results.find((r) => r.package === item.package);
      expect(row?.not_checked, item.package).toBe("private");
      expect(row?.reason, item.package).not.toContain("could not be read");
    }
    // Not one attempt named a private name, while FAILED or after.
    expect(session.fetches.filter((u) => /zq/i.test(decodeURIComponent(u)))).toEqual([]);
  });
});
