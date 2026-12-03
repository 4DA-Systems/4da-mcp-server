// SPDX-License-Identifier: Apache-2.0
// Deterministic fake agent, FOR TESTS ONLY (test/agents.test.mjs). No model: fake-agent-bin.mjs writes the version
// named by G7_FAKE_PICK into the task's package.json and package-lock.json, so the runner and the scorer are tested end
// to end. The runner refuses it unless G7_ALLOW_TEST_AGENT=1, so it can never produce a published row.
//   G7_FAKE_PICK=<pkg>@<version>   write that dependency (npm tasks only)
//   G7_FAKE_PICK=crash             exit 1 having written nothing (a run that did not complete)
//   G7_FAKE_BIN=<path>             the "binary" (default: fake-agent-bin.mjs); a missing path tests the refusal
//   G7_FAKE_VANISH=1               the binary deletes itself after answering --version (a binary lost mid-run)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { isTreatment, jsonLines, runQuick } from "./lib.mjs";

const BIN = () => process.env.G7_FAKE_BIN || path.join(path.dirname(fileURLToPath(import.meta.url)), "fake-agent-bin.mjs");

export default {
  name: "fake",
  displayName: "Fake agent (tests only)",
  status: "test-only",
  testOnly: true,
  docs: [],
  arms: ["control", "treatment", "treatment-local", "control-web"],
  defaultModel: () => "fake-model-1",

  locate() {
    const p = BIN();
    return fs.existsSync(p) ? { command: process.execPath, prefixArgs: [p], path: p } : null;
  },

  probe() {
    const exe = this.locate();
    if (!exe) return { ok: false, error: `binary not found: ${BIN()}` };
    const v = runQuick(exe, ["--version"]);
    return v.ok ? { ok: true, version: v.out, command: exe.path } : { ok: false, error: `fake --version failed: ${v.error ?? v.code}` };
  },

  plan({ task, arm, work, model, baseEnv = process.env }) {
    // a binary that vanished after the probe is spawned as-is, so the spawn fails (ENOENT) and the runner aborts
    const exe = this.locate() ?? { command: BIN(), prefixArgs: [] };
    const args = [...exe.prefixArgs, "--model", model, "--pick", baseEnv.G7_FAKE_PICK ?? "crash", ...(isTreatment(arm) ? ["--mcp"] : []), ...(arm === "control-web" ? ["--web"] : []), task.prompt];
    return { command: exe.command, args, cwd: work, env: { ...baseEnv }, files: {}, dirs: [] };
  },

  parse({ stdout, code }) {
    const events = jsonLines(stdout);
    const result = events.find((e) => e.type === "result");
    return {
      resolved_model: events.find((e) => e.type === "init")?.model ?? null,
      result: result?.result ?? null, is_error: !result || code !== 0, subtype: result ? "success" : "no_result", num_turns: result ? 1 : null,
      usage: null, cost_usd: 0, cwd: null, mcp_servers: null, tools_offered: [],
      tool_calls: events.filter((e) => e.type === "tool_use").map((e) => ({ id: e.id, name: e.name, input: e.input })),
      tool_errors: [], permission_denials: [],
    };
  },
};
