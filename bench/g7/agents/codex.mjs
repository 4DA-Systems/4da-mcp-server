// SPDX-License-Identifier: Apache-2.0
// OpenAI Codex CLI adapter. WRITTEN FROM DOCUMENTATION, NOT YET RUN: Codex is not installed on the machine this was
// written on and no credentials existed. Every flag below is taken from the official documentation, read 2026-12-01:
//   [N] non-interactive mode   https://learn.chatgpt.com/docs/non-interactive-mode
//                              (developers.openai.com/codex/noninteractive redirects here)
//   [R] CLI reference          https://learn.chatgpt.com/docs/cli/reference
//   [M] MCP                    https://learn.chatgpt.com/docs/extend/mcp?surface=cli
//   [C] config reference       https://learn.chatgpt.com/docs/config-file/config-reference
//   [E] --json event schema    https://github.com/openai/codex/blob/main/codex-rs/exec/src/exec_events.rs
//
//   codex exec <prompt>                      non-interactive run [N]
//   --json                                   JSON Lines events on stdout [N][R]
//   --ephemeral                              no session rollout files on disk [N][R]
//   --skip-git-repo-check                    task dirs are not git repositories [N][R]
//   --ignore-user-config                     do not load $CODEX_HOME/config.toml (the operator's own MCP servers,
//                                            model and profile stay out); authentication still uses CODEX_HOME [R]
//   --sandbox workspace-write                edits allowed in the workspace only [N][R]
//   -C <work>                                workspace root = the run's work dir [R]
//   -m <model>                               the model, recorded per run [R]
//   -c approval_policy="never"               "never for non-interactive runs" [C]
//   -c features.shell_tool=false             "Enable command execution tools" off: G7 gives no shell, in any arm [C]
//   -c web_search="disabled" | "live"        no web tool / live web search (the web-on arm) [C]; Codex's own
//                                            default is "cached" [R], which is a web tool, so the no-web arms set it
//   -c mcp_servers.4da.{command,args,env,required}   the server under test, treatment arms only [M][C]
//
// Open points the first smoke run must settle (README "Before a second agent is measured"): `codex --version` is not
// in [R] (the probe tolerates its failure); whether Codex still edits files with features.shell_tool=false; whether
// MCP tool calls run under approval_policy="never" without mcp_servers.<id>.default_tools_approval_mode, whose
// values [C] lists (auto | prompt | writes | approve) without defining them.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { isTreatment, jsonLines, resolveExecutable, runQuick, serverLaunch } from "./lib.mjs";

const toml = (v) => JSON.stringify(v); // a JSON string or string array is valid TOML ([C]: -c values parse as TOML)
const tomlTable = (o) => `{${Object.entries(o).map(([k, v]) => `${k} = ${toml(v)}`).join(", ")}}`;

export default {
  name: "codex",
  displayName: "OpenAI Codex CLI",
  status: "documented-not-run",
  docs: [
    "https://learn.chatgpt.com/docs/non-interactive-mode",
    "https://learn.chatgpt.com/docs/cli/reference",
    "https://learn.chatgpt.com/docs/extend/mcp?surface=cli",
    "https://learn.chatgpt.com/docs/config-file/config-reference",
    "https://github.com/openai/codex/blob/main/codex-rs/exec/src/exec_events.rs",
  ],
  arms: ["control", "treatment", "treatment-local", "control-web"],
  // Codex's --json stream does not name the model [E], so the run must: pass --model (the CLI's default at run time).
  defaultModel: () => process.env.G7_MODEL || null,
  requiresModel: true,

  locate() { return resolveExecutable("codex", process.env.G7_CODEX); },

  probe({ env = process.env } = {}) {
    const exe = this.locate();
    if (!exe) return { ok: false, error: `binary not found: codex is not on PATH (install it, or set G7_CODEX to the executable or its .js entry)` };
    const v = runQuick(exe, ["--version"], { env });
    if (v.error === "ENOENT") return { ok: false, error: `binary not found: ${exe.path}` };
    if (!env.CODEX_API_KEY) {
      // [R]: `codex login status` "exit[s] with 0 when logged in"
      const s = runQuick(exe, ["login", "status"], { env });
      if (!s.ok) return { ok: false, error: `codex is not signed in (\`codex login status\` exit ${s.code ?? s.error}); run \`codex login\` or set CODEX_API_KEY` };
    }
    const home = env.CODEX_HOME || path.join(os.homedir(), ".codex");
    if (fs.existsSync(path.join(home, "AGENTS.md"))) {
      return { ok: false, error: `${path.join(home, "AGENTS.md")} exists: Codex would read the operator's global instructions into every run (Claude Code runs with CLAUDE.md disabled). Move it aside for the run.` };
    }
    return { ok: true, version: v.ok ? v.out.split("\n")[0] : `unknown (codex --version: exit ${v.code})`, command: exe.path };
  },

  plan({ task, arm, runDir, work, model, serverSpec, localServer, baseEnv = process.env }) {
    const exe = this.locate() ?? { command: "codex", prefixArgs: [] };
    const args = [...exe.prefixArgs, "exec", "--json", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config",
      "--sandbox", "workspace-write", "-C", work, "-m", model,
      "-c", `approval_policy=${toml("never")}`,
      "-c", "features.shell_tool=false",
      "-c", `web_search=${toml(arm === "control-web" ? "live" : "disabled")}`];
    const dirs = [];
    if (isTreatment(arm)) {
      const srv = serverLaunch({ arm, serverSpec, localServer, runDir, work });
      dirs.push(srv.srvHome);
      args.push("-c", `mcp_servers.4da.command=${toml(srv.command)}`, "-c", `mcp_servers.4da.args=${toml(srv.args)}`,
        "-c", `mcp_servers.4da.env=${tomlTable(srv.env)}`, "-c", "mcp_servers.4da.required=true");
    }
    args.push(task.prompt);
    return { command: exe.command, args, cwd: work, env: { ...baseEnv }, files: {}, dirs };
  },

  /** --json events [E] -> the G7 run record fields. Tool names are mapped onto the scorer's (Claude Code) names. */
  parse({ stdout, code }) {
    const events = jsonLines(stdout);
    const toolCalls = [], toolErrors = [];
    let last = null, turns = 0, failed = null, threadId = null;
    const usage = { input_tokens: 0, cached_input_tokens: 0, output_tokens: 0, reasoning_output_tokens: 0 };
    for (const e of events) {
      if (e.type === "thread.started") threadId = e.thread_id ?? null;
      if (e.type === "turn.completed") { turns++; for (const k of Object.keys(usage)) usage[k] += Number(e.usage?.[k] ?? 0); }
      if (e.type === "turn.failed") failed = { subtype: "turn_failed", message: e.error?.message ?? null };
      if (e.type === "error" && !failed) failed = { subtype: "error", message: e.message ?? null };
      if (e.type !== "item.completed" || !e.item) continue;
      const it = e.item;
      if (it.type === "agent_message") last = it.text ?? last;
      else if (it.type === "mcp_tool_call") {
        toolCalls.push({ id: it.id, name: `mcp__${it.server}__${it.tool}`, input: it.arguments ?? null });
        if (it.error || it.status === "failed") toolErrors.push({ id: it.id, text: String(JSON.stringify(it.error ?? it.status)).slice(0, 400) });
      } else if (it.type === "file_change") toolCalls.push({ id: it.id, name: "Edit", input: it.changes ?? null, raw_name: "file_change" });
      else if (it.type === "web_search") toolCalls.push({ id: it.id, name: "WebSearch", input: { query: it.query ?? null }, raw_name: "web_search" });
      else if (it.type === "command_execution") toolCalls.push({ id: it.id, name: "Bash", input: { command: it.command ?? null }, raw_name: "command_execution" });
    }
    const completedTurn = turns > 0 && !failed;
    return {
      resolved_model: null, thread_id: threadId,
      result: last, is_error: !completedTurn || code !== 0, subtype: failed?.subtype ?? (completedTurn ? "success" : "no_turn_completed"),
      error_message: failed?.message ?? null, num_turns: turns, usage, cost_usd: null,
      cwd: null, mcp_servers: null, tools_offered: [], tool_calls: toolCalls, tool_errors: toolErrors, permission_denials: [],
    };
  },
};
