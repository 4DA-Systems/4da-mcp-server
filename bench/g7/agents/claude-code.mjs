// SPDX-License-Identifier: Apache-2.0
// Claude Code adapter: the invocation every published G7 result was measured with, moved here unchanged from
// run-g7.mjs. `node run-g7.mjs --dry-run ...` prints it; README "Agent adapters" shows it is byte-identical to the
// pre-adapter runner.
//  control:         no MCP servers at all (--strict-mcp-config, no --mcp-config)
//  treatment:       ONLY @4da/mcp-server via `npx -y` (G7_SERVER_SPEC), fresh server data dir + DB per run
//  treatment-local: the same, served by a local build (G7_LOCAL_SERVER=<path>/dist/index.js)
//  control-web:     no MCP, live web access (WebFetch/WebSearch) allowed: the web-on arm
// Same model, same prompt, same tools otherwise (Read/Glob/Grep/Edit/Write; no shell, no web, no subagents).
// Edits are auto-accepted only inside the run's working dir (--permission-mode acceptEdits); anything else is
// denied because -p cannot prompt. ANTHROPIC_API_KEY is deliberately not set by the harness: the operator's
// signed-in subscription is used.
import path from "node:path";
import { jsonLines, runQuick, serverLaunch } from "./lib.mjs";

const CLAUDE = () => process.env.G7_CLAUDE || "claude";

export default {
  name: "claude-code",
  displayName: "Claude Code",
  status: "measured",
  docs: ["https://code.claude.com/docs/en/cli-reference", "https://code.claude.com/docs/en/mcp"],
  arms: ["control", "treatment", "treatment-local", "control-web"],
  defaultModel: () => process.env.G7_MODEL || "claude-sonnet-5-5",

  /** Where the binary is (no spawn): the command is passed to spawn as given, exactly as before. */
  locate() {
    return { command: CLAUDE(), prefixArgs: [], path: CLAUDE() };
  },

  /** Spawns `claude --version` once. ENOENT = missing binary. */
  probe() {
    const r = runQuick({ command: CLAUDE(), prefixArgs: [] }, ["--version"]);
    if (!r.ok) return { ok: false, error: r.error === "ENOENT" ? `binary not found: ${CLAUDE()} (set G7_CLAUDE)` : `\`${CLAUDE()} --version\` failed (${r.error ?? `exit ${r.code}`}): ${r.out.slice(0, 200)}` };
    return { ok: true, version: r.out.split("\n")[0], command: CLAUDE() };
  },

  plan({ task, arm, runDir, work, model, serverSpec, localServer, baseEnv = process.env }) {
    const args = ["-p", task.prompt, "--model", model, "--output-format", "stream-json", "--verbose",
      "--setting-sources", "project,local", "--strict-mcp-config", "--no-session-persistence",
      "--max-turns", "25", "--permission-mode", "acceptEdits",
      "--disallowedTools", "Bash", "PowerShell", "WebFetch", "WebSearch", "NotebookEdit", "Agent", "Task", "Skill", "Monitor",
      // host-level tools that could act outside the task dir or the session: off in both arms
      "CronCreate", "CronDelete", "CronList", "RemoteTrigger", "ScheduleWakeup", "PushNotification", "SendMessage", "Workflow",
      "EnterWorktree", "ExitWorktree", "DesignSync", "ListAgents", "TaskStop", "ReportFindings"];
    const files = {}, dirs = [];
    if (arm === "control-web") {
      for (const tool of ["WebFetch", "WebSearch"]) args.splice(args.indexOf(tool), 1);
      args.push("--allowedTools", "WebFetch", "WebSearch");
    }
    if (arm === "treatment" || arm === "treatment-local") {
      const srv = serverLaunch({ arm, serverSpec, localServer, runDir, work });
      dirs.push(srv.srvHome);
      const cfg = path.join(runDir, "mcp.json");
      files[cfg] = JSON.stringify({ mcpServers: { "4da": { command: srv.command, args: srv.args, env: srv.env } } }, null, 2);
      args.push("--mcp-config", cfg, "--allowedTools", "mcp__4da");
    }
    const env = { ...baseEnv, CLAUDE_CODE_DISABLE_CLAUDE_MDS: "1", CLAUDE_CODE_DISABLE_AUTO_MEMORY: "1" };
    for (const k of Object.keys(env)) if (/^CLAUDECODE$|^CLAUDE_CODE_ENTRYPOINT$|^CLAUDE_CODE_SSE_PORT$/.test(k)) delete env[k];
    return { command: CLAUDE(), args, cwd: work, env, files, dirs };
  },

  /** stream-json -> the run record fields every G7 record has carried. */
  parse({ stdout }) {
    const events = jsonLines(stdout);
    const result = events.find((e) => e.type === "result");
    const init = events.find((e) => e.type === "system" && e.subtype === "init");
    const toolCalls = [], toolErrors = [], denials = [];
    for (const e of events) for (const c of e.message?.content ?? []) {
      if (c.type === "tool_use") toolCalls.push({ id: c.id, name: c.name, input: c.input });
      if (c.type === "tool_result" && c.is_error) toolErrors.push({ id: c.tool_use_id, text: String(typeof c.content === "string" ? c.content : JSON.stringify(c.content)).slice(0, 400) });
    }
    for (const d of result?.permission_denials ?? []) denials.push(d);
    return {
      resolved_model: init?.model ?? null,
      result: result?.result ?? null, is_error: result?.is_error ?? true, subtype: result?.subtype ?? null, num_turns: result?.num_turns ?? null,
      usage: result?.usage ?? null, cost_usd: result?.total_cost_usd ?? null,
      cwd: init?.cwd ?? null, mcp_servers: init?.mcp_servers ?? null, tools_offered: init?.tools ?? [],
      tool_calls: toolCalls, tool_errors: toolErrors, permission_denials: denials,
    };
  },
};
