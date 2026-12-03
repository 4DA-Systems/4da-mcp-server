// SPDX-License-Identifier: Apache-2.0
// Google Gemini CLI adapter. WRITTEN FROM DOCUMENTATION, NOT YET RUN: Gemini CLI is not installed on the machine this
// was written on and no credentials existed. Every flag and setting below is taken from the official documentation,
// read 2026-12-01:
//   [H] headless mode        https://geminicli.com/docs/cli/headless
//   [R] CLI reference        https://geminicli.com/docs/cli/cli-reference
//   [M] MCP servers          https://geminicli.com/docs/tools/mcp-server
//   [C] configuration        https://geminicli.com/docs/reference/configuration
//   [P] policy engine        https://geminicli.com/docs/reference/policy-engine
//   [W] web tools            https://geminicli.com/docs/tools/web-search , https://geminicli.com/docs/tools/web-fetch
//   [E] stream-json events   https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/output/types.ts
//   [D] GEMINI_CLI_HOME      https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/utils/paths.ts
//   [S] sunset notice        https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/
//
// [S]: since 2026-06-18 Gemini CLI no longer serves Google AI Pro/Ultra or free Code Assist sign-ins; it "will remain
// accessible via paid Gemini and Gemini Enterprise Agent Platform API keys". So this adapter authenticates with
// GEMINI_API_KEY [C] only, and the probe refuses without one. Google's successor, Antigravity CLI, would be a separate
// adapter written from its own documentation.
//
//   gemini -p <prompt>                         headless, non-interactive [H][R]
//   -m <model>                                 the model ("auto" is the CLI default [R]); the model each run actually
//                                              used is read from the `init` event [E]
//   --output-format stream-json                JSON Lines events [H][R]
//   --approval-mode auto_edit                  auto-approve the edit tools (replace, write_file) [R][C]; any other
//                                              tool that asks is denied in non-interactive mode [P]
//   --allowed-mcp-server-names 4da             treatment arms only [R]
//   GEMINI_CLI_HOME=<run>/gemini-home          a fresh user-level home per run [C][D]: none of the operator's
//                                              settings, MCP servers, extensions, memory or GEMINI.md reach the run
//   <home>/.gemini/settings.json:
//     tools.exclude                            run_shell_command and save_memory always; google_web_search and web_fetch
//                                              too, except in the web-on arm [C][W]
//     mcpServers.4da {command,args,env,trust}  the server under test; trust=true so its calls are not denied as
//                                              unconfirmable, the counterpart of Claude Code's --allowedTools mcp__4da [M]
//     mcp.allowed ["4da"]                      treatment arms only [M][C]
//   <home>/.gemini/policies/g7.toml           web-on arm only: allow web_fetch, which otherwise asks (= denied) [P][W]
import path from "node:path";
import { isTreatment, jsonLines, resolveExecutable, runQuick, serverLaunch } from "./lib.mjs";

const TOOL_NAMES = { write_file: "Write", replace: "Edit", google_web_search: "WebSearch", web_fetch: "WebFetch", run_shell_command: "Bash" };
/** Gemini names MCP tools mcp_{server}_{tool} [M]; the scorer reads Claude Code's mcp__{server}__{tool}. */
export function normalizeGeminiTool(name) {
  const m = /^mcp_([^_]+)_(.+)$/.exec(name);
  return m ? `mcp__${m[1]}__${m[2]}` : TOOL_NAMES[name] ?? name;
}

export default {
  name: "gemini",
  displayName: "Google Gemini CLI",
  status: "documented-not-run",
  docs: [
    "https://geminicli.com/docs/cli/headless",
    "https://geminicli.com/docs/cli/cli-reference",
    "https://geminicli.com/docs/tools/mcp-server",
    "https://geminicli.com/docs/reference/configuration",
    "https://geminicli.com/docs/reference/policy-engine",
    "https://geminicli.com/docs/tools/web-search",
    "https://geminicli.com/docs/tools/web-fetch",
    "https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/output/types.ts",
    "https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/utils/paths.ts",
    "https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/",
  ],
  arms: ["control", "treatment", "treatment-local", "control-web"],
  defaultModel: () => process.env.G7_MODEL || null,
  requiresModel: true,

  locate() { return resolveExecutable("gemini", process.env.G7_GEMINI); },

  probe({ env = process.env } = {}) {
    const exe = this.locate();
    if (!exe) return { ok: false, error: "binary not found: gemini is not on PATH (install it, or set G7_GEMINI to the executable or its .js entry)" };
    const v = runQuick(exe, ["--version"], { env });
    if (v.error === "ENOENT") return { ok: false, error: `binary not found: ${exe.path}` };
    if (!v.ok) return { ok: false, error: `\`gemini --version\` failed (exit ${v.code}): ${v.out.slice(0, 200)}` };
    if (!env.GEMINI_API_KEY) return { ok: false, error: "GEMINI_API_KEY is not set: since 2026-06-18 Gemini CLI serves paid API keys only, and each run uses a fresh GEMINI_CLI_HOME, so no cached sign-in is read" };
    return { ok: true, version: v.out.split("\n")[0], command: exe.path };
  },

  plan({ task, arm, runDir, work, model, serverSpec, localServer, baseEnv = process.env }) {
    const exe = this.locate() ?? { command: "gemini", prefixArgs: [] };
    const home = path.join(runDir, "gemini-home");
    const web = arm === "control-web";
    const settings = { tools: { exclude: ["run_shell_command", "save_memory", ...(web ? [] : ["google_web_search", "web_fetch"])] } };
    const args = [...exe.prefixArgs, "-p", task.prompt, "-m", model, "--output-format", "stream-json", "--approval-mode", "auto_edit"];
    const files = {}, dirs = [home];
    if (isTreatment(arm)) {
      const srv = serverLaunch({ arm, serverSpec, localServer, runDir, work });
      dirs.push(srv.srvHome);
      settings.mcpServers = { "4da": { command: srv.command, args: srv.args, env: srv.env, trust: true } };
      settings.mcp = { allowed: ["4da"] };
      args.push("--allowed-mcp-server-names", "4da");
    }
    files[path.join(home, ".gemini", "settings.json")] = JSON.stringify(settings, null, 2);
    if (web) files[path.join(home, ".gemini", "policies", "g7.toml")] = '[[rule]]\ntoolName = "web_fetch"\ndecision = "allow"\npriority = 500\n';
    return { command: exe.command, args, cwd: work, env: { ...baseEnv, GEMINI_CLI_HOME: home }, files, dirs };
  },

  /** stream-json [E] -> the G7 run record fields. Exit codes [H]: 0 ok, 1 error, 42 input error, 53 turn limit. */
  parse({ stdout, code }) {
    const events = jsonLines(stdout);
    const init = events.find((e) => e.type === "init");
    const result = events.filter((e) => e.type === "result").pop();
    const toolCalls = [], toolErrors = [];
    let text = "", inMessage = false;
    for (const e of events) {
      if (e.type === "message" && e.role === "assistant") {
        // delta chunks extend the current message; a new message (after a tool call) starts on a new line
        const sep = inMessage || !text ? "" : "\n";
        text = e.delta ? text + sep + (e.content ?? "") : e.content ?? text;
        inMessage = true;
        continue;
      }
      inMessage = false;
      if (e.type === "tool_use") toolCalls.push({ id: e.tool_id, name: normalizeGeminiTool(String(e.tool_name)), input: e.parameters ?? null, raw_name: e.tool_name });
      if (e.type === "tool_result" && e.status === "error") toolErrors.push({ id: e.tool_id, text: String(JSON.stringify(e.error ?? e.output ?? "")).slice(0, 400) });
    }
    const subtype = code === 53 ? "turn_limit" : code === 42 ? "input_error" : result?.status === "success" ? "success" : result ? "error" : "no_result";
    return {
      resolved_model: init?.model ?? null, session_id: init?.session_id ?? null,
      result: text || null, is_error: !result || result.status !== "success" || code !== 0, subtype,
      num_turns: null, usage: result?.stats ?? null, cost_usd: null,
      cwd: null, mcp_servers: null, tools_offered: [], tool_calls: toolCalls, tool_errors: toolErrors, permission_denials: [],
    };
  },
};
