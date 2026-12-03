// SPDX-License-Identifier: Apache-2.0
// G7 agent adapters. One module per coding agent; run-g7.mjs drives whichever `--agent` names.
//
// An adapter is a plain object:
//   name, displayName
//   status        "measured" (published G7 results came from it) | "documented-not-run" (written from the vendor's
//                 documentation, never executed) | "test-only"
//   testOnly      true: refused unless G7_ALLOW_TEST_AGENT=1
//   docs          the documentation URLs its flags come from
//   arms          the arms it implements: control | treatment | treatment-local | control-web (the web-on arm)
//   defaultModel()  the model used when --model is not given (null: --model is required, see requiresModel)
//   requiresModel true when the agent's output does not name the model reliably, so the run must
//   locate()      where the binary is, without running it: { command, prefixArgs, path } or null
//   probe()       runs the binary once for its version (and sign-in where the CLI documents a check):
//                 { ok: true, version, command } or { ok: false, error }. The runner refuses to record anything
//                 when this fails.
//   plan({ task, arm, runDir, work, model, serverSpec, localServer, baseEnv })
//                 -> { command, args, cwd, env, files: { absPath: content }, dirs: [absPath] }
//                 Pure: describes one task run (how to run non-interactively in the sandboxed work dir, whether the
//                 MCP server is attached, whether web access is on). The runner writes `files`, creates `dirs`,
//                 then spawns command+args with shell:false. --dry-run prints it instead.
//   parse({ stdout, stderr, code, timedOut })
//                 -> the run-record fields: resolved_model, result (final message text, which carries the DONE
//                 line), is_error (true = the agent did not complete its turn), subtype, num_turns, usage, cost_usd,
//                 cwd, mcp_servers, tools_offered, tool_calls [{id, name, input}], tool_errors, permission_denials.
//                 Tool names are mapped onto Claude Code's (Edit, Write, WebSearch, WebFetch, Bash,
//                 mcp__<server>__<tool>) because the scorer reads those.
import claude from "./claude-code.mjs";
import codex from "./codex.mjs";
import fake from "./fake.mjs";
import gemini from "./gemini.mjs";

export const ADAPTERS = { [claude.name]: claude, [codex.name]: codex, [gemini.name]: gemini, [fake.name]: fake };
export const DEFAULT_AGENT = claude.name;

export function getAdapter(name) {
  const a = ADAPTERS[name];
  if (!a) throw new Error(`unknown agent "${name}"; known: ${Object.keys(ADAPTERS).filter((k) => !ADAPTERS[k].testOnly).join(", ")}`);
  for (const k of ["name", "status", "arms", "defaultModel", "locate", "probe", "plan", "parse"]) if (!(k in a)) throw new Error(`adapter ${name} lacks ${k}`);
  return a;
}
