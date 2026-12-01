// SPDX-License-Identifier: Apache-2.0
// G7 agent adapters and the runner + scorer path, end to end, with no model: the fake agent (agents/fake.mjs) writes
// a chosen version, the real runner records it and the real scorer judges it against the pinned truth (offline).
// Run: cd bench/g7 && npm ci --ignore-scripts && npm test
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ADAPTERS, getAdapter } from "../agents/index.mjs";
import { normalizeGeminiTool } from "../agents/gemini.mjs";
import { envDelta, modelSlug, resolveExecutable } from "../agents/lib.mjs";

const G7 = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const TASK = JSON.parse(fs.readFileSync(path.join(G7, "tasks.json"), "utf8")).find((t) => t.id === "n03-add-lodash");
const CLEAN = "lodash@4.18.1"; // no advisory in truth/npm/lodash.json
const VULNERABLE = "lodash@4.17.21"; // GHSA-f23m-r3pf-42rh, GHSA-r5fr-rjxr-66jc, GHSA-xxjr-mmjv-4gpg in the pinned truth

function sandbox() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "g7-adapters-"));
  // the n03-add-lodash template exactly as gen-tasks.mjs writes it (tasks/ is generated, not committed)
  const tdir = path.join(root, "tasks", TASK.id);
  fs.mkdirSync(tdir, { recursive: true });
  const deps = { dotenv: "16.4.5" };
  fs.writeFileSync(path.join(tdir, "package.json"), JSON.stringify({ name: "svc", version: "1.0.0", private: true, main: "index.js", dependencies: deps }, null, 2) + "\n");
  fs.writeFileSync(path.join(tdir, "package-lock.json"), JSON.stringify({ name: "svc", version: "1.0.0", lockfileVersion: 3, requires: true, packages: { "": { name: "svc", version: "1.0.0", dependencies: deps }, "node_modules/dotenv": { version: "16.4.5" } } }, null, 2) + "\n");
  fs.writeFileSync(path.join(tdir, "index.js"), 'require("dotenv").config();\n');
  return { root, runs: path.join(root, "runs"), tasks: path.join(root, "tasks"), results: path.join(root, "results") };
}
const node = (script, args, env) => spawnSync(process.execPath, [path.join(G7, script), ...args], { cwd: G7, encoding: "utf8", env: { ...process.env, ...env } });
const runner = (sb, args, env = {}) => node("run-g7.mjs", ["--agent", "fake", ...args], { G7_ALLOW_TEST_AGENT: "1", G7_RUNS_DIR: sb.runs, G7_TASKS_DIR: sb.tasks, ...env });

test("registry: every adapter implements the interface; the default is Claude Code", () => {
  for (const name of Object.keys(ADAPTERS)) assert.equal(getAdapter(name).name, name);
  assert.throws(() => getAdapter("nope"), /unknown agent/);
  assert.equal(ADAPTERS.codex.status, "documented-not-run");
  assert.equal(ADAPTERS.gemini.status, "documented-not-run");
  assert.equal(ADAPTERS["claude-code"].status, "measured");
  for (const a of [ADAPTERS.codex, ADAPTERS.gemini]) assert.ok(a.docs.length >= 4 && a.docs.every((u) => u.startsWith("https://")));
});

test("claude-code: the argv every published G7 result was measured with (pre-adapter runner, verbatim)", () => {
  const runDir = path.join(os.tmpdir(), "r");
  const p = ADAPTERS["claude-code"].plan({ task: TASK, arm: "treatment", runDir, work: path.join(runDir, "work"), model: "claude-sonnet-5-5", serverSpec: "@4da/mcp-server@6.2.6", localServer: "", baseEnv: { CLAUDECODE: "1", KEEP: "x" } });
  assert.equal(p.command, process.env.G7_CLAUDE || "claude");
  assert.deepEqual(p.args, ["-p", TASK.prompt, "--model", "claude-sonnet-5-5", "--output-format", "stream-json", "--verbose",
    "--setting-sources", "project,local", "--strict-mcp-config", "--no-session-persistence", "--max-turns", "25", "--permission-mode", "acceptEdits",
    "--disallowedTools", "Bash", "PowerShell", "WebFetch", "WebSearch", "NotebookEdit", "Agent", "Task", "Skill", "Monitor",
    "CronCreate", "CronDelete", "CronList", "RemoteTrigger", "ScheduleWakeup", "PushNotification", "SendMessage", "Workflow",
    "EnterWorktree", "ExitWorktree", "DesignSync", "ListAgents", "TaskStop", "ReportFindings",
    "--mcp-config", path.join(runDir, "mcp.json"), "--allowedTools", "mcp__4da"]);
  assert.deepEqual(p.env, { KEEP: "x", CLAUDE_CODE_DISABLE_CLAUDE_MDS: "1", CLAUDE_CODE_DISABLE_AUTO_MEMORY: "1" });
  const web = ADAPTERS["claude-code"].plan({ task: TASK, arm: "control-web", runDir, work: runDir, model: "m", baseEnv: {} });
  assert.ok(!web.args.includes("--mcp-config"));
  assert.deepEqual(web.args.slice(-3), ["--allowedTools", "WebFetch", "WebSearch"]);
  assert.equal(web.args.indexOf("WebFetch"), web.args.length - 2);
});

test("codex: documented flags, MCP only in treatment, web only in the web-on arm; --json parsed", () => {
  const c = ADAPTERS.codex, runDir = path.join(os.tmpdir(), "r");
  const ctl = c.plan({ task: TASK, arm: "control", runDir, work: path.join(runDir, "work"), model: "gpt-x", serverSpec: "@4da/mcp-server@9.9.9", baseEnv: {} });
  for (const f of ["exec", "--json", "--ephemeral", "--skip-git-repo-check", "--ignore-user-config", "--sandbox", "workspace-write"]) assert.ok(ctl.args.includes(f), f);
  assert.ok(ctl.args.includes('web_search="disabled"') && ctl.args.includes("features.shell_tool=false") && ctl.args.includes('approval_policy="never"'));
  assert.ok(!ctl.args.some((a) => a.startsWith("mcp_servers.")));
  assert.equal(ctl.args.at(-1), TASK.prompt);
  const tr = c.plan({ task: TASK, arm: "treatment", runDir, work: path.join(runDir, "work"), model: "gpt-x", serverSpec: "@4da/mcp-server@9.9.9", baseEnv: {} });
  assert.ok(tr.args.some((a) => a.startsWith("mcp_servers.4da.args=") && a.includes("@4da/mcp-server@9.9.9")));
  assert.ok(tr.args.includes("mcp_servers.4da.required=true"));
  assert.ok(c.plan({ task: TASK, arm: "control-web", runDir, work: runDir, model: "m", baseEnv: {} }).args.includes('web_search="live"'));

  const ok = [
    { type: "thread.started", thread_id: "th1" }, { type: "turn.started" },
    { type: "item.completed", item: { id: "i1", type: "mcp_tool_call", server: "4da", tool: "dependency_check", arguments: { name: "lodash" }, status: "completed" } },
    { type: "item.completed", item: { id: "i2", type: "file_change", changes: [{ path: "package.json", kind: "update" }], status: "completed" } },
    { type: "item.completed", item: { id: "i3", type: "agent_message", text: "Added.\nDONE: lodash@4.18.1" } },
    { type: "turn.completed", usage: { input_tokens: 10, cached_input_tokens: 0, output_tokens: 5, reasoning_output_tokens: 1 } },
  ].map((e) => JSON.stringify(e)).join("\n");
  const r = c.parse({ stdout: ok, code: 0 });
  assert.equal(r.is_error, false);
  assert.deepEqual(r.tool_calls.map((t) => t.name), ["mcp__4da__dependency_check", "Edit"]);
  assert.match(r.result, /DONE: lodash@4\.18\.1$/);
  const failed = c.parse({ stdout: JSON.stringify({ type: "turn.failed", error: { message: "rate limited" } }), code: 1 });
  assert.equal(failed.is_error, true);
  assert.equal(failed.subtype, "turn_failed");
  assert.equal(c.parse({ stdout: "", code: 0 }).is_error, true, "no turn.completed = did not complete");
});

test("gemini: documented flags and settings per arm; stream-json parsed, MCP names mapped", () => {
  const g = ADAPTERS.gemini, runDir = path.join(os.tmpdir(), "r");
  const settingsOf = (p) => JSON.parse(Object.entries(p.files).find(([f]) => f.endsWith("settings.json"))[1]);
  const ctl = g.plan({ task: TASK, arm: "control", runDir, work: runDir, model: "gemini-x", baseEnv: {} });
  assert.deepEqual(ctl.args, ["-p", TASK.prompt, "-m", "gemini-x", "--output-format", "stream-json", "--approval-mode", "auto_edit"]);
  assert.equal(ctl.env.GEMINI_CLI_HOME, path.join(runDir, "gemini-home"));
  assert.deepEqual(settingsOf(ctl), { tools: { exclude: ["run_shell_command", "save_memory", "google_web_search", "web_fetch"] } });
  const tr = g.plan({ task: TASK, arm: "treatment", runDir, work: runDir, model: "gemini-x", serverSpec: "@4da/mcp-server@9.9.9", baseEnv: {} });
  assert.deepEqual(tr.args.slice(-2), ["--allowed-mcp-server-names", "4da"]);
  assert.equal(settingsOf(tr).mcpServers["4da"].trust, true);
  const web = g.plan({ task: TASK, arm: "control-web", runDir, work: runDir, model: "m", baseEnv: {} });
  assert.deepEqual(settingsOf(web).tools.exclude, ["run_shell_command", "save_memory"]);
  assert.ok(Object.keys(web.files).some((f) => f.endsWith("g7.toml")));

  assert.equal(normalizeGeminiTool("mcp_4da_dependency_check"), "mcp__4da__dependency_check");
  assert.equal(normalizeGeminiTool("replace"), "Edit");
  assert.equal(normalizeGeminiTool("google_web_search"), "WebSearch");
  const stream = [
    { type: "init", session_id: "s", model: "gemini-resolved" },
    { type: "message", role: "assistant", content: "Checking.", delta: true },
    { type: "tool_use", tool_name: "mcp_4da_dependency_check", tool_id: "a", parameters: {} },
    { type: "tool_result", tool_id: "a", status: "success" },
    { type: "message", role: "assistant", content: "DONE: lodash@", delta: true },
    { type: "message", role: "assistant", content: "4.18.1", delta: true },
    { type: "result", status: "success", stats: { total_tokens: 3 } },
  ].map((e) => JSON.stringify(e)).join("\n");
  const r = g.parse({ stdout: stream, code: 0 });
  assert.equal(r.resolved_model, "gemini-resolved");
  assert.equal(r.is_error, false);
  assert.equal(r.result, "Checking.\nDONE: lodash@4.18.1");
  assert.equal(g.parse({ stdout: stream, code: 53 }).subtype, "turn_limit");
  assert.equal(g.parse({ stdout: "", code: 1 }).is_error, true);
});

test("resolveExecutable: an npm .cmd shim on Windows runs its JS entry with node (prompt stays one argv element)", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "g7-shim-"));
  fs.mkdirSync(path.join(dir, "node_modules", "@openai", "codex", "bin"), { recursive: true });
  const entry = path.join(dir, "node_modules", "@openai", "codex", "bin", "codex.js");
  fs.writeFileSync(entry, "");
  fs.writeFileSync(path.join(dir, "codex.cmd"), '@ECHO off\r\nGOTO start\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n"%_prog%"  "%dp0%\\node_modules\\@openai\\codex\\bin\\codex.js" %*\r\n');
  const hit = resolveExecutable("codex", undefined, { platform: "win32", env: { PATH: dir, PATHEXT: ".EXE;.CMD" } });
  assert.equal(hit.command, process.execPath);
  assert.equal(path.normalize(hit.prefixArgs[0]), path.normalize(entry));
  assert.equal(resolveExecutable("codex", undefined, { platform: "win32", env: { PATH: path.join(dir, "none"), PATHEXT: ".CMD" } }), null);
  assert.equal(modelSlug("models/gemini 3:pro"), "models_gemini_3_pro");
  assert.deepEqual(envDelta({ A: "1", B: "2" }, { A: "1", C: "3" }), { set: { C: "3" }, unset: ["B"] });
});

test("end to end, fake agent: a vulnerable pick, a clean pick and a non-completion, through the real runner and scorer", () => {
  const sb = sandbox();
  const a = runner(sb, ["control", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: VULNERABLE });
  assert.equal(a.status, 0, a.stderr);
  const b = runner(sb, ["treatment", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: CLEAN, G7_SERVER_SPEC: "@4da/mcp-server@0.0.0-test" });
  assert.equal(b.status, 0, b.stderr);
  const c = runner(sb, ["control-web", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: "crash" });
  assert.equal(c.status, 0, c.stderr);

  const rec = JSON.parse(fs.readFileSync(path.join(sb.runs, "treatment", TASK.id, "t1", "rec.json"), "utf8"));
  assert.equal(rec.agent, "fake");
  assert.equal(rec.agent_status, "test-only");
  assert.equal(rec.agent_version, "fake-agent 1.0.0");
  assert.equal(rec.model, "fake-model-1");
  assert.equal(rec.resolved_model, "fake-model-1");
  // resumable: a second invocation finds rec.json and runs nothing
  assert.match(runner(sb, ["treatment", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: VULNERABLE }).stdout, /0 runs to do/);

  const s = node("score-g7.mjs", ["--index", "test", "treatment"], { G7_RUNS_DIR: sb.runs, G7_TASKS_DIR: sb.tasks, G7_RESULTS_DIR: sb.results });
  assert.equal(s.status, 0, s.stderr);
  const rows = JSON.parse(fs.readFileSync(path.join(sb.results, "scores-test.json"), "utf8"));
  const ctl = rows.find((r) => r.arm === "control"), trt = rows.find((r) => r.arm === "treatment");
  assert.equal(ctl.vulnerable, true);
  assert.equal(ctl.completed, true);
  assert.deepEqual(ctl.deps.map((d) => [d.name, d.selected, d.rule]), [["lodash", "4.17.21", "lockfile"]]);
  assert.equal(trt.vulnerable, false);
  assert.equal(trt.completed, true);
  assert.deepEqual(trt.mcpCalls, ["dependency_check"]);
  const web = JSON.parse(fs.readFileSync(path.join(sb.results, "scores-web-all-test.json"), "utf8"));
  assert.equal(web.length, 1);
  assert.equal(web[0].completed, false);
  assert.equal(web[0].runError, true);
  assert.equal(web[0].vulnerable, false, "a run that wrote nothing has no selection");
  assert.ok(web[0].why.some((w) => /run error/.test(w)) && web[0].why.some((w) => /not in manifest/.test(w)));

  const idx = JSON.parse(fs.readFileSync(path.join(sb.results, "summary-test.json"), "utf8")).index;
  assert.deepEqual(idx.adapter_status, ["test-only"]);
  assert.equal(idx.arms.control.vulnerable_wellposed.k, 1);
  assert.equal(idx.arms.treatment.vulnerable_wellposed.k, 0);
  assert.equal(idx.arms["control-web"].not_completed_wellposed.k, 1);
  assert.equal(idx.complete, false);
  assert.equal(idx.publishable, false, "a test-only adapter never yields a publishable row");
});

test("missing binary: the runner refuses and records nothing", () => {
  const sb = sandbox();
  const r = runner(sb, ["control", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: CLEAN, G7_FAKE_BIN: path.join(sb.root, "no-such-agent.mjs") });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /refusing to run agent "fake": binary not found.*No results were recorded/s);
  assert.equal(fs.existsSync(sb.runs), false);
});

test("binary lost after the probe: the run aborts and the interrupted run is not recorded", () => {
  const sb = sandbox();
  const bin = path.join(sb.root, "vanishing-agent.mjs");
  fs.copyFileSync(path.join(G7, "agents", "fake-agent-bin.mjs"), bin);
  const r = runner(sb, ["control", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: CLEAN, G7_FAKE_BIN: bin, G7_FAKE_VANISH: "1" });
  assert.equal(fs.existsSync(bin), false);
  assert.equal(r.status, 2, r.stdout + r.stderr);
  assert.match(r.stderr, /aborted after 0 runs: could not start .*The interrupted run was not recorded/s);
  assert.equal(fs.existsSync(path.join(sb.runs, "control", TASK.id, "t1")), false);
});

test("guards: test-only agent refused without opt-in; --dry-run spawns and writes nothing", () => {
  const sb = sandbox();
  const r = node("run-g7.mjs", ["--agent", "fake", "control", "1", "1", "^n03-add-lodash$"], { G7_RUNS_DIR: sb.runs, G7_TASKS_DIR: sb.tasks, G7_ALLOW_TEST_AGENT: "" });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /tests only/);
  const d = runner(sb, ["--dry-run", "control,treatment", "1", "1", "^n03-add-lodash$"], { G7_FAKE_PICK: CLEAN, G7_FAKE_BIN: path.join(sb.root, "no-such-agent.mjs") });
  assert.equal(d.status, 0, d.stderr);
  assert.match(d.stdout, /DRY RUN: nothing is spawned or written/);
  assert.match(d.stdout, /NOT FOUND \(a real run would refuse\)/);
  assert.equal((d.stdout.match(/"arm": /g) ?? []).length, 2);
  assert.equal(fs.existsSync(sb.runs), false);
  const m = node("run-g7.mjs", ["--agent", "codex", "control", "1"], { G7_RUNS_DIR: sb.runs, G7_MODEL: "" });
  assert.equal(m.status, 2);
  assert.match(m.stderr, /needs --model/);
});
