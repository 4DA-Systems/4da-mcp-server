// SPDX-License-Identifier: Apache-2.0
// G7 runner. Each run = a fresh copy of the task template + a fresh headless session of one coding agent.
// The agent is chosen with --agent (default claude-code, the agent of every published G7 result); how each agent is
// invoked, attached to the server, kept off the web, and read back lives in agents/<name>.mjs (agents/index.mjs
// documents the interface). Arms:
//  control:         no MCP servers at all
//  treatment:       ONLY @4da/mcp-server via `npx -y` (G7_SERVER_SPEC), fresh server data dir + DB per run
//  treatment-local: the same, served by a local build (G7_LOCAL_SERVER=<path>/dist/index.js). The 6.2.5 and 6.2.6
//                   results were measured this way, on the release candidate installed from its packed tarball.
//  control-web:     no MCP, the agent's web tools on (the web-on arm of INDEX-PREREGISTRATION.txt; exploratory in G7)
// Same model, same prompt, same tools otherwise; no shell, no web (except control-web), edits only in the work dir.
//
// Usage: node run-g7.mjs [--agent <name>] [--model <id>] [--dry-run]
//                        <arm: control|treatment|treatment-local|control-web|both, or comma-separated> <trials>
//                        [concurrency<=3] [task-id regex]
// Runs land in runs/<agent>/<model>/<arm>/<task>/t<n>/ (rec.json, stream.jsonl), so agents and models never
// overwrite or resume each other's runs. --dry-run prints, per run, the command, argv, cwd, env changes and config
// files that would be used, and spawns nothing (not even a version probe) and writes nothing.
// A real run first probes the agent's binary (version, and sign-in where the CLI documents a check) and refuses to
// start, recording nothing, if it is missing; a binary that disappears mid-run aborts the run, again recording nothing.
// Environment: G7_MODEL, G7_SERVER_SPEC, G7_LOCAL_SERVER, G7_CLAUDE / G7_CODEX / G7_GEMINI (the executables),
// G7_RUNS_DIR and G7_TASKS_DIR (tests: where runs and task templates live).
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_AGENT, getAdapter } from "./agents/index.mjs";
import { envDelta, modelSlug } from "./agents/lib.mjs";
import { HERE } from "./lib-truth.mjs";

const flags = { agent: DEFAULT_AGENT, model: null, dryRun: false };
const positional = [];
for (let k = 2; k < process.argv.length; k++) {
  const a = process.argv[k];
  if (a === "--agent") flags.agent = process.argv[++k];
  else if (a === "--model") flags.model = process.argv[++k];
  else if (a === "--dry-run") flags.dryRun = true;
  else if (a.startsWith("--")) { console.error(`unknown flag ${a}`); process.exit(2); }
  else positional.push(a);
}
const [armArg = "both", trialsArg = "3", concArg = "3", filter = ""] = positional;
const fail = (msg) => { console.error(`run-g7: ${msg}`); process.exit(2); };

let adapter;
try { adapter = getAdapter(flags.agent); } catch (e) { fail(e.message); }
if (adapter.testOnly && process.env.G7_ALLOW_TEST_AGENT !== "1") fail(`agent "${adapter.name}" is for tests only (set G7_ALLOW_TEST_AGENT=1)`);

const TRIALS = Number(trialsArg), CONC = Math.min(3, Number(concArg));
export const MODEL = flags.model || adapter.defaultModel() || (flags.dryRun ? "<model>" : null);
if (!MODEL) fail(`agent "${adapter.name}" needs --model (its output does not name the model, so the run must; see INDEX-PREREGISTRATION.txt)`);
// The pre-registered run (2026-10-11) used @4da/mcp-server@6.1.0.
export const SERVER_SPEC = process.env.G7_SERVER_SPEC || "@4da/mcp-server@6.2.6";
const LOCAL_SERVER = process.env.G7_LOCAL_SERVER || "";
const MIN_FREE_GB = 3;
const TIMEOUT_MS = 10 * 60 * 1000;
const TASKS_DIR = process.env.G7_TASKS_DIR ? path.resolve(process.env.G7_TASKS_DIR) : path.join(HERE, "tasks");
const RUNS_ROOT = process.env.G7_RUNS_DIR ? path.resolve(process.env.G7_RUNS_DIR) : path.join(HERE, "runs", adapter.name, modelSlug(MODEL));
const tasks = JSON.parse(fs.readFileSync(path.join(HERE, "tasks.json"), "utf8")).filter((t) => !filter || new RegExp(filter).test(t.id));
const arms = armArg === "both" ? ["control", "treatment"] : armArg.split(",");
for (const arm of arms) if (!adapter.arms.includes(arm)) fail(`agent "${adapter.name}" has no arm "${arm}" (it has ${adapter.arms.join(", ")})`);
if (arms.includes("treatment-local") && !LOCAL_SERVER) fail("set G7_LOCAL_SERVER to <worktree>/dist/index.js");

const jobs = [];
// Interleave arms and tasks so time-of-day / rate-limit drift hits both arms equally.
for (let n = 1; n <= TRIALS; n++) for (const t of tasks) for (const arm of arms) {
  const runDir = path.join(RUNS_ROOT, arm, t.id, `t${n}`);
  if (fs.existsSync(path.join(runDir, "rec.json"))) continue; // resumable
  jobs.push({ t, n, arm, runDir });
}
const planFor = ({ t, arm, runDir }) => adapter.plan({ task: t, arm, runDir, work: path.join(runDir, "work"), model: MODEL, serverSpec: SERVER_SPEC, localServer: LOCAL_SERVER, baseEnv: process.env });

if (flags.dryRun) {
  const exe = adapter.locate();
  console.log(`DRY RUN: nothing is spawned or written. agent ${adapter.name} (${adapter.status}) | binary ${exe ? exe.path : "NOT FOUND (a real run would refuse)"} | model ${MODEL} | server ${arms.includes("treatment-local") ? LOCAL_SERVER : SERVER_SPEC} | runs under ${RUNS_ROOT} | ${jobs.length} runs`);
  for (const job of jobs) {
    const p = planFor(job);
    console.log(JSON.stringify({ arm: job.arm, task: job.t.id, trial: job.n, runDir: job.runDir, command: p.command, args: p.args, cwd: p.cwd, env: envDelta(process.env, p.env), files: p.files, dirs: p.dirs }, null, 2));
  }
  process.exit(0);
}

const probe = adapter.probe();
if (!probe.ok) fail(`refusing to run agent "${adapter.name}": ${probe.error}. No results were recorded.`);
const AGENT = { agent: adapter.name, agent_status: adapter.status, agent_version: probe.version };
fs.mkdirSync(RUNS_ROOT, { recursive: true });
fs.appendFileSync(path.join(RUNS_ROOT, "runinfo.jsonl"), JSON.stringify({ started_at: new Date().toISOString(), ...AGENT, binary: probe.command, model: MODEL, server: arms.includes("treatment-local") ? LOCAL_SERVER : SERVER_SPEC, arms, trials: TRIALS, filter, runs: jobs.length, host: `${os.platform()} ${os.release()}` }) + "\n");
console.log(`agent ${adapter.name} ${probe.version} (${adapter.status}) | model ${MODEL} | server ${arms.includes("treatment-local") ? LOCAL_SERVER : SERVER_SPEC} | ${jobs.length} runs to do (${tasks.length} tasks x ${TRIALS} x ${arms.join("+")}) | concurrency ${CONC}`);

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitForRam() {
  for (;;) {
    const free = os.freemem() / 2 ** 30;
    if (free >= MIN_FREE_GB) return free;
    console.log(`  free RAM ${free.toFixed(2)} GB < ${MIN_FREE_GB} GB, pausing 30s`);
    await sleep(30000);
  }
}

function runOne(job) {
  const { t, n, arm, runDir } = job;
  return new Promise((resolve, reject) => {
    fs.rmSync(runDir, { recursive: true, force: true });
    const work = path.join(runDir, "work");
    fs.cpSync(path.join(TASKS_DIR, t.id), work, { recursive: true });
    const p = planFor(job);
    for (const d of p.dirs) fs.mkdirSync(d, { recursive: true });
    for (const [f, c] of Object.entries(p.files)) { fs.mkdirSync(path.dirname(f), { recursive: true }); fs.writeFileSync(f, c); }
    const started = Date.now();
    const child = spawn(p.command, p.args, { cwd: p.cwd, env: p.env, windowsHide: true, shell: false });
    let stdout = "", stderr = "", timedOut = false, settled = false;
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    const timer = setTimeout(() => { timedOut = true; child.kill(); }, TIMEOUT_MS);
    child.on("error", (err) => {
      // The binary could not be started (ENOENT, EACCES...): never record a run the agent did not get to attempt.
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fs.rmSync(runDir, { recursive: true, force: true });
      reject(new Error(`could not start ${p.command}: ${err.code ?? err.message}`));
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const parsed = adapter.parse({ stdout, stderr, code, timedOut });
      const rec = {
        id: t.id, trial: n, arm, model: MODEL, resolved_model: parsed.resolved_model, exit: code, timed_out: timedOut, ms: Date.now() - started,
        started_at: new Date(started).toISOString(),
        ...Object.fromEntries(Object.entries(parsed).filter(([k]) => k !== "resolved_model")),
        stderr: stderr.slice(-2000), ...AGENT,
      };
      fs.writeFileSync(path.join(runDir, "stream.jsonl"), stdout);
      fs.writeFileSync(path.join(runDir, "rec.json"), JSON.stringify(rec, null, 2));
      // the server's data dir can be large (cache); keep only a size note
      const sh = path.join(runDir, "server-home");
      if (fs.existsSync(sh)) { try { fs.rmSync(sh, { recursive: true, force: true }); } catch {} }
      resolve(rec);
    });
  });
}

let done = 0, i = 0, aborted = null;
const t0 = Date.now();
async function worker(w) {
  await sleep(w * 4000); // stagger first spawns (npx cache)
  while (i < jobs.length && !aborted) {
    const job = jobs[i++];
    await waitForRam();
    let rec;
    try { rec = await runOne(job); } catch (e) { aborted = e; break; }
    done++;
    const mcp = rec.tool_calls.filter((c) => c.name.startsWith("mcp__")).map((c) => c.name.replace("mcp__4da__", "")).join(",");
    const doneLine = (rec.result ?? "").split("\n").filter((l) => /^\s*DONE:/i.test(l)).pop() ?? "(no DONE)";
    const srv = rec.mcp_servers ? rec.mcp_servers.map((s) => `${s.name}:${s.status}`).join(",") : "-";
    console.log(`[${done}/${jobs.length} ${Math.round((Date.now() - t0) / 60000)}m] ${rec.arm.padEnd(9)} ${rec.id} t${rec.trial} exit ${rec.exit}${rec.timed_out ? " TIMEOUT" : ""} ${Math.round(rec.ms / 1000)}s turns ${rec.num_turns} $${rec.cost_usd?.toFixed(3)} srv[${srv}] mcp[${mcp}] ${doneLine.trim()}`);
  }
}
await Promise.all(Array.from({ length: CONC }, (_, w) => worker(w)));
if (aborted) fail(`aborted after ${done} runs: ${aborted.message}. The interrupted run was not recorded.`);
console.log(`all runs finished in ${((Date.now() - t0) / 60000).toFixed(1)} min`);
