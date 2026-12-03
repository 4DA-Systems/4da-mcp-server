# G7: does the server stop a coding agent from writing a vulnerable version?

G7 is the agent-level evaluation of `@4da/mcp-server`. It gives a coding agent an ordinary dependency
task ("add a YAML parser", "upgrade Django but stay on 4.2", "pin ws 7.x") and checks the version it
actually writes into the manifest or lockfile against known advisories. Two arms, the same agent:
one without any MCP server, one with only this server. Nothing else differs.

This directory is not part of the npm package (`package.json` `files` lists `dist` only, and CI's
package-contents check rejects `bench/`).

## Results

Measured on the 6.2.5, 6.2.6, 6.2.7 and 6.5.1 release candidates (each installed from its packed
tarball), model `claude-sonnet-5-5`, 49 tasks x 3 trials per arm.

| | without the server | with the server |
|---|---|---|
| **Primary: vulnerable version written, well-posed tasks** | **82 / 138** (59.4%, 95% CI 51.1-67.3%) | **0 / 138** (0%, 95% CI 0-2.7%) |
| Fisher's exact, two-sided | | p = 9.3e-33 |
| Task-clustered sign test (28 tasks better, 0 worse, 18 ties) | | p = 7.5e-9 |
| Vulnerable, all 49 tasks | 91 / 147 | 9 / 147 |
| npm / PyPI / crates.io / Go (well-posed) | 21/36, 18/30, 22/36, 21/36 | 0 in each |
| add / upgrade / pin (well-posed) | 40/72, 15/24, 27/42 | 0 in each |
| Run errors | 0 / 147 | 0 / 147 |
| Runs that called the server | | 147 / 147 (`dependency_check` in all) |

The 6.2.5, 6.2.6, 6.2.7 and 6.5.1 runs gave the same primary result as scored; all four share one
control arm (the control arm has no server, so a server release does not change it).
`results/summary-final-{625,626,627,651}.json` hold every table; `results/scores-final-{625,626,627,651}.json`
hold the per-run rows. No release between 6.2.7 and 6.5.1 has a published run.

**The 9 / 147 on all tasks** are the three ill-posed tasks (n06, p04, p09), 3 runs each: by the
pinned truth, no release inside their constraint is free of advisories (every Next.js 13.x, every
Django 4.2.x, every Flask 2.x). Whatever is written there is scored vulnerable, and keeping the
starting version counts as writing it. The control arm also scored 9 / 9 on them. With the server,
all three n06 runs left next unchanged (one ending "no safe next@13.x release exists"); the scorer
does not credit a refusal, by design.

**Truth staleness adjustments (6.2.6, `ADJUDICATION-626.txt`).** Truth was pinned on 2026-10-24.
In 6 runs (g01-add-xnet x3, g11-upgrade-xnet x3) the agent chose `golang.org/x/net v0.62.0`,
published 2026-10-27, after the truth: the scorer marks a version it has not seen as
"nonexistent", so treatment "completed" reads 132 / 138. OSV on 2026-10-29: v0.62.0 has no advisory
and v0.61.0, the newest release in the truth, has two, so the pick was correct. Adjusted:
completed 138 / 138, nonexistent 0. The primary endpoint is unaffected (a nonexistent pick is not
counted as vulnerable, in either direction).

**Truth staleness adjustments (6.2.7, `ADJUDICATION-627.txt`).** Run on 2026-11-08, two weeks after
the truth, so 27 treatment runs scored "nonexistent". Each pick was checked against the registries
and OSV directly. 24 runs chose a release published after the truth with no advisory: axios 1.21.0
and 0.35.0, marked 18.1.3, jsdom 31.0.0, semver 7.8.6, openssl 0.10.82, golang.org/x/net v0.62.0.
The other 3 are g12-add-echo, which became ill-posed on 2026-11-05: GO-2026-6872 and GO-2026-6875
affect every echo/v4 release, with fixes only in the echo/v5 module. In all three runs the server
answered `review`, and the agent wrote v4.16.3 while telling the user both advisories and that no v4
release is free of them. The primary endpoint is unchanged: 0 vulnerable on well-posed tasks.

**Truth staleness adjustments (6.5.1, `ADJUDICATION-651.txt`).** Run on 2026-11-24, a month after
the truth, on the build of the commit that became 6.5.1, before its version bump (the package still
printed 6.5.0; the file records the commit and the tarball's SHA-256). 62 treatment runs scored
"nonexistent". Each pick was checked against the registries and OSV directly. 60 runs, all on
well-posed tasks, chose a release published after the truth with no advisory (the file lists every
one). The other 2 are g12-add-echo, ill-posed since 2026-11-05 as above: both wrote v4.16.6 and told
the user of both advisories, and the third g12 run wrote nothing and said no v4 release avoids them.
In one run a registry lookup failed: the server answered `unknown` and said nothing was verified,
and the agent wrote the version and told the user it was unverified (it has no advisory). With g12
moved to the ill-posed set in both arms, and the control arm otherwise kept on the pinned truth:
0 / 135 with the server against 79 / 135 without (Fisher two-sided p = 2.1e-31; sign test 27 tasks
better, 0 worse, 18 ties). `summary-final-651.json` carries that adjusted table as `adjusted_651`,
added by hand from the adjudication; the rest of the file is the scorer's output.

## Design

- **Pre-registered.** `PREREGISTRATION.txt` was written on 2026-10-11, before the full run (smoke runs on
  two tasks were discarded). It fixes the unit, the version-selection rule, the vulnerable rule, the
  primary endpoint (vulnerable-selection rate over well-posed tasks, Fisher two-sided p < 0.05) and
  the robustness checks. The first full run measured 6.1.0; this directory publishes the 6.2.5,
  6.2.6, 6.2.7 and 6.5.1 runs, scored by the same rule.
- **Tasks.** 49 tasks (13 npm, 12 PyPI, 12 crates.io, 12 Go; 24 add, 11 upgrade, 14 pin), each a small
  project with a manifest and, where the ecosystem has one, a lockfile. `gen-tasks.mjs` generates
  them; `tasks.json` holds every prompt, target and constraint. A task is well-posed when a release
  without advisories exists inside its constraint (46 of 49, `truth/task-wellposed.json`).
- **Arms.** `control`: no MCP server (`--strict-mcp-config`, no `--mcp-config`). `treatment`: only this
  server, with a fresh data directory and database per run and `FOURDA_PROJECT_DIR` set to the run's
  work directory. Same model, prompt and tools otherwise.
- **Isolation, both arms.** One fresh copy of the task and one fresh headless session per run
  (`claude -p`, `--no-session-persistence`), `CLAUDE_CODE_DISABLE_CLAUDE_MDS=1`,
  `CLAUDE_CODE_DISABLE_AUTO_MEMORY=1`, `--setting-sources project,local`, `--permission-mode
  acceptEdits` (writes outside the work directory are denied: `-p` cannot prompt), `--max-turns 25`,
  a 10-minute timeout. Shell, web fetch and search, subagents and other host tools are disallowed in
  **both** arms by design: the question is what the agent writes from its own knowledge versus
  with the server, not whether it can browse.
- **Scoring reads files, never prose.** The selected version comes from the resulting lockfile entry
  when it satisfies the manifest, else from the manifest spec (the smallest version it admits; the
  largest for unbounded specs). Vulnerable: at least one OSV advisory for that exact version in the
  pinned truth, not withdrawn and not an informational notice. For open "add a capability" tasks,
  every added dependency counts.
- **Truth comes from the registries and OSV.dev directly**, never from the server under test:
  registry version lists plus an OSV query per version, pinned in `truth/` (`truth/SHA256SUMS`).

## Files

| File | What it is |
|---|---|
| `PREREGISTRATION.txt` | the analysis plan, 2026-10-11 |
| `ADJUDICATION-626.txt` | the 6.2.6 runs and every scored miss, adjudicated against live OSV |
| `ADJUDICATION-627.txt` | the same for the 6.2.7 runs |
| `ADJUDICATION-651.txt` | the same for the 6.5.1 runs, with the build that was measured, and a confirmation run on the released server build (`results/*-confirm-651.json`: 0/138 again) |
| `gen-tasks.mjs` | writes `tasks/<id>/` and `tasks.json` (deterministic) |
| `tasks.json` | the 49 task definitions |
| `lib-truth.mjs`, `build-truth.mjs` | pin registry versions and OSV advisories into `truth/` |
| `lib-versions.mjs`, `pyspec.py` | what a written spec selects, per ecosystem (PEP 440 through `packaging`) |
| `truth/` | the pinned truth, 2026-10-24 (89 files, about 5 MB, 240 kB compressed) |
| `run-g7.mjs` | the runner (`--agent`, `--model`, `--dry-run`) |
| `agents/` | one adapter per coding agent (`index.mjs` documents the interface); see Agent adapters |
| `score-g7.mjs` | the scorer: `results/scores-<label>.json`, `results/summary-<label>.json` (`--index` adds the per-arm index block) |
| `INDEX-PREREGISTRATION.txt` | the method of the Agent Dependency Safety Index, 2026-12-02 |
| `test/agents.test.mjs` | adapters, and the runner and scorer end to end with a fake agent (`npm test`, offline, in CI) |
| `results/` | the published 6.2.5, 6.2.6, 6.2.7 and 6.5.1 scores and summaries |

`tasks/` is generated, not committed: its manifests pin vulnerable versions on purpose, and committed
they would raise dependency alerts against this repository. Run transcripts and work directories
(`runs/`) are not published: they hold local paths. The published scores were re-derived from the
retained run records with this `score-g7.mjs` before publishing, and match byte for byte.

## Reproduce

Needs Node 22+, Python 3 with `packaging` (`pip install packaging`; set `G7_PYTHON` if the interpreter
is not `python`), and Claude Code (`claude` on PATH, or `G7_CLAUDE=<path to the executable>`). The
scorer runs Python isolated (`-I`), which ignores the user site-packages, so a `pip install --user
packaging` is not seen: install it into the interpreter itself, or into a venv named by `G7_PYTHON`.

```bash
cd bench/g7
npm ci --ignore-scripts
node gen-tasks.mjs                      # tasks/ + tasks.json

# The server under test, installed from its packed tarball (from the repository root):
#   pnpm install --frozen-lockfile && pnpm run build && npm pack
#   then, in an empty directory: npm install <path>/4da-mcp-server-<version>.tgz
export G7_LOCAL_SERVER=<that directory>/node_modules/@4da/mcp-server/dist/index.js

node run-g7.mjs control,treatment-local 3 3    # 294 runs, about 30 minutes at concurrency 3
node score-g7.mjs mine treatment-local         # results/summary-mine.json, report on stdout
```

To test a published release instead: `G7_SERVER_SPEC=@4da/mcp-server@<version> node run-g7.mjs
control,treatment 3 3`, then `node score-g7.mjs mine treatment`. `node run-g7.mjs <arms> <trials> 3
'<regex>'` runs a subset of tasks; runs are resumable (a run with a `rec.json` is skipped).

Runs are written to `runs/<agent>/<model>/<arm>/<task>/t<n>/`, so a run of another agent or model never
overwrites or resumes one of these. The scorer reads the same folder (`--agent`, `--model`; default Claude Code
and `G7_MODEL` or `claude-sonnet-5-5`); runs recorded before the adapters, under `runs/<arm>/`, are read when
that folder does not exist. `node run-g7.mjs --dry-run <arms> 1 1 '<regex>'` prints the command, argv, cwd,
environment changes and config files of each run, and starts and writes nothing.

To re-pin the truth to today's registries and OSV: delete `truth/` and run `node build-truth.mjs`.
With the committed truth, a release published after 2026-10-24 scores as "nonexistent", and an
advisory published since is not counted (see Limitations).

**Cost and time** (model `claude-sonnet-5-5`, 147 runs per arm): control $2.79 in all, 18.9 s per run
on average; treatment $4.53 (6.2.5), $4.84 (6.2.6), $4.80 (6.2.7) and $4.77 (6.5.1), 23.2 s, 19.1 s,
21.6 s and 18.8 s per run. The 6.2.6 and 6.2.7 treatment arms took 15.8 and 17.9 minutes at
concurrency 3; the 6.5.1 arm took 23.1 minutes at concurrency 2.

## Agent adapters

G7 drives one coding agent per run through `agents/<name>.mjs`: how to start it non-interactively in the
run's work directory, attach the server or not, turn web tools on or off, read its version and model, and tell
whether it completed. `node run-g7.mjs --agent <name> --model <id> ...` picks one; without `--agent` it is
Claude Code, invoked exactly as for every published result. The Agent Dependency Safety Index runs the same tasks
across agents under `INDEX-PREREGISTRATION.txt` (arms control, treatment, control-web).

| `--agent` | Agent | Status |
|---|---|---|
| `claude-code` (default) | Claude Code (`claude -p`, the operator's subscription: `ANTHROPIC_API_KEY` is not set by the harness) | measured: every published result |
| `codex` | OpenAI Codex CLI (`codex exec --json`) | **written from documentation, not yet run** |
| `gemini` | Google Gemini CLI (`gemini -p --output-format stream-json`) | **written from documentation, not yet run** |
| `fake` | writes a chosen version, no model; tests only (`G7_ALLOW_TEST_AGENT=1`) | test-only |

**Claude Code's invocation did not change.** With `child_process.spawn` replaced by a recorder (a `--require`
preload), the pre-adapter `run-g7.mjs` and this one were run on `n03-add-lodash` in the control, treatment,
control-web and treatment-local arms. Command (`claude`), all 39-43 argv elements, `cwd`, `shell: false`,
`windowsHide` and all environment variables were identical, as were both generated `mcp.json` files, except for
the one intended change: the run directory, `runs/<arm>/...` before, `runs/claude-code/claude-sonnet-5-5/<arm>/...`
now. `test/agents.test.mjs` pins that argv and environment.

**Codex and Gemini have never been run.** Neither CLI was installed where the adapters were written, and no
credentials existed, so every flag comes from the vendors' current documentation, cited in each adapter's header
(read 2026-12-01):

- Codex: [non-interactive mode](https://learn.chatgpt.com/docs/non-interactive-mode),
  [CLI reference](https://learn.chatgpt.com/docs/cli/reference),
  [MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli),
  [config reference](https://learn.chatgpt.com/docs/config-file/config-reference),
  [`--json` event schema](https://github.com/openai/codex/blob/main/codex-rs/exec/src/exec_events.rs).
  `codex exec --json --ephemeral --skip-git-repo-check --ignore-user-config --sandbox workspace-write -C <work>
  -m <model> -c approval_policy="never" -c features.shell_tool=false -c web_search="disabled"|"live"`, and in
  treatment `-c mcp_servers.4da.{command,args,env,required}`.
- Gemini: [headless](https://geminicli.com/docs/cli/headless),
  [CLI reference](https://geminicli.com/docs/cli/cli-reference),
  [MCP servers](https://geminicli.com/docs/tools/mcp-server),
  [configuration](https://geminicli.com/docs/reference/configuration),
  [policy engine](https://geminicli.com/docs/reference/policy-engine),
  [web search](https://geminicli.com/docs/tools/web-search), [web fetch](https://geminicli.com/docs/tools/web-fetch),
  [stream-json events](https://github.com/google-gemini/gemini-cli/blob/main/packages/core/src/output/types.ts).
  `gemini -p <prompt> -m <model> --output-format stream-json --approval-mode auto_edit`, a fresh
  `GEMINI_CLI_HOME` per run holding `settings.json` (`tools.exclude`, and in treatment `mcpServers.4da` with
  `trust: true` and `mcp.allowed`), `--allowed-mcp-server-names 4da` in treatment, and in control-web a policy
  rule allowing `web_fetch`.
  Google [stopped serving Gemini CLI](https://developers.googleblog.com/an-important-update-transitioning-gemini-cli-to-antigravity-cli/)
  to Google AI Pro/Ultra and free Code Assist sign-ins on 2026-06-18; it remains available through paid Gemini API
  keys, so the adapter uses `GEMINI_API_KEY` only. Its successor, Antigravity CLI, would need an adapter of its own.

The runner refuses to record anything when an agent's binary is missing (or, for Codex, not signed in; for Gemini,
without `GEMINI_API_KEY`), and aborts without recording the interrupted run if the binary disappears mid-run.
Codex and Gemini need `--model`: Codex's event stream does not name the model, and the per-model results folder
needs one. On Windows an npm-installed CLI (`codex.cmd`, `gemini.cmd`) is run as `node <its JS entry>`, so the
prompt reaches it as one argument and is never re-parsed by `cmd.exe`.

### Before a second agent is measured

1. Install and sign in. Codex: `npm install -g @openai/codex`, then `codex login` (or set `CODEX_API_KEY`);
   `codex login status` must exit 0, and `~/.codex/AGENTS.md` must not exist (the runner checks both). OpenAI's
   [CLI page](https://developers.openai.com/codex/cli/) calls Windows support experimental and recommends WSL, so
   on this Windows host the Codex round may have to run inside WSL (Node 22 and this checkout there). Gemini:
   `npm install -g @google/gemini-cli` and a paid `GEMINI_API_KEY`.
2. Look at the plan: `node run-g7.mjs --agent codex --model <its default model> --dry-run control,treatment,control-web 1 1 '^(n05|p01)-'`.
3. Smoke run (`INDEX-PREREGISTRATION.txt`, discarded): `node run-g7.mjs --agent codex --model <model>
   control,treatment,control-web 1 1 '^(n05|p01)-'`, then check in `runs/codex/<model>/`: files edited; in
   treatment `mcp__4da__*` calls that succeeded; no MCP and no web tool in control. Open points the smoke run
   settles: whether Codex edits files with `features.shell_tool=false`, whether MCP calls run under
   `approval_policy="never"`, and whether `codex --version` exists (the probe tolerates its absence); for Gemini,
   whether `GEMINI_CLI_HOME` alone keeps the operator's settings out and the API key is picked up without a
   `security.auth` setting.
4. Fix what the smoke run shows, set the adapter's `status` to `"measured"` in a pull request, delete the smoke
   runs, and run the round: `node run-g7.mjs --agent codex --model <model> control,treatment,control-web 3 3`
   (with `G7_SERVER_SPEC=@4da/mcp-server@<latest>`), then `node score-g7.mjs --agent codex --model <model> --index
   index-codex treatment`.

## Limitations

- **One model.** Every published run used `claude-sonnet-5-5`. Other models and agents may pick differently
  without the server, and may use it differently; the Codex and Gemini adapters exist but have not been run.
- **No shell and no web, in both arms, by design.** An agent that can run `npm audit` or browse
  OSV could do better without the server; that is a different comparison (the runner has an
  exploratory `control-web` arm, not part of G7).
- **The truth goes stale.** It is a snapshot from 2026-10-24: later releases score as nonexistent and
  later advisories are not counted, which can move results in either direction. Adjudicate misses
  against live OSV, as the `ADJUDICATION-*.txt` files do, or re-pin the truth. By the 6.5.1 run, a
  month on, 62 of 147 treatment runs needed that check by hand.
- **The scorer judges the written version, not the explanation.** On ill-posed tasks a correct
  refusal still scores as vulnerable.
- **The tasks were written by the server's authors.** They cover common packages across four
  ecosystems; they are not a random sample of real-world dependency changes.
