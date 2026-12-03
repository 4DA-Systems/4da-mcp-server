// SPDX-License-Identifier: Apache-2.0
/**
 * Round 39 (Part B): the unknown-key sweep at bench size (5,000 cases a kind by default). Each case
 * writes a kind's base file, then judges with the hook a Write that adds a made-up key, table,
 * directive or value form at one place its reader visits (unknown-sweep-gen.mjs), and counts the
 * outcomes: denied, gone ahead at a place the audit table records as inert by construction or as a
 * stated limit, and faults (gone ahead at a place with no record). Exits 1 on a fault.
 *
 *   node bench/hook-diff/unknown-sweep.mjs [--seed 39] [--count 5000] [--report <file>]
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { respond } from "../../plugin/hooks/manifest-edit.mjs";
import { SWEEP_KINDS, SWEEP_LEDGER, SWEEP_RECORD_KINDS, sweepCases } from "./unknown-sweep-gen.mjs";

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
};
const seed = Number(arg("seed", "39"));
const count = Number(arg("count", "5000"));
const reportFile = arg("report", null);

/** Runs `cases` against a fresh data folder and project; returns the counts and the faults. */
export function runSweep(cases) {
  const home = mkdtempSync(join(tmpdir(), "r39-sweep-home-"));
  const project = mkdtempSync(join(tmpdir(), "r39-sweep-proj-"));
  try {
    const t = new Date(Date.now() - 60_000).toISOString();
    writeFileSync(join(home, "check-ledger.jsonl"), SWEEP_LEDGER.map((e) => JSON.stringify({ sv: "6.6.0", t, ...e })).join("\n") + "\n");
    const counts = { denied: 0, inert: 0, limit: 0, faults: 0 };
    const faults = [];
    const byRecord = {};
    for (const c of cases) {
      const path = join(project, c.file);
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, c.before);
      const out = respond({ session_id: "s", cwd: project, hook_event_name: "PreToolUse", tool_name: "Write", tool_input: { file_path: path, content: c.after } }, { FOURDA_MCP_HOME: home });
      const denied = out !== "" && JSON.parse(out).hookSpecificOutput?.permissionDecision === "deny";
      if (denied) counts.denied++;
      else if (c.record && SWEEP_RECORD_KINDS[c.record]) {
        counts[SWEEP_RECORD_KINDS[c.record]]++;
        byRecord[c.record] = (byRecord[c.record] ?? 0) + 1;
      } else {
        counts.faults++;
        if (faults.length < 50) faults.push({ place: c.place, after: c.after.slice(0, 600) });
      }
    }
    return { counts, faults, byRecord };
  } finally {
    rmSync(home, { recursive: true, force: true });
    rmSync(project, { recursive: true, force: true });
  }
}

if (process.argv[1] && process.argv[1].replace(/\\/g, "/").endsWith("bench/hook-diff/unknown-sweep.mjs")) {
  const summary = {};
  let faults = 0;
  const examples = {};
  for (const kind of SWEEP_KINDS) {
    const r = runSweep(sweepCases(kind, seed, count));
    summary[kind] = { ...r.counts, byRecord: r.byRecord };
    faults += r.counts.faults;
    if (r.faults.length) examples[kind] = r.faults.slice(0, 5);
  }
  console.log(JSON.stringify({ seed, count, summary, faults }, null, 2));
  if (faults) console.log(JSON.stringify(examples, null, 2));
  if (reportFile) writeFileSync(reportFile, JSON.stringify({ seed, count, summary, faults, examples }, null, 2));
  process.exitCode = faults ? 1 : 0;
}
