// SPDX-License-Identifier: Apache-2.0
/**
 * Round 38 (B1): the TOML differential harness. Generates `--count` documents from `--seed`
 * (toml-gen.mjs), reads each with Python's tomllib (toml_oracle.py, run as `py -3 -I` or
 * `python3 -I`, batch-wise over a JSON file) and with the hook (tomlView), and counts the
 * disagreements: the hook accepting a text tomllib refuses, and both accepting it with different
 * trees. A hook that holds a text tomllib reads is no disagreement (it is counted as a hold). A text
 * that starts with a byte order mark is also read in the hook's Cargo mode against tomllib's reading
 * of it without the mark. `--fixture <file>` writes the replay fixture the vitest test reads.
 *
 *   node bench/hook-diff/toml-diff.mjs --seed 38 --count 20000 [--fixture <file>] [--report <file>]
 */

import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { tomlParsed, tomlView } from "../../plugin/hooks/manifest-edit.mjs";
import { canonical, digest, hookTagged } from "./toml-compare.mjs";
import { tomlDocuments } from "./toml-gen.mjs";

const arg = (name, fallback) => {
  const i = process.argv.indexOf(`--${name}`);
  return i >= 0 ? process.argv[i + 1] : fallback;
};
const seed = Number(arg("seed", "38"));
const count = Number(arg("count", "20000"));
const fixture = arg("fixture", null);
const reportFile = arg("report", null);

function python() {
  for (const [cmd, pre] of [["py", ["-3"]], ["python3", []], ["python", []]]) {
    const r = spawnSync(cmd, [...pre, "-I", "-c", "import sys, tomllib; print(sys.version_info[:2])"], { encoding: "utf8" });
    if (r.status === 0) return [cmd, pre];
  }
  throw new Error("no Python 3.11+ with tomllib found");
}

export function oracle(docs) {
  const [cmd, pre] = python();
  const work = mkdtempSync(join(tmpdir(), "hook-diff-toml-"));
  try {
    const out = [];
    for (let i = 0; i < docs.length; i += 5000) {
      const inFile = join(work, "in.json");
      const outFile = join(work, "out.json");
      writeFileSync(inFile, JSON.stringify(docs.slice(i, i + 5000)));
      const r = spawnSync(cmd, [...pre, "-I", join(import.meta.dirname, "toml_oracle.py"), inFile, outFile], { encoding: "utf8" });
      if (r.status !== 0) throw new Error(`oracle failed: ${r.stderr}`);
      out.push(...JSON.parse(readFileSync(outFile, "utf8")));
    }
    return out;
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
}

const docs = tomlDocuments(seed, count);
const expected = oracle(docs);
const bomIndexes = docs.map((d, i) => (d.charCodeAt(0) === 0xfeff ? i : -1)).filter((i) => i >= 0);
const bomExpected = oracle(bomIndexes.map((i) => docs[i].slice(1)));

const classes = new Map();
const note = (cls, i, extra = {}) => {
  const c = classes.get(cls) ?? { count: 0, examples: [] };
  c.count++;
  if (c.examples.length < 5) c.examples.push({ index: i, doc: docs[i], ...extra });
  classes.set(cls, c);
};
const compare = (doc, py, bom, i, prefix) => {
  const view = tomlView(doc, bom);
  const port = tomlParsed(doc, bom);
  const pyText = py === null ? null : canonical(py);
  const portText = port === null ? null : canonical(hookTagged(port));
  if (portText !== pyText) note(`${prefix}port ${pyText === null ? "accepts what tomllib refuses" : portText === null ? "refuses what tomllib reads" : "reads another tree"}`, i, { tomllib: pyText, port: portText });
  if (view === null) {
    if (py !== null) note(`${prefix}hold: the hook holds a text tomllib reads`, i);
    return py === null ? "R" : digest(pyText);
  }
  const hookText = canonical(hookTagged(view));
  if (py === null) note(`${prefix}DISAGREE: the hook accepts what tomllib refuses`, i, { hook: hookText });
  else if (hookText !== pyText) note(`${prefix}DISAGREE: both accept, the trees differ`, i, { tomllib: pyText, hook: hookText });
  return py === null ? "R" : digest(pyText);
};
const digests = docs.map((d, i) => compare(d, expected[i], false, i, ""));
const bomDigests = {};
bomIndexes.forEach((i, j) => {
  bomDigests[i] = compare(docs[i], bomExpected[j], true, i, "cargo mode: ");
});

const summary = {
  seed,
  count,
  refusedByTomllib: expected.filter((x) => x === null).length,
  readByTomllib: expected.filter((x) => x !== null).length,
  byteOrderMarks: bomIndexes.length,
  classes: Object.fromEntries([...classes].map(([k, v]) => [k, v.count])),
  disagreements: [...classes].filter(([k]) => k.includes("DISAGREE")).reduce((n, [, v]) => n + v.count, 0),
};
console.log(JSON.stringify(summary, null, 2));
if (reportFile) writeFileSync(reportFile, JSON.stringify({ summary, classes: Object.fromEntries(classes) }, null, 2));
if (fixture) {
  const holds = classes.get("hold: the hook holds a text tomllib reads")?.count ?? 0;
  const bomHolds = classes.get("cargo mode: hold: the hook holds a text tomllib reads")?.count ?? 0;
  writeFileSync(fixture, `${JSON.stringify({ about: "Round 38 (B1): tomllib's reading of tomlDocuments(seed, count) from bench/hook-diff/toml-gen.mjs, per document R (refused) or the digest of its canonical tree (toml-compare.mjs); written by bench/hook-diff/toml-diff.mjs.", seed, count, holds, bomHolds, expected: digests.join(" "), bom: bomDigests })}\n`);
}
