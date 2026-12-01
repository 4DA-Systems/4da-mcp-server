// SPDX-License-Identifier: Apache-2.0
/**
 * Which test files the app-schema contract runs, and the guard that keeps that
 * choice honest.
 *
 * The contract (scripts/app-schema-contract.mjs) re-prepares every SQL
 * statement server code issues during the tests against the desktop app's
 * schema. It used to record them by running the whole suite (15,000+ tests,
 * over 20 minutes on a CI runner), though only some test files reach server
 * SQL at all and far fewer reach a statement no other file does. It now runs
 * the files named in `contract/sql-tests.json`, plus every test file that reads
 * `FOURDA_APP_SCHEMA` (those are the ones whose SQL depends on which schema is
 * passed, so they always run).
 *
 * The recording tags every entry with the test file it came from
 * (src/test-setup.ts), so the full suite's own corpus says what a selection
 * misses:
 *
 *   node scripts/contract-selection.mjs check <corpus-dir>
 *
 *     Fails unless the entries recorded by the selected test files are exactly
 *     the entries the whole run recorded (every kind, statement, probe, call
 *     site and issuing function; a placeholder list after IN or VALUES counts
 *     as one statement whatever its length, see normalizeSql), naming for each missing entry the test files
 *     that do issue it. It also fails on a listed file that does not exist or
 *     recorded nothing. ci.yml's Linux / Node 22 test leg records the full
 *     suite and runs this on every pull request and push, so a new test that
 *     reaches a statement no listed file reaches fails there, not silently in
 *     the contract.
 *
 *   node scripts/contract-selection.mjs write
 *
 *     Runs the whole suite with recording on, and rewrites contract/sql-tests.json
 *     with a small set of files that together record every entry (a greedy
 *     cover weighted by each file's run time). `pnpm run contract:select`.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const slashes = (p) => p.replaceAll("\\", "/");

export const SELECTION_FILE = "contract/sql-tests.json";

/** The recorded entries of a corpus directory (one JSON object per line, one file per worker). */
export function readCorpus(dir) {
  return readdirSync(dir)
    .filter((f) => f.endsWith(".jsonl"))
    .flatMap((f) =>
      readFileSync(join(dir, f), "utf8")
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line)),
    );
}

/** `(?, ?, ?)`: a parenthesised list made only of `?` placeholders. */
const PLACEHOLDERS = String.raw`\(\s*\?(?:\s*,\s*\?)*\s*\)`;
const IN_LIST = new RegExp(String.raw`\bIN\s*${PLACEHOLDERS}`, "gi");
const VALUES_ROWS = new RegExp(String.raw`\bVALUES\s*${PLACEHOLDERS}(?:\s*,\s*${PLACEHOLDERS})*`, "gi");

/**
 * The statement as the selection compares it: a placeholder list after `IN`, and the rows of
 * placeholders after `VALUES`, of any length become one form. Server code builds those lists to
 * the number of values it has, and some tests race a clock, so their length differs from run to
 * run (a 32-key and a 38-key batch read in two runs of the same suite). A list that holds
 * anything but `?` is left as it is. The contract itself still prepares every recorded spelling.
 */
export function normalizeSql(sql) {
  return sql.replace(IN_LIST, "IN (?...)").replace(VALUES_ROWS, "VALUES (?...)");
}

/**
 * An entry without the test file it came from, with its statement normalised (normalizeSql):
 * what the selection must cover. Kind, call site, function, table and column stay as recorded.
 */
export function entryKey(entry) {
  const { test: _test, ...rest } = entry;
  if (typeof rest.sql === "string") rest.sql = normalizeSql(rest.sql);
  return JSON.stringify(Object.fromEntries(Object.keys(rest).sort().map((k) => [k, rest[k]])));
}

/** Test files (repo-relative, forward slashes) whose SQL depends on the schema the contract is given. */
export function schemaDependentTests(repoRoot = root) {
  const dir = join(repoRoot, "src", "__tests__");
  return readdirSync(dir)
    .filter((name) => /\.test\.tsx?$/.test(name) && readFileSync(join(dir, name), "utf8").includes("FOURDA_APP_SCHEMA"))
    .map((name) => `src/__tests__/${name}`)
    .sort();
}

/** The listed test files (contract/sql-tests.json). */
export function listedTests(repoRoot = root) {
  const parsed = JSON.parse(readFileSync(join(repoRoot, SELECTION_FILE), "utf8"));
  if (!Array.isArray(parsed?.tests) || parsed.tests.some((t) => typeof t !== "string")) {
    throw new Error(`${SELECTION_FILE}: expected {"tests": ["src/__tests__/<file>.test.ts", ...]}`);
  }
  return parsed.tests;
}

/** What the contract runs: the listed files and the schema-dependent ones, sorted, no duplicates. */
export function selectedTests(repoRoot = root) {
  return [...new Set([...listedTests(repoRoot), ...schemaDependentTests(repoRoot)])].sort();
}

/** Listed files that are not on disk. */
export function missingTests(tests, repoRoot = root) {
  return tests.filter((t) => !existsSync(join(repoRoot, t)));
}

/**
 * What the selection misses in a corpus recorded by the WHOLE suite.
 * @param {object[]} entries the corpus (each with its `test`)
 * @param {string[]} selected test files the contract runs
 * @returns One line per problem; empty when the selection records the same set as the whole run.
 */
export function selectionFindings(entries, selected) {
  const findings = [];
  const chosen = new Set(selected);
  const covered = new Set();
  const issuers = new Map();
  const recording = new Set();
  for (const e of entries) {
    const key = entryKey(e);
    if (!e.test || e.test === "?") {
      findings.push(`an entry was recorded outside any test file, so no selection can be shown to cover it: ${key}`);
      continue;
    }
    recording.add(e.test);
    if (chosen.has(e.test)) covered.add(key);
    else issuers.set(key, [...(issuers.get(key) ?? []), e.test]);
  }
  const missing = [...issuers].filter(([key]) => !covered.has(key));
  for (const [key, tests] of missing) {
    const e = JSON.parse(key);
    const what = e.kind === "hasColumn" ? `hasColumn("${e.table}", "${e.column}")` : `${e.kind} ${String(e.sql).replace(/\s+/g, " ").trim().slice(0, 160)}`;
    findings.push(`${e.file}:${e.line} (${e.fn}) ${what}\n      recorded only by test files outside ${SELECTION_FILE}: ${[...new Set(tests)].sort().join(", ")}`);
  }
  for (const t of selected) {
    if (!recording.has(t)) findings.push(`${t} is selected but recorded no SQL in this run: remove it from ${SELECTION_FILE}`);
  }
  return findings;
}

/**
 * A small set of test files that together record every entry: the files in `must`, then greedily
 * the file adding the most uncovered entries per second of run time.
 * @param {object[]} entries the whole suite's corpus
 * @param {Map<string, number>} seconds each test file's run time
 * @param {string[]} must files always selected
 */
export function chooseSelection(entries, seconds, must) {
  const byTest = new Map();
  for (const e of entries) {
    if (!byTest.has(e.test)) byTest.set(e.test, new Set());
    byTest.get(e.test).add(entryKey(e));
  }
  const uncovered = new Set(entries.map(entryKey));
  const chosen = [];
  const take = (t) => {
    chosen.push(t);
    for (const k of byTest.get(t) ?? []) uncovered.delete(k);
  };
  for (const t of must) take(t);
  while (uncovered.size) {
    let best = null;
    let bestScore = -1;
    for (const [t, keys] of [...byTest].sort(([a], [b]) => a.localeCompare(b))) {
      if (chosen.includes(t)) continue;
      let gain = 0;
      for (const k of keys) if (uncovered.has(k)) gain++;
      const score = gain / Math.max(0.25, seconds.get(t) ?? 1);
      if (gain > 0 && score > bestScore) [best, bestScore] = [t, score];
    }
    take(best);
  }
  // Greedy picks can be made redundant by later ones: drop those, slowest first.
  for (const t of [...chosen].sort((a, b) => (seconds.get(b) ?? 1) - (seconds.get(a) ?? 1))) {
    if (must.includes(t)) continue;
    const others = new Set(chosen.filter((o) => o !== t).flatMap((o) => [...(byTest.get(o) ?? [])]));
    if ([...(byTest.get(t) ?? [])].every((k) => others.has(k))) chosen.splice(chosen.indexOf(t), 1);
  }
  return chosen.sort();
}

function write() {
  const corpus = mkdtempSync(join(tmpdir(), "4da-sql-corpus-"));
  const report = join(corpus, "report.json");
  const vitest = join(root, "node_modules", "vitest", "vitest.mjs");
  console.log("Recording the whole suite's SQL (vitest run) to choose the contract's test files ...");
  const run = spawnSync(process.execPath, [vitest, "run", "--reporter=dot", "--reporter=json", `--outputFile.json=${report}`], {
    cwd: root,
    stdio: "inherit",
    env: { ...process.env, FOURDA_SQL_CORPUS: corpus, FOURDA_APP_SCHEMA: join(root, "contract", "app-schema.sql") },
  });
  if (run.status !== 0) {
    console.error("\ncontract selection: the test suite failed (see above); nothing written.");
    process.exit(run.status ?? 1);
  }
  const seconds = new Map(
    JSON.parse(readFileSync(report, "utf8")).testResults.map((r) => [
      slashes(r.name).replace(/^.*?\/src\/__tests__\//, "src/__tests__/"),
      (r.endTime - r.startTime) / 1000,
    ]),
  );
  const entries = readCorpus(corpus);
  rmSync(corpus, { recursive: true, force: true });
  const must = schemaDependentTests();
  const chosen = chooseSelection(entries, seconds, must);
  const listed = chosen.filter((t) => !must.includes(t));
  writeFileSync(
    join(root, SELECTION_FILE),
    `${JSON.stringify(
      {
        $comment:
          "Test files the app-schema contract runs (with every test file that reads FOURDA_APP_SCHEMA). Generated by `pnpm run contract:select`; ci.yml checks on every run that they record every statement the whole suite records. See scripts/contract-selection.mjs.",
        tests: listed,
      },
      null,
      2,
    )}\n`,
  );
  const total = [...seconds.values()].reduce((a, b) => a + b, 0);
  const picked = chosen.reduce((a, t) => a + (seconds.get(t) ?? 0), 0);
  console.log(
    `\n${SELECTION_FILE}: ${listed.length} files (+${must.length} schema-dependent) record all ${new Set(entries.map(entryKey)).size} entries; ` +
      `${picked.toFixed(0)} of ${total.toFixed(0)} test-file seconds.`,
  );
}

function check(corpusDir) {
  if (!corpusDir || !existsSync(corpusDir)) {
    console.error("usage: node scripts/contract-selection.mjs check <corpus-dir recorded by the whole suite>");
    process.exit(2);
  }
  const entries = readCorpus(corpusDir);
  if (entries.length === 0) {
    console.error(`contract selection: ${corpusDir} holds no recorded entries. Was the suite run with FOURDA_SQL_CORPUS set?`);
    process.exit(1);
  }
  const selected = selectedTests();
  const findings = [...missingTests(selected).map((t) => `${t} is listed in ${SELECTION_FILE} but does not exist`), ...selectionFindings(entries, selected)];
  const unique = new Set(entries.map(entryKey)).size;
  if (findings.length) {
    console.error(`contract selection: ${findings.length} problem(s) with ${SELECTION_FILE}:`);
    for (const f of findings) console.error(`  ${f}`);
    console.error(
      "\nThe contract runs only the selected test files, so it would not check the entries above. Add a test file that records them to " +
        `${SELECTION_FILE}, or regenerate the list with \`pnpm run contract:select\`.`,
    );
    process.exit(1);
  }
  console.log(`contract selection: the ${selected.length} selected test files record all ${unique} entries the whole suite recorded.`);
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const [command, arg] = process.argv.slice(2);
  if (command === "check") check(arg);
  else if (command === "write") write();
  else {
    console.error("usage: node scripts/contract-selection.mjs check <corpus-dir> | write");
    process.exit(2);
  }
}
