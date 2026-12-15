// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-14, M3. With recorded decisions that reject Go, R, C, D and Qt,
 * check_decision_alignment answered aligned: true, "No existing decisions found" for each of those
 * names (and for golang, k8s, JS), while C++, Vue, AWS and DB2 conflicted as they should: the
 * matcher dropped every token shorter than three characters before it looked at its aliases.
 * what_should_i_know for "Rewrite the billing service in Go" and "Port the dashboard to Vue 3 and
 * deploy on AWS Lambda" returned decision_conflicts: [] and, on a ready scan, safe_to_delegate with
 * "no recorded-decision conflict for this task": it asked the decisions about package names only.
 *
 * Both directions are pinned: the conflicts that must be found, and the sentences that must raise
 * none ("go ahead and refactor", "plan C", "column D").
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { NO_DECISION_CONFLICT } from "../tools/briefing-confirm.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { matchesRecallQuery, recallTerms, termAliases } from "../tools/recall.js";
import { namesInField, namesInProse, taskNamesTechnology, taskText } from "../tools/technology-names.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";
import { brokenTextRules } from "./helpers/a1137-text-rules.js";

/** The decisions of the audit's probe (lead/memory2.mjs), and three more. */
const DECISIONS: Array<[subject: string, decision: string, rejected: string[]]> = [
  ["services language", "Use Rust", ["Go"]],
  ["stats language", "Use Python", ["R"]],
  ["systems language", "Use Zig", ["C", "C++", "D"]],
  ["frontend", "Use Svelte", ["Vue"]],
  ["runtime", "Use Node.js", ["Bun", "Deno"]],
  ["cloud", "Use GCP", ["AWS"]],
  ["ui kit", "Use MUI", ["Qt"]],
  ["db", "Use Postgres", ["SQLite", "DB2"]],
  ["orchestration", "Use Nomad", ["Kubernetes"]],
  ["scripting", "Use TypeScript for scripts", ["JavaScript"]],
  // The verb, in a decision and in a rejected alternative: it names no language.
  ["release process", "Go ahead with weekly releases", ["Go back to monthly releases"]],
];

let db: FourDADatabase;
let scratch: string;
beforeEach(async () => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-decisions-"));
  db = new FourDADatabase(path.join(scratch, "standalone.db"));
  for (const [subject, decision, alternatives_rejected] of DECISIONS) {
    await executeDecisionMemory(db, { action: "record", decision_type: "tech_choice", subject, decision, alternatives_rejected } as never);
  }
});
afterEach(() => {
  db.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as any;
const subjects = (r: any) => r.conflicts.map((c: any) => c.subject).sort();

describe("check_decision_alignment: a short name or an alias reaches the decision that rejects it", () => {
  it.each([
    ["Go", "services language"],
    ["go", "services language"],
    ["GO", "services language"],
    ["golang", "services language"],
    ["Golang", "services language"],
    ["R", "stats language"],
    ["r", "stats language"],
    ["C", "systems language"],
    ["c", "systems language"],
    ["D", "systems language"],
    ["dlang", "systems language"],
    ["Qt", "ui kit"],
    ["qt", "ui kit"],
    ["k8s", "orchestration"],
    ["K8s", "orchestration"],
    ["JS", "scripting"],
    ["js", "scripting"],
  ])("%s: a conflict with '%s' (it was aligned: true, no decision found)", async (technology, subject) => {
    const r = await align(technology);
    expect(r.aligned).toBe(false);
    expect(subjects(r)).toEqual([subject]);
    expect(r.recommendation).toMatch(/^CONFLICT: /);
  });

  it("the names that conflicted before still do, each with its own decision", async () => {
    for (const [technology, subject] of [["C++", "systems language"], ["c++", "systems language"], ["Vue", "frontend"], ["AWS", "cloud"], ["DB2", "db"], ["sqlite3", "db"], ["Kubernetes", "orchestration"], ["javascript", "scripting"]]) {
      expect(subjects(await align(technology)), technology).toEqual([subject]);
    }
  });

  it("C does not conflict through C++, nor C++ through C: one decision, the alternative each names", async () => {
    expect((await align("C")).conflicts[0].reason).toMatch(/^'C' was rejected/);
    expect((await align("C++")).conflicts[0].reason).toMatch(/^'C\+\+' was rejected/);
  });

  it.each([["pg"], ["PG"], ["nodejs"], ["ts"], ["TS"], ["py"]])("%s, a short name or alias of what a decision chose: the decision is found, no conflict (it was 'No existing decisions found')", async (technology) => {
    const r = await align(technology);
    expect(r.aligned).toBe(true);
    expect(r.relevant_decisions.length).toBeGreaterThan(0);
    expect(r.recommendation).not.toMatch(/No existing decisions found/);
  });

  it.each([
    ["Rewrite the billing service in Go", "services language"],
    ["rewrite the billing service in go", "services language"],
    ["use golang for the worker", "services language"],
    ["rewrite the hot loop of the parser in C", "systems language"],
    ["port the stats job to R", "stats language"],
    ["move the UI to Qt", "ui kit"],
  ])("a sentence that names the technology, %j: the conflict is found", async (technology, subject) => {
    expect(subjects(await align(technology))).toContain(subject);
  });

  it("a pattern of two letters is read as a name too, in either case", async () => {
    expect(subjects(await align("the worker", "Go"))).toEqual(["services language"]);
    const lower = await align("the worker", "go");
    expect(subjects(lower)).toEqual(["services language"]);
    expect(lower.conflicts[0].reason).toBe("Pattern 'go' was rejected in favor of 'Use Rust' (rationale: none)");
  });

  it("the terms of three characters or more are as before, and a short name is no such term", () => {
    expect(recallTerms("that js postgres").sort()).toEqual(["javascript", "postgres", "postgresql"]);
    expect(recallTerms("Go")).toEqual(["golang"]);
    expect(recallTerms("go ahead and refactor")).toEqual(["ahead", "and", "refactor"]);
    expect(recallTerms("fix src/index.ts and docs/Node.js notes").sort()).toEqual(["and", "docs", "fix", "index", "node", "nodejs", "notes", "src"]);
  });
});

describe("check_decision_alignment: no conflict from a word or a letter that names no technology", () => {
  it.each([
    ["go ahead and refactor the auth module"],
    ["Go ahead and refactor the auth module"],
    ["go through the logs, then go over the old parser"],
    ["Plan C for the rollout"],
    ["option D"],
    ["rename column D in the report"],
    ["migrate the rows from B to C"],
    ["a piece in C minor"],
    ["Gopher"],
    ["Django"],
    ["Cobol"],
    ["category theory"],
    ["Redis"],
    ["MongoDB"],
    ["Ruby"],
    ["V8"],
    ["CD pipeline"],
    ["R&D budget tooling"],
    ["Objective-C"],
    ["C#"],
    ["D3"],
    ["gRPC"],
    ["to"],
    ["a"],
  ])("%j raises no conflict", async (technology) => {
    const r = await align(technology);
    expect(r.conflicts).toEqual([]);
    expect(r.aligned).toBe(true);
  });

  it("the verb in a rejected alternative ('Go back to monthly releases') is no rejection of Go: one conflict, not two", async () => {
    const r = await align("Go");
    expect(subjects(r)).toEqual(["services language"]);
    expect(r.relevant_decisions.find((d: any) => d.subject === "release process")).toBeUndefined();
  });

  it("a short name is a whole word, never part of one: 'go' is not in Google, MongoDB or category; 'qt' not in a longer word", () => {
    for (const text of ["Google Cloud", "MongoDB", "category", "golf cart", "ergo"]) expect(matchesRecallQuery(text, "go"), text).toBe(false);
    for (const text of ["sqtl", "Qtip"]) expect(matchesRecallQuery(text, "qt"), text).toBe(false);
    expect(matchesRecallQuery("Qt", "qt")).toBe(true);
    expect(matchesRecallQuery("Qt 6 widgets", "QT")).toBe(true);
  });
});

describe("the reading of a short name, in a field of a decision and in prose", () => {
  it("an item of a list is the name; a sentence that starts with the word is not", () => {
    for (const text of ["Go", "go", "GO", "Go, Java", "Go (gin)", "Rust / Go", "Go 1.22", "the Go language", '["Go","Java"]', "Zig or Go"]) expect(namesInField(text, "go"), text).toBe(true);
    for (const text of ["Go back to monthly releases", "Go ahead", "going", "Gopher", "let it go", "ego", "Google"]) expect(namesInField(text, "go"), text).toBe(false);
    for (const text of ["C", "C / C++", "C, C++, D", "R 4.3"]) expect(namesInField(text, text.startsWith("R") ? "r" : "c"), text).toBe(true);
    for (const text of ["C++", "C#", "Objective-C", "plan C is cheaper"]) expect(namesInField(text, "c"), text).toBe(false);
  });

  it.each([
    ["Rewrite the billing service in Go", "go"],
    ["rewrite the billing service in go", "go"],
    ["We write Go here", "go"],
    ["a Go service behind the gateway", "go"],
    ["Go 1.22 is required", "go"],
    ["move the worker to go modules", "go"],
    ["use go for the worker", "go"],
    ["port the scheduler to Go.", "go"],
    ["rewrite the parser in C", "c"],
    ["the C code of the extension", "c"],
    ["a C library we vendor", "c"],
    ["port the stats job to R", "r"],
    ["an R script for the report", "r"],
    ["Use R for the statistics", "r"],
    ["written in D, compiled with LDC", "d"],
    ["Use Express for the HTTP layer", "express"],
    ["build the API with express", "express"],
    ["an Express app", "express"],
  ])("%j names %s", (text, name) => {
    expect(namesInProse(text, name)).toBe(true);
  });

  it.each([
    ["go ahead and refactor the auth module", "go"],
    ["Go ahead and refactor the auth module", "go"],
    ["then go through the logs", "go"],
    ["ready to go.", "go"],
    ["we need to go with the second design", "go"],
    ["port the service so users can go through SSO", "go"],
    ["the release is a No Go", "go"],
    ["Get The Release Ready To Go", "go"],
    ["src/go/main.ts and the go-live checklist", "go"],
    ["Follow plan C from the design doc", "c"],
    ["rename column D in the report", "d"],
    ["option C code path", "c"],
    ["migrate the rows from B to C", "c"],
    ["a piece in C minor", "c"],
    ["open C:\\Users\\dev\\notes.txt", "c"],
    ["the C++ parser and the C# client", "c"],
    ["Objective-C bindings", "c"],
    ["R&D budget", "r"],
    ["R&D budget", "d"],
    ["vitamin D levels", "d"],
    ["express the config as YAML", "express"],
    ["Express the config as YAML", "express"],
    ["we react to the click event", "react"],
    ["Make the test pass", "make"],
  ])("%j does not name %s", (text, name) => {
    expect(namesInProse(text, name)).toBe(false);
  });

  it("a task's prose against a rejected alternative as the decision wrote it", () => {
    const names = (task: string, written: string) => taskNamesTechnology(taskText(task), written, termAliases);
    // Found.
    expect(names("Rewrite the billing service in Go using the gin framework", "Go")).toBe(true);
    expect(names("rewrite the worker in golang", "Go")).toBe(true);
    expect(names("Port the dashboard to Vue 3 and deploy on AWS Lambda", "Vue")).toBe(true);
    expect(names("Port the dashboard to Vue 3 and deploy on AWS Lambda", "AWS")).toBe(true);
    expect(names("deploy the worker on k8s with a Helm chart", "Kubernetes")).toBe(true);
    expect(names("store sessions in postgres", "PostgreSQL")).toBe(true);
    expect(names("add a pg pool to the API", "PostgreSQL")).toBe(true);
    expect(names("move the scripts to nodejs", "Node.js")).toBe(true);
    expect(names("move the scripts to Node.js 22", "Node.js")).toBe(true);
    expect(names("Rewrite the hot loop of the parser in C", "C")).toBe(true);
    expect(names("build the desktop shell with Qt", "Qt")).toBe(true);
    expect(names("add a React Native screen", "React Native")).toBe(true);
    // Not found.
    expect(names("Go ahead and refactor the auth module, then go through the logs", "Go")).toBe(false);
    expect(names("Follow plan C from the design doc and rename column D in the report", "C")).toBe(false);
    expect(names("Follow plan C from the design doc and rename column D in the report", "D")).toBe(false);
    expect(names("express the retry policy as a table", "Express")).toBe(false);
    expect(names("the root node of the tree is never freed", "node")).toBe(false);
    expect(names("google the error and add a category field", "Go")).toBe(false);
    expect(names("refactor the C++ bindings", "C")).toBe(false);
    expect(names("rewrite the service in Go", "Go back to monthly releases")).toBe(false);
    expect(names("write the migration notes", "a much longer alternative that is a sentence about the old design")).toBe(false);
  });
});

describe("what_should_i_know: a technology the task names against a recorded decision is a conflict", () => {
  let h: Harness;
  beforeEach(() => {
    h = createHarness();
    h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
    h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
  });
  afterEach(() => h.dispose());
  const brief = async (task: string, extra: Record<string, unknown> = {}) => (await executeWhatShouldIKnow(db, { task, packages: [], ...extra, project_path: h.dir } as never, await h.live())) as Record<string, any>;

  it("'Rewrite the billing service in Go': the decision that rejects Go is a conflict, human_only (it was safe_to_delegate, 'no recorded-decision conflict')", async () => {
    const r = await brief("Rewrite the billing service in Go");
    expect(r.decision_conflicts.map((c: any) => c.technology)).toEqual(["Go"]);
    expect(r.decision_conflicts[0].reason).toBe("'Go' was rejected in favor of 'Use Rust' (rationale: none)");
    expect(r.delegation_assessment.level).toBe("human_only");
    expect(r.delegation_assessment.reason).not.toContain(NO_DECISION_CONFLICT);
    expect(r.summary).toContain("1 recorded-decision conflict");
    expect(brokenTextRules(r, { packages: [] })).toEqual([]);
  });

  it("'Port the dashboard to Vue 3 and deploy on AWS Lambda': both decisions conflict", async () => {
    const r = await brief("Port the dashboard to Vue 3 and deploy on AWS Lambda");
    expect(r.decision_conflicts.map((c: any) => c.technology).sort()).toEqual(["AWS", "Vue"]);
    expect(r.delegation_assessment.level).toBe("human_only");
  });

  it.each([
    ["Deploy the worker on k8s with a Helm chart", "Kubernetes"],
    ["Rewrite the hot loop of the parser in C", "C"],
    ["port the stats job to R", "R"],
    ["Rebuild the settings window with Qt", "Qt"],
  ])("%j: the conflict names %s", async (task, technology) => {
    const r = await brief(task);
    expect(r.decision_conflicts.map((c: any) => c.technology)).toEqual([technology]);
    expect(r.delegation_assessment.level).toBe("human_only");
  });

  it.each([
    ["Go ahead and refactor the auth module, then go through the logs"],
    ["Follow plan C from the design doc and rename column D in the report"],
    ["Rename the config loader function and update its callers"],
    ["Refactor the category filter of the R&D dashboard"],
  ])("%j: no conflict, and the task is cleared as before", async (task) => {
    const r = await brief(task);
    expect(r.decision_conflicts).toEqual([]);
    expect(r.delegation_assessment.level).toBe("safe_to_delegate");
    expect(r.delegation_assessment.reason).toContain(NO_DECISION_CONFLICT);
    expect(brokenTextRules(r, { packages: [] })).toEqual([]);
  });

  it("a word the caller says is no package or technology of the task (not_packages) is not asked", async () => {
    const r = await brief("Rewrite the billing service in Go", { not_packages: ["Go"] });
    expect(r.decision_conflicts).toEqual([]);
  });
});
