// SPDX-License-Identifier: Apache-2.0
/**
 * Review 2026-12-15, R10: precision of the match between what is asked and what a decision rejected.
 *
 * - "Add dart-sass to the build" reported the decision that rejected Dart twice (once for the
 *   package name, once for the word in the task), and it is no Dart at all: a part of another name
 *   ("dart-sass", "react-router", "node-fetch", "@types/node") is not the name.
 * - "net" conflicted with a rejected ".NET": the name is written with its dot.
 * - The patterns "express the schema as SDL" and "make the queries faster" conflicted with rejected
 *   Express and Make: a verb of a sentence.
 * - "Go is what we should use for the new billing service" named no language: the capital starts
 *   the sentence. "Go ahead" and "Go to the settings" still name none.
 *
 * The matches that were right stay: the name itself, its other spellings, "React Native", "Vue.js",
 * "Express server", a pattern that is the name or uses it as one.
 */

import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { FourDADatabase } from "../db.js";
import { rejectsAsked } from "../tools/decision-name-match.js";
import { executeCheckDecisionAlignment } from "../tools/decision-enforcement.js";
import { executeDecisionMemory } from "../tools/decision-memory.js";
import { dotNameIn, namesInProse, standsAlone } from "../tools/technology-names.js";
import { executeWhatShouldIKnow } from "../tools/what-should-i-know.js";
import { createHarness, type Harness } from "./helpers/a1119-planner-harness.js";

const DECISIONS: Array<[subject: string, decision: string, rejected: string[]]> = [
  ["Backend language", "Use Rust for services", ["Go"]],
  ["Frontend framework", "Use Svelte for the UI", ["React", "Vue"]],
  ["Runtime", "Use Deno as the runtime", ["Node"]],
  ["Build tool", "Use just for builds", ["Make"]],
  ["Mobile", "Use Kotlin", ["Dart"]],
  ["Platform", "Use the JVM", [".NET"]],
  ["Web server", "Use Fastify for HTTP", ["Express"]],
  ["Queue", "Use NATS", ["Kafka"]],
];

let db: FourDADatabase;
let scratch: string;
let h: Harness;
beforeEach(async () => {
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "a1214-whole-names-"));
  db = new FourDADatabase(path.join(scratch, "standalone.db"));
  for (const [subject, decision, alternatives_rejected] of DECISIONS) {
    await executeDecisionMemory(db, { action: "record", decision_type: "tech_choice", subject, decision, alternatives_rejected } as never);
  }
  h = createHarness();
  h.NPM = { ms: { latest: "2.1.3", versions: { "2.1.3": {} } } };
  h.write(".git/HEAD", "ref: refs/heads/main\n");
  h.npmProject({ ms: "2.1.3" }, {}, { ms: { version: "2.1.3" } });
});
afterEach(() => {
  h.dispose();
  db.close();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

// Tool answers are read as plain JSON.
const align = async (technology: string, pattern?: string) => (await executeCheckDecisionAlignment(db, { technology, ...(pattern ? { pattern } : {}) }, { lexicalOnly: true })) as any;
const subjects = (r: any) => r.conflicts.map((c: any) => c.subject).sort();
const brief = async (task: string) => (await executeWhatShouldIKnow(db, { task, packages: [], project_path: h.dir } as never, await h.live())) as any;
const named = (r: any) => r.decision_conflicts.map((c: any) => `${c.technology.toLowerCase()}#${c.decision_id}`);

describe("check_decision_alignment: a part of another name is not the name", () => {
  it.each([["react-router"], ["vue-router"], ["dart-sass"], ["node-fetch"], ["@types/node"], ["kafka-streams"], ["react_router"]])("%s conflicts with no decision (it conflicted with the one that rejected the name inside it)", async (technology) => {
    const r = await align(technology);
    expect(r.conflicts).toEqual([]);
    expect(r.aligned).toBe(true);
  });

  it.each([
    ["React", "Frontend framework"],
    ["react", "Frontend framework"],
    ["reactjs", "Frontend framework"],
    ["React Native", "Frontend framework"],
    ["React 19", "Frontend framework"],
    ["Vue.js", "Frontend framework"],
    ["Dart", "Mobile"],
    ["Node", "Runtime"],
    ["Node.js", "Runtime"],
    ["nodejs", "Runtime"],
    ["Kafka", "Queue"],
    ["Kafka Streams", "Queue"],
    ["Express", "Web server"],
    ["express", "Web server"],
    ["Express server", "Web server"],
    ["a React-based dashboard", "Frontend framework"],
  ])("%s still conflicts with '%s'", async (technology, subject) => {
    expect(subjects(await align(technology))).toEqual([subject]);
  });

  it("a name written with its dot: 'net' and 'System.Net' are not .NET; '.NET', '.net 8' and '.NET Core' are", async () => {
    expect((await align("net")).conflicts).toEqual([]);
    expect((await align("System.Net")).conflicts).toEqual([]);
    expect((await align("net/http")).conflicts).toEqual([]);
    for (const technology of [".NET", ".net 8", ".NET Core"]) expect(subjects(await align(technology)), technology).toEqual(["Platform"]);
  });
});

describe("check_decision_alignment: a pattern's verb is not a technology", () => {
  it.each([
    ["graphql", "express the schema as SDL"],
    ["sqlite", "make the queries faster"],
    ["zod", "make every handler express its errors as values"],
  ])("%s with the pattern '%s': no conflict (the verb conflicted with Express or Make)", async (technology, pattern) => {
    const r = await align(technology, pattern);
    expect(r.conflicts).toEqual([]);
    expect(r.aligned).toBe(true);
  });

  it.each([
    ["Express", "Web server"],
    ["express", "Web server"],
    ["express middleware", "Web server"],
    ["use Express for the HTTP layer", "Web server"],
    ["serve the API with an Express server behind nginx", "Web server"],
    ["Make", "Build tool"],
    ["make", "Build tool"],
    ["drive the whole build with a Make based pipeline", "Build tool"],
  ])("the pattern '%s' still conflicts with '%s'", async (pattern, subject) => {
    expect(subjects(await align("zod", pattern))).toEqual([subject]);
  });
});

describe("what_should_i_know: the task's words", () => {
  it("'Add dart-sass to the build': no decision conflict (the decision that rejected Dart was reported twice)", async () => {
    const r = await brief("Add dart-sass to the build");
    expect(r.decision_conflicts).toEqual([]);
    expect(r.delegation_assessment.level).not.toBe("human_only");
  });

  it.each([["Add react-router to the dashboard"], ["Add node-fetch to the importer"], ["Move the stream processing to kafka-streams"], ["Fix the net retry logic"], ["Cast a wider net in the search query"]])("'%s': no decision conflict", async (task) => {
    expect((await brief(task)).decision_conflicts).toEqual([]);
  });

  it.each([
    ["Rewrite the dashboard in React", ["react#2"]],
    ["Add vue to the dashboard", ["vue#2"]],
    ["Move the queue to Kafka", ["kafka#8"]],
    ["Run the script with node", ["node#3"]],
    ["Build a React-based dashboard", ["react#2"]],
    ["Target .NET 8 for the worker", [".net#6"]],
    ["Port the worker to dotnet", [".net#6"]],
  ])("'%s' names what a decision rejected", async (task, conflicts) => {
    const r = await brief(task);
    expect(named(r)).toEqual(conflicts);
    expect(r.delegation_assessment.level).toBe("human_only");
  });

  it("one decision is reported once for one rejected alternative, whichever spelling the task used", async () => {
    for (const task of ["Add vuejs to the dashboard", "Add reactjs to the dashboard", "Add vue.js to the dashboard"]) {
      const r = await brief(task);
      expect(r.decision_conflicts, task).toHaveLength(1);
      expect(r.decision_conflicts[0].decision_id, task).toBe(2);
    }
  });

  it.each([["Go is what we should use for the new billing service"], ["We compared both runtimes. Go is faster to build and deploy"], ["Go would fit the ingest worker better"]])("'%s': the sentence's subject names Go (it named nothing)", async (task) => {
    const r = await brief(task);
    expect(named(r)).toEqual(["go#1"]);
    expect(r.delegation_assessment.level).toBe("human_only");
  });

  it.each([["Go ahead and refactor the billing module"], ["Go to the settings page and add a toggle"], ["Go through the logs and fix the flaky test"], ["Go live on Friday with the new billing module"], ["Go back to the previous retry policy"]])("'%s' names no language", async (task) => {
    expect((await brief(task)).decision_conflicts).toEqual([]);
  });
});

describe("the rules themselves", () => {
  it("standsAlone: a word of its own, not a part of another name", () => {
    for (const text of ["Rewrite it in Dart", "dart", "Dart 3.2", "Dart/Flutter", "a Dart-based tool", "Vue.js", "(react)", "React, Vue"]) expect(standsAlone(text, text.toLowerCase().match(/dart|vue|react/)![0]), text).toBe(true);
    for (const [text, form] of [["dart-sass", "dart"], ["sass-dart", "dart"], ["react-router", "react"], ["react_router", "react"], ["@types/node", "node"], ["@scope/pkg-node", "node"], ["System.Net", "net"], ["preact", "react"], ["nodemon", "node"]]) expect(standsAlone(text, form), text).toBe(false);
  });

  it("dotNameIn: the dot, or 'dotnet'", () => {
    for (const text of ["Target .NET 8", ".net", "use dotnet here", "dot net", "ASP.NET is not it but .NET is"]) expect(dotNameIn(text, "net"), text).toBe(true);
    for (const text of ["the net effect", "net/http", "System.Net", "ASP.NET", "internet"]) expect(dotNameIn(text, "net"), text).toBe(false);
  });

  it("namesInProse: Go as the subject of a sentence, never the imperative", () => {
    for (const text of ["Go is what we should use", "Not sure yet. Go has the better tooling", "Go isn't an option"]) expect(namesInProse(text, "go"), text).toBe(true);
    for (const text of ["Go ahead", "Go to the settings", "Go and fix it", "Go live", "Go-live is on Friday", "go is a verb here"]) expect(namesInProse(text, "go"), text).toBe(false);
    expect(namesInProse("a Go-based worker", "go")).toBe(true);
  });

  it("rejectsAsked leaves every other match as it was", () => {
    // More than one word, a short name, a shared longer word: not this rule's business.
    expect(rejectsAsked("React Native", "react-native-web")).toBe(true);
    expect(rejectsAsked("Go", "golang")).toBe(true);
    expect(rejectsAsked("PostgreSQL", "postgres")).toBe(true);
    expect(rejectsAsked("Kubernetes", "kube")).toBe(true);
    expect(rejectsAsked("microservices", "a microservices split of the monolith")).toBe(true);
    expect(rejectsAsked("React", "react-router and plain React")).toBe(true);
    // The name is only a part of another name here, but another word of the text still reaches the
    // decision as it did before the rule ("sql" inside "PostgreSQL"): the match is kept.
    expect(rejectsAsked("PostgreSQL", "postgresql-client with plain sql")).toBe(true);
    expect(rejectsAsked("PostgreSQL", "postgresql-client")).toBe(false);
    expect(rejectsAsked("React", "react-router")).toBe(false);
    expect(rejectsAsked("React", "tailwind")).toBe(false);
  });
});
