// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27, finding 4: how long an answer is, is not the repository's to say (in 6.7.2 too).
 *
 * Two sizes followed the repository past the bound on rows: the projects that declare one package (200 projects of 40
 * packages: a plan of 4 to 10 MB, 10 to 21 s without an answer to a ping, a scan of 0.8 MB) and the length of a locked
 * version, written whole (three of 4 MB: 24 MB and 15 s). A row and a finding name ten projects and count the rest; a
 * version over 256 characters or a name over 512 is not read, and said to be; and no answer is over 256 KB of text,
 * whatever is in it. Nothing here looks at the clock: answers are measured in bytes and requests are recorded.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { boundAnswer, MAX_ANSWER_BYTES } from "../answer-bound.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { platformFilterReport } from "../live/cargo-platform.js";
import { LiveIntelligence } from "../live/index.js";
import { cutText, MAX_NAME_LENGTH, MAX_VERSION_LENGTH } from "../live/release-length.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { dispatchTool } from "../tool-dispatch.js";
import { stepNumbers } from "../tools/plan-row-limit.js";
import { firstProjects, listedProjects, MAX_PROJECTS_NAMED } from "../tools/project-list.js";
import { advisory, emptyNet, npmDoc, onlineForTests, stubNet, type Net } from "./helpers/a1119-check-net.js";
import Database from "./helpers/sqlite-database.js";

type Json = Record<string, any>;
let dir: string;
let net: Net;
let restore: () => void;
let outer: Record<string, string | undefined>;
let live: LiveIntelligence[];

beforeEach(() => {
  restore = onlineForTests();
  outer = { FOURDA_CARGO_TREE: process.env.FOURDA_CARGO_TREE, FOURDA_MCP_HOME: process.env.FOURDA_MCP_HOME };
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-size-")));
  process.env.FOURDA_CARGO_TREE = "off";
  process.env.FOURDA_MCP_HOME = path.join(dir, "data");
  live = [];
  net = emptyNet();
  stubNet(net);
});
afterEach(() => {
  clearLiveIntelligence();
  vi.unstubAllGlobals();
  for (const [k, v] of Object.entries(outer)) if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  restore();
  fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
});

const project = () => path.join(dir, "repo");
const write = (file: string, text: string) => {
  const at = path.join(project(), file);
  fs.mkdirSync(path.dirname(at), { recursive: true });
  fs.writeFileSync(at, text);
};
/** One tool call as the server answers it, over the project as it is on disk now; the text is what the host gets. */
async function call(tool: string, args: Json = {}): Promise<{ text: string; json: Json; bytes: number }> {
  const li = new LiveIntelligence(new Database(":memory:"));
  live.push(li);
  const { entries, discovery } = scanProjectTree(project());
  li.initFromProjectTree(project(), treeResolutionGroups(entries), discovery);
  setLiveIntelligence(li);
  const answer = (await dispatchTool(tool, null, args)) as { content: Array<{ text: string }>; structuredContent: Json };
  const text = answer.content[0].text;
  expect(answer.structuredContent).toEqual(JSON.parse(text));
  return { text, json: JSON.parse(text) as Json, bytes: Buffer.byteLength(text) };
}

const AT = "2026-01-01T00:00:00Z";
/** A package every release of 1.x of which is vulnerable, fixed in `fix`. */
function vulnerable(name: string, fix = "2.0.0"): void {
  net.npm[name] = npmDoc(name, { "1.0.0": { at: AT }, [fix]: { at: AT } });
  net.osv.push(advisory(`GHSA-zqzq-zqzq-${name.slice(-4)}`, "npm", name, fix, { severity: "HIGH" }));
}
const lockEntry = (name: string, version = "1.0.0") => ({ version, resolved: `https://registry.npmjs.org/${name}/-/${name}-1.0.0.tgz`, integrity: `sha512-${"A".repeat(86)}==` });
/** `count` npm projects that each declare and lock `names` at 1.0.0. */
function projects(count: number, names: string[]): void {
  const dependencies = Object.fromEntries(names.map((n) => [n, "^1.0.0"]));
  for (let i = 0; i < count; i++) {
    const at = `services/svc-${String(i).padStart(3, "0")}`;
    write(`${at}/package.json`, JSON.stringify({ name: `zq-svc-${i}`, version: "1.0.0", dependencies }));
    write(`${at}/package-lock.json`, JSON.stringify({ name: `zq-svc-${i}`, version: "1.0.0", lockfileVersion: 3, packages: { "": { name: `zq-svc-${i}`, version: "1.0.0", dependencies }, ...Object.fromEntries(names.map((n) => [`node_modules/${n}`, lockEntry(n)])) } }));
  }
}
const NAMES = ["zq-size-aaaa", "zq-size-bbbb"];
const dirsIn = (list: Array<{ dir: string }>) => new Set(list.map((c) => c.dir));
const MORE = (n: number) => `and ${n} more project${n === 1 ? "" : "s"}: ask with project_path for one of them`;

describe("a row and a finding name ten of the projects that hold a package", () => {
  it("ten projects: every one is named, nothing is said to be left out, and the row is counted as fixed", async () => {
    projects(MAX_PROJECTS_NAMED, NAMES);
    NAMES.forEach((n) => vulnerable(n));
    const { json, text } = await call("upgrade_planner");
    for (const r of json.recommendations as Json[]) {
      expect(dirsIn(r.commands).size).toBe(10);
      expect(r.in_run_order).toBe(true);
    }
    expect(json.run_order).toHaveLength(20);
    expect((json.run_order as Json[]).every((s) => /crosses a major version/.test(s.review))).toBe(true);
    expect(text).not.toContain("more project");
    expect(text).not.toContain("more than 10 projects");
    const scan = await call("vulnerability_scan");
    expect(scan.json.vulnerable_packages[0].source_dirs).toHaveLength(10);
    expect(scan.text).not.toContain("more project");
  });

  it("thirteen: ten in the plan, the other three counted, and no row is counted as fixed", async () => {
    projects(13, NAMES);
    NAMES.forEach((n) => vulnerable(n));
    const { json, bytes } = await call("upgrade_planner");
    const rows = json.recommendations as Json[];
    expect(rows).toHaveLength(2);
    for (const r of rows) {
      expect(dirsIn(r.commands).size).toBe(10);
      expect(dirsIn(r.upgradeCommands).size).toBe(10);
      expect([...dirsIn(r.commands)].sort()).toEqual(Array.from({ length: 10 }, (_, i) => `services/svc-00${i}`));
      expect((r.reasons as string[]).filter((x) => x.includes(MORE(3)))).toHaveLength(1);
      expect(r.in_run_order).toBe(false);
    }
    expect(json.run_order).toHaveLength(20);
    expect(json.quickWins + json.breakingChanges).toBe(0);
    expect(json.summary).not.toMatch(/partly by hand|upgradable directly/);
    expect(json.summary).toContain("2 rows of a copy more than 10 projects hold: worked out for the first 10 of them");
    expect(json.run_order_note).toContain("2 rows here are not counted as fixed: more projects hold the copy than their steps reach");
    // What to read before one move is said at its first step, and pointed to at the nine others.
    const reviews = (json.run_order as Json[]).filter((s) => s.fixes.includes(`npm:${NAMES[0]}`)).map((s) => s.review as string);
    expect(reviews.filter((x) => x.includes("crosses a major version"))).toHaveLength(1);
    expect(reviews.filter((x) => /^The same move as step \d+: read its review before running this step\.$/.test(x))).toHaveLength(9);
    expect(bytes).toBeLessThan(60_000);
  });

  it("a transitive copy: the refresh runs in ten projects and is not counted as a fix", async () => {
    const refreshes = async (count: number) => {
      fs.rmSync(project(), { recursive: true, force: true });
      const dependencies = { "zq-top": "^1.0.0" };
      for (let i = 0; i < count; i++) {
        const at = `services/svc-${String(i).padStart(3, "0")}`;
        write(`${at}/package.json`, JSON.stringify({ name: `zq-svc-${i}`, version: "1.0.0", dependencies }));
        write(`${at}/package-lock.json`, JSON.stringify({ name: `zq-svc-${i}`, version: "1.0.0", lockfileVersion: 3, packages: { "": { name: `zq-svc-${i}`, version: "1.0.0", dependencies }, "node_modules/zq-top": { ...lockEntry("zq-top"), dependencies: { [NAMES[0]]: "^1.0.0" } }, [`node_modules/${NAMES[0]}`]: lockEntry(NAMES[0]) } }));
      }
      return (await call("upgrade_planner")).json;
    };
    vulnerable(NAMES[0], "1.0.5");
    net.npm["zq-top"] = npmDoc("zq-top", { "1.0.0": { at: AT, dependencies: { [NAMES[0]]: "^1.0.0" } } });
    const ten = await refreshes(10);
    expect(ten.lockfileRefreshes).toBe(1);
    const more = await refreshes(13);
    const row = (more.recommendations as Json[]).find((r) => r.package === NAMES[0])!;
    expect(row.action).toBe("lockfile_refresh");
    expect(row.refreshCommands).toHaveLength(10);
    expect(more.lockfileRefreshes).toBe(0);
  });

  it("a scan: the finding, its recommendation and its fix target name ten, in both forms", async () => {
    projects(13, NAMES);
    NAMES.forEach((n) => vulnerable(n));
    const concise = (await call("vulnerability_scan")).json;
    expect(concise.vulnerable_packages[0].source_dirs).toEqual(Array.from({ length: 10 }, (_, i) => `services/svc-00${i}`));
    expect(concise.vulnerable_packages[0].source_dirs_note).toBe(MORE(3));
    expect(concise.recommendations[0]).toContain(`services/svc-009 (${MORE(3)})`);
    expect(concise.recommendations[0]).not.toContain("svc-010");
    const detailed = (await call("vulnerability_scan", { response_format: "detailed" })).json;
    expect(detailed.vulnerabilities[0].source_dirs).toHaveLength(10);
    expect(detailed.vulnerabilities[0].source_dirs_note).toBe(MORE(3));
    expect(JSON.stringify(detailed.fix_targets)).not.toContain("svc-010");
  });

  it("the members of one workspace: ten commands, and the rest counted as members, not as projects to ask about", async () => {
    vulnerable(NAMES[0]);
    const dependencies = { [NAMES[0]]: "^1.0.0" };
    const members = Array.from({ length: 12 }, (_, i) => `packages/m${String(i).padStart(2, "0")}`);
    write("package.json", JSON.stringify({ name: "zq-root", version: "1.0.0", workspaces: ["packages/*"] }));
    members.forEach((m) => write(`${m}/package.json`, JSON.stringify({ name: `zq-${m.slice(9)}`, version: "1.0.0", dependencies })));
    write("package-lock.json", JSON.stringify({ name: "zq-root", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-root", version: "1.0.0", workspaces: ["packages/*"] }, ...Object.fromEntries(members.map((m) => [`node_modules/zq-${m.slice(9)}`, { resolved: m, link: true }])), ...Object.fromEntries(members.map((m) => [m, { name: `zq-${m.slice(9)}`, version: "1.0.0", dependencies }])), [`node_modules/${NAMES[0]}`]: lockEntry(NAMES[0]) } }));
    const { json, text } = await call("upgrade_planner");
    const [row] = json.recommendations as Json[];
    expect(dirsIn(row.commands).size).toBe(10);
    expect(text).toContain(`and 2 more workspace members declare ${NAMES[0]}: the same step moves it there`);
    expect(text).not.toContain("more projects: ask with project_path");
    expect(row.in_run_order).toBe(false);
  });

  it("node_modules behind the lockfile in thirteen projects: ten rows, the true counts, and the rest said on the last", async () => {
    projects(13, [NAMES[0]]);
    vulnerable(NAMES[0]);
    for (let i = 0; i < 13; i++) write(`services/svc-${String(i).padStart(3, "0")}/node_modules/${NAMES[0]}/package.json`, JSON.stringify({ name: NAMES[0], version: "1.0.1" }));
    net.npm[NAMES[0]] = npmDoc(NAMES[0], { "1.0.0": { at: AT }, "1.0.1": { at: AT }, "2.0.0": { at: AT } });
    const { json } = await call("vulnerability_scan");
    const drift = json.not_listed.install_drift;
    expect(drift.count).toBe(13);
    expect(drift.vulnerable_installed_count).toBe(13);
    expect(drift.vulnerable_installed).toHaveLength(10);
    expect((drift.vulnerable_installed as Json[]).map((r) => r.more_projects)).toEqual([...Array(9).fill(undefined), MORE(3)]);
    const plan = (await call("upgrade_planner")).json;
    expect(dirsIn((plan.recommendations as Json[])[0].commands).size).toBe(10);
  });

  it("the lists by themselves: which ten, and a list that fits stays in its order", () => {
    const dirs = Array.from({ length: 12 }, (_, i) => `/r/p${String(11 - i).padStart(2, "0")}`);
    expect(firstProjects([...dirs, "/r"], "/r")).toEqual({ dirs: ["/r", ...Array.from({ length: 9 }, (_, i) => `/r/p0${i}`)], more: 3 });
    expect(firstProjects(dirs.slice(0, 10), "/r")).toEqual({ dirs: dirs.slice(0, 10), more: 0 });
    expect(listedProjects(["a", "b"])).toBe("a, b");
    expect(listedProjects(Array.from({ length: 11 }, (_, i) => `p${i}`))).toBe(`p0, p1, p2, p3, p4, p5, p6, p7, p8, p9 (${MORE(1)})`);
    expect(stepNumbers([4])).toBe("4");
    expect(stepNumbers(Array.from({ length: 50 }, (_, i) => i + 1))).toMatch(/, 49 and 50$/);
    expect(stepNumbers(Array.from({ length: 51 }, (_, i) => i + 1))).toBe("1, 2, 3, 4, 5, 6, 7, 8, 9, 10 and 41 more");
  });

  it("the Cargo.lock files that were not filtered to this host: ten listed, the rest counted", () => {
    const report = platformFilterReport(Array.from({ length: 12 }, (_, i) => path.join(dir, `c${i}`, "Cargo.lock")), (f) => path.relative(dir, f));
    expect(report?.not_filtered).toHaveLength(10);
    expect(report?.note).toContain("NOT platform-filtered for 12 of 12 Cargo.lock files");
    expect(report?.note).toContain("The first 10 are listed, and 2 more are not");
  });
});

describe("a locked version or a name no registry has is not read", () => {
  const long = (n: number) => `1.0.0-${"a".repeat(n - 6)}`;
  /** Each lockfile format, holding zq-size-aaaa at 1.0.0 and `name` at `version`. */
  const FORMATS: Array<[string, string, (name: string, version: string) => void]> = [
    ["package-lock.json", "npm", (name, version) => {
      const dependencies = { [NAMES[0]]: "^1.0.0", [name]: "^1.0.0" };
      write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies }));
      write("package-lock.json", JSON.stringify({ name: "zq-app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-app", version: "1.0.0", dependencies }, [`node_modules/${NAMES[0]}`]: lockEntry(NAMES[0]), [`node_modules/${name}`]: lockEntry(name, version) } }));
    }],
    ["yarn.lock", "npm", (name, version) => {
      write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies: { [NAMES[0]]: "^1.0.0", [name]: "^1.0.0" } }));
      write("yarn.lock", `# yarn lockfile v1\n\n\n${[[NAMES[0], "1.0.0"], [name, version]].map(([n, v]) => `${n}@^1.0.0:\n  version "${v}"\n  resolved "https://registry.yarnpkg.com/x/-/x-1.0.0.tgz#${"0".repeat(40)}"\n`).join("\n")}`);
    }],
    ["Cargo.lock", "crates.io", (name, version) => {
      write("Cargo.toml", `[package]\nname = "zq-app"\nversion = "0.1.0"\n\n[dependencies]\n${NAMES[0]} = "1"\n${name.replace(/-/g, "_")} = "1"\n`);
      write("Cargo.lock", `version = 3\n\n[[package]]\nname = "zq-app"\nversion = "0.1.0"\ndependencies = ["${NAMES[0]}", "${name}"]\n${[[NAMES[0], "1.0.0"], [name, version]].map(([n, v]) => `\n[[package]]\nname = "${n}"\nversion = "${v}"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n`).join("")}`);
    }],
    ["requirements.txt", "PyPI", (name, version) => write("requirements.txt", `${NAMES[0]}==1.0.0\n${name}==${version}\n`)],
  ];
  const LONG = "zq-long-one";
  const about = (name: string) => net.requests.filter((r) => r.includes(name));

  it.each(FORMATS)("%s: a version of 257 characters is no row, is counted and named cut, and nothing is sent for it", async (file, _eco, lock) => {
    lock(LONG, long(MAX_VERSION_LENGTH + 1));
    const { json, text } = await call("vulnerability_scan");
    expect(json.summary).toMatch(/^NOT CHECKED/);
    expect(json.coverage.complete).toBe(false);
    expect(json.coverage.partial_lockfiles).toHaveLength(1);
    expect(json.coverage.partial_lockfiles[0]).toMatchObject({ path: file, skipped_entries: 1 });
    expect(json.coverage.partial_lockfiles[0].reason).toContain(`1 entry was NOT CHECKED: its version is over 256 characters or its name over 512, which no registry release has, so nothing was looked up for it (${LONG} 1.0.0-${"a".repeat(74)}... (257 characters))`);
    expect(text).not.toContain("a".repeat(75));
    expect(json.total_dependencies_scanned).toBe(1);
    const health = await call("dependency_health", { include_dev: true });
    expect((health.json.dependencies as Json[]).map((d) => d.name)).toEqual([NAMES[0]]);
    await call("upgrade_planner");
    expect(about(LONG)).toEqual([]);
    expect(about(LONG.replace(/-/g, "_"))).toEqual([]);
    expect(about(NAMES[0]).length).toBeGreaterThan(0);
  });

  it.each(FORMATS.filter(([file]) => file !== "requirements.txt"))("%s: a version of 256 characters and a name of 512 are read", async (_file, eco, lock) => {
    lock(LONG, long(MAX_VERSION_LENGTH));
    expect((await call("vulnerability_scan")).json.total_dependencies_scanned).toBe(2);
    const name = `zq-${"n".repeat(MAX_NAME_LENGTH - 3)}`;
    if (eco === "crates.io") return;
    lock(name, "1.0.0");
    expect((await call("vulnerability_scan")).json.total_dependencies_scanned).toBe(2);
  });

  it("a name of 513 characters is not read, and not written whole; one declared with no lockfile is not looked up either", async () => {
    const name = `zq-${"n".repeat(MAX_NAME_LENGTH - 2)}`;
    FORMATS[0][2](name, "1.0.0");
    const { json, text } = await call("vulnerability_scan");
    expect(json.coverage.partial_lockfiles[0].reason).toContain(`zq-${"n".repeat(77)}... (513 characters) 1.0.0`);
    expect(text).not.toContain("n".repeat(100));
    fs.rmSync(path.join(project(), "package-lock.json"));
    await call("dependency_health", { include_dev: true });
    expect(about("nnnn")).toEqual([]);
  });

  it("another copy of the name at a version that can be read is still checked", async () => {
    vulnerable(LONG);
    const dependencies = { [LONG]: "^1.0.0" };
    write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies }));
    write("package-lock.json", JSON.stringify({ name: "zq-app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-app", version: "1.0.0", dependencies }, [`node_modules/${LONG}`]: lockEntry(LONG, long(400)), "node_modules/zq-size-aaaa": { ...lockEntry(NAMES[0]), dependencies }, [`node_modules/zq-size-aaaa/node_modules/${LONG}`]: lockEntry(LONG) } }));
    const { json } = await call("vulnerability_scan");
    expect((json.vulnerable_packages as Json[]).map((r) => `${r.package}@${r.current_version}`)).toEqual([`${LONG}@1.0.0`]);
    expect(json.coverage.partial_lockfiles[0].skipped_entries).toBe(1);
  });

  it("a parent whose version was not read is named without it", async () => {
    vulnerable(NAMES[0]);
    const dependencies = { "zq-parent": "^1.0.0-a" };
    write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies }));
    write("package-lock.json", JSON.stringify({ name: "zq-app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "zq-app", version: "1.0.0", dependencies }, "node_modules/zq-parent": { ...lockEntry("zq-parent", long(400)), dependencies: { [NAMES[0]]: "~1.0.0" } }, [`node_modules/${NAMES[0]}`]: lockEntry(NAMES[0]) } }));
    const { json, text } = await call("upgrade_planner");
    expect((json.recommendations as Json[]).map((r) => r.package)).toEqual([NAMES[0]]);
    expect(text).not.toContain("a".repeat(100));
    expect(about("zq-parent")).toEqual([]);
  });

  it("a declared range is written cut past the same length", async () => {
    const range = Array.from({ length: 60 }, () => "^1.0.0").join(" || ");
    vulnerable(NAMES[0]);
    write("package.json", JSON.stringify({ name: "zq-app", version: "1.0.0", dependencies: { [NAMES[0]]: range } }));
    const { json } = await call("dependency_health", { include_dev: true });
    expect((json.dependencies as Json[])[0].declaredRange).toBe(cutText(range, 256));
    expect(cutText(range, 256)).toBe(`${range.slice(0, 80)}... (${range.length} characters)`);
    expect(cutText("x".repeat(256), 256)).toBe("x".repeat(256));
  });
});

describe("no answer is over 256 KB of text", () => {
  const steps = (n: number, text = 200) => Array.from({ length: n }, (_, i) => ({ n: i + 1, dir: `p${i}`, run: `npm install "zq-${i}@^2.0.0"`, changes: ["x".repeat(text)], fixes: [`npm:zq-${i}`] }));
  const rows = (n: number) => Array.from({ length: n }, (_, i) => ({ package: `zq-${i}`, ecosystem: "npm", reasons: ["y".repeat(300)], commands: [{ dir: `p${i}`, run: `npm install "zq-${i}@^2.0.0"` }], in_run_order: true }));

  it("an answer that fits is the same object and the same text", async () => {
    const answer = { summary: "2 recommendations.", run_order: steps(2), recommendations: rows(2) };
    const got = await boundAnswer("upgrade_planner", answer);
    expect(got.payload).toBe(answer);
    expect(got.text).toBe(JSON.stringify(answer));
    // At the bound itself, to the byte; characters of several bytes are counted as they are sent.
    const exact = { a: "é".repeat((MAX_ANSWER_BYTES - 8) / 2) };
    expect(Buffer.byteLength(JSON.stringify(exact))).toBe(MAX_ANSWER_BYTES);
    expect((await boundAnswer("get_context", exact)).payload).toBe(exact);
    const over = await boundAnswer("get_context", { a: `${exact.a}é` });
    expect(over.payload).toHaveProperty("answer_cut");
    expect(Buffer.byteLength(over.text)).toBeLessThanOrEqual(MAX_ANSWER_BYTES);
  });

  it("a plan: run_order loses its last steps, whole, the rows they serve are not counted, and it says how to get the rest", async () => {
    const plan = { summary: "1,000 recommendations.", partial: false, run_order: steps(1000, 380), recommendations: rows(1000) };
    const { payload, text } = await boundAnswer("upgrade_planner", plan);
    const cut = JSON.parse(text) as Json;
    expect(cut).toEqual(payload);
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(MAX_ANSWER_BYTES);
    expect(Buffer.byteLength(text)).toBeGreaterThan(MAX_ANSWER_BYTES * 0.8);
    expect(Object.keys(cut)[0]).toBe("answer_cut");
    // Neither list is emptied for the other.
    expect(cut.run_order.length).toBeGreaterThan(200);
    expect(cut.recommendations.length).toBeGreaterThan(200);
    expect(cut.run_order).toEqual(plan.run_order.slice(0, cut.run_order.length));
    expect(cut.answer_cut.left_out).toEqual(expect.arrayContaining([`run_order: ${cut.run_order.length} of 1,000 shown`, `recommendations: ${cut.recommendations.length} of 1,000 shown`]));
    expect(cut.answer_cut.how).toContain("`package` plans one package, `project_path` one project");
    expect(cut.summary).toMatch(/^ANSWER CUT at 256 KB, the most one answer holds \(/);
    expect(cut.summary).toMatch(/1,000 recommendations\.$/);
    // Rows whose step is no longer there are among the ones shown: they must not say it is.
    expect(cut.recommendations.length).toBeGreaterThan(cut.run_order.length);
    for (const [i, r] of (cut.recommendations as Json[]).entries()) {
      expect(r.commands).toEqual([{ dir: `p${i}`, run: `npm install "zq-${i}@^2.0.0"` }]);
      expect(r.in_run_order).toBe(i < cut.run_order.length);
    }
    // The caller's own object is not touched.
    expect(plan.run_order).toHaveLength(1000);
    expect(plan.recommendations.every((r) => r.in_run_order)).toBe(true);
  });

  it("an incomplete answer still starts with NOT CHECKED", async () => {
    const { payload } = await boundAnswer("vulnerability_scan", { summary: "NOT CHECKED: 3 dependencies.", vulnerable_packages: rows(2000) });
    expect((payload as Json).summary).toMatch(/^NOT CHECKED: 3 dependencies\. ANSWER CUT at 256 KB/);
  });

  it("dependency_check keeps every item and its verdict: what is long inside them is cut", async () => {
    const results = Array.from({ length: 25 }, (_, i) => ({ package: `zq-${i}`, verdict: i % 2 ? "avoid" : "proceed", reason: "GHSA-zqzq-zqzq-zqzq, ".repeat(2000), advisories: Array.from({ length: 500 }, (_, k) => `GHSA-zqzq-zqzq-${k}`) }));
    const { payload, text } = await boundAnswer("dependency_check", { summary: "25 checked.", results });
    expect(Buffer.byteLength(text)).toBeLessThanOrEqual(MAX_ANSWER_BYTES);
    expect(((payload as Json).results as Json[]).map((r) => [r.package, r.verdict])).toEqual(results.map((r) => [r.package, r.verdict]));
    expect((payload as Json).results[0].reason).toMatch(/\.\.\. \(42,000 characters\)$/);
  });

  it("a command is never shortened, and an answer that cannot be is said not to be given", async () => {
    const { payload, text } = await boundAnswer("upgrade_planner", { run_order: [{ n: 1, dir: ".", run: `uv lock ${"--upgrade-package zq ".repeat(20_000)}` }] });
    expect(Buffer.byteLength(text)).toBeLessThan(2000);
    expect((payload as Json).error).toMatch(/^NOT CHECKED: upgrade_planner's answer is over 256 KB and could not be shortened to fit, so none of it is given/);
  });

  it("the dispatcher bounds what a tool answers: 200 rows asked of a plan of three projects", async () => {
    const names = Array.from({ length: 150 }, (_, i) => `zq-many-${String(i).padStart(4, "0")}`);
    projects(3, names);
    names.forEach((n) => vulnerable(n));
    const { json, bytes } = await call("upgrade_planner", { max_recommendations: 200 });
    expect(bytes).toBeLessThanOrEqual(MAX_ANSWER_BYTES);
    expect(json.answer_cut.left_out.join(" ")).toMatch(/run_order: \d+ of 450 shown/);
    expect(json.summary).toMatch(/ANSWER CUT at 256 KB/);
    const served = new Set((json.run_order as Json[]).flatMap((s) => s.fixes as string[]));
    expect(json.run_order.at(-1).n).toBe(json.run_order.length);
    expect((json.recommendations as Json[]).filter((r) => r.in_run_order && !served.has(`npm:${r.package}`))).toEqual([]);
  }, 60_000);

  it("a scan whose advisories are each 20 KB of links", async () => {
    projects(1, Array.from({ length: 60 }, (_, i) => `zq-wide-${String(i).padStart(4, "0")}`));
    for (let i = 0; i < 60; i++) {
      const name = `zq-wide-${String(i).padStart(4, "0")}`;
      net.osv.push(advisory(`GHSA-zqzq-zqzq-${name.slice(-4)}`, "npm", name, null, { severity: "HIGH", aliases: Array.from({ length: 500 }, (_, k) => `CVE-2026-${i}${String(k).padStart(20, "0")}`) }));
    }
    const { json, bytes } = await call("vulnerability_scan", { response_format: "detailed", limit: 1000 });
    expect(bytes).toBeLessThanOrEqual(MAX_ANSWER_BYTES);
    // A page of the rows that fit, and the way to read on: not a cut answer.
    expect(json.answer_cut).toBeUndefined();
    expect(json.truncated.shown).toBe(json.vulnerabilities.length);
    expect(json.truncated.shown).toBeGreaterThan(5);
    expect(json.truncated.total).toBe(60);
    expect(json.truncated.next_offset).toBe(json.truncated.shown);
    expect(json.truncated.how).toContain("rows that fit in one answer (256 KB)");
    const next = (await call("vulnerability_scan", { response_format: "detailed", limit: 1000, offset: json.truncated.next_offset })).json;
    expect(next.vulnerabilities[0].package).not.toBe(json.vulnerabilities[0].package);
  });
});
