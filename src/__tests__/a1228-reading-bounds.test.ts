// SPDX-License-Identifier: Apache-2.0
/**
 * What one reading may cost (fourth review of the readers, 2026-12-28, I4), and the smaller findings of that review.
 *
 * A requirements file of 4 MB in a merge conflict held the server for 5.1 s, 500 workspace members in conflict for 9.3 s.
 * Every reader that parses a file in one go has a bound in bytes for its kind; past it the file is not parsed, and the
 * answer says so. Held by counts, never by a clock: past a bound nothing of the file is in the answer but its problem.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { MOST_BYTES } from "../live/bounded-read.js";
import { bothSides, CONFLICT_READING } from "../live/conflict-sides.js";
import { callMark, LiveIntelligence } from "../live/index.js";
import { requirementIndexOptions } from "../live/lockfile-parsers-pygo.js";
import { looseJson } from "../live/loose-json.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { MEMBER_READING } from "../live/resolution.js";
import { readRuleFile, readTextFile } from "../live/text-file.js";
import { mayHoldOptions } from "../live/unread-file.js";
import { unknownPackageJson } from "../live/unread-package.js";
import { scanCurrentProject } from "../project-scanner.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

let dir: string;
const kept = { most: { ...MOST_BYTES }, conflict: { ...CONFLICT_READING }, members: MEMBER_READING.most };
beforeEach(() => {
  resetPrivateGuard();
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1228-bounds-")));
  fs.mkdirSync(path.join(dir, ".git"));
});
afterEach(() => {
  Object.assign(MOST_BYTES, kept.most);
  Object.assign(CONFLICT_READING, kept.conflict);
  MEMBER_READING.most = kept.members;
  delete process.env.ZQ_OPTION;
  fs.rmSync(dir, { recursive: true, force: true });
  resetPrivateGuard();
});
const at = (rel: string) => path.join(dir, rel);
const put = (rel: string, body: string | Buffer) => {
  fs.mkdirSync(path.dirname(at(rel)), { recursive: true });
  fs.writeFileSync(at(rel), body);
};
const project = () => {
  resetPrivateGuard();
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(dir);
  live.initFromProjectTree(dir, treeResolutionGroups(entries), discovery);
  return live;
};
/** The pins a scan sends. */
const scanned = (live: LiveIntelligence) => (live as unknown as { groupResults: Array<{ audit: Array<{ name: string }> }> }).groupResults.flatMap((r) => r.audit.map((d) => d.name));
const why = (ecosystem: string, name: string) => project().lookupPrivateReason(ecosystem, name);
const conflict = (ours: string, theirs: string) => `<<<<<<< HEAD\n${ours}=======\n${theirs}>>>>>>> feature\n`;
const J = (x: unknown) => `${JSON.stringify(x, null, 2)}\n`;
const GIT = "git+https://git.zq-priv.invalid/l.git";

describe("a file past the bytes read of its kind", () => {
  const KINDS: Array<[string, keyof typeof MOST_BYTES, string, string | null, string, Record<string, string>?]> = [
    ["requirements.txt", "requirements", "PyPI", "idna", "idna==3.0\n"],
    ["uv.lock", "lock", "PyPI", "idna", 'version = 1\n\n[[package]]\nname = "idna"\nversion = "3.0"\nsource = { registry = "https://pypi.org/simple" }\n', { "pyproject.toml": '[project]\nname = "x"\nversion = "0.1.0"\n' }],
    ["Cargo.lock", "lock", "crates.io", "serde", 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n', { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\nserde = "1"\n', "src/lib.rs": "" }],
    ["pyproject.toml", "python", "PyPI", null, '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["idna>=3"]\n'],
    ["s/pyproject.toml", "python", "PyPI", null, '[project]\nname = "x"\nversion = "0.1.0"\ndependencies = ["idna>=3"]\n', { "package.json": '{"name":"r"}' }],
    ["Pipfile", "python", "PyPI", null, '[packages]\nidna = "*"\n'],
    ["package.json", "npm", "npm", null, '{"name":"x","dependencies":{"ms":"^2.0.0"}}\n'],
    ["s/package.json", "npm", "npm", null, '{"name":"x","dependencies":{"ms":"^2.0.0"}}\n', { "Cargo.toml": '[package]\nname = "x"\nversion = "0.1.0"\n', "src/lib.rs": "" }],
    ["go.mod", "go", "Go", "golang.org/x/text", "module example.com/x\n\ngo 1.22\n\nrequire golang.org/x/text v0.3.0\n"],
  ];
  it.each(KINDS)("%s is not parsed, no name is looked up, and the answer says it with both sizes", (file, kind, ecosystem, name, body, beside) => {
    for (const [f, text] of Object.entries(beside ?? {})) put(f, text);
    put(file, body);
    MOST_BYTES[kind] = Buffer.byteLength(body);
    expect(why(ecosystem, "zq-new")).toBeNull();
    if (name) expect(scanned(project())).toContain(name);
    // Another time of writing: a text read before is not read again.
    fs.utimesSync(at(file), 1, 1);
    MOST_BYTES[kind]--;
    const live = project();
    expect(scanned(live)).toEqual([]);
    expect(live.lookupPrivateReason(ecosystem, "zq-new")).not.toBeNull();
    expect([...live.getLockfileProblems(), ...(live.getDiscovery()?.unlockedManifests ?? []).map((m) => ({ file: m.path, error: m.unreadable ?? "" }))].map((p) => `${p.file} ${p.error}`).concat(live.lookupPrivateReason(ecosystem, "zq-new") ?? "").some((said) => said.includes(path.basename(file)) && said.includes("over the") && said.includes("in one file of its kind"))).toBe(true);
    expect(() => readTextFile(at(file))).toThrow("in one file of its kind");
    expect(readRuleFile(at(file))).toMatchObject({ state: "unreadable" });
  });

  it("the bounds stand well above real files, and an npm lockfile, read in steps, keeps the one of 64 MB", () => {
    // The largest of 23 checked-out repositories, in KB: a requirements file 2, a lockfile of the five 1,119, a pyproject.toml 56, a package.json 19, a go.mod 9.
    for (const [kind, largest] of [["requirements", 2], ["lock", 1_119], ["python", 56], ["npm", 19], ["go", 9]] as const) expect(MOST_BYTES[kind], kind).toBeGreaterThanOrEqual(5 * largest * 1024);
    const locks = J({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/ms": { version: "2.1.3" } } });
    for (const k of Object.keys(MOST_BYTES) as Array<keyof typeof MOST_BYTES>) MOST_BYTES[k] = 60;
    put("package.json", '{"name":"x"}');
    put("package-lock.json", locks);
    expect(scanned(project())).toEqual(["ms"]);
  });
});

describe("two files in one merge", () => {
  it("are read each way they may be merged: the member list of one side with the member's name of the other", () => {
    put("package.json", conflict('{"name":"r"}\n', '{"name":"r","workspaces":["p/*"]}\n'));
    put("p/a/package.json", conflict('{"name":"zq-a"}\n', '{"name":"zq-b"}\n'));
    expect([why("npm", "zq-a"), why("npm", "zq-b"), why("npm", "lodash")].map((w) => w !== null)).toEqual([true, true, false]);
    put("package.json", conflict('{"name":"r","workspaces":["p/*"]}\n', '{"name":"r"}\n'));
    expect([why("npm", "zq-a"), why("npm", "zq-b")].map((w) => w !== null)).toEqual([true, true]);
  });
  it("as long as that reads no more than so much again: past it by the sides alone, and what they say together is not known", () => {
    for (const f of ["a", "sub/b"]) put(f, conflict("1\n", "2\n"));
    put("whole", "x".repeat(10_000));
    const read = () => bothSides(() => readTextFile(at("whole")).length + readTextFile(at("a")).trim() + readTextFile(at("sub/b")).trim());
    expect(read()).toMatchObject({ answers: ["1000011", "1000022", "1000012", "1000021"], uncrossed: 0 });
    // Two readings more, each of the whole file and of two that count as 4 KB.
    CONFLICT_READING.crossed = 2 * (10_000 + 2 * 4_096);
    expect(read().uncrossed).toBe(0);
    CONFLICT_READING.crossed--;
    expect(read()).toMatchObject({ answers: ["1000011", "1000022"], unlooked: 0, uncrossed: 2 });
  });
  const PAST: Array<[string, string, string, Record<string, string>]> = [
    ["npm, beside a lockfile", "npm", "lodash", { "package.json": conflict('{"name":"r","workspaces":["p/*"]}\n', '{"name":"r"}\n'), "p/a/package.json": conflict('{"name":"zq-a"}\n', '{"name":"zq-b"}\n'), "package-lock.json": J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" }, "node_modules/ms": { version: "2.1.3" } } }) }],
    ["npm, with no lockfile", "npm", "lodash", { "s/package.json": conflict('{"name":"r","workspaces":["p/*"]}\n', '{"name":"r"}\n'), "s/p/a/package.json": conflict('{"name":"zq-a"}\n', '{"name":"zq-b"}\n') }],
    ["Go", "Go", "golang.org/x/text", { "go.work": conflict("go 1.22\n\nuse ./a\n", "go 1.21\n\nuse ./a\n"), "a/go.mod": conflict("module example.com/zq/a\n\ngo 1.22\n", "module example.com/a\n\ngo 1.22\n") }],
    ["settings", "npm", "lodash", { "package.json": '{"name":"x"}\n', ".npmrc": conflict("fund=false\n", "fund=true\n"), "bunfig.toml": conflict("[install]\nexact = true\n", "[install]\nexact = false\n") }],
  ];
  it.each(PAST)("%s: past it a name that is not installed is not looked up, and is again once the merge is resolved", async (_id, ecosystem, open, files) => {
    for (const [f, body] of Object.entries(files)) put(f, body);
    expect(why(ecosystem, open)).toBeNull();
    CONFLICT_READING.crossed = 1;
    const live = project();
    expect(live.lookupPrivateReason(ecosystem, open)).toContain("for each way those may be merged, so what it takes from where is not known (resolve the conflicts)");
    if (files["package-lock.json"]) expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
    for (const [f, body] of Object.entries(files)) if (body.startsWith("<<<<<<<")) put(f, body.slice(body.indexOf("=======\n") + 8, body.indexOf(">>>>>>>")));
    await live.beginCall(callMark());
    live.refreshIfLockfilesChanged();
    expect(live.lookupPrivateReason(ecosystem, open)).toBeNull();
  });
});

describe("a Cargo.toml of very many dependencies", () => {
  it("is read by looks into sets, not through the list once for each", () => {
    put("Cargo.toml", `[package]\nname = "x"\nversion = "0.1.0"\n[dependencies]\n${Array.from({ length: 400 }, (_, i) => `zq-d${i} = "1"\n`).join("")}zq-d7 = "2"\n[workspace]\n[workspace.dependencies]\n${Array.from({ length: 400 }, (_, i) => `zq-w${i} = "1"\n`).join("")}`);
    const includes = Array.prototype.includes;
    let long = 0;
    Array.prototype.includes = function (this: unknown[], ...args: [unknown, number?]) {
      if (this.length > 100) long++;
      return includes.apply(this, args);
    };
    try {
      const scan = scanCurrentProject(dir);
      expect(new Set(scan.depsByEcosystem.rust?.deps).size).toBe(scan.depsByEcosystem.rust?.deps.length);
      expect(scan.depsByEcosystem.rust?.deps.length).toBeGreaterThanOrEqual(400);
    } finally {
      Array.prototype.includes = includes;
    }
    expect(long).toBeLessThan(20);
  });
});

describe("the members of a workspace", () => {
  const workspace = (body: (i: number) => string) => {
    put("package.json", J({ name: "r", workspaces: ["p/*"] }));
    put("package-lock.json", J({ name: "r", lockfileVersion: 3, packages: { "": { name: "r" }, ...Object.fromEntries([0, 1, 2, 3, 4, 5].map((i) => [`p/a${i}`, { name: `zq-a${i}` }])), "node_modules/ms": { version: "2.1.3" } } }));
    for (let i = 0; i < 6; i++) put(`p/a${i}/package.json`, body(i));
  };
  const member = (i: number, spec = GIT) => J({ name: `zq-a${i}`, dependencies: { [`zq-d${i}`]: spec } });
  it("past the bytes read of them together the rest are not read, and no name that is not installed is looked up", () => {
    workspace((i) => member(i));
    const live = project();
    for (let i = 0; i < 6; i++) expect([live.lookupPrivateReason("npm", `zq-a${i}`), live.lookupPrivateReason("npm", `zq-d${i}`)].every((w) => w?.includes("package.json"))).toBe(true);
    expect(live.lookupPrivateReason("npm", "lodash")).toBeNull();
    MEMBER_READING.most = 3 * Buffer.byteLength(member(0));
    const past = project();
    expect(past.lookupPrivateReason("npm", "lodash")).toContain("belongs to a workspace of 6 members whose package.json files are more than");
    expect(past.lookupPrivateReason("npm", "zq-d2")).toContain("git");
    expect(past.lookupPrivateReason("npm", "zq-d3")).toContain("workspace of 6 members");
    expect(past.lookupPrivateReason("npm", "ms")).toBeNull();
  });
  it("in conflict: past the bytes read by sides their raw text is looked at, and past the bytes of that nothing is", () => {
    const body = (i: number) => `{"name":"zq-a${i}","dependencies":{\n${conflict(`"zq-d${i}":"${GIT}"\n`, `"zq-d${i}":"^1.0.0"\n`)}}}\n`;
    workspace(body);
    const size = body(0).length;
    expect(why("npm", "lodash")).toBeNull();
    // Two by their sides, two by their raw text, two not looked at.
    CONFLICT_READING.all = 2 * size;
    const raw = project();
    for (let i = 0; i < 6; i++) expect(raw.lookupPrivateReason("npm", `zq-d${i}`), `d${i}`).toContain("git");
    // As one with a block left open: what a member's manifest is not known to say, it may say of any name.
    expect(raw.lookupPrivateReason("npm", "lodash")).toContain("could not be read as two whole files");
  });
  it("in conflict, the members past the bytes whose raw text is looked at, by a server that never read them", () => {
    const body = (i: number) => `{"name":"zq-a${i}","dependencies":{\n${conflict(`"zq-d${i}":"${GIT}"\n`, `"zq-d${i}":"^1.0.0"\n`)}}}\n`;
    workspace(body);
    CONFLICT_READING.all = 2 * body(0).length;
    CONFLICT_READING.raw = 2 * body(0).length;
    const live = project();
    expect(live.lookupPrivateReason("npm", "zq-d3")).toContain("git");
    expect(live.lookupPrivateReason("npm", "zq-d4")).toContain("2 files were not looked at");
    expect(live.lookupPrivateReason("npm", "ms")).toBeNull();
    // Each is named as in conflict all the same.
    const named = [...live.getLockfileProblems().filter((p) => p.mergeConflict).map((p) => p.file), ...(live.getDiscovery()?.unlockedManifests ?? []).filter((m) => m.unreadable).map((m) => m.path)];
    expect(new Set(named.map((file) => path.basename(path.dirname(file)))).size).toBe(6);
  });
});

describe("I5: a requirements file that may hold an option this server does not see", () => {
  const OPTION = "zq-lib==1.0.0\n";
  it.each(["utf-7", "utf_7", "unicode_escape", "cp037", "utf-16"])("under the declared coding %s: the index is not known, and the way out is UTF-8", (coding) => {
    for (const head of [`# -*- coding: ${coding} -*-\n`, `# x\n# vim: set fileencoding=${coding} :\n`]) {
      put("requirements.txt", head + OPTION);
      const reason = why("PyPI", "zq-lib");
      expect(reason).toContain(`declares the coding ${coding}, in which this server does not read it`);
      expect(reason).toContain("save requirements.txt in UTF-8");
    }
  });
  it.each(["utf-8", "UTF8", "utf_8", "latin-1", "Latin1", "iso-8859-1", "ISO8859_1", "ascii", "us-ascii"])("under %s it is known", (coding) => {
    put("requirements.txt", `# coding: ${coding}\n${OPTION}`);
    expect(why("PyPI", "zq-lib")).toBeNull();
  });
  it("a declaration on the third line, in no comment, or after another one, is none", () => {
    for (const body of [`# a\n# b\n# coding: utf-7\n${OPTION}`, `zq-lib==1.0.0 # coding: utf-7\n`, `# coding: utf-8\n# coding: utf-7\n${OPTION}`]) {
      put("requirements.txt", body);
      expect(why("PyPI", "zq-lib"), body).toBeNull();
    }
  });
  it("a line that begins with a variable not set here: not known, in an include too; set, or later in the line, it is", () => {
    const VAR = "${ZQ_OPTION}";
    put("requirements.txt", `${OPTION}  ${VAR} https://pypi.zq-priv.invalid/simple\n`);
    expect(why("PyPI", "zq-lib")).toContain(`has a line that begins with ${VAR}, which is not set in the environment this server was started in`);
    process.env.ZQ_OPTION = "--index-url";
    expect(why("PyPI", "zq-lib")).toContain("zq-priv");
    delete process.env.ZQ_OPTION;
    process.env.ZQ_OPTION = "--pre";
    put("requirements.txt", `${OPTION}${VAR}\n`);
    expect(why("PyPI", "zq-lib")).toBeNull();
    delete process.env.ZQ_OPTION;
    put("requirements.txt", `${OPTION}idna==${VAR}\n# ${VAR}\n`);
    expect(why("PyPI", "zq-lib")).toBeNull();
    put("requirements.txt", `-r base.txt\n${OPTION}`);
    put("base.txt", `${VAR}\n`);
    expect(why("PyPI", "zq-lib")).toContain("(in base.txt) has a line that begins with");
    expect(requirementIndexOptions(at("requirements.txt"), dir).unread).toEqual([expect.objectContaining({ from: at("base.txt"), own: true })]);
  });
});

describe("I6: a package.json only Bun reads", () => {
  const deps = (text: string) => (looseJson(text) as { dependencies?: Record<string, string> } | undefined)?.dependencies;
  it("a bare word for a key is passed over, and what follows it is read", () => {
    expect({ ...deps(`{name:"x", "dependencies":{"zq-lib":"${GIT}"}}`) }).toEqual({ "zq-lib": GIT });
    expect({ ...deps(`{dependencies:{zq-lib:"${GIT}",$a_1:'^1',},}`) }).toEqual({ "zq-lib": GIT, $a_1: "^1" });
    for (const text of ["{:1}", "{a b:1}", "{a}"]) expect(looseJson(text), text).toBeUndefined();
  });
  it("of a name written twice in one table the source that is not the registry stands, whichever comes first", () => {
    for (const [a, b, want] of [["^1.0.0", GIT, GIT], [GIT, "^1.0.0", GIT], ["^1.0.0", "file:../x", "file:../x"], ["^1.0.0", "^2.0.0", "^1.0.0"], ["^1.0.0", "npm:@a/b@1", "^1.0.0"], [GIT, "file:../x", GIT]]) expect({ ...deps(`{"dependencies":{"zq-lib":"${a}","zq-lib":"${b}",},}`) }, `${a}, ${b}`).toEqual({ "zq-lib": want });
    put("package.json", `{"name":"x","dependencies":{"zq-lib":"^1.0.0","zq-lib":"${GIT}",},}`);
    expect(why("npm", "zq-lib")).toContain("git");
  });
});

describe("rules the fourth review found no test for", () => {
  it("a private name a conflicted lockfile holds in two versions is withheld at both", () => {
    const entry = (version: string) => `[[package]]\nname = "zq-lib"\nversion = "${version}"\nsource = { registry = "https://pypi.zq-priv.invalid/simple" }\n`;
    put("pyproject.toml", '[project]\nname = "x"\nversion = "0.1.0"\n');
    put("uv.lock", `version = 1\n\n${conflict(entry("1.0.0"), entry("2.0.0"))}`);
    const groups = (project() as unknown as { groupResults: Array<{ privateIndex: Array<{ name: string; version: string | null }> }> }).groupResults;
    expect(groups.flatMap((g) => g.privateIndex).filter((p) => p.name === "zq-lib").map((p) => p.version).sort()).toEqual(["1.0.0", "2.0.0"]);
  });
  it("an option after U+0085, a line end to pip, is seen in a requirements file that was not read", () => {
    const utf32 = (text: string) => Buffer.concat([...`\ufeff${text}`].map((c) => { const b = Buffer.alloc(4); b.writeUInt32LE(c.codePointAt(0)!); return b; }));
    expect(mayHoldOptions(utf32("# x\u0085--index-url https://pypi.zq-priv.invalid/simple\n"))).toBe(true);
    expect(mayHoldOptions(utf32("# x --index-url https://pypi.zq-priv.invalid/simple\n"))).toBe(false);
  });
  it.each(["package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"])("a package.json that is not known withholds every npm name with no lockfile, and not beside a %s", (lockfile) => {
    const LOCKS: Record<string, string> = {
      "yarn.lock": '# yarn lockfile v1\n\n\nms@^2.0.0:\n  version "2.1.3"\n  resolved "https://registry.yarnpkg.com/ms/-/ms-2.1.3.tgz#aaaa"\n',
      "pnpm-lock.yaml": "lockfileVersion: '9.0'\nimporters:\n  .:\n    dependencies:\n      ms:\n        specifier: ^2.0.0\n        version: 2.1.3\npackages:\n  ms@2.1.3:\n    resolution: {integrity: sha512-x}\nsnapshots:\n  ms@2.1.3: {}\n",
      "bun.lock": '{\n  "lockfileVersion": 1,\n  "workspaces": { "": { "name": "x" } },\n  "packages": {\n    "ms": ["ms@2.1.3", "", {}, "sha512-x"],\n  }\n}\n',
    };
    put("package.json", '<<<<<<< HEAD\n{"name":"x","dependencies":{"ms":"^2.0.0"}}\n');
    expect(why("npm", "lodash")).toContain("could not be read as two whole files");
    expect(unknownPackageJson(dir)).toHaveLength(1);
    put(lockfile, LOCKS[lockfile] ?? J({ name: "x", lockfileVersion: 3, packages: { "": { name: "x" }, "node_modules/ms": { version: "2.1.3" } } }));
    expect(why("npm", "lodash")).toBeNull();
    // One that pins nothing yet is there all the same.
    expect(unknownPackageJson(dir)).toEqual([]);
  });
});
