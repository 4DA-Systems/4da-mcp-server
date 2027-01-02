// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20: a requirements include whose options were not read.
 *
 * pip applies an `--index-url` / `--extra-index-url` / `--find-links` found in ANY file a requirements
 * file includes, `-r` or `-c`, to the whole install (pip 25.0.1 and main, req_file.py: every option
 * line of a nested file, constraints files too, goes to handle_option_line, which sets the finder's
 * index_urls). The server collected those options through the includes it read and skipped the
 * others in silence: an include outside the project (never read, by design), `-r ${ZQ_REQS}/base.txt`
 * (pip expands `${NAME}`; the server read the path literally and found nothing), a missing file and
 * `-r https://...`. A private index declared in such an include was never seen, and the offline
 * reproduction sent zqxpy-core and zqxpy-new to api.osv.dev, pypi.org and hn.algolia.com in 18
 * attempted requests per shape (vulnerability_scan 3, dependency_check 6, dependency_health 3,
 * upgrade_planner 4, upgrade_impact 1, ecosystem_pulse 1), against 0 with the index in an include
 * inside the project.
 *
 * Now an include is read for its index options anywhere inside the folder this server reads (the
 * project it was started in, or a scan's project_path), also outside the requirements file's own
 * folder: `docs/requirements.txt` saying `-r ../requirements.txt` is public and checked when the root
 * file sets no index, as up to 6.7.2, and private when it does. Its pins are read as before (inside
 * the file's own folder only). An include whose options were not read (outside the folder this
 * server reads, a URL, a `${NAME}` not set here, missing, unreadable, past 16 deep) means the index
 * of that file is not known: its names (and those of every file that includes it) are private
 * through the mechanism an unreadable `--index-url ${ZQ_INDEX}` already used (VersionSource.registryWide
 * and the file's privateIndex entries), with a reason that names the file, the include, why it was
 * not read and what has it read, and no answer names a mirror to declare or a private registry to
 * ask for an index nobody read. `${NAME}` in an include is expanded from this server's environment
 * as pip expands it. Every include file read (or looked for) for its options is watched: an edit
 * that adds an index to one makes the next call withhold the names.
 *
 * Every request goes to a stubbed fetch: nothing leaves the process. Private names carry `zq`.
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { dispatchTool } from "../tool-dispatch.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { confinedInclude, expandPipVariables, INCLUDE_CLOCK, requirementIncludes, requirementIndexOptions, resolvePython } from "../live/lockfile-parsers-pygo.js";
import { EnvExpanded } from "../live/env-text.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const INDEX = "--index-url https://pypi.zqcorp.dev/simple\n";
const PIN = "zqxpy-core==1.0.0\n";

let scratch: string;
let home: string;
let project: string;
let sent: string[];
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const writeFiles = (root: string, files: Record<string, string>) => {
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
};
const leaks = (re: RegExp) => sent.filter((s) => re.test(s));

/**
 * A standalone database with its schema, made once: each call opens a fresh copy of it. Each call built its own schema
 * before, six per callAll, and a test making several hit the 20 s timeout under a batch's load (privacy round 9).
 */
let templateDb: string;
beforeAll(() => {
  setEnv("FOURDA_OFFLINE", undefined);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1220-reqinc-db-"));
  templateDb = path.join(dir, "template.db");
  new FourDADatabase(templateDb).close();
});
afterAll(() => {
  try {
    fs.rmSync(path.dirname(templateDb), { recursive: true, force: true });
  } catch {
    // left for the sweep
  }
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
beforeEach(() => {
  // Time held still (far from the real clock): no case here may meet the includes' time bound, whatever the load (review 11).
  vi.spyOn(INCLUDE_CLOCK, "now").mockReturnValue(1e12);
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1220-reqinc-")));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  sent = [];
  setEnv("FOURDA_OFFLINE", undefined);
  setEnv("FOURDA_MCP_HOME", path.join(home, "4da-mcp"));
  setEnv("HOME", home);
  setEnv("USERPROFILE", home);
  setEnv("APPDATA", path.join(home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(home, "AppData", "Local"));
  setEnv("XDG_CONFIG_HOME", undefined);
  setEnv("XDG_CONFIG_DIRS", path.join(home, "xdg-none"));
  setEnv("ProgramData", path.join(home, "ProgramData"));
  setEnv("VIRTUAL_ENV", undefined);
  for (const key of ["PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_CONFIG_FILE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"]) setEnv(key, undefined);
  setEnv("UV_NO_CONFIG", "1");
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("ZQ_REQS", undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      let readable = url;
      for (let i = 0; i < 4; i++) {
        try {
          const next = decodeURIComponent(readable);
          if (next === readable) break;
          readable = next;
        } catch {
          break;
        }
      }
      sent.push(`${readable} ${body}`);
      const u = new URL(url);
      if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") {
        const { queries } = JSON.parse(body) as { queries: unknown[] };
        return json({ results: queries.map(() => ({ vulns: [] })) });
      }
      if (u.hostname === "api.osv.dev") return json({ vulns: [] });
      if (u.hostname === "hn.algolia.com") return json({ hits: [] });
      return json({ error: "Not found" }, 404);
    }),
  );
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
  clearLiveIntelligence();
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
  setEnv("FOURDA_OFFLINE", undefined);
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

/**
 * The project's live layer, made the server's; `outside` is written beside the project, in its parent
 * folder. `at`: the folder the server is started in (the project by default).
 */
function liveFor(files: Record<string, string>, outside: Record<string, string> = {}, at: string = project): LiveIntelligence {
  writeFiles(project, files);
  writeFiles(scratch, outside);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(at);
  live.initFromProjectTree(at, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}

/** One tool's answer: the raw result as sent, and its text read as JSON when it is JSON. */
async function call(tool: string, args: Record<string, unknown>): Promise<{ raw: string; body: Record<string, any> }> {
  const file = path.join(scratch, `standalone-${Math.random().toString(36).slice(2)}.db`);
  fs.copyFileSync(templateDb, file);
  const db = new FourDADatabase(file);
  try {
    const result = (await dispatchTool(tool, db, args).catch((error: unknown) => ({ content: [{ type: "text", text: String(error) }] }))) as { content: Array<{ text: string }> };
    let body: Record<string, any> = {};
    try {
      body = JSON.parse(result.content[0].text) as Record<string, any>;
    } catch {
      body = { text: result.content[0].text };
    }
    return { raw: JSON.stringify(result), body };
  } finally {
    db.close();
  }
}

/** The four tools the audit names, then upgrade_impact and ecosystem_pulse, each made to do its work. */
const TOOLS: Array<[string, Record<string, unknown>]> = [
  ["vulnerability_scan", { include_dev: true }],
  ["dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }, { ecosystem: "PyPI", package: "zqxpy-core", to: "1.0.0" }] }],
  ["dependency_health", {}],
  ["upgrade_planner", {}],
  ["upgrade_impact", { package: "zqxpy-core", ecosystem: "PyPI" }],
  ["ecosystem_pulse", {}],
];

async function callAll(): Promise<Record<string, { raw: string; body: Record<string, any> }>> {
  const answers: Record<string, { raw: string; body: Record<string, any> }> = {};
  for (const [tool, args] of TOOLS) answers[tool] = await call(tool, args);
  return answers;
}

/** A chain requirements.txt -> r1.txt -> ... -> r17.txt; r17.txt sets the private index. */
/** A chain of includes past the 512 files one read follows (review 9, F5: until then the bound was 16 deep). */
function chain(): Record<string, string> {
  const files: Record<string, string> = { "requirements.txt": `-r r1.txt\n${PIN}`, "r512.txt": INDEX };
  for (let i = 1; i <= 511; i++) files[`r${i}.txt`] = `-r r${i + 1}.txt\n`;
  return files;
}

/** The outside wording, which names the folder this server reads: checked against `project` in the test. */
const OUTSIDE = /it points outside the folder this server reads \(([^)]+)\), and files outside it are never read/;
/** The way out an include outside that folder names. */
const WAY_OUT = (file: string) => new RegExp(`start this server in a folder that holds both files, move that file into it, or write what it sets in ${file.replace(/\./g, "\\.")} itself in place of that line$`);

interface Shape {
  name: string;
  files: Record<string, string>;
  outside?: Record<string, string>;
  env?: () => Record<string, string>;
  /** The include as the reason names it, and where. */
  include: RegExp;
  why: RegExp;
  remedy: RegExp;
  /** The coverage problem that names the include, the include as written (none for a chain: its pins are all read). */
  coverage?: RegExp;
}

const UNREAD: Shape[] = [
  {
    name: "-r ../base.txt (outside the folder this server reads)",
    files: { "requirements.txt": `-r ../base.txt\n${PIN}` },
    outside: { "base.txt": INDEX },
    include: /includes `-r \.\.\/base\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: WAY_OUT("requirements.txt"),
    coverage: /^`-r \.\.\/base\.txt` in requirements\.txt points outside the project directory, and includes outside it are never read, so the pins in it were not checked$/,
  },
  {
    name: "-c ../constraints.txt (pip reads a constraints file's options too)",
    files: { "requirements.txt": `-c ../constraints.txt\n${PIN}` },
    outside: { "constraints.txt": INDEX },
    include: /includes `-c \.\.\/constraints\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: WAY_OUT("requirements.txt"),
    coverage: /^`-c \.\.\/constraints\.txt` in requirements\.txt points outside the project directory, .*so the constraints in it were not checked$/,
  },
  {
    name: "-r ${ZQ_REQS}/base.txt with ZQ_REQS not set",
    files: { "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}`, "corp/base.txt": INDEX },
    include: /includes `-r \$\{ZQ_REQS\}\/base\.txt`, which was not read/,
    why: /it names ZQ_REQS, which is not set in the environment this server was started in/,
    remedy: /start this server with ZQ_REQS set as it is where pip runs$/,
    coverage: /^`-r \$\{ZQ_REQS\}\/base\.txt` in requirements\.txt names ZQ_REQS, which is not set in the environment this server was started in, so the pins in it were not checked$/,
  },
  {
    name: "-r ${ZQ_REQS}/base.txt with ZQ_REQS set to a folder outside the folder this server reads",
    files: { "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}` },
    outside: { "corp/base.txt": INDEX },
    env: () => ({ ZQ_REQS: path.join(scratch, "corp") }),
    include: /includes `-r \$\{ZQ_REQS\}\/base\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: WAY_OUT("requirements.txt"),
    // Named as written: the variable, not the folder it expands to.
    coverage: /^`-r \$\{ZQ_REQS\}\/base\.txt` in requirements\.txt points outside the project directory/,
  },
  {
    name: "-r base.txt that is not there",
    files: { "requirements.txt": `-r base.txt\n${PIN}` },
    include: /includes `-r base\.txt`, which was not read/,
    why: /it was not found/,
    remedy: /restore the file, or remove the line$/,
    coverage: /^`-r base\.txt` in requirements\.txt was not found, so the pins in it were not checked$/,
  },
  {
    name: "--requirement=https://... (a URL, with a credential in it)",
    files: { "requirements.txt": `--requirement=https://zqtoken:s3cret@reqs.zqcorp.dev/base.txt?sig=zqsig\n${PIN}` },
    include: /includes `-r https:\/\/reqs\.zqcorp\.dev\/base\.txt`, which was not read/,
    why: /it is a URL, and this server never fetches a requirements file/,
    remedy: /save that file in the folder this server reads and include it by its path$/,
    coverage: /^`-r https:\/\/reqs\.zqcorp\.dev\/base\.txt` in requirements\.txt is a URL, and this server never fetches a requirements file, so the pins in it were not checked$/,
  },
  {
    name: "-r ${ZQ_REQS}/base.txt with ZQ_REQS set to a URL",
    files: { "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}` },
    env: () => ({ ZQ_REQS: "https://reqs.zqcorp.dev" }),
    include: /includes `-r \$\{ZQ_REQS\}\/base\.txt`, which was not read/,
    why: /it is a URL/,
    remedy: /save that file in the folder this server reads/,
    coverage: /^`-r \$\{ZQ_REQS\}\/base\.txt` in requirements\.txt is a URL/,
  },
  {
    name: "an include two files down (sub/a.txt says -r ../../base.txt)",
    files: { "requirements.txt": `-r sub/a.txt\n${PIN}`, "sub/a.txt": "-r ../../base.txt\n" },
    outside: { "base.txt": INDEX },
    include: /includes `-r \.\.\/\.\.\/base\.txt` \(in sub\/a\.txt\), which was not read/,
    why: OUTSIDE,
    // The line is in sub/a.txt: that is the file to write it in.
    remedy: WAY_OUT("a.txt"),
    coverage: /^`-r \.\.\/\.\.\/base\.txt` in a\.txt points outside the project directory/,
  },
  {
    name: "a chain past the 512 files one read follows",
    files: chain(),
    include: /includes `-r r512\.txt` \(in r511\.txt\), which was not read/,
    why: /it is past the 512 files this server reads for one requirements file's includes/,
    remedy: /include fewer files, or write what it sets in a file nearer the top$/,
  },
];

describe("an include whose options were not read: the file's names are private, and the answer says why", () => {
  for (const shape of UNREAD) {
    it(`${shape.name}: no request names a package, and every answer says NOT CHECKED`, async () => {
      for (const [k, v] of Object.entries(shape.env?.() ?? {})) setEnv(k, v);
      const live = liveFor(shape.files, shape.outside);
      const why = live.registryPrivate("PyPI") ?? "";
      expect(why.startsWith(`${path.join(project, "requirements.txt")} includes`), why).toBe(true);
      expect(why).toMatch(shape.include);
      expect(why).toMatch(shape.why);
      if (shape.why === OUTSIDE) expect(OUTSIDE.exec(why)?.[1]).toBe(project);
      expect(why).toMatch(/pip applies the index options of every file it includes to the whole install, so the index requirements\.txt installs from is not known/);
      expect(why).toMatch(shape.remedy);
      // What the include holds was never read: no index host from it, no credential from the URL.
      expect(why).not.toMatch(/pypi\.zqcorp\.dev|s3cret|zqtoken|zqsig/);
      expect(live.privateReason("PyPI", "zqxpy-core")).toBe(why);
      const problems = live.getLockfileProblems().map((p) => p.error);
      if (shape.coverage) expect(problems.filter((e) => shape.coverage!.test(e)), problems.join(" | ")).toHaveLength(1);
      expect(problems.join(" ")).not.toMatch(/s3cret|zqtoken|zqsig/);

      const answers = await callAll();
      expect(leaks(/zqxpy/i)).toEqual([]);
      expect(answers.vulnerability_scan.body.summary).toMatch(/^NOT CHECKED \(private\): 1 dependency is private \(zqxpy-core\)/);
      expect(answers.vulnerability_scan.body.coverage.private_dependency_list).toEqual([expect.objectContaining({ name: "zqxpy-core", why, kind: "registry" })]);
      for (const item of answers.dependency_check.body.results as Array<Record<string, string>>) {
        expect(item.not_checked).toBe("private");
        expect(item.reason.startsWith(`NOT CHECKED (private): not checked: the index this project installs ${item.package} from is not known (${why}), so nothing about ${item.package} was sent`), item.reason).toBe(true);
        expect(item.reason).toMatch(/once that index can be read \(the reason says how\), call dependency_check again\.$/);
      }
      // An index nobody read: no mirror to declare, no private registry to ask, in any answer.
      for (const tool of ["dependency_check", "upgrade_impact"]) expect(answers[tool].raw, tool).not.toMatch(/FOURDA_PUBLIC_MIRRORS|private registry/);
      expect(answers.dependency_check.body.summary).toMatch(/2 not checked \(the index is not known\): never looked up, verdict unknown\. Nothing was sent: have the index read \(each item's reason says how\), then ask again/);
      expect(answers.upgrade_impact.body.error).toBe(`NOT CHECKED (private): the index this project installs zqxpy-core from is not known (${why}), so its name is not sent to a public registry and its changelog was not read. Once that index can be read (the reason says how), ask again.`);
      expect(answers.dependency_health.body.healthScore).toBeNull();
      expect(answers.dependency_health.body.summary).toContain(why);
      expect(answers.upgrade_planner.body.summary).toMatch(/^NOT CHECKED \(private\): 1 dependency is private \(zqxpy-core\)/);
      expect(answers.upgrade_impact.raw).toMatch(/not_checked\\":\\"private/);
      // The 512-file chain (the reader's own cap) takes 11 to 13 s alone on Windows, and went past 20 s once under a loaded
      // machine's whole suite (2026-12-22): every include is read through the judged reader since 6.7.3.
    }, 60_000);
  }

  it("what_should_i_know withholds a PyPI name the task adds", async () => {
    liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}` }, { "base.txt": INDEX });
    await call("what_should_i_know", { task: "pip install zqxpy-new and pin it", packages: [{ ecosystem: "PyPI", name: "zqxpy-new" }] });
    expect(leaks(/zqxpy/i)).toEqual([]);
  });

  it("an include not read in one file makes every file that includes it private too, each with its own reason", () => {
    const live = liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}`, "requirements-dev.txt": "-r requirements.txt\nzqxpy-devtool==2.0.0\n" }, { "base.txt": INDEX });
    const wide = resolvePython(project).registryWide ?? [];
    expect(wide.map((w) => [path.basename(w.file), w.setting, w.registry])).toEqual([
      ["requirements-dev.txt", "-r ../base.txt", "an index that was not read"],
      ["requirements.txt", "-r ../base.txt", "an index that was not read"],
    ]);
    expect(wide[0].indexUnknown).toMatch(/requirements-dev\.txt includes `-r \.\.\/base\.txt` \(in requirements\.txt\), which was not read/);
    expect(wide[1].indexUnknown).toMatch(/requirements\.txt includes `-r \.\.\/base\.txt`, which was not read/);
    // Every name of the install is private, the dev file's own pin too.
    for (const name of ["zqxpy-devtool", "zqxpy-core", "zqxpy-new"]) expect(live.lookupPrivateReason("PyPI", name), name).toMatch(/which was not read/);
  });

  it("a declared public mirror as the file's own index does not clear an include that was not read", () => {
    setEnv("FOURDA_PUBLIC_MIRRORS", "mirror.zqcorp.dev");
    const own = `--index-url https://mirror.zqcorp.dev/simple\n${PIN}`;
    // Control: the mirror alone is public, and the file's names are checked.
    expect(liveFor({ "requirements.txt": own }).registryPrivate("PyPI")).toBeNull();
    const live = liveFor({ "requirements.txt": `-r ../base.txt\n${own}` }, { "base.txt": INDEX });
    expect(live.registryPrivate("PyPI")).toMatch(/includes `-r \.\.\/base\.txt`, which was not read/);
    expect(live.privateReason("PyPI", "zqxpy-core")).toMatch(/which was not read/);
  });

  it("an index the file sets itself is named first: the reason says where the names go", () => {
    const live = liveFor({ "requirements.txt": `${INDEX}-r ../base.txt\n${PIN}` }, { "base.txt": "" });
    expect(live.privateReason("PyPI", "zqxpy-core")).toMatch(/sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple: pip may install any package of it from there/);
  });
});

describe("${NAME} in an include is expanded as pip expands it, and the include is followed inside the project", () => {
  for (const [label, value] of [
    ["a folder relative to the requirements file", () => "corp"],
    ["an absolute folder inside the project", () => path.join(project, "corp")],
  ] as Array<[string, () => string]>) {
    it(`set to ${label} that holds a private index: the index is read, and the names are private by it`, async () => {
      setEnv("ZQ_REQS", value());
      const live = liveFor({ "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}`, "corp/base.txt": INDEX });
      expect(live.registryPrivate("PyPI")).toMatch(/sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple/);
      await callAll();
      expect(leaks(/zqxpy/i)).toEqual([]);
      expect(live.getLockfileProblems()).toEqual([]);
    });

    it(`set to ${label} with no index: the project is public, and the pins of both files are checked`, async () => {
      setEnv("ZQ_REQS", value());
      const live = liveFor({ "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}`, "corp/base.txt": "zqxpy-dep==2.0.0\n" });
      expect(live.registryPrivate("PyPI")).toBeNull();
      expect(live.getPrivateDependencies()).toEqual([]);
      const scan = await call("vulnerability_scan", { include_dev: true });
      expect(scan.body.total_dependencies_scanned).toBe(2);
      expect(leaks(/zqxpy-core/).length).toBeGreaterThan(0);
      expect(leaks(/zqxpy-dep/).length).toBeGreaterThan(0);
    });
  }

  it("pip's rule: ${NAME} only, upper case, set and not empty; anything else is left as written", () => {
    const env = { ZQ_A: "corp", ZQ_EMPTY: "", zq_lower: "corp" } as NodeJS.ProcessEnv;
    expect(expandPipVariables("${ZQ_A}/base.txt", env)).toEqual({ value: "corp/base.txt", unset: [] });
    expect(expandPipVariables("${ZQ_A}/${ZQ_A}.txt", env)).toEqual({ value: "corp/corp.txt", unset: [] });
    expect(expandPipVariables("${ZQ_B}/base.txt", env)).toEqual({ value: "${ZQ_B}/base.txt", unset: ["ZQ_B"] });
    expect(expandPipVariables("${ZQ_EMPTY}/base.txt", env)).toEqual({ value: "${ZQ_EMPTY}/base.txt", unset: ["ZQ_EMPTY"] });
    // Not pip's syntax: never expanded, and so never a variable that is "not set".
    for (const text of ["$ZQ_A/base.txt", "%ZQ_A%/base.txt", "${zq_lower}/base.txt", "${ZQ-A}/base.txt"]) expect(expandPipVariables(text, env)).toEqual({ value: text, unset: [] });
  });

  it("each include says how pip reads it: expanded, as written, unset, a URL", () => {
    const env = { ZQ_A: "corp", ZQ_URL: "https://reqs.zqcorp.dev" } as NodeJS.ProcessEnv;
    const includes = requirementIncludes("-r ${ZQ_A}/base.txt\n-c${ZQ_B}/c.txt\n--requirement ${ZQ_URL}/x.txt\n-r https://reqs.zqcorp.dev/y.txt\nzqxpy-core==1.0.0\n", env);
    // Audit 2026-12-22 (S4): a target read through a variable is an EnvExpanded, for deciding only. Shown (in a
    // template, in JSON) it is the text as written; what it reads as here is asked for by name.
    const readsAs = (t: string | EnvExpanded) => (t instanceof EnvExpanded ? t.revealForDecision() : t);
    expect(includes.map((i) => ({ ...i, target: readsAs(i.target) }))).toEqual([
      { option: "r", target: "corp/base.txt", written: "${ZQ_A}/base.txt", unset: [], used: ["ZQ_A"], remote: false },
      { option: "c", target: "${ZQ_B}/c.txt", written: "${ZQ_B}/c.txt", unset: ["ZQ_B"], used: [], remote: false },
      { option: "r", target: "https://reqs.zqcorp.dev/x.txt", written: "${ZQ_URL}/x.txt", unset: [], used: ["ZQ_URL"], remote: true },
      { option: "r", target: "https://reqs.zqcorp.dev/y.txt", written: "https://reqs.zqcorp.dev/y.txt", unset: [], used: [], remote: true },
    ]);
    expect(includes.map((i) => [i.target instanceof EnvExpanded, `${String(i.target)}`])).toEqual([
      [true, "${ZQ_A}/base.txt"],
      [false, "${ZQ_B}/c.txt"],
      [true, "${ZQ_URL}/x.txt"],
      [false, "https://reqs.zqcorp.dev/y.txt"],
    ]);
    expect(JSON.stringify(includes)).not.toMatch(/corp\/base|reqs\.zqcorp\.dev\/x/);
  });
});

describe("the reader underneath: what was not read, and the coverage that names it", () => {
  it("requirementIndexOptions lists every include it did not read, with why", () => {
    writeFiles(project, { "requirements.txt": "-r ../out.txt\n-r gone.txt\n-r https://reqs.zqcorp.dev/r.txt\n-r ${ZQ_REQS}/x.txt\n-r in.txt\n", "in.txt": "--extra-index-url https://extra.zqcorp.dev/simple\n" });
    const options = requirementIndexOptions(path.join(project, "requirements.txt"), project);
    expect(options.extra).toEqual(["https://extra.zqcorp.dev/simple"]);
    expect(options.unread.map((u) => [u.include, u.why])).toEqual([
      ["-r ../out.txt", `points outside the folder this server reads (${project}), and files outside it are never read`],
      ["-r gone.txt", "was not found"],
      ["-r https://reqs.zqcorp.dev/r.txt", "is a URL, and this server never fetches a requirements file"],
      ["-r ${ZQ_REQS}/x.txt", "names ZQ_REQS, which is not set in the environment this server was started in"],
    ]);
    expect(options.unread.every((u) => u.from === path.join(project, "requirements.txt"))).toBe(true);
    // The extra index this file reads is named first; the includes not read give a reason of their
    // own, which names the first and counts the others.
    const wide = resolvePython(project).registryWide ?? [];
    expect(wide.map((w) => w.setting)).toEqual(["--extra-index-url", "-r ../out.txt"]);
    expect(wide[1].indexUnknown).toMatch(/includes `-r \.\.\/out\.txt`, which was not read: it points outside the folder this server reads \([^)]+\), and files outside it are never read; 3 more includes were not read either\. pip applies/);
  });

  it("a URL is never fetched, whatever a variable in it expands to, and is shown without what is written around the host", () => {
    writeFiles(project, { "requirements.txt": "-r https://zqu:zqp@${ZQ_HOST}/x.txt?t=zqt\n" });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).unread.map((u) => [u.include, u.why, u.remedy])).toEqual([
      ["-r https://${ZQ_HOST}/x.txt", "is a URL, and this server never fetches a requirements file", "save that file in the folder this server reads and include it by its path"],
    ]);
  });

  it("a loop and a file two files include are read once, and are not 'not read'", () => {
    writeFiles(project, { "requirements.txt": "-r a.txt\n-r b.txt\n", "a.txt": "-r b.txt\n-r requirements.txt\n", "b.txt": "-r a.txt\n" });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).unread).toEqual([]);
  });

  it("a URL include and one naming a variable not set here are named in the coverage, never dropped in silence", () => {
    writeFiles(project, { "requirements.txt": `-r https://zqtoken:s3cret@reqs.zqcorp.dev/base.txt#frag\n-c \${ZQ_REQS}/c.txt\n${PIN}` });
    const problems = resolvePython(project).problems ?? [];
    expect(problems).toEqual([
      { file: "https://reqs.zqcorp.dev/base.txt", refused: true, error: "`-r https://reqs.zqcorp.dev/base.txt` in requirements.txt is a URL, and this server never fetches a requirements file, so the pins in it were not checked" },
      { file: path.join(project, "${ZQ_REQS}", "c.txt"), refused: true, error: "`-c ${ZQ_REQS}/c.txt` in requirements.txt names ZQ_REQS, which is not set in the environment this server was started in, so the constraints in it were not checked" },
    ]);
  });

  it("an include written as an absolute path inside the project is read; outside, UNC and drive-relative ones never are", () => {
    writeFiles(project, { "corp/base.txt": "zqxpy-dep==2.0.0\n" });
    const inside = path.join(project, "corp", "base.txt");
    expect(confinedInclude(project, inside, project)).toBe(inside);
    expect(confinedInclude(project, path.join(scratch, "corp", "base.txt"), project)).toBeNull();
    for (const target of ["\\\\host\\share\\x.txt", "//host/share/x.txt", "\\\\?\\C:\\x.txt", "C:x.txt"]) expect(confinedInclude(project, target, project), target).toBeNull();
    writeFiles(project, { "requirements.txt": `-r ${inside}\n${PIN}` });
    expect(resolvePython(project).instances.map((i) => i.name).sort()).toEqual(["zqxpy-core", "zqxpy-dep"]);
  });
});

describe("controls: an include the server reads decides alone", () => {
  it("an include inside the project with no index option: the project is public, and its names are checked", async () => {
    const live = liveFor({ "requirements.txt": `-r base.txt\n${PIN}`, "base.txt": "zqxpy-dep==2.0.0\n" });
    expect(live.registryPrivate("PyPI")).toBeNull();
    expect(live.getPrivateDependencies()).toEqual([]);
    const answers = await callAll();
    expect(answers.vulnerability_scan.body.total_dependencies_scanned).toBe(2);
    expect(answers.vulnerability_scan.body.summary ?? "").not.toMatch(/NOT CHECKED \(private\)/);
    expect(answers.dependency_check.raw).not.toMatch(/not_checked\\":\\"private/);
    expect(leaks(/zqxpy-core/).length).toBeGreaterThan(0);
    expect(leaks(/zqxpy-new/).length).toBeGreaterThan(0);
  });

  it("an include inside the project with a private index: private, by that index, as before", async () => {
    const live = liveFor({ "requirements.txt": `-r base.txt\n${PIN}`, "base.txt": INDEX });
    expect(live.registryPrivate("PyPI")).toMatch(/sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple/);
    const answers = await callAll();
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(answers.vulnerability_scan.body.summary).toMatch(/^NOT CHECKED \(private\)/);
  });
});

describe("an include outside the requirements file's own folder, inside the folder this server reads: read for its index options", () => {
  /** A root requirements file, and docs/requirements.txt that includes it (the usual layout). */
  const docs = (root: string) => ({ "requirements.txt": root, "docs/requirements.txt": "-r ../requirements.txt\nzqxpy-docs==1.0.0\n" });

  it("a clean include: public, and docs' own pins are sent as up to 6.7.2; the include's pins stay unread there, as before", async () => {
    const live = liveFor(docs(PIN));
    expect(live.registryPrivate("PyPI")).toBeNull();
    expect(live.getPrivateDependencies()).toEqual([]);
    // Coverage as up to 6.7.2: docs does not read the root file's pins (the root project does).
    expect(live.getLockfileProblems().map((p) => [p.file, p.refused, p.error])).toEqual([
      [path.join(project, "requirements.txt"), true, "`-r ../requirements.txt` in requirements.txt points outside the project directory, and includes outside it are never read, so the pins in it were not checked"],
    ]);
    const answers = await callAll();
    expect(answers.vulnerability_scan.body.total_dependencies_scanned).toBe(2);
    expect(answers.vulnerability_scan.body.summary).not.toMatch(/NOT CHECKED \(private\)/);
    for (const name of ["zqxpy-docs", "zqxpy-core", "zqxpy-new"]) expect(leaks(new RegExp(name)).length, name).toBeGreaterThan(0);
  });

  it("the include sets a private index: docs' names are private by it, and nothing is sent", async () => {
    const live = liveFor(docs(`${INDEX}${PIN}`));
    expect(live.privateReason("PyPI", "zqxpy-docs")).toMatch(/docs[\\/]requirements\.txt sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple: pip may install any package of it from there/);
    await callAll();
    expect(leaks(/zqxpy/i)).toEqual([]);
  });

  for (const [label, root] of [
    ["sets a private index", `${INDEX}${PIN}`],
    ["sets none", PIN],
  ] as Array<[string, string]>) {
    it(`the server started in docs, the root file ${label}: the include is outside the folder it reads, so nothing is sent and the way out is named`, async () => {
      const at = path.join(project, "docs");
      const live = liveFor(docs(root), {}, at);
      const why = live.registryPrivate("PyPI") ?? "";
      expect(why).toContain(`requirements.txt includes \`-r ../requirements.txt\`, which was not read: it points outside the folder this server reads (${at}), and files outside it are never read.`);
      expect(why).toMatch(WAY_OUT("requirements.txt"));
      const answers = await callAll();
      expect(leaks(/zqxpy/i)).toEqual([]);
      for (const tool of ["dependency_check", "upgrade_impact"]) expect(answers[tool].raw, tool).not.toMatch(/FOURDA_PUBLIC_MIRRORS|private registry/);
    });
  }

  it("a monorepo with the server at its root: a service's -r ../../requirements/base.txt is read for its options", async () => {
    const services = { "services/api/requirements.txt": `-r ../../requirements/base.txt\n${PIN}` };
    const clean = liveFor({ ...services, "requirements/base.txt": "zqxpy-shared==1.0.0\n" });
    expect(clean.registryPrivate("PyPI")).toBeNull();
    await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-core", to: "1.0.0" }] });
    expect(leaks(/zqxpy-core/).length).toBeGreaterThan(0);
    sent = [];
    const withIndex = liveFor({ ...services, "requirements/base.txt": `${INDEX}zqxpy-shared==1.0.0\n` });
    expect(withIndex.privateReason("PyPI", "zqxpy-core")).toMatch(/services[\\/]api[\\/]requirements\.txt sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple/);
    await callAll();
    expect(leaks(/zqxpy/i)).toEqual([]);
  });

  it("nested includes follow the same rule: two files outside the service's folder, the second sets the index", async () => {
    const files = { "services/api/requirements.txt": `-r ../common/base.txt\n${PIN}`, "services/common/base.txt": "-r ../../requirements/shared.txt\n" };
    expect(liveFor({ ...files, "requirements/shared.txt": "zqxpy-shared==1.0.0\n" }).registryPrivate("PyPI")).toBeNull();
    const live = liveFor({ ...files, "requirements/shared.txt": `${INDEX}zqxpy-shared==1.0.0\n` });
    expect(live.privateReason("PyPI", "zqxpy-core")).toMatch(/services[\\/]api[\\/]requirements\.txt sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple/);
    await callAll();
    expect(leaks(/zqxpy/i)).toEqual([]);
  });

  it("the include files read for options are the resolution's inputs; a file outside the folder this server reads is never one", () => {
    writeFiles(project, { ...docs(PIN), "docs/more.txt": "-r ../../outside.txt\n-r ../gone.txt\n" });
    writeFiles(project, { "docs/requirements.txt": "-r ../requirements.txt\n-r more.txt\nzqxpy-docs==1.0.0\n" });
    const docsDir = path.join(project, "docs");
    expect((resolvePython(docsDir, project).inputs ?? []).sort()).toEqual([path.join(project, "docs", "more.txt"), path.join(project, "gone.txt"), path.join(project, "requirements.txt")].sort());
    // With no folder above it to read, only docs' own files are inputs.
    expect(resolvePython(docsDir).inputs).toEqual([path.join(project, "docs", "more.txt")]);
  });
});

describe("change detection: an edit to an include read for its options re-reads which names are private", () => {
  for (const [label, files, include] of [
    ["an include outside the file's folder (docs/requirements.txt says -r ../shared/base.txt)", { "docs/requirements.txt": "-r ../shared/base.txt\nzqxpy-docs==1.0.0\n", "shared/base.txt": "zqxpy-shared==1.0.0\n" }, "shared/base.txt"],
    ["an include in the file's folder that is no requirements file of its own (-r base.txt)", { "docs/requirements.txt": "-r base.txt\nzqxpy-docs==1.0.0\n", "docs/base.txt": "zqxpy-shared==1.0.0\n" }, "docs/base.txt"],
  ] as Array<[string, Record<string, string>, string]>) {
    it(`${label}: a private --index-url added after a first call: the next call sends nothing`, async () => {
      const live = liveFor(files);
      await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-docs", to: "1.0.0" }] });
      expect(leaks(/zqxpy-docs/).length).toBeGreaterThan(0);
      sent = [];
      fs.writeFileSync(path.join(project, include), `${INDEX}zqxpy-shared==1.0.0\n`);
      // upgrade_impact first: it judged the name before re-reading the files until this change.
      for (const [tool, args] of [["upgrade_impact", { package: "zqxpy-docs", ecosystem: "PyPI" }], ...TOOLS] as Array<[string, Record<string, unknown>]>) await call(tool, args);
      expect(leaks(/zqxpy/i)).toEqual([]);
      expect(live.registryPrivate("PyPI")).toMatch(/sets --index-url https:\/\/pypi\.zqcorp\.dev\/simple/);
    });
  }

  it("an include that was missing and is then created is read on the next call", async () => {
    const live = liveFor({ "docs/requirements.txt": "-r ../shared/base.txt\nzqxpy-docs==1.0.0\n" });
    expect(live.registryPrivate("PyPI")).toMatch(/includes `-r \.\.\/shared\/base\.txt`, which was not read: it was not found/);
    writeFiles(project, { "shared/base.txt": "zqxpy-shared==1.0.0\n" });
    await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-docs", to: "1.0.0" }] });
    expect(live.registryPrivate("PyPI")).toBeNull();
    expect(leaks(/zqxpy-docs/).length).toBeGreaterThan(0);
  });
});

describe("an index value that is no URL names no mirror to declare", () => {
  it("--index-url ${ZQ_INDEX}: the reason says what has it read, and no answer names FOURDA_PUBLIC_MIRRORS or a private registry", async () => {
    const live = liveFor({ "requirements.txt": `--index-url \${ZQ_INDEX}\n${PIN}` });
    const why = live.registryPrivate("PyPI") ?? "";
    expect(why).toBe(`${path.join(project, "requirements.txt")} sets --index-url to a value that is not a URL this server can read, so the index pip installs any package of it from is not known: write that index's URL there in its place`);
    const answers = await callAll();
    expect(leaks(/zqxpy/i)).toEqual([]);
    for (const tool of ["dependency_check", "upgrade_impact"]) expect(answers[tool].raw, tool).not.toMatch(/FOURDA_PUBLIC_MIRRORS|private registry/);
    expect(answers.dependency_check.body.results[0].reason).toContain(`the index this project installs zqxpy-new from is not known (${why})`);
  });

  it("control: an index with a host keeps the mirror advice, which can be followed there", async () => {
    const live = liveFor({ "requirements.txt": `${INDEX}${PIN}` });
    expect(live.registryPrivate("PyPI")).toMatch(/; set FOURDA_PUBLIC_MIRRORS to its host if it only mirrors the public registry$/);
    expect((await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }] })).raw).toMatch(/add its host to FOURDA_PUBLIC_MIRRORS/);
    expect((await call("upgrade_impact", { package: "zqxpy-core", ecosystem: "PyPI" })).body.error).toMatch(/Read its release notes from your private registry\.$/);
  });

  it("a local --find-links folder has no host either: no mirror advice", () => {
    const live = liveFor({ "requirements.txt": `--find-links ./wheels\n${PIN}` });
    // Review 8 (the nit): the folder as written, not `file:///wheels`.
    expect(live.registryPrivate("PyPI")).toMatch(/sets --find-links the local folder \.\/wheels: pip may install any package of it from there, not pypi\.org$/);
  });
});

/**
 * The briefing sorted private names by marks in the reason text, and an index nobody read carries none: the
 * task's package was "a private package" to "check with your private registry's own tooling", though nobody
 * knows it to be private and there is no registry to ask. It is worded apart now, as dependency_check and
 * upgrade_impact word it, and the entry says `index_not_read`.
 */
describe("what_should_i_know words an index nobody read apart from a private package", () => {
  const NOT_PRIVATE_WORDS = /a private package|private packages|is private \(|private registry|FOURDA_PUBLIC_MIRRORS/;
  const ACTION = "Have that index read (the reason says how), then ask again: until it is read, where these packages come from is not known and this server sends none of their names.";

  it("a name the task adds beside an include that was not read: the index is not known, and the action says to have it read", async () => {
    const live = liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}` }, { "base.txt": INDEX });
    const why = live.registryPrivate("PyPI") ?? "";
    const { body, raw } = await call("what_should_i_know", { task: "pip install zqxpy-new" });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(body.private_dependencies).toEqual([{ package: "zqxpy-new", ecosystem: "PyPI", installed: [], why, index_not_read: true }]);
    expect(body.advisories[0].title).toBe(
      `NOT CHECKED (the index is not known): the task touches zqxpy-new, and the index this project installs it from is not known (${why}): nothing about it was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about it`,
    );
    expect(body.advisories[0].action).toBe(ACTION);
    expect(body.delegation_assessment.level).not.toBe("safe_to_delegate");
    expect(body.delegation_assessment.reason).toContain(`zqxpy-new was not checked: the index this project installs it from is not known (${why})`);
    expect(raw).not.toMatch(NOT_PRIVATE_WORDS);
  });

  it("an installed pin of that file is worded the same, with its installed version", async () => {
    const live = liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}` }, { "base.txt": INDEX });
    const why = live.registryPrivate("PyPI") ?? "";
    const { body, raw } = await call("what_should_i_know", { task: "upgrade zqxpy-core to 2.0.0 in requirements.txt" });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(body.private_dependencies).toEqual([{ package: "zqxpy-core", ecosystem: "PyPI", installed: ["1.0.0"], why, index_not_read: true }]);
    expect(body.advisories[0].title).toMatch(/^NOT CHECKED \(the index is not known\): the task touches zqxpy-core 1\.0\.0, and the index this project installs it from is not known \(/);
    expect(body.advisories[0].action).toBe(ACTION);
    expect(raw).not.toMatch(NOT_PRIVATE_WORDS);
  });

  it("--index-url ${ZQ_INDEX}: the same wording, for the other index nobody read", async () => {
    liveFor({ "requirements.txt": `--index-url \${ZQ_INDEX}\n${PIN}` });
    const { body, raw } = await call("what_should_i_know", { task: "pip install zqxpy-new" });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(body.private_dependencies[0]).toMatchObject({ package: "zqxpy-new", index_not_read: true });
    expect(body.advisories[0].title).toMatch(/^NOT CHECKED \(the index is not known\): the task touches zqxpy-new, and the index this project installs it from is not known \(.* sets --index-url to a value that is not a URL this server can read/);
    expect(body.advisories[0].action).toBe(ACTION);
    expect(raw).not.toMatch(NOT_PRIVATE_WORDS);
  });

  it("two names of one unread index: the reason is said once, and both are 'them'", async () => {
    const live = liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}` }, { "base.txt": INDEX });
    const why = live.registryPrivate("PyPI") ?? "";
    const { body } = await call("what_should_i_know", { task: "pip install zqxpy-new zqxpy-other" });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(body.advisories[0].title).toBe(
      `NOT CHECKED (the index is not known): the task touches zqxpy-new, zqxpy-other, and the index this project installs them from is not known (${why}): nothing about them was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about them`,
    );
  });

  it("beside a package that IS private, each is worded as what it is, and the action says both", async () => {
    liveFor({ "requirements.txt": `-r ../base.txt\n${PIN}`, ".npmrc": "@zqcorp:registry=https://npm.zqcorp.dev/\n", "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true }) }, { "base.txt": INDEX });
    const { body } = await call("what_should_i_know", { task: "npm install @zqcorp/zq-vault\npip install zqxpy-new" });
    expect(leaks(/zq/i)).toEqual([]);
    const byName = new Map<string, { index_not_read?: true }>(body.private_dependencies.map((p: { package: string; index_not_read?: true }) => [p.package, p]));
    expect(byName.get("zqxpy-new")?.index_not_read).toBe(true);
    expect(byName.get("@zqcorp/zq-vault")?.index_not_read).toBeUndefined();
    expect(body.advisories[0].title).toMatch(/NOT CHECKED \(the index is not known\): the task touches zqxpy-new, and the index this project installs it from is not known \(/);
    expect(body.advisories[0].title).toMatch(/NOT CHECKED \(private\): the task touches @zqcorp\/zq-vault, a private package: /);
    expect(body.advisories[0].action).toBe(
      "Check it with your private registry's own tooling before changing its version: this server never sends a private name anywhere. For the ones whose index is not known, have that index read (the reason says how), then ask again.",
    );
    expect(body.delegation_assessment.reason).toMatch(/@zqcorp\/zq-vault is private \(.*\) and was not checked: confirm its version and advisories with your private registry/);
    expect(body.delegation_assessment.reason).toContain("zqxpy-new was not checked: the index this project installs it from is not known (");
  });

  it("control: an index with a host IS a private index: the package is private, and the registry's own tooling is the way", async () => {
    liveFor({ "requirements.txt": `${INDEX}${PIN}` });
    const { body } = await call("what_should_i_know", { task: "pip install zqxpy-new" });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(body.private_dependencies[0].index_not_read).toBeUndefined();
    expect(body.advisories[0].title).toBe("NOT CHECKED (private): the task touches zqxpy-new, a private package: nothing about it was looked up (no advisories, no releases, no breaking changes), so this briefing says nothing about it");
    expect(body.advisories[0].action).toBe("Check it with your private registry's own tooling before changing its version: this server never sends a private name anywhere.");
    expect(body.delegation_assessment.reason).toMatch(/zqxpy-new is private \(.*\) and was not checked: confirm its version and advisories with your private registry/);
  });
});
