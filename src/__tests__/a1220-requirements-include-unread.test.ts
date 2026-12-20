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
 * Now an include whose options were not read means the index of that file is not known: its names
 * (and those of every file that includes it) are private through the mechanism an unreadable
 * `--index-url ${ZQ_INDEX}` already used (VersionSource.registryWide and the file's privateIndex
 * entries), with a reason that names the file, the include, why it was not read and what has it read.
 * `${NAME}` in an include is expanded from this server's environment as pip expands it, and the
 * include is followed when it then stays inside the project.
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
import { confinedInclude, expandPipVariables, requirementIncludes, requirementIndexOptions, resolvePython } from "../live/lockfile-parsers-pygo.js";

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

beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
afterAll(() => {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
beforeEach(() => {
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

/** The project's live layer, made the server's; `outside` is written beside the project, in its parent folder. */
function liveFor(files: Record<string, string>, outside: Record<string, string> = {}): LiveIntelligence {
  writeFiles(project, files);
  writeFiles(scratch, outside);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(project);
  live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}

/** One tool's answer: the raw result as sent, and its text read as JSON when it is JSON. */
async function call(tool: string, args: Record<string, unknown>): Promise<{ raw: string; body: Record<string, any> }> {
  const db = new FourDADatabase(path.join(scratch, `standalone-${Math.random().toString(36).slice(2)}.db`));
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
function chain(): Record<string, string> {
  const files: Record<string, string> = { "requirements.txt": `-r r1.txt\n${PIN}`, "r17.txt": INDEX };
  for (let i = 1; i <= 16; i++) files[`r${i}.txt`] = `-r r${i + 1}.txt\n`;
  return files;
}

/** The outside wording, which names the project directory: checked against `project` in the test. */
const OUTSIDE = /it points outside the project directory \(([^)]+)\), and includes outside it are never read/;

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
    name: "-r ../base.txt (outside the project)",
    files: { "requirements.txt": `-r ../base.txt\n${PIN}` },
    outside: { "base.txt": INDEX },
    include: /includes `-r \.\.\/base\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: /move that file into the project directory, or write what it sets in requirements\.txt itself in place of that line$/,
    coverage: /^`-r \.\.\/base\.txt` in requirements\.txt points outside the project directory, and includes outside it are never read, so the pins in it were not checked$/,
  },
  {
    name: "-c ../constraints.txt (pip reads a constraints file's options too)",
    files: { "requirements.txt": `-c ../constraints.txt\n${PIN}` },
    outside: { "constraints.txt": INDEX },
    include: /includes `-c \.\.\/constraints\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: /write what it sets in requirements\.txt itself in place of that line$/,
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
    name: "-r ${ZQ_REQS}/base.txt with ZQ_REQS set to a folder outside the project",
    files: { "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}` },
    outside: { "corp/base.txt": INDEX },
    env: () => ({ ZQ_REQS: path.join(scratch, "corp") }),
    include: /includes `-r \$\{ZQ_REQS\}\/base\.txt`, which was not read/,
    why: OUTSIDE,
    remedy: /write what it sets in requirements\.txt itself in place of that line$/,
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
    remedy: /save that file in the project directory and include it by its path$/,
    coverage: /^`-r https:\/\/reqs\.zqcorp\.dev\/base\.txt` in requirements\.txt is a URL, and this server never fetches a requirements file, so the pins in it were not checked$/,
  },
  {
    name: "-r ${ZQ_REQS}/base.txt with ZQ_REQS set to a URL",
    files: { "requirements.txt": `-r \${ZQ_REQS}/base.txt\n${PIN}` },
    env: () => ({ ZQ_REQS: "https://reqs.zqcorp.dev" }),
    include: /includes `-r \$\{ZQ_REQS\}\/base\.txt`, which was not read/,
    why: /it is a URL/,
    remedy: /save that file in the project directory/,
    coverage: /^`-r \$\{ZQ_REQS\}\/base\.txt` in requirements\.txt is a URL/,
  },
  {
    name: "an include two files down (sub/a.txt says -r ../../base.txt)",
    files: { "requirements.txt": `-r sub/a.txt\n${PIN}`, "sub/a.txt": "-r ../../base.txt\n" },
    outside: { "base.txt": INDEX },
    include: /includes `-r \.\.\/\.\.\/base\.txt` \(in sub\/a\.txt\), which was not read/,
    why: OUTSIDE,
    // The line is in sub/a.txt: that is the file to write it in.
    remedy: /write what it sets in a\.txt itself in place of that line$/,
    coverage: /^`-r \.\.\/\.\.\/base\.txt` in a\.txt points outside the project directory/,
  },
  {
    name: "a chain more than 16 includes deep",
    files: chain(),
    include: /includes `-r r17\.txt` \(in r16\.txt\), which was not read/,
    why: /it is more than 16 includes deep/,
    remedy: /include it from a file nearer the top$/,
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
        expect(item.reason).toMatch(/^NOT CHECKED \(private\)/);
        expect(item.reason).toContain(why);
      }
      expect(answers.dependency_health.body.healthScore).toBeNull();
      expect(answers.dependency_health.body.summary).toContain(why);
      expect(answers.upgrade_planner.body.summary).toMatch(/^NOT CHECKED \(private\): 1 dependency is private \(zqxpy-core\)/);
      expect(answers.upgrade_impact.raw).toMatch(/not_checked\\":\\"private/);
    });
  }

  it("the cost, as it stands: includes are confined to the requirements file's own project folder, also when the server is started above it", async () => {
    // A monorepo with the server at its root: services/api is a project of its own, and its shared
    // `-r ../../requirements/base.txt` is outside that folder. It is not read (B-11 confines includes
    // to resolvePython's cwd), so the sub-project's names are withheld, and the reason says so.
    const live = liveFor({ "requirements/base.txt": "zqxpy-shared==1.0.0\n", "services/api/requirements.txt": `-r ../../requirements/base.txt\n${PIN}` });
    const why = live.registryPrivate("PyPI") ?? "";
    expect(why).toContain(`points outside the project directory (${path.join(project, "services", "api")}), and includes outside it are never read`);
    await callAll();
    expect(leaks(/zqxpy-core|zqxpy-new/)).toEqual([]);
  });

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
    expect(requirementIncludes("-r ${ZQ_A}/base.txt\n-c${ZQ_B}/c.txt\n--requirement ${ZQ_URL}/x.txt\n-r https://reqs.zqcorp.dev/y.txt\nzqxpy-core==1.0.0\n", env)).toEqual([
      { option: "r", target: "corp/base.txt", written: "${ZQ_A}/base.txt", unset: [], remote: false },
      { option: "c", target: "${ZQ_B}/c.txt", written: "${ZQ_B}/c.txt", unset: ["ZQ_B"], remote: false },
      { option: "r", target: "https://reqs.zqcorp.dev/x.txt", written: "${ZQ_URL}/x.txt", unset: [], remote: true },
      { option: "r", target: "https://reqs.zqcorp.dev/y.txt", written: "https://reqs.zqcorp.dev/y.txt", unset: [], remote: true },
    ]);
  });
});

describe("the reader underneath: what was not read, and the coverage that names it", () => {
  it("requirementIndexOptions lists every include it did not read, with why", () => {
    writeFiles(project, { "requirements.txt": "-r ../out.txt\n-r gone.txt\n-r https://reqs.zqcorp.dev/r.txt\n-r ${ZQ_REQS}/x.txt\n-r in.txt\n", "in.txt": "--extra-index-url https://extra.zqcorp.dev/simple\n" });
    const options = requirementIndexOptions(path.join(project, "requirements.txt"), project);
    expect(options.extra).toEqual(["https://extra.zqcorp.dev/simple"]);
    expect(options.unread.map((u) => [u.include, u.why])).toEqual([
      ["-r ../out.txt", `points outside the project directory (${project}), and includes outside it are never read`],
      ["-r gone.txt", "was not found"],
      ["-r https://reqs.zqcorp.dev/r.txt", "is a URL, and this server never fetches a requirements file"],
      ["-r ${ZQ_REQS}/x.txt", "names ZQ_REQS, which is not set in the environment this server was started in"],
    ]);
    expect(options.unread.every((u) => u.from === path.join(project, "requirements.txt"))).toBe(true);
    // The extra index this file reads is named first; the includes not read give a reason of their
    // own, which names the first and counts the others.
    const wide = resolvePython(project).registryWide ?? [];
    expect(wide.map((w) => w.setting)).toEqual(["--extra-index-url", "-r ../out.txt"]);
    expect(wide[1].indexUnknown).toMatch(/includes `-r \.\.\/out\.txt`, which was not read: it points outside the project directory \([^)]+\), and includes outside it are never read; 3 more includes were not read either\. pip applies/);
  });

  it("a URL is never fetched, whatever a variable in it expands to, and is shown without what is written around the host", () => {
    writeFiles(project, { "requirements.txt": "-r https://zqu:zqp@${ZQ_HOST}/x.txt?t=zqt\n" });
    expect(requirementIndexOptions(path.join(project, "requirements.txt"), project).unread.map((u) => [u.include, u.why, u.remedy])).toEqual([
      ["-r https://${ZQ_HOST}/x.txt", "is a URL, and this server never fetches a requirements file", "save that file in the project directory and include it by its path"],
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
