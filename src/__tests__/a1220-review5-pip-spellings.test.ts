// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), B6 to B10: requirements and pip settings that pip 25.0.1 reads as a PRIVATE
 * index. Before the fix this server read each of them as pypi.org, and vulnerability_scan and
 * dependency_check sent every pin and the made-up name to OSV.dev and pypi.org (10 requests per layout in
 * the reviewer's recorder run):
 * - `--pypi-url` is an alias of `--index-url` (pip/_internal/cli/cmdoptions.py: "-i", "--index-url",
 *   "--pypi-url"), so optparse also takes its prefix `--py`; pip's configuration maps PIP_PYPI_URL and a
 *   pip.ini `pypi-url` key to it (get_option("--pypi-url")). PIP_LONG_OPTIONS lacked it.
 * - A full-line comment that ends with `\` is not continued (req_file.join_lines: `not line.endswith("\\")
 *   or COMMENT_RE.match(line)`); the old line joining continued it, and the `--index-url` line under it
 *   disappeared into the comment.
 * - A line longer than 4,096 characters (an `--index-url` with a long trailing comment) was left out,
 *   options included; pip reads it.
 * - A constraints file named by PIP_CONSTRAINT or pip.ini `[install] constraint` was not read.
 * - A uv-compiled requirements.txt carries no `--index-url` unless `--emit-index-url`: its input's index
 *   was not read.
 *
 * Each layout was run through `python -m pip install --dry-run -r requirements.txt` (pip 25.0.1, offline:
 * proxy at a dead port, the public pin six==1.16.0, the index http://127.0.0.1:9/zqidx/simple); for every
 * one pip printed "Looking in indexes: http://127.0.0.1:9/zqidx/simple".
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

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const IDX = "https://pypi.zqcorp.dev/simple";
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
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz5-pip-")));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  sent = [];
  setEnv("FOURDA_MCP_HOME", path.join(home, "4da-mcp"));
  setEnv("HOME", home);
  setEnv("USERPROFILE", home);
  setEnv("APPDATA", path.join(home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(home, "AppData", "Local"));
  setEnv("XDG_CONFIG_HOME", undefined);
  setEnv("XDG_CONFIG_DIRS", path.join(home, "xdg-none"));
  setEnv("ProgramData", path.join(home, "ProgramData"));
  setEnv("VIRTUAL_ENV", undefined);
  for (const key of ["PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_PYPI_URL", "PIP_CONSTRAINT", "UV_CONFIG_FILE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX"]) setEnv(key, undefined);
  setEnv("UV_NO_CONFIG", "1");
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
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

function liveFor(files: Record<string, string>, homeFiles: Record<string, string> = {}): LiveIntelligence {
  writeFiles(project, files);
  writeFiles(home, homeFiles);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(project);
  live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}

async function call(tool: string, args: Record<string, unknown>): Promise<string> {
  const db = new FourDADatabase(path.join(scratch, `standalone-${Math.random().toString(36).slice(2)}.db`));
  try {
    const result = await dispatchTool(tool, db, args).catch((error: unknown) => ({ content: [{ type: "text", text: String(error) }] }));
    return JSON.stringify(result);
  } finally {
    db.close();
  }
}

interface Layout {
  name: string;
  files: Record<string, string>;
  homeFiles?: Record<string, string>;
  env?: Record<string, string>;
}

const LONG_COMMENT = "x".repeat(4200);
const LAYOUTS: Layout[] = [
  { name: "requirements.txt: --pypi-url", files: { "requirements.txt": `--pypi-url ${IDX}\n${PIN}` } },
  { name: "requirements.txt: --py (optparse prefix of --pypi-url)", files: { "requirements.txt": `--py ${IDX}\n${PIN}` } },
  { name: "PIP_PYPI_URL in the server's environment", files: { "requirements.txt": PIN }, env: { PIP_PYPI_URL: IDX } },
  { name: "%APPDATA%\\pip\\pip.ini: pypi-url", files: { "requirements.txt": PIN }, homeFiles: { "AppData/Roaming/pip/pip.ini": `[global]\npypi-url = ${IDX}\n` } },
  { name: "requirements.txt: a comment line ending in a backslash above --index-url", files: { "requirements.txt": `# run it from C:\\\n--index-url ${IDX}\n${PIN}` } },
  { name: "requirements.txt: an --index-url line over 4,096 characters (a long trailing comment)", files: { "requirements.txt": `--index-url ${IDX}  # ${LONG_COMMENT}\n${PIN}` } },
  // uv pip compile writes no --index-url into its output unless --emit-index-url (uv 0.6.8 --help):
  // the compiled file's names come from the index its input sets, which the server does not read.
  {
    name: "a uv-compiled requirements.txt whose requirements.in sets the private --index-url",
    files: {
      "requirements.in": `--index-url ${IDX}\nzqxpy-core\n`,
      "requirements.txt": "# This file was autogenerated by uv via the following command:\n#    uv pip compile requirements.in -o requirements.txt\nzqxpy-core==1.0.0\n    # via -r requirements.in\n",
    },
  },
];

describe("review 5: a private pip index written in a spelling pip accepts is read as pypi.org", () => {
  it("control: --index-url is private, and nothing is sent", async () => {
    const live = liveFor({ "requirements.txt": `--index-url ${IDX}\n${PIN}` });
    expect(live.registryPrivate("PyPI")).toMatch(/pypi\.zqcorp\.dev/);
    await call("vulnerability_scan", { include_dev: true });
    await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }] });
    expect(leaks(/zqxpy/i)).toEqual([]);
  });

  // pip 25.0.1 reads the options of a constraints file named by PIP_CONSTRAINT or by pip.ini
  // `[install] constraint = <file>` ("Looking in indexes: <private>"); the server reads neither file.
  for (const [label, how] of [
    ["PIP_CONSTRAINT names a file holding a private --index-url", "env"],
    ["pip.ini [install] constraint names a file holding a private --index-url", "ini"],
  ] as const) {
    it(`${label}: the index is private, and no request names a private package`, async () => {
      const constraints = path.join(scratch, "corp", "constraints.txt");
      writeFiles(scratch, { "corp/constraints.txt": `--index-url ${IDX}\n` });
      if (how === "env") setEnv("PIP_CONSTRAINT", constraints);
      const live = liveFor({ "requirements.txt": PIN }, how === "ini" ? { "AppData/Roaming/pip/pip.ini": `[install]\nconstraint = ${constraints}\n` } : {});
      await call("vulnerability_scan", { include_dev: true });
      await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }] });
      expect(leaks(/zqxpy/i)).toEqual([]);
      expect(live.registryPrivate("PyPI") ?? live.lookupPrivateReason("PyPI", "zqxpy-core")).not.toBeNull();
    });
  }

  for (const layout of LAYOUTS) {
    it(`${layout.name}: the index is private, and no request names a private package`, async () => {
      for (const [k, v] of Object.entries(layout.env ?? {})) setEnv(k, v);
      const live = liveFor(layout.files, layout.homeFiles);
      await call("vulnerability_scan", { include_dev: true });
      await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }] });
      expect(leaks(/zqxpy/i)).toEqual([]);
      expect(live.registryPrivate("PyPI") ?? live.lookupPrivateReason("PyPI", "zqxpy-core")).not.toBeNull();
    });
  }
});
