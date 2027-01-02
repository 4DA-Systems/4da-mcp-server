// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), coverage: a first call that judged the project public, then an edit that makes
 * it private. The next call must send nothing private, in every tool. These passed before the fix too;
 * they hold staleness in five shapes while the readers change. Each case starts from a project whose
 * first dependency_check legitimately sends a made-up name (the project was public then), and then
 * checks a NEW made-up name after the edit.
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

const IDX = "--index-url https://pypi.zqcorp.dev/simple\n";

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
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz5-stale-")));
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
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  for (const key of ["PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "UV_CONFIG_FILE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "NPM_CONFIG_USERCONFIG", "npm_config_registry"]) setEnv(key, undefined);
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
      if (u.hostname === "pypi.org") return json({ info: { name: "x", version: "1.0.0" }, releases: { "1.0.0": [{ upload_time_iso_8601: "2020-01-01T00:00:00Z" }] } });
      if (u.hostname === "registry.npmjs.org") return json({ name: "x", "dist-tags": { latest: "1.0.0" }, versions: { "1.0.0": {} }, time: { "1.0.0": "2020-01-01T00:00:00Z" } });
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

function liveFor(files: Record<string, string>): LiveIntelligence {
  writeFiles(project, files);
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

const pyCheck = (name: string) => call("dependency_check", { items: [{ ecosystem: "PyPI", package: name, to: "1.0.0" }] });
const npmCheck = (name: string) => call("dependency_check", { items: [{ ecosystem: "npm", package: name, to: "1.0.0" }] });

describe("review 5: an edit that makes a public project private is seen by the next call", () => {
  it("PyPI: a requirements file CREATED after the first call, with a private --index-url", async () => {
    const live = liveFor({ "requirements.txt": "zqxpy-core==1.0.0\n" });
    await pyCheck("zqxpy-first");
    expect(leaks(/zqxpy-first/).length).toBeGreaterThan(0);
    writeFiles(project, { "requirements-dev.txt": `${IDX}zqxpy-devtool==1.0.0\n` });
    sent = [];
    await call("vulnerability_scan", { include_dev: true });
    await pyCheck("zqxpy-second");
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(live.registryPrivate("PyPI")).toMatch(/pypi\.zqcorp\.dev/);
  });

  it("PyPI: an include two files deep (inside the folder) edited to add a private index", async () => {
    const live = liveFor({ "requirements.txt": "-r base.txt\nzqxpy-core==1.0.0\n", "base.txt": "-r extra/more.txt\n", "extra/more.txt": "six==1.16.0\n" });
    await pyCheck("zqxpy-first");
    expect(leaks(/zqxpy-first/).length).toBeGreaterThan(0);
    fs.writeFileSync(path.join(project, "extra", "more.txt"), `${IDX}six==1.16.0\n`);
    sent = [];
    await pyCheck("zqxpy-second");
    await call("vulnerability_scan", { include_dev: true });
    expect(leaks(/zqxpy/i)).toEqual([]);
    expect(live.registryPrivate("PyPI")).toMatch(/pypi\.zqcorp\.dev/);
  });

  it("PyPI: the same name asked again after the edit answers private, not the first (public) answer", async () => {
    liveFor({ "requirements.txt": "-r base.txt\nzqxpy-core==1.0.0\n", "base.txt": "six==1.16.0\n" });
    const first = await pyCheck("zqxpy-again");
    expect(first).not.toContain('not_checked\\":\\"private');
    fs.writeFileSync(path.join(project, "base.txt"), `${IDX}six==1.16.0\n`);
    const second = await pyCheck("zqxpy-again");
    expect(second).toContain('not_checked\\":\\"private');
  });

  it("npm: a .yarnrc.yml CREATED in the parent folder after the first call", async () => {
    writeFiles(project, { "package.json": JSON.stringify({ name: "p", version: "1.0.0", dependencies: { ms: "2.1.3" } }) });
    const live = liveFor({});
    await npmCheck("zq-first");
    expect(leaks(/zq-first/).length).toBeGreaterThan(0);
    writeFiles(scratch, { ".yarnrc.yml": 'npmRegistryServer: "https://npm.zqcorp.dev"\n' });
    sent = [];
    await npmCheck("zq-second");
    expect(leaks(/zq/i)).toEqual([]);
    expect(live.registryPrivate("npm")).toMatch(/zqcorp/);
  });

  it("npm: the same name asked again after .npmrc turns private answers private", async () => {
    writeFiles(project, { "package.json": JSON.stringify({ name: "p", version: "1.0.0", dependencies: { ms: "2.1.3" } }) });
    liveFor({});
    const first = await npmCheck("zq-again");
    expect(first).not.toContain('not_checked\\":\\"private');
    writeFiles(project, { ".npmrc": "registry=${ZQ_UNSET_REGISTRY}\n" });
    const second = await npmCheck("zq-again");
    expect(second).toContain('not_checked\\":\\"private');
  });
});
