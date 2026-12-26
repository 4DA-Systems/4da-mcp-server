// SPDX-License-Identifier: Apache-2.0
/**
 * Cloud review 2026-12-22, F15: a manifest with no lockfile beside it still says where its dependencies come from.
 *
 * Round 10 (W4) made a pyproject.toml in a subfolder with no lockfile a group, so its index settings and its
 * per-package sources are read. A Cargo.toml or package.json there stayed a manifest that was only counted: a crate
 * taken from a private registry (`registry = "zq"`) or from git, and an npm dependency taken from a git URL, were sent
 * to crates.io, registry.npmjs.org and OSV.dev when dependency_check was asked about them by name, which is what the
 * guard hook tells an agent to do before it edits that manifest. Such a manifest is still only counted (no group, no
 * row, no request of its own); the names it takes from elsewhere are withheld. And a manifest whose every dependency
 * is in a spelling the scanner does not name (`[dependencies.<name>]`, `[tool.poetry.dependencies.<name>]`) was no
 * project at all, in the project's own folder too.
 *
 * Every request is recorded by a stubbed fetch: nothing leaves the process. Private names carry `zq`.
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
import { unlockedManifestSources, unlockedPythonGroups } from "../live/resolution.js";
import { tomlDependencyEntries } from "../live/registry-spellings.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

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
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-nolock-"));
  home = path.join(scratch, "home");
  project = path.join(scratch, "project");
  fs.mkdirSync(home, { recursive: true });
  fs.mkdirSync(project, { recursive: true });
  sent = [];
  setEnv("HOME", home);
  setEnv("USERPROFILE", home);
  setEnv("APPDATA", path.join(home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(home, "AppData", "Local"));
  setEnv("XDG_CONFIG_HOME", undefined);
  setEnv("XDG_CONFIG_DIRS", path.join(home, "xdg-none"));
  setEnv("ProgramData", path.join(home, "ProgramData"));
  setEnv("VIRTUAL_ENV", undefined);
  setEnv("PIP_CONFIG_FILE", undefined);
  setEnv("PIP_INDEX_URL", undefined);
  setEnv("PIP_EXTRA_INDEX_URL", undefined);
  setEnv("GOPROXY", undefined);
  setEnv("GOPRIVATE", undefined);
  setEnv("GONOSUMDB", undefined);
  setEnv("GONOPROXY", undefined);
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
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

/** The project's live layer, made the server's. */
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

const npmLock = (deps: Record<string, string>, resolved: (name: string, version: string) => string | undefined) =>
  JSON.stringify({
    name: "app",
    lockfileVersion: 3,
    packages: {
      "": { name: "app", dependencies: deps },
      ...Object.fromEntries(Object.entries(deps).map(([name, version]) => [`node_modules/${name}`, { version, ...(resolved(name, version) ? { resolved: resolved(name, version) } : {}) }])),
    },
  });
const npmProject = (deps: Record<string, string>, resolved: (name: string, version: string) => string | undefined) => ({
  "package.json": JSON.stringify({ name: "app", version: "1.0.0", dependencies: deps }),
  "package-lock.json": npmLock(deps, resolved),
});
const publicNpm = (name: string, version: string) => `https://registry.npmjs.org/${name}/-/${name.split("/").pop()}-${version}.tgz`;
const NPM_CONTROL = npmProject({ lodash: "4.17.20" }, publicNpm);


const CARGO_PRIVATE = `[package]\nname = "svc"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nserde = "1"\nzq-registry-crate = { version = "1.0.0", registry = "zq" }\nzq-git-crate = { git = "https://git.zq-private.example/zq/zq-git-crate.git" }\n`;
const ask = async (ecosystem: string, names: string[]) => {
  const scan = await call("vulnerability_scan", { include_dev: true });
  const health = await call("dependency_health", {});
  await call("upgrade_planner", {});
  const check = await call("dependency_check", { items: names.map((name) => ({ ecosystem, package: name, to: "1.0.1" })) });
  return { scan, health, check };
};

describe("F15: a Cargo.toml in a subfolder with no Cargo.lock", () => {
  it("its private-registry crate and its git crate are never sent; its public crate is looked up only when asked about", async () => {
    liveFor({ ...NPM_CONTROL, "svc/Cargo.toml": CARGO_PRIVATE, "svc/src/main.rs": "fn main() {}\n", "svc/.cargo/config.toml": '[registries.zq]\nindex = "sparse+https://cargo.zq-private.example/index/"\n' });
    const before = await ask("crates.io", ["zq-registry-crate", "zq-git-crate"]);
    expect(leaks(/zq-(?:registry|git)-crate/i)).toEqual([]);
    expect(before.check).toMatch(/private/);
    // Still a manifest that is only counted: no row for what it declares, no request of its own, the same lead.
    expect(leaks(/serde/)).toEqual([]);
    expect(before.health).not.toMatch(/\\"name\\":\\"serde\\"/);
    expect(before.scan).toMatch(/1 manifest below the root has no lockfile \(svc\/Cargo\.toml\)/);
    // The npm project above is checked, and the public crate is when asked about by name.
    expect(leaks(/lodash/).length).toBeGreaterThan(0);
    await call("dependency_check", { items: [{ ecosystem: "crates.io", package: "serde", to: "1.0.200" }] });
    expect(leaks(/crates\.io\/api\/v1\/crates\/serde/).length).toBeGreaterThan(0);
  });

  it("the same with no registry defined anywhere (the name `zq` alone says it is not crates.io)", async () => {
    liveFor({ ...NPM_CONTROL, "svc/Cargo.toml": CARGO_PRIVATE });
    await ask("crates.io", ["zq-registry-crate", "zq-git-crate"]);
    expect(leaks(/zq-(?:registry|git)-crate/i)).toEqual([]);
  });

  it("a dependency written into that manifest later is withheld from the next call on", async () => {
    liveFor({ ...NPM_CONTROL, "svc/Cargo.toml": '[package]\nname = "svc"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1"\n' });
    // Before: nothing says where this name comes from, so it is looked up, and that answer is kept for this reading.
    await ask("crates.io", ["zq-registry-crate"]);
    expect(leaks(/zq-registry-crate/i).length).toBeGreaterThan(0);
    sent.length = 0;
    fs.writeFileSync(path.join(project, "svc", "Cargo.toml"), CARGO_PRIVATE);
    await ask("crates.io", ["zq-registry-crate", "zq-git-crate"]);
    expect(leaks(/zq-(?:registry|git)-crate/i)).toEqual([]);
    // And taken out again, it is looked up again.
    fs.writeFileSync(path.join(project, "svc", "Cargo.toml"), '[package]\nname = "svc"\nversion = "0.1.0"\n\n[dependencies]\nserde = "1.0"\n');
    await ask("crates.io", ["zq-registry-crate"]);
    expect(leaks(/zq-registry-crate/i).length).toBeGreaterThan(0);
    // Three whole calls in one test, 3.7 s here. On CI's Windows runner of 2026-12-27 (run 52004228751) this file took
    // 61.8 s where it had taken 14 to 15 s on the two runs before, and this test met the 20 s default.
  }, 60_000);

  it("a workspace member under a root Cargo.lock is not such a manifest", () => {
    writeFiles(project, {
      "Cargo.toml": '[workspace]\nmembers = ["crates/*"]\n',
      "Cargo.lock": 'version = 3\n\n[[package]]\nname = "a"\nversion = "0.1.0"\ndependencies = ["b"]\n\n[[package]]\nname = "b"\nversion = "0.1.0"\n',
      "crates/a/Cargo.toml": '[package]\nname = "a"\nversion = "0.1.0"\n\n[dependencies]\nb = { path = "../b" }\n',
      "crates/b/Cargo.toml": '[package]\nname = "b"\nversion = "0.1.0"\n',
    });
    const { entries, discovery } = scanProjectTree(project);
    const groups = treeResolutionGroups(entries);
    expect(unlockedManifestSources(project, discovery?.unlockedManifests ?? [], groups)).toEqual({ entries: [], unread: [], files: [] });
    expect(groups.filter((g) => g.language === "rust").map((g) => path.relative(project, g.dir))).toEqual([""]);
  });
});

describe("F15: a package.json in a subfolder with no lockfile", () => {
  it("a dependency taken from a git URL is never sent; a registry dependency beside it is looked up only when asked about", async () => {
    liveFor({ ...NPM_CONTROL, "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-git-lib": "git+https://git.zq-private.example/zq/zq-git-lib.git", "zq-path-lib": "file:../libs/zq-path-lib" } }) });
    const before = await ask("npm", ["zq-git-lib", "zq-path-lib"]);
    expect(leaks(/zq-(?:git|path)-lib/i)).toEqual([]);
    expect(leaks(/registry\.npmjs\.org\/ms\b/)).toEqual([]);
    expect(before.scan).toMatch(/1 manifest below the root has no lockfile \(svc\/package\.json\)/);
    await call("dependency_check", { items: [{ ecosystem: "npm", package: "ms", to: "2.1.3" }] });
    expect(leaks(/registry\.npmjs\.org\/ms\b/).length).toBeGreaterThan(0);
  });

  it("it is no group: the walk's groups and the sentence the tools lead with are as before", () => {
    writeFiles(project, { ...NPM_CONTROL, "tools/gen/package.json": JSON.stringify({ name: "gen", version: "1.0.0", dependencies: { ms: "^2.0.0" } }) });
    const { entries, discovery } = scanProjectTree(project);
    const groups = treeResolutionGroups(entries);
    expect([...groups, ...unlockedPythonGroups(project, discovery?.unlockedManifests ?? [], groups)].map((g) => path.relative(project, g.dir))).toEqual([""]);
    expect(unlockedManifestSources(project, discovery?.unlockedManifests ?? [], groups)).toEqual({ entries: [], unread: [], files: [path.join(project, "tools", "gen", "package.json")] });
  });
});

describe("F15: a name a lockfile of the project installs from the public registry, which a manifest with no lockfile takes from elsewhere", () => {
  // The rule that was there before F15 comes first (privateReasonExactOne): a name this project also installs from
  // the public registry is public, "a git fork of serde beside serde itself: asking about it reveals nothing". So the
  // lockfile's copy is checked, with the rest of the lockfile, and the request guard refuses nothing: were the
  // manifest's source to win here, the guard would refuse the scan's batch whole, and every public dependency of the
  // lockfile would come back NOT CHECKED. (Written 2026-12-27, when the mutant CL49 survived: the scan's step that
  // takes out what the guard would refuse cannot meet such a name, so the mutant changes nothing and was dropped.)
  it("the lockfile's copy is checked with the rest of the lockfile, and nothing is refused", async () => {
    // Names no other test of this file asks about: an answer already held for one is not asked for again.
    const root = npmProject({ "is-odd": "3.0.1", "zq-shared-name": "1.0.0" }, publicNpm);
    liveFor({ ...root, "svc/package.json": JSON.stringify({ name: "svc", version: "1.0.0", dependencies: { "zq-shared-name": "git+https://git.zq-private.example/zq/shared.git", "zq-only-here": "git+https://git.zq-private.example/zq/only.git" } }) });
    const scan = await call("vulnerability_scan", { include_dev: true });
    const batch = sent.find((line) => line.includes("/v1/querybatch")) ?? "";
    expect(batch).toContain('"name":"is-odd"');
    expect(batch).toContain('"name":"zq-shared-name"');
    expect(scan).toContain('\\"total_dependencies_scanned\\":2');
    expect(scan).toContain('\\"osv_answers_complete\\":true');
    // The name only the manifest holds is still withheld, in the same project.
    await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-only-here", to: "1.0.0" }] });
    expect(leaks(/zq-only-here/i)).toEqual([]);
  });
});

describe("F15: a manifest whose every dependency is in a spelling the scanner does not name", () => {
  const POETRY_SOURCE = '[[tool.poetry.source]]\nname = "zq"\nurl = "https://pypi.zq-private.example/simple/"\npriority = "explicit"\n';
  const cases: Array<[string, string, string, Record<string, string>]> = [
    ["Cargo [dependencies.<name>] table", "crates.io", "zq-table-crate", { "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies.zq-table-crate]\nversion = "1.0.0"\nregistry = "zq"\n' }],
    ["Cargo [dev_dependencies]", "crates.io", "zq-table-crate", { "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dev_dependencies]\nzq-table-crate = { version = "1.0.0", registry = "zq" }\n' }],
    ["Cargo dotted keys at the root", "crates.io", "zq-table-crate", { "Cargo.toml": 'dependencies.zq-table-crate.version = "1.0.0"\ndependencies.zq-table-crate.git = "https://git.zq-private.example/zq/c.git"\n\n[package]\nname = "app"\nversion = "0.1.0"\n' }],
    ["Poetry [tool.poetry.dependencies.<name>] table", "PyPI", "zq-table-pkg", { "pyproject.toml": `[tool.poetry]\nname = "app"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "^3.11"\n\n[tool.poetry.dependencies.zq-table-pkg]\nversion = "1.0.0"\nsource = "zq"\n\n${POETRY_SOURCE}` }],
    ["Poetry [tool.poetry] dependencies = { .. }", "PyPI", "zq-table-pkg", { "pyproject.toml": `[tool.poetry]\nname = "app"\nversion = "0.1.0"\ndependencies = { python = "^3.11", zq-table-pkg = { version = "1.0.0", source = "zq" } }\n\n${POETRY_SOURCE}` }],
    ["Poetry git source in a table", "PyPI", "zq-table-pkg", { "pyproject.toml": '[tool.poetry]\nname = "app"\nversion = "0.1.0"\n\n[tool.poetry.dependencies.zq-table-pkg]\ngit = "https://git.zq-private.example/zq/p.git"\n' }],
  ];
  for (const [label, ecosystem, name, files] of cases) {
    it(`${label}: in the project's own folder, the name is never sent`, async () => {
      liveFor(files);
      await ask(ecosystem, [name]);
      await call("what_should_i_know", { task: `upgrade ${name}` });
      expect(leaks(/zq-table/i)).toEqual([]);
    });
    it(`${label}: in a subfolder, the name is never sent`, async () => {
      liveFor({ ...NPM_CONTROL, ...Object.fromEntries(Object.entries(files).map(([file, content]) => [`svc/${file}`, content])) });
      await ask(ecosystem, [name]);
      expect(leaks(/zq-table/i)).toEqual([]);
      expect(leaks(/lodash/).length).toBeGreaterThan(0);
    });
  }

  it("a pyproject.toml that only configures tools is no Python project", () => {
    writeFiles(project, { ...NPM_CONTROL, "pyproject.toml": '[tool.black]\nline-length = 100\n\n[tool.ruff]\nselect = ["E"]\n' });
    const { entries, discovery } = scanProjectTree(project);
    const groups = treeResolutionGroups(entries);
    expect([...groups, ...unlockedPythonGroups(project, discovery?.unlockedManifests ?? [], groups)].map((g) => g.language)).toEqual(["npm"]);
  });
});

describe("F15: dependencies counted in every TOML spelling (tomlDependencyEntries)", () => {
  const cargo: Array<[string, number]> = [
    ['[dependencies]\nserde = "1"\n', 1],
    ['[dependencies.serde]\nversion = "1"\nfeatures = ["derive"]\n\n[dependencies.tokio]\nversion = "1"\n', 2],
    ['[dev_dependencies]\nserde = "1"\n', 1],
    ['["dependencies"]\nserde = "1"\n', 1],
    ['dependencies.serde.version = "1"\n', 1],
    ['[workspace]\ndependencies = { serde = "1", tokio = { version = "1" } }\n', 2],
    ['[target."cfg(unix)".dependencies]\nlibc = "0.2"\n', 1],
    ['[package]\nname = "app"\nversion = "0.1.0"\n', 0],
    ['[package.metadata.dependencies]\nnot-one = "1"\n', 0],
    ['[dependencies\nserde = "1"\n', 0],
  ];
  for (const [content, count] of cargo) it(`Cargo.toml ${JSON.stringify(content)}: ${count}`, () => expect(tomlDependencyEntries(content, "cargo")).toBe(count));
  const pyproject: Array<[string, number]> = [
    ['[tool.poetry.dependencies]\npython = "^3.11"\n', 0],
    ['[tool.poetry.dependencies]\npython = "^3.11"\nrequests = "2"\n', 1],
    ['[tool.poetry.dependencies.requests]\nversion = "2"\n', 1],
    ['[tool.poetry.group.dev.dependencies.pytest]\nversion = "8"\n', 1],
    ['[tool.poetry]\ndependencies = { requests = "2" }\n', 1],
    ['[tool.uv.sources]\nrequests = { index = "corp" }\n', 1],
    ['[tool.black]\nline-length = 100\n', 0],
  ];
  for (const [content, count] of pyproject) it(`pyproject.toml ${JSON.stringify(content)}: ${count}`, () => expect(tomlDependencyEntries(content, "pyproject")).toBe(count));
});
