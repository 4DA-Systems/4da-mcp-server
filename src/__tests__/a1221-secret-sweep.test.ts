// SPDX-License-Identifier: Apache-2.0
/**
 * Review 8, B2 / S3 (2026-12-21): what an answer shows of a location goes through one choke point
 * (private-configs.ts envSetting, envHostLabel, fileLocationLabel; registry-env.ts shownRegistry).
 * - A value read from this server's environment: its host only, the variable named. Nothing else of it.
 * - A value written in a file: as sourceLabel shows it (no credentials, query or fragment); a path in it may
 *   appear as written.
 * Before the fix a URL in PIP_CONSTRAINT / PIP_REQUIREMENT (and pip.ini `constraint=` / `requirement=`) was
 * shown whole, userinfo included, in `private_dependency_list.why`, the reasons of six tools and the check
 * ledger (check-ledger.jsonl), and PIP_FIND_LINKS=<folder> answered with an empty place.
 *
 * Every registry, index, constraint and proxy setting the readers know gets a unique token in its userinfo,
 * its path and its query, in a file or a variable. All seven tools are called (vulnerability_scan,
 * dependency_check, dependency_health, upgrade_planner, upgrade_impact, what_should_i_know, ecosystem_pulse),
 * and every answer AND every file under FOURDA_MCP_HOME (the check ledger, caches) is searched for each token.
 * A path token written in a FILE may appear; nothing from the environment may appear except hosts. No
 * request may name a made-up package or hold a token.
 *
 * Every request goes to a stubbed fetch: nothing leaves the process. Private names and hosts carry `zq`.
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

/** The tokens: in the userinfo (user and password), the path and the query of every location. */
const USER = "zqUSERtok31";
const PASS = "zqPASStok47";
const PATHT = "zqPATHtok59";
const QUERY = "zqQUERYtok83";
/** A location with every token: `https://USER:PASS@<host>/PATHT/simple?k=QUERY`. */
const loc = (host: string, rest = "simple") => `https://${USER}:${PASS}@${host}/${PATHT}/${rest}?k=${QUERY}`;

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
const write = (root: string, files: Record<string, string>) => {
  for (const [file, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, file)), { recursive: true });
    fs.writeFileSync(path.join(root, file), content);
  }
};

beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
afterAll(() => {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-sweep-")));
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
  setEnv("PREFIX", path.join(home, "no-prefix"));
  setEnv("VIRTUAL_ENV", undefined);
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  setEnv("UV_NO_CONFIG", "1");
  for (const key of Object.keys(process.env)) if (/^(?:npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|uv_extra|uv_find|cargo_registries_)/i.test(key)) setEnv(key, undefined);
  for (const key of ["FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "GOPROXY", "GOPRIVATE", "PIPENV_PYPI_MIRROR", "PDM_PYPI_URL", "ZQ_IDX"]) setEnv(key, undefined);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const url = String(input);
      const body = typeof init?.body === "string" ? init.body : "";
      sent.push(`${url} ${body}`);
      const u = new URL(url);
      if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") return json({ results: (JSON.parse(body) as { queries: unknown[] }).queries.map(() => ({ vulns: [] })) });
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
    // Windows: the server's cache database may still be open; left for the OS temp cleaner.
  }
});

const NPM = { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0", "@zqcorp/ui": "1.0.0" } }) };
/** A project whose only made-up names are in the scope a scope rule covers (the unscoped ones are public under it). */
const NPM_SCOPED = { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "@zqcorp/ui": "1.0.0", ms: "2.1.3" } }) };
const PY = { "requirements.txt": "zqxpy-core==1.0.0\nsix==1.16.0\n" };
const CARGO = {
  "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nzq-serde = "1"\n',
  "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["zq-serde"]\n\n[[package]]\nname = "zq-serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
};
const GO = { "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/zqcorp/lib v1.0.0\n", "go.sum": "github.com/zqcorp/lib v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngithub.com/zqcorp/lib v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" };

type Eco = "npm" | "PyPI" | "crates.io" | "Go";
interface Layout {
  name: string;
  /** Project files, home files, variables. */
  files?: Record<string, string>;
  home?: Record<string, string>;
  env?: Record<string, string>;
  ecosystem: Eco;
  /** Where the tokens are: a file (its path token may be shown) or the environment (nothing but the host). */
  origin: "file" | "environment";
  /** The name asked about (a scope rule covers only its scope). */
  probe?: string;
}

const P = "pypi.zqcorp.dev";
const N = "npm.zqcorp.dev";
const PLAYOUTS: Layout[] = [
  // npm, files
  { name: ".npmrc registry=", files: { ...NPM, ".npmrc": `registry=${loc(N, "npm/")}\n` }, ecosystem: "npm", origin: "file" },
  { name: ".npmrc @scope:registry=", probe: "@zqcorp/newlib", files: { ...NPM_SCOPED, ".npmrc": `@zqcorp:registry=${loc(N, "npm/")}\n` }, ecosystem: "npm", origin: "file" },
  { name: ".npmrc registry= under a [section] (the net)", files: { ...NPM, ".npmrc": `[zq]\nregistry=${loc(N, "npm/")}\n` }, ecosystem: "npm", origin: "file" },
  { name: "the user's .npmrc registry=", files: NPM, home: { ".npmrc": `registry=${loc(N, "npm/")}\n` }, ecosystem: "npm", origin: "file" },
  { name: ".yarnrc.yml npmRegistryServer", files: { ...NPM, ".yarnrc.yml": `npmRegistryServer: "${loc(N, "npm/")}"\n` }, ecosystem: "npm", origin: "file" },
  { name: ".yarnrc.yml npmScopes", probe: "@zqcorp/newlib", files: { ...NPM_SCOPED, ".yarnrc.yml": `npmScopes:\n  zqcorp:\n    npmRegistryServer: "${loc(N, "npm/")}"\n` }, ecosystem: "npm", origin: "file" },
  { name: "Yarn 1 .yarnrc registry", files: { ...NPM, ".yarnrc": `registry "${loc(N, "npm/")}"\n` }, ecosystem: "npm", origin: "file" },
  { name: "bunfig.toml [install] registry", files: { ...NPM, "bunfig.toml": `[install]\nregistry = "${loc(N, "npm/")}"\n` }, ecosystem: "npm", origin: "file" },
  { name: "pnpm-workspace.yaml registry", files: { ...NPM, "pnpm-workspace.yaml": `registry: ${loc(N, "npm/")}\n` }, ecosystem: "npm", origin: "file" },
  // npm, variables
  { name: "npm_config_registry", files: NPM, env: { npm_config_registry: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "npm_config_@zqcorp:registry", probe: "@zqcorp/newlib", files: NPM_SCOPED, env: { "npm_config_@zqcorp:registry": loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "YARN_NPM_REGISTRY_SERVER", files: NPM, env: { YARN_NPM_REGISTRY_SERVER: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "YARN_NPM__REGISTRY__SERVER", files: NPM, env: { YARN_NPM__REGISTRY__SERVER: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "YARN_REGISTRY", files: NPM, env: { YARN_REGISTRY: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "BUN_CONFIG_REGISTRY", files: NPM, env: { BUN_CONFIG_REGISTRY: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  { name: "pnpm_config_registry (the net)", files: NPM, env: { pnpm_config_registry: loc(N, "npm/") }, ecosystem: "npm", origin: "environment" },
  // PyPI, files
  { name: "pip.ini index-url", files: PY, home: { "AppData/Roaming/pip/pip.ini": `[global]\nindex-url = ${loc(P)}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pip.ini extra-index-url", files: PY, home: { "AppData/Roaming/pip/pip.ini": `[global]\nextra-index-url = ${loc(P)}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pip.ini find-links", files: PY, home: { "AppData/Roaming/pip/pip.ini": `[global]\nfind-links = ${loc(P, "wheels/")}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pip.ini constraint (a URL)", files: PY, home: { "AppData/Roaming/pip/pip.ini": `[install]\nconstraint = ${loc(P, "c.txt")}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pip.ini requirement (a URL)", files: PY, home: { "AppData/Roaming/pip/pip.ini": `[install]\nrequirement = ${loc(P, "r.txt")}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "a virtualenv's pip.ini index-url", files: { ...PY, ".venv/pyvenv.cfg": "home = /usr/bin\n", ".venv/pip.ini": `[global]\nindex-url = ${loc(P)}\n`, ".venv/pip.conf": `[global]\nindex-url = ${loc(P)}\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "requirements --index-url", files: { "requirements.txt": `--index-url ${loc(P)}\nzqxpy-core==1.0.0\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "requirements --extra-index-url", files: { "requirements.txt": `--extra-index-url ${loc(P)}\nzqxpy-core==1.0.0\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "requirements --find-links", files: { "requirements.txt": `--find-links ${loc(P, "wheels/")}\nzqxpy-core==1.0.0\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "requirements -c <URL>", files: { "requirements.txt": `-c ${loc(P, "c.txt")}\nzqxpy-core==1.0.0\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pyproject.toml [tool.uv] index-url", files: { ...PY, "pyproject.toml": `[tool.uv]\nindex-url = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pyproject.toml [[tool.uv.index]]", files: { ...PY, "pyproject.toml": `[[tool.uv.index]]\nname = "zq"\nurl = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pyproject.toml Poetry source", files: { ...PY, "pyproject.toml": `[[tool.poetry.source]]\nname = "zq"\nurl = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pyproject.toml PDM source", files: { ...PY, "pyproject.toml": `[[tool.pdm.source]]\nname = "zq"\nurl = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "pyproject.toml pixi index-url (the net)", files: { ...PY, "pyproject.toml": `[tool.pixi.pypi-options]\nindex-url = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "uv.toml index-url", files: { ...PY, "uv.toml": `index-url = "${loc(P)}"\n` }, ecosystem: "PyPI", origin: "file" },
  { name: "Pipfile [[source]]", files: { Pipfile: `[[source]]\nname = "zq"\nurl = "${loc(P)}"\n\n[packages]\nzqxpy-core = "==1.0.0"\n` }, ecosystem: "PyPI", origin: "file" },
  // PyPI, variables
  { name: "PIP_INDEX_URL", files: PY, env: { PIP_INDEX_URL: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIP_EXTRA_INDEX_URL", files: PY, env: { PIP_EXTRA_INDEX_URL: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIP_FIND_LINKS (a URL)", files: PY, env: { PIP_FIND_LINKS: loc(P, "wheels/") }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIP_FIND_LINKS (a local folder)", files: PY, env: { PIP_FIND_LINKS: `/srv/${PATHT}/wheels` }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIP_CONSTRAINT (a URL)", files: PY, env: { PIP_CONSTRAINT: loc(P, "c.txt") }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIP_REQUIREMENT (a URL)", files: PY, env: { PIP_REQUIREMENT: loc(P, "r.txt") }, ecosystem: "PyPI", origin: "environment" },
  { name: "UV_INDEX_URL", files: PY, env: { UV_INDEX_URL: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "UV_DEFAULT_INDEX", files: PY, env: { UV_DEFAULT_INDEX: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "UV_INDEX", files: PY, env: { UV_INDEX: `zq=${loc(P)}` }, ecosystem: "PyPI", origin: "environment" },
  { name: "UV_EXTRA_INDEX_URL", files: PY, env: { UV_EXTRA_INDEX_URL: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "UV_FIND_LINKS", files: PY, env: { UV_FIND_LINKS: loc(P, "wheels/") }, ecosystem: "PyPI", origin: "environment" },
  { name: "PIPENV_PYPI_MIRROR", files: PY, env: { PIPENV_PYPI_MIRROR: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "PDM_PYPI_URL", files: PY, env: { PDM_PYPI_URL: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  { name: "a requirements --index-url ${ZQ_IDX} expanded from the environment", files: { "requirements.txt": "--index-url ${ZQ_IDX}\nzqxpy-core==1.0.0\n" }, env: { ZQ_IDX: loc(P) }, ecosystem: "PyPI", origin: "environment" },
  // Cargo
  { name: ".cargo/config.toml [source] registry", files: { ...CARGO, ".cargo/config.toml": `[source.crates-io]\nreplace-with = "zqcorp"\n[source.zqcorp]\nregistry = "sparse+${loc("cargo.zqcorp.dev", "index/")}"\n` }, ecosystem: "crates.io", origin: "file" },
  { name: ".cargo/config.toml [registries] index", files: { ...CARGO, ".cargo/config.toml": `[source.crates-io]\nreplace-with = "zqcorp"\n[registries.zqcorp]\nindex = "sparse+${loc("cargo.zqcorp.dev", "index/")}"\n` }, ecosystem: "crates.io", origin: "file" },
  { name: "CARGO_REGISTRIES_ZQCORP_INDEX", files: { ...CARGO, ".cargo/config.toml": '[source.crates-io]\nreplace-with = "zqcorp"\n' }, env: { CARGO_REGISTRIES_ZQCORP_INDEX: `sparse+${loc("cargo.zqcorp.dev", "index/")}` }, ecosystem: "crates.io", origin: "environment" },
  // Go
  { name: "GOPROXY", files: GO, env: { GOPROXY: `${loc("goproxy.zqcorp.dev", "")},direct` }, ecosystem: "Go", origin: "environment" },
  { name: "GOPROXY in the go env file", files: GO, home: { "goenv": `GOPROXY=${loc("goproxy.zqcorp.dev", "")},direct\n` }, env: { GOENV: "" }, ecosystem: "Go", origin: "file" },
];

const PROBE: Record<Eco, string> = { npm: "zq-newlib", PyPI: "zqxpy-new", "crates.io": "zqnew-crate", Go: "github.com/zqcorp/newmod" };

/** Every file under `dir` that holds `needle`, as paths relative to it. */
function filesHolding(dir: string, needle: string, out: string[] = [], root = dir): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) filesHolding(p, needle, out, root);
    else {
      try {
        if (fs.readFileSync(p).includes(needle)) out.push(path.relative(root, p));
      } catch {
        // Locked (the open cache database): its pages were flushed or it holds nothing new.
      }
    }
  }
  return out;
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

describe("review 8 S3: no answer, and no file of the server's home, shows any part of a location but what may be shown", () => {
  for (const layout of PLAYOUTS) {
    it(`${layout.name} (${layout.origin})`, async () => {
      write(project, layout.files ?? {});
      write(home, layout.home ?? {});
      for (const [k, v] of Object.entries(layout.env ?? {})) setEnv(k, v === "" ? path.join(home, "goenv") : v);
      const live = new LiveIntelligence(null);
      const { entries, discovery } = scanProjectTree(project);
      live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
      setLiveIntelligence(live);
      const eco = layout.ecosystem;
      const probe = layout.probe ?? PROBE[eco];
      // The setting is read: the ecosystem (or the scope) is withheld.
      const why = live.registryPrivate(eco) ?? live.lookupPrivateReason(eco, eco === "npm" ? "@zqcorp/ui" : PROBE[eco]) ?? "";
      expect(why, "withheld").not.toBe("");
      const answers = [
        await call("vulnerability_scan", { include_dev: true }),
        await call("dependency_check", { items: [{ ecosystem: eco, package: probe, to: "1.0.0" }] }),
        await call("dependency_health", {}),
        await call("upgrade_planner", {}),
        await call("upgrade_impact", { package: probe, ecosystem: eco, to_version: "2.0.0" }),
        await call("what_should_i_know", { task: `add ${probe} to the project` }),
        await call("ecosystem_pulse", {}),
        why,
        live.getRegistryNotice() ?? "",
        ...live.getPrivateDependencies().map((p) => p.why),
      ];
      // Never shown: credentials and the query, from anywhere; the path too when the value came from the environment.
      const never = [USER, PASS, QUERY, ...(layout.origin === "environment" ? [PATHT] : [])];
      for (const token of never) {
        for (const [i, answer] of answers.entries()) expect(answer, `answer ${i} holds ${token}`).not.toContain(token);
        expect(filesHolding(path.join(home, "4da-mcp"), token), `a file of the server's home holds ${token}`).toEqual([]);
      }
      // Nothing that leaves the process holds a token or names a made-up package.
      for (const token of [USER, PASS, QUERY, PATHT]) expect(sent.filter((s) => s.includes(token))).toEqual([]);
      expect(sent.filter((s) => /zq/i.test(decodeURIComponent(s)))).toEqual([]);
    }, 60_000);
  }
});
