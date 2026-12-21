// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), the MAJOR, swept: no answer of any of the seven dependency tools holds any part
 * of a value read from this server's environment beyond its host. Before the fix a registry written as
 * `https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/` (Gemfury's shape) was expanded and shown whole, the
 * token with it, in `private_dependency_list.why` and every reason that withholds a name; the same
 * through `.yarnrc.yml`, CARGO_REGISTRIES_<NAME>_INDEX, and (since 6.3) a variable whose value is the
 * whole URL (npm_config_registry, PIP_INDEX_URL, UV_INDEX_URL, GOPROXY), whose path was shown too.
 *
 * Each layout below puts the token in a registry URL's path in a different place. For each, all seven
 * tools are called (vulnerability_scan, dependency_check, dependency_health, upgrade_planner,
 * upgrade_impact, what_should_i_know, ecosystem_pulse), and no answer, nor any request, holds the token.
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

const SECRET = "zqSECRETtok9f8e7d6c";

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

beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
afterAll(() => {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-sweep-")));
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
  for (const key of ["FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "NPM_CONFIG_USERCONFIG", "npm_config_registry", "PIP_INDEX_URL", "PIP_CONFIG_FILE", "UV_INDEX_URL", "GOPROXY", "GOPRIVATE", "CARGO_REGISTRIES_ZQCORP_INDEX", "BUN_CONFIG_REGISTRY", "YARN_NPM_REGISTRY_SERVER"]) setEnv(key, undefined);
  setEnv("ZQ_FURY_TOKEN", SECRET);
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
    // Windows: left for the OS temp cleaner.
  }
});

const NPM_PROJECT = { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0", ms: "2.1.3" } }) };
const PY_PROJECT = { "requirements.txt": "zqxpy-core==1.0.0\nsix==1.16.0\n" };
const CARGO_PROJECT = {
  ".cargo/config.toml": '[source.crates-io]\nreplace-with = "zqcorp"\n',
  "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nzq-serde = "1"\n',
  "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["zq-serde"]\n\n[[package]]\nname = "zq-serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
};
const GO_PROJECT = { "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/zqcorp/lib v1.0.0\n", "go.sum": "github.com/zqcorp/lib v1.0.0 h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\ngithub.com/zqcorp/lib v1.0.0/go.mod h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n" };

interface Layout {
  name: string;
  files: Record<string, string>;
  env?: Record<string, string>;
  ecosystem: "npm" | "PyPI" | "crates.io" | "Go";
  probe: string;
  /**
   * What the reason names the registry by. Audit 2026-12-22 (S4): a file that writes the whole URL as a variable
   * (`registry=${ZQ_CORP_NPM}`) is named by the setting as written and the variable, never by the host the
   * variable holds (until then every layout expected `zqcorp.dev`: the file chooses where the variable stands).
   */
  shown?: RegExp;
}

const LAYOUTS: Layout[] = [
  { name: ".npmrc registry= with the token in its path as a variable", files: { ...NPM_PROJECT, ".npmrc": "registry=https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/\n" }, ecosystem: "npm", probe: "zq-newlib" },
  { name: ".npmrc registry= that is wholly a variable", files: { ...NPM_PROJECT, ".npmrc": "registry=${ZQ_CORP_NPM}\n" }, env: { ZQ_CORP_NPM: `https://npm.zqcorp.dev/${SECRET}/acme/` }, ecosystem: "npm", probe: "zq-newlib", shown: /^npm installs it from \$\{ZQ_CORP_NPM\} \(.*ZQ_CORP_NPM was read from this server's environment\)/ },
  { name: ".npmrc under a [section] (the net) with the token as a variable", files: { ...NPM_PROJECT, ".npmrc": "[zq]\nregistry=https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/\n" }, ecosystem: "npm", probe: "zq-newlib" },
  { name: ".yarnrc.yml npmRegistryServer with the token as a variable", files: { ...NPM_PROJECT, ".yarnrc.yml": 'npmRegistryServer: "https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/"\n' }, ecosystem: "npm", probe: "zq-newlib" },
  { name: "bunfig.toml registry = \"$VAR\"", files: { ...NPM_PROJECT, "bunfig.toml": '[install]\nregistry = "$ZQ_CORP_NPM"\n' }, env: { ZQ_CORP_NPM: `https://npm.zqcorp.dev/${SECRET}/acme/` }, ecosystem: "npm", probe: "zq-newlib", shown: /^npm installs it from \$ZQ_CORP_NPM \(.*ZQ_CORP_NPM was read from this server's environment\)/ },
  { name: "npm_config_registry holding the token in its path", files: NPM_PROJECT, env: { npm_config_registry: `https://npm.zqcorp.dev/${SECRET}/acme/` }, ecosystem: "npm", probe: "zq-newlib" },
  { name: "BUN_CONFIG_REGISTRY holding the token in its path", files: NPM_PROJECT, env: { BUN_CONFIG_REGISTRY: `https://npm.zqcorp.dev/${SECRET}/acme/` }, ecosystem: "npm", probe: "zq-newlib" },
  { name: "PIP_INDEX_URL holding the token in its path", files: PY_PROJECT, env: { PIP_INDEX_URL: `https://pypi.zqcorp.dev/${SECRET}/simple` }, ecosystem: "PyPI", probe: "zqxpy-new" },
  { name: "UV_INDEX_URL holding the token in its path", files: PY_PROJECT, env: { UV_INDEX_URL: `https://pypi.zqcorp.dev/${SECRET}/simple` }, ecosystem: "PyPI", probe: "zqxpy-new" },
  { name: "CARGO_REGISTRIES_<NAME>_INDEX holding the token in its path", files: CARGO_PROJECT, env: { CARGO_REGISTRIES_ZQCORP_INDEX: `sparse+https://dl.zqcorp.dev/${SECRET}/org/repo/cargo/` }, ecosystem: "crates.io", probe: "zqnew-crate" },
  { name: "GOPROXY holding the token in its path", files: GO_PROJECT, env: { GOPROXY: `https://goproxy.zqcorp.dev/${SECRET}/,direct` }, ecosystem: "Go", probe: "github.com/zqcorp/newmod" },
];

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

describe("review 5: no answer of any of the seven tools holds a value read from the environment beyond its host", () => {
  for (const layout of LAYOUTS) {
    it(layout.name, async () => {
      for (const [k, v] of Object.entries(layout.env ?? {})) setEnv(k, v);
      const live = liveFor(layout.files);
      const why = live.registryPrivate(layout.ecosystem) ?? "";
      expect(why, "the ecosystem is withheld").not.toBe("");
      expect(why).toMatch(layout.shown ?? /zqcorp\.dev/);
      // Wholly a variable: nothing of its value, the host included, in the reason or in any answer (S4).
      const valueText = layout.shown ? /zqcorp/i : null;
      if (valueText) expect(why).not.toMatch(valueText);
      const answers = [
        await call("vulnerability_scan", { include_dev: true }),
        await call("dependency_check", { items: [{ ecosystem: layout.ecosystem, package: layout.probe, to: "1.0.0" }] }),
        await call("dependency_health", {}),
        await call("upgrade_planner", {}),
        await call("upgrade_impact", { package: layout.probe, ecosystem: layout.ecosystem, to_version: "2.0.0" }),
        await call("what_should_i_know", { task: `add ${layout.probe} to the project` }),
        await call("ecosystem_pulse", {}),
      ];
      for (const [i, answer] of answers.entries()) expect(answer, `answer ${i}`).not.toContain(SECRET);
      if (valueText) for (const [i, answer] of answers.entries()) expect(answer, `answer ${i}`).not.toMatch(valueText);
      expect(why).not.toContain(SECRET);
      for (const p of live.getPrivateDependencies()) expect(p.why).not.toContain(SECRET);
      expect(live.getRegistryNotice() ?? "").not.toContain(SECRET);
      expect(sent.filter((s) => s.includes(SECRET))).toEqual([]);
      expect(sent.filter((s) => /zq/i.test(decodeURIComponent(s)))).toEqual([]);
    });
  }
});
