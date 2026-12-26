// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), the MAJOR: a registry written with a variable is expanded from the server's
 * environment (a8ddcdd), and before the fix the expanded URL's path was repeated in the answers.
 *
 * Registries that carry a credential in the URL PATH are common: Gemfury's npm and PyPI endpoints are
 * `https://npm.fury.io/<TOKEN>/<user>/`, Cloudsmith's entitlement URLs `https://dl.cloudsmith.io/<TOKEN>/
 * <org>/<repo>/...`. Keeping the token out of the file is exactly why one writes
 * `registry=https://npm-proxy.fury.io/${FURY_TOKEN}/acme/`. Before the fix judgeRegistry handed back the
 * EXPANDED reading and noteDefault / cargoConfigPrivate passed it to sourceLabel, which keeps the path: the
 * token went into every answer that withholds an npm name (vulnerability_scan, dependency_check, ...), and
 * from there into the agent's transcript. The answer names the setting as written and the host, and says
 * the variable was read from this server's environment; never a value read from it beyond its host.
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
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz5-secret-")));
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
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("NPM_CONFIG_USERCONFIG", undefined);
  setEnv("ZQ_FURY_TOKEN", SECRET);
  vi.stubGlobal(
    "fetch",
    vi.fn(async (input: string, init?: RequestInit) => {
      const url = String(input);
      sent.push(`${url} ${typeof init?.body === "string" ? init.body : ""}`);
      const u = new URL(url);
      if (u.hostname === "api.osv.dev" && u.pathname === "/v1/querybatch") {
        const { queries } = JSON.parse(String(init?.body)) as { queries: unknown[] };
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

const NPM_PROJECT = { "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0" } }) };

describe("review 5: a credential read from the environment is never repeated in an answer", () => {
  it(".npmrc registry=https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/ (Gemfury's shape): no answer holds the token", async () => {
    const live = liveFor({ ...NPM_PROJECT, ".npmrc": "registry=https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/\n" });
    const why = live.registryPrivate("npm") ?? "";
    const answers = [await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] }), await call("vulnerability_scan", { include_dev: true }), await call("dependency_health", {})];
    expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
    expect(why).toMatch(/npm\.zqcorp\.dev/);
    expect(why).not.toContain(SECRET);
    for (const a of answers) expect(a).not.toContain(SECRET);
  });

  it(".yarnrc.yml npmRegistryServer with the token as a variable: no answer holds the token", async () => {
    const live = liveFor({ ...NPM_PROJECT, ".yarnrc.yml": 'npmRegistryServer: "https://npm.zqcorp.dev/${ZQ_FURY_TOKEN}/acme/"\n' });
    expect(live.registryPrivate("npm") ?? "").not.toContain(SECRET);
    expect(await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] })).not.toContain(SECRET);
  });

  it("CARGO_REGISTRIES_<NAME>_INDEX with a Cloudsmith-style token in the path: no answer holds the token", async () => {
    setEnv("CARGO_REGISTRIES_ZQCORP_INDEX", `sparse+https://dl.zqcorp.dev/${SECRET}/org/repo/cargo/`);
    const live = liveFor({
      ".cargo/config.toml": '[source.crates-io]\nreplace-with = "zqcorp"\n',
      "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nzq-serde = "1"\n',
      "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["zq-serde"]\n\n[[package]]\nname = "zq-serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    });
    expect(live.registryPrivate("crates.io") ?? "").not.toContain(SECRET);
    expect(await call("dependency_check", { items: [{ ecosystem: "crates.io", package: "zqnew-crate", to: "1.0.0" }] })).not.toContain(SECRET);
  });
});
