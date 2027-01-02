// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20), B1 to B5 and B11: npm default-registry settings that the package manager reads
 * as a PRIVATE registry. Before the fix this server read every one of them as the public registry:
 * `registryPrivate("npm")` was null, and vulnerability_scan and dependency_check sent the made-up names to
 * OSV.dev and registry.npmjs.org (8 requests per layout in the reviewer's recorder run). The correct
 * answer is the control's: private, nothing sent.
 *
 * Each layout was run through the real tool (offline: a local logging server stood for both the registry
 * and the proxy, and the probe package was the public `ms`):
 * - npm 10.9.2 `npm config get registry` read `http://127.0.0.1:9/zqreg/` for the three `.npmrc` cases;
 * - Yarn 4.9.1 `yarn config get npmRegistryServer` read the private URL for the five `.yarnrc.yml` cases;
 * - Bun 1.3.14 `bun install` sent `GET http://127.0.0.1:<port>/zqreg/ms` for the three bunfig.toml cases
 *   and for BUN_CONFIG_REGISTRY;
 * - pnpm 10.34.6 `pnpm config list` named the registry from pnpm's own global rc
 *   (%LOCALAPPDATA%\pnpm\config\rc, or $XDG_CONFIG_HOME/pnpm/rc);
 * - Yarn 1.22.22 `yarn config get registry` read `registry "<url>"` from ~/.yarnrc and the project's
 *   .yarnrc, and YARN_REGISTRY.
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
import { bunfigRegistries } from "../live/private-packages.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const PRIVATE = "https://npm.zqcorp.dev/";
const PUBLIC = "https://registry.npmjs.org/";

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
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-zz5-spell-")));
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
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("NPM_CONFIG_USERCONFIG", undefined);
  setEnv("npm_config_registry", undefined);
  setEnv("BUN_CONFIG_REGISTRY", undefined);
  setEnv("YARN_RC_FILENAME", undefined);
  setEnv("YARN_REGISTRY", undefined);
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

/** An npm project whose lockfile records no tarball URL: only the registry setting says where its names come from. */
const PROJECT = {
  "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0" } }),
  "pnpm-lock.yaml": [
    "lockfileVersion: '9.0'",
    "",
    "importers:",
    "",
    "  .:",
    "    dependencies:",
    "      zq-billing:",
    "        specifier: 1.2.0",
    "        version: 1.2.0",
    "",
    "packages:",
    "",
    "  zq-billing@1.2.0:",
    `    resolution: {integrity: sha512-${"A".repeat(86)}==}`,
    "",
    "snapshots:",
    "",
    "  zq-billing@1.2.0: {}",
    "",
  ].join("\n"),
};

interface Layout {
  name: string;
  files?: Record<string, string>;
  homeFiles?: Record<string, string>;
  env?: Record<string, string>;
}

const LAYOUTS: Layout[] = [
  // npm's ini reader: a `[section]` scopes the keys after it, so the second `registry=` is `zq.registry`.
  { name: ".npmrc: a private registry=, then a [section] holding the public one", files: { ".npmrc": `registry=${PRIVATE}\n[zq]\nregistry=${PUBLIC}\n` } },
  // npm keys are case-sensitive: `REGISTRY` is another key.
  { name: ".npmrc: a private registry=, then REGISTRY= set to the public one", files: { ".npmrc": `registry=${PRIVATE}\nREGISTRY=${PUBLIC}\n` } },
  // ini splits lines on /[\r\n]+/: a file saved with CR-only line ends.
  { name: ".npmrc saved with CR-only line ends", files: { ".npmrc": `registry=${PRIVATE}\rfund=false\r` } },
  // @yarnpkg/parsers parses with js-yaml `json: true`: a repeated key, the last one wins.
  { name: ".yarnrc.yml: npmRegistryServer twice, the private one last", files: { ".yarnrc.yml": `npmRegistryServer: "${PUBLIC}"\nnpmRegistryServer: "${PRIVATE}"\n` } },
  { name: ".yarnrc.yml: the value on the next line", files: { ".yarnrc.yml": `npmRegistryServer:\n  "${PRIVATE}"\n` } },
  { name: ".yarnrc.yml: a quoted key", files: { ".yarnrc.yml": `"npmRegistryServer": "${PRIVATE}"\n` } },
  { name: ".yarnrc.yml: a flow mapping", files: { ".yarnrc.yml": `{npmRegistryServer: "${PRIVATE}"}\n` } },
  { name: ".yarnrc.yml saved with CR-only line ends", files: { ".yarnrc.yml": `enableTelemetry: false\rnpmRegistryServer: "${PRIVATE}"\r` } },
  { name: "bunfig.toml: an [install.registry] table", files: { "bunfig.toml": `[install.registry]\nurl = "${PRIVATE}"\n` } },
  { name: "bunfig.toml: a dotted key registry.url under [install]", files: { "bunfig.toml": `[install]\nregistry.url = "${PRIVATE}"\n` } },
  { name: "bunfig.toml: a root dotted key install.registry", files: { "bunfig.toml": `install.registry = "${PRIVATE}"\n` } },
  { name: "BUN_CONFIG_REGISTRY in the server's environment", env: { BUN_CONFIG_REGISTRY: PRIVATE } },
  { name: "pnpm's own global rc (%LOCALAPPDATA%\\pnpm\\config\\rc)", homeFiles: { "AppData/Local/pnpm/config/rc": `registry=${PRIVATE}\n` } },
  // Yarn 1.22.22: `yarn config set registry <url>` writes `registry "<url>"` to ~/.yarnrc, and
  // `yarn config get registry` reads it back; YARN_REGISTRY is read the same way. Neither is read here.
  { name: "Yarn 1 ~/.yarnrc (what `yarn config set registry` writes)", homeFiles: { ".yarnrc": `registry "${PRIVATE}"\n` } },
  { name: "Yarn 1 project .yarnrc", files: { ".yarnrc": `registry "${PRIVATE}"\n` } },
  { name: "YARN_REGISTRY in the server's environment (Yarn 1)", env: { YARN_REGISTRY: PRIVATE } },
  // Parser differentials (contrived spellings, each confirmed with the real tool):
  // Yarn 4.9.1 decodes the YAML escape \x40 to `@`, so registry.npmjs.org is the userinfo of the private URL.
  { name: ".yarnrc.yml: a YAML escape (\\x40) that makes registry.npmjs.org the userinfo", files: { ".yarnrc.yml": 'npmRegistryServer: "https://registry.npmjs.org\\x40npm.zqcorp.dev/"\n' } },
  // npm 10.9.2 unescapes `\;` in an ini value, so registry.npmjs.org is the userinfo of the private URL.
  { name: ".npmrc: an ini escape (\\;) that makes registry.npmjs.org the userinfo", files: { ".npmrc": "registry=https://registry.npmjs.org\\;@npm.zqcorp.dev/\n" } },
];

describe("review 5: a default npm registry the package manager reads as private is read as public", () => {
  it("control: a plain private registry= is private, and nothing is sent", async () => {
    const live = liveFor({ ...PROJECT, ".npmrc": `registry=${PRIVATE}\n` });
    expect(live.registryPrivate("npm")).toMatch(/npm\.zqcorp\.dev/);
    await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] });
    expect(leaks(/zq/i)).toEqual([]);
  });

  // npm 10.9.2 follows a config-file path set INSIDE an .npmrc: `globalconfig=` in the user's file and
  // `userconfig=` in the project's (`npm config get registry` read the private registry of the file named).
  // The server takes those two paths from the environment only.
  for (const [label, where] of [
    ["the user's .npmrc sets globalconfig= to a file holding a private registry", "user"],
    ["the project's .npmrc sets userconfig= to a file holding a private registry", "project"],
  ] as const) {
    it(`${label}: npm is private, and no request names a private package`, async () => {
      const corp = path.join(scratch, "corp", "npmrc");
      writeFiles(scratch, { "corp/npmrc": `registry=${PRIVATE}\n` });
      const live = where === "user" ? liveFor(PROJECT, { ".npmrc": `globalconfig=${corp}\n` }) : liveFor({ ...PROJECT, ".npmrc": `userconfig=${corp}\n` });
      await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] });
      expect(leaks(/zq/i)).toEqual([]);
      expect(live.registryPrivate("npm")).not.toBeNull();
    });
  }

  // Bun 1.3.14 sent `GET <private>/@types%2fms` for each of these scope spellings (TOML dotted keys).
  it("bunfig.toml scope registries written with TOML dotted keys map the scope", () => {
    expect(bunfigRegistries(`[install.scopes]\n"@zq".url = "${PRIVATE}"\n`, {}).scopes).toEqual(["@zq"]);
    expect(bunfigRegistries(`install.scopes.zq = "${PRIVATE}"\n`, {}).scopes).toEqual(["@zq"]);
    expect(bunfigRegistries(`[install]\nscopes.zq = { url = "${PRIVATE}" }\n`, {}).scopes).toEqual(["@zq"]);
  });

  for (const layout of LAYOUTS) {
    it(`${layout.name}: npm is private, and no request names a private package`, async () => {
      for (const [k, v] of Object.entries(layout.env ?? {})) setEnv(k, v);
      const live = liveFor({ ...PROJECT, ...(layout.files ?? {}) }, layout.homeFiles);
      await call("vulnerability_scan", { include_dev: true });
      await call("dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] });
      expect(leaks(/zq/i)).toEqual([]);
      expect(live.registryPrivate("npm")).not.toBeNull();
    });
  }
});
