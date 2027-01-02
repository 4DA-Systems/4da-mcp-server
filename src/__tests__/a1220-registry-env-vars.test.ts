// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-20, L1: a default npm registry written as a variable was dropped.
 *
 * `registry=${ZQ_NPM_REGISTRY}` in an `.npmrc` (the project's or the user's), `npmRegistryServer:
 * "${ZQ_NPM_REGISTRY}"` in a `.yarnrc.yml` and `registry = "$ZQ_NPM_REGISTRY"` in a bunfig.toml named
 * no host this server could read, so the setting was dropped and the project read as installing from
 * the public registry: the reproduction sent zq-billing and zq-newlib to api.osv.dev, registry.npmjs.org
 * and hn.algolia.com in 8 requests, against 0 with the URL written out.
 *
 * Now each value is expanded from this server's environment as every tool that reads the file would
 * (registry-env.ts) and judged: a private host makes npm private; a value that still names no host (the
 * variable not set here, a malformed value) fails closed, naming the file; one that expands to the public
 * registry leaves the project public. The same class was looked for in every registry and index setting
 * the rules read (scopes, the npm and Yarn variables, the npm user-configuration path, pip, uv, Poetry,
 * PDM, pipenv, Cargo, Go, and the registries a briefing task sets); each is either shown here to fail
 * closed already or was fixed.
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
import { bunfigRegistries, npmrcPrivateScopes, PrivatePackageRules, yarnrcPrivateScopes } from "../live/private-packages.js";
import { cargoConfigPrivate, npmPathSetting } from "../live/private-configs.js";
import {
  bunNpmrcReading,
  bunUrlReading,
  judgeRegistry,
  npm10Reading,
  npm11Reading,
  NPMRC_READERS,
  pnpmReading,
  unreadRegistryWords,
  yarnLegacyReading,
  yarnReading,
  YARNRC_READERS,
} from "../live/registry-env.js";
import { EnvExpanded } from "../live/env-text.js";
import { screenTask } from "../tools/briefing-task-screen.js";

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
  scratch = fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1220-envreg-"));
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
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(home, ".cargo"));
  setEnv("FOURDA_PUBLIC_MIRRORS", undefined);
  setEnv("FOURDA_PRIVATE_PACKAGES", undefined);
  setEnv("ZQ_NPM_REGISTRY", undefined);
  setEnv("ZQ_INDEX", undefined);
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

const INTEGRITY = `sha512-${"A".repeat(86)}==`;
/** A pnpm lockfile that records no tarball URL: only the registry setting says where zq-billing comes from. */
const PNPM_PROJECT = {
  "package.json": JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0" } }),
  "pnpm-lock.yaml": [
    "lockfileVersion: '9.0'",
    "",
    "settings:",
    "  autoInstallPeers: true",
    "  excludeLinksFromLockfile: false",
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
    `    resolution: {integrity: ${INTEGRITY}}`,
    "",
    "snapshots:",
    "",
    "  zq-billing@1.2.0: {}",
    "",
  ].join("\n"),
};

/** The five tools the reproduction and the audit name, each made to do its work. */
const TOOLS: Array<[string, Record<string, unknown>]> = [
  ["vulnerability_scan", { include_dev: true }],
  ["dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] }],
  ["dependency_health", {}],
  ["upgrade_planner", {}],
  ["ecosystem_pulse", {}],
];

const LAYOUTS: Array<{ name: string; files?: Record<string, string>; homeFiles?: Record<string, string>; file: RegExp }> = [
  { name: "the project's .npmrc", files: { ".npmrc": "registry=${ZQ_NPM_REGISTRY}\n" }, file: /\.npmrc/ },
  { name: "the user's .npmrc", homeFiles: { ".npmrc": "registry=${ZQ_NPM_REGISTRY}\n" }, file: /\.npmrc/ },
  { name: ".yarnrc.yml npmRegistryServer", files: { ".yarnrc.yml": 'npmRegistryServer: "${ZQ_NPM_REGISTRY}"\n' }, file: /\.yarnrc\.yml/ },
  { name: "bunfig.toml [install] registry", files: { "bunfig.toml": '[install]\nregistry = "$ZQ_NPM_REGISTRY"\n' }, file: /bunfig\.toml/ },
];

describe("L1: a default registry written as a variable is never dropped", () => {
  for (const layout of LAYOUTS) {
    describe(layout.name, () => {
      beforeEach(() => setEnv("NPM_CONFIG_USERCONFIG", undefined));

      it("set to a private registry: no request names a private package, and every answer says private", async () => {
        setEnv("ZQ_NPM_REGISTRY", PRIVATE);
        const live = liveFor({ ...PNPM_PROJECT, ...(layout.files ?? {}) }, layout.homeFiles);
        // Audit 2026-12-22 (S4): the setting as written and the variable's name, never the host the variable holds
        // (until then this line read /npm\.zqcorp\.dev/: the file chooses where the variable stands, so the host is its value).
        expect(live.registryPrivate("npm")).toMatch(/npm installs it from \$\{?ZQ_NPM_REGISTRY\}? \(.*ZQ_NPM_REGISTRY was read from this server's environment\)/);
        expect(live.registryPrivate("npm")).not.toMatch(/npm\.zqcorp\.dev/);
        const answers = Object.fromEntries(await Promise.all(TOOLS.map(async ([tool, args]) => [tool, await call(tool, args)] as const)));
        expect(leaks(/zq/i)).toEqual([]);
        expect(answers.vulnerability_scan).toMatch(/NOT CHECKED \(private\)/);
        expect(answers.dependency_check).toContain('not_checked\\":\\"private');
        for (const [tool, text] of Object.entries(answers)) expect([tool, /npm\.zqcorp\.dev/.test(text)]).toEqual([tool, false]);
      });

      it("not set where this server runs: it fails closed, naming the file and the variable", async () => {
        const live = liveFor({ ...PNPM_PROJECT, ...(layout.files ?? {}) }, layout.homeFiles);
        const why = live.registryPrivate("npm");
        expect(why).toMatch(layout.file);
        expect(why).toMatch(/could not be read as a URL/);
        expect(why).toMatch(/ZQ_NPM_REGISTRY is not set in the environment this server was started in/);
        const answers: Record<string, string> = {};
        for (const [tool, args] of TOOLS) answers[tool] = await call(tool, args);
        expect(leaks(/zq/i)).toEqual([]);
        expect(answers.vulnerability_scan).toMatch(/NOT CHECKED \(private\)/);
        expect(answers.dependency_check).toContain('not_checked\\":\\"private');
        expect(answers.dependency_check).toMatch(/could not be read as a URL/);
      });

      it("set to the public registry: the project is public, and its names are checked", async () => {
        setEnv("ZQ_NPM_REGISTRY", PUBLIC);
        const live = liveFor({ ...PNPM_PROJECT, ...(layout.files ?? {}) }, layout.homeFiles);
        expect(live.registryPrivate("npm")).toBeNull();
        expect(live.getPrivateDependencies()).toEqual([]);
        const scan = await call("vulnerability_scan", { include_dev: true });
        // A name of this layout's own: an earlier test's answer is not in the cache for it.
        const name = `zq-newlib-${LAYOUTS.indexOf(layout)}`;
        const check = await call("dependency_check", { items: [{ ecosystem: "npm", package: name, to: "1.0.0" }] });
        expect(leaks(new RegExp(name)).length).toBeGreaterThan(0);
        expect(scan).not.toMatch(/NOT CHECKED \(private\)/);
        expect(check).not.toContain('not_checked\\":\\"private');
      });
    });
  }

  it("the reproduction's literal URL still reads as before (control)", () => {
    const live = liveFor({ ...PNPM_PROJECT, ".npmrc": `registry=${PRIVATE}\n` });
    expect(live.registryPrivate("npm")).toMatch(/npm installs it from https:\/\/npm\.zqcorp\.dev/);
  });

  it("a malformed value (no scheme) fails closed; the value itself is never repeated", () => {
    const live = liveFor({ ...PNPM_PROJECT, ".npmrc": "registry=zqtoken:s3cret@npm.zqcorp.dev\n" });
    const why = live.registryPrivate("npm") ?? "";
    expect(why).toMatch(/could not be read as a URL/);
    expect(why).not.toMatch(/s3cret|zqtoken/);
  });

  it("a Yarn default that names a private registry is that registry when the variable is not set", () => {
    const live = liveFor({ ...PNPM_PROJECT, ".yarnrc.yml": `npmRegistryServer: "\${ZQ_NPM_REGISTRY:-${PRIVATE}}"\n` });
    expect(live.registryPrivate("npm")).toMatch(/npm\.zqcorp\.dev/);
  });

  it("the npm and Yarn variables: a variable or malformed value fails closed, a public one does not", () => {
    for (const key of ["npm_config_registry", "YARN_NPM_REGISTRY_SERVER"]) {
      setEnv(key, "${ZQ_NPM_REGISTRY}");
      const live = liveFor(PNPM_PROJECT);
      expect(live.registryPrivate("npm"), key).toMatch(new RegExp(`${key}: its registry setting could not be read as a URL`));
      setEnv("ZQ_NPM_REGISTRY", PUBLIC);
      expect(liveFor(PNPM_PROJECT).registryPrivate("npm"), key).toBeNull();
      setEnv("ZQ_NPM_REGISTRY", undefined);
      setEnv(key, "npm.zqcorp.dev");
      expect(liveFor(PNPM_PROJECT).registryPrivate("npm"), key).toMatch(/could not be read as a URL/);
      setEnv(key, undefined);
    }
  });

  it("a change to a variable a registry setting names makes the rules stale", () => {
    writeFiles(project, { ".npmrc": "registry=${ZQ_NPM_REGISTRY}\n" });
    const rules = PrivatePackageRules.read([project], process.env);
    expect(rules.stale()).toBe(false);
    setEnv("ZQ_NPM_REGISTRY", PUBLIC);
    expect(rules.stale()).toBe(true);
    expect(rules.reread().npmRegistryFor(project)).toBeNull();
  });
});

describe("L1: each tool's own expansion rule", () => {
  const env = { A: "https://a.zq.dev/", EMPTY: "" } as NodeJS.ProcessEnv;
  it("npm 10 and 11: ${NAME}, npm 11's ${NAME?}, escapes; an unset variable is not read", () => {
    // Review 5: a reading names the variables it took from the environment (`used`), so an answer never shows more than their host.
    expect(npm10Reading("${A}", env)).toEqual({ value: "https://a.zq.dev/", unset: [], used: ["A"] });
    expect(npm10Reading("${B}", env)).toEqual({ value: null, unset: ["B"] });
    expect(npm10Reading("\\${A}", env).value).toBe("${A}");
    expect(npm10Reading("${B?}", env)).toEqual({ value: null, unset: ["B?"] });
    expect(npm11Reading("x${B?}", env)).toEqual({ value: "x", unset: [] });
    expect(npm11Reading("${A?}", env).value).toBe("https://a.zq.dev/");
    expect(npm11Reading("${B}", env).value).toBeNull();
  });
  it("pnpm: ${NAME-default} and ${NAME:-default}", () => {
    expect(pnpmReading("${B:-https://d.zq.dev/}", env).value).toBe("https://d.zq.dev/");
    expect(pnpmReading("${EMPTY:-https://d.zq.dev/}", env).value).toBe("https://d.zq.dev/");
    expect(pnpmReading("${EMPTY-https://d.zq.dev/}", env).value).toBe("");
    expect(pnpmReading("${A-https://d.zq.dev/}", env).value).toBe("https://a.zq.dev/");
    expect(pnpmReading("${B}", env)).toEqual({ value: null, unset: ["B"] });
  });
  it("Bun: a whole `$NAME` set to more than one character; ${NAME} only in an .npmrc", () => {
    expect(bunUrlReading("$A", env).value).toBe("https://a.zq.dev/");
    expect(bunUrlReading("$A/", env).value).toBe("https://a.zq.dev/");
    expect(bunUrlReading("$B", env)).toEqual({ value: null, unset: ["B"] });
    expect(bunUrlReading("$X", { X: "y" })).toEqual({ value: null, unset: ["X"] });
    expect(bunUrlReading("${A}", env)).toEqual({ value: null, unset: [] });
    expect(bunUrlReading(PRIVATE, env).value).toBe(PRIVATE);
    expect(bunNpmrcReading("${A}", env).value).toBe("https://a.zq.dev/");
    expect(bunNpmrcReading("$A", env).value).toBe("https://a.zq.dev/");
  });
  it("Yarn, current and before 2025-11: defaults, nesting, escapes; an unset or malformed variable is not read", () => {
    expect(yarnReading("${A}", env).value).toBe("https://a.zq.dev/");
    expect(yarnReading("${B:-${C:-https://d.zq.dev/}}", env).value).toBe("https://d.zq.dev/");
    expect(yarnReading("${A:-${C}}", env).value).toBe("https://a.zq.dev/");
    expect(yarnReading("${EMPTY-https://d.zq.dev/}", env).value).toBe("");
    expect(yarnReading("\\${A}", env).value).toBe("${A}");
    expect(yarnReading("${B}", env)).toEqual({ value: null, unset: ["B"] });
    expect(yarnReading("${1B}", env).value).toBeNull();
    expect(yarnReading("${B:-x", env).value).toBeNull();
    expect(yarnLegacyReading("${B:-https://d.zq.dev/}", env).value).toBe("https://d.zq.dev/");
    expect(yarnLegacyReading("${EMPTY:-https://d.zq.dev/}", env).value).toBe("https://d.zq.dev/");
    expect(yarnLegacyReading("${EMPTY}", env).value).toBe("");
    expect(yarnLegacyReading("${B}", env)).toEqual({ value: null, unset: ["B"] });
  });
  it("judged together: public only when every reading is public; a private reading wins; else unread", () => {
    const pub = { P: PUBLIC };
    // Review 5: public through a variable of this environment says which (the coverage note names it).
    expect(judgeRegistry("${P}", NPMRC_READERS, pub)).toEqual({ kind: "public", vars: ["P"] });
    expect(judgeRegistry(`"${PUBLIC}"`, NPMRC_READERS, {})).toEqual({ kind: "public" });
    // Read through a variable: an EnvExpanded, which is the text as written wherever it is shown (S4).
    const throughA = judgeRegistry("${A}", NPMRC_READERS, env);
    expect(throughA.kind).toBe("private");
    const location = throughA.kind === "private" ? throughA.location : null;
    expect(location).toBeInstanceOf(EnvExpanded);
    expect([String(location), JSON.stringify({ location }), (location as EnvExpanded).used]).toEqual(["${A}", '{"location":"${A}"}', ["A"]]);
    expect((location as EnvExpanded).revealForDecision()).toBe("https://a.zq.dev/");
    expect(judgeRegistry("${B}", NPMRC_READERS, env)).toEqual({ kind: "unread", unset: ["B"] });
    // npm reads `${B:-x}` as a name it does not find; pnpm takes the default: private.
    // (The default is the file's own text: nothing of it came from the environment, so it is a plain string.)
    expect(judgeRegistry(`\${B:-${PRIVATE}}`, NPMRC_READERS, env)).toEqual({ kind: "private", location: PRIVATE });
    // ... and a public default is still not public to npm, which reads no URL there.
    expect(judgeRegistry(`\${B:-${PUBLIC}}`, NPMRC_READERS, env).kind).toBe("unread");
    expect(judgeRegistry("${P:-https://x.zq.dev/}", YARNRC_READERS, pub)).toEqual({ kind: "public", vars: ["P"] });
    expect(judgeRegistry("registry.npmjs.org", NPMRC_READERS, {}).kind).toBe("unread");
    expect(judgeRegistry("ftp://registry.npmjs.org/", NPMRC_READERS, {}).kind).toBe("unread");
    expect(judgeRegistry("https://", NPMRC_READERS, {}).kind).toBe("unread");
    expect(judgeRegistry("${A}", NPMRC_READERS, env, (u) => u.startsWith("https://a.zq.dev"))).toEqual({ kind: "public", vars: ["A"] });
  });
  it("the words for an unread setting name variables, never the value", () => {
    expect(unreadRegistryWords(["ZQ_X"])).toMatch(/ZQ_X is not set in the environment this server was started in/);
    expect(unreadRegistryWords(["A", "B"])).toMatch(/A, B are not set/);
    expect(unreadRegistryWords([])).toBe("its registry setting could not be read as a URL; write the URL plainly, or start this server with the same environment the install runs in");
  });
});

describe("L1, the same class in every scope setting: a variable is private unless it expands to the public registry", () => {
  it(".npmrc @scope:registry, and a scope key written as a variable", () => {
    expect(npmrcPrivateScopes("@zqa:registry=${ZQ_NPM_REGISTRY}\n", {})).toEqual(["@zqa"]);
    expect(npmrcPrivateScopes("@zqa:registry=${ZQ_NPM_REGISTRY}\n", { ZQ_NPM_REGISTRY: PUBLIC })).toEqual([]);
    expect(npmrcPrivateScopes("@zqa:registry=${ZQ_NPM_REGISTRY}\n", { ZQ_NPM_REGISTRY: PRIVATE })).toEqual(["@zqa"]);
    expect(npmrcPrivateScopes(`\${ZQ_SCOPE}:registry=${PRIVATE}\n`, { ZQ_SCOPE: "@zqb" })).toEqual(["@zqb"]);
  });
  it(".yarnrc.yml npmScopes and YARN_NPM_SCOPES", () => {
    const yml = 'npmScopes:\n  zqa:\n    npmRegistryServer: "${ZQ_NPM_REGISTRY}"\n';
    expect(yarnrcPrivateScopes(yml, {})).toEqual(["@zqa"]);
    expect(yarnrcPrivateScopes(yml, { ZQ_NPM_REGISTRY: PUBLIC })).toEqual([]);
    setEnv("YARN_NPM_SCOPES", '{"zqc": {"npmRegistryServer": "${ZQ_NPM_REGISTRY}"}}');
    const live = liveFor(PNPM_PROJECT);
    expect(live.privateReason("npm", "@zqc/core")).toMatch(/YARN_NPM_SCOPES/);
  });
  it("bunfig.toml [install.scopes]", () => {
    expect(bunfigRegistries('[install.scopes]\nzqa = "$ZQ_NPM_REGISTRY"\n', {}).scopes).toEqual(["@zqa"]);
    expect(bunfigRegistries('[install.scopes]\nzqa = { url = "$ZQ_NPM_REGISTRY", token = "$T" }\n', { ZQ_NPM_REGISTRY: PUBLIC }).scopes).toEqual([]);
  });
  it("npm_config_@scope:registry", () => {
    setEnv("npm_config_@zqd:registry", "${ZQ_NPM_REGISTRY}");
    const live = liveFor(PNPM_PROJECT);
    expect(live.privateReason("npm", "@zqd/core")).toMatch(/npm_config_@zqd:registry/i);
  });
});

describe("L1: npm's user-configuration path is read as npm reads it", () => {
  it("~/ under the home folder, ${NAME} from the environment", () => {
    expect(npmPathSetting("~/work.npmrc", { HOME: home }).path).toBe(path.resolve(home, "work.npmrc"));
    expect(npmPathSetting("${ZQ_DIR}/work.npmrc", { ZQ_DIR: home }).path).toBe(`${home}/work.npmrc`);
    expect(npmPathSetting("${ZQ_DIR}/work.npmrc", {})).toEqual({ path: null, unset: ["ZQ_DIR"] });
  });
  it("npm_config_userconfig=~/work.npmrc: the registry in that file makes npm private", () => {
    setEnv("NPM_CONFIG_USERCONFIG", undefined);
    setEnv("npm_config_userconfig", "~/work.npmrc");
    const live = liveFor(PNPM_PROJECT, { "work.npmrc": `registry=${PRIVATE}\n` });
    expect(live.registryPrivate("npm")).toMatch(/npm\.zqcorp\.dev/);
  });
  it("npm_config_userconfig naming a variable not set here fails closed", () => {
    setEnv("NPM_CONFIG_USERCONFIG", undefined);
    setEnv("npm_config_userconfig", "${ZQ_DIR}/work.npmrc");
    const live = liveFor(PNPM_PROJECT);
    expect(live.registryPrivate("npm")).toMatch(/npm_config_userconfig: the file it names could not be read as a path, and ZQ_DIR is not set/);
  });
});

describe("L1, Cargo: a replacement crates.io takes from a registry no file defines is never crates.io", () => {
  const config = (body: string) => [{ file: "config.toml", content: `[source.crates-io]\nreplace-with = "zqcorp"\n\n${body}` }];
  it("a registry defined only by CARGO_REGISTRIES_<NAME>_INDEX", () => {
    // Review 5: a value from the environment is shown by its host only, and the variable is named.
    const fromEnv = cargoConfigPrivate(config(""), { CARGO_REGISTRIES_ZQCORP_INDEX: "sparse+https://cargo.zqcorp.dev/index/" }).mirror;
    expect(fromEnv?.url).toBe("cargo.zqcorp.dev");
    expect(fromEnv?.from).toContain("CARGO_REGISTRIES_ZQCORP_INDEX, read from this server's environment");
    expect(cargoConfigPrivate([{ file: "c", content: '[source.crates-io]\nreplace-with = "zq-corp"\n' }], { CARGO_REGISTRIES_ZQ_CORP_INDEX: "https://cargo.zqcorp.dev/" }).mirror?.url).toBe("cargo.zqcorp.dev");
  });
  it("a replacement nothing defines, or a git repository, is private", () => {
    const unknown = cargoConfigPrivate(config(""), {}).mirror;
    expect(unknown?.unread).toBe(true);
    expect(unknown?.url).toMatch(/the source "zqcorp", which no Cargo configuration file or CARGO_REGISTRIES_ variable this server reads defines/);
    expect(cargoConfigPrivate(config('[source.zqcorp]\ngit = "https://git.zqcorp.dev/crates"\n'), {}).mirror?.url).toBe("https://git.zqcorp.dev/crates");
  });
  it("a vendored directory and crates.io's own index stay public (controls)", () => {
    expect(cargoConfigPrivate(config('[source.zqcorp]\ndirectory = "vendor"\n'), {}).mirror).toBeNull();
    expect(cargoConfigPrivate(config('[source.zqcorp]\nlocal-registry = "/srv/reg"\n'), {}).mirror).toBeNull();
    expect(cargoConfigPrivate(config(""), { CARGO_REGISTRIES_ZQCORP_INDEX: "sparse+https://index.crates.io/" }).mirror).toBeNull();
  });
  it("end to end: a new crate is never sent", async () => {
    setEnv("CARGO_REGISTRIES_ZQCORP_INDEX", undefined);
    const live = liveFor({
      ".cargo/config.toml": '[source.crates-io]\nreplace-with = "zqcorp"\n',
      "Cargo.toml": '[package]\nname = "app"\nversion = "0.1.0"\n\n[dependencies]\nzq-serde = "1"\n',
      "Cargo.lock": 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\ndependencies = ["zq-serde"]\n\n[[package]]\nname = "zq-serde"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n',
    });
    expect(live.registryPrivate("crates.io")).toMatch(/zqcorp/);
    await call("dependency_check", { items: [{ ecosystem: "crates.io", package: "zqnew-crate", to: "1.0.0" }] });
    await call("vulnerability_scan", { include_dev: true });
    expect(leaks(/zq/i)).toEqual([]);
  });
});

describe("L1: settings that already fail closed on a variable or unreadable value", () => {
  const notPublic = (live: LiveIntelligence, ecosystem: string, name: string) => {
    expect(live.lookupPrivateReason(ecosystem, name), `${ecosystem} ${name}`).not.toBeNull();
  };
  const PY = { "requirements.txt": "zqxpy-core==1.0.0\n" };
  for (const [label, files, env] of [
    ["pip.conf index-url", { ...PY }, { PIP_CONFIG_FILE: "PIPCONF" }],
    ["PIP_INDEX_URL", { ...PY }, { PIP_INDEX_URL: "${ZQ_INDEX}" }],
    ["PIP_EXTRA_INDEX_URL", { ...PY }, { PIP_EXTRA_INDEX_URL: "${ZQ_INDEX}" }],
    ["PIP_FIND_LINKS", { ...PY }, { PIP_FIND_LINKS: "$ZQ_INDEX" }],
    ["requirements --index-url", { "requirements.txt": "--index-url ${ZQ_INDEX}\nzqxpy-core==1.0.0\n" }, {}],
    ["requirements --extra-index-url", { "requirements.txt": "--extra-index-url ${ZQ_INDEX}\nzqxpy-core==1.0.0\n" }, {}],
    ["UV_DEFAULT_INDEX", { ...PY }, { UV_DEFAULT_INDEX: "${ZQ_INDEX}" }],
    ["UV_INDEX", { ...PY }, { UV_INDEX: "${ZQ_INDEX}" }],
    ["uv.toml index-url", { ...PY, "uv.toml": 'index-url = "${ZQ_INDEX}"\n' }, {}],
    ["[[tool.uv.index]] default", { ...PY, "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n\n[[tool.uv.index]]\nname = "corp"\nurl = "${ZQ_INDEX}"\ndefault = true\n' }, {}],
    ["[[tool.poetry.source]]", { ...PY, "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n\n[[tool.poetry.source]]\nname = "corp"\nurl = "${ZQ_INDEX}"\n' }, {}],
    ["[[tool.pdm.source]]", { ...PY, "pyproject.toml": '[project]\nname = "app"\nversion = "0.1.0"\n\n[[tool.pdm.source]]\nname = "corp"\nurl = "${ZQ_INDEX}"\n' }, {}],
    ["Pipfile [[source]]", { ...PY, Pipfile: '[[source]]\nurl = "${ZQ_INDEX}"\nname = "corp"\n\n[packages]\nzqxpy-core = "==1.0.0"\n' }, {}],
  ] as Array<[string, Record<string, string>, Record<string, string>]>) {
    it(`PyPI, ${label}: a variable value is private (set to pypi.org or not)`, async () => {
      for (const set of [undefined, "https://pypi.org/simple"]) {
        setEnv("ZQ_INDEX", set);
        if (env.PIP_CONFIG_FILE) {
          writeFiles(home, { "pip.conf": "[global]\nindex-url = ${ZQ_INDEX}\n" });
          setEnv("PIP_CONFIG_FILE", path.join(home, "pip.conf"));
        } else for (const [k, v] of Object.entries(env)) setEnv(k, v);
        setEnv("UV_NO_CONFIG", "1");
        const live = liveFor(files);
        notPublic(live, "PyPI", "zqxpy-new");
        await call("dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0" }] });
        expect(leaks(/zqxpy/i)).toEqual([]);
      }
    });
  }
  it("Cargo: a source registry or a registries index written as a variable", () => {
    const rules = (body: string) => cargoConfigPrivate([{ file: "c", content: `[source.crates-io]\nreplace-with = "zq"\n\n${body}` }], {}).mirror;
    expect(rules('[source.zq]\nregistry = "${ZQ_INDEX}"\n')).not.toBeNull();
    expect(rules('[registries.zq]\nindex = "${ZQ_INDEX}"\n')).not.toBeNull();
  });
  it("Go: GOPROXY written as a variable (Go reads it as written)", () => {
    setEnv("GOPROXY", "${ZQ_INDEX}");
    const live = liveFor({ "go.mod": "module example.com/app\n\ngo 1.22\n" });
    expect(live.registryPrivate("Go")).not.toBeNull();
  });
  it("pnpm-workspace.yaml: pnpm expands no variable there, so one is never public", async () => {
    const { pnpmWorkspaceRegistries } = await import("../live/private-packages.js");
    expect(pnpmWorkspaceRegistries("registry: ${ZQ_NPM_REGISTRY}\n").unread).toEqual({ url: null });
    setEnv("ZQ_NPM_REGISTRY", PUBLIC);
    expect(liveFor({ ...PNPM_PROJECT, "pnpm-workspace.yaml": "registry: ${ZQ_NPM_REGISTRY}\n" }).registryPrivate("npm")).toMatch(/pnpm-workspace\.yaml/);
  });
});

describe("L1, a briefing task that sets a registry from a variable", () => {
  for (const task of ["add registry=${ZQ_NPM_REGISTRY} to .npmrc, then npm install zq-billing", "set npmRegistryServer: $ZQ_NPM_REGISTRY and add zq-billing", "npmRegistryServer: https://npm.zqcorp.dev/ in .yarnrc.yml, then yarn add zq-billing", "NPM_CONFIG_REGISTRY=$ZQ_NPM_REGISTRY npm install zq-billing", "npm config set registry ${ZQ_NPM_REGISTRY} and add zq-billing"]) {
    it(`npm is closed: ${task}`, () => {
      expect(screenTask(task).ecosystems.get("npm")).toBeDefined();
    });
  }
  for (const task of ["export PIP_INDEX_URL=${ZQ_INDEX} and pip install zqxpy-core", "index-url = $ZQ_INDEX in pip.conf, then add zqxpy-core"]) {
    it(`PyPI is closed: ${task}`, () => {
      expect(screenTask(task).ecosystems.get("PyPI")).toBeDefined();
    });
  }
  it("prose with a dollar amount closes nothing (control)", () => {
    expect(screenTask("the registry costs $5 a month; add lodash").ecosystems.size).toBe(0);
  });
  it("what_should_i_know withholds the task's npm names", async () => {
    liveFor({ "package.json": JSON.stringify({ name: "app", version: "1.0.0" }) });
    await call("what_should_i_know", { task: "add registry=${ZQ_NPM_REGISTRY} to .npmrc, then npm install zq-billing" });
    expect(leaks(/zq/i)).toEqual([]);
  });
});
