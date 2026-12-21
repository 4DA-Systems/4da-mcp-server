// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20): the class test for npm. A generated matrix of every file and variable an npm
 * package manager reads its registry from (npm, pnpm, Yarn 1, Yarn 2+, Bun), each spelling of the setting
 * that one of those tools accepts (and the spellings next to them that the net must catch), each with a
 * private and a public value.
 *
 * - A private value in any spelling: npm is private (every spelling of every format, in memory through
 *   npmConfigFile, the function every such file is read through); from disk, in every file and folder
 *   each tool reads (three spellings each), the reason names the file (or the variable); and (two
 *   spellings per file, every variable) dependency_check and vulnerability_scan send no request that
 *   names a made-up package.
 * - A public value in any spelling: nothing is withheld (the net never fires on a public registry), nor
 *   on the configurations public projects write (tokens, GitHub Packages and JSR scopes, publish targets).
 * - A scope mapping the precise reader reads stays scope-wide: `@zq/...` is private, npm as a whole is not.
 *
 * Before the fix: B1 to B5 and B11 of the review, each a spelling here, read as public; with them every
 * file kind below except the plain `.npmrc` had spellings that read as public.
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
import { npmConfigFile, npmConfigFilePrivate, PrivatePackageRules, type NpmConfigKind } from "../live/private-packages.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const PRIVATE = "https://npm.zqcorp.dev/";
const PUBLIC = "https://registry.npmjs.org/";

type Format = "ini" | "yarn1" | "yaml" | "toml";
interface Spelling {
  name: string;
  text: (v: string) => string;
  /** Extra environment the spelling needs (a variable it names). */
  env?: (v: string) => Record<string, string>;
}

const INI: Spelling[] = [
  { name: "registry=v", text: (v) => `registry=${v}\n` },
  { name: "registry = v", text: (v) => `registry = ${v}\n` },
  { name: 'registry="v"', text: (v) => `registry="${v}"\n` },
  { name: "registry='v'", text: (v) => `registry='${v}'\n` },
  { name: '"registry"=v', text: (v) => `"registry"=${v}\n` },
  { name: "REGISTRY=v", text: (v) => `REGISTRY=${v}\n` },
  { name: "Registry=v", text: (v) => `Registry=${v}\n` },
  { name: "[zq] registry=v", text: (v) => `[zq]\nregistry=${v}\n` },
  { name: "[zq] REGISTRY = v", text: (v) => `[zq]\nREGISTRY = ${v}\n` },
  { name: "[] registry=v", text: (v) => `[]\nregistry=${v}\n` },
  { name: "registry=v ;comment", text: (v) => `registry=${v} ;comment\n` },
  { name: "indented registry=v", text: (v) => `   registry=${v}\n` },
  { name: "registry[]=v", text: (v) => `registry[]=${v}\n` },
  { name: "CR-only line ends", text: (v) => `fund=false\rregistry=${v}\rprogress=false\r` },
  { name: "CRLF line ends", text: (v) => `fund=false\r\nregistry=${v}\r\n` },
  { name: "public first, then v", text: (v) => `registry=${PUBLIC}\nregistry=${v}\n` },
  { name: "v first, then public", text: (v) => `registry=${v}\nregistry=${PUBLIC}\n` },
  { name: "v, then a [section] holding the public one", text: (v) => `registry=${v}\n[zq]\nregistry=${PUBLIC}\n` },
  { name: "the key as a variable", text: (v) => `\${ZQ_REG_KEY}=${v}\n`, env: () => ({ ZQ_REG_KEY: "registry" }) },
  { name: "the value as a variable", text: () => "registry=${ZQ_REG_URL}\n", env: (v) => ({ ZQ_REG_URL: v }) },
];

const YARN1: Spelling[] = [
  { name: 'registry "v"', text: (v) => `registry "${v}"\n` },
  { name: 'registry: "v"', text: (v) => `registry: "${v}"\n` },
  { name: '"registry" "v"', text: (v) => `"registry" "${v}"\n` },
  { name: '--registry "v"', text: (v) => `--registry "${v}"\n` },
  { name: "value on the next line", text: (v) => `registry:\n  "${v}"\n` },
  { name: "CR-only line ends", text: (v) => `# yarn lockfile v1\rregistry "${v}"\r` },
  { name: 'REGISTRY "v"', text: (v) => `REGISTRY "${v}"\n` },
  { name: "registry v (bare)", text: (v) => `registry ${v}\n` },
  { name: "public first, then v", text: (v) => `registry "${PUBLIC}"\nregistry "${v}"\n` },
  { name: "comments around", text: (v) => `# set by IT\nregistry "${v}" # ours\n` },
];

const YAML: Spelling[] = [
  { name: 'npmRegistryServer: "v"', text: (v) => `npmRegistryServer: "${v}"\n` },
  { name: "npmRegistryServer: v", text: (v) => `npmRegistryServer: ${v}\n` },
  { name: "npmRegistryServer: 'v'", text: (v) => `npmRegistryServer: '${v}'\n` },
  { name: "a quoted key", text: (v) => `"npmRegistryServer": "${v}"\n` },
  { name: "a single-quoted key", text: (v) => `'npmRegistryServer': ${v}\n` },
  { name: "value on the next line, quoted", text: (v) => `npmRegistryServer:\n  "${v}"\n` },
  { name: "value on the next line, plain", text: (v) => `npmRegistryServer:\n  ${v}\n` },
  { name: "a flow mapping", text: (v) => `{npmRegistryServer: "${v}"}\n` },
  { name: "a flow mapping over lines", text: (v) => `{\n  enableTelemetry: false,\n  npmRegistryServer: "${v}"\n}\n` },
  { name: "CR-only line ends", text: (v) => `enableTelemetry: false\rnpmRegistryServer: "${v}"\r` },
  { name: "the key twice, v last", text: (v) => `npmRegistryServer: "${PUBLIC}"\nnpmRegistryServer: "${v}"\n` },
  { name: "an anchor", text: (v) => `npmRegistryServer: &reg "${v}"\n` },
  { name: "a tag", text: (v) => `npmRegistryServer: !!str ${v}\n` },
  { name: "a folded block scalar", text: (v) => `npmRegistryServer: >-\n  ${v}\n` },
  { name: "a literal block scalar", text: (v) => `npmRegistryServer: |\n  ${v}\n` },
  { name: "a document marker", text: (v) => `---\nnpmRegistryServer: ${v}\n` },
  { name: "a trailing comment", text: (v) => `npmRegistryServer: "${v}" # ours\n` },
  { name: "an indented document", text: (v) => `  npmRegistryServer: "${v}"\n` },
  { name: "the key in another case", text: (v) => `NpmRegistryServer: ${v}\n` },
  { name: "the value as a variable", text: () => 'npmRegistryServer: "${ZQ_REG_URL}"\n', env: (v) => ({ ZQ_REG_URL: v }) },
];

const TOML: Spelling[] = [
  { name: '[install] registry = "v"', text: (v) => `[install]\nregistry = "${v}"\n` },
  { name: "[install] registry = 'v'", text: (v) => `[install]\nregistry = '${v}'\n` },
  { name: "[install] registry = { url }", text: (v) => `[install]\nregistry = { url = "${v}" }\n` },
  { name: "[install] registry = { url, token }", text: (v) => `[install]\nregistry = { url = "${v}", token = "zqtoken" }\n` },
  { name: "[install.registry] url", text: (v) => `[install.registry]\nurl = "${v}"\n` },
  { name: "[install] registry.url", text: (v) => `[install]\nregistry.url = "${v}"\n` },
  { name: "install.registry at the root", text: (v) => `install.registry = "${v}"\n` },
  { name: "install.registry.url at the root", text: (v) => `install.registry.url = "${v}"\n` },
  { name: "a multi-line string", text: (v) => `[install]\nregistry = """${v}"""\n` },
  { name: "quoted key and spaced header", text: (v) => `[ install ]\n"registry" = "${v}"\n` },
  { name: "a quoted header", text: (v) => `["install"]\nregistry = "${v}"\n` },
  { name: "the key in another case", text: (v) => `[install]\nRegistry = "${v}"\n` },
  { name: "the table in another case", text: (v) => `[Install]\nregistry = "${v}"\n` },
  { name: "comments around", text: (v) => `# bun\n[install] # here\nregistry = "${v}" # ours\n` },
  { name: "CR-only line ends", text: (v) => `[install]\rregistry = "${v}"\r` },
  { name: "the value as a variable", text: () => '[install]\nregistry = "$ZQ_REG_URL"\n', env: (v) => ({ ZQ_REG_URL: v }) },
];

const SPELLINGS: Record<Format, Spelling[]> = { ini: INI, yarn1: YARN1, yaml: YAML, toml: TOML };

/** Scope mappings: private for the scope only. */
const SCOPES: Record<Format, Spelling[]> = {
  ini: [
    { name: "@zq:registry=v", text: (v) => `@zq:registry=${v}\n` },
    { name: '"@zq:registry"=v', text: (v) => `"@zq:registry"=${v}\n` },
    { name: "@ZQ:registry=v", text: (v) => `@ZQ:registry=${v}\n` },
  ],
  yarn1: [{ name: '"@zq:registry" "v"', text: (v) => `"@zq:registry" "${v}"\n` }],
  yaml: [
    { name: "npmScopes block", text: (v) => `npmScopes:\n  zq:\n    npmRegistryServer: "${v}"\n` },
    { name: "npmScopes quoted scope", text: (v) => `npmScopes:\n  "@zq":\n    npmRegistryServer: ${v}\n` },
    { name: "npmScopes flow", text: (v) => `npmScopes: {zq: {npmRegistryServer: "${v}"}}\n` },
    { name: "npmScopes value on the next line", text: (v) => `npmScopes:\n  zq:\n    npmRegistryServer:\n      "${v}"\n` },
  ],
  toml: [
    { name: "[install.scopes] zq = v", text: (v) => `[install.scopes]\nzq = "${v}"\n` },
    { name: '[install.scopes] "@zq" = { url }', text: (v) => `[install.scopes]\n"@zq" = { url = "${v}" }\n` },
    { name: "[install.scopes.zq] url", text: (v) => `[install.scopes.zq]\nurl = "${v}"\n` },
    { name: "install.scopes.zq at the root", text: (v) => `install.scopes.zq = "${v}"\n` },
    { name: "[install] scopes.zq = { url }", text: (v) => `[install]\nscopes.zq = { url = "${v}" }\n` },
    { name: '[install.scopes] "@zq".url', text: (v) => `[install.scopes]\n"@zq".url = "${v}"\n` },
  ],
};

interface Ctx {
  scratch: string;
  home: string;
  project: string;
}
interface Where {
  name: string;
  format: Format;
  /** The file the setting is written to. */
  file: (c: Ctx) => string;
  /** Files that point the tool at it. */
  setup?: (c: Ctx) => Record<string, string>;
  env?: (c: Ctx) => Record<string, string>;
}

const WHERE: Where[] = [
  { name: "the project's .npmrc", format: "ini", file: (c) => path.join(c.project, ".npmrc") },
  { name: "a parent folder's .npmrc", format: "ini", file: (c) => path.join(c.scratch, ".npmrc") },
  { name: "the user's .npmrc", format: "ini", file: (c) => path.join(c.home, ".npmrc") },
  { name: "npm's global npmrc (<PREFIX>/etc/npmrc)", format: "ini", file: (c) => path.join(c.home, "no-prefix", "etc", "npmrc") },
  { name: "pnpm's global rc (%LOCALAPPDATA%\\pnpm\\config\\rc)", format: "ini", file: (c) => path.join(c.home, "AppData", "Local", "pnpm", "config", "rc") },
  { name: "pnpm's global rc ($XDG_CONFIG_HOME/pnpm/rc)", format: "ini", file: (c) => path.join(c.home, "xdg", "pnpm", "rc"), env: (c) => ({ XDG_CONFIG_HOME: path.join(c.home, "xdg") }) },
  { name: "a file the project's .npmrc names with userconfig=", format: "ini", file: (c) => path.join(c.scratch, "corp", "user-npmrc"), setup: () => ({ "project/.npmrc": "userconfig=../corp/user-npmrc\n" }) },
  { name: "a file the user's .npmrc names with globalconfig=", format: "ini", file: (c) => path.join(c.scratch, "corp", "global-npmrc"), setup: (c) => ({ "home/.npmrc": `globalconfig=${path.join(c.scratch, "corp", "global-npmrc")}\n` }) },
  { name: "<prefix>/etc/npmrc of a prefix= in the user's .npmrc", format: "ini", file: (c) => path.join(c.scratch, "pfx", "etc", "npmrc"), setup: (c) => ({ "home/.npmrc": `prefix=${path.join(c.scratch, "pfx")}\n` }) },
  { name: "the project's .yarnrc (Yarn 1)", format: "yarn1", file: (c) => path.join(c.project, ".yarnrc") },
  { name: "a parent folder's .yarnrc (Yarn 1)", format: "yarn1", file: (c) => path.join(c.scratch, ".yarnrc") },
  { name: "the user's .yarnrc (Yarn 1)", format: "yarn1", file: (c) => path.join(c.home, ".yarnrc") },
  { name: "the project's .yarnrc.yml", format: "yaml", file: (c) => path.join(c.project, ".yarnrc.yml") },
  { name: "a parent folder's .yarnrc.yml", format: "yaml", file: (c) => path.join(c.scratch, ".yarnrc.yml") },
  { name: "the user's .yarnrc.yml", format: "yaml", file: (c) => path.join(c.home, ".yarnrc.yml") },
  { name: "the project's bunfig.toml", format: "toml", file: (c) => path.join(c.project, "bunfig.toml") },
  { name: "the user's .bunfig.toml", format: "toml", file: (c) => path.join(c.home, ".bunfig.toml") },
  { name: "$XDG_CONFIG_HOME/.bunfig.toml", format: "toml", file: (c) => path.join(c.home, "xdg", ".bunfig.toml"), env: (c) => ({ XDG_CONFIG_HOME: path.join(c.home, "xdg") }) },
];

/** Variables an npm package manager reads its default registry from. */
const VARIABLES = ["npm_config_registry", "NPM_CONFIG_REGISTRY", "Npm_Config_Registry", "YARN_REGISTRY", "yarn_registry", "YARN_NPM_REGISTRY_SERVER", "yarn_npm_registry_server", "BUN_CONFIG_REGISTRY", "pnpm_config_registry"];

let ctx: Ctx;
let sent: string[];
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const write = (file: string, content: string) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, content);
};

/** The environment of one case: a scratch home, nothing of the machine's own configuration. */
function baseEnv(c: Ctx): NodeJS.ProcessEnv {
  return {
    HOME: c.home,
    USERPROFILE: c.home,
    APPDATA: path.join(c.home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(c.home, "AppData", "Local"),
    XDG_CONFIG_DIRS: path.join(c.home, "xdg-none"),
    ProgramData: path.join(c.home, "ProgramData"),
    GOENV: "off",
    CARGO_HOME: path.join(c.home, ".cargo"),
    PREFIX: path.join(c.home, "no-prefix"),
    UV_NO_CONFIG: "1",
  };
}

/** One temporary root for the unit cases, each case in its own folder under it: removed once, at the end. */
let unitRoot: string | null = null;
let unitCount = 0;
function freshCtx(shared = false): Ctx {
  if (shared) unitRoot ??= fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-matrix-")));
  const scratch = shared && unitRoot ? path.join(unitRoot, String(unitCount++)) : fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-matrix-")));
  const c = { scratch, home: path.join(scratch, "home"), project: path.join(scratch, "project") };
  fs.mkdirSync(c.home, { recursive: true });
  fs.mkdirSync(c.project, { recursive: true });
  write(path.join(c.project, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { "zq-billing": "1.2.0" } }));
  return c;
}

/** Write one case and read the rules as the server does. */
function rulesFor(c: Ctx, where: Where, text: string, extraEnv: Record<string, string>): { rules: PrivatePackageRules; file: string } {
  const file = where.file(c);
  write(file, text);
  for (const [rel, content] of Object.entries(where.setup?.(c) ?? {})) write(path.join(c.scratch, rel), content);
  const env = { ...baseEnv(c), ...(where.env?.(c) ?? {}), ...extraEnv };
  return { rules: PrivatePackageRules.read([c.project], env), file };
}

beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
afterAll(() => {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});

describe("review 5 matrix: every npm registry file and spelling, private and public", () => {
  afterAll(() => {
    try {
      if (unitRoot) fs.rmSync(unitRoot, { recursive: true, force: true });
    } catch {
      // Windows: left for the OS temp cleaner.
    }
    unitRoot = null;
  });

  // Every spelling of every format, read in memory through npmConfigFile, the function every such file
  // is read through: private for a private registry, public for the public one.
  const KIND: Record<Format, NpmConfigKind> = { ini: "npmrc", yarn1: "yarn1", yaml: "yarnrc", toml: "bunfig" };
  for (const format of Object.keys(SPELLINGS) as Format[]) {
    for (const spelling of SPELLINGS[format]) {
      it(`${format}, ${spelling.name}: private when the value is private, public when it is public`, () => {
        expect(npmConfigFilePrivate(KIND[format], spelling.text(PRIVATE), spelling.env?.(PRIVATE) ?? {})).toBe(true);
        expect(npmConfigFilePrivate(KIND[format], spelling.text(PUBLIC), spelling.env?.(PUBLIC) ?? {})).toBe(false);
      });
    }
    for (const spelling of SCOPES[format]) {
      it(`${format}, scope ${spelling.name}: the scope is private, npm as a whole is not`, () => {
        expect(npmConfigFile(KIND[format], spelling.text(PRIVATE), {}).scopes).toEqual(["@zq"]);
        expect(npmConfigFilePrivate(KIND[format], spelling.text(PRIVATE), {})).toBe(false);
        expect(npmConfigFile(KIND[format], spelling.text(PUBLIC), {}).scopes).toEqual([]);
      });
    }
  }

  // Every file and folder each tool reads, from disk through the rules as the server builds them, with
  // three spellings each: the reason names the file.
  for (const where of WHERE) {
    for (const spelling of SPELLINGS[where.format].slice(0, 3)) {
      it(`${where.name}, ${spelling.name}: private when the value is private, public when it is public`, () => {
        const priv = freshCtx(true);
        const pub = freshCtx(true);
        const p = rulesFor(priv, where, spelling.text(PRIVATE), spelling.env?.(PRIVATE) ?? {});
        const why = p.rules.ecosystemWide("npm", priv.project, false);
        expect(why, `${where.name} / ${spelling.name}`).not.toBeNull();
        expect(why).toContain(p.file);
        const q = rulesFor(pub, where, spelling.text(PUBLIC), spelling.env?.(PUBLIC) ?? {});
        expect(q.rules.ecosystemWide("npm", pub.project, false), `${where.name} / ${spelling.name} (public)`).toBeNull();
      });
    }
    for (const spelling of SCOPES[where.format].slice(0, 1)) {
      it(`${where.name}, scope ${spelling.name}: the scope is private, npm as a whole is not`, () => {
        const priv = freshCtx(true);
        const pub = freshCtx(true);
        const p = rulesFor(priv, where, spelling.text(PRIVATE), {});
        expect(p.rules.reasonFor("npm", "@zq/core")).toContain(p.file);
        expect(p.rules.ecosystemWide("npm", priv.project, false)).toBeNull();
        const q = rulesFor(pub, where, spelling.text(PUBLIC), {});
        expect(q.rules.reasonFor("npm", "@zq/core")).toBeNull();
        expect(q.rules.ecosystemWide("npm", pub.project, false)).toBeNull();
      });
    }
  }

  for (const variable of VARIABLES) {
    it(`${variable} in the server's environment: private when it names a private registry, public otherwise`, () => {
      const c = freshCtx(true);
      const why = PrivatePackageRules.read([c.project], { ...baseEnv(c), [variable]: PRIVATE }).ecosystemWide("npm", c.project, false);
      expect(why).toContain(variable);
      expect(why).toContain("npm.zqcorp.dev");
      expect(PrivatePackageRules.read([c.project], { ...baseEnv(c), [variable]: PUBLIC }).ecosystemWide("npm", c.project, false)).toBeNull();
    });
  }
});

describe("review 5: the net never fires on the configurations public projects write", () => {
  // Shapes taken from public repositories' configuration files: auth tokens, scopes on GitHub Packages
  // and JSR, publish targets, Yarn plugins, Bun scope tokens. None may withhold the project's npm names.
  const PUBLIC_FILES: Array<{ kind: NpmConfigKind; name: string; text: string; scoped?: string }> = [
    { kind: "npmrc", name: "auth token and the public registry", text: "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\nregistry=https://registry.npmjs.org/\nalways-auth=true\n" },
    { kind: "npmrc", name: "GitHub Packages scope and its token", text: "@acme:registry=https://npm.pkg.github.com\n//npm.pkg.github.com/:_authToken=${GITHUB_TOKEN}\n", scoped: "@acme" },
    { kind: "npmrc", name: "JSR scope (pnpm)", text: "@jsr:registry=https://npm.jsr.io\n", scoped: "@jsr" },
    { kind: "npmrc", name: "pnpm settings", text: "auto-install-peers=true\nstrict-peer-dependencies=false\nreplace-registry-host=always\nregistry-supports-time-field=true\nshamefully-hoist=true\n" },
    { kind: "yarnrc", name: "Yarn 4 with plugins and a GitHub Packages scope", text: 'nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-4.9.1.cjs\nplugins:\n  - path: .yarn/plugins/@yarnpkg/plugin-typescript.cjs\n    spec: "@yarnpkg/plugin-typescript"\nnpmScopes:\n  acme:\n    npmRegistryServer: "https://npm.pkg.github.com"\n    npmAlwaysAuth: true\nnpmRegistries:\n  "https://npm.pkg.github.com":\n    npmAuthToken: "${GITHUB_TOKEN}"\n', scoped: "@acme" },
    { kind: "yarnrc", name: "a publish target", text: 'npmPublishRegistry: "https://npm.pkg.github.com"\nnpmAuthToken: "${NPM_TOKEN}"\n' },
    { kind: "yarnrc", name: "the public registry with telemetry off", text: 'enableTelemetry: false\nnpmRegistryServer: "https://registry.yarnpkg.com"\nunsafeHttpWhitelist:\n  - localhost\n' },
    { kind: "yarn1", name: "Yarn 1 project settings", text: '# THIS IS AN AUTOGENERATED FILE.\nyarn-path ".yarn/releases/yarn-1.22.19.cjs"\n--install.frozen-lockfile true\nregistry "https://registry.yarnpkg.com"\nlastUpdateCheck 1700000000000\n' },
    { kind: "bunfig", name: "Bun scope with a token", text: '[install]\nexact = true\n\n[install.scopes]\nacme = { token = "$NPM_TOKEN", url = "https://npm.pkg.github.com/" }\n', scoped: "@acme" },
    { kind: "bunfig", name: "Bun test and run settings", text: '[test]\ncoverage = true\n\n[run]\nbun = true\n\n[install.cache]\ndir = "~/.bun/install/cache"\n' },
  ];
  for (const f of PUBLIC_FILES) {
    it(`${f.kind}: ${f.name}`, () => {
      expect(npmConfigFilePrivate(f.kind, f.text, {})).toBe(false);
    });
  }
});

describe("review 5 matrix, end to end: no request names a made-up package", () => {
  beforeEach(() => {
    ctx = freshCtx();
    sent = [];
    setEnv("FOURDA_MCP_HOME", path.join(ctx.home, "4da-mcp"));
    for (const [k, v] of Object.entries(baseEnv(ctx))) setEnv(k, v as string);
    for (const k of ["XDG_CONFIG_HOME", "VIRTUAL_ENV", "FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "NPM_CONFIG_USERCONFIG", "npm_config_userconfig", "NPM_CONFIG_GLOBALCONFIG", "npm_config_globalconfig", "NPM_CONFIG_PREFIX", "npm_config_prefix", "YARN_RC_FILENAME", ...VARIABLES]) setEnv(k, undefined);
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: string, init?: RequestInit) => {
        const url = String(input);
        const body = typeof init?.body === "string" ? init.body : "";
        sent.push(`${decodeURIComponent(url)} ${body}`);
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
      fs.rmSync(ctx.scratch, { recursive: true, force: true });
    } catch {
      // Windows: the server's cache database may still be open; left for the OS temp cleaner.
    }
  });

  async function run(): Promise<LiveIntelligence> {
    const live = new LiveIntelligence(null);
    const { entries, discovery } = scanProjectTree(ctx.project);
    live.initFromProjectTree(ctx.project, treeResolutionGroups(entries), discovery);
    setLiveIntelligence(live);
    for (const [tool, args] of [
      ["vulnerability_scan", { include_dev: true }],
      ["dependency_check", { items: [{ ecosystem: "npm", package: "zq-newlib", to: "1.0.0" }] }],
    ] as const) {
      const db = new FourDADatabase(path.join(ctx.scratch, `db-${tool}.db`));
      try {
        await dispatchTool(tool, db, args as Record<string, unknown>).catch(() => undefined);
      } finally {
        db.close();
      }
    }
    return live;
  }

  for (const where of WHERE) {
    for (const spelling of SPELLINGS[where.format].slice(0, 2)) {
      it(`${where.name}, ${spelling.name}`, async () => {
        write(where.file(ctx), spelling.text(PRIVATE));
        for (const [rel, content] of Object.entries(where.setup?.(ctx) ?? {})) write(path.join(ctx.scratch, rel), content);
        for (const [k, v] of Object.entries({ ...(where.env?.(ctx) ?? {}), ...(spelling.env?.(PRIVATE) ?? {}) })) setEnv(k, v);
        const live = await run();
        expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
        expect(live.registryPrivate("npm")).toContain(where.file(ctx));
      });
    }
  }

  for (const variable of VARIABLES) {
    it(`${variable}`, async () => {
      setEnv(variable, PRIVATE);
      const live = await run();
      expect(sent.filter((s) => /zq/i.test(s))).toEqual([]);
      expect(live.registryPrivate("npm")).toContain(variable);
    });
  }
});
