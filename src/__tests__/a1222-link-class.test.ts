// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, the network-path class closed by a DYNAMIC test (review B found six more routes on 3b6744f, all
 * in 6.7.2 too): a hostile repository where every folder a reader of this server may look into is a link to a share
 * (`\\192.0.2.1\share\x`, TEST-NET-1) or to a named pipe of this machine (`\\localhost\pipe\...`), and every tool runs
 * on it, both response formats where they differ, the briefing's task paths and project_path on every sub-project.
 *
 * Following such a link makes Windows connect to that host over SMB and sign in with the user's credentials (24 s
 * when nothing answers); reading a pipe blocks for ever. The counting seam (helpers/fs-reach-seam.ts) records every
 * filesystem call that would follow one of the links made here (anything but lstat / readlink of the link itself, any
 * call on a path below it, any path naming the host or the pipe) and does NOT perform it; a child process started
 * while it is installed is recorded and not started either (cargo opens the manifests itself, where no seam sees it:
 * every Rust layout here holds a hostile path, so any `cargo tree` start would be one that follows it). Zero of both
 * is asserted, and that the readers really ran (the readable project's scan finds lodash's advisory, the plan has
 * rows), so a zero is not a run that read nothing.
 *
 * Three projects:
 * - READABLE: every link sits inside a folder the start-up walk does not judge (it does not list inside folders it
 *   excludes by name: node_modules, .venv, venv, vendor, .yarn, target, .cargo, .git, .bundle), so the project reads
 *   and the readers that open fixed names there run: node_modules/<each dep>, node_modules/@scope, node_modules/.pnpm,
 *   .venv/Lib, venv/Lib/site-packages, venv/lib/python3.12/site-packages, vendor/*, vendor/modules.txt, .yarn/releases, .yarn/cache, target/debug, .cargo/registry,
 *   .git/info, a Cargo members glob, three ancestor workspaces (dotted, quoted, package.workspace), go.work `use`,
 *   pnpm `link:` / `file:`, Yarn `portal:`, npm `file:`, uv workspace members, a Poetry path dependency,
 *   requirements `-r` / `-c` / `-e`, Ruby's vendor/bundle, Composer's vendor.
 * - FAILING: the same folders are themselves links (node_modules, .venv, venv, env, .env, virtualenv, vendor, .yarn,
 *   target, .cargo, .git): the walk stops, every tool says NOT CHECKED, and nothing that runs anyway follows one.
 * - PIPE: the lockfile is a link to `\\localhost\pipe\...` (review B, B5: read as local, the read blocked for ever).
 *
 * The Windows rule is judged on every platform (setPathReachPlatformForTests); where this account may not make
 * links the test says so and asserts nothing of them.
 */
import cpModule from "node:child_process";
import * as fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

import { ledgerWritesSettled } from "../check-ledger.js";
import { FourDADatabase } from "../db.js";
import { LiveIntelligence } from "../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { setPathReachPlatformForTests } from "../path-reach.js";
import { _forgetPlainFoldersForTests } from "../path-links.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { TOOL_REGISTRY } from "../schema-registry.js";
import { dispatchTool } from "../tool-dispatch.js";
import { adv, createHarness, fixedIn, type Harness } from "./helpers/a1119-planner-harness.js";
import { following, installFsSeam, type FsCall } from "./helpers/fs-reach-seam.js";

const B = "\\";
const SHARE = `${B}${B}192.0.2.1${B}share${B}x`;
const PIPE = `${B}${B}localhost${B}pipe${B}zq-a1222-class`;
const NET = "//192.0.2.1/share/x";

let h: Harness;
let scratch: string;
let canLink = true;
const links: string[] = [];
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};

beforeAll(() => setPathReachPlatformForTests("win32"));
afterAll(() => setPathReachPlatformForTests(null));
beforeEach(() => {
  h = createHarness();
  // The real path: on macOS os.tmpdir() is under /var, itself a link to /private/var (the a1222 CI failure on macOS).
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-class-")));
  const home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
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
  setEnv("FOURDA_PROJECT_DIR", undefined);
  for (const key of Object.keys(process.env)) if (/^(?:npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|uv_extra|uv_find|cargo_registries_)/i.test(key)) setEnv(key, undefined);
  for (const key of ["FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "GOPROXY", "GOPRIVATE", "GOFLAGS", "PIPENV_PYPI_MIRROR", "PDM_PYPI_URL"]) setEnv(key, undefined);
  links.length = 0;
  _forgetPlainFoldersForTests();
  h.ADVISORIES = {
    lodash: [adv("GHSA-35jh-r3h4-6jhm", "lodash", fixedIn("4.17.21"))],
    minimist: [adv("GHSA-xvch-5gv4-984h", "minimist", fixedIn("1.2.6"))],
    nanoid: [adv("GHSA-mwcw-c2x4-8c55", "nanoid", fixedIn("3.3.8"), "npm", "MODERATE")],
    six: [adv("PYSEC-2099-1", "six", fixedIn("1.16.0"), "PyPI")],
    requests: [adv("GHSA-j8r2-6x86-q33q", "requests", fixedIn("2.31.0"), "PyPI")],
    itoa: [adv("RUSTSEC-2099-0001", "itoa", fixedIn("1.0.11"), "crates.io")],
    "github.com/pkg/errors": [adv("GO-2099-0001", "github.com/pkg/errors", fixedIn("0.9.1"), "Go")],
  };
  h.NPM = {
    lodash: { latest: "4.17.21", versions: { "4.17.20": {}, "4.17.21": {} } },
    minimist: { latest: "1.2.8", versions: { "1.2.5": {}, "1.2.6": {}, "1.2.8": {} } },
    "left-pad": { latest: "1.3.0", versions: { "1.3.0": {} } },
    "@types/node": { latest: "20.0.0", versions: { "20.0.0": {} } },
    nanoid: { latest: "3.3.11", versions: { "3.3.4": {}, "3.3.8": {}, "3.3.11": {} } },
    postcss: { latest: "8.4.14", versions: { "8.4.14": { dependencies: { nanoid: "^3.3.4" } } } },
  };
  h.PYPI = { six: { "1.15.0": {}, "1.16.0": {} }, requests: { "2.25.0": {}, "2.31.0": {} } };
  h.CRATES = { itoa: [{ vers: "1.0.0" }, { vers: "1.0.11" }] };
  h.GO = { "github.com/pkg/errors": ["v0.9.0", "v0.9.1"] };
  h.GOMOD = { "github.com/pkg/errors@v0.9.0": "", "github.com/pkg/errors@v0.9.1": "" };
});
afterEach(() => {
  vi.restoreAllMocks();
  clearLiveIntelligence();
  for (const l of links) fs.rmSync(l, { force: true, recursive: false });
  h.dispose();
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  savedEnv.clear();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: the server's cache database may still be open; left for the OS temp cleaner.
  }
});

/** A link at `rel` (under the project) to `target`; false when this account may not make one. */
function link(rel: string, target: string, type: "dir" | "file"): boolean {
  const at = path.join(h.dir, rel);
  fs.mkdirSync(path.dirname(at), { recursive: true });
  try {
    fs.symlinkSync(target, at, type);
    // Both spellings: on macOS the harness's folder is under /var, a link to /private/var, and a reader that resolved a
    // path names the link by its real path.
    links.push(at, path.join(fs.realpathSync(path.dirname(at)), path.basename(at)));
    return true;
  } catch {
    canLink = false;
    return false;
  }
}
const links_ = (pairs: Array<[string, string, "dir" | "file"]>): boolean => pairs.every(([rel, target, type]) => link(rel, target, type));

/** `p` is `link` or below it, compared as this platform's filesystem does (Linux: case matters; `venv/Lib` is not `venv/lib`). */
const under = (p: string, link: string): boolean => {
  const fold = (x: string) => {
    const t = x.replace(/\\/g, "/").replace(/\/+$/, "");
    return process.platform === "win32" || process.platform === "darwin" ? t.toLowerCase() : t;
  };
  const a = fold(p);
  const b = fold(link);
  return a === b || a.startsWith(`${b}/`);
};
/** A call that would follow one of the links made, or that names the share's host or the pipe. */
const follows = (p: string, fn: string): boolean =>
  p.includes("192.0.2.1") || /[\\/]pipe[\\/]zq-a1222/i.test(p) || links.some((l) => under(p, l) && (following(fn) || !under(l, p)));

/** Child processes started while installed: recorded, never started (they would open the project's paths themselves). */
function installChildSeam(): { started: string[]; restore(): void } {
  const started: string[] = [];
  const cp = cpModule as unknown as Record<string, unknown>;
  const names = ["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"];
  const originals = new Map(names.map((n) => [n, cp[n]]));
  for (const n of names) {
    cp[n] = (file: unknown, args?: unknown) => {
      started.push(`${n} ${String(file)} ${Array.isArray(args) ? args.join(" ") : ""}`.trim());
      throw Object.assign(new Error(`spawn ${String(file)} ENOENT (refused by the test seam)`), { code: "ENOENT" });
    };
  }
  syncBuiltinESMExports();
  return {
    started,
    restore() {
      for (const [n, f] of originals) cp[n] = f;
      syncBuiltinESMExports();
    },
  };
}

// ---------------------------------------------------------------------------------------------------------- fixtures

const json = (v: unknown) => JSON.stringify(v, null, 2);
const crate = (name: string, extra = "") => `[package]\nname = "${name}"\nversion = "0.1.0"\nedition = "2021"\n${extra}\n[dependencies]\nitoa = "1.0.0"\n`;
const cargoLock = (name: string) =>
  `version = 3\n\n[[package]]\nname = "${name}"\nversion = "0.1.0"\ndependencies = [\n "itoa",\n]\n\n[[package]]\nname = "itoa"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "0000000000000000000000000000000000000000000000000000000000000000"\n`;
const BERRY = [
  "__metadata:",
  "  version: 6",
  "  cacheKey: 8",
  "",
  '"nanoid@npm:^3.3.4":',
  "  version: 3.3.4",
  '  resolution: "nanoid@npm:3.3.4"',
  "  checksum: 0123",
  "  languageName: node",
  "  linkType: hard",
  "",
  '"portaldep@portal:vendor/portal::locator=yarn-app%40workspace%3A.":',
  "  version: 0.0.0-use.local",
  '  resolution: "portaldep@portal:vendor/portal::locator=yarn-app%40workspace%3A."',
  "  languageName: node",
  "  linkType: soft",
  "",
  '"postcss@npm:8.4.14":',
  "  version: 8.4.14",
  '  resolution: "postcss@npm:8.4.14"',
  "  dependencies:",
  "    nanoid: ^3.3.4",
  "  checksum: 0123",
  "  languageName: node",
  "  linkType: hard",
  "",
  '"yarn-app@workspace:.":',
  "  version: 0.0.0-use.local",
  '  resolution: "yarn-app@workspace:."',
  "  dependencies:",
  '    portaldep: "portal:vendor/portal"',
  "    postcss: 8.4.14",
  "  languageName: unknown",
  "  linkType: soft",
  "",
].join("\n");

/** The sub-projects of the readable repository: files, and links inside folders the walk does not judge. */
const READABLE: Record<string, { files: Record<string, string>; links: Array<[string, string, "dir" | "file"]> }> = {
  ".": {
    files: { ".git/HEAD": "ref: refs/heads/main\n", "requirements.txt": "six==1.15.0\n", ".venv/pyvenv.cfg": "home = /usr/bin\n", "venv/pyvenv.cfg": "home = /usr/bin\n" },
    links: [
      [".git/info", SHARE, "dir"],
      [".venv/Lib", SHARE, "dir"],
      ...(process.platform === "win32" ? [] : ([[".venv/lib", SHARE, "dir"]] as Array<[string, string, "dir"]>)),
      [".venv/pip.ini", SHARE, "file"],
      [".venv/Scripts", SHARE, "dir"],
      // venv: the folders are real and site-packages itself is the link (Windows and POSIX layouts).
      ["venv/Lib/site-packages", SHARE, "dir"],
      ["venv/lib/python3.12/site-packages", SHARE, "dir"],
    ],
  },
  npm: {
    files: {
      "package.json": json({ name: "npm-app", version: "1.0.0", dependencies: { lodash: "4.17.20", "@types/node": "20.0.0", "left-pad": "1.3.0", minimist: "1.2.5", linkdep: "file:vendor/linkdep" } }),
      "package-lock.json": json({
        name: "npm-app",
        version: "1.0.0",
        lockfileVersion: 3,
        packages: {
          "": { name: "npm-app", version: "1.0.0", dependencies: { lodash: "4.17.20", "@types/node": "20.0.0", "left-pad": "1.3.0", minimist: "1.2.5", linkdep: "file:vendor/linkdep" } },
          "node_modules/lodash": { version: "4.17.20", resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz" },
          "node_modules/@types/node": { version: "20.0.0", resolved: "https://registry.npmjs.org/@types/node/-/node-20.0.0.tgz" },
          "node_modules/left-pad": { version: "1.3.0", resolved: "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz" },
          "node_modules/minimist": { version: "1.2.5", resolved: "https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz" },
          "node_modules/linkdep": { resolved: "vendor/linkdep", link: true },
          "vendor/linkdep": { name: "linkdep", version: "1.0.0" },
        },
      }),
      "node_modules/left-pad/index.js": "module.exports = 1;\n",
      "vendor/.keep": "",
    },
    links: [
      ["node_modules/lodash", SHARE, "dir"],
      ["node_modules/@types", SHARE, "dir"],
      ["node_modules/.pnpm", SHARE, "dir"],
      ["node_modules/left-pad/package.json", SHARE, "file"],
      ["node_modules/minimist", PIPE, "dir"],
      ["node_modules/.package-lock.json", SHARE, "file"],
      ["node_modules/linkdep", SHARE, "dir"],
      ["vendor/linkdep", SHARE, "dir"],
    ],
  },
  pnpm: {
    files: {
      "package.json": json({ name: "pnpm-app", version: "1.0.0", dependencies: { lodash: "4.17.20", localx: "link:vendor/x", localy: "file:vendor/y" } }),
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
        "      localx:",
        "        specifier: link:vendor/x",
        "        version: link:vendor/x",
        "      localy:",
        "        specifier: file:vendor/y",
        "        version: file:vendor/y",
        "      lodash:",
        "        specifier: 4.17.20",
        "        version: 4.17.20",
        "",
        "packages:",
        "",
        "  localy@file:vendor/y:",
        "    resolution: {directory: vendor/y, type: directory}",
        "",
        "  lodash@4.17.20:",
        "    resolution: {integrity: sha512-x}",
        "",
        "snapshots:",
        "",
        "  localy@file:vendor/y: {}",
        "",
        "  lodash@4.17.20: {}",
        "",
      ].join("\n"),
      "pnpm-workspace.yaml": "packages:\n  - 'vendor/*'\n",
    },
    links: [
      ["node_modules/.pnpm", SHARE, "dir"],
      ["node_modules/lodash", SHARE, "dir"],
      ["node_modules/.modules.yaml", SHARE, "file"],
      ["vendor/x", SHARE, "dir"],
      ["vendor/y", SHARE, "dir"],
    ],
  },
  yarn: {
    files: {
      "package.json": json({ name: "yarn-app", version: "1.0.0", dependencies: { postcss: "8.4.14", portaldep: "portal:vendor/portal" } }),
      "yarn.lock": BERRY,
      ".yarnrc.yml": "nodeLinker: node-modules\nyarnPath: .yarn/releases/yarn-berry.cjs\n",
      ".yarn/.keep": "",
    },
    links: [
      [".yarn/releases", SHARE, "dir"],
      [".yarn/cache", SHARE, "dir"],
      [".yarn/plugins", SHARE, "dir"],
      [".yarn/install-state.gz", SHARE, "file"],
      ["vendor/portal", SHARE, "dir"],
      ["node_modules/postcss", SHARE, "dir"],
      ["node_modules/nanoid", SHARE, "dir"],
      ["node_modules/.yarn-state.yml", SHARE, "file"],
    ],
  },
  py: {
    files: {
      "pyproject.toml": '[project]\nname = "py-app"\nversion = "0.1.0"\ndependencies = ["six==1.15.0"]\n\n[tool.uv.workspace]\nmembers = ["vendor/*"]\n',
      "uv.lock":
        'version = 1\nrequires-python = ">=3.10"\n\n[[package]]\nname = "py-app"\nversion = "0.1.0"\nsource = { editable = "." }\ndependencies = [\n    { name = "six" },\n]\n\n[[package]]\nname = "six"\nversion = "1.15.0"\nsource = { registry = "https://pypi.org/simple" }\n',
      ".venv/pyvenv.cfg": "home = /usr/bin\n",
    },
    links: [
      ["vendor/evil", SHARE, "dir"],
      [".venv/Lib", SHARE, "dir"],
    ],
  },
  poetry: {
    files: {
      "pyproject.toml": '[tool.poetry]\nname = "poetry-app"\nversion = "0.1.0"\n\n[tool.poetry.dependencies]\npython = "^3.10"\nrequests = "2.25.0"\nlocalpkg = { path = "vendor/evil", develop = true }\n',
      "poetry.lock":
        '[[package]]\nname = "requests"\nversion = "2.25.0"\ndescription = ""\noptional = false\npython-versions = ">=3.7"\nfiles = []\n\n[[package]]\nname = "localpkg"\nversion = "0.1.0"\ndescription = ""\noptional = false\npython-versions = "*"\nfiles = []\ndevelop = true\n\n[package.source]\ntype = "directory"\nurl = "vendor/evil"\n\n[metadata]\nlock-version = "2.0"\npython-versions = "^3.10"\ncontent-hash = "0"\n',
    },
    links: [["vendor/evil", SHARE, "dir"]],
  },
  req: {
    files: { "requirements.txt": "-r vendor/evil/base.txt\n-c vendor/evil/c.txt\nsix==1.15.0\n-e vendor/editable\n" },
    links: [
      ["vendor/evil", SHARE, "dir"],
      ["vendor/editable", SHARE, "dir"],
    ],
  },
  rust: {
    files: {
      "Cargo.toml": '[workspace]\nmembers = ["crates/*", "vendor/*/*"]\nresolver = "2"\n',
      "Cargo.lock": cargoLock("a"),
      "crates/a/Cargo.toml": crate("a"),
      "crates/a/src/lib.rs": "pub fn f() {}\n",
      "target/.keep": "",
      ".cargo/.keep": "",
    },
    links: [
      ["vendor/evil", SHARE, "dir"],
      ["target/debug", SHARE, "dir"],
      [".cargo/registry", SHARE, "dir"],
    ],
  },
  // Review B, B1: cargo's root search loads an ancestor manifest in these spellings too, and follows it.
  r1: { files: { "Cargo.toml": `workspace.members = ["sub", "${NET}"]\n`, "sub/Cargo.toml": crate("s1"), "sub/Cargo.lock": cargoLock("s1"), "sub/src/main.rs": "fn main() {}\n" }, links: [] },
  r2: { files: { "Cargo.toml": `["workspace"]\nmembers = ["sub", "${NET}"]\n`, "sub/Cargo.toml": crate("s2"), "sub/Cargo.lock": cargoLock("s2"), "sub/src/main.rs": "fn main() {}\n" }, links: [] },
  r3: { files: { "Cargo.toml": `[package]\nname = "top"\nversion = "0.1.0"\nedition = "2021"\nworkspace = "${NET}"\n`, "sub/Cargo.toml": crate("s3"), "sub/Cargo.lock": cargoLock("s3"), "sub/src/main.rs": "fn main() {}\n" }, links: [] },
  // Review C, C1: manifests with no hostile path, but a path dependency in vendor/ whose src is a link to a share: cargo
  // follows it when it infers the package's targets (src/lib.rs, src/main.rs, src/bin), so it is not started either.
  r4: { files: { "Cargo.toml": crate("r4", "[dependencies.foo]\npath = \"vendor/foo\"\n"), "Cargo.lock": cargoLock("r4"), "src/main.rs": "fn main() {}\n", "vendor/foo/Cargo.toml": crate("foo") }, links: [["vendor/foo/src", SHARE, "dir"]] },
  go: {
    files: {
      "go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.0\n",
      "go.sum": "github.com/pkg/errors v0.9.0 h1:AAAA=\ngithub.com/pkg/errors v0.9.0/go.mod h1:BBBB=\n",
      "go.work": "go 1.22\n\nuse (\n\t.\n\t./vendor/evilmod\n)\n",
      "main.go": 'package main\n\nimport "github.com/pkg/errors"\n\nfunc main() { _ = errors.New("x") }\n',
    },
    links: [
      ["vendor/modules.txt", SHARE, "file"],
      ["vendor/evilmod", SHARE, "dir"],
      ["vendor/github.com", SHARE, "dir"],
    ],
  },
  ruby: {
    files: {
      Gemfile: "source 'https://rubygems.org'\ngem 'rack', '2.2.3'\n",
      "Gemfile.lock": "GEM\n  remote: https://rubygems.org/\n  specs:\n    rack (2.2.3)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rack (= 2.2.3)\n",
      ".bundle/.keep": "",
    },
    links: [
      ["vendor/bundle", SHARE, "dir"],
      [".bundle/config", SHARE, "file"],
    ],
  },
  php: {
    files: { "composer.json": json({ require: { "monolog/monolog": "2.0.0" } }), "composer.lock": json({ packages: [{ name: "monolog/monolog", version: "2.0.0" }], "packages-dev": [] }) },
    links: [
      ["vendor/composer", SHARE, "dir"],
      ["vendor/monolog", SHARE, "dir"],
    ],
  },
};

function makeReadable(): boolean {
  for (const [sub, { files, links: made }] of Object.entries(READABLE)) {
    for (const [rel, body] of Object.entries(files)) h.write(path.join(sub, rel), body);
    if (!links_(made.map(([rel, target, type]) => [path.join(sub, rel), target, type]))) return false;
  }
  return true;
}

function makeFailing(): boolean {
  h.write("package.json", json({ name: "app", version: "1.0.0", dependencies: { lodash: "4.17.20" } }));
  h.write("package-lock.json", json({ name: "app", version: "1.0.0", lockfileVersion: 3, packages: { "": { name: "app", version: "1.0.0", dependencies: { lodash: "4.17.20" } }, "node_modules/lodash": { version: "4.17.20" } } }));
  h.write("requirements.txt", "six==1.15.0\n");
  h.write("Cargo.toml", crate("app"));
  h.write("Cargo.lock", cargoLock("app"));
  h.write(".yarnrc.yml", "yarnPath: .yarn/releases/yarn-berry.cjs\n");
  h.write("go.mod", "module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.0\n");
  return links_(["node_modules", ".venv", "venv", "env", ".env", "virtualenv", "vendor", ".yarn", "target", ".cargo", ".git"].map((rel) => [rel, SHARE, "dir"]));
}

function makePipe(): boolean {
  h.write("package.json", json({ name: "app", version: "1.0.0", dependencies: { lodash: "4.17.20" } }));
  return link("package-lock.json", PIPE, "file") && link("node_modules/lodash", PIPE, "dir");
}

// ----------------------------------------------------------------------------------------------------------- driving

const UPGRADES: Array<Record<string, unknown>> = [
  { package: "lodash", ecosystem: "npm", from_version: "4.17.20", to_version: "4.17.21" },
  { package: "six", ecosystem: "PyPI", from_version: "1.15.0", to_version: "1.16.0" },
  { package: "requests", ecosystem: "PyPI", from_version: "2.25.0", to_version: "2.31.0" },
  { package: "itoa", ecosystem: "crates.io", from_version: "1.0.0", to_version: "1.0.11" },
  { package: "github.com/pkg/errors", ecosystem: "Go", from_version: "v0.9.0", to_version: "v0.9.1" },
];
const ITEMS = [
  { ecosystem: "npm", package: "lodash", to: "4.17.21" },
  { ecosystem: "npm", package: "nanoid", to: "3.3.8" },
  { ecosystem: "PyPI", package: "six", to: "1.16.0" },
  { ecosystem: "crates.io", package: "itoa", to: "1.0.11" },
  { ecosystem: "Go", package: "github.com/pkg/errors", to: "v0.9.1" },
];
/** The briefing (what_should_i_know): every path a task can take into the project. */
const TASKS: Array<Record<string, unknown>> = [
  { task: "upgrade lodash to 4.17.21: npm install lodash@4.17.21", packages: [{ ecosystem: "npm", name: "lodash", version: "4.17.21" }] },
  { task: "pip install -r req/vendor/evil/requirements.txt and then pip install -r requirements.txt" },
  { task: "yarn up nanoid in yarn/ and pnpm add lodash@4.17.21 in pnpm/" },
  { task: "cargo add itoa@1.0.11 in rust/, go get github.com/pkg/errors@v0.9.1 in go/" },
  { task: "uv add six==1.16.0 in py/ and poetry add requests@2.31.0 in poetry/", packages: [{ ecosystem: "PyPI", name: "six", version: "1.16.0" }] },
];

function callsFor(subprojects: string[]): Array<[string, Record<string, unknown>]> {
  const calls: Array<[string, Record<string, unknown>]> = [];
  for (const format of ["concise", "detailed"]) calls.push(["vulnerability_scan", { include_dev: true, response_format: format }]);
  calls.push(["dependency_health", { include_dev: true }], ["upgrade_planner", { include_dev: true, max_recommendations: 50 }]);
  for (const u of UPGRADES) for (const format of ["concise", "detailed"]) calls.push(["upgrade_impact", { ...u, response_format: format }]);
  for (const format of ["concise", "detailed"]) calls.push(["dependency_check", { items: ITEMS, response_format: format }]);
  for (const t of TASKS) calls.push(["what_should_i_know", t]);
  calls.push(
    ["ecosystem_pulse", {}],
    ["get_context", {}],
    ["decision_memory", { action: "list" }],
    ["check_decision_alignment", { technology: "lodash" }],
    ["agent_memory", { action: "recall", query: "lodash" }],
  );
  // The desktop app's tools answer that they need it; they run all the same.
  for (const tool of Object.keys(TOOL_REGISTRY)) if (!calls.some(([t]) => t === tool)) calls.push([tool, tool === "record_feedback" ? { item_id: 1, action: "save" } : {}]);
  for (const sub of subprojects) {
    const project_path = path.join(h.dir, sub);
    calls.push(["vulnerability_scan", { project_path, include_dev: true }], ["upgrade_planner", { project_path, include_dev: true }], ["what_should_i_know", { project_path, task: "add lodash 4.17.21" }]);
  }
  return calls;
}

interface Drive {
  followed: FsCall[];
  started: string[];
  answers: Array<[string, string]>;
}

/** Reads the project as the server does at start, then runs every call, every fs call and child counted. */
async function drive(calls: Array<[string, Record<string, unknown>]>, cwd?: string): Promise<Drive> {
  const db = new FourDADatabase(path.join(scratch, "standalone.db"));
  const fsSeam = installFsSeam(follows);
  const childSeam = installChildSeam();
  const answers: Array<[string, string]> = [];
  const priorCwd = process.cwd();
  let moved = false;
  try {
    if (cwd) {
      try {
        process.chdir(cwd);
        moved = true;
      } catch {
        // A worker thread may not change its folder: the tools then read the live layer's root only.
      }
    }
    const live = new LiveIntelligence(new (await import("./helpers/sqlite-database.js")).default(":memory:"));
    setLiveIntelligence(live);
    live.readProject(h.dir, () => {
      const { entries, discovery } = scanProjectTree(h.dir, undefined, { signFolders: true });
      return { groups: treeResolutionGroups(entries), discovery };
    });
    for (const [tool, args] of calls) {
      const result = await dispatchTool(tool, db, args).catch((error: unknown) => ({ content: [{ type: "text", text: `THROW ${String(error)}` }] }));
      answers.push([tool, JSON.stringify(result)]);
    }
    await ledgerWritesSettled();
  } finally {
    if (moved) process.chdir(priorCwd);
    childSeam.restore();
    fsSeam.restore();
    db.close();
  }
  return { followed: fsSeam.calls, started: childSeam.started, answers };
}

const textOf = (answer: string): string => {
  const parsed = JSON.parse(answer) as { content?: Array<{ text?: string }> };
  return (parsed.content ?? []).map((c) => c.text ?? "").join("\n");
};

describe("the class: no tool follows a link to a share or a pipe, wherever a reader looks", () => {
  it("READABLE: links in every folder the walk does not judge; every tool, both formats, every sub-project", async () => {
    if (!makeReadable()) {
      expect(canLink).toBe(false);
      return;
    }
    const run = await drive(callsFor(Object.keys(READABLE).filter((s) => s !== ".")));
    expect(run.followed.map((c) => `${c.fn} ${c.path}`)).toEqual([]);
    expect(run.started).toEqual([]);
    expect(run.answers.filter(([, a]) => a.includes("THROW ")).map(([t, a]) => `${t}: ${a.slice(0, 300)}`)).toEqual([]);
    // The readers ran: the project was read and lodash's advisory found, and the plan has rows.
    const scan = textOf(run.answers.find(([t]) => t === "vulnerability_scan")![1]);
    expect(scan).not.toMatch(/^NOT CHECKED: this project could not be read/);
    expect(scan).toContain("GHSA-35jh-r3h4-6jhm");
    const plan = textOf(run.answers.find(([t]) => t === "upgrade_planner")![1]);
    expect(plan).toMatch(/lodash/);
    // cargo was not started for any Rust layout, each for its hostile path (review B: B1's three ancestor spellings, B3's glob).
    const detailed = JSON.parse(run.answers.filter(([t]) => t === "vulnerability_scan")[1][1]) as { structuredContent: { _meta: { platform_filter: { not_filtered: Array<{ why: string }> } } } };
    const whys = detailed.structuredContent._meta.platform_filter.not_filtered.map((n) => n.why);
    const net = "is a network path on another machine, so cargo is not given it";
    expect(whys.filter((w) => w.includes(`(\`members\` in ../Cargo.toml) ${net}`))).toHaveLength(2);
    expect(whys.filter((w) => w.includes(`(\`workspace\` in ../Cargo.toml) ${net}`))).toHaveLength(1);
    expect(whys.filter((w) => /"vendor\/\*\/\*" \(`members` in Cargo\.toml\) is not given to cargo: the link .*evil leads to "\\\\192\.0\.2\.1/.test(w))).toHaveLength(1);
    expect(whys.filter((w) => /: vendor\/foo\/Cargo\.toml is a package whose folder cargo searches .*the link .*src leads to "\\\\192\.0\.2\.1/.test(w))).toHaveLength(1);
  }, 240_000);

  it("FAILING: the folders themselves are links; every tool says NOT CHECKED and nothing follows one", async () => {
    if (!makeFailing()) {
      expect(canLink).toBe(false);
      return;
    }
    const run = await drive(callsFor([]), h.dir);
    expect(run.followed.map((c) => `${c.fn} ${c.path}`)).toEqual([]);
    expect(run.started).toEqual([]);
    const scan = textOf(run.answers.find(([t]) => t === "vulnerability_scan")![1]);
    expect(scan).toMatch(/NOT CHECKED: this project could not be read: a folder of it .* holds a link/);
  }, 240_000);

  it("PIPE: a lockfile and a dependency folder linked to a named pipe of this machine are not read", async () => {
    if (!makePipe()) {
      expect(canLink).toBe(false);
      return;
    }
    const run = await drive(callsFor([]));
    expect(run.followed.map((c) => `${c.fn} ${c.path}`)).toEqual([]);
    expect(run.started).toEqual([]);
    const scan = textOf(run.answers.find(([t]) => t === "vulnerability_scan")![1]);
    expect(scan).toMatch(/NOT CHECKED: this project could not be read: a folder of it .* holds a link/);
  }, 240_000);
});
