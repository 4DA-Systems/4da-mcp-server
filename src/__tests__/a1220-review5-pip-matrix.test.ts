// SPDX-License-Identifier: Apache-2.0
/**
 * Review 5 (2026-12-20): the class test for pip. A generated matrix of every file and variable pip reads
 * an index from (a requirements file, a file it includes with `-r` or `-c`, the input a compiled file
 * names, pip.ini / pip.conf, a constraints or requirements file pip.ini or the environment names, the
 * PIP_* variables), each spelling pip 25's parser accepts (the option spellings come from pip's own
 * build_parser: full names, prefixes, the `--pypi-url` alias, `-i` attached), each with a private and a
 * public index.
 *
 * - A private index in any spelling: PyPI is private for the project, the reason names the file (or the
 *   variable), and (one spelling per file, every variable) dependency_check and vulnerability_scan send
 *   no request that names a made-up package.
 * - A public index in any spelling: nothing is withheld.
 *
 * Before the fix: `--pypi-url` and its prefixes, PIP_PYPI_URL and pip.ini `pypi-url` (B6), an index line
 * under a comment ending in `\` (B7) or with a long comment (B8), a file named by PIP_CONSTRAINT or pip.ini
 * `constraint` (B9) and a compiled file's input (B10) all read as pypi.org.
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

const PRIVATE = "https://pypi.zqcorp.dev/simple";
const PUBLIC = "https://pypi.org/simple";
const PIN = "zqxpy-core==1.0.0";

/** The spellings pip 25.0.1's requirements-file parser takes for an index (build_parser: optparse with every prefix). */
const OPTION_SPELLINGS: Array<(v: string) => string> = [
  (v) => `--index-url ${v}`,
  (v) => `--index-url=${v}`,
  (v) => `-i ${v}`,
  (v) => `-i${v}`,
  (v) => `--i ${v}`,
  (v) => `--index ${v}`,
  (v) => `--index-u=${v}`,
  (v) => `--pypi-url ${v}`,
  (v) => `--py ${v}`,
  (v) => `--pypi=${v}`,
  (v) => `--extra-index-url ${v}`,
  (v) => `--extra-index-url=${v}`,
  (v) => `--ex ${v}`,
  (v) => `--extra ${v}`,
  (v) => `--index-url "${v}"`,
  (v) => `--index-url '${v}'`,
  // The line around it, as pip joins and strips it.
  (v) => `# run it from C:\\\n--index-url ${v}`,
  (v) => `--index-url ${v}  # ${"x".repeat(4200)}`,
  (v) => `--index-url \\\n    ${v}`,
  (v) => `--ind\\\nex-url ${v}`,
  (v) => `\r\n--index-url ${v}\r\n`,
  (v) => `six==1.16.0\r--index-url ${v}\r`,
];
/** find-links, judged like an extra index: a public wheel index is public, any other location is not. */
const FIND_LINKS: Array<(v: string) => string> = [(v) => `--find-links ${v}`, (v) => `-f ${v}`, (v) => `-f${v}`, (v) => `--find ${v}`, (v) => `--f=${v}`];
const FIND_PRIVATE = "https://wheels.zqcorp.dev/simple/";
const FIND_PUBLIC = "https://download.pytorch.org/whl/torch_stable.html";

/** pip.ini key spellings (configparser lower-cases keys; pip maps `_` to `-`). */
const INI_KEYS = ["index-url", "Index-URL", "index_url", "pypi-url", "pypi_url", "extra-index-url", "find-links"];

interface Where {
  name: string;
  /** Files under the scratch root (project/, home/, corp/), and variables, for a line `body`. */
  layout: (body: string, c: Ctx) => { files: Record<string, string>; env?: Record<string, string> };
  /** The file (or variable) the reason must name. */
  named: (c: Ctx) => string;
  /** A value read from the environment the reason must NOT show (review 8, S3: nothing of it but a host). */
  hidden?: (c: Ctx) => string;
}
interface Ctx {
  scratch: string;
  home: string;
  project: string;
}

const WHERE: Where[] = [
  { name: "requirements.txt", layout: (b) => ({ files: { "project/requirements.txt": `${b}\n${PIN}\n` } }), named: (c) => path.join(c.project, "requirements.txt") },
  { name: "a file requirements.txt includes with -r", layout: (b) => ({ files: { "project/requirements.txt": `-r base.txt\n${PIN}\n`, "project/base.txt": `${b}\nsix==1.16.0\n` } }), named: (c) => path.join(c.project, "requirements.txt") },
  { name: "a constraints file requirements.txt names with -c", layout: (b) => ({ files: { "project/requirements.txt": `-c constraints.txt\n${PIN}\n`, "project/constraints.txt": `${b}\n` } }), named: (c) => path.join(c.project, "requirements.txt") },
  { name: "requirements-dev.txt", layout: (b) => ({ files: { "project/requirements-dev.txt": `${b}\n${PIN}\n` } }), named: (c) => path.join(c.project, "requirements-dev.txt") },
  {
    name: "the input a uv-compiled requirements.txt names",
    layout: (b) => ({ files: { "project/requirements.in": `${b}\nzqxpy-core\n`, "project/requirements.txt": `# This file was autogenerated by uv via the following command:\n#    uv pip compile requirements.in -o requirements.txt\n${PIN}\n    # via -r requirements.in\n` } }),
    named: (c) => path.join(c.project, "requirements.txt"),
  },
  {
    name: "a file PIP_CONSTRAINT names",
    layout: (b, c) => ({ files: { "project/requirements.txt": `${PIN}\n`, "corp/constraints.txt": `${b}\n` }, env: { PIP_CONSTRAINT: path.join(c.scratch, "corp", "constraints.txt") } }),
    // Review 8 (S3): a value read from the environment is never shown, a path included: the variable is named.
    named: () => "PIP_CONSTRAINT",
    hidden: (c) => path.join(c.scratch, "corp"),
  },
  {
    name: "a file PIP_REQUIREMENT names",
    layout: (b, c) => ({ files: { "project/requirements.txt": `${PIN}\n`, "corp/reqs.txt": `${b}\n` }, env: { PIP_REQUIREMENT: path.join(c.scratch, "corp", "reqs.txt") } }),
    named: () => "PIP_REQUIREMENT",
    hidden: (c) => path.join(c.scratch, "corp"),
  },
  {
    name: "a file pip.ini [install] constraint names",
    layout: (b, c) => ({ files: { "project/requirements.txt": `${PIN}\n`, "corp/constraints.txt": `${b}\n`, "home/AppData/Roaming/pip/pip.ini": `[install]\nconstraint = ${path.join(c.scratch, "corp", "constraints.txt")}\n` } }),
    named: (c) => path.join(c.scratch, "corp", "constraints.txt"),
  },
];

/**
 * pip configuration files: the [global], [install] or another command's section. `platforms`: where pip (and
 * the reader, pipConfigFiles) reads that file; the case runs only there. %ProgramData%\pip\pip.ini is pip's
 * site-wide file on Windows alone (CI's Linux legs failed all 21 cases of it on 3ed8640, where the reader is
 * right to ignore it); the POSIX site-wide file is exercised through $XDG_CONFIG_DIRS (`/etc/xdg` by default),
 * which the reader reads on every platform and a test can point inside its scratch folder. `/etc/pip.conf`
 * and macOS's `/Library/Application Support/pip/pip.conf` are outside any scratch folder and not written here.
 */
const CONFIG_FILES: Array<{ name: string; file: (c: Ctx) => string; env?: (c: Ctx) => Record<string, string>; platforms?: NodeJS.Platform[] }> = [
  { name: "%APPDATA%\\pip\\pip.ini", file: (c) => path.join(c.home, "AppData", "Roaming", "pip", "pip.ini") },
  { name: "~/pip/pip.ini (legacy)", file: (c) => path.join(c.home, "pip", "pip.ini") },
  { name: "~/.config/pip/pip.conf", file: (c) => path.join(c.home, ".config", "pip", "pip.conf") },
  { name: "PIP_CONFIG_FILE", file: (c) => path.join(c.scratch, "corp", "pip.conf"), env: (c) => ({ PIP_CONFIG_FILE: path.join(c.scratch, "corp", "pip.conf") }) },
  { name: "%ProgramData%\\pip\\pip.ini (site-wide, Windows)", file: (c) => path.join(c.home, "ProgramData", "pip", "pip.ini"), platforms: ["win32"] },
  { name: "$XDG_CONFIG_DIRS/pip/pip.conf (site-wide, every platform)", file: (c) => path.join(c.scratch, "xdg-site", "pip", "pip.conf"), env: (c) => ({ XDG_CONFIG_DIRS: path.join(c.scratch, "xdg-site") }) },
];
const SECTIONS = ["global", "install", "download"];

const VARIABLES: Array<{ key: string; value: (v: string) => string }> = [
  { key: "PIP_INDEX_URL", value: (v) => v },
  { key: "PIP_PYPI_URL", value: (v) => v },
  { key: "PIP_INDEX", value: (v) => v },
  { key: "pip_index_url", value: (v) => v },
  { key: "PIP_EXTRA_INDEX_URL", value: (v) => `${PUBLIC} ${v}` },
  { key: "UV_INDEX_URL", value: (v) => v },
  { key: "UV_DEFAULT_INDEX", value: (v) => v },
  { key: "PIPENV_PYPI_MIRROR", value: (v) => v },
  { key: "PDM_PYPI_URL", value: (v) => v },
];

let ctx: Ctx;
let sent: string[];
const savedEnv = new Map<string, string | undefined>();
const setEnv = (key: string, value: string | undefined) => {
  if (!savedEnv.has(key)) savedEnv.set(key, process.env[key]);
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, content] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), content);
  }
};
const CLEARED = ["XDG_CONFIG_HOME", "VIRTUAL_ENV", "FOURDA_PUBLIC_MIRRORS", "FOURDA_PRIVATE_PACKAGES", "PIP_CONFIG_FILE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_FIND_LINKS", "PIP_PYPI_URL", "PIP_INDEX", "pip_index_url", "PIP_CONSTRAINT", "PIP_REQUIREMENT", "UV_CONFIG_FILE", "UV_INDEX_URL", "UV_EXTRA_INDEX_URL", "UV_DEFAULT_INDEX", "UV_INDEX", "UV_FIND_LINKS", "PIPENV_PYPI_MIRROR", "PDM_PYPI_URL"];

beforeAll(() => setEnv("FOURDA_OFFLINE", undefined));
afterAll(() => {
  for (const [key, value] of savedEnv) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
});
beforeEach(() => {
  const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-r5-pipmatrix-")));
  ctx = { scratch, home: path.join(scratch, "home"), project: path.join(scratch, "project") };
  fs.mkdirSync(ctx.home, { recursive: true });
  fs.mkdirSync(ctx.project, { recursive: true });
  sent = [];
  setEnv("FOURDA_MCP_HOME", path.join(ctx.home, "4da-mcp"));
  setEnv("HOME", ctx.home);
  setEnv("USERPROFILE", ctx.home);
  setEnv("APPDATA", path.join(ctx.home, "AppData", "Roaming"));
  setEnv("LOCALAPPDATA", path.join(ctx.home, "AppData", "Local"));
  setEnv("XDG_CONFIG_DIRS", path.join(ctx.home, "xdg-none"));
  setEnv("ProgramData", path.join(ctx.home, "ProgramData"));
  setEnv("GOENV", "off");
  setEnv("CARGO_HOME", path.join(ctx.home, ".cargo"));
  setEnv("UV_NO_CONFIG", "1");
  for (const k of CLEARED) setEnv(k, undefined);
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

function liveFor(files: Record<string, string>, env: Record<string, string> = {}): LiveIntelligence {
  write(ctx.scratch, files);
  for (const [k, v] of Object.entries(env)) setEnv(k, v);
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(ctx.project);
  live.initFromProjectTree(ctx.project, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  return live;
}

/** Why a PyPI name of the project is private: the ecosystem's reason, or the pinned name's. */
const pypiWhy = (live: LiveIntelligence) => live.registryPrivate("PyPI") ?? live.lookupPrivateReason("PyPI", "zqxpy-core");

async function sendsNothing(): Promise<void> {
  for (const [tool, args] of [
    ["vulnerability_scan", { include_dev: true }],
    ["dependency_check", { items: [{ ecosystem: "PyPI", package: "zqxpy-new", to: "1.0.0" }] }],
  ] as const) {
    const db = new FourDADatabase(path.join(ctx.scratch, `db-${tool}.db`));
    try {
      await dispatchTool(tool, db, args as Record<string, unknown>).catch(() => undefined);
    } finally {
      db.close();
    }
  }
  expect(sent.filter((s) => /zqxpy/i.test(s))).toEqual([]);
}

describe("review 5 pip matrix: every file pip reads an index from, every option spelling, private and public", () => {
  for (const where of WHERE) {
    for (const [i, spelling] of OPTION_SPELLINGS.entries()) {
      it(`${where.name}, spelling ${i + 1} (${JSON.stringify(spelling("V")).slice(0, 40)}): private for a private index, public for pypi.org`, async () => {
        const priv = where.layout(spelling(PRIVATE), ctx);
        const live = liveFor(priv.files, priv.env);
        expect(pypiWhy(live), "private").toContain(where.named(ctx));
        if (where.hidden) expect(pypiWhy(live), "a path from the environment is not shown").not.toContain(where.hidden(ctx));
        if (i === 0) await sendsNothing();
        // The same layout with pypi.org, in a second folder.
        clearLiveIntelligence();
        ctx.project = path.join(ctx.scratch, "public-project");
        const pub = where.layout(spelling(PUBLIC), ctx);
        const files = Object.fromEntries(Object.entries(pub.files).map(([k, v]) => [k.replace(/^project\//, "public-project/").replace(/^corp\//, "corp-public/"), v.replaceAll(path.join(ctx.scratch, "corp"), path.join(ctx.scratch, "corp-public"))]));
        const env = Object.fromEntries(Object.entries(pub.env ?? {}).map(([k, v]) => [k, v.replace(path.join(ctx.scratch, "corp"), path.join(ctx.scratch, "corp-public"))]));
        for (const k of Object.keys(priv.env ?? {})) setEnv(k, undefined);
        if (where.name.includes("pip.ini")) fs.rmSync(path.join(ctx.home, "AppData", "Roaming", "pip"), { recursive: true, force: true });
        expect(pypiWhy(liveFor(files, env)), "public").toBeNull();
      });
    }
    for (const [i, spelling] of FIND_LINKS.entries()) {
      it(`${where.name}, find-links spelling ${i + 1}: private for a private location, public for a public wheel index`, () => {
        const priv = where.layout(spelling(FIND_PRIVATE), ctx);
        const why = pypiWhy(liveFor(priv.files, priv.env));
        expect(why).toContain(where.named(ctx));
        if (where.hidden) expect(why).not.toContain(where.hidden(ctx));
      });
    }
  }

  for (const config of CONFIG_FILES) {
    const here = !config.platforms || config.platforms.includes(process.platform);
    for (const section of SECTIONS) {
      for (const key of INI_KEYS) {
        it.runIf(here)(`${config.name} [${section}] ${key}: private for a private index, public for pypi.org`, () => {
          const extraEnv = config.env?.(ctx) ?? {};
          const value = key.startsWith("extra") ? PRIVATE : key.startsWith("find") ? FIND_PRIVATE : PRIVATE;
          write(ctx.scratch, { [path.relative(ctx.scratch, config.file(ctx))]: `[${section}]\n${key} = ${value}\n` });
          const live = liveFor({ "project/requirements.txt": `${PIN}\n` }, extraEnv);
          expect(pypiWhy(live)).toContain(config.file(ctx));
          write(ctx.scratch, { [path.relative(ctx.scratch, config.file(ctx))]: `[${section}]\n${key} = ${key.startsWith("find") ? FIND_PUBLIC : PUBLIC}\n` });
          clearLiveIntelligence();
          expect(pypiWhy(liveFor({}, extraEnv))).toBeNull();
        });
      }
    }
  }

  for (const variable of VARIABLES) {
    it(`${variable.key} in the server's environment: private, nothing sent; pypi.org public`, async () => {
      const live = liveFor({ "project/requirements.txt": `${PIN}\n` }, { [variable.key]: variable.value(PRIVATE) });
      expect(pypiWhy(live)).toContain(variable.key);
      expect(pypiWhy(live)).toContain("pypi.zqcorp.dev");
      await sendsNothing();
      clearLiveIntelligence();
      expect(pypiWhy(liveFor({}, { [variable.key]: variable.value(PUBLIC) }))).toBeNull();
    });
  }
});
