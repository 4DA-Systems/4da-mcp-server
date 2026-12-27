// SPDX-License-Identifier: Apache-2.0
/**
 * The registry a dotenv file sets for the package manager that loads it (review of 2026-12-27, findings 1 and 3).
 *
 * Each layout was run with the real tool, in a container with no network, against a stand-in index that logged which host
 * was asked: pipenv 2026.17.4 (`lock`, then `sync`) and Bun 1.3.14 (`bun install`). The locks are the text they wrote.
 *
 * Nothing leaves the process: every request is recorded and refused. Private names carry `zq`.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { describe, expect, it } from "vitest";
import { BUN_DOTENV, dotenvRegistry, PIPENV_DOTENV } from "../live/dotenv-registry.js";
import { PrivatePackageRules } from "../live/private-packages.js";
import { requestsOfLayouts } from "./helpers/requests-of-layout.js";

const { ask, folder } = requestsOfLayouts();
const PIPFILE = '[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nzq-lib = "==1.0.0"\nrequests = "==1.0.0"\n';
const PACKAGE = JSON.stringify({ name: "app", version: "1.0.0", dependencies: { "zq-lib": "1.0.0", debug: "1.0.0" } });
const CORP_PY = "https://pypi.zq-priv.invalid/simple";
const CORP_NPM = "https://npm.zq-priv.invalid/";
const PUBLIC_NPM = "https://registry.npmjs.org/";

/** pipenv 2026.17.4 with PIPENV_PYPI_MIRROR=<CORP_PY> in `.env`: every package came from there, and the lock says pypi.org. */
const PIPFILE_LOCK = `{
    "_meta": {
        "hash": {
            "sha256": "bf007cb5fabbd66fb7760258a7a98527afb197a2ba3ed87f81eff366445609a8"
        },
        "pipfile-spec": 6,
        "requires": {},
        "sources": [
            {
                "name": "pypi",
                "url": "https://pypi.org/simple",
                "verify_ssl": true
            }
        ]
    },
    "default": {
        "idna": {
            "hashes": [
                "sha256:267664d86a8f77093095a334ba2bea0e0800816c8de1b4d19a0a2997012b93db"
            ],
            "version": "==1.0.0"
        },
        "requests": {
            "hashes": [
                "sha256:790bcddcf2dacecce0f8a2f9a1d62747869d96e1cc41cf8c2d7f582efeb4e953"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        },
        "zq-lib": {
            "hashes": [
                "sha256:72d02e510b5c2a31d823607fadd136d352709c1168e47cca15ee04a84d506dfe"
            ],
            "index": "pypi",
            "version": "==1.0.0"
        }
    },
    "develop": {}
}
`;

/** The same project when the `.env` sets nothing; Bun 1.3.14 took both packages from registry.npmjs.org. */
const BUN_LOCK = `{
  "lockfileVersion": 1,
  "configVersion": 1,
  "workspaces": {
    "": {
      "name": "app",
      "dependencies": {
        "debug": "1.0.0",
        "zq-lib": "1.0.0",
      },
    },
  },
  "packages": {
    "debug": ["debug@1.0.0", "", {}, "sha1-yzzEYw84g1y5Anp2z4WgfXsq+00="],

    "zq-lib": ["zq-lib@1.0.0", "", {}, "sha1-oF5Qo1vdCoUbygu4Pjigx2+wwAE="],
  }
}
`;

const write = (files: Record<string, string>) => {
  for (const [file, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(folder(), file)), { recursive: true });
    fs.writeFileSync(path.join(folder(), file), text);
  }
};
const HOME = () => ({ HOME: path.join(folder(), "home") });
/** The reason every name of `ecosystem` is private in the project (or the folder `at` of it), beside a lock that records indexes. */
function held(ecosystem: "npm" | "PyPI", files: Record<string, string>, env: Record<string, string> = {}, at = "."): string | null {
  write(files);
  const dir = path.join(folder(), at);
  return PrivatePackageRules.read([dir], { ...HOME(), ...env }).ecosystemWide(ecosystem, dir, true);
}

describe("pipenv loads the .env beside the Pipfile", () => {
  it.each([["with the lock pipenv wrote", { "Pipfile.lock": PIPFILE_LOCK }], ["with no lock", {}]])("a mirror set there, %s: nothing is sent, and the reason names file and variable, not the value", async (_name, lock) => {
    const got = await ask({ files: { Pipfile: PIPFILE, ".env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n`, ...lock } }, "PyPI", ["zq-lib", "requests", "zq-new"]);
    for (const name of ["zq-lib", "zq-new", "requests"]) expect(got.naming(name), name).toEqual([]);
    expect(got.answers).toContain("PIPENV_PYPI_MIRROR in ");
    expect(got.answers).not.toContain("zq-priv");
  });

  it.each([
    ["none of the names", "DEBUG=1\nDATABASE_URL=postgres://u:p@db/x\n"],
    ["the public index", "PIPENV_PYPI_MIRROR=https://pypi.org/simple\n"],
  ])("a .env that writes %s changes nothing: the packages are looked up", async (_name, dotenv) => {
    const got = await ask({ files: { Pipfile: PIPFILE, "Pipfile.lock": PIPFILE_LOCK, ".env": dotenv } }, "PyPI", ["requests"]);
    for (const name of ["requests", "idna"]) expect(got.naming(name).length, name).toBeGreaterThan(0);
    expect(got.answers).not.toContain("NOT CHECKED (private)");
  });

  it.each([
    ["PIPENV_PIPFILE", "other/Pipfile"],
    ["PIP_PYPI_URL", CORP_PY],
    ["PIP_EXTRA_INDEX_URL", CORP_PY],
    ["PIP_EXTRA-INDEX-URL", CORP_PY],
    ["PIP_FIND_LINKS", "https://pypi.zq-priv.invalid/links"],
    ["PIP_CONSTRAINT", "c.txt"],
    ["PIP_REQUIREMENT", "r.txt"],
    ["pipenv_pypi_mirror", CORP_PY], // Windows reads the environment in any letter case.
  ])("%s set there may move an install: private", (name, value) => {
    expect(held("PyPI", { Pipfile: PIPFILE, ".env": `${name}=${value}\n` })).toContain(`${name.replace(/-.*/, "")}`);
  });

  it.each([
    ["PIP_INDEX_URL, which pipenv sets itself", `PIP_INDEX_URL=${CORP_PY}\n`],
    ["PIP_CONFIG_FILE, which pipenv sets itself", "PIP_CONFIG_FILE=pip.conf\n"],
    ["a longer name", `MY_PIPENV_PYPI_MIRROR=${CORP_PY}\nPIPENV_PYPI_MIRROR_X=${CORP_PY}\n`],
    ["a public wheel index as the extra one", "PIP_EXTRA_INDEX_URL=https://download.pytorch.org/whl/cpu https://pypi.org/simple\n"],
    ["Bun's name", `BUN_CONFIG_REGISTRY=${CORP_NPM}\n`],
  ])("%s: public", (_name, dotenv) => {
    expect(held("PyPI", { Pipfile: PIPFILE, ".env": dotenv })).toBeNull();
  });

  it("the file of the project pipenv finds: the Pipfile's own folder, for the folders below it, and no folder without one", () => {
    const set = `PIPENV_PYPI_MIRROR=${CORP_PY}\n`;
    expect(held("PyPI", { "a/Pipfile": PIPFILE, "a/.env": set, "a/sub/x.py": "", ".env": set }, {}, "a/sub")).toContain(path.join("a", ".env"));
    expect(held("PyPI", { "b/uv.lock": "" }, {}, "b")).toBeNull();
    expect(held("PyPI", { "c/Pipfile.lock": "{}", "c/.env": set }, {}, "c")).toContain(path.join("c", ".env"));
  });

  it("a Pipfile below the root with no lock: what it declares is private wherever it is named", async () => {
    const got = await ask({ files: { "package.json": JSON.stringify({ name: "root" }), "tools/x/Pipfile": PIPFILE, "tools/x/.env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n` } }, "PyPI", ["zq-lib"]);
    expect(got.naming("zq-lib")).toEqual([]);
    expect(got.answers).toContain("PIPENV_PYPI_MIRROR in ");
  });

  it("a value in the environment releases nothing the file sets, nor does PIPENV_DONT_LOAD_ENV", () => {
    expect(held("PyPI", { Pipfile: PIPFILE, ".env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n` }, { PIPENV_PYPI_MIRROR: "https://pypi.org/simple", PIPENV_DONT_LOAD_ENV: "1" })).toContain("PIPENV_PYPI_MIRROR");
  });

  it("FOURDA_PUBLIC_MIRRORS releases a declared mirror", () => {
    expect(held("PyPI", { Pipfile: PIPFILE, ".env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n` }, { FOURDA_PUBLIC_MIRRORS: "pypi.zq-priv.invalid" })).toBeNull();
  });

  it("the file PIPENV_DOTENV_LOCATION names is read beside it, from the Pipfile's folder, and its path is not shown", () => {
    const files = { "a/Pipfile": PIPFILE, "a/cfg/zq.env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n` };
    expect(held("PyPI", files, {}, "a/cfg")).toBeNull();
    const why = held("PyPI", files, { PIPENV_DOTENV_LOCATION: "cfg/zq.env" }, "a/cfg");
    expect(why).toContain("the file PIPENV_DOTENV_LOCATION names");
    expect(why).not.toMatch(/zq\.env|zq-priv/);
    expect(held("PyPI", { "a/.env": `PIPENV_PYPI_MIRROR=${CORP_PY}\n` }, { PIPENV_DOTENV_LOCATION: "cfg/none.env" }, "a/cfg")).toContain(path.join("a", ".env"));
  });

  it.each(["\\\\198.51.100.7\\share\\.env", "//198.51.100.7/share/.env"])("a file on another machine (%s) is not opened, and the index is not known", (at) => {
    expect(held("PyPI", { Pipfile: PIPFILE }, { PIPENV_DOTENV_LOCATION: at })).toContain("is on a network path, which this server never opens");
  });

  it("a file past the reader's bound that writes a name is not known, also beside a lock", () => {
    expect(held("PyPI", { Pipfile: PIPFILE, ".env": `A=${"x".repeat(300 * 1024)}\nPIPENV_PYPI_MIRROR=${CORP_PY}\n` })).toContain("which pipenv loads and may take a registry from, has a line longer than");
  });

  it("a virtual environment named .env is no such file", () => {
    fs.mkdirSync(path.join(folder(), ".env"), { recursive: true });
    expect(held("PyPI", { Pipfile: PIPFILE, ".env/pyvenv.cfg": "" })).toBeNull();
  });
});

describe("Bun loads four dotenv files before an install", () => {
  it.each([
    ["BUN_CONFIG_REGISTRY", ".env"],
    ["NPM_CONFIG_REGISTRY", ".env"],
    ["npm_config_registry", ".env"],
    ["BUN_CONFIG_REGISTRY", ".env.local"],
    ["BUN_CONFIG_REGISTRY", ".env.production"],
    ["BUN_CONFIG_REGISTRY", ".env.production.local"],
  ])("%s in %s, no lock: nothing is sent, and the value is not shown", async (name, file) => {
    const got = await ask({ files: { "package.json": PACKAGE, [file]: `${name}=${CORP_NPM}\n` } }, "npm", ["zq-lib", "debug", "zq-new"]);
    for (const asked of ["zq-lib", "debug", "zq-new"]) expect(got.naming(asked), asked).toEqual([]);
    expect(got.answers).toContain(`${name} in `);
    expect(got.answers).not.toContain("zq-priv");
  });

  it.each([
    ["none of the names", ".env", "DEBUG=1\n"],
    ["the public registry", ".env", `BUN_CONFIG_REGISTRY=${PUBLIC_NPM}\n`],
    ["another registry in a file Bun did not load", ".env.development", `BUN_CONFIG_REGISTRY=${CORP_NPM}\n`],
  ])("%s: the packages are looked up", async (_name, file, dotenv) => {
    const got = await ask({ files: { "package.json": PACKAGE, "bun.lock": BUN_LOCK, [file]: dotenv } }, "npm", ["debug"]);
    expect(got.naming("debug").length).toBeGreaterThan(0);
    expect(got.answers).not.toContain("NOT CHECKED (private)");
  });

  it("a project below the root with a lock of its own: its registry counts when its package is asked about", async () => {
    const got = await ask({ files: { "package.json": JSON.stringify({ name: "root" }), "tools/x/package.json": PACKAGE, "tools/x/bun.lock": BUN_LOCK, "tools/x/.env": `BUN_CONFIG_REGISTRY=${CORP_NPM}\n` } }, "npm", ["zq-lib", "zq-new"]);
    for (const name of ["zq-lib", "zq-new"]) expect(got.naming(name), name).toEqual([]);
  });

  it("the workspace root's file counts for a member; a folder with no package.json has none", () => {
    const set = `BUN_CONFIG_REGISTRY=${CORP_NPM}\n`;
    expect(held("npm", { "a/package.json": "{}", "a/.env": set, "a/packages/m/package.json": "{}" }, {}, "a/packages/m")).toContain(path.join("a", ".env"));
    expect(held("npm", { "b/.env": set, "b/c/package.json": "{}" }, {}, "b/c")).toBeNull();
  });

  it("a value in the environment releases nothing; a declared mirror is released", () => {
    const files = { "package.json": "{}", ".env": `BUN_CONFIG_REGISTRY=${CORP_NPM}\n` };
    expect(held("npm", files, { BUN_CONFIG_REGISTRY: PUBLIC_NPM })).toContain("BUN_CONFIG_REGISTRY in ");
    expect(held("npm", files, { FOURDA_PUBLIC_MIRRORS: "npm.zq-priv.invalid" })).toBeNull();
  });
});

describe("a change to such a file is a change of the rules", () => {
  it.each([
    ["npm", "package.json", "{}", ".env.local", "BUN_CONFIG_REGISTRY"],
    ["PyPI", "Pipfile", PIPFILE, ".env", "PIPENV_PYPI_MIRROR"],
  ] as const)("%s: it appears, it changes, and so does the manifest that makes it count", (ecosystem, manifest, text, file, name) => {
    const top = path.join(folder(), "up");
    const dir = path.join(top, "app");
    fs.mkdirSync(dir, { recursive: true });
    const read = (rules: PrivatePackageRules) => rules.reread(HOME());
    let rules = PrivatePackageRules.read([dir], HOME());
    fs.writeFileSync(path.join(top, manifest), text);
    expect(rules.stale(), "the manifest appears").toBe(true);
    rules = read(rules);
    expect(rules.stale()).toBe(false);
    fs.writeFileSync(path.join(top, file), `${name}=https://zq-priv.invalid/\n`);
    expect(rules.stale(), "the file appears").toBe(true);
    rules = read(rules);
    expect(rules.ecosystemWide(ecosystem, dir, true)).toContain(name);
    fs.writeFileSync(path.join(top, file), "A=1\n");
    expect(rules.stale(), "the file changes").toBe(true);
    expect(read(rules).ecosystemWide(ecosystem, dir, true)).toBeNull();
  });

  it("and so is PIPENV_DOTENV_LOCATION", () => {
    write({ Pipfile: PIPFILE });
    expect(PrivatePackageRules.read([folder()], HOME()).stale({ ...HOME(), PIPENV_DOTENV_LOCATION: "x" })).toBe(true);
  });
});

describe("the matcher", () => {
  const none = () => false;
  const N = "BUN_CONFIG_REGISTRY";
  // Each form Bun or pipenv took for an assignment (the pipenv ones with its own name).
  it.each([
    ["export and a comment", `export ${N}="${CORP_NPM}" # c`],
    ["a tab after export, blanks around the sign", `export\t${N} \t = ${CORP_NPM}`],
    ["a colon", `${N}: ${CORP_NPM}`],
    ["single quotes", `${N}='${CORP_NPM}'`],
    ["backticks", `${N}=\`${CORP_NPM}\``],
    ["a quoted name", `'${N}'='${CORP_NPM}'`],
    ["a byte order mark", `\uFEFF${N}=${CORP_NPM}`],
    ["CR line ends", `A=1\r${N}=${CORP_NPM}\r`],
    ["a comment ended by CR", `# c\r${N}=${CORP_NPM}`],
    ["after a comment that ends in a backslash", `# c \\\n${N}=${CORP_NPM}`],
    ["after a quote that never closes", `A="x\n${N}=${CORP_NPM}`],
    ["the sign on the next line", `${N}\n=${CORP_NPM}`],
    ["after a form feed, a no-break space, a file separator, a next-line mark", `\f\u00A0\x1c\x85${N}=${CORP_NPM}`],
    ["a file separator before the sign", `${N}\x1c=${CORP_NPM}`],
    ["a variable in the value", `H=npm.zq-priv.invalid\n${N}=https://$H/`],
    ["twice, the last one public", `${N}=${CORP_NPM}\n${N}=${PUBLIC_NPM}`],
    ["twice, the first one public", `${N}=${PUBLIC_NPM}\n${N}=${CORP_NPM}`],
    ["a public value that goes on", `${N}="${PUBLIC_NPM}" x`],
    ["a public value with a variable", `${N}=${PUBLIC_NPM}$X`],
    ["an escape", `${N}="${PUBLIC_NPM}\\n"`],
    ["a value over several lines", `${N}="\n${CORP_NPM}"`],
    ["a public value among others", `${N}="${PUBLIC_NPM} ${CORP_NPM}"`],
    ["a longer value than is read", `${N}=${PUBLIC_NPM}${"x".repeat(3000)}`],
  ])("%s: not known to be public", (_name, text) => {
    expect(dotenvRegistry(text, BUN_DOTENV, none)).toBe(N);
    expect(dotenvRegistry(text.replaceAll(N, "PIPENV_PYPI_MIRROR"), PIPENV_DOTENV, none)).toBe("PIPENV_PYPI_MIRROR");
  });

  it.each([
    ["nothing", ""],
    ["a comment", `# ${N}=${CORP_NPM}\n  # export ${N}=${CORP_NPM}`],
    ["an empty value", `${N}=\n${N}=""\n${N}= # c`],
    ["the public registry, plain", `${N}=${PUBLIC_NPM}`],
    ["the public registry, quoted, with a comment", `export ${N}="${PUBLIC_NPM}" # was ${N}=${CORP_NPM}`],
    ["the public registry, bare, with a comment", `${N}=${PUBLIC_NPM} # the default`],
    ["the name in another variable's value", `A=\${${N}:-x}\nB=${N}`],
    ["a longer name", `X_${N}=${CORP_NPM}\n${N}_X=${CORP_NPM}\na.${N}=${CORP_NPM}\na-${N}=${CORP_NPM}`],
  ])("%s: nothing to say", (_name, text) => {
    expect(dotenvRegistry(text, BUN_DOTENV, none)).toBeNull();
  });

  it("is one pass over any text", () => {
    const size = 4 * 1024 * 1024;
    const fill = (unit: string) => unit.repeat(Math.ceil(size / unit.length));
    const before = process.cpuUsage().user;
    for (const text of [fill("x"), fill("A=1\n"), fill(" "), fill("\n"), fill("# "), fill("#\n"), fill(`${N} `), fill(`${N}\n`), fill(`${N}=\n`), fill(`${N}=${PUBLIC_NPM}\n`), fill(`${N}=${PUBLIC_NPM} # `), `${N}=${fill(" ")}`, `${N}${fill(" ")}`, fill("PIP_"), fill("'")]) {
      dotenvRegistry(text, BUN_DOTENV, none);
      dotenvRegistry(text, PIPENV_DOTENV, none);
    }
    expect((process.cpuUsage().user - before) / 1000).toBeLessThan(15_000);
  }, 60_000);
});
