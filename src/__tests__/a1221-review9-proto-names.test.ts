// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), F1, the trigger as a class: a name read from a project indexed a plain object. A direct
 * dependency named `constructor` (also `toString`, `valueOf`, `hasOwnProperty`) read Object's constructor from the
 * manifest's target table, `target.trim` threw, and the init failed (6.7.2 too). Before the fix that test threw for
 * npm, requirements.txt, uv and Cargo; a `__proto__` key in a `.yarnrc.yml` map replaced the map's prototype and its
 * scope was not read as private.
 *
 * Here every prototype name takes every role, in every lockfile and manifest format the server reads: a direct
 * dependency, a transitive one, a workspace member and a scope-less private name (installed from a company host).
 * Each project is compared with a control of the same shape whose names are ordinary (`constructor` becomes
 * `zqconstructor`, `__proto__` becomes `__zqproto__`): the init must not fail, and each name must be classified as
 * the ordinary one is (checked or not, withheld or not). Nothing here makes a request. Made-up names carry `zq`.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { normName, PrivatePackageRules } from "../live/private-packages.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { scanCurrentProject } from "../project-scanner.js";
import { cvss4Score } from "../live/cvss4.js";
import { heldSpecsOf } from "../live/held-dependencies.js";
import { pythonImportNames } from "../tools/upgrade-impact-imports.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const NAMES = ["constructor", "toString", "valueOf", "hasOwnProperty", "__proto__", "prototype"];
/** The control of each name: an ordinary name of the same shape (case, underscores), so each grammar treats both alike. */
// A Map: in an object literal `__proto__: "..."` sets the prototype (here, to nothing), not a key.
const CONTROL = new Map([["constructor", "zqconstructor"], ["toString", "zqString"], ["valueOf", "zqvalueOf"], ["hasOwnProperty", "zqOwnProperty"], ["__proto__", "__zqproto__"], ["prototype", "zqprototype"]]);
const ROLES = ["direct", "transitive", "member", "private"] as const;
type Role = (typeof ROLES)[number];
type Cast = Record<Role, string>;

const INTEGRITY = `sha512-${"A".repeat(86)}==`;
const obj = (entries: Array<[string, unknown]>) => Object.fromEntries(entries);

/** Each format: its ecosystem and its files, for one cast of names. */
const FORMATS: Record<string, { ecosystem: string; files: (c: Cast) => Record<string, string>; roles: readonly Role[] }> = {
  "npm package-lock.json (workspaces)": {
    ecosystem: "npm",
    roles: ROLES,
    files: (c) => ({
      "package.json": JSON.stringify({ name: "zqroot", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: obj([[c.direct, "1.0.0"], [c.private, "1.0.0"]]) }),
      "packages/m/package.json": JSON.stringify({ name: c.member, version: "1.0.0" }),
      "package-lock.json": JSON.stringify({
        name: "zqroot",
        version: "1.0.0",
        lockfileVersion: 3,
        requires: true,
        packages: obj([
          ["", { name: "zqroot", version: "1.0.0", workspaces: ["packages/*"], dependencies: obj([[c.direct, "1.0.0"], [c.private, "1.0.0"]]) }],
          ["packages/m", { name: c.member, version: "1.0.0" }],
          [`node_modules/${c.member}`, { resolved: "packages/m", link: true }],
          [`node_modules/${c.direct}`, { version: "1.0.0", resolved: `https://registry.npmjs.org/${c.direct}/-/${c.direct}-1.0.0.tgz`, integrity: INTEGRITY, dependencies: obj([[c.transitive, "1.0.0"]]) }],
          [`node_modules/${c.transitive}`, { version: "1.0.0", resolved: `https://registry.npmjs.org/${c.transitive}/-/${c.transitive}-1.0.0.tgz`, integrity: INTEGRITY }],
          [`node_modules/${c.private}`, { version: "1.0.0", resolved: `https://npm.zqcorp.dev/${c.private}/-/${c.private}-1.0.0.tgz`, integrity: INTEGRITY }],
        ]),
      }),
    }),
  },
  "pnpm-lock.yaml v9 (workspace)": {
    ecosystem: "npm",
    roles: ROLES,
    files: (c) => ({
      "package.json": JSON.stringify({ name: "zqroot", version: "1.0.0", private: true, dependencies: obj([[c.direct, "1.0.0"], [c.private, "1.0.0"]]) }),
      "pnpm-workspace.yaml": "packages:\n  - 'packages/*'\n",
      "packages/m/package.json": JSON.stringify({ name: c.member, version: "1.0.0" }),
      "pnpm-lock.yaml": [
        "lockfileVersion: '9.0'",
        "",
        "importers:",
        "",
        "  .:",
        "    dependencies:",
        `      '${c.direct}':`,
        "        specifier: 1.0.0",
        "        version: 1.0.0",
        `      '${c.private}':`,
        "        specifier: 1.0.0",
        "        version: 1.0.0",
        "",
        "  packages/m: {}",
        "",
        "packages:",
        "",
        `  '${c.direct}@1.0.0':`,
        `    resolution: {integrity: ${INTEGRITY}}`,
        "",
        `  '${c.transitive}@1.0.0':`,
        `    resolution: {integrity: ${INTEGRITY}}`,
        "",
        `  '${c.private}@1.0.0':`,
        `    resolution: {integrity: ${INTEGRITY}, tarball: https://npm.zqcorp.dev/${c.private}/-/${c.private}-1.0.0.tgz}`,
        "",
        "snapshots:",
        "",
        `  '${c.direct}@1.0.0':`,
        "    dependencies:",
        `      '${c.transitive}': 1.0.0`,
        "",
        `  '${c.transitive}@1.0.0': {}`,
        "",
        `  '${c.private}@1.0.0': {}`,
        "",
      ].join("\n"),
    }),
  },
  "yarn.lock v1 (workspaces)": {
    ecosystem: "npm",
    roles: ROLES,
    files: (c) => ({
      "package.json": JSON.stringify({ name: "zqroot", version: "1.0.0", private: true, workspaces: ["packages/*"], dependencies: obj([[c.direct, "1.0.0"], [c.private, "1.0.0"]]) }),
      "packages/m/package.json": JSON.stringify({ name: c.member, version: "1.0.0" }),
      "yarn.lock": [
        "# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.",
        "# yarn lockfile v1",
        "",
        "",
        `"${c.direct}@1.0.0":`,
        '  version "1.0.0"',
        `  resolved "https://registry.yarnpkg.com/${c.direct}/-/${c.direct}-1.0.0.tgz#0000"`,
        `  integrity ${INTEGRITY}`,
        "  dependencies:",
        `    "${c.transitive}" "1.0.0"`,
        "",
        `"${c.transitive}@1.0.0":`,
        '  version "1.0.0"',
        `  resolved "https://registry.yarnpkg.com/${c.transitive}/-/${c.transitive}-1.0.0.tgz#0000"`,
        `  integrity ${INTEGRITY}`,
        "",
        `"${c.private}@1.0.0":`,
        '  version "1.0.0"',
        `  resolved "https://npm.zqcorp.dev/${c.private}/-/${c.private}-1.0.0.tgz#0000"`,
        `  integrity ${INTEGRITY}`,
        "",
      ].join("\n"),
    }),
  },
  "Cargo.toml and Cargo.lock (workspace, a target table)": {
    ecosystem: "crates.io",
    roles: ROLES,
    files: (c) => ({
      "Cargo.toml": `[workspace]\nmembers = ["m"]\n\n[package]\nname = "zqapp"\nversion = "0.1.0"\n\n[dependencies]\n${c.direct} = "1"\n\n[target.'cfg(unix)'.dependencies]\n${c.private} = "1"\n`,
      "m/Cargo.toml": `[package]\nname = "${c.member}"\nversion = "1.0.0"\n`,
      "Cargo.lock": [
        "version = 3",
        "",
        "[[package]]",
        'name = "zqapp"',
        'version = "0.1.0"',
        `dependencies = ["${c.direct}", "${c.private}"]`,
        "",
        "[[package]]",
        `name = "${c.member}"`,
        'version = "1.0.0"',
        "",
        "[[package]]",
        `name = "${c.direct}"`,
        'version = "1.0.0"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
        `dependencies = ["${c.transitive}"]`,
        "",
        "[[package]]",
        `name = "${c.transitive}"`,
        'version = "1.0.0"',
        'source = "registry+https://github.com/rust-lang/crates.io-index"',
        "",
        "[[package]]",
        `name = "${c.private}"`,
        'version = "1.0.0"',
        'source = "registry+https://cargo.zqcorp.dev/index"',
        "",
      ].join("\n"),
    }),
  },
  "pyproject.toml and uv.lock (workspace)": {
    ecosystem: "PyPI",
    roles: ROLES,
    files: (c) => ({
      "pyproject.toml": `[project]\nname = "zqapp"\nversion = "0.1.0"\ndependencies = ["${c.direct}==1.0.0", "${c.private}==1.0.0"]\n\n[tool.uv.workspace]\nmembers = ["m"]\n`,
      "m/pyproject.toml": `[project]\nname = "${c.member}"\nversion = "0.1.0"\n`,
      "uv.lock": [
        "version = 1",
        'requires-python = ">=3.9"',
        "",
        "[manifest]",
        `members = ["zqapp", "${c.member}"]`,
        "",
        "[[package]]",
        'name = "zqapp"',
        'version = "0.1.0"',
        'source = { editable = "." }',
        `dependencies = [{ name = "${c.direct}" }, { name = "${c.private}" }]`,
        "",
        "[[package]]",
        `name = "${c.member}"`,
        'version = "0.1.0"',
        'source = { editable = "m" }',
        "",
        "[[package]]",
        `name = "${c.direct}"`,
        'version = "1.0.0"',
        'source = { registry = "https://pypi.org/simple" }',
        `dependencies = [{ name = "${c.transitive}" }]`,
        "",
        "[[package]]",
        `name = "${c.transitive}"`,
        'version = "1.0.0"',
        'source = { registry = "https://pypi.org/simple" }',
        "",
        "[[package]]",
        `name = "${c.private}"`,
        'version = "1.0.0"',
        'source = { registry = "https://pypi.zqcorp.dev/simple" }',
        "",
      ].join("\n"),
    }),
  },
  "Pipfile and Pipfile.lock": {
    ecosystem: "PyPI",
    roles: ["direct", "transitive", "private"],
    files: (c) => ({
      // The company index in the lock only: a non-public [[source]] in the Pipfile withholds every name it declares (R8).
      Pipfile: `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\n${c.direct} = "==1.0.0"\n${c.private} = "==1.0.0"\n`,
      "Pipfile.lock": JSON.stringify({
        _meta: { hash: { sha256: "0" }, "pipfile-spec": 6, requires: {}, sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }, { name: "zqcorp", url: "https://pypi.zqcorp.dev/simple", verify_ssl: true }] },
        default: obj([
          [c.direct, { version: "==1.0.0", index: "pypi" }],
          [c.transitive, { version: "==1.0.0", index: "pypi" }],
          [c.private, { version: "==1.0.0", index: "zqcorp" }],
        ]),
        develop: {},
      }),
    }),
  },
  "requirements.txt": {
    ecosystem: "PyPI",
    roles: ["direct", "transitive"],
    files: (c) => ({ "requirements.txt": `${c.direct}==1.0.0\n${c.transitive}==1.0.0\n` }),
  },
  "Gemfile and Gemfile.lock": {
    ecosystem: "RubyGems",
    roles: ["direct", "transitive", "private"],
    files: (c) => ({
      Gemfile: `source "https://rubygems.org"\ngem "${c.direct}"\nsource "https://gems.zqcorp.dev" do\n  gem "${c.private}"\nend\n`,
      "Gemfile.lock": [
        "GEM",
        "  remote: https://rubygems.org/",
        "  specs:",
        `    ${c.direct} (1.0.0)`,
        `      ${c.transitive} (= 1.0.0)`,
        `    ${c.transitive} (1.0.0)`,
        "",
        "GEM",
        "  remote: https://gems.zqcorp.dev/",
        "  specs:",
        `    ${c.private} (1.0.0)`,
        "",
        "PLATFORMS",
        "  ruby",
        "",
        "DEPENDENCIES",
        `  ${c.direct}`,
        `  ${c.private}!`,
        "",
        "BUNDLED WITH",
        "   2.4.0",
        "",
      ].join("\n"),
    }),
  },
};

let scratch: string;
let n = 0;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};

beforeAll(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-proto-")));
  const home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({
    HOME: home,
    USERPROFILE: home,
    APPDATA: path.join(home, "AppData", "Roaming"),
    LOCALAPPDATA: path.join(home, "AppData", "Local"),
    XDG_CONFIG_DIRS: path.join(home, "xdg-none"),
    XDG_CONFIG_HOME: path.join(home, ".config"),
    ProgramData: path.join(home, "ProgramData"),
    CARGO_HOME: path.join(home, ".cargo"),
    GOENV: "off",
    UV_NO_CONFIG: "1",
  })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|goproxy|goprivate|virtual_env)/i.test(k)) setEnv(k, undefined);
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  resetPrivateGuard();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the temp cleaner.
  }
});

/** The project read as the server reads it; what each role's name is: checked (in the dependency set) and withheld. */
function readAndClassify(files: Record<string, string>, ecosystem: string, cast: Cast, roles: readonly Role[]): { failure: string | null; classes: Record<string, { checked: boolean; withheld: boolean }> } {
  resetPrivateGuard();
  const root = path.join(scratch, `p${n++}`);
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
  const live = new LiveIntelligence(null);
  live.readProject(root, () => {
    const { entries, discovery } = scanProjectTree(root);
    return { groups: treeResolutionGroups(entries), discovery };
  });
  const classes: Record<string, { checked: boolean; withheld: boolean }> = {};
  for (const role of roles) {
    const name = cast[role];
    const key = normName(ecosystem, name);
    classes[role] = {
      checked: live.getAuditDeps().some((d) => d.ecosystem === ecosystem && normName(ecosystem, d.name) === key),
      withheld: live.lookupPrivateReason(ecosystem, name) !== null,
    };
  }
  const failure = live.initFailure();
  live.dispose();
  return { failure, classes };
}

describe("review 9, F1: a name that is an Object.prototype member is a name like any other, in every format and role", () => {
  for (const [format, { ecosystem, files, roles }] of Object.entries(FORMATS)) {
    it(format, () => {
      for (let r = 0; r < NAMES.length; r++) {
        const cast = Object.fromEntries(ROLES.map((role, i) => [role, NAMES[(r + i) % NAMES.length]])) as Cast;
        const control = Object.fromEntries(ROLES.map((role) => [role, CONTROL.get(cast[role])])) as Cast;
        const got = readAndClassify(files(cast), ecosystem, cast, roles);
        const want = readAndClassify(files(control), ecosystem, control, roles);
        const label = `${format}: ${JSON.stringify(cast)}`;
        expect(got.failure, label).toBeNull();
        expect(want.failure, `${label} (control)`).toBeNull();
        expect(got.classes, label).toEqual(want.classes);
        // The fixture means what it says: the private one is withheld, a public direct one is checked, in the control too.
        if (roles.includes("private")) expect(want.classes.private.withheld, `${label} (control)`).toBe(true);
      }
    });
  }

  it("the controls check what they should: an ordinary public direct dependency is checked in each format", () => {
    for (const [format, { ecosystem, files, roles }] of Object.entries(FORMATS)) {
      const cast = { direct: "zqdirect", transitive: "zqtransitive", member: "zqmember", private: "zqprivate" };
      const got = readAndClassify(files(cast), ecosystem, cast, roles);
      expect(got.classes.direct, format).toEqual({ checked: true, withheld: false });
    }
  });

  it("the project scanner: a prototype name is no framework, and a Cargo target table keeps `__proto__` as a key", () => {
    const root = path.join(scratch, `scan${n++}`);
    fs.mkdirSync(root, { recursive: true });
    fs.writeFileSync(path.join(root, "package.json"), JSON.stringify({ name: "zqroot", dependencies: obj(NAMES.map((name) => [name, "1.0.0"])), devDependencies: obj(NAMES.map((name) => [name, "1.0.0"])) }));
    fs.writeFileSync(path.join(root, "requirements.txt"), NAMES.map((name) => `${name}==1.0.0`).join("\n"));
    fs.writeFileSync(path.join(root, "Cargo.toml"), `[package]\nname = "zqapp"\nversion = "0.1.0"\n\n[target.'cfg(windows)'.dependencies]\n${NAMES.map((name) => `${name} = { package = "zq-${name.replace(/_/g, "")}", version = "1" }`).join("\n")}\n`);
    const scan = scanCurrentProject(root);
    for (const fw of scan.frameworks) expect(typeof fw, String(fw)).toBe("string");
    for (const t of scan.topics) expect(typeof t, String(t)).toBe("string");
    for (const name of NAMES) {
      expect(Object.hasOwn(scan.depTargets, name), name).toBe(true);
      expect(scan.depTargets[name], name).toBe("cfg(windows)");
    }
  });

  it("a `.yarnrc.yml` scope named `__proto__` (or any prototype name) mapped to a private registry is private", () => {
    for (const name of NAMES) {
      const root = path.join(scratch, `yarnrc${n++}`);
      fs.mkdirSync(root, { recursive: true });
      fs.writeFileSync(path.join(root, ".yarnrc.yml"), `npmScopes:\n  "${name}":\n    npmRegistryServer: "https://npm.zqcorp.dev/"\n`);
      const rules = PrivatePackageRules.read([root], process.env);
      expect(rules.privateScopeFile(`@${name.toLowerCase()}`), name).not.toBeNull();
      expect(rules.reasonFor("npm", `@${name.toLowerCase()}/zqsecret`), name).not.toBeNull();
    }
  });

  it("a Pipfile category named `constructor` that the lock has no section for is not compared, as an ordinary one", () => {
    const problems = (category: string) => {
      const root = path.join(scratch, `pipcat${n++}`);
      fs.mkdirSync(root, { recursive: true });
      fs.writeFileSync(path.join(root, "Pipfile"), `[[source]]\nname = "pypi"\nurl = "https://pypi.org/simple"\nverify_ssl = true\n\n[packages]\nrequests = "==2.32.3"\n\n[${category}]\nzqflask = "==3.0.0"\n`);
      fs.writeFileSync(path.join(root, "Pipfile.lock"), JSON.stringify({ _meta: { sources: [{ name: "pypi", url: "https://pypi.org/simple", verify_ssl: true }] }, default: { requests: { version: "==2.32.3", index: "pypi" } }, develop: {} }));
      const live = new LiveIntelligence(null);
      live.readProject(root, () => {
        const { entries, discovery } = scanProjectTree(root);
        return { groups: treeResolutionGroups(entries), discovery };
      });
      const out = live.getLockfileProblems().map((p) => p.error.replaceAll(category, "<category>"));
      live.dispose();
      return out;
    };
    for (const name of NAMES.filter((x) => x !== "__proto__")) expect(problems(name), name).toEqual(problems("zqcategory"));
  });

  it("`registry=${constructor}` in an .npmrc: the variable is not set here, as for any other name", () => {
    for (const name of ["constructor", "toString", "valueOf", "hasOwnProperty"]) {
      const root = path.join(scratch, `npmvar${n++}`);
      fs.mkdirSync(root, { recursive: true });
      fs.writeFileSync(path.join(root, ".npmrc"), `registry=\${${name}}\n`);
      const why = PrivatePackageRules.read([root], process.env).ecosystemWide("npm", root, false) ?? "";
      expect(why, name).toContain(`${name} is not set in the environment this server was started in`);
      expect(why, name).not.toMatch(/native code|function/);
    }
  });

  it("a release that holds a package named `constructor` holds it (heldSpecsOf), whatever the name", () => {
    // `__proto__` is no npm package name (a leading underscore), and is left out as any such name is.
    for (const name of NAMES.filter((x) => x !== "__proto__")) {
      const held = heldSpecsOf(obj([[name, "^1.0.0"]]));
      expect(Object.hasOwn(held, name), name).toBe(true);
      expect(held[name], name).toBe("^1.0.0");
    }
  });

  it("a CVSS 4.0 vector with a metric named `constructor` is no vector (null), and does not throw", () => {
    const base = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N";
    expect(cvss4Score(base)).not.toBeNull();
    for (const name of NAMES) expect(() => cvss4Score(`${base}/${name}:X`), name).not.toThrow();
    for (const name of NAMES) expect(cvss4Score(`${base}/${name}:X`), name).toBeNull();
  });

  it("a PyPI distribution named `constructor` is imported as its own name, not as Object's constructor", () => {
    for (const name of ["constructor", "prototype", "tostring"]) expect(pythonImportNames(null, name), name).toEqual({ names: [name], source: "assumed" });
  });
});
