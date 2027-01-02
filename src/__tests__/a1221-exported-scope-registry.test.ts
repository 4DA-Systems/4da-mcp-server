// SPDX-License-Identifier: Apache-2.0
/**
 * 2026-12-21: a scope registry as npm and pnpm EXPORT it to the scripts they run.
 *
 * npm and pnpm hand their settings to every script they start as `npm_config_<key>`, each character
 * of the key that is no letter or digit written `_`: `@jsr:registry` arrives as
 * `npm_config__jsr_registry`. pnpm 10 has that setting by default (JSR's npm registry,
 * https://npm.jsr.io/), so every server started through `pnpm dlx`, `pnpm exec` or a package script
 * carries it.
 *
 * Before the fix: the net under the registry readers (review 5's class fix, 70b8731) took any
 * `npm_config_*` variable whose name ends in `registry` and that the precise readers had not taken as
 * the DEFAULT registry. With pnpm's own variable in the environment every npm package of every
 * project was NOT CHECKED ("npm may install it from npm.jsr.io (npm_config__jsr_registry, ...)"):
 * 1,452 tests failed on CI, which runs the suite with `pnpm test`, and none locally under `npx vitest`.
 * It never shipped.
 *
 * Now that form is a SCOPE's registry (the scope's own `-`, `.` and `_` all arrive as `_`, so each
 * spelling is covered): `@jsr/...` names are private to npm.jsr.io, and everything else is checked.
 */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { npmEnvConfig, npmExportedScope } from "../live/private-configs.js";

let scratch: string;
let project: string;
beforeEach(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-exported-")));
  project = path.join(scratch, "project");
  fs.mkdirSync(project, { recursive: true });
  fs.writeFileSync(path.join(project, "package.json"), JSON.stringify({ name: "proj", version: "1.0.0", private: true, dependencies: { ms: "2.1.3" } }));
});
afterEach(() => {
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

/** A clean environment with a scratch home, plus `extra`: nothing of the machine's own npm settings. */
const envWith = (extra: Record<string, string>): NodeJS.ProcessEnv => {
  const home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
  return { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_HOME: path.join(home, "xdg"), ...extra } as NodeJS.ProcessEnv;
};

/** What pnpm 10 puts in the environment of every script it runs, as far as registries go. */
const PNPM_SCRIPT_ENV = {
  npm_config_registry: "https://registry.npmjs.org/",
  npm_config__jsr_registry: "https://npm.jsr.io/",
  npm_config_user_agent: "pnpm/10.34.6 npm/? node/v22.16.0 win32 x64",
};

describe("the name an exported scope registry arrives under", () => {
  it.each([
    ["_jsr_registry", ["@jsr"]],
    ["_JSR_Registry", ["@jsr"]],
    ["_my_org_registry", ["@my_org", "@my-org", "@my.org"]],
    ["_a_b_c_registry", ["@a_b_c", "@a_b-c", "@a_b.c", "@a-b_c", "@a-b-c", "@a-b.c", "@a.b_c", "@a.b-c", "@a.b.c"]],
  ] as const)("%s", (name, scopes) => {
    expect(npmExportedScope(name)).toEqual(scopes);
  });

  it("past four separators only the three uniform spellings are named", () => {
    expect(npmExportedScope("_a_b_c_d_e_f_registry")).toEqual(["@a_b_c_d_e_f", "@a-b-c-d-e-f", "@a.b.c.d.e.f"]);
  });

  it.each(["registry", "_registry", "__registry", "jsr_registry", "_jsr_registry_x", "_jsr_authtoken", "@jsr:registry", "replace_registry_host"])("%s is no exported scope registry", (name) => {
    expect(npmExportedScope(name)).toBeNull();
  });
});

describe("npm's settings from the environment", () => {
  it("pnpm's own variables: the default registry is the public one, and @jsr is a scope on npm.jsr.io", () => {
    const conf = npmEnvConfig(envWith(PNPM_SCRIPT_ENV));
    expect(conf.registry).toEqual({ url: "https://registry.npmjs.org/", from: "npm_config_registry" });
    expect(conf.scopes).toEqual([{ scope: "@jsr", from: "npm_config__jsr_registry" }]);
  });

  it("an exported scope registry that is the public registry maps nothing", () => {
    expect(npmEnvConfig(envWith({ npm_config__acme_registry: "https://registry.npmjs.org/" })).scopes).toEqual([]);
  });

  it("an exported private scope registry covers every spelling the scope can have", () => {
    const conf = npmEnvConfig(envWith({ npm_config__zq_corp_registry: "https://npm.zqcorp.dev/" }));
    expect(conf.scopes.map((s) => s.scope).sort()).toEqual(["@zq-corp", "@zq.corp", "@zq_corp"]);
  });
});

describe("a server started through pnpm keeps checking a public project", () => {
  it("with pnpm's variables the project's npm registry is public, and only @jsr names are private", () => {
    const rules = PrivatePackageRules.read([project], envWith(PNPM_SCRIPT_ENV));
    expect(rules.npmRegistryFor(project)).toBeNull();
    expect(rules.ecosystemWide("npm", project, false)).toBeNull();
    expect(rules.reasonFor("npm", "ms")).toBeNull();
    expect(rules.reasonFor("npm", "lodash")).toBeNull();
    expect(rules.reasonFor("npm", "@types/node")).toBeNull();
    expect(rules.reasonFor("npm", "@jsr/std__path")).toMatch(/npm_config__jsr_registry/);
  });

  it("an exported private scope keeps that scope's names private and nothing else", () => {
    const rules = PrivatePackageRules.read([project], envWith({ ...PNPM_SCRIPT_ENV, npm_config__zq_corp_registry: "https://npm.zqcorp.dev/" }));
    expect(rules.npmRegistryFor(project)).toBeNull();
    for (const name of ["@zq-corp/vault", "@zq_corp/vault", "@zq.corp/vault"]) expect(rules.reasonFor("npm", name), name).toMatch(/npm_config__zq_corp_registry/);
    expect(rules.reasonFor("npm", "ms")).toBeNull();
    expect(rules.reasonFor("npm", "@zqother/thing")).toBeNull();
  });

  it("control: a private DEFAULT registry in the environment still makes every npm name private", () => {
    const rules = PrivatePackageRules.read([project], envWith({ npm_config_registry: "https://npm.zqcorp.dev/" }));
    expect(rules.npmRegistryFor(project)).not.toBeNull();
    expect(rules.ecosystemWide("npm", project, false)).toMatch(/npm\.zqcorp\.dev/);
  });

  it("control: a registry-like variable the readers do not know is still caught by the net", () => {
    const rules = PrivatePackageRules.read([project], envWith({ pnpm_config_registry: "https://npm.zqcorp.dev/" }));
    expect(rules.npmRegistryFor(project)).not.toBeNull();
  });
});
