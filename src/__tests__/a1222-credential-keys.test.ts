// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, F1 and F2 (the over-blocking differential of the 6.7.3 candidate against 6.7.2): a key that
 * starts with a URL names the registry a credential is FOR, never one to install from.
 *
 * F1. GitLab documents `//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=${CI_JOB_TOKEN}`
 * for its npm registry, and IBM/watsonx-ai-node-sdk commits `//${NPM_REGISTRY}/:_authToken=${NPM_AUTH_TOKEN}`.
 * registryLikeKey called every key that holds a variable registry-like, so the net read the credential line as a
 * default registry it could not read, and every npm package of the project was NOT CHECKED (private): on the IBM
 * repository 6.7.2 scanned 953 dependencies and found 4 vulnerable, the candidate scanned none. The answer said "a
 * registry setting this server does not read the way every package manager does", and its remedies (start the
 * server with the install's environment; FOURDA_PUBLIC_MIRRORS) did not help. In a user-level ~/.npmrc it is every
 * project on the machine.
 * F2. Yarn's `npmRegistries` is keyed by registry URL; for Azure Artifacts and JFrog the URL ends in `registry`
 * (`//pkgs.dev.azure.com/acme/_packaging/feed/npm/registry`, `.../api/npm/npm-registry`), so the last-segment rule
 * matched the key, whose value is a map ("could not be read"): every npm package withheld, not only the scope.
 *
 * Every case that must stay private still does (the cases below, and the suites of reviews 5 to 8).
 */
import { afterAll, describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { PrivatePackageRules } from "../live/private-packages.js";
import { registryLikeKey } from "../live/registry-spellings.js";

const scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-credkeys-")));
afterAll(() => fs.rmSync(scratch, { recursive: true, force: true }));

describe("registryLikeKey: a key that starts with a URL is judged by its field only", () => {
  const LIKE = [
    "registry",
    "@acme:registry",
    "zq.registry",
    "REGISTRY",
    "--registry",
    "npmRegistryServer",
    "${REG_KEY}",
    "${SCOPE}:registry",
    // A URL key's field: a variable may name a setting, and `registry` is one.
    "//npm.acme.example/:${FIELD}",
    "//npm.acme.example/:registry",
    "https://npm.acme.example/:registry",
  ];
  const NOT = [
    "//registry.npmjs.org/:_authToken",
    "//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken",
    "//${NPM_REGISTRY}/:_authToken",
    "//${HOST}:${PORT}/npm/:_password",
    "//pkgs.dev.azure.com/acme/_packaging/feed/npm/registry",
    "//pkgs.dev.azure.com/acme/_packaging/feed/npm/registry/:username",
    "https://pkgs.dev.azure.com/acme/_packaging/feed/npm/registry",
    "//acme.jfrog.io/artifactory/api/npm/npm-registry",
    "//acme.jfrog.io:443/artifactory/api/npm/npm-registry",
    "//npm.acme.example:8443",
    "//${H}",
    "npmPublishRegistry",
    "replace-registry-host",
    "_authToken",
  ];
  it.each(LIKE)("%s names a registry setting", (key) => expect(registryLikeKey(key)).toBe(true));
  it.each(NOT)("%s does not", (key) => expect(registryLikeKey(key)).toBe(false));
});

interface Layout {
  name: string;
  files?: Record<string, string>;
  homeFiles?: Record<string, string>;
}

/** The rules of a project laid out with `files`, its user home holding `homeFiles`, nothing else in the environment. */
function rulesOf(c: Layout, i: number): { rules: PrivatePackageRules; dir: string } {
  const base = path.join(scratch, `c${i}`);
  const dir = path.join(base, "proj");
  const home = path.join(base, "home");
  for (const d of [dir, path.join(home, "AppData", "Roaming"), path.join(home, "AppData", "Local")]) fs.mkdirSync(d, { recursive: true });
  for (const [root, files] of [[dir, c.files ?? {}], [home, c.homeFiles ?? {}]] as const) {
    for (const [f, t] of Object.entries(files)) {
      fs.mkdirSync(path.dirname(path.join(root, f)), { recursive: true });
      fs.writeFileSync(path.join(root, f), t);
    }
  }
  const env = { HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(home, "none"), ProgramData: path.join(home, "pd"), PATH: "" };
  return { rules: PrivatePackageRules.read([dir], env), dir };
}

const GITLAB = "@acme:registry=https://${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/\n//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=${CI_JOB_TOKEN}\n";
const AZURE = 'npmScopes:\n  acme:\n    npmRegistryServer: "https://pkgs.dev.azure.com/acme/_packaging/feed/npm/registry"\nnpmRegistries:\n  "//pkgs.dev.azure.com/acme/_packaging/feed/npm/registry":\n    npmAlwaysAuth: true\n    npmAuthToken: "${AZURE_TOKEN}"\n';

let n = 0;
describe("F1 / F2: ordinary credential lines keep the project's public npm packages checked", () => {
  const PUBLIC: Layout[] = [
    { name: "IBM: //${NPM_REGISTRY}/:_authToken in the project's .npmrc", files: { ".npmrc": "//${NPM_REGISTRY}/:_authToken=${NPM_AUTH_TOKEN}\n" } },
    { name: "GitLab's documented scope and credential lines, in the project", files: { ".npmrc": GITLAB } },
    { name: "GitLab's documented credential line alone, in the user's ~/.npmrc (every project of the machine)", homeFiles: { ".npmrc": "//${CI_SERVER_HOST}/api/v4/projects/${CI_PROJECT_ID}/packages/npm/:_authToken=${CI_JOB_TOKEN}\n" } },
    { name: "a variable host and port with a password", files: { ".npmrc": "//${HOST}:${PORT}/npm/:_password=${PW}\n//${HOST}:${PORT}/npm/:username=ci\n" } },
    { name: "Yarn: an Azure Artifacts scope and its npmRegistries auth", files: { ".yarnrc.yml": AZURE } },
    { name: "Yarn: a JFrog scope and its npmRegistries auth", files: { ".yarnrc.yml": 'npmScopes:\n  acme:\n    npmRegistryServer: "https://acme.jfrog.io/artifactory/api/npm/npm-registry"\nnpmRegistries:\n  "//acme.jfrog.io/artifactory/api/npm/npm-registry":\n    npmAuthIdent: "${JFROG_IDENT}"\n' } },
    { name: "Yarn: the same Azure auth in the user's ~/.yarnrc.yml", homeFiles: { ".yarnrc.yml": AZURE } },
    { name: "Yarn: npmRegistries keyed with a scheme", files: { ".yarnrc.yml": 'npmRegistries:\n  "https://pkgs.dev.azure.com/acme/_packaging/feed/npm/registry":\n    npmAuthToken: "${AZURE_TOKEN}"\n' } },
    { name: "Yarn 1: a variable-host credential", files: { ".yarnrc": '"//${NPM_REGISTRY}/:_authToken" "${NPM_AUTH_TOKEN}"\n' } },
  ];
  for (const c of PUBLIC) {
    it(c.name, () => {
      const { rules, dir } = rulesOf(c, n++);
      expect(rules.ecosystemWide("npm", dir, false)).toBeNull();
      expect(rules.reasonFor("npm", "left-pad")).toBeNull();
    });
  }

  it("the scope those lines are for stays private (GitLab, Azure)", () => {
    const scoped: Layout[] = [{ name: "gitlab", files: { ".npmrc": GITLAB } }, { name: "azure", files: { ".yarnrc.yml": AZURE } }];
    for (const c of scoped) {
      const { rules } = rulesOf(c, n++);
      expect(rules.reasonFor("npm", "@acme/util"), c.name).not.toBeNull();
      expect(rules.reasonFor("npm", "left-pad"), c.name).toBeNull();
    }
  });
});

describe("what was private stays private", () => {
  const PRIVATE: Layout[] = [
    { name: "a key that is a variable", files: { ".npmrc": "${REG_KEY}=https://npm.acme.example/\n" } },
    { name: "a URL key whose field is a variable", files: { ".npmrc": "//npm.acme.example/:${FIELD}=https://npm.acme.example/\n" } },
    { name: "registry= private beside a credential line", files: { ".npmrc": "registry=https://npm.acme.example/\n//npm.acme.example/:_authToken=${T}\n" } },
    { name: "registry= private in a section", files: { ".npmrc": "[prod]\nregistry=https://npm.acme.example/\n" } },
    { name: "registry= private in a section named by a URL", files: { ".npmrc": "[//npm.acme.example/]\nregistry=https://npm.acme.example/\n" } },
    { name: "a variable-host registry= (not a credential)", files: { ".npmrc": "registry=https://${NPM_REGISTRY}/\n" } },
    { name: "Yarn: npmRegistryServer private beside its auth", files: { ".yarnrc.yml": 'npmRegistryServer: "https://npm.acme.example"\nnpmRegistries:\n  "//npm.acme.example":\n    npmAuthToken: x\n' } },
    { name: "Yarn: a registry under a key this server does not read", files: { ".yarnrc.yml": 'npmRegistryServer: "https://registry.yarnpkg.com"\nzq: { npmRegistryServer: "https://npm.acme.example" }\n' } },
  ];
  for (const c of PRIVATE) {
    it(c.name, () => {
      const { rules, dir } = rulesOf(c, n++);
      expect(rules.ecosystemWide("npm", dir, false)).not.toBeNull();
    });
  }
});
