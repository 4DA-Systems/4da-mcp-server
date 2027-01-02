// SPDX-License-Identifier: Apache-2.0
/**
 * Review 9 (2026-12-21), F6, in dependency_check's own words. For a name withheld because the project's default
 * index is not known as public, the answer ended with "if that registry proxies the public one, add its host to
 * FOURDA_PUBLIC_MIRRORS" whatever the reason said.
 *
 * Before the fix: a private index in a virtual environment BESIDE the project (one the project is not installed
 * with) got the mirror advice, contradicting the reason's own remedy (remove or correct the setting in that file).
 * Now the remedy follows the reason: the mirror where the reason says the setting may name one, or where the
 * registry has a host and the reason gives no remedy of its own; else "correct or remove the setting".
 * (No host at all: private-uv-findlinks. A reason with a host and no hint: a1125-w2-hook-round22, S3.)
 *
 * Made-up names carry `zq`; the names are withheld before any lookup, and FOURDA_OFFLINE is set.
 */
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { LiveIntelligence } from "../live/index.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { resetPrivateGuard } from "../live/private-guard.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";
import { dispatchTool } from "../tool-dispatch.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

let scratch: string;
let n = 0;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
};
const PIP_CONF = "[global]\nindex-url = https://pypi.zqcorp.dev/simple\n";
const MIRROR_ADVICE = "add its host to FOURDA_PUBLIC_MIRRORS and the package is checked like any other";
const CORRECT_ADVICE = "correct or remove the setting the reason names, then call dependency_check again";

beforeAll(() => {
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1221-r9-remedy-")));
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
    FOURDA_OFFLINE: "1",
  })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|goproxy|goprivate|virtual_env|conda|prefix$)/i.test(k)) setEnv(k, undefined);
});
afterEach(() => {
  clearLiveIntelligence();
  resetPrivateGuard();
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // Windows: left for the OS temp cleaner.
  }
});

/** dependency_check's reason for a name the project does not install, asked of the server whose project is `project`. */
async function reasonFor(project: string, item: { ecosystem: string; package: string; to: string } = { ecosystem: "PyPI", package: "zq-pynew", to: "1.0.0" }): Promise<string> {
  resetPrivateGuard();
  const live = new LiveIntelligence(null);
  const { entries, discovery } = scanProjectTree(project);
  live.initFromProjectTree(project, treeResolutionGroups(entries), discovery);
  setLiveIntelligence(live);
  const answer = (await dispatchTool("dependency_check", null, { items: [item] })) as { content?: Array<{ text?: string }> };
  const parsed = JSON.parse((answer.content ?? []).map((c) => c.text ?? "").join("\n")) as { results: Array<{ verdict: string; not_checked?: string; reason: string }> };
  expect(parsed.results[0]).toMatchObject({ verdict: "unknown", not_checked: "private" });
  return parsed.results[0].reason;
}

describe("review 9, F6: dependency_check's remedy for a withheld name follows the reason", () => {
  it("a private index in a virtual environment beside the project: correct or remove the setting, no mirror advice", async () => {
    const base = path.join(scratch, `beside${n++}`);
    const project = path.join(base, "code", "app");
    write(project, { "requirements.txt": "requests==2.32.3\n" });
    write(path.join(base, "code", "other-tool"), { "pyvenv.cfg": "home = x\n", "pip.ini": PIP_CONF, "pip.conf": PIP_CONF });
    const reason = await reasonFor(project);
    expect(reason).toContain("pypi.zqcorp.dev");
    expect(reason).toContain("remove or correct the setting in that file");
    expect(reason).toContain(CORRECT_ADVICE);
    expect(reason).not.toContain(MIRROR_ADVICE);
  });

  it("npm's own global npmrc read while npm_config_globalconfig names another file (pnpm run): correct or remove it, no mirror advice", async () => {
    const base = path.join(scratch, `npmglobal${n++}`);
    const project = path.join(base, "app");
    write(project, { "package.json": JSON.stringify({ name: "app", version: "1.0.0" }) });
    // A prefix of our own on every platform: npm's global file is <prefix>/etc/npmrc.
    setEnv("npm_config_prefix", path.join(base, "npm-prefix"));
    setEnv("npm_config_globalconfig", path.join(base, "pnpm", "rc"));
    write(path.join(base, "npm-prefix", "etc"), { npmrc: "registry=https://npm.zqcorp.dev/\n" });
    try {
      const reason = await reasonFor(project, { ecosystem: "npm", package: "zq-npmnew", to: "1.0.0" });
      expect(reason).toContain("npm.zqcorp.dev");
      expect(reason).toContain("npm's own global configuration");
      expect(reason).toContain(CORRECT_ADVICE);
      expect(reason).not.toContain(MIRROR_ADVICE);
      // Not under another manager: npm reads that file for this project, and how to declare a mirror is said.
      setEnv("npm_config_globalconfig", undefined);
      clearLiveIntelligence();
      const plain = await reasonFor(project, { ecosystem: "npm", package: "zq-npmnew", to: "1.0.0" });
      expect(plain).toContain(MIRROR_ADVICE);
    } finally {
      setEnv("npm_config_prefix", undefined);
      setEnv("npm_config_globalconfig", undefined);
    }
  });

  it("a private index in the project's own .venv: how to declare a mirror is said, as before", async () => {
    const base = path.join(scratch, `own${n++}`);
    const project = path.join(base, "app");
    write(project, { "requirements.txt": "requests==2.32.3\n", ".venv/pyvenv.cfg": "home = x\n", ".venv/pip.ini": PIP_CONF, ".venv/pip.conf": PIP_CONF });
    const reason = await reasonFor(project);
    expect(reason).toContain("pypi.zqcorp.dev");
    expect(reason).toContain(MIRROR_ADVICE);
    expect(reason).not.toContain(CORRECT_ADVICE);
  });
});
