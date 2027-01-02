// SPDX-License-Identifier: Apache-2.0
/**
 * Review 17, item E: 0d7aafb removed the scan's private set (privateSetReason) from privateMatches. For a request made
 * for ANOTHER project, compare the guard's answer with the current privateMatches and with 79e5eba's (patched onto the
 * server's layer at run time), over a server project holding every kind of private source and many spellings. A name
 * withheld before and sent now is a regression of the delta. Stubbed fetch; made-up names carry `zq`.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { callMark, LiveIntelligence, type ProjectWalk } from "../live/index.js";
import { guardRefusalReason, nameForms, privateNameInText, resetPrivateGuard, withPrivateContext } from "../live/private-guard.js";
import { clearLiveIntelligence, setLiveIntelligence } from "../live-singleton.js";
import { scanProjectTree, treeResolutionGroups } from "../project-tree.js";

vi.mock("../live/cargo-platform.js", async (importOriginal) => ({ ...(await importOriginal<typeof import("../live/cargo-platform.js")>()), activeCratesForHost: () => null }));

const BASE = path.join(os.tmpdir(), "4da-r17-cross");
let scratch: string;
const saved = new Map<string, string | undefined>();
const setEnv = (k: string, v: string | undefined) => {
  if (!saved.has(k)) saved.set(k, process.env[k]);
  if (v === undefined) delete process.env[k];
  else process.env[k] = v;
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const write = (root: string, files: Record<string, string>) => {
  for (const [rel, text] of Object.entries(files)) {
    fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
    fs.writeFileSync(path.join(root, rel), text);
  }
};
const walkOf = (dir: string): ProjectWalk => () => {
  const { entries, discovery } = scanProjectTree(dir);
  return { groups: treeResolutionGroups(entries), discovery };
};
const I = `sha512-${"A".repeat(86)}==`;
const ALL = ["npm", "crates.io", "PyPI", "Go", "RubyGems", "Packagist"];

beforeEach(() => {
  resetPrivateGuard();
  fs.mkdirSync(BASE, { recursive: true });
  scratch = fs.realpathSync(fs.mkdtempSync(path.join(BASE, "ut-")));
  const home = path.join(scratch, "home");
  fs.mkdirSync(home, { recursive: true });
  for (const [k, v] of Object.entries({ HOME: home, USERPROFILE: home, APPDATA: path.join(home, "AppData", "Roaming"), LOCALAPPDATA: path.join(home, "AppData", "Local"), XDG_CONFIG_DIRS: path.join(home, "xdg-none"), XDG_CONFIG_HOME: path.join(home, ".config"), ProgramData: path.join(home, "ProgramData"), CARGO_HOME: path.join(home, ".cargo"), FOURDA_MCP_HOME: path.join(home, "4da-mcp"), GOENV: "off", UV_NO_CONFIG: "1" })) setEnv(k, v);
  for (const k of Object.keys(process.env)) if (/^(npm_config_|pnpm_config_|yarn_|bun_config_|pip_|uv_index|uv_default|fourda_private|fourda_public|fourda_offline|goproxy|goprivate|virtual_env|https?_proxy)/i.test(k)) setEnv(k, undefined);
  vi.stubGlobal("fetch", vi.fn(async () => json({ error: "Not found" }, 404)));
});
afterEach(() => {
  vi.unstubAllGlobals();
  clearLiveIntelligence();
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  saved.clear();
  resetPrivateGuard();
  try {
    fs.rmSync(scratch, { recursive: true, force: true });
  } catch {
    // left
  }
});

/** 79e5eba's privateMatches: the scan's private set read beside privateReasonExact. */
function oldPrivateMatches(this: Record<string, (...a: unknown[]) => unknown>, ecosystem: string, name: string): Array<{ ecosystem: string; why: string }> {
  const forms = nameForms(name);
  const out: Array<{ ecosystem: string; why: string }> = [];
  for (const eco of [ecosystem, ...ALL.filter((e) => e !== ecosystem)]) {
    for (const form of forms) {
      const why = (this.privateReasonExact(eco, form) ?? this.privateSetReason(eco, form)) as string | null;
      if (why) out.push({ ecosystem: eco, why });
    }
  }
  const scope = this.privateScopeFragment(forms) as string | null;
  if (scope) out.push({ ecosystem: "npm", why: scope });
  const short = this.privateShortName(forms) as { ecosystem: string; why: string } | null;
  if (short) out.push(short);
  return out;
}

describe("R17-E: the server's reasons for another project's request, before and after 0d7aafb", () => {
  it("no name withheld for another project at 79e5eba is sent now", async () => {
    const proj = path.join(scratch, "server");
    const npmLock = {
      name: "proj", version: "1.0.0", lockfileVersion: 3, requires: true,
      packages: {
        "": { name: "proj", version: "1.0.0", dependencies: { ms: "2.1.3", "zq-host": "1.0.0", "zq-git": "github:zqorg/zq-git", "@zqs/scoped": "1.0.0", zqdual: "1.0.0", "zq-file": "file:../zq-file", "zq-tar": "https://zqcorp.dev/zq-tar-1.0.0.tgz" } },
        "node_modules/ms": { version: "2.1.3", resolved: "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz", integrity: I },
        "node_modules/zq-host": { version: "1.0.0", resolved: "https://npm.zqcorp.dev/zq-host/-/zq-host-1.0.0.tgz", integrity: I },
        "node_modules/zq-git": { version: "1.0.0", resolved: "git+ssh://git@github.com/zqorg/zq-git.git#abc", integrity: I },
        "node_modules/@zqs/scoped": { version: "1.0.0", resolved: "https://npm.zqcorp.dev/@zqs/scoped/-/scoped-1.0.0.tgz", integrity: I },
        "node_modules/zqdual": { version: "1.0.0", resolved: "https://registry.npmjs.org/zqdual/-/zqdual-1.0.0.tgz", integrity: I },
        "node_modules/ms/node_modules/zqdual": { version: "2.0.0", resolved: "https://npm.zqcorp.dev/zqdual/-/zqdual-2.0.0.tgz", integrity: I },
        "node_modules/zq-file": { resolved: "../zq-file", link: true },
        "node_modules/zq-tar": { version: "1.0.0", resolved: "https://zqcorp.dev/zq-tar-1.0.0.tgz", integrity: I },
      },
    };
    write(proj, {
      "package.json": JSON.stringify({ name: "proj", version: "1.0.0", dependencies: npmLock.packages[""].dependencies }),
      "package-lock.json": JSON.stringify(npmLock),
      ".npmrc": "@zqco:registry=https://npm.zqcorp.dev/\n",
      "py/requirements.txt": "--extra-index-url https://pypi.zqcorp.dev/simple\nzq_py_extra==1.0.0\nrequests==2.32.3\n",
      "rs/Cargo.toml": '[package]\nname = "zqrs"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nzq-gitcrate = { git = "https://github.com/zqorg/zq-gitcrate" }\nserde = "1"\n',
      "rs/Cargo.lock": 'version = 3\n\n[[package]]\nname = "serde"\nversion = "1.0.200"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "aa"\n\n[[package]]\nname = "zq-gitcrate"\nversion = "0.1.0"\nsource = "git+https://github.com/zqorg/zq-gitcrate#abc"\n\n[[package]]\nname = "zqrs"\nversion = "0.1.0"\ndependencies = ["serde", "zq-gitcrate"]\n',
      "go/go.mod": "module example.com/zqapp\n\ngo 1.22\n\nrequire github.com/zqorg/zqmod v1.0.0\n",
      "go/go.sum": "github.com/zqorg/zqmod v1.0.0 h1:AAAA=\ngithub.com/zqorg/zqmod v1.0.0/go.mod h1:BBBB=\n",
    });
    write(scratch, { "zq-file/package.json": JSON.stringify({ name: "zq-file", version: "1.0.0" }) });
    const server = new LiveIntelligence(null);
    setLiveIntelligence(server);
    expect(server.readProject(proj, walkOf(proj))).toBe(true);
    await server.beginCall(callMark());
    server.refreshIfLockfilesChanged();
    await server.scanVulnerabilities(proj, { forceRefresh: true });
    // Two other projects: one installs nothing of these, one installs some of them publicly in other ecosystems.
    const otherA = path.join(scratch, "a");
    write(otherA, { "requirements.txt": "requests==2.32.3\n" });
    const otherB = path.join(scratch, "b");
    write(otherB, { "requirements.txt": "requests==2.32.3\nzq-git==1.0.0\nzqdual==1.0.0\nzq-host==1.0.0\nzq-tar==1.0.0\nzq-file==1.0.0\nscoped==1.0.0\n" });
    const layers = [otherA, otherB].map((d) => {
      const l = new LiveIntelligence(null);
      expect(l.readProject(d, walkOf(d))).toBe(true);
      return l;
    });
    const bases = ["zq-host", "zq-git", "@zqs/scoped", "zqs", "zqdual", "zq-file", "zq-tar", "zq_py_extra", "zq-py-extra", "zq-gitcrate", "zqrs", "github.com/zqorg/zqmod", "github.com/zqorg/zqmod/sub/pkg", "zqco", "@zqco/x", "scoped", "ms", "requests", "serde"];
    const spell = (n: string) => [n, n.toUpperCase(), `${n}@1.0.0`, `pkg:npm/${n}@1.0.0`, `npm:${n}`, n.replace(/-/g, "\u2010"), n.replace(/-/g, "_"), ` ${n} `];
    const diffs: string[] = [];
    let compared = 0;
    const s = server as unknown as Record<string, unknown>;
    const current = s.privateMatches as (...a: unknown[]) => unknown;
    for (const layer of layers) {
      for (const b of bases) {
        for (const n of spell(b)) {
          for (const eco of ALL) {
            s.privateMatches = current;
            const now = withPrivateContext(layer, () => guardRefusalReason(eco, n));
            s.privateMatches = oldPrivateMatches;
            const before = withPrivateContext(layer, () => guardRefusalReason(eco, n));
            s.privateMatches = current;
            compared++;
            if (before !== null && now === null) diffs.push(`SENT NOW ${path.basename(layer.getProjectRoot() ?? "")} ${eco}:${JSON.stringify(n)} (79e5eba: ${before.slice(0, 160)})`);
            if (before === null && now !== null) diffs.push(`withheld now only ${path.basename(layer.getProjectRoot() ?? "")} ${eco}:${JSON.stringify(n)}`);
          }
          // The HN path: a term in free text.
          s.privateMatches = current;
          const tNow = withPrivateContext(layer, () => privateNameInText(`what about ${n} today`));
          s.privateMatches = oldPrivateMatches;
          const tBefore = withPrivateContext(layer, () => privateNameInText(`what about ${n} today`));
          s.privateMatches = current;
          compared++;
          if (tBefore && !tNow) diffs.push(`TEXT SENT NOW ${path.basename(layer.getProjectRoot() ?? "")} ${JSON.stringify(n)}`);
        }
      }
    }
    for (const l of layers) l.dispose();
    expect(compared).toBeGreaterThan(2000);
    expect(diffs.filter((d) => d.startsWith("SENT") || d.startsWith("TEXT")), diffs.join("\n")).toEqual([]);
  });
});
