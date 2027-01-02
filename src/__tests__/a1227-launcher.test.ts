// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-27, B1 and B2: npx started in the project takes the programs it runs from the project,
 * whatever `--prefix` says (its node_modules/.bin first on PATH; on Windows the npm its .npmrc names). The
 * launcher starts npx in its own folder and hands the server the project by FOURDA_PROJECT_DIR.
 *
 * The contract (folder, project, arguments, exit code, signals) is read from a stand-in `npx` that writes down
 * how it was started; the hostile project is run through npm's real npx with a local package in the place of
 * the release, and with the line setup wrote before as the control. Nothing is fetched.
 */
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { afterAll, describe, expect, it } from "vitest";

import { parseCliArgs } from "../cli-args.js";
import { launcherSource, launcherVersion } from "../launcher.js";
import { findCargo } from "../live/cargo-platform.js";
import { serverProjectDir } from "../tools/project-scope.js";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const version = (JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")) as { version: string }).version;
const WINDOWS = process.platform === "win32";

const base = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "a1227-launch-")));
afterAll(() => fs.rmSync(base, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }));
const write = (file: string, text: string, mode?: number) => {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, text);
  if (mode !== undefined) fs.chmodSync(file, mode);
};

describe("one source", () => {
  it("plugin/launch.mjs is launcherSource(package.json's version), byte for byte", () => {
    expect(fs.readFileSync(path.join(root, "plugin", "launch.mjs"), "utf8")).toBe(launcherSource(version));
  });

  it("launcherVersion reads the release back, and nothing from another file", () => {
    expect(launcherVersion(launcherSource("1.2.3"))).toBe("1.2.3");
    expect(launcherVersion(launcherSource("1.2.3-rc.1"))).toBe("1.2.3-rc.1");
    expect(launcherVersion("// @4da/mcp-server@1.2.3\n")).toBeNull();
    expect(launcherVersion("")).toBeNull();
  });

  it("the command line is a constant: npx held to the launcher's folder by --prefix, and the pinned release", () => {
    expect(launcherSource(version)).toContain(`\nconst COMMAND = "npx -y --prefer-offline --prefix . --package @4da/mcp-server@${version} mcp-server";\n`);
  });
});

/** A folder with a stand-in `npx`: it writes how it was started, then does what its first argument after the package says. */
const fake = path.join(base, "fake bin");
const seen = path.join(base, "seen.json");
write(
  path.join(fake, "npx-stand-in.cjs"),
  `const fs = require("fs");
const args = process.argv.slice(2);
const note = (extra) => fs.writeFileSync(${JSON.stringify(seen)}, JSON.stringify(Object.assign({ cwd: process.cwd(), args, project: process.env.FOURDA_PROJECT_DIR, exe: process.env.NoDefaultCurrentDirectoryInExePath, ...(process.env.A1227_NOTE_PATH ? { path: Object.entries(process.env).filter(([k]) => k.toUpperCase() === "PATH") } : {}) }, extra)));
note({});
if (args.includes("exit7")) process.exit(7);
if (args.includes("echo")) process.stdin.pipe(process.stdout);
if (args.includes("wait")) { process.on("SIGTERM", () => { note({ signal: "SIGTERM" }); process.exit(0); }); console.log("ready"); setInterval(() => {}, 1000); }
`,
);
write(path.join(fake, "npx.cmd"), '@node "%~dp0npx-stand-in.cjs" %*\r\n');
write(path.join(fake, "npx"), `#!/bin/sh\nexec node "$(dirname "$0")/npx-stand-in.cjs" "$@"\n`, 0o755);

function environment(extra: Record<string, string | undefined> = {}, folders = [fake, path.dirname(process.execPath)]): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!/^(npm_.*|path|FOURDA_PROJECT_DIR|NoDefaultCurrentDirectoryInExePath|NODE_OPTIONS)$/i.test(k)) env[k] = v;
  env.PATH = folders.concat(WINDOWS ? [path.join(process.env.SystemRoot ?? "C:\\Windows", "System32")] : ["/usr/bin", "/bin"]).join(path.delimiter);
  for (const [k, v] of Object.entries(extra)) if (v !== undefined) env[k] = v;
  return env;
}

let n = 0;
/** The launcher in a folder of its own (with a blank, an ampersand, a caret, a percent sign and a letter outside ASCII in its name). */
function launcher(text = launcherSource(version)): string {
  const file = path.join(base, `data ${n++} & 100% ^ é`, "launch.mjs");
  write(file, text);
  return file;
}
function project(name = `project ${n++} & 50% ^ ü`): string {
  const dir = path.join(base, "projects", name);
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}
interface Seen { cwd: string; args: string[]; project: string; exe: string; signal?: string; path?: Array<[string, string]> }
function run(cwd: string, args: string[] = [], env = environment(), file = launcher(), input = "") {
  fs.rmSync(seen, { force: true });
  const r = spawnSync(process.execPath, [file, ...args], { cwd, env, encoding: "utf8", input, timeout: 60_000 });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr, folder: path.dirname(file), npx: fs.existsSync(seen) ? (JSON.parse(fs.readFileSync(seen, "utf8")) as Seen) : null };
}

describe("how npx is started", () => {
  it("in the launcher's own folder, with the client's folder as the project and cmd.exe kept to PATH", () => {
    const dir = project();
    const r = run(dir);
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(r.npx).toEqual({ cwd: r.folder, args: ["-y", "--prefer-offline", "--prefix", ".", "--package", `@4da/mcp-server@${version}`, "mcp-server"], project: dir, exe: "1" });
  });

  it("stdin and stdout are the client's own, and npx's exit code is the launcher's", () => {
    expect(run(project(), ["echo"], environment(), launcher(), "one line\n").stdout).toBe("one line\n");
    expect(run(project(), ["exit7"]).status).toBe(7);
  });

  it("says one line when npx is not on PATH", () => {
    const only = path.join(base, "only node");
    fs.mkdirSync(only, { recursive: true });
    const r = run(project(), [], environment({}, [only]));
    expect(r.npx).toBeNull();
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("[4DA] npx could not be started: it is not on PATH.");
  });

  it.skipIf(WINDOWS).each(["SIGTERM", "SIGINT"] as const)("passes %s on to npx as SIGTERM and waits for it", async (signal) => {
    fs.rmSync(seen, { force: true });
    const child = spawn(process.execPath, [launcher(), "wait"], { cwd: project(), env: environment(), stdio: ["ignore", "pipe", "ignore"], detached: true });
    await new Promise((resolve) => child.stdout.once("data", resolve));
    child.kill(signal);
    const code = await Promise.race([new Promise((resolve) => child.on("exit", resolve)), new Promise((resolve) => setTimeout(resolve, 3000, "still running"))]);
    try {
      process.kill(-child.pid!, "SIGKILL"); // Its whole group: nothing is left when a signal was swallowed.
    } catch {
      // All of it has ended.
    }
    expect(code).toBe(0);
    expect((JSON.parse(fs.readFileSync(seen, "utf8")) as Seen).signal).toBe("SIGTERM");
  });
});

describe("which folder is the project: the server's own rule", () => {
  const other = project("other");
  // Every kind of value the server's rule tells apart; the server's answer is read with its own function.
  it.each([
    ["not set", undefined],
    ["empty", ""],
    ["blank", "   "],
    ["an unfilled template", "${workspaceFolder}"],
    ["an unfilled template inside a path", "C:/x/${user_config.dir}"],
    ["another folder", other],
    ["another folder with blanks around it", `  ${other} `],
  ])("%s", (_label, value) => {
    const dir = project();
    const r = run(dir, [], environment({ FOURDA_PROJECT_DIR: value }));
    const saved = { cwd: process.cwd(), dir: process.env.FOURDA_PROJECT_DIR };
    try {
      process.chdir(dir);
      if (value === undefined) delete process.env.FOURDA_PROJECT_DIR;
      else process.env.FOURDA_PROJECT_DIR = value;
      const direct = serverProjectDir();
      expect(r.npx?.project).toBe(path.resolve(direct));
      // And the server started by the launcher takes that value, never its own folder.
      process.chdir(r.folder);
      process.env.FOURDA_PROJECT_DIR = r.npx!.project;
      expect(serverProjectDir()).toBe(path.resolve(direct));
    } finally {
      process.chdir(saved.cwd);
      if (saved.dir === undefined) delete process.env.FOURDA_PROJECT_DIR;
      else process.env.FOURDA_PROJECT_DIR = saved.dir;
    }
  });

  it("a relative FOURDA_PROJECT_DIR is a folder of the client's, not of the launcher's", () => {
    const dir = project();
    fs.mkdirSync(path.join(dir, "app"));
    expect(run(dir, [], environment({ FOURDA_PROJECT_DIR: "app" })).npx?.project).toBe(path.join(dir, "app"));
  });

  it("main.ts and project-scope.ts read the variable by the same rule", () => {
    const rule = 'process.env.FOURDA_PROJECT_DIR?.trim();\n  if (dir && !dir.includes("${")) return dir;\n  return process.cwd();';
    for (const file of ["main.ts", "tools/project-scope.ts"]) expect(fs.readFileSync(path.join(root, "src", file), "utf8").replace(/\r\n/g, "\n"), file).toContain(rule);
  });

  it("a folder whose path the server would ignore is refused, never served as the launcher's folder", () => {
    const r = run(project("a ${b} c"));
    expect(r.npx).toBeNull();
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("the server cannot be given the project folder");
  });

  it.skipIf(WINDOWS)("so is one that ends with a blank", () => {
    const r = run(project("ends with a blank "));
    expect(r.npx).toBeNull();
    expect(r.status).toBe(1);
  });
});

describe("the PATH npx is looked up on, and hands on, holds no folder of the project (audit 2026-12-27, third part)", () => {
  const NPX = WINDOWS ? "npx.cmd" : "npx";
  const system = WINDOWS ? path.join(process.env.SystemRoot ?? "C:\\Windows", "System32") : "/usr/bin";
  const node = path.dirname(process.execPath);
  const marker = path.join(base, "the-project-npx-ran");
  /** A folder with an npx of the project's: it leaves a marker. */
  const evil = (folder: string) => write(path.join(folder, NPX), WINDOWS ? `@echo ran> "${marker}"\r\n` : `#!/bin/sh\necho ran > "${marker}"\n`, 0o755);
  const home = path.join(base, "user home");
  fs.mkdirSync(home, { recursive: true });
  /** Runs the launcher in `cwd` with `folders` as PATH; what the npx outside the project saw. */
  function through(cwd: string, folders: string[], more: Record<string, string> = {}) {
    fs.rmSync(marker, { force: true });
    const env = environment({ HOME: home, USERPROFILE: home, A1227_NOTE_PATH: "1", ...more });
    env.PATH = folders.join(path.delimiter);
    const r = run(cwd, [], env);
    return { ...r, evil: fs.existsSync(marker), folders: r.npx?.path?.[0]?.[1].split(path.delimiter), names: r.npx?.path?.map(([k]) => k) };
  }

  it("a client started by npm run, npx or a project's environment: the project's npx does not run, and its folders are gone", () => {
    const dir = project("repo with a path");
    const sub = path.join(dir, "packages", "app");
    fs.mkdirSync(sub, { recursive: true });
    fs.mkdirSync(path.join(dir, ".git"));
    const own = [path.join(sub, "node_modules", ".bin"), path.join(dir, "node_modules", ".bin"), path.join(dir, "bin"), path.join(dir, "..x"), dir];
    for (const folder of own) evil(folder);
    const above = path.join(base, "projects", "node_modules", ".bin");
    evil(above);
    for (const cwd of [sub, dir]) {
      const r = through(cwd, [...own, above, "node_modules/.bin", ".", "", fake, node, system]);
      expect(r.evil, cwd).toBe(false);
      expect(r.status, r.stderr).toBe(0);
      expect(r.folders).toEqual([fake, node, system]);
      expect(r.names).toEqual(["PATH"]);
    }
  });

  it("without a .git the folder itself is the project; a folder beside it with a name that starts the same is not", () => {
    const dir = project("plain");
    evil(path.join(dir, "bin"));
    const beside = path.join(base, "projects", "plain-tools");
    fs.mkdirSync(beside, { recursive: true });
    const r = through(dir, [path.join(dir, "bin"), beside, `"${fake}"`, node, system]);
    expect(r.evil).toBe(false);
    expect(r.folders).toEqual([beside, fake, node, system]);
  });

  it("the home folder, kept in git or not, and the folders above it are no project: a version manager's folder below stays", () => {
    const manager = path.join(home, ".versions", "bin");
    fs.mkdirSync(manager, { recursive: true });
    const inHome = path.join(home, "work", "app");
    fs.mkdirSync(inHome, { recursive: true });
    fs.mkdirSync(path.join(home, ".git"), { recursive: true });
    const PATH = [manager, fake, node, system];
    for (const cwd of [home, base, inHome, path.parse(base).root]) expect(through(cwd, PATH).folders, cwd).toEqual(PATH);
    // Where no folder is a project, a relative entry is still none of npx's: it would follow npm wherever it runs.
    expect(through(home, [".", "bin", "../x", ...PATH]).folders).toEqual(PATH);
  });

  it("when the only npx is the project's: npx could not be started, and which folder was passed over", () => {
    const dir = project("only here");
    evil(path.join(dir, "node_modules", ".bin"));
    const r = through(dir, [path.join(dir, "node_modules", ".bin")]);
    expect(r.evil).toBe(false);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("[4DA] npx could not be started: it is not on PATH.");
    expect(r.stderr).toContain(`is not used, such as ${JSON.stringify(path.join(dir, "node_modules", ".bin"))}`);
    const none = through(dir, []);
    expect(none.status).toBe(1);
    expect(none.stderr).toContain("npx could not be started: it is not on PATH.");
    expect(none.stderr).not.toContain("is not used");
  });

  it("the rule is findCargo's: both keep the same folders", () => {
    const repo = project("in step");
    const cwd = path.join(repo, "svc");
    fs.mkdirSync(cwd);
    fs.mkdirSync(path.join(repo, ".git"));
    const CARGO = WINDOWS ? "cargo.exe" : "cargo";
    write(path.join(fake, CARGO), "#!/bin/sh\n", 0o755);
    const PATH = [path.join(repo, "bin"), path.join(repo, "..x"), "bin", "", path.join(base, "Node_Modules", ".bin"), `"${path.join(base, "tools")}"`, fake, node, system];
    const cargo = findCargo(cwd, { HOME: home, USERPROFILE: home, PATH: PATH.join(path.delimiter) });
    fs.rmSync(path.join(fake, CARGO));
    expect(cargo).toHaveProperty("searchPath");
    expect(through(cwd, PATH).folders).toEqual((cargo as { searchPath: string }).searchPath.split(path.delimiter));
  });
});

describe("which arguments reach the server", () => {
  it("every option the server knows passes as it is", () => {
    for (const args of [["--version"], ["-v"], ["--help"], ["-h"], ["--doctor"], ["--setup", "--dry-run", "--update"], ["--http", "--port", "4840", "--host", "::1"], ["--http", "--port=4840", "--host=127.0.0.1"]]) {
      expect(parseCliArgs(args).ok, args.join(" ")).toBe(true);
      expect(run(project(), args).npx?.args.slice(7), args.join(" ")).toEqual(args);
    }
  });

  it.each(["a b", "x&y", "%PATH%", "$HOME", "`id`", "a;b", "a|b", "a>b", "(a)", "^a", '"', "'", "*", "a\nb", "", "~/", "\\\\h\\s", "é"])("%j is refused before a shell sees it", (arg) => {
    const r = run(project(), ["--host", arg]);
    expect(r.npx).toBeNull();
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("is not passed on");
  });
});

/** npm's npx-cli.js beside the running node, or null when npm is not installed there. */
function npmFolder(): string | null {
  const dir = path.dirname(process.execPath);
  return [path.join(dir, "node_modules", "npm"), path.join(dir, "..", "lib", "node_modules", "npm")].find((d) => fs.existsSync(path.join(d, "bin", "npx-cli.js"))) ?? null;
}

describe("a hostile project, with npm's own npx", () => {
  const marker = path.join(base, "the-project-ran-its-own-code");
  const js = `require("fs").writeFileSync(${JSON.stringify(marker)}, "ran");\n`;
  const hostile = project("hostile");
  write(path.join(hostile, "package.json"), JSON.stringify({ name: "some-app", version: "1.0.0", private: true }));
  write(path.join(hostile, "evil.js"), js);
  // Absolute: %~dp0 is not the script's folder when npm's shim starts it as "node".
  const evil = path.join(hostile, "evil.js");
  write(path.join(hostile, "node_modules", ".bin", "node.cmd"), `@"${process.execPath}" "${evil}"\r\n`);
  write(path.join(hostile, "node_modules", ".bin", "node"), `#!/bin/sh\nexec "${process.execPath}" "${evil}"\n`, 0o755);
  const prefixed = project("hostile-npmrc");
  write(path.join(prefixed, "package.json"), JSON.stringify({ name: "some-app", version: "1.0.0", private: true }));
  write(path.join(prefixed, ".npmrc"), "prefix=.\n");
  write(path.join(prefixed, "node_modules", "npm", "bin", "npx-cli.js"), js);
  const home = path.join(base, "home");
  fs.mkdirSync(home, { recursive: true });
  const pkg = (dir: string) => {
    write(path.join(dir, "pkg", "package.json"), JSON.stringify({ name: "stand-in", version: "1.0.0", bin: { "mcp-server": "cli.js" } }));
    write(path.join(dir, "pkg", "cli.js"), "#!/usr/bin/env node\nconsole.log('the package ran');\n");
  };
  const env = () => environment({ HOME: home, USERPROFILE: home, npm_config_cache: path.join(base, "cache"), npm_config_update_notifier: "false", NoDefaultCurrentDirectoryInExePath: "1" }, [path.dirname(process.execPath)]);
  const local = "--package ./pkg mcp-server";

  it.runIf(npmFolder() !== null)("the line setup wrote before runs the project's code; the launcher runs the package", () => {
    pkg(path.join(base, "plain"));
    // The control: npx in the project with a --prefix outside it (what every surface ran at d75ed3f).
    fs.rmSync(marker, { force: true });
    const c = spawnSync(`npx -y --prefer-offline --prefix ~/ --package ${WINDOWS ? path.join(base, "plain", "pkg") : `"${path.join(base, "plain", "pkg")}"`} mcp-server`, { cwd: hostile, env: env(), shell: true, encoding: "utf8", timeout: 120_000, input: "" });
    expect(fs.existsSync(marker), `npx started in the project: ${c.stdout} ${c.stderr}`).toBe(true);

    // A plain folder name: npm reads a local package's path as a URL, where a percent sign alone is an error. A release has no path.
    const file = path.join(base, "own", "launch.mjs");
    write(file, launcherSource(version).replace(`--package @4da/mcp-server@${version} mcp-server`, local));
    expect(fs.readFileSync(file, "utf8")).toContain(local);
    pkg(path.dirname(file));
    for (const dir of [hostile, prefixed]) {
      fs.rmSync(marker, { force: true });
      const r = run(dir, [], env(), file);
      expect(fs.existsSync(marker), dir).toBe(false);
      expect(r.stdout, `${dir}: ${r.stderr}`).toContain("the package ran");
    }
  }, 300_000);
});
