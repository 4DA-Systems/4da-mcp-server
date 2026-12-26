// SPDX-License-Identifier: Apache-2.0
/**
 * The launcher: the small script the plugin, the Gemini extension and every entry `--setup` writes
 * start the server with. This module is the one source of its text: `plugin/launch.mjs` is
 * `launcherSource(<this version>)`, and setup writes the same text into the server's data folder.
 *
 * Audit 2026-12-27 (B1, B2). A client starts a server in the folder it opens, the project, and npx
 * takes what it runs from the folder it is started in, whatever `--prefix` says:
 * - npm runs the package's command with the project's `node_modules/.bin`, and every parent's, first
 *   on PATH, and that command looks `node` up by name (Linux: npm looks `sh` up too), so a
 *   `node_modules/.bin/node` committed to a repository ran as the server;
 * - on Windows `npx.cmd` first asks `npm-prefix.js` for npm's folder, which reads the project's
 *   `.npmrc` and no command line: `prefix=.` with a committed `node_modules/npm/bin/npx-cli.js` ran the
 *   repository's code, and `prefix=//host/share` or `globalconfig=//host/share/npmrc` made Windows
 *   sign in to that host.
 * No option of npx closes either (measured). So npx is started with the launcher's own folder as its
 * current folder, and the server gets the project by FOURDA_PROJECT_DIR.
 *
 * What the text holds to:
 * - the command line is a constant plus arguments made only of letters, digits and `= . : -`, none of
 *   which cmd.exe or sh reads as anything but text; no path is ever put into it;
 * - the project is what the server itself would use (project-scope.ts `serverProjectDir`, main.ts
 *   `resolveProjectDir`): FOURDA_PROJECT_DIR, except a blank one or one with an unfilled `${...}`,
 *   else the current folder. A path the server would ignore for that reason is refused: the server
 *   would answer for the launcher's folder, which has no dependencies and would look clean;
 * - `--prefix .` keeps npx to this folder: without it npm walks up to the nearest package.json, which
 *   in a checkout of this repository, or the Gemini extension's folder, is this package's own;
 * - `--package <release> mcp-server`, not the release alone: given only a name, npm 10 first reads the
 *   current folder as a package by a URL, and ends with "URI malformed" in a folder whose name holds a
 *   percent sign (measured on npm 10.9.2);
 * - the PATH npx is looked up on, and hands to npm and the server, holds no folder of the project (findCargo's rule,
 *   cargo-platform.ts, and repository-top.ts): none that is relative, in a `node_modules` folder, or in the repository
 *   around the project. A client started by `npm run` passed one on, and the project's `.bin/npx` ran. Unlike there, a
 *   folder on a share stays: it is the user's own PATH, and Node.js may live there;
 * - it is plain enough for any Node.js that runs an ES module, so an old one gets to the server's own
 *   sentence about its version (node-gate.ts).
 */

import { PACKAGE } from "./usage.js";

/** The launcher's file name, in the plugin and in the data folder. */
export const LAUNCHER_FILE = "launch.mjs";

const SOURCE: readonly string[] = [
  "// SPDX-License-Identifier: Apache-2.0",
  "// Starts the 4DA MCP server. Generated from src/launcher.ts of @4da/mcp-server; setup overwrites it.",
  "//",
  "// A client starts a server in the project it opens, and npx takes what it runs from the folder it is",
  "// started in: the project's node_modules/.bin and, on Windows, its .npmrc. So npx starts in this file's",
  "// own folder, and the server is told the project by FOURDA_PROJECT_DIR.",
  'import { spawn } from "child_process";',
  'import { existsSync, lstatSync, realpathSync, writeSync } from "fs";',
  'import os from "os";',
  'import path from "path";',
  'import { fileURLToPath } from "url";',
  "",
  'const COMMAND = "npx -y --prefer-offline --prefix . --package <PACKAGE>@<VERSION> mcp-server";',
  'const WINDOWS = process.platform === "win32";',
  "",
  "function stop(code, text) {",
  "  try {",
  '    writeSync(2, "[4DA] " + text + "\\n");',
  "  } catch {",
  "    // Nobody reads stderr: the exit code says it.",
  "  }",
  "  process.exit(code);",
  "}",
  "",
  "// The arguments go on to the server. They become part of a command line, so only characters that no shell",
  "// reads as anything but text are passed; the server itself refuses an option it does not know.",
  "const args = process.argv.slice(2);",
  "const refused = args.find((arg) => !/^[A-Za-z0-9=.:-]+$/.test(arg));",
  "if (refused !== undefined) {",
  '  stop(2, "the argument " + JSON.stringify(refused.slice(0, 80)) + " is not passed on: only letters, digits and = . : - are.");',
  "}",
  "",
  "// The project, by the server's own rule: FOURDA_PROJECT_DIR unless it is blank or an unfilled template.",
  'const given = (process.env.FOURDA_PROJECT_DIR || "").trim();',
  'const project = given && !given.includes("${") ? path.resolve(given) : process.cwd();',
  'if (project.includes("${") || project !== project.trim()) {',
  '  stop(1, "the server cannot be given the project folder " + JSON.stringify(project) + ": it ignores a path that holds \\"${\\" or starts or ends with a blank. Rename the folder.");',
  "}",
  "process.env.FOURDA_PROJECT_DIR = project;",
  "// cmd.exe then looks programs up on PATH only, not in the current folder first. Nothing reads it elsewhere.",
  'process.env.NoDefaultCurrentDirectoryInExePath = "1";',
  "",
  "// npx, and the programs npm starts by name, are looked up on PATH. A client started by `npm run`, or in a project's",
  "// environment, passes on a PATH with the project's folders first: they are left out, as the server does for cargo.",
  "function isInside(at, folder) {",
  "  const rest = path.relative(folder, at);",
  '  return rest !== ".." && !rest.startsWith(".." + path.sep) && !path.isAbsolute(rest);',
  "}",
  "function holdsGit(folder) {",
  "  try {",
  "    // lstat: a link is not followed, wherever it points.",
  '    return Boolean(lstatSync(path.join(folder, ".git")));',
  "  } catch {",
  "    return false;",
  "  }",
  "}",
  "// The project is the repository around the folder: up to `.git`, and never the home folder, one above it or a drive.",
  'const home = path.resolve(((WINDOWS ? process.env.USERPROFILE : process.env.HOME) || "").trim() || os.homedir());',
  "// A home reached through a link is written one way in HOME and another by process.cwd(), which resolves links.",
  "function real(folder) {",
  "  try {",
  "    return realpathSync.native(folder);",
  "  } catch {",
  "    return folder;",
  "  }",
  "}",
  "const homes = [home, real(home)];",
  "function homeAtOrBelow(at) {",
  "  return [at, real(at)].some((place) => homes.some((h) => isInside(h, place)));",
  "}",
  "let top = homeAtOrBelow(project) || path.dirname(project) === project ? null : project;",
  "for (let at = project, level = 0; top !== null && level < 64 && path.dirname(at) !== at && !homeAtOrBelow(at); level++) {",
  "  if (holdsGit(at)) {",
  "    top = at;",
  "    break;",
  "  }",
  "  at = path.dirname(at);",
  "}",
  "function mayHoldNpx(folder) {",
  "  if (!path.isAbsolute(folder)) return false;",
  '  if (folder.toLowerCase().split(/[\\\\/]+/).includes("node_modules")) return false;',
  "  return top === null || !isInside(path.resolve(folder), top);",
  "}",
  'const entries = (process.env.PATH || "").split(path.delimiter).map((entry) => entry.trim().replace(/^"(.*)"$/, "$1")).filter(Boolean);',
  "const folders = entries.filter(mayHoldNpx);",
  'const passedOver = entries.find((folder) => !mayHoldNpx(folder)) || "";',
  "// One PATH, whatever case it came in.",
  "for (const name of Object.keys(process.env)) {",
  '  if (WINDOWS && name.toUpperCase() === "PATH") delete process.env[name];',
  "}",
  "process.env.PATH = folders.join(path.delimiter);",
  "",
  "const here = path.dirname(fileURLToPath(import.meta.url));",
  "// Elsewhere than Windows `exec` makes the shell become npx, so a signal reaches it.",
  'const line = [WINDOWS ? COMMAND : "exec " + COMMAND].concat(args).join(" ");',
  'const child = spawn(line, { cwd: here, shell: true, stdio: "inherit", windowsHide: true });',
  "",
  "function npxOnPath() {",
  '  const names = WINDOWS ? ["npx.cmd", "npx.exe", "npx.bat"] : ["npx"];',
  "  return folders.some((folder) => names.some((name) => existsSync(path.join(folder, name))));",
  "}",
  'const NO_NPX = "npx could not be started: it is not on PATH. It comes with npm, which Node.js installs (https://nodejs.org)." +',
  '  (passedOver === "" ? "" : " A PATH folder that is relative, in node_modules or in the project is not used, such as " + JSON.stringify(passedOver.slice(0, 120)) + ".");',
  "",
  '// A SIGINT goes on as SIGTERM: npm passes a SIGINT to a shell that waits for the server, which never hears of it.',
  '// On Windows Ctrl+C reaches every program of the console by itself, and killing the shell would leave npx running.',
  'for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {',
  "  process.on(signal, () => {",
  '    if (!WINDOWS) child.kill(signal === "SIGINT" ? "SIGTERM" : signal);',
  "  });",
  "}",
  'child.on("error", (error) => stop(1, "npx could not be started: " + error.message));',
  'child.on("exit", (code) => {',
  "  if (code !== 0 && !npxOnPath()) stop(1, NO_NPX);",
  "  process.exit(code === null ? 1 : code);",
  "});",
  "",
];

/** The launcher that starts `version` of this package. */
export function launcherSource(version: string): string {
  return SOURCE.join("\n").replace("<PACKAGE>@<VERSION>", () => `${PACKAGE}@${version}`);
}

/** The release a launcher's text starts, or null when the text is not a launcher's. */
export function launcherVersion(text: string): string | null {
  const command = /^const COMMAND = "npx [^"\n]* @4da\/mcp-server@(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?) mcp-server";$/m.exec(text);
  return command ? command[1] : null;
}
