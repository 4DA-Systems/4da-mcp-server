// SPDX-License-Identifier: Apache-2.0
// Starts the 4DA MCP server. Generated from src/launcher.ts of @4da/mcp-server; setup overwrites it.
//
// A client starts a server in the project it opens, and npx takes what it runs from the folder it is
// started in: the project's node_modules/.bin and, on Windows, its .npmrc. So npx starts in this file's
// own folder, and the server is told the project by FOURDA_PROJECT_DIR.
import { spawn } from "child_process";
import { existsSync, lstatSync, realpathSync, writeSync } from "fs";
import os from "os";
import path from "path";
import { fileURLToPath } from "url";

const COMMAND = "npx -y --prefer-offline --prefix . --package @4da/mcp-server@6.7.3 mcp-server";
const WINDOWS = process.platform === "win32";

function stop(code, text) {
  try {
    writeSync(2, "[4DA] " + text + "\n");
  } catch {
    // Nobody reads stderr: the exit code says it.
  }
  process.exit(code);
}

// The arguments go on to the server. They become part of a command line, so only characters that no shell
// reads as anything but text are passed; the server itself refuses an option it does not know.
const args = process.argv.slice(2);
const refused = args.find((arg) => !/^[A-Za-z0-9=.:-]+$/.test(arg));
if (refused !== undefined) {
  stop(2, "the argument " + JSON.stringify(refused.slice(0, 80)) + " is not passed on: only letters, digits and = . : - are.");
}

// The project, by the server's own rule: FOURDA_PROJECT_DIR unless it is blank or an unfilled template.
const given = (process.env.FOURDA_PROJECT_DIR || "").trim();
const project = given && !given.includes("${") ? path.resolve(given) : process.cwd();
if (project.includes("${") || project !== project.trim()) {
  stop(1, "the server cannot be given the project folder " + JSON.stringify(project) + ": it ignores a path that holds \"${\" or starts or ends with a blank. Rename the folder.");
}
process.env.FOURDA_PROJECT_DIR = project;
// cmd.exe then looks programs up on PATH only, not in the current folder first. Nothing reads it elsewhere.
process.env.NoDefaultCurrentDirectoryInExePath = "1";

// npx, and the programs npm starts by name, are looked up on PATH. A client started by `npm run`, or in a project's
// environment, passes on a PATH with the project's folders first: they are left out, as the server does for cargo.
function isInside(at, folder) {
  const rest = path.relative(folder, at);
  return rest !== ".." && !rest.startsWith(".." + path.sep) && !path.isAbsolute(rest);
}
function holdsGit(folder) {
  try {
    // lstat: a link is not followed, wherever it points.
    return Boolean(lstatSync(path.join(folder, ".git")));
  } catch {
    return false;
  }
}
// The project is the repository around the folder: up to `.git`, and never the home folder, one above it or a drive.
const home = path.resolve(((WINDOWS ? process.env.USERPROFILE : process.env.HOME) || "").trim() || os.homedir());
// A home reached through a link is written one way in HOME and another by process.cwd(), which resolves links.
function real(folder) {
  try {
    return realpathSync.native(folder);
  } catch {
    return folder;
  }
}
const homes = [home, real(home)];
function homeAtOrBelow(at) {
  return [at, real(at)].some((place) => homes.some((h) => isInside(h, place)));
}
let top = homeAtOrBelow(project) || path.dirname(project) === project ? null : project;
for (let at = project, level = 0; top !== null && level < 64 && path.dirname(at) !== at && !homeAtOrBelow(at); level++) {
  if (holdsGit(at)) {
    top = at;
    break;
  }
  at = path.dirname(at);
}
function mayHoldNpx(folder) {
  if (!path.isAbsolute(folder)) return false;
  if (folder.toLowerCase().split(/[\\/]+/).includes("node_modules")) return false;
  return top === null || !isInside(path.resolve(folder), top);
}
const entries = (process.env.PATH || "").split(path.delimiter).map((entry) => entry.trim().replace(/^"(.*)"$/, "$1")).filter(Boolean);
const folders = entries.filter(mayHoldNpx);
const passedOver = entries.find((folder) => !mayHoldNpx(folder)) || "";
// One PATH, whatever case it came in.
for (const name of Object.keys(process.env)) {
  if (WINDOWS && name.toUpperCase() === "PATH") delete process.env[name];
}
process.env.PATH = folders.join(path.delimiter);

const here = path.dirname(fileURLToPath(import.meta.url));
// Elsewhere than Windows `exec` makes the shell become npx, so a signal reaches it.
const line = [WINDOWS ? COMMAND : "exec " + COMMAND].concat(args).join(" ");
const child = spawn(line, { cwd: here, shell: true, stdio: "inherit", windowsHide: true });

function npxOnPath() {
  const names = WINDOWS ? ["npx.cmd", "npx.exe", "npx.bat"] : ["npx"];
  return folders.some((folder) => names.some((name) => existsSync(path.join(folder, name))));
}
const NO_NPX = "npx could not be started: it is not on PATH. It comes with npm, which Node.js installs (https://nodejs.org)." +
  (passedOver === "" ? "" : " A PATH folder that is relative, in node_modules or in the project is not used, such as " + JSON.stringify(passedOver.slice(0, 120)) + ".");

// A SIGINT goes on as SIGTERM: npm passes a SIGINT to a shell that waits for the server, which never hears of it.
// On Windows Ctrl+C reaches every program of the console by itself, and killing the shell would leave npx running.
for (const signal of ["SIGINT", "SIGTERM", "SIGHUP"]) {
  process.on(signal, () => {
    if (!WINDOWS) child.kill(signal === "SIGINT" ? "SIGTERM" : signal);
  });
}
child.on("error", (error) => stop(1, "npx could not be started: " + error.message));
child.on("exit", (code) => {
  if (code !== 0 && !npxOnPath()) stop(1, NO_NPX);
  process.exit(code === null ? 1 : code);
});
