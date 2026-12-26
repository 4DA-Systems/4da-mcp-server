// SPDX-License-Identifier: Apache-2.0
// Starts the 4DA MCP server. Generated from src/launcher.ts of @4da/mcp-server; setup overwrites it.
//
// A client starts a server in the project it opens, and npx takes what it runs from the folder it is
// started in: the project's node_modules/.bin and, on Windows, its .npmrc. So npx starts in this file's
// own folder, and the server is told the project by FOURDA_PROJECT_DIR.
import { spawn } from "child_process";
import { existsSync, writeSync } from "fs";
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

const here = path.dirname(fileURLToPath(import.meta.url));
// Elsewhere than Windows `exec` makes the shell become npx, so a signal reaches it.
const line = [WINDOWS ? COMMAND : "exec " + COMMAND].concat(args).join(" ");
const child = spawn(line, { cwd: here, shell: true, stdio: "inherit", windowsHide: true });

function npxOnPath() {
  const names = WINDOWS ? ["npx.cmd", "npx.exe", "npx.bat"] : ["npx"];
  return (process.env.PATH || "").split(path.delimiter).some((dir) => dir !== "" && names.some((name) => existsSync(path.resolve(here, dir, name))));
}
const NO_NPX = "npx could not be started: it is not on PATH. It comes with npm, which Node.js installs (https://nodejs.org).";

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
