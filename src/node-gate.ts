// SPDX-License-Identifier: Apache-2.0
/**
 * The server needs Node.js 22.13 or newer (package.json `engines`): its one SQLite driver is Node's
 * built-in node:sqlite, unflagged from 22.13.0 (and 23.4.0 on the 23 line). Below that, it used to
 * start and serve with no word of its own (npm's `EBADENGINE` warning is hidden by MCP clients; audit
 * 2026-11-25, H-7), and without this gate the first database open would die with a stack trace about
 * `node:sqlite`.
 *
 * This module is the entry's first import (index.ts, and setup.ts for the `4da-mcp-setup` bin): ES
 * modules run in import order, so it runs before any other module of the server (and its
 * dependencies) is evaluated, and stops the process with one line on stderr and exit code 1.
 * `--version` still prints the version (on stdout), says the same line and exits 1: the README tells
 * users to run `--version` once before adding the server to a client, and on a Node.js the server
 * cannot run on that must not look like success. `--help` prints the usage with the line. Nothing
 * here needs more than what every Node.js since 12 has.
 */

import { writeSync } from "node:fs";

import { readPackageVersion, serverUsage } from "./usage.js";

/** The oldest Node.js this server runs on. */
export const MIN_NODE = "22.13.0";

/** The line to stop with, or null when `version` (default: the running Node.js) is new enough. */
export function nodeTooOldLine(version: string = process.versions.node): string | null {
  const [major, minor] = version.split(".").map((n) => Number.parseInt(n, 10));
  if (Number.isFinite(major) && Number.isFinite(minor)) {
    if (major >= 24 || (major === 23 && minor >= 4) || (major === 22 && minor >= 13)) return null;
  }
  const floor = major === 23 ? "22.13 or newer (23.4 or newer on the 23 line)" : "22.13 or newer";
  return `@4da/mcp-server needs Node.js ${floor}; this is Node.js ${version}. Install a newer Node.js (https://nodejs.org), then start the server again.`;
}

/** True when the arguments only ask for the version or the usage. */
export function asksOnlyForVersionOrHelp(argv: readonly string[]): boolean {
  return argv.length > 0 && argv.every((a) => a === "--version" || a === "-v" || a === "--help" || a === "-h");
}

/** Write synchronously: process.exit() does not wait for an asynchronous write to a pipe. */
function write(fd: 1 | 2, text: string): void {
  try {
    writeSync(fd, text);
  } catch {
    (fd === 1 ? console.log : console.error)(text.replace(/\n$/, ""));
  }
}

const tooOld = nodeTooOldLine();
if (tooOld !== null) {
  const argv = process.argv.slice(2);
  if (asksOnlyForVersionOrHelp(argv)) {
    // Answered here: the rest of the server (undici among it) does not even load on Node.js 18.
    const version = readPackageVersion();
    if (argv.includes("--version") || argv.includes("-v")) {
      write(1, `@4da/mcp-server ${version ?? "0.0.0"}\n`);
    } else {
      write(1, `${serverUsage(version)}\n`);
      write(2, `${tooOld}\n`);
      process.exit(0);
    }
  }
  write(2, `${tooOld}\n`);
  process.exit(1);
}
