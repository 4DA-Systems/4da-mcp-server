#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
/**
 * The entry of @4da/mcp-server (`bin` and `main`): the Node.js gate, then the server (main.ts).
 *
 * The server is loaded with a dynamic import so that a load error caused by an incomplete install of this
 * server (a first npx start ended while npm was unpacking it) is said in one line with the recovery, not as
 * a Node.js stack trace (install-check.ts). Any other error goes on exactly as it came.
 */
// First, before any other module runs: below Node.js 22.13 the process stops here with one line (node-gate.ts).
import "./node-gate.js";
import { writeSync } from "node:fs";

import { incompleteInstallLine } from "./install-check.js";

try {
  await import("./main.js");
} catch (error) {
  const line = incompleteInstallLine(error);
  if (line === null) throw error;
  try {
    writeSync(2, `${line}\n`);
  } catch {
    console.error(line);
  }
  process.exit(1);
}
