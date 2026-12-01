// SPDX-License-Identifier: Apache-2.0
// Helpers shared by the G7 agent adapters (agents/*.mjs). Nothing here spawns a model.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

/** Folder-safe form of a model id: runs/<agent>/<modelSlug>/... */
export const modelSlug = (model) => String(model || "default").replace(/[^A-Za-z0-9._-]/g, "_");

/**
 * Find an executable without running it. Returns { command, prefixArgs, path } or null.
 *  - `override` (an env var's value) may be an absolute path to an executable, or to a .js/.mjs/.cjs entry point,
 *    which is then run with this Node (prefixArgs = [entry]).
 *  - otherwise `name` is looked up on PATH (with PATHEXT on Windows).
 * On Windows an npm-installed CLI is a `.cmd` shim, which `spawn(..., { shell: false })` cannot start (and starting it
 * through cmd.exe would re-parse the prompt). The shim names its JavaScript entry point; that entry is run with this
 * Node instead, so the prompt reaches the CLI as one argv element, unparsed.
 */
export function resolveExecutable(name, override, { platform = process.platform, env = process.env } = {}) {
  const fromFile = (p) => {
    if (!p || !fs.existsSync(p) || fs.statSync(p).isDirectory()) return null;
    if (/\.(c|m)?js$/i.test(p)) return { command: process.execPath, prefixArgs: [p], path: p };
    if (platform === "win32" && /\.(cmd|bat)$/i.test(p)) {
      const entry = npmShimEntry(p);
      return entry ? { command: process.execPath, prefixArgs: [entry], path: p } : null;
    }
    return { command: p, prefixArgs: [], path: p };
  };
  if (override) return fromFile(path.resolve(override));
  const dirs = String(env.PATH ?? env.Path ?? "").split(path.delimiter).filter(Boolean);
  const exts = platform === "win32" ? ["", ...String(env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";").filter(Boolean).map((e) => e.toLowerCase())] : [""];
  for (const d of dirs) {
    for (const e of exts) {
      const p = path.join(d, name + e);
      // On Windows a bare (extensionless) file next to the .cmd shim is the POSIX shell shim: skip it.
      if (platform === "win32" && e === "") continue;
      const hit = fromFile(p);
      if (hit) return hit;
    }
  }
  return null;
}

/** The JavaScript entry an npm `.cmd` shim launches ("%dp0%\node_modules\<pkg>\bin\x.js"), or null. */
export function npmShimEntry(cmdPath) {
  let txt;
  try { txt = fs.readFileSync(cmdPath, "utf8"); } catch { return null; }
  const m = txt.match(/"%~?dp0%?\\([^"]+\.(?:c|m)?js)"/i);
  if (!m) return null;
  const entry = path.join(path.dirname(cmdPath), ...m[1].split("\\"));
  return fs.existsSync(entry) ? entry : null;
}

/**
 * Run `<exe> <args>` once to read a version string (or a login status). Never used during a task run.
 * Returns { ok, code, out, error }: ok=false with error "ENOENT" when the binary cannot be started.
 */
export function runQuick(exe, args, { env = process.env, timeoutMs = 30000 } = {}) {
  const r = spawnSync(exe.command, [...exe.prefixArgs, ...args], { env, encoding: "utf8", windowsHide: true, shell: false, timeout: timeoutMs });
  if (r.error) return { ok: false, code: null, out: "", error: r.error.code ?? String(r.error.message) };
  return { ok: r.status === 0, code: r.status, out: `${r.stdout ?? ""}${r.stderr ?? ""}`.trim(), error: null };
}

/**
 * How the server under test is started, for every agent: the same spec Claude Code's mcp.json has carried since the
 * first G7 run (npx of G7_SERVER_SPEC, or this Node on G7_LOCAL_SERVER), with a fresh data dir per run.
 */
export function serverLaunch({ arm, serverSpec, localServer, runDir, work, platform = process.platform }) {
  const srvHome = path.join(runDir, "server-home");
  const launch = arm === "treatment-local"
    ? { command: process.execPath, args: [localServer] }
    : platform === "win32" ? { command: "cmd", args: ["/c", "npx", "-y", serverSpec] } : { command: "npx", args: ["-y", serverSpec] };
  return { ...launch, srvHome, env: { FOURDA_MCP_HOME: srvHome, FOURDA_DB_PATH: path.join(srvHome, "standalone.db"), FOURDA_PROJECT_DIR: work } };
}

/** Parse JSON Lines, skipping anything that is not a JSON object (progress text, blank lines). */
export function jsonLines(text) {
  return String(text).split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return null; } }).filter((e) => e && typeof e === "object");
}

/** The env keys a plan adds, changes or removes relative to `base` (for --dry-run output; values of new keys only). */
export function envDelta(base, env) {
  const added = {}, removed = [];
  for (const [k, v] of Object.entries(env)) if (base[k] !== v) added[k] = v;
  for (const k of Object.keys(base)) if (!(k in env)) removed.push(k);
  return { set: added, unset: removed.sort() };
}

export const isTreatment = (arm) => arm === "treatment" || arm === "treatment-local";
