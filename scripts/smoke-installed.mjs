// SPDX-License-Identifier: Apache-2.0
/**
 * Smoke-test the package as a user installs it: from the packed tarball, in
 * a scratch project, through npm's own bin links. Nothing in CI did this, so a
 * bin that only worked from source shipped: on macOS and Linux npm links bins
 * as symlinks, and `4da-mcp-setup` exited 0 having done nothing (audit 6.2.5
 * E-2, E-7).
 *
 *   node scripts/smoke-installed.mjs <dir holding node_modules/@4da/mcp-server>
 *   node scripts/smoke-installed.mjs --bundle <a .mcpb's server/ dir>
 *
 * --bundle smokes the Claude Desktop bundle's server as built (no bins: Claude
 * Desktop runs `node server/dist/index.js`), so the stdio checks only.
 *
 * Checks: no installed package has an install script or a native binary (below);
 * `4da-mcp --version` prints the package version; the stdio server answers
 * initialize and lists its standalone tools; `4da-mcp-setup --dry-run` runs
 * (prints its header) with HOME pointed at an empty scratch directory.
 *
 * No install script, no native binary (6.7.0): the optional better-sqlite3 cost
 * every install a 12 MB fetch, an install script, npm's "deprecated
 * prebuild-install" warning and, when its prebuilt download failed, an 80 s
 * compile (assessment 2026-12-01, track D), for a module the server no longer
 * loaded. A dependency that brings one back fails here, in CI's install smoke
 * and bundle jobs, with its name.
 *
 * The installed tree is the tested tree (6.7.3): every package installed beside the server is one
 * its package.json names, at exactly that version, and each one it names is installed. npm resolves
 * a published package's ranges on the user's machine at install time, so with caret ranges a fresh
 * install on 2026-12-19 took three releases 1.1 days old that no run of the suite had seen. Every
 * production dependency is an exact version now, the ones other dependencies bring included
 * (scripts/check-repo.mjs, gate 9); a dependency that starts to bring a package this list does not
 * hold, or a second copy at another version, fails here with its name.
 */
import { spawn, spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

const bundle = process.argv[2] === "--bundle";
const project = path.resolve((bundle ? process.argv[3] : process.argv[2]) ?? ".");
const pkgDir = bundle ? project : path.join(project, "node_modules", "@4da", "mcp-server");
const { version } = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
const binDir = path.join(project, "node_modules", ".bin");
const bin = (name) => path.join(binDir, process.platform === "win32" ? `${name}.cmd` : name);
const home = fs.mkdtempSync(path.join(os.tmpdir(), "4da-smoke-home-"));
const env = {
  ...process.env,
  HOME: home,
  USERPROFILE: home,
  APPDATA: path.join(home, "AppData", "Roaming"),
  LOCALAPPDATA: path.join(home, "AppData", "Local"),
  FOURDA_MCP_HOME: path.join(home, "4da-mcp"),
};
for (const k of Object.keys(env)) if (k.startsWith("FOURDA_") && k !== "FOURDA_MCP_HOME") delete env[k];

function fail(message) {
  console.error(`smoke-installed: FAIL: ${message}`);
  process.exit(1);
}

function runBin(name, args) {
  // .cmd shims need a shell on Windows; on POSIX the bin is the symlink npm made.
  const result = spawnSync(bin(name), args, { env, encoding: "utf8", shell: process.platform === "win32", timeout: 60_000 });
  return { code: result.status, out: `${result.stdout ?? ""}${result.stderr ?? ""}` };
}

/**
 * Every installed package folder (node_modules/<name>, node_modules/@scope/<name>, and the same inside a
 * package's own node_modules), and every native binary (a `.node` file) anywhere below.
 */
function installedTree(nodeModules) {
  const list = (dir) => {
    try {
      return fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return [];
    }
  };
  const packages = [];
  const natives = [];
  const findNatives = (dir) => {
    for (const e of list(dir)) {
      const p = path.join(dir, e.name);
      if (e.isFile() && e.name.endsWith(".node")) natives.push(path.relative(nodeModules, p).replaceAll("\\", "/"));
      else if (e.isDirectory() && !e.isSymbolicLink()) findNatives(p);
    }
  };
  const packagesIn = (modules) => {
    for (const e of list(modules)) {
      if (!e.isDirectory() || e.name.startsWith(".")) continue;
      const dirs = e.name.startsWith("@") ? list(path.join(modules, e.name)).filter((s) => s.isDirectory()).map((s) => path.join(modules, e.name, s.name)) : [path.join(modules, e.name)];
      for (const dir of dirs) {
        packages.push(dir);
        packagesIn(path.join(dir, "node_modules"));
      }
    }
  };
  packagesIn(nodeModules);
  findNatives(nodeModules);
  return { packages, natives };
}

{
  const nodeModules = path.join(project, "node_modules");
  const { packages, natives } = installedTree(nodeModules);
  const scripted = [];
  for (const dir of packages) {
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
    } catch {
      continue;
    }
    if (typeof manifest.name !== "string" || typeof manifest.version !== "string") continue;
    const scripts = ["preinstall", "install", "postinstall"].filter((s) => typeof manifest.scripts?.[s] === "string");
    if (manifest.gypfile === true || fs.existsSync(path.join(dir, "binding.gyp"))) scripts.push("node-gyp build");
    if (scripts.length > 0) scripted.push(`${manifest.name}@${manifest.version} (${scripts.join(", ")})`);
  }
  if (packages.length === 0) fail(`no installed package found under ${nodeModules}`);
  if (scripted.length > 0 || natives.length > 0) {
    fail(
      `the installed tree must run no install script and carry no native binary (every npx start pays for one, and npm 12 blocks them): ` +
        [...scripted.map((s) => `install script: ${s}`), ...natives.map((n) => `native binary: ${n}`)].join("; "),
    );
  }
  console.log(`installed tree: ${packages.length} package folders, no install script, no native binary`);

  // The installed tree is the tested tree: the server's own dependencies, each at its exact version, and nothing else.
  const own = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8"));
  const pinned = own.dependencies ?? {};
  const seen = new Map();
  const strays = [];
  for (const dir of packages) {
    if (path.resolve(dir) === path.resolve(pkgDir)) continue;
    let manifest;
    try {
      manifest = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
    } catch {
      continue;
    }
    if (typeof manifest.name !== "string" || typeof manifest.version !== "string") continue;
    const where = path.relative(nodeModules, dir).replaceAll("\\", "/");
    if (pinned[manifest.name] === undefined) strays.push(`${manifest.name}@${manifest.version} (${where}) is not a dependency package.json names`);
    else if (pinned[manifest.name] !== manifest.version) strays.push(`${manifest.name}@${manifest.version} (${where}) is not the ${pinned[manifest.name]} package.json names`);
    seen.set(manifest.name, manifest.version);
  }
  for (const name of Object.keys(pinned)) if (!seen.has(name)) strays.push(`${name}@${pinned[name]} is named by package.json and was not installed`);
  if (strays.length > 0) {
    fail(`the installed tree is not the tree this release was tested with (package.json "dependencies", each an exact version): ${strays.join("; ")}. Name every package of the production tree there, at the version the lockfile resolves.`);
  }
  console.log(`installed tree: the ${seen.size} packages package.json names, each at its exact version, and no other`);
}

if (!bundle) {
  const v = runBin("4da-mcp", ["--version"]);
  if (v.code !== 0 || !v.out.includes(version)) fail(`4da-mcp --version: exit ${v.code}, output ${JSON.stringify(v.out.slice(0, 300))}`);
  console.log(`4da-mcp --version: ${v.out.trim()}`);

  const setup = runBin("4da-mcp-setup", ["--dry-run"]);
  if (setup.code !== 0 || !/Setup/.test(setup.out) || !/DRY RUN/.test(setup.out)) {
    fail(`4da-mcp-setup --dry-run printed nothing it should: exit ${setup.code}, output ${JSON.stringify(setup.out.slice(0, 300))}`);
  }
  console.log("4da-mcp-setup --dry-run: ran");
}

const child = spawn(process.execPath, [path.join(pkgDir, "dist", "index.js")], { cwd: home, env, stdio: ["pipe", "pipe", "pipe"] });
let buffer = "";
const waiting = new Map();
child.stdout.on("data", (chunk) => {
  buffer += chunk.toString();
  let at;
  while ((at = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, at).trim();
    buffer = buffer.slice(at + 1);
    if (!line) continue;
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      fail(`non-JSON-RPC bytes on stdout: ${JSON.stringify(line.slice(0, 200))}`);
    }
    waiting.get(message.id)?.(message);
  }
});
let nextId = 1;
const rpc = (method, params) =>
  new Promise((resolve, reject) => {
    const id = nextId++;
    const timer = setTimeout(() => reject(new Error(`${method} timed out`)), 60_000);
    waiting.set(id, (m) => {
      clearTimeout(timer);
      resolve(m);
    });
    child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`);
  });

try {
  const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "smoke-installed", version: "1" } });
  if (init.result?.serverInfo?.version !== version) fail(`initialize: serverInfo ${JSON.stringify(init.result?.serverInfo)}`);
  child.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" })}\n`);
  const list = await rpc("tools/list", {});
  const tools = list.result?.tools?.map((t) => t.name) ?? [];
  if (tools.length < 11 || !tools.includes("vulnerability_scan") || !tools.includes("dependency_check")) fail(`tools/list: ${JSON.stringify(tools)}`);
  console.log(`stdio server ${version}: ${tools.length} tools`);
} catch (error) {
  fail(String(error));
} finally {
  // Windows holds a child's working directory until it exits.
  const exited = new Promise((resolve) => child.once("exit", resolve));
  child.kill();
  await Promise.race([exited, new Promise((resolve) => setTimeout(resolve, 5_000))]);
  try {
    fs.rmSync(home, { recursive: true, force: true });
  } catch {
    // a scratch directory left in the temp folder is not a failure
  }
}
console.log("smoke-installed: OK");
