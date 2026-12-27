// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22, the network-path class closed by a STATIC gate (review B: six routes on 3b6744f, all in 6.7.2).
 *
 * On Windows a filesystem call that follows a link whose target is `\\host\share` (or that opens such a path) makes
 * Windows connect to that host over SMB and sign in with the user's credentials; one that reaches a pipe blocks for
 * ever. The judged readers (path-links.ts, live/text-file.ts, project-fs.ts) judge every link on the way by its
 * target's text before anything follows it, and read only a regular file through its descriptor. Review B found six
 * readers that opened fixed names under a project with raw `fs` calls (node_modules/<dep>, .venv/Lib, .yarn/releases,
 * a Cargo members glob, ...), where the start-up walk does not judge links because it does not list those folders.
 *
 * This gate lists EVERY raw call in src/ (tests excluded) that can open, list, stat, watch or write a path, or start a
 * child, or load code from a computed name:
 *   - every reference to node:fs / node:fs/promises (`fs.x`, `fs.promises.x`, a named import, the module object);
 *   - every function of node:child_process (spawn, execFile, fork, ...), `new Worker`, node:sqlite;
 *   - every `import()` / `require()` whose module is not a string literal, `createRequire`, and a literal load of one
 *     of the modules above.
 * Each must be on the allowlist below, with a one-line reason why its path cannot come from a project, a tool
 * argument, task text or a link in a project (the server's data folder, the desktop app's database, a constant, the
 * process's own files, a temp folder it made, an environment variable the user sets), or be the judged reader itself.
 * Everything else goes through the judged readers. A new raw call fails here until it is judged or listed with a
 * reason; a listed call that is gone fails too, so the list stays the truth.
 *
 * A call is named by its file, the functions it is in, and its text (whitespace folded): a line moving does not
 * matter, a changed argument does (the reason must be read again).
 */
import * as fs from "node:fs";
import * as path from "node:path";
import ts from "typescript";
import { describe, expect, it } from "vitest";

const SRC = path.resolve(__dirname, "..");

const FS_MODULES = new Set(["fs", "node:fs", "fs/promises", "node:fs/promises"]);
const CHILD_MODULES = new Set(["child_process", "node:child_process"]);
const CHILD_FUNCTIONS = new Set(["spawn", "spawnSync", "exec", "execSync", "execFile", "execFileSync", "fork"]);
const WORKER_MODULES = new Set(["worker_threads", "node:worker_threads"]);
const SQLITE_MODULES = new Set(["sqlite", "node:sqlite"]);
const MODULE_MODULES = new Set(["module", "node:module"]);
const OPENING_MODULES = new Set([...FS_MODULES, ...CHILD_MODULES, ...WORKER_MODULES, ...SQLITE_MODULES]);
/** Members of node:fs that are values, not calls on a path. */
const FS_VALUES = new Set(["constants"]);

/** A raw call: `<file> <functions>: <text>`. */
export function rawCalls(file: string, rel: string, text = fs.readFileSync(file, "utf8")): string[] {
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS);
  /** A local name for the fs module object, or fs.promises. */
  const fsObjects = new Set<string>();
  /** A local name for one fs function (named import). */
  const fsFunctions = new Set<string>();
  const childObjects = new Set<string>();
  const childFunctions = new Set<string>();
  const workerNames = new Set<string>();
  const sqliteNames = new Set<string>();
  const requireMakers = new Set<string>();
  for (const st of sf.statements) {
    if (!ts.isImportDeclaration(st) || !ts.isStringLiteral(st.moduleSpecifier)) continue;
    const mod = st.moduleSpecifier.text;
    const clause = st.importClause;
    if (!clause || clause.isTypeOnly) continue;
    const bindings = clause.namedBindings;
    const whole = [clause.name?.text, bindings && ts.isNamespaceImport(bindings) ? bindings.name.text : undefined].filter((n): n is string => n !== undefined);
    const named = bindings && ts.isNamedImports(bindings) ? bindings.elements.filter((e) => !e.isTypeOnly).map((e) => ({ imported: (e.propertyName ?? e.name).text, local: e.name.text })) : [];
    if (FS_MODULES.has(mod)) {
      for (const n of whole) fsObjects.add(n);
      for (const { imported, local } of named) {
        if (imported === "promises") fsObjects.add(local);
        else if (!FS_VALUES.has(imported) && !/^[A-Z]/.test(imported)) fsFunctions.add(local);
      }
    } else if (CHILD_MODULES.has(mod)) {
      for (const n of whole) childObjects.add(n);
      for (const { imported, local } of named) if (CHILD_FUNCTIONS.has(imported)) childFunctions.add(local);
    } else if (WORKER_MODULES.has(mod)) {
      for (const n of whole) workerNames.add(n);
      for (const { imported, local } of named) if (imported === "Worker") workerNames.add(local);
    } else if (SQLITE_MODULES.has(mod)) {
      for (const n of whole) sqliteNames.add(n);
      for (const { local } of named) sqliteNames.add(local);
    } else if (MODULE_MODULES.has(mod)) {
      for (const { imported, local } of named) if (imported === "createRequire") requireMakers.add(local);
    }
  }
  const found: string[] = [];
  const fold = (t: string) => t.replace(/\s+/g, " ").trim().slice(0, 160);
  const report = (node: ts.Node) => found.push(`${rel} ${enclosing(node)}: ${fold(node.getText(sf))}`);
  /** The call around an expression used as its callee, else the expression itself. */
  const callOrSelf = (expr: ts.Expression): ts.Node => (ts.isCallExpression(expr.parent) && expr.parent.expression === expr ? expr.parent : expr);
  const inType = (node: ts.Node): boolean => {
    for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
      if (ts.isTypeNode(n) || ts.isImportDeclaration(n) || ts.isExpressionWithTypeArguments(n)) return true;
      if (ts.isStatement(n) || ts.isBlock(n)) return false;
    }
    return false;
  };
  /** An identifier that is a declaration's or a property's own name, not a use of a binding. */
  const isName = (id: ts.Identifier): boolean => {
    const p = id.parent;
    return (
      (ts.isPropertyAccessExpression(p) && p.name === id) ||
      (ts.isPropertyAssignment(p) && p.name === id) ||
      (ts.isVariableDeclaration(p) && p.name === id) ||
      (ts.isParameter(p) && p.name === id) ||
      (ts.isBindingElement(p) && (p.name === id || p.propertyName === id)) ||
      ((ts.isFunctionDeclaration(p) || ts.isMethodDeclaration(p) || ts.isClassDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isPropertySignature(p) || ts.isMethodSignature(p)) && p.name === id) ||
      ts.isImportSpecifier(p) ||
      ts.isImportClause(p) ||
      ts.isNamespaceImport(p)
    );
  };
  const literalArg = (call: ts.CallExpression): string | null => {
    const a = call.arguments[0];
    return a && (ts.isStringLiteral(a) || ts.isNoSubstitutionTemplateLiteral(a)) ? a.text : null;
  };
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node) && !isName(node) && !inType(node)) {
      const name = node.text;
      if (fsObjects.has(name) || childObjects.has(name)) {
        // `fs.a.b(...)`: the whole member chain, called or not; `fs` alone (passed on) is a use too.
        let top: ts.Expression = node;
        const members: string[] = [];
        while (ts.isPropertyAccessExpression(top.parent) && top.parent.expression === top) {
          members.push(top.parent.name.text);
          top = top.parent;
        }
        const skip = fsObjects.has(name) ? FS_VALUES.has(members[0] ?? "") || /^[A-Z]/.test(members[0] ?? "") : members.length > 0 && !CHILD_FUNCTIONS.has(members[0]);
        if (!skip) report(callOrSelf(top));
      } else if (fsFunctions.has(name) || childFunctions.has(name) || requireMakers.has(name)) {
        report(callOrSelf(node));
      }
    }
    if (ts.isNewExpression(node)) {
      const callee = node.expression;
      const head = ts.isIdentifier(callee) ? callee.text : ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression) ? callee.expression.text : null;
      if (head !== null && (workerNames.has(head) || sqliteNames.has(head))) report(node);
    }
    if (ts.isCallExpression(node)) {
      const isImport = node.expression.kind === ts.SyntaxKind.ImportKeyword;
      const isRequire = ts.isIdentifier(node.expression) && node.expression.text === "require";
      // `process.getBuiltinModule("node:fs")` (Node 22.3+) reaches fs with no import at all.
      const isBuiltin = (ts.isPropertyAccessExpression(node.expression) ? node.expression.name.text : ts.isIdentifier(node.expression) ? node.expression.text : "") === "getBuiltinModule";
      if (isImport || isRequire || isBuiltin) {
        const mod = literalArg(node);
        if (mod === null || OPENING_MODULES.has(mod)) report(node);
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return found;
}

/** The calls found that the list does not hold, and the listed ones not found, as multisets (a call listed once covers one occurrence). */
function compare(found: readonly string[], listed: readonly string[]): { unlisted: string[]; stale: string[] } {
  const left = new Map<string, number>();
  for (const call of listed) left.set(call, (left.get(call) ?? 0) + 1);
  const unlisted: string[] = [];
  for (const call of found) {
    const n = left.get(call) ?? 0;
    if (n === 0) unlisted.push(call);
    else left.set(call, n - 1);
  }
  const stale = [...left].flatMap(([call, n]) => Array.from({ length: n }, () => call));
  return { unlisted, stale };
}

/** The named functions (and classes) a node is in, outermost first: `Class.method.inner`. */
function enclosing(node: ts.Node): string {
  const names: string[] = [];
  for (let n: ts.Node | undefined = node.parent; n; n = n.parent) {
    let name: string | undefined;
    if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name) name = n.name.text;
    else if ((ts.isMethodDeclaration(n) || ts.isGetAccessorDeclaration(n) || ts.isSetAccessorDeclaration(n) || ts.isPropertyDeclaration(n)) && n.name) name = n.name.getText();
    else if (ts.isConstructorDeclaration(n)) name = "constructor";
    else if (ts.isArrowFunction(n) || ts.isFunctionExpression(n)) {
      // `const f = (...) => ...`, also through parentheses and `as` (`const f = ((...) => ...) as typeof g`).
      let up: ts.Node = n.parent;
      while (ts.isParenthesizedExpression(up) || ts.isAsExpression(up) || ts.isSatisfiesExpression(up)) up = up.parent;
      if (ts.isVariableDeclaration(up) && ts.isIdentifier(up.name)) name = up.name.text;
      else if (ts.isPropertyAssignment(up)) name = up.name.getText();
    }
    if (name !== undefined) names.unshift(name);
  }
  return names.join(".") || "(module)";
}

/** Every source file of the server: src/**, tests and the test setup excluded. */
function serverSources(dir = SRC): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) return e.name === "__tests__" ? [] : serverSources(p);
    return /\.(?:ts|mts|cts)$/.test(e.name) && !/\.d\.ts$/.test(e.name) && !/\.(?:test|spec)\.ts$/.test(e.name) && e.name !== "test-setup.ts" ? [p] : [];
  });
}

const relOf = (p: string) => path.relative(path.dirname(SRC), p).replace(/\\/g, "/");

// ---------------------------------------------------------------------------------------------------------------------
// The allowlist: [call, reason]. A call listed twice occurs twice.
// ---------------------------------------------------------------------------------------------------------------------

/** The judge itself: lstat and readlink do not follow the component they are given, and each is judged before the next is looked at. */
const JUDGE = "the judge itself (path-links.ts): lstat and readlink never follow the component they are given, and each component is judged before the next one is looked at";
/** A judged reader: its call runs only after the path's text and every link on the way were judged. */
const MEMBERS = "called by cargo-members.ts alone, for a folder of which every part was judged on the way down to it in the same reading (judgedFolders; the first one whole, by projectPathRefusal): lstat follows nothing, and the listing is of that folder";
const JUDGED = "a judged reader: runs only after pathTextReach and refusedLinkOnPath said that neither the path's text nor any link on the way leaves the machine or names a device";
/** The descriptor-checked read, reached only through the judged readers (a test below holds who calls it). */
const BY_FD = "readRegularFile: reads through the descriptor after its fstat says regular file; called only by the judged readers (text-file.ts, project-fs.ts: held below)";
const OWN = "the server's own installed files (its package.json, dist/, node_modules), found from import.meta.url or process.argv[1]: no project, argument or link of a project names them";
const DATA = "the server's own data folder (FOURDA_MCP_HOME, else under the user's home) or a file in it: the user's environment names it, never a project, an argument or task text";
const DB = "the database the user's environment names (FOURDA_DB_PATH), the desktop app's own in its data folder, or a file beside it: never a project, an argument or task text";
const STDERR = "a write to file descriptor 2 (stderr): no path at all";
const LAUNCHER =
  "setup's own run, by the user's command: the launcher's file in the server's data folder (the user's data directory, or FOURDA_MCP_HOME), a path no project file or tool argument names; installLauncher refuses a relative or network path by its text before any call, a link by lstat, and writes through a new temp file (wx) and a rename";
const SETUP = "the editor configuration files `--setup` reads and writes in the user's home (or CLAUDE_CONFIG_DIR / APPDATA): the user's own, never a project's";
const CARGO =
  "cargo is started only where the platform filter is on (cargoTreeOff: off on Windows unless FOURDA_CARGO_TREE=on), only after cargoPathProblem read and judged every manifest it would load (cargo-paths.ts, every ancestor too), and by the absolute path findCargo took from a folder a repository does not own; the class test counts any start on its hostile project";
const CARGO_CWD = "cargo's working folder: a scratch folder this server makes in its own data folder (cargoTreeInvocation)";
const CARGO_PATH =
  "a folder of the user's own PATH, taken only when it is absolute, on this machine by its text (pathReach), holds no node_modules part and is not at or below the workspace's repository (findCargo): the user's environment names it, never a project";
const CORPUS = "the conformance corpus folder a test passes in: no tool and no product path calls it";
const SQLITE = "loads node:sqlite (a built-in module by its literal name), which opens only the databases above";

const ALLOWED: Array<[string, string]> = [
  ["src/build-staleness.ts newestMtimeMs: fs.readdirSync(dir, { withFileTypes: true })", OWN],
  ["src/build-staleness.ts newestMtimeMs: fs.statSync(full)", OWN],
  ["src/build-staleness.ts compute: fs.existsSync(srcDir)", OWN],
  ['src/check-ledger.ts (module): readFileSync(path.join(here, "..", "package.json"), "utf8")', OWN],
  ["src/check-ledger.ts append: mkdir(dir, { recursive: true })", DATA],
  ["src/check-ledger.ts append: stat(file)", DATA],
  ["src/check-ledger.ts append: rename(file, path.join(dir, LEDGER_PREVIOUS_FILE))", DATA],
  ['src/check-ledger.ts append: writeFile(file, text, { encoding: "utf8", mode: 0o600 })', DATA],
  ['src/check-ledger.ts append: appendFile(file, text, { encoding: "utf8", mode: 0o600 })', DATA],
  ["src/check-ledger.ts startLedger: mkdir(dir, { recursive: true })", DATA],
  ['src/check-ledger.ts startLedger: appendFile(path.join(dir, LEDGER_FILE), "", { encoding: "utf8", mode: 0o600 })', DATA],
  ["src/db.ts getDefaultDbPath: fs.existsSync(appDataPath)", DB],
  ["src/db.ts explicitDbPathProblem: fs.existsSync(absolute)", DB],
  ["src/db.ts explicitDbPathProblem: fs.existsSync(path.dirname(absolute))", DB],
  ["src/db.ts dataFolderWriteProblem: fs.mkdirSync(dir, { recursive: true })", DATA],
  ['src/db.ts dataFolderWriteProblem: fs.writeFileSync(probe, "", { flag: "wx" })', DATA],
  ["src/db.ts dataFolderWriteProblem: fs.unlinkSync(probe)", DATA],
  ["src/db.ts dataFolderWriteProblem: fs.rmSync(file, { force: true })", DATA],
  ["src/db.ts FourDADatabase.constructor: fs.existsSync(absolutePath)", DB],
  ["src/db.ts FourDADatabase.constructor: fs.existsSync(absolutePath)", DB],
  ["src/db.ts FourDADatabase.constructor: fs.mkdirSync(path.dirname(absolutePath), { recursive: true })", DB],
  ["src/db.ts FourDADatabase.validateDatabase: fs.existsSync(absolutePath)", DB],
  ["src/doctor.ts dataFolderChecks: fs.existsSync(dir)", DATA],
  ["src/doctor.ts dataFolderChecks: fs.statSync(dir)", DATA],
  ["src/doctor.ts dataFolderChecks: fs.existsSync(dir)", DATA],
  ["src/doctor.ts ownStoreCheck: fs.existsSync(own)", DATA],
  ["src/doctor.ts emptyStoreState: fs.statSync(file)", DB],
  ["src/embeddings.ts findSettingsFile: existsSync(envPath)", "FOURDA_SETTINGS_PATH: the user's environment names it, never a project, an argument or task text"],
  ["src/embeddings.ts findSettingsFile: existsSync(sibling)", DB],
  ["src/embeddings.ts findSettingsFile: existsSync(candidate)", DB],
  ["src/embeddings.ts getEmbeddingConfig: statSync(settingsPath)", DB],
  ['src/embeddings.ts getEmbeddingConfig: readFileSync(settingsPath, "utf-8")', DB],
  ['src/freshness-markers.ts readJsonMarker: fs.readFileSync(file, "utf-8")', DB],
  ["src/http-transport-floor.ts nearestPackageJson: existsSync(candidate)", OWN],
  ['src/http-transport-floor.ts loadedNodeServerVersion: readFileSync(manifest, "utf8")', OWN],
  ['src/http-transport.ts (module): readFileSync(join(__ht_dirname, "..", "package.json"), "utf-8")', OWN],
  ["src/index.ts (module): writeSync(2, `${line}\\n`)", STDERR],
  ["src/live/cache.ts getServerCacheDb: fs.mkdirSync(path.dirname(file), { recursive: true })", DATA],
  ["src/live/cargo-platform.ts runCargoTree: fs.mkdirSync(cwd, { recursive: true })", CARGO_CWD],
  ["src/live/cargo-platform.ts findCargo: fs.statSync(file)", CARGO_PATH],
  ["src/live/cargo-platform.ts findCargo: fs.accessSync(file, fs.constants.X_OK)", CARGO_PATH],
  [
    'src/live/cargo-platform.ts runCargoTree: spawn(found ? found.file : cargoCommand!.file, [...(cargoCommand?.prefix ?? []), ...args], { cwd, env: childEnv, stdio: ["ignore", "pipe", "ignore"], windowsHid',
    CARGO,
  ],
  ["src/live/file-signature.ts fileSignature: fs.lstatSync(filePath)", JUDGED],
  ["src/live/file-signature.ts fileSignature: fs.statSync(filePath)", JUDGED],
  ["src/live/pinned-advisories.ts PinnedRecordsSource.fromDirectory: fs.readdirSync(dir)", CORPUS],
  ['src/live/pinned-advisories.ts PinnedRecordsSource.fromDirectory: fs.readFileSync(path.join(dir, f), "utf8")', CORPUS],
  ["src/live/text-file.ts projectFileStat: fs.lstatSync(file)", JUDGED],
  ["src/live/text-file.ts projectFileStat: fs.statSync(file)", JUDGED],
  ["src/live/text-file.ts readRegularFile: fs.openSync(file, OPEN_READ)", BY_FD],
  ["src/live/text-file.ts readRegularFile: fs.fstatSync(fd)", BY_FD],
  ["src/live/text-file.ts readRegularFile: fs.readSync(fd, buffer, 0, want, null)", BY_FD],
  ["src/live/text-file.ts readRegularFile: fs.closeSync(fd)", BY_FD],
  ["src/live/text-file.ts readRuleFile: fs.lstatSync(file)", JUDGED],
  ["src/live/text-file.ts readRuleFile: fs.statSync(file)", JUDGED],
  ["src/live/text-file.ts nulNamedRuleFile: fs.lstatSync(path.toNamespacedPath(plain))", "a rule file a setting names nul in a folder the grammar calls local, after refusedLinkOnPath judged that folder's links: lstat follows no link and opens nothing"],
  ["src/live/text-file.ts systemLinkToNoFile: fs.statSync(file, { throwIfNoEntry: false })", "off Windows only, after refusedLinkOnPath refused a link into /dev, /proc or /sys on the way to this rule file: stat, which opens nothing, tells a device (/dev/null, read as absent) from a regular file there (unreadable)"],
  ['src/main.ts (module): readFileSync(join(__dirname, "..", "package.json"), "utf8")', OWN],
  ["src/node-gate.ts write: writeSync(fd, text)", STDERR],
  ["src/path-links.ts placesPast: fs.lstatSync(next, { throwIfNoEntry: false })", JUDGE],
  ["src/path-links.ts placesOfLink: fs.readlinkSync(next)", JUDGE],
  ["src/path-links.ts lookInJudgedFolder: fs.lstatSync(at, { throwIfNoEntry: false })", MEMBERS],
  ["src/path-links.ts listJudgedFolder: fs.readdirSync(dir, { withFileTypes: true })", MEMBERS],
  ["src/path-links.ts judgedLinkIsFolder: fs.statSync(at, { throwIfNoEntry: false })", "follows a link only after refusedLinkOnPath judged every hop of it and gave null (cargo-members.ts, where the folder is listed)"],
  ["src/path-links.ts existsBelow: fs.lstatSync(asked, { throwIfNoEntry: false })", "after the judge judged every link on the folder below root (linkPlaces): the name is asked in the one place the judge found that folder to be in, or by the path as it is written; lstat follows no link and opens nothing"],
  ["src/path-links.ts existsBelow: fs.existsSync(askedOfTheSystem[1]!)", JUDGED],
  ["src/project-fs.ts projectExists: fs.existsSync(p)", JUDGED],
  ["src/project-fs.ts projectStatSync: fs.statSync(p, options)", JUDGED],
  ["src/project-fs.ts projectLstatSync: fs.lstatSync(p, options)", JUDGED],
  ["src/project-fs.ts projectReaddirSync: fs.readdirSync", JUDGED],
  ["src/project-fs.ts projectOpendirSync: fs.opendirSync(p, options)", JUDGED],
  ["src/project-fs.ts projectRealpathSync: fs.realpathSync(p)", JUDGED],
  ["src/project-fs.ts projectRealpathNative: fs.realpathSync.native(p)", JUDGED],
  ["src/project-fs.ts projectStat: fs.promises.stat(p)", JUDGED],
  ["src/project-fs.ts projectReadFile: fs.promises.open(p, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0) | (fs.constants.O_NOCTTY ?? 0))", `${JUDGED}; the handle's own stat must say regular file before it is read`],
  ["src/setup.ts installLauncher: lstatSync(file, { throwIfNoEntry: false })", LAUNCHER],
  ["src/setup.ts installLauncher: readFileSync(file, \"utf8\")", LAUNCHER],
  ["src/setup.ts installLauncher: mkdirSync(p.dirname(file), { recursive: true })", LAUNCHER],
  ["src/setup.ts installLauncher: writeFileSync(temp, text, { flag: \"wx\" })", LAUNCHER],
  ["src/setup.ts installLauncher: renameSync(temp, file)", LAUNCHER],
  ["src/setup.ts installLauncher: rmSync(temp, { force: true })", LAUNCHER],
  ["src/setup.ts readConfig: existsSync(filePath)", SETUP],
  ["src/setup.ts readConfig: readFileSync(filePath)", SETUP],
  ["src/setup.ts backupPath: existsSync(plain)", SETUP],
  ["src/setup.ts backupPath: existsSync(candidate)", SETUP],
  ["src/setup.ts configTarget: lstatSync(at)", SETUP],
  ["src/setup.ts configTarget: readlinkSync(at)", SETUP],
  ["src/setup.ts removeStaleTemps: readdirSync(dir)", SETUP],
  ["src/setup.ts removeStaleTemps: lstatSync(full)", SETUP],
  ["src/setup.ts removeStaleTemps: rmSync(full)", SETUP],
  ["src/setup.ts writeConfig: existsSync(path.dirname(target))", SETUP],
  ["src/setup.ts writeConfig: mkdirSync(path.dirname(target), { recursive: true })", SETUP],
  ["src/setup.ts writeConfig: existsSync(target)", SETUP],
  ["src/setup.ts writeConfig: accessSync(target, constants.W_OK)", SETUP],
  ["src/setup.ts writeConfig: statSync(target)", SETUP],
  ["src/setup.ts writeConfig: copyFileSync(target, backup, constants.COPYFILE_EXCL)", SETUP],
  ['src/setup.ts writeConfig: writeFileSync(target, content, { flag: "r+" })', SETUP],
  ['src/setup.ts writeConfig: truncateSync(target, Buffer.byteLength(content, "utf8"))', SETUP],
  ["src/setup.ts writeConfig: writeFileSync(temp, content, mode === null ? {} : { mode })", SETUP],
  ["src/setup.ts writeConfig: chmodSync(temp, mode)", SETUP],
  ["src/setup.ts writeConfig: renameSync(temp, target)", SETUP],
  ["src/setup.ts writeConfig: rmSync(leftover, { force: true })", SETUP],
  ["src/setup.ts runSetup: existsSync(claudeJson)", SETUP],
  ["src/setup.ts runSetup: existsSync(claudeDir)", SETUP],
  ["src/setup.ts runSetup: existsSync(claudeConfigDir(ctx))", SETUP],
  ["src/setup.ts runSetup: existsSync(target.detectDir)", SETUP],
  ["src/setup.ts isEntryPoint: realpathSync(argv1)", OWN],
  ["src/setup.ts isEntryPoint: realpathSync(fileURLToPath(moduleUrl))", OWN],
  ["src/sqlite-driver.ts NodeSqliteDatabase.constructor: fs.existsSync(file)", DB],
  ["src/sqlite-driver.ts (module): createRequire(import.meta.url)", SQLITE],
  ['src/sqlite-driver.ts loadNodeSqlite: require("node:sqlite")', SQLITE],
  ["src/update-notice.ts doctorUpdateCheck: existsSync(serverCacheDbPath())", DATA],
  ['src/usage.ts readPackageVersion: readFileSync(manifest, "utf-8")', OWN],
];

describe("every raw filesystem, child-process and code-loading call in src/ is judged or listed with a reason", () => {
  const found = serverSources().flatMap((f) => rawCalls(f, relOf(f)));

  const { unlisted, stale } = compare(found, ALLOWED.map(([call]) => call));

  it("no raw call is unlisted (judge it, or list it with why its path cannot come from a project)", () => {
    expect(unlisted).toEqual([]);
  });

  it("no listed call is gone (the list is the truth)", () => {
    expect(stale).toEqual([]);
  });

  it("every listed call has a reason", () => {
    expect(ALLOWED.filter(([, reason]) => reason.trim().length < 20).map(([call]) => call)).toEqual([]);
  });
});

describe("the gate catches what it is for", () => {
  const calls = (code: string) => rawCalls("x.ts", "x.ts", code);

  it("every spelling of a raw call is listed; types, constants and the judged readers are not", () => {
    const code = [
      'import * as fs from "node:fs";',
      'import fsDefault from "node:fs";',
      'import { readFileSync as rf, constants, type Dirent } from "node:fs";',
      'import { promises as fsp } from "node:fs";',
      'import { stat } from "node:fs/promises";',
      'import { spawn, execFileSync } from "node:child_process";',
      'import * as cp from "node:child_process";',
      'import { Worker } from "node:worker_threads";',
      'import { createRequire } from "node:module";',
      'import { projectExists } from "./project-fs.js";',
      'function f(p: string, d: Dirent, s: fs.Stats) {',
      '  fs.existsSync(p); fsDefault.statSync(p); rf(p, "utf8"); fsp.readFile(p); stat(p); fs.promises.lstat(p); fs.realpathSync.native(p);',
      '  const g = fs.readdirSync; take(fs); spawn("cargo", []); execFileSync("go"); cp.fork("x"); new Worker(p);',
      '  import(p); require(p); require("node:fs"); import("node:child_process"); createRequire(p); process.getBuiltinModule("node:fs").existsSync(p);',
      '  projectExists(p); fs.constants.O_RDONLY; constants.W_OK; import("./lit.js"); require("./lit.js");',
      '}',
    ].join("\n");
    expect(calls(code)).toEqual([
      "x.ts f: fs.existsSync(p)",
      "x.ts f: fsDefault.statSync(p)",
      'x.ts f: rf(p, "utf8")',
      "x.ts f: fsp.readFile(p)",
      "x.ts f: stat(p)",
      "x.ts f: fs.promises.lstat(p)",
      "x.ts f: fs.realpathSync.native(p)",
      "x.ts f: fs.readdirSync",
      "x.ts f: fs",
      'x.ts f: spawn("cargo", [])',
      'x.ts f: execFileSync("go")',
      'x.ts f: cp.fork("x")',
      "x.ts f: new Worker(p)",
      "x.ts f: import(p)",
      "x.ts f: require(p)",
      'x.ts f: require("node:fs")',
      'x.ts f: import("node:child_process")',
      "x.ts f: createRequire(p)",
      'x.ts f: process.getBuiltinModule("node:fs")',
    ]);
  });

  it("the list is compared as a multiset: a second occurrence of a listed call is unlisted, a listed call not found is stale", () => {
    expect(compare(["a", "a", "b"], ["a", "c"])).toEqual({ unlisted: ["a", "b"], stale: ["c"] });
    expect(compare(["a", "a"], ["a", "a"])).toEqual({ unlisted: [], stale: [] });
  });

  it("the raw calls review B proved on 3b6744f (B2 to B6, and vendor/modules.txt) are not on the list", () => {
    const listed = new Set(ALLOWED.map(([call]) => call));
    const proven = [
      "src/tools/upgrade-impact-imports.ts sitePackagesDirs: fs.existsSync(win)",
      "src/tools/upgrade-impact-imports.ts sitePackagesDirs: fs.readdirSync(lib)",
      "src/tools/upgrade-impact-imports.ts readInstalledNames: fs.readdirSync(sp)",
      'src/tools/upgrade-impact-imports.ts readInstalledNames: fs.readFileSync(path.join(meta, file), "utf8")',
      "src/live/cargo-paths.ts memberDirs: fs.readdirSync(d, { withFileTypes: true })",
      "src/live/install-state.ts isDirectory: fs.statSync(p)",
      "src/live/install-state.ts findInstalledManifest: fs.existsSync(candidate)",
      'src/live/install-state.ts readManifestVersion: fs.readFileSync(manifest, "utf-8")',
      "src/live/text-file.ts readTextFile: fs.readFileSync(file)",
      "src/live/text-file.ts readRuleFile: fs.readFileSync(file)",
      "src/tools/upgrade-plan-yarn-version.ts read: fs.existsSync(file)",
      "src/tools/upgrade-plan-yarn-version.ts read: fs.statSync(file)",
      'src/tools/upgrade-plan-yarn-version.ts read: fs.readFileSync(file, "utf8")',
      'src/tools/upgrade-planner-pygo.ts goModuleVendors: fs.existsSync(path.join(at, "vendor", "modules.txt"))',
    ];
    expect(proven.filter((call) => listed.has(call))).toEqual([]);
  });

  it("the descriptor-checked read is called only by the judged readers", () => {
    const callers = serverSources()
      .filter((f) => /\breadRegularFile\(/.test(fs.readFileSync(f, "utf8")))
      .map(relOf)
      .sort();
    expect(callers).toEqual(["src/live/text-file.ts", "src/project-fs.ts"]);
  });
});
