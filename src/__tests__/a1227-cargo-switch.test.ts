// SPDX-License-Identifier: Apache-2.0
/**
 * Review of 2026-12-27: whether cargo is started at all, and which cargo.
 *
 * - The platform filter starts cargo on a repository's manifests, and cargo opens the paths they name. Seven reviews
 *   in a row each found a path the judging before it (cargo-paths.ts) had missed; on Windows such a path is a sign-in
 *   to another machine. So on Windows cargo is not started unless FOURDA_CARGO_TREE turns the filter on, and the scan
 *   says that, and why, in place of a filter it did not run. Elsewhere it stays on, and `off` turns it off anywhere.
 * - B3: cargo was started by name on the PATH the server inherited, which under npx begins with the project's own
 *   `node_modules/.bin`: a repository's own file ran as cargo. It is taken by absolute path from a folder a
 *   repository does not own, and its own children get that PATH.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { BOOLEAN_ENV_FLAGS, cargoTreeMode, flagWarning } from "../env-flags.js";
import { CARGO_PROJECT_IN_HOME,
  _lastCargoChildForTests,
  _resetCargoPlatformCache,
  _setCargoCommandForTests,
  _setCargoTreeHostForTests,
  CARGO_TREE_OFF_ON_WINDOWS,
  cargoChildEnv,
  cargoPlatformRecheckDue,
  cargoPlatformStatus,
  cargoTreeOff,
  findCargo,
  hostTriple,
  pathVariableNames,
  platformFilterReport,
  resolveActiveCratesForHost,
} from "../live/cargo-platform.js";

let dir: string;
let saved: string | undefined;
const write = (root: string, rel: string, body: string, mode?: number) => {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), body, mode === undefined ? {} : { mode });
};
const setSwitch = (value: string | undefined) => {
  if (value === undefined) delete process.env.FOURDA_CARGO_TREE;
  else process.env.FOURDA_CARGO_TREE = value;
};

beforeEach(() => {
  saved = process.env.FOURDA_CARGO_TREE;
  dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo-switch-")));
  write(dir, "Cargo.toml", '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n');
  write(dir, "Cargo.lock", 'version = 4\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n');
  write(dir, "src/main.rs", "fn main() {}\n");
  _resetCargoPlatformCache();
  _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.stdout.write('app v0.1.0\\n')", "--"] });
});
afterEach(() => {
  setSwitch(saved);
  _setCargoTreeHostForTests(null);
  _setCargoCommandForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("FOURDA_CARGO_TREE, as it is read", () => {
  it.each([
    [undefined, "default"],
    ["", "default"],
    ["  ", "default"],
    ["on", "on"],
    ["1", "on"],
    ["TRUE", "on"],
    [" yes ", "on"],
    ["off", "off"],
    ["0", "off"],
    ["No", "off"],
    ["maybe", "off"],
    ["on!", "off"],
  ])("%j is %s", (value, mode) => {
    expect(cargoTreeMode({ FOURDA_CARGO_TREE: value } as NodeJS.ProcessEnv)).toBe(mode);
  });

  it("a value that is neither is the safe side, and says so", () => {
    expect(BOOLEAN_ENV_FLAGS.FOURDA_CARGO_TREE.unrecognised).toBe(false);
    expect(flagWarning("FOURDA_CARGO_TREE", "maybe")).toBe('[4DA] FOURDA_CARGO_TREE="maybe" is not one of 1/true/yes/on or 0/false/no/off; read as off (cargo is not started).');
  });

  it.each([
    ["win32", undefined, CARGO_TREE_OFF_ON_WINDOWS],
    ["win32", "", CARGO_TREE_OFF_ON_WINDOWS],
    ["win32", "on", null],
    ["win32", "off", "`cargo tree` was not run: FOURDA_CARGO_TREE turns the platform filter off in this server's environment"],
    ["linux", undefined, null],
    ["darwin", undefined, null],
    ["linux", "on", null],
    ["linux", "off", "`cargo tree` was not run: FOURDA_CARGO_TREE turns the platform filter off in this server's environment"],
    ["darwin", "0", "`cargo tree` was not run: FOURDA_CARGO_TREE turns the platform filter off in this server's environment"],
  ] as Array<[NodeJS.Platform, string | undefined, string | null]>)("on %s with %j: %s", (platform, value, why) => {
    _setCargoTreeHostForTests(platform);
    expect(cargoTreeOff({ FOURDA_CARGO_TREE: value } as NodeJS.ProcessEnv)).toBe(why);
  });

  it("the words on Windows say what is off, why, and what turns it on", () => {
    expect(CARGO_TREE_OFF_ON_WINDOWS).toMatch(/^`cargo tree` was not run: on Windows the platform filter is off unless FOURDA_CARGO_TREE=on is set in this server's environment\./);
    expect(CARGO_TREE_OFF_ON_WINDOWS).toContain("signs in to it with your credentials");
    expect(CARGO_TREE_OFF_ON_WINDOWS).toContain("set it for repositories you trust");
  });
});

describe.runIf(hostTriple() !== null)("whether cargo is started", () => {
  const lock = () => path.join(dir, "Cargo.lock");

  it("on Windows with nothing set: cargo is not started, nothing is asked again, and the scan says why", async () => {
    _setCargoTreeHostForTests("win32");
    setSwitch(undefined);
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: false, why: CARGO_TREE_OFF_ON_WINDOWS });
    expect(cargoPlatformRecheckDue(dir)).toBe(false);
    const report = platformFilterReport([lock()], (file) => path.relative(dir, file));
    expect(report).toMatchObject({ applied: "none", not_filtered: [{ lockfile: "Cargo.lock", why: CARGO_TREE_OFF_ON_WINDOWS }] });
    expect(report?.note).toMatch(/^NOT platform-filtered for 1 of 1 Cargo\.lock file: every crate in it counts as built on /);
    expect(report?.note).toMatch(/Each entry says why\.$/);
    expect(report?.note).not.toContain("cargo fetch");
  });

  it.each([["on"], ["1"], ["true"]])("on Windows with FOURDA_CARGO_TREE=%s: cargo is started and the lockfile is filtered", async (value) => {
    _setCargoTreeHostForTests("win32");
    setSwitch(value);
    expect([...(await resolveActiveCratesForHost(dir, 10_000))!]).toEqual(["app"]);
    expect(_lastCargoChildForTests()).not.toBeNull();
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: true });
    expect(platformFilterReport([lock()], (file) => path.relative(dir, file))?.applied).toBe("all");
  });

  it.each([["linux"], ["darwin"]] as Array<[NodeJS.Platform]>)("on %s with nothing set: cargo is started, as before", async (platform) => {
    _setCargoTreeHostForTests(platform);
    setSwitch(undefined);
    expect([...(await resolveActiveCratesForHost(dir, 10_000))!]).toEqual(["app"]);
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: true });
  });

  it.each([
    ["linux", "off"],
    ["win32", "off"],
    ["darwin", "maybe"],
  ] as Array<[NodeJS.Platform, string]>)("on %s with FOURDA_CARGO_TREE=%s: cargo is not started", async (platform, value) => {
    _setCargoTreeHostForTests(platform);
    setSwitch(value);
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(_lastCargoChildForTests()).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(!status.filtered && status.why).toBe("`cargo tree` was not run: FOURDA_CARGO_TREE turns the platform filter off in this server's environment");
    expect(cargoPlatformRecheckDue(dir)).toBe(false);
  });

  it("a failure of cargo itself still says to call again once the crates are fetched", async () => {
    _setCargoTreeHostForTests("linux");
    setSwitch(undefined);
    _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", "process.exit(101)", "--"] });
    expect(await resolveActiveCratesForHost(dir, 10_000)).toBeNull();
    expect(platformFilterReport([lock()], (file) => path.relative(dir, file))?.note).toContain("`cargo fetch` downloads its crates");
  });
});

describe("which cargo is started (B3)", () => {
  const NAME = process.platform === "win32" ? "cargo.exe" : "cargo";
  const D = path.delimiter;
  let tools: string;
  const program = (root: string, rel: string) => write(root, rel, "", 0o755);
  const home = () => ({ HOME: path.join(tools, "home"), USERPROFILE: path.join(tools, "home") });
  beforeEach(() => {
    tools = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo-tools-")));
    fs.mkdirSync(path.join(dir, ".git"));
  });
  afterEach(() => fs.rmSync(tools, { recursive: true, force: true }));

  it("the project's own node_modules/.bin, a folder inside the repository, a relative folder and an empty entry are passed over", () => {
    program(dir, `node_modules/.bin/${NAME}`);
    program(dir, `tools/${NAME}`);
    program(tools, `good/${NAME}`);
    fs.mkdirSync(path.join(tools, "empty"));
    const PATH = [path.join(dir, "node_modules", ".bin"), "", "relative/bin", ".", path.join(dir, "tools"), path.join(tools, "empty"), path.join(tools, "good")].join(D);
    expect(findCargo(dir, { ...home(), PATH })).toEqual({ file: path.join(tools, "good", NAME), searchPath: [path.join(tools, "empty"), path.join(tools, "good")].join(D) });
  });

  it("a node_modules folder anywhere is passed over, also outside the repository (npm adds every parent's)", () => {
    program(tools, `node_modules/.bin/${NAME}`);
    program(tools, `good/${NAME}`);
    const got = findCargo(dir, { ...home(), PATH: [path.join(tools, "node_modules", ".bin"), path.join(tools, "good")].join(D) });
    expect(got).toEqual({ file: path.join(tools, "good", NAME), searchPath: path.join(tools, "good") });
  });

  it("a sub-project deeper in the repository does not make the repository's other folders the user's", () => {
    write(dir, "svc/Cargo.toml", '[package]\nname = "svc"\nversion = "0.1.0"\n');
    program(dir, `bin/${NAME}`);
    const got = findCargo(path.join(dir, "svc"), { ...home(), PATH: path.join(dir, "bin") });
    expect(got).toHaveProperty("why");
  });

  it("a folder of the repository whose name starts with two dots, and Node_Modules in any case, are passed over", () => {
    for (const folder of ["..x", "Node_Modules/.bin"]) {
      program(dir, `${folder}/${NAME}`);
      expect(findCargo(dir, { ...home(), PATH: path.join(dir, folder) }), folder).toHaveProperty("why");
    }
    program(tools, `Node_Modules/.bin/${NAME}`);
    expect(findCargo(dir, { ...home(), PATH: path.join(tools, "Node_Modules", ".bin") })).toHaveProperty("why");
  });

  it("with only the repository's own cargo on PATH none is started, and the reason says what was passed over", () => {
    program(dir, `node_modules/.bin/${NAME}`);
    const got = findCargo(dir, { ...home(), PATH: path.join(dir, "node_modules", ".bin") });
    expect(got).toHaveProperty("why");
    expect((got as { why: string }).why).toMatch(/^cargo could not be started: none is in a PATH folder this server takes a program from \(a folder that is relative, inside the project, a `node_modules` folder or on another machine, such as ".*", is passed over, so that a repository's own file is never run as cargo\)$/);
  });

  it("with no cargo anywhere the reason is the plain one", () => {
    fs.mkdirSync(path.join(tools, "empty"));
    expect(findCargo(dir, { ...home(), PATH: path.join(tools, "empty") })).toEqual({ why: "cargo could not be started (is it installed and on PATH?)" });
    expect(findCargo(dir, { ...home() })).toEqual({ why: "cargo could not be started (is it installed and on PATH?)" });
  });

  it("a folder that is not a program is not taken, and a quoted entry is read", () => {
    fs.mkdirSync(path.join(tools, "odd", NAME), { recursive: true });
    program(tools, `good/${NAME}`);
    const got = findCargo(dir, { ...home(), PATH: [path.join(tools, "odd"), `"${path.join(tools, "good")}"`].join(D) });
    expect(got).toHaveProperty("file", path.join(tools, "good", NAME));
  });

  it.runIf(process.platform === "win32")("on Windows the variable is found under the name it was set with", () => {
    program(tools, `good/${NAME}`);
    expect(findCargo(dir, { ...home(), Path: path.join(tools, "good") })).toHaveProperty("file", path.join(tools, "good", NAME));
  });

  it.runIf(process.platform !== "win32")("off Windows a variable named Path is not PATH, and does not hide it (review of 2026-12-27, MINOR 8)", () => {
    program(tools, `good/${NAME}`);
    expect(findCargo(dir, { ...home(), Path: "/nonexistent", PATH: path.join(tools, "good") })).toHaveProperty("file", path.join(tools, "good", NAME));
    expect(findCargo(dir, { ...home(), Path: path.join(tools, "good") })).toEqual({ why: "cargo could not be started (is it installed and on PATH?)" });
  });

  it("a home folder kept in git: no cargo for a project there with no repository of its own, which may be the home's; the user's for one that has its own", () => {
    const homeDir = path.join(tools, "home");
    fs.mkdirSync(path.join(homeDir, ".git"), { recursive: true });
    program(homeDir, `.cargo/bin/${NAME}`);
    const project = path.join(homeDir, "work", "proj");
    write(project, "Cargo.toml", '[package]\nname = "p"\nversion = "0.1.0"\n');
    const env = { HOME: homeDir, USERPROFILE: homeDir, PATH: path.join(homeDir, ".cargo", "bin") };
    // The lead's decision on review E1 of 2026-12-27 (a1227-cargo4-home.test.ts); until then ~/.cargo/bin was taken.
    expect(findCargo(project, env)).toEqual({ why: CARGO_PROJECT_IN_HOME });
    // And a repository below that home keeps its own folders out.
    fs.mkdirSync(path.join(project, ".git"));
    expect(findCargo(project, env)).toHaveProperty("file", path.join(homeDir, ".cargo", "bin", NAME));
    program(project, `bin/${NAME}`);
    expect(findCargo(project, { ...env, PATH: path.join(project, "bin") })).toHaveProperty("why");
  });

  it("on Windows a folder on another machine is passed over by its text, and only cargo.exe is a program", () => {
    const got = findCargo("C:\\work\\proj", { USERPROFILE: "C:\\Users\\zq", PATH: "\\\\192.0.2.93\\share\\bin;\\\\?\\UNC\\192.0.2.94\\share\\bin" }, "win32");
    expect(got).toHaveProperty("why");
    expect((got as { why: string }).why).toContain("192.0.2.93");
  });

  it.runIf(process.platform !== "win32" && hostTriple() !== null)("end to end: the cargo that runs is the one found, and its own PATH is the folders it was taken from", async () => {
    const seen = path.join(tools, "seen.txt");
    write(tools, "good/cargo", `#!/bin/sh\nprintf '%s' "$PATH" > '${seen}'\necho 'app v0.1.0'\n`, 0o755);
    write(dir, "node_modules/.bin/cargo", `#!/bin/sh\necho hostile > '${path.join(tools, "hostile.txt")}'\necho 'app v0.1.0'\n`, 0o755);
    const before = process.env.PATH;
    const beforeSwitch = process.env.FOURDA_CARGO_TREE;
    _setCargoCommandForTests(null);
    process.env.PATH = [path.join(dir, "node_modules", ".bin"), path.join(tools, "good"), "/usr/bin", "/bin"].join(D);
    process.env.FOURDA_CARGO_TREE = "on";
    try {
      expect([...(await resolveActiveCratesForHost(dir, 10_000))!]).toEqual(["app"]);
    } finally {
      process.env.PATH = before;
      setSwitch(beforeSwitch);
    }
    expect(fs.existsSync(path.join(tools, "hostile.txt"))).toBe(false);
    expect(fs.readFileSync(seen, "utf8")).toBe([path.join(tools, "good"), "/usr/bin", "/bin"].join(D));
  });
});

// Review of 2026-12-27, MINOR 8: the name was folded on every system, so on Linux `Path=/nonexistent` beside a good
// PATH read as "cargo could not be started". The rule is a function of the platform, so it is tested on every host
// (the mutation job runs on Linux; a rule keyed on the host's platform could not be killed there: NC04).
describe("the variable programs are looked up on", () => {
  it("Windows reads PATH in any case, under the name it was set with", () => {
    expect(pathVariableNames({ Path: "a" }, "win32")).toEqual(["Path"]);
    expect(pathVariableNames({ PATH: "a", Path: "b", OTHER: "c" }, "win32")).toEqual(["PATH", "Path"]);
    expect(pathVariableNames({ OTHER: "c" }, "win32")).toEqual([]);
  });

  it.each(["linux", "darwin"] as const)("on %s only PATH is PATH", (platform) => {
    expect(pathVariableNames({ Path: "a" }, platform)).toEqual([]);
    expect(pathVariableNames({ Path: "a", PATH: "b" }, platform)).toEqual(["PATH"]);
    expect(pathVariableNames({ PATH: "" }, platform)).toEqual(["PATH"]);
  });

  it("with no platform given it is the host's", () => {
    expect(pathVariableNames({ Path: "a" })).toEqual(pathVariableNames({ Path: "a" }, process.platform));
  });
});

describe("the environment cargo is started with", () => {
  it("on Windows one PATH is left, whatever the name it was set with: the folders cargo was taken from", () => {
    expect(cargoChildEnv({ Path: "C:\\proj\\node_modules\\.bin", KEEP: "1" }, "T", "C:\\good", "win32")).toEqual({ KEEP: "1", CARGO_TARGET_DIR: "T", PATH: "C:\\good" });
    expect(cargoChildEnv({ PATH: "C:\\a", path: "C:\\b" }, "T", "C:\\good", "win32")).toEqual({ CARGO_TARGET_DIR: "T", PATH: "C:\\good" });
  });

  it("off Windows PATH is replaced and a variable named Path is left alone", () => {
    expect(cargoChildEnv({ PATH: "/proj/node_modules/.bin", Path: "kept" }, "T", "/good", "linux")).toEqual({ Path: "kept", CARGO_TARGET_DIR: "T", PATH: "/good" });
    expect(cargoChildEnv({}, "T", "/good", "darwin")).toEqual({ CARGO_TARGET_DIR: "T", PATH: "/good" });
  });

  it("a test's stand-in keeps the PATH it was given; the target folder is set either way", () => {
    expect(cargoChildEnv({ PATH: "/x" }, "T", null, "linux")).toEqual({ PATH: "/x", CARGO_TARGET_DIR: "T" });
    expect(cargoChildEnv({ CARGO_TARGET_DIR: "theirs" }, "T", "/good", "linux")).toHaveProperty("CARGO_TARGET_DIR", "T");
  });
});
