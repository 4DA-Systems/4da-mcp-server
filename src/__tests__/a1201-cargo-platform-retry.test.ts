// SPDX-License-Identifier: Apache-2.0
/**
 * Fix round a1201, lane cargo, finding L2 (and Track C's C8): one failed `cargo tree` was kept as
 * the answer for that Cargo.lock for the whole session. After a `git pull` that changes Cargo.lock
 * before its crates are fetched, `cargo tree --offline` fails; once `cargo fetch` or a build has
 * fetched them the same files answer, but a long-lived session stayed "not platform-filtered"
 * (10 vulnerable packages where a fresh session read 7, and 6 platform-inactive: the lead's
 * `platform-filter.out`). Now a failure stands for a short while only, the resolution that used it
 * is redone once cargo is asked again, and `platform_filter` says plainly when the filter did not
 * run and why.
 *
 * cargo is a stand-in child process here (node with a script), as in a1125-w2-perf-cargo.test.ts.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import Database from "./helpers/sqlite-database.js";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  _resetCargoPlatformCache,
  _setCargoCommandForTests,
  _setCargoFailureRetryForTests,
  _setCargoTreeWaitForTests,
  activeCratesForHost,
  activeCratesInFlight,
  cargoPlatformStatus,
  hostTriple,
  platformFilterReport,
  resolveActiveCratesForHost,
} from "../live/cargo-platform.js";
import { LiveIntelligence } from "../live/index.js";
import { platformFilterNote } from "../tools/vulnerability-scan-format.js";

const CARGO_TOML = '[package]\nname = "cli-rust"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\nsmallvec = "1.6.0"\n';
const CARGO_LOCK =
  'version = 3\n\n[[package]]\nname = "cli-rust"\nversion = "0.1.0"\ndependencies = [\n "smallvec",\n "time",\n]\n\n' +
  '[[package]]\nname = "smallvec"\nversion = "1.6.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n\n' +
  '[[package]]\nname = "time"\nversion = "0.1.43"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n';

/** `cargo tree --offline` before the crates are fetched: an error exit. */
const NOT_FETCHED = "process.stderr.write('error: failed to download smallvec v1.6.0 (offline)'); process.exit(101)";
/** After `cargo fetch`: the crates built here (smallvec only; `time` is not built on this host). */
const ANSWERS = "process.stdout.write('cli-rust v0.1.0 (C:/x)\\nsmallvec v1.6.0\\n')";
const fakeCargo = (script: string) => _setCargoCommandForTests({ file: process.execPath, prefix: ["-e", script] });

let dir: string;
beforeEach(() => {
  _resetCargoPlatformCache();
  _setCargoTreeWaitForTests(20_000);
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "a1201-cargo-l2-")));
  fs.writeFileSync(path.join(dir, "Cargo.toml"), CARGO_TOML);
  fs.writeFileSync(path.join(dir, "Cargo.lock"), CARGO_LOCK);
});
afterEach(() => {
  _setCargoCommandForTests(null);
  _setCargoFailureRetryForTests(null);
  _setCargoTreeWaitForTests(null);
  _resetCargoPlatformCache();
  fs.rmSync(dir, { recursive: true, force: true });
});

describe.runIf(hostTriple() !== null)("a1201 L2: a failed cargo tree is not the lockfile's answer for the session", () => {
  it("is asked again once the failure has stood its short while, and the same files then filter", async () => {
    fakeCargo(NOT_FETCHED);
    expect(await resolveActiveCratesForHost(dir)).toBeNull();
    const status = cargoPlatformStatus(dir);
    expect(status).toMatchObject({ filtered: false });
    if (!status.filtered) expect(status.why).toMatch(/^`cargo tree --offline --locked` failed \(exit 101\): the crates in Cargo\.lock may not be downloaded yet \(`cargo fetch` downloads them\)/);

    // `cargo fetch` ran; Cargo.lock and Cargo.toml are unchanged. Within the short while: not asked again.
    fakeCargo(ANSWERS);
    expect(activeCratesForHost(dir)).toBeNull();
    expect(activeCratesInFlight(dir)).toBeNull();
    // After it: asked again (6.6.0 kept the failure until Cargo.lock or Cargo.toml changed).
    _setCargoFailureRetryForTests(0);
    expect(await resolveActiveCratesForHost(dir)).toEqual(new Set(["cli-rust", "smallvec"]));
    expect(cargoPlatformStatus(dir)).toEqual({ filtered: true });
  });

  it("a long-lived session re-resolves and filters after the fetch; meanwhile platform_filter says it did not run, and why", async () => {
    fakeCargo(NOT_FETCHED);
    const li = new LiveIntelligence(new Database(":memory:"));
    expect(await li.initFromProjectTreeYielding(dir, [{ dir, language: "rust", deps: ["smallvec"], devDeps: [], targets: {} }])).toBe(true);
    const time = () => li.getAuditDeps().find((d) => d.name === "time")!;
    expect(time().platformActive).toBe(true); // not filtered: counted as built here
    const lockfiles = () => (li.getResolutionProvenance()?.sources ?? []).map((s) => s.path);
    const report = platformFilterReport(lockfiles(), (f) => path.relative(dir, f) || ".");
    expect(report).toMatchObject({ applied: "none", not_filtered: [{ lockfile: "Cargo.lock" }] });
    expect(report!.not_filtered![0].why).toMatch(/failed \(exit 101\)/);
    expect(report!.note).toMatch(/^NOT platform-filtered for 1 of 1 Cargo\.lock file:/);
    // The scan's relevance line never calls such a scan filtered.
    expect(platformFilterNote([], report)).toMatch(/^NOT platform-filtered/);

    // Within the failure's while nothing is asked again and nothing re-resolves.
    expect(li.refreshIfLockfilesChanged()).toBe(false);
    fakeCargo(ANSWERS);
    _setCargoFailureRetryForTests(0);
    // The next call re-resolves (the failure's time is up) and asks cargo; the call after it has the answer.
    expect(li.refreshIfLockfilesChanged()).toBe(true);
    expect(li.refreshIfLockfilesChanged()).toBe(false); // cargo is running: nothing new yet
    const asked = cargoPlatformStatus(dir);
    if (!asked.filtered) expect(asked.why).toMatch(/^`cargo tree` had not answered yet when the dependencies were read/);
    expect(asked.filtered).toBe(false);
    await activeCratesInFlight(dir);
    expect(li.refreshIfLockfilesChanged()).toBe(true);
    expect(time().platformActive).toBe(false);
    expect(time().target).toBe(`not built for ${hostTriple()}`);
    expect(platformFilterReport(lockfiles(), (f) => path.relative(dir, f) || ".")).toMatchObject({ applied: "all" });
    // Filtered and unchanged: nothing re-resolves.
    expect(li.refreshIfLockfilesChanged()).toBe(false);
  });
});
