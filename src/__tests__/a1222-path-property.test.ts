// SPDX-License-Identifier: Apache-2.0
/**
 * Audit 2026-12-22: a property test over the Win32 path grammar (path-reach.ts). Paths are generated at random from
 * its productions (every separator spelling, doubled separators, case, blanks, hosts of every form, the device
 * namespace, NT object paths, DOS device names). For every one windowsPathReach refuses, no entry point makes a
 * filesystem call on a path that leaves the machine or names a device, and cargo is not given it:
 * - project_path (resolveProjectScope: upgrade_planner, what_should_i_know; and its link check);
 * - a requirements file a task names (readProjectRequirements);
 * - a Cargo.toml path dependency (cargoPathProblem: cargo is not started);
 * - a pip-compile header's output file (outputFile).
 * A seeded generator: the same paths on every run and platform. The counting seam does not perform a refused call.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { setPathReachPlatformForTests, windowsPathReach } from "../path-reach.js";
import { resolveProjectScope } from "../tools/project-scope.js";
import { readProjectRequirements } from "../tools/briefing-command-check.js";
import { cargoPathProblem } from "../live/cargo-paths.js";
import { outputFile } from "../tools/upgrade-plan-py-joint.js";
import { installFsSeam } from "./helpers/fs-reach-seam.js";

/** mulberry32: a small seeded generator. */
function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const random = rng(0x1222);
const pick = <T>(xs: readonly T[]): T => xs[Math.floor(random() * xs.length)];
const sep = () => pick(["\\", "/", "\\", "/", "\\\\", "//", "\\/"]);
const lead = () => pick(["\\\\", "//", "\\/", "/\\", "\\\\\\", "///"]);
const caseOf = (s: string) => pick([s, s.toUpperCase(), s.toLowerCase()]);
const blank = () => pick(["", "", "", " ", "\t", "  "]);
const HOSTS = ["192.0.2.7", "198.51.100.9", "files.example", "fileserver", "h@SSL", "h@8443", "h@SSL@8443", "fe80--1.ipv6-literal.net", "localhost@80", "localhost.", "127.0.0.2", ".x", "?x", ".."];
const LOCAL_HOSTS = ["localhost", "127.0.0.1", "wsl$", "DEVBOX"];
const DEVICES = ["GLOBALROOT\\Device\\Mup\\192.0.2.7\\s", "pipe\\wkssvc", "mailslot\\m", "PhysicalDrive0", "HarddiskVolume1\\x", "CON", "C:", "Volume{01234567-89ab-cdef-0123-456789abcdef}", "x", "UNC"];
const rest = () => Array.from({ length: Math.floor(random() * 3) }, () => pick(["share", "s", "x", "proj", "req.txt", ".", "..", "a b"])).join(sep());

/** One path from a randomly chosen production of the grammar. */
function generate(): string {
  const r = rest();
  const tail = r ? `${sep()}${r}` : "";
  const forms = [
    () => `${lead()}${caseOf(pick(HOSTS))}${sep()}${caseOf("share")}${tail}`, // P5, another machine
    () => `${lead()}${pick(LOCAL_HOSTS)}${sep()}${pick(["..", ".", "...", ". "])}${sep()}h${sep()}s`, // P5, this machine moved by dots
    () => `${pick(["\\\\", "//", "\\/"])}${pick(["?", "."])}${sep()}${caseOf("UNC")}${sep()}${pick(HOSTS)}${sep()}s${tail}`, // P6c
    () => `${pick(["\\\\", "//"])}${pick(["?", "."])}${sep()}${sep()}${caseOf("UNC")}${sep()}${pick(HOSTS)}${sep()}s`, // P6c doubled
    () => `${pick(["\\\\", "//"])}${pick(["?", "."])}${sep()}${caseOf(pick(DEVICES))}${pick(["", tail])}`, // P6d
    () => `${pick(["\\\\", "//"])}.${sep()}C:${sep()}..${sep()}UNC${sep()}${pick(HOSTS)}${sep()}s`, // P6 with dots
    () => `${pick(["\\??\\", "/??/"])}${pick(["UNC\\h\\s", "C:\\x", "GLOBALROOT"])}`, // P8
    () => `${pick(["", "C:\\x\\", "C:", "x/"])}${caseOf(pick(["con", "nul", "aux", "prn", "com1", "lpt9", "conin$"]))}${pick(["", ".txt", " .log", ":s"])}`, // P9
    () => `${pick(["\\\\", "//"])}${pick(["?", "."])}`, // P7
  ];
  return `${blank()}${pick(forms)()}${blank()}`;
}

const SAMPLES = 400;
const paths = [...new Set(Array.from({ length: SAMPLES }, generate))];
const refused = paths.filter((p) => windowsPathReach(p, "DEVBOX").kind !== "local");
/** An fs call on a path that, as Windows opens it, leaves the machine or names a device. */
const offMachine = (p: string) => windowsPathReach(p, "DEVBOX").kind !== "local";
const tomlString = (s: string) => `"${s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\t/g, "\\t")}"`;

let dir: string;
beforeAll(() => {
  setPathReachPlatformForTests("win32");
  dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1222-prop-")));
  fs.mkdirSync(path.join(dir, ".git"));
  fs.writeFileSync(path.join(dir, "Cargo.lock"), 'version = 3\n\n[[package]]\nname = "app"\nversion = "0.1.0"\n');
});
afterAll(() => {
  setPathReachPlatformForTests(null);
  fs.rmSync(dir, { recursive: true, force: true });
});

describe("property: every path the grammar refuses is opened by no entry point", () => {
  it("the generator reaches every refusing production", () => {
    expect(refused.length).toBeGreaterThan(250);
    const kinds = new Set(refused.map((p) => windowsPathReach(p, "DEVBOX").kind));
    expect([...kinds].sort()).toEqual(["device", "network"]);
  });

  it(`${SAMPLES} random paths: no filesystem call on a refused one, and cargo is never given one`, () => {
    const env = { ...process.env, COMPUTERNAME: "DEVBOX" };
    const savedName = process.env.COMPUTERNAME;
    process.env.COMPUTERNAME = env.COMPUTERNAME;
    const seam = installFsSeam(offMachine);
    const failures: string[] = [];
    try {
      for (const p of refused) {
        const scope = resolveProjectScope(p);
        if (scope.kind !== "error") failures.push(`project_path ${JSON.stringify(p)}: ${scope.kind}`);
        const req = readProjectRequirements(dir, p);
        if (typeof req === "string" || req === null || req.why !== "network") {
          // A path with blanks around it is judged in both forms; any refusal is fine, a read is not.
          if (typeof req === "string") failures.push(`requirements ${JSON.stringify(p)} read`);
        }
        fs.writeFileSync(path.join(dir, "Cargo.toml"), `[package]\nname = "app"\nversion = "0.1.0"\n[dependencies]\nevil = { path = ${tomlString(p)} }\n`);
        if (cargoPathProblem(dir) === null) failures.push(`cargo given ${JSON.stringify(p)}`);
        if (!/\s/.test(p) && outputFile(dir, ".", `pip-compile r.in -o ${p}`) !== null) failures.push(`pip-compile -o ${JSON.stringify(p)}`);
      }
    } finally {
      seam.restore();
      if (savedName === undefined) delete process.env.COMPUTERNAME;
      else process.env.COMPUTERNAME = savedName;
    }
    expect(failures).toEqual([]);
    expect(seam.calls).toEqual([]);
  });
});
