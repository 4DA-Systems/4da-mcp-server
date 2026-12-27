// SPDX-License-Identifier: Apache-2.0
/**
 * Which cargo is started where the project is the home folder (review C1 of 2026-12-27, M5; the lead's decision).
 *
 * In a container the home is often the repository (HOME=/app, `/app/bin` on PATH). "No project in the home folder" kept
 * `~/.cargo/bin` for a user who works there, and gave a repository's own `bin/cargo` with it. There a PATH folder inside
 * the project gives cargo only when it is CARGO_HOME's `bin`, where rustup puts it.
 */
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { findCargo } from "../live/cargo-platform.js";

const NAME = process.platform === "win32" ? "cargo.exe" : "cargo";
let base: string;
let home: string;
beforeEach(() => {
  base = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "4da-a1227-cargo3-home-")));
  home = path.join(base, "app");
  fs.mkdirSync(home);
});
afterEach(() => fs.rmSync(base, { recursive: true, force: true }));

/** A folder that holds a cargo. */
const program = (...parts: string[]) => {
  const folder = path.join(...parts);
  fs.mkdirSync(folder, { recursive: true });
  fs.writeFileSync(path.join(folder, NAME), "#!/bin/sh\n", { mode: 0o755 });
  return folder;
};
const find = (dir: string, folders: string[], more: NodeJS.ProcessEnv = {}, named = home) => findCargo(dir, { HOME: named, USERPROFILE: named, PATH: folders.join(path.delimiter), ...more });

describe("the project is the home folder", () => {
  it("a program folder of the repository is passed over, and the reason says so", () => {
    const got = find(home, [program(home, "bin")]);
    expect(got).toHaveProperty("why");
    expect((got as { why: string }).why).toContain("a repository's own file is never run as cargo");
  });

  it("CARGO_HOME's bin is taken, by default ~/.cargo/bin, and only that folder of its own children's PATH", () => {
    const bin = program(home, "bin");
    const cargo = program(home, ".cargo", "bin");
    expect(find(home, [bin, cargo])).toEqual({ file: path.join(cargo, NAME), searchPath: cargo });
    expect(find(home, [`${cargo}${path.sep}`])).toHaveProperty("file");
  });

  it("where CARGO_HOME names another folder, its bin and not ~/.cargo/bin", () => {
    const cargo = program(home, ".cargo", "bin");
    const other = program(home, "rust", "bin");
    expect(find(home, [cargo, other], { CARGO_HOME: path.join(home, "rust") })).toEqual({ file: path.join(other, NAME), searchPath: other });
    expect(find(home, [cargo], { CARGO_HOME: path.join(home, "rust") })).toHaveProperty("why");
    // A folder beside or below it is not it.
    expect(find(home, [program(home, "rust", "bin", "more"), program(home, "rust")], { CARGO_HOME: path.join(home, "rust") })).toHaveProperty("why");
  });

  it("a folder outside the home is taken as before", () => {
    const tools = program(base, "tools");
    expect(find(home, [program(home, "bin"), tools])).toEqual({ file: path.join(tools, NAME), searchPath: tools });
  });

  it("a folder above the home that is started in is such a project too", () => {
    expect(find(base, [program(home, "bin")])).toHaveProperty("why");
    expect(find(base, [program(home, ".cargo", "bin")])).toHaveProperty("file");
  });
});

describe("a folder of a home that is a repository", () => {
  it("with no repository of its own is in that one: only CARGO_HOME's bin", () => {
    fs.mkdirSync(path.join(home, ".git"));
    const svc = path.join(home, "svc");
    fs.mkdirSync(svc);
    expect(find(svc, [program(home, "bin")])).toHaveProperty("why");
    expect(find(svc, [program(home, ".cargo", "bin")])).toHaveProperty("file");
  });

  it("with its own, or in a home that is none, keeps the user's other folders", () => {
    const work = path.join(home, "work", "p");
    fs.mkdirSync(work, { recursive: true });
    const tools = program(home, ".local", "bin");
    expect(find(work, [tools])).toHaveProperty("file");
    fs.mkdirSync(path.join(home, ".git"));
    fs.mkdirSync(path.join(work, ".git"));
    expect(find(work, [tools])).toHaveProperty("file");
    expect(find(work, [program(work, "bin")])).toHaveProperty("why");
  });

  it("a project beside such a home is not in it", () => {
    fs.mkdirSync(path.join(home, ".git"));
    const other = path.join(base, "other");
    fs.mkdirSync(other);
    expect(find(other, [program(home, "bin")])).toHaveProperty("file");
  });
});

describe("a home written through a link", () => {
  const link = (to: string, at: string): boolean => {
    try {
      fs.symlinkSync(to, at, "junction");
      return true;
    } catch {
      return false; // No right to make one on this account.
    }
  };

  it("its repository's folders are passed over under both names, CARGO_HOME's bin is taken under both", (ctx) => {
    const through = path.join(base, "through");
    if (!link(home, through)) ctx.skip();
    const bin = program(home, "bin");
    const cargo = program(home, ".cargo", "bin");
    expect(find(home, [bin], {}, through)).toHaveProperty("why");
    expect(find(home, [path.join(through, "bin")], {}, through)).toHaveProperty("why");
    expect(find(home, [cargo], {}, through)).toHaveProperty("file");
    expect(find(home, [path.join(through, ".cargo", "bin")], {}, through)).toHaveProperty("file");
  });
});
