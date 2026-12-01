// SPDX-License-Identifier: Apache-2.0
/**
 * Round 39 (A4): the go version order harness. Generates pairs of go versions (language versions,
 * releases, release candidates and betas, and forms the go command refuses), orders each pair with
 * the go command's own go/version.Compare (go_order/main.go, built with GOTOOLCHAIN=local into
 * `--work`) and with the hook (goVersionCompare), and counts the disagreements: a pair the go command
 * orders that the hook orders otherwise. A pair the hook does not parse is a hold (the hook then
 * reads the go line as raised). `--fixture` writes the replay fixture.
 *
 *   node bench/hook-diff/go-order.mjs --work <scratch folder> --seed 39 --count 20000 [--fixture <file>]
 */

import { execFileSync } from "node:child_process";
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { goVersionCompare } from "../../plugin/hooks/manifest-edit.mjs";
import { rng } from "./rng.mjs";

/** `count` pairs of go version texts (without the `go` prefix) from `seed`. */
export function goVersionPairs(seed, count) {
  const r = rng(seed);
  const one = () => {
    if (r.chance(0.06)) return r.pick(["1", "2", "1.21rc", "1.21.0rc1", "01.21", "1.021", "1.21rc01", "1.21-rc1", "1.21.", "1..21", "1.21RC1", "1.21rc1.0", "1.21a", "go1.21", "1.21 ", "", "1.x"]);
    const minor = r.pick([0, 1, 9, 10, 18, 19, 20, 21, 22, 23, 24, 25, 100]);
    let v = `${r.chance(0.95) ? 1 : r.pick([0, 2])}.${minor}`;
    const tail = r.int(4);
    if (tail === 1) v += `.${r.pick([0, 1, 2, 9, 10, 11])}`;
    else if (tail === 2) v += `${r.pick(["rc", "beta", "alpha", "pre"])}${r.pick([1, 2, 9, 10])}`;
    return v;
  };
  return Array.from({ length: count }, () => {
    const a = one();
    // Half the pairs share the minor version (where the order of the forms decides).
    const b = r.chance(0.5) ? a.replace(/(\d+\.\d+).*/, (m, mm) => `${mm}${r.pick(["", ".0", ".1", "rc1", "rc2", "beta1"])}`) : one();
    return [a, b];
  });
}

/** The hook's sign for a pair, or "R" where it does not parse one of them. */
export function hookOrder([a, b]) {
  const c = goVersionCompare(a, b);
  return c === null ? "R" : String(c);
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url).replace(/\\/g, "/") === process.argv[1].replace(/\\/g, "/");
if (isMain) {
  const arg = (name, fallback) => {
    const i = process.argv.indexOf(`--${name}`);
    return i >= 0 ? process.argv[i + 1] : fallback;
  };
  const work = arg("work", null);
  if (!work) throw new Error("--work <folder> is required (where the go program is built)");
  const seed = Number(arg("seed", "39"));
  const count = Number(arg("count", "20000"));
  const fixture = arg("fixture", null);
  mkdirSync(work, { recursive: true });
  const env = { ...process.env, GOTOOLCHAIN: "local", GOFLAGS: "", GOPROXY: "off", GOENV: "off", GOWORK: "off", GOCACHE: join(work, "gocache"), GOPATH: join(work, "gopath") };
  const src = join(dirname(fileURLToPath(import.meta.url)), "go_order");
  const exe = join(work, process.platform === "win32" ? "go_order.exe" : "go_order");
  execFileSync("go", ["build", "-o", exe, "main.go"], { cwd: src, env, stdio: "inherit" });
  const pairs = goVersionPairs(seed, count);
  // A blank or empty version is written as `?`, which the program reads as a malformed line.
  const input = pairs.map(([a, b]) => `${a.trim() === "" || /\s/.test(a) ? "?" : a} ${b.trim() === "" || /\s/.test(b) ? "?" : b}`).join("\n") + "\n";
  const out = execFileSync(exe, { input, encoding: "utf8", env, maxBuffer: 64 * 1024 * 1024 }).trim().split(/\r?\n/);
  const expected = out.map((x) => (x === "invalid" || x === "?" ? "R" : x));
  let disagreements = 0;
  let holds = 0;
  const examples = [];
  pairs.forEach((p, i) => {
    const hook = hookOrder(p);
    if (expected[i] === "R") return;
    if (hook === "R") holds++;
    else if (hook !== expected[i]) {
      disagreements++;
      if (examples.length < 10) examples.push({ pair: p, go: expected[i], hook });
    }
  });
  console.log(JSON.stringify({ seed, count, refusedByGo: expected.filter((x) => x === "R").length, holds, disagreements, examples }, null, 2));
  if (fixture) writeFileSync(fixture, `${JSON.stringify({ about: "Round 39 (A4): go/version.Compare (go 1.24.4) on goVersionPairs(seed, count) from bench/hook-diff/go-order.mjs, per pair -1, 0, 1 or R (refused); written by bench/hook-diff/go-order.mjs.", seed, count, holds, expected: expected.join(" ") })}\n`);
  process.exitCode = disagreements ? 1 : 0;
}
